//! Explicitly enabled, read-only native nftables inventory.
//!
//! All receives use the shared raw Netlink transport. Raw datagrams are
//! captured in a bounded in-memory TTL store before this module calls the
//! typed decoder. Payloads are never written to application logs or IPC.

use std::{
    collections::VecDeque,
    io,
    sync::{
        Mutex, OnceLock,
        atomic::{AtomicU32, AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use lsg_core::{
    AgentFirewallResponse, FirewallDataState, FirewallExpression, FirewallExpressionAttribute,
    FirewallObjectAttribute, FirewallRecord, FirewallSetElement, FirewallSetVerdictAttribute,
    FirewallSubsystemStatus,
};
use lsg_netfilter::{
    DecodedMessage, InventoryDump, build_inventory_request, build_set_elements_request,
    decode_dump_datagram,
};
use netlink_packet_core::{
    DefaultNla, Emitable, NLA_F_NESTED, NLA_F_NET_BYTEORDER, NLA_TYPE_MASK, Nla,
};
use netlink_packet_netfilter::{
    NetfilterMessageInner, NetfilterProtoFamily,
    nftables::{
        ChainAttribute, ChainFlags, DataAttribute, Hook, HookNumber, ListAttribute,
        NfTablesMessage, RuleAttribute, SetAttribute, SetElementAttribute, SetElementList,
        TableAttribute, Verdict, VerdictAttribute,
    },
};
use netlink_sys::protocols::NETLINK_NETFILTER;
use tokio::time::timeout;

use super::netlink_transport::NetlinkTransport;

const DUMP_TIMEOUT: Duration = Duration::from_millis(700);
const CAPTURE_TTL: Duration = Duration::from_secs(60);
const MAX_CAPTURE_BYTES_PER_SNAPSHOT: usize = 4 * 1024 * 1024;
const MAX_CAPTURE_BYTES_TOTAL: usize = 16 * 1024 * 1024;
const MAX_CAPTURE_SNAPSHOTS: usize = 16;
const MAX_RECORDS: usize = 500;
const MAX_EXPRESSION_ATTRIBUTE_PROJECTIONS_PER_DUMP: usize = 128;
const MAX_SET_ELEMENT_DUMPS: usize = 10;
const MAX_SET_ELEMENTS_PER_SNAPSHOT: usize = 256;
const MAX_SET_ELEMENTS_PER_RECORD: usize = 64;
const MAX_SET_ATTRIBUTES_PER_RECORD: usize = 64;
const MAX_SET_VALUE_BYTES: usize = 32;
const MAX_SET_FIELD_CHARS: usize = 64;
const MAX_ATTRIBUTE_KINDS_PER_RECORD: usize = 64;
const MAX_FLOWTABLE_ATTRIBUTE_BYTES: usize = 8 * 1024;
const MAX_FLOWTABLE_DEVICES: usize = 32;
const MAX_CHAIN_HOOK_ATTRIBUTES: usize = 32;
const MAX_CHAIN_DEVICES: usize = 32;
const MAX_CHAIN_ATTRIBUTE_BYTES: usize = 8 * 1024;
const MAX_STATEFUL_OBJECT_BYTES: usize = 8 * 1024;
const MAX_STATEFUL_OBJECT_ATTRIBUTES: usize = 32;
const NFTABLES_SUBSYSTEM: u16 = 10;
static NEXT_SEQUENCE: AtomicU32 = AtomicU32::new(1);
static NEXT_SNAPSHOT: AtomicU64 = AtomicU64::new(1);
static RAW_CAPTURES: OnceLock<Mutex<RawCaptureStore>> = OnceLock::new();

#[derive(Debug)]
struct RawCapture {
    snapshot_id: String,
    created: Instant,
    bytes: usize,
    datagrams: Vec<Vec<u8>>,
    complete: bool,
}

#[derive(Debug, Default)]
struct RawCaptureStore {
    entries: VecDeque<RawCapture>,
    bytes: usize,
}

impl RawCaptureStore {
    fn prune(&mut self) {
        while self
            .entries
            .front()
            .is_some_and(|entry| entry.created.elapsed() > CAPTURE_TTL)
        {
            if let Some(entry) = self.entries.pop_front() {
                self.bytes = self.bytes.saturating_sub(entry.bytes);
            }
        }
    }

    fn begin(&mut self, snapshot_id: &str) {
        self.prune();
        while self.entries.len() >= MAX_CAPTURE_SNAPSHOTS {
            if let Some(entry) = self.entries.pop_front() {
                self.bytes = self.bytes.saturating_sub(entry.bytes);
            }
        }
        self.entries.push_back(RawCapture {
            snapshot_id: snapshot_id.to_owned(),
            created: Instant::now(),
            bytes: 0,
            datagrams: Vec::new(),
            complete: true,
        });
    }

    fn record(&mut self, snapshot_id: &str, datagram: &[u8]) -> bool {
        self.prune();
        let Some(index) = self
            .entries
            .iter()
            .position(|entry| entry.snapshot_id == snapshot_id)
        else {
            return false;
        };
        if self.entries[index].bytes.saturating_add(datagram.len()) > MAX_CAPTURE_BYTES_PER_SNAPSHOT
        {
            self.entries[index].complete = false;
            return false;
        }
        while self.bytes.saturating_add(datagram.len()) > MAX_CAPTURE_BYTES_TOTAL {
            let Some(entry) = self.entries.pop_front() else {
                break;
            };
            self.bytes = self.bytes.saturating_sub(entry.bytes);
            if entry.snapshot_id == snapshot_id {
                return false;
            }
        }
        let Some(entry) = self
            .entries
            .iter_mut()
            .find(|entry| entry.snapshot_id == snapshot_id)
        else {
            return false;
        };
        entry.bytes += datagram.len();
        entry.datagrams.push(datagram.to_vec());
        self.bytes += datagram.len();
        true
    }

    fn mark_incomplete(&mut self, snapshot_id: &str) {
        self.prune();
        if let Some(entry) = self
            .entries
            .iter_mut()
            .find(|entry| entry.snapshot_id == snapshot_id)
        {
            entry.complete = false;
        }
    }

    fn expire(&mut self, snapshot_id: &str) {
        self.prune();
        if let Some(index) = self
            .entries
            .iter()
            .position(|entry| entry.snapshot_id == snapshot_id)
            && let Some(entry) = self.entries.remove(index)
        {
            self.bytes = self.bytes.saturating_sub(entry.bytes);
        }
    }

    fn is_complete(&mut self, snapshot_id: &str) -> bool {
        self.prune();
        self.entries
            .iter()
            .find(|entry| entry.snapshot_id == snapshot_id)
            .is_some_and(|entry| entry.complete && !entry.datagrams.is_empty())
    }
}

pub async fn execute() -> AgentFirewallResponse {
    let snapshot_id = format!(
        "nft-{}-{}",
        now_seconds(),
        NEXT_SNAPSHOT.fetch_add(1, Ordering::Relaxed)
    );
    raw_store()
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .begin(&snapshot_id);
    let expiry_id = snapshot_id.clone();
    tokio::spawn(async move {
        tokio::time::sleep(CAPTURE_TTL).await;
        raw_store()
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .expire(&expiry_id);
    });

    let mut statuses = Vec::new();
    let mut records = Vec::new();
    let mut sets = Vec::new();
    let mut set_element_budget = MAX_SET_ELEMENTS_PER_SNAPSHOT;
    for dump in [
        InventoryDump::Tables,
        InventoryDump::Chains,
        InventoryDump::Rules,
        InventoryDump::Sets,
        InventoryDump::Objects,
        InventoryDump::Flowtables,
    ] {
        let name = dump_name(dump);
        let result = run_dump(&snapshot_id, dump, None).await;
        if result.is_err() {
            mark_capture_incomplete(&snapshot_id);
        }
        collect_dump(
            &mut statuses,
            &mut records,
            &mut sets,
            &mut set_element_budget,
            name,
            result,
        );
        if records.len() >= MAX_RECORDS {
            statuses.push(FirewallSubsystemStatus {
                subsystem: "record_limit".into(),
                state: FirewallDataState::Partial,
                record_count: records.len() as u64,
                error_code: Some("record_limit_reached".into()),
            });
            break;
        }
    }

    if !statuses.iter().any(|item| item.subsystem == "record_limit") {
        if sets.len() > MAX_SET_ELEMENT_DUMPS {
            statuses.push(FirewallSubsystemStatus {
                subsystem: "set_elements".into(),
                state: FirewallDataState::Partial,
                record_count: 0,
                error_code: Some("set_query_limit_reached".into()),
            });
        } else {
            let mut element_status = FirewallSubsystemStatus {
                subsystem: "set_elements".into(),
                state: FirewallDataState::Complete,
                record_count: 0,
                error_code: None,
            };
            let mut opaque_elements = 0_u64;
            'set_dumps: for (table, set) in sets {
                let result = run_dump(
                    &snapshot_id,
                    InventoryDump::Sets,
                    Some((table.clone(), set.clone())),
                )
                .await;
                match result {
                    Ok(messages) => {
                        for message in messages {
                            if records.len() >= MAX_RECORDS {
                                element_status.state = FirewallDataState::Partial;
                                element_status.error_code = Some("record_limit_reached".into());
                                break 'set_dumps;
                            }
                            if let Some(record) =
                                project_set_elements(&message, records.len() as u64)
                            {
                                let (record, truncated) =
                                    bound_set_element_projection(record, &mut set_element_budget);
                                opaque_elements += u64::from(record.opaque);
                                element_status.record_count += 1;
                                records.push(record);
                                if truncated {
                                    element_status.state = FirewallDataState::Partial;
                                    element_status.error_code =
                                        Some("set_element_limit_reached".into());
                                    break 'set_dumps;
                                }
                            }
                        }
                    }
                    Err(code) => {
                        element_status.state = merge_failure_state(&element_status.state, &code);
                        element_status.error_code.get_or_insert(code);
                    }
                }
                if records.len() >= MAX_RECORDS {
                    element_status.state = FirewallDataState::Partial;
                    element_status.error_code = Some("record_limit_reached".into());
                    break 'set_dumps;
                }
            }
            if opaque_elements > 0 && element_status.state == FirewallDataState::Complete {
                element_status.state = FirewallDataState::Partial;
                element_status.error_code = Some("opaque_set_element_values".into());
            }
            statuses.push(element_status);
        }
    }

    let raw_capture_complete = raw_store()
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .is_complete(&snapshot_id);
    let state = if statuses
        .iter()
        .all(|status| status.state == FirewallDataState::Complete)
        && raw_capture_complete
    {
        FirewallDataState::Complete
    } else if statuses
        .iter()
        .all(|status| status.state == FirewallDataState::Disabled)
    {
        FirewallDataState::Disabled
    } else {
        FirewallDataState::Partial
    };
    let time = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    AgentFirewallResponse {
        snapshot_id,
        captured_at: super::discovery::format_utc(time.as_secs(), time.subsec_nanos()),
        source: "local_read_only_netlink_netfilter".into(),
        state,
        raw_capture_complete,
        statuses,
        records,
    }
}

async fn run_dump(
    snapshot_id: &str,
    dump: InventoryDump,
    set: Option<(String, String)>,
) -> Result<Vec<DecodedMessage>, String> {
    let sequence = NEXT_SEQUENCE.fetch_add(1, Ordering::Relaxed).max(1);
    let request = match set {
        Some((table, name)) => {
            build_set_elements_request(sequence, &table, &name).map_err(str::to_owned)?
        }
        None => build_inventory_request(dump, sequence),
    };
    let socket =
        NetlinkTransport::open(NETLINK_NETFILTER).map_err(|error| io_error_code(&error))?;
    socket
        .send_to_kernel(&request)
        .await
        .map_err(|error| io_error_code(&error))?;

    let mut messages = Vec::new();
    let deadline = Instant::now() + DUMP_TIMEOUT;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            mark_capture_incomplete(snapshot_id);
            return Err("netlink_timeout".into());
        }
        let (datagram, sender) = match timeout(remaining, socket.recv_datagram()).await {
            Ok(Ok(value)) => value,
            Ok(Err(error)) => {
                mark_capture_incomplete(snapshot_id);
                return Err(io_error_code(&error));
            }
            Err(_) => {
                mark_capture_incomplete(snapshot_id);
                return Err("netlink_timeout".into());
            }
        };
        if sender.port_number() != 0 {
            mark_capture_incomplete(snapshot_id);
            return Err("netlink_sender_rejected".into());
        }
        if !raw_store()
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .record(snapshot_id, &datagram)
        {
            mark_capture_incomplete(snapshot_id);
            return Err("raw_capture_limit".into());
        }
        let decoded = match decode_dump_datagram(&datagram, sequence) {
            Ok(decoded) => decoded,
            Err(error) => {
                mark_capture_incomplete(snapshot_id);
                return Err(dump_error_code(&error));
            }
        };
        if decoded.messages.iter().any(|message| {
            message.wire.message_type >> 8 != NFTABLES_SUBSYSTEM
                || message.wire.sequence != sequence
        }) {
            mark_capture_incomplete(snapshot_id);
            return Err("netlink_message_rejected".into());
        }
        messages.extend(decoded.messages);
        if decoded.done {
            return Ok(messages);
        }
    }
}

fn collect_dump(
    statuses: &mut Vec<FirewallSubsystemStatus>,
    records: &mut Vec<FirewallRecord>,
    sets: &mut Vec<(String, String)>,
    set_element_budget: &mut usize,
    name: &str,
    result: Result<Vec<DecodedMessage>, String>,
) {
    match result {
        Ok(messages) => {
            let mut count = 0_u64;
            let mut unprojected = 0_u64;
            let mut reached_limit = false;
            let mut opaque_records = 0_u64;
            let mut expression_attribute_budget = MAX_EXPRESSION_ATTRIBUTE_PROJECTIONS_PER_DUMP;
            for message in messages {
                if records.len() >= MAX_RECORDS {
                    reached_limit = true;
                    break;
                }
                if let Some((mut record, set)) = project_message(&message, records.len() as u64) {
                    let (bounded, _) = bound_set_element_projection(record, set_element_budget);
                    record = bounded;
                    bound_expression_projection(&mut record, &mut expression_attribute_budget);
                    count += 1;
                    opaque_records += u64::from(record.opaque);
                    if let Some(set) = set {
                        sets.push(set);
                    }
                    records.push(record);
                } else {
                    unprojected += 1;
                }
            }
            let failed_projection = unprojected > 0 || reached_limit || opaque_records > 0;
            statuses.push(FirewallSubsystemStatus {
                subsystem: name.into(),
                state: if failed_projection {
                    FirewallDataState::Partial
                } else {
                    FirewallDataState::Complete
                },
                record_count: count,
                error_code: if reached_limit {
                    Some("record_limit_reached".into())
                } else if unprojected > 0 {
                    Some("unsupported_message_projection".into())
                } else if opaque_records > 0 {
                    Some("opaque_attributes_or_expressions".into())
                } else {
                    None
                },
            });
        }
        Err(code) => {
            let state = failure_state(&code);
            statuses.push(FirewallSubsystemStatus {
                subsystem: name.into(),
                state,
                record_count: 0,
                error_code: Some(code),
            });
        }
    }
}

fn bound_expression_projection(record: &mut FirewallRecord, remaining: &mut usize) {
    for expression in &mut record.expression_details {
        if expression.attributes.len() > *remaining {
            expression.attributes.truncate(*remaining);
            expression.decoded = false;
            record.opaque = true;
        }
        *remaining = (*remaining).saturating_sub(expression.attributes.len());
        if *remaining == 0 && expression.attributes.is_empty() {
            expression.decoded = false;
            record.opaque = true;
        }
    }
}

fn project_message(
    decoded: &DecodedMessage,
    source_order: u64,
) -> Option<(FirewallRecord, Option<(String, String)>)> {
    let NetfilterMessageInner::NfTables(message) = &decoded.typed.inner else {
        return None;
    };
    let family = family_name(decoded.typed.header.family);
    let mut record = FirewallRecord {
        source_order,
        kind: String::new(),
        family,
        table: None,
        chain: None,
        name: None,
        handle: None,
        expressions: Vec::new(),
        expression_details: Vec::new(),
        attributes: Vec::new(),
        set_elements: Vec::new(),
        attribute_kinds: Vec::new(),
        opaque: false,
    };
    let mut set_key = None;
    match message {
        NfTablesMessage::NewTable(value) => {
            record.kind = "table".into();
            for attribute in &value.attributes {
                track_attribute(&mut record, attribute.kind());
                match attribute {
                    TableAttribute::Name(name) => record.name = Some(name.clone()),
                    TableAttribute::Handle(handle) => record.handle = Some(handle.to_string()),
                    TableAttribute::Flags(_)
                    | TableAttribute::Use(_)
                    | TableAttribute::UserData(_)
                    | TableAttribute::Owner(_)
                    | TableAttribute::Other(_)
                    | TableAttribute::Unspecified => record.opaque = true,
                    _ => {}
                }
            }
        }
        NfTablesMessage::NewChain(value) => {
            record.kind = "chain".into();
            project_chain(&mut record, &value.attributes);
        }
        NfTablesMessage::NewRule(value) => {
            record.kind = "rule".into();
            // Only expression names are projected here; nested operators and
            // values remain in the bounded raw capture.
            record.opaque = true;
            record.table = decoded.projection.table.clone();
            record.chain = decoded.projection.chain.clone();
            record.handle = decoded.projection.handle.map(|handle| handle.to_string());
            record.expressions = decoded.projection.expressions.clone();
            record.expression_details = decoded
                .projection
                .expression_details
                .iter()
                .take(16)
                .map(|expression| FirewallExpression {
                    name: expression.name.clone(),
                    decoded: expression.decoded,
                    attributes: expression
                        .attributes
                        .iter()
                        .take(32)
                        .map(|attribute| FirewallExpressionAttribute {
                            kind: attribute.kind,
                            field: attribute.field.clone(),
                            value: attribute.value.clone(),
                            recognized: attribute.recognized,
                        })
                        .collect(),
                })
                .collect();
            if record.expressions.len() > 16 {
                record.expressions.truncate(16);
                record.opaque = true;
            }
            if decoded.projection.expression_details.len() > 16 {
                record.expression_details.truncate(16);
                record.opaque = true;
            }
            for attribute in &value.attributes {
                track_attribute(&mut record, attribute.kind());
                if matches!(attribute, RuleAttribute::Other(_)) {
                    record.opaque = true;
                }
            }
        }
        NfTablesMessage::NewSet(value) => {
            record.kind = "set_or_map".into();
            for attribute in &value.attributes {
                track_attribute(&mut record, attribute.kind());
                match attribute {
                    SetAttribute::Table(table) => record.table = Some(table.clone()),
                    SetAttribute::Name(name) => record.name = Some(name.clone()),
                    SetAttribute::Handle(handle) => record.handle = Some(handle.to_string()),
                    SetAttribute::Flags(flags) => {
                        push_object_attribute(
                            &mut record,
                            attribute.kind(),
                            "flags",
                            Some(format!("0x{:08x}", flags.bits())),
                            true,
                        );
                        record.opaque |= flags.bits() & !0x1ff != 0;
                    }
                    SetAttribute::KeyType(value) => push_object_attribute(
                        &mut record,
                        attribute.kind(),
                        "key_type",
                        Some(value.to_string()),
                        true,
                    ),
                    SetAttribute::KeyLen(value) => push_object_attribute(
                        &mut record,
                        attribute.kind(),
                        "key_len_bytes",
                        Some(value.to_string()),
                        true,
                    ),
                    SetAttribute::DataType(value) => {
                        record.kind = "map".into();
                        push_object_attribute(
                            &mut record,
                            attribute.kind(),
                            "data_type",
                            Some(value.to_string()),
                            true,
                        );
                    }
                    SetAttribute::DataLen(value) => {
                        record.kind = "map".into();
                        push_object_attribute(
                            &mut record,
                            attribute.kind(),
                            "data_len_bytes",
                            Some(value.to_string()),
                            true,
                        );
                    }
                    SetAttribute::Policy(value) => push_object_attribute(
                        &mut record,
                        attribute.kind(),
                        "policy",
                        Some(value.to_string()),
                        true,
                    ),
                    SetAttribute::Id(value) => push_object_attribute(
                        &mut record,
                        attribute.kind(),
                        "set_id",
                        Some(value.to_string()),
                        true,
                    ),
                    SetAttribute::Timeout(value) => push_object_attribute(
                        &mut record,
                        attribute.kind(),
                        "timeout_ms",
                        Some(value.to_string()),
                        true,
                    ),
                    SetAttribute::GarbageCollectionInterval(value) => push_object_attribute(
                        &mut record,
                        attribute.kind(),
                        "gc_interval_ms",
                        Some(value.to_string()),
                        true,
                    ),
                    SetAttribute::ObjectType(value) => push_object_attribute(
                        &mut record,
                        attribute.kind(),
                        "object_type",
                        Some(value.to_string()),
                        true,
                    ),
                    SetAttribute::Count(value) => push_object_attribute(
                        &mut record,
                        attribute.kind(),
                        "element_count",
                        Some(value.to_string()),
                        true,
                    ),
                    SetAttribute::Type(value) => push_object_attribute(
                        &mut record,
                        attribute.kind(),
                        "backend_type",
                        Some(value.clone()),
                        true,
                    ),
                    SetAttribute::UserData(value) => push_object_attribute(
                        &mut record,
                        attribute.kind(),
                        "userdata",
                        Some(format!("opaque_len={}", value.len())),
                        false,
                    ),
                    SetAttribute::Description(value) => push_object_attribute(
                        &mut record,
                        attribute.kind(),
                        "description",
                        Some(format!("opaque_items={}", value.len())),
                        false,
                    ),
                    SetAttribute::Expression(_) | SetAttribute::ListExpressions(_) => {
                        push_object_attribute(
                            &mut record,
                            attribute.kind(),
                            "expression",
                            None,
                            false,
                        );
                    }
                    SetAttribute::Other(_) | SetAttribute::Unspecified => {
                        push_object_attribute(&mut record, attribute.kind(), "unknown", None, false)
                    }
                    _ => {}
                }
            }
            if let (Some(table), Some(name)) = (&record.table, &record.name) {
                set_key = Some((table.clone(), name.clone()));
            }
        }
        NfTablesMessage::NewSetElement(value) => {
            record.kind = "set_element".into();
            for attribute in &value.attributes {
                track_attribute(&mut record, attribute.kind());
                if let SetElementList::Table(table) = attribute {
                    record.table = Some(table.clone());
                }
                if let SetElementList::Set(name) = attribute {
                    record.name = Some(name.clone());
                }
                if let SetElementList::Elements(elements) = attribute {
                    for (index, list_item) in elements.iter().enumerate() {
                        match list_item {
                            ListAttribute::Element(attributes) => {
                                if record.set_elements.len() >= MAX_SET_ELEMENTS_PER_RECORD {
                                    record.opaque = true;
                                    break;
                                }
                                let element = project_set_element(attributes, index as u32);
                                record.opaque |= element.opaque;
                                record.set_elements.push(element);
                            }
                            ListAttribute::Unspec | ListAttribute::Other(_) => {
                                record.opaque = true;
                            }
                            _ => record.opaque = true,
                        }
                    }
                    if elements.len() > MAX_SET_ELEMENTS_PER_RECORD {
                        record.opaque = true;
                    }
                }
                if matches!(
                    attribute,
                    SetElementList::Other(_) | SetElementList::Unspecified
                ) {
                    push_object_attribute(
                        &mut record,
                        attribute.kind(),
                        "unknown_set_element_list_attribute",
                        None,
                        false,
                    );
                }
            }
        }
        NfTablesMessage::NewObject(attributes) => {
            record.kind = "stateful_object".into();
            project_stateful_object(&mut record, attributes);
        }
        NfTablesMessage::NewFlowTable(attributes) => {
            record.kind = "flowtable".into();
            project_flowtable(&mut record, attributes);
        }
        _ => return None,
    }
    Some((record, set_key))
}

fn project_chain(record: &mut FirewallRecord, attributes: &[ChainAttribute]) {
    const TABLE: u16 = 1;
    const HANDLE: u16 = 2;
    const NAME: u16 = 3;
    const HOOK: u16 = 4;
    const POLICY: u16 = 5;
    const USE: u16 = 6;
    const TYPE: u16 = 7;
    const COUNTERS: u16 = 8;
    const PAD: u16 = 9;
    const FLAGS: u16 = 10;
    const ID: u16 = 11;
    let mut seen = Vec::new();
    let mut has_hook = false;
    let mut has_policy = false;
    let mut has_flags = false;
    let mut is_base = false;

    for attribute in attributes {
        let raw_kind = attribute.kind();
        let kind = raw_kind & NLA_TYPE_MASK;
        track_attribute(record, raw_kind);
        if seen.contains(&kind) {
            record.opaque = true;
        }
        seen.push(kind);

        if matches!(kind, HOOK | COUNTERS)
            && attribute_value_len(attribute) > MAX_CHAIN_ATTRIBUTE_BYTES
        {
            record.opaque = true;
            push_object_attribute(
                record,
                raw_kind,
                if kind == HOOK {
                    "oversized_chain_hook"
                } else {
                    "oversized_chain_counters"
                },
                None,
                false,
            );
            continue;
        }

        match attribute {
            ChainAttribute::Table(table) => {
                let (table, complete) = bounded_text(table, MAX_SET_FIELD_CHARS);
                record.table = Some(table.clone());
                push_object_attribute(record, raw_kind, "table", Some(table), complete);
            }
            ChainAttribute::Handle(handle) => {
                let value = handle.to_string();
                record.handle = Some(value.clone());
                push_object_attribute(record, raw_kind, "handle", Some(value), true);
            }
            ChainAttribute::Name(name) => {
                let (name, complete) = bounded_text(name, MAX_SET_FIELD_CHARS);
                record.name = Some(name.clone());
                push_object_attribute(record, raw_kind, "name", Some(name), complete);
            }
            ChainAttribute::Hook(hooks) => {
                has_hook = true;
                push_object_attribute(record, raw_kind, "hook", Some("present".into()), true);
                project_chain_hook(record, hooks);
            }
            ChainAttribute::Policy(value) => {
                has_policy = true;
                let label = match value {
                    0 => Some("drop"),
                    1 => Some("accept"),
                    _ => None,
                };
                push_object_attribute(
                    record,
                    raw_kind,
                    "policy_code",
                    Some(value.to_string()),
                    label.is_some(),
                );
                push_object_attribute(
                    record,
                    raw_kind,
                    "policy",
                    label.map(str::to_owned),
                    label.is_some(),
                );
            }
            ChainAttribute::Use(value) => push_object_attribute(
                record,
                raw_kind,
                "reference_count",
                Some(value.to_string()),
                true,
            ),
            ChainAttribute::Type(value) => {
                let known = matches!(value.as_str(), "filter" | "nat" | "route");
                let (value, complete) = bounded_text(value, MAX_SET_FIELD_CHARS);
                push_object_attribute(
                    record,
                    raw_kind,
                    "chain_type",
                    Some(value),
                    known && complete,
                );
            }
            ChainAttribute::Counter(values) => {
                push_object_attribute(
                    record,
                    raw_kind,
                    "chain_counters",
                    Some("present".into()),
                    true,
                );
                project_chain_counters(record, raw_kind, values);
            }
            ChainAttribute::Flags(flags) => {
                let bits = flags.bits();
                has_flags = true;
                is_base = flags.contains(ChainFlags::Base);
                push_object_attribute(
                    record,
                    raw_kind,
                    "flags",
                    Some(format!("0x{bits:08x}")),
                    bits & !0x7 == 0,
                );
                for (mask, field, label) in [
                    (0x1, "base_chain", "enabled"),
                    (0x2, "hardware_offload", "enabled"),
                    (0x4, "binding", "enabled"),
                ] {
                    if bits & mask != 0 {
                        push_object_attribute(record, raw_kind, field, Some(label.into()), true);
                    }
                }
            }
            ChainAttribute::Id(value) => push_object_attribute(
                record,
                raw_kind,
                "transaction_id",
                Some(value.to_string()),
                true,
            ),
            ChainAttribute::UserData(_) => {
                push_object_attribute(record, raw_kind, "user_data", None, false)
            }
            ChainAttribute::Other(value) if kind == PAD => {
                let padding = nla_payload(value);
                let valid_padding = raw_kind & (NLA_F_NESTED | NLA_F_NET_BYTEORDER) == 0
                    && padding.iter().all(|byte| *byte == 0);
                push_object_attribute(record, raw_kind, "padding", None, valid_padding);
            }
            ChainAttribute::Other(_) => {
                push_object_attribute(record, raw_kind, "unknown_chain_attribute", None, false)
            }
            ChainAttribute::Unspecified => {
                let field = if kind == PAD {
                    "padding"
                } else {
                    "unspecified_chain_attribute"
                };
                push_object_attribute(record, raw_kind, field, None, kind == PAD);
            }
            _ => {
                record.opaque = true;
                push_object_attribute(record, raw_kind, "unknown_chain_attribute", None, false);
            }
        }
        if record.attribute_kinds.len() > MAX_ATTRIBUTE_KINDS_PER_RECORD {
            record.opaque = true;
        }
        if !matches!(
            kind,
            TABLE | HANDLE | NAME | HOOK | POLICY | USE | TYPE | COUNTERS | PAD | FLAGS | ID
        ) {
            record.opaque = true;
        }
    }

    if record.table.is_none() || record.name.is_none() || is_base && !has_hook {
        record.opaque = true;
    }
    if has_policy && !has_hook {
        record.opaque = true;
    }
    if has_flags && has_hook && !is_base {
        record.opaque = true;
    }
}

fn attribute_value_len(attribute: &ChainAttribute) -> usize {
    match attribute {
        ChainAttribute::Hook(values) => values
            .iter()
            .map(|value| value.buffer_len())
            .fold(0, usize::saturating_add),
        ChainAttribute::Counter(values) => values
            .iter()
            .map(|value| value.buffer_len())
            .fold(0, usize::saturating_add),
        _ => 0,
    }
}

fn project_chain_hook(record: &mut FirewallRecord, hooks: &[Hook]) {
    let mut seen = Vec::new();
    let mut has_number = false;
    let mut has_priority = false;
    let mut device_hook = false;
    let mut devices = 0_usize;

    for hook in hooks.iter().take(MAX_CHAIN_HOOK_ATTRIBUTES) {
        let kind = hook.kind() & NLA_TYPE_MASK;
        if seen.contains(&kind) {
            record.opaque = true;
        }
        seen.push(kind);
        match hook {
            Hook::Number(number) => {
                has_number = true;
                let device_family = record.family == "netdev";
                let (value, name, recognized) = chain_hook_number(*number, device_family);
                device_hook |= device_family;
                push_object_attribute(record, kind, "hook_number", Some(value), recognized);
                push_object_attribute(record, kind, "hook_name", Some(name), recognized);
            }
            Hook::Priority(value) => {
                has_priority = true;
                let signed = i32::from_ne_bytes(value.to_ne_bytes());
                push_object_attribute(
                    record,
                    kind,
                    "hook_priority",
                    Some(signed.to_string()),
                    true,
                );
                push_object_attribute(
                    record,
                    kind,
                    "hook_priority_u32",
                    Some(value.to_string()),
                    true,
                );
            }
            Hook::NetDeviceName(name) => {
                devices += 1;
                let (name, complete) = bounded_text(name, MAX_SET_FIELD_CHARS);
                push_object_attribute(record, kind, "hook_device", Some(name), complete);
            }
            Hook::NetDevices(values) => {
                if values.len() > MAX_CHAIN_DEVICES {
                    record.opaque = true;
                }
                for value in values.iter().take(MAX_CHAIN_DEVICES) {
                    devices += 1;
                    if devices > MAX_CHAIN_DEVICES {
                        record.opaque = true;
                        break;
                    }
                    let value_kind = value.kind();
                    if value_kind & NLA_TYPE_MASK != 1
                        || value_kind & (NLA_F_NESTED | NLA_F_NET_BYTEORDER) != 0
                        || value.value_len() > MAX_SET_FIELD_CHARS + 1
                    {
                        push_object_attribute(
                            record,
                            value_kind,
                            "unknown_hook_device_attribute",
                            None,
                            false,
                        );
                        continue;
                    }
                    let name = decode_nla_string(&nla_payload(value));
                    let name = name.map(|name| bounded_text(&name, MAX_SET_FIELD_CHARS));
                    push_object_attribute(
                        record,
                        value_kind,
                        "hook_device",
                        name.as_ref().map(|(name, _)| name.clone()),
                        name.as_ref().is_some_and(|(_, complete)| *complete),
                    );
                }
            }
            Hook::Other(value) => {
                push_object_attribute(record, value.kind(), "unknown_hook_attribute", None, false)
            }
            Hook::Unspecified => push_object_attribute(record, kind, "hook_padding", None, true),
            _ => {
                record.opaque = true;
                push_object_attribute(record, kind, "unknown_hook_attribute", None, false);
            }
        }
    }

    if hooks.len() > MAX_CHAIN_HOOK_ATTRIBUTES
        || !has_number
        || !has_priority
        || device_hook && devices == 0
    {
        record.opaque = true;
    }
    if devices > MAX_CHAIN_DEVICES {
        record.opaque = true;
    }
}

fn chain_hook_number(value: HookNumber, device_family: bool) -> (String, String, bool) {
    let number = match value {
        HookNumber::Inet(value) => u32::from(value),
        HookNumber::Dev(value) => u32::from(value),
        HookNumber::Other(value) => value,
        _ => return ("unknown".into(), "unknown".into(), false),
    };
    let name = if device_family {
        match number {
            0 => "ingress",
            1 => "egress",
            _ => return (number.to_string(), format!("unknown_{number}"), false),
        }
    } else {
        match number {
            0 => "prerouting",
            1 => "input",
            2 => "forward",
            3 => "output",
            4 => "postrouting",
            5 => "ingress",
            _ => return (number.to_string(), format!("unknown_{number}"), false),
        }
    };
    (number.to_string(), name.into(), true)
}

fn project_chain_counters(record: &mut FirewallRecord, kind: u16, values: &[DefaultNla]) {
    let mut seen_bytes = false;
    let mut seen_packets = false;
    for value in values.iter().take(4) {
        let raw_kind = value.kind();
        let attribute = raw_kind & NLA_TYPE_MASK;
        let (field, seen) = match attribute {
            1 => ("chain_bytes", &mut seen_bytes),
            2 => ("chain_packets", &mut seen_packets),
            _ => {
                push_object_attribute(
                    record,
                    raw_kind,
                    "unknown_chain_counter_attribute",
                    None,
                    false,
                );
                continue;
            }
        };
        if *seen || raw_kind & (NLA_F_NESTED | NLA_F_NET_BYTEORDER) != 0 || value.value_len() != 8 {
            record.opaque = true;
            push_object_attribute(record, raw_kind, field, None, false);
            continue;
        }
        *seen = true;
        let bytes = nla_payload(value);
        let Ok(bytes) = <[u8; 8]>::try_from(bytes.as_slice()) else {
            record.opaque = true;
            push_object_attribute(record, raw_kind, field, None, false);
            continue;
        };
        push_object_attribute(
            record,
            raw_kind,
            field,
            Some(u64::from_be_bytes(bytes).to_string()),
            true,
        );
    }
    if values.len() > 4 || !seen_bytes || !seen_packets {
        record.opaque = true;
        push_object_attribute(record, kind, "chain_counter_pair", None, false);
    }
}

fn push_object_attribute(
    record: &mut FirewallRecord,
    kind: u16,
    field: &str,
    value: Option<String>,
    recognized: bool,
) {
    if record.attributes.len() >= MAX_SET_ATTRIBUTES_PER_RECORD {
        record.opaque = true;
        return;
    }
    let (field, field_complete) = bounded_text(field, MAX_SET_FIELD_CHARS);
    let value = value.map(|value| {
        let (value, complete) = bounded_text(&value, 256);
        if !complete {
            record.opaque = true;
        }
        value
    });
    if !field_complete || !recognized {
        record.opaque = true;
    }
    record.attributes.push(FirewallObjectAttribute {
        kind,
        field,
        value,
        recognized,
    });
}

fn project_flowtable(record: &mut FirewallRecord, attributes: &[DefaultNla]) {
    const TABLE: u16 = 1;
    const NAME: u16 = 2;
    const HOOK: u16 = 3;
    const USE: u16 = 4;
    const HANDLE: u16 = 5;
    const PAD: u16 = 6;
    const FLAGS: u16 = 7;

    let mut seen = Vec::new();
    let mut has_hook = false;
    for attribute in attributes {
        let raw_kind = attribute.kind();
        let kind = raw_kind & NLA_TYPE_MASK;
        track_attribute(record, raw_kind);
        if raw_kind & NLA_F_NET_BYTEORDER != 0 && !matches!(kind, HANDLE | USE | FLAGS) {
            record.opaque = true;
        }
        if raw_kind & NLA_F_NESTED != 0 && kind != HOOK {
            record.opaque = true;
        }
        if seen.contains(&kind) {
            record.opaque = true;
        }
        seen.push(kind);
        if attribute.value_len() > MAX_FLOWTABLE_ATTRIBUTE_BYTES {
            record.opaque = true;
            push_object_attribute(
                record,
                raw_kind,
                if kind == HOOK {
                    "hook_decode_error"
                } else {
                    "oversized_flowtable_attribute"
                },
                None,
                false,
            );
            continue;
        }
        let bytes = nla_payload(attribute);
        match kind {
            TABLE | NAME => match decode_nla_string(&bytes) {
                Some(value) if kind == TABLE => {
                    let (value, complete) = bounded_text(&value, MAX_SET_FIELD_CHARS);
                    record.table = Some(value.clone());
                    push_object_attribute(record, raw_kind, "table", Some(value), complete);
                }
                Some(value) => {
                    let (value, complete) = bounded_text(&value, MAX_SET_FIELD_CHARS);
                    record.name = Some(value.clone());
                    push_object_attribute(record, raw_kind, "name", Some(value), complete);
                }
                None => push_object_attribute(
                    record,
                    raw_kind,
                    if kind == TABLE { "table" } else { "name" },
                    None,
                    false,
                ),
            },
            HOOK => {
                has_hook = true;
                push_object_attribute(record, raw_kind, "hook", Some("present".into()), true);
                if raw_kind & NLA_F_NESTED == 0 || project_flowtable_hook(record, &bytes).is_err() {
                    record.opaque = true;
                    push_object_attribute(record, raw_kind, "hook_decode_error", None, false);
                }
            }
            USE => match decode_nla_u32(&bytes) {
                Some(value) => push_object_attribute(
                    record,
                    raw_kind,
                    "reference_count",
                    Some(value.to_string()),
                    true,
                ),
                None => push_object_attribute(record, raw_kind, "reference_count", None, false),
            },
            HANDLE => match decode_nla_u64(&bytes) {
                Some(value) => {
                    record.handle = Some(value.to_string());
                    push_object_attribute(
                        record,
                        raw_kind,
                        "handle",
                        Some(value.to_string()),
                        true,
                    );
                }
                None => push_object_attribute(record, raw_kind, "handle", None, false),
            },
            PAD => {}
            FLAGS => match decode_nla_u32(&bytes) {
                Some(value) => {
                    push_object_attribute(
                        record,
                        raw_kind,
                        "flags",
                        Some(format!("0x{value:08x}")),
                        true,
                    );
                    if value & !0x3 != 0 {
                        record.opaque = true;
                    }
                    if value & 0x1 != 0 {
                        push_object_attribute(
                            record,
                            raw_kind,
                            "hardware_offload",
                            Some("enabled".into()),
                            true,
                        );
                    }
                    if value & 0x2 != 0 {
                        push_object_attribute(
                            record,
                            raw_kind,
                            "flow_counters",
                            Some("enabled".into()),
                            true,
                        );
                    }
                }
                None => push_object_attribute(record, raw_kind, "flags", None, false),
            },
            _ => {
                push_object_attribute(record, raw_kind, "unknown_flowtable_attribute", None, false)
            }
        }
    }
    if record.table.is_none() || record.name.is_none() || !has_hook {
        record.opaque = true;
    }
}

fn project_flowtable_hook(record: &mut FirewallRecord, payload: &[u8]) -> Result<(), ()> {
    const HOOK_NUM: u16 = 1;
    const PRIORITY: u16 = 2;
    const DEVS: u16 = 3;
    let mut seen = Vec::new();
    let mut device_count = 0;
    parse_nested_nlas(payload, |raw_kind, bytes| {
        let kind = raw_kind & NLA_TYPE_MASK;
        if kind == DEVS {
            if raw_kind & NLA_F_NESTED == 0 || raw_kind & NLA_F_NET_BYTEORDER != 0 {
                record.opaque = true;
            }
        } else if raw_kind & (NLA_F_NESTED | NLA_F_NET_BYTEORDER) != 0 {
            record.opaque = true;
        }
        if kind != DEVS && seen.contains(&kind) {
            record.opaque = true;
        }
        seen.push(kind);
        match kind {
            HOOK_NUM => match decode_nla_u32(bytes) {
                Some(value) => push_object_attribute(
                    record,
                    raw_kind,
                    "hook_number",
                    Some(value.to_string()),
                    true,
                ),
                None => push_object_attribute(record, raw_kind, "hook_number", None, false),
            },
            PRIORITY => match decode_nla_u32(bytes) {
                Some(value) => {
                    let signed = i32::from_ne_bytes(value.to_ne_bytes());
                    push_object_attribute(
                        record,
                        raw_kind,
                        "hook_priority",
                        Some(signed.to_string()),
                        true,
                    );
                    push_object_attribute(
                        record,
                        raw_kind,
                        "hook_priority_u32",
                        Some(value.to_string()),
                        true,
                    );
                }
                None => push_object_attribute(record, raw_kind, "hook_priority", None, false),
            },
            DEVS => {
                if raw_kind & NLA_F_NESTED == 0
                    || parse_nested_nlas(bytes, |device_kind, device_bytes| {
                        device_count += 1;
                        if device_count > MAX_FLOWTABLE_DEVICES {
                            record.opaque = true;
                            return;
                        }
                        if device_kind != 1 {
                            push_object_attribute(
                                record,
                                device_kind,
                                "unknown_hook_device_attribute",
                                None,
                                false,
                            );
                            return;
                        }
                        if device_bytes.len() > MAX_SET_FIELD_CHARS + 1 {
                            record.opaque = true;
                            push_object_attribute(
                                record,
                                device_kind,
                                "oversized_hook_device",
                                None,
                                false,
                            );
                            return;
                        }
                        let name = decode_nla_string(device_bytes);
                        let name = name.map(|name| bounded_text(&name, MAX_SET_FIELD_CHARS));
                        push_object_attribute(
                            record,
                            device_kind,
                            "hook_device",
                            name.as_ref().map(|(name, _)| name.clone()),
                            name.as_ref().is_some_and(|(_, complete)| *complete),
                        );
                    })
                    .is_err()
                {
                    push_object_attribute(record, raw_kind, "hook_devices", None, false);
                }
            }
            _ => push_object_attribute(
                record,
                raw_kind,
                "unknown_flowtable_hook_attribute",
                None,
                false,
            ),
        }
    })?;
    if !seen.contains(&HOOK_NUM) || !seen.contains(&PRIORITY) || device_count == 0 {
        record.opaque = true;
    }
    Ok(())
}

fn project_stateful_object(record: &mut FirewallRecord, attributes: &[DefaultNla]) {
    const TABLE: u16 = 1;
    const NAME: u16 = 2;
    const TYPE: u16 = 3;
    const DATA: u16 = 4;
    const USE: u16 = 5;
    const HANDLE: u16 = 6;
    const PAD: u16 = 7;
    const USERDATA: u16 = 8;

    if attributes.len() > MAX_ATTRIBUTE_KINDS_PER_RECORD {
        record.opaque = true;
    }
    let attributes = attributes
        .iter()
        .take(MAX_ATTRIBUTE_KINDS_PER_RECORD)
        .collect::<Vec<_>>();
    let type_attributes: Vec<_> = attributes
        .iter()
        .filter(|attribute| attribute.kind() & NLA_TYPE_MASK == TYPE)
        .collect();
    if type_attributes.len() != 1 {
        record.opaque = true;
    }
    let object_type = type_attributes.first().and_then(|attribute| {
        if attribute.value_len() != 4 {
            None
        } else {
            decode_nla_u32(&nla_payload(attribute))
        }
    });

    let mut seen = Vec::new();
    let mut has_object_data = false;
    for attribute in attributes {
        let raw_kind = attribute.kind();
        let kind = raw_kind & NLA_TYPE_MASK;
        track_attribute(record, raw_kind);
        if seen.contains(&kind) {
            record.opaque = true;
        }
        seen.push(kind);

        let allowed_flags = match kind {
            DATA => NLA_F_NESTED,
            TYPE | USE | HANDLE => NLA_F_NET_BYTEORDER,
            _ => 0,
        };
        if raw_kind & (NLA_F_NESTED | NLA_F_NET_BYTEORDER) & !allowed_flags != 0 {
            record.opaque = true;
        }
        if attribute.value_len() > MAX_STATEFUL_OBJECT_BYTES {
            record.opaque = true;
            push_object_attribute(
                record,
                raw_kind,
                "oversized_stateful_object_attribute",
                None,
                false,
            );
            continue;
        }
        let bytes = nla_payload(attribute);
        match kind {
            TABLE | NAME => match decode_nla_string(&bytes) {
                Some(value) if kind == TABLE => {
                    let (value, complete) = bounded_text(&value, MAX_SET_FIELD_CHARS);
                    record.table = Some(value.clone());
                    push_object_attribute(record, raw_kind, "table", Some(value), complete);
                }
                Some(value) => {
                    let (value, complete) = bounded_text(&value, MAX_SET_FIELD_CHARS);
                    record.name = Some(value.clone());
                    push_object_attribute(record, raw_kind, "name", Some(value), complete);
                }
                None => push_object_attribute(
                    record,
                    raw_kind,
                    if kind == TABLE { "table" } else { "name" },
                    None,
                    false,
                ),
            },
            TYPE => match decode_nla_u32(&bytes) {
                Some(value) => {
                    let (name, supported) = stateful_object_type(value);
                    let known = name.is_some();
                    push_object_attribute(
                        record,
                        raw_kind,
                        "object_type_code",
                        Some(value.to_string()),
                        known,
                    );
                    push_object_attribute(
                        record,
                        raw_kind,
                        "object_type",
                        Some(name.unwrap_or_else(|| format!("unknown_{value}"))),
                        known,
                    );
                    if !supported {
                        record.opaque = true;
                    }
                }
                None => push_object_attribute(record, raw_kind, "object_type_code", None, false),
            },
            DATA => {
                has_object_data = true;
                if raw_kind & NLA_F_NESTED == 0 {
                    record.opaque = true;
                    push_object_attribute(record, raw_kind, "object_data", None, false);
                } else {
                    match object_type {
                        Some(1) => {
                            push_object_attribute(
                                record,
                                raw_kind,
                                "counter_data",
                                Some("present".into()),
                                true,
                            );
                            if project_stateful_counter_data(record, raw_kind, &bytes).is_err() {
                                record.opaque = true;
                                push_object_attribute(
                                    record,
                                    raw_kind,
                                    "counter_data_decode_error",
                                    None,
                                    false,
                                );
                            }
                        }
                        Some(2) => {
                            push_object_attribute(
                                record,
                                raw_kind,
                                "quota_data",
                                Some("present".into()),
                                true,
                            );
                            if project_stateful_quota_data(record, &bytes).is_err() {
                                record.opaque = true;
                                push_object_attribute(
                                    record,
                                    raw_kind,
                                    "quota_data_decode_error",
                                    None,
                                    false,
                                );
                            }
                        }
                        Some(3) => {
                            push_object_attribute(
                                record,
                                raw_kind,
                                "ct_helper_data",
                                Some("present".into()),
                                true,
                            );
                            if project_stateful_ct_helper_data(record, &bytes).is_err() {
                                record.opaque = true;
                                push_object_attribute(
                                    record,
                                    raw_kind,
                                    "ct_helper_data_decode_error",
                                    None,
                                    false,
                                );
                            }
                        }
                        Some(4) => {
                            push_object_attribute(
                                record,
                                raw_kind,
                                "limit_data",
                                Some("present".into()),
                                true,
                            );
                            if project_stateful_limit_data(record, &bytes).is_err() {
                                record.opaque = true;
                                push_object_attribute(
                                    record,
                                    raw_kind,
                                    "limit_data_decode_error",
                                    None,
                                    false,
                                );
                            }
                        }
                        Some(5) => {
                            push_object_attribute(
                                record,
                                raw_kind,
                                "connlimit_data",
                                Some("present".into()),
                                true,
                            );
                            if project_stateful_connlimit_data(record, &bytes).is_err() {
                                record.opaque = true;
                                push_object_attribute(
                                    record,
                                    raw_kind,
                                    "connlimit_data_decode_error",
                                    None,
                                    false,
                                );
                            }
                        }
                        _ => {
                            record.opaque = true;
                            push_object_attribute(
                                record,
                                raw_kind,
                                "unsupported_object_data",
                                None,
                                false,
                            );
                        }
                    }
                }
            }
            USE => match decode_nla_u32(&bytes) {
                Some(value) => push_object_attribute(
                    record,
                    raw_kind,
                    "reference_count",
                    Some(value.to_string()),
                    true,
                ),
                None => push_object_attribute(record, raw_kind, "reference_count", None, false),
            },
            HANDLE => match decode_nla_u64(&bytes) {
                Some(value) => {
                    let value = value.to_string();
                    record.handle = Some(value.clone());
                    push_object_attribute(record, raw_kind, "handle", Some(value), true);
                }
                None => push_object_attribute(record, raw_kind, "handle", None, false),
            },
            PAD => {
                let valid = raw_kind & (NLA_F_NESTED | NLA_F_NET_BYTEORDER) == 0
                    && bytes.iter().all(|byte| *byte == 0);
                push_object_attribute(record, raw_kind, "padding", None, valid);
            }
            USERDATA => push_object_attribute(record, raw_kind, "user_data", None, false),
            _ => push_object_attribute(
                record,
                raw_kind,
                "unknown_stateful_object_attribute",
                None,
                false,
            ),
        }
    }

    if record.table.is_none() || record.name.is_none() || object_type.is_none() || !has_object_data
    {
        record.opaque = true;
    }
}

fn stateful_object_type(value: u32) -> (Option<String>, bool) {
    let known = match value {
        1 => Some("counter"),
        2 => Some("quota"),
        3 => Some("ct_helper"),
        4 => Some("limit"),
        5 => Some("connlimit"),
        6 => Some("tunnel"),
        7 => Some("ct_timeout"),
        8 => Some("secmark"),
        9 => Some("ct_expect"),
        10 => Some("synproxy"),
        _ => None,
    };
    let supported = matches!(value, 1 | 2 | 3 | 4 | 5);
    (known.map(str::to_owned), supported)
}

fn project_stateful_ct_helper_data(record: &mut FirewallRecord, payload: &[u8]) -> Result<(), ()> {
    const NAME: u16 = 1;
    const L3PROTO: u16 = 2;
    const L4PROTO: u16 = 3;
    const MAX_NAME_BYTES: usize = MAX_SET_FIELD_CHARS;

    let mut seen = Vec::new();
    let mut name_seen = false;
    let mut l4_protocol_seen = false;
    let mut count = 0_usize;
    parse_nested_nlas(payload, |raw_kind, value| {
        count += 1;
        if count > MAX_STATEFUL_OBJECT_ATTRIBUTES {
            record.opaque = true;
            return;
        }
        let kind = raw_kind & NLA_TYPE_MASK;
        if seen.contains(&kind) {
            record.opaque = true;
        }
        seen.push(kind);
        let flags = raw_kind & (NLA_F_NESTED | NLA_F_NET_BYTEORDER);
        match kind {
            NAME => {
                if name_seen || flags != 0 {
                    record.opaque = true;
                    push_object_attribute(record, raw_kind, "ct_helper_name", None, false);
                    return;
                }
                name_seen = true;
                match decode_nla_string(value) {
                    Some(name) if name.len() <= MAX_NAME_BYTES => {
                        push_object_attribute(record, raw_kind, "ct_helper_name", Some(name), true)
                    }
                    _ => {
                        record.opaque = true;
                        push_object_attribute(record, raw_kind, "ct_helper_name", None, false);
                    }
                }
            }
            L3PROTO => {
                if flags != NLA_F_NET_BYTEORDER || value.len() != 2 {
                    record.opaque = true;
                    push_object_attribute(record, raw_kind, "ct_helper_l3_protocol", None, false);
                    return;
                }
                let Ok(bytes) = <[u8; 2]>::try_from(value) else {
                    record.opaque = true;
                    push_object_attribute(record, raw_kind, "ct_helper_l3_protocol", None, false);
                    return;
                };
                let protocol = u16::from_be_bytes(bytes);
                let (name, recognized) = match protocol {
                    1 => ("inet".to_owned(), true),
                    2 => ("ipv4".to_owned(), true),
                    10 => ("ipv6".to_owned(), true),
                    value => (format!("unknown_{value}"), false),
                };
                record.opaque |= !recognized;
                push_object_attribute(
                    record,
                    raw_kind,
                    "ct_helper_l3_protocol",
                    Some(format!("{name} ({protocol})")),
                    recognized,
                );
            }
            L4PROTO => {
                if l4_protocol_seen || flags != 0 || value.len() != 1 || value[0] == 0 {
                    record.opaque = true;
                    push_object_attribute(record, raw_kind, "ct_helper_l4_protocol", None, false);
                    return;
                }
                l4_protocol_seen = true;
                let protocol = value[0];
                let label = match protocol {
                    6 => "tcp".to_owned(),
                    17 => "udp".to_owned(),
                    value => format!("protocol_{value}"),
                };
                push_object_attribute(
                    record,
                    raw_kind,
                    "ct_helper_l4_protocol",
                    Some(format!("{label} ({protocol})")),
                    true,
                );
            }
            _ => {
                record.opaque = true;
                push_object_attribute(
                    record,
                    raw_kind,
                    "unknown_ct_helper_object_attribute",
                    None,
                    false,
                );
            }
        }
    })?;
    if count > MAX_STATEFUL_OBJECT_ATTRIBUTES || !name_seen || !l4_protocol_seen {
        record.opaque = true;
        push_object_attribute(record, 0, "ct_helper_fields_incomplete", None, false);
    }
    Ok(())
}

fn project_stateful_connlimit_data(record: &mut FirewallRecord, payload: &[u8]) -> Result<(), ()> {
    const COUNT: u16 = 1;
    const FLAGS: u16 = 2;

    let mut seen = Vec::new();
    let mut count_seen = false;
    let mut count_attributes = 0_usize;
    parse_nested_nlas(payload, |raw_kind, value| {
        count_attributes += 1;
        if count_attributes > MAX_STATEFUL_OBJECT_ATTRIBUTES {
            record.opaque = true;
            return;
        }
        let kind = raw_kind & NLA_TYPE_MASK;
        if seen.contains(&kind) {
            record.opaque = true;
        }
        seen.push(kind);
        let flags_valid = raw_kind & (NLA_F_NESTED | NLA_F_NET_BYTEORDER) == NLA_F_NET_BYTEORDER;
        match kind {
            COUNT => {
                if count_seen || value.len() != 4 || !flags_valid {
                    record.opaque = true;
                    push_object_attribute(record, raw_kind, "connlimit_limit", None, false);
                    return;
                }
                count_seen = true;
                match <[u8; 4]>::try_from(value) {
                    Ok(raw) => push_object_attribute(
                        record,
                        raw_kind,
                        "connlimit_limit",
                        Some(u32::from_be_bytes(raw).to_string()),
                        true,
                    ),
                    Err(_) => {
                        record.opaque = true;
                        push_object_attribute(record, raw_kind, "connlimit_limit", None, false);
                    }
                }
            }
            FLAGS => {
                if value.len() != 4 || !flags_valid {
                    record.opaque = true;
                    push_object_attribute(record, raw_kind, "connlimit_flags", None, false);
                    return;
                }
                let Ok(raw) = <[u8; 4]>::try_from(value) else {
                    record.opaque = true;
                    push_object_attribute(record, raw_kind, "connlimit_flags", None, false);
                    return;
                };
                let flags = u32::from_be_bytes(raw);
                let supported = flags & !0x1 == 0;
                record.opaque |= !supported;
                push_object_attribute(
                    record,
                    raw_kind,
                    "connlimit_flags",
                    Some(format!("0x{flags:08x}")),
                    supported,
                );
                push_object_attribute(
                    record,
                    raw_kind,
                    "connlimit_inverted",
                    Some((flags & 0x1 != 0).to_string()),
                    supported,
                );
            }
            _ => {
                record.opaque = true;
                push_object_attribute(
                    record,
                    raw_kind,
                    "unknown_connlimit_object_attribute",
                    None,
                    false,
                );
            }
        }
    })?;
    if count_attributes > MAX_STATEFUL_OBJECT_ATTRIBUTES || !count_seen {
        record.opaque = true;
        push_object_attribute(record, 0, "connlimit_fields_incomplete", None, false);
    }
    Ok(())
}

fn project_stateful_quota_data(record: &mut FirewallRecord, payload: &[u8]) -> Result<(), ()> {
    const BYTES: u16 = 1;
    const FLAGS: u16 = 2;
    const PAD: u16 = 3;
    const CONSUMED: u16 = 4;

    let mut seen = Vec::new();
    let mut bytes_seen = false;
    let mut flags_seen = false;
    let mut consumed_seen = false;
    let mut count = 0_usize;
    parse_nested_nlas(payload, |raw_kind, value| {
        count += 1;
        if count > MAX_STATEFUL_OBJECT_ATTRIBUTES {
            record.opaque = true;
            return;
        }
        let kind = raw_kind & NLA_TYPE_MASK;
        if seen.contains(&kind) {
            record.opaque = true;
        }
        seen.push(kind);
        if raw_kind & NLA_F_NESTED != 0 {
            record.opaque = true;
        }
        match kind {
            BYTES | CONSUMED => {
                let (field, was_seen) = if kind == BYTES {
                    ("quota_bytes", &mut bytes_seen)
                } else {
                    ("quota_consumed_bytes", &mut consumed_seen)
                };
                if *was_seen || value.len() != 8 {
                    record.opaque = true;
                    push_object_attribute(record, raw_kind, field, None, false);
                    return;
                }
                *was_seen = true;
                match <[u8; 8]>::try_from(value) {
                    Ok(raw) => push_object_attribute(
                        record,
                        raw_kind,
                        field,
                        Some(u64::from_be_bytes(raw).to_string()),
                        true,
                    ),
                    Err(_) => {
                        record.opaque = true;
                        push_object_attribute(record, raw_kind, field, None, false);
                    }
                }
            }
            FLAGS => {
                if flags_seen || value.len() != 4 {
                    record.opaque = true;
                    push_object_attribute(record, raw_kind, "quota_flags", None, false);
                    return;
                }
                flags_seen = true;
                let Ok(raw) = <[u8; 4]>::try_from(value) else {
                    record.opaque = true;
                    push_object_attribute(record, raw_kind, "quota_flags", None, false);
                    return;
                };
                let flags = u32::from_be_bytes(raw);
                let supported = flags & !0x3 == 0;
                record.opaque |= !supported;
                push_object_attribute(
                    record,
                    raw_kind,
                    "quota_flags",
                    Some(format!("0x{flags:08x}")),
                    supported,
                );
                push_object_attribute(
                    record,
                    raw_kind,
                    "quota_inverted",
                    Some((flags & 0x1 != 0).to_string()),
                    supported,
                );
                push_object_attribute(
                    record,
                    raw_kind,
                    "quota_depleted",
                    Some((flags & 0x2 != 0).to_string()),
                    supported,
                );
            }
            PAD => {
                let valid =
                    raw_kind & NLA_F_NET_BYTEORDER == 0 && value.iter().all(|byte| *byte == 0);
                push_object_attribute(record, raw_kind, "quota_padding", None, valid);
                record.opaque |= !valid;
            }
            _ => {
                record.opaque = true;
                push_object_attribute(
                    record,
                    raw_kind,
                    "unknown_quota_object_attribute",
                    None,
                    false,
                );
            }
        }
    })?;
    if count > MAX_STATEFUL_OBJECT_ATTRIBUTES || !bytes_seen || !flags_seen || !consumed_seen {
        record.opaque = true;
        push_object_attribute(record, 0, "quota_fields_incomplete", None, false);
    }
    Ok(())
}

fn project_stateful_limit_data(record: &mut FirewallRecord, payload: &[u8]) -> Result<(), ()> {
    const RATE: u16 = 1;
    const UNIT: u16 = 2;
    const BURST: u16 = 3;
    const TYPE: u16 = 4;
    const FLAGS: u16 = 5;
    const PAD: u16 = 6;

    let mut seen = Vec::new();
    let mut fields = [false; 5];
    let mut count = 0_usize;
    parse_nested_nlas(payload, |raw_kind, value| {
        count += 1;
        if count > MAX_STATEFUL_OBJECT_ATTRIBUTES {
            record.opaque = true;
            return;
        }
        let kind = raw_kind & NLA_TYPE_MASK;
        if seen.contains(&kind) {
            record.opaque = true;
        }
        seen.push(kind);
        if raw_kind & NLA_F_NESTED != 0 {
            record.opaque = true;
        }
        let index = match kind {
            RATE => Some(0),
            UNIT => Some(1),
            BURST => Some(2),
            TYPE => Some(3),
            FLAGS => Some(4),
            _ => None,
        };
        if let Some(index) = index {
            if fields[index] {
                record.opaque = true;
            }
            fields[index] = true;
        }
        match kind {
            RATE | UNIT => {
                let field = if kind == RATE {
                    "limit_rate"
                } else {
                    "limit_unit"
                };
                if value.len() != 8 {
                    record.opaque = true;
                    push_object_attribute(record, raw_kind, field, None, false);
                    return;
                }
                match <[u8; 8]>::try_from(value) {
                    Ok(raw) => {
                        let value = u64::from_be_bytes(raw);
                        if value == 0 {
                            record.opaque = true;
                        }
                        push_object_attribute(
                            record,
                            raw_kind,
                            field,
                            Some(value.to_string()),
                            value != 0,
                        );
                    }
                    Err(_) => {
                        record.opaque = true;
                        push_object_attribute(record, raw_kind, field, None, false);
                    }
                }
            }
            BURST => match decode_nla_u32(value) {
                Some(value) => push_object_attribute(
                    record,
                    raw_kind,
                    "limit_burst",
                    Some(value.to_string()),
                    true,
                ),
                None => {
                    record.opaque = true;
                    push_object_attribute(record, raw_kind, "limit_burst", None, false);
                }
            },
            TYPE => match decode_nla_u32(value) {
                Some(0) => push_object_attribute(
                    record,
                    raw_kind,
                    "limit_type",
                    Some("packets".into()),
                    true,
                ),
                Some(1) => push_object_attribute(
                    record,
                    raw_kind,
                    "limit_type",
                    Some("bytes".into()),
                    true,
                ),
                Some(value) => {
                    record.opaque = true;
                    push_object_attribute(
                        record,
                        raw_kind,
                        "limit_type",
                        Some(format!("unknown_{value}")),
                        false,
                    );
                }
                None => {
                    record.opaque = true;
                    push_object_attribute(record, raw_kind, "limit_type", None, false);
                }
            },
            FLAGS => match decode_nla_u32(value) {
                Some(flags) => {
                    let supported = flags & !0x1 == 0;
                    record.opaque |= !supported;
                    push_object_attribute(
                        record,
                        raw_kind,
                        "limit_flags",
                        Some(format!("0x{flags:08x}")),
                        supported,
                    );
                    push_object_attribute(
                        record,
                        raw_kind,
                        "limit_inverted",
                        Some((flags & 0x1 != 0).to_string()),
                        supported,
                    );
                }
                None => {
                    record.opaque = true;
                    push_object_attribute(record, raw_kind, "limit_flags", None, false);
                }
            },
            PAD => {
                let valid =
                    raw_kind & NLA_F_NET_BYTEORDER == 0 && value.iter().all(|byte| *byte == 0);
                record.opaque |= !valid;
                push_object_attribute(record, raw_kind, "limit_padding", None, valid);
            }
            _ => {
                record.opaque = true;
                push_object_attribute(
                    record,
                    raw_kind,
                    "unknown_limit_object_attribute",
                    None,
                    false,
                );
            }
        }
    })?;
    if count > MAX_STATEFUL_OBJECT_ATTRIBUTES || fields.iter().any(|seen| !seen) {
        record.opaque = true;
        push_object_attribute(record, 0, "limit_fields_incomplete", None, false);
    }
    Ok(())
}

fn project_stateful_counter_data(
    record: &mut FirewallRecord,
    outer_kind: u16,
    payload: &[u8],
) -> Result<(), ()> {
    let mut seen_bytes = false;
    let mut seen_packets = false;
    let mut seen_attributes = Vec::new();
    let mut count = 0_usize;
    parse_nested_nlas(payload, |raw_kind, value| {
        count += 1;
        if count > MAX_STATEFUL_OBJECT_ATTRIBUTES {
            record.opaque = true;
            return;
        }
        let kind = raw_kind & NLA_TYPE_MASK;
        if seen_attributes.contains(&kind) {
            record.opaque = true;
        }
        seen_attributes.push(kind);
        if raw_kind & NLA_F_NESTED != 0 {
            record.opaque = true;
        }
        let (field, seen) = match kind {
            1 => ("object_bytes", &mut seen_bytes),
            2 => ("object_packets", &mut seen_packets),
            3 => {
                let valid =
                    raw_kind & NLA_F_NET_BYTEORDER == 0 && value.iter().all(|byte| *byte == 0);
                push_object_attribute(record, raw_kind, "counter_padding", None, valid);
                return;
            }
            _ => {
                push_object_attribute(
                    record,
                    raw_kind,
                    "unknown_counter_object_attribute",
                    None,
                    false,
                );
                return;
            }
        };
        if *seen || value.len() != 8 {
            record.opaque = true;
            push_object_attribute(record, raw_kind, field, None, false);
            return;
        }
        *seen = true;
        let Ok(bytes) = <[u8; 8]>::try_from(value) else {
            record.opaque = true;
            push_object_attribute(record, raw_kind, field, None, false);
            return;
        };
        push_object_attribute(
            record,
            raw_kind,
            field,
            Some(u64::from_be_bytes(bytes).to_string()),
            true,
        );
    })?;
    if count > MAX_STATEFUL_OBJECT_ATTRIBUTES || !seen_bytes || !seen_packets {
        record.opaque = true;
        push_object_attribute(record, outer_kind, "counter_pair_incomplete", None, false);
    }
    Ok(())
}

fn parse_nested_nlas(mut payload: &[u8], mut visit: impl FnMut(u16, &[u8])) -> Result<(), ()> {
    while !payload.is_empty() {
        if payload.len() < 4 {
            return Err(());
        }
        let length = u16::from_ne_bytes([payload[0], payload[1]]) as usize;
        if length < 4 || length > payload.len() {
            return Err(());
        }
        let kind = u16::from_ne_bytes([payload[2], payload[3]]);
        visit(kind, &payload[4..length]);
        let aligned = length.checked_add(3).ok_or(())? & !3;
        if aligned > payload.len() {
            if length != payload.len() {
                return Err(());
            }
            payload = &[];
        } else {
            payload = &payload[aligned..];
        }
    }
    Ok(())
}

fn nla_payload(attribute: &DefaultNla) -> Vec<u8> {
    let mut bytes = vec![0; attribute.value_len()];
    attribute.emit_value(&mut bytes);
    bytes
}

fn decode_nla_string(bytes: &[u8]) -> Option<String> {
    let (value, terminator) = bytes.split_last()?;
    if *value != 0 || terminator.contains(&0) {
        return None;
    }
    let value = std::str::from_utf8(terminator).ok()?;
    if value.is_empty() || value.chars().any(char::is_control) {
        return None;
    }
    Some(value.to_owned())
}

fn decode_nla_u32(bytes: &[u8]) -> Option<u32> {
    let bytes: [u8; 4] = bytes.try_into().ok()?;
    Some(u32::from_be_bytes(bytes))
}

fn decode_nla_u64(bytes: &[u8]) -> Option<u64> {
    let bytes: [u8; 8] = bytes.try_into().ok()?;
    Some(u64::from_be_bytes(bytes))
}

fn project_set_element(
    attributes: &[SetElementAttribute],
    source_order: u32,
) -> FirewallSetElement {
    let mut result = FirewallSetElement {
        source_order,
        key_hex: None,
        key_len_bytes: None,
        key_end_hex: None,
        key_end_len_bytes: None,
        data_hex: None,
        data_len_bytes: None,
        verdict_code: None,
        verdict_chain: None,
        verdict_chain_id: None,
        verdict_attributes: Vec::new(),
        flags: None,
        timeout_ms: None,
        expiration_ms: None,
        object_reference: None,
        attribute_kinds: Vec::new(),
        opaque: false,
    };
    for attribute in attributes {
        let kind = attribute.kind();
        if result.attribute_kinds.len() >= MAX_SET_ATTRIBUTES_PER_RECORD {
            result.opaque = true;
            break;
        }
        if result.attribute_kinds.contains(&kind) {
            result.opaque = true;
        }
        result.attribute_kinds.push(kind);
        match attribute {
            SetElementAttribute::Key(data) => project_set_data(data, "key", &mut result),
            SetElementAttribute::Data(data) => project_set_data(data, "data", &mut result),
            SetElementAttribute::Flags(flags) => {
                result.flags = Some(flags.bits());
                result.opaque |= flags.bits() & !0x3 != 0;
            }
            SetElementAttribute::Timeout(value) => result.timeout_ms = Some(value.to_string()),
            SetElementAttribute::Expiration(value) => {
                result.expiration_ms = Some(value.to_string())
            }
            SetElementAttribute::ObjectRefrence(value) => {
                let (value, complete) = bounded_text(value, 128);
                result.object_reference = Some(value);
                result.opaque |= !complete;
            }
            SetElementAttribute::KeyEnd(attributes) => {
                let mut recognized_key_end = false;
                for attribute in attributes {
                    if attribute.kind() & NLA_TYPE_MASK != 1
                        || attribute.kind() != 1
                        || recognized_key_end
                    {
                        result.opaque = true;
                        continue;
                    }
                    recognized_key_end = true;
                    let mut bytes = vec![0; attribute.value_len()];
                    attribute.emit_value(&mut bytes);
                    let (hex, complete) = bounded_hex(&bytes, MAX_SET_VALUE_BYTES);
                    result.key_end_hex.get_or_insert(hex);
                    result.key_end_len_bytes.get_or_insert(bytes.len() as u64);
                    result.opaque |= !complete;
                }
                result.opaque |= !recognized_key_end;
            }
            SetElementAttribute::UserData(_)
            | SetElementAttribute::Expression(_)
            | SetElementAttribute::ListExpressions(_)
            | SetElementAttribute::Other(_)
            | SetElementAttribute::Unspecified => result.opaque = true,
            _ => result.opaque = true,
        }
    }
    result
}

fn project_set_data(data: &DataAttribute, field: &str, element: &mut FirewallSetElement) {
    match data {
        DataAttribute::Value(bytes) => {
            let (hex, complete) = bounded_hex(bytes, MAX_SET_VALUE_BYTES);
            match field {
                "key" => {
                    element.key_hex.get_or_insert(hex);
                    element.key_len_bytes.get_or_insert(bytes.len() as u64);
                }
                "data" => {
                    element.data_hex.get_or_insert(hex);
                    element.data_len_bytes.get_or_insert(bytes.len() as u64);
                }
                _ => element.opaque = true,
            }
            element.opaque |= !complete;
        }
        DataAttribute::Verdict(attributes) if field == "data" => {
            for attribute in attributes {
                let (field, value, recognized) = match attribute {
                    VerdictAttribute::Code(code) => {
                        let value = match code {
                            Verdict::Continue => "continue".into(),
                            Verdict::Break => "break".into(),
                            Verdict::Jump => "jump".into(),
                            Verdict::Goto => "goto".into(),
                            Verdict::Return => "return".into(),
                            Verdict::Other(value) => value.to_string(),
                            _ => "unknown_verdict".into(),
                        };
                        element.verdict_code.get_or_insert(value.clone());
                        ("code", Some(value), true)
                    }
                    VerdictAttribute::Chain(value) => {
                        let (value, complete) = bounded_text(value, 128);
                        element.verdict_chain.get_or_insert(value.clone());
                        ("chain", Some(value), complete)
                    }
                    VerdictAttribute::ChainId(value) => {
                        let value = value.to_string();
                        element.verdict_chain_id.get_or_insert(value.clone());
                        ("chain_id", Some(value), true)
                    }
                    VerdictAttribute::Other(_) | VerdictAttribute::Unspecified => {
                        ("unknown", None, false)
                    }
                    _ => ("unknown", None, false),
                };
                if element.verdict_attributes.len() >= MAX_SET_ATTRIBUTES_PER_RECORD {
                    element.opaque = true;
                    break;
                }
                element
                    .verdict_attributes
                    .push(FirewallSetVerdictAttribute {
                        kind: attribute.kind(),
                        field: field.into(),
                        value,
                        recognized,
                    });
                element.opaque |= !recognized;
            }
        }
        DataAttribute::Verdict(_) | DataAttribute::Other(_) | DataAttribute::Unspec => {
            element.opaque = true
        }
        _ => element.opaque = true,
    }
}

fn bounded_hex(bytes: &[u8], maximum: usize) -> (String, bool) {
    use std::fmt::Write as _;
    let mut value = String::with_capacity(2 + maximum * 2);
    value.push_str("0x");
    for byte in bytes.iter().take(maximum) {
        let _ = write!(value, "{byte:02x}");
    }
    (value, bytes.len() <= maximum)
}

fn bounded_text(value: &str, maximum: usize) -> (String, bool) {
    let bounded: String = value.chars().take(maximum).collect();
    let complete = bounded.len() == value.len();
    (bounded, complete)
}

fn bound_set_element_projection(
    mut record: FirewallRecord,
    remaining: &mut usize,
) -> (FirewallRecord, bool) {
    let truncated = record.set_elements.len() > *remaining;
    if truncated {
        record.set_elements.truncate(*remaining);
        record.opaque = true;
    }
    *remaining = remaining.saturating_sub(record.set_elements.len());
    (record, truncated)
}

fn track_attribute(record: &mut FirewallRecord, kind: u16) {
    if record.attribute_kinds.len() >= MAX_ATTRIBUTE_KINDS_PER_RECORD {
        record.opaque = true;
        return;
    }
    if record.attribute_kinds.contains(&kind) {
        record.opaque = true;
    }
    record.attribute_kinds.push(kind);
}

fn project_set_elements(decoded: &DecodedMessage, order: u64) -> Option<FirewallRecord> {
    project_message(decoded, order).map(|(record, _)| record)
}

fn dump_name(dump: InventoryDump) -> &'static str {
    match dump {
        InventoryDump::Tables => "tables",
        InventoryDump::Chains => "chains",
        InventoryDump::Rules => "rules",
        InventoryDump::Sets => "sets_and_maps",
        InventoryDump::Objects => "stateful_objects_and_counters",
        InventoryDump::Flowtables => "flowtables",
    }
}

fn family_name(family: NetfilterProtoFamily) -> String {
    match family {
        NetfilterProtoFamily::Unspec => "unspec",
        NetfilterProtoFamily::Inet => "inet",
        NetfilterProtoFamily::IPv4 => "ipv4",
        NetfilterProtoFamily::ARP => "arp",
        NetfilterProtoFamily::NetDev => "netdev",
        NetfilterProtoFamily::Bridge => "bridge",
        NetfilterProtoFamily::IPv6 => "ipv6",
        NetfilterProtoFamily::DECNet => "decnet",
        NetfilterProtoFamily::Other(value) => return format!("unknown_{value}"),
        _ => "unknown",
    }
    .into()
}

fn io_error_code(error: &io::Error) -> String {
    match error.raw_os_error() {
        Some(code) if code == libc::EPERM || code == libc::EACCES => "permission_denied".into(),
        Some(code) if code == libc::EOPNOTSUPP || code == libc::ENOTSUP => {
            "unsupported_kernel_operation".into()
        }
        Some(libc::ENOBUFS) => "netlink_enobufs".into(),
        _ if error.kind() == io::ErrorKind::PermissionDenied => "permission_denied".into(),
        _ => "netlink_unavailable".into(),
    }
}

fn dump_error_code(error: &lsg_netfilter::DumpDecodeError) -> String {
    match error {
        lsg_netfilter::DumpDecodeError::KernelError(code) if *code == -libc::EPERM => {
            "permission_denied".into()
        }
        lsg_netfilter::DumpDecodeError::KernelError(code) if *code == -libc::EACCES => {
            "permission_denied".into()
        }
        lsg_netfilter::DumpDecodeError::KernelError(code)
            if *code == -libc::EOPNOTSUPP || *code == -libc::ENOTSUP || *code == -libc::EINVAL =>
        {
            "unsupported_kernel_operation".into()
        }
        lsg_netfilter::DumpDecodeError::Interrupted => "dump_interrupted".into(),
        lsg_netfilter::DumpDecodeError::SequenceMismatch { .. } => "sequence_mismatch".into(),
        _ => "netlink_decode_error".into(),
    }
}

fn failure_state(code: &str) -> FirewallDataState {
    match code {
        "permission_denied" => FirewallDataState::PermissionDenied,
        "unsupported_kernel_operation" => FirewallDataState::Unsupported,
        "netlink_timeout" => FirewallDataState::Timeout,
        _ => FirewallDataState::Unavailable,
    }
}

fn merge_failure_state(current: &FirewallDataState, code: &str) -> FirewallDataState {
    if *current == FirewallDataState::Complete {
        failure_state(code)
    } else {
        FirewallDataState::Partial
    }
}

fn mark_capture_incomplete(snapshot_id: &str) {
    raw_store()
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .mark_incomplete(snapshot_id);
}

fn raw_store() -> &'static Mutex<RawCaptureStore> {
    RAW_CAPTURES.get_or_init(|| Mutex::new(RawCaptureStore::default()))
}

fn now_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;
    use netlink_packet_core::DefaultNla;
    use netlink_packet_core::NetlinkMessage;
    use netlink_packet_netfilter::{
        NetfilterHeader,
        nftables::{
            ChainMessage, DevHookNumber, Hook, HookNumber, InetHookNumber, SetElementFlags,
            SetElementMessage, SetFlags, SetMessage,
        },
    };

    fn decoded_nft(message: NfTablesMessage) -> DecodedMessage {
        decoded_nft_family(message, NetfilterProtoFamily::Inet)
    }

    fn decoded_nft_family(
        message: NfTablesMessage,
        family: NetfilterProtoFamily,
    ) -> DecodedMessage {
        let payload = netlink_packet_netfilter::NetfilterMessage::new(
            NetfilterHeader::new(family, 0, 0),
            NetfilterMessageInner::NfTables(message),
        );
        let mut frame = NetlinkMessage::from(payload);
        frame.header.flags = 0x2; // NLM_F_MULTI
        frame.header.sequence_number = 1;
        frame.finalize();
        let mut datagram = vec![0; frame.buffer_len()];
        frame.serialize(&mut datagram);
        datagram.extend_from_slice(&20_u32.to_ne_bytes());
        datagram.extend_from_slice(&3_u16.to_ne_bytes()); // NLMSG_DONE
        datagram.extend_from_slice(&0_u16.to_ne_bytes());
        datagram.extend_from_slice(&1_u32.to_ne_bytes());
        datagram.extend_from_slice(&0_u32.to_ne_bytes());
        datagram.extend_from_slice(&0_i32.to_ne_bytes());
        let mut snapshot = decode_dump_datagram(&datagram, 1).unwrap();
        assert!(snapshot.done);
        assert_eq!(snapshot.messages.len(), 1);
        snapshot.messages.remove(0)
    }

    fn encoded_nla(kind: u16, value: &[u8]) -> Vec<u8> {
        let length = 4 + value.len();
        let mut bytes = Vec::with_capacity((length + 3) & !3);
        bytes.extend_from_slice(&(length as u16).to_ne_bytes());
        bytes.extend_from_slice(&kind.to_ne_bytes());
        bytes.extend_from_slice(value);
        bytes.resize((length + 3) & !3, 0);
        bytes
    }

    fn device_list(names: &[&str]) -> Vec<u8> {
        let mut payload = Vec::new();
        for name in names {
            let mut value = name.as_bytes().to_vec();
            value.push(0);
            payload.extend(encoded_nla(1, &value));
        }
        payload
    }

    fn flowtable_fixture(devices: &[&str]) -> Vec<DefaultNla> {
        let mut hook = Vec::new();
        hook.extend(encoded_nla(1, &0_u32.to_be_bytes()));
        hook.extend(encoded_nla(2, &(-50_i32 as u32).to_be_bytes()));
        hook.extend(encoded_nla(3 | NLA_F_NESTED, &device_list(devices)));
        vec![
            DefaultNla::new(1, b"filter\0".to_vec()),
            DefaultNla::new(2, b"fastpath\0".to_vec()),
            DefaultNla::new(3 | NLA_F_NESTED, hook),
            DefaultNla::new(4, 0x0102_0304_u32.to_be_bytes().to_vec()),
            DefaultNla::new(5, 0x0102_0304_0506_0708_u64.to_be_bytes().to_vec()),
            DefaultNla::new(7, 3_u32.to_be_bytes().to_vec()),
        ]
    }

    fn chain_fixture() -> ChainMessage {
        ChainMessage {
            attributes: vec![
                ChainAttribute::Table("filter".into()),
                ChainAttribute::Name("input".into()),
                ChainAttribute::Handle(u64::MAX),
                ChainAttribute::Type("filter".into()),
                ChainAttribute::Flags(ChainFlags::from_bits_retain(0x3)),
                ChainAttribute::Hook(vec![
                    Hook::Number(HookNumber::Inet(InetHookNumber::PreRouting)),
                    Hook::Priority((-50_i32) as u32),
                    Hook::NetDevices(vec![
                        DefaultNla::new(1, b"wan-fixture\0".to_vec()),
                        DefaultNla::new(1, b"lan-fixture\0".to_vec()),
                    ]),
                ]),
                ChainAttribute::Policy(1),
                ChainAttribute::Counter(vec![
                    DefaultNla::new(1, u64::MAX.to_be_bytes().to_vec()),
                    DefaultNla::new(2, 4_294_967_297_u64.to_be_bytes().to_vec()),
                ]),
            ],
        }
    }

    fn stateful_counter_fixture() -> Vec<DefaultNla> {
        let mut data = Vec::new();
        data.extend(encoded_nla(1, &0x0102_0304_0506_0708_u64.to_be_bytes()));
        data.extend(encoded_nla(2, &4_294_967_297_u64.to_be_bytes()));
        data.extend(encoded_nla(3, &[]));
        vec![
            DefaultNla::new(1, b"filter\0".to_vec()),
            DefaultNla::new(2, b"global_meter\0".to_vec()),
            DefaultNla::new(4 | NLA_F_NESTED, data),
            DefaultNla::new(5, 0x0102_0304_u32.to_be_bytes().to_vec()),
            DefaultNla::new(6, 0x1112_1314_1516_1718_u64.to_be_bytes().to_vec()),
            DefaultNla::new(3, 1_u32.to_be_bytes().to_vec()),
        ]
    }

    fn stateful_object_fixture(object_type: u32, data: Vec<u8>, name: &[u8]) -> Vec<DefaultNla> {
        vec![
            DefaultNla::new(1, b"filter\0".to_vec()),
            DefaultNla::new(2, [name, b"\0"].concat()),
            DefaultNla::new(4 | NLA_F_NESTED, data),
            DefaultNla::new(5, 7_u32.to_be_bytes().to_vec()),
            DefaultNla::new(6, 0x1112_1314_1516_1718_u64.to_be_bytes().to_vec()),
            DefaultNla::new(3, object_type.to_be_bytes().to_vec()),
        ]
    }

    fn stateful_quota_fixture() -> Vec<DefaultNla> {
        let mut data = Vec::new();
        data.extend(encoded_nla(1, &0x0102_0304_0506_0708_u64.to_be_bytes()));
        data.extend(encoded_nla(2, &1_u32.to_be_bytes()));
        data.extend(encoded_nla(3, &[]));
        data.extend(encoded_nla(4, &4_294_967_297_u64.to_be_bytes()));
        stateful_object_fixture(2, data, b"quota_limit")
    }

    fn stateful_limit_fixture() -> Vec<DefaultNla> {
        let mut data = Vec::new();
        data.extend(encoded_nla(1, &0x0102_0304_0506_0708_u64.to_be_bytes()));
        data.extend(encoded_nla(2, &60_u64.to_be_bytes()));
        data.extend(encoded_nla(3, &0x0102_0304_u32.to_be_bytes()));
        data.extend(encoded_nla(4, &1_u32.to_be_bytes()));
        data.extend(encoded_nla(5, &1_u32.to_be_bytes()));
        data.extend(encoded_nla(6, &[]));
        stateful_object_fixture(4, data, b"packet_limit")
    }

    fn stateful_connlimit_fixture() -> Vec<DefaultNla> {
        let mut data = Vec::new();
        data.extend(encoded_nla(
            1 | NLA_F_NET_BYTEORDER,
            &0x0102_0304_u32.to_be_bytes(),
        ));
        data.extend(encoded_nla(2 | NLA_F_NET_BYTEORDER, &1_u32.to_be_bytes()));
        stateful_object_fixture(5, data, b"connection_cap")
    }

    fn stateful_ct_helper_fixture() -> Vec<DefaultNla> {
        let mut data = Vec::new();
        data.extend(encoded_nla(1, b"ftp\0"));
        data.extend(encoded_nla(2 | NLA_F_NET_BYTEORDER, &10_u16.to_be_bytes()));
        data.extend(encoded_nla(3, &[6]));
        stateful_object_fixture(3, data, b"ftp_helper")
    }

    #[test]
    fn stateful_counter_object_keeps_big_endian_wide_values_and_order() {
        let decoded = decoded_nft(NfTablesMessage::NewObject(stateful_counter_fixture()));
        let (record, _) = project_message(&decoded, 1).unwrap();
        assert_eq!(record.kind, "stateful_object");
        assert_eq!(record.table.as_deref(), Some("filter"));
        assert_eq!(record.name.as_deref(), Some("global_meter"));
        assert_eq!(record.handle.as_deref(), Some("1230066625199609624"));
        for (field, expected) in [
            ("object_type", "counter"),
            ("object_bytes", "72623859790382856"),
            ("object_packets", "4294967297"),
            ("reference_count", "16909060"),
        ] {
            assert!(
                record.attributes.iter().any(|attribute| {
                    attribute.field == field && attribute.value.as_deref() == Some(expected)
                }),
                "missing {field}={expected}: {record:?}"
            );
        }
        let field_order: Vec<_> = record
            .attributes
            .iter()
            .map(|attribute| attribute.field.as_str())
            .collect();
        let data_index = field_order
            .iter()
            .position(|field| *field == "counter_data")
            .unwrap();
        let type_index = field_order
            .iter()
            .position(|field| *field == "object_type")
            .unwrap();
        assert!(data_index < type_index);
        assert!(!record.opaque, "{record:?}");

        let mut statuses = Vec::new();
        let mut records = Vec::new();
        let mut sets = Vec::new();
        let mut element_budget = MAX_SET_ELEMENTS_PER_SNAPSHOT;
        collect_dump(
            &mut statuses,
            &mut records,
            &mut sets,
            &mut element_budget,
            "stateful_objects_and_counters",
            Ok(vec![decoded]),
        );
        assert_eq!(statuses[0].state, FirewallDataState::Complete);
        assert_eq!(statuses[0].record_count, 1);
    }

    #[test]
    fn stateful_counter_unknown_duplicate_and_malformed_values_remain_partial() {
        let mut unknown = stateful_counter_fixture();
        unknown.push(DefaultNla::new(99, vec![7]));
        let decoded = decoded_nft(NfTablesMessage::NewObject(unknown));
        let (record, _) = project_message(&decoded, 2).unwrap();
        assert!(record.opaque);
        assert!(record.attributes.iter().any(|attribute| {
            attribute.field == "unknown_stateful_object_attribute" && !attribute.recognized
        }));

        let mut duplicate_data = Vec::new();
        duplicate_data.extend(encoded_nla(1, &1_u64.to_be_bytes()));
        duplicate_data.extend(encoded_nla(1, &2_u64.to_be_bytes()));
        duplicate_data.extend(encoded_nla(2, &3_u64.to_be_bytes()));
        let mut duplicate = stateful_counter_fixture();
        duplicate[2] = DefaultNla::new(4 | NLA_F_NESTED, duplicate_data);
        let decoded = decoded_nft(NfTablesMessage::NewObject(duplicate));
        let (record, _) = project_message(&decoded, 3).unwrap();
        assert!(record.opaque, "duplicate nested counter must be partial");

        let mut malformed = stateful_counter_fixture();
        malformed[2] = DefaultNla::new(4 | NLA_F_NESTED, vec![3, 0, 1, 0]);
        let decoded = decoded_nft(NfTablesMessage::NewObject(malformed));
        let (record, _) = project_message(&decoded, 4).unwrap();
        assert!(record.opaque);
        assert!(record.attributes.iter().any(|attribute| {
            attribute.field == "counter_data_decode_error" && !attribute.recognized
        }));

        let mut unsupported = stateful_counter_fixture();
        unsupported[5] = DefaultNla::new(3, 3_u32.to_be_bytes().to_vec());
        let decoded = decoded_nft(NfTablesMessage::NewObject(unsupported));
        let (record, _) = project_message(&decoded, 5).unwrap();
        assert!(record.opaque, "unsupported known object types stay opaque");
        assert!(
            !record
                .attributes
                .iter()
                .any(|attribute| attribute.field == "object_bytes")
        );
        assert!(record.attributes.iter().any(|attribute| {
            attribute.field == "object_type" && attribute.value.as_deref() == Some("ct_helper")
        }));
    }

    #[test]
    fn stateful_quota_and_limit_objects_keep_wide_network_order_values() {
        let quota = decoded_nft(NfTablesMessage::NewObject(stateful_quota_fixture()));
        let (quota_record, _) = project_message(&quota, 1).unwrap();
        assert_eq!(quota_record.name.as_deref(), Some("quota_limit"));
        for (field, expected) in [
            ("object_type", "quota"),
            ("quota_bytes", "72623859790382856"),
            ("quota_consumed_bytes", "4294967297"),
            ("quota_flags", "0x00000001"),
            ("quota_inverted", "true"),
            ("quota_depleted", "false"),
        ] {
            assert!(
                quota_record.attributes.iter().any(|attribute| {
                    attribute.field == field && attribute.value.as_deref() == Some(expected)
                }),
                "missing {field}={expected}: {quota_record:?}"
            );
        }
        assert!(!quota_record.opaque, "{quota_record:?}");

        let limit = decoded_nft(NfTablesMessage::NewObject(stateful_limit_fixture()));
        let (limit_record, _) = project_message(&limit, 2).unwrap();
        assert_eq!(limit_record.name.as_deref(), Some("packet_limit"));
        for (field, expected) in [
            ("object_type", "limit"),
            ("limit_rate", "72623859790382856"),
            ("limit_unit", "60"),
            ("limit_burst", "16909060"),
            ("limit_type", "bytes"),
            ("limit_flags", "0x00000001"),
            ("limit_inverted", "true"),
        ] {
            assert!(
                limit_record.attributes.iter().any(|attribute| {
                    attribute.field == field && attribute.value.as_deref() == Some(expected)
                }),
                "missing {field}={expected}: {limit_record:?}"
            );
        }
        assert!(!limit_record.opaque, "{limit_record:?}");

        let connlimit = decoded_nft(NfTablesMessage::NewObject(stateful_connlimit_fixture()));
        let (connlimit_record, _) = project_message(&connlimit, 3).unwrap();
        assert_eq!(connlimit_record.name.as_deref(), Some("connection_cap"));
        for (field, expected) in [
            ("object_type", "connlimit"),
            ("connlimit_limit", "16909060"),
            ("connlimit_flags", "0x00000001"),
            ("connlimit_inverted", "true"),
        ] {
            assert!(
                connlimit_record.attributes.iter().any(|attribute| {
                    attribute.field == field && attribute.value.as_deref() == Some(expected)
                }),
                "missing {field}={expected}: {connlimit_record:?}"
            );
        }
        assert!(!connlimit_record.opaque, "{connlimit_record:?}");

        let helper = decoded_nft(NfTablesMessage::NewObject(stateful_ct_helper_fixture()));
        let (helper_record, _) = project_message(&helper, 4).unwrap();
        assert_eq!(helper_record.name.as_deref(), Some("ftp_helper"));
        for (field, expected) in [
            ("object_type", "ct_helper"),
            ("ct_helper_name", "ftp"),
            ("ct_helper_l3_protocol", "ipv6 (10)"),
            ("ct_helper_l4_protocol", "tcp (6)"),
        ] {
            assert!(
                helper_record.attributes.iter().any(|attribute| {
                    attribute.field == field && attribute.value.as_deref() == Some(expected)
                }),
                "missing {field}={expected}: {helper_record:?}"
            );
        }
        assert!(!helper_record.opaque, "{helper_record:?}");

        let mut statuses = Vec::new();
        let mut records = Vec::new();
        let mut sets = Vec::new();
        let mut element_budget = MAX_SET_ELEMENTS_PER_SNAPSHOT;
        collect_dump(
            &mut statuses,
            &mut records,
            &mut sets,
            &mut element_budget,
            "stateful_objects_and_counters",
            Ok(vec![quota, limit, connlimit, helper]),
        );
        assert_eq!(statuses[0].state, FirewallDataState::Complete);
        assert_eq!(statuses[0].record_count, 4);
    }

    #[test]
    fn stateful_ct_helper_preserves_missing_optional_l3_protocol() {
        let mut data = Vec::new();
        data.extend(encoded_nla(1, b"custom_helper\0"));
        data.extend(encoded_nla(3, &[17]));
        let decoded = decoded_nft(NfTablesMessage::NewObject(stateful_object_fixture(
            3,
            data,
            b"optional_l3_helper",
        )));
        let (record, _) = project_message(&decoded, 1).unwrap();
        assert!(!record.opaque, "{record:?}");
        assert!(record.attributes.iter().any(|attribute| {
            attribute.field == "ct_helper_l4_protocol"
                && attribute.value.as_deref() == Some("udp (17)")
        }));
        assert!(
            !record
                .attributes
                .iter()
                .any(|attribute| attribute.field == "ct_helper_l3_protocol")
        );
    }

    #[test]
    fn stateful_ct_helper_unknown_duplicate_malformed_and_missing_required_values_stay_partial() {
        let mut unknown_data = nla_payload(&stateful_ct_helper_fixture()[2]);
        unknown_data.extend(encoded_nla(99, &[7]));
        let decoded = decoded_nft(NfTablesMessage::NewObject(stateful_object_fixture(
            3,
            unknown_data,
            b"unknown_helper_field",
        )));
        let (record, _) = project_message(&decoded, 1).unwrap();
        assert!(record.opaque);
        assert!(record.attributes.iter().any(|attribute| {
            attribute.field == "unknown_ct_helper_object_attribute" && !attribute.recognized
        }));

        let mut duplicate_data = nla_payload(&stateful_ct_helper_fixture()[2]);
        duplicate_data.extend(encoded_nla(1, b"second\0"));
        let decoded = decoded_nft(NfTablesMessage::NewObject(stateful_object_fixture(
            3,
            duplicate_data,
            b"duplicate_helper_name",
        )));
        let (record, _) = project_message(&decoded, 2).unwrap();
        assert!(record.opaque, "duplicate helper name remains partial");

        let malformed = decoded_nft(NfTablesMessage::NewObject(stateful_object_fixture(
            3,
            vec![3, 0, 1, 0],
            b"malformed_helper",
        )));
        let (record, _) = project_message(&malformed, 3).unwrap();
        assert!(record.opaque);
        assert!(record.attributes.iter().any(|attribute| {
            attribute.field == "ct_helper_data_decode_error" && !attribute.recognized
        }));

        let mut missing_l4 = Vec::new();
        missing_l4.extend(encoded_nla(1, b"helper_without_l4\0"));
        let decoded = decoded_nft(NfTablesMessage::NewObject(stateful_object_fixture(
            3,
            missing_l4,
            b"missing_l4",
        )));
        let (record, _) = project_message(&decoded, 4).unwrap();
        assert!(
            record.opaque,
            "required L4 protocol cannot silently disappear"
        );

        let mut wrong_l3_byte_order = Vec::new();
        wrong_l3_byte_order.extend(encoded_nla(1, b"helper_bad_l3\0"));
        wrong_l3_byte_order.extend(encoded_nla(2, &10_u16.to_be_bytes()));
        wrong_l3_byte_order.extend(encoded_nla(3, &[6]));
        let decoded = decoded_nft(NfTablesMessage::NewObject(stateful_object_fixture(
            3,
            wrong_l3_byte_order,
            b"bad_l3_byte_order",
        )));
        let (record, _) = project_message(&decoded, 5).unwrap();
        assert!(
            record.opaque,
            "L3 protocol without network-order marker is partial"
        );
    }

    #[test]
    fn stateful_connlimit_allows_omitted_optional_flags_without_fabricating_data() {
        let mut data = Vec::new();
        data.extend(encoded_nla(1 | NLA_F_NET_BYTEORDER, &17_u32.to_be_bytes()));
        let decoded = decoded_nft(NfTablesMessage::NewObject(stateful_object_fixture(
            5,
            data,
            b"default_connlimit",
        )));
        let (record, _) = project_message(&decoded, 1).unwrap();
        assert!(!record.opaque, "{record:?}");
        assert!(record.attributes.iter().any(|attribute| {
            attribute.field == "connlimit_limit" && attribute.value.as_deref() == Some("17")
        }));
        assert!(
            !record
                .attributes
                .iter()
                .any(|attribute| attribute.field == "connlimit_flags")
        );
        assert!(
            !record
                .attributes
                .iter()
                .any(|attribute| attribute.field == "connlimit_inverted")
        );
    }

    #[test]
    fn stateful_connlimit_unknown_duplicate_and_malformed_values_stay_partial() {
        let mut unknown_data = nla_payload(&stateful_connlimit_fixture()[2]);
        unknown_data.extend(encoded_nla(99, &[1, 2, 3]));
        let decoded = decoded_nft(NfTablesMessage::NewObject(stateful_object_fixture(
            5,
            unknown_data,
            b"unknown_connlimit",
        )));
        let (record, _) = project_message(&decoded, 1).unwrap();
        assert!(record.opaque);
        assert!(record.attributes.iter().any(|attribute| {
            attribute.field == "unknown_connlimit_object_attribute" && !attribute.recognized
        }));

        let mut duplicate_data = Vec::new();
        duplicate_data.extend(encoded_nla(1 | NLA_F_NET_BYTEORDER, &17_u32.to_be_bytes()));
        duplicate_data.extend(encoded_nla(1 | NLA_F_NET_BYTEORDER, &18_u32.to_be_bytes()));
        let decoded = decoded_nft(NfTablesMessage::NewObject(stateful_object_fixture(
            5,
            duplicate_data,
            b"duplicate_connlimit",
        )));
        let (record, _) = project_message(&decoded, 2).unwrap();
        assert!(record.opaque, "duplicate count must not be complete");

        let malformed = decoded_nft(NfTablesMessage::NewObject(stateful_object_fixture(
            5,
            vec![3, 0, 1, 0],
            b"malformed_connlimit",
        )));
        let (record, _) = project_message(&malformed, 3).unwrap();
        assert!(record.opaque);
        assert!(record.attributes.iter().any(|attribute| {
            attribute.field == "connlimit_data_decode_error" && !attribute.recognized
        }));

        let mut unsupported_flags_data = Vec::new();
        unsupported_flags_data.extend(encoded_nla(1 | NLA_F_NET_BYTEORDER, &17_u32.to_be_bytes()));
        unsupported_flags_data.extend(encoded_nla(2 | NLA_F_NET_BYTEORDER, &2_u32.to_be_bytes()));
        let decoded = decoded_nft(NfTablesMessage::NewObject(stateful_object_fixture(
            5,
            unsupported_flags_data,
            b"unsupported_connlimit_flags",
        )));
        let (record, _) = project_message(&decoded, 4).unwrap();
        assert!(record.opaque, "unknown kernel flags stay partial");
        assert!(record.attributes.iter().any(|attribute| {
            attribute.field == "connlimit_flags"
                && attribute.value.as_deref() == Some("0x00000002")
                && !attribute.recognized
        }));

        let missing_count = decoded_nft(NfTablesMessage::NewObject(stateful_object_fixture(
            5,
            Vec::new(),
            b"missing_connlimit_count",
        )));
        let (record, _) = project_message(&missing_count, 5).unwrap();
        assert!(record.opaque, "required count cannot silently disappear");

        let mut wrong_byte_order_data = Vec::new();
        wrong_byte_order_data.extend(encoded_nla(1, &17_u32.to_be_bytes()));
        let decoded = decoded_nft(NfTablesMessage::NewObject(stateful_object_fixture(
            5,
            wrong_byte_order_data,
            b"missing_network_order_flag",
        )));
        let (record, _) = project_message(&decoded, 6).unwrap();
        assert!(
            record.opaque,
            "count without NLA_F_NET_BYTEORDER is partial"
        );
        assert!(
            record
                .attributes
                .iter()
                .any(|attribute| { attribute.field == "connlimit_limit" && !attribute.recognized })
        );
    }

    #[test]
    fn stateful_quota_and_limit_unknown_duplicate_and_malformed_values_stay_partial() {
        let mut unknown_quota_data = nla_payload(&stateful_quota_fixture()[2]);
        unknown_quota_data.extend(encoded_nla(99, &[1, 2, 3]));
        let unknown_quota = decoded_nft(NfTablesMessage::NewObject(stateful_object_fixture(
            2,
            unknown_quota_data,
            b"unknown_quota",
        )));
        let (record, _) = project_message(&unknown_quota, 1).unwrap();
        assert!(record.opaque);
        assert!(record.attributes.iter().any(|attribute| {
            attribute.field == "unknown_quota_object_attribute" && !attribute.recognized
        }));

        let mut duplicate_limit_data = nla_payload(&stateful_limit_fixture()[2]);
        duplicate_limit_data.extend(encoded_nla(1, &2_u64.to_be_bytes()));
        let duplicate_limit = decoded_nft(NfTablesMessage::NewObject(stateful_object_fixture(
            4,
            duplicate_limit_data,
            b"duplicate_limit",
        )));
        let (record, _) = project_message(&duplicate_limit, 2).unwrap();
        assert!(record.opaque, "duplicate limit rate remains partial");

        let malformed_quota_data = vec![3, 0, 1, 0];
        let malformed_quota = decoded_nft(NfTablesMessage::NewObject(stateful_object_fixture(
            2,
            malformed_quota_data,
            b"malformed_quota",
        )));
        let (record, _) = project_message(&malformed_quota, 3).unwrap();
        assert!(record.opaque);
        assert!(record.attributes.iter().any(|attribute| {
            attribute.field == "quota_data_decode_error" && !attribute.recognized
        }));

        let mut unknown_limit_data = nla_payload(&stateful_limit_fixture()[2]);
        unknown_limit_data.extend(encoded_nla(4, &99_u32.to_be_bytes()));
        let unknown_limit = decoded_nft(NfTablesMessage::NewObject(stateful_object_fixture(
            4,
            unknown_limit_data,
            b"unknown_limit",
        )));
        let (record, _) = project_message(&unknown_limit, 4).unwrap();
        assert!(record.opaque, "unknown limit type remains partial");
        assert!(record.attributes.iter().any(|attribute| {
            attribute.field == "limit_type" && attribute.value.as_deref() == Some("unknown_99")
        }));
    }

    #[test]
    fn stateful_object_user_data_is_never_projected_and_oversized_data_is_bounded() {
        let mut with_user_data = stateful_counter_fixture();
        with_user_data.push(DefaultNla::new(8, b"do-not-expose".to_vec()));
        let decoded = decoded_nft(NfTablesMessage::NewObject(with_user_data));
        let (record, _) = project_message(&decoded, 6).unwrap();
        assert!(record.opaque);
        assert!(record.attributes.iter().any(|attribute| {
            attribute.field == "user_data" && attribute.value.is_none() && !attribute.recognized
        }));
        assert!(!format!("{record:?}").contains("do-not-expose"));

        let mut oversized = stateful_counter_fixture();
        oversized[2] = DefaultNla::new(4 | NLA_F_NESTED, vec![0; MAX_STATEFUL_OBJECT_BYTES + 1]);
        let decoded = decoded_nft(NfTablesMessage::NewObject(oversized));
        let (record, _) = project_message(&decoded, 7).unwrap();
        assert!(record.opaque);
        assert!(record.attributes.iter().any(|attribute| {
            attribute.field == "oversized_stateful_object_attribute" && !attribute.recognized
        }));

        let mut long_name = stateful_counter_fixture();
        let mut value = vec![b'x'; MAX_SET_FIELD_CHARS + 1];
        value.push(0);
        long_name[1] = DefaultNla::new(2, value);
        let decoded = decoded_nft(NfTablesMessage::NewObject(long_name));
        let (record, _) = project_message(&decoded, 8).unwrap();
        assert!(record.opaque, "truncated object names cannot be complete");
        assert_eq!(
            record.name.as_deref().map(str::len),
            Some(MAX_SET_FIELD_CHARS)
        );
    }

    #[test]
    fn chain_projection_keeps_base_hook_policy_devices_and_wide_counters() {
        let decoded = decoded_nft(NfTablesMessage::NewChain(chain_fixture()));
        let (record, _) = project_message(&decoded, 9).unwrap();

        assert_eq!(record.kind, "chain");
        assert_eq!(record.table.as_deref(), Some("filter"));
        assert_eq!(record.name.as_deref(), Some("input"));
        assert_eq!(record.handle.as_deref(), Some("18446744073709551615"));
        for (field, expected) in [
            ("chain_type", "filter"),
            ("base_chain", "enabled"),
            ("hook_name", "prerouting"),
            ("hook_number", "0"),
            ("hook_priority", "-50"),
            ("policy", "accept"),
            ("chain_bytes", "18446744073709551615"),
            ("chain_packets", "4294967297"),
        ] {
            assert!(
                record.attributes.iter().any(|attribute| {
                    attribute.field == field && attribute.value.as_deref() == Some(expected)
                }),
                "missing {field}={expected}: {record:?}"
            );
        }
        let devices: Vec<_> = record
            .attributes
            .iter()
            .filter(|attribute| attribute.field == "hook_device")
            .filter_map(|attribute| attribute.value.as_deref())
            .collect();
        assert_eq!(devices, ["wan-fixture", "lan-fixture"]);
        assert!(!record.opaque, "{record:?}");

        let mut statuses = Vec::new();
        let mut records = Vec::new();
        let mut sets = Vec::new();
        let mut element_budget = MAX_SET_ELEMENTS_PER_SNAPSHOT;
        collect_dump(
            &mut statuses,
            &mut records,
            &mut sets,
            &mut element_budget,
            "chains",
            Ok(vec![decoded]),
        );
        assert_eq!(statuses[0].state, FirewallDataState::Complete);
        assert_eq!(statuses[0].record_count, 1);
    }

    #[test]
    fn chain_unknown_duplicate_and_malformed_fields_remain_partial() {
        let mut chain = chain_fixture();
        chain
            .attributes
            .push(ChainAttribute::Name("duplicate".into()));
        chain.attributes.push(ChainAttribute::Policy(77));
        chain
            .attributes
            .push(ChainAttribute::Other(DefaultNla::new(99, vec![1, 2, 3])));
        let decoded = decoded_nft(NfTablesMessage::NewChain(chain));
        let (record, _) = project_message(&decoded, 1).unwrap();
        assert!(record.opaque);
        assert!(record.attributes.iter().any(|attribute| {
            attribute.field == "unknown_chain_attribute" && !attribute.recognized
        }));
        assert!(record.attributes.iter().any(|attribute| {
            attribute.field == "policy" && attribute.value.is_none() && !attribute.recognized
        }));

        let mut malformed = chain_fixture();
        malformed
            .attributes
            .retain(|attribute| !matches!(attribute, ChainAttribute::Counter(_)));
        malformed
            .attributes
            .push(ChainAttribute::Counter(vec![DefaultNla::new(
                1,
                vec![1, 2, 3],
            )]));
        let decoded = decoded_nft(NfTablesMessage::NewChain(malformed));
        let (record, _) = project_message(&decoded, 2).unwrap();
        assert!(
            record.opaque,
            "malformed or incomplete counters cannot be complete"
        );
    }

    #[test]
    fn chain_unknown_hook_values_and_reserved_padding_are_visible() {
        let mut chain = chain_fixture();
        chain
            .attributes
            .push(ChainAttribute::Other(DefaultNla::new(9, vec![])));
        let hook = chain
            .attributes
            .iter_mut()
            .find_map(|attribute| match attribute {
                ChainAttribute::Hook(hook) => Some(hook),
                _ => None,
            })
            .unwrap();
        hook.push(Hook::Number(HookNumber::Dev(DevHookNumber::Other(42))));
        hook.push(Hook::Other(DefaultNla::new(99, vec![9])));
        let decoded = decoded_nft(NfTablesMessage::NewChain(chain));
        let (record, _) = project_message(&decoded, 3).unwrap();
        assert!(record.opaque);
        assert!(record.attributes.iter().any(|attribute| {
            attribute.field == "unknown_hook_attribute" && !attribute.recognized
        }));
        assert!(
            record
                .attributes
                .iter()
                .any(|attribute| { attribute.field == "padding" && attribute.recognized })
        );
        assert!(record.attributes.iter().any(|attribute| {
            attribute.field == "hook_name"
                && attribute.value.as_deref() == Some("unknown_42")
                && !attribute.recognized
        }));

        let mut no_device = chain_fixture();
        let hook = no_device
            .attributes
            .iter_mut()
            .find_map(|attribute| match attribute {
                ChainAttribute::Hook(hook) => Some(hook),
                _ => None,
            })
            .unwrap();
        hook.retain(|attribute| !matches!(attribute, Hook::NetDevices(_)));
        hook[0] = Hook::Number(HookNumber::Dev(DevHookNumber::Ingress));
        let decoded = decoded_nft_family(
            NfTablesMessage::NewChain(no_device),
            NetfilterProtoFamily::NetDev,
        );
        let (record, _) = project_message(&decoded, 5).unwrap();
        assert!(
            record.opaque,
            "device hooks without references are incomplete"
        );

        let mut oversized = chain_fixture();
        let hook = oversized
            .attributes
            .iter_mut()
            .find_map(|attribute| match attribute {
                ChainAttribute::Hook(hook) => Some(hook),
                _ => None,
            })
            .unwrap();
        hook.push(Hook::NetDevices(vec![DefaultNla::new(
            1,
            vec![b'x'; MAX_SET_FIELD_CHARS + 2],
        )]));
        let decoded = decoded_nft(NfTablesMessage::NewChain(oversized));
        let (record, _) = project_message(&decoded, 4).unwrap();
        assert!(record.opaque, "oversized device attributes must be partial");
    }

    #[test]
    fn netdev_chain_hook_number_uses_family_when_device_attribute_comes_later() {
        let decoded = decoded_nft_family(
            NfTablesMessage::NewChain(chain_fixture()),
            NetfilterProtoFamily::NetDev,
        );
        let (record, _) = project_message(&decoded, 6).unwrap();
        assert!(!record.opaque, "{record:?}");
        assert!(record.attributes.iter().any(|attribute| {
            attribute.field == "hook_name"
                && attribute.value.as_deref() == Some("ingress")
                && attribute.recognized
        }));
    }

    #[test]
    fn flowtable_projection_keeps_devices_hook_flags_and_wide_identifiers() {
        let decoded = decoded_nft(NfTablesMessage::NewFlowTable(flowtable_fixture(&[
            "uplink0", "bridge0",
        ])));
        let (record, _) = project_message(&decoded, 1).unwrap();

        assert_eq!(record.kind, "flowtable");
        assert_eq!(record.table.as_deref(), Some("filter"));
        assert_eq!(record.name.as_deref(), Some("fastpath"));
        assert_eq!(record.handle.as_deref(), Some("72623859790382856"));
        assert!(record.attributes.iter().any(|item| {
            item.field == "reference_count" && item.value.as_deref() == Some("16909060")
        }));
        assert!(
            record
                .attributes
                .iter()
                .any(|item| { item.field == "hook_number" && item.value.as_deref() == Some("0") })
        );
        assert!(
            record
                .attributes
                .iter()
                .any(|item| { item.field == "hook" && item.value.as_deref() == Some("present") })
        );
        assert!(
            record.attributes.iter().any(|item| {
                item.field == "hook_priority" && item.value.as_deref() == Some("-50")
            })
        );
        let devices: Vec<_> = record
            .attributes
            .iter()
            .filter(|item| item.field == "hook_device")
            .filter_map(|item| item.value.as_deref())
            .collect();
        assert_eq!(devices, ["uplink0", "bridge0"]);
        assert!(record.attributes.iter().any(|item| {
            item.field == "hardware_offload" && item.value.as_deref() == Some("enabled")
        }));
        assert!(record.attributes.iter().any(|item| {
            item.field == "flow_counters" && item.value.as_deref() == Some("enabled")
        }));
        assert!(!record.opaque, "{record:?}");

        let mut statuses = Vec::new();
        let mut records = Vec::new();
        let mut sets = Vec::new();
        let mut element_budget = MAX_SET_ELEMENTS_PER_SNAPSHOT;
        collect_dump(
            &mut statuses,
            &mut records,
            &mut sets,
            &mut element_budget,
            "flowtables",
            Ok(vec![decoded]),
        );
        assert_eq!(statuses[0].state, FirewallDataState::Complete);
        assert_eq!(statuses[0].record_count, 1);
        assert_eq!(records[0].kind, "flowtable");
    }

    #[test]
    fn flowtable_duplicate_unknown_and_malformed_fields_remain_partial() {
        let mut attributes = flowtable_fixture(&["edge0"]);
        attributes.push(DefaultNla::new(2, b"duplicate\0".to_vec()));
        attributes.push(DefaultNla::new(99, vec![1, 2, 3]));
        let decoded = decoded_nft(NfTablesMessage::NewFlowTable(attributes));
        let (record, _) = project_message(&decoded, 1).unwrap();
        assert!(record.opaque);
        assert!(
            record
                .attributes
                .iter()
                .any(|item| { item.field == "unknown_flowtable_attribute" && !item.recognized })
        );
        assert_eq!(record.name.as_deref(), Some("duplicate"));

        let mut malformed = flowtable_fixture(&[]);
        malformed[2] = DefaultNla::new(3 | NLA_F_NESTED, vec![3, 0, 1, 0]);
        let decoded = decoded_nft(NfTablesMessage::NewFlowTable(malformed));
        let (record, _) = project_message(&decoded, 1).unwrap();
        assert!(record.opaque);
        assert!(
            record
                .attributes
                .iter()
                .any(|item| { item.field == "hook_decode_error" && !item.recognized })
        );

        let mut malformed_width = flowtable_fixture(&["edge0"]);
        malformed_width[3] = DefaultNla::new(4, vec![1, 2, 3]);
        malformed_width[5] = DefaultNla::new(7, u32::MAX.to_ne_bytes().to_vec());
        let decoded = decoded_nft(NfTablesMessage::NewFlowTable(malformed_width));
        let (record, _) = project_message(&decoded, 1).unwrap();
        assert!(
            record.opaque,
            "bad widths and unknown flag bits are partial"
        );
        assert!(record.attributes.iter().any(|item| {
            item.field == "reference_count" && item.value.is_none() && !item.recognized
        }));

        let mut oversized = flowtable_fixture(&[]);
        oversized[2] =
            DefaultNla::new(3 | NLA_F_NESTED, vec![0; MAX_FLOWTABLE_ATTRIBUTE_BYTES + 1]);
        let decoded = decoded_nft(NfTablesMessage::NewFlowTable(oversized));
        let (record, _) = project_message(&decoded, 1).unwrap();
        assert!(record.opaque);
        assert!(
            record
                .attributes
                .iter()
                .any(|item| { item.field == "hook_decode_error" && !item.recognized })
        );
    }

    #[test]
    fn flowtable_nested_nonzero_padding_is_skipped_and_device_limit_is_visible() {
        let mut hook = Vec::new();
        hook.extend(encoded_nla(1, &0_u32.to_be_bytes()));
        hook.extend(encoded_nla(2, &5_u32.to_be_bytes()));
        let mut one_device = encoded_nla(1, b"eth7\0");
        *one_device.last_mut().unwrap() = 0xa5;
        hook.extend(encoded_nla(3 | NLA_F_NESTED, &one_device));
        let mut attributes = flowtable_fixture(&[]);
        attributes[2] = DefaultNla::new(3 | NLA_F_NESTED, hook);
        let decoded = decoded_nft(NfTablesMessage::NewFlowTable(attributes));
        let (record, _) = project_message(&decoded, 1).unwrap();
        assert!(!record.opaque, "{record:?}");
        assert!(
            record.attributes.iter().any(|item| {
                item.field == "hook_device" && item.value.as_deref() == Some("eth7")
            })
        );

        let names: Vec<_> = (0..MAX_FLOWTABLE_DEVICES + 1).map(|_| "eth0").collect();
        let decoded = decoded_nft(NfTablesMessage::NewFlowTable(flowtable_fixture(&names)));
        let (record, _) = project_message(&decoded, 1).unwrap();
        assert!(record.opaque, "device overflow must not appear complete");
    }

    #[test]
    fn flowtable_reserved_pad_attribute_is_retained_in_order_without_fake_value() {
        let mut attributes = flowtable_fixture(&["edge0"]);
        attributes.insert(4, DefaultNla::new(6, vec![]));
        let decoded = decoded_nft(NfTablesMessage::NewFlowTable(attributes));
        let (record, _) = project_message(&decoded, 1).unwrap();

        assert!(!record.opaque);
        assert_eq!(record.attribute_kinds, [1, 2, 32771, 4, 6, 5, 7]);
        assert!(!record.attributes.iter().any(|item| item.field == "padding"));
    }

    #[test]
    fn raw_capture_keeps_original_datagrams_and_enforces_limits() {
        let mut store = RawCaptureStore::default();
        store.begin("test");
        let original = vec![1, 2, 3, 4];
        assert!(store.record("test", &original));
        assert!(store.is_complete("test"));
        let retained = store.entries.front().unwrap();
        assert_eq!(retained.datagrams, [original]);
        store.mark_incomplete("test");
        assert!(!store.is_complete("test"));
    }

    #[test]
    fn unsupported_and_sensitive_values_remain_opaque() {
        assert_eq!(
            failure_state("unsupported_kernel_operation"),
            FirewallDataState::Unsupported
        );
        assert_eq!(
            failure_state("permission_denied"),
            FirewallDataState::PermissionDenied
        );
        let record = FirewallRecord {
            source_order: 0,
            kind: "stateful_object".into(),
            family: "inet".into(),
            table: None,
            chain: None,
            name: None,
            handle: None,
            expressions: vec![],
            expression_details: vec![],
            attributes: vec![],
            set_elements: vec![],
            attribute_kinds: vec![1, 1],
            opaque: true,
        };
        assert_eq!(record.attribute_kinds, [1, 1]);
        assert!(record.opaque);
    }

    #[test]
    fn expression_detail_budget_is_bounded_and_marks_projection_partial() {
        let mut record = FirewallRecord {
            source_order: 0,
            kind: "rule".into(),
            family: "inet".into(),
            table: Some("fixture".into()),
            chain: Some("input".into()),
            name: None,
            handle: Some("9".into()),
            expressions: vec!["fixture".into()],
            expression_details: vec![FirewallExpression {
                name: "fixture".into(),
                attributes: (0..MAX_EXPRESSION_ATTRIBUTE_PROJECTIONS_PER_DUMP + 10)
                    .map(|kind| FirewallExpressionAttribute {
                        kind: kind as u16,
                        field: "field".into(),
                        value: Some("value".into()),
                        recognized: true,
                    })
                    .collect(),
                decoded: true,
            }],
            attributes: vec![],
            set_elements: vec![],
            attribute_kinds: vec![],
            opaque: false,
        };
        let mut remaining = MAX_EXPRESSION_ATTRIBUTE_PROJECTIONS_PER_DUMP;

        bound_expression_projection(&mut record, &mut remaining);

        assert_eq!(remaining, 0);
        assert_eq!(record.expression_details[0].attributes.len(), 128);
        assert!(!record.expression_details[0].decoded);
        assert!(record.opaque);
    }

    #[test]
    fn set_and_map_metadata_preserve_order_duplicates_and_wide_values() {
        let decoded = decoded_nft(NfTablesMessage::NewSet(SetMessage {
            attributes: vec![
                SetAttribute::Table("filter".into()),
                SetAttribute::Name("trusted".into()),
                SetAttribute::Handle(u64::MAX),
                SetAttribute::KeyType(7),
                SetAttribute::KeyType(8),
                SetAttribute::KeyLen(16),
                SetAttribute::DataType(9),
                SetAttribute::DataLen(8),
                SetAttribute::Timeout(u64::MAX),
                SetAttribute::GarbageCollectionInterval(250),
                SetAttribute::Count(u32::MAX),
                SetAttribute::Flags(SetFlags::from_bits_retain(0x8)),
            ],
        }));
        let (record, set_key) = project_message(&decoded, 2).unwrap();

        assert_eq!(record.kind, "map");
        assert_eq!(record.table.as_deref(), Some("filter"));
        assert_eq!(record.name.as_deref(), Some("trusted"));
        assert_eq!(record.handle.as_deref(), Some("18446744073709551615"));
        assert_eq!(set_key, Some(("filter".into(), "trusted".into())));
        assert_eq!(record.attributes[0].field, "key_type");
        assert_eq!(record.attributes[0].value.as_deref(), Some("7"));
        assert_eq!(record.attributes[1].field, "key_type");
        assert_eq!(record.attributes[1].value.as_deref(), Some("8"));
        assert!(record.opaque, "duplicate known attributes must be explicit");
        assert!(record.attributes.iter().any(|item| {
            item.field == "timeout_ms" && item.value.as_deref() == Some("18446744073709551615")
        }));
        assert!(record.attributes.iter().any(|item| {
            item.field == "element_count" && item.value.as_deref() == Some("4294967295")
        }));
        let mut statuses = Vec::new();
        let mut records = Vec::new();
        let mut sets = Vec::new();
        let mut element_budget = MAX_SET_ELEMENTS_PER_SNAPSHOT;
        collect_dump(
            &mut statuses,
            &mut records,
            &mut sets,
            &mut element_budget,
            "sets_and_maps",
            Ok(vec![decoded]),
        );
        assert_eq!(statuses[0].state, FirewallDataState::Partial);
        assert_eq!(
            statuses[0].error_code.as_deref(),
            Some("opaque_attributes_or_expressions")
        );
    }

    #[test]
    fn set_elements_keep_keys_verdict_maps_timeout_and_unknowns_visible() {
        let decoded = decoded_nft(NfTablesMessage::NewSetElement(SetElementMessage {
            attributes: vec![
                SetElementList::Table("filter".into()),
                SetElementList::Set("verdicts".into()),
                SetElementList::Elements(vec![
                    ListAttribute::Element(vec![
                        SetElementAttribute::Key(DataAttribute::Value(vec![192, 0, 2, 1])),
                        SetElementAttribute::Data(DataAttribute::Verdict(vec![
                            VerdictAttribute::Code(Verdict::Jump),
                            VerdictAttribute::Chain("allow".into()),
                            VerdictAttribute::ChainId(7),
                        ])),
                        SetElementAttribute::Timeout(u64::MAX),
                        SetElementAttribute::Expiration(9),
                        SetElementAttribute::Flags(SetElementFlags::from_bits_retain(1)),
                    ]),
                    ListAttribute::Element(vec![
                        SetElementAttribute::Key(DataAttribute::Value(vec![1; 40])),
                        SetElementAttribute::UserData(vec![0xaa, 0xbb]),
                    ]),
                ]),
            ],
        }));
        let (record, _) = project_message(&decoded, 4).unwrap();

        assert_eq!(record.set_elements.len(), 2);
        assert_eq!(record.set_elements[0].source_order, 0);
        assert_eq!(
            record.set_elements[0].key_hex.as_deref(),
            Some("0xc0000201")
        );
        assert_eq!(record.set_elements[0].verdict_code.as_deref(), Some("jump"));
        assert_eq!(
            record.set_elements[0].verdict_chain.as_deref(),
            Some("allow")
        );
        assert_eq!(
            record.set_elements[0].verdict_chain_id.as_deref(),
            Some("7")
        );
        assert_eq!(
            record.set_elements[0].timeout_ms.as_deref(),
            Some("18446744073709551615")
        );
        assert!(!record.set_elements[0].opaque);
        assert_eq!(record.set_elements[1].key_len_bytes, Some(40));
        assert_eq!(
            record.set_elements[1].key_hex.as_deref(),
            Some("0x0101010101010101010101010101010101010101010101010101010101010101")
        );
        assert!(
            record.set_elements[1].opaque,
            "truncation and userdata are partial"
        );
        assert!(record.opaque);
    }

    #[test]
    fn interval_set_key_end_is_bounded_and_unknown_nested_values_stay_opaque() {
        let valid = project_set_element(
            &[
                SetElementAttribute::Key(DataAttribute::Value(vec![10, 0, 0, 1])),
                SetElementAttribute::KeyEnd(vec![DefaultNla::new(1, vec![10, 0, 0, 8])]),
            ],
            3,
        );
        assert_eq!(valid.key_hex.as_deref(), Some("0x0a000001"));
        assert_eq!(valid.key_end_hex.as_deref(), Some("0x0a000008"));
        assert_eq!(valid.key_end_len_bytes, Some(4));
        assert!(!valid.opaque);

        let oversized = project_set_element(
            &[SetElementAttribute::KeyEnd(vec![DefaultNla::new(
                1,
                vec![0xaa; 40],
            )])],
            4,
        );
        assert_eq!(oversized.key_end_len_bytes, Some(40));
        assert_eq!(
            oversized.key_end_hex.as_deref(),
            Some(format!("0x{}", "aa".repeat(32)).as_str())
        );
        assert!(oversized.opaque);

        let unknown = project_set_element(
            &[SetElementAttribute::KeyEnd(vec![DefaultNla::new(
                2,
                vec![1, 2, 3, 4],
            )])],
            5,
        );
        assert_eq!(unknown.key_end_hex, None);
        assert!(unknown.opaque);
    }

    #[test]
    fn set_element_limits_mark_records_partial_instead_of_silent_truncation() {
        let elements = (0..MAX_SET_ELEMENTS_PER_RECORD + 1)
            .map(|_| {
                ListAttribute::Element(vec![SetElementAttribute::Key(DataAttribute::Value(vec![
                    1, 2, 3, 4,
                ]))])
            })
            .collect();
        let decoded = decoded_nft(NfTablesMessage::NewSetElement(SetElementMessage {
            attributes: vec![SetElementList::Elements(elements)],
        }));
        let (record, _) = project_message(&decoded, 0).unwrap();
        assert_eq!(record.set_elements.len(), MAX_SET_ELEMENTS_PER_RECORD);
        assert!(record.opaque);
        let mut budget = 2;
        let (record, truncated) = bound_set_element_projection(record, &mut budget);
        assert_eq!(record.set_elements.len(), 2);
        assert!(truncated);
        assert!(record.opaque);
        assert_eq!(budget, 0);
    }
}
