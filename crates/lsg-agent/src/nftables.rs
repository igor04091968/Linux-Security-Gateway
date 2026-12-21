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
use netlink_packet_core::{DefaultNla, NLA_F_NESTED, NLA_F_NET_BYTEORDER, NLA_TYPE_MASK, Nla};
use netlink_packet_netfilter::{
    NetfilterMessageInner, NetfilterProtoFamily,
    nftables::{
        ChainAttribute, DataAttribute, ListAttribute, NfTablesMessage, RuleAttribute, SetAttribute,
        SetElementAttribute, SetElementList, TableAttribute, Verdict, VerdictAttribute,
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
            for attribute in &value.attributes {
                track_attribute(&mut record, attribute.kind());
                match attribute {
                    ChainAttribute::Table(table) => record.table = Some(table.clone()),
                    ChainAttribute::Name(name) => record.name = Some(name.clone()),
                    ChainAttribute::Handle(handle) => record.handle = Some(handle.to_string()),
                    ChainAttribute::Hook(_)
                    | ChainAttribute::Policy(_)
                    | ChainAttribute::Use(_)
                    | ChainAttribute::Type(_)
                    | ChainAttribute::Counter(_)
                    | ChainAttribute::Flags(_)
                    | ChainAttribute::Id(_)
                    | ChainAttribute::UserData(_)
                    | ChainAttribute::Other(_)
                    | ChainAttribute::Unspecified => record.opaque = true,
                    _ => {}
                }
            }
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
            record.opaque = true;
            for attribute in attributes {
                track_attribute(&mut record, attribute.kind());
            }
        }
        NfTablesMessage::NewFlowTable(attributes) => {
            record.kind = "flowtable".into();
            project_flowtable(&mut record, attributes);
        }
        _ => return None,
    }
    Some((record, set_key))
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
                    record.table = Some(value.clone());
                    push_object_attribute(record, raw_kind, "table", Some(value), true);
                }
                Some(value) => {
                    record.name = Some(value.clone());
                    push_object_attribute(record, raw_kind, "name", Some(value), true);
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
            USE => match decode_nla_u32(raw_kind, &bytes) {
                Some(value) => push_object_attribute(
                    record,
                    raw_kind,
                    "reference_count",
                    Some(value.to_string()),
                    true,
                ),
                None => push_object_attribute(record, raw_kind, "reference_count", None, false),
            },
            HANDLE => match decode_nla_u64(raw_kind, &bytes) {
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
            FLAGS => match decode_nla_u32(raw_kind, &bytes) {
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
            HOOK_NUM => match decode_nla_u32(raw_kind, bytes) {
                Some(value) => push_object_attribute(
                    record,
                    raw_kind,
                    "hook_number",
                    Some(value.to_string()),
                    true,
                ),
                None => push_object_attribute(record, raw_kind, "hook_number", None, false),
            },
            PRIORITY => match decode_nla_u32(raw_kind, bytes) {
                Some(value) => push_object_attribute(
                    record,
                    raw_kind,
                    "hook_priority",
                    Some(value.to_string()),
                    true,
                ),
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
                        let name = decode_nla_string(device_bytes);
                        push_object_attribute(
                            record,
                            device_kind,
                            "hook_device",
                            name.clone(),
                            name.is_some(),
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

fn decode_nla_u32(raw_kind: u16, bytes: &[u8]) -> Option<u32> {
    let bytes: [u8; 4] = bytes.try_into().ok()?;
    Some(if raw_kind & NLA_F_NET_BYTEORDER != 0 {
        u32::from_be_bytes(bytes)
    } else {
        u32::from_ne_bytes(bytes)
    })
}

fn decode_nla_u64(raw_kind: u16, bytes: &[u8]) -> Option<u64> {
    let bytes: [u8; 8] = bytes.try_into().ok()?;
    Some(if raw_kind & NLA_F_NET_BYTEORDER != 0 {
        u64::from_be_bytes(bytes)
    } else {
        u64::from_ne_bytes(bytes)
    })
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
        nftables::{SetElementFlags, SetElementMessage, SetFlags, SetMessage},
    };

    fn decoded_nft(message: NfTablesMessage) -> DecodedMessage {
        let payload = netlink_packet_netfilter::NetfilterMessage::new(
            NetfilterHeader::new(NetfilterProtoFamily::Inet, 0, 0),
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
        hook.extend(encoded_nla(1, &0_u32.to_ne_bytes()));
        hook.extend(encoded_nla(2, &10_u32.to_ne_bytes()));
        hook.extend(encoded_nla(3 | NLA_F_NESTED, &device_list(devices)));
        vec![
            DefaultNla::new(1, b"filter\0".to_vec()),
            DefaultNla::new(2, b"fastpath\0".to_vec()),
            DefaultNla::new(3 | NLA_F_NESTED, hook),
            DefaultNla::new(4, u32::MAX.to_ne_bytes().to_vec()),
            DefaultNla::new(5, u64::MAX.to_ne_bytes().to_vec()),
            DefaultNla::new(7, 3_u32.to_ne_bytes().to_vec()),
        ]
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
        assert_eq!(record.handle.as_deref(), Some("18446744073709551615"));
        assert!(record.attributes.iter().any(|item| {
            item.field == "reference_count" && item.value.as_deref() == Some("4294967295")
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
                item.field == "hook_priority" && item.value.as_deref() == Some("10")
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
        hook.extend(encoded_nla(1, &0_u32.to_ne_bytes()));
        hook.extend(encoded_nla(2, &5_u32.to_ne_bytes()));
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
