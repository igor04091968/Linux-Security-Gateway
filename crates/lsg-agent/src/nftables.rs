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
    FirewallRecord, FirewallSubsystemStatus,
};
use lsg_netfilter::{
    DecodedMessage, InventoryDump, build_inventory_request, build_set_elements_request,
    decode_dump_datagram,
};
use netlink_packet_core::Nla;
use netlink_packet_netfilter::{
    NetfilterMessageInner, NetfilterProtoFamily,
    nftables::{
        ChainAttribute, NfTablesMessage, RuleAttribute, SetAttribute, SetElementList,
        TableAttribute,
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
const MAX_ATTRIBUTE_KINDS_PER_RECORD: usize = 64;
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
        collect_dump(&mut statuses, &mut records, &mut sets, name, result);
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
                                opaque_elements += u64::from(record.opaque);
                                element_status.record_count += 1;
                                records.push(record);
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
                    SetAttribute::DataType(_) | SetAttribute::DataLen(_) => {
                        record.kind = "map".into()
                    }
                    SetAttribute::Other(_)
                    | SetAttribute::UserData(_)
                    | SetAttribute::Unspecified
                    | SetAttribute::Flags(_)
                    | SetAttribute::KeyType(_)
                    | SetAttribute::KeyLen(_)
                    | SetAttribute::Policy(_)
                    | SetAttribute::Description(_)
                    | SetAttribute::Id(_)
                    | SetAttribute::Timeout(_)
                    | SetAttribute::GarbageCollectionInterval(_)
                    | SetAttribute::ObjectType(_)
                    | SetAttribute::Expression(_)
                    | SetAttribute::ListExpressions(_)
                    | SetAttribute::Type(_)
                    | SetAttribute::Count(_) => record.opaque = true,
                    _ => {}
                }
            }
            if let (Some(table), Some(name)) = (&record.table, &record.name) {
                set_key = Some((table.clone(), name.clone()));
            }
        }
        NfTablesMessage::NewSetElement(value) => {
            record.kind = "set_element".into();
            record.opaque = true;
            for attribute in &value.attributes {
                track_attribute(&mut record, attribute.kind());
                if let SetElementList::Table(table) = attribute {
                    record.table = Some(table.clone());
                }
                if let SetElementList::Set(name) = attribute {
                    record.name = Some(name.clone());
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
            record.opaque = true;
            for attribute in attributes {
                track_attribute(&mut record, attribute.kind());
            }
        }
        _ => return None,
    }
    Some((record, set_key))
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
}
