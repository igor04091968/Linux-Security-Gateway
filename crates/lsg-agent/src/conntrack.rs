//! Bounded, read-only IPv4/IPv6 conntrack inventory collector.

use std::{
    io,
    sync::atomic::{AtomicU32, AtomicU64, Ordering},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use lsg_core::{
    ConntrackRecord, ConntrackSnapshot, ConntrackSubsystemStatus, ConntrackTuple, RoutingDataState,
};
use lsg_netfilter::{DumpSubsystem, build_conntrack_request, decode_dump_datagram_for};
use netlink_packet_core::{NLA_F_NET_BYTEORDER, NLA_TYPE_MASK, Nla};
use netlink_packet_netfilter::{
    NetfilterMessageInner, NetfilterProtoFamily,
    conntrack::{
        ConntrackAttribute, ConntrackMessage, IPTuple, ProtoInfo, ProtoInfoTCP, ProtoTuple,
        Protocol, Status, Tuple,
    },
};
use netlink_sys::protocols::NETLINK_NETFILTER;
use tokio::time::timeout;

use super::netlink_transport::NetlinkTransport;

const DUMP_TIMEOUT: Duration = Duration::from_secs(4);
const MAX_FAMILY_BYTES: usize = 8 * 1024 * 1024;
const MAX_RECORDS: usize = 500;
const MAX_OPAQUE_ATTRIBUTES_PER_RECORD: usize = 128;
static NEXT_SEQUENCE: AtomicU32 = AtomicU32::new(1);
static NEXT_SNAPSHOT: AtomicU64 = AtomicU64::new(1);

#[derive(Default)]
struct FamilyResult {
    records: Vec<ConntrackRecord>,
    error: Option<String>,
    truncated: bool,
}

pub async fn execute() -> ConntrackSnapshot {
    let started = Instant::now();
    let snapshot_id = format!(
        "ct-{}-{}",
        now_seconds(),
        NEXT_SNAPSHOT.fetch_add(1, Ordering::Relaxed)
    );
    let mut records = Vec::new();
    let mut statuses = Vec::new();

    for (family, family_name) in [
        (NetfilterProtoFamily::IPv4, "ipv4"),
        (NetfilterProtoFamily::IPv6, "ipv6"),
    ] {
        let family_started = Instant::now();
        let remaining = MAX_RECORDS.saturating_sub(records.len());
        let mut result = dump_family(family, family_name, remaining).await;
        let count = result.records.len();
        let opaque_projection = result
            .records
            .iter()
            .any(|record| record.has_opaque_attributes);
        for (index, mut record) in result.records.drain(..).enumerate() {
            record.order = records.len() as u64 + index as u64;
            records.push(record);
        }
        let state = result
            .error
            .as_deref()
            .map(state_for_error)
            .unwrap_or_else(|| {
                if opaque_projection {
                    RoutingDataState::Partial
                } else {
                    RoutingDataState::Complete
                }
            });
        let error_code = result
            .error
            .or_else(|| opaque_projection.then(|| "opaque_attributes_present".to_owned()));
        statuses.push(ConntrackSubsystemStatus {
            family: family_name.to_owned(),
            state,
            record_count: count as u64,
            duration_ms: family_started.elapsed().as_millis() as u64,
            error_code,
        });
        if result.truncated {
            statuses.push(ConntrackSubsystemStatus {
                family: "snapshot".into(),
                state: RoutingDataState::Partial,
                record_count: records.len() as u64,
                duration_ms: 0,
                error_code: Some("record_or_datagram_limit_reached".into()),
            });
            break;
        }
    }

    let family_states: Vec<_> = statuses
        .iter()
        .filter(|status| status.family != "snapshot")
        .map(|status| status.state)
        .collect();
    let state = aggregate_state(&family_states);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    ConntrackSnapshot {
        snapshot_id,
        captured_at_utc: super::discovery::format_utc(now.as_secs(), now.subsec_nanos()),
        collection_duration_ms: started.elapsed().as_millis() as u64,
        source: "local_read_only_netlink_conntrack".into(),
        state,
        stale: false,
        subsystem_status: statuses,
        records,
    }
}

async fn dump_family(
    family: NetfilterProtoFamily,
    family_name: &str,
    record_budget: usize,
) -> FamilyResult {
    let mut result = FamilyResult::default();
    let sequence = NEXT_SEQUENCE.fetch_add(1, Ordering::Relaxed).max(1);
    let request = build_conntrack_request(family, sequence);
    let socket = match NetlinkTransport::open(NETLINK_NETFILTER) {
        Ok(socket) => socket,
        Err(error) => {
            result.error = Some(error_code(&error));
            return result;
        }
    };
    if let Err(error) = socket.send_to_kernel(&request).await {
        result.error = Some(error_code(&error));
        return result;
    }

    let deadline = Instant::now() + DUMP_TIMEOUT;
    let mut consumed_bytes = 0usize;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            result.error = Some("netlink_timeout".into());
            return result;
        }
        let datagram = match timeout(remaining, socket.recv_datagram()).await {
            Ok(Ok((bytes, sender))) if sender.port_number() == 0 => bytes,
            Ok(Ok(_)) => {
                result.error = Some("netlink_sender_rejected".into());
                return result;
            }
            Ok(Err(error)) => {
                result.error = Some(error_code(&error));
                return result;
            }
            Err(_) => {
                result.error = Some("netlink_timeout".into());
                return result;
            }
        };
        consumed_bytes = match consumed_bytes.checked_add(datagram.len()) {
            Some(total) if total <= MAX_FAMILY_BYTES => total,
            _ => {
                result.error = Some("netlink_dump_size_limit".into());
                return result;
            }
        };
        let decoded = match decode_dump_datagram_for(&datagram, sequence, DumpSubsystem::Conntrack)
        {
            Ok(value) => value,
            Err(error) => {
                result.error = Some(match error {
                    lsg_netfilter::DumpDecodeError::KernelError(code)
                        if code == -libc::EPERM || code == -libc::EACCES =>
                    {
                        "permission_denied".into()
                    }
                    lsg_netfilter::DumpDecodeError::KernelError(code)
                        if code == -libc::EOPNOTSUPP || code == -libc::EINVAL =>
                    {
                        "unsupported_kernel_operation".into()
                    }
                    lsg_netfilter::DumpDecodeError::KernelError(_) => "kernel_error".into(),
                    lsg_netfilter::DumpDecodeError::Interrupted => "dump_interrupted".into(),
                    lsg_netfilter::DumpDecodeError::Overrun => "netlink_overrun".into(),
                    _ => "malformed_or_incomplete_dump".into(),
                });
                return result;
            }
        };
        for message in decoded.messages {
            if result.records.len() >= record_budget {
                result.truncated = true;
                result.error = Some("record_limit_reached".into());
                return result;
            }
            if message.wire.message_type >> 8 != 1 || message.wire.sequence != sequence {
                result.error = Some("netlink_message_rejected".into());
                return result;
            }
            match &message.typed.inner {
                NetfilterMessageInner::Conntrack(ConntrackMessage::New(attributes)) => {
                    match project_record(family_name, result.records.len() as u64, attributes) {
                        Ok(record) => result.records.push(record),
                        Err(_) => {
                            result.error = Some("conntrack_projection_error".into());
                            return result;
                        }
                    }
                }
                NetfilterMessageInner::Conntrack(ConntrackMessage::Other { .. }) => {
                    result.error = Some("unsupported_conntrack_message".into());
                    return result;
                }
                _ => {
                    result.error = Some("unexpected_conntrack_response".into());
                    return result;
                }
            }
        }
        if decoded.done {
            return result;
        }
    }
}

fn project_record(
    family: &str,
    order: u64,
    attributes: &[ConntrackAttribute],
) -> Result<ConntrackRecord, ()> {
    let mut original = None;
    let mut reply = None;
    let mut tcp_state = None;
    let mut status_bits = None;
    let mut status_flags = Vec::new();
    let mut timeout_seconds = None;
    let mut mark = None;
    let mut zone = None;
    let mut conntrack_id = None;
    let mut proto_info_seen = false;
    let mut opaque_attributes = Vec::new();
    for attribute in attributes {
        match attribute {
            ConntrackAttribute::CtaTupleOrig(value) => {
                if original.is_some() {
                    return Err(());
                }
                original = Some(project_tuple(value)?);
            }
            ConntrackAttribute::CtaTupleReply(value) => {
                if reply.is_some() {
                    return Err(());
                }
                reply = Some(project_tuple(value)?);
            }
            ConntrackAttribute::CtaStatus(value) => {
                if status_bits.replace(value.bits()).is_some() {
                    return Err(());
                }
                status_flags = status_names(*value);
            }
            ConntrackAttribute::CtaTimeout(value) => {
                if timeout_seconds.replace(*value).is_some() {
                    return Err(());
                }
            }
            ConntrackAttribute::CtaMark(value) => {
                if mark.replace(*value).is_some() {
                    return Err(());
                }
            }
            ConntrackAttribute::CtaProtoInfo(values) => {
                if std::mem::replace(&mut proto_info_seen, true) {
                    return Err(());
                }
                for protocol in values {
                    match protocol {
                        ProtoInfo::TCP(fields) => {
                            for field in fields {
                                match field {
                                    ProtoInfoTCP::State(value)
                                        if tcp_state.replace(tcp_state_name(*value)).is_some() =>
                                    {
                                        return Err(());
                                    }
                                    ProtoInfoTCP::State(value) => {
                                        tcp_state = Some(tcp_state_name(*value));
                                    }
                                    ProtoInfoTCP::Other(attribute) => {
                                        opaque_attributes.push(0x4000 | attribute.kind());
                                    }
                                    _ => {}
                                }
                            }
                        }
                        ProtoInfo::Other(attribute) => {
                            opaque_attributes.push(0x2000 | attribute.kind());
                        }
                        _ => return Err(()),
                    }
                }
            }
            ConntrackAttribute::Other(value) => {
                let kind = value.kind();
                match kind & NLA_TYPE_MASK {
                    12 if kind & NLA_F_NET_BYTEORDER != 0 => {
                        let bytes = nla_value(value);
                        if bytes.len() != 4 || conntrack_id.is_some() {
                            return Err(());
                        }
                        conntrack_id = Some(u32::from_be_bytes(bytes.try_into().map_err(|_| ())?));
                    }
                    18 if kind & NLA_F_NET_BYTEORDER != 0 => {
                        let bytes = nla_value(value);
                        if bytes.len() != 2 || zone.is_some() {
                            return Err(());
                        }
                        zone = Some(u16::from_be_bytes(bytes.try_into().map_err(|_| ())?));
                    }
                    _ => opaque_attributes.push(kind),
                }
            }
            _ => return Err(()),
        }
    }
    if opaque_attributes.len() > MAX_OPAQUE_ATTRIBUTES_PER_RECORD {
        return Err(());
    }
    if original.is_none() {
        return Err(());
    }
    Ok(ConntrackRecord {
        order,
        family: family.into(),
        original,
        reply,
        tcp_state,
        status_bits,
        status_flags,
        timeout_seconds,
        mark,
        zone,
        conntrack_id,
        has_opaque_attributes: !opaque_attributes.is_empty(),
        opaque_attributes,
    })
}

fn project_tuple(values: &[Tuple]) -> Result<ConntrackTuple, ()> {
    let mut source = None;
    let mut destination = None;
    let mut source_port = None;
    let mut destination_port = None;
    let mut protocol = None;
    for tuple in values {
        match tuple {
            Tuple::Ip(fields) => {
                for field in fields {
                    match field {
                        IPTuple::SourceAddress(value) => {
                            if source.replace(value.to_string()).is_some() {
                                return Err(());
                            }
                        }
                        IPTuple::DestinationAddress(value) => {
                            if destination.replace(value.to_string()).is_some() {
                                return Err(());
                            }
                        }
                        IPTuple::Other(_) => return Err(()),
                        _ => return Err(()),
                    }
                }
            }
            Tuple::Proto(fields) => {
                for field in fields {
                    match field {
                        ProtoTuple::Protocol(value) => {
                            if protocol.replace(protocol_name(*value)).is_some() {
                                return Err(());
                            }
                        }
                        ProtoTuple::SourcePort(value) => {
                            if source_port.replace(*value).is_some() {
                                return Err(());
                            }
                        }
                        ProtoTuple::DestinationPort(value) => {
                            if destination_port.replace(*value).is_some() {
                                return Err(());
                            }
                        }
                        ProtoTuple::Other(_) => return Err(()),
                        _ => return Err(()),
                    }
                }
            }
            Tuple::Other(_) => return Err(()),
            _ => return Err(()),
        }
    }
    let protocol_number = protocol.as_ref().and_then(|value| protocol_number(value));
    Ok(ConntrackTuple {
        source,
        destination,
        source_port,
        destination_port,
        protocol,
        protocol_number,
    })
}

fn protocol_name(value: Protocol) -> String {
    match value {
        Protocol::Icmp => "icmp".into(),
        Protocol::Igmp => "igmp".into(),
        Protocol::Tcp => "tcp".into(),
        Protocol::Udp => "udp".into(),
        Protocol::Dccp => "dccp".into(),
        Protocol::Gre => "gre".into(),
        Protocol::Ipv6Icmp => "icmpv6".into(),
        Protocol::IpIp => "ipip".into(),
        Protocol::L2tp => "l2tp".into(),
        Protocol::Sctp => "sctp".into(),
        Protocol::UdpLite => "udplite".into(),
        Protocol::Other(number) => format!("other:{number}"),
        _ => format!("unknown:{value:?}"),
    }
}

fn protocol_number(value: &str) -> Option<u8> {
    match value {
        "icmp" => Some(1),
        "igmp" => Some(2),
        "tcp" => Some(6),
        "udp" => Some(17),
        "dccp" => Some(33),
        "gre" => Some(47),
        "icmpv6" => Some(58),
        "ipip" => Some(94),
        "l2tp" => Some(115),
        "sctp" => Some(132),
        "udplite" => Some(136),
        _ => value.strip_prefix("other:")?.parse().ok(),
    }
}

fn status_names(status: Status) -> Vec<String> {
    [
        (Status::Expected, "expected"),
        (Status::SeenReply, "seen_reply"),
        (Status::Assured, "assured"),
        (Status::Confirmed, "confirmed"),
        (Status::SrcNat, "source_nat"),
        (Status::DstNat, "destination_nat"),
        (Status::SeqAdjust, "sequence_adjust"),
        (Status::SrcNatDone, "source_nat_done"),
        (Status::DstNatDone, "destination_nat_done"),
        (Status::Dying, "dying"),
        (Status::FixedTimeout, "fixed_timeout"),
        (Status::Template, "template"),
        (Status::Untracked, "untracked"),
        (Status::Helper, "helper"),
        (Status::Offload, "offload"),
    ]
    .into_iter()
    .filter_map(|(bit, name)| status.contains(bit).then_some(name.to_owned()))
    .collect()
}

fn tcp_state_name(value: u8) -> String {
    match value {
        0 => "none".into(),
        1 => "syn_sent".into(),
        2 => "syn_received".into(),
        3 => "established".into(),
        4 => "fin_wait".into(),
        5 => "close_wait".into(),
        6 => "last_ack".into(),
        7 => "time_wait".into(),
        8 => "close".into(),
        9 => "syn_sent2".into(),
        other => format!("unknown:{other}"),
    }
}

fn nla_value(value: &impl Nla) -> Vec<u8> {
    let mut bytes = vec![0; value.value_len()];
    value.emit_value(&mut bytes);
    bytes
}

fn error_code(error: &io::Error) -> String {
    match error.raw_os_error() {
        Some(libc::EPERM | libc::EACCES) => "permission_denied".into(),
        Some(libc::ENOBUFS) => "netlink_overrun".into(),
        Some(libc::EOPNOTSUPP | libc::EINVAL) => "unsupported_kernel_operation".into(),
        _ => match error.kind() {
            io::ErrorKind::TimedOut => "netlink_timeout".into(),
            io::ErrorKind::InvalidData => "netlink_datagram_limit".into(),
            io::ErrorKind::UnexpectedEof => "netlink_truncated_datagram".into(),
            _ => "netlink_io_error".into(),
        },
    }
}

fn state_for_error(code: &str) -> RoutingDataState {
    match code {
        "permission_denied" => RoutingDataState::PermissionDenied,
        "unsupported_kernel_operation" => RoutingDataState::Unsupported,
        "netlink_timeout" => RoutingDataState::Timeout,
        "netlink_io_error" | "netlink_sender_rejected" => RoutingDataState::Unavailable,
        _ => RoutingDataState::Partial,
    }
}

fn aggregate_state(states: &[RoutingDataState]) -> RoutingDataState {
    if states.is_empty() {
        return RoutingDataState::Unavailable;
    }
    if states
        .iter()
        .all(|state| *state == RoutingDataState::Complete)
    {
        RoutingDataState::Complete
    } else if states.contains(&RoutingDataState::Complete)
        || states.contains(&RoutingDataState::Partial)
    {
        RoutingDataState::Partial
    } else if states
        .iter()
        .all(|state| *state == RoutingDataState::PermissionDenied)
    {
        RoutingDataState::PermissionDenied
    } else if states
        .iter()
        .all(|state| *state == RoutingDataState::Unsupported)
    {
        RoutingDataState::Unsupported
    } else if states
        .iter()
        .all(|state| *state == RoutingDataState::Timeout)
    {
        RoutingDataState::Timeout
    } else if states
        .iter()
        .all(|state| *state == RoutingDataState::Disabled)
    {
        RoutingDataState::Disabled
    } else {
        RoutingDataState::Unavailable
    }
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
    use netlink_packet_core::NLA_F_NESTED;

    #[test]
    fn projection_keeps_nat_tuples_marks_zones_tcp_and_opaque_ids() {
        let attributes = vec![
            ConntrackAttribute::CtaTupleOrig(vec![
                Tuple::Ip(vec![
                    IPTuple::SourceAddress("192.0.2.1".parse().unwrap()),
                    IPTuple::DestinationAddress("198.51.100.2".parse().unwrap()),
                ]),
                Tuple::Proto(vec![
                    ProtoTuple::Protocol(Protocol::Tcp),
                    ProtoTuple::SourcePort(12345),
                    ProtoTuple::DestinationPort(443),
                ]),
            ]),
            ConntrackAttribute::CtaTupleReply(vec![
                Tuple::Ip(vec![
                    IPTuple::SourceAddress("198.51.100.2".parse().unwrap()),
                    IPTuple::DestinationAddress("203.0.113.3".parse().unwrap()),
                ]),
                Tuple::Proto(vec![
                    ProtoTuple::Protocol(Protocol::Tcp),
                    ProtoTuple::SourcePort(443),
                    ProtoTuple::DestinationPort(54321),
                ]),
            ]),
            ConntrackAttribute::CtaProtoInfo(vec![ProtoInfo::TCP(vec![ProtoInfoTCP::State(3)])]),
            ConntrackAttribute::CtaStatus(Status::Confirmed | Status::SrcNat | Status::SeenReply),
            ConntrackAttribute::CtaTimeout(30),
            ConntrackAttribute::CtaMark(0x1234),
            ConntrackAttribute::Other(DefaultNla::new(
                18 | NLA_F_NET_BYTEORDER,
                7_u16.to_be_bytes().to_vec(),
            )),
            ConntrackAttribute::Other(DefaultNla::new(
                12 | NLA_F_NET_BYTEORDER,
                9_u32.to_be_bytes().to_vec(),
            )),
            ConntrackAttribute::Other(DefaultNla::new(25 | NLA_F_NESTED, vec![1, 2, 3])),
        ];
        let record = project_record("ipv4", 0, &attributes).unwrap();
        assert_eq!(record.original.as_ref().unwrap().source_port, Some(12345));
        assert_eq!(
            record.reply.as_ref().unwrap().destination,
            Some("203.0.113.3".into())
        );
        assert_eq!(record.tcp_state.as_deref(), Some("established"));
        assert_eq!(record.zone, Some(7));
        assert_eq!(record.conntrack_id, Some(9));
        assert!(record.status_flags.contains(&"source_nat".into()));
        assert_eq!(record.opaque_attributes, vec![25 | NLA_F_NESTED]);
    }

    #[test]
    fn duplicate_required_tuple_attribute_is_a_projection_error() {
        let tuple = vec![Tuple::Ip(vec![IPTuple::SourceAddress(
            "192.0.2.2".parse().unwrap(),
        )])];
        let attributes = vec![
            ConntrackAttribute::CtaTupleOrig(tuple.clone()),
            ConntrackAttribute::CtaTupleOrig(tuple),
        ];
        assert!(project_record("ipv4", 0, &attributes).is_err());
    }

    #[test]
    fn protocol_state_and_other_protocol_numbers_are_lossless() {
        assert_eq!(tcp_state_name(255), "unknown:255");
        assert_eq!(
            protocol_number(&protocol_name(Protocol::Other(253))),
            Some(253)
        );
    }

    #[test]
    fn socket_errors_are_structured_without_raw_kernel_values() {
        assert_eq!(
            error_code(&io::Error::from_raw_os_error(libc::EPERM)),
            "permission_denied"
        );
        assert_eq!(
            error_code(&io::Error::from_raw_os_error(libc::ENOBUFS)),
            "netlink_overrun"
        );
    }
}
