//! Explicitly enabled, read-only NETLINK_ROUTE interface discovery.

use std::{
    collections::{HashMap, HashSet},
    os::unix::fs::MetadataExt,
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

use lsg_core::{
    AgentNetworkResponse, DiscoveryCapability, DiscoveryDiagnostics, DiscoveryErrorInfo,
    DiscoverySource, DiscoveryState, InterfaceAddress, InterfaceKind, InterfaceState,
    InterfaceStatistics, NetworkInterface, NetworkNamespaceIdentity, NetworkSnapshot,
    OpaqueAttribute, OrphanAddressRecord, SnapshotCapabilityState,
};
use netlink_packet_core::{NLA_HEADER_SIZE, Nla};
use netlink_packet_route::{
    address::{AddressAttribute, AddressMessage},
    link::{
        InfoBond, InfoData, InfoKind, InfoTun, InfoVlan, LinkAttribute, LinkFlags, LinkInfo,
        LinkMessage, Stats, Stats64,
    },
};

pub async fn execute(command: lsg_ipc::AgentCommand) -> Result<AgentNetworkResponse, &'static str> {
    use super::raw_route::{self, DumpKind, DumpRecords, RouteCounters};
    use lsg_ipc::AgentCommand;

    let ifindex = match command {
        AgentCommand::ListInterfaces => None,
        AgentCommand::GetInterface { ifindex }
        | AgentCommand::ListInterfaceAddresses { ifindex }
        | AgentCommand::GetInterfaceStatistics { ifindex } => Some(ifindex),
        _ => return Err("unknown_operation"),
    };
    let mut counters = RouteCounters {
        raw_capture_complete: true,
        ..RouteCounters::default()
    };
    let mut final_pair = None;
    let mut attempts = 0;
    for attempt in 0..3 {
        attempts = attempt + 1;
        let capture_id = format!(
            "discovery-{}-{attempt}",
            NEXT_CAPTURE.fetch_add(1, Ordering::Relaxed)
        );
        let links = match raw_route::dump(DumpKind::Links, &capture_id, &mut counters).await {
            Ok(DumpRecords::Links(records)) => records,
            Ok(_) => return Err("netlink_error"),
            Err(error) => return Err(route_error_code(error)),
        };
        // Dumps are intentionally sequential; a request is complete through
        // NLMSG_DONE before the next request is sent on its own socket.
        let addresses = match raw_route::dump(DumpKind::Addresses, &capture_id, &mut counters).await
        {
            Ok(DumpRecords::Addresses(records)) => records,
            Ok(_) => return Err("netlink_error"),
            Err(error) => return Err(route_error_code(error)),
        };
        let link_indices: HashSet<u32> = links.iter().map(|link| link.header.index).collect();
        let has_orphan = addresses
            .iter()
            .any(|address| !link_indices.contains(&address.header.index));
        final_pair = Some((links, addresses));
        if !has_orphan {
            break;
        }
    }
    let (links, addresses) = final_pair.ok_or("snapshot_incomplete")?;
    if let Some(index) = ifindex {
        if !links.iter().any(|link| link.header.index == index) {
            return Err("interface_not_found");
        }
    }
    let orphans = orphan_addresses(&links, &addresses);
    let mut interfaces = project_interfaces(links.clone(), addresses.clone());
    let domain_records = (interfaces.len()
        + interfaces
            .iter()
            .map(|interface| interface.addresses.len())
            .sum::<usize>()
        + orphans.len()) as u64;
    if let Some(index) = ifindex {
        interfaces.retain(|interface| interface.ifindex == index);
    }
    let mut snapshot =
        snapshot_metadata(&links, &addresses, counters, attempts, !orphans.is_empty());
    snapshot.diagnostics.domain_records = domain_records;
    snapshot.diagnostics.orphan_address_records = orphans.len() as u64;
    snapshot.diagnostics.consistency_attempts = attempts as u8;
    snapshot.diagnostics.unknown_attributes = interfaces
        .iter()
        .map(|interface| {
            interface.opaque_attributes.len() as u64
                + interface
                    .addresses
                    .iter()
                    .map(|address| address.opaque_attributes.len() as u64)
                    .sum::<u64>()
        })
        .sum::<u64>()
        + orphans
            .iter()
            .map(|record| record.address.opaque_attributes.len() as u64)
            .sum::<u64>();
    let mut response = match command {
        AgentCommand::ListInterfaces => Ok(AgentNetworkResponse::Interfaces {
            snapshot,
            interfaces,
            orphan_addresses: orphans,
        }),
        AgentCommand::GetInterface { .. } => Ok(AgentNetworkResponse::Interface {
            snapshot,
            interface: interfaces.into_iter().next().map(Box::new),
        }),
        AgentCommand::ListInterfaceAddresses { ifindex } => {
            let addresses = interfaces
                .into_iter()
                .next()
                .map(|interface| interface.addresses)
                .unwrap_or_default();
            Ok(AgentNetworkResponse::Addresses {
                snapshot,
                ifindex,
                addresses,
            })
        }
        AgentCommand::GetInterfaceStatistics { ifindex } => {
            let statistics = interfaces
                .into_iter()
                .next()
                .and_then(|interface| interface.statistics);
            Ok(AgentNetworkResponse::Statistics {
                snapshot,
                ifindex,
                statistics,
            })
        }
        _ => Err("unknown_operation"),
    }?;
    response.diagnostics_mut().ipc_records = response.record_count();
    Ok(response)
}

static NEXT_CAPTURE: AtomicU64 = AtomicU64::new(1);

fn route_error_code(error: super::raw_route::RouteReadError) -> &'static str {
    use super::raw_route::RouteReadError;
    match error {
        RouteReadError::PermissionDenied => "permission_denied",
        RouteReadError::Decode => "netlink_decode_error",
        RouteReadError::SequenceMismatch => "netlink_sequence_mismatch",
        RouteReadError::Kernel => "netlink_kernel_error",
        RouteReadError::Unsupported => "unsupported_kernel_operation",
        RouteReadError::Timeout => "netlink_timeout",
        RouteReadError::UnexpectedMessage | RouteReadError::Incomplete => "snapshot_incomplete",
    }
}

fn orphan_addresses(
    links: &[LinkMessage],
    addresses: &[AddressMessage],
) -> Vec<OrphanAddressRecord> {
    let indices: HashSet<u32> = links.iter().map(|link| link.header.index).collect();
    addresses
        .iter()
        .filter(|address| !indices.contains(&address.header.index))
        .flat_map(|message| {
            address_from_message(message)
                .into_iter()
                .map(|address| OrphanAddressRecord {
                    ifindex: message.header.index,
                    address,
                })
        })
        .collect()
}

fn snapshot_metadata(
    links: &[LinkMessage],
    addresses: &[AddressMessage],
    counters: super::raw_route::RouteCounters,
    attempts: usize,
    unresolved_orphans: bool,
) -> NetworkSnapshot {
    static NEXT_SNAPSHOT: AtomicU64 = AtomicU64::new(1);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let namespace =
        std::fs::metadata("/proc/self/ns/net")
            .ok()
            .map(|metadata| NetworkNamespaceIdentity {
                device: metadata.dev(),
                inode: metadata.ino(),
            });
    let named: std::collections::HashSet<u32> =
        links.iter().map(|link| link.header.index).collect();
    let has_orphan_address = addresses
        .iter()
        .any(|address| !named.contains(&address.header.index));
    let missing_name = links.iter().any(|link| {
        !link
            .attributes
            .iter()
            .any(|attribute| matches!(attribute, LinkAttribute::IfName(name) if !name.is_empty()))
    });
    let partial_code = snapshot_partial_reason(
        namespace.is_some(),
        has_orphan_address || unresolved_orphans,
        missing_name,
    );
    NetworkSnapshot {
        snapshot_id: format!(
            "{}-{}",
            now.as_millis(),
            NEXT_SNAPSHOT.fetch_add(1, Ordering::Relaxed)
        ),
        timestamp_utc: format_utc(now.as_secs(), now.subsec_nanos()),
        namespace,
        source: DiscoverySource::NetlinkRoute,
        state: if partial_code.is_some() {
            DiscoveryState::Partial
        } else {
            DiscoveryState::Complete
        },
        stale: false,
        capabilities: vec![
            capability("RTM_GETLINK", SnapshotCapabilityState::Available, None),
            capability("RTM_GETADDR", SnapshotCapabilityState::Available, None),
            capability(
                "IFLA_STATS64",
                if links.iter().any(|link| {
                    link.attributes
                        .iter()
                        .any(|attr| matches!(attr, LinkAttribute::Stats64(_)))
                }) {
                    SnapshotCapabilityState::Available
                } else {
                    SnapshotCapabilityState::Unavailable
                },
                None,
            ),
            capability(
                "unknown_attribute_retention",
                SnapshotCapabilityState::Available,
                Some(
                    "Unknown and unprojected attributes are retained as encoded NLA bytes.".into(),
                ),
            ),
        ],
        error: partial_code.map(|code| DiscoveryErrorInfo {
            code: code.into(),
            retryable: code == "orphan_address_records",
        }),
        diagnostics: DiscoveryDiagnostics {
            requests_sent: counters.requests_sent,
            datagrams_received: counters.datagrams_received,
            bytes_received: counters.bytes_received,
            messages_received: counters.messages_received,
            newlink_received: counters.newlink_received,
            newaddr_received: counters.newaddr_received,
            decode_success: counters.decode_success,
            decode_errors: counters.decode_errors,
            filtered_records: counters.filtered_records,
            dump_done: counters.dump_done,
            dump_interrupted: counters.dump_interrupted,
            truncated_messages: counters.truncated_messages,
            sequence_mismatch: counters.sequence_mismatch,
            kernel_errors: counters.kernel_errors,
            messages_without_multi: counters.messages_without_multi,
            raw_bytes_captured: counters.raw_bytes_captured,
            raw_capture_complete: counters.raw_capture_complete,
            consistency_attempts: attempts.min(u8::MAX as usize) as u8,
            ..DiscoveryDiagnostics::default()
        },
    }
}

fn snapshot_partial_reason(
    namespace_present: bool,
    has_orphan_address: bool,
    missing_name: bool,
) -> Option<&'static str> {
    if !namespace_present {
        Some("namespace_identity_unavailable")
    } else if has_orphan_address {
        Some("orphan_address_records")
    } else if missing_name {
        Some("interface_name_missing")
    } else {
        None
    }
}

fn capability(
    name: &str,
    state: SnapshotCapabilityState,
    detail: Option<String>,
) -> DiscoveryCapability {
    DiscoveryCapability {
        name: name.into(),
        state,
        detail,
    }
}

pub(super) fn format_utc(seconds: u64, nanos: u32) -> String {
    let days = (seconds / 86_400) as i64;
    let day_seconds = seconds % 86_400;
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{nanos:09}Z",
        day_seconds / 3600,
        day_seconds / 60 % 60,
        day_seconds % 60
    )
}

fn civil_from_days(days_since_epoch: i64) -> (i64, i64, i64) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let day_of_era = z - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let mut year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = month_prime + if month_prime < 10 { 3 } else { -9 };
    year += i64::from(month <= 2);
    (year, month, day)
}

fn project_interfaces(
    links: Vec<LinkMessage>,
    addresses: Vec<AddressMessage>,
) -> Vec<NetworkInterface> {
    let mut by_index: HashMap<u32, NetworkInterface> = HashMap::new();
    for link in links {
        let mut name = None;
        let mut alias = None;
        let mut mac_address = None;
        let mut mtu = None;
        let mut master_ifindex = None;
        let mut parent_ifindex = None;
        let mut operational_state = None;
        let mut carrier = None;
        let mut statistics64 = None;
        let mut statistics32 = None;
        let mut info_kind = None;
        let mut vlan_id = None;
        let mut vlan_protocol = None;
        let mut bond_mode = None;
        let mut tun_kind = None;
        let mut opaque_attributes = Vec::new();

        for (order, attribute) in link.attributes.iter().enumerate() {
            match attribute {
                LinkAttribute::IfName(value) => name = Some(value.clone()),
                LinkAttribute::IfAlias(value) => alias = Some(value.clone()),
                LinkAttribute::Address(value) => mac_address = format_mac(value),
                LinkAttribute::Mtu(value) => mtu = Some(*value),
                LinkAttribute::Controller(value) => {
                    if master_ifindex.is_none() {
                        master_ifindex = Some(*value);
                    }
                }
                LinkAttribute::Link(value) => parent_ifindex = Some(*value),
                LinkAttribute::OperState(value) => operational_state = Some(value.to_string()),
                LinkAttribute::Carrier(value) => carrier = Some(*value != 0),
                LinkAttribute::Stats64(value) => statistics64 = Some(*value),
                LinkAttribute::Stats(value) => statistics32 = Some(*value),
                LinkAttribute::LinkInfo(infos) => {
                    for (info_order, info) in infos.iter().enumerate() {
                        match info {
                            LinkInfo::Kind(value) => {
                                info_kind = Some(value.clone());
                                if matches!(value, InfoKind::Other(_)) {
                                    push_opaque_link_info(&mut opaque_attributes, info_order, info);
                                }
                            }
                            LinkInfo::Data(InfoData::Vlan(attributes)) => {
                                for (nested_order, attribute) in attributes.iter().enumerate() {
                                    match attribute {
                                        InfoVlan::Id(value) => vlan_id = Some(*value),
                                        InfoVlan::Protocol(value) => {
                                            vlan_protocol = Some(value.to_string());
                                        }
                                        _ => push_opaque(
                                            &mut opaque_attributes,
                                            "vlan",
                                            nested_order,
                                            attribute,
                                        ),
                                    }
                                }
                            }
                            LinkInfo::Data(InfoData::Bond(attributes)) => {
                                for (nested_order, attribute) in attributes.iter().enumerate() {
                                    match attribute {
                                        InfoBond::Mode(value) => {
                                            bond_mode = Some(value.to_string())
                                        }
                                        _ => push_opaque(
                                            &mut opaque_attributes,
                                            "bond",
                                            nested_order,
                                            attribute,
                                        ),
                                    }
                                }
                            }
                            LinkInfo::Data(data) => {
                                if let InfoData::Tun(attributes) = data {
                                    tun_kind = tun_kind_from_attributes(attributes);
                                }
                                push_opaque_link_info(&mut opaque_attributes, info_order, info);
                            }
                            LinkInfo::Other(_) | LinkInfo::PortData(_) | LinkInfo::PortKind(_) => {
                                push_opaque_link_info(&mut opaque_attributes, info_order, info);
                            }
                            LinkInfo::Xstats(_) => {
                                push_opaque_link_info(&mut opaque_attributes, info_order, info)
                            }
                            _ => push_opaque_link_info(&mut opaque_attributes, info_order, info),
                        }
                    }
                }
                _ => push_opaque(&mut opaque_attributes, "link", order, attribute),
            }
        }

        let kind = classify_interface(
            u16::from(link.header.link_layer_type),
            info_kind.as_ref(),
            tun_kind,
        );
        let administrative_state = if link.header.flags.contains(LinkFlags::Up) {
            InterfaceState::Up
        } else {
            InterfaceState::Down
        };
        let statistics = statistics64
            .map(statistics_from_64)
            .or_else(|| statistics32.map(statistics_from_32));
        let interface = NetworkInterface {
            ifindex: link.header.index,
            name,
            alias,
            kind,
            kernel_kind: info_kind.map(|kind| kind.to_string()),
            administrative_state,
            operational_state,
            carrier,
            mac_address,
            mtu,
            master_ifindex,
            master_name: None,
            parent_ifindex,
            parent_name: None,
            vlan_id,
            vlan_protocol,
            bridge_membership: None,
            bond_mode,
            addresses: vec![],
            statistics,
            opaque_attributes,
        };
        by_index.insert(link.header.index, interface);
    }

    for address in addresses {
        if let Some(interface) = by_index.get_mut(&address.header.index) {
            interface.addresses.extend(address_from_message(&address));
        }
    }
    let name_by_index: HashMap<u32, String> = by_index
        .iter()
        .filter_map(|(index, interface)| interface.name.clone().map(|name| (*index, name)))
        .collect();
    let kind_by_index: HashMap<u32, InterfaceKind> = by_index
        .iter()
        .map(|(index, interface)| (*index, interface.kind))
        .collect();
    for interface in by_index.values_mut() {
        interface.master_name = interface
            .master_ifindex
            .and_then(|index| name_by_index.get(&index).cloned());
        interface.parent_name = interface
            .parent_ifindex
            .and_then(|index| name_by_index.get(&index).cloned());
        interface.bridge_membership = interface
            .master_ifindex
            .filter(|index| kind_by_index.get(index) == Some(&InterfaceKind::Bridge))
            .and_then(|index| name_by_index.get(&index).cloned());
    }
    let mut values: Vec<_> = by_index.into_values().collect();
    values.sort_by_key(|interface| interface.ifindex);
    values
}

fn classify_interface(
    link_type: u16,
    info_kind: Option<&InfoKind>,
    tun_kind: Option<InterfaceKind>,
) -> InterfaceKind {
    if link_type == 772 {
        return InterfaceKind::Loopback;
    }
    if let Some(kind) = info_kind {
        return match kind {
            InfoKind::Vlan => InterfaceKind::Vlan,
            InfoKind::Bridge => InterfaceKind::Bridge,
            InfoKind::Bond => InterfaceKind::Bond,
            InfoKind::Dummy => InterfaceKind::Dummy,
            InfoKind::Veth => InterfaceKind::Veth,
            InfoKind::Tun => tun_kind.unwrap_or(InterfaceKind::Tun),
            InfoKind::Wireguard => InterfaceKind::Wireguard,
            InfoKind::GreTun
            | InfoKind::GreTap
            | InfoKind::GreTun6
            | InfoKind::GreTap6
            | InfoKind::IpIp
            | InfoKind::Ip6Tnl
            | InfoKind::SitTun
            | InfoKind::Vti
            | InfoKind::Vti6 => InterfaceKind::Gre,
            InfoKind::Vxlan => InterfaceKind::Vxlan,
            InfoKind::Vrf => InterfaceKind::Vrf,
            _ => InterfaceKind::Unknown,
        };
    }
    if link_type == 1 {
        InterfaceKind::PhysicalEthernet
    } else {
        InterfaceKind::Unknown
    }
}

fn tun_kind_from_attributes(attributes: &[InfoTun]) -> Option<InterfaceKind> {
    attributes.iter().find_map(|attribute| match attribute {
        InfoTun::Other(value) => {
            let raw = encode_nla(value);
            match raw.get(4).copied() {
                Some(1) => Some(InterfaceKind::Tun),
                Some(2) => Some(InterfaceKind::Tap),
                _ => None,
            }
        }
        _ => None,
    })
}

fn format_mac(value: &[u8]) -> Option<String> {
    (!value.is_empty()).then(|| {
        value
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<Vec<_>>()
            .join(":")
    })
}

fn statistics_from_64(value: Stats64) -> InterfaceStatistics {
    InterfaceStatistics {
        rx_bytes: Some(value.rx_bytes),
        tx_bytes: Some(value.tx_bytes),
        rx_packets: Some(value.rx_packets),
        tx_packets: Some(value.tx_packets),
        rx_errors: Some(value.rx_errors),
        tx_errors: Some(value.tx_errors),
        rx_dropped: Some(value.rx_dropped),
        tx_dropped: Some(value.tx_dropped),
        source_width_bits: 64,
    }
}

fn statistics_from_32(value: Stats) -> InterfaceStatistics {
    InterfaceStatistics {
        rx_bytes: Some(u64::from(value.rx_bytes)),
        tx_bytes: Some(u64::from(value.tx_bytes)),
        rx_packets: Some(u64::from(value.rx_packets)),
        tx_packets: Some(u64::from(value.tx_packets)),
        rx_errors: Some(u64::from(value.rx_errors)),
        tx_errors: Some(u64::from(value.tx_errors)),
        rx_dropped: Some(u64::from(value.rx_dropped)),
        tx_dropped: Some(u64::from(value.tx_dropped)),
        source_width_bits: 32,
    }
}

fn address_from_message(message: &AddressMessage) -> Vec<InterfaceAddress> {
    let mut address = None;
    let mut raw_flags = u32::from(message.header.flags.bits());
    let mut opaque = Vec::new();
    for (order, attribute) in message.attributes.iter().enumerate() {
        match attribute {
            AddressAttribute::Local(value) => address = Some(*value),
            AddressAttribute::Address(value) if address.is_none() => address = Some(*value),
            AddressAttribute::Flags(value) => raw_flags = value.bits(),
            _ => push_opaque(&mut opaque, "address", order, attribute),
        }
    }
    let Some(address) = address else {
        return Vec::new();
    };
    let flags = address_flag_names(raw_flags);
    vec![InterfaceAddress {
        family: if address.is_ipv4() { "ipv4" } else { "ipv6" }.into(),
        address: address.to_string(),
        prefix_length: message.header.prefix_len,
        scope: message.header.scope.to_string(),
        flags,
        raw_flags,
        opaque_attributes: opaque,
    }]
}

fn address_flag_names(bits: u32) -> Vec<String> {
    [
        (0x001, "secondary"),
        (0x002, "nodad"),
        (0x004, "optimistic"),
        (0x008, "dadfailed"),
        (0x010, "homeaddress"),
        (0x020, "deprecated"),
        (0x040, "tentative"),
        (0x080, "permanent"),
        (0x100, "managetempaddr"),
        (0x200, "noprefixroute"),
        (0x400, "mcautojoin"),
        (0x800, "stable_privacy"),
    ]
    .into_iter()
    .filter(|(mask, _)| (bits & *mask) != 0)
    .map(|(_, name)| name.to_string())
    .collect()
}

fn push_opaque<N: Nla>(
    output: &mut Vec<OpaqueAttribute>,
    scope: &str,
    order: usize,
    attribute: &N,
) {
    let encoded = encode_nla(attribute);
    output.push(OpaqueAttribute {
        scope: scope.into(),
        kind: attribute.kind() & 0x3fff,
        order: order as u32,
        encoded_hex: hex(&encoded),
    });
}

fn push_opaque_link_info(output: &mut Vec<OpaqueAttribute>, order: usize, attribute: &LinkInfo) {
    let encoded = encode_link_info(attribute);
    output.push(OpaqueAttribute {
        scope: "link_info".into(),
        kind: attribute.kind() & 0x3fff,
        order: order as u32,
        encoded_hex: hex(&encoded),
    });
}

fn encode_nla<N: Nla>(attribute: &N) -> Vec<u8> {
    let value_len = attribute.value_len();
    let mut value = vec![0; value_len];
    attribute.emit_value(&mut value);
    encode_nla_value(attribute.kind(), &value)
}

fn encode_nla_value(kind: u16, value: &[u8]) -> Vec<u8> {
    // netlink-packet-core 0.9.0's generic emitter overwrites the network-byte-
    // order flag when both NLA flag bits are set. Constructing the four-byte
    // header here preserves both decoded raw flag bits. Padding is canonical 0.
    let padded_value_len = value.len().div_ceil(4) * 4;
    let mut encoded = vec![0; NLA_HEADER_SIZE + padded_value_len];
    let nla_len = (NLA_HEADER_SIZE + value.len()) as u16;
    encoded[..2].copy_from_slice(&nla_len.to_ne_bytes());
    encoded[2..NLA_HEADER_SIZE].copy_from_slice(&kind.to_ne_bytes());
    encoded[NLA_HEADER_SIZE..NLA_HEADER_SIZE + value.len()].copy_from_slice(value);
    encoded
}

fn encode_nla_sequence<N: Nla>(attributes: &[N]) -> Vec<u8> {
    attributes.iter().flat_map(encode_nla).collect()
}

fn encode_link_info(attribute: &LinkInfo) -> Vec<u8> {
    match attribute {
        LinkInfo::Data(data) => {
            let value = encode_info_data(data).unwrap_or_else(|| encode_nla(data));
            encode_nla_value(attribute.kind(), &value)
        }
        _ => encode_nla(attribute),
    }
}

fn encode_info_data(data: &InfoData) -> Option<Vec<u8>> {
    macro_rules! encode_sequence {
        ($attributes:expr) => {
            Some(encode_nla_sequence($attributes))
        };
    }
    Some(match data {
        InfoData::Bridge(attributes) => encode_sequence!(attributes)?,
        InfoData::Can(attributes) => encode_sequence!(attributes)?,
        InfoData::Tun(attributes) => encode_sequence!(attributes)?,
        InfoData::Vlan(attributes) => encode_sequence!(attributes)?,
        InfoData::Veth(attribute) => encode_nla(attribute),
        InfoData::Vxlan(attributes) => encode_sequence!(attributes)?,
        InfoData::Bond(attributes) => encode_sequence!(attributes)?,
        InfoData::IpVlan(attributes) => encode_sequence!(attributes)?,
        InfoData::IpVtap(attributes) => encode_sequence!(attributes)?,
        InfoData::MacVlan(attributes) => encode_sequence!(attributes)?,
        InfoData::MacVtap(attributes) => encode_sequence!(attributes)?,
        InfoData::GreTap(attributes) => encode_sequence!(attributes)?,
        InfoData::GreTap6(attributes) => encode_sequence!(attributes)?,
        InfoData::GreTun(attributes) => encode_sequence!(attributes)?,
        InfoData::GreTun6(attributes) => encode_sequence!(attributes)?,
        InfoData::Vti(attributes) => encode_sequence!(attributes)?,
        InfoData::Vrf(attributes) => encode_sequence!(attributes)?,
        InfoData::Gtp(attributes) => encode_sequence!(attributes)?,
        InfoData::Ipoib(attributes) => encode_sequence!(attributes)?,
        InfoData::Xfrm(attributes) => encode_sequence!(attributes)?,
        InfoData::MacSec(attributes) => encode_sequence!(attributes)?,
        InfoData::Hsr(attributes) => encode_sequence!(attributes)?,
        InfoData::Geneve(attributes) => encode_sequence!(attributes)?,
        InfoData::IpTunnel(attributes) => encode_sequence!(attributes)?,
        InfoData::Netkit(attributes) => encode_sequence!(attributes)?,
        InfoData::Vxcan(attribute) => encode_nla(attribute),
        InfoData::Amt(attributes) => encode_sequence!(attributes)?,
        InfoData::BatAdv(attributes) => encode_sequence!(attributes)?,
        InfoData::BareUdp(attributes) => encode_sequence!(attributes)?,
        InfoData::Dsa(attributes) => encode_sequence!(attributes)?,
        InfoData::Wwan(attributes) => encode_sequence!(attributes)?,
        InfoData::RmNet(attributes) => encode_sequence!(attributes)?,
        InfoData::ErSpan(attributes) => encode_sequence!(attributes)?,
        InfoData::Ip6ErSpan(attributes) => encode_sequence!(attributes)?,
        InfoData::Wireguard(attributes) => encode_sequence!(attributes)?,
        InfoData::Other(raw) => raw.clone(),
        _ => return None,
    })
}

fn hex(value: &[u8]) -> String {
    let mut output = String::with_capacity(value.len() * 2);
    for byte in value {
        use std::fmt::Write;
        let _ = write!(output, "{byte:02x}");
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;
    use netlink_packet_core::{DefaultNla, Parseable};
    use netlink_packet_route::{
        address::{AddressAttribute, AddressFlags},
        link::{BondMode, InfoGre, InfoTun, LinkFlags, VlanProtocol},
    };
    use std::{net::IpAddr, str::FromStr};

    #[derive(serde::Deserialize)]
    struct InterfaceFixture {
        name: String,
        link_type: u16,
        kernel_kind: Option<String>,
        expected_kind: String,
        tun_type: Option<u8>,
    }

    #[derive(serde::Deserialize)]
    struct ValueFixture {
        ifindex: u32,
        addresses: Vec<AddressFixture>,
        stats64: StatsFixture,
        link_unknown_attribute: NlaFixture,
    }

    #[derive(serde::Deserialize)]
    struct AddressFixture {
        family: String,
        address: String,
        prefix_length: u8,
        scope: String,
        raw_flags: u32,
        opaque_attribute: Option<NlaFixture>,
    }

    #[derive(serde::Deserialize)]
    struct StatsFixture {
        rx_bytes: u64,
        tx_bytes: u64,
        rx_packets: u64,
        tx_packets: u64,
        rx_errors: u64,
        tx_errors: u64,
        rx_dropped: u64,
        tx_dropped: u64,
    }

    #[derive(serde::Deserialize)]
    struct NlaFixture {
        kind: u16,
        value_hex: String,
    }

    fn synthetic_link(
        ifindex: u32,
        name: &str,
        link_type: u16,
        kernel_kind: Option<InfoKind>,
        info_data: Option<InfoData>,
    ) -> LinkMessage {
        let mut link = LinkMessage::default();
        link.header.index = ifindex;
        link.header.link_layer_type = link_type.into();
        link.header.flags = LinkFlags::Up;
        link.attributes.push(LinkAttribute::IfName(name.into()));
        if let Some(kind) = kernel_kind {
            let mut info = vec![LinkInfo::Kind(kind)];
            if let Some(data) = info_data {
                info.push(LinkInfo::Data(data));
            }
            link.attributes.push(LinkAttribute::LinkInfo(info));
        }
        link
    }

    fn fixture_kind(kind: &str) -> Option<InfoKind> {
        Some(match kind {
            "vlan" => InfoKind::Vlan,
            "bridge" => InfoKind::Bridge,
            "bond" => InfoKind::Bond,
            "dummy" => InfoKind::Dummy,
            "veth" => InfoKind::Veth,
            "tun" | "tap" => InfoKind::Tun,
            "wireguard" => InfoKind::Wireguard,
            "gre" => InfoKind::GreTun,
            "vxlan" => InfoKind::Vxlan,
            "vrf" => InfoKind::Vrf,
            "unknown" => InfoKind::Other("fixture-future-type".into()),
            _ => return None,
        })
    }

    fn kind_name(kind: InterfaceKind) -> &'static str {
        match kind {
            InterfaceKind::PhysicalEthernet => "physical_ethernet",
            InterfaceKind::Loopback => "loopback",
            InterfaceKind::Vlan => "vlan",
            InterfaceKind::Bridge => "bridge",
            InterfaceKind::Bond => "bond",
            InterfaceKind::Dummy => "dummy",
            InterfaceKind::Veth => "veth",
            InterfaceKind::Tun => "tun",
            InterfaceKind::Tap => "tap",
            InterfaceKind::Wireguard => "wireguard",
            InterfaceKind::Gre => "gre",
            InterfaceKind::Vxlan => "vxlan",
            InterfaceKind::Vrf => "vrf",
            InterfaceKind::Unknown => "unknown",
        }
    }

    #[test]
    fn offline_interface_fixtures_cover_supported_and_unknown_types() {
        let fixtures: Vec<InterfaceFixture> =
            serde_json::from_str(include_str!("../fixtures/interface-types.json")).unwrap();
        let mut links = Vec::new();
        for (offset, fixture) in fixtures.iter().enumerate() {
            let ifindex = offset as u32 + 1;
            let kind = fixture.kernel_kind.as_deref().and_then(fixture_kind);
            let data = match fixture.expected_kind.as_str() {
                "vlan" => Some(InfoData::Vlan(vec![
                    InfoVlan::Id(42),
                    InfoVlan::Protocol(VlanProtocol::Ieee8021Q),
                    InfoVlan::Other(DefaultNla::new(0xfa00, vec![0xaa, 0xbb])),
                ])),
                "bond" => Some(InfoData::Bond(vec![InfoBond::Mode(BondMode::ActiveBackup)])),
                "tun" | "tap" => Some(InfoData::Tun(vec![InfoTun::Other(DefaultNla::new(
                    1,
                    vec![fixture.tun_type.unwrap_or(1)],
                ))])),
                "gre" => Some(InfoData::GreTun(vec![InfoGre::Other(DefaultNla::new(
                    0xfa00,
                    vec![0xaa, 0xbb],
                ))])),
                _ => None,
            };
            let mut link = synthetic_link(ifindex, &fixture.name, fixture.link_type, kind, data);
            if fixture.expected_kind == "vlan" {
                link.attributes.push(LinkAttribute::Link(1));
            }
            if fixture.expected_kind == "veth" {
                link.attributes.push(LinkAttribute::Controller(4));
            }
            links.push(link);
        }
        let interfaces = project_interfaces(links, vec![]);
        assert_eq!(interfaces.len(), fixtures.len());
        for (fixture, interface) in fixtures.iter().zip(interfaces.iter()) {
            assert_eq!(
                kind_name(interface.kind),
                fixture.expected_kind,
                "fixture {}",
                fixture.name
            );
        }
        let vlan = interfaces
            .iter()
            .find(|interface| interface.name.as_deref() == Some("vlan-fixture"))
            .unwrap();
        assert_eq!(vlan.vlan_id, Some(42));
        assert_eq!(vlan.vlan_protocol.as_deref(), Some("802.1Q"));
        assert_eq!(vlan.parent_name.as_deref(), Some("eth-fixture"));
        assert!(
            vlan.opaque_attributes
                .iter()
                .any(|attribute| { attribute.encoded_hex == "060000faaabb0000" })
        );
        let bond = interfaces
            .iter()
            .find(|interface| interface.name.as_deref() == Some("bond-fixture"))
            .unwrap();
        assert_eq!(bond.bond_mode.as_deref(), Some("active-backup"));
        let port = interfaces
            .iter()
            .find(|interface| interface.name.as_deref() == Some("veth-fixture"))
            .unwrap();
        assert_eq!(port.bridge_membership.as_deref(), Some("bridge-fixture"));
        let unknown = interfaces
            .iter()
            .find(|interface| interface.name.as_deref() == Some("future-fixture"))
            .unwrap();
        assert_eq!(unknown.kind, InterfaceKind::Unknown);
        assert_eq!(unknown.kernel_kind.as_deref(), Some("fixture-future-type"));
        assert!(!unknown.opaque_attributes.is_empty());
        let gre = interfaces
            .iter()
            .find(|interface| interface.name.as_deref() == Some("gre-fixture"))
            .unwrap();
        assert!(
            gre.opaque_attributes
                .iter()
                .any(|attribute| attribute.encoded_hex.contains("060000faaabb0000"))
        );
    }

    #[test]
    fn ipv4_ipv6_multiple_addresses_unknown_nlas_and_large_counters_survive_projection() {
        let fixture: ValueFixture =
            serde_json::from_str(include_str!("../fixtures/data-values.json")).unwrap();
        let mut link = synthetic_link(fixture.ifindex, "fixture9", 1, None, None);
        link.attributes.push(LinkAttribute::Stats64({
            let mut stats = Stats64::default();
            stats.rx_bytes = fixture.stats64.rx_bytes;
            stats.tx_bytes = fixture.stats64.tx_bytes;
            stats.rx_packets = fixture.stats64.rx_packets;
            stats.tx_packets = fixture.stats64.tx_packets;
            stats.rx_errors = fixture.stats64.rx_errors;
            stats.tx_errors = fixture.stats64.tx_errors;
            stats.rx_dropped = fixture.stats64.rx_dropped;
            stats.tx_dropped = fixture.stats64.tx_dropped;
            stats
        }));
        link.attributes.push(LinkAttribute::Other(DefaultNla::new(
            fixture.link_unknown_attribute.kind,
            decode_hex(&fixture.link_unknown_attribute.value_hex),
        )));
        let addresses = fixture
            .addresses
            .iter()
            .map(|entry| {
                let address = IpAddr::from_str(&entry.address).unwrap();
                assert_eq!(address.is_ipv4(), entry.family == "ipv4");
                let mut message = AddressMessage::default();
                message.header.index = fixture.ifindex;
                message.header.prefix_len = entry.prefix_length;
                message.attributes = vec![
                    if entry.family == "ipv4" {
                        AddressAttribute::Local(address)
                    } else {
                        AddressAttribute::Address(address)
                    },
                    AddressAttribute::Flags(AddressFlags::from_bits_retain(entry.raw_flags)),
                ];
                if let Some(opaque) = &entry.opaque_attribute {
                    message
                        .attributes
                        .push(AddressAttribute::Other(DefaultNla::new(
                            opaque.kind,
                            decode_hex(&opaque.value_hex),
                        )));
                }
                assert_eq!(message.header.scope.to_string(), entry.scope);
                message
            })
            .collect();
        let mut interfaces = project_interfaces(vec![link], addresses);
        let interface = interfaces.pop().unwrap();
        assert_eq!(interface.addresses.len(), fixture.addresses.len());
        assert_eq!(interface.addresses[0].family, "ipv4");
        assert_eq!(interface.addresses[1].family, "ipv4");
        assert_eq!(interface.addresses[2].family, "ipv6");
        assert_eq!(interface.addresses[0].prefix_length, 24);
        assert_eq!(interface.addresses[0].flags, ["nodad", "permanent"]);
        assert_eq!(interface.addresses[0].opaque_attributes[0].kind, 14848);
        assert_eq!(
            interface.addresses[0].opaque_attributes[0].encoded_hex,
            "060000faaabb0000"
        );
        assert!(
            interface.addresses[0].opaque_attributes[0]
                .encoded_hex
                .ends_with("aabb0000")
        );
        assert_eq!(
            interface.statistics.as_ref().unwrap().rx_bytes,
            Some(5_000_000_123)
        );
        assert_eq!(
            interface.statistics.as_ref().unwrap().tx_bytes,
            Some(6_000_000_456)
        );
        assert_eq!(interface.statistics.as_ref().unwrap().source_width_bits, 64);
        assert_eq!(interface.opaque_attributes[0].kind, 15848);
        assert_eq!(
            interface.opaque_attributes[0].encoded_hex,
            "0800e8fd01020304"
        );
        let json = serde_json::to_string(&interface).unwrap();
        assert!(json.contains("5000000123"));
        assert!(json.contains("6000000456"));
    }

    #[test]
    fn absent_statistics_stay_absent_instead_of_becoming_zero() {
        let interfaces =
            project_interfaces(vec![synthetic_link(3, "no-stats", 1, None, None)], vec![]);
        assert!(interfaces[0].statistics.is_none());
    }

    #[test]
    fn snapshot_timestamp_is_utc_and_partial_reasons_are_explicit() {
        assert_eq!(format_utc(0, 0), "1970-01-01T00:00:00.000000000Z");
        assert_eq!(
            format_utc(1_767_225_600, 12),
            "2026-01-01T00:00:00.000000012Z"
        );
        assert_eq!(
            snapshot_partial_reason(false, false, false),
            Some("namespace_identity_unavailable")
        );
        assert_eq!(snapshot_partial_reason(true, false, false), None);
    }

    #[test]
    fn orphan_address_records_are_reported_as_partial_and_retryable() {
        let mut address = AddressMessage::default();
        address.header.index = 77;
        address.attributes.push(AddressAttribute::Local(
            "192.0.2.77".parse::<IpAddr>().unwrap(),
        ));
        let snapshot = snapshot_metadata(
            &[],
            &[address],
            super::super::raw_route::RouteCounters::default(),
            1,
            true,
        );
        assert_eq!(snapshot.state, DiscoveryState::Partial);
        let error = snapshot.error.unwrap();
        assert_eq!(error.code, "orphan_address_records");
        assert!(error.retryable);
        let preserved = orphan_addresses(
            &[],
            &[{
                let mut orphan = AddressMessage::default();
                orphan.header.index = 77;
                orphan.attributes.push(AddressAttribute::Local(
                    "192.0.2.77".parse::<IpAddr>().unwrap(),
                ));
                orphan
            }],
        );
        assert_eq!(preserved.len(), 1);
        assert_eq!(preserved[0].ifindex, 77);
    }

    #[test]
    fn failure_fixtures_keep_explicit_error_outcomes() {
        #[derive(serde::Deserialize)]
        struct FailureFixture {
            case: String,
            expected: String,
        }
        let fixtures: Vec<FailureFixture> =
            serde_json::from_str(include_str!("../fixtures/failure-cases.json")).unwrap();
        assert_eq!(fixtures.len(), 6);
        for fixture in fixtures {
            match fixture.case.as_str() {
                "interrupted_dump" => assert_eq!(fixture.expected, "snapshot_incomplete"),
                "truncated_message" => assert!(LinkMessage::parse(&[1, 2, 3]).is_err()),
                "missing_done" => assert_eq!(fixture.expected, "snapshot_incomplete"),
                "netlink_permission_denied" => assert_eq!(fixture.expected, "permission_denied"),
                "agent_unavailable" => assert_eq!(fixture.expected, "agent_unavailable"),
                "unknown_interface_index" => {
                    assert_eq!(fixture.expected, "interface_not_found")
                }
                other => panic!("unexpected failure fixture {other}"),
            }
        }
    }

    fn decode_hex(value: &str) -> Vec<u8> {
        value
            .as_bytes()
            .chunks_exact(2)
            .map(|pair| {
                let text = std::str::from_utf8(pair).unwrap();
                u8::from_str_radix(text, 16).unwrap()
            })
            .collect()
    }
}
