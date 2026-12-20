//! Shared interface discovery DTOs. These types carry read-only observations;
//! they intentionally contain no mutation request or Netlink message type.

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DiscoverySource {
    Disabled,
    NetlinkRoute,
    TestFixture,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DiscoveryState {
    SourceDisabled,
    Complete,
    Partial,
    Failed,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SnapshotCapabilityState {
    Available,
    Unavailable,
    Partial,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DiscoveryCapability {
    pub name: String,
    pub state: SnapshotCapabilityState,
    pub detail: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkNamespaceIdentity {
    pub device: u64,
    pub inode: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DiscoveryErrorInfo {
    pub code: String,
    pub retryable: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkApiError {
    pub state: DiscoveryState,
    pub source: DiscoverySource,
    pub code: String,
    pub message: String,
    pub retryable: bool,
    pub request_id: String,
}

impl NetworkApiError {
    pub fn source_disabled(request_id: impl Into<String>) -> Self {
        Self {
            state: DiscoveryState::SourceDisabled,
            source: DiscoverySource::Disabled,
            code: "source_disabled".into(),
            message: "LOCAL READ-ONLY выключен. Установите LSG_LOCAL_DISCOVERY=1 и явно запустите lsg-agent.".into(),
            retryable: false,
            request_id: request_id.into(),
        }
    }

    pub fn failed(
        code: impl Into<String>,
        message: impl Into<String>,
        retryable: bool,
        request_id: impl Into<String>,
    ) -> Self {
        Self {
            state: DiscoveryState::Failed,
            source: DiscoverySource::NetlinkRoute,
            code: code.into(),
            message: message.into(),
            retryable,
            request_id: request_id.into(),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkSnapshot {
    pub snapshot_id: String,
    /// UTC timestamp in RFC 3339 form with a trailing Z.
    pub timestamp_utc: String,
    pub namespace: Option<NetworkNamespaceIdentity>,
    pub source: DiscoverySource,
    pub state: DiscoveryState,
    pub stale: bool,
    pub capabilities: Vec<DiscoveryCapability>,
    pub error: Option<DiscoveryErrorInfo>,
    pub diagnostics: DiscoveryDiagnostics,
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DiscoveryDiagnostics {
    pub requests_sent: u64,
    pub datagrams_received: u64,
    pub bytes_received: u64,
    pub messages_received: u64,
    pub newlink_received: u64,
    pub newaddr_received: u64,
    pub decode_success: u64,
    pub decode_errors: u64,
    pub unknown_attributes: u64,
    pub filtered_records: u64,
    pub domain_records: u64,
    pub ipc_records: u64,
    pub api_records: u64,
    pub orphan_address_records: u64,
    pub dump_done: u64,
    pub dump_interrupted: u64,
    pub truncated_messages: u64,
    pub sequence_mismatch: u64,
    pub kernel_errors: u64,
    pub messages_without_multi: u64,
    pub raw_bytes_captured: u64,
    pub raw_capture_complete: bool,
    pub consistency_attempts: u8,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum InterfaceKind {
    PhysicalEthernet,
    Loopback,
    Vlan,
    Bridge,
    Bond,
    Dummy,
    Veth,
    Tun,
    Tap,
    Wireguard,
    Gre,
    Vxlan,
    Vrf,
    Unknown,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum InterfaceState {
    Up,
    Down,
    Unknown,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct InterfaceAddress {
    pub family: String,
    pub address: String,
    pub prefix_length: u8,
    pub scope: String,
    pub flags: Vec<String>,
    pub raw_flags: u32,
    pub opaque_attributes: Vec<OpaqueAttribute>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OrphanAddressRecord {
    pub ifindex: u32,
    pub address: InterfaceAddress,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct InterfaceStatistics {
    pub rx_bytes: Option<u64>,
    pub tx_bytes: Option<u64>,
    pub rx_packets: Option<u64>,
    pub tx_packets: Option<u64>,
    pub rx_errors: Option<u64>,
    pub tx_errors: Option<u64>,
    pub rx_dropped: Option<u64>,
    pub tx_dropped: Option<u64>,
    pub source_width_bits: u8,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OpaqueAttribute {
    pub scope: String,
    pub kind: u16,
    pub order: u32,
    /// Reconstructed encoded NLA bytes (wire type flags and value retained,
    /// alignment padding is canonicalized to zero), in lowercase hexadecimal.
    pub encoded_hex: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkInterface {
    pub ifindex: u32,
    pub name: Option<String>,
    pub alias: Option<String>,
    pub kind: InterfaceKind,
    pub kernel_kind: Option<String>,
    pub administrative_state: InterfaceState,
    pub operational_state: Option<String>,
    pub carrier: Option<bool>,
    pub mac_address: Option<String>,
    pub mtu: Option<u32>,
    pub master_ifindex: Option<u32>,
    pub master_name: Option<String>,
    pub parent_ifindex: Option<u32>,
    pub parent_name: Option<String>,
    pub vlan_id: Option<u16>,
    pub vlan_protocol: Option<String>,
    pub bridge_membership: Option<String>,
    pub bond_mode: Option<String>,
    pub addresses: Vec<InterfaceAddress>,
    pub statistics: Option<InterfaceStatistics>,
    /// Unknown or not projected attributes remain visible as original encoded
    /// NLA bytes, in their original order, for read-only inspection.
    pub opaque_attributes: Vec<OpaqueAttribute>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum AgentNetworkResponse {
    Interfaces {
        snapshot: NetworkSnapshot,
        interfaces: Vec<NetworkInterface>,
        orphan_addresses: Vec<OrphanAddressRecord>,
    },
    Interface {
        snapshot: NetworkSnapshot,
        interface: Option<Box<NetworkInterface>>,
    },
    Addresses {
        snapshot: NetworkSnapshot,
        ifindex: u32,
        addresses: Vec<InterfaceAddress>,
    },
    Statistics {
        snapshot: NetworkSnapshot,
        ifindex: u32,
        statistics: Option<InterfaceStatistics>,
    },
}

impl AgentNetworkResponse {
    pub fn record_count(&self) -> u64 {
        match self {
            Self::Interfaces {
                interfaces,
                orphan_addresses,
                ..
            } => {
                interfaces.len() as u64
                    + interfaces
                        .iter()
                        .map(|value| value.addresses.len() as u64)
                        .sum::<u64>()
                    + orphan_addresses.len() as u64
            }
            Self::Interface { interface, .. } => interface
                .as_ref()
                .map_or(0, |value| 1 + value.addresses.len() as u64),
            Self::Addresses { addresses, .. } => addresses.len() as u64,
            Self::Statistics { statistics, .. } => u64::from(statistics.is_some()),
        }
    }

    pub fn diagnostics_mut(&mut self) -> &mut DiscoveryDiagnostics {
        match self {
            Self::Interfaces { snapshot, .. }
            | Self::Interface { snapshot, .. }
            | Self::Addresses { snapshot, .. }
            | Self::Statistics { snapshot, .. } => &mut snapshot.diagnostics,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interface_dto_preserves_large_counters_and_opaque_bytes() {
        let interface = NetworkInterface {
            ifindex: 7,
            name: Some("fixture0".into()),
            alias: None,
            kind: InterfaceKind::Unknown,
            kernel_kind: Some("fixture-new-link-kind".into()),
            administrative_state: InterfaceState::Unknown,
            operational_state: None,
            carrier: None,
            mac_address: None,
            mtu: None,
            master_ifindex: None,
            master_name: None,
            parent_ifindex: None,
            parent_name: None,
            vlan_id: None,
            vlan_protocol: None,
            bridge_membership: None,
            bond_mode: None,
            addresses: vec![],
            statistics: Some(InterfaceStatistics {
                rx_bytes: Some(5_000_000_000),
                tx_bytes: Some(6_000_000_000),
                rx_packets: Some(10),
                tx_packets: Some(11),
                rx_errors: None,
                tx_errors: None,
                rx_dropped: None,
                tx_dropped: None,
                source_width_bits: 64,
            }),
            opaque_attributes: vec![OpaqueAttribute {
                scope: "link".into(),
                kind: 65000,
                order: 3,
                encoded_hex: "0800e8fd01020304".into(),
            }],
        };
        let encoded = serde_json::to_string(&interface).unwrap();
        let decoded: NetworkInterface = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, interface);
        assert!(encoded.contains("5000000000"));
        assert!(encoded.contains("0800e8fd01020304"));
    }

    #[test]
    fn discovery_response_rejects_unknown_fields() {
        let value = serde_json::json!({
            "kind":"interfaces",
            "snapshot":{
                "snapshot_id":"test",
                "timestamp_utc":"2026-01-01T00:00:00Z",
                "namespace":null,
                "source":"netlink_route",
                "state":"complete",
                "stale":false,
                "capabilities":[],
                "error":null,
                "invented":true
            },
            "interfaces":[]
        });
        assert!(serde_json::from_value::<AgentNetworkResponse>(value).is_err());
    }
}
