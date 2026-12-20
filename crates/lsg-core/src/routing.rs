//! Read-only Linux routing, policy, neighbour and nexthop observations.

use serde::{Deserialize, Serialize};

use crate::{DiscoverySource, NetworkNamespaceIdentity, OpaqueAttribute};

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RoutingDataState {
    Complete,
    Partial,
    Unavailable,
    Unsupported,
    PermissionDenied,
    Timeout,
    Stale,
    Disabled,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RoutingSubsystemStatus {
    pub subsystem: String,
    pub family: Option<String>,
    pub state: RoutingDataState,
    pub record_count: u64,
    pub duration_ms: u64,
    pub raw_capture_complete: bool,
    pub warnings: Vec<String>,
    pub error: Option<RoutingStructuredError>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RoutingStructuredError {
    pub code: String,
    pub retryable: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RoutingSnapshot {
    pub snapshot_id: String,
    pub captured_at_utc: String,
    pub collection_duration_ms: u64,
    pub namespace: Option<NetworkNamespaceIdentity>,
    pub source: DiscoverySource,
    pub stale: bool,
    pub interface_snapshot_id: String,
    pub diagnostics: RoutingDiagnostics,
    pub subsystem_status: Vec<RoutingSubsystemStatus>,
    pub tables: Vec<RoutingTable>,
    pub routes: Vec<RouteRecord>,
    pub policy_rules: Vec<PolicyRuleRecord>,
    pub neighbours: Vec<NeighbourRecord>,
    pub nexthops: Vec<NexthopRecord>,
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RoutingDiagnostics {
    pub requests_sent: u64,
    pub datagrams_received: u64,
    pub bytes_received: u64,
    pub messages_received: u64,
    pub newlink_received: u64,
    pub newaddr_received: u64,
    pub newroute_received: u64,
    pub newrule_received: u64,
    pub newneighbour_received: u64,
    pub newnexthop_received: u64,
    pub decode_success: u64,
    pub decode_errors: u64,
    pub dump_done: u64,
    pub dump_interrupted: u64,
    pub truncated_messages: u64,
    pub sequence_mismatch: u64,
    pub kernel_errors: u64,
    pub raw_bytes_captured: u64,
    pub raw_capture_complete: bool,
    pub domain_records: u64,
    pub ipc_records: u64,
    pub api_records: u64,
    pub unknown_attributes: u64,
    pub unresolved_references: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RoutingTable {
    pub id: u32,
    pub name: Option<String>,
    pub family: String,
    pub route_count: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RouteRecord {
    pub order: u64,
    pub family: String,
    pub table_id: u32,
    pub destination: Option<String>,
    pub destination_prefix: u8,
    pub source_prefix: u8,
    pub source: Option<String>,
    pub gateway: Option<String>,
    pub preferred_source: Option<String>,
    pub input_interface: Option<u32>,
    pub input_interface_name: Option<String>,
    pub output_interface: Option<u32>,
    pub output_interface_name: Option<String>,
    pub metric: Option<u32>,
    pub priority: Option<u32>,
    pub protocol: String,
    pub protocol_number: u8,
    pub scope: String,
    pub scope_number: u8,
    pub route_type: String,
    pub route_type_number: u8,
    pub flags: u32,
    pub tos: u8,
    pub mtu: Option<u32>,
    pub expires: Option<u64>,
    pub nexthop_id: Option<u32>,
    pub multipath: Vec<RoutePath>,
    pub metrics: Vec<RouteMetricValue>,
    pub encapsulation: Vec<OpaqueAttribute>,
    pub opaque_attributes: Vec<OpaqueAttribute>,
    pub unresolved_references: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RoutePath {
    pub gateway: Option<String>,
    pub output_interface: Option<u32>,
    pub output_interface_name: Option<String>,
    pub weight: u16,
    pub flags: u8,
    pub opaque_attributes: Vec<OpaqueAttribute>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RouteMetricValue {
    pub name: String,
    pub value: Option<String>,
    pub opaque: Option<OpaqueAttribute>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyRuleRecord {
    pub order: u64,
    pub family: String,
    pub priority: Option<u32>,
    pub source: Option<String>,
    pub destination: Option<String>,
    pub input_interface: Option<String>,
    pub output_interface: Option<String>,
    pub fwmark: Option<u32>,
    pub fwmask: Option<u32>,
    pub table_id: Option<u32>,
    pub action: String,
    pub action_number: u8,
    pub goto_priority: Option<u32>,
    pub suppress_prefixlength: Option<u32>,
    pub suppress_ifgroup: Option<u32>,
    pub uid_range: Option<String>,
    pub ip_protocol: Option<String>,
    pub source_port_range: Option<String>,
    pub destination_port_range: Option<String>,
    pub l3mdev: Option<bool>,
    pub invert: bool,
    pub tunnel_id: Option<u64>,
    pub opaque_attributes: Vec<OpaqueAttribute>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NeighbourRecord {
    pub order: u64,
    pub family: String,
    pub address: Option<String>,
    pub link_layer_address: Option<String>,
    pub ifindex: u32,
    pub interface_name: Option<String>,
    pub state: String,
    pub state_bits: u16,
    pub flags: u8,
    pub router: bool,
    pub proxy: bool,
    pub protocol: Option<String>,
    pub probes: Option<u32>,
    pub confirmed_raw: Option<u32>,
    pub used_raw: Option<u32>,
    pub updated_raw: Option<u32>,
    pub vlan: Option<u16>,
    pub vni: Option<u32>,
    pub port: Option<u16>,
    pub kind: String,
    pub opaque_attributes: Vec<OpaqueAttribute>,
    pub unresolved_interface: bool,
    pub unresolved_references: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NexthopRecord {
    pub id: u32,
    pub family: String,
    pub protocol: u8,
    pub scope: u8,
    pub flags: u32,
    pub blackhole: bool,
    pub output_interface: Option<u32>,
    pub output_interface_name: Option<String>,
    pub gateway: Option<String>,
    pub group_type: Option<String>,
    pub group: Vec<NexthopGroupMember>,
    pub opaque_attributes: Vec<OpaqueAttribute>,
    pub unresolved_interface: bool,
    pub unresolved_references: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NexthopGroupMember {
    pub id: u32,
    pub weight: u16,
    pub opaque_attributes: Vec<OpaqueAttribute>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AgentRoutingResponse {
    pub snapshot: RoutingSnapshot,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RoutingPage<T> {
    pub snapshot_id: String,
    pub captured_at_utc: String,
    pub source: DiscoverySource,
    pub state: RoutingDataState,
    pub status: Vec<RoutingSubsystemStatus>,
    pub total: u64,
    pub offset: usize,
    pub limit: usize,
    pub items: Vec<T>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_dto_keeps_wide_table_ids_and_multipath_relationships() {
        let route = RouteRecord {
            order: 0,
            family: "ipv6".into(),
            table_id: 65_535,
            destination: None,
            destination_prefix: 0,
            source_prefix: 0,
            source: None,
            gateway: None,
            preferred_source: None,
            input_interface: None,
            input_interface_name: None,
            output_interface: None,
            output_interface_name: None,
            metric: None,
            priority: None,
            protocol: "other(240)".into(),
            protocol_number: 240,
            scope: "universe".into(),
            scope_number: 0,
            route_type: "unicast".into(),
            route_type_number: 1,
            flags: 0,
            tos: 0,
            mtu: None,
            expires: None,
            nexthop_id: Some(91),
            multipath: vec![RoutePath {
                gateway: Some("2001:db8::1".into()),
                output_interface: Some(8),
                output_interface_name: None,
                weight: 3,
                flags: 0,
                opaque_attributes: vec![],
            }],
            metrics: vec![],
            encapsulation: vec![],
            opaque_attributes: vec![],
            unresolved_references: vec![],
        };
        let encoded = serde_json::to_string(&route).unwrap();
        let decoded: RouteRecord = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded.table_id, 65_535);
        assert_eq!(decoded.nexthop_id, Some(91));
        assert_eq!(decoded.multipath[0].weight, 3);
        assert_eq!(decoded.destination, None);
    }
}
