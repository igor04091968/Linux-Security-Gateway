//! Read-only connection tracking snapshots collected from kernel Netlink.

use serde::{Deserialize, Serialize};

use crate::RoutingDataState;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ConntrackSubsystemStatus {
    pub family: String,
    pub state: RoutingDataState,
    pub record_count: u64,
    pub duration_ms: u64,
    pub error_code: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ConntrackTuple {
    pub source: Option<String>,
    pub destination: Option<String>,
    pub source_port: Option<u16>,
    pub destination_port: Option<u16>,
    pub protocol: Option<String>,
    pub protocol_number: Option<u8>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ConntrackRecord {
    pub order: u64,
    pub family: String,
    pub original: Option<ConntrackTuple>,
    pub reply: Option<ConntrackTuple>,
    pub tcp_state: Option<String>,
    pub status_bits: Option<u32>,
    pub status_flags: Vec<String>,
    pub timeout_seconds: Option<u32>,
    pub mark: Option<u32>,
    pub zone: Option<u16>,
    pub conntrack_id: Option<u32>,
    pub opaque_attributes: Vec<u16>,
    pub has_opaque_attributes: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ConntrackSnapshot {
    pub snapshot_id: String,
    pub captured_at_utc: String,
    pub collection_duration_ms: u64,
    pub source: String,
    pub state: RoutingDataState,
    pub stale: bool,
    pub subsystem_status: Vec<ConntrackSubsystemStatus>,
    pub records: Vec<ConntrackRecord>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ConntrackPage {
    pub snapshot_id: String,
    pub captured_at_utc: String,
    pub source: String,
    pub state: RoutingDataState,
    pub status: Vec<ConntrackSubsystemStatus>,
    pub total: usize,
    pub offset: usize,
    pub limit: usize,
    pub items: Vec<ConntrackRecord>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tuples_keep_ipv6_and_missing_protocol_fields_distinct() {
        let tuple = ConntrackTuple {
            source: Some("fe80::1".into()),
            destination: Some("fe80::2".into()),
            source_port: None,
            destination_port: None,
            protocol: Some("icmpv6".into()),
            protocol_number: Some(58),
        };
        assert_eq!(tuple.source_port, None);
        assert_eq!(tuple.protocol_number, Some(58));
    }
}
