use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FirewallDataState {
    Complete,
    Partial,
    Unavailable,
    Unsupported,
    PermissionDenied,
    Timeout,
    Disabled,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct FirewallSubsystemStatus {
    pub subsystem: String,
    pub state: FirewallDataState,
    pub record_count: u64,
    pub error_code: Option<String>,
}

/// Safe API projection of one kernel nftables object. Exact input messages
/// remain in the agent's bounded, short-lived raw capture and are never
/// included in IPC or Web responses.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct FirewallRecord {
    pub source_order: u64,
    pub kind: String,
    pub family: String,
    pub table: Option<String>,
    pub chain: Option<String>,
    pub name: Option<String>,
    /// Decimal text preserves the complete kernel u64 handle in JavaScript.
    pub handle: Option<String>,
    pub expressions: Vec<String>,
    /// Bounded typed view of expression attributes. Unknown values are never
    /// copied here; their exact bytes remain only in the agent's raw capture.
    #[serde(default)]
    pub expression_details: Vec<FirewallExpression>,
    /// Ordered bounded typed projection for nftables set/map attributes.
    /// Unknown payload bytes remain only in the agent's short-lived raw capture.
    #[serde(default)]
    pub attributes: Vec<FirewallObjectAttribute>,
    /// Ordered set elements. Values are bounded hexadecimal projections; a
    /// truncated or unknown nested value sets `opaque` and keeps the snapshot partial.
    #[serde(default)]
    pub set_elements: Vec<FirewallSetElement>,
    /// Attribute type IDs are retained without exposing opaque raw values.
    pub attribute_kinds: Vec<u16>,
    pub opaque: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct FirewallObjectAttribute {
    pub kind: u16,
    pub field: String,
    pub value: Option<String>,
    pub recognized: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct FirewallSetElement {
    /// Original order within the nested set-elements list.
    pub source_order: u32,
    pub key_hex: Option<String>,
    pub key_len_bytes: Option<u64>,
    pub key_end_hex: Option<String>,
    pub key_end_len_bytes: Option<u64>,
    pub data_hex: Option<String>,
    pub data_len_bytes: Option<u64>,
    pub verdict_code: Option<String>,
    pub verdict_chain: Option<String>,
    pub verdict_chain_id: Option<String>,
    #[serde(default)]
    pub verdict_attributes: Vec<FirewallSetVerdictAttribute>,
    pub flags: Option<u32>,
    /// Kernel timeout units are milliseconds; strings preserve u64 values in JS.
    pub timeout_ms: Option<String>,
    pub expiration_ms: Option<String>,
    pub object_reference: Option<String>,
    pub attribute_kinds: Vec<u16>,
    pub opaque: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct FirewallSetVerdictAttribute {
    pub kind: u16,
    pub field: String,
    pub value: Option<String>,
    pub recognized: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct FirewallExpression {
    pub name: String,
    pub attributes: Vec<FirewallExpressionAttribute>,
    /// False when any nested field is unknown, malformed for the projection,
    /// or exceeds the presentation bound.
    pub decoded: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct FirewallExpressionAttribute {
    pub kind: u16,
    pub field: String,
    pub value: Option<String>,
    pub recognized: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct AgentFirewallResponse {
    pub snapshot_id: String,
    pub captured_at: String,
    pub source: String,
    pub state: FirewallDataState,
    pub raw_capture_complete: bool,
    pub statuses: Vec<FirewallSubsystemStatus>,
    pub records: Vec<FirewallRecord>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn set_projection_serde_preserves_order_and_wide_values_without_raw_snapshot() {
        let response = AgentFirewallResponse {
            snapshot_id: "fixture".into(),
            captured_at: "2026-12-21T00:00:00Z".into(),
            source: "synthetic_fixture".into(),
            state: FirewallDataState::Partial,
            raw_capture_complete: true,
            statuses: vec![FirewallSubsystemStatus {
                subsystem: "set_elements".into(),
                state: FirewallDataState::Partial,
                record_count: 1,
                error_code: Some("opaque_set_element_values".into()),
            }],
            records: vec![FirewallRecord {
                source_order: 0,
                kind: "set_element".into(),
                family: "inet".into(),
                table: Some("fixture".into()),
                chain: None,
                name: Some("verdict_map".into()),
                handle: None,
                expressions: vec![],
                expression_details: vec![],
                attributes: vec![FirewallObjectAttribute {
                    kind: 5,
                    field: "key_len_bytes".into(),
                    value: Some("4".into()),
                    recognized: true,
                }],
                set_elements: vec![FirewallSetElement {
                    source_order: 0,
                    key_hex: Some("0xc0000201".into()),
                    key_len_bytes: Some(4),
                    key_end_hex: None,
                    key_end_len_bytes: None,
                    data_hex: None,
                    data_len_bytes: None,
                    verdict_code: Some("jump".into()),
                    verdict_chain: Some("allowed".into()),
                    verdict_chain_id: Some("7".into()),
                    verdict_attributes: vec![FirewallSetVerdictAttribute {
                        kind: 1,
                        field: "code".into(),
                        value: Some("jump".into()),
                        recognized: true,
                    }],
                    flags: Some(0),
                    timeout_ms: Some(u64::MAX.to_string()),
                    expiration_ms: None,
                    object_reference: None,
                    attribute_kinds: vec![1, 2, 4],
                    opaque: false,
                }],
                attribute_kinds: vec![1, 2, 3],
                opaque: false,
            }],
        };

        let bytes = serde_json::to_vec(&response).unwrap();
        assert!(bytes.len() < 16 * 1024);
        let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            value["records"][0]["set_elements"][0]["timeout_ms"],
            u64::MAX.to_string()
        );
        assert!(value.get("raw_datagram").is_none());
        let decoded: AgentFirewallResponse = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(decoded, response);
        assert_eq!(
            decoded.records[0].set_elements[0].attribute_kinds,
            [1, 2, 4]
        );
    }
}
