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
    /// Attribute type IDs are retained without exposing opaque raw values.
    pub attribute_kinds: Vec<u16>,
    pub opaque: bool,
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
