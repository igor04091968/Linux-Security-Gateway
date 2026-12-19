//! Versioned local-agent protocol. This foundation exposes no mutating request.

use serde::{Deserialize, Serialize};

pub const PROTOCOL_VERSION: u16 = 1;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AgentHello {
    pub protocol_version: u16,
    pub component: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AgentStatus {
    pub protocol_version: u16,
    pub state: AgentState,
    pub note: String,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AgentState {
    ScaffoldOnly,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipc_types_round_trip_and_reject_unknown_fields() {
        let status = AgentStatus {
            protocol_version: PROTOCOL_VERSION,
            state: AgentState::ScaffoldOnly,
            note: "No privileged operations are registered".to_owned(),
        };
        let encoded = serde_json::to_vec(&status).unwrap();
        assert_eq!(
            serde_json::from_slice::<AgentStatus>(&encoded).unwrap(),
            status
        );

        let unknown = serde_json::from_str::<AgentHello>(
            r#"{"protocol_version":1,"component":"lsg-agent","unexpected":true}"#,
        );
        assert!(unknown.is_err());
    }
}
