use serde::{Deserialize, Serialize};

use crate::RunMode;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ChainMetadata {
    pub key: String,
    pub family: String,
    pub table: String,
    pub chain: String,
    pub hook: Option<String>,
    pub priority: Option<i32>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleAction {
    Accept,
    Drop,
    Reject,
    Continue,
    Jump,
    Goto,
    Opaque,
}

impl RuleAction {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Accept => "ACCEPT",
            Self::Drop => "DROP",
            Self::Reject => "REJECT",
            Self::Continue => "CONTINUE",
            Self::Jump => "JUMP",
            Self::Goto => "GOTO",
            Self::Opaque => "OPAQUE · действие не интерпретируется",
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ExpressionView {
    pub name: String,
    pub summary: Option<String>,
    pub supported: bool,
    pub opaque_reason: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Editability {
    pub editable: bool,
    pub reason: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct RuleRecord {
    /// Position in the source message sequence. Kept as decimal text so JS
    /// clients cannot round large identifiers.
    pub source_position: String,
    /// Kernel rule handle, represented as decimal text to preserve all u64 bits.
    pub handle: Option<String>,
    pub family: String,
    pub table: String,
    /// Stable key joining this rule to its chain descriptor.
    pub chain_key: String,
    pub chain: String,
    pub hook: Option<String>,
    pub priority: Option<i32>,
    pub action: RuleAction,
    pub protocol: String,
    pub source: String,
    pub destination: String,
    pub source_port: String,
    pub destination_port: String,
    pub interface: String,
    pub comment: String,
    pub expressions: Vec<ExpressionView>,
    pub opaque: bool,
    pub editability: Editability,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleDataState {
    SourceDisabled,
    SyntheticDemo,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct RulesResponse {
    pub mode: RunMode,
    pub state: RuleDataState,
    pub reason: String,
    pub chains: Vec<ChainMetadata>,
    pub rules: Vec<RuleRecord>,
}
