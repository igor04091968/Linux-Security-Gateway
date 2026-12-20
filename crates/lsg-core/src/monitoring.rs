use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MonitoringState {
    Complete,
    Partial,
    Failed,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CollectorState {
    Ready,
    NotImplemented,
    Disabled,
    Failed,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SystemResources {
    /// Cumulative Linux aggregate CPU jiffies, not a utilization percentage.
    pub cpu_total_ticks: Option<u64>,
    pub cpu_idle_ticks: Option<u64>,
    pub memory_total_bytes: Option<u64>,
    pub memory_available_bytes: Option<u64>,
    pub load_average_milli: Option<[u64; 3]>,
    pub uptime_milliseconds: Option<u64>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CollectorHealth {
    pub collector: String,
    pub state: CollectorState,
    pub detail_code: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MonitoringSnapshot {
    pub captured_at_unix_ms: u64,
    pub source: String,
    pub state: MonitoringState,
    pub resources: SystemResources,
    pub collectors: Vec<CollectorHealth>,
    pub warnings: Vec<String>,
}
