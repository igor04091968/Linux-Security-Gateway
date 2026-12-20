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
    /// Configured sampling interval; this does not imply every collector is active.
    pub sample_interval_ms: u64,
    /// True when the most recent sample is older than the documented stale threshold.
    pub stale: bool,
    pub source: String,
    pub state: MonitoringState,
    pub resources: SystemResources,
    /// Busy CPU as thousandths of one percent (100_000 = 100%). Absent until
    /// two valid monotonically increasing samples are available.
    pub cpu_utilization_millipercent: Option<u32>,
    /// Used memory as thousandths of one percent (100_000 = 100%).
    pub memory_utilization_millipercent: Option<u32>,
    pub collectors: Vec<CollectorHealth>,
    pub warnings: Vec<String>,
}
