//! Shared, unprivileged domain types for the Linux Security Gateway.

use serde::{Deserialize, Serialize};

mod catalog;
mod health;
mod rules;
mod version;

pub use catalog::{Capability, CapabilityState, NavigationCatalog, NavigationSection, Page};
pub use health::{HealthReport, ReadinessReport};
pub use rules::{
    ChainMetadata, Editability, ExpressionView, RuleAction, RuleDataState, RuleRecord,
    RulesResponse,
};
pub use version::VersionReport;

pub const PRODUCT_NAME: &str = "Linux Security Gateway";

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RunMode {
    Normal,
    Demo,
}

impl RunMode {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Normal => "обычный",
            Self::Demo => "DEMO",
        }
    }
}
