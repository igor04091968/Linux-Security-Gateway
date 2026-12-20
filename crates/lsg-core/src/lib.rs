//! Shared, unprivileged domain types for the Linux Security Gateway.

use serde::{Deserialize, Serialize};

mod catalog;
mod configuration;
mod conntrack;
mod firewall;
mod health;
mod monitoring;
mod network;
mod routing;
mod rules;
mod version;

pub use catalog::{Capability, CapabilityState, NavigationCatalog, NavigationSection, Page};
pub use configuration::{
    AddressFamily, AddressSelector, CONFIG_MAX_ENCODED_BYTES, CONFIG_MAX_OBJECTS,
    CONFIG_MAX_VALIDATION_ISSUES, CONFIG_SCHEMA_VERSION, ChangeSetPreview, ConfigDiff,
    ConfigDiffKind, ConfigDocument, ConfigObject, ConfigValidation, ConfigValidationIssue,
    FirewallAction, FirewallChain, FirewallProtocol, IpPrefix, ObjectChange,
};
pub use conntrack::{
    ConntrackPage, ConntrackRecord, ConntrackSnapshot, ConntrackSubsystemStatus, ConntrackTuple,
};
pub use firewall::{
    AgentFirewallResponse, FirewallDataState, FirewallExpression, FirewallExpressionAttribute,
    FirewallObjectAttribute, FirewallRecord, FirewallSetElement, FirewallSetVerdictAttribute,
    FirewallSubsystemStatus,
};
pub use health::{HealthReport, ReadinessReport};
pub use monitoring::{
    CollectorHealth, CollectorState, MonitoringSnapshot, MonitoringState, SystemResources,
};
pub use network::{
    AgentNetworkResponse, DiscoveryCapability, DiscoveryDiagnostics, DiscoveryErrorInfo,
    DiscoverySource, DiscoveryState, InterfaceAddress, InterfaceKind, InterfaceState,
    InterfaceStatistics, NetworkApiError, NetworkInterface, NetworkNamespaceIdentity,
    NetworkSnapshot, OpaqueAttribute, OrphanAddressRecord, SnapshotCapabilityState,
};
pub use routing::{
    AgentRoutingResponse, NeighbourRecord, NexthopGroupMember, NexthopRecord, PolicyRuleRecord,
    RouteMetricValue, RoutePath, RouteRecord, RoutingDataState, RoutingDiagnostics, RoutingPage,
    RoutingSnapshot, RoutingStructuredError, RoutingSubsystemStatus, RoutingTable,
};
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
