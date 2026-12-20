//! Typed, backend-independent candidate configuration model.
//!
//! This module validates stored intent only. It has no kernel, filesystem,
//! service-manager, or command execution backend.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const CONFIG_SCHEMA_VERSION: u16 = 1;
pub const CONFIG_MAX_OBJECTS: usize = 5_000;
pub const CONFIG_MAX_ENCODED_BYTES: usize = 1_048_576;
pub const CONFIG_MAX_VALIDATION_ISSUES: usize = 512;
const CONFIG_MAX_GROUP_ENTRIES: usize = 256;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AddressFamily {
    Ipv4,
    Ipv6,
}

impl AddressFamily {
    fn contains(self, address: IpAddr) -> bool {
        matches!(
            (self, address),
            (Self::Ipv4, IpAddr::V4(_)) | (Self::Ipv6, IpAddr::V6(_))
        )
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct IpPrefix {
    pub address: String,
    pub prefix_length: u8,
}

impl IpPrefix {
    pub fn family(&self) -> Option<AddressFamily> {
        self.address
            .parse::<IpAddr>()
            .ok()
            .map(|address| match address {
                IpAddr::V4(_) => AddressFamily::Ipv4,
                IpAddr::V6(_) => AddressFamily::Ipv6,
            })
    }

    fn valid(&self, expected: Option<AddressFamily>) -> bool {
        let Ok(address) = self.address.parse::<IpAddr>() else {
            return false;
        };
        (match address {
            IpAddr::V4(address) => {
                self.prefix_length <= 32
                    && (u32::from(address) & prefix_mask(u32::MAX, self.prefix_length))
                        == u32::from(address)
            }
            IpAddr::V6(address) => {
                self.prefix_length <= 128
                    && (u128::from(address) & prefix_mask(u128::MAX, self.prefix_length))
                        == u128::from(address)
            }
        }) && expected.is_none_or(|family| family.contains(address))
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FirewallChain {
    Input,
    Forward,
    Output,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FirewallProtocol {
    Any,
    Tcp,
    Udp,
    Icmp,
    Icmpv6,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FirewallAction {
    Accept,
    Drop,
    Reject,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(
    tag = "kind",
    content = "value",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum AddressSelector {
    Any,
    Prefix(IpPrefix),
    AddressGroup(String),
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ConfigObject {
    Interface {
        id: String,
        name: String,
        mtu: Option<u32>,
        enabled: bool,
    },
    AddressGroup {
        id: String,
        name: String,
        entries: Vec<IpPrefix>,
    },
    Route {
        id: String,
        destination: IpPrefix,
        gateway: Option<String>,
        table_id: u32,
        metric: Option<u32>,
        interface_id: Option<String>,
    },
    FirewallRule {
        id: String,
        chain: FirewallChain,
        family: AddressFamily,
        ordinal: u32,
        source: AddressSelector,
        destination: AddressSelector,
        protocol: FirewallProtocol,
        action: FirewallAction,
    },
}

impl ConfigObject {
    pub fn id(&self) -> &str {
        match self {
            Self::Interface { id, .. }
            | Self::AddressGroup { id, .. }
            | Self::Route { id, .. }
            | Self::FirewallRule { id, .. } => id,
        }
    }

    pub fn kind(&self) -> &'static str {
        match self {
            Self::Interface { .. } => "interface",
            Self::AddressGroup { .. } => "address_group",
            Self::Route { .. } => "route",
            Self::FirewallRule { .. } => "firewall_rule",
        }
    }

    fn dependencies(&self) -> Vec<&str> {
        match self {
            Self::Route {
                interface_id: Some(interface_id),
                ..
            } => vec![interface_id],
            Self::Route { .. } | Self::Interface { .. } | Self::AddressGroup { .. } => vec![],
            Self::FirewallRule {
                source,
                destination,
                ..
            } => [source, destination]
                .into_iter()
                .filter_map(|selector| match selector {
                    AddressSelector::AddressGroup(id) => Some(id.as_str()),
                    AddressSelector::Any | AddressSelector::Prefix(_) => None,
                })
                .collect(),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigDocument {
    pub schema_version: u16,
    pub objects: Vec<ConfigObject>,
}

impl Default for ConfigDocument {
    fn default() -> Self {
        Self {
            schema_version: CONFIG_SCHEMA_VERSION,
            objects: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigValidationIssue {
    pub code: String,
    pub object_id: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ConfigValidation {
    pub valid: bool,
    pub issues: Vec<ConfigValidationIssue>,
    /// Deterministic dependency order. Missing or cyclic dependencies make the
    /// report invalid and leave this list empty.
    pub dependency_order: Vec<String>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfigDiffKind {
    Added,
    Changed,
    Removed,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ObjectChange {
    pub object_id: String,
    pub object_kind: String,
    pub change: ConfigDiffKind,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ConfigDiff {
    pub changes: Vec<ObjectChange>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ChangeSetPreview {
    pub candidate_id: String,
    pub base_revision: Option<i64>,
    pub model_digest: String,
    pub diff: ConfigDiff,
    pub validation: ConfigValidation,
    pub dependency_order: Vec<String>,
    pub preview_only: bool,
    pub apply_available: bool,
}

impl ConfigDocument {
    pub fn canonical_json(&self) -> Result<Vec<u8>, serde_json::Error> {
        let mut normalized = self.clone();
        normalized.objects = normalized.objects.iter().map(normalize_object).collect();
        normalized
            .objects
            .sort_by(|left, right| left.id().cmp(right.id()));
        serde_json::to_vec(&normalized)
    }

    pub fn digest(&self) -> Result<String, serde_json::Error> {
        let bytes = self.canonical_json()?;
        let digest = Sha256::digest(bytes);
        Ok(digest.iter().map(|byte| format!("{byte:02x}")).collect())
    }

    pub fn validate(&self) -> ConfigValidation {
        let mut issues = Vec::new();
        let issue = |code: &str, object_id: Option<&str>| ConfigValidationIssue {
            code: code.to_owned(),
            object_id: object_id.map(str::to_owned),
        };

        if self.schema_version != CONFIG_SCHEMA_VERSION {
            issues.push(issue("unsupported_schema_version", None));
        }
        if self.objects.len() > CONFIG_MAX_OBJECTS {
            issues.push(issue("too_many_objects", None));
            return ConfigValidation {
                valid: false,
                issues,
                dependency_order: Vec::new(),
            };
        }
        if self
            .canonical_json()
            .map_or(true, |json| json.len() > CONFIG_MAX_ENCODED_BYTES)
        {
            issues.push(issue("configuration_too_large", None));
        }

        let mut by_id = BTreeMap::<&str, &ConfigObject>::new();
        for object in &self.objects {
            let id = object.id();
            if !valid_id(id) {
                issues.push(issue("invalid_object_id", Some(id)));
            }
            if by_id.insert(id, object).is_some() {
                issues.push(issue("duplicate_object_id", Some(id)));
            }
            match object {
                ConfigObject::Interface { name, mtu, id, .. } => {
                    if name.is_empty()
                        || name.len() > 15
                        || !name
                            .bytes()
                            .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
                    {
                        issues.push(issue("invalid_interface_name", Some(id)));
                    }
                    if mtu.is_some_and(|value| !(68..=1_000_000).contains(&value)) {
                        issues.push(issue("invalid_mtu", Some(id)));
                    }
                }
                ConfigObject::AddressGroup { name, entries, id } => {
                    if name.trim().is_empty() || name.len() > 128 {
                        issues.push(issue("invalid_address_group_name", Some(id)));
                    }
                    if entries.len() > CONFIG_MAX_GROUP_ENTRIES {
                        issues.push(issue("too_many_address_group_entries", Some(id)));
                    }
                    let mut canonical_entries = BTreeSet::new();
                    for entry in entries {
                        if !entry.valid(None) {
                            issues.push(issue("invalid_address_prefix", Some(id)));
                        }
                        if !canonical_entries
                            .insert((canonical_ip(&entry.address), entry.prefix_length))
                        {
                            issues.push(issue("duplicate_address_group_entry", Some(id)));
                        }
                    }
                }
                ConfigObject::Route {
                    destination,
                    gateway,
                    table_id,
                    id,
                    ..
                } => {
                    if !destination.valid(None) {
                        issues.push(issue("invalid_route_destination", Some(id)));
                    }
                    if *table_id == 0 {
                        issues.push(issue("invalid_route_table", Some(id)));
                    }
                    if let Some(gateway) = gateway {
                        match gateway.parse::<IpAddr>() {
                            Ok(address)
                                if destination
                                    .family()
                                    .is_some_and(|family| family.contains(address)) => {}
                            _ => issues.push(issue("gateway_family_mismatch", Some(id))),
                        }
                    }
                }
                ConfigObject::FirewallRule {
                    family,
                    source,
                    destination,
                    protocol,
                    id,
                    ..
                } => {
                    for selector in [source, destination] {
                        match selector {
                            AddressSelector::Prefix(prefix) if !prefix.valid(Some(*family)) => {
                                issues.push(issue("selector_family_mismatch", Some(id)));
                            }
                            AddressSelector::AddressGroup(group_id) => {
                                if !matches!(
                                    by_id.get(group_id.as_str()),
                                    Some(ConfigObject::AddressGroup { .. })
                                ) {
                                    // Forward references are checked after the index is complete.
                                }
                            }
                            AddressSelector::Any | AddressSelector::Prefix(_) => {}
                        }
                    }
                    if matches!(
                        (family, protocol),
                        (AddressFamily::Ipv4, FirewallProtocol::Icmpv6)
                            | (AddressFamily::Ipv6, FirewallProtocol::Icmp)
                    ) {
                        issues.push(issue("protocol_family_mismatch", Some(id)));
                    }
                }
            }
        }

        for object in &self.objects {
            for dependency in object.dependencies() {
                match by_id.get(dependency) {
                    None => issues.push(issue("missing_dependency", Some(object.id()))),
                    Some(target) => {
                        if target.kind() != dependency_kind(object, dependency) {
                            issues.push(issue("dependency_type_mismatch", Some(object.id())));
                        } else if let (
                            ConfigObject::AddressGroup { entries, .. },
                            ConfigObject::FirewallRule { family, .. },
                        ) = (target, object)
                        {
                            if entries.iter().any(|entry| !entry.valid(Some(*family))) {
                                issues.push(issue(
                                    "address_group_family_mismatch",
                                    Some(object.id()),
                                ));
                            }
                        }
                    }
                }
            }
        }

        let mut route_keys = BTreeSet::new();
        let mut rule_orders = BTreeSet::new();
        for object in &self.objects {
            match object {
                ConfigObject::Route {
                    destination,
                    table_id,
                    metric,
                    id,
                    ..
                } if !route_keys.insert((
                    canonical_ip(&destination.address),
                    destination.prefix_length,
                    *table_id,
                    *metric,
                )) =>
                {
                    issues.push(issue("duplicate_route_key", Some(id)))
                }
                ConfigObject::Route { .. } => {}
                ConfigObject::FirewallRule {
                    chain, ordinal, id, ..
                } if !rule_orders.insert((*chain, *ordinal)) => {
                    issues.push(issue("duplicate_rule_ordinal", Some(id)))
                }
                ConfigObject::FirewallRule { .. } => {}
                _ => {}
            }
        }

        let dependency_order = topological_order(&self.objects).unwrap_or_else(|| {
            issues.push(issue("dependency_cycle", None));
            Vec::new()
        });
        if issues.len() > CONFIG_MAX_VALIDATION_ISSUES {
            issues.truncate(CONFIG_MAX_VALIDATION_ISSUES - 1);
            issues.push(issue("validation_issues_truncated", None));
        }
        ConfigValidation {
            valid: issues.is_empty(),
            issues,
            dependency_order,
        }
    }

    pub fn diff(&self, candidate: &Self) -> ConfigDiff {
        let before_objects: Vec<_> = self.objects.iter().map(normalize_object).collect();
        let after_objects: Vec<_> = candidate.objects.iter().map(normalize_object).collect();
        let before: BTreeMap<_, _> = before_objects
            .iter()
            .map(|object| (object.id(), object))
            .collect();
        let after: BTreeMap<_, _> = after_objects
            .iter()
            .map(|object| (object.id(), object))
            .collect();
        let ids: BTreeSet<_> = before.keys().chain(after.keys()).copied().collect();
        let changes = ids
            .into_iter()
            .filter_map(|id| match (before.get(id), after.get(id)) {
                (None, Some(object)) => Some(ObjectChange {
                    object_id: id.to_owned(),
                    object_kind: object.kind().to_owned(),
                    change: ConfigDiffKind::Added,
                }),
                (Some(object), None) => Some(ObjectChange {
                    object_id: id.to_owned(),
                    object_kind: object.kind().to_owned(),
                    change: ConfigDiffKind::Removed,
                }),
                (Some(old), Some(new)) if old != new => Some(ObjectChange {
                    object_id: id.to_owned(),
                    object_kind: new.kind().to_owned(),
                    change: ConfigDiffKind::Changed,
                }),
                _ => None,
            })
            .collect();
        ConfigDiff { changes }
    }
}

fn normalize_object(object: &ConfigObject) -> ConfigObject {
    let mut normalized = object.clone();
    match &mut normalized {
        ConfigObject::AddressGroup { entries, .. } => {
            for entry in entries.iter_mut() {
                normalize_prefix(entry);
            }
            entries.sort_by(|left, right| {
                (&left.address, left.prefix_length).cmp(&(&right.address, right.prefix_length))
            });
        }
        ConfigObject::Route {
            destination,
            gateway,
            ..
        } => {
            normalize_prefix(destination);
            if let Some(gateway) = gateway {
                if let Ok(address) = gateway.parse::<IpAddr>() {
                    *gateway = address.to_string();
                }
            }
        }
        ConfigObject::FirewallRule {
            source,
            destination,
            ..
        } => {
            for selector in [source, destination] {
                if let AddressSelector::Prefix(prefix) = selector {
                    normalize_prefix(prefix);
                }
            }
        }
        ConfigObject::Interface { .. } => {}
    }
    normalized
}

fn normalize_prefix(prefix: &mut IpPrefix) {
    if let Ok(address) = prefix.address.parse::<IpAddr>() {
        prefix.address = address.to_string();
    }
}

fn canonical_ip(value: &str) -> String {
    value
        .parse::<IpAddr>()
        .map_or_else(|_| value.to_owned(), |address| address.to_string())
}

fn dependency_kind(owner: &ConfigObject, _dependency: &str) -> &'static str {
    match owner {
        ConfigObject::Route { .. } => "interface",
        ConfigObject::FirewallRule { .. } => "address_group",
        ConfigObject::Interface { .. } | ConfigObject::AddressGroup { .. } => "",
    }
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
}

fn prefix_mask<T>(all_bits: T, prefix_length: u8) -> T
where
    T: Copy + std::ops::Shl<u32, Output = T> + std::ops::Not<Output = T>,
{
    let bit_count = std::mem::size_of::<T>() as u32 * 8;
    if prefix_length == 0 {
        !all_bits
    } else if u32::from(prefix_length) == bit_count {
        all_bits
    } else {
        all_bits << (bit_count - u32::from(prefix_length))
    }
}

fn topological_order(objects: &[ConfigObject]) -> Option<Vec<String>> {
    let known: BTreeSet<_> = objects.iter().map(ConfigObject::id).collect();
    let mut indegree: BTreeMap<&str, usize> =
        objects.iter().map(|object| (object.id(), 0)).collect();
    let mut dependents = BTreeMap::<&str, Vec<&str>>::new();
    for object in objects {
        for dependency in object.dependencies() {
            if !known.contains(dependency) {
                continue;
            }
            *indegree.get_mut(object.id())? += 1;
            dependents.entry(dependency).or_default().push(object.id());
        }
    }
    let mut ready: VecDeque<_> = indegree
        .iter()
        .filter(|(_, degree)| **degree == 0)
        .map(|(id, _)| *id)
        .collect();
    let mut result = Vec::with_capacity(objects.len());
    while let Some(id) = ready.pop_front() {
        result.push(id.to_owned());
        if let Some(children) = dependents.get(id) {
            for child in children {
                let degree = indegree.get_mut(child)?;
                *degree -= 1;
                if *degree == 0 {
                    ready.push_back(child);
                }
            }
        }
    }
    (result.len() == objects.len()).then_some(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prefix(address: &str, prefix_length: u8) -> IpPrefix {
        IpPrefix {
            address: address.to_owned(),
            prefix_length,
        }
    }

    #[test]
    fn rejects_unknown_fields_and_future_schema() {
        assert!(
            serde_json::from_str::<ConfigDocument>(
                r#"{"schema_version":1,"objects":[],"apply":true}"#
            )
            .is_err()
        );
        assert!(
            serde_json::from_str::<ConfigDocument>(
                r#"{"schema_version":1,"objects":[{"kind":"interface","id":"lan","name":"eth0","mtu":null,"enabled":true,"shell":"ip link set"}]}"#
            )
            .is_err()
        );
        let model = ConfigDocument {
            schema_version: 99,
            objects: vec![],
        };
        assert_eq!(
            model.validate().issues[0].code,
            "unsupported_schema_version"
        );
    }

    #[test]
    fn validates_references_families_and_explicit_order() {
        let model = ConfigDocument {
            schema_version: 1,
            objects: vec![
                ConfigObject::FirewallRule {
                    id: "allow-admin".into(),
                    chain: FirewallChain::Input,
                    family: AddressFamily::Ipv4,
                    ordinal: 10,
                    source: AddressSelector::AddressGroup("admin-networks".into()),
                    destination: AddressSelector::Any,
                    protocol: FirewallProtocol::Any,
                    action: FirewallAction::Accept,
                },
                ConfigObject::AddressGroup {
                    id: "admin-networks".into(),
                    name: "administrators".into(),
                    entries: vec![prefix("192.0.2.0", 24)],
                },
            ],
        };
        let report = model.validate();
        assert!(report.valid, "{:#?}", report.issues);
        assert_eq!(report.dependency_order, ["admin-networks", "allow-admin"]);
    }

    #[test]
    fn rejects_missing_references_bad_prefix_and_duplicate_rule_order() {
        let model = ConfigDocument {
            schema_version: 1,
            objects: vec![
                ConfigObject::Route {
                    id: "default".into(),
                    destination: prefix("0.0.0.0", 33),
                    gateway: Some("2001:db8::1".into()),
                    table_id: 254,
                    metric: None,
                    interface_id: Some("missing-if".into()),
                },
                ConfigObject::FirewallRule {
                    id: "rule-a".into(),
                    chain: FirewallChain::Forward,
                    family: AddressFamily::Ipv4,
                    ordinal: 1,
                    source: AddressSelector::Any,
                    destination: AddressSelector::AddressGroup("missing-group".into()),
                    protocol: FirewallProtocol::Icmpv6,
                    action: FirewallAction::Drop,
                },
                ConfigObject::FirewallRule {
                    id: "rule-b".into(),
                    chain: FirewallChain::Forward,
                    family: AddressFamily::Ipv4,
                    ordinal: 1,
                    source: AddressSelector::Any,
                    destination: AddressSelector::Any,
                    protocol: FirewallProtocol::Any,
                    action: FirewallAction::Reject,
                },
            ],
        };
        let codes: BTreeSet<_> = model
            .validate()
            .issues
            .into_iter()
            .map(|issue| issue.code)
            .collect();
        assert!(codes.contains("invalid_route_destination"));
        assert!(codes.contains("gateway_family_mismatch"));
        assert!(codes.contains("missing_dependency"));
        assert!(codes.contains("protocol_family_mismatch"));
        assert!(codes.contains("duplicate_rule_ordinal"));
    }

    #[test]
    fn prefix_validation_requires_network_boundary_and_family_range() {
        assert!(!prefix("192.0.2.7", 24).valid(None));
        assert!(!prefix("2001:db8::1", 64).valid(None));
        assert!(prefix("192.0.2.0", 24).valid(Some(AddressFamily::Ipv4)));
        assert!(prefix("2001:db8::", 32).valid(Some(AddressFamily::Ipv6)));
        assert!(!prefix("192.0.2.0", 24).valid(Some(AddressFamily::Ipv6)));
    }

    #[test]
    fn semantic_hash_ignores_object_and_group_entry_storage_order() {
        let a = ConfigDocument {
            schema_version: 1,
            objects: vec![ConfigObject::AddressGroup {
                id: "trusted".into(),
                name: "trusted".into(),
                entries: vec![prefix("192.0.2.0", 24), prefix("2001:db8::", 32)],
            }],
        };
        let b = ConfigDocument {
            schema_version: 1,
            objects: vec![ConfigObject::AddressGroup {
                id: "trusted".into(),
                name: "trusted".into(),
                entries: vec![prefix("2001:db8::", 32), prefix("192.0.2.0", 24)],
            }],
        };
        assert_eq!(a.digest().unwrap(), b.digest().unwrap());
        assert!(a.diff(&b).changes.is_empty());
        let alternate_ip = ConfigDocument {
            schema_version: 1,
            objects: vec![ConfigObject::AddressGroup {
                id: "trusted".into(),
                name: "trusted".into(),
                entries: vec![
                    prefix("192.0.2.0", 24),
                    prefix("2001:0db8:0000:0000:0000:0000:0000:0000", 32),
                ],
            }],
        };
        assert_eq!(a.digest().unwrap(), alternate_ip.digest().unwrap());
    }

    #[test]
    fn diff_retains_add_change_remove_by_object_identity() {
        let base = ConfigDocument {
            schema_version: 1,
            objects: vec![
                ConfigObject::Interface {
                    id: "lan".into(),
                    name: "enp2s0".into(),
                    mtu: None,
                    enabled: true,
                },
                ConfigObject::AddressGroup {
                    id: "obsolete".into(),
                    name: "old".into(),
                    entries: vec![],
                },
            ],
        };
        let next = ConfigDocument {
            schema_version: 1,
            objects: vec![
                ConfigObject::Interface {
                    id: "lan".into(),
                    name: "enp2s0".into(),
                    mtu: Some(1500),
                    enabled: true,
                },
                ConfigObject::AddressGroup {
                    id: "new".into(),
                    name: "new".into(),
                    entries: vec![],
                },
            ],
        };
        let diff = base.diff(&next);
        assert_eq!(
            diff.changes
                .iter()
                .filter(|change| change.change == ConfigDiffKind::Changed)
                .count(),
            1
        );
        assert_eq!(
            diff.changes
                .iter()
                .filter(|change| change.change == ConfigDiffKind::Added)
                .count(),
            1
        );
        assert_eq!(
            diff.changes
                .iter()
                .filter(|change| change.change == ConfigDiffKind::Removed)
                .count(),
            1
        );
    }
}
