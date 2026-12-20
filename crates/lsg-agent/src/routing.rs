//! Read-only RTM_GETROUTE/GETRULE/GETNEIGH/GETNEXTHOP collection and projection.

use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    os::unix::fs::MetadataExt,
    sync::atomic::{AtomicU64, Ordering},
    time::{Instant, SystemTime, UNIX_EPOCH},
};

use lsg_core::{
    AgentRoutingResponse, DiscoverySource, NeighbourRecord, NetworkNamespaceIdentity,
    NexthopGroupMember, NexthopRecord, OpaqueAttribute, PolicyRuleRecord, RouteMetricValue,
    RoutePath, RouteRecord, RoutingDataState, RoutingDiagnostics, RoutingSnapshot,
    RoutingStructuredError, RoutingSubsystemStatus, RoutingTable,
};
use netlink_packet_core::Nla;
use netlink_packet_route::{
    AddressFamily,
    link::{LinkAttribute, LinkMessage},
    neighbour::{NeighbourAddress, NeighbourAttribute, NeighbourFlags, NeighbourMessage},
    route::{
        RouteAddress, RouteAttribute, RouteMessage, RouteMetric, RouteNextHop, RouteProtocol,
        RouteScope, RouteType,
    },
    rule::{RuleAction, RuleAttribute, RuleFlags, RuleMessage},
};

use super::raw_route::{
    self, DumpKind, DumpRecords, NexthopMessage, RawRouteAttribute, RouteCounters, RouteReadError,
};

static NEXT_SNAPSHOT: AtomicU64 = AtomicU64::new(1);
static NEXT_CAPTURE: AtomicU64 = AtomicU64::new(1);
const ROUTING_COLLECTION_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(12);

#[derive(Default)]
struct Collection {
    links: Vec<LinkMessage>,
    routes: Vec<(String, RouteMessage)>,
    rules: Vec<(String, RuleMessage)>,
    neighbours: Vec<NeighbourMessage>,
    nexthops: Vec<NexthopMessage>,
    statuses: Vec<RoutingSubsystemStatus>,
    diagnostics: RoutingDiagnostics,
}

pub async fn execute() -> AgentRoutingResponse {
    let started = Instant::now();
    match tokio::time::timeout(ROUTING_COLLECTION_TIMEOUT, execute_inner()).await {
        Ok(snapshot) => snapshot,
        Err(_) => timeout_snapshot(started.elapsed().as_millis() as u64),
    }
}

async fn execute_inner() -> AgentRoutingResponse {
    let started = Instant::now();
    let capture_id = format!("routing-{}", NEXT_CAPTURE.fetch_add(1, Ordering::Relaxed));
    let mut collection = Collection {
        diagnostics: RoutingDiagnostics {
            raw_capture_complete: true,
            ..RoutingDiagnostics::default()
        },
        ..Collection::default()
    };

    let links_before = read_dump(
        DumpKind::Links,
        "interfaces",
        None,
        &capture_id,
        &mut collection,
    )
    .await;
    if let Some(DumpRecords::Links(links)) = links_before {
        collection.links = links;
    }

    for (kind, family, name) in [
        (DumpKind::RoutesV4, "ipv4", "routes"),
        (DumpKind::RoutesV6, "ipv6", "routes"),
    ] {
        if let Some(DumpRecords::Routes(records)) =
            read_dump(kind, name, Some(family), &capture_id, &mut collection).await
        {
            collection.routes.extend(
                records
                    .into_iter()
                    .map(|record| (family.to_owned(), record)),
            );
        }
    }
    for (kind, family) in [(DumpKind::RulesV4, "ipv4"), (DumpKind::RulesV6, "ipv6")] {
        if let Some(DumpRecords::Rules(records)) = read_dump(
            kind,
            "policy_rules",
            Some(family),
            &capture_id,
            &mut collection,
        )
        .await
        {
            collection.rules.extend(
                records
                    .into_iter()
                    .map(|record| (family.to_owned(), record)),
            );
        }
    }
    for (kind, family) in [
        (DumpKind::NeighboursV4, "ipv4"),
        (DumpKind::NeighboursV6, "ipv6"),
    ] {
        if let Some(DumpRecords::Neighbours(records)) = read_dump(
            kind,
            "neighbours",
            Some(family),
            &capture_id,
            &mut collection,
        )
        .await
        {
            collection.neighbours.extend(records);
        }
    }

    let mut counters = RouteCounters {
        raw_capture_complete: true,
        ..RouteCounters::default()
    };
    let nexthop_started = Instant::now();
    match raw_route::dump_nexthops(&capture_id, &mut counters).await {
        Ok(records) => {
            let count = records.len() as u64;
            collection.nexthops = records;
            collection.diagnostics.merge(&counters);
            collection.statuses.push(status(StatusSpec {
                subsystem: "nexthops",
                family: None,
                state: RoutingDataState::Complete,
                count,
                duration_ms: nexthop_started.elapsed().as_millis() as u64,
                raw_capture_complete: counters.raw_capture_complete,
                warnings: vec![],
                error: None,
            }));
        }
        Err(error) => {
            collection.diagnostics.merge(&counters);
            collection.diagnostics.raw_capture_complete = false;
            collection.statuses.push(error_status(
                "nexthops",
                None,
                error,
                nexthop_started.elapsed().as_millis() as u64,
            ));
        }
    }

    // Recheck the link set once after independent dumps. A changed ifindex/name
    // mapping marks the collected view stale; we never infer the packet path.
    let links_after = read_dump(
        DumpKind::Links,
        "interfaces_recheck",
        None,
        &capture_id,
        &mut collection,
    )
    .await;
    let mut stale = false;
    if let Some(DumpRecords::Links(after)) = links_after {
        if link_identity(&collection.links) != link_identity(&after) {
            stale = true;
            for entry in &mut collection.statuses {
                if entry.state == RoutingDataState::Complete {
                    entry.state = RoutingDataState::Stale;
                    entry
                        .warnings
                        .push("interface_set_changed_during_collection".into());
                }
            }
        }
    }

    let interface_names = interface_names(&collection.links);
    let known_nexthops: HashSet<u32> = collection
        .nexthops
        .iter()
        .filter_map(|entry| nexthop_id(entry).ok())
        .collect();
    let mut routes = Vec::with_capacity(collection.routes.len());
    for (family, route) in &collection.routes {
        routes.push(project_route(
            routes.len() as u64,
            family,
            route,
            &interface_names,
            &known_nexthops,
        ));
    }
    let mut policy_rules = Vec::with_capacity(collection.rules.len());
    for (family, rule) in &collection.rules {
        policy_rules.push(project_rule(policy_rules.len() as u64, family, rule));
    }
    let mut neighbours = Vec::with_capacity(collection.neighbours.len());
    for neighbour in &collection.neighbours {
        neighbours.push(project_neighbour(
            neighbours.len() as u64,
            neighbour,
            &interface_names,
        ));
    }
    let mut nexthops = Vec::with_capacity(collection.nexthops.len());
    for message in &collection.nexthops {
        match project_nexthop(message, &interface_names) {
            Ok(value) => nexthops.push(value),
            Err(error) => {
                collection.diagnostics.decode_errors += 1;
                collection
                    .statuses
                    .push(error_status("nexthops", None, error, 0));
            }
        }
    }
    let nexthop_ids: HashSet<u32> = nexthops.iter().map(|entry| entry.id).collect();
    for route in &mut routes {
        if let Some(id) = route.nexthop_id
            && !nexthop_ids.contains(&id)
        {
            route.unresolved_references.push(format!("nexthop_id:{id}"));
        }
    }
    for entry in &mut nexthops {
        for member in &entry.group {
            if !nexthop_ids.contains(&member.id) {
                entry
                    .unresolved_references
                    .push(format!("group_member_id:{}", member.id));
            }
        }
    }

    let mut tables = routing_tables(&routes, &policy_rules);
    tables.sort_by(|a, b| a.family.cmp(&b.family).then(a.id.cmp(&b.id)));
    let unresolved_interfaces = routes
        .iter()
        .map(|route| route.unresolved_references.len() as u64)
        .sum::<u64>()
        + neighbours
            .iter()
            .filter(|entry| entry.unresolved_interface)
            .count() as u64
        + nexthops
            .iter()
            .filter(|entry| entry.unresolved_interface)
            .count() as u64;
    let unresolved_groups = nexthops
        .iter()
        .map(|entry| entry.unresolved_references.len() as u64)
        .sum::<u64>();
    collection.diagnostics.unresolved_references = unresolved_interfaces + unresolved_groups;
    collection.diagnostics.unknown_attributes = routes
        .iter()
        .map(|entry| {
            entry.opaque_attributes.len() as u64
                + entry.encapsulation.len() as u64
                + entry
                    .multipath
                    .iter()
                    .map(|path| path.opaque_attributes.len() as u64)
                    .sum::<u64>()
        })
        .sum::<u64>()
        + policy_rules
            .iter()
            .map(|entry| entry.opaque_attributes.len() as u64)
            .sum::<u64>()
        + neighbours
            .iter()
            .map(|entry| entry.opaque_attributes.len() as u64)
            .sum::<u64>()
        + nexthops
            .iter()
            .map(|entry| {
                entry.opaque_attributes.len() as u64
                    + entry
                        .group
                        .iter()
                        .map(|member| member.opaque_attributes.len() as u64)
                        .sum::<u64>()
            })
            .sum::<u64>();
    collection.diagnostics.domain_records =
        (routes.len() + policy_rules.len() + neighbours.len() + nexthops.len() + tables.len())
            as u64;
    collection.diagnostics.ipc_records = collection.diagnostics.domain_records;
    collection.diagnostics.raw_capture_complete &= collection
        .statuses
        .iter()
        .filter(|entry| entry.state == RoutingDataState::Complete)
        .all(|entry| entry.raw_capture_complete);

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let namespace =
        std::fs::metadata("/proc/self/ns/net")
            .ok()
            .map(|meta| NetworkNamespaceIdentity {
                device: meta.dev(),
                inode: meta.ino(),
            });
    if namespace.is_none() {
        collection.statuses.push(status(StatusSpec {
            subsystem: "namespace",
            family: None,
            state: RoutingDataState::Partial,
            count: 0,
            duration_ms: 0,
            raw_capture_complete: false,
            warnings: vec![],
            error: Some(RoutingStructuredError {
                code: "namespace_identity_unavailable".into(),
                retryable: false,
            }),
        }));
    }
    if !raw_route::capture_snapshot_is_lossless(&capture_id, collection.diagnostics.requests_sent) {
        collection.diagnostics.raw_capture_complete = false;
        for entry in &mut collection.statuses {
            if entry.state == RoutingDataState::Complete {
                entry.state = RoutingDataState::Partial;
                entry.raw_capture_complete = false;
                entry.warnings.push("raw_snapshot_incomplete".into());
                entry.error = Some(RoutingStructuredError {
                    code: "raw_snapshot_incomplete".into(),
                    retryable: true,
                });
            }
        }
    }
    let snapshot = RoutingSnapshot {
        snapshot_id: format!(
            "routing-{}-{}",
            now.as_millis(),
            NEXT_SNAPSHOT.fetch_add(1, Ordering::Relaxed)
        ),
        captured_at_utc: super::discovery::format_utc(now.as_secs(), now.subsec_nanos()),
        collection_duration_ms: started.elapsed().as_millis() as u64,
        namespace,
        source: DiscoverySource::NetlinkRoute,
        stale,
        interface_snapshot_id: format!("links-{}", now.as_millis()),
        diagnostics: collection.diagnostics,
        subsystem_status: collection.statuses,
        tables,
        routes,
        policy_rules,
        neighbours,
        nexthops,
    };
    AgentRoutingResponse { snapshot }
}

fn timeout_snapshot(duration_ms: u64) -> AgentRoutingResponse {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let namespace =
        std::fs::metadata("/proc/self/ns/net")
            .ok()
            .map(|metadata| NetworkNamespaceIdentity {
                device: metadata.dev(),
                inode: metadata.ino(),
            });
    let subsystem_status = [
        ("interfaces", None),
        ("routes", Some("ipv4")),
        ("routes", Some("ipv6")),
        ("policy_rules", Some("ipv4")),
        ("policy_rules", Some("ipv6")),
        ("neighbours", Some("ipv4")),
        ("neighbours", Some("ipv6")),
        ("nexthops", None),
    ]
    .into_iter()
    .map(|(subsystem, family)| {
        status(StatusSpec {
            subsystem,
            family,
            state: RoutingDataState::Timeout,
            count: 0,
            duration_ms,
            raw_capture_complete: false,
            warnings: vec!["routing_collection_deadline_exceeded".into()],
            error: Some(RoutingStructuredError {
                code: "routing_collection_timeout".into(),
                retryable: true,
            }),
        })
    })
    .collect();
    AgentRoutingResponse {
        snapshot: RoutingSnapshot {
            snapshot_id: format!(
                "routing-timeout-{}",
                NEXT_SNAPSHOT.fetch_add(1, Ordering::Relaxed)
            ),
            captured_at_utc: super::discovery::format_utc(now.as_secs(), now.subsec_nanos()),
            collection_duration_ms: duration_ms,
            namespace,
            source: DiscoverySource::NetlinkRoute,
            stale: true,
            interface_snapshot_id: "unavailable".into(),
            diagnostics: RoutingDiagnostics {
                raw_capture_complete: false,
                ..RoutingDiagnostics::default()
            },
            subsystem_status,
            tables: vec![],
            routes: vec![],
            policy_rules: vec![],
            neighbours: vec![],
            nexthops: vec![],
        },
    }
}

async fn read_dump(
    kind: DumpKind,
    subsystem: &str,
    family: Option<&str>,
    capture_id: &str,
    collection: &mut Collection,
) -> Option<DumpRecords> {
    let started = Instant::now();
    let mut counters = RouteCounters {
        raw_capture_complete: true,
        ..RouteCounters::default()
    };
    let result = raw_route::dump(kind, capture_id, &mut counters).await;
    collection.diagnostics.merge(&counters);
    let elapsed = started.elapsed().as_millis() as u64;
    match result {
        Ok(records) => {
            let count = match &records {
                DumpRecords::Links(rows) => rows.len(),
                DumpRecords::Addresses(rows) => rows.len(),
                DumpRecords::Routes(rows) => rows.len(),
                DumpRecords::Rules(rows) => rows.len(),
                DumpRecords::Neighbours(rows) => rows.len(),
            } as u64;
            collection.statuses.push(status(StatusSpec {
                subsystem,
                family,
                state: RoutingDataState::Complete,
                count,
                duration_ms: elapsed,
                raw_capture_complete: counters.raw_capture_complete,
                warnings: vec![],
                error: None,
            }));
            Some(records)
        }
        Err(error) => {
            collection.diagnostics.raw_capture_complete = false;
            collection
                .statuses
                .push(error_status(subsystem, family, error, elapsed));
            None
        }
    }
}

trait MergeRouteCounters {
    fn merge(&mut self, counters: &RouteCounters);
}

impl MergeRouteCounters for RoutingDiagnostics {
    fn merge(&mut self, value: &RouteCounters) {
        self.requests_sent += value.requests_sent;
        self.datagrams_received += value.datagrams_received;
        self.bytes_received += value.bytes_received;
        self.messages_received += value.messages_received;
        self.newlink_received += value.newlink_received;
        self.newaddr_received += value.newaddr_received;
        self.newroute_received += value.newroute_received;
        self.newrule_received += value.newrule_received;
        self.newneighbour_received += value.newneighbour_received;
        self.newnexthop_received += value.newnexthop_received;
        self.decode_success += value.decode_success;
        self.decode_errors += value.decode_errors;
        self.dump_done += value.dump_done;
        self.dump_interrupted += value.dump_interrupted;
        self.truncated_messages += value.truncated_messages;
        self.sequence_mismatch += value.sequence_mismatch;
        self.kernel_errors += value.kernel_errors;
        self.raw_bytes_captured += value.raw_bytes_captured;
        self.raw_capture_complete &= value.raw_capture_complete;
    }
}

struct StatusSpec<'a> {
    subsystem: &'a str,
    family: Option<&'a str>,
    state: RoutingDataState,
    count: u64,
    duration_ms: u64,
    raw_capture_complete: bool,
    warnings: Vec<String>,
    error: Option<RoutingStructuredError>,
}

fn status(spec: StatusSpec<'_>) -> RoutingSubsystemStatus {
    RoutingSubsystemStatus {
        subsystem: spec.subsystem.into(),
        family: spec.family.map(str::to_owned),
        state: spec.state,
        record_count: spec.count,
        duration_ms: spec.duration_ms,
        raw_capture_complete: spec.raw_capture_complete,
        warnings: spec.warnings,
        error: spec.error,
    }
}

fn error_status(
    subsystem: &str,
    family: Option<&str>,
    error: RouteReadError,
    duration_ms: u64,
) -> RoutingSubsystemStatus {
    let (state, code, retryable) = match error {
        RouteReadError::PermissionDenied => (
            RoutingDataState::PermissionDenied,
            "permission_denied",
            false,
        ),
        RouteReadError::Unsupported => (
            RoutingDataState::Unsupported,
            "unsupported_kernel_operation",
            false,
        ),
        RouteReadError::Timeout => (RoutingDataState::Timeout, "netlink_timeout", true),
        RouteReadError::Decode => (RoutingDataState::Partial, "netlink_decode_error", false),
        RouteReadError::SequenceMismatch => {
            (RoutingDataState::Partial, "netlink_sequence_mismatch", true)
        }
        RouteReadError::Kernel => (RoutingDataState::Unavailable, "kernel_error", false),
        RouteReadError::UnexpectedMessage => (
            RoutingDataState::Partial,
            "unexpected_netlink_message",
            false,
        ),
        RouteReadError::Incomplete => (RoutingDataState::Partial, "dump_incomplete", true),
    };
    status(StatusSpec {
        subsystem,
        family,
        state,
        count: 0,
        duration_ms,
        raw_capture_complete: false,
        warnings: vec![],
        error: Some(RoutingStructuredError {
            code: code.into(),
            retryable,
        }),
    })
}

fn interface_names(links: &[LinkMessage]) -> HashMap<u32, String> {
    links
        .iter()
        .filter_map(|link| {
            let name = link
                .attributes
                .iter()
                .find_map(|attribute| match attribute {
                    LinkAttribute::IfName(value) => Some(value.clone()),
                    _ => None,
                })?;
            Some((link.header.index, name))
        })
        .collect()
}

fn link_identity(links: &[LinkMessage]) -> Vec<(u32, Option<String>)> {
    let mut values = links
        .iter()
        .map(|link| {
            let name = link
                .attributes
                .iter()
                .find_map(|attribute| match attribute {
                    LinkAttribute::IfName(value) => Some(value.clone()),
                    _ => None,
                });
            (link.header.index, name)
        })
        .collect::<Vec<_>>();
    values.sort();
    values
}

fn project_route(
    order: u64,
    family: &str,
    message: &RouteMessage,
    interfaces: &HashMap<u32, String>,
    known_nexthops: &HashSet<u32>,
) -> RouteRecord {
    let mut destination = None;
    let mut source = None;
    let mut gateway = None;
    let mut preferred_source = None;
    let mut input_interface = None;
    let mut output_interface = None;
    let mut metric = None;
    let mut priority = None;
    let mut table = None;
    let mut expires = None;
    let mut nexthop_id = None;
    let mut multipath = Vec::new();
    let mut metrics = Vec::new();
    let mut encapsulation = Vec::new();
    let mut opaque_attributes = Vec::new();
    let mut seen_attributes = HashSet::new();
    for (index, attribute) in message.attributes.iter().enumerate() {
        if !seen_attributes.insert(attribute.kind()) {
            push_opaque(&mut opaque_attributes, "route_duplicate", index, attribute);
            continue;
        }
        match attribute {
            RouteAttribute::Destination(value) => match route_address(value) {
                Some(value) => destination = Some(value),
                None => push_opaque(
                    &mut opaque_attributes,
                    "route_destination",
                    index,
                    attribute,
                ),
            },
            RouteAttribute::Source(value) => match route_address(value) {
                Some(value) => source = Some(value),
                None => push_opaque(&mut opaque_attributes, "route_source", index, attribute),
            },
            RouteAttribute::Gateway(value) => match route_address(value) {
                Some(value) => gateway = Some(value),
                None => push_opaque(&mut opaque_attributes, "route_gateway", index, attribute),
            },
            RouteAttribute::PrefSource(value) => match route_address(value) {
                Some(value) => preferred_source = Some(value),
                None => push_opaque(&mut opaque_attributes, "route_prefsrc", index, attribute),
            },
            RouteAttribute::Iif(value) => input_interface = Some(*value),
            RouteAttribute::Oif(value) => output_interface = Some(*value),
            RouteAttribute::Priority(value) => {
                metric = Some(*value);
                priority = Some(*value);
            }
            RouteAttribute::Table(value) => table = Some(*value),
            RouteAttribute::Expires(value) => expires = Some(u64::from(*value)),
            RouteAttribute::MulticastExpires(value) => expires = Some(*value),
            RouteAttribute::NhId(value) => nexthop_id = Some(*value),
            RouteAttribute::MultiPath(paths) => {
                multipath = paths
                    .iter()
                    .map(|path| project_route_path(path, family, interfaces))
                    .collect();
            }
            RouteAttribute::Metrics(values) => {
                metrics = values
                    .iter()
                    .enumerate()
                    .map(|(index, value)| project_metric(index, value))
                    .collect();
            }
            RouteAttribute::Encap(_) | RouteAttribute::EncapType(_) => {
                push_opaque(&mut encapsulation, "route_encapsulation", index, attribute);
            }
            RouteAttribute::Other(_)
            | RouteAttribute::Via(_)
            | RouteAttribute::NewDestination(_)
            | RouteAttribute::NewDestinationAddress(_)
            | RouteAttribute::TtlPropagate(_)
            | RouteAttribute::Uid(_)
            | RouteAttribute::IpProto(_)
            | RouteAttribute::Sport(_)
            | RouteAttribute::Dport(_)
            | RouteAttribute::Flowlabel(_)
            | RouteAttribute::MfcStats(_)
            | RouteAttribute::CacheInfo(_)
            | RouteAttribute::Preference(_)
            | RouteAttribute::Realm(_)
            | RouteAttribute::Mark(_) => {
                push_opaque(&mut opaque_attributes, "route", index, attribute);
            }
            _ => push_opaque(&mut opaque_attributes, "route", index, attribute),
        }
    }
    let table_id = table.unwrap_or(u32::from(message.header.table));
    let dst_prefix = message.header.destination_prefix_length;
    if destination.is_none() && dst_prefix == 0 {
        destination = Some(match family {
            "ipv4" => "0.0.0.0".to_owned(),
            "ipv6" => "::".to_owned(),
            _ => String::new(),
        });
    }
    let destination = destination.map(|value| format!("{value}/{dst_prefix}"));
    let source = source.map(|value| format!("{value}/{}", message.header.source_prefix_length));
    let mut unresolved = Vec::new();
    if let Some(index) = input_interface
        && !interfaces.contains_key(&index)
    {
        unresolved.push(format!("input_ifindex:{index}"));
    }
    if let Some(index) = output_interface
        && !interfaces.contains_key(&index)
    {
        unresolved.push(format!("output_ifindex:{index}"));
    }
    if let Some(id) = nexthop_id
        && !known_nexthops.contains(&id)
    {
        unresolved.push(format!("nexthop_id:{id}"));
    }
    let mtu = metrics.iter().find_map(|value| {
        (value.name == "mtu")
            .then(|| {
                value
                    .value
                    .as_deref()
                    .and_then(|value| value.parse::<u32>().ok())
            })
            .flatten()
    });
    RouteRecord {
        order,
        family: family.into(),
        table_id,
        destination,
        destination_prefix: dst_prefix,
        source_prefix: message.header.source_prefix_length,
        source,
        gateway,
        preferred_source,
        input_interface,
        input_interface_name: input_interface.and_then(|index| interfaces.get(&index).cloned()),
        output_interface,
        output_interface_name: output_interface.and_then(|index| interfaces.get(&index).cloned()),
        metric,
        priority,
        protocol: protocol_name(message.header.protocol),
        protocol_number: u8::from(message.header.protocol),
        scope: scope_name(message.header.scope),
        scope_number: u8::from(message.header.scope),
        route_type: route_type_name(message.header.kind),
        route_type_number: u8::from(message.header.kind),
        flags: message.header.flags.bits(),
        tos: message.header.tos,
        mtu,
        expires,
        nexthop_id,
        multipath,
        metrics,
        encapsulation,
        opaque_attributes,
        unresolved_references: unresolved,
    }
}

fn project_route_path(
    path: &RouteNextHop,
    family: &str,
    interfaces: &HashMap<u32, String>,
) -> RoutePath {
    let mut gateway = None;
    let mut output_interface = (path.interface_index > 0).then_some(path.interface_index);
    let mut opaque_attributes = Vec::new();
    let mut seen_attributes = HashSet::new();
    for (index, attribute) in path.attributes.iter().enumerate() {
        if !seen_attributes.insert(attribute.kind()) {
            push_opaque(
                &mut opaque_attributes,
                "multipath_duplicate",
                index,
                attribute,
            );
            continue;
        }
        match attribute {
            RouteAttribute::Gateway(value) => match route_address(value) {
                Some(value) => gateway = Some(value),
                None => push_opaque(
                    &mut opaque_attributes,
                    "multipath_gateway",
                    index,
                    attribute,
                ),
            },
            RouteAttribute::Oif(value) => output_interface = Some(*value),
            _ => push_opaque(&mut opaque_attributes, "multipath", index, attribute),
        }
    }
    let _ = family;
    RoutePath {
        gateway,
        output_interface,
        output_interface_name: output_interface.and_then(|value| interfaces.get(&value).cloned()),
        weight: u16::from(path.hops).saturating_add(1),
        flags: path.flags.bits(),
        opaque_attributes,
    }
}

fn project_metric(index: usize, metric: &RouteMetric) -> RouteMetricValue {
    use RouteMetric::*;
    let (name, value) = match metric {
        Lock(v) => ("lock", Some(v.to_string())),
        Mtu(v) => ("mtu", Some(v.to_string())),
        Window(v) => ("window", Some(v.to_string())),
        Rtt(v) => ("rtt", Some(v.to_string())),
        RttVar(v) => ("rttvar", Some(v.to_string())),
        SsThresh(v) => ("ssthresh", Some(v.to_string())),
        Cwnd(v) => ("cwnd", Some(v.to_string())),
        Advmss(v) => ("advmss", Some(v.to_string())),
        Reordering(v) => ("reordering", Some(v.to_string())),
        Hoplimit(v) => ("hoplimit", Some(v.to_string())),
        InitCwnd(v) => ("initcwnd", Some(v.to_string())),
        Features(v) => ("features", Some(v.to_string())),
        RtoMin(v) => ("rto_min", Some(v.to_string())),
        InitRwnd(v) => ("initrwnd", Some(v.to_string())),
        QuickAck(v) => ("quickack", Some(v.to_string())),
        CcAlgo(v) => ("cc_algo", Some(v.clone())),
        FastopenNoCookie(v) => ("fastopen_no_cookie", Some(v.to_string())),
        Other(value) => {
            let mut attributes = Vec::new();
            push_opaque(&mut attributes, "route_metric", index, value);
            return RouteMetricValue {
                name: "unknown".into(),
                value: None,
                opaque: attributes.into_iter().next(),
            };
        }
        _ => ("unknown", None),
    };
    RouteMetricValue {
        name: name.into(),
        value,
        opaque: None,
    }
}

fn project_rule(order: u64, family: &str, message: &RuleMessage) -> PolicyRuleRecord {
    let mut priority = None;
    let mut source = None;
    let mut destination = None;
    let mut input_interface = None;
    let mut output_interface = None;
    let mut fwmark = None;
    let mut fwmask = None;
    let mut table = None;
    let mut goto_priority = None;
    let mut suppress_prefixlength = None;
    let mut suppress_ifgroup = None;
    let mut uid_range = None;
    let mut ip_protocol = None;
    let mut source_port_range = None;
    let mut destination_port_range = None;
    let mut l3mdev = None;
    let mut tunnel_id = None;
    let mut opaque_attributes = Vec::new();
    let mut seen_attributes = HashSet::new();
    for (index, attribute) in message.attributes.iter().enumerate() {
        if !seen_attributes.insert(attribute.kind()) {
            push_opaque(
                &mut opaque_attributes,
                "policy_rule_duplicate",
                index,
                attribute,
            );
            continue;
        }
        match attribute {
            RuleAttribute::Priority(value) => priority = Some(*value),
            RuleAttribute::Source(value) => {
                source = Some(format!("{value}/{}", message.header.src_len));
            }
            RuleAttribute::Destination(value) => {
                destination = Some(format!("{value}/{}", message.header.dst_len));
            }
            RuleAttribute::Iifname(value) => input_interface = Some(value.clone()),
            RuleAttribute::Oifname(value) => output_interface = Some(value.clone()),
            RuleAttribute::FwMark(value) => fwmark = Some(*value),
            RuleAttribute::FwMask(value) => fwmask = Some(*value),
            RuleAttribute::Table(value) => table = Some(*value),
            RuleAttribute::Goto(value) => goto_priority = Some(*value),
            RuleAttribute::SuppressPrefixLen(value) => suppress_prefixlength = Some(*value),
            RuleAttribute::SuppressIfGroup(value) => suppress_ifgroup = Some(*value),
            RuleAttribute::UidRange(value) => {
                uid_range = Some(format!("{}-{}", value.start, value.end));
            }
            RuleAttribute::IpProtocol(value) => ip_protocol = Some(format!("{value:?}")),
            RuleAttribute::SourcePortRange(value) => {
                source_port_range = Some(format!("{}-{}", value.start, value.end));
            }
            RuleAttribute::DestinationPortRange(value) => {
                destination_port_range = Some(format!("{}-{}", value.start, value.end));
            }
            RuleAttribute::L3MDev(value) => l3mdev = Some(*value),
            RuleAttribute::TunId(value) => tunnel_id = Some(*value),
            RuleAttribute::Realm(_) | RuleAttribute::Protocol(_) | RuleAttribute::Other(_) => {
                push_opaque(&mut opaque_attributes, "policy_rule", index, attribute);
            }
            _ => push_opaque(&mut opaque_attributes, "policy_rule", index, attribute),
        }
    }
    PolicyRuleRecord {
        order,
        family: family.into(),
        priority,
        source,
        destination,
        input_interface,
        output_interface,
        fwmark,
        fwmask,
        table_id: table
            .or_else(|| (message.header.table > 0).then_some(u32::from(message.header.table))),
        action: rule_action(message.header.action),
        action_number: u8::from(message.header.action),
        goto_priority,
        suppress_prefixlength,
        suppress_ifgroup,
        uid_range,
        ip_protocol,
        source_port_range,
        destination_port_range,
        l3mdev,
        invert: message.header.flags.contains(RuleFlags::Invert),
        tunnel_id,
        opaque_attributes,
    }
}

fn project_neighbour(
    order: u64,
    message: &NeighbourMessage,
    interfaces: &HashMap<u32, String>,
) -> NeighbourRecord {
    let mut address = None;
    let mut lladdr = None;
    let mut protocol = None;
    let mut probes = None;
    let mut confirmed_raw = None;
    let mut used_raw = None;
    let mut updated_raw = None;
    let mut vlan = None;
    let mut vni = None;
    let mut port = None;
    let mut opaque_attributes = Vec::new();
    let mut seen_attributes = HashSet::new();
    for (index, attribute) in message.attributes.iter().enumerate() {
        if !seen_attributes.insert(attribute.kind()) {
            push_opaque(
                &mut opaque_attributes,
                "neighbour_duplicate",
                index,
                attribute,
            );
            continue;
        }
        match attribute {
            NeighbourAttribute::Destination(value) => match neighbour_address(value) {
                Some(value) => address = Some(value),
                None => push_opaque(
                    &mut opaque_attributes,
                    "neighbour_destination",
                    index,
                    attribute,
                ),
            },
            NeighbourAttribute::LinkLayerAddress(value) => {
                lladdr = (!value.is_empty()).then(|| {
                    value
                        .iter()
                        .map(|v| format!("{v:02x}"))
                        .collect::<Vec<_>>()
                        .join(":")
                });
            }
            NeighbourAttribute::Protocol(value) => protocol = Some(protocol_name(*value)),
            NeighbourAttribute::Probes(value) => probes = Some(*value),
            NeighbourAttribute::CacheInfo(value) => {
                confirmed_raw = Some(value.confirmed);
                used_raw = Some(value.used);
                updated_raw = Some(value.updated);
            }
            NeighbourAttribute::Vlan(value) => vlan = Some(*value),
            NeighbourAttribute::Vni(value) => vni = Some(*value),
            NeighbourAttribute::Port(value) => port = Some(*value),
            _ => push_opaque(&mut opaque_attributes, "neighbour", index, attribute),
        }
    }
    let flags = message.header.flags;
    let index = message.header.ifindex;
    NeighbourRecord {
        order,
        family: family_name(message.header.family),
        address,
        link_layer_address: lladdr,
        ifindex: index,
        interface_name: interfaces.get(&index).cloned(),
        state: neighbour_state(u16::from(message.header.state)),
        state_bits: u16::from(message.header.state),
        flags: flags.bits(),
        router: flags.contains(NeighbourFlags::Router),
        proxy: flags.contains(NeighbourFlags::Proxy),
        protocol,
        probes,
        confirmed_raw,
        used_raw,
        updated_raw,
        vlan,
        vni,
        port,
        kind: route_type_name(message.header.kind),
        opaque_attributes,
        unresolved_interface: !interfaces.contains_key(&index),
        unresolved_references: vec![],
    }
}

fn project_nexthop(
    message: &NexthopMessage,
    interfaces: &HashMap<u32, String>,
) -> Result<NexthopRecord, RouteReadError> {
    let mut id = None;
    let mut oif = None;
    let mut gateway = None;
    let mut blackhole = false;
    let mut group_type = None;
    let mut group = Vec::new();
    let mut opaque_attributes = Vec::new();
    let mut seen_attributes = HashSet::new();
    for attribute in &message.attributes {
        if !seen_attributes.insert(attribute.kind) {
            opaque_attributes.push(raw_attribute_opaque("nexthop_duplicate", attribute));
            continue;
        }
        match attribute.kind {
            1 => id = read_u32(&attribute.value),
            2 if attribute.value.len() % 8 == 0 => {
                for member in attribute.value.chunks_exact(8) {
                    group.push(NexthopGroupMember {
                        id: u32::from_ne_bytes(member[0..4].try_into().unwrap()),
                        weight: u16::from(member[4]).saturating_add(1),
                        opaque_attributes: if member[5..8].iter().any(|byte| *byte != 0) {
                            vec![OpaqueAttribute {
                                scope: "nexthop_group_member_reserved".into(),
                                kind: 0,
                                order: group.len() as u32,
                                encoded_hex: hex(&member[5..8]),
                            }]
                        } else {
                            vec![]
                        },
                    });
                }
            }
            3 if attribute.value.len() >= 2 => {
                let value = u16::from_ne_bytes(attribute.value[0..2].try_into().unwrap());
                group_type = Some(match value {
                    0 => "multipath".into(),
                    1 => "resilient".into(),
                    value => format!("unknown({value})"),
                });
            }
            4 => blackhole = true,
            5 => oif = read_u32(&attribute.value),
            6 => match nexthop_gateway(message.family, &attribute.value) {
                Some(value) => gateway = Some(value),
                None => opaque_attributes.push(raw_attribute_opaque("nexthop_gateway", attribute)),
            },
            _ => opaque_attributes.push(raw_attribute_opaque("nexthop", attribute)),
        }
    }
    Ok(NexthopRecord {
        id: id.ok_or(RouteReadError::Decode)?,
        family: family_number_name(message.family),
        protocol: message.protocol,
        scope: message.scope,
        flags: message.flags,
        blackhole,
        output_interface: oif,
        output_interface_name: oif.and_then(|index| interfaces.get(&index).cloned()),
        gateway,
        group_type,
        group,
        opaque_attributes,
        unresolved_interface: oif.is_some_and(|index| !interfaces.contains_key(&index)),
        unresolved_references: vec![],
    })
}

fn nexthop_id(message: &NexthopMessage) -> Result<u32, ()> {
    message
        .attributes
        .iter()
        .find(|attribute| attribute.kind == 1)
        .and_then(|attribute| read_u32(&attribute.value))
        .ok_or(())
}

fn read_u32(value: &[u8]) -> Option<u32> {
    (value.len() == 4).then(|| u32::from_ne_bytes(value.try_into().unwrap()))
}

fn nexthop_gateway(family: u8, bytes: &[u8]) -> Option<String> {
    match (family, bytes.len()) {
        (2, 4) => Some(IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(bytes).ok()?)).to_string()),
        (10, 16) => Some(IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(bytes).ok()?)).to_string()),
        _ => None,
    }
}

fn route_address(value: &RouteAddress) -> Option<String> {
    match value {
        RouteAddress::Inet(value) => Some(value.to_string()),
        RouteAddress::Inet6(value) => Some(value.to_string()),
        RouteAddress::Mpls(_) | RouteAddress::Other(_) => None,
        _ => None,
    }
}

fn neighbour_address(value: &NeighbourAddress) -> Option<String> {
    match value {
        NeighbourAddress::Inet(value) => Some(value.to_string()),
        NeighbourAddress::Inet6(value) => Some(value.to_string()),
        NeighbourAddress::Other(_) => None,
        _ => None,
    }
}

fn family_name(value: AddressFamily) -> String {
    match value {
        AddressFamily::Inet => "ipv4".into(),
        AddressFamily::Inet6 => "ipv6".into(),
        _ => format!("unknown({value:?})"),
    }
}

fn family_number_name(value: u8) -> String {
    match value {
        2 => "ipv4".into(),
        10 => "ipv6".into(),
        0 => "unspecified".into(),
        _ => format!("unknown({value})"),
    }
}

fn route_type_name(value: RouteType) -> String {
    match value {
        RouteType::Unspec => "unspecified".into(),
        RouteType::Unicast => "unicast".into(),
        RouteType::Local => "local".into(),
        RouteType::Broadcast => "broadcast".into(),
        RouteType::Anycast => "anycast".into(),
        RouteType::Multicast => "multicast".into(),
        RouteType::BlackHole => "blackhole".into(),
        RouteType::Unreachable => "unreachable".into(),
        RouteType::Prohibit => "prohibit".into(),
        RouteType::Throw => "throw".into(),
        RouteType::Nat => "nat".into(),
        RouteType::ExternalResolve => "external_resolve".into(),
        RouteType::Other(value) => format!("unknown({value})"),
        _ => "unknown".into(),
    }
}

fn scope_name(value: RouteScope) -> String {
    match value {
        RouteScope::Universe => "universe".into(),
        RouteScope::Site => "site".into(),
        RouteScope::Link => "link".into(),
        RouteScope::Host => "host".into(),
        RouteScope::NoWhere => "nowhere".into(),
        RouteScope::Other(value) => format!("unknown({value})"),
        _ => "unknown".into(),
    }
}

fn protocol_name(value: RouteProtocol) -> String {
    match value {
        RouteProtocol::Unspec => "unspecified".into(),
        RouteProtocol::IcmpRedirect => "redirect".into(),
        RouteProtocol::Kernel => "kernel".into(),
        RouteProtocol::Boot => "boot".into(),
        RouteProtocol::Static => "static".into(),
        RouteProtocol::Ra => "ra".into(),
        RouteProtocol::Dhcp => "dhcp".into(),
        RouteProtocol::Bgp => "bgp".into(),
        RouteProtocol::Ospf => "ospf".into(),
        RouteProtocol::Rip => "rip".into(),
        RouteProtocol::Babel => "babel".into(),
        RouteProtocol::Gated
        | RouteProtocol::Mrt
        | RouteProtocol::Zebra
        | RouteProtocol::Bird
        | RouteProtocol::DnRouted
        | RouteProtocol::Xorp
        | RouteProtocol::Ntk
        | RouteProtocol::Mrouted
        | RouteProtocol::KeepAlived
        | RouteProtocol::Isis
        | RouteProtocol::Eigrp => format!("{value:?}").to_ascii_lowercase(),
        RouteProtocol::Other(value) => format!("other({value})"),
        _ => "unknown".into(),
    }
}

fn rule_action(value: RuleAction) -> String {
    match value {
        RuleAction::Unspec => "unspecified".into(),
        RuleAction::ToTable => "lookup".into(),
        RuleAction::Goto => "goto".into(),
        RuleAction::Nop => "nop".into(),
        RuleAction::Blackhole => "blackhole".into(),
        RuleAction::Unreachable => "unreachable".into(),
        RuleAction::Prohibit => "prohibit".into(),
        RuleAction::Other(value) => format!("unknown({value})"),
        _ => "unknown".into(),
    }
}

fn neighbour_state(bits: u16) -> String {
    let names = [
        (0x01, "INCOMPLETE"),
        (0x02, "REACHABLE"),
        (0x04, "STALE"),
        (0x08, "DELAY"),
        (0x10, "PROBE"),
        (0x20, "FAILED"),
        (0x40, "NOARP"),
        (0x80, "PERMANENT"),
    ];
    if bits == 0 {
        return "NONE".into();
    }
    let matched = names
        .into_iter()
        .filter(|(flag, _)| bits & flag != 0)
        .map(|(_, name)| name)
        .collect::<Vec<_>>();
    let known = names.iter().fold(0_u16, |mask, (flag, _)| mask | flag);
    if bits & !known != 0 {
        return format!("{}|UNKNOWN({})", matched.join("|"), bits & !known);
    }
    matched.join("|")
}

fn routing_tables(routes: &[RouteRecord], rules: &[PolicyRuleRecord]) -> Vec<RoutingTable> {
    let mut tables = HashMap::<(String, u32), u64>::new();
    for route in routes {
        *tables
            .entry((route.family.clone(), route.table_id))
            .or_default() += 1;
    }
    for rule in rules {
        if let Some(id) = rule.table_id {
            tables.entry((rule.family.clone(), id)).or_default();
        }
    }
    tables
        .into_iter()
        .map(|((family, id), route_count)| RoutingTable {
            id,
            name: match id {
                253 => Some("default".into()),
                254 => Some("main".into()),
                255 => Some("local".into()),
                _ => None,
            },
            family,
            route_count,
        })
        .collect()
}

fn push_opaque<N: Nla>(
    output: &mut Vec<OpaqueAttribute>,
    scope: &str,
    order: usize,
    attribute: &N,
) {
    let mut value = vec![0; attribute.value_len()];
    attribute.emit_value(&mut value);
    let mut encoded = vec![0; 4 + value.len().div_ceil(4) * 4];
    encoded[..2].copy_from_slice(&((4 + value.len()) as u16).to_ne_bytes());
    encoded[2..4].copy_from_slice(&attribute.kind().to_ne_bytes());
    encoded[4..4 + value.len()].copy_from_slice(&value);
    output.push(OpaqueAttribute {
        scope: scope.into(),
        kind: attribute.kind() & 0x3fff,
        order: order as u32,
        encoded_hex: hex(&encoded),
    });
}

fn raw_attribute_opaque(scope: &str, attribute: &RawRouteAttribute) -> OpaqueAttribute {
    let mut encoded = vec![0; 4 + attribute.value.len().div_ceil(4) * 4];
    encoded[..2].copy_from_slice(&((4 + attribute.value.len()) as u16).to_ne_bytes());
    encoded[2..4].copy_from_slice(&(attribute.kind | attribute.flags).to_ne_bytes());
    encoded[4..4 + attribute.value.len()].copy_from_slice(&attribute.value);
    OpaqueAttribute {
        scope: scope.into(),
        kind: attribute.kind,
        order: attribute.order,
        encoded_hex: hex(&encoded),
    }
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(DIGITS[(byte >> 4) as usize] as char);
        output.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;
    use netlink_packet_route::{
        AddressFamily,
        neighbour::{NeighbourAttribute, NeighbourHeader, NeighbourState},
        route::{RouteMessage, RouteNextHop, RouteNextHopFlags},
        rule::{RulePortRange, RuleUidRange},
    };

    #[test]
    fn collection_timeout_is_an_explicit_nonempty_status_not_a_successful_empty_dump() {
        let response = timeout_snapshot(12_000);
        assert!(response.snapshot.stale);
        assert_eq!(response.snapshot.collection_duration_ms, 12_000);
        assert_eq!(response.snapshot.routes.len(), 0);
        assert!(response.snapshot.subsystem_status.iter().all(|status| {
            status.state == RoutingDataState::Timeout
                && status
                    .error
                    .as_ref()
                    .is_some_and(|error| error.code == "routing_collection_timeout")
        }));
        assert!(!response.snapshot.diagnostics.raw_capture_complete);
    }

    #[test]
    fn route_projection_keeps_custom_table_default_and_unknown_protocol() {
        let mut route = RouteMessage::default();
        route.header.address_family = AddressFamily::Inet6;
        route.header.protocol = RouteProtocol::Other(231);
        route.attributes.push(RouteAttribute::Table(65_535));
        let projected = project_route(0, "ipv6", &route, &HashMap::new(), &HashSet::new());
        assert_eq!(projected.table_id, 65_535);
        assert_eq!(projected.destination.as_deref(), Some("::/0"));
        assert_eq!(projected.protocol, "other(231)");
        assert_eq!(projected.gateway, None);
    }

    #[test]
    fn unresolved_interface_and_nexthop_references_are_kept_visible() {
        let mut route = RouteMessage::default();
        route
            .attributes
            .extend([RouteAttribute::Oif(70_001), RouteAttribute::NhId(80_002)]);
        let projected = project_route(0, "ipv4", &route, &HashMap::new(), &HashSet::new());
        assert_eq!(
            projected.unresolved_references,
            ["output_ifindex:70001", "nexthop_id:80002"]
        );
        assert_eq!(projected.output_interface, Some(70_001));
        assert_eq!(projected.nexthop_id, Some(80_002));
    }

    #[test]
    fn duplicate_and_unknown_nested_route_attributes_remain_opaque() {
        let mut route = RouteMessage::default();
        route.header.address_family = AddressFamily::Inet;
        route.header.destination_prefix_length = 24;
        route.header.kind = RouteType::Other(201);
        route.attributes.extend([
            RouteAttribute::Destination(RouteAddress::Inet("198.51.100.0".parse().unwrap())),
            RouteAttribute::Destination(RouteAddress::Inet("203.0.113.0".parse().unwrap())),
            RouteAttribute::Other(netlink_packet_core::DefaultNla::new(
                0x8000 | 6_000,
                vec![1, 2, 3],
            )),
        ]);
        let projected = project_route(0, "ipv4", &route, &HashMap::new(), &HashSet::new());
        assert_eq!(projected.destination.as_deref(), Some("198.51.100.0/24"));
        assert_eq!(projected.route_type, "unknown(201)");
        assert_eq!(projected.opaque_attributes.len(), 2);
        assert_eq!(projected.opaque_attributes[0].scope, "route_duplicate");
        assert_eq!(projected.opaque_attributes[0].kind, 1);
        assert_eq!(projected.opaque_attributes[1].kind, 6_000);
        assert_eq!(projected.opaque_attributes[1].order, 2);
    }

    #[test]
    fn multipath_relationship_and_weight_survive_projection() {
        let mut route = RouteMessage::default();
        let mut path = RouteNextHop::default();
        path.flags = RouteNextHopFlags::Onlink;
        path.hops = 2;
        path.interface_index = 9;
        path.attributes = vec![RouteAttribute::Gateway(RouteAddress::Inet6(
            "fe80::1".parse().unwrap(),
        ))];
        route.attributes.push(RouteAttribute::MultiPath(vec![path]));
        let names = HashMap::from([(9, "fixture9".into())]);
        let projected = project_route(0, "ipv6", &route, &names, &HashSet::new());
        assert_eq!(projected.multipath.len(), 1);
        assert_eq!(projected.multipath[0].weight, 3);
        assert_eq!(projected.multipath[0].gateway.as_deref(), Some("fe80::1"));
        assert_eq!(
            projected.multipath[0].output_interface_name.as_deref(),
            Some("fixture9")
        );
    }

    #[test]
    fn policy_rules_keep_equal_priority_order_and_selectors() {
        let mut first = RuleMessage::default();
        first.header.family = AddressFamily::Inet;
        first.header.flags = RuleFlags::Invert;
        first.attributes.extend([
            RuleAttribute::Priority(100),
            RuleAttribute::FwMark(0x1234),
            RuleAttribute::FwMask(0xffff),
            RuleAttribute::Table(300),
            RuleAttribute::UidRange(RuleUidRange { start: 10, end: 20 }),
            RuleAttribute::SourcePortRange(RulePortRange {
                start: 80,
                end: 443,
            }),
        ]);
        let mut second = RuleMessage::default();
        second.attributes.push(RuleAttribute::Priority(100));
        let projected = [
            project_rule(0, "ipv4", &first),
            project_rule(1, "ipv4", &second),
        ];
        assert_eq!(projected[0].priority, projected[1].priority);
        assert_eq!(projected[0].order, 0);
        assert_eq!(projected[1].order, 1);
        assert!(projected[0].invert);
        assert_eq!(projected[0].table_id, Some(300));
        assert_eq!(projected[0].fwmark, Some(0x1234));
        assert_eq!(projected[0].source_port_range.as_deref(), Some("80-443"));
    }

    #[test]
    fn neighbour_keeps_stale_router_proxy_and_missing_mac() {
        let mut neighbour = NeighbourMessage::default();
        neighbour.header = NeighbourHeader {
            family: AddressFamily::Inet6,
            ifindex: 12,
            state: NeighbourState::Stale,
            flags: NeighbourFlags::Router | NeighbourFlags::Proxy,
            kind: RouteType::Unicast,
        };
        neighbour
            .attributes
            .extend([NeighbourAttribute::Destination(NeighbourAddress::Inet6(
                "fe80::2".parse().unwrap(),
            ))]);
        let projected =
            project_neighbour(0, &neighbour, &HashMap::from([(12, "fixture12".into())]));
        assert_eq!(projected.state, "STALE");
        assert!(projected.router && projected.proxy);
        assert_eq!(projected.link_layer_address, None);
        assert_eq!(projected.updated_raw, None);
        assert!(!projected.unresolved_interface);
    }

    #[test]
    fn nexthop_projection_keeps_group_ids_weights_and_unknown_values() {
        let mut group = Vec::new();
        group.extend_from_slice(&77_u32.to_ne_bytes());
        group.extend_from_slice(&[2, 0, 0, 0]);
        group.extend_from_slice(&88_u32.to_ne_bytes());
        group.extend_from_slice(&[0, 0, 0, 0]);
        let message = NexthopMessage {
            family: 2,
            scope: 0,
            protocol: 4,
            flags: 0,
            attributes: vec![
                RawRouteAttribute {
                    kind: 1,
                    flags: 0,
                    value: 42_u32.to_ne_bytes().to_vec(),
                    order: 0,
                },
                RawRouteAttribute {
                    kind: 2,
                    flags: 0,
                    value: group,
                    order: 1,
                },
                RawRouteAttribute {
                    kind: 3,
                    flags: 0,
                    value: 9_u16.to_ne_bytes().to_vec(),
                    order: 2,
                },
                RawRouteAttribute {
                    kind: 6_000,
                    flags: 0x8000,
                    value: vec![0xaa],
                    order: 3,
                },
            ],
        };
        let projected = project_nexthop(&message, &HashMap::new()).unwrap();
        assert_eq!(projected.id, 42);
        assert_eq!(
            projected
                .group
                .iter()
                .map(|member| member.id)
                .collect::<Vec<_>>(),
            [77, 88]
        );
        assert_eq!(
            projected
                .group
                .iter()
                .map(|member| member.weight)
                .collect::<Vec<_>>(),
            [3, 1]
        );
        assert_eq!(projected.group_type.as_deref(), Some("unknown(9)"));
        assert_eq!(projected.opaque_attributes[0].kind, 6_000);
    }

    #[test]
    fn table_inventory_includes_rule_only_tables_and_ids_above_u8() {
        let rule = PolicyRuleRecord {
            order: 0,
            family: "ipv4".into(),
            priority: None,
            source: None,
            destination: None,
            input_interface: None,
            output_interface: None,
            fwmark: None,
            fwmask: None,
            table_id: Some(700),
            action: "lookup".into(),
            action_number: 1,
            goto_priority: None,
            suppress_prefixlength: None,
            suppress_ifgroup: None,
            uid_range: None,
            ip_protocol: None,
            source_port_range: None,
            destination_port_range: None,
            l3mdev: None,
            invert: false,
            tunnel_id: None,
            opaque_attributes: vec![],
        };
        let tables = routing_tables(&[], &[rule]);
        assert_eq!(tables[0].id, 700);
        assert_eq!(tables[0].route_count, 0);
    }
}
