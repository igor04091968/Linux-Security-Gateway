use std::{time::Duration, time::Instant};

use axum::{
    Json,
    extract::{Extension, Path, Query, State},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use lsg_core::{
    AgentRoutingResponse, RoutingDataState, RoutingSnapshot, RoutingSubsystemStatus, RunMode,
};
use serde::Deserialize;

use crate::{AppState, RequestMeta, auth};

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RoutingQuery {
    offset: Option<String>,
    limit: Option<String>,
    q: Option<String>,
    family: Option<String>,
    table: Option<String>,
    interface: Option<String>,
    gateway: Option<String>,
    protocol: Option<String>,
    route_type: Option<String>,
    refresh: Option<bool>,
}

#[derive(serde::Serialize)]
pub(super) struct RoutingCollectionResponse {
    snapshot_id: String,
    captured_at_utc: String,
    collection_duration_ms: u64,
    source: &'static str,
    state: &'static str,
    status: Vec<RoutingSubsystemStatus>,
    diagnostics: lsg_core::RoutingDiagnostics,
    total: usize,
    offset: usize,
    limit: usize,
    items: Vec<serde_json::Value>,
}

#[derive(serde::Serialize)]
struct RoutingApiError {
    code: &'static str,
    message: &'static str,
    request_id: String,
    state: &'static str,
}

pub(super) async fn routing_collection(
    State(state): State<AppState>,
    Path(collection): Path<String>,
    Query(query): Query<RoutingQuery>,
    Extension(context): Extension<auth::AuthContext>,
    Extension(meta): Extension<RequestMeta>,
) -> Result<Json<RoutingCollectionResponse>, Response> {
    auth::authorize(
        &state,
        &context.principal,
        &meta,
        lsg_security::Permission::DiagnosticsView,
        "network.routing.read",
    )
    .await?;
    let limit = parse_pagination_value(query.limit.as_deref(), 50, "limit", &meta.request_id)?;
    let offset = parse_pagination_value(query.offset.as_deref(), 0, "offset", &meta.request_id)?;
    validate_query(&query, limit, offset, &meta.request_id)?;
    let snapshot = if state.config.mode == RunMode::Demo {
        None
    } else {
        Some(fetch_routing_snapshot(&state, &context, &meta, query.refresh.unwrap_or(false)).await?)
    };
    let (mut items, snapshot_id, captured_at_utc, duration, source, status, mut diagnostics) =
        match snapshot {
            Some(response) => {
                let snapshot = response.snapshot;
                let items = routing_items(&collection, &snapshot).ok_or_else(|| {
                    api_error(
                        StatusCode::NOT_FOUND,
                        "routing_collection_not_found",
                        "Раздел маршрутизации не найден.",
                        &meta.request_id,
                        "unavailable",
                    )
                })?;
                (
                    items,
                    snapshot.snapshot_id,
                    snapshot.captured_at_utc,
                    snapshot.collection_duration_ms,
                    "netlink_route",
                    snapshot.subsystem_status,
                    snapshot.diagnostics,
                )
            }
            None => {
                let items = demo_routing_items(&collection).ok_or_else(|| {
                    api_error(
                        StatusCode::NOT_FOUND,
                        "routing_collection_not_found",
                        "Раздел маршрутизации не найден.",
                        &meta.request_id,
                        "unavailable",
                    )
                })?;
                (
                    items,
                    "demo-routing-1".into(),
                    "2026-01-01T00:00:00Z".into(),
                    0,
                    "synthetic_demo",
                    vec![],
                    lsg_core::RoutingDiagnostics::default(),
                )
            }
        };
    items.retain(|item| routing_item_matches(item, &query));
    let total = items.len();
    let items: Vec<serde_json::Value> = items.into_iter().skip(offset).take(limit).collect();
    diagnostics.api_records = items.len() as u64;
    let view_state = if source == "synthetic_demo" {
        "complete"
    } else {
        collection_state(&collection, &status)
    };
    audit_routing_read(&state, &context, &meta, &format!("routing/{collection}")).await;
    Ok(Json(RoutingCollectionResponse {
        snapshot_id,
        captured_at_utc,
        collection_duration_ms: duration,
        source,
        state: view_state,
        status,
        diagnostics,
        total,
        offset,
        limit,
        items,
    }))
}

async fn audit_routing_read(
    state: &AppState,
    context: &auth::AuthContext,
    meta: &RequestMeta,
    object: &str,
) {
    let _ = state
        .security
        .record_audit(
            &meta.request_id,
            Some(&context.principal),
            &meta.source,
            "network.routing.read",
            object,
            "success",
            None,
        )
        .await;
}

pub(super) async fn routing_route_detail(
    State(state): State<AppState>,
    Path(raw_order): Path<String>,
    Query(query): Query<RoutingQuery>,
    Extension(context): Extension<auth::AuthContext>,
    Extension(meta): Extension<RequestMeta>,
) -> Result<Json<serde_json::Value>, Response> {
    auth::authorize(
        &state,
        &context.principal,
        &meta,
        lsg_security::Permission::DiagnosticsView,
        "network.routing.route.detail",
    )
    .await?;
    let order = raw_order.parse::<u64>().map_err(|_| {
        api_error(
            StatusCode::BAD_REQUEST,
            "invalid_route_order",
            "Индекс маршрута некорректен.",
            &meta.request_id,
            "partial",
        )
    })?;
    if state.config.mode == RunMode::Demo {
        let item = demo_routing_items("routes")
            .and_then(|items| {
                items
                    .into_iter()
                    .find(|item| item["order"].as_u64() == Some(order))
            })
            .ok_or_else(|| {
                api_error(
                    StatusCode::NOT_FOUND,
                    "route_not_found",
                    "Маршрут не найден.",
                    &meta.request_id,
                    "unavailable",
                )
            })?;
        audit_routing_read(&state, &context, &meta, "routing/routes/detail").await;
        return Ok(Json(item));
    }
    let snapshot =
        fetch_routing_snapshot(&state, &context, &meta, query.refresh.unwrap_or(false)).await?;
    let item = snapshot
        .snapshot
        .routes
        .iter()
        .find(|route| route.order == order)
        .and_then(|route| serde_json::to_value(route).ok())
        .ok_or_else(|| {
            api_error(
                StatusCode::NOT_FOUND,
                "route_not_found",
                "Маршрут не найден.",
                &meta.request_id,
                "unavailable",
            )
        })?;
    audit_routing_read(&state, &context, &meta, "routing/routes/detail").await;
    Ok(Json(item))
}

fn validate_query(
    query: &RoutingQuery,
    limit: usize,
    offset: usize,
    request_id: &str,
) -> Result<(), Response> {
    if !(1..=100).contains(&limit) || offset > 100_000 {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "invalid_pagination",
            "Параметры пагинации вне допустимого диапазона.",
            request_id,
            "partial",
        ));
    }
    if query.q.as_ref().is_some_and(|v| v.len() > 128)
        || query
            .table
            .as_ref()
            .is_some_and(|v| v.len() > 10 || v.parse::<u32>().is_err())
        || query.interface.as_ref().is_some_and(|v| v.len() > 64)
        || query.gateway.as_ref().is_some_and(|v| v.len() > 64)
        || query.protocol.as_ref().is_some_and(|v| v.len() > 32)
        || query.route_type.as_ref().is_some_and(|v| v.len() > 32)
        || query
            .family
            .as_ref()
            .is_some_and(|v| !matches!(v.as_str(), "ipv4" | "ipv6"))
    {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "invalid_filter",
            "Фильтр имеет недопустимый формат или длину.",
            request_id,
            "partial",
        ));
    }
    Ok(())
}

fn parse_pagination_value(
    value: Option<&str>,
    default: usize,
    field: &'static str,
    request_id: &str,
) -> Result<usize, Response> {
    value
        .map_or(Ok(default), |value| {
            value.parse::<usize>().map_err(|_| {
                api_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_pagination",
                    "Параметры пагинации должны быть целыми числами.",
                    request_id,
                    "partial",
                )
            })
        })
        .and_then(|parsed| {
            let outside_limit = field == "limit" && !(1..=100).contains(&parsed);
            let outside_offset = field == "offset" && parsed > 100_000;
            if outside_limit || outside_offset {
                Err(api_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_pagination",
                    "Параметры пагинации вне допустимого диапазона.",
                    request_id,
                    "partial",
                ))
            } else {
                Ok(parsed)
            }
        })
}

async fn fetch_routing_snapshot(
    state: &AppState,
    context: &auth::AuthContext,
    meta: &RequestMeta,
    force: bool,
) -> Result<AgentRoutingResponse, Response> {
    if !state.config.local_routing_enabled {
        return Err(api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "source_disabled",
            "Чтение маршрутизации отключено; включите LOCAL READ-ONLY явно.",
            &meta.request_id,
            "disabled",
        ));
    }
    if !force
        && let Some((captured, snapshot)) = state
            .routing_cache
            .lock()
            .ok()
            .and_then(|cache| cache.clone())
        && captured.elapsed() < Duration::from_secs(3)
    {
        return Ok(snapshot);
    }
    if force {
        let now = Instant::now();
        if let Ok(mut last) = state.routing_last_refresh.lock() {
            if last.is_some_and(|previous| previous.elapsed() < Duration::from_secs(2)) {
                return Err(api_error(
                    StatusCode::TOO_MANY_REQUESTS,
                    "refresh_rate_limited",
                    "Повторное обновление доступно через две секунды.",
                    &meta.request_id,
                    "partial",
                ));
            }
            *last = Some(now);
        }
    }
    let permit = state
        .routing_refresh_gate
        .clone()
        .try_acquire_owned()
        .map_err(|_| {
            api_error(
                StatusCode::TOO_MANY_REQUESTS,
                "refresh_in_progress",
                "Снимок маршрутизации уже обновляется.",
                &meta.request_id,
                "partial",
            )
        })?;
    let socket = state.config.ipc_socket.as_ref().ok_or_else(|| {
        api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "agent_unavailable",
            "Локальный агент маршрутизации не настроен.",
            &meta.request_id,
            "unavailable",
        )
    })?;
    let result = lsg_ipc::exchange_as_request(
        socket,
        lsg_ipc::request(lsg_ipc::AgentCommand::GetRoutingSnapshot),
        state.config.agent_uid,
    )
    .await;
    drop(permit);
    let response = match result {
        Ok(response) => match response.result {
            lsg_ipc::AgentResult::Routing { payload, .. } => *payload,
            lsg_ipc::AgentResult::Error { code } if code == "routing_discovery_disabled" => {
                return Err(api_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "agent_discovery_disabled",
                    "Агент запущен без routing read-only capability.",
                    &meta.request_id,
                    "disabled",
                ));
            }
            lsg_ipc::AgentResult::Error { .. } => {
                return Err(api_error(
                    StatusCode::BAD_GATEWAY,
                    "agent_routing_error",
                    "Агент отклонил запрос чтения маршрутизации.",
                    &meta.request_id,
                    "unavailable",
                ));
            }
            _ => {
                return Err(api_error(
                    StatusCode::BAD_GATEWAY,
                    "agent_response_mismatch",
                    "Ответ агента имеет неверный тип.",
                    &meta.request_id,
                    "unavailable",
                ));
            }
        },
        Err(lsg_ipc::IpcError::Timeout) => {
            return Err(api_error(
                StatusCode::GATEWAY_TIMEOUT,
                "agent_timeout",
                "Истекло время ожидания агента.",
                &meta.request_id,
                "timeout",
            ));
        }
        Err(_) => {
            return Err(api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "agent_unavailable",
                "Локальный агент маршрутизации недоступен.",
                &meta.request_id,
                "unavailable",
            ));
        }
    };
    if serde_json::to_vec(&response).map_or(true, |body| body.len() > lsg_ipc::MAX_FRAME_BYTES) {
        return Err(api_error(
            StatusCode::BAD_GATEWAY,
            "response_too_large",
            "Снимок превышает безопасный лимит IPC.",
            &meta.request_id,
            "partial",
        ));
    }
    if let Ok(mut cache) = state.routing_cache.lock() {
        *cache = Some((Instant::now(), response.clone()));
    }
    let _ = state
        .security
        .record_audit(
            &meta.request_id,
            Some(&context.principal),
            &meta.source,
            "network.routing.refresh",
            "routing_snapshot",
            "success",
            None,
        )
        .await;
    Ok(response)
}

fn api_error(
    status: StatusCode,
    code: &'static str,
    message: &'static str,
    request_id: &str,
    state: &'static str,
) -> Response {
    (
        status,
        Json(RoutingApiError {
            code,
            message,
            request_id: request_id.to_owned(),
            state,
        }),
    )
        .into_response()
}

fn routing_items(collection: &str, snapshot: &RoutingSnapshot) -> Option<Vec<serde_json::Value>> {
    let value = match collection {
        "routes" => serde_json::to_value(&snapshot.routes).ok()?,
        "tables" => serde_json::to_value(&snapshot.tables).ok()?,
        "policy-rules" => serde_json::to_value(&snapshot.policy_rules).ok()?,
        "neighbours" => serde_json::to_value(&snapshot.neighbours).ok()?,
        "nexthops" => serde_json::to_value(&snapshot.nexthops).ok()?,
        _ => return None,
    };
    value.as_array().cloned()
}

fn collection_state(collection: &str, statuses: &[RoutingSubsystemStatus]) -> &'static str {
    let matching: Vec<_> = statuses
        .iter()
        .filter(|status| match collection {
            "routes" => status.subsystem == "routes",
            "tables" => matches!(status.subsystem.as_str(), "routes" | "policy_rules"),
            "policy-rules" => status.subsystem == "policy_rules",
            "neighbours" => status.subsystem == "neighbours",
            "nexthops" => status.subsystem == "nexthops",
            _ => false,
        })
        .collect();
    if matching.is_empty() {
        return "unavailable";
    }
    if matching
        .iter()
        .all(|status| status.state == RoutingDataState::Complete)
    {
        return "complete";
    }
    for (state, label) in [
        (RoutingDataState::Timeout, "timeout"),
        (RoutingDataState::PermissionDenied, "permission_denied"),
        (RoutingDataState::Unsupported, "unsupported"),
        (RoutingDataState::Stale, "stale"),
        (RoutingDataState::Disabled, "disabled"),
    ] {
        if matching.iter().any(|status| status.state == state) {
            return label;
        }
    }
    if matching
        .iter()
        .all(|status| status.state == RoutingDataState::Unavailable)
    {
        "unavailable"
    } else {
        "partial"
    }
}

fn routing_item_matches(item: &serde_json::Value, query: &RoutingQuery) -> bool {
    let field = |key: &str| {
        item.get(key)
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
    };
    if query
        .family
        .as_deref()
        .is_some_and(|value| field("family") != value)
    {
        return false;
    }
    if let Some(table) = query
        .table
        .as_deref()
        .and_then(|value| value.parse::<u32>().ok())
        && item
            .get("table_id")
            .or_else(|| item.get("id"))
            .and_then(serde_json::Value::as_u64)
            != Some(u64::from(table))
    {
        return false;
    }
    if query.interface.as_deref().is_some_and(|value| {
        ![
            "output_interface_name",
            "input_interface_name",
            "output_interface",
            "input_interface",
            "interface_name",
        ]
        .iter()
        .any(|key| field(key).eq_ignore_ascii_case(value))
    }) {
        return false;
    }
    if let Some(value) = query.gateway.as_deref() {
        let direct_match = field("gateway").eq_ignore_ascii_case(value);
        let multipath_match = item
            .get("multipath")
            .and_then(serde_json::Value::as_array)
            .is_some_and(|paths| {
                paths.iter().any(|path| {
                    path.get("gateway")
                        .and_then(serde_json::Value::as_str)
                        .is_some_and(|gateway| gateway.eq_ignore_ascii_case(value))
                })
            });
        if !direct_match && !multipath_match {
            return false;
        }
    }
    if query
        .protocol
        .as_deref()
        .is_some_and(|value| !field("protocol").eq_ignore_ascii_case(value))
    {
        return false;
    }
    if query
        .route_type
        .as_deref()
        .is_some_and(|value| !field("route_type").eq_ignore_ascii_case(value))
    {
        return false;
    }
    query.q.as_deref().is_none_or(|needle| {
        item.to_string()
            .to_lowercase()
            .contains(&needle.to_lowercase())
    })
}

fn demo_routing_items(collection: &str) -> Option<Vec<serde_json::Value>> {
    Some(match collection {
        "routes" => vec![
            serde_json::json!({"order":0,"family":"ipv4","table_id":254,"destination":"0.0.0.0/0","destination_prefix":0,"gateway":"192.0.2.1","output_interface":2,"output_interface_name":"demo0","metric":100,"protocol":"static","scope":"universe","route_type":"unicast","multipath":[],"unresolved_references":[]}),
            serde_json::json!({"order":1,"family":"ipv4","table_id":256,"destination":"198.51.100.0/24","destination_prefix":24,"gateway":null,"output_interface":3,"output_interface_name":"demo1","metric":20,"protocol":"kernel","scope":"link","route_type":"unicast","multipath":[{"gateway":"198.51.100.1","output_interface":3,"weight":1,"flags":0},{"gateway":"198.51.100.2","output_interface":4,"weight":2,"flags":1}],"opaque_attributes":[{"scope":"route","kind":6000,"order":7,"encoded_hex":"0800701701020304"}],"unresolved_references":[]}),
            serde_json::json!({"order":2,"family":"ipv6","table_id":254,"destination":"::/0","destination_prefix":0,"gateway":"2001:db8::1","output_interface":2,"output_interface_name":"demo0","metric":50,"protocol":"ra","scope":"universe","route_type":"unicast","multipath":[],"unresolved_references":[]}),
            serde_json::json!({"order":3,"family":"ipv6","table_id":255,"destination":"::1/128","destination_prefix":128,"gateway":null,"output_interface":1,"output_interface_name":"lo","metric":null,"protocol":"kernel","scope":"host","route_type":"local","multipath":[],"unresolved_references":[]}),
        ],
        "tables" => vec![
            serde_json::json!({"id":254,"name":"main","family":"ipv4","route_count":1}),
            serde_json::json!({"id":256,"name":null,"family":"ipv4","route_count":1}),
            serde_json::json!({"id":254,"name":"main","family":"ipv6","route_count":1}),
        ],
        "policy-rules" => vec![
            serde_json::json!({"order":0,"family":"ipv4","priority":100,"source":"198.51.100.0/24","destination":null,"input_interface":"demo1","fwmark":7,"fwmask":255,"table_id":256,"action":"lookup","action_number":1,"invert":false,"opaque_attributes":[]}),
            serde_json::json!({"order":1,"family":"ipv6","priority":100,"source":null,"destination":null,"input_interface":null,"output_interface":null,"fwmark":null,"fwmask":null,"table_id":254,"action":"lookup","action_number":1,"invert":false,"opaque_attributes":[]}),
        ],
        "neighbours" => vec![
            serde_json::json!({"order":0,"family":"ipv4","address":"192.0.2.20","link_layer_address":"02:00:00:00:00:20","ifindex":2,"interface_name":"demo0","state":"STALE","state_bits":4,"flags":0,"router":false,"proxy":false,"kind":"unicast","opaque_attributes":[],"unresolved_interface":false,"unresolved_references":[]}),
            serde_json::json!({"order":1,"family":"ipv6","address":"2001:db8::20","link_layer_address":null,"ifindex":2,"interface_name":"demo0","state":"REACHABLE","state_bits":2,"flags":0,"router":true,"proxy":false,"kind":"unicast","opaque_attributes":[],"unresolved_interface":false,"unresolved_references":[]}),
        ],
        "nexthops" => vec![
            serde_json::json!({"id":42,"family":"ipv4","protocol":4,"scope":0,"flags":0,"blackhole":false,"output_interface":2,"output_interface_name":"demo0","gateway":"192.0.2.1","group_type":"multipath","group":[{"id":43,"weight":1,"opaque_attributes":[]}],"opaque_attributes":[],"unresolved_interface":false,"unresolved_references":[]}),
        ],
        _ => return None,
    })
}
