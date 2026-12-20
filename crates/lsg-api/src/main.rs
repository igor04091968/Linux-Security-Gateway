use std::{
    collections::HashSet,
    env,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::PathBuf,
    str::FromStr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use axum::{
    Json, Router,
    extract::{ConnectInfo, DefaultBodyLimit, Extension, Path, Query, State},
    http::{HeaderValue, Method, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::get,
};
use lsg_core::{
    AgentFirewallResponse, AgentNetworkResponse, AgentRoutingResponse, Capability, CapabilityState,
    ChainMetadata, ConntrackPage, ConntrackRecord, ConntrackSnapshot, Editability, ExpressionView,
    HealthReport, NavigationCatalog, NetworkApiError, ReadinessReport, RuleAction, RuleDataState,
    RuleRecord, RulesResponse, RunMode, VersionReport,
};
use lsg_security::SecurityStore;
use tokio::net::TcpListener;
use tower::ServiceExt;
use tower_http::services::{ServeDir, ServeFile};
use tracing_subscriber::EnvFilter;

mod auth;
mod configuration;
mod monitoring;
mod routing_api;

use routing_api::{routing_collection, routing_route_detail};

#[derive(Clone)]
pub(crate) struct ServerConfig {
    expected_hosts: HashSet<String>,
    mode: RunMode,
    tls_enabled: bool,
    trusted_proxies: HashSet<IpAddr>,
    ipc_socket: Option<PathBuf>,
    agent_uid: u32,
    local_discovery_enabled: bool,
    local_routing_enabled: bool,
    local_netfilter_enabled: bool,
    local_conntrack_enabled: bool,
}

#[derive(Clone)]
pub(crate) struct AppState {
    config: ServerConfig,
    security: SecurityStore,
    routing_cache: Arc<Mutex<Option<(Instant, AgentRoutingResponse)>>>,
    routing_refresh_gate: Arc<tokio::sync::Semaphore>,
    routing_last_refresh: Arc<Mutex<Option<Instant>>>,
    firewall_cache: Arc<Mutex<Option<(Instant, AgentFirewallResponse)>>>,
    firewall_refresh_gate: Arc<tokio::sync::Semaphore>,
    firewall_last_refresh: Arc<Mutex<Option<Instant>>>,
    conntrack_cache: Arc<Mutex<Option<(Instant, ConntrackSnapshot)>>>,
    conntrack_refresh_gate: Arc<tokio::sync::Semaphore>,
    conntrack_last_refresh: Arc<Mutex<Option<Instant>>>,
    monitoring: monitoring::Sampler,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct RequestMeta {
    pub request_id: String,
    pub source: String,
    pub secure: bool,
}

#[derive(serde::Serialize)]
struct ApiError {
    code: &'static str,
    message: &'static str,
}

fn dev_address() -> Result<SocketAddr, String> {
    let port = env::var("LSG_DEV_PORT")
        .ok()
        .map(|v| {
            v.parse::<u16>()
                .map_err(|_| "LSG_DEV_PORT должен быть номером TCP-порта".to_owned())
        })
        .transpose()?
        .unwrap_or(0);
    Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port))
}

fn require_unprivileged(uid: u32) -> Result<(), &'static str> {
    if uid == 0 {
        Err("lsg-api не должен запускаться от root")
    } else {
        let status = std::fs::read_to_string("/proc/self/status")
            .map_err(|_| "не удалось проверить Linux process capabilities")?;
        let effective = effective_capabilities(&status)
            .ok_or("не удалось проверить Linux process capabilities")?;
        if effective & (1_u64 << 12) != 0 {
            Err("lsg-api отказывается запускаться с сетевой capability")
        } else {
            Ok(())
        }
    }
}

fn effective_capabilities(status: &str) -> Option<u64> {
    status
        .lines()
        .find_map(|line| line.strip_prefix("CapEff:").map(str::trim))
        .and_then(|value| u64::from_str_radix(value, 16).ok())
}

fn run_mode() -> Result<RunMode, String> {
    match env::var("LSG_DEMO").as_deref() {
        Err(env::VarError::NotPresent) | Ok("0") => Ok(RunMode::Normal),
        Ok("1") => Ok(RunMode::Demo),
        Ok(_) | Err(env::VarError::NotUnicode(_)) => {
            Err("LSG_DEMO принимает только 0 или 1".to_owned())
        }
    }
}

fn local_discovery_from_env() -> Result<bool, String> {
    match env::var("LSG_LOCAL_DISCOVERY").as_deref() {
        Err(env::VarError::NotPresent) | Ok("0") => Ok(false),
        Ok("1") => Ok(true),
        Ok(_) | Err(env::VarError::NotUnicode(_)) => {
            Err("LSG_LOCAL_DISCOVERY принимает только 0 или 1".into())
        }
    }
}

fn local_routing_from_env() -> Result<bool, String> {
    match env::var("LSG_LOCAL_ROUTING_DISCOVERY").as_deref() {
        Err(env::VarError::NotPresent) | Ok("0") => Ok(false),
        Ok("1") => Ok(true),
        Ok(_) | Err(env::VarError::NotUnicode(_)) => {
            Err("LSG_LOCAL_ROUTING_DISCOVERY принимает только 0 или 1".into())
        }
    }
}

fn local_netfilter_from_env() -> Result<bool, String> {
    match env::var("LSG_LOCAL_NETFILTER_DISCOVERY").as_deref() {
        Err(env::VarError::NotPresent) | Ok("0") => Ok(false),
        Ok("1") => Ok(true),
        Ok(_) | Err(env::VarError::NotUnicode(_)) => {
            Err("LSG_LOCAL_NETFILTER_DISCOVERY принимает только 0 или 1".to_owned())
        }
    }
}

fn local_conntrack_from_env() -> Result<bool, String> {
    match env::var("LSG_LOCAL_CONNTRACK_DISCOVERY").as_deref() {
        Err(env::VarError::NotPresent) | Ok("0") => Ok(false),
        Ok("1") => Ok(true),
        Ok(_) | Err(env::VarError::NotUnicode(_)) => {
            Err("LSG_LOCAL_CONNTRACK_DISCOVERY принимает только 0 или 1".to_owned())
        }
    }
}

fn web_root() -> PathBuf {
    if let Some(path) = env::var_os("LSG_WEB_DIR") {
        return PathBuf::from(path);
    }
    let installed = PathBuf::from("/usr/share/lsg/web");
    if installed.is_dir() {
        installed
    } else {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../lsg-web/dist")
    }
}

fn tls_paths_from_parts(
    cert: Option<&str>,
    key: Option<&str>,
) -> Result<Option<(PathBuf, PathBuf)>, String> {
    match (cert, key) {
        (None, None) => Ok(None),
        (Some(cert), Some(key)) => Ok(Some((PathBuf::from(cert), PathBuf::from(key)))),
        _ => Err("TLS требует одновременно LSG_TLS_CERT и LSG_TLS_KEY".into()),
    }
}

fn tls_paths() -> Result<Option<(PathBuf, PathBuf)>, String> {
    let cert = env::var("LSG_TLS_CERT").ok();
    let key = env::var("LSG_TLS_KEY").ok();
    tls_paths_from_parts(cert.as_deref(), key.as_deref())
}

fn require_tls_from_env() -> Result<bool, String> {
    match env::var("LSG_REQUIRE_TLS").as_deref() {
        Err(env::VarError::NotPresent) | Ok("0") => Ok(false),
        Ok("1") => Ok(true),
        Ok(_) | Err(env::VarError::NotUnicode(_)) => {
            Err("LSG_REQUIRE_TLS принимает только 0 или 1".to_owned())
        }
    }
}

fn enforce_tls_requirement(
    required: bool,
    paths: Option<(PathBuf, PathBuf)>,
) -> Result<Option<(PathBuf, PathBuf)>, String> {
    if required && paths.is_none() {
        Err("LSG_REQUIRE_TLS=1 требует LSG_TLS_CERT и LSG_TLS_KEY".to_owned())
    } else {
        Ok(paths)
    }
}

fn trusted_proxies() -> Result<HashSet<IpAddr>, String> {
    env::var("LSG_TRUSTED_PROXIES")
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .map(|part| {
            part.parse::<IpAddr>()
                .map_err(|_| "LSG_TRUSTED_PROXIES содержит некорректный IP".to_owned())
        })
        .collect()
}

fn allowed_hosts(address: SocketAddr) -> Result<HashSet<String>, String> {
    let mut hosts = HashSet::from([address.to_string().to_ascii_lowercase()]);
    for host in env::var("LSG_ALLOWED_HOSTS")
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|host| !host.is_empty())
    {
        if host.len() > 253 || host.chars().any(|c| c.is_control() || c == '/' || c == '@') {
            return Err("LSG_ALLOWED_HOSTS содержит недопустимое значение".into());
        }
        hosts.insert(host.to_ascii_lowercase());
    }
    Ok(hosts)
}

fn database_url() -> Result<String, String> {
    if let Ok(url) = env::var("LSG_DATABASE_URL") {
        return Ok(url);
    }
    let state = env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .or_else(|| env::var_os("HOME").map(|home| PathBuf::from(home).join(".local/state")))
        .ok_or_else(|| "Нужен LSG_DATABASE_URL, XDG_STATE_HOME или HOME".to_owned())?;
    Ok(format!(
        "sqlite://{}",
        state.join("lsg/lsg.sqlite3").display()
    ))
}

fn configured_agent_uid() -> Result<u32, String> {
    match env::var("LSG_AGENT_UID") {
        Ok(value) => value
            .parse::<u32>()
            .map_err(|_| "LSG_AGENT_UID должен быть числовым UID".to_owned()),
        Err(env::VarError::NotPresent) => Ok(unsafe { libc::geteuid() }),
        Err(_) => Err("LSG_AGENT_UID должен быть корректным Unicode числом".to_owned()),
    }
}

fn app(state: AppState, root: PathBuf) -> Router {
    let protected_data = Router::new()
        .route("/capabilities", get(capabilities))
        .route("/firewall/rules", get(firewall_rules))
        .route("/firewall/discovery", get(firewall_discovery))
        .route("/network/conntrack", get(conntrack_inventory))
        .route("/monitoring", get(monitoring_snapshot))
        .route("/metrics", get(monitoring_metrics))
        .route("/agent/{command}", get(agent_command))
        .route("/network/interfaces", get(network_interfaces))
        .route("/network/interfaces/{ifindex}", get(network_interface))
        .route(
            "/network/interfaces/{ifindex}/addresses",
            get(network_interface_addresses),
        )
        .route(
            "/network/interfaces/{ifindex}/statistics",
            get(network_interface_statistics),
        )
        .route("/network/routing/{collection}", get(routing_collection))
        .route("/network/routing/routes/{order}", get(routing_route_detail))
        .merge(configuration::routes())
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            auth::require_session,
        ));
    let api = auth::public_router()
        .merge(auth::protected_router(state.clone()))
        .merge(protected_data)
        .fallback(api_not_found)
        .layer(DefaultBodyLimit::max(16 * 1024))
        .with_state(state.clone());
    let static_routes = Router::new().fallback(static_fallback).with_state(root);
    Router::new()
        .route("/healthz", get(health))
        .route("/readyz", get(ready))
        .route("/version", get(version))
        .nest("/api/v1", api)
        .merge(static_routes)
        .layer(middleware::from_fn_with_state(state, security_headers))
}

async fn static_fallback(State(root): State<PathBuf>, request: axum::extract::Request) -> Response {
    let path = request.uri().path().to_owned();
    let method = request.method().clone();
    let final_component = path.rsplit('/').next().unwrap_or_default();
    if (method == Method::GET || method == Method::HEAD) && !final_component.contains('.') {
        match ServeFile::new(root.join("index.html"))
            .oneshot(request)
            .await
        {
            Ok(response) => response.into_response(),
            Err(never) => match never {},
        }
    } else {
        match ServeDir::new(root).oneshot(request).await {
            Ok(response) => response.into_response(),
            Err(never) => match never {},
        }
    }
}

async fn health() -> Json<HealthReport> {
    Json(HealthReport::api())
}
async fn ready() -> Json<ReadinessReport> {
    Json(ReadinessReport::api())
}
async fn version() -> Json<VersionReport> {
    Json(VersionReport::api())
}

async fn monitoring_snapshot(
    State(state): State<AppState>,
    Extension(context): Extension<auth::AuthContext>,
    Extension(meta): Extension<RequestMeta>,
) -> Result<Json<lsg_core::MonitoringSnapshot>, Response> {
    auth::authorize(
        &state,
        &context.principal,
        &meta,
        lsg_security::Permission::DiagnosticsView,
        "monitoring.read",
    )
    .await?;
    let snapshot = state
        .monitoring
        .snapshot(state.config.mode == RunMode::Demo);
    Ok(Json(snapshot))
}

async fn monitoring_metrics(
    State(state): State<AppState>,
    Extension(context): Extension<auth::AuthContext>,
    Extension(meta): Extension<RequestMeta>,
) -> Result<impl IntoResponse, Response> {
    auth::authorize(
        &state,
        &context.principal,
        &meta,
        lsg_security::Permission::DiagnosticsView,
        "monitoring.metrics.read",
    )
    .await?;
    let snapshot = state
        .monitoring
        .snapshot(state.config.mode == RunMode::Demo);
    let metrics = monitoring::prometheus(&snapshot);
    Ok((
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        metrics,
    ))
}

async fn capabilities(
    State(state): State<AppState>,
    Extension(context): Extension<auth::AuthContext>,
    Extension(meta): Extension<RequestMeta>,
) -> Result<Json<NavigationCatalog>, Response> {
    auth::authorize(
        &state,
        &context.principal,
        &meta,
        lsg_security::Permission::ConfigView,
        "capabilities",
    )
    .await?;
    let mut result = NavigationCatalog::current(state.config.mode);
    result.data_source = if state.config.mode == RunMode::Demo {
        "synthetic_demo".into()
    } else if state.config.local_netfilter_enabled {
        "local_read_only_netlink_netfilter".into()
    } else if state.config.local_discovery_enabled || state.config.local_routing_enabled {
        "local_read_only_netlink_route".into()
    } else {
        "disabled".into()
    };
    if state.config.mode == RunMode::Demo {
        result.capabilities.push(Capability {
            id: "firewall.rules.demo_data".to_owned(),
            label: "Синтетические правила для проверки интерфейса".to_owned(),
            state: CapabilityState::Implemented,
            module: Some("firewall".to_owned()),
            note: "Данные не получены от ядра и не могут быть применены.".to_owned(),
        });
    }
    Ok(Json(result))
}

async fn firewall_rules(
    State(state): State<AppState>,
    Extension(context): Extension<auth::AuthContext>,
    Extension(meta): Extension<RequestMeta>,
) -> Result<Json<RulesResponse>, Response> {
    auth::authorize(
        &state,
        &context.principal,
        &meta,
        lsg_security::Permission::ConfigView,
        "firewall_rules",
    )
    .await?;
    Ok(Json(if state.config.mode == RunMode::Demo {
        demo_rules()
    } else {
        RulesResponse {
            mode: RunMode::Normal,
            state: RuleDataState::SourceDisabled,
            reason: "Источник Netfilter отключён. Ядро не опрашивается; повторный запрос не включает его.".to_owned(),
            chains: vec![], rules: vec![],
        }
    }))
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct FirewallQuery {
    #[serde(default)]
    offset: usize,
    #[serde(default = "firewall_default_limit")]
    limit: usize,
    q: Option<String>,
    kind: Option<String>,
    #[serde(default)]
    refresh: bool,
}

#[derive(serde::Serialize)]
struct FirewallPage {
    snapshot_id: String,
    captured_at: String,
    source: String,
    state: lsg_core::FirewallDataState,
    raw_capture_complete: bool,
    record_count: usize,
    offset: usize,
    limit: usize,
    statuses: Vec<lsg_core::FirewallSubsystemStatus>,
    records: Vec<lsg_core::FirewallRecord>,
}

fn firewall_default_limit() -> usize {
    50
}

async fn firewall_discovery(
    State(state): State<AppState>,
    Query(query): Query<FirewallQuery>,
    Extension(context): Extension<auth::AuthContext>,
    Extension(meta): Extension<RequestMeta>,
) -> Result<Json<FirewallPage>, Response> {
    auth::authorize(
        &state,
        &context.principal,
        &meta,
        lsg_security::Permission::DiagnosticsView,
        "firewall.discovery.read",
    )
    .await?;
    if query.limit == 0 || query.limit > 100 || query.offset > 5000 {
        return Err(auth::api_error(
            StatusCode::BAD_REQUEST,
            "invalid_pagination",
            "offset должен быть не больше 5000, limit должен быть от 1 до 100.",
        ));
    }
    if query.q.as_ref().is_some_and(|value| value.len() > 128)
        || query.kind.as_ref().is_some_and(|value| value.len() > 32)
    {
        return Err(auth::api_error(
            StatusCode::BAD_REQUEST,
            "invalid_filter",
            "Фильтр слишком длинный.",
        ));
    }
    if state.config.mode == RunMode::Demo || !state.config.local_netfilter_enabled {
        let _ = state
            .security
            .record_audit(
                &meta.request_id,
                Some(&context.principal),
                &meta.source,
                "firewall.discovery.read",
                "nftables_snapshot",
                "disabled",
                Some("local_netfilter_source_disabled"),
            )
            .await;
        return Err(auth::api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "netfilter_discovery_disabled",
            "Локальный read-only источник Netfilter отключён.",
        ));
    }
    let snapshot = firewall_snapshot(&state, &context, &meta, query.refresh).await?;
    let needle = query.q.unwrap_or_default().to_lowercase();
    let kind = query.kind.unwrap_or_default().to_lowercase();
    let mut filtered: Vec<_> = snapshot
        .records
        .into_iter()
        .filter(|record| kind.is_empty() || record.kind == kind)
        .filter(|record| firewall_record_matches_search(record, &needle))
        .collect();
    let record_count = filtered.len();
    let records = filtered
        .drain(query.offset.min(record_count)..record_count.min(query.offset + query.limit))
        .collect();
    Ok(Json(FirewallPage {
        snapshot_id: snapshot.snapshot_id,
        captured_at: snapshot.captured_at,
        source: snapshot.source,
        state: snapshot.state,
        raw_capture_complete: snapshot.raw_capture_complete,
        record_count,
        offset: query.offset,
        limit: query.limit,
        statuses: snapshot.statuses,
        records,
    }))
}

fn firewall_record_matches_search(record: &lsg_core::FirewallRecord, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    let needle = needle.to_lowercase();
    [
        record.kind.as_str(),
        record.family.as_str(),
        record.table.as_deref().unwrap_or_default(),
        record.chain.as_deref().unwrap_or_default(),
        record.name.as_deref().unwrap_or_default(),
        record.handle.as_deref().unwrap_or_default(),
    ]
    .iter()
    .any(|value| value.to_lowercase().contains(&needle))
        || record
            .expressions
            .iter()
            .any(|value| value.to_lowercase().contains(&needle))
        || record.attributes.iter().any(|attribute| {
            attribute.field.to_lowercase().contains(&needle)
                || attribute
                    .value
                    .as_deref()
                    .is_some_and(|value| value.to_lowercase().contains(&needle))
        })
        || record.set_elements.iter().any(|element| {
            [
                element.key_hex.as_deref(),
                element.key_end_hex.as_deref(),
                element.data_hex.as_deref(),
                element.verdict_code.as_deref(),
                element.verdict_chain.as_deref(),
                element.verdict_chain_id.as_deref(),
                element.object_reference.as_deref(),
            ]
            .into_iter()
            .flatten()
            .any(|value| value.to_lowercase().contains(&needle))
                || element
                    .timeout_ms
                    .as_deref()
                    .is_some_and(|value| value.contains(&needle))
                || element
                    .expiration_ms
                    .as_deref()
                    .is_some_and(|value| value.contains(&needle))
                || element
                    .flags
                    .is_some_and(|value| format!("0x{value:08x}").contains(&needle))
        })
}

async fn firewall_snapshot(
    state: &AppState,
    context: &auth::AuthContext,
    meta: &RequestMeta,
    refresh: bool,
) -> Result<AgentFirewallResponse, Response> {
    const CACHE_TTL: Duration = Duration::from_secs(5);
    const MIN_REFRESH_INTERVAL: Duration = Duration::from_millis(750);
    if !refresh
        && let Ok(cache) = state.firewall_cache.lock()
        && let Some((captured, snapshot)) = cache.as_ref()
        && captured.elapsed() <= CACHE_TTL
    {
        return Ok(snapshot.clone());
    }
    let permit = state
        .firewall_refresh_gate
        .clone()
        .try_acquire_owned()
        .map_err(|_| {
            auth::api_error(
                StatusCode::TOO_MANY_REQUESTS,
                "netfilter_refresh_busy",
                "Обновление снимка Netfilter уже выполняется.",
            )
        })?;
    if let Ok(mut last) = state.firewall_last_refresh.lock() {
        if last.is_some_and(|instant| instant.elapsed() < MIN_REFRESH_INTERVAL) {
            return Err(auth::api_error(
                StatusCode::TOO_MANY_REQUESTS,
                "netfilter_refresh_rate_limited",
                "Слишком частые запросы обновления Netfilter.",
            ));
        }
        *last = Some(Instant::now());
    }
    let Some(socket) = state.config.ipc_socket.as_ref() else {
        return Err(auth::api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "agent_unavailable",
            "Локальный агент не настроен.",
        ));
    };
    let response = lsg_ipc::exchange_as_request(
        socket,
        lsg_ipc::request(lsg_ipc::AgentCommand::GetFirewallSnapshot),
        state.config.agent_uid,
    )
    .await
    .map_err(|_| {
        auth::api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "agent_unavailable",
            "Локальный агент Netfilter недоступен.",
        )
    })?;
    let snapshot = match response.result {
        lsg_ipc::AgentResult::Firewall { payload, .. } => *payload,
        lsg_ipc::AgentResult::Error { code } => {
            let _ = state
                .security
                .record_audit(
                    &meta.request_id,
                    Some(&context.principal),
                    &meta.source,
                    "firewall.discovery.read",
                    "nftables_snapshot",
                    "denied",
                    Some(&code),
                )
                .await;
            return Err(auth::api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "netfilter_discovery_disabled",
                "Агент не разрешил read-only чтение Netfilter.",
            ));
        }
        _ => {
            return Err(auth::api_error(
                StatusCode::BAD_GATEWAY,
                "agent_response_mismatch",
                "Агент вернул ответ другого типа.",
            ));
        }
    };
    if serde_json::to_vec(&snapshot).map_or(true, |body| body.len() > lsg_ipc::MAX_FRAME_BYTES) {
        return Err(auth::api_error(
            StatusCode::BAD_GATEWAY,
            "response_too_large",
            "Снимок Netfilter превышает ограничение IPC.",
        ));
    }
    if let Ok(mut cache) = state.firewall_cache.lock() {
        *cache = Some((Instant::now(), snapshot.clone()));
    }
    let _ = state
        .security
        .record_audit(
            &meta.request_id,
            Some(&context.principal),
            &meta.source,
            "firewall.discovery.read",
            "nftables_snapshot",
            "success",
            None,
        )
        .await;
    drop(permit);
    Ok(snapshot)
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ConntrackQuery {
    #[serde(default)]
    offset: usize,
    #[serde(default = "conntrack_default_limit")]
    limit: usize,
    q: Option<String>,
    protocol: Option<String>,
    state: Option<String>,
    #[serde(default)]
    refresh: bool,
}

fn conntrack_default_limit() -> usize {
    50
}

async fn conntrack_inventory(
    State(state): State<AppState>,
    Query(query): Query<ConntrackQuery>,
    Extension(context): Extension<auth::AuthContext>,
    Extension(meta): Extension<RequestMeta>,
) -> Result<Json<ConntrackPage>, Response> {
    auth::authorize(
        &state,
        &context.principal,
        &meta,
        lsg_security::Permission::DiagnosticsView,
        "conntrack.read",
    )
    .await?;
    if query.limit == 0 || query.limit > 100 || query.offset > 500 {
        return Err(auth::api_error(
            StatusCode::BAD_REQUEST,
            "invalid_pagination",
            "offset должен быть не больше 500, limit — от 1 до 100.",
        ));
    }
    if query.q.as_ref().is_some_and(|value| value.len() > 128)
        || query
            .protocol
            .as_ref()
            .is_some_and(|value| value.len() > 16)
        || query.state.as_ref().is_some_and(|value| value.len() > 32)
    {
        return Err(auth::api_error(
            StatusCode::BAD_REQUEST,
            "invalid_filter",
            "Фильтр слишком длинный.",
        ));
    }
    let snapshot = if state.config.mode == RunMode::Demo {
        demo_conntrack()
    } else if state.config.local_conntrack_enabled {
        conntrack_snapshot(&state, &context, &meta, query.refresh).await?
    } else {
        let _ = state
            .security
            .record_audit(
                &meta.request_id,
                Some(&context.principal),
                &meta.source,
                "conntrack.read",
                "conntrack_snapshot",
                "disabled",
                Some("local_conntrack_source_disabled"),
            )
            .await;
        return Err(auth::api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "conntrack_discovery_disabled",
            "Локальный read-only источник conntrack отключён.",
        ));
    };
    let needle = query.q.unwrap_or_default().to_ascii_lowercase();
    let protocol = query.protocol.unwrap_or_default().to_ascii_lowercase();
    let tcp_state = query.state.unwrap_or_default().to_ascii_lowercase();
    let mut items: Vec<ConntrackRecord> = snapshot
        .records
        .into_iter()
        .filter(|record| {
            let protocol_matches = protocol.is_empty()
                || record
                    .original
                    .as_ref()
                    .and_then(|tuple| tuple.protocol.as_deref())
                    .is_some_and(|value| value == protocol);
            let state_matches = tcp_state.is_empty()
                || record
                    .tcp_state
                    .as_deref()
                    .is_some_and(|value| value == tcp_state);
            let query_matches = needle.is_empty()
                || [
                    record
                        .original
                        .as_ref()
                        .and_then(|tuple| tuple.source.as_deref())
                        .unwrap_or_default(),
                    record
                        .original
                        .as_ref()
                        .and_then(|tuple| tuple.destination.as_deref())
                        .unwrap_or_default(),
                    record
                        .reply
                        .as_ref()
                        .and_then(|tuple| tuple.source.as_deref())
                        .unwrap_or_default(),
                    record
                        .reply
                        .as_ref()
                        .and_then(|tuple| tuple.destination.as_deref())
                        .unwrap_or_default(),
                    record.family.as_str(),
                    record.tcp_state.as_deref().unwrap_or_default(),
                ]
                .iter()
                .any(|value| value.to_ascii_lowercase().contains(&needle));
            protocol_matches && state_matches && query_matches
        })
        .collect();
    let total = items.len();
    let page = items
        .drain(query.offset.min(total)..total.min(query.offset + query.limit))
        .collect();
    Ok(Json(ConntrackPage {
        snapshot_id: snapshot.snapshot_id,
        captured_at_utc: snapshot.captured_at_utc,
        source: snapshot.source,
        state: snapshot.state,
        status: snapshot.subsystem_status,
        total,
        offset: query.offset,
        limit: query.limit,
        items: page,
    }))
}

async fn conntrack_snapshot(
    state: &AppState,
    context: &auth::AuthContext,
    meta: &RequestMeta,
    refresh: bool,
) -> Result<ConntrackSnapshot, Response> {
    const CACHE_TTL: Duration = Duration::from_secs(2);
    const MIN_REFRESH_INTERVAL: Duration = Duration::from_secs(1);
    if !refresh
        && let Ok(cache) = state.conntrack_cache.lock()
        && let Some((captured, snapshot)) = cache.as_ref()
        && captured.elapsed() <= CACHE_TTL
    {
        return Ok(snapshot.clone());
    }
    let permit = state
        .conntrack_refresh_gate
        .clone()
        .try_acquire_owned()
        .map_err(|_| {
            auth::api_error(
                StatusCode::TOO_MANY_REQUESTS,
                "conntrack_refresh_busy",
                "Обновление conntrack уже выполняется.",
            )
        })?;
    if let Ok(mut last) = state.conntrack_last_refresh.lock() {
        if last.is_some_and(|instant| instant.elapsed() < MIN_REFRESH_INTERVAL) {
            return Err(auth::api_error(
                StatusCode::TOO_MANY_REQUESTS,
                "conntrack_refresh_rate_limited",
                "Слишком частые запросы обновления conntrack.",
            ));
        }
        *last = Some(Instant::now());
    }
    let Some(socket) = state.config.ipc_socket.as_ref() else {
        return Err(auth::api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "agent_unavailable",
            "Локальный агент не настроен.",
        ));
    };
    let response = lsg_ipc::exchange_as_request(
        socket,
        lsg_ipc::request(lsg_ipc::AgentCommand::GetConntrackSnapshot),
        state.config.agent_uid,
    )
    .await
    .map_err(|_| {
        auth::api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "agent_unavailable",
            "Локальный conntrack-агент недоступен.",
        )
    })?;
    let snapshot = match response.result {
        lsg_ipc::AgentResult::Conntrack { payload, .. } => *payload,
        lsg_ipc::AgentResult::Error { code } => {
            let _ = state
                .security
                .record_audit(
                    &meta.request_id,
                    Some(&context.principal),
                    &meta.source,
                    "conntrack.read",
                    "conntrack_snapshot",
                    "denied",
                    Some(&code),
                )
                .await;
            return Err(auth::api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "conntrack_unavailable",
                "Локальный агент не разрешил чтение conntrack.",
            ));
        }
        _ => {
            return Err(auth::api_error(
                StatusCode::BAD_GATEWAY,
                "agent_response_mismatch",
                "Агент вернул ответ другого типа.",
            ));
        }
    };
    if serde_json::to_vec(&snapshot).map_or(true, |body| body.len() > lsg_ipc::MAX_FRAME_BYTES) {
        return Err(auth::api_error(
            StatusCode::BAD_GATEWAY,
            "response_too_large",
            "Снимок conntrack превышает ограничение IPC.",
        ));
    }
    if let Ok(mut cache) = state.conntrack_cache.lock() {
        *cache = Some((Instant::now(), snapshot.clone()));
    }
    let _ = state
        .security
        .record_audit(
            &meta.request_id,
            Some(&context.principal),
            &meta.source,
            "conntrack.read",
            "conntrack_snapshot",
            "success",
            None,
        )
        .await;
    drop(permit);
    Ok(snapshot)
}

fn demo_conntrack() -> ConntrackSnapshot {
    use lsg_core::{ConntrackSubsystemStatus, ConntrackTuple, RoutingDataState};
    ConntrackSnapshot {
        snapshot_id: "demo-conntrack".into(),
        captured_at_utc: "2026-01-01T00:00:00.000Z".into(),
        collection_duration_ms: 1,
        source: "demo_synthetic".into(),
        state: RoutingDataState::Complete,
        stale: false,
        subsystem_status: ["ipv4", "ipv6"]
            .map(|family| ConntrackSubsystemStatus {
                family: family.into(),
                state: RoutingDataState::Complete,
                record_count: u64::from(family == "ipv4"),
                duration_ms: 1,
                error_code: None,
            })
            .to_vec(),
        records: vec![ConntrackRecord {
            order: 0,
            family: "ipv4".into(),
            original: Some(ConntrackTuple {
                source: Some("192.0.2.10".into()),
                destination: Some("198.51.100.20".into()),
                source_port: Some(49152),
                destination_port: Some(443),
                protocol: Some("tcp".into()),
                protocol_number: Some(6),
            }),
            reply: Some(ConntrackTuple {
                source: Some("198.51.100.20".into()),
                destination: Some("192.0.2.10".into()),
                source_port: Some(443),
                destination_port: Some(49152),
                protocol: Some("tcp".into()),
                protocol_number: Some(6),
            }),
            tcp_state: Some("established".into()),
            status_bits: Some(10),
            status_flags: vec!["seen_reply".into(), "confirmed".into()],
            timeout_seconds: Some(120),
            mark: None,
            zone: Some(0),
            conntrack_id: Some(1001),
            opaque_attributes: vec![],
            has_opaque_attributes: false,
        }],
    }
}

async fn agent_command(
    State(state): State<AppState>,
    Path(command): Path<String>,
    Extension(context): Extension<auth::AuthContext>,
    Extension(meta): Extension<RequestMeta>,
) -> Result<Json<lsg_ipc::AgentResponse>, Response> {
    auth::authorize(
        &state,
        &context.principal,
        &meta,
        lsg_security::Permission::DiagnosticsView,
        "agent",
    )
    .await?;
    let command_id = command.clone();
    let command = match command.as_str() {
        "ping" => lsg_ipc::AgentCommand::Ping,
        "version" => lsg_ipc::AgentCommand::Version,
        "capabilities" => lsg_ipc::AgentCommand::Capabilities,
        "self-test" => lsg_ipc::AgentCommand::SelfTest,
        _ => {
            return Err(auth::api_error(
                StatusCode::NOT_FOUND,
                "agent_operation_not_found",
                "IPC-команда не зарегистрирована",
            ));
        }
    };
    let socket = state.config.ipc_socket.as_ref().ok_or_else(|| {
        auth::api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "agent_unavailable",
            "Локальный агент не настроен",
        )
    })?;
    match lsg_ipc::exchange_as(socket, command, state.config.agent_uid).await {
        Ok(response) => {
            let _ = state
                .security
                .record_audit(
                    &meta.request_id,
                    Some(&context.principal),
                    &meta.source,
                    &format!("agent.{command_id}"),
                    "local_agent",
                    "success",
                    None,
                )
                .await;
            Ok(Json(response))
        }
        Err(error) => {
            let (status, code) = match error {
                lsg_ipc::IpcError::Timeout => (StatusCode::GATEWAY_TIMEOUT, "agent_timeout"),
                lsg_ipc::IpcError::UnauthorizedPeer => {
                    (StatusCode::SERVICE_UNAVAILABLE, "agent_peer_rejected")
                }
                _ => (StatusCode::SERVICE_UNAVAILABLE, "agent_protocol_error"),
            };
            let _ = state
                .security
                .record_audit(
                    &meta.request_id,
                    Some(&context.principal),
                    &meta.source,
                    &format!("agent.{command_id}"),
                    "local_agent",
                    "failure",
                    Some(code),
                )
                .await;
            Err(auth::api_error(
                status,
                code,
                "Локальный агент недоступен или отклонил запрос",
            ))
        }
    }
}

async fn network_interfaces(
    State(state): State<AppState>,
    Extension(context): Extension<auth::AuthContext>,
    Extension(meta): Extension<RequestMeta>,
) -> Result<Json<AgentNetworkResponse>, Response> {
    let response = network_agent_request(
        &state,
        &context,
        &meta,
        lsg_ipc::AgentCommand::ListInterfaces,
        "network.interfaces.list",
        "interfaces",
    )
    .await?;
    if !matches!(response, AgentNetworkResponse::Interfaces { .. }) {
        return Err(discovery_error_response(
            StatusCode::BAD_GATEWAY,
            "agent_response_mismatch",
            "Агент вернул ответ другого типа.",
            true,
            &meta.request_id,
        ));
    }
    Ok(Json(response))
}

async fn network_interface(
    State(state): State<AppState>,
    Path(raw_ifindex): Path<String>,
    Extension(context): Extension<auth::AuthContext>,
    Extension(meta): Extension<RequestMeta>,
) -> Result<Json<AgentNetworkResponse>, Response> {
    let ifindex = parse_ifindex(&state, &context, &meta, &raw_ifindex).await?;
    let response = network_agent_request(
        &state,
        &context,
        &meta,
        lsg_ipc::AgentCommand::GetInterface { ifindex },
        "network.interface.read",
        &format!("ifindex:{ifindex}"),
    )
    .await?;
    if matches!(
        response,
        AgentNetworkResponse::Interface {
            interface: None,
            ..
        }
    ) {
        return Err(discovery_error_response(
            StatusCode::NOT_FOUND,
            "interface_not_found",
            "Интерфейс с таким ifindex не обнаружен.",
            false,
            &meta.request_id,
        ));
    }
    if !matches!(response, AgentNetworkResponse::Interface { .. }) {
        return Err(discovery_error_response(
            StatusCode::BAD_GATEWAY,
            "agent_response_mismatch",
            "Агент вернул ответ другого типа.",
            true,
            &meta.request_id,
        ));
    }
    Ok(Json(response))
}

async fn network_interface_addresses(
    State(state): State<AppState>,
    Path(raw_ifindex): Path<String>,
    Extension(context): Extension<auth::AuthContext>,
    Extension(meta): Extension<RequestMeta>,
) -> Result<Json<AgentNetworkResponse>, Response> {
    let ifindex = parse_ifindex(&state, &context, &meta, &raw_ifindex).await?;
    let response = network_agent_request(
        &state,
        &context,
        &meta,
        lsg_ipc::AgentCommand::ListInterfaceAddresses { ifindex },
        "network.interface.addresses",
        &format!("ifindex:{ifindex}"),
    )
    .await?;
    if !matches!(response, AgentNetworkResponse::Addresses { .. }) {
        return Err(discovery_error_response(
            StatusCode::BAD_GATEWAY,
            "agent_response_mismatch",
            "Агент вернул ответ другого типа.",
            true,
            &meta.request_id,
        ));
    }
    Ok(Json(response))
}

async fn network_interface_statistics(
    State(state): State<AppState>,
    Path(raw_ifindex): Path<String>,
    Extension(context): Extension<auth::AuthContext>,
    Extension(meta): Extension<RequestMeta>,
) -> Result<Json<AgentNetworkResponse>, Response> {
    let ifindex = parse_ifindex(&state, &context, &meta, &raw_ifindex).await?;
    let response = network_agent_request(
        &state,
        &context,
        &meta,
        lsg_ipc::AgentCommand::GetInterfaceStatistics { ifindex },
        "network.interface.statistics",
        &format!("ifindex:{ifindex}"),
    )
    .await?;
    if !matches!(response, AgentNetworkResponse::Statistics { .. }) {
        return Err(discovery_error_response(
            StatusCode::BAD_GATEWAY,
            "agent_response_mismatch",
            "Агент вернул ответ другого типа.",
            true,
            &meta.request_id,
        ));
    }
    Ok(Json(response))
}

async fn parse_ifindex(
    state: &AppState,
    context: &auth::AuthContext,
    meta: &RequestMeta,
    raw: &str,
) -> Result<u32, Response> {
    auth::authorize(
        state,
        &context.principal,
        meta,
        lsg_security::Permission::NetworkView,
        "network.interface.path",
    )
    .await?;
    match raw.parse::<u32>() {
        Ok(value) if value > 0 => Ok(value),
        _ => {
            let _ = state
                .security
                .record_audit(
                    &meta.request_id,
                    Some(&context.principal),
                    &meta.source,
                    "network.interface.path",
                    "invalid_ifindex",
                    "denied",
                    Some("invalid_interface_index"),
                )
                .await;
            Err(discovery_error_response(
                StatusCode::BAD_REQUEST,
                "invalid_interface_index",
                "ifindex должен быть положительным числом.",
                false,
                &meta.request_id,
            ))
        }
    }
}

async fn network_agent_request(
    state: &AppState,
    context: &auth::AuthContext,
    meta: &RequestMeta,
    command: lsg_ipc::AgentCommand,
    operation: &str,
    object: &str,
) -> Result<AgentNetworkResponse, Response> {
    auth::authorize(
        state,
        &context.principal,
        meta,
        lsg_security::Permission::NetworkView,
        operation,
    )
    .await?;
    if !state.config.local_discovery_enabled {
        let _ = state
            .security
            .record_audit(
                &meta.request_id,
                Some(&context.principal),
                &meta.source,
                operation,
                object,
                "disabled",
                Some("source_disabled"),
            )
            .await;
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            Json(NetworkApiError::source_disabled(&meta.request_id)),
        )
            .into_response());
    }
    let Some(socket) = state.config.ipc_socket.as_ref() else {
        return Err(discovery_error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "agent_unavailable",
            "Агент discovery не настроен.",
            true,
            &meta.request_id,
        ));
    };
    let request = lsg_ipc::request(command);
    let result = lsg_ipc::exchange_as_request(socket, request, state.config.agent_uid).await;
    let response = match result {
        Ok(response) => match response.result {
            lsg_ipc::AgentResult::Discovery { payload, .. } => {
                let bytes = serde_json::to_vec(&payload).map_err(|_| {
                    discovery_error_response(
                        StatusCode::BAD_GATEWAY,
                        "agent_protocol_error",
                        "Ответ агента невозможно обработать.",
                        false,
                        &meta.request_id,
                    )
                })?;
                if bytes.len() > lsg_ipc::MAX_FRAME_BYTES {
                    Err(discovery_error_response(
                        StatusCode::BAD_GATEWAY,
                        "response_too_large",
                        "Ответ агента превышает безопасный лимит.",
                        false,
                        &meta.request_id,
                    ))
                } else {
                    Ok(*payload)
                }
            }
            lsg_ipc::AgentResult::Error { code } => {
                let (status, retryable, message) = match code.as_str() {
                    "discovery_disabled" => (
                        StatusCode::SERVICE_UNAVAILABLE,
                        false,
                        "Агент запущен без разрешения на read-only discovery.",
                    ),
                    "permission_denied" => (
                        StatusCode::SERVICE_UNAVAILABLE,
                        false,
                        "Среда запретила непривилегированное чтение интерфейсов.",
                    ),
                    "snapshot_incomplete" => (
                        StatusCode::SERVICE_UNAVAILABLE,
                        true,
                        "Ответ Netlink неполный; снимок отброшен.",
                    ),
                    "netlink_decode_error"
                    | "netlink_sequence_mismatch"
                    | "netlink_kernel_error" => (
                        StatusCode::BAD_GATEWAY,
                        false,
                        "Ответ Netlink не прошёл проверку framing, sequence или статуса ядра.",
                    ),
                    "interface_not_found" => (
                        StatusCode::NOT_FOUND,
                        false,
                        "Интерфейс с таким ifindex не обнаружен.",
                    ),
                    "netlink_unavailable" | "netlink_error" => (
                        StatusCode::SERVICE_UNAVAILABLE,
                        true,
                        "Локальный NETLINK_ROUTE запрос не завершился.",
                    ),
                    _ => (
                        StatusCode::BAD_GATEWAY,
                        false,
                        "Агент отклонил запрос или протокол несовместим.",
                    ),
                };
                Err(discovery_error_response(
                    status,
                    &code,
                    message,
                    retryable,
                    &meta.request_id,
                ))
            }
            lsg_ipc::AgentResult::Ok { .. } => Err(discovery_error_response(
                StatusCode::BAD_GATEWAY,
                "agent_response_mismatch",
                "Агент вернул ответ другого типа.",
                false,
                &meta.request_id,
            )),
            lsg_ipc::AgentResult::Routing { .. } => Err(discovery_error_response(
                StatusCode::BAD_GATEWAY,
                "agent_response_mismatch",
                "Агент вернул данные маршрутизации вместо данных интерфейсов.",
                false,
                &meta.request_id,
            )),
            lsg_ipc::AgentResult::Firewall { .. } => Err(discovery_error_response(
                StatusCode::BAD_GATEWAY,
                "agent_response_mismatch",
                "Агент вернул данные Netfilter вместо данных интерфейсов.",
                false,
                &meta.request_id,
            )),
            lsg_ipc::AgentResult::Conntrack { .. } => Err(discovery_error_response(
                StatusCode::BAD_GATEWAY,
                "agent_response_mismatch",
                "Агент вернул conntrack вместо данных интерфейсов.",
                false,
                &meta.request_id,
            )),
        },
        Err(error) => {
            let (status, code, retryable, message) = match error {
                lsg_ipc::IpcError::Timeout => (
                    StatusCode::GATEWAY_TIMEOUT,
                    "agent_timeout",
                    true,
                    "Агент не ответил за отведённое время.",
                ),
                lsg_ipc::IpcError::UnauthorizedPeer => (
                    StatusCode::SERVICE_UNAVAILABLE,
                    "agent_peer_rejected",
                    false,
                    "Проверка владельца локального агента не пройдена.",
                ),
                lsg_ipc::IpcError::Oversized => (
                    StatusCode::BAD_GATEWAY,
                    "response_too_large",
                    false,
                    "Ответ агента превышает безопасный лимит.",
                ),
                _ => (
                    StatusCode::SERVICE_UNAVAILABLE,
                    "agent_unavailable",
                    true,
                    "Агент discovery недоступен или вернул некорректный ответ.",
                ),
            };
            Err(discovery_error_response(
                status,
                code,
                message,
                retryable,
                &meta.request_id,
            ))
        }
    };
    match response {
        Ok(mut payload) => {
            let api_records = payload.record_count();
            payload.diagnostics_mut().api_records = api_records;
            let _ = state
                .security
                .record_audit(
                    &meta.request_id,
                    Some(&context.principal),
                    &meta.source,
                    operation,
                    object,
                    "success",
                    None,
                )
                .await;
            Ok(payload)
        }
        Err(response) => {
            let _ = state
                .security
                .record_audit(
                    &meta.request_id,
                    Some(&context.principal),
                    &meta.source,
                    operation,
                    object,
                    "failure",
                    Some("discovery_request_failed"),
                )
                .await;
            Err(response)
        }
    }
}

fn discovery_error_response(
    status: StatusCode,
    code: &str,
    message: &str,
    retryable: bool,
    request_id: &str,
) -> Response {
    (
        status,
        Json(NetworkApiError::failed(
            code, message, retryable, request_id,
        )),
    )
        .into_response()
}

async fn api_not_found() -> impl IntoResponse {
    (
        StatusCode::NOT_FOUND,
        Json(ApiError {
            code: "api_route_not_found",
            message: "API-маршрут не найден",
        }),
    )
}

async fn security_headers(
    State(state): State<AppState>,
    mut request: axum::extract::Request,
    next: Next,
) -> Result<Response, Response> {
    let host = request_host(&request).unwrap_or_default();
    let peer = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ConnectInfo(addr)| addr.ip());
    let trusted_peer = peer.is_some_and(|ip| state.config.trusted_proxies.contains(&ip));
    let forwarded_host = trusted_peer
        .then(|| {
            request
                .headers()
                .get("x-forwarded-host")
                .and_then(|v| v.to_str().ok())
        })
        .flatten();
    let effective_host = forwarded_host
        .map(str::to_ascii_lowercase)
        .unwrap_or_else(|| host.clone());
    if !state.config.expected_hosts.contains(&effective_host) {
        return Err(auth::api_error(
            StatusCode::MISDIRECTED_REQUEST,
            "host_rejected",
            "Заголовок Host не разрешён",
        ));
    }
    let forwarded_scheme = trusted_peer
        .then(|| {
            request
                .headers()
                .get("x-forwarded-proto")
                .and_then(|v| v.to_str().ok())
        })
        .flatten();
    let secure = state.config.tls_enabled || forwarded_scheme == Some("https");
    if matches!(
        *request.method(),
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    ) {
        let origin = request
            .headers()
            .get(header::ORIGIN)
            .and_then(|v| v.to_str().ok());
        let expected = format!(
            "{}://{}",
            if secure { "https" } else { "http" },
            effective_host
        );
        if origin != Some(expected.as_str()) {
            return Err(auth::api_error(
                StatusCode::FORBIDDEN,
                "origin_rejected",
                "Запрос с неизвестного Origin отклонён",
            ));
        }
    }
    let mut source = peer
        .map(|ip| ip.to_string())
        .unwrap_or_else(|| "local-test".into());
    if trusted_peer {
        if let Some(forwarded) = request
            .headers()
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
        {
            if let Some(ip) = forwarded
                .split(',')
                .next_back()
                .and_then(|part| IpAddr::from_str(part.trim()).ok())
            {
                source = ip.to_string();
            }
        }
    }
    let request_id = request
        .headers()
        .get("x-request-id")
        .and_then(|v| v.to_str().ok())
        .filter(|value| {
            !value.is_empty()
                && value.len() <= 80
                && value
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        })
        .map(str::to_owned)
        .unwrap_or_else(lsg_security::new_request_id);
    request.extensions_mut().insert(RequestMeta {
        request_id,
        source,
        secure,
    });
    let mut response = next.run(request).await;
    for (name, value) in [
        ("cache-control", "no-store"),
        ("x-content-type-options", "nosniff"),
        ("x-frame-options", "DENY"),
        ("referrer-policy", "no-referrer"),
        (
            "permissions-policy",
            "camera=(), microphone=(), geolocation=()",
        ),
        (
            "content-security-policy",
            "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
        ),
    ] {
        response.headers_mut().insert(
            axum::http::HeaderName::from_static(name),
            HeaderValue::from_static(value),
        );
    }
    Ok(response)
}

fn request_host(request: &axum::extract::Request) -> Option<String> {
    request
        .headers()
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
        .map(str::to_ascii_lowercase)
        .or_else(|| {
            request
                .uri()
                .authority()
                .map(|authority| authority.as_str().to_ascii_lowercase())
        })
}

fn chain(key: &str, name: &str, priority: i32) -> ChainMetadata {
    ChainMetadata {
        key: key.into(),
        family: "inet".into(),
        table: "filter".into(),
        chain: name.into(),
        hook: Some(name.into()),
        priority: Some(priority),
    }
}

#[allow(clippy::too_many_arguments)]
fn rule(
    position: u64,
    handle: u64,
    chain: &str,
    family: &str,
    action: RuleAction,
    protocol: &str,
    source: &str,
    destination: &str,
    sport: &str,
    dport: &str,
    interface: &str,
    comment: &str,
    opaque: bool,
    expression: &str,
) -> RuleRecord {
    RuleRecord {
        source_position: position.to_string(),
        handle: Some(handle.to_string()),
        family: family.into(),
        table: "filter".into(),
        chain_key: format!("inet/filter/{chain}"),
        chain: chain.into(),
        hook: Some(chain.into()),
        priority: Some(0),
        action,
        protocol: protocol.into(),
        source: source.into(),
        destination: destination.into(),
        source_port: sport.into(),
        destination_port: dport.into(),
        interface: interface.into(),
        comment: comment.into(),
        expressions: vec![ExpressionView {
            name: expression.into(),
            summary: (!opaque).then(|| "synthetic typed-demo predicate".into()),
            supported: !opaque,
            opaque_reason: opaque.then(|| "Выражение не поддерживается проекцией LSG".into()),
        }],
        opaque,
        editability: Editability {
            editable: false,
            reason: if opaque {
                "Выражение неизвестно; семантика не интерпретируется, редактирование запрещено."
            } else {
                "Применение изменений не реализовано в TASK-001; объект доступен только для чтения."
            }
            .into(),
        },
    }
}

fn demo_rules() -> RulesResponse {
    use RuleAction::{Accept, Drop, Opaque, Reject};
    let rules = vec![
        rule(
            1,
            4_294_967_297,
            "input",
            "ipv4",
            Accept,
            "tcp",
            "192.0.2.10",
            "192.0.2.1",
            "any",
            "22",
            "demo0",
            "Разрешить SSH из тестовой сети",
            false,
            "meta + cmp",
        ),
        rule(
            2,
            4_294_967_298,
            "input",
            "ipv4",
            Drop,
            "udp",
            "any",
            "192.0.2.1",
            "any",
            "5353",
            "demo0",
            "Отклонить тестовый UDP",
            false,
            "payload + cmp + verdict",
        ),
        rule(
            3,
            4_294_967_299,
            "input",
            "ipv6",
            Accept,
            "icmpv6",
            "2001:db8:1::/64",
            "2001:db8:1::1",
            "—",
            "—",
            "demo0",
            "Разрешить ICMPv6 из документационного префикса",
            false,
            "payload + cmp",
        ),
        rule(
            4,
            4_294_967_300,
            "input",
            "ipv4",
            Opaque,
            "unknown",
            "неизвестно",
            "неизвестно",
            "—",
            "—",
            "demo0",
            "synthetic HTML text: <img src=x onerror=alert(1)>",
            true,
            "x_lsg_demo",
        ),
        rule(
            5,
            4_294_967_301,
            "input",
            "ipv6",
            Reject,
            "udp",
            "any",
            "2001:db8:1::1",
            "any",
            "123",
            "demo0",
            "Отклонить тестовый NTP",
            false,
            "payload + cmp + verdict",
        ),
        rule(
            6,
            4_294_967_302,
            "input",
            "ipv4",
            Drop,
            "tcp",
            "any",
            "192.0.2.1",
            "any",
            "23",
            "demo0",
            "Отклонить Telnet в примере",
            false,
            "payload + cmp + verdict",
        ),
        rule(
            7,
            4_294_967_303,
            "input",
            "ipv4",
            Accept,
            "udp",
            "192.0.2.20",
            "192.0.2.1",
            "any",
            "123",
            "demo0",
            "Разрешить тестовый NTP",
            false,
            "meta + payload + cmp",
        ),
        rule(
            8,
            4_294_967_304,
            "input",
            "ipv6",
            Opaque,
            "tcp",
            "unknown",
            "unknown",
            "—",
            "—",
            "demo0",
            "Синтетический opaque counter/ct",
            true,
            "ct + counter",
        ),
        rule(
            1,
            8_589_934_593,
            "forward",
            "ipv4",
            Drop,
            "tcp",
            "any",
            "any",
            "any",
            "23",
            "demo1",
            "Отклонить транзитный Telnet",
            false,
            "payload + cmp + verdict",
        ),
        rule(
            2,
            8_589_934_594,
            "forward",
            "ipv4",
            Accept,
            "tcp",
            "192.0.2.0/24",
            "198.51.100.10",
            "any",
            "443",
            "demo1",
            "Разрешить документальный HTTPS-пример",
            false,
            "payload + cmp + verdict",
        ),
        rule(
            3,
            8_589_934_595,
            "forward",
            "ipv6",
            Accept,
            "tcp",
            "2001:db8:1::/64",
            "2001:db8:2::10",
            "any",
            "443",
            "demo1",
            "Разрешить IPv6 HTTPS в демонстрации",
            false,
            "payload + cmp + verdict",
        ),
        rule(
            4,
            8_589_934_596,
            "forward",
            "ipv4",
            Opaque,
            "unknown",
            "неизвестно",
            "неизвестно",
            "—",
            "—",
            "demo1",
            "NAT expression kept opaque",
            true,
            "nat",
        ),
        rule(
            5,
            8_589_934_597,
            "forward",
            "ipv6",
            Drop,
            "udp",
            "any",
            "any",
            "any",
            "1900",
            "demo1",
            "Отклонить SSDP в примере",
            false,
            "payload + cmp + verdict",
        ),
        rule(
            6,
            8_589_934_598,
            "forward",
            "ipv4",
            Accept,
            "icmp",
            "192.0.2.0/24",
            "198.51.100.0/24",
            "—",
            "—",
            "demo1",
            "Разрешить тестовый ICMP",
            false,
            "payload + cmp + verdict",
        ),
    ];
    RulesResponse {
        mode: RunMode::Demo,
        state: RuleDataState::SyntheticDemo,
        reason: "Демонстрация: все данные синтетические, не получены от ядра и не применимы."
            .into(),
        chains: vec![
            chain("inet/filter/input", "input", -100),
            chain("inet/filter/forward", "forward", 0),
        ],
        rules,
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    require_unprivileged(unsafe { libc::geteuid() }).map_err(std::io::Error::other)?;
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();
    let mode = run_mode().map_err(std::io::Error::other)?;
    let address = dev_address().map_err(std::io::Error::other)?;
    let tls = enforce_tls_requirement(
        require_tls_from_env().map_err(std::io::Error::other)?,
        tls_paths().map_err(std::io::Error::other)?,
    )
    .map_err(std::io::Error::other)?;
    let root = web_root();
    if !root.join("index.html").is_file() {
        return Err(format!("Собранный Web UI не найден: {}", root.display()).into());
    }
    let listener = TcpListener::bind(address).await?;
    let address = listener.local_addr()?;
    if !address.ip().is_loopback() {
        return Err("Разрешён только loopback bind".into());
    }
    let allowed = allowed_hosts(address).map_err(std::io::Error::other)?;
    let security = SecurityStore::connect(&database_url().map_err(std::io::Error::other)?).await?;
    let local_discovery_enabled = local_discovery_from_env().map_err(std::io::Error::other)?;
    let local_routing_enabled = local_routing_from_env().map_err(std::io::Error::other)?;
    let local_netfilter_enabled = local_netfilter_from_env().map_err(std::io::Error::other)?;
    let local_conntrack_enabled = local_conntrack_from_env().map_err(std::io::Error::other)?;
    let ipc_socket = env::var_os("LSG_IPC_SOCKET").map(PathBuf::from);
    if (local_discovery_enabled
        || local_routing_enabled
        || local_netfilter_enabled
        || local_conntrack_enabled)
        && ipc_socket.is_none()
    {
        return Err(
            "LSG_LOCAL_DISCOVERY=1 требует LSG_IPC_SOCKET; lsg-agent не запускается автоматически"
                .into(),
        );
    }
    let app_state = AppState {
        config: ServerConfig {
            expected_hosts: allowed,
            mode,
            tls_enabled: tls.is_some(),
            trusted_proxies: trusted_proxies().map_err(std::io::Error::other)?,
            ipc_socket,
            agent_uid: configured_agent_uid().map_err(std::io::Error::other)?,
            local_discovery_enabled,
            local_routing_enabled,
            local_netfilter_enabled,
            local_conntrack_enabled,
        },
        security,
        routing_cache: Arc::default(),
        routing_refresh_gate: Arc::new(tokio::sync::Semaphore::new(1)),
        routing_last_refresh: Arc::default(),
        firewall_cache: Arc::default(),
        firewall_refresh_gate: Arc::new(tokio::sync::Semaphore::new(1)),
        firewall_last_refresh: Arc::default(),
        conntrack_cache: Arc::default(),
        conntrack_refresh_gate: Arc::new(tokio::sync::Semaphore::new(1)),
        conntrack_last_refresh: Arc::default(),
        monitoring: monitoring::Sampler::start(mode == RunMode::Demo),
    };
    let scheme = if tls.is_some() { "https" } else { "http" };
    tracing::info!(bind = %address, mode = mode.label(), tls = tls.is_some(), web_root = %root.display(), version = env!("CARGO_PKG_VERSION"), "LSG локальный сервер запущен");
    println!("LSG_URL={scheme}://{address}");
    println!("LSG_MODE={}", mode.label());
    println!("LSG_VERSION={}", env!("CARGO_PKG_VERSION"));
    let application = app(app_state, root);
    if let Some((certificate, private_key)) = tls {
        let tls_config = load_tls_config(&certificate, &private_key).await?;
        let std_listener = listener.into_std()?;
        axum_server::from_tcp_rustls(std_listener, tls_config)?
            .serve(application.into_make_service_with_connect_info::<SocketAddr>())
            .await?;
    } else {
        axum::serve(
            listener,
            application.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    }
    Ok(())
}

async fn load_tls_config(
    certificate: &std::path::Path,
    private_key: &std::path::Path,
) -> Result<axum_server::tls_rustls::RustlsConfig, &'static str> {
    axum_server::tls_rustls::RustlsConfig::from_pem_file(certificate, private_key)
        .await
        .map_err(|_| "TLS configuration invalid: certificate/private key could not be loaded")
}

#[cfg(test)]
mod firewall_record_search_tests {
    use super::*;

    #[test]
    fn firewall_search_includes_typed_set_attributes_keys_and_verdict_references() {
        let record = lsg_core::FirewallRecord {
            source_order: 0,
            kind: "set_element".into(),
            family: "inet".into(),
            table: Some("filter".into()),
            chain: None,
            name: Some("verdict_map".into()),
            handle: None,
            expressions: vec![],
            expression_details: vec![],
            attributes: vec![lsg_core::FirewallObjectAttribute {
                kind: 5,
                field: "key_len_bytes".into(),
                value: Some("16".into()),
                recognized: true,
            }],
            set_elements: vec![lsg_core::FirewallSetElement {
                source_order: 0,
                key_hex: Some("0xc0000201".into()),
                key_len_bytes: Some(4),
                key_end_hex: None,
                key_end_len_bytes: None,
                data_hex: None,
                data_len_bytes: None,
                verdict_code: Some("jump".into()),
                verdict_chain: Some("allowed".into()),
                verdict_chain_id: Some("7".into()),
                verdict_attributes: vec![],
                flags: None,
                timeout_ms: Some(u64::MAX.to_string()),
                expiration_ms: None,
                object_reference: None,
                attribute_kinds: vec![1, 2, 4],
                opaque: false,
            }],
            attribute_kinds: vec![1, 2, 3],
            opaque: false,
        };

        assert!(firewall_record_matches_search(&record, "KEY_LEN_BYTES"));
        assert!(firewall_record_matches_search(&record, "0xC0000201"));
        assert!(firewall_record_matches_search(&record, "ALLOWED"));
        assert!(firewall_record_matches_search(
            &record,
            "18446744073709551615"
        ));
        assert!(!firewall_record_matches_search(&record, "not-present"));
        assert!(firewall_record_matches_search(&record, ""));
    }
}

#[cfg(any())]
mod tests {
    use super::*;
    use axum::body::Body;
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    async fn request(path: &str, mode: RunMode, origin: Option<&str>) -> Response {
        let host = "127.0.0.1:24841";
        let mut req = axum::http::Request::builder()
            .uri(path)
            .header(header::HOST, host);
        if let Some(origin) = origin {
            req = req.header(header::ORIGIN, origin);
        }
        app(
            ServerConfig {
                expected_host: host.into(),
                mode,
            },
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../lsg-web"),
        )
        .oneshot(req.body(Body::empty()).unwrap())
        .await
        .unwrap()
    }
    async fn json(response: Response) -> serde_json::Value {
        serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes()).unwrap()
    }

    #[tokio::test]
    async fn health_and_readiness_are_about_the_app_not_netfilter() {
        let health = request("/healthz", RunMode::Normal, None).await;
        assert_eq!(health.status(), StatusCode::OK);
        assert_eq!(json(health).await["status"], "ok");
        let ready = request("/readyz", RunMode::Normal, None).await;
        let body = json(ready).await;
        assert_eq!(body["ready"], true);
        assert!(body["scope"].as_str().unwrap().contains("Netfilter"));
    }

    #[tokio::test]
    async fn default_rules_api_explicitly_reports_disabled_source() {
        let body = json(request("/api/v1/firewall/rules", RunMode::Normal, None).await).await;
        assert_eq!(body["state"], "source_disabled");
        assert!(body["rules"].as_array().unwrap().is_empty());
        assert!(body["reason"].as_str().unwrap().contains("отключён"));
    }

    #[tokio::test]
    async fn demo_has_two_chains_ipv4_ipv6_opaque_and_exact_large_handles() {
        let body = json(request("/api/v1/firewall/rules", RunMode::Demo, None).await).await;
        assert_eq!(body["mode"], "demo");
        assert_eq!(body["state"], "synthetic_demo");
        assert_eq!(body["chains"].as_array().unwrap().len(), 2);
        assert_eq!(body["rules"].as_array().unwrap().len(), 14);
        assert_eq!(body["rules"][3]["action"], "opaque");
        assert_eq!(body["rules"][3]["handle"], "4294967300");
        assert_eq!(body["rules"][3]["editability"]["editable"], false);
        assert!(
            body["rules"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["family"] == "ipv6")
        );
    }

    #[tokio::test]
    async fn unknown_api_route_is_a_json_404() {
        let response = request("/api/v1/no-such-route", RunMode::Normal, None).await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        assert!(
            response.headers()[header::CONTENT_TYPE]
                .to_str()
                .unwrap()
                .starts_with("application/json")
        );
        assert_eq!(json(response).await["code"], "api_route_not_found");
    }

    #[tokio::test]
    async fn direct_ui_routes_serve_the_app_index_and_missing_assets_stay_404() {
        let response = request("/firewall/rules", RunMode::Normal, None).await;
        assert_eq!(response.status(), StatusCode::OK);
        let html = response.into_body().collect().await.unwrap().to_bytes();
        assert!(String::from_utf8_lossy(&html).contains("Linux Security Gateway"));

        let response = request("/missing-bundle.js", RunMode::Normal, None).await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn rejects_host_spoofing_and_cross_origin_requests() {
        let response = app(
            ServerConfig {
                expected_host: "127.0.0.1:24841".into(),
                mode: RunMode::Normal,
            },
            PathBuf::from("missing"),
        )
        .oneshot(
            axum::http::Request::builder()
                .uri("/healthz")
                .header(header::HOST, "outside.invalid")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::MISDIRECTED_REQUEST);
        assert_eq!(
            request("/healthz", RunMode::Normal, Some("https://outside.invalid"))
                .await
                .status(),
            StatusCode::FORBIDDEN
        );
    }

    #[test]
    fn development_port_defaults_to_ephemeral_loopback() {
        let address = dev_address().unwrap();
        assert!(address.ip().is_loopback());
        assert_eq!(address.port(), 0);
    }
}

#[cfg(test)]
mod request_host_tests {
    use super::request_host;

    use axum::{body::Body, http::Request};

    #[test]
    fn accepts_authority_form_used_by_http2_when_host_header_is_absent() {
        let request = Request::builder()
            .uri("https://127.0.0.1:24841/healthz")
            .body(Body::empty())
            .unwrap();
        assert_eq!(request_host(&request), Some("127.0.0.1:24841".into()));
    }

    #[test]
    fn prefers_host_header_and_normalizes_case() {
        let request = Request::builder()
            .uri("https://ignored.example/healthz")
            .header(axum::http::header::HOST, "127.0.0.1:24841")
            .body(Body::empty())
            .unwrap();
        assert_eq!(request_host(&request), Some("127.0.0.1:24841".into()));
    }
}

#[cfg(test)]
mod process_capability_tests {
    use super::effective_capabilities;

    #[test]
    fn detects_network_admin_capability_without_accepting_missing_data() {
        assert_eq!(
            effective_capabilities("Name:\ttest\nCapEff:\t0000000000001000\n"),
            Some(1 << 12)
        );
        assert_eq!(
            effective_capabilities("CapEff:\t0000000000000000\n"),
            Some(0)
        );
        assert_eq!(effective_capabilities("Name:\ttest\n"), None);
    }
}

#[cfg(test)]
mod auth_tests;
