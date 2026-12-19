use std::{
    env,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::PathBuf,
};

use axum::{
    Json, Router,
    extract::State,
    http::{HeaderValue, Method, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::get,
};
use lsg_core::{
    Capability, CapabilityState, ChainMetadata, Editability, ExpressionView, HealthReport,
    NavigationCatalog, ReadinessReport, RuleAction, RuleDataState, RuleRecord, RulesResponse,
    RunMode, VersionReport,
};
use tokio::net::TcpListener;
use tower::ServiceExt;
use tower_http::services::{ServeDir, ServeFile};
use tracing_subscriber::EnvFilter;

#[derive(Clone)]
struct ServerConfig {
    expected_host: String,
    mode: RunMode,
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

fn run_mode() -> Result<RunMode, String> {
    match env::var("LSG_DEMO").as_deref() {
        Err(env::VarError::NotPresent) | Ok("0") => Ok(RunMode::Normal),
        Ok("1") => Ok(RunMode::Demo),
        Ok(_) | Err(env::VarError::NotUnicode(_)) => {
            Err("LSG_DEMO принимает только 0 или 1".to_owned())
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

fn app(config: ServerConfig, root: PathBuf) -> Router {
    let api = Router::new()
        .route("/capabilities", get(capabilities))
        .route("/firewall/rules", get(firewall_rules))
        .fallback(api_not_found)
        .with_state(config.clone());
    let static_routes = Router::new().fallback(static_fallback).with_state(root);
    Router::new()
        .route("/healthz", get(health))
        .route("/readyz", get(ready))
        .route("/version", get(version))
        .nest("/api/v1", api)
        .merge(static_routes)
        .layer(middleware::from_fn_with_state(config, security_headers))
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

async fn capabilities(State(config): State<ServerConfig>) -> Json<NavigationCatalog> {
    let mut result = NavigationCatalog::current(config.mode);
    if config.mode == RunMode::Demo {
        result.capabilities.push(Capability {
            id: "firewall.rules.demo_data".to_owned(),
            label: "Синтетические правила для проверки интерфейса".to_owned(),
            state: CapabilityState::Implemented,
            module: Some("firewall".to_owned()),
            note: "Данные не получены от ядра и не могут быть применены.".to_owned(),
        });
    }
    Json(result)
}

async fn firewall_rules(State(config): State<ServerConfig>) -> Json<RulesResponse> {
    Json(if config.mode == RunMode::Demo {
        demo_rules()
    } else {
        RulesResponse {
            mode: RunMode::Normal,
            state: RuleDataState::SourceDisabled,
            reason: "Источник Netfilter отключён. Ядро не опрашивается; повторный запрос не включает его.".to_owned(),
            chains: vec![], rules: vec![],
        }
    })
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
    State(config): State<ServerConfig>,
    request: axum::extract::Request,
    next: Next,
) -> Result<Response, StatusCode> {
    if request
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        != Some(config.expected_host.as_str())
    {
        return Err(StatusCode::MISDIRECTED_REQUEST);
    }
    if let Some(origin) = request.headers().get(header::ORIGIN) {
        if origin.to_str().map_err(|_| StatusCode::FORBIDDEN)?
            != format!("http://{}", config.expected_host)
        {
            return Err(StatusCode::FORBIDDEN);
        }
    }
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
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();
    let mode = run_mode().map_err(std::io::Error::other)?;
    let address = dev_address().map_err(std::io::Error::other)?;
    let root = web_root();
    if !root.join("index.html").is_file() {
        return Err(format!("Собранный Web UI не найден: {}", root.display()).into());
    }
    let listener = TcpListener::bind(address).await?;
    let address = listener.local_addr()?;
    if !address.ip().is_loopback() {
        return Err("Разрешён только loopback bind".into());
    }
    tracing::info!(bind = %address, mode = mode.label(), web_root = %root.display(), version = env!("CARGO_PKG_VERSION"), "LSG локальный сервер запущен");
    println!("LSG_URL=http://{address}");
    println!("LSG_MODE={}", mode.label());
    axum::serve(
        listener,
        app(
            ServerConfig {
                expected_host: address.to_string(),
                mode,
            },
            root,
        ),
    )
    .with_graceful_shutdown(async {
        let _ = tokio::signal::ctrl_c().await;
    })
    .await?;
    Ok(())
}

#[cfg(test)]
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
