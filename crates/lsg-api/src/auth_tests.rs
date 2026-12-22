use super::*;
use axum::{body::Body, http::Request};
use http_body_util::BodyExt;
use lsg_security::{LoginGrant, Role, SecurityStore};
use rand_core::{OsRng, RngCore};
use std::sync::OnceLock;
use tower::ServiceExt;

const HOST: &str = "127.0.0.1:24841";

fn generated_password() -> String {
    let mut rng = OsRng;
    let mut password = String::with_capacity(64);
    for _ in 0..4 {
        use std::fmt::Write as _;
        write!(password, "{:016x}", rng.next_u64()).expect("writing to a String cannot fail");
    }
    password
}

fn test_password() -> &'static str {
    static PASSWORD: OnceLock<String> = OnceLock::new();
    PASSWORD.get_or_init(generated_password)
}

fn replacement_password() -> &'static str {
    static PASSWORD: OnceLock<String> = OnceLock::new();
    PASSWORD.get_or_init(generated_password)
}

fn invalid_password() -> &'static str {
    static PASSWORD: OnceLock<String> = OnceLock::new();
    PASSWORD.get_or_init(generated_password)
}

async fn fixture(mode: RunMode, role: Role) -> (Router, SecurityStore, LoginGrant) {
    fixture_with_discovery(mode, role, false, None).await
}

async fn fixture_with_discovery(
    mode: RunMode,
    role: Role,
    local_discovery_enabled: bool,
    ipc_socket: Option<PathBuf>,
) -> (Router, SecurityStore, LoginGrant) {
    let security = SecurityStore::connect("sqlite::memory:").await.unwrap();
    security
        .initialize_admin("owner", test_password())
        .await
        .unwrap();
    let username = if role == Role::SuperAdmin {
        "owner"
    } else {
        "test-user"
    };
    if role != Role::SuperAdmin {
        security
            .create_user(username, test_password(), role)
            .await
            .unwrap();
    }
    let grant = security
        .login(username, test_password(), "127.0.0.1", "offline test")
        .await
        .unwrap()
        .unwrap();
    let state = AppState {
        config: ServerConfig {
            expected_hosts: HashSet::from([HOST.to_ascii_lowercase()]),
            mode,
            tls_enabled: false,
            trusted_proxies: HashSet::new(),
            ipc_socket,
            agent_uid: unsafe { libc::geteuid() },
            local_discovery_enabled,
            local_routing_enabled: false,
            local_netfilter_enabled: false,
            local_conntrack_enabled: false,
        },
        security: security.clone(),
        routing_cache: Arc::default(),
        routing_refresh_gate: Arc::new(tokio::sync::Semaphore::new(1)),
        routing_last_refresh: Arc::default(),
        firewall_cache: Arc::default(),
        firewall_refresh_gate: Arc::new(tokio::sync::Semaphore::new(1)),
        firewall_last_refresh: Arc::default(),
        conntrack_cache: Arc::default(),
        conntrack_refresh_gate: Arc::new(tokio::sync::Semaphore::new(1)),
        conntrack_last_refresh: Arc::default(),
        monitoring: monitoring::Sampler::default(),
    };
    (
        app(
            state,
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../lsg-web"),
        ),
        security,
        grant,
    )
}

async fn send(
    router: &Router,
    method: Method,
    path: &str,
    token: Option<&str>,
    csrf: Option<&str>,
    body: Option<serde_json::Value>,
    origin: Option<&str>,
) -> Response {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header(header::HOST, HOST);
    if let Some(token) = token {
        request = request.header(header::COOKIE, format!("lsg_session={token}"));
    }
    if let Some(csrf) = csrf {
        request = request.header("x-csrf-token", csrf);
    }
    if let Some(origin) = origin {
        request = request.header(header::ORIGIN, origin);
    }
    if body.is_some() {
        request = request.header(header::CONTENT_TYPE, "application/json");
    }
    router
        .clone()
        .oneshot(
            request
                .body(
                    body.map(|v| Body::from(serde_json::to_vec(&v).unwrap()))
                        .unwrap_or_else(Body::empty),
                )
                .unwrap(),
        )
        .await
        .unwrap()
}

async fn json(response: Response) -> serde_json::Value {
    serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes()).unwrap()
}

fn local_origin() -> String {
    format!("http://{HOST}")
}

#[tokio::test]
async fn health_readiness_and_unknown_api_route_keep_their_contract() {
    let (router, _, _) = fixture(RunMode::Normal, Role::SuperAdmin).await;
    assert_eq!(
        json(send(&router, Method::GET, "/healthz", None, None, None, None).await).await["status"],
        "ok"
    );
    let ready = json(send(&router, Method::GET, "/readyz", None, None, None, None).await).await;
    assert_eq!(ready["ready"], true);
    assert!(ready["scope"].as_str().unwrap().contains("Netfilter"));
    let missing = send(
        &router,
        Method::GET,
        "/api/v1/missing",
        None,
        None,
        None,
        None,
    )
    .await;
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);
    assert!(
        missing.headers()[header::CONTENT_TYPE]
            .to_str()
            .unwrap()
            .starts_with("application/json")
    );
}

#[tokio::test]
async fn configuration_candidate_api_validates_and_never_offers_apply() {
    let (router, security, grant) = fixture(RunMode::Normal, Role::SuperAdmin).await;
    let running = json(
        send(
            &router,
            Method::GET,
            "/api/v1/configuration/running",
            Some(&grant.token),
            None,
            None,
            None,
        )
        .await,
    )
    .await;
    assert_eq!(running["state"], "not_adopted");
    assert!(running["revision"].is_null());
    let desired = json(
        send(
            &router,
            Method::GET,
            "/api/v1/configuration/desired",
            Some(&grant.token),
            None,
            None,
            None,
        )
        .await,
    )
    .await;
    assert_eq!(desired["status"], "empty");
    assert!(desired["revision"].is_null());

    let create = send(
        &router,
        Method::POST,
        "/api/v1/configuration/candidates",
        Some(&grant.token),
        Some(&grant.csrf_token),
        Some(serde_json::json!({
            "expected_base_revision": null,
            "model": {
                "schema_version": 1,
                "objects": [{
                    "kind": "interface",
                    "id": "lan",
                    "name": "enp2s0",
                    "mtu": 1500,
                    "enabled": true
                }]
            }
        })),
        Some(&local_origin()),
    )
    .await;
    assert_eq!(create.status(), StatusCode::CREATED);
    let created = json(create).await;
    let candidate_id = created["candidate_id"].as_str().unwrap();
    assert_eq!(created["state"], "draft");
    assert_eq!(created["object_count"], 1);
    assert!(created.get("model").is_none());
    assert!(created["validation_valid"].is_null());
    let page = json(
        send(
            &router,
            Method::GET,
            "/api/v1/configuration/candidates?limit=10&offset=0",
            Some(&grant.token),
            None,
            None,
            None,
        )
        .await,
    )
    .await;
    assert_eq!(page["items"].as_array().unwrap().len(), 1);
    assert!(page["items"][0].get("model").is_none());

    let diff = json(
        send(
            &router,
            Method::GET,
            &format!("/api/v1/configuration/candidates/{candidate_id}/diff"),
            Some(&grant.token),
            None,
            None,
            None,
        )
        .await,
    )
    .await;
    assert_eq!(diff["preview_only"], true);
    assert_eq!(diff["apply_available"], false);
    assert_eq!(diff["diff"]["changes"][0]["change"], "added");

    let validate = send(
        &router,
        Method::POST,
        &format!("/api/v1/configuration/candidates/{candidate_id}/validate"),
        Some(&grant.token),
        Some(&grant.csrf_token),
        None,
        Some(&local_origin()),
    )
    .await;
    assert_eq!(validate.status(), StatusCode::OK);
    let validation = json(validate).await;
    assert_eq!(validation["validation"]["valid"], true);
    assert_eq!(validation["apply_available"], false);
    assert_eq!(
        validation["validation_scope"],
        "offline_schema_and_reference_checks_only"
    );

    let loaded = security
        .configuration_candidate(candidate_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(loaded.state, "schema_validated");

    let commit = send(
        &router,
        Method::POST,
        &format!("/api/v1/configuration/candidates/{candidate_id}/commit"),
        Some(&grant.token),
        Some(&grant.csrf_token),
        Some(serde_json::json!({})),
        Some(&local_origin()),
    )
    .await;
    assert_eq!(commit.status(), StatusCode::OK);
    let committed = json(commit).await;
    assert_eq!(committed["state"], "stored_desired_not_applied");
    assert_eq!(committed["apply_available"], false);
    assert_eq!(committed["revision"]["revision"], 1);
    let running_after_commit = json(
        send(
            &router,
            Method::GET,
            "/api/v1/configuration/running",
            Some(&grant.token),
            None,
            None,
            None,
        )
        .await,
    )
    .await;
    assert_eq!(running_after_commit["state"], "not_adopted");
    assert!(running_after_commit["revision"].is_null());
    let desired_after_commit = json(
        send(
            &router,
            Method::GET,
            "/api/v1/configuration/desired",
            Some(&grant.token),
            None,
            None,
            None,
        )
        .await,
    )
    .await;
    assert_eq!(desired_after_commit["revision"], 1);
    assert_eq!(desired_after_commit["status"], "stored_desired_not_applied");
}

#[tokio::test]
async fn configuration_candidate_api_enforces_role_scope_and_revision() {
    let (router, _, grant) = fixture(RunMode::Normal, Role::NetworkAdmin).await;
    let firewall_candidate = send(
        &router,
        Method::POST,
        "/api/v1/configuration/candidates",
        Some(&grant.token),
        Some(&grant.csrf_token),
        Some(serde_json::json!({
            "expected_base_revision": null,
            "model": {
                "schema_version": 1,
                "objects": [{
                    "kind": "firewall_rule",
                    "id": "deny-forward",
                    "chain": "forward",
                    "family": "ipv4",
                    "ordinal": 10,
                    "source": {"kind":"any"},
                    "destination": {"kind":"any"},
                    "protocol": "any",
                    "action": "drop"
                }]
            }
        })),
        Some(&local_origin()),
    )
    .await;
    assert_eq!(firewall_candidate.status(), StatusCode::FORBIDDEN);

    let stale_base = send(
        &router,
        Method::POST,
        "/api/v1/configuration/candidates",
        Some(&grant.token),
        Some(&grant.csrf_token),
        Some(serde_json::json!({
            "expected_base_revision": 44,
            "model": {"schema_version":1,"objects":[]}
        })),
        Some(&local_origin()),
    )
    .await;
    assert_eq!(stale_base.status(), StatusCode::CONFLICT);
}

#[tokio::test]
async fn read_only_role_cannot_commit_a_validated_desired_revision() {
    let (router, security, grant) = fixture(RunMode::Normal, Role::ReadOnly).await;
    let owner_id: String = sqlx::query_scalar("SELECT user_id FROM users WHERE username='owner'")
        .fetch_one(security.pool())
        .await
        .unwrap();
    let owner = lsg_security::Principal {
        user_id: owner_id,
        username: "owner".into(),
        role: Role::SuperAdmin,
    };
    let model = lsg_core::ConfigDocument::default();
    let candidate = security
        .create_configuration_candidate(&model, None, &owner, "seed-candidate", "test")
        .await
        .unwrap();
    security
        .save_configuration_validation(
            &candidate.candidate_id,
            &model.validate(),
            &owner,
            "seed-validation",
            "test",
        )
        .await
        .unwrap();
    let response = send(
        &router,
        Method::POST,
        &format!(
            "/api/v1/configuration/candidates/{}/commit",
            candidate.candidate_id
        ),
        Some(&grant.token),
        Some(&grant.csrf_token),
        Some(serde_json::json!({})),
        Some(&local_origin()),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        security
            .configuration_desired_state()
            .await
            .unwrap()
            .revision,
        None
    );
}

#[tokio::test]
async fn monitoring_is_session_protected_and_marks_unimplemented_network_collectors() {
    let (router, _, grant) = fixture(RunMode::Normal, Role::ReadOnly).await;
    let anonymous = send(
        &router,
        Method::GET,
        "/api/v1/monitoring",
        None,
        None,
        None,
        None,
    )
    .await;
    assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);

    let response = send(
        &router,
        Method::GET,
        "/api/v1/monitoring",
        Some(&grant.token),
        None,
        None,
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = json(response).await;
    assert_eq!(body["source"], "local_procfs");
    assert_eq!(body["state"], "partial");
    assert_eq!(body["collectors"].as_array().unwrap().len(), 5);
    assert!(
        body["collectors"]
            .as_array()
            .unwrap()
            .iter()
            .any(|collector| {
                collector["collector"] == "routing" && collector["state"] == "not_implemented"
            })
    );
    assert_eq!(body.get("hostname"), None);
    assert_eq!(body.get("raw_datagrams"), None);
}

#[tokio::test]
async fn prometheus_metrics_require_diagnostics_permission_and_omit_missing_samples() {
    let (router, _, grant) = fixture(RunMode::Demo, Role::ReadOnly).await;
    let anonymous = send(
        &router,
        Method::GET,
        "/api/v1/metrics",
        None,
        None,
        None,
        None,
    )
    .await;
    assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);

    let response = send(
        &router,
        Method::GET,
        "/api/v1/metrics",
        Some(&grant.token),
        None,
        None,
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers()[header::CONTENT_TYPE],
        "text/plain; version=0.0.4; charset=utf-8"
    );
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let metrics = std::str::from_utf8(&body).unwrap();
    assert!(metrics.contains("lsg_system_memory_utilization_ratio 0.375"));
    assert!(metrics.contains("lsg_monitoring_snapshot_stale 0"));
    assert!(!metrics.contains("127.0.0.1"));
}

#[tokio::test]
async fn interface_discovery_is_authenticated_and_uses_network_permission() {
    let (router, _, _) = fixture(RunMode::Normal, Role::SuperAdmin).await;
    assert_eq!(
        send(
            &router,
            Method::GET,
            "/api/v1/network/interfaces",
            None,
            None,
            None,
            None,
        )
        .await
        .status(),
        StatusCode::UNAUTHORIZED
    );

    for role in [Role::SuperAdmin, Role::NetworkAdmin, Role::SecurityAuditor] {
        let (router, _, grant) = fixture(RunMode::Normal, role).await;
        let response = send(
            &router,
            Method::GET,
            "/api/v1/network/interfaces",
            Some(&grant.token),
            None,
            None,
            None,
        )
        .await;
        assert_eq!(
            response.status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "{role:?}"
        );
        let body = json(response).await;
        assert_eq!(body["code"], "source_disabled");
        assert_eq!(body["state"], "source_disabled");
    }

    for role in [Role::FirewallAdmin, Role::ReadOnly] {
        let (router, _, grant) = fixture(RunMode::Normal, role).await;
        let response = send(
            &router,
            Method::GET,
            "/api/v1/network/interfaces/1",
            Some(&grant.token),
            None,
            None,
            None,
        )
        .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{role:?}");
        assert_eq!(json(response).await["code"], "permission_denied");
    }
}

#[tokio::test]
async fn routing_api_is_session_protected_and_source_stays_disabled_by_default() {
    let (router, _, grant) = fixture(RunMode::Normal, Role::ReadOnly).await;
    let unauthenticated = send(
        &router,
        Method::GET,
        "/api/v1/network/routing/routes",
        None,
        None,
        None,
        None,
    )
    .await;
    assert_eq!(unauthenticated.status(), StatusCode::UNAUTHORIZED);

    let response = send(
        &router,
        Method::GET,
        "/api/v1/network/routing/routes?offset=0&limit=10",
        Some(&grant.token),
        None,
        None,
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body = json(response).await;
    assert_eq!(body["code"], "source_disabled");
    assert_eq!(body["state"], "disabled");
}

#[tokio::test]
async fn firewall_discovery_requires_auth_and_fails_closed_when_source_is_disabled() {
    let (router, _, grant) = fixture(RunMode::Normal, Role::ReadOnly).await;
    let unauthenticated = send(
        &router,
        Method::GET,
        "/api/v1/firewall/discovery",
        None,
        None,
        None,
        None,
    )
    .await;
    assert_eq!(unauthenticated.status(), StatusCode::UNAUTHORIZED);

    let invalid_limit = send(
        &router,
        Method::GET,
        "/api/v1/firewall/discovery?limit=101",
        Some(&grant.token),
        None,
        None,
        None,
    )
    .await;
    assert_eq!(invalid_limit.status(), StatusCode::BAD_REQUEST);

    let disabled = send(
        &router,
        Method::GET,
        "/api/v1/firewall/discovery?offset=0&limit=50",
        Some(&grant.token),
        None,
        None,
        None,
    )
    .await;
    assert_eq!(disabled.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(json(disabled).await["code"], "netfilter_discovery_disabled");
}

#[tokio::test]
async fn demo_routing_api_filters_and_paginates_without_live_data() {
    let (router, security, grant) = fixture(RunMode::Demo, Role::SecurityAuditor).await;
    let response = send(
        &router,
        Method::GET,
        "/api/v1/network/routing/routes?family=ipv4&limit=1",
        Some(&grant.token),
        None,
        None,
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = json(response).await;
    assert_eq!(body["source"], "synthetic_demo");
    assert_eq!(body["state"], "complete");
    assert_eq!(body["total"], 2);
    assert_eq!(body["items"].as_array().unwrap().len(), 1);
    assert_eq!(body["items"][0]["family"], "ipv4");

    let filtered = send(
        &router,
        Method::GET,
        "/api/v1/network/routing/routes?family=ipv4&table=254&interface=demo0&gateway=192.0.2.1&protocol=static&route_type=unicast",
        Some(&grant.token),
        None,
        None,
        None,
    )
    .await;
    assert_eq!(filtered.status(), StatusCode::OK);
    let filtered = json(filtered).await;
    assert_eq!(filtered["total"], 1);
    assert_eq!(filtered["items"][0]["table_id"], 254);

    let invalid_table = send(
        &router,
        Method::GET,
        "/api/v1/network/routing/routes?table=not-a-table",
        Some(&grant.token),
        None,
        None,
        None,
    )
    .await;
    assert_eq!(invalid_table.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json(invalid_table).await["code"], "invalid_filter");

    let response = send(
        &router,
        Method::GET,
        "/api/v1/network/routing/routes?q=2001%3Adb8&offset=0&limit=10",
        Some(&grant.token),
        None,
        None,
        None,
    )
    .await;
    let body = json(response).await;
    assert_eq!(body["total"], 1);
    assert_eq!(body["items"][0]["family"], "ipv6");

    let invalid = send(
        &router,
        Method::GET,
        "/api/v1/network/routing/routes?limit=1000",
        Some(&grant.token),
        None,
        None,
        None,
    )
    .await;
    assert_eq!(invalid.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json(invalid).await["code"], "invalid_pagination");

    let invalid_number = send(
        &router,
        Method::GET,
        "/api/v1/network/routing/routes?limit=not-a-number",
        Some(&grant.token),
        None,
        None,
        None,
    )
    .await;
    assert_eq!(invalid_number.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json(invalid_number).await["code"], "invalid_pagination");

    let events = security.audit(100, false).await.unwrap();
    assert!(events.iter().any(|event| {
        event.operation == "network.routing.read"
            && event.object == "routing/routes"
            && event.result == "success"
    }));
}

#[tokio::test]
async fn missing_discovery_agent_returns_structured_unavailable_error() {
    let directory = tempfile::tempdir().unwrap();
    let (router, _, grant) = fixture_with_discovery(
        RunMode::Normal,
        Role::NetworkAdmin,
        true,
        Some(directory.path().join("agent.sock")),
    )
    .await;
    let response = send(
        &router,
        Method::GET,
        "/api/v1/network/interfaces",
        Some(&grant.token),
        None,
        None,
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body = json(response).await;
    assert_eq!(body["code"], "agent_unavailable");
    assert_eq!(body["state"], "failed");
    assert_eq!(body["retryable"], true);
}

#[tokio::test]
async fn auth_is_required_before_configuration_and_unknown_permission_is_default_deny() {
    let (router, _, grant) = fixture(RunMode::Normal, Role::ReadOnly).await;
    assert_eq!(
        send(
            &router,
            Method::GET,
            "/api/v1/firewall/rules",
            None,
            None,
            None,
            None
        )
        .await
        .status(),
        StatusCode::UNAUTHORIZED
    );
    let rules = json(
        send(
            &router,
            Method::GET,
            "/api/v1/firewall/rules",
            Some(&grant.token),
            None,
            None,
            None,
        )
        .await,
    )
    .await;
    assert_eq!(rules["state"], "source_disabled");
    assert!(rules["rules"].as_array().unwrap().is_empty());
    assert_eq!(
        send(
            &router,
            Method::GET,
            "/api/v1/users",
            Some(&grant.token),
            None,
            None,
            None
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn demo_rules_remain_read_only_and_preserve_wide_handles() {
    let (router, _, grant) = fixture(RunMode::Demo, Role::ReadOnly).await;
    let body = json(
        send(
            &router,
            Method::GET,
            "/api/v1/firewall/rules",
            Some(&grant.token),
            None,
            None,
            None,
        )
        .await,
    )
    .await;
    assert_eq!(body["mode"], "demo");
    assert_eq!(body["rules"].as_array().unwrap().len(), 14);
    assert_eq!(body["rules"][3]["action"], "opaque");
    assert_eq!(body["rules"][3]["handle"], "4294967300");
}

#[tokio::test]
async fn conntrack_is_authenticated_disabled_by_default_and_demo_is_synthetic() {
    let (normal, _, grant) = fixture(RunMode::Normal, Role::ReadOnly).await;
    assert_eq!(
        send(
            &normal,
            Method::GET,
            "/api/v1/network/conntrack",
            None,
            None,
            None,
            None
        )
        .await
        .status(),
        StatusCode::UNAUTHORIZED
    );
    let disabled = json(
        send(
            &normal,
            Method::GET,
            "/api/v1/network/conntrack",
            Some(&grant.token),
            None,
            None,
            None,
        )
        .await,
    )
    .await;
    assert_eq!(disabled["code"], "conntrack_discovery_disabled");

    let (demo, _, demo_grant) = fixture(RunMode::Demo, Role::ReadOnly).await;
    let page = json(
        send(
            &demo,
            Method::GET,
            "/api/v1/network/conntrack?offset=0&limit=1&protocol=tcp",
            Some(&demo_grant.token),
            None,
            None,
            None,
        )
        .await,
    )
    .await;
    assert_eq!(page["source"], "demo_synthetic");
    assert_eq!(page["total"], 1);
    assert_eq!(page["items"][0]["original"]["source"], "192.0.2.10");
    assert_eq!(page["items"][0]["tcp_state"], "established");
    assert!(page.get("raw_datagrams").is_none());

    assert_eq!(
        send(
            &demo,
            Method::GET,
            "/api/v1/network/conntrack?limit=1000",
            Some(&demo_grant.token),
            None,
            None,
            None,
        )
        .await
        .status(),
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
async fn login_requires_origin_rotates_ids_and_uses_host_only_cookie() {
    let security = SecurityStore::connect("sqlite::memory:").await.unwrap();
    security
        .initialize_admin("owner", test_password())
        .await
        .unwrap();
    let state = AppState {
        config: ServerConfig {
            expected_hosts: HashSet::from([HOST.to_ascii_lowercase()]),
            mode: RunMode::Normal,
            tls_enabled: true,
            trusted_proxies: HashSet::new(),
            ipc_socket: None,
            agent_uid: unsafe { libc::geteuid() },
            local_discovery_enabled: false,
            local_routing_enabled: false,
            local_netfilter_enabled: false,
            local_conntrack_enabled: false,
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
        monitoring: monitoring::Sampler::default(),
    };
    let router = app(state, PathBuf::from("missing"));
    let body = serde_json::json!({"username":"owner", "password":test_password()});
    let denied = send(
        &router,
        Method::POST,
        "/api/v1/auth/login",
        None,
        None,
        Some(body.clone()),
        None,
    )
    .await;
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    let login = send(
        &router,
        Method::POST,
        "/api/v1/auth/login",
        Some("fixed-session-id"),
        None,
        Some(body.clone()),
        Some(&format!("https://{HOST}")),
    )
    .await;
    assert_eq!(login.status(), StatusCode::OK);
    let cookie = login.headers()[header::SET_COOKIE].to_str().unwrap();
    assert!(cookie.starts_with("__Host-lsg_session="));
    for item in ["HttpOnly", "SameSite=Strict", "Secure", "Path=/"] {
        assert!(cookie.contains(item));
    }
    assert!(!cookie.contains("fixed-session-id"));
    let first = cookie.split(';').next().unwrap().to_owned();
    let second = send(
        &router,
        Method::POST,
        "/api/v1/auth/login",
        None,
        None,
        Some(body),
        Some(&format!("https://{HOST}")),
    )
    .await;
    assert_ne!(
        first,
        second.headers()[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
    );
}

#[tokio::test]
async fn csrf_rejection_and_logout_invalidate_the_server_session() {
    let (router, _, grant) = fixture(RunMode::Normal, Role::SuperAdmin).await;
    let missing = send(
        &router,
        Method::POST,
        "/api/v1/auth/logout",
        Some(&grant.token),
        None,
        Some(serde_json::json!({})),
        Some(&local_origin()),
    )
    .await;
    assert_eq!(missing.status(), StatusCode::FORBIDDEN);
    let logout = send(
        &router,
        Method::POST,
        "/api/v1/auth/logout",
        Some(&grant.token),
        Some(&grant.csrf_token),
        Some(serde_json::json!({})),
        Some(&local_origin()),
    )
    .await;
    assert_eq!(logout.status(), StatusCode::OK);
    assert_eq!(
        send(
            &router,
            Method::GET,
            "/api/v1/auth/me",
            Some(&grant.token),
            None,
            None,
            None
        )
        .await
        .status(),
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn each_role_is_enforced_server_side_for_users_and_audit() {
    let (router, security, _) = fixture(RunMode::Normal, Role::SuperAdmin).await;
    let mut accounts = vec![(Role::SuperAdmin, "owner".to_owned())];
    for (index, role) in Role::ALL
        .into_iter()
        .filter(|role| *role != Role::SuperAdmin)
        .enumerate()
    {
        let username = format!("role{index}");
        security
            .create_user(&username, test_password(), role)
            .await
            .unwrap();
        accounts.push((role, username));
    }
    for (role, username) in accounts {
        let grant = security
            .login(&username, test_password(), "127.0.0.1", "test")
            .await
            .unwrap()
            .unwrap();
        let config = send(
            &router,
            Method::GET,
            "/api/v1/firewall/rules",
            Some(&grant.token),
            None,
            None,
            None,
        )
        .await;
        assert_eq!(config.status(), StatusCode::OK, "{role:?} can view config");
        let users = send(
            &router,
            Method::GET,
            "/api/v1/users",
            Some(&grant.token),
            None,
            None,
            None,
        )
        .await;
        assert_eq!(
            users.status(),
            if role == Role::SuperAdmin {
                StatusCode::OK
            } else {
                StatusCode::FORBIDDEN
            },
            "{role:?} user manager scope"
        );
        let audit = send(
            &router,
            Method::GET,
            "/api/v1/audit",
            Some(&grant.token),
            None,
            None,
            None,
        )
        .await;
        let allowed = matches!(role, Role::SuperAdmin | Role::SecurityAuditor);
        assert_eq!(
            audit.status(),
            if allowed {
                StatusCode::OK
            } else {
                StatusCode::FORBIDDEN
            },
            "{role:?} audit scope"
        );
        let roles = send(
            &router,
            Method::GET,
            "/api/v1/roles",
            Some(&grant.token),
            None,
            None,
            None,
        )
        .await;
        let allowed = matches!(role, Role::SuperAdmin | Role::SecurityAuditor);
        assert_eq!(
            roles.status(),
            if allowed {
                StatusCode::OK
            } else {
                StatusCode::FORBIDDEN
            },
            "{role:?} role catalog scope"
        );
    }
}

#[tokio::test]
async fn last_superadmin_protection_and_session_idor_are_audited() {
    let (router, security, admin) = fixture(RunMode::Normal, Role::SuperAdmin).await;
    let users = json(
        send(
            &router,
            Method::GET,
            "/api/v1/users",
            Some(&admin.token),
            None,
            None,
            None,
        )
        .await,
    )
    .await;
    let admin_id = users["users"][0]["user_id"].as_str().unwrap();
    let demote = send(
        &router,
        Method::PATCH,
        &format!("/api/v1/users/{admin_id}"),
        Some(&admin.token),
        Some(&admin.csrf_token),
        Some(serde_json::json!({"role":"read_only"})),
        Some(&local_origin()),
    )
    .await;
    assert_eq!(demote.status(), StatusCode::CONFLICT);
    let _target = security
        .create_user("viewer-two", test_password(), Role::ReadOnly)
        .await
        .unwrap();
    let target_session = security
        .login("viewer-two", test_password(), "127.0.0.1", "test")
        .await
        .unwrap()
        .unwrap();
    let viewer = security
        .create_user("viewer-one", test_password(), Role::ReadOnly)
        .await
        .unwrap();
    let viewer_session = security
        .login(&viewer.username, test_password(), "127.0.0.1", "test")
        .await
        .unwrap()
        .unwrap();
    let idor = send(
        &router,
        Method::DELETE,
        &format!("/api/v1/sessions/{}", target_session.session_id),
        Some(&viewer_session.token),
        Some(&viewer_session.csrf_token),
        None,
        Some(&local_origin()),
    )
    .await;
    assert_eq!(idor.status(), StatusCode::FORBIDDEN);
    assert!(
        security
            .audit(200, false)
            .await
            .unwrap()
            .iter()
            .any(|event| event.operation == "rbac.deny")
    );
    assert!(
        security
            .principal_for_token(&target_session.token)
            .await
            .unwrap()
            .is_some()
    );
}

#[tokio::test]
async fn password_change_revokes_sessions_and_audit_omits_all_password_values() {
    let (router, security, grant) = fixture(RunMode::Normal, Role::SuperAdmin).await;
    let next_password = replacement_password();
    let response = send(
        &router,
        Method::POST,
        "/api/v1/auth/password",
        Some(&grant.token),
        Some(&grant.csrf_token),
        Some(serde_json::json!({"current_password":test_password(),"new_password":next_password})),
        Some(&local_origin()),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        send(
            &router,
            Method::GET,
            "/api/v1/auth/me",
            Some(&grant.token),
            None,
            None,
            None
        )
        .await
        .status(),
        StatusCode::UNAUTHORIZED
    );
    assert!(
        security
            .login("owner", next_password, "127.0.0.1", "test")
            .await
            .unwrap()
            .is_some()
    );
    let wrong = invalid_password();
    assert_eq!(
        send(
            &router,
            Method::POST,
            "/api/v1/auth/login",
            None,
            None,
            Some(serde_json::json!({"username":"owner","password":wrong})),
            Some(&local_origin())
        )
        .await
        .status(),
        StatusCode::UNAUTHORIZED
    );
    let serialized = serde_json::to_string(&security.audit(200, false).await.unwrap()).unwrap();
    for secret in [test_password(), next_password, wrong] {
        assert!(!serialized.contains(secret));
    }
}

#[tokio::test]
async fn brute_force_limit_returns_429_and_audits_without_username_or_password() {
    let (router, security, _) = fixture(RunMode::Normal, Role::SuperAdmin).await;
    let rejected_password = invalid_password();
    let body = serde_json::json!({"username":"owner", "password":rejected_password});
    for _ in 0..lsg_security::LOGIN_ATTEMPT_LIMIT {
        let failure = send(
            &router,
            Method::POST,
            "/api/v1/auth/login",
            None,
            None,
            Some(body.clone()),
            Some(&local_origin()),
        )
        .await;
        assert_eq!(failure.status(), StatusCode::UNAUTHORIZED);
    }
    let limited = send(
        &router,
        Method::POST,
        "/api/v1/auth/login",
        None,
        None,
        Some(serde_json::json!({"username":"owner", "password":test_password()})),
        Some(&local_origin()),
    )
    .await;
    assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS);
    let events = serde_json::to_string(&security.audit(200, true).await.unwrap()).unwrap();
    assert!(!events.contains(rejected_password));
    assert!(!events.contains(test_password()));
}

#[tokio::test]
async fn security_headers_use_strict_csp_and_tls_errors_fail_closed() {
    let (router, _, _) = fixture(RunMode::Normal, Role::SuperAdmin).await;
    let response = send(&router, Method::GET, "/", None, None, None, None).await;
    let policy = response.headers()["content-security-policy"]
        .to_str()
        .unwrap();
    assert!(!policy.contains("'unsafe-inline'"));
    assert!(!policy.contains("'unsafe-eval'"));
    assert!(policy.contains("'wasm-unsafe-eval'"));
    let directory = tempfile::tempdir().unwrap();
    let missing = directory.path().join("absent.pem");
    assert!(load_tls_config(&missing, &missing).await.is_err());
}

#[tokio::test]
async fn ipc_api_dispatches_only_fixed_commands_and_fails_closed_without_agent() {
    let (router, _, grant) = fixture(RunMode::Normal, Role::ReadOnly).await;
    let response = send(
        &router,
        Method::GET,
        "/api/v1/agent/ping",
        Some(&grant.token),
        None,
        None,
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let unknown = send(
        &router,
        Method::GET,
        "/api/v1/agent/shell",
        Some(&grant.token),
        None,
        None,
        None,
    )
    .await;
    assert_eq!(unknown.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn ipc_api_uses_typed_protocol_and_checks_agent_peer_uid() {
    use std::os::unix::fs::PermissionsExt;
    use tokio::net::UnixListener;

    let directory = tempfile::tempdir().unwrap();
    let socket = directory.path().join("agent.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600)).unwrap();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let request =
            lsg_ipc::decode_request(&lsg_ipc::read_frame(&mut stream).await.unwrap()).unwrap();
        assert_eq!(request.command, lsg_ipc::AgentCommand::Ping);
        let response = lsg_ipc::AgentResponse {
            protocol_version: lsg_ipc::PROTOCOL_VERSION,
            request_id: request.request_id,
            result: lsg_ipc::AgentResult::Ok {
                component: "lsg-agent-test".into(),
                version: "0.2.0".into(),
                capabilities: vec!["ping".into()],
                self_test: "not_requested".into(),
            },
        };
        lsg_ipc::write_frame(&mut stream, &serde_json::to_vec(&response).unwrap())
            .await
            .unwrap();
    });
    let security = SecurityStore::connect("sqlite::memory:").await.unwrap();
    security
        .initialize_admin("owner", test_password())
        .await
        .unwrap();
    let grant = security
        .login("owner", test_password(), "127.0.0.1", "test")
        .await
        .unwrap()
        .unwrap();
    let state = AppState {
        config: ServerConfig {
            expected_hosts: HashSet::from([HOST.to_ascii_lowercase()]),
            mode: RunMode::Normal,
            tls_enabled: false,
            trusted_proxies: HashSet::new(),
            ipc_socket: Some(socket),
            agent_uid: unsafe { libc::geteuid() },
            local_discovery_enabled: false,
            local_routing_enabled: false,
            local_netfilter_enabled: false,
            local_conntrack_enabled: false,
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
        monitoring: monitoring::Sampler::default(),
    };
    let router = app(state, PathBuf::from("missing"));
    let result = send(
        &router,
        Method::GET,
        "/api/v1/agent/ping",
        Some(&grant.token),
        None,
        None,
        None,
    )
    .await;
    assert_eq!(result.status(), StatusCode::OK);
    assert_eq!(json(result).await["result"]["component"], "lsg-agent-test");
    server.await.unwrap();
}

#[test]
fn tls_paths_require_both_materials_and_development_bind_is_loopback() {
    assert!(tls_paths_from_parts(None, None).unwrap().is_none());
    assert!(
        tls_paths_from_parts(Some("cert"), Some("key"))
            .unwrap()
            .is_some()
    );
    assert!(tls_paths_from_parts(Some("cert"), None).is_err());
    assert!(tls_paths_from_parts(None, Some("key")).is_err());
    assert!(enforce_tls_requirement(true, None).is_err());
    assert_eq!(enforce_tls_requirement(false, None).unwrap(), None);
    assert!(
        enforce_tls_requirement(
            true,
            tls_paths_from_parts(Some("cert"), Some("key")).unwrap()
        )
        .is_ok()
    );
    let address = dev_address().unwrap();
    assert!(address.ip().is_loopback());
    assert_eq!(address.port(), 0);
}

#[test]
fn web_api_refuses_root_and_only_binds_loopback_by_default() {
    assert!(require_unprivileged(1000).is_ok());
    assert!(require_unprivileged(0).is_err());
    let address = dev_address().unwrap();
    assert!(address.ip().is_loopback());
}
