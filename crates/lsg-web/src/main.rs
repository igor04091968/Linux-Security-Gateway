use gloo_net::http::Request;
use gloo_timers::future::TimeoutFuture;
use leptos::{ev, prelude::*, task::spawn_local};
use lsg_core::{
    AgentNetworkResponse, CapabilityState, ConntrackPage, DiscoverySource, DiscoveryState,
    FirewallDataState, FirewallRecord, FirewallSubsystemStatus, HealthReport, InterfaceKind,
    InterfaceState, MonitoringSnapshot, NavigationCatalog, NetworkApiError, NetworkInterface,
    ReadinessReport, RoutingDiagnostics, RoutingSubsystemStatus, RuleDataState, RuleRecord,
    RulesResponse, RunMode, VersionReport,
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use wasm_bindgen::JsCast;

const PAGE_SIZE: usize = 5;

#[derive(Clone, Debug)]
struct DashboardData {
    health: HealthReport,
    ready: ReadinessReport,
    version: VersionReport,
}

#[derive(Clone, Debug, Deserialize)]
struct AuthResponse {
    authenticated: bool,
    user: AuthUser,
    permissions: Vec<String>,
    csrf_token: String,
}

#[derive(Clone, Debug, Deserialize)]
struct AuthUser {
    user_id: String,
    username: String,
    role: String,
}

#[derive(Clone, Debug, Deserialize)]
struct UserRecord {
    user_id: String,
    username: String,
    role: String,
    enabled: bool,
    created_at: String,
}

#[derive(Clone, Debug, Deserialize)]
struct UserList {
    users: Vec<UserRecord>,
}

#[derive(Clone, Debug, Deserialize)]
struct RoleRecord {
    role: String,
    label: String,
    permissions: Vec<String>,
}

#[derive(Clone, Debug, Deserialize)]
struct RoleList {
    roles: Vec<RoleRecord>,
}

#[derive(Clone, Debug, Deserialize)]
struct SessionRecord {
    session_id: String,
    username: String,
    source: String,
    user_agent: String,
    created_at: i64,
    last_seen_at: i64,
    expires_at: i64,
    current: bool,
}

#[derive(Clone, Debug, Deserialize)]
struct SessionList {
    sessions: Vec<SessionRecord>,
}

#[derive(Clone, Debug, Deserialize)]
struct AuditRecord {
    event_id: String,
    request_id: String,
    occurred_at: String,
    username: Option<String>,
    role: Option<String>,
    source: String,
    operation: String,
    object: String,
    result: String,
    reason: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
struct AuditList {
    events: Vec<AuditRecord>,
}

#[derive(Clone, Debug, Deserialize)]
struct ConfigurationRunningView {
    state: String,
    revision: Option<i64>,
}

#[derive(Clone, Debug, Deserialize)]
struct ConfigurationDesiredView {
    status: String,
    revision: Option<i64>,
    model_digest: Option<String>,
    object_count: Option<usize>,
}

#[derive(Clone, Debug, Deserialize)]
struct ConfigurationCandidateView {
    candidate_id: String,
    base_revision: Option<i64>,
    model_digest: String,
    object_count: usize,
    state: String,
    validation_valid: Option<bool>,
    committed_revision: Option<i64>,
}

#[derive(Clone, Debug, Deserialize)]
struct ConfigurationCandidateList {
    source: String,
    items: Vec<ConfigurationCandidateView>,
}

#[derive(Clone, Debug, Deserialize)]
struct RoutingView {
    snapshot_id: String,
    captured_at_utc: String,
    collection_duration_ms: u64,
    source: String,
    state: String,
    status: Vec<RoutingSubsystemStatus>,
    diagnostics: RoutingDiagnostics,
    total: usize,
    offset: usize,
    limit: usize,
    items: Vec<serde_json::Value>,
}

#[derive(Clone, Debug, Default)]
struct RoutingDisplayMeta {
    source_label: String,
    state: String,
    captured_at_utc: String,
    snapshot_id: String,
    status_count: usize,
    source: String,
    duration_ms: u64,
    diagnostics: RoutingDiagnostics,
    status_summary: String,
}

async fn get_json<T: DeserializeOwned>(path: &str) -> Result<T, String> {
    let response = Request::get(path)
        .send()
        .await
        .map_err(|_| "Не удалось связаться с API".to_owned())?;
    if !response.ok() {
        return Err(format!("API вернул HTTP {}", response.status()));
    }
    response
        .json()
        .await
        .map_err(|_| "API вернул некорректный JSON".to_owned())
}

async fn get_network_response() -> Result<AgentNetworkResponse, String> {
    let response = Request::get("/api/v1/network/interfaces")
        .send()
        .await
        .map_err(|_| "API недоступен; проверьте подключение и повторите запрос.".to_owned())?;
    if !response.ok() {
        if let Ok(problem) = response.json::<NetworkApiError>().await {
            return Err(format!("{} [{}]", problem.message, problem.code));
        }
        return Err(format!("API вернул HTTP {}", response.status()));
    }
    response
        .json()
        .await
        .map_err(|_| "API вернул некорректный ответ интерфейсов.".to_owned())
}

async fn post_json<T: DeserializeOwned, B: Serialize>(
    path: &str,
    body: &B,
    csrf: Option<&str>,
) -> Result<T, String> {
    let mut request = Request::post(path);
    if let Some(csrf) = csrf {
        request = request.header("x-csrf-token", csrf);
    }
    let response = request
        .json(body)
        .map_err(|_| "Не удалось подготовить запрос".to_owned())?
        .send()
        .await
        .map_err(|_| "Не удалось связаться с API".to_owned())?;
    if !response.ok() {
        return Err(format!("Операция отклонена: HTTP {}", response.status()));
    }
    response
        .json()
        .await
        .map_err(|_| "API вернул некорректный JSON".to_owned())
}

async fn patch_json<T: DeserializeOwned, B: Serialize>(
    path: &str,
    body: &B,
    csrf: &str,
) -> Result<T, String> {
    let response = Request::patch(path)
        .header("x-csrf-token", csrf)
        .json(body)
        .map_err(|_| "Не удалось подготовить запрос".to_owned())?
        .send()
        .await
        .map_err(|_| "Не удалось связаться с API".to_owned())?;
    if !response.ok() {
        return Err(format!("Операция отклонена: HTTP {}", response.status()));
    }
    response
        .json()
        .await
        .map_err(|_| "API вернул некорректный JSON".to_owned())
}

async fn delete_json(path: &str, csrf: &str) -> Result<(), String> {
    let response = Request::delete(path)
        .header("x-csrf-token", csrf)
        .send()
        .await
        .map_err(|_| "Не удалось связаться с API".to_owned())?;
    if !response.ok() {
        return Err(format!("Операция отклонена: HTTP {}", response.status()));
    }
    Ok(())
}

fn load_catalog(
    value: RwSignal<Option<NavigationCatalog>>,
    loading: RwSignal<bool>,
    error: RwSignal<Option<String>>,
) {
    loading.set(true);
    error.set(None);
    spawn_local(async move {
        match get_json::<NavigationCatalog>("/api/v1/capabilities").await {
            Ok(catalog) => value.set(Some(catalog)),
            Err(problem) => error.set(Some(problem)),
        }
        loading.set(false);
    });
}

fn route_path() -> String {
    web_sys::window()
        .and_then(|window| window.location().pathname().ok())
        .unwrap_or_else(|| "/".to_owned())
}

fn filter_rules(data: Option<RulesResponse>, chain: String, query: String) -> Vec<RuleRecord> {
    let Some(data) = data else { return Vec::new() };
    let query = query.trim().to_lowercase();
    data.rules
        .into_iter()
        .filter(|rule| {
            (chain.is_empty() || rule.chain_key == chain)
                && (query.is_empty()
                    || [
                        rule.source_position.as_str(),
                        rule.handle.as_deref().unwrap_or(""),
                        rule.family.as_str(),
                        rule.table.as_str(),
                        rule.chain.as_str(),
                        rule.hook.as_deref().unwrap_or(""),
                        rule.protocol.as_str(),
                        rule.source.as_str(),
                        rule.destination.as_str(),
                        rule.source_port.as_str(),
                        rule.destination_port.as_str(),
                        rule.interface.as_str(),
                        rule.comment.as_str(),
                        rule.action.label(),
                    ]
                    .iter()
                    .any(|field| field.to_lowercase().contains(&query)))
        })
        .collect()
}

fn set_background_inert(inert: bool) {
    let Some(document) = web_sys::window().and_then(|window| window.document()) else {
        return;
    };
    for selector in [
        ".skip-link",
        ".topbar",
        "#main > .notice",
        "#main > .mode-banner",
        "#main > .breadcrumbs",
        "#main > .page-heading",
        "#main > .tabs",
        "#main > .rules-panel",
        "#main > .footer",
    ] {
        if let Some(element) = document.query_selector(selector).ok().flatten() {
            if inert {
                let _ = element.set_attribute("inert", "");
            } else {
                let _ = element.remove_attribute("inert");
            }
        }
    }
    if let Some(body) = document.query_selector("body").ok().flatten() {
        if inert {
            let _ = body.set_attribute("class", "lsg-modal-open");
        } else {
            let _ = body.remove_attribute("class");
        }
    }
}

fn close_rule_detail(selected: RwSignal<Option<RuleRecord>>, trigger: RwSignal<Option<String>>) {
    set_background_inert(false);
    selected.set(None);
    if let Some(key) = trigger.get_untracked() {
        let selector = format!("button[data-rule-key=\"{key}\"]");
        if let Some(element) = web_sys::window()
            .and_then(|window| window.document())
            .and_then(|document| document.query_selector(&selector).ok().flatten())
            .and_then(|element| element.dyn_into::<web_sys::HtmlElement>().ok())
        {
            let _ = element.focus();
        }
    }
}

#[component]
fn App() -> impl IntoView {
    let session = RwSignal::new(None::<AuthResponse>);
    let loading = RwSignal::new(true);
    spawn_local(async move {
        if let Ok(auth) = get_json::<AuthResponse>("/api/v1/auth/me").await {
            if auth.authenticated {
                session.set(Some(auth));
            }
        }
        loading.set(false);
    });
    view! {
        {move || if loading.get() {
            view! { <main class="auth-loading" aria-live="polite">"Проверка защищённой сессии…"</main> }.into_any()
        } else if let Some(auth) = session.get() {
            untrack(|| AuthenticatedApp(AuthenticatedAppProps { auth })).into_any()
        } else {
            untrack(LoginPage).into_any()
        }}
    }
}

#[component]
fn LoginPage() -> impl IntoView {
    let username = RwSignal::new(String::new());
    let password = RwSignal::new(String::new());
    let error = RwSignal::new(None::<String>);
    let initialized = RwSignal::new(None::<bool>);
    let setup_instruction = RwSignal::new(None::<String>);
    spawn_local(async move {
        if let Ok(status) = get_json::<SetupStatus>("/api/v1/auth/setup-status").await {
            initialized.set(Some(status.initialized));
            setup_instruction.set(Some(status.instruction));
        }
    });
    let submit = move |event: ev::SubmitEvent| {
        event.prevent_default();
        let credentials =
            serde_json::json!({"username": username.get(), "password": password.get()});
        error.set(None);
        spawn_local(async move {
            match post_json::<AuthResponse, _>("/api/v1/auth/login", &credentials, None).await {
                Ok(_) => {
                    password.set(String::new());
                    if let Some(window) = web_sys::window() {
                        let _ = window.location().set_href("/");
                    }
                }
                Err(problem) => {
                    password.set(String::new());
                    error.set(Some(problem));
                }
            }
        });
    };
    view! {
        <header class="topbar auth-topbar"><a class="brand" href="/">"Linux Security Gateway"</a><span class="product-tag">"Защищённый вход"</span></header>
        <main class="login-page" id="main">
            <section class="panel login-panel" aria-labelledby="login-title">
                <p class="eyebrow">"SYSTEM"</p><h1 id="login-title">"Вход в WebConfigurator"</h1>
                <p class="muted">"Локальная учётная запись LSG. Сетевой источник остаётся выключенным до отдельной настройки."</p>
                <Show when=move || initialized.get() == Some(false)>
                    <div class="notice info" role="status"><strong>"Администратор ещё не создан."</strong><span>{move || setup_instruction.get().unwrap_or_default()}</span><p>"Пароль вводится скрыто; стандартной учётной записи нет."</p></div>
                </Show>
                <Show when=move || error.get().is_some()>
                    <div class="notice error" role="alert">{move || error.get().unwrap_or_default()}</div>
                </Show>
                <form on:submit=submit>
                    <label for="login-username">"Имя пользователя"</label>
                    <input id="login-username" autocomplete="username" required maxlength="64" prop:value=move || username.get()
                        on:input=move |event| username.set(event_target_value(&event)) />
                    <label for="login-password">"Пароль"</label>
                    <input id="login-password" type="password" autocomplete="current-password" required maxlength="256" prop:value=move || password.get()
                        on:input=move |event| password.set(event_target_value(&event)) />
                    <button class="button primary" type="submit">"Войти"</button>
                </form>
                <p class="muted small-text">"Сессия хранится на сервере; cookies HttpOnly и SameSite=Strict. Попытки входа ограничиваются."</p>
            </section>
            <footer class="footer">"LSG 0.2.0 · локальный сервер"</footer>
        </main>
    }
}

#[derive(Clone, Debug, Deserialize)]
struct SetupStatus {
    initialized: bool,
    instruction: String,
}

#[component]
fn AuthenticatedApp(auth: AuthResponse) -> impl IntoView {
    let path = route_path();
    let catalog = RwSignal::new(None::<NavigationCatalog>);
    let catalog_loading = RwSignal::new(true);
    let catalog_error = RwSignal::new(None::<String>);
    {
        spawn_local(async move {
            match get_json::<NavigationCatalog>("/api/v1/capabilities").await {
                Ok(value) => catalog.set(Some(value)),
                Err(problem) => catalog_error.set(Some(problem)),
            }
            catalog_loading.set(false);
        });
    }
    let user_name = auth.user.username.clone();
    let user_role = auth.user.role.clone();
    let csrf = auth.csrf_token.clone();
    let menu_permissions = StoredValue::new(auth.permissions.clone());

    view! {
        <a class="skip-link" href="#main">"К основному содержимому"</a>
        <header class="topbar">
            <div class="brand-row">
                <a class="brand" href="/" aria-label="LSG — главная">"Linux Security Gateway"</a>
                <span class="product-tag">"Standalone · локальный режим"</span>
                <span class="identity-indicator"><strong>{user_name}</strong><span>{user_role}</span></span>
                <button class="button secondary logout-button" on:click=move |_| {
                    let csrf = csrf.clone();
                    spawn_local(async move {
                        let _ = post_json::<serde_json::Value, _>("/api/v1/auth/logout", &serde_json::json!({}), Some(&csrf)).await;
                        if let Some(window) = web_sys::window() { let _ = window.location().set_href("/login"); }
                    });
                } aria-label="Завершить сеанс">"Выйти"</button>
                <Show when=move || catalog.get().is_some_and(|c| c.mode == RunMode::Demo)>
                    <strong class="demo-badge" role="status">"DEMO · синтетические данные"</strong>
                </Show>
            </div>
            <nav class="main-nav" aria-label="Основное меню">
                <Show when=move || catalog.get().is_some() fallback=move || view! {
                    <span class="nav-loading" aria-live="polite">{move || if catalog_loading.get() { "Загрузка разделов…" } else { "Разделы недоступны" }}</span>
                }>
                    <For
                        each=move || catalog.get().map(|c| c.sections).unwrap_or_default()
                        key=|section| section.id.clone()
                        children=move |section| {
                            let visible_pages = section.pages.into_iter()
                                .filter(|page| menu_permissions.with_value(|permissions| has_page_permission(&page.path, permissions)))
                                .collect::<Vec<_>>();
                            let capabilities = catalog.get().map(|c| c.capabilities).unwrap_or_default();
                            let label = section.label.clone();
                            view! {
                                <details class="nav-section">
                                    <summary>{label}</summary>
                                    <div class="nav-menu">
                                        {visible_pages.into_iter().map(|page| {
                                            let capability = capabilities.iter().find(|c| c.id == page.capability_id);
                                            let unavailable = capability.is_some_and(|c| c.state == CapabilityState::NotImplemented);
                                            let partial = capability.is_some_and(|c| c.state == CapabilityState::Partial);
                                            let suffix = if unavailable { " · NOT IMPLEMENTED" } else if partial { " · PARTIAL" } else { "" };
                                            let title = capability.map(|c| c.note.clone()).unwrap_or_default();
                                            view! { <a href=page.path title=title>{page.label}{suffix}</a> }
                                        }).collect_view()}
                                    </div>
                                </details>
                            }
                        }
                    />
                </Show>
            </nav>
        </header>
        <main id="main" tabindex="-1">
            <Show when=move || catalog_error.get().is_some()>
                <div class="notice error" role="alert">
                    <strong>"Не удалось получить возможности приложения."</strong>
                    <span>{move || catalog_error.get().unwrap_or_default()}</span>
                    <button class="button secondary" on:click=move |_| load_catalog(catalog, catalog_loading, catalog_error)>"Повторить"</button>
                </div>
            </Show>
            <Show when=move || catalog.get().is_some_and(|c| c.mode == RunMode::Demo)>
                <div class="mode-banner" role="status">"DEMO: показаны только синтетические данные. Изменение системы и Apply отсутствуют."</div>
            </Show>
            <div class="breadcrumbs" aria-label="Хлебные крошки">
                <a href="/">"Главная"</a><span aria-hidden="true">"/"</span>
                <span>{route_breadcrumb(&path)}</span>
            </div>
            {if has_page_permission(&path, &auth.permissions) {
                match path.as_str() {
                "/firewall/rules" => view! { <RulesPage/> }.into_any(),
                "/firewall/discovery" => view! { <FirewallDiscoveryPage/> }.into_any(),
                "/diagnostics/conntrack" => view! { <ConntrackDiagnosticsPage/> }.into_any(),
                "/status/monitoring" => view! { <StatusMonitoringPage/> }.into_any(),
                "/diagnostics/routes" => view! { <RoutingPage collection="routes" title="Routes"/> }.into_any(),
                "/diagnostics/routing-tables" => view! { <RoutingPage collection="tables" title="Routing Tables"/> }.into_any(),
                "/diagnostics/policy-routing" => view! { <RoutingPage collection="policy-rules" title="Policy Routing"/> }.into_any(),
                "/diagnostics/arp" => view! { <RoutingPage collection="neighbours" title="ARP Table" family="ipv4"/> }.into_any(),
                "/diagnostics/ndp" => view! { <RoutingPage collection="neighbours" title="NDP Table" family="ipv6"/> }.into_any(),
                "/diagnostics/nexthops" => view! { <RoutingPage collection="nexthops" title="Nexthops"/> }.into_any(),
                "/interfaces/assignments" => view! { <NetworkPage category="all".to_owned() /> }.into_any(),
                "/interfaces/vlans" => view! { <NetworkPage category="vlan".to_owned() /> }.into_any(),
                "/interfaces/bridges" => view! { <NetworkPage category="bridge".to_owned() /> }.into_any(),
                "/interfaces/bonds" => view! { <NetworkPage category="bond".to_owned() /> }.into_any(),
                "/status/interfaces" => view! { <NetworkPage category="status".to_owned() /> }.into_any(),
                "/" | "/status/system" | "/help/about" => view! { <Dashboard catalog=catalog /> }.into_any(),
                "/system/user-manager" => view! { <UserManagerPage auth=auth.clone() /> }.into_any(),
                "/system/groups" => view! { <RolesPage /> }.into_any(),
                "/system/sessions" => view! { <SessionsPage auth=auth.clone() /> }.into_any(),
                "/system/general" => view! { <GeneralSetupPage auth=auth.clone() /> }.into_any(),
                "/system/configuration" => view! { <ConfigurationCandidatesPage auth=auth.clone() /> }.into_any(),
                "/status/authentication-logs" => view! { <AuditPage endpoint="auth-logs" title="Authentication Logs" /> }.into_any(),
                "/status/audit-logs" => view! { <AuditPage endpoint="audit" title="Audit Logs" /> }.into_any(),
                _ => view! { <NotImplemented path=path.clone() /> }.into_any(),
                }
            } else {
                view! { <AccessDeniedPage/> }.into_any()
            }}
            <footer class="footer">"LSG " {env!("CARGO_PKG_VERSION")} " · защищённая локальная сессия · discovery только read-only и по явному запуску"</footer>
        </main>
    }
}

fn has_page_permission(path: &str, permissions: &[String]) -> bool {
    let required = match path {
        "/system/user-manager" => Some("users.view"),
        "/system/configuration" => Some("config.view"),
        "/firewall/discovery" => Some("diagnostics.view"),
        "/interfaces/assignments"
        | "/interfaces/vlans"
        | "/interfaces/bridges"
        | "/interfaces/bonds"
        | "/status/interfaces" => Some("network.interfaces.view"),
        "/diagnostics/routes"
        | "/diagnostics/routing-tables"
        | "/diagnostics/policy-routing"
        | "/diagnostics/arp"
        | "/diagnostics/ndp"
        | "/diagnostics/nexthops" => Some("diagnostics.view"),
        "/diagnostics/conntrack" => Some("diagnostics.view"),
        "/status/monitoring" => Some("diagnostics.view"),
        "/system/groups" => Some("roles.view"),
        "/status/authentication-logs" => Some("auth_logs.view"),
        "/status/audit-logs" => Some("audit.view"),
        _ => None,
    };
    required.is_none_or(|permission| permissions.iter().any(|granted| granted == permission))
}

#[component]
fn AccessDeniedPage() -> impl IntoView {
    view! {
        <section class="panel access-denied" role="alert">
            <h1>"Доступ запрещён"</h1>
            <p>"Для этой страницы не назначено нужное разрешение. Обратитесь к SuperAdmin."</p>
        </section>
    }
}

fn route_breadcrumb(path: &str) -> String {
    match path {
        "/firewall/rules" => "Firewall / Rules".to_owned(),
        "/firewall/discovery" => "Firewall / Read-only Discovery".to_owned(),
        "/diagnostics/conntrack" => "Diagnostics / Conntrack".to_owned(),
        "/status/monitoring" => "Status / Monitoring".to_owned(),
        "/system/user-manager" => "System / User Manager".to_owned(),
        "/system/groups" => "System / Groups / Roles".to_owned(),
        "/system/sessions" => "System / Sessions".to_owned(),
        "/system/general" => "System / General Setup".to_owned(),
        "/system/configuration" => "System / Configuration Candidates".to_owned(),
        "/status/authentication-logs" => "Status / Authentication Logs".to_owned(),
        "/status/audit-logs" => "Status / Audit Logs".to_owned(),
        "/interfaces/assignments" => "Interfaces / Assignments".to_owned(),
        "/interfaces/vlans" => "Interfaces / VLANs".to_owned(),
        "/interfaces/bridges" => "Interfaces / Bridges".to_owned(),
        "/interfaces/bonds" => "Interfaces / Bonds".to_owned(),
        "/status/interfaces" => "Status / Interfaces".to_owned(),
        "/diagnostics/routes" => "Diagnostics / Routes".to_owned(),
        "/diagnostics/routing-tables" => "Diagnostics / Routing Tables".to_owned(),
        "/diagnostics/policy-routing" => "Diagnostics / Policy Routing".to_owned(),
        "/diagnostics/arp" => "Diagnostics / ARP Table".to_owned(),
        "/diagnostics/ndp" => "Diagnostics / NDP Table".to_owned(),
        "/diagnostics/nexthops" => "Diagnostics / Nexthops".to_owned(),
        "/status/system" => "Status / System".to_owned(),
        "/help/about" => "Help / About LSG".to_owned(),
        "/" => "Dashboard".to_owned(),
        _ => format!(
            "{} · NOT IMPLEMENTED",
            path.trim_matches('/').replace('/', " / ")
        ),
    }
}

fn load_users(
    users: RwSignal<Vec<UserRecord>>,
    loading: RwSignal<bool>,
    error: RwSignal<Option<String>>,
) {
    loading.set(true);
    error.set(None);
    spawn_local(async move {
        match get_json::<UserList>("/api/v1/users").await {
            Ok(value) => users.set(value.users),
            Err(problem) => error.set(Some(problem)),
        }
        loading.set(false);
    });
}

fn query_component(value: &str) -> String {
    let mut output = String::new();
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            output.push(char::from(byte));
        } else {
            use std::fmt::Write;
            let _ = write!(output, "%{byte:02X}");
        }
    }
    output
}

async fn get_routing_view(url: &str) -> Result<RoutingView, String> {
    let response = Request::get(url)
        .send()
        .await
        .map_err(|_| "API маршрутизации недоступен; повторите запрос.".to_owned())?;
    if !response.ok() {
        let status = response.status();
        if let Ok(problem) = response.json::<serde_json::Value>().await {
            let code = problem
                .get("code")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("routing_error");
            let message = problem
                .get("message")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("Ошибка получения маршрутизации.");
            return Err(format!("{message} [{code}]").to_owned());
        }
        return Err(format!("API маршрутизации вернул HTTP {status}"));
    }
    response
        .json()
        .await
        .map_err(|_| "API вернул некорректный ответ маршрутизации.".to_owned())
}

fn routing_field(item: &serde_json::Value, key: &str) -> String {
    item.get(key)
        .filter(|value| !value.is_null())
        .map(|value| {
            value
                .as_str()
                .map(str::to_owned)
                .unwrap_or_else(|| value.to_string())
        })
        .unwrap_or_else(|| "—".to_owned())
}

fn routing_main_value(collection: &str, item: &serde_json::Value) -> String {
    match collection {
        "routes" => routing_field(item, "destination"),
        "tables" => format!(
            "{} · {}",
            routing_field(item, "id"),
            routing_field(item, "name")
        ),
        "policy-rules" => format!("Priority {}", routing_field(item, "priority")),
        "neighbours" => routing_field(item, "address"),
        "nexthops" => format!("Nexthop {}", routing_field(item, "id")),
        _ => "—".to_owned(),
    }
}

fn routing_related_value(collection: &str, item: &serde_json::Value) -> String {
    match collection {
        "routes" => routing_field(item, "output_interface_name"),
        "tables" => format!("{} маршрутов", routing_field(item, "route_count")),
        "policy-rules" => format!(
            "{} → {}",
            routing_field(item, "source"),
            routing_field(item, "destination")
        ),
        "neighbours" => routing_field(item, "interface_name"),
        "nexthops" => routing_field(item, "output_interface_name"),
        _ => "—".to_owned(),
    }
}

fn routing_related_cell(
    collection: &str,
    table_id: String,
    related: String,
    interface_link: bool,
) -> impl IntoView {
    if collection == "routes" {
        view! {
            <>
                <span>{table_id} " · "</span>
                {if interface_link {
                    view! { <a href="/status/interfaces">{related}</a> }.into_any()
                } else {
                    view! { <span>{related}</span> }.into_any()
                }}
            </>
        }
        .into_any()
    } else {
        view! { <span>{related}</span> }.into_any()
    }
}

fn routing_detail_value(collection: &str, item: &serde_json::Value) -> String {
    match collection {
        "routes" => {
            let multipath = item
                .get("multipath")
                .and_then(serde_json::Value::as_array)
                .map_or(0, Vec::len);
            if multipath > 1 {
                format!("ECMP · {multipath} paths")
            } else {
                routing_field(item, "gateway")
            }
        }
        "tables" => routing_field(item, "family"),
        "policy-rules" => format!(
            "{} · fwmark {}",
            routing_field(item, "action"),
            routing_field(item, "fwmark")
        ),
        "neighbours" => routing_field(item, "link_layer_address"),
        "nexthops" => format!(
            "{} · {}",
            routing_field(item, "gateway"),
            routing_field(item, "group_type")
        ),
        _ => "—".to_owned(),
    }
}

fn routing_state_value(collection: &str, item: &serde_json::Value) -> String {
    match collection {
        "routes" => format!(
            "{} · {} · metric {}",
            routing_field(item, "route_type"),
            routing_field(item, "protocol"),
            routing_field(item, "metric")
        ),
        "tables" => "Таблица ядра".to_owned(),
        "policy-rules" => format!(
            "{} · table {}",
            routing_field(item, "action"),
            routing_field(item, "table_id")
        ),
        "neighbours" => format!(
            "{} · flags {}",
            routing_field(item, "state"),
            routing_field(item, "flags")
        ),
        "nexthops" => format!(
            "{} · group {}",
            routing_field(item, "family"),
            routing_field(item, "group_type")
        ),
        _ => "—".to_owned(),
    }
}

#[component]
fn RoutingPage(
    collection: &'static str,
    title: &'static str,
    #[prop(optional)] family: Option<&'static str>,
) -> impl IntoView {
    let meta = RwSignal::new(None::<RoutingDisplayMeta>);
    let items = RwSignal::new(Vec::<serde_json::Value>::new());
    let total = RwSignal::new(0usize);
    let offset = RwSignal::new(0usize);
    let limit = RwSignal::new(20usize);
    let loading = RwSignal::new(true);
    let error = RwSignal::new(None::<String>);
    let search = RwSignal::new(String::new());
    let applied_search = RwSignal::new(String::new());
    let selected_family = RwSignal::new(family.unwrap_or("all").to_owned());
    let table_filter = RwSignal::new(String::new());
    let interface_filter = RwSignal::new(String::new());
    let gateway_filter = RwSignal::new(String::new());
    let protocol_filter = RwSignal::new(String::new());
    let route_type_filter = RwSignal::new(String::new());
    let page = RwSignal::new(0usize);
    let fixed_family = family;
    let load = move |refresh: bool| {
        loading.set(true);
        error.set(None);
        meta.set(None);
        items.set(Vec::new());
        total.set(0);
        offset.set(0);
        let request_offset = page.get_untracked() * 20;
        let q = query_component(&applied_search.get_untracked());
        let family_query = fixed_family
            .map(str::to_owned)
            .unwrap_or_else(|| selected_family.get_untracked());
        let family_query = if family_query == "all" {
            String::new()
        } else {
            format!("&family={family_query}")
        };
        let table_query = optional_query("table", &table_filter.get_untracked());
        let interface_query = optional_query("interface", &interface_filter.get_untracked());
        let gateway_query = optional_query("gateway", &gateway_filter.get_untracked());
        let protocol_query = optional_query("protocol", &protocol_filter.get_untracked());
        let type_query = optional_query("route_type", &route_type_filter.get_untracked());
        let refresh_query = if refresh { "&refresh=true" } else { "" };
        let url = format!(
            "/api/v1/network/routing/{collection}?offset={request_offset}&limit=20&q={q}{family_query}{table_query}{interface_query}{gateway_query}{protocol_query}{type_query}{refresh_query}"
        );
        spawn_local(async move {
            match get_routing_view(&url).await {
                Ok(value) => {
                    let source_label = if value.source == "synthetic_demo" {
                        "DEMO · синтетические данные".to_owned()
                    } else {
                        "LOCAL READ-ONLY · NETLINK_ROUTE".to_owned()
                    };
                    let status_summary = value
                        .status
                        .iter()
                        .map(|item| {
                            let family = item.family.as_deref().unwrap_or("all");
                            let error = item
                                .error
                                .as_ref()
                                .map(|value| format!(" · {}", value.code))
                                .unwrap_or_default();
                            format!("{}/{}: {:?}{}", item.subsystem, family, item.state, error)
                        })
                        .collect::<Vec<_>>()
                        .join("; ");
                    let mut visible_items = value.items;
                    if let Some(family) = fixed_family {
                        visible_items.retain(|item| {
                            item.get("family").and_then(serde_json::Value::as_str) == Some(family)
                        });
                    }
                    items.set(visible_items);
                    total.set(value.total);
                    offset.set(value.offset);
                    limit.set(value.limit);
                    meta.set(Some(RoutingDisplayMeta {
                        source_label,
                        state: value.state,
                        captured_at_utc: value.captured_at_utc,
                        snapshot_id: value.snapshot_id,
                        status_count: value.status.len(),
                        source: value.source,
                        duration_ms: value.collection_duration_ms,
                        diagnostics: value.diagnostics,
                        status_summary,
                    }));
                }
                Err(problem) => error.set(Some(problem)),
            }
            loading.set(false);
        });
    };
    // Компонент создаётся один раз при выборе маршрута. Начальный запрос запускается
    // вне реактивного эффекта, чтобы его собственные обновления сигналов не повторяли GET.
    load(false);
    let page_count = move || total.get().div_ceil(20).max(1);
    let routes_href = "/diagnostics/routes";
    let tables_href = "/diagnostics/routing-tables";
    let policy_href = "/diagnostics/policy-routing";
    let arp_href = "/diagnostics/arp";
    let ndp_href = "/diagnostics/ndp";
    let nexthops_href = "/diagnostics/nexthops";
    view! {
        <div class="page-heading"><div><p class="eyebrow">"DIAGNOSTICS · NETLINK_ROUTE"</p><h1>{title}</h1></div><span class="page-status">"READ ONLY"</span></div>
        <nav class="tabs routing-tabs" aria-label="Разделы маршрутизации">
            <a class="tab" href=routes_href>"Routes"</a><a class="tab" href=tables_href>"Routing Tables"</a>
            <a class="tab" href=policy_href>"Policy Routing"</a><a class="tab" href=arp_href>"ARP"</a>
            <a class="tab" href=ndp_href>"NDP"</a><a class="tab" href=nexthops_href>"Nexthops"</a>
        </nav>
        <section class="panel routing-panel">
            <div class="section-heading"><div><h2>{title}</h2><p class="muted">"Только чтение. Таблицы и записи не изменяются."</p></div>
                <button class="button secondary" type="button" disabled=move || loading.get() on:click=move |_| { if !loading.get_untracked() { load(true); } } >"Обновить снимок"</button></div>
            <div class="filters routing-filters">
                <div class="routing-filter-field"><label for="routing-search">"Поиск"</label>
                    <input id="routing-search" type="search" autocomplete="off" placeholder="Адрес, интерфейс, действие…" prop:value=move || search.get() on:input=move |ev| search.set(event_target_value(&ev)) />
                </div>
                {if fixed_family.is_none() { view! { <div class="routing-filter-field"><label for="routing-family">"Family"</label><select id="routing-family" disabled=move || loading.get() prop:value=move || selected_family.get() on:change=move |ev| { if !loading.get_untracked() { selected_family.set(event_target_value(&ev)); page.set(0); load(false); } }><option value="all">"IPv4 + IPv6"</option><option value="ipv4">"IPv4"</option><option value="ipv6">"IPv6"</option></select></div> }.into_any() } else { view! { <div class="routing-filter-field"><span class="muted">{family.unwrap_or_default()}</span></div> }.into_any() }}
                {if collection == "routes" { view! { <>
                    <div class="routing-filter-field"><label for="routing-table-filter">"Таблица ID"</label><input id="routing-table-filter" inputmode="numeric" pattern="[0-9]*" autocomplete="off" placeholder="любая" prop:value=move || table_filter.get() on:input=move |ev| table_filter.set(event_target_value(&ev)) /></div>
                    <div class="routing-filter-field"><label for="routing-interface-filter">"Интерфейс"</label><input id="routing-interface-filter" autocomplete="off" placeholder="имя" prop:value=move || interface_filter.get() on:input=move |ev| interface_filter.set(event_target_value(&ev)) /></div>
                    <div class="routing-filter-field"><label for="routing-gateway-filter">"Gateway"</label><input id="routing-gateway-filter" autocomplete="off" placeholder="адрес" prop:value=move || gateway_filter.get() on:input=move |ev| gateway_filter.set(event_target_value(&ev)) /></div>
                    <div class="routing-filter-field"><label for="routing-protocol-filter">"Protocol"</label><input id="routing-protocol-filter" autocomplete="off" placeholder="kernel, static…" prop:value=move || protocol_filter.get() on:input=move |ev| protocol_filter.set(event_target_value(&ev)) /></div>
                    <div class="routing-filter-field"><label for="routing-type-filter">"Route type"</label><input id="routing-type-filter" autocomplete="off" placeholder="unicast, blackhole…" prop:value=move || route_type_filter.get() on:input=move |ev| route_type_filter.set(event_target_value(&ev)) /></div>
                </> }.into_any() } else { ().into_any() }}
                <button class="button secondary" type="button" disabled=move || loading.get() on:click=move |_| { if !loading.get_untracked() { applied_search.set(search.get_untracked()); page.set(0); load(false); } } >"Найти"</button>
            </div>
            <Show when=move || loading.get()><div class="notice info" role="status">"Получение read-only снимка…"</div></Show>
            <Show when=move || error.get().is_some()><div class="notice error" role="alert"><strong>"Не удалось получить данные."</strong>{move || error.get().filter(|value| value.contains("[source_disabled]") || value.contains("[agent_discovery_disabled]")).map(|_| view! { <span class="capability-state unavailable">"LOCAL READ-ONLY выключен"</span> })}<span>{move || error.get().unwrap_or_default()}</span><button class="button secondary" type="button" on:click=move |_| load(false)>"Повторить"</button></div></Show>
            <Show when=move || meta.get().is_some()>
                <div class="routing-meta">
                    <span class="capability-state available">{move || meta.get().map(|value| value.source_label).unwrap_or_default()}</span>
                    <span>{move || meta.get().map(|value| format!("Состояние: {}", value.state)).unwrap_or_default()}</span>
                    <span>{move || meta.get().map(|value| format!("Получено: {} UTC", value.captured_at_utc)).unwrap_or_default()}</span>
                    <span>{move || format!("Записей: {}", total.get())}</span>
                    <span>{move || format!("Страница: {} строк", limit.get())}</span>
                    <span>{move || meta.get().map(|value| format!("snapshot {}", value.snapshot_id)).unwrap_or_default()}</span>
                    <span>{move || meta.get().map(|value| format!("Подсистем: {}", value.status_count)).unwrap_or_default()}</span>
                    <span>{move || meta.get().map(|value| format!("Источник: {} · {} ms", value.source, value.duration_ms)).unwrap_or_default()}</span>
                    <span>{move || meta.get().map(|value| format!("Netlink: {} requests / {} datagrams / {} messages", value.diagnostics.requests_sent, value.diagnostics.datagrams_received, value.diagnostics.messages_received)).unwrap_or_default()}</span>
                    <span>{move || meta.get().map(|value| format!("Domain / IPC / API: {} / {} / {}", value.diagnostics.domain_records, value.diagnostics.ipc_records, value.diagnostics.api_records)).unwrap_or_default()}</span>
                    <p class="muted">{move || meta.get().map(|value| value.status_summary).unwrap_or_default()}</p>
                </div>
                <Show when=move || items.get().is_empty()>
                    <div class="notice info" role="status">"Записей по этому запросу нет. Успешный пустой dump отображается отдельно от ошибки и отключённого источника."</div>
                </Show>
                <Show when=move || !items.get().is_empty()>
                    <div class="table-scroll" tabindex="0" aria-label="Снимок маршрутизации; прокрутка внутри таблицы">
                        <table class="routing-table"><thead><tr><th>"Family"</th><th>"Объект"</th><th>"Таблица / интерфейс"</th><th>"Gateway / действие"</th><th>"Тип / состояние"</th><th>"Детали"</th></tr></thead>
                            <tbody><For
                                each=move || items.get()
                                key=|item| item.get("order").and_then(serde_json::Value::as_u64).map(|order| format!("order-{order}")).unwrap_or_else(|| item.to_string())
                                children=move |item| {
                                    let family = routing_field(&item, "family");
                                    let main = routing_main_value(collection, &item);
                                    let related = routing_related_value(collection, &item);
                                    let interface_link = collection == "routes" && item.get("output_interface").and_then(serde_json::Value::as_u64).is_some();
                                    let related_cell = routing_related_cell(collection, routing_field(&item, "table_id"), related, interface_link);
                                    let detail = routing_detail_value(collection, &item);
                                    let row_state = routing_state_value(collection, &item);
                                    let json = item.to_string();
                                    view! { <tr><td>{family}</td><th scope="row">{main}</th><td>{related_cell}</td><td>{detail}</td><td>{row_state}</td><td><details><summary>Поля</summary><pre>{json}</pre></details></td></tr> }
                                }
                            /></tbody>
                        </table>
                    </div>
                </Show>
                <div class="routing-pagination">
                    <span>{move || format!("{}–{} из {}", offset.get() + usize::from(!items.get().is_empty()), offset.get() + items.get().len(), total.get())}</span>
                    <div>
                        <button class="button small secondary" type="button" disabled=move || loading.get() || page.get() == 0 on:click=move |_| { let current = page.get_untracked(); if !loading.get_untracked() && current > 0 { page.set(current - 1); load(false); } }>{"Назад"}</button>
                        <span>{move || format!("Страница {} / {}", page.get() + 1, page_count())}</span>
                        <button class="button small secondary" type="button" disabled=move || loading.get() || (page.get() + 1 >= page_count()) on:click=move |_| { let current = page.get_untracked(); if !loading.get_untracked() && current + 1 < page_count() { page.set(current + 1); load(false); } }>{"Далее"}</button>
                    </div>
                </div>
            </Show>
        </section>
    }
}

fn optional_query(key: &str, value: &str) -> String {
    let value = value.trim();
    if value.is_empty() {
        String::new()
    } else {
        format!("&{key}={}", query_component(value))
    }
}

#[component]
fn UserManagerPage(auth: AuthResponse) -> impl IntoView {
    let users = RwSignal::new(Vec::<UserRecord>::new());
    let loading = RwSignal::new(true);
    let error = RwSignal::new(None::<String>);
    let message = RwSignal::new(None::<String>);
    let username = RwSignal::new(String::new());
    let password = RwSignal::new(String::new());
    let role = RwSignal::new("read_only".to_owned());
    load_users(users, loading, error);
    let csrf = auth.csrf_token.clone();
    view! {
        <div class="page-heading"><div><p class="eyebrow">"SYSTEM"</p><h1>"User Manager"</h1></div><span class="page-status">"RBAC · локальные пользователи"</span></div>
        <div class="tabs" role="tablist" aria-label="Разделы System">
            <a class="tab active" role="tab" aria-selected="true" href="/system/user-manager">"Users"</a>
            <a class="tab" role="tab" href="/system/groups">"Groups / Roles"</a>
            <a class="tab" role="tab" href="/system/sessions">"Sessions"</a>
            <a class="tab" role="tab" href="/system/general">"General Setup"</a>
        </div>
        <Show when=move || error.get().is_some()>
            <div class="notice error" role="alert">{move || error.get().unwrap_or_default()}<button class="button secondary" on:click=move |_| load_users(users, loading, error)>"Повторить"</button></div>
        </Show>
        <Show when=move || message.get().is_some()><div class="notice info" role="status">{move || message.get().unwrap_or_default()}</div></Show>
        <section class="panel"><h2>"Создать локального пользователя"</h2>
            <p class="muted">"Пароль хранится только в виде Argon2id hash. Удаление пользователей отключено; последнего активного SuperAdmin нельзя блокировать или понижать."</p>
            <form class="form-grid" on:submit=move |event: ev::SubmitEvent| {
                event.prevent_default();
                let body = serde_json::json!({"username": username.get(), "password": password.get(), "role": role.get()});
                let csrf = csrf.clone();
                spawn_local(async move {
                    match post_json::<UserRecord, _>("/api/v1/users", &body, Some(&csrf)).await {
                        Ok(_) => { username.set(String::new()); password.set(String::new()); message.set(Some("Учётная запись создана.".into())); load_users(users, loading, error); }
                        Err(problem) => message.set(Some(problem)),
                    }
                });
            }>
                <label for="new-username">"Имя пользователя"</label><input id="new-username" required minlength="3" maxlength="64" autocomplete="off" prop:value=move || username.get() on:input=move |event| username.set(event_target_value(&event)) />
                <label for="new-password">"Временный пароль (14+ символов)"</label><input id="new-password" type="password" required minlength="14" maxlength="256" autocomplete="new-password" prop:value=move || password.get() on:input=move |event| password.set(event_target_value(&event)) />
                <label for="new-role">"Роль"</label><select id="new-role" on:change=move |event| role.set(event_target_value(&event))>
                    <option value="read_only" selected>"ReadOnly"</option><option value="firewall_admin">"FirewallAdmin"</option>
                    <option value="network_admin">"NetworkAdmin"</option><option value="security_auditor">"SecurityAuditor"</option>
                    <option value="super_admin">"SuperAdmin"</option>
                </select>
                <button class="button primary" type="submit">"Создать пользователя"</button>
            </form>
        </section>
        <section class="panel"><h2>"Локальные учётные записи"</h2>
            <Show when=move || loading.get()><div class="notice info" role="status">"Загрузка пользователей…"</div></Show>
            <div class="table-scroll"><table class="data-table"><thead><tr><th>"Имя"</th><th>"Роль"</th><th>"Состояние"</th><th>"Создано (UTC)"</th><th>"Действие"</th></tr></thead>
                <tbody>{move || users.get().into_iter().map(|user| {
                    let user_id = user.user_id.clone();
                    let display_user_id = user.user_id.clone();
                    let lock_user_id = user.user_id.clone();
                    let role_value = user.role.clone();
                    let select_csrf = auth.csrf_token.clone();
                    let lock_csrf = auth.csrf_token.clone();
                    let row_message = message;
                    let row_users = users;
                    let row_loading = loading;
                    let row_error = error;
                    let is_enabled = user.enabled;
                    let is_admin = user.role == "super_admin";
                    let enabled_label = if is_enabled { "Активна" } else { "Заблокирована" };
                    let action_label = if is_enabled { "Заблокировать" } else { "Разблокировать" };
                    view! { <tr data-user-id=display_user_id>
                        <td>{user.username}</td><td>
                            <select aria-label="Назначить роль" prop:value=role_value.clone() on:change=move |event| {
                                let next_role = event_target_value(&event);
                                let csrf = select_csrf.clone(); let user_id = user_id.clone();
                                spawn_local(async move {
                                    match patch_json::<UserRecord, _>(&format!("/api/v1/users/{user_id}"), &serde_json::json!({"role": next_role}), &csrf).await {
                                        Ok(_) => { row_message.set(Some("Роль обновлена.".into())); load_users(row_users, row_loading, row_error); }
                                        Err(problem) => row_message.set(Some(problem)),
                                    }
                                });
                            }>
                                <option value="super_admin">"SuperAdmin"</option><option value="firewall_admin">"FirewallAdmin"</option>
                                <option value="network_admin">"NetworkAdmin"</option><option value="security_auditor">"SecurityAuditor"</option><option value="read_only">"ReadOnly"</option>
                            </select>
                        </td><td>{enabled_label}</td><td>{user.created_at}</td>
                        <td><button class="button secondary small" disabled=is_admin && is_enabled on:click=move |_| {
                            let next = !is_enabled; let csrf = lock_csrf.clone(); let user_id = lock_user_id.clone();
                            spawn_local(async move {
                                match patch_json::<UserRecord, _>(&format!("/api/v1/users/{user_id}"), &serde_json::json!({"enabled": next}), &csrf).await {
                                    Ok(_) => { row_message.set(Some("Состояние учётной записи обновлено.".into())); load_users(row_users, row_loading, row_error); }
                                    Err(problem) => row_message.set(Some(problem)),
                                }
                            });
                        }>{action_label}</button></td>
                    </tr> }
                }).collect_view()}</tbody>
            </table></div>
            <p class="muted">{format!("Текущий оператор: {} · {} · {} permissions", auth.user.username, auth.user.role, auth.permissions.len())}</p>
        </section>
    }
}

#[component]
fn RolesPage() -> impl IntoView {
    let roles = RwSignal::new(Vec::<RoleRecord>::new());
    let loading = RwSignal::new(true);
    let error = RwSignal::new(None::<String>);
    spawn_local(async move {
        match get_json::<RoleList>("/api/v1/roles").await {
            Ok(value) => roles.set(value.roles),
            Err(problem) => error.set(Some(problem)),
        }
        loading.set(false);
    });
    view! {
        <div class="page-heading"><div><p class="eyebrow">"SYSTEM"</p><h1>"Groups / Roles"</h1></div><span class="page-status">"Default deny"</span></div>
        <div class="tabs" role="tablist" aria-label="Разделы System"><a class="tab" href="/system/user-manager">"Users"</a><a class="tab active" aria-selected="true" href="/system/groups">"Groups / Roles"</a><a class="tab" href="/system/sessions">"Sessions"</a><a class="tab" href="/system/general">"General Setup"</a></div>
        <Show when=move || loading.get()><div class="notice info" role="status">"Загрузка матрицы разрешений…"</div></Show>
        <Show when=move || error.get().is_some()><div class="notice error" role="alert">{move || error.get().unwrap_or_default()}</div></Show>
        <section class="panel"><h2>"Роли и серверные разрешения"</h2><p class="muted">"Backend проверяет каждый endpoint; разрешения отсутствуют по умолчанию. Операции управления сетевой конфигурацией пока не зарегистрированы."</p>
            <div class="role-grid">{move || roles.get().into_iter().map(|role| view! {
                <article class="role-card"><h3>{role.label}</h3><p class="muted">{role.role}</p>
                    <ul>{role.permissions.into_iter().map(|permission| view! { <li>{permission}</li> }).collect_view()}</ul>
                </article>
            }).collect_view()}</div>
        </section>
    }
}

#[component]
fn SessionsPage(auth: AuthResponse) -> impl IntoView {
    let sessions = RwSignal::new(Vec::<SessionRecord>::new());
    let error = RwSignal::new(None::<String>);
    let message = RwSignal::new(None::<String>);
    let reload = move || {
        spawn_local(async move {
            match get_json::<SessionList>("/api/v1/sessions").await {
                Ok(value) => sessions.set(value.sessions),
                Err(problem) => error.set(Some(problem)),
            }
        })
    };
    reload();
    view! {
        <div class="page-heading"><div><p class="eyebrow">"SYSTEM"</p><h1>"Sessions"</h1></div><span class="page-status">"Server-side · 30 min idle"</span></div>
        <div class="tabs" role="tablist" aria-label="Разделы System"><a class="tab" href="/system/user-manager">"Users"</a><a class="tab" href="/system/groups">"Groups / Roles"</a><a class="tab active" aria-selected="true" href="/system/sessions">"Sessions"</a><a class="tab" href="/system/general">"General Setup"</a></div>
        <Show when=move || error.get().is_some()><div class="notice error" role="alert">{move || error.get().unwrap_or_default()}<button class="button secondary" on:click=move |_| reload()>"Повторить"</button></div></Show>
        <Show when=move || message.get().is_some()><div class="notice info" role="status">{move || message.get().unwrap_or_default()}</div></Show>
        <section class="panel"><h2>"Активные сессии"</h2><p class="muted">"Видимость ограничена текущей учётной записью; SuperAdmin видит все активные сессии. Закрытые или просроченные сессии API отклоняет."</p>
            <div class="table-scroll"><table class="data-table"><thead><tr><th>"Пользователь"</th><th>"Источник"</th><th>"User-Agent"</th><th>"Создана (Unix UTC)"</th><th>"Последняя активность"</th><th>"Истекает"</th><th>"Действие"</th></tr></thead><tbody>
                {move || sessions.get().into_iter().map(|session| {
                    let session_id = session.session_id.clone(); let csrf = auth.csrf_token.clone();
                    let row_sessions = sessions; let row_message = message; let row_error = error;
                    view! { <tr><td>{session.username}{if session.current { " · текущая" } else { "" }}</td><td>{session.source}</td><td>{session.user_agent}</td><td>{session.created_at}</td><td>{session.last_seen_at}</td><td>{session.expires_at}</td>
                        <td><button class="button secondary small" on:click=move |_| {
                            let csrf = csrf.clone(); let session_id = session_id.clone();
                            spawn_local(async move {
                                match delete_json(&format!("/api/v1/sessions/{session_id}"), &csrf).await {
                                    Ok(()) => { row_message.set(Some("Сессия завершена.".into())); match get_json::<SessionList>("/api/v1/sessions").await { Ok(value) => row_sessions.set(value.sessions), Err(problem) => row_error.set(Some(problem)) } }
                                    Err(problem) => row_error.set(Some(problem)),
                                }
                            });
                        }>{if session.current { "Завершить эту сессию" } else { "Завершить" }}</button></td></tr> }
                }).collect_view()}
            </tbody></table></div>
        </section>
    }
}

#[component]
fn GeneralSetupPage(auth: AuthResponse) -> impl IntoView {
    let current_password = RwSignal::new(String::new());
    let new_password = RwSignal::new(String::new());
    let message = RwSignal::new(None::<String>);
    let password_changed = RwSignal::new(false);
    let csrf = auth.csrf_token.clone();
    view! {
        <div class="page-heading"><div><p class="eyebrow">"SYSTEM"</p><h1>"General Setup"</h1></div><span class="page-status">"Security foundation"</span></div>
        <div class="tabs" role="tablist" aria-label="Разделы System"><a class="tab" href="/system/user-manager">"Users"</a><a class="tab" href="/system/groups">"Groups / Roles"</a><a class="tab" href="/system/sessions">"Sessions"</a><a class="tab active" aria-selected="true" href="/system/general">"General Setup"</a></div>
        <section class="panel"><h2>"Текущая сессия"</h2><dl class="status-list"><dt>"Пользователь"</dt><dd>{auth.user.username.clone()}</dd><dt>"Роль"</dt><dd>{auth.user.role.clone()}</dd><dt>"Идентификатор"</dt><dd class="monospace">{auth.user.user_id.clone()}</dd><dt>"Пароль"</dt><dd>"Argon2id; не хранится в открытом виде"</dd><dt>"Сессия"</dt><dd>"HttpOnly · SameSite=Strict · 8 ч максимум · 30 мин бездействия"</dd><dt>"Реальный источник сетевых данных"</dt><dd>"Отключён"</dd></dl></section>
        <section class="panel"><h2>"Сменить пароль"</h2><p class="muted">"После успешной смены все активные сессии этой учётной записи будут отозваны; потребуется повторный вход."</p>
            <form class="form-grid" on:submit=move |event: ev::SubmitEvent| {
                event.prevent_default(); let csrf = csrf.clone();
                let body = serde_json::json!({"current_password": current_password.get(), "new_password": new_password.get()});
                spawn_local(async move { match post_json::<serde_json::Value, _>("/api/v1/auth/password", &body, Some(&csrf)).await {
                    Ok(_) => { current_password.set(String::new()); new_password.set(String::new()); password_changed.set(true); message.set(Some("Пароль изменён, все сессии отозваны.".into())); }
                    Err(problem) => message.set(Some(problem)),
                }});
            }>
                <label for="current-password">"Текущий пароль"</label><input id="current-password" type="password" autocomplete="current-password" required prop:value=move || current_password.get() on:input=move |event| current_password.set(event_target_value(&event)) />
                <label for="new-password-change">"Новый пароль (14+ символов)"</label><input id="new-password-change" type="password" autocomplete="new-password" minlength="14" maxlength="256" required prop:value=move || new_password.get() on:input=move |event| new_password.set(event_target_value(&event)) />
                <button class="button primary" type="submit">"Изменить пароль"</button>
            </form>
            <Show when=move || message.get().is_some()><div class="notice info" role="status">{move || message.get().unwrap_or_default()}<Show when=move || password_changed.get()><a class="button primary" href="/">"Войти с новым паролем"</a></Show></div></Show>
        </section>
        <section class="panel"><h2>"TLS и reverse proxy"</h2><p>"HTTPS включается через LSG_TLS_CERT и LSG_TLS_KEY. Reverse proxy не доверяется по умолчанию; только адреса LSG_TRUSTED_PROXIES могут сообщать схему и внешний Host."</p><p class="muted">"Установка сертификатов в системное хранилище и занятие портов 80/443 не выполняются."</p></section>
    }
}

fn refresh_configuration(
    running: RwSignal<Option<ConfigurationRunningView>>,
    desired: RwSignal<Option<ConfigurationDesiredView>>,
    candidates: RwSignal<Vec<ConfigurationCandidateView>>,
    source: RwSignal<String>,
    loading: RwSignal<bool>,
    error: RwSignal<Option<String>>,
) {
    loading.set(true);
    error.set(None);
    spawn_local(async move {
        match get_json::<ConfigurationRunningView>("/api/v1/configuration/running").await {
            Ok(value) => running.set(Some(value)),
            Err(problem) => error.set(Some(problem)),
        }
        match get_json::<ConfigurationDesiredView>("/api/v1/configuration/desired").await {
            Ok(value) => desired.set(Some(value)),
            Err(problem) => error.set(Some(problem)),
        }
        match get_json::<ConfigurationCandidateList>(
            "/api/v1/configuration/candidates?limit=50&offset=0",
        )
        .await
        {
            Ok(value) => {
                source.set(value.source);
                candidates.set(value.items);
            }
            Err(problem) => error.set(Some(problem)),
        }
        loading.set(false);
    });
}

#[component]
fn ConfigurationCandidatesPage(auth: AuthResponse) -> impl IntoView {
    let running = RwSignal::new(None::<ConfigurationRunningView>);
    let desired = RwSignal::new(None::<ConfigurationDesiredView>);
    let candidates = RwSignal::new(Vec::<ConfigurationCandidateView>::new());
    let source = RwSignal::new(String::new());
    let loading = RwSignal::new(true);
    let error = RwSignal::new(None::<String>);
    let notice = RwSignal::new(None::<String>);
    let draft_text = RwSignal::new(String::new());
    let selected_diff = RwSignal::new(None::<String>);
    let can_edit = auth.permissions.iter().any(|value| value == "config.edit");
    let can_validate = auth
        .permissions
        .iter()
        .any(|value| value == "config.validate");
    let csrf_token = auth.csrf_token.clone();

    refresh_configuration(running, desired, candidates, source, loading, error);

    let submit_notice = notice;
    let submit_error = error;
    let submit_draft = draft_text;
    let submit_running = running;
    let submit_desired = desired;
    let submit_candidates = candidates;
    let submit_source = source;
    let submit_loading = loading;
    let submit_csrf = csrf_token.clone();
    let submit = move |event: ev::SubmitEvent| {
        event.prevent_default();
        let notice = submit_notice;
        let error = submit_error;
        notice.set(None);
        error.set(None);
        let parsed = match serde_json::from_str::<serde_json::Value>(&submit_draft.get()) {
            Ok(value) => value,
            Err(_) => {
                error.set(Some("JSON синтаксически некорректен".into()));
                return;
            }
        };
        let expected_base_revision = submit_desired.get().and_then(|state| state.revision);
        let body = serde_json::json!({
            "expected_base_revision": expected_base_revision,
            "model": parsed,
        });
        let csrf = submit_csrf.clone();
        let running = submit_running;
        let desired = submit_desired;
        let candidates = submit_candidates;
        let source = submit_source;
        let loading = submit_loading;
        spawn_local(async move {
            match post_json::<ConfigurationCandidateView, _>(
                "/api/v1/configuration/candidates",
                &body,
                Some(&csrf),
            )
            .await
            {
                Ok(candidate) => {
                    notice.set(Some(format!(
                        "Draft {} сохранён в локальной базе",
                        candidate.candidate_id
                    )));
                    refresh_configuration(running, desired, candidates, source, loading, error);
                }
                Err(problem) => error.set(Some(problem)),
            }
        });
    };

    let row_csrf = csrf_token.clone();
    let can_commit = auth
        .permissions
        .iter()
        .any(|value| value == "config.confirm")
        && can_edit;
    let candidate_rows = move || {
        candidates
            .get()
            .into_iter()
            .map(|candidate| {
                let diff_id = candidate.candidate_id.clone();
                let validate_id = candidate.candidate_id.clone();
                let commit_id = candidate.candidate_id.clone();
                let csrf = row_csrf.clone();
                let commit_csrf = row_csrf.clone();
                let object_count = candidate.object_count;
                let is_validated = candidate.validation_valid == Some(true);
                let validation_status = candidate
                    .validation_valid
                    .map(|valid| if valid { "schema valid" } else { "validation failed" })
                    .unwrap_or("not validated");
                let committed_revision = candidate.committed_revision;
                let validate_action = move |_| {
                    let id = validate_id.clone();
                    let csrf = csrf.clone();
                    let error = error;
                    let notice = notice;
                    let running = running;
                    let desired = desired;
                    let candidates = candidates;
                    let source = source;
                    let loading = loading;
                    spawn_local(async move {
                        let response = Request::post(&format!(
                            "/api/v1/configuration/candidates/{id}/validate"
                        ))
                        .header("x-csrf-token", &csrf)
                        .send()
                        .await;
                        match response {
                            Ok(response) if response.ok() => {
                                match response.json::<serde_json::Value>().await {
                                    Ok(value) => {
                                        notice.set(Some(format!(
                                            "Offline schema validation: {}",
                                            if value["validation"]["valid"] == true {
                                                "valid"
                                            } else {
                                                "failed"
                                            }
                                        )));
                                        refresh_configuration(
                                            running,
                                            desired,
                                            candidates,
                                            source,
                                            loading,
                                            error,
                                        );
                                    }
                                    Err(_) => error.set(Some(
                                        "API вернул некорректный ответ validation".into(),
                                    )),
                                }
                            }
                            Ok(response) => error.set(Some(format!(
                                "Validation отклонена: HTTP {}",
                                response.status()
                            ))),
                            Err(_) => error.set(Some("API недоступен".into())),
                        }
                    });
                };
                let commit_action = move |_| {
                    let id = commit_id.clone();
                    let csrf = commit_csrf.clone();
                    let error = error;
                    let notice = notice;
                    let running = running;
                    let desired = desired;
                    let candidates = candidates;
                    let source = source;
                    let loading = loading;
                    spawn_local(async move {
                        match post_json::<serde_json::Value, _>(
                            &format!("/api/v1/configuration/candidates/{id}/commit"),
                            &serde_json::json!({}),
                            Some(&csrf),
                        )
                        .await
                        {
                            Ok(response) => {
                                let revision = response["revision"]["revision"]
                                    .as_i64().map_or_else(|| "?".to_owned(), |v| v.to_string());
                                notice.set(Some(format!(
                                    "Desired revision {revision} сохранена только в LSG; изменения хоста не выполнялись"
                                )));
                                refresh_configuration(
                                    running, desired, candidates, source, loading, error,
                                );
                            }
                            Err(problem) => error.set(Some(problem)),
                        }
                    });
                };
                view! {
                    <tr>
                        <td class="monospace">{candidate.candidate_id}</td>
                        <td>{committed_revision.map_or_else(|| candidate.state.clone(), |revision| format!("revision {revision}"))}</td>
                        <td>{candidate.base_revision.map_or_else(|| "none".to_owned(), |value| value.to_string())}</td>
                        <td>{object_count}</td>
                        <td>{validation_status}</td>
                        <td class="monospace">{candidate.model_digest.chars().take(16).collect::<String>()}</td>
                        <td>
                            <div class="table-actions">
                                <button class="button small secondary" type="button" on:click=move |_| {
                                    let id = diff_id.clone();
                                    spawn_local(async move {
                                        match get_json::<serde_json::Value>(&format!("/api/v1/configuration/candidates/{id}/diff")).await {
                                            Ok(value) => selected_diff.set(serde_json::to_string_pretty(&value).ok()),
                                            Err(problem) => error.set(Some(problem)),
                                        }
                                    });
                                }>{"Diff"}</button>
                                <button class="button small secondary" type="button" hidden=move || !can_validate on:click=validate_action>{"Проверить схему"}</button>
                                <button class="button small primary" type="button" hidden=move || !can_commit || committed_revision.is_some() || !is_validated on:click=commit_action>{"Зафиксировать revision"}</button>
                            </div>
                        </td>
                    </tr>
                }
            })
            .collect_view()
    };

    view! {
        <div class="page-heading"><div><p class="eyebrow">"SYSTEM · CONFIGURATION"</p><h1>"Configuration Candidates"</h1></div><span class="page-status">"Apply отключён"</span></div>
        <div class="notice info" role="status">"Сохранение меняет только candidate в локальной базе. Сетевые настройки и работающие службы не затрагиваются."</div>
        <Show when=move || loading.get()><div class="notice info" role="status">"Загрузка configuration state…"</div></Show>
        <Show when=move || error.get().is_some()><div class="notice error" role="alert">{move || error.get().unwrap_or_default()}</div></Show>
        <Show when=move || notice.get().is_some()><div class="notice success" role="status">{move || notice.get().unwrap_or_default()}</div></Show>
        <section class="panel">
            <h2>"Running configuration"</h2>
            <dl class="status-list"><dt>"Состояние"</dt><dd>{move || running.get().map(|state| state.state).unwrap_or_else(|| "unknown".into())}</dd>
                <dt>"Ревизия"</dt><dd>{move || running.get().and_then(|state| state.revision).map_or_else(|| "—".into(), |value| value.to_string())}</dd>
                <dt>"Источник drafts"</dt><dd>{move || source.get()}</dd>
            </dl>
            <h3>"Desired revision (локальная модель)"</h3>
            <dl class="status-list"><dt>"Состояние"</dt><dd>{move || desired.get().map(|state| state.status).unwrap_or_else(|| "unknown".into())}</dd>
                <dt>"Revision"</dt><dd>{move || desired.get().and_then(|state| state.revision).map_or_else(|| "—".into(), |value| value.to_string())}</dd>
                <dt>"Объектов"</dt><dd>{move || desired.get().and_then(|state| state.object_count).map_or_else(|| "—".into(), |value| value.to_string())}</dd>
                <dt>"Digest SHA-256"</dt><dd class="monospace">{move || desired.get().and_then(|state| state.model_digest).unwrap_or_else(|| "—".into())}</dd>
            </dl>
            <button class="button secondary" type="button" disabled=move || loading.get() on:click=move |_| refresh_configuration(running, desired, candidates, source, loading, error)>"Обновить список"</button>
        </section>
            <section class="panel" hidden=move || !can_edit>
                <h2>"Новый candidate"</h2>
                <p class="muted">"JSON должен соответствовать schema version 1. Типы объектов и все поля проверяются сервером. Секреты и raw kernel messages схема не принимает."</p>
                <form class="configuration-draft-form" on:submit=submit>
                    <label for="configuration-model">"Configuration model JSON"</label>
                    <textarea id="configuration-model" class="configuration-editor" rows="8" maxlength="1048576" autocomplete="off" spellcheck="false" prop:value=move || draft_text.get() on:input=move |event| draft_text.set(event_target_value(&event))></textarea>
                    <button class="button primary" type="submit" disabled=move || loading.get() || desired.get().is_none()>"Сохранить draft"</button>
                </form>
            </section>
        <section class="panel">
            <h2>"Candidates"</h2>
            <div class="table-scroll"><table class="data-table"><thead><tr><th>"ID"</th><th>"Состояние"</th><th>"Base revision"</th><th>"Объекты"</th><th>"Проверка"</th><th>"Digest SHA-256"</th><th>"Действия"</th></tr></thead>
                <tbody>{move || candidate_rows()}</tbody>
            </table></div>
            <Show when=move || candidates.get().is_empty() && !loading.get()><p class="empty-state">"Candidates отсутствуют"</p></Show>
        </section>
        <Show when=move || selected_diff.get().is_some()>
            <section class="panel" aria-live="polite"><div class="section-heading"><h2>"Semantic object diff"</h2><button class="button small secondary" type="button" on:click=move |_| selected_diff.set(None)>"Закрыть"</button></div>
                <pre class="code-block">{move || selected_diff.get().unwrap_or_default()}</pre>
                <p class="muted">"Diff показывает изменения моделей. Kernel operations и Apply не создаются."</p>
            </section>
        </Show>
    }
}

#[component]
fn AuditPage(endpoint: &'static str, title: &'static str) -> impl IntoView {
    let events = RwSignal::new(Vec::<AuditRecord>::new());
    let loading = RwSignal::new(true);
    let error = RwSignal::new(None::<String>);
    let path = format!("/api/v1/{endpoint}");
    spawn_local(async move {
        match get_json::<AuditList>(&path).await {
            Ok(value) => events.set(value.events),
            Err(problem) => error.set(Some(problem)),
        }
        loading.set(false);
    });
    view! {
        <div class="page-heading"><div><p class="eyebrow">"STATUS"</p><h1>{title}</h1></div><span class="page-status">"Только чтение"</span></div>
        <div class="tabs" role="tablist" aria-label="Журналы Status"><a class="tab active" href="/status/authentication-logs">"Authentication Logs"</a><a class="tab" href="/status/audit-logs">"Audit Logs"</a></div>
        <Show when=move || loading.get()><div class="notice info" role="status">"Загрузка журнала…"</div></Show>
        <Show when=move || error.get().is_some()><div class="notice error" role="alert">{move || error.get().unwrap_or_default()}</div></Show>
        <section class="panel"><h2>{title}</h2><p class="muted">"Аудит доступен только на чтение через Web API. Пароли, cookies, токены и секреты не журналируются."</p>
            <div class="table-scroll"><table class="data-table"><thead><tr><th>"UTC"</th><th>"Event ID"</th><th>"Request ID"</th><th>"User"</th><th>"Role"</th><th>"Источник"</th><th>"Операция"</th><th>"Объект"</th><th>"Результат"</th><th>"Причина"</th></tr></thead><tbody>
                {move || events.get().into_iter().map(|event| view! { <tr><td>{event.occurred_at}</td><td class="monospace">{event.event_id}</td><td class="monospace">{event.request_id}</td><td>{event.username.unwrap_or_else(|| "—".into())}</td><td>{event.role.unwrap_or_else(|| "—".into())}</td><td>{event.source}</td><td>{event.operation}</td><td>{event.object}</td><td>{event.result}</td><td>{event.reason.unwrap_or_else(|| "—".into())}</td></tr> }).collect_view()}
            </tbody></table></div>
        </section>
    }
}

#[component]
fn Dashboard(catalog: RwSignal<Option<NavigationCatalog>>) -> impl IntoView {
    let data = RwSignal::new(None::<DashboardData>);
    let loading = RwSignal::new(true);
    let error = RwSignal::new(None::<String>);
    let load = move || {
        loading.set(true);
        error.set(None);
        spawn_local(async move {
            let result = async {
                Ok::<_, String>(DashboardData {
                    health: get_json("/healthz").await?,
                    ready: get_json("/readyz").await?,
                    version: get_json("/version").await?,
                })
            }
            .await;
            match result {
                Ok(value) => data.set(Some(value)),
                Err(problem) => error.set(Some(problem)),
            }
            loading.set(false);
        });
    };
    load();
    view! {
        <div class="page-heading"><div><p class="eyebrow">"STATUS"</p><h1>"Dashboard"</h1></div><span class="page-status">"Каркас приложения"</span></div>
        <div class="dashboard-grid">
            <section class="panel status-panel">
                <h2>"Состояние приложения"</h2>
                <Show when=move || loading.get()><p role="status">"Загрузка состояния…"</p></Show>
                <Show when=move || error.get().is_some()>
                    <div class="notice error" role="alert"><span>{move || error.get().unwrap_or_default()}</span>
                        <button class="button secondary" on:click=move |_| load()>"Повторить"</button></div>
                </Show>
                <Show when=move || data.get().is_some()>
                    <dl class="status-list">
                        <dt>"API"</dt><dd><span class="status-dot ok"></span>{move || data.get().map(|d| d.health.status).unwrap_or_default()}</dd>
                        <dt>"Готовность приложения"</dt><dd>{move || data.get().map(|d| if d.ready.ready { "Готово".to_owned() } else { "Не готово".to_owned() }).unwrap_or_default()}</dd>
                        <dt>"Версия"</dt><dd>{move || data.get().map(|d| d.version.version).unwrap_or_default()}</dd>
                        <dt>"Компонент"</dt><dd>{move || data.get().map(|d| d.version.component).unwrap_or_default()}</dd>
                        <dt>"Сборка"</dt><dd>{move || data.get().map(|d| d.version.build_id).unwrap_or_default()}</dd>
                    </dl>
                    <p class="muted">{move || data.get().map(|d| d.ready.scope).unwrap_or_default()}</p>
                </Show>
            </section>
            <section class="panel">
                <h2>"Сетевые данные"</h2>
                <p class="notice info">"Интерфейсы показываются только при явном включении LOCAL READ-ONLY. LSG не назначает WAN/LAN и не меняет сетевые параметры."</p>
                <p class="muted">"Синтетические правила доступны только при явном запуске с LSG_DEMO=1. Данные интерфейсов в обычном режиме не подменяются тестовыми."</p>
            </section>
            <NetworkDashboardWidget/>
            <section class="panel capabilities-panel">
                <h2>"Доступность модулей"</h2>
                {move || catalog.get().map(|value| {
                    let modules: Vec<_> = value.capabilities.into_iter().filter(|c| c.module.is_some()).collect();
                    modules.into_iter().map(|capability| {
                        let (state_label, state_class) = match capability.state {
                            CapabilityState::Implemented => ("РЕАЛИЗОВАНО", "capability-state available"),
                            CapabilityState::Partial => ("PARTIAL", "capability-state unavailable"),
                            CapabilityState::NotImplemented => ("NOT IMPLEMENTED", "capability-state unavailable"),
                        };
                        view! { <article class="capability-row"><div><strong>{capability.label}</strong><p class="muted">{capability.note}</p></div><span class=state_class>{state_label}</span></article> }
                    }).collect_view()
                })}
            </section>
            <section class="panel">
                <h2>"Быстрый переход"</h2>
                <a class="button" href="/firewall/rules">"Firewall → Rules"</a>
                <a class="button secondary" href="/firewall/discovery">"Firewall → Read-only Discovery"</a>
                <p class="muted">"В обычном режиме страница явно сообщает, что источник данных отключён."</p>
            </section>
        </div>
    }
}

#[component]
fn RulesPage() -> impl IntoView {
    let rules = RwSignal::new(None::<RulesResponse>);
    let loading = RwSignal::new(true);
    let error = RwSignal::new(None::<String>);
    let selected_chain = RwSignal::new(String::new());
    let query = RwSignal::new(String::new());
    let page = RwSignal::new(1usize);
    let selected_rule = RwSignal::new(None::<RuleRecord>);
    let focus_trigger = RwSignal::new(None::<String>);
    let load = move || {
        loading.set(true);
        error.set(None);
        spawn_local(async move {
            match get_json::<RulesResponse>("/api/v1/firewall/rules").await {
                Ok(value) => {
                    if let Some(first) = value.chains.first() {
                        selected_chain.set(first.key.clone());
                    }
                    rules.set(Some(value));
                }
                Err(problem) => error.set(Some(problem)),
            }
            loading.set(false);
        });
    };
    load();
    let filtered_count = move || filter_rules(rules.get(), selected_chain.get(), query.get()).len();
    let page_count = move || filtered_count().div_ceil(PAGE_SIZE).max(1);
    let page_rows = move || {
        let all = filter_rules(rules.get(), selected_chain.get(), query.get());
        let start = page.get().saturating_sub(1) * PAGE_SIZE;
        all.into_iter()
            .skip(start)
            .take(PAGE_SIZE)
            .collect::<Vec<_>>()
    };

    Effect::new(move |_| {
        if selected_rule.get().is_some() {
            set_background_inert(true);
            if let Some(element) = web_sys::window()
                .and_then(|window| window.document())
                .and_then(|document| document.query_selector(".detail-close").ok().flatten())
                .and_then(|element| element.dyn_into::<web_sys::HtmlElement>().ok())
            {
                let _ = element.focus();
            }
        } else {
            set_background_inert(false);
        }
    });

    view! {
        <div class="page-heading"><div><p class="eyebrow">"FIREWALL"</p><h1>"Rules"</h1></div><span class="page-status">"Только чтение"</span></div>
        <div class="tabs" role="tablist" aria-label="Разделы Firewall">
            <a class="tab active" role="tab" aria-selected="true" href="/firewall/rules">"Rules"</a>
            <button class="tab disabled" role="tab" disabled title="NAT не реализован">"NAT · NOT IMPLEMENTED"</button>
            <button class="tab disabled" role="tab" disabled title="Aliases не реализованы">"Aliases · NOT IMPLEMENTED"</button>
        </div>
        <section class="panel rules-panel">
            <div class="section-heading"><div><h2>"Набор правил"</h2><p class="muted">"Порядок строк соответствует позиции источника; цепочки Linux не подменяются WAN/LAN."</p></div>
                <span class="result-count">{move || format!("{} правил в цепочке", filtered_count())}</span></div>
            <Show when=move || loading.get()><div class="notice info" role="status">"Загрузка правил…"</div></Show>
            <Show when=move || error.get().is_some()>
                <div class="notice error" role="alert"><strong>"Не удалось загрузить правила."</strong><span>{move || error.get().unwrap_or_default()}</span>
                    <button class="button secondary" on:click=move |_| load()>"Повторить"</button></div>
            </Show>
            <Show when=move || rules.get().is_some_and(|d| d.state == RuleDataState::SourceDisabled)>
                <div class="notice info" role="status"><strong>"Источник данных отключён"</strong><span>{move || rules.get().map(|d| d.reason).unwrap_or_default()}</span>
                    <p>"Текущие firewall-правила не читались. Для интерфейсного примера перезапустите приложение с LSG_DEMO=1."</p></div>
            </Show>
            <Show when=move || rules.get().is_some_and(|d| d.state == RuleDataState::SyntheticDemo)>
                <div class="notice warning"><strong>"DEMO · синтетические данные"</strong><span>{move || rules.get().map(|d| d.reason).unwrap_or_default()}</span></div>
                <div class="filters">
                    <label for="chain-select">"Цепочка"</label>
                    <select id="chain-select" on:change=move |ev| { selected_chain.set(event_target_value(&ev)); page.set(1); }
                        prop:value=move || selected_chain.get()>
                        {move || rules.get().map(|data| data.chains.into_iter().map(|chain| {
                            let label = format!("{} · {} {}", chain.key, chain.family, chain.table);
                            view! { <option value=chain.key>{label}</option> }
                        }).collect_view())}
                    </select>
                    <label for="rule-filter">"Фильтр"</label>
                    <input id="rule-filter" type="search" autocomplete="off" placeholder="Адрес, протокол, действие, комментарий…"
                        on:input=move |ev| { query.set(event_target_value(&ev)); page.set(1); } />
                </div>
                {move || rules.get().and_then(|data| data.chains.into_iter().find(|c| c.key == selected_chain.get())).map(|chain| view! {
                    <div class="chain-meta"><strong>{chain.family}</strong><span>"table "{chain.table}</span><span>"chain "{chain.chain}</span>
                        {chain.hook.map(|hook| view!{<span>"hook "{hook}</span>})}
                        {chain.priority.map(|priority| view!{<span>"priority "{priority}</span>})}
                    </div>
                })}
                <div class="table-scroll" tabindex="0" aria-label="Таблица правил; прокрутка внутри области">
                    <table class="rules-table">
                        <thead><tr>
                            <th scope="col">"Позиция"</th><th scope="col">"Действие"</th><th scope="col">"Протокол"</th>
                            <th scope="col">"Источник"</th><th scope="col">"Порт источника"</th><th scope="col">"Назначение"</th>
                            <th scope="col">"Порт назначения"</th><th scope="col">"Интерфейс"</th><th scope="col">"Комментарий"</th><th scope="col">"Детали"</th>
                        </tr></thead>
                        <tbody>{move || {
                            let rows = page_rows();
                            if rows.is_empty() { return view! { <tr><td colspan="10" class="empty-row">"Совпадений нет."</td></tr> }.into_any(); }
                            rows.into_iter().map(|record| {
                                let action_class = if record.opaque { "action opaque" } else { "action" };
                                let action_label = record.action.label();
                                let key = format!("{}-{}", record.chain, record.source_position);
                                let button_key = key.clone();
                                let open_record = record.clone();
                                view! { <tr>
                                    <td>{record.source_position}</td><td><span class=action_class>{action_label}</span></td><td>{record.protocol}</td>
                                    <td>{record.source}</td><td>{record.source_port}</td><td>{record.destination}</td><td>{record.destination_port}</td>
                                    <td>{record.interface}</td><td class="comment-cell">{record.comment}</td>
                                    <td><button class="button small detail-trigger" data-rule-key=key
                                        on:click=move |_| { focus_trigger.set(Some(button_key.clone())); selected_rule.set(Some(open_record.clone())); }>
                                        "Открыть"
                                    </button></td>
                                </tr> }.into_any()
                            }).collect_view().into_any()
                        }}</tbody>
                    </table>
                </div>
                <div class="pagination" aria-label="Страницы результатов">
                    <button class="button secondary" disabled={move || page.get() <= 1} on:click=move |_| page.update(|n| *n = n.saturating_sub(1))>"Предыдущая"</button>
                    <span aria-live="polite">{move || format!("Страница {} из {}", page.get(), page_count())}</span>
                    <button class="button secondary" disabled={move || page.get() >= page_count()} on:click=move |_| page.update(|n| *n += 1)>"Следующая"</button>
                </div>
            </Show>
        </section>
        <Show when=move || selected_rule.get().is_some()>
            <div class="detail-scrim" on:click=move |_| close_rule_detail(selected_rule, focus_trigger)>
                <section class="detail-panel" role="dialog" aria-modal="true" aria-labelledby="detail-title" tabindex="-1"
                    on:keydown=move |ev: ev::KeyboardEvent| {
                        if ev.key() == "Escape" {
                            ev.prevent_default();
                            close_rule_detail(selected_rule, focus_trigger);
                        } else if ev.key() == "Tab" {
                            ev.prevent_default();
                            if let Some(element) = web_sys::window()
                                .and_then(|window| window.document())
                                .and_then(|document| document.query_selector(".detail-close").ok().flatten())
                                .and_then(|element| element.dyn_into::<web_sys::HtmlElement>().ok())
                            {
                                let _ = element.focus();
                            }
                        }
                    }
                    on:click=move |ev| ev.stop_propagation()>
                    <div class="detail-heading"><div><p class="eyebrow">"ПОДРОБНОСТИ ПРАВИЛА"</p><h2 id="detail-title">"Правило"</h2></div>
                        <button class="button secondary detail-close" aria-label="Закрыть подробности правила"
                            on:click=move |_| close_rule_detail(selected_rule, focus_trigger)>"Закрыть"</button></div>
                    {move || selected_rule.get().map(|record| view! {
                        <p class="notice warning">{if record.opaque { "Объект opaque. Его действие и семантика не интерпретируются; редактирование запрещено." } else { "Просмотр доступен; изменение правил не реализовано." }}</p>
                        <dl class="detail-grid">
                            <dt>"Семейство"</dt><dd>{record.family}</dd><dt>"Таблица"</dt><dd>{record.table}</dd>
                            <dt>"Цепочка"</dt><dd>{record.chain}</dd><dt>"Hook"</dt><dd>{record.hook.unwrap_or_else(|| "не определён".into())}</dd>
                            <dt>"Priority"</dt><dd>{record.priority.map(|v| v.to_string()).unwrap_or_else(|| "не определён".into())}</dd>
                            <dt>"Позиция источника"</dt><dd>{record.source_position}</dd><dt>"Handle u64"</dt><dd class="monospace">{record.handle.unwrap_or_else(|| "неизвестен".into())}</dd>
                            <dt>"Действие"</dt><dd>{record.action.label()}</dd><dt>"Протокол"</dt><dd>{record.protocol}</dd>
                            <dt>"Источник"</dt><dd>{record.source}:{record.source_port}</dd><dt>"Назначение"</dt><dd>{record.destination}:{record.destination_port}</dd>
                            <dt>"Интерфейс"</dt><dd>{record.interface}</dd><dt>"Комментарий"</dt><dd>{record.comment}</dd>
                        </dl>
                        <h3>"Условия и выражения"</h3>
                        <ul class="expression-list">{record.expressions.into_iter().map(|expr| view! {
                            <li><strong>{expr.name}</strong><span>{expr.summary.unwrap_or_else(|| "Нет типизированного описания".into())}</span>
                                {expr.opaque_reason.map(|reason| view! { <span class="muted">{reason}</span> })}
                            </li>
                        }).collect_view()}</ul>
                        <p class="muted">{record.editability.reason}</p>
                    })}
                </section>
            </div>
        </Show>
    }
}

#[derive(Clone, Debug, Deserialize)]
struct FirewallPageView {
    snapshot_id: String,
    captured_at: String,
    source: String,
    state: FirewallDataState,
    raw_capture_complete: bool,
    record_count: usize,
    limit: usize,
    statuses: Vec<FirewallSubsystemStatus>,
    records: Vec<FirewallRecord>,
}

async fn get_firewall_page(path: &str) -> Result<FirewallPageView, String> {
    let response = Request::get(path)
        .send()
        .await
        .map_err(|_| "Не удалось связаться с API Netfilter".to_owned())?;
    if !response.ok() {
        let status = response.status();
        if let Ok(problem) = response.json::<serde_json::Value>().await {
            let code = problem
                .get("code")
                .and_then(|value| value.as_str())
                .unwrap_or("api_error");
            let message = problem
                .get("message")
                .and_then(|value| value.as_str())
                .unwrap_or("Источник данных недоступен");
            return Err(format!("{message} [{code}, HTTP {status}]"));
        }
        return Err(format!("API Netfilter вернул HTTP {status}"));
    }
    response
        .json()
        .await
        .map_err(|_| "API вернул некорректный снимок Netfilter".to_owned())
}

fn url_encode(value: &str) -> String {
    let mut encoded = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            encoded.push(char::from(byte));
        } else {
            encoded.push('%');
            encoded.push_str(&format!("{byte:02X}"));
        }
    }
    encoded
}

#[component]
fn FirewallDiscoveryPage() -> impl IntoView {
    let data = RwSignal::new(None::<FirewallPageView>);
    let loading = RwSignal::new(true);
    let error = RwSignal::new(None::<String>);
    let query = RwSignal::new(String::new());
    let kind = RwSignal::new(String::new());
    let offset = RwSignal::new(0usize);
    let load = move |refresh: bool| {
        loading.set(true);
        error.set(None);
        let offset_value = offset.get_untracked();
        let query_value = url_encode(&query.get_untracked());
        let kind_value = url_encode(&kind.get_untracked());
        let path = format!(
            "/api/v1/firewall/discovery?offset={offset_value}&limit=50&q={query_value}&kind={kind_value}&refresh={refresh}"
        );
        spawn_local(async move {
            match get_firewall_page(&path).await {
                Ok(value) => data.set(Some(value)),
                Err(problem) => error.set(Some(problem)),
            }
            loading.set(false);
        });
    };
    load(false);

    let page_count = move || {
        data.get()
            .map(|value| value.record_count.div_ceil(value.limit).max(1))
            .unwrap_or(1)
    };
    let page_number = move || offset.get() / 50 + 1;
    let state_label = move || match data.get().map(|value| value.state) {
        Some(FirewallDataState::Complete) => "Снимок полный".to_owned(),
        Some(FirewallDataState::Partial) => "Снимок частичный".to_owned(),
        Some(FirewallDataState::Unavailable) => "Источник недоступен".to_owned(),
        Some(FirewallDataState::Unsupported) => "Ядро не поддерживает запрос".to_owned(),
        Some(FirewallDataState::PermissionDenied) => "Чтение запрещено средой".to_owned(),
        Some(FirewallDataState::Timeout) => "Истекло время ожидания".to_owned(),
        Some(FirewallDataState::Disabled) | None => "Источник отключён".to_owned(),
    };

    view! {
        <div class="page-heading">
            <div><p class="eyebrow">"FIREWALL · NETLINK"</p><h1>"Read-only Discovery"</h1></div>
            <span class="page-status">"READ ONLY"</span>
        </div>
        <div class="tabs" role="tablist" aria-label="Разделы Firewall">
            <a class="tab" role="tab" href="/firewall/rules">"Rules"</a>
            <a class="tab active" role="tab" aria-selected="true" href="/firewall/discovery">"Native Discovery"</a>
        </div>
        <section class="panel rules-panel">
            <div class="section-heading">
                <div><h2>"Снимок активного nftables ruleset"</h2>
                    <p class="muted">"Только локальное чтение ядра. Любые изменения и автоматическое переключение источника отсутствуют."</p></div>
                <button class="button secondary" disabled=move || loading.get() on:click=move |_| load(true)>
                    "Обновить"
                </button>
            </div>
            <div class="notice info" role="status"><strong>"READ ONLY"</strong><span>"Источник: локальный kernel discovery · raw frames остаются только в ограниченной памяти агента."</span></div>
            <Show when=move || loading.get()><div class="notice info" role="status">"Загрузка снимка…"</div></Show>
            <Show when=move || error.get().is_some()>
                <div class="notice error" role="alert"><strong>"Источник Netfilter недоступен"</strong>
                    <span>{move || error.get().unwrap_or_default()}</span>
                    <p>"Включите LSG_LOCAL_NETFILTER_DISCOVERY=1 и capability агента. Ошибка не заменяется DEMO-данными."</p>
                    <button class="button secondary" on:click=move |_| load(true)>"Повторить"</button>
                </div>
            </Show>
            <Show when=move || data.get().is_some()>
                <div class="routing-meta">
                    <span>{move || state_label()}</span>
                    <span>{move || data.get().map(|value| format!("{} записей", value.record_count)).unwrap_or_default()}</span>
                    <span>{move || data.get().map(|value| format!("Получено {} · {}", value.captured_at, value.source)).unwrap_or_default()}</span>
                    <span>{move || data.get().map(|value| format!("Snapshot {} · raw capture {}", value.snapshot_id, if value.raw_capture_complete { "complete" } else { "partial" })).unwrap_or_default()}</span>
                </div>
                <div class="discovery-statuses" aria-label="Состояние подсистем">
                {move || data.get().map(|snapshot| {
                    snapshot.statuses.into_iter().map(|status| {
                        let label = format!("{}: {:?}, {} записей{}", status.subsystem, status.state, status.record_count, status.error_code.map(|value| format!(" · {value}")).unwrap_or_default());
                        view! { <span class="capability-state unavailable">{label}</span> }
                    }).collect_view()
                })}
                </div>
                <div class="filters">
                    <label for="nft-search">"Поиск"</label>
                    <input id="nft-search" type="search" autocomplete="off" maxlength="128" placeholder="Таблица, цепочка, имя, handle…"
                        prop:value=move || query.get()
                        on:change=move |event| { query.set(event_target_value(&event)); offset.set(0); load(false); } />
                    <label for="nft-kind">"Тип объекта"</label>
                    <select id="nft-kind" prop:value=move || kind.get()
                        on:change=move |event| { kind.set(event_target_value(&event)); offset.set(0); load(false); }>
                        <option value="">"Все типы"</option><option value="table">"Tables"</option>
                        <option value="chain">"Chains"</option><option value="rule">"Rules"</option>
                        <option value="set_or_map">"Sets"</option><option value="map">"Maps"</option>
                        <option value="set_element">"Set elements"</option><option value="stateful_object">"Stateful objects / counters"</option>
                        <option value="flowtable">"Flowtables"</option>
                    </select>
                </div>
                <Show when=move || data.get().is_some_and(|value| value.records.is_empty())>
                    <div class="notice info" role="status">"В этом снимке нет записей, соответствующих фильтру."</div>
                </Show>
                <Show when=move || data.get().is_some_and(|value| !value.records.is_empty())>
                    <div class="table-wrap" tabindex="0" aria-label="Таблица объектов firewall; прокрутка внутри области"><table class="routing-table">
                        <thead><tr><th>"Тип"</th><th>"Family / Table / Chain"</th><th>"Имя / handle"</th><th>"Expressions"</th><th>"Attributes"</th><th>"Projection"</th></tr></thead>
                        <tbody>{move || data.get().map(|value| value.records.into_iter().map(|record| {
                            let location = format!("{} / {}", record.table.clone().unwrap_or_else(|| "—".into()), record.chain.clone().unwrap_or_else(|| "—".into()));
                            let identity = format!("{} / {}", record.name.clone().unwrap_or_else(|| "—".into()), record.handle.clone().unwrap_or_else(|| "—".into()));
                            let expressions = if record.expression_details.is_empty() {
                                if record.expressions.is_empty() { "—".to_owned() } else { record.expressions.join(", ") }
                            } else {
                                record.expression_details.iter().map(|expression| {
                                    let attributes = expression.attributes.iter().map(|attribute| {
                                        format!("{}={}", attribute.field, attribute.value.as_deref().unwrap_or("opaque"))
                                    }).collect::<Vec<_>>().join("; ");
                                    format!("{}({}){}", expression.name, attributes, if expression.decoded { "" } else { " [OPAQUE]" })
                                }).collect::<Vec<_>>().join(", ")
                            };
                            let mut attrs = record.attributes.iter().map(|attribute| {
                                format!("{}={}{}", attribute.field, attribute.value.as_deref().unwrap_or("opaque"), if attribute.recognized { "" } else { " [OPAQUE]" })
                            }).collect::<Vec<_>>();
                            if attrs.is_empty() {
                                attrs.extend(record.attribute_kinds.iter().map(u16::to_string));
                            }
                            let elements = record.set_elements.iter().map(|element| {
                                let key = match (element.key_hex.as_deref(), element.key_end_hex.as_deref()) {
                                    (Some(start), Some(end)) => format!("{start}..={end}"),
                                    (Some(start), None) => start.to_string(),
                                    (None, Some(end)) => format!("..={end}"),
                                    (None, None) => "—".into(),
                                };
                                let data = element.verdict_code.as_ref().map(|code| {
                                    format!("verdict={code} chain={} id={}", element.verdict_chain.as_deref().unwrap_or("—"), element.verdict_chain_id.as_deref().unwrap_or("—"))
                                }).or_else(|| element.data_hex.clone()).unwrap_or_else(|| "—".into());
                                format!("#{} key={} data={} timeout={}ms expires={}ms flags={}{}", element.source_order, key, data, element.timeout_ms.as_deref().unwrap_or("—"), element.expiration_ms.as_deref().unwrap_or("—"), element.flags.map(|flags| format!("0x{flags:08x}")).unwrap_or_else(|| "—".into()), if element.opaque { " [OPAQUE]" } else { "" })
                            }).collect::<Vec<_>>();
                            if !elements.is_empty() {
                                attrs.push(format!("elements: {}", elements.join("; ")));
                            }
                            let attrs = attrs.join("; ");
                            let projection = if record.opaque { "OPAQUE" } else { "typed" };
                            view! { <tr><td>{record.kind}</td><td>{record.family}<br/>{location}</td><td>{identity}</td><td>{expressions}</td><td class="monospace">{attrs}</td><td><span class="capability-state unavailable">{projection}</span></td></tr> }
                        }).collect_view())}</tbody>
                    </table></div>
                </Show>
                <div class="pagination" aria-label="Страницы снимка Netfilter">
                    <button class="button secondary" disabled=move || offset.get() == 0 on:click=move |_| { offset.update(|value| *value = value.saturating_sub(50)); load(false); }>
                        "Предыдущая"
                    </button>
                    <span aria-live="polite">{move || format!("Страница {} из {}", page_number(), page_count())}</span>
                    <button class="button secondary" disabled={move || offset.get().saturating_add(50) >= data.get().map(|value| value.record_count).unwrap_or_default()} on:click=move |_| { offset.update(|value| *value += 50); load(false); }>
                        "Следующая"
                    </button>
                </div>
            </Show>
        </section>
    }
}

async fn get_conntrack_page(path: &str) -> Result<ConntrackPage, String> {
    get_json(path).await
}

fn tuple_label(tuple: Option<&lsg_core::ConntrackTuple>) -> String {
    let Some(tuple) = tuple else {
        return "—".into();
    };
    let source = tuple.source.as_deref().unwrap_or("?");
    let destination = tuple.destination.as_deref().unwrap_or("?");
    match (tuple.source_port, tuple.destination_port) {
        (Some(source_port), Some(destination_port)) => {
            format!("{source}:{source_port} → {destination}:{destination_port}")
        }
        _ => format!("{source} → {destination}"),
    }
}

#[component]
fn ConntrackDiagnosticsPage() -> impl IntoView {
    let data = RwSignal::new(None::<ConntrackPage>);
    let loading = RwSignal::new(true);
    let error = RwSignal::new(None::<String>);
    let query = RwSignal::new(String::new());
    let protocol = RwSignal::new(String::new());
    let state = RwSignal::new(String::new());
    let refresh = move |explicit: bool| {
        loading.set(true);
        error.set(None);
        let path = format!(
            "/api/v1/network/conntrack?offset=0&limit=100&q={}&protocol={}&state={}&refresh={explicit}",
            url_encode(&query.get_untracked()),
            url_encode(&protocol.get_untracked()),
            url_encode(&state.get_untracked()),
        );
        spawn_local(async move {
            match get_conntrack_page(&path).await {
                Ok(value) => data.set(Some(value)),
                Err(problem) => error.set(Some(problem)),
            }
            loading.set(false);
        });
    };
    refresh(false);
    let completeness = move || match data.get().map(|page| page.state) {
        Some(lsg_core::RoutingDataState::Complete) => "COMPLETE".to_owned(),
        Some(lsg_core::RoutingDataState::Partial) => "PARTIAL".to_owned(),
        Some(lsg_core::RoutingDataState::PermissionDenied) => "PERMISSION DENIED".to_owned(),
        Some(lsg_core::RoutingDataState::Unsupported) => "UNSUPPORTED".to_owned(),
        Some(lsg_core::RoutingDataState::Timeout) => "TIMEOUT".to_owned(),
        Some(lsg_core::RoutingDataState::Unavailable) => "UNAVAILABLE".to_owned(),
        Some(lsg_core::RoutingDataState::Disabled) | None => "DISABLED".to_owned(),
        Some(lsg_core::RoutingDataState::Stale) => "STALE".to_owned(),
    };
    view! {
        <section class="panel rules-panel">
            <div class="page-heading">
                <div><p class="eyebrow">"DIAGNOSTICS · CONNECTION TRACKING"</p><h1>"Conntrack"</h1></div>
                <span class="page-status">"READ ONLY"</span>
            </div>
            <div class="section-heading">
                <div><h2>"Таблица соединений"</h2><p class="muted">"Пассивный IPv4/IPv6 dump ядра. Probe и изменение состояний не выполняются."</p></div>
                <button class="button secondary" disabled=move || loading.get() on:click=move |_| refresh(true)>"Обновить"</button>
            </div>
            <div class="notice info" role="status"><strong>"READ ONLY"</strong><span>"Raw данные остаются внутри агента; фильтры ограничены локальным снимком."</span></div>
            <Show when=move || loading.get()><div class="notice info" role="status">"Загрузка snapshot…"</div></Show>
            <Show when=move || error.get().is_some()>
                <div class="notice error" role="alert"><strong>"Conntrack недоступен"</strong><span>{move || error.get().unwrap_or_default()}</span>
                    <p>"Источник выключен по умолчанию. Включение требует явного локального запуска API и агента; DEMO fallback не выполняется."</p>
                    <button class="button secondary" on:click=move |_| refresh(true)>"Повторить"</button>
                </div>
            </Show>
            <Show when=move || data.get().is_some()>
                <div class="routing-meta">
                    <span>{move || completeness()}</span>
                    <span>{move || data.get().map(|page| format!("{} записей", page.total)).unwrap_or_default()}</span>
                    <span>{move || data.get().map(|page| format!("{} · {}", page.captured_at_utc, page.source)).unwrap_or_default()}</span>
                    <span>{move || data.get().map(|page| page.snapshot_id).unwrap_or_default()}</span>
                </div>
                <div class="filters">
                    <label for="ct-search">"Адрес"</label>
                    <input id="ct-search" type="search" maxlength="128" autocomplete="off" prop:value=move || query.get()
                        on:change=move |event| { query.set(event_target_value(&event)); refresh(false); } />
                    <label for="ct-protocol">"Протокол"</label>
                    <select id="ct-protocol" prop:value=move || protocol.get() on:change=move |event| { protocol.set(event_target_value(&event)); refresh(false); }>
                        <option value="">"Все"</option><option value="tcp">"TCP"</option><option value="udp">"UDP"</option><option value="icmp">"ICMP"</option><option value="icmpv6">"ICMPv6"</option>
                    </select>
                    <label for="ct-state">"TCP state"</label>
                    <select id="ct-state" prop:value=move || state.get() on:change=move |event| { state.set(event_target_value(&event)); refresh(false); }>
                        <option value="">"Все"</option><option value="established">"ESTABLISHED"</option><option value="syn_sent">"SYN_SENT"</option><option value="time_wait">"TIME_WAIT"</option><option value="close_wait">"CLOSE_WAIT"</option>
                    </select>
                </div>
                {move || data.get().map(|page| page.status.into_iter().map(|status| {
                    let label = format!("{}: {:?}, {} записей{}", status.family, status.state, status.record_count, status.error_code.map(|code| format!(" · {code}")).unwrap_or_default());
                    view! { <span class="capability-state unavailable">{label}</span> }
                }).collect_view())}
                <Show when=move || data.get().is_some_and(|page| page.items.is_empty())>
                    <div class="notice info" role="status">"В выбранном снимке нет соединений, соответствующих фильтру."</div>
                </Show>
                <Show when=move || data.get().is_some_and(|page| !page.items.is_empty())>
                    <div class="table-wrap" tabindex="0" aria-label="Таблица соединений; прокрутка внутри области"><table class="routing-table">
                        <thead><tr><th>"Family / Protocol"</th><th>"Original tuple"</th><th>"Reply / NAT tuple"</th><th>"State / Flags"</th><th>"Timeout / Mark / Zone"</th><th>"Attributes"</th></tr></thead>
                        <tbody>{move || data.get().map(|page| page.items.into_iter().map(|record| {
                            let original = tuple_label(record.original.as_ref());
                            let reply = tuple_label(record.reply.as_ref());
                            let protocol = record.original.as_ref().and_then(|tuple| tuple.protocol.clone()).unwrap_or_else(|| "unknown".into());
                            let state = record.tcp_state.unwrap_or_else(|| "—".into());
                            let flags = if record.status_flags.is_empty() { "—".into() } else { record.status_flags.join(", ") };
                            let timeout = record.timeout_seconds.map(|value| format!("{value}s")).unwrap_or_else(|| "—".into());
                            let mark = record.mark.map(|value| format!("0x{value:x}")).unwrap_or_else(|| "—".into());
                            let zone = record.zone.map(|value| value.to_string()).unwrap_or_else(|| "—".into());
                            let opaque = if record.opaque_attributes.is_empty() { "typed".into() } else { format!("OPAQUE · {}", record.opaque_attributes.iter().map(u16::to_string).collect::<Vec<_>>().join(", ")) };
                            view! { <tr><td>{format!("{} / {}", record.family, protocol)}</td><td class="monospace">{original}</td><td class="monospace">{reply}</td><td>{state}<br/><small>{flags}</small></td><td>{format!("{timeout} / {mark} / {zone}")}</td><td>{opaque}</td></tr> }
                        }).collect_view())}</tbody>
                    </table></div>
                </Show>
            </Show>
        </section>
    }
}

#[component]
fn StatusMonitoringPage() -> impl IntoView {
    let snapshot = RwSignal::new(None::<MonitoringSnapshot>);
    let loading = RwSignal::new(true);
    let error = RwSignal::new(None::<String>);
    let refresh = move || {
        loading.set(snapshot.get_untracked().is_none());
        error.set(None);
        spawn_local(async move {
            match get_json::<MonitoringSnapshot>("/api/v1/monitoring").await {
                Ok(value) => snapshot.set(Some(value)),
                Err(problem) => error.set(Some(problem)),
            }
            loading.set(false);
        });
    };
    refresh();
    let polling = RwSignal::new(true);
    on_cleanup(move || polling.set(false));
    let polled_snapshot = snapshot;
    let polled_error = error;
    spawn_local(async move {
        loop {
            TimeoutFuture::new(5_000).await;
            if !polling.get_untracked() {
                break;
            }
            match get_json::<MonitoringSnapshot>("/api/v1/monitoring").await {
                Ok(value) => {
                    polled_snapshot.set(Some(value));
                    polled_error.set(None);
                }
                Err(problem) => polled_error.set(Some(problem)),
            }
        }
    });

    view! {
        <div class="page-heading">
            <div><p class="eyebrow">"STATUS · MONITORING"</p><h1>"Monitoring"</h1></div>
            <span class="page-status">"READ ONLY"</span>
        </div>
        <section class="panel rules-panel">
            <div class="section-heading">
                <div><h2>"Системные ресурсы и состояние collectors"</h2>
                    <p class="muted">"Локальные /proc counters; API пересчитывает метрики каждые 5 секунд. Prometheus endpoint защищён той же сессией."</p></div>
                <button class="button secondary" disabled=move || loading.get() on:click=move |_| refresh()>"Обновить"</button>
            </div>
            <div class="notice info" role="status"><strong>"READ ONLY"</strong><span>"Сбор не меняет систему. Интерфейсные, routing, firewall и conntrack мониторинговые collectors пока не реализованы."</span></div>
            <Show when=move || loading.get()><p role="status">"Получение локального snapshot…"</p></Show>
            <Show when=move || error.get().is_some()>
                <div class="notice error" role="alert"><strong>"Monitoring недоступен"</strong><span>{move || error.get().unwrap_or_default()}</span></div>
            </Show>
            <Show when=move || snapshot.get().is_some()>
                <div class="routing-meta">
                    <span>{move || snapshot.get().map(|value| format!("Статус: {:?}", value.state)).unwrap_or_default()}</span>
                    <span>{move || snapshot.get().map(|value| format!("Источник: {}", value.source)).unwrap_or_default()}</span>
                    <span>{move || snapshot.get().map(|value| format!("Unix ms: {}", value.captured_at_unix_ms)).unwrap_or_default()}</span>
                    <span>{move || snapshot.get().map(|value| if value.stale { "Данные устарели".to_owned() } else { format!("Данные актуальны · интервал {} ms", value.sample_interval_ms) }).unwrap_or_default()}</span>
                </div>
                <p class="muted">"Метрики: GET /api/v1/metrics · доступ требует активной сессии и diagnostics.view."</p>
                <dl class="status-list monitoring-resources">
                    <dt>"CPU utilization"</dt><dd>{move || snapshot.get().and_then(|value| value.cpu_utilization_millipercent).map(|value| format!("{:.1}%", f64::from(value) / 1000.0)).unwrap_or_else(|| "Ожидание второго sample".to_owned())}</dd>
                    <dt>"Memory total bytes"</dt><dd>{move || snapshot.get().and_then(|value| value.resources.memory_total_bytes).map(|value| value.to_string()).unwrap_or_else(|| "Нет данных".to_owned())}</dd>
                    <dt>"Memory available bytes"</dt><dd>{move || snapshot.get().and_then(|value| value.resources.memory_available_bytes).map(|value| value.to_string()).unwrap_or_else(|| "Нет данных".to_owned())}</dd>
                    <dt>"Memory utilization"</dt><dd>{move || snapshot.get().and_then(|value| value.memory_utilization_millipercent).map(|value| format!("{:.1}%", f64::from(value) / 1000.0)).unwrap_or_else(|| "Нет данных".to_owned())}</dd>
                    <dt>"Load average 1 / 5 / 15 min × 1000"</dt><dd>{move || snapshot.get().and_then(|value| value.resources.load_average_milli).map(|values| format!("{} / {} / {}", values[0], values[1], values[2])).unwrap_or_else(|| "Нет данных".to_owned())}</dd>
                    <dt>"Uptime milliseconds"</dt><dd>{move || snapshot.get().and_then(|value| value.resources.uptime_milliseconds).map(|value| value.to_string()).unwrap_or_else(|| "Нет данных".to_owned())}</dd>
                </dl>
                <h3>"Состояние collectors"</h3>
                <div class="table-wrap" tabindex="0" aria-label="Состояние monitoring collectors; прокрутка внутри области">
                    <table class="data-table">
                        <thead><tr><th scope="col">"Collector"</th><th scope="col">"Status"</th><th scope="col">"Detail"</th></tr></thead>
                        <tbody>{move || snapshot.get().map(|value| value.collectors.into_iter().map(|collector| {
                            view! { <tr><td>{collector.collector}</td><td>{format!("{:?}", collector.state)}</td><td>{collector.detail_code}</td></tr> }
                        }).collect_view())}</tbody>
                    </table>
                </div>
                {move || snapshot.get().map(|value| (!value.warnings.is_empty()).then(|| view! {
                    <p class="notice warning" role="status">"Ограничения: "{value.warnings.join(", ")}</p>
                }))}
            </Show>
        </section>
    }
}

#[component]
fn NetworkDashboardWidget() -> impl IntoView {
    let result = RwSignal::new(None::<AgentNetworkResponse>);
    let error = RwSignal::new(None::<String>);
    let loading = RwSignal::new(true);
    let refresh = move || {
        loading.set(true);
        error.set(None);
        spawn_local(async move {
            match get_network_response().await {
                Ok(value) => result.set(Some(value)),
                Err(problem) => error.set(Some(problem)),
            }
            loading.set(false);
        });
    };
    refresh();
    view! {
        <section class="panel network-widget">
            <div class="panel-heading-row">
                <h2>"Interfaces"</h2>
                <a class="button secondary" href="/status/interfaces">"Открыть состояние"</a>
            </div>
            <Show when=move || loading.get()><p role="status">"Загрузка интерфейсов…"</p></Show>
            <Show when=move || error.get().is_some()>
                <div class="notice info" role="status">
                    <span>{move || error.get().unwrap_or_default()}</span>
                    <button class="button secondary" on:click=move |_| refresh()>"Повторить"</button>
                </div>
            </Show>
            {move || result.get().map(|value| match value {
                AgentNetworkResponse::Interfaces { snapshot, interfaces, .. } => {
                    let source = discovery_source_label(snapshot.source, snapshot.state);
                    let count = interfaces.len();
                    let up = interfaces.iter().filter(|interface| interface.administrative_state == InterfaceState::Up).count();
                    view! {
                        <div class="network-widget-data">
                            <span class="capability-state available">{source}</span>
                            <strong>{format!("{count} интерфейсов · {up} административно UP")}</strong>
                            <span class="muted">{format!("Снимок {} · {}", snapshot.snapshot_id, snapshot.timestamp_utc)}</span>
                        </div>
                    }.into_any()
                }
                _ => view! { <p class="notice error" role="alert">"Ответ агента не содержит списка интерфейсов."</p> }.into_any()
            })}
        </section>
    }
}

#[component]
fn NetworkPage(category: String) -> impl IntoView {
    let result = RwSignal::new(None::<AgentNetworkResponse>);
    let loading = RwSignal::new(true);
    let error = RwSignal::new(None::<String>);
    let selected = RwSignal::new(None::<u32>);
    let refresh_interval = RwSignal::new(0u32);
    let seconds_since_update = RwSignal::new(0u32);
    let alive = RwSignal::new(true);
    on_cleanup(move || alive.set(false));

    let refresh = move || {
        loading.set(true);
        error.set(None);
        spawn_local(async move {
            match get_network_response().await {
                Ok(value) => {
                    result.set(Some(value));
                    seconds_since_update.set(0);
                }
                Err(problem) => {
                    result.set(None);
                    error.set(Some(problem));
                }
            }
            loading.set(false);
        });
    };
    refresh();

    {
        let active = alive;
        spawn_local(async move {
            while active.get_untracked() {
                TimeoutFuture::new(1000).await;
                if result.get_untracked().is_some() {
                    seconds_since_update.update(|value| *value = value.saturating_add(1));
                }
            }
        });
    }
    {
        let active = alive;
        let poll = refresh;
        spawn_local(async move {
            while active.get_untracked() {
                let seconds = refresh_interval.get_untracked();
                TimeoutFuture::new(if seconds == 0 { 500 } else { seconds * 1000 }).await;
                if active.get_untracked() && seconds > 0 {
                    poll();
                }
            }
        });
    }

    let filter_category = category.clone();
    let rows = Memo::new(move |_| {
        result.with(|value| match value {
            Some(AgentNetworkResponse::Interfaces { interfaces, .. }) => interfaces
                .iter()
                .filter(|&interface| match filter_category.as_str() {
                    "vlan" => interface.kind == InterfaceKind::Vlan,
                    "bridge" => interface.kind == InterfaceKind::Bridge,
                    "bond" => interface.kind == InterfaceKind::Bond,
                    _ => true,
                })
                .cloned()
                .collect::<Vec<_>>(),
            _ => vec![],
        })
    });
    let page_title = match category.as_str() {
        "vlan" => "VLANs",
        "bridge" => "Bridges",
        "bond" => "Bonds",
        "status" => "Interfaces",
        _ => "Assignments",
    };
    let section = if category == "status" {
        "STATUS"
    } else {
        "INTERFACES"
    };

    view! {
        <div class="page-heading">
            <div><p class="eyebrow">{section}</p><h1>{page_title}</h1></div>
            <span class="page-status">"READ-ONLY"</span>
        </div>
        <div class="tabs" role="tablist" aria-label="Страницы интерфейсов">
            <a class=if category == "all" { "tab active" } else { "tab" } href="/interfaces/assignments">"Assignments"</a>
            <a class=if category == "vlan" { "tab active" } else { "tab" } href="/interfaces/vlans">"VLANs"</a>
            <a class=if category == "bridge" { "tab active" } else { "tab" } href="/interfaces/bridges">"Bridges"</a>
            <a class=if category == "bond" { "tab active" } else { "tab" } href="/interfaces/bonds">"Bonds"</a>
            <a class=if category == "status" { "tab active" } else { "tab" } href="/status/interfaces">"Status"</a>
        </div>
        <section class="panel">
            <div class="panel-heading-row">
                <div>
                    <h2>"Состояние интерфейсов"</h2>
                    <p class="muted">"Источником может быть только явно включённый lsg-agent и NETLINK_ROUTE. WAN/LAN автоматически не назначаются."</p>
                </div>
                <div class="network-controls">
                    <label for="interface-refresh">"Обновление"</label>
                    <select id="interface-refresh" on:change=move |event| {
                        refresh_interval.set(event_target_value(&event).parse::<u32>().unwrap_or(0));
                    }>
                        <option value="0" selected>"Вручную"</option>
                        <option value="5">"5 секунд"</option>
                        <option value="15">"15 секунд"</option>
                        <option value="60">"60 секунд"</option>
                    </select>
                    <button class="button secondary" on:click=move |_| refresh()>"Обновить"</button>
                </div>
            </div>
            <Show when=move || loading.get()><p role="status">"Загрузка данных интерфейсов…"</p></Show>
            <Show when=move || error.get().is_some()>
                <div class="notice error" role="alert">
                    <strong>"Источник недоступен."</strong>
                    <span>{move || error.get().unwrap_or_default()}</span>
                    <button class="button secondary" on:click=move |_| refresh()>"Повторить"</button>
                </div>
            </Show>
            {move || result.get().and_then(|value| match value {
                AgentNetworkResponse::Interfaces { snapshot, .. } => Some(view! {
                    <div class="network-source-strip" role="status">
                        <strong class=if snapshot.state == DiscoveryState::Partial { "capability-state unavailable" } else { "capability-state available" }>
                            {discovery_source_label(snapshot.source, snapshot.state)}
                        </strong>
                        <span>{format!("Снимок {} · {}", snapshot.snapshot_id, snapshot.timestamp_utc)}</span>
                        <span class="stale-indicator" class:stale=move || { snapshot.stale || seconds_since_update.get() >= 60 }>
                            {if snapshot.stale || seconds_since_update.get() >= 60 { "ДАННЫЕ УСТАРЕЛИ" } else { "Данные актуальны" }}
                        </span>
                        <span class="muted">{format!("{} с после обновления", seconds_since_update.get())}</span>
                    </div>
                }.into_any()),
                _ => None,
            })}
            <Show when=move || error.get().is_none() && result.get().is_some() && rows.get().is_empty() && !loading.get()>
                <p class="empty-state" role="status">"Интерфейсы этого типа не обнаружены."</p>
            </Show>
            <Show when=move || !rows.get().is_empty()>
                <div class="table-scroll">
                    <table class="compact-table network-table">
                        <thead><tr>
                            <th>"ifindex"</th><th>"Интерфейс"</th><th>"Тип"</th><th>"Admin / Oper"</th>
                            <th>"Carrier"</th><th>"MAC"</th><th>"MTU"</th><th>"IPv4 / IPv6"</th><th>"Связи"</th><th>"Детали"</th>
                        </tr></thead>
                        <tbody>
                    <For each=move || rows.get() key=|interface| interface.ifindex children=move |interface| {
                                let selected_index = interface.ifindex;
                                let addresses = address_summary(&interface);
                                let relations = relation_summary(&interface);
                                let state = format!("{} / {}", state_label(interface.administrative_state), interface.operational_state.clone().unwrap_or_else(|| "UNKNOWN".into()));
                                let kind = interface_kind_label(interface.kind);
                                let mac = interface.mac_address.clone().unwrap_or_else(|| "—".into());
                                let mtu = interface.mtu.map(|value| value.to_string()).unwrap_or_else(|| "—".into());
                                let name = interface.name.clone().unwrap_or_else(|| format!("unknown-{}", interface.ifindex));
                                view! {
                                    <tr>
                                        <td>{interface.ifindex}</td><td><strong>{name}</strong><small>{interface.alias.clone().unwrap_or_default()}</small></td>
                                        <td>{kind}</td><td>{state}</td>
                                        <td>{interface.carrier.map(|value| if value { "YES" } else { "NO" }).unwrap_or("UNKNOWN")}</td>
                                        <td>{mac}</td><td>{mtu}</td><td>{addresses}</td><td>{relations}</td>
                                        <td><button class="button secondary" aria-label=format!("Подробности интерфейса {}", interface.name.clone().unwrap_or_default()) on:click=move |_| selected.set(Some(selected_index))>"Открыть"</button></td>
                                    </tr>
                                }
                            } />
                        </tbody>
                    </table>
                </div>
            </Show>
        </section>
        {move || selected.get().and_then(|index| rows.get().into_iter().find(|interface| interface.ifindex == index))
            .map(|interface| view! { <InterfaceDetails interface /> }.into_any())}
        <Show when=move || result.get().is_none() && error.get().is_none() && rows.get().is_empty() && !loading.get()>
            <p class="empty-state" role="status">"Ожидается снимок discovery."</p>
        </Show>
    }
}

#[component]
fn InterfaceDetails(interface: NetworkInterface) -> impl IntoView {
    view! {
        <section class="panel interface-details" aria-label=format!("Подробности интерфейса {}", interface.ifindex)>
            <div class="panel-heading-row">
                <div><p class="eyebrow">"INTERFACE DETAILS"</p><h2>{interface.name.clone().unwrap_or_else(|| format!("ifindex {}", interface.ifindex))}</h2></div>
                <span class="capability-state available">"READ-ONLY"</span>
            </div>
            <dl class="interface-detail-grid">
                <dt>"ifindex"</dt><dd>{interface.ifindex}</dd>
                <dt>"Alias"</dt><dd>{interface.alias.clone().unwrap_or_else(|| "—".into())}</dd>
                <dt>"Тип"</dt><dd>{interface_kind_label(interface.kind)}{interface.kernel_kind.as_ref().map(|kind| format!(" · kernel: {kind}")).unwrap_or_default()}</dd>
                <dt>"Administrative state"</dt><dd>{state_label(interface.administrative_state)}</dd>
                <dt>"Operational state"</dt><dd>{interface.operational_state.clone().unwrap_or_else(|| "UNKNOWN".into())}</dd>
                <dt>"Carrier"</dt><dd>{interface.carrier.map(|value| if value { "YES" } else { "NO" }).unwrap_or("UNKNOWN")}</dd>
                <dt>"MAC"</dt><dd>{interface.mac_address.clone().unwrap_or_else(|| "—".into())}</dd>
                <dt>"MTU"</dt><dd>{interface.mtu.map(|value| value.to_string()).unwrap_or_else(|| "—".into())}</dd>
                <dt>"Master"</dt><dd>{interface.master_name.clone().unwrap_or_else(|| "—".into())}</dd>
                <dt>"Parent"</dt><dd>{interface.parent_name.clone().unwrap_or_else(|| "—".into())}</dd>
                <dt>"VLAN"</dt><dd>{match interface.vlan_id { Some(id) => format!("{id} · {}", interface.vlan_protocol.as_deref().unwrap_or("protocol unknown")), None => "—".into() }}</dd>
                <dt>"Bridge membership"</dt><dd>{interface.bridge_membership.clone().unwrap_or_else(|| "—".into())}</dd>
                <dt>"Bond mode"</dt><dd>{interface.bond_mode.clone().unwrap_or_else(|| "—".into())}</dd>
            </dl>
            <h3>"Адреса"</h3>
            {if interface.addresses.is_empty() {
                view! { <p class="muted">"Адреса не назначены либо не сообщены ядром."</p> }.into_any()
            } else {
                view! { <div class="table-scroll">
                    <table class="compact-table"><thead><tr><th>"Family"</th><th>"Address / prefix"</th><th>"Scope"</th><th>"Flags"</th></tr></thead>
                        <tbody>{interface.addresses.iter().map(|address| {
                            let address_text = format!("{}/{}", address.address, address.prefix_length);
                            let flags = if address.flags.is_empty() { format!("none · raw {}", address.raw_flags) } else { format!("{} · raw {}", address.flags.join(", "), address.raw_flags) };
                            view! { <tr><td>{address.family.clone()}</td><td>{address_text}</td><td>{address.scope.clone()}</td><td>{flags}</td></tr> }
                        }).collect_view()}</tbody>
                    </table>
                </div> }.into_any()
            }}
            <h3>"Статистика"</h3>
            {match interface.statistics.as_ref() {
                Some(stats) => view! {
                    <dl class="interface-detail-grid">
                        <dt>"RX bytes"</dt><dd>{format_counter(stats.rx_bytes)}</dd>
                        <dt>"TX bytes"</dt><dd>{format_counter(stats.tx_bytes)}</dd>
                        <dt>"RX packets"</dt><dd>{format_counter(stats.rx_packets)}</dd>
                        <dt>"TX packets"</dt><dd>{format_counter(stats.tx_packets)}</dd>
                        <dt>"RX errors / dropped"</dt><dd>{format!("{}/{}", format_counter(stats.rx_errors), format_counter(stats.rx_dropped))}</dd>
                        <dt>"TX errors / dropped"</dt><dd>{format!("{}/{}", format_counter(stats.tx_errors), format_counter(stats.tx_dropped))}</dd>
                        <dt>"Counter source"</dt><dd>{format!("{}-bit kernel stats", stats.source_width_bits)}</dd>
                    </dl>
                }.into_any(),
                None => view! { <p class="muted">"Счётчики недоступны; отсутствующие значения не заменены нулями."</p> }.into_any(),
            }}
            {if interface.opaque_attributes.is_empty() {
                ().into_any()
            } else {
                view! { <details class="opaque-attributes">
                    <summary>{format!("Непроецируемые атрибуты сохранены: {}", interface.opaque_attributes.len())}</summary>
                    <div class="table-scroll"><table class="compact-table"><thead><tr><th>"Scope"</th><th>"Kind"</th><th>"Order"</th><th>"Encoded NLA"</th></tr></thead>
                        <tbody>{interface.opaque_attributes.iter().map(|attribute| view! {
                            <tr><td>{attribute.scope.clone()}</td><td>{attribute.kind}</td><td>{attribute.order}</td><td class="mono">{attribute.encoded_hex.clone()}</td></tr>
                        }).collect_view()}</tbody>
                    </table></div>
                </details> }.into_any()
            }}
            {interface.addresses.iter().flat_map(|address| address.opaque_attributes.iter()).map(|attribute| view! {
                <p class="muted">{format!("Address NLA {} сохранён в encoded form: {}", attribute.kind, attribute.encoded_hex)}</p>
            }).collect_view()}
        </section>
    }
}

fn interface_kind_label(kind: InterfaceKind) -> &'static str {
    match kind {
        InterfaceKind::PhysicalEthernet => "Physical Ethernet",
        InterfaceKind::Loopback => "Loopback",
        InterfaceKind::Vlan => "VLAN 802.1Q",
        InterfaceKind::Bridge => "Linux Bridge",
        InterfaceKind::Bond => "Bond",
        InterfaceKind::Dummy => "Dummy",
        InterfaceKind::Veth => "Veth",
        InterfaceKind::Tun => "TUN",
        InterfaceKind::Tap => "TAP",
        InterfaceKind::Wireguard => "WireGuard",
        InterfaceKind::Gre => "GRE",
        InterfaceKind::Vxlan => "VXLAN",
        InterfaceKind::Vrf => "VRF",
        InterfaceKind::Unknown => "Unknown",
    }
}

fn state_label(state: InterfaceState) -> &'static str {
    match state {
        InterfaceState::Up => "UP",
        InterfaceState::Down => "DOWN",
        InterfaceState::Unknown => "UNKNOWN",
    }
}

fn address_summary(interface: &NetworkInterface) -> String {
    if interface.addresses.is_empty() {
        "—".into()
    } else {
        interface
            .addresses
            .iter()
            .map(|address| format!("{}/{}", address.address, address.prefix_length))
            .collect::<Vec<_>>()
            .join(", ")
    }
}

fn relation_summary(interface: &NetworkInterface) -> String {
    let mut relation = Vec::new();
    if let Some(parent) = &interface.parent_name {
        relation.push(format!("parent {parent}"));
    }
    if let Some(master) = &interface.master_name {
        relation.push(format!("master {master}"));
    }
    if relation.is_empty() {
        "—".into()
    } else {
        relation.join(" · ")
    }
}

fn format_counter(value: Option<u64>) -> String {
    value
        .map(|value| value.to_string())
        .unwrap_or_else(|| "—".into())
}

fn discovery_source_label(source: DiscoverySource, state: DiscoveryState) -> &'static str {
    match (source, state) {
        (DiscoverySource::TestFixture, _) => "TEST FIXTURE · синтетические данные",
        (DiscoverySource::NetlinkRoute, DiscoveryState::Partial) => "LOCAL READ-ONLY · PARTIAL",
        (DiscoverySource::NetlinkRoute, _) => "LOCAL READ-ONLY · NETLINK_ROUTE",
        (DiscoverySource::Disabled, _) => "SOURCE DISABLED",
    }
}

#[component]
fn NotImplemented(path: String) -> impl IntoView {
    view! {
        <div class="page-heading"><div><p class="eyebrow">"LSG"</p><h1>{route_breadcrumb(&path)}</h1></div><span class="capability-state unavailable">"NOT IMPLEMENTED"</span></div>
        <section class="panel"><h2>"Функция недоступна"</h2>
            <p>"Этот раздел присутствует в навигационной карте WebConfigurator, но его backend и безопасное управление ещё не реализованы."</p>
            <p class="muted">"LSG не обнаруживает и не изменяет конфигурацию соответствующей подсистемы."</p>
            <a class="button secondary" href="/">"Вернуться на Dashboard"</a>
        </section>
    }
}

fn main() {
    leptos::mount::mount_to_body(App);
}
