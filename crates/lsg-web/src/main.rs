use gloo_net::http::Request;
use leptos::{ev, prelude::*, task::spawn_local};
use lsg_core::{
    CapabilityState, HealthReport, NavigationCatalog, ReadinessReport, RuleDataState, RuleRecord,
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
            view! { <AuthenticatedApp auth=auth /> }.into_any()
        } else {
            view! { <LoginPage /> }.into_any()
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
                                            let suffix = if unavailable { " · NOT IMPLEMENTED" } else { "" };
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
                "/" | "/status/system" | "/help/about" => view! { <Dashboard catalog=catalog /> }.into_any(),
                "/system/user-manager" => view! { <UserManagerPage auth=auth.clone() /> }.into_any(),
                "/system/groups" => view! { <RolesPage /> }.into_any(),
                "/system/sessions" => view! { <SessionsPage auth=auth.clone() /> }.into_any(),
                "/system/general" => view! { <GeneralSetupPage auth=auth.clone() /> }.into_any(),
                "/status/authentication-logs" => view! { <AuditPage endpoint="auth-logs" title="Authentication Logs" /> }.into_any(),
                "/status/audit-logs" => view! { <AuditPage endpoint="audit" title="Audit Logs" /> }.into_any(),
                _ => view! { <NotImplemented path=path.clone() /> }.into_any(),
                }
            } else {
                view! { <AccessDeniedPage/> }.into_any()
            }}
            <footer class="footer">"LSG 0.2.0 · защищённая локальная сессия · сбор сетевых данных отключён"</footer>
        </main>
    }
}

fn has_page_permission(path: &str, permissions: &[String]) -> bool {
    let required = match path {
        "/system/user-manager" => Some("users.view"),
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
        "/system/user-manager" => "System / User Manager".to_owned(),
        "/system/groups" => "System / Groups / Roles".to_owned(),
        "/system/sessions" => "System / Sessions".to_owned(),
        "/system/general" => "System / General Setup".to_owned(),
        "/status/authentication-logs" => "Status / Authentication Logs".to_owned(),
        "/status/audit-logs" => "Status / Audit Logs".to_owned(),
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
                <p class="notice info">"Сбор данных о сетевых интерфейсах и правилах отключён. Сетевое состояние ядра не читалось."</p>
                <p class="muted">"Синтетические правила доступны только при явном запуске с LSG_DEMO=1."</p>
            </section>
            <section class="panel capabilities-panel">
                <h2>"Доступность модулей"</h2>
                {move || catalog.get().map(|value| {
                    let modules: Vec<_> = value.capabilities.into_iter().filter(|c| c.module.is_some()).collect();
                    modules.into_iter().map(|capability| {
                        let available = capability.state == CapabilityState::Implemented;
                        let state_label = if available { "ИНТЕРФЕЙС ГОТОВ" } else { "NOT IMPLEMENTED" };
                        let state_class = if available { "capability-state available" } else { "capability-state unavailable" };
                        view! { <article class="capability-row"><div><strong>{capability.label}</strong><p class="muted">{capability.note}</p></div><span class=state_class>{state_label}</span></article> }
                    }).collect_view()
                })}
            </section>
            <section class="panel">
                <h2>"Быстрый переход"</h2>
                <a class="button" href="/firewall/rules">"Firewall → Rules"</a>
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
