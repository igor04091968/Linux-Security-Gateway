use gloo_net::http::Request;
use leptos::{ev, prelude::*, task::spawn_local};
use lsg_core::{
    CapabilityState, HealthReport, NavigationCatalog, ReadinessReport, RuleDataState, RuleRecord,
    RulesResponse, RunMode, VersionReport,
};
use serde::de::DeserializeOwned;
use wasm_bindgen::JsCast;

const PAGE_SIZE: usize = 5;

#[derive(Clone, Debug)]
struct DashboardData {
    health: HealthReport,
    ready: ReadinessReport,
    version: VersionReport,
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
    let path = route_path();
    let catalog = RwSignal::new(None::<NavigationCatalog>);
    let catalog_loading = RwSignal::new(true);
    let catalog_error = RwSignal::new(None::<String>);
    load_catalog(catalog, catalog_loading, catalog_error);

    view! {
        <a class="skip-link" href="#main">"К основному содержимому"</a>
        <header class="topbar">
            <div class="brand-row">
                <a class="brand" href="/" aria-label="LSG — главная">"Linux Security Gateway"</a>
                <span class="product-tag">"Standalone · локальный режим"</span>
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
                            let pages = section.pages.clone();
                            let capabilities = catalog.get().map(|c| c.capabilities).unwrap_or_default();
                            let label = section.label.clone();
                            view! {
                                <details class="nav-section">
                                    <summary>{label}</summary>
                                    <div class="nav-menu">
                                        {pages.into_iter().map(|page| {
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
            {match path.as_str() {
                "/firewall/rules" => view! { <RulesPage/> }.into_any(),
                "/" | "/status/system" | "/help/about" => view! { <Dashboard catalog=catalog /> }.into_any(),
                _ => view! { <NotImplemented path=path.clone() /> }.into_any(),
            }}
            <footer class="footer">"LSG 0.1.0 · локальный каркас · сбор сетевых данных отключён по умолчанию"</footer>
        </main>

    }
}

fn route_breadcrumb(path: &str) -> String {
    match path {
        "/firewall/rules" => "Firewall / Rules".to_owned(),
        "/status/system" => "Status / System".to_owned(),
        "/help/about" => "Help / About LSG".to_owned(),
        "/" => "Dashboard".to_owned(),
        _ => format!(
            "{} · NOT IMPLEMENTED",
            path.trim_matches('/').replace('/', " / ")
        ),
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
