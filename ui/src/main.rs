use gloo_net::http::Request;
use leptos::{prelude::*, task::spawn_local};
use serde_json::{Value, json};

#[derive(Clone, Copy)]
struct App {
    state: RwSignal<Value>,
    notice: RwSignal<String>,
    busy: RwSignal<bool>,
    name: RwSignal<String>,
    preview: RwSignal<bool>,
    archive: RwSignal<String>,
    fresh: RwSignal<bool>,
}
fn text(v: &Value) -> String {
    v.as_str().unwrap_or_default().into()
}
async fn post(body: Value) -> Option<Value> {
    Request::post("/api/v1")
        .header("X-Gateway", "1")
        .json(&body)
        .ok()?
        .send()
        .await
        .ok()?
        .json()
        .await
        .ok()
}
impl App {
    fn send(self, body: Value) {
        if self.busy.get_untracked() {
            return;
        }
        self.busy.set(true);
        spawn_local(async move {
            self.perform(body).await;
            self.busy.set(false);
        });
    }
    async fn perform(self, body: Value) {
        let op = text(&body["op"]);
        let Some(reply) = post(body).await else {
            self.notice
                .set("Нет ответа сервера. Проверьте состояние.".into());
            return;
        };
        if reply["error"] == "login" || op == "Logout" {
            self.state.set(Value::Null);
            self.name.set(String::new());
            self.archive.set(String::new());
            self.preview.set(false);
            self.fresh.set(false);
            self.notice.set(String::new());
            return;
        }
        if !reply["error"].is_null() {
            self.notice.set(
                match op.as_str() {
                    "Login" => "Вход отклонён. Проверьте данные или повторите позже.",
                    "Restore" => "Проверьте код копии и пароль.",
                    "Confirm" => "Подтверждение отклонено. Войдите заново и проверьте срок.",
                    _ => "Операция отклонена. Обновите состояние и проверьте введённые данные.",
                }
                .into(),
            );
            return;
        }
        if op == "Backup" {
            self.archive.set(text(&reply["data"]));
            self.notice
                .set("Копия готова. Сохраните код отдельно от пароля.".into());
            return;
        }
        if op == "Restore" {
            self.name.set(text(&reply["name"]));
            self.preview.set(true);
            self.notice
                .set("Проверьте имя из копии перед применением.".into());
            return;
        }
        let state = if op == "Status" {
            reply
        } else {
            post(json!({"op":"Status"})).await.unwrap_or_default()
        };
        if !state["good"]["seq"].is_number() {
            self.state.set(Value::Null);
            self.notice.set("Состояние недоступно.".into());
            return;
        }
        self.fresh.set(state["can_confirm"] == true);
        self.name.set(text(&state["observed"]));
        self.preview.set(false);
        self.notice.set(
            if state["drift"] == true {
                "Обнаружено расхождение с агентом. Изменения заблокированы."
            } else {
                match op.as_str() {
                    "Confirm" => "Изменение подтверждено.",
                    "Abort" => "Прежнее имя восстановлено.",
                    _ => "",
                }
            }
            .into(),
        );
        self.state.set(state);
    }
}
#[component]
fn Console() -> impl IntoView {
    let a = App {
        state: RwSignal::new(Value::Null),
        notice: RwSignal::new(String::new()),
        busy: RwSignal::new(false),
        name: RwSignal::new(String::new()),
        preview: RwSignal::new(false),
        archive: RwSignal::new(String::new()),
        fresh: RwSignal::new(false),
    };
    let login = RwSignal::new("admin".to_string());
    let password = RwSignal::new(String::new());
    let key = RwSignal::new(String::new());
    let signed = move || a.state.with(|s| s["user"].is_string());
    let admin = move || a.state.with(|s| s["user"] == "admin");
    let pending = move || a.state.with(|s| s["pending"].is_object());
    let good = move || a.state.with(|s| text(&s["good"]["name"]));
    let status = move || a.send(json!({"op":"Status"}));
    let logout = move || {
        key.set(String::new());
        a.send(json!({"op":"Logout"}))
    };
    let remaining = RwSignal::new(0u64);
    Effect::new(move |_| {
        remaining.set(
            a.state
                .with(|s| s["pending"]["remaining"].as_u64().unwrap_or_default()),
        )
    });
    let timer = set_interval_with_handle(
        move || {
            if pending() && remaining.get_untracked() > 0 {
                remaining.update(|n| *n -= 1);
                if remaining.get_untracked() == 0 {
                    status()
                }
            }
        },
        std::time::Duration::from_secs(1),
    )
    .unwrap();
    on_cleanup(move || timer.clear());
    status();
    view! {
    <header><nav><strong>"Linux Security Gateway"</strong>
    <Show when=signed><a href="#system">"Система"</a><a href="#audit">"Журнал"</a><button class="link" on:click=move |_|logout()>"Выйти"</button></Show>
    </nav></header>
    <main>
    <div role="status">{move||if a.busy.get(){"Запрос выполняется…".into()}else{a.notice.get()}}</div>
    <Show when=move||!signed()>
    <section class="signin"><h1>"Вход в управление"</h1>
    <form on:submit=move|ev|{ev.prevent_default();a.send(json!({"op":"Login","login":login.get(),"password":password.get()}));password.set(String::new())}>
    <label>"Пользователь"<input required autocomplete="username" bind:value=login/></label>
    <label>"Пароль"<input required type="password" autocomplete="current-password" bind:value=password/></label>
    <button type="submit">"Войти"</button></form></section></Show>
    <Show when=signed>
    <p class="crumb">"Система / Общие настройки"</p>
    <div class="row"><h1 id="system">"Имя шлюза"</h1><button class="light" on:click=move |_|status()>"Обновить"</button></div>
    <div class="grid"><div>
    <section><h2>"Конфигурация"</h2>
    <dl><dt>"Профиль"</dt><dd>{move||if a.state.get()["vm"]==true{"Виртуальная машина"}else{"Локальный файл"}}</dd>
    <dt>"Активное имя"</dt><dd>{move||text(&a.state.get()["observed"])}</dd>
    <dt>"Подтверждено"</dt><dd>{good}</dd>
    <dt>"Ревизия"</dt><dd>{move||a.state.get()["good"]["seq"].to_string()}</dd>
    <dt>"Пользователь"</dt><dd>{move||text(&a.state.get()["user"])}</dd></dl>
    <Show when=pending>
    <aside><strong>"Ожидает подтверждения"</strong><p>"Автоматический откат через " {move||remaining.get()} " с."</p>
    <Show when=admin>
    <Show when=move||!a.fresh.get()><p>"Выйдите и войдите повторно для подтверждения."</p></Show>
    <Show when=move||a.fresh.get()><button on:click=move |_|a.send(json!({"op":"Confirm","id":a.state.get()["pending"]["id"]}))>"Подтвердить"</button></Show>
    <button class="light" on:click=move |_|a.send(json!({"op":"Abort","id":a.state.get()["pending"]["id"]}))>"Откатить"</button></Show></aside></Show>
    <Show when=move||admin()&&!pending()&&a.state.get()["drift"]==false>
    <form on:submit=move|ev|{ev.prevent_default();a.preview.set(true)}>
    <label>"Новое имя"<input required maxlength="63" pattern="[a-z0-9]([a-z0-9\\-]{0,61}[a-z0-9])?" bind:value=a.name on:input=move |_|a.preview.set(false)/></label>
    <small>"До 63 символов. Строчные латинские буквы, цифры и дефис внутри имени."</small>
    <button type="submit">"Сравнить"</button></form>
    <Show when=move||a.preview.get()><aside aria-live="polite">
    <strong>{good}" → "{move||a.name.get()}</strong>
    <p>"Изменится только имя шлюза. Для подтверждения за 180 секунд потребуется новый вход."</p>
    <button on:click=move |_|a.send(json!({"op":"Apply","base":a.state.get()["good"]["seq"],"name":a.name.get()}))>"Применить"</button></aside></Show>
    </Show></section>
    <Show when=admin>
    <section><h2>"Резервная копия"</h2><p>"Только подтверждённое имя. Пароль от 16 байт."</p>
    <label>"Пароль копии"<input type="password" autocomplete="off" bind:value=key/></label>
    <label>"Код копии"<textarea rows="3" bind:value=a.archive></textarea></label>
    <button on:click=move |_|{a.send(json!({"op":"Backup","pass":key.get()}));key.set(String::new())}>"Создать копию"</button>
    <button class="light" on:click=move |_|{a.send(json!({"op":"Restore","pass":key.get(),"data":a.archive.get()}));key.set(String::new())}>"Проверить копию"</button>
    </section></Show></div>
    <section><h2 id="audit">"Последние события"</h2>
    <table><thead><tr><th>"Время UTC"</th><th>"Автор"</th><th>"Событие"</th></tr></thead>
    <tbody>{move||a.state.get()["audit"].as_array().cloned().unwrap_or_default().into_iter().map(|r|view!{<tr><td>{text(&r[0])}</td><td>{text(&r[1])}</td><td>{text(&r[2])}</td></tr>}).collect_view()}</tbody></table>
    </section></div></Show></main>
    }
}
fn main() {
    leptos::mount::mount_to_body(Console)
}
