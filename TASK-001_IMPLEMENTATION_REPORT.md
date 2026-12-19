# Отчёт TASK-001 — Project Foundation & WebConfigurator Shell

Дата: 19 декабря 2026 года  
Проект: LSG Standalone  
Результат: **PASS в пределах TASK-001**

## Итог

Локальное приложение запускается одной командой, отдаёт Leptos/WASM и Axum REST API с одного origin и слушает только loopback. Обычный режим показывает состояние приложения и явно сообщает, что сбор сетевых данных выключен. Явный `LSG_DEMO=1` включает только синтетические read-only правила.

Проверены Cargo workspace, Axum API, release-сборка, WASM/Trunk release, browser tests, безопасность bind и офлайн-декодирование синтетических Netlink fixtures. Runtime Netlink, чтение ядра и любые изменения сети не выполнялись. PASS относится только к локальному foundation и не означает готовность шлюза к эксплуатации.

## Решение владельца и исходное состояние

Владелец разрешил опираться на официальную документацию/release notes pfSense CE, доступный публичный source baseline с закреплённым commit, функциональный реестр и UI Page Matrix. Точная идентичность build pfSense CE 2.9.2 не требуется и не заявляется. Решение записано отдельно в [TASK-001_OWNER_DECISION.md](TASK-001_OWNER_DECISION.md); исторические отчёты TASK-000/TASK-000.1 не переписывались.

Локальная [Acceptance Criteria](ACCEPTANCE_CRITERIA.md) фиксирует исследовательский TASK-000 как PASS по изменённому владельцем документальному критерию: в реестре 76 групп, 74 имеют документированное/source-baseline mapping, D12 и O16 остаются unresolved, 0/76 доказаны как точное соответствие CE 2.9.2. Runtime/kernel/DEB/Apply испытания остаются NOT TESTED. Историческая блокировка в записи TASK-000.1/Memora #9718 задним числом не изменялась.

В актуальном каталоге уже были архитектурные документы, Cargo workspace и исходники. Их сохранил и проверил; старые `server/`, `ui/`, `lab/` и исторический `TASK-001.md` не использовал как основу этой реализации и не менял. `AGENTS.md` внутри проекта или его родителей не найден; применялись инструкции владельца из запроса.

Прямой Memora connector отсутствовал в наборе инструментов этой сессии. До работы прочитаны #9704 и #9718 из локальной реплики; итог затем сохранён локальным MCP writer как #9719 со ссылками на обе записи.

## Workspace и границы

Закреплённый toolchain — Rust `1.95.0`; workspace edition `2024`, `Cargo.lock` добавлен. Версии прямых ключевых зависимостей:

|Область|Версия|
|---|---|
|Axum|0.8.9|
|Tokio|1.54.2|
|Leptos CSR|0.8.23|
|Trunk|0.21.14|
|wasm-bindgen / web-sys|0.2.130 / 0.3.107|
|netlink-packet-netfilter / netlink-packet-core|0.4.0 / 0.9.0|
|Playwright для тестов|1.59.1|

Состав crates:

- `lsg-core` — DTO, capability catalog и доменные типы.
- `lsg-api` — непривилегированный Axum API, статика UI и loopback bind.
- `lsg-web` — Leptos/WASM CSR интерфейс.
- `lsg-agent` — непривилегированный self-test-only каркас без listener и capabilities.
- `lsg-ipc` — строго типизированные DTO; транспорта и изменяющих команд пока нет.
- `lsg-netfilter` — автономный разбор только переданных байтовых fixtures.
- `lsgctl` — минимальная CLI-команда версии.

Поток приложения:

```text
Browser: Leptos/WASM ── same-origin HTTP ──> lsg-api (Axum, loopback)
                                              ├── lsg-core DTO
                                              └── статические web assets
lsg-agent ── lsg-ipc DTO ──> транспорт пока отсутствует
lsg-netfilter ── synthetic bytes ──> raw snapshot + typed projection
```

Сетевые зависимости отсутствуют в графе `lsg-web`. `lsg-netfilter` не открывает Netlink-сокеты; библиотека используется только для offline typed projection. Raw datagram/frame сохраняются отдельно и первичны. Unknown expression/attribute делает объект opaque/read-only. Декодер возвращает ошибку при усечении, а не пустую конфигурацию. Fixtures проверяют порядок, точное сохранение байтов и `u64` handle `4294967297`; semantic typed round-trip не заявляется. Подробности и ограничения release 0.4.0 находятся в [NATIVE_NETLINK_ADR.md](NATIVE_NETLINK_ADR.md) и [README fixtures](crates/lsg-netfilter/fixtures/README.md).

## Реализовано

- Axum REST: `GET /healthz`, `/readyz`, `/version`, `/api/v1/capabilities`, `/api/v1/firewall/rules`; неизвестный API route возвращает JSON 404.
- Readiness относится только к приложению, не к Netfilter. Обычный rules endpoint отвечает `source_disabled`, `rules=[]`; kernel state не опрашивается.
- Navigation содержит System, Interfaces, Firewall, Services, VPN, Status, Diagnostics и Help. Маршруты страниц открываются напрямую; неподдержанные страницы показывают `NOT IMPLEMENTED`.
- WebConfigurator включает верхнее меню, breadcrumbs, вкладки, dashboard, компактную таблицу, выбор цепочки, фильтр, пагинацию и панель подробностей.
- Demo явно включается `LSG_DEMO=1`; API отдаёт 14 синтетических правил из двух Linux-цепочек: 8 `input`, 6 `forward`, с IPv4/IPv6 и opaque объектами.
- Поиск применяется до пагинации; позиции сохраняются в исходном порядке. Семейство, таблица, цепочка, hook и priority отображаются, если заданы.
- u64 handles передаются и показываются десятичными строками. Неизвестное действие отображается как opaque, без подстановки ACCEPT/DROP.
- Opaque details открываются клавиатурой в модальном диалоге; `Tab`/`Shift+Tab` удерживают фокус, фон помечается `inert`, а прокрутка страницы блокируется. `Escape` снимает блокировку и возвращает фокус к кнопке. Синтетический HTML payload отображается как текст.
- В обычном режиме нет фиктивной сетевой телеметрии. Ошибка API и повторный запрос не переводят приложение в demo.
- CSP ограничивает источники текущим origin и узко разрешает `wasm-unsafe-eval`, нужный WASM runtime. Inline loader вынесен в локальный JS. CORS не включён; Host и чужой Origin отклоняются.
- Demo-режим помечен в header и содержимом страницы. Все демонстрационные правила read-only.

В браузерной приёмке была обнаружена ошибка JSX: выражение `>=` в атрибуте «Следующая» выводило остаток выражения как текст и оставляло переход на вторую страницу отключённым. Выражения `disabled` обёрнуты в явные reactive braces, добавлены browser regression tests. На мобильной ширине меню переносится на строки, таблица остаётся прокручиваемой внутри своего контейнера.

## Проверки

|Проверка|Результат|
|---|---|
|`cargo +1.95.0 fmt --all -- --check`|PASS|
|Clippy серверных crates с `--locked -- -D warnings`|PASS|
|Clippy `lsg-web` для `wasm32-unknown-unknown` с `-D warnings`|PASS|
|`cargo +1.95.0 test --locked --workspace --exclude lsg-web`|20 тестов пройдены: API 7, decoder 7, core 3, IPC 1, agent 1, lsgctl 1; ошибок 0|
|Release-сборка `lsg-api`, `lsg-agent`, `lsg-netfilter`, `lsgctl`|PASS|
|Trunk release WASM build и `finalize-web.py`|PASS; итоговая страница не содержит inline loader|
|`cargo tree --locked -d`|Выполнен; найдены ожидаемые транзитивные дубликаты, среди них `syn` 2/3, `thiserror` 1/2 и `convert_case` 0.4/0.6/0.11|
|Граф зависимостей WASM|PASS; netlink crates отсутствуют|
|`scripts/check-boundaries.sh`|PASS; API/UI/agent scaffold без привилегированных операций|
|`lsg-agent --self-test`|PASS: `scaffold_only`, `ipc_listener=false`, `netlink_access=false`, `privileged_operations=false`|
|Playwright/Chromium|PASS: обычный и demo режимы, прямой URL и reload, фильтр, выбор цепочки, порядок и пагинация, opaque action/details, u64 handle, Escape/focus restore, HTML escaping, API failure/retry без demo fallback, JSON 404, CSP/JS, отсутствие внешних запросов и горизонтального переполнения страницы при 1440×900 и 390×844|
|Локальный запуск `scripts/run-local.sh`|PASS: приложение напечатало URL на `127.0.0.1`; health, readiness, version, capabilities, rules, HTML, CSS/JS/WASM assets и JSON 404 проверены локальными HTTP-запросами|

Воспроизводимая команда всех проверок: `scripts/ci.sh`. Она запускает обычный и demo API на случайных loopback-портах, выполняет Playwright и завершает собственные процессы.

### Скриншоты

Артефакты снимались браузером при заданных viewport `1440×900` и `390×844`:

- [Dashboard, обычный, 1440×900](docs/evidence/task001-dashboard-normal-1440x900.png)
- [Dashboard, обычный, 390×844](docs/evidence/task001-dashboard-normal-390x844.png)
- [Dashboard, demo, 1440×900](docs/evidence/task001-dashboard-demo-1440x900.png)
- [Dashboard, demo, 390×844](docs/evidence/task001-dashboard-demo-390x844.png)
- [Rules, demo, 1440×900](docs/evidence/task001-rules-demo-1440x900.png)
- [Rules, demo, 390×844](docs/evidence/task001-rules-demo-390x844.png)
- [Opaque details, demo, 1440×900](docs/evidence/task001-opaque-detail-demo-1440x900.png)
- [Opaque details, demo, 390×844](docs/evidence/task001-opaque-detail-demo-390x844.png)

## Запуск

Обычный режим:

```sh
env -u LSG_DEMO ./scripts/run-local.sh
```

Демонстрационные синтетические правила:

```sh
LSG_DEMO=1 ./scripts/run-local.sh
```

Сервер печатает `LSG_URL` и `LSG_MODE`. Остановить через `Ctrl-C`. Root не допускается; bind остаётся на IPv4 loopback и выбирает свободный порт.

## Границы PASS и открытые проверки

PASS покрывает только foundation из TASK-001. Реальными функциями управления LSG пока не являются: firewall Apply, discovery ядра, изменение интерфейсов/routes, service managers, VPN, DHCP/DNS, backup/restore, DEB/systemd install/update/remove, RBAC, аутентификация, session management и защищённый IPC. Изменяющих API endpoints нет; из-за этого CSRF-механизм для будущих операций пока не внедрён. Перед появлением state-changing endpoints требуются CSRF-защита, RBAC, session security и авторизация IPC.

Выполнены только непривилегированные локальные проверки на синтетических байтах и demo-данных. Остаются **NOT TESTED**: runtime Netlink, CAP_NET_ADMIN, network namespaces, real ruleset, Apply, generation race, watchdog/rollback, сохранение SSH/management path, установка/обновление DEB и системные службы. Эти действия не выполнялись и требуют отдельного решения владельца. D12 и O16 остаются открытыми; точный паритет pfSense CE 2.9.2 не заявляется.

## Git и Memora

Каталог проекта не является Git worktree: `.git` отсутствует; `git status`, branch и HEAD не определены. Git не инициализировал, поэтому SHA/commit нет. Сохранённые до TASK-001 файлы не включались в новый коммит.

В сессии отсутствовал прямой Memora connector, поэтому запись сохранена локальным Memora MCP writer в `offline-replica.db`. Чтение после сохранения подтвердило запись **#9719** с `parent_memory_id=9704` и `related_memory_ids=[9704,9718]`. Запись не отправлялась на внешний/удалённый сервер.
