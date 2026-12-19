# Linux Security Gateway

Локальный foundation TASK-001 для будущего standalone продукта Debian/Ubuntu. Веб-интерфейс реализован на Leptos/WASM, API — на Axum/Tokio. Реальные сетевые данные по умолчанию отключены. Каркас агента не запускается автоматически и не выполняет привилегированных операций.

## Требования сборки

- Rust `1.95.0` и target `wasm32-unknown-unknown` закреплены в `rust-toolchain.toml`.
- Axum `0.8.9`, Tokio `1.54.2`, Leptos `0.8.23`, WASM-bindgen `0.2.130`, web-sys `0.3.107` закреплены в Cargo manifests и `Cargo.lock`.
- Trunk `0.21.14` проверяется перед запуском. Он уже доступен в среде разработки; системные пакеты не устанавливаются.
- Браузерные проверки закреплены на Node.js `24` и Playwright `1.59.1` в `browser-tests/package-lock.json`.
- TASK-001 использует `netlink-packet-netfilter 0.4.0` и `netlink-packet-core 0.9.0` только в отдельном offline crate для синтетического разбора. Оба выпуска имеют MIT license; codec не используется приложением для чтения live kernel state.

Сборка требует доступ к crates.io, если crates отсутствуют в Cargo cache. Приложение после сборки слушает только `127.0.0.1` на свободном порту.

## Запуск

Обычный режим — из каталога проекта:

```sh
env -u LSG_DEMO ./scripts/run-local.sh
```

Скрипт проверяет, что процесс не root, собирает WASM-ресурсы и запускает релизный Axum server. В выводе появятся `LSG_URL=http://127.0.0.1:<порт>` и `LSG_MODE=обычный`. Dashboard показывает живой статус самого API и сообщает, что сбор сетевых данных отключён. `/firewall/rules` отвечает явным состоянием `source_disabled`; никакие правила ядра не читаются.

Явный демонстрационный режим:

```sh
LSG_DEMO=1 ./scripts/run-local.sh
```

Страницы помечены `DEMO`; Rules показывает только синтетические правила для проверки интерфейса. Они не загружаются из ядра и не применяются. Значения по умолчанию не переключают приложение в demo при ошибке API. Остановить сервер — `Ctrl-C` в окне запуска.

Порт по умолчанию выбирается ядром как свободный ephemeral порт. Для конкретного свободного порта можно задать `LSG_DEV_PORT`, например `LSG_DEV_PORT=24841`; приложение откажется bind вне loopback. UI и REST API используют один origin. `LSG_WEB_DIR` предназначен только для локального packaged-layout smoke test.

## Проверки

```sh
scripts/ci.sh
```

Сценарий выполняет `cargo fmt`, Clippy для серверных crates и отдельно для WASM target с `-D warnings`, 20 unit/API/offline-decoder тестов, release build, полноценную Trunk/WASM release build, `cargo tree -d`, проверку отсутствия Netlink crates в графе frontend, статический privilege-boundary check и браузерные проверки обычного/demo режимов. Для браузерной части нужны Node.js 24, Playwright 1.59.1 и Chromium. Скрипт поднимает тестовые API только на loopback и завершает их после проверки.

Скриншоты приёмки находятся в `docs/evidence/`. Итог TASK-001 с результатами и ограничениями находится в `TASK-001_IMPLEMENTATION_REPORT.md`.

Отдельные ручные команды:

```sh
cargo +1.95.0 test --locked --workspace --exclude lsg-web
cargo +1.95.0 run --locked -p lsg-agent -- --self-test
cargo +1.95.0 run --locked -p lsgctl -- version
```

`lsg-agent --self-test` сообщает `scaffold_only`; запуск агента не нужен для локального UI. `lsgctl` пока поддерживает только версию. Ни UI, ни API, ни agent scaffold не открывают Netlink socket и не запускают `nft`, `iptables`, `ip`, `tc`, `wg` или другие system commands.

## REST API

|Путь|Ответ и границы|
|---|---|
|`GET /healthz`|Состояние процесса HTTP API; не проверяет Netfilter или готовность шлюза|
|`GET /readyz`|Готовность приложения; не обещает готовность сетевых модулей|
|`GET /version`|Продукт, компонент, API и локальная версия|
|`GET /api/v1/capabilities`|Навигационная карта и доступность интерфейсных модулей|
|`GET /api/v1/firewall/rules`|Обычный режим возвращает `source_disabled`; demo — явно синтетические read-only правила|
|любой неизвестный `/api/v1/*`|JSON 404 с кодом `api_route_not_found`|

Изменяющих API endpoints нет. Host ограничен фактическим loopback bind, запросы с чужим Origin отвергаются, CORS не включён. CSP запрещает inline script и разрешает только узкое `wasm-unsafe-eval`, нужное WASM runtime; стили, скрипты, картинки и API должны загружаться с того же origin.

## Структура

- `lsg-core` — сериализуемые доменные типы, capabilities и DTO без Linux dependencies.
- `lsg-api` — непривилегированный loopback Axum API и раздача собранного UI.
- `lsg-web` — Leptos CSR/WASM WebConfigurator.
- `lsg-agent` — непривилегированный self-test-only каркас без IPC listener и capabilities.
- `lsg-ipc` — строгие versioned IPC DTO, пока без транспорта и mutating commands.
- `lsg-netfilter` — синтетический offline decoder; raw snapshots остаются первичными.
- `lsgctl` — минимальная локальная команда версии.

`server/`, `ui/` и `lab/`, существовавшие до текущей задачи, не входят в workspace; их не использовали как кодовую основу и не изменяли. Файл `TASK-001.md` также предшествует этой реализации и не считается отчётом текущей проверки. Актуальный результат и его пределы находятся в [отчёте TASK-001](TASK-001_IMPLEMENTATION_REPORT.md).

## Ссылки

- [Решение владельца по Reference Baseline для TASK-001](TASK-001_OWNER_DECISION.md)
- [Native Netlink ADR TASK-001](NATIVE_NETLINK_ADR.md)
- [Происхождение синтетических Netlink fixtures](crates/lsg-netfilter/fixtures/README.md)
- [Архитектурные решения](ARCHITECTURE_DECISION_RECORDS.md)
- [pfSense UI Page Matrix](PFSENSE_UI_PAGE_MATRIX.md)
- [План продукта](ROADMAP.md)
