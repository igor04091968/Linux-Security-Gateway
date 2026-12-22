# Linux Security Gateway

Локальный standalone foundation для Linux Security Gateway. Backend — Rust/Axum/Tokio, интерфейс — Leptos/WASM. По умолчанию сбор реальных сетевых данных выключен. Явный режим LOCAL READ-ONLY использует отдельный непривилегированный агент и allowlist dump запросов `NETLINK_ROUTE` и `NETLINK_NETFILTER` в текущем network namespace. Изменяющих сетевых операций нет.

Текущая версия workspace — 0.3.40. Read-only nftables Discovery структурно проецирует ограниченный набор выражений, включая `notrack`, `fwd`, `dup`, `socket`, `tproxy`, `synproxy`, `hash`, `numgen`, `rt` и `exthdr`; неподдерживаемая семантика остаётся `OPAQUE/PARTIAL`. Полный release scope пока PARTIAL; live Netfilter на машине разработки может быть недоступен по правам. См. [roadmap](ROADMAP.md), [матрицу готовности](RELEASE_READINESS_MATRIX.md), [отчёт notrack](FR02_NOTRACK_IMPLEMENTATION.md), [отчёт fwd](FR02_FWD_IMPLEMENTATION.md), [отчёт dup](FR02_DUP_IMPLEMENTATION.md), [отчёт socket](FR02_SOCKET_IMPLEMENTATION.md), [отчёт tproxy](FR02_TPROXY_IMPLEMENTATION.md), [отчёт synproxy](FR02_SYNPROXY_IMPLEMENTATION.md), [отчёт hash](FR02_HASH_IMPLEMENTATION.md), [отчёт numgen](FR02_NUMGEN_IMPLEMENTATION.md), [отчёт rt](FR02_RT_IMPLEMENTATION.md) и [отчёт exthdr](FR02_EXTHDR_IMPLEMENTATION.md).

## Запуск

Закреплены Rust `1.95.0`, Axum `0.8.9`, Tokio `1.54.2`, Leptos `0.8.23`, SQLx `0.9.1`, `libsqlite3-sys 0.39.1`, Argon2 `0.5.3` и rustls через `axum-server 0.8.0`. Для WASM нужны target `wasm32-unknown-unknown` и Trunk `0.21.14`; браузерные проверки используют Node.js и локальный Chromium. Системные пакеты проект не устанавливает.

Сначала создайте локальную базу и первого SuperAdmin. Команда запускается от обычного пользователя и запросит пароль дважды без отображения ввода:

```sh
cargo +1.95.0 run --locked -p lsgctl -- admin init operator
```

Затем запустите сервер:

```sh
env -u LSG_DEMO ./scripts/run-local.sh
```

По умолчанию используется `~/.local/state/lsg/lsg.sqlite3`. Каталог базы имеет права `0700`, файл — `0600`. В терминале появятся URL на `127.0.0.1`, режим и версия. Порт выбирается автоматически. Остановка — `Ctrl-C`. Первый экран требует вход; Dashboard показывает состояние самого API. Источник интерфейсов выключен, пока оператор отдельно не запустит agent/API с параметрами ниже.

Чтобы явно открыть синтетические правила для демонстрации:

```sh
LSG_DEMO=1 ./scripts/run-local.sh
```

Этот режим содержит только read-only тестовые данные и помечен `DEMO`. Ошибка API не включает demo автоматически.

### LOCAL READ-ONLY для локальной разработки

Этот режим читает только сетевой namespace процесса разработки. Он требует явного запуска агента и API; страницы доступны после входа пользователю с разрешением `network.interfaces.view`.

В первом терминале создайте закрытый runtime-каталог и запустите непривилегированный агент:

```sh
RUNTIME_DIR="${XDG_RUNTIME_DIR:-$HOME/.local/state}/lsg"
install -d -m 700 "$RUNTIME_DIR"
cargo +1.95.0 run --locked -p lsg-agent -- \
  --listen "$RUNTIME_DIR/agent.sock" \
  --readonly-interface-discovery --readonly-routing-discovery \
  --readonly-netfilter-discovery --readonly-conntrack-discovery
```

Во втором терминале включите источник в API:

```sh
RUNTIME_DIR="${XDG_RUNTIME_DIR:-$HOME/.local/state}/lsg"
LSG_LOCAL_DISCOVERY=1 LSG_LOCAL_ROUTING_DISCOVERY=1 \
LSG_LOCAL_NETFILTER_DISCOVERY=1 \
LSG_LOCAL_CONNTRACK_DISCOVERY=1 \
LSG_IPC_SOCKET="$RUNTIME_DIR/agent.sock" \
  ./scripts/run-local.sh
```

Оба процесса работают под текущим непривилегированным пользователем. Netfilter-чтение дополнительно выполняет только `GETTABLE`, `GETCHAIN`, `GETRULE`, `GETSET`, scoped `GETSETELEM`, `GETOBJ` и `GETFLOWTABLE`. Остановка — `Ctrl-C` в каждом терминале. Без агента или явного флага данные не выдаются; ошибка не включает DEMO. Локальный runtime не следует использовать для производственного прокси.

Для локального HTTPS создайте тестовую пару для `localhost`:

```sh
install -d -m 700 "$HOME/.local/share/lsg"
cargo +1.95.0 run --locked -p lsgctl -- tls generate \
  --cert "$HOME/.local/share/lsg/dev.crt" \
  --key "$HOME/.local/share/lsg/dev.key" \
  --host localhost
LSG_TLS_CERT="$HOME/.local/share/lsg/dev.crt" \
LSG_TLS_KEY="$HOME/.local/share/lsg/dev.key" \
./scripts/run-local.sh
```

Генератор принимает только `localhost` или loopback IP, создаёт файлы через `create_new`, ключ — с правами `0600`. Сертификат самоподписанный и предназначен для локальной проверки. Некорректная или неполная TLS-пара блокирует запуск. Порты 80/443 и системное хранилище сертификатов не затрагиваются.

Для reverse proxy адрес прокси нужно явно перечислить в `LSG_TRUSTED_PROXIES`; внешний Host — в `LSG_ALLOWED_HOSTS`. Без явной настройки forwarded-заголовки не используются. Приложение не меняет настройки существующего proxy.

## Проверки

```sh
scripts/ci.sh
```

CI также собирает пакет в локальном каталоге `target/release-artifacts/<version>/` и проверяет metadata DEB, systemd units, SPDX SBOM и SHA-256 manifest. Это проверка сборки, а не установки: пакет не подписан, units не включаются, службы не запускаются. Единственная проверенная цель сейчас — Ubuntu 24.04 amd64; см. [руководство по развёртыванию](DEPLOYMENT_GUIDE_RU.md) и [матрицу готовности](RELEASE_READINESS_MATRIX.md).

Сценарий проверяет форматирование, строгий Clippy backend и WASM, все Rust-тесты, release-сборку, Trunk/WASM build, состав зависимостей, границы привилегий и браузерные сценарии. Браузерные тесты создают отдельные временные SQLite-базы, синтетического администратора и локальные HTTP/HTTPS процессы на свободных loopback-портах. Временные процессы и файлы удаляются после выполнения.

Ручные команды:

```sh
cargo +1.95.0 fmt --all -- --check
cargo +1.95.0 clippy --locked --workspace --exclude lsg-web -- -D warnings
cargo +1.95.0 clippy --locked -p lsg-web --target wasm32-unknown-unknown -- -D warnings
cargo +1.95.0 test --locked --workspace --exclude lsg-web
cargo +1.95.0 tree --locked -d
```

Скриншоты находятся в `docs/evidence/`: принятые TASK-001/002/003.1, synthetic demo TASK-003.2, FR-03/04 и FR-02, включая set/map, flowtable, chain, counter, quota, limit, connlimit, ct_helper objects, reject, log, queue, `ct`, `objref`, `fib`, `masq`, `redir`, `byteorder` и `payload` expressions на desktop/mobile. Runtime-снимки не содержат реальную сетевую топологию. Последние отчёты по nftables projection: [`payload` expression](FR02_PAYLOAD_IMPLEMENTATION.md), [`byteorder` expression](FR02_BYTEORDER_IMPLEMENTATION.md), [`masq`/`redir` expressions](FR02_MASQ_REDIR_IMPLEMENTATION.md), [`limit`/`quota` expressions](FR02_LIMIT_QUOTA_IMPLEMENTATION.md), [`fib` expression](FR02_FIB_IMPLEMENTATION.md), [`objref` expression](FR02_OBJREF_IMPLEMENTATION.md), [`ct` expression](FR02_CT_EXPRESSION_IMPLEMENTATION.md), [queue expression](FR02_QUEUE_IMPLEMENTATION.md), [log expression](FR02_LOG_IMPLEMENTATION.md), [reject expression](FR02_REJECT_IMPLEMENTATION.md), [connlimit increment](FR02_CONNLIMIT_IMPLEMENTATION.md) и [ct_helper increment](FR02_CT_HELPER_IMPLEMENTATION.md). Отчёты TASK-001, TASK-002 и TASK-003.2 находятся в `TASK-001_IMPLEMENTATION_REPORT.md`, `TASK-002_IMPLEMENTATION_REPORT.md` и [TASK-003.2_IMPLEMENTATION_REPORT.md](TASK-003.2_IMPLEMENTATION_REPORT.md).

Для отдельной проверки локального read-only источника после CI используйте `scripts/test-local-discovery.sh`. Скрипт создаёт временную SQLite-базу, запускает два непривилегированных процесса на loopback/UDS и выполняет 10 последовательных `RTM_GETLINK`/`RTM_GETADDR` циклов текущего namespace. Он сверяет ifindex с `/sys/class/net`, проверяет completion/raw framing и совпадение domain/IPC/API-счётчиков. Stdout содержит только обезличенные количества: IP, MAC, имена и topology не печатаются. `PASS` возможен только при десяти полных согласованных снимках. Запускать только в локальной среде разработки, не на рабочем прокси.

Routing/Policy/Neighbour discovery работает по тому же локальному пути. Для десяти циклов read-only сверки Routes, RPDB, ARP/NDP и nexthops после полного CI используйте `scripts/test-local-routing.sh`. Harness отказывает под root или при `CAP_NET_ADMIN`, запускает агент/API на loopback/UDS, использует существующий `ip -j` только как независимый локальный oracle и выводит агрегированные количества без адресов, MAC, имён и топологии. Временные данные и процессы удаляются при выходе. Не запускать на production/proxy.

Browser CI 0.3.28 выполняет по 10 последовательных read-only запросов nftables и conntrack и выводит только статусы, количества записей и длительности. nftables и conntrack отвечают `PermissionDenied`; независимый nftables oracle также denied, conntrack oracle недоступен. Эти циклы проверяют обработку отказа, а не live decoding. См. [FR-02 payload report](FR02_PAYLOAD_IMPLEMENTATION.md), [FR-02 byteorder report](FR02_BYTEORDER_IMPLEMENTATION.md) и [FR-03 runtime report](FR03_CONNTRACK_RUNTIME_REPORT.md).

## Защита доступа

`lsgctl admin init` создаёт первого администратора локально; стандартных паролей нет. Пароли хешируются Argon2id. Сессии серверные, до 8 часов с idle timeout 30 минут; cookie имеет `HttpOnly` и `SameSite=Strict`, а при HTTPS — `Secure`. Изменяющие запросы защищены CSRF-токеном, Host и Origin. API проверяет granular permissions на сервере и закрывает неизвестные права по умолчанию.

Роли, разрешения и границы указаны в [SECURITY_RBAC.md](SECURITY_RBAC.md). Вход, пользовательские изменения, сессии и отказы сохраняются в SQLite audit log без паролей и токенов. Web API не предоставляет удаление аудита.

## API

| Путь | Доступ | Назначение |
|---|---|---|
| `GET /healthz`, `/readyz`, `/version` | без сессии | Состояние процесса и версия; готовность не относится к Netfilter |
| `GET /api/v1/auth/setup-status` | без сессии | Проверка наличия начальной учётной записи |
| `POST /api/v1/auth/login` | без сессии, same-origin | Вход и выпуск сессии |
| `GET /api/v1/auth/me` | сессия | Пользователь, роль, разрешения и CSRF token |
| `POST /api/v1/auth/logout`, `/api/v1/auth/password` | сессия + CSRF | Завершение сессии или смена пароля |
| `/api/v1/users`, `/api/v1/roles`, `/api/v1/sessions` | сессия + permission | Управление локальными учётными записями, просмотр ролей и сессий |
| `GET /api/v1/audit`, `/api/v1/auth-logs` | сессия + permission | Read-only журналы |
| `GET /api/v1/capabilities`, `/api/v1/firewall/rules` | сессия + permission | Каталог функций и выключенный/синтетический источник правил |
| `GET /api/v1/network/interfaces`, `/interfaces/{ifindex}`, `/addresses`, `/statistics` | сессия + `network.interfaces.view` | Read-only `NETLINK_ROUTE`; выключен по умолчанию, без WAN/LAN auto-assignment |
| `GET /api/v1/network/routing/routes`, `/tables`, `/policy-rules`, `/neighbours`, `/nexthops` | сессия + `diagnostics.view` | Read-only IPv4/IPv6 routes, RPDB, ARP/NDP, nexthop; выключен по умолчанию; `offset`, `limit`, `q`, `family`, для routes также `table`, `interface`, `gateway`, `protocol`, `route_type`; `refresh=true` ограничен по частоте |
| `GET /api/v1/network/routing/routes/{order}` | сессия + `diagnostics.view` | Typed детали route по порядку внутри снимка |
| `GET /api/v1/firewall/discovery` | сессия + `diagnostics.view` | Постраничный read-only nftables inventory и bounded typed expression fields; неизвестные значения остаются opaque; `offset`, `limit`, `q`, `kind`, `refresh`; источник отключён по умолчанию |
| `GET /api/v1/monitoring` | сессия + `diagnostics.view` | Partial read-only `/proc` resource snapshot; сетевые collectors и drift не реализованы |
| `GET /api/v1/metrics` | сессия + `diagnostics.view` | Ограниченные Prometheus resource metrics; collector health не означает готовность сетевого backend |
| неизвестный `/api/v1/*` | — | JSON 404 |

Подробности сессий изложены в [AUTHENTICATION_FLOW.md](AUTHENTICATION_FLOW.md); формат локального IPC — в [IPC_PROTOCOL.md](IPC_PROTOCOL.md).

## Workspace

- `lsg-core` — discovery DTO, каталог capabilities и ограниченная offline candidate schema.
- `lsg-security` — SQLite, Argon2id, сессии, RBAC, rate limiting и аудит.
- `lsg-api` — непривилегированный Axum API и раздача WASM.
- `lsg-web` — Leptos CSR/WASM WebConfigurator.
- `lsg-agent` — непривилегированный UDS агент; discovery требует отдельного флага запуска, агент не запускается автоматически.
- `lsg-ipc` — типизированный versioned IPC протокол.
- `lsg-netfilter` — строгий nftables framing/decoder, фиксированные GET dump builders и synthetic fixtures.
- `lsgctl` — версия, локальная начальная настройка и тестовая TLS-пара.

Локальная HTTP-разработка привязывается к loopback и выбирает свободный порт. Frontend и API используют один origin, CSP запрещает inline script и разрешает только требуемый WASM `wasm-unsafe-eval`. Внешние CDN и CORS не используются.

## Ограничения

FR-05 содержит ограниченную typed candidate schema и локальную immutable desired-revision chain с atomic audit/CAS. Schema validation остаётся offline-only, desired revision не отражает running host state и не применяет конфигурацию. Ownership/conflict engine, backend validation, Apply/watchdog/rollback и typed per-field editor отсутствуют. Также не закрыты резервное восстановление, межпользовательский privileged IPC, MFA, установка DEB/systemd и production deployment. Native nftables projection остаётся частичной: типизированы доступные поля rules, chains, sets/maps, flowtables, `ct`/`objref`/NAT/verdict expressions и standalone counter/quota/limit/connlimit/ct_helper objects; неизвестные атрибуты и неполные register/NAT/rule semantics помечаются OPAQUE/PARTIAL. Текущий live runtime доступ к nftables ограничен `PermissionDenied`.

## Архитектурные материалы

- [Архитектурные решения](ARCHITECTURE_DECISION_RECORDS.md)
- [Native Netlink ADR](NATIVE_NETLINK_ADR.md)
- [pfSense UI Page Matrix](PFSENSE_UI_PAGE_MATRIX.md)
- [TASK-001 Owner Decision](TASK-001_OWNER_DECISION.md)
- [ADR TASK-002](TASK-002_SECURITY_FOUNDATION_ADR.md)
- [ADR-013 TASK-003.1](ARCHITECTURE_DECISION_RECORDS.md#adr-013--read-only-discovery-интерфейсов-task-0031)
- [Отчёт TASK-003.1](TASK-003.1_IMPLEMENTATION_REPORT.md)
- [Root cause TASK-003.1.1](ROOT_CAUSE_ANALYSIS.md)
- [Тестовый отчёт lossless reader](NETLINK_LOSSLESS_TEST_REPORT.md)
- [Отчёт TASK-003.1.1](TASK-003.1.1_IMPLEMENTATION_REPORT.md)
- [Read-only routing discovery](ROUTING_DISCOVERY.md)
- [ADR-015 TASK-003.2](ARCHITECTURE_DECISION_RECORDS.md#adr-015--read-only-routing-и-neighbour-discovery-task-0032)
- [Отчёт TASK-003.2](TASK-003.2_IMPLEMENTATION_REPORT.md)
- [Read-only nftables discovery](FIREWALL_DISCOVERY.md)
- [FR-02 typed expression projection increment](FR02_TYPED_EXPRESSION_IMPLEMENTATION.md)
- [FR-02 set/map projection increment](FR02_SET_PROJECTION_IMPLEMENTATION.md)
- [FR-02 interval-set projection increment](FR02_INTERVAL_SET_IMPLEMENTATION.md)
- [FR-02 NAT/counter projection increment](FR02_NAT_COUNTER_IMPLEMENTATION.md)
- [FR-02 verdict projection increment](FR02_VERDICT_IMPLEMENTATION.md)
- [FR-02 standalone counter-object increment](FR02_COUNTER_OBJECT_IMPLEMENTATION.md)
- [FR-02 quota/limit object increment](FR02_STATEFUL_OBJECTS_IMPLEMENTATION.md)
- [FR-02 connlimit object increment](FR02_CONNLIMIT_IMPLEMENTATION.md)
- [FR-02 conntrack helper object increment](FR02_CT_HELPER_IMPLEMENTATION.md)
- [FR-02 log expression increment](FR02_LOG_IMPLEMENTATION.md)
- [FR-02 queue expression increment](FR02_QUEUE_IMPLEMENTATION.md)
- [FR-02 conntrack expression increment](FR02_CT_EXPRESSION_IMPLEMENTATION.md)
- [FR-02 object-reference expression increment](FR02_OBJREF_IMPLEMENTATION.md)
- [ADR-016 Native nftables discovery](ARCHITECTURE_DECISION_RECORDS.md#adr-016--native-nftables-discovery)
- [FR-05 candidate engine status](CONFIGURATION_ENGINE_IMPLEMENTATION.md)
- [ADR-019 candidate configuration store](ARCHITECTURE_DECISION_RECORDS.md#adr-019--revision-checked-candidate-configuration-store)
- [FR-05 revision lifecycle increment](CONFIGURATION_REVISION_IMPLEMENTATION.md)
- [ADR-020 desired configuration revision chain](ARCHITECTURE_DECISION_RECORDS.md#adr-020--desired-configuration-revision-chain)
- [Release readiness matrix](RELEASE_READINESS_MATRIX.md)
- [Final implementation report](FINAL_IMPLEMENTATION_REPORT.md)
- [Security acceptance report](SECURITY_ACCEPTANCE_REPORT.md)
- [Compatibility matrix](COMPATIBILITY_MATRIX.md)
