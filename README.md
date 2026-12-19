# Linux Security Gateway

Локальный standalone foundation для Linux Security Gateway. Backend — Rust/Axum/Tokio, интерфейс — Leptos/WASM. Реальные сетевые данные, Netlink и изменяющие операции отключены.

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

По умолчанию используется `~/.local/state/lsg/lsg.sqlite3`. Каталог базы имеет права `0700`, файл — `0600`. В терминале появятся URL на `127.0.0.1`, режим и версия. Порт выбирается автоматически. Остановка — `Ctrl-C`. Первый экран требует вход; Dashboard показывает состояние самого API. Сбор данных интерфейсов и firewall выключен.

Чтобы явно открыть синтетические правила для демонстрации:

```sh
LSG_DEMO=1 ./scripts/run-local.sh
```

Этот режим содержит только read-only тестовые данные и помечен `DEMO`. Ошибка API не включает demo автоматически.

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

Сценарий проверяет форматирование, строгий Clippy backend и WASM, все Rust-тесты, release-сборку, Trunk/WASM build, состав зависимостей, границы привилегий и браузерные сценарии. Браузерные тесты создают отдельные временные SQLite-базы, синтетического администратора и локальные HTTP/HTTPS процессы на свободных loopback-портах. Временные процессы и файлы удаляются после выполнения.

Ручные команды:

```sh
cargo +1.95.0 fmt --all -- --check
cargo +1.95.0 clippy --locked --workspace --exclude lsg-web -- -D warnings
cargo +1.95.0 clippy --locked -p lsg-web --target wasm32-unknown-unknown -- -D warnings
cargo +1.95.0 test --locked --workspace --exclude lsg-web
cargo +1.95.0 tree --locked -d
```

Скриншоты TASK-001 и TASK-002 находятся в `docs/evidence/`. Результат TASK-001 сохранён в [TASK-001_IMPLEMENTATION_REPORT.md](TASK-001_IMPLEMENTATION_REPORT.md), результат TASK-002 — в [TASK-002_IMPLEMENTATION_REPORT.md](TASK-002_IMPLEMENTATION_REPORT.md).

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
| неизвестный `/api/v1/*` | — | JSON 404 |

Подробности сессий изложены в [AUTHENTICATION_FLOW.md](AUTHENTICATION_FLOW.md); формат локального IPC — в [IPC_PROTOCOL.md](IPC_PROTOCOL.md).

## Workspace

- `lsg-core` — DTO и каталог capabilities.
- `lsg-security` — SQLite, Argon2id, сессии, RBAC, rate limiting и аудит.
- `lsg-api` — непривилегированный Axum API и раздача WASM.
- `lsg-web` — Leptos CSR/WASM WebConfigurator.
- `lsg-agent` — непривилегированный прототип UDS; не запускается автоматически.
- `lsg-ipc` — типизированный versioned IPC протокол.
- `lsg-netfilter` — offline-разбор только синтетических байтовых fixtures.
- `lsgctl` — версия, локальная начальная настройка и тестовая TLS-пара.

Локальная HTTP-разработка привязывается к loopback и выбирает свободный порт. Frontend и API используют один origin, CSP запрещает inline script и разрешает только требуемый WASM `wasm-unsafe-eval`. Внешние CDN и CORS не используются.

## Ограничения

Runtime Netlink, настоящая сетевая конфигурация, Apply, watchdog rollback, резервное восстановление, межпользовательский привилегированный IPC, MFA, установка DEB/systemd, production deployment и reverse proxy не проверялись и не реализованы. Результат TASK-002 не означает готовность шлюза к эксплуатации.

## Архитектурные материалы

- [Архитектурные решения](ARCHITECTURE_DECISION_RECORDS.md)
- [Native Netlink ADR](NATIVE_NETLINK_ADR.md)
- [pfSense UI Page Matrix](PFSENSE_UI_PAGE_MATRIX.md)
- [TASK-001 Owner Decision](TASK-001_OWNER_DECISION.md)
- [ADR TASK-002](TASK-002_SECURITY_FOUNDATION_ADR.md)
