# TASK-002 — Git Baseline и Security Foundation

Дата: 20 декабря 2026 года
Проект: Linux Security Gateway Standalone
Результат: **PASS**
Версия приложения: `0.2.0`
Базовый Git SHA TASK-001: `6209c01b63810ab8600c94c9277bc5426d727577`

## Результат

В локальном проекте реализованы SQLite-аутентификация на Argon2id, серверные сессии, RBAC, управление пользователями, аудит, HTTPS на rustls и ограниченный UDS-прототип. Dashboard и Firewall → Rules TASK-001 сохранены. Обычный режим по-прежнему не читает сетевую конфигурацию; demo включает только синтетические правила.

Проверка выполнена на локальном непривилегированном loopback-приложении. Сетевые настройки, службы, SSH, reverse proxy, nftables и live ruleset не затрагивались.

## Git baseline

- Репозиторий: `/home/igor/Projects/Linux-Security-Gateway`, ветка `main`.
- Базовый коммит TASK-001: `6209c01b63810ab8600c94c9277bc5426d727577`.
- Remote не добавлялся, push не выполнялся, глобальные настройки Git не менялись.
- Перед началом рабочее дерево было чистым. `.gitignore` исключает `target`, WASM bundle, локальные SQLite базы и WAL, runtime/log/backup данные, env-файлы, ключи и секреты.
- В коммиты входят код, документы, CI/browser tests и скриншоты этого TASK-002. Реальные credentials и секреты не добавлялись; тестовые пароли синтетические и используются только в тестах.

## Архитектура и изменения

- `lsg-security`: SQLite schema, Argon2id, однократная инициализация SuperAdmin, лимиты входа, серверные сессии, CSRF, RBAC и аудит.
- `lsg-api`: Axum/Tokio API, проверка сессии, Host/Origin и CSRF, серверные permission checks, security headers, rustls и раздача собранного frontend.
- `lsg-web`: страницы входа, User Manager, Groups / Roles, Sessions, General Setup, Authentication Logs и Audit Logs. Dashboard и Rules остаются доступны после входа.
- `lsg-ipc` и `lsg-agent`: versioned JSON over UDS, `SO_PEERCRED`, лимит кадра, timeout и allowlist Ping, Version, Capabilities, SelfTest. Агент непривилегированный и не запускается автоматически.
- `lsgctl`: локальная интерактивная инициализация администратора и создание тестовой пары TLS только для loopback.
- SQLx закреплён на `0.9.1`, `libsqlite3-sys` на `0.39.1`; версии записаны в `Cargo.lock`.

Web API от root отказывается запускаться; browser CI и локальные серверы выполнялись от непривилегированного UID на `127.0.0.1` и случайных портах. API не предоставляет командной строки, произвольного Netlink или удаления журнала аудита.

## Аутентификация

Первый SuperAdmin создаётся оператором через `lsgctl admin init <имя>`. Пароль вводится скрыто и подтверждается; стандартных учётных данных нет. В локальных тестах поддерживается ограниченный `--password-stdin`, который отказывает при интерактивном TTY. Argon2id hash хранится в SQLite; directory/file permissions для базы — `0700`/`0600`.

Вход создаёт новые случайные bearer и CSRF tokens. В SQLite записывается hash bearer token. Абсолютный срок сессии — 8 часов, idle timeout — 30 минут. Cookie имеет `HttpOnly` и `SameSite=Strict`, без `Domain`; при HTTPS используется `Secure` и префикс `__Host-`. Logout, смена пароля, блокировка пользователя и отзыв сессии прекращают доступ. CSRF проверяется для всех изменяющих HTTP методов; Host и Origin ограничиваются. Ошибки входа не раскрывают, существует ли пользователь.

Полный flow описан в [AUTHENTICATION_FLOW.md](AUTHENTICATION_FLOW.md).

## RBAC

Доступ по умолчанию запрещён. Сервер проверяет одно из 18 granular permissions на каждом защищённом маршруте. UI служит только навигацией и не заменяет проверки API.

| Роль | Просмотр конфигурации и диагностики | Будущие черновики / редактирование / validate / confirm / apply / restore | Пользователи / роли / сессии | Аудит и authentication logs |
|---|---|---|---|---|
| SuperAdmin | Да | Зарегистрировано, операции не реализованы | Полное управление | Просмотр |
| FirewallAdmin | Да | Зарегистрировано, операции не реализованы | Нет | Нет |
| NetworkAdmin | Да | Зарегистрировано, операции не реализованы | Нет | Нет |
| SecurityAuditor | Да | Нет | Просмотр каталога ролей | Просмотр |
| ReadOnly | Да | Нет | Нет | Нет |

Подробная матрица каждого permission находится в [SECURITY_RBAC.md](SECURITY_RBAC.md). Последнего активного SuperAdmin нельзя понизить или заблокировать. Назначение ролей требует `roles.assign`; ReadOnly не может изменять пользователей или читать аудит.

## IPC

Протокол описан в [IPC_PROTOCOL.md](IPC_PROTOCOL.md): Unix Domain Socket, `SO_PEERCRED`, проверка владельца и mode каталога/сокета, version `1`, length-prefixed JSON с big-endian `u32`, предел 16 KiB, двухсекундный timeout, request ID и строгие типы запроса/ответа. Неизвестная команда, версия, поле, повреждённый и слишком большой кадр отвергаются. Разрешены только Ping, Version, Capabilities и SelfTest.

Прототип не читает системную сетевую конфигурацию. API и агент тестировались под одним UID; отказ при несовпадающем UID проверяется логикой peer authorization, но отдельный процесс с другим OS UID не запускался.

## Аудит

SQLite-журнал хранит UTC timestamp, Event ID, Request ID, User ID, роль, источник, операцию, объект, результат и причину отказа. Успешные и неуспешные входы, rate limit, CSRF/RBAC отказы, смена пароля, пользовательские изменения и отзыв сессии журналируются. Пароли, session/CSRF tokens, cookies и секреты в события не записываются. Web API предоставляет только чтение аудита.

## Проверки

Последний полный `scripts/ci.sh` завершился с exit code `0`.

| Проверка | Результат |
|---|---|
| `cargo +1.95.0 fmt --all -- --check` | PASS |
| Clippy всех backend crates, `--locked -- -D warnings` | PASS |
| Clippy `lsg-web` для `wasm32-unknown-unknown`, `-D warnings` | PASS |
| `cargo +1.95.0 test --locked --workspace --exclude lsg-web` | **43 passed, 0 failed**; 0 doc tests |
| Release build: API, agent, netfilter decoder, `lsgctl` | PASS |
| Agent `--self-test`; сообщает `privileged_operations=false`, `netlink_access=false` | PASS |
| Leptos/Trunk `0.21.14` release WASM build | PASS; index не содержит inline entrypoint |
| `cargo tree --locked -d` | PASS; транзитивные дубликаты зафиксированы выводом CI |
| WASM dependency boundary | PASS; Netlink crates в frontend graph отсутствуют |
| `scripts/check-boundaries.sh` | PASS; запрещённые привилегированные операции не найдены |
| Playwright / Chromium | PASS; normal/demo, вход, прямые URL, фильтр, пагинация, порядок, opaque, клавиатура, escaping, RBAC/IDOR, CSRF, смена пароля, отзыв второй активной сессии и восстановление после API ошибки |
| HTTPS regression | PASS; rustls, Secure/HttpOnly/SameSite cookie, неправильная TLS-пара отвергается, чужой Host получает `421` |
| `cargo audit` | 0 уязвимостей в 352 зависимостях; одно предупреждение: `paste 1.0.15`, unmaintained (`RUSTSEC-2024-0436`) |

Тесты проверяют authentication bypass, все пять ролей, CSRF, XSS-safe текст, session fixation, idle и absolute expiry, logout, отзыв всех сессий после смены пароля, параллельные сессии, принудительное завершение второй сессии через User Manager → Sessions, brute-force limit, отключённую учётную запись, защиту последнего SuperAdmin, IDOR, отказ по IPC peer credentials, malformed/oversized IPC frames, TLS configuration errors и отсутствие паролей/токенов в audit serialization.

Playwright создаёт отдельные временные SQLite базы и слушает loopback. Chromium и curl обходят пользовательский proxy только для локальных тестов; Chromium ждёт DOM и затем проверяет целевые состояния. Скриншоты сняты при `1440×900` и `390×844`; тест проверяет отсутствие горизонтальной прокрутки всей страницы.

## Скриншоты

- [Вход, 1440×900](docs/evidence/task002-login-1440x900.png)
- [User Manager, 1440×900](docs/evidence/task002-user-manager-1440x900.png)
- [User Manager, 390×844](docs/evidence/task002-user-manager-390x844.png)
- [Groups / Roles, 1440×900](docs/evidence/task002-groups-roles-1440x900.png)
- [Sessions, 1440×900](docs/evidence/task002-sessions-1440x900.png)
- [General Setup, 1440×900](docs/evidence/task002-general-setup-1440x900.png)
- [Authentication Logs, 1440×900](docs/evidence/task002-authentication-logs-1440x900.png)
- [Audit Logs, 1440×900](docs/evidence/task002-audit-logs-1440x900.png)
- Регрессионные dashboard, Rules и opaque screenshots находятся там же под именами `task001-*`.

## Ограничения и NOT TESTED

- Runtime Netlink, чтение live ruleset, CAP_NET_ADMIN, network namespaces и Apply не выполнялись.
- UDS не проверялся между разными OS UID; текущие API и agent prototype работают под одним UID.
- Настоящий reverse proxy, доверие forwarded headers за отдельным proxy, DEB, systemd, установка и удаление не испытывались.
- MFA, восстановление пароля, HA и production service-account isolation отсутствуют.
- Watchdog rollback, восстановление конфигурации и сохранение SSH/management access остаются NOT TESTED.
- Проверки не подтверждают полную идентичность pfSense, соответствие ФСТЭК или ФСБ.

Официальная документация pfSense, release notes и закреплённый source baseline остаются функциональным ориентиром по решению владельца в #9719. Это решение отдельно от исторических отчётов; исторический BLOCKED не переписывался. D12 и O16 остаются открытыми, их статус в TASK-002 не пересматривался.

Использованные инструкции запуска и остановки находятся в [README.md](README.md). TASK-003 не начинался.
