# ADR TASK-002: Git baseline и security foundation

Статус: принято для локального прототипа TASK-002.

## Контекст

TASK-001 добавил Axum API и Leptos/WASM оболочку без аутентификации. Перед будущим подключением сетевых источников требовались локальная аутентификация, серверные сессии, RBAC, аудит и фиксированный IPC. Работа остаётся локальной и не должна обращаться к ядру или инфраструктуре.

## Решения

- Rust workspace версии `0.2.0`, Rust `1.95.0`, Axum `0.8.9`, Tokio `1.54.2`, Leptos CSR `0.8.23`, SQLite через SQLx `0.9.1` и `libsqlite3-sys 0.39.1`. SQLite обновлена по результату `cargo audit`: ветка 0.8.6 тянула уязвимую версию libsqlite3-sys. Точные разрешённые версии находятся в `Cargo.lock`.
- `lsg-security` владеет схемой SQLite, Argon2id, учётными записями, сессиями, rate limit, permission model и audit persistence.
- Axum выполняет проверку Host/Origin, сессии, CSRF и granular RBAC. Leptos не содержит API secrets и не является границей авторизации.
- Host сверяется с точным allowlist. Если HTTP/2 transport передаёт authority как URI `:authority` и не добавляет `Host` в header map, middleware использует URI authority; переданный `Host` имеет приоритет. Для TLS/HTTP2 добавлены unit и browser regression checks, чужой authority получает `421`.
- HTTP-сессии случайные, серверные, ограничены абсолютным сроком 8 часов и idle timeout 30 минут. Cookies HttpOnly и SameSite Strict; Secure применяется на HTTPS.
- Первый SuperAdmin создаётся локальным CLI с интерактивным вводом. Отдельный stdin-вариант предназначен для закрытых синтетических тестов.
- TLS реализован через rustls. Локальный тестовый генератор разрешает SAN только `localhost` и loopback IP; ключ создаётся с правами `0600`. Ошибка конфигурации TLS завершает запуск.
- IPC — UDS, bounded length-prefixed JSON, protocol version, типизированный allowlist, timeout и `SO_PEERCRED`. Только Ping, Version, Capabilities и SelfTest.
- `lsg-agent` не запускается сам, не имеет привилегий и не обращается к Netlink.
- Обычный запуск и тесты используют локальную SQLite; браузерный CI создаёт отдельные закрытые временные БД.
- Playwright и readiness probes в CI явно обходят пользовательский proxy для ephemeral loopback адресов; это не меняет proxy-настройки машины и не открывает внешний bind.

## Последствия и ограничения

Прототип закрывает административные API серверной аутентификацией. Реальные firewall/network источники и любые изменяющие сетевые операции остаются отключены. MFA, восстановление пароля, production service accounts, межпользовательское IPC, установка DEB/systemd, backup/restore и проверка аутентификации за реальным reverse proxy не реализованы. Конфигурация TLS и trusted proxies не меняет системные файлы.

Изменение структуры репозитория и первый baseline были зафиксированы локально в `main` как `6209c01b63810ab8600c94c9277bc5426d727577`. Git identity уже существовала; глобальная конфигурация не изменялась. Удалённый репозиторий не создан.
