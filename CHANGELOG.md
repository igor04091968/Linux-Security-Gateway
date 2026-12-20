# Changelog

## 0.3.2 · TASK-003.2

- Добавлено непривилегированное read-only обнаружение IPv4/IPv6 маршрутов, таблиц, RPDB, ARP/NDP и nexthop objects через `NETLINK_ROUTE`.
- Расширены типизированный IPC до версии 4, Axum API с серверной авторизацией, фильтрацией/пагинацией и Leptos Diagnostics страницы.
- Снимки хранят opaque/неразрешённые поля, per-family статусы и агрегированные счётчики; raw captures не публикуются через API.
- Добавлены deterministic fixtures, тесты allowlist исходящих GET dumps, browser сценарии и локальный 10-cycle runtime harness.
- Не добавлены сетевые операции записи, CLI backend, runtime Netlink по умолчанию, Apply или fallback в DEMO.
