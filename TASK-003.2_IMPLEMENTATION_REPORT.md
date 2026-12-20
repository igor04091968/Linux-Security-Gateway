# TASK-003.2 — отчёт реализации

**Статус:** PASS в пределах локального непривилегированного READ-ONLY gate TASK-003.2.
**Дата проверки:** 2026-12-20.
**Версия приложения:** 0.3.2.
**Заявленный baseline:** `692bb8400d648131b9b00e832b64fcf6bd6d9408`.
**Фактический HEAD при возобновлении работы:** `d0a6c28f21cc5a97e0e803aff152e1141e35460f`; ожидаемый baseline является его предком. Существующие изменения и checkpoint-коммиты сохранены.
**Git SHA реализации TASK-003.2:** `77b184d902287c8ccc28aa18a7f7b2fe76c57c61` (локальный commit, без push).
Документационный commit ниже уточняет этот отчёт; итоговый HEAD после него указан в сообщении о завершении.

## Результат

Добавлен сквозной read-only путь для маршрутов, policy rules, ARP/NDP и nexthops:

`Linux kernel → NETLINK_ROUTE → lsg-agent → typed IPC v4 → Axum API → Leptos/WASM`.

Источники discovery выключены по умолчанию. Agent отправляет только последовательные dump-запросы `RTM_GETLINK`, `RTM_GETADDR`, `RTM_GETROUTE`, `RTM_GETRULE`, `RTM_GETNEIGH`, `RTM_GETNEXTHOP`. API не открывает Netlink и проверяет сессию/RBAC на сервере. Загрузка routing page ограничена одним начальным запросом; повторные refresh/filter/page запросы блокируются во время активного чтения. Таблица маршрутов показывает ID таблицы и связанную запись интерфейса.

Нет исходящих `RTM_NEW*`/`RTM_DEL*`, shell/CLI backend, active ARP/NDP probes, namespace switching, Apply, nftables/conntrack чтения, privilege escalation или автоматического перехода в DEMO.

## Изменённые компоненты

- `crates/lsg-agent`: collectors поверх общего raw-first транспорта, typed маршруты/RPDB/neighbour/nexthop DTO.
- `crates/lsg-ipc`, `crates/lsg-core`: версия протокола 4, ограниченные команды и модели snapshot/status.
- `crates/lsg-api`: защищённые routing endpoints, фильтрация, поиск, пагинация, refresh лимиты и structured errors.
- `crates/lsg-web`: Routes, Routing Tables, Policy Routing, ARP, NDP и Nexthops; read-only карточки/таблицы, обновление, desktop/mobile layout.
- `browser-tests/smoke.mjs`: regression проверки одного initial request, synthetic routing UI, live local UI, pagination, HTTPS и размера viewport.
- `scripts/test-local-routing.sh`: 10-cycle runtime harness и независимая сверка с `iproute2`.
- Документация: `README.md`, `ROADMAP.md`, `CHANGELOG.md`, `ROUTING_DISCOVERY.md`, `IPC_PROTOCOL.md`, `ARCHITECTURE_DECISION_RECORDS.md`, `ACCEPTANCE_CRITERIA.md`.

## Операции Netlink и покрытие модели

| Операция | Поведение |
|---|---|
| `RTM_GETLINK`, `RTM_GETADDR` | Интерфейсные связи и адреса для текущего namespace snapshot |
| `RTM_GETROUTE` | IPv4/IPv6 routes, системные и пользовательские таблицы, metrics, route types, ECMP paths, nexthop IDs, opaque attributes |
| `RTM_GETRULE` | RPDB selectors/actions с исходным порядком, равный priority не нормализуется |
| `RTM_GETNEIGH` | IPv4 ARP и IPv6 NDP, optional link-layer address, state/flags/cache attributes |
| `RTM_GETNEXTHOP` | Standalone objects/groups, IDs/weights/paths; пустой полный dump остаётся `complete` |
| Любая запись или probe | Не отправляется и не реализована |

Семейства, multipath, custom table IDs >255, неизвестные атрибуты/enum, policy selectors, neighbour states и nexthop groups покрыты deterministic fixtures. Невыданные ядром значения остаются отсутствующими, неизвестные поля — opaque; unresolved references не скрываются. Dump независимы и не являются атомарным снимком.

## Runtime smoke и независимая сверка

`scripts/test-local-routing.sh` выполнен два раза после исправления harness; итоговый запуск — 10 последовательных циклов, все **10/10 PASS**. Harness подтвердил обычный UID без `CAP_NET_ADMIN`, локальные loopback API/UDS процессы, полное завершение dump, raw coverage и отсутствие изменения сетевой конфигурации.

Во всех циклах агрегированные счётчики были стабильными:

| Метрика | Значение за цикл |
|---|---:|
| Запросы / datagram / bytes | 9 / 26 / 50 548 |
| Netlink messages / typed decode success / DONE | 268 / 267 / 9 |
| Decode errors / interrupted / truncated / sequence mismatch / kernel errors | 0 / 0 / 0 / 0 / 0 |
| Unknown attributes / filtered records | 157 / 0 |
| Routes IPv4 + IPv6 | 102 + 76 (оба `complete`) |
| RPDB IPv4 + IPv6 | 3 + 2 (оба `complete`) |
| Neighbours IPv4 + IPv6 | 21 + 37 (оба `complete`) |
| Nexthops | 0 (`complete`; ядро завершило успешный пустой dump) |
| Unresolved references | 0 |
| Domain / IPC / API records | 246 / 246 / 246 |
| Collection duration | 5–13 ms |

`decode_success` на единицу меньше `messages_received`, потому что один корректно обработанный `NLMSG_DONE` control frame nexthop parser учитывается как dump completion, не как typed data record. Все 9 запросов имеют DONE, raw capture полный, decode errors равны нулю; это не потерянное сообщение.

Независимый `ip -j` oracle совпал по количеству routes IPv4/IPv6, rules IPv4/IPv6 и neighbour inventory во всех циклах. Для neighbours использован `ip -j -4/-6 neigh show nud all`: обычный вывод `ip neigh show` исключал часть допустимых состояний и давал несопоставимый inventory. Данные oracle и снимков не содержат опубликованных адресов, MAC, имён или топологии.

`RTM_GETNEXTHOP` завершался успешно, но в проверяемом namespace не было объектов. Реальные multipath/nexthop objects поэтому подтверждены fixtures, не runtime-объектом.

## Security и API/UI

- Только типизированные IPC команды; клиент не формирует Netlink frames или namespace/path.
- API требует login и серверное право `diagnostics.view`, ограничивает page size/refresh/параллелизм и не возвращает raw datagrams.
- DEMO явно отделён от LOCAL READ-ONLY; ошибка реального источника не подменяется фиктивными данными.
- UI не содержит write/Apply controls. Browser regression зафиксировал ровно один initial routing request, страницу live snapshot, synthetic fixtures, pagination и navigation.
- Страницы проверены в Chromium на 1440×900 и 390×844; скриншоты содержат только synthetic/demo данные.

## Проверки

| Проверка | Результат |
|---|---|
| `cargo +1.95.0 fmt --all -- --check` | PASS |
| Strict backend Clippy (`-D warnings`) | PASS |
| Strict Leptos/WASM Clippy (`-D warnings`) | PASS |
| `cargo +1.95.0 test --locked --workspace --exclude lsg-web` | PASS — 84 tests, 0 failed |
| Release build (`lsg-api`, `lsg-agent`, `lsg-netfilter`, `lsgctl`) | PASS |
| Trunk release / WASM build | PASS |
| Dependency boundary checks | PASS; Netlink зависимости отсутствуют в WASM |
| Browser regression / screenshots | PASS |
| HTTPS regression | PASS |
| `scripts/test-local-routing.sh` | PASS — 10/10 циклов; independent oracle совпал |
| `cargo audit` | PASS по vulnerabilities; одна warning: `paste 1.0.15` unmaintained (`RUSTSEC-2024-0436`), транзитивная зависимость Leptos |
| Полный `scripts/ci.sh` | PASS |

Cargo audit не выявил известных security vulnerabilities в зафиксированных зависимостях; оставлена одна пометка о прекращённой поддержке paste 1.0.15. Массового обновления зависимостей не было.

## Скриншоты

Все изображения ниже созданы на synthetic fixtures в `docs/evidence/`:

- `task0032-routes-demo-1440x900.png`
- `task0032-route-details-demo-1440x900.png`
- `task0032-routes-demo-390x844.png`

## Ограничения и NOT TESTED

- Проверена одна текущая непривилегированная среда разработки и её network namespace; другие дистрибутивы, версии ядра и namespace/sysfs комбинации не проверялись.
- Не проводились тесты с root, `sudo`, `CAP_NET_ADMIN`, `CAP_NET_RAW`, namespace creation или системным установщиком.
- Не проверялись DEB, systemd units/sandboxing, production IPC с отдельными UID, service manager coexistence, production proxy или внешний bind.
- Не проверялись какие-либо сетевые изменения: RTM_NEW/DEL, Apply, rollback, watchdog, сохранение SSH/management path, смена маршрутов/адресов или firewall. Эти возможности запрещены в TASK-003.2 и остаются NOT TESTED.
- Не проверялись multicast drift notifications, атомарность нескольких dump, вычисление реального пути пакета через RPDB, Bridge FDB, active probes и runtime-популяция nexthop objects/ECMP.
- TASK-003.3 не начинался. Исторический TASK-003.1 **PARTIAL** и Acceptance Gate TASK-000 оставлены без изменений.

## Подтверждение границ

Все runtime процессы harness завершены trap cleanup; временные SQLite, cookie и JSON файлы удалены. Harness завершился с `configuration_changed=false`. Не использовались root, sudo, `CAP_NET_ADMIN`, production серверы и сетевые write операции. Полный CI завершился успешно; в рабочем каталоге после тестов не оставлены собственные временные процессы.
