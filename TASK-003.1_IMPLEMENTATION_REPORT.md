# TASK-003.1 — отчёт о локальном обнаружении интерфейсов

Дата: 20 декабря 2026 года

Версия приложения: `0.3.0`

Исходный Git HEAD: `e41149bcc268c652a063ab6fcde5e501e09a67e3` (`main`, чистое дерево до начала)

Результат: **PARTIAL**

Реализован read-only путь `NETLINK_ROUTE → lsg-agent → IPC v2 → Axum API → Leptos/WASM`. Реальные данные доступны только при явном запуске агента с `--readonly-interface-discovery` и API с `LSG_LOCAL_DISCOVERY=1`. Штатный режим остаётся выключенным. Агент и API работают непривилегированно, WASM/API не имеют прямого доступа к Netlink. Реализация не открывает `NETLINK_NETFILTER`, не читает firewall/conntrack и не содержит Netlink-команд записи.

## Поддерживаемые типы и данные

| Тип | Как определяется | Что проецируется / ограничение |
|---|---|---|
| Ethernet | `ARPHRD_ETHER`, если `IFLA_INFO_KIND` отсутствует | Отображается как Ethernet-кандидат. `ARPHRD_ETHER` сам по себе не доказывает физическое устройство; физическое происхождение не подтверждается |
| Loopback | `ARPHRD_LOOPBACK` | Классификация и общие link-атрибуты |
| VLAN | `IFLA_INFO_KIND=vlan` | VLAN ID, протокол, parent ifindex/name; неизвестные вложенные NLA видны как opaque |
| Linux bridge | `IFLA_INFO_KIND=bridge` | Тип; связь master/member выводится по controller/master |
| Bond | `IFLA_INFO_KIND=bond` | Тип и доступный bond mode; прочие данные остаются opaque |
| Dummy, veth | Соответствующий `IFLA_INFO_KIND` | Классификация и общие link-атрибуты |
| TUN/TAP | `IFLA_INFO_KIND=tun` и доступный тип устройства | Разделяются по TUN/TAP атрибуту; при его отсутствии показывается TUN-класс |
| WireGuard | `IFLA_INFO_KIND=wireguard` | Обнаруживается только сетевой интерфейс. Peer/key-конфигурация не запрашивается |
| GRE | GRE/GRETAP, IPv6 GRE, IPIP, SIT и VTI link kind | Группируется как GRE; специфические данные остаются opaque |
| VXLAN, VRF | Соответствующий `IFLA_INFO_KIND` | Тип; специфические параметры остаются opaque |
| Неизвестный | Неизвестный kernel kind или тип link layer | Исходное имя kernel kind и непроецируемые атрибуты доступны для чтения |

Общий DTO содержит доступные ifindex/name/alias, admin и oper state, carrier, MAC, MTU, master/parent, VLAN, bridge membership, bond mode, IPv4/IPv6 адреса с prefix/scope/flags и RX/TX counters. Счётчики сохраняются в `u64`; источник `Stats64` или `Stats32` указан явно. Недоступные значения остаются `None`, а не заменяются нулями.

Opaque NLA сохраняет kind, порядок и декодированное значение в повторно собранной NLA-записи. Padding при такой сборке нормализуется к нулю, поэтому это не побайтовая копия исходного Netlink datagram. Реализация read-only и не использует opaque данные для записи. Для будущих операций изменения потребуется хранить исходные datagram/атрибуты либо доказать семантическое сохранение на уровне каждого типа; текущая проекция не является lossless wire snapshot.

## Netlink и IPC

| Чтение | Запрос ядру | Ограничения и отказ |
|---|---|---|
| Интерфейсы, отдельный интерфейс, статистика | `RTM_GETLINK` dump | Проверяются `DUMP_INTR`, ошибки, `NLMSG_DONE`; максимум 2 попытки с timeout 2 с |
| Адреса | `RTM_GETADDR` dump; для адресов интерфейса предварительно читается link dump | Проверяются `DUMP_INTR`, ошибки и `NLMSG_DONE`; несоответствие link/address помечает снимок `partial` |
| Статистика | Атрибуты `IFLA_STATS64`, затем `IFLA_STATS` из `RTM_GETLINK` | Отдельного запроса статистики нет |

Используются закреплённые `rtnetlink 0.24.0`, `netlink-packet-route 0.34.0`, `netlink-packet-core 0.9.0` и `netlink-sys 0.9.0`; `netlink-proto 0.14.1` приходит транзитивно через rtnetlink. Для receive проверяется длина полного datagram через `MSG_PEEK | MSG_TRUNC`; установлен предел 1 MiB. IPC v2 задаёт только четыре типизированные discovery-команды; произвольные Netlink payload и системные команды отсутствуют. UDS проверяет владельца/права и `SO_PEERCRED`, кадр ограничен 256 KiB, операция ограничена timeout.

Snapshot содержит ID, UTC timestamp, namespace device/inode, источник, capability matrix, state и structured error. Отсутствующий `DONE`, interrupted dump, overrun, truncation, timeout и ошибки декодирования не становятся успешным пустым ответом. При `EPERM`/`EACCES` возвращается `PermissionDenied`; привилегии не повышаются.

REST-маршруты `GET /api/v1/network/interfaces`, `/{ifindex}`, `/{ifindex}/addresses` и `/{ifindex}/statistics` требуют аутентификации и server-side `network.interfaces.view`; параметр ifindex проверяется, запрос журналируется. Неизвестный интерфейс возвращает 404, отказ доступа — 403, недоступный/неполный источник — структурированную ошибку 503/502. Предел IPC-фрейма ограничивает ответ до 256 KiB. Изменяющих endpoints нет.

## Интерфейс и доказательства

Добавлены read-only страницы Interfaces → Assignments/VLANs/Bridges/Bonds и Status → Interfaces, виджет Interfaces на Dashboard, состояние источника, ручное и периодическое обновление, индикация устаревания, фильтрация по типу, таблица и карточка деталей. WAN/LAN автоматически не назначаются. Ошибка агента остаётся ошибкой и не включает DEMO.

Скриншоты сняты на синтетических fixtures; реальные адреса, MAC, имена и topology в них не используются:

- [Dashboard 1440×900](docs/evidence/task0031-dashboard-interfaces-1440x900.png)
- [Dashboard 390×844](docs/evidence/task0031-dashboard-interfaces-390x844.png)
- [Status / Interfaces 1440×900](docs/evidence/task0031-interfaces-status-1440x900.png)
- [Status / Interfaces 390×844](docs/evidence/task0031-interfaces-status-390x844.png)
- [Детали интерфейса 1440×900](docs/evidence/task0031-interface-details-1440x900.png)

## Проверки

Финальный `scripts/ci.sh` завершился кодом `0`:

| Проверка | Результат |
|---|---|
| `cargo +1.95.0 fmt --all -- --check` | PASS |
| Строгий backend Clippy (`--locked`, `-D warnings`) | PASS |
| WASM Clippy (`wasm32-unknown-unknown`, `-D warnings`) | PASS |
| `cargo +1.95.0 test --locked --workspace --exclude lsg-web` | PASS, 59 тестов |
| Release-сборка API, agent, offline netfilter decoder и `lsgctl` | PASS |
| Leptos/Trunk release WASM build | PASS |
| `cargo tree --locked -d`, `cargo tree --locked -i paste` | PASS; дерево проверено |
| Отсутствие Netlink-зависимостей в WASM и проверка границ | PASS |
| Playwright browser suite | PASS: `BROWSER_CHECKS=PASS` |
| HTTPS regression | PASS: `HTTPS_REGRESSION=PASS` |
| `cargo audit` | 0 известных уязвимостей; одно разрешённое предупреждение о неподдерживаемом `paste 1.0.15` (`RUSTSEC-2024-0436`) |
| `git diff --check` | PASS |

`paste 1.0.15` приходит из Leptos/reactive зависимостей (`either_of`, `tachys`, `reactive_graph`). Удалять его локальным patch или массово обновлять Leptos без проверки совместимости не стали. Зависимость остаётся отмеченным техническим долгом.

Набор runtime/browser сценариев использовал временную SQLite, локальные UDS и loopback listener. Проверены навигация, прямые URL, read-only экраны, пустое/ошибочное состояние, повтор запроса, RBAC/API regressions и HTTPS. Временные серверы и тестовые данные после сценариев удалены. Playwright использовал локально установленный Chromium.

## Runtime read-only

Выполнен `scripts/test-local-discovery.sh` от обычного пользователя с явным включением discovery. Команда не использовала `sudo`, `CAP_NET_ADMIN`, netns, live firewall или сетевые изменения. Скрипт обезличивает stdout. Результат:

```text
LOCAL_DISCOVERY=PARTIAL state=partial source=netlink_route interface_count=0 namespace_identity=present reason=orphan_address_records sensitive_values=redacted
```

API получил ответы Netlink и identity текущего namespace, однако link dump оказался пустым, а dump адресов содержал записи без соответствующего ifindex в link dump. Снимок помечен `partial`, интерфейсы не выданы как достоверные. Причина не установлена; запуск в другой среде или повторное чтение текущей топологии не выполнялись. До получения согласованного `RTM_GETLINK`/`RTM_GETADDR` набора runtime discovery не считается прошедшим.

## Ограничения

- Acceptance TASK-003.1 — **PARTIAL** из-за фактического runtime результата, несмотря на успешные offline и browser проверки.
- Runtime обнаружение подтверждено только как доступный непривилегированный обмен с `NETLINK_ROUTE`; корректный список интерфейсов не подтверждён.
- Два последовательных dump не образуют атомарный snapshot. Между link и address dump возможен drift; обнаруженное несоответствие только помечает snapshot `partial`.
- `rtnetlink`/`netlink-proto` предоставляют sequence correlation; в этой задаче runtime injection sequence corruption/`ENOBUFS` не выполнялся. Offline тесты проверяют interrupted dump, повреждённое сообщение и permission mapping.
- Opaque поля не являются исходной побайтовой копией datagram; потери alignment padding нормализуются. Запись, Apply, replay и rollback на этих данных запрещены и не реализованы.
- Чтение WireGuard ограничено обнаружением интерфейса. Peer-данные, VLAN/bridge/bond параметры сверх отмеченных полей, GRE/VXLAN/VRF детали и физическая природа Ethernet требуют отдельной проверки покрытия.
- `paste` остаётся не поддерживаемой upstream зависимостью без известных уязвимостей в проверенной базе advisories.
- Apply, CAP_NET_ADMIN, network namespaces, watchdog, rollback, сохранение SSH/management access, производственная сеть и рабочий прокси не проверялись и не затрагивались.

Результаты предыдущих TASK и исторические acceptance gates не изменялись. TASK-003.2 не начинался.
