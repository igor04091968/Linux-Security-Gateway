# Локальный IPC TASK-002 / TASK-003.2

Протокол `lsg-api` ↔ `lsg-agent` использует Unix Domain Socket и версию `4`. Несовместимая версия отвергается. Протокол остаётся локальным непривилегированным прототипом; для systemd с разными UID нужна отдельная модель service accounts и прав socket.

## Транспорт и проверка peer

- Кадр: `u32` длина в network byte order и ровно указанное количество JSON bytes.
- Максимум кадра — 256 KiB; нулевые и превышающие размер кадры отвергаются до чтения тела.
- Timeout IPC — 15 секунд.
- Каталог socket принадлежит агенту, права не шире `0700`; socket — `0600`.
- API проверяет тип файла, владельца, права и UID peer из `SO_PEERCRED`. Agent проверяет, что UID peer совпадает с UID владельца socket и с UID агента, до чтения запроса.
- `protocol_version`, `request_id` и фиксированный enum `command` обязательны. Неизвестные поля, команды и нулевой `ifindex` отклоняются.

## Команды

Служебные команды: `ping`, `version`, `capabilities`, `self_test`.

Read-only discovery команды доступны лишь после явного запуска `lsg-agent --listen <private-socket-path> --readonly-interface-discovery`:

- `list_interfaces` → только RTM_GETLINK и RTM_GETADDR;
- `get_interface { ifindex }` → link/address snapshot и typed projection выбранного интерфейса;
- `list_interface_addresses { ifindex }` → адреса указанного интерфейса;
- `get_interface_statistics { ifindex }` → статистика указанного интерфейса.

Read-only routing discovery включается отдельно запуском `lsg-agent --listen <private-socket-path> --readonly-routing-discovery`. Команда `get_routing_snapshot` не принимает пользовательских параметров и выполняет только последовательные dump запросы `RTM_GETLINK`, `RTM_GETADDR`, `RTM_GETROUTE`, `RTM_GETRULE`, `RTM_GETNEIGH`, `RTM_GETNEXTHOP`. Она возвращает `AgentRoutingResponse` с typed `RoutingSnapshot`, per-family status и агрегированной диагностикой. Запрос API не может указать raw Netlink, namespace, путь, семейство/тип сообщения или системную команду.

Команд для сетевой записи, shell, произвольных Netlink messages, nftables или чтения conntrack нет. API не принимает аргументы, позволяющие выбрать Netlink family или message type.

Пример запроса версии протокола 4:

```json
{"protocol_version":4,"request_id":"lsg-ipc-1","command":"get_routing_snapshot"}
```

Успешный interface discovery ответ содержит `status=discovery` и `AgentNetworkResponse`; routing ответ содержит `status=routing` и `AgentRoutingResponse`. Ошибки транспорта имеют только фиксированный код: например `discovery_disabled`, `routing_discovery_disabled`, `permission_denied`, `snapshot_incomplete`, `netlink_error` или `interface_not_found`. Ошибка dump кодируется в per-subsystem status и не превращается в пустой успешный результат.

## Ограничения и доказательства

Netlink dependency находится только в `lsg-agent`; API отправляет typed IPC команды, frontend читает только REST DTO. Discovery отдельно выключен в API и агенте, его флаги не включаются автоматически. Agent не запускается автоматически.

Офлайн-тесты проверяют сериализацию allowlist-команд, запрет неизвестных команд/версий/полей, неверного `ifindex`, oversized/malformed frames и peer UID predicate. Routing raw captures остаются внутри агента и не пересекают IPC. Runtime discovery проверяется отдельно в локальном namespace без root/capabilities. Проверка между разными OS UID, systemd sandboxing и production IPC isolation не подтверждены.
