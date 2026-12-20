# Локальный IPC и read-only system inventory

Протокол `lsg-api` ↔ `lsg-agent` использует Unix Domain Socket и версию `6`. Несовместимая версия отвергается. Протокол остаётся локальным непривилегированным прототипом; для systemd с разными UID нужна отдельная модель service accounts и прав socket.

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

Read-only nftables discovery требует одновременно `--readonly-netfilter-discovery` у агента и `LSG_LOCAL_NETFILTER_DISCOVERY=1` у API. Единственная команда `get_firewall_snapshot` не принимает family, message type, namespace или произвольный payload. Агент последовательно отправляет только `NFT_MSG_GETTABLE`, `GETCHAIN`, `GETRULE`, `GETSET`, scoped `GETSETELEM`, `GETOBJ` и `GETFLOWTABLE` с `NLM_F_REQUEST | NLM_F_DUMP`. Каждый запрос завершается корректным `NLMSG_DONE` до следующего.

Read-only conntrack discovery требует отдельно `--readonly-conntrack-discovery` и `LSG_LOCAL_CONNTRACK_DISCOVERY=1`. Команда `get_conntrack_snapshot` выполняет два последовательных `CT_GET` dump запроса — по одному для IPv4 и IPv6 — через тот же bounded datagram transport. Она возвращает typed original/reply tuples, TCP state, status flags, timeout, mark, zone и ID. Неизвестные attribute IDs остаются видимыми как opaque; их значения не передаются API. Каждый dump проверяет sequence, sender, framing, multipart, status `NLMSG_DONE`, interruption и bounded timeout/bytes/records. Неуспех одной family сохраняет данные второй и даёт явно неполный статус. Никакие conntrack probes или записи не зарегистрированы.

Original datagrams сохраняются в агенте до typed decode в пределах 4 MiB на snapshot и 60 секунд; сырые байты не проходят через IPC или API. API возвращает bounded typed/opaque projection со статусом снимка. Текущая projection не декодирует значения всех expressions, stateful objects, flowtable и set elements; соответствующие объекты помечаются `opaque`/`partial`.

Команд для сетевой записи, shell или произвольных Netlink messages нет. Разрешённый nftables reader имеет закрытый enum только для перечисленных GET операций; conntrack имеет отдельный фиксированный GET builder. `NEW*`, `DEL*` и batch transaction в них отсутствуют.

Пример запроса версии протокола 7:

```json
{"protocol_version":7,"request_id":"lsg-ipc-1","command":"get_firewall_snapshot"}
```

Успешный interface discovery ответ содержит `status=discovery` и `AgentNetworkResponse`; routing — `status=routing` и `AgentRoutingResponse`; nftables — `status=firewall` и bounded `AgentFirewallResponse` с typed projection известных expression attributes; conntrack — `status=conntrack` и bounded `ConntrackSnapshot`. Сырые Netlink frames через IPC не передаются. Ошибки транспорта используют фиксированный код; decode, permission, unsupported, timeout, interruption и overrun не превращаются в пустой полный снимок.

## Ограничения и доказательства

Netlink dependency находится только в `lsg-agent`; API отправляет typed IPC команды, frontend читает только REST DTO. Discovery отдельно выключен в API и агенте, его флаги не включаются автоматически. Agent не запускается автоматически.

Офлайн-тесты проверяют сериализацию allowlist-команд, запрет неизвестных команд/версий/полей, неверного `ifindex`, oversized/malformed frames и peer UID predicate. Route и nftables raw captures остаются внутри агента и не пересекают IPC. Runtime discovery проверяется отдельно в локальном namespace без root/CAP_NET_ADMIN. Проверка между разными OS UID, systemd sandboxing и production IPC isolation не подтверждены.
