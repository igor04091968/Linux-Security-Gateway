# Read-only discovery маршрутизации

Статус: локальная реализация TASK-003.2. Все запросы выполняет только `lsg-agent` через `NETLINK_ROUTE`; источник по умолчанию выключен. Запуск API с `LSG_LOCAL_ROUTING_DISCOVERY=1` и агента с `--readonly-routing-discovery` включает только чтение текущего namespace процесса.

## Сбор и целостность

Каждый dump отправляется отдельным запросом `NLM_F_REQUEST | NLM_F_DUMP`; перед следующим запросом текущий поток обязан получить `NLMSG_DONE`. Допустимые запросы: `RTM_GETLINK`, `RTM_GETADDR`, `RTM_GETROUTE`, `RTM_GETRULE`, `RTM_GETNEIGH`, `RTM_GETNEXTHOP`. Нет write-запросов, активного ARP/NDP разрешения, CLI backend или произвольного Netlink proxy.

Общий ограниченный receive path агента сначала сохраняет datagram в приватный in-memory capture, затем проверяет Netlink framing, отправителя, sequence, multipart, `NLMSG_ERROR`, `NLMSG_DONE`, `NLMSG_OVERRUN`, `NLM_F_DUMP_INTR`, truncation и размер. Типизированный слой повторно использует `netlink-packet-core 0.9.0` и `netlink-packet-route 0.34.0`; `RTM_NEWNEXTHOP` разбирается локальным узким NHA декодером, поскольку типизированного сообщения в закреплённой версии packet-route нет. Неизвестные корректные NLA остаются opaque, original datagram не подменяется повторной сериализацией DTO.

Для сопоставления читаются links до и после остальных dump. Связи route/neighbour/nexthop с интерфейсом выполняются по `ifindex` в пределах того же namespace snapshot. Изменение набора `(ifindex, name)` помечает снимок `Stale`. Неустранимые ссылки выводятся в `unresolved_references`; они не удаляются молча. Независимые dump не являются общей атомарной транзакцией.

Ошибки одной подсистемы сохраняются в её статусе (`complete`, `partial`, `unavailable`, `unsupported`, `permission_denied`, `timeout`, `stale`, `disabled`); успешно собранные другие подсистемы остаются доступны. Dump ограничен двумя попытками по 2 секунды; вся последовательность — 12 секунд. Ошибка, framing defect, interrupt, потерянный DONE, truncation или ENOBUFS не превращаются в успешный пустой результат.

## Модели

`lsg-core::RoutingSnapshot` хранит метаданные времени, namespace, source, stale flag, status по семействам, диагностику и отдельные коллекции таблиц, маршрутов, policy rules, neighbours и nexthops. Значения, которых ядро не предоставило, остаются `None`.

Маршрут сохраняет исходный порядок, family, полный `table_id`, prefix, source, gateway/preferred source, интерфейсы, metric/priority, protocol/scope/type/flags/TOS, metrics, expires, nexthop ID, encapsulation и opaque поля. ECMP остаётся одним route с упорядоченными `RoutePath`, весами и флагами. Неизвестные enum values остаются числом вместе с `unknown(n)` label.

RPDB сохраняет исходный порядок, в том числе равный priority, selectors и action. Snapshot не вычисляет фактический путь пакета. ARP и NDP представлены одним типизированным neighbour record с family/state/flags; STALE не называется недоступным. Bridge FDB этим сборщиком не читается. Nexthop object/group хранит идентификаторы, веса и ссылки; отсутствие поддержки `RTM_GETNEXTHOP` помечается `unsupported`.

## API и UI

Authenticated read-only API расположен под `/api/v1/network/routing/`: `routes`, `tables`, `policy-rules`, `neighbours`, `nexthops`; подробный маршрут доступен как `routes/{order}`. Списки имеют `offset`/`limit` (максимум 100), поиск `q`, `family`, а для маршрутов также фильтры `table`, `interface`, `gateway`, `protocol`, `route_type`. Поиск и фильтры применяются до пагинации. `refresh=true` запрашивает новый снимок, ограничен одним refresh за 2 секунды и общим semaphore. Ошибки имеют JSON коды и `request_id`. API возвращает только typed DTO и агрегированные счётчики, не raw capture.

Доступ закрыт серверной permission `diagnostics.view`. UI разделён на Routes, Routing Tables, Policy Routing, ARP, NDP и Nexthops. Все страницы помечены READ ONLY и показывают source, время, полноту, counts и статусы. DEMO данные доступны только при явном `LSG_DEMO=1`; сбой живого API не включает DEMO.

## Известные границы

Исходные datagram остаются в памяти процесса агента, ограничены общим бюджетом 12 MiB, максимумом 32 dump capture и TTL 45 секунд. В конце снимка агент проверяет, что capture всех отправленных запросов ещё доступен и покрыт framing; при переполнении соответствующие статусы становятся `partial`. Их нельзя прочитать из REST API или отправить обратно в ядро. API response защищён лимитом IPC 256 KiB; превышение завершается ошибкой.

Поддержка индивидуальных NLA и enum зависит от Linux UAPI и версии ядра. Новые корректные поля сохраняются как opaque на raw capture; это не означает их семантическую интерпретацию. Нет multicast drift tracking, атомарного снимка нескольких семейств, управления, Apply, rollback или вычислителя RPDB. Эти функции не включены в TASK-003.2.

## Матрица локальной поддержки TASK-003.2

| Область | Источник/операция | Результат модели и UI | Проверка |
|---|---|---|---|
| IPv4/IPv6 links | `RTM_GETLINK` | link snapshot и references по ifindex | полный runtime dump до/после, regression TASK-003.1.1 |
| Routes/tables | `RTM_GETROUTE` | известные route types, custom table IDs, metrics, ECMP/multipath, opaque NLA | fixtures + 10/10 локальных runtime циклов + `ip -j route show table all` |
| Policy rules | `RTM_GETRULE` | исходный порядок, равные priority, selectors/actions | fixtures + IPv4/IPv6 counts сверены с `ip -j rule show` |
| ARP/NDP | `RTM_GETNEIGH` | family, address, optional link-layer address, state/flags, unresolved references | fixtures + 10/10 runtime циклов; oracle использует `ip -j -4 neigh show nud all` и `ip -j -6 neigh show nud all` |
| Nexthop objects | `RTM_GETNEXTHOP` | IDs, groups, paths и opaque fields | runtime dump завершён, в проверяемом namespace объектов не найдено; fixtures покрывают groups |
| Запись/применение | нет разрешённой операции | не реализовано | allowlist тесты подтверждают отсутствие исходящих `RTM_NEW*`/`RTM_DEL*` |

Runtime gate 2026-12-20: 10 последовательных циклов завершили по 9 запросов; каждый получил 26 datagram, 268 framed messages, 9 `NLMSG_DONE`, 0 decode/framing/kernel errors и полный raw capture. Typed record counts: 102 IPv4 + 76 IPv6 routes, 3 + 2 policy rules, 21 + 37 neighbours, 0 nexthops; unresolved references = 0. Domain/IPC/API counts совпали (246). Независимая сверка количества записей прошла в каждом цикле. `decode_success=267` при `messages_received=268`: один control frame `NLMSG_DONE` ограниченного nexthop parser учтён как DONE, а не как typed data record; decode errors равны нулю, все девять dump завершены.

Этот результат подтверждает только текущую непривилегированную среду разработки и её namespace. Синтетические скриншоты и полный список ограничений находятся в [TASK-003.2_IMPLEMENTATION_REPORT.md](TASK-003.2_IMPLEMENTATION_REPORT.md). Реальные значения интерфейсов, адресов, MAC и топологии в отчёт и изображения не включаются.
