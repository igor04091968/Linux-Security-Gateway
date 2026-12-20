# TASK-003.1.1 — исправление NETLINK_ROUTE discovery

Дата: 20 декабря 2026 года. Scope: локальная разработка, непривилегированное чтение текущего network namespace.

## Изменение пути

```text
Kernel
  → NETLINK_ROUTE socket через netlink-sys 0.9.0
  → bounded raw datagram capture агента
  → framing + sender/sequence/error/DONE проверки
  → NetlinkMessage<RouteNetlinkMessage>
  → domain projection
  → типизированный IPC v3
  → Axum authenticated API + NetworkView RBAC
  → Leptos/WASM
```

Удалены `rtnetlink 0.24.0` и его `netlink-proto 0.14.1` из runtime агента. Повторно используются закреплённые `netlink-packet-core 0.9.0` и `netlink-packet-route 0.34.0`. `cargo tree -p lsg-agent --edges normal` проверяется скриптом границ на отсутствие `rtnetlink`/`netlink-proto`; API/WASM не имеют netlink dependencies. Все crates, относящиеся к этому пути, используют разрешительные лицензии upstream; GPL-код не добавлялся.

Сокет выполняет только `RTM_GETLINK` и `RTM_GETADDR`, без filter family/interface type. Каждый запрос отправляется последовательно, получает отдельный socket/sequence и ограничен timeout; следующий запрос начинается только после успешного DONE. Нет CLI или fallback. Ожидается sender port kernel (`0`), каждый message sequence должен совпасть. Сообщение с неожиданным типом, неверным порядком DONE, sequence mismatch, interrupted dump, kernel error, decode error, overrun, MSG_TRUNC/переполнением размера/ENOBUFS делает весь dump неуспешным.

## Raw snapshot и typed projection

Оригинальные полученные datagram копируются в приватную bounded память до typed decode. Лимит: 4 MiB на capture, 12 MiB суммарно, максимум восемь captures, TTL 45 секунд; один datagram не более 1 MiB. В capture хранятся полные original bytes и упорядоченные byte ranges сообщений, включая присутствующую padding. Capture считается lossless только если последовательные ranges без разрывов покрывают datagram целиком.

Typed projection и domain DTO — отдельные объекты. Неизвестные типы NLA поддерживаются библиотечным `Other` там, где формат известен; непроецируемые атрибуты видны только как opaque DTO. Их hex-представление может канонизировать padding и поэтому не заменяет raw capture. Raw не сериализуется через IPC/API, не журналируется, не отправляется обратно в kernel и не используется для Apply/rollback.

## Согласованность links/addresses

Сначала целиком завершается link dump, затем address dump. По множеству link ifindex проверяется каждый address ifindex. При наличии orphan пара dump повторяется с ограничением в три пары всего. Если после повторов несогласованность остаётся, ответ сохраняет orphan records и имеет `state=partial`, `error=orphan_address_records`; значение не исчезает молча. Пустые links с непустыми addresses всегда partial. Пустой links/addresses набор допустим только когда оба независимых dump завершены и данные согласованы; runtime smoke дополнительно требует loopback/non-empty для этого acceptance.

Внешнее изменение после завершения одного dump и до второго может оставаться незаметным, если не создаёт orphan. Это свойство последовательного read-only snapshot; атомарность не заявляется. Multicast drift watcher, generation control, write transactions и rollback не реализованы.

## Диагностика и границы

В `NetworkSnapshot.diagnostics` передаются только счётчики: запросы, datagram/bytes, messages, NEWLINK/NEWADDR, decode успехи/ошибки, неизвестные атрибуты, фильтрация, domain/IPC/API records, orphan records, DONE/interrupted/truncated, sequence mismatch, kernel errors, bytes capture и число попыток согласованности. Идентификаторы интерфейсов, адреса, MAC, hostnames и содержимое пакетов в логах не появляются.

IPC protocol version повышена до 3 из-за изменений DTO. При выключенном source поведение прежнее — явный `source_disabled`; автоматического DEMO нет. Аутентификация/RBAC/audit выполняются в API до фиксированного IPC вызова. Ни Axum, ни WASM не открывает Netlink socket. Agent не должен быть root и отвергает наличие `CAP_NET_ADMIN`.

Никакие сетевые настройки, firewall, interfaces, routes, namespace, службы, SSH, proxy или system files не изменялись. Испытания `CAP_NET_ADMIN`, создания namespaces, write operations, live firewall/conntrack и recovery остаются запрещёнными/не выполненными в этом этапе.
