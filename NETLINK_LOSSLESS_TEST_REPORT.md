# TASK-003.1.1 — тесты и raw snapshot

Дата: 20 декабря 2026 года. Выполнены offline synthetic tests и непривилегированные локальные read-only циклы.

## Тестовая матрица

| Случай | Проверка | Результат |
|---|---|---|
| Несколько сообщений в одном datagram | Два `NEWLINK` до `DONE`, порядок сохранён | PASS |
| Несколько datagram одного dump | Данные первого datagram плюс DONE из следующего | PASS |
| Повтор атрибутов | Два однотипных `IFLA_IFNAME` не схлопываются в raw/typed sequence | PASS |
| Padding | Nonzero trailing padding остаётся в original bytes; типизированный parser не выдается за raw round-trip | PASS |
| Unknown nested `IFLA_INFO_DATA` | Неизвестное вложенное содержимое `InfoData::Other` остаётся доступно typed projection | PASS |
| Повреждённое сообщение | Truncated header/frame возвращает `Decode`, panic отсутствует | PASS |
| Sequence mismatch | Декодер возвращает явную ошибку | PASS |
| `NLM_F_DUMP_INTR` | Аккумулятор отвергает весь dump | PASS |
| Нет `NLMSG_DONE` | Завершение аккумулятора даёт `Incomplete`, включая пустой вектор | PASS |
| `NLMSG_DONE` с ошибкой | Kernel error виден и snapshot не завершается | PASS |
| Счётчики > 2^32 | Существующие fixture tests сохраняют Stats64 точные u64 значения | PASS |
| IPv4/IPv6 и несколько адресов | Existing synthetic domain fixtures | PASS |
| Empty links + addresses | Snapshot `partial`, orphan record сохраняется с ifindex | PASS |
| Исчезнувший link между dump | Та же проверка orphan и bounded retry path; live race не индуцировалась | Offline PASS; race NOT TESTED |
| Память capture | Ограничения размера, TTL и bytes/ranges coverage проверяются в unit tests | PASS |
| Ошибка агента / permission | Существующие IPC/API тесты; permission сохраняется как structured failure | PASS |

Agent crate: 21 unit tests + 1 UDS integration test. Полный workspace test totals: 67 test cases, без browser suite.

## Модель raw capture

Оригинальный входящий datagram сохраняется до вызова `NetlinkMessage::deserialize`. `RawDatagram.bytes` остаётся полной копией; диапазоны framing указывают на заголовок, payload и выравнивание каждого сообщения. Raw test проверяет byte equality capture/datagram, покрытие всех bytes ranges, порядок сообщений, duplicate NLA и ненулевой padding. Capture с пропуском диапазона или превышением лимита не помечается lossless. Данные доступны только приватному коду агента, имеют верхнюю границу памяти и TTL.

Этот тест доказывает сохранение исходного datagram в памяти процесса и точность диапазонов. Он **не** доказывает round-trip typed structure, сохранение raw до API или допустимость перепосылки. Raw snapshot в ядро не отправляется.

## Runtime

Baseline `0.3.0` был собран из локального Git commit; диагностическая копия `netlink-proto` печатала только тип ошибки без raw content. Один UDS read-only запрос повторил `interface_count=0` и `orphan_address_records`, одновременно 6 typed decode errors и 7 framing errors.

Исправленный `0.3.1` проверен 10 последовательными циклами через Agent → UDS v3 → API → authenticated HTTP. Каждый цикл сравнивался с `/sys/class/net` только по множеству ifindex; значения не выводились. Все 10 циклов имели Complete state, loopback присутствовал, интерфейсы не были пусты, orphan = 0, sysfs ifindex set совпал, raw capture complete, domain/IPC/API counts согласованы.

Ни один runtime тест не использовал root, sudo, CAP_NET_ADMIN, network namespace, write request, nftables, conntrack, маршруты или системные команды. Это подтверждение одной локальной среды и её sysfs view; оно не распространяется на другие ядра/сборки и не индуцирует race/ENOBUFS/MSG_TRUNC.

См. [`TASK-003.1.1_IMPLEMENTATION_REPORT.md`](TASK-003.1.1_IMPLEMENTATION_REPORT.md) для итоговых runtime counter values, CI, audit и screenshot evidence.
