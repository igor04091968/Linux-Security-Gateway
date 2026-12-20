# ADR · Offline Netlink decoder for TASK-001

Дата: 19 декабря 2026 года. Статус: принят владельцем как ограничение TASK-001.

## Решение

Основное направление будущей интеграции — Native Netlink. В TASK-001 создаётся только автономный декодер тестовых байтов в `lsg-netfilter`; он не открывает сокеты, не читает состояние ядра и не выполняет Apply. `lsg-api`, `lsg-web` и каркас агента не зависят от Netlink crates.

Закреплённый декодер: `netlink-packet-netfilter = 0.4.0` и `netlink-packet-core = 0.9.0`, обе библиотеки MIT. Версии заданы точно и попали в `Cargo.lock`. Парсер релиза 0.4.0 типизирует `bitwise`, `cmp`, `immediate`, `lookup`, `meta`, `payload`; часть неизвестных атрибутов отображает в `DefaultNla`, а неизвестное имя выражения — в `Expressions::Other`. Это не заменяет raw snapshot и не доказывает семантическую полноту.

Каждая декодированная запись содержит исходный кадр и typed message как независимые поля; snapshot сохраняет всю исходную датаграмму и исходный порядок. Будущее enum-значение, неизвестное поле или непросмотренная область переводит объект в opaque/read-only. Ни один объект не разрешён к редактированию в TASK-001, в том числе полностью типизированное правило, потому что Apply отсутствует. Ошибка разбора всего датаграммного снимка возвращает ошибку, а не пустой набор правил.

Handle хранится как `u64`; JSON-идентификаторы, показанные интерфейсу, передаются десятичными строками. Наличие `ct` как отдельного будущего Netlink-адаптера не означает поддержку выражения `ct` внутри nftables rule.

## Ограничения релиза 0.4.0

- Raw bytes retained; typed serialization не используется для восстановления ruleset и не считается semantic round-trip.
- Новые family, message types, NLA и expression kinds могут быть частично сохранены типизированным crate, но их семантика не известна LSG. Такие объекты недоступны для изменений.
- Декодер проверяет длины Netlink message, границы датаграммы и выравнивание; он не является реализацией транспорта, multipart DONE/ACK, Extended ACK, sequence tracking или generation control.
- Датаграмма с `NLM_F_DUMP_INTR` помечается interrupted. Любая ошибка dump, truncation, `MSG_TRUNC` или `ENOBUFS` должна инвалидировать будущий snapshot и запускать полную resync.
- `GetGen` сам по себе не защищает запись. В релизе 0.4.0 штатный `ControlMessage::BatchBegin` не кодирует `NFNL_BATCH_GENID`; пока механизм поколения не реализован и не проверен, запись запрещена.
- В TASK-001 запрещены sockets и CAP_NET_ADMIN. Никаких вызовов nft CLI, iptables, ip, tc или wg нет.

## Контракт будущего Native Apply

Перед любым отдельным этапом управления требуются: generation до и после dump и generation в batch; разные sockets для multicast notifications и request/reply; проверка sender PID, socket sequence, ACK, Extended ACK и `NLMSG_DONE`; обработка kernel errors без слепого повторения записи при timeout; ограничение изменений явно принятыми под управление объектами. Нельзя выполнять глобальный flush или использовать raw dump как rollback. Независимый watchdog должен восстановить только LSG-owned inverse plan и независимо подтвердить management path. nftables, routes, links, VPN и services не имеют общей атомарности.

Технические операции на реальном ядре, namespaces/VM с `CAP_NET_ADMIN`, generation race, watchdog и восстановление доступа остаются за пределами TASK-001 и требуют отдельного разрешения.

## Дополнение TASK-003.1 · NETLINK_ROUTE interface discovery (историческое)

С версии `0.3.0` локальный `lsg-agent` имеет read-only адаптер `rtnetlink 0.24.0` / `netlink-packet-route 0.34.0`. Он формирует только `RouteNetlinkMessage::GetLink` и `GetAddress`; запросы интерфейса, адресов и статистики остаются типизированными IPC enum вариантами. Транспорт создаётся через `rtnetlink::new_connection_with_socket` с локальным Tokio adapter над `netlink-sys 0.9.0`: receive сначала проверяет полный размер datagram через `MSG_PEEK | MSG_TRUNC`, отклоняет размеры свыше 1 MiB, затем читает datagram целиком. Это исключает частичную передачу усечённого сообщения в decoder и ограничивает выделение памяти. `netlink-proto 0.14.1` коррелирует ответы по sequence number и peer port; сообщение с неверной последовательностью не попадает в request stream, и отсутствие `DONE` инвалидирует снимок. API/WASM не зависит от netlink crates. Запуск требует одновременно `--readonly-interface-discovery` агента и `LSG_LOCAL_DISCOVERY=1` в API, аутентифицированную сессию и `network.interfaces.view`. По умолчанию источник выключен.

Каждый multipart dump должен содержать успешный `NLMSG_DONE` и не иметь `NLM_F_DUMP_INTR`, Netlink error или overrun. Timeout — 2 секунды на dump, до двух попыток. Ошибка соединения, отсутствующий `DONE` или повреждённое сообщение не преобразуются в пустой список. API ограничивает тело запроса; агент ограничивает JSON frame ответа 256 KiB, а API повторно проверяет размер сериализованного network payload. Полный `AgentResponse` агента также должен укладываться в frame limit.

Typed projection отдаёт интерфейсы в устойчивом порядке по `ifindex`, сохраняет отсутствующие поля как `None`, статистику в `u64` и unknown/unprojected attributes как encoded NLA. Для этого релиза добавлен небольшой encoder заголовка: штатный emitter `netlink-packet-core 0.9.0` теряет `NLA_F_NET_BYTEORDER`, когда установлены оба NLA flag bits. `encoded_hex` сохраняет оба флага и payload; alignment padding нормализуется нулями, так как parser библиотеки его отбрасывает. Поле `kind` отдельно содержит номер типа после маскирования контрольных bits. Это read-only представление, не raw datagram и не round-trip для изменения конфигурации.

Реализация не читает namespace через CLI и не открывает NETLINK_NETFILTER/conntrack. `ENOBUFS` в netlink-proto становится Overrun либо завершает stream; dump без успешного `DONE` отбрасывается и допускается одна повторная попытка. Offline-тесты проверяют усечённое сообщение, missing `DONE` и отклонение datagram свыше лимита до выделения буфера. Реальные ошибки `MSG_TRUNC`/`ENOBUFS` и sequence desynchronization не инъецировались в runtime. 2026-12-20 локальный HTTP/UDS smoke получил ответ от `NETLINK_ROUTE`, namespace identity доступен, но snapshot обнаружил orphan address records и не получил ни одной записи интерфейса. Он корректно помечен `partial` с retryable причиной `orphan_address_records`; отображение реальных интерфейсов runtime не подтверждено. Два последовательных dump (links, затем addresses) не имеют единой поколения/атомарности; текущий snapshot подтверждает завершение обоих dump и выявляет несогласованность, но не отсутствие межdump drift. До реализации notifications и полной resync snapshot нельзя считать пригодным для конфигурационных транзакций. Write операции в адаптере отсутствуют.

## Дополнение TASK-003.1.1 · raw-first read-only discovery

**Статус:** исправление реализовано и прошло локальную runtime-проверку; принятие результата оставлено владельцу. Исторический TASK-003.1 остаётся `PARTIAL`; прежний отчёт не переписывался.

Библиотечный путь через `rtnetlink 0.24.0` / `netlink-proto 0.14.1` удалён из обычных зависимостей `lsg-agent`. Агент отправляет через `netlink-sys 0.9.0` только `RTM_GETLINK` и `RTM_GETADDR`, принимает полные datagram, проверяет kernel sender, sequence, framing, `NLM_F_DUMP_INTR`, `NLMSG_ERROR`, `NLMSG_DONE`, truncation и `ENOBUFS`, затем декодирует через `netlink-packet-core 0.9.0` / `netlink-packet-route 0.34.0`. Любой decode/framing failure делает dump ошибочным; пустой список не возвращается как успех. API и WASM не получают raw datagram и не имеют Netlink-зависимостей.

До typed decode оригинальный datagram копируется в приватный bounded in-memory capture агента: максимум 4 MiB на снимок, 12 MiB суммарно, восемь записей и TTL 45 секунд. Сообщения с исходными alignment bytes индексируются по диапазонам в исходном порядке. Успешный снимок помечается raw-lossless лишь если диапазоны всех сообщений полностью покрывают исходные datagram. Сами datagram остаются внутри процесса агента и никогда не сериализуются через IPC/API. Typed/Domain opaque NLA остаётся отдельной реконструированной проекцией и не называется оригинальным wire snapshot.

Dump links и addresses выполняются последовательно. После каждого набора проверяется соответствие `ifindex`; при orphans оба dump повторяются не более двух повторов согласованности после первой попытки. Остаточные orphan records сохраняются в ответе, а snapshot помечается `partial`; orphan не удаляется молча. Пустой link dump с адресами не может получить `complete`. Между последовательными dump всё ещё возможна гонка; три согласованные пары не дают атомарности ядра и не являются транзакционной гарантией.

`DiscoveryDiagnostics` переносит только обезличенные счётчики от transport до API. Нет логирования адресов, MAC, имён и raw bytes. IPC изменён до версии 3. К runtime reader не добавлены операции записи, namespace switching, NETLINK_NETFILTER, CLI fallback или автоматическое включение discovery.

Повторное чтение локально собранного baseline `f9a55dee9ae28a2f0be1be6360990bfd3782e5bc` воспроизвело прежние `interface_count=0` и `orphan_address_records`. Для диагностики в отдельной временной копии в исходник netlink-proto добавлялись только счётные маркеры без дампа содержимого; тот же baseline дал 6 typed decode errors и 7 framing errors, но всё же вернул успешный IPC ответ с пустыми links. Это подтверждает дефект границы decoder/stream: `netlink-proto` теряет сообщение при ошибке и не передаёт это как ошибку всего dump, а старый collector принимает последующий `DONE` и завершает пустой список. Сырые bytes baseline не существовали, поэтому точное содержимое повреждённых сообщений и причина их несоответствия схеме не установлены; утверждается подтверждённая первопричина silent loss, но не предполагаемый конкретный атрибут.

После замены на raw-first reader десять последовательных циклов в той же локальной среде завершились согласованными снимками; kernel/sysfs ifindex sets совпали, orphan отсутствовали, полный raw capture подтверждён. Подробные обезличенные значения и границы проверки находятся в `ROOT_CAUSE_ANALYSIS.md`, `NETLINK_LOSSLESS_TEST_REPORT.md` и `TASK-003.1.1_IMPLEMENTATION_REPORT.md`. Тесты с `CAP_NET_ADMIN`, namespaces, управлением сетью, firewall, watchdog и rollback не проводились.
