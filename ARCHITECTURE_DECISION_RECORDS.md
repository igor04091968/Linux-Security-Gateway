# Архитектурные решения

Статус: решения и предложения TASK-000 / TASK-000.1. Этот журнал не разрешает реализацию или изменения production.

## ADR-001 · Standalone-приложение для Debian/Ubuntu

**Статус:** принято владельцем в ADDENDUM-001. **Дата решения:** 2026-12-19.

Поставлять нативное приложение для уже установленной Debian/Ubuntu в виде DEB-пакетов и управлять собственными службами через systemd. Не выпускать отдельную ОС, ISO, appliance, обязательные контейнеры и не требовать переустановки. Сервисы шлюза остаются независимыми опциональными модулями. Соблюдать пути и основные units, указанные владельцем в `STANDALONE_ARCHITECTURE.md`. Первый запуск только Discovery/Read-only. Запреты ADDENDUM-001 и явная передача владения обязательны.

## ADR-002 · Разделение непривилегированного API и агента

**Статус:** архитектурное предложение; принять вместе с архитектурным gate.

Axum работает без root и capabilities. Leptos/WASM UI отдаётся на заданном адресе/порту; существующий reverse proxy остаётся под управлением оператора. Отдельный локальный агент — единственный путь к привилегированным операциям и самостоятельно перепроверяет полномочия, scope, revision и schema. Он предоставляет типизированный Unix socket API, а не shell или произвольную запись файлов. Ownership для интерфейсов и служб по умолчанию read-only.

## ADR-003 · nftables-rs 0.6.3 остаётся условным кандидатом

**Статус:** `CONDITIONAL` по ADDENDUM-002; зависимость Cargo не утверждена.

Библиотека применяется только как типизированная проекция известного подмножества. Первичным представлением остаётся raw JSON, неизвестные объекты доступны для чтения, но редактирование запрещено. Обязательный путь: `Raw JSON Snapshot → Typed Projection → LSG Domain Model → Scoped ChangeSet → Validation → Apply → Verification`. Запрещены полная пересериализация ruleset и `flush ruleset`. Ограничение `u32` для счётчиков/handles нужно обойти raw-адаптером с `u64` либо оставлять соответствующие объекты read-only. См. `NFTABLES_LOSSLESS_MODEL.md`.

## ADR-004 · Не переносить PF в Netfilter синтаксически

**Статус:** архитектурное предложение; для каждой функции нужен Linux oracle.

Модель намерения компилируется в Linux-модель и операции nftables, rtnetlink, `tc`, XFRM или необязательного системного API. Совпадение названий не доказывает эквивалентность PF state, NAT reflection, ALTQ/Dummynet или CARP. Для каждой функции фиксируются пропуски, порядок, поведение IPv4/IPv6 и ownership. UI не показывает работающую функцию при отсутствии backend.

## ADR-005 · Документальный baseline pfSense CE

**Статус:** альтернативный baseline принят владельцем 2026-12-19; source identity CE 2.9.2 остаётся неподтверждённой.

Использовать официальную документацию/release notes, доступный публичный source baseline `9363ac5b8651a1c7a333180425ce7719070f95f9` (2.9.0-DEVELOPMENT), функциональный реестр и UI Page Matrix. Не называть этот commit исходниками CE 2.9.2. Функции, чья редакция или происхождение не подтверждены, сохраняют unresolved статус. Решение меняет reference acceptance, но не подтверждает source/binary identity.

## ADR-006 · Повторное использование UI-материалов pfSense

**Статус:** условно; перед копированием нужна проверка лицензии и товарных знаков для каждого файла.

Корневой source tree указывает Apache-2.0; `head.inc` и `pfSense.css` также содержат Apache-2.0 file headers. Отдельные файлы разметки, кода и CSS можно рассматривать для повторного использования после проверки их лицензии, сохранения notices и исключения Netgate/pfSense trademarks и сторонних материалов. Vendor-файлы, логотипы, иллюстрации и интерфейсы пакетов проверяются отдельно. По умолчанию Leptos UI реализует поведение и структуру независимо; визуальная близость не даёт права копировать все assets.

## ADR-007 · Для транзакций требуется независимый rollback watchdog

**Статус:** архитектурное предложение; контракт watchdog с systemd не решён.

Apply разрешён только после `Validate`, durable `Snapshot`, проверки актуальности/ownership и подтверждения, что watchdog вооружён. Он работает вне Web API и Apply worker, использует ограниченный inverse plan и подтверждает восстановление через readback и старый management path. Предпочтительный deployment contract — третий unit `lsg-watchdog.service`, запущенный отдельно от `lsg-agent.service` и `lsg-server.service`, с независимым restart/kill domain и собственным доступом только к журналу transaction/inverse plan. Владелец подтвердил имена двух исходных units, но не принимал watchdog unit; до реализации нужно отдельное решение по unit, hardening, directory ownership и startup/reboot recovery.

## ADR-008 · Чужая или конфликтующая конфигурация остаётся read-only

**Статус:** принято владельцем в ADDENDUM-001.

Установка, запуск и Discovery не меняют nftables, iptables, маршруты, адреса, forwarding, конфиги служб, порты 80/443, SSH и сетевые службы. Обнаруживать NetworkManager, systemd-networkd, Netplan, firewalld, UFW, container engines и других writers. Принятие и отказ от владения — отдельные явные операции с ограниченной областью. Если ownership или безопасный rollback не доказаны, запись запрещается.

## Решения, ожидающие владельца

1. До любой транзакционной сетевой операции утвердить systemd/process contract независимого watchdog в ADR-007.
2. Позже выбрать поддерживаемые Debian/Ubuntu/kernel/nftables pairs и пройти runtime matrix; это отдельный продуктовый gate.

## ADR-010 · Native Netlink first, offline-only в TASK-001

**Статус:** принято для архитектуры TASK-001; применение к ядру не разрешено этим этапом. Полное описание — [NATIVE_NETLINK_ADR.md](NATIVE_NETLINK_ADR.md).

Основной будущий backend — прямой Netlink через привилегированный агент. CLI wrappers не являются fallback. В TASK-001 `netlink-packet-netfilter 0.4.0` и `netlink-packet-core 0.9.0` задействованы только для offline decoding синтетических байтов в изолированном `lsg-netfilter`; пакеты MIT. Raw datagram и message frames хранятся независимо от typed projection. Неизвестные сообщения/атрибуты/выражения остаются opaque и read-only; ошибочный dump не считается пустой конфигурацией. Никакой typed re-serialization, socket, capability, live discovery, Apply, flush или rollback через raw dump в этой реализации нет.

На этапе TASK-001 `lsg-api`, `lsg-web` и `lsg-agent` не зависели от Netlink crate и не могли передать сырые сообщения в ядро. Для агента это ограничение заменено read-only adapter в ADR-013; API и WASM по-прежнему не имеют прямой Netlink-зависимости. Generation-safe batch, ACK/DONE/multicast для записей, watchdog и network-namespace испытания остаются вне scope.

## ADR-009 · Статус TASK-000 по утверждённому evidence baseline

**Статус:** принят владельцем 2026-12-19. TASK-000 gate закрыт как **PASS по изменённому критерию**. Документы подтверждают прослеживаемость 76 групп, 85 пунктов меню и 215 source routes. Из 76 групп 72 помечены CE Core candidates, две — package candidates, две — unresolved; ни одна не заявляется как доказанная точная копия CE 2.9.2. `nftables-rs 0.6.3` остаётся CONDITIONAL, а runtime tests — NOT TESTED. Такое ограничение является частью принятого scope, а не результатом успешного runtime испытания.

## ADR-011 · Security foundation TASK-002

**Статус:** принято для версии приложения `0.2.0`; подробности и ограничения записаны в [TASK-002_SECURITY_FOUNDATION_ADR.md](TASK-002_SECURITY_FOUNDATION_ADR.md).

Аутентификация, SQLite session store, Argon2id, CSRF, Host/Origin checks, серверный default-deny RBAC и audit log принадлежат backend. UI отображает результат серверных проверок, но не заменяет их. Первый SuperAdmin создаётся локально через `lsgctl`. Сетевые данные и изменяющие операции остаются отключены.

## ADR-012 · Непривилегированный IPC прототип TASK-002

**Статус:** принято как local prototype; production isolation не подтверждена. Формат описан в [IPC_PROTOCOL.md](IPC_PROTOCOL.md).

`lsg-api` вызывает `lsg-agent` через UDS с `SO_PEERCRED`, фиксированными типизированными JSON-командами, ограничением кадра и timeout. Оба процесса работают без root, capabilities и системного сетевого доступа. Запрещены произвольные команды, сырой Netlink и сетевые операции. Cross-UID эксплуатационная проверка и service accounts для systemd остаются открытыми.

## ADR-013 · Read-only discovery интерфейсов TASK-003.1

**Статус:** принято для локального непривилегированного прототипа. Дата: 2026-12-20.

Только `lsg-agent` использует `rtnetlink 0.24.0` и `netlink-packet-route 0.34.0` через `NETLINK_ROUTE`. Агент отправляет только `RTM_GETLINK` и `RTM_GETADDR`, а новые запросы доступны лишь с явным `--readonly-interface-discovery`. Axum вызывает фиксированные IPC enum операции после аутентификации и серверной проверки `network.interfaces.view`. Leptos/WASM не имеет зависимости Netlink. nftables, conntrack и изменяющие операции отсутствуют.

Снимок принимается только после корректного multipart `DONE`. Interrupted dump, Netlink error, overrun, timeout и отсутствие завершающего сообщения дают ошибку/повтор, не пустую конфигурацию. Повтор ограничен двумя попытками и двумя секундами на dump. API и агент требуют отдельного явного включения discovery. Неизвестные/unprojected NLA сохраняются как encoded hex; typed kind может содержать маску type bits, поэтому encoded bytes остаются первичным представлением. Отсутствующие значения остаются `None`.

Локальный runtime smoke от 2026-12-20 получил ответ семейства `NETLINK_ROUTE` и namespace identity, но snapshot имеет статус `partial`: список интерфейсов пуст, а часть адресов не соответствует объектам в link dump (`orphan_address_records`). Runtime-проверка не подтвердила отображение интерфейсов; acceptance TASK-003.1 остаётся PARTIAL до повторной проверки в среде с согласованными данными.

Сборка проверяет отсутствие Netlink crates в API/WASM и отсутствие Netfilter/CLI/write API в discovery. Для opaque NLA применяется малый encoder: стандартный emitter `netlink-packet-core 0.9.0` затирает `NLA_F_NET_BYTEORDER` при одновременных `NLA_F_NESTED` и `NLA_F_NET_BYTEORDER`. `encoded_hex` сохраняет оба флага и payload, но padding канонизируется нулями, поскольку typed parser его не сохраняет. Это не raw datagram и не round-trip для изменений.

Прототип не устанавливает межпользовательскую границу: API и агент пока запускаются под одним UID. Read-only runtime, проверки `MSG_TRUNC`/`ENOBUFS` для transport, уведомления о drift и производственное hardening фиксируются отдельно.

## ADR-014 · Raw-first NETLINK_ROUTE receive TASK-003.1.1

**Статус:** принят для локального read-only прототипа; owner acceptance ожидается. Дата: 2026-12-20.

Путь `rtnetlink 0.24.0` / `netlink-proto 0.14.1` удалён из production dependency graph агента. В source-level review `NetlinkCodec::decode` очистка невалидного framing возвращает `Ok(None)`, а deserialize error логируется и пропускается. Изолированная сборка baseline-коммита подтвердила результат: ноль link DTO, orphan addresses, 6 typed decode errors и 7 framing errors при успешном завершении старого collector. Конкретные raw-сообщения baseline не захватывались; поэтому их индивидуальные причины не реконструируются.

Новый адаптер читает полный datagram непосредственно через `netlink-sys`, сохраняет raw capture в ограниченной памяти до typed decode, проверяет отправителя/sequence/флаги/errors/DONE и отказывает на любом повреждении. Для typed projection повторно используются `netlink-packet-core 0.9.0` и `netlink-packet-route 0.34.0`. Публичные DTO и операции IPC остаются typed; IPC protocol version увеличена до 3 из-за diagnostics и orphan records.

Текущая runtime-сверка доказала десять последовательных полных read-only циклов на локальной среде и совпадение набора ifindex с sysfs. Это подтверждает данный стенд, не всякую версию ядра, namespace/sysfs mount или будущий dump под изменяющейся конфигурацией. Multi-subsystem атомарность, multicast drift detection, apply, watchdog rollback и management access остаются не реализованными.

## ADR-015 · Read-only routing и neighbour discovery TASK-003.2

**Статус:** принято для локального непривилегированного прототипа. Дата: 2026-12-20.

Routing, RPDB, ARP/NDP и nexthops добавляются в общий raw-first reader и типизированный IPC без отдельного receive stack. Agent выполняет только allowlist `RTM_GETLINK`, `RTM_GETADDR`, `RTM_GETROUTE`, `RTM_GETRULE`, `RTM_GETNEIGH`, `RTM_GETNEXTHOP`. Запросы используют `NLM_F_REQUEST | NLM_F_DUMP`, выполняются последовательно и завершаются до следующего. Источник в API по умолчанию отключён; авторизованные запросы проверяют `diagnostics.view` на сервере.

Original datagram захватывается агентом до typed decode в ограниченный in-memory store. Projection сохраняет неизвестные значения и ссылки как opaque/unresolved; raw bytes не передаются IPC/API и не воспроизводятся в ядре. `netlink-packet-route 0.34.0` не содержит typed `RTM_NEWNEXTHOP`, поэтому только для этого семейства используется ограниченный parser `nhmsg`/NHA поверх общего socket/framing слоя. Неподдерживаемое расширение обозначается явно, а не маскируется пустой коллекцией.

Routing tables, routes, RPDB, neighbours и nexthops поступают отдельными последовательными dump и не образуют атомарную транзакцию. Links перечитываются до и после; связи разрешаются по ifindex в текущем namespace, а изменившийся набор маркирует snapshot `stale`. Missing references остаются в DTO. Идентификатор протокола, имя интерфейса и наличие записи сами по себе не определяют владельца маршрута или фактический путь пакета.

Сбор ограничен по времени, размеру, частоте и числу одновременных запросов. Нет сетевых write operations, активных ARP/NDP probes, CLI fallback, произвольного Netlink proxy, multicast listeners, Apply, rollback или ownership transfer. Runtime gate требует десять последовательных локальных циклов и независимую read-only сверку; unit tests её не заменяют.

Локальная реализация прошла этот runtime gate 2026-12-20: 10/10 циклов согласованы с независимым oracle; подтверждены полный dump, отсутствие decode/unresolved ошибок и равенство domain/IPC/API записей. Это ограниченное подтверждение TASK-003.2 для текущего namespace, а не одобрение управления сетью или production deployment. Подробные счётчики и NOT TESTED границы записаны в `TASK-003.2_IMPLEMENTATION_REPORT.md`.

## ADR-016 · Native nftables discovery

**Статус:** принят как read-only прототип; полный FR-02 acceptance не пройден. Дата: 2026-12-20.

Для nftables используется direct `NETLINK_NETFILTER` через общий bounded raw-datagram transport агента. `lsg-netfilter` формирует только закрытый список `GET*` запросов; все `NEW*`, `DEL*`, transaction и arbitrary payload отсутствуют в builder. Tables, chains, rules, sets, set elements, objects и flowtables читаются последовательными dump-запросами. Запрос API не задаёт protocol family, namespace или Netlink type.

Raw datagram capture формируется до typed decode и живёт только в ограниченном in-memory store агента. IPC/API получают безопасную постраничную projection, а не исходные datagrams. Это сохраняет forensic bytes внутри агента, не объявляя повторную сериализацию typed DTO исходным представлением.

Неизвестные/повторяющиеся атрибуты сохраняют type IDs и порядок в projection, исходные значения/порядок/padding — в raw capture. Не полностью интерпретируемые выражения, counters, NAT, userdata, set element values, stateful objects и flowtable semantics обозначаются OPAQUE и дают PARTIAL. Запись невозможна через этот протокол.

До полного FR-02 acceptance необходимы fixtures и typed/opaque coverage для каждого выражения, независимая сверка полного snapshot с kernel-native oracle, runtime тесты на объявленной kernel matrix, проверка неизвестных nested NLA без потери, полная projection references/counters/NAT/flowtables и успешные браузерные проверки. Не заявлять PASS по текущему ограниченному набору.

## ADR-017 · Conntrack discovery shares the bounded Netfilter datagram reader

**Статус:** принято для read-only Release Program increment 0.3.3; фактическая privileged apply архитектура не затрагивается.

IPv4 и IPv6 conntrack запрашиваются двумя последовательными фиксированными `CT_GET` dump запросами по одному `NETLINK_NETFILTER` socket на dump. Запрос собирается из family и sequence внутри агента; API/IPC не передают message type, raw bytes, namespace или tuple filter. Используется существующий raw datagram transport и общий strict multipart/framing decoder с закрытым выбором subsystem. `NLMSG_DONE`, sender, sequence, interrupt, overrun, truncation, parse failure, timeout и byte/record caps проверяются до статуса Complete. Ошибка одной family сохраняет данные другой и даёт явно неполный статус.

Неизвестные CT attributes видны как opaque type IDs без raw values в DTO. Оригинальные и reply tuples остаются связанными в одной записи, сохраняя NAT association. Функция выключена по умолчанию отдельно в агенте и API, является read-only и не отправляет probes. Семантическое содержимое неизвестных атрибутов не интерпретируется. Любая будущая операция записи требует отдельного решения и отдельного gate.

## ADR-018 · Initial system monitoring reads bounded procfs counters

**Статус:** принят для partial FR-04 increment 0.3.4.

Initial resource metrics are read from four fixed procfs files (`/proc/stat`, `/proc/meminfo`, `/proc/loadavg`, `/proc/uptime`) using a per-file byte bound. Paths are constants; API clients cannot supply paths or commands. CPU is exposed as cumulative ticks because a single sample cannot reliably produce utilization. Missing/malformed fields stay absent and lower snapshot completeness. DEMO returns explicit synthetic values without opening procfs.

This decision does not imply network telemetry: link, route, firewall counter, conntrack-statistics, drift and periodic collectors are not implemented. Their state is visible as `not_implemented`; complete FR-04 acceptance remains open. API access requires an authenticated `diagnostics.view` session and audits only the operation outcome, never metric values.

## ADR-019 · Revision-checked candidate configuration store

**Статус:** принято для partial FR-05 implementation в 0.3.5; runtime ownership и apply не разрешены.

Configuration intent имеет строго типизированную versioned schema в `lsg-core`. Объекты охватывают ограниченные interface, address-group, route и stateless firewall-rule intents. Неизвестные поля и schema versions отклоняются; candidate ограничен 5,000 объектами и 1 MiB. Семантический digest нормализует порядок объектов и address-group entries. Validator проверяет идентификаторы, семейства адресов, references, route keys и явный порядок правил и возвращает детерминированный dependency order.

SQLite хранит drafts и schema-validation report. Draft создаётся только относительно текущей managed revision; до adoption running state остаётся `not_adopted` с `revision=null`. Создание draft или сохранение результата validation транзакционно фиксируется с audit event. API проверяет CSRF, серверный RBAC и дополнительную область типа объекта для FirewallAdmin/NetworkAdmin. Эта версия не применяет модели, не принимает ownership, не имеет running revision commit, device/kernel validator, backend plan, backup, watchdog или rollback. `schema_validated` означает только offline schema/reference checks и не является разрешением на Apply.

_Примечание: фактический scope ADR-019 зафиксирован на версии 0.3.5; desired revision lifecycle уточнён ADR-020._

## ADR-020 · Desired configuration revision chain

**Статус:** принято для локальной FR-05 модели версии 0.3.8; это решение не разрешает host Apply.

Наблюдаемая конфигурация хоста и желаемая модель LSG хранятся раздельно. `running_revision` остаётся nullable и не обновляется фиксацией drafts. Новая SQLite-цепочка `configuration_revisions` хранит неизменяемые schema-validated модели и ссылку на parent revision; `configuration_state.desired_revision` указывает на текущую желаемую ревизию. Candidate создаётся против текущей `desired_revision`, а не против `running_revision`.

Локальная фиксация требует одновременно `config.edit` и `config.confirm`, успешной schema/reference validation и optimistic compare-and-swap базовой ревизии. Revision insert, pointer update, candidate seal и audit event входят в одну SQLite transaction. Любая ошибка, включая неудачу аудита и конкурентное обновление базы, отменяет transaction. Успешно зафиксированный candidate неизменяем; повтор операции возвращает ту же revision. Diff строится от parent revision.

Этот переход меняет только модель и аудит базы LSG. Он не изменяет интерфейсы, адреса, маршруты, nftables, conntrack, службы, файлы хоста или network namespace; не запускает shell/Netlink и возвращает `apply_available=false`. Поэтому API явно обозначает состояние как `stored_desired_not_applied`, а observed host остаётся `not_adopted`. Полный ownership/conflict model, backend capability validation, резервирование, Apply, watchdog и rollback остаются отдельными FR-05–07 gates.
