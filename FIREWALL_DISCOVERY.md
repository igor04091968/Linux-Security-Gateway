# Native nftables discovery

Статус: **PARTIAL implementation** в рамках LSG Release Program 1.0. Источник выключен по умолчанию. Этот этап не предоставляет write operations.

Версия 0.3.26 добавляет bounded projections для nftables `masq` и `redir`. Разные NLA layouts сверены с Linux v6.12 и локальным UAPI: BE32 flags могут отсутствовать, а протокольные регистры представлены только парой BE32 IDs. Порядок и исходные идентификаторы сохраняются; значения портов не выводятся из ID регистров. Неизвестные, повторяющиеся, malformed поля и неполная пара оставляют projection partial. См. [FR-02 masq/redir report](FR02_MASQ_REDIR_IMPLEMENTATION.md).

Версия 0.3.27 добавляет bounded `byteorder` projection. Поля сверены с Linux v6.12 `nft_byteorder.c` и `nf_tables_api.c`: dump обязателен для source/destination registers, operation, byte length и element size; поддерживаются `ntoh`/`hton`, size 2/4/8, длина 1–255 и register-window bounds. Kernel implementation принимает size 8, несмотря на более узкий комментарий UAPI; validation следует коду `nft_byteorder_init`. Register IDs не раскрывают и не преобразуют данные. См. [FR-02 byteorder report](FR02_BYTEORDER_IMPLEMENTATION.md).

Версия 0.3.28 добавляет bounded projection `payload` по Linux v6.12 UAPI и `nft_payload.c`. Требуются base, offset, length и ровно один register mode; transfer длиной 1–255 должен помещаться в register window. Неизвестные enum, дубликаты, невалидные регистры/диапазоны, конфликт режимов и неверные SCTP selectors оставляют expression OPAQUE/PARTIAL. Проектор сохраняет checksum metadata, но не читает packet bytes и не вычисляет поведение правила. Исходный NLA остаётся в raw snapshot агента. См. [FR-02 payload report](FR02_PAYLOAD_IMPLEMENTATION.md).

Версия 0.3.30 добавляет bounded `exthdr` projection по Linux v6.12 `nft_exthdr.c` и UAPI. Поддерживается структурное отображение IPv6 extension header, IPv4 option, TCP option read/set/strip, SCTP chunk и DCCP option. Проверяются порядок, дубликаты, обязательные поля, byte-order flags, operation/flag значения, поддерживаемые IPv4 option types и границы регистров. Для TCP strip принимается kernel dump с нулевыми common-полями без регистров. Неизвестные и malformed поля остаются `OPAQUE/PARTIAL`; содержимое пакета и поведение правила не интерпретируются. IPC v8 и общий raw-first transport не менялись. См. [FR-02 exthdr report](FR02_EXTHDR_IMPLEMENTATION.md).

Версия 0.3.31 добавляет bounded `rt` projection по Linux v6.12 `nft_rt.c` и UAPI. Проекция сохраняет `KEY` и `DREG`, распознаёт `classid`, `nexthop4`, `nexthop6`, `tcpmss` и `xfrm`, а размер результата каждого key используется для проверки register window. Значения регистров и фактический маршрут не вычисляются. Неизвестные enum/NLA, дубликаты, неверная ширина и byte order, отсутствующие поля и выход за register window оставляют expression `OPAQUE/PARTIAL`. IPC v8 и общий raw-first transport не менялись. См. [FR-02 rt report](FR02_RT_IMPLEMENTATION.md).

Версия 0.3.40 добавляет strict structural projection nftables `notrack`. В Linux v6.12 `nft_notrack_ops` имеет размер данных ноль; успешной проекцией считается только пустой список expression attributes. Неожиданные поля остаются opaque, а неизвестное выражение без полей не считается complete. См. [FR-02 notrack report](FR02_NOTRACK_IMPLEMENTATION.md).

## Путь данных

```text
Linux NETLINK_NETFILTER
  → shared bounded raw-datagram transport
  → lsg-agent (explicit read-only capability)
  → typed IPC v8
  → authenticated Axum API with server-side pagination
  → Leptos Firewall / Read-only Discovery
```

В агенте доступны только фиксированные dump-запросы `NFT_MSG_GETTABLE`, `GETCHAIN`, `GETRULE`, `GETSET`, scoped `GETSETELEM`, `GETOBJ` и `GETFLOWTABLE`. Каждый запрос отправляется с `NLM_F_REQUEST | NLM_F_DUMP`; `GETSETELEM` строится только из имен таблицы и set, уже полученных от ядра. Нет команды, которая принимает произвольный Netlink message, семейство, namespace, path или системную команду.

## Целостность чтения

Общий транспорт `lsg-agent::netlink_transport` проверяет полный datagram до decoder и ограничивает каждый datagram одним MiB. Netfilter framing проверяет длины/alignment, sequence, multipart flag, `NLM_F_DUMP_INTR`, `NLMSG_ERROR`, `NLMSG_DONE` с кодом статуса и `NLMSG_OVERRUN`. Timeout одного dump ограничен 700 ms; число set-element dumps — десять; API ограничивает snapshot 500 records и HTTP page размером до 100 records. Общий IPC frame limit остаётся 256 KiB. Ошибка, overflow, неподдержанный ответ или пропущенная projection дают PARTIAL/error.

Raw datagram сохраняется до typed decode в агентской памяти, максимум 4 MiB на snapshot и 16 MiB суммарно, с TTL 60 секунд. Оригинальные байты, padding и порядок datagram не реконструируются из typed объектов. Raw данные не попадают в logs, IPC или API и не могут быть повторно отправлены ядру.

## Доступная projection

API/UI получают kind, family, таблицу/цепочку/имя, decimal handle, список expression names, порядковые attribute type IDs и `opaque` marker. Для `bitwise`, `cmp`, `immediate`, `lookup`, `meta` и `payload` передаётся ограниченная typed-проекция известных полей. Порядок и повторяющиеся поля сохраняются; значения неизвестных NLA не публикуются. На expression приходится максимум 32 поля, на rule — 16 expressions, на dump — 128 projected fields; обрезка помечает record/snapshot как PARTIAL. Opaque значения и точные expression trees остаются в raw capture агента.

Версия 0.3.9 добавила типизированные bounded поля set/map metadata и contents: flags, key/data type и длину, policy, set ID, timeout/GC interval, element count, ordered key/data bytes в hex, verdict code/chain/chain ID, timeout/expiration и object reference. Числа шириной u64 передаются строками. Для одного элемента показывается максимум 32 байта каждого value; максимум 64 элемента на record и 256 на snapshot. Значения остаются байтами в hex и не переименовываются в IP/CIDR без надёжной схемы типа.

Версия 0.3.10 проецирует поддержанный вложенный `NFTA_DATA_VALUE` из `KEY_END` в отдельные bounded `key_end_hex` и `key_end_len_bytes` поля. UI показывает закрытый диапазон как `start..=end`. Версия 0.3.11 добавляет только структурное декодирование nftables `nat` (тип SNAT/DNAT, family, регистры и flags) и `counter` (64-bit bytes/packets). Значения регистров не вычисляются как packet addresses, а поля counters остаются отсутствующими, если их не прислал kernel. Неизвестные типы вложенных NLA, повторы, несоответствующие flags и malformed widths остаются OPAQUE/PARTIAL. Эти поля не обеспечивают полного анализа register flow, NAT mapping, counter objects, rule verdicts или flowtable associations.

Версия 0.3.12 дополняет `immediate` expressions распознанными nftables verdict codes (включая ACCEPT/DROP и внутренние continue/break/jump/goto/return) и chain name/ID references. Порядок атрибутов сохранён; отсутствующий target у jump/goto, повторные, неизвестные и неподдерживаемые значения оставляют выражение OPAQUE. Это структурная запись действий, а не интерпретатор control-flow: все rule records остаются READ ONLY/OPAQUE на уровне полного правила.

Версия 0.3.13 декодирует поддержанные flowtable атрибуты: table/name/handle, hook number/priority, упорядоченный список hook devices, reference count и flags hardware offload/flow counters. Вложенные NLA ограничены 8 KiB и 32 устройствами; некорректные длины, строки, дубли, неизвестные атрибуты/flags и переполнение помечают запись PARTIAL.

Версия 0.3.14 добавляет bounded projection для nftables chains: hook family/номер/название, signed priority, devices, chain type, policy, flags и парные 64-bit byte/packet counters. Сохраняются source order и исходные kernel identifiers; unknown hooks/policies, повторные или malformed поля, неизвестные chain attributes и превышение лимитов делают запись PARTIAL. IPC остаётся v8, raw datagrams не передаются в API.

Версия 0.3.15 исправляет декодирование network-byte-order u32/u64 для flowtable и object attributes. Ранее отсутствие `NLA_F_NET_BYTEORDER` приводило к чтению этих полей в native endian, хотя соответствующие nftables wire scalars кодируются в big endian. Projection standalone `counter` objects теперь сохраняет table/name, type, handle, reference count и упорядоченные 64-bit byte/packet counters. Известные не-counter object types обозначаются по имени, но остаются OPAQUE/PARTIAL. Неизвестные, повторные, malformed и oversized attributes также делают snapshot неполным. Значения user data не публикуются; вложенная counter data ограничена 8 KiB и 32 атрибутами, имена/поля — 64 символами. IPC остаётся v8.

Версия 0.3.16 добавляет ограниченную проекцию standalone nftables `quota` и `limit` objects через существующий generic attributes DTO. Для quota доступны 64-bit значения лимита и уже потреблённого объёма, а также флаги inversion/depleted. Для limit доступны 64-bit rate/unit, 32-bit burst/type/flags и inversion. Ширины и big-endian кодирование сверены с Linux v6.12 `net/netfilter/nft_quota.c` и `nft_limit.c`. Комментарий локального UAPI header указывает для `NFTA_QUOTA_BYTES` NLA_U16, но upstream kernel policy и код чтения/записи используют NLA_U64; реализация следует фактическому kernel wire codec. Неизвестные enum/flag bits, повторы, malformed поля, отсутствующие обязательные значения и превышение лимитов остаются OPAQUE/PARTIAL. IPC остаётся v8; raw values не передаются в API.

Версия 0.3.17 добавляет standalone `connlimit` object. Kernel v6.12 `nft_connlimit.c` подтверждает обязательный `NFTA_CONNLIMIT_COUNT` как network-order u32 и optional `NFTA_CONNLIMIT_FLAGS`, где поддержан только `NFT_CONNLIMIT_F_INV`. Открытая версия флагов остаётся отсутствующей в typed projection, а kernel default не представляется как прочитанное значение. Поле `connlimit_limit` показывает настроенный предел одновременных подключений, а не количество текущих соединений. Неизвестные атрибуты и flags, отсутствие обязательного count, неверная ширина/byte-order flag, дубликаты и malformed nested data помечаются OPAQUE/PARTIAL. IPC и общий raw-first transport не менялись.

Версия 0.3.18 добавляет bounded projection standalone `ct_helper` objects. Kernel v6.12 `nft_ct.c` и UAPI задают обязательные helper name (NLA_STRING) и L4 protocol (NLA_U8), optional L3 protocol (network-order NLA_U16); dump path возвращает все три поля. Проекция сохраняет имя и числовой/известный протокол в ограниченных строковых полях. Если optional L3 attribute отсутствует, он не реконструируется из object family. Неизвестные L3 enum values, дубликаты, malformed строки/ширины, некорректный byte-order marker, отсутствующие обязательные поля и неизвестные NLA остаются OPAQUE/PARTIAL.

Версия 0.3.19 добавляет ограниченную projection expression `reject`. Linux v6.12 `nft_reject.c` определяет BE32 `NFTA_REJECT_TYPE` и U8 `NFTA_REJECT_ICMP_CODE`; decoder требует `NLA_F_NET_BYTEORDER` для type и запрещает неожиданные flags. Типы `icmp_unreachable`, `tcp_reset` и `icmpx_unreachable` различаются явно; ICMP code сохраняется числом, поскольку его смысл зависит от reject type и family. Для ICMP/ICMPX code обязателен, для TCP RST должен отсутствовать. Дубликаты, неизвестные type/attributes, неверная ширина/byte-order marker, пропущенный обязательный code или неожиданный TCP code сохраняют expression в OPAQUE/PARTIAL. Сверка wire layout: [`nft_reject.c` v6.12](https://kernel.googlesource.com/pub/scm/linux/kernel/git/torvalds/linux/+/refs/tags/v6.12/net/netfilter/nft_reject.c) и UAPI `nf_tables.h`. Это не интерпретирует packet family, ICMP mapping или rule control flow.

Версия 0.3.20 добавляет ограниченную projection expression `log` для двух kernel modes: обычного LOG с уровнем/флагами и NFLOG с group/snaplen/queue threshold. Linux v6.12 [`nft_log.c`](https://github.com/torvalds/linux/blob/v6.12/net/netfilter/nft_log.c) подтверждает network byte order для числовых полей и взаимные ограничения mode attributes; UAPI задаёт уровни 0–8 и `NF_LOG_MASK=0x2f`. Prefix ограничен 128 байтами включая NUL, требует корректного UTF-8, завершающего NUL и отсутствия control characters. Дубликаты, неизвестные поля, неподдерживаемые flags, неверный byte order/width, malformed prefix и конфликты LOG/NFLOG остаются OPAQUE/PARTIAL. Отсутствующие поля не дополняются вычисленными defaults. Raw frame при этом сохраняется без изменений; интерфейс показывает только синтетические fixtures. IPC v8 не менялся.

Версия 0.3.21 добавляет ограниченную projection expression `queue` по Linux v6.12 [`nft_queue.c`](https://github.com/torvalds/linux/blob/v6.12/net/netfilter/nft_queue.c), UAPI и `nft_dump_register()` из `nf_tables_api.c`. Постоянная конфигурация очереди содержит BE16 number/total/flags; total должен быть не меньше 1, а верхний номер диапазона не превышает `u16::MAX`. Альтернативная конфигурация содержит BE32 register ID и BE16 flags; CPU fanout для register-based queue не разрешён ядром. Поддержаны только flags `BYPASS` и `CPU_FANOUT`, unknown bits и enum/register values сохраняют OPAQUE/PARTIAL. Дубликаты, неправильный byte order/width, несовместимое сочетание двух modes, пропущенные dump fields и переполнение range не принимаются как полная projection. Декодер не исполняет очередь, не оценивает наличие NFQUEUE consumer и не моделирует verdict/bypass flow.

Версия 0.3.22 добавляет bounded projection nftables `ct` expressions. Разбор сверялся с Linux v6.12 `net/netfilter/nft_ct.c`, `nf_tables.h` и `nft_dump_register()`: key и register IDs кодируются BE32, direction — U8. Проекция проверяет getter/setter register mode, поддерживаемые key IDs, обязательность и допустимость direction для выбранного key, а `eventmask` принимает только setter mode. Неизвестные/повторные атрибуты и enum values, неверные widths/byte-order flags, отсутствующие обязательные selectors и несовместимые комбинации остаются OPAQUE/PARTIAL. Это структурное описание одной expression: L3/L4 register contents, conntrack state transition и полный rule dataflow не вычисляются. IPC v8 и общий raw-first transport не менялись.

Версия 0.3.23 проецирует nftables `objref` expression в двух формах из Linux v6.12 [`nft_objref.c`](https://github.com/torvalds/linux/blob/v6.12/net/netfilter/nft_objref.c): immediate reference содержит BE32 object type и имя; object-map reference содержит BE32 source register и имя set. Известные типы берутся из UAPI, неизвестный type остаётся числовым и помечает projection неполной. Проверяются парность атрибутов, взаимоисключение форм, строки, порядок, дубликаты и flags; `SET_ID` остаётся OPAQUE, так как dump path передаёт имя set, а ID используется как transaction selector. Для object-map не выводится тип объекта из отсутствующего map content. Отображение ссылки не раскрывает содержимое объекта и не исполняет register lookup. IPC v8 и raw-first transport не менялись.

Версия 0.3.24 добавляет bounded projection nftables `fib` expression по Linux v6.12 `net/netfilter/nft_fib.c`, UAPI и `nft_dump_register()`. Destination register, result и flags читаются как BE32 с обязательным `NLA_F_NET_BYTEORDER`; известные result IDs 1–3 и flag bits именуются. Проверяются обязательные поля, дубли, ширина, byte-order marker, register/result values, неизвестные bits и допустимые сочетания flags. Неизвестные NLA остаются opaque и делают projection неполной. Новый typed variant enum также даёт PARTIAL до явной реализации декодера. Это не вычисляет FIB lookup или фактический путь пакета. IPC v8, read-only request allowlist и общий raw-first transport не менялись; см. [FR-02 fib report](FR02_FIB_IMPLEMENTATION.md).

Версия 0.3.25 добавляет bounded projection expressions `limit` и `quota`, сверенную с Linux v6.12 `nft_limit.c`, `nft_quota.c` и UAPI. `limit` сохраняет rate/unit (BE64), burst/type/flags (BE32), packet/byte mode и inversion; rate=0, overflow unit conversion, неизвестные enums/flags и malformed fields остаются PARTIAL. Kernel padding attributes сохраняются в source order и могут повторяться. `quota` сохраняет configured bytes, consumed bytes и inversion/depleted flags; проверяются signed-64 quota ceiling и consumed≤quota. Runtime depleted state отображается как прочитанный флаг и не меняется. Неизвестные NLA, неверный byte order/width, дубли или отсутствующие dump fields остаются opaque/partial. IPC v8 и общий raw-first transport не менялись; см. [FR-02 limit/quota report](FR02_LIMIT_QUOTA_IMPLEMENTATION.md).

Повторяющиеся атрибуты и элементы сохраняют исходный порядок. Дубли, неизвестные NLA, userdata, вложенные descriptions/expressions, неподдержанные `KEY_END`, неизвестные flags, oversized values и превышение лимита помечают запись/подсистему PARTIAL/OPAQUE. Исходные datagrams остаются только в агентском capture; API получает ограниченную typed projection. Вердикт-коды и ссылки verdict-map сохраняются в пределах типов decoder, но фактический поток правил/цепочек и полная NAT/verdict семантика не вычисляются.

Полное семантическое представление выражений, NAT, verdict graph, counters и stateful objects всё ещё отсутствует. Эти конструкции обозначаются OPAQUE; subsystem и общий snapshot получают PARTIAL. Отображение kind `set_or_map`/`map` остаётся классификацией по доступным SET attributes и не заменяет полный map semantics.

Версия 0.3.31 добавляет ограниченную структурную проекцию nftables `rt` для Linux v6.12 keys `classid`, `nexthop4`, `nexthop6`, `tcpmss` и `xfrm`. Проверяются BE32 `KEY`/`DREG`, дубликаты, обязательность полей, неизвестные NLA и длина результата относительно register window. Содержимое регистров и фактический маршрут не вычисляются. Fixtures, browser tests и CI прошли; локальные live reads и native oracle вернули `PermissionDenied`, поэтому runtime projection не подтверждена. См. [FR-02 rt report](FR02_RT_IMPLEMENTATION.md).

Версия 0.3.32 добавляет ограниченную структурную проекцию `numgen` по Linux v6.12 `nft_numgen.c` и UAPI. Отображаются режим `incremental`/`random`, destination register, modulus и offset; проверяются BE32 encoding, полный набор dump-полей, допустимый register, modulus > 0 и отсутствие переполнения `offset + modulus - 1`. Значения генератора и семантика правила не вычисляются. Подробности: [FR-02 numgen report](FR02_NUMGEN_IMPLEMENTATION.md).

Версия 0.3.33 добавляет bounded structural projection nftables `hash` для Jenkins и symmetric modes по Linux v6.12 `nft_hash.c` и UAPI. Jenkins требует source register и data length, допускает отсутствующий autogen seed и нулевой offset; symmetric mode не принимает Jenkins-only поля. Проверяются mode-dependent атрибуты, register windows, размеры, modulus и переполнение. Хэширование или обработка packet data не выполняется. См. [FR-02 hash report](FR02_HASH_IMPLEMENTATION.md).

Версия 0.3.34 добавляет bounded structural projection nftables `synproxy` по Linux v6.12: BE16 MSS, U8 window scale и BE32 flags. Все dump-поля обязательны; unknown bits за пределами `MSS`, `WSCALE`, `SACK_PERM` и `TIMESTAMP` оставляют projection неполной. Данные описывают параметры ruleset, не runtime обработку пакетов. См. [FR-02 synproxy report](FR02_SYNPROXY_IMPLEMENTATION.md).

Версия 0.3.35 добавляет bounded structural projection `tproxy` по Linux v6.12. Target family и optional address/port register IDs читаются как BE32; поддерживаются `unspec`, IPv4 и IPv6. Проверяются обязательная комбинация family/registers, запрет address register для `unspec` и 4/16/2-byte register windows. Значения registers, enclosing rule family и hook semantics не вычисляются. См. [FR-02 tproxy report](FR02_TPROXY_IMPLEMENTATION.md).

Версия 0.3.36 добавляет bounded projection nftables `socket` по Linux v6.12 для `transparent`, `mark`, `wildcard` и `cgroupv2`. KEY, DREG и cgroupv2 LEVEL проверяются как BE32; размеры register окна составляют 1/4/1/8 байт соответственно, `LEVEL` обязателен только для cgroupv2 и ограничен 255. Значение socket и ограничения enclosing chain не оцениваются. См. [FR-02 socket report](FR02_SOCKET_IMPLEMENTATION.md).

Версия 0.3.37 добавляет bounded structural projection nftables `dup` для source-register адреса и устройства. Атрибуты BE32, register windows, дубликаты и неизвестные поля проверяются, а сырые сведения остаются в agent-local capture. Доступ к значениям регистров, проверка family/hook контекста и фактическое исполнение правила не входят в projection. См. [FR-02 dup report](FR02_DUP_IMPLEMENTATION.md).

Версия 0.3.38 добавляет bounded projection nftables `fwd` для device-only forwarding и IPv4/IPv6 neighbor forwarding. Для neighbor mode обязательны device/address registers и поддерживаемый NFPROTO; BE32 encoding и register windows валидируются. Family/hook context и packet behavior не вычисляются. См. [FR-02 fwd report](FR02_FWD_IMPLEMENTATION.md).

## Включение для локальной разработки

```sh
lsg-agent --listen "$RUNTIME_DIR/agent.sock" \
  --readonly-netfilter-discovery
```

В другом процессе:

```sh
LSG_LOCAL_NETFILTER_DISCOVERY=1 \
LSG_IPC_SOCKET="$RUNTIME_DIR/agent.sock" \
./scripts/run-local.sh
```

Агент отказывается работать как root и с `CAP_NET_ADMIN`. API имеет дополнительный semaphore и частотный лимит; агент применяет собственный concurrency/rate gate. Discovery читает только namespace процесса агента. Ошибка permission не вызывает повышение полномочий или DEMO fallback.

## Проверки и пределы

`lsg-netfilter` имеет allowlist encoder и fixture decoder tests для known/unknown/truncated messages; `lsg-agent` имеет tests raw retention, memory bound и explicit feature disable; API tests требуют авторизацию, валидируют pagination и проверяют disabled state; browser smoke проверяет desktop/mobile страницу с отключённым источником и live UI route в локальном browser harness.

Пока не подтверждено независимым oracle: семантическое равенство всего kernel ruleset для nft CLI JSON, raw capture losslessness полного успешного runtime dump, каждый тип выражения, counters/NAT/flowtable/set map semantics и поддержка разных kernel versions. Эти условия остаются NOT TESTED; Release Program остаётся PARTIAL.
