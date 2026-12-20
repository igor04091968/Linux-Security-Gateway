# Native nftables discovery

Статус: **PARTIAL implementation** в рамках LSG Release Program 1.0. Источник выключен по умолчанию. Этот этап не предоставляет write operations.

## Путь данных

```text
Linux NETLINK_NETFILTER
  → shared bounded raw-datagram transport
  → lsg-agent (explicit read-only capability)
  → typed IPC v7
  → authenticated Axum API with server-side pagination
  → Leptos Firewall / Read-only Discovery
```

В агенте доступны только фиксированные dump-запросы `NFT_MSG_GETTABLE`, `GETCHAIN`, `GETRULE`, `GETSET`, scoped `GETSETELEM`, `GETOBJ` и `GETFLOWTABLE`. Каждый запрос отправляется с `NLM_F_REQUEST | NLM_F_DUMP`; `GETSETELEM` строится только из имен таблицы и set, уже полученных от ядра. Нет команды, которая принимает произвольный Netlink message, семейство, namespace, path или системную команду.

## Целостность чтения

Общий транспорт `lsg-agent::netlink_transport` проверяет полный datagram до decoder и ограничивает каждый datagram одним MiB. Netfilter framing проверяет длины/alignment, sequence, multipart flag, `NLM_F_DUMP_INTR`, `NLMSG_ERROR`, `NLMSG_DONE` с кодом статуса и `NLMSG_OVERRUN`. Timeout одного dump ограничен 700 ms; число set-element dumps — десять; API ограничивает snapshot 500 records и HTTP page размером до 100 records. Общий IPC frame limit остаётся 256 KiB. Ошибка, overflow, неподдержанный ответ или пропущенная projection дают PARTIAL/error.

Raw datagram сохраняется до typed decode в агентской памяти, максимум 4 MiB на snapshot и 16 MiB суммарно, с TTL 60 секунд. Оригинальные байты, padding и порядок datagram не реконструируются из typed объектов. Raw данные не попадают в logs, IPC или API и не могут быть повторно отправлены ядру.

## Доступная projection

API/UI получают kind, family, таблицу/цепочку/имя, decimal handle, список expression names, порядковые attribute type IDs и `opaque` marker. Для `bitwise`, `cmp`, `immediate`, `lookup`, `meta` и `payload` передаётся ограниченная typed-проекция известных полей. Порядок и повторяющиеся поля сохраняются; значения неизвестных NLA не публикуются. На expression приходится максимум 32 поля, на rule — 16 expressions, на dump — 128 projected fields; обрезка помечает record/snapshot как PARTIAL. Opaque значения и точные expression trees остаются в raw capture агента.

Текущая версия не строит полное семантическое представление expression values, NAT, verdict graph, counters, sets/maps contents, userdata, stateful objects или flowtable device associations. Эти records обозначаются OPAQUE; subsystem и общий snapshot получают PARTIAL. Отображение kind `set_or_map`/`map` является классификацией по доступным SET attributes и не заменяет полный map semantics.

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
