# Conntrack Discovery — FR-03 implementation increment

Статус: **PARTIAL**. Read-only IPv4/IPv6 inventory реализован локально, но kernel runtime permission и межъядерная совместимость ещё не подтверждены.

## Путь данных

```text
Linux NETLINK_NETFILTER / CT_GET dump
  → shared bounded raw datagram transport
  → lsg-agent (explicit conntrack read-only capability)
  → typed IPC v8
  → authenticated Axum API /network/conntrack
  → Leptos Diagnostics / Conntrack
```

Агент отправляет по одному запросу `CT_GET` для IPv4 и IPv6. Запросы последовательные и фиксированы кодом: пользователь не может передать произвольное семейство, сообщение, tuple, namespace, файл или команду. Источник выключен по умолчанию и требует одновременного opt-in агента/API. Нет CLI parsing, probe или записи conntrack.

## Модель и проверки целостности

DTO сохраняет original и reply tuple в одной записи, family, L4 protocol/number, TCP state (unknown numeric state остаётся явным), status bits/flags, timeout, mark, zone, conntrack ID и unknown attribute type IDs. Различия original/reply остаются видимым NAT association. Отсутствующие поля остаются `null`; значения не подставляются.

Каждый dump проверяет kernel sender, sequence, data framing, `NLM_F_MULTI`, `NLM_F_DUMP_INTR`, `NLMSG_ERROR`, `NLMSG_DONE` status, `NLMSG_OVERRUN`, transport truncation, decode и projection. Размер одного family dump ограничен 8 MiB; число записей snapshot — 500; ожидание — 4 секунды. Статусы IPv4/IPv6 не скрывают отказ соседней family. Record/byte limit, permission, unsupported, malformed, timeout и наличие opaque attributes не представлены как пустой полный snapshot; неизвестные CT type IDs отражаются на странице, а соответствующая family помечается PARTIAL. IPC/API ограничение сохраняется 256 KiB; raw datagrams через этот путь не проходят.

API требует сессию и `diagnostics.view`, пишет аудит только по исходу операции без tuples, поддерживает server-side search, protocol/state filters и страницы максимум 100 записей. API держит один in-flight refresh и минимальный интервал; агент независимо ограничивает частоту и конкуренцию. В DEMO используются только документальные синтетические адреса; normal mode не имеет fixture fallback.

## Local opt-in

В первом терминале, от обычного пользователя, с приватным локальным runtime каталогом:

```sh
RUNTIME_DIR="${XDG_RUNTIME_DIR:-$HOME/.local/state}/lsg"
install -d -m 700 "$RUNTIME_DIR"
cargo +1.95.0 run --locked -p lsg-agent -- \
  --listen "$RUNTIME_DIR/agent.sock" \
  --readonly-conntrack-discovery
```

Во втором терминале:

```sh
RUNTIME_DIR="${XDG_RUNTIME_DIR:-$HOME/.local/state}/lsg"
LSG_LOCAL_CONNTRACK_DISCOVERY=1 \
LSG_IPC_SOCKET="$RUNTIME_DIR/agent.sock" \
  ./scripts/run-local.sh
```

Непривилегированное ядро может отклонить conntrack dump. В этом случае API выдаёт структурированный permission/partial status; приложение не повышает полномочия и не вызывает `sudo`.

## Текущий evidence gap

- Unit fixtures покрывают GET-only encoder, successful empty DONE, wrong subsystem, tuples/NAT/status/TCP/zone/ID, duplicate tuples, opaque attributes и structured permission/overrun mapping.
- API fixtures проверяют auth, disabled default, server pagination/filter bounds и synthetic DEMO.
- Playwright включает disabled/DEMO/live navigation, desktop/mobile и 10 последовательных API refresh cycles. Все 10 циклов вернули `PermissionDenied` и ноль записей; количество API записей совпало с суммой IPv4/IPv6 collector counts. Это подтверждает fail-closed путь, но не чтение live flows. Подробности и redacted counts находятся в [FR-03 runtime report](FR03_CONNTRACK_RUNTIME_REPORT.md). UI screenshot на demo данных сохранён в `docs/evidence/conntrack-demo-{1440x900,390x844}.png`.
- На текущем host отсутствуют доступные `/proc/net/nf_conntrack` и `/proc/net/ip_conntrack`, а `conntrack` CLI не установлен. Поэтому независимая native oracle проверка не выполнялась; пакеты не устанавливались.
- **NOT TESTED:** successful runtime kernel collection, native oracle equality, high-cardinality performance, kernel matrix, injected mid-dump `ENOBUFS`/`MSG_TRUNC`/process failure.
- Live tuple values не записываются в report, logs, screenshots или audit.
