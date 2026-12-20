# Monitoring — FR-04 partial increment

Статус: **PARTIAL**. Реализован только ограниченный read-only снимок системных ресурсов. Drift detection и periodical network collectors не заявлены.

## Data contract

В версии 0.3.6 worker API собирает bounded resource sample каждые 5 секунд. `/proc/stat`, `/proc/meminfo`, `/proc/loadavg` и `/proc/uptime` имеют жёсткий лимит 64 KiB каждый. Пропущенные ticks не воспроизводятся пачкой; при задержке worker сохраняет только последний sample. UI периодически запрашивает snapshot и позволяет выполнить ручное обновление. Snapshot старше 15 секунд помечается `stale`; возраст не маскируется под актуальность.

`GET /api/v1/monitoring` и `GET /api/v1/metrics` требуют server-side `diagnostics.view`, проверяют Host/Origin и проходят через обычный session middleware. Snapshot включает `captured_at_unix_ms`, sampling interval, stale marker, source, общую полноту, optional resource counters, производные CPU/RAM utilization и состояние collectors. CPU utilization отсутствует до двух валидных монотонных CPU samples; reset/overflow/нулевая дельта также даёт `null`. Metrics endpoint возвращает Prometheus text format с ограниченным allowlist метрик и фиксированными collector labels. Ни endpoint не возвращает hostname, IP/MAC, командный вывод, содержимое сетевых таблиц или сырые Netlink datagrams.

В normal mode API ограниченно читает только `/proc/stat`, `/proc/meminfo`, `/proc/loadavg` и `/proc/uptime`. Каждый файл имеет жёсткий лимит 64 KiB. Значения остаются `null`, если источник отсутствует или формат некорректен. Периодические read-only polls не создают audit rows, чтобы не превращать refresh в неограниченный рост SQLite; values также не записываются в application logs.

В explicit `LSG_DEMO=1` возвращаются только фиксированные синтетические значения; `/proc` в этом режиме не читается. Demo snapshot отмечен `demo_synthetic` и `partial`.

## UI

`Status → Monitoring` показывает source, время, freshness, sampling interval, CPU/RAM utilization, resource counters, полноту и статусы каждого collector. На странице есть автоматическое обновление с периодом 5 секунд, ручное обновление, метка READ ONLY и защищённый metrics path. Не реализованы interface/link-state collector, route-change stream, nftables counters, conntrack statistics и drift detection; соответствующие collectors остаются `not_implemented`, общий статус сохраняется `partial`.

## Verification

Unit fixtures проверяют 64-bit counters, единицы памяти, load average, uptime, malformed/overflow input, monotonic CPU delta, memory percentage, freshness threshold и отсутствие отсутствующих метрик в Prometheus output. API tests проверяют session/RBAC на monitoring и metrics routes, fixed metric names и отсутствие прямых host identifiers. Playwright snapshots используют только explicit synthetic DEMO: `docs/evidence/monitoring-demo-1440x900.png` и `docs/evidence/monitoring-demo-390x844.png`.

Полная FR-04 acceptance остаётся PARTIAL до реализации interface/routing/firewall/conntrack collectors, drift semantics, event loss handling, rate/concurrency limits across collectors, failure-injection и performance tests. `/healthz` и `/readyz` продолжают показывать состояние приложения, а не готовность необязательных сетевых источников.
