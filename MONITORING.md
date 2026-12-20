# Monitoring — FR-04 partial increment

Статус: **PARTIAL**. Реализован только ограниченный read-only снимок системных ресурсов. Drift detection и periodical network collectors не заявлены.

## Data contract

`GET /api/v1/monitoring` требует server-side `diagnostics.view`, проверяет Host/Origin и проходит через обычный session middleware. Успешный ответ включает `captured_at_unix_ms`, source, общую полноту, необязательные resource counters, состояние collectors и фиксированные warning codes. Endpoint не возвращает hostname, IP/MAC, командный вывод, содержимое сетевых таблиц или сырые Netlink datagrams.

В normal mode API ограниченно читает только `/proc/stat`, `/proc/meminfo`, `/proc/loadavg` и `/proc/uptime`. Каждый файл имеет жёсткий лимит 64 KiB. Значения остаются `null`, если источник отсутствует или формат некорректен; CPU ticks показаны как накопительные kernel counters, а не как вычисленный процент. Аудит записывает субъекта, имя операции и итог, но не сами значения.

В explicit `LSG_DEMO=1` возвращаются только фиксированные синтетические значения; `/proc` в этом режиме не читается. Demo snapshot отмечен `demo_synthetic` и `partial`.

## UI

`Status → Monitoring` показывает source, время, resource counters, полноту и статусы каждого collector. На странице есть ручное обновление и постоянный READ ONLY label. Не реализованы периодическое обновление, вычисление CPU utilization из пары sample, интерфейсный/link-state collector, route-change stream, nftables counters, conntrack statistics и drift detection; все соответствующие collectors отображаются `not_implemented`.

## Verification

Unit fixtures проверяют 64-bit counters, единицы памяти, load average, uptime, malformed/overflow input и отсутствие ложного нуля. API tests проверяют авторизацию, явную маркировку network collectors и отсутствие host/raw fields. Playwright snapshots используют только explicit synthetic DEMO: `docs/evidence/monitoring-demo-1440x900.png` и `docs/evidence/monitoring-demo-390x844.png`. Полный `scripts/ci.sh` на версии 0.3.4 завершился с кодом 0; 105 workspace Rust tests прошли, вместе с strict Clippy, release/WASM, browser и HTTPS regression.

Полная FR-04 acceptance остаётся NOT TESTED до реализации bounded periodic collectors, drift semantics, health/readiness/metrics integration, rate/concurrency bounds и failure-injection.
