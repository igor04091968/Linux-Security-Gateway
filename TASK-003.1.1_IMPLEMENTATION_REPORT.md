# TASK-003.1.1 — итоговый отчёт

Дата: 20 декабря 2026 года
Проектная версия: `0.3.1`
Baseline: `f9a55dee9ae28a2f0be1be6360990bfd3782e5bc` (`main`)
Режим: локальная разработка, только непривилегированное read-only чтение.

## Результат

**Реализация и локальный runtime gate: PASS; приёмка владельцем ожидается.** Исторический результат TASK-003.1 `PARTIAL` не изменялся задним числом. На baseline пустой link dump воспроизведён, silent drops старого decoder подтверждены диагностическими счётчиками. Новый raw-first reader прошёл 10 последовательных циклов и совпал с независимой сверкой sysfs по ifindex.

## Первопричина

В `netlink-proto 0.14.1` старого adapter framing errors очищали буфер и возвращали `Ok(None)`; typed decode errors поглощались циклом после логирования. При повторном запуске старого агента из baseline он снова выдал `interface_count=0` и `orphan_address_records`, а счётная instrumentation в отдельной временной копии зафиксировала **7 framing errors и 6 typed decode errors**. Старый collector затем принимал `NLMSG_DONE` и возвращал пустой link vector как завершённый dump.

Точное содержимое baseline raw-пакетов отсутствовало и не восстанавливалось. Поэтому конкретный атрибут, байт или padding, вызвавший каждый parse error, неизвестен. Подтверждена точка silent loss и некорректная успешная интерпретация collector; не заявляется не доказанное содержимое повреждённых сообщений. Ссылки: [`ROOT_CAUSE_ANALYSIS.md`](ROOT_CAUSE_ANALYSIS.md), исходники и строки указаны в документе.

## Исправление

- Удалены `rtnetlink` и `netlink-proto` из production graph агента. Используются `netlink-sys 0.9.0`, `netlink-packet-core 0.9.0`, `netlink-packet-route 0.34.0`.
- Реализован собственный ограниченный receive/framing поверх `netlink-sys`. Raw datagram сохраняется до typed deserialize. Проверяются источник kernel, sequence, datagram/message lengths, alignment, `NLM_F_DUMP_INTR`, `NLMSG_ERROR`, `NLMSG_DONE`, `ENOBUFS`, truncation/overrun и unexpected messages.
- Ошибка decode или framing отбрасывает весь dump и становится structured API error; она не превращается в пустой список.
- Снимки link/address проверяются по ifindex с ограниченным повтором. Orphan records сохраняются явно, а оставшееся несоответствие даёт `PARTIAL`.
- Raw capture агента ограничен: 4 MiB на capture, 12 MiB суммарно, 8 записей, TTL 45 секунд, datagram ≤1 MiB. Raw не выходит через IPC/API и не логируется.
- IPC обновлён до protocol v3 для diagnostics/orphan records. Добавлены только счётчики без имен/адресов/топологии.
- UI DTO версии обновлены; synthetic browser fixture включает новые поля. Footer отображает версию пакета `0.3.1`.
- CI boundary check проверяет отсутствие lossy stack и запрещает любые новые семейства/операции записи.

Архитектурные подробности: [`NETLINK_DISCOVERY_REMEDIATION.md`](NETLINK_DISCOVERY_REMEDIATION.md), [`NETLINK_LOSSLESS_TEST_REPORT.md`](NETLINK_LOSSLESS_TEST_REPORT.md), [`NATIVE_NETLINK_ADR.md`](NATIVE_NETLINK_ADR.md), ADR-014 в [`ARCHITECTURE_DECISION_RECORDS.md`](ARCHITECTURE_DECISION_RECORDS.md).

## Обезличенные runtime счётчики

`scripts/test-local-discovery.sh` выполнил десять последовательных полных циклов через agent → IPC → API. Для каждого цикла проверки состояния, loopback, orphan, raw completeness и sysfs ifindex совпали. Ниже значения последнего цикла; script не печатает реальные интерфейсы или чувствительные поля.

| Счётчик | Результат |
|---|---:|
| cycles | 10/10 PASS |
| requests_sent | 2 |
| datagrams_received | 9 |
| bytes_received / raw_bytes_captured | 16192 / 16192 |
| messages_received / decode_success / decode_errors | 22 / 22 / 0 |
| newlink_received / newaddr_received | 9 / 11 |
| unknown_attributes / filtered_records | 317 / 0 |
| domain_records / ipc_records / api_records | 20 / 20 / 20 |
| orphan_address_records | 0 |
| dump_done / dump_interrupted | 2 / 0 |
| truncated_messages / sequence_mismatch / kernel_errors | 0 / 0 / 0 |
| raw_capture_complete | true |
| sysfs ifindex set | совпадает |

Стабильный runtime snapshot содержал интерфейсы, включая loopback; конкретное количество и данные интерфейсов в отчёт не включаются. Независимый источник — `/sys/class/net/*/ifindex` в той же среде. Совпадение этого стенда не доказывает соответствие других sysfs mount, ядер или namespace.

## Проверки

Финальный `scripts/ci.sh` после последних изменений выполнен. Он запускает:

- `cargo +1.95.0 fmt --all -- --check` — PASS.
- строгий Clippy workspace, backend и WASM `wasm32-unknown-unknown` с `-D warnings` — PASS.
- `cargo test --locked --workspace --exclude lsg-web` — PASS, **67** Rust test cases; отдельно agent 21 unit + 1 UDS integration.
- Release-сборку серверных crates и сборку Leptos/WASM через Trunk `0.21.14` — PASS.
- `cargo tree --locked -d`, `cargo tree --locked -i paste`, границы WASM/Netlink и read-only операции — PASS. В production agent graph нет `rtnetlink`/`netlink-proto`.
- Browser suite — `BROWSER_CHECKS=PASS`; HTTPS — `HTTPS_REGRESSION=PASS`; synthetic fixtures содержат новые DTO поля. CSP/JS assertions и мобильные overflow сценарии прошли.
- `cargo audit` — известных уязвимостей не сообщил; оставлено одно upstream предупреждение о неподдерживаемом `paste 1.0.15`, `RUSTSEC-2024-0436`.
- `git diff --check` — PASS.

Runtime исполняется отдельно от CI, потому что он явно открывает read-only `NETLINK_ROUTE`; команда: `scripts/test-local-discovery.sh`.

## Скриншоты

Все текущие скриншоты сняты Playwright на объявленных синтетических данных. Фактическая топология разработки в них не используется.

- [Dashboard 1440×900](docs/evidence/task0031-dashboard-interfaces-1440x900.png)
- [Dashboard 390×844](docs/evidence/task0031-dashboard-interfaces-390x844.png)
- [Status / Interfaces 1440×900](docs/evidence/task0031-interfaces-status-1440x900.png)
- [Status / Interfaces 390×844](docs/evidence/task0031-interfaces-status-390x844.png)
- [Карточка с opaque attributes и u64 статистикой](docs/evidence/task0031-interface-details-1440x900.png)
- [Firewall Rules / opaque inspector](docs/evidence/task001-rules-opaque-demo-1440x900.png)

Browser checks проверяют Desktop/Mobile layout, прямую навигацию, synthetic fixture, opaque данные, фильтрацию/Rules regressions, HTML escaping, API отказ и восстановление, отсутствие JS/CSP violations, HTTPS.

## Изменённые области

Rust workspace версии `0.3.1`: `lsg-agent` raw route reader и consistency, `lsg-core` diagnostics/orphan DTO, `lsg-ipc` protocol v3, `lsg-api` error propagation и API counters, `lsg-web` новые поля/версия; обновлены Cargo.lock, boundary/runtime scripts, browser fixtures, NATIVE Netlink ADR, ROADMAP/README и три анализа/отчёта. Полный список отслеживаемых путей содержится в Git diff этого результата.

## Границы и непроверенные свойства

- Не применялись `root`, `sudo`, `CAP_NET_ADMIN`; не читались nftables/conntrack.
- Не менялись namespace, links, адреса, routes, services, SSH, proxy и system files. В коде нет изменяющих Netlink операций.
- Не выполнялись write Netlink requests, network namespaces, induced `ENOBUFS`/`MSG_TRUNC`, sequence corruption на kernel socket, concurrent interface mutation или socket failure injection. Их отказные ветви покрыты только offline logic tests там, где применимо.
- Одна пара link/address dump не атомарна; если drift не создаёт orphan, он может не выявиться. Multicast drift watcher не реализован.
- Сохранение raw capture относится к входящим datagram в памяти агента с ограниченным TTL; API его не раскрывает. Typed opaque NLA может нормализовать padding.
- Watchdog, rollback, management/SSH preservation, CAP_NET_ADMIN, Apply, production proxy и другие kernels/OS не тестировались.
- Исторический TASK-003.1 сохраняет `PARTIAL`; новая реализация не меняет ранее утверждённый gate автоматически.

Далее требуется приёмка владельца. TASK-003.2 не начинался.
