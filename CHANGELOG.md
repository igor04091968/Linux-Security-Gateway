# Changelog

## Unreleased · LSG Release Program 1.0

- Version 0.3.40: добавлена строгая structural projection nftables `notrack`: выражение считается decoded только при пустом списке attrs, как в Linux v6.12; неизвестные поля остаются opaque. Неизвестные выражения без attrs теперь тоже остаются partial вместо ложного complete. Read-only transport и IPC не менялись. Полный `scripts/ci.sh` прошёл с 197 тестами, strict Clippy, release/WASM, audit, package validation, Playwright и HTTPS regression. Runtime nftables и conntrack smoke вернули `PermissionDenied`, поэтому live-проекция не подтверждена.

- Version 0.3.39: remediated all 37 CodeQL hard-coded-value locations seen on published 0.3.38: test passwords now use per-process OS-random values, the login dummy candidate is generated at runtime, and channel challenges/tests use cryptographically random nonces. Full `scripts/ci.sh` passed with 196 tests, strict Clippy, release/WASM, audit, package, browser and HTTPS checks. Hosted CodeQL passed on the published commit and reduced 37 alerts to 3; the remaining invalid-password fixture is changed locally in 0.3.40 and awaits another scan.

- Version 0.3.38: добавлена bounded read-only projection nftables `fwd` для netdev device-only и IPv4/IPv6 neighbor forwarding форм. Проверяются BE32, register windows, required combinations, дубликаты и unknown NLA; полная семантика chain/hook не вычисляется. Full `scripts/ci.sh` прошёл с 196 тестами; live чтение осталось `PermissionDenied`.
- Version 0.3.37: добавлена bounded read-only projection nftables `dup` для BE32 address/device source-register attributes. Проверяются register windows, дубликаты, неизвестные поля и byte-order flags; неизвестные данные сохраняются как opaque. Full `scripts/ci.sh` прошёл с 194 тестами; local Netfilter reads возвращают `PermissionDenied`, FR-02 остаётся PARTIAL.
- Version 0.3.36: добавлена bounded nftables `socket` projection для `transparent`, `mark`, `wildcard`, `cgroupv2`; проверяются BE32 fields, register widths/windows, cgroup level, дубликаты и unknown attributes. Полный CI прошёл с 192 тестами; live чтение осталось `PermissionDenied`, FR-02 остаётся PARTIAL.
- Version 0.3.35: добавлена bounded projection nftables `tproxy` для IPv4/IPv6 и port-only `unspec`. Проверяются BE32 поля, family, дубликаты, неизвестные атрибуты и register windows 4/16/2 байта. Full CI прошёл с 190 тестами; live Netfilter чтение осталось `PermissionDenied`, поэтому FR-02 остаётся PARTIAL.
- Version 0.3.34: добавлена bounded Linux v6.12-проверенная projection nftables `synproxy` для MSS, window scale и flags. Проверяются BE16/U8/BE32 wire layouts, обязательные dump fields, порядок, дубликаты и mask из четырёх поддерживаемых option bits. Полный CI прошёл с 188 Rust-тестами; live nftables и conntrack чтение осталось `PermissionDenied`, поэтому FR-02 остаётся PARTIAL. Пакеты и SYN-cookie behavior не обрабатываются; IPC v8 и raw-first read-only transport не менялись.
- Version 0.3.33: добавлена bounded Linux v6.12-проверенная проекция nftables `hash` для Jenkins и symmetric modes. Проверяются BE32 поля, mode-specific required/forbidden attributes, registers, длина источника, modulus, overflow, дубликаты и unknown NLA. Автоматический seed и нулевой offset остаются отсутствующими в projection; hash не вычисляется. IPC v8 и raw-first read-only transport не менялись.
- Version 0.3.32: добавлена bounded Linux v6.12-проверенная проекция nftables `numgen` для режимов `incremental` и `random`. Проверяются BE32 поля `DREG`, `MODULUS`, `TYPE`, `OFFSET`, порядок, register и переполнение диапазона. Значения не генерируются и семантика правила не вычисляется; неизвестные, повторные или некорректные атрибуты остаются `OPAQUE/PARTIAL`. IPC v8 и raw-first read-only transport не менялись.
- Version 0.3.31: добавлена bounded Linux v6.12-проверенная проекция nftables `rt` для ключей `classid`, `nexthop4`, `nexthop6`, `tcpmss` и `xfrm`, с проверкой register window по размеру результата. Projection сообщает key и destination register, не вычисляет фактический маршрут или значения регистров. Неизвестные, дублирующиеся и malformed атрибуты остаются `OPAQUE/PARTIAL`; IPC v8 и raw-first read-only transport не менялись.
- Version 0.3.30: добавлена bounded Linux v6.12-проверенная проекция nftables `exthdr` для IPv6 extension headers, IPv4 options, TCP options (read/set/strip), SCTP chunks и DCCP options. Неизвестные, повторяющиеся и некорректные атрибуты оставляют expression `OPAQUE/PARTIAL`; packet data и семантика правила не вычисляются. IPC v8 и raw-first read-only transport не менялись.
- Version 0.3.29: обновлён `rpassword` с 7.4.0 до 7.5.0 по GHSA-2p6r-x3vv-xqm2; фиктивный пароль для timing-equalization теперь создаётся случайно в памяти. GitHub Actions получил минимальные `contents: read` permissions и установку требуемого `ripgrep`. Полный локальный `scripts/ci.sh` прошёл; см. [отчёт сканирования безопасности](SECURITY_SCAN_REPORT.md).
- Version 0.3.28: adds bounded typed nftables `payload` projection. Required base/offset/length and exclusive register mode, register-window bounds, duplicate attributes, checksum types/flags and SCTP selectors are checked. Unknown or invalid data remains OPAQUE/PARTIAL; packet contents and rule behavior are not evaluated. IPC v8 and shared read-only transport are unchanged.
- Version 0.3.27: adds bounded typed nftables `byteorder` projection. Required BE32 operator/register/length/size fields, supported operators, byte sizes 2/4/8, nonzero U8-bounded length and register-window bounds are checked. Unknown, duplicate, malformed or invalid fields remain OPAQUE/PARTIAL. Register data is not interpreted. IPC v8 and shared read-only transport are unchanged.
- Version 0.3.26: adds bounded typed nftables `masq` and `redir` projections. Optional network-order flags and paired protocol-register references preserve source order; unknown flags/attributes, duplicates, malformed values, and incomplete register pairs remain OPAQUE/PARTIAL. Register references are not presented as decoded port values. IPC v8 and the shared read-only transport are unchanged.
- Version 0.3.25: adds bounded typed nftables `limit` and `quota` expression projection. BE64/BE32 wire fields, packet/byte type, flags, quota bounds, padding and duplicate/order behavior are checked. Unknown or malformed data remains opaque/partial. IPC v8 and shared read-only transport are unchanged.
- Version 0.3.24: adds bounded typed nftables `fib` expression projection for destination register, result and flags. BE32/byte-order, register/result enums, required and duplicate fields, supported flag mask and kernel-compatible flag combinations are checked. Unknown fields and future typed expression variants make the projection incomplete. IPC v8 and the shared read-only transport are unchanged.
- Version 0.3.23: adds bounded typed nftables `objref` projection for immediate named-object and set-map references. Object type/register widths, byte order, names, duplicates, required fields, and mode exclusivity are checked. Transaction-only `SET_ID` remains opaque; IPC v8 is unchanged.
- Version 0.3.22: adds bounded typed nftables `ct` expression projection with getter/setter mode, BE32 key/register IDs, U8 direction, and key-dependent selector checks. Unknown, duplicate, malformed, unsupported, or incompatible values remain OPAQUE/PARTIAL. IPC v8 is unchanged.
- Version 0.3.21: adds bounded typed nftables `queue` projection for constant ranges and register-selected queue numbers. Network byte order, flag mask, nonempty ranges, u16 range overflow, and mode-specific CPU fanout constraints are checked; unknown or malformed values remain OPAQUE/PARTIAL. IPC v8 is unchanged.
- Version 0.3.20: adds bounded typed nftables `log` projection for LOG and NFLOG modes, including network-order numeric attributes and bounded prefix. Invalid mode combinations, unsupported flags, duplicates, malformed values and unknown fields remain OPAQUE/PARTIAL; IPC v8 is unchanged.
- Version 0.3.19: adds bounded nftables `reject` expression projection. Reject type is validated as network-order BE32; ICMP code is retained as U8 without guessing family-specific semantics. Unknown, duplicate, malformed, missing, and unexpected attributes remain OPAQUE/PARTIAL. IPC v8 is unchanged.
- Version 0.3.18: adds bounded standalone nftables `ct_helper` projection for the helper name and available L3/L4 protocols. Optional L3 stays absent when not sent; unknown, duplicate, malformed and unsupported fields remain OPAQUE/PARTIAL. IPC v8 is unchanged.
- Version 0.3.17: adds bounded standalone nftables `connlimit` projection with the required network-order 32-bit limit and optional inversion flag. Missing flags stay absent; unknown flags/attributes, duplicates and malformed data remain OPAQUE/PARTIAL. IPC v8 is unchanged.
- Version 0.3.16: adds bounded standalone nftables quota and limit object projections with verified network-order widths, values, and supported flags. Unknown, duplicate, malformed and oversized data remains OPAQUE/PARTIAL; typed IPC v8 is unchanged.
- Version 0.3.15: corrected big-endian decoding for nftables flowtable/object scalar fields, added bounded standalone counter-object projection with 64-bit counters, and capped projected text fields. Synthetic desktop/mobile browser evidence was added; native firewall reads remain blocked by local `PermissionDenied`.
- Version 0.3.14: nftables chains now expose bounded base-hook, signed priority, policy, type, device references and 64-bit chain counters through IPC v8. Unknown, repeated, malformed and oversized fields remain OPAQUE/PARTIAL.
- Version 0.3.13: nftables flowtable projection now exposes table/name/handle, hook metadata, ordered device references, use count and supported flags through existing typed attributes. Malformed, unknown, repeated and oversized fields remain OPAQUE/PARTIAL.
- Version 0.3.12: nested nftables `immediate` verdicts expose recognized verdict codes and chain name/ID references in source order; missing targets, duplicate/unknown fields and unsupported codes remain OPAQUE/PARTIAL.
- Version 0.3.11: nftables rules now expose bounded typed NAT mode/family/register/flags and 64-bit byte/packet counter fields. Unknown, duplicate, malformed and truncated fields remain OPAQUE/PARTIAL; register values are not evaluated as packet addresses.
- Version 0.3.10: the typed nftables projection decodes the supported interval `KEY_END` value, retains its bounded hex bytes and renders a range. Unknown nested values, duplicate attributes and oversized values still produce OPAQUE/PARTIAL.
- Version 0.3.9: agent stores bounded typed set/map attributes and set elements, including key/data bytes, verdict-map references, flags, timeout and expiration. Unknown, repeated, nested, or truncated values remain visible as OPAQUE/PARTIAL. IPC is protocol v8; API search includes set content and the browser fixture verifies verdict-map rendering.
- Version 0.3.8: FR-05 добавил неизменяемую локальную цепочку desired revisions, optimistic CAS, идемпотентную фиксацию schema-validated candidate и атомарный audit. Observed host configuration остаётся отдельной `not_adopted` проекцией; фиксация модели не применяет её.
- Добавлены `GET /api/v1/configuration/desired` и RBAC/CSRF-защищённый `POST /api/v1/configuration/candidates/{id}/commit`. UI показывает разницу host/desired state и позволяет подтвердить только локальную revision после schema validation.
- Revision/Candidate/Audit хранятся одной SQLite-транзакцией; при отказе аудита фиксация откатывается. Кандидат становится неизменяемым после фиксации, stale base приводит к конфликту. История ограничена 1,000 revision и 256 MiB без удаления старых записей.
- Добавлена bounded typed-проекция полей nftables expressions `bitwise`, `cmp`, `immediate`, `lookup`, `meta` и `payload`; неизвестные поля остаются opaque без передачи raw values. Rules по-прежнему OPAQUE, пока связанная register/action семантика не реализована полностью.
- IPC поднят до v7 в версии 0.3.7 для структурированных expression attributes. В версии 0.3.9 протокол v8 включает сетевые поля set/map projection.
- Повторный полный CI прошёл на версии 0.3.7: 126 Rust-тестов, strict Clippy, release/WASM, package checks, Playwright/HTTPS; синтетический expression UI проверен на desktop/mobile. Release gate программы остаётся PARTIAL.
- Добавлен ограниченный LOCAL READ-ONLY `NETLINK_NETFILTER` discovery с фиксированными GET dump builders, общим raw datagram transport, typed IPC, Axum API и Leptos страницей Firewall Discovery.
- Исходный datagram сначала попадает в ограниченный TTL in-memory capture агента. Неподдержанные выражения и атрибуты видимы как OPAQUE/PARTIAL; raw bytes не передаются Web API.
- Добавлен read-only IPv4/IPv6 conntrack путь через тот же raw datagram transport: фиксированные CT_GET dumps, tuples/NAT correlation, TCP state, marks, zones, pagination и Diagnostics UI. Источник отдельно выключен по умолчанию.
- Полный local `scripts/ci.sh` прошёл; cargo audit оставил только разрешённую пометку `paste 1.0.15` (`RUSTSEC-2024-0436`). Runtime permission/oracle, FR-02 full semantics, FR-04–FR-10 и RC 1.0 ещё не закрыты.
- Добавлен partial FR-04 `/proc` resource snapshot с bounded parsing, server-side DiagnosticsView и explicit synthetic DEMO; сетевые collectors/drift показываются как not implemented.
- Добавлен partial FR-05 candidate engine: versioned typed model, deterministic semantic digest/diff, reference/family/order validation, bounded SQLite drafts, expected-base check, role-scoped API и транзакционный audit. UI поддерживает создание, diff и schema-check; Apply и ownership transfer отсутствуют.
- Добавлен partial FR-04 sampler: bounded `/proc` polling с интервалом 5 секунд, CPU/RAM utilization, stale marker, session-protected Prometheus endpoint и UI refresh. Сетевые collectors/drift по-прежнему не реализованы.

## 0.3.6 · Monitoring sampler increment

- Сбор `/proc` ограничен размером каждого файла 64 KiB; worker пропускает пропущенные интервалы и публикует последний sample.
- CPU utilization рассчитывается только по двум монотонным samples; отсутствие или reset counters остаётся `null`.
- Добавлены freshness/stale, защищённый `GET /api/v1/metrics`, RBAC/browser regression и видимое автообновление UI.
- Network link/routing/firewall/conntrack monitoring и drift detection остаются PARTIAL/NOT IMPLEMENTED.

## 0.3.5 · Configuration candidate engine increment

- Добавлены offline-only typed configuration candidates с лимитами, deterministic validation и object diff.
- Candidate mutations атомарны с audit в SQLite; API требует CSRF и permission/type scope.
- Running configuration остаётся `not_adopted`; live backend validation, configuration apply и rollback не реализованы.

## 0.3.4 · LSG Release Program increment

- Добавлены authenticated local `/proc` counters и страница `Status → Monitoring`; CPU остаётся в ticks и не маскируется под utilization percentage.
- Status snapshot и UI явно сохраняют `PARTIAL`, пока interface/routing/firewall/conntrack monitoring и drift detection отсутствуют.
- Добавлены локальная сборка DEB для Ubuntu 24.04 amd64, отключённые по умолчанию systemd units, SPDX 2.3 SBOM, release manifest и SHA-256 checksums. Пакет не устанавливался; FR-08 остаётся PARTIAL.

## 0.3.3 · LSG Release Program increment

- Зафиксированы conntrack DTO, typed IPC v6, API RBAC/audit/limits, demo-only synthetic fixture и read-only Leptos Diagnostics page.
- Conntrack reader не отправляет probes или изменения; permission/unsupported/truncated/interrupted результаты остаются видимыми и не превращаются в пустой полный snapshot.
- Release gate остаётся PARTIAL из-за отсутствия runtime-подтверждения права чтения, полного nftables scope и завершения FR-04–FR-10.

## 0.3.2 · TASK-003.2

- Добавлено непривилегированное read-only обнаружение IPv4/IPv6 маршрутов, таблиц, RPDB, ARP/NDP и nexthop objects через `NETLINK_ROUTE`.
- Расширены типизированный IPC до версии 4, Axum API с серверной авторизацией, фильтрацией/пагинацией и Leptos Diagnostics страницы.
- Снимки хранят opaque/неразрешённые поля, per-family статусы и агрегированные счётчики; raw captures не публикуются через API.
- Добавлены deterministic fixtures, тесты allowlist исходящих GET dumps, browser сценарии и локальный 10-cycle runtime harness.
- Acceptance TASK-003.2 пройден локально: 10/10 циклов согласованы с независимым `iproute2` inventory, routing API и demo UI проверены в браузере на desktop/mobile.
- Исправлена начальная загрузка Leptos routing pages и отображение table ID вместе со связью маршрута и интерфейса.
- Не добавлены сетевые операции записи, CLI backend, runtime Netlink по умолчанию, Apply или fallback в DEMO.
