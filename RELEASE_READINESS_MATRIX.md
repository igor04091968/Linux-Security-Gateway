# LSG Release Program 1.0 — readiness matrix

Состояние на 2026-12-20. Это рабочая матрица реализации, не release approval.

|FR|Статус|Доказательство|Осталось до acceptance|
|---|---|---|---|
|FR-01 Routing Discovery|PASS по локальному TASK-003.2 gate|[TASK-003.2 report](TASK-003.2_IMPLEMENTATION_REPORT.md), 10 runtime cycles в принятом baseline|Другие kernel versions, production namespace и конфигурационные изменения не подтверждены|
|FR-02 Native nftables Discovery|PARTIAL|Read-only GET-only collector, shared transport, typed IPC v5, API/UI, strict Clippy, workspace tests, release/WASM builds, Playwright desktop/mobile and HTTPS regression all pass|Полная typed/opaque expression модель, counters/NAT/maps/flowtables, independent native oracle и runtime compatibility matrix|
|FR-03 Conntrack|PARTIAL|IPv4/IPv6 typed CT_GET collector, bounded sequential dump, original/reply tuple correlation, TCP state, status/NAT flags, timeout/mark/zone, opaque attribute IDs, IPC v6, authenticated API with search/pagination, Leptos page; workspace/API/security/browser tests pass|Runtime kernel permission outcome on this host, independent native oracle, multi-kernel protocol corpus, high-cardinality performance and failure injection|
|FR-04 Monitoring|PARTIAL|Authenticated bounded local `/proc` snapshot for CPU counters, memory, load and uptime; synthetic DEMO is separate; responsive status UI; 105 workspace Rust tests, strict Clippy, release/WASM, Playwright and HTTPS CI pass|Periodic sampling, link/routing/firewall/conntrack collectors, structured drift semantics, metrics integration and failure-injection; см. [MONITORING.md](MONITORING.md)|
|FR-05 Configuration Engine|NOT STARTED|Нет running/candidate/revision/ChangeSet implementation|CAS revisions, schema, validation, semantic diff, dependency graph, conflict, durable audit/capabilities|
|FR-06 Configuration Management|NOT STARTED|Write-capable modules не реализованы|Каждая предусмотренная capability и ownership contract|
|FR-07 Safe Apply|NOT STARTED|Нет apply/watchdog/rollback engine|Journal, backup, preflight, CAS, confirm deadline, independent watchdog and failure injection; actual apply separately gated|
|FR-08 Standalone deployment|PARTIAL|Ubuntu 24.04 amd64 DEB assembled locally; systemd units/sysusers, offline package contents, SPDX 2.3 SBOM, release manifest and SHA-256 validated without installation|Other OS/architectures, signed package/repository, service lifecycle, environment provisioning, upgrade/rollback, backup/restore and install/remove validation; см. [Deployment Guide](DEPLOYMENT_GUIDE_RU.md)|
|FR-09 UI completion|PARTIAL|Auth, interfaces, routes and nft read-only diagnostics|Conntrack/monitoring/change set/diff/apply/rollback/audit completion, RU localization, accessibility and responsive browser coverage|
|FR-10 Release Candidate|NOT READY|Previous CI passed fmt, strict Clippy, 105 Rust tests, release/WASM builds, dependency boundaries, cargo audit, Playwright and HTTPS regression. Local package validation also passed for Ubuntu 24.04 amd64|Latest CI after package validation integration; performance/failure-injection, compatibility/kernel matrix, signed release and all mandatory FR-01–FR-10 capabilities|

## Global release gates

- Production acceptance: NOT TESTED; requires its separate owner gate.
- Privileged runtime acceptance: NOT TESTED; no root, `CAP_NET_ADMIN`, namespace mutation or system changes were used for this increment.
- DEB install/upgrade/remove and systemd isolation: NOT TESTED.
- Live firewall apply/rollback/SSH management-path preservation: NOT TESTED and not implemented.
- Historical TASK-000 and TASK-003.1 statuses are unchanged.
