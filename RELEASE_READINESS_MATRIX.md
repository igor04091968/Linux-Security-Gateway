# LSG Release Program 1.0 — readiness matrix

Состояние на 2026-12-20. Это рабочая матрица реализации, не release approval.

|FR|Статус|Доказательство|Осталось до acceptance|
|---|---|---|---|
|FR-01 Routing Discovery|PASS по локальному TASK-003.2 gate|[TASK-003.2 report](TASK-003.2_IMPLEMENTATION_REPORT.md), 10 runtime cycles в принятом baseline|Другие kernel versions, production namespace и конфигурационные изменения не подтверждены|
|FR-02 Native nftables Discovery|PARTIAL|Read-only GET-only collector, shared transport, typed IPC v7, bounded projections for bitwise/cmp/immediate/lookup/meta/payload; 10 local unprivileged cycles returned structured PermissionDenied; native `nft` oracle also PermissionDenied|Runtime access/data comparison, complete expression semantics, counters/NAT/maps/flowtables, multi-kernel corpus|
|FR-03 Conntrack|PARTIAL|IPv4/IPv6 typed CT_GET collector, bounded sequential dump, original/reply tuple correlation, TCP state, status/NAT flags, timeout/mark/zone, opaque attribute IDs, IPC v7, authenticated API/UI; CI browser performs one local unprivileged live API read|Persisted/redacted runtime permission and record-count evidence, independent native oracle, multi-kernel protocol corpus, high-cardinality performance and failure injection|
|FR-04 Monitoring|PARTIAL|Authenticated bounded 5-second `/proc` sampler; CPU/RAM utilization, stale marker, protected Prometheus metrics; synthetic DEMO is separate; responsive status UI|Link/routing/firewall/conntrack collectors, structured drift semantics, event loss handling, failure-injection, performance tests; см. [MONITORING.md](MONITORING.md)|
|FR-05 Configuration Engine|PARTIAL|0.3.6: typed bounded candidate model, 100-candidate/64 MiB storage cap, SHA-256 semantic digest, object diff, dependency/reference validation, SQLite draft storage, expected-base check, atomic audit, server RBAC and a candidate/diff/schema-check UI|No adopted running revision or revision commit, ChangeSet ownership/conflict model, live capability validation, complete object families and backup; `schema_validated` is offline-only|
|FR-06 Configuration Management|NOT STARTED|Write-capable modules не реализованы|Каждая предусмотренная capability и ownership contract|
|FR-07 Safe Apply|NOT STARTED|Нет apply/watchdog/rollback engine|Journal, backup, preflight, CAS, confirm deadline, independent watchdog and failure injection; actual apply separately gated|
|FR-08 Standalone deployment|PARTIAL|Ubuntu 24.04 amd64 DEB assembled locally; systemd units/sysusers, offline package contents, SPDX 2.3 SBOM, release manifest and SHA-256 validated without installation|Other OS/architectures, signed package/repository, service lifecycle, environment provisioning, upgrade/rollback, backup/restore and install/remove validation; см. [Deployment Guide](DEPLOYMENT_GUIDE_RU.md)|
|FR-09 UI completion|PARTIAL|Auth, interfaces, routes, read-only firewall/conntrack/monitoring diagnostics and candidate JSON/diff/schema-check page; browser smoke validates candidate workflows at desktop/mobile dimensions|Typed per-field configuration forms, ChangeSet/apply/rollback UI, remaining pages, full RU localization, accessibility audit and complete responsive browser coverage|
|FR-10 Release Candidate|NOT READY|0.3.7 `scripts/ci.sh` passed: fmt, strict Clippy, 126 workspace tests, release/WASM builds, dependency boundaries, cargo audit, Ubuntu 24.04 amd64 package validation, Playwright and HTTPS regression|Performance/failure-injection, compatibility/kernel matrix, signed release and all mandatory FR-01–FR-10 capabilities|

## Global release gates

- Production acceptance: NOT TESTED; requires its separate owner gate.
- Privileged runtime acceptance: NOT TESTED; no root, `CAP_NET_ADMIN`, namespace mutation or system changes were used for this increment.
- DEB install/upgrade/remove and systemd isolation: NOT TESTED.
- Live firewall apply/rollback/SSH management-path preservation: NOT TESTED and not implemented.
- Historical TASK-000 and TASK-003.1 statuses are unchanged.
