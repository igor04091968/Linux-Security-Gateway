# LSG Release Program 1.0 — readiness matrix

Состояние на 2026-12-22. Это рабочая матрица реализации, не release approval.

|FR|Статус|Доказательство|Осталось до acceptance|
|---|---|---|---|
|FR-01 Routing Discovery|PASS по локальному TASK-003.2 gate|[TASK-003.2 report](TASK-003.2_IMPLEMENTATION_REPORT.md), 10 runtime cycles в принятом baseline|Другие kernel versions, production namespace и конфигурационные изменения не подтверждены|
|FR-02 Native nftables Discovery|PARTIAL|0.3.37 adds bounded Linux v6.12 `dup` projection with register, duplicate, unknown-field and byte-order checks. Full CI passed with 194 Rust tests, strict Clippy, release/WASM builds, audit, Playwright and HTTPS regression. Ten local nftables and conntrack reads returned `PermissionDenied`; live inventory remains unconfirmed. See [0.3.37 report](FR02_DUP_IMPLEMENTATION.md).|Successful live comparison, full rule control-flow/register dataflow, remaining expression/object semantics, complete NAT semantics, interval concatenation, multi-kernel corpus|
|FR-03 Conntrack|PARTIAL|IPv4/IPv6 typed CT_GET collector, bounded sequential dump, original/reply tuple correlation, TCP state, status/NAT flags, timeout/mark/zone, opaque attribute IDs, IPC v8, authenticated API/UI. Full CI browser performs ten sequential local read-only API cycles; all ten return `PermissionDenied`, and API counts match family counts at zero. See [runtime report](FR03_CONNTRACK_RUNTIME_REPORT.md).|Successful live data collection, independent native oracle (CLI and procfs oracle unavailable), multi-kernel protocol corpus, high-cardinality performance and failure injection|
|FR-04 Monitoring|PARTIAL|Authenticated bounded 5-second `/proc` sampler; CPU/RAM utilization, stale marker, protected Prometheus metrics; synthetic DEMO is separate; responsive status UI|Link/routing/firewall/conntrack collectors, structured drift semantics, event loss handling, failure-injection, performance tests; см. [MONITORING.md](MONITORING.md)|
|FR-05 Configuration Engine|PARTIAL|0.3.8: immutable desired revision chain with parent IDs, optimistic CAS, schema-validation gate, atomic revision/candidate/audit SQLite transaction, idempotent commit, committed-candidate immutability, API RBAC/CSRF and UI; `running` remains `not_adopted`|No live observed configuration, ownership/conflict grants, complete typed object families, backend capability validation, durable backup/restore and full dependency/capability graph; validation remains offline-only|
|FR-06 Configuration Management|NOT STARTED|Write-capable modules не реализованы|Каждая предусмотренная capability и ownership contract|
|FR-07 Safe Apply|NOT STARTED|Нет apply/watchdog/rollback engine|Journal, backup, preflight, CAS, confirm deadline, independent watchdog and failure injection; actual apply separately gated|
|FR-08 Standalone deployment|PARTIAL|Clean-source Ubuntu 24.04 amd64 0.3.36 DEB/SBOM from `ea2940456c53a3ebb1869246708210eae11532f9`, `source_tree_dirty=false`; DEB `9f22a0c3467d4da49dc8a777d012a7dddde14c044e2d097ef4f779d6c1617353`; SBOM `bbd394a08657cb44c9b4c714b9263c69c1783bf9a9d1f88b6d7395283f3163b1`; checksums and metadata verified. Package unsigned and uninstalled.|Other OS/architectures, signed package/repository, service lifecycle, environment provisioning, upgrade/rollback, backup/restore and install/remove validation; см. [Deployment Guide](DEPLOYMENT_GUIDE_RU.md)|
|FR-09 UI completion|PARTIAL|Authenticated read-only firewall diagnostics and synthetic `socket` fixture passed browser checks at 1440×900 and 390×844. Screenshots are in `docs/evidence/`.|Typed per-field configuration forms, complete ChangeSet/apply/rollback UI, remaining pages, full RU localization, accessibility audit and complete responsive browser coverage|
|FR-10 Release Candidate|NOT READY|0.3.36 full local `scripts/ci.sh` passed with 192 Rust tests, strict Rust/WASM Clippy, release/WASM builds, audit, package validation, Playwright and HTTPS regression. CodeQL evidence is from 0.3.29; 37 test-oriented findings remained open in that scan.|Performance/failure-injection, compatibility/kernel matrix, signed release and all mandatory FR-01–FR-10 capabilities|

## Global release gates

- Production acceptance: NOT TESTED; requires its separate owner gate.
- Privileged runtime acceptance: NOT TESTED; no root, `CAP_NET_ADMIN`, namespace mutation or system changes were used for this increment.
- DEB install/upgrade/remove and systemd isolation: NOT TESTED.
- Live firewall apply/rollback/SSH management-path preservation: NOT TESTED and not implemented.
- Historical TASK-000 and TASK-003.1 statuses are unchanged.
