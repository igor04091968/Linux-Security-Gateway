# LSG Release Program 1.0 — implementation report

**Status: PARTIAL — not a Release Candidate.**  
**Report date:** 2026-12-21
**Implemented version:** 0.3.8
**Repository:** `/home/igor/Projects/Linux-Security-Gateway`

## Baseline and drift

The program named `71b94e0e2ea84d74507c473def222122bcb9074d` as its expected starting point. That commit was an ancestor, not the current checkout: the actual HEAD when this continuation resumed was `8d504bbb6233029f4b88696fced8a00866dd0069`, after the already committed read-only nftables/conntrack, partial monitoring, local package, candidate-engine, sampler and nftables expression increments. No baseline reset was performed. Version 0.3.8 local desired-revision work was uncommitted at continuation and remains a separate increment in this working tree pending commit.

Memora baseline #9731 was read from the local replica. It confirms TASK-003.2 PASS only within its local READ-ONLY scope. Historical TASK-000 and TASK-003.1 statuses were not changed.

## Implemented in this increment

- Version 0.3.8 (current implementation increment): immutable local desired-revision chain with parent links, optimistic base CAS, atomic candidate/revision/audit commit, retry idempotency, candidate/revision immutability triggers and a 1,000-revision / 256 MiB storage cap. The observed host state remains independently `not_adopted`.
- Added authenticated `GET /api/v1/configuration/desired` and `POST /api/v1/configuration/candidates/{id}/commit` requiring both edit and confirm permissions. Leptos distinguishes observed and desired state. Browser regression verifies a committed local desired model does not mark the host managed or apply it.
- Additional offline tests cover pre-validation rejection, immutable/idempotent commit, audit rollback, desired revision chaining, stale base, and history bounds.

- Versioned closed configuration schema for interface, address-group, route, and stateless firewall-rule intents.
- Bounded candidate persistence in SQLite, SHA-256 canonical digest, expected-base check, validation, object diff, and dependency ordering.
- Candidate store cap of 100 drafts and 64 MiB aggregate JSON; full stores reject new drafts without pruning or partial audit.
- Atomic candidate/audit transactions, authenticated API, server-side role and object-type checks, CSRF protection, paged summaries, diff and schema-validation endpoints.
- Leptos candidate page with explicit `not_adopted`, local draft save, schema validation, and semantic diff; no Apply action is exposed.
- ADR-019 and an implementation note document the boundary: validation is offline schema/reference validation and the running configuration remains `not_adopted`.
- Bounded five-second `/proc` resource sampling, CPU/RAM utilization derived only from valid samples, a 15-second stale threshold, protected Prometheus metrics, and periodic UI refresh with teardown.
- Periodic monitoring reads do not add audit rows, avoiding unbounded SQLite growth from polling.
- Package assembly checks SPDX contents and records SHA-256 values. No package was installed.

Previously committed increments provide local TASK-003.2 route discovery, partial GET-only nftables and conntrack inventory, `/proc` resource snapshots, and an Ubuntu 24.04 amd64 DEB packaging path. Their scope remains as recorded in the individual reports.

Version 0.3.7 adds bounded typed projections for the decoder-supported nftables `bitwise`, `cmp`, `immediate`, `lookup`, `meta`, and `payload` attributes. Unknown values remain opaque and raw datagrams stay agent-local; every firewall rule remains OPAQUE because register flow, verdict, NAT, and complete rule semantics are not implemented. IPC is now protocol v7. Rules are still exposed only through opt-in read-only discovery.

## Verification

Current 0.3.8 component verification is recorded in [the revision implementation report](CONFIGURATION_REVISION_IMPLEMENTATION.md). The final aggregate `scripts/ci.sh` rerun was terminated with SIGTERM during the slow API test stage; therefore no aggregate CI PASS is claimed, even though component gates passed independently:

- Formatting and strict Clippy: PASS.
- Workspace tests: 0.3.8 PASS, 130 Rust tests.
- Release binaries and WASM build: PASS.
- Agent self-test: PASS; it reported `netlink_socket_opened=false` and `privileged_operations=false`.
- Dependency boundary checks: PASS; API/WASM have no Netlink dependency and collectors use fixed read-only requests.
- Playwright browser checks and HTTPS regression: PASS in the final browser-only run; desktop/mobile configuration revision evidence is in `docs/evidence/`.
- Browser CI exercised the accepted route/conntrack paths and 10 sequential local nftables reads. All 10 nftables attempts returned structured `PermissionDenied` (zero readable rules; 28–40 ms); direct unprivileged `nft -j list ruleset` also returned `PermissionDenied`. The cycle counts were stable, but this does not validate data completeness; FR-02 runtime acceptance remains PARTIAL. No rule body or live network identity was persisted or logged.
- Ubuntu 24.04 amd64 package assembly and service-file verification: PASS, without installation.
- `cargo audit`: one allowed unmaintained-crate warning for transitive `paste 1.0.15` (`RUSTSEC-2024-0436`); no vulnerability finding was reported.

The prior 0.3.7 DEB, manifest, SBOM and checksums remain under `target/release-artifacts/0.3.7/`. A 0.3.8 package must be rebuilt from the committed source increment before its manifest can be treated as final. The package remains unsigned. Browser evidence uses synthetic data and is stored under `docs/evidence/`.

## Release gate

FR-01 retains its accepted local TASK-003.2 gate. FR-02, FR-03, FR-04, FR-05, FR-08 and FR-09 are PARTIAL. FR-06 and FR-07 are NOT STARTED. FR-10 is NOT READY. Detailed criteria and remaining work are in [RELEASE_READINESS_MATRIX.md](RELEASE_READINESS_MATRIX.md).

No privileged runtime test, configuration Apply, firewall/routing change, service installation, production deployment, performance qualification, broad kernel/OS compatibility run, or signed release was performed. No host network configuration or running network service was changed. This report therefore does not claim Release Candidate 1.0 or production acceptance.

## Artifacts

- [Release readiness matrix](RELEASE_READINESS_MATRIX.md)
- [Security acceptance report](SECURITY_ACCEPTANCE_REPORT.md)
- [Compatibility matrix](COMPATIBILITY_MATRIX.md)
- [Deployment guide](DEPLOYMENT_GUIDE_RU.md)
- [Administrator guide](ADMINISTRATOR_GUIDE_RU.md)
- [Release notes](RELEASE_NOTES.md)
- [FR-02 typed expression projection report](FR02_TYPED_EXPRESSION_IMPLEMENTATION.md)
- [Configuration engine implementation note](CONFIGURATION_ENGINE_IMPLEMENTATION.md)
- [Configuration revision implementation report](CONFIGURATION_REVISION_IMPLEMENTATION.md)
- Prior-version SBOM, package, manifest, and checksums: `target/release-artifacts/0.3.7/`
