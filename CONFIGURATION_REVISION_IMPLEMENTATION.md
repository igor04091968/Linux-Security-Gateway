# FR-05 — Local desired revision lifecycle

**Version:** 0.3.8  
**Status:** implementation increment; overall FR-05 remains PARTIAL.

## What changed

The configuration database now distinguishes the observed host state (`running_revision`) from the desired LSG model (`desired_revision`). `GET /api/v1/configuration/running` remains `not_adopted` until an actual read-only backend/adoption design exists. `GET /api/v1/configuration/desired` reports only the locally stored desired revision.

A candidate is created against the current desired revision. After offline schema/reference validation, an authenticated principal with both `config.edit` and `config.confirm` may commit it as an immutable child revision. The store verifies the model digest and object count again, re-runs validation, checks the base, and updates the revision row, desired pointer, candidate seal, and audit event inside one SQLite transaction. A stale candidate conflicts. Repeating a successful commit returns the existing revision. SQLite triggers protect immutable revision rows and committed candidate records. The history limit is 1,000 revisions / 256 MiB; it fails closed and does not prune history.

The API returns `stored_desired_not_applied` and `apply_available=false`. The Leptos page labels host and desired state separately and only shows the confirmation action for schema-valid candidates to authorized users. Browser regression checks that after local revision commit, the host state remains `not_adopted`.

## Verification boundary

This increment stores intent and audit data in the LSG SQLite database only. It sends no Netlink messages, executes no shell/system command, writes no host configuration, and makes no service or network changes. Offline validation is not target-kernel validation, ownership authorization, preflight, Apply, or rollback. No claim of RC 1.0 or production readiness follows.

See [ADR-020](ARCHITECTURE_DECISION_RECORDS.md#adr-020--desired-configuration-revision-chain) and [Configuration Engine status](CONFIGURATION_ENGINE_IMPLEMENTATION.md).

## Verification results

- 17 `lsg-security` tests and 35 `lsg-api` tests passed as part of the 130-test workspace run; tests include audit rollback, stale concurrent commit rejection, repeat-commit idempotency, immutable DB triggers, revision byte/count bounds, `config.confirm`/`config.edit` RBAC, CSRF and the observed-state split.
- `cargo fmt --check`, strict Clippy for backend and WASM, optimized backend/release builds, WASM build, package validation, `cargo audit`, Playwright and HTTPS regression passed across the final CI component runs. Playwright exercised the commit workflow and verified the host API still returns `not_adopted`.
- Ten local unprivileged nftables read attempts returned structured `PermissionDenied`; the independent native oracle was also denied. These cycles did not provide live nftables records and do not satisfy FR-02 runtime acceptance.
- One aggregate `scripts/ci.sh` rerun was terminated with SIGTERM during API tests. An earlier aggregate 0.3.8 run passed all pre-browser stages and reached Playwright, where a hard-coded 0.3.7 browser assertion failed; that assertion was made version-aware and the final browser/HTTPS run passed separately. The aggregate command is therefore **not reported as PASS**.
- Desktop screenshot: `docs/evidence/configuration-candidate-diff-1440x900.png`; mobile screenshot: `docs/evidence/configuration-candidates-390x844.png`. Both use the local synthetic account/model fixture.
