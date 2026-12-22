# Security acceptance — LSG Release Program 1.0

**Status: PARTIAL.** This is a local code/build review through implementation version 0.3.40, not production acceptance.

## Verified controls

- Discovery features are explicit opt-ins and remain disabled by default.
- The API requires an authenticated session and server-side permissions for candidate and diagnostics operations. Candidate writes also require CSRF validation and object-type role checks.
- Candidate bodies, object counts, issue counts, page sizes, SQLite input, draft count (100), and total draft storage (64 MiB) are bounded. Candidate data and its audit record commit in one database transaction.
- Periodic monitoring reads consume only fixed, size-limited `/proc` files. They do not write audit rows or log metric values; the metrics endpoint is session-protected.
- Candidate confirmation creates an immutable local desired revision through an atomic CAS and audit transaction. The observed running state remains `not_adopted`; this action has no host apply path, Netlink write, shell execution, or ownership transfer.
- Desired revision history is capped at 1,000 revisions / 256 MiB. SQLite triggers reject revision row mutation/deletion and mutation of committed candidates.
- Netlink discovery uses fixed read-only dump builders. API and WASM dependency-boundary checks pass.
- nftables expression projection is bounded per expression and dump; unknown attribute values and raw frames remain local to the agent. IPC/API expose only typed known fields, and unknown semantics retain the OPAQUE/PARTIAL state.
- The 0.3.9 nftables set/map projection retains ordered, bounded metadata and element fields. Duplicate and truncated data is marked OPAQUE/PARTIAL; key/data bytes are hex, and raw datagrams are never sent through API. Ten local unprivileged runtime reads and the independent oracle returned `PermissionDenied` without privilege escalation.
- The 0.3.10 projection handles supported `KEY_END` data as a bounded hex endpoint and shows interval ranges in the UI. Unknown nested values and out-of-bound data remain OPAQUE/PARTIAL.
- The 0.3.11 projection reads only bounded native NAT expression fields and per-rule u64 counters. Register IDs are shown without resolving packet dataflow; malformed, duplicated, flagged, or unknown values remain incomplete and rule records remain read only.
- The 0.3.12 projection exposes a bounded subset of `immediate` verdict codes and chain references. Unknown/duplicate fields and incomplete jump targets stay OPAQUE/PARTIAL; no execution or write operation is enabled.
- Version 0.3.13 flowtable nested decoding has explicit byte, device and field limits. Malformed NLA framing, unknown flags, duplicate singleton values and unsupported attributes mark the record partial; raw attributes stay agent-local.
- Version 0.3.14 chain projection bounds hook/device/counter fields. Unknown policies, hook values, duplicate fields, malformed counter widths, oversized nested attributes and unknown NLA stay partial; counter values remain 64-bit decimal strings.
- The API rejects root and network administration capability. The agent self-test did not open a Netlink socket or execute privileged operations.
- DEB and systemd validation ran in a temporary package tree; the package and service units were not installed or started.
- Browser tests use synthetic data. Application diagnostics do not intentionally expose raw Netlink datagrams or candidate values in audit events.
- The nftables UI projection was exercised with test-only synthetic API interception in DEMO browser tests; no fallback was added to application code.
- Version 0.3.29 updates `rpassword` to 7.5.0 for GHSA-2p6r-x3vv-xqm2 and generates the dummy password used for login timing equalization with the OS RNG. GitHub Actions now grants only `contents: read` and installs `ripgrep`, required by the repository validation scripts.
- The public GitHub CodeQL scan reported hard-coded cryptographic values in fixed test credentials/nonces and zero-initialized buffers that are fully overwritten before use. Manual review found no deployable credentials in these findings; the production dummy-password literal was removed. Detailed scan state is recorded in [SECURITY_SCAN_REPORT.md](SECURITY_SCAN_REPORT.md); alerts remain visible pending a fresh scan of the remediation commit.
- Local `scripts/ci.sh` passed on 0.3.36 with 192 Rust tests, fmt, strict Clippy, release/WASM, browser, HTTPS, dependency audit and package validation. `cargo audit` reported no known vulnerabilities; the existing unmaintained `paste 1.0.15` warning remains. Ten local nftables and conntrack API requests returned `PermissionDenied`, so successful live expression projection remains NOT TESTED.
- Version 0.3.31 adds a bounded nftables `rt` expression projection. The five recognized keys and key-dependent result widths are checked; register contents and effective routes are not evaluated. Ten local reads and the native oracle returned `PermissionDenied`, so successful live Netfilter decoding remains unverified.
- Version 0.3.32 adds a bounded nftables `numgen` projection. It reports configured mode/register/modulus/offset, validates dump fields and overflow, and never evaluates generated values. Full CI passed; local live reads remained `PermissionDenied`. This does not change the read-only Netfilter request allowlist.
- Version 0.3.33 adds bounded structural projection for Jenkins and symmetric `hash` modes. It preserves the optional/absent seed and zero offset, validates mode-specific fields and register windows, and does not hash packet data. Full CI passed; local live reads remained `PermissionDenied`.
- Version 0.3.34 adds a bounded `synproxy` dump projection for MSS, window scale and supported option flags. It describes ruleset parameters without packet processing. Full CI and synthetic desktop/mobile browser checks passed; live data remained unavailable due to `PermissionDenied`.
- Version 0.3.35 adds a bounded `tproxy` projection for target family and address/port register IDs. It validates wire fields and register windows without reading register values. Full CI and synthetic desktop/mobile browser checks passed; live Netfilter reads remained `PermissionDenied`.
- Version 0.3.36 adds a bounded `socket` projection for supported keys and cgroup-v2 level. It validates BE32 fields and key-specific register lengths without inspecting socket data. Full CI passed; live Netfilter reads remained `PermissionDenied`.

## Not accepted / NOT TESTED

- No runtime privileged behavior, live Apply, rollback, watchdog, transaction recovery, SSH-path protection, or management-path preservation was tested or implemented.
- No install/upgrade/remove or live systemd lifecycle was tested.
- No production host, production proxy, or production network was contacted or modified.
- No independent application security assessment, penetration test, WCAG audit, load/performance test, multi-kernel test, or full secret-canary test was run.
- GitHub hosted `local-validation` and the CodeQL analyses passed on commit `d162020fac74c9ddfff8532a271bf8fb5c33b066`. Dependabot marked the `rpassword` alert fixed, Secret Scanning reports zero alerts, and the CodeQL workflow-permissions alert is fixed. The published scan reported 37 hard-coded-value alerts in test fixtures and overwritten buffers. Source remediation is now local and awaits a hosted rescan; see [SECURITY_SCAN_REPORT.md](SECURITY_SCAN_REPORT.md). The public dashboard is not yet clean.
- nftables semantic completeness and conntrack runtime access/oracle remain open; see the subsystem reports.

## Network change statement

During this increment, no interface, address, route, rule, neighbour table, firewall, namespace, sysctl, service, SSH, DNS, or proxy configuration was changed. The only package operation was local DEB assembly and inspection under the repository's `target/` directory.

Security acceptance for release remains BLOCKED on FR-06/FR-07 implementation and the separate runtime gates in [ACCEPTANCE_CRITERIA.md](ACCEPTANCE_CRITERIA.md).


## CodeQL follow-up — 2026-12-23

The 37 hard-coded-value locations visible on the published 0.3.38 commit have been changed locally: fixed password fixtures are generated through the OS RNG, the dummy verification candidate is generated at runtime, and channel challenge nonces/test vectors are random. No CodeQL suppressions or dismissals were added. Commit `9528d40` was pushed after owner approval. GitHub CodeQL run 51175191485 succeeded and reduced 37 alerts to 3. The remaining test fixture was replaced locally in 0.3.40; that change needs a hosted rescan. Alert closure remains unverified and the security gate is PARTIAL. See [SECURITY_SCAN_REPORT.md](SECURITY_SCAN_REPORT.md).
