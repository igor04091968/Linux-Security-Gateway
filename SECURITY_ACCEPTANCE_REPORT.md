# Security acceptance — LSG Release Program 1.0

**Status: PARTIAL.** This is a local code/build review of the 0.3.7 implementation increment, not production acceptance.

## Verified controls

- Discovery features are explicit opt-ins and remain disabled by default.
- The API requires an authenticated session and server-side permissions for candidate and diagnostics operations. Candidate writes also require CSRF validation and object-type role checks.
- Candidate bodies, object counts, issue counts, page sizes, SQLite input, draft count (100), and total draft storage (64 MiB) are bounded. Candidate data and its audit record commit in one database transaction.
- Periodic monitoring reads consume only fixed, size-limited `/proc` files. They do not write audit rows or log metric values; the metrics endpoint is session-protected.
- The candidate engine has no host apply path, Netlink write path, shell execution, ownership transfer, or running-revision commit. The running state is explicitly `not_adopted`.
- Netlink discovery uses fixed read-only dump builders. API and WASM dependency-boundary checks pass.
- nftables expression projection is bounded per expression and dump; unknown attribute values and raw frames remain local to the agent. IPC/API expose only typed known fields, and unknown semantics retain the OPAQUE/PARTIAL state.
- The API rejects root and network administration capability. The agent self-test did not open a Netlink socket or execute privileged operations.
- DEB and systemd validation ran in a temporary package tree; the package and service units were not installed or started.
- Browser tests use synthetic data. Application diagnostics do not intentionally expose raw Netlink datagrams or candidate values in audit events.
- The nftables UI projection was exercised with test-only synthetic API interception in DEMO browser tests; no fallback was added to application code.

## Not accepted / NOT TESTED

- No runtime privileged behavior, live Apply, rollback, watchdog, transaction recovery, SSH-path protection, or management-path preservation was tested or implemented.
- No install/upgrade/remove or live systemd lifecycle was tested.
- No production host, production proxy, or production network was contacted or modified.
- No independent application security assessment, penetration test, WCAG audit, load/performance test, multi-kernel test, or full secret-canary test was run.
- nftables semantic completeness and conntrack runtime access/oracle remain open; see the subsystem reports.

## Network change statement

During this increment, no interface, address, route, rule, neighbour table, firewall, namespace, sysctl, service, SSH, DNS, or proxy configuration was changed. The only package operation was local DEB assembly and inspection under the repository's `target/` directory.

Security acceptance for release remains BLOCKED on FR-06/FR-07 implementation and the separate runtime gates in [ACCEPTANCE_CRITERIA.md](ACCEPTANCE_CRITERIA.md).
