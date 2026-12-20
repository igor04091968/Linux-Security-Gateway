# FR-02 — bounded typed nftables expression projection

**Status:** implementation increment verified; FR-02 remains **PARTIAL**.  
**Version:** 0.3.7 · **Date:** 2026-12-20  
**Baseline:** `6ae0cb1c914654d099d2fdd2a6095b8d936bd554`

## Change

The raw-first decoder now projects known fields from `bitwise`, `cmp`, `immediate`, `lookup`, `meta`, and `payload` expressions. It preserves source order and duplicate fields in the typed view. Long data is bounded; unknown attributes expose their type and an opaque marker without copying their raw values into IPC/API. The exact datagrams remain in the existing bounded, short-lived agent capture.

Projection limits are 32 attributes per expression, 16 expressions per rule, and 128 attribute details per rules dump. Any field/name/value truncation marks the projection opaque, which keeps the record/subsystem partial. Rules remain OPAQUE because full register dataflow, verdict/action interpretation, and NAT semantics are not implemented.

`FirewallRecord` carries the additive `expression_details` DTO; agent/API IPC protocol is bumped to v7. Tokio `sync` is explicitly enabled because the agent uses Tokio semaphores to bound concurrent discovery requests.

## Verification

- `lsg-netfilter`: 15 tests pass, including known and unknown expressions, duplicate/order preservation, oversized values and projection bounds.
- `lsg-agent`: 43 unit tests plus 1 UDS protocol test pass, including the per-dump 128-field cap and opaque partial state.
- Full workspace CI on 0.3.7: 126 Rust tests, fmt, strict Clippy, release, WASM, dependency boundary checks, DEB/SBOM validation, cargo audit, Playwright and HTTPS regression passed.
- A follow-up Playwright run passed with a test-only synthetic API fixture. Desktop 1440×900 and mobile 390×844 screenshots are [desktop](docs/evidence/nftables-expression-synthetic-1440x900.png) and [mobile](docs/evidence/nftables-expression-synthetic-390x844.png). The fixture source is visibly `synthetic_browser_fixture` under DEMO mode.
- Ten sequential local unprivileged API cycles each returned structured `PermissionDenied`, zero readable rules, and 28–40 ms response duration. Direct `nft -j list ruleset` also returned `PermissionDenied`. Counts were stable because every attempt was denied; this does not count as a successful runtime inventory or native comparison.
- `cargo audit` reported no known vulnerabilities and retained the existing unmaintained `paste 1.0.15` warning (`RUSTSEC-2024-0436`).

## Remaining FR-02 work

Full expression/NAT/counter/set/map/verdict-map/flowtable semantics, successful independent native oracle comparison, runtime data verification, multi-kernel compatibility, and the complete failure-injection corpus remain open. This increment does not claim FR-02 PASS or Release Candidate readiness.

No Netlink write request, firewall change, privileged operation, package installation, or production access was performed.
