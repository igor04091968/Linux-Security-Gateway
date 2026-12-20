# LSG 0.3.8 — local release-program increment

## Included

- Raw-first, bounded, read-only native nftables discovery prototype.
- Read-only IPv4/IPv6 conntrack inventory prototype.
- Partial authenticated local `/proc` monitoring sampler, stale status, Prometheus metrics and explicit synthetic DEMO.
- Ubuntu 24.04 amd64 DEB assembly, systemd unit files, SPDX 2.3 SBOM and SHA-256 manifest.
- Typed bounded candidate configuration model, schema/reference validation, semantic diff and audited SQLite draft store (maximum 100 drafts / 64 MiB). No system apply operation is available.
- Structured, bounded nftables expression attribute projection for the six decoder-supported expression families; unsupported expression values remain opaque and raw messages remain agent-local.
- Typed IPC protocol v7. No kernel mutation or Apply operation is available.
- FR-05 now separates stored desired revisions from observed host configuration; validated drafts can be atomically committed to a bounded, immutable SQLite revision history. The endpoint explicitly reports `stored_desired_not_applied`; the host remains `not_adopted`.
- The Leptos configuration page can confirm a validated candidate as a local desired revision. It has no host Apply capability.

## Verification

Verification for version 0.3.8: `scripts/ci.sh` passed with 130 workspace tests, Rust and WASM strict Clippy, release and WASM builds, package validation, Playwright and HTTPS regression. `cargo audit` reported the existing unmaintained `paste 1.0.15` advisory and no known vulnerability. The local nftables runtime smoke was denied by the kernel for all 10 cycles; see `CONFIGURATION_REVISION_IMPLEMENTATION.md` for this boundary and remaining gaps.

## Release status: PARTIAL

This build is not RC 1.0 and is not signed. Full firewall expression semantics and independent runtime oracle, conntrack kernel permission/oracle, FR-04 network monitoring/drift, full FR-05 ownership and conflict engine, FR-06 management, FR-07 safe apply, FR-09 UI completion and multi-platform/production acceptance remain open. DEB installation, service start, upgrade, rollback and removal were not tested.

No production network configuration was changed.
