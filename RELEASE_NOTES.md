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

Verification for version 0.3.8: 130 workspace tests passed; Rust and WASM strict Clippy, release and WASM builds, package validation and dependency audit completed. The browser and HTTPS suites passed after updating the version assertion and widening the configuration editor. `scripts/ci.sh` passed all checks in a previous 0.3.8 attempt up to the browser stage; the final aggregate rerun was terminated during API tests (SIGTERM), so the aggregate command is not claimed PASS. `cargo audit` reported only the existing unmaintained `paste 1.0.15` advisory; no known vulnerability was reported. Details and limits are in `CONFIGURATION_REVISION_IMPLEMENTATION.md`.

## Release status: PARTIAL

This build is not RC 1.0 and is not signed. Full firewall expression semantics and independent runtime oracle, conntrack kernel permission/oracle, FR-04 network monitoring/drift, full FR-05 ownership and conflict engine, FR-06 management, FR-07 safe apply, FR-09 UI completion and multi-platform/production acceptance remain open. DEB installation, service start, upgrade, rollback and removal were not tested.

No production network configuration was changed.
