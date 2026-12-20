# LSG 0.3.7 — local release-program build

## Included

- Raw-first, bounded, read-only native nftables discovery prototype.
- Read-only IPv4/IPv6 conntrack inventory prototype.
- Partial authenticated local `/proc` monitoring sampler, stale status, Prometheus metrics and explicit synthetic DEMO.
- Ubuntu 24.04 amd64 DEB assembly, systemd unit files, SPDX 2.3 SBOM and SHA-256 manifest.
- Typed bounded candidate configuration model, schema/reference validation, semantic diff and audited SQLite draft store (maximum 100 drafts / 64 MiB). No system apply operation is available.
- Structured, bounded nftables expression attribute projection for the six decoder-supported expression families; unsupported expression values remain opaque and raw messages remain agent-local.
- Typed IPC protocol v7. No kernel mutation or Apply operation is available.

## Verification

The local `scripts/ci.sh` passed on this source tree: formatting, strict Clippy, 126 Rust tests, release builds, WASM build, package/boundary checks, cargo audit, Playwright and HTTPS regression. Follow-up browser smoke exercised 10 read-only nftables cycles; each returned structured `PermissionDenied`, and the independent native oracle was also denied. The audit reports one allowed unmaintained `paste 1.0.15` advisory (`RUSTSEC-2024-0436`); it reported no known vulnerability for the locked dependency set.

## Release status: PARTIAL

This build is not RC 1.0 and is not signed. Full firewall expression semantics and independent runtime oracle, conntrack kernel permission/oracle, FR-04 network monitoring/drift, complete FR-05 revision/ownership engine, FR-06 management, FR-07 safe apply, FR-09 UI completion and multi-platform/production acceptance remain open. DEB installation, service start, upgrade, rollback and removal were not tested.

No production network configuration was changed.
