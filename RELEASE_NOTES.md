# LSG 0.3.4 — local release-program build

## Included

- Raw-first, bounded, read-only native nftables discovery prototype.
- Read-only IPv4/IPv6 conntrack inventory prototype.
- Partial authenticated local `/proc` monitoring snapshot with explicit synthetic DEMO.
- Ubuntu 24.04 amd64 DEB assembly, systemd unit files, SPDX 2.3 SBOM and SHA-256 manifest.

## Verification

The local `scripts/ci.sh` passed on this source tree: formatting, strict Clippy, 105 Rust tests, release builds, WASM build, package/boundary checks, cargo audit, Playwright and HTTPS regression. The audit reports the allowed unmaintained `paste 1.0.15` advisory `RUSTSEC-2024-0436`.

## Release status: PARTIAL

This build is not RC 1.0 and is not signed. Firewall expression semantics and independent runtime oracle, conntrack kernel permission/oracle, FR-04 network monitoring, FR-05 configuration engine, FR-06 management, FR-07 safe apply, FR-09 UI completion and multi-platform/production acceptance remain open. DEB installation, service start, upgrade, rollback and removal were not tested.

No production network configuration was changed.
