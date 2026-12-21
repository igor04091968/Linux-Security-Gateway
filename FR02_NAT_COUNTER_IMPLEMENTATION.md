# FR-02 — bounded nftables NAT and counter projection

**Version:** 0.3.11  
**Baseline:** `bda8de86b591a3f9c05bd0542a2ed545951cdd2f`  
**Status:** partial FR-02 increment.

## Change

The shared `lsg-netfilter` decoder now recognizes bounded attributes from the kernel's `nat` and `counter` rule expressions. NAT exposes only its SNAT/DNAT type, IPv4/IPv6 family, register identifiers and range flags. Counter exposes per-rule byte and packet values as decimal text, retaining all `u64` bits. The existing expression DTO, typed IPC v8 and Leptos expression display carry these fields; no new receive path or request type was added.

The projection validates NLA flags, numeric widths, enum values and duplicate fields. A counter is incomplete if either byte or packet count is absent. Unknown fields and unsupported values stay opaque. Register identifiers describe where nftables reads data; this increment does not follow register assignments or infer translated addresses. Rules remain read only and retain the existing opaque rule-level status.

## Focused verification

- The netfilter crate's 19 tests cover wide counters, absent counter fields, SNAT/DNAT and address families, registers, flags, duplicates, unknown fields, malformed widths, NLA flags and typed decoding from native-endian NLA bytes.
- Full `scripts/ci.sh` passed with exit 0: 140 workspace tests, fmt, strict Rust/WASM Clippy, release/WASM builds, dependency boundaries, cargo audit, package validation, Playwright and HTTPS regression.
- Browser verification checked synthetic NAT/counter display at 1440×900 and 390×844. The mobile expression-column screenshot is `docs/evidence/nftables-expression-nat-mobile-390x844.png`.
- Ten local unprivileged runtime cycles and the independent `nft` oracle returned structured `PermissionDenied`. No live nftables data was obtained; the smoke verifies error handling only.
- The Ubuntu 24.04 amd64 DEB, SPDX 2.3 SBOM and SHA-256 manifest validate from clean source commit `ac99172b8b5f4ff31e4899aee5091157b3905d62` (`source_tree_dirty=false`). DEB SHA-256: `84dd97f74e74b3c7b7eaef2c5f84a7121ff4719babf29f2f2c88406ba0e1c739`; SBOM SHA-256: `8e94c654d3819d20635c1fc4185eef036966c0cfc61cc2ceb26c34aa52a35cf0`. The package is unsigned and was not installed.

## Limits

This is structural projection, not an nftables interpreter. It does not evaluate packet registers, address values, port ranges, NAT behavior, named counter objects, verdict flow or flowtable associations. Live Netfilter read access remains dependent on local kernel permissions; no privileged fallback is provided. FR-02 and Release Program 1.0 remain PARTIAL.

No firewall, route, interface, namespace, service or production state was changed.
