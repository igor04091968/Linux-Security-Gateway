# FR-02 `numgen` projection — 0.3.32

**Status:** implementation and offline/browser checks pass; live Netfilter projection remains unverified.

This increment adds a bounded structural projection for nftables `numgen` expressions in the existing raw-first decoder. The layout was checked against Linux v6.12 [`nft_numgen.c`](https://github.com/torvalds/linux/blob/v6.12/net/netfilter/nft_numgen.c) and the [`NFTA_NG_*` UAPI](https://github.com/torvalds/linux/blob/v6.12/include/uapi/linux/netfilter/nf_tables.h). The local kernel headers are version 6.12.120.

The kernel dump emits `DREG`, `MODULUS`, `TYPE`, and `OFFSET` as BE32. The projection preserves NLA order, names `incremental` and `random`, checks the destination register, requires all four dump fields, rejects zero modulus and unknown modes, and verifies that `offset + modulus - 1` does not overflow u32. It reports configured parameters only; it does not generate values, inspect register contents, or infer rule behavior. Unknown/deprecated attributes, duplicates, malformed widths, missing byte-order flags, and invalid ranges leave the projection incomplete. Raw attributes remain within the bounded agent capture; IPC v8 and the fixed read-only transport are unchanged.

## Validation

- Offline fixtures cover both modes, source-order preservation, the final valid register, overflow, zero modulus, missing and duplicate fields, unknown attributes/modes, and malformed byte-order/width.
- Browser fixtures render the synthetic expression at 1440×900 and 390×844. They use demo-only synthetic data.
- Full `scripts/ci.sh` completed with exit 0: 184 Rust tests, fmt, strict native/WASM Clippy, release/WASM builds, dependency-boundary checks, `cargo audit`, DEB validation, Playwright, and HTTPS regression passed.
- Audit found no known vulnerable dependencies and retained the allowed warning for unmaintained transitive `paste 1.0.15` (`RUSTSEC-2024-0436`).
- Ten local read-only nftables API attempts returned structured `PermissionDenied`; the independent native oracle returned the same status. No live `numgen` record was decoded. Conntrack also returned `PermissionDenied` in all ten browser API cycles; its independent oracle is unavailable.
- Browser screenshots contain synthetic demo data: [`1440×900`](docs/evidence/nftables-numgen-synthetic-1440x900.png) and [`390×844`](docs/evidence/nftables-numgen-synthetic-390x844.png). Both were inspected after capture.
- Clean-source Ubuntu 24.04 amd64 DEB/SBOM were assembled from documentation commit `24daea5bd4561f7e94efd8dde75b2e84339666aa`; the manifest records `source_tree_dirty=false`. DEB SHA-256: `c0809b6eb4cff29886d53df892408ae519bd2e05ea6177541bedac3b3478d9e0`; SPDX SBOM SHA-256: `52c23b7c8670efd008c09ed59c55ac91b0a72ccdffbbb2d2081df6607bd25076`. All `SHA256SUMS` entries and package metadata verified. The package is unsigned and uninstalled.

## Limits

Live Netfilter collection returned `PermissionDenied` in this development environment, so runtime projection is NOT TESTED. No firewall, route, interface, namespace, service, or system configuration was changed. FR-02 and Release Candidate acceptance remain PARTIAL.
