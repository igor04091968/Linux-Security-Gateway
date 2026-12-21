# FR-02 nftables `byteorder` projection — 0.3.27

**Status: implementation and offline validation PASS; live firewall discovery remains PARTIAL.**

## Change

Added a bounded typed projection for nftables `byteorder` expressions in the existing shared read-only collector. It validates the required source/destination register, operation, byte length, and element size fields; accepts `ntoh`/`hton`, lengths 1–255, element sizes 2/4/8, and register-window bounds. Register IDs remain references: the projection does not read or infer register contents. Unknown, duplicated, malformed, or invalid fields preserve the raw attributes and leave the enclosing discovery incomplete. No IPC version or transport change was needed (IPC v8 remains in use).

The layout was checked against Linux v6.12 `net/netfilter/nft_byteorder.c` and `net/netfilter/nf_tables_api.c`. The UAPI comment lists sizes 2 and 4, while the kernel initializer also accepts 8; validation follows the implementation. The kernel does not require `len` to be divisible by `size`, so the decoder does not impose that restriction. The inspected source copies were kept under `/tmp` and are not repository artifacts.

## Evidence

- Production change: commit `b8edbd85a586ef65f6bda8aa7a5cf6fe72b82635`.
- Two deterministic `lsg-netfilter` tests cover valid values including size 8 and rejection/opaque behavior for invalid bounds and malformed fields; crate suite: 39 tests.
- Synthetic Browser evidence: `docs/evidence/nftables-byteorder-synthetic-1440x900.png` and `docs/evidence/nftables-byteorder-synthetic-390x844.png`.
- Full `scripts/ci.sh`: PASS, 177 workspace Rust tests; fmt, strict Rust/WASM Clippy, release/WASM builds, dependency-boundary checks, package validation, Playwright Browser checks, and HTTPS regression passed.
- `cargo audit`: no known vulnerable dependencies; one allowed unmaintained dependency warning remains for transitive `paste 1.0.15` (`RUSTSEC-2024-0436`).
- Ten sequential local nftables API reads and ten conntrack reads returned structured `PermissionDenied`. The independent nftables oracle also returned `PermissionDenied`; the conntrack oracle was unavailable. These results verify the denied path only, not successful live collection.
- Clean-source Ubuntu 24.04 amd64 package: built from documentation commit `c409da741673ea78f7de3b8897c89e400235615e`, manifest `source_tree_dirty=false`. DEB SHA-256 `ca466d19b44e21c3165240fcb02077036cbf5e7127e2fff5b5f431d02ba4ba50`; SPDX SBOM SHA-256 `87286b095afb31c2bdf88ed11bd4b37579e9c7f9fdecaf8ffee0f8d052965395`; all entries in `SHA256SUMS` verified. The package is unsigned and was not installed.

No firewall, conntrack, network, namespace, or service state was changed. FR-02 remains PARTIAL pending successful live discovery and oracle comparison, as well as the remaining expression/object coverage listed in `RELEASE_READINESS_MATRIX.md`.
