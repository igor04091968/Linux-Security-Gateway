# FR-02 `synproxy` projection — 0.3.34

**Status:** PARTIAL. Offline and browser checks pass. Current-kernel collection returned `PermissionDenied`, so live projection is not verified.

**Version:** 0.3.34  
**Baseline:** `4c2a3a88048e2cc416347b95611361acc38b9e04`  
**Implementation commit:** `47e78b4b39cca157588669d09dc4e455f201baee`

This increment adds a bounded structural projection for nftables `synproxy` expressions. Its dump layout was checked against Linux v6.12 [`nft_synproxy.c`](https://github.com/torvalds/linux/blob/v6.12/net/netfilter/nft_synproxy.c), [`NFTA_SYNPROXY_*`](https://github.com/torvalds/linux/blob/v6.12/include/uapi/linux/netfilter/nf_tables.h), and [`nf_synproxy.h`](https://github.com/torvalds/linux/blob/v6.12/include/uapi/linux/netfilter/nf_synproxy.h).

Linux dumps `MSS` as BE16, `WSCALE` as U8, and `FLAGS` as BE32; all three fields are emitted. The projection preserves attribute order, validates exact wire byte-order flags and widths, duplicate/missing/unknown attributes, and the kernel-supported option mask (`MSS`, `WSCALE`, `SACK_PERM`, `TIMESTAMP`). It reports configured values only. It does not inspect packets, synthesize SYN cookies, process traffic, or apply rules. IPC v8 and the shared read-only transport are unchanged.

## Validation

- Offline fixtures cover zero and all-known flags, MSS/scale values, ordering, missing and duplicate fields, unknown attributes, unsupported flag bits, and malformed byte order/width.
- Full `scripts/ci.sh` exited 0 with 188 Rust tests. Fmt, strict native/WASM Clippy, release and WASM builds, dependency-boundary checks, package validation, browser tests and HTTPS regression passed.
- `cargo audit` found no known vulnerable dependencies. It retained the existing unmaintained transitive `paste 1.0.15` warning (`RUSTSEC-2024-0436`). `cargo tree -i paste` traces it through `either_of`, Leptos, and Tachys.
- Browser screenshots contain only synthetic DEMO data at 1440×900 and 390×844; both were inspected: [`desktop`](docs/evidence/nftables-synproxy-synthetic-1440x900.png), [`mobile`](docs/evidence/nftables-synproxy-synthetic-390x844.png).
- The browser runtime harness made ten sequential local nftables requests and ten conntrack requests. All returned structured `PermissionDenied`; the independent nftables oracle also returned `PermissionDenied` and the conntrack oracle was unavailable. No live `synproxy` projection was received.
- A clean-source Ubuntu 24.04 amd64 DEB/SBOM was built from documentation commit `29a96014eb19fce412aa429c7e911f0e0332f9ff`; the manifest records `source_tree_dirty=false`. DEB SHA-256: `1e4bfc88748708d855c5d7eb9f05f26560c77c0109e7425b3bd372cac3107336`; SPDX SBOM SHA-256: `f572cf52e11e7258c9b51998458279787866ed70bb11e177213136a5c69a14c6`. `SHA256SUMS`, manifest and DEB metadata verified. Package is unsigned and uninstalled.

## Limits

Successful live Netfilter collection is not assumed. The projection only describes stored parameters; it makes no claims about loaded kernel support, runtime operation, or packet behavior. No system or firewall configuration is changed. FR-02 and Release Candidate acceptance remain PARTIAL.
