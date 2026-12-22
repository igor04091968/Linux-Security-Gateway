# FR-02 `tproxy` projection — 0.3.35

**Status:** PARTIAL. Structural projection, fixtures and synthetic browser coverage pass. The local kernel denied unprivileged Netfilter reads, so live projection is not verified.

**Baseline:** `165858875e2f8bee4395cb4cc43afed968c2caea`  
**Implementation commit:** `0a3038d19ef4a4d21326a5d61a84689a46d48768`

The projection was checked against Linux v6.12 [`nft_tproxy.c`](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/net/netfilter/nft_tproxy.c?h=v6.12) and [`nf_tables.h`](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/include/uapi/linux/netfilter/nf_tables.h?h=v6.12). It reads the target family and optional address/port register IDs as BE32, preserves their input order, and validates required fields, duplicates, unknown attributes, flags and register bounds.

Supported target families are `unspec`, IPv4 and IPv6. Linux requires at least an address or port register; `unspec` cannot carry an address register. Address registers are checked for 4-byte IPv4 or 16-byte IPv6 windows, and port registers for 2 bytes. Values stored in those registers are not available to this projection. It also does not cross-check the enclosing rule family or prerouting-hook requirement; those are rule/chain-context checks outside this expression projection.

## Validation

- Offline tests cover IPv4, IPv6, port-only `unspec`, missing/duplicate fields, unknown attributes and families, malformed widths/byte order, the `unspec`/address conflict, and invalid IPv6-address and port register bounds.
- Synthetic browser checks passed at 1440×900 and 390×844. Captures: [`desktop`](docs/evidence/nftables-tproxy-synthetic-1440x900.png), [`mobile`](docs/evidence/nftables-tproxy-synthetic-390x844.png).
- Full `scripts/ci.sh` exited 0 with 190 Rust tests. Fmt, strict native/WASM Clippy, release/WASM builds, dependency-boundary checks, audit, package validation, Playwright and HTTPS regression passed.
- `cargo audit` found no known vulnerable dependencies. It retained the existing warning for unmaintained transitive `paste 1.0.15` (`RUSTSEC-2024-0436`).
- Ten sequential local nftables and ten conntrack API reads returned structured `PermissionDenied`. The independent nftables oracle also returned `PermissionDenied`; the conntrack oracle was unavailable. No live `tproxy` projection was received.
- A clean-source Ubuntu 24.04 amd64 DEB/SBOM was built from documentation commit `f8fad9e0c070fd1565176c3c9a33ec40c8001a52`; the manifest records `source_tree_dirty=false`. DEB SHA-256: `7ab71076c71616c57f5afc44251625e1b0a0be237984824f48542243326e5651`; SPDX SBOM SHA-256: `46881992162ea02de9a68eb877f56223e08a00175948dfe242bbc41a3bef78b6`. `SHA256SUMS` and DEB metadata verified. Package is unsigned and uninstalled.

No packet data is read or evaluated and no rule is applied. No system, Netfilter or network state was changed. FR-02 and Release Candidate acceptance remain PARTIAL.
