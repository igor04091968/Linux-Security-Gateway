# FR-02 `socket` projection — 0.3.36

**Status:** PARTIAL. Structural projection, offline tests and synthetic browser checks pass. The current kernel denied unprivileged Netfilter reads, so live data is not verified.

**Baseline:** `f1b8cc85542b49a4cbec93d79c461ea35df0ea9e`  
**Implementation commit:** `0bdad7ce2a29d650b0d131926d02d45b8b260d5a`

The projection follows Linux v6.12 [`nft_socket.c`](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/net/netfilter/nft_socket.c?h=v6.12) and [`nf_tables.h`](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/include/uapi/linux/netfilter/nf_tables.h?h=v6.12). It reads key and destination register, plus the optional cgroup-v2 level, as BE32. Supported keys are `transparent`, `mark`, `wildcard`, and `cgroupv2`. Register windows are checked at 1, 4, 1 and 8 bytes respectively; cgroup-v2 requires a level no greater than 255, while other keys must omit it.

The expression projection does not inspect the socket or destination register values, and it does not validate the containing chain's family or hook restrictions. Unknown attributes and values remain opaque in the agent's raw snapshot and make the projection incomplete.

## Validation

- Offline fixtures cover all four keys, maximum cgroup-v2 level, missing and duplicate attributes, unknown keys/attributes, malformed widths and byte-order flags, incompatible levels and register-window failures.
- Synthetic browser checks passed at 1440×900 and 390×844. Captures: [`desktop`](docs/evidence/nftables-socket-synthetic-1440x900.png), [`mobile`](docs/evidence/nftables-socket-synthetic-390x844.png).
- Full `scripts/ci.sh` exited 0 with 192 Rust tests. Fmt, strict native/WASM Clippy, release/WASM builds, dependency-boundary checks, audit, package validation, Playwright and HTTPS regression passed.
- `cargo audit` found no known vulnerable dependencies. The existing unmaintained transitive `paste 1.0.15` warning remains (`RUSTSEC-2024-0436`).
- Ten local nftables API reads and ten conntrack API reads returned structured `PermissionDenied`. The independent nftables oracle also returned `PermissionDenied`; the conntrack oracle was unavailable. Live `socket` projection is NOT TESTED.
- A clean-source Ubuntu 24.04 amd64 DEB/SBOM was built from documentation commit `ea2940456c53a3ebb1869246708210eae11532f9`; the manifest records `source_tree_dirty=false`. DEB SHA-256: `9f22a0c3467d4da49dc8a777d012a7dddde14c044e2d097ef4f779d6c1617353`; SPDX SBOM SHA-256: `bbd394a08657cb44c9b4c714b9263c69c1783bf9a9d1f88b6d7395283f3163b1`. `SHA256SUMS` and DEB metadata verified. Package is unsigned and uninstalled.

No packet or socket data is inspected and no rule is applied. No host network or service state was changed. FR-02 and Release Candidate acceptance remain PARTIAL.
