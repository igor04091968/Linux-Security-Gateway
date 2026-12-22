# FR-02 nftables `dup` projection — 0.3.37

**Status:** PARTIAL. The bounded structural projection and synthetic browser fixture pass. The local kernel denies unprivileged Netfilter reads, so live `dup` records were not observed.

**Baseline:** `8fbb7fca47bd7f59641b4a39f840ec46b8d697ab`  
**Implementation commit:** `243064a7e218cab39911ab15fb8c746d6f65b2ce`

The projection covers Linux v6.12 `NFTA_DUP_SREG_ADDR` and `NFTA_DUP_SREG_DEV`. It reads the source-register identifiers as BE32, preserves attribute order, checks duplicate and unknown fields and the register window, and retains unsupported/malformed attributes as opaque with an incomplete projection. Because the enclosing ruleset family is not passed to this expression projector, an address register is conservatively checked against the largest supported IPv6 address window. Device-only form is accepted structurally for the netdev-family case. Register contents, rule semantics, and target-device behavior are not evaluated.

## Validation

- Two focused `lsg-netfilter` tests passed: supported address/device register combinations, absent/duplicate/unknown fields, malformed widths/byte-order flags, and invalid register windows.
- Full `scripts/ci.sh` exited 0: 194 Rust tests; fmt; strict native and WASM Clippy; release and WASM builds; dependency boundary checks; `cargo audit`; package validation; Playwright; and HTTPS regression passed.
- Synthetic browser verification passed at 1440×900 and 390×844. Evidence: [`desktop`](docs/evidence/nftables-dup-synthetic-1440x900.png), [`mobile`](docs/evidence/nftables-dup-synthetic-390x844.png).
- Ten local nftables API cycles returned structured `PermissionDenied`; the independent nftables oracle was also denied. Ten conntrack API cycles returned structured `PermissionDenied`; its independent oracle was unavailable. These checks verify the denied-read path only.
- `cargo audit` reported no known vulnerable dependencies and retained the existing allowed `paste 1.0.15` unmaintained-crate warning (`RUSTSEC-2024-0436`).
- A clean-source Ubuntu 24.04 amd64 DEB/SBOM was built from documentation commit `93ed906f57e4cac6cc40c44b99ec06b25eae67b3`; `source_tree_dirty=false`. DEB SHA-256: `66af822d9e8a7bbb2902bded9bf1cfd461456de3845e116ec826b8df2322de48`; SPDX SBOM SHA-256: `f878087598463bc438ac8e5aaa59f394775b0e87887b07e3af8b3fab6eb21b31`. `SHA256SUMS` and package metadata/systemd validation passed. Package is unsigned and uninstalled.

No firewall, network, namespace, service, or host configuration was changed. FR-02 and Release Candidate acceptance remain PARTIAL.
