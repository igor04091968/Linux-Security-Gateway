# FR-02 nftables `fwd` projection — 0.3.38

**Status:** PARTIAL. Linux v6.12 structural projection, deterministic fixtures, and synthetic browser checks pass. Unprivileged live Netfilter reads remain denied.

**Baseline:** `8add5e2b9b3cb4b928e9a903dd34733a5620a736`

The projection follows Linux v6.12 [`nft_fwd_netdev.c`](https://github.com/torvalds/linux/blob/v6.12/net/netfilter/nft_fwd_netdev.c) and [`nf_tables.h`](https://github.com/torvalds/linux/blob/v6.12/include/uapi/linux/netfilter/nf_tables.h). It handles the device-only netdev forwarding form and the neighbor forwarding form with device register, address register and `NFPROTO_IPV4`/`NFPROTO_IPV6`. Source-register and protocol fields are validated as BE32; device and address register windows use the supported IPv4/IPv6 sizes. Input attribute order is preserved. Unknown, duplicate, malformed, unsupported and incomplete combinations make the projection incomplete while the agent-local raw snapshot retains the original fields.

The projection does not read register contents, inspect packet data, evaluate rule semantics, or verify the enclosing chain family/hook constraints. It never applies a rule.

## Validation

- Deterministic tests cover device-only, IPv4/IPv6 neighbor forms, input ordering, incomplete combinations, unsupported protocol, duplicate and unknown attributes, missing byte-order flags, malformed widths, and invalid register windows.
- Full `scripts/ci.sh` passed with 196 Rust tests, fmt, strict native/WASM Clippy, release/WASM builds, dependency boundaries, `cargo audit`, package validation, Playwright and HTTPS regression.
- Synthetic browser checks passed at 1440×900 and 390×844. Captures: [`desktop`](docs/evidence/nftables-fwd-synthetic-1440x900.png), [`mobile`](docs/evidence/nftables-fwd-synthetic-390x844.png).
- Ten local nftables API cycles returned structured `PermissionDenied`; the independent nftables oracle also returned `PermissionDenied`. Ten conntrack API cycles returned structured `PermissionDenied`; its independent oracle was unavailable. Successful live projection was not verified.
- `cargo audit` found no known vulnerable dependencies and retained the existing allowed `paste 1.0.15` warning (`RUSTSEC-2024-0436`).
- CI package metadata validation passed. A clean-source package/SBOM will be built from the documentation commit and its hashes added to this report.

No network, firewall, namespace, service, or host configuration changed. Release acceptance remains PARTIAL.
