# FR-02 `rt` projection — 0.3.31

**Status:** implemented with deterministic fixtures; full release remains PARTIAL.

This increment adds bounded typed projection for nftables `rt` expressions in the existing raw-first Netfilter decoder. Wire layout and key handling were checked against Linux v6.12 [`nft_rt.c`](https://github.com/torvalds/linux/blob/v6.12/net/netfilter/nft_rt.c) and the [`NFTA_RT_*` UAPI](https://github.com/torvalds/linux/blob/v6.12/include/uapi/linux/netfilter/nf_tables.h).

Both `KEY` and `DREG` are BE32 Netlink attributes. The projection recognizes `classid`, `nexthop4`, `nexthop6`, `tcpmss`, and `xfrm`. It checks the destination register against each key's result width: 4, 4, 16, 2, and 1 byte respectively. It retains source attribute order and does not interpret register contents, perform a route lookup, or claim the packet's effective route. Key availability can depend on kernel configuration; the decoder does not infer configuration from an absent expression.

Unknown keys/attributes, duplicates, wrong widths or byte order, missing fields, invalid register IDs, and register-window overflow keep the projection incomplete. Unknown NLA values remain agent-local in the bounded raw capture; unknown values are not exposed as public raw bytes. IPC v8, the fixed read-only request allowlist, and the shared transport are unchanged.

## Validation

- Offline fixtures cover all five keys, attribute order, register-window edge conditions, unknown keys and attributes, duplicate fields, malformed widths/byte order, and missing required attributes.
- Browser fixtures render a synthetic `rt` projection at desktop and mobile sizes; they do not alter normal-mode or runtime data sources.
- Full `scripts/ci.sh` completed with exit code 0. The workspace ran 182 Rust tests; fmt, strict native/WASM Clippy, release/WASM builds, dependency-boundary checks, package validation, Playwright and HTTPS regression passed.
- `cargo audit` found no known vulnerable dependencies and retained the existing allowed warning for unmaintained transitive `paste 1.0.15` (`RUSTSEC-2024-0436`).
- Ten local sequential read-only nftables API attempts returned structured `PermissionDenied`; the independent native oracle returned the same status. No successful live `rt` record was available, so runtime projection remains NOT TESTED.
- Synthetic browser screenshots: [`1440×900`](docs/evidence/nftables-rt-synthetic-1440x900.png) and [`390×844`](docs/evidence/nftables-rt-synthetic-390x844.png).
- Clean-source Ubuntu 24.04 amd64 DEB/SBOM were assembled from documentation commit `1563db71c51ff960a028f34341587b0e744e8c77`; the manifest records `source_tree_dirty=false`. DEB SHA-256: `32150f6279c9d8c515bc43582474a488479081c64f7b330b47fbc6d0e0aa07fd`; SPDX SBOM SHA-256: `c0089ace4f5f0540bd3b556bfc1ca05fa56186b7d8f1e7c31044b436976ff113`. All `SHA256SUMS` entries and package metadata verified. The package is unsigned and uninstalled.

## Limits

Successful live Netfilter collection remains unverified because local read-only dumps return `PermissionDenied`. No firewall, route, interface, namespace, service, or system configuration was changed. FR-02 and Release Candidate acceptance remain PARTIAL.
