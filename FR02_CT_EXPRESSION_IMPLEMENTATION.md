# FR-02 nftables `ct` expression projection

**Version:** 0.3.22
**Status:** FR-02 PARTIAL
**Baseline:** `40ff413774b9da739d975ffd76fa2296fb53439c`
**Implementation commit:** `1112aeed6d85e81601cd9bf165e863daa466b700`

## Change

The agent now projects a bounded subset of nftables `ct` rule expressions through the existing expression-attribute DTO. The projection keeps source attribute order and uses the existing `decoded`/OPAQUE status. It does not change the Netlink transport, IPC v8, API schema, or read-only request allowlist.

The supported structural fields are key, source or destination register, and direction. Key and register IDs are read as BE32 with the kernel byte-order flag; direction is read as U8. Getter and setter modes are mutually exclusive. Getter keys and setter keys use separate allowlists, and direction is required, optional, or forbidden according to the selected key. `eventmask` is accepted only in setter mode. Values are named where known; unknown identifiers remain visible as numeric `unknown (...)` values with the expression marked incomplete.

The layout was checked against Linux v6.12 `include/uapi/linux/netfilter/nf_tables.h`, `net/netfilter/nft_ct.c`, and the expression dump registration in `net/netfilter/nf_tables_api.c`. This projection does not resolve registers to packet fields, interpret conntrack state changes, evaluate rule control flow, or claim that all kernel versions emit identical data.

Duplicate or unknown attributes, unsupported keys, malformed widths, incorrect byte-order flags, missing registers/keys, invalid direction values, and incompatible getter/setter combinations remain OPAQUE/PARTIAL. The original raw-first capture remains agent-local and is not sent through IPC or the Web API.

## Verification

- `lsg-netfilter`: 29 tests passed; strict crate Clippy passed.
- `scripts/ci.sh`: exit 0; 167 workspace Rust tests, formatting, strict Rust/WASM Clippy, release build, WASM build, dependency-boundary checks, audit, package validation, browser checks, and HTTPS regression passed.
- Synthetic expression fixture includes IPv6 source-address key, reply direction, and a destination register. Chromium screenshots were inspected at 1440×900 and 390×844: `docs/evidence/nftables-ct-expression-synthetic-1440x900.png` and `docs/evidence/nftables-ct-expression-synthetic-390x844.png`.
- Ten local nftables API cycles returned structured `PermissionDenied`; the native `nft` oracle was also denied. Ten conntrack API cycles returned structured `PermissionDenied`; the independent conntrack oracle was unavailable. These runs test error propagation, not successful live decoding or oracle agreement.
- `cargo audit` reported no known vulnerable dependency and retained the allowed unmaintained `paste 1.0.15` advisory (`RUSTSEC-2024-0436`).

The CI-generated DEB was assembled from a dirty working tree and is not a release artifact. A clean-source Ubuntu 24.04 amd64 rebuild from `f61f15fbef2939a358d402bc99df6360df7d94ee` records `source_tree_dirty=false`. Its DEB SHA-256 is `22c51b869192ddff4e4166184d5197006cda299eca5f2185cdd04bf7b90aaa30`; SPDX SBOM SHA-256 is `712fe27c83ea5a8d1653434233334d574391549095375d307543d3952d009d31`. `SHA256SUMS` verification passed. The unsigned package was not installed. No Netfilter state, network configuration, service, namespace, or production system was changed. FR-02 and Release 1.0 remain PARTIAL.
