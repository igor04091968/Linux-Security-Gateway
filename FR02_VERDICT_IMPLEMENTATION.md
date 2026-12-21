# FR-02 — bounded nftables verdict projection

**Version:** 0.3.12
**Baseline:** current 0.3.11 documentation checkpoint
**Status:** partial FR-02 increment.

## Change

The shared `lsg-netfilter` decoder now projects nested verdict attributes from `immediate` expressions. It exposes supported nftables actions and netfilter verdict codes plus optional target chain name and ID, preserving input order and wide `u32` IDs as decimal text. The existing typed DTO, IPC v8 and Leptos view carry the result.

Unknown or repeated attributes, unknown verdict codes, a missing verdict code, and `jump`/`goto` without a chain reference mark the expression OPAQUE/PARTIAL. Unknown values are not copied into the API. Raw datagrams remain in the agent's bounded local capture. The complete rule remains read only and opaque because this does not resolve register values or evaluate control flow.

## Focused verification

- Offline tests serialize and decode typed verdict NLAs, check source ordering and chain IDs, map known netfilter/nftables verdict codes, and reject missing targets, unknown codes, duplicate fields and opaque attributes.
- A synthetic browser fixture exercises the projected action and target without kernel access.
- `scripts/ci.sh` completed with exit 0: 142 Rust tests, fmt, strict Rust/WASM Clippy, release and WASM builds, dependency-boundary checks, audit, DEB validation, Playwright, and HTTPS regression.
- Ten sequential local unprivileged runtime reads and the independent `nft` oracle returned structured `PermissionDenied`. No rule data was collected, so live nftables projection remains unverified.
- Synthetic screenshots were captured at 1440×900 and 390×844. A clean-source package rebuild follows the implementation commit.

## Limits

This projection does not execute rules, prove reachability, trace verdict dataflow, or infer firewall behavior. It does not enable Apply or change Netfilter state. FR-02 and Release Program 1.0 remain PARTIAL.
