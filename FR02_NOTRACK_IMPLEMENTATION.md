# FR-02 nftables `notrack` projection — 0.3.40

**Status:** PARTIAL. The decoder recognizes the Linux v6.12 zero-attribute form. Live Netfilter reads remain unavailable to the unprivileged runtime.

**Baseline:** `9528d40e7c6c0ed7ae1a4000a5b50ac4d3ded94f`

The Linux v6.12 `nft_notrack_ops` descriptor sets the expression data size to zero and has no dump callback. The decoder therefore marks `notrack` complete only when its typed expression attribute list is empty. Unexpected fields are retained as opaque attribute IDs and make the expression incomplete.

Unknown expressions with an empty attribute list now remain incomplete. Before this change, the generic fallback left its success flag unchanged when there were no fields, which could present an unrecognized expression as decoded. The raw message is still retained by the existing bounded agent-local capture; this change does not add Netlink operations, IPC fields, or Web API access to raw data.

## Verification

- A deterministic unit test covers the valid empty `notrack` form, an unexpected attribute, and empty unknown expressions.
- `cargo test -p lsg-netfilter notrack_is_decoded_only_with_its_empty_kernel_attribute_list` passed.
- Full `scripts/ci.sh` passed with 197 workspace tests, strict native/WASM Clippy, release/WASM builds, dependency boundaries, audit, package validation, Playwright and HTTPS regression.
- Ten local nftables and ten conntrack reads returned structured `PermissionDenied`; the independent nftables oracle was also denied. No successful live dump or oracle comparison was possible.

No firewall, network, service, namespace, or host configuration was changed. This projection describes the rule expression and does not apply it.
