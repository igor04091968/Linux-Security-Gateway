# FR-02 — bounded nftables flowtable projection

**Version:** 0.3.13

**Baseline:** documentation commit `63334623f61ec87c65d850c4914c010257efccaa`

**Status:** partial FR-02 increment.

## Change

The existing `GETFLOWTABLE` collector now projects supported flowtable fields through the existing generic typed attribute DTO and IPC v8:

- table and flowtable name;
- kernel handle and reference count, preserving wide integers as decimal text;
- hook number and priority;
- ordered hook device names;
- raw supported flags plus hardware-offload and flow-counter labels.

Nested NLA parsing checks each length and alignment before reading. Flowtable attribute payloads are capped at 8 KiB, device lists at 32 entries, and the existing per-record attribute cap remains 64. Unknown attributes, invalid strings or widths, duplicate singleton attributes, unsupported flag bits, malformed nested framing and bound exhaustion mark the record opaque/partial. Original Netlink datagrams remain in the agent's bounded capture; no raw bytes are exposed through IPC or API.

The collector uses the existing shared Netlink receive path and fixed `NFT_MSG_GETFLOWTABLE` dump. No IPC version change, fallback, shell call or write operation was added.

## Verification

Focused offline tests cover multiple device references, hook metadata, flags, u32/u64 boundaries, nonzero nested padding, reserved `PAD` attributes, duplicate and unknown fields, malformed lengths and widths, device-limit behavior, and complete-versus-partial collector status. The browser fixture carries a synthetic flowtable through the existing API response and UI.

`scripts/ci.sh` passed with exit 0 and 146 workspace tests. Fmt, strict Rust/WASM Clippy, release/WASM builds, dependency boundaries, package validation, Playwright and HTTPS regression passed. `cargo audit` found no known vulnerable dependency and retained the allowed unmaintained `paste 1.0.15` warning (`RUSTSEC-2024-0436`). The clean-source Ubuntu 24.04 amd64 package was rebuilt from commit `f2c9ba94725dee71652627dfe6ddfaebb4a3f2ab`; its manifest records `source_tree_dirty=false`. The DEB SHA-256 is `526b337df0904a6f8b1601b641318c1575d55a5c21303558a879750e8fdb4540` and SPDX SBOM SHA-256 is `cb58a987c7074bc9bf4da182bd6973faee6c737429cd9ea12c2c19d2690837ee`. The package is unsigned and was not installed.

Ten local unprivileged nftables reads returned structured `PermissionDenied` in 23–48 ms; the independent `nft` oracle was also denied. These cycles confirm fail-closed handling only; no live flowtable record was read. Synthetic flowtable screenshots were reviewed at 1440×900 and 390×844 in `docs/evidence/`.

## Limits

This structural projection does not interpret packet flow or prove hardware offload is active. Unsupported fields remain partial. FR-02 and Release Program 1.0 remain PARTIAL.
