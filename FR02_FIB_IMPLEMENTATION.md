# FR-02 nftables `fib` expression projection

**Version:** 0.3.24
**Status:** FR-02 PARTIAL
**Baseline:** `d4ccff59b91f889fbea75f7d73d9ecc35c41fa72`
**Implementation commit:** `14bc1ae710cace39caa6e8260b00e08295bb5b3d`

## Change

The existing shared nftables expression decoder now projects the kernel dump fields for `fib`: destination register, result, and flags. Linux v6.12 `net/netfilter/nft_fib.c`, `include/uapi/linux/netfilter/nf_tables.h`, and `nft_dump_register()` were used to verify the wire layout. Scalar attributes must be BE32 with `NLA_F_NET_BYTEORDER`; result values 1–3 are named `oif`, `oifname`, and `addrtype`; known flags are retained as a mask and names.

Projection checks required fields, duplicates, exact attribute flags and widths, register and result enums, supported flag bits, and kernel-compatible flag combinations. Unknown attributes and malformed or unsupported values stay visible as opaque attributes and make the record incomplete. A newly added typed `Expressions` variant also makes projection incomplete until explicitly supported; it can no longer fall through as an empty successful projection. IPC v8, the API schema, read-only request allowlist, and shared raw-first transport are unchanged.

This is a bounded structural projection of one expression. It does not execute FIB lookups, evaluate packet/register contents, or prove a selected output path. Other unsupported expression fields remain opaque/partial.

## Verification

- Full `scripts/ci.sh` completed through its final browser and HTTPS checks: 171 workspace Rust tests, `cargo fmt --check`, strict Rust and WASM Clippy, release and WASM builds, agent self-test, dependency-boundary checks, package validation, Playwright, and HTTPS regression passed.
- `lsg-netfilter` ran 33 tests. Fixtures cover a valid FIB expression and round-trip attribute parsing, unknown result and NLA, duplicate fields, invalid flag combinations, malformed width and byte order, and unsupported register values.
- Synthetic Browser CI displayed the `fib` projection at 1440×900 and 390×844. The screenshots are `docs/evidence/nftables-fib-expression-synthetic-1440x900.png` and `docs/evidence/nftables-fib-expression-synthetic-390x844.png`; both were visually inspected.
- The ten local nftables API cycles and ten conntrack API cycles each returned structured `PermissionDenied`. They verify the denied-read path only. Successful live nftables decoding and independent native-oracle comparison are NOT TESTED.
- `cargo audit` found no known vulnerable dependency and retained one allowed unmaintained-dependency warning for `paste 1.0.15` (`RUSTSEC-2024-0436`).
- CI package validation passed for Ubuntu 24.04 amd64. Separately, the clean-source package was rebuilt with `scripts/package-release.sh --no-build` from `d2b227112f311877064340f250e3b09ad8d569b7`; its manifest records `source_tree_dirty=false`. `SHA256SUMS` verification passed. DEB SHA-256: `cec7d979fb500f2f4faeafd56fdde48b02cc758471154f664cbf554c3bc4a3de`; SPDX SBOM SHA-256: `cbd6c8743a5d69cfe930faf689d2c3c6e13e21e3c2f5276f8edca1927ad9869d`. The package is unsigned and was not installed.

FR-02 and Release 1.0 remain PARTIAL. No network, Netfilter, namespace, or service state was changed; the package was not installed.
