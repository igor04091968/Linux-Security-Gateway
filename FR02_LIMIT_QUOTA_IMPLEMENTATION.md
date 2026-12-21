# FR-02 nftables `limit` and `quota` expression projection

**Version:** 0.3.25
**Status:** FR-02 PARTIAL
**Baseline:** `4c78d13f516236fccffe3be647ac5cf578600a9e`
**Implementation commit:** `de17a9ec3731a652fecb8c2bd29ccff7a2114d14`

## Change

The shared expression decoder now projects Linux v6.12 `limit` and `quota` rule expressions. Wire layouts were checked against `net/netfilter/nft_limit.c`, `nft_quota.c`, and the local UAPI header.

- `limit`: BE64 rate/unit, BE32 burst/type/flags, known packet/byte modes, and the inversion flag. Rate must be nonzero; unit-to-nanosecond overflow, unknown enums/flags, malformed widths/byte order, duplicates, unknown fields, and missing dump fields remain incomplete. Alignment padding attributes are preserved in order and validated without treating repeated padding as duplicate semantic fields.
- `quota`: BE64 configured bytes/consumed bytes and BE32 flags. Known inversion/depleted flags remain visible; quota is bounded by the kernel's signed 64-bit limit and consumed bytes cannot exceed quota. Padding is preserved. The projection reports current counter state and performs no reset or other action.

Both are bounded structural projections. They do not evaluate packet flow or apply a limit/quota. Unknown attributes stay opaque and make the rule partial. IPC v8, API schema, the fixed read-only request allowlist, and the shared raw-first transport are unchanged.

## Verification

- Full `scripts/ci.sh` completed through final browser and HTTPS checks: 173 workspace Rust tests; fmt; strict Rust/WASM Clippy; release/WASM builds; agent self-test; dependency-boundary checks; cargo audit; package validation; Playwright; HTTPS regression.
- `lsg-netfilter` ran 35 tests. New fixtures cover both expression families, source order, repeated alignment padding, BE64 values above 2^32, valid enum/flags, malformed/unknown/duplicate fields, overflow, quota bounds, and typed parse round-trip.
- Synthetic Browser CI displays both projections at 1440×900 and 390×844. Screenshots: `docs/evidence/nftables-limit-quota-expression-synthetic-1440x900.png` and `docs/evidence/nftables-limit-quota-expression-synthetic-390x844.png`; both were visually inspected.
- Ten local nftables and ten conntrack API cycles returned structured `PermissionDenied`. These verify denied-read handling only; successful live decoding and independent nftables comparison are NOT TESTED.
- `cargo audit` reported no known vulnerable dependency; one allowed unmaintained dependency advisory remains for `paste 1.0.15` (`RUSTSEC-2024-0436`).
- A clean-source package was rebuilt via `scripts/package-release.sh --no-build` from `3c63be1e7791f1c245d995012e9d8c999f9fa435`; its manifest records `source_tree_dirty=false`. `SHA256SUMS` verification passed. DEB SHA-256: `b389a9430896711fe95ab9ef417d33ea54d687cb9e5a93ec6448a4c10e0d1769`; SPDX SBOM SHA-256: `56c4fec1b8521ea2255ff66bb241fb427c230011a61913f4f57e7d954a42e509`. The package is unsigned and was not installed.

FR-02 and Release 1.0 remain PARTIAL. No network, Netfilter, namespace, or service state changed; no package was installed.
