# FR-02 — bounded interval set projection

**Version:** 0.3.10  
**Baseline:** `d0cabc9982b4cfab727165ba3c379aa9bd2c2441`  
**Status:** Partial FR-02 increment.

## Change

The agent now recognizes a `KEY_END` nested NLA only when it is the single supported data-value field with no unexpected NLA flags. It copies the decoded payload into the existing bounded hex DTO fields `key_end_hex` and `key_end_len_bytes`. Values above 32 bytes preserve their original length, show only the bounded prefix, and mark the record OPAQUE/PARTIAL. Duplicate or unknown nested fields also mark the record OPAQUE; the original Netlink datagram remains available only in the existing bounded agent capture.

The Leptos table renders a recognized pair as `start..=end`. API search already includes `key_end_hex`. No IPC field was added, so protocol v8 remains unchanged. No Netlink request path or write operation changed.

## Focused verification

- A deterministic fixture covers a normal range, an oversized endpoint, and an unknown nested attribute.
- The targeted agent fixture passed, along with strict Rust/WASM Clippy.
- `scripts/ci.sh` passed on version 0.3.10 with 136 Rust tests, release/WASM builds, dependency boundaries, audit, package validation, Playwright, and HTTPS regression.
- Synthetic range rendering was visually checked at 1440×900 and 390×844. Evidence is in `docs/evidence/nftables-expression-synthetic-1440x900.png` and `docs/evidence/nftables-expression-synthetic-390x844.png`.
- Ten local unprivileged nftables reads returned structured `PermissionDenied` in 24–94 ms per cycle. The independent native `nft` oracle also returned `PermissionDenied`; no live interval data was available.
- `cargo audit` found no vulnerable dependencies and retained the existing allowed `paste 1.0.15` unmaintained warning (`RUSTSEC-2024-0436`).
- Ubuntu 24.04 amd64 DEB, SPDX SBOM, service-unit validation, and checksum verification passed without installation. The clean-commit package is rebuilt after this report commit.

## Limits

This projects a single decoded interval endpoint. Concatenated key components, interval flags/range interpretation beyond `start..=end`, and unknown nested semantics remain OPAQUE. No successful local nftables runtime permission was available, so the fixture does not establish kernel interoperability. FR-02 and Release Program 1.0 remain PARTIAL.
