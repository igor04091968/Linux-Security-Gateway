# FR-02 — bounded nftables chain projection

**Version:** 0.3.14

**Baseline:** package-evidence commit `a3ce1c48c24f45efb6c8af7573ae923f2f492f4a`

**Status:** partial FR-02 increment.

## Change

The existing chain dump now projects supported chain metadata through the shared generic DTO and IPC v8: table/name/handle, chain type, base-chain flags, hook number and name, signed priority, interface references, policy, reference count, chain ID, and 64-bit byte/packet counters. Counter values stay decimal strings so JavaScript does not lose precision.

The collector caps chain strings at 64 characters, hook and counter payloads at 8 KiB, nested device names at 64 characters, hook fields at 32, and device references at 32. Unknown hooks or policies, unknown chain or nested attributes, duplicate singleton fields, malformed counter widths, missing counter partners, and limit overflow mark the record OPAQUE/PARTIAL. Userdata values are never copied into IPC. Original datagrams remain in the bounded agent capture.

No IPC version change, new transport, fallback, shell call, or Netlink write request was added. Existing allowlisted read-only dumps and UI attribute rendering are reused.

## Verification

Three offline regression tests cover a base-chain fixture with a negative priority, two device references, accept policy, maximum-width counters, duplicate/unknown fields, malformed and absent counter values, unknown hook identifiers, reserved padding, and oversized device payloads. The fixture is passed through the existing API response and rendered by browser tests at 1440×900 and 390×844; captures are under `docs/evidence/nftables-chain-synthetic-*`.

The full `CARGO_BUILD_JOBS=2 RUST_TEST_THREADS=2 scripts/ci.sh` completed with exit 0 and 150 Rust tests. Formatting, strict Rust/WASM Clippy, release and WASM builds, dependency-boundary checks, package validation, Playwright, and HTTPS regression passed. `cargo audit` found no known vulnerable dependency and retained the allowed unmaintained `paste 1.0.15` warning (`RUSTSEC-2024-0436`).

The clean-source Ubuntu 24.04 amd64 DEB was rebuilt from commit `6a6dd6d34be597ecb65c48de5a4fba31f0997ee5` with `source_tree_dirty=false`. Its SHA-256 is `f453ee179c63837eae42447e6142139b95121dde55b8d6bdc8b3b26966ebf075`; the SPDX SBOM SHA-256 is `b84723e818d19edc789f5eac974a8a27eb68d56dd79c63fe004fd3b3eb9eec6c`. The unsigned package passed validation and was not installed.

Ten local unprivileged Netfilter reads and the independent `nft` oracle returned `PermissionDenied`. This verifies fail-closed behavior only; no live chain record was compared with an independent source. FR-02 and Release Program 1.0 remain PARTIAL.

## Limits

The projection does not evaluate rule control flow or register dataflow and does not complete stateful counter-object or NAT semantics. It does not infer the meaning of unknown kernel extensions. No firewall, route, interface, namespace, service, or production system was changed.
