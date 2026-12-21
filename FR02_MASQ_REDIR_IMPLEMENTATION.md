# FR-02 nftables `masq` and `redir` expression projection

**Version:** 0.3.26  
**Status:** FR-02 PARTIAL  
**Baseline:** `c489c8ce7b2ba059f9e8d63abd1a4f73ac92bcbf`  
**Implementation commit:** `c39a5e947a4598d64586f09fb8903c04a16a4867`

## Change

The shared read-only nftables expression projector now handles the Linux v6.12 `masq` and `redir` dump layouts. The layouts assign different NLA IDs:

| Expression | Flags | Protocol register minimum | Protocol register maximum |
|---|---:|---:|---:|
| `masq` | 1 | 2 | 3 |
| `redir` | 3 | 1 | 2 |

The kernel sources `net/netfilter/nft_masq.c`, `nft_redir.c` and UAPI `nf_tables.h` define these as BE32 fields. Flags may be absent when zero. Protocol-register attributes are optional as a pair and dumped only when a register range is configured. The projection preserves received field order and the exact register identifiers; a register reference is not reported as a port value because decoding its value requires full rule register dataflow.

Unknown attributes, duplicate fields, wrong byte order or width, unsupported flag bits, invalid register IDs and a one-sided register pair remain unrecognized and make the rule partial. Absent optional flags and absent register pairs stay absent. This is a bounded syntactic projection; it does not evaluate NAT or infer packet behavior. The shared raw snapshot remains authoritative for original bytes. IPC v8, the fixed read-only request allowlist and shared transport are unchanged.

## Verification

- Focused tests: two new `lsg-netfilter` tests passed; strict crate Clippy passed.
- Full `scripts/ci.sh`: passed, 175 workspace tests; fmt; strict Rust/WASM Clippy; release and WASM builds; agent self-test; dependency-boundary checks; audit; package validation; Browser and HTTPS regression.
- Fixtures cover both attribute-number layouts, explicit and omitted flags, output order, typed parse round-trip, unknown attributes/flags, duplicate, malformed byte order/width, invalid register ID and incomplete pairs.
- Browser verifies synthetic fields and 1440×900 / 390×844 views. Screenshots: `docs/evidence/nftables-masq-redir-synthetic-1440x900.png` and `docs/evidence/nftables-masq-redir-synthetic-390x844.png`; visually reviewed.
- CI's ten sequential local nftables API reads and ten conntrack API reads all returned structured `PermissionDenied`. The native nftables oracle was also denied. These checks verify the denied-read path only; live expression decoding and independent live comparison are NOT TESTED.
- `cargo audit` reported no known vulnerable dependencies and retained the allowed unmaintained dependency advisory for `paste 1.0.15` (`RUSTSEC-2024-0436`).
- A clean-source Ubuntu 24.04 amd64 package was rebuilt from documentation commit `1e408844ddf6a1adb4c424c284d6deefe6c812c0`; its manifest records `source_tree_dirty=false`. DEB SHA-256: `4c05f64dafc0c0737c62b8b2cef77db3d0695be4ad3e12db2f0a13f5a65bef47`; SPDX SBOM SHA-256: `de177ff7fea5b771f0d175f0ceeb50b4dc2cd689de8ef4a8064f5f15c7c15304`. `SHA256SUMS` verification passed. The package is unsigned and was not installed.

FR-02 and Release 1.0 remain PARTIAL. No system network, Netfilter, namespace or service state changed. No package was installed.

