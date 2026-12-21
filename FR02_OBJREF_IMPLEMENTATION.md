# FR-02 nftables `objref` expression projection

**Version:** 0.3.23
**Status:** FR-02 PARTIAL
**Baseline:** `f618d109ba27b438dabe510832ab00afd217945f`
**Implementation commit:** `b3c0764a55fcda162fa0a3c544c5f77b41a6e029`

## Change

The shared nftables decoder now projects the two `objref` forms emitted by the Linux kernel:

- Immediate object reference: object type and object name.
- Object-map reference: source register and set name.

The wire layouts were checked against Linux v6.12 [`nft_objref.c`](https://github.com/torvalds/linux/blob/v6.12/net/netfilter/nft_objref.c), [`nf_tables.h`](https://github.com/torvalds/linux/blob/v6.12/include/uapi/linux/netfilter/nf_tables.h), and [`nft_dump_register()`](https://github.com/torvalds/linux/blob/v6.12/net/netfilter/nf_tables_api.c). Type and register values use BE32 with `NLA_F_NET_BYTEORDER`; names are bounded NUL-terminated strings. Known object-type IDs 1–10 are named from the UAPI. Unknown IDs remain numeric and make the expression OPAQUE/PARTIAL.

The kernel dump emits the map source register and set name. `NFTA_OBJREF_SET_ID` is a transaction selector and is not emitted by the dump path; if received, it stays opaque and makes the projection incomplete. The decoder requires the immediate or map fields as a pair and rejects mixed modes, duplicates, malformed strings, invalid widths/flags, and unknown attributes. It does not infer object type from map contents, expose object bodies, resolve register dataflow, or model expression evaluation. IPC v8, API schema, and the read-only request allowlist are unchanged.

## Verification

- `lsg-netfilter`: 31 tests passed, including immediate and map references, round-trip attribute parsing, unknown types/attributes, duplicate names, missing fields, malformed strings, wrong byte-order flags, transaction-only set ID, and mixed modes.
- Strict crate Clippy passed.
- Synthetic fixture covers a named counter reference; Playwright confirmed the rendering at 1440×900 and 390×844.
- Full `scripts/ci.sh` passed with 169 workspace tests, `cargo fmt --check`, strict Clippy, release/WASM builds, dependency-boundary checks, package validation, cargo audit, browser checks, and HTTPS regression.
- Runtime nftables access remains subject to the local `PermissionDenied` boundary. No live object-reference expression was available to decode.
- `cargo audit` reported no known vulnerable dependency; the allowed unmaintained `paste 1.0.15` advisory (`RUSTSEC-2024-0436`) remains.
- The CI-generated package was assembled from a dirty tree and is not the release artifact. A clean-source Ubuntu 24.04 amd64 DEB/SBOM was rebuilt from `7ed27b6df315ffd0ad368a739ae73c0282ff711f`; the manifest records `source_tree_dirty=false`. DEB SHA-256: `aa95c9a7eaa6b40c94ae0210776f3bfd200a31a7d7cfdc1d385e5c4a217b50c8`. SBOM SHA-256: `e7ad919dd92c391a0838fc1eedb2cd872d6823da85a65200171936a07b2934bb`. `SHA256SUMS` verification passed. The package is unsigned and was not installed.
- Clean-source package evidence and final test totals are recorded after the full CI run below.

FR-02 and Release 1.0 remain PARTIAL. No Netfilter state, network configuration, service, namespace, or production system was changed.
