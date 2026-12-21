# FR-02 nftables `payload` projection — 0.3.28

**Status: implementation, offline tests and browser fixture PASS; live firewall discovery remains PARTIAL.**

## Change

The shared read-only expression projector now validates typed nftables `payload` attributes instead of treating every parsed field as complete. It preserves source order and requires base, offset, length, and exactly one register mode (`DREG` load or `SREG` write). Length must be 1–255, offset and checksum offset must fit U8, and the register window must contain the complete transfer. The verdict register and unknown register IDs are not accepted as data registers. Duplicate and unknown attributes, unsupported base/checksum enum values, checksum fields on the load mode, and invalid mode combinations keep the expression opaque/partial.

Checksum types and flags are kept explicit. SCTP checksum metadata requires transport-header base and checksum offset 8, matching Linux v6.12. The projector does not inspect packet bytes, infer packet fields, evaluate checksums, or compute rule behavior. No IPC or API schema change was needed; IPC v8 and the shared raw-first read-only transport remain unchanged.

The field layout and validation were checked against Linux v6.12 `include/uapi/linux/netfilter/nf_tables.h` and `net/netfilter/nft_payload.c`. The crate's typed parser reads the payload numeric values in network byte order; original NLA bytes and flags remain in the agent's bounded raw snapshot. This projection does not reconstruct values from reserialized typed attributes.

## Evidence

- Baseline: `8ee64ac83ea307ae777828581bd56b5c1139c09e`.
- Implementation commit: `cd8ab3678785258aa4afabeacdb1baca6fca6fcd`.
- Forty `lsg-netfilter` tests passed, including valid load/write modes, SCTP selectors, unsupported register IDs, mode conflict, and register-window overflow.
- Full `scripts/ci.sh` passed with 178 workspace tests, fmt, strict Rust/WASM Clippy, release/WASM builds, dependency-boundary checks, package validation, cargo audit, Browser and HTTPS regression.
- Synthetic desktop/mobile browser captures: `docs/evidence/nftables-payload-synthetic-1440x900.png` and `docs/evidence/nftables-payload-synthetic-390x844.png`.
- Ten local nftables API reads and ten conntrack reads returned structured `PermissionDenied`; native nftables oracle returned `PermissionDenied`, and conntrack oracle was unavailable. Successful live projection is NOT TESTED.
- Audit reported no known vulnerable dependencies and retained one allowed warning for transitive `paste 1.0.15` (`RUSTSEC-2024-0436`).
- Clean-source Ubuntu 24.04 amd64 package: built from documentation commit `bfc1772dc39bbb0ecfcf569dfe0894f842cc1e51`, manifest `source_tree_dirty=false`. DEB SHA-256 `123458642060ef7528853be8389bc80d1b9dc681529206aeaa13148ebf9a1c41`; SPDX SBOM SHA-256 `714c86b4990ea940fa838136b929e58ee667d27d09696648a796be05ac7c2416`; all `SHA256SUMS` entries verified. The package is unsigned and was not installed.

No firewall, conntrack, network, namespace, or service state changed. FR-02 remains PARTIAL; full rule dataflow, remaining expression/object semantics, successful live comparison, and multi-kernel coverage remain open.
