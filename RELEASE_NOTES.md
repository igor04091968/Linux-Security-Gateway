# LSG 0.3.32 — nftables `numgen` projection

Adds bounded structural projection for nftables `numgen` incremental and random modes. The decoder validates the four BE32 fields emitted by Linux v6.12, register suitability, nonzero modulus, and arithmetic overflow. It does not generate values or interpret rule behavior. Full CI passed with 184 Rust tests, strict lint, release/WASM, package validation, audit, Playwright and HTTPS regression. Ten local read-only nftables requests and the native oracle returned `PermissionDenied`, so live projection remains NOT TESTED and FR-02 remains PARTIAL. Synthetic browser screenshots: `docs/evidence/nftables-numgen-synthetic-{1440x900,390x844}.png`.

# LSG 0.3.31 — nftables `rt` projection

Adds bounded structural projection for the nftables `rt` expression keys `classid`, `nexthop4`, `nexthop6`, `tcpmss` and `xfrm`. The decoder checks network-order fields and key-specific result/register bounds. It does not evaluate register data or determine an effective route. Full CI passed with 182 Rust tests, strict lint, release/WASM, package validation, audit, Playwright and HTTPS regression. Ten local read-only requests and the native oracle returned `PermissionDenied`; live decoding remains NOT TESTED and FR-02 remains PARTIAL. Synthetic screenshots: `docs/evidence/nftables-rt-synthetic-{1440x900,390x844}.png`.

# LSG 0.3.30 — nftables `exthdr` projection

Adds bounded typed projection of Linux v6.12 nftables `exthdr` attributes for IPv6 extension headers, IPv4 options, TCP option read/set/strip, SCTP chunks and DCCP options. Unknown, duplicate, malformed and unsupported values remain `OPAQUE/PARTIAL`; packet bytes and rule behavior are not interpreted. IPC v8 and the shared raw-first read-only transport are unchanged.

Full `scripts/ci.sh` passed with 180 Rust tests, strict Rust/WASM Clippy, release/WASM builds, dependency boundaries, `cargo audit`, package validation, Playwright and HTTPS regression. Ten local nftables discovery cycles and the native oracle returned `PermissionDenied`, so successful live collection is NOT TESTED and FR-02 remains PARTIAL. Synthetic browser evidence is in `docs/evidence/nftables-exthdr-synthetic-1440x900.png` and `docs/evidence/nftables-exthdr-synthetic-390x844.png`.

# LSG 0.3.29 — security maintenance increment

Updates `rpassword` from 7.4.0 to 7.5.0 for GHSA-2p6r-x3vv-xqm2, replaces the static timing-equalization dummy password with an OS-random process-local value, and makes GitHub Actions use minimal token permissions and install its required `ripgrep` tool.

Local `scripts/ci.sh` and GitHub hosted validation passed with 178 Rust tests, strict Clippy, release/WASM builds, package validation, audit, browser checks and HTTPS regression. `cargo audit` no longer reports the `rpassword` advisory; the existing `paste 1.0.15` unmaintained warning remains. A clean-source Ubuntu 24.04 amd64 DEB/SBOM was built from commit `be4e1a226d64ec50b47033a80c064e2004c5bfad`, with checksums in `COMPATIBILITY_MATRIX.md`. Dependabot marked `rpassword` fixed and Secret Scanning reports zero alerts. CodeQL leaves 37 test-oriented hard-coded-value findings open; see [the scan report](SECURITY_SCAN_REPORT.md).

# LSG 0.3.28 — local release-program increment

## Included in 0.3.28

Adds bounded typed nftables `payload` projection. Required base/offset/length, read or write register mode, register bounds, checksum selectors, and duplicate/unknown attributes are validated against Linux v6.12. Unsupported or invalid values stay OPAQUE/PARTIAL. The collector does not inspect packet bytes or apply rules. IPC v8 and the shared read-only transport are unchanged.

Full `scripts/ci.sh` passed with 178 workspace Rust tests, strict Clippy, release/WASM builds, package validation, audit, Playwright and HTTPS regression. Ten local nftables and ten conntrack API cycles returned `PermissionDenied`; live projection remains unverified. Synthetic desktop/mobile screenshots are in `docs/evidence/nftables-payload-synthetic-*.png`. A clean-source package will be pinned after documentation commit.

# LSG 0.3.27 — local release-program increment

## Included in 0.3.27

Adds a bounded nftables `byteorder` projection validated against Linux v6.12. Required BE32 register, operation, length, and element-size fields are checked; supported operations are `ntoh` and `hton`, sizes are 2/4/8, and register bounds are enforced. Register contents are not interpreted. Unknown, duplicate, malformed, or invalid attributes preserve opaque data and keep discovery partial. IPC v8 and the shared read-only transport are unchanged.

Full `scripts/ci.sh` passed with 177 Rust tests, strict Clippy, release/WASM builds, package validation, audit, Playwright and HTTPS regression. Ten local nftables and ten conntrack API cycles returned `PermissionDenied`, so successful live data remains unverified and FR-02 stays PARTIAL. Synthetic desktop/mobile screenshots are in `docs/evidence/nftables-byteorder-synthetic-*.png`.

The clean-source Ubuntu 24.04 amd64 package and SPDX SBOM hashes are pinned in `COMPATIBILITY_MATRIX.md`. The package is unsigned and was not installed.

# LSG 0.3.26 — local release-program increment

Adds bounded nftables `masq` and `redir` projections. Their distinct NLA layouts preserve ordered attributes, optional flags, and protocol-register pairs without treating register IDs as port values. Unknown, duplicate, malformed, or incomplete fields remain opaque/partial. IPC v8 and the shared read-only transport are unchanged. Full CI passed with 175 Rust tests; local nftables and conntrack reads remained `PermissionDenied`, so successful live collection was not verified. See `FR02_MASQ_REDIR_IMPLEMENTATION.md`.

# LSG 0.3.25 — local release-program increment

## Included in 0.3.25

Adds bounded typed projections for nftables `limit` and `quota` expressions. The decoder checks Linux v6.12 BE64/BE32 encodings, packet/byte mode, supported flags, padding, quota bounds, and required fields. Unknown, duplicate or malformed values stay OPAQUE/PARTIAL. IPC v8 and the shared read-only request path are unchanged.

Full `scripts/ci.sh` passed with 173 workspace Rust tests, strict Clippy, release/WASM builds, browser checks, HTTPS regression, audit and package validation. Ten local nftables and ten conntrack API cycles returned `PermissionDenied`; live decoding remains unverified, so FR-02 and the release stay PARTIAL. Synthetic desktop/mobile screenshots are in `docs/evidence/nftables-limit-quota-expression-synthetic-*.png`.

The clean-source Ubuntu 24.04 amd64 DEB/SBOM was built from `3c63be1e7791f1c245d995012e9d8c999f9fa435` with `source_tree_dirty=false`. DEB SHA-256: `b389a9430896711fe95ab9ef417d33ea54d687cb9e5a93ec6448a4c10e0d1769`; SPDX SBOM SHA-256: `56c4fec1b8521ea2255ff66bb241fb427c230011a61913f4f57e7d954a42e509`. `SHA256SUMS` passed. The package is unsigned and was not installed.

# LSG 0.3.24 — local release-program increment

## Included in 0.3.24

Adds bounded typed projection for nftables `fib` expressions. The destination register, result enum and flags are decoded with Linux v6.12 wire widths and byte order. Unknown or duplicate attributes, malformed values, unsupported flags, and kernel-incompatible combinations remain OPAQUE/PARTIAL. Future typed expression variants also fail closed until a projector is added. IPC v8 and the shared read-only transport are unchanged.

Full `scripts/ci.sh` passed with 171 workspace Rust tests, strict Clippy, release/WASM builds, browser checks, HTTPS regression, audit and package validation. Ten local nftables and ten conntrack API cycles returned `PermissionDenied`; successful live decoding remains unverified, so FR-02 and the release remain PARTIAL. Synthetic desktop/mobile screenshots are in `docs/evidence/nftables-fib-expression-synthetic-*.png`.

The CI package was assembled from a dirty source tree and is not a release artifact. A clean-source Ubuntu 24.04 amd64 DEB/SBOM was built from `d2b227112f311877064340f250e3b09ad8d569b7` with `source_tree_dirty=false`. DEB SHA-256: `cec7d979fb500f2f4faeafd56fdde48b02cc758471154f664cbf554c3bc4a3de`; SPDX SBOM SHA-256: `cbd6c8743a5d69cfe930faf689d2c3c6e13e21e3c2f5276f8edca1927ad9869d`. `SHA256SUMS` passed. The package is unsigned and was not installed.

# LSG 0.3.23 — local release-program increment

## Included in 0.3.23

Adds bounded typed projection for nftables `objref` expressions: named immediate stateful-object references and object-map references through a source register and set name. Names, known object IDs, register wire encoding, required fields, duplicates, and mutually exclusive modes are checked. The transaction-only `SET_ID` attribute stays opaque when encountered. IPC v8 and the shared read-only transport are unchanged.

Full `scripts/ci.sh` passed with 169 workspace Rust tests, strict Clippy, release/WASM builds, browser checks, HTTPS regression, audit, and package validation. Ten local nftables and ten conntrack API cycles returned structured `PermissionDenied`; successful live reads are not verified, so FR-02 and the release remain PARTIAL. Synthetic desktop/mobile screenshots are in `docs/evidence/nftables-objref-expression-synthetic-*.png`.

The unsigned Ubuntu 24.04 amd64 package and SPDX SBOM were rebuilt from clean source commit `7ed27b6df315ffd0ad368a739ae73c0282ff711f`; `source_tree_dirty=false` and `SHA256SUMS` verified. DEB SHA-256: `aa95c9a7eaa6b40c94ae0210776f3bfd200a31a7d7cfdc1d385e5c4a217b50c8`; SBOM SHA-256: `e7ad919dd92c391a0838fc1eedb2cd872d6823da85a65200171936a07b2934bb`. The package was not installed.

## Earlier increment: 0.3.22

## Included in 0.3.22

Adds bounded typed projection for nftables `ct` expressions. The projection validates getter versus setter registers, BE32 key/register identifiers, U8 direction, supported key IDs, and key-dependent direction requirements. Unknown, duplicate, malformed, or incompatible attributes remain OPAQUE/PARTIAL. IPC v8, the shared read-only transport, and the API schema are unchanged.

Full `scripts/ci.sh` passed with 167 Rust tests, strict Clippy, release/WASM builds, browser checks, HTTPS regression, audit, and DEB validation. Ten local nftables and ten conntrack API cycles returned structured `PermissionDenied`; successful live reads are not verified, so FR-02 and the release remain PARTIAL. Desktop/mobile synthetic screenshots are `docs/evidence/nftables-ct-expression-synthetic-{1440x900,390x844}.png`.

The unsigned Ubuntu 24.04 amd64 package and SPDX SBOM were rebuilt from clean source commit `f61f15fbef2939a358d402bc99df6360df7d94ee`; `source_tree_dirty=false` and `SHA256SUMS` verified. DEB SHA-256: `22c51b869192ddff4e4166184d5197006cda299eca5f2185cdd04bf7b90aaa30`; SBOM SHA-256: `712fe27c83ea5a8d1653434233334d574391549095375d307543d3952d009d31`. The package was not installed.

## Earlier increment: 0.3.21

## Included in 0.3.21

Adds bounded typed nftables `queue` expression projection for fixed queue ranges and register-selected queue numbers. The kernel's BE16 and BE32 encodings, queue range checks, supported flags and register-mode restrictions are validated. Invalid, conflicting, unknown or duplicate attributes remain OPAQUE/PARTIAL. No queue action is applied by LSG; IPC v8 remains unchanged.

Full CI passed with 165 Rust tests, strict Clippy, release/WASM builds, browser/HTTPS checks, audit and package validation. Current-kernel Netfilter discovery remains `PermissionDenied`, so FR-02 stays PARTIAL.

## Earlier increment: 0.3.20

## Included in 0.3.20

Adds bounded typed nftables `log` expression projection for kernel LOG and NFLOG modes. Prefix text is bounded and validated; integer fields are decoded using the network byte order emitted by Linux v6.12. Unknown attributes, duplicate fields, unsupported flags, invalid strings, malformed widths, and mode conflicts remain OPAQUE/PARTIAL. IPC v8 and the read-only transport are unchanged.

The offline suite, strict Clippy, release/WASM build, browser checks, HTTPS regression and DEB validation passed. Current-kernel nftables reads returned `PermissionDenied`; successful live log records are not verified, so FR-02 remains PARTIAL.

## Earlier increment: 0.3.19

## Included in 0.3.19

Adds read-only nftables `reject` expression projection. The encoded reject type is validated as BE32 in network byte order; the ICMP code remains a numeric U8 because its meaning depends on reject type and packet family. Invalid or unsupported attributes keep the expression opaque. No Netfilter state is changed.

## Earlier increment: 0.3.18

## Included in 0.3.18

Standalone nftables `ct_helper` objects now expose the bounded helper name and available L3/L4 protocol fields through existing IPC v8. The L3 protocol remains absent if the kernel did not send it; unknown enum values and malformed/duplicate fields remain OPAQUE/PARTIAL. No helper assignment or Netfilter state is changed.

The schema was verified against Linux v6.12 `net/netfilter/nft_ct.c` and UAPI definitions. This is structural discovery, not proof that a kernel helper module is loaded or that a connection uses it. Live nftables reads remain denied in this development environment; FR-02 and the release remain PARTIAL.

## Earlier increment: 0.3.17

## Included in 0.3.17

Standalone nftables `connlimit` objects now expose a bounded typed connection threshold and supported inversion flag through existing IPC v8. The threshold is a configured maximum, not a live connection count. The count is required; omitted optional flags remain absent. Unknown flags, unknown/duplicate/malformed attributes and invalid byte-order markers remain OPAQUE/PARTIAL.

The layout and network byte order were verified against Linux v6.12 `net/netfilter/nft_connlimit.c` and its UAPI definitions. The implementation, API and runtime collector remain read-only. Live nftables reads are denied by this development environment, so FR-02 and the release remain PARTIAL.

The clean-source Ubuntu 24.04 amd64 package and SPDX 2.3 SBOM are in `target/release-artifacts/0.3.17/`. Their SHA-256 values are recorded in the [connlimit implementation report](FR02_CONNLIMIT_IMPLEMENTATION.md) and release manifest. The package is unsigned and uninstalled.

## Earlier increment: 0.3.16

## Included in 0.3.16

Standalone nftables `quota` and `limit` objects now expose bounded typed values through the existing firewall record DTO and IPC v8. Quota values remain 64-bit, including consumed bytes. Limit exposes its 64-bit rate/unit, burst, type, and supported inversion flag. Unknown/duplicate/malformed values and unsupported flags stay OPAQUE/PARTIAL. Wire widths and endianness were checked against Linux v6.12 implementation sources.

Synthetic fixtures add quota and limit records for desktop/mobile browser proof. Live nftables reads remain permission-limited in this development environment; FR-02 and the release remain PARTIAL.

## Earlier increment: 0.3.15

## Included in 0.3.15

Flowtable and nftables object scalar fields now decode in network byte order on every host architecture. Standalone stateful `counter` objects expose bounded table/name/type/handle/reference fields and their 64-bit byte and packet values. Unknown, duplicate, malformed and oversized data remains OPAQUE/PARTIAL. Object user data is not exposed; no IPC version change was needed.

The full `scripts/ci.sh` passed with 153 Rust tests, strict Rust/WASM Clippy, release and WASM builds, dependency-boundary checks, package validation, cargo audit, Playwright and HTTPS regression. Synthetic counter-object records were checked in Chromium at 1440×900 and 390×844. Ten local read-only Netfilter requests and the independent `nft` oracle returned `PermissionDenied`; live firewall data remains unverified. Audit found no known vulnerable dependency and retained the allowed warning for unmaintained `paste 1.0.15` (`RUSTSEC-2024-0436`).

The clean-source Ubuntu 24.04 amd64 package and SPDX SBOM evidence is recorded in [FR-02 counter-object report](FR02_COUNTER_OBJECT_IMPLEMENTATION.md). The package is unsigned and was not installed. FR-02 and the overall release remain PARTIAL.

## Earlier increment: 0.3.14

## Included in 0.3.14

The native read-only chain inventory now projects supported base-chain hook number/name, signed hook priority, interface references, chain type, policy, flags and 64-bit chain counters into existing generic attributes. Unknown, duplicate, malformed and oversized values remain OPAQUE/PARTIAL. IPC stays at v8 and the runtime request set remains GET-only.

The full CI passed with 150 Rust tests, strict Clippy, release/WASM, package validation, cargo audit, Playwright and HTTPS regression. Ten local unprivileged Netfilter reads and the `nft` oracle returned `PermissionDenied`; no live chain data was available. Desktop/mobile proof uses synthetic fixtures under `docs/evidence/`. FR-02 and release status remain PARTIAL.

The clean-source Ubuntu 24.04 amd64 package was rebuilt from commit `6a6dd6d34be597ecb65c48de5a4fba31f0997ee5`; the manifest records `source_tree_dirty=false`. The DEB SHA-256 is `f453ee179c63837eae42447e6142139b95121dde55b8d6bdc8b3b26966ebf075`; SPDX SBOM SHA-256 is `b84723e818d19edc789f5eac974a8a27eb68d56dd79c63fe004fd3b3eb9eec6c`. The unsigned package passed validation and was not installed.

## Earlier increment: 0.3.13

- Read-only flowtable discovery exposes supported table/name/handle, hook number/priority, ordered device references, reference count and known offload/counter flags using IPC v8.
- Nested attributes are length-checked and bounded. Unknown, repeated, malformed and oversized fields remain OPAQUE/PARTIAL.

## Verification

`scripts/ci.sh` passed with exit 0 and 146 Rust tests. Fmt, strict Rust/WASM Clippy, release/WASM builds, dependency boundaries, audit, package validation, Playwright and HTTPS regression passed. Ten local unprivileged nftables reads and the independent `nft` oracle returned `PermissionDenied`; live flowtable data remains unverified. Synthetic desktop and mobile screenshots are under `docs/evidence/`.

The CI package was built from a dirty source tree and is not a release artifact. A clean-source Ubuntu 24.04 amd64 package was rebuilt from commit `f2c9ba94725dee71652627dfe6ddfaebb4a3f2ab` (`source_tree_dirty=false`); DEB SHA-256 is `526b337df0904a6f8b1601b641318c1575d55a5c21303558a879750e8fdb4540`, SPDX SBOM SHA-256 is `cb58a987c7074bc9bf4da182bd6973faee6c737429cd9ea12c2c19d2690837ee`. Package validation passed; the unsigned package was not installed. FR-02 and the release remain PARTIAL. The projection does not prove hardware offload is active or interpret packet flow. No host firewall, route, interface, service or namespace was changed.

## Earlier increment: 0.3.12

The read-only `immediate` projection exposes supported nftables verdict codes and chain name/ID references in source order. Unknown/duplicate fields, unsupported codes and incomplete jump/goto targets remain OPAQUE/PARTIAL; rule control flow is not evaluated.

`scripts/ci.sh` passed with exit 0 and 142 Rust tests. Ten local unprivileged nftables reads and the independent `nft` oracle returned `PermissionDenied`; live nftables data remains unverified. The clean-source Ubuntu 24.04 amd64 package from commit `971d95153477dbd24bfa49324c6af89185fd3401` has SHA-256 `ae89303eac1ac99ad74c7df765f52fedb7c2204077959846aa50a54ffa17a9b4`. SPDX SBOM SHA-256 is `295136f9f00765dbbb930f6e5d1e2341cf53529254fecf03ab9b5733698aa928`. The package is unsigned and was not installed.

## Earlier increment: 0.3.11

## Included in 0.3.11

- Read-only rule discovery now projects nftables `nat` mode/family/register references/flags and native 64-bit per-rule byte/packet counter values through the existing typed DTO and UI.
- Unknown expression types stay opaque. Duplicate, flagged, malformed-width, incomplete counter, unsupported family/type/register/flag fields are marked incomplete. NAT register identifiers do not get interpreted as packet addresses; IPC remains v8.

## Verification

`cargo fmt --check`, strict Rust/WASM Clippy, all 140 workspace tests, release and WASM builds, `cargo audit`, package validation, Playwright, and HTTPS regression passed in `scripts/ci.sh` (exit 0). Browser fixtures rendered NAT and wide counter fields in DEMO at desktop and mobile sizes. Ten local read-only Netfilter cycles and the independent native oracle returned `PermissionDenied`; live firewall discovery remains PARTIAL. `cargo audit` found no known vulnerable dependency and retained the allowed `paste 1.0.15` unmaintained advisory (`RUSTSEC-2024-0436`).

FR-02 and the release remain PARTIAL. Clean-source DEB SHA-256 is `84dd97f74e74b3c7b7eaef2c5f84a7121ff4719babf29f2f2c88406ba0e1c739`; SPDX SBOM SHA-256 is `8e94c654d3819d20635c1fc4185eef036966c0cfc61cc2ceb26c34aa52a35cf0`. The package is unsigned and was not installed. No live firewall data was obtained under the available local permissions. No host firewall, route, interface, service or namespace was changed.

## Earlier increment: 0.3.10

## Included in 0.3.10

- Read-only nftables set-element projection now exposes supported interval `KEY_END` data as a bounded hex endpoint and renders `start..=end` in the Leptos discovery table.
- Unsupported nested fields, duplicate values, unexpected flags and values above the projection limit remain OPAQUE/PARTIAL. IPC stays at protocol v8 because the existing DTO already carried the endpoint fields.

## Verification

`scripts/ci.sh` passed with 136 Rust tests, strict Rust/WASM Clippy, release/WASM builds, package validation, Playwright and HTTPS regression. Ten local unprivileged nftables cycles and the independent native oracle returned `PermissionDenied`, so live firewall discovery remains PARTIAL. `cargo audit` found no known vulnerable dependency and retained one allowed warning for unmaintained `paste 1.0.15` (`RUSTSEC-2024-0436`). Synthetic range screenshots passed review on desktop and mobile.

Release status remains PARTIAL. The package is unsigned and not a production acceptance. No host firewall, route, interface, service or namespace was changed.

## Earlier increment: 0.3.9

## Included in 0.3.9

- IPC protocol v8 carries bounded typed nftables set/map metadata and ordered set elements, including key/data hex, verdict-map references, flags, timeout and expiration.
- API search and the Leptos firewall discovery page expose the new fields. Unknown, duplicate, nested, oversized and truncated values stay marked OPAQUE/PARTIAL; raw datagrams remain in the agent's bounded local capture.
- No Netlink write operation or new receive path was added.

## Verification

`scripts/ci.sh` passed with 135 Rust tests, strict Rust/WASM Clippy, release/WASM builds, package validation, Playwright and HTTPS regression. Ten local unprivileged nftables runtime cycles and the independent native oracle returned `PermissionDenied`; live firewall discovery therefore remains PARTIAL. `cargo audit` found no known vulnerable dependency and retained one allowed warning for unmaintained `paste 1.0.15` (`RUSTSEC-2024-0436`). Synthetic set/map screenshots passed visual review at desktop and mobile sizes.

Release status remains PARTIAL. This is not RC 1.0, not signed, and not a production acceptance. No host firewall, route, interface, service or namespace was changed.

## Earlier increment: 0.3.8

## Included

- Raw-first, bounded, read-only native nftables discovery prototype.
- Read-only IPv4/IPv6 conntrack inventory prototype.
- Partial authenticated local `/proc` monitoring sampler, stale status, Prometheus metrics and explicit synthetic DEMO.
- Ubuntu 24.04 amd64 DEB assembly, systemd unit files, SPDX 2.3 SBOM and SHA-256 manifest.
- Typed bounded candidate configuration model, schema/reference validation, semantic diff and audited SQLite draft store (maximum 100 drafts / 64 MiB). No system apply operation is available.
- Structured, bounded nftables expression attribute projection for the six decoder-supported expression families; unsupported expression values remain opaque and raw messages remain agent-local.
- Typed IPC protocol v7. No kernel mutation or Apply operation is available.
- FR-05 now separates stored desired revisions from observed host configuration; validated drafts can be atomically committed to a bounded, immutable SQLite revision history. The endpoint explicitly reports `stored_desired_not_applied`; the host remains `not_adopted`.
- The Leptos configuration page can confirm a validated candidate as a local desired revision. It has no host Apply capability.

## Verification

Verification for version 0.3.8: `scripts/ci.sh` passed with 130 workspace tests, Rust and WASM strict Clippy, release and WASM builds, package validation, Playwright and HTTPS regression. `cargo audit` reported the existing unmaintained `paste 1.0.15` advisory and no known vulnerability. The local nftables runtime smoke was denied by the kernel for all 10 cycles; see `CONFIGURATION_REVISION_IMPLEMENTATION.md` for this boundary and remaining gaps.

## Release status: PARTIAL

This build is not RC 1.0 and is not signed. Full firewall expression semantics and independent runtime oracle, conntrack kernel permission/oracle, FR-04 network monitoring/drift, full FR-05 ownership and conflict engine, FR-06 management, FR-07 safe apply, FR-09 UI completion and multi-platform/production acceptance remain open. DEB installation, service start, upgrade, rollback and removal were not tested.

No production network configuration was changed.
# LSG 0.3.26 — local release-program increment

## Included in 0.3.26

Adds bounded nftables `masq` and `redir` expression projections using their distinct Linux v6.12 NLA layouts. BE32 flags are optional; protocol-register IDs are retained only when both endpoints are present. Register IDs are not presented as ports, and omitted values are not synthesized. Unknown flags/attributes, duplicate fields, malformed encodings and unpaired registers remain OPAQUE/PARTIAL. IPC v8 and the shared read-only transport are unchanged.

Full `scripts/ci.sh` passed with 175 workspace Rust tests, fmt, strict Rust/WASM Clippy, release/WASM builds, dependency-boundary checks, cargo audit, package validation, Playwright desktop/mobile and HTTPS regression. Ten local nftables and ten conntrack API cycles returned structured `PermissionDenied`; live decoding remains unverified, so FR-02 and the release stay PARTIAL. Screenshots use synthetic data: `docs/evidence/nftables-masq-redir-synthetic-*.png`.

The clean-source Ubuntu 24.04 amd64 package was built from `1e408844ddf6a1adb4c424c284d6deefe6c812c0` with `source_tree_dirty=false`. DEB SHA-256: `4c05f64dafc0c0737c62b8b2cef77db3d0695be4ad3e12db2f0a13f5a65bef47`; SBOM SHA-256: `de177ff7fea5b771f0d175f0ceeb50b4dc2cd689de8ef4a8064f5f15c7c15304`. `SHA256SUMS` passed. The package is unsigned and was not installed.
