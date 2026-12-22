# LSG Release Program 1.0 — implementation report

**Status: PARTIAL — not a Release Candidate.**  
**Report date:** 2026-12-22
**Latest implementation version:** 0.3.38
**Repository:** `/home/igor/Projects/Linux-Security-Gateway`

Version 0.3.38 adds a bounded nftables `fwd` projection. Full `scripts/ci.sh` passed with 196 Rust tests, fmt, strict native/WASM Clippy, release/WASM builds, dependency-boundary checks, audit, package validation, Playwright and HTTPS regression. Ten local nftables and conntrack reads returned `PermissionDenied`; live projection remains NOT TESTED. A clean-source Ubuntu 24.04 amd64 package from `6171da115f210c530f950326c5f050eb313555fe` records `source_tree_dirty=false`; DEB SHA-256 `0b1332340c082381cf8272acfa7e68689051c10e65cbd169a982c85d87a66e38`, SPDX SBOM SHA-256 `caa7aef6adb139cd48b69f4f1d43265b0b662e332a290e47c922d90bc0b0a1db`; checksums and package metadata verified. Package unsigned and uninstalled. FR-02 and the overall release remain PARTIAL. See [fwd report](FR02_FWD_IMPLEMENTATION.md), [dup report](FR02_DUP_IMPLEMENTATION.md), [socket report](FR02_SOCKET_IMPLEMENTATION.md), [tproxy report](FR02_TPROXY_IMPLEMENTATION.md), [synproxy report](FR02_SYNPROXY_IMPLEMENTATION.md), [hash report](FR02_HASH_IMPLEMENTATION.md), [numgen report](FR02_NUMGEN_IMPLEMENTATION.md), [rt report](FR02_RT_IMPLEMENTATION.md), [exthdr report](FR02_EXTHDR_IMPLEMENTATION.md), [security scan report](SECURITY_SCAN_REPORT.md), and [payload report](FR02_PAYLOAD_IMPLEMENTATION.md).

## Baseline and drift

The program named `71b94e0e2ea84d74507c473def222122bcb9074d` as its expected starting point. At the start of the program, actual HEAD was `8d504bbb6233029f4b88696fced8a00866dd0069`, after the already committed read-only nftables/conntrack, partial monitoring, local package, candidate-engine, sampler and nftables expression increments. Later FR-02 increments through 0.3.11 ended at documentation commit `1689a327ab8caad2f542556bc439de718e437e9f`; 0.3.12 ended at documentation commit `63334623f61ec87c65d850c4914c010257efccaa` and implementation commit `971d95153477dbd24bfa49324c6af89185fd3401`. No baseline reset was performed. The 0.3.8 desired-revision increment was committed as `e9b259cb1c91755e5ebc5a71a83a07025359b25f`.

The 0.3.8 evidence checkpoint is `e080b25b12eed3a04fdb4491c897bad7be9118e7`. Versions 0.3.9–0.3.11 add bounded set/map, interval, NAT and counter projections; 0.3.12 adds nested rule verdict fields; 0.3.13 adds flowtable metadata and device references. See the [set/map](FR02_SET_PROJECTION_IMPLEMENTATION.md), [interval-set](FR02_INTERVAL_SET_IMPLEMENTATION.md), [NAT/counter](FR02_NAT_COUNTER_IMPLEMENTATION.md), [verdict](FR02_VERDICT_IMPLEMENTATION.md), and [flowtable](FR02_FLOWTABLE_IMPLEMENTATION.md) reports.

Memora baseline #9731 was read from the local replica. It confirms TASK-003.2 PASS only within its local READ-ONLY scope. Historical TASK-000 and TASK-003.1 statuses were not changed.

## Version 0.3.31 increment

Baseline: `b091e76e73a4d4209c26b3bb316de6c8c10a5c4d`. Implementation commit: `def0dd643336e393e4c8d276ff26a32e6628fe8f`; reporting commit: `1563db71c51ff960a028f34341587b0e744e8c77`. This increment adds a bounded structural projection for nftables `rt`: five known keys, network-byte-order validation, duplicate/unknown/missing-field handling, and key-specific result/register-window checks. The decoder does not inspect register values or infer effective routes. Two deterministic fixtures and synthetic browser checks cover desktop and mobile layouts. Full CI passed with 182 tests and all configured build, lint, browser, HTTPS, audit, and package-validation checks. Ten read-only nftables API attempts and the independent native oracle returned `PermissionDenied`; successful live Netfilter data remains NOT TESTED. Clean-source package and SBOM hashes, with manifest `source_tree_dirty=false`, are recorded in [the increment report](FR02_RT_IMPLEMENTATION.md) and [compatibility matrix](COMPATIBILITY_MATRIX.md). FR-02 remains PARTIAL.

## Version 0.3.32 increment

Baseline: `40c8550742bbec64ddb5545831ee7759b0a0ffb1`. Implementation commit: `42f8c486f74d02c5ca9ba71fa52d4d98acdcc872`; reporting commit: `24daea5bd4561f7e94efd8dde75b2e84339666aa`. Adds bounded projection for nftables `numgen` dump metadata, verified against Linux v6.12 source and UAPI. The projection checks the four BE32 dump fields, mode, destination register, nonzero modulus and arithmetic range; it does not generate values or evaluate the rule. Full CI passed with 184 tests. Ten nftables reads and the native oracle returned `PermissionDenied`, so successful live projection is NOT TESTED. The clean-source package manifest records `source_tree_dirty=false`; DEB SHA-256 `c0809b6eb4cff29886d53df892408ae519bd2e05ea6177541bedac3b3478d9e0`, SPDX SBOM SHA-256 `52c23b7c8670efd008c09ed59c55ac91b0a72ccdffbbb2d2081df6607bd25076`; checksums and DEB metadata passed. Package unsigned and uninstalled. See [the increment report](FR02_NUMGEN_IMPLEMENTATION.md). FR-02 and the release remain PARTIAL.

## Version 0.3.33 increment

Baseline: `8e4897b74573de2f3840ae8543fd8a3d16e9bb7f`. Implementation commit: `6acf90c83e1f9aad0c6b5ce3024e91a55e60e1cc`; reporting commit: `4f0136215dbe3a66a7c47aadb71c173c04ac9321`. Adds bounded projection for nftables `hash` dump fields, verified against Linux v6.12 source and UAPI. Jenkins and symmetric modes have conditional required/forbidden attributes; source and destination register windows, optional seed/offset, modulus and arithmetic range are handled without calculating a hash. Full CI passed with 186 tests; ten read-only nftables requests and the native oracle returned `PermissionDenied`, so live projection is NOT TESTED. Clean-source package manifest records `source_tree_dirty=false`; DEB SHA-256 `edfd8a9be681557d51cd792e7908be16763d2a7b3e470abfca38f12afecd9e0c`; SPDX SBOM SHA-256 `b68f11d1117fc43c8fbcdad33f20fd148e0667ed98c1675ac7b251faacca0a4c`. Checksums and package metadata passed. Package unsigned and uninstalled. See [the increment report](FR02_HASH_IMPLEMENTATION.md). FR-02 and release remain PARTIAL.

## Version 0.3.34 increment

Baseline: `4c2a3a88048e2cc416347b95611361acc38b9e04`. Implementation commit: `47e78b4b39cca157588669d09dc4e455f201baee`; documentation/package-source commit: `29a96014eb19fce412aa429c7e911f0e0332f9ff`. Adds a bounded `synproxy` projection for Linux v6.12 dump fields MSS, WSCALE and FLAGS. Offline tests verify widths, network-order markers, ordering, required fields, option mask and malformed/duplicate/unknown attributes. Full `scripts/ci.sh` passed with 188 Rust tests, strict Rust/WASM Clippy, release/WASM builds, browser checks and HTTPS regression. Ten local nftables and conntrack reads returned `PermissionDenied`, so live projection is NOT TESTED. The clean-source package hashes and validation are recorded in the [increment report](FR02_SYNPROXY_IMPLEMENTATION.md) and [compatibility matrix](COMPATIBILITY_MATRIX.md).

## Version 0.3.35 increment

Baseline: `165858875e2f8bee4395cb4cc43afed968c2caea`. Implementation commit: `0a3038d19ef4a4d21326a5d61a84689a46d48768`; documentation/package-source commit: `f8fad9e0c070fd1565176c3c9a33ec40c8001a52`. Adds a bounded `tproxy` projection for Linux v6.12 target-family and optional address/port register fields. Tests cover supported family values, register windows, incomplete and invalid combinations, unknown/duplicate attributes, wrong byte order and malformed width. Full CI passed with 190 Rust tests, strict Rust/WASM Clippy, release/WASM, audit, package validation, Playwright and HTTPS. Ten local nftables and conntrack requests returned `PermissionDenied`, so live projection is NOT TESTED. Clean-source package hashes and validation are recorded in the [increment report](FR02_TPROXY_IMPLEMENTATION.md) and [compatibility matrix](COMPATIBILITY_MATRIX.md).

## Version 0.3.36 increment

Baseline: `f1b8cc85542b49a4cbec93d79c461ea35df0ea9e`. Implementation commit: `0bdad7ce2a29d650b0d131926d02d45b8b260d5a`; documentation/package-source commit: `ea2940456c53a3ebb1869246708210eae11532f9`. Adds bounded projection for Linux v6.12 `socket` key, destination register and optional cgroup-v2 level. The projection validates supported keys, BE32 fields, key-specific register windows, required/forbidden level fields and maximum level. Full CI passed with 192 Rust tests and browser/HTTPS checks. Ten local nftables and conntrack reads returned `PermissionDenied`; live projection is NOT TESTED. Clean-source package hashes and validation are recorded in the [increment report](FR02_SOCKET_IMPLEMENTATION.md) and [compatibility matrix](COMPATIBILITY_MATRIX.md).

## Version 0.3.37 increment

Baseline: `8fbb7fca47bd7f59641b4a39f840ec46b8d697ab`. Implementation commit: `243064a7e218cab39911ab15fb8c746d6f65b2ce`; documentation/package-source commit: `93ed906f57e4cac6cc40c44b99ec06b25eae67b3`. Adds bounded Linux v6.12 `dup` expression projection for address and device source-register attributes. It validates BE32 encoding, register windows, duplicates and unknown fields while preserving opaque data. Full CI passed with 194 Rust tests, strict Clippy, release/WASM builds, audit, package validation, Playwright and HTTPS regression. Ten local nftables and conntrack cycles returned `PermissionDenied`; the independent nftables oracle was denied and the conntrack oracle was unavailable. Therefore live projection remains NOT TESTED. The clean-source DEB/SBOM hashes are recorded in the [increment report](FR02_DUP_IMPLEMENTATION.md) and [compatibility matrix](COMPATIBILITY_MATRIX.md). Package is unsigned and uninstalled.

## Version 0.3.38 increment

Baseline: `8add5e2b9b3cb4b928e9a903dd34733a5620a736`. Implementation commit: `54915984d3741ce2d7a13ed8a82966d756f7d9d3`; documentation/package-source commit: `6171da115f210c530f950326c5f050eb313555fe`. Adds bounded Linux v6.12 `fwd` projection for netdev device-only and IPv4/IPv6 neighbor forwarding. It validates BE32 source registers/protocol, mode-specific required fields, duplicates, unknowns, and family-specific address register windows. It does not evaluate packet values or enclosing chain family/hook constraints. Full CI passed with 196 Rust tests. Ten local Netfilter API reads and the native nft oracle returned `PermissionDenied`; successful live projection is NOT TESTED. Clean-source package/SBOM hashes are in [the increment report](FR02_FWD_IMPLEMENTATION.md) and [compatibility matrix](COMPATIBILITY_MATRIX.md).

The 0.3.22 implementation is committed as `1112aeed6d85e81601cd9bf165e863daa466b700`, from baseline `40ff413774b9da739d975ffd76fa2296fb53439c`. The 0.3.23 implementation is `b3c0764a55fcda162fa0a3c544c5f77b41a6e029`, based on the 0.3.22 final commit `f618d109ba27b438dabe510832ab00afd217945f`.

Version 0.3.24 code is committed as `14bc1ae710cace39caa6e8260b00e08295bb5b3d`, from baseline `d4ccff59b91f889fbea75f7d73d9ecc35c41fa72`. Its implementation report records the fixtures, screenshots, runtime limitation, and full CI result.

Version 0.3.25 code is committed as `de17a9ec3731a652fecb8c2bd29ccff7a2114d14`, from baseline `4c78d13f516236fccffe3be647ac5cf578600a9e`. Its report records the kernel layouts, offline fixtures, screenshots, CI evidence and runtime limitation.

## Version 0.3.26 increment

The shared expression decoder now handles Linux v6.12 nftables `masq` and `redir` NLA layouts. The attributes use different numeric assignments per expression; the projection preserves input order, optional BE32 flags and paired BE32 protocol-register IDs. It validates the known NAT flag mask, wire widths and byte order, duplicates, unknown attributes, register IDs and pair completeness. It does not infer translated ports from register references. IPC v8 and the shared raw-first read-only transport are unchanged.

Full `scripts/ci.sh` passed with 175 Rust tests, fmt, strict Clippy, release/WASM builds, dependency boundaries, `cargo audit`, DEB validation, Browser CI and HTTPS regression. Browser fixtures verify the typed output and synthetic desktop/mobile views. Ten local nftables and ten conntrack requests returned structured `PermissionDenied`; native nftables oracle also returned `PermissionDenied`. Successful live decoding remains NOT TESTED. See [the increment report](FR02_MASQ_REDIR_IMPLEMENTATION.md). No host network, Netfilter, namespace or service state changed.

## Version 0.3.27 increment

Adds the bounded `byteorder` expression projection. Linux v6.12 source accepts `ntoh`/`hton`, sizes 2/4/8 and bounded nonzero lengths; register data remains uninterpreted. Two deterministic tests were added. Full CI passed with 177 workspace tests and the existing formatting, strict lint, release/WASM, browser, HTTPS and audit checks. Ten local nftables and ten conntrack API reads returned `PermissionDenied`, so live discovery is not confirmed. See [the increment report](FR02_BYTEORDER_IMPLEMENTATION.md). The clean-source package hashes are recorded in the compatibility matrix.

## Version 0.3.28 increment

The shared projector validates nftables `payload` register mode, required selectors, length/offset ranges, data-register capacity and checksum metadata against Linux v6.12. Packet bytes and rule semantics are not evaluated. Forty `lsg-netfilter` tests passed; full CI passed with 178 workspace tests, strict lint, release/WASM, package validation, audit, browser and HTTPS checks. Synthetic desktop/mobile screenshots are recorded in `docs/evidence/`. Ten local nftables and ten conntrack API cycles returned `PermissionDenied`; successful live decoding is NOT TESTED. See [the increment report](FR02_PAYLOAD_IMPLEMENTATION.md). The CI package was built from a dirty source tree and is not a release artifact.

Version 0.3.28 implementation commit: `cd8ab3678785258aa4afabeacdb1baca6fca6fcd`, based on `8ee64ac83ea307ae777828581bd56b5c1139c09e`. Documentation/package source commit: `bfc1772dc39bbb0ecfcf569dfe0894f842cc1e51`; final package hash pins are recorded in `COMPATIBILITY_MATRIX.md`.

## Version 0.3.25 increment

The nftables `limit` and `quota` expression projections validate kernel BE64/BE32 layouts, expected flags and enums, repeated alignment padding, required fields, and quota bounds. They expose bounded rule fields through the existing API/IPC projection; they do not execute packet flow or mutate state. IPC v8 and the common read-only transport are unchanged.

Verification passed with 173 workspace tests, fmt, strict Rust/WASM Clippy, release/WASM build, dependency boundaries, cargo audit, package validation, Playwright desktop/mobile, and HTTPS regression. Ten local nftables and ten conntrack API cycles returned `PermissionDenied`; successful live decoding remains NOT TESTED. A clean-source DEB/SBOM from the documentation commit has verified hashes recorded in [the FR-02 report](FR02_LIMIT_QUOTA_IMPLEMENTATION.md). No host network or service state changed.

## Version 0.3.24 increment

The nftables `fib` projection validates BE32 destination-register, result, and flags attributes against the Linux v6.12 dump representation. Unknown, malformed, repeated, or incompatible values remain visible and partial. A new typed expression enum variant is also incomplete until explicitly handled. The work does not execute a FIB lookup or infer a packet path; IPC v8 and the fixed read-only request path are unchanged.

Verification passed with 171 workspace tests, fmt, strict Rust/WASM Clippy, release/WASM build, dependency-boundary checks, audit, package validation, browser checks, and HTTPS regression. The two screenshots use a synthetic fixture. Ten local nftables and ten conntrack API cycles returned `PermissionDenied`; successful live decoding remains NOT TESTED. A clean-source DEB/SBOM from the documentation commit has verified checksums recorded in [the FR-02 report](FR02_FIB_IMPLEMENTATION.md). No host network or service state changed.

## Implemented in this increment

- Version 0.3.8: immutable local desired-revision chain with parent links, optimistic base CAS, atomic candidate/revision/audit commit, retry idempotency, candidate/revision immutability triggers and a 1,000-revision / 256 MiB storage cap. The observed host state remains independently `not_adopted`.
- Added authenticated `GET /api/v1/configuration/desired` and `POST /api/v1/configuration/candidates/{id}/commit` requiring both edit and confirm permissions. Leptos distinguishes observed and desired state. Browser regression verifies a committed local desired model does not mark the host managed or apply it.
- Additional offline tests cover pre-validation rejection, immutable/idempotent commit, audit rollback, desired revision chaining, stale base, and history bounds.

- Versioned closed configuration schema for interface, address-group, route, and stateless firewall-rule intents.
- Bounded candidate persistence in SQLite, SHA-256 canonical digest, expected-base check, validation, object diff, and dependency ordering.
- Candidate store cap of 100 drafts and 64 MiB aggregate JSON; full stores reject new drafts without pruning or partial audit.
- Atomic candidate/audit transactions, authenticated API, server-side role and object-type checks, CSRF protection, paged summaries, diff and schema-validation endpoints.
- Leptos candidate page with explicit `not_adopted`, local draft save, schema validation, and semantic diff; no Apply action is exposed.
- ADR-019 and an implementation note document the boundary: validation is offline schema/reference validation and the running configuration remains `not_adopted`.
- Bounded five-second `/proc` resource sampling, CPU/RAM utilization derived only from valid samples, a 15-second stale threshold, protected Prometheus metrics, and periodic UI refresh with teardown.
- Periodic monitoring reads do not add audit rows, avoiding unbounded SQLite growth from polling.
- Package assembly checks SPDX contents and records SHA-256 values. No package was installed.

Previously committed increments provide local TASK-003.2 route discovery, partial GET-only nftables and conntrack inventory, `/proc` resource snapshots, and an Ubuntu 24.04 amd64 DEB packaging path. Their scope remains as recorded in the individual reports.

Version 0.3.7 adds bounded typed projections for the decoder-supported nftables `bitwise`, `cmp`, `immediate`, `lookup`, `meta`, and `payload` attributes. Unknown values remain opaque and raw datagrams stay agent-local; every firewall rule remains OPAQUE because register flow, verdict, NAT, and complete rule semantics are not implemented. IPC is now protocol v7. Rules are still exposed only through opt-in read-only discovery.

Version 0.3.9 adds ordered bounded projections for nftables set/map metadata and elements. The API/UI show keys as hex and verdict references as typed fields. Unknown, duplicate, oversized, nested and truncated values remain OPAQUE/PARTIAL; IPC is v8 and raw datagrams remain agent-local.

Version 0.3.10 projects a recognized single `KEY_END` data value to the already-versioned DTO fields and renders it as a bounded hex range. Unknown nested values, duplicates and values over the bound remain OPAQUE/PARTIAL; IPC remains v8.

Version 0.3.11 recognizes a constrained subset of `nat` and `counter` expression attributes. NAT projection exposes SNAT/DNAT type, IPv4/IPv6 family, register identifiers and bounded flags. Counter projection keeps kernel `u64` packet/byte values as decimal strings. Neither feature evaluates register flow, translated addresses, full NAT semantics, or named counter objects. Duplicate, malformed, absent-required, unsupported and truncated fields remain incomplete; IPC remains v8.

Version 0.3.12 projects supported nested `immediate` verdict codes, chain names, and chain IDs through the existing DTO. Unsupported codes, duplicate or unknown fields, missing verdicts and jump/goto without a target remain OPAQUE/PARTIAL. This does not trace register values or compute the rule-set control-flow result.

Version 0.3.13 projects bounded flowtable names, tables, handles, hook metadata, ordered device names, reference counts and known offload/counter flags. Unknown, duplicate, malformed and oversized nested fields remain OPAQUE/PARTIAL. It does not prove offload activation or interpret packet flow.

Version 0.3.14 adds bounded nftables chain projection for base-hook number/name, signed priority, devices, type, policy, flags and 64-bit byte/packet counters. Unknown policies/hooks, duplicate attributes, malformed counter widths, unknown nested attributes and oversized fields remain OPAQUE/PARTIAL. It does not decode complete rule control flow.

Version 0.3.15 adds bounded standalone counter-object projection and fixes big-endian decoding for relevant flowtable/object scalars. Version 0.3.16 adds bounded quota and limit object fields with Linux v6.12 wire widths. Version 0.3.17 adds standalone connlimit threshold and optional inversion projection through the existing DTO and IPC v8. Missing optional flags remain absent. Unknown, duplicate, malformed, oversized and unsupported values remain OPAQUE/PARTIAL. The connlimit field is a configured threshold, not a live conntrack count.

Version 0.3.22 adds bounded nftables `ct` expression projection using the existing typed attributes and IPC v8. It checks getter/setter register modes, key IDs, direction selectors, widths, byte-order markers and duplicates. The decoder does not evaluate register contents, conntrack state transitions or full rule dataflow.

Version 0.3.23 adds bounded nftables `objref` expression projection for named immediate objects and object-map references. The source register, type ID, and names are checked against Linux v6.12 dump encoding. Transaction-only `SET_ID` and unknown/malformed/mixed fields remain opaque or partial.

## Verification

Version 0.3.23 full `scripts/ci.sh` completed with exit 0: 169 workspace Rust tests, fmt, strict Rust/WASM Clippy, release/WASM builds, dependency boundaries, cargo audit, DEB validation, Playwright and HTTPS regression passed. Browser screenshots show synthetic `objref` projection at desktop/mobile sizes. Ten local nftables and ten conntrack API cycles returned structured `PermissionDenied`; the native nft oracle also returned `PermissionDenied`, and the conntrack oracle was unavailable. These cycles verify the denied-read path only; successful live projection is NOT TESTED. `cargo audit` reported no known vulnerable dependencies and retained the allowed `paste 1.0.15` advisory. The CI package was built from a dirty source tree and is not the clean-source release artifact. FR-02 and the release remain PARTIAL. No network, Netfilter, service or namespace state changed.

Version 0.3.12 verification passed with 142 Rust tests and a clean package build. Version 0.3.13 full CI passed with 146 Rust tests; see the [flowtable report](FR02_FLOWTABLE_IMPLEMENTATION.md). Version 0.3.14 full CI passed with 150 Rust tests, strict Rust/WASM Clippy, release/WASM builds, package validation, cargo audit, Playwright and HTTPS regression; ten local Netfilter reads and the independent `nft` oracle returned `PermissionDenied`. Chain screenshots use synthetic data at 1440×900 and 390×844. See the [chain report](FR02_CHAIN_IMPLEMENTATION.md). The clean-source Ubuntu 24.04 amd64 package was rebuilt from commit `6a6dd6d34be597ecb65c48de5a4fba31f0997ee5`; its manifest records `source_tree_dirty=false`. DEB SHA-256 is `f453ee179c63837eae42447e6142139b95121dde55b8d6bdc8b3b26966ebf075`, and SPDX SBOM SHA-256 is `b84723e818d19edc789f5eac974a8a27eb68d56dd79c63fe004fd3b3eb9eec6c`. Package validation passed; the package is unsigned and not installed.

The full `scripts/ci.sh` runs passed for versions 0.3.8, 0.3.9 and 0.3.10. Version 0.3.10 verification includes:

- Formatting and strict Rust/WASM Clippy: PASS.
- Workspace tests: 136 Rust tests passed.
- Release binaries and WASM build: PASS.
- Agent self-test: PASS; it reported `netlink_socket_opened=false` and `privileged_operations=false`.
- Dependency boundary checks: PASS; API/WASM have no Netlink dependency and collectors use fixed read-only requests.
- Playwright browser checks and HTTPS regression: PASS. Synthetic set/map screenshots were inspected at 1440×900 and 390×844.
- Ten sequential local nftables reads returned structured `PermissionDenied` in 24–94 ms each; the independent native `nft` oracle was also denied. These cycles verify fail-closed error handling but do not qualify live nftables collection, so FR-02 remains PARTIAL. No rule body or live network identity was persisted or logged.
- Ubuntu 24.04 amd64 package assembly, service-file verification, SPDX 2.3 SBOM and SHA-256 manifest: PASS, without installation. The clean 0.3.12 package and SBOM are under `target/release-artifacts/0.3.12/`; the manifest ties them to implementation commit `971d95153477dbd24bfa49324c6af89185fd3401`.
- `cargo audit`: no vulnerable dependency finding; one allowed unmaintained-crate warning for transitive `paste 1.0.15` (`RUSTSEC-2024-0436`).

Version 0.3.11 verification: the full `scripts/ci.sh` completed with exit 0. All 140 workspace tests passed, along with strict Rust/WASM Clippy, release/WASM builds, dependency boundaries, `cargo audit`, package validation, browser tests and HTTPS regression. The final mobile browser capture was repeated after a scroll-position adjustment and passed; one subsequent aggregate CI attempt was terminated with signal 15 during the slow security test group, with no test failure reported. The browser fixture displayed typed NAT fields and wide counters at 1440×900 and 390×844. Ten local read-only Netfilter cycles and the independent `nft` oracle returned `PermissionDenied`; this verifies fail-closed behavior only, so FR-02 remains PARTIAL. `cargo audit` found no known vulnerabilities and retained the existing `paste 1.0.15` advisory.

Version 0.3.12 verification: full `scripts/ci.sh` completed with exit 0 and 142 workspace tests passed. Fmt, strict Rust/WASM Clippy, release/WASM builds, dependency boundaries, `cargo audit`, DEB validation, Playwright and HTTPS regression passed. The desktop synthetic browser fixture shows verdict, target chain and chain ID. The mobile capture was also checked; the wide inventory table requires horizontal scrolling to reach expression details, tracked as remaining responsive UI work. Ten local nftables reads returned `PermissionDenied` in 22–54 ms each; the independent `nft` oracle was also denied. This confirms fail-closed behavior but does not validate live nftables records. Audit found no known vulnerable dependencies and retained the `paste 1.0.15` unmaintained-crate warning. The clean-source package rebuild is recorded after the 0.3.12 implementation commit.

The clean-source Ubuntu 24.04 amd64 package and manifest were rebuilt from implementation commit `971d95153477dbd24bfa49324c6af89185fd3401` (`source_tree_dirty=false`) and checksum-validated. The 0.3.12 DEB SHA-256 is `ae89303eac1ac99ad74c7df765f52fedb7c2204077959846aa50a54ffa17a9b4`; the SPDX SBOM SHA-256 is `295136f9f00765dbbb930f6e5d1e2341cf53529254fecf03ab9b5733698aa928`. The package is unsigned and was not installed. Historical 0.3.11 artifacts are under `target/release-artifacts/0.3.11/`.

The 0.3.8–0.3.17 DEB, manifest, SPDX SBOM and SHA-256 sums remain under their matching `target/release-artifacts/` directories. The latest artifacts are under `target/release-artifacts/0.3.17/`. Each manifest records its source commit and tree state. Package signatures are absent. Browser evidence uses synthetic data and is stored under `docs/evidence/`.

## Release gate

FR-01 retains its accepted local TASK-003.2 gate. FR-02, FR-03, FR-04, FR-05, FR-08 and FR-09 are PARTIAL. FR-06 and FR-07 are NOT STARTED. FR-10 is NOT READY. Detailed criteria and remaining work are in [RELEASE_READINESS_MATRIX.md](RELEASE_READINESS_MATRIX.md).

No privileged runtime test, configuration Apply, firewall/routing change, service installation, production deployment, performance qualification, broad kernel/OS compatibility run, or signed release was performed. No host network configuration or running network service was changed. This report therefore does not claim Release Candidate 1.0 or production acceptance.

## Artifacts

- [Release readiness matrix](RELEASE_READINESS_MATRIX.md)
- [Security acceptance report](SECURITY_ACCEPTANCE_REPORT.md)
- [Compatibility matrix](COMPATIBILITY_MATRIX.md)
- [Deployment guide](DEPLOYMENT_GUIDE_RU.md)
- [Administrator guide](ADMINISTRATOR_GUIDE_RU.md)
- [Release notes](RELEASE_NOTES.md)
- [FR-02 typed expression projection report](FR02_TYPED_EXPRESSION_IMPLEMENTATION.md)
- [FR-02 `byteorder` expression report](FR02_BYTEORDER_IMPLEMENTATION.md)
- [FR-02 `ct` expression report](FR02_CT_EXPRESSION_IMPLEMENTATION.md)
- [FR-02 object-reference expression report](FR02_OBJREF_IMPLEMENTATION.md)
- [FR-02 set/map projection report](FR02_SET_PROJECTION_IMPLEMENTATION.md)
- [FR-02 interval-set projection report](FR02_INTERVAL_SET_IMPLEMENTATION.md)
- [FR-02 NAT/counter projection report](FR02_NAT_COUNTER_IMPLEMENTATION.md)
- [FR-02 verdict projection report](FR02_VERDICT_IMPLEMENTATION.md)
- [FR-02 flowtable projection report](FR02_FLOWTABLE_IMPLEMENTATION.md)
- [FR-02 chain projection report](FR02_CHAIN_IMPLEMENTATION.md)
- [FR-02 standalone counter-object report](FR02_COUNTER_OBJECT_IMPLEMENTATION.md)
- [FR-02 quota/limit report](FR02_STATEFUL_OBJECTS_IMPLEMENTATION.md)
- [FR-02 connlimit report](FR02_CONNLIMIT_IMPLEMENTATION.md)
- [FR-02 `payload` expression report](FR02_PAYLOAD_IMPLEMENTATION.md)
- [Configuration engine implementation note](CONFIGURATION_ENGINE_IMPLEMENTATION.md)
- [Configuration revision implementation report](CONFIGURATION_REVISION_IMPLEMENTATION.md)
- Current package, SBOM, manifest, and checksums: `target/release-artifacts/0.3.30/`

## Version 0.3.30 increment

Adds a bounded `exthdr` projection for IPv6 extension headers, supported IPv4 options, TCP option read/set/strip, SCTP chunks, and DCCP options. The projection validates NLA widths and byte-order flags, duplicates, required fields, operation/flag values, register modes and window bounds. TCP strip dumps with zero-valued common fields and no registers are accepted as emitted by Linux v6.12. Unknown/malformed values remain opaque/partial. IPC v8 and the shared raw-first read-only transport are unchanged.

Full local `scripts/ci.sh` passed: 180 Rust tests, fmt, strict native/WASM Clippy, release/WASM, package validation, `cargo audit`, Playwright and HTTPS regression. Browser fixtures verified synthetic output at desktop and mobile sizes. Ten local nftables reads and the native oracle returned `PermissionDenied`, so live projection remains NOT TESTED. No network or system configuration changed. See [the increment report](FR02_EXTHDR_IMPLEMENTATION.md).
