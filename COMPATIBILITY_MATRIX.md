# Compatibility matrix — LSG Release Program 1.0

|Target|Evidence|Status|
|---|---|---|
|Ubuntu 24.04, amd64, local developer account|0.3.29 DEB/SBOM from `be4e1a226d64ec50b47033a80c064e2004c5bfad`; `source_tree_dirty=false`; DEB `1ee1bd730da713487b734bd12c36895af1d96c6bf281e458e75254605f8463d1`; SBOM `8b565e51449dafaa36797e5994847336b66e9e7da783aa952f53203fac4f4651`; `SHA256SUMS` verified|BUILD/PACKAGING PASS; unsigned; installation and service lifecycle NOT TESTED|
|Rust 1.95.0 toolchain|Pinned toolchain commands in `scripts/ci.sh`: fmt, strict Clippy, workspace tests, release builds|PASS|
|`wasm32-unknown-unknown` / Trunk 0.21.14|Strict Clippy and release frontend build|PASS|
|Playwright Chromium harness|Desktop 1440×900 and mobile 390×844 scenarios, including synthetic candidate validation/local desired-revision commit, observed state remaining not_adopted, and bounded nftables expression/stateful-object DTO fixtures|0.3.29 full CI PASS; synthetic screenshots are in `docs/evidence/`|
|TASK-003.2 local kernel runtime|Previously accepted ten-cycle unprivileged read-only route discovery and independent oracle, documented in task report and Memora #9731|PASS for that bounded historical gate only|
|Current-kernel nftables runtime|0.3.27 full CI made ten sequential local unprivileged API reads; all returned structured `PermissionDenied`; native nftables oracle also returned `PermissionDenied`. Only anonymized status/count/timing data was retained.|READ PATH VERIFIED TO ERROR HANDLING; live data and successful oracle comparison NOT TESTED|
|Current-kernel conntrack runtime|0.3.27 full CI made ten sequential local unprivileged API reads; all returned structured `PermissionDenied`. The independent conntrack oracle is unavailable.|READ PATH VERIFIED TO ERROR HANDLING; live tuple decoding and oracle comparison NOT TESTED|
|Other kernel versions, distributions, architectures|No compatibility runs|NOT TESTED|
|DEB install, upgrade, downgrade, remove, rollback|Not executed|NOT TESTED|
|Production deployment or privileged acceptance|Not executed|NOT TESTED; separate owner gate|

The current package target is Ubuntu 24.04 amd64 only. No broader platform support is claimed. The local build produced an unsigned package; package signing and repository metadata remain open. See [Deployment Guide](DEPLOYMENT_GUIDE_RU.md) and [release readiness](RELEASE_READINESS_MATRIX.md).
