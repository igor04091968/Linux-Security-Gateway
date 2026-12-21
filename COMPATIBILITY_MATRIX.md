# Compatibility matrix — LSG Release Program 1.0

|Target|Evidence|Status|
|---|---|---|
|Ubuntu 24.04, amd64, local developer account|0.3.28 DEB/SBOM from `bfc1772dc39bbb0ecfcf569dfe0894f842cc1e51`; `source_tree_dirty=false`; DEB `123458642060ef7528853be8389bc80d1b9dc681529206aeaa13148ebf9a1c41`; SBOM `714c86b4990ea940fa838136b929e58ee667d27d09696648a796be05ac7c2416`; `SHA256SUMS` verified|BUILD/PACKAGING PASS; installation and service lifecycle NOT TESTED|
|Rust 1.95.0 toolchain|Pinned toolchain commands in `scripts/ci.sh`: fmt, strict Clippy, workspace tests, release builds|PASS|
|`wasm32-unknown-unknown` / Trunk 0.21.14|Strict Clippy and release frontend build|PASS|
|Playwright Chromium harness|Desktop 1440×900 and mobile 390×844 scenarios, including synthetic candidate validation/local desired-revision commit, observed state remaining not_adopted, and bounded nftables expression/stateful-object DTO fixtures|0.3.28 full CI PASS; `payload` screenshots are in `docs/evidence/`|
|TASK-003.2 local kernel runtime|Previously accepted ten-cycle unprivileged read-only route discovery and independent oracle, documented in task report and Memora #9731|PASS for that bounded historical gate only|
|Current-kernel nftables runtime|0.3.27 full CI made ten sequential local unprivileged API reads; all returned structured `PermissionDenied`; native nftables oracle also returned `PermissionDenied`. Only anonymized status/count/timing data was retained.|READ PATH VERIFIED TO ERROR HANDLING; live data and successful oracle comparison NOT TESTED|
|Current-kernel conntrack runtime|0.3.27 full CI made ten sequential local unprivileged API reads; all returned structured `PermissionDenied`. The independent conntrack oracle is unavailable.|READ PATH VERIFIED TO ERROR HANDLING; live tuple decoding and oracle comparison NOT TESTED|
|Other kernel versions, distributions, architectures|No compatibility runs|NOT TESTED|
|DEB install, upgrade, downgrade, remove, rollback|Not executed|NOT TESTED|
|Production deployment or privileged acceptance|Not executed|NOT TESTED; separate owner gate|

The current package target is Ubuntu 24.04 amd64 only. No broader platform support is claimed. The local build produced an unsigned package; package signing and repository metadata remain open. See [Deployment Guide](DEPLOYMENT_GUIDE_RU.md) and [release readiness](RELEASE_READINESS_MATRIX.md).
