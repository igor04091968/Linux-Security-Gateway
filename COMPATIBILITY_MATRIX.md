# Compatibility matrix — LSG Release Program 1.0

|Target|Evidence|Status|
|---|---|---|
|Ubuntu 24.04, amd64, local developer account|Clean-source 0.3.38 DEB/SBOM from `6171da115f210c530f950326c5f050eb313555fe`; manifest `source_tree_dirty=false`; DEB SHA-256 `0b1332340c082381cf8272acfa7e68689051c10e65cbd169a982c85d87a66e38`; SPDX SBOM SHA-256 `caa7aef6adb139cd48b69f4f1d43265b0b662e332a290e47c922d90bc0b0a1db`; `SHA256SUMS` and package metadata verified.|BUILD/PACKAGING PASS; unsigned and uninstalled; install/service lifecycle NOT TESTED|
|Rust 1.95.0 toolchain|Pinned toolchain commands in `scripts/ci.sh`: fmt, strict Clippy, workspace tests, release builds|PASS|
|`wasm32-unknown-unknown` / Trunk 0.21.14|Strict Clippy and release frontend build|PASS|
|Playwright Chromium harness|Desktop 1440×900 and mobile 390×844 scenarios, including synthetic candidate validation/local desired-revision commit, observed state remaining not_adopted, bounded nftables expression/stateful-object DTO fixtures, and `fwd` projection|PASS in full 0.3.38 CI; screenshots at `docs/evidence/nftables-fwd-synthetic-*`|
|TASK-003.2 local kernel runtime|Previously accepted ten-cycle unprivileged read-only route discovery and independent oracle, documented in task report and Memora #9731|PASS for that bounded historical gate only|
|Current-kernel nftables runtime|0.3.38 full CI browser harness made ten sequential local unprivileged API reads; all returned structured `PermissionDenied`; native nftables oracle also returned `PermissionDenied`. Only anonymized status/count/timing data was retained.|READ PATH VERIFIED TO ERROR HANDLING; live data and successful oracle comparison NOT TESTED|
|Current-kernel conntrack runtime|0.3.38 full CI browser harness made ten sequential local unprivileged API reads; all returned structured `PermissionDenied`. The independent conntrack oracle is unavailable.|READ PATH VERIFIED TO ERROR HANDLING; live tuple decoding and oracle comparison NOT TESTED|
|Other kernel versions, distributions, architectures|No compatibility runs|NOT TESTED|
|DEB install, upgrade, downgrade, remove, rollback|Not executed|NOT TESTED|
|Production deployment or privileged acceptance|Not executed|NOT TESTED; separate owner gate|

The current package target is Ubuntu 24.04 amd64 only. No broader platform support is claimed. The local build produced an unsigned package; package signing and repository metadata remain open. See [Deployment Guide](DEPLOYMENT_GUIDE_RU.md) and [release readiness](RELEASE_READINESS_MATRIX.md).
