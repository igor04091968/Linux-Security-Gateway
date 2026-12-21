# Compatibility matrix — LSG Release Program 1.0

|Target|Evidence|Status|
|---|---|---|
|Ubuntu 24.04, amd64, local developer account|0.3.26 DEB/SBOM from `1e408844ddf6a1adb4c424c284d6deefe6c812c0`; `source_tree_dirty=false`; DEB `4c05f64dafc0c0737c62b8b2cef77db3d0695be4ad3e12db2f0a13f5a65bef47`; SBOM `de177ff7fea5b771f0d175f0ceeb50b4dc2cd689de8ef4a8064f5f15c7c15304`; `SHA256SUMS` verified|BUILD/PACKAGING PASS; installation and service lifecycle NOT TESTED|
|Rust 1.95.0 toolchain|Pinned toolchain commands in `scripts/ci.sh`: fmt, strict Clippy, workspace tests, release builds|PASS|
|`wasm32-unknown-unknown` / Trunk 0.21.14|Strict Clippy and release frontend build|PASS|
|Playwright Chromium harness|Desktop 1440×900 and mobile 390×844 scenarios, including synthetic candidate validation/local desired-revision commit, observed state remaining not_adopted, and bounded nftables expression/stateful-object DTO fixtures|0.3.26 full CI PASS; `masq`/`redir` screenshots are in `docs/evidence/`|
|TASK-003.2 local kernel runtime|Previously accepted ten-cycle unprivileged read-only route discovery and independent oracle, documented in task report and Memora #9731|PASS for that bounded historical gate only|
|Current-kernel nftables runtime|0.3.26 full CI made ten sequential local unprivileged API reads; all returned structured `PermissionDenied`; native nftables oracle also returned `PermissionDenied`. Only anonymized status/count/timing data was retained.|READ PATH VERIFIED TO ERROR HANDLING; live data and successful oracle comparison NOT TESTED|
|Current-kernel conntrack runtime|0.3.26 full CI made ten sequential local unprivileged API reads; all returned structured `PermissionDenied`. The independent conntrack oracle is unavailable.|READ PATH VERIFIED TO ERROR HANDLING; live tuple decoding and oracle comparison NOT TESTED|
|Other kernel versions, distributions, architectures|No compatibility runs|NOT TESTED|
|DEB install, upgrade, downgrade, remove, rollback|Not executed|NOT TESTED|
|Production deployment or privileged acceptance|Not executed|NOT TESTED; separate owner gate|

The current package target is Ubuntu 24.04 amd64 only. No broader platform support is claimed. The local build produced an unsigned package; package signing and repository metadata remain open. See [Deployment Guide](DEPLOYMENT_GUIDE_RU.md) and [release readiness](RELEASE_READINESS_MATRIX.md).
