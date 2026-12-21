# Compatibility matrix — LSG Release Program 1.0

|Target|Evidence|Status|
|---|---|---|
|Ubuntu 24.04, amd64, local developer account|0.3.27 DEB/SBOM from `c409da741673ea78f7de3b8897c89e400235615e`; `source_tree_dirty=false`; DEB `ca466d19b44e21c3165240fcb02077036cbf5e7127e2fff5b5f431d02ba4ba50`; SBOM `87286b095afb31c2bdf88ed11bd4b37579e9c7f9fdecaf8ffee0f8d052965395`; `SHA256SUMS` verified|BUILD/PACKAGING PASS; installation and service lifecycle NOT TESTED|
|Rust 1.95.0 toolchain|Pinned toolchain commands in `scripts/ci.sh`: fmt, strict Clippy, workspace tests, release builds|PASS|
|`wasm32-unknown-unknown` / Trunk 0.21.14|Strict Clippy and release frontend build|PASS|
|Playwright Chromium harness|Desktop 1440×900 and mobile 390×844 scenarios, including synthetic candidate validation/local desired-revision commit, observed state remaining not_adopted, and bounded nftables expression/stateful-object DTO fixtures|0.3.27 full CI PASS; `byteorder` screenshots are in `docs/evidence/`|
|TASK-003.2 local kernel runtime|Previously accepted ten-cycle unprivileged read-only route discovery and independent oracle, documented in task report and Memora #9731|PASS for that bounded historical gate only|
|Current-kernel nftables runtime|0.3.27 full CI made ten sequential local unprivileged API reads; all returned structured `PermissionDenied`; native nftables oracle also returned `PermissionDenied`. Only anonymized status/count/timing data was retained.|READ PATH VERIFIED TO ERROR HANDLING; live data and successful oracle comparison NOT TESTED|
|Current-kernel conntrack runtime|0.3.27 full CI made ten sequential local unprivileged API reads; all returned structured `PermissionDenied`. The independent conntrack oracle is unavailable.|READ PATH VERIFIED TO ERROR HANDLING; live tuple decoding and oracle comparison NOT TESTED|
|Other kernel versions, distributions, architectures|No compatibility runs|NOT TESTED|
|DEB install, upgrade, downgrade, remove, rollback|Not executed|NOT TESTED|
|Production deployment or privileged acceptance|Not executed|NOT TESTED; separate owner gate|

The current package target is Ubuntu 24.04 amd64 only. No broader platform support is claimed. The local build produced an unsigned package; package signing and repository metadata remain open. See [Deployment Guide](DEPLOYMENT_GUIDE_RU.md) and [release readiness](RELEASE_READINESS_MATRIX.md).
