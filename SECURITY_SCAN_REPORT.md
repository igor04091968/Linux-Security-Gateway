# Public security scanning — LSG 0.3.39

Date: 2026-12-23
Repository: https://github.com/igor04091968/Linux-Security-Gateway  
Default branch: `main`; latest scanned commit: `9528d40e7c6c0ed7ae1a4000a5b50ac4d3ded94f`.

This report tracks the public repository and its scanner findings. It is not a security certification or Release Candidate approval.

## Repository and scan configuration

- Repository visibility is `PUBLIC`.
- GitHub Secret Scanning and push protection are enabled.
- Dependabot security updates are enabled.
- CodeQL default setup is enabled for Rust and the other detected languages.
- The repository Actions workflow now sets `contents: read` explicitly and installs `ripgrep`, which the project's validation scripts require.

## Findings observed before remediation

At published commit `0180c760d0db733e627850bb5ad97025e1fb2b56`, GitHub reported:

| Scanner | Finding | Triage |
|---|---|---|
| Dependabot | `rpassword 7.4.0`, GHSA-2p6r-x3vv-xqm2, low severity | **Fixed.** Dependabot alert #1 is now `fixed`; the lockfile pins 7.5.0. |
| CodeQL | 38 `rust/hard-coded-cryptographic-value` alerts before remediation | One alert is now `fixed` after replacing the production dummy password used only for login timing equalization with a per-process OS-random value. 37 findings remain open. Source review found test-only fixture passwords/nonces and zero-initialized receive buffers that are overwritten before use. Findings remain visible and were not dismissed. |
| CodeQL | One `actions/missing-workflow-permissions` alert | **Fixed.** The workflow now declares the minimal `contents: read` permission. |
| Secret Scanning | 0 alerts | **Confirmed** after remediation on the public default branch. |

The 38 CodeQL locations were reviewed directly. The `lsg-api` and `lsg-security` password examples are under test configuration; `server/src/channel.rs` uses zeroed buffers only as destinations for bytes read from the authenticated socket, and its fixed nonce occurs in a test that separately verifies random production nonces. This classification covers the reported locations only. It does not replace a full independent security review.

## Local remediation evidence

- `Cargo.toml` and `Cargo.lock` pin `rpassword` 7.5.0. `cargo tree --locked -i rpassword` resolves only `lsgctl → rpassword v7.5.0`; the vulnerable 7.4.0 and its `windows-sys 0.59.0` entry are gone.
- The login timing-equalization hash now uses a random value from the operating-system RNG and remains process-local.
- `scripts/ci.sh` passed after the changes: 178 Rust tests, formatting, strict Clippy, release and WASM builds, dependency-boundary checks, package validation, Browser tests and HTTPS regression.
- Runtime nftables and conntrack smoke requests remained read-only and returned `PermissionDenied`; this does not test successful live collection.
- `cargo audit` no longer reports the `rpassword` advisory. It still reports the existing unmaintained transitive `paste 1.0.15` warning (`RUSTSEC-2024-0436`). This is a warning, not a known vulnerability report.
- The previous GitHub Actions run failed because `ripgrep` was absent from the runner. The workflow now installs it. Hosted `local-validation` passed on commit `d162020fac74c9ddfff8532a271bf8fb5c33b066` in 10m29s. The CodeQL run on the same commit completed successfully for Rust, Actions, JavaScript/TypeScript and Python.

The package produced by this full CI run came from a dirty working tree and is not a release artifact. Build a clean-source package after the documentation commit before publishing package hashes.

## Current gate

Status: **PARTIAL.** CodeQL on published commit `9528d40` succeeded and reduced 37 hard-coded-value alerts to 3. All 3 remaining alerts identify a fixed wrong-password fixture in `lsg-security` tests; that fixture has been changed locally in 0.3.40. A hosted scan of 0.3.40 is needed to verify closure. Dependabot and Secret Scanning states are unchanged.


## Local remediation after the published scan — 2026-12-23

- The published default branch at `a518ded9bb2064305c75343bef46b67eddc64d1a` had 37 open `rust/hard-coded-cryptographic-value` alerts.
- Local source changes removed the flagged password literals, the fixed dummy verification candidate, and fixed channel nonce values. No alert was dismissed or suppressed.
- Focused tests passed: API 36/36, security 17/17, separate server crate 4/4. Full `scripts/ci.sh` passed with 196 workspace tests, strict Clippy, release/WASM builds, dependency boundaries, package validation, Playwright and HTTPS regression. `cargo audit` reported no known vulnerable dependencies and one existing unmaintained `paste 1.0.15` warning (`RUSTSEC-2024-0436`).
- The CodeQL CLI is not installed locally. Hosted CodeQL run `51175191485` completed successfully for `9528d40e7c6c0ed7ae1a4000a5b50ac4d3ded94f`; 3 alerts remain at `crates/lsg-security/src/lib.rs` lines 2061, 2069 and 2106. Commit 0.3.40 changes those invalid-password fixtures to OS-random values; it has not been pushed or scanned.


## Hosted CodeQL result — 2026-12-23

Run `51175191485` succeeded for Python, JavaScript/TypeScript, Rust and Actions on commit `9528d40e7c6c0ed7ae1a4000a5b50ac4d3ded94f`. Open hard-coded-value alerts fell from 37 to 3. The remaining findings were three references to the same fixed negative password fixture in `lsg-security` tests. The 0.3.40 local tree replaces this fixture with generated values; a hosted scan of that commit is still required.
