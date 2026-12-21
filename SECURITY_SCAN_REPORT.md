# Public security scanning — LSG 0.3.29

Date: 2026-12-22  
Repository: https://github.com/igor04091968/Linux-Security-Gateway  
Default branch: `main`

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
| Dependabot | `rpassword 7.4.0`, GHSA-2p6r-x3vv-xqm2, low severity | Updated the pinned crate to 7.5.0; waiting for Dependabot to rescan the pushed lockfile. |
| CodeQL | 38 `rust/hard-coded-cryptographic-value` alerts | Source review found test-only fixture passwords/nonces and zero-initialized receive buffers that are overwritten before use. The fixed production dummy password used only for login timing equalization was replaced with a per-process OS-random value. Findings remain open until a fresh CodeQL run updates them; alerts are not dismissed by this report. |
| CodeQL | One `actions/missing-workflow-permissions` alert | Added workflow-level `contents: read`. A fresh CodeQL result is pending. |
| Secret Scanning | Zero alerts in the pre-remediation scan | Must be rechecked on the new public commit. |

The 38 CodeQL locations were reviewed directly. The `lsg-api` and `lsg-security` password examples are under test configuration; `server/src/channel.rs` uses zeroed buffers only as destinations for bytes read from the authenticated socket, and its fixed nonce occurs in a test that separately verifies random production nonces. This classification covers the reported locations only. It does not replace a full independent security review.

## Local remediation evidence

- `Cargo.toml` and `Cargo.lock` pin `rpassword` 7.5.0. `cargo tree --locked -i rpassword` resolves only `lsgctl → rpassword v7.5.0`; the vulnerable 7.4.0 and its `windows-sys 0.59.0` entry are gone.
- The login timing-equalization hash now uses a random value from the operating-system RNG and remains process-local.
- `scripts/ci.sh` passed after the changes: 178 Rust tests, formatting, strict Clippy, release and WASM builds, dependency-boundary checks, package validation, Browser tests and HTTPS regression.
- Runtime nftables and conntrack smoke requests remained read-only and returned `PermissionDenied`; this does not test successful live collection.
- `cargo audit` no longer reports the `rpassword` advisory. It still reports the existing unmaintained transitive `paste 1.0.15` warning (`RUSTSEC-2024-0436`). This is a warning, not a known vulnerability report.
- GitHub Actions at the old published commit failed because `ripgrep` was absent from the runner. The workflow now installs it. Hosted Actions and scanner results for the remediation commit are not verified yet.

The package produced by this full CI run came from a dirty working tree and is not a release artifact. Build a clean-source package after the documentation commit before publishing package hashes.

## Current gate

Status: **PARTIAL — remediation is committed locally; new GitHub scan results are pending publication and completion.** Do not claim zero alerts or a clean CodeQL run until the pushed commit has completed CodeQL, Dependabot and Secret Scanning.
