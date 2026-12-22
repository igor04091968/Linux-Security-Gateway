# FR-02 `exthdr` projection — 0.3.30

**Status:** implemented with deterministic fixtures; full release remains PARTIAL.

This increment adds bounded typed projection for the nftables `exthdr` expression in the shared raw-first Netfilter decoder. The implementation follows the Linux v6.12 dump layout in [`nft_exthdr.c`](https://github.com/torvalds/linux/blob/v6.12/net/netfilter/nft_exthdr.c) and the `NFTA_EXTHDR_*` UAPI definitions in [`nf_tables.h`](https://github.com/torvalds/linux/blob/v6.12/include/uapi/linux/netfilter/nf_tables.h).

The projection identifies IPv6 extension-header, IPv4-option, TCP-option, SCTP-chunk, and DCCP-option operations. It retains each attribute in input order and validates required attributes, duplicate IDs, U8/BE32 widths, network-byte-order markers, operation and flag values, IPv4 option types, register IDs, and register-window bounds. TCP option set mode requires a source register, offset of at least two, and a two- or four-byte value. TCP strip mode has no registers; the decoder accepts the zero-valued common fields emitted by the kernel dump path.

Unknown attributes are retained in the agent's bounded raw capture, omitted from public value projection, and mark the expression opaque. Malformed fields and unsupported combinations do not produce a decoded expression. The projection does not read packet bytes, infer register contents, evaluate rule control flow, or make the rule editable. Raw datagrams remain agent-local and are never sent through IPC or the Web API. IPC v8 and the fixed read-only request allowlist are unchanged.

## Validation

- Offline Rust fixtures cover IPv4/IPv6, TCP read/set/strip, SCTP, DCCP, duplicate and unknown attributes, invalid widths and byte order, unsupported flags/operations, missing required fields, and register bounds.
- Full `scripts/ci.sh` passed with 180 Rust tests, `cargo fmt --check`, strict native/WASM Clippy, release/WASM builds, dependency-boundary checks, package validation, `cargo audit`, Playwright, and HTTPS regression.
- `cargo audit` reported no known vulnerabilities and one unmaintained transitive `paste 1.0.15` warning (RUSTSEC-2024-0436).
- The 10-cycle local nftables runtime and independent oracle returned `PermissionDenied`; conntrack remained `PermissionDenied` and its independent oracle was unavailable. Successful live Netfilter data is NOT TESTED.
- Browser fixtures render a synthetic typed `exthdr` record through Leptos at 1440×900 and 390×844. The fixture is intercepted only by the test harness; normal and live modes do not fall back to it. Screenshots: [`desktop`](docs/evidence/nftables-exthdr-synthetic-1440x900.png), [`mobile`](docs/evidence/nftables-exthdr-synthetic-390x844.png).
- A clean-source package and its hashes are recorded after the implementation commit in the compatibility matrix.

## Limits

Successful live Netfilter collection remains unverified in this developer environment because prior local read-only dumps returned `PermissionDenied`. No firewall, route, interface, namespace, service, or system configuration was changed. This increment does not close FR-02 or the Release Candidate gate.
