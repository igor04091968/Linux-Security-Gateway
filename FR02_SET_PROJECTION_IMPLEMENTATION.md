# FR-02 — bounded nftables set and map projection

**Version:** 0.3.9  
**Baseline:** `e080b25b12eed3a04fdb4491c897bad7be9118e7`  
**Status:** partial FR-02 increment; overall release remains PARTIAL.

## Change

`lsg-agent` now projects known nftables set/map metadata and set elements through the existing raw-first Netfilter reader. Metadata includes flags, key/data types and lengths, policy, ID, handle, timeout, garbage-collection interval, element count, and backend type. Set elements retain source order and expose bounded key/data bytes as hex, verdict code and chain references, flags, timeout/expiration, and object references. U64 timeout values use decimal strings across IPC/API so JavaScript cannot round them.

Projection limits are 64 metadata attributes per record, 64 elements per record, 32 bytes per key/data value, and 256 elements per snapshot. Duplicate attributes remain ordered and cause PARTIAL. Unknown attributes, verdict fields, userdata, descriptions/expressions, interval `KEY_END`, oversized values, unknown flag bits and any truncation are marked OPAQUE/PARTIAL. Their original datagrams remain only in the agent's existing bounded TTL capture. The IPC protocol is v8. API search now matches typed set attributes and element values; the Leptos table shows keys and verdict-map links.

No new Netlink receive path or write operation was added. Collectors still issue only allowlisted GET dumps through the shared transport. Set-element requests are derived only from table/set names decoded from the same kernel snapshot.

## Focused verification

- Six `lsg-agent::nftables` tests pass, including real typed-decoder round trip, duplicate metadata ordering, u64/u32 boundaries, map verdict references, unknown values and per-record/snapshot bounds.
- The `lsg-api` set-field search test passes for attribute names, raw key hex, verdict chain and wide timeout strings.
- The core DTO serde test round-trips ordered set data and verifies the JSON contains no raw datagram field.
- `scripts/ci.sh` passed on version 0.3.9: format, strict Rust and WASM Clippy, 135 Rust tests, release and WASM builds, agent self-test, dependency boundaries, audit, DEB/SBOM validation, Playwright and HTTPS regression.
- Browser screenshots with synthetic set/map data were generated and inspected at 1440×900 and 390×844: `docs/evidence/nftables-expression-synthetic-1440x900.png` and `docs/evidence/nftables-expression-synthetic-390x844.png`.
- The browser runtime harness completed 10 consecutive local unprivileged nftables reads. Each returned structured `PermissionDenied` (0 records); the independent native `nft` oracle also returned `PermissionDenied`. The observed per-cycle durations were 23–46 ms. This verifies failure reporting only, not live discovery.
- `cargo audit` found no vulnerable dependencies and reported one allowed unmaintained-crate warning for transitive `paste 1.0.15` (`RUSTSEC-2024-0436`).
- Ubuntu 24.04 amd64 package assembly, SPDX 2.3 SBOM generation, service-unit verification and SHA-256 manifest validation passed. The package is rebuilt from the final clean commit after this report is committed.

## Limits

This is a display projection, not a complete nftables interpreter. Key/data bytes are shown as hex and are not guessed to be IP addresses. Interval end keys, nested set expressions/descriptions, full rule register flow, NAT, counters, stateful objects and flowtable associations remain opaque. The host denied unprivileged nftables reads in the accepted local smoke baseline, so a successful live set/map comparison remains unverified. FR-02 and the overall release do not receive PASS from this increment.

No firewall, route, interface, service, namespace, or production state was changed.
