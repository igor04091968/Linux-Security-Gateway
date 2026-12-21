# FR-02: nftables reject expression projection

Дата: 2026-12-21  
Версия: 0.3.19  
Baseline: `f8c46d3e0cd4b57f1a9822823bd4eb5f50f9e7fc`  
Implementation commit: `5e237cdc152a397197eba4de908d641afa160b17`

## Изменение

`lsg-netfilter` теперь ограниченно проецирует `reject` expression, ранее сохранявшийся только как opaque attributes. Типы `icmp_unreachable`, `tcp_reset` и `icmpx_unreachable` отображаются явно. ICMP code передаётся только как числовой U8, без попытки вывести итоговый ICMP/ICMPv6 code или family. Browser smoke fixture и desktop/mobile captures проверяют передачу typed attributes до UI.

Linux v6.12 `net/netfilter/nft_reject.c` подтверждает `NFTA_REJECT_TYPE` как BE32 с `NLA_F_NET_BYTEORDER`, `NFTA_REJECT_ICMP_CODE` как U8 и условия наличия кода: обязателен для ICMP/ICMPX и отсутствует у TCP RST. См. [kernel v6.12 source](https://kernel.googlesource.com/pub/scm/linux/kernel/git/torvalds/linux/+/refs/tags/v6.12/net/netfilter/nft_reject.c) и UAPI `include/uapi/linux/netfilter/nf_tables.h`.

Unknown/duplicate attributes, неизвестные типы, неверный byte-order marker или numeric width, missing required ICMP code, unexpected TCP code и превышение лимита сохраняют expression как OPAQUE/PARTIAL. Порядок полей не нормализуется. Decoder не делает выводов о фактическом действии цепочки или packet family. Typed IPC v8 и shared read-only Netlink transport не менялись.

## Regression tests

- TCP RST без ICMP code.
- ICMP и ICMPX с code, включая сохранение исходного порядка атрибутов.
- Network byte order marker и round-trip typed parser.
- Missing code, unknown enum/attribute, duplicate type, malformed widths и flags.
- Запрет неожиданного code для TCP RST.

Targeted `cargo +1.95.0 test --offline -p lsg-netfilter`: 23 tests passed. Full `scripts/ci.sh` завершился с кодом 0: 161 Rust tests passed; fmt, strict Clippy, release/WASM, browser checks, HTTPS regression and DEB/SBOM validation passed. Cargo audit reported no known vulnerabilities and one allowed unmaintained warning for `paste 1.0.15` (RUSTSEC-2024-0436). Browser screenshots on synthetic data are `docs/evidence/nftables-reject-synthetic-1440x900.png` and `docs/evidence/nftables-reject-synthetic-390x844.png`.

## Runtime и ограничения

В десяти runtime циклах CI локальное чтение nftables вернуло `PermissionDenied`; независимый nftables oracle получил такой же отказ. Runtime decoding `reject` не подтверждён; FR-02 и релиз остаются PARTIAL. Conntrack также вернул `PermissionDenied` во всех десяти циклах; независимый oracle недоступен.

Для package build staging и временный systemd verification root теперь размещаются в `${TMPDIR:-/tmp}`, чтобы сборка не зависела от `chmod` возможностей Cargo target filesystem. Полный CI/package validation прошли на вынесенном build target.

После documentation commit `b79a241573383ad3c13cc8c67531a54cb5488974` выполнен clean-source package rebuild. Manifest подтверждает `source_tree_dirty=false`. DEB SHA-256: `edaee7f5913d97fd1abb1fca0caef55cedbbf99efc08cca1df5a2643253afa6f`; SPDX SBOM SHA-256: `24440215d6d3b09436be83a538cb44b8c1250900fe111e4b95198113536b38d8`. `sha256sum -c SHA256SUMS` и `dpkg-deb --info` прошли.

Изменены только source code, synthetic browser fixture и документация. Firewall, routes, interfaces, services и production не менялись. Пакет не устанавливался; push не выполнялся.
