# FR-02: nftables LOG and NFLOG expression projection

Дата: 2026-12-21  
Версия: 0.3.20  
Baseline: `df9504a3ce4449f831acbe98ba3f64d77c44ef16`  
Implementation commit: `0b3c91d485ac2b9b09a39a3af680f88b75fa35c5`

## Изменение

Offline decoder `lsg-netfilter` ограниченно проецирует expression `log` в существующие `FirewallExpressionAttribute` поля. Поддерживаются обычный kernel LOG (level и flags) и NFLOG (group, snaplen, queue threshold); prefix доступен для обоих режимов. Порядок и повторы атрибутов сохраняются. Typed IPC v8, Axum API и Netlink transport не изменялись.

Wire layout проверен по Linux v6.12 [`net/netfilter/nft_log.c`](https://github.com/torvalds/linux/blob/v6.12/net/netfilter/nft_log.c) и локальному UAPI `include/uapi/linux/netfilter/nf_tables.h`. Group, snaplen, queue threshold, level и flags передаются с `NLA_F_NET_BYTEORDER`; prefix — NUL-terminated `NLA_STRING`. Уровни 0–8 и supported flags mask `0x2f` валидируются. Prefix ограничен 128 байтами включая завершающий NUL; невалидный UTF-8, control characters, embedded NUL и отсутствие терминатора не выдаются как typed text.

Режимы взаимоисключающие. LOG не принимает NFLOG queue fields; NFLOG не принимает LOG level/flags. Неизвестные атрибуты/flags, дубликаты, конфликт режимов, неправильные длины или byte order, неизвестный уровень и некорректный prefix помечают expression OPAQUE/PARTIAL. Отсутствующие поля не подменяются вычисленным default. Raw datagram/frame сохраняется прежним raw-first reader и не публикуется в API.

## Regression и browser coverage

- LOG с префиксом, уровнем и флагами; NFLOG с группой, snaplen и queue threshold.
- Network byte order, порядок атрибутов и typed parser round-trip.
- Дубликаты, неизвестные attributes, byte order marker, numeric widths/enum/flags и отсутствующая mode.
- NUL termination, embedded NUL, oversized/control/invalid string handling.
- Несовместимые комбинации LOG и NFLOG.
- Synthetic Leptos DTO показан на desktop 1440×900 и mobile 390×844.

`cargo +1.95.0 test --offline -p lsg-netfilter`: 25 tests passed. Полный `scripts/ci.sh` завершил workspace с 163 Rust tests; fmt, строгий Rust/WASM Clippy, release/WASM builds, Playwright browser checks, HTTPS regression и DEB/SBOM validation прошли. `cargo audit` не нашёл известных уязвимостей; сохранено одно предупреждение о неподдерживаемом `paste 1.0.15` (`RUSTSEC-2024-0436`).

После documentation commit выполнена clean-source package validation для Ubuntu 24.04 amd64; manifest source commit `a0e62e0431bf3dd188a0720c7d30731abad73d84`, `source_tree_dirty=false`. DEB SHA-256: `52eabef89b7a7505342566c632def9996041c496f2c04d15377a7b75032135ce`; SPDX SBOM SHA-256: `6e3dec137245c1aad8e4e3b7215c3071a256373daf53bb0dd0f9406ade769d31`. `sha256sum -c SHA256SUMS` verified the package, SBOM and release manifest. The package is unsigned and was not installed.

Synthetic screenshots: [desktop](docs/evidence/nftables-log-synthetic-1440x900.png), [mobile](docs/evidence/nftables-log-synthetic-390x844.png).

## Runtime и ограничения

Десять последовательных локальных read-only nftables API cycles завершились структурированным `PermissionDenied` с нулём доступных rule records; независимый `nft` oracle также получил `PermissionDenied`. Это проверяет отказ и границы API, но не подтверждает успешное получение или декодирование живых LOG/NFLOG records. Реальные firewall/network данные в отчёт не записывались. FR-02 и Release Program остаются PARTIAL.

Не вычисляются register dataflow, достижимость выражения, итоговый log destination, поведение logger или полный control-flow ruleset. Это bounded structural projection. Никакой Netfilter state, маршрут, интерфейс, служба или production host не изменялись; push не выполнялся.
