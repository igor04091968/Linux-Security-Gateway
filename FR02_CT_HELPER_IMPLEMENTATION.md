# FR-02: standalone nftables conntrack helper object

Дата: 2026-12-21  
Версия: 0.3.18  
Baseline: `22da36acd20d576f59f09f11cd9f2e0e22646ac9`

## Изменение

`lsg-agent` теперь ограниченно проецирует standalone nftables object type `ct_helper` через прежний typed DTO и IPC v8. Shared raw-first transport, API operations и права агента не менялись.

Для вложенных данных проверяются NAME, L3PROTO и L4PROTO. Helper name и L4 protocol обязательны; L3 protocol optional и остаётся отсутствующим в projection, если его нет в исходном сообщении. L3 читается как network-order u16, L4 — как u8. Все строки и значения имеют лимиты; unknown attributes, unknown L3 values, duplicates, malformed widths/framing, invalid flags/byte order и missing required fields дают OPAQUE/PARTIAL.

Формат сверялся с Linux v6.12 [`nft_ct.c`](https://github.com/torvalds/linux/blob/v6.12/net/netfilter/nft_ct.c) и UAPI `nf_tables.h`. Это описание конфигурационного helper object; наличие загруженного kernel helper module, его назначение соединениям или состояние conntrack этим snapshot не подтверждаются.

## Regression coverage

- Helper name, IPv6 L3 protocol и TCP L4 protocol сохраняются в типизированных полях.
- Optional L3 остаётся отсутствующим, а не выводится из family.
- Unknown attribute, дубликат NAME, malformed nested framing, missing L4 и неверный L3 byte-order marker остаются PARTIAL.
- Общий stateful-object dump проверяет Complete и точный record count для counter/quota/limit/connlimit/ct_helper.
- Browser fixture отображает ct_helper на desktop/mobile без live или synthetic fallback в обычном режиме.

Targeted `lsg-agent` suite: 64 unit tests и 1 UDS protocol test прошли. Полный `scripts/ci.sh` для 0.3.18 завершился с кодом 0: 159 Rust-тестов прошли; fmt, строгий Clippy, release/WASM builds, Playwright browser checks, HTTPS regression и DEB/SBOM validation прошли. Cargo audit не обнаружил известных уязвимостей, но сообщил одну разрешённую пометку об устаревшем `paste 1.0.15` (RUSTSEC-2024-0436).

## Runtime и ограничения

В десяти runtime циклах CI локальное чтение nftables вернуло `PermissionDenied`; независимый nftables oracle получил такой же отказ. Live ct_helper projection не подтверждена. Циклы conntrack также вернули `PermissionDenied`, а независимый oracle для conntrack отсутствует. FR-02 и Release Program остаются PARTIAL.

Browser screenshots на синтетических данных находятся в `docs/evidence/nftables-ct-helper-synthetic-1440x900.png` и `docs/evidence/nftables-ct-helper-synthetic-390x844.png`. В mobile capture содержимое широкой таблицы доступно через горизонтальную прокрутку.

После documentation commit `ee273ea89b6ed99ca72354a17565089cbed4b00a` выполнен clean-source package rebuild для Ubuntu 24.04 amd64. Manifest подтверждает `source_tree_dirty=false`. DEB SHA-256: `c25ade4f4c2218074326d6860a9bb758d8f36dd9c5e31313b71497e6b0b31007`; SPDX SBOM SHA-256: `d29d9c2ae75d8625631bfc697f347caf71221529490678ad77b474553af68a35`. `sha256sum -c SHA256SUMS`, `dpkg-deb --info` и packaging/systemd validation прошли.

Сетевые настройки, firewall, маршруты, интерфейсы и службы не менялись; пакет не устанавливался.
