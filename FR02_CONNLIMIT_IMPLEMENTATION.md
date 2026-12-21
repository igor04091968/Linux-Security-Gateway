# FR-02: standalone nftables connlimit object

Дата: 2026-12-21  
Версия: 0.3.17  
Baseline: `5a455f2e57cb0b2d901d690b94bad3de8bab5a8c`  
Production commit: `90c74742c932bc819c55adfe17543dddb0ea7d85`

## Изменение

`lsg-agent` распознаёт standalone nftables object type `connlimit` и проецирует ограниченные typed fields в уже существующий firewall DTO и IPC v8. Общий raw-first transport, collector и API не менялись.

Вложенный `NFTA_CONNLIMIT_COUNT` обязателен и читается как network-order `u32` в `connlimit_limit`. `NFTA_CONNLIMIT_FLAGS` необязателен; единственный поддерживаемый флаг `NFT_CONNLIMIT_F_INV` отображается в `connlimit_inverted`. При отсутствии поля flags API не выдумывает значение. `connlimit_limit` означает заданный максимальный порог одновременных подключений; это не счётчик текущих соединений.

Формат проверен по Linux v6.12 [`nft_connlimit.c`](https://github.com/torvalds/linux/blob/v6.12/net/netfilter/nft_connlimit.c) и UAPI `nf_tables.h`: код ядра требует count, использует `nla_get_be32`/`nla_put_be32` и отклоняет неизвестные флаги. Unknown/duplicate attributes, неизвестные flags, неверные ширина или `NLA_F_NET_BYTEORDER`, отсутствие обязательного count и повреждённое вложенное framing дают OPAQUE/PARTIAL; успешный пустой/неполный объект не возвращается.

## Regression coverage

- Большой network-order u32 count и inversion flag.
- Отсутствующий optional flags сохраняется как отсутствие атрибута.
- Неизвестный вложенный атрибут, дублированный count, malformed framing, неизвестный flag, missing count и отсутствующий byte-order marker остаются PARTIAL.
- Полный dump из counter/quota/limit/connlimit fixture остаётся Complete с точным record count.
- Synthetic browser fixture отображает configured threshold и inversion на desktop/mobile.

`scripts/ci.sh` завершился с exit 0: 157 Rust-тестов прошли. Также прошли fmt, strict Rust/WASM Clippy, release binaries, WASM build, dependency boundary checks, package validation, Playwright browser tests и HTTPS regression. `cargo audit` не обнаружил известных уязвимостей; осталось одно разрешённое предупреждение о неподдерживаемой транзитивной зависимости `paste 1.0.15` (RUSTSEC-2024-0436).

Синтетический fixture проверен в Playwright при 1440×900 и 390×844. Desktop и mobile captures проверены визуально:

- [Desktop, 1440×900](docs/evidence/nftables-connlimit-synthetic-1440x900.png)
- [Mobile, 390×844](docs/evidence/nftables-connlimit-synthetic-390x844.png)

## Runtime и статус

Источник остаётся явным local read-only режимом; новых операций записи нет. Полный browser CI выполнил десять последовательных nftables API cycles: все вернули `PermissionDenied`, 0 API/agent records и 24–49 мс длительности. Независимый nftables oracle также вернул `PermissionDenied`. Отдельно conntrack browser smoke прошёл десять циклов fail-closed (`PermissionDenied`, 0 records); это не заменяет успешный nftables runtime. Поэтому live firewall inventory не подтверждён, FR-02 и Release Program остаются PARTIAL.

CI package validation прошла на Ubuntu 24.04 amd64. После документационного commit `4f7309f909e94b164c82cad6d831205552710c76` пакет пересобран с manifest `source_tree_dirty=false`: `target/release-artifacts/0.3.17/lsg-standalone_0.3.17_amd64.deb`, SHA-256 `1dfc1cd9675614ab58f11e9aedeb04d4d1fff07963853a60ac4a7bfbf28cccd2`. SPDX 2.3 SBOM: `target/release-artifacts/0.3.17/sbom.spdx.json`, SHA-256 `f6438bbb2a715c5f372117475c8fe5ca67cfb50ca3e9201e0f982d68587078c8`. `sha256sum -c SHA256SUMS` прошёл для пакета, SBOM и manifest. Пакет не устанавливался.

Сетевые настройки, firewall, маршруты, интерфейсы и службы не менялись.
