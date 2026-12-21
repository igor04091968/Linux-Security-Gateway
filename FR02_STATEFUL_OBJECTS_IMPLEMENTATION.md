# FR-02: standalone nftables quota and limit objects

Дата: 2026-12-21  
Версия: 0.3.16  
Production implementation commit: `a7eb958d0172adcc618ce327f579154c5134cf2c`  
Baseline: `92b8fe5063857ebec41223112d1580389b509b53`

## Объём

Агент теперь строит ограниченную типизированную проекцию standalone nftables `quota` и `limit` objects через уже существующие DTO и IPC v8. Новых IPC-операций и нового receive path нет.

Для `quota` сохраняются лимит и уже потреблённые байты как 64-bit значения, а также известные флаги `INVERT` и `DEPLETED`. Для `limit` проецируются 64-bit rate и unit, burst, type и поддерживаемый `OVER` flag. Переполнение, превышение размера, дубли, malformed значения, неизвестные типы и неподдерживаемые флаги не нормализуются в обычные значения: запись и discovery помечаются OPAQUE/PARTIAL.

Ширины и порядок байтов сверены с реализацией Linux v6.12: [`nft_quota.c`](https://github.com/torvalds/linux/blob/v6.12/net/netfilter/nft_quota.c) и [`nft_limit.c`](https://github.com/torvalds/linux/blob/v6.12/net/netfilter/nft_limit.c). Комментарий в локальном UAPI header для `NFTA_QUOTA_BYTES` указывает NLA_U16, тогда как kernel policy и код чтения/записи используют NLA_U64. Реализация следует wire codec в коде ядра; конфликт зафиксирован также в [FIREWALL_DISCOVERY.md](FIREWALL_DISCOVERY.md).

Прямые чтения live nftables в этой среде завершаются `PermissionDenied`. Автоматического fallback на demo нет. Источник synthetic fixture помечен отдельно от live kernel discovery.

## Проверки

`scripts/ci.sh` завершился с exit code 0. Пройдены:

- `cargo fmt --check`;
- strict Clippy для workspace и WASM target;
- все 155 Rust-тестов;
- release binaries и finalized WASM build;
- dependency-boundary и фиксированные read-only collector checks;
- package validation и `systemd-analyze verify` в staging root;
- Playwright browser checks и HTTPS regression;
- `cargo audit`: известных уязвимостей не найдено; остаётся разрешённое предупреждение о неподдерживаемом `paste 1.0.15`, RUSTSEC-2024-0436.

Пять focused fixture-тестов проверяют значения, byte order, флаги и fail-closed обработку невалидных/неподдерживаемых данных. Детерминированные desktop/mobile captures проверены визуально:

- [Desktop, 1440×900](docs/evidence/nftables-stateful-objects-synthetic-1440x900.png)
- [Mobile, 390×844](docs/evidence/nftables-stateful-objects-synthetic-390x844.png)

Live smoke из браузерного CI выполнил десять последовательных read-only запросов. Во всех десяти API и агент вернули 0 записей и `PermissionDenied`; длительность составила 26–45 мс. Независимая nftables-сверка также получила `PermissionDenied`. Следовательно, эта среда не подтвердила live projection, а FR-02 и Release Program остаются PARTIAL.

Из чистого commit `401f6f1f02ed934996376327b5cdc04a871b907c` повторно собран и проверен unsigned Ubuntu 24.04 amd64 пакет: `target/release-artifacts/0.3.16/lsg-standalone_0.3.16_amd64.deb`, SHA-256 `8456afd4701f225ccbe19137379604187fa8425122a4f999f567f8abfe076657`. SPDX 2.3 SBOM: `target/release-artifacts/0.3.16/sbom.spdx.json`, SHA-256 `9bce6f87d658f0dab127049243b15772e5bd181d58ab8ab82b29833d2b98b5fe`. Manifest содержит `source_tree_dirty=false`; `sha256sum -c SHA256SUMS` прошёл для пакета, SBOM и manifest.

## Ограничения

Полная семантика stateful objects и NAT, control-flow/register dataflow правил, расширения за пределами текущих bounded projections, независимая live oracle и матрица разных версий ядра остаются незакрытыми. FR-03–FR-10 не закрыты этим срезом. Артефакт unsigned и не устанавливался.

Сетевые настройки, firewall, маршруты, интерфейсы, службы и production-системы не менялись. Пакет не устанавливался, push не выполнялся.
