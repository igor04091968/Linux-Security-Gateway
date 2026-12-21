# FR-02: standalone counter objects, version 0.3.15

Дата: 2026-12-21  
Статус этого increment: реализовано; live nftables acceptance остаётся PARTIAL.

## Изменение

Базовый commit: `187528ca1a7bb89ff6084c35d45ad836389e4f88`.  
Production commit: `6c3594c9b12303ff501d8fcef26b6d272a14fd22`.

До изменения helpers `decode_nla_u32` и `decode_nla_u64` в `crates/lsg-agent/src/nftables.rs` выбирали native endian для атрибутов без флага `NLA_F_NET_BYTEORDER`. Nftables flowtable и object scalars в используемых wire structures кодируются в big endian; на little-endian host такие значения интерпретировались неверно. Исправление читает эти scalar fields как big endian независимо от флага. Flowtable fixture теперь использует несимметричные значения и отрицательный hook priority `-50`, чтобы тест не проходил при случайном совпадении endian.

Добавлена bounded projection standalone stateful objects. Для `counter` передаются table, name, object type, kernel handle, reference count и 64-bit byte/packet counters. Порядок атрибутов сохраняется. Другие известные типы распознаются по enum name, но остаются OPAQUE/PARTIAL, поскольку их data layout не реализован. Неизвестные и повторные поля, неверная ширина, отсутствующие counter values и malformed nested data не выдаются за полные данные. User data не публикуется.

Вложенная object data ограничена 8 KiB и 32 NLA; текстовое значение ограничено 64 символами и при обрезке помечается неполным. Используются текущие memory, record и request limits. IPC остаётся версии v8; raw datagrams не выдаются в IPC, API или логи. Реализованы только существующие read-only GET dump операции.

## Регрессии и browser proof

Добавлены fixtures для big-endian 32/64-bit значений, счётчика больше `2^32`, сохранения порядка полей, неизвестного/повторного/повреждённого атрибута, неподдерживаемого object type, сокрытия user data, oversized вложенного значения и длинного имени. Обновлены flowtable endian fixtures. Browser smoke проверяет synthetic counter object и снимает изображения только с demo fixture:

- `docs/evidence/nftables-counter-object-synthetic-1440x900.png`
- `docs/evidence/nftables-counter-object-synthetic-390x844.png`

## Проверки

`CARGO_BUILD_JOBS=2 RUST_TEST_THREADS=2 scripts/ci.sh` завершился кодом 0. Прошли 153 Rust-теста, strict Rust и WASM Clippy, release и WASM builds, dependency-boundary checks, Playwright, HTTPS regression, cargo audit и валидация Ubuntu 24.04 amd64 DEB/SBOM.

В browser runtime harness выполнено 10 последовательных локальных read-only Netfilter циклов. Во всех десяти API вернул `PermissionDenied`; записи kernel и agent/API отсутствовали. Независимый `nft` oracle также вернул `PermissionDenied`. Эти циклы подтверждают fail-closed обработку недоступного источника, но не подтверждают получение живых firewall records. Статус остаётся PARTIAL.

`cargo audit` не сообщил известных уязвимостей; сохранено одно разрешённое предупреждение о неподдерживаемом `paste 1.0.15` (`RUSTSEC-2024-0436`).

Чистый пакет собран из commit `3dd3af425b8dcdd8c53aececb15df251f4320b00`; release manifest подтверждает `source_tree_dirty=false`. Локальная цель: Ubuntu 24.04 amd64.

| Артефакт | SHA-256 |
|---|---|
| `target/release-artifacts/0.3.15/lsg-standalone_0.3.15_amd64.deb` | `e580b1c8d0919c71dd70cf2074add06e47c764da1775739c7dcadf9ede90c014` |
| `target/release-artifacts/0.3.15/sbom.spdx.json` | `d770d30bd2aa0367a306fb15131a41ea8211f27a3b67005ff8cb934a0b0929e8` |

`sha256sum -c SHA256SUMS` и package validation прошли. SBOM формата SPDX 2.3 включает shipped application components. DEB unsigned и не устанавливался; systemd units проверены без установки или запуска служб.

## Границы

Этот increment не реализует полную интерпретацию rules/register dataflow, остальных stateful object layouts, NAT semantics, полного verdict graph или семантики hardware offload. Runtime-права чтения nftables в текущей среде отсутствуют. DEB не устанавливался; systemd services не включались; firewall, маршруты, интерфейсы и сетевые службы не менялись. RC 1.0 и production acceptance не пройдены.
