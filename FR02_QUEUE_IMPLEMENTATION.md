# FR-02: nftables queue expression projection

Дата: 2026-12-21

Версия: 0.3.21

Baseline: `6ec93d01ae9da465d45934f10783742e8b9fd9f0`

Implementation commit: `08b7ee5d0b076747b26c27d0dd51f5a25d822edb`

## Изменение

`lsg-netfilter` ограниченно проецирует `queue` expression в существующие ordered generic expression attributes. Реализованы два kernel layouts:

- Constant queue range: queue number, total queue count and flags.
- Register-selected queue: queue-number register and flags.

Layout сверялся с Linux v6.12 [`net/netfilter/nft_queue.c`](https://github.com/torvalds/linux/blob/v6.12/net/netfilter/nft_queue.c), UAPI `include/uapi/linux/netfilter/nf_tables.h` и [`nft_dump_register()`](https://github.com/torvalds/linux/blob/v6.12/net/netfilter/nf_tables_api.c). Числа и flags передаются с `NLA_F_NET_BYTEORDER`: constant fields используют BE16; register ID — BE32. Register форматируется закрытым enum `Register`. Поддержаны только `BYPASS` и `CPU_FANOUT` flags (`0x03`).

В constant layout `total` обязателен в kernel dump, должен быть больше нуля, а `number + total - 1` должен помещаться в u16. В register layout CPU fanout помечается incomplete, поскольку kernel отвергает эту комбинацию. `number/total` и register layout взаимоисключающие; dump flags обязателен в обоих layouts. Неизвестные/повторные поля, unsupported flag bits, неверные width/byte-order, неизвестные register IDs, пропущенные dump fields, конфликт modes и range overflow сохраняют OPAQUE/PARTIAL. Полные raw bytes, порядок NLA и opaque data по-прежнему остаются в agent-local raw-first snapshot. IPC v8, Axum API и transport не менялись.

Projection описывает конфигурацию очереди, но не устанавливает NFQUEUE, не инициирует действия и не оценивает наличие userspace consumer, фактическую обработку пакета, bypass outcome или rule control-flow.

## Regression и browser coverage

- Constant queue range с BE16 number, total and flags.
- Register-selected queue с BE32 register и ограничением CPU fanout.
- Wire decode round-trip и source-order сохранение.
- Дубликаты, unknown attributes, byte-order/width errors, unknown flags/registers.
- Zero total и u16 диапазон, выходящий за верхнюю границу.
- Отсутствующие обязательные fields и конфликт двух layouts.
- Synthetic UI capture на desktop 1440×900 и mobile 390×844.

`cargo +1.95.0 test --offline -p lsg-netfilter`: 27 tests passed. Полный `scripts/ci.sh` прошёл с 165 workspace Rust tests; fmt, строгий Rust/WASM Clippy, release/WASM builds, Playwright, HTTPS regression, dependency audit и DEB validation прошли. `cargo audit` не нашёл известных уязвимостей; осталось одно предупреждение о неподдерживаемом `paste 1.0.15` (`RUSTSEC-2024-0436`).

Synthetic screenshots: [desktop](docs/evidence/nftables-queue-synthetic-1440x900.png), [mobile](docs/evidence/nftables-queue-synthetic-390x844.png).

## Runtime и ограничения

Десять локальных read-only nftables API cycles завершились структурированным `PermissionDenied`, без доступных rule records. Независимый `nft` oracle также вернул `PermissionDenied`. Это подтверждает отказоустойчивый путь и проверку API, но не успешное получение или runtime декодирование queue expressions. Реальные адреса, MAC, interface names и topology в отчёт не записывались. FR-02 и общий release остаются PARTIAL.

Clean-source Ubuntu 24.04 amd64 package manifest points to documentation/evidence commit `7ce8b392ff625344db0356bc637be430bba581d8` and records `source_tree_dirty=false`. DEB SHA-256: `ee5f4e87615d8843b4dcb29e7d004eb7156b6f6aecf80eceb0c7fc30b533ee7b`; SPDX SBOM SHA-256: `2bf623cca84a03cadab2678dfc708acc40484bec3ece7958fe0062f5db3586e5`. `sha256sum -c SHA256SUMS` verified package, SBOM and manifest. The package is unsigned and was not installed. Firewall, routes, interfaces, services and production were not changed; no push was made.
