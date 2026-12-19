# TASK-000.2 — Native Netfilter Backend Evaluation

Дата: 2026-12-19. Scope: offline research only.

## Результат

Слой FirewallBackend следует сделать независимым от конкретного Netlink/JSON crate. У каждой реализации должны быть собственный adapter, capability profile и фиксируемая версия. Автоматического переключения backend при ошибке Apply не должно быть.

Решения кандидатов:

- nftables-rs 0.6.3 — **CONDITIONAL**, остаётся preferred candidate для JSON projection по предыдущему решению владельца. Source tag и offline parser/model suite доступны; остаются риски потери unknown fields, u32 counters/handles, будущих JSON schemas и недоказанной kernel/runtime совместимости.
- rustables — **CONDITIONAL**, source/version/activity/license/API не подтвердились локально. Не включать в Cargo workspace и не считать direct backend готовым.
- mullvad/nftnl-rs — **REJECT** на текущем dependency review: в offline scope нет source/commit/version/license/unsafe review, чтобы допустить его в production.
- rust-netlink rtnetlink 0.24.0 — **REJECT** как nftables writer. Оставить отдельным кандидатом для RTNL links/routes.
- libnftnl/libmnl FFI — **CONDITIONAL** только на отдельный pinned source/license/ABI/security review.

Задокументирован библиотечно-независимый контракт в FIREWALL_BACKEND_ADR.md. Он не выбирает production backend и требует: immutable raw snapshot, LSG-owned Domain Model/ChangeSet, строгую validation, freshness/ownership checks, независимый watchdog ACK, scoped Apply и readback verification.

## Матрица источников и ограничений

|Источник|Локальное evidence|Непроверенное|
|---|---|---|
|nftables-rs v0.6.3|Clone /tmp/lsg-nftables-rs-0.6.3, tag commit be84bdbafbd3b4e7f32aa46f6d28284752aba7d7 от 2025-08-15; Cargo.toml MIT OR Apache-2.0; commit соответствует tag v0.6.3|Текущая upstream activity после tag, kernel behavior, distro/kernel compatibility|
|rustables|В Cargo registry source/index и workspace source отсутствует; cargo info --offline rustables не разрешает пакет|Текущая version/commit, upstream activity, лицензия, coverage, ACK, batching, unsafe/FFI, Tokio|
|mullvad/nftnl-rs|Source и release metadata в локальных caches отсутствуют|Версия, commit, лицензия, capabilities, safety, maintenance|
|rust-netlink rtnetlink|LICENSE_REVIEW.md фиксирует v0.24.0, commit 7931714f364cf14afbfb684e99ff75f549c76acd, MIT|Не является полным nf_tables backend; прочие Netlink crates не закешированы|
|Linux nft man page|Локальный man page описывает -c/--check как проверку команд без Apply|Нет проверки runtime поведения разных nft/kernel combinations|
|netlink-packet-netfilter|cargo info --offline не разрешает crate в локальном индексе|Нет доступного Rust codec для проверки source-level conformance в этом scope|

## Offline-проверки

Проверки выполнены только на локальном source clone nftables-rs 0.6.3. Команды были ограничены Cargo offline mode и исключали upstream helper suite с широкими Apply/flush helpers:

- cargo test --offline --locked --lib --test json_tests --test fixtures --test deserialize --test serialize — **26 passed, 0 failed**;
- cargo check --offline --locked --features tokio --lib — **passed**;
- cargo info --offline rustables и cargo info --offline netlink-packet-netfilter — пакет отсутствует в локальном Cargo index.

Из 26 тестов: 3 unit tests, 12 deserialize tests, 3 fixtures, 7 JSON tests, 1 serialize test. Ранее для этого самого v0.6.3 clone записаны отдельные probes: неизвестное поле typed struct теряется при round-trip, неизвестное expression отклоняется, schema version 999 принимается, named counter 2^32 отклоняется, проверенный порядок JSON arrays сохраняется. Эти probes не проверяли kernel.

Не запускались nft, Apply, CAP_NET_ADMIN, network namespaces, Netlink socket, live ruleset reads или системные сервисы. Рабочая сеть не проверялась и не менялась.

## Архитектурные ограничения и следующий evidence

1. В пределах offline этапа нельзя назначить rustables или nftnl-rs current release, license или maintenance status.
2. Native Netlink kernel batch может быть атомарным лишь при корректном transaction framing/commit; потерянный ACK означает ambiguous outcome. Library behavior нужно доказать отдельно.
3. Kernel state не получает универсальную compare-and-swap блокировку против firewalld, UFW, Docker, Podman и прямых writers. Shared/conflicting ownership остаётся read-only.
4. Kernel batch не предоставляет прошлую конфигурацию для автоматического rollback. Нужны scoped inverse и независимый watchdog.
5. Безопасность «проверки без Apply» для native backend ограничивается offline codec/schema validation. Runtime semantic validation проводится только на согласованном disposable network namespace/VM этапе.
6. До повторного решения нужны pinned source archives и license texts для native candidates, code/unsafe audit, complete object fixtures, lossless unknown attribute behavior, 64-bit counters, 1k/10k/100k object limits, protocol ACK/error/fault injection и разрешённые kernel namespace tests.

TASK-000.2 не меняет acceptance status ранее закрытых этапов и не расширяет объём TASK-001. Результат сохраняет связь с Memora #9704 и #9718.
