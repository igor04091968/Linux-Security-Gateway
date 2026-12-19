# License compatibility: Netfilter backends

Дата: 2026-12-19. Срез офлайн. Этот файл фиксирует dependency gate для firewall backend; он не меняет предыдущие acceptance gate statuses.

## Целевой режим лицензирования LSG

Текущий workspace metadata задаёт Apache-2.0 для новых crates; ранее LICENSE_REVIEW.md называл Apache-2.0 проектным предложением, а не финальным юридическим решением владельца. До выпуска нужны отдельное решение о лицензии проекта, корневой LICENSE и SBOM точной сборки. Для данной оценки Apache-2.0 используется как compatibility target; это не юридическое заключение.

Для каждого принятого dependency нужно закрепить source archive, version, commit/checksum, Cargo.lock, полные notices и license texts транзитивных crates. Не включать dependency только на основании docs.rs или имени проекта.

## Кандидаты

|Кандидат|Локально подтверждённая лицензия и версия|Совместимость с Apache-2.0 target|Решение для dependency|
|---|---|---|---|
|nftables-rs / crate nftables 0.6.3|Cargo.toml в локальном clone v0.6.3: MIT OR Apache-2.0; commit be84bdbafbd3b4e7f32aa46f6d28284752aba7d7|Совместим при выборе разрешённой ветви MIT или Apache-2.0 и сохранении notices; транзитивный graph проверяется отдельно|**CONDITIONAL**, остаётся preferred JSON projection; не является автоматическим принятием|
|rustables|Нет локальных crate metadata, source или LICENSE; cargo info --offline не разрешил package|Неизвестна|**CONDITIONAL** только для исследования; запрещён в Cargo.lock/SBOM до подтверждения|
|mullvad/nftnl-rs|Нет локального source, release metadata или license text|Неизвестна; FFI/ABI также не проверены|**REJECT** для текущего production dependency review; вернуться только после pinned source и аудита|
|rust-netlink rtnetlink 0.24.0|Существующий LICENSE_REVIEW.md фиксирует MIT и commit 7931714f364cf14afbfb684e99ff75f549c76acd|MIT обычно совместима с Apache-2.0 при сохранении copyright/license notice; проверить exact transitive graph|**REJECT как nftables writer**; лицензия не заменяет отсутствие nft backend API|
|libnftnl/libmnl C libraries|Локальные source package, COPYING и version отсутствуют в этом offline этапе|Не подтверждена; нельзя предполагать совместимость статической/динамической линковки или перераспространения|**CONDITIONAL** только после отдельной exact-license/ABI review|

### Лицензионные ограничения

- Не добавлять GPL, MPL, LGPL, unknown-license или FFI binding автоматически. Любая выбранная GPL/strong-copyleft библиотека требует отдельного решения по linkage, distribution, source delivery и разделению процессов.
- Отдельный процесс или Unix socket сами по себе не дают юридической независимости. Проверить конкретные binaries, interfaces, build/link model и компоненты пакета.
- Для MIT/BSD сохранять copyright и license notices; для Apache-2.0 включать лицензию, NOTICE если он есть, и отмечать изменения.
- License compatibility проверяется для точной версии и выбранного SPDX expression вместе с dependencies, build scripts, code generation, examples, tests и assets.
- Внешний nft CLI/system library, если он не поставляется LSG, всё равно требует поддерживаемой системной зависимости и проверки package policy. Если LSG его bundle-ит, проверяются его license, source offer/notices и runtime library graph.
- При невозможности подтвердить licensing artifact оставлять backend отсутствующим и management page с NOT IMPLEMENTED; не поставлять частично проверенную dependency.

## Зафиксированный evidence

|Источник|Проверено локально|Ограничение|
|---|---|---|
|/tmp/lsg-nftables-rs-0.6.3/Cargo.toml|Package nftables 0.6.3, edition 2021, rust-version 1.76, license MIT OR Apache-2.0, optional Tokio/async-process features|Transitive license graph и source commit review требуют отдельного SBOM/кода; build metadata одной manifest строки недостаточно|
|nftables-rs v0.6.3 Git tag|Commit be84bdbafbd3b4e7f32aa46f6d28284752aba7d7, release commit date 2025-08-15|Отражает доступный pinned tag, не доказывает текущий upstream activity после commit|
|LICENSE_REVIEW.md|rust-netlink/rtnetlink v0.24.0, commit 7931714f364cf14afbfb684e99ff75f549c76acd, MIT|Этот source snapshot относится к RTNL link/route integration, не к nftables support|
|Offline Cargo lookup|rustables и nftnl-rs metadata отсутствуют; rustables и netlink-packet-netfilter не разрешаются через cargo info --offline|Не даёт права вывести их latest version, license или upstream status|

## Release gate

Backend не попадает в DEB/SBOM пока build pipeline не докажет: все прямые и транзитивные dependencies имеют фиксированные versions/checksums/licenses; все notices/source obligations включены; Apache-2.0 compatibility review подписан; нет неутверждённых GPL/unknown-license dependencies; C/FFI ABI и системные libraries перечислены в точной Debian/Ubuntu matrix.

Результаты TASK-000.2 получены без network access. Никаких пакетов, системных библиотек или компонентов на production не устанавливалось.
# Дополнение TASK-001 · Фактически подключённый Netlink codec

В Cargo workspace закреплены только `netlink-packet-netfilter 0.4.0` и его прямой framing dependency `netlink-packet-core 0.9.0`. Их опубликованные Cargo manifests указывают MIT. Оба являются отдельными crates и нужны только для offline fixture decoder. Ни `rustables` (GPL-3.0-or-later), ни `nftnl-rs`, ни другие GPL Netlink реализации в production dependency graph не добавлялись. Direct versions/licenses остальных runtime инструментов см. в `TECHNOLOGY_MATRIX.md` и `Cargo.lock`.

Проверка лицензий транзитивных packages в собранном DEB/SBOM не выполнялась: DEB и release packaging не входят в TASK-001. Из текущей записи нельзя делать вывод о полном выпускном license audit.

