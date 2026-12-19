# TASK-000.1 — отчёт по приёмке и снятию блокировки

**Gate: PASS по изменённому критерию владельца от 2026-12-19.** Решение подтверждено владельцем: Memora #9704 и #9718. Точный source/build identity CE 2.9.2 не заявляется. Владелец разрешил TASK-001 после закрытия TASK-000.

## Состояние acceptance gate

|Проверка|Результат|
|---|---|
|Functional inventory|76/76 групп имеют source/manual locator, Linux-кандидат, Standalone-ограничение, модуль, acceptance oracle и статус. 72 CE Core candidates + 2 CE Packages candidates имеют документированное/source-baseline mapping (74 подтверждённых mapping); D12 и O16 остаются unresolved (2). Точным source/build manifest CE 2.9.2 не подтверждена ни одна группа (0/76); это не заявляется как идентичность релиза.|
|Edition/source classification|72 группы — кандидаты CE Core; X01–X02 — кандидаты CE Packages; D12 и O16 — edition/function association unresolved. В inventory нет групп, доказанных как Plus-only. 19 Plus 26.07.1 release-note areas не трактуются как функции, отсутствующие в CE. 16 FreeBSD-specific tags перекрывают функциональные группы; 8 LSG Linux-specific requirements учитываются отдельно.|
|Navigation|85/85 пунктов главы 36 Menu Guide перенесены в UI Reference Inventory с группой, source/version evidence, Linux-предложением, standalone ограничением, модулем, acceptance и статусом. Пункты без source route явно помечены.|
|WebConfigurator tree|215/215 верхнеуровневых PHP routes привязаны к категории/функции и Leptos view plan; отдельно перечислены 22 виджета и 7 wizard-файлов. Route count не считается числом независимых возможностей.|
|pfSense release source|Для `RELENG_2_9_0`, `_1`, `_2` проверены branch и tag refs в публичном `pfsense/pfsense`: GitHub API вернул 404 для всех шести запросов; `git ls-remote` не показал совпадающих refs. Netgate документирует имена веток. Доступный `master` `9363ac5b8651a1c7a333180425ce7719070f95f9` сообщает `2.9.0-DEVELOPMENT`; он не подтверждён как source CE 2.9.2.|
|nftables-rs|Статус `CONDITIONAL` сохранён. `0.6.3` — preferred candidate для typed projection, Cargo dependency не принята. Lossless path, fail-closed rules, ownership conflicts, `u64` counters/handles, scoped changes и независимый watchdog описаны в архитектуре.|
|Offline checks|31 выбранный parser/model тест прошёл; `cargo check --offline --locked --features tokio --lib` прошёл на Rust 1.95. Это не доказывает kernel, distro, ownership, transaction или rollback поведение.|

Полная функциональная матрица и UI route/menu inventory находятся в [PFSENSE_FEATURE_INVENTORY.md](PFSENSE_FEATURE_INVENTORY.md) и [PFSENSE_UI_PAGE_MATRIX.md](PFSENSE_UI_PAGE_MATRIX.md). Счётчики gate используют документальный/source-baseline mapping, а не подтверждение релиза: 74 подтверждённых mapping, 2 unresolved, 0 exact CE 2.9.2 source/build confirmations. Функциональная эквивалентность означает планируемое поведенческое соответствие и не означает идентичность исходного кода pfSense.

## Матрица источников

|Источник|Подтверждает|Предел свидетельства|
|---|---|---|
|[Netgate versions](https://docs.netgate.com/pfsense/en/latest/releases/versions.html)|CE 2.9.0/2.9.1/2.9.2, dates, config revision, ОС и опубликованные branch names|Изменяемая страница; не публикует релизный source tree/build manifest|
|[CE 2.9.0 release notes](https://docs.netgate.com/pfsense/en/latest/releases/2-9-0.html), [26.07.1/CE 2.9.1](https://docs.netgate.com/pfsense/en/latest/releases/26-07-1_2-9-1.html), [26.07.2/CE 2.9.2](https://docs.netgate.com/pfsense/en/latest/releases/26-07-2_2-9-2.html)|Изменения release с edition labels и errata|Release notes не перечисляют все функции; Plus-only change не доказывает отсутствие всей подсистемы в CE|
|[Netgate manual PDF](https://docs.netgate.com/manuals/pfsense/en/latest/the-pfsense-documentation.pdf), получен 2026-12-19, SHA-256 `63ef5e4bcc6542a027b4caacec189260f7305aab02579b8fdd0389ff95c2c8a6`|Menu Guide и subsystem documentation|Некоторые страницы общие для редакций; не source конкретного бинарника|
|[pfsense/pfsense source tree](https://github.com/pfsense/pfsense/tree/9363ac5b8651a1c7a333180425ce7719070f95f9/src/usr/local/www)|Доступный source snapshot: 215 PHP routes, 22 widgets, 7 wizard files; commit и version file зафиксированы|Snapshot обозначен `2.9.0-DEVELOPMENT`, не CE 2.9.2 release source|
|[Netgate package catalogue](https://docs.netgate.com/pfsense/en/latest/packages/index.html)|Каталог необязательных пакетов; HEAD проверен HTTP 200 2026-12-19|Каталог изменяемый; конкретные package versions, release presence и package licenses требуют per-package проверки|
|Debian/Ubuntu packages|[Debian 12](https://packages.debian.org/bookworm/nftables), [Debian 13](https://packages.debian.org/trixie/nftables), [Ubuntu 22.04](https://packages.ubuntu.com/jammy/nftables), [Ubuntu 24.04](https://packages.ubuntu.com/noble/nftables), [Ubuntu 26.04](https://packages.ubuntu.com/resolute/nftables)|Candidate revisions проверены 2026-12-19: `1.0.6-2+deb12u2`, `1.1.3-1`, `1.0.2-1ubuntu2`, `1.0.9-1build1`, `1.1.6-1` соответственно. Support baseline не выбран; package/kernel runtime compatibility не испытана|
|[`nftables-rs` v0.6.3](https://github.com/nftables-rs/nftables-rs/tree/v0.6.3), commit `be84bdbafbd3b4e7f32aa46f6d28284752aba7d7`|Исходники schema/expr/stmt/helper/batch, Cargo metadata и выбранные offline parser/model tests|Не подтверждает совместную интеграцию LSG, distro/kernel version matrix, kernel semantics либо безопасное применение|

Подробные snapshots и ограничения: [PFSENSE_REFERENCE_BASELINE.md](PFSENSE_REFERENCE_BASELINE.md), [NFTABLES_RS_EVALUATION.md](NFTABLES_RS_EVALUATION.md), [LICENSE_REVIEW.md](LICENSE_REVIEW.md), [TECHNOLOGY_MATRIX.md](TECHNOLOGY_MATRIX.md).

## nftables-rs offline checks

Проверки выполнены на временном clone upstream tag, `CARGO_NET_OFFLINE=true`, Rust/Cargo 1.95 и отдельном target dir. Системные службы и пакеты не устанавливались.

- `cargo test --offline --locked --lib --test json_tests --test fixtures --test deserialize --test serialize --test eval_probe`: **31 passed, 0 failed**.
- `cargo check --offline --locked --features tokio --lib`: **passed**.
- Probes: неизвестное поле известной struct теряется при deserialize/serialize; неизвестный expression отвергается; `json_schema_version: 999` принимается; named counter `2^32` отвергается из-за `u32`; порядок проверенных JSON arrays сохраняется.

Raw snapshot в LSG модели остаётся первичным и неизменным. Unknown data сохраняются в snapshot и переводят affected object/scope в read-only. Пересериализация полного ruleset и `flush ruleset` запрещены. Каждая запись требует актуальных snapshot/ownership fingerprints, предварительной валидации и durable snapshot, узкого ChangeSet, watchdog ACK, Apply и readback verification. Разделяемая область без сериализуемого ownership остаётся read-only.

Эти тесты не обращались к nft helper или Netfilter. Не запускались upstream helper tests, поскольку они содержат `flush ruleset`/Apply. Не создавались network namespaces, не использовался `CAP_NET_ADMIN`, не применялся ruleset и не читался live ruleset.

## Зафиксированные архитектурные решения

- Продукт остаётся Standalone DEB для существующих Debian/Ubuntu; Web API без root/capabilities, отдельный privileged agent — единственный writer, Leptos/WASM frontend, настраиваемый listener за существующим reverse proxy.
- Первый запуск read-only Discovery. Не менять интерфейсы, маршруты, ruleset, forwarding, SSH, порты 80/443, чужие service configs, service lifecycle и конфигурации сторонних managers без отдельного ownership handshake.
- `nftables-rs 0.6.3` CONDITIONAL: `Raw JSON Snapshot → Typed Projection → LSG Domain Model → Scoped ChangeSet → Validation → Apply → Verification`. Неизвестные fields/expressions, будущая JSON schema и непредставимые `u64` запрещают редактирование затронутого scope. Не форкать crate без отдельного обоснования.
- Транзакции используют durable snapshot/audit intent, compare-before-apply и readback; rollback применяется только к LSG-owned объектам. Пакетная установка не включает firewall policy и не запускает Apply.
- WebConfigurator сохраняет навигацию и плотность pfSense-style UI, но использует независимую реализацию Leptos. Все записи скрываются/блокируются без обнаруженного backend, полномочия и ownership.
- ADR предлагает отдельный `lsg-watchdog.service` с независимым restart/kill domain. Это требует решения владельца; поток в Web API или apply worker не считается независимым watchdog.

Связанные документы: [ARCHITECTURE_DECISION_RECORDS.md](ARCHITECTURE_DECISION_RECORDS.md), [NFTABLES_LOSSLESS_MODEL.md](NFTABLES_LOSSLESS_MODEL.md), [SYSTEM_ARCHITECTURE.md](SYSTEM_ARCHITECTURE.md), [SECURITY_ARCHITECTURE.md](SECURITY_ARCHITECTURE.md), [CONFIGURATION_ENGINE.md](CONFIGURATION_ENGINE.md), [THREAT_MODEL.md](THREAT_MODEL.md).

## Оставшиеся ограничения (не блокируют TASK-000)

1. **Идентичность CE 2.9.2 не подтверждена.** Это ограничение явно принято владельцем вместе с документальным baseline. При поступлении проверяемого release source/build artifact функциональную и UI matrix следует пересверить.
2. **Edition/package статус D12 и O16 unresolved.** Они остаются в реестре с provenance; поддержка этих функций не заявляется до отдельного подтверждения. Package versions/presence/licenses закрепляются по каждой выбранной опциональной зависимости до поставки.
3. **nftables adapter не реализован.** `nftables-rs 0.6.3` остаётся CONDITIONAL; lossless adapter и заданный offline/runtime test plan обязательны до принятия зависимости и любых изменений ruleset.
4. **Product OS/kernel/nft matrix не выбрана.** Package-page candidates не являются обещанием поддержки. Выбор и runtime compatibility входят в будущий release gate.
5. **Watchdog deployment contract не утверждён.** Перед любой конфигурационной транзакцией с сетевым Apply владелец должен отдельно принять systemd/process contract, permissions и reboot recovery из ADR-007. Это не требуется для read-only UI foundation TASK-001.
6. **Runtime/network tests NOT TESTED.** Включая coexistence managers, atomic Apply/rollback и preservation административного доступа. Требуются изолированные disposable namespaces/VM и отдельный согласуемый этап с `CAP_NET_ADMIN`; рабочих систем это не касается.

### Предлагаемый и применённый критерий снятия блокировки

Владелец утвердил критерий из [PFSENSE_REFERENCE_BASELINE.md](PFSENSE_REFERENCE_BASELINE.md): официальная документация pfSense CE и release notes + доступный Git source с закреплённым commit + существующие functional inventory и UI Page Matrix. Он применяется только к документированному scope. Неподтверждённые функции сохраняют status/provenance; полная идентичность CE 2.9.2 не заявляется. По этому критерию обязательные артефакты, лицензии, технологии, архитектура, threat model и измеримые acceptance criteria представлены. Остаточные ограничения выше относятся к конкретным будущим фазам, поэтому они не блокируют исследовательский PASS.

## Проверка ограничений

- Документы TASK-000 находятся в `/home/igor/Projects/Linux-Security-Gateway`; дальнейший TASK-001 ограничен локальным application foundation и UI shell.
- Рабочие сетевые интерфейсы, IP, маршруты, nftables/iptables, VPN, SSH, reverse proxy и systemd services не изменялись.
- Live ruleset не читался; Apply и `CAP_NET_ADMIN` не использовались. Компоненты на рабочий proxy не устанавливались.
- Запрещённые runtime проверки остаются NOT TESTED.

Подготовленные материалы: [PROJECT_CHARTER.md](PROJECT_CHARTER.md), [функциональная матрица](PFSENSE_FEATURE_INVENTORY.md), [Linux equivalence](LINUX_EQUIVALENCE_MATRIX.md), [UI reference](PFSENSE_UI_PAGE_MATRIX.md), [baseline](PFSENSE_REFERENCE_BASELINE.md), [standalone architecture](STANDALONE_ARCHITECTURE.md), [installation](INSTALLATION_DESIGN.md), [discovery](SERVICE_DISCOVERY.md), [ownership](CONFIGURATION_OWNERSHIP.md), [coexistence](COEXISTENCE_MATRIX.md), [upgrade/rollback](UPGRADE_ROLLBACK.md), [uninstall](UNINSTALL_POLICY.md), [security](SECURITY_ARCHITECTURE.md), [configuration engine](CONFIGURATION_ENGINE.md), [threat model](THREAT_MODEL.md), [technology matrix](TECHNOLOGY_MATRIX.md), [licenses](LICENSE_REVIEW.md), [nftables-rs](NFTABLES_RS_EVALUATION.md), [acceptance criteria](ACCEPTANCE_CRITERIA.md), [roadmap](ROADMAP.md).

**TASK-000 gate закрыт: PASS по изменённому критерию владельца. TASK-001 разрешён и выполняется; после его приёмочных проверок работа остановится для владельца.**
