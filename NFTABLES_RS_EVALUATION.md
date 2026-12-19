# Оценка `nftables-rs` 0.6.3

Дата среза: 19 декабря 2026 года. Репозиторий [`nftables-rs/nftables-rs`](https://github.com/nftables-rs/nftables-rs), tag [`v0.6.3`](https://github.com/nftables-rs/nftables-rs/tree/v0.6.3), commit [`be84bdbafbd3b4e7f32aa46f6d28284752aba7d7`](https://github.com/nftables-rs/nftables-rs/commit/be84bdbafbd3b4e7f32aa46f6d28284752aba7d7). Crate `nftables 0.6.3`, Rust edition 2021, MSRV 1.76, license `MIT OR Apache-2.0`. Владелец назначил библиотеку **PREFERRED CANDIDATE** для nftables JSON API; эта оценка не добавляет зависимость в продукт.

## Решение

**CONDITIONAL.** `nftables-rs` остаётся preferred candidate, но не принятой зависимостью. Его место — typed projection, не первичное хранилище и не общий writer. Обязательная цепочка: `Raw JSON Snapshot → Typed Projection → LSG Domain Model → Scoped ChangeSet → Validation → Apply → Verification`. Raw snapshot сохраняется неизменным; неизвестные поля/expressions, будущие schema versions и переполнение запрещают редактирование затронутой области. Полная пересериализация ruleset и `flush ruleset` запрещены. Допуск к продукту возможен после strict lossless guard, точной nft/kernel compatibility matrix и отдельных runtime испытаний в согласованных network namespaces.

## Изученные исходники

|Файл|Наблюдение|Следствие для LSG|
|---|---|---|
[`schema.rs`](https://github.com/nftables-rs/nftables-rs/blob/v0.6.3/src/schema.rs)|`Nftables`, `NfObject`, команды, таблицы, chains, rules, sets, maps, elements, counters, flowtables и conntrack objects. Есть `FlushObject::Ruleset`; family включает ip, ip6, inet, arp, bridge, netdev. Handle, rule index, большинство лимитов/таймаутов и named counter поля используют `u32`. `MetainfoObject.json_schema_version` — обычное `Option<u32>`|Типы покрывают основные конструкции, но parser не устанавливает универсальную границу существующих kernel объектов. Версия JSON schema не проверяется сама по себе|
|[`expr.rs`](https://github.com/nftables-rs/nftables-rs/blob/v0.6.3/src/expr.rs)|Поддержаны immediate/list/range/binary, prefix, payload, exthdr, tcp option, sctp chunk, meta, rt, ct, numgen, hashes, fib, set/map, verdict, socket и osf|Полезная основа expression IR; новые или отсутствующие выражения не становятся автоматически сохранёнными opaque data|
|[`stmt.rs`](https://github.com/nftables-rs/nftables-rs/blob/v0.6.3/src/stmt.rs)|Accept/drop/continue/return, jump/goto, match, counter, mangle, limit, flow, NAT, reject, set, log, meter, queue, vmap, conntrack, xt, synproxy и tproxy|Для каждого поддерживаемого выражения всё равно нужна kernel/backend validation и поведенческий oracle|
|[`helper.rs`](https://github.com/nftables-rs/nftables-rs/blob/v0.6.3/src/helper.rs)|Читает текущий ruleset через subprocess `nft -j list ruleset`; Apply сериализует переданный объект и подаёт его в `nft -j -f -`. По умолчанию исполняемый файл ищется через `PATH`. Есть sync и optional async API|Удобный JSON транспорт, не безопасная policy boundary. В привилегированном агенте нужен абсолютный путь, фиксированное окружение/аргументы и закрытая типизированная поверхность|
|[`batch.rs`](https://github.com/nftables-rs/nftables-rs/blob/v0.6.3/src/batch.rs)|Собирает команды и выводимые list objects в одном `Vec`; `add_cmd`/`add_all` принимают общие команды|Не проверяет ownership, target scope, актуальность snapshot и запрет глобального flush. `Batch` нельзя предоставлять Web API как capability|

Зависимость `tokio` optional (`^1.47.1`, features `process` и `io-util`); `async-process` optional и взаимоисключён с feature `tokio`. Axum 0.8.9 требует Tokio `^1.44.2`/`^1.44`, поэтому semver допускает единый Tokio 1.47.1. `cargo check --locked --features tokio --lib` для crate прошёл на Rust 1.95, но совместный Cargo graph/компиляция LSG с Axum ещё не проверены. Axum 0.8.9 требует Rust 1.80, crate — 1.76; совместный toolchain floor будет минимум 1.80. Синхронный helper в async API может блокировать runtime; применять Tokio feature либо вызывать синхронный код в ограниченном blocking pool. Поддерживаемый продуктом Rust MSRV остаётся нерешённым.

## Возможности и покрытие

Статус `модель` означает, что соответствующий тип есть в crate. Статус `проверено` ограничен fixture/тестами перечисленными ниже и не означает runtime-совместимость с ядром.

|Возможность|Модель 0.6.3|Проверка и предел|
|---|---|---|
|IPv4 / IPv6|`ip`, `ip6`, `inet`; IPv4/IPv6 payload, prefixes и set types|Fixtures `workstation.json`, `workstation_combined.json`, `tproxy.json` читают ip6/inet. Отдельная runtime проверка обоих семейств не выполнялась|
|NAT|SNAT, DNAT, masquerade, redirect; выражения map/set|JSON fixture содержит v4 DNAT/SNAT и masquerade. Полный NAT64/NPT, IPv6 NAT corner cases и kernel path не доказаны|
|Sets/maps|named set/map, anonymous set/map expression, concatenated set type; set type enum: ipv4_addr, ipv6_addr, ether_addr, inet_proto, inet_service, mark, ifname|Fixture проверяет IPv4 set/map. Остальные nftables set datatypes и их concatenations надо сверять с точными distro schema; неизвестный enum может отвергнуть весь документ|
|Verdicts|accept, drop, continue, return, jump, goto; verdict map|Модель включает все перечисленное. Fixture имеет jump; отдельное goto/vmap runtime испытание не запускалось|
|Conntrack|`ct` expression с произвольным строковым key, family/direction, helpers, expectation/timeout objects|Fixture содержит `ct state`; произвольный key не означает, что crate проверяет допустимость поля/key на ядре|
|Marks|`meta mark`, set type `mark`, mangle expressions, FIB mark flag|Модель найдена; полный mark→policy-route→reply path не тестировался|
|Counters и handles|anonymous и named counters; counters как objects; rule/table/chain/object handles|Anonymous counters используют `usize`; named `packets`/`bytes` и многие handles — `u32`. JSON с named `packets: 4294967296` не парсится. На 32-битной цели anonymous counter имеет более узкий предел|
|Rule/array order|`Nftables.objects` и `Rule.expr` представлены последовательностями|Локальный probe подтвердил сохранение порядка двух rules и statements в JSON array; object key order не считается семантическим порядком|
|Неизвестные поля/выражения|Известные enum variants типизированы; raw JSON хранится только для `xt` statement|Неизвестный statement variant отвергается. Неизвестное дополнительное поле известной struct игнорируется Serde и пропадает при round-trip. Неизвестная схема version 999 принимается моделью|

## Парсинг и round-trip

Тестовый корпус v0.6.3 содержит 12 файлов `resources/test/json`, включая снимки nft 1.0.9 с IPv4/IPv6, NAT, sets/maps, counters, conntrack, flow и jump. Отдельные fixtures сравнивают эквивалентные представления flags; комментарий upstream указывает изменение вывода в nftables 1.1.4 (строка vs array). Это полезный, но небольшой corpus. Он не доказывает парсинг всех возможных JSON ruleset: незнакомый атрибут внутри известной структуры может быть отброшен без ошибки.

Временный eval probe подтвердил:

* неизвестный statement variant возвращает deserialize error;
* неизвестное поле существующей rule struct принимается, затем теряется при serialize;
* неизвестный `json_schema_version` принимается;
* named counter больше `u32::MAX` отвергается;
* порядок элементов arrays rules/statements сохраняется на проверенной подгруппе.

Следствие: exact raw JSON snapshot хранится отдельно как evidence/backup и никогда не заменяется типизированным reserialization. Политика LSG: любую ошибку парсинга, неизвестное поле в managed scope, превышение диапазона или unsupported expression превращать в `read-only/unknown` и запрещать изменение этой области. Для частичного управления предпочтительна отдельная LSG-owned table; чужие таблицы не парсить и не сериализовать в Apply. Если LSG всё же должен анализировать чужую структуру, перед typed parse требуется lossless unknown-field audit либо собственная raw-JSON representation с сохранением opaque nodes. Нельзя подменять fail-closed поведением Serde без проверки.

JSON byte-for-byte round-trip не обещается. Semantically safe round-trip ограничивается известной схемой, явной нормализацией полей с эквивалентным представлением и проверенной последовательностью list arrays. Нельзя пересоздавать чужие kernel handles/counters из snapshot; counters — runtime state, handles могут быть нестабильны, а library schema уже ограничивает числовые поля.

## Debian / Ubuntu nftables compatibility

Ниже — опубликованные версии пакетов для возможной support matrix на дату среза. Это version reconnaissance, не подтверждение LSG-поддержки или теста `nft -j` на соответствующем дистрибутиве.

|Кандидат ОС|Версия `nftables` на distro package page|Источник (сверен 2026-12-19)|Состояние оценки|
|---|---:|---|---|
|Debian 12 Bookworm|`1.0.6-2+deb12u2`|[Debian package page](https://packages.debian.org/bookworm/nftables)|candidate; обновления security repository могут менять revision|
|Debian 13 Trixie|`1.1.3-1`|[Debian package page](https://packages.debian.org/trixie/nftables)|candidate; не принимался как поддерживаемый продуктовый baseline|
|Ubuntu 22.04 Jammy|`1.0.2-1ubuntu2`|[Ubuntu package page](https://packages.ubuntu.com/jammy/nftables)|candidate; пакетные updates/security revisions проверять отдельно|
|Ubuntu 24.04 Noble|`1.0.9-1build1`|[Ubuntu package page](https://packages.ubuntu.com/noble/nftables)|candidate; проверить все представления JSON этого CLI против fixture corpus|
|Ubuntu 26.04 Resolute|`1.1.6-1`|[Ubuntu package page](https://packages.ubuntu.com/resolute/nftables)|candidate; проверить релизный package build и schema fixture|

Эти номера — наблюдения по опубликованным package pages на дату среза, не обещание, что suite будет включён или что каждый mirror/update channel выдаёт ту же revision. Product support baseline не утверждён. Нельзя объявлять совместимость по номеру пакета: зафиксировать точный `.deb`, build, `nft --version`, JSON metainfo, kernel release и config schema. Затем сохранять fixture `nft -j list ruleset`, прогонять strict parser, lossless guard и semantic/order oracle; `nft --check` и runtime проверки выполнять только в disposable network namespace/VM. Тестов с этими системными пакетами/ядрами в TASK-000 не было.

## Прямой `libnftnl` / Netlink путь

|Вариант|Плюсы|Цена и риск|
|---|---|---|
|`nftables-rs` + `nft -j` JSON API|Официальный формат CLI, удобные fixtures, типизированные Rust модели, subprocess отделён от API|Schema/CLI version coupling; unknown fields теряются; внешняя программа нужна в фиксированном пути; helper предлагает широкие Apply методы|
|Прямой `libnftnl` через C FFI|Избегает text JSON/subprocess и работает через nfnetlink transaction model|Нужно тащить native library/ABI/headers, unsafe FFI, конвертировать каждое nft expression и сохранять неизвестные атрибуты; лицензия/дистро ABI проверяются отдельно|
|Прямой Netlink из Rust|Нет внешнего CLI и C ABI; полный контроль над сообщениям|Нужно реализовать/проверять family-specific codecs, nested attributes, alignment, endianness, ACK/error handling, batch generation и новые kernel attrs. `rtnetlink` предназначен прежде всего для RTNL routes/links, не заменяет nf_tables API|

Для первого кандидата разумнее изолировать subprocess JSON codec внутри агента и не писать собственный nf_tables Netlink стек. Переход к libnftnl/Netlink оправдан только если измеренный пробел (полнота, atomicity, производительность или external dependency) нельзя закрыть строгим JSON adapter.

## Единственная точка применения

Только `lsg-agent` может применять firewall изменение. Axum API, Leptos UI и modules не запускают nft. Агент не принимает от них произвольный JSON, полный ruleset, arbitrary executable/args или serialized `Batch`. Он компилирует утверждённый LSG IR в allowlisted операции для единственной принадлежащей LSG области; `FlushObject::Ruleset`, `flush ruleset` и пакет commands общего назначения запрещены.

Каждый будущий Apply проходит строго такой путь:

1. проверить авторизацию, ownership scope, revision, lock, policy dependencies и уникальность таблицы/chain;
2. получить свежий `nft -j list ruleset`, version/metainfo и exact raw snapshot; вычислить hash и сравнить с подтверждённым observed state;
3. проверить отсутствие unknown/unsupported semantics и конфликта с UFW, firewalld, Docker, Podman, legacy iptables и другими writers. При конфликте — отказ;
4. сгенерировать минимальный JSON batch только для owned LSG objects, сохранить backup и audit intent;
5. выполнить non-mutating `nft --check` над кандидатом; агент повторно сверяет hash/generation непосредственно перед commit;
6. получить ACK независимого watchdog, который знает как откатить только LSG scope и уже держит предыдущую ревизию;
7. применить один kernel transaction batch, прочитать состояние обратно, проверить tuples/hooks/admin path и ждать отдельного подтверждения новой сессии;
8. при ошибке/timeout отозвать epoch и восстановить только предыдущую LSG область. Чужие rules/tables не очищать и не восстанавливать из чужого snapshot.

Проверка fingerprint перед apply снижает риск гонки, но не даёт общей compare-and-swap блокировки с firewalld/Docker и произвольными writers. Поэтому разделяемая область без API/coordination исключена из ownership. Переполнение/потеря событий nft monitor требуют полного fresh dump перед следующим apply. Watchdog — отдельный процесс/домен отказа; таймер не зависит от браузера, Web API или Engine.

## Тесты и ограничения

На clone tag v0.6.3 в `/tmp`, Rust/Cargo 1.95, с отдельным `CARGO_TARGET_DIR` выполнены только непривилегированные offline parser/model цели:

* `cargo test --locked --lib --test json_tests --test fixtures --test deserialize` — 25 passed;
* `cargo test --locked --test serialize` — 1 passed;
* временные probes по unknown field, unknown expression, schema version, counter overflow и order — 5 passed: unknown field теряется при typed round-trip, unknown expression отклоняется, schema version 999 принимается, named counter 2^32 отклоняется, порядок проверенных JSON arrays сохраняется.
* `cargo check --locked --features tokio --lib` — успешно; разрешён и проверен Tokio 1.47.1.

Все команды выполнялись с `CARGO_NET_OFFLINE=true`. Это подтверждает поведение crate на выбранных примерах, но не полную correctness, lossless coverage или совместимость с nft/kernel. `tests/helper_tests.rs` не запускался: в source test helpers делают `flush_ruleset` и вызывают `apply_ruleset`; они могут очистить активные firewall rules. `nft` не применялся, namespaces не создавались, live ruleset рабочего proxy не читался. Были загружены Rust test dependencies в Cargo cache; системные службы и пакеты не устанавливались.

Точный поддерживаемый набор Debian/Ubuntu releases, kernel, `nft` userspace и JSON schema пока не выбран; версии ядра/CLI фиксируются как пары и не выводятся друг из друга. До принятия зависимости нужен corpus по каждой заявленной паре и отдельный namespace план с двумя veth, IPv4/IPv6 и независимой console/host policy. Тестировать варианты UFW, firewalld, Docker и Podman на disposable namespaces/VM; включать reboot/reload и concurrent writer. Не добавлять destructive upstream helper tests в обычный CI без изоляции и явной проверяемой защиты от `flush ruleset`.

### Источники

* [Crate 0.6.3 metadata](https://crates.io/crates/nftables/0.6.3) и [Cargo.toml](https://github.com/nftables-rs/nftables-rs/blob/v0.6.3/Cargo.toml).
* [libnftables JSON API manual](https://manpages.debian.org/trixie/libnftables1/libnftables-json.5.en.html) и [nft(8)](https://manpages.debian.org/trixie/nftables/nft.8.en.html).
* [Linux nf_tables Netlink specification](https://docs.kernel.org/netlink/specs/nftables.html).
