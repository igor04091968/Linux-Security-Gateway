# Сравнение nftables JSON и Native Netlink backend

Дата: 2026-12-19. Сравнение ограничено офлайн-свидетельствами из проекта и локальных cache. Никакие Netlink запросы к host и никакие Apply не выполнялись.

## Решения по кандидатам

|Кандидат|Решение|Что подтверждено|Что отсутствует|
|---|---|---|---|
|NftJsonBackend: nftables-rs 0.6.3 + системный nft JSON API|**CONDITIONAL**; остаётся текущим preferred candidate|Source tag v0.6.3, commit be84bdbafbd3b4e7f32aa46f6d28284752aba7d7, MIT OR Apache-2.0; офлайн parser/model tests и Tokio feature check|Потеря unknown struct fields, отсутствие future-schema gate, u32 counters/handles; не доказаны runtime и kernel compatibility|
|NativeNetlinkBackend: rustables|**CONDITIONAL**; не включать в workspace|Только ссылка-кандидат, предоставленная владельцем|Source/version/commit/license/API/activity/tests отсутствуют в offline cache|
|Native Netlink: mullvad/nftnl-rs|**REJECT** для текущего dependency review|Указан upstream candidate URL|Нет source/commit/version/license/unsafe audit в локальных источниках; невозможно подтвердить implementation и compatibility|
|rust-netlink rtnetlink 0.24.0|**REJECT как nftables backend**; оставить кандидатом для RTNL links/routes|Существующий LICENSE_REVIEW фиксирует tag v0.24.0, commit 7931714f364cf14afbfb684e99ff75f549c76acd, MIT|RTNL API не является nf_tables transaction API; source не доказывает полный codec nft expressions/objects|
|libnftnl + libmnl через FFI|**CONDITIONAL** только для последующего сравнительного прототипа|Низкоуровневая C интеграция — известный способ обращаться к nft Netlink|Точные локальные source/license/build packages отсутствуют; C ABI, FFI/unsafe, ABI matrix и сохранение unknown attributes не оценены|

REJECT в этой таблице означает «не допускать как прямую nft backend dependency на текущих доказательствах», а не утверждение о непригодности upstream-проекта вообще. Зависимость nftables-rs остаётся условной по ранее принятому решению; этот документ его не меняет.

## Сравнение архитектур

|Критерий|NftJsonBackend|NativeNetlinkBackend|
|---|---|---|
|Граница протокола|JSON schema nft userspace и nft CLI|nf_tables Netlink messages и kernel UAPI|
|Базовый вызов|Из отдельного агента вызвать известную системную программу nft с фиксированным argv, закрытым environment и bounded stdin/stdout; не принимать путь/argv от API|Отдельный Netlink socket family NETLINK_NETFILTER, seq IDs, aligned nested attrs, batch framing, ACK/error parsing|
|Зависимость от nft CLI|Да; нужна обнаруженная/поддерживаемая версия|Нет nft CLI для обмена; kernel still owns accepted semantics|
|JSON schema compatibility|Нужны metainfo/schema allowlist и отдельный fixture corpus для каждой nft release|JSON schema не используется; нужны поддерживаемые kernel attributes/expressions matrix|
|Unknown data|Raw JSON bytes можно сохранить; типизированная проекция nftables-rs может терять неизвестные struct fields, поэтому coverage guard обязателен|Нужно сохранять необработанные NLA bytes/type/flags/nesting либо блокировать изменение объекта; raw parsing сам по себе не означает, что библиотека это делает|
|Объекты/expression coverage|Объём ограничивает версии userspace JSON schema и crate projection|Объём ограничивают kernel UAPI, encoder/decoder и code coverage библиотеки|
|Batch atomicity|nft читает набор команд и отправляет kernel transaction; гарантию конкретного helper и error mapping нужно тестировать|Kernel nf_tables transaction batch может применить набор all-or-nothing; library должна правильно сформировать BEGIN/END, дождаться ACK и трактовать error/timeout|
|ACK и ошибки|Внешняя программа агрегирует exit status/stderr; detail, sequence/error code могут быть потеряны|ACK, NLMSG_ERROR, extack, sequence и timeout доступны на протокольном уровне, но их корректность зависит от реализации|
|Проверка без применения|Локальная man page nft(8) описывает -c/--check как проверку команд без фактического Apply; это не доказывает всё поведение по всем поддержанным kernels|Offline codec validation не спрашивает ядро. Не отправлять изменение ради «проверки»; kernel check требует изолированного runtime этапа|
|Tokio|nftables-rs 0.6.3 предоставляет optional Tokio process helpers; вызовы должны ограничивать время, байты и process lifetime|Socket может быть интегрирован через async readiness либо blocking pool. Конкретная библиотека не проверена; sync recv в runtime worker запрещён|
|Unsafe / FFI|Путь к самому ядру — process boundary; Rust parser/serializer всё равно надо проверять|Rustables source недоступен; unsafe/FFI свойства не установлены. Для libnftnl FFI audit обязателен|
|Портируемость по kernels|Зависит от nft JSON output и kernel subset|Зависит от kernel UAPI/features; отсутствие CLI не убирает kernel-version constraints|
|Большие rulesets|Один bounded dump/batch; учитывать stdout/JSON memory, parsing и сериализацию|Chunked multipart netlink dump, recv buffer/sequence management и partial/lost datagrams|
|Наблюдение внешних изменений|nft monitor/events и повторный raw JSON dump; потеря events требует полного dump|nfnetlink multicast/events и generation/dump; потеря events требует нового полного dump|
|CAP_NET_ADMIN|Для изменяющих операций, запущенных helper, нужна capability в целевом network namespace|Нужна для изменяющих Netfilter операций; передавать её только privileged agent|
|Rollback|Не встроен; LSG inverse scoped ChangeSet + независимый watchdog|Не встроен; атомарность batch не отменяет успешно завершённый commit; LSG inverse scoped ChangeSet + независимый watchdog|
|Тестируемость без host mutations|Serde/schema/parser, fixture, nft --check только как отдельный согласуемый validation step; реальные вызовы не делались|Serialization/fuzz/codec tests; kernel acceptance, ACK и transaction только на disposable namespace/VM после отдельного разрешения|

### Технические следствия

1. JSON backend сокращает объём низкоуровневого Netlink кода, но требует отдельного raw JSON guard вокруг typed projection. Нельзя пересериализовать неизвестный чужой ruleset из известных struct fields.
2. Native backend убирает процесс nft, но не устраняет format/version compatibility и не создаёт автоматического rollback. Ошибки encoding и incomplete ACK handling опаснее, потому что изменения идут непосредственно в kernel API.
3. И JSON helper, и native Netlink обязаны применять только узкий LSG-owned ChangeSet. Никакой backend не получает API полного ruleset.
4. nft --check — validation без Apply по локальному man page; оно не превращается в безопасный runtime test на рабочем proxy. Test execution в настоящем kernel остаётся отдельным согласуемым этапом.
5. Netlink multicast и process monitors — signal для инвалидирования snapshot, а не durable source of truth. После потери события обязателен fresh full observation.

## Выбор границы

Определить библиотечно-независимый FirewallBackend и держать две конкретные реализации за одним contract. Для TASK-000.2 не выбирать production backend: NftJsonBackend остаётся conditional preferred, NativeNetlinkBackend — conditional research option. Ни одна реализация ещё не принята.

Вызовы не переключаются автоматически при ошибке Apply. Если выбранный backend потерял ACK или вернул ambiguous outcome, область блокируется, агент снимает состояние заново и применяет заранее подготовленный watchdog/recovery contract. Переключение на другой writer потребовало бы повторной оценки snapshot и validation, поэтому возможно только как новая транзакция после явного решения оператора.

## Общие обязательные проверки

|Тема|Offline проверка до реализации|Runtime проверка в отдельной лаборатории|
|---|---|---|
|IPv4/IPv6, NAT, conntrack, marks, sets/maps/vmaps|Domain fixtures, serializer/parser, order и unknown-coverage|Packets and kernel readback на disposable namespaces|
|Unknown attributes/expressions|Mutation denied; сохранение исходных raw bytes|Сравнение после kernel dump для заданных kernel versions|
|u64 counters/handles|Границы 0, 2^32-1, 2^32, 2^63, 2^64-1|Загрузка/readback счётчиков на kernel|
|Batch/error handling|Malformed codec input, sequence/ACK state machine model, timeout state model|Fault injection, error ACK, dropped ACK, batch abort/commit|
|External changes / writers|Ownership state machine, generation mismatch, stale token|firewalld/UFW/Docker/Podman и прямой concurrent writer|
|Large rulesets|Сгенерированный corpus 1k/10k/100k rules, memory/time budgets|Netlink dump chunks и steady-state load в изолированном guest|
|Rollback/admin access|Inverse plan model, durable journal format|Независимый watchdog, management path v4/v6, restart/reboot|

Ни один runtime критерий не проверен в TASK-000.2. Live ruleset и production network state не читались.
