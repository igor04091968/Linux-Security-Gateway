# ADR — FirewallBackend и варианты nftables реализации

Дата: 2026-12-19. Статус: **предлагаемая архитектурная граница; production backend не выбран**. TASK-000.2 не меняет TASK-000/TASK-001 acceptance states.

## Контекст

LSG управляет firewall только через отдельный privileged agent, только для явно переданной LSG области и только после проверки владельца. WebConfigurator, Axum API, общий Domain Model и Configuration Engine не зависят от типов nftables-rs, rustables, rtnetlink, libnftnl или Netlink codec.

Доступные варианты:

- NftJsonBackend: raw JSON snapshot + ограниченный nft JSON API; nftables-rs 0.6.3 CONDITIONAL, существующий preferred candidate.
- NativeNetlinkBackend: непосредственный nf_tables Netlink; rustables CONDITIONAL, но его исходники в текущем offline scope недоступны.
- nftnl-rs / libnftnl: не допущены на текущем evidence; требуется новый source/license/security review.

## Решение

1. Ввести библиотечно-независимый FirewallBackend contract и LSG-owned Domain Model/ChangeSet.
2. Сохранить NftJsonBackend как conditional preferred candidate, не как принятую зависимость.
3. Сохранить NativeNetlinkBackend как альтернативный условный адаптер. Не реализовывать его до source, license, API, safety и runtime review.
4. Не выполнять automatic fallback между backend. Ошибка, timeout, потеря ACK, unsupported attribute или неясный Apply outcome закрывают write scope до новой наблюдённой ревизии.
5. Запретить full ruleset reserialization, flush ruleset и изменение foreign objects. Ownership scope по умолчанию read-only.
6. Привилегированным writer остаётся только lsg-agent. CAP_NET_ADMIN отсутствует у Web/API/Frontend/CLI. Независимый watchdog получает отдельную ограниченную роль.
7. Существующая оценка nftables-rs 0.6.3 остаётся CONDITIONAL; это ADR не меняет предыдущие acceptance records.

## Независимый контракт

    RawSnapshot
      -> TypedProjection (only within tested support profile)
      -> LSG Domain Model
      -> Scoped ChangeSet
      -> Validation
      -> Snapshot freshness + ownership check
      -> Watchdog arm/ACK
      -> Apply
      -> readback Verification
      -> Confirm OR independent rollback

Публичные типы принадлежат LSG:

- BackendId, BackendVersion, CapabilityProfile;
- ScopeId, OwnerGrant, OwnershipRevision;
- SnapshotId, SnapshotDigest, ObservedRevision;
- LsgRule, LsgSet, LsgMap, LsgCounter и связанные значения;
- ChangeSet с object IDs, explicit insertion order, dependency graph и expected before-state;
- ValidationReport, ApplyReceipt, VerificationReport, BackendError.

Привязка к конкретному encoding находится только в адаптере. Для сохранения unknown semantics snapshot содержит неизменяемые raw bytes вместе с media/codec id и digest. LSG-модель может представлять непрозрачный объект как opaque; такой объект доступен для чтения и backup, но не редактируется. Ни JSON Value из конкретной crate, ни её expression enum, ни Rustables Netlink structs не покидают adapter boundary.

## Contract операций

|Операция|Владелец|Условие/результат|
|---|---|---|
|observe(scope)|Agent → backend|Read-only snapshot, metadata и revision. Никакого принятия конфигурации под ownership|
|project(snapshot)|Adapter + LSG Domain Model|Сохраняет raw source path, object order, explicit support state и unknown scope; projection error fail-closed|
|validate(base, ChangeSet)|Configuration Engine + backend validator|Проверяет schema/kernel capability, object dependencies, order, ownership, conflicts, management path plan и inverse. При stale base — новый preview обязателен|
|arm_watchdog(plan)|Agent → отдельный watchdog|До Apply watchdog независимо получил durable inverse plan, deadline и идентификатор транзакции; ACK связан с snapshot/plan digest|
|apply(validated plan)|Только Agent|Требует одноразовый validated token, актуальный snapshot, owner grant и watchdog ACK. Backend применяет ровно ограниченный ChangeSet|
|verify(receipt)|Agent → backend|Новый snapshot/readback. Сверяет LSG scope и fingerprint чужих объектов. Успех Apply без проверки не означает Committed|
|rollback(receipt)|Независимый watchdog / Agent при разрешённом safe path|Компенсирует только принадлежавшие LSG объекты; не flush-ит таблицу/ruleset и не восстанавливает foreign configuration|

Архитектурное Rust описание:

    trait FirewallBackend: Send + Sync {
        async fn observe(&self, request: ObserveRequest)
            -> Result<ObservedSnapshot, BackendError>;
        async fn validate(&self, snapshot: &ObservedSnapshot,
            change_set: &ScopedChangeSet) -> Result<ValidationReport, BackendError>;
        async fn apply(&self, ticket: ValidatedApplyTicket,
            watchdog: WatchdogReceipt) -> Result<ApplyReceipt, BackendError>;
        async fn verify(&self, receipt: &ApplyReceipt)
            -> Result<VerificationReport, BackendError>;
    }

Это interface sketch, не production code. Он использует только domain types. При compile-time static dispatch async trait object не требуется; для runtime selection возможен enum с двумя адаптерами. Выбор backend фиксируется в product configuration/transaction и не меняется из-за ошибки операции.

## Снимки и гонки

- JSON путь хранит точные raw output bytes и digest; typed projection не заменяет snapshot.
- Native путь сохраняет raw datagram/object attrs для управляемой области и source scope. Decoder не имеет права молча выбросить незнакомые nested attrs.
- Snapshot revision включает scope, object fingerprints, поддержанную schema/kernel profile, owner epoch и порядковую семантику правил.
- Netlink generation/event monitor или nft monitor помогают быстро заметить drift, но события могут потеряться. При gap/overflow, restart или неизвестной generation обязателен fresh full observation.
- После любой внешней перемены plan invalid; автоматического rebase нет.
- Generation ID/hash не образует универсальную блокировку для нескольких userspace writers. Область с некоординируемым foreign writer остаётся read-only.
- Перед commit проверяется freshness непосредственно перед Apply; после Apply сверяются LSG scope и неизменность иных fingerprint.

## Validate и rollback

NftJsonBackend может запрашивать nft -c/--check как non-applying validation для выбранной версии userspace; это не runtime гарантия целевого kernel без отдельной проверки. NativeNetlinkBackend offline проверяет serialization, диапазоны и codec, но не отправляет изменяющие сообщения «для проверки». Kernel semantic validation допускается только на согласованном disposable runtime testbed.

Kernel batch atomicity означает только атомарность конкретного набора команд до commit. После успешного commit для возврата требуется отдельная компенсирующая транзакция. Watchdog:

- работает вне cgroup/failure domain Web API и lsg-agent apply worker;
- имеет durable transaction identity, deadline и проверенный inverse только для owned scope;
- запускает rollback независимо от Web/DB/browser/Agent availability;
- не расширяет правила при неопределённости; если точечный rollback невозможен, закрывает затронутую LSG область и требует recovery;
- при reboot восстанавливает transaction state из durable store до разрешения нового Apply.

Контракт и unit watchdog пока не утверждены для реализации. Перед любой сетевой транзакцией владелец отдельно принимает service/process/permissions/reboot design.

## Статусы и входные условия для реализации

|Gate|Ожидаемое доказательство|
|---|---|
|Backend-independent types|Compile-time check запрещает backend types в API/Domain Model|
|Lossless observation|Fixture tests сохраняют unknown bytes/fields и порядок; полный snapshot остаётся первичным|
|ChangeSet scope|Adversarial tests запрещают global flush/full serialization/foreign object changes|
|Freshness/ownership|Stale revision, чужая таблица, co-writer и event loss отказывают до Apply|
|Validation|Офлайн fixtures плюс строго отдельная network namespace validation matrix|
|Apply/ACK|Kernel success/error/lost ACK и concurrent change проверены на disposable namespaces|
|Management path|IPv4 и IPv6 admin path наблюдается отдельно; независимый watchdog восстанавливает/закрывает в измеренный срок|
|License/security|Exact source, versions, SBOM, unsafe/FFI audit, dependency review приняты|

Ни один runtime Apply, live ruleset read или host capability check не выполнялся в TASK-000.2.
