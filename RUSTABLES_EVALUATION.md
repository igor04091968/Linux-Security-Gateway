# rustables: оценка прямого Netfilter backend

Дата: 2026-12-19. Режим: offline research. Решение относится к кандидату в LSG NativeNetlinkBackend, не к поддержке всех функций nftables в Linux.

## Вывод

**CONDITIONAL — не принимать как Cargo dependency и не применять.** Исходники rustables, crate metadata и release index отсутствовали в локальном Cargo cache и workspace. Команда cargo info --offline rustables завершилась сообщением could not find rustables in registry. Поэтому текущую версию, Git commit, лицензию, API, историю релизов, unsafe blocks, FFI, Tokio поведение и тестовое покрытие подтвердить не удалось.

Кандидат заслуживает повторной оценки только после получения локального archive/source с checksum, manifest, license texts, cargo metadata --offline и привязанного commit. До этого он не должен входить в production workspace. Этот результат не меняет nftables-rs 0.6.3 = CONDITIONAL в предыдущих acceptance records.

## Доступные свидетельства

|Вопрос|Результат в текущем offline scope|Вывод|
|---|---|---|
|Repository/package|В workspace, Cargo registry source и локальном Cargo sparse index не найдено rustables. cargo info --offline не разрешил crate.|Нет воспроизводимого source target для анализа|
|Текущая версия и активность|Release metadata и Git refs не кешированы.|Не установлены; не называть latest version и не оценивать активность|
|Лицензия|Локальные Cargo.toml, SPDX и LICENSE-файлы отсутствуют.|Нельзя допускать dependency до license review|
|Архитектура/API|Rust source, docs и examples локально отсутствуют.|Заявление о прямом nftables Netlink остаётся кандидатным направлением, не подтверждённой реализацией|
|Покрытие nftables|Нет source или fixture corpus для проверки.|Все объектные возможности в таблице ниже — NOT VERIFIED|
|Rust unsafe/FFI|Source отсутствует.|Не считать pure Rust или memory-safe по имени/API|
|Тесты|Библиотеку невозможно собрать без получения source/dependency.|Runtime и offline candidate tests не запускались|

## Матрица возможностей

«Поддерживает Linux nf_tables» не означает, что конкретный crate кодирует, разбирает и сохраняет каждую конструкцию. Версия ядра, Netlink attributes и выражения должны проверяться отдельно.

|Возможность|Оценка rustables|Требуемая гарантия LSG|
|---|---|---|
|IPv4 / IPv6 / inet|NOT VERIFIED|Fixtures по ip, ip6, inet; сохранить family и protocol metadata без слияния семантики|
|NAT / redirect / masquerade|NOT VERIFIED|SNAT, DNAT, redirect, masquerade, priority, hooks, IPv4/IPv6 tuples и обратная проверка|
|Conntrack / state / helper / timeout|NOT VERIFIED|Проверить keys, direction, family, expressions и связанные kernel objects; неизвестное поле блокирует editing|
|Marks / meta / payload|NOT VERIFIED|Сопоставить mark ширину, byte order, masks, register/expression order и точные значения|
|Sets / interval sets / dynamic sets|NOT VERIFIED|Типы key/data, timeout, size, flags, elements и references должны lossless round-trip|
|Maps / verdict maps|NOT VERIFIED|Сохранить map key/value types, default, verdict, dependency graph, jump/goto destinations|
|Counters|NOT VERIFIED|Хранить unsigned 64-bit; не насыщать, обрезать или сериализовать поверх неизвестных полей|
|Rules, order, jump/goto|NOT VERIFIED|Не переставлять rules/statements; не подменять jump на goto; unresolved graph — read-only|
|Неизвестные Netlink attributes|NOT VERIFIED|Сохранить raw attribute bytes/type/nesting либо отказаться изменять объект|
|Сохранение чужих/unknown объектов|NOT VERIFIED|Unknown payload остаётся непрозрачным и неизменяемым; чужая таблица не пересобирается|
|Batch atomicity|NOT VERIFIED на уровне crate|Проверить framing NFNL_MSG_BATCH_BEGIN/END, commit semantics, sequence IDs, ACK каждого запроса и полный abort при error|
|ACK / Netlink errors / extack|NOT VERIFIED|Коррелировать ACK по sequence, декодировать NLMSG_ERROR/extended ACK, таймаут и потерю ACK считать outcome-unknown|
|Внешние изменения / multicast|NOT VERIFIED|Events считать подсказками; после gap/overflow получать полный snapshot и invalidировать ChangeSet|
|Конкурентный writer|NOT VERIFIED|Проверить kernel generation/CAS и гонки firewalld, UFW, Docker, Podman и прямых writers; неподдерживаемая co-write область read-only|
|Большие rulesets|NOT VERIFIED|Проверить chunked dump, лимиты datagram/attribute, память, CPU, timeout и bounded backpressure на корпусе до 100k rules|
|Tokio|NOT VERIFIED|Для async socket — readiness/cancel tests; sync recv/send не блокирует runtime thread и имеет bounded queue|
|CAP_NET_ADMIN|Не относится к crate coverage|Read/apply permissions задаются Linux kernel и network namespace; только отдельный агент получает узко настроенную capability|
|Unsafe Rust / FFI|NOT VERIFIED|Полный audit unsafe/FFI boundary, fuzzing codec, Miri (если применим), sanitizers и exact dependency graph|
|Kernel compatibility|NOT VERIFIED|Pin пары kernel release, nftables userspace/schema и crate commit; не выводить поддержку по одному номеру версии|
|Independent rollback|Не является свойством codec|Отдельный watchdog и обратный scoped ChangeSet вне отказного домена Agent/API|
|Validation без Apply|NOT VERIFIED для rustables|Offline round-trip не проверяет ядро; native Netlink API не имеет права отправлять изменяющий batch в validation-only режиме|

## Требуемая программа проверки

**До повторного архитектурного review, offline:**

1. Зафиксировать source/archive hash, version, commit, license и exact Cargo dependency tree.
2. Проверить exported API, socket ownership/namespace behavior, serialization, unsafe blocks, FFI и transitive dependencies.
3. Собрать ABI-neutral FirewallBackend conformance harness; библиотечные типы не проходят границу.
4. Добавить fixtures с известными/неизвестными attributes и expressions, сетевые families, NAT, sets/maps/vmaps, conntrack, marks, counters, rule order и ссылочные объекты.
5. Проверить unknown/future attributes, u64 границы, malformed lengths/nesting, truncated datagrams, duplicate/missing ACK и large dump limits.
6. Проверить отмену Tokio future, timeouts, backpressure и отсутствие blocking calls в executor thread.

**Только на отдельном согласуемом runtime этапе:** создание disposable network namespaces, CAP_NET_ADMIN, kernel batch error/commit behavior, notifications, concurrent writers, v4/v6 traffic, ownership conflicts, rollback, management-path watchdog и reboot. Это не текущий этап; live ruleset не читается и не меняется.

## Условия для возможного ACCEPT

- Источник и версия закреплены, лицензия совместима и SBOM проверен.
- Unknown fields/attributes не теряются; незнакомый scope остаётся immutable/read-only.
- Все поддержанные expressions/objects доказаны fixtures на каждой заявленной kernel pair.
- u64, порядок и зависимости объектов семантически сохраняются.
- Batch/ACK/error/timeout/concurrency поведение проверено на disposable kernel.
- Все Apply идут через privileged agent после Validate + Snapshot + freshness/ownership и независимого watchdog ACK.
- Нет flush ruleset, широкого ruleset reserialize или automatic backend fallback.

До выполнения условий статус остаётся **CONDITIONAL**. Никакие live objects не исследовались.
