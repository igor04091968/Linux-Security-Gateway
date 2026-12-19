# ADR · Offline Netlink decoder for TASK-001

Дата: 19 декабря 2026 года. Статус: принят владельцем как ограничение TASK-001.

## Решение

Основное направление будущей интеграции — Native Netlink. В TASK-001 создаётся только автономный декодер тестовых байтов в `lsg-netfilter`; он не открывает сокеты, не читает состояние ядра и не выполняет Apply. `lsg-api`, `lsg-web` и каркас агента не зависят от Netlink crates.

Закреплённый декодер: `netlink-packet-netfilter = 0.4.0` и `netlink-packet-core = 0.9.0`, обе библиотеки MIT. Версии заданы точно и попали в `Cargo.lock`. Парсер релиза 0.4.0 типизирует `bitwise`, `cmp`, `immediate`, `lookup`, `meta`, `payload`; часть неизвестных атрибутов отображает в `DefaultNla`, а неизвестное имя выражения — в `Expressions::Other`. Это не заменяет raw snapshot и не доказывает семантическую полноту.

Каждая декодированная запись содержит исходный кадр и typed message как независимые поля; snapshot сохраняет всю исходную датаграмму и исходный порядок. Будущее enum-значение, неизвестное поле или непросмотренная область переводит объект в opaque/read-only. Ни один объект не разрешён к редактированию в TASK-001, в том числе полностью типизированное правило, потому что Apply отсутствует. Ошибка разбора всего датаграммного снимка возвращает ошибку, а не пустой набор правил.

Handle хранится как `u64`; JSON-идентификаторы, показанные интерфейсу, передаются десятичными строками. Наличие `ct` как отдельного будущего Netlink-адаптера не означает поддержку выражения `ct` внутри nftables rule.

## Ограничения релиза 0.4.0

- Raw bytes retained; typed serialization не используется для восстановления ruleset и не считается semantic round-trip.
- Новые family, message types, NLA и expression kinds могут быть частично сохранены типизированным crate, но их семантика не известна LSG. Такие объекты недоступны для изменений.
- Декодер проверяет длины Netlink message, границы датаграммы и выравнивание; он не является реализацией транспорта, multipart DONE/ACK, Extended ACK, sequence tracking или generation control.
- Датаграмма с `NLM_F_DUMP_INTR` помечается interrupted. Любая ошибка dump, truncation, `MSG_TRUNC` или `ENOBUFS` должна инвалидировать будущий snapshot и запускать полную resync.
- `GetGen` сам по себе не защищает запись. В релизе 0.4.0 штатный `ControlMessage::BatchBegin` не кодирует `NFNL_BATCH_GENID`; пока механизм поколения не реализован и не проверен, запись запрещена.
- В TASK-001 запрещены sockets и CAP_NET_ADMIN. Никаких вызовов nft CLI, iptables, ip, tc или wg нет.

## Контракт будущего Native Apply

Перед любым отдельным этапом управления требуются: generation до и после dump и generation в batch; разные sockets для multicast notifications и request/reply; проверка sender PID, socket sequence, ACK, Extended ACK и `NLMSG_DONE`; обработка kernel errors без слепого повторения записи при timeout; ограничение изменений явно принятыми под управление объектами. Нельзя выполнять глобальный flush или использовать raw dump как rollback. Независимый watchdog должен восстановить только LSG-owned inverse plan и независимо подтвердить management path. nftables, routes, links, VPN и services не имеют общей атомарности.

Технические операции на реальном ядре, namespaces/VM с `CAP_NET_ADMIN`, generation race, watchdog и восстановление доступа остаются за пределами TASK-001 и требуют отдельного разрешения.
