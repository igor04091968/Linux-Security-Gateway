# TASK-003.1.1 — анализ первопричины

Дата: 20 декабря 2026 года. Baseline: `f9a55dee9ae28a2f0be1be6360990bfd3782e5bc`, версия `0.3.0`. Исправленная версия: `0.3.1`.

## Вывод

Пустой список интерфейсов был вызван silent loss в receive/decode пути прежнего агента. Старый `lsg-agent` передавал входящие datagram в `netlink-proto 0.14.1`. При ошибке framing `NetlinkCodec::decode` очищает буфер и возвращает `Ok(None)`; при ошибке typed deserialize codec пишет диагностическую ошибку и продолжает stream без передачи ошибки вызывающему коду. Прежний collector принимал последующий `NLMSG_DONE` за успешный полный dump и возвращал накопленный список, даже если сообщения до `DONE` потерялись.

Это подтверждено повторным запуском baseline в этой же локальной среде. Временная копия релиза `netlink-proto 0.14.1` отличалась только безопасными счётными маркерами на двух error-ветвях; raw payload и диагностические сообщения не публиковались. Baseline вновь вернул `state=partial`, `interface_count=0`, `orphan_address_records`; при этом были зарегистрированы 6 typed decode errors и 7 framing errors. Новый прямой reader в той же среде десять раз получил непустой согласованный link/address snapshot, совпадающий с sysfs по ifindex.

Содержимое старых raw datagram в TASK-003.1 не сохранялось. Поэтому нельзя доказать, какой именно атрибут или набор padding вызвал каждый из decoder errors. Подтверждённая первопричина — decoder/stream терял сообщения без ошибки dump, а не предполагаемый конкретный NLA. Счётчики двух категорий не обязательно относятся к разным пакетам.

## Доказательства по слоям

| Слой | TASK-003.1 baseline | После исправления |
|---|---|---|
| Request | Два последовательных запроса `RTM_GETLINK`, `RTM_GETADDR` | Только эти два типа; request count проверяется |
| Kernel/socket/datagram | Старый adapter получил ответы, но размеры и число datagram не сохранялись | Полные datagram читаются через `netlink-sys`; размер ограничен 1 MiB |
| Framing | 7 ошибок framing в `netlink-proto`; буфер очищался, наружу возвращалось отсутствие сообщения | Каждый заголовок/длина/alignment проверяется; ошибка инвалидирует dump |
| Typed decode | 6 deserialize errors в baseline instrumentation; сообщения пропускались | Ошибка декодирования возвращается как структурированная ошибка; частичный список не выдаётся |
| `RTM_NEWLINK` → LinkMessage | На выходе старого collector — 0 link DTO; точное число непринятых `NEWLINK` в старой версии неизвестно | `newlink_received` считается после успешного decode; число приведено в runtime строке ниже |
| `RTM_NEWADDR` → AddressMessage | Address DTO присутствовали, некоторые не имели link DTO | Адреса сопоставляются по `ifindex`; остаточные orphans сохраняются явно |
| Domain | Interfaces = 0; orphan addresses ранее не сериализовались как записи | Domain model сохраняет interfaces и orphan records, отсутствующие поля остаются `None` |
| IPC | Успешный IPC response содержал пустые interfaces, хотя link dump был повреждён | IPC v3 содержит typed DTO и обезличенные счётчики; raw datagram остаётся в агенте |
| API | HTTP возвращал partial snapshot, поэтому потеря downstream выглядела штатной деградацией | API проверяет размер ответа и считает выданные DTO; ошибок decode не маскирует |
| Leptos/WASM | Показывал пустые данные/partial по API | UI получает только DTO, не имеет Netlink или raw access |

Счётчики baseline `datagrams_received`, `bytes_received`, `messages_received`, точные числа `RTM_NEWLINK`/`RTM_NEWADDR` и per-stage address counts отсутствовали в версии 0.3.0. Их нельзя восстановить задним числом и они обозначаются как неизвестные, а не как нули.

## Источники кода

- `netlink-proto 0.14.1/src/codecs.rs:62–78`: ошибка framing очищает входной буфер и возвращает `Ok(None)`.
- `netlink-proto 0.14.1/src/codecs.rs:81–94`: deserialize ошибка поглощается циклом после логирования.
- `netlink-proto 0.14.1/src/connection.rs:157–176`: поток продолжает обработку последующих сообщений, пока socket не завершится.
- `rtnetlink 0.24.0/src/link/get.rs:58–70`: GET request переводит payload в stream `NewLink`; этот уровень не может восстановить payload, отброшенный codec.
- Baseline `crates/lsg-agent/src/discovery.rs` принимал `DONE` и возвращал накопленный вектор без проверки, были ли сообщения отброшены внутри codec.
- Новый строгий framing и capture: [`raw_route.rs`](crates/lsg-agent/src/raw_route.rs).
- Новая domain/consistency проекция: [`discovery.rs`](crates/lsg-agent/src/discovery.rs).

## Защита от повторения

Обычный production dependency graph агента больше не включает `rtnetlink` и `netlink-proto`. Raw datagram сохраняется до typed decode; source PID, sequence, все frame length/alignment, truncation, `ENOBUFS`, `NLM_F_DUMP_INTR`, `NLMSG_ERROR` и `NLMSG_DONE` проверяются самим агентом. Повреждение завершает запрос ошибкой, а не пустым списком. Частичное изменение или fallback отсутствуют.

Повторная проверка snapshot: 10/10 циклов `complete`, интерфейсы непустые, loopback обнаружен, orphans = 0, sysfs ifindex set совпал; baseline снова воспроизвёл исходный сбой. Обезличенные счётчики исправленного reader приводятся в [implementation report](TASK-003.1.1_IMPLEMENTATION_REPORT.md). В отчётах, выводе, Git и Memora нет IP, MAC, hostname, названий реальных интерфейсов или сырых пакетов.
