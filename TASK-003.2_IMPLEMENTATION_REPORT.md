# TASK-003.2 — промежуточный отчёт

**Статус на 2026-12-20: PARTIAL, работа приостановлена для перезагрузки среды.** Это рабочая фиксация состояния, не результат Acceptance Gate и не завершённый отчёт.

## Исходное состояние

- Проект: `/home/igor/Projects/Linux-Security-Gateway`.
- Baseline и HEAD до TASK-003.2: `692bb8400d648131b9b00e832b64fcf6bd6d9408`.
- Рабочая ветка: `main`; изменения TASK-003.2 пока не закоммичены.
- Версия workspace: `0.3.2`.
- Исторический TASK-003.1 остаётся PARTIAL; acceptance status TASK-000 не изменён.

## Реализовано в текущем рабочем дереве

- Read-only collectors `RTM_GETROUTE`, `RTM_GETRULE`, `RTM_GETNEIGH`, `RTM_GETNEXTHOP` через общий raw-first `NETLINK_ROUTE` receive path агента.
- Raw datagram capture с ограничением памяти, framing/sequence/sender/DONE/error checks и typed projection для routes, policy rules, neighbours, nexthops.
- Typed IPC v4, защищённые API `/api/v1/network/routing/*`, RBAC `diagnostics.view`, фильтрация и пагинация.
- Страницы Diagnostics для routes, routing tables, policy routing, ARP, NDP, nexthops.
- Runtime harness `scripts/test-local-routing.sh`, read-only CLI oracle только в тестовой обвязке.
- Версия `0.3.2`, обновлены README, IPC, ADR-015, матрица возможностей, acceptance criteria и changelog.

## Проверки и фактический блокер

- `scripts/ci.sh` дошёл до браузерных сценариев; перед ними прошли fmt, strict Clippy, 84 Rust-теста, release сборка, WASM build, dependency boundary и cargo audit. Эта конкретная CI-команда завершилась ошибкой в Browser tests, поэтому полный CI не PASS.
- Отдельно прошли `cargo fmt --all -- --check` и строгий Clippy для WASM после исправления Leptos-кода.
- Локальный API smoke на отдельной синтетической авторизации вернул `source=netlink_route`, `state=complete`, 169 маршрутов, 9 Netlink dump-запросов за 68 мс. Сетевые значения не записывались и не выводились.
- Browser test подтверждает HTTP 200 routing API, но UI не достигает `.routing-meta`; диагностический прогон за 5 секунд зафиксировал 221 запрос и 220 ответов к одному routes endpoint. Попытка разделить метаданные/строки и ограничить начальную загрузку одноразовым Leptos Effect не устранила повторные запросы. Точная первопричина ещё не доказана.
- Из-за этого не созданы скриншоты TASK-003.2 и не подтверждена передача данных до UI. Временно диагностические счётчики оставлены в `browser-tests/smoke.mjs`.
- Десять runtime cycles, независимая сверка `ip -j`, финальный cargo audit и успешный полный CI пока не выполнены в этой задаче.

## Границы безопасности

Запущенные временные browser/API/agent процессы завершены. Во время работы не использовались root, sudo, CAP_NET_ADMIN, CLI backend приложения, Apply или изменяющие Netlink-запросы. Изменений network namespace и сетевой конфигурации не выполнялось. Производственная инфраструктура не использовалась.

## Возобновление

1. Сохранить текущие изменения отдельным локальным коммитом и проверить его SHA.
2. Исправить повторные initial GET в Leptos routing page; добиться ровно одного запроса на загрузку и корректного состояния данных/ошибки.
3. Удалить временное диагностическое логирование и повторить browser tests, получить и проверить demo screenshots.
4. Повторить полный `scripts/ci.sh`.
5. Запустить десять циклов `scripts/test-local-routing.sh`, подтвердить их независимым oracle без публикации адресов и топологии.
6. Обновить этот отчёт фактическими результатами, выполнить `cargo audit`, проверить изменения, создать итоговый commit и сохранить проверенную запись Memora со ссылками #9704, #9718, #9719, #9720, #9721, #9722.

**Не переходить к TASK-003.3.**
