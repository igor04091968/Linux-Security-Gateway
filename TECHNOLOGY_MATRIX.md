# Выбор компонентов

[Срезы и лицензии](LICENSE_REVIEW.md) нужны для сравнения. Они не образуют согласованный Cargo.lock. Версии для поставки проходят отдельную сборку, проверку API и аудит исправлений. Документация latest описывает направление интеграции, каждую возможность требуется подтвердить для выбранного бинарника.

|Область|Предложение|Причина и проверка альтернативы|
|---|---|---|
|Платформа и установка|Уже установленный поддерживаемый Debian/Ubuntu, DEB и systemd; базовые kernel nf_tables, conntrack, bridge, XFRM, tc|LSG не поставляет ядро или rootfs и не меняет host config при установке. Точные distro/kernel versions выбираются после теста. См. [standalone](STANDALONE_ARCHITECTURE.md) и [DEB design](INSTALLATION_DESIGN.md)|
|API|Rust stable, Axum, Tokio, Tower, serde|Типизированные extractors, таймауты и лимиты. Явный контракт API, запрет неизвестных полей. tower-http добавлять по нужным features|
|Клиент|Leptos CSR, wasm-bindgen, локальные статические файлы|Один язык для DTO и форм. Серверные функции с системными полномочиями исключены. Измерить начальную загрузку и доступность без мыши|
|Адреса и сеть|`netlink-sys 0.9.0`, `netlink-packet-core 0.9.0`, `netlink-packet-route 0.34.0` в `lsg-agent`|Общий raw-first, bounded `NETLINK_ROUTE` receive path. В TASK-003.1/003.2 используются только явные RTM_GET dump; typed projection не заменяет raw snapshot. `rtnetlink`/`netlink-proto` не подключены в production agent из-за ранее доказанного silent drop в decode path|
|Firewall|`netlink-packet-netfilter 0.4.0` + `netlink-sys 0.9.0` для read-only dump; [`nftables-rs 0.6.3`](https://github.com/nftables-rs/nftables-rs) остаётся **preferred candidate** для будущей typed model evaluation|GET-only native prototype уже подключён к `lsg-agent`; projection неполная, opaque структуры дают PARTIAL. `nftables-rs` не подключён к runtime. Полная schema/kernel matrix, expressions, object/counter semantics и независимый oracle обязательны перед PASS. Сравнение с libnftnl/Netlink приведено в [оценке](NFTABLES_RS_EVALUATION.md)|
|Данные|[rusqlite](https://docs.rs/rusqlite/), SQLite локально, один writer|Ревизии, CAS и outbox одной транзакцией. Отдельная серверная БД не нужна. Испытать питание и заполнение диска|
|Опыт аналогов|pfSense Save/Apply, OPNsense MVC и [configd](https://docs.opnsense.org/development/backend/configd.html)|Сохранить разделение UI и системных действий. Ввести строгие операции вместо пользовательских шаблонов команд|
|DNS и DHCP|[Unbound](https://www.nlnetlabs.nl/documentation/unbound/unbound-control/), [Kea](https://kea.readthedocs.io/en/latest/arm/ctrl-channel.html), radvd|DNSSEC, пулы и PD без собственной реализации протоколов. unbound-checkconf, config-test, проверка аренды и RA с клиента. По сокету доступ только у адаптера|
|VPN|[strongSwan VICI](https://docs.strongswan.org/docs/latest/plugins/vici.html), OpenVPN и опциональный WireGuard|Разные модели SA, сессий и peers. Проверять XFRM policy и маршруты независимо от статуса демона|
|Маршрутизация|RTNL по умолчанию, [FRR mgmtd](https://docs.frrouting.org/en/latest/mgmtd.html) для BGP/OSPF|FRR получает отдельные таблицы и фильтры импорта. Проверить поддержку транзакций нужными демонами, иначе модуль закрыт|
|HA|Keepalived VRRP, conntrackd, отдельная репликация конфигурации|У каждого свой предмет синхронизации. Потребуется арбитраж и доказуемое fencing. Состояния VPN и DHCP требуют собственных механизмов|
|IDS/IPS|Suricata EVE, [NFQUEUE](https://docs.suricata.io/en/latest/ips/setting-up-ipsinline-for-linux.html) только в IPS|Для IDS достаточно копии пакетов. В IPS исключить bypass и fail-open при переполнении, проверить отказ процесса|

Минимальный пакет включает API, статический UI, engine, агент и локальное восстановление. Модуль firewall использует системную nft утилиту только после отдельного принятия области; установка не меняет ruleset. DNS, DHCP, VPN, HA, IPS и маршрутизаторы остаются независимыми необязательными модулями и службами. Нет зависимости от облака, CDN и внешней БД. Сравнение ресурсов и пропускной способности отложено до изолированного стенда.
# TASK-001 · Зафиксированные runtime и offline-decode dependencies

Ниже приведены точные версии, реально разрешённые в `Cargo.lock` текущего workspace; это не обещание поддержки всех kernel/Debian/Ubuntu combinations.

|Компонент|Закреплённая версия|Использование|Лицензия прямого crate|Ограничение TASK-001|
|---|---:|---|---|---|
|Rust toolchain|1.95.0|Сборка native и `wasm32-unknown-unknown`|Rust license|Stable toolchain в `rust-toolchain.toml`|
|Axum|0.8.9|Loopback API и static UI|MIT|Нет mutating/admin endpoints|
|Tokio|1.54.2|Async runtime/API listener|MIT|Только loopback приложение|
|Leptos|0.8.23|CSR UI|MIT|Браузерный frontend, не SSR|
|wasm-bindgen|0.2.130|WASM bridge|MIT OR Apache-2.0|Закреплён точной версией для Trunk build|
|Trunk|0.21.14|WASM build/asset pipeline|MIT|Номер проверяется `scripts/run-local.sh` и `scripts/ci.sh`|
|netlink-packet-core|0.9.0|Typed Netlink framing API для fixture decoder|MIT|Не открывает socket и не transport|
|netlink-packet-netfilter|0.4.0|Offline NETLINK_NETFILTER message projection|MIT|Только синтетические fixtures; не production kernel reader|

`netlink-packet-netfilter 0.4.0` теперь используется в ограниченном read-only runtime collector через `lsg-agent` и в offline fixtures `lsg-netfilter`. `netlink-sys 0.9.0`, `netlink-packet-core 0.9.0`, `netlink-packet-route 0.34.0` подключены только в `lsg-agent`. В runtime маршрутизации пока используется узкий локальный NHA parser, потому что pinned packet-route не типизирует RTM_NEWNEXTHOP. Прямые версии и лицензии должны сверяться по Cargo.lock и crate manifests; матрица не означает поддержку всех версий ядра. `rustables`, `nftnl-rs`, `nft`, `iptables`, `ip`, `tc`, `wg`, `rtnetlink` и `netlink-proto` в production dependency graph отсутствуют. Тестовый runtime harness может вызывать заранее установленные `ip -j` только как независимый oracle; приложение его не запускает. Это не заменяет полный license/SBOM review транзитивных release artifacts.

## TASK-003.2 · Read-only routing stack

|Компонент|Фактическая версия|Использование|Прямая лицензия|
|---|---:|---|---|
|`netlink-sys`|0.9.0|Непривилегированный `NETLINK_ROUTE` socket|MIT|
|`netlink-packet-core`|0.9.0|Netlink message framing/typed payloads|MIT|
|`netlink-packet-route`|0.34.0|Typed link/route/rule/neighbour projection|MIT|
|`tokio`|1.54.2|Общий async runtime и bounded socket I/O|MIT|

`RTM_GETNEXTHOP`/`RTM_NEWNEXTHOP` не представлены закреплённым packet-route типом. Ограниченный decoder приложения понимает проверенные NHA ID, group, group type, blackhole, OIF и gateway; неизвестные NLA остаются opaque, malformed обязательные поля завершают dump ошибкой. Kernel extensions вне реализованного подмножества имеют явный `unsupported`/opaque результат.

