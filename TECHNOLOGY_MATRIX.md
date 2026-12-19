# Выбор компонентов

[Срезы и лицензии](LICENSE_REVIEW.md) нужны для сравнения. Они не образуют согласованный Cargo.lock. Версии для поставки проходят отдельную сборку, проверку API и аудит исправлений. Документация latest описывает направление интеграции, каждую возможность требуется подтвердить для выбранного бинарника.

|Область|Предложение|Причина и проверка альтернативы|
|---|---|---|
|Платформа и установка|Уже установленный поддерживаемый Debian/Ubuntu, DEB и systemd; базовые kernel nf_tables, conntrack, bridge, XFRM, tc|LSG не поставляет ядро или rootfs и не меняет host config при установке. Точные distro/kernel versions выбираются после теста. См. [standalone](STANDALONE_ARCHITECTURE.md) и [DEB design](INSTALLATION_DESIGN.md)|
|API|Rust stable, Axum, Tokio, Tower, serde|Типизированные extractors, таймауты и лимиты. Явный контракт API, запрет неизвестных полей. tower-http добавлять по нужным features|
|Клиент|Leptos CSR, wasm-bindgen, локальные статические файлы|Один язык для DTO и форм. Серверные функции с системными полномочиями исключены. Измерить начальную загрузку и доступность без мыши|
|Адреса и сеть|[ipnet](https://docs.rs/ipnet/), [rtnetlink](https://docs.rs/rtnetlink/)|Канонические префиксы и асинхронный RTNL. Потеря событий требует полного dump. Для отсутствующих атрибутов оценить netlink-packet-route|
|Firewall|[`nftables-rs 0.6.3`](https://github.com/nftables-rs/nftables-rs) — **preferred candidate**, не одобренная dependency; системный nft JSON API внутри `lsg-agent`|Условное решение из-за потери неизвестных fields и ограниченных numeric типов. Строгий parser/round-trip guard, distro version matrix и namespace проверки обязательны. Никакого полного ruleset flush. Сравнение с libnftnl/Netlink приведено в [оценке](NFTABLES_RS_EVALUATION.md)|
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

Все crates Netlink вынесены в отдельный `lsg-netfilter`; этот crate не является dependency `lsg-api`, `lsg-web`, `lsg-agent` или `lsgctl`. `rustables`, `nftnl-rs`, `nft`, `iptables`, `ip`, `tc`, `wg`, `rtnetlink`, `netlink-sys` и другие адаптерные зависимости в текущем workspace не подключены. Сведения о direct crate licenses сверены с опубликованными Cargo manifests; это не заменяет будущий полный license/SBOM review транзитивных release artifacts.

