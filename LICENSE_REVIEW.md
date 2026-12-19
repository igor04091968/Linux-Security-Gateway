# Лицензии и происхождение · 19 декабря 2026

Срезы для анализа, без решения о поставке компонента. Git refs сверены с GitHub commits, для аннотированных тегов записан commit после раскрытия. Ссылка ведёт на основание вывода. Дата — UTC коммиттера.

|Репозиторий|Срез|Дата|Commit|Лицензия или основание|
|---|---|---|---|---|
|pfsense/pfsense|master 2.9.0-DEVELOPMENT|2026-03-31|`9363ac5b8651a1c7a333180425ce7719070f95f9`|[Apache-2.0](https://github.com/pfsense/pfsense/blob/9363ac5b8651a1c7a333180425ce7719070f95f9/LICENSE)|
|opnsense/core|26.7.11|2026-12-08|`92892df20aa292957c5609b75c0d7c2bfd29ada6`|[BSD-2-Clause](https://github.com/opnsense/core/blob/92892df20aa292957c5609b75c0d7c2bfd29ada6/LICENSE)|
|leptos-rs/leptos|v0.8.23|2026-10-31|`8298e2bce93183cb698adfd42fba06848817b80e`|[MIT](https://github.com/leptos-rs/leptos/blob/8298e2bce93183cb698adfd42fba06848817b80e/LICENSE)|
|tokio-rs/axum|axum-v0.8.9|2026-04-06|`c59208c86fded335cd85e388030ad59347b0e5ae`|[MIT](https://github.com/tokio-rs/axum/blob/c59208c86fded335cd85e388030ad59347b0e5ae/axum/Cargo.toml)|
|rust-netlink/rtnetlink|v0.24.0|2026-11-04|`7931714f364cf14afbfb684e99ff75f549c76acd`|[MIT](https://github.com/rust-netlink/rtnetlink/blob/7931714f364cf14afbfb684e99ff75f549c76acd/Cargo.toml)|
|FRRouting/frr|frr-10.7.1|2026-08-25|`f8c0b08dcb0c78f9e42b9b86ae70b049e4e617c1`|[смешанная, см. COPYING](https://github.com/FRRouting/frr/blob/f8c0b08dcb0c78f9e42b9b86ae70b049e4e617c1/COPYING)|
|OISF/suricata|suricata-8.0.9|2026-12-15|`3bf1a76706146e21f1c0bb3acf97fad2936c9ccd`|[GPL v2, проверить исключения](https://github.com/OISF/suricata/blob/3bf1a76706146e21f1c0bb3acf97fad2936c9ccd/COPYING)|
|NLnetLabs/unbound|release-1.26.3|2026-12-09|`23ce5c3b5d2e28160abe81a5cb9cc2741ca4f5f6`|[BSD-3-Clause](https://github.com/NLnetLabs/unbound/blob/23ce5c3b5d2e28160abe81a5cb9cc2741ca4f5f6/LICENSE)|
|isc-projects/kea|Kea-3.0.0|2025-06-20|`9a2ba84480aa584056d8f65cde3528100dc97490`|[MPL-2.0](https://github.com/isc-projects/kea/blob/9a2ba84480aa584056d8f65cde3528100dc97490/COPYING)|
|strongswan/strongswan|6.2.0|2026-12-07|`c9ee45a62acdf39abc0a4a8935d18e67901b8a00`|[GPL v2, проверить плагины](https://github.com/strongswan/strongswan/blob/c9ee45a62acdf39abc0a4a8935d18e67901b8a00/COPYING)|
|acassen/keepalived|v2.4.3|2026-07-20|`53701f5648fb457fce5c3417fd309f286fbd1335`|[GPL v2](https://github.com/acassen/keepalived/blob/53701f5648fb457fce5c3417fd309f286fbd1335/COPYING)|

## Дополнительные кандидаты Rust

Для каждого архива crates.io сверена SHA-256 по sparse index. Commit указан по .cargo_vcs_info.json издателя, лицензия по Cargo.toml. Совместимость всего дерева этим не доказывается.

`nftables-rs 0.6.3` (`be84bdbafbd3b4e7f32aa46f6d28284752aba7d7`) — preferred candidate по ADDENDUM-002, license `MIT OR Apache-2.0`. Ограничения parser и условный результат приведены в [NFTABLES_RS_EVALUATION.md](NFTABLES_RS_EVALUATION.md). Это не подтверждает включение crate в продукт или принятие всех его транзитивных лицензий.

|Crate|Версия|Commit издателя|Лицензия|
|---|---|---|---|
|[ipnet](https://crates.io/crates/ipnet/2.12.3)|2.12.3|`2993c8b05f14a72bc7c719059be1bc2117087ac3`|MIT OR Apache-2.0|
|[nftables](https://crates.io/crates/nftables/0.6.3)|0.6.3|`be84bdbafbd3b4e7f32aa46f6d28284752aba7d7`|MIT OR Apache-2.0|
|[rusqlite](https://crates.io/crates/rusqlite/0.44.0)|0.44.0|`2bf39cdd95c32d5eb83dd98acda531ac9acbd1b4`|MIT|
|[serde](https://crates.io/crates/serde/1.0.230)|1.0.230|`0233d417233589e5429d6235cacdb93d738d543a`|MIT OR Apache-2.0|
|[tower-http](https://crates.io/crates/tower-http/0.7.1)|0.7.1|`c9414514a421b07b6520e040a3fd6a579b0c5e1b`|MIT|
|[tower](https://crates.io/crates/tower/0.5.3)|0.5.3|`4b0a6b0e688bd177eb2c9c97f5268dd9703c66fc`|MIT|
|[wasm-bindgen](https://crates.io/crates/wasm-bindgen/0.2.130)|0.2.130|`c93b8ae848d4d9e6beaeaf9516e18a7cadd818a2`|MIT OR Apache-2.0|

## Решение для проекта

Предлагается Apache-2.0 для собственного кода после решения владельца. Заимствований в поставляемый продукт на этом этапе нет.

* head.inc, firewall_rules.php, classes/Form/Input.class.php, css/pfSense.css и js/pfSense.js содержат заголовки Apache-2.0. Фрагменты HTML/PHP и CSS из проверенных файлов можно рассматривать при соблюдении [разделов 4 и 6](https://www.apache.org/licenses/LICENSE-2.0). Сохранить применимые уведомления, копию лицензии и NOTICE при наличии, отметить изменения. Повторно проверить включения и ресурсы. Решение для первого выпуска — самостоятельные шаблоны, CSS и логика Leptos.
* css/login.css импортирует logo.css. Логотип, favicon, имена продукта и фирменные изображения не переносить. Лицензия на код не даёт общего права на товарные знаки. Риск визуального смешения проверить до публикации.
* vendor/font-awesome/css/all.min.css разделяет иконки CC BY 4.0, шрифты OFL 1.1 и код MIT. Для SVG нужны авторство, ссылка на лицензию, источник и отметка изменений. Для шрифтов сохранить OFL и проверить reserved names. Roboto в css/fonts сопровождается Apache-2.0. Выбрать системный шрифт и собственные SVG. Bootstrap имеет MIT-заголовок. Остальной vendor, темы и внешние виджеты не допускать целиком.
* Для MIT и BSD сохранить copyright и условия, для BSD-3 исключить endorsement. Kea распространять с уведомлениями и доступом к исходникам покрытых MPL файлов с изменениями. Проверять каждый hook отдельно. FRR указывает GPLv2+ для совокупного бинарника как оценку, отдельные SPDX и документацию сверять независимо.
* Компоненты GPL поставлять самостоятельными программами по стандартным интерфейсам. Для ядра Linux, nft и каждого демона проверить точное выражение only/or-later, исключения, плагины, патчи и модель распространения. Включить соответствующие исходники, сценарии сборки и тексты лицензий по условиям компонента. Исключить связывание Apache-2.0 с GPL-2.0-only в единую производную программу. Сам факт IPC не гарантирует независимости.
* Остальные имена в матрице — кандидаты с запретом поставки до проверки. Это касается firmware, образа ОС, сигнатур IDS, списков IP, JS/WASM и транзитивных зависимостей. Для каждой сборки нужны lockfile, SPDX SBOM по файлам и пакетам, хеши, тексты, исходники, проверка совместимости и подписанное решение по спорным объектам. Неясная лицензия блокирует включение. Настоящий обзор не заменяет юридическое заключение.
