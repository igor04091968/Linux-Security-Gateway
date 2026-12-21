# FR-03 conntrack runtime check

Дата: 2026-12-21  
Baseline: `62f0205f5565b885efb3c1a28f77c34d464a45af`  
Test commit: `cc2545384cd082cc233ef7443b7c9bba7b35454c`  
Статус: **PARTIAL**.

## Результат

Browser CI выполнил 10 последовательных локальных read-only запросов к conntrack API. Каждый запрос получил структурированный `PermissionDenied`; API snapshot и IPv4/IPv6 family counts во всех циклах равны нулю. Запросы были последовательными, refresh включался после первого цикла, интервал выдерживал API minimum refresh interval.

| Цикл | API requests | API records | Items | Family records | Статус | Время, ms |
|---:|---:|---:|---:|---:|---|---:|
| 1 | 1 | 0 | 0 | 0 | PermissionDenied | 23 |
| 2 | 1 | 0 | 0 | 0 | PermissionDenied | 33 |
| 3 | 1 | 0 | 0 | 0 | PermissionDenied | 40 |
| 4 | 1 | 0 | 0 | 0 | PermissionDenied | 38 |
| 5 | 1 | 0 | 0 | 0 | PermissionDenied | 32 |
| 6 | 1 | 0 | 0 | 0 | PermissionDenied | 38 |
| 7 | 1 | 0 | 0 | 0 | PermissionDenied | 33 |
| 8 | 1 | 0 | 0 | 0 | PermissionDenied | 41 |
| 9 | 1 | 0 | 0 | 0 | PermissionDenied | 40 |
| 10 | 1 | 0 | 0 | 0 | PermissionDenied | 37 |

Runtime harness не печатает tuples, адреса, порты, MAC, правила или имена интерфейсов. Совпадение нулевых API/family counts подтверждено для каждого цикла. Эти результаты доказывают структурированный отказ при недостаточных правах, но не подтверждают успешный kernel dump, decode или естественную изменчивость conntrack entries.

## Независимая сверка и ограничения

В текущем окружении отсутствуют доступные `/proc/net/nf_conntrack` и `/proc/net/ip_conntrack`; утилита `conntrack` также не установлена. Независимое native сравнение не выполнялось, пакеты не устанавливались. Высокая cardinality, multi-kernel behavior и failure injection для mid-dump `ENOBUFS`, `MSG_TRUNC` и process termination остаются NOT TESTED.

Изменение затрагивает только browser test harness. Production code и сетевое состояние не менялись. Полный acceptance FR-03 остаётся PARTIAL до успешного непривилегированного runtime чтения и независимой сверки.

## Проверки

После изменения прошёл полный `scripts/ci.sh` с exit code 0: 153 Rust tests, fmt, strict Rust/WASM Clippy, release/WASM builds, dependency-boundary checks, package validation, cargo audit, Playwright и HTTPS regression. Browser log завершился `BROWSER_CHECKS=PASS` и `HTTPS_REGRESSION=PASS`. Аудит не выявил известных уязвимостей; осталось разрешённое предупреждение `paste 1.0.15` (`RUSTSEC-2024-0436`).
