# Linux Security Gateway · TASK-000

Исследовательский срез: 19 декабря 2026 года. TASK-000 принят владельцем по альтернативному документальному reference baseline; gate **PASS** с оговорками о точном релизе и runtime. Владелец отдельно разрешил TASK-001. Действующие интерфейсы, маршруты, firewall, VPN и службы не изменялись.

## Цель

Создать для существующего Debian/Ubuntu полноценную Linux-систему управления шлюзом с функциями pfSense CE и похожим WebConfigurator. Продукт — устанавливаемое приложение, а не новая ОС. Веб-интерфейс строится на Leptos/WASM, API — на Rust/Axum, правила сети — на nftables, системные изменения выполняет отдельный привилегированный агент. Management plane отделён от data plane. Linux-конфигурации и сервисы сохраняют собственных владельцев до явного принятия ограниченной области под управление LSG.

## Решения владельца

ADDENDUM-001 устанавливает режим **STANDALONE ONLY**:

* поставка нативными DEB-пакетами для Debian/Ubuntu и управление собственными процессами через systemd;
* не создавать собственный дистрибутив, загрузочный ISO, appliance/virtual appliance и не требовать контейнеров или переустановки ОС;
* на первом запуске — Discovery / Read-only. Не включать forwarding, менять сеть, firewall, SSH, чужие конфиги и службы; не ставить DNS/DHCP/VPN/IDS/IPS;
* не перехватывать 80/443. WebConfigurator использует заданный адрес/порт и может работать за уже имеющимся reverse proxy;
* обнаруживать компоненты и конфликты, показывать владельца конфигурации и независимо подключать необязательные модули;
* поддерживать безопасный upgrade/remove, backup/restore и сохранение административного доступа.

## Требования архитектуры

1. API не имеет root и не применяет системные изменения. Привилегированный агент принимает только подписанные типизированные операции с повторной проверкой области и revision.
2. Один Configuration Engine владеет состояниями LSG, транзакциями, журналом и компенсациями. Чужие настройки не становятся LSG desired state от одного факта обнаружения.
3. Первый применяемый профиль проходит отдельное подтверждение с демонстрацией diff, проверкой management path, IPv4/IPv6 и автономным rollback.
4. Fail-closed, защита от потери административного доступа, шифрованные backup, audit trail и RBAC являются обязательными требованиями к выпуску.
5. Интерфейс сохраняет узнаваемую структуру WebConfigurator и проходит WCAG 2.2 AA. Функция без доступного backend не изображается работающей.
6. Лицензии и происхождение проверяются по точным версиям каждого бинарника, модуля, ресурса и транзитивной зависимости. Неразрешённая лицензия блокирует поставку. Сертификация ФСТЭК/ФСБ не заявляется.

ADDENDUM-002 назначает `nftables-rs 0.6.3` preferred candidate для nftables JSON API. Зависимость остаётся условной до проверки strict/lossless parsing, версий системного nft и поведения в изолированных network namespaces. См. [NFTABLES_RS_EVALUATION.md](NFTABLES_RS_EVALUATION.md).

TASK-000.1 сопоставил 76 функциональных групп с доступными source/manual evidence, отдельно перечислил 85 пунктов Menu Guide и 215 верхнеуровневых WebConfigurator routes. Это разные уровни учёта и не означает 301 отдельную функцию. По решению владельца применяется документальный baseline из официальной документации/release notes, доступного source commit, functional inventory и UI Page Matrix. 74 группы имеют source/documented mapping; D12 и O16 остаются unresolved; точная идентичность CE 2.9.2 не заявляется. Подробности и ограничения: [PFSENSE_REFERENCE_BASELINE.md](PFSENSE_REFERENCE_BASELINE.md).

## Пакет документов

|Тема|Документы|
|---|---|
|Область продукта и функции CE|[PROJECT_CHARTER](PROJECT_CHARTER.md), [инвентаризация](PFSENSE_FEATURE_INVENTORY.md), [матрица эквивалентности](LINUX_EQUIVALENCE_MATRIX.md), [reference baseline](PFSENSE_REFERENCE_BASELINE.md)|
|Интерфейс, компоненты, лицензии|[источники WebConfigurator](UI_SOURCE_INVENTORY.md), [матрица страниц](PFSENSE_UI_PAGE_MATRIX.md), [технологии](TECHNOLOGY_MATRIX.md), [nftables-rs](NFTABLES_RS_EVALUATION.md), [лицензии и версии](LICENSE_REVIEW.md)|
|Система, security и транзакции|[системная архитектура](SYSTEM_ARCHITECTURE.md), [архитектура standalone](STANDALONE_ARCHITECTURE.md), [security](SECURITY_ARCHITECTURE.md), [Configuration Engine](CONFIGURATION_ENGINE.md), [угрозы](THREAT_MODEL.md), [ADR](ARCHITECTURE_DECISION_RECORDS.md)|
|Установка и сосуществование|[DEB design](INSTALLATION_DESIGN.md), [обнаружение](SERVICE_DISCOVERY.md), [владение](CONFIGURATION_OWNERSHIP.md), [сосуществование](COEXISTENCE_MATRIX.md), [upgrade/rollback](UPGRADE_ROLLBACK.md), [uninstall](UNINSTALL_POLICY.md)|
|Поставка и проверка|[roadmap](ROADMAP.md), [критерии приёмки](ACCEPTANCE_CRITERIA.md), [отчёт TASK-000.1](TASK-000_REMEDIATION_REPORT.md)|

## Статус рубежа

Реестр содержит 76 функциональных групп, 85 пунктов семи разделов Netgate Menu Guide, 215 верхнеуровневых source routes, 22 виджета и 7 файлов мастеров. Публичный GitHub head `master` pfSense (`9363ac5b8651a1c7a333180425ce7719070f95f9`) обозначен как 2.9.0-DEVELOPMENT и не привязан к релизу CE 2.9.2. Полнота точного релиза не доказана и не заявляется. Владелец утвердил документальный baseline; edition/source неопределённости сохранены в реестре.

Для этой проверки TASK-000 не использует старые исходники, архитектуру, версии или результаты тестирования Firewall Manager. На диске Linux-Security-Gateway уже присутствуют отдельные исходные файлы/отчёт TASK-001; они не являются результатом TASK-000, доказательством приёмки или разрешением продолжать разработку. Этот пакет документов их не изменяет и на них не опирается.

**Результат gate: PASS по изменённому критерию владельца.** Инвентаризация, UI matrix, технологии, лицензии, standalone/security/configuration-engine архитектуры, threat model и измеримые будущие критерии задокументированы. Точный source/build CE 2.9.2 не подтверждён; `nftables-rs 0.6.3` остаётся CONDITIONAL; runtime проверки NOT TESTED. TASK-001 разрешён решением владельца от 2026-12-19 и выполняется отдельно. См. [отчёт приёмки](TASK-000_REMEDIATION_REPORT.md).
