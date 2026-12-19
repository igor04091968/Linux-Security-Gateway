# Roadmap до standalone Linux-шлюза

Статус на 20 декабря 2026 года: исследовательский TASK-000 принят по утверждённому владельцем документальному baseline; точная идентичность pfSense CE 2.9.2 не заявляется, D12 и O16 остаются открыты. TASK-001 завершил локальный shell, API и offline-декодер. TASK-002 реализует локальную аутентификацию, RBAC, аудит, rustls и непривилегированный IPC-прототип; отчёт и пределы описаны в [TASK-002_IMPLEMENTATION_REPORT.md](TASK-002_IMPLEMENTATION_REPORT.md). Runtime Netlink и системные изменения не тестировались. Следующие этапы требуют отдельного решения владельца. Поставка остаётся DEB для существующих Debian/Ubuntu; собственного образа ОС или установщика нет. `nftables-rs 0.6.3` — условный preferred candidate; см. [оценку](NFTABLES_RS_EVALUATION.md) и [lossless model](NFTABLES_LOSSLESS_MODEL.md).

|Этап|Результат|Условие выхода|
|---|---|---|
|0 · Исследование и архитектура|Документы TASK-000/000.1, 76 функциональных групп, 85 пунктов Menu Guide, 215 source routes, standalone/DEB/security/ownership архитектура, license review и nftables-rs evaluation|**PASS** по решению владельца и A00 в `ACCEPTANCE_CRITERIA.md`. 74 groups have source/documented mapping; D12/O16 remain unresolved; CE 2.9.2 source identity not claimed; runtime NOT TESTED|
|1 · Каркас проекта и WebConfigurator|Rust workspace, Axum health/version API, Leptos/WASM shell, навигация в стиле pfSense, страницы с пометкой `NOT IMPLEMENTED`, локальный CI и browser checks|**PASS · TASK-001** в пределах локального приложения; привилегированные и сетевые операции отсутствуют. Результат и доказательства: [TASK-001_IMPLEMENTATION_REPORT.md](TASK-001_IMPLEMENTATION_REPORT.md). Остановиться для решения владельца|
|2 · Security foundation (TASK-002)|SQLite accounts, Argon2id, login/logout, server-side sessions, RBAC, audit, local rustls, typed unprivileged UDS prototype|**PASS локального прототипа** после CI gate; не подтверждает production IPC isolation и не подключает сетевой backend. См. [TASK-002 report](TASK-002_IMPLEMENTATION_REPORT.md)|
|3 · DEB и read-only installation|DEB, `/usr/bin/lsg-server`, `lsg-agent`, `lsgctl`, systemd units, backup; first run Discovery only|Install/upgrade/remove do not change foreign files, network or services on the declared OS matrix; A03, A07–09, A13–15 pass|
|4 · Модель владения|Discovery для network managers, firewall, контейнеров, reverse proxy и служб; UI статусов и conflict report|Каждая область имеет источник/owner, конфликт блокирует запись; A13 и A16 проходят на всех опубликованных комбинациях|
|5 · Первая контролируемая область|Выбранная владельцем ограниченная подсистема через ownership handshake, typed agent, transaction, confirm/rollback|A02–06 проходят на отдельной лабораторной машине, включая v4/v6, потерю management path и чужой drift|
|6 · Сетевые интерфейсы и маршруты|Выбор и управление только явно переданными интерфейсами/таблицами; DHCP client/PD и Multi-WAN после отдельных решений|Ни одна существующая область не захватывается автоматически; испытаны reboot, смена ifindex, route priority и takeover/relinquish|
|7 · Firewall/NAT/QoS|Собственная IR-модель Linux, nftables, conntrack, NAT, shaping и диагностика с поведением, сопоставленным с CE|Каждая заявленная функция имеет CE/Linux oracle, dual-stack результат, fail-closed и проверенный rollback; unsupported semantics явно описаны; runtime-проверки выполняются в disposable namespaces|
|8 · Независимые service modules|Опциональные DNS, DHCP/RA, VPN, AAA/PKI, routing, HA, IDS/IPS modules|Каждый модуль устанавливается/удаляется независимо, не ставит системную службу скрыто и не управляет без отдельного owner consent|
|9 · Полный gateway release|Поддерживаемая Debian/Ubuntu matrix, signed APT/DEB, upgrade/rollback, backup/restore, документация, WCAG 2.2 AA|Все строки acceptance criteria закрыты; SBOM/лицензии готовы; release tests прошли на заявленных системах|

## Последовательность продукта

Перед первым runtime этапом утвердить поддержку конкретных дистрибутивов и проверить совместимость компонентов. Для первой сетевой области выбрать один безопасно делегируемый объект на чистом стенде; не начинать с универсального захвата всех NIC и ruleset. Добавлять новые области только после проверки co-ownership и безопасного отказа от управления.

Стартовый профиль ОС и архитектуры не выбран. На этапе 1 владелец утверждает точные релизы Debian/Ubuntu, ядра, systemd и CPU architecture. Любые компоненты шлюза ставятся отдельно по выбору пользователя. Базовый DEB зависит только от runtime LSG и стандартных базовых библиотек, необходимых его сборке.

До первого этапа, который может применять конфигурацию, владелец утверждает точный systemd/process contract независимого rollback watchdog (предложен `lsg-watchdog.service`, см. ADR-007). Это не блокирует TASK-001 shell: runtime-испытания с CAP_NET_ADMIN и network namespaces остаются отдельным согласуемым рубежом; offline проверки их не заменяют.

### Исключено из roadmap

Собственный Linux-дистрибутив; загрузочный ISO; appliance или virtual appliance как продукт; обязательная контейнеризация; переустановка существующей ОС; автоматическое назначение WAN/LAN; автоматическая установка/перенастройка сторонних сервисов; сертификационные заявления ФСТЭК/ФСБ.
