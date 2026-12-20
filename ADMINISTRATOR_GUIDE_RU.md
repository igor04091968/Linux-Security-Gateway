# Руководство администратора LSG

## Вход и роли

Создайте первый SuperAdmin командой `lsgctl admin init`; стандартной учётной записи и пароля нет. Используйте личные учётные записи и назначайте минимально необходимые роли: SuperAdmin, FirewallAdmin, NetworkAdmin, SecurityAuditor или ReadOnly. Сервер применяет granular permissions и default deny; скрытие кнопки в браузере не является проверкой доступа.

## Режимы данных

- Обычный режим: реальные сетевые данные не собираются по умолчанию.
- `LOCAL READ-ONLY`: явно включённый агент выполняет только разрешённые GET dump и возвращает типизированный локальный snapshot.
- `DEMO`: отдельный явный запуск с `LSG_DEMO=1`, содержит синтетические значения и постоянно показывает DEMO badge.

Ошибка LOCAL READ-ONLY не включает DEMO автоматически. Для статуса таблиц и известных ограничений используйте страницу Monitoring и readiness matrix.

## Статус реализации

Интерфейсы, маршруты, RPDB, neighbours и nexthops имеют локальный read-only scope. Native nftables и conntrack inventory остаются PARTIAL; некоторые ядра откажут непривилегированному пользователю. System resource telemetry читает ограниченные `/proc` counters каждые 5 секунд; CPU utilization появляется после двух валидных samples. Metrics доступны через session-protected endpoint; stale snapshots помечаются явно. Link/routing/firewall/conntrack monitoring collectors, drift detection и Apply/rollback UI не реализованы.

Не трактуйте ARP/NDP STALE entry как признак доступности узла. Не трактуйте наличие маршрута как доказательство фактического пути пакета. Значения `null`, PARTIAL, DISABLED, PermissionDenied и NOT IMPLEMENTED являются частью результата.

## Изменение системы

В версии 0.3.8 страница `System → Configuration Candidates` поддерживает ограниченные drafts schema version 1, offline-проверку, object diff и подтверждение локальной desired revision. Форма принимает строгий JSON; сервер проверяет типы объектов, права роли, размер и базовую ревизию. Desired revisions образуют неизменяемую цепочку с optimistic concurrency control и атомарной записью аудита. Running configuration остаётся `not_adopted`: владение host-конфигурацией, backend validation и операция Apply отсутствуют. `schema_validated` подтверждает только статические проверки модели и не является подтверждением готовности к применению. Просмотренные snapshots не дают LSG права владения объектами.

## Журналы и данные

SQLite security audit содержит субъекта, операцию, объект и результат. Пароли, сессионные токены, сетевые tuple values, raw Netlink bytes и системные metrics в audit не записываются. Не помещайте секреты, сертификаты или private keys в обычные заметки, screenshots или диагностические отчёты.

## Восстановление и поддержка

Перед обслуживанием сохраняйте приватную копию `/var/lib/lsg`; не копируйте её в Git или screenshots. Установка, backup/restore workflow и downgrade пока не имеют production acceptance. См. [Deployment Guide](DEPLOYMENT_GUIDE_RU.md), [Release Readiness Matrix](RELEASE_READINESS_MATRIX.md) и [Acceptance Criteria](ACCEPTANCE_CRITERIA.md).
