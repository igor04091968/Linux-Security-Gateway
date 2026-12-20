# Развёртывание LSG Standalone

## Статус и поддерживаемая сборочная цель

Локальный DEB собирается для Ubuntu 24.04 amd64 — это единственная проверенная build target в текущем окружении. Установка, upgrade, removal, service isolation, HTTPS через production reverse proxy и multi-OS compatibility пока **NOT TESTED**. Артефакт не подписан и не является Release Candidate 1.0.

Пакет устанавливает бинарники, web assets, systemd unit files и `sysusers.d` declaration. Он не включает/не запускает службы, не открывает порт 80/443, не включает discovery и не меняет SSH, маршруты, интерфейсы или firewall. Maintainer script создаёт отдельного пользователя `lsg`; удалить его и данные при удалении пакета автоматически не пытается.

## Артефакты

После `scripts/package-release.sh` локальный каталог `target/release-artifacts/<version>/` содержит:

- `lsg-standalone_<version>_amd64.deb`;
- `sbom.spdx.json` из locked Cargo dependency graph;
- `RELEASE-MANIFEST.json` с версией, source commit, SHA-256 и отметкой `NOT SIGNED`;
- `SHA256SUMS`;
- `CONTENTS.txt`.

Пакетный validation и `systemd-analyze verify` выполняются без установки пакета и без вызова systemctl.

## Ручная установка оператором

Ниже команды только для целевой изолированной Ubuntu 24.04 машины. Они не запускались этим этапом. Перед установкой проверьте SHA-256 и подпись; подпись сейчас отсутствует.

```sh
sha256sum -c SHA256SUMS
sudo dpkg -i ./lsg-standalone_<version>_amd64.deb
```

Сначала создайте `/etc/lsg/lsg.env` с root-only permissions и настройте сертификат и ключ, полученные по принятому в организации процессу:

```ini
LSG_DEV_PORT=8443
LSG_TLS_CERT=/etc/lsg/server.crt
LSG_TLS_KEY=/etc/lsg/server.key
```

Сертификат и ключ должны совпадать. LSG не изменяет системное certificate store и не выдаёт публичные сертификаты. API systemd unit установлен с `LSG_REQUIRE_TLS=1` и откажется запускаться без пары сертификат/ключ; до настройки TLS не включайте его. Оба units по умолчанию работают с пустым набором Linux capabilities; API привязан к loopback. При доступе через reverse proxy сначала отдельно проверьте proxy allowlist и `LSG_TRUSTED_PROXIES`.

Создайте первого администратора под service UID:

```sh
sudo -u lsg env LSG_DATABASE_URL=sqlite:///var/lib/lsg/lsg.sqlite3 \
  /usr/bin/lsgctl admin init operator
```

Пользователь задаёт уникальный пароль интерактивно; стандартного пароля нет. Затем оператор может включить units:

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now lsg-agent.service
sudo systemctl enable --now lsg-api.service
```

Агент запущен без discovery flags. Network collectors останутся выключены, пока их отдельный режим и capability не пройдут соответствующий acceptance gate. Проверка API: `https://127.0.0.1:8443/healthz` с корректным сертификатом.

## Upgrade, rollback и backup

Перед заменой версии оператор должен сделать внешнюю резервную копию `/var/lib/lsg`, проверить совместимость schema и сохранить текущий DEB. Пакет пока не реализует автоматические backup, migration rollback или проверенный downgrade. Не запускайте `dpkg -i` как процедуру rollback без отдельной проверки базы и service contract.

## Проверенные ограничения

- DEB assembly, metadata, file list и systemd syntax проверяются локально.
- Установка, maintainer scripts, unit sandbox в работающей systemd системе, сервисный старт, upgrade и remove — **NOT TESTED**.
- Нет подписи пакета, APT repository metadata или SBOM attestation.
- Ubuntu 24.04 amd64 — единственная build target; Debian и другие архитектуры не заявлены.
