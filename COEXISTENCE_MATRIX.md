# Совместная работа с менеджерами Linux

Таблица задаёт стартовую политику. Все решения о записи остаются `read-only` до отдельной проверки конкретных версий и подтверждения владельца. Установка LSG не отключает найденное ПО.

|Компонент|Что искать|Риск совместного управления|Поведение LSG до доказанной делегации|
|---|---|---|---|
|NetworkManager|активная служба, connection profiles, device binding|профили могут менять адрес, DHCP, маршруты и DNS после reboot/reconnect|наблюдать. Управлять только отдельным профилем/устройством через документированный D-Bus API после исключения его у других профилей|
|systemd-networkd|units и `.network/.netdev/.link`|matcher может захватить интерфейс, runtime меняется при reload|наблюдать. Изолировать по match и сохранять чужие files; никакого автоматического переписывания|
|Netplan|YAML и backend renderer|Netplan генерирует networkd/NM конфиги; прямое редактирование generated output теряется|читать исходный YAML и backend. Поддерживать только отдельный подтверждённый файл с валидацией; неизвестные anchors/merges блокируют adoption|
|ifupdown / ifupdown2|`/etc/network/interfaces*`, units и hooks|hooks запускают произвольные действия при link events|read-only до parser-совместимого выделенного stanza; не писать через regex и не вызывать ifdown|
|firewalld|daemon, zones, policies, direct rules, nft owner|runtime reload удаляет несогласованные изменения; ordering policy влияет на hooks|не применять правила в принадлежащую ему область. Интеграция возможна через его API после проверки эквивалентности; иначе конфликт|
|UFW|unit, config и цепочки `ufw-*`|reload/enable может перегенерировать nftables/iptables и открыть/закрыть доступ|не запускать enable/reload и не дописывать цепочки. Требуется ручной выбор владельца firewall|
|nftables service/scripts|unit, include tree, tables, `flush ruleset`, cron|полная очистка или повторная загрузка перекрывает runtime-поколение LSG|не управлять host-wide ruleset. Выделенную table принимать только если загрузчики гарантированно не чистят чужую таблицу и hooks согласованы|
|iptables-nft / iptables-legacy|alternatives, модули, rules/save services|параллельные backends, разные hooks и hidden rules|обнаружить оба backend и цепочки; записывать только после выбора единственного backend и матрицы совместимости|
|Docker / Podman|daemon, network objects, bridges, NAT chains, CNI|динамические DNAT/masquerade/forward chains; сервис перегенерирует их|не очищать chains, не отключать firewall backend и forwarding. Выделять отдельные LSG tables/priority только после теста container lifecycle и port publish|
|libvirt / Kubernetes / CNI|bridges, veth, namespaces, CNI files, kube-proxy|автоматически создаваемые интерфейсы, NAT, marks, routes|read-only для хоста с orchestration. Хостовой gateway takeover блокирован без согласованной интеграции с контроллером и всеми namespace owners|
|systemd-resolved|stub listener и symlink `/etc/resolv.conf`|порт 53 и DNS источники задаёт NetworkManager/networkd|не менять symlink, nameserver или service. DNS module получает delegated domain/address только с подтверждением владельца|
|Unbound / dnsmasq|units, config include paths, listeners, control socket|конфликт портов, DHCP-derived records, перезапись конфигов|обнаружить и показать статус; подключить только через известный control API и строго ограниченный config fragment|
|Kea / DHCP / radvd|units, control sockets, leases, RA|дублирующие ответы или раздача конфликтующих адресов/префиксов|не создавать pools и не включать сервисы. Adoption требует границы interface/prefix, backup данных и теста клиентом|
|FRR / BIRD|daemons, VTY/mgmtd, routing protocol sockets|несогласованный маршрут, redistribution/route-map loop|read-only. Использовать отдельную таблицу и импорт/экспорт фильтры только через проверенный adapter; default route не передавать без preview|
|VPN / overlay|strongSwan, OpenVPN, wg, Tailscale, ZeroTier|создание интерфейсов, маршрутов, DNS и firewall marks|не импортировать secrets и не перезапускать. Сначала показать routes, policy, endpoints и независимый admin path|
|Suricata IPS|NFQUEUE rules, service mode, bypass settings|неверный fail-open, переполнение очереди или конкурирующий ruleset|только обнаружение до отдельного inline threat review и проверки поведения при падении/заполнении очереди|
|Keepalived / VRRP|VRRP sockets, VIPs, notify hooks|два владельца VIP или script меняет firewall/routes|read-only; HA adapter требует fencing, quorum и независимой проверки peer ownership|
|Reverse proxy (nginx, Apache, HAProxy, Caddy и др.)|listener, vhost, backend path, unit|порт/сертификат/ACL может быть переписан или конфликтовать|не занимает 80/443. Управление LSG только после настройки владельцем proxy и верификации доверенных proxy addresses|
|SSH / PAM / login manager|units, port, config files, auth modules|потеря локального/удалённого доступа|не изменять. Никогда не использовать SSH reload как транзакционный workaround|

## Условия совместимости

Состояние `совместимо` присваивается только проверенной связке версий, конфигурации и ядра, где источник не удаляет и не меняет LSG scope; hooks, route priorities, ports и administration path измерены до/после reload/reboot; результаты проверены в обеих семьях адресов, если применимо. Всё остальное отображается как `read-only`, `conflict` или `unknown`.

Даже при совместимых версиях невозможно одновременно принимать две независимые системы как владельцев одного файла, default route, hook policy или управляемого интерфейса. UI должен показывать конкретную причину блокировки, а не предлагать пользователю массово выключить найденный сервис.
