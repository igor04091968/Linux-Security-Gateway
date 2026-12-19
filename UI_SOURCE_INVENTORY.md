# WebConfigurator и интерфейс Leptos

[Дерево исходников](https://github.com/pfsense/pfsense/tree/9363ac5b8651a1c7a333180425ce7719070f95f9/src/usr/local/www) · статический анализ. Полный реестр содержит 215 source routes и 85 отдельных пунктов Menu Guide; см. [матрицу страниц, компонентов и меню](PFSENSE_UI_PAGE_MATRIX.md). Functional ID и функциональные acceptance criteria находятся в [инвентаризации](PFSENSE_FEATURE_INVENTORY.md).

|Узел|Наблюдение|Решение|
|---|---|---|
|head.inc, foot.inc, guiconfig.inc|Выбор темы, подключение vendor, расширяемое меню из XML и конфигурации, контекст страницы|Shell с верхним меню System, Interfaces, Firewall, Services, VPN, Status, Diagnostics, Help. Порядок сохранить, видимость выводить из разрешений и возможностей агента|
|index.php, widgets/widgets|Настраиваемая панель|Карточки с паузой обновлений, клавиатурным перемещением и персональной сеткой|
|firewall_rules.php, строки 150–339|Применение через filter_configure, запись перестановок и удаления через write_config, отдельное уведомление Apply, вкладки|Таблица с вкладками Floating, группы, интерфейсы. Сохранение черновика, сравнение, Apply, проверка и подтверждение с таймером|
|firewall_rules_edit.php с 1422, classes/Form|Секции и типизированные поля|Fieldset, label, подсказки, ошибки у полей и сводка с переходом. Общие редакторы адреса, порта, сети и исключений|
|wizards, pkg_edit.php, ../pkg/miniupnpd.xml|Мастера и формы расширений|Пошаговая схема с предпросмотром. Без исполнения чужой разметки|
|js, vendor, css|Bootstrap 3.4.1, jQuery 3.7.1, Font Awesome Free 6.5.1, D3, nvd3, sortable, treegrid|Собственные CSS и Leptos/WASM, локальные ресурсы, графики с таблицей данных, без старого JS|
|src/etc/inc/config.lib.inc:553, filter.inc:798 и 894|Сохранение и настройка фильтра находятся вне формы|Отображать раздельно желаемую, действующую и подтверждённую ревизии|

## Полный перечень сгруппированных ресурсов

**widgets/widgets** — captive_portal_status.widget.php, carp_status.widget.php, disks.widget.php, dyn_dns_status.widget.php, gateways.widget.php, gmirror_status.widget.php, installed_packages.widget.php, interface_statistics.widget.php, interfaces.widget.php, ipsec.widget.php, log.widget.php, netgate_services_and_support.widget.php, ntp_status.widget.php, openvpn.widget.php, picture.widget.php, rss.widget.php, services_status.widget.php, smart_status.widget.php, system_information.widget.php, thermal_sensors.widget.php, traffic_graphs.widget.php, wake_on_lan.widget.php.

**classes/Form** — Button.class.php, Checkbox.class.php, Element.class.php, Group.class.php, Input.class.php, IpAddress.class.php, ListItem.class.php, MultiCheckbox.class.php, MultiCheckboxGroup.class.php, Section.class.php, Select.class.php, SelectInputCombo.class.php, StaticText.class.php, Textarea.class.php.

**wizards** — openvpn_wizard.inc, openvpn_wizard.xml, setup_wizard.xml, traffic_shaper_wizard_dedicated.inc, traffic_shaper_wizard_dedicated.xml, traffic_shaper_wizard_multi_all.inc, traffic_shaper_wizard_multi_all.xml.

**css** — Compact-RED.css, login.css, logo.css, pfSense-BETA.css, pfSense-dark-BETA.css, pfSense-dark.css, pfSense.css.

**js** — pfSense.js, pfSenseHelpers.js, polyfills.js, traffic-graphs.js.

**vendor** — bootstrap, d3, d3pie, filebrowser, font-awesome, jquery, jquery-treegrid, jquery-ui, js-cookie, nvd3, sortable, tree, visibility.

## Navigation и компоненты WebConfigurator

Полная карта `System`, `Interfaces`, `Firewall`, `Services`, `VPN`, `Status`, `Diagnostics` включает 85 пунктов официального Menu Guide; отдельная route matrix содержит 215 source routes с version label. См. [PFSENSE_UI_PAGE_MATRIX.md](PFSENSE_UI_PAGE_MATRIX.md). Каждая страница в LSG получает Leptos view, role/capability gate, data source, error/empty/stale state и feature acceptance oracle. Routes, меню и package pages без backend не показываются как работающие функции.

## Визуальная приёмка

Сохранить компактные строки, порядок действий, горизонтальные вкладки, заголовок с путём, контрастные панели и индикатор несохранённых изменений. На узком экране меню сворачивается, заголовки таблиц остаются связаны с ячейками. Для перестановки доступны кнопки и ввод позиции. Статус передаётся текстом и знаком. Фокус после сохранения возвращается к объекту. При обрыве SSE показывать время последнего достоверного чтения. Недоступные действия скрывать или объяснять причину без кнопки запуска.

Для проверки нужны собственные снимки разрешённого лабораторного экземпляра CE в одних размерах и с одинаковыми данными. Сопоставлять структуру, плотность и сценарии по A09. Бренд, внешние программы и старые дефекты доступности исключены. Скриншоты в рамках исследования не получены.

