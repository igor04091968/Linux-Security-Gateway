# Синтетические Netlink fixtures

Все `.bin` созданы локально для тестов декодера, а не сняты с хоста, рабочего шлюза или live ruleset. Формат заголовка — little-endian Netlink как на тестовом x86_64; поля nftables NLA в примерах заданы по wire format ядра. Порт ID синтетический нулевой, sequence number задан фикстурой.

|Файл|Происхождение|Ожидаемый результат|
|---|---|---|
|`known_rule.bin`|Вручную сформированный `NFT_MSG_NEWRULE`, family inet, table `demo`, chain `input`, типизированное выражение `meta`, handle `4294967297`|Успешное декодирование, порядок `0`, исходные 96 байт совпадают побайтно, handle остаётся выше `u32`, объект read-only в этой версии|
|`unknown_expression.bin`|Синтетическое правило с именем выражения `x_lsg_demo` и opaque payload|Байты сохранены; typed projection сообщает неизвестное выражение; `opaque=true`, `editable=false`|
|`unknown_attribute.bin`|Синтетическое правило с неизвестным верхнеуровневым NLA kind 77|Байты сохранены; объект read-only, неизвестная семантика не интерпретируется|
|`truncated_message.bin`|Первые 93 байта известного кадра при заголовке с исходной длиной 96|`TruncatedMessage`; никакой пустой конфигурации и panic|

Кодировщик и fixtures сами по себе не заменяют corpus из kernels/distributions. Они проверяют только выбранные wire-format контракты декодера `netlink-packet-netfilter 0.4.0`.
