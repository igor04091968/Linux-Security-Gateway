# Синтетические NETLINK_ROUTE fixtures

Все примеры созданы вручную для offline-тестов. Они не сняты с хоста,
не содержат действительных адресов или MAC и не отправляются в ядро.
IPv4/IPv6 используют документационные диапазоны RFC 5737 и RFC 3849.

- interface-types.json проверяет классификацию Ethernet, loopback, VLAN,
  bridge, bond, veth, dummy, TUN/TAP, WireGuard, GRE, VXLAN, VRF и неизвестного
  типа. Связи и вложенные Netlink attributes строятся тестом в памяти.
- data-values.json фиксирует несколько IPv4/IPv6 адресов, scope/flags,
  неизвестные NLA и счётчики выше 2^32.
- failure-cases.json описывает fail-closed результат для interrupted,
  truncated и неполного dump, отказа доступа, агента и неизвестного ifindex.

Fixtures не являются live snapshot и не используются обычным режимом UI.

Тесты проверяют сохранение unknown NLA type flags, в том числе комбинации
`NLA_F_NESTED` и `NLA_F_NET_BYTEORDER` на адресном, VLAN и вложенном GRE
атрибутах. `encoded_hex` сохраняет header flags и значение; выравнивающий
padding нормализуется нулями после typed decode.
