#!/bin/sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"

if rg -n 'CAP_NET_ADMIN|NETLINK_NETFILTER|Command::new|std::process::Command|flush ruleset|nft[[:space:]]+-f|iptables|/proc/net' crates/lsg-api crates/lsg-web crates/lsgctl crates/lsg-agent/src/main.rs; then
    echo "Найдена запрещённая привилегированная/CLI граница" >&2
    exit 1
fi

if rg -n 'lsg-netfilter|netlink-packet|netlink-sys|rtnetlink' crates/lsg-api/Cargo.toml crates/lsg-web/Cargo.toml; then
    echo "Netlink dependency попал в API или WASM frontend" >&2
    exit 1
fi

if rg -n '\.(set_link|add_link|del_link|add_address|del_address|add_route|del_route)\(' crates/lsg-agent/src/discovery.rs; then
    echo "В read-only discovery найдена операция записи" >&2
    exit 1
fi

if ! rg -q 'RouteNetlinkMessage::GetLink\(' crates/lsg-agent/src/raw_route.rs ||
   ! rg -q 'RouteNetlinkMessage::GetAddress\(' crates/lsg-agent/src/raw_route.rs ||
   ! rg -q 'RouteNetlinkMessage::GetRoute\(' crates/lsg-agent/src/raw_route.rs ||
   ! rg -q 'RouteNetlinkMessage::GetRule\(' crates/lsg-agent/src/raw_route.rs ||
   ! rg -q 'RouteNetlinkMessage::GetNeighbour\(' crates/lsg-agent/src/raw_route.rs ||
   ! rg -q 'RTM_GETNEXTHOP_TYPE: u16 = 106' crates/lsg-agent/src/raw_route.rs; then
    echo "Read-only discovery должен ограничиваться разрешёнными RTM_GET* dump запросами" >&2
    exit 1
fi

if rg -n 'netlink-packet-netfilter|NETLINK_NETFILTER|nftables-rs|rustables|nftnl' crates/lsg-agent/Cargo.toml crates/lsg-agent/src; then
    echo "В interface discovery найдена зависимость или операция Netfilter" >&2
    exit 1
fi

if cargo tree --locked -p lsg-agent --edges normal | rg -n '(^| )rtnetlink v|(^| )netlink-proto v'; then
    echo "Старый lossy rtnetlink/netlink-proto receive stack присутствует в production агенте" >&2
    exit 1
fi

echo "Проверка границ: agent отправляет только allowlisted NETLINK_ROUTE RTM_GET* dumps; API/WASM не имеют Netlink доступа."
