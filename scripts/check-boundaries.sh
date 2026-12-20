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
   ! rg -q 'RouteNetlinkMessage::GetAddress\(' crates/lsg-agent/src/raw_route.rs; then
    echo "Discovery должен использовать только RTM_GETLINK и RTM_GETADDR" >&2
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

echo "Проверка границ: interface agent выполняет только RTM_GETLINK/RTM_GETADDR; API/WASM не имеют Netlink доступа."
