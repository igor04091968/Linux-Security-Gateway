#!/bin/sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"

if rg -n 'CAP_NET_ADMIN|NETLINK_NETFILTER|NETLINK_ROUTE|Command::new|std::process::Command|flush ruleset|nft[[:space:]]+-f|iptables|/proc/net' crates/lsg-api crates/lsg-web crates/lsg-agent/src crates/lsgctl; then
    echo "Найдена запрещённая привилегированная/CLI граница" >&2
    exit 1
fi

if rg -n 'lsg-netfilter|netlink-packet|netlink-sys|rtnetlink' crates/lsg-api/Cargo.toml crates/lsg-web/Cargo.toml crates/lsg-agent/Cargo.toml; then
    echo "Привилегированный Netlink codec попал в API/UI/agent scaffold" >&2
    exit 1
fi

echo "Проверка границ: API, WASM UI и agent scaffold не выполняют привилегированные операции."
