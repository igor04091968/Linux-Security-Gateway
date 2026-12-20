#!/bin/sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"

cargo +1.95.0 fmt --all -- --check
cargo +1.95.0 clippy --locked --workspace --exclude lsg-web -- -D warnings
cargo +1.95.0 clippy --locked -p lsg-web --target wasm32-unknown-unknown -- -D warnings
cargo +1.95.0 test --locked --workspace --exclude lsg-web
cargo +1.95.0 build --locked --release -p lsg-api -p lsg-agent -p lsg-netfilter -p lsgctl
target/release/lsg-agent --self-test
target/release/lsgctl version
(cd crates/lsg-web && env -u NO_COLOR -u TRUNK_NO_COLOR trunk build --release)
python3 scripts/finalize-web.py
cargo +1.95.0 tree --locked -d
cargo +1.95.0 tree --locked -i paste
if cargo audit --version >/dev/null 2>&1; then
    cargo audit
else
    echo "CARGO_AUDIT=NOT_AVAILABLE"
fi
cargo +1.95.0 tree --locked -p lsg-web --target wasm32-unknown-unknown > /tmp/lsg-web-dependency-tree.txt
if rg -n 'netlink-packet|rtnetlink|netlink-sys|nftables-rs|rustables|nftnl' /tmp/lsg-web-dependency-tree.txt; then
    echo "WASM frontend содержит Linux Netlink dependency" >&2
    exit 1
fi
scripts/check-boundaries.sh
scripts/package-release.sh --no-build
scripts/browser-ci.sh
