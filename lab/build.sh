#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
cargo build --locked -p gateway
cargo build --locked -p gateway-ui --target wasm32-unknown-unknown
bindgen="${BINDGEN:-$HOME/.cache/trunk/wasm-bindgen-0.2.130/wasm-bindgen}"
test -x "$bindgen" || bindgen=wasm-bindgen
mkdir -p target/static
"$bindgen" --target web --out-name ui --out-dir target/static target/wasm32-unknown-unknown/debug/gateway-ui.wasm
cp ui/{index.html,boot.js,app.css,gateway.svg} target/static/
