#!/bin/sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"

if [ "$(id -u)" -eq 0 ]; then
    echo "Браузерные тесты запускают LSG только от непривилегированного пользователя." >&2
    exit 1
fi
if [ ! -x target/release/lsg-api ]; then
    echo "Сначала соберите release бинарник: cargo +1.95.0 build --locked --release -p lsg-api" >&2
    exit 1
fi

npm ci --prefix browser-tests --ignore-scripts --no-audit --no-fund
browser-tests/node_modules/.bin/playwright install chromium

TEMP_DIR=$(mktemp -d)
normal_pid=
demo_pid=
cleanup() {
    if [ -n "$normal_pid" ]; then
        kill "$normal_pid" 2>/dev/null || true
        wait "$normal_pid" 2>/dev/null || true
    fi
    if [ -n "$demo_pid" ]; then
        kill "$demo_pid" 2>/dev/null || true
        wait "$demo_pid" 2>/dev/null || true
    fi
    rm -rf "$TEMP_DIR"
}
trap cleanup EXIT
trap 'exit 130' HUP INT TERM

start_server() {
    mode=$1
    log="$TEMP_DIR/$mode.log"
    if [ "$mode" = demo ]; then
        env LSG_DEMO=1 LSG_DEV_PORT=0 LSG_WEB_DIR="$ROOT/crates/lsg-web/dist" target/release/lsg-api >"$log" 2>&1 &
        demo_pid=$!
        pid=$demo_pid
    else
        env -u LSG_DEMO LSG_DEV_PORT=0 LSG_WEB_DIR="$ROOT/crates/lsg-web/dist" target/release/lsg-api >"$log" 2>&1 &
        normal_pid=$!
        pid=$normal_pid
    fi
    attempt=0
    url=
    while [ "$attempt" -lt 50 ]; do
        url=$(sed -n 's/^LSG_URL=//p' "$log" | head -n 1)
        if [ -n "$url" ]; then
            if curl --fail --silent --show-error --max-time 2 "$url/healthz" >/dev/null; then
                printf '%s\n' "$url" >"$TEMP_DIR/$mode.url"
                return 0
            fi
        fi
        if ! kill -0 "$pid" 2>/dev/null; then
            echo "LSG $mode server ended before readiness." >&2
            cat "$log" >&2
            return 1
        fi
        attempt=$((attempt + 1))
        sleep 0.1
    done
    echo "LSG $mode server did not become ready." >&2
    cat "$log" >&2
    return 1
}

start_server normal
auto_normal_url=$(cat "$TEMP_DIR/normal.url")
start_server demo
auto_demo_url=$(cat "$TEMP_DIR/demo.url")
LSG_URL_NORMAL="$auto_normal_url" LSG_URL_DEMO="$auto_demo_url" npm --prefix browser-tests test
