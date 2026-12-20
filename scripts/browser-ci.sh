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
chmod 700 "$TEMP_DIR"
normal_pid=
demo_pid=
tls_pid=
routing_pid=
agent_pid=
TEST_PASSWORD="TASK002-browser-$$-password"
cleanup() {
    if [ -n "$normal_pid" ]; then
        kill "$normal_pid" 2>/dev/null || true
        wait "$normal_pid" 2>/dev/null || true
    fi
    if [ -n "$demo_pid" ]; then
        kill "$demo_pid" 2>/dev/null || true
        wait "$demo_pid" 2>/dev/null || true
    fi
    if [ -n "$tls_pid" ]; then
        kill "$tls_pid" 2>/dev/null || true
        wait "$tls_pid" 2>/dev/null || true
    fi
    if [ -n "$routing_pid" ]; then
        kill "$routing_pid" 2>/dev/null || true
        wait "$routing_pid" 2>/dev/null || true
    fi
    if [ -n "$agent_pid" ]; then
        kill "$agent_pid" 2>/dev/null || true
        wait "$agent_pid" 2>/dev/null || true
    fi
    rm -rf "$TEMP_DIR"
}
trap cleanup EXIT
trap 'exit 130' HUP INT TERM

start_server() {
    mode=$1
    log="$TEMP_DIR/$mode.log"
    database_url="sqlite://$TEMP_DIR/$mode.sqlite3"
    if ! printf '%s\n' "$TEST_PASSWORD" | env LSG_DATABASE_URL="$database_url" target/release/lsgctl admin init taskowner --password-stdin >"$TEMP_DIR/$mode-bootstrap.log" 2>&1; then
        cat "$TEMP_DIR/$mode-bootstrap.log" >&2
        return 1
    fi
    if [ "$mode" = demo ]; then
        env LSG_DEMO=1 LSG_DEV_PORT=0 LSG_WEB_DIR="$ROOT/crates/lsg-web/dist" LSG_DATABASE_URL="$database_url" target/release/lsg-api >"$log" 2>&1 &
        demo_pid=$!
        pid=$demo_pid
    else
        env -u LSG_DEMO LSG_DEV_PORT=0 LSG_WEB_DIR="$ROOT/crates/lsg-web/dist" LSG_DATABASE_URL="$database_url" target/release/lsg-api >"$log" 2>&1 &
        normal_pid=$!
        pid=$normal_pid
    fi
    attempt=0
    url=
    while [ "$attempt" -lt 50 ]; do
        url=$(sed -n 's/^LSG_URL=//p' "$log" | head -n 1)
        if [ -n "$url" ]; then
            if curl --noproxy '*' --fail --silent --show-error --max-time 2 "$url/healthz" >/dev/null; then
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

export LSG_BROWSER_TEST_USERNAME=taskowner
export LSG_BROWSER_TEST_PASSWORD="$TEST_PASSWORD"
start_server normal
auto_normal_url=$(cat "$TEMP_DIR/normal.url")
start_server demo
auto_demo_url=$(cat "$TEMP_DIR/demo.url")

target/release/lsgctl tls generate --cert "$TEMP_DIR/test.crt" --key "$TEMP_DIR/test.key" --host 127.0.0.1 >"$TEMP_DIR/tls-generate.log" 2>&1
target/release/lsgctl tls generate --cert "$TEMP_DIR/other.crt" --key "$TEMP_DIR/other.key" --host 127.0.0.1 >"$TEMP_DIR/other-tls-generate.log" 2>&1
if env LSG_DEV_PORT=0 LSG_WEB_DIR="$ROOT/crates/lsg-web/dist" \
    LSG_DATABASE_URL="sqlite://$TEMP_DIR/normal.sqlite3" \
    LSG_TLS_CERT="$TEMP_DIR/test.crt" LSG_TLS_KEY="$TEMP_DIR/other.key" \
    target/release/lsg-api >"$TEMP_DIR/tls-invalid.log" 2>&1; then
    echo "LSG unexpectedly accepted a certificate and a different private key." >&2
    exit 1
fi
env -u LSG_DEMO LSG_DEV_PORT=0 LSG_WEB_DIR="$ROOT/crates/lsg-web/dist" \
    LSG_DATABASE_URL="sqlite://$TEMP_DIR/normal.sqlite3" \
    LSG_TLS_CERT="$TEMP_DIR/test.crt" LSG_TLS_KEY="$TEMP_DIR/test.key" \
    target/release/lsg-api >"$TEMP_DIR/tls.log" 2>&1 &
tls_pid=$!
attempt=0
auto_tls_url=
while [ "$attempt" -lt 50 ]; do
    auto_tls_url=$(sed -n 's/^LSG_URL=//p' "$TEMP_DIR/tls.log" | head -n 1)
if [ -n "$auto_tls_url" ] && curl --noproxy '*' --insecure --fail --silent --show-error --max-time 2 "$auto_tls_url/healthz" >/dev/null; then
        break
    fi
    if ! kill -0 "$tls_pid" 2>/dev/null; then
        cat "$TEMP_DIR/tls.log" >&2
        exit 1
    fi
    attempt=$((attempt + 1))
    sleep 0.1
done
if [ -z "$auto_tls_url" ]; then
    echo "LSG HTTPS test server did not become ready." >&2
    cat "$TEMP_DIR/tls.log" >&2
    exit 1
fi

target/release/lsg-agent --listen "$TEMP_DIR/agent.sock" --readonly-routing-discovery --readonly-netfilter-discovery --readonly-conntrack-discovery >"$TEMP_DIR/agent.log" 2>&1 &
agent_pid=$!
attempt=0
while [ ! -S "$TEMP_DIR/agent.sock" ] && [ "$attempt" -lt 50 ]; do
    kill -0 "$agent_pid" 2>/dev/null || { cat "$TEMP_DIR/agent.log" >&2; exit 1; }
    attempt=$((attempt + 1))
    sleep 0.1
done
if [ ! -S "$TEMP_DIR/agent.sock" ]; then
    echo "Routing read-only agent did not create its private socket." >&2
    exit 1
fi
ROUTING_DATABASE_URL="sqlite://$TEMP_DIR/routing.sqlite3"
if ! printf '%s\n' "$TEST_PASSWORD" | env LSG_DATABASE_URL="$ROUTING_DATABASE_URL" target/release/lsgctl admin init taskowner --password-stdin >"$TEMP_DIR/routing-bootstrap.log" 2>&1; then
    cat "$TEMP_DIR/routing-bootstrap.log" >&2
    exit 1
fi
env -u LSG_DEMO LSG_DEV_PORT=0 LSG_WEB_DIR="$ROOT/crates/lsg-web/dist" \
    LSG_DATABASE_URL="$ROUTING_DATABASE_URL" \
    LSG_LOCAL_ROUTING_DISCOVERY=1 LSG_LOCAL_NETFILTER_DISCOVERY=1 LSG_LOCAL_CONNTRACK_DISCOVERY=1 LSG_IPC_SOCKET="$TEMP_DIR/agent.sock" \
    target/release/lsg-api >"$TEMP_DIR/routing.log" 2>&1 &
routing_pid=$!
attempt=0
auto_routing_url=
while [ "$attempt" -lt 50 ]; do
    auto_routing_url=$(sed -n 's/^LSG_URL=//p' "$TEMP_DIR/routing.log" | head -n 1)
    if [ -n "$auto_routing_url" ] && curl --noproxy '*' --fail --silent --show-error --max-time 2 "$auto_routing_url/healthz" >/dev/null; then
        break
    fi
    kill -0 "$routing_pid" 2>/dev/null || { cat "$TEMP_DIR/routing.log" >&2; exit 1; }
    attempt=$((attempt + 1))
    sleep 0.1
done
if [ -z "$auto_routing_url" ]; then
    echo "Local read-only routing server did not become ready." >&2
    cat "$TEMP_DIR/routing.log" >&2
    exit 1
fi

env -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY -u http_proxy -u https_proxy -u all_proxy \
    CI=true LSG_URL_NORMAL="$auto_normal_url" LSG_URL_DEMO="$auto_demo_url" LSG_URL_TLS="$auto_tls_url" LSG_URL_ROUTING="$auto_routing_url" \
    npm --prefix browser-tests test
