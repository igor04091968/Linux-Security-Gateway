#!/bin/sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"

if [ "$(id -u)" -eq 0 ]; then
    echo "Runtime read-only test runs without root." >&2
    exit 1
fi
for binary in target/release/lsg-agent target/release/lsg-api target/release/lsgctl; do
    if [ ! -x "$binary" ]; then
        echo "Сначала выполните scripts/ci.sh (нет $binary)." >&2
        exit 1
    fi
done
if [ ! -f crates/lsg-web/dist/index.html ]; then
    echo "Сначала соберите Leptos/WASM через scripts/ci.sh." >&2
    exit 1
fi

TEMP_DIR="$ROOT/.lab/task0031-runtime-$$"
mkdir -m 700 -p "$TEMP_DIR/run"
chmod 700 "$TEMP_DIR" "$TEMP_DIR/run"
AGENT_PID=
API_PID=
PASSWORD="Task0031-runtime-$$-synthetic"
cleanup() {
    if [ -n "$API_PID" ]; then kill "$API_PID" 2>/dev/null || true; wait "$API_PID" 2>/dev/null || true; fi
    if [ -n "$AGENT_PID" ]; then kill "$AGENT_PID" 2>/dev/null || true; wait "$AGENT_PID" 2>/dev/null || true; fi
    rm -rf "$TEMP_DIR"
}
trap cleanup EXIT
trap 'exit 130' HUP INT TERM

printf '%s\n' "$PASSWORD" | env LSG_DATABASE_URL="sqlite://$TEMP_DIR/lsg.sqlite3" \
    target/release/lsgctl admin init task0031-runtime --password-stdin >"$TEMP_DIR/bootstrap.log" 2>&1 \
    || { echo "Локальная тестовая база не инициализирована." >&2; exit 1; }

target/release/lsg-agent --listen "$TEMP_DIR/run/agent.sock" --readonly-interface-discovery >"$TEMP_DIR/agent.log" 2>&1 &
AGENT_PID=$!
attempt=0
while [ ! -S "$TEMP_DIR/run/agent.sock" ] && [ "$attempt" -lt 50 ]; do
    kill -0 "$AGENT_PID" 2>/dev/null || { echo "Локальный agent не запустился." >&2; exit 1; }
    attempt=$((attempt + 1))
    sleep 0.1
done
if [ ! -S "$TEMP_DIR/run/agent.sock" ]; then echo "Локальный agent не создал socket." >&2; exit 1; fi

env LSG_DEV_PORT=0 LSG_WEB_DIR="$ROOT/crates/lsg-web/dist" \
    LSG_DATABASE_URL="sqlite://$TEMP_DIR/lsg.sqlite3" \
    LSG_LOCAL_DISCOVERY=1 LSG_IPC_SOCKET="$TEMP_DIR/run/agent.sock" \
    target/release/lsg-api >"$TEMP_DIR/api.log" 2>&1 &
API_PID=$!
attempt=0
URL=
while [ "$attempt" -lt 50 ]; do
    URL=$(sed -n 's/^LSG_URL=//p' "$TEMP_DIR/api.log" | head -n 1)
    if [ -n "$URL" ] && curl --noproxy '*' --fail --silent --show-error --max-time 2 "$URL/healthz" >/dev/null 2>&1; then break; fi
    kill -0 "$API_PID" 2>/dev/null || { echo "Локальный API не запустился." >&2; exit 1; }
    attempt=$((attempt + 1))
    sleep 0.1
done
if [ -z "$URL" ]; then echo "Локальный API не стал готов." >&2; exit 1; fi

unauthenticated=$(curl --noproxy '*' --silent --output /dev/null --write-out '%{http_code}' "$URL/api/v1/network/interfaces")
if [ "$unauthenticated" != 401 ]; then echo "Discovery API не потребовал аутентификацию." >&2; exit 1; fi
printf '{"username":"task0031-runtime","password":"%s"}' "$PASSWORD" >"$TEMP_DIR/login.json"
login_status=$(curl --noproxy '*' --silent --output /dev/null --write-out '%{http_code}' \
    --cookie-jar "$TEMP_DIR/cookies" -H "Origin: $URL" -H 'Content-Type: application/json' \
    --data-binary "@$TEMP_DIR/login.json" "$URL/api/v1/auth/login")
if [ "$login_status" != 200 ]; then echo "Локальная тестовая авторизация не прошла." >&2; exit 1; fi

curl --noproxy '*' --fail --silent --show-error --max-time 8 \
    --cookie "$TEMP_DIR/cookies" "$URL/api/v1/network/interfaces" >"$TEMP_DIR/snapshot.json"
python3 - "$TEMP_DIR/snapshot.json" <<'PY'
import json, sys
with open(sys.argv[1], encoding="utf-8") as stream:
    result = json.load(stream)
snapshot = result.get("snapshot", {})
checks = {
    "response_kind": result.get("kind") == "interfaces",
    "source": snapshot.get("source") == "netlink_route",
    "snapshot_state": snapshot.get("state") in {"complete", "partial"},
    "utc_timestamp": snapshot.get("timestamp_utc", "").endswith("Z"),
    "interface_list_shape": isinstance(result.get("interfaces"), list),
}
failed = [name for name, passed in checks.items() if not passed]
if failed:
    print("LOCAL_DISCOVERY=FAIL checks=" + ",".join(failed), file=sys.stderr)
    sys.exit(1)
status = "PASS" if snapshot["state"] == "complete" else "PARTIAL"
namespace_state = "present" if snapshot.get("namespace") is not None else "unavailable"
reason = snapshot.get("error", {}).get("code", "none")
print(f"LOCAL_DISCOVERY={status} state={snapshot['state']} source=netlink_route interface_count={len(result['interfaces'])} namespace_identity={namespace_state} reason={reason} sensitive_values=redacted")
PY
