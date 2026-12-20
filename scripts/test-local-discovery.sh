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

cycle=1
while [ "$cycle" -le 10 ]; do
    curl --noproxy '*' --fail --silent --show-error --max-time 8 \
        --cookie "$TEMP_DIR/cookies" "$URL/api/v1/network/interfaces" >"$TEMP_DIR/snapshot-$cycle.json"
    cycle=$((cycle + 1))
done
python3 - "$TEMP_DIR" <<'PY'
import glob, json, os, pathlib, sys
root = pathlib.Path(sys.argv[1])
snapshots = [json.loads(pathlib.Path(name).read_text(encoding="utf-8"))
             for name in sorted(glob.glob(str(root / "snapshot-*.json")),
                                key=lambda value: int(pathlib.Path(value).stem.split("-")[-1]))]
sysfs = {int(pathlib.Path(name).read_text().strip())
         for name in glob.glob("/sys/class/net/*/ifindex")}
results = []
for item in snapshots:
    snapshot = item.get("snapshot", {})
    interfaces = item.get("interfaces", [])
    diagnostics = snapshot.get("diagnostics", {})
    observed = {interface.get("ifindex") for interface in interfaces}
    address_count = sum(len(interface.get("addresses", [])) for interface in interfaces)
    expected_records = len(interfaces) + address_count + len(item.get("orphan_addresses", []))
    checks = {
        "kind": item.get("kind") == "interfaces",
        "source": snapshot.get("source") == "netlink_route",
        "complete": snapshot.get("state") == "complete",
        "nonempty": len(interfaces) > 0,
        "loopback": any(interface.get("kind") == "loopback" for interface in interfaces),
        "address_links_consistent": not item.get("orphan_addresses"),
        "raw_lossless": diagnostics.get("raw_capture_complete") is True,
        "dump_completion": diagnostics.get("dump_done") == 2,
        "requests": diagnostics.get("requests_sent") == 2,
        "domain_count": diagnostics.get("domain_records") == expected_records,
        "ipc_count": diagnostics.get("ipc_records") == expected_records,
        "api_count": diagnostics.get("api_records") == expected_records,
        "sysfs_ifindex_match": observed == sysfs,
    }
    results.append((checks, len(interfaces), diagnostics))
failed = [(i + 1, key) for i, (checks, _, _) in enumerate(results)
          for key, passed in checks.items() if not passed]
if failed:
    failures = ",".join(f"cycle{cycle}:{name}" for cycle, name in failed)
    print(f"LOCAL_DISCOVERY=PARTIAL cycles={len(snapshots)} failed_checks={failures} sensitive_values=redacted", file=sys.stderr)
    sys.exit(1)
counts = {count for _, count, _ in results}
if len(counts) != 1:
    print("LOCAL_DISCOVERY=PARTIAL reason=unstable_interface_count sensitive_values=redacted", file=sys.stderr)
    sys.exit(1)
diag = results[-1][2]
print("LOCAL_DISCOVERY=PASS cycles=10 source=NETLINK_ROUTE ", end="")
for key in ("requests_sent", "datagrams_received", "bytes_received", "messages_received",
            "newlink_received", "newaddr_received", "decode_success", "decode_errors",
            "unknown_attributes", "filtered_records", "domain_records", "ipc_records",
            "api_records", "orphan_address_records", "dump_done", "dump_interrupted",
            "truncated_messages", "sequence_mismatch", "kernel_errors", "raw_bytes_captured"):
    print(f"{key}={diag.get(key, 'missing')} ", end="")
print("raw_capture_complete=true sysfs_ifindex_match=true sensitive_values=redacted")
PY
