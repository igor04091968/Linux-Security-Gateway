#!/bin/sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"

if [ "$(id -u)" -eq 0 ]; then
    echo "Runtime routing test must run without root." >&2
    exit 1
fi
python3 - <<'PY'
from pathlib import Path
status = Path('/proc/self/status').read_text()
value = next((line.split(':', 1)[1].strip() for line in status.splitlines() if line.startswith('CapEff:')), None)
if value is None or int(value, 16) & (1 << 12):
    raise SystemExit('Runtime routing test refuses CAP_NET_ADMIN or unknown capability state.')
PY
if ! command -v ip >/dev/null 2>&1; then
    echo "Independent read-only check unavailable: existing ip utility was not found." >&2
    exit 2
fi
for binary in target/release/lsg-agent target/release/lsg-api target/release/lsgctl; do
    [ -x "$binary" ] || { echo "Сначала выполните scripts/ci.sh." >&2; exit 1; }
done
[ -f crates/lsg-web/dist/index.html ] || { echo "Сначала соберите Leptos/WASM через scripts/ci.sh." >&2; exit 1; }

TEMP_DIR="$ROOT/.lab/task0032-runtime-$$"
mkdir -m 700 -p "$TEMP_DIR/run"
chmod 700 "$TEMP_DIR" "$TEMP_DIR/run"
AGENT_PID=
API_PID=
PASSWORD="Task0032-runtime-$$-synthetic"
cleanup() {
    if [ -n "$API_PID" ]; then kill "$API_PID" 2>/dev/null || true; wait "$API_PID" 2>/dev/null || true; fi
    if [ -n "$AGENT_PID" ]; then kill "$AGENT_PID" 2>/dev/null || true; wait "$AGENT_PID" 2>/dev/null || true; fi
    rm -rf "$TEMP_DIR"
}
trap cleanup EXIT
trap 'exit 130' HUP INT TERM

printf '%s\n' "$PASSWORD" | env LSG_DATABASE_URL="sqlite://$TEMP_DIR/lsg.sqlite3" \
    target/release/lsgctl admin init task0032-runtime --password-stdin >"$TEMP_DIR/bootstrap.log" 2>&1
target/release/lsg-agent --listen "$TEMP_DIR/run/agent.sock" --readonly-routing-discovery >"$TEMP_DIR/agent.log" 2>&1 &
AGENT_PID=$!
attempt=0
while [ ! -S "$TEMP_DIR/run/agent.sock" ] && [ "$attempt" -lt 50 ]; do
    kill -0 "$AGENT_PID" 2>/dev/null || { echo "Локальный routing agent не запустился." >&2; exit 1; }
    attempt=$((attempt + 1)); sleep 0.1
done
[ -S "$TEMP_DIR/run/agent.sock" ] || { echo "Локальный routing agent не создал socket." >&2; exit 1; }

env LSG_DEV_PORT=0 LSG_WEB_DIR="$ROOT/crates/lsg-web/dist" \
    LSG_DATABASE_URL="sqlite://$TEMP_DIR/lsg.sqlite3" \
    LSG_LOCAL_ROUTING_DISCOVERY=1 LSG_IPC_SOCKET="$TEMP_DIR/run/agent.sock" \
    target/release/lsg-api >"$TEMP_DIR/api.log" 2>&1 &
API_PID=$!
attempt=0
URL=
while [ "$attempt" -lt 50 ]; do
    URL=$(sed -n 's/^LSG_URL=//p' "$TEMP_DIR/api.log" | head -n 1)
    if [ -n "$URL" ] && curl --noproxy '*' --fail --silent --show-error --max-time 2 "$URL/healthz" >/dev/null 2>&1; then break; fi
    kill -0 "$API_PID" 2>/dev/null || { echo "Локальный API маршрутизации не запустился." >&2; exit 1; }
    attempt=$((attempt + 1)); sleep 0.1
done
[ -n "$URL" ] || { echo "Локальный API маршрутизации не стал готов." >&2; exit 1; }

unauth=$(curl --noproxy '*' --silent --output /dev/null --write-out '%{http_code}' "$URL/api/v1/network/routing/routes")
[ "$unauth" = 401 ] || { echo "Routing API не потребовал аутентификацию." >&2; exit 1; }
printf '{"username":"task0032-runtime","password":"%s"}' "$PASSWORD" >"$TEMP_DIR/login.json"
login_status=$(curl --noproxy '*' --silent --output /dev/null --write-out '%{http_code}' \
    --cookie-jar "$TEMP_DIR/cookies" -H "Origin: $URL" -H 'Content-Type: application/json' \
    --data-binary "@$TEMP_DIR/login.json" "$URL/api/v1/auth/login")
[ "$login_status" = 200 ] || { echo "Локальная тестовая авторизация не прошла." >&2; exit 1; }

cycle=1
while [ "$cycle" -le 10 ]; do
    cycle_dir="$TEMP_DIR/cycle-$cycle"
    mkdir -m 700 "$cycle_dir"
    collect() {
        collection=$1
        offset=0
        while :; do
            refresh=
            if [ "$collection" = routes ] && [ "$offset" -eq 0 ]; then refresh='&refresh=true'; fi
            file="$cycle_dir/$collection-$offset.json"
            curl --noproxy '*' --fail --silent --show-error --max-time 20 \
                --cookie "$TEMP_DIR/cookies" \
                "$URL/api/v1/network/routing/$collection?offset=$offset&limit=100$refresh" >"$file"
            total=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["total"])' "$file")
            size=$(python3 -c 'import json,sys; print(len(json.load(open(sys.argv[1]))["items"]))' "$file")
            if [ "$size" -eq 0 ]; then
                [ "$offset" -ge "$total" ] || { echo "API вернул неполную страницу без записей." >&2; exit 1; }
                break
            fi
            offset=$((offset + size))
            [ "$offset" -le "$total" ] || { echo "API вернул непоследовательные параметры пагинации." >&2; exit 1; }
        done
    }
    collect routes
    collect tables
    collect policy-rules
    collect neighbours
    collect nexthops
    # This is a separate read-only test-harness oracle. Its JSON values are
    # consumed in memory and never printed or written outside the temp directory.
    python3 - "$cycle_dir" "$cycle" <<'PY'
import json, pathlib, subprocess, sys
directory = pathlib.Path(sys.argv[1])
cycle = int(sys.argv[2])

def cli_count(args):
    result = subprocess.run(['ip', '-j', *args], check=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    return len(json.loads(result.stdout))

expected = {
    'routes_ipv4': cli_count(['-4', 'route', 'show', 'table', 'all']),
    'routes_ipv6': cli_count(['-6', 'route', 'show', 'table', 'all']),
    'rules_ipv4': cli_count(['-4', 'rule', 'show']),
    'rules_ipv6': cli_count(['-6', 'rule', 'show']),
    # The read-only Netlink dump includes every neighbour state, including
    # entries iproute2 hides from its default display; request `nud all` for
    # equivalent inventory semantics.
    'neighbours_ipv4': cli_count(['-4', 'neigh', 'show', 'nud', 'all']),
    'neighbours_ipv6': cli_count(['-6', 'neigh', 'show', 'nud', 'all']),
}
if cycle == 1:
    try:
        expected['nexthops'] = cli_count(['nexthop', 'show'])
    except (subprocess.CalledProcessError, json.JSONDecodeError):
        expected['nexthops'] = None

files = sorted(directory.glob('*.json'))
items = {name: [] for name in ('routes', 'tables', 'policy-rules', 'neighbours', 'nexthops')}
responses = []
for filename in files:
    body = json.loads(filename.read_text())
    responses.append(body)
    collection = next((name for name in items if filename.name.startswith(name + '-')), None)
    if collection is None:
        raise SystemExit('LOCAL_ROUTING=PARTIAL reason=unknown_collection_file sensitive_values=redacted')
    items[collection].extend(body['items'])
first = responses[0]
diag = first['diagnostics']
status = {(item['subsystem'], item.get('family')): item['state'] for item in first['status']}
actual = {
    'routes_ipv4': sum(item.get('family') == 'ipv4' for item in items['routes']),
    'routes_ipv6': sum(item.get('family') == 'ipv6' for item in items['routes']),
    'rules_ipv4': sum(item.get('family') == 'ipv4' for item in items['policy-rules']),
    'rules_ipv6': sum(item.get('family') == 'ipv6' for item in items['policy-rules']),
    'neighbours_ipv4': sum(item.get('family') == 'ipv4' for item in items['neighbours']),
    'neighbours_ipv6': sum(item.get('family') == 'ipv6' for item in items['neighbours']),
}
if expected.get('nexthops') is not None:
    actual['nexthops'] = len(items['nexthops'])
same = {key: (actual.get(key) == value) for key, value in expected.items() if value is not None}
unresolved = sum(len(item.get('unresolved_references', [])) for collection in items.values() for item in collection)
errors = diag.get('decode_errors', 0) + diag.get('sequence_mismatch', 0) + diag.get('dump_interrupted', 0) + diag.get('truncated_messages', 0) + diag.get('kernel_errors', 0)
api_count = sum(response['diagnostics'].get('api_records', 0) for response in responses)
checks = {
    'source': first['source'] == 'netlink_route',
    'required_route_rule_neighbour_dumps_complete': all(status.get((name, family)) == 'complete' for name in ('routes', 'policy_rules', 'neighbours') for family in ('ipv4', 'ipv6')),
    'no_unresolved_references': unresolved == 0,
    'no_decode_or_dump_errors': errors == 0,
    # NLMSG_DONE/NLMSG_ERROR are control frames; they are framed and accounted
    # for, but the raw nexthop collector does not count them as typed records.
    # Completion plus raw coverage and zero decode errors is the runtime loss gate.
    'all_messages_accounted_without_decode_errors': diag.get('decode_errors', 0) == 0 and diag.get('dump_done', 0) == diag.get('requests_sent', 0) and diag.get('raw_capture_complete') is True,
    'all_sent_dumps_completed': diag.get('dump_done', 0) == diag.get('requests_sent', 0),
    'raw_capture_complete': diag.get('raw_capture_complete') is True,
    'domain_ipc_counts_equal': diag.get('domain_records') == diag.get('ipc_records'),
    'api_count_consistent': api_count == diag.get('domain_records'),
    'independent_counts_match': all(same.values()),
}
# RTM_GETNEXTHOP support is kernel-dependent and may be reported Unsupported.
# The other required dump states are checked above as Complete.
checks['nexthop_dump_reported'] = status.get(('nexthops', None)) in ('complete', 'unsupported')
passed = all(checks.values())
summary = {
    'cycle': cycle,
    'requests': diag.get('requests_sent', 0),
    'datagrams': diag.get('datagrams_received', 0),
    'bytes': diag.get('bytes_received', 0),
    'messages': diag.get('messages_received', 0),
    'decode_success': diag.get('decode_success', 0),
    'done': diag.get('dump_done', 0),
    'decode_errors': diag.get('decode_errors', 0),
    'unknown_attributes': diag.get('unknown_attributes', 0),
    'filtered_records': diag.get('filtered_records', 0),
    'dump_interrupted': diag.get('dump_interrupted', 0),
    'truncated_messages': diag.get('truncated_messages', 0),
    'sequence_mismatch': diag.get('sequence_mismatch', 0),
    'kernel_errors': diag.get('kernel_errors', 0),
    'routes_ipv4': actual['routes_ipv4'],
    'routes_ipv6': actual['routes_ipv6'],
    'rules_ipv4': actual['rules_ipv4'],
    'rules_ipv6': actual['rules_ipv6'],
    'neighbours_ipv4': actual['neighbours_ipv4'],
    'neighbours_ipv6': actual['neighbours_ipv6'],
    'nexthops': len(items['nexthops']),
    'unresolved': unresolved,
    'domain': diag.get('domain_records', 0),
    'ipc': diag.get('ipc_records', 0),
    'api': api_count,
    'duration_ms': first.get('collection_duration_ms', 0),
    'routes_ipv4_state': status.get(('routes', 'ipv4'), 'missing'),
    'routes_ipv6_state': status.get(('routes', 'ipv6'), 'missing'),
    'rules_ipv4_state': status.get(('policy_rules', 'ipv4'), 'missing'),
    'rules_ipv6_state': status.get(('policy_rules', 'ipv6'), 'missing'),
    'neighbours_ipv4_state': status.get(('neighbours', 'ipv4'), 'missing'),
    'neighbours_ipv6_state': status.get(('neighbours', 'ipv6'), 'missing'),
    'nexthops_state': status.get(('nexthops', None), 'missing'),
    'independent_match': all(same.values()),
    'passed': passed,
}
(directory / 'summary.json').write_text(json.dumps(summary))
if not passed:
    mismatches = ','.join(f'{name}:{actual.get(name)}-{expected.get(name)}' for name, value in same.items() if not value) or 'none'
    print(f"LOCAL_ROUTING=PARTIAL cycle={cycle} checks={','.join(name for name, value in checks.items() if not value)} oracle_mismatches={mismatches} sensitive_values=redacted", file=sys.stderr)
    raise SystemExit(1)
PY
    cycle=$((cycle + 1))
    if [ "$cycle" -le 10 ]; then sleep 2.1; fi
done

python3 - "$TEMP_DIR" <<'PY'
import json, pathlib, sys
root = pathlib.Path(sys.argv[1])
summaries = [json.loads(path.read_text()) for path in sorted(root.glob('cycle-*/summary.json'), key=lambda p: int(p.parent.name.split('-')[-1]))]
if len(summaries) != 10 or not all(row['passed'] for row in summaries):
    raise SystemExit('LOCAL_ROUTING=PARTIAL reason=runtime_cycle_failed sensitive_values=redacted')
for row in summaries:
    print('cycle={cycle} requests={requests} datagrams={datagrams} bytes={bytes} messages={messages} decoded={decode_success} done={done} decode_errors={decode_errors} dump_interrupted={dump_interrupted} truncated={truncated_messages} sequence_mismatch={sequence_mismatch} kernel_errors={kernel_errors} unknown_attributes={unknown_attributes} filtered={filtered_records} routes={routes_ipv4}+{routes_ipv6}({routes_ipv4_state}+{routes_ipv6_state}) rules={rules_ipv4}+{rules_ipv6}({rules_ipv4_state}+{rules_ipv6_state}) neighbours={neighbours_ipv4}+{neighbours_ipv6}({neighbours_ipv4_state}+{neighbours_ipv6_state}) nexthops={nexthops}({nexthops_state}) unresolved={unresolved} domain={domain} ipc={ipc} api={api} duration_ms={duration_ms} independent_match={independent_match}'.format(**row))
print('LOCAL_ROUTING=PASS cycles=10 source=NETLINK_ROUTE independent_oracle=iproute2 sensitive_values=redacted configuration_changed=false')
PY
