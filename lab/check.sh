#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
umask 077
bin="$PWD/target/debug/gateway"
run=$(mktemp -d "$PWD/target/check.XXXXXX")
cd "$run"
mkdir agent engine
ln -s ../static static
pids=()
cleanup(){ for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done; wait || true; rm -rf "$run"; }
trap cleanup EXIT
admin=$(openssl rand -hex 24)
viewer=$(openssl rand -hex 24)
printf '%s\n%s\n' "$admin" "$viewer" | "$bin" init
cp engine/signing.pub agent/engine.pub
start(){ "$bin" "$1" & pids+=("$!"); }
start agent
start engine
start web
sleep .5
for pid in "${pids[@]}";do kill -0 "$pid";done
url=http://127.0.0.1:17841
call(){
 printf %s "$2" | curl -sS --max-time 8 -c "$1" -b "$1" -H "Origin: $url" -H 'X-Gateway: 1' -H 'Content-Type: application/json' --data-binary @- "$url/api/v1"
}
login(){ call "$1" "{\"op\":\"Login\",\"login\":\"$2\",\"password\":\"$3\"}" | jq -e '.ok' >/dev/null; }
assert(){ call "$1" "$2" | jq -e "$3" >/dev/null; }
status='{"op":"Status"}'
assert anonymous "$status" '.error=="login"'
login user admin "$admin"
login observer viewer "$viewer"
login old admin "$admin"
candidate='{"op":"Apply","base":0,"name":"lab-edge"}'
assert observer "$candidate" '.error=="rejected"'
assert user '{"op":"Apply","base":0,"name":"../invalid"}' '.error=="rejected"'
assert user '{"op":"Apply","base":0,"name":"test","extra":1}' '.error=="rejected"'
workers=()
for index in {1..20};do
 cp user "client$index"
 call "client$index" "$candidate" >"response$index" &
 workers+=("$!")
done
for worker in "${workers[@]}";do wait "$worker";done
jq -se 'length==20 and ([.[] | select(.observed=="lab-edge")]|length)==1 and ([.[] | select(.error=="rejected")]|length)==19' response* >/dev/null
echo 'PASS one winner for 20 concurrent requests' 
assert user "$candidate" '.error=="rejected"'
id=$(call user "$status"|jq -er .pending.id)
confirm="{\"op\":\"Confirm\",\"id\":\"$id\"}"
assert user "$confirm" '.error=="rejected"'
assert old "$confirm" '.error=="rejected"'
assert observer "$confirm" '.error=="rejected"'
login second admin "$admin"
assert second "$confirm" '.good.seq==1'
assert second "$confirm" '.error=="rejected"'
assert user "$candidate" '.error=="rejected"'
assert user '{"op":"Apply","base":1,"name":"trial"}' '.observed=="trial"'
kill "${pids[0]}";wait "${pids[0]}" || true
start agent
sleep .25
assert user "$status" '.observed=="lab-edge" and .pending==null and .good.seq==1'
test "$(curl -s -o /dev/null -w '%{http_code}' -H 'Origin: https://invalid.example' -H 'X-Gateway: 1' -H 'Content-Type: application/json' -d "$status" "$url/api/v1")" = 403
echo "PASS API, role, origin, validation, CAS, reauthentication, replay, agent recovery"
if [ -n "${BROWSER_TEST:-}" ];then printf '%s' "$admin" |node "$BROWSER_TEST";fi
kill "${pids[1]}"
wait "${pids[1]}" || true
admin=$(openssl rand -hex 24)
printf '%s\n' "$admin"| "$bin" recover
start engine
engine_pid=$!
sleep .3
assert second "$status" '.error=="login"'
login second admin "$admin"
echo "PASS console recovery, post-restart audit verification and session revocation"
if [[ "${EXPIRE_TEST:-}" == 1 ]]; then
 current=$(call second "$status"|jq -er .good.seq)
 saved=$(cat agent/identity)
 assert second "{\"op\":\"Apply\",\"base\":$current,\"name\":\"unconfirmed\"}" '.observed=="unconfirmed"'
 kill "$engine_pid" "${pids[2]}"
 start_time=$SECONDS
 while [[ "$(cat agent/identity)" == unconfirmed && $((SECONDS-start_time)) -lt 186 ]];do sleep 1;done
 elapsed=$((SECONDS-start_time))
 [[ "$(cat agent/identity)" == "$saved" && "$elapsed" -ge 179 && "$elapsed" -le 185 ]]
 echo "PASS auto rollback in $elapsed seconds with web and engine stopped"
fi
