#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
umask 077
bin="$PWD/target/debug/gateway"
[[ -x "$bin" && -f target/static/ui_bg.wasm ]] || { echo 'Сначала выполните lab/build.sh' >&2; exit 1; }
mkdir -p .lab
cd .lab
exec 9>.lock
flock -n 9 || { echo 'Профиль занят' >&2; exit 1; }
prompt_secret(){
 local secret
 IFS= read -rs -p "$1 (16–128 байт) " secret </dev/tty
 echo >&2
 printf '%s\n' "$secret"
}
case "${1:-run}" in
init)
 if [[ -e engine || -e agent ]]; then echo 'Профиль уже существует' >&2; exit 1; fi
 tmp=$(mktemp -d "$PWD/init.XXXXXX")
 trap 'rm -rf "$tmp"' EXIT
 (cd "$tmp"
 mkdir agent engine
 { prompt_secret 'Пароль admin'; prompt_secret 'Пароль viewer'; } | "$bin" init
 cp engine/signing.pub agent/engine.pub)
 mv "$tmp/engine" "$tmp/agent" .
 ln -s ../target/static static
 ;;
recover)
 test -f engine/state.db
 prompt_secret 'Новый пароль admin' | "$bin" recover
 ;;
run)
 test -f agent/engine.pub || { echo 'Сначала выполните lab/run.sh init' >&2; exit 1; }
 pids=()
 cleanup(){ for p in "${pids[@]}";do kill "$p" 2>/dev/null || true;done; wait || true; }
 trap cleanup EXIT
 for role in agent engine web;do "$bin" "$role" & pids+=("$!");done
 sleep .4
 for p in "${pids[@]}";do kill -0 "$p";done
 echo 'http://127.0.0.1:17841/  ·  Ctrl+C для остановки'
 wait -n
 ;;
*) echo 'lab/run.sh init | run | recover' >&2; exit 2 ;;
esac
