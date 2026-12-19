#!/bin/sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
export LSG_WEB_DIR="$ROOT/crates/lsg-web/dist"

if [ "$(id -u)" -eq 0 ]; then
    echo "Запуск от root запрещён. Используйте обычного пользователя." >&2
    exit 1
fi

if [ "$(id -u)" -eq 0 ]; then
    echo "Запуск от root запрещён. Используйте обычного пользователя." >&2
    exit 1
fi

if [ "$(trunk --version)" != "trunk 0.21.14" ]; then
    echo "Нужен trunk 0.21.14; обнаружено: $(trunk --version)" >&2
    exit 1
fi

(cd "$ROOT/crates/lsg-web" && env -u NO_COLOR -u TRUNK_NO_COLOR trunk build --release)
python3 "$ROOT/scripts/finalize-web.py"
cd "$ROOT"
exec cargo run --locked --release -p lsg-api
