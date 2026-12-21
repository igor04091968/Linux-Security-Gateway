#!/bin/sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"

build=1
if [ "${1:-}" = "--no-build" ]; then
    build=0
elif [ "$#" -ne 0 ]; then
    echo "Usage: scripts/package-release.sh [--no-build]" >&2
    exit 2
fi

if [ "$(id -u)" -eq 0 ]; then
    echo "Release packaging must run as an unprivileged developer." >&2
    exit 1
fi
. /etc/os-release
if [ "${ID:-}" != ubuntu ] || [ "${VERSION_ID:-}" != 24.04 ]; then
    echo "This local package target is Ubuntu 24.04; other OS versions are NOT TESTED." >&2
    exit 1
fi
ARCH=$(dpkg --print-architecture)
if [ "$ARCH" != amd64 ]; then
    echo "This local package target is amd64; other architectures are NOT TESTED." >&2
    exit 1
fi

if [ "$build" -eq 1 ]; then
    cargo +1.95.0 build --locked --release -p lsg-api -p lsg-agent -p lsgctl
    (cd crates/lsg-web && env -u NO_COLOR -u TRUNK_NO_COLOR trunk build --release)
    python3 scripts/finalize-web.py
fi

if [ ! -x target/release/lsg-api ] || [ ! -x target/release/lsg-agent ] \
    || [ ! -x target/release/lsgctl ] || [ ! -f crates/lsg-web/dist/index.html ]; then
    echo "Release binaries and finalized WASM distribution are required." >&2
    exit 1
fi
for command in dpkg-deb dpkg systemd-analyze systemd-sysusers sha256sum python3; do
    command -v "$command" >/dev/null 2>&1 || { echo "Missing local packaging tool: $command" >&2; exit 1; }
done

VERSION=$(cargo metadata --offline --no-deps --format-version 1 --locked \
    | python3 -c 'import json,sys; print(next(p["version"] for p in json.load(sys.stdin)["packages"] if p["name"] == "lsg-api"))')
ARCHIVE_ROOT="$ROOT/target/release-artifacts/$VERSION"
mkdir -p "$ARCHIVE_ROOT"
STAGE=$(mktemp -d "${TMPDIR:-/tmp}/lsg-package.XXXXXX")
VERIFY_ROOT=$(mktemp -d "${TMPDIR:-/tmp}/lsg-verify.XXXXXX")
trap 'rm -rf "$STAGE" "$VERIFY_ROOT"' EXIT HUP INT TERM

install -d -m 0755 \
    "$STAGE/DEBIAN" \
    "$STAGE/usr/bin" \
    "$STAGE/usr/share/lsg/web" \
    "$STAGE/usr/share/doc/lsg-standalone" \
    "$STAGE/usr/lib/systemd/system" \
    "$STAGE/usr/lib/sysusers.d"
install -m 0755 target/release/lsg-api target/release/lsg-agent target/release/lsgctl "$STAGE/usr/bin/"
cp -a crates/lsg-web/dist/. "$STAGE/usr/share/lsg/web/"
install -m 0644 packaging/systemd/lsg-agent.service packaging/systemd/lsg-api.service "$STAGE/usr/lib/systemd/system/"
install -m 0644 packaging/sysusers.d/lsg.conf "$STAGE/usr/lib/sysusers.d/lsg.conf"
install -m 0644 README.md DEPLOYMENT_GUIDE_RU.md ADMINISTRATOR_GUIDE_RU.md RELEASE_NOTES.md \
    "$STAGE/usr/share/doc/lsg-standalone/"
python3 scripts/generate-sbom.py "$STAGE/usr/share/doc/lsg-standalone/sbom.spdx.json"
python3 - "$STAGE/usr/share/doc/lsg-standalone/sbom.spdx.json" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as source:
    document = json.load(source)
names = {package["name"] for package in document["packages"]}
required = {"lsg-api", "lsg-agent", "lsgctl", "lsg-web", "leptos"}
missing = sorted(required - names)
if missing:
    raise SystemExit(f"SBOM omits shipped application components: {', '.join(missing)}")
if document.get("spdxVersion") != "SPDX-2.3":
    raise SystemExit("SBOM must use SPDX-2.3")
PY

cat >"$STAGE/DEBIAN/control" <<EOF
Package: lsg-standalone
Version: $VERSION
Section: net
Priority: optional
Architecture: $ARCH
Maintainer: LSG Release Engineering <release@lsg.invalid>
Depends: libc6 (>= 2.35), libgcc-s1, systemd
Description: Linux Security Gateway standalone application
 Local authenticated WebConfigurator and typed local agent. Network data
 collection is disabled by default; service units are installed disabled.
EOF

cat >"$STAGE/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -eu
if [ "${1:-}" = configure ]; then
    systemd-sysusers /usr/lib/sysusers.d/lsg.conf
fi
exit 0
EOF
chmod 0755 "$STAGE/DEBIAN/postinst"

PACKAGE="$ARCHIVE_ROOT/lsg-standalone_${VERSION}_${ARCH}.deb"
dpkg-deb --build --root-owner-group "$STAGE" "$PACKAGE" >/dev/null
dpkg-deb --info "$PACKAGE" >/dev/null
dpkg-deb --contents "$PACKAGE" >"$ARCHIVE_ROOT/CONTENTS.txt"
install -d -m 0755 "$VERIFY_ROOT/usr/lib/systemd/system" "$VERIFY_ROOT/usr/bin"
cp -a /usr/lib/systemd/system/. "$VERIFY_ROOT/usr/lib/systemd/system/"
install -m 0644 packaging/systemd/lsg-agent.service packaging/systemd/lsg-api.service \
    "$VERIFY_ROOT/usr/lib/systemd/system/"
install -m 0755 target/release/lsg-agent target/release/lsg-api "$VERIFY_ROOT/usr/bin/"
systemd-analyze verify --root="$VERIFY_ROOT" \
    "$VERIFY_ROOT/usr/lib/systemd/system/lsg-agent.service" \
    "$VERIFY_ROOT/usr/lib/systemd/system/lsg-api.service"

python3 scripts/generate-sbom.py "$ARCHIVE_ROOT/sbom.spdx.json"
PACKAGE_SHA=$(sha256sum "$PACKAGE" | cut -d ' ' -f 1)
SBOM_SHA=$(sha256sum "$ARCHIVE_ROOT/sbom.spdx.json" | cut -d ' ' -f 1)
COMMIT=$(git rev-parse HEAD)
DIRTY=$(if [ -n "$(git status --porcelain --untracked-files=no)" ]; then echo true; else echo false; fi)
cat >"$ARCHIVE_ROOT/RELEASE-MANIFEST.json" <<EOF
{
  "product": "Linux Security Gateway Standalone",
  "version": "$VERSION",
  "target_os": "Ubuntu 24.04",
  "architecture": "$ARCH",
  "source_commit": "$COMMIT",
  "source_tree_dirty": $DIRTY,
  "package": "$(basename "$PACKAGE")",
  "package_sha256": "$PACKAGE_SHA",
  "sbom": "sbom.spdx.json",
  "sbom_sha256": "$SBOM_SHA",
  "signature": "NOT SIGNED"
}
EOF
(
    cd "$ARCHIVE_ROOT"
    sha256sum "$(basename "$PACKAGE")" sbom.spdx.json RELEASE-MANIFEST.json > SHA256SUMS
)
echo "PACKAGE=$PACKAGE"
echo "PACKAGE_SHA256=$PACKAGE_SHA"
echo "SBOM=$ARCHIVE_ROOT/sbom.spdx.json"
echo "SHA256SUMS=$ARCHIVE_ROOT/SHA256SUMS"
echo "PACKAGE_VALIDATION=PASS"
