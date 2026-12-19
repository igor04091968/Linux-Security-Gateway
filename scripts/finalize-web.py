#!/usr/bin/env python3
"""Externalize Trunk's generated module loader to satisfy the no-inline CSP."""

from pathlib import Path
import os
import re
import tempfile


root = Path(__file__).resolve().parent.parent
web = root / "crates/lsg-web/dist"
index = web / "index.html"
boot = web / "boot.js"
favicon = web / "favicon.svg"
if not boot.is_file() or not favicon.is_file():
    raise SystemExit("Trunk did not copy a local WASM bootstrap or favicon asset")

html = index.read_text(encoding="utf-8")
pattern = re.compile(
    r'<script type="module">\s*import init, \* as bindings from \'/lsg-web\.js\';'
    r'.*?dispatchEvent\(new CustomEvent\("TrunkApplicationStarted",\s*'
    r'\{detail:\s*\{wasm\}\}\)\);\s*</script>',
    re.DOTALL,
)
html, replacements = pattern.subn('<script type="module" src="/boot.js"></script>', html)
if replacements != 1:
    raise SystemExit(f"expected one Trunk inline loader, found {replacements}; refusing unsafe output")
if re.search(r"<script\b(?![^>]*\bsrc=)[^>]*>", html, re.IGNORECASE):
    raise SystemExit("generated index still contains an inline script")

fd, temp_name = tempfile.mkstemp(prefix=".index.", dir=web, text=True)
try:
    with os.fdopen(fd, "w", encoding="utf-8", newline="") as stream:
        stream.write(html)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temp_name, index)
finally:
    if os.path.exists(temp_name):
        os.unlink(temp_name)

print("WASM entrypoint is external; no inline script remains in dist/index.html.")
