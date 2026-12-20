#!/usr/bin/env python3
"""Emit a conservative SPDX 2.3 SBOM from the locked reachable Cargo graph."""

import datetime
import json
import pathlib
import re
import subprocess
import sys


ROOT = pathlib.Path(__file__).resolve().parent.parent
OUTPUT = pathlib.Path(sys.argv[1])
metadata = json.loads(
    subprocess.check_output(
        ["cargo", "metadata", "--offline", "--format-version", "1", "--locked"],
        cwd=ROOT,
        text=True,
    )
)
packages = {package["id"]: package for package in metadata["packages"]}
nodes = {node["id"]: node for node in metadata["resolve"]["nodes"]}
roots = {
    package["id"]
    for package in metadata["packages"]
    if package["name"] in {"lsg-api", "lsg-agent", "lsgctl", "lsg-web"}
    and package["source"] is None
}

reachable = set()
pending = list(roots)
edges = []
while pending:
    package_id = pending.pop()
    if package_id in reachable:
        continue
    reachable.add(package_id)
    for dependency in nodes[package_id]["deps"]:
        kinds = dependency["dep_kinds"]
        if kinds and all(kind["kind"] == "dev" for kind in kinds):
            continue
        target = dependency["pkg"]
        edges.append((package_id, target))
        if target not in reachable:
            pending.append(target)

ordered = sorted((packages[item] for item in reachable), key=lambda value: (value["name"], value["version"]))
refs = {package["id"]: f"SPDXRef-Package-{index}" for index, package in enumerate(ordered, start=1)}
version = next(package["version"] for package in packages.values() if package["name"] == "lsg-api" and package["source"] is None)
components = []
for package in ordered:
    component = {
        "name": package["name"],
        "SPDXID": refs[package["id"]],
        "versionInfo": package["version"],
        "downloadLocation": "NOASSERTION",
        "filesAnalyzed": False,
        "licenseConcluded": "NOASSERTION",
        "licenseDeclared": package["license"] or "NOASSERTION",
        "copyrightText": "NOASSERTION",
        "externalRefs": [
            {
                "referenceCategory": "PACKAGE-MANAGER",
                "referenceType": "purl",
                "referenceLocator": f"pkg:cargo/{package['name']}@{package['version']}",
            }
        ],
    }
    checksum = package.get("checksum")
    if checksum:
        component["checksums"] = [{"algorithm": "SHA256", "checksumValue": checksum}]
    components.append(component)

def safe_ref(value):
    return re.sub(r"[^A-Za-z0-9.-]", "-", value)

root_id = "SPDXRef-LSG-Standalone"
relationships = [
    {"spdxElementId": root_id, "relationshipType": "CONTAINS", "relatedSpdxElement": refs[item]}
    for item in sorted(roots)
]
relationships.extend(
    {"spdxElementId": refs[source], "relationshipType": "DEPENDS_ON", "relatedSpdxElement": refs[target]}
    for source, target in sorted(set(edges))
    if source in refs and target in refs
)

spdx = {
    "spdxVersion": "SPDX-2.3",
    "dataLicense": "CC0-1.0",
    "SPDXID": "SPDXRef-DOCUMENT",
    "name": f"lsg-standalone-{version}",
    "documentNamespace": f"https://spdx.org/spdxdocs/lsg-standalone-{version}-{safe_ref(datetime.datetime.now(datetime.timezone.utc).isoformat())}",
    "creationInfo": {
        "creators": ["Tool: scripts/generate-sbom.py"],
        "created": datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
    },
    "packages": [
        {
            "name": "Linux Security Gateway Standalone",
            "SPDXID": root_id,
            "versionInfo": version,
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": False,
            "licenseConcluded": "NOASSERTION",
            "licenseDeclared": "Apache-2.0",
            "copyrightText": "NOASSERTION",
        },
        *components,
    ],
    "relationships": relationships,
}

OUTPUT.parent.mkdir(parents=True, exist_ok=True)
OUTPUT.write_text(json.dumps(spdx, indent=2, sort_keys=True) + "\n", encoding="utf-8")
