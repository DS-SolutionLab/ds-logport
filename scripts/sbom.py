#!/usr/bin/env python3
"""Complete a cyclonedx-gomod SBOM and enforce the third-party license policy.

Usage: scripts/sbom.py RAW.cdx.json OUT.cdx.json

The Go modules come from cyclonedx-gomod. This script sets the product
license, applies manually reviewed license corrections, adds bundled non-Go
components and fails if a component has no license or one outside ALLOWED.
"""
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ALLOWED = {"MIT", "BSD-2-Clause", "BSD-3-Clause", "Apache-2.0", "ISC", "MPL-2.0", "OFL-1.1", "blessing"}

# Reviewed by hand; the automatic detection is wrong or empty for these modules.
REVIEWED = {
    # LICENSE: code under Apache-2.0 or, for not yet relicensed parts, MIT; CC-BY-4.0 covers documentation only.
    "github.com/modelcontextprotocol/go-sdk": "Apache-2.0 AND MIT",
    "std": "BSD-3-Clause",
}

BUNDLED = [
    {"type": "library", "name": "musl", "description": "C library, statically linked", "licenses": [{"license": {"id": "MIT"}}],
     "externalReferences": [{"type": "website", "url": "https://musl.libc.org/"}]},
    {"type": "data", "name": "ca-certificates", "description": "Mozilla CA bundle at /etc/ssl/certs/ca-certificates.crt",
     "licenses": [{"expression": "MPL-2.0 AND MIT"}],
     "externalReferences": [{"type": "vcs", "url": "https://gitlab.alpinelinux.org/alpine/ca-certificates"}]},
    {"type": "library", "name": "SQLite", "description": "compiled into github.com/mattn/go-sqlite3", "licenses": [{"license": {"id": "blessing"}}],
     "externalReferences": [{"type": "website", "url": "https://sqlite.org/copyright.html"}]},
    {"type": "file", "name": "Inter", "description": "font web/inter.woff2", "licenses": [{"license": {"id": "OFL-1.1"}}],
     "externalReferences": [{"type": "website", "url": "https://github.com/rsms/inter"}]},
]


def license_ids(component):
    ids = []
    for entry in component.get("licenses", []):
        if "expression" in entry:
            ids += [t for t in re.split(r"[\s()]+", entry["expression"]) if t and t not in ("AND", "OR", "WITH")]
        elif "id" in entry.get("license", {}):
            ids.append(entry["license"]["id"])
        else:
            ids.append(entry.get("license", {}).get("name", "?"))
    return ids


def main(raw, out):
    bom = json.loads(Path(raw).read_text())
    version = re.search(r'const version = "([^"]+)"', (ROOT / "internal/app/writer.go").read_text()).group(1)
    product = bom["metadata"]["component"]
    product.update({
        "name": "DS LogPort",
        "version": version,
        "supplier": {"name": "DS-SolutionLab", "url": ["https://ds-solutionlab.de/"]},
        "licenses": [{"license": {"name": "PolyForm Strict License 1.0.0", "url": "https://polyformproject.org/licenses/strict/1.0.0"}}],
    })
    product.pop("evidence", None)
    problems = []
    for component in bom.get("components", []):
        name = component["name"]
        if name in REVIEWED:
            component["licenses"] = [{"expression": REVIEWED[name]}]
            component.pop("evidence", None)
        ids = license_ids(component)
        if not ids:
            problems.append(f"{name} {component.get('version', '')}: no license detected")
        for license_id in ids:
            if license_id not in ALLOWED:
                problems.append(f"{name} {component.get('version', '')}: license {license_id} not allowed")
    known = {c["name"] for c in bom.get("components", [])}
    for component in BUNDLED:
        if component["name"] not in known:
            bom.setdefault("components", []).append(component)
    if problems:
        print("License policy violations:\n  " + "\n  ".join(problems), file=sys.stderr)
        return 1
    Path(out).write_text(json.dumps(bom, indent=2, ensure_ascii=False) + "\n")
    for component in bom["components"]:
        print(f"{component['name']} {component.get('version', '-')}: {' AND '.join(license_ids(component))}")
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    sys.exit(main(sys.argv[1], sys.argv[2]))
