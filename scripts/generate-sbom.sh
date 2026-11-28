#!/usr/bin/env bash
# Generates a CycloneDX 1.5 JSON SBOM (SBOM.cdx.json) from fibratus-rs/Cargo.lock
# and external runtime components (Wazuh Agent, Fibratus, ClamAV).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
OUT_FILE="${1:-${REPO_ROOT}/SBOM.cdx.json}"

python3 - "${REPO_ROOT}/fibratus-rs/Cargo.lock" "${OUT_FILE}" <<'PY'
import datetime
import json
import sys
import tomllib
import uuid
from pathlib import Path

lock_path = Path(sys.argv[1])
out_path = Path(sys.argv[2])

data = tomllib.loads(lock_path.read_text(encoding="utf-8"))
components = []

for pkg in data.get("package", []):
    name = pkg["name"]
    version = pkg["version"]
    source = pkg.get("source", "")
    comp = {
        "type": "library",
        "name": name,
        "version": version,
        "purl": f"pkg:cargo/{name}@{version}",
    }
    if not source:
        comp["type"] = "application" if name == "fibratus-core" else "library"
    if "checksum" in pkg:
        comp["hashes"] = [{"alg": "SHA-256", "content": pkg["checksum"]}]
    components.append(comp)

# Add external runtime / integration components
external = [
    {"type": "application", "name": "wazuh-agent", "version": "4.9.2", "purl": "pkg:generic/wazuh-agent@4.9.2"},
    {"type": "application", "name": "fibratus-windows", "version": "2.3.0", "purl": "pkg:generic/fibratus@2.3.0"},
    {"type": "application", "name": "clamav", "version": "1.0+", "purl": "pkg:generic/clamav@1.0"},
]
components.extend(external)

sbom = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.5",
    "serialNumber": f"urn:uuid:{uuid.uuid4()}",
    "version": 1,
    "metadata": {
        "timestamp": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "component": {
            "type": "application",
            "name": "wazuh-fibratus-edr",
            "version": "0.1.0",
            "licenses": [{"license": {"id": "Apache-2.0"}}],
        },
    },
    "components": components,
}

out_path.write_text(json.dumps(sbom, indent=2) + "\n", encoding="utf-8")
print(f"Generated CycloneDX SBOM with {len(components)} components -> {out_path}")
PY
