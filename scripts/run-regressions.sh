#!/usr/bin/env bash
# Regression test suite run on every build.
# Validates:
#   1. Wazuh XML decoders and rules syntax
#   2. Sample NDJSON fixture schema parity (Windows & Linux)
#   3. fibratus-rs Rust unit & regression tests (when cargo is installed)
#   4. Live wazuh-logtest check (when wazuh-lab-manager container is running)
set -euo pipefail

export PATH="${HOME}/.cargo/bin:${PATH}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

echo "=== [1/4] Validating Wazuh XML decoders & rules ==="
python3 - <<PY
import xml.etree.ElementTree as ET
from pathlib import Path

files = [
    Path("${REPO_ROOT}/wazuh-rules/rules/0500-fibratus_rules.xml"),
    Path("${REPO_ROOT}/wazuh-rules/active-response/fibratus-active-response.xml"),
]
for f in files:
    raw = f.read_text()
    # Wrap in <root> because Wazuh XML files allow multiple top-level <decoder>/<group> blocks
    ET.fromstring(f"<root>\n{raw}\n</root>")
    print(f"  OK: {f.relative_to('${REPO_ROOT}')}")
PY

echo "=== [2/4] Validating cross-platform NDJSON fixture schema ==="
python3 - <<PY
import json
from pathlib import Path

fixture = Path("${REPO_ROOT}/wazuh-rules/tests/sample_events.ndjson")
required_top = {"integration", "schema_version", "seq", "timestamp", "host", "event", "process"}
for idx, line in enumerate(fixture.read_text().splitlines(), start=1):
    if not line.strip():
        continue
    obj = json.loads(line)
    missing = required_top - set(obj.keys())
    assert not missing, f"Line {idx} missing keys: {missing}"
    assert obj["integration"] == "fibratus", f"Line {idx} integration != fibratus"
    assert obj["host"]["os"] in ("linux", "windows"), f"Line {idx} invalid host.os"
    print(f"  OK: line {idx} ({obj['host']['os']} / {obj['event']['name']} / {obj['process']['name']})")
PY

echo "=== [3/4] Running Rust fibratus-rs unit & regression tests ==="
if command -v cargo >/dev/null 2>&1; then
  (cd "${REPO_ROOT}/fibratus-rs" && cargo test --workspace --exclude fibratus-ebpf)
else
  echo "  SKIP: 'cargo' not found in PATH. Install Rust via https://rustup.rs to run Rust tests."
fi

echo "=== [3b/4] Running Linux tray & Active Response unit tests ==="
python3 -m unittest "${REPO_ROOT}/deploy/linux/tray/test_edr_tray.py"
python3 -m unittest "${REPO_ROOT}/deploy/linux/active-response/test_fibratus_contain.py"
python3 -m unittest "${REPO_ROOT}/deploy/linux/active-response/test_fibratus_yara_scan.py"

echo "=== [4/4] Checking live Wazuh Manager logtest (optional) ==="
if command -v docker >/dev/null 2>&1 && docker ps --format '{{.Names}}' | grep -q '^wazuh-lab-manager$'; then
  docker exec -i wazuh-lab-manager /var/ossec/bin/wazuh-logtest < "${REPO_ROOT}/wazuh-rules/tests/sample_events.ndjson" || true
  docker exec -i wazuh-lab-manager /var/ossec/bin/wazuh-logtest < "${REPO_ROOT}/wazuh-rules/tests/sample_native_alerts.ndjson" || true
else
  echo "  SKIP: wazuh-lab-manager container is not running."
fi

echo "=== Regression suite finished ==="
