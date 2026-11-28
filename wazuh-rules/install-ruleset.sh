#!/usr/bin/env bash
# Installs the Fibratus EDR Wazuh ruleset onto a Wazuh Manager server.
set -euo pipefail

if [ "${EUID}" -ne 0 ]; then
  echo "Please run as root (sudo $0)"
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RULES_SRC="${SCRIPT_DIR}/0500-fibratus_rules.xml"
if [ ! -f "${RULES_SRC}" ]; then
  RULES_SRC="${SCRIPT_DIR}/rules/0500-fibratus_rules.xml"
fi

if [ ! -f "${RULES_SRC}" ]; then
  echo "Error: 0500-fibratus_rules.xml not found next to this script."
  exit 1
fi

WAZUH_DIR="/var/ossec"
if [ ! -d "${WAZUH_DIR}/etc/rules" ]; then
  echo "Error: ${WAZUH_DIR}/etc/rules not found. Is wazuh-manager installed on this host?"
  exit 1
fi

echo "[1/3] Installing 0500-fibratus_rules.xml into ${WAZUH_DIR}/etc/rules/..."
cp -f "${RULES_SRC}" "${WAZUH_DIR}/etc/rules/0500-fibratus_rules.xml"
chown root:wazuh "${WAZUH_DIR}/etc/rules/0500-fibratus_rules.xml" 2>/dev/null || chown wazuh:wazuh "${WAZUH_DIR}/etc/rules/0500-fibratus_rules.xml" 2>/dev/null || true
chmod 0640 "${WAZUH_DIR}/etc/rules/0500-fibratus_rules.xml"

# Ensure built-in Wazuh JSON_Decoder is not overridden
rm -f "${WAZUH_DIR}/etc/decoders/0500-fibratus_decoders.xml"

# Wire Active Response blocks into Manager ossec.conf if present and not yet configured
AR_XML="${SCRIPT_DIR}/active-response/fibratus-active-response.xml"
if [ -f "${AR_XML}" ] && [ -f "${WAZUH_DIR}/etc/ossec.conf" ] && ! grep -q "fibratus-contain" "${WAZUH_DIR}/etc/ossec.conf"; then
  python3 - "${WAZUH_DIR}/etc/ossec.conf" "${AR_XML}" <<'PY'
import sys
from pathlib import Path
conf = Path(sys.argv[1])
snippet = Path(sys.argv[2]).read_text()
conf.write_text(conf.read_text().replace("</ossec_config>", f"\n{snippet}\n</ossec_config>"))
PY
fi

echo "[2/3] Validating ruleset with wazuh-logtest (if sample_events.ndjson is present)..."
SAMPLE="${SCRIPT_DIR}/sample_events.ndjson"
if [ ! -f "${SAMPLE}" ]; then
  SAMPLE="${SCRIPT_DIR}/tests/sample_events.ndjson"
fi
if [ -x "${WAZUH_DIR}/bin/wazuh-logtest" ] && [ -f "${SAMPLE}" ]; then
  "${WAZUH_DIR}/bin/wazuh-logtest" < "${SAMPLE}" >/dev/null
  echo "  wazuh-logtest passed."
fi

echo "[3/3] Restarting wazuh-manager..."
if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet wazuh-manager; then
  systemctl restart wazuh-manager
else
  "${WAZUH_DIR}/bin/wazuh-control" restart
fi

echo "Fibratus Wazuh ruleset installed and active."
