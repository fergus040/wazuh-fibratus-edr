#!/usr/bin/env bash
# Cleanly removes Fibratus-RS and the EDR taskbar tray from a Linux host,
# and removes Fibratus/ClamAV <localfile> blocks from Wazuh ossec.conf.
set -euo pipefail

if [ "${EUID}" -ne 0 ]; then
  echo "Please run as root (sudo $0)"
  exit 1
fi

echo "[1/4] Stopping and disabling fibratus-rs and edr-tray..."
systemctl disable --now fibratus-rs 2>/dev/null || true
rm -f /etc/systemd/system/fibratus-rs.service
systemctl daemon-reload

pkill -f "/usr/local/bin/edr-tray" 2>/dev/null || true
rm -f /etc/xdg/autostart/edr-tray.desktop /usr/local/bin/edr-tray
rm -rf /usr/local/share/fibratus-tray /usr/local/lib/fibratus
rm -f /usr/local/bin/fibratus-rs

echo "[2/4] Removing Fibratus and ClamAV localfile blocks from /var/ossec/etc/ossec.conf..."
OSSEC_CONF="/var/ossec/etc/ossec.conf"
if [ -f "${OSSEC_CONF}" ] && command -v python3 >/dev/null 2>&1; then
  python3 - <<'PY'
import re
from pathlib import Path

conf = Path("/var/ossec/etc/ossec.conf")
text = conf.read_text()
text = re.sub(r"\n?<!--\s*Wazuh Agent localfile configuration for (?:Fibratus-RS|ClamAV).*?</localfile>\s*", "\n", text, flags=re.DOTALL)
conf.write_text(text)
PY
fi

echo "[3/4] Restarting wazuh-agent (if installed)..."
if systemctl is-active --quiet wazuh-agent 2>/dev/null; then
  systemctl restart wazuh-agent || true
fi

echo "[4/4] Uninstall complete. Logs in /var/log/fibratus were preserved."
