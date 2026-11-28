#!/usr/bin/env bash
set -euo pipefail

MANAGER_HOST="${WAZUH_MANAGER:-wazuh.manager}"
AGENT_NAME="${WAZUH_AGENT_NAME:-linux-edr-agent}"
OSSEC_CONF="/var/ossec/etc/ossec.conf"

# Configure manager address if still default
if grep -q "MANAGER_IP" "${OSSEC_CONF}" 2>/dev/null; then
  sed -i "s/MANAGER_IP/${MANAGER_HOST}/g" "${OSSEC_CONF}"
else
  sed -i "s|<address>.*</address>|<address>${MANAGER_HOST}</address>|g" "${OSSEC_CONF}"
fi

# Inject Fibratus & ClamAV localfile blocks if not already present
for snippet_file in /etc/wazuh-fibratus-localfile.conf /etc/wazuh-clamav-localfile.conf; do
  if [ -f "${snippet_file}" ]; then
    python3 - "${snippet_file}" <<'PY'
import sys
from pathlib import Path
conf_path = Path("/var/ossec/etc/ossec.conf")
snippet = Path(sys.argv[1]).read_text()
text = conf_path.read_text()
marker = "/var/log/clamav/clamav.log" if "clamav" in sys.argv[1] else "/var/log/fibratus/events.json"
if marker not in text:
    conf_path.write_text(text.replace("</ossec_config>", f"\n{snippet}\n</ossec_config>"))
PY
  fi
done

# Enroll agent if client.keys is empty
if [ ! -s /var/ossec/etc/client.keys ]; then
  /var/ossec/bin/agent-auth -m "${MANAGER_HOST}" -A "${AGENT_NAME}" || true
fi

/var/ossec/bin/wazuh-control start

# Start fibratus-rs live eBPF collector in background if binary & eBPF ELF are mounted
if [ -x /usr/local/bin/fibratus-rs ] && [ -f /usr/local/lib/fibratus/fibratus-ebpf ]; then
  /usr/local/bin/fibratus-rs \
    --high-signal \
    --ebpf-obj /usr/local/lib/fibratus/fibratus-ebpf \
    --output "${FIBRATUS_LOG_PATH:-/var/log/fibratus/events.json}" \
    >> /var/log/fibratus/fibratus-rs.log 2>&1 &
fi

# Keep container alive and stream ossec.log
tail -F /var/ossec/logs/ossec.log
