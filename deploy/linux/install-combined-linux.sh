#!/usr/bin/env bash
# Combined Wazuh Agent + Fibratus-RS + ClamAV + Tray installer for Linux.
# Supports Debian/Ubuntu/Pop!_OS (apt) and RHEL/Rocky/Alma/Fedora (dnf/yum).
# Preserves 100% compatibility with upstream Wazuh packages.
set -euo pipefail

if [ "${EUID}" -ne 0 ]; then
  echo "Please run as root (sudo $0 [--upgrade] <WAZUH_MANAGER_IP> [AGENT_NAME])"
  exit 1
fi

UPGRADE_MODE=0
if [ "${1:-}" = "--upgrade" ]; then
  UPGRADE_MODE=1
  shift
fi

if [ "${UPGRADE_MODE}" -eq 1 ]; then
  MANAGER_IP="${1:-}"
  AGENT_NAME="${2:-$(hostname)}"
else
  MANAGER_IP="${1:?Usage: $0 [--upgrade] <WAZUH_MANAGER_IP> [AGENT_NAME]}"
  AGENT_NAME="${2:-$(hostname)}"
fi
WAZUH_VERSION="${WAZUH_VERSION:-4.9.2}"
WAZUH_AGENT_GROUP="${WAZUH_AGENT_GROUP:-}"
WAZUH_REGISTRATION_PASSWORD="${WAZUH_REGISTRATION_PASSWORD:-}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

detect_distro_family() {
  if [ -r /etc/os-release ]; then
    # shellcheck disable=SC1091
    . /etc/os-release
    case "${ID:-} ${ID_LIKE:-}" in
      *debian*|*ubuntu*|*pop*) echo "debian"; return ;;
      *rhel*|*fedora*|*centos*|*rocky*|*almalinux*) echo "rhel"; return ;;
    esac
  fi
  if command -v apt-get >/dev/null 2>&1; then
    echo "debian"
  elif command -v dnf >/dev/null 2>&1 || command -v yum >/dev/null 2>&1; then
    echo "rhel"
  else
    echo "unsupported"
  fi
}

DISTRO_FAMILY="$(detect_distro_family)"
if [ "${DISTRO_FAMILY}" = "unsupported" ]; then
  echo "Error: Unsupported Linux distribution. Supported: Debian/Ubuntu/Pop!_OS (apt) and RHEL/Rocky/Alma/Fedora (dnf/yum)."
  exit 1
fi

echo "[0/5] Checking kernel eBPF prerequisites (BTF + tracefs)..."
if [ ! -e /sys/kernel/btf/vmlinux ]; then
  echo "Warning: /sys/kernel/btf/vmlinux not found. Kernel >= 5.8 with CONFIG_DEBUG_INFO_BTF=y is recommended."
fi
if [ ! -d /sys/kernel/tracing/events ] && [ ! -d /sys/kernel/debug/tracing/events ]; then
  echo "Error: tracefs/debugfs not mounted (/sys/kernel/tracing/events). Cannot attach eBPF tracepoints."
  exit 1
fi

echo "[1/5] Checking/Installing upstream Wazuh Agent (${WAZUH_VERSION}), ClamAV, and tray dependencies (${DISTRO_FAMILY})..."
if [ "${UPGRADE_MODE}" -eq 1 ] && [ -d /var/ossec ]; then
  echo "  --upgrade mode: keeping existing wazuh-agent, client.keys, and ClamAV packages."
  if [ "${DISTRO_FAMILY}" = "debian" ]; then
    CLAMAV_SERVICE="clamav-daemon"
    FRESHCLAM_SERVICE="clamav-freshclam"
  else
    CLAMAV_SERVICE="clamd@scan"
    FRESHCLAM_SERVICE="clamav-freshclam"
  fi
elif [ "${DISTRO_FAMILY}" = "debian" ]; then
  apt-get update
  apt-get install -y --no-install-recommends curl gnupg apt-transport-https ca-certificates python3 \
    python3-gi gir1.2-gtk-3.0 gir1.2-ayatanaappindicator3-0.1 clamav clamav-daemon yara

  if ! dpkg -s wazuh-agent >/dev/null 2>&1; then
    curl -s https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --no-default-keyring --keyring gnupg-ring:/usr/share/keyrings/wazuh.gpg --import
    chmod 644 /usr/share/keyrings/wazuh.gpg
    echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" > /etc/apt/sources.list.d/wazuh.list
    apt-get update
    WAZUH_MANAGER="${MANAGER_IP}" WAZUH_AGENT_NAME="${AGENT_NAME}" WAZUH_AGENT_GROUP="${WAZUH_AGENT_GROUP}" apt-get install -y "wazuh-agent=${WAZUH_VERSION}-1"
  fi
  CLAMAV_SERVICE="clamav-daemon"
  FRESHCLAM_SERVICE="clamav-freshclam"
else
  PKG_MGR="$(command -v dnf || command -v yum)"
  "${PKG_MGR}" install -y curl gnupg2 ca-certificates python3 python3-gobject gtk3 libayatana-appindicator-gtk3 clamav clamd clamav-update yara || \
    "${PKG_MGR}" install -y curl gnupg2 ca-certificates python3 python3-gobject gtk3 clamav clamd clamav-update

  if ! rpm -q wazuh-agent >/dev/null 2>&1; then
    rpm --import https://packages.wazuh.com/key/GPG-KEY-WAZUH
    cat > /etc/yum.repos.d/wazuh.repo <<'REPO'
[wazuh]
gpgcheck=1
gpgkey=https://packages.wazuh.com/key/GPG-KEY-WAZUH
enabled=1
name=EL-$releasever - Wazuh
baseurl=https://packages.wazuh.com/4.x/yum/
protect=1
REPO
    WAZUH_MANAGER="${MANAGER_IP}" WAZUH_AGENT_NAME="${AGENT_NAME}" WAZUH_AGENT_GROUP="${WAZUH_AGENT_GROUP}" "${PKG_MGR}" install -y "wazuh-agent-${WAZUH_VERSION}-1"
  fi
  CLAMAV_SERVICE="clamd@scan"
  FRESHCLAM_SERVICE="clamav-freshclam"
fi

# Ensure existing wazuh-agent points to MANAGER_IP (if provided) and enroll if needed
if [ -n "${MANAGER_IP}" ] && [ -f /var/ossec/etc/ossec.conf ]; then
  sed -i "s|<address>.*</address>|<address>${MANAGER_IP}</address>|g" /var/ossec/etc/ossec.conf
fi
if [ -n "${WAZUH_REGISTRATION_PASSWORD}" ]; then
  printf '%s' "${WAZUH_REGISTRATION_PASSWORD}" > /var/ossec/etc/authd.pass
  chmod 0640 /var/ossec/etc/authd.pass
  chown root:wazuh /var/ossec/etc/authd.pass 2>/dev/null || true
fi
if [ -n "${MANAGER_IP}" ] && [ ! -s /var/ossec/etc/client.keys ]; then
  AUTH_ARGS=(-m "${MANAGER_IP}" -A "${AGENT_NAME}")
  if [ -n "${WAZUH_AGENT_GROUP}" ]; then
    AUTH_ARGS+=(-G "${WAZUH_AGENT_GROUP}")
  fi
  if [ -n "${WAZUH_REGISTRATION_PASSWORD}" ]; then
    AUTH_ARGS+=(-P "${WAZUH_REGISTRATION_PASSWORD}")
  fi
  /var/ossec/bin/agent-auth "${AUTH_ARGS[@]}" || true
fi

echo "[2/5] Initializing ClamAV log and signatures..."
mkdir -p /var/log/clamav
touch /var/log/clamav/clamav.log
chown -R clamav:clamav /var/log/clamav 2>/dev/null || chown -R clamscan:clamscan /var/log/clamav 2>/dev/null || true
if [ ! -f /var/lib/clamav/main.cvd ] && [ ! -f /var/lib/clamav/main.cld ]; then
  systemctl stop "${FRESHCLAM_SERVICE}" 2>/dev/null || true
  freshclam || true
fi

echo "[3/5] Installing fibratus-rs binary, fibratus-ebpf ELF, and systemd service..."
BUNDLE_BIN="${SCRIPT_DIR}/bin/fibratus-rs"
BUNDLE_EBPF="${SCRIPT_DIR}/bin/fibratus-ebpf"
MUSL_BIN="${REPO_ROOT}/fibratus-rs/target/x86_64-unknown-linux-musl/release/fibratus-rs"
GNU_BIN="${REPO_ROOT}/fibratus-rs/target/release/fibratus-rs"
REPO_EBPF="${REPO_ROOT}/fibratus-rs/target/bpfel-unknown-none/release/fibratus-ebpf"

if [ -x "${BUNDLE_BIN}" ]; then
  BIN_PATH="${BUNDLE_BIN}"
elif [ -x "${MUSL_BIN}" ]; then
  BIN_PATH="${MUSL_BIN}"
else
  BIN_PATH="${GNU_BIN}"
fi

if [ -f "${BUNDLE_EBPF}" ]; then
  EBPF_PATH="${BUNDLE_EBPF}"
else
  EBPF_PATH="${REPO_EBPF}"
fi

if [ ! -x "${BIN_PATH}" ] || [ ! -f "${EBPF_PATH}" ]; then
  echo "Error: fibratus-rs or fibratus-ebpf build artifacts missing. Build them first with: ./scripts/build-ebpf.sh"
  exit 1
fi
# Atomic swap so a running fibratus-rs binary is never overwritten mid-execution
install -m 0755 "${BIN_PATH}" /usr/local/bin/fibratus-rs.new
mv -f /usr/local/bin/fibratus-rs.new /usr/local/bin/fibratus-rs
install -d -m 0755 /usr/local/lib/fibratus
install -m 0644 "${EBPF_PATH}" /usr/local/lib/fibratus/fibratus-ebpf.new
mv -f /usr/local/lib/fibratus/fibratus-ebpf.new /usr/local/lib/fibratus/fibratus-ebpf
mkdir -p /var/log/fibratus
touch /var/log/fibratus/events.json
install -m 0644 "${SCRIPT_DIR}/fibratus-rs.service" /etc/systemd/system/fibratus-rs.service

echo "[3b/5] Installing unified EDR system tray indicator, polkit rule, & autostart..."
install -m 0755 "${SCRIPT_DIR}/tray/edr-tray.py" /usr/local/bin/edr-tray
install -d -m 0755 /usr/local/share/fibratus-tray/icons
install -m 0644 "${SCRIPT_DIR}/tray/icons/"*.svg /usr/local/share/fibratus-tray/icons/
install -d -m 0755 /etc/xdg/autostart
install -m 0644 "${SCRIPT_DIR}/tray/edr-tray.desktop" /etc/xdg/autostart/edr-tray.desktop
if [ -d /etc/polkit-1/rules.d ]; then
  install -m 0644 "${SCRIPT_DIR}/tray/49-fibratus-edr-tray.rules" /etc/polkit-1/rules.d/49-fibratus-edr-tray.rules
fi

if [ -d /var/ossec/active-response/bin ] && [ -f "${SCRIPT_DIR}/active-response/fibratus-contain.py" ]; then
  install -m 0750 "${SCRIPT_DIR}/active-response/fibratus-contain.py" /var/ossec/active-response/bin/fibratus-contain
  chown root:wazuh /var/ossec/active-response/bin/fibratus-contain 2>/dev/null || true
fi
if [ -d /var/ossec/active-response/bin ] && [ -f "${SCRIPT_DIR}/active-response/fibratus-yara-scan.py" ]; then
  install -m 0750 "${SCRIPT_DIR}/active-response/fibratus-yara-scan.py" /var/ossec/active-response/bin/fibratus-yara-scan
  chown root:wazuh /var/ossec/active-response/bin/fibratus-yara-scan 2>/dev/null || true
fi
if [ -d "${SCRIPT_DIR}/yara/rules" ]; then
  install -d -m 0755 /etc/fibratus-wazuh/yara
  install -m 0644 "${SCRIPT_DIR}/yara/rules/"*.yar /etc/fibratus-wazuh/yara/ 2>/dev/null || true
fi

if command -v restorecon >/dev/null 2>&1; then
  restorecon -Rv /var/log/fibratus /var/log/clamav /usr/local/bin/fibratus-rs /usr/local/lib/fibratus 2>/dev/null || true
fi

echo "[4/5] Wiring Fibratus JSON log and ClamAV log into /var/ossec/etc/ossec.conf..."
OSSEC_CONF="/var/ossec/etc/ossec.conf"
OSSEC_CHANGED=0
if [ -f "${OSSEC_CONF}" ] && ! grep -q "/var/log/fibratus/events.json" "${OSSEC_CONF}"; then
  python3 - <<PY
from pathlib import Path
conf = Path("${OSSEC_CONF}")
snippet = Path("${SCRIPT_DIR}/ossec-fibratus-localfile.conf").read_text()
conf.write_text(conf.read_text().replace("</ossec_config>", f"\n{snippet}\n</ossec_config>"))
PY
  OSSEC_CHANGED=1
fi
if [ -f "${OSSEC_CONF}" ] && ! grep -q "/var/log/clamav/clamav.log" "${OSSEC_CONF}"; then
  python3 - <<PY
from pathlib import Path
conf = Path("${OSSEC_CONF}")
snippet = Path("${SCRIPT_DIR}/ossec-clamav-localfile.conf").read_text()
conf.write_text(conf.read_text().replace("</ossec_config>", f"\n{snippet}\n</ossec_config>"))
PY
  OSSEC_CHANGED=1
fi

echo "[5/5] Enabling and starting/restarting services (preserving wazuh-agent stream if ossec.conf unchanged)..."
systemctl daemon-reload
systemctl enable --now "${FRESHCLAM_SERVICE}" || true
systemctl enable --now "${CLAMAV_SERVICE}" || true
systemctl enable fibratus-rs
systemctl restart fibratus-rs
if [ "${OSSEC_CHANGED}" -eq 1 ] || ! systemctl is-active --quiet wazuh-agent; then
  systemctl enable wazuh-agent
  systemctl restart wazuh-agent
else
  echo "  ossec.conf unchanged; keeping wazuh-agent running uninterrupted."
fi

# Launch edr-tray immediately in the invoking desktop user's graphical session (if any)
if [ -n "${SUDO_USER:-}" ] && [ "${SUDO_USER}" != "root" ]; then
  USER_UID="$(id -u "${SUDO_USER}")"
  RUNTIME_DIR="/run/user/${USER_UID}"
  if [ -d "${RUNTIME_DIR}" ]; then
    pkill -u "${SUDO_USER}" -f "/usr/local/bin/edr-tray" 2>/dev/null || true
    su - "${SUDO_USER}" -c "XDG_RUNTIME_DIR='${RUNTIME_DIR}' DBUS_SESSION_BUS_ADDRESS='unix:path=${RUNTIME_DIR}/bus' DISPLAY='${DISPLAY:-:0}' WAYLAND_DISPLAY='${WAYLAND_DISPLAY:-wayland-1}' nohup /usr/local/bin/edr-tray >/dev/null 2>&1 &" || true
  fi
fi

echo "Combined Linux deployment complete (${DISTRO_FAMILY})."
