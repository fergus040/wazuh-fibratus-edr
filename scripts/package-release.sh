#!/usr/bin/env bash
# Packages a distributable Linux release tarball (.tar.gz), a .deb package,
# and SHA256SUMS into dist/ for deployment to any Wazuh environment.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
VERSION="${VERSION:-0.1.0}"
DIST_DIR="${REPO_ROOT}/dist"
BUNDLE_NAME="fibratus-wazuh-linux-x86_64-${VERSION}"
STAGE_DIR="${DIST_DIR}/${BUNDLE_NAME}"

MUSL_BIN="${REPO_ROOT}/fibratus-rs/target/x86_64-unknown-linux-musl/release/fibratus-rs"
EBPF_ELF="${REPO_ROOT}/fibratus-rs/target/bpfel-unknown-none/release/fibratus-ebpf"

if [ ! -x "${MUSL_BIN}" ] || [ ! -f "${EBPF_ELF}" ]; then
  echo "Building static musl binary and eBPF ELF first..."
  "${SCRIPT_DIR}/build-ebpf.sh"
fi

rm -rf "${STAGE_DIR}"
mkdir -p "${STAGE_DIR}/bin" "${STAGE_DIR}/tray/icons" "${STAGE_DIR}/active-response" "${STAGE_DIR}/yara/rules" "${STAGE_DIR}/wazuh-manager-ruleset/active-response" "${STAGE_DIR}/docs"

# 1. Endpoint binaries & configs
cp "${MUSL_BIN}" "${STAGE_DIR}/bin/fibratus-rs"
cp "${EBPF_ELF}" "${STAGE_DIR}/bin/fibratus-ebpf"
chmod 0755 "${STAGE_DIR}/bin/fibratus-rs"
chmod 0644 "${STAGE_DIR}/bin/fibratus-ebpf"

cp "${REPO_ROOT}/deploy/linux/install-combined-linux.sh" "${STAGE_DIR}/"
cp "${REPO_ROOT}/deploy/linux/uninstall-combined-linux.sh" "${STAGE_DIR}/"
cp "${REPO_ROOT}/deploy/linux/fibratus-rs.service" "${STAGE_DIR}/"
cp "${REPO_ROOT}/deploy/linux/ossec-fibratus-localfile.conf" "${STAGE_DIR}/"
cp "${REPO_ROOT}/deploy/linux/ossec-clamav-localfile.conf" "${STAGE_DIR}/"
chmod 0755 "${STAGE_DIR}/install-combined-linux.sh" "${STAGE_DIR}/uninstall-combined-linux.sh"

cp "${REPO_ROOT}/deploy/linux/tray/edr-tray.py" "${STAGE_DIR}/tray/"
cp "${REPO_ROOT}/deploy/linux/tray/edr-tray.desktop" "${STAGE_DIR}/tray/"
cp "${REPO_ROOT}/deploy/linux/tray/49-fibratus-edr-tray.rules" "${STAGE_DIR}/tray/"
cp "${REPO_ROOT}/deploy/linux/tray/icons/"*.svg "${STAGE_DIR}/tray/icons/"
chmod 0755 "${STAGE_DIR}/tray/edr-tray.py"
cp "${REPO_ROOT}/deploy/linux/active-response/fibratus-contain.py" "${STAGE_DIR}/active-response/"
cp "${REPO_ROOT}/deploy/linux/active-response/fibratus-yara-scan.py" "${STAGE_DIR}/active-response/"
chmod 0755 "${STAGE_DIR}/active-response/fibratus-contain.py" "${STAGE_DIR}/active-response/fibratus-yara-scan.py"
cp "${REPO_ROOT}/deploy/linux/yara/rules/"*.yar "${STAGE_DIR}/yara/rules/"

# 2. Wazuh Manager ruleset & Active Response bundle
cp "${REPO_ROOT}/wazuh-rules/rules/0500-fibratus_rules.xml" "${STAGE_DIR}/wazuh-manager-ruleset/"
cp "${REPO_ROOT}/wazuh-rules/active-response/fibratus-active-response.xml" "${STAGE_DIR}/wazuh-manager-ruleset/active-response/"
cp "${REPO_ROOT}/wazuh-rules/install-ruleset.sh" "${STAGE_DIR}/wazuh-manager-ruleset/"
cp "${REPO_ROOT}/wazuh-rules/tests/sample_events.ndjson" "${STAGE_DIR}/wazuh-manager-ruleset/"
chmod 0755 "${STAGE_DIR}/wazuh-manager-ruleset/install-ruleset.sh"

# 3. End-user & administrator documentation + License / SBOM
"${SCRIPT_DIR}/generate-sbom.sh" "${DIST_DIR}/SBOM.cdx.json"
cp "${REPO_ROOT}/LICENSE" "${STAGE_DIR}/"
cp "${REPO_ROOT}/ACKNOWLEDGEMENTS.md" "${STAGE_DIR}/"
cp "${DIST_DIR}/SBOM.cdx.json" "${STAGE_DIR}/"
cp "${REPO_ROOT}/docs/DISTRIBUTION_GUIDE.md" "${STAGE_DIR}/docs/"
cp "${REPO_ROOT}/docs/USER_GUIDE.md" "${STAGE_DIR}/docs/"
cp "${REPO_ROOT}/docs/RULES_REFERENCE.md" "${STAGE_DIR}/docs/"
cp "${REPO_ROOT}/docs/SYSMON_DEFENDER_PARITY.md" "${STAGE_DIR}/docs/"

cat > "${STAGE_DIR}/README.txt" <<EOF
Wazuh + Fibratus-RS + ClamAV Linux Distribution Bundle (v${VERSION})
===================================================================

1. WAZUH MANAGER (load the Fibratus ruleset):
   cd wazuh-manager-ruleset
   sudo ./install-ruleset.sh

2. LINUX ENDPOINT (Debian/Ubuntu/Pop!_OS or RHEL/Rocky/Fedora):
   sudo ./install-combined-linux.sh <WAZUH_MANAGER_IP> [AGENT_NAME]

   Optional enterprise flags:
   sudo WAZUH_AGENT_GROUP="linux-edr" WAZUH_REGISTRATION_PASSWORD="secret" \\
     ./install-combined-linux.sh <WAZUH_MANAGER_IP>

See docs/DISTRIBUTION_GUIDE.md for full instructions and troubleshooting.
EOF

# 4. Create .tar.gz archive
(cd "${DIST_DIR}" && tar -czf "${BUNDLE_NAME}.tar.gz" "${BUNDLE_NAME}")

# 5. Build .deb package if dpkg-deb is available
DEB_PKG="${DIST_DIR}/fibratus-edr-wazuh_${VERSION}_amd64.deb"
if command -v dpkg-deb >/dev/null 2>&1; then
  DEB_ROOT="${DIST_DIR}/deb-stage"
  rm -rf "${DEB_ROOT}"
  mkdir -p "${DEB_ROOT}/DEBIAN" \
           "${DEB_ROOT}/usr/local/bin" \
           "${DEB_ROOT}/usr/local/lib/fibratus" \
           "${DEB_ROOT}/usr/local/share/fibratus-tray/icons" \
           "${DEB_ROOT}/etc/systemd/system" \
           "${DEB_ROOT}/etc/xdg/autostart" \
           "${DEB_ROOT}/etc/polkit-1/rules.d" \
           "${DEB_ROOT}/etc/fibratus-wazuh"
  chmod 0755 "${DEB_ROOT}/DEBIAN"

  cp "${MUSL_BIN}" "${DEB_ROOT}/usr/local/bin/fibratus-rs"
  cp "${EBPF_ELF}" "${DEB_ROOT}/usr/local/lib/fibratus/fibratus-ebpf"
  cp "${REPO_ROOT}/deploy/linux/fibratus-rs.service" "${DEB_ROOT}/etc/systemd/system/fibratus-rs.service"
  cp "${REPO_ROOT}/deploy/linux/tray/edr-tray.py" "${DEB_ROOT}/usr/local/bin/edr-tray"
  cp "${REPO_ROOT}/deploy/linux/tray/icons/"*.svg "${DEB_ROOT}/usr/local/share/fibratus-tray/icons/"
  cp "${REPO_ROOT}/deploy/linux/tray/edr-tray.desktop" "${DEB_ROOT}/etc/xdg/autostart/edr-tray.desktop"
  cp "${REPO_ROOT}/deploy/linux/tray/49-fibratus-edr-tray.rules" "${DEB_ROOT}/etc/polkit-1/rules.d/49-fibratus-edr-tray.rules"
  cp "${REPO_ROOT}/deploy/linux/ossec-fibratus-localfile.conf" "${DEB_ROOT}/etc/fibratus-wazuh/"
  cp "${REPO_ROOT}/deploy/linux/ossec-clamav-localfile.conf" "${DEB_ROOT}/etc/fibratus-wazuh/"
  chmod 0755 "${DEB_ROOT}/usr/local/bin/fibratus-rs" "${DEB_ROOT}/usr/local/bin/edr-tray"

  cat > "${DEB_ROOT}/DEBIAN/control" <<EOF
Package: fibratus-edr-wazuh
Version: ${VERSION}
Section: admin
Priority: optional
Architecture: amd64
Depends: wazuh-agent (>= 4.9.0), clamav, clamav-daemon, python3, python3-gi, gir1.2-gtk-3.0, gir1.2-ayatanaappindicator3-0.1
Maintainer: Wazuh + Fibratus Integration Team
Description: Fibratus-RS Linux eBPF EDR collector, ClamAV integration, and tray status indicator for Wazuh
EOF

  cat > "${DEB_ROOT}/DEBIAN/postinst" <<'EOF'
#!/usr/bin/env bash
set -e
mkdir -p /var/log/fibratus /var/log/clamav
touch /var/log/fibratus/events.json /var/log/clamav/clamav.log
OSSEC_CONF="/var/ossec/etc/ossec.conf"
OSSEC_CHANGED=0
if [ -f "${OSSEC_CONF}" ]; then
  if ! grep -q "/var/log/fibratus/events.json" "${OSSEC_CONF}"; then
    python3 - <<'PY'
from pathlib import Path
c = Path("/var/ossec/etc/ossec.conf")
s = Path("/etc/fibratus-wazuh/ossec-fibratus-localfile.conf").read_text()
c.write_text(c.read_text().replace("</ossec_config>", f"\n{s}\n</ossec_config>"))
PY
    OSSEC_CHANGED=1
  fi
  if ! grep -q "/var/log/clamav/clamav.log" "${OSSEC_CONF}"; then
    python3 - <<'PY'
from pathlib import Path
c = Path("/var/ossec/etc/ossec.conf")
s = Path("/etc/fibratus-wazuh/ossec-clamav-localfile.conf").read_text()
c.write_text(c.read_text().replace("</ossec_config>", f"\n{s}\n</ossec_config>"))
PY
    OSSEC_CHANGED=1
  fi
fi
systemctl daemon-reload || true
systemctl enable fibratus-rs || true
systemctl restart fibratus-rs || true
if [ "${OSSEC_CHANGED}" -eq 1 ] || ! systemctl is-active --quiet wazuh-agent; then
  systemctl restart wazuh-agent || true
fi
EOF
  chmod 0755 "${DEB_ROOT}/DEBIAN/postinst"

  dpkg-deb --build --root-owner-group "${DEB_ROOT}" "${DEB_PKG}"
  rm -rf "${DEB_ROOT}"
fi

# 5b. Build .rpm package if rpmbuild is available
RPM_PKG=""
if command -v rpmbuild >/dev/null 2>&1; then
  RPM_TOP="${DIST_DIR}/rpmbuild"
  rm -rf "${RPM_TOP}"
  mkdir -p "${RPM_TOP}"/{BUILD,RPMS,SOURCES,SPECS,SRPMS}
  cat > "${RPM_TOP}/SPECS/fibratus-edr-wazuh.spec" <<EOF
Name:           fibratus-edr-wazuh
Version:        ${VERSION}
Release:        1%{?dist}
Summary:        Fibratus-RS Linux eBPF EDR collector, ClamAV integration, and tray status indicator for Wazuh
License:        Apache-2.0
BuildArch:      x86_64
Requires:       wazuh-agent >= 4.9.0, clamav, clamd, python3, python3-gobject, gtk3

%description
Fibratus-RS Linux eBPF EDR collector, ClamAV integration, and taskbar tray status indicator for Wazuh.

%install
mkdir -p %{buildroot}/usr/local/bin %{buildroot}/usr/local/lib/fibratus %{buildroot}/usr/local/share/fibratus-tray/icons
mkdir -p %{buildroot}/etc/systemd/system %{buildroot}/etc/xdg/autostart %{buildroot}/etc/polkit-1/rules.d %{buildroot}/etc/fibratus-wazuh
install -m 0755 "${MUSL_BIN}" %{buildroot}/usr/local/bin/fibratus-rs
install -m 0644 "${EBPF_ELF}" %{buildroot}/usr/local/lib/fibratus/fibratus-ebpf
install -m 0644 "${REPO_ROOT}/deploy/linux/fibratus-rs.service" %{buildroot}/etc/systemd/system/fibratus-rs.service
install -m 0755 "${REPO_ROOT}/deploy/linux/tray/edr-tray.py" %{buildroot}/usr/local/bin/edr-tray
install -m 0644 "${REPO_ROOT}/deploy/linux/tray/icons/"*.svg %{buildroot}/usr/local/share/fibratus-tray/icons/
install -m 0644 "${REPO_ROOT}/deploy/linux/tray/edr-tray.desktop" %{buildroot}/etc/xdg/autostart/edr-tray.desktop
install -m 0644 "${REPO_ROOT}/deploy/linux/tray/49-fibratus-edr-tray.rules" %{buildroot}/etc/polkit-1/rules.d/49-fibratus-edr-tray.rules
install -m 0644 "${REPO_ROOT}/deploy/linux/ossec-fibratus-localfile.conf" %{buildroot}/etc/fibratus-wazuh/
install -m 0644 "${REPO_ROOT}/deploy/linux/ossec-clamav-localfile.conf" %{buildroot}/etc/fibratus-wazuh/

%files
/usr/local/bin/fibratus-rs
/usr/local/lib/fibratus/fibratus-ebpf
/etc/systemd/system/fibratus-rs.service
/usr/local/bin/edr-tray
/usr/local/share/fibratus-tray/icons/*.svg
/etc/xdg/autostart/edr-tray.desktop
/etc/polkit-1/rules.d/49-fibratus-edr-tray.rules
/etc/fibratus-wazuh/*.conf

%post
systemctl daemon-reload >/dev/null 2>&1 || true
systemctl enable fibratus-rs >/dev/null 2>&1 || true
systemctl restart fibratus-rs >/dev/null 2>&1 || true
EOF
  rpmbuild --define "_topdir ${RPM_TOP}" -bb "${RPM_TOP}/SPECS/fibratus-edr-wazuh.spec" >/dev/null
  RPM_BUILT="$(find "${RPM_TOP}/RPMS" -name '*.rpm' | head -n 1)"
  if [ -n "${RPM_BUILT}" ]; then
    cp "${RPM_BUILT}" "${DIST_DIR}/"
    RPM_PKG="${DIST_DIR}/$(basename "${RPM_BUILT}")"
  fi
  rm -rf "${RPM_TOP}"
fi

# 6. Build Windows release zip bundle (Wazuh Agent + Fibratus + Windows Defender + Tray + Ruleset + Docs)
WIN_BUNDLE_NAME="fibratus-wazuh-windows-x86_64-${VERSION}"
WIN_STAGE="${DIST_DIR}/${WIN_BUNDLE_NAME}"
rm -rf "${WIN_STAGE}"
mkdir -p "${WIN_STAGE}/tray" "${WIN_STAGE}/wazuh-manager-ruleset" "${WIN_STAGE}/docs"

cp "${REPO_ROOT}/deploy/windows/Install-CombinedWazuhFibratus.ps1" "${WIN_STAGE}/"
cp "${REPO_ROOT}/deploy/windows/Uninstall-CombinedWazuhFibratus.ps1" "${WIN_STAGE}/"
cp "${REPO_ROOT}/deploy/windows/fibratus.yml" "${WIN_STAGE}/"
cp "${REPO_ROOT}/deploy/windows/fibratus-containment.yml" "${WIN_STAGE}/"
cp "${REPO_ROOT}/deploy/windows/ossec-fibratus-localfile.conf" "${WIN_STAGE}/"
cp "${REPO_ROOT}/deploy/windows/ossec-fibratus-alerts-localfile.conf" "${WIN_STAGE}/"
cp "${REPO_ROOT}/deploy/windows/ossec-defender-localfile.conf" "${WIN_STAGE}/"
cp "${REPO_ROOT}/deploy/windows/tray/EdrTray.ps1" "${WIN_STAGE}/tray/"
cp "${REPO_ROOT}/LICENSE" "${WIN_STAGE}/"
cp "${REPO_ROOT}/ACKNOWLEDGEMENTS.md" "${WIN_STAGE}/"
cp "${DIST_DIR}/SBOM.cdx.json" "${WIN_STAGE}/"

cp "${REPO_ROOT}/wazuh-rules/rules/0500-fibratus_rules.xml" "${WIN_STAGE}/wazuh-manager-ruleset/"
cp "${REPO_ROOT}/wazuh-rules/install-ruleset.sh" "${WIN_STAGE}/wazuh-manager-ruleset/"
cp "${REPO_ROOT}/wazuh-rules/tests/sample_events.ndjson" "${WIN_STAGE}/wazuh-manager-ruleset/"

cp "${REPO_ROOT}/docs/DISTRIBUTION_GUIDE.md" "${WIN_STAGE}/docs/"
cp "${REPO_ROOT}/docs/USER_GUIDE.md" "${WIN_STAGE}/docs/"
cp "${REPO_ROOT}/docs/RULES_REFERENCE.md" "${WIN_STAGE}/docs/"
cp "${REPO_ROOT}/docs/SYSMON_DEFENDER_PARITY.md" "${WIN_STAGE}/docs/"

cat > "${WIN_STAGE}/README.txt" <<EOF
Wazuh + Fibratus EDR + Windows Defender Bundle (v${VERSION})
============================================================

1. WAZUH MANAGER (load the Fibratus ruleset on your Linux Wazuh Manager):
   cd wazuh-manager-ruleset
   sudo ./install-ruleset.sh

2. WINDOWS ENDPOINT (run in elevated Administrator PowerShell):
   .\\Install-CombinedWazuhFibratus.ps1 -ManagerIP "<WAZUH_MANAGER_IP>"

   Optional enterprise flags:
   .\\Install-CombinedWazuhFibratus.ps1 -ManagerIP "<WAZUH_MANAGER_IP>" -AgentGroup "windows-edr" -RegistrationPassword "secret"

See docs\\DISTRIBUTION_GUIDE.md for full instructions.
EOF

WIN_ZIP="${DIST_DIR}/${WIN_BUNDLE_NAME}.zip"
python3 - "${DIST_DIR}" "${WIN_BUNDLE_NAME}" "${WIN_ZIP}" <<'PY'
import sys, zipfile
from pathlib import Path
dist_dir, folder_name, out_zip = Path(sys.argv[1]), sys.argv[2], Path(sys.argv[3])
src_dir = dist_dir / folder_name
with zipfile.ZipFile(out_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
    for p in sorted(src_dir.rglob("*")):
        if p.is_file():
            zf.write(p, p.relative_to(dist_dir))
PY

# 7. Generate SHA256SUMS
(
  cd "${DIST_DIR}"
  FILES=("${BUNDLE_NAME}.tar.gz" "${WIN_BUNDLE_NAME}.zip" "SBOM.cdx.json")
  if [ -f "$(basename "${DEB_PKG}")" ]; then
    FILES+=("$(basename "${DEB_PKG}")")
  fi
  if [ -n "${RPM_PKG}" ] && [ -f "$(basename "${RPM_PKG}")" ]; then
    FILES+=("$(basename "${RPM_PKG}")")
  fi
  sha256sum "${FILES[@]}" > SHA256SUMS
)

echo "Distribution artifacts ready in ${DIST_DIR}:"
ls -lh "${DIST_DIR}/${BUNDLE_NAME}.tar.gz" "${WIN_ZIP}" "${DEB_PKG}" "${DIST_DIR}/SHA256SUMS"
