# Distribution & Enterprise Deployment Guide

This guide explains how to deploy the **Wazuh + Fibratus-RS + ClamAV** Linux endpoint agent and the **Fibratus Wazuh Manager Ruleset** to any production or customer Wazuh environment.

---

## Part 1: Wazuh Manager Setup (Load the Ruleset)

The Fibratus integration uses Wazuh's built-in `json` and `clamd` decoders, so **no custom decoders or Wazuh source patches are required**.

### Option A: Automated Ruleset Install
On your **Wazuh Manager** server, extract the release bundle and run:

```bash
cd wazuh-manager-ruleset
sudo ./install-ruleset.sh
```

### Option B: Manual Ruleset Install
1. Copy `wazuh-manager-ruleset/0500-fibratus_rules.xml` to `/var/ossec/etc/rules/0500-fibratus_rules.xml`.
2. Set ownership and permissions:
   ```bash
   sudo chown root:wazuh /var/ossec/etc/rules/0500-fibratus_rules.xml
   sudo chmod 0640 /var/ossec/etc/rules/0500-fibratus_rules.xml
   ```
3. Verify rules with `wazuh-logtest`:
   ```bash
   sudo /var/ossec/bin/wazuh-logtest < wazuh-manager-ruleset/sample_events.ndjson
   ```
   Expected matches: Rules `100510`, `100511`, `100520`, `100530`, `100550`, `100551`, `100552`.
4. Restart the manager:
   ```bash
   sudo systemctl restart wazuh-manager
   ```

---

## Part 2: Linux Endpoint Installation

Supported distributions:
- **Debian / Ubuntu / Pop!_OS** (`apt`)
- **RHEL / Rocky / AlmaLinux / Fedora** (`dnf` / `yum`)
- **Kernel requirement**: Linux `>= 5.8` on `x86_64` with BTF (`/sys/kernel/btf/vmlinux`) and `tracefs` (`/sys/kernel/tracing/events`).

### Option A: Portable Release Tarball (Recommended)

```bash
tar -xzf fibratus-wazuh-linux-x86_64-*.tar.gz
cd fibratus-wazuh-linux-x86_64-*
sudo ./install-combined-linux.sh <WAZUH_MANAGER_IP> [AGENT_NAME]
```

#### Enterprise Fleet Environment Variables
When deploying to production Wazuh Managers that use agent groups or `authd` registration passwords:

```bash
sudo WAZUH_AGENT_GROUP="linux-edr" \
     WAZUH_REGISTRATION_PASSWORD="YourAuthdPassword" \
     ./install-combined-linux.sh 10.20.30.40 "$(hostname)"
```

| Variable | Purpose | Default |
| :--- | :--- | :--- |
| `WAZUH_VERSION` | Upstream Wazuh Agent package version | `4.9.2` |
| `WAZUH_AGENT_GROUP` | Wazuh agent group assigned at enrollment | *(empty / `default`)* |
| `WAZUH_REGISTRATION_PASSWORD` | `authd` enrollment password (`-P` + `/var/ossec/etc/authd.pass`) | *(empty)* |

### Option B: Debian/Ubuntu `.deb` Package (MDM / Ansible / APT Repo)

```bash
sudo apt-get update
sudo apt-get install -y ./fibratus-edr-wazuh_*_amd64.deb
```
*(After installing the `.deb`, configure `<address>` in `/var/ossec/etc/ossec.conf`, enroll with `agent-auth` if needed, and restart `wazuh-agent`.)*

### In-Place Upgrades (Zero-Loss Event Stream)

To upgrade `fibratus-rs`, `fibratus-ebpf`, and `edr-tray` on a running endpoint without re-enrolling or interrupting `wazuh-agent`:

- **Linux (Tarball)**:
  ```bash
  sudo ./install-combined-linux.sh --upgrade
  ```
- **Linux (`.deb`)**:
  ```bash
  sudo apt-get install -y ./fibratus-edr-wazuh_<new_ver>_amd64.deb
  ```
- **Windows (PowerShell)**:
  ```powershell
  .\Install-CombinedWazuhFibratus.ps1 -Upgrade
  ```
`wazuh-agent` keeps its `client.keys` and `logcollector` file-offset bookmark, and is only restarted if `ossec.conf` changed.

---

## Part 3: End-User Desktop Guide (Services & Taskbar Tray)

After installation, three systemd services start automatically on boot:
1. **`wazuh-agent`** — Sends security alerts and inventory to your Wazuh Manager.
2. **`fibratus-rs`** — Pure-Rust eBPF kernel telemetry (`--high-signal` mode with SHA-256 binary hashing).
3. **`clamav-daemon`** (or `clamd@scan` on RHEL/Fedora) — ClamAV antivirus engine.

### Taskbar Status Icon (`edr-tray`)
The installer starts **`edr-tray`** immediately and configures `/etc/xdg/autostart/edr-tray.desktop` for future logins:

- **Green Check**: All 3 services (`wazuh-agent`, `fibratus-rs`, `clamav-daemon`) are `active`.
- **Yellow Caution**: 1 or 2 services are `active` (degraded).
- **Red Exclamation**: All 3 services are down while enabled.
- **Gray Disabled**: All 3 services are `disabled`.

Clicking the icon opens a drawer showing **`Agent Status: Enabled | Disabled`** at the top, followed by the live status of each service.

---

## Part 5: Windows Endpoint & Defender Integration

The Windows bundle (`fibratus-wazuh-windows-x86_64-<VERSION>.zip`) installs **Wazuh Agent** + **Fibratus EDR**, wires **Windows Defender** (`Microsoft-Windows-Windows Defender/Operational` via `eventchannel`) into `ossec.conf`, and launches the Windows taskbar tray indicator (`EdrTray.ps1`) monitoring `WazuhSvc`, `Fibratus`, and `WinDefend`.

```powershell
Expand-Archive .\fibratus-wazuh-windows-x86_64-*.zip -DestinationPath .\fibratus-wazuh-win
cd .\fibratus-wazuh-win\fibratus-wazuh-windows-x86_64-*
.\Install-CombinedWazuhFibratus.ps1 `
  -ManagerIP "10.20.30.40" `
  -AgentGroup "windows-edr" `
  -RegistrationPassword "YourAuthdPassword"
```

---

## Part 6: Hybrid Containment (Active Response)

- **Windows (Sub-millisecond Native Fibratus)**:
  [fibratus-containment.yml](file:///home/jon/Documents/Wazuh/deploy/windows/fibratus-containment.yml) runs inline in Fibratus ETW to immediately `kill` Office-spawned shells (`WINWORD.EXE` → `powershell.exe`) and credential dumpers (`mimikatz.exe`, `procdump.exe`) while still forwarding the JSON alert to Wazuh.
- **Linux & Cross-Host (Wazuh Active Response)**:
  [fibratus-active-response.xml](file:///home/jon/Documents/Wazuh/wazuh-rules/active-response/fibratus-active-response.xml) triggers [fibratus-contain.py](file:///home/jon/Documents/Wazuh/deploy/linux/active-response/fibratus-contain.py) (`/var/ossec/active-response/bin/fibratus-contain`) on Level 12 rules **`100511`**, **`100550`**, and **`100552`**:
  - **`kill`**: Verifies `pid > 1` and `/proc/<pid>/comm` match before sending `SIGKILL`.
  - **`quarantine`**: Moves dropped binaries from `/tmp/`, `/dev/shm/`, `/var/tmp/`, or `/home/` into `/var/ossec/quarantine/fibratus/` (`chmod 0000`).
  - **`isolate`** (pass `extra_args: ["isolate"]`): Applies `nftables` (or `iptables` fallback) host isolation allowing only loopback and Wazuh Manager ports `1514`/`1515`, rolled back automatically on `command: "delete"`.

---

## Part 7: Troubleshooting

- **Check service logs**:
  ```bash
  sudo journalctl -u fibratus-rs -n 50 --no-pager
  sudo tail -n 50 /var/ossec/logs/ossec.log
  ```
- **GNOME desktop missing tray icon**: Install the AppIndicator extension (`gnome-shell-extension-appindicator`).
- **Verify live eBPF events**:
  ```bash
  sudo tail -n 5 /var/log/fibratus/events.json
  ```
