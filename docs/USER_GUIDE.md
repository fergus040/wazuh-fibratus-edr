# Operator & User Guide

This guide covers deploying the **Wazuh + Fibratus EDR** clients to any Wazuh Manager, as well as running the optional local Docker Compose test lab.

## 1. Production / Existing Wazuh Deployment

See [DISTRIBUTION_GUIDE.md](file:///home/jon/Documents/Wazuh/docs/DISTRIBUTION_GUIDE.md) for full instructions on:
- Loading [0500-fibratus_rules.xml](file:///home/jon/Documents/Wazuh/wazuh-rules/rules/0500-fibratus_rules.xml) onto your Wazuh Manager (`sudo ./wazuh-rules/install-ruleset.sh`).
- Deploying to **Debian/Ubuntu/Pop!_OS** and **RHEL/Rocky/AlmaLinux/Fedora** endpoints via [install-combined-linux.sh](file:///home/jon/Documents/Wazuh/deploy/linux/install-combined-linux.sh) or the `.deb` package.
- Deploying to **Windows** endpoints via [Install-CombinedWazuhFibratus.ps1](file:///home/jon/Documents/Wazuh/deploy/windows/Install-CombinedWazuhFibratus.ps1).

## 2. Taskbar Status Tray (`edr-tray` / `EdrTray.ps1`)

Both Linux and Windows clients include a unified taskbar tray icon summarizing the 3 endpoint security services (`wazuh-agent` / `WazuhSvc`, `fibratus-rs` / `Fibratus`, and `clamav-daemon` / `WinDefend`):
- **Green check**: All 3 services running
- **Yellow caution**: 1 or 2 services running
- **Red exclamation**: All 3 services down
- **Gray disabled**: All 3 services disabled

Click the icon to open the status drawer (showing `Agent Status: Enabled | Disabled` and each service's state).

## 3. Optional Local Docker Compose Test Lab

Prerequisites: Docker Engine + Compose v2 (`docker compose version`), and Rust (`rustup`) if building `fibratus-rs` from source.

```bash
# Start Wazuh Manager, Indexer, Dashboard, and Linux eBPF Agent
./scripts/lab.sh up

# Check container status and host LAN IP (for external Windows test VMs)
./scripts/lab.sh status

# Open the Wazuh Dashboard: http://localhost:5601

# Pause or stop the lab
./scripts/lab.sh stop   # preserves containers
./scripts/lab.sh down   # removes containers, keeps volumes
```
