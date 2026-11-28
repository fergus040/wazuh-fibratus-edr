# User & Operator Guide

## 1. Prerequisites (Pop!_OS 24.04)

- **Docker Engine + Docker Compose v2** (`docker compose version`)
- **Rust toolchain** (for building/testing `fibratus-rs`): `curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh`
- **External Windows Host/VM** with network reachability to your Pop!_OS machine on TCP ports `1514` and `1515`.

## 2. Starting & Stopping the Local Test Lab

```bash
# Start Wazuh Manager, Indexer, Dashboard, and Linux Agent
./scripts/lab.sh up

# Check running containers and display your Pop!_OS IP for the Windows agent
./scripts/lab.sh status

# Open the Wazuh Dashboard in your browser
# URL: http://localhost:5601

# Pause or stop the lab
./scripts/lab.sh stop   # preserves containers
./scripts/lab.sh down   # removes containers, keeps volumes
```

## 3. Connecting Your External Windows Host / VM

1. Run `./scripts/lab.sh status` on Pop!_OS to get your Pop!_OS LAN/bridge IP (e.g. `192.168.1.50`).
2. Copy `deploy/windows/` to your Windows host/VM.
3. Open **Administrator PowerShell** and run:
   ```powershell
   .\Install-CombinedWazuhFibratus.ps1 -ManagerIP "192.168.1.50"
   ```
4. Both `Fibratus` and `WazuhSvc` services will start and send JSON telemetry to your Pop!_OS Wazuh Manager.

## 4. Deploying on a Native Linux Host

1. Build `fibratus-rs`:
   ```bash
   cd fibratus-rs
   cargo build --release -p fibratus-core
   ```
2. Run the combined installer:
   ```bash
   sudo ./deploy/linux/install-combined-linux.sh <WAZUH_MANAGER_IP>
   ```
3. Verify both services:
   ```bash
   sudo systemctl status fibratus-rs wazuh-agent
   ```
