# Wazuh + Fibratus Kernel EDR Add-On

An open-source **kernel-level Endpoint Detection & Response (EDR) add-on for Wazuh**, based on [Fibratus](https://github.com/rabbitstack/fibratus), providing unified behavioral telemetry across **Windows** and **Linux** without modifying the upstream Wazuh Agent or Manager codebase.

- **Linux (`fibratus-rs`)**: Pure-Rust eBPF tracepoint collector (`aya`), `/proc` process-tree enrichment, cached SHA-256 binary hashing, ClamAV antivirus integration, and a unified taskbar status tray.
- **Windows**: Fibratus ETW kernel telemetry + Windows Defender (`eventchannel`) integration + unified taskbar status tray.
- **Wazuh Manager Ruleset**: Cross-platform detection rules (`100500`–`100599`) mapped to MITRE ATT&CK, compatible with **any** Wazuh 4.x Manager.

---

## Supported Operating Systems

| Platform | Supported Distributions / Versions | Architecture & Requirements | Telemetry & AV Stack |
| :--- | :--- | :--- | :--- |
| **Linux (Debian family)** | Ubuntu 22.04 / 24.04+, Pop!_OS 22.04 / 24.04+, Debian 11 / 12+ | `x86_64`, Kernel `>= 5.8` (BTF + `tracefs`) | `fibratus-rs` (static `musl` eBPF) + `wazuh-agent` + `clamav` |
| **Linux (RHEL family)** | RHEL 8 / 9+, Rocky Linux 8 / 9+, AlmaLinux 8 / 9+, Fedora 39+ | `x86_64`, Kernel `>= 5.8` (BTF + `tracefs`) | `fibratus-rs` (static `musl` eBPF) + `wazuh-agent` + `clamd` |
| **Windows** | Windows 10, Windows 11, Windows Server 2019 / 2022 | `x86_64`, PowerShell 5.1+ | Fibratus (ETW) + `wazuh-agent` + Windows Defender |

---

## Deploying to Your Wazuh Instance

You can deploy the clients and ruleset to **any existing Wazuh Manager** (production, cloud, or local).

### 1. Load the Ruleset on Your Wazuh Manager
```bash
cd wazuh-rules
sudo ./install-ruleset.sh
```
*(Or copy [0500-fibratus_rules.xml](file:///home/jon/Documents/Wazuh/wazuh-rules/rules/0500-fibratus_rules.xml) to `/var/ossec/etc/rules/` and restart `wazuh-manager`.)*

### 2. Deploy to Linux Endpoints
Build or download the release bundle (`make package` generates `dist/fibratus-wazuh-linux-x86_64-<ver>.tar.gz` and `.deb`), then run:
```bash
sudo ./deploy/linux/install-combined-linux.sh <WAZUH_MANAGER_IP> [AGENT_NAME]
```
Supports enterprise enrollment flags `WAZUH_AGENT_GROUP` and `WAZUH_REGISTRATION_PASSWORD`. See [docs/DISTRIBUTION_GUIDE.md](file:///home/jon/Documents/Wazuh/docs/DISTRIBUTION_GUIDE.md).

### 3. Deploy to Windows Endpoints
Run in an elevated Administrator PowerShell session:
```powershell
.\deploy\windows\Install-CombinedWazuhFibratus.ps1 -ManagerIP "<WAZUH_MANAGER_IP>"
```
Supports `-AgentGroup` and `-RegistrationPassword`.

---

## Local Development & Test Lab (Optional)

The repository includes an optional Docker Compose test lab (`deploy/docker/`) for developing `fibratus-rs` and testing rules locally:

```bash
# Start Wazuh Manager, Indexer, Dashboard (http://localhost:5601), and a Linux eBPF Agent
./scripts/lab.sh up

# Run XML, schema, Rust, tray, and wazuh-logtest regressions
./scripts/run-regressions.sh

# Build static musl + eBPF binaries and distribution bundles (.tar.gz, .zip, .deb)
./scripts/build-ebpf.sh
./scripts/package-release.sh
```

---

## Documentation

- [Distribution & Enterprise Deployment Guide](file:///home/jon/Documents/Wazuh/docs/DISTRIBUTION_GUIDE.md)
- [Windows Sysmon & Defender Parity Matrix](file:///home/jon/Documents/Wazuh/docs/SYSMON_DEFENDER_PARITY.md)
- [Wazuh Rules Reference](file:///home/jon/Documents/Wazuh/docs/RULES_REFERENCE.md)
- [System Architecture](file:///home/jon/Documents/Wazuh/docs/ARCHITECTURE.md)
- [Operator User Guide](file:///home/jon/Documents/Wazuh/docs/USER_GUIDE.md)
- [Testing & Regressions](file:///home/jon/Documents/Wazuh/docs/TESTING_AND_REGRESSIONS.md)
- [Project Roadmap](file:///home/jon/Documents/Wazuh/docs/ROADMAP.md)
