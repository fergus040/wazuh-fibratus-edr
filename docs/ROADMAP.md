# Project Roadmap

## Phase 1: Test Environment & Combined Deployment (Complete)
- [x] Repository structure and architecture documentation
- [x] Docker Compose Wazuh Manager + Indexer + Dashboard + Linux eBPF Agent (`deploy/docker/`)
- [x] Easy start/stop/status/reset CLI (`scripts/lab.sh`, `Makefile`)
- [x] Windows combined Wazuh + Fibratus + Defender deployment scripts (`deploy/windows/`)
- [x] Linux multi-distro combined Wazuh + Fibratus-RS + ClamAV deployment scripts (`deploy/linux/`)
- [x] Borderless, OS-themed taskbar status tray with Start/Stop controls (`edr-tray.py`, `EdrTray.ps1`)
- [x] In-place `--upgrade` / `-Upgrade` and clean uninstallers

## Phase 2: `fibratus-rs` Core & Regression Harness (Complete)
- [x] `fibratus-common`: Unified event schema, JSON serialization, Windows/Linux parity fixtures
- [x] `fibratus-core`: `/proc` process tree enrichment, cached SHA-256 binary hashing, NDJSON rotating log sink, `--high-signal` filter
- [x] Regression test suite (`scripts/run-regressions.sh`) + GitHub Actions CI (`.github/workflows/ci.yml`)

## Phase 3: `fibratus-ebpf` Kernel Probes (`aya`) (Complete)
- [x] Process lifecycle tracepoints (`sched_process_exec`, `sched_process_exit`, `sched_process_fork`)
- [x] File activity tracepoints (`sys_enter_openat`, `sys_enter_unlinkat`)
- [x] Network connection tracepoints (`sys_enter_connect` IPv4)
- [x] Privilege / `ptrace` / kernel module probes (`sys_enter_ptrace`, `sys_enter_finit_module`, `sys_enter_init_module`)
- [x] Static `x86_64-unknown-linux-musl` build (`scripts/build-ebpf.sh`)

## Phase 4: Wazuh Rules, Packaging & Documentation (Complete)
- [x] Built-in Wazuh `json` & `clamd` decoder integration + custom rules (`0500-fibratus_rules.xml`, IDs `100500`–`100552`)
- [x] `wazuh-logtest` regression fixtures validating rule hits for both Windows and Linux events
- [x] Complete Operator, Distribution, Rules Reference, and Sysmon/Defender Parity documentation
- [x] Release packager (`scripts/package-release.sh` → `.tar.gz`, `.zip`, `.deb`, CycloneDX `SBOM.cdx.json`, `SHA256SUMS`)

## Phase 5: Remaining & Future Work (Not Yet Completed)
- [ ] **Live Windows Side-by-Side Verification**: Run `Install-CombinedWazuhFibratus.ps1` and `EdrTray.ps1` on a live Windows 10/11/Server host/VM and verify end-to-end Windows ETW + Defender alerts in the Wazuh Dashboard
- [ ] **Sysmon ID 7 (`ImageLoad`)**: Add eBPF `mmap` (`PROT_EXEC`) probe for anomalous `.so` library loads outside `/lib` and `/usr/lib`
- [ ] **Sysmon ID 22 (`DnsQuery`)**: Add eBPF DNS query capture (UDP/53 or `getaddrinfo` uprobe)
- [ ] **IPv6 `connect()` Decoding**: Extend `sys_enter_connect` to extract `sockaddr_in6` addresses alongside IPv4
- [ ] **ARM64 (`aarch64`) Support**: Verify/adapt tracepoint field offsets in `fibratus-ebpf` for `aarch64` Linux hosts
- [ ] **Native `.rpm` Package & `fibratus.yml` Config File**: Add `.rpm` generation in `package-release.sh` and optional YAML config file loading in `fibratus-core`
