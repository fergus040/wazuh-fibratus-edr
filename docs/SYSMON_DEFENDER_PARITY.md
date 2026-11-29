# Windows Sysmon & Defender Parity on Linux (`fibratus-rs` + Wazuh)

This guide maps **Windows Sysmon** and **Windows Defender** telemetry to their Linux equivalents in `fibratus-rs` and Wazuh.

## 1. Sysmon Event ID Equivalence Matrix

| Sysmon Event ID | Windows Telemetry | Linux (`fibratus-rs` eBPF + `/proc`) | Wazuh Rule(s) |
| :--- | :--- | :--- | :--- |
| **ID 1: Process Create** | `CreateProcess` + `Image`, `CommandLine`, `ParentImage`, `Hashes` | `syscalls:sys_enter_execve`/`execveat` → `CreateProcess` with `exe`, `cmdline`, `cwd`, `parent_name`, `uuid`, `ancestors`, cached **SHA-256** (`process.sha256`), and OS package provenance (`process.package_verified`) | `100501`, `100510`, `100511`, `100540`, `100585` |
| **ID 3: Network Connect** | `Connect` (`DestinationIp`, `DestinationPort`) | `syscalls:sys_enter_connect` → `Connect` with `params.path` (IPv4 `ip:port` & IPv6 `[ip]:port`) | `100530` |
| **ID 5: Process Terminate** | `TerminateProcess` | `sched:sched_process_exit` → `TerminateProcess` with `params.exit_code` | `100500` |
| **ID 6: Driver Load** | `LoadModule` (`.sys` kernel driver) | `syscalls:sys_enter_finit_module` / `init_module` → `LoadDriver` | `100550` (Level 12, `T1547.006`) |
| **ID 7: Image Load** | `LoadModule` (`.dll`) | `syscalls:sys_enter_mmap` (`PROT_EXEC`, `fd >= 0`) + `/proc/<pid>/fd` → `LoadModule` | `100553` (Level 10, `T1055.001`) |
| **ID 8 / 10: Remote Thread / Process Access** | `CreateThread` / `OpenProcess` / `VirtualAlloc` | `sys_enter_ptrace`, `process_vm_writev`, anonymous RWX `mmap`/`mprotect` → `Ptrace`, `ProcessVmWrite`, `VirtualAlloc` | `100552`, `100556`, `100559` (Level 12, `T1055`) |
| **ID 11: File Create / Open / Rename** | `CreateFile` / `RenameFile` | `sys_enter_openat`, `renameat2`, `truncate`/`ftruncate` → `OpenFile`, `RenameFile`, `TruncateFile` | `100520`, `100551`, `100581`, `100582` |
| **ID 12–14: Registry Persistence** | `RegSetValue` / `RegCreateKey` | Linux persistence files: `/etc/systemd/system`, `/etc/cron*`, `/etc/ld.so.preload`, `/etc/pam.d`, `/etc/sudoers` | `100551` (Level 10, `T1547`, `T1053`) |
| **ID 22: DNS Query** | `QueryDns` | `uprobe/getaddrinfo` + `sys_enter_connect` (port 53, IPv4/IPv6) → `QueryDns` | `100554` (Level 3) |
| **ID 23 / 26: File Delete** | `DeleteFile` | `syscalls:sys_enter_unlinkat` → `DeleteFile` | `100521` (Level 10, `T1070`) |

## 2. Windows Defender Equivalence on Linux

| Defender Capability | Linux Stack Equivalent |
| :--- | :--- |
| **Behavioral EDR & Attack Surface Reduction** | `fibratus-rs` eBPF + [0500-fibratus_rules.xml](file:///home/jon/Documents/Wazuh/wazuh-rules/rules/0500-fibratus_rules.xml) (MITRE ATT&CK rules) |
| **File Integrity & Tamper Protection** | Wazuh **FIM (`syscheck`)** + `fibratus-rs` `OpenFile` / `DeleteFile` rules (`100520`, `100521`, `100551`) |
| **Signature / Malware Scanning** | **ClamAV** (`clamav` + `clamav-daemon`) wired into [install-combined-linux.sh](file:///home/jon/Documents/Wazuh/deploy/linux/install-combined-linux.sh) and the Docker lab via [ossec-clamav-localfile.conf](file:///home/jon/Documents/Wazuh/deploy/linux/ossec-clamav-localfile.conf), using Wazuh's built-in `0075-clamav_decoders.xml` and `0320-clam_av_rules.xml` (`52500`–`52599`) |

## 3. High-Signal Filtering (`--high-signal`)

To prevent high-volume read-only `.so` / `/proc` opens and `fork`/`exit` churn from saturating Wazuh's agent event buffer, run `fibratus-rs` with `--high-signal` (enabled by default in [entrypoint.sh](file:///home/jon/Documents/Wazuh/deploy/docker/linux-agent/entrypoint.sh)).

## 4. Performance Notes for SHA-256 Hashing

`fibratus-core` hashes `process.exe` on `CreateProcess` using a bounded `(st_dev, st_ino, st_mtime)` cache (`HashCache`, 4096 entries) so common binaries (`/usr/bin/bash`, `/usr/bin/ps`) are hashed only once.
