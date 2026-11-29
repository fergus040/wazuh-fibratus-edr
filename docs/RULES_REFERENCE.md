# Wazuh Rules Reference for Fibratus EDR

Rules live in [0500-fibratus_rules.xml](file:///home/jon/Documents/Wazuh/wazuh-rules/rules/0500-fibratus_rules.xml) and decoders in [0500-fibratus_decoders.xml](file:///home/jon/Documents/Wazuh/wazuh-rules/decoders/0500-fibratus_decoders.xml).

| Rule ID | Level | Trigger Condition | MITRE ATT&CK |
| :--- | :--- | :--- | :--- |
| `100500` | 0 | Base grouping rule (`integration == "fibratus"`) | — |
| `100501` | 3 | Process creation (`CreateProcess`) baseline | — |
| `100510` | 10 | Download/LOLBin execution (`curl`, `wget`, `certutil`, `bitsadmin`, `mshta`, `regsvr32`) | T1105 |
| `100511` | 12 | Web server or Office app spawning a command shell | T1059 |
| `100520` | 10 | Access to `/etc/shadow`, `/etc/sudoers`, `/root/.ssh/authorized_keys` | T1003, T1098 |
| `100521` | 10 | Deletion of `/var/log/`, `/var/ossec/logs/`, or `Security.evtx` | T1070 |
| `100530` | 8 | Outbound network connection from `nc`, `ncat`, `socat`, `python`, `powershell`, etc. | T1071 |
| `100540` | 7 | Root (`uid=0`) execution of `whoami`, `id`, `uname`, `iptables`, `ufw` | T1082 |
| `100550` | 12 | Linux kernel module / driver load (`LoadDriver` via `finit_module`/`init_module`) | T1547.006, T1014 |
| `100551` | 10 | Linux persistence path access (`/etc/systemd/system`, `/etc/cron*`, `/etc/ld.so.preload`, `/etc/pam.d`) | T1547, T1053 |
| `100552` | 12 | `Ptrace` process injection / debugging | T1055 |
| `100553` | 10 | Executable module loaded from `/tmp/`, `/dev/shm/`, or `/var/tmp/` (`LoadModule`) | T1055.001 |
| `100554` | 3 | DNS query (`QueryDns`) telemetry | — |
| `100555` | 12 | Fileless `memfd_create` payload creation (`MemfdCreate`) | T1620 |
| `100556` | 12 | Cross-process memory write (`process_vm_writev`) | T1055 |
| `100557` | 12 | Privilege escalation (`setuid`/`setgid`/`setresuid`/`setreuid`/`capset` to root) | T1068, T1548 |
| `100558` | 10 | eBPF program load (`bpf()` `BPF_PROG_LOAD`) | T1014 |
| `100559` | 12 | Anonymous RWX executable memory allocation (`VirtualAlloc` via `mmap`/`mprotect`) | T1055, T1620 |
| `100560` | 3 | Windows Fibratus v3.1.1 Event Log alert parent (`win.system.providerName == Fibratus`) | — |
| `100561` | 6 | Windows Fibratus low/medium severity alert | — |
| `100562` | 10 | Windows Fibratus high severity alert | — |
| `100563` | 13 | Windows Fibratus critical alert | — |
| `100564` | 12 | Windows Fibratus YARA detection | T1055 |
| `100565`–`100567` | 12 | Windows Fibratus MITRE `labels.technique.id` mapping (`T1003`, `T1055`, `T1059`) | T1003, T1055, T1059 |
| `100570` | 14 | Correlation: Web/Office shell (`100511`) → credential access (`100520`) within 120s | T1059, T1003 |
| `100571` | 14 | Correlation: Web/Office shell (`100511`) → outbound C2 (`100530`) within 120s | T1059, T1071 |
| `100572` | 15 | Correlation: Fileless `memfd_create` (`100555`) → outbound connection (`100530`) same `process.uuid` | T1620, T1071 |
| `100573` | 14 | Correlation: Privilege escalation (`100557`) → persistence write (`100551`) within 180s | T1068, T1547 |
| `100580` | 13 | Event-triggered Linux YARA detection (`fibratus-yara-scan`) | T1055, T1027 |
| `100581` | 10 | Sensitive Linux file rename (`RenameFile`) | T1036, T1070 |
| `100582` | 12 | Log truncation to 0 bytes (`TruncateFile`) | T1070.002 |
| `100585` | 8 | Unmanaged/unverified Linux binary executed from `/tmp/`, `/dev/shm/`, `/var/tmp/`, or `/home/` (`package_verified == false`) | T1204.002 |
| `100590` | 12 | Sensor tamper: `/var/log/fibratus/events.json` deleted/modified | T1070.002, T1562.001 |
| `100591` | 12 | Sensor tamper: command-line attempt to stop/disable/kill `fibratus`, `clamav-daemon`, or `wazuh-agent` | T1562.001, T1489 |
| `100592` | 12 | Sensor tamper: `systemd` reports `fibratus-rs`, `clamav-daemon`, `clamd@scan`, or `wazuh-agent` stopped/failed | T1562.001 |
| `100593` | 12 | Sensor tamper: Windows SCM Event ID 7036 reports `Fibratus`, `Wazuh`/`Wazuh Agent`, or `Microsoft Defender Antivirus Service` stopped | T1562.001 |
| `100594` | 13 | Sensor tamper: direct `kill`/`tgkill` syscall targeting a protected Linux sensor PID (`SensorKillAttempt`) | T1562.001 |
| `100595` | 10 | Sensor health: eBPF ring buffer dropped kernel events (`DroppedEvents`) | T1562.001 |

## Testing Rules Locally

With the Docker lab running, feed sample events into `wazuh-logtest`:

```bash
./scripts/lab.sh logtest < wazuh-rules/tests/sample_events.ndjson
```
