# Architecture: Wazuh + Fibratus EDR Integration

## 1. Design Principles

1. **Upstream Wazuh Compatibility**:
   Neither the Windows nor the Linux deployment forks or patches the core Wazuh C/C++ agent. Fibratus (on Windows) and `fibratus-rs` (on Linux) write **newline-delimited JSON (NDJSON)** to a local log file, and the standard Wazuh Agent reads it via `<localfile><log_format>json</log_format>...</localfile>`.
2. **Cross-Platform Schema Parity**:
   Windows Fibratus (ETW) and Linux `fibratus-rs` (eBPF + `/proc`) emit a unified JSON envelope so a single set of Wazuh decoders and cross-platform rules can process events from both OSes, while preserving OS-specific metadata under `os_meta`.
3. **Security & Memory Safety on Linux**:
   `fibratus-rs` is written in Rust using `aya` (pure-Rust eBPF loader and kernel probes, no C/libbpf FFI in userspace) and safe `/proc` parsing, minimizing privilege surface and memory-safety risks.
4. **Reproducibility & Regression Safety**:
   Every build runs automated schema, enrichment, and rule-matching regression tests (`./scripts/run-regressions.sh`).

## 2. Telemetry Flow

```text
+-----------------------------------+       +-----------------------------------+
|        Windows Host / VM          |       |       Linux Host / Container      |
|                                   |       |                                   |
|  [ETW Kernel Providers]           |       |  [Linux Kernel eBPF Tracepoints]  |
|           |                       |       |           |                       |
|           v                       |       |           v                       |
|  [Fibratus (Go/ETW)]              |       |  [fibratus-rs (Rust + aya)]       |
|           |                       |       |           | (/proc enrichment)    |
|           v                       |       |           v                       |
|  C:\ProgramData\Fibratus\         |       |  /var/log/fibratus/events.json    |
|           events.json             |       |           |                       |
|           | (localfile: json)     |       |           | (localfile: json)     |
|           v                       |       |           v                       |
|  [Wazuh Agent (Windows)]          |       |  [Wazuh Agent (Linux)]            |
+-----------------|-----------------+       +-----------------|-----------------+
                  |  TCP 1514 (events) / 1515 (enroll)        |
                  +---------------------+---------------------+
                                        |
                                        v
                     +-------------------------------------+
                     |   Pop!_OS Docker Compose Test Lab   |
                     |  - wazuh.manager (1514,1515,55000)  |
                     |  - wazuh.indexer (9200)             |
                     |  - wazuh.dashboard (443)            |
                     +-------------------------------------+
```

## 3. Unified JSON Event Envelope

Both Windows Fibratus (configured via template/JSON filament or output sink) and `fibratus-rs` emit events conforming to the schema below:

```json
{
  "integration": "fibratus",
  "schema_version": "1.0",
  "seq": 42,
  "timestamp": "2026-11-27T20:15:00.123456Z",
  "host": {
    "hostname": "workstation-01",
    "os": "linux",
    "arch": "x86_64"
  },
  "event": {
    "category": "process",
    "name": "CreateProcess",
    "tid": 12450,
    "pid": 12450,
    "ppid": 1024,
    "uid": 1000,
    "username": "jon"
  },
  "process": {
    "name": "curl",
    "exe": "/usr/bin/curl",
    "cmdline": "curl -s https://example.com/payload.sh",
    "cwd": "/home/jon",
    "parent_name": "bash",
    "parent_exe": "/usr/bin/bash"
  },
  "params": {
    "comm": "curl"
  }
}
```

### Event Categories Mapped Across Windows & Linux

| Category | Windows (ETW) | Linux (`fibratus-rs` eBPF) |
| :--- | :--- | :--- |
| `process` | `CreateProcess`, `TerminateProcess` | `sched_process_exec`, `sched_process_exit`, `sched_process_fork` |
| `file` | `CreateFile`, `WriteFile`, `DeleteFile`, `RenameFile` | `sys_enter_openat`, `sys_enter_unlinkat`, `sys_enter_renameat2` |
| `network` | `Connect`, `Accept`, `Send`, `Recv`, `DnsQuery` | `sys_enter_connect`, `sys_enter_accept4`, `tcp_set_state` |
| `image` | `LoadImage`, `UnloadImage` | `sys_enter_init_module`, `mmap` (EXEC) |
| `config` | `RegSetValue`, `RegCreateKey` | `/etc` or `sysctl` / `ptrace` sensitive ops |
