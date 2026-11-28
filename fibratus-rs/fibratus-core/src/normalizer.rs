//! Event normalization from kernel [`RawKernelEvent`] to unified [`FibratusEvent`].
//!
//! Maps Linux eBPF tracepoint events onto the canonical cross-platform event names
//! used by Windows Fibratus so Wazuh rules apply uniformly across both OSes.

use crate::proc_enrich::ProcSnapshot;
use chrono::{DateTime, Utc};
use fibratus_common::schema::{
    EventCategory, EventMetadata, FibratusEvent, HostInfo, ProcessContext, SCHEMA_VERSION,
};
use fibratus_common::{RawEventKind, RawKernelEvent};
use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr};

/// Processes excluded by default to prevent telemetry feedback loops.
const EXCLUDED_COMMS: &[&str] = &[
    "fibratus-rs",
    "wazuh-agentd",
    "wazuh-logcollec",
    "ossec-agentd",
];

/// Returns `true` if the kernel `comm` name should be filtered out to avoid self-noise.
pub fn should_exclude_comm(comm: &str) -> bool {
    EXCLUDED_COMMS.iter().any(|&excluded| excluded == comm)
}

/// Linux `openat` write/create/truncate flags (`O_WRONLY | O_RDWR | O_CREAT | O_TRUNC`).
const OPEN_WRITE_MASK: i64 = 0x1 | 0x2 | 0x40 | 0x200;

/// High-signal EDR filter to avoid saturating Wazuh's agent queue with noisy
/// read-only `/proc`/`/sys`/`.so` opens, local `AF_UNIX` IPC, and `fork`/`exit` churn.
pub fn is_high_signal_event(raw: &RawKernelEvent) -> bool {
    match RawEventKind::from_u32(raw.kind) {
        Some(RawEventKind::ProcessExec)
        | Some(RawEventKind::FileDelete)
        | Some(RawEventKind::Ptrace)
        | Some(RawEventKind::ModuleLoad)
        | Some(RawEventKind::MemfdCreate)
        | Some(RawEventKind::ProcessVmWrite) => true,
        Some(RawEventKind::PrivilegeChange) => raw.arg0 == 0 && raw.uid != 0,
        Some(RawEventKind::BpfSyscall) => raw.arg0 == 5, // BPF_PROG_LOAD
        Some(RawEventKind::NetConnect) => {
            let family = ((raw.arg0 as u64) >> 48) as u16;
            family == 2 || family == 10
        }
        Some(RawEventKind::DnsQuery) => {
            if raw.arg0 != 0 {
                let family = ((raw.arg0 as u64) >> 48) as u16;
                family == 2 || family == 10
            } else {
                !cstr_bytes_to_string(&raw.path).is_empty()
            }
        }
        Some(RawEventKind::ImageLoad) => {
            let path = cstr_bytes_to_string(&raw.path);
            !path.is_empty()
                && !path.starts_with("/lib/")
                && !path.starts_with("/usr/lib/")
                && !path.starts_with("/usr/lib64/")
                && !path.starts_with("/lib64/")
        }
        Some(RawEventKind::FileOpen) => {
            let path = cstr_bytes_to_string(&raw.path);
            if path.starts_with("/etc/shadow")
                || path.starts_with("/etc/sudoers")
                || path.starts_with("/root/.ssh")
                || path.starts_with("/var/ossec/etc")
                || path.starts_with("/var/log/fibratus")
            {
                return true;
            }
            // Persistence directories: only emit on write/create/truncate (skip systemd read-only lookups)
            (raw.arg0 & OPEN_WRITE_MASK) != 0
                && (path.starts_with("/etc/systemd/system")
                    || path.starts_with("/etc/cron")
                    || path.starts_with("/etc/ld.so.preload")
                    || path.starts_with("/etc/pam.d"))
        }
        Some(RawEventKind::ProcessFork) | Some(RawEventKind::ProcessExit) | None => false,
    }
}

/// Converts a NUL-terminated `[u8]` kernel buffer into a Rust `String`.
pub fn cstr_bytes_to_string(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

/// Maps [`RawEventKind`] to `(EventCategory, canonical_event_name)`.
pub fn map_kind(kind: u32) -> (EventCategory, &'static str) {
    match RawEventKind::from_u32(kind) {
        Some(RawEventKind::ProcessExec) => (EventCategory::Process, "CreateProcess"),
        Some(RawEventKind::ProcessExit) => (EventCategory::Process, "TerminateProcess"),
        Some(RawEventKind::ProcessFork) => (EventCategory::Process, "ForkProcess"),
        Some(RawEventKind::FileOpen) => (EventCategory::File, "OpenFile"),
        Some(RawEventKind::FileDelete) => (EventCategory::File, "DeleteFile"),
        Some(RawEventKind::NetConnect) => (EventCategory::Network, "Connect"),
        Some(RawEventKind::Ptrace) => (EventCategory::Process, "Ptrace"),
        Some(RawEventKind::ModuleLoad) => (EventCategory::Image, "LoadModule"),
        Some(RawEventKind::ImageLoad) => (EventCategory::Image, "LoadImage"),
        Some(RawEventKind::DnsQuery) => (EventCategory::Network, "DnsQuery"),
        Some(RawEventKind::MemfdCreate) => (EventCategory::File, "MemfdCreate"),
        Some(RawEventKind::ProcessVmWrite) => (EventCategory::Process, "ProcessVmWrite"),
        Some(RawEventKind::PrivilegeChange) => (EventCategory::Process, "PrivilegeEscalation"),
        Some(RawEventKind::BpfSyscall) => (EventCategory::Image, "BpfProgLoad"),
        None => (EventCategory::Process, "UnknownEvent"),
    }
}

/// Decodes IPv4 (`AF_INET == 2`) or IPv6 (`AF_INET6 == 10`) endpoint from `raw.arg0` + `raw.path`.
pub fn format_sockaddr_from_raw(raw: &RawKernelEvent) -> Option<String> {
    if raw.arg0 == 0 {
        return None;
    }
    let val = raw.arg0 as u64;
    let family = (val >> 48) as u16;
    if family == 2 {
        let addr_be = ((val >> 16) & 0xFFFF_FFFF) as u32;
        let port_be = (val & 0xFFFF) as u16;
        let ip = Ipv4Addr::from(u32::from_be(addr_be));
        let port = u16::from_be(port_be);
        Some(format!("{ip}:{port}"))
    } else if family == 10 {
        let mut octets = [0u8; 16];
        octets.copy_from_slice(&raw.path[..16]);
        let ip6 = Ipv6Addr::from(octets);
        let port_be = u16::from_ne_bytes([raw.path[16], raw.path[17]]);
        let port = u16::from_be(port_be);
        Some(format!("[{ip6}]:{port}"))
    } else {
        Some(format!("af:{family}"))
    }
}

/// Decodes the packed `arg0` emitted by `sys_enter_connect` into `a.b.c.d:port`.
pub fn format_packed_sockaddr(packed: i64) -> Option<String> {
    let mut dummy = RawKernelEvent::zeroed(RawEventKind::NetConnect);
    dummy.arg0 = packed;
    format_sockaddr_from_raw(&dummy)
}

/// Builds a [`FibratusEvent`] from a raw kernel event and a `/proc` snapshot.
pub fn normalize_event(
    raw: &RawKernelEvent,
    snap: &ProcSnapshot,
    host: &HostInfo,
    seq: u64,
    timestamp: DateTime<Utc>,
) -> FibratusEvent {
    let (category, name) = map_kind(raw.kind);
    let comm = cstr_bytes_to_string(&raw.comm);
    let proc_name = if snap.name.is_empty() {
        comm.clone()
    } else {
        snap.name.clone()
    };

    let mut params = BTreeMap::new();
    if !comm.is_empty() {
        params.insert("comm".to_string(), serde_json::Value::String(comm));
    }

    let is_net = raw.kind == RawEventKind::NetConnect as u32
        || raw.kind == RawEventKind::DnsQuery as u32;
    if is_net {
        if let Some(endpoint) = format_sockaddr_from_raw(raw) {
            params.insert("path".to_string(), serde_json::Value::String(endpoint));
        } else {
            let host_query = cstr_bytes_to_string(&raw.path);
            if !host_query.is_empty() {
                params.insert("path".to_string(), serde_json::Value::String(host_query.clone()));
                params.insert("query_name".to_string(), serde_json::Value::String(host_query));
            }
        }
    } else {
        let path = cstr_bytes_to_string(&raw.path);
        if !path.is_empty() {
            params.insert("path".to_string(), serde_json::Value::String(path));
        }
    }

    if raw.kind == RawEventKind::ProcessExit as u32 {
        params.insert("exit_code".to_string(), serde_json::json!(raw.arg0));
    } else if raw.kind == RawEventKind::Ptrace as u32 {
        params.insert("ptrace_request".to_string(), serde_json::json!(raw.arg0));
        params.insert("target_pid".to_string(), serde_json::json!(raw.ppid));
    } else if raw.kind == RawEventKind::ProcessVmWrite as u32 {
        params.insert("target_pid".to_string(), serde_json::json!(raw.ppid));
    } else if raw.kind == RawEventKind::PrivilegeChange as u32 {
        params.insert("target_id".to_string(), serde_json::json!(raw.arg0));
    } else if raw.kind == RawEventKind::BpfSyscall as u32 {
        params.insert("bpf_cmd".to_string(), serde_json::json!(raw.arg0));
    }

    // Prefer eBPF-captured filename/argv to eliminate /proc race conditions on short-lived processes.
    let ebpf_path = cstr_bytes_to_string(&raw.path);
    let ebpf_cmdline = cstr_bytes_to_string(&raw.cmdline);
    let exe = snap.exe.clone().or_else(|| {
        if raw.kind == RawEventKind::ProcessExec as u32 && !ebpf_path.is_empty() {
            Some(ebpf_path)
        } else {
            None
        }
    });
    let cmdline = if raw.kind == RawEventKind::ProcessExec as u32 && !ebpf_cmdline.is_empty() {
        Some(ebpf_cmdline)
    } else {
        snap.cmdline.clone()
    };

    FibratusEvent {
        integration: "fibratus".to_string(),
        schema_version: SCHEMA_VERSION.to_string(),
        seq,
        timestamp,
        host: host.clone(),
        event: EventMetadata {
            category,
            name: name.to_string(),
            tid: raw.tid,
            pid: raw.pid,
            ppid: if snap.ppid != 0 { snap.ppid } else { raw.ppid },
            uid: raw.uid,
            username: None,
        },
        process: ProcessContext {
            name: proc_name,
            exe,
            cmdline,
            cwd: snap.cwd.clone(),
            parent_name: snap.parent_name.clone(),
            parent_exe: snap.parent_exe.clone(),
            sha256: snap.sha256.clone(),
            package_verified: snap.package_verified,
            package_name: snap.package_name.clone(),
        },
        params,
    }
}
