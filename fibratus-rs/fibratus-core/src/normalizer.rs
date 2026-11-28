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
use std::net::Ipv4Addr;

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

/// High-signal EDR filter to avoid saturating Wazuh's agent queue with noisy
/// read-only `/proc`/`/sys`/`.so` opens and `fork`/`exit` churn.
pub fn is_high_signal_event(raw: &RawKernelEvent) -> bool {
    match RawEventKind::from_u32(raw.kind) {
        Some(RawEventKind::ProcessExec)
        | Some(RawEventKind::FileDelete)
        | Some(RawEventKind::NetConnect)
        | Some(RawEventKind::Ptrace)
        | Some(RawEventKind::ModuleLoad) => true,
        Some(RawEventKind::FileOpen) => {
            let path = cstr_bytes_to_string(&raw.path);
            path.starts_with("/etc/shadow")
                || path.starts_with("/etc/sudoers")
                || path.starts_with("/root/.ssh")
                || path.starts_with("/var/ossec/etc")
                || path.starts_with("/etc/systemd/system")
                || path.starts_with("/etc/cron")
                || path.starts_with("/etc/ld.so.preload")
                || path.starts_with("/etc/pam.d")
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
        None => (EventCategory::Process, "UnknownEvent"),
    }
}

/// Decodes the packed `arg0` emitted by `sys_enter_connect` into `a.b.c.d:port`.
///
/// Layout: `((family as u64) << 48) | ((sin_addr_be as u64) << 16) | (sin_port_be as u64)`.
pub fn format_packed_sockaddr(packed: i64) -> Option<String> {
    if packed == 0 {
        return None;
    }
    let val = packed as u64;
    let family = (val >> 48) as u16;
    if family == 2 {
        let addr_be = ((val >> 16) & 0xFFFF_FFFF) as u32;
        let port_be = (val & 0xFFFF) as u16;
        let ip = Ipv4Addr::from(u32::from_be(addr_be));
        let port = u16::from_be(port_be);
        Some(format!("{ip}:{port}"))
    } else {
        Some(format!("af:{family}"))
    }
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

    let path = cstr_bytes_to_string(&raw.path);
    if !path.is_empty() {
        params.insert("path".to_string(), serde_json::Value::String(path));
    } else if raw.kind == RawEventKind::NetConnect as u32 {
        if let Some(endpoint) = format_packed_sockaddr(raw.arg0) {
            params.insert("path".to_string(), serde_json::Value::String(endpoint));
        }
    }

    if raw.kind == RawEventKind::ProcessExit as u32 {
        params.insert("exit_code".to_string(), serde_json::json!(raw.arg0));
    } else if raw.kind == RawEventKind::Ptrace as u32 {
        params.insert("ptrace_request".to_string(), serde_json::json!(raw.arg0));
        params.insert("target_pid".to_string(), serde_json::json!(raw.ppid));
    }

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
            exe: snap.exe.clone(),
            cmdline: snap.cmdline.clone(),
            cwd: snap.cwd.clone(),
            parent_name: snap.parent_name.clone(),
            parent_exe: snap.parent_exe.clone(),
            sha256: snap.sha256.clone(),
        },
        params,
    }
}
