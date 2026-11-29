//! Unified Wazuh-compatible JSON event schema for Fibratus (Windows & Linux).
//!
//! Every event serialized here is consumed by the Wazuh Agent `<localfile>` collector
//! using `<log_format>json</log_format>`. Keeping field names and structure stable
//! ensures 100% compatibility with upstream Wazuh and shared detection rules.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Current schema version. Increment major version only on breaking field changes.
pub const SCHEMA_VERSION: &str = "1.0";

/// High-level EDR event category, matching Fibratus Windows categories.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EventCategory {
    Process,
    File,
    Network,
    Image,
    Config,
}

/// Host identity metadata attached to every emitted event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostInfo {
    pub hostname: String,
    /// `"linux"` or `"windows"`
    pub os: String,
    /// `"x86_64"` or `"aarch64"`
    pub arch: String,
}

/// Core event metadata matching Fibratus's event header.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventMetadata {
    pub category: EventCategory,
    /// Canonical cross-platform event name, e.g. `"CreateProcess"`, `"OpenFile"`, `"Connect"`.
    pub name: String,
    pub tid: u32,
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
}

/// Enriched process context (populated from `/proc/<pid>` on Linux or ETW on Windows).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessContext {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exe: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cmdline: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_exe: Option<String>,
    /// Lowercase hex SHA-256 of `exe` (Sysmon Event ID 1 `Hashes` parity).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// Whether `exe` belongs to a verified OS package (`dpkg-query -S` / `rpm -qf`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub package_verified: Option<bool>,
    /// Owning OS package name when `package_verified` is `Some(true)`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub package_name: Option<String>,
    /// Stable process instance identifier (`<boot_id>:<pid>:<start_time>`) immune to PID reuse.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uuid: Option<String>,
    /// Ordered list of ancestor process names (immediate parent first).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ancestors: Vec<String>,
}

/// Top-level NDJSON envelope written to `/var/log/fibratus/events.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FibratusEvent {
    /// Constant `"fibratus"` tag used by Wazuh pre-match decoder.
    pub integration: String,
    pub schema_version: String,
    pub seq: u64,
    pub timestamp: DateTime<Utc>,
    pub host: HostInfo,
    pub event: EventMetadata,
    pub process: ProcessContext,
    /// Event-specific parameters (e.g., `file_path`, `dst_ip`, `dst_port`, `exit_code`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub params: BTreeMap<String, serde_json::Value>,
}

impl FibratusEvent {
    /// Serializes the event as a single-line JSON string (without trailing newline)
    /// suitable for NDJSON ingestion by Wazuh's `localfile` JSON reader.
    pub fn to_ndjson_line(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string(self)
    }
}
