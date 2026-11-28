//! Safe `/proc` enrichment for Linux process telemetry.
//!
//! When an eBPF tracepoint fires in kernel space, we receive minimal identity fields
//! (`pid`, `ppid`, `uid`, `comm`). This module reads `/proc/<pid>` in userspace to
//! attach full executable path, command line arguments, working directory, and parent
//! process metadata without risking kernel eBPF verifier complexity.

use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// Enriched process attributes gathered from `/proc/<pid>`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProcSnapshot {
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub name: String,
    pub exe: Option<String>,
    pub cmdline: Option<String>,
    pub cwd: Option<String>,
    pub parent_name: Option<String>,
    pub parent_exe: Option<String>,
    pub sha256: Option<String>,
}

/// Bounded cache of binary SHA-256 digests keyed by `(st_dev, st_ino, st_mtime)`
/// so repeated executions of common binaries (e.g. `bash`, `ps`) are hashed only once.
pub struct HashCache {
    max_entries: usize,
    entries: HashMap<(u64, u64, i64), String>,
}

impl HashCache {
    pub fn new(max_entries: usize) -> Self {
        Self {
            max_entries,
            entries: HashMap::new(),
        }
    }

    /// Computes or returns the cached lowercase hex SHA-256 for `exe_path`.
    pub fn hash_file(&mut self, exe_path: &Path) -> Option<String> {
        let meta = fs::metadata(exe_path).ok()?;
        if !meta.is_file() {
            return None;
        }
        let key = (meta.dev(), meta.ino(), meta.mtime());
        if let Some(cached) = self.entries.get(&key) {
            return Some(cached.clone());
        }

        let mut file = File::open(exe_path).ok()?;
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 8192];
        loop {
            let n = file.read(&mut buf).ok()?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
        let digest = format!("{:x}", hasher.finalize());

        if self.entries.len() >= self.max_entries {
            self.entries.clear();
        }
        self.entries.insert(key, digest.clone());
        Some(digest)
    }
}

/// Reads process metadata and optionally computes `sha256` using `cache` (Sysmon ID 1 parity).
pub fn read_proc_snapshot_with_hash(
    proc_root: &Path,
    pid: u32,
    cache: Option<&mut HashCache>,
) -> ProcSnapshot {
    let mut snap = read_proc_snapshot(proc_root, pid);
    if let (Some(c), Some(exe)) = (cache, snap.exe.as_deref()) {
        snap.sha256 = c.hash_file(Path::new(exe));
    }
    snap
}

/// Reads process metadata from a procfs root (normally `/proc`, configurable for tests).
pub fn read_proc_snapshot(proc_root: &Path, pid: u32) -> ProcSnapshot {
    let pid_dir = proc_root.join(pid.to_string());
    let mut snap = ProcSnapshot {
        pid,
        ..Default::default()
    };

    // 1. Parse /proc/<pid>/status for Name, PPid, and Uid.
    if let Ok(status) = fs::read_to_string(pid_dir.join("status")) {
        for line in status.lines() {
            if let Some(val) = line.strip_prefix("Name:\t") {
                snap.name = val.trim().to_string();
            } else if let Some(val) = line.strip_prefix("PPid:\t") {
                snap.ppid = val.trim().parse::<u32>().unwrap_or(0);
            } else if let Some(val) = line.strip_prefix("Uid:\t") {
                // Format: Real Effective SavedSet FS -> take Real UID (first token).
                if let Some(first) = val.split_whitespace().next() {
                    snap.uid = first.parse::<u32>().unwrap_or(0);
                }
            }
        }
    }

    // 2. Read /proc/<pid>/cmdline (NUL-separated arguments -> space-separated string).
    if let Ok(raw_cmd) = fs::read(pid_dir.join("cmdline")) {
        if !raw_cmd.is_empty() {
            let parts: Vec<String> = raw_cmd
                .split(|b| *b == 0)
                .filter(|s| !s.is_empty())
                .map(|s| String::from_utf8_lossy(s).into_owned())
                .collect();
            if !parts.is_empty() {
                snap.cmdline = Some(parts.join(" "));
            }
        }
    }

    // 3. Resolve /proc/<pid>/exe and /proc/<pid>/cwd symlinks when permitted.
    snap.exe = read_link_string(&pid_dir.join("exe"));
    snap.cwd = read_link_string(&pid_dir.join("cwd"));

    // 4. Enrich immediate parent process (if ppid > 0) for parent-child detection rules.
    if snap.ppid > 0 {
        let parent_dir = proc_root.join(snap.ppid.to_string());
        if let Ok(p_status) = fs::read_to_string(parent_dir.join("status")) {
            for line in p_status.lines() {
                if let Some(val) = line.strip_prefix("Name:\t") {
                    snap.parent_name = Some(val.trim().to_string());
                    break;
                }
            }
        }
        snap.parent_exe = read_link_string(&parent_dir.join("exe"));
    }

    snap
}

fn read_link_string(path: &PathBuf) -> Option<String> {
    fs::read_link(path)
        .ok()
        .map(|p| p.to_string_lossy().into_owned())
}
