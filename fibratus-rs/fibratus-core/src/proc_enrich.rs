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
use std::process::Command;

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
    pub package_verified: Option<bool>,
    pub package_name: Option<String>,
    /// Stable process instance UUID (`<boot_id>:<pid>:<start_time>`) immune to PID reuse.
    pub uuid: Option<String>,
    /// Ordered list of ancestor process names (immediate parent first).
    pub ancestors: Vec<String>,
}

/// Cached process-tree node for stable `process.uuid` and ancestor chain lookup.
#[derive(Debug, Clone)]
struct CachedProc {
    uuid: String,
    name: String,
    ppid: u32,
}

/// Bounded in-memory process-tree cache keyed by PID.
/// Fed by `ProcessExec` / `ProcessExit` events to provide stable `process.uuid`
/// and multi-hop `process.ancestors` without re-walking `/proc` on every syscall.
pub struct ProcessCache {
    boot_id: String,
    max_entries: usize,
    procs: HashMap<u32, CachedProc>,
}

impl ProcessCache {
    pub fn new(max_entries: usize) -> Self {
        let boot_id = fs::read_to_string("/proc/sys/kernel/random/boot_id")
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|_| "unknown-boot".to_string());
        Self::with_boot_id(boot_id, max_entries)
    }

    pub fn with_boot_id(boot_id: String, max_entries: usize) -> Self {
        Self {
            boot_id,
            max_entries,
            procs: HashMap::new(),
        }
    }

    /// Computes `<boot_id>:<pid>:<start_time>` (using `start_time` from `/proc/<pid>/stat`
    /// or `fallback_ktime_ns` if `/proc/<pid>/stat` is unavailable).
    pub fn make_uuid(&self, proc_root: &Path, pid: u32, fallback_ktime_ns: u64) -> String {
        let start = read_proc_start_time(proc_root, pid).unwrap_or(fallback_ktime_ns);
        format!("{}:{}:{}", self.boot_id, pid, start)
    }

    /// Inserts or updates `snap.pid`, populates `snap.uuid` and `snap.ancestors`.
    pub fn enrich_snapshot(&mut self, proc_root: &Path, snap: &mut ProcSnapshot, fallback_ktime_ns: u64) {
        if snap.pid == 0 {
            return;
        }
        let uuid = if let Some(existing) = self.procs.get(&snap.pid) {
            if snap.name.is_empty() || existing.name == snap.name {
                existing.uuid.clone()
            } else {
                self.make_uuid(proc_root, snap.pid, fallback_ktime_ns)
            }
        } else {
            self.make_uuid(proc_root, snap.pid, fallback_ktime_ns)
        };

        if self.procs.len() >= self.max_entries {
            self.procs.clear();
        }
        if !snap.name.is_empty() {
            self.procs.insert(
                snap.pid,
                CachedProc {
                    uuid: uuid.clone(),
                    name: snap.name.clone(),
                    ppid: snap.ppid,
                },
            );
        }

        // Walk up to 8 ancestors using the in-memory tree cache.
        let mut ancestors = Vec::new();
        let mut cur_ppid = snap.ppid;
        for _ in 0..8 {
            if cur_ppid == 0 {
                break;
            }
            if let Some(parent) = self.procs.get(&cur_ppid) {
                ancestors.push(parent.name.clone());
                if parent.ppid == cur_ppid {
                    break;
                }
                cur_ppid = parent.ppid;
            } else {
                if ancestors.is_empty() {
                    if let Some(pname) = &snap.parent_name {
                        ancestors.push(pname.clone());
                    }
                }
                break;
            }
        }
        snap.uuid = Some(uuid);
        snap.ancestors = ancestors;
    }

    /// Removes a terminated PID from the process-tree cache.
    pub fn remove(&mut self, pid: u32) {
        self.procs.remove(&pid);
    }
}

/// Parses field 22 (`starttime` in clock ticks since boot) from `/proc/<pid>/stat`.
pub fn read_proc_start_time(proc_root: &Path, pid: u32) -> Option<u64> {
    let stat = fs::read_to_string(proc_root.join(pid.to_string()).join("stat")).ok()?;
    let rparen = stat.rfind(')')?;
    let after = stat.get(rparen + 2..)?;
    // Field 3 (state) is index 0 after ") "; field 22 (starttime) is index 19.
    after.split_whitespace().nth(19)?.parse::<u64>().ok()
}

/// Discovers PIDs of trusted security sensors by verified `/proc/<pid>/exe` path
/// (never spoofable `comm`) for kernel-side self-exclusion and tamper protection.
pub fn discover_sensor_pids(proc_root: &Path) -> (Vec<u32>, Vec<u32>) {
    let mut excluded = vec![std::process::id()];
    let mut protected = vec![std::process::id()];
    let Ok(entries) = fs::read_dir(proc_root) else {
        return (excluded, protected);
    };
    for entry in entries.flatten() {
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        if let Some(exe) = read_link_string(&entry.path().join("exe")) {
            let is_wazuh = exe == "/var/ossec/bin/wazuh-agentd"
                || exe == "/var/ossec/bin/wazuh-logcollector"
                || exe == "/var/ossec/bin/ossec-agentd";
            let is_clam = exe == "/usr/sbin/clamd" || exe == "/usr/bin/clamd";
            if is_wazuh {
                if !excluded.contains(&pid) {
                    excluded.push(pid);
                }
                if !protected.contains(&pid) {
                    protected.push(pid);
                }
            } else if is_clam && !protected.contains(&pid) {
                protected.push(pid);
            }
        }
    }
    (excluded, protected)
}

/// Bounded cache of binary SHA-256 digests and OS package provenance keyed by
/// `(st_dev, st_ino, st_mtime)` so repeated executions of common binaries
/// (e.g. `bash`, `ps`) are hashed and package-checked only once.
pub struct HashCache {
    max_entries: usize,
    entries: HashMap<(u64, u64, i64), String>,
    provenance: HashMap<(u64, u64, i64), Option<String>>,
}

impl HashCache {
    pub fn new(max_entries: usize) -> Self {
        Self {
            max_entries,
            entries: HashMap::new(),
            provenance: HashMap::new(),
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

    /// Checks or returns the cached OS package provenance (`(verified, package_name)`)
    /// for `exe_path` using `dpkg-query -S` (Debian/Ubuntu) or `rpm -qf` (RHEL/Fedora).
    pub fn check_provenance(&mut self, exe_path: &Path) -> (bool, Option<String>) {
        self.check_provenance_with(exe_path, query_os_package)
    }

    /// Testable variant of [`Self::check_provenance`] accepting a custom package resolver.
    pub fn check_provenance_with<F>(
        &mut self,
        exe_path: &Path,
        resolver: F,
    ) -> (bool, Option<String>)
    where
        F: FnOnce(&Path) -> Option<String>,
    {
        let Ok(meta) = fs::metadata(exe_path) else {
            return (false, None);
        };
        if !meta.is_file() {
            return (false, None);
        }
        let key = (meta.dev(), meta.ino(), meta.mtime());
        if let Some(cached) = self.provenance.get(&key) {
            return (cached.is_some(), cached.clone());
        }

        let pkg = resolver(exe_path);
        if self.provenance.len() >= self.max_entries {
            self.provenance.clear();
        }
        self.provenance.insert(key, pkg.clone());
        (pkg.is_some(), pkg)
    }
}

/// Queries `dpkg-query -S` or `rpm -qf` to determine if `exe_path` belongs to a
/// verified OS package. Returns `Some(package_name)` if owned, or `None` if unmanaged.
pub fn query_os_package(exe_path: &Path) -> Option<String> {
    let path_str = exe_path.to_str()?;

    // Debian / Ubuntu / Pop!_OS: `dpkg-query -S <path>`
    // On /usr-merged systems, `/bin/foo` may be recorded as `/usr/bin/foo` or vice versa.
    let mut candidates = vec![path_str.to_string()];
    if let Some(stripped) = path_str.strip_prefix("/usr") {
        if stripped.starts_with('/') {
            candidates.push(stripped.to_string());
        }
    } else if path_str.starts_with("/bin/")
        || path_str.starts_with("/sbin/")
        || path_str.starts_with("/lib/")
    {
        candidates.push(format!("/usr{path_str}"));
    }

    for candidate in &candidates {
        if let Ok(out) = Command::new("dpkg-query").args(["-S", candidate]).output() {
            if out.status.success() {
                let stdout = String::from_utf8_lossy(&out.stdout);
                if let Some(first_line) = stdout.lines().next() {
                    if let Some((pkg_part, _)) = first_line.split_once(':') {
                        let pkg = pkg_part.trim();
                        if !pkg.is_empty() {
                            return Some(pkg.to_string());
                        }
                    }
                }
            }
        }
    }

    // RHEL / Fedora / Rocky / Alma: `rpm -qf --qf %{NAME} <path>`
    if let Ok(out) = Command::new("rpm")
        .args(["-qf", "--qf", "%{NAME}", path_str])
        .output()
    {
        if out.status.success() {
            let pkg = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !pkg.is_empty() {
                return Some(pkg);
            }
        }
    }

    None
}

/// Reads process metadata and optionally computes `sha256` and OS package provenance
/// using `cache` (Sysmon ID 1 parity).
pub fn read_proc_snapshot_with_hash(
    proc_root: &Path,
    pid: u32,
    cache: Option<&mut HashCache>,
) -> ProcSnapshot {
    let mut snap = read_proc_snapshot(proc_root, pid);
    if let (Some(c), Some(exe)) = (cache, snap.exe.as_deref()) {
        let exe_path = Path::new(exe);
        snap.sha256 = c.hash_file(exe_path);
        let (verified, pkg) = c.check_provenance(exe_path);
        snap.package_verified = Some(verified);
        snap.package_name = pkg;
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
