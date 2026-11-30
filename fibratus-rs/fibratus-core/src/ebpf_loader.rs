//! Live `aya` eBPF loader and `RingBuf` event loop for `fibratus-core`.
//!
//! Compiled only when `--features ebpf` is enabled so that unit/regression tests
//! can run cleanly in unprivileged environments without `CAP_BPF`.

use crate::normalizer::{
    is_benign_ipc_memfd, is_high_signal_event, normalize_event, should_exclude_process,
};
use crate::proc_enrich::{
    discover_sensor_pids, read_proc_snapshot_with_hash, HashCache, ProcSnapshot, ProcessCache,
};
use crate::sink::RotatingJsonSink;
use aya::maps::{Array, HashMap as BpfHashMap, PerCpuArray, RingBuf};
use aya::programs::{TracePoint, UProbe};
use aya::Ebpf;
use chrono::Utc;
use fibratus_common::schema::HostInfo;
use fibratus_common::{RawEventKind, RawKernelEvent};
use std::path::Path;
use std::time::Duration;
use tokio::io::unix::AsyncFd;
#[cfg(unix)]
use tokio::signal::unix::{signal, SignalKind};
use tracing::{debug, info, warn};

/// Tracepoint attachment table: `(ebpf_fn_name, tracepoint_category, tracepoint_name)`.
const TRACEPOINTS: &[(&str, &str, &str)] = &[
    ("sys_enter_execve", "syscalls", "sys_enter_execve"),
    ("sys_enter_execveat", "syscalls", "sys_enter_execveat"),
    ("sched_process_exit", "sched", "sched_process_exit"),
    ("sched_process_fork", "sched", "sched_process_fork"),
    ("sys_enter_openat", "syscalls", "sys_enter_openat"),
    ("sys_enter_unlinkat", "syscalls", "sys_enter_unlinkat"),
    ("sys_enter_renameat2", "syscalls", "sys_enter_renameat2"),
    ("sys_enter_truncate", "syscalls", "sys_enter_truncate"),
    ("sys_enter_ftruncate", "syscalls", "sys_enter_ftruncate"),
    ("sys_enter_connect", "syscalls", "sys_enter_connect"),
    ("sys_enter_ptrace", "syscalls", "sys_enter_ptrace"),
    ("sys_enter_finit_module", "syscalls", "sys_enter_finit_module"),
    ("sys_enter_init_module", "syscalls", "sys_enter_init_module"),
    ("sys_enter_mmap", "syscalls", "sys_enter_mmap"),
    ("sys_enter_mprotect", "syscalls", "sys_enter_mprotect"),
    ("sys_enter_memfd_create", "syscalls", "sys_enter_memfd_create"),
    ("sys_enter_process_vm_writev", "syscalls", "sys_enter_process_vm_writev"),
    ("sys_enter_setuid", "syscalls", "sys_enter_setuid"),
    ("sys_enter_setgid", "syscalls", "sys_enter_setgid"),
    ("sys_enter_setresuid", "syscalls", "sys_enter_setresuid"),
    ("sys_enter_setreuid", "syscalls", "sys_enter_setreuid"),
    ("sys_enter_capset", "syscalls", "sys_enter_capset"),
    ("sys_enter_bpf", "syscalls", "sys_enter_bpf"),
    ("sys_enter_kill", "syscalls", "sys_enter_kill"),
    ("sys_enter_tgkill", "syscalls", "sys_enter_tgkill"),
];

const LIBC_CANDIDATES: &[&str] = &[
    "/lib/x86_64-linux-gnu/libc.so.6",
    "/usr/lib/x86_64-linux-gnu/libc.so.6",
    "/lib64/libc.so.6",
    "/usr/lib/libc.so.6",
    "/lib/aarch64-linux-gnu/libc.so.6",
];

fn resolve_proc_fd_into_path(raw: &mut RawKernelEvent, fd: i64) {
    if fd < 0 {
        return;
    }
    let fd_link = Path::new("/proc")
        .join(raw.pid.to_string())
        .join("fd")
        .join(fd.to_string());
    if let Ok(target) = std::fs::read_link(fd_link) {
        let s = target.to_string_lossy();
        let bytes = s.as_bytes();
        let n = bytes.len().min(raw.path.len().saturating_sub(1));
        raw.path[..n].copy_from_slice(&bytes[..n]);
    }
}

/// Loads `ebpf_obj_path`, configures kernel maps, attaches tracepoints, and streams events into `sink`.
pub async fn run_ebpf_loop(
    ebpf_obj_path: &Path,
    sink: &mut RotatingJsonSink,
    host: &HostInfo,
    high_signal: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    info!(path = %ebpf_obj_path.display(), "Loading eBPF object");
    let mut bpf = Ebpf::load_file(ebpf_obj_path)?;

    // Configure in-kernel high-signal pre-filter flag
    if let Some(map) = bpf.map_mut("CONFIG") {
        let mut cfg_map: Array<_, u32> = Array::try_from(map)?;
        let _ = cfg_map.set(0, if high_signal { 1 } else { 0 }, 0);
    }

    // Populate kernel-side TGID exclusion and tamper-protection maps (immune to comm spoofing)
    let own_pid = std::process::id();
    let (excluded_pids, protected_pids) = discover_sensor_pids(Path::new("/proc"));
    if let Some(map) = bpf.map_mut("EXCLUDED_PIDS") {
        let mut excl_map: BpfHashMap<_, u32, u8> = BpfHashMap::try_from(map)?;
        for pid in &excluded_pids {
            let _ = excl_map.insert(*pid, 1, 0);
        }
    }
    if let Some(map) = bpf.map_mut("PROTECTED_PIDS") {
        let mut prot_map: BpfHashMap<_, u32, u8> = BpfHashMap::try_from(map)?;
        for pid in &protected_pids {
            let _ = prot_map.insert(*pid, 1, 0);
        }
    }
    info!(
        excluded_count = excluded_pids.len(),
        protected_count = protected_pids.len(),
        "Initialized kernel TGID exclusion & protection maps"
    );

    for &(prog_name, category, name) in TRACEPOINTS {
        let program: &mut TracePoint = bpf
            .program_mut(prog_name)
            .ok_or_else(|| format!("Missing eBPF program: {prog_name}"))?
            .try_into()?;
        if let Err(err) = program.load().and_then(|_| program.attach(category, name)) {
            warn!(program = prog_name, category, name, ?err, "Skipping unavailable tracepoint");
            continue;
        }
        info!(program = prog_name, category, name, "Attached tracepoint");
    }

    // Attach uprobe/getaddrinfo on libc.so.6 for plaintext hostname capture
    if let Some(libc_path) = LIBC_CANDIDATES.iter().find(|p| Path::new(p).exists()) {
        if let Some(prog) = bpf.program_mut("uprobe_getaddrinfo") {
            let uprobe: Result<&mut UProbe, _> = prog.try_into();
            if let Ok(u) = uprobe {
                if let Err(err) = u.load().and_then(|_| u.attach(Some("getaddrinfo"), 0, libc_path, None)) {
                    warn!(libc = libc_path, ?err, "Skipping getaddrinfo uprobe");
                } else {
                    info!(libc = libc_path, "Attached uprobe/getaddrinfo");
                }
            }
        }
    }

    let dropped_map: Option<PerCpuArray<_, u64>> = bpf
        .take_map("DROPPED")
        .and_then(|m| PerCpuArray::try_from(m).ok());

    let ring_buf = RingBuf::try_from(
        bpf.take_map("EVENTS")
            .ok_or("Missing EVENTS RingBuf map in eBPF object")?,
    )?;
    let mut async_fd = AsyncFd::new(ring_buf)?;
    let mut seq: u64 = 0;
    let mut last_dropped: u64 = 0;
    let mut hash_cache = HashCache::new(4096);
    let mut proc_cache = ProcessCache::new(16384);
    let mut sigterm = signal(SignalKind::terminate())?;
    let mut health_tick = tokio::time::interval(Duration::from_secs(30));

    info!("eBPF telemetry active. Listening for kernel events...");

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                info!("Received SIGINT; stopping fibratus-rs.");
                break;
            }
            _ = sigterm.recv() => {
                info!("Received SIGTERM; stopping fibratus-rs.");
                break;
            }
            _ = health_tick.tick() => {
                if let Some(ref dm) = dropped_map {
                    if let Ok(per_cpu) = dm.get(&0, 0) {
                        let total: u64 = per_cpu.iter().copied().sum();
                        if total > last_dropped {
                            let delta = total - last_dropped;
                            last_dropped = total;
                            warn!(dropped_delta = delta, dropped_total = total, "eBPF RingBuf dropped kernel events");
                            let mut raw = RawKernelEvent::zeroed(RawEventKind::DroppedEvents);
                            raw.pid = own_pid;
                            raw.tid = own_pid;
                            raw.arg0 = delta as i64;
                            let snap = ProcSnapshot {
                                pid: own_pid,
                                name: "fibratus-rs".to_string(),
                                exe: Some("/usr/local/bin/fibratus-rs".to_string()),
                                ..Default::default()
                            };
                            seq += 1;
                            let ev = normalize_event(&raw, &snap, host, seq, Utc::now());
                            let _ = sink.write_event(&ev);
                        }
                    }
                }
            }
            guard_res = async_fd.readable_mut() => {
                let mut guard = guard_res?;
                let ring = guard.get_inner_mut();
                while let Some(item) = ring.next() {
                    if item.len() < std::mem::size_of::<RawKernelEvent>() {
                        warn!(len = item.len(), "Undersized RingBuf item dropped");
                        continue;
                    }
                    let mut raw = unsafe {
                        std::ptr::read_unaligned(item.as_ptr() as *const RawKernelEvent)
                    };

                    // Keep ProcessCache clean on process termination
                    if raw.kind == RawEventKind::ProcessExit as u32 {
                        proc_cache.remove(raw.pid);
                        if high_signal {
                            continue;
                        }
                    }

                    // Resolve /proc/<pid>/fd/<fd> for file-backed PROT_EXEC LoadModule and ftruncate
                    if raw.kind == RawEventKind::ImageLoad as u32 && raw.arg0 >= 0 {
                        let fd = raw.arg0;
                        resolve_proc_fd_into_path(&mut raw, fd);
                    } else if raw.kind == RawEventKind::FileTruncate as u32 && raw.path[0] == 0 && raw.ppid > 0 {
                        let fd = raw.ppid as i64;
                        resolve_proc_fd_into_path(&mut raw, fd);
                    }

                    if high_signal && !is_high_signal_event(&raw) {
                        continue;
                    }

                    let cache_opt = if raw.kind == RawEventKind::ProcessExec as u32 {
                        Some(&mut hash_cache)
                    } else {
                        None
                    };
                    let mut snap = read_proc_snapshot_with_hash(Path::new("/proc"), raw.pid, cache_opt);
                    if should_exclude_process(raw.pid, own_pid, snap.exe.as_deref()) {
                        continue;
                    }
                    if high_signal && is_benign_ipc_memfd(&raw, snap.exe.as_deref()) {
                        continue;
                    }
                    proc_cache.enrich_snapshot(Path::new("/proc"), &mut snap, raw.ktime_ns);

                    seq += 1;
                    let ev = normalize_event(&raw, &snap, host, seq, Utc::now());
                    if let Err(err) = sink.write_event(&ev) {
                        debug!(?err, "Failed to write event to NDJSON sink");
                    }
                }
                guard.clear_ready();
            }
        }
    }

    Ok(())
}
