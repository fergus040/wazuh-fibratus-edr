//! Live `aya` eBPF loader and `RingBuf` event loop for `fibratus-core`.
//!
//! Compiled only when `--features ebpf` is enabled so that unit/regression tests
//! can run cleanly in unprivileged environments without `CAP_BPF`.

use crate::normalizer::{
    cstr_bytes_to_string, is_high_signal_event, normalize_event, should_exclude_comm,
};
use crate::proc_enrich::{read_proc_snapshot_with_hash, HashCache};
use crate::sink::RotatingJsonSink;
use aya::maps::RingBuf;
use aya::programs::TracePoint;
use aya::Ebpf;
use chrono::Utc;
use fibratus_common::schema::HostInfo;
use fibratus_common::{RawEventKind, RawKernelEvent};
use std::path::Path;
use tokio::io::unix::AsyncFd;
#[cfg(unix)]
use tokio::signal::unix::{signal, SignalKind};
use tracing::{debug, info, warn};

/// Tracepoint attachment table: `(ebpf_fn_name, tracepoint_category, tracepoint_name)`.
const TRACEPOINTS: &[(&str, &str, &str)] = &[
    ("sched_process_exec", "sched", "sched_process_exec"),
    ("sched_process_exit", "sched", "sched_process_exit"),
    ("sched_process_fork", "sched", "sched_process_fork"),
    ("sys_enter_openat", "syscalls", "sys_enter_openat"),
    ("sys_enter_unlinkat", "syscalls", "sys_enter_unlinkat"),
    ("sys_enter_connect", "syscalls", "sys_enter_connect"),
    ("sys_enter_ptrace", "syscalls", "sys_enter_ptrace"),
    ("sys_enter_finit_module", "syscalls", "sys_enter_finit_module"),
    ("sys_enter_init_module", "syscalls", "sys_enter_init_module"),
    ("sys_enter_mmap", "syscalls", "sys_enter_mmap"),
];

/// Loads `ebpf_obj_path`, attaches tracepoints, and streams events into `sink` until Ctrl+C.
pub async fn run_ebpf_loop(
    ebpf_obj_path: &Path,
    sink: &mut RotatingJsonSink,
    host: &HostInfo,
    high_signal: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    info!(path = %ebpf_obj_path.display(), "Loading eBPF object");
    let mut bpf = Ebpf::load_file(ebpf_obj_path)?;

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

    let ring_buf = RingBuf::try_from(
        bpf.take_map("EVENTS")
            .ok_or("Missing EVENTS RingBuf map in eBPF object")?,
    )?;
    let mut async_fd = AsyncFd::new(ring_buf)?;
    let mut seq: u64 = 0;
    let mut hash_cache = HashCache::new(4096);
    let mut sigterm = signal(SignalKind::terminate())?;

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
            guard_res = async_fd.readable_mut() => {
                let mut guard = guard_res?;
                let ring = guard.get_inner_mut();
                while let Some(item) = ring.next() {
                    if item.len() < std::mem::size_of::<RawKernelEvent>() {
                        warn!(len = item.len(), "Undersized RingBuf item dropped");
                        continue;
                    }
                    // Safe because we verified length >= size_of::<RawKernelEvent>()
                    // and read_unaligned handles arbitrary ring buffer alignment.
                    let mut raw = unsafe {
                        std::ptr::read_unaligned(item.as_ptr() as *const RawKernelEvent)
                    };
                    let comm = cstr_bytes_to_string(&raw.comm);
                    if should_exclude_comm(&comm) {
                        continue;
                    }
                    // Resolve /proc/<pid>/fd/<fd> for PROT_EXEC ImageLoad events
                    if raw.kind == RawEventKind::ImageLoad as u32 && raw.arg0 >= 0 {
                        let fd_link = Path::new("/proc")
                            .join(raw.pid.to_string())
                            .join("fd")
                            .join(raw.arg0.to_string());
                        if let Ok(target) = std::fs::read_link(fd_link) {
                            let s = target.to_string_lossy();
                            let bytes = s.as_bytes();
                            let n = bytes.len().min(raw.path.len().saturating_sub(1));
                            raw.path[..n].copy_from_slice(&bytes[..n]);
                        }
                    }
                    if high_signal && !is_high_signal_event(&raw) {
                        continue;
                    }
                    let cache_opt = if raw.kind == RawEventKind::ProcessExec as u32 {
                        Some(&mut hash_cache)
                    } else {
                        None
                    };
                    let snap = read_proc_snapshot_with_hash(Path::new("/proc"), raw.pid, cache_opt);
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
