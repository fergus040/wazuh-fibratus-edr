//! Kernel-space eBPF probes for `fibratus-rs`.
//!
//! # Architecture Notes for Human Readers
//! - Compiles to `bpfel-unknown-none` (`#![no_std]`, `#![no_main]`).
//! - Self-exclusion is enforced by TGID (`EXCLUDED_PIDS` map), not spoofable `comm`.
//! - Ring-buffer reservation drops are counted in `DROPPED` (`PerCpuArray<u64>`).
//! - High-signal pre-filtering (`CONFIG[0] == 1`) drops noisy read-only `openat`
//!   calls in-kernel before they consume ring-buffer space.
//! - Covers process exec/exit/fork, file open/delete/rename/truncate, network connect,
//!   DNS (`uprobe/getaddrinfo` + port 53), library loads (`LoadModule`), kernel drivers
//!   (`LoadDriver`), anonymous RWX `mmap`/`mprotect` (`VirtualAlloc`), `memfd_create`,
//!   `ptrace`, `process_vm_writev`, `setuid`/`setgid`/`setresuid`/`setreuid`/`capset`,
//!   `bpf()`, and `kill`/`tgkill` attempts targeting protected sensor PIDs.

#![no_std]
#![no_main]

use aya_ebpf::{
    helpers::{
        bpf_get_current_comm, bpf_get_current_pid_tgid, bpf_get_current_uid_gid,
        bpf_ktime_get_ns, bpf_probe_read_user, bpf_probe_read_user_str_bytes,
    },
    macros::{map, tracepoint, uprobe},
    maps::{Array, HashMap, PerCpuArray, RingBuf},
    programs::{ProbeContext, TracePointContext},
};
use fibratus_common::{RawEventKind, RawKernelEvent};

#[cfg(target_arch = "aarch64")]
const FORK_CHILD_PID_OFFSET: usize = 44;
#[cfg(not(target_arch = "aarch64"))]
const FORK_CHILD_PID_OFFSET: usize = 44;

const PROT_WRITE: i64 = 0x2;
const PROT_EXEC: i64 = 0x4;
/// `O_WRONLY | O_RDWR | O_CREAT | O_TRUNC`
const OPEN_WRITE_MASK: i64 = 0x1 | 0x2 | 0x40 | 0x200;

#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(4 * 1024 * 1024, 0);

/// PIDs (TGIDs) excluded from telemetry (own `fibratus-rs` PID and verified Wazuh PIDs).
/// Populated by userspace at startup so attackers cannot hide via `prctl(PR_SET_NAME)`.
#[map]
static EXCLUDED_PIDS: HashMap<u32, u8> = HashMap::with_max_entries(64, 0);

/// Protected security-sensor PIDs monitored for tamper `kill`/`tgkill` signals.
#[map]
static PROTECTED_PIDS: HashMap<u32, u8> = HashMap::with_max_entries(64, 0);

/// Per-CPU counter of events dropped when `EVENTS` ring buffer is full.
#[map]
static DROPPED: PerCpuArray<u64> = PerCpuArray::with_max_entries(1, 0);

/// Runtime feature flags: `CONFIG[0] == 1` enables in-kernel high-signal pre-filtering.
#[map]
static CONFIG: Array<u32> = Array::with_max_entries(2, 0);

#[inline(always)]
fn is_high_signal_enabled() -> bool {
    CONFIG.get(0).copied().unwrap_or(0) != 0
}

#[inline(always)]
fn is_excluded_current_pid() -> bool {
    let pid = (bpf_get_current_pid_tgid() >> 32) as u32;
    unsafe { EXCLUDED_PIDS.get(&pid).is_some() }
}

#[inline(always)]
fn fill_common(ev: &mut RawKernelEvent) {
    ev.ktime_ns = unsafe { bpf_ktime_get_ns() };
    let pid_tgid = bpf_get_current_pid_tgid();
    ev.pid = (pid_tgid >> 32) as u32;
    ev.tid = pid_tgid as u32;
    ev.uid = bpf_get_current_uid_gid() as u32;
    if let Ok(comm) = bpf_get_current_comm() {
        ev.comm = comm;
    }
}

#[inline(always)]
fn emit_with<F>(kind: RawEventKind, populate: F) -> u32
where
    F: FnOnce(&mut RawKernelEvent),
{
    if is_excluded_current_pid() {
        return 0;
    }
    if let Some(mut entry) = EVENTS.reserve::<RawKernelEvent>(0) {
        let ev = entry.as_mut_ptr();
        unsafe {
            *ev = RawKernelEvent::zeroed(kind);
            fill_common(&mut *ev);
            populate(&mut *ev);
        }
        entry.submit(0);
    } else if let Some(ptr) = DROPPED.get_ptr_mut(0) {
        unsafe {
            *ptr += 1;
        }
    }
    0
}

/// Copies up to 6 `argv` strings from user memory into `ev.cmdline` (space-separated).
#[inline(always)]
unsafe fn capture_argv(argv_ptr: u64, dst: &mut [u8; 256]) {
    if argv_ptr == 0 {
        return;
    }
    let mut offset: usize = 0;
    for i in 0..6usize {
        if offset >= 220 {
            break;
        }
        let ptr_addr = (argv_ptr as *const u64).add(i);
        let arg_ptr = match bpf_probe_read_user::<u64>(ptr_addr) {
            Ok(p) if p != 0 => p,
            _ => break,
        };
        if offset > 0 && offset < 255 {
            dst[offset] = b' ';
            offset += 1;
        }
        if let Some(slice) = dst.get_mut(offset..255) {
            if let Ok(read_bytes) = bpf_probe_read_user_str_bytes(arg_ptr as *const u8, slice) {
                offset += read_bytes.len();
            }
        }
    }
}

/// `syscalls:sys_enter_execve` — captures `filename` (offset 16) and `argv` (offset 24).
#[tracepoint]
pub fn sys_enter_execve(ctx: TracePointContext) -> u32 {
    let filename_ptr = unsafe { ctx.read_at::<u64>(16).unwrap_or(0) };
    let argv_ptr = unsafe { ctx.read_at::<u64>(24).unwrap_or(0) };
    emit_with(RawEventKind::ProcessExec, |ev| {
        if filename_ptr != 0 {
            let _ = unsafe { bpf_probe_read_user_str_bytes(filename_ptr as *const u8, &mut ev.path) };
        }
        unsafe { capture_argv(argv_ptr, &mut ev.cmdline) };
    })
}

/// `syscalls:sys_enter_execveat` — captures `pathname` (offset 24), `argv` (offset 32), `flags` (offset 48).
#[tracepoint]
pub fn sys_enter_execveat(ctx: TracePointContext) -> u32 {
    let filename_ptr = unsafe { ctx.read_at::<u64>(24).unwrap_or(0) };
    let argv_ptr = unsafe { ctx.read_at::<u64>(32).unwrap_or(0) };
    let flags = unsafe { ctx.read_at::<i64>(48).unwrap_or(0) };
    emit_with(RawEventKind::ProcessExec, |ev| {
        ev.arg0 = flags;
        if filename_ptr != 0 {
            let _ = unsafe { bpf_probe_read_user_str_bytes(filename_ptr as *const u8, &mut ev.path) };
        }
        unsafe { capture_argv(argv_ptr, &mut ev.cmdline) };
    })
}

#[tracepoint]
pub fn sched_process_exit(_ctx: TracePointContext) -> u32 {
    emit_with(RawEventKind::ProcessExit, |_| {})
}

#[tracepoint]
pub fn sched_process_fork(ctx: TracePointContext) -> u32 {
    if is_high_signal_enabled() {
        return 0;
    }
    let child_pid = unsafe { ctx.read_at::<i32>(FORK_CHILD_PID_OFFSET).unwrap_or(0) };
    emit_with(RawEventKind::ProcessFork, |ev| {
        ev.arg0 = child_pid as i64;
    })
}

/// Returns true if the first 4 bytes of `prefix` match `/etc`, `/roo`, or `/var`.
#[inline(always)]
fn is_watched_open_prefix(prefix: [u8; 4]) -> bool {
    prefix == *b"/etc" || prefix == *b"/roo" || prefix == *b"/var"
}

#[tracepoint]
pub fn sys_enter_openat(ctx: TracePointContext) -> u32 {
    let filename_ptr = unsafe { ctx.read_at::<u64>(24).unwrap_or(0) };
    let flags = unsafe { ctx.read_at::<i64>(32).unwrap_or(0) };
    if filename_ptr == 0 {
        return 0;
    }
    // In-kernel high-signal pre-filter: drop read-only opens outside /etc, /root, /var
    // before touching the ring buffer.
    if is_high_signal_enabled() {
        let prefix = unsafe { bpf_probe_read_user::<[u8; 4]>(filename_ptr as *const [u8; 4]).unwrap_or([0; 4]) };
        if !is_watched_open_prefix(prefix) {
            return 0;
        }
        if (flags & OPEN_WRITE_MASK) == 0 && prefix == *b"/var" {
            // Only /var/ossec/etc or /var/log/fibratus are interesting; allow /var through
            // to userspace for exact prefix check, while /proc, /sys, /usr, /lib are already dropped.
        }
    }
    emit_with(RawEventKind::FileOpen, |ev| {
        ev.arg0 = flags;
        let _ = unsafe { bpf_probe_read_user_str_bytes(filename_ptr as *const u8, &mut ev.path) };
    })
}

#[tracepoint]
pub fn sys_enter_unlinkat(ctx: TracePointContext) -> u32 {
    let pathname_ptr = unsafe { ctx.read_at::<u64>(24).unwrap_or(0) };
    emit_with(RawEventKind::FileDelete, |ev| {
        if pathname_ptr != 0 {
            let _ = unsafe { bpf_probe_read_user_str_bytes(pathname_ptr as *const u8, &mut ev.path) };
        }
    })
}

/// `syscalls:sys_enter_renameat2` — file rename (`oldname` offset 24, `newname` offset 40).
#[tracepoint]
pub fn sys_enter_renameat2(ctx: TracePointContext) -> u32 {
    let oldname_ptr = unsafe { ctx.read_at::<u64>(24).unwrap_or(0) };
    let newname_ptr = unsafe { ctx.read_at::<u64>(40).unwrap_or(0) };
    emit_with(RawEventKind::FileRename, |ev| {
        if newname_ptr != 0 {
            let _ = unsafe { bpf_probe_read_user_str_bytes(newname_ptr as *const u8, &mut ev.path) };
        }
        if oldname_ptr != 0 {
            let _ = unsafe { bpf_probe_read_user_str_bytes(oldname_ptr as *const u8, &mut ev.cmdline) };
        }
    })
}

/// `syscalls:sys_enter_truncate` — log/file truncation (`path` offset 16, `length` offset 24).
#[tracepoint]
pub fn sys_enter_truncate(ctx: TracePointContext) -> u32 {
    let path_ptr = unsafe { ctx.read_at::<u64>(16).unwrap_or(0) };
    let length = unsafe { ctx.read_at::<i64>(24).unwrap_or(-1) };
    if is_high_signal_enabled() && length != 0 {
        return 0;
    }
    emit_with(RawEventKind::FileTruncate, |ev| {
        ev.arg0 = length;
        if path_ptr != 0 {
            let _ = unsafe { bpf_probe_read_user_str_bytes(path_ptr as *const u8, &mut ev.path) };
        }
    })
}

/// `syscalls:sys_enter_ftruncate` — fd-based truncation (`fd` offset 16, `length` offset 24).
#[tracepoint]
pub fn sys_enter_ftruncate(ctx: TracePointContext) -> u32 {
    let fd = unsafe { ctx.read_at::<i64>(16).unwrap_or(-1) };
    let length = unsafe { ctx.read_at::<i64>(24).unwrap_or(-1) };
    if fd < 0 || (is_high_signal_enabled() && length != 0) {
        return 0;
    }
    emit_with(RawEventKind::FileTruncate, |ev| {
        // Store fd in ppid field (positive) and length in arg0 so userspace can resolve /proc/<pid>/fd/<fd>.
        ev.ppid = fd as u32;
        ev.arg0 = length;
    })
}

#[repr(C)]
#[derive(Copy, Clone)]
struct SockAddrIn {
    sin_family: u16,
    sin_port: u16,
    sin_addr: u32,
}

#[repr(C)]
#[derive(Copy, Clone)]
struct SockAddrIn6 {
    sin6_family: u16,
    sin6_port: u16,
    sin6_flowinfo: u32,
    sin6_addr: [u8; 16],
    sin6_scope_id: u32,
}

#[tracepoint]
pub fn sys_enter_connect(ctx: TracePointContext) -> u32 {
    let sockaddr_ptr = unsafe { ctx.read_at::<u64>(24).unwrap_or(0) };
    let mut packed: i64 = 0;
    let mut kind = RawEventKind::NetConnect;
    let mut v6_buf = [0u8; 18];
    let mut is_v6 = false;

    if sockaddr_ptr != 0 {
        if let Ok(family) = unsafe { bpf_probe_read_user::<u16>(sockaddr_ptr as *const u16) } {
            if family == 2 {
                if let Ok(sa) = unsafe { bpf_probe_read_user::<SockAddrIn>(sockaddr_ptr as *const SockAddrIn) } {
                    if u16::from_be(sa.sin_port) == 53 {
                        kind = RawEventKind::DnsQuery;
                    }
                    packed = ((2u64 << 48) | ((sa.sin_addr as u64) << 16) | (sa.sin_port as u64)) as i64;
                }
            } else if family == 10 {
                if let Ok(sa6) = unsafe { bpf_probe_read_user::<SockAddrIn6>(sockaddr_ptr as *const SockAddrIn6) } {
                    if u16::from_be(sa6.sin6_port) == 53 {
                        kind = RawEventKind::DnsQuery;
                    }
                    packed = (10u64 << 48) as i64;
                    v6_buf[..16].copy_from_slice(&sa6.sin6_addr);
                    let port_bytes = sa6.sin6_port.to_ne_bytes();
                    v6_buf[16] = port_bytes[0];
                    v6_buf[17] = port_bytes[1];
                    is_v6 = true;
                }
            } else {
                if is_high_signal_enabled() {
                    return 0;
                }
                packed = ((family as u64) << 48) as i64;
            }
        }
    }

    emit_with(kind, |ev| {
        ev.arg0 = packed;
        if is_v6 {
            ev.path[..18].copy_from_slice(&v6_buf);
        }
    })
}

/// `uprobe/getaddrinfo` on `libc.so.6` — captures plaintext hostname (`node`, arg0).
#[uprobe]
pub fn uprobe_getaddrinfo(ctx: ProbeContext) -> u32 {
    let node_ptr: u64 = ctx.arg(0).unwrap_or(0);
    if node_ptr == 0 {
        return 0;
    }
    emit_with(RawEventKind::DnsQuery, |ev| {
        let _ = unsafe { bpf_probe_read_user_str_bytes(node_ptr as *const u8, &mut ev.path) };
    })
}

#[tracepoint]
pub fn sys_enter_ptrace(ctx: TracePointContext) -> u32 {
    let request = unsafe { ctx.read_at::<i64>(16).unwrap_or(0) };
    let target_pid = unsafe { ctx.read_at::<i64>(24).unwrap_or(0) };
    emit_with(RawEventKind::Ptrace, |ev| {
        ev.arg0 = request;
        ev.ppid = target_pid as u32;
    })
}

#[tracepoint]
pub fn sys_enter_finit_module(ctx: TracePointContext) -> u32 {
    let uargs_ptr = unsafe { ctx.read_at::<u64>(24).unwrap_or(0) };
    let flags = unsafe { ctx.read_at::<i64>(32).unwrap_or(0) };
    emit_with(RawEventKind::ModuleLoad, |ev| {
        ev.arg0 = flags;
        if uargs_ptr != 0 {
            let _ = unsafe { bpf_probe_read_user_str_bytes(uargs_ptr as *const u8, &mut ev.path) };
        }
    })
}

#[tracepoint]
pub fn sys_enter_init_module(_ctx: TracePointContext) -> u32 {
    emit_with(RawEventKind::ModuleLoad, |_| {})
}

/// `syscalls:sys_enter_mmap`:
/// - File-backed `PROT_EXEC` (`fd >= 0`): emits `ImageLoad` (`LoadModule` parity).
/// - Anonymous `PROT_WRITE | PROT_EXEC` (`fd < 0`): emits `VirtualAlloc` (shellcode/RWX parity).
#[tracepoint]
pub fn sys_enter_mmap(ctx: TracePointContext) -> u32 {
    let prot = unsafe { ctx.read_at::<i64>(32).unwrap_or(0) };
    let fd = unsafe { ctx.read_at::<i64>(48).unwrap_or(-1) };
    if (prot & PROT_EXEC) == 0 {
        return 0;
    }
    if fd < 0 {
        if (prot & PROT_WRITE) != 0 {
            return emit_with(RawEventKind::VirtualAlloc, |ev| {
                ev.arg0 = prot;
            });
        }
        return 0;
    }
    emit_with(RawEventKind::ImageLoad, |ev| {
        ev.arg0 = fd;
    })
}

/// `syscalls:sys_enter_mprotect` — detects memory pages transitioned to `PROT_EXEC` (RWX shellcode).
#[tracepoint]
pub fn sys_enter_mprotect(ctx: TracePointContext) -> u32 {
    let prot = unsafe { ctx.read_at::<i64>(32).unwrap_or(0) };
    if (prot & (PROT_WRITE | PROT_EXEC)) != (PROT_WRITE | PROT_EXEC) {
        return 0;
    }
    emit_with(RawEventKind::VirtualAlloc, |ev| {
        ev.arg0 = prot;
    })
}

/// `syscalls:sys_enter_memfd_create` — fileless anonymous memory-backed file creation.
#[tracepoint]
pub fn sys_enter_memfd_create(ctx: TracePointContext) -> u32 {
    let uname_ptr = unsafe { ctx.read_at::<u64>(16).unwrap_or(0) };
    let flags = unsafe { ctx.read_at::<i64>(24).unwrap_or(0) };
    emit_with(RawEventKind::MemfdCreate, |ev| {
        ev.arg0 = flags;
        if uname_ptr != 0 {
            let _ = unsafe { bpf_probe_read_user_str_bytes(uname_ptr as *const u8, &mut ev.path) };
        }
    })
}

/// `syscalls:sys_enter_process_vm_writev` — cross-process memory injection.
#[tracepoint]
pub fn sys_enter_process_vm_writev(ctx: TracePointContext) -> u32 {
    let target_pid = unsafe { ctx.read_at::<i64>(16).unwrap_or(0) };
    emit_with(RawEventKind::ProcessVmWrite, |ev| {
        ev.ppid = target_pid as u32;
    })
}

/// `syscalls:sys_enter_setuid` — privilege change (`uid` at offset 16).
#[tracepoint]
pub fn sys_enter_setuid(ctx: TracePointContext) -> u32 {
    let target_uid = unsafe { ctx.read_at::<i64>(16).unwrap_or(-1) };
    if is_high_signal_enabled() && target_uid != 0 {
        return 0;
    }
    emit_with(RawEventKind::PrivilegeChange, |ev| {
        ev.arg0 = target_uid;
    })
}

/// `syscalls:sys_enter_setgid` — privilege change (`gid` at offset 16).
#[tracepoint]
pub fn sys_enter_setgid(ctx: TracePointContext) -> u32 {
    let target_gid = unsafe { ctx.read_at::<i64>(16).unwrap_or(-1) };
    if is_high_signal_enabled() && target_gid != 0 {
        return 0;
    }
    emit_with(RawEventKind::PrivilegeChange, |ev| {
        ev.arg0 = target_gid;
    })
}

/// `syscalls:sys_enter_setresuid` — privilege escalation (`ruid`=16, `euid`=24, `suid`=32).
#[tracepoint]
pub fn sys_enter_setresuid(ctx: TracePointContext) -> u32 {
    let ruid = unsafe { ctx.read_at::<i64>(16).unwrap_or(-1) };
    let euid = unsafe { ctx.read_at::<i64>(24).unwrap_or(-1) };
    let suid = unsafe { ctx.read_at::<i64>(32).unwrap_or(-1) };
    let target = if ruid == 0 || euid == 0 || suid == 0 { 0 } else { euid };
    if is_high_signal_enabled() && target != 0 {
        return 0;
    }
    emit_with(RawEventKind::PrivilegeChange, |ev| {
        ev.arg0 = target;
    })
}

/// `syscalls:sys_enter_setreuid` — privilege escalation (`ruid`=16, `euid`=24).
#[tracepoint]
pub fn sys_enter_setreuid(ctx: TracePointContext) -> u32 {
    let ruid = unsafe { ctx.read_at::<i64>(16).unwrap_or(-1) };
    let euid = unsafe { ctx.read_at::<i64>(24).unwrap_or(-1) };
    let target = if ruid == 0 || euid == 0 { 0 } else { euid };
    if is_high_signal_enabled() && target != 0 {
        return 0;
    }
    emit_with(RawEventKind::PrivilegeChange, |ev| {
        ev.arg0 = target;
    })
}

/// `syscalls:sys_enter_capset` — capability elevation by non-root process.
#[tracepoint]
pub fn sys_enter_capset(_ctx: TracePointContext) -> u32 {
    let uid = bpf_get_current_uid_gid() as u32;
    if is_high_signal_enabled() && uid == 0 {
        return 0;
    }
    emit_with(RawEventKind::PrivilegeChange, |ev| {
        ev.arg0 = 0;
    })
}

/// `syscalls:sys_enter_bpf` — eBPF syscall (`cmd` at offset 16, `BPF_PROG_LOAD = 5`).
#[tracepoint]
pub fn sys_enter_bpf(ctx: TracePointContext) -> u32 {
    let cmd = unsafe { ctx.read_at::<i64>(16).unwrap_or(-1) };
    if is_high_signal_enabled() && cmd != 5 {
        return 0;
    }
    emit_with(RawEventKind::BpfSyscall, |ev| {
        ev.arg0 = cmd;
    })
}

/// `syscalls:sys_enter_kill` — detects attempts to kill protected sensor PIDs.
#[tracepoint]
pub fn sys_enter_kill(ctx: TracePointContext) -> u32 {
    let target_pid = unsafe { ctx.read_at::<i64>(16).unwrap_or(0) };
    let sig = unsafe { ctx.read_at::<i64>(24).unwrap_or(0) };
    if target_pid <= 0 || sig == 0 {
        return 0;
    }
    let tpid = target_pid as u32;
    if unsafe { PROTECTED_PIDS.get(&tpid).is_none() } {
        return 0;
    }
    emit_with(RawEventKind::SensorKill, |ev| {
        ev.ppid = tpid;
        ev.arg0 = sig;
    })
}

/// `syscalls:sys_enter_tgkill` — detects thread-targeted kill signals against protected sensors.
#[tracepoint]
pub fn sys_enter_tgkill(ctx: TracePointContext) -> u32 {
    let tgid = unsafe { ctx.read_at::<i64>(16).unwrap_or(0) };
    let sig = unsafe { ctx.read_at::<i64>(32).unwrap_or(0) };
    if tgid <= 0 || sig == 0 {
        return 0;
    }
    let tpid = tgid as u32;
    if unsafe { PROTECTED_PIDS.get(&tpid).is_none() } {
        return 0;
    }
    emit_with(RawEventKind::SensorKill, |ev| {
        ev.ppid = tpid;
        ev.arg0 = sig;
    })
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
