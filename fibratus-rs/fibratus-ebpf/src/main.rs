//! Kernel-space eBPF probes for `fibratus-rs`.
//!
//! # Architecture Notes for Human Readers
//! - Compiles to `bpfel-unknown-none` (`#![no_std]`, `#![no_main]`).
//! - Attaches exclusively to stable Linux kernel **tracepoints** (`sched:*` and `syscalls:*`)
//!   so it does not depend on unstable kernel struct offsets.
//! - Uses `aya_ebpf::helpers::bpf_probe_read_user_str_bytes` and `bpf_probe_read_user`
//!   to safely copy syscall arguments (file paths, `sockaddr_in`) from user memory.
//! - Submits fixed-size [`RawKernelEvent`] structs into the 4 MiB `EVENTS` `RingBuf`.

#![no_std]
#![no_main]

use aya_ebpf::{
    helpers::{
        bpf_get_current_comm, bpf_get_current_pid_tgid, bpf_get_current_uid_gid,
        bpf_ktime_get_ns, bpf_probe_read_user, bpf_probe_read_user_str_bytes,
    },
    macros::{map, tracepoint},
    maps::RingBuf,
    programs::TracePointContext,
};
use fibratus_common::{RawEventKind, RawKernelEvent};

/// Shared 4 MiB kernel-to-userspace ring buffer for telemetry events.
#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(4 * 1024 * 1024, 0);

/// Populates common task identity fields (`ktime_ns`, `tid`, `pid`, `uid`, `comm`).
#[inline(always)]
fn fill_common(ev: &mut RawKernelEvent) {
    ev.ktime_ns = unsafe { bpf_ktime_get_ns() };
    let pid_tgid = bpf_get_current_pid_tgid();
    // Upper 32 bits = tgid (userspace PID); lower 32 bits = kernel pid (userspace TID).
    ev.pid = (pid_tgid >> 32) as u32;
    ev.tid = pid_tgid as u32;
    ev.uid = bpf_get_current_uid_gid() as u32;
    if let Ok(comm) = bpf_get_current_comm() {
        ev.comm = comm;
    }
}

/// Reserves a slot in `EVENTS`, populates common fields, and invokes `populate` before submitting.
#[inline(always)]
fn emit_with<F>(kind: RawEventKind, populate: F) -> u32
where
    F: FnOnce(&mut RawKernelEvent),
{
    if let Some(mut entry) = EVENTS.reserve::<RawKernelEvent>(0) {
        let ev = entry.as_mut_ptr();
        unsafe {
            *ev = RawKernelEvent::zeroed(kind);
            fill_common(&mut *ev);
            populate(&mut *ev);
        }
        entry.submit(0);
    }
    0
}

/// Tracepoint: `sched:sched_process_exec`
/// Fires whenever a process successfully executes a new binary (`execve`/`execveat`).
#[tracepoint]
pub fn sched_process_exec(_ctx: TracePointContext) -> u32 {
    emit_with(RawEventKind::ProcessExec, |_| {})
}

/// Tracepoint: `sched:sched_process_exit`
/// Fires when a task exits.
#[tracepoint]
pub fn sched_process_exit(_ctx: TracePointContext) -> u32 {
    emit_with(RawEventKind::ProcessExit, |_| {})
}

/// Tracepoint: `sched:sched_process_fork`
/// Fires when a parent process forks/clones a child process.
/// Tracepoint format on x86_64: `parent_pid` at offset 24, `child_pid` at offset 44.
#[tracepoint]
pub fn sched_process_fork(ctx: TracePointContext) -> u32 {
    let child_pid = unsafe { ctx.read_at::<i32>(44).unwrap_or(0) };
    emit_with(RawEventKind::ProcessFork, |ev| {
        ev.arg0 = child_pid as i64;
    })
}

/// Tracepoint: `syscalls:sys_enter_openat`
/// x86_64 tracepoint format:
/// - offset 16: `dfd` (`int` / `long`)
/// - offset 24: `filename` (`const char __user *`)
/// - offset 32: `flags` (`int` / `long`)
#[tracepoint]
pub fn sys_enter_openat(ctx: TracePointContext) -> u32 {
    let filename_ptr = unsafe { ctx.read_at::<u64>(24).unwrap_or(0) };
    let flags = unsafe { ctx.read_at::<i64>(32).unwrap_or(0) };
    emit_with(RawEventKind::FileOpen, |ev| {
        ev.arg0 = flags;
        if filename_ptr != 0 {
            let _ = unsafe { bpf_probe_read_user_str_bytes(filename_ptr as *const u8, &mut ev.path) };
        }
    })
}

/// Tracepoint: `syscalls:sys_enter_unlinkat`
/// x86_64 tracepoint format:
/// - offset 16: `dfd`
/// - offset 24: `pathname` (`const char __user *`)
#[tracepoint]
pub fn sys_enter_unlinkat(ctx: TracePointContext) -> u32 {
    let pathname_ptr = unsafe { ctx.read_at::<u64>(24).unwrap_or(0) };
    emit_with(RawEventKind::FileDelete, |ev| {
        if pathname_ptr != 0 {
            let _ = unsafe { bpf_probe_read_user_str_bytes(pathname_ptr as *const u8, &mut ev.path) };
        }
    })
}

/// Minimal `sockaddr_in` layout for IPv4 `connect()` extraction in `no_std` eBPF.
#[repr(C)]
#[derive(Copy, Clone)]
struct SockAddrIn {
    sin_family: u16,
    sin_port: u16, // network byte order (big-endian)
    sin_addr: u32, // network byte order (big-endian)
}

/// Tracepoint: `syscalls:sys_enter_connect`
/// x86_64 tracepoint format:
/// - offset 16: `fd`
/// - offset 24: `uservaddr` (`struct sockaddr __user *`)
///
/// For IPv4 (`AF_INET == 2`), we pack `sin_addr` and `sin_port` into `ev.arg0`
/// so userspace can format `a.b.c.d:port` without `sprintf` in kernel space.
#[tracepoint]
pub fn sys_enter_connect(ctx: TracePointContext) -> u32 {
    let sockaddr_ptr = unsafe { ctx.read_at::<u64>(24).unwrap_or(0) };
    let mut packed: i64 = 0;
    if sockaddr_ptr != 0 {
        if let Ok(sa) = unsafe { bpf_probe_read_user::<SockAddrIn>(sockaddr_ptr as *const SockAddrIn) } {
            if sa.sin_family == 2 {
                // Pack: upper 32 bits = sin_addr (network order), lower 16 bits = sin_port, bit 48 = AF_INET flag
                let addr = sa.sin_addr as u64;
                let port = sa.sin_port as u64;
                packed = ((2u64 << 48) | (addr << 16) | port) as i64;
            } else {
                packed = ((sa.sin_family as u64) << 48) as i64;
            }
        }
    }
    emit_with(RawEventKind::NetConnect, |ev| {
        ev.arg0 = packed;
    })
}

/// Tracepoint: `syscalls:sys_enter_ptrace`
/// x86_64 tracepoint format:
/// - offset 16: `request` (`long`)
/// - offset 24: `pid` (`long` target PID)
#[tracepoint]
pub fn sys_enter_ptrace(ctx: TracePointContext) -> u32 {
    let request = unsafe { ctx.read_at::<i64>(16).unwrap_or(0) };
    let target_pid = unsafe { ctx.read_at::<i64>(24).unwrap_or(0) };
    emit_with(RawEventKind::Ptrace, |ev| {
        ev.arg0 = request;
        ev.ppid = target_pid as u32;
    })
}

/// Tracepoint: `syscalls:sys_enter_finit_module`
/// Fires when a kernel module is loaded via file descriptor (Sysmon ID 6 equivalent).
/// x86_64 tracepoint format:
/// - offset 16: `fd` (`int`)
/// - offset 24: `uargs` (`const char __user *`)
/// - offset 32: `flags` (`int`)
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

/// Tracepoint: `syscalls:sys_enter_init_module`
/// Fires when a kernel module is loaded from a memory buffer (`insmod` / rootkit).
#[tracepoint]
pub fn sys_enter_init_module(_ctx: TracePointContext) -> u32 {
    emit_with(RawEventKind::ModuleLoad, |_| {})
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
