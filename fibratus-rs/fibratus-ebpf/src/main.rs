//! Kernel-space eBPF probes for `fibratus-rs`.
//!
//! # Architecture Notes for Human Readers
//! - Compiles to `bpfel-unknown-none` (`#![no_std]`, `#![no_main]`).
//! - Attaches exclusively to stable Linux kernel **tracepoints** (`sched:*` and `syscalls:*`).
//! - Tracepoint argument offsets follow `/sys/kernel/tracing/events/<cat>/<name>/format`
//!   (uniform 8-byte syscall args starting at offset 16 on both 64-bit x86_64 and aarch64;
//!   `sched_process_fork` `child_pid` offset is parameterized by architecture).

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

/// `sched:sched_process_fork` `child_pid` field offset (44 on 64-bit x86_64/aarch64).
#[cfg(target_arch = "aarch64")]
const FORK_CHILD_PID_OFFSET: usize = 44;
#[cfg(not(target_arch = "aarch64"))]
const FORK_CHILD_PID_OFFSET: usize = 44;

/// `PROT_EXEC` flag for `mmap()` (Sysmon ID 7 ImageLoad detection).
const PROT_EXEC: i64 = 0x4;

/// Shared 4 MiB kernel-to-userspace ring buffer for telemetry events.
#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(4 * 1024 * 1024, 0);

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

#[tracepoint]
pub fn sched_process_exec(_ctx: TracePointContext) -> u32 {
    emit_with(RawEventKind::ProcessExec, |_| {})
}

#[tracepoint]
pub fn sched_process_exit(_ctx: TracePointContext) -> u32 {
    emit_with(RawEventKind::ProcessExit, |_| {})
}

#[tracepoint]
pub fn sched_process_fork(ctx: TracePointContext) -> u32 {
    let child_pid = unsafe { ctx.read_at::<i32>(FORK_CHILD_PID_OFFSET).unwrap_or(0) };
    emit_with(RawEventKind::ProcessFork, |ev| {
        ev.arg0 = child_pid as i64;
    })
}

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

#[tracepoint]
pub fn sys_enter_unlinkat(ctx: TracePointContext) -> u32 {
    let pathname_ptr = unsafe { ctx.read_at::<u64>(24).unwrap_or(0) };
    emit_with(RawEventKind::FileDelete, |ev| {
        if pathname_ptr != 0 {
            let _ = unsafe { bpf_probe_read_user_str_bytes(pathname_ptr as *const u8, &mut ev.path) };
        }
    })
}

#[repr(C)]
#[derive(Copy, Clone)]
struct SockAddrIn {
    sin_family: u16,
    sin_port: u16, // big-endian
    sin_addr: u32, // big-endian
}

#[repr(C)]
#[derive(Copy, Clone)]
struct SockAddrIn6 {
    sin6_family: u16,
    sin6_port: u16,     // big-endian
    sin6_flowinfo: u32,
    sin6_addr: [u8; 16],
    sin6_scope_id: u32,
}

/// Tracepoint: `syscalls:sys_enter_connect`
/// Supports both IPv4 (`AF_INET == 2`) and IPv6 (`AF_INET6 == 10`).
/// Connections targeting port 53 are classified as `DnsQuery` (Sysmon ID 22).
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
                    let port_host = u16::from_be(sa.sin_port);
                    if port_host == 53 {
                        kind = RawEventKind::DnsQuery;
                    }
                    packed = ((2u64 << 48) | ((sa.sin_addr as u64) << 16) | (sa.sin_port as u64)) as i64;
                }
            } else if family == 10 {
                if let Ok(sa6) = unsafe { bpf_probe_read_user::<SockAddrIn6>(sockaddr_ptr as *const SockAddrIn6) } {
                    let port_host = u16::from_be(sa6.sin6_port);
                    if port_host == 53 {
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

/// Tracepoint: `syscalls:sys_enter_mmap`
/// Emits `ImageLoad` (Sysmon ID 7) when `PROT_EXEC` is requested on a file descriptor (`fd >= 0`).
/// Tracepoint offsets: `prot` at 32, `fd` at 48.
#[tracepoint]
pub fn sys_enter_mmap(ctx: TracePointContext) -> u32 {
    let prot = unsafe { ctx.read_at::<i64>(32).unwrap_or(0) };
    let fd = unsafe { ctx.read_at::<i64>(48).unwrap_or(-1) };
    if (prot & PROT_EXEC) == 0 || fd < 0 {
        return 0;
    }
    emit_with(RawEventKind::ImageLoad, |ev| {
        ev.arg0 = fd;
    })
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
