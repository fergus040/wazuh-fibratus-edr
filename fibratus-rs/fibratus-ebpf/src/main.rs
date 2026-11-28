//! Kernel-space eBPF probes for `fibratus-rs`.
//!
//! # Architecture Notes for Human Readers
//! - Compiles to `bpfel-unknown-none` (`#![no_std]`, `#![no_main]`).
//! - Eliminates `/proc` races on process creation by capturing `filename` and `argv`
//!   directly in `sys_enter_execve` / `sys_enter_execveat` before the process can exit.
//! - Covers fileless execution (`memfd_create`), memory injection (`process_vm_writev`,
//!   `ptrace`), privilege escalation (`setuid`, `setgid`), kernel/eBPF rootkits
//!   (`finit_module`, `init_module`, `bpf`), and DNS hostname resolution (`uprobe/getaddrinfo`).

#![no_std]
#![no_main]

use aya_ebpf::{
    helpers::{
        bpf_get_current_comm, bpf_get_current_pid_tgid, bpf_get_current_uid_gid,
        bpf_ktime_get_ns, bpf_probe_read_user, bpf_probe_read_user_str_bytes,
    },
    macros::{map, tracepoint, uprobe},
    maps::RingBuf,
    programs::{ProbeContext, TracePointContext},
};
use fibratus_common::{RawEventKind, RawKernelEvent};

#[cfg(target_arch = "aarch64")]
const FORK_CHILD_PID_OFFSET: usize = 44;
#[cfg(not(target_arch = "aarch64"))]
const FORK_CHILD_PID_OFFSET: usize = 44;

const PROT_EXEC: i64 = 0x4;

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

/// Copies up to 6 `argv` strings from user memory into `ev.cmdline` (space-separated).
/// Bounded loop and fixed slice offsets keep the eBPF verifier satisfied.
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
        // Bounded copy up to 64 bytes per argument
        if let Some(slice) = dst.get_mut(offset..255) {
            if let Ok(read_bytes) = bpf_probe_read_user_str_bytes(arg_ptr as *const u8, slice) {
                offset += read_bytes.len();
            }
        }
    }
}

/// `syscalls:sys_enter_execve` — captures `filename` (offset 16) and `argv` (offset 24)
/// directly in kernel context to eliminate `/proc/<pid>` race conditions.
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

/// `syscalls:sys_enter_execveat` — captures `pathname` (offset 24), `argv` (offset 32),
/// and `flags` (offset 48, e.g. `AT_EMPTY_PATH` for `memfd_create` fileless execution).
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

/// `uprobe/getaddrinfo` on `libc.so.6` — captures the plaintext hostname (`node`, arg0)
/// before DNS/DoH/DoT resolution.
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

/// `syscalls:sys_enter_setuid` — privilege change / escalation (`uid` at offset 16).
#[tracepoint]
pub fn sys_enter_setuid(ctx: TracePointContext) -> u32 {
    let target_uid = unsafe { ctx.read_at::<i64>(16).unwrap_or(-1) };
    emit_with(RawEventKind::PrivilegeChange, |ev| {
        ev.arg0 = target_uid;
    })
}

/// `syscalls:sys_enter_setgid` — privilege change / escalation (`gid` at offset 16).
#[tracepoint]
pub fn sys_enter_setgid(ctx: TracePointContext) -> u32 {
    let target_gid = unsafe { ctx.read_at::<i64>(16).unwrap_or(-1) };
    emit_with(RawEventKind::PrivilegeChange, |ev| {
        ev.arg0 = target_gid;
    })
}

/// `syscalls:sys_enter_bpf` — eBPF syscall (`cmd` at offset 16, e.g. `BPF_PROG_LOAD = 5`).
#[tracepoint]
pub fn sys_enter_bpf(ctx: TracePointContext) -> u32 {
    let cmd = unsafe { ctx.read_at::<i64>(16).unwrap_or(-1) };
    emit_with(RawEventKind::BpfSyscall, |ev| {
        ev.arg0 = cmd;
    })
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
