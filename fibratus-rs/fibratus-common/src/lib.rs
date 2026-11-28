//! `fibratus-common` defines two layers of types:
//!
//! 1. **Kernel-to-userspace ABI (`RawKernelEvent`, `RawEventKind`)**:
//!    Fixed-size, `#[repr(C)]`, `no_std`-compatible structs passed from `fibratus-ebpf`
//!    to `fibratus-core` over an eBPF RingBuf.
//!
//! 2. **Unified Wazuh JSON Envelope (`FibratusEvent`)** (behind the `std` feature):
//!    The normalized JSON schema emitted by both Windows Fibratus and Linux `fibratus-rs`
//!    so that Wazuh decoders (`0500-fibratus_decoders.xml`) and rules work identically
//!    across both operating systems.

#![cfg_attr(not(feature = "std"), no_std)]

#[cfg(feature = "std")]
pub mod schema;

/// Discriminant identifying which kernel probe emitted a [`RawKernelEvent`].
#[repr(u32)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RawEventKind {
    /// `sched:sched_process_exec` — a process replaced its image via `execve`/`execveat`.
    ProcessExec = 1,
    /// `sched:sched_process_exit` — a process or thread terminated.
    ProcessExit = 2,
    /// `sched:sched_process_fork` — a parent process forked/cloned a child.
    ProcessFork = 3,
    /// `syscalls:sys_enter_openat` — a process opened or created a file.
    FileOpen = 4,
    /// `syscalls:sys_enter_unlinkat` — a process deleted a file or directory.
    FileDelete = 5,
    /// `syscalls:sys_enter_connect` — a process initiated an outbound socket connection.
    NetConnect = 6,
    /// `syscalls:sys_enter_ptrace` — a process invoked `ptrace` (injection/debugging).
    Ptrace = 7,
    /// `syscalls:sys_enter_finit_module` / `init_module` — kernel module load (Sysmon ID 6).
    ModuleLoad = 8,
    /// `syscalls:sys_enter_mmap` (`PROT_EXEC` file-backed) — shared library / image load (Sysmon ID 7).
    ImageLoad = 9,
    /// `syscalls:sys_enter_connect` to port 53 — DNS query (Sysmon ID 22).
    DnsQuery = 10,
}

impl RawEventKind {
    /// Converts a raw `u32` discriminant back into [`RawEventKind`].
    pub const fn from_u32(val: u32) -> Option<Self> {
        match val {
            1 => Some(Self::ProcessExec),
            2 => Some(Self::ProcessExit),
            3 => Some(Self::ProcessFork),
            4 => Some(Self::FileOpen),
            5 => Some(Self::FileDelete),
            6 => Some(Self::NetConnect),
            7 => Some(Self::Ptrace),
            8 => Some(Self::ModuleLoad),
            9 => Some(Self::ImageLoad),
            10 => Some(Self::DnsQuery),
            _ => None,
        }
    }
}

/// Fixed-size C-layout event emitted from eBPF kernel probes into the ring buffer.
///
/// Why fixed-size? The Linux eBPF verifier forbids dynamic heap allocation in kernel
/// probes, and `#[repr(C)]` guarantees identical field offsets between the eBPF ELF
/// target (`bpfel-unknown-none`) and the userspace reader (`x86_64` / `aarch64`).
#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct RawKernelEvent {
    /// Monotonic kernel timestamp in nanoseconds (`bpf_ktime_get_ns()`).
    pub ktime_ns: u64,
    /// Event kind discriminant (matches [`RawEventKind`]).
    pub kind: u32,
    /// Thread ID (kernel `pid` in `task_struct`).
    pub tid: u32,
    /// Process ID (kernel `tgid` in `task_struct`).
    pub pid: u32,
    /// Parent Process ID (or child PID for `ProcessFork` when captured in probe).
    pub ppid: u32,
    /// Effective User ID (`bpf_get_current_uid_gid() & 0xFFFFFFFF`).
    pub uid: u32,
    /// Event-specific integer:
    /// - `FileOpen`: `flags`
    /// - `NetConnect`: packed `(af_family << 16) | port` or raw IPv4/port
    /// - `Ptrace`: `request`
    pub arg0: i64,
    /// Short task `comm` name (up to 16 bytes including NUL, matching `TASK_COMM_LEN`).
    pub comm: [u8; 16],
    /// Optional path or target buffer captured from syscall arguments (NUL-terminated).
    pub path: [u8; 256],
}

impl RawKernelEvent {
    /// Creates a zero-initialized [`RawKernelEvent`] for safe population in eBPF probes.
    pub const fn zeroed(kind: RawEventKind) -> Self {
        Self {
            ktime_ns: 0,
            kind: kind as u32,
            tid: 0,
            pid: 0,
            ppid: 0,
            uid: 0,
            arg0: 0,
            comm: [0u8; 16],
            path: [0u8; 256],
        }
    }
}
