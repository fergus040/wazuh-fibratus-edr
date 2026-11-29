//! `fibratus-common` defines two layers of types:
//!
//! 1. **Kernel-to-userspace ABI (`RawKernelEvent`, `RawEventKind`)**:
//!    Fixed-size, `#[repr(C)]`, `no_std`-compatible structs passed from `fibratus-ebpf`
//!    to `fibratus-core` over an eBPF RingBuf.
//!
//! 2. **Unified Wazuh JSON Envelope (`FibratusEvent`)** (behind the `std` feature):
//!    The normalized JSON schema emitted by both Windows Fibratus and Linux `fibratus-rs`.

#![cfg_attr(not(feature = "std"), no_std)]

#[cfg(feature = "std")]
pub mod schema;

/// Discriminant identifying which kernel probe emitted a [`RawKernelEvent`].
#[repr(u32)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RawEventKind {
    ProcessExec = 1,
    ProcessExit = 2,
    ProcessFork = 3,
    FileOpen = 4,
    FileDelete = 5,
    NetConnect = 6,
    Ptrace = 7,
    ModuleLoad = 8,
    ImageLoad = 9,
    DnsQuery = 10,
    MemfdCreate = 11,
    ProcessVmWrite = 12,
    PrivilegeChange = 13,
    BpfSyscall = 14,
    VirtualAlloc = 15,
    FileRename = 16,
    FileTruncate = 17,
    SensorKill = 18,
    DroppedEvents = 19,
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
            11 => Some(Self::MemfdCreate),
            12 => Some(Self::ProcessVmWrite),
            13 => Some(Self::PrivilegeChange),
            14 => Some(Self::BpfSyscall),
            15 => Some(Self::VirtualAlloc),
            16 => Some(Self::FileRename),
            17 => Some(Self::FileTruncate),
            18 => Some(Self::SensorKill),
            19 => Some(Self::DroppedEvents),
            _ => None,
        }
    }
}

/// Fixed-size C-layout event emitted from eBPF kernel probes into the ring buffer.
#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct RawKernelEvent {
    pub ktime_ns: u64,
    pub kind: u32,
    pub tid: u32,
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub arg0: i64,
    pub comm: [u8; 16],
    /// Primary path, DNS hostname, or packed IPv6 endpoint.
    pub path: [u8; 256],
    /// Command-line arguments captured directly in eBPF on `execve`/`execveat`
    /// to eliminate `/proc/<pid>/cmdline` race conditions on short-lived processes.
    pub cmdline: [u8; 256],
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
            cmdline: [0u8; 256],
        }
    }
}
