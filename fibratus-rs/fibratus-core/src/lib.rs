//! `fibratus-core` userspace library.
//!
//! Modules:
//! - [`proc_enrich`]: Safe `/proc` reader for process cmdline, exe, cwd, ppid, and parent info.
//! - [`normalizer`]: Converts [`fibratus_common::RawKernelEvent`] into [`fibratus_common::schema::FibratusEvent`].
//! - [`sink`]: Thread-safe rotating NDJSON log writer for Wazuh `localfile` ingestion.
//! - [`ebpf_loader`]: Live `aya` eBPF loader and `RingBuf` consumer (enabled with `--features ebpf`).

#[cfg(feature = "ebpf")]
pub mod ebpf_loader;
pub mod normalizer;
pub mod proc_enrich;
pub mod sink;
