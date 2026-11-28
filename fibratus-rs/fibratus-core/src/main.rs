//! `fibratus-rs` CLI entrypoint.
//!
//! Supports:
//! - Live eBPF collection (when built with `--features ebpf` and run with `CAP_BPF`)
//! - `--simulate` mode for deterministic lab/CI verification without kernel privileges.

use chrono::Utc;
use clap::Parser;
use fibratus_common::schema::HostInfo;
use fibratus_common::{RawEventKind, RawKernelEvent};
use fibratus_core::normalizer::normalize_event;
use fibratus_core::proc_enrich::read_proc_snapshot;
use fibratus_core::sink::RotatingJsonSink;
use std::path::{Path, PathBuf};
#[cfg(not(feature = "ebpf"))]
use tracing::warn;
use tracing::info;

#[derive(Parser, Debug)]
#[command(name = "fibratus-rs", version, about = "Linux EDR telemetry agent for Wazuh")]
struct Cli {
    /// Output NDJSON file tailed by Wazuh Agent <localfile>.
    #[arg(long, default_value = "/var/log/fibratus/events.json")]
    output: String,

    /// Rotate output file after this many megabytes.
    #[arg(long, default_value_t = 50)]
    rotate_mb: u64,

    /// Path to compiled fibratus-ebpf ELF object (used with --features ebpf).
    #[arg(long, default_value = "/usr/local/lib/fibratus/fibratus-ebpf")]
    ebpf_obj: PathBuf,

    /// Emit synthetic Linux process/file/network events for lab & regression testing.
    #[arg(long, default_value_t = false)]
    simulate: bool,

    /// Filter out high-volume noisy events (read-only opens, fork/exit) to prevent agent queue saturation.
    #[arg(long, default_value_t = false)]
    high_signal: bool,
}

fn current_host_info() -> HostInfo {
    let hostname = std::fs::read_to_string("/etc/hostname")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "linux-host".to_string());
    HostInfo {
        hostname,
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
    }
}

fn copy_str_into(buf: &mut [u8], s: &str) {
    let bytes = s.as_bytes();
    let len = bytes.len().min(buf.len().saturating_sub(1));
    buf[..len].copy_from_slice(&bytes[..len]);
}

fn run_simulation(sink: &mut RotatingJsonSink, host: &HostInfo) -> std::io::Result<()> {
    let pid = std::process::id();
    let snap = read_proc_snapshot(Path::new("/proc"), pid);

    let mut ev1 = RawKernelEvent::zeroed(RawEventKind::ProcessExec);
    ev1.pid = pid;
    ev1.tid = pid;
    copy_str_into(&mut ev1.comm, "fibratus-rs");
    copy_str_into(&mut ev1.path, "/usr/local/bin/fibratus-rs");

    let mut ev2 = RawKernelEvent::zeroed(RawEventKind::NetConnect);
    ev2.pid = pid;
    ev2.tid = pid;
    copy_str_into(&mut ev2.comm, "curl");
    copy_str_into(&mut ev2.path, "198.51.100.10:443");

    for (idx, raw) in [ev1, ev2].iter().enumerate() {
        let normalized = normalize_event(raw, &snap, host, (idx + 1) as u64, Utc::now());
        sink.write_event(&normalized)?;
    }
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    let cli = Cli::parse();
    let max_bytes = cli.rotate_mb * 1024 * 1024;
    let mut sink = RotatingJsonSink::open(&cli.output, max_bytes)?;
    let host = current_host_info();

    info!(output = %cli.output, simulate = cli.simulate, "Starting fibratus-rs");

    if cli.simulate {
        run_simulation(&mut sink, &host)?;
        info!("Simulation events written successfully");
        return Ok(());
    }

    #[cfg(feature = "ebpf")]
    {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        rt.block_on(fibratus_core::ebpf_loader::run_ebpf_loop(
            &cli.ebpf_obj,
            &mut sink,
            &host,
            cli.high_signal,
        ))?;
        Ok(())
    }

    #[cfg(not(feature = "ebpf"))]
    {
        let _ = cli.ebpf_obj;
        warn!("Built without --features ebpf. Run with --simulate or rebuild with --features ebpf.");
        Ok(())
    }
}
