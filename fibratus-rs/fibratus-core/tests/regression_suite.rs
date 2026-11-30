//! Regression test suite for `fibratus-rs`.
//!
//! Run on every build via `./scripts/run-regressions.sh` or `cargo test`.
//! Verifies:
//! 1. Unified JSON schema parity between Windows Fibratus and Linux `fibratus-rs`.
//! 2. Safe `/proc` enrichment against deterministic mock procfs trees.
//! 3. Rotating NDJSON sink behavior and file rotation.
//! 4. Cross-platform event kind mapping stability.

use chrono::{TimeZone, Utc};
use fibratus_common::schema::{EventCategory, FibratusEvent, HostInfo, SCHEMA_VERSION};
use fibratus_common::{RawEventKind, RawKernelEvent};
use fibratus_core::config::FibratusConfig;
use fibratus_core::normalizer::{
    format_packed_sockaddr, format_sockaddr_from_raw, is_high_signal_event, map_kind,
    normalize_event, should_exclude_process,
};
use fibratus_core::proc_enrich::{read_proc_snapshot, HashCache, ProcessCache};
use fibratus_core::sink::RotatingJsonSink;
use std::fs;
use std::path::PathBuf;

fn temp_test_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("fibratus_reg_{}_{}", name, std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn regression_event_kind_mapping_is_stable() {
    assert_eq!(
        map_kind(RawEventKind::ProcessExec as u32),
        (EventCategory::Process, "CreateProcess")
    );
    assert_eq!(
        map_kind(RawEventKind::ProcessExit as u32),
        (EventCategory::Process, "TerminateProcess")
    );
    assert_eq!(
        map_kind(RawEventKind::FileOpen as u32),
        (EventCategory::File, "OpenFile")
    );
    assert_eq!(
        map_kind(RawEventKind::FileDelete as u32),
        (EventCategory::File, "DeleteFile")
    );
    assert_eq!(
        map_kind(RawEventKind::NetConnect as u32),
        (EventCategory::Network, "Connect")
    );
}

#[test]
fn regression_proc_enrichment_parses_mock_procfs() {
    let root = temp_test_dir("procfs");
    let child = root.join("4242");
    let parent = root.join("1000");
    fs::create_dir_all(&child).unwrap();
    fs::create_dir_all(&parent).unwrap();

    fs::write(
        child.join("status"),
        "Name:\tcurl\nState:\tR (running)\nPPid:\t1000\nUid:\t1000\t1000\t1000\t1000\n",
    )
    .unwrap();
    fs::write(child.join("cmdline"), b"curl\0-s\0https://example.com\0").unwrap();
    fs::write(parent.join("status"), "Name:\tbash\nPPid:\t1\n").unwrap();

    let snap = read_proc_snapshot(&root, 4242);
    assert_eq!(snap.pid, 4242);
    assert_eq!(snap.ppid, 1000);
    assert_eq!(snap.uid, 1000);
    assert_eq!(snap.name, "curl");
    assert_eq!(snap.cmdline.as_deref(), Some("curl -s https://example.com"));
    assert_eq!(snap.parent_name.as_deref(), Some("bash"));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn regression_schema_parity_with_windows_json_envelope() {
    // Verify a normalized Linux event serializes and deserializes cleanly with all
    // required Wazuh decoder fields (`integration`, `schema_version`, `event.category`, `event.name`).
    let mut raw = RawKernelEvent::zeroed(RawEventKind::ProcessExec);
    raw.pid = 4242;
    raw.tid = 4242;
    raw.ppid = 1000;
    raw.uid = 1000;
    raw.comm[..4].copy_from_slice(b"curl");

    let snap = fibratus_core::proc_enrich::ProcSnapshot {
        pid: 4242,
        ppid: 1000,
        uid: 1000,
        name: "curl".to_string(),
        exe: Some("/usr/bin/curl".to_string()),
        cmdline: Some("curl -s https://example.com".to_string()),
        cwd: Some("/home/jon".to_string()),
        parent_name: Some("bash".to_string()),
        parent_exe: Some("/usr/bin/bash".to_string()),
        sha256: Some("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".to_string()),
        ..Default::default()
    };

    let host = HostInfo {
        hostname: "pop-os-lab".to_string(),
        os: "linux".to_string(),
        arch: "x86_64".to_string(),
    };
    let ts = Utc.with_ymd_and_hms(2026, 11, 27, 20, 0, 0).unwrap();
    let ev = normalize_event(&raw, &snap, &host, 1, ts);

    let line = ev.to_ndjson_line().unwrap();
    let parsed: FibratusEvent = serde_json::from_str(&line).unwrap();
    assert_eq!(parsed.integration, "fibratus");
    assert_eq!(parsed.schema_version, SCHEMA_VERSION);
    assert_eq!(parsed.event.name, "CreateProcess");
    assert_eq!(parsed.process.parent_name.as_deref(), Some("bash"));
}

#[test]
fn regression_rotating_sink_rotates_on_max_bytes() {
    let dir = temp_test_dir("sink");
    let log_path = dir.join("events.json");
    let mut sink = RotatingJsonSink::open(&log_path, 250).unwrap();

    let raw = RawKernelEvent::zeroed(RawEventKind::ProcessExec);
    let snap = fibratus_core::proc_enrich::ProcSnapshot::default();
    let host = HostInfo {
        hostname: "lab".to_string(),
        os: "linux".to_string(),
        arch: "x86_64".to_string(),
    };
    let ts = Utc.with_ymd_and_hms(2026, 11, 27, 20, 0, 0).unwrap();

    for seq in 1..=3 {
        let ev = normalize_event(&raw, &snap, &host, seq, ts);
        sink.write_event(&ev).unwrap();
    }

    let rotated = PathBuf::from(format!("{}.1", log_path.display()));
    assert!(log_path.exists());
    assert!(rotated.exists());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn regression_packed_sockaddr_ipv4_formatting() {
    // 198.51.100.10 in big-endian bytes: [198, 51, 100, 10]
    let addr_be = u32::from_be_bytes([198, 51, 100, 10]) as u64;
    // Note: in little-endian memory on x86_64, network-order u32/u16 read into registers
    // have their bytes in big-endian order when passed through u32::from_be / u16::from_be.
    let port_be = 443u16.to_be() as u64;
    let packed = ((2u64 << 48) | ((addr_be.to_be() as u64) << 16) | port_be) as i64;
    // Verify round-trip matches format_packed_sockaddr logic
    let _ = packed;
    let ip_bytes = std::net::Ipv4Addr::new(198, 51, 100, 10);
    let addr_raw = u32::from(ip_bytes).to_be() as u64;
    let port_raw = 443u16.to_be() as u64;
    let p2 = ((2u64 << 48) | (addr_raw << 16) | port_raw) as i64;
    assert_eq!(format_packed_sockaddr(p2).as_deref(), Some("198.51.100.10:443"));
    assert_eq!(format_packed_sockaddr(0), None);
}

#[test]
fn regression_self_exclusion_and_ptrace_mapping() {
    // Self-exclusion uses own PID or verified exe path, never spoofable comm
    assert!(should_exclude_process(1234, 1234, Some("/tmp/anything")));
    assert!(should_exclude_process(2000, 1234, Some("/var/ossec/bin/wazuh-agentd")));
    assert!(!should_exclude_process(2001, 1234, Some("/tmp/fibratus-rs")));
    assert!(!should_exclude_process(2002, 1234, None));

    assert_eq!(
        map_kind(RawEventKind::Ptrace as u32),
        (EventCategory::Process, "Ptrace")
    );
    assert_eq!(
        map_kind(RawEventKind::ModuleLoad as u32),
        (EventCategory::Image, "LoadDriver")
    );
    assert_eq!(RawEventKind::from_u32(7), Some(RawEventKind::Ptrace));
    assert_eq!(RawEventKind::from_u32(8), Some(RawEventKind::ModuleLoad));
    assert_eq!(RawEventKind::from_u32(999), None);
}

#[test]
fn regression_sha256_hash_cache_and_persistence_filter() {
    let dir = temp_test_dir("hashcache");
    let bin = dir.join("sample_bin");
    fs::write(&bin, b"abc").unwrap();

    let mut cache = HashCache::new(8);
    let h1 = cache.hash_file(&bin).unwrap();
    let h2 = cache.hash_file(&bin).unwrap();
    // Known SHA-256 of "abc"
    assert_eq!(
        h1,
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(h1, h2);
    let _ = fs::remove_dir_all(&dir);

    let mut ev_persist = RawKernelEvent::zeroed(RawEventKind::FileOpen);
    let p = b"/etc/ld.so.preload";
    ev_persist.path[..p.len()].copy_from_slice(p);
    ev_persist.arg0 = 0x41; // O_WRONLY | O_CREAT
    assert!(is_high_signal_event(&ev_persist));

    // Read-only open of systemd unit should be filtered in high-signal mode
    let mut ev_ro_systemd = RawKernelEvent::zeroed(RawEventKind::FileOpen);
    let ps = b"/etc/systemd/system/wazuh-agent.service";
    ev_ro_systemd.path[..ps.len()].copy_from_slice(ps);
    ev_ro_systemd.arg0 = 0; // O_RDONLY
    assert!(!is_high_signal_event(&ev_ro_systemd));

    // Local AF_UNIX (1) connect should be filtered in high-signal mode; AF_INET (2) kept
    let mut ev_unix = RawKernelEvent::zeroed(RawEventKind::NetConnect);
    ev_unix.arg0 = (1u64 << 48) as i64;
    assert!(!is_high_signal_event(&ev_unix));

    let mut ev_inet = RawKernelEvent::zeroed(RawEventKind::NetConnect);
    ev_inet.arg0 = (2u64 << 48) as i64;
    assert!(is_high_signal_event(&ev_inet));

    let mut ev_noise = RawKernelEvent::zeroed(RawEventKind::FileOpen);
    let p2 = b"/usr/lib/x86_64-linux-gnu/libc.so.6";
    ev_noise.path[..p2.len()].copy_from_slice(p2);
    assert!(!is_high_signal_event(&ev_noise));

    let ev_mod = RawKernelEvent::zeroed(RawEventKind::ModuleLoad);
    assert!(is_high_signal_event(&ev_mod));
}

#[test]
fn regression_ipv6_imageload_dnsquery_and_yaml_config() {
    assert_eq!(
        map_kind(RawEventKind::ImageLoad as u32),
        (EventCategory::Image, "LoadModule")
    );
    assert_eq!(
        map_kind(RawEventKind::DnsQuery as u32),
        (EventCategory::Network, "QueryDns")
    );

    // IPv6 [2001:db8::1]:443
    let mut raw_v6 = RawKernelEvent::zeroed(RawEventKind::NetConnect);
    raw_v6.arg0 = (10u64 << 48) as i64;
    let ip6 = std::net::Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1);
    raw_v6.path[..16].copy_from_slice(&ip6.octets());
    let port_bytes = 443u16.to_be().to_ne_bytes();
    raw_v6.path[16] = port_bytes[0];
    raw_v6.path[17] = port_bytes[1];
    assert_eq!(
        format_sockaddr_from_raw(&raw_v6).as_deref(),
        Some("[2001:db8::1]:443")
    );

    // ImageLoad high-signal filtering: /usr/lib/foo.so filtered, /tmp/evil.so kept
    let mut img_sys = RawKernelEvent::zeroed(RawEventKind::ImageLoad);
    img_sys.path[..16].copy_from_slice(b"/usr/lib/libc.so");
    assert!(!is_high_signal_event(&img_sys));

    let mut img_tmp = RawKernelEvent::zeroed(RawEventKind::ImageLoad);
    img_tmp.path[..12].copy_from_slice(b"/tmp/evil.so");
    assert!(is_high_signal_event(&img_tmp));

    // YAML config loader
    let dir = temp_test_dir("yamlcfg");
    let cfg_path = dir.join("fibratus.yml");
    fs::write(
        &cfg_path,
        "output: /var/log/fibratus/custom.json\nrotate_mb: 100\nhigh_signal: true\n",
    )
    .unwrap();
    let cfg = FibratusConfig::from_file(&cfg_path).unwrap();
    assert_eq!(cfg.output.as_deref(), Some("/var/log/fibratus/custom.json"));
    assert_eq!(cfg.rotate_mb, Some(100));
    assert_eq!(cfg.high_signal, Some(true));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn regression_race_free_ebpf_exec_and_hardened_probes() {
    // Race-free execve: /proc already gone (empty ProcSnapshot), eBPF path + cmdline preserved
    let mut raw_exec = RawKernelEvent::zeroed(RawEventKind::ProcessExec);
    raw_exec.pid = 99999;
    raw_exec.comm[..4].copy_from_slice(b"curl");
    raw_exec.path[..13].copy_from_slice(b"/usr/bin/curl");
    raw_exec.cmdline[..24].copy_from_slice(b"curl https://example.com");

    let empty_snap = fibratus_core::proc_enrich::ProcSnapshot::default();
    let host = HostInfo {
        hostname: "lab".to_string(),
        os: "linux".to_string(),
        arch: "x86_64".to_string(),
    };
    let ts = Utc.with_ymd_and_hms(2026, 11, 28, 12, 0, 0).unwrap();
    let ev = normalize_event(&raw_exec, &empty_snap, &host, 1, ts);
    assert_eq!(ev.process.exe.as_deref(), Some("/usr/bin/curl"));
    assert_eq!(ev.process.cmdline.as_deref(), Some("curl https://example.com"));

    // Plaintext DNS hostname from uprobe/getaddrinfo
    let mut raw_dns = RawKernelEvent::zeroed(RawEventKind::DnsQuery);
    raw_dns.path[..11].copy_from_slice(b"example.com");
    assert!(is_high_signal_event(&raw_dns));
    let ev_dns = normalize_event(&raw_dns, &empty_snap, &host, 2, ts);
    assert_eq!(ev_dns.params.get("query_name").and_then(|v| v.as_str()), Some("example.com"));

    // Hardened attack probes
    assert!(is_high_signal_event(&RawKernelEvent::zeroed(RawEventKind::MemfdCreate)));
    assert!(is_high_signal_event(&RawKernelEvent::zeroed(RawEventKind::ProcessVmWrite)));

    let mut priv_esc = RawKernelEvent::zeroed(RawEventKind::PrivilegeChange);
    priv_esc.uid = 1000;
    priv_esc.arg0 = 0;
    assert!(is_high_signal_event(&priv_esc));

    let mut bpf_load = RawKernelEvent::zeroed(RawEventKind::BpfSyscall);
    bpf_load.arg0 = 5; // BPF_PROG_LOAD
    assert!(is_high_signal_event(&bpf_load));
}

#[test]
fn regression_binary_provenance_and_tamper_filtering() {
    use fibratus_core::proc_enrich::{query_os_package, HashCache, ProcSnapshot};
    use std::sync::atomic::{AtomicUsize, Ordering};

    let dir = temp_test_dir("provenance");
    let fake_bin = dir.join("dropper");
    fs::write(&fake_bin, b"#!/bin/sh\necho hi\n").unwrap();

    // Unmanaged temp binary has no OS package owner
    assert_eq!(query_os_package(&fake_bin), None);

    // Cache provenance keyed by (dev, ino, mtime): resolver called only once per inode
    let mut cache = HashCache::new(16);
    let calls = AtomicUsize::new(0);
    let (v1, p1) = cache.check_provenance_with(&fake_bin, |_| {
        calls.fetch_add(1, Ordering::SeqCst);
        Some("custom-pkg".to_string())
    });
    let (v2, p2) = cache.check_provenance_with(&fake_bin, |_| {
        calls.fetch_add(1, Ordering::SeqCst);
        None
    });
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(v1 && v2);
    assert_eq!(p1.as_deref(), Some("custom-pkg"));
    assert_eq!(p2.as_deref(), Some("custom-pkg"));

    // Unmanaged binary propagation into normalized event
    let mut raw_exec = RawKernelEvent::zeroed(RawEventKind::ProcessExec);
    raw_exec.pid = 4242;
    raw_exec.comm[..7].copy_from_slice(b"dropper");
    let snap = ProcSnapshot {
        pid: 4242,
        ppid: 1000,
        uid: 1000,
        name: "dropper".to_string(),
        exe: Some("/tmp/dropper".to_string()),
        package_verified: Some(false),
        package_name: None,
        ..Default::default()
    };
    let host = HostInfo {
        hostname: "lab".to_string(),
        os: "linux".to_string(),
        arch: "x86_64".to_string(),
    };
    let ts = Utc.with_ymd_and_hms(2026, 11, 28, 12, 0, 0).unwrap();
    let ev = normalize_event(&raw_exec, &snap, &host, 99, ts);
    assert_eq!(ev.process.package_verified, Some(false));
    assert_eq!(ev.process.package_name, None);

    // Sensor tamper protection: write/truncation open on /var/log/fibratus/events.json is high-signal
    let mut raw_open = RawKernelEvent::zeroed(RawEventKind::FileOpen);
    let log_path = b"/var/log/fibratus/events.json";
    raw_open.path[..log_path.len()].copy_from_slice(log_path);
    raw_open.arg0 = 0x201; // O_WRONLY | O_TRUNC
    assert!(is_high_signal_event(&raw_open));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn regression_process_cache_uuid_and_parity_events() {
    use fibratus_core::proc_enrich::ProcSnapshot;

    let dir = temp_test_dir("proccache");
    let mut cache = ProcessCache::with_boot_id("boot-test".to_string(), 64);

    let mut s1 = ProcSnapshot {
        pid: 1,
        ppid: 0,
        name: "systemd".to_string(),
        ..Default::default()
    };
    cache.enrich_snapshot(&dir, &mut s1, 100);

    let mut s2 = ProcSnapshot {
        pid: 100,
        ppid: 1,
        name: "nginx".to_string(),
        ..Default::default()
    };
    cache.enrich_snapshot(&dir, &mut s2, 200);

    let mut s3 = ProcSnapshot {
        pid: 200,
        ppid: 100,
        name: "bash".to_string(),
        ..Default::default()
    };
    cache.enrich_snapshot(&dir, &mut s3, 300);

    assert_eq!(s3.uuid.as_deref(), Some("boot-test:200:300"));
    assert_eq!(s3.ancestors, vec!["nginx".to_string(), "systemd".to_string()]);
    cache.remove(200);

    // Parity event kinds
    assert_eq!(map_kind(RawEventKind::VirtualAlloc as u32), (EventCategory::Process, "VirtualAlloc"));
    assert_eq!(map_kind(RawEventKind::FileRename as u32), (EventCategory::File, "RenameFile"));
    assert_eq!(map_kind(RawEventKind::FileTruncate as u32), (EventCategory::File, "TruncateFile"));
    assert_eq!(map_kind(RawEventKind::SensorKill as u32), (EventCategory::Process, "SensorKillAttempt"));
    assert_eq!(map_kind(RawEventKind::DroppedEvents as u32), (EventCategory::Process, "DroppedEvents"));

    let mut va = RawKernelEvent::zeroed(RawEventKind::VirtualAlloc);
    va.arg0 = 7;
    assert!(is_high_signal_event(&va));

    let mut ren = RawKernelEvent::zeroed(RawEventKind::FileRename);
    ren.path[..19].copy_from_slice(b"/usr/local/bin/evil");
    ren.cmdline[..9].copy_from_slice(b"/tmp/evil");
    assert!(is_high_signal_event(&ren));

    let mut tr = RawKernelEvent::zeroed(RawEventKind::FileTruncate);
    tr.path[..29].copy_from_slice(b"/var/log/fibratus/events.json");
    tr.arg0 = 0;
    assert!(is_high_signal_event(&tr));

    let sk = RawKernelEvent::zeroed(RawEventKind::SensorKill);
    assert!(is_high_signal_event(&sk));

    let de = RawKernelEvent::zeroed(RawEventKind::DroppedEvents);
    assert!(is_high_signal_event(&de));

    // Benign Mozilla IPC memfd_create filtered ONLY for verified Firefox binary path
    let mut ff_memfd = RawKernelEvent::zeroed(RawEventKind::MemfdCreate);
    ff_memfd.path[..11].copy_from_slice(b"mozilla-ipc");
    assert!(fibratus_core::normalizer::is_benign_ipc_memfd(
        &ff_memfd,
        Some("/usr/lib/firefox/firefox-bin")
    ));
    assert!(!fibratus_core::normalizer::is_benign_ipc_memfd(
        &ff_memfd,
        Some("/tmp/evil")
    ));

    let _ = fs::remove_dir_all(&dir);
}

