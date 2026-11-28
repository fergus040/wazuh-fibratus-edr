# Project Roadmap

## Phase 1: Test Environment & Combined Deployment Skeleton (Current)
- [x] Repository structure and architecture documentation
- [ ] Pop!_OS Docker Compose Wazuh Manager + Indexer + Dashboard + Linux Agent
- [ ] Easy start/stop/status/reset CLI (`scripts/lab.sh`, `Makefile`)
- [ ] Windows combined Wazuh + Fibratus deployment scripts (`deploy/windows/`)
- [ ] Linux combined Wazuh + Fibratus-RS deployment scripts (`deploy/linux/`)

## Phase 2: `fibratus-rs` Core & Regression Harness
- [ ] `fibratus-common`: Unified event schema, JSON serialization, Windows/Linux parity fixtures
- [ ] `fibratus-core`: `/proc` process tree enrichment, NDJSON rotating log sink, configuration loader
- [ ] Regression test suite (`scripts/run-regressions.sh`) integrated into every build

## Phase 3: `fibratus-ebpf` Kernel Probes (`aya`)
- [ ] Process lifecycle tracepoints (`sched_process_exec`, `sched_process_exit`, `sched_process_fork`)
- [ ] File activity tracepoints (`sys_enter_openat`, `sys_enter_unlinkat`)
- [ ] Network connection tracepoints (`sys_enter_connect`)
- [ ] Privilege / `ptrace` / kernel module probes

## Phase 4: Wazuh Decoders, Rule Sets & Documentation
- [ ] Custom Wazuh decoders (`0500-fibratus_decoders.xml`)
- [ ] Custom Wazuh rules (`0500-fibratus_rules.xml`) for process, file, network, and cross-platform threats
- [ ] `wazuh-logtest` regression fixtures validating rule hits for both Windows and Linux events
- [ ] Complete Operator & Rule Reference documentation
