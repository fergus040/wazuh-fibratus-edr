# Wazuh + Fibratus EDR Integration Project

Side-by-side integration of the **Wazuh Security Agent** and **Fibratus EDR** across **Windows** and **Linux**, featuring:

1. **Easy Start/Stop Local Test Lab** (`deploy/docker/`) on Pop!_OS 24.04 using Docker Compose (Wazuh Manager, Indexer, Dashboard, and a Linux Agent container, with ports exposed for an external Windows host/VM).
2. **Combined Agent Deployments** (`deploy/linux/`, `deploy/windows/`) that preserve **100% compatibility with the upstream Wazuh codebase** by having Fibratus emit structured JSON events tailed by Wazuh's `localfile` (`json` format) collector.
3. **Fibratus-RS (`fibratus-rs/`)**: A Linux port of Fibratus written in **Rust** using pure-Rust eBPF (`aya`) and `/proc` enrichment, thoroughly commented for human readers.
4. **Continuous Regression Testing** (`scripts/run-regressions.sh`, `fibratus-rs/tests/`): Automated regression tests runnable with every build, validating event schemas, `/proc` enrichment, Windows/Linux JSON parity, and Wazuh decoder/rule matching.
5. **Wazuh Decoders, Rule Sets & Documentation** (`wazuh-rules/`, `docs/`): Cross-platform Wazuh rules for Fibratus telemetry and comprehensive user/operator documentation.

## Repository Layout

```text
.
├── README.md
├── Makefile                     # Top-level targets: lab-up, lab-down, build, test, regressions
├── docs/
│   ├── ARCHITECTURE.md          # System architecture & Windows/Linux event parity
│   ├── ROADMAP.md               # Phased implementation roadmap
│   ├── USER_GUIDE.md            # Operator guide for lab, Linux, and Windows agents
│   ├── RULES_REFERENCE.md       # Reference for Fibratus Wazuh decoders & rules
│   └── TESTING_AND_REGRESSIONS.md # How to run and extend regression tests
├── deploy/
│   ├── docker/                  # Pop!_OS Docker Compose Wazuh Manager + Indexer + Dashboard + Linux Agent
│   ├── linux/                   # Linux combined Wazuh + Fibratus-RS deployment & systemd unit
│   └── windows/                 # Windows combined Wazuh + Fibratus deployment (PowerShell + configs)
├── fibratus-rs/                 # Rust port of Fibratus for Linux (aya eBPF + /proc)
│   ├── Cargo.toml
│   ├── fibratus-common/         # Shared event schema & JSON serialization (no_std compatible)
│   ├── fibratus-ebpf/           # Kernel-space eBPF probes (aya-ebpf)
│   └── fibratus-core/           # Userspace collector, /proc enrichment, JSON sink, CLI
├── wazuh-rules/
│   ├── decoders/                # Wazuh XML decoders for Fibratus JSON events
│   └── rules/                   # Wazuh XML detection rules (process, file, network, Linux/Windows)
└── scripts/
    ├── lab.sh                   # Easy start/stop/status/logs wrapper for Pop!_OS
    └── run-regressions.sh       # Regression test suite run on every build
```

## Quick Start (Pop!_OS)

```bash
# 1. Start the local Wazuh test lab
./scripts/lab.sh up

# 2. Check status and endpoints (Dashboard: http://localhost:5601, Manager: 1514/1515)
./scripts/lab.sh status

# 3. Run regression tests (Rust unit/integration + schema + Wazuh rule checks)
./scripts/run-regressions.sh

# 4. Stop the lab cleanly
./scripts/lab.sh down
```

See [docs/USER_GUIDE.md](docs/USER_GUIDE.md) for connecting your external Windows host/VM and [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for design details.
