# Contributing

Thank you for contributing to the **Wazuh + Fibratus Kernel EDR Add-On**!

## Development Workflow

1. **Run the regression suite before and after changes**:
   ```bash
   ./scripts/run-regressions.sh
   ```
   This validates:
   - Wazuh XML rule syntax (`wazuh-rules/rules/0500-fibratus_rules.xml`)
   - Cross-platform NDJSON schema fixtures (`wazuh-rules/tests/sample_events.ndjson`)
   - Rust unit & regression tests (`cargo test --workspace --exclude fibratus-ebpf`)
   - Python tray status logic (`deploy/linux/tray/test_edr_tray.py`)
   - Live `wazuh-logtest` rule matching (when the Docker lab is running)

2. **Build the static `musl` daemon and eBPF probes**:
   ```bash
   ./scripts/build-ebpf.sh
   ```

3. **Code & Documentation Standards**:
   - Keep `fibratus-rs` thoroughly commented for human readers, especially eBPF tracepoint offsets and `unsafe` boundaries.
   - Maintain 100% compatibility with upstream Wazuh (do not patch core Wazuh binaries; integrate via `<localfile>` and standard XML rules).
   - Add a fixture line to `wazuh-rules/tests/sample_events.ndjson` for every new Wazuh rule.
   - Keep `cargo test` and `cargo build` warning-free.
