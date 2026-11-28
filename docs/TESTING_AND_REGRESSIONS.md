# Testing & Regression Strategy

Every build of `fibratus-rs` and every update to `wazuh-rules/` must pass `./scripts/run-regressions.sh`.

## What the Regression Suite Checks

1. **Wazuh XML Syntax**: Parses `0500-fibratus_decoders.xml` and `0500-fibratus_rules.xml` to catch malformed tags before deployment.
2. **Cross-Platform Schema Parity**: Validates `wazuh-rules/tests/sample_events.ndjson` (both Windows and Linux fixtures) against required envelope fields.
3. **Rust Unit & Integration Tests (`cargo test`)**:
   - `regression_event_kind_mapping_is_stable`: Ensures `RawEventKind` -> canonical Fibratus event names never drift.
   - `regression_proc_enrichment_parses_mock_procfs`: Tests `/proc` parsing on deterministic mock trees.
   - `regression_schema_parity_with_windows_json_envelope`: Round-trips `FibratusEvent` through `serde_json`.
   - `regression_rotating_sink_rotates_on_max_bytes`: Verifies NDJSON log rotation.
4. **Live `wazuh-logtest` Verification**: When `wazuh-lab-manager` is running, pipes `sample_events.ndjson` through Wazuh's rule engine.

## Running Regressions

```bash
make regressions
# or
./scripts/run-regressions.sh
```
