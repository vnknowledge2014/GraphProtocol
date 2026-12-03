# GAP Known Issues & Deferred Hardening Items (`ADR-036`)

This register records non-blocking (`MEDIUM` / `LOW` / `INFO`), out-of-scope, or environment-gated hardening items triaged under [`ADR-036 §1`](01-DECISIONS.md) ("A finding is actionable only if it cites a violated `MUST`, invariant (`INV-*`) or threat (`TM-*`), or demonstrates a confirmed exploit with a reproducer. Other findings go to `docs/known-issues.md`.").

- **Last Reviewed:** 2026-12-04 (`WP-M9-00` housekeeping on `feat/m9-v12a`)
- **Open Confirmed `CRITICAL` / `HIGH` Findings:** `0`

---

## 1. Open M8/M9 Tracked Items (`ADR-033`..`ADR-036`)

| ID | Area / Location | Severity | Related Ref | Summary & Tracking Disposition |
|---|---|---|---|---|
| `KI-M8-01` (`F-10`) | `crates/gap-core/src/telemetry.rs:520-523` (`otel` feature) | `LOW` | `ADR-033`, `ARC-001`, `OPS-010` | `build_sdk_provider_from_otlp_with_redactor` constructs an operator-configured `opentelemetry_otlp::SpanExporter` using tonic's default endpoint builder. Telemetry export is outside connector/branch egress scope, and L0 (`gap-core`) cannot depend on L2 (`gap-net`) under `ARC-001`. Tracked for optional injected-channel / L0 transport seam in a future observability WP. |
| `KI-M8-02` (`F-11`) | `crates/gap-balance`, `crates/gap-exec/src/connector_layer/mod.rs:598-611` | `INFO` | `SEC-041`, `OPS-020`, `INV-15` | Circuit-breaker gauge branch labels are operator-configured branch identifiers (not end-user or branch-returned data) and are scrubbed through `ConnectorRegistryBuilder::sanitize_label` using the gateway's shared `Arc<Redactor>` (`d5cb0d0`). Direct callers constructing `gap-balance` slots outside `ConnectorRegistryBuilder` remain responsible for bounded, secret-free label hygiene. |
| `KI-M8-05` | `fuzz/Cargo.toml`, `fuzz/fuzz_targets/*.rs` | `INFO` | `ING-012`, `ADR-036`, `SEC-100` | The standalone `fuzz/` package depends on `libfuzzer-sys = "0.4.13"`, which is not vendored in `.local/vendor/` and requires a nightly Rust toolchain plus `cargo-fuzz` online fetch in the nightly CI fuzz job. Nightly CI executes live libFuzzer smoke runs. |
| `KI-M8-08` | `crates/gap-server/src/assemble.rs:886` | `INFO` | `SEC-041`, `ADR-034` | `wrap_connector` scrubs startup `Describe` errors using a fresh `Redactor::new()` (covering all `ADR-034` built-in patterns); in `gap-server` binary startup, `run_server_from_path` (`crates/gap-server/src/run.rs:636`) immediately re-scrubs `AssembleError` with the gateway's shared `Arc<Redactor>` before logging or writing to `stderr`. Will be unified alongside shared `Arc<Redactor>` injection in `WP-M9-09`. |

---

## 2. Resolved M8 Housekeeping Items (`WP-M9-00`)

| ID | Area / Location | Severity | Related Ref | Resolution |
|---|---|---|---|---|
| `KI-M8-03` | `crates/gap-testkit/src/http3.rs` (`Http3Client`) | `INFO` | `ADR-026`, `ADR-033`, `OPS-005` | **Resolved (`WP-M9-00`)**: Moved test-only `Http3Client` and `Http3ResponseStream` out of production `gap-transport` into dev-only `gap-testkit` (`crates/gap-testkit/src/http3.rs`), updating test and drill imports. |
| `KI-M8-04` | `crates/gap-transport/src/pipeline.rs:772-775` | `LOW` | `ADR-035 §2`, `GQL-051` | **Resolved (`WP-M9-00`)**: Routed the mixed `Builtin` + branch partial flag merge directly through `gap_exec::response::refresh_response_partial`. |
| `KI-M8-06` | `fuzz/fuzz_targets/fuzz_redactor.rs:38-46` | `LOW` | `ADR-034`, `SEC-041` | **Resolved (`WP-M9-00`)**: Added `&& !sec.contains('*')` alongside `[REDACTED]` bracket guards to match `REDACTED_TOKEN = "***"` and prevent false-positive idempotency aborts in `fuzz_redactor`. |
| `KI-M8-07` | `crates/gap-cli/src/commands/receipt.rs` | `LOW` | `SEC-040`, `REC-010` | **Resolved (`WP-M9-00`)**: Routed `read_hex_seed_key_file` through `gap_sec::vault::read_secret_file_strict` so pre-existing `<state_dir>/receipt-signing.key` files enforce Unix `0600` permissions and symlink rejection (`receipt_pubkey_export_rejects_insecure_permissions_and_symlink`). |
