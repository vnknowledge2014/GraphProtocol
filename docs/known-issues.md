# GAP Known Issues & Deferred Hardening Items (`ADR-036`)

This register records non-blocking (`MEDIUM` / `LOW` / `INFO`), out-of-scope, or environment-gated hardening items triaged under [`ADR-036 §1`](01-DECISIONS.md) ("A finding is actionable only if it cites a violated `MUST`, invariant (`INV-*`) or threat (`TM-*`), or demonstrates a confirmed exploit with a reproducer. Other findings go to `docs/known-issues.md`.").

- **Last Reviewed:** 2026-12-08 (`WP-M15-03` on `feat/m15-embed-dynamic-mesh`)
- **Open Confirmed `CRITICAL` / `HIGH` / `LOW` Findings:** `0`

---

## 1. Open M8/M9 Tracked Items (`ADR-033`..`ADR-036`)

| ID | Area / Location | Severity | Related Ref | Summary & Tracking Disposition |
|---|---|---|---|---|
| `KI-M8-02` (`F-11`) | `crates/gap-balance`, `crates/gap-exec/src/connector_layer/mod.rs:598-611` | `INFO` | `SEC-041`, `OPS-020`, `INV-15` | Circuit-breaker gauge branch labels are operator-configured branch identifiers (not end-user or branch-returned data) and are scrubbed through `ConnectorRegistryBuilder::sanitize_label` using the gateway's shared `Arc<Redactor>` (`d5cb0d0`). Direct callers constructing `gap-balance` slots outside `ConnectorRegistryBuilder` remain responsible for bounded, secret-free label hygiene. |
| `KI-M8-05` | `fuzz/Cargo.toml`, `fuzz/fuzz_targets/*.rs` | `INFO` | `ING-012`, `ADR-036`, `SEC-100` | The standalone `fuzz/` package depends on `libfuzzer-sys = "0.4.13"`, which is not vendored in `.local/vendor/` and requires a nightly Rust toolchain plus `cargo-fuzz` online fetch in the nightly CI fuzz job. Nightly CI executes live libFuzzer smoke runs across all `20` targets while offline verification executes corpus replay tests. |

---

## 2. Resolved Housekeeping Items (`WP-M9-00`, `WP-M9-09`, `WP-M9-11`, `WP-M15-03`)

| ID | Area / Location | Severity | Related Ref | Resolution |
|---|---|---|---|---|
| `KI-M8-01` (`F-10`) | `crates/gap-core/src/telemetry.rs` (`otel` feature) | `LOW` | `ADR-033`, `ARC-001`, `OPS-010`, `INV-15` | **Resolved (`WP-M15-03` / `v1.2.6`)**: Added strict `validate_otlp_endpoint` checks (scheme, non-empty host, no whitespace/control chars, no embedded `@` userinfo) and extracted `build_sdk_provider_from_exporter_with_redactor` as an L0 injected-exporter seam preserving `ARC-001` (`ops_010_validates_otlp_endpoint_and_supports_injected_exporter_seam`). |
| `KI-M9-01` (`R2-M9-L1`) | `crates/gap-ingest/src/extractors/graphql/federation.rs` | `LOW` | `GQLX-004`, `ING-012` | **Resolved (`WP-M15-03` / `v1.2.6`)**: Replaced hardcoded `@tag`/`@deprecated`-only rendering in `render_passthrough_directive` with `format_cisg_value` so `@pii(kind: "...")` and arbitrary passthrough directive arguments are preserved deterministically in per-subgraph SDL (`supergraph_import_preserves_passthrough_directive_arguments`). |
| `KI-M9-02` (`R2-M9-L2`) | `adapters/gap-ngc-ndc/src/connector.rs` | `LOW` | `NDC-003`, `INV-09` | **Resolved (`WP-M15-03` / `v1.2.6`)**: Added `verify_rows_tenant(&rows, &self.shared.config.tenant_column, &tenant_id)?` in `NdcConnector::sketch` whenever `compiled.enforce_row_tenant` is enabled so upstream row-tenant mismatches fail closed (`ndc_sketch_rejects_cross_tenant_upstream_rows`). |
| `KI-M9-03` (`R2-M9-L3`) | `adapters/gap-ngc-ndc/src/query.rs` | `LOW` | `NDC-003`, `INV-09` | **Resolved (`WP-M15-03` / `v1.2.6`)**: Normalized `compile_foreach_batch` so `reject_conflicting_tenant_in_map` validates against trimmed/validated `tenant_id` consistently with injected `tenant_column` literals (`ndc_foreach_batch_normalizes_trimmed_tenant_id_check`). |
| `KI-M9-04` (`R2-M9-L4`) | `crates/gap-server/src/runtime_m8/branches_v12.rs` | `LOW` | `SEC-075`, `DATA-012` | **Resolved (`WP-M15-03` / `v1.2.6`)**: Hardened `build_optional_tls_from_refs` to fail closed if `tls_cert_secret`/`tls_key_secret` is set without `tls_ca_secret` or if only one half of the client cert/key pair is configured (`build_optional_tls_from_refs_fails_closed_on_incomplete_mtls`). |
| `KI-M8-08` | `crates/gap-server/src/{assemble.rs,runtime_m8/*}`, `crates/gap-sec/src/vault/redactor.rs`, `crates/gap-transport/src/*`, `crates/gap-exec/src/subscribe.rs` | `INFO` | `SEC-041`, `ADR-034`, `DATA-013`, `GQLX-001` | **Resolved (`WP-M9-09` + `WP-M9-11` / `M9-F-08`)**: Wired `wrap_connector_with_redactor` across all `12` branch builders and `RedactingVault` (`WP-M9-09`), then extended shared `Arc<Redactor>` / `redact_json_registered_secrets` across execution `data` envelopes, GraphQL subscriptions, SSE frames, peer/drift errors, and `ServerPeerBackend` (`WP-M9-11`). |
| `KI-M8-03` | `crates/gap-testkit/src/http3.rs` (`Http3Client`) | `INFO` | `ADR-026`, `ADR-033`, `OPS-005` | **Resolved (`WP-M9-00`)**: Moved test-only `Http3Client` and `Http3ResponseStream` out of production `gap-transport` into dev-only `gap-testkit` (`crates/gap-testkit/src/http3.rs`), updating test and drill imports. |
| `KI-M8-04` | `crates/gap-transport/src/pipeline.rs:772-775` | `LOW` | `ADR-035 §2`, `GQL-051` | **Resolved (`WP-M9-00`)**: Routed the mixed `Builtin` + branch partial flag merge directly through `gap_exec::response::refresh_response_partial`. |
| `KI-M8-06` | `fuzz/fuzz_targets/fuzz_redactor.rs:38-46` | `LOW` | `ADR-034`, `SEC-041` | **Resolved (`WP-M9-00`)**: Added `&& !sec.contains('*')` alongside `[REDACTED]` bracket guards to match `REDACTED_TOKEN = "***"` and prevent false-positive idempotency aborts in `fuzz_redactor`. |
| `KI-M8-07` | `crates/gap-cli/src/commands/receipt.rs` | `LOW` | `SEC-040`, `REC-010` | **Resolved (`WP-M9-00`)**: Routed `read_hex_seed_key_file` through `gap_sec::vault::read_secret_file_strict` so pre-existing `<state_dir>/receipt-signing.key` files enforce Unix `0600` permissions and symlink rejection (`receipt_pubkey_export_rejects_insecure_permissions_and_symlink`). |
