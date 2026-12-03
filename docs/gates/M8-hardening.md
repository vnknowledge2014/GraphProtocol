# Milestone M8 Hardening Gate Report — Bounded Security Review (`WP-M8-14`..`WP-M8-23`)

- **Milestone / Scope:** M8 Hardening Wave (`WP-M8-14`..`WP-M8-23`, `ADR-033`..`ADR-036`)
- **Date:** 2026-12-03
- **Branch / Reviewed Commit:** `hardening/m8-plan` @ `d5cb0d0` (Round 1 Remediation) + Round 2 Gate Closure (`WP-M8-23`)
- **Review Protocol:** Bounded two-round adversarial hardening (`ADR-036 §4`) with independent Round 2 Reviewer (distinct from Round 1 Auditor and Round 1 Remediation Coder)
- **Verdict:** **`PASS`** — **`0` confirmed `CRITICAL`, `0` confirmed `HIGH` open** (see [`docs/known-issues.md`](../known-issues.md) for triaged non-blocking items)

---

## 1. Provenance (`VER-030`)

| Field | Measured Value |
|---|---|
| `Cargo.lock` SHA-256 | `e05dd423e3aba90d3d667eda5873717b6b3893dd64748102f6ef2eb1afd2c6dc` |
| Rust / Cargo | `rustc 1.100.1 (20ddd0171 2026-11-25)` / `cargo 1.100.1 (3acc79c0c 2026-11-05)` |
| `cargo-nextest` / `cargo-deny` | `cargo-nextest 0.9.152` / `cargo-deny 0.22.2` |
| Host OS | `macOS 26.7.3` (`BuildVersion 25G342`) |
| CPU / RAM | `Intel(R) Core(TM) i9-9980HK CPU @ 2.40GHz` (`16` logical cores), `64 GiB` |
| Workspace Execution Mode | `--offline` vendored workspace (`NO_PROXY=127.0.0.1,localhost,::1`) |

---

## 2. Hardening Work Package Summary (`WP-M8-14`..`WP-M8-23`)

| WP | Scope & ADRs | Commit(s) | Key Outcome | Status |
|---|---|---|---|---|
| `WP-M8-14` | Hardening decisions (`ADR-033`..`ADR-036`), `SEC-041`/`SEC-075` normative bounds, rustdoc/gapbench baseline, offline vendoring of `tokio-rustls` `0.26.6` & `x509-parser` `0.18.1` | `064385b`, `4df07e0`, `868bbf5` | Clean `--locked --offline` baseline with `ADR-033`..`ADR-036` accepted | **DONE** |
| `WP-M8-15` | Bound redactor to `SEC-041` finite set, fixed-point `REC-005` receipt verification, single `Redactor` + `RedactingVault` (`ADR-034`) | `340cadd` (merge `301c5a7`) | `redactor.rs` shrunk `3,427 -> 863` LOC; sign/verify parity by construction | **DONE** |
| `WP-M8-16` | Single `gap_sec::egress` guard with IANA/embedded-IPv4 data tables; delete `DefaultSidecarEgressGuard` in `gap-s1` (`ADR-033 §1`) | `9116785` (merge `934809d`) | Single SSRF guard across workspace; `gap-sec` + `gap-s1` `134/134` green | **DONE** |
| `WP-M8-17` | Single `foreach` producer contract (`SlotRows`, `partition_by_key`, `into_bounded_query_stream`, `ForeachCollector`) across all connectors (`ADR-035 §1`) | `8438f45` (merge `dacf600`) | Eliminated 5 bespoke byte-cap streams and 3 `AtomicBool` truncation side channels | **DONE** |
| `WP-M8-18` | `ResponseAccumulator` with single `GQL-051` `partial` rule and upfront validate-before-execute (`ADR-035 §2–§3`) | `011026d` (merge `ab93f69`) | Zero side effects on invalid/mixed requests; unified taint/receipt/risk accumulation | **DONE** |
| `WP-M8-19` | `ForeachCollector` enforced at every consumer including untrusted federated peers (`ADR-035 §1`, `NGC-020`) | `673181f` | Closed peer index abuse, double-close, row-after-close, missing-`Complete` gaps | **DONE** |
| `WP-M8-20` | New L2 `crates/gap-net` (`hyper` + `tokio-rustls` `ring` + `x509-parser` in-handshake SPIFFE pin); migrate `gap-transport` & `gap-ngc-peer` (`ADR-033 §2`) | `6a236e9` | Deleted hand-written TLS wrappers & DER/SAN parser; `35` crates layered cleanly | **DONE** |
| `WP-M8-21` | Migrate all 7 remaining outbound clients (`gap-store` Surreal, `gap-ngc-vector`, `gap-s1`, `gap-ngc-openapi`, `gap-mcp`, `gap-ngc-graphql`, `gap-ngc-grpc`) onto `gap-net`; add `tools/check_egress.py` CI gate (`ADR-033 §3–§5`) | `761c67b` | Removed `reqwest` from all production adapters; `check_egress.py` wired into `just verify` | **DONE** |
| `WP-M8-22` | Split monolithic M8 source/test files into cohesive modules (`ARC-001`) | `473fc66` | Max `.rs` file `2,416` LOC (`0` files `> 3,000` LOC); `1,696/1,696` tests preserved | **DONE** |
| `WP-M8-23` | Bounded two-round adversarial security review (`ADR-036`): Round 1 audit (`F-01`..`F-11`), class-level remediation (`F-01`..`F-09`) + 6 parser fuzz targets, Round 2 independent verification & gate report | `d5cb0d0` + gate closure | `0` confirmed `CRITICAL`/`HIGH` open; `16` fuzz targets audited; all gates green | **PASS** |

---

## 3. Bounded Two-Round Hardening Summary (`ADR-036 §4`)

1. **Round 1 Audit & Triage:** Independent Round 1 audit against `SEC-040`, `SEC-041`, `SEC-042`, `SEC-075`, `NGC-020`, `NGC-061`, `INV-15`, `TM-18`, and `ADR-033`..`ADR-035` surfaced `11` findings (`2` `CRITICAL`, `4` `HIGH`, `3` `MEDIUM`, `1` `LOW`, `1` `INFO`).
2. **Round 1 Class-Level Remediation (`d5cb0d0`):** Fixed every actionable defect (`F-01`..`F-09`) at the architectural class level (L0 `TextRedactor` + `RedactingMakeWriter` + `RedactingSpanProcessor`, gateway-wide shared `Arc<Redactor>` & `RedactingVault`, unconditional Enricher secret redaction, unified `Redactor`-backed error/envelope scrubbing, strict `0600` + symlink-rejecting `read_secret_file_strict`, `ForeachCollector::new(1)` in `consume_and_project_fetch`, `gap-net` gRPC dedup & redirect header hardening, expanded `tools/check_egress.py`), upgraded `tests/security/secrets/secret_canary.rs` to hit real production sinks end-to-end, and added `6` new parser/state-machine fuzz targets with seed corpora.
3. **Round 2 Independent Verification:** A fresh reviewer independently inspected `d5cb0d0` across all `11` findings (`F-01`..`F-11`), audited all `16` fuzz targets against live workspace crate APIs, scanned all file-read paths in `gap-server`, `gap-sec`, and `gap-cli`, and re-executed every verification gate offline. Result: **`F-01`..`F-09` independently confirmed FIXED; `0` new confirmed `CRITICAL` or `HIGH` defects; `3` minor `LOW`/`INFO` observations recorded in [`docs/known-issues.md`](../known-issues.md)** (`KI-M8-06`..`KI-M8-08`). Hardening terminates cleanly at Round 2 (`ADR-036 §4`).

---

## 4. Findings Ledger (`F-01`..`F-11` & Round 2 Independent Notes)

| ID | Cited Requirement | Severity | Owner | Evidence / Fix Commit | Outcome |
|---|---|---|---|---|---|
| `F-01` | `SEC-041`, `INV-15`, `ADR-034 §5` | `CRITICAL` | `gap-core`, `gap-sec`, `gap-server` | `d5cb0d0`: L0 `TextRedactor`, `RedactingMakeWriter` (atomic per-event JSON/compact PEM & secret scrubbing), `RedactingSpanProcessor` (`--features otel` attributes/events/links/status), `impl TextRedactor for Redactor`, `gap-server/src/run.rs` tracing & `stderr` scrubbing; proven by `gap-core --features otel` (`56/56`) & `secret_canary` (`3/3`). | **FIXED** |
| `F-02` | `SEC-042`, `SEC-041`, `INV-15` | `CRITICAL` | `gap-ingest` | `d5cb0d0`: `crates/gap-ingest/src/enrich/mod.rs` adds `LlmEnricher::with_redactor` and `build_isolated_enrichment_prompt_with_redactor`; `sanitize_untrusted_for_prompt` and `scrub_ident` run `Redactor::sanitize_enricher_input` unconditionally even when `redact_before_cloud == false`; proven by `secret_canary`. | **FIXED** |
| `F-03` | `SEC-041`, `ADR-034 §1`, `INV-15` | `HIGH` | `gap-server`, `gap-transport`, `gap-exec`, `gap-sec`, `gap-ngc-vector`, `gap-ngc-peer` | `d5cb0d0`: Gateway-wide `Arc<Redactor>` on `ServerFile` wired to `AppState`, `ExecLayer`, `PipelineRuntimeDeps`, `ConnectorRegistry`, `ServerAuditSequencerHook`, `AgUiFacade`, vector backends, and peer transports; `RedactingVault` wraps `ServerFileVaultAdapter`; `ServerFile::resolve_secret`, `load_or_create_signing_key`, and `EgressStsTransport` auto-register secrets; all production `sign_execution_receipt` / `PendingReceipt` calls pass shared redactor. | **FIXED** |
| `F-04` | `SEC-041`, `NGC-061`, `GQL-072`, `INV-15` | `HIGH` | `gap-exec`, `gap-s1`, `gap-ngc-graphql`, `gap-ngc-grpc`, `gap-transport`, `gap-mcp`, `gap-agui` | `d5cb0d0`: `sanitize_connector_message_with_redactor` runs `Redactor::redact_error_message` before & after line/ANSI/stack-trace stripping; upstream error scrubbing in `gap-s1`, `gap-ngc-graphql`, `gap-ngc-grpc`; defense-in-depth envelope scrubbing in `gap-transport` (`operation`, `pipeline`, `sse`, `modules`, `engine`), `gap-mcp`, and `gap-agui`. | **FIXED** |
| `F-05` | `SEC-041`, `ADR-034 §5`, `TM-18` | `HIGH` | `tests/security/secrets` | `d5cb0d0`: `tests/security/secrets/secret_canary.rs` exercises real production sinks end-to-end (`ServerFile` `0600`, tracing JSON/compact, `LlmEnricher` true/false, `map_ngc_error`, HTTP/AG-UI envelopes, signed & pending receipts, Prometheus & `ConnectorRegistry` labels); `cargo nextest run -p gap-server --test secret_canary --offline` (`3/3` pass). | **FIXED** |
| `F-06` | `SEC-040`, `TM-18` | `HIGH` | `gap-sec`, `gap-server` | `d5cb0d0`: `gap_sec::vault::read_secret_file_strict` / `read_secret_file_bytes_strict` enforce `symlink_metadata` symlink/non-file rejection and Unix `mode & 0o077 == 0` (`0600`) across `FileVault`, `ServerFile::resolve_secret`, and `load_or_create_signing_key`; proven by `inv_15_sec_040_strict_secret_file_rejects_0644_and_symlinks`. | **FIXED** |
| `F-07` | `SEC-041`, `ADR-034` | `MEDIUM` | `gap-sec` | `d5cb0d0`: `Redactor::redact_text` executes `scrub_builtin_patterns` before exact registered-secret replacement with conditional fixed-point closure, preventing short registered substrings inside structured tokens (`sk-...`, JWT) from leaving unredacted tails. | **FIXED** |
| `F-08` | `SEC-075`, `ADR-033` | `MEDIUM` | `gap-server`, `gap-net`, `tools/check_egress.py` | `d5cb0d0`: Removed duplicate `connect_pinned_grpc_channel` in `gap-server` (delegates to `gap_net::connect_pinned_grpc_channel`); `strip_sensitive_redirect_headers` strips `is_sensitive()` + `secret`/`credential`/`api_key` headers; `tools/check_egress.py` detects 17 forbidden patterns (`0` violations across `387` production Rust files; `58/58` tool tests pass). | **FIXED** |
| `F-09` | `ADR-035 §1`, `NGC-020` | `MEDIUM` | `gap-exec` | `d5cb0d0`: `crates/gap-exec/src/exec/assembly.rs::consume_and_project_fetch` routes both `List` and `Named` arms through `ForeachCollector::new(1)` (`observe_chunk`, `observe_complete`, `finish_validation`), rejecting double-close, row-after-close, missing-close, and non-closing errors. | **FIXED** |
| `F-10` | `ADR-033`, `ARC-001`, `OPS-010` | `LOW` | `gap-core` | `crates/gap-core/src/telemetry.rs:520-523`: operator-configured OTLP span exporter in L0 (outside connector egress scope; L0 cannot depend on L2 `gap-net`). Tracked as `KI-M8-01` in [`docs/known-issues.md`](../known-issues.md). | **KNOWN_ISSUE** |
| `F-11` | `SEC-041`, `OPS-020` | `INFO` | `gap-balance`, `gap-exec` | `d5cb0d0` added `Redactor` scrubbing in `ConnectorRegistryBuilder::sanitize_label` for operator-configured branch labels; direct `gap-balance` callers outside `ConnectorRegistryBuilder` documented as `KI-M8-02` in [`docs/known-issues.md`](../known-issues.md). | **KNOWN_ISSUE** |
| `R2-N1`..`R2-N3` | `ADR-034`, `SEC-040`, `SEC-041` | `LOW` / `INFO` | `fuzz`, `gap-cli`, `gap-server` | Round 2 independent observations (`fuzz_redactor` `*` delimiter guard, `gap-cli` existing `receipt-signing.key` `0600` check parity, `wrap_connector` direct-caller redactor note) + `Http3Client` (`KI-M8-03`), `pipeline.rs:772-777` inline `partial` (`KI-M8-04`), offline `libfuzzer-sys` note (`KI-M8-05`) recorded in [`docs/known-issues.md`](../known-issues.md). | **KNOWN_ISSUE** |

---

## 5. Parser & State-Machine Fuzz Target Inventory (`16` Targets)

All `16` standalone `cargo-fuzz` targets in `fuzz/Cargo.toml` (`10` pre-M8 + `6` added in `WP-M8-23` commit `d5cb0d0`) enforce `#![forbid(unsafe_code)]`, `#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::todo, clippy::unimplemented)]`, ship seed corpora under `fuzz/corpus/<target>/`, and were independently audited in Round 2 against live workspace crate `pub` APIs (`0` compile/visibility mismatches):

| Group | Target | Exercised API / Invariant | Corpus Seeds |
|---|---|---|---|
| **Pre-M8 (`10`)** | `fuzz_cursor_decode` | `gap_exec::join::decode_and_verify_cursor` (`GQL-021`) | `4` files |
| Pre-M8 | `fuzz_extract_graphql` | `gap_ingest::extractors::graphql::GraphqlExtractor` (`ING-012`) | `4` files |
| Pre-M8 | `fuzz_extract_mcp` | `gap_ingest::extractors::{mcp::McpExtractor, a2a::A2aExtractor}` (`ING-012`) | `3` files |
| Pre-M8 | `fuzz_extract_openapi` | `gap_ingest::extractors::openapi::OpenApiExtractor` (`ING-012`) | `3` files |
| Pre-M8 | `fuzz_extract_proto` | `gap_ingest::extractors::grpc::GrpcExtractor` (`ING-012`) | `3` files |
| Pre-M8 | `fuzz_extract_sql` | `gap_ingest::extractors::sql::SqlExtractor` (`ING-012`) | `3` files |
| Pre-M8 | `fuzz_gapql_parse` | `gap_ql::{parse_executable_ast, validate_query_with_visibility, ...}` (`GQL-001`, `GQL-002`) | `4` files |
| Pre-M8 | `fuzz_ngc_decode` | `gap_proto::ngc::v1::{DescribeResponse, QueryRequest/Response, Mutate*, TaskStatus, NgcError}::decode` (`NGC-010`) | `4` files |
| Pre-M8 | `fuzz_policy_input` | `gap_sec::authz::{CedarSchema::parse, CompiledPolicySet::compile}` (`SEC-020`) | `3` files |
| Pre-M8 | `fuzz_sanitize` | `gap_route::sanitize::sanitize` idempotency & marker removal (`RTE-020`, `RTE-021`) | `4` files |
| **New M8 (`6`)** | `fuzz_redactor` | `gap_sec::vault::Redactor::{redact_text, redact_error_message, sanitize_enricher_input}` (`SEC-041`, `ADR-034`) | `2` files |
| New M8 | `fuzz_receipt_verify` | `gap_sec::audit::{jcs::to_rfc8785_jcs, receipt::verify_execution_receipt_json}` (`REC-001`, `REC-010`) | `2` files |
| New M8 | `fuzz_egress_url` | `gap_sec::egress::{classify_blocked_ip, is_blocked_internal_hostname, parse_target_url, resolve_redirect_url, EgressGuard::check_and_pin}` (`SEC-075`, `ADR-033`) | `2` files |
| New M8 | `fuzz_spiffe_der` | `gap_net::spiffe::{extract_cert_identity_from_der, extract_san_uris_from_der, extract_spiffe_ids_from_der, is_valid_spiffe_uri}` (`FED-008`, `ADR-033`) | `2` files |
| New M8 | `fuzz_foreach_collector` | `gap_ngc_sdk::foreach::ForeachCollector` buffering vs pass-through state-machine equivalence (`NGC-020`, `ADR-035`) | `2` files |
| New M8 | `fuzz_pg_dsn` | `gap_ngc_vector::transport::parse_pg_dsn` + `gap_sec::egress::{AllowRule::parse, CidrBlock::parse, EgressPolicy::for_branch}` (`VEC-002`, `SEC-075`) | `3` files |

> **Offline Environment Note (`KI-M8-05`):** Live `cargo fuzz run` requires nightly Rust + `cargo-fuzz` + online fetch of `libfuzzer-sys = "0.4.13"` in the nightly CI fuzz workflow; offline verification confirms every symbol, signature, and seed corpus matches the workspace crates.

---

## 6. Measured Verification Evidence (Fresh Round 2 Run)

All commands executed fresh after authoring `docs/known-issues.md`, `docs/gates/M8-hardening.md`, and `work/handoffs/WP-M8-23.md` on `hardening/m8-plan` (`NO_PROXY=127.0.0.1,localhost,::1 no_proxy=127.0.0.1,localhost,::1`):

| Gate Command | Exit | Observed Output |
|---|---:|---|
| `test -f docs/gates/M8-hardening.md && test -f docs/known-issues.md` | `0` | Both gate artifacts present |
| `python3 tools/check_egress.py` | `0` | `OK: check_egress scanned 387 production Rust files; 0 violations` |
| `python3 tools/check_layers.py` | `0` | `OK: 35 workspace crates respect layering and ARC-002` |
| `python3 tools/check_refs.py` | `0` | `OK: 466 ids defined, no dangling references` |
| `python3 tools/spec_trace.py --strict` | `0` | `Scope: all \| Requirements: 408 (115 MUST, 293 non-MUST, 34 without test marker)` / `Issues: 0 MUST without test, 0 unknown test IDs (across 4506 markers)` / `OK: spec_trace (mode=strict, milestone=all)` |
| `python3 -m unittest discover -s tools -p 'test_*.py' -v` | `0` | `Ran 58 tests in 11.663s — OK` |
| `cargo deny check advisories bans licenses sources` | `0` | `advisories ok, bans ok, licenses ok, sources ok` |
| `cargo fmt --all -- --check` | `0` | Clean formatting across workspace |
| `NO_PROXY=127.0.0.1,localhost,::1 no_proxy=127.0.0.1,localhost,::1 cargo nextest run -p gap-server --test secret_canary --offline` | `0` | `Summary [0.047s] 3 tests run: 3 passed, 0 skipped` |
| `NO_PROXY=127.0.0.1,localhost,::1 no_proxy=127.0.0.1,localhost,::1 cargo nextest run -p gap-core --features otel --offline` | `0` | `Summary [0.223s] 56 tests run: 56 passed, 0 skipped` |
| `python3 tools/wp.py set WP-M8-23 done && python3 tools/wp.py validate && python3 tools/wp.py ready` | `0` | `WP-M8-23 -> done`; `OK: 110 work packages M0=10, M1=13, M2=9, M3=9, M4=10, M5=9, M6=13, M7=13, M8=23, R1=1`; ready: `WP-M8-12` |

---

## 7. Gate Verdict

- **Confirmed Open `CRITICAL` Findings:** `0`
- **Confirmed Open `HIGH` Findings:** `0`
- **Hardening Rounds Used:** `2 / 2` (`ADR-036 §4`)
- **M8 Hardening Gate Status:** **`PASS`** — `WP-M8-23` is closed (`done`), unblocking **`WP-M8-12`** (`Synchronous updates to docs, book, bilingual EN/VI web portal, and LaTeX/HTML/PDF paper`).
