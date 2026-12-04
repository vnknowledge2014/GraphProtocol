# Milestone M9 Hardening Gate Report — Bounded Security Review (`WP-M9-11`)

- **Milestone / Scope:** M9 (`GAP v1.2a`: GraphQL Ecosystem v2, Prisma PSL, Apollo Federation v2, Hasura-style Dialect, NDC v0.2, OLAP Adapter, SurrealDB Live Adapter, Shared Redactor, `WP-M9-00`..`WP-M9-11`)
- **Date:** 2026-12-04
- **Branch / Base Commit:** `feat/m9-v12a` (`1b47c9d` + `WP-M9-11` remediation, fuzz targets, and hardening closeout)
- **Review Protocol:** Bounded two-round adversarial hardening (`ADR-036 §4`) with independent Round 2 Verifier (`WP-M9-11 Round 2 Independent Verifier`, distinct from Round 1 Security Auditor)
- **Verdict:** **`PASS`** — **`0` confirmed `CRITICAL`, `0` confirmed `HIGH`, `0` confirmed `MEDIUM` open** (`4` non-blocking `LOW` defense-in-depth items triaged in [`docs/known-issues.md`](../known-issues.md))

---

## 1. Provenance (`VER-030`)

| Field | Measured Value |
|---|---|
| `Cargo.lock` SHA-256 | `71d008dcd5acc71a64cede567b062ad4ba4e4372ad4fbebe6c21bffd62659477` |
| `Cargo.lock` diff vs `main` | `+gap-ngc-ndc`, `+gap-ngc-olap`, `+gap-ngc-surreal` (`0` new third-party crates) |
| Rust / Cargo | `rustc 1.100.1 (20ddd0171 2026-11-25) (Homebrew)` / `cargo 1.100.1 (3acc79c0c 2026-11-05) (Homebrew)` |
| `cargo-nextest` / `cargo-deny` | `cargo-nextest 0.9.152` / `cargo-deny 0.22.2` |
| Host OS | `macOS 26.7.3` (`BuildVersion 25G342`) |
| CPU / RAM | `Intel(R) Core(TM) i9-9980HK CPU @ 2.40GHz` (`16` logical cores), `64 GiB` |
| Workspace Crates | `38` layered crates (`tools/layers.toml`) |
| Workspace Execution Mode | `--offline` vendored workspace (`.local/vendor/`, `NO_PROXY=127.0.0.1,localhost,::1`) |

---

## 2. Bounded Two-Round Hardening Summary (`ADR-036 §4`)

1. **Round 1 Audit (`WP-M9-11 Round 1 Security Auditor`):** Independent adversarial audit across all new and modified M9 crates and adapters (`gap-ingest`, `gap-ngc-sdk`, `gap-ngc-graphql`, `gap-ngc-ndc`, `gap-ngc-olap`, `gap-ngc-surreal`, `gap-ql`, `gap-exec`, `gap-transport`, `gap-sec`, `gap-core`, `gap-server`) surfaced `12` findings (`M9-F-01`..`M9-F-12`).
2. **Stage 1 Remediation & Fuzz Corpus Expansion:** Every finding `M9-F-01`..`M9-F-12` was resolved at the class level, backed by dedicated negative security regression tests and `4` new standalone `cargo-fuzz` targets (`fuzz_prisma_psl`, `fuzz_ndc_json`, `fuzz_olap_guard`, `fuzz_surreal_query`) with `12` adversarial seed corpus files and offline deterministic replay tests.
3. **Round 2 Independent Verification (`d1d53941-4973-4545-9b3a-d6ef073d506b`):** Fresh independent verifier inspected every `file:line` fix, regression test, fuzz target, `#![forbid(unsafe_code)]`, panic/unwrap hygiene (`0` violations), `<= 3,000` LOC cap (`0` M9-modified files over `3,000` LOC), and executed all read-only architecture/traceability/egress gates. After fixing one `proptest` baseline assertion in `gap-ngc-surreal` (`surreal_arbitrary_values_never_interpolate_into_sql_and_invalid_idents_reject`), the entire M9/hardening test suite passed (`1,059/1,059` run + `58/58` `gap-core --features otel`). Hardening closes cleanly at Round 2 (`ADR-036 §4`).

---

## 3. Findings Ledger (`M9-F-01`..`M9-F-12` & Round 2 Triage)

| ID | Pre-Fix Severity | Area / Requirement | Class-Level Fix Summary | Verification Evidence | Outcome |
|---|---|---|---|---|---|
| `M9-F-01` | `CRITICAL` | `gap-ngc-sdk`, `gap-ngc-graphql` (`INV-04`, `INV-09`, `SEC-020`) | Strip 13 identity-spoofing headers + `x-hasura-*` in `headers_to_metadata`; fail closed in `derive_safe_user_id` (`Unauthenticated`) & `derive_safe_tenant_id` (`PermissionDenied`/`InvalidArgument`); isolate STS cache keys by subject+tenant+delegation digest. | `core.rs:810`, `auth.rs:1483-1551`, `ecosystem_v2.rs:186-200,342-571` | **RESOLVED** |
| `M9-F-02` | `HIGH` | `gap-ngc-surreal` (`GQL-021`, `INV-09`, `DATA-009`) | Keyed BLAKE3 cursor MAC `v1.<mac_hex>.<payload_hex>` (`CURSOR_MAC_DOMAIN`) verified in constant time **before** JSON decode; enforces tenant, op, args digest, and TTL; ephemeral 32-byte key fallback when unconfigured. | `query.rs:1633-1766`, `fuzz_surreal_query`, `surreal_adapter.rs:711-768` | **RESOLVED** |
| `M9-F-03` | `CRITICAL` | `gap-ngc-surreal` (`DATA-008`, `INV-04`) | `mutate` rejects empty `idempotency_key` (`InvalidArgument`), missing `approval_verifying_key` (`FailedPrecondition`), and unsigned/forged/replayed `ApprovalProof` (Ed25519 over `b"gap-approval-v1"` + bounded `ApprovalReplayCache` `4096`). | `connector.rs:1045-1087,1339-1414`, `surreal_adapter.rs:1248-1456` | **RESOLVED** |
| `M9-F-04` | `HIGH` | `gap-exec` (`GQLX-001`, `SEC-041`, `INV-04`) | `scrub_event_json` builds a clean map retaining only `__typename` + declared selection fields, resolves runtime object/union types, enforces canonical field `@pii` redaction (anti-alias bypass), and recurses into child types. | `subscribe.rs:240-255,324-451,538-650` | **RESOLVED** |
| `M9-F-05` | `HIGH` | `gap-core`, `gap-server`, `gap-ngc-{graphql,ndc,olap,surreal}` (`SEC-075`, `ADR-033`, `DATA-012`) | Wired `tls_ca_secret` / `tls_cert_secret` / `tls_key_secret` + `check_tls_pair` across v1.2 branch configs, `branches_v12.rs` (`build_optional_tls_from_refs`, `require_tls_for_https`), and `gap_net::HttpClient::with_optional_tls` failing closed on `https://` without TLS; regenerated `docs/config.schema.json`. | Loopback HTTPS TLS fail-closed + private-CA pass tests in `ecosystem_v2.rs`, `olap_adapter.rs`, `surreal_adapter.rs` | **RESOLVED** |
| `M9-F-06` | `HIGH` | `gap-ingest` (`GQLX-004`, `ING-012`) | Strict `parse_graphql_type_ref_str` rejects SDL injection characters `, # \n \r @ { } ( )` and trailing tokens on `@join__field(type:)`; drops `@inaccessible` elements (including effective `type_override` targets); preserves `@pii` canonically. | `graphql/mod.rs:1566,1661-1691`, `federation.rs`, `federation_ingest.rs:760-901` | **RESOLVED** |
| `M9-F-07` | `CRITICAL` | `gap-ngc-ndc` (`NDC-003`, `INV-09`) | Rejects projection aliases shadowing `tenant_column` / `key_columns`; validates nested & array-of-object procedure args for conflicting tenant values, injects tenant, fails closed (`PermissionDenied`) when unscoped by default; enforces `verify_rows_tenant` on raw rows. | `ndc/query.rs:728-733,989-1008,1445-1585`, `ndc/connector.rs:498-504,627-629,1177-1204`, `ndc_http_e2e.rs:761-1041` | **RESOLVED** |
| `M9-F-08` | `HIGH` | `gap-sec`, `gap-transport`, `gap-exec`, `gap-ngc-graphql`, `gap-server` (`SEC-041`, `ADR-034`, `INV-15`) | Added `Redactor::{redact_registered_secrets, redact_json_registered_secrets}`; wired gateway `Arc<Redactor>` across execution `data` envelopes, GraphQL subscriptions, SSE frames, peer/drift errors, and `ServerPeerBackend`. | `vault/tests.rs:697-720`, `v12_protocols_and_redactor.rs:350-627` | **RESOLVED** |
| `M9-F-09` | `CRITICAL` | `gap-ngc-surreal` (`DATA-009`, `INV-09`, `NGC-020`) | Force-includes `tenant_field` in `compile_foreach_batch` and projections; enforces `verify_rows_tenant` failing closed on missing/mismatched `tenant_field`; rejects multi-key `VariableSet` in `extract_foreach_key`. | `surreal/query.rs:335-338,1209-1211`, `surreal/connector.rs:1276-1324`, `surreal_adapter.rs:770-797,1876-1958` | **RESOLVED** |
| `M9-F-10` | `MEDIUM` / `HIGH` | `gap-ngc-graphql`, `gap-ngc-olap` (`DATA-002`, `DATA-006`, `INV-02`) | Capped STS cache (`MAX_TOKEN_CACHE_ENTRIES = 4096`) and OLAP replay cache (`BoundedReplayCache`, `4096` entries / `15m` TTL); enforced mandatory `partition_keys` + strict `ISO Date` / `DateTime` / lossless integral `Int64` validation in `compile_append_insert`. | `auth.rs:1554-1600`, `olap/connector.rs:812-834`, `olap/guard.rs:232-296,867-912`, `olap_adapter.rs:569-630` | **RESOLVED** |
| `M9-F-11` | `MEDIUM` | `gap-ingest`, `gap-core` (`SEC-040`, `SEC-041`, `SEC-075`) | Authority-bounded `rfind('@')` + sensitive query parameter masking in Prisma `redact_dsn_credentials`; `has_embedded_userinfo` + `check_http_header_name` (forbids control/CRLF and hop-by-hop headers) across all branch configs. | `prisma/tests.rs:356-378`, `config/branches.rs:1264-1296` | **RESOLVED** |
| `M9-F-12` | `MEDIUM` | `gap-ql`, `gap-exec`, `gap-transport`, `gap-ngc-graphql` (`GQL-073`, `GQLX-001`, `INV-02`) | Path-scoped `field_format_paths` + `apply_columnar_to_json_paths` in pipeline post-processing (prevents sibling/other-path mutation); bounded `SseFrameParser::push_chunk` frame growth (`max_frame_bytes + 2` slices, incremental line draining). | `columnar/mod.rs:479-498`, `directives.rs:1038-1080`, `graphql/transport.rs:960-1075` | **RESOLVED** |
| `R2-M9-L1`..`L4` | `LOW` | `gap-ingest`, `gap-ngc-ndc`, `gap-server` (`GQLX-004`, `NDC-003`, `DATA-012`) | Non-blocking Round 2 observations: `@pii(kind: ...)` arg passthrough on per-subgraph SDL (`KI-M9-01`), `NdcConnector::sketch` row-level parity (`KI-M9-02`), untrimmed vs trimmed `scope.tenant_id` in NDC `foreach` (`KI-M9-03`), `http://` client mTLS without `tls_ca_secret` (`KI-M9-04`). | Logged in [`docs/known-issues.md`](../known-issues.md) | **KNOWN_ISSUE** |

---

## 4. Parser & State-Machine Fuzz Target Inventory (`20` Targets, `60` Corpus Seeds)

All `20` standalone `cargo-fuzz` targets in `fuzz/Cargo.toml` (`16` pre-M9 + `4` new M9 targets) enforce `#![forbid(unsafe_code)]`, `#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::todo, clippy::unimplemented)]`, ship seed corpora under `fuzz/corpus/<target>/`, and match live workspace crate public APIs (`KI-M8-05` covers nightly `libfuzzer-sys` execution in online CI; all 4 new M9 corpora run deterministically offline via `cargo nextest`):

| Group | Target | Exercised API / Invariant | Seeds | Offline Replay Test |
|---|---|---|---:|---|
| **Pre-M9 (`16`)** | `fuzz_cursor_decode`, `fuzz_egress_url`, `fuzz_extract_graphql`, `fuzz_extract_mcp`, `fuzz_extract_openapi`, `fuzz_extract_proto`, `fuzz_extract_sql`, `fuzz_foreach_collector`, `fuzz_gapql_parse`, `fuzz_ngc_decode`, `fuzz_pg_dsn`, `fuzz_policy_input`, `fuzz_receipt_verify`, `fuzz_redactor`, `fuzz_sanitize`, `fuzz_spiffe_der` | See [`docs/gates/M8-hardening.md`](M8-hardening.md) §5 (`GQL-*`, `ING-012`, `NGC-*`, `SEC-*`, `REC-*`, `FED-008`, `VEC-002`) | `48` total (`2`–`4` each) | `tests/` & `fuzz/Cargo.toml` API parity verified |
| **New M9 (`4`)** | `fuzz_prisma_psl` | `gap_ingest::extractors::prisma::extract_prisma_from_str`, `import_apollo_supergraph_sdl`, `inspect_federation_v2_sdl` (`GQLX-004`, `GQLX-009`, `ING-012`) | `3` files | `crates/gap-ingest/tests/federation_ingest.rs` |
| **New M9** | `fuzz_ndc_json` | `gap_ngc_ndc::{sanitize_message, schema::validate_ndc_capabilities, schema::build_ndc_schema, query::compile_single_query}` (`NDC-001`..`NDC-003`, `INV-09`) | `3` files | `adapters/gap-ngc-ndc/tests/ndc_http_e2e.rs` |
| **New M9** | `fuzz_olap_guard` | `gap_ngc_olap::guard::{enforce_unconditional_sql_ban, validate_olap_ident, compile_read_query, compile_append_insert}` (`DATA-002`, `DATA-006`) | `3` files | `adapters/gap-ngc-olap/tests/olap_adapter.rs` |
| **New M9** | `fuzz_surreal_query` | `gap_ngc_surreal::query::{validate_surreal_ident, decode_cursor, compile_get_by_id, compile_mutation}` (`DATA-008`, `DATA-009`, `INV-09`) | `3` files | `adapters/gap-ngc-surreal/tests/surreal_adapter.rs` |

---

## 5. Measured Verification Evidence (`WP-M9-11` Closeout Run)

All commands executed offline with `NO_PROXY=127.0.0.1,localhost,::1 no_proxy=127.0.0.1,localhost,::1`:

| Gate Command | Exit | Observed Output |
|---|---:|---|
| `git diff main -- Cargo.lock \| grep '^+name ='` | `0` | `+gap-ngc-ndc`, `+gap-ngc-olap`, `+gap-ngc-surreal` (`0` new third-party crates) |
| `cargo deny --offline check advisories bans licenses sources` | `0` | `advisories ok, bans ok, licenses ok, sources ok` |
| `python3 -c "... unittest discover tools test_*.py ..."` | `0` | `Ran 58 tests in 12.202s — OK` (`0` skipped) |
| `python3 tools/check_layers.py` | `0` | `OK: 38 workspace crates respect layering and ARC-002` |
| `python3 tools/check_egress.py` | `0` | `OK: check_egress scanned 415 production Rust files; 0 violations` |
| `python3 tools/spec_trace.py --strict` | `0` | `Scope: all \| Requirements: 441 (148 MUST, 293 non-MUST, 33 without test marker); 0 MUST without test; 0 unknown test IDs (across 4805 markers)` |
| `python3 tools/check_refs.py` | `0` | `OK: 503 ids defined, no dangling references` |
| `cargo nextest run --offline --hide-progress-bar -p gap-sec -p gap-core -p gap-ql -p gap-exec -p gap-transport -p gap-ingest -p gap-ngc-sdk -p gap-ngc-graphql -p gap-ngc-ndc -p gap-ngc-olap -p gap-ngc-surreal -p gap-server -p gap-conformance -j 2` | `0` | `Summary [60.312s] 1059 tests run: 1059 passed, 10 skipped` (`#[ignore]` heavy/live tests) |
| `cargo nextest run --offline --hide-progress-bar -p gap-core --features otel` | `0` | `Summary [0.321s] 58 tests run: 58 passed, 0 skipped` |

---

## 6. Gate Verdict

- **Confirmed Open `CRITICAL` Findings:** `0`
- **Confirmed Open `HIGH` Findings:** `0`
- **Hardening Rounds Used:** `2 / 2` (`ADR-036 §4`)
- **M9 Hardening Gate Status:** **`PASS`** — `WP-M9-11` is closed (`done`), unblocking **`WP-M9-12`**.
