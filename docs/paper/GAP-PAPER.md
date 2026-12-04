# Graph Agent Protocol (GAP): Unifying Typed Discovery, Batched Federation, and Zero-Trust Governance for AI Agents

**Author:** Duy Đức Nguyễn (Infinite Agent Labs) · `office@infiniteagentlabs.com` · https://orcid.org/0009-0009-4741-5637
**Version / Date:** `v1.2a` (Milestone M9 + Hardening) · 2026-12-04 · **Licence:** `Apache-2.0` · **Repository:** `https://github.com/vnknowledge2014/GraphProtocol`
**LaTeX Source & arXiv Bundle:** [`paper/main.tex`](../../paper/main.tex) · [`paper/references.bib`](../../paper/references.bib) · [`CITATION.cff`](../../CITATION.cff)

---

## Abstract

AI agents increasingly interact with heterogeneous backends—REST/OpenAPI APIs, SQL stores, GraphQL subgraphs (Apollo Federation v2, Relay, Hasura-style SQL dialects, Prisma PSL), gRPC services, CLI executables, codebases, external vector stores, federated peer supergraphs, Hasura NDC v0.2 connectors, analytical OLAP engines, SurrealDB 3.x stores, Model Context Protocol (MCP) tool servers, peer Agent2Agent (A2A) workers, and interactive AG-UI user interfaces. Current practice splits these capabilities across flat JSON-RPC tool catalogs (MCP), horizontal agent task endpoints (A2A), and ad-hoc frontend streams, causing $O(N)$ prompt schema inflation (`203,421` tokens at `1,000` tools), client-driven $N+1$ join waterfalls, unpinned mutable descriptions vulnerable to semantic rug pulls, and non-deterministic hot-path routing.

**Graph Agent Protocol (GAP)** resolves these problems as a unified, strongly typed GraphQL-profile gateway organized into three separated architectural planes:
1. A **Zero-ML deterministic execution plane** enforcing Cedar policies (`INV-04`), tenant-isolated query planning (`INV-09`), static GraphQL dataflow pipelines (`ADR-031`), batched DataLoader federation (`INV-18`), unified L2 outbound networking (`gap-net` with in-handshake SPIFFE pinning, `ADR-033`), and wait-free per-request snapshot pinning (`INV-01`, `INV-02`).
2. A **Three-level progressive discovery plane** (`__metaGraph` -> `__search` -> `__type`) exporting an invariant five-tool MCP `2026-07-28` facade (**`651` tokens** across `N = 10..1,000`), A2A v1.0 tasks, and AG-UI v1.0 (`/ag-ui`) SSE + approval interrupt streams alongside calibrated retrieval (`@receptron/laya`, TypeSafe `Jev`, Google `gemini-decision-1`) with transparent deterministic fallback (`INV-17`, `RTE-044`, `RTE-047`..`049`).
3. A **Zero-Trust ingestion & snapshot control plane** enforcing propose-not-activate onboarding, SHA-256 description pinning with immediate `BranchStatus::Drift` freeze against rug pulls (`SEC-082`, `INV-08`), DNS-pinned egress SSRF defense (`SEC-075`), gateway-wide `SEC-041` redaction across all 12 protocols and response/SSE sinks (`ADR-034`, `KI-M8-08`), sandboxed execution (`SEC-070`), and BLAKE3 hash-chained audit logs (`INV-10`, `SEC-092`) with opt-in W3C VC v2.0 `eddsa-jcs-2022` execution receipts (`ADR-029`).

Implemented across **38 layered Rust crates** (`Edition 2024`, toolchain `1.100.1`, **`0` new third-party crates** in `Cargo.lock`, `11` Native Graph Connectors covering all `12` `gap.toml` protocols, `441` spec requirements / `148` MUST / `4,805` test markers, `20` fuzz targets, `0` egress violations across `415` production files, `0` confirmed `CRITICAL`/`HIGH`/`MEDIUM` findings in bounded two-round hardening, and `0` `RUSTSEC` advisories), GAP cuts cross-branch token usage at `N = 1,000` by **99.0%** uncached (**93.5%** cached) and reduces code-graph context by **119.3x–208.7x**, while quantifying the exact crossover regimes (`N <= 50` cached flat RPC) where Direct-MCP retains an advantage. On GAP `v1.1` (M8) and `v1.2a` (M9) deterministic release suites at `N = 200`, `QueryRequest.foreach` compresses `200` upstream calls down to `1–8` in `1` round-trip across Cedar-prefiltered vector search (**`11,043.6 ops/s`**), static pipelines (**`73,744.6 ops/s`**), peer supergraph federation (**`19,574.6 ops/s`**), Hasura `_in` (**`261,193.6 ops/s`**), NDC `variables[]` (**`183,033.2 ops/s`**), OLAP `IN` (**`2,132.7 ops/s`**), and Surreal `INSIDE $ids` (**`161,032.9 ops/s`**); opt-in `@format(as: COLUMNAR)` achieves **`51.5%–52.2%`** compact JSON byte savings (**`417.2k–450.0k ops/s`**), `BATCHED_ASYNC` receipts sustain **`26,674.5 ops/s`** (`0.035 ms` p50), and live SSE subscriptions sustain **`72,373.6 ops/s`** (`2.626 ms` p50). Measured locally on the bit-reproducible `28.1 MB` (`28,084,064 B`) release binary over dual-stack `HTTP/1.1+HTTP/2` TCP and `HTTP/3` QUIC (`RFC 9114`, `0-RTT` disabled per `OPS-005`), GAP cold-starts in **`1,055.03 ms`** at **`9.32 MiB`** idle RSS, sustains **`1,063.6 req/s`** mixed TCP load (`11.544 ms` p95, `0` errors) and **`5,013.1 req/s`** multiplexed QUIC load (`2.364 ms` p95, `0` errors), verifies live `AG-UI v1.0` SSE streaming (`/ag-ui`), and recovers from OS `SIGKILL` (`kill -9`) in **`28.86 ms`**.

---

## 1. Introduction & Structural Gaps in Existing Agent Protocols

Two valuable open standards organize parts of today's agent ecosystem: Anthropic's **Model Context Protocol (MCP)** connects models to vertical tools/data via JSON-RPC, while Google's **Agent2Agent (A2A)** delegates horizontal asynchronous workflows across peer agents. Yet four architectural weaknesses emerge at multi-tenant production scale:

1. **Linear Context Growth (`O(N)`):** Direct-MCP serializes flat JSON Schema catalogs into prompts upfront (`1,904` tokens at `N=10` -> `203,421` tokens at `N=1,000`).
2. **Client-Side $N+1$ Joins:** Without a server-side query planner, cross-backend relationships force repeated LLM round-trips across APIs, databases, and repositories.
3. **Unpinned Descriptors & Semantic Attacks:** Recent security literature (`arXiv:2506.02040`, `arXiv:2508.14925`, `arXiv:2512.06556`) demonstrates how mutable tool descriptions permit tool poisoning and post-approval MCP rug pulls.
4. **Hot-Path ML Entanglement:** Routing typed requests through neural classifiers inside every call adds latency and weakens formal authorization guarantees.

GAP separates deterministic execution from calibrated discovery so security, isolation, and typed joins never depend on probabilistic inference (`ARC-002`, `INV-04`, `INV-17`).

---

## 2. Three-Plane Architecture, Trust Tiers, and Invariants

![Figure 1: Three-plane architecture of Graph Agent Protocol](../../paper/figures/fig1_architecture.svg)

Every external backend (*branch*) carries an explicit trust tier:
- **`T0` (Signed Internal Platform):** Ed25519 `branch.manifest.json` verified against `trust.org_keys[]` (`SEC-060`); verification failure downgrades automatically to `T2`.
- **`T1` (Admin-Approved):** Vetted branches with cryptographically pinned schema (`spec_hash`) and sanitized description digests (`desc_hash`, `SEC-061`).
- **`T2` (Untrusted / External):** Default tier for unverified sources; outputs are length-capped, scrubbed, and isolated inside escaped `<gap:untrusted source="...">...</gap:untrusted>` tags (`SEC-080`, `CMP-007`), while process launches fail closed without OS sandbox support (`SEC-071`).

GAP continuously verifies **20 normative architectural invariants (`INV-01`..`INV-20`)** and **17 security threat controls (`TM-01`..`TM-12`, `TM-15`..`TM-18`, `TM-20`..`TM-22`)** defined across `spec/01-architecture.md` and `spec/07-security.md`, backed by automated static checks (`tools/check_layers.py`, `tools/check_egress.py`) and strict test traceability (`tools/spec_trace.py --strict`: `441` requirements, `148` MUST, `0` uncovered, `4,805` markers across `spec/00`–`spec/16`).

---

## 3. Protocol Design: GAP-QL, Progressive Disclosure, and Federation

- **Strict GraphQL Profile (`ADR-001`, `GQL-001`):** Parsed cleanly by `apollo-compiler` without non-standard keywords (`__metaGraph`, `__search`, `__type`, `@sideEffect`, `@requiresScope`, `@join`).
- **Three-Axis Open Agent Stack (`CMP-008`, `CMP-025`..`028`):** Vertical tools (`gap_search`, `gap_describe`, `gap_query`, `gap_mutate`, `gap_task`, holding `tools/list` at **`651` tokens** under MCP `2026-07-28`), horizontal peer workflows (A2A `v1.0`), and frontend SSE event/state/interrupt streaming (`AG-UI v1.0` at `/ag-ui`, mapping Cedar/mutation approvals to `RUN_FINISHED` interrupts and spotlighting `T2` outputs inside escaped `<gap:untrusted>` envelopes).
- **Multi-Provider System-1 Discovery (`ADR-028`, `RTE-047`..`049`):** Supports local ONNX/Candle (`laya`), `@receptron/laya` HTTP bridges, TypeSafe `Jev` (`/v1/systemone`), and Google `gemini-decision-1` (`/v1beta/decisions`, zero output tokens, `<= 1,000` parallel `choice`/`score`/`noul` questions), guarded by `EgressGuard`, `Secret<T>` redaction (`INV-15`), and automatic `BaselineRouter` fallback (`INV-17`).
- **Native Graph Connectors (`NGC-001`) & Batched Joins (`INV-18`):** Connectors expose uniform `Describe`, `BatchQuery`, `Mutate`, `StreamEvents`, and `Ping` contracts. Ingestion requires data-verified join containment checks (`ADR-012`), and runtime executors deduplicate join keys deterministically to dispatch $O(\lceil U / B \rceil)$ upstream frames.
- **Dual-Stack HTTP/2 + HTTP/3 over QUIC (`ADR-026`, `OPS-005`):** `gap-transport` serves `/graphql`, `/graphql/stream` (SSE), `/mcp`, and health routes concurrently over TCP (`HTTP/1.1` + `HTTP/2` with `Alt-Svc: h3=":<port>"; ma=86400`) and UDP QUIC (`HTTP/3`, RFC 9114, TLS 1.3 ALPN `h3` via `quinn` + `h3`). TLS 1.3 `0-RTT` early data is explicitly disabled (`max_early_data_size = 0`) to stop mutation replay, and `profile = "prod"` fails closed if `http3_listen` lacks explicit cert/key secrets.
- **Durable A2A Tasks (`ADR-016`, `RUN-091`):** Supports the 8-state asynchronous task lifecycle with persistent SQLite leases and peer delegation hop counters preventing cycles (`INV-20`).
- **GAP `v1.1` (M8) Extensions (`ADR-029`..`ADR-032`, `spec/10`..`spec/13`):**
  - **Portable Execution Receipts (`REC-001`..`REC-010`):** Opt-in W3C Verifiable Credentials v2.0 JSON-LD attestations signed strictly via `eddsa-jcs-2022` over RFC 8785 JCS digests + `AuditAnchor` v2 BLAKE3 Merkle inclusion proofs, non-blocking `BATCHED_ASYNC` read sequencing (`INV-02`), and offline `gap receipt verify`.
  - **Vector Store NGC (`VEC-001`..`VEC-012`):** Zero-ML `adapters/gap-ngc-vector` (Qdrant, `pgvector`, Chroma) enforcing finite `f32` validation, mandatory Cedar `EmbeddingSpace` + `tenant_id` pre-filters *before* ANN ranking (`INV-05`, `INV-09`), and `QueryRequest.foreach` batching.
  - **Static Dataflow Pipelines (`FLOW-001`..`FLOW-012`):** Bounded acyclic DAGs (`GapQuery.pipeline`, `GapMutation.runPipeline`, `TaskStepInput.bindings`) with RFC 6901 JSON Pointer bindings, `FOREACH_ITEM` batching, cross-step Rule-of-Two taint propagation immune to `contextId` rotation, optional `saga: true` compensation, and `REC-009` composite receipts.
  - **Multi-Node Supergraph Federation (`FED-001`..`FED-012`):** Deterministic `NGC-042` composition via `adapters/gap-ngc-peer` & inbound `NgcPeerService`, tenant-salted `Sketch` cross-node `@join` proofs, mTLS SPIFFE + RFC 8693 Token Exchange + dual Cedar evaluation, and `INV-20` loop guards.

---

## 4. Zero-Trust Governance & Wait-Free Snapshot Control

- **Cedar Deterministic Authz (`INV-04`):** Evaluates `(principal, action, resource, context)` before connector dispatch; untrusted downstream hints (`readOnlyHint`) never relax `@sideEffect(level)` gating.
- **Rug-Pull Drift Freeze (`SEC-082`, `INV-08`):** `DriftMonitor` re-hashes sanitized upstream `Describe` responses; breaking schema shifts or tampered descriptions freeze the branch into `BranchStatus::Drift` while planners serve exclusively the pinned baseline.
- **SSRF & Sandbox Defense (`SEC-070`, `SEC-075`):** `EgressGuard` pins resolved DNS IPs, blocks loopback/private/CGNAT/cloud metadata (`169.254.169.254`), obfuscated numeric IPs, and userinfo URLs across redirects; local binaries require SHA-256 allowlists inside OS sandboxes.
- **Wait-Free Swap & Rollback (`INV-01`, `INV-02`, `ADR-009`):** `SnapshotHandle` publishes compiled generations atomically via `ArcSwap` (zero locks on readers; reclamation offloaded from the swapper thread) guarded by `RollbackWatcher` and BLAKE3 tamper-evident audit chains (`INV-10`, W3C PROV-O export).

- **Unified Outbound Stack, Bounded Redaction & Hardening (`ADR-033`..`ADR-036`, `WP-M8-14`..`WP-M8-23`, `WP-M9-11`):** All outbound HTTP/gRPC clients route through Layer L2 `crates/gap-net` (`hyper` + `tokio-rustls` `ring` + `x509-parser` in-handshake SPIFFE pin + `http_body_util::Limited`) and the single declarative IANA + embedded-IPv4 `gap_sec::egress` guard, enforced by CI gate `tools/check_egress.py` (`0` violations across `415` production files). Gateway-wide `SEC-041` redaction (`Arc<Redactor>`, `RedactingMakeWriter`, `RedactingSpanProcessor`, `RedactingVault`, `LlmEnricher`, `redact_json_registered_secrets` across execution `data` envelopes & SSE streams, fixed-point `REC-005` receipt verification, `KI-M8-08` resolved across all 12 protocols) plus strict `0600` symlink-rejecting secret reads (`SEC-040`), single-contract `ForeachCollector` / `ResponseAccumulator` (`GQL-051`), and bounded two-round independent security reviews ([`docs/gates/M8-hardening.md`](../gates/M8-hardening.md), [`docs/gates/M9-hardening.md`](../gates/M9-hardening.md): `PASS`, `0` confirmed `CRITICAL`/`HIGH`/`MEDIUM` open) harden the full gateway.

---

## 5. Reference Implementation & Verification Matrix

- **38 Layered Rust Crates (`L0`–`L6`, `0` New Third-Party Crates):** Pure-Rust `protox` codegen (`gap-proto`), SQLite durability with online `backup_to`/`restore_from` (`gap-store`), optional non-BSL-contaminating `store-surreal` isolation (`ADR-020`), owned zero-`unsafe` persistent AVL `OrdMap` snapshot maps (`gap-core`), unified L2 outbound `gap-net` (`ADR-033`), **11 native connectors** (`OpenAPI`, `GraphQL`, `gRPC`, `SQL`, `CLI`, `tree-sitter` `Code`, `Vector`, `Peer`, `NDC v0.2`, read-mostly `OLAP`, BSL-free `SurrealDB 3.x`) covering all 12 unified `gap.toml` protocols, inbound `gap-mcp` / `gap-a2a` / `gap-agui` / `NgcPeerService`, multi-provider `gap-s1` (`Candle`, `Laya`, `Jev`, `gemini-decision-1`), and the `gap` binary (`16` operational subcommands including `gap receipt verify` / `pubkey export`).
- **Offline Hardening Results:**
  - `cargo fmt --check`, `cargo clippy --workspace --all-targets --offline -- -D warnings`, `RUSTDOCFLAGS="-D warnings" cargo doc --workspace`, `python3 tools/check_egress.py` (`0/415`), `python3 tools/check_layers.py` (`38` crates), and `cargo deny --offline check advisories bans licenses sources` all pass (`0` warnings, `0` `RUSTSEC` advisories, `aws-lc-rs`/`webpki-roots` banned).
  - Conformance & Adversarial Security: `54/54` Core conformance + `144/144` M8/M9 `gap-conformance` suites (incl. `conformance_m9.rs` offline corpora and `12/12` M8 adversarial security tests; 3 env-gated `#[ignore]` skipped cleanly).
  - Property & Resilience: `365+` proptests (`1,024` cases), **`20` fuzz targets** with **`60` checked-in corpus seeds** under `fuzz/corpus/` (`10` pre-M8 + `6` M8 + `4` M9 targets: `fuzz_prisma_psl`, `fuzz_ndc_json`, `fuzz_olap_guard`, `fuzz_surreal_query`), `3/3` upgrade/backup-restore drills, `4/4` chaos scenarios, `4/4` soak/shutdown/rug-pull scenarios.

---

## 6. Empirical Evaluation

### 6.1 Discovery Scaling (`GQL-022` Estimator)

![Figure 2: MCP tools/list token scaling](../../paper/figures/fig2_schema_scaling.svg)

| `N` Tools | Branches | GAP `tools/list` (tokens) | Direct-MCP `tools/list` (tokens) | `__search` Recall@10 | `__search` p95 (ms) |
|---:|---:|---:|---:|---:|---:|
| 10 | 2 | **651** | 1,904 | 1.0000 | 0.413 |
| 50 | 5 | **651** | 10,066 | 1.0000 | 0.553 |
| 200 | 20 | **651** | 40,586 | 1.0000 | 0.928 |
| 1,000 | 100 | **651** | 203,421 | 1.0000 | 3.618 |

### 6.2 End-to-End Token Efficiency & The Crossover Law

![Figure 3: GAP vs Direct-MCP crossover ratios](../../paper/figures/fig3_crossover_regimes.svg)

| Suite | `N` | Direct Uncached | GAP Uncached | Ratio (U) | Direct Cached | GAP Cached | Ratio (C) | Turns (D/G) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `api_lookup` | 10 | 2,041.6 | 5,823.0 | 2.852x | 547.2 | 4,691.9 | 8.575x | 1.0 / 2.0 |
| `api_lookup` | 50 | 10,205.5 | 5,859.5 | **0.574x** | 2,385.2 | 4,728.0 | 1.982x | 1.0 / 2.0 |
| `api_lookup` | 200 | 40,724.3 | 5,865.5 | **0.144x** | 9,251.2 | 4,734.9 | **0.512x** | 1.0 / 2.0 |
| `api_lookup` | 1,000 | 203,559.5 | 5,878.0 | **0.029x** | 45,889.1 | 4,747.0 | **0.103x** | 1.0 / 2.0 |
| `cross_branch_join` | 10 | 8,891.8 | 8,517.9 | **0.958x** | 2,200.5 | 7,383.7 | 3.355x | 4.0 / 2.0 |
| `cross_branch_join` | 50 | 41,539.8 | 8,547.9 | **0.206x** | 6,740.7 | 7,413.7 | 1.100x | 4.0 / 2.0 |
| `cross_branch_join` | 200 | 163,619.8 | 8,547.9 | **0.052x** | 23,717.4 | 7,413.7 | **0.313x** | 4.0 / 2.0 |
| `cross_branch_join` | 1,000 | 814,959.8 | 8,547.9 | **0.010x** | 114,294.4 | 7,413.7 | **0.065x** | 4.0 / 2.0 |
| `code_graph` | 24 | 141,681.3 | 1,187.4 | **0.008x** | 137,810.4 | 660.4 | **0.005x** | 11.0 / 1.0 |

- **Crossover Analysis (`ADR-017`, `ADR-021`):** Direct-MCP outperforms GAP on tiny cached catalogs (`N=10`: `547.2` vs `4,691.9` tokens) and cache-warm flat lookup at `N=50`. Once catalogs cross `N >= 60`–`200`—or immediately on graph queries (`119.32x` uncached / `208.68x` cached on 24 symbols)—GAP dominates cleanly. Similarly, `GAP-Bench` measured `< 20%` end-to-end token savings from `@format(as: COLUMNAR)` (`GQL-003`), leading us to defer wire columnar syntax for `1.0-RC` ([`x1-columnar.md`](../decisions/x1-columnar.md)).

### 6.3 System-1 Routing (`RouteBench`) & Multi-Scale Runtime Latencies

![Figure 4: Multi-scale latency spectrum and router accuracy](../../paper/figures/fig4_runtime_latencies.svg)

| Metric / Component | Measured Value | Source Artifact |
|---|---|---|
| Deterministic `baseline` Router (`RouteBench` Test / Held-out) | **0.9524** / **0.9722** top-1 @ **`0.887 ms`** p95 | `bench/results/routebench/s1_comparison/s1_comparison.json` |
| Shipped `laya-candle:f32` (`s1_forward` / `s1_debiased`) | `0.0714` / `0.1429` top-1 (`ECE = 0.0303`) @ `42.3`–`73.9 ms` p95 | `bench/results/routebench/s1_comparison/s1_comparison.json` |
| `ArcSwap::load` / `ArcSwap::store` (256 readers) | **`15 ns`** / **`22.8 us`** p50 (`59 us` p99) | `docs/00-REVIEW.md` (`docs/evidence/arcswap-bench/`) |
| Lock-Free `in_flight` / CAS EWMA / P2C `N=2` (`net.p50`) | **`42 ns`** / **`44 ns`** / **`94 ns`** | `bench/results/perf/m3-baseline.json` |
| Reproducible Binary Parity (`--offline --locked`) | `28,084,064` bytes (`28.1 MB`), identical SHA-256 (`d3220637...ee965d4c2`) | `bench/results/ga_local/report.json` |
| Live Cold Start / Idle RSS / Post-Load RSS (`gap serve`) | **`1,055.03 ms`** / **`9.32 MiB`** / **`16.30 MiB`** (`agui_live_verified: true`) | `bench/results/ga_local/report.json` |
| Live TCP Mixed Load (`800` reqs, `8` threads, `urllib` -> subprocesses) | **`1,063.6 req/s`**, `0` errors, **`11.544 ms`** p95 (`18.346 ms` p99) | `bench/results/ga_local/report.json` |
| Live HTTP/3 QUIC Load (`8` mux conns, `800` reqs, `0-RTT` off, in-process fixtures) | **`5,013.1 req/s`**, `0` errors, **`2.364 ms`** p95 (`2.710 ms` p99) | `bench/results/ga_local/report.json` |
| OS `SIGKILL` (`kill -9`) Crash Recovery to `/readyz` `200 OK` | **`28.86 ms`** (clean `SIGTERM` exit `0`) | `bench/results/ga_local/report.json` |

### 6.4 GAP `v1.1` (Milestone M8) Deterministic Capability Benchmarks (`bench/results/m8/m8_suites.json`)

![Figure 5: GAP v1.1 M8 capability throughput and INV-18 batching](../../paper/figures/fig5_m8_capabilities.svg)

| Suite | Workload | `N` | p50 (ms) | p95 (ms) | Throughput (ops/s) | Calls (Batched / Unbatched) | RTs (B / U) |
|---|---|---:|---:|---:|---:|---:|---:|
| `receipts` | `vc_eddsa_jcs_2022_and_merkle_v2` | 10 / 50 / 200 | 2.468 / 2.459 / 2.537 | 2.751 / 2.697 / 2.727 | 395.4 / 402.7 / 390.2 | 0 / 0 | 1 / 1 |
| `receipts` | `nonblocking_batched_async_vs_sync_read_receipts` | 10 / 50 / 200 | **0.034 / 0.033 / 0.035** | 0.086 / 0.036 / 0.043 | **23,222.6 / 27,805.9 / 26,674.5** | **1 / `N`** | 1 / 1 |
| `vector` | `cedar_prefilter_and_foreach_batch_search` | 10 / 50 / 200 | 1.339 / 4.843 / 18.249 | 1.741 / 5.001 / 18.407 | 6,723.5 / 10,280.7 / 11,043.6 | **1 / 2 / 8 vs `N`** | **1 / `N`** |
| `pipeline` | `foreach_item_batched_and_rule_of_two` | 10 / 50 / 200 | **0.295 / 0.755 / 2.540** | 0.602 / 0.928 / 2.601 | **23,395.0 / 57,497.9 / 73,744.6** | **1 / 2 / 8 vs `N`** | **1 / `N`** |
| `federation` | `peer_foreach_batch_inv20_sketch_and_coalesce` | 10 / 50 / 200 | 0.990 / 3.142 / 9.889 | 0.992 / 3.172 / 11.023 | 10,365.3 / 15,908.6 / 19,574.6 | **1 / 2 / 8 vs `N`** | **1 / `N`** |

All five M8 capability gates pass (`release` profile, commit `2a511b1`, `all_m8_gates_pass = true`), confirming `25x` upstream call compression (`200 -> 8`, `INV-18`) in `1` client round-trip across vector, pipeline, and peer federation alongside `33–35 µs` non-blocking `BATCHED_ASYNC` read-receipt queuing (`REC-007`, `INV-02`).

### 6.5 GAP `v1.2a` (Milestone M9) Deterministic Capability Benchmarks (`bench/results/m9/m9_suites.json`)

| Suite | Workload | `N` | p50 (ms) | p95 (ms) | Throughput (ops/s) | Calls (B / U) | Savings / Gate |
|---|---|---:|---:|---:|---:|---:|---|
| `columnar_analytics` | `columnar_encode_decode_savings` | 50 / 200 / 1000 | 0.068 / 0.277 / 1.398 | 0.071 / 0.425 / 1.839 | **450,025 / 431,489 / 417,215** | 1 / 1 | **51.5% / 52.1% / 52.2%** JSON |
| `batched_foreach_adapters` | `hasura_in_foreach` | 10 / 50 / 200 | 0.052 / 0.217 / 0.758 | 0.297 / 0.311 / 0.808 | 125,923 / 218,082 / **261,194** | **1 / 1 / 4 vs `N`** | 1 RT (`INV-18`) |
| `batched_foreach_adapters` | `ndc_variables_foreach` | 10 / 50 / 200 | 0.062 / 0.288 / 1.085 | 0.155 / 0.374 / 1.145 | 136,930 / 167,513 / **183,033** | **1 / 1 / 4 vs `N`** | 1 RT (`INV-18`) |
| `batched_foreach_adapters` | `olap_in_foreach` | 10 / 50 / 200 | 0.201 / 3.855 / 97.828 | 0.300 / 4.486 / 105.616 | 45,473 / 12,753 / **2,133** | **1 / 1 / 1 vs `N`** | 1 RT (`INV-18`, `read_only = true` default) |
| `batched_foreach_adapters` | `surreal_inside_foreach` | 10 / 50 / 200 | 0.079 / 0.299 / 1.095 | 0.158 / 0.334 / 1.847 | 113,115 / 163,759 / **161,033** | **1 / 1 / 4 vs `N`** | 1 RT (`INV-18`) |
| `subscription_sse_relay` | `sub_authz_pii_taint_cancel` | 10 / 50 / 200 | 0.247 / 0.810 / 2.626 | 0.467 / 0.827 / 3.078 | 33,196 / 62,545 / **72,374** | 1 / 1 | Per-event Cedar + `@pii` |

All `18/18` M9 release cells pass (`commit c7b26d2`, seed `0x4741504D39000001`), validating opt-in analytical `@format(as: COLUMNAR)` (`51.5%–52.2%` byte savings while keeping the `1.0-RC` general RPC deferral), 1-RT coalesced `foreach` across Hasura/NDC/OLAP/SurrealDB, and per-event Cedar + canonical `@pii` SSE subscription relay (`Arrow Flight/IPC`, `GraphQL-over-WS`, `DuckDB`, `Neo4j/Bolt`, and `OTel` L0 transport seam scoped cleanly for `v1.2b`).

---

## 7. Related Work & Positioning

GAP synthesizes lessons across tool-use LLMs (Gorilla `arXiv:2305.15334`, ToolLLM `arXiv:2307.16789`), protocol standards (Anthropic MCP `2026-07-28`, Google A2A `arXiv:2504.16902`), empirical MCP security audits (`arXiv:2506.02040`, *MCPTox* `arXiv:2508.14925`, `arXiv:2512.06556`), progressive GraphQL-over-MCP servers (Apollo MCP Server, Grafbase), GraphQL formal complexity (Hartig & Perez, WWW '18), formally verified authorization engines (Cedar `arXiv:2403.04651`, OOPSLA '24), and distribution-free conformal calibration (Angelopoulos & Bates `arXiv:2107.07511`). Whereas prior systems address discovery, joins, authorization, or agent delegation piecemeal, GAP unifies all four behind strict zero-ML execution invariants and machine-verifiable conformance contracts.

---

## 8. Limitations & Reproducibility

Connected Linux staging runs remain queued to transition final cloud gates (`72 h` soak, `24 h` libFuzzer + `ASan`/`TSan`/`miri`, live Docker daemon container verification, OIDC `cosign`/SLSA tagging, live multi-provider LLM `GAP-Bench` evaluations, and `promtool` Alertmanager staging tests — documented cleanly in [`dist/run-linux-ga-gates.sh`](../../dist/run-linux-ga-gates.sh) and [`docs/gates/RC.md`](../gates/RC.md)). Locally, HTTP/2 (`urllib` short-lived connections to separate OS subprocesses) and HTTP/3 (persistent multiplexed QUIC connections to in-process fixtures) drills measure distinct transport topologies reported transparently above. Every local result, raw JSON transcript, LaTeX source (`paper/main.tex`), and figure generator (`paper/scripts/generate_figures.py`) is immediately reproducible offline from this repository.
