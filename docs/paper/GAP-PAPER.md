# Graph Agent Protocol (GAP): Unifying Typed Discovery, Batched Federation, and Zero-Trust Governance for AI Agents

**Author:** Duy Đức Nguyễn (Infinite Agent Labs) · `office@infiniteagentlabs.com` · https://orcid.org/0009-0009-4741-5637
**Version / Date:** `v2.2.0` (Milestones M0–M23) · 2026-12-30 · **Licence:** `Apache-2.0` · **Repository:** `https://github.com/vnknowledge2014/GraphProtocol`
**LaTeX Source & arXiv Bundle:** [`paper/main.tex`](../../paper/main.tex) · [`paper/references.bib`](../../paper/references.bib) · [`CITATION.cff`](../../CITATION.cff)

---

## Abstract

AI agents increasingly interact with heterogeneous backends—REST/OpenAPI APIs, SQL stores, GraphQL subgraphs (Apollo Federation v2, Relay, Hasura-style SQL dialects, Prisma PSL), gRPC services, CLI executables, codebases, external vector stores, federated peer supergraphs, Hasura NDC v0.2 connectors, analytical OLAP engines, SurrealDB 3.x & 4.x stores, Model Context Protocol (MCP) tool servers, peer Agent2Agent (A2A v1.0) agent branches, semantic-first browser UI graphs/W3C WebMCP, sandboxed desktop accessibility endpoints, and interactive AG-UI user interfaces. Current practice splits these capabilities across flat JSON-RPC tool catalogs (MCP), horizontal agent task endpoints (A2A), and ad-hoc frontend streams, causing $O(N)$ prompt schema inflation (`203,421` tokens at `1,000` tools), client-driven $N+1$ join waterfalls, unpinned mutable descriptions vulnerable to semantic rug pulls, and non-deterministic hot-path routing.

**Graph Agent Protocol (GAP)** resolves these problems as a unified, strongly typed GraphQL-profile gateway organized into three separated architectural planes:
1. A **Zero-ML deterministic execution plane** enforcing Cedar policies accelerated by snapshot-pinned equivalence-class bitsets (`INV-04`, `OPT-009`), tenant-isolated query planning (`INV-09`), static GraphQL dataflow pipelines with Bend-inspired confluent binary tree-fold (`ADR-031`, `ADR-044`), batched DataLoader federation with Bloom semi-join pushdown and lossless `ColumnarSoaTable` (`INV-18`, `OPT-012`..`013`), safe-Rust LMAX Disruptor rings, pre-parse `ResponseCache` / `OperationCache`, auto-negotiated `GAPB` v1 binary IPC/LAN framing (`ADR-051`..`053`), Adaptive Hardware-Symbiotic Engine optimizations (`OPT-001`..`016`: zero-trust negative-only probabilistic filters, `HardwareProfile`, `SlotPoolRing`, SQLite `RotatingNegativeShield`), unified L2 outbound networking (`gap-net` with pure-Rust `X25519MLKEM768` PQC TLS 1.3 + HTTP/3 QUIC and in-handshake SPIFFE pinning, `ADR-033`, `ADR-041`), and wait-free per-request snapshot pinning (`INV-01`, `INV-02`) backed by persistent AVL `OrdMap` and BLAKE3-verified `SnapshotCache`.
2. A **Three-level progressive discovery plane** (`__metaGraph` -> `__search` with universal `[embeddings]`, SQ8/Binary/CSR-HNSW, Block-Max WAND BM25, and `SnapshotSymbolTable` MPHF -> `__type`) exporting an invariant five-tool MCP `2026-07-28` facade (**`651` tokens** across `N = 10..1,000`), full A2A v1.0 tasks, AG-UI v1.0 (`/ag-ui`) SSE + approval interrupt streams, and non-generative `Query.gap.decide` (`outputTokens == 0`) over System-1 v2 providers (`gemini-decision-2`, `jev-1.16.0` LTSafe, Laya `0.6.0`/`Vega-U` via `gap-net` PQC HTTPS, `ADR-054`) with transparent deterministic fallback (`INV-17`).
3. A **Zero-Trust ingestion & snapshot control plane** enforcing propose-not-activate onboarding with `[ingest.enricher]` (`ADR-042`), GraphQL anti-harvesting (`GQL-063`/`064`, `ADR-043`), SHA-256 description pinning with immediate `BranchStatus::Drift` freeze against rug pulls (`SEC-082`, `INV-08`), `0–3` hot-toggle transports and offline PQC LAN RFC 10073 SAS/QR TOFU pairing (`ADR-048`..`049`), DNS-pinned egress SSRF defense (`SEC-075`), lock-free Aho-Corasick `SEC-041` redaction across all 15 protocols (`ADR-034`, `OPT-008`), `gap-approval-v2` domain-bound approvals, elimination of RSA-2048 (`MIN_RSA_MODULUS_BITS = 4096`), sandboxed execution (`SEC-070`), and Diamond non-blocking BLAKE3 hash-chained audit logs (`INV-10`, `SEC-092`) with opt-in W3C VC v2.0 `eddsa-jcs-2022` + FIPS 204 `mldsa65-jcs-2026` execution receipts (`ADR-029`, `ADR-041`).

Implemented across **43 layered Rust crates** (`Edition 2024`, toolchain `1.98.1` / verified on `1.100.1`, **`43/43` `#![forbid(unsafe_code)]`** including `gap-s1` after M20 retired `UNS-001..005`, `18` `gap.toml` protocols across `16` NGC crates + MCP + A2A, `67` ADRs, `198/198` WPs, `596` traced requirements / `297` MUST / `5,878` test markers, `22` CLI subcommands, `20` fuzz targets, `0` egress violations across `525` production files, and `0` `RUSTSEC` advisories), GAP cuts cross-branch token usage at `N = 1,000` by **99.0%** uncached (**93.5%** cached) and reduces code-graph context by **119.3x–208.7x**, while quantifying exact crossover regimes (`N <= 50` cached flat RPC) where Direct-MCP retains an advantage. On M22 release suites (`5709eee` / `c120911`), vectorless Tree-sitter `0.27.1` AST + `BLAKE3` delta cuts polyglot code context by **`91.27%`** (`57,718 -> 5,037` tokens, `p50 = 4.93 ms`, `p99 = 5.78 ms < 15.0 ms`, `max_dirty = 0`), A2A dual-tier profiles block **`59/59`** adversarial cases and **`4/4` (`100.0%`)** fleet denials (`0` leaks, `p99 = 0.037 ms`), `gap-ngc-docs` achieves **`0`** Obsidian/`.canvas` leaks (`full_index = 5.16 ms`, `p99 = 2.59 ms`), and `ArtifactRef` + `gap-ngc-media` cuts media wire bytes by **`99.92%`** (`349,592 -> 284 B`, `p99 = 1.36 ms`, `6/6` cost/approval matrix exact). On M17 release suites (`ee23f7a`), safe-Rust `SpmcBroadcastRing` sustains **`7.61M ops/s`**, Diamond audit sustains **`748.2k ops/s`** enqueue / **`98.6k ops/s`** WAL commit (**`125.0x`** `fsync` batching), pre-parse `ResponseCache` achieves **`8.84 us`** p50 / **`102,921.4 ops/s`** (**`35.15x`** vs uncached), and pipelined `GAPB` v1 reaches **`47,147.3 ops/s`** (**`2.07x`** vs NDJSON). On M21 release suites (`b38feda`, `Avx2`), Aho-Corasick `Redactor` achieves **`8.19x`** (**`108.65 MiB/s`**), Cedar eq-class bitsets achieve **`61.51x`** (**`54.9 ns/res`**), Block-Max WAND BM25 achieves **`58.11x`** (`0` mismatches), `sq8_int8`/`binary_1bit` shrink vectors to **`28.13%`**/**`3.13%`** while CSR-HNSW reaches **`90.4 us`** / **`10,912.5 QPS`** (`R@10 = 1.0000`), Bloom semi-join cuts wire bytes **`94.24%`**, `ColumnarSoaTable` cuts RAM **`70.49%`**, SQLite `RotatingNegativeShield` bypasses **`100.00%`** of fresh reads at **`163.0 ns`**, and `SlotPoolRing` sustains **`4.79M ops/s`** with **`100.00%`** pointer stability. Measured locally on the bit-reproducible `28.1 MB` (`28,084,064 B`) release binary over dual-stack `HTTP/1.1+HTTP/2` TCP and `HTTP/3` QUIC (`RFC 9114`, `0-RTT` disabled per `OPS-005`), GAP cold-starts in **`1,055.03 ms`** at **`9.32 MiB`** idle RSS, sustains **`1,063.6 req/s`** TCP (`11.544 ms` p95, `0` errors) and **`5,013.1 req/s`** QUIC (`2.364 ms` p95, `0` errors), and recovers from OS `SIGKILL` (`kill -9`) in **`28.86 ms`**.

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

GAP continuously verifies **20 normative architectural invariants (`INV-01`..`INV-20`)** and **17 security threat controls (`TM-01`..`TM-12`, `TM-15`..`TM-18`, `TM-20`..`TM-22`)** defined across `spec/01-architecture.md` and `spec/07-security.md`, backed by automated static checks (`tools/check_layers.py`, `tools/check_egress.py`) and strict test traceability (`tools/spec_trace.py --strict`: `596` requirements, `297` MUST, `0` uncovered, `5,878` markers across `spec/00`–`spec/23`).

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

- **Unified Outbound Stack, Bounded Redaction & Hardening (`ADR-033`..`ADR-036`, `WP-M8-14`..`WP-M8-23`, `WP-M9-11`):** All outbound HTTP/gRPC clients route through Layer L2 `crates/gap-net` (`hyper` + `tokio-rustls` `ring` + `x509-parser` in-handshake SPIFFE pin + `http_body_util::Limited`) and the single declarative IANA + embedded-IPv4 `gap_sec::egress` guard, enforced by CI gate `tools/check_egress.py` (`0` violations across `487` production files). Gateway-wide `SEC-041` redaction plus strict `0600` symlink-rejecting secret reads (`SEC-040`), single-contract `ForeachCollector` / `ResponseAccumulator` (`GQL-051`), and bounded two-round independent security reviews ([`docs/gates/M8-hardening.md`](../gates/M8-hardening.md), [`docs/gates/M9-hardening.md`](../gates/M9-hardening.md)) harden the full gateway.
- **M10 Pure-Rust PQC & SurrealDB v4 (`ADR-040`, `ADR-041`, `SEC-112`, `SEC-113`, `REC-011`, `DATA-015`):** Vendored pure-Rust `fips203` (`ML-KEM-768`/`1024`) and `fips204` (`ML-DSA-65`/`87`), hybrid `X25519MLKEM768` TLS 1.3 + HTTP/3 QUIC, hybrid `Ed25519 + ML-DSA-65` receipts (`mldsa65-jcs-2026`) / JWKs / anchors, unconditional removal of RSA-2048 (`MIN_RSA_MODULUS_BITS = 4096`), and BSL-free SurrealDB v4 (`path_scoped_v4`).
- **M11–M16 Enrichment, Anti-Harvesting, Embeddings, Embedded Mesh & Local/LAN (`ADR-042`..`ADR-050`):** Control-plane `[ingest.enricher]` over DNS-pinned `GapNetEnricherTransport` (`allow_cloud_enrichment = false`); GraphQL anti-harvesting (`GQL-063`/`064`, `prod` suggestion stripping, `422` batch-array rejection, `admin:schema` introspection gate); Bend-inspired lock-free confluent tree-fold (`bend_tree_map_reduce`, `FLOW-013`); universal 5-dialect `[embeddings]` (SafeTensors `in_process`, `openai_compatible`, `ollama`, `gemini`, `cohere`, 26+ presets, Matryoshka, `INV-17` BM25 fallback); full A2A v1.0 branches, non-generative `Query.gap.decide`, modular `embed-minimal`/`embed-ipc` + zero-spawn `EmbeddedGateway` v2; `0–3` hot-toggle transports (`local_ipc`, `offline_lan`, `http_server`), offline PQC LAN (`lan+pqc://`, RFC 10073 SAS/QR TOFU defaulting to `T2`), BLAKE3 `SnapshotCache`, Cedar-scoped Moka `ResponseCache`, and 4-trait CAS `DistributedStore` + `cluster_replicas` quotas.
- **M17 Safe-Rust LMAX Disruptor, `GAPB` v1 Binary IPC & `ThreadPerCore` (`ADR-051`..`ADR-053`, `spec/18`):** 100% safe-Rust `SpscRing`/`MpscRing`/`SpmcBroadcastRing` (`CachePadded` + `ArcSwapOption`), Diamond `NonBlockingAuditSequencer` (`125.0x` WAL `fsync` batching), pre-parse `ResponseCache` + Cedar-isolated `OperationCache`, auto-negotiated 10-byte `"GAPB"` v1 `prost` binary IPC/LAN framing with pipelining & batching, tenant-isolated `MicroBatchCoalescer`, `DisruptorSubscriptionHub`, and `ThreadPerCore` `SO_REUSEPORT` listeners.
- **M18–M19 System-1 Decision v2 Over PQC HTTPS & Semantic-First Computer Use (`ADR-054`..`ADR-056`, `spec/19`):** Native `gap-net` PQC HTTPS TLS across `gemini-decision-2`, TypeSafe `jev-1.16.0` LTSafe, and Laya `0.6.0`/`Vega-U` (73,728-token context, conformal sets, 2-key `{"true","false"}` `NOUL` criteria, `RTE-067` calibration invalidation); plus `gap-ngc-browser` (pure-Rust RFC 6455 CDP WebSocket, semantic `AXTree`, W3C WebMCP + `Permissions-Policy: tools=()`) and `gap-ngc-computer` (fixed-argv OS accessibility drivers, secret-manager/shell denylist, `prod` fail-closed `local_desktop`), both `T2` with `typeSecret(SecretRef)`, destructive `ApprovalProof` + Rule-of-Two escalation, `ResponseCache` exclusion, `KillSwitch`/`SessionBudget` RAII guards, and `CUA-015` routing priority.
- **M20 & `v2.0.1` (`r7–r12`) Zero-`unsafe` Workspace & Full-Facade Hardening:** Retired final `unsafe` exemption (`UNS-001..005` in `gap-s1/src/candle/mmap.rs`) for **`40/40` `#![forbid(unsafe_code)]`**, upgraded to tenant/branch/TTL-bound `gap-approval-v2`, hardened IMDS/mTLS/Seatbelt/JWT/PQC/SQLite `0o700`/`0o600`/`GatewayAdmission`, and landed `r7–r12` (`m20_security_hardening` `14/14`, `0` new external crates): undefined/cyclic fragment bombs across GraphQL/AG-UI/MCP, `@skip`/`@include` polymorphic authz bypass closure, `submitTask` / depth-4 explain-var / `foreach` persisted-op bounds, amplification/shadowing fixes, and `LimitsConfig` propagation in `assemble.rs`.
- **M21 (`v2.0.0`) Adaptive Hardware-Symbiotic Engine (`OPT-001`..`016`, `ADR-057`..`059`, `0` New External Crates):** Zero-trust negative-only filters (`SplitBlockBloomFilter`, 3-wise `BinaryFuse8Filter`, `CountMinSketch`, `HyperLogLog`, `RotatingNegativeShield` — `0%` FN, never emitting `Allow`), startup `HardwareProfile` + zero-ML `AdaptiveSelector`, zero-alloc `SlotPoolRing`, lock-free Aho-Corasick `Redactor`, snapshot-pinned Cedar equivalence-class bitsets, SQ8/1-bit Binary quantization + CSR-HNSW, Block-Max WAND exact BM25, `SnapshotSymbolTable` MPHF, tenant-scoped `BloomSemiJoinFilter`, lossless `ColumnarSoaTable`, and SQLite `IdempotencyStore` `RotatingNegativeShield`.
- **M23 (`v2.2.0`) Live LibreOffice UNO, AI Video/Film Providers & Expanded AST/WASM Grammars (`spec/22`, `spec/23`, `ADR-065`..`067`):** Reaches **`67` ADRs**, **`198/198` WPs**, **`596` requirements (`297` MUST, `5,878` markers)**, and **`24` built-in AST languages**: (1) `extensions/gap-libreoffice-uno/` `.oxt` + `adapters/gap-ngc-docs/src/uno.rs` (`G-M23-1`: `p50 = 0.202 ms`, `p95 = 0.681 ms`, `3/3` approval/replay matrix, `<gap:untrusted>` spotlighting); (2) `ComfyUI`/`Veo`/`Kling`/`OmniStudio` over `gap-net` L2 (`G-M23-2`: `4/4` providers, `0` unauthorized dispatches, **`99.99%`** byte reduction `296 B` vs `5,592,536 B`, `p50 = 20.855 ms`); and (3) `Swift`/`Kotlin`/`SQL`/`Protobuf`/`GraphQL` under `lang-extended` + safe-Rust `wasmi` `gap_wasm_grammar_v1` sandbox (`G-M23-3`: `5/5` langs, cached `p50 = 0.031 ms`, cold `p95 = 0.434 ms`, `5/5` traps blocked).
- **M22 (`v2.1.1`) A2A Dual-Tier Profiles, Vectorless AST/LSP/Docs & Media Pipelines (`spec/21`..`23`, `ADR-060`..`064`):** Expands GAP to **`18` unified protocols** and **`43/43` `#![forbid(unsafe_code)]`** crates (`64` ADRs, `190/190` WPs): (1) dual-tier `[a2a]` profiles (`lite` default / opt-in `enterprise` `T0/T1` fleet introspection with mTLS/IPC, Cedar `AdminSchema`, shared `Arc<Redactor>`, `INV-20`); (2) Tree-sitter `0.27.1` multi-language AST (`lang-core`, opt-in `lang-extended`), pure-Rust extractors, `sha256`-pinned external grammar plugins, `BLAKE3` symbol delta, and `HierarchicalTreeIndex` with `try_patch_same_topology`; (3) `gap-ngc-lsp` lazy sandboxed LSP bridge with idle TTL reaping, fixed-argv scrubbed env, root-confined `file://`, and `gap-approval-v2` replay guard; (4) `gap-ngc-docs` universal vectorless docs / Obsidian (filtered `.canvas`) / 2-tier pure-Rust PDF (`lopdf` + `needs_ocr`) & Office (`DOCX`/`XLSX`/`PPTX` + opt-in drained LibreOffice), symlink-ancestor & zip-bomb/XXE guards, and `Connector::mutate` gating; and (5) `ArtifactRef` envelopes + `gap-ngc-media` resumable cost-capped timelines (server-authoritative `cost_spent_micros`, `ct_eq` resume tokens, tenant-isolated `renders/{t-blake3[..16]}/`).

---

## 5. Reference Implementation & Verification Matrix

- **43 Layered Rust Crates (`L0`–`L6`, `43/43` `#![forbid(unsafe_code)]`):** Pure-Rust `protox` + `GAPB` v1 binary wire (`gap-proto`), SQLite durability + Diamond `NonBlockingAuditSequencer` + `RotatingNegativeShield` + 4-trait CAS `DistributedStore` (`gap-store`), optional non-BSL-contaminating `store-surreal` isolation (`ADR-020`), owned zero-`unsafe` persistent AVL `OrdMap` snapshot maps + probabilistic filters + safe-Rust Disruptor rings + `HardwareProfile` + `ArtifactRef` (`gap-core`), unified L2 outbound `gap-net` (`ADR-033`, `X25519MLKEM768`, `SO_REUSEPORT`, offline PQC LAN), **16 NGC crates** (`OpenAPI`, `GraphQL`, `gRPC`, `SQL`, `CLI`, `tree-sitter 0.27.1` `Code`, `Vector`, `Peer`, `NDC v0.2`, read-mostly `OLAP`, BSL-free `SurrealDB 3.x/4.x`, semantic-first `Browser/WebMCP`, sandboxed `Computer`, lazy sandboxed `LSP`, universal vectorless `Docs/Obsidian/PDF/Office`, and cost-capped `Media`) + external MCP + `[branches.a2a]` covering all **18 unified `gap.toml` protocols**, inbound `gap-mcp` / `gap-a2a` / `gap-agui` / `NgcPeerService`, zero-`unsafe` multi-provider `gap-s1` (`Candle`, `Laya 0.6.0`/`Vega-U`, `Jev 1.16.0 LTSafe`, `gemini-decision-2` over `gap-net` PQC HTTPS), and the `gap` binary (**22 operational subcommands** including `exec`, `ls`, `search`, `schema`, `decide`, `hub`, `doctor`, and `receipt verify --require-pqc`).
- **Offline Hardening Results:**
  - `cargo fmt --check`, `cargo clippy --workspace --all-targets --offline -- -D warnings`, `RUSTDOCFLAGS="-D warnings" cargo doc --workspace`, `python3 tools/check_egress.py` (`0/525`), `python3 tools/check_layers.py` (`43` crates), `python3 tools/wp.py validate` (`198/198` WPs, `67` ADRs), `python3 tools/spec_trace.py --strict` (`582` reqs, `283` MUST, `0` uncovered, `5,836` markers), and `cargo deny --offline check advisories bans licenses sources` all pass (`0` warnings, `0` `RUSTSEC` advisories, `aws-lc-rs`/`webpki-roots` banned).
  - Conformance & Adversarial Security: `54/54` Core conformance + `144/144` M8/M9 `gap-conformance` suites + `14/14` `m20_security_hardening` (`r7–r12`) + M16–M21 E2E suites.
  - Property & Resilience: `365+` proptests (`1,024` cases), **`20` fuzz targets** with **`60` checked-in corpus seeds**, `3/3` upgrade/backup-restore drills, `4/4` chaos scenarios, `4/4` soak/shutdown/rug-pull scenarios.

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

All `18/18` M9 release cells pass (`commit c7b26d2`, seed `0x4741504D39000001`), validating opt-in analytical `@format(as: COLUMNAR)` (`51.5%–52.2%` byte savings while keeping the `1.0-RC` general RPC deferral), 1-RT coalesced `foreach` across Hasura/NDC/OLAP/SurrealDB, and per-event Cedar + canonical `@pii` SSE subscription relay.

### 6.6 GAP `v1.4.0` (Milestone M17) LMAX Disruptor & `GAPB` v1 Benchmarks (`bench/results/m17/m17_suites.json`)

| Suite | Workload / Variant | Latency p50 / p95 | Throughput (ops/s) | Speedup / Batch | Gate |
|---|---|---:|---:|---|---|
| `ring_throughput` | `baseline_mutex_vecdeque` (4P-1C) | `61.0 / 7,680.0 ns` | `2,847,143.3` | `1.00x` vs mutex | PASS |
| `ring_throughput` | `baseline_tokio_mpsc` (4P-1C) | `99.0 / 113.0 ns` | `4,317,261.8` | `1.52x` vs mutex | PASS |
| `ring_throughput` | `spsc_ring_smart_batch` (1P-1C) | `306.0 / 428.0 ns` | `2,600,810.4` | `0.91x` vs mutex | PASS |
| `ring_throughput` | `mpsc_ring_adaptive` (4P-1C) | `1,174.0 / 4,103.0 ns` | `1,677,582.6` | `0.59x` vs mutex | PASS |
| `ring_throughput` | `mpsc_ring_busyspin` (4P-1C) | `1,211.0 / 8,872.0 ns` | `1,663,646.3` | `0.58x` vs mutex | PASS |
| `ring_throughput` | `spmc_broadcast_ring` (1P-4C) | **`354.0 / 487.0 ns`** | **`7,610,179.0`** | **`2.67x`** vs mutex | PASS |
| `audit_diamond` | `async_standard_wal_batch` (4,000) | **`3.80 / 6.39 us`** | **`748,157.2`** enq / **`98,593.5`** WAL | **`125.0x`** (`32` batches) | Chain OK |
| `audit_diamond` | `privileged_sync` (4) | `548.00 / 675.59 us` | `1,801.6` WAL | `1.0x` sync | Chain OK |
| `fast_path_pipeline` | `baseline_uncached` (400) | `324.0 / 464.8 us` | `2,928.2` | `1.00x` | Cedar OK |
| `fast_path_pipeline` | `fast_path_operation_cache` (400) | `239.4 / 368.7 us` | `3,883.9` | `1.33x` (`400` AST hits) | Cedar OK |
| `fast_path_pipeline` | `baseline_response_cache_post_parse` (400) | `130.4 / 162.0 us` | `7,316.4` | `2.50x` (`400` resp hits) | Cedar OK |
| `fast_path_pipeline` | `fast_path_pre_parse_response_cache` (400) | **`8.84 / 9.05 us`** | **`102,921.4`** | **`35.15x`** | Cedar OK |
| `ipc_gapb_vs_ndjson` | `uds_ndjson_seq` (w=1) | `41.25 / 47.60 us` | `22,813.5` | `1.00x` | PASS |
| `ipc_gapb_vs_ndjson` | `uds_gapb_seq` (w=1) | `47.13 / 62.94 us` | `19,576.6` | `0.86x` | PASS |
| `ipc_gapb_vs_ndjson` | `uds_gapb_pipelined_16` (w=16) | **`20.07 / 23.71 us`** | **`47,147.3`** | **`2.07x`** | PASS |
| `ipc_gapb_vs_ndjson` | `uds_gapb_batch_16` (w=16) | `21.30 / 29.35 us` | `43,345.8` | **`1.90x`** | PASS |
| `micro_batch_spmc` | `micro_batch_disabled_baseline` (128) | `0.68 / 3.04 us` | `237,256.7` | `128` dispatches | Isolated |
| `micro_batch_spmc` | `micro_batch_coalescer_2_tenants` (128) | `2,554.92 / 2,607.20 us` | `15,639.6` | **`8 / 128 (-93.75%)`** | Isolated |
| `micro_batch_spmc` | `spmc_fast_slow_isolation` (256) | `0.99 / 1.24 us` | `123,744.1` | `256 / 256` delivered | Isolated |
| `thread_per_core` | `work_stealing_single_listener` (1s) | `124.4 / 188.8 us` | `53,867.6` | `1.00x` (`0.06 ms` drain) | `0/1,200` err |
| `thread_per_core` | `thread_per_core_4_shards` (4s) | `319.9 / 387.9 us` | `23,544.5` | `0.44x` (`0.29 ms` drain) | `0/1,200` err |

All 21 release cells (`commit ee23f7a`, `macos/x86_64`, `all_m17_gates_pass = true`) are reported transparently per `ADR-021`, including crossover tradeoffs on uncontended small rings, sequential vs pipelined `GAPB`, and 4-shard macOS loopback hashing skew.

### 6.7 GAP `v2.0.0` (Milestone M21) Adaptive Hardware-Symbiotic Engine Benchmarks (`bench/results/m21/m21-results.json`)

| Suite / Component | Spec | Workload Scale | Latency p50 / p99 | Throughput / Size | Speedup / Savings |
|---|---|---|---:|---:|---|
| `redactor_aho_corasick` | `OPT-008` | `1,000` secrets, `16,384 B` | **`181.7 / 192.3 us`** (vs `1,234.3`) | **`108.65 MiB/s`** (vs `13.26`) | **`8.19x`** (exact parity) |
| `vector: flat_f32` | `OPT-010` | `25,000 x 128d`, top-10 | `7,123.3 / 8,168.3 us` | `140.4 QPS` · `12.80 MB` | `100.00%` f32 · `R@10 1.00` |
| `vector: sq8_int8` | `OPT-010` | `25,000 x 128d`, top-10 | `1,137.3 / 1,286.3 us` | **`868.7 QPS`** · **`3.60 MB`** | **`28.13%`** f32 · `R@10 1.00` |
| `vector: binary_1bit` | `OPT-010` | `25,000 x 128d`, top-10 | `1,251.8 / 27,736.0 us` | `553.7 QPS` · **`0.40 MB`** | **`3.13%`** f32 · `R@10 1.00` |
| `vector: hnsw_csr` | `OPT-010` | `25,000 x 128d`, top-10 | **`90.4 / 129.9 us`** | **`10,912.5 QPS`** (`10.72 s` bld) | **`77.7x`** QPS · `R@10 1.00` |
| `bm25_block_max_wand` | `OPT-010` | `50,000` docs, `4,674` blks | **`224.7 / 569.5 us`** (vs `12,951.5`) | `0` parity mismatches | **`58.11x`** (exact top-k) |
| `cedar_eq_bitset` | `OPT-009` | `20` pol, `50,000` res, `32` cls | **`2,744.2 us/rnd`** (vs `168,789.9`) | **`18.22M evals/s`** (`54.9 ns/r`) | **`61.51x`** (`0` mismatches) |
| `bloom_semi_join` | `OPT-012` | `20,000 x 20,000` rows | `0` FN · FPR `0.0080` | **`27,646 B`** SBBF (`24,576 B` Fuse8) | **`-94.24%`** wire (`1.60M r/s`) |
| `columnar_soa` | `OPT-013` | `20,000` rows | Lossless round-trip | **`758,632 B`** (vs `2,570,753 B`) | **`-70.49%`** RAM |
| `idempotency_shield` | `OPT-012` | `500` active / `10,000` fresh | **`163.0 / 293.0 ns`** (vs `10,812 ns`) | `0` SQLite reads · `180.6 KB` | **`100.00%`** bypass (`0` FN) |
| `slot_pool_ring` | `OPT-007` | `64` slots, `200,000` ops | **`153.0 / 188.0 ns`** | **`4,792,547.1 ops/s`** | **`100.00%`** ptr stability |

All 6 M21 release suites (`commit b38feda`, `macos/x86_64`, `Avx2`, `16` cores, `all_m21_gates_pass = true`) pass with `0` new external crates (`40/40` `#![forbid(unsafe_code)]` at `v2.0.0`). On the earlier minimal 3-policy fixture at `b38feda`, Cedar equivalence-class bitsets measured `13.25x` (`53.3 ns/res`, `0` mismatches); on the 20-policy bundle above, speedup reaches `61.51x` (`54.9 ns/res`, `0` mismatches).

### 6.9 GAP `v2.2.0` (Milestone M23) Live UNO, AI Video Providers & Expanded AST/WASM Benchmarks (`bench/results/m23/`)

Measured offline (`--release`, `Darwin 25.6.0 x86_64`, `i9-9980HK`, `16` cores, `rustc 1.98.1`, base `ef50c87`, `all_m23_gates_pass = true`): `G-M23-1` live LibreOffice UNO loopback roundtrip **`p50 = 0.202 ms` / `p95 = 0.681 ms`**, `3/3` approval/replay matrix, `spotlighting_ok = true`; `G-M23-2` `4/4` AI video providers (`comfyui`, `veo`, `kling`, `omnistudio`), **`0`** unauthorized dispatches, **`99.99%`** wire byte reduction (`296 B` vs `5,592,536 B` inline base64), `p50 = 20.855 ms`; `G-M23-3` `5/5` expanded AST grammars (`swift`, `kotlin`, `sql`, `protobuf`, `graphql`), cached `wasmi` extract **`p50 = 0.031 ms`** (`p95 = 0.434 ms` cold), **`5/5`** adversarial traps blocked.

### 6.8 GAP `v2.1.1` (Milestone M22) Vectorless AST/Docs, A2A Profiles & Media Benchmarks (`bench/results/m22/`)

| Gate / Suite | Spec & ADR | Latency p50 / p99 | Reduction / Pass Rate | Safety / Gate |
|---|---|---:|---:|---|
| `G-M22-1` Code Vectorless AST & Delta (`48` files) | `KGR-001..007` · `ADR-061` | **`4.932 / 5.782 ms`** (`21` samples) | **`91.27%`** tokens (`57,718 -> 5,037`) | `max_dirty = 0` (`< 15 ms`) · **PASS** |
| `G-M22-2` A2A Profiles & Fleet Introspection | `PROF-001..008` · `ADR-060` | **`0.015 / 0.037 ms`** (`100` samples) | **`59/59`** adv. rejected · **`4/4` (`100.0%`)** denied | `0` T2/tenant/secret leaks · **PASS** |
| `G-M22-3` Docs & Obsidian Privacy (`20` pub / `5` priv) | `DOC-001..012` · `ADR-063` | **`2.076 / 2.588 ms`** (full `5.164 ms`) | `21` visible docs | **`0`** outline/search/backlink/task/canvas leaks · **PASS** |
| `G-M22-4` Media `ArtifactRef` & Cost-Cap (`262,144 B`) | `MED-001..008` · `ADR-064` | **`1.218 / 1.357 ms`** (`20` samples) | **`99.92%`** bytes (`349,592 -> 284 B`) | **`6/6` (`100.0%`)** matrix exact · **PASS** |

All 4 M22 release suites (`schema_version = "gapbench-m22/v1"`, `Darwin 25.6.0 x86_64`, `i9-9980HK`, `16` cores, `rustc 1.100.1`, base commit `5709eee` / `c120911` `Arc` zero-clone optimization, `all_m22_gates_pass = true`) pass with **`43/43` `#![forbid(unsafe_code)]`** crates. The `c120911` optimization shares `Arc<TreeNode>` / `Arc<SymbolCitation>` and skips unchanged `canonicalize`, lowering `G-M22-1` incremental p99 latency from `10.75 ms` to **`5.78 ms`** while leaving the `< 15.0 ms` gate intact.

---

## 7. Related Work & Positioning

GAP synthesizes lessons across tool-use LLMs (Gorilla `arXiv:2305.15334`, ToolLLM `arXiv:2307.16789`), protocol standards (Anthropic MCP `2026-07-28`, Google A2A `arXiv:2504.16902`), empirical MCP security audits (`arXiv:2506.02040`, *MCPTox* `arXiv:2508.14925`, `arXiv:2512.06556`), progressive GraphQL-over-MCP servers (Apollo MCP Server, Grafbase), GraphQL formal complexity (Hartig & Perez, WWW '18), formally verified authorization engines (Cedar `arXiv:2403.04651`, OOPSLA '24), distribution-free conformal calibration (Angelopoulos & Bates `arXiv:2107.07511`), and systems primitives (LMAX Disruptor, Aho-Corasick automata, Block-Max WAND, Binary Fuse filters, and CSR-HNSW). Whereas prior systems address discovery, joins, authorization, high-throughput queues, or agent delegation piecemeal, GAP `v2.2.0` unifies all of them behind strict zero-ML, zero-`unsafe` execution invariants and machine-verifiable conformance contracts across 43 Rust crates and 18 backend protocols.

---

## 8. Limitations & Reproducibility

Connected Linux staging runs remain queued to transition final cloud gates (`72 h` soak, `24 h` libFuzzer + `ASan`/`TSan`/`miri`, live Docker daemon container verification, OIDC `cosign`/SLSA tagging, live multi-provider LLM `GAP-Bench` evaluations, and `promtool` Alertmanager staging tests — documented cleanly in [`dist/run-linux-ga-gates.sh`](../../dist/run-linux-ga-gates.sh) and [`docs/gates/RC.md`](../gates/RC.md)). Locally, HTTP/2 (`urllib` short-lived connections to separate OS subprocesses) and HTTP/3 (persistent multiplexed QUIC connections to in-process fixtures) drills measure distinct transport topologies reported transparently above. Every local result, raw JSON transcript, LaTeX source (`paper/main.tex`), and figure generator (`paper/scripts/generate_figures.py`) is immediately reproducible offline from this repository.
