# GAP — Graph Agent Protocol

> **Languages:** **English** · [Tiếng Việt (README.vi.md)](README.vi.md)

**Graph Agent Protocol (GAP v1.2.6)** is an Apache-2.0 (`Copyright 2026 Duy Đức Nguyễn (Infinite Agent Labs)`), strongly typed GraphQL-profile gateway and zero-trust governance runtime unifying heterogeneous AI agent backends (**`13` unified protocols in `gap.toml`**: OpenAPI REST, GraphQL subgraphs/Federation v2/Prisma/Hasura-style, gRPC, SQL, CLI tools, AST code/doc graphs, external vector stores, federated GAP peer supergraphs, Hasura NDC v0.2, guarded OLAP engines, BSL-free SurrealDB 3.x & 4.x, external MCP servers, `[branches.a2a]` v1.0 agent branches, and AG-UI v1.0 frontends) with **modular `embed-minimal` + wait-free dynamic mesh `EmbeddedGateway` v2 (`FED-014`)**, **dual-mode A2A text-agent delegation (`CMP-029`, `ADR-047`)**, **browser-isomorphic TypeScript & Python SDKs (`Query.gap.decide` + A2A v1.0)**, **non-generative System-1 `Query.gap.decide` (`outputTokens == 0`, `GQL-025`, `RTE-050`)**, **universal local & cloud `[embeddings]` (`in_process` SafeTensors, `openai_compatible`, `ollama`, `gemini`, `cohere`, `ADR-045`)**, **pure-Rust post-quantum cryptography (`X25519MLKEM768` + `ML-DSA-65`/`87`, zero `< 4096`-bit RSA)**, **GraphQL schema anti-harvesting controls (`GQL-063`, `GQL-064`, `ADR-043`)**, **Bend-inspired lock-free confluent tree-fold execution (`FLOW-013`, `ADR-044`)**, **progressive disclosure (`651` tokens)**, **batched federation (`INV-18`)**, **static dataflow pipelines**, **hybrid classical + PQC W3C VC v2.0 execution receipts**, **dual-stack HTTP/2 + HTTP/3 (QUIC) transport**, **optional Local + Cloud control-plane `[ingest.enricher]` (`ADR-042`)**, **0-output-token System-1 decision models (`Laya`, `Jev`, `gemini-decision-1` — not an LLM chat gateway per `spec/01-architecture.md`)**, **deterministic Cedar authorization**, and **wait-free `ArcSwap` immutable snapshots**.

**Status (`v1.2.6` / Milestone M15 · `2026-12-08`):** Shipped `M0`–`M14` plus `M15` Embed & Dynamic Mesh (`WP-M15-01`..`WP-M15-05`, `ADR-047`, `FED-014`, `CMP-029`: modular `embed-minimal` features, zero-spawn `InProcess` transport, `routes_explicit` / `into_routes_explicit` without fallback hijack, direct `execute` / `decide`, wait-free `ArcSwap` hot `register_branch` / `unregister_branch`, dual-mode `with_a2a_text_agent` hook, pure-JS/WebCrypto TS SDK + Python SDK `decide`/A2A parity, and `0` open `CRITICAL`/`HIGH`/`MEDIUM`/`LOW` items in [`docs/known-issues.md`](docs/known-issues.md) alongside `rusqlite 0.43.0` + `rustls 0.23.46`), building on `M14` (`ADR-046` Full `A2A v1.0`, `Query.gap.decide`, `EmbeddedGatewayBuilder`), `M13` (`ADR-045` Universal `[embeddings]`), `M12` (`ADR-043` Anti-Harvesting, `ADR-044` Confluent Tree-Fold, [`DESIGN.md`](DESIGN.md)), `M11` (`ADR-042` `[ingest.enricher]`), `M10` (`ADR-041` PQC & SurrealDB `v4.0`), [`agentskills.io`](https://agentskills.io)-compliant skill at [`skills/gap-protocol/`](skills/gap-protocol/SKILL.md), and CLI / Rust / TS / Python SDK recipes in [`docs/guides/install-and-rust-sdk.md`](docs/guides/install-and-rust-sdk.md). Canonical repo: [`github.com/vnknowledge2014/GraphProtocol`](https://github.com/vnknowledge2014/GraphProtocol) · Live Docs, Primers, Wiki & Skill Hub (EN / VI, 56 pages): [English Docs](https://vnknowledge2014.github.io/GraphProtocol/) · [Visual Primers](https://vnknowledge2014.github.io/GraphProtocol/getting-started/visual-primers.html) · [Tour of GAP](https://vnknowledge2014.github.io/GraphProtocol/getting-started/tour-of-gap.html) · [Deep-Wiki](https://vnknowledge2014.github.io/GraphProtocol/wiki/) · [AI Agent Skill (`gap-protocol.zip`)](https://vnknowledge2014.github.io/GraphProtocol/agents/agent-skill.html) · [Vietnamese Docs](https://vnknowledge2014.github.io/GraphProtocol/vi/) ([`/vi.html`](https://vnknowledge2014.github.io/GraphProtocol/vi.html)) · [`/llms.txt`](https://vnknowledge2014.github.io/GraphProtocol/llms.txt) · [Paper HTML](https://vnknowledge2014.github.io/GraphProtocol/paper/gap-paper.html) · [English Video](web/media/gap-promo-en.mp4) · [Vietnamese Video](web/media/gap-promo-vi.mp4).

---

## Quick Installation (CLI, Rust Crates & Agent Skill)

GAP requires **Rust `1.98.1+`** (`edition = "2024"`). Crates are currently installed directly from Git (not yet published to `crates.io`):

```bash
# 1. Install the unified `gap` CLI binary into $CARGO_HOME/bin
cargo install --git https://github.com/vnknowledge2014/GraphProtocol gap-cli --locked
gap --version

# 2. Or install the GAP Agent Skill (agentskills.io specification)
mkdir -p .agent/skills && cp -R skills/gap-protocol .agent/skills/gap-protocol
python3 .agent/skills/gap-protocol/scripts/validate-gap-skill.py
```

Add GAP crates to an external Rust project in `Cargo.toml`:

```toml
[dependencies]
gap-core = { git = "https://github.com/vnknowledge2014/GraphProtocol", branch = "main" }
gap-sec = { git = "https://github.com/vnknowledge2014/GraphProtocol", branch = "main" }
gap-net = { git = "https://github.com/vnknowledge2014/GraphProtocol", branch = "main" }
gap-ngc-sdk = { git = "https://github.com/vnknowledge2014/GraphProtocol", branch = "main" }
gap-transport = { git = "https://github.com/vnknowledge2014/GraphProtocol", branch = "main" }
gap-server = { git = "https://github.com/vnknowledge2014/GraphProtocol", branch = "main" }
```

See all 3 step-by-step tutorials (PQC Gateway + VC Receipts, Rust SDK PQC Client, BSL-Free SurrealDB v4) in [`docs/guides/install-and-rust-sdk.md`](docs/guides/install-and-rust-sdk.md) and [`skills/gap-protocol/`](skills/gap-protocol/SKILL.md).

---

## What Is New in GAP `v1.2.6` (`M15`, `ADR-047`, `FED-014`, `CMP-029`)

1. **Modular `embed-minimal` & Offline Supply-Chain Sync (`WP-M15-01`, `FED-014`, `SEC-112`):** Splits optional HTTP/3, System-1 (`s1`), and all `11` adapter crates behind Cargo feature gates (`embed-minimal`, `http3`, `s1`, `adapter-*`, `adapters-all`, `full`) and vendors `rusqlite 0.43.0` while strictly preserving `rustls = "=0.23.46"`, `0` `aws-lc-rs`, `0` `webpki-roots`, and `0` BSL `surrealdb`.
2. **Embedded Mesh v2 (`WP-M15-02`, `FED-014`, `INV-01`, `INV-02`):** Adds zero-spawn `InProcess<C>` + `InProcessTaskTransport<C>`, lock-free `ConnectorRegistryHandle` (`ArcSwap`), `routes_explicit()` / `into_routes_explicit()` without swallowing host `.fallback(...)`, direct `execute()` / `decide()`, and transactional control-plane `register_branch()` / `unregister_branch()`.
3. **Dual-Mode A2A Text-Agent Hook & Clean Known-Issues Register (`WP-M15-03`, `CMP-029`, `INV-20`):** Adds `A2aTaskBackend::handle_text_message` + `A2aTextAgentHandler` + `EmbeddedGatewayBuilder::with_a2a_text_agent` for natural-language `{ text }` prompts (stamping `INV-20` trace metadata and persisting tasks, while preserving `{ gapql }` on `TaskEngine`) and resolves all `5` remaining `LOW` items (`KI-M8-01`, `KI-M9-01`..`04`) in `docs/known-issues.md`.
4. **Isomorphic Browser/WebCrypto TypeScript & Python SDKs (`WP-M15-04`, `CMP-029`, `GQL-025`):** Removes all `node:*` / `process.*` runtime dependencies from `sdks/typescript/src/` using pure-JS FIPS 180-4 SHA-256 + `SubtleCrypto` (`computePersistedSha256Async`) and ships `decide()` + A2A v1.0 methods (`agentCard`, `sendA2aMessage`, `getA2aTask`, `listA2aTasks`, `cancelA2aTask` and Python equivalents).

## What Is New in GAP `v1.2.5` (`M14`, `ADR-046`, `FED-002`, `FED-013`, `CMP-024`, `GQL-025`, `RTE-050`)

1. **Full `A2A v1.0` Runtime Wiring & 13th Protocol (`WP-M14-01`, `CMP-024`, `FED-002`, `ADR-046`):** Adds `BranchProtocol::A2a` (`[branches.a2a]`, defaulting to `T2`, TLS/mTLS + `SecretRef`), `GapNetA2aTransport` (never forwarding caller bearer tokens `INV-15`), `ServerA2aTaskBackend` wired to `TaskEngine`, `ConnectorDelegatedStepClient` for `submitTask` `delegate` steps (`INV-20`), legacy JSON-RPC v0.2/v0.3 aliases (`message/send`, `message/stream`, `tasks/*`), `OpKind::Task` composition in `gap-snapshot` (`RUN-009`), and `POST /gap/ngc/v1/{rpc}` `FED-002` parity.
2. **Non-Generative System-1 Primitive `Query.gap.decide` (`WP-M14-02`, `GQL-025`, `RTE-050`, `INV-17`):** Exposes `GapQuery.decide(input: DecideInput!): DecisionBatch!` (`CHOICE` / `SCORE` / `NOUL`, `outputTokens == 0`, boolean `yes`) across all 5 `gap-s1` backends while keeping execution crates 100% ML-free (`ARC-002`) and MCP `tools/list` static (`GQL-022`).
3. **Embeddable Child/Master Rust SDK `gap_server::embed` (`WP-M14-03`, `FED-013`, `NGC-030`):** Ships `EmbeddedGatewayBuilder` and `EmbeddedGateway` (`into_router`, `with_branch`, `with_peer_inbound` fail-closed `403`, inline `with_cedar_policy`, non-idempotent mutating warnings), verified end-to-end across loopback Master<->Child HTTP/2 federation and A2A delegation.

## What Is New in GAP `v1.2.4` (`M13`, `ADR-045`, `RTE-007`..`RTE-009`, `ING-039`)

1. **Universal 5-Dialect Embedding Providers & 26-Preset Registry (`WP-M13-01`, `WP-M13-02`, `RTE-007`, `ADR-045`):**
   - Added unified `[embeddings]` configuration (`GAP_EMBEDDINGS__*` env overrides) supporting **`in_process`** (pure-Rust `#![forbid(unsafe_code)]` SafeTensors `F32`/`F16`/`BF16` + `tokenizer.json` Transformer encoder verified via `ModelManager` SHA-256 `SEC-102`, plus zero-file deterministic `bge-small-en-v1.5`), **`openai_compatible`** (Ollama `/v1`, vLLM, HuggingFace TEI, `llama.cpp`, LM Studio, OpenAI `text-embedding-3-*`, Azure OpenAI `api-key` + `?api-version=`, Voyage AI, Jina v3, OpenRouter, LiteLLM/Bedrock), native **`ollama`** (`/api/embed`), native **`gemini`** (`:batchEmbedContents` with `x-goog-api-key` + `RETRIEVAL_QUERY`/`RETRIEVAL_DOCUMENT`), and native **`cohere`** (`/v2/embed` with `search_query`/`search_document`), plus 26+ built-in presets and an arbitrary custom model override — adding **zero new external crates** to `Cargo.lock`.
2. **Matryoshka Truncation, Model-Pinning & Resilient `INV-17` BM25 Fallback (`WP-M13-02`, `WP-M13-03`, `RTE-008`, `RTE-009`):**
   - Enforces finite `f32` validation, optional Matryoshka `truncate_dimensions <= raw_dim` prefix slicing + L2 normalization, and canonical `<model_id>@<effective_dim>` pinning inside ML-free `gap-snapshot` (`BoundedElementIndex::build_from_branches_with_embeddings`, preserving `ARC-002` across `gap-ql`, `gap-plan`, `gap-exec`, and `gap-snapshot`).
   - Added asymmetric `Embedder::embed_queries` and `CachedResilientEmbedder` (bounded LRU+TTL query cache, concurrency semaphore, `discovery_timeout_ms` preemption, rolling failure circuit breaker) in `gap-models` + model-lock enforcement in `gap-route`: any timeout, outage, or snapshot model mismatch degrades cleanly to BM25-only search with `GAP_DISCOVERY_DEGRADED` (`INV-17`).
3. **Privacy-by-Default DNS-Pinned Locality, PQC TLS 1.3 & Diagnostics (`WP-M13-04`, `WP-M13-05`, `ING-039`, `SEC-041`, `SEC-075`, `SEC-112`):**
   - Ships fail-closed with `provider = "disabled"` and `allow_cloud_embeddings = false`; `GapNetEmbeddingTransport` routes all outbound embedding HTTP through `gap-net` (`EgressGuard::check_and_pin`, `max_redirects = 0`, loopback-only `localhost`, unconditional metadata/link-local/embedded-IPv6 blocking, mandatory cloud `https://` + `X25519MLKEM768` TLS 1.3), registers `SecretRef` keys in shared `Arc<Redactor>`, sanitizes all passages/queries via `RTE-020`, and adds the `embeddings.provider` check to `gap doctor` plus embedding telemetry in `gap ingest`.

## What Is New in GAP `v1.2.3` (`M12`, `ADR-043`, `ADR-044`, `GQL-063`, `GQL-064`, `SEC-114`, `FLOW-013`)

1. **Supply-Chain & CI/CD Hardening (`WP-M12-01`, `SEC-114`):** Reconciled all Dependabot dependency upgrades (`rusqlite 0.41.1`, `tonic 0.14.9`, `prost 0.14.6`, `uuid 1.29.3`) cleanly into `.local/vendor/` with SHA-256 verification and `0` `cargo deny` advisories/bans; pinned every GitHub Actions `uses:` step to 40-char commit SHAs with `persist-credentials: false`, job-scoped write permissions, `--ignore-scripts`, `check_egress.py`, `spec_trace.py --strict`, and `web/build_site.py --check`.
2. **GraphQL Anti-Harvesting & Defensive Audit (`WP-M12-02`, `ADR-043`, `GQL-063`, `GQL-064`):** Audited the gateway using `safe-anything` domains and Caido MCP GraphQL recon scenarios ([`docs/audits/2026-12-06-m12-security-audit.md`](docs/audits/2026-12-06-m12-security-audit.md)); strips `"Did you mean ...?"` and suggestion templates by default in `profile = "prod"` while keeping `dev` self-repair (`GQL-070`), rejects top-level JSON batch arrays (`422`), adds optional `[gateway].graphql_disable_introspection = true` (`403` for callers lacking `admin:schema`, permitting `__typename`), and adds `gateway.anti_recon` check to `gap doctor`.
3. **Bend-Inspired Confluent Binary Tree-Fold (`WP-M12-03`, `ADR-044`, `FLOW-013`, `INV-02`):** Evaluated `bendlang/bend` ([`docs/decisions/2026-12-06-bend-interaction-nets-analysis.md`](docs/decisions/2026-12-06-bend-interaction-nets-analysis.md)) and added lock-free `#![forbid(unsafe_code)]` `bend_tree_map_reduce` in `gap-exec` (`Semaphore`-bounded concurrency, upfront gas guard, cooperative `fail_fast` abort) wired into multi-chunk `FOREACH_ITEM` pipeline batches.
4. **Canonical `DESIGN.md` & Bilingual Portal Redesign (`WP-M12-04`):** Added root [`DESIGN.md`](DESIGN.md), redesigned `web/styles.css` (`@layer`, `oklab`, Obsidian/Zinc + Emerald-Teal `#0F766E`, `Geist`/`JetBrains Mono`, Asymmetric Split Hero, Bento 2.0, `100svh`, `<dialog>` mobile drawer), and added strict static CSP headers and HTML link/font/emoji checks to `web/build_site.py --check`.

## What Is New in GAP `v1.2.2` (`M11`, `ADR-042`, `ING-036`..`ING-038`)

1. **Local & Cloud Control-Plane LLM Enricher (`[ingest.enricher]`, `ING-036`..`ING-038`, `ADR-042`):**
   - Added pure L2 `openai_compatible` (`/chat/completions`, `temperature = 0`, Bearer or Azure `api-key` + `?api-version=`, Ollama, LAN vLLM/`llama.cpp`, OpenRouter, LiteLLM/Bedrock proxy) and `anthropic` (`/v1/messages` with forced `emit_cisg_enrichment` `tool_choice` schema + text fallback) backends in `gap-ingest`, adding **zero new crates** to `Cargo.lock`.
   - **DNS-Pinned Locality, PQC TLS 1.3 & Secret Scrubbing (`ING-033`, `ING-037`, `SEC-041`, `SEC-042`, `SEC-112`):** Outbound enricher HTTP routes through `GapNetEnricherTransport` (`gap-net` `EgressGuard`-pinned, `max_redirects = 0`), classifying `Local` vs `Cloud` across all resolved IPs before dialing, enforcing `allow_cloud_enrichment = false` privacy-by-default and private-only `local_cidrs`, requiring `https://` + `gap-net` TLS 1.3 (`X25519MLKEM768` `pqc_tls_mode`) for cloud endpoints, scrubbing `SecretRef` credentials via shared `Redactor`, and degrading transient errors cleanly to `NullEnricher` (`Degraded`, `auto_activate_allowed = false`, `ING-035`) while failing closed on `CloudEnrichmentDisabled` (`gap ingest` / `gap doctor` wired).
   - **Zero `gap-s1` / Hot-Path LLM (`ARC-002`, `ADR-028`, `ADR-042`):** Generative LLM enricher providers remain strictly inside the ingestion control plane (`gap-ingest`, `gap-server`, `gap-cli`) and are never imported by `gap-s1`, `gap-route`, `gap-plan`, or `gap-exec`.

## What Is New in GAP `v1.2.1` (`M10`, `ADR-040`, `ADR-041`)

1. **Pure-Rust Post-Quantum Cryptography & RSA-2048 Elimination (`SEC-112`, `SEC-113`, `REC-011`, `ADR-041`):**
   - Vendored pure-Rust `#![forbid(unsafe_code)]` NIST **FIPS 203 (`ML-KEM-768`/`1024`)** and **FIPS 204 (`ML-DSA-65`/`87`)** crates (`fips203`, `fips204`) with **zero `aws-lc-rs`** and **zero `webpki-roots`**, plus hybrid **`Ed25519 + ML-DSA-65`** signatures across JWT/JWKS (`kty: "AKP"` / `"GAP-HYBRID"`), W3C VC v2.0 receipts (`mldsa65-jcs-2026` + `[eddsa-jcs-2022, mldsa65-jcs-2026]`), `HybridAuditAnchorV2`, `HybridBranchManifest`, A2A `AgentCard`, and `gap receipt pubkey export --pqc` / `gap receipt verify --require-pqc`.
   - Raised `MIN_RSA_MODULUS_BITS = 4096` unconditionally (forbidding RSA-2048 and smaller everywhere) and removed `RS256` from default `JwtValidationConfig`.
   - Implemented pure-Rust **`X25519MLKEM768` (`0x11EC`)** + 256-bit AEADs across TLS 1.3 (`gap-net`) and HTTP/3 QUIC (`gap-transport`) configurable via `[server] pqc_tls_mode = "hybrid_preferred" | "strict_pqc_only"`.
2. **BSL-Free SurrealDB v4 Support (`DATA-015`, `ADR-040`):** Supports both SurrealDB 3.x (`POST /sql`) and SurrealDB `v4.0+` (`path_scoped_v4` `/ns/{ns}/db/{db}/sql` with validated ASCII identifiers, `compatibility_version`, `read_only_strict`, and `read_only_max_staleness_ms <= 60_000`) while maintaining **`0` BSL `surrealdb` crates** in `Cargo.lock`.
3. **`agentskills.io` Skill, Install/SDK Tutorials & Bilingual Portal (`42` Pages):** Added [`skills/gap-protocol/`](skills/gap-protocol/SKILL.md) with validation script, CLI/Cargo SDK tutorials, and expanded the EN/VI documentation hub from `40` to **`42` pages**.
4. **Why `gap-s1` Has No OpenAI/Anthropic/Ollama Chat Adapters (`spec/01-architecture.md` §1):** GAP is intentionally **"not an LLM gateway or agent loop"** (`ARC-002`); `gap-s1` hosts only 0-output-token System-1 routing classifiers (`Laya`, `Jev`, `gemini-decision-1`, `ADR-028`) with automatic `INV-17` deterministic fallback, leaving agent reasoning and API keys (`INV-15`) outside the execution core.

---

## What Is New in GAP `v1.2a` (`M9`, `ADR-037`..`ADR-040`)

1. **GraphQL Ecosystem v2 (`spec/14-graphql-ecosystem.md`, `GQL-073`, `GQLX-001`..`GQLX-009`, `ADR-037`):**
   - **Live GraphQL Subscriptions & Relay Cursor Connections (`GQLX-001`..`GQLX-002`):** Bounded SSE multiplexing (`SseFrameParser`) with per-event Cedar authorization, canonical `@pii` field redaction (`M9-F-04`), escaped `<gap:untrusted>` envelopes, and immediate cancellation on drop (`0.247–2.626 ms` p50).
   - **Hasura-Style SQL Dialects, Apollo Federation v2 & Prisma PSL Ingestion (`GQLX-004`..`GQLX-009`):** `where: { _eq, _in, ... }` batched SQL projections (`261,193.6 ops/s` at `N=200`), strict `@key` / `@shareable` / `@inaccessible` / `@join__field(type:)` supergraph SDL compilation, and zero-node Prisma `.prisma` schema ingestion (`redact_dsn_credentials`).
   - **Opt-In Analytical `@format(as: COLUMNAR)` (`GQL-073`):** Path-scoped columnar compact JSON projection achieving **`51.5%`–`52.2%` byte savings** (`417.2k–450.0k ops/s`, `bench/results/m9/m9_suites.json`).
2. **Hasura NDC v0.2 Bridge (`spec/15-ndc-bridge.md`, `NDC-001`..`NDC-008`, `ADR-038`, `adapters/gap-ngc-ndc`):** Capabilities negotiation, OpenDD collection/procedure introspection, strict `tenant_column` injection across queries/nested/array procedures (`M9-F-07`) + raw-row `verify_rows_tenant`, and `1`-RT coalesced `variables[]` `foreach` batching (`183,033.2 ops/s` at `N=200`).
3. **Guarded OLAP Engine (`spec/16-data-adapters.md`, `DATA-001`..`DATA-006`, `ADR-039`, `adapters/gap-ngc-olap`):** Defaults strictly to **`read_only = true`** (zero OLTP mutations/updates/deletes, mandatory `partition_keys` + strict `ISO Date`/`DateTime`/`Int64` type validation + bounded `SQL` keyword ban) to protect columnar merge-tree parts, with opt-in batched append-only `INSERT` (`JSONEachRow`, `BoundedReplayCache`) and `IN` `foreach` coalescing (`1` vs `200` calls).
4. **BSL-Free SurrealDB 3.x Live Adapter (`spec/16-data-adapters.md`, `DATA-007`..`DATA-011`, `ADR-040`, `adapters/gap-ngc-surreal`):** Pure HTTP/REST adapter over `gap-net` (`0` Surreal/BSL crates in `Cargo.lock`), parameterized `INSIDE $ids` `foreach` (`161,032.9 ops/s`), keyed BLAKE3 cursors (`M9-F-02`), mandatory `idempotency_key` + Ed25519 `ApprovalProof` (`M9-F-03`), and forced row-level `tenant_field` verification (`M9-F-09`).
5. **Unified 12-Protocol Config, Shared Redactor & Hardening (`DATA-012`..`DATA-013`, `WP-M9-09`, `WP-M9-11`):** Single `gap.toml` `[[branches]]` schema + TLS CA/mTLS validation (`M9-F-05`), gateway-wide shared `Arc<Redactor>` / `RedactingVault` (`KI-M8-08` resolved across all 12 protocols, data payloads & SSE streams), `4` new fuzz targets (`16 -> 20`), and bounded 2-round security gate **`PASS`** (`docs/gates/M9-hardening.md`).
6. **Deferred to `GAP v1.2b`:** Arrow Flight/IPC (`gap-ngc-olap`), GraphQL-over-WS subscriptions, DuckDB embedded adapter, Neo4j/Bolt, and OTel OTLP exporter via L0 transport seam (`KI-M8-01`).

## What Is New in GAP `v1.1` (`M8` + Hardening `ADR-029`..`ADR-036`)

1. **Portable Execution Receipts (`REC-001`..`REC-010`, `ADR-029`):** Opt-in W3C Verifiable Credentials v2.0 JSON-LD receipts signed strictly via Data Integrity `eddsa-jcs-2022`, paired with `AuditAnchor` v2 BLAKE3 Merkle inclusion proofs, non-blocking `BATCHED_ASYNC` read sequencing (`INV-02`), and offline verification via `gap receipt verify` & `gap receipt pubkey export`.
2. **Typed Vector Store NGC Adapter (`VEC-001`..`VEC-012`, `ADR-030`):** Zero-ML (`ARC-002`) `adapters/gap-ngc-vector` driver supporting Qdrant, PostgreSQL `pgvector`, and Chroma with mandatory Cedar `EmbeddingSpace` pre-filters pushed down *before* ANN `topK` ranking (`INV-05`, `INV-09`), finite `f32` validation, and `QueryRequest.foreach` batching (`INV-18`).
3. **GraphQL-Native Static Dataflow Pipelines (`FLOW-001`..`FLOW-012`, `ADR-031`):** Bounded, acyclic static DAG composition via `GapQuery.pipeline`, `GapMutation.runPipeline`, and `TaskStepInput.bindings` (RFC 6901 JSON Pointer bindings, zero scripting/loops), `FOREACH_ITEM` anti-N+1 batching, cross-step Rule-of-Two taint tracking immune to `contextId` rotation, optional `saga: true` compensation, and `REC-009` composite pipeline receipts.
4. **Multi-Node Supergraph Schema Federation (`FED-001`..`FED-012`, `ADR-032`):** Deterministic `NGC-042` hierarchical federation via `adapters/gap-ngc-peer` and opt-in inbound `NgcPeerService`, tenant-salted `Sketch` proofs for cross-node `@join`s, `QueryRequest.foreach` batching, mTLS SPIFFE + RFC 8693 Token Exchange (zero bearer passthrough) + dual Cedar `Permit(Aggregator) ∧ Permit(Peer)`, and `INV-20` loop guards.
5. **Post-M8 Architectural Hardening (`ADR-033`..`ADR-036`, `WP-M8-14`..`WP-M8-23`):**
   - **Unified L2 `crates/gap-net` (`ADR-033`):** Single outbound HTTP/gRPC stack (`hyper` + `tokio-rustls` `ring` + `x509-parser` in-handshake SPIFFE pin, `http_body_util::Limited`), single declarative IANA + embedded-IPv4 `gap_sec::egress` guard, and `tools/check_egress.py` CI gate (`0` violations across `387` production files).
   - **Bounded `SEC-041` Redaction & Strict `0600` Secrets (`ADR-034`):** Linear-time idempotent `Redactor` wired into every production sink (logs, OTel traces, errors, metrics, Enricher inputs, `RedactingVault`), fixed-point `REC-005` receipt verification, and symlink-rejecting `0600` secret file enforcement (`SEC-040`).
   - **Single Foreach & Response Contract (`ADR-035`):** Shared `ForeachCollector` + `SlotRows` + `into_bounded_query_stream` across all producers/consumers (including untrusted peers) and single `ResponseAccumulator` (`GQL-051`) with validate-before-execute.
   - **Bounded Two-Round Security Review (`ADR-036`):** Independent Round 2 gate verdict **`PASS`** (`0` confirmed `CRITICAL`/`HIGH` open, `16` fuzz targets audited; non-blocking items in [`docs/known-issues.md`](docs/known-issues.md)).

---

## Measured Highlights (`1.0-RC` & `v1.1` / `M8`, `ADR-021`)

| Dimension | Measured Value | Evidence Artifact |
|---|---|---|
| Static MCP `2026-07-28` schema cost | **`651` tokens** constant for `N in {10..1,000}` (vs `203,421` Direct-MCP at `N=1,000`) | [`docs/benchmarks/REPORT.md`](docs/benchmarks/REPORT.md) |
| Cross-branch join token reduction (`N=1,000`) | **`99.0%`** uncached (`95.34x`) · **`93.5%`** cached (`15.42x`) · turns `4 -> 2` | [`bench/results/gapbench/baseline.json`](bench/results/gapbench/baseline.json) |
| Code-graph traversal (`24` symbols) | **`119.32x`** uncached · **`208.68x`** cached · turns `11 -> 1` | [`bench/results/gapbench/baseline.json`](bench/results/gapbench/baseline.json) |
| Honest negative crossover (`ADR-017`) | Direct-MCP wins flat `N=10` cached (`547` vs `4,692` tokens) and `N=50` cached (`2,385` vs `4,728`) | [`docs/benchmarks/REPORT.md`](docs/benchmarks/REPORT.md) |
| Deterministic router vs System-1 (`G-S1`) | Baseline **`95.24%`** test / **`97.22%`** held-out top-1 at **`0.887 ms`** p95 (`INV-17` fallback) | [`docs/decisions/G-S1.md`](docs/decisions/G-S1.md) |
| M8 Execution Receipts (`release`, `N=200`) | VC `eddsa-jcs-2022` + Merkle v2: **`2.537 ms`** p50 (**`390.2 ops/s`**) · `BATCHED_ASYNC`: **`0.035 ms`** p50 (**`26,674.5 ops/s`**, `1` vs `200` flushes) | [`bench/results/m8/m8_suites.json`](bench/results/m8/m8_suites.json) |
| M8 Vector / Pipeline / Peer (`release`, `N=200`) | Vector: **`11,043.6 ops/s`** · Pipelines: **`73,744.6 ops/s`** · Federation: **`19,574.6 ops/s`** (**`8` vs `200`** calls, `1` RT) | [`bench/results/m8/m8_suites.json`](bench/results/m8/m8_suites.json) |
| M9 Columnar & SSE Relay (`release`) | `@format(as: COLUMNAR)`: **`51.5%–52.2%`** compact JSON reduction (**`417.2k–450.0k ops/s`**) · Live SSE (`N=200`): **`2.626 ms`** p50 (**`72,373.6 ops/s`**) | [`bench/results/m9/m9_suites.json`](bench/results/m9/m9_suites.json) |
| M9 Hasura / NDC / OLAP / Surreal `foreach` (`N=200`) | Hasura `_in`: **`261,193.6 ops/s`** · NDC `variables[]`: **`183,033.2 ops/s`** · OLAP `IN`: **`2,132.7 ops/s`** (`1` vs `200`) · Surreal `INSIDE $ids`: **`161,032.9 ops/s`** | [`bench/results/m9/m9_suites.json`](bench/results/m9/m9_suites.json) |
| Live cold start / RSS / TCP + HTTP/3 QUIC / `SIGKILL` | **`1,055 ms`** boot · **`9.32 MiB`** idle · **`1,064 req/s`** TCP (`11.54 ms` p95) · **`5,013 req/s`** HTTP/3 QUIC (`2.36 ms` p95, `0-RTT` off, `0` errs) · **`28.86 ms`** `kill -9` recover | [`bench/results/ga_local/report.json`](bench/results/ga_local/report.json) |

---

## Workspace Architecture (`38` Layered Crates, `ARC-001` / `ARC-002`)

| Layer | Crates | Role |
|---|---|---|
| **L0** | `gap-core` | Core domain types, `TenantScope`, owned pure-Rust AVL `OrdMap`, `TextRedactor` + OTel/tracing hooks, `Secret<T>`, unified 13-protocol config schema |
| **L1** | `gap-proto`, `gap-ql`, `gap-index`, `gap-store`, `gap-sec`, `gap-balance`, `gap-models` | Pure-Rust `protox`, `apollo-compiler` GAP-QL + pipeline + Relay/Fed/`@format` AST, BM25/HNSW + visibility bitsets, SQLite (+ opt-in `store-surreal`), Cedar + `egress` + `SEC-041` redactor + W3C VC v2.0 receipts, lock-free P2C/EWMA, pinned model manifests + universal 5-dialect embedding codecs / SafeTensors encoder / `CachedResilientEmbedder` |
| **L2** | `gap-net`, `gap-route`, `gap-plan`, `gap-ingest`, `gap-ngc-sdk` | Unified outbound HTTP/gRPC/TLS/SPIFFE stack (`ADR-033`), discovery router, deterministic planner + `PlanCache`, CISG/Fed v2/Prisma PSL/drift/proposals, `SlotRows` + `ForeachCollector` NGC SDK (`ADR-035`) |
| **L3** | `gap-snapshot`, `gap-exec`, `gap-s1` | Wait-free `ArcSwap` snapshots + `RollbackWatcher`, batched joins + Dataflow pipelines + live SSE subscriptions + path-scoped columnar codecs + `ResponseAccumulator`, optional S1 adapters (`Laya`, `Jev`, `gemini-decision-1`) |
| **L4** | `gap-transport`, `gap-mcp`, `gap-a2a`, `gap-agui`, `gap-ngc-{openapi,grpc,graphql,sql,cli,code,vector,peer,ndc,olap,surreal}` | Dual-stack HTTP/2 + HTTP/3 QUIC transport, three-axis MCP/A2A/AG-UI facades, and all **11 Native Graph Connectors** (incl. `gap-ngc-ndc`, `gap-ngc-olap`, `gap-ngc-surreal`) |
| **L5–L6 / Dev** | `gap-server`, `gap-cli`, `gap-conformance`, `gapbench`, `routebench`, `enrichment-bench`, `gap-testkit` | Gateway assembly + `NgcPeerService` + shared `Arc<Redactor>` / `RedactingVault`, **`16`-subcommand `gap` CLI** (incl. `gap receipt verify` / `pubkey export`), black-box conformance, benchmark harnesses, dev-only testkit |

---

## Quickstart & Local Verification

```bash
# 1. Run 5-minute walking skeleton (REST shop + MCP notes + GraphQL/MCP/AG-UI gateway)
./target/dist/gap config check examples/walking-skeleton/gap.toml
python3 examples/walking-skeleton/fixtures/rest_fixture.py --port 9101 &
python3 examples/walking-skeleton/fixtures/mcp_fixture.py --port 9102 &
./target/dist/gap serve --config examples/walking-skeleton/gap.toml

# 2. Export signing public key and verify a portable W3C VC v2.0 execution receipt offline (REC-010)
./target/dist/gap receipt pubkey export --config examples/walking-skeleton/gap.toml --out gateway.pub.pem
./target/dist/gap receipt verify receipt.json --pubkey gateway.pub.pem --anchor anchor-v2.json

# 3. Reproduce GAP-Bench (incl. M8 deterministic suites) & live GA local runtime drills
./bench/results/gapbench/reproduce.sh
cargo run --release -p gapbench --offline --locked -- --verify-results bench/results/m8
python3 dist/verify-ga-local.py

# 4. Validate specs, workspace layering, egress hygiene, traceability, and paper bundle
python3 tools/wp.py validate && python3 tools/check_layers.py && python3 tools/check_egress.py && python3 tools/spec_trace.py --strict
./paper/build-arxiv-bundle.sh
```

---

## Documentation, Specification & Academic Paper

| Resource | Location |
|---|---|
| **Bilingual Documentation, Learn & Academy Hub (42 EN/VI Pages)** | [`web/README.md`](web/README.md) · [`web/index.html`](web/index.html) (EN) · [`web/getting-started/install-and-rust-sdk.html`](web/getting-started/install-and-rust-sdk.html) · [`web/learn/graphql-and-gap-basics.html`](web/learn/graphql-and-gap-basics.html) · [`web/academy/index.html`](web/academy/index.html) · [`web/vi/index.html`](web/vi/index.html) (VI) · [`web/llms.txt`](web/llms.txt) · `python3 web/build_site.py` · `python3 web/serve.py --port 8787` |
| **Agent Skill (`agentskills.io`)** | [`skills/gap-protocol/SKILL.md`](skills/gap-protocol/SKILL.md) · `python3 skills/gap-protocol/scripts/validate-gap-skill.py` |
| **Academic Paper (LaTeX / HTML / PDF / Markdown)** | [`paper/main.tex`](paper/main.tex) · [`paper/gap-paper.pdf`](paper/gap-paper.pdf) · [`paper/gap-paper.html`](paper/gap-paper.html) · [`docs/paper/GAP-PAPER.md`](docs/paper/GAP-PAPER.md) |
| **ASD-STE100 Aircraft Manual (Karpathy Style + Linter)** | [`docs/ste100/README.md`](docs/ste100/README.md) · `python3 dist/check-ste100.py` |
| **arXiv / Zenodo DOI Publication & Linux GA Playbook** | [`docs/paper/PUBLICATION-AND-GA-PLAYBOOK.md`](docs/paper/PUBLICATION-AND-GA-PLAYBOOK.md) · [`dist/set-author.py`](dist/set-author.py) |
| **Release & Hardening Gates (`1.0-RC`, `M8`–`M14`)** | [`docs/gates/M14.md`](docs/gates/M14.md) · [`docs/gates/M13.md`](docs/gates/M13.md) · [`docs/gates/M12.md`](docs/gates/M12.md) · [`docs/gates/M11.md`](docs/gates/M11.md) · [`docs/gates/M10.md`](docs/gates/M10.md) · [`docs/gates/M9.md`](docs/gates/M9.md) · [`docs/gates/M9-hardening.md`](docs/gates/M9-hardening.md) · [`docs/gates/M8.md`](docs/gates/M8.md) · [`docs/gates/M8-hardening.md`](docs/gates/M8-hardening.md) · [`docs/known-issues.md`](docs/known-issues.md) · [`docs/gates/RC.md`](docs/gates/RC.md) · [`docs/traceability.md`](docs/traceability.md) |
| **Install, SDK, Design System, Security & Migration Guides** | [`DESIGN.md`](DESIGN.md) · [`docs/guides/install-and-rust-sdk.md`](docs/guides/install-and-rust-sdk.md) · [`docs/guides/quickstart.md`](docs/guides/quickstart.md) · [`docs/guides/concepts.md`](docs/guides/concepts.md) · [`docs/guides/connector-authoring.md`](docs/guides/connector-authoring.md) · [`docs/guides/security-hardening.md`](docs/guides/security-hardening.md) · [`docs/guides/operations.md`](docs/guides/operations.md) · [`docs/guides/migration.md`](docs/guides/migration.md) |
| **Normative Specification (`00`–`16`), ADRs (`001`–`046`) & Design Review** | [`spec/`](spec/) · [`docs/01-DECISIONS.md`](docs/01-DECISIONS.md) · [`docs/00-REVIEW.md`](docs/00-REVIEW.md) |
| **Wire Contracts & Work Packages (`M0`–`M14`)** | [`proto/`](proto/) · [`work/work-packages.toml`](work/work-packages.toml) · [`work/status.toml`](work/status.toml) |

---

## How to Cite GAP

Standard software and paper citation metadata lives in [`CITATION.cff`](CITATION.cff) and [`.zenodo.json`](.zenodo.json). Author identity & repository URL are managed reproducibly across all citation, LaTeX, and notice files via:

```bash
python3 dist/set-author.py --check
```

`Copyright 2026 Duy Đức Nguyễn (Infinite Agent Labs)` · License: [Apache-2.0](LICENSE) · Provenance & Third-Party Notices: [`NOTICE`](NOTICE)
