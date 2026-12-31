# GAP — Graph Agent Protocol

> **Languages:** **English** · [Tiếng Việt (README.vi.md)](README.vi.md)

**Graph Agent Protocol (GAP v2.3.0)** is an Apache-2.0 (`Copyright 2026 Duy Đức Nguyễn (Infinite Agent Labs)`), strongly typed GraphQL-profile gateway and zero-trust governance runtime unifying **`18` unified protocols in `gap.toml`** (`16` NGC adapter crates + MCP + A2A: OpenAPI REST, GraphQL subgraphs/Federation v2/Prisma/Hasura-style, gRPC, SQL, CLI tools, Tree-sitter `0.27.1` AST code graphs with **`40` built-in languages (`lang-core` 9 + `lang-extended` 17 + `lang-fp` 10 FP + 4 structured) + `wasmi` WASM grammar sandbox** enabled by default in `gap` CLI via `code-all-grammars`, external vector stores, federated GAP peer supergraphs, Hasura NDC v0.2, guarded OLAP engines, BSL-free SurrealDB 3.x & 4.x, external MCP servers, `[branches.a2a]` v1.0 dual-tier agent branches, semantic-first Browser AXTree & W3C WebMCP `[branches.browser]` [`ADR-055`], sandboxed Desktop Accessibility `[branches.computer]` [`ADR-056`], lazy sandboxed LSP bridge `[branches.lsp]` [`ADR-062`], universal vectorless docs / Obsidian / 2-tier PDF & Office + **live LibreOffice UNO `.oxt` bridge** `[branches.docs]` [`ADR-063`, `ADR-065`], `ArtifactRef` + cost-capped Media timelines with **`ComfyUI`/`Veo`/`Kling`/`OmniStudio` providers** `[branches.media]` [`ADR-064`, `ADR-066`], and AG-UI v1.0 frontends) across **`43/43` `#![forbid(unsafe_code)]` workspace crates** (`67` ADRs, `spec/00`–`spec/23`).

**Status (`v2.3.0` · `2026-12-31`):** Builds on **`v2.2.0` / Milestone `M23`** (`198/198` WPs, `67` ADRs, `43/43` zero-`unsafe` crates) with **40 built-in AST languages (`lang-fp` 10 FP + `lang-extended` 17 + `code-all-grammars` default in `gap-cli`)**, reproducible [`examples/wasm-grammar-pack/`](examples/wasm-grammar-pack/) (`starlark.wasm`, `scheme.wasm`), zero-coupling [`examples/omni-rust-mount/`](examples/omni-rust-mount/) & `CMP-010` stateful MCP negotiation (`2024-11-05..2025-11-25`), **Taste Skill × Primer Craft bilingual GitHub Pages portal** (Lighthouse mobile `99 / 100 / 100 / 100 / 100`, `0 FAIL`), and automated `.github/workflows/{pages,release}.yml` pipelines (Cosign + SLSA v1.0 + CycloneDX SBOM + skill & WASM pack assets). Live Portal & Docs: [English](https://vnknowledge2014.github.io/omni-graph-protocol/) · [Tiếng Việt](https://vnknowledge2014.github.io/omni-graph-protocol/vi/) · [Deep-Wiki](https://vnknowledge2014.github.io/omni-graph-protocol/wiki/) · [AI Agent Skill (`gap-protocol.zip`)](https://vnknowledge2014.github.io/omni-graph-protocol/agents/agent-skill.html) · [`/llms.txt`](https://vnknowledge2014.github.io/omni-graph-protocol/llms.txt).

**Status (`v2.2.0` / `M23` · `2026-12-30`):** **`v2.2.0` / Milestone `M23`** (`WP-M23-01`..`WP-M23-08`, `198/198` work packages done, `67` ADRs, **`43/43`** `#![forbid(unsafe_code)]` workspace crates, `596` requirements / `297` `MUST` / `5,878` markers / `0` uncovered `MUST`s) adds the **Live LibreOffice UNO `.oxt` Extension & Bridge Client (`ADR-065`, `DOC-013`..`016`)**, **AI Video/Film Provider Connectors (`ComfyUI`, `Veo`, `Kling`, `OmniStudio`, `ADR-066`, `MED-009`..`014`)**, **Expanded AST Grammars (`Swift`, `Kotlin`, `SQL`, `Protobuf`, `GraphQL`) & Safe-Rust `wasmi` WASM Grammar Sandbox (`ADR-067`, `KGR-013`..`016`)**, and human-fluent 1080p launch videos (`Kokoro-82M af_heart` EN + `VieNeu-TTS v3 Turbo Hải Đăng` VI). All 3 `--release` M23 benchmark suites pass ([`bench/results/m23/README.md`](bench/results/m23/README.md), [`docs/gates/M23.md`](docs/gates/M23.md), `Darwin 25.6.0 x86_64`, `i9-9980HK`, `rustc 1.98.1`, base `ef50c87`): `G-M23-1` live UNO `p50 = 0.202 ms`, `p95 = 0.681 ms`, `3/3` approval/replay matrix, `spotlighting_ok = true`; `G-M23-2` `4/4` media providers, `0` unauthorized dispatches, **`99.99%`** wire byte reduction (`296 B` vs `5,592,536 B` inline base64), `p50 = 20.855 ms`; and `G-M23-3` `5/5` expanded grammars, cached `wasmi` `p50 = 0.031 ms` (`p95 = 0.434 ms` cold), `5/5` traps blocked. Previous releases: `v2.1.1` (`M22` cross-platform release, [`docs/gates/M22.md`](docs/gates/M22.md), [`bench/results/m22/README.md`](bench/results/m22/README.md)), `v2.1.0` (tag only), **`v2.0.1`** (`M20 r7–r12` security patch), **`v2.0.0`** (`M21` Adaptive Hardware-Symbiotic Engine, [`bench/results/m21/README.md`](bench/results/m21/README.md)), `v1.5.1` (`M20`), `v1.5.0` (`M19`), `v1.4.1` (`M18`), `v1.4.0` (`M17`), `v1.3.0` (`M16`), `v1.2.6` (`M15`), `v1.2.5` (`M14`), `v1.2.4` (`M13`), `v1.2.3` (`M12`), `v1.2.2` (`M11`), and `v1.2.1` (`M10`). Live Docs, Primers, Wiki & Skill Hub (EN / VI, 56 pages): [English Docs](https://vnknowledge2014.github.io/omni-graph-protocol/) · [Vietnamese Docs](https://vnknowledge2014.github.io/omni-graph-protocol/vi/) · [Deep-Wiki](https://vnknowledge2014.github.io/omni-graph-protocol/wiki/) · [AI Agent Skill (`gap-protocol.zip`)](https://vnknowledge2014.github.io/omni-graph-protocol/agents/agent-skill.html) · [`/llms.txt`](https://vnknowledge2014.github.io/omni-graph-protocol/llms.txt).

---

## Quick Installation (CLI, Rust Crates & Agent Skill)

GAP requires **Rust `1.98.1+`** (`edition = "2024"`). Crates are currently installed directly from Git (not yet published to `crates.io`):

```bash
# 1. Install the unified `gap` CLI binary into $CARGO_HOME/bin
cargo install --git https://github.com/vnknowledge2014/omni-graph-protocol gap-cli --locked
gap --version

# 2. Or install the GAP Agent Skill (agentskills.io specification)
mkdir -p .agent/skills && cp -R skills/gap-protocol .agent/skills/gap-protocol
python3 .agent/skills/gap-protocol/scripts/validate-gap-skill.py
```

Add GAP crates to an external Rust project in `Cargo.toml`:

```toml
[dependencies]
gap-core = { git = "https://github.com/vnknowledge2014/omni-graph-protocol", branch = "main" }
gap-sec = { git = "https://github.com/vnknowledge2014/omni-graph-protocol", branch = "main" }
gap-net = { git = "https://github.com/vnknowledge2014/omni-graph-protocol", branch = "main" }
gap-ngc-sdk = { git = "https://github.com/vnknowledge2014/omni-graph-protocol", branch = "main" }
gap-transport = { git = "https://github.com/vnknowledge2014/omni-graph-protocol", branch = "main" }
gap-server = { git = "https://github.com/vnknowledge2014/omni-graph-protocol", branch = "main" }
```

See all 3 step-by-step tutorials (PQC Gateway + VC Receipts, Rust SDK PQC Client, BSL-Free SurrealDB v4) in [`docs/guides/install-and-rust-sdk.md`](docs/guides/install-and-rust-sdk.md) and [`skills/gap-protocol/`](skills/gap-protocol/SKILL.md).

---

## What Is New in GAP `v2.2.0` (`M23`, `ADR-065`..`ADR-067`)

1. **Live LibreOffice UNO `.oxt` Extension & Bridge Client (`WP-M23-02`, `ADR-065`, `DOC-013`..`016`):** Python UNO extension (`extensions/gap-libreoffice-uno/`, 5/5 tests) + loopback-HTTP / Unix-socket (`0600` symlink-rejected) client (`adapters/gap-ngc-docs/src/uno.rs`, 3/3 tests) with `gap-approval-v2`, replay guard, and `<gap:untrusted>` spotlighting (`G-M23-1`: `p50 = 0.202 ms`, `p95 = 0.681 ms`, `3/3` approval/replay matrix).
2. **AI Video/Film Provider Connectors (`WP-M23-03`, `ADR-066`, `MED-009`..`014`):** `ComfyUI`, `Veo`, `Kling`, and `OmniStudio` over `gap-net` L2 (`adapters/gap-ngc-media/src/providers/`, 13/13 tests) with pre-dispatch `CostBudgetCap`, Ed25519 approval, resumable checkpoints, cancellation, magic-byte MIME verification, and tenant-scoped `ArtifactRef` (`G-M23-2`: `4/4` providers, `0` unauthorized dispatches, `99.99%` byte reduction `296 B` vs `5,592,536 B`).
3. **Expanded AST Grammars (40 Built-In Languages, incl. 10 FP) & Safe-Rust `wasmi` WASM Sandbox (`WP-M23-04`, `ADR-067`, `KGR-013`..`016`):** Ships **`40` built-in languages** — `9` `lang-core`, **`17` `lang-extended`** (adding `Swift`, `Kotlin`, `SQL`, `Protobuf`, `GraphQL`, `Dart`, `Zig`, `Lua`, `HCL`/Terraform, `Dockerfile`/`Containerfile`, `Solidity`), **`10` `lang-fp` functional languages** (`Haskell`, `OCaml` `.ml`/`.mli`, `F#`, `Elm`, `Elixir`, `Erlang`, `Gleam`, `Scala`, `Nix`, plus pure-Rust `Clojure`), and `4` structured (`Markdown`, `JSON`, `TOML`, `YAML`) — enabled by default in `gap-cli` (`code-all-grammars`) while keeping `gap-server` library profiles lean. Ships safe-Rust `wasmi` `gap_wasm_grammar_v1` loader with `dev`/`ino` TOCTOU guard, 64-entry cache, fuel/memory/timeout/output caps, `sha256` pin, `no_wasi`, and reproducible [`examples/wasm-grammar-pack/`](examples/wasm-grammar-pack/) (`starlark.wasm`, `scheme.wasm`) (`G-M23-3`: `5/5` M23 base grammars, cached `p50 = 0.031 ms`, `5/5` traps blocked).
4. **Hardening, CI & Human-Fluent Videos (`WP-M23-05`..`08`):** Independent security audit fixed `3/3` HIGH, `11/11` MEDIUM, and `L2`–`L8` (`0` CRITICAL, `0` unsafe, `0` egress violations, `L1` mitigated in `gap-server`); `m23_wiring` `3/3`, `doctor_full` `4/4`, `gapbench` release `14/14`; CI covers `extensions/`, `--features lang-extended,lang-fp,wasm-grammars`, and core-only disabled-feature checks.

## What Is New in GAP `v2.1.1` (`M22`, `ADR-060`..`ADR-064`, `spec/21`..`spec/23`)

Expands GAP to **`18` unified protocols** (`16` NGC adapters + MCP + A2A), **`43/43` `#![forbid(unsafe_code)]` workspace crates** (incl. `gap-s1`), **`64` ADRs**, and **`190/190` work packages** (`582` reqs, `5,836` markers, `0` uncovered `MUST`s):

1. **A2A Dual-Tier Profiles & Opt-In `T0/T1` Fleet Introspection (`WP-M22-02`, `ADR-060`, `PROF-001`..`008`):** `[a2a]` defaults to `runtime_profile = "lite"` (zero fleet disclosure). Opt-in `enterprise` + `fleet_introspection.enabled = true` enforces mTLS/IPC (`require_mtls_or_ipc = true`, required in `prod`), `max_trust_tier <= T1`, Cedar `AdminSchema`, tenant scoping, shared `Arc<Redactor>`, single-pass `<gap:untrusted>`, and `INV-20` hop guards (`59/59` adversarial rejected, **`4/4` / `100.0%`** fleet denials, `0` leaks).
2. **Tree-Sitter `0.27.1` AST, `BLAKE3` Delta & Vectorless `HierarchicalTreeIndex` (`WP-M22-03`, `ADR-061`, `KGR-001`..`012`):** Feature-gated ABI-14/15 grammars (`lang-core`, opt-in `lang-extended`), pure-Rust structured extractors, `sha256`-pinned external plugins (killed/reaped on stdout/stderr byte-cap breach), and `try_patch_same_topology` (`91.27%` token reduction on `48` polyglot files, `57,718 -> 5,037` tokens, `max_dirty = 0`, `p50 = 4.93 ms`, `p99 = 5.78 ms < 15.0 ms`).
3. **`gap-ngc-lsp` Lazy Sandboxed LSP Bridge (`WP-M22-04`, `ADR-062`, `LSP-001`..`008`):** Layer `L4` (`no_ml`), lazy per-language spawn with idle TTL reaping, fixed-argv scrubbed-env pinned binaries, root-confined `file://`, read-only default (`allow_writes = false`), and length-prefixed `gap-approval-v2` + bounded `(tenant_id, approval_id)` replay guard.
4. **`gap-ngc-docs` Universal Vectorless Docs, Obsidian, 2-Tier PDF & Office (`WP-M22-05`, `ADR-063`, `DOC-001`..`012`):** Unifies `obsidian` (incl. filtered `.canvas` graphs), `docs`, pure-Rust Tier-1 `pdf` (`lopdf`, explicit `needs_ocr`), and Tier-1 `office` (`DOCX`/`XLSX`/`PPTX` via `zip`/`quick-xml`/`calamine`/`rust_xlsxwriter`; opt-in drained LibreOffice, `allow_office_write = false`). Symlink-ancestor checks, zip-bomb/XXE guards, case-insensitive `denied_globs`/`denied_tags` (`total_leaks = 0`, `full_index = 5.16 ms`, `p50 = 2.08 ms`, `p99 = 2.59 ms`), and `Connector::mutate` gating (`ADR-015`).
5. **`ArtifactRef` & `gap-ngc-media` Cost-Capped Timelines (`WP-M22-06`, `WP-M22-07`, `ADR-064`, `MED-001`..`008`):** Typed `ArtifactRef` envelopes rejecting `data:`/`javascript:`/`about:`/`@`/`?`/`#`/`%2e`/`%00`/`%5c`/`..` (**`99.92%`** byte reduction vs base64, `349,592 -> 284 B`), server-authoritative `cost_spent_micros` & `ct_eq` resume tokens, `CostBudgetCap` (`6/6` matrix exact), tenant-isolated `renders/{t-blake3[..16]}/{project}/{job}/`, and fixed-argv scrubbed `ffmpeg`/`ffprobe`/`remotion`.

## What Is New in GAP `v2.0.1` (`M20 r7–r12` Security Hardening Patch)

Built directly on top of immutable **`v2.0.0`** (`9dde231`, untouched) with **`0` new external crates** (`Cargo.lock` unchanged) and **`40/40`** workspace crates enforcing `#![forbid(unsafe_code)]`:

1. **GraphQL, MCP, AG-UI, A2A & `submitTask` Hardening (`r7`–`r12`, `m20_security_hardening` `14/14`):** Rejects undefined and cyclic fragment bombs across GraphQL, AG-UI, and MCP facades; bounds embedded `submitTask` GAP-QL documents, variables, and depth-4 explain-variable payloads; closes `@skip`/`@include` polymorphic authorization bypasses; hardens `submitTask` operation/variable-default handling and `foreach` persisted-operation limits; and fixes query amplification, variable/field shadowing, and false-positive regressions.
2. **Facade Limit Propagation & Cleanliness:** Propagates configured `LimitsConfig` to MCP (`McpFacade`), AG-UI (`AgUiFacade`), and A2A (`ServerA2aTaskBackend`) in `crates/gap-server/src/assemble.rs`, resolves `16` `clippy::collapsible_if` lints, and ships with **6/6 green CI** (`ubuntu-latest`, `macos-15-intel`).

## What Is New in GAP `v2.0.0` (`M21`, `ADR-057`..`ADR-059`, `spec/20-adaptive-engine.md`)

1. **Probabilistic Filters & Zero-Trust Negative-Only Discipline (`WP-M21-01`, `eedb6bb`, `ADR-057`, `OPT-001`..`OPT-005`):** Adds `gap-core::filters` with 256-bit register-blocked `SplitBlockBloomFilter` (`4 MiB` wire cap), immutable 3-wise `BinaryFuse8Filter` (auto-fallback to SBBF on unpeelable inputs), CSPRNG-salted 4-row saturating `CountMinSketch`, 10-bit `HyperLogLog`, and dual-window poison-safe `RotatingNegativeShield` — strictly negative-only (`0%` FN, never emitting `Allow` or bypassing Cedar `INV-04`).
2. **`HardwareProfile`, Zero-Alloc `SlotPoolRing` & `[engine]` Config (`WP-M21-01`, `WP-M21-05`, `1af64ae`, `ADR-058`, `OPT-006`, `OPT-007`, `OPT-014`..`OPT-016`):** Detects SIMD tier (`Scalar`/`Neon`/`NeonDotProd`/`Avx2`/`Avx512Vnni`), logical cores, and cache-line width at startup (`gap-core::hw_profile`); adds pure zero-ML `AdaptiveSelector`; adds `SlotPoolRing<T>` (**`4.8 M ops/s`**, `153.0 ns` p50, **`100.00%`** pointer stability); exposes validated `[engine]` `AdaptiveEngineConfig` + `docs/config.schema.json` + `gap doctor` `engine.adaptive` (`check_adaptive_engine`); and ships **`40/40`** `#![forbid(unsafe_code)]` crates with **`0` new external crates**.
3. **Lock-Free Aho-Corasick `Redactor` & Cedar Equivalence-Class Bitsets (`WP-M21-02`, `4f8c7e0`, `f0f6b74`, `b38feda`, `ADR-059`, `OPT-008`, `OPT-009`):** Immutable Aho-Corasick automaton with zero-alloc fast-paths and 2-byte prefilter achieves **`8.19x`** speedup (**`108.65 MiB/s`**, `181.7 us` p50 vs `1234.3 us`, `exact_parity = true`). Cedar equivalence-class bitsets with `DecisionKind` batching and FxHash direct-mapped 256-slot cache achieve **`61.51x`** (**`54.9 ns/res`**, `2744.2 us` vs `168789.9 us`, `0` mismatches) on the 20-policy bundle (minimal 3-policy fixture earlier at `b38feda`: `13.25x` / `53.3 ns/res`).
4. **Quantized Vectors, CSR-HNSW, Block-Max WAND, MPHF, Bloom Semi-Join, SoA & SQLite Shield (`WP-M21-03`, `WP-M21-04`, `8ec56d7`, `41cc3c9`, `3ffbe32`, `OPT-010`..`OPT-013`):** On `25k x 128d`, `sq8_int8` shrinks index RAM to **`28.13%`** f32 (`868.7 QPS`, `R@10 1.0000`), mean-centered `binary_1bit` shrinks to **`3.13%`** (`553.7 QPS`, `R@10 1.0000`), and CSR-HNSW runs at **`90.4 us` p50 / `10,912.5 QPS`** (`R@10 1.0000`); Block-Max WAND BM25 (`50k` docs) accelerates **`58.11x`** (`224.7 us` p50, `0` mismatches); `BloomSemiJoinFilter` cuts wire payload **`94.24%`** (`27,646 B` SBBF / `24,576 B` Fuse8, `0` FN, FPR `0.0080`); `ColumnarSoaTable` cuts RAM **`70.49%`** (lossless); and `RotatingNegativeShield` achieves **`100.00%`** SQLite bypass on fresh `IdempotencyStore` lookups (`163.0 ns` p50 vs `10812.0 ns` SQLite hit, `0` FN).

## What Is New in GAP `v1.4.1` (`M18`, `ADR-054`, `spec/04-routing.md`)

1. **Google `Gemini Decision 2` & Multi-Head Codec Parity (`WP-M18-01`..`WP-M18-03`, `ADR-054`, `RTE-048`, `GQL-025`):** Adds `RouterProviderConfig::GeminiDecisions` (`"gemini_decisions"`, alias `"gemini_decision_2"`, defaulting to `GEMINI_DECISION_2_DEFAULT_MODEL = "gemini-decision-2"`) alongside legacy `gemini_decision_1` (`gemini-decision-1`) compatibility; accepts full `[0.0, 1.0]` `noul` probabilities through `prob_to_logit`, preserves spread-aware `score.confidence`, parses `usage.total_input_tokens` / `total_output_tokens` (enforcing `0` generative output tokens), and exposes distinct `model_id()` prefixes so `CalibrationTable` (`RTE-067`) and S1 caches (`RTE-046`) invalidate deterministically.
2. **TypeSafe `Jev 1.16.0 LTSafe`, `NOUL` Criteria & `score.legend` Parity (`WP-M18-02`, `WP-M18-03`, `RTE-047`, `RTE-051`):** Adds `JevConfig::{strict_lts, loopback_lts}` defaulting to `JEV_LTS_DEFAULT_MODEL = "jev-1.16.0"` (24-month lifespan / 12-month deprecation policy alongside `jev-latest`); adds `DecisionQuestion::NoulWithCriteria` (`noul_with_criteria`) accepting omitted/empty or exact 2-key `{"true","false"}` `NOUL` criteria end-to-end from `Query.gap.decide` through `LayaCandle`, `HttpSidecar`, and HTTP codecs; and accepts `score.legend` as either a JSON object or selected-level string.
3. **Native `gap-net` PQC `https://` TLS & `gap doctor` `[router]` Diagnostics (`WP-M18-01`..`WP-M18-03`, `RTE-049`, `RTE-051`, `SEC-112`, `INV-17`):** Adds `ParsedEndpoint::parse_http_or_https` and `[router]` TLS fields (`tls_ca_secret`, `use_system_ca_bundle = true`, `pqc_tls_mode = "hybrid_preferred" | "hybrid_strict" | "classical_only"`) wired via `gap_net::HttpClient::with_tls` across all remote decision backends (`ReceptronLaya`, `Jev`, `GeminiDecision1`, `GeminiDecisions`). Missing CA roots or invalid TLS fail closed to `BaselineRouter` / `StartupDegradedDecisionService` (`GAP_DISCOVERY_DEGRADED`, `INV-17`), and `gap doctor` validates `[router]` HTTPS CA/PQC posture while warning in `profile = "prod"` on rolling `jev-latest` or legacy `gemini_decision_1`.

## What Is New in GAP `v1.4.0` (`M17`, `ADR-051`..`ADR-053`, `spec/18-lmax-high-throughput.md`)

1. **100% Safe-Rust LMAX Disruptor Rings & Wait Strategies (`WP-M17-01`, `ADR-051`, `RUN-100`..`102`):** Adds `gap-core::ring` (`#![forbid(unsafe_code)]`, `CachePadded` + `ArcSwapOption`) with `SpscRing` (**`2.60M ops/s`**, `306 ns` p50), `MpscRing` (**`1.68M ops/s`** with Smart Batching `drain_batch`), `SpmcBroadcastRing` (**`7.61M ops/s`**, `2.67x` vs `Mutex<VecDeque>`), `SequenceCursor`, and configurable `WaitStrategy` (`Blocking`, `Adaptive`, `Yield`, `BusySpin`).
2. **Diamond Non-Blocking Audit Sequencer, SPMC Subscription Hub & MicroBatch Coalescer (`WP-M17-03`, `RUN-103`..`105`, `INV-18`):** Rebuilds `NonBlockingAuditSequencer` (`gap-store`) over isolated lock-free rings achieving **`748,157.2 ops/s`** caller enqueue (`3.80 us` p50) and **`98,593.5 ops/s`** durable SQLite WAL commits (**`125.0x`** `fsync` batching, intact BLAKE3 chains); adds `DisruptorSubscriptionHub` (`256/256` events with `GAP_OVERLOADED` slow-reader isolation) and tenant-isolated `MicroBatchCoalescer` (**`93.75%`** upstream batch collapse across `128` concurrent reads).
3. **Pre-Parse `ResponseCache` & Cedar-Isolated `OperationCache` Fast-Path (`WP-M17-04`, `ADR-052`, `RUN-106`..`108`):** Uncached `OperationCache` achieves **`3,883.9 ops/s`** (`1.33x` vs `2,928.2 ops/s` baseline), while pre-parse `ResponseCache` reaches **`8.8 us` p50 / `102,921.4 ops/s`** (**`35.15x`** vs uncached, **`58.5x`** vs M16 `1,758.0 ops/s`) with strict fail-closed Cedar isolation (`INV-04`, `INV-09`).
4. **Auto-Negotiated `GAPB` v1 Binary IPC/LAN Framing & `ThreadPerCore` `SO_REUSEPORT` (`WP-M17-02`, `WP-M17-05`, `ADR-053`, `OPS-057`..`061`, `FED-028`..`029`):** Adds 10-byte `"GAPB"` v1 `prost` framing (`GapWireFrame`, pipelining & `GapWireBatchRequest`) across `unix://`, `stdio://`, and `lan+pqc://` reaching **`47,147.3 ops/s`** (`20.1 us` p50, **`2.07x`** vs NDJSON, **`70.1x`** vs M16 UDS), plus `gap exec --framing auto|json|binary`, `serve_thread_per_core` `SO_REUSEPORT` (`23,544.5 ops/s` across 4 shards with `0` failures & `0.29 ms` drain; single-listener `53,867.6 ops/s`), and deterministic `--release` M17 verification in [`bench/results/m17/README.md`](bench/results/m17/README.md).

## What Is New in GAP `v1.3.0` (`M16`, `ADR-048`..`ADR-050`, `spec/17-local-lan-and-scale.md`)

1. **0–3 Hot-Toggle Transports, Local IPC & `embed-ipc` (`WP-M16-01`, `WP-M16-04`, `WP-M16-05`, `ADR-048`, `OPS-050`..`056`):** Adds `[transport_modes]` (`local_ipc`, `offline_lan`, `http_server`) and `TransportModeController` toggling `0`–`3` modes atomically with listener collision validation and uniform GAP-QL/Cedar semantics (`OPS-051`); validates 9 canonical `EndpointUri` schemes; stamps server-verified `TransportOrigin` provenance (`OPS-056`); hardens `0700/0600` UDS + `SO_PEERCRED`/`LOCAL_PEERCRED`, owner-only Windows named pipes, sandboxed idle-TTL `StdioPeerTransport`, and fixed-argv `SshPeerTransport` (`FED-020`..`022`); and adds `embed-ipc` (`OPS-055`) + atomic BLAKE3 `SnapshotCache` cold-start acceleration (`OPS-054`).
2. **Offline PQC LAN Mesh & RFC 10073 Hybrid SAS/QR TOFU Pairing (`WP-M16-03`, `ADR-049`, `FED-023`..`027`):** Authenticates `lan+pqc://` nodes with hybrid `ML-DSA-65 + Ed25519` identity keys over TLS 1.3 / QUIC `X25519MLKEM768` (`0` external internet/PKI deps); verifies canonical BLAKE3 SAS or signed `gap-pair://v1/...` QR tokens prior to TOFU pinning; defaults newly paired `lan+pqc://`/`ssh://`/`stdio://` peers to `T2` quarantine (`<gap:untrusted>`); enforces scoped LAN `EgressGuard` (`lan_allow_cidrs` + paired peer IP, keeping cloud IMDS blocked); and supports immediate revocation via `gap hub unpair`.
3. **Distributed 4-Trait Store Parity, Cluster Quotas & Cedar-Scoped `ResponseCache` (`WP-M16-02`, `ADR-050`, `RUN-092`..`099`):** Implements all 4 storage traits (`ContextStore`, CAS `TaskStore`, 3-state CAS `IdempotencyStore` with BLAKE3 request fingerprint + stuck-lease takeover, and monotonic BLAKE3 hash-chained `AuditLog`) in both socket-free `DistributedStore<T>` and `--features store-surreal`; adds `limits.cluster_quota.cluster_replicas` quota division; and adds opt-in Moka `ResponseCache` keyed by `(tenant, snapshot_gen, policy_version, principal_visibility_hash, operation_hash, canonical_variables_hash, transport_origin)` excluding errors, partial, and `T2`/tainted results with immediate `invalidate_branch` on mutations.
4. **Ergonomic Local Hub CLI (`WP-M16-06`, `OPS-053`):** Adds `gap {exec, ls, search, schema, decide, hub}` (`22` total subcommands) with deterministic `--json` output, auto-hibernating `~/.gap/run/hub.sock` lifecycle (`--idle-timeout`), single-shot `--no-daemon` over `SnapshotCache`, and secret redaction (`INV-15`).
5. **Declarative Local/IPC/SSH Peer Subgraphs (`[branches.peer]` / `[[federation.peers]]`, `FED-020`..`FED-022`):** One Supergraph `gap-server` can mount local subgraphs declaratively via `transport = "unix" | "stdio" | "ssh"` (alongside `"grpc"` and `"http"`) without child apps opening HTTP/TCP servers — defaulting to `T2` (`FED-025`) with zero bearer passthrough (`FED-027`), mandatory 64-hex `sha256` pinning for `stdio` (`SEC-062`), optional `idle_ttl_ms` (`1_000..=86_400_000`), and optional `ssh_identity_file` / `ssh_known_hosts_file`:

```toml
[[branches]]
id = "notes_app"
protocol = "peer"
trust = "T2"
[branches.peer]
transport = "unix"
endpoint = "unix:///run/user/1000/notes-app/gap.sock"

[[branches]]
id = "inventory_cli"
protocol = "peer"
trust = "T2"
[branches.peer]
transport = "stdio"
endpoint = "stdio:///opt/gap-subgraphs/inventory-peer"
args = ["--serve-stdio"]
sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
idle_ttl_ms = 300000

# Remote SSH peer (fixed argv, no shell): transport = "ssh", endpoint = "ssh://gap@host:22/path/bin",
# optional ssh_identity_file = "/etc/gap/keys/id_ed25519" & ssh_known_hosts_file = "/etc/gap/keys/known_hosts"
```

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
4. **Why `gap-s1` Has No OpenAI/Anthropic/Ollama Chat Adapters (`spec/01-architecture.md` §1):** GAP is intentionally **"not an LLM gateway or agent loop"** (`ARC-002`); `gap-s1` hosts only 0-output-token System-1 routing classifiers (`Laya`, `Jev` incl. `jev-1.16.0` LTSafe, `gemini-decision-1` & `gemini-decision-2`, `ADR-028`, `ADR-054`) over native `gap-net` HTTPS TLS with automatic `INV-17` deterministic fallback, leaving agent reasoning and API keys (`INV-15`) outside the execution core.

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

## Measured Highlights (`1.0-RC`, `M8`, `M9`, `M16`, `M17` & `M21`, `ADR-021`)

| Dimension | Measured Value | Evidence Artifact |
|---|---|---|
| M21 Aho-Corasick `Redactor` (`1,000` secrets, `16 KiB`) | **`8.19x`** speedup (**`108.65 MiB/s`**, `181.7 / 192.3 us` vs `1234.3 / 1273.7 us`, exact parity) | [`bench/results/m21/m21-results.json`](bench/results/m21/m21-results.json) |
| M21 Vector Quant & CSR-HNSW (`25k x 128d`, `R@10 1.0000`) | `sq8_int8`: **`28.13%`** f32 (`868.7 QPS`) · `binary_1bit`: **`3.13%`** f32 (`553.7 QPS`) · `hnsw_csr`: **`90.4 / 129.9 us`**, **`10,912.5 QPS`** | [`bench/results/m21/m21-results.json`](bench/results/m21/m21-results.json) |
| M21 Block-Max WAND BM25 (`50k` docs, `4,674` blocks) | **`58.11x`** speedup (**`224.7 / 569.5 us`** vs `12951.5 / 21872.8 us`, `0` mismatches) | [`bench/results/m21/m21-results.json`](bench/results/m21/m21-results.json) |
| M21 Cedar Eq-Class Bitsets (`50k` res, `32` classes) | 20-policy: **`61.51x`** (**`54.9 ns/res`**, `2744.2 us/round`, `0` mismatches) · 3-policy fixture: `13.25x` (`53.3 ns/res`) | [`bench/results/m21/m21-results.json`](bench/results/m21/m21-results.json) |
| M21 Bloom Semi-Join & `ColumnarSoaTable` (`20k` rows) | Bloom wire: **`-94.24%`** (`27,646 B` SBBF / `24,576 B` Fuse8, `0` FN, FPR `0.0080`) · SoA RAM: **`-70.49%`** (lossless) | [`bench/results/m21/m21-results.json`](bench/results/m21/m21-results.json) |
| M21 SQLite `IdempotencyStore` Shield & `SlotPoolRing` | **`100.00%`** fresh DB bypass (`163.0 ns` p50 vs `10812.0 ns`, `0` FN) · `SlotPoolRing`: **`4.8 M ops/s`** (`153.0 ns`, **`100.00%`** ptr stability) | [`bench/results/m21/m21-results.json`](bench/results/m21/m21-results.json) |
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
| M16 Transports & Hot-Toggle (`release`, `500` ops) | Stdio: **`2,894.8 ops/s`** (`319.9 us` p50) · In-Proc: **`690.7 ops/s`** (`1,345.2 us`) · UDS: **`672.6 ops/s`** (`1,385.9 us`) · HTTP/1.1: **`588.2 ops/s`** (`1,614.2 us`) · 3-toggle drain: **`2,516.2 ops/s`** (**`0/300`** torn, `1.871 ms` max) | [`bench/results/m16/m16_suites.json`](bench/results/m16/m16_suites.json) |
| M16 `SnapshotCache` & `ResponseCache` (`release`) | Warm `SnapshotCache`: **`3.5x`** (`16` ops) / **`1.5x`** (`64` ops) · `ResponseCache`: **`99.2%`** DB offload (`1,000 -> 8`), **`2.68x`** ops/s (`1,758.0` vs `655.2`), **`2.36x`** p95 | [`bench/results/m16/m16_suites.json`](bench/results/m16/m16_suites.json) |
| M16 `DistributedStore` CAS (`4` / `8` replicas) | Idempotency: **`90,534.2`** / **`77,838.9 ops/s`** · Task lease: **`79,549.3`** / **`58,058.0 ops/s`** · Audit chain: **`49,478.7`** / **`55,825.1 ops/s`** · Context: **`1,180.9`** / **`618.3 ops/s`** | [`bench/results/m16/m16_suites.json`](bench/results/m16/m16_suites.json) |
| Live cold start / RSS / TCP + HTTP/3 QUIC / `SIGKILL` | **`1,055 ms`** boot · **`9.32 MiB`** idle · **`1,064 req/s`** TCP (`11.54 ms` p95) · **`5,013 req/s`** HTTP/3 QUIC (`2.36 ms` p95, `0-RTT` off, `0` errs) · **`28.86 ms`** `kill -9` recover | [`bench/results/ga_local/report.json`](bench/results/ga_local/report.json) |

---

## Workspace Architecture (`40` Layered Crates, `40/40` `#![forbid(unsafe_code)]`, `ARC-001` / `ARC-002`)

| Layer | Crates | Role |
|---|---|---|
| **L0** | `gap-core` | Core domain types, `TenantScope`, owned pure-Rust AVL `OrdMap`, `EndpointUri`, `TransportModesConfig`, `ResponseCacheConfig`, `ClusterQuotaConfig`, `TextRedactor`, `Secret<T>`, unified 13-protocol config schema |
| **L1** | `gap-proto`, `gap-ql`, `gap-index`, `gap-store`, `gap-sec`, `gap-balance`, `gap-models` | Pure-Rust `protox`, `apollo-compiler` GAP-QL + pipeline + Relay/Fed/`@format` AST, BM25/HNSW + visibility bitsets, SQLite + 4-trait CAS `DistributedStore` (+ `store-surreal`), Cedar + scoped LAN `egress` + RFC 10073 SAS/QR TOFU pairing + `SEC-041` redactor + W3C VC v2.0 receipts, lock-free P2C/EWMA, pinned model manifests + universal 5-dialect embedding codecs |
| **L2** | `gap-net`, `gap-route`, `gap-plan`, `gap-ingest`, `gap-ngc-sdk` | Unified outbound HTTP/gRPC/TLS/SPIFFE stack (`ADR-033`), discovery router, deterministic planner + `PlanCache`, CISG/Fed v2/Prisma PSL/drift/proposals, `SlotRows` + `ForeachCollector` + `StdioRpcClient` NGC SDK (`ADR-035`) |
| **L3** | `gap-snapshot`, `gap-exec`, `gap-s1` | Wait-free `ArcSwap` snapshots + BLAKE3 `SnapshotCache` + `RollbackWatcher`, batched joins + Dataflow pipelines + live SSE subscriptions + path-scoped columnar codecs + `ResponseAccumulator`, optional S1 adapters (`Laya`, `Jev 1.16.0 LTSafe`, `gemini-decision-1`/`gemini-decision-2` over native `gap-net` HTTPS TLS) |
| **L4** | `gap-transport`, `gap-mcp`, `gap-a2a`, `gap-agui`, `gap-ngc-{openapi,grpc,graphql,sql,cli,code,vector,peer,ndc,olap,surreal}` | Dual-stack HTTP/2 + HTTP/3 QUIC transport, `embed-ipc` local UDS/npipe/stdio IPC, Cedar-scoped Moka `ResponseCache`, `cluster_replicas` rate divisor, three-axis MCP/A2A/AG-UI facades, and all **11 Native Graph Connectors** |
| **L5–L6 / Dev** | `gap-server`, `gap-cli`, `gap-conformance`, `gapbench`, `routebench`, `enrichment-bench`, `gap-testkit` | Gateway assembly + `TransportModeController` (`0`–`3` modes, `embed-minimal` / `embed-ipc`) + `NgcPeerService` + shared `Arc<Redactor>`, **`22`-subcommand `gap` CLI** (incl. `exec`, `ls`, `search`, `schema`, `decide`, `hub`, `receipt`), black-box conformance, benchmark harnesses, dev-only testkit |

---

## Quickstart & Local Verification

```bash
# 1. Run 5-minute walking skeleton (REST shop + MCP notes + GraphQL/MCP/AG-UI gateway)
./target/dist/gap config check examples/walking-skeleton/gap.toml
python3 examples/walking-skeleton/fixtures/rest_fixture.py --port 9101 &
python3 examples/walking-skeleton/fixtures/mcp_fixture.py --port 9102 &
./target/dist/gap serve --config examples/walking-skeleton/gap.toml

# 2. Optional zero-coupling Rust toolchain supergraph (`omni-rust` MCP + `rust-analyzer` LSP + AST + Docs)
./target/dist/gap config check examples/omni-rust-mount/gap.toml
./target/dist/gap policy check --schema policies/schema.cedarschema --policy examples/omni-rust-mount/policy.cedar
just omni-rust-audit   # optional read-only audit (excludes `.local/vendor/`)

# 2b. Reproducible `gap_wasm_grammar_v1` Starlark & Scheme/Racket WASM grammar pack
gap config check examples/wasm-grammar-pack/gap.toml

# 3. Export signing public key and verify a portable W3C VC v2.0 execution receipt offline (REC-010)
./target/dist/gap receipt pubkey export --config examples/walking-skeleton/gap.toml --out gateway.pub.pem
./target/dist/gap receipt verify receipt.json --pubkey gateway.pub.pem --anchor anchor-v2.json

# 3. Reproduce GAP-Bench (incl. M8 & M16 deterministic suites) & live GA local runtime drills
./bench/results/gapbench/reproduce.sh
cargo run --release -p gapbench --offline --locked -- --verify-results bench/results/m8
cargo run --release -p gapbench --offline --locked -- --verify-m16 bench/results/m16
python3 dist/verify-ga-local.py

# 4. Validate specs, workspace layering, egress hygiene, traceability, and paper bundle
python3 tools/wp.py validate && python3 tools/check_layers.py && python3 tools/check_egress.py && python3 tools/spec_trace.py --strict
./paper/build-arxiv-bundle.sh
```

---

## Documentation, Specification & Academic Paper

| Resource | Location |
|---|---|
| **Bilingual Documentation, Learn & Academy Hub (56 EN/VI Pages)** | [`web/README.md`](web/README.md) · [`web/index.html`](web/index.html) (EN) · [`web/getting-started/install-and-rust-sdk.html`](web/getting-started/install-and-rust-sdk.html) · [`web/learn/graphql-and-gap-basics.html`](web/learn/graphql-and-gap-basics.html) · [`web/academy/index.html`](web/academy/index.html) · [`web/vi/index.html`](web/vi/index.html) (VI) · [`web/llms.txt`](web/llms.txt) · `python3 web/build_site.py` · `python3 web/serve.py --port 8787` |
| **Agent Skill (`agentskills.io`)** | [`skills/gap-protocol/SKILL.md`](skills/gap-protocol/SKILL.md) · `python3 skills/gap-protocol/scripts/validate-gap-skill.py` |
| **Academic Paper (LaTeX / HTML / PDF / Markdown)** | [`paper/main.tex`](paper/main.tex) · [`paper/gap-paper.pdf`](paper/gap-paper.pdf) · [`paper/gap-paper.html`](paper/gap-paper.html) · [`docs/paper/GAP-PAPER.md`](docs/paper/GAP-PAPER.md) |
| **ASD-STE100 Aircraft Manual (Karpathy Style + Linter)** | [`docs/ste100/README.md`](docs/ste100/README.md) · `python3 dist/check-ste100.py` |
| **arXiv / Zenodo DOI Publication & Linux GA Playbook** | [`docs/paper/PUBLICATION-AND-GA-PLAYBOOK.md`](docs/paper/PUBLICATION-AND-GA-PLAYBOOK.md) · [`dist/set-author.py`](dist/set-author.py) |
| **Release & Hardening Gates (`1.0-RC`, `M8`–`M23`)** | [`docs/gates/M23.md`](docs/gates/M23.md) · [`docs/gates/M22.md`](docs/gates/M22.md) · [`docs/gates/M21.md`](docs/gates/M21.md) · [`docs/gates/M19.md`](docs/gates/M19.md) · [`docs/gates/M18.md`](docs/gates/M18.md) · [`docs/gates/M17.md`](docs/gates/M17.md) · [`docs/gates/M16.md`](docs/gates/M16.md) · [`docs/gates/M15.md`](docs/gates/M15.md) · [`docs/gates/M14.md`](docs/gates/M14.md) · [`docs/gates/M13.md`](docs/gates/M13.md) · [`docs/gates/M12.md`](docs/gates/M12.md) · [`docs/gates/M11.md`](docs/gates/M11.md) · [`docs/gates/M10.md`](docs/gates/M10.md) · [`docs/gates/M9.md`](docs/gates/M9.md) · [`docs/gates/M9-hardening.md`](docs/gates/M9-hardening.md) · [`docs/gates/M8.md`](docs/gates/M8.md) · [`docs/gates/M8-hardening.md`](docs/gates/M8-hardening.md) · [`docs/known-issues.md`](docs/known-issues.md) · [`docs/gates/RC.md`](docs/gates/RC.md) · [`docs/traceability.md`](docs/traceability.md) |
| **Reference Examples (`examples/`)** | [`walking-skeleton/`](examples/walking-skeleton/) · [`lsp-serena-mount/`](examples/lsp-serena-mount/) · [`film-pipeline/`](examples/film-pipeline/) · [`omni-rust-mount/`](examples/omni-rust-mount/) (zero-coupling `omni-rust` MCP + `rust-analyzer` + AST + docs) · [`wasm-grammar-pack/`](examples/wasm-grammar-pack/) (`starlark.wasm` + `scheme.wasm`) |
| **Install, SDK, Design System, Security & Migration Guides** | [`DESIGN.md`](DESIGN.md) · [`docs/guides/install-and-rust-sdk.md`](docs/guides/install-and-rust-sdk.md) · [`docs/guides/quickstart.md`](docs/guides/quickstart.md) · [`docs/guides/concepts.md`](docs/guides/concepts.md) · [`docs/guides/connector-authoring.md`](docs/guides/connector-authoring.md) · [`docs/guides/security-hardening.md`](docs/guides/security-hardening.md) · [`docs/guides/operations.md`](docs/guides/operations.md) · [`docs/guides/migration.md`](docs/guides/migration.md) |
| **Normative Specification (`00`–`23`), ADRs (`001`–`067`) & Design Review** | [`spec/`](spec/) · [`docs/01-DECISIONS.md`](docs/01-DECISIONS.md) · [`docs/00-REVIEW.md`](docs/00-REVIEW.md) |
| **Wire Contracts & Work Packages (`M0`–`M23`, `198/198`)** | [`proto/`](proto/) · [`work/work-packages.toml`](work/work-packages.toml) · [`work/status.toml`](work/status.toml) |

---

## How to Cite GAP

Standard software and paper citation metadata lives in [`CITATION.cff`](CITATION.cff) and [`.zenodo.json`](.zenodo.json). Author identity & repository URL are managed reproducibly across all citation, LaTeX, and notice files via:

```bash
python3 dist/set-author.py --check
```

`Copyright 2026 Duy Đức Nguyễn (Infinite Agent Labs)` · License: [Apache-2.0](LICENSE) · Provenance & Third-Party Notices: [`NOTICE`](NOTICE)
