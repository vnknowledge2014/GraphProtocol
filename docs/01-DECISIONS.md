# 01 — Architecture Decision Records (ADR)

Status legend: **Accepted** = binding for agents · **Default** = binding unless the human overrides (see `docs/00-REVIEW.md` §5) · **Gate** = decision is conditional on a measured gate.
Changing an Accepted ADR requires: new ADR that supersedes it + spec diff + conformance/test diff, in one change set (ADR-022).
Normative keywords (MUST, SHOULD, MAY) follow RFC 2119 / RFC 8174.

Index: 001 GraphQL profile · 002 toolchain/deps · 003 three planes · 004 open-jev · 005 System-1 backend · 006 capability groups · 007 RouteBench & adoption gate · 008 split-conformal · 009 snapshot lifecycle · 010 operation-level index · 011 telemetry/LB/breaker · 012 join verification · 013 trust tiers · 014 poisoning/sandbox/SSRF · 015 mutations · 016 tasks · 017 MCP/A2A facade · 018 tenant · 019 deferred scope · 020 ContextStore · 021 measured claims · 022 agent execution protocol · 023 error model · 024 naming/versioning · 025 scope/capacity/deferral clarifications · 026 HTTP/3 QUIC transport · 027 AG-UI v1.0 facade · 028 multi-provider System-1 decision models · 029 portable execution receipts · 030 vector NGC adapter · 031 GraphQL dataflow pipeline · 032 multi-node supergraph federation · 033 one outbound network stack · 034 bounded redaction · 035 foreach contract and response accumulator · 036 bounded adversarial hardening.

---

## ADR-001 — GAP-QL is a profile of GraphQL, not a new language
**Status:** Accepted
**Context:** The previous EBNF introduced keywords (`traverse {…}`, `federate {…}`) outside GraphQL, left 21 nonterminals undefined (review F-09), and would require a hand-written parser (Pest) for the full GraphQL grammar. LLMs are heavily trained on GraphQL; standard tooling (GraphiQL, codegen, linters, `apollo-compiler`) is valuable.
**Decision:**
1. Every GAP-QL request document MUST be a valid GraphQL executable document; every GAP schema MUST be valid GraphQL SDL (plus GAP directives). Parsing/validation uses `apollo-compiler` (pinned), never a bespoke grammar.
2. GAP built-ins live under a reserved namespace field `gap` on `Query` and `Mutation` (e.g. `{ gap { traverse(...) {…} } }`) plus `Subscription.gapTaskEvents`, so they can never collide with branch fields. Introspection is extended with `__search` and `__metaGraph` (reserved `__` names are legal for introspection extensions).
3. `traverse` → `gap.traverse(...)` typed field; `federate` → Task API (`gap.submitTask`, ADR-016); `resolve(intent)` → `gap.resolve` (ADR-003).
**Consequences:** Existing GraphQL clients work unmodified; custom syntax disappears; the grammar chapter of the spec shrinks to "delta from GraphQL" (`spec/02-gap-ql.md`). Cost: expressing traversal arguments as input objects is slightly more verbose than a bespoke DSL.
**Verification:** differential test vs `graphql-js` reference on a shared corpus (WP-M1-03); fuzz target `fuzz_gapql_parse`.

## ADR-002 — Toolchain and dependency policy
**Status:** Accepted
**Decision:** Rust edition 2024, `rust-toolchain.toml` pinned to `1.98.1`; `[workspace.dependencies]` as the only place versions appear; versions from `docs/evidence/crate-versions.md` (verified 2026-10-26). Pre-release crates (`ort`) are exact-pinned (`=`) and feature-gated. `tonic 0.14` + `axum 0.8` + `prost 0.14` form one coherent set; `cargo tree -d` MUST show a single `axum`, `hyper`, `prost`, `tower`. `cargo-deny` enforces licenses (allow: Apache-2.0, MIT, BSD-*, ISC, Unicode-3.0, Zlib, MPL-2.0; deny: GPL/AGPL; BSL only behind explicit feature `store-surreal`), advisories (RUSTSEC) and duplicate-version bans. `unsafe` is forbidden (`#![forbid(unsafe_code)]`) in every crate except `gap-s1` (mmap of safetensors), where each `unsafe` block carries a `// SAFETY:` justification and is listed in `docs/UNSAFE.md`.
**Consequences:** Build is reproducible (`Cargo.lock` committed). Dependency refresh is a scheduled WP, not ad hoc.

## ADR-003 — Three planes; System-1 is off the typed execution path
**Status:** Accepted
**Context:** The old pipeline ran System-1 on every request (review F-12). A typed GAP-QL operation is fully determined by the supergraph (as in Apollo's query planner); ML adds latency (≈100–140 ms CPU), non-determinism and puts authorization-adjacent decisions in a probabilistic model.
**Decision:** Three planes with strict contracts:
- **Execution plane (deterministic, no ML):** transport → gateway (authn, limits, persisted-operation lookup) → parse/validate → authorize → plan → execute → connectors. Same input + same snapshot + same policy ⇒ same plan.
- **Discovery plane (probabilistic, advisory):** `__metaGraph`, `__search`, `gap.resolve(intent)`. Output is *suggestions* (operation skeletons, ranked elements, or an explicit abstention). It NEVER executes, NEVER widens permissions, and results are filtered by the caller's visibility before ranking.
- **Control plane (async):** ingestion → verification → shadow snapshot → promotion (ADR-009, ADR-013).
Authorization is always evaluated by the deterministic policy engine (ADR-014) after planning; no model output participates in an allow/deny decision.
**Consequences:** Typed-path latency overhead is bounded by planner cost (target p99 ≤ 5 ms over branch time). System-1 failures degrade discovery only.
**Verification:** architecture test `no_ml_on_execution_path` (`tools/check_layers.py`: `gap-exec`, `gap-plan`, `gap-transport`, `gap-snapshot`, `gap-balance` MUST NOT reach `gap-s1`, `gap-route`, `gap-models` or ML runtime crates, transitively); determinism property test (WP-M3-02).

## ADR-004 — `open-jev` is out of the critical path
**Status:** Accepted
**Context:** `kyegomez/open-jev` is an "unofficial research implementation with random weights"; the `openjev` crate is a reservation (review F-02). A StateCache fusion would require training a model (RLCD, distilled labels).
**Decision:** No `open-jev` code or weights are dependencies. Borrowed *ideas that need no training*: (a) canonical JSON state serialization (keys sorted, stable path order) so identical states produce identical model inputs; (b) separating "encode state once" from "answer many questions" is realized at the *application* level via result caching keyed by `(state_hash, question_hash, model_id)`. A custom model trained with an RLCD-style objective is **Research Track R1** (WP-R1-*), started only if the ADR-007 gate fails on fine-tuned Laya, and never blocks a milestone.
**Verification:** `cargo deny` bans crate `openjev`; R1 has its own go/no-go memo.

## ADR-005 — System-1 backends and default checkpoint
**Status:** Default (D-002)
**Context:** `laya-multilingual` is near chance on typed decisions (0.342) and macro-ECE 0.387; `laya-typed-decisions` reaches 0.766 (EN); all ship uncalibrated; official guidance is to recalibrate per workload (review F-03, F-05). `laya-onnx` does not exist; `laya` (third-party) pins candle 0.9 (review F-07).
**Decision:**
1. Two trait levels. `gap-route` defines `trait RoutingModel` (rerank candidate groups + abstain; implementations `BaselineRouter` — hybrid retrieval score, always compiled — and the `S1Router` adapter that formats options per RTE-042) and the low-level `trait DecisionBackend` (choice over options → logits). `gap-s1` implements `DecisionBackend`: `LayaCandle` (owned code), `LayaOrt` (feature `s1-ort`, exact-pinned `ort`), `HttpSidecar` (speaks `/v1/systemone`; used for dev and as a *golden oracle* — compatible with `omni decide --endpoint`). Embeddings go through `gap_core::Embedder`, implemented in `gap-models`.
2. Default checkpoint: `laya-typed-decisions` (421M). `laya-multilingual` MUST NOT be a default. Vietnamese/other-language intents: the MCP facade tool description instructs the calling agent to pass `intent` in English; server-side translation is out of scope for 1.0. A multilingual fine-tune is an optional WP (WP-M5-09).
3. `LayaCandle` is validated against the PyTorch reference by golden tests (≥ 200 fixed (state, question, options) cases; max |Δlogit| ≤ 5e-2 for f16, ≤ 1e-3 for f32; identical argmax on ≥ 99.5%).
4. Model artifacts are not in the binary: `gap models pull` downloads by pinned URL + sha256 into the model cache; offline mode fails closed with a clear error; the manifest lives in `models/manifest.toml`.
5. Input hygiene (MUST): NFKC-normalize; strip control/bidi/zero-width characters; remove (replace by space) every tokenizer special token and marker (`[MASK] [CLS] [SEP] [PAD] [UNK] <mask> <s> </s> <pad> <unk>` and `<|…|>` patterns) from *all* strings (query, option text, state); truncate by tokens, never silently drop options; clamp temperatures to `[0.5, 5.0]`; gate on `answer_confidence = max(p)`, never on `act_probability`.
**Consequences:** 0.8–1.7 GB of weights are an operational artifact; memory budget documented in `spec/04-routing.md` §9.
**Verification:** golden tests, sanitizer property tests/fuzz, `gap-s1` cold-start test, license/provenance review WP (WP-M5-10: training-data provenance of Laya is *unstated* by the authors).

## ADR-006 — Capability groups: System-1 chooses among groups, the balancer chooses among replicas
**Status:** Accepted
**Context:** Replicas split probability mass (two equal replicas ≈ 0.5 each), which breaks `max(p)` abstention thresholds and biases load balancing (review F-13).
**Decision:** Every operation in the snapshot has a `capability_group_id`. A group is a set of operations that are semantically and contractually interchangeable (same input/output signature after normalization, declared by ingestion with `replica_of` evidence or by admin). Discovery ranks **groups**; execution picks a **replica within the group** (ADR-011). A group's text for retrieval/S1 is the union (deduped) of its members' descriptions. Divergent semantics MUST NOT share a group; unverified candidates live in separate groups (ambiguity surfaces as set size > 1, ADR-008).
**Verification:** property test "adding a healthy replica never lowers group confidence or triggers abstention" (WP-M5-03).

## ADR-007 — GAP-RouteBench, calibration pipeline, System-1 adoption gate
**Status:** Accepted (Gate)
**Context:** Vendor accuracy/ECE are from other workloads (review F-05). Top-1 ≈ 0.78 at 20 options is not an unguarded hard gate.
**Decision:** `bench/routebench/` defines a dataset and harness: (a) synthetic queries generated per operation from schema/docs (paraphrase, hard negatives from sibling operations, out-of-domain negatives labelled `insufficient_evidence`), (b) replay of real sessions with success labels once available, (c) fixed splits: train(fit temperature)/calibration(conformal)/test(report), no leakage by operation id. Metrics: top-1, top-3 recall, MRR, ECE (15 bins), Brier, selective accuracy @ coverage, abstention AUROC, conformal coverage and mean set size, per-bucket reliability diagrams.
**Adoption gate G-S1** (checked at M5, re-checked on every model/embedding change): S1 becomes the default reranker only if, on the held-out test split, versus `BaselineRouter`: (i) top-1 ≥ baseline + 3 points **or** selective accuracy at equal coverage ≥ baseline + 3 points, (ii) ECE ≤ 0.05 after calibration, (iii) empirical conformal coverage ≥ 1 − α − 0.02, (iv) discovery p95 within SLO (ADR-003/spec 04 §9). Otherwise S1 ships disabled (`routing.model = "baseline"`) and Track R1 / fine-tune WPs are triggered. The product MUST be fully functional with S1 disabled.
**Verification:** CI job `routebench-smoke` (small split, every PR touching `gap-route`/`gap-s1`/`gap-index`), nightly full run publishing `bench/results/`.

## ADR-008 — Abstention is split-conformal prediction
**Status:** Accepted
**Context:** "Conformal gate" in the old plan was a per-bucket threshold on `max(p)` (review F-15).
**Decision:** Use split conformal prediction with the LAC score `s = 1 − p_true` (APS optional): from the calibration split compute `q̂ = ⌈(n+1)(1−α)⌉/n` empirical quantile; prediction set `C(x) = {g : 1 − p_g ≤ q̂}` over capability groups ∪ {`insufficient_evidence`}. Outcomes: `|C|=1` and ≠ abstain → CONFIDENT; `|C|>1` → AMBIGUOUS (return ≤ 5 alternatives with disambiguating descriptions); `C = ∅` or `C = {insufficient_evidence}` → ABSTAINED. α defaults: 0.10 for read-only candidates, 0.05 if any candidate is `@sideEffect(level != NONE)`. Calibration is per bucket-family `(qtype, option_count_bucket)` with a minimum `n_cal = 500`; below that, fall back to the vendor-style bucket threshold map and flag `calibration="fallback"` in telemetry. Recalibration is a scheduled job that never blocks serving and is versioned (`calibration_id` stored in snapshot).
**Verification:** statistical test of coverage on held-out data (WP-M5-04); drift monitor `gap_s1_online_ece`.

## ADR-009 — Snapshot lifecycle, ArcSwap SLOs, reclamation, rollback, cache keys
**Status:** Accepted
**Context:** Measured: `load()` ≈ 15 ns; `store()` 0.16–23 µs (p99 59 µs @256 busy readers); dropping a 400 MB snapshot on the swapping thread took 28.9 ms (docs/evidence/arcswap-bench).
**Decision:**
1. Readers use `ArcSwap::load_full()` once per request and pin that `Arc<Snapshot>` for the whole request (and for a Task's lifetime if it needs schema stability).
2. Publish via a single `Publisher` actor: build → verify → prewarm → `store()`. The previous generation is handed to a **reclaimer thread** (drop off the swap path); `store()` caller blocking budget ≤ 1 ms.
3. SLOs: swap p99 ≤ 250 µs @256 busy readers (baseline 59 µs); zero failed/torn requests across 100 swaps with 1,000 concurrent requests; reader p99 regression ≤ 5% during swaps.
4. Ring of the last 5 generations kept via structural sharing (persistent `OrdMap` / `Arc` per branch) so memory growth is bounded (gate: ≤ +15% RSS vs 1 generation for a 1-branch change).
5. Auto-rollback: after promotion, a 60 s watch window compares **snapshot-attributable** errors (planning/validation errors, errors from branches whose `spec_hash` changed) with the previous generation's baseline; roll back once iff rate > max(2× baseline, baseline + 2 pp) with ≥ 200 samples; the bad generation is marked and cannot be re-promoted without `--force`. Unrelated infrastructure errors do not trigger rollback.
6. Plan-cache key = `(tenant_id, policy_version, snapshot.branch_set_hash, normalized_query_hash, variable_shape_hash)`. Prewarm replays top-100 plans; promotion is **blocked** if < 95% re-plan successfully unless `breaking_change_ack` is set.
7. Telemetry slots are keyed by stable `BranchUid` in a registry independent of snapshot generations; removing a branch tombstones its slot after a grace period.
**Verification:** `swap_stress` (WP-M4-08), `shuttle` model of publisher/reclaimer state machine, rollback attribution unit tests.

## ADR-010 — Operation-level hybrid index and progressive disclosure
**Status:** Accepted
**Context:** Branch-level 20-token synopses cannot represent large APIs; the embedding model was unspecified (review F-14).
**Decision:** The snapshot carries an `ElementIndex` over **operations, types, fields, nodes' schema docs** with: dense vectors (default `bge-small-en-v1.5`, 384-d, via candle; model id + sha256 pinned in the snapshot), BM25 over names/descriptions/examples, fused by reciprocal rank fusion (k = 60). Flat SIMD exact search for ≤ 20,000 vectors; HNSW (`usearch`) above. Disclosure levels: **L0** `__metaGraph` (branch list, ≤ 24-token synopsis each, node/edge category counts; target ≤ 500 tokens for ≤ 50 branches — *a design target verified by GAP-Bench*, not a claim), **L1** `__search` (top-k element hits + minimal SDL fragments), **L2** `__type(name)`, **L3** execute. Responses carry `tokensEstimate`. Query embeddings are cached (moka) by normalized text.
**Verification:** GAP-Bench (ADR-021); retrieval recall@10 ≥ 0.95 on RouteBench synthetic split.

## ADR-011 — Telemetry, load balancing, circuit breaker
**Status:** Accepted
**Decision:** Normative algorithm in `spec/04-routing.md` §6–8. Summary: per-branch `TelemetrySlot` (`CachePadded` atomics) with **time-decayed EWMA** latency (half-life 10 s) and error rate (half-life 30 s) updated by CAS loops; `InFlightGuard` (RAII) increments/decrements in-flight so cancellation/panic cannot leak; replica choice by **power-of-two-choices** over eligible members with cost `lat_ewma · (1 + inflight/cap)² / max(0.05, 1 − err_ewma)`; circuit breaker FSM Closed→Open→HalfOpen (30 s rolling window, min 20 requests, open at ≥ 50% failures or ≥ 80% slow-calls, exponential open time 5 s→60 s, 3 probes); retries only for idempotent reads, max 2, retry budget 10% of recent requests; hedging off by default. The old utility formula `U = P·(1−E) − λ…` is removed.
**Verification:** `shuttle` tests for counters; simulation test for herding (no oscillation > 20% share swing); chaos tests (WP-M3-07).

## ADR-012 — Cross-branch `@join` verification is data-driven
**Status:** Accepted
**Context:** A wrong join silently yields wrong data (review F-16); S1 was never validated for schema matching.
**Decision:** Join lifecycle `PROPOSED → VERIFIED → ACTIVE → DEPRECATED`. A candidate (from deterministic name/type heuristics, declared keys, or LLM proposal) becomes VERIFIED only if all hold: type-coercible; RHS key unique (declared PK/unique, or uniqueness ratio ≥ 0.999 on a ≥ 1,000-value sample); **containment** |LHS ∩ RHS| / |LHS| ≥ 0.95 estimated from tenant-salted blake3 bottom-k sketches computed *inside the connector boundary* (raw values never leave); null ratio ≤ 0.5; cardinality estimate consistent with declared `ManyToOne/OneToMany`; and (cross-trust-domain joins, or any join touching T2) human approval. Where a connector cannot supply samples, the join stays PROPOSED. The S1/semantic score is recorded as advisory metadata only. ACTIVE joins carry provenance (`@provenance`) and are re-verified on `spec_hash` change and on a schedule; drift moves them to DEPRECATED + alert. Canary: new joins first serve only `shadow` comparisons (planned and executed on sampled traffic, results diffed, not returned).
**Verification:** adversarial fixtures (same-type-different-entity keys must be rejected) in `tests/fixtures/joins/` (WP-M4-06).

## ADR-013 — Trust tiers; ingestion proposes, humans (or signed policy) activate
**Status:** Accepted
**Context:** Auto-discovery from `$PATH`/registries/MCP servers is a supply-chain and RCE risk (review F-17).
**Decision:** Tiers — **T0** first-party, manifest signed with an org Ed25519 key; **T1** admin-approved with pinned content hashes; **T2** discovered/untrusted. Rules: discovery workers MAY only *propose* (create `Proposal` records); activation requires an approval event unless the source is T0 and policy `auto_activate_t0 = true`. T2 branches are quarantined: read-only (all `@sideEffect` forced to `UNKNOWN`→denied), executed in a sandbox, invisible to agents unless policy `expose_t2 = true`, no cross-trust joins. Registry sources are an allow-list in config; the CLI extractor only runs binaries explicitly listed with absolute path + sha256 and never from `$PATH` search.
**Verification:** policy tests; E2E "malicious MCP server" scenario (WP-M6-10).

## ADR-014 — Description pinning, sandboxing, SSRF, injection posture
**Status:** Accepted
**Decision:** (1) Every tool/operation description and schema is content-hashed (`desc_hash`) and pinned at approval; any change ⇒ branch enters `DRIFT` (descriptions frozen at the pinned version for agents; new version queued for re-approval) — defeats rug pulls. (2) Text from branches is *data*: sanitized (ADR-005 §5), length-capped, scanned for instruction-like patterns and invisible characters before entering any LLM/S1 input; MCP-facade responses mark untrusted fields with provenance and (optionally) spotlight delimiters. (3) Egress: all outbound HTTP from connectors/ingestion goes through an SSRF guard (deny loopback/link-local/private/metadata IPs after DNS resolution, DNS pinning, redirect re-check, allow-list overrides). (4) Process connectors (CLI) and any code execution run in a sandbox (macOS `sandbox-exec` profile / Linux `bwrap`), no network by default, CPU/memory/time/output limits. (5) "Rule of Two" session policy: if a session combines untrusted content + sensitive data access + external state change, side-effecting calls require human approval. (6) Secrets via vault abstraction; never stored in snapshots, logs, traces; redaction layer on all outputs.
**Verification:** threat-model test matrix `spec/07-security.md` §10.

## ADR-015 — Mutations and side effects
**Status:** Accepted
**Decision:** `@sideEffect(level: NONE | REVERSIBLE | IRREVERSIBLE | UNKNOWN, idempotent: Boolean)` on every mutation field. Derivation is deterministic and conservative: OpenAPI `GET/HEAD/OPTIONS` ⇒ NONE only if the branch tier is T0/T1; other verbs ⇒ UNKNOWN until an admin classifies; MCP annotations (`readOnlyHint`, …) are untrusted hints (ignored for T2, advisory for T1); CLI ⇒ UNKNOWN. Policy default: UNKNOWN and IRREVERSIBLE require approval (`input-required` Task state, ADR-016); REVERSIBLE requires a declared `@compensate`. Every mutation carries `idempotency_key` (server-generated if absent), supports `dryRun: true` where the connector declares it, and is written to the audit chain. No cross-branch atomicity is promised; multi-branch writes use the optional saga mode with explicit compensations; partial failure is reported per branch.
**Verification:** `spec/06-runtime.md` §9 test list; WP-M6-04/05.

## ADR-016 — Task API compatible with A2A v1.0 semantics
**Status:** Accepted
**Decision:** `gap.submitTask / gap.task / gap.tasks / gap.cancelTask / gap.decideApproval` + `Subscription.gapTaskEvents`. States: `SUBMITTED, WORKING, INPUT_REQUIRED, AUTH_REQUIRED, COMPLETED, FAILED, CANCELED, REJECTED` (1:1 with A2A v1.0.1 `TASK_STATE_*` values `1..8`; A2A zero-value `TASK_STATE_UNSPECIFIED = 0` is rejected — verified in `third_party/specs/SPEC-NOTES.md` §a.2 and enforced in WP-M6-02). Tasks are durable (`gap-store`), have a lease/heartbeat, resume after process restart, carry `context_id`, a deadline budget that decreases along hops, cancellation that propagates to branches, and a `hop_count`/`trace` list to reject cycles when GAP nodes peer (a GAP node is an NGC/A2A branch of another node). `federate` modes are task `strategy`: `PARALLEL | SEQUENTIAL | DAG` (TOURNAMENT deferred).
**Verification:** crash-recovery test, cancellation propagation test, A2A TCK-style fixtures.

## ADR-017 — MCP and A2A facades first; "replace" is the long-term outcome
**Status:** Accepted (user goal preserved)
**Context:** Hosts speak MCP; zero day-1 adoption without a facade (review F-23). MCP `2026-07-28` is stateless (no `initialize`, no session id), A2A v1.0 stable.
**Decision:** M1 ships an **inbound MCP server** exposing five static meta-tools — `gap_search`, `gap_describe`, `gap_query` (read-only, so hosts may auto-approve it), `gap_mutate` (destructive hint, approval pipeline), `gap_task` — plus resources for L0, and an **inbound A2A v1.0 binding** (`/.well-known/agent-card.json`, `SendMessage → submitTask`). Outbound adapters turn MCP servers and A2A agents into branches. Native GAP transport adoption is measured (GAP-Bench) and is the criterion for "replacement"; nothing in the design requires hosts to change on day 1.
**Verification:** `spec/09-compat.md` conformance suite (MCP and A2A fixtures), E2E with a real MCP client (WP-M1-11).

## ADR-018 — Tenant dimension in every key from day one
**Status:** Accepted
**Decision:** `TenantId` is a mandatory field in `RequestContext`, plan-cache key, telemetry slot key, task/audit/store rows, policy evaluation and metrics labels (bounded cardinality). Single-tenant deployments use a constant tenant. Cross-tenant access is impossible by construction (store APIs require a `TenantScope` token).
**Verification:** cross-tenant property tests (WP-M6-07).

## ADR-019 — Deferred scope (explicit non-goals for 1.0)
**Status:** Accepted (partially superseded by `ADR-026` for QUIC/HTTP/3 transport)
**Decision:** Not in 1.0: ~~QUIC transport~~ (promoted to `1.0-RC` by `ADR-026` / `OPS-005`), Rhai/coprocessor plugin tiers (a compile-time `Plugin` trait with `tower::Layer` hooks is allowed), TOURNAMENT federation mode, field-level `@rateLimit` (global/per-subject limits via `tower`/`governor` are in), multi-region replication, training a custom System-1 (Track R1), SDK codegen beyond thin TS/Python clients. Each has a tracking entry in `docs/02-PLAN.md` §8.

## ADR-020 — `ContextStore` trait; SQLite default; SurrealDB optional
**Status:** Default (D-003)
**Decision:** `gap-store` defines `ContextStore` (nodes, typed edges, temporal validity, provenance, scoped memory, traversal) plus `TaskStore`, `AuditLog`, `IdempotencyStore`. Default implementation: embedded SQLite via `rusqlite` (WAL, FTS5, recursive CTE traversal, bounded depth). `store-surreal` feature implements the same trait on SurrealDB 3.x (BSL: gated and documented). Conformance tests for the trait run against every backend. Scopes: `Private | Task | Group | Global | Ephemeral`; temporal edges use `valid_from/valid_to` and `SUPERSEDES`.

## ADR-021 — No unmeasured claims in normative documents
**Status:** Accepted
**Decision:** The spec states *targets* and *gates*, never marketing figures. The "45,000 → 500 tokens / 90× / $ saved" statements are removed (review F-06). `bench/gapbench/` measures, for N ∈ {10, 50, 200, 1000} tools and 3 task suites: prompt tokens consumed before the first useful call, tokens per successful task, task success rate, number of round-trips, latency, with and without provider prompt caching, GAP-via-MCP-facade vs. direct MCP baseline. Results are published in `bench/results/` with raw data and commit hash.

## ADR-022 — Agent execution protocol and isolation
**Status:** Accepted
**Context:** `write_scopes` is not an omni DAG field (review F-10); user rules require bite-sized, spec-driven work.
**Decision:** The unit of work is a **Work Package** (`work/work-packages.toml`): id, milestone, dependencies, `owns` (path globs), deliverables, acceptance tests, commands, size. One WP = one branch/worktree (GitButler virtual branch per the user's rules), Conventional Commits, merge only when acceptance commands pass. `tools/wp.py validate` checks: DAG acyclic, ids unique, `owns` globs of *concurrently runnable* WPs are disjoint, every WP has ≥ 1 executable acceptance command. `tools/check_layers.py` enforces crate layering. Agents expand a WP into 2–5-minute steps (exact paths, code, commands) *before* coding (`docs/AGENT-GUIDE.md` §4). Spec changes go through ADR + spec + test in one change set. Stop-and-ask conditions are enumerated in the guide.

## ADR-023 — Error model and HTTP mapping
**Status:** Accepted
**Decision:** Execution-phase failures (where a `data` entry is produced) return HTTP 200 with GraphQL `errors[]` (GraphQL-over-HTTP `application/graphql-response+json`); pre-execution GraphQL request errors (no `data` entry, GraphQL September 2025 §7) return HTTP `400` (JSON or GraphQL parse errors) or `422` (GraphQL validation, variable coercion or operation resolution errors) with `application/graphql-response+json`, and transport/auth failures without a GraphQL body use `4xx`/`5xx` without that media type. Outbound `gap-ngc-graphql` accepts any `2xx` as a response carrying `data` (the draft recommends `200` for success and `294` for partial success) and parses `application/graphql-response+json` bodies whatever the status. Every error has `extensions.code` (stable string enum in `spec/02-gap-ql.md` §10), `extensions.retry {retryable, afterMs}`, optional `extensions.suggestion` (self-repair hint for LLMs, e.g. `didYouMean`, alternative fields) and `extensions.path`. `GAP_INSUFFICIENT_EVIDENCE` is a normal 200-level discovery outcome, not a 5xx. Numeric codes (402/504) are removed.

## ADR-024 — Naming and versioning
**Status:** Default (D-001)
**Decision:** Working name **GAP**; spec version `0.1.0-draft`, wire string `gap/0.1` (the old "v2" was a plan iteration, not a wire version). SemVer for spec and crates; breaking wire changes only on minor bumps before 1.0 with a migration note; after 1.0, N-1 compatibility window. Snapshot on-disk/format version `snapshot_format_version: u32` with an explicit migration trait. Binary `gap`; crates `gap-*` (never `gap-protocol`, `gap`).

## ADR-025 — Scope, capacity-hint and deferral clarifications
**Status:** Default (D-007, D-008)
**Context:** The context-bridge review of the original design session (`work/context/session-bridge.md` §E) confirmed six real gaps between ADR-019/ADR-020 and the spec; a seventh finding (`@defer/@stream`) was rejected because RUN-062 already covers it. This ADR supplements ADR-019 and ADR-020; it changes none of their decisions.
**Decision:**
1. *Context scopes (D-007).* All five scopes of ADR-020 exist in `ContextStore` with the visibility and lifecycle rules ING-065/ING-066. GAP-QL exposes `GapNode.scope` (read-only) and a `TraverseInput.scopes` filter that can only narrow visibility (GQL-043). There is no built-in `remember` mutation in 1.0: scoped writes use the store API and connector `Mutate` (ADR-015).
2. *Capacity weight.* No change to `ngc.proto`. `HealthResponse.details["capacity_weight"]` is the canonical per-connector capacity signal (NGC-072); in-process adapters derive it from rate-limit headers (CMP-033), out-of-process connectors report it themselves.
3. *`WEIGHTED` traversal.* Edge cost, tie-break and the unsupported-branch error are fixed by ING-067.
4. *Deferred past 1.0 (D-008), supplementing ADR-019:* interval/history temporal walks (`@between`, `[from, to]` over superseded nodes) — only `asOf` ships; multi-pass System-1 tournament — RTE-030's single-pass shortlist is the 1.0 behaviour and review item K-7 records Laya's technique, not a requirement; listener-socket handoff for single-node binary upgrades — zero-downtime upgrades use the active/standby topology of OPS-003. Tracking entries are in `docs/02-PLAN.md` §8.
**Consequences:** WP-M2-01 and WP-M2-03 implement scopes and `WEIGHTED` without guessing; the `ngc.proto` golden of WP-M0-06 is unaffected; conformance tests for ING-065 (visibility is indistinguishable from absence) and ING-067 (determinism) are required in the `ContextStore` trait suite.

## ADR-026 — Dual-stack HTTP/3 (QUIC, RFC 9114) gateway transport
**Status:** Accepted (supersedes QUIC deferral in `ADR-019`; memo: `docs/decisions/2026-11-16-http3-quic-transport.md`)
**Context:** Edge, WAN, and mobile agent hosts benefit from HTTP/3 over QUIC (`RFC 9114`) multiplexed transport and `Alt-Svc` upgrade discovery, while GAP's L4 transport boundary (`ARC-001`) isolates wire framing completely from `gap-ql`, `gap-exec`, `gap-snapshot`, and `gap-authz`.
**Decision:**
1. `gap-transport` and `gap-server` support optional dual-stack HTTP/3 over QUIC UDP via `quinn` (`0.11.12`), `h3` (`0.0.8`), and `h3-quinn` (`0.0.10`) backed by `rustls` (`0.23.46`, `ring` crypto provider, TLS 1.3 ALPN `h3`) alongside TCP HTTP/1.1 + HTTP/2.
2. Configured via `[server].http3_listen` (`Option<String>`, `GAP_SERVER__HTTP3_LISTEN`) and `[server].tls_self_signed_dev` (`bool`, forbidden in `profile = "prod"`).
3. Security invariants (`OPS-005`): TLS 1.3 `0-RTT` early data MUST remain disabled (`max_early_data_size = 0`) to block mutation/tool replay; `profile = "prod"` MUST fail closed at startup if `http3_listen` lacks explicit `tls_cert_secret` and `tls_key_secret`; active connections and request body sizes enforce the exact same caps as TCP; TCP responses advertise `Alt-Svc: h3=":<port>"; ma=86400`.
4. `deny.toml` keeps `axum`, `hyper`, `prost`, and `tower` strictly single-version (`ADR-002`); `#![forbid(unsafe_code)]` holds across `gap-core`, `gap-transport`, and `gap-server`.
**Consequences:** Zero changes to L0–L3 semantics; HTTP/3 traffic executes the exact same wait-free snapshot, Cedar policy, and `BatchQuery` pipeline; measured HTTP/2 vs HTTP/3 mixed-load latency is recorded in `bench/results/ga_local/report.json`.
**Verification:** `crates/gap-transport/tests/http3.rs` (`OPS-005`, `OPS-002`, `RUN-090`), `crates/gap-server` dual-stack integration test, `cargo deny check`, `python3 tools/check_layers.py`, and `python3 dist/verify-ga-local.py`.

## ADR-027 — Inbound AG-UI v1.0 (`ag-ui-protocol/ag-ui`) Event-Stream & Interrupt Facade
**Status:** Accepted (`WP-M7-13`; memo: `docs/decisions/2026-11-17-agui-and-decision-models.md`)
**Context:** MCP `2026-07-28` handles vertical agent-to-tool calls and A2A `v1.0` handles horizontal agent-to-agent tasks, leaving agent-to-frontend real-time event streaming and interactive interrupts (`ag-ui-protocol/ag-ui` v1.0) unstandardized behind GAP.
**Decision:**
1. Add `adapters/gap-agui` (`Layer L4`) implementing `gap_core::traits::HttpModule` mounted by `gap-server` at `/ag-ui` (available on HTTP/1.1, HTTP/2, and HTTP/3 QUIC with zero transport edits).
2. `POST /ag-ui` parses `RunAgentInput` (`threadId`, `runId`, optional `parentRunId`, `state`, `messages`, `tools`, `context`, `forwardedProps`, `resume[]`) and streams `200 text/event-stream` `EventType` frames (`RUN_STARTED`, `STEP_STARTED`, `TOOL_CALL_*`, `STATE_SNAPSHOT`/`STATE_DELTA`, `TEXT_MESSAGE_*`, `STEP_FINISHED`, `RUN_FINISHED`, `RUN_ERROR`) per `CMP-025`–`CMP-028`. `GET /ag-ui/capabilities` publishes supported AG-UI `1.0` capabilities.
3. Mutations requiring human approval (`INPUT_REQUIRED`) terminate cleanly via `RUN_FINISHED { outcome: { type: "interrupt", interrupts: [...] } }` and resume via `RunAgentInput.resume[]`. `T2` outputs remain wrapped in `<gap:untrusted>`, `INV-01` pins one `Arc<Snapshot>`, `INV-04` runs Cedar deterministically, and `ARC-002` keeps ML off execution.
**Verification:** `adapters/gap-agui/tests/agui_wire.rs` (`CMP-025`..`CMP-028`), `crates/gap-server/tests/http3_dual_stack.rs`, and `conformance/agui/01_lifecycle_and_interrupt.json`.

## ADR-028 — Multi-Provider System-1 Decision Models (`Laya`, `Jev`, `Gemini Decision 1`)
**Status:** Accepted (extends `ADR-005`; memo: `docs/decisions/2026-11-17-agui-and-decision-models.md`)
**Context:** Fast non-generative System-1 models (`Laya` / `@receptron/laya`, TypeSafe `Jev`, and Google `Gemini Decision 1`) evaluate shared unstructured state against typed `choice`, `score`, and `noul` questions in one forward pass with zero output tokens.
**Decision:**
1. Extend `gap-s1` (`Layer L3`) with multi-provider adapters implementing `gap_route::s1_adapter::DecisionBackend` plus multi-head `DecisionQuestion`/`DecisionAnswer` codecs (`RTE-047`..`RTE-049`):
   - `ReceptronLayaBackend` (`@receptron/laya` `systemOne` JSON schema & `$LAYA_CACHE`/`~/.cache/receptron-laya` local bundle locator).
   - `JevBackend` (TypeSafe `POST /v1/systemone` with `model: "jev-latest"` and `SecretString` bearer header).
   - `GeminiDecisionBackend` (Google `POST /v1beta/decisions` with `model: "gemini-decision-1"`, 1,000-question batch cap, zero output tokens, and `SecretString` `x-goog-api-key` header).
2. Convert returned calibrated probabilities into raw log-odds (`prob_to_logit`) so `gap-route` retains ownership of temperature scaling and split-conformal abstention (`RTE-041`).
3. Enforce `EgressGuardHook` SSRF blocking, `SecretString` redaction (`INV-15`), `profile = "prod"` fail-closed secret validation, and `RTE-044` timeout preemption back to `BaselineRouter` (`INV-17`).
**Verification:** `crates/gap-s1/tests/decision_providers.rs`, `crates/gap-server/src/wiring_s1.rs` (`RTE-047`..`RTE-049`, `INV-15`, `INV-17`), and `crates/gap-core/src/config.rs` (`docs/config.schema.json`).

## ADR-029 — Portable Execution Receipts (W3C VC v2.0 `eddsa-jcs-2022` and `AuditAnchor` v2)
**Status:** Accepted (`WP-M8-01`; normative spec: `spec/10-receipts.md`; memo: `docs/decisions/2026-11-21-m8-execution-receipts.md`)
**Context:** GAP `1.0` cryptographic guarantees (snapshot pinning, Cedar policy versioning, `ApprovalProof`, and BLAKE3 `AuditLog` hash chains) remained internal to the gateway, forcing third-party auditors or counterparties to query `AuditLog` directly and risking cross-tenant or metadata exposure (`INV-09`, `INV-15`).
**Decision:**
1. Emit opt-in portable Execution Receipts (`extensions.gap.features: ["executionReceipt"]`) serialized as W3C Verifiable Credentials v2.0 JSON-LD (`["VerifiableCredential", "GapExecutionReceipt"]`) signed strictly via Data Integrity `eddsa-jcs-2022` (`SHA-256(JCS(proofOptions)) || SHA-256(JCS(unsecuredDocument))`, zero custom prefix) over 64-hex BLAKE3 digests and canonical base-10 string `u64` fields (`REC-001`..`REC-003`).
2. Add additive `AuditAnchor` v2 checkpoints (`"gap.audit.anchor.v2:" + JCS`) committing `epoch_merkle_root_hex`, `epoch_start_seq`, `head_seq`, and salted `chain_commitment` (`pseudonymous_chain_id = true` omits plaintext `chain_id`) with `O(log W)` BLAKE3 Merkle inclusion proofs (`REC-004`, `REC-008`).
3. Enforce zero secrets, zero `@pii`, and strict `SEC-023` suppression of Cedar `determining_policies` in receipts (`REC-005`), non-blocking read sequencing (`BATCHED_ASYNC` `PendingReceipt` default or isolated MPSC `sync_read_receipts` without sharing `SqliteAuditLog`'s mutex, `REC-007`), and offline CLI verification via `gap receipt verify` / `gap receipt pubkey export` (`REC-010`).
**Consequences:** Offline third-party verifiers validate execution provenance with only the gateway Ed25519 public key and zero `AuditLog` access; non-receipt traffic incurs zero hot-path overhead (`INV-02`).
**Verification:** `gap-sec` VC/Merkle unit tests, `tests/security/receipts/` (`REC-001`..`REC-010`), `gap receipt verify` CLI tests, and `INV-02` / `INV-09` / `SEC-023` property tests.

## ADR-030 — Typed Vector Store NGC Adapter (`adapters/gap-ngc-vector`)
**Status:** Accepted (`WP-M8-01`; normative spec: `spec/11-vector.md`; memo: `docs/decisions/2026-11-21-m8-ngc-vector.md`)
**Context:** `crates/gap-index` (`ADR-010`) is strictly an internal discovery-plane index for schema elements, leaving external application vector stores (Qdrant, PostgreSQL `pgvector`, Chroma) wrapped behind ad-hoc REST/SQL views without typed vector SDL, `foreach` batching, or mandatory Cedar pre-filtering before ANN ranking (`INV-05`, `TM-21`).
**Decision:**
1. Add `adapters/gap-ngc-vector` (`Layer L4`, `#![forbid(unsafe_code)]`, zero ML dependencies per `ARC-002`) implementing `gap_ngc_sdk::Connector` over pluggable `VectorBackend` drivers (`QdrantBackend`, `PgVectorBackend`, `ChromaBackend`) while keeping `Protocol::CUSTOM` (`"vector_backend"`) on `gap/0.1` (`VEC-001`..`VEC-004`).
2. Validate finite `f32` elements after narrowing (`(v as f32).is_finite()`), exact vector dimensions, `topK` bounds, and uniform `PermissionDenied` (`GAP_FORBIDDEN`) suppression for unknown/unauthorized spaces (`VEC-005`). Keep execution-plane embedding ML-free (`searchVectors` takes `[Float!]!`; optional `searchByText` delegates only to upstream backend inference with `Provenance.embeddingOwner`, `VEC-006`).
3. Enforce `EmbeddingSpace in [Branch]` Cedar evaluation before planning (`AuthzLayer`) and mandatory structural `tenant_id` + Cedar predicate pushdown into the backend query *before* ANN `topK` scoring (`VEC-008`, `VEC-009`), `QueryRequest.foreach` batching (`VEC-007`), `EgressGuard` + `Vault` (`VEC-010`), `<gap:untrusted>` provenance (`VEC-011`), and `<= 300`-char error clamping (`VEC-012`).
**Consequences:** Zero-ML hot path (`INV-03`) and pre-filter security (`INV-05`) hold across all three vector store backends without altering `ngc.proto` `gap/0.1` wire compatibility.
**Verification:** `adapters/gap-ngc-vector` backend/pre-filter/oracle tests (`VEC-001`..`VEC-012`), `gap-conformance`, `python3 tools/check_layers.py`, and `cargo deny check`.

## ADR-031 — GraphQL-Native Static Dataflow Pipelines (`GapQuery.pipeline`, `GapMutation.runPipeline`, `TaskStepInput.bindings`)
**Status:** Accepted (`WP-M8-01`; normative spec: `spec/12-pipeline.md`; memo: `docs/decisions/2026-11-21-m8-graphql-dataflow-pipeline.md`)
**Context:** Single-node `@join` (`ADR-012`) handles static schema-time relations and Thin Tasks (`ADR-016`, `ADR-019`) execute independent steps, forcing multi-hop composition (`searchVectors` -> `orders_byTicket`) to pay extra LLM round-trips while `ADR-001` and `ADR-019` forbid bespoke DSL syntax or embedded scripting (`Rhai`/JS/loops).
**Decision:**
1. Extend `spec/02-gap-ql.md` §3 (`crates/gap-ql/schema/builtin.graphql`) with `GapQuery.pipeline(input: PipelineInput!)`, `GapMutation.runPipeline(input: MutatingPipelineInput!)`, `SubmitTaskInput.saga`, and `TaskStepInput.{operation, persistedOperationId, bindings}` in valid GraphQL `September 2025 Edition` (`FLOW-001`).
2. Enforce the `ADR-019` Thin-Tasks boundary via static acyclic DAG validation, inline AST literal structural fields (no `$var` parameterization of steps/bindings), zero scripting/loops/nesting/ML, multiplicative `GQL-041` cost ceilings, and variable-independent `PipelinePlan` caching under `ADR-009` §6 (`FLOW-002`..`FLOW-005`).
3. Execute `FOREACH_ITEM` bindings via deduplicated, chunked `QueryRequest.foreach` (`allow_per_key_fallback = false` default, `FLOW-006`), evaluate per-step Cedar authz before step 1 (`FLOW-007`), propagate static Rule-of-Two taint (`taintedDataflow: Bool`, monotonic `SessionRiskTracker` immune to `contextId` rotation, `FLOW-008`), preserve `PARTIAL` errors, `< 50 ms` cancellation, `saga: true` reverse compensation, and `REC-009` receipt composition (`FLOW-009`..`FLOW-012`).
**Consequences:** Multi-hop deterministic compositions run in a single round-trip with full static cost/authz/taint guarantees and zero workflow-engine bloat.
**Verification:** `gap-ql` AST/SDL tests, `gap-plan` determinism & `GQL-041` cost tests, `gap-exec` `FOREACH_ITEM`/taint/saga/cancel tests (`FLOW-001`..`FLOW-012`), and `GAP-Bench` multi-hop suite.

## ADR-032 — Multi-Node Supergraph Schema Federation via `NGC-042` (`adapters/gap-ngc-peer` & `NgcPeerService`)
**Status:** Accepted (`WP-M8-01`; normative spec: `spec/13-federation.md`; memo: `docs/decisions/2026-11-21-m8-supergraph-federation.md`)
**Context:** GAP `1.0` specified the `NGC-042` peer hook (`spec/09-compat.md` §4) without an outbound peer connector or inbound `NgcPeerService`, whereas `gap-a2a` handles only coarse `TASK` delegation and Apollo subgraph stitching loses GAP-native `Sketch`, `ApprovalProof`, `SideEffectHint`, and `INV-20` loop guards.
**Decision:**
1. Implement deterministic, zero-ML (`ARC-002`) hierarchical supergraph federation over `gap.ngc.v1.Connector` via outbound `adapters/gap-ngc-peer` (`Layer L4`, `#![forbid(unsafe_code)]`) and opt-in inbound `NgcPeerService` (`L3`/`L5`, default disabled), strictly separated from `TOURNAMENT` S1 voting (`FED-001`, `FED-002`).
2. Prefix composed peer schemas deterministically as `<peer_id>_<peer_branch>_*` through `ING` `G1..G9` gates (`FED-003`), index transitive operations into the aggregator's `ElementIndex` (`FED-004`), default new peers to `T2` with independent `ArcSwap` snapshots and local `desc_hash` drift verification (`FED-005`), and verify cross-node `@join`s with tenant-salted `Sketch` proofs + human approval (`FED-006`) executed via batched `QueryRequest.foreach` (`FED-007`).
3. Enforce mTLS SPIFFE + RFC 8693 Token Exchange (zero client bearer passthrough) + dual Cedar `Permit(Aggregator) ∧ Permit(Peer)` (`FED-008`), mandatory `INV-20` `trace_path` cycle and `max_hops` guards (`FED-009`), federated `MutateRequest`/Rule-of-Two gating (`FED-010`), composable `GapPeerReceipt`s (`FED-011`), and optional `gap.peer.subgraph_query` coalescing (`FED-012`).
**Consequences:** Multiple GAP nodes compose into a typed multi-domain supergraph with bounded discovery tokens, zero N+1 joins, and independent node sovereignty.
**Verification:** `adapters/gap-ngc-peer`, `gap-ngc-sdk`, `gap-ingest`, and `gap-snapshot` tests (`FED-001`..`FED-012`), dual-node conformance (`NGC-091`), `INV-20` loop matrix, and `tools/check_layers.py`.

## ADR-033 — One outbound network stack (`gap-net`) and one egress guard
**Status:** Accepted (2026-12-03; human-approved licence gate for `tokio-rustls` and `x509-parser`; `WP-M8-16`, `WP-M8-20`, `WP-M8-21`)
**Context:** M8 accumulated four hand-written chunked decoders, two hand-written rustls stream wrappers, a hand-written DER/SAN parser on the SPIFFE path, two diverging SSRF guards (`gap-sec` and a byte-for-byte copy in `gap-s1`) and three outbound clients with no guard at all (`gap-store` Surreal, `gap-ngc-graphql`, `gap-ngc-grpc`). M7 Phase 2 Iterations 37–38 patched these one call site at a time and every patch exposed a sibling site.
**Decision:**
1. `gap_sec::egress` is the only SSRF/egress guard (`SEC-075`, `SEC-076`). Blocked ranges are data tables (IANA IPv4/IPv6 special-purpose registries plus embedded-IPv4 forms: IPv4-mapped/-compatible, SIIT, NAT64 `64:ff9b::/96` and `64:ff9b:1::/48`, 6to4, Teredo, ISATAP). Every other guard implementation is deleted; `gap-s1` (L3) depends on `gap-sec` (L1) directly as `ARC-001` allows.
2. New crate `crates/gap-net` (Layer L2, `#![forbid(unsafe_code)]`, no ML dependencies) owns every outbound HTTP and gRPC connection: guard → resolve once → connect to the pinned address → TLS with `tokio-rustls` (`ring` provider, `default-features = false`) → `hyper` HTTP/1.1 or HTTP/2 client. Response bodies are capped with `http_body_util::Limited`; SPIFFE ID pinning is enforced during the handshake by a `ServerCertVerifier` that delegates to `WebPkiServerVerifier` and then requires an exact URI-SAN match parsed with `x509-parser`. Hand-written HTTP/1.1 framing, TLS stream wrappers and DER parsing are deleted.
3. L1 crates that need outbound I/O (`gap-store`) receive a transport trait defined in `gap-core`; `gap-server` injects the `gap-net` implementation (`ARC-007`).
4. `deny.toml` bans `aws-lc-rs`/`aws-lc-sys` and `webpki-roots`; new TLS dependencies are declared with `default-features = false`.
5. `tools/check_egress.py` (CI gate) fails on raw socket, DNS or HTTP-client construction (`TcpStream::connect`, `to_socket_addrs`, `lookup_host`, `reqwest::Client::builder`, `Endpoint::from_shared`, `connect_lazy`) outside an allow-list (`gap-net`, `gap-sec` egress, test, bench and conformance harnesses).
**Consequences:** SSRF and TLS behaviour is auditable in one place and about 3.8k lines are deleted. `hyper` error messages differ from the hand-written parsers, so tests that asserted those exact messages are rewritten. Blocking callers (RFC 8693 STS, System-1 sidecar) move to async or use a bounded blocking bridge.
**Verification:** `SEC-075`/`SEC-076` vector tables, `gap-net` loopback TLS/mTLS/SPIFFE tests, `cargo deny check`, `tools/check_egress.py`, `tools/check_layers.py`.

## ADR-034 — Redaction bounded to SEC-041; receipts verify by fixed point
**Status:** Accepted (2026-12-03; human-approved security change; supersedes the M7 Phase 2 Iteration 36 free-text heuristics; `WP-M8-15`)
**Context:** Iteration 36 grew `crates/gap-sec/src/vault/redactor.rs` from 423 to 3,427 lines, and `audit/receipt.rs` imported about 25 redactor internals to run a second, mirrored parser. Reviewers kept constructing synthetic header variants (non-breaking spaces, tight colons, pipe chains, `param=val` chains) that `SEC-041` never required, so the target was unbounded and every sign/verify mismatch became a new finding.
**Decision:**
1. Secrets are protected by type (`Secret<T>` formats as `***`) and by value: every secret loaded through the vault is registered and scrubbed by exact value in every sink. This is the `INV-15` guarantee.
2. Free-text pattern rules are a finite, documented set: PEM private-key blocks; whole `Authorization`/`Proxy-Authorization` header values; standalone `Bearer <token68>`; JWS/JWE; known token prefixes; URL userinfo; values of sensitive keys in `k=v`, `k: v`, JSON `"k":"v"`, query strings and `Cookie`/`Set-Cookie`. Text outside this set is not a `SEC-041` violation unless it contains a registered secret.
3. The redactor is idempotent, linear-time and fails toward over-redaction.
4. Receipt verification (`REC-005`) rejects a field if and only if `redact_text(field) != field`: signing and verification use one scrubber, so they cannot disagree.
5. Every sink named in `SEC-041` (logs, traces, errors, metrics, enricher inputs) is wired through the redactor in production code, proven by the canary test.
**Consequences:** The redactor shrinks to roughly 650 lines and about 11k lines of tests for synthetic variants are removed; sign/verify parity holds by construction.
**Verification:** `tests/security/secrets/secret_canary.rs`, `gap-sec` vault and audit tests, `REC-005` receipt tests.

## ADR-035 — One foreach contract and one response accumulator
**Status:** Accepted (2026-12-03; `WP-M8-17`, `WP-M8-18`, `WP-M8-19`)
**Context:** Connectors carried five hand-written `NGC-027` byte-cap streams and three `AtomicBool` truncation side channels, consumers did not enforce `NGC-020` index closure (an untrusted peer could leave indices open or mislabel rows), `partial` was computed by nine different rules, and one pipeline path validated the request only after mutations had executed.
**Decision:**
1. `gap-ngc-sdk` (L2) provides `SlotRows`, `partition_by_key`, `ForeachRun::into_bounded_query_stream` and `ForeachCollector`. Producers and consumers use them. An unknown index, a double close, a row after close or a missing close is an error; a missing `Complete` counts as truncated; a failed batch fails only its own indices (`NGC-020`, `NGC-027`, `NGC-096`).
2. `gap-exec` (L3) provides `ResponseAccumulator`. Every step outcome goes through `apply`, and `finish` computes `partial` with the single `GQL-051` rule, so error, taint, receipt and risk updates cannot be skipped (`FLOW-008`, `FLOW-009`, `FLOW-012`, `REC-009`).
3. Request validation and authorization complete before any side effect.
**Consequences:** One byte-cap implementation, no truncation side channels, one `partial` rule.
**Verification:** `NGC-020`/`NGC-027`/`NGC-096`, `GQL-051` and `FLOW-*` tests, plus new tests for peer index abuse and for rejecting mixed direct-and-pipeline mutations before execution.

## ADR-036 — Bounded adversarial hardening
**Status:** Accepted (2026-12-03; replaces the M7 Phase 2 Tier-5 exit rule "both fresh challengers find zero gaps")
**Context:** The M7 Phase 2 loop ran 38 iterations under an uncapped exit rule that LLM challengers can never satisfy on a 30-crate workspace. No finding was ever triaged or rejected; each iteration found two to nine issues and many came from the previous iteration's point fixes.
**Decision:**
1. A finding is actionable only if it cites a violated `MUST`, invariant (`INV-*`) or threat (`TM-*`), or demonstrates a confirmed exploit with a reproducer. Other findings go to `docs/known-issues.md`.
2. Severity is assigned by a reviewer independent of the finder.
3. Fixes target the bug class (shared guard, helper or type) and add a gate or test that prevents recurrence of the class.
4. Hardening is capped at two rounds per milestone and ends when no confirmed `CRITICAL` or `HIGH` finding remains.
**Consequences:** Hardening terminates and its output is a smaller, verifiable code base rather than a growing set of special cases.
**Verification:** gate reports list each finding with its cited requirement, severity, owner and outcome.

## ADR-037 — GraphQL Ecosystem v2, Federation v2 Ingest, and Prisma PSL Extraction
**Status:** Accepted (2026-12-04; `WP-M9-03`, `WP-M9-04`, `WP-M9-08`)
**Context:** Modern GraphQL subgraphs rely on Apollo Federation v2 directives (`@key`, `@shareable`, `@external`, `@provides`, `@requires`, `@override`, `@inaccessible`, `@tag`), Hasura GraphQL Engine `_in` filters and JWT role/tenant claims (`https://hasura.io/jwt/claims`), RFC 8693 OAuth 2.0 Token Exchange, and real-time subscriptions over `graphql-sse`. Meanwhile teams authoring backends with Prisma (`schema.prisma`) need zero-node, pure-Rust schema extraction into `SqlConfig` and `CandidateJoin` proposals without adding unvendored crates or forwarding raw client bearer tokens (`SEC-011`).
**Decision:**
1. Extend `gap-ngc-graphql` with `GraphqlAuthStrategy` (`Static`, gateway-minted `HasuraClaims` EdDSA/HS256 JWT `<= 60 s` using `gap-sec`, and RFC 8693 `TokenExchange` over `gap-net`), `_service { sdl }` fallback discovery, `BatchStrategy::HasuraInFilter` over `SlotRows`/`into_bounded_query_stream` (`ADR-035`), and outbound `Connector::subscribe` over `graphql-sse` via `gap_net::HttpClient::send_streaming` (`ADR-033`, `GQLX-001`..`GQLX-005`).
2. Extend `gap-ingest` (`extractors/graphql`) with Federation v2 directives + `import_apollo_supergraph_sdl`, add a pure-Rust `#![forbid(unsafe_code)]` Prisma PSL extractor (`crates/gap-ingest/src/extractors/prisma.rs`) exposed via `gap ingest prisma --schema <path>` (`GQLX-006`..`GQLX-008`).
3. Route branch `OperationType::Subscription` root fields in `gap-exec`/`gap-transport` through a 64-event bounded channel (`RUN-051`) enforcing per-event Cedar authorization (`Discover` + `Execute`), `@pii` masking, `<gap:untrusted>` taint spotlighting, and an `INV-12` drop-guard that cancels upstream streams immediately (`GQLX-009`, `GQLX-010`).
**Consequences:** Zero third-party crates added; Federation v2 subgraphs, Apollo Supergraph SDL, Hasura subgraphs, Prisma schemas, and branch SSE subscriptions share the gateway's hardened egress, auth, and cancellation invariants.
**Verification:** `GQLX-001`..`GQLX-010` unit, subscription, and `conformance/graphql_ecosystem/` tests.

## ADR-038 — Hasura v3 OpenDD / Native Data Connector (NDC v0.2) Bridge
**Status:** Accepted (2026-12-04; `WP-M9-05`)
**Context:** Hasura v3 (Data Delivery Network / OpenDD) exposes heterogeneous databases and engines through a standardized HTTP JSON protocol (`NDC v0.2`: `GET /capabilities`, `GET /schema`, `POST /query`, `POST /mutation`, `POST /explain`). Adding per-engine C/async drivers immediately expands supply-chain, TLS, and licence surface area (`ADR-002`, `ADR-033`), whereas bridging OpenDD/NDC connectors over HTTP/JSON via `gap-net` unlocks the entire NDC connector family in one L4 adapter with zero new crates.
**Decision:** Implement `adapters/gap-ngc-ndc` as a zero-new-crate `L4` adapter communicating exclusively over `gap_net::HttpClient` (`ADR-033`), mapping `/capabilities` and `/schema` to `BranchSchema`, compiling `foreach` joins to native NDC `variables[]` batches via `SlotRows` (`ADR-035`, `INV-18`), rejecting unisolated collections unless explicitly flagged read-only global, injecting mandatory `tenant_column == CallScope.tenant_id` predicates (`INV-09`), and gating `POST /mutation` procedures behind `@sideEffect` and `ApprovalProof` (`NDC-001`..`NDC-008`).
**Consequences:** Instant interoperability with Hasura v3 / OpenDD data connectors while maintaining strict egress pinning, tenant pushdown, and zero N+1 joins.
**Verification:** `NDC-001`..`NDC-008` unit/mock tests, `check_egress.py`, and `conformance/data_adapters/`.

## ADR-039 — Guarded OLAP Adapter (Read-Only Default + Append-Only Opt-In) and Columnar Lists
**Status:** Accepted (2026-12-04; `WP-M9-06`)
**Context:** Analytical OLAP stores (`ClickHouse`, `Apache Doris`) optimize immutable columnar `MergeTree` parts rather than row-level ACID transactions. Arbitrary OLAP `ALTER ... UPDATE/DELETE` mutates parts asynchronously (breaking `INV-11` sagas and `ApprovalProof` idempotency), unthrottled single-row `INSERT` spam causes `Too many parts` storage exhaustion, full-scan queries without partition filters stall clusters, and repeated row-oriented JSON keys inflate LLM prompt tokens. Meanwhile `gap-exec::columnar::ColumnarTable` (`GQL-073`) was previously verified only as a deferred X-1 extension (`spec/02-gap-ql.md` §12).
**Decision:**
1. Implement `adapters/gap-ngc-olap` targeting ClickHouse HTTP over `gap_net::HttpClient` with `read_only = true` by default (`readonly=1`, `max_rows_to_read`, `max_bytes_to_read`), mandatory partition-key predicate enforcement returning `ErrorCode::PartitionKeyRequired` (`GAP_PARTITION_KEY_REQUIRED`) + `extensions.suggestion` (`DATA-003`), parameterized `param_*` binding, and mandatory `tenant_id` isolation (`INV-09`).
2. Allow analytical event ingestion only when explicitly opted in (`read_only = false`, `allow_append_insert = true`, allow-listed `writable_tables`, bounded `max_insert_batch_rows <= 1_000`) via batched `INSERT ... FORMAT JSONEachRow` requiring `@sideEffect(IRREVERSIBLE)` + Cedar + `ApprovalProof` + `REC-001` receipt; unconditionally ban `ALTER UPDATE/DELETE`, `UPDATE`, `DELETE`, `DROP`, `TRUNCATE`, `CREATE`, `RENAME`, `OPTIMIZE`, and `SYSTEM` statements (`DATA-006`).
3. Activate `@format(as: COLUMNAR)` (`GQL-073`) in `gap-ql` and `gap-exec` via `ColumnarTable::from_homogeneous_objects` and verify >= 20% wire-size savings in `GAP-Bench`.
**Consequences:** Analytical branches are safe against cluster-wide table scans, asynchronous `MergeTree` corruption, and token bloat while supporting audited telemetry/event appends when operators opt in.
**Verification:** `DATA-001`..`DATA-006`, `GQL-073` unit/conformance tests, and `bench/results/m9/m9_suites.json`.

## ADR-040 — BSL-Free SurrealDB HTTP/SQL Adapter and 12-Protocol Branch Wiring
**Status:** Accepted (2026-12-04; `WP-M9-07`, `WP-M9-09`)
**Context:** The `surrealdb` Rust crate carries a `BSL-1.1` licence banned from unconditional core/adapter dependencies (`deny.toml`, `ADR-020`), yet teams use SurrealDB 3.x and 4.x multi-model document/graph tables (`TYPE RELATION`, `RELATE`, `INFO FOR DB`) behind REST/SQL APIs. Separately, five existing adapters (`Graphql`, `Sql`, `Grpc`, `Cli`, `Code`) plus the three new `v1.2a` adapters (`Ndc`, `Olap`, `Surreal`) were not yet selectable in `BranchProtocol` (`gap-core`) and `DefaultBranchFactory` (`gap-server`), and `wrap_connector` still used a local `Redactor::new()` (`KI-M8-08`).
**Decision:**
1. Implement `adapters/gap-ngc-surreal` strictly over SurrealDB 3.x and 4.x HTTP `POST /sql` (plus SurrealDB 4.x scoped `/ns/{ns}/db/{db}/sql` endpoint mode and read-only freshness options) via `gap_net::HttpClient` (`ADR-033`) with zero `surrealdb` crate in `Cargo.lock` (`DATA-007`..`DATA-011`, `DATA-015`), using `INFO FOR DB`/`TABLE` introspection, `$p0..` parameter binding, mandatory `tenant_id` filtering (`INV-09`), `WHERE id INSIDE $ids` `foreach` batching (`ADR-035`), and `RELATE` traversal capped at `maxDepth <= 16` (`GQL-040`).
2. Expand `BranchProtocol` in `gap-core` from 4 to all 12 runtime protocols (`Openapi`, `Mcp`, `Vector`, `Peer`, `Graphql`, `Sql`, `Grpc`, `Cli`, `Code`, `Ndc`, `Olap`, `Surreal`), mapping `Ndc`/`Olap`/`Surreal` to `Protocol::CUSTOM` + `custom_protocol_name`, wire all 12 in `gap-server/src/assemble.rs` with shared `Arc<Redactor>` & `RedactingVault` injection (`SEC-041`, closing `KI-M8-08`), and update `docs/config.schema.json` (`DATA-012`..`DATA-014`).
3. Defer native binary/WebSocket drivers requiring online Spike verification (`postgres`/`mysql`/`mssql` native drivers, `ClickHouse` native TCP, `graphql-ws` WebSockets) to `v1.2b`.
**Consequences:** Full 12-protocol parity under `Apache-2.0` licensing, zero new crates in `.local/vendor`, and unified secret redaction across startup and runtime paths.
**Verification:** `DATA-007`..`DATA-015` tests, `cargo deny check --offline`, `check_egress.py`, `conformance/data_adapters/`.

## ADR-041 — Post-Quantum Cryptography Transition (FIPS 203 X25519MLKEM768, FIPS 204 ML-DSA-65/87, Elimination of RSA-2048)
**Status:** Accepted (2026-12-04; human-approved security upgrade; `WP-M10-01`, `WP-M10-02`)
**Context:** Classical asymmetric cryptography (RSA-2048, standalone X25519, standalone Ed25519, and 128-bit AEAD suites) is vulnerable to "Harvest-Now-Decrypt-Later" adversaries and accelerating cryptanalysis / quantum factoring threats. Meanwhile GAP `deny.toml` (`ADR-033`) strictly forbids `aws-lc-rs` / `aws-lc-sys` C/CMake dependencies and requires `#![forbid(unsafe_code)]` outside `gap-s1`.
**Decision:**
1. **Pure-Rust NIST PQC Primitives (`gap-sec` L1):** Vendor and adopt pure-Rust, `#![forbid(unsafe_code)]`, `MIT OR Apache-2.0` implementations of **FIPS 203 (`fips203`: `ML-KEM-768`, `ML-KEM-1024`)** and **FIPS 204 (`fips204`: `ML-DSA-65`, `ML-DSA-87`)**, alongside hybrid **`Ed25519 + ML-DSA-65`** signatures with domain-separated BLAKE3 seed derivation and `zeroize` secret cleanup.
2. **Eliminate RSA-2048:** Raise `MIN_RSA_MODULUS_BITS` from `2048` to `4096` unconditionally, remove `RS256` from default `JwtValidationConfig` (requiring explicit legacy opt-in and rejecting `< 4096`-bit keys even when opted in), and provide `JwtValidationConfig::strict_pqc` plus `kty: "AKP"` (`ML-DSA-65`, `ML-DSA-87`) and hybrid `Ed25519+ML-DSA-65` JWK support (`SEC-113`).
3. **Pure-Rust Hybrid `X25519MLKEM768` TLS 1.3 & HTTP/3 QUIC (`gap-net` L2 + `gap-transport` L4):** Implement IETF `NamedGroup::X25519MLKEM768` (`0x11EC`, `ML-KEM-768` + `ring` `X25519`) as a pure-Rust `rustls::crypto::SupportedKxGroup` (`gap_pqc_crypto_provider`) prioritizing 256-bit AEADs (`TLS13_AES_256_GCM_SHA384`, `TLS13_CHACHA20_POLY1305_SHA256`) and omitting `TLS13_AES_128_GCM_SHA256`, with `PqcTlsMode::HybridPreferred` (default) and `PqcTlsMode::StrictPqcOnly` (`SEC-112`). Zero `aws-lc-rs` crates enter `Cargo.lock`.
4. **Post-Quantum Signed Artifacts (`REC-011`, `SEC-113`):** Extend W3C VC v2.0 Execution Receipts (`mldsa65-jcs-2026` and multi-proof `[eddsa-jcs-2022, mldsa65-jcs-2026]`), `AuditAnchor`/`AuditAnchorV2`, `T0` `BranchManifest`/`TrustedKeyRing`, `gap receipt verify --pqc-pubkey --require-pqc`, and A2A `AgentCard` signing to support `ML-DSA-65` and Hybrid signatures.
**Consequences:** TLS 1.3 and HTTP/3 QUIC handshakes negotiate hybrid `X25519MLKEM768` + 256-bit AEADs by default; RSA-2048 tokens are rejected; offline receipts, anchors, manifests, and A2A cards remain verifiable across both classical and post-quantum transition epochs while keeping `#![forbid(unsafe_code)]` and `cargo deny check` green.
**Verification:** `SEC-112`, `SEC-113`, `REC-011` tests in `gap-sec`, `gap-net` TLS 1.3 loopback `X25519MLKEM768` tests, `gap-transport` HTTP/3 QUIC `X25519MLKEM768` tests, `gap-cli` receipt tests, and `cargo deny check --offline`.

## ADR-042 — Local and Cloud Control-Plane LLM Enricher Providers
**Status:** Accepted (`WP-M11-01`..`WP-M11-04`)
**Context:** `spec/05-ingestion.md` §4 (`ING-030`..`ING-035`) defines an optional constrained `LlmEnricher` for generating branch synopses, operation descriptions, examples, and candidate join hints during ingestion (`EXTRACTING` → `ENRICHING` → `VERIFYING`), while `ARC-002`, `ADR-028`, and `INV-04` require generative models and raw LLM API credentials to stay strictly off the execution and System-1 hot paths (`gap-s1`, `gap-route`, `gap-plan`, `gap-exec`). Operators need built-in support for both local endpoints (Ollama, `llama.cpp`, `vLLM`) and explicitly opted-in cloud endpoints (`openai_compatible`, Azure OpenAI, and Anthropic `/v1/messages`) without adding new crates to `Cargo.lock` (`ADR-002`, `ADR-033`) or bypassing DNS-pinned SSRF, PQC TLS 1.3, and `Redactor` guarantees (`SEC-041`, `SEC-075`, `SEC-112`).
**Decision:**
1. **Strict Control-Plane Isolation (`ARC-002`, `ADR-028`, `ING-038`):** `gap-s1` remains exclusively reserved for non-generative, single-pass System-1 decision models (`Laya`, `Jev`, `Gemini Decision 1`). Generative `LlmEnricher` providers live strictly inside the ingestion control plane (`gap-ingest` L2, `gap-server` L5, `gap-cli` L6) and MUST NOT be imported by `gap-s1`, `gap-route`, `gap-plan`, or `gap-exec`.
2. **Configuration & Validation (`gap-core` L0, `ING-036`):** Add `[ingest.enricher]` (`IngestConfig` / `EnricherSectionConfig`) supporting `provider` (`null`, `heuristic`, `openai_compatible`, `anthropic`), `SecretRef`-only credentials (`api_key_secret`, `tls_ca_secret`, `tls_client_cert_secret`, `tls_client_key_secret`), `GAP_INGEST__ENRICHER__*` env overrides, fail-closed `allow_cloud_enrichment = false` (`ING-033`), `extra_headers` framing/auth-header rejection, `local_cidrs` validation strictly inside loopback (`127.0.0.0/8`, `::1/128`), RFC 1918, RFC 4193, or RFC 6598 without overlapping cloud metadata, link-local, unspecified, multicast, or public ranges, and `pqc_tls_mode` (`hybrid_preferred`, `hybrid_strict`, `classical_only`).
3. **Pure L2 Wire Codecs (`gap-ingest` L2, `ING-036`):** Implement `openai_compatible` (`/chat/completions`, `temperature = 0`, Bearer or Azure `api-key` + `api-version`, optional `response_format`) and `anthropic` (`/v1/messages`, `x-api-key`, `anthropic-version`, forced JSON-schema `tool_choice` with text fallback) as socket-free pure HTTP wire codecs over an `EnricherHttpTransport` trait, adding zero new crates to `Cargo.lock` (using only workspace `serde_json`).
4. **Hardened L5 Transport & PQC TLS (`gap-server` L5 + `gap-net` L2, `ING-037`, `ADR-033`, `ADR-034`, `ADR-041`):** Implement `GapNetEnricherTransport` in `gap-server` routing outbound enricher HTTP exclusively through `gap-net` (`EgressGuard`-pinned, `max_redirects = 0`, bounded response bytes, timeout). Classify locality (`Local` vs `Cloud`) from all DNS-resolved pinned IPs prior to dialing; fail closed on `Cloud` endpoints when `allow_cloud_enrichment = false` (`CloudEnrichmentDisabled`, no fallback) or using cleartext `http://`; require `https://` with `gap-net` TLS 1.3 (`PqcTlsMode`, `TlsClientConfig::from_pem_with_pqc` / `from_pem_bundle_with_pqc`) for `Cloud` endpoints; allow cleartext `http://` ONLY for `Local` endpoints with `allow_insecure_http = true`. Resolve `SecretRef` credentials via `RedactingVault` and register them into the shared `Redactor` (`SEC-041`, `INV-15`).
5. **Degraded vs Policy-Denied Semantics (`ING-035`, `ING-038`):** Transient provider, transport, or schema errors redact secrets and fall back to `NullEnricher` (`Degraded`, `auto_activate_allowed = false`), whereas `CloudEnrichmentDisabled` policy denials fail closed without fallback.
**Consequences:** Ingestion gains deterministic-schema local and cloud LLM enrichment with zero new dependencies in `Cargo.lock`, full `EgressGuard` + PQC TLS 1.3 protection, shared secret redaction, and preserved `ARC-002` / `INV-04` execution-plane isolation.
**Verification:** `ING-033`, `ING-036`..`ING-038`, `SEC-112` tests across `gap-core`, `gap-net`, `gap-ingest`, `gap-server`, and `gap-cli`, plus `tools/wp.py validate`, `tools/check_layers.py`, `tools/check_egress.py`, `tools/check_refs.py`, `tools/spec_trace.py --strict`, and `cargo deny check --offline`.

## ADR-043 — Defensive GraphQL Anti-Reconnaissance & Software Supply-Chain Hardening
**Status:** Accepted (2026-12-06; `WP-M12-02`)
**Context:** While `GQL-062` projects schemas per caller so hidden fields never leak, automated GraphQL reconnaissance assistants combining MITM traffic capture (e.g., Caido MCP) with LLM/Clairvoyance typo probing can still harvest *accessible* schemas in production through: (1) `"Did you mean ...?"` field/argument suggestion oracles in GraphQL parse/validation errors and `extensions.suggestion`, (2) unrestricted `__schema`/`__type` introspection, and (3) HTTP top-level JSON array batching amplification. Separately, a full 5-domain `safe-anything` security audit identified CI supply-chain gaps (`dtolnay/rust-toolchain@master`, mutable action tags, workflow-wide write permissions in `release.yml`, unflagged `npm install`, unpinned `cargo audit`/`spec_trace` warnings, and static portal CSP / `noreferrer` hardening).
**Decision:**
1. **Default Anti-Harvesting in `prod` (`GQL-063`):** Add `[gateway].graphql_field_suggestions: Option<bool>` (default `None` -> `true` in `profile = "dev"` to preserve `GQL-070` agent self-repair DX, `false` in `profile = "prod"`). When disabled, the gateway strips `"Did you mean ...?"` suffixes from parse/validation errors and clears `didYouMean`, `template`, and `alternative` from `extensions.suggestion`.
2. **Batch Rejection & Introspection Hardening (`GQL-064`):** Enforce explicit rejection (`422 GAP_VALIDATION_ERROR`) of top-level JSON array batching on `POST /graphql`, add `[gateway].graphql_disable_introspection: bool` (blocking `__schema` and `__type` root fields with `403` for principals lacking `admin:schema` while keeping `__typename` intact), and flag `graphql_field_suggestions = true` in `prod` inside `gap doctor`.
3. **Supply-Chain, Host-MCP & Portal Security (`SEC-114`):** Pin all GitHub Actions in `.github/workflows/*.yml` to full 40-char commit SHAs with `persist-credentials: false`, scope `release.yml` write tokens to individual jobs only, pass `--ignore-scripts` to differential `npm install`, upgrade CI traceability to `--strict` + `check_egress.py` + `validate-gap-skill.py` + `web/build_site.py --check`, harden host MCP docs (`https://` off-localhost, env-var tokens only), and enforce static CSP + `rel="noopener noreferrer"` across the web portal.
**Consequences:** Typo-probing recon against production GAP gateways yields zero neighbor names or template hints without breaking `dev`-profile self-repair workflows, and CI/portal surfaces conform to `safe-anything` supply-chain controls with zero new runtime dependencies.
**Verification:** `GQL-063`, `GQL-064`, and `SEC-114` unit/transport/CLI tests, `docs/audits/2026-12-06-m12-security-audit.md`, `web/build_site.py --check`, and `cargo deny check --offline`.

## ADR-044 — Interaction-Net Confluent Tree-Fold Parallelism for Pure-Read Foreach Batches
**Status:** Accepted (2026-12-06; `WP-M12-03`)
**Context:** Studying `bendlang/bend` (HigherOrderCO / HVM2 / Lafont Interaction Combinators) highlights an important architectural distinction: GPU interaction-net runtimes and unrestricted recursion violate GAP's deterministic CPU gateway design (`ARC-002`, `G6`, `GQL-041`), whereas Bend's underlying *local confluence* (`bend`/`fold` associative tree reductions over disjoint immutable bindings) solves a real bottleneck inside `gap-exec`: `PipelineExecutor::execute_batched_step` previously executed multi-chunk `@gap_foreach` batches (`chunk 0..k`) strictly sequentially inside one loop even though chunks read disjoint key slices against immutable `Snapshot`/`variables`/`PolymorphicDenyRules` supercombinator bindings (`SideEffectLevel::None`).
**Decision:**
1. **Confluent Bounded Tree-Fold Engine (`crates/gap-exec/src/bend_fold.rs`, `FLOW-013`):** Implement a pure-Rust (`#![forbid(unsafe_code)]`), lock-free (`INV-02`: `Arc<Semaphore>` + child `CancellationToken` only, zero `Mutex`/`RwLock`) binary tree map-reduce combinator `bend_tree_map_reduce` using `ConfluentMonoid` (`empty`, associative `combine`), upfront deterministic gas budgeting (`gas_per_leaf * len <= gas_limit`), and left-to-right deterministic abort precedence under `fail_fast`.
2. **Parallel Chunk Execution in `execute_batched_step`:** When a pure-read `FOREACH_ITEM` batch spans multiple chunks, evaluate chunks concurrently up to `limits.max_parallel_fetches` (`RUN-015`) and fold `ForeachChunkMonoid` results deterministically into the index-aligned output vector so async completion order never affects output JSON, errors, cost, or receipts.
3. **Explicit Rejection Boundary (`docs/decisions/2026-12-06-bend-interaction-nets-analysis.md`):** Keep dynamic/unbounded general recursion, GPU offloads, and `unsafe` pointer-tagged net heaps permanently out of GAP's hot path (`ARC-002`, `G6`).
**Consequences:** Multi-chunk read `FOREACH_ITEM` steps gain bounded `max_parallel_fetches` latency speedup while guaranteeing bit-identical outputs vs sequential `max_parallel_fetches = 1` with zero hot-path locks.
**Verification:** `FLOW-013` and `INV-02` property/concurrency tests in `crates/gap-exec`, `spec_trace.py --strict`, and `cargo nextest run --workspace --offline --locked`.
