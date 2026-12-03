# Draft Architecture / ADR (v1.1 / M8): `gap-ngc-vector` Typed NGC Adapter for Vector Stores (`DRAFT-M8-02`)

- **Date:** `2026-11-21`
- **Status:** Accepted (`ADR-030`; promoted to `spec/11-vector.md`, `WP-M8-01`)
- **Draft ID:** `DRAFT-M8-02`
- **Related ADRs:** `ADR-001`, `ADR-002`, `ADR-003`, `ADR-006`, `ADR-010`, `ADR-012`, `ADR-013`, `ADR-014`, `ADR-015`, `ADR-018`, `ADR-020`, `ADR-021`, `ADR-024`
- **Normative Anchors & Invariants:** `INV-01`, `INV-02`, `INV-03`, `INV-04`, `INV-05`, `INV-06`, `INV-07`, `INV-08`, `INV-09`, `INV-11`, `INV-12`, `INV-14`, `INV-15`, `INV-18`, `INV-19`; `ARC-001`, `ARC-002`, `ARC-003`, `ARC-007`; `NGC-001`..`NGC-096`; `GQL-004`, `GQL-032`, `GQL-041`; `RUN-009`, `RUN-012`, `RUN-020`; `SEC-011`, `SEC-020`..`SEC-024`, `SEC-040`, `SEC-075`, `SEC-083`, `SEC-084`; `CMP-007`, `CMP-015`, `CMP-050`; `TM-04`, `TM-05`, `TM-08`, `TM-09`, `TM-21`

---

## 1. Context & Motivation (v1.1 / M8 Gap)

GAP `1.0` already includes a high-performance vector/lexical index crate (`crates/gap-index`, `Layer L1`, `#![forbid(unsafe_code)]`, pure-Rust `HnswIndex` at `crates/gap-index/src/lib.rs:764` + BM25 + RRF, while `usearch` is pinned in root `Cargo.toml` per `ADR-010`) and an `Embedder` trait (`gap_core::traits::Embedder`, implemented in `crates/gap-models`). However, **`gap-index` is strictly an internal discovery-plane `ElementSearch` index (`ADR-010`)** for schema elements (`Operation`, `Type`, `Field`, `NodeCategory`, `Example`), NOT a branch data connector for external application vector databases.

In GAP `1.0`, `adapters/` provides typed NGC connectors for SQL (`gap-ngc-sql`), OpenAPI (`gap-ngc-openapi`), GraphQL (`gap-ngc-graphql`), gRPC (`gap-ngc-grpc`), CLI (`gap-ngc-cli`), Code/Docs (`gap-ngc-code`), outbound MCP (`gap-mcp`), and outbound A2A (`gap-a2a`), corresponding to `Protocol` enum variants `SQL..CODE_GRAPH` and `CUSTOM` (`proto/gap/ngc/v1/ngc.proto:32-35`). Enterprises building RAG and semantic-memory agents over external vector stores (**Qdrant**, **PostgreSQL `pgvector`**, and **Chroma**) currently have to wrap vector stores behind ad-hoc REST/OpenAPI or SQL views, losing:
1. Typed vector SDL operations (`vector: [Float!]!`, distance metrics, pre-filter metadata predicates, finite-`f32` / dimension validation),
2. Native `QueryRequest.foreach` batching (`INV-18`, `NGC-020`),
3. Deterministic **Cedar authorization on embedding spaces** with mandatory **pre-filtering before ANN `topK` ranking** (`INV-05`, `INV-09`, `TM-21`), and
4. Uniform `EgressGuard` (`SEC-075`), `Vault` credential injection (`SEC-040`, `SEC-011`), `<gap:untrusted>` spotlighting (`SEC-083`, `TM-05`), and Rule-of-Two (`SEC-084`) provenance tracking.

`DRAFT-M8-02` proposes **`adapters/gap-ngc-vector`** (`Layer L4`), a typed `gap_ngc_sdk::Connector` implementation supporting pluggable `VectorBackend` drivers (Qdrant, pgvector, Chroma) while strictly preserving `ARC-002` / `INV-03` (zero ML on the execution plane).

---

## 2. Options Considered & Trade-offs

| Option | Architecture & Text-Embedding Boundary | Pros | Cons / Risks | Decision |
|---|---|---|---|---|
| **Option 1: Embed ML models inside `gap-ngc-vector` or `gap-exec`** | Adapter/execution path embeds `text: String!` via `gap-models` / `fastembed` / `candle` on `Query`. | Single-call text search UX. | **Directly violates `ARC-002` / `INV-03`**, drags ML runtimes into execution latency/RSS budgets, introduces non-deterministic/model-dependent execution-plane failures. | **Rejected** |
| **Option 2: Wrap vector DBs via `gap-ngc-openapi` / `gap-ngc-sql`** | Rely on existing `1.0` OpenAPI/SQL adapters without a dedicated vector adapter. | Zero new adapter crate. | Lacks uniform vector SDL (`SearchHit`, dimension checks), Qdrant gRPC `SearchBatchPoints`, mandatory Cedar space pre-filter compilation, and `<gap:untrusted>` vector payload classification. | **Rejected** |
| **Option 3 (Selected): Dedicated `L4` `gap-ngc-vector` with deterministic `vector: [Float!]!` + optional explicit upstream `searchByText`** | `gap-ngc-vector` (`L4`, zero ML deps) implements `gap_ngc_sdk::Connector` + `VectorBackend` trait for Qdrant, pgvector, Chroma. Primary `searchVectors` takes pre-computed `[Float!]!`; optional `searchByText` delegates only to *upstream* backend inference RPCs (or clients embed via explicit discovery/embed step before `searchVectors`). | 100% preserves `ARC-002` / `INV-03`; unified typed SDL; native `foreach` batching; Cedar pre-filter pushdown prevents `INV-05` / `TM-21` existence/cardinality leaks; reuses `EgressGuard` + `Vault`. | Callers computing embeddings locally perform an extra pre-query step (or invoke an explicit upstream embed operation / `searchByText` when backend-hosted). | **Selected** |

**Design distinction:** `crates/gap-index` (`L1`) remains exclusively for internal supergraph `ElementSearch` (`__search`, `gap.resolve`). `adapters/gap-ngc-vector` (`L4`) is strictly a branch data connector speaking NGC (`gap_ngc_sdk::Connector`) to external vector stores.

---

## 3. Proposed Design / Wire & Schema Contracts

### 3.1 Normative Proposal Requirements (`VEC-001`..`VEC-012`)

- **VEC-001 (Crate Placement, Layering & License Compliance — `ARC-001`, `ARC-002`, `ADR-002`):**
  - Add `adapters/gap-ngc-vector` at **Layer `L4`** implementing `gap_ngc_sdk::Connector` (`L2`).
  - Crate MUST declare `#![forbid(unsafe_code)]` and `#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::todo, clippy::unimplemented)]` (`ARC-003`).
  - Crate MUST NOT depend (directly or transitively) on `gap-models`, `gap-route`, `gap-s1`, `candle-*`, `ort`, `tokenizers`, or `fastembed` (`ARC-002`, `INV-03`), nor on any GPL/AGPL client crate (`ADR-002`). Backend drivers use workspace-compatible Apache-2.0/MIT crates (`tonic` + `prost` for Qdrant gRPC, `reqwest` + `serde_json` for Qdrant REST / Chroma v2 HTTP, and parameterized PostgreSQL driver over `rustls` for `pgvector`).
- **VEC-002 (Pluggable `VectorBackend` Trait):** Internalize backend differences behind an async, cancellation-safe `VectorBackend` trait inside `gap-ngc-vector`:
  - `QdrantBackend` (gRPC `qdrant.Points` or REST via `EgressGuard`; native `SearchBatchPoints` for `foreach`).
  - `PgVectorBackend` (parameterized `$1..$n` SQL over `vector` / `halfvec` columns, `<=>` cosine / `<->` L2 / `<#>` inner product; never string-interpolated SQL per `CMP-050` / `TM-08`).
  - `ChromaBackend` (Chroma HTTP API via `EgressGuard`; native multi-vector `query_embeddings` batching mapped by `foreach_index`).
- **VEC-003 (Wire Protocol Evolution — `spec/00-conventions.md` §9, `ADR-024`):**
  - On wire `"gap/0.1"` (`proto/gap/ngc/v1/ngc.proto`), `gap-ngc-vector` reports `Protocol::CUSTOM` (with `meta.node_categories` / `annotations` advertising `"vector_backend": "qdrant|pgvector|chroma"`), preserving bit-exact compatibility with the `1.0` `ngc.proto` golden contract.
  - In `v1.1` (`gap/0.2` or additive proto extension), `Protocol::VECTOR = 10` MAY be appended as a non-breaking enum value (`spec/00` §9; never reusing field/enum numbers `1..9`).
- **VEC-004 (Typed GraphQL SDL Surface — `ADR-001`, `GQL-004`, `RUN-009`):**
  - All branch-authored named types are auto-namespaced by `gap-snapshot` (`RUN-009`) as `<ns>_<Name>` (e.g., `kb_VectorPoint`, `kb_VectorSearchHit`, `kb_VectorSearchInput`, `kb_DistanceMetric`, `kb_MetadataFilter`), avoiding reserved names (`gap`, `__search`, `__metaGraph`).
  - **Query Operations (`OpKind::Query`, `@sideEffect(level: NONE)`):**
    - `searchVectors(input: <ns>_VectorSearchInput!): [<ns>_VectorSearchHit!]!` (or Relay-style connection with `Cursor` bound per `NGC-022`).
    - `getPoints(space: String!, ids: [ID!]!, includePayload: Boolean = true, includeVector: Boolean = false): [<ns>_VectorPoint!]!`.
  - **Mutation Operations (`OpKind::Mutation`, `ADR-015`, `NGC-030`, `NGC-031`):**
    - `upsertPoints(input: <ns>_VectorUpsertInput!): <ns>_UpsertResult!` (`@sideEffect(level: REVERSIBLE, idempotent: true)` when deterministic IDs + `@compensate` snapshot/delete are configured, else `UNKNOWN`).
    - `deletePoints(space: String!, ids: [ID!]!, filter: <ns>_MetadataFilter): <ns>_DeleteResult!` (`@sideEffect(level: IRREVERSIBLE)` by default unless soft-delete compensation is declared).
    - Mutations honor `ctx.idempotency_key` (`NGC-030`) and `MutateRequest.dry_run` (`NGC-031`, e.g., counting/validating target IDs inside a rolled-back SQL transaction or read pre-check without mutating store state; returning `UNIMPLEMENTED` when a backend cannot dry-run a filter delete).
- **VEC-005 (Deterministic Vector Input Validation):** Before issuing any upstream backend call, `gap-ngc-vector` MUST validate:
  1. Target `space` exists in the connector's declared space catalog (`Describe`); because `NgcErrorInfo` maps `PermissionDenied -> GAP_FORBIDDEN` and `NotFound -> GAP_BRANCH_ERROR`, **both** unknown spaces and unauthorized spaces MUST fail with a single uniform `NgcErrorCode::PermissionDenied` (`GAP_FORBIDDEN`) with a generic redacted message, eliminating any space-existence oracle (`GQL-062`, `TM-10`).
  2. `vector.len() == space.dimension` (`INVALID_ARGUMENT` -> `GAP_VALIDATION_ERROR`, `NGC-063`).
  3. Every element `v` in `vector` satisfies `v.is_finite()` **after** `f64 -> f32` narrowing (`(v as f32).is_finite()` — catching GraphQL `Float` values such as `1e40` that are finite in `f64` yet overflow to `f32::INFINITY`), preventing JSON/protobuf serialization failures (`NGC-094`) and NaN/Inf distance corruption. When `minScore` is provided, it MUST likewise satisfy `min_score.is_finite()` and `(min_score as f32).is_finite()`.
  4. `topK` is bounded (`1 <= topK <= limits.max_page_size`, default cap `100`).
- **VEC-006 (Text-to-Vector Boundary — `ARC-002`, `INV-03`):**
  - **Recommended Default (`searchVectors`):** Accepts explicit `vector: [Float!]!` only. Embedding generation occurs either on the client/agent side, via an explicit upstream embedding-API branch call composed ahead of `searchVectors` (e.g., inside `DRAFT-M8-03` `gap.pipeline`), or via the discovery plane (`gap-models`) *outside* `gap-exec`.
  - **Optional Backend Inference (`searchByText`):** Where an external vector store natively hosts server-side embedding (e.g., Qdrant inference API or Chroma server-side embedding function), `gap-ngc-vector` MAY expose a separate `searchByText(space: String!, queryText: String!, ...)` operation annotated with `@cost(weight: ...)` reflecting remote inference cost and setting an additive `v1.1` optional `Provenance.embeddingOwner` field (`"upstream_backend"`, extending `1.0` `Provenance` in `crates/gap-ql/schema/builtin.graphql:91`). Even in this mode, `gap-ngc-vector`, `gap-exec`, and `gap-plan` carry **zero** local ML weights or ML runtime crates (`ARC-002`).
- **VEC-007 (Batched `foreach` & N+1 Prevention — `INV-18`, `NGC-020`, `NGC-096`):**
  - `Describe` advertises `capabilities.foreach_batch = true` and `limits.max_batch_size > 0` (e.g., `64`–`256` depending on backend).
  - `QueryRequest.foreach` executes via `gap_ngc_sdk::foreach` (`NGC-096`): deduplicating canonical variable sets, chunking to `max_batch_size`, mapping Qdrant `SearchBatchPoints` / Chroma batched `query_embeddings` (`upstream_calls <= ceil(unique_keys / chunk)`), or bounded concurrent/batched `pgvector` queries with honest `Complete.upstream_calls` (`NGC-026`, `CMP-015`).
  - Enables `DRAFT-M8-03` pipelines and `@join` RHS lookups against vector stores without N+1 amplification.
- **VEC-008 (Cedar Authorization on Embedding Spaces & Mandatory Pre-Filtering — `SEC-020`..`SEC-024`, `INV-05`, `INV-09`, `TM-21`):**
  - **Cedar Schema & `policies/default.cedar` Compatibility:** `CompiledPolicySet::default_builtin()` (`policies/default.cedar:10-27`) requires `resource.sideEffect == "NONE"` on `Action::"Execute"`, `Action::"Discover"`, and `Action::"Traverse"` (an entity omitting `sideEffect` evaluates to `Deny`). Accordingly, in `v1.1`, `policies/schema.cedarschema` models embedding spaces either via `Operation` / `Element` attributes (`branch`, `classification`, `group`, `sideEffect`, plus `space`) or via an additive `EmbeddingSpace in [Branch]` entity carrying `{ id, tenant, trust, sideEffect, classification, status }` (with `sideEffect = "NONE"` for read-only search spaces / per-operation `Operation` checks, plus explicit `v1.1` `EmbeddingSpace` Cedar policy rules) under actions `Discover`, `Execute`, and `Mutate`.
  - **Static `space` Binding Requirement:** When composed with `DRAFT-M8-03` (`gap.pipeline` / `runPipeline`), `space` MUST be statically provided (never dynamically bound from an untrusted prior step output via `StepBindingInput`), guaranteeing `AuthzLayer` resolves space-level Cedar policies deterministically before step 1 (`INV-04`, `TM-21`).
  - **Mandatory Pre-Filter Pushdown (`INV-05`, `TM-21`):** Post-filtering ANN `topK` results in the gateway leaks existence/scores and collapses recall when unauthorized points dominate the top `K`. Respecting `NGC-082` (connectors at `L4` never evaluate Cedar policies directly):
    1. `AuthzLayer` (`L2`) evaluates Cedar deterministically for the requested `(principal, action, space, context, policy_version)` *before* planning/connector dispatch (`INV-04`), and `AuthzLayer`/`PlanLayer` compiles any Cedar classification or metadata/row-level predicates into `QueryRequest.predicate` (`Expr` AST).
    2. `gap-ngc-vector` (`L4`) unconditionally injects a **mandatory structural pre-filter** constraining `tenant_id == ctx.tenant_id` (`INV-09`) AND compiles `QueryRequest.predicate` + `<ns>_MetadataFilter` **into the backend vector index query before ANN scoring** (Qdrant `Filter.must`, PostgreSQL `WHERE tenant_id = $1 AND ...`, Chroma `where: { "$and": [...] }`).
    3. If a backend driver cannot enforce native pre-filtering for a given space/index layout, `gap-ngc-vector` MUST fail closed (`FAILED_PRECONDITION`) rather than falling back to post-filtering (`INV-05`).
- **VEC-009 (Safe Predicate Compilation — `NGC-023`, `TM-08`, `CMP-050`):**
  - `QueryRequest.predicate` (structural `Expr` AST using `PredicateOp`) and `<ns>_MetadataFilter` input objects are compiled exclusively against an introspected field allow-list (`space.metadata_schema`) into parameterized queries (`pgvector` `$n` bind parameters) or typed backend structs (Qdrant `FieldCondition` / Chroma JSON filter object). Raw filter strings or raw SQL fragments from callers are strictly rejected (`INVALID_ARGUMENT`).
- **VEC-010 (Credentials & Egress Hardening — `SEC-011`, `SEC-040`, `SEC-075`, `NGC-080`):**
  - Client bearer tokens MUST NEVER be forwarded to Qdrant/pgvector/Chroma (`SEC-011`). Vector DB API keys, mTLS certs, and DB passwords are fetched from `Vault` (`SEC-040`, held in `SecretBox`, zeroized, never logged).
  - All outbound HTTP/gRPC connections to remote vector stores MUST pass through `EgressGuard` (`SEC-075`, DNS pinning, private/metadata IP block unless explicitly allow-listed in `egress.allow[]`).
- **VEC-011 (Untrusted Content Provenance & Rule-of-Two — `SEC-083`, `SEC-084`, `TM-05`, `CMP-007`):**
  - Retrieved `payload` text/metadata from `T1` or `T2` vector branches is tagged `Untrusted` with `provenance.trust`. Facades (`gap-mcp`, `gap-agui`) spotlight `T2` (and configured `T1`) vector chunks inside `<gap:untrusted source="branch/searchVectors">...</gap:untrusted>` (`CMP-007`, `CMP-028`).
  - Consuming vector payloads sets session/pipeline Rule-of-Two flag `A = ingested untrusted content` (and `B` if `classification >= confidential`), triggering `INPUT_REQUIRED` when `A ∧ B ∧ C` holds across the pipeline/session OR when `DRAFT-M8-03` `FLOW-008` / Cedar policy escalates direct `A -> C` dataflow from `T1`/`T2` chunks into any `Mutate` step (including `REVERSIBLE` writes such as `upsertPoints`).
- **VEC-012 (Error Clamping & Size Bounds — `NGC-027`, `NGC-061`, `NGC-063`, `INV-15`):**
  - Upstream driver errors (SQL state, Qdrant status, Chroma HTTP body) MUST map 1:1 via `NgcErrorInfo` (`NGC-063`), clamping messages `<= 300` chars and redacting hostnames, connection strings, and API keys (`INV-15`).
  - `includeVector` defaults to `false` to prevent multi-megabyte float-array token blowups; `limits.max_response_bytes` truncation (`NGC-027`) applies strictly.

### 3.2 Illustrative Branch GraphQL SDL (Informative)

```graphql
enum kb_DistanceMetric { COSINE DOT EUCLIDEAN }

input kb_MetadataFilter @oneOf {
  and: [kb_MetadataFilter!]
  or: [kb_MetadataFilter!]
  eq: kb_MetadataEq
  in: kb_MetadataIn
}
input kb_MetadataEq { field: String!, value: JSON! }
input kb_MetadataIn { field: String!, values: [JSON!]! }

input kb_VectorSearchInput {
  space: String!
  vector: [Float!]!
  topK: Int = 10
  filter: kb_MetadataFilter
  minScore: Float
  includePayload: Boolean = true
  includeVector: Boolean = false
}

type kb_VectorSearchHit {
  id: ID!
  score: Float!
  payload: JSON
  vector: [Float!]
  provenance: Provenance!
}

type Query {
  searchVectors(input: kb_VectorSearchInput!): [kb_VectorSearchHit!]!
    @sideEffect(level: NONE) @cost(weight: 5, listSize: 20)
}
```

---

## 4. Alignment with GAP Invariants & ADRs

| Invariant / ADR | How `DRAFT-M8-02` Preserves Compliance |
|---|---|
| `INV-01` / `INV-08` | Vector spaces and operation `desc_hash` are pinned per `Snapshot` generation; drift in backend collection dimensions or schema triggers `DRIFT` (`ING-053`). |
| `INV-02` (No locks across `.await`) | `VectorBackend` clients use async connection pools (`reqwest`/`tonic`/SQL pool) with no `Mutex`/`RwLock` held across `.await`; `InFlightGuard` (`ARC-012`) releases permits on drop. |
| `INV-03` / `ARC-002` (Zero ML on hot path) | `gap-ngc-vector` (`L4`), `gap-exec` (`L3`), and `gap-plan` (`L2`) contain zero ML model/runtime dependencies (`candle-*`, `ort`, `tokenizers`, `fastembed`, `gap-models`). |
| `INV-04` (Deterministic authz) | Embedding-space access and pre-filter derivation are pure Cedar policy evaluations over `(principal, action, space, context, policy_version)`. |
| `INV-05` (Filter before ranking) | Mandatory `tenant_id` + Cedar space/classification predicates are pushed into the vector query **before** ANN `topK` ranking (`VEC-008`). |
| `INV-07` (`T2` quarantine) | `T2` vector branches are read-only (`@sideEffect` forced to `UNKNOWN`, `GQL-032`), sandboxed/egress-guarded, and denied `Mutate` by default Cedar policy. |
| `INV-09` / `INV-19` (`TenantScope`) | `tenant_id` is mandatory in collection/partition routing, pre-filters, cursor signatures (`NGC-022`), and idempotency keys (`NGC-030`). |
| `INV-11` / `ADR-015` (Mutations) | `upsertPoints` / `deletePoints` follow `Mutate` -> `@sideEffect` -> `ApprovalProof` (`NGC-032`) -> `idempotency_key` (`NGC-030`) -> `AuditLog`. |
| `INV-12` (Deadlines & cancellation) | `CallContext.deadline_unix_ms` already has the gateway margin subtracted before dispatch (`RUN-030`); `gap-ngc-vector` enforces `ctx.deadline_unix_ms` and drops/cancels backend HTTP/gRPC/SQL calls on `CallScope.cancel` (`NGC-025`). |
| `INV-15` (No secret leakage) | `Vault` credentials never enter logs, traces, errors, or `Endpoint.uri` (`SEC-041`); `CallScope` redacts metadata. |
| `INV-18` (No N+1) | `QueryRequest.foreach` uses `gap_ngc_sdk::foreach` (`NGC-096`) and native batch search (`SearchBatchPoints` / Chroma multi-query) reporting accurate `Complete.upstream_calls` (`NGC-026`). |
| `ADR-001` / `GQL-004` | Valid GraphQL Sept 2025 SDL; all custom types auto-namespaced `<ns>_*`; zero reserved name collisions. |
| `ADR-010` (`ElementIndex` boundary) | `gap-index` (`L1`) remains strictly internal schema discovery; `gap-ngc-vector` (`L4`) handles external branch vector stores. |

---

## 5. Security & Threat Model Considerations

| Threat ID | Threat Vector | `DRAFT-M8-02` Mitigation |
|---|---|---|
| `TM-04` | **Confused deputy / token passthrough** | Client bearer token is stripped at `ConnectorLayer` (`SEC-011`); `gap-ngc-vector` authenticates to Qdrant/pgvector/Chroma exclusively via `Vault`-managed credentials (`SEC-040`, `NGC-080`). |
| `TM-05` | **Prompt injection via retrieved vector chunks** | Retrieved payloads carry `Provenance` (`T1`/`T2`), trigger `<gap:untrusted>` spotlighting in MCP/AG-UI facades (`SEC-083`, `CMP-007`), and feed Rule-of-Two `A` flag (`SEC-084`) so downstream mutations require human approval. |
| `TM-06` | **SSRF via vector store endpoint URLs** | Outbound HTTP/gRPC vector connections traverse `EgressGuard` (`SEC-075`), blocking loopback/RFC1918/metadata IPs unless explicitly allow-listed. |
| `TM-08` | **SQL / Qdrant filter injection** | `pgvector` uses parameterized `$1..$n` bindings and introspected column allow-lists (`CMP-050`); Qdrant/Chroma compile only typed `MetadataFilter` / `Expr` ASTs (`VEC-009`). |
| `TM-09` | **Cross-tenant vector leakage** | `tenant_id` pre-filter is unconditionally injected before ANN scoring; cursor tokens and cache keys bind `tenant_id` (`INV-09`, `INV-19`). |
| `TM-10` / `TM-21` | **Existence oracle / authorization-by-search** | Pre-filtering ensures denied spaces/tenants yield zero ANN candidates and never distort `topK` counts or score distributions; both unauthorized and unknown spaces fail identically with `PermissionDenied` (`GAP_FORBIDDEN`, `GQL-062`). |

---

## 6. Proposed M8 Verification & Gating Criteria

Per `ADR-021`, all metrics below are **Proposed M8 Verification Gates** (unmeasured until M8 implementation & `VER-030` runs):

1. **NGC Connector Kit Conformance (`NGC-091`, `VER-010`):** `gap-conformance --connector-kit` passes against `gap-ngc-vector` mock/container backends (Qdrant, pgvector, Chroma), verifying `Describe` SDL validity, `foreach` index ordering and partial-error isolation (`NGC-020`), `Complete.upstream_calls` N+1 audit (`VER-040`, `INV-18`), deadline cancellation (`INV-12`), idempotent `upsertPoints` (`NGC-030`), and finite-`f32` / dimension validation.
2. **Layering & License Gates (`ARC-001`, `ARC-002`, `ADR-002`):** `python3 tools/check_layers.py` passes (`gap-exec`/`gap-plan` zero ML reachability; `gap-ngc-vector` zero ML crate dependencies); `cargo deny check` passes with zero GPL/AGPL or duplicate `axum`/`hyper`/`prost`/`tower` versions.
3. **Security & Pre-Filter Property Matrix (`INV-05`, `INV-09`, `TM-05`, `TM-08`, `TM-09`):**
   - Property test (`proptest`, `VER-001`..): across mixed-tenant and mixed-classification points where high-similarity points belong to an unauthorized space/tenant, `searchVectors` pre-filter returns `K` authorized hits (not `0` or fewer hits from post-filter truncation) and zero cross-tenant points.
   - Injection test (`TM-08`): adversarial metadata filter keys/values never alter SQL AST or Qdrant filter semantics.
   - Canary-secret test (`TM-18`, `INV-15`): `Vault` vector DB API keys never appear in `NgcError`, logs, or `CallScope` debug strings.
4. **Performance Budget (`VER-030`):** Proposed M8 target: adapter marshaling + Cedar pre-filter overhead stays within the existing `1.0` typed execution-plane SLO (`<= 5 ms` p99 warm plan over backend network/ANN RTT, `spec/01-architecture.md` §8), verified by `criterion` microbenchmarks and load tests prior to promotion.

---

## 7. Deferred / Non-Goals & Impact on 1.0 Baseline

- **Zero impact on GAP `1.0` baseline:** `Draft / Proposed for v1.1 (M8)`; zero changes to `1.0` `spec/`, `docs/01-DECISIONS.md`, `proto/gap/ngc/v1/ngc.proto`, `work/work-packages.toml`, or `crates/`.
- **Explicit non-goals / deferred:**
  - Bundling local embedding inference (`fastembed`/`ort`/`candle`) inside `gap-ngc-vector` or `gap-exec` (permanently disallowed on the execution plane by `ARC-002` / `INV-03`).
  - Hybrid dense+sparse BM25 fusion across heterogeneous vector stores inside GAP engine memory (store-native hybrid RPCs may be exposed per-backend, while GAP's own `gap-index` remains dedicated to schema discovery).
  - Unstructured cross-branch vector joins (`@join` on floating-point vector similarity): joins remain exact-key `ADR-012` data-verified edges; compositional vector-to-entity chaining uses `DRAFT-M8-03` (`gap.pipeline`) with explicit `foreach` ID binding.
