# GAP Specification — 11 Vector Store NGC Adapter (`gap-ngc-vector`)

Normative IDs `VEC-*`. Rationale: `ADR-030` (memo: `docs/decisions/2026-11-21-m8-ngc-vector.md`). Related: `ADR-001`, `ADR-002`, `ADR-003`, `ADR-006`, `ADR-010`, `ADR-012`, `ADR-013`, `ADR-014`, `ADR-015`, `ADR-018`, `ADR-020`, `ADR-021`, `ADR-024`.

---

## 1. Context & Architectural Boundary

`crates/gap-index` (`L1`) remains strictly an internal discovery-plane `ElementSearch` index (`ADR-010`). `adapters/gap-ngc-vector` (`L4`) is a typed branch data connector implementing `gap_ngc_sdk::Connector` for external vector stores (**Qdrant**, **PostgreSQL `pgvector`**, and **Chroma**) while strictly preserving `ARC-002` / `INV-03` (zero ML dependencies on the execution plane).

---

## 2. Normative Requirements (`VEC-001`..`VEC-012`)

- **VEC-001 (Crate Placement, Layering & License Compliance — `ARC-001`, `ARC-002`, `ADR-002`).**
  - Add `adapters/gap-ngc-vector` at **Layer `L4`** implementing `gap_ngc_sdk::Connector` (`L2`).
  - Crate MUST declare `#![forbid(unsafe_code)]` and `#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::todo, clippy::unimplemented)]` (`ARC-003`).
  - Crate MUST NOT depend (directly or transitively) on `gap-models`, `gap-route`, `gap-s1`, `candle-*`, `ort`, `tokenizers`, or `fastembed` (`ARC-002`, `INV-03`), nor on any GPL/AGPL client crate (`ADR-002`). Backend drivers use workspace-compatible Apache-2.0/MIT crates (`tonic` + `prost` for Qdrant gRPC, `reqwest` + `serde_json` for Qdrant REST / Chroma HTTP, and parameterized PostgreSQL driver over `rustls` for `pgvector`).
- **VEC-002 (Pluggable `VectorBackend` Trait).** Internalize backend differences behind an async, cancellation-safe `VectorBackend` trait inside `gap-ngc-vector`:
  - `QdrantBackend` (gRPC `qdrant.Points` or REST via `EgressGuard`; native `SearchBatchPoints` for `foreach`).
  - `PgVectorBackend` (parameterized `$1..$n` SQL over `vector` / `halfvec` columns, `<=>` cosine / `<->` L2 / `<#>` inner product; never string-interpolated SQL per `CMP-050` / `TM-08`).
  - `ChromaBackend` (Chroma HTTP API via `EgressGuard`; native multi-vector `query_embeddings` batching mapped by `foreach_index`).
- **VEC-003 (Wire Protocol Evolution — `spec/00-conventions.md` §9, `ADR-024`).**
  - On wire `"gap/0.1"` (`proto/gap/ngc/v1/ngc.proto`), `gap-ngc-vector` reports `Protocol::CUSTOM` (with `meta.node_categories` / `annotations` advertising `"vector_backend": "qdrant|pgvector|chroma"`), preserving bit-exact compatibility with the `1.0` `ngc.proto` golden contract.
  - In `v1.1` (`gap/0.2` or additive proto extension), `Protocol::VECTOR = 10` MAY be appended as a non-breaking enum value (`spec/00-conventions.md` §9; never reusing field/enum numbers `1..9`).
- **VEC-004 (Typed GraphQL SDL Surface — `ADR-001`, `GQL-004`, `RUN-009`).**
  - All branch-authored named types are auto-namespaced by `gap-snapshot` (`RUN-009`) as `<ns>_<Name>` (e.g., `kb_VectorPoint`, `kb_VectorSearchHit`, `kb_VectorSearchInput`, `kb_DistanceMetric`, `kb_MetadataFilter`), avoiding reserved names (`gap`, `__search`, `__metaGraph`).
  - **Query Operations (`OpKind::Query`, `@sideEffect(level: NONE)`):**
    - `searchVectors(input: <ns>_VectorSearchInput!): [<ns>_VectorSearchHit!]!` (or Relay-style connection with `Cursor` bound per `NGC-022`).
    - `getPoints(space: String!, ids: [ID!]!, includePayload: Boolean = true, includeVector: Boolean = false): [<ns>_VectorPoint!]!`.
  - **Mutation Operations (`OpKind::Mutation`, `ADR-015`, `NGC-030`, `NGC-031`):**
    - `upsertPoints(input: <ns>_VectorUpsertInput!): <ns>_UpsertResult!` (`@sideEffect(level: REVERSIBLE, idempotent: true)` when deterministic IDs + `@compensate` snapshot/delete are configured, else `UNKNOWN`).
    - `deletePoints(space: String!, ids: [ID!]!, filter: <ns>_MetadataFilter): <ns>_DeleteResult!` (`@sideEffect(level: IRREVERSIBLE)` by default unless soft-delete compensation is declared).
    - Mutations honor `ctx.idempotency_key` (`NGC-030`) and `MutateRequest.dry_run` (`NGC-031`, e.g., counting/validating target IDs inside a rolled-back SQL transaction or read pre-check without mutating store state; returning `UNIMPLEMENTED` when a backend cannot dry-run a filter delete).
- **VEC-005 (Deterministic Vector Input Validation).** Before issuing any upstream backend call, `gap-ngc-vector` MUST validate:
  1. Target `space` exists in the connector's declared space catalog (`Describe`); because `NgcErrorInfo` maps `PermissionDenied -> GAP_FORBIDDEN` and `NotFound -> GAP_BRANCH_ERROR`, **both** unknown spaces and unauthorized spaces MUST fail with a single uniform `NgcErrorCode::PermissionDenied` (`GAP_FORBIDDEN`) with a generic redacted message, eliminating any space-existence oracle (`GQL-062`, `TM-10`).
  2. `vector.len() == space.dimension` (`INVALID_ARGUMENT` -> `GAP_VALIDATION_ERROR`, `NGC-063`).
  3. Every element `v` in `vector` satisfies `v.is_finite()` **after** `f64 -> f32` narrowing (`(v as f32).is_finite()` — catching GraphQL `Float` values such as `1e40` that are finite in `f64` yet overflow to `f32::INFINITY`), preventing JSON/protobuf serialization failures (`NGC-094`) and NaN/Inf distance corruption. When `minScore` is provided, it MUST likewise satisfy `min_score.is_finite()` and `(min_score as f32).is_finite()`.
  4. `topK` is bounded (`1 <= topK <= limits.max_page_size`, default cap `100`).
- **VEC-006 (Text-to-Vector Boundary — `ARC-002`, `INV-03`).**
  - **Recommended Default (`searchVectors`):** Accepts explicit `vector: [Float!]!` only. Embedding generation occurs either on the client/agent side, via an explicit upstream embedding-API branch call composed ahead of `searchVectors` (e.g., inside `spec/12-pipeline.md` `gap.pipeline`), or via the discovery plane (`gap-models`) *outside* `gap-exec`.
  - **Optional Backend Inference (`searchByText`):** Where an external vector store natively hosts server-side embedding (e.g., Qdrant inference API or Chroma server-side embedding function), `gap-ngc-vector` MAY expose a separate `searchByText(space: String!, queryText: String!, ...)` operation annotated with `@cost(weight: ...)` reflecting remote inference cost and setting the optional `Provenance.embeddingOwner` field (`"upstream_backend"`, `spec/02-gap-ql.md` §3). Even in this mode, `gap-ngc-vector`, `gap-exec`, and `gap-plan` carry **zero** local ML weights or ML runtime crates (`ARC-002`).
- **VEC-007 (Batched `foreach` & N+1 Prevention — `INV-18`, `NGC-020`, `NGC-096`).**
  - `Describe` advertises `capabilities.foreach_batch = true` and `limits.max_batch_size > 0` (e.g., `64`–`256` depending on backend).
  - `QueryRequest.foreach` executes via `gap_ngc_sdk::foreach` (`NGC-096`): deduplicating canonical variable sets, chunking to `max_batch_size`, mapping Qdrant `SearchBatchPoints` / Chroma batched `query_embeddings` (`upstream_calls <= ceil(unique_keys / chunk)`), or bounded concurrent/batched `pgvector` queries with honest `Complete.upstream_calls` (`NGC-026`, `CMP-015`).
  - Enables `spec/12-pipeline.md` pipelines and `@join` RHS lookups against vector stores without N+1 amplification.
- **VEC-008 (Cedar Authorization on Embedding Spaces & Mandatory Pre-Filtering — `SEC-020`..`SEC-024`, `INV-05`, `INV-09`, `TM-21`).**
  - **Cedar Schema & `policies/default.cedar` Compatibility:** `policies/schema.cedarschema` models embedding spaces via `Operation` / `Element` attributes (`branch`, `classification`, `group`, `sideEffect`, plus `space`) and an `EmbeddingSpace in [Branch]` entity carrying `{ id, tenant, trust, sideEffect, classification, status }` (with `sideEffect = "NONE"` for read-only search spaces / per-operation `Operation` checks, plus explicit `EmbeddingSpace` Cedar policy rules) under actions `Discover`, `Execute`, and `Mutate`.
  - **Static `space` Binding Requirement:** When composed with `spec/12-pipeline.md` (`gap.pipeline` / `runPipeline`), `space` MUST be statically provided (never dynamically bound from an untrusted prior step output via `StepBindingInput`), guaranteeing `AuthzLayer` resolves space-level Cedar policies deterministically before step 1 (`INV-04`, `TM-21`).
  - **Mandatory Pre-Filter Pushdown (`INV-05`, `TM-21`):** Post-filtering ANN `topK` results in the gateway leaks existence/scores and collapses recall when unauthorized points dominate the top `K`. Respecting `NGC-082` (connectors at `L4` never evaluate Cedar policies directly):
    1. `AuthzLayer` (`L2`) evaluates Cedar deterministically for the requested `(principal, action, space, context, policy_version)` *before* planning/connector dispatch (`INV-04`), and `AuthzLayer`/`PlanLayer` compiles any Cedar classification or metadata/row-level predicates into `QueryRequest.predicate` (`Expr` AST).
    2. `gap-ngc-vector` (`L4`) unconditionally injects a **mandatory structural pre-filter** constraining `tenant_id == ctx.tenant_id` (`INV-09`) AND compiles `QueryRequest.predicate` + `<ns>_MetadataFilter` **into the backend vector index query before ANN scoring** (Qdrant `Filter.must`, PostgreSQL `WHERE tenant_id = $1 AND ...`, Chroma `where: { "$and": [...] }`).
    3. If a backend driver cannot enforce native pre-filtering for a given space/index layout, `gap-ngc-vector` MUST fail closed (`FAILED_PRECONDITION`) rather than falling back to post-filtering (`INV-05`).
- **VEC-009 (Safe Predicate Compilation — `NGC-023`, `TM-08`, `CMP-050`).**
  - `QueryRequest.predicate` (structural `Expr` AST using `PredicateOp`) and `<ns>_MetadataFilter` input objects are compiled exclusively against an introspected field allow-list (`space.metadata_schema`) into parameterized queries (`pgvector` `$n` bind parameters) or typed backend structs (Qdrant `FieldCondition` / Chroma JSON filter object). Raw filter strings or raw SQL fragments from callers are strictly rejected (`INVALID_ARGUMENT`).
- **VEC-010 (Credentials & Egress Hardening — `SEC-011`, `SEC-040`, `SEC-075`, `NGC-080`).**
  - Client bearer tokens MUST NEVER be forwarded to Qdrant/pgvector/Chroma (`SEC-011`). Vector DB API keys, mTLS certs, and DB passwords are fetched from `Vault` (`SEC-040`, held in `SecretBox`, zeroized, never logged).
  - All outbound HTTP/gRPC connections to remote vector stores MUST pass through `EgressGuard` (`SEC-075`, DNS pinning, private/metadata IP block unless explicitly allow-listed in `egress.allow[]`).
- **VEC-011 (Untrusted Content Provenance & Rule-of-Two — `SEC-083`, `SEC-084`, `TM-05`, `CMP-007`).**
  - Retrieved `payload` text/metadata from `T1` or `T2` vector branches is tagged `Untrusted` with `provenance.trust`. Facades (`gap-mcp`, `gap-agui`) spotlight `T2` (and configured `T1`) vector chunks inside `<gap:untrusted source="branch/searchVectors">...</gap:untrusted>` (`CMP-007`, `CMP-028`).
  - Consuming vector payloads sets session/pipeline Rule-of-Two flag `A = ingested untrusted content` (and `B` if `classification >= confidential`), triggering `INPUT_REQUIRED` when `A ∧ B ∧ C` holds across the pipeline/session OR when `FLOW-008` / Cedar policy escalates direct `A -> C` dataflow from `T1`/`T2` chunks into any `Mutate` step (including `REVERSIBLE` writes such as `upsertPoints`).
- **VEC-012 (Error Clamping & Size Bounds — `NGC-027`, `NGC-061`, `NGC-063`, `INV-15`).**
  - Upstream driver errors (SQL state, Qdrant status, Chroma HTTP body) MUST map 1:1 via `NgcErrorInfo` (`NGC-063`), clamping messages `<= 300` chars and redacting hostnames, connection strings, and API keys (`INV-15`).
  - `includeVector` defaults to `false` to prevent multi-megabyte float-array token blowups; `limits.max_response_bytes` truncation (`NGC-027`) applies strictly.

---

## 3. Illustrative Branch GraphQL SDL (Informative)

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

## 4. Security & Threat Model Alignment

| Threat Vector | Vector Adapter Mitigation | Threat Model Ref |
|---|---|---|
| **Confused deputy / token passthrough** | Client bearer token stripped at `ConnectorLayer` (`SEC-011`); `gap-ngc-vector` authenticates exclusively via `Vault`-managed credentials (`SEC-040`, `NGC-080`). | `TM-04` |
| **Prompt injection via retrieved vector chunks** | Retrieved payloads carry `Provenance` (`T1`/`T2`), trigger `<gap:untrusted>` spotlighting in MCP/AG-UI facades (`SEC-083`, `CMP-007`), and feed Rule-of-Two `A` (`SEC-084`). | `TM-05` |
| **SSRF via vector store endpoint URLs** | Outbound HTTP/gRPC connections traverse `EgressGuard` (`SEC-075`), blocking loopback/RFC1918/metadata IPs unless explicitly allow-listed. | `TM-06` |
| **SQL / Qdrant filter injection** | `pgvector` uses parameterized `$1..$n` bindings and introspected column allow-lists (`CMP-050`); Qdrant/Chroma compile only typed `MetadataFilter` / `Expr` ASTs (`VEC-009`). | `TM-08` |
| **Cross-tenant vector leakage** | `tenant_id` pre-filter unconditionally injected before ANN scoring; cursor tokens and cache keys bind `tenant_id` (`INV-09`, `INV-19`). | `TM-09` |
| **Existence oracle / authorization-by-search** | Pre-filtering ensures denied spaces/tenants yield zero ANN candidates; both unauthorized and unknown spaces fail identically with `PermissionDenied` (`GAP_FORBIDDEN`, `GQL-062`). | `TM-10` / `TM-21` |

---

## 5. Verification & Non-Goals

Per `ADR-021`, all quantitative metrics are Targets/Gates until measured (`VER-030`):
1. **NGC Connector Kit Conformance (`NGC-091`, `VER-010`):** `gap-conformance` passes against `gap-ngc-vector` backends (Qdrant, pgvector, Chroma), verifying `Describe` SDL, `foreach` index ordering and partial-error isolation (`NGC-020`), `Complete.upstream_calls` (`VER-040`, `INV-18`), deadline cancellation (`INV-12`), idempotent `upsertPoints` (`NGC-030`), and finite-`f32` / dimension validation.
2. **Layering & License Gates (`ARC-001`, `ARC-002`, `ADR-002`):** `tools/check_layers.py` (`gap-ngc-vector` zero ML dependencies) and `cargo deny check` pass cleanly.
3. **Security & Pre-Filter Property Matrix (`INV-05`, `INV-09`, `TM-05`, `TM-08`, `TM-09`):** `proptest` (`VER-001`+) verifies pre-filtering returns `K` authorized hits even when top raw ANN vectors are unauthorized, zero cross-tenant leaks, injection immunity, and canary-secret redaction (`TM-18`).
4. **Performance Target (`VER-030`):** Adapter marshaling + Cedar pre-filter overhead target `<= 5 ms` p99 warm plan over backend RTT (`spec/01-architecture.md` §8), verified via `criterion` microbenchmarks.

**Explicit non-goals:** Local embedding inference inside `gap-ngc-vector`/`gap-exec` (`ARC-002`), hybrid dense+sparse fusion across heterogeneous stores in gateway memory, and unstructured `@join` over floating-point vector similarity (use `spec/12-pipeline.md` `gap.pipeline` with `FOREACH_ITEM`).
