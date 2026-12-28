# GAP Specification — 12 GraphQL-Native Dataflow & Task Bindings

Normative IDs `FLOW-*`. Rationale: `ADR-031` (memo: `docs/decisions/2026-11-21-m8-graphql-dataflow-pipeline.md`). Related: `ADR-001`, `ADR-003`, `ADR-009`, `ADR-011`, `ADR-012`, `ADR-015`, `ADR-016`, `ADR-018`, `ADR-019`, `ADR-021`, `ADR-023`, `ADR-025`.

---

## 1. Context & Thin-Tasks Boundary

GAP supports schema-time `@join` (`ADR-012`, `INV-06`, `RUN-020`) and durable Thin Tasks (`ADR-016`, `ADR-019`, `RUN-082`). **GraphQL-native bounded static dataflow** (`GapQuery.pipeline`, `GapMutation.runPipeline`, and `TaskStepInput.bindings` defined normatively in `spec/02-gap-ql.md` §3) enables single-round-trip deterministic composition without introducing non-GraphQL syntax (`ADR-001`) or an embedded scripting/workflow engine (`ADR-019`).

---

## 2. Normative Requirements (`FLOW-001`..`FLOW-013`)

- **FLOW-001 (Strict GraphQL Sept 2025 Compliance — `ADR-001`, `GQL-001`, `GQL-002`, `GQL-004`).**
  - All pipeline constructs MUST be valid GraphQL `September 2025 Edition` SDL under the reserved `gap` namespace (`spec/02-gap-ql.md` §3), parsed and validated by `apollo-compiler` with zero grammar extensions.
  - **Synchronous bounded read-only composition:** `GapQuery.pipeline(input: PipelineInput!): PipelineResult!` executes within the single HTTP/gRPC/MCP request, pinned to one `Arc<Snapshot>` (`INV-01`), sharing request `deadline` (`RUN-030`) and `GQL-041` cost budget.
  - **Synchronous/gated mutating composition:** `GapMutation.runPipeline(input: MutatingPipelineInput!): PipelineResult!` enforces `GQL-060` `operation_mode`, `@sideEffect`, `ApprovalProof`, `INPUT_REQUIRED` suspension returning `taskId`, `state: TaskState!`, and `pendingApproval: Approval` for `decideApproval`, and opt-in `MutatingPipelineInput.saga: Boolean = false` (`RUN-074`) — keeping `1.0` `@budget(ms, tokens, costUnits, failFast)` unchanged.
  - **Durable asynchronous task composition (`ADR-016`):** `SubmitTaskInput.saga: Boolean = false` and `TaskStepInput.{operation, persistedOperationId, bindings}` (`spec/02-gap-ql.md` §3) enable `Mutation.gap.submitTask` (`strategy: DAG | SEQUENTIAL`) to execute declarative inter-step data bindings with durable `TaskStore` checkpointing (`RUN-080`, `RUN-081`).
- **FLOW-002 (Preserving the `ADR-019` Thin-Tasks Boundary).**
  - A pipeline MUST be a **bounded, static, acyclic DAG** (`topological sort` validated before planning; cycles rejected with `GAP_VALIDATION_ERROR` / `GAP_CYCLE_UNBOUNDED`).
  - **Prohibited constructs:**
    1. Zero scripting languages (`Rhai`, JS, Lua, WebAssembly UDFs).
    2. Zero Turing-complete loops, unbounded iteration (`while`/`for`), or recursive nested pipelines (`gap.pipeline`, `gap.runPipeline`, and `gap.submitTask` are explicitly forbidden inside any `PipelineStepInput`).
    3. Zero dynamic operation-name selection or dynamic branch/space routing driven by step output values (`INV-01`, `RUN-011`, `spec/11-vector.md` `VEC-008`). Every step's target operation, persisted operation ID, or inline GAP-QL document MUST be statically declared as an inline AST literal in the request.
    4. Zero LLM/System-1 invocation inside pipeline planning or execution (`INV-03`, `ARC-002`).
- **FLOW-003 (Declarative Typed Bindings, Step Targets & Cardinality Modes).**
  - Each `PipelineStepInput` declares **exactly one** of `gapql: String` (inline GraphQL document with explicit selection set), `persistedOperationId: String` (64-char SHA-256 hex ID `GQL-061` of a registered persisted document including its selection set), or `operation: String` (statically named leaf/scalar operation or named registered persisted operation; object-returning fields such as `kb.searchVectors` MUST NOT be invoked via bare `operation` without a selection set or registered persisted doc so `AuthzLayer` can verify every projected field per `SEC-021`).
  - Each binding entry (`StepBindingInput`) declares:
    - `fromStep: ID!` (must reference an earlier step in `dependsOn` / topological order),
    - `path: String!` (restricted safe JSON-Pointer `RFC 6901` projection matching `^(/([A-Za-z0-9_.-]+|\[\*\]))+$`, e.g., `"/hits/[*]/id"` or `"/searchVectors/[*]/payload/ticketId"` — supporting only literal field names and `[*]` list projection segments, with no Turing-complete JSONPath filter scripts or regexes),
    - `toVar: String!` (must correspond to a declared GraphQL variable `$var` in the target step's operation/document),
    - `mode: BindingMode = VALUE` (`VALUE` = pass extracted scalar/object/list as single variable value; `FOREACH_ITEM` = treat extracted list as a batch of per-item keys mapped to `QueryRequest.foreach` per `FLOW-006`),
    - `onMissing: MissingBindingPolicy = SKIP` (`SKIP` = do not invoke downstream step if extracted value is `null` or empty list `[]`; `FAIL` = mark step failed; `PASS_NULL` = pass `null` if `$var` is nullable).
  - **Runtime type checking at `scalar JSON` boundaries:** When `path` traverses inside an untyped `scalar JSON` field (such as `kb_VectorSearchHit.payload` in `spec/11-vector.md`), `ExecLayer` validates the extracted runtime value against `$toVar`'s declared GraphQL input type before dispatch; missing/`null` values follow `onMissing`, whereas present values with incompatible runtime types (e.g., an object passed to `ID!`) fail the step deterministically with `GAP_TYPE_MISMATCH` (`onMissing: FAIL` -> step `FAILED`, never silently coerced).
- **FLOW-004 (Static AST Validation, Non-Recursion & `GQL-060` Enforcement).**
  - **Inline AST literal mandate (no structural `$var` parameterization):** `OperationLayer` MUST reject (`GAP_VALIDATION_ERROR`) any GraphQL request that parameterizes `PipelineInput`, `MutatingPipelineInput`, `PipelineStepInput`, `StepBindingInput`, or any structural field (`steps`, `id`, `dependsOn`, `operation`, `persistedOperationId`, `gapql`, `bindings`, `fromStep`, `path`, `toVar`, `mode`, `onMissing`, `failFast`, `saga`) via GraphQL `$var` variables. All structural pipeline fields MUST appear as inline AST literals, preserving `ADR-009` §6 `PlanCacheKey` invariance, `GQL-041` AST cost bounding, and `GQL-060` safelist integrity. Only `PipelineStepInput.variables` may reference GraphQL `$var` variables, and `AuthzLayer` inspects coerced runtime variables on every request (never skipped on plan-cache hit).
  - **Type & schema validation:** `OperationLayer` parses every step's `gapql` or `persistedOperationId` against `snapshot.schema` *before* `AuthzLayer` and `PlanLayer`, validating variable compatibility (`GQL-002`, `422` pre-execution error `GAP_TYPE_MISMATCH` on statically incompatible segments up to any `scalar JSON` boundary).
  - **Strict `GQL-060` & anti-recursion enforcement:** `OperationLayer` MUST reject (`GAP_OPERATION_NOT_ALLOWED`) any step whose `gapql`, `operation`, or `persistedOperationId` references `gap.pipeline`, `gap.runPipeline`, or `gap.submitTask` (preventing exponential `16^D` step amplification). `Query.gap.pipeline` MUST reject any step containing a `Mutation`. In `hybrid` mode, `runPipeline` / `submitTask` containing mutations MUST only reference registered `persistedOperationId` (`GQL-061`); in `safelist` mode, the outer pipeline document itself (and/or every step operation per policy) MUST be registered.
- **FLOW-005 (Variable-Independent `PipelinePlan`, `ADR-009` §6 Cacheability & Multiplicative `GQL-041` Cost).**
  - `PlanLayer` compiles `gap.pipeline` / `runPipeline` into an extended `PlanNode` graph (`Parallel`, `Sequence`, `DataflowBind` / `BatchBind` nodes) sorted deterministically by topological wave and `(step_id, branch_id, op_id)` (`RUN-013`).
  - **Cache invariance (`ADR-009` §6, `RUN-014`):** Because all structural fields (`steps`, `bindings`, targets) are inline AST literals (`FLOW-004`), `PipelinePlan` and its `plan_hash` remain **100% variable-independent and data-independent**, caching directly under `(tenant_id, policy_version, snapshot.branch_set_hash, normalized_query_hash, variable_shape_hash)`. Per-request session `AuthzContext.risk_score`, `taintedDataflow`, and dynamic `GateNode` / `ApprovalProof` checks execute **per request** in `AuthzLayer` **outside** the shared cached `PipelinePlan` entry.
  - **Pre-execution Cost & Multiplicative Fan-Out Ceiling (`GQL-041`, `RUN-005`):** Before step 1 executes, `PlanLayer` computes per-step fanout recursively in topological order: `effective_fanout(s) = 1` if *s* has no `FOREACH_ITEM` incoming edges, else `min(limits.max_pipeline_fanout, prod_{e in incoming_foreach(s)} min(producer_list_bound(e), limits.max_pipeline_fanout))` (default `limits.max_pipeline_fanout = 1000`, `limits.max_pipeline_steps = 16`). Total pipeline cost is bounded as `outer_ast_cost + sum_s (effective_fanout(s) * step_cost(s))`. Exceeding `budget.costUnits`, `limits.max_cost_units`, `max_pipeline_steps`, or `max_pipeline_fanout` rejects the request before any branch call (`GAP_COMPLEXITY_EXCEEDED` / `GAP_BUDGET_EXCEEDED`).
- **FLOW-006 (Batched `FOREACH_ITEM` Execution — Anti-N+1 `INV-18`, `RUN-020`).**
  - When a `FOREACH_ITEM` binding receives a list of `N` extracted items from step `A`, `ExecLayer` MUST:
    1. Drop `null` items (`RUN-020`),
    2. Deduplicate values by canonical RFC 8785 JCS equality (`NGC-096`),
    3. Reject or truncate deterministically if `unique_items > limits.max_pipeline_fanout` (`GAP_JOIN_LIMIT_EXCEEDED`),
    4. Chunk into batches of `chunk = min(target_branch.max_batch_size, 1000)` and dispatch **one `QueryRequest.foreach` per chunk** (`upstream_calls <= ceil(unique_items / chunk)`, `INV-18`), never `N` sequential calls,
    5. Collect per-key GraphQL `data` responses into `PipelineStepResult.data` as an ordered JSON array `[ { ... }, ... ]` aligned 1:1 with the deduplicated unique key batch (never doubly-nested arrays-of-arrays), attributing per-index failures cleanly (`NGC-020`, `RUN-024`).
  - **No unbatchable silent N+1 (`allow_per_key_fallback = false` default):** `allow_per_key_fallback` defaults strictly to `false` (`INV-18`). If a `FOREACH_ITEM` consumer targets a branch with `limits.max_batch_size == 0` (`NGC-015`), planning MUST fail (`GAP_JOIN_NOT_BATCHABLE`) unless explicitly opted in by operator policy (`allow_per_key_fallback = true`, tightly capped at `<= 16` unique items per step), which MUST record an explicit `"per_key_fallback_used": true` audit marker and emit a `PlanExplanation.warnings` diagnostic.
  - **Composition with `spec/11-vector.md`:** Because `gap-ngc-vector` (`VEC-007`) implements `foreach_batch = true`, pipelines binding `searchVectors` hit IDs into downstream `getPoints` or SQL/REST `FOREACH_ITEM` steps execute with bounded `ceil(unique_items / chunk)` upstream calls.
- **FLOW-007 (Per-Step Cedar Authorization Before Step 1 — `INV-04`, `SEC-021`, `TM-21`).**
  - `AuthzLayer` evaluates Cedar (`Discover`, `Execute`, `Traverse`, `Mutate`, `SubmitTask`) across **every step and every projected field** of the pipeline DAG *before* step 1 executes (`INV-04`, `SEC-021`), intersecting principal delegation chains (`SEC-012`) and inspecting coerced runtime step variables (such as `space` in `spec/11-vector.md` `searchVectors`).
  - A principal who lacks permission on step 2 or any RHS bound field fails deterministically before step 1 leaks upstream work (`TM-21`), with generic `GAP_FORBIDDEN` (`SEC-023`, `GQL-062` no existence oracle).
- **FLOW-008 (Deterministic Cross-Step Rule-of-Two Taint & Session Risk — `SEC-084`, `TM-05`, `INV-11`).**
  - Dataflow within a single request or across split requests MUST NOT launder untrusted content (`TM-05`) past `SEC-084`'s Rule-of-Two.
  - **Session tracking & `contextId` anti-evasion:** `PipelineInput` and `MutatingPipelineInput` accept optional `contextId: String` matching `SessionRiskTracker` (`(tenant, principal_id, context_id)`). When `contextId` is omitted, the gateway derives a deterministic fallback key from `(tenant, principal_id, auth_session_or_connection_id)` (never a fresh random UUID per request). Both `Query.gap.pipeline` and `Mutation.gap.runPipeline` commit `SessionRiskTracker` flags monotonically within the TTL window, and caller-supplied `contextId` rotation MUST NOT reset or downgrade an active `A`/`B`/`riskScore >= 100` flag tracked on the authenticated principal session.
  - **Static DAG taint propagation:** `AuthzLayer` / `PlanLayer` computes a static deterministic taint graph across pipeline steps using pinned `Snapshot` metadata (`BranchDescriptor.trust` and `OperationDescriptor` `classification`):
    - **Flag `A` (Untrusted Input):** Set if any ancestor step along a dataflow edge touches a `T1` or `T2` branch (e.g., a `T2` REST branch or `T1`/`T2` `gap-ngc-vector` `searchVectors` corpus returning chunk text) or any field tagged untrusted.
    - **Flag `B` (Sensitive Data):** Set if any ancestor step or active session touches `classification >= "confidential"` (`pii`, `confidential`, `restricted`).
    - **Flag `C` (Side Effect):** Set if a step is a `Mutation` (`@sideEffect(level != NONE)`).
  - **Universal `A -> C` escalation (including `REVERSIBLE` writes):** If for any mutating step *S* (whether `REVERSIBLE` such as `spec/11-vector.md` `upsertPoints`, `IRREVERSIBLE`, or `UNKNOWN`), either `A ∧ B ∧ C` holds across the DAG/session **or** a direct `A -> C` dataflow edge binds `T1`/`T2` untrusted producer output into *S*'s arguments:
    1. `AuthzContext.risk_score` and Cedar context attribute `taintedDataflow: Bool` (`true` on direct `A -> C` binding) escalate deterministically per request in `AuthzLayer`, forcing Cedar (`forbid-mutate-rule-of-two-high-risk` / `taintedDataflow` forbid rule when `!(context.approved && context.approverIsDifferent)`) to deny direct execution in `Query.gap.pipeline` and suspend `Mutation.gap.runPipeline` / `submitTask` at `INPUT_REQUIRED` (`ApprovalProof`, `INV-11`, `RUN-071`), returning `PipelineResult { taskId, state: INPUT_REQUIRED, pendingApproval, ... }` for `Mutation.gap.decideApproval(taskId, approvalId, ...)`.
    2. Deterministic approval summaries (`RUN-071`, `SEC-085`) show the redacted bound template parameters without executing model-generated text.
- **FLOW-009 (Partial Error Semantics — `GQL-051`, `RUN-024`).**
  - Default `onError = PARTIAL`: if step *A* fails on branch `b1`, all downstream steps with an unmet dependency on *A* are deterministically skipped with `state = SKIPPED` (no downstream connector call), `PipelineResult.partial = true`, `extensions.gap.partial = true`, and `errors[]` includes per-step `path` entries (`GQL-051`). Independent parallel branches continue unless `@budget(failFast: true)` (`RUN-024`) cancels remaining waves.
  - For `FOREACH_ITEM` batches, per-index failures inside `RowSetChunk.error` (`NGC-020`) propagate cleanly to affected output indices while preserving valid indices (`RUN-024`).
- **FLOW-010 (Deadlines, Cancellation & Bulkheads — `INV-12`, `RUN-030`, `RUN-031`, `RUN-032`).**
  - Every wave receives `deadline = min(request.deadline - margin, now + branch.default_timeout)` (`RUN-030`); if wave 1 exhausts the remaining budget, wave 2 does not start and emits `GAP_DEADLINE_EXCEEDED` while retaining completed step results (unless `failFast`).
  - Client disconnect or `cancelTask` fires the shared `CancellationToken`, dropping in-flight futures (`RAII` `InFlightGuard` release, `ARC-012`) and cancelling downstream NGC calls within 50 ms (`RUN-031`).
- **FLOW-011 (Mutations, `ApprovalProof` & Saga Preservation — `ADR-015`, `RUN-070`..`RUN-074`).**
  - Mutating pipelines inside `Mutation.gap.runPipeline` or `submitTask` MUST preserve per-step `idempotency_key` derivation (`<pipeline_idempotency_key>:<step_id>`), `@sideEffect` / `ApprovalProof` gating (`NGC-032`), and opt-in `saga: true` (on `MutatingPipelineInput` / `SubmitTaskInput`) reverse-order `@compensate` execution on step *k* failure (`RUN-074`) with explicit `FAILED(needs_manual_intervention)` reporting on compensation failure. No distributed 2PC/ACID atomicity is claimed (`ADR-015`).
- **FLOW-012 (Execution Receipt & Audit Integration — `INV-14`, `spec/10-receipts.md`).**
  - Every pipeline execution logs audit records (`SEC-090`) and, when `extensions.gap.features: ["executionReceipt"]` is requested (`REC-006`, `REC-009`), emits a single `GapExecutionReceipt` VC binding `planHash` and the deterministic array of all executed `(branchUid, operationId, specHash, pinnedDescHash, operationDescHash)` tuples (plus `approvalProofRef` if gated and `taintSummary`), without exposing raw step payloads or Cedar rule IDs (`INV-15`, `SEC-023`).
- **FLOW-013 (Confluent Bounded Tree-Fold for Multi-Chunk `FOREACH_ITEM` Batches — `ADR-044`, `INV-02`, `RUN-015`).**
  - When a pure-read `FOREACH_ITEM` pipeline step spans multiple `QueryRequest.foreach` chunks, `ExecLayer` MUST execute chunks concurrently up to `limits.max_parallel_fetches` without mutexes/locks on the request hot path (`INV-02`), bound chunk evaluation with deterministic cost/gas limits, and fold per-chunk results via an associative binary tree reduction (`bend_tree_map_reduce`) preserving bit-identical output item ordering, error ordering (`fail_fast` left-to-right precedence), and cost totals regardless of async chunk completion order.

---

## 3. Illustrative Pipeline Query (Informative)

Authoritative built-in SDL types (`BindingMode`, `MissingBindingPolicy`, `PipelineStepStatus`, `StepBindingInput`, `PipelineStepInput`, `PipelineInput`, `MutatingPipelineInput`, `PipelineStepResult`, `PipelineResult`, `GapQuery.pipeline`, `GapMutation.runPipeline`, `SubmitTaskInput.saga`, `TaskStepInput.{operation, persistedOperationId, bindings}`) live in `spec/02-gap-ql.md` §3.

```graphql
query VectorThenOrders($vec: [Float!]!) @budget(ms: 3000, costUnits: 500) {
  gap {
    pipeline(input: {
      steps: [
        {
          id: "s1"
          gapql: "query ($vec: [Float!]!) { searchVectors(input: { space: \"tickets\", vector: $vec, topK: 10 }) { id payload } }"
          variables: { vec: $vec }
        },
        {
          id: "s2"
          dependsOn: ["s1"]
          gapql: "query ($ticketId: ID!) { orders_byTicket(ticketId: $ticketId) { id status } }"
          bindings: [
            { fromStep: "s1", path: "/searchVectors/[*]/payload/ticketId", toVar: "ticketId", mode: FOREACH_ITEM, onMissing: SKIP }
          ]
        }
      ]
    }) {
      state
      partial
      steps { id status data errors { code message } }
    }
  }
}
```

---

## 4. Security & Threat Model Alignment

| Threat Vector | Dataflow Pipeline Mitigation | Threat Model Ref |
|---|---|---|
| **Dataflow-laundered prompt injection** (step 1 reads `T1`/`T2` text -> step 2 mutates, or split across requests) | Deterministic cross-step Rule-of-Two (`SEC-084`) taint propagation (`A`, `taintedDataflow: Bool`) escalates `AuthzContext` for any `Mutate` step (including `REVERSIBLE` writes) and forces `INPUT_REQUIRED` `ApprovalProof` (`FLOW-008`, `INV-11`); `SessionRiskTracker` prevents `contextId` split-request evasion. | `TM-05` |
| **Fan-out / DAG / recursive DoS amplification** | Hard pre-execution bounds on `max_pipeline_steps`, `max_pipeline_fanout`, multiplicative `GQL-041` cost, inline AST literal structural validation (`FLOW-004`), and ban on recursive `gap.pipeline`/`runPipeline`/`submitTask` (`FLOW-002`, `FLOW-004`). | `TM-11` |
| **Unapproved or replayed pipeline mutation** | Every mutating step passes Cedar `Mutate` + `ApprovalProof` (`NGC-032`) + deterministic per-step `idempotency_key` (`NGC-030`, `RUN-072`). | `TM-15` / `TM-16` |
| **Authorization bypass across steps** | `AuthzLayer` authorizes every step and projected field before step 1 executes (`FLOW-007`, `SEC-021`); hidden fields yield identical validation errors to unknown fields (`GQL-062`, `TM-10`). | `TM-21` |
| **Stale policy across cached pipeline plans** | `policy_version` is part of the `PipelinePlan` cache key (`ADR-009` §6, `RUN-014`); policy reload invalidates cached plans immediately. | `TM-22` |
| **Peer loops when delegating steps** | `TaskStepInput.delegate` and cross-node pipeline steps propagate `hop_count + 1` and `trace_path` (`INV-20`, `NGC-042`). | `TM-20` |

---

## 5. Verification & Non-Goals

Per `ADR-021`, all metrics are Targets/Gates until benchmarked (`VER-030`):
1. **GraphQL Profile & Determinism (`GQL-001`, `RUN-013`, `VER-001`+):** Parse/validation tests confirming valid `September 2025` SDL (`apollo-compiler`), rejection of cycles, structural `$var` parameterization, recursive pipeline steps, `scalar JSON` runtime type mismatches, and mutations in `Query.gap.pipeline`; determinism property test confirming `plan_hash` invariance across reordered steps and variable values.
2. **Anti-N+1 & Cost Ceiling Audit (`INV-18`, `VER-040`, `GQL-041`):** 1,000-item `FOREACH_ITEM` binding verifies `Complete.upstream_calls <= ceil(unique_non_null / max_batch_size)` and `allow_per_key_fallback = false` default; oversized fanout rejects pre-execution with `0` upstream branch calls (`RUN-005`).
3. **Rule-of-Two Security Matrix (`TM-05`, `TM-21`, `SEC-084`):** Cross-step `T1`/`T2` -> `Mutate` triggers `INPUT_REQUIRED`, rotated `contextId` cannot clear `SessionRiskTracker`, and denied step 2 fails before step 1 executes.
4. **Partial Error, Deadline, Cancellation & Saga (`RUN-024`, `RUN-030`, `RUN-031`, `RUN-074`, `VER-051`):** Downstream skip on upstream failure, cancellation `< 50 ms`, and reverse-order `@compensate` on saga failure; `GAP-Bench` multi-hop vs multi-turn evaluation (`VER-042`).

**Explicit non-goals (`ADR-019`):** Embedded scripting engines (`Rhai`, Lua, JS), conditional runtime branching (`if`/`else`/`while`/`for`), recursive sub-pipelines, `TOURNAMENT` S1 voting (`ADR-016`/`019`/`025`, distinct from `spec/13-federation.md`), and distributed 2PC/ACID atomicity.

**M22 Cross-Reference (`ADR-064`):** Pipeline and async task steps producing or consuming binary media payloads exchange `ArtifactRef` envelopes (`MED-001`..`MED-003`), resumable `MediaProgressCheckpoint` updates (`MED-004`), and `CostBudgetCap` checks (`MED-005`) as specified in `spec/23-media-artifacts.md`.
