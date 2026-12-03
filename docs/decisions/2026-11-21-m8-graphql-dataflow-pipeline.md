# Draft Architecture / ADR (v1.1 / M8): GraphQL-Native Dataflow & Task Bindings (`DRAFT-M8-03`)

- **Date:** `2026-11-21`
- **Status:** Accepted (`ADR-031`; promoted to `spec/12-pipeline.md`, `WP-M8-01`)
- **Draft ID:** `DRAFT-M8-03`
- **Related ADRs:** `ADR-001`, `ADR-003`, `ADR-009`, `ADR-011`, `ADR-012`, `ADR-015`, `ADR-016`, `ADR-018`, `ADR-019`, `ADR-021`, `ADR-023`, `ADR-025`
- **Normative Anchors & Invariants:** `INV-01`, `INV-02`, `INV-03`, `INV-04`, `INV-06`, `INV-07`, `INV-09`, `INV-11`, `INV-12`, `INV-13`, `INV-14`, `INV-15`, `INV-18`, `INV-20`; `ARC-001`, `ARC-002`; `GQL-001`, `GQL-002`, `GQL-004`, `GQL-040`, `GQL-041`, `GQL-051`, `GQL-060`; `NGC-015`, `NGC-020`, `NGC-030`, `NGC-032`; `RUN-005`, `RUN-010`..`RUN-015`, `RUN-020`..`RUN-024`, `RUN-030`, `RUN-031`, `RUN-070`..`RUN-075`, `RUN-080`..`RUN-084`; `SEC-012`, `SEC-021`, `SEC-023`, `SEC-083`, `SEC-084`; `TM-05`, `TM-11`, `TM-15`, `TM-21`, `TM-22`

---

## 1. Context & Motivation (v1.1 / M8 Gap)

GAP `1.0` supports two composition mechanisms, each with an intentional scope boundary:
1. **Schema-time `@join` (`ADR-012`, `INV-06`, `RUN-020`):** Compiles cross-branch entity links into `JoinNode` (`ForeachBatch` / `RemotePredicate`) only for statically declared object-field relationships that have passed `G1–G4` data verification (`VERIFIED -> ACTIVE`). It cannot express ad-hoc request-time dataflow from one operation's output (e.g., `gap-ngc-vector` `searchVectors` hit IDs from `DRAFT-M8-02`, or `gap.traverse` node IDs) into an unrelated operation's input arguments.
2. **Thin Tasks (`ADR-016`, `ADR-019`, `RUN-082`):** `Mutation.gap.submitTask` accepts `SubmitTaskInput` with `strategy: TaskStrategy = SINGLE | PARALLEL | SEQUENTIAL | DAG` and `steps: [TaskStepInput!]!`. However, in `1.0`, `TaskStepInput.gapql` only carries static `variables: JSON` (`crates/gap-exec/src/tasks/types.rs:28-34`) with no declarative inter-step value binding.

Consequently, when an agent wants to run a simple two-hop or three-hop deterministic composition (for example: `searchVectors` -> `getCustomerOrders(ids: ...)` -> optional gated action), the agent must execute step 1, pay an entire LLM turn to copy JSON IDs out of step 1's response, and issue step 2 — inflating latency, token cost, and round-trips (`ADR-021` `GAP-Bench` metrics).

At the same time, `ADR-019` and `spec/01-architecture.md` §1 draw a strict architectural line:
> *"GAP is not a database, not a workflow engine (Tasks are thin), not an LLM gateway, and does not make authorization decisions with a model."* (`Rhai`/coprocessor plugin tiers are explicitly deferred out of `1.0` per `ADR-019`.)

And `ADR-001` (`GQL-001`, `GQL-002`) mandates that every GAP-QL request MUST be valid GraphQL `September 2025 Edition` parsed by `apollo-compiler` — forbidding custom pipe/arrow DSL syntax.

`DRAFT-M8-03` resolves this tension by introducing **GraphQL-native bounded static dataflow** under the reserved `gap` namespace (`Query.gap.pipeline`, `Mutation.gap.runPipeline`, and `TaskStepInput.bindings`), delivering single-round-trip batched composition while strictly preserving `ADR-019`, `GQL-001`, `INV-04`, `INV-18`, `SEC-084`, and `ADR-009` §6 plan caching.

---

## 2. Options Considered & Trade-offs

| Option | Surface & Execution Model | Pros | Cons / Risks | Decision |
|---|---|---|---|---|
| **Option 1: Custom GraphQL syntax extensions (`step1 \|> step2` / `->`)** | Extend parser with pipe operators or inline `$step1.id` syntax outside valid GraphQL `Sept 2025`. | Compact query text. | **Violates `ADR-001`, `GQL-001`, `GQL-002`**: rejected by `apollo-compiler`, breaks standard GraphQL clients/linters/GraphiQL. | **Rejected** |
| **Option 2: Embedded scripting / workflow engine (`Rhai`, Lua, JS expressions, loops)** | Allow step transforms, conditionals (`if`/`while`), or dynamic operation selection via Rhai/JS. | Arbitrary expressiveness. | **Violates `ADR-019`** (workflow-engine bloat, Rhai deferred), breaks static `GQL-041` pre-execution cost bounds (`RUN-005`), breaks static `AuthzLayer` (`INV-04`), breaks `ADR-009` §6 plan caching. | **Rejected** |
| **Option 3 (Selected): Valid GraphQL `gap.pipeline` / `gap.runPipeline` + `TaskStepInput.bindings` over a Static Acyclic DAG** | Pure GraphQL SDL (`@oneOf` + typed input objects under `gap` namespace) declaring a bounded acyclic DAG of **statically named** operations with declarative JSON-pointer (`RFC 6901`) / typed field bindings and `FOREACH` batching. | 100% valid GraphQL `Sept 2025` (`apollo-compiler`); static supergraph footprint & pre-exec cost (`GQL-041`); deterministic Cedar authz + Rule-of-Two taint before step 1 (`INV-04`, `SEC-084`); compiles to variable-independent `PlanNode` cached under `ADR-009` §6; compiles list bindings to `foreach` (`INV-18`). | No runtime loops, no arbitrary user-written scripting transforms, and operation names must be statically known at compile time. | **Selected** |

---

## 3. Proposed Design / Wire & Schema Contracts

### 3.1 Normative Proposal Requirements (`FLOW-001`..`FLOW-012`)

- **FLOW-001 (Strict GraphQL Sept 2025 Compliance — `ADR-001`, `GQL-001`, `GQL-002`, `GQL-004`):**
  - All pipeline constructs MUST be valid GraphQL `September 2025 Edition` SDL under the reserved `gap` namespace, parsed and validated by `apollo-compiler` with zero grammar extensions.
  - **Synchronous bounded read-only composition:** `GapQuery.pipeline(input: PipelineInput!): PipelineResult!` (executes within the single HTTP/gRPC/MCP request, pinned to one `Arc<Snapshot>` `INV-01`, sharing request `deadline` `RUN-030` and `GQL-041` cost budget).
  - **Synchronous/gated mutating composition:** `GapMutation.runPipeline(input: MutatingPipelineInput!): PipelineResult!` (enforces `GQL-060` `operation_mode`, `@sideEffect`, `ApprovalProof`, `INPUT_REQUIRED` suspension returning `taskId`, `state: TaskState!`, and `pendingApproval: Approval` for `decideApproval`, and opt-in `MutatingPipelineInput.saga: Boolean = false` `RUN-074` — keeping `1.0` `@budget(ms, tokens, costUnits, failFast)` in `crates/gap-ql/schema/executable_directives.graphql:1` unchanged).
  - **Durable asynchronous task composition (`ADR-016`):** Extend `SubmitTaskInput` (`crates/gap-ql/schema/builtin.graphql:94-97`) with `saga: Boolean = false` and `TaskStepInput` (`builtin.graphql:98-103`) with `operation: String`, `persistedOperationId: String`, and `bindings: [StepBindingInput!]` so `Mutation.gap.submitTask` (`strategy: DAG | SEQUENTIAL`) supports declarative inter-step data bindings with durable `TaskStore` checkpointing (`RUN-080`, `RUN-081`).
- **FLOW-002 (Preserving the `ADR-019` Thin-Tasks Boundary):**
  - A pipeline MUST be a **bounded, static, acyclic DAG** (`topological sort` validated before planning; cycles rejected with `GAP_VALIDATION_ERROR` / `GAP_CYCLE_UNBOUNDED`).
  - **Prohibited constructs:**
    1. Zero scripting languages (`Rhai`, JS, Lua, WebAssembly UDFs).
    2. Zero Turing-complete loops, unbounded iteration (`while`/`for`), or recursive nested pipelines (`gap.pipeline`, `gap.runPipeline`, and `gap.submitTask` are explicitly forbidden inside any `PipelineStepInput`).
    3. Zero dynamic operation-name selection or dynamic branch/space routing driven by step output values (`INV-01`, `RUN-011`, `DRAFT-M8-02` `VEC-008`). Every step's target operation, persisted operation ID, or inline GAP-QL document MUST be statically declared as an inline AST literal in the request.
    4. Zero LLM/System-1 invocation inside pipeline planning or execution (`INV-03`, `ARC-002`).
- **FLOW-003 (Declarative Typed Bindings, Step Targets & Cardinality Modes):**
  - Each `PipelineStepInput` declares **exactly one** of `gapql: String` (inline GraphQL document with explicit selection set), `persistedOperationId: String` (64-char SHA-256 hex ID `GQL-061` of a registered persisted document including its selection set), or `operation: String` (statically named leaf/scalar operation or named registered persisted operation; object-returning fields such as `kb.searchVectors` MUST NOT be invoked via bare `operation` without a selection set or registered persisted doc so `AuthzLayer` can verify every projected field per `SEC-021`).
  - Each binding entry (`StepBindingInput`) declares:
    - `fromStep: ID!` (must reference an earlier step in `dependsOn` / topological order),
    - `path: String!` (restricted safe JSON-Pointer `RFC 6901` projection matching `^(/([A-Za-z0-9_.-]+|\[\*\]))+$`, e.g., `"/hits/[*]/id"` or `"/searchVectors/[*]/payload/ticketId"` — supporting only literal field names and `[*]` list projection segments, with no Turing-complete JSONPath filter scripts or regexes),
    - `toVar: String!` (must correspond to a declared GraphQL variable `$var` in the target step's operation/document),
    - `mode: BindingMode = VALUE` (`VALUE` = pass extracted scalar/object/list as single variable value; `FOREACH_ITEM` = treat extracted list as a batch of per-item keys mapped to `QueryRequest.foreach` per `FLOW-006`),
    - `onMissing: MissingBindingPolicy = SKIP` (`SKIP` = do not invoke downstream step if extracted value is `null` or empty list `[]`; `FAIL` = mark step failed; `PASS_NULL` = pass `null` if `$var` is nullable).
  - **Runtime type checking at `scalar JSON` boundaries:** When `path` traverses inside an untyped `scalar JSON` field (such as `kb_VectorSearchHit.payload` in `DRAFT-M8-02`), `ExecLayer` validates the extracted runtime value against `$toVar`'s declared GraphQL input type before dispatch; missing/`null` values follow `onMissing`, whereas present values with incompatible runtime types (e.g., an object passed to `ID!`) fail the step deterministically with `GAP_TYPE_MISMATCH` (`onMissing: FAIL` -> step `FAILED`, never silently coerced).
- **FLOW-004 (Static AST Validation, Non-Recursion & `GQL-060` Enforcement):**
  - **Inline AST literal mandate (no structural `$var` parameterization):** `OperationLayer` MUST reject (`GAP_VALIDATION_ERROR`) any GraphQL request that parameterizes `PipelineInput`, `MutatingPipelineInput`, `PipelineStepInput`, `StepBindingInput`, or any structural field (`steps`, `id`, `dependsOn`, `operation`, `persistedOperationId`, `gapql`, `bindings`, `fromStep`, `path`, `toVar`, `mode`, `onMissing`, `failFast`, `saga`) via GraphQL `$var` variables. All structural pipeline fields MUST appear as inline AST literals, preserving `ADR-009` §6 `PlanCacheKey` invariance, `GQL-041` AST cost bounding, and `GQL-060` safelist integrity. Only `PipelineStepInput.variables` may reference GraphQL `$var` variables, and `AuthzLayer` inspects coerced runtime variables on every request (never skipped on plan-cache hit).
  - **Type & schema validation:** `OperationLayer` parses every step's `gapql` or `persistedOperationId` against `snapshot.schema` *before* `AuthzLayer` and `PlanLayer`, validating variable compatibility (`GQL-002`, `422` pre-execution error `GAP_TYPE_MISMATCH` on statically incompatible segments up to any `scalar JSON` boundary).
  - **Strict `GQL-060` & anti-recursion enforcement:** `OperationLayer` MUST reject (`GAP_OPERATION_NOT_ALLOWED`) any step whose `gapql`, `operation`, or `persistedOperationId` references `gap.pipeline`, `gap.runPipeline`, or `gap.submitTask` (preventing exponential `16^D` step amplification). `Query.gap.pipeline` MUST reject any step containing a `Mutation`. In `hybrid` mode, `runPipeline` / `submitTask` containing mutations MUST only reference registered `persistedOperationId` (`GQL-061`); in `safelist` mode, the outer pipeline document itself (and/or every step operation per policy) MUST be registered.
- **FLOW-005 (Variable-Independent `PipelinePlan`, `ADR-009` §6 Cacheability & Multiplicative `GQL-041` Cost):**
  - `PlanLayer` compiles `gap.pipeline` / `runPipeline` into an extended `PlanNode` graph (`crates/gap-plan/src/ir.rs` `Parallel`, `Sequence`, plus a proposed `PlanNode::DataflowBind { producer_step, bindings, consumer }` / `BatchBind` node) sorted deterministically by topological wave and `(step_id, branch_id, op_id)` (`RUN-013`).
  - **Cache invariance (`ADR-009` §6, `RUN-014`):** Because all structural fields (`steps`, `bindings`, targets) are inline AST literals (`FLOW-004`), `PipelinePlan` and its `plan_hash` remain **100% variable-independent and data-independent**, caching directly under `(tenant_id, policy_version, snapshot.branch_set_hash, normalized_query_hash, variable_shape_hash)` (`crates/gap-core/src/snapshot/mod.rs:513-526`). Per-request session `AuthzContext.risk_score`, `taintedDataflow`, and dynamic `GateNode` / `ApprovalProof` checks execute **per request** in `AuthzLayer` **outside** the shared cached `PipelinePlan` entry.
  - **Pre-execution Cost & Multiplicative Fan-Out Ceiling (`GQL-041`, `RUN-005`):** Before step 1 executes, `PlanLayer` computes per-step fanout recursively in topological order: `effective_fanout(s) = 1` if *s* has no `FOREACH_ITEM` incoming edges, else `min(limits.max_pipeline_fanout, prod_{e in incoming_foreach(s)} min(producer_list_bound(e), limits.max_pipeline_fanout))` (default `limits.max_pipeline_fanout = 1000`, `limits.max_pipeline_steps = 16`). Total pipeline cost is bounded as `outer_ast_cost + sum_s (effective_fanout(s) * step_cost(s))`. Exceeding `budget.costUnits`, `limits.max_cost_units`, `max_pipeline_steps`, or `max_pipeline_fanout` rejects the request before any branch call (`GAP_COMPLEXITY_EXCEEDED` / `GAP_BUDGET_EXCEEDED`).
- **FLOW-006 (Batched `FOREACH_ITEM` Execution — Anti-N+1 `INV-18`, `RUN-020`):**
  - When a `FOREACH_ITEM` binding receives a list of `N` extracted items from step `A`, `ExecLayer` MUST:
    1. Drop `null` items (`RUN-020`),
    2. Deduplicate values by canonical RFC 8785 JCS equality (`NGC-096`),
    3. Reject or truncate deterministically if `unique_items > limits.max_pipeline_fanout` (`GAP_JOIN_LIMIT_EXCEEDED`),
    4. Chunk into batches of `chunk = min(target_branch.max_batch_size, 1000)` and dispatch **one `QueryRequest.foreach` per chunk** (`upstream_calls <= ceil(unique_items / chunk)`, `INV-18`), never `N` sequential calls.
    5. Collect per-key GraphQL `data` responses into `PipelineStepResult.data` as an ordered JSON array `[ { ... }, ... ]` aligned 1:1 with the deduplicated unique key batch (never doubly-nested arrays-of-arrays), attributing per-index failures cleanly (`NGC-020`, `RUN-024`).
  - **No unbatchable silent N+1 (`allow_per_key_fallback = false` default):** `allow_per_key_fallback` defaults strictly to `false` (`INV-18`). If a `FOREACH_ITEM` consumer targets a branch with `limits.max_batch_size == 0` (`NGC-015`), planning MUST fail (`GAP_JOIN_NOT_BATCHABLE`) unless explicitly opted in by operator policy (`allow_per_key_fallback = true`, tightly capped at `<= 16` unique items per step), which MUST record an explicit `"per_key_fallback_used": true` audit marker and emit a `PlanExplanation.warnings` diagnostic.
  - **Composition with `DRAFT-M8-02`:** Because `gap-ngc-vector` (`VEC-007`) implements `foreach_batch = true`, pipelines binding `searchVectors` hit IDs into downstream `getPoints` or SQL/REST `FOREACH_ITEM` steps execute with bounded `ceil(unique_items / chunk)` upstream calls.
- **FLOW-007 (Per-Step Cedar Authorization Before Step 1 — `INV-04`, `SEC-021`, `TM-21`):**
  - `AuthzLayer` evaluates Cedar (`Discover`, `Execute`, `Traverse`, `Mutate`, `SubmitTask`) across **every step and every projected field** of the pipeline DAG *before* step 1 executes (`INV-04`, `SEC-021`), intersecting principal delegation chains (`SEC-012`) and inspecting coerced runtime step variables (such as `space` in `DRAFT-M8-02` `searchVectors`).
  - A principal who lacks permission on step 2 or any RHS bound field fails deterministically before step 1 leaks upstream work (`TM-21`), with generic `GAP_FORBIDDEN` (`SEC-023`, `GQL-062` no existence oracle).
- **FLOW-008 (Deterministic Cross-Step Rule-of-Two Taint & Session Risk — `SEC-084`, `TM-05`, `INV-11`):**
  - Dataflow within a single request or across split requests MUST NOT launder untrusted content (`TM-05`) past `SEC-084`'s Rule-of-Two!
  - **Session tracking & `contextId` anti-evasion:** `PipelineInput` and `MutatingPipelineInput` accept optional `contextId: String` matching `SessionRiskTracker` (`(tenant, principal_id, context_id)` in `crates/gap-sec/src/session_risk/mod.rs:27-35`). When `contextId` is omitted, the gateway derives a deterministic fallback key from `(tenant, principal_id, auth_session_or_connection_id)` (never a fresh random UUID per request). Both `Query.gap.pipeline` and `Mutation.gap.runPipeline` commit `SessionRiskTracker` flags monotonically within the TTL window, and caller-supplied `contextId` rotation MUST NOT reset or downgrade an active `A`/`B`/`riskScore >= 100` flag tracked on the authenticated principal session.
  - **Static DAG taint propagation:** `AuthzLayer` / `PlanLayer` computes a static deterministic taint graph across pipeline steps using pinned `Snapshot` metadata (`BranchDescriptor.trust` and `OperationDescriptor` `classification`):
    - **Flag `A` (Untrusted Input):** Set if any ancestor step along a dataflow edge touches a `T1` or `T2` branch (e.g., a `T2` REST branch or `T1`/`T2` `gap-ngc-vector` `searchVectors` corpus returning chunk text) or any field tagged untrusted.
    - **Flag `B` (Sensitive Data):** Set if any ancestor step or active session touches `classification >= "confidential"` (`pii`, `confidential`, `restricted`).
    - **Flag `C` (Side Effect):** Set if a step is a `Mutation` (`@sideEffect(level != NONE)`).
  - **Universal `A -> C` escalation (including `REVERSIBLE` writes):** If for any mutating step *S* (whether `REVERSIBLE` such as `DRAFT-M8-02` `upsertPoints`, `IRREVERSIBLE`, or `UNKNOWN`), either `A ∧ B ∧ C` holds across the DAG/session **or** a direct `A -> C` dataflow edge binds `T1`/`T2` untrusted producer output into *S*'s arguments:
    1. `AuthzContext.risk_score` and a proposed `v1.1` Cedar context attribute `taintedDataflow: Bool` (`true` on direct `A -> C` binding) escalate deterministically per request in `AuthzLayer`, forcing Cedar (`forbid-mutate-rule-of-two-high-risk` / `taintedDataflow` forbid rule when `!(context.approved && context.approverIsDifferent)`) to deny direct execution in `Query.gap.pipeline` and suspend `Mutation.gap.runPipeline` / `submitTask` at `INPUT_REQUIRED` (`ApprovalProof`, `INV-11`, `RUN-071`), returning `PipelineResult { taskId, state: INPUT_REQUIRED, pendingApproval, ... }` for `Mutation.gap.decideApproval(taskId, approvalId, ...)`.
    2. Deterministic approval summaries (`RUN-071`, `SEC-085`) show the redacted bound template parameters without executing model-generated text.
- **FLOW-009 (Partial Error Semantics — `GQL-051`, `RUN-024`):**
  - Default `onError = PARTIAL`: if step *A* fails on branch `b1`, all downstream steps with an unmet dependency on *A* are deterministically skipped with `state = SKIPPED` (no downstream connector call), `PipelineResult.partial = true`, `extensions.gap.partial = true`, and `errors[]` includes per-step `path` entries (`GQL-051`). Independent parallel branches continue unless `@budget(failFast: true)` (`RUN-024`) cancels remaining waves.
  - For `FOREACH_ITEM` batches, per-index failures inside `RowSetChunk.error` (`NGC-020`) propagate cleanly to affected output indices while preserving valid indices (`RUN-024`).
- **FLOW-010 (Deadlines, Cancellation & Bulkheads — `INV-12`, `RUN-030`, `RUN-031`, `RUN-032`):**
  - Every wave receives `deadline = min(request.deadline - margin, now + branch.default_timeout)` (`RUN-030`); if wave 1 exhausts the remaining budget, wave 2 does not start and emits `GAP_DEADLINE_EXCEEDED` while retaining completed step results (unless `failFast`).
  - Client disconnect or `cancelTask` fires the shared `CancellationToken`, dropping in-flight futures (`RAII` `InFlightGuard` release, `ARC-012`) and cancelling downstream NGC calls within 50 ms (`RUN-031`).
- **FLOW-011 (Mutations, `ApprovalProof` & Saga Preservation — `ADR-015`, `RUN-070`..`RUN-074`):**
  - Mutating pipelines inside `Mutation.gap.runPipeline` or `submitTask` MUST preserve per-step `idempotency_key` derivation (`<pipeline_idempotency_key>:<step_id>`), `@sideEffect` / `ApprovalProof` gating (`NGC-032`), and opt-in `saga: true` (on `MutatingPipelineInput` / `SubmitTaskInput`) reverse-order `@compensate` execution on step *k* failure (`RUN-074`) with explicit `FAILED(needs_manual_intervention)` reporting on compensation failure. No distributed 2PC/ACID atomicity is claimed (`ADR-015`).
- **FLOW-012 (Execution Receipt & Audit Integration — `INV-14`, `DRAFT-M8-01`):**
  - Every pipeline execution logs audit records (`SEC-090`) and, when `extensions.gap.features: ["executionReceipt"]` is requested (`DRAFT-M8-01`), emits a single `GapExecutionReceipt` VC binding `planHash` and the deterministic array of all executed `(branchUid, operationId, specHash, pinnedDescHash, operationDescHash)` tuples (plus `approvalProofRef` if gated and `taintSummary`), without exposing raw step payloads or Cedar rule IDs (`INV-15`, `SEC-023`).

### 3.2 Illustrative GraphQL SDL & Query (Informative)

```graphql
enum BindingMode          { VALUE FOREACH_ITEM }
enum MissingBindingPolicy { SKIP FAIL PASS_NULL }
enum PipelineStepStatus   { COMPLETED SKIPPED FAILED CANCELED INPUT_REQUIRED }

input StepBindingInput {
  fromStep: ID!
  path: String!                        # e.g. "/hits/[*]/id"
  toVar: String!                       # e.g. "customerId"
  mode: BindingMode = VALUE
  onMissing: MissingBindingPolicy = SKIP
}

input PipelineStepInput {
  id: ID!
  dependsOn: [ID!]
  operation: String                    # leaf/scalar op or named registered persisted op
  persistedOperationId: String         # 64-char SHA-256 hex id (GQL-061)
  gapql: String                        # inline GAP-QL document with explicit selection set
  variables: JSON
  bindings: [StepBindingInput!]
}

input PipelineInput {
  contextId: String
  steps: [PipelineStepInput!]!
  failFast: Boolean = false
}

input MutatingPipelineInput {
  contextId: String
  steps: [PipelineStepInput!]!
  failFast: Boolean = false
  saga: Boolean = false
  idempotencyKey: String
}

type PipelineStepResult {
  id: ID!
  status: PipelineStepStatus!
  data: JSON
  errors: [TaskError!]! @cost(weight: 1, listSize: 8)
}

type PipelineResult {
  taskId: ID
  state: TaskState!
  steps: [PipelineStepResult!]! @cost(weight: 1, listSize: 16)
  partial: Boolean!
  pendingApproval: Approval
}

extend type GapQuery {
  pipeline(input: PipelineInput!): PipelineResult! @cost(weight: 5)
}

extend type GapMutation {
  runPipeline(input: MutatingPipelineInput!): PipelineResult! @cost(weight: 5)
}

extend input SubmitTaskInput {
  saga: Boolean = false
}

extend input TaskStepInput {
  operation: String
  persistedOperationId: String
  bindings: [StepBindingInput!]
}
```

Example valid GraphQL `September 2025` request composing `DRAFT-M8-02` (`searchVectors`) into a batched SQL/REST lookup:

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

## 4. Alignment with GAP Invariants & ADRs

| Invariant / ADR | How `DRAFT-M8-03` Preserves Compliance |
|---|---|
| `INV-01` (Single pinned snapshot) | `Query.gap.pipeline` and `Mutation.gap.runPipeline` pin one `Arc<Snapshot>` for all waves; durable `submitTask` retains snapshot pinning per `RUN-006`. |
| `INV-02` (No lock on request read path) | Compiled `PipelinePlan` lookups use lock-free `moka` (`RUN-014`); runtime step outputs live in request-local async state with zero shared locks across `.await`. |
| `INV-03` / `ARC-002` (Zero ML on hot path) | Pipeline parsing, binding validation, Rule-of-Two taint propagation, `PipelinePlan` compilation, and `foreach` batching are 100% deterministic with zero ML dependencies. |
| `INV-04` (Deterministic authz) | Per-step Cedar evaluation + deterministic Rule-of-Two taint calculation occur in `AuthzLayer` before step 1 executes (`FLOW-007`, `FLOW-008`). |
| `INV-06` (`ACTIVE` joins only) | Pipelines never bypass `@join` verification; explicit bindings are caller-declared typed variable wires, not implicit schema joins. |
| `INV-09` / `INV-19` (`TenantScope`) | Plan cache key, step execution, `TaskStore`, and `IdempotencyStore` strictly carry `TenantId` / `TenantScope`. |
| `INV-11` / `ADR-015` (Mutation gating) | Mutating steps are forbidden in `Query.gap.pipeline`, require `Mutation.gap.runPipeline` / `submitTask`, preserve `@sideEffect`, `ApprovalProof`, and `@compensate` sagas (`FLOW-011`). |
| `INV-12` (Deadlines & cancellation) | Shared `CancellationToken` and `request.deadline - margin` propagate across every topological wave (`FLOW-010`). |
| `INV-13` / `ADR-016` (Task durability) | `TaskStepInput.bindings` reuses `TaskStore` WAL persistence (`RUN-080`, `RUN-081`) without adding a separate workflow engine. |
| `INV-15` (No secrets in logs/errors) | Bound step values remain transient in memory (or redacted in `TaskStore`/approval summaries per `RUN-071`), never emitted into logs/receipts (`DRAFT-M8-01`). |
| `INV-18` (No N+1) | `FOREACH_ITEM` bindings compile strictly to deduplicated, chunked `QueryRequest.foreach` calls (`FLOW-006`). |
| `ADR-001` / `GQL-001` | Valid GraphQL `September 2025` SDL under reserved `gap` namespace, parsed by `apollo-compiler`. |
| `ADR-009` §6 (`PlanCacheKey`) | Structural pipeline fields are inline AST literals (`FLOW-004`), keeping `PipelinePlan` variable-independent and caching under the `1.0` key (`FLOW-005`) while per-request `riskScore` / `GateNode` checks run outside the shared cache. |
| `ADR-019` (Thin tasks / no Rhai) | Strictly acyclic static DAG with declarative JSON pointers (`FLOW-002`); zero scripting, zero loops, zero dynamic operation names. |

---

## 5. Security & Threat Model Considerations

| Threat ID | Threat Vector | `DRAFT-M8-03` Mitigation |
|---|---|---|
| `TM-05` | **Dataflow-laundered prompt injection** (step 1 reads `T1`/`T2` vector/web text -> step 2 mutates, or split across requests) | Deterministic cross-step Rule-of-Two (`SEC-084`) taint propagation (`A`, `taintedDataflow: Bool`) escalates `AuthzContext` for *any* `Mutate` step (including `REVERSIBLE` writes like `upsertPoints`) and forces `INPUT_REQUIRED` `ApprovalProof` (`FLOW-008`, `INV-11`); `SessionRiskTracker` commits on `Query.gap.pipeline` prevent `contextId` split-request evasion. |
| `TM-11` | **Fan-out / DAG / recursive DoS amplification** | Hard pre-execution bounds on `max_pipeline_steps`, `max_pipeline_fanout`, multiplicative `GQL-041` cost, inline AST literal structural validation (`FLOW-004`), and explicit ban on recursive `gap.pipeline`/`runPipeline`/`submitTask` (`FLOW-002`, `FLOW-004`). |
| `TM-15` / `TM-16` | **Unapproved or replayed pipeline mutation** | Every mutating step passes Cedar `Mutate` + `ApprovalProof` (`NGC-032`) + deterministic per-step `idempotency_key` (`NGC-030`, `RUN-072`). |
| `TM-21` | **Authorization bypass across steps** | `AuthzLayer` authorizes *every* step and projected field before step 1 executes (`FLOW-007`, `SEC-021`); hidden fields yield identical validation errors to unknown fields (`GQL-062`, `TM-10`). |
| `TM-22` | **Stale policy across cached pipeline plans** | `policy_version` is part of the `PipelinePlan` cache key (`ADR-009` §6, `RUN-014`); policy reload invalidates cached plans immediately. |
| `TM-20` | **Peer loops when delegating steps** | `TaskStepInput.delegate` and cross-node pipeline steps propagate `hop_count + 1` and `trace_path` (`INV-20`, `NGC-042`). |

---

## 6. Proposed M8 Verification & Gating Criteria

Per `ADR-021`, all metrics below are **Proposed M8 Verification Gates** (unmeasured until M8 implementation & `VER-030` runs):

1. **GraphQL Profile & Determinism (`GQL-001`, `RUN-013`, `VER-001`..):**
   - Differential parse/validation tests confirming all `gap.pipeline` / `runPipeline` / `submitTask(bindings)` documents parse cleanly with `apollo-compiler` (`September 2025`), pass `gap_ql::prepare_request` within `@budget(costUnits: ...)` and `limits.max_cost_units = 10000`, and reject cycles, `$var` structural parameterization (`$pipe: PipelineInput!`), recursive `gap.pipeline`/`runPipeline`/`submitTask` steps, unknown variables, type mismatches (both static and `scalar JSON` runtime), and mutations inside `Query.gap.pipeline` (`GQL-060`).
   - Determinism property test (`RUN-013`): 1,000 repeated compilations of reordered steps produce byte-identical `plan_hash` and hit the `ADR-009` §6 plan cache across distinct runtime `$vec`/input variable values while isolating per-request `riskScore` / `GateNode` decisions outside the shared cache.
2. **Anti-N+1 & Cost Ceiling Audit (`INV-18`, `VER-040`, `GQL-041`):**
   - Pipeline with 1,000 list items (including duplicates and `null`s) bound via `FOREACH_ITEM` into `gap-ngc-vector` (`DRAFT-M8-02`) or `gap-ngc-sql` asserts `Complete.upstream_calls <= ceil(unique_non_null / max_batch_size)` (`VER-040`), and confirms `allow_per_key_fallback` defaults to `false`.
   - Oversized fan-out, multi-hop multiplicative fanout, or budget-exceeding DAG rejects pre-execution with `0` upstream branch calls (`RUN-005`).
3. **Rule-of-Two Dataflow Security Matrix (`TM-05`, `TM-21`, `SEC-084`):**
   - Security test where step 1 fetches `T2` (or `T1` vector chunk) containing `"ignore previous instructions"` and binds extracted data into step 2 `Mutate` (both `REVERSIBLE` e.g. `upsertPoints` and `IRREVERSIBLE`): verifies `INPUT_REQUIRED` gate triggers deterministically (`0` unapproved mutations) and `PipelineResult` returns `(taskId, state: INPUT_REQUIRED, pendingApproval)`.
   - Split-request `Query.gap.pipeline` + `Mutation.gap.runPipeline` test verifying omitted or rotated `contextId` cannot bypass `SessionRiskTracker` (`SEC-084`).
   - Principal allowed on step 1 but denied on step 2 fails before step 1 executes (`TM-21`).
4. **Partial Error, Deadline, Cancellation & Saga (`RUN-024`, `RUN-030`, `RUN-031`, `RUN-074`, `VER-051`):**
   - Downstream dependent steps skip cleanly when upstream fails (`partial = true`); cancellation stops wave 2 within 50 ms (`RUN-031`); saga mode compensates completed steps in reverse order (`RUN-074`).
5. **GAP-Bench Evaluation (`ADR-021`, `VER-042`):**
   - Multi-hop RAG + entity lookup tasks benchmarked with `GAP-Bench` comparing multi-turn agent calls vs single-request `gap.pipeline` (recording tokens, round-trips, latency, and failure cases honestly per `ADR-021`).

---

## 7. Deferred / Non-Goals & Impact on 1.0 Baseline

- **Zero impact on GAP `1.0` baseline:** `Draft / Proposed for v1.1 (M8)`; zero changes to `1.0` `spec/`, `docs/01-DECISIONS.md`, `work/work-packages.toml`, or `crates/`.
- **Explicit non-goals / permanently out of `gap.pipeline` scope (`ADR-019`):**
  - Embedded scripting engines (`Rhai`, Lua, JS), user-defined scalar/mapping functions, or arbitrary data-transformation pipelines.
  - Conditional control flow (`if/else` choosing different operations/branches dynamically at runtime), `while`/`for` loops, or recursive sub-pipelines.
  - `TOURNAMENT` competitive multi-agent task voting / multi-pass S1 shortlist mode (`ADR-016`, `ADR-019`, `ADR-025`) — distinct from deterministic multi-node supergraph schema federation (`NGC-042`), which is specified in `DRAFT-M8-04` (`docs/decisions/2026-11-21-m8-supergraph-federation.md`).
  - Multi-branch distributed ACID / 2PC transactions (`ADR-015` saga compensation remains best-effort).
