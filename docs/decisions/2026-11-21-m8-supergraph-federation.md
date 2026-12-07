# Draft Architecture / ADR (v1.1+ / M8–M9): Multi-Node Supergraph Schema Federation via `NGC-042` (`DRAFT-M8-04`)

- **Date:** `2026-11-21`
- **Status:** Accepted (`ADR-032`; promoted to `spec/13-federation.md`, `WP-M8-01`)
- **Draft ID:** `DRAFT-M8-04`
- **Related ADRs:** `ADR-001`, `ADR-002`, `ADR-008`, `ADR-009`, `ADR-010`, `ADR-011`, `ADR-012`, `ADR-013`, `ADR-014`, `ADR-015`, `ADR-016`, `ADR-019`, `ADR-021`, `ADR-025`
- **Normative Anchors & Invariants:** `INV-01`, `INV-02`, `INV-03`, `INV-04`, `INV-05`, `INV-06`, `INV-07`, `INV-08`, `INV-09`, `INV-11`, `INV-12`, `INV-14`, `INV-15`, `INV-18`, `INV-19`, `INV-20`; `ARC-001`, `ARC-002`; `GQL-001`, `GQL-004`, `GQL-022`, `GQL-032`, `GQL-041`, `GQL-062`; `NGC-001`, `NGC-011`, `NGC-015`, `NGC-020`, `NGC-022`, `NGC-025`, `NGC-026`, `NGC-030`, `NGC-031`, `NGC-032`, `NGC-033`, `NGC-040`, `NGC-041`, `NGC-042`, `NGC-050`, `NGC-051`, `NGC-052`, `NGC-070`, `NGC-071`, `NGC-080`, `NGC-081`, `NGC-082`, `NGC-091`, `NGC-096`; `ING-020`, `ING-040`, `ING-041`, `ING-050`, `ING-052`, `ING-053`; `RUN-005`, `RUN-013`, `RUN-014`, `RUN-020`, `RUN-024`, `RUN-030`, `RUN-031`, `RUN-071`, `RUN-074`, `RUN-083`; `SEC-001`, `SEC-011`, `SEC-012`, `SEC-021`, `SEC-023`, `SEC-040`, `SEC-041`, `SEC-075`, `SEC-081`, `SEC-082`, `SEC-083`, `SEC-084`, `SEC-090`, `SEC-091`, `SEC-092`; `CMP-007`, `CMP-022`, `CMP-023`; `VER-001`, `VER-010`, `VER-030`, `VER-032`, `VER-040`, `VER-042`, `VER-051`; `TM-02`, `TM-04`, `TM-05`, `TM-06`, `TM-09`, `TM-10`, `TM-11`, `TM-15`, `TM-16`, `TM-17`, `TM-18`, `TM-20`, `TM-21`, `TM-22`

---

## 1. Context, Motivation & Terminology Disambiguation (`1.0` Single-Node Ceiling vs Multi-Node Supergraph)

GAP `1.0` provides single-node typed federation over heterogeneous local backends (SQL, OpenAPI, GraphQL, gRPC, CLI, Code Graph, MCP, and A2A) compiled into a unified immutable `Snapshot` (`ADR-008`, `ADR-009`), with cross-branch `@join` planning (`ADR-012`, `RUN-020`) and batched execution (`INV-18`, `QueryRequest.foreach`).

Between GAP nodes in `1.0`, two distinct mechanisms exist in the specification, creating an architectural gap for enterprise multi-domain deployments:
1. **`adapters/gap-a2a` (`CMP-022`, `CMP-023`, `ADR-016`) only delegates opaque `TASK` operations:** An A2A peer exposes coarse `skills[]` and asynchronous `StartTask`/`WatchTask` calls (`OpKind::TASK`). An upstream agent or aggregator GAP node **cannot** automatically ingest peer object types, compose cross-node `@join` edges between `node-a`'s `users` branch and `node-b`'s `orders` branch, run privacy-preserving `Sketch` containment checks (`NGC-050`), or execute deterministic batched joins (`QueryRequest.foreach`) across nodes.
2. **`NGC-042` (`spec/03-ngc.md` §5, `spec/09-compat.md` §4) already specifies the peer contract hook, without the connector implementation:** `spec/09-compat.md` §4 explicitly states: *"A GAP node is both a client and an NGC connector (`NGC-042`): its supergraph can be mounted as a branch of another node, enabling hierarchical federation. Trust tier of a peer defaults to T2 until approved; joins across peers require approval (`ADR-012`)."* However, `1.0` does not ship an inbound `NgcPeerService` server facade on a GAP gateway or an outbound `gap-ngc-peer` adapter, nor automatic schema composition rules across peer nodes.

### Explicit Disambiguation: `TOURNAMENT` Task Mode vs Supergraph Schema Federation

To avoid confusion across `docs/01-DECISIONS.md` and `docs/02-PLAN.md` §8:
- **`TOURNAMENT` federation mode (`ADR-016`, `ADR-019`, `ADR-025`, `docs/02-PLAN.md` §8):** Refers exclusively to an `S1`/System-1 **multi-agent competitive voting / multi-pass candidate tournament strategy** (`TaskStrategy = PARALLEL | SEQUENTIAL | DAG`, with `TOURNAMENT` deferred until calibrated `G-S1` passes). It is an AI-orchestration / shortlist voting concept, **not** typed GraphQL Supergraph Schema Federation.
- **Multi-Node Supergraph Schema Federation (`DRAFT-M8-04`, built on `NGC-042` & `spec/09-compat.md` §4):** Is 100% **deterministic, zero-ML (`ARC-002`)** typed supergraph composition where one aggregator GAP node mounts peer GAP nodes as first-class `NGC` branches (`Describe`, `Query`, `Mutate`, `Subscribe`, `Task*`, `Sketch`, `Health`), verifies cross-node `@join`s with tenant-salted `Sketch` proofs, preserves independent node-local Cedar authorization + `ArcSwap` snapshot isolation, and enforces `INV-20` hop/cycle guards.

---

## 2. Options Considered & Trade-offs

| Option | Federation Wire & Composition Model | Pros | Cons / Risks | Decision |
|---|---|---|---|---|
| **Option 1: Introspection GraphQL stitching via `gap-ngc-graphql`** | Mount peer GAP nodes solely as HTTP GraphQL upstreams (`POST /graphql`) using SDL introspection. | Works over HTTP without new server listener. | Loses typed `NGC-050` `Sketch` containment, `CallContext` (`hop_count`, `trace_path`, `deadline_unix_ms`, `idempotency_key`), `ApprovalProof`, `SideEffectHint`, per-operation `desc_hash`, and `Task*` lifecycle; invites N+1 or weakens `ADR-012` data verification. | **Rejected** |
| **Option 2: Adopt Apollo Federation v2 subgraph spec (`@key`, `_entities`) as GAP-to-GAP protocol** | Expose peer GAP nodes as Apollo subgraphs with `_service` / `_entities` JSON resolution. | Familiar ecosystem spec for external stateless subgraphs (already supported outbound in `adapters/gap-ngc-graphql`). | Apollo subgraph spec lacks GAP-native `Sketch`, signed `ApprovalProof`, deterministic `SideEffectHint`s, `INV-20` peer loop detection, `GQL-041` cost weights, and `DRAFT-M8-01` verifiable receipts. | **Rejected for GAP-to-GAP** *(kept for external subgraphs in `gap-ngc-graphql`)* |
| **Option 3 (Selected): Native `NGC-042` Supergraph Federation (`NgcPeerService` + `gap-ngc-peer`)** | Each peer GAP node exposes an authenticated `gap.ngc.v1.Connector` endpoint (`NgcPeerService`) backed by its own `Snapshot` & `AuthzLayer`; aggregator mounts peers via `adapters/gap-ngc-peer` (`L4`) and composes peer types into its own Supergraph + `ElementIndex` via standard `ING` `G1..G9` gates. | Zero changes to `proto/gap/ngc/v1/ngc.proto` (`NGC-042` already matches); preserves `ADR-012` `Sketch` join verification, `foreach` zero-N+1, `INV-01` per-node snapshots, `INV-04` dual-layer Cedar authz, `SEC-011` RFC 8693 delegation, and composable `DRAFT-M8-01..03` execution. | Requires explicit peer registration / trust promotion (`T2 -> T1/T0`), distinct hop-loop & cross-node join approval policies, and a thin optional extension for coalesced subgraph selection execution (`FED-012`). | **Selected** |

---

## 3. Proposed Design / Wire & Schema Contracts

### 3.1 Normative Proposal Requirements (`FED-001`..`FED-012`)

- **FED-001 (Scope & Explicit Separation from `TOURNAMENT` Task Voting):**
  - `DRAFT-M8-04` governs hierarchical and multi-domain **Supergraph Schema Federation** over `gap.ngc.v1.Connector` (`NGC-042`, `spec/09-compat.md` §4).
  - It MUST NOT re-introduce `federate { ... }` non-GraphQL syntax rejected by `ADR-001`, and MUST remain strictly distinct from `TOURNAMENT` competitive multi-agent voting (`ADR-016`, `ADR-019`, `ADR-025`).

- **FED-002 (Layering & Zero-ML Hot Path — `ARC-001`, `ARC-002`, `INV-03`):**
  - Outbound federation lives strictly in a new `Layer L4` adapter crate `adapters/gap-ngc-peer` (`#![forbid(unsafe_code)]`, `gap-ngc-sdk` client over mTLS gRPC `NGC-001` or HTTP/2 `POST /gap/ngc/v1/{rpc}`), owning **zero** ML crate dependencies (`ARC-002`).
  - Inbound peer exposure adds an optional `NgcPeerService` module inside `gap-server` / `gap-ngc-sdk` (`L3`, disabled by default unless `[federation.inbound] enabled = true` with valid mTLS / OIDC verification) translating inbound `Describe`, `Query`, `Mutate`, `Subscribe`, `Task*`, `Sketch`, and `Health` calls directly onto the local node's Plane 1 pipeline (`AuthzLayer` -> `PlanLayer` -> `ExecLayer`).

- **FED-003 (Deterministic Namespace & Supergraph Composition — `GQL-004`, `ING` `G1`):**
  - When an aggregator node mounts a peer GAP node under configured alias `<peer_id>` (matching `[a-z][a-z0-9_]*`, e.g., `orders_eu`), `gap-ngc-peer`'s `Describe` maps the peer's composed supergraph operations, node/edge categories, and SDL types into a deterministic single-underscore namespace prefix `<peer_id>_<peer_branch>_*` (preventing collisions between `node_a`'s `shop_Customer` and `node_b`'s `shop_Customer`, while rejecting `__`-prefixed names per `GQL-004`).
  - Root `Query`, `Mutation`, and `Subscription` fields carry deterministic origin metadata (`gap.peer.node_id`, `gap.peer.branch_id`, `gap.peer.spec_hash`) without altering GraphQL `Sept 2025` client syntax (`GQL-001`).
  - The aggregator validates the composed multi-node supergraph using the existing `ING` `G1..G9` shadow-snapshot gates (`ING-050`) before promotion.

- **FED-004 (Progressive Disclosure Remains Bounded Across Peer Catalogs — `ADR-010`, `GQL-022`, `INV-05`):**
  - Mounting `P` peer GAP nodes totaling `10,000+` transitive operations MUST NOT inflate the MCP `tools/list` surface (`GQL-022` fixed ~651 tokens) or trigger runtime peer `Describe` calls on the hot path.
  - On Plane 2 ingestion/snapshot build, the aggregator ingests each peer's `OperationDescriptor`s, `MetaSummary` (`<= 24` token synopses), and SDL into its own `ElementIndex` (`ADR-010`).
  - `L0 __metaGraph`, `L1 __search`, and `L2 __type` execute purely locally against the aggregator's pinned `Snapshot` (`INV-01`), masking fields by the caller's Cedar visibility bitset **before** hybrid ranking (`INV-05`).
  - Wait-free `Health` polling (`NGC-070`, `NGC-071`) feeds local `TelemetrySlot` / circuit breakers (`ADR-011`) on Plane 1 with zero ML calls (`INV-03`).

- **FED-005 (Peer Trust Tiers, Independent `desc_hash` Pinning, Drift & Snapshots — `ADR-009`, `ADR-013`, `ADR-014`, `INV-01`, `INV-02`, `INV-08`):**
  - Per `spec/09-compat.md` §4, a newly registered peer GAP node MUST default to Trust Tier **`T2`** until explicitly promoted (`T1` admin-approved with pinned hashes or `T0` org-signed manifest per `ADR-013`). While `T2`, the peer is read-only (`GQL-032`), excluded from cross-trust joins, and wrapped with `<gap:untrusted>` spotlighting (`SEC-083`).
  - Each node maintains its own independent immutable `Snapshot` swapped via `ArcSwap` (`ADR-009`, `INV-01`, `INV-02`): the aggregator NEVER reads or shares a peer's in-memory pointers.
  - `gap-ngc-peer` periodically polls `Describe(known_spec_hash)` (`ING-052`); on any `COSMETIC | SCHEMA_COMPATIBLE | SCHEMA_BREAKING | DESCRIPTION_CHANGE` transition, the aggregator independently recomputes its local `desc_hash` (`NGC-011`, `SEC-082`, never trusting the peer's claimed hash alone) and enters `DRIFT` (`ING-053`, `TM-02`) until approved and promoted via `G8` shadow replay.
  - Cross-request generation divergence (when peer `generation` rotates mid-task) is pinned via `Describe.known_spec_hash` / `CallContext.snapshot_generation` (`NGC-011`); if a pinned `operationDescHash` is invalidated during execution, the peer fails with `FAILED_PRECONDITION` (`DRIFT`), triggering re-approval rather than silently running mutated semantics (`INV-08`).

- **FED-006 (Privacy-Preserving Cross-Node `@join` Verification via `Sketch` — `ADR-012`, `NGC-050`..`NGC-052`, `ING-040`, `ING-041`, `INV-06`, `INV-09`):**
  - Cross-node joins (`@join(on: { from: "users_us.customer.id", to: "orders_eu.orders.customer_id" })`) MUST traverse the full `PROPOSED -> VERIFIED -> ACTIVE` lifecycle (`ADR-012`) through `ING` gates `G1..G8`:
    1. Aggregator issues tenant-salted `SketchRequest` (`NGC-050`) over mTLS to `peer A` (LHS) and `peer B` (RHS) using a shared per-tenant ephemeral verification salt under the read-only ingestion principal (`NGC-052`).
    2. Peers return only 64-bit truncated BLAKE3 `bottom_k` digests — **raw primary/foreign keys NEVER cross node boundaries** (`NGC-050`, `TM-09`).
    3. Aggregator verifies RHS uniqueness (`>= 0.999` or PK), containment `>= 0.95` (`NGC-051`), null ratio `<= 0.5`, bounded cycle guard (`G6`), **mandatory explicit human/two-person approval** (`spec/09-compat.md` §4, `ING-040`), and `shadow` canary (`ING-041`) before marking the cross-node join `ACTIVE` (`INV-06`).

- **FED-007 (Batched Cross-Node Join Execution & Zero-N+1 Guarantee — `INV-18`, `NGC-026`, `NGC-096`, `RUN-020`):**
  - Cross-node `JoinNode` execution on the aggregator MUST collect all deduplicated LHS join keys across rows and invoke the target peer's `Query` RPC with `QueryRequest.foreach` populated (`NGC-096`), capped by the peer's `Limits.max_batch_size` and `Limits.max_in_flight`.
  - When a `QueryRequest.foreach` arrives at an inbound peer `NgcPeerService`, the peer MUST batch the RHS resolution through its own `PlanLayer` / `BatchJoin` / connector `foreach` rather than dispatching `N` upstream queries (`INV-18`).
  - Both nodes report exact `Complete.upstream_calls` (`NGC-026`) so `VER-040` audits confirm `ceil(unique_keys / max_batch_size)` behavior across two hops.
  - Per-index partial failures (`RowSetChunk.last_for_index`, `NGC-020`) propagate cleanly as field-level GraphQL errors + `GAP_PARTIAL_RESULT` without aborting sibling join keys (`RUN-024`).

- **FED-008 (Dual-Layer Deterministic Cedar Authorization & Zero Token Passthrough — `INV-04`, `INV-05`, `INV-09`, `INV-19`, `SEC-001`, `SEC-011`, `SEC-012`, `SEC-021`, `NGC-080`..`NGC-082`):**
  - **Zero Token Passthrough (`SEC-011`, `TM-04`):** The aggregator MUST NEVER forward the caller's inbound bearer token to any peer GAP node.
  - Peer links authenticate via mutually verified mTLS (`SPIFFE` service identity, `SEC-001`, `NGC-080`); when `auth.needs_end_user_delegation = true`, the aggregator obtains a scoped **RFC 8693 OAuth Token Exchange** credential bound strictly to `resource = auth.resource_indicator` (`RFC 8707`, `NGC-081`) carrying attenuated `scopes` (`SEC-012`) and `CallContext.tenant_id` (`INV-09`, `INV-19`).
  - **Dual-Layer Fail-Closed Cedar Evaluation (`INV-04`):** Both aggregator and peer evaluate their local compiled Cedar policies independently; effective access is strictly `Permit(Aggregator) ∧ Permit(Peer)` (`TM-21`). Unauthorized peer fields return uniform `GQL-062` / `GAP_FORBIDDEN` responses (`TM-10`), omitting Cedar determining rule IDs (`SEC-023`).

- **FED-009 (Cycle Detection, Hop Ceiling, Cost Budget & Deadline Propagation — `INV-12`, `INV-20`, `NGC-025`, `NGC-042`, `GQL-041`, `RUN-005`, `RUN-030`, `RUN-031`):**
  - Every peer RPC carries `CallContext.hop_count` (`uint32`), `CallContext.trace_path` (`repeated string`), `CallContext.deadline_unix_ms`, and `CallContext.remaining_cost_units` (`proto/gap/ngc/v1/ngc.proto:75-86`).
  - Per `NGC-042` & `INV-20`: upon receiving any peer request (query, mutation, subscription, task, or `gap.pipeline` step), the receiving node MUST check if its own `node_id` already exists in `trace_path` (rejecting `GAP_LOOP_DETECTED` / `TM-20`) or if `hop_count + 1 > max_hops` (default `4`, rejecting `GAP_HOP_LIMIT`), otherwise forwarding `hop_count + 1` and appending `node_id` to `trace_path`.
  - Aggregator subtracts RPC/network margin from `deadline_unix_ms` before calling each peer (`RUN-030`); stream drop / client disconnect cancels peer gRPC streams immediately (`NGC-025`, `RUN-031`). `GQL-041` budget planning bounds transitive cost (`RUN-005`) using the peer's advertised `OperationDescriptor.cost_weight`.

- **FED-010 (Federated Mutations, Approvals, Idempotency, Spotlighting & Cross-Node Rule-of-Two — `INV-11`, `ADR-015`, `NGC-030`..`NGC-033`, `SEC-083`, `SEC-084`, `RUN-071`, `RUN-074`):**
  - Mutating peer operations MUST execute through `MutateRequest` carrying deterministic `(tenant_id, idempotency_key)` (`NGC-030`), `dry_run` support (`NGC-031`), and human `ApprovalProof` (`NGC-032`, `RUN-071`) verified by both aggregator policy and peer policy (`TM-15`, `TM-16`).
  - Any data read from a `T2` peer (or spotlighted `T1` peer) carries sanitized untrusted provenance (`ING-020`, `SEC-081`) and triggers `<gap:untrusted>` spotlighting on facade outputs (`SEC-083`, `CMP-007`) plus Rule-of-Two `A` taint escalation (`SEC-084`, `TM-05`) so chained cross-node mutations force `INPUT_REQUIRED` approval.
  - Multi-peer mutating plans use opt-in best-effort saga compensation (`NGC-033`, `RUN-074`); distributed 2PC across autonomous peers remains explicitly unsupported.

- **FED-011 (Composable Integration with `DRAFT-M8-01`, `DRAFT-M8-02`, and `DRAFT-M8-03`):**
  - **`DRAFT-M8-01` (Verifiable Execution Receipts):** When an aggregator issues a `GapExecutionReceipt`, each peer response may return a peer-signed compact `GapPeerReceipt` committed into the aggregator's `credentialSubject.subReceipts[]` array (bound by `peerNodeId`, `peerSpecHash`, `peerPolicyVersionHex`, `peerAuditRecordHash`, `peerResultHash`), yielding cryptographically verifiable cross-organizational accountability without cross-org `AuditLog` access.
  - **`DRAFT-M8-02` (`gap-ngc-vector`):** Federated peer vector branches propagate tenant-scoped `EmbeddingSpace` Cedar pre-filters and finite `f32` validation end-to-end across nodes.
  - **`DRAFT-M8-03` (`gap.pipeline` / `runPipeline`):** A single aggregator `Query.gap.pipeline` (or `Mutation.gap.runPipeline`) can compose a step on `peer_alpha` (`searchVectors` or `customer`) directly into a `FOREACH_ITEM`-batched step on `peer_beta` (`orders_byCustomer`) with per-hop Cedar authz, hop-loop tracking (`INV-20`), and Rule-of-Two taint propagation (`TM-05`).

- **FED-012 (Optional Single-Hop Subgraph Selection Coalescing — `gap.peer.subgraph_query`):**
  - When multiple `@join`-linked fields in a client's GAP-QL selection set resolve against distinct branches hosted on the *same* peer GAP node `P`, the aggregator's `PlanLayer` MAY coalesce them into one multi-field peer request (`gap.peer.subgraph_query` advertised in `OperationDescriptor.annotations` / `Capabilities`), preserving per-request snapshot generation pinning (`INV-01`) on peer `P` and reducing WAN round-trips while keeping fallback compatibility with standard single-operation `Query`.

### 3.2 Example Composed Multi-Node Supergraph SDL & Cross-Node Execution

Example configuration and resulting composed supergraph on an aggregator GAP node (`gateway-global`) federating `users_us` and `orders_eu`:

```graphql
# Composed Supergraph excerpt on gateway-global (normalized GraphQL Sept 2025)
scalar ID
scalar JSON

type users_us_Customer {
  id: ID!
  email: String!
  tier: String!
  # Verified via G1..G4 Sketch containment (|LHS ∩ RHS| / |LHS| >= 0.95) + admin approval:
  recentOrders(limit: Int = 10): [orders_eu_Order!]!
    @join(fromField: "id", targetField: "orders_eu_ordersByCustomer.customerId")
}

type orders_eu_Order {
  orderId: ID!
  customerId: ID!
  status: String!
  totalCents: Int!
}

type Query {
  users_us_customer(id: ID!): users_us_Customer
    @sideEffect(level: NONE) @cost(weight: 2)
  orders_eu_ordersByCustomer(customerId: ID!, limit: Int = 10): [orders_eu_Order!]!
    @sideEffect(level: NONE) @cost(weight: 4, listSize: 20)
}
```

Single agent request hitting the aggregator — executed deterministically via `QueryRequest.foreach` (`INV-18`), dual-layer Cedar (`INV-04`), and `INV-20` loop detection:

```graphql
query CustomerPortfolioAcrossPeers($cid: ID!) @budget(ms: 2500, costUnits: 200) {
  users_us_customer(id: $cid) {
    id
    tier
    recentOrders(limit: 5) {
      orderId
      status
      totalCents
    }
  }
}
```

---

## 4. Alignment with GAP Invariants & ADRs

| Invariant / ADR | How `DRAFT-M8-04` Preserves Compliance |
|---|---|
| `INV-01` (Single pinned snapshot) | Each node pins its own immutable `Snapshot` per request via `ArcSwap::load_full`; `DRAFT-M8-04` prohibits cross-node shared memory or unlocked cross-version mixing, and enforces `Describe.known_spec_hash` drift guards (`INV-08`). |
| `INV-02` (No lock on request read path) | Outbound RPCs use lock-free async gRPC/HTTP2 multiplexed channels (`tower` / `tonic`); `Snapshot` metadata and `TelemetrySlot` remain lock-free; zero `Mutex`/`RwLock` guards held across `.await`. |
| `INV-03` / `ARC-002` (Zero ML on hot path) | `adapters/gap-ngc-peer` (`L4`) and inbound `NgcPeerService` (`L3`) contain zero ML dependencies; cross-node routing, authz, batching, and join execution are 100% deterministic. |
| `INV-04` (Deterministic authz) | Pure dual-layer Cedar evaluation: aggregator authorizes mounted fields & joins, then peer independently authorizes incoming `Principal` + RFC 8693 attenuated scopes before touching any backend. |
| `INV-05` (Visibility before ranking) | Transitive peer descriptors live in the aggregator's pinned `ElementIndex`; Cedar caller visibility bitsets mask hidden peer operations *before* RRF/HNSW scoring. |
| `INV-06` / `ADR-012` (Verified joins only) | Cross-node `@join` edges require tenant-salted `Sketch` proofs (`NGC-050`, `NGC-051`), G1–G4 verification, explicit cross-trust human approval (`spec/09-compat.md` §4), and shadow canary (`ING-041`). |
| `INV-07` (`T2` quarantine) | Unpromoted peers stay `T2`: read-only (`GQL-032`), no cross-trust joins, sandboxed/egress-guarded, hidden unless `expose_t2 = true`, and wrapped in `<gap:untrusted>`. |
| `INV-08` (`desc_hash` pinning) | Aggregator computes its own BLAKE3 `desc_hash` over every peer's `Describe` output (`SEC-082`) and quarantines drifted operations (`ING-053`). |
| `INV-09` / `INV-19` (`TenantScope`) | `tenant_id` is mandatory in `CallContext`, `Sketch` salts, plan cache keys, `TelemetrySlot`s, cursors (`NGC-022`), idempotency keys (`NGC-030`), and per-tenant `AuditChain`s. |
| `INV-11` / `ADR-015` (Mutations) | Federated writes route through `MutateRequest` with `@sideEffect`, four-eyes `ApprovalProof` (`NGC-032`), `dry_run`, and deterministic `idempotency_key` (`NGC-030`). |
| `INV-12` (Deadlines & cancel) | Aggregator subtracts network margin from `deadline_unix_ms` (`RUN-030`); client cancellation drops peer RPC futures immediately (`NGC-025`, `RUN-031`). |
| `INV-14` / `INV-15` (Audit & no secrets) | Both aggregator and peer append immutable `BLAKE3` audit records (`SEC-090`) and redact credentials (`Vault` + RFC 8693, `SEC-011`, `SEC-041`). |
| `INV-18` (Zero N+1 across nodes) | Cross-node joins compile strictly to chunked `QueryRequest.foreach` (`NGC-096`), audited end-to-end via `Complete.upstream_calls` (`NGC-026`). |
| `INV-20` (Loop & hop limit) | Strict `hop_count + 1 <= max_hops` and `node_id ∉ trace_path` enforcement on every inbound and outbound peer boundary (`NGC-042`, `RUN-083`). |
| `ADR-001` / `ADR-019` | Valid GraphQL `Sept 2025` client surface (`<peer>_<branch>_*`, `@join`); zero custom query keywords; `TOURNAMENT` agent-voting stays cleanly separated and out of `gap.pipeline`. |

---

## 5. Security & Threat Model Considerations

| Threat ID | Threat Vector | `DRAFT-M8-04` Mitigation |
|---|---|---|
| `TM-02` | **Peer rug-pull** (compromised/upgraded peer mutates tool semantics or descriptions post-approval) | Aggregator pins its own computed BLAKE3 `desc_hash` per peer operation (`INV-08`, `SEC-082`); `ING-052` drift polling triggers immediate `DRIFT` quarantine + re-approval (`ING-053`). |
| `TM-04` | **Confused deputy / token replay across federated nodes** | Strict zero bearer passthrough (`SEC-011`); mTLS SPIFFE peer auth (`SEC-001`) + audience-restricted RFC 8693 Token Exchange (`RFC 8707`, `NGC-081`) with attenuated scopes (`SEC-012`). |
| `TM-05` | **Indirect prompt injection traversing peer boundaries** | `ING-020` text sanitization, `<gap:untrusted>` spotlighting on `T2` (and spotlighted `T1`) peer outputs (`SEC-083`, `CMP-007`), and Rule-of-Two taint propagation forcing `ApprovalProof` (`SEC-084`). |
| `TM-06` | **SSRF via peer endpoint configuration / dynamic discovery** | Static allow-listed peer config or approved proposals only (`ADR-013`); all outbound peer connections pass `EgressGuard` (`SEC-075`) and TLS/mTLS verification (`NGC-001`). |
| `TM-09` | **Cross-tenant data or join-key leakage between peers** | `Sketch` verification transmits only tenant-salted 64-bit truncated BLAKE3 hashes (`NGC-050`); both aggregator and peer isolate requests by authenticated `TenantScope` (`INV-09`, `INV-19`). |
| `TM-10` / `TM-21` | **Authorization-by-join / cross-node existence oracle** | Dual Cedar check `Permit(Aggregator) ∧ Permit(Peer)` before returning joined rows; denied peer operations/fields return uniform `GAP_FORBIDDEN` (`GQL-062`), concealing `determining_policies` (`SEC-023`). |
| `TM-11` / `TM-20` | **Amplification / routing cycle across federated peers (`A -> B -> A`)** | Deterministic topological supergraph check at composition + mandatory runtime `INV-20` cycle rejection (`trace_path` membership -> `GAP_LOOP_DETECTED`) and `max_hops` ceiling (`NGC-042`) + `GQL-041` budget gate (`RUN-005`). |
| `TM-15`..`TM-18` | **Unapproved remote write / audit repudiation** | Signed `ApprovalProof` (`NGC-032`), tenant-bound `idempotency_key` (`NGC-030`), `SEC-041` canary redaction, and optional composable `GapPeerReceipt` (`DRAFT-M8-01`). |
| `TM-22` | **Stale Cedar policy across federated plan caches** | Each node keys its plan cache (`ADR-009` §6) on its own local `policy_version`; peer policy reload invalidates affected plans immediately (`RUN-014`). |

---

## 6. Proposed M8 / M9 Verification & Gating Criteria

Per `ADR-021`, all quantitative targets below are **Proposed M8/M9 Verification Gates** (none are asserted as measured `1.0` results until implementation produces recorded `VER-030` / `VER-042` benchmark artifacts):

1. **Dual-Node NGC Conformance & Cross-Node Batching (`NGC-091`, `VER-010`, `VER-040`, `INV-18`):**
   - Spawn `>= 2` live peer GAP nodes (`users` branch + `orders` branch) mounted by a third aggregator node via `gap-ngc-peer`:
   - Verify `QueryRequest.foreach` executes a 500-customer cross-node join in `<= ceil(500 / max_batch_size)` RPC calls (`Complete.upstream_calls`), never `500` N+1 calls, while preserving partial error isolation (`RUN-024`, `NGC-020`).
   - Run `gap-conformance --connector` against inbound `NgcPeerService` passing all applicable `NGC-091` fixtures.
2. **Privacy-Preserving Cross-Node `Sketch` Join Verification (`ADR-012`, `NGC-050`, `INV-06`):**
   - Verify `G1..G4` join verification succeeds when overlap `>= 0.95` and rejects adversarial same-type/wrong-entity keys across nodes without transmitting any plaintext key values over the wire.
   - Assert newly verified cross-node joins cannot reach `ACTIVE` without explicit admin approval (`spec/09-compat.md` §4) and pass `ING-041` shadow canary.
3. **Security, Loop & Dual-Authz Matrix (`INV-04`, `INV-09`, `INV-20`, `SEC-011`, `TM-04`, `TM-20`, `TM-21`):**
   - **Loop test:** 2-node (`A -> B -> A`) and 3-node (`A -> B -> C -> A`) cyclic federation configurations fail deterministically with `GAP_LOOP_DETECTED`; `hop > max_hops` fails with `GAP_HOP_LIMIT`.
   - **Zero token passthrough (`TM-04`):** Mock peer captures wire headers/metadata and asserts caller's raw bearer token bytes are never present; only mTLS client cert + RFC 8693 exchanged token for the peer's `resource_indicator` appear.
   - **Dual Cedar (`TM-21`):** Principal permitted by aggregator but denied by peer (or vice versa) receives `GAP_FORBIDDEN` (`GQL-062`) with zero leaked RHS records.
   - **Rug-pull drift (`TM-02`):** Mutating a peer tool's description after approval moves the peer branch to `DRIFT` on next poll (`ING-052`/`ING-053`) and blocks mutated metadata from reaching agents.
4. **Progressive Disclosure & Zero-ML Gate (`GQL-022`, `ARC-001`, `ARC-002`, `VER-030`):**
   - `python3 tools/check_layers.py` passes with `adapters/gap-ngc-peer` (`L4`) free of ML crate dependencies and no duplicate core transport dependencies.
   - With `1,000+` federated operations across `>= 4` peer nodes, verify MCP `tools/list` stays constant at `~651` tokens (`GQL-022`) while `GAP-Bench` measures multi-node end-to-end token savings vs N-turn LLM client federation (`ADR-021`, `VER-042`, `VER-032`).

---

## 7. Deferred / Non-Goals & Impact on 1.0 Baseline

- **Zero impact on GAP `1.0` normative baseline:** This document is a `Draft / Proposed for v1.1+ (M8 / M9)` design memo. It requires **zero** modifications to `1.0` `spec/`, `docs/01-DECISIONS.md`, `proto/gap/ngc/v1/ngc.proto`, `work/work-packages.toml`, `crates/`, or `adapters/`.
- **Explicit non-goals / deferred beyond initial `DRAFT-M8-04` scope:**
  - `TOURNAMENT` competitive multi-agent voting / multi-pass `S1` shortlist selection (`ADR-016`, `ADR-019`, `ADR-025`, `docs/02-PLAN.md` §8 — remains gated behind `G-S1`).
  - Zero-config unauthenticated auto-discovery of arbitrary internet peers (`T2` default quarantine and explicit admin/signed-policy approval per `ADR-013` are permanent security boundaries).
  - Cross-organization distributed ACID / 2PC write transactions (cross-peer mutations remain idempotent best-effort sagas per `ADR-015`, `NGC-030`, `NGC-033`).
  - Fully decentralized peerless gossip schema consensus without a composing aggregator node (`spec/09-compat.md` §4 models hierarchical peer composition over `NGC-042`).
