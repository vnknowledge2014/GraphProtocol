# GAP Specification — 13 Multi-Node Supergraph Schema Federation

Normative IDs `FED-*`. Rationale: `ADR-032` (memo: `docs/decisions/2026-11-21-m8-supergraph-federation.md`). Related: `ADR-001`, `ADR-002`, `ADR-008`, `ADR-009`, `ADR-010`, `ADR-011`, `ADR-012`, `ADR-013`, `ADR-014`, `ADR-015`, `ADR-016`, `ADR-019`, `ADR-021`, `ADR-025`.

---

## 1. Scope & Disambiguation (`TOURNAMENT` vs Supergraph Federation)

- **`TOURNAMENT` mode (`ADR-016`, `ADR-019`, `ADR-025`):** Refers exclusively to an `S1`/System-1 multi-agent competitive shortlist voting strategy (deferred behind `G-S1`). It is **not** typed GraphQL Supergraph Schema Federation.
- **Multi-Node Supergraph Schema Federation (`NGC-042`, `spec/09-compat.md` §4):** Is 100% deterministic, zero-ML (`ARC-002`) typed supergraph composition where an aggregator GAP node mounts peer GAP nodes as first-class `NGC` branches (`Describe`, `Query`, `Mutate`, `Subscribe`, `Task*`, `Sketch`, `Health`), verifies cross-node `@join`s with tenant-salted `Sketch` proofs, preserves independent node-local Cedar authorization + `ArcSwap` snapshot isolation, and enforces `INV-20` hop/cycle guards.

---

## 2. Normative Requirements (`FED-001`..`FED-014`)

- **FED-001 (Scope & Explicit Separation from `TOURNAMENT` Task Voting).**
  - `spec/13-federation.md` governs hierarchical and multi-domain **Supergraph Schema Federation** over `gap.ngc.v1.Connector` (`NGC-042`, `spec/09-compat.md` §4).
  - Implementations MUST NOT re-introduce `federate { ... }` non-GraphQL syntax rejected by `ADR-001`, and MUST keep this mechanism strictly distinct from `TOURNAMENT` competitive multi-agent voting (`ADR-016`, `ADR-019`, `ADR-025`).
- **FED-002 (Layering & Zero-ML Hot Path — `ARC-001`, `ARC-002`, `INV-03`).**
  - Outbound federation lives strictly in a `Layer L4` adapter crate `adapters/gap-ngc-peer` (`#![forbid(unsafe_code)]`, `gap-ngc-sdk` client over mTLS gRPC `NGC-001` or HTTP/2 `POST /gap/ngc/v1/{rpc}`), owning **zero** ML crate dependencies (`ARC-002`). Declarative `[branches.peer]` and `[[federation.peers]]` entries in `gap.toml` additionally support local IPC (`unix://`), sandboxed `stdio://`/`exec://` (with mandatory 64-hex `sha256` pinning per `SEC-062`), and fixed-argv `ssh://` peer transports (`transport = "unix" | "stdio" | "ssh"`) governed by `spec/17-local-lan-and-scale.md` (`FED-020`..`FED-022`, `FED-025`, `FED-027`).
  - Inbound peer exposure adds an optional `NgcPeerService` module inside `gap-server` / `gap-ngc-sdk` (`L3`/`L5`, serving `/gap/ngc/v1/*` and gRPC `/gap.ngc.v1.Connector/*`, disabled by default unless `[federation] inbound_enabled = true` with valid mTLS / OIDC verification) translating inbound `Describe`, `Query`, `Mutate`, `Subscribe`, `Task*`, `Sketch`, and `Health` calls directly onto the local node's Plane 1 pipeline (`AuthzLayer` -> `PlanLayer` -> `ExecLayer`).
- **FED-003 (Deterministic Namespace & Supergraph Composition — `GQL-004`, `ING` `G1`).**
  - When an aggregator node mounts a peer GAP node under configured alias `<peer_id>` (matching `[a-z][a-z0-9_]*`, e.g., `orders_eu`), `gap-ngc-peer`'s `Describe` maps the peer's composed supergraph operations, node/edge categories, and SDL types into a deterministic single-underscore namespace prefix `<peer_id>_<peer_branch>_*` (preventing collisions between `node_a`'s `shop_Customer` and `node_b`'s `shop_Customer`, while rejecting `__`-prefixed names per `GQL-004`).
  - Root `Query`, `Mutation`, and `Subscription` fields carry deterministic origin metadata (`gap.peer.node_id`, `gap.peer.branch_id`, `gap.peer.spec_hash`) without altering GraphQL `Sept 2025` client syntax (`GQL-001`).
  - The aggregator validates the composed multi-node supergraph using the existing `ING` `G1..G9` shadow-snapshot gates (`ING-050`) before promotion.
- **FED-004 (Progressive Disclosure Remains Bounded Across Peer Catalogs — `ADR-010`, `GQL-022`, `INV-05`).**
  - Mounting `P` peer GAP nodes totaling `10,000+` transitive operations MUST NOT inflate the MCP `tools/list` surface (`GQL-022` fixed ~651 tokens) or trigger runtime peer `Describe` calls on the hot path.
  - On Plane 2 ingestion/snapshot build, the aggregator ingests each peer's `OperationDescriptor`s, `MetaSummary` (`<= 24` token synopses), and SDL into its own `ElementIndex` (`ADR-010`).
  - `L0 __metaGraph`, `L1 __search`, and `L2 __type` execute purely locally against the aggregator's pinned `Snapshot` (`INV-01`), masking fields by the caller's Cedar visibility bitset **before** hybrid ranking (`INV-05`).
  - Wait-free `Health` polling (`NGC-070`, `NGC-071`) feeds local `TelemetrySlot` / circuit breakers (`ADR-011`) on Plane 1 with zero ML calls (`INV-03`).
- **FED-005 (Peer Trust Tiers, Independent `desc_hash` Pinning, Drift & Snapshots — `ADR-009`, `ADR-013`, `ADR-014`, `INV-01`, `INV-02`, `INV-08`).**
  - Per `spec/09-compat.md` §4, a newly registered peer GAP node MUST default to Trust Tier **`T2`** until explicitly promoted (`T1` admin-approved with pinned hashes or `T0` org-signed manifest per `ADR-013`). While `T2`, the peer is read-only (`GQL-032`), excluded from cross-trust joins, and wrapped with `<gap:untrusted>` spotlighting (`SEC-083`).
  - Each node maintains its own independent immutable `Snapshot` swapped via `ArcSwap` (`ADR-009`, `INV-01`, `INV-02`): the aggregator NEVER reads or shares a peer's in-memory pointers.
  - `gap-ngc-peer` periodically polls `Describe(known_spec_hash)` (`ING-052`); on any `COSMETIC | SCHEMA_COMPATIBLE | SCHEMA_BREAKING | DESCRIPTION_CHANGE` transition, the aggregator independently recomputes its local `desc_hash` (`NGC-011`, `SEC-082`, never trusting the peer's claimed hash alone) and enters `DRIFT` (`ING-053`, `TM-02`) until approved and promoted via `G8` shadow replay.
  - Cross-request generation divergence (when peer `generation` rotates mid-task) is pinned via `Describe.known_spec_hash` / `CallContext.snapshot_generation` (`NGC-011`); if a pinned `operationDescHash` is invalidated during execution, the peer fails with `FAILED_PRECONDITION` (`DRIFT`), triggering re-approval rather than silently running mutated semantics (`INV-08`).
- **FED-006 (Privacy-Preserving Cross-Node `@join` Verification via `Sketch` — `ADR-012`, `NGC-050`..`NGC-052`, `ING-040`, `ING-041`, `INV-06`, `INV-09`).**
  - Cross-node joins (`@join(on: { from: "users_us.customer.id", to: "orders_eu.orders.customer_id" })`) MUST traverse the full `PROPOSED -> VERIFIED -> ACTIVE` lifecycle (`ADR-012`) through `ING` gates `G1..G8`:
    1. Aggregator issues tenant-salted `SketchRequest` (`NGC-050`) over mTLS to `peer A` (LHS) and `peer B` (RHS) using a shared per-tenant ephemeral verification salt under the read-only ingestion principal (`NGC-052`).
    2. Peers return only 64-bit truncated BLAKE3 `bottom_k` digests — **raw primary/foreign keys NEVER cross node boundaries** (`NGC-050`, `TM-09`).
    3. Aggregator verifies RHS uniqueness (`>= 0.999` or PK), containment `>= 0.95` (`NGC-051`), null ratio `<= 0.5`, bounded cycle guard (`G6`), **mandatory explicit human/two-person approval** (`spec/09-compat.md` §4, `ING-040`), and `shadow` canary (`ING-041`) before marking the cross-node join `ACTIVE` (`INV-06`).
- **FED-007 (Batched Cross-Node Join Execution & Zero-N+1 Guarantee — `INV-18`, `NGC-026`, `NGC-096`, `RUN-020`).**
  - Cross-node `JoinNode` execution on the aggregator MUST collect all deduplicated LHS join keys across rows and invoke the target peer's `Query` RPC with `QueryRequest.foreach` populated (`NGC-096`), capped by the peer's `Limits.max_batch_size` and `Limits.max_in_flight`.
  - When a `QueryRequest.foreach` arrives at an inbound peer `NgcPeerService`, the peer MUST batch the RHS resolution through its own `PlanLayer` / `BatchJoin` / connector `foreach` rather than dispatching `N` upstream queries (`INV-18`).
  - Both nodes report exact `Complete.upstream_calls` (`NGC-026`) so `VER-040` audits confirm `ceil(unique_keys / max_batch_size)` behavior across two hops.
  - Per-index partial failures (`RowSetChunk.last_for_index`, `NGC-020`) propagate cleanly as field-level GraphQL errors + `GAP_PARTIAL_RESULT` without aborting sibling join keys (`RUN-024`).
- **FED-008 (Dual-Layer Deterministic Cedar Authorization & Zero Token Passthrough — `INV-04`, `INV-05`, `INV-09`, `INV-19`, `SEC-001`, `SEC-011`, `SEC-012`, `SEC-021`, `NGC-080`..`NGC-082`).**
  - **Zero Token Passthrough (`SEC-011`, `TM-04`):** The aggregator MUST NEVER forward the caller's inbound bearer token to any peer GAP node.
  - Peer links authenticate via mutually verified mTLS (`SPIFFE` service identity, `SEC-001`, `NGC-080`); when `auth.needs_end_user_delegation = true`, the aggregator obtains a scoped **RFC 8693 OAuth Token Exchange** credential bound strictly to `resource = auth.resource_indicator` (`RFC 8707`, `NGC-081`) carrying attenuated `scopes` (`SEC-012`) and `CallContext.tenant_id` (`INV-09`, `INV-19`).
  - **Dual-Layer Fail-Closed Cedar Evaluation (`INV-04`):** Both aggregator and peer evaluate their local compiled Cedar policies independently; effective access is strictly `Permit(Aggregator) ∧ Permit(Peer)` (`TM-21`). Unauthorized peer fields return uniform `GQL-062` / `GAP_FORBIDDEN` responses (`TM-10`), omitting Cedar determining rule IDs (`SEC-023`).
- **FED-009 (Cycle Detection, Hop Ceiling, Cost Budget & Deadline Propagation — `INV-12`, `INV-20`, `NGC-025`, `NGC-042`, `GQL-041`, `RUN-005`, `RUN-030`, `RUN-031`).**
  - Every peer RPC carries `CallContext.hop_count` (`uint32`), `CallContext.trace_path` (`repeated string`), `CallContext.deadline_unix_ms`, and `CallContext.remaining_cost_units` (`proto/gap/ngc/v1/ngc.proto`).
  - Per `NGC-042` & `INV-20`: upon receiving any peer request (query, mutation, subscription, task, or `gap.pipeline` step), the receiving node MUST check if its own `node_id` already exists in `trace_path` (rejecting `GAP_LOOP_DETECTED` / `TM-20`) or if `hop_count + 1 > max_hops` (default `4`, rejecting `GAP_HOP_LIMIT`), otherwise forwarding `hop_count + 1` and appending `node_id` to `trace_path`.
  - Aggregator subtracts RPC/network margin from `deadline_unix_ms` before calling each peer (`RUN-030`); stream drop / client disconnect cancels peer gRPC streams immediately (`NGC-025`, `RUN-031`). `GQL-041` budget planning bounds transitive cost (`RUN-005`) using the peer's advertised `OperationDescriptor.cost_weight`.
- **FED-010 (Federated Mutations, Approvals, Idempotency, Spotlighting & Cross-Node Rule-of-Two — `INV-11`, `ADR-015`, `NGC-030`..`NGC-033`, `SEC-083`, `SEC-084`, `RUN-071`, `RUN-074`).**
  - Mutating peer operations MUST execute through `MutateRequest` carrying deterministic `(tenant_id, idempotency_key)` (`NGC-030`), `dry_run` support (`NGC-031`), and human `ApprovalProof` (`NGC-032`, `RUN-071`) verified by both aggregator policy and peer policy (`TM-15`, `TM-16`).
  - Any data read from a `T2` peer (or spotlighted `T1` peer) carries sanitized untrusted provenance (`ING-020`, `SEC-081`) and triggers `<gap:untrusted>` spotlighting on facade outputs (`SEC-083`, `CMP-007`) plus Rule-of-Two `A` taint escalation (`SEC-084`, `TM-05`) so chained cross-node mutations force `INPUT_REQUIRED` approval.
  - Multi-peer mutating plans use opt-in best-effort saga compensation (`NGC-033`, `RUN-074`); distributed 2PC across autonomous peers remains explicitly unsupported.
- **FED-011 (Composable Integration with Execution Receipts, Vector Stores, and Dataflow Pipelines).**
  - **Execution Receipts (`spec/10-receipts.md`):** When an aggregator issues a `GapExecutionReceipt`, each peer response may return a peer-signed compact `GapPeerReceipt` committed into the aggregator's `credentialSubject.subReceipts[]` array (bound by `peerNodeId`, `peerSpecHash`, `peerPolicyVersionHex`, `peerAuditRecordHash`, `peerResultHash`), yielding cryptographically verifiable cross-organizational accountability without cross-org `AuditLog` access.
  - **Vector Stores (`spec/11-vector.md`):** Federated peer vector branches propagate tenant-scoped `EmbeddingSpace` Cedar pre-filters and finite `f32` validation end-to-end across nodes.
  - **Dataflow Pipelines (`spec/12-pipeline.md`):** A single aggregator `Query.gap.pipeline` (or `Mutation.gap.runPipeline`) can compose a step on `peer_alpha` (`searchVectors` or `customer`) directly into a `FOREACH_ITEM`-batched step on `peer_beta` (`orders_byCustomer`) with per-hop Cedar authz, hop-loop tracking (`INV-20`), and Rule-of-Two taint propagation (`TM-05`).
- **FED-012 (Optional Single-Hop Subgraph Selection Coalescing — `gap.peer.subgraph_query`).**
  - When multiple `@join`-linked fields in a client's GAP-QL selection set resolve against distinct branches hosted on the *same* peer GAP node `P`, the aggregator's `PlanLayer` MAY coalesce them into one multi-field peer request (`gap.peer.subgraph_query` advertised in `OperationDescriptor.annotations` / `Capabilities`), preserving per-request snapshot generation pinning (`INV-01`) on peer `P` and reducing WAN round-trips while keeping fallback compatibility with standard single-operation `Query`.
- **FED-013 (Embeddable Child-Node Gateway Contract — `ADR-046`).**
  - `gap-server` (`L5`) MUST expose a programmatic `EmbeddedGatewayBuilder` allowing native Rust host applications to register in-process `Connector` branches, optional custom `A2aTaskBackend`, optional `DecisionEvaluationService`, and fail-closed `NgcPeerService` (`/gap/ngc/v1/*` + `/gap.ngc.v1.Connector/*`, disabled by default unless explicitly enabled via `peer_inbound = true` or `[federation].inbound_enabled = true`), returning a composable `axum::Router` serving `/graphql`, `/graphql/stream`, `/mcp`, `/.well-known/agent-card.json`, `/a2a`, `/message:send`, `/message:stream`, `/tasks`, `/ag-ui`, `/gap/ngc/v1/*`, `/gap.ngc.v1.Connector/*`, `/healthz`, `/readyz`, and `/metrics`.
  - When any registered branch advertises `OpKind::Mutation` operations while setting `capabilities.idempotency == false` (`NGC-030`), `EmbeddedGatewayBuilder::build` MUST record a structured composition warning so host operators detect disabled `wasReplayed` replay enforcement.
- **FED-014 (Modular `embed-minimal`, Explicit Router Composition, Direct In-Process Connectors & Wait-Free Dynamic Registration — `ADR-047`, `INV-01`, `INV-02`).**
  - `gap-server` (`L5`) MUST support building with `--no-default-features --features embed-minimal` (omitting `http3` QUIC and external protocol adapters while retaining `SEC-112` `rustls` settings whenever `http3` is enabled).
  - Embedded in-process `Connector` branches MUST execute directly via in-memory `InProcess<C>` + `InProcessTaskTransport<C>` without loopback gRPC socket/duplex marshaling, and `EmbeddedGateway` MUST expose direct in-process `execute` / `decide` plus non-fallback `routes_explicit` (`gap_transport::router_without_fallback`) for conflict-free `.merge(...)` into host routers.
  - Runtime hot-registration (`EmbeddedGateway::register_branch` / `unregister_branch`) MUST update a wait-free `ArcSwap<ConnectorRegistry>` handle on `AppState` (`INV-02` zero hot-path locks): `register_branch` MUST swap the new `ConnectorRegistry` before publishing the new `Snapshot` generation, and `unregister_branch` MUST publish the removed `Snapshot` generation before removing the client entry so in-flight requests pinned to the old generation (`INV-01`) never encounter missing clients.

---

## 3. Illustrative Multi-Node Supergraph SDL & Query (Informative)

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

## 4. Security & Threat Model Alignment

| Threat Vector | Federation Mitigation | Threat Model Ref |
|---|---|---|
| **Peer rug-pull** (compromised/upgraded peer mutates descriptions post-approval) | Aggregator pins its own computed BLAKE3 `desc_hash` per peer operation (`INV-08`, `SEC-082`); `ING-052` drift polling triggers `DRIFT` quarantine + re-approval (`ING-053`). | `TM-02` |
| **Confused deputy / token replay across federated nodes** | Zero bearer passthrough (`SEC-011`); mTLS SPIFFE peer auth (`SEC-001`) + audience-restricted RFC 8693 Token Exchange (`RFC 8707`, `NGC-081`) with attenuated scopes (`SEC-012`). | `TM-04` |
| **Indirect prompt injection traversing peer boundaries** | `ING-020` text sanitization, `<gap:untrusted>` spotlighting on `T2` (and spotlighted `T1`) peer outputs (`SEC-083`, `CMP-007`), and Rule-of-Two taint propagation forcing `ApprovalProof` (`SEC-084`). | `TM-05` |
| **SSRF via peer endpoint configuration / dynamic discovery** | Static allow-listed peer config or approved proposals only (`ADR-013`); all outbound peer connections pass `EgressGuard` (`SEC-075`) and TLS/mTLS verification (`NGC-001`). | `TM-06` |
| **Cross-tenant data or join-key leakage between peers** | `Sketch` verification transmits only tenant-salted 64-bit truncated BLAKE3 hashes (`NGC-050`); both aggregator and peer isolate requests by `TenantScope` (`INV-09`, `INV-19`). | `TM-09` |
| **Authorization-by-join / cross-node existence oracle** | Dual Cedar check `Permit(Aggregator) ∧ Permit(Peer)` before returning joined rows; denied peer operations/fields return uniform `GAP_FORBIDDEN` (`GQL-062`), concealing `determining_policies` (`SEC-023`). | `TM-10` / `TM-21` |
| **Amplification / routing cycle across federated peers (`A -> B -> A`)** | Topological supergraph check at composition + mandatory runtime `INV-20` cycle rejection (`trace_path` membership -> `GAP_LOOP_DETECTED`) and `max_hops` ceiling (`NGC-042`) + `GQL-041` budget gate (`RUN-005`). | `TM-11` / `TM-20` |
| **Unapproved remote write / audit repudiation** | Signed `ApprovalProof` (`NGC-032`), tenant-bound `idempotency_key` (`NGC-030`), `SEC-041` canary redaction, and composable `GapPeerReceipt` (`spec/10-receipts.md`). | `TM-15`..`TM-18` |
| **Stale Cedar policy across federated plan caches** | Each node keys its plan cache (`ADR-009` §6) on its own local `policy_version`; peer policy reload invalidates affected plans immediately (`RUN-014`). | `TM-22` |

---

## 5. Verification & Non-Goals

Per `ADR-021`, all metrics are Targets/Gates until measured (`VER-030`, `VER-042`):
1. **Dual-Node NGC Conformance & Cross-Node Batching (`NGC-091`, `VER-010`, `VER-040`, `INV-18`):** Cross-node 500-customer join executes in `<= ceil(500 / max_batch_size)` RPC calls (`Complete.upstream_calls`), preserving partial error isolation (`RUN-024`, `NGC-020`), and inbound `NgcPeerService` passes `NGC-091` conformance fixtures.
2. **Privacy-Preserving Cross-Node `Sketch` Join Verification (`ADR-012`, `NGC-050`, `INV-06`):** `G1..G4` verifies overlap `>= 0.95` without transmitting plaintext keys, requires explicit admin approval before `ACTIVE`, and passes `ING-041` shadow canary.
3. **Security, Loop & Dual-Authz Matrix (`INV-04`, `INV-09`, `INV-20`, `SEC-011`, `TM-04`, `TM-20`, `TM-21`):** Cyclic topologies fail with `GAP_LOOP_DETECTED`, `hop > max_hops` fails with `GAP_HOP_LIMIT`, zero client bearer bytes cross the wire, dual Cedar rejects unauthorized RHS fields, and peer description drift triggers `DRIFT`.
4. **Progressive Disclosure & Zero-ML Gate (`GQL-022`, `ARC-001`, `ARC-002`, `VER-030`):** `tools/check_layers.py` passes with `adapters/gap-ngc-peer` (`L4`) free of ML dependencies, and MCP `tools/list` stays constant across `1,000+` federated operations.

**Explicit non-goals:** `TOURNAMENT` S1 voting (`ADR-016`, `ADR-019`, `ADR-025`), unauthenticated internet auto-discovery (`ADR-013`), cross-org distributed 2PC/ACID writes (`ADR-015`), and peerless gossip schema consensus without an aggregator node (`spec/09-compat.md` §4).
