# GAP — Graph Agent Protocol

**GAP (Graph Agent Protocol)** is a typed, GraphQL-profile gateway written in Rust across `38` layered crates that unifies heterogeneous tools, REST/OpenAPI APIs, GraphQL subgraphs (Apollo Federation v2, Relay connections, live SSE subscriptions, Hasura-style SQL dialects, Prisma PSL), gRPC/Protobuf services, SQL stores, Hasura NDC v0.2 bridges, guarded read-mostly OLAP engines, BSL-free SurrealDB 3.x endpoints, external vector stores (`Qdrant`, `pgvector`, `Chroma`), federated peer GAP supergraphs, code/document context graphs, and agent-to-agent tasks behind progressive-disclosure discovery, batched federation, static dataflow pipelines, portable W3C VC v2.0 execution receipts, deterministic Cedar authorization, and lock-free hot-swappable snapshots.

## Key Architectural Properties (`1.0-RC` + `v1.1` / `M8` + `v1.2a` / `M9`)

- **Static Five-Tool MCP Surface & AG-UI `v1.0` (`CMP-002`, `CMP-008`, `CMP-025`..`CMP-028`):** MCP agents see `gap_search`, `gap_describe`, `gap_query`, `gap_mutate`, and `gap_task` in `651` tokens (`<= 1,200` gate `G-F1`) across `5..1,000` downstream branches, while interactive frontends connect via `POST /ag-ui` SSE streams with structured `interrupt` / `resume` approval gates and escaped `<gap:untrusted>` spotlighting.
- **Wait-Free RCU Snapshots (`INV-01`, `INV-02`):** Every request pins an immutable `Arc<Snapshot>` backed by a pure-Rust AVL `OrdMap` with zero locks on the hot execution path.
- **Deterministic Execution & Pluggable System-1 Routers (`ARC-002`, `INV-04`, `INV-17`, `ADR-028`):** ML models never sit on the execution, authz, planning, or query-execution path. Optional System-1 decision models (`laya_candle`, `@receptron/laya`, TypeSafe `Jev`, and Google `Gemini Decision 1` via `[router]`) operate solely behind calibrated conformal discovery (`RTE-049`, `INV-17`).
- **Batched Federation, GraphQL Ecosystem v2, NDC & Analytical/Data Adapters (`INV-18`, `ADR-030`..`ADR-032`, `ADR-035`, `ADR-037`..`ADR-040`):** Shared `SlotRows` / `ForeachCollector` batching eliminates `O(N)` waterfalls across OpenAPI, SQL, `gap-ngc-vector` (mandatory Cedar `EmbeddingSpace` pre-filters pushed before ANN ranking), `GapQuery.pipeline` / `GapMutation.runPipeline`, `gap-ngc-peer` federation, Hasura `_in` + Relay/SSE/`@format(as: COLUMNAR)` (`51.5%–52.2%` byte savings), `gap-ngc-ndc`, `gap-ngc-olap` (`read_only = true` default + opt-in partition-guarded append `INSERT`), and BSL-free `gap-ngc-surreal` over `gap-net` (`0` new third-party crates).
- **Portable Execution Receipts & Hardened Defense in Depth (`REC-001`..`REC-010`, `SEC-001`..`SEC-103`, `ADR-029`, `ADR-033`..`ADR-036`):** Opt-in W3C VC v2.0 `eddsa-jcs-2022` execution receipts with `AuditAnchor` v2 BLAKE3 Merkle proofs and offline `gap receipt verify`; unified L2 `gap-net` outbound stack (`hyper` + `tokio-rustls` `ring` + `x509-parser` SPIFFE pin + `gap_sec::egress`, `0` violations across `415` production files); gateway-wide shared `Arc<Redactor>` / `RedactingVault` across all `12` protocols, response payloads, and SSE streams + strict `0600` secret files; BLAKE3 hash chains; dual-stack HTTP/2 + HTTP/3 QUIC (`0-RTT` disabled); and bounded 2-round security hardening (`docs/gates/M9-hardening.md`: `PASS`, `0` confirmed `CRITICAL`/`HIGH`/`MEDIUM`, `20` fuzz targets).

## Getting Started

1. Read [Concepts & Architecture](../../docs/guides/concepts.md).
2. Run the live two-branch demo in [5-Minute Quickstart](../../docs/guides/quickstart.md).
3. Connect an IDE or CLI agent using [MCP Host Integration Guides](../../docs/hosts/README.md).

## Minimal Doc-Test Check (`INV-09`, `GQL-022`)

```rust
fn format_tenant_scoped_key(tenant_id: &str, key_id: &str) -> String {
    assert!(!tenant_id.is_empty());
    assert!(!key_id.is_empty());
    format!("tenant:{tenant_id}:plan:{key_id}")
}

fn main() {
    let k1 = format_tenant_scoped_key("acme", "op_42");
    let k2 = format_tenant_scoped_key("beta", "op_42");
    assert_ne!(k1, k2);
    assert!(k1.starts_with("tenant:acme:"));
}
```
