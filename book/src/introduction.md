# GAP — Graph Agent Protocol

**GAP (Graph Agent Protocol v1.2.6)** is a typed, GraphQL-profile gateway written in Rust across `38` layered crates that unifies `13` backend protocols in `gap.toml`—OpenAPI REST, GraphQL subgraphs (Apollo Federation v2, Relay, live SSE, Hasura-style SQL, Prisma PSL), gRPC/Protobuf, SQL, CLI, AST code graphs, Hasura NDC v0.2, guarded OLAP, BSL-free SurrealDB 3.x & 4.x (`path_scoped_v4`), external vector stores (`Qdrant`, `pgvector`, `Chroma`), federated peer GAP supergraphs, MCP `2026-07-28`, and `A2A v1.0` (`[branches.a2a]`)—plus AG-UI v1.0 SSE frontends.

## Key Architectural Properties (`v1.2.6` / Milestones `M0`–`M15`)

- **Static Five-Tool MCP Surface & AG-UI `v1.0` (`CMP-002`, `CMP-008`, `CMP-025`..`CMP-029`):** MCP agents see `gap_search`, `gap_describe`, `gap_query`, `gap_mutate`, and `gap_task` in `651` tokens (`<= 1,200` gate `G-F1`), while interactive frontends connect via `POST /ag-ui` SSE streams and `A2A v1.0` supports dual-mode `{ gapql }` + `with_a2a_text_agent` `{ text }` hooks (`ADR-046`, `ADR-047`).
- **Modular Embeddable Mesh & Browser SDKs (`FED-014`, `ADR-047`):** Embed only the execution core with `default-features = false, features = ["embed-minimal"]`, zero-spawn `InProcess` branches, `routes_explicit()`, wait-free `ArcSwap` hot branch swap, and browser-isomorphic TypeScript (`WebCrypto`) + Python SDKs.
- **Wait-Free RCU Snapshots & Confluent Tree-Fold (`INV-01`, `INV-02`, `ADR-044`):** Every request pins an immutable `Arc<Snapshot>` backed by a pure-Rust AVL `OrdMap` and coalesces pure-read foreach batches via lock-free binary tree-fold (`FLOW-013`).
- **Deterministic Execution & Universal `[embeddings]` (`ARC-002`, `INV-04`, `INV-17`, `ADR-042`, `ADR-045`):** Execution and Cedar authorization stay `0%` ML; `Query.gap.decide` exposes `0`-output-token routing (`GQL-025`, `RTE-050`), `[embeddings]` supports 5 local/cloud dialects with privacy lock & BM25 fallback, and `[ingest.enricher]` runs strictly in the ingestion control plane.
- **Batched Federation, NDC & Data Adapters (`INV-18`, `ADR-030`..`ADR-040`):** Shared `SlotRows` / `ForeachCollector` batching eliminates `O(N)` waterfalls across OpenAPI, SQL, Vector, GraphQL, NDC, OLAP, and BSL-free SurrealDB 3.x/4.x over `gap-net`.
- **Post-Quantum Defense in Depth & Execution Receipts (`ADR-029`, `ADR-033`..`043`):** Pure-Rust `X25519MLKEM768` + `ML-DSA-65/87` (`< 4096`-bit RSA banned), hybrid W3C VC v2.0 receipts (`gap receipt verify --require-pqc`), unified `gap-net` egress guard (`0` CI violations), shared `Arc<Redactor>`, GraphQL anti-harvesting (`GQL-063`/`GQL-064`), HTTP/3 QUIC (`0-RTT` disabled), and bounded round-2 security hardening (`docs/gates/M9-hardening.md`).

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
