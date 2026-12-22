# GAP — Graph Agent Protocol

**GAP (Graph Agent Protocol v2.0.1)** is a typed, GraphQL-profile gateway written in Rust across `40` layered crates (`40/40` `#![forbid(unsafe_code)]`, `0` new external crates in `M21`) that unifies `15` backend protocols in `gap.toml`—OpenAPI REST, GraphQL subgraphs (Apollo Federation v2, Relay, live SSE, Hasura-style SQL, Prisma PSL), gRPC/Protobuf, SQL, CLI, AST code graphs, Hasura NDC v0.2, guarded OLAP, BSL-free SurrealDB 3.x & 4.x (`path_scoped_v4`), external vector stores (`Qdrant`, `pgvector`, `Chroma`), federated peer GAP supergraphs, MCP `2026-07-28`, `A2A v1.0` (`[branches.a2a]`), semantic-first Browser AXTree & W3C WebMCP (`[branches.browser]`, `gap-ngc-browser`, `ADR-055`), and sandboxed Desktop Accessibility (`[branches.computer]`, `gap-ngc-computer`, `ADR-056`)—plus the **Adaptive Hardware-Symbiotic Engine (`spec/20-adaptive-engine.md`, `ADR-057`..`ADR-059`, `OPT-001`..`OPT-016`)**, AG-UI v1.0 SSE frontends, System-1 Decision Models v2 over native `gap-net` PQC HTTPS TLS (`ADR-054`, `gemini-decision-2`, `jev-1.16.0` LTSafe, `NOUL` criteria), `0`–`3` hot-toggle runtime transport modes (`local_ipc`, `offline_lan`, `http_server`), multi-replica scale primitives (`SnapshotCache`, `ResponseCache`, `DistributedStore`), and safe-Rust LMAX Disruptor rings, `GAPB` v1 binary IPC/LAN pipelining, `OperationCache` + pre-parse `ResponseCache`, `MicroBatchCoalescer`, `DisruptorSubscriptionHub`, and `ThreadPerCore` `SO_REUSEPORT` (`spec/18-lmax-high-throughput.md`).

## Key Architectural Properties (`v2.0.1` / Milestones `M0`–`M21` + `M20 r7–r12`)

- **Adaptive Hardware-Symbiotic Engine (`spec/20-adaptive-engine.md`, `ADR-057`..`ADR-059`, `OPT-001`..`OPT-016`):** Negative-only zero-trust probabilistic filters (`SplitBlockBloomFilter`, `BinaryFuse8Filter` with SBBF fallback, CSPRNG-salted `CountMinSketch`, 10-bit `HyperLogLog`, dual-window `RotatingNegativeShield`), startup `HardwareProfile::detect()` + deterministic `AdaptiveSelector`, zero-alloc `SlotPoolRing` (`4.8 M ops/s`, `100.00%` pointer stability), lock-free Aho-Corasick `Redactor` (`8.19x` / `108.7 MiB/s`), Cedar equivalence-class bitsets (`61.51x` / `54.9 ns/res` on 20-policy bundle; `13.25x` / `53.3 ns/res` on 3-policy fixture), SQ8 (`28.13%` f32) & Binary (`3.13%` f32) + CSR-HNSW (`90.4 us` p50, `10,912.5 QPS`, `R@10 1.0000`), Block-Max WAND BM25 (`58.11x`, `0` mismatches), `SnapshotSymbolTable` MPHF, Bloom semi-join pushdown (`-94.24%` wire bytes), `ColumnarSoaTable` (`-70.49%` RAM), SQLite `IdempotencyStore` shield (`100.00%` fresh DB bypass, `163 ns` p50), `[engine]` config, and `gap doctor` `engine.adaptive` (`check_adaptive_engine`).

- **System-1 Decision v2 & Native `gap-net` PQC HTTPS TLS (`spec/04-routing.md`, `ADR-054`, `RTE-047`..`051`, `RTE-067`):** `gap-s1` adds `RouterProviderConfig::GeminiDecisions` (`"gemini_decisions"` / alias `"gemini_decision_2"` defaulting to `"gemini-decision-2"` with full `[0.0, 1.0]` `noul`, spread-aware `score.confidence`, and `usage.total_input_tokens` alongside `gemini_decision_1` compat), TypeSafe `Jev 1.16.0 LTSafe` (`jev-1.16.0`) + optional 2-key `{"true","false"}` `NOUL` criteria (`DecisionQuestion::NoulWithCriteria`) + object/string `score.legend`, and native `gap-net` `https://` TLS (`tls_ca_secret`, `use_system_ca_bundle = true`, `pqc_tls_mode`) with fail-closed `INV-17` fallback (`GAP_DISCOVERY_DEGRADED`), deterministic `RTE-067` `CalibrationTable` invalidation, and `gap doctor` `[router]` checks.

- **LMAX Mechanical Sympathy, `GAPB` v1 Binary IPC & Thread-per-Core (`spec/18`, `ADR-051`..`ADR-053`):** Safe-Rust (`#![forbid(unsafe_code)]`) `SpscRing`, `MpscRing`, and `SpmcBroadcastRing` drive lock-free Smart Batching (`NonBlockingAuditSequencer` coalescing SQLite WAL `fsync` commits, `DisruptorSubscriptionHub`, and opt-in tenant-isolated `MicroBatchCoalescer`), paired with Cedar-isolated `OperationCache`, pre-parse `ResponseCache`, auto-negotiated 10-byte `"GAPB"` v1 binary framing (`gap exec --framing auto|json|binary`), and multi-shard `SO_REUSEPORT` `ThreadPerCore` HTTP listeners.

- **0–3 Hot-Toggle Transports, Local IPC & Offline PQC LAN (`spec/17`, `ADR-048`, `ADR-049`):** `TransportModeController` enables `0`, `1`, `2`, or `3` concurrent transport doors (`local_ipc`, `offline_lan`, `http_server`) over uniform GAP-QL and Cedar rules (`OPS-050`, `OPS-051`); `EndpointUri` validates 9 canonical schemes (`exec://`, `stdio://`, `unix://`, `npipe://`, `ssh://`, `lan+pqc://`, `https://`, `h3://`, `grpc://`) with server-stamped `TransportOrigin` provenance (`OPS-056`); `unix://` (`0700`/`0600` + `SO_PEERCRED`/`LOCAL_PEERCRED`), `npipe://` (owner DACL), sandboxed idle-TTL `StdioPeerTransport`, fixed-argv `SshPeerTransport`, and offline `lan+pqc://` (hybrid `ML-DSA-65 + Ed25519` over `X25519MLKEM768` with RFC 10073 SAS/QR TOFU defaulting to `T2` and scoped LAN `EgressGuard`) operate alongside `gap {exec, ls, search, schema, decide, hub}` (`22` subcommands).
- **Warm Caches, 4-Trait Distributed Stores & Cluster Quotas (`ADR-048`, `ADR-050`):** Atomic BLAKE3 `SnapshotCache` accelerates cold startups (`OPS-054`); opt-in Moka `ResponseCache` isolates read-only queries by `(tenant, snapshot_gen, policy_version, principal_visibility_hash, operation_hash, canonical_variables_hash, transport_origin)` and invalidates on branch mutations (`RUN-097`..`099`); `DistributedStore<T>` and `store-surreal` implement all 4 traits (`ContextStore`, `TaskStore`, `IdempotencyStore`, `AuditLog`) with CAS leases/hash chains (`RUN-092`..`095`) and `cluster_replicas` quota division (`RUN-096`).
- **Static Five-Tool MCP Surface & AG-UI `v1.0` (`CMP-002`, `CMP-008`, `CMP-025`..`CMP-029`):** MCP agents see `gap_search`, `gap_describe`, `gap_query`, `gap_mutate`, and `gap_task` in `651` tokens (`<= 1,200` gate `G-F1`), while interactive frontends connect via `POST /ag-ui` SSE streams and `A2A v1.0` supports dual-mode `{ gapql }` + `with_a2a_text_agent` `{ text }` hooks (`ADR-046`, `ADR-047`).
- **Modular Embeddable Mesh & Browser SDKs (`FED-014`, `OPS-055`, `ADR-047`, `ADR-048`):** Embed only the execution core with `embed-minimal` (or add `embed-ipc` for local IPC without HTTP/3 or WAN adapters), zero-spawn `InProcess` branches, `routes_explicit()`, wait-free `ArcSwap` hot branch swap, and browser-isomorphic TypeScript (`WebCrypto`) + Python SDKs.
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
