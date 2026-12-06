# Connector Authoring Guide (NGC)

Normative specification: [03 — Native Graph Connector (NGC)](../../spec/03-ngc.md) (`NGC-001`..`NGC-063`), [11 — Vector Store NGC](../../spec/11-vector.md) (`VEC-001`..`VEC-012`), [13 — Supergraph Federation](../../spec/13-federation.md) (`FED-001`..`FED-012`), `proto/gap/ngc/v1/connector.proto`, `ADR-013`, `ADR-030`, `ADR-032`, `ADR-033`, `ADR-035`, and `INV-18`.

## 1. Connector Contract (`gap.ngc.v1.NativeConnector`)

A Native Graph Connector (NGC) bridges an external data source, API, vector database, peer GAP node, or internal service into GAP over gRPC (`tonic`) or in-process Rust trait wiring (`gap-ngc-sdk`). GAP ships **11 reference adapters** under `adapters/`: `gap-ngc-openapi`, `gap-ngc-graphql`, `gap-ngc-grpc`, `gap-ngc-sql`, `gap-ngc-cli`, `gap-ngc-code`, **`gap-ngc-vector`** (Qdrant, `pgvector`, Chroma — `ADR-030`), **`gap-ngc-peer`** (hierarchical GAP-to-GAP supergraph federation over `NGC-042` — `ADR-032`), **`gap-ngc-ndc`** (`ADR-038`), **`gap-ngc-olap`** (`ADR-039`, default `read_only = true`), and **`gap-ngc-surreal`** (`ADR-040`, supporting BSL-free SurrealDB 3.x `/sql` and 4.x `/ns/{ns}/db/{db}/sql` with `read_only_strict` & `read_only_max_staleness_ms <= 60_000`, `DATA-015`). See also [Installation & Rust SDK Guide](install-and-rust-sdk.md).

Every connector implements the core RPCs (`spec/03-ngc.md`, `NGC-020`):

1. `Describe` — Returns branch SDL snippet, capability descriptor (supported batch keys, `max_batch_keys`, `supports_idempotency_key`), and declared `@sideEffect` / `@pii` metadata.
2. `Query` / `BatchQuery` (`QueryRequest.foreach`) — Receives batched key frames sharing one root field and streams key-indexed `SlotRows` frames closed cleanly by `Complete` (`INV-18`, `NGC-020`, `ADR-035`: one round-trip per join batch, zero N+1 fan-out).
3. `Mutate` / `InvokeMutation` — Executes state-changing operations honoring `idempotency_key` and `dry_run` probes (`ADR-015`).
4. `Sketch` & `Health` — Emits tenant-salted key sketches for data-driven `@join` verification (`ADR-012`, `FED-006`) and reports connector readiness and protocol compatibility.

## 2. Native vs Emulated Batching & Single `ForeachCollector` Contract (`INV-18`, `ADR-035`)

- **OpenAPI / REST (`x-gap-in-param`):** Declare the upstream list/batch query parameter (for example `?ids=1,2,3` or `?id=1&id=2`) via `x-gap-in-param` in your OpenAPI operation so `gap-ngc-openapi` folds `K` join keys into `ceil(K / chunk_size)` HTTP requests.
- **SQL (`gap-ngc-sql`):** Translates key batches into bounded `ANY($1)` / `IN (...)` parameterized statements.
- **Vector Stores (`gap-ngc-vector`, `ADR-030`):** Implements `VectorBackend` drivers (`QdrantBackend`, `PgVectorBackend`, `ChromaBackend`) with finite `f32` validation (`VEC-005`), mandatory Cedar `EmbeddingSpace` + `tenant_id` pre-filter pushdown *before* ANN `topK` scoring (`VEC-008`, `VEC-009`), and `QueryRequest.foreach` batching (`VEC-007`).
- **Federated GAP Peers (`gap-ngc-peer`, `ADR-032`):** Mounts remote GAP nodes under deterministic `<peer_id>_<peer_branch>_*` prefixes (`FED-003`), enforces mTLS SPIFFE + RFC 8693 Token Exchange + `INV-20` loop guards (`FED-008`, `FED-009`), and batches cross-node joins via `QueryRequest.foreach` (`FED-007`).
- **Single `gap-ngc-sdk` Stream & Collector Contract (`ADR-035`):** All producers emit bounded frames via `SlotRows`, `partition_by_key`, and `ForeachRun::into_bounded_query_stream` (`NGC-027` byte cap, zero `AtomicBool` side channels), and all consumers — including untrusted federated peers — validate index closure through `ForeachCollector` (rejecting unknown indices, double closes, rows after close, or missing `Complete`).
- **Unified Outbound Networking (`gap-net`, `ADR-033`):** Every outbound HTTP/gRPC connector MUST dial through Layer L2 `crates/gap-net` (`hyper` + `tokio-rustls` `ring` + `x509-parser` in-handshake SPIFFE pinning + `gap_sec::egress` DNS pinning + `http_body_util::Limited`). Raw sockets, DNS helpers, or `reqwest::Client::builder` in production adapter crates fail CI via `python3 tools/check_egress.py`.
- **Custom Rust NGC SDK (`gap-ngc-sdk`):** Implement the async `ConnectorHandler` trait (illustrative signature, `ignore` doctest since workspace crates are not linked into `mdbook test`):

```rust,ignore
use gap_ngc_sdk::server::{BatchQueryInput, BatchQueryOutput, ConnectorHandler};
use gap_ngc_sdk::error::NgcError;

struct InventoryConnector;

impl ConnectorHandler for InventoryConnector {
    async fn batch_query(&self, req: BatchQueryInput) -> Result<BatchQueryOutput, NgcError> {
        let _keys = &req.keys;
        todo!("fetch all keys in one batched backend round-trip")
    }
}
```

## 3. Bounded Chunking Helper

Connectors MUST respect `max_batch_keys` (`INV-18`) when splitting large key sets into upstream batches:

```rust
fn count_batches(unique_keys: usize, max_batch_keys: usize) -> usize {
    assert!(max_batch_keys > 0);
    if unique_keys == 0 {
        0
    } else {
        unique_keys.div_ceil(max_batch_keys)
    }
}

fn main() {
    assert_eq!(count_batches(0, 64), 0);
    assert_eq!(count_batches(64, 64), 1);
    assert_eq!(count_batches(65, 64), 2);
}
```

## 4. Untrusted Error Mapping (`NGC-060`..`NGC-063`, `INV-15`)

Connectors MUST classify failures using `gap.ngc.v1.ErrorCode` (`PERMISSION_DENIED`, `RESOURCE_EXHAUSTED`, `DEADLINE_EXCEEDED`, `INVALID_ARGUMENT`, `UPSTREAM_ERROR`, etc.). At the gateway boundary (`gap-exec`), connector `details` maps are dropped, control characters and stack traces are stripped, and untrusted messages are clamped to `<= 300` Unicode scalar values (`GQL-072`, `NGC-061`). Never pass raw secrets, connection strings, or stack traces back across `BatchQuery` or `InvokeMutation`.

## 5. Verifying Your Connector

Validate any connector against the language-independent conformance kit (`VER-010`, `VER-011`):

```bash
cargo run -p gap-conformance -- --connector-kit --target http://127.0.0.1:50051
```
