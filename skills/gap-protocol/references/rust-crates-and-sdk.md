# GAP Rust Crates & SDK Integration Guide (`v2.2.0`)

## 1. Crate Layer Map (`ARC-001`..`ARC-003`, `FED-014`, `OPS-055`)

GAP separates responsibilities across strict dependency layers (`tools/layers.toml`):

| Layer | Crates | Role in External Projects |
|---|---|---|
| **L0** | `gap-core` | Core IDs, `AdaptiveEngineConfig` (`[engine]`), `filters` (`SplitBlockBloomFilter`, `BinaryFuse8Filter`, `CountMinSketch`, `HyperLogLog`, `RotatingNegativeShield`), `hw_profile` (`HardwareProfile`, `AdaptiveSelector`), `SlotPoolRing`, LMAX `ring`, `TransportModesConfig`, `EndpointUri`, `TransportOrigin`, `ResponseCacheConfig`, `ClusterQuotaConfig`, `Snapshot`, `49 ErrorCode`, `OrdMap`, `OutboundHttpTransport` |
| **L1** | `gap-sec`, `gap-proto`, `gap-ql`, `gap-index`, `gap-store`, `gap-balance`, `gap-models` | Pure-Rust FIPS 203/204 PQC + Ed25519 crypto, RFC 10073 hybrid TOFU + SAS/QR `LanTrustStore`, Cedar authz, W3C VC v2.0 receipts, `EgressGuard`, `NonBlockingAuditSequencer` Diamond SQLite WAL batching, `DistributedStore<T>` 4-trait CAS + `store-surreal`, `"GAPB"` v1 binary wire frames (`gap-proto::wire`), BM25+HNSW index |
| **L2** | `gap-net`, `gap-ngc-sdk`, `gap-route`, `gap-plan`, `gap-ingest` | `EgressGuard`-pinned HTTP/TLS/gRPC client (`X25519MLKEM768` + SPIFFE + scoped LAN) + `gap-net::listener` (`SO_REUSEPORT`), `Connector`/`ForeachCollector`, `StdioRpcClient`/`serve_stdio_with_shutdown` (`GAPB` v1 binary + NDJSON), schema extraction (`OpenAPI`/`Prisma`/Fed v2) |
| **L3** | `gap-exec`, `gap-snapshot`, `gap-s1` | `ArcSwap` snapshot hot-swap (`INV-01`), BLAKE3-verified atomic `SnapshotCache` (`OPS-054`), batched DataLoader + static DAG pipeline executor (`INV-18`), tenant-isolated `MicroBatchCoalescer`, `DisruptorSubscriptionHub` SPMC stream, optional non-generative System-1 routers (`gemini-decision-2`, `jev-1.16.0` LTSafe, Laya `0.6.0` / `Vega-U` `LayaServeBackend`, legacy compat, `NoulWithCriteria`, native `gap-net` HTTPS TLS, `INV-17`) |
| **L4** | `gap-transport`, `gap-mcp`, `gap-a2a`, `gap-agui`, `gap-ngc-*` (`16` NGC adapters incl. `lsp`, `docs`, `media`) | HTTP/1.1+2 + optional `http3` QUIC + `serve_thread_per_core`, `embed-ipc` UDS/npipe/stdio (`{`/NDJSON & `GAPB` v1 binary pipelining), Cedar-isolated `OperationCache` & pre-parse `ResponseCache`, `cluster_replicas` rate divisor, `router_without_fallback`, MCP `2026-07-28`, A2A `v1.0` dual-tier profiles, AG-UI `v1.0`, `16` NGC adapters (`openapi`, `graphql`, `sql`, `grpc`, `cli`, `code`, `vector`, `ndc`, `olap`, `surreal`, `peer`, `browser`, `computer`, `lsp`, `docs`, `media`) |
| **L5/L6** | `gap-server`, `gap-cli`, `gap-conformance` | Modular gateway assembly (`embed-minimal`, `embed-ipc`, `http3`, `s1`, `adapter-*`, `full`), `EmbeddedGatewayBuilder` + `TransportModeController` (`0`–`3` hot-toggle), `gap` CLI binary (`22` subcommands incl. `exec`, `ls`, `search`, `schema`, `decide`, `hub`), conformance harness |

## 2. Adding GAP Crates to `Cargo.toml` (`embed-minimal`, `embed-ipc`, or `full`)

GAP crates are installed from the Git repository (not yet published to `crates.io`). Workspace crates (`43/43` `#![forbid(unsafe_code)]`), `fuzz`, the Python SDK (`sdks/python`), and the TypeScript SDK (`sdks/typescript`) are versioned at **`2.2.0`** and require Rust `1.98.1` (`edition = "2024"`). External embedders select only the transport surface they need:

- **`embed-minimal`:** Direct in-process `EmbeddedGateway` (`0` active listener modes valid per `OPS-050`), `execute()`/`decide()`, hot `register_branch()`/`unregister_branch()`, `routes_explicit()`, and `with_a2a_text_agent()` without compiling HTTP/3, S1, or external adapters.
- **`embed-ipc` (`OPS-055`):** Extends `embed-minimal` to compile local IPC listeners and connectors (`unix://`, `npipe://`, `stdio://`) while still omitting TCP `http_server`, `http3` QUIC, and external WAN adapters.

```toml
[dependencies]
gap-core = { git = "https://github.com/vnknowledge2014/omni-graph-protocol", branch = "main" }
gap-sec = { git = "https://github.com/vnknowledge2014/omni-graph-protocol", branch = "main" }
gap-net = { git = "https://github.com/vnknowledge2014/omni-graph-protocol", branch = "main" }
gap-ngc-sdk = { git = "https://github.com/vnknowledge2014/omni-graph-protocol", branch = "main" }
gap-transport = { git = "https://github.com/vnknowledge2014/omni-graph-protocol", branch = "main", default-features = false, features = ["embed-ipc"] }
gap-server = { git = "https://github.com/vnknowledge2014/omni-graph-protocol", branch = "main", default-features = false, features = ["embed-minimal", "embed-ipc"] }
```

### Hot-Toggle Modes & Warm `SnapshotCache` on `EmbeddedGateway` (`OPS-050`, `OPS-054`)

```rust
let gw = EmbeddedGatewayBuilder::from_config(cfg).build().await?;
println!("SnapshotCache hit: {}", gw.snapshot_cache_status().from_cache);

// Atomically toggle 0-3 transport modes at runtime without dropping in-flight requests
let status = gw.enable_local_ipc(local_ipc_cfg).await?;
let _ = gw.set_transport_modes(next_modes).await?;
```

## 3. Distributed 4-Trait Store Parity & Custom Connectors (`RUN-092`..`095`)

- **4-Trait Distributed Storage (`gap-store`):** `DistributedStore<T>` over injected `DistributedStoreTransport` (zero direct sockets in `gap-store`, `ADR-033`, `ARC-007`) and `--features store-surreal` both implement all 4 traits (`ContextStore`, `TaskStore` CAS leases, `IdempotencyStore` 3-state CAS with BLAKE3 fingerprint & stuck-lease takeover, and `AuditLog` monotonic hash-chained append/verify).
- **Custom Connector (`gap_ngc_sdk::connector::Connector`):** Implement `describe`, `query` (batched `QueryRequest.foreach` via `SlotRows` + `ForeachCollector`, `INV-18`), `mutate` (`idempotency_key` + `dry_run` + Ed25519 `ApprovalProof`), `sketch` + `health`, and route all outbound HTTP/gRPC exclusively through `gap_net::HttpClient` (`python3 tools/check_egress.py`).
