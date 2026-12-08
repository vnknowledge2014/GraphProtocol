# GAP Rust Crates & SDK Integration Guide (`v1.2.6`)

## 1. Crate Layer Map (`ARC-001`..`ARC-003`, `FED-014`)

GAP separates responsibilities across strict dependency layers (`tools/layers.toml`):

| Layer | Crates | Role in External Projects |
|---|---|---|
| **L0** | `gap-core` | Core IDs (`TenantId`, `BranchUid`, `TaskId`), `ServerConfig` (`PqcTlsMode`), `Snapshot`, error codes (`ErrorCode`, `NgcErrorCode`), `OrdMap`, `OutboundHttpTransport` trait |
| **L1** | `gap-sec`, `gap-proto`, `gap-ql`, `gap-index`, `gap-store`, `gap-balance`, `gap-models` | Pure-Rust FIPS 203/204 PQC + Ed25519 crypto, JWKS/JWT validator, Cedar authz engine, W3C VC v2.0 receipts, `EgressGuard`, `Vault`/`Redactor`, protobuf wire types, BM25+HNSW index |
| **L2** | `gap-net`, `gap-ngc-sdk`, `gap-route`, `gap-plan`, `gap-ingest` | `EgressGuard`-pinned HTTP/TLS/gRPC client (`X25519MLKEM768` + SPIFFE), `Connector`/`ForeachCollector` SDK, schema extraction (`OpenAPI`/`Prisma`/Federation v2) |
| **L3** | `gap-exec`, `gap-snapshot`, `gap-s1` | `ArcSwap` snapshot hot-swap (`INV-01`), batched DataLoader + static DAG pipeline executor (`INV-18`), optional non-generative System-1 routers (`INV-17`) |
| **L4** | `gap-transport`, `gap-mcp`, `gap-a2a`, `gap-agui`, `gap-ngc-*` (`11` NGC adapters) | Dual-stack HTTP/2 (`--no-default-features`) + optional HTTP/3 QUIC transport, `router_without_fallback`, MCP `2026-07-28`, A2A `v1.0`, AG-UI `v1.0`, and connectors (`openapi`, `graphql`, `grpc`, `sql`, `cli`, `code`, `vector`, `peer`, `ndc`, `olap`, `surreal`) |
| **L5/L6** | `gap-server`, `gap-cli`, `gap-conformance` | Modular gateway assembly (`embed-minimal`, `http3`, `s1`, `adapter-*`, `full`), `EmbeddedGatewayBuilder` + dynamic mesh + `with_a2a_text_agent` (`FED-014`, `CMP-029`), `gap` CLI binary (`16` subcommands), offline conformance test suite |

## 2. Adding GAP Crates to `Cargo.toml` (`embed-minimal` or `full`)

GAP crates are installed from the Git repository (not yet published to `crates.io`). Require Rust `1.98.1` (`edition = "2024"`). External embedders that do not need HTTP/3, S1, or external DB adapters can disable default features via `default-features = false, features = ["embed-minimal"]`:

```toml
[dependencies]
gap-core = { git = "https://github.com/vnknowledge2014/GraphProtocol", branch = "main" }
gap-sec = { git = "https://github.com/vnknowledge2014/GraphProtocol", branch = "main" }
gap-net = { git = "https://github.com/vnknowledge2014/GraphProtocol", branch = "main" }
gap-ngc-sdk = { git = "https://github.com/vnknowledge2014/GraphProtocol", branch = "main" }
gap-transport = { git = "https://github.com/vnknowledge2014/GraphProtocol", branch = "main", default-features = false }
gap-server = { git = "https://github.com/vnknowledge2014/GraphProtocol", branch = "main", default-features = false, features = ["embed-minimal"] }
```

## 3. Custom Native Graph Connector (`gap-ngc-sdk`)

Implement `gap_ngc_sdk::connector::Connector` cleanly in safe Rust (`#![forbid(unsafe_code)]`, `no_ml` on execution path `ARC-002`):

1. `describe`: return deterministic schema SDL + capability descriptor (batch keys, `max_batch_keys`, `supports_idempotency_key`).
2. `query`: handle both single-root reads and batched `QueryRequest.foreach` keys using `partition_by_key` + `ForeachRun::into_bounded_query_stream` (`INV-18`, `ADR-035`) — never fan out `N` sequential upstream requests per batch.
3. `mutate`: honor `idempotency_key`, `dry_run`, and Ed25519 `ApprovalProof` (`NGC-032`) when `@sideEffect` is state-changing or irreversible.
4. `sketch` + `health`: emit tenant-salted existence sketches (`INV-09`) and backend readiness.
5. Route ALL outbound HTTP/gRPC/TLS calls exclusively through `gap_net::HttpClient` + `gap_net::TlsClientConfig` (`ADR-033`, verified by `python3 tools/check_egress.py`).
