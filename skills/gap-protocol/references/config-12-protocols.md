# All 12 Branch Protocols & SurrealDB v4 Configuration (`DATA-012`..`DATA-015`)

GAP unifies `12` runtime `BranchProtocol` variants under `[[branches]]` in `gap.toml` (inspect live JSON Schema anytime via `gap config schema`).

## 1. SurrealDB v3 & v4 (`protocol = "surreal"`, Zero BSL Crates)

`gap-ngc-surreal` uses pure-Rust HTTP `/sql` over `gap-net::HttpClient` with zero `surrealdb` BSL dependencies in `Cargo.lock`:

- **SurrealDB v2 / v3 (`header_scoped`, default):** targets `POST /sql` with `surreal-ns` + `surreal-db` headers.
- **SurrealDB v4 (`path_scoped_v4`, `DATA-015`, `ADR-040`):** targets path-validated `POST /ns/{ns}/db/{db}/sql` (rejecting non-ASCII or path-traversal identifiers), sends `x-surreal-read-only: true` when `read_only_strict = true`, and propagates `x-surreal-max-staleness-ms` (`1..=60_000`).

```toml
[[branches]]
id = "graph"
protocol = "surreal"
trust = "T1"

[branches.surreal]
endpoint = "https://surreal.internal:8000"
namespace = "prod"
database = "agent_graph"
sql_endpoint_mode = "path_scoped_v4"
compatibility_version = "v4"
tenant_field = "tenant_id"
read_only = true
read_only_strict = true
read_only_max_staleness_ms = 5000
max_rows = 100
max_depth = 6
tls_ca_secret = "file:///etc/gap/secrets/surreal-ca.pem"
```

## 2. All 12 `BranchProtocol` Values

| `protocol` | Sub-table | Primary Use Case |
|---|---|---|
| `"openapi"` | `[branches.openapi]` | REST APIs with OpenAPI v3 specs & `x-gap-in-param` batching |
| `"graphql"` | `[branches.graphql]` | Subgraphs, Apollo Federation v2 SDL, Prisma `.prisma`, Hasura dialect, live SSE subscriptions |
| `"grpc"` | `[branches.grpc]` | gRPC services via `tonic` & `protox` descriptors |
| `"sql"` | `[branches.sql]` | PostgreSQL / SQLite relational queries & `ANY($1)` / `IN` join batching |
| `"cli"` | `[branches.cli]` | Allow-listed sandboxed binaries with scrubbed environments |
| `"code"` | `[branches.code]` | Tree-sitter code intelligence (`symbols`, `callers`, `callees`) |
| `"mcp"` | `[branches.mcp]` | Upstream MCP servers (`http` via `gap-net` or allow-listed `stdio`) |
| `"vector"` | `[branches.vector]` | Qdrant, `pgvector`, Chroma with Cedar `EmbeddingSpace` pre-filters |
| `"peer"` | `[branches.peer]` | Remote GAP gateways (`mTLS SPIFFE` + RFC 8693 + `INV-20` loop guard) |
| `"ndc"` | `[branches.ndc]` | Hasura NDC v0.2 connectors (`/capabilities`, `/schema`, `/query`, `/mutation`) |
| `"olap"` | `[branches.olap]` | ClickHouse HTTP JSON (`read_only = true` default, mandatory `partition_keys`) |
| `"surreal"` | `[branches.surreal]` | BSL-free SurrealDB 3.x & 4.x document/relation graph queries |

## 3. Why Analytical OLAP Defaults to `read_only = true` (`DATA-002`, `DATA-006`)

Columnar analytical stores (e.g., ClickHouse `MergeTree`) optimize sequential columnar scans rather than row-level OLTP mutations. Leaving arbitrary `UPDATE`/`DELETE`/DDL open causes severe write amplification and background *part* fragmentation. `gap-ngc-olap` enforces `read_only = true` by default (`readonly=1`, `max_rows_to_read`, `max_bytes_to_read`) and allows append-only batched `INSERT ... FORMAT JSONEachRow` only on explicit opt-in with Cedar + `ApprovalProof`.
