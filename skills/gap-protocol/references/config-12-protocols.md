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

## 4. Control-Plane LLM Enricher (`[ingest.enricher]`, `ING-036`..`ING-038`, `ADR-042`)

Optional constrained ingestion enrichment lives strictly in the control plane (`gap-ingest`, `gap-server`, `gap-cli`) — never in `gap-s1`, `gap-route`, `gap-plan`, or `gap-exec` (`ARC-002`, `ADR-028`). Env overrides follow `GAP_INGEST__ENRICHER__<FIELD>`.

| Field | Default | Valid Values / Constraints |
|---|---|---|
| `provider` | `"null"` | `"null"` \| `"heuristic"` \| `"openai_compatible"` \| `"anthropic"` |
| `endpoint` | unset | Required `http://` or `https://` URL (no `user:pass@`) for LLM providers |
| `model` | unset | Required model/deployment ID for `openai_compatible` and `anthropic` |
| `api_key_secret` | unset | `SecretRef` (`env://...`, `file://...`); required for cloud `anthropic` (`INV-15`) |
| `auth_header` | `"bearer"` | `"bearer"` (`Authorization: Bearer`) or `"api_key"` (Azure `api-key`) |
| `azure_api_version` | unset | Non-empty query version token (e.g. `"2024-10-21"`) |
| `anthropic_version` | `"2023-06-01"` | Non-empty `anthropic-version` header value |
| `allow_cloud_enrichment` | `false` | Privacy default (`ING-033`); non-local IPs fail closed as `CloudEnrichmentDisabled` |
| `redact_before_cloud` | `true` | Scrubs internal hosts/RFC1918 IPs; registered secrets always scrubbed (`SEC-041`/`SEC-042`) |
| `allow_insecure_http` | `false` | Cleartext `http://` allowed ONLY for `Local` DNS-pinned endpoints (`ING-037`) |
| `local_cidrs` | `[]` | Private loopback/RFC1918/RFC4193/RFC6598 CIDRs (metadata/link-local/multicast/public rejected) |
| `timeout_ms` / `max_retries` | `30000` / `2` | `500..=300_000` ms / `0..=5` retries (`ING-035` `NullEnricher` `Degraded` fallback) |
| `max_prompt_bytes` / `max_response_bytes` / `max_tokens` | `16384` / `524288` / `2048` | `512..=131_072` / `4_096..=4_194_304` / `128..=16_384` |
| `use_response_format` | `true` | Sends `response_format: {"type":"json_object"}` on `openai_compatible` |
| `extra_headers` | `{}` | Custom headers; rejects CR/LF/NUL & reserved auth/framing headers |
| `pqc_tls_mode` | `"hybrid_preferred"` | `"hybrid_preferred"` (`X25519MLKEM768` + fallback) \| `"hybrid_strict"` \| `"classical_only"` |
| `tls_ca_secret` / `use_system_ca_bundle` | unset / `true` | Custom PEM CA `SecretRef` and/or host root CAs; paired `tls_client_cert_secret` + `tls_client_key_secret` for mTLS |

```toml
# Local Ollama (zero cloud egress) or LAN vLLM with private CIDR allow-list
[ingest.enricher]
provider = "openai_compatible"
endpoint = "http://127.0.0.1:11434/v1" # or "http://vllm.internal.lan:8000/v1" with local_cidrs = ["10.20.0.0/16"]
model = "qwen2.5-coder:7b"
allow_cloud_enrichment = false
allow_insecure_http = true
use_response_format = true
```

```toml
# Cloud Anthropic / OpenAI / Azure OpenAI (mandatory https:// + PQC TLS 1.3 + SecretRef)
[ingest.enricher]
provider = "anthropic"                 # or "openai_compatible" (set auth_header = "api_key" + azure_api_version for Azure)
endpoint = "https://api.anthropic.com" # or "https://api.openai.com/v1" / "https://litellm.example.com/v1"
model = "claude-sonnet-4-5"
api_key_secret = "env://ANTHROPIC_API_KEY"
anthropic_version = "2023-06-01"
allow_cloud_enrichment = true
redact_before_cloud = true
pqc_tls_mode = "hybrid_preferred"
```
