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

## 5. Universal Local & Cloud Embeddings (`[embeddings]`, `RTE-007`..`RTE-009`, `ING-039`, `ADR-045`)

Multi-provider dense embeddings run across the Control Plane (snapshot assembly / `gap ingest`) and Discovery Plane (`gap-route` `__search` / `gap.resolve`), while `gap-ql`, `gap-plan`, `gap-exec`, `gap-balance`, `gap-transport`, `gap-snapshot`, and `gap-ngc-*` remain `100%` ML-free (`ARC-002`, `VEC-006`). Env overrides follow `GAP_EMBEDDINGS__<FIELD>`.

| Field | Default | Valid Values / Constraints |
|---|---|---|
| `provider` | `"disabled"` | `"disabled"` \| `"in_process"` \| `"openai_compatible"` \| `"ollama"` \| `"gemini"` \| `"cohere"` |
| `model` | `"bge-small-en-v1.5"` | 26 built-in presets (`bge-*`, `multilingual-e5-*`, `nomic-embed-text-v1.5`, `mxbai-embed-large-v1`, `all-MiniLM-L6-v2`, `snowflake-arctic-embed*`, `qwen3-embedding*`, `text-embedding-3-*`, `gemini-embedding-001`, `text-embedding-004`, `embed-*-v3.0`/`embed-v4.0`, `voyage-3*`, `jina-embeddings-v3`) or any custom ID |
| `dimension` / `truncate_dimensions` | auto / unset | `> 0`; explicit `dimension` required for unknown custom models; Matryoshka `truncate_dimensions <= dimension` + L2 renorm (`RTE-008`) |
| `normalize_l2` / `pooling` | `true` / `"model_default"` | `pooling`: `"model_default"` \| `"mean"` \| `"cls"` \| `"last_token"` |
| `query_prefix` / `passage_prefix` | auto (preset) | Asymmetric query vs passage prefix overrides (`RTE-002`, `RTE-007`) |
| `endpoint` | unset | Required `http://` or `https://` for HTTP providers (rejects `user:pass@` userinfo/control chars) |
| `api_key_secret` / `auth_header` | unset / `"bearer"` | `SecretRef` (`env://`, `file://`, required in `prod` for cloud); `auth_header`: `"bearer"` \| `"api_key"` \| `"x_goog_api_key"` |
| `api_version` / `headers` | unset / `{}` | Optional `?api-version=` (Azure); `headers` rejects CR/LF/NUL & reserved auth/framing headers |
| `allow_cloud_embeddings` | `false` | Fail-closed privacy lock (`ING-039`); public DNS-pinned IPs fail with `CloudEmbeddingsDisabled` unless `true` |
| `local_cidrs` / `allow_insecure_http` | `[]` / `false` | Private loopback/RFC1918/RFC4193/RFC6598 CIDRs; cleartext `http://` allowed ONLY for `Local` endpoints (`Cloud` requires `https://`) |
| `ca_cert_path` / `pqc_tls_mode` | unset / inherit | Optional custom PEM CA + `gap-net` TLS 1.3 mode (`"hybrid_preferred"` \| `"strict_pqc_only"`, `SEC-112`) |
| `timeout_ms` / `discovery_timeout_ms` | `5000` / `150` | `50..=120_000` ms (control plane) / `10..=10_000` ms (discovery preemption -> BM25 `GAP_DISCOVERY_DEGRADED`, `RTE-009`, `INV-17`) |
| `batch_size` / `max_concurrency` | `64` / `4` | `1..=512` texts/batch; `>= 1` concurrent permits |
| `cache_entries` / `cache_ttl_secs` | `4096` / `600` | Bounded LRU+TTL query cache in `CachedResilientEmbedder` |
| `weights_path` / `tokenizer_path` | unset | SafeTensors (`F32`/`F16`/`BF16`, `SEC-102` SHA-256) + `tokenizer.json` for `in_process` (omit both for deterministic `bge-small-en-v1.5`) |

```toml
# Local Ollama native /api/embed (zero cloud egress, Matryoshka 512-d)
[embeddings]
provider = "ollama"
endpoint = "http://127.0.0.1:11434/api/embed"
model = "bge-m3"
truncate_dimensions = 512
allow_cloud_embeddings = false
allow_insecure_http = true
```

```toml
# Offline Pure-Rust SafeTensors in_process (zero network, SHA-256 verified)
[embeddings]
provider = "in_process"
model = "multilingual-e5-small"
weights_path = "models/multilingual-e5-small/model.safetensors"
tokenizer_path = "models/multilingual-e5-small/tokenizer.json"
```

```toml
# Opt-in Cloud Gemini (mandatory https:// + PQC TLS 1.3 + x-goog-api-key SecretRef)
[embeddings]
provider = "gemini" # or "openai_compatible" / "cohere"
endpoint = "https://generativelanguage.googleapis.com/v1beta"
model = "gemini-embedding-001"
truncate_dimensions = 768
api_key_secret = "env://GEMINI_API_KEY"
auth_header = "x_goog_api_key"
allow_cloud_embeddings = true
pqc_tls_mode = "hybrid_preferred"
```

Verify active embedding configuration & security posture with `gap doctor --json --config gap.toml` (check `"embeddings.provider"`).

---

## 6. 13th Protocol: Outbound `A2A v1.0` Agent Branches (`[branches.a2a]`, `CMP-024`, `FED-002`)

Mount remote `A2A v1.0` agents natively under `[[branches]]` (`protocol = "a2a"`, defaulting to `trust = "T2"`) so GAP's `TaskEngine` (`submitTask` `delegate` steps) and `ConnectorDelegatedStepClient` invoke remote agents over egress-guarded HTTP/HTTPS/mTLS via `GapNetA2aTransport` (never forwarding caller bearer tokens, `INV-15`):

```toml
[[branches]]
id = "specialist_agent"
protocol = "a2a"
trust = "T1"

[branches.a2a]
url = "https://agent.internal.example/a2a" # requires https:// outside localhost unless allow_loopback = true
max_hops = 4
timeout_ms = 10000

[branches.a2a.auth]
kind = "bearer" # "none" | "bearer" | "api_key"
secret = "env://SPECIALIST_AGENT_TOKEN"
```

- **Legacy v0.2/v0.3 & Canonical v1.0 Support:** Inbound `/a2a` (`A2aFacade`, backed by `ServerA2aTaskBackend` + `TaskEngine`) accepts both canonical `A2A v1.0` methods (`SendMessage`, `GetTask`, `ListTasks`, `CancelTask`, `SubscribeToTask`) and legacy slash aliases (`message/send`, `message/stream`, `tasks/get`, `tasks/list`, `tasks/cancel`, `tasks/resubscribe`), listing all supported methods on unknown method calls.
- **Federated Peer Endpoints (`FED-002`):** Inbound NGC peer endpoints mount at `POST /gap/ngc/v1/{rpc}` (HTTP/2 JSON) and `/gap.ngc.v1.Connector/{rpc}` (gRPC) and remain fail-closed (`403`) unless `[federation] inbound_enabled = true`.
