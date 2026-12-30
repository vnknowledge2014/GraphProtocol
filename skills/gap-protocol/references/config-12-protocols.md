# All 18 Branch Protocols, `[a2a]` Profiles, `[engine]`, Multi-Mode Transports, LMAX Scale & `[router]` Config (`v2.2.0`)

GAP unifies `13` runtime `BranchProtocol` variants under `[[branches]]` plus `[transport_modes]`, `[server.runtime]`, `[gateway.fast_path]`, `[gateway.response_cache]`, `[exec.micro_batch]`, `[limits.cluster_quota]`, and `[router]` in `gap.toml` (inspect live JSON Schema anytime via `gap config schema`).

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
| `"peer"` | `[branches.peer]` | Federated GAP gateways (`transport = "grpc" | "http" | "unix" | "stdio" | "ssh"`; mTLS SPIFFE + RFC 8693, local IPC/stdio/SSH mounts, `INV-20` loop guard) |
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

---

## 7. Multi-Mode Transports (`[transport_modes]`, `OPS-050`..`OPS-056`, `ADR-048`, `ADR-049`)

Configure `0`, `1`, `2`, or `3` hot-toggle runtime transport modes concurrently over one `AppState` and identical GAP-QL / Cedar semantics (`OPS-051`). Listener `(ip, port)` collisions across active modes fail closed at `GapConfig::validate()`.

| Section / Field | Default | Valid Values / Constraints |
|---|---|---|
| `[transport_modes.local_ipc].enabled` | `false` | Enable Unix domain socket / Windows named pipe / stdio listeners (`FED-020`, `FED-021`) |
| `[transport_modes.local_ipc].unix_socket` | unset | Validated `unix://` or path (`0700` dir / `0600` socket, symlink-free, `SO_PEERCRED`/`LOCAL_PEERCRED`) |
| `[transport_modes.local_ipc].named_pipe` | unset | Validated `npipe://./pipe/<name>` with owner-only Windows DACL |
| `[transport_modes.local_ipc].stdio_enabled` | `false` | Enable stdio JSON-RPC / GAP-QL pipe transport |
| `[transport_modes.local_ipc].allowed_peer_uids` | `[]` | Additional OS UIDs permitted alongside server UID (`GAP_UNAUTHENTICATED` otherwise) |
| `[transport_modes.local_ipc].stdio_idle_ttl_ms` | `300000` | `1_000..=86_400_000` ms idle reap timeout for `StdioPeerTransport` workers |
| `[transport_modes.offline_lan].enabled` | `false` | Enable offline hybrid PQC LAN mesh (`lan+pqc://`, `FED-023`) |
| `[transport_modes.offline_lan].listen` | `"127.0.0.1:9444"` | `<ip>:<port>` bind address checked for TCP/UDP collisions |
| `[transport_modes.offline_lan].pqc_tls_mode` | `"hybrid_preferred"` | `"hybrid_preferred"` (`X25519MLKEM768` + fallback) \| `"strict_pqc_only"` |
| `[transport_modes.offline_lan].default_peer_trust` | `"T2"` | Default trust tier assigned to newly paired TOFU LAN peers (`FED-025`) |
| `[transport_modes.offline_lan].lan_allow_cidrs` | `[]` | Private loopback/RFC1918/RFC4193/RFC6598 CIDRs for paired LAN peers (`FED-026`) |
| `[transport_modes.offline_lan].require_sas_pairing` | `true` | Require RFC 10073 BLAKE3 SAS or signed QR token confirmation before pinning (`FED-024`) |
| `[transport_modes.http_server].enabled` | `true` | Enable `[server]` HTTP/1.1+2, HTTP/3 QUIC, and gRPC listeners (`false` valid for `0`-mode or IPC-only) |
| `[transport_modes.http_server].listen_override` | unset | Optional `<ip>:<port>` override when toggling HTTP listeners |

**Canonical `EndpointUri` Schemes (`OPS-052`):** `exec://`, `stdio://`, `unix://`, `npipe://`, `ssh://`, `lan+pqc://`, `https://`, `h3://`, `grpc://`. Rejects whitespace, control chars, shell metacharacters, `..` / `%2e` / `%2f` / `%5c` / `%00` traversal, `user:pass@` credentials, and leading `-` option injection.

```toml
[transport_modes.local_ipc]
enabled = true
unix_socket = "/run/user/1000/gap/hub.sock"
stdio_idle_ttl_ms = 300000

[transport_modes.offline_lan]
enabled = true
listen = "192.168.10.5:9444"
pqc_tls_mode = "hybrid_preferred"
default_peer_trust = "T2"
lan_allow_cidrs = ["192.168.10.0/24"]
require_sas_pairing = true

[transport_modes.http_server]
enabled = false
```

### Declarative Local/IPC/SSH Peer Subgraphs (`[branches.peer]` & `[[federation.peers]]`, `FED-020`..`FED-022`)

One Supergraph `gap-server` can mount local child subgraphs purely via `gap.toml` without child apps opening HTTP/TCP ports (`unix` for running desktop/daemon sockets, SHA-256-pinned `stdio` for serverless binaries, and fixed-argv `ssh` for remote hosts via optional `ssh_identity_file` / `ssh_known_hosts_file`). Local `stdio://`, `ssh://`, and newly paired peers default to **`T2` quarantine** (`FED-025`, `<gap:untrusted>`, read-only until promoted), enforce **zero caller bearer token passthrough** (`SEC-011`), and uphold `INV-20` hop-loop checks and immediate revocation (`FED-027`).

```toml
# 1 Supergraph mounting a running desktop app socket + a SHA-256-pinned stdio subgraph
[[branches]]
id = "notes_app"
protocol = "peer"
trust = "T2" # default per FED-025; promote to T1 explicitly when trusted

[branches.peer]
transport = "unix"
endpoint = "unix:///run/user/1000/notes-app/gap.sock"

[[branches]]
id = "inventory_cli"
protocol = "peer"
trust = "T2"

[branches.peer]
transport = "stdio"
endpoint = "stdio:///opt/gap-subgraphs/inventory-peer"
args = ["--serve-stdio"]
sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" # required 64-hex pin (SEC-062)
idle_ttl_ms = 300000 # optional 1_000..=86_400_000 ms

# Optional remote SSH peer (fixed argv, no shell; equivalent fields work in [[federation.peers]])
# [[federation.peers]]
# id = "edge_host"
# transport = "ssh"
# endpoint = "ssh://gap@192.168.10.20:22/usr/local/bin/edge-gap-peer"
# ssh_identity_file = "/etc/gap/keys/id_ed25519"
# ssh_known_hosts_file = "/etc/gap/keys/known_hosts"
# idle_ttl_ms = 300000
```

## 8. Warm `SnapshotCache`, Cedar-Scoped `ResponseCache` & Cluster Quotas (`ADR-048`, `ADR-050`)

- **`SnapshotCache` (`OPS-054`):** Automatically caches compiled supergraph metadata and precomputed index artifacts atomically (`temp` + `fsync` + `rename`, `0700` dir / `0600` file) under `<state_dir>/snapshot_cache`, keyed by `(tenant_id, format_version, branch_set_hash, embedding_model_id)` and verified via full-payload BLAKE3 digest (plus keyed gateway signature in `profile = "prod"`).
- **`[gateway.response_cache]` (`RUN-097`..`RUN-099`):** Opt-in Moka read-only query cache (`enabled = false` default):
  - Keyed by `(tenant, snapshot_gen, policy_version, principal_visibility_hash, operation_hash, canonical_variables_hash, transport_origin)`.
  - Caches ONLY `OpKind::Query` responses with empty `errors[]`, `partial == false`, zero `T2`/tainted provenance, and size `<= max_entry_bytes`.
  - Immediately runs `invalidate_branch(&TenantId, &BranchId)` on successful mutations and exports `gap_response_cache_total` Prometheus metrics (`hit`, `miss`, `store`, `skip`, `invalidate`).
- **`[limits.cluster_quota]` (`RUN-096`):** Sets `cluster_replicas` (`1..=10_000`, default `1`) to scale per-replica RPS and cost-unit budgets deterministically (`max(1, global_limit / cluster_replicas)`) with zero cross-replica request locks (`INV-02`).

```toml
[gateway.response_cache]
enabled = true
max_entries = 10000    # 1..=1_000_000
ttl_secs = 60          # 1..=86_400
max_entry_bytes = 262144 # 1_024..=16_777_216 (256 KiB)

[limits.cluster_quota]
cluster_replicas = 4   # 1..=10_000
```

## 9. LMAX High-Throughput Runtime, Fast-Path & Micro-Batching (`ADR-051`..`ADR-053`, `OPS-059`)

- **`[server.runtime]` (`OPS-059`, `OPS-060`, `RUN-101`):** Set `topology = "work_stealing"` (default) or `"thread_per_core"` (`shards` OS worker threads running `current_thread` Tokio runtimes over `SO_REUSEPORT` listeners), `wait_strategy = "adaptive"` (`blocking | adaptive | yield | busy_spin`), `tcp_nodelay = true`, and `listen_backlog = 1024`.
- **`[gateway.fast_path]` (`RUN-106`..`RUN-108`):** Enables Cedar-isolated `OperationCache` (`operation_cache_enabled = true`, `operation_cache_max_entries = 4096`) and pre-parse `ResponseCache` lookup (`pre_parse_response_cache = true`) when `response_cache.enabled = true`.
- **`[exec.micro_batch]` (`RUN-105`, `INV-18`):** Opt-in (`enabled = false` default) tenant-isolated cross-request read coalescing (`window_us = 250`, `max_batch = 64`, power-of-two `ring_capacity = 1024`).
- **Auto-Negotiated `GAPB` v1 Framing (`OPS-057`..`058`, `FED-028`..`029`):** Automatically handles both `{` JSON/NDJSON and 10-byte `"GAPB"` v1 `prost` frames (including pipelining and bounded `GapWireBatchRequest`) across `unix://`, `stdio://`, and `lan+pqc://`; select explicitly via `gap exec --framing auto|json|binary`.

---

## 10. System-1 Decision Router Config (`[router]`, `ADR-054`, `RTE-047`..`RTE-051`)

Optional non-generative System-1 decision models (`Query.gap.decide` & discovery reranking) default to `provider = "disabled"` (`BaselineRouter`, `INV-17`). Remote endpoints traverse `EgressGuardHook` + `gap-net` native `https://` PQC TLS (`RTE-049`), failing closed to `BaselineRouter` (`GAP_DISCOVERY_DEGRADED`) if an `https://` endpoint lacks trusted CA roots.

| Field | Default | Valid Values / Constraints |
|---|---|---|
| `provider` | `"disabled"` | `"disabled"` \| `"laya_candle"` \| `"laya_ort"` \| `"http_sidecar"` \| `"receptron_laya"` \| `"laya_serve"` (aliases `"laya"`, `"laya_v06"`, `"laya_vega"`) \| `"jev"` \| `"jev_lts"` (aliases `"jev_1_16"`, `"jev_ltsafe"`) \| `"gemini_decision_1"` \| `"gemini_decisions"` (alias `"gemini_decision_2"`) |
| `endpoint` | unset | Required non-empty `http://` (local) or `https://` URL for remote providers |
| `model` | provider default | `"gemini-decision-2"` (`gemini_decisions`), `"gemini-decision-1"` (`gemini_decision_1`), `"jev-1.16.0"` (`jev_lts`) or `"jev-latest"` (`jev`), `"convaiinnovations/laya"` / `"english"` / `"multilingual"` / `"typed-decisions"` / `"vega"` / `"nandakishorm/vega-U"` (`laya_serve`) |
| `api_key_secret` | unset | `SecretRef` (`env://...`, `file://...`); required in `profile = "prod"` for `jev`, `jev_lts`, `gemini_decision_1`, and `gemini_decisions` (optional for `laya_serve`, `INV-15`) |
| `min_confidence` | unset | Optional provider-side conformal abstention threshold in `[0.0, 1.0]` (`laya_serve`) |
| `max_len` | unset | Optional provider-side token budget override (`64..=131_072`, e.g. `73_728` for `Vega-U` in `laya_serve`) |
| `timeout_ms` | `400` | `10..=10_000` ms preemption budget (`RTE-044`) |
| `tls_ca_secret` | unset | Optional PEM CA `SecretRef` for `https://` endpoints (`RTE-049`) |
| `use_system_ca_bundle` | `true` | Load host root CA certificates when `tls_ca_secret` is unset (`RTE-049`) |
| `pqc_tls_mode` | `"hybrid_preferred"` | `"hybrid_preferred"` \| `"hybrid_strict"` \| `"classical_only"` (`SEC-112`, `RTE-049`) |

```toml
# Google Gemini Decisions v2 (full [0, 1] noul, spread-aware score.confidence, native PQC HTTPS)
[router]
provider = "gemini_decisions"
endpoint = "https://generativelanguage.googleapis.com"
model = "gemini-decision-2"
api_key_secret = "env://GEMINI_API_KEY"
timeout_ms = 400
use_system_ca_bundle = true
pqc_tls_mode = "hybrid_preferred"
```

```toml
# TypeSafe Jev 1.16.0 LTSafe (24-month lifespan, optional 2-key {"true","false"} NOUL criteria)
[router]
provider = "jev_lts"
endpoint = "https://api.typesafe.ai"
model = "jev-1.16.0"
api_key_secret = "env://JEV_API_KEY"
tls_ca_secret = "file:///etc/gap/secrets/jev-ca.pem"
pqc_tls_mode = "hybrid_strict"
```

```toml
# Official Laya 0.6.0 / Vega-U (`laya-serve` POST /v1/systemone, conformal set & abstention metadata)
[router]
provider = "laya_serve"
endpoint = "https://laya.example.com"
model = "vega"
min_confidence = 0.70
max_len = 73728
use_system_ca_bundle = true
```

- **Multi-Head & Calibration Rules (`RTE-047`, `RTE-048`, `RTE-067`):** `NOUL` questions accept omitted/empty criteria or exact 2-key `{"true": ..., "false": ...}` criteria; `score.legend` accepts JSON objects or selected-level strings; Gemini v2 reads `usage.total_input_tokens` / `total_output_tokens == 0`; `laya_serve` parses conformal `prediction_set`, `abstain`, `route`, `route_reason`, `routing.model`, `usage.truncated` and informational `unbound` (never gating solely on `unbound`); distinct `model_id()` prefixes (`gemini:gemini-decision-2`, `jev:jev-1.16.0`, `laya-serve:vega`, `receptron-laya:...`) invalidate `CalibrationTable` deterministically.
- **`gap doctor` `[router]` Diagnostics (`RTE-051`):** Emits `Warn` in `profile = "prod"` when rolling `"jev-latest"`, legacy `"gemini_decision_1"`, or legacy `"receptron_laya"` is selected, and validates `https://` CA trust roots and `pqc_tls_mode`.

## Computer-Use Branches (`[branches.browser]`, `[branches.computer]`, `CUA-001`..`CUA-016`, `v1.5.0`)

```toml
# Semantic-first Browser AXTree & W3C WebMCP (`gap-ngc-browser`, default T2, pinned CDP WS)
[[branches]]
id = "web"
protocol = "browser"
[branches.browser]
cdp_endpoint = "ws://127.0.0.1:9222/devtools/browser/abc"
allowed_hosts = ["example.com:443"]
webmcp_enabled = true
allow_screenshots = false
max_screenshot_bytes = 2097152
max_actions_per_session = 100
require_approval_for_destructive = true
mask_sensitive_fields = true

# Sandboxed Desktop Accessibility (`gap-ngc-computer`, default T2, fixed-argv non-shell OS drivers)
[[branches]]
id = "desk"
protocol = "computer"
[branches.computer]
isolation = "sandboxed" # local_desktop forbidden when profile = "prod"
driver = "sandboxed"    # sandboxed | mac_os_ax | linux_at_spi | windows_uia
allowed_apps = ["Notes"] # non-empty; secret managers & shells denied unconditionally
allow_screenshots = false
max_actions_per_session = 100
```

- **Secret & Destructive Safety (`CUA-005`, `CUA-006`, `CUA-010`, `CUA-014`):** Password/OTP fields are masked and populated strictly via `typeSecret(SecretRef)`; destructive UI/WebMCP/hotkey actions require `ApprovalProof` + `IdempotencyKey` (plus Rule-of-Two escalation); every session enforces `KillSwitch`, `max_actions_per_session`, and RAII cancel-on-drop deadlines; live UI/screenshot queries bypass `ResponseCache`.
- **`gap doctor` (`CUA-016`):** `check_cua_branches` validates isolation mode, non-empty `allowed_apps`, unconditional secret-manager/shell denylist, forbidden URL schemes (`file:`, `javascript:`, `data:`, `chrome:`, `about:`), screenshot bounds, and `prod` fail-closed `local_desktop` rules.
- **`v1.5.1` (`M20`) Hardening & Contract Parity:** Destructive approvals bind tenant, branch, and TTL via `gap-approval-v2`; `gap-ngc-computer` returns multi-row SDL/wire results for `computerListWindows` and `computerFindNodes` with camelCase `AxNode` keys, screenshot `data`, and Ed25519 `ApprovalProof`; `gap-ngc-browser` exposes full typed SDL, terminal `Chunk::Complete`, HTTP `Permissions-Policy` gating for WebMCP, and blocks `file://` secrets.

## 11. Adaptive Hardware-Symbiotic Engine (`[engine]`, `OPT-001`..`OPT-016`, `ADR-057`..`ADR-059`, `v2.0.0`)

Optional `[engine]` settings (`AdaptiveEngineConfig`, env prefix `GAP_ENGINE__*`) tune M21 zero-trust negative-only filters and hardware-symbiotic hot paths (`40/40` `#![forbid(unsafe_code)]`, `0` new external crates):

| Field | Default | Valid Values / Constraints |
|---|---|---|
| `bloom_semi_join` | `true` | Bounded tenant-scoped Bloom semi-join pushdown (`OPT-012`, `-94.24%` wire bytes measured) |
| `idempotency_shield` | `true` | Dual-window `RotatingNegativeShield` fronting SQLite `IdempotencyStore` (`OPT-012`, `100.00%` fresh DB bypass measured) |
| `quantized_vector_mode` | `"auto"` | `"auto"` (via `AdaptiveSelector`) or explicit `Float32` / `Sq8` / `Binary1Bit` mode (`OPT-006`, `OPT-010`) |
| `redactor_automaton` | `true` | Precompiled lock-free Aho-Corasick `Redactor` automaton (`OPT-008`, `8.19x` / `108.65 MiB/s` measured) |
| `cedar_bitset_eval` | `true` | Snapshot-pinned Cedar equivalence-class bitset partial evaluation (`OPT-009`, `61.51x` on 20-policy / `13.25x` on 3-policy measured) |
| `slot_pool_ring` | `true` | Zero-alloc `SlotPoolRing` buffer recycling (`OPT-007`, `4.8 M ops/s`, `100.00%` pointer stability measured) |
| `semi_join_selectivity_threshold` | `0.20` | Finite float in `0.0..=1.0` |
| `bloom_fpr` | `0.01` | Finite float in `1e-6..=0.5` |
| `max_bloom_bytes` | `262144` | `1_024..=4_194_304` (`4 MiB` `MAX_FILTER_BYTES` hard cap) |

```toml
[engine]
bloom_semi_join = true
idempotency_shield = true
quantized_vector_mode = "auto"
redactor_automaton = true
cedar_bitset_eval = true
slot_pool_ring = true
semi_join_selectivity_threshold = 0.20
bloom_fpr = 0.01
max_bloom_bytes = 262144
```

- **`gap doctor` (`engine.adaptive`, `check_adaptive_engine`, `OPT-016`):** Reports detected `HardwareProfile` (`simd_tier`, `cache_line_bytes`, `logical_cores`, `recommended_hot_shards`, `recommended_bg_threads`, `unsafe_policy=forbid`), validates `[engine]` bounds, and executes a negative-only `SplitBlockBloomFilter` self-test (`filter_self_test=ok`).
- **Negative-Only Zero-Trust Rule (`OPT-001`):** Probabilistic filters prove definite absence (`0%` FN) only; positive answers MUST always be verified authoritatively and filters never produce `Allow` decisions or bypass Cedar (`INV-04`, `INV-09`).

## 12. Security Patch `v2.0.1`: `LimitsConfig` Propagation (`M20 r7–r12`)

In `v2.0.1`, `gap-server/src/assemble.rs` propagates the gateway's configured `[limits]` (`LimitsConfig`) directly to every non-GraphQL protocol facade so pre-validation bounds apply uniformly across all ingress doors (no hardcoded defaults):

- **MCP (`adapters/gap-mcp/src/inbound/mod.rs`):** `McpFacade::builder(...).limits(cfg.limits.clone())` enforces configured request, variable, fragment, and embedded GAP-QL pre-validation bounds on MCP tool calls.
- **AG-UI (`adapters/gap-agui/src/facade.rs`):** `AgUiFacade::new(...).with_limits(cfg.limits.clone())` runs `gap_ql::check_raw_gapql_with_vars_pre_validation_limits_at_depth` (and embedded-GAP-QL variable scanning) before emitting execution tool calls, returning `run_error` on limit violations.
- **`LimitsConfig` Propagation (`assemble.rs`):** Propagated configured `LimitsConfig` to MCP `McpFacade::builder().limits(...)`, AG-UI `AgUiFacade::with_limits(...)`, and A2A `ServerA2aTaskBackend::with_limits(...)`, mapping A2A `ComplexityExceeded`/`DepthExceeded` to HTTP `400 INVALID_ARGUMENT`.

## 13. GAP `v2.1.1`–`v2.2.0` (`M22`–`M23`): `[a2a]` Dual-Tier Profiles, Protocols #16–#18 & M23 Extensions

`v2.2.0` expands the gateway to **`18` unified protocols** (`16` NGC adapter crates + MCP + A2A) across **`43/43` `#![forbid(unsafe_code)]`** crates (`67` ADRs, `40` built-in AST languages + safe-Rust `wasmi` WASM sandbox, `spec/21`..`spec/23`, `ADR-060`..`ADR-067`):

- **A2A Dual-Tier Runtime Profiles & Fleet Introspection (`[a2a]`, `spec/21-agent-profiles.md`, `ADR-060`):**
  - Default `runtime_profile = "lite"` suppresses all fleet endpoints and profile-gated `AgentCard` extensions.
  - Opt-in `runtime_profile = "enterprise"` + `[a2a.fleet_introspection] enabled = true` requires `require_mtls_or_ipc = true` (mandatory when `profile = "prod"`), caps `max_trust_tier` at `T1` (`T2` rejected), enforces Cedar `AdminSchema` + `TenantId` scoping (`INV-04`, `INV-09`), scrubs secrets via shared `Arc<Redactor>` (`INV-15`), spotlights `T1` descriptions once (`SEC-083`), and applies `INV-20` hop/loop guards.
- **Tree-Sitter 0.27 AST, `lang-extended` + `lang-fp` (40 Languages) & `wasmi` Sandbox (`gap-ngc-code`, `spec/22` §1, `ADR-061`, `ADR-067`):**
  - Feature-gated ABI-14/15 grammars: `lang-core` (9), `lang-extended` (17: adds `Swift`/`Kotlin`/`SQL`/`Protobuf`/`GraphQL`/`Dart`/`Zig`/`Lua`/`HCL`/`Dockerfile`/`Solidity`), `lang-fp` (10 FP: `Haskell`/`OCaml`/`F#`/`Elm`/`Elixir`/`Erlang`/`Gleam`/`Scala`/`Nix` + pure-Rust `Clojure`), plus 4 structured extractors (`Markdown`/`JSON`/`TOML`/`YAML`) for **40 built-in languages** total (`code-all-grammars` enabled by default in `gap-cli`, lean `gap-server` library profiles). Includes sha256-pinned `external_grammar_plugins` and safe-Rust `wasmi` `gap_wasm_grammar_v1` sandbox (`KGR-013`..`016`, 64-entry cache, fuel/memory/output caps, `no_wasi`) with reproducible reference plugins in `examples/wasm-grammar-pack/` (`starlark.wasm`, `scheme.wasm`).
  - Default `retrieval_mode = "vectorless"` (`HierarchicalTreeIndex`: L0 outline, L1 structural search, L2 symbol slice with verifiable `BLAKE3` citations) and incremental body-only topology patching (`try_patch_same_topology`).
- **Protocol #16 — `lsp` (`gap-ngc-lsp`, `spec/22` §2, `ADR-062`):**
  - Layer `L4` (`no_ml`), lazy per-language subprocess spawn with idle TTL reaping, absolute sha256-pinned binaries (fixed argv, scrubbed env, zero shell), canonical `root_dir` `file://` confinement, bounded `Content-Length` JSON-RPC framing, read-only default (`allow_writes = false`), and `gap-approval-v2` + bounded replay-guarded symbolic refactoring.
- **Protocol #17 — `docs` & Live LibreOffice UNO (`gap-ngc-docs`, `spec/22` §3, `ADR-063`, `ADR-065`):**
  - Layer `L4` (`no_ml`), `kind = "obsidian" | "docs" | "pdf" | "office"`, default `retrieval_mode = "vectorless"`.
  - Pure-Rust Tier-1 PDF (`lopdf`, explicit `needs_ocr`) and Office (`DOCX`/`XLSX`/`PPTX` via `zip`, `quick-xml`, `calamine`, `rust_xlsxwriter`; opt-in sandboxed `libreoffice_bin`, `allow_office_write = false`), plus Live LibreOffice UNO `.oxt` extension (`extensions/gap-libreoffice-uno/`) and loopback-HTTP / Unix-socket (`0600`) bridge client (`DOC-013`..`016`) gated by `gap-approval-v2`, replay guard, and `<gap:untrusted>` spotlighting.
  - Hardened symlink-ancestor checks, `max_file_bytes` / `max_zip_ratio` / zip-slip / XXE guards, case-insensitive `denied_globs` & `denied_tags` pre-index omission (including `.canvas` graphs), and `Connector::mutate` gating for all 6 mutating ops (`ADR-015`).
- **Protocol #18 — `media` & AI Video Providers (`gap-ngc-media`, `spec/23-media-artifacts.md`, `ADR-064`, `ADR-066`):**
  - Layer `L4` (`no_ml`), typed `ArtifactRef` envelopes (rejecting `data:`/`javascript:`/`about:`/`@`/`?`/`#`/`%2e`/`%00`/`%5c`/`..`, tenant-scoped TTL + `BLAKE3` check), resumable `MediaProgressCheckpoint` with server-authoritative `cost_spent_micros`, `CostBudgetCap` (`max_cost_micros`, `require_approval_above_micros <= max_cost_micros`), fixed-argv scrubbed `ffmpeg`/`ffprobe`/`remotion` rendering under `renders/{t-blake3[..16]}/{project}/{job}/`, and AI video/film provider connectors (`ComfyUI`, `Veo`, `Kling`, `OmniStudio` over `gap-net` L2, `MED-009`..`014`) with magic-byte MIME verification.
- **Outbound MCP Standard Stateful Version Negotiation (`CMP-010`) & Zero-Coupling Mounts:**
  - `gap-mcp` probes stateless MCP `2026-07-28` first (`server/discover`), then falls back to stateful `initialize` requesting `2025-11-25` and accepting any published stateful revision (`2025-11-25`, `2025-06-18`, `2025-03-26`, `2024-11-05`) while rejecting unknown versions fail-closed.
  - External Rust toolchains such as [`omni-rust`](https://github.com/vnknowledge2014/omni-rust) (`serve-mcp`), `serena`, and `cocoindex-code` mount zero-coupling over hash-pinned `stdio://` with `env_clear()` and Cedar policies — see `examples/omni-rust-mount/` (`policy.cedar` + 4-branch `gap.toml`) and `examples/lsp-serena-mount/`.
