# Installation, Rust SDK Crates & Integration Tutorials (`v1.2.6`)

Normative & architectural references: [00 — Conventions](../../spec/00-conventions.md), [01 — Architecture](../../spec/01-architecture.md) (`ARC-002`), [02 — GAP-QL](../../spec/02-gap-ql.md) (`GQL-025`, `GQL-063`, `GQL-064`), [04 — Discovery & Routing](../../spec/04-routing.md) (`RTE-002`, `RTE-007`..`RTE-009`, `RTE-020`, `RTE-050`), [05 — Ingestion](../../spec/05-ingestion.md) (`ING-030`..`ING-039`), [07 — Security](../../spec/07-security.md) (`SEC-041`, `SEC-042`, `SEC-075`, `SEC-102`, `SEC-112`, `SEC-113`, `SEC-114`), [09 — Compatibility](../../spec/09-compat.md) (`CMP-024`, `CMP-029`), [10 — Portable Execution Receipts](../../spec/10-receipts.md) (`REC-011`), [12 — Pipelines](../../spec/12-pipeline.md) (`FLOW-013`), [13 — Federation](../../spec/13-federation.md) (`FED-002`, `FED-013`, `FED-014`), [16 — Data Adapters](../../spec/16-data-adapters.md) (`DATA-015`), [`ADR-028`](../01-DECISIONS.md), [`ADR-040`](../01-DECISIONS.md), [`ADR-041`](../01-DECISIONS.md), [`ADR-042`](../01-DECISIONS.md), [`ADR-043`](../01-DECISIONS.md), [`ADR-044`](../01-DECISIONS.md), [`ADR-045`](../01-DECISIONS.md), [`ADR-046`](../01-DECISIONS.md), and [`ADR-047`](../01-DECISIONS.md).

## 1. Installing the `gap` CLI Binary

GAP requires **Rust `1.98.1+`** (`edition = "2024"`). GAP crates are currently distributed directly from the Git repository (not yet published to `crates.io`).

```bash
# Install the unified `gap` CLI binary into $CARGO_HOME/bin
cargo install --git https://github.com/vnknowledge2014/omni-graph-protocol gap-cli --locked

# Verify installation and inspect all 16 subcommands
gap --version
gap --help
```

Alternatively, clone and build from source (reproducibly offline with `.local/vendor/` when enabled):

```bash
git clone https://github.com/vnknowledge2014/omni-graph-protocol.git
cd omni-graph-protocol
cargo build --release -p gap-cli --locked
./target/release/gap --version
```

## 2. Using GAP Crates in an External Rust Project (`Cargo.toml`)

Add the GAP crates your project needs via Git dependencies in `Cargo.toml`:

```toml
[package]
name = "my-agent-gateway"
version = "0.1.0"
edition = "2024"
rust-version = "1.98.1"

[dependencies]
# Core config (`ServerConfig`, `PqcTlsMode`), IDs, Snapshot types (Layer L0)
gap-core = { git = "https://github.com/vnknowledge2014/omni-graph-protocol", branch = "main" }

# Pure-Rust FIPS 203/204 PQC + Ed25519 crypto, JWKS/JWT, Cedar authz, W3C VC receipts (Layer L1)
gap-sec = { git = "https://github.com/vnknowledge2014/omni-graph-protocol", branch = "main" }

# Unified EgressGuard HTTP/2, TLS 1.3 (X25519MLKEM768) & in-handshake SPIFFE client (Layer L2)
gap-net = { git = "https://github.com/vnknowledge2014/omni-graph-protocol", branch = "main" }

# Native Graph Connector SDK (`Connector`, `ForeachRun`, `ForeachCollector`) (Layer L2)
gap-ngc-sdk = { git = "https://github.com/vnknowledge2014/omni-graph-protocol", branch = "main" }

# Optional: dual-stack HTTP/2 + HTTP/3 QUIC transport & full server assembly (Layers L4-L5)
gap-transport = { git = "https://github.com/vnknowledge2014/omni-graph-protocol", branch = "main" }
gap-server = { git = "https://github.com/vnknowledge2014/omni-graph-protocol", branch = "main" }
```

> **Note (`no_ml` & Pure-Rust Supply Chain):** All execution-plane crates compile with zero OpenSSL, zero `aws-lc-rs`, zero `webpki-roots`, and zero BSL `surrealdb` dependencies.

## 3. Integrating the `agentskills.io` Agent Skill (`skills/gap-protocol/`)

Give coding agents (Antigravity, Claude Code, Cursor, Codex, OpenCode) structured, progressive-disclosure instructions following the open [`agentskills.io`](https://agentskills.io) format by copying or linking [`skills/gap-protocol/`](../../skills/gap-protocol/SKILL.md) into your host's global or project skills folder:

```bash
# Example: install into a project-local agent skills directory
mkdir -p .agent/skills
cp -R /path/to/omni-graph-protocol/skills/gap-protocol .agent/skills/gap-protocol

# Validate frontmatter, relative references, and starter TOML manifests
python3 .agent/skills/gap-protocol/scripts/validate-gap-skill.py
```

## 4. Tutorial 1 — Zero-Trust PQC Gateway & Offline Receipt Verification (5 Minutes)

1. Scaffold and inspect a gateway configuration:

```bash
gap init my-gateway
cd my-gateway
```

2. Ensure post-quantum hybrid TLS 1.3 (`X25519MLKEM768`) is enabled in `gap.toml`:

```toml
[server]
listen = "127.0.0.1:8080"
admin_listen = "127.0.0.1:9090"
grpc_listen = "127.0.0.1:8081"
pqc_tls_mode = "hybrid_preferred" # or "strict_pqc_only" to reject classical-only peers
```

3. Validate config + run diagnostics + launch:

```bash
gap config check gap.toml
gap doctor --json --config gap.toml
gap serve --config gap.toml
```

4. Export a post-quantum `ML-DSA-65` JWK public key and verify dual-proof (`eddsa-jcs-2022` + `mldsa65-jcs-2026`) W3C VC v2.0 execution receipts offline:

```bash
gap receipt pubkey export --pqc --key pqc.seed --kid gw-pqc-1 --out pqc.jwk
gap receipt verify receipt.json --pubkey gateway.pub.pem --pqc-pubkey pqc.jwk --require-pqc
```

## 5. Tutorial 2 — Embedding PQC Receipts & `X25519MLKEM768` TLS in Rust

Sign verifiable hybrid (`Ed25519 + ML-DSA-65`) execution receipts and configure strict pure-Rust post-quantum TLS 1.3 (`X25519MLKEM768`) directly from Rust:

```rust,ignore
use gap_net::{GapNetError, HttpClient, PqcTlsMode, TlsClientConfig};
use gap_sec::audit::{
    sign_execution_receipt_hybrid, verify_execution_receipt_pqc_json,
    PqcReceiptVerifyOptions, ReceiptVerifyOptions, UnsignedExecutionReceipt,
};
use gap_sec::crypto::{Ed25519SigningKey, MlDsa65SigningKey};
use gap_sec::egress::EgressPolicy;

fn build_strict_pqc_client(ca_pem: &[u8]) -> Result<HttpClient, GapNetError> {
    let policy = EgressPolicy::default();
    let tls = TlsClientConfig::from_pem(ca_pem, None, None)?
        .with_pqc_mode(PqcTlsMode::StrictPqcOnly)?;
    Ok(HttpClient::new(policy).with_tls(tls))
}
```

## 6. Tutorial 3 — Connecting SurrealDB v4 (`path_scoped_v4`) Without BSL Crates

Mount SurrealDB `v4.0+` over `gap-net` using validated path-scoped `/ns/{ns}/db/{db}/sql` endpoints, `read_only_strict = true`, and bounded staleness (`<= 60_000` ms per `DATA-015`):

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

## 7. Control-Plane LLM Enricher (`[ingest.enricher]`)

During offline/control-plane schema ingestion (`EXTRACTING` → `ENRICHING` → `VERIFYING`), GAP optionally uses a constrained `LlmEnricher` to propose operation synopses, usage examples, field semantic tags, and `JoinEvidence::Llm` join candidates (`ING-030`..`ING-038`, `ADR-042`). By default (`provider = "null"`, `allow_cloud_enrichment = false`), zero external LLM calls occur.

### Why `gap-s1` and the Hot Execution Plane Stay 100% Deterministic (`ARC-002`, `ADR-028`, `ADR-042`)

- **`gap-s1` (`Layer L3`) is strictly non-generative:** It supports only single-pass, zero-output-token System-1 routing classifiers (`Laya`, `Jev`, `Gemini Decision 1`, `ADR-028`) with automatic `INV-17` fallback to deterministic `BaselineRouter`.
- **Execution crates contain zero LLM code:** Generative `LlmEnricher` codecs (`openai_compatible`, `anthropic`) and transport wiring live solely in the ingestion control plane (`gap-ingest`, `gap-server`, `gap-cli`) and MUST NOT be imported by `gap-s1`, `gap-route`, `gap-plan`, or `gap-exec` (`ING-038`, enforced by `tools/check_layers.py`).
- **Execution remains immutable & Cedar-governed:** Hot-path requests pin an immutable `Arc<Snapshot>` lock-free (`INV-01`, `INV-02`) and enforce Cedar default-deny policies (`INV-04`). The enricher never runs per request, cannot alter trust tier, side-effect level, auth, scopes, endpoints, or hashes (`ING-031`), and all LLM-suggested joins require Gate `G4` data verification (`ING-021`, `ING-034`) plus `Propose-Not-Activate` approval (`ING-003`).

### `[ingest.enricher]` Configuration Reference

All fields under `[ingest.enricher]` support environment overrides via `GAP_INGEST__ENRICHER__<FIELD_NAME>` (e.g. `GAP_INGEST__ENRICHER__ALLOW_CLOUD_ENRICHMENT=true`):

| Field | Default | Notes / Bounds |
|---|---|---|
| `provider` | `"null"` | `"null"` \| `"heuristic"` \| `"openai_compatible"` \| `"anthropic"` |
| `endpoint` | unset | Required for `openai_compatible` and `anthropic`; `http://` or `https://`, no `user:pass@` |
| `model` | unset | Required model or deployment identifier for `openai_compatible` and `anthropic` |
| `api_key_secret` | unset | `SecretRef` (`env://...`, `file://...`); required for cloud `anthropic` (`ING-036`) |
| `auth_header` | `"bearer"` | `"bearer"` (`Authorization: Bearer`) or `"api_key"` (Azure `api-key`) |
| `azure_api_version` | unset | Appends `?api-version=<ver>` on `openai_compatible` requests (e.g. `"2024-10-21"`) |
| `anthropic_version` | `"2023-06-01"` | Sent as `anthropic-version` header on `/v1/messages` |
| `allow_cloud_enrichment` | `false` | Privacy default (`ING-033`); non-local IPs fail closed with `CloudEnrichmentDisabled` |
| `redact_before_cloud` | `true` | Scrubs internal hosts/RFC 1918 IPs; vault secrets are ALWAYS scrubbed (`SEC-041`/`SEC-042`) |
| `allow_insecure_http` | `false` | Permits cleartext `http://` ONLY for `Local` DNS-pinned endpoints (`ING-037`) |
| `local_cidrs` | `[]` | Private loopback/RFC1918/RFC4193/RFC6598 CIDRs treated as `Local` (metadata/public rejected) |
| `use_response_format` | `true` | Sends `response_format = { "type": "json_object" }` on `openai_compatible` |
| `pqc_tls_mode` | `"hybrid_preferred"` | `"hybrid_preferred"` (`X25519MLKEM768` + fallback) \| `"hybrid_strict"` \| `"classical_only"` |
| `tls_ca_secret` | unset | Custom PEM CA bundle `SecretRef` (`use_system_ca_bundle = true` by default; optional `tls_client_cert_secret` / `tls_client_key_secret` mTLS pair) |
| `timeout_ms`, `max_retries`, `max_prompt_bytes`, `max_response_bytes`, `max_tokens` | `30000`, `2`, `16384`, `524288`, `2048` | Validated bounds: `500..=300_000`, `0..=5`, `512..=131_072`, `4096..=4_194_304`, `128..=16_384` |

### Verified TOML Recipes

#### 1. Local Ollama (`127.0.0.1`, zero cloud egress)

```toml
[ingest.enricher]
provider = "openai_compatible"
endpoint = "http://127.0.0.1:11434/v1"
model = "qwen2.5-coder:7b"
allow_cloud_enrichment = false
allow_insecure_http = true
use_response_format = true
```

#### 2. Local LAN vLLM or `llama.cpp` Server (Private CIDR Allow-List)

```toml
[ingest.enricher]
provider = "openai_compatible"
endpoint = "http://vllm.internal.lan:8000/v1"
model = "Qwen/Qwen2.5-Coder-7B-Instruct"
local_cidrs = ["10.20.0.0/16"]
allow_cloud_enrichment = false
allow_insecure_http = true
redact_before_cloud = true
use_response_format = true
```

> If your LAN inference gateway terminates TLS with an internal CA, switch `endpoint` to `https://...`, set `allow_insecure_http = false`, and pass `tls_ca_secret = "file:///etc/gap/secrets/lan-ca.pem"`.

#### 3. Cloud OpenAI / OpenRouter (`https://`, Bearer `SecretRef`)

```toml
[ingest.enricher]
provider = "openai_compatible"
endpoint = "https://api.openai.com/v1" # or "https://openrouter.ai/api/v1"
model = "gpt-4o-mini"
api_key_secret = "env://OPENAI_API_KEY"
auth_header = "bearer"
allow_cloud_enrichment = true
redact_before_cloud = true
allow_insecure_http = false
use_response_format = true
pqc_tls_mode = "hybrid_preferred"
```

#### 4. Cloud Anthropic Claude (`/v1/messages` + Forced JSON-Schema `tool_choice`)

```toml
[ingest.enricher]
provider = "anthropic"
endpoint = "https://api.anthropic.com"
model = "claude-sonnet-4-5"
api_key_secret = "env://ANTHROPIC_API_KEY"
anthropic_version = "2023-06-01"
allow_cloud_enrichment = true
redact_before_cloud = true
allow_insecure_http = false
pqc_tls_mode = "hybrid_preferred"
```

#### 5. Cloud Azure OpenAI (`api-key` Header + `?api-version=`)

```toml
[ingest.enricher]
provider = "openai_compatible"
endpoint = "https://my-resource.openai.azure.com/openai/deployments/gpt-4o-mini"
model = "gpt-4o-mini"
api_key_secret = "env://AZURE_OPENAI_API_KEY"
auth_header = "api_key"
azure_api_version = "2024-10-21"
allow_cloud_enrichment = true
redact_before_cloud = true
allow_insecure_http = false
use_response_format = true
pqc_tls_mode = "hybrid_preferred"
```

#### 6. AWS Bedrock via LiteLLM OpenAI-Compatible Proxy

Use `https://` for any cloud/public proxy (`http(s)://...` -> `https://` is mandatory whenever DNS pins outside `Local` CIDRs per `ING-037`; `tls_ca_secret` accepts a custom enterprise CA PEM):

```toml
[ingest.enricher]
provider = "openai_compatible"
endpoint = "https://litellm.example.com/v1"
model = "bedrock/anthropic.claude-3-5-sonnet-20241022-v2:0"
api_key_secret = "env://LITELLM_API_KEY"
auth_header = "bearer"
allow_cloud_enrichment = true
redact_before_cloud = true
allow_insecure_http = false
use_response_format = false
pqc_tls_mode = "hybrid_preferred"
tls_ca_secret = "file:///etc/gap/secrets/litellm-ca.pem"
```

Validate your enricher posture and test ingestion locally:

```bash
gap config check gap.toml
gap doctor --json --config gap.toml
gap ingest once --config gap.toml --spec examples/walking-skeleton/shop.openapi.json --json
```

## 8. Universal Local & Cloud Embedding Providers (`[embeddings]`, `ADR-045`)

GAP `v1.2.4` (`Milestone M13`, `RTE-007`..`RTE-009`, `ING-039`, `ADR-045`) unifies local and cloud dense embedding models across **5 canonical dialects** plus a **26-preset Model Profile Registry** and an **arbitrary custom model escape hatch** — with **zero new external crates** in `Cargo.lock` and **zero ML on the hot execution plane** (`ARC-001`, `ARC-002`, `VEC-006`).

- **Control Plane (Snapshot Assembly / `gap ingest`):** Batch-embeds `RTE-020`-sanitized element descriptions (`passage` role) into `BTreeMap<element_id, Vec<f32>>` and pins canonical `<model_id>@<effective_dim>` into the immutable, ML-free `BoundedElementIndex` inside `gap-snapshot` (`RTE-002`, `RTE-008`).
- **Discovery Plane (`gap-route` `__search` / `gap.resolve`):** Encodes sanitized caller queries asynchronously via `Embedder::embed_queries` wrapped in `CachedResilientEmbedder` (bounded LRU+TTL cache, concurrency semaphore, `discovery_timeout_ms` preemption, rolling failure circuit breaker). Any timeout, backend outage, or snapshot model mismatch degrades cleanly to BM25-only search with `GAP_DISCOVERY_DEGRADED` (`RTE-009`, `INV-17`).
- **Execution Plane (`gap-ql`, `gap-plan`, `gap-exec`, `gap-balance`, `gap-transport`, `gap-snapshot`, `gap-ngc-*`):** Remains `100%` ML-free (`ARC-002`, enforced by `tools/check_layers.py`).

### Universal 5-Dialect Provider Coverage Matrix

| `provider` (`gap.toml`) | Wire / Runtime Contract | Covered Local & Cloud Model Families | Asymmetry & Matryoshka (MRL) |
|---|---|---|---|
| **`in_process`** | Pure-Rust `#![forbid(unsafe_code)]` SafeTensors (`F32`/`F16`/`BF16`) + `tokenizer.json` Transformer encoder verified via `ModelManager` SHA-256 (`SEC-102`), plus zero-file deterministic `bge-small-en-v1.5` mode | `bge-small/base/large-en-v1.5`, `bge-m3`, `multilingual-e5-small/base/large`, `all-MiniLM-L6-v2`, `snowflake-arctic-embed-s/m-v2.0` | `query_prefix` / `passage_prefix`, `mean` / `cls` / `last_token` pooling, L2 norm + `truncate_dimensions` slice |
| **`openai_compatible`** | `POST .../embeddings` (`Bearer` or Azure `api-key` + `?api-version=`), sorted by `data[].index`, optional `dimensions` | **Local:** Ollama `/v1`, vLLM, HuggingFace TEI, `llama.cpp`, LM Studio, LocalAI, Infinity · **Cloud (opt-in):** OpenAI `text-embedding-3-*`, Azure OpenAI, Voyage AI `voyage-3*`, Jina v3, Mistral, OpenRouter, Together, Fireworks, LiteLLM/Bedrock | Native `dimensions` + client-side Matryoshka slice + L2 norm, preset/custom prefixes |
| **`ollama`** | Native `POST .../api/embed` (`{"model","input":[...],"truncate":true,"dimensions"?}`) | Ollama local models (`nomic-embed-text-v1.5`, `mxbai-embed-large-v1`, `bge-m3`, `snowflake-arctic-embed2`, `qwen3-embedding`) without `/v1` suffix | Native `dimensions`, automatic `batch_size` chunking, preset prefixes (`search_query: ` / `search_document: `) |
| **`gemini`** | Native `POST .../models/{model}:batchEmbedContents` with `x-goog-api-key` header (never in URL query string) | Google `gemini-embedding-001`, `text-embedding-004` | Native `taskType` (`RETRIEVAL_QUERY` vs `RETRIEVAL_DOCUMENT`) & `outputDimensionality` |
| **`cohere`** | Native `POST .../v2/embed` with `Bearer` auth and `embedding_types = ["float"]` | Cohere `embed-english-v3.0`, `embed-multilingual-v3.0`, `embed-v4.0` | Native `input_type` (`search_query` vs `search_document`) & optional `output_dimension` |
| **Any Custom Model** | Any of the 5 dialects above with explicit `model` + `dimension` | Any proprietary, fine-tuned, or future embedding model | Full Matryoshka (`truncate_dimensions <= dimension`) + finite `f32` validation + L2 norm |

### `[embeddings]` Configuration Reference

All fields under `[embeddings]` support environment overrides via `GAP_EMBEDDINGS__<FIELD_NAME>` (e.g. `GAP_EMBEDDINGS__ALLOW_CLOUD_EMBEDDINGS=true`):

| Field | Default | Notes / Bounds |
|---|---|---|
| `provider` | `"disabled"` | `"disabled"` \| `"in_process"` \| `"openai_compatible"` \| `"ollama"` \| `"gemini"` \| `"cohere"` |
| `model` | `"bge-small-en-v1.5"` | Any of 26 built-in presets (case-insensitive, strips `BAAI/` or `:latest`) or arbitrary custom model ID |
| `dimension` | auto (preset) | `> 0`; auto-resolved for known presets, explicit integer required for unknown custom models (`RTE-008`) |
| `truncate_dimensions` | unset | Optional Matryoshka (MRL) target dimension (`1..=dimension`); slices prefix & re-normalizes L2 |
| `normalize_l2` | `true` | Applies L2 unit-norm post-processing after optional truncation (`RTE-008`) |
| `query_prefix` / `passage_prefix` | auto (preset) | Asymmetric encoding prefixes (e.g. `"query: "`/`"passage: "` for E5, `"search_query: "`/`"search_document: "` for Nomic) |
| `pooling` | `"model_default"` | `"model_default"` \| `"mean"` \| `"cls"` \| `"last_token"` (used by `in_process` SafeTensors encoder) |
| `endpoint` | unset | Required `http://` or `https://` URL for HTTP providers; rejects embedded `user:pass@` userinfo/control chars |
| `api_key_secret` | unset | `SecretRef` (`env://...`, `file://...`); required fail-closed in `profile = "prod"` for cloud providers (`INV-15`) |
| `auth_header` | `"bearer"` | `"bearer"` \| `"api_key"` (Azure `api-key`) \| `"x_goog_api_key"` (Gemini `x-goog-api-key`) |
| `api_version` | unset | Optional query version token appended as `?api-version=<ver>` (e.g. Azure OpenAI `"2024-10-21"`) |
| `headers` | `{}` | Extra custom headers; rejects CR/LF/NUL and reserved auth/framing headers |
| `allow_cloud_embeddings` | `false` | Fail-closed privacy default (`ING-039`); public DNS-pinned IPs return `CloudEmbeddingsDisabled` unless `true` |
| `local_cidrs` | `[]` | Private loopback/RFC1918/RFC4193/RFC6598 CIDRs treated as `Local` (metadata/link-local/public rejected) |
| `allow_insecure_http` | `false` | Permits cleartext `http://` ONLY for `Local` DNS-pinned endpoints; `Cloud` MUST use `https://` (`CloudRequiresHttps`) |
| `ca_cert_path` / `pqc_tls_mode` | unset / inherit | Optional custom PEM CA path + `gap-net` TLS 1.3 mode (`"hybrid_preferred"` \| `"strict_pqc_only"`, `SEC-112`) |
| `timeout_ms` / `discovery_timeout_ms` | `5000` / `150` | Bounds: `50..=120_000` ms (control-plane batch) / `10..=10_000` ms (discovery query preemption, `RTE-009`) |
| `batch_size` / `max_concurrency` | `64` / `4` | Bounds: `1..=512` texts per batch / `>= 1` concurrent permits |
| `cache_entries` / `cache_ttl_secs` | `4096` / `600` | Bounded LRU + TTL query cache in `CachedResilientEmbedder` (`RTE-009`) |
| `weights_path` / `tokenizer_path` | unset | Optional SafeTensors weights + HuggingFace `tokenizer.json` paths for `in_process` BERT/RoBERTa/XLM-R models |

### Verified `[embeddings]` TOML Recipes

#### 1. Offline In-Process SafeTensors (`in_process`, Zero Network Egress)

```toml
[embeddings]
provider = "in_process"
model = "multilingual-e5-small"
weights_path = "models/multilingual-e5-small/model.safetensors"
tokenizer_path = "models/multilingual-e5-small/tokenizer.json"
# Omit weights_path & tokenizer_path with model = "bge-small-en-v1.5" for zero-file deterministic fallback.
```

#### 2. Local Ollama Native (`/api/embed` + Matryoshka `truncate_dimensions`)

```toml
[embeddings]
provider = "ollama"
endpoint = "http://127.0.0.1:11434/api/embed"
model = "bge-m3"
truncate_dimensions = 512
allow_cloud_embeddings = false
allow_insecure_http = true
```

#### 3. Local LAN vLLM / HuggingFace TEI / `llama.cpp` (`openai_compatible` + `local_cidrs`)

```toml
[embeddings]
provider = "openai_compatible"
endpoint = "http://tei.internal.lan:8080/v1"
model = "nomic-embed-text-v1.5"
local_cidrs = ["10.20.0.0/16"]
allow_cloud_embeddings = false
allow_insecure_http = true
```

#### 4. Cloud Google Gemini (`:batchEmbedContents` + `x-goog-api-key` + PQC TLS 1.3)

```toml
[embeddings]
provider = "gemini"
endpoint = "https://generativelanguage.googleapis.com/v1beta"
model = "gemini-embedding-001"
truncate_dimensions = 768
api_key_secret = "env://GEMINI_API_KEY"
auth_header = "x_goog_api_key"
allow_cloud_embeddings = true
pqc_tls_mode = "hybrid_preferred"
```

#### 5. Cloud OpenAI / Azure OpenAI / Voyage / Jina (`openai_compatible`)

```toml
[embeddings]
provider = "openai_compatible"
endpoint = "https://api.openai.com/v1" # or Azure ".../openai/deployments/text-embedding-3-small" with auth_header = "api_key" & api_version = "2024-10-21"
model = "text-embedding-3-small"
truncate_dimensions = 512
api_key_secret = "env://OPENAI_API_KEY"
auth_header = "bearer"
allow_cloud_embeddings = true
pqc_tls_mode = "hybrid_preferred"
```

#### 6. Cloud Cohere Embed v3 / v4 (`/v2/embed`)

```toml
[embeddings]
provider = "cohere"
endpoint = "https://api.cohere.com"
model = "embed-v4.0"
truncate_dimensions = 512
api_key_secret = "env://COHERE_API_KEY"
allow_cloud_embeddings = true
pqc_tls_mode = "hybrid_preferred"
```

#### 7. Any Custom Fine-Tuned Model (Arbitrary Model Escape Hatch)

```toml
[embeddings]
provider = "openai_compatible"
endpoint = "http://127.0.0.1:8088/v1"
model = "acme/internal-finance-embed-v2"
dimension = 1024
truncate_dimensions = 384
query_prefix = "Represent this query for retrieval: "
passage_prefix = "Represent this document: "
allow_cloud_embeddings = false
allow_insecure_http = true
```

Validate your `[embeddings]` configuration and inspect the `"embeddings.provider"` diagnostic check:

```bash
gap config check gap.toml
gap doctor --json --config gap.toml
gap ingest once --config gap.toml --spec examples/walking-skeleton/shop.openapi.json --json
```

Next: continue with the [5-Minute Quickstart](quickstart.md), [Connector Authoring (NGC)](connector-authoring.md), or [Security Hardening](security-hardening.md).

## 8. Embedding a GAP Child or Master Node in Rust (`gap_server::embed`, `FED-013`, `FED-014`, `CMP-029`)

Embed a lightweight, modular GAP gateway inside any Rust host application (`Tauri` / desktop / daemon / master orchestrator) without spawning external CLI processes using `gap_server::embed::EmbeddedGatewayBuilder`:

### Modular `embed-minimal` Feature Selection (`FED-014`, `ADR-047`)

Disable unused adapters and HTTP/3/System-1 crates when embedding in-process Rust connectors:

```toml
[dependencies]
gap-server = { git = "https://github.com/vnknowledge2014/omni-graph-protocol", branch = "main", default-features = false, features = ["embed-minimal"] }
# Opt in only to what you need:
# features = ["embed-minimal", "s1", "adapter-peer", "adapter-mcp", "http3"]
```

### Explicit Router Mounting, Direct Execution, Dynamic Branches & Dual-Mode A2A Agent Hook

```rust,ignore
use std::path::PathBuf;
use std::sync::Arc;
use axum::Router;
use gap_core::config::GapConfig;
use gap_core::snapshot::TrustTier;
use gap_server::{EmbeddedGatewayBuilder, A2aTextAgentHandler};

let gw = EmbeddedGatewayBuilder::from_config(GapConfig::default())
    .with_base_dir(PathBuf::from("/var/lib/my-child-node"))
    .with_sqlite_path(PathBuf::from("/var/lib/my-child-node/gap.db"))
    .with_branch("catalog", TrustTier::T1, my_in_process_connector)? // zero-spawn InProcess transport
    .with_peer_inbound(true)
    .with_a2a_base_url("https://child.internal.example")
    .with_a2a_text_agent(Arc::new(my_text_agent_handler)) // CMP-029 dual-mode { text } vs { gapql }
    .with_cedar_policy(include_str!("../../policies/default.cedar"))?
    .build()
    .await?;

// 1) Direct in-process calls without HTTP serialization (`FED-014`):
let resp = gw.execute(ctx.clone(), "{ catalog_items { id } }", serde_json::Value::Null, None).await;
let decision = gw.decide(&ctx, decide_req).await?;

// 2) Wait-free dynamic branch hot-swap preserving unchanged circuit breakers + pinned snapshots (`INV-01`, `INV-02`):
let next_gen = gw.register_branch("notes", my_notes_connector, TrustTier::T1).await?;
let removed_gen = gw.unregister_branch("notes").await?;

// 3) Explicit route mounting so host SPA `.fallback(...)` still works (`FED-014`):
let app = Router::new()
    .merge(gw.into_routes_explicit())
    .fallback(my_spa_fallback);
```

- **Fail-Closed & Loop-Safe by Default:** Inbound NGC federation (`/gap/ngc/v1/*`) stays disabled (`403`) unless explicitly enabled (`with_peer_inbound(true)`), mutating branches without `capabilities.idempotency = true` emit non-fatal `FED-013`/`NGC-030` composition warnings on `gw.warnings()`, `A2aTextAgentHandler` handles natural-language `{ text }` prompts while deterministic `{ gapql }` continues executing through `TaskEngine` (`CMP-029`), and `INV-15` zero bearer passthrough + `INV-20` hop/loop limits apply uniformly.

### Browser / WebCrypto TypeScript & Python SDK Parity (`CMP-029`)

- **TypeScript (`sdks/typescript/`):** Pure-JS FIPS 180-4 SHA-256 (`computePersistedSha256`) and async WebCrypto (`computePersistedSha256Async`) with zero `node:*` / `process.*` runtime imports in `src/` (CLI codegen runner lives at `bin/codegen.ts`), plus `decide()`, `agentCard()`, `sendA2aMessage()`, `getA2aTask()`, `listA2aTasks()`, and `cancelA2aTask()`.
- **Python (`sdks/python/`):** Matching `decide()`, `agent_card()`, `send_a2a_message()`, `get_a2a_task()`, `list_a2a_tasks()`, and `cancel_a2a_task()` methods on `GapClient`.

## 9. Non-Generative System-1 Primitive (`Query.gap.decide`, `GQL-025`, `RTE-050`)

Expose typed, zero-output-token classification and scoring decisions (`CHOICE`, `SCORE`, `NOUL`) through GraphQL (`Query.gap.decide`), `EmbeddedGateway::decide`, TS/Python SDK `decide()`, and MCP `gap_query` without adding extra tools to MCP `tools/list` (`GQL-022`):

```graphql
{
  gap {
    decide(input: {
      state: { branch: "catalog", op: "catalog_items" }
      questions: [
        {
          key: "route"
          kind: CHOICE
          instructions: "Pick the matching catalog capability"
          criteria: [
            { key: "catalog_items", description: "List catalog items" }
            { key: "billing_void", description: "Void billing invoice" }
          ]
        }
        { key: "safe", kind: NOUL, instructions: "Is this read-only operation safe?" }
      ]
    }) {
      status
      outputTokens
      answers { key kind choice score noul yes probabilities { key probability } }
    }
  }
}
```

When System-1 is disabled or unreachable (`INV-17`), `Query.gap.decide` returns `status: UNAVAILABLE` / `DEGRADED` with `outputTokens: 0` instead of aborting execution.
