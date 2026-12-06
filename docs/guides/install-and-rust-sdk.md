# Installation, Rust SDK Crates & Integration Tutorials (`v1.2.2`)

Normative & architectural references: [00 — Conventions](../../spec/00-conventions.md), [01 — Architecture](../../spec/01-architecture.md) (`ARC-002`), [05 — Ingestion](../../spec/05-ingestion.md) (`ING-030`..`ING-038`), [07 — Security](../../spec/07-security.md) (`SEC-041`, `SEC-042`, `SEC-075`, `SEC-112`, `SEC-113`), [10 — Portable Execution Receipts](../../spec/10-receipts.md) (`REC-011`), [16 — Data Adapters](../../spec/16-data-adapters.md) (`DATA-015`), [`ADR-028`](../01-DECISIONS.md), [`ADR-040`](../01-DECISIONS.md), [`ADR-041`](../01-DECISIONS.md), and [`ADR-042`](../01-DECISIONS.md).

## 1. Installing the `gap` CLI Binary

GAP requires **Rust `1.98.1+`** (`edition = "2024"`). GAP crates are currently distributed directly from the Git repository (not yet published to `crates.io`).

```bash
# Install the unified `gap` CLI binary into $CARGO_HOME/bin
cargo install --git https://github.com/vnknowledge2014/GraphProtocol gap-cli --locked

# Verify installation and inspect all 16 subcommands
gap --version
gap --help
```

Alternatively, clone and build from source (reproducibly offline with `.local/vendor/` when enabled):

```bash
git clone https://github.com/vnknowledge2014/GraphProtocol.git
cd GraphProtocol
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
gap-core = { git = "https://github.com/vnknowledge2014/GraphProtocol", branch = "main" }

# Pure-Rust FIPS 203/204 PQC + Ed25519 crypto, JWKS/JWT, Cedar authz, W3C VC receipts (Layer L1)
gap-sec = { git = "https://github.com/vnknowledge2014/GraphProtocol", branch = "main" }

# Unified EgressGuard HTTP/2, TLS 1.3 (X25519MLKEM768) & in-handshake SPIFFE client (Layer L2)
gap-net = { git = "https://github.com/vnknowledge2014/GraphProtocol", branch = "main" }

# Native Graph Connector SDK (`Connector`, `ForeachRun`, `ForeachCollector`) (Layer L2)
gap-ngc-sdk = { git = "https://github.com/vnknowledge2014/GraphProtocol", branch = "main" }

# Optional: dual-stack HTTP/2 + HTTP/3 QUIC transport & full server assembly (Layers L4-L5)
gap-transport = { git = "https://github.com/vnknowledge2014/GraphProtocol", branch = "main" }
gap-server = { git = "https://github.com/vnknowledge2014/GraphProtocol", branch = "main" }
```

> **Note (`no_ml` & Pure-Rust Supply Chain):** All execution-plane crates compile with zero OpenSSL, zero `aws-lc-rs`, zero `webpki-roots`, and zero BSL `surrealdb` dependencies.

## 3. Integrating the `agentskills.io` Agent Skill (`skills/gap-protocol/`)

Give coding agents (Antigravity, Claude Code, Cursor, Codex, OpenCode) structured, progressive-disclosure instructions following the open [`agentskills.io`](https://agentskills.io) format by copying or linking [`skills/gap-protocol/`](../../skills/gap-protocol/SKILL.md) into your host's global or project skills folder:

```bash
# Example: install into a project-local agent skills directory
mkdir -p .agent/skills
cp -R /path/to/GraphProtocol/skills/gap-protocol .agent/skills/gap-protocol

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

Next: continue with the [5-Minute Quickstart](quickstart.md), [Connector Authoring (NGC)](connector-authoring.md), or [Security Hardening](security-hardening.md).
