# Installation, Rust SDK Crates & Integration Tutorials (`v1.2.1`)

Normative & architectural references: [00 — Conventions](../../spec/00-conventions.md), [01 — Architecture](../../spec/01-architecture.md), [07 — Security](../../spec/07-security.md) (`SEC-112`, `SEC-113`), [10 — Portable Execution Receipts](../../spec/10-receipts.md) (`REC-011`), [16 — Data Adapters](../../spec/16-data-adapters.md) (`DATA-015`), [`ADR-040`](../01-DECISIONS.md), and [`ADR-041`](../01-DECISIONS.md).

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

Next: continue with the [5-Minute Quickstart](quickstart.md), [Connector Authoring (NGC)](connector-authoring.md), or [Security Hardening](security-hardening.md).
