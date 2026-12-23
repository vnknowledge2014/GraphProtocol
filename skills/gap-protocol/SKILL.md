---
name: gap-protocol
description: Use when installing, configuring, embedding, or operating Graph Agent Protocol (GAP v2.0.1) — M20 r7–r12 security hardening patch plus Adaptive Hardware-Symbiotic Engine (`M21`, `[engine]`, `check_adaptive_engine`, `OPT-001`..`OPT-016`, `ADR-057`..`059`, zero-trust probabilistic filters, Aho-Corasick Redactor, Cedar eq-class bitsets, SQ8/Binary/CSR-HNSW, Block-Max WAND, Bloom semi-join, SoA, SQLite idempotency shield, SlotPoolRing), 40/40 forbid(unsafe_code) & 0 new crates, Computer Use & Browser UI Graph (`gap-ngc-browser`, `gap-ngc-computer`), System-1 Decision v2, LMAX Disruptor rings, GAPB v1 binary IPC/LAN, 0-3 hot-toggle transports, typed GAP-QL (651 tokens), Query.gap.decide, embed-minimal & embed-ipc Rust SDKs, 15 NGC protocols, PQC TLS 1.3, and MCP/A2A/AG-UI.
license: Apache-2.0
compatibility: Requires Rust 1.98.1+ (edition 2024) and Cargo; optional Docker Engine for integration databases (SurrealDB v4.0, ClickHouse, Qdrant, Postgres).
metadata:
  author: Duy Duc Nguyen <office@infiniteagentlabs.com>
  version: "2.0.1"
  repository: https://github.com/vnknowledge2014/GraphProtocol
---

# Graph Agent Protocol (`GAP v2.0.1`) Integration Skill

Use this skill when building, deploying, or connecting applications and AI agents to **Graph Agent Protocol (`GAP`)** — a Rust-built, typed GraphQL-profile gateway and zero-trust execution plane (`spec/00`–`spec/20`, `ADR-001`..`ADR-059`, `40/40` `#![forbid(unsafe_code)]`, `0` new external crates in `M21`) unifying **`15` backend protocols** behind constant-token progressive discovery (`651` tokens vs `203,421` Direct-MCP at `N=1,000` tools), **Adaptive Hardware-Symbiotic Engine (`M21`, `OPT-001`..`OPT-016`: `[engine]` config, `check_adaptive_engine`, negative-only probabilistic filters, `HardwareProfile`, `SlotPoolRing`, Aho-Corasick `Redactor`, Cedar equivalence-class bitsets, SQ8/Binary/CSR-HNSW, Block-Max WAND, `SnapshotSymbolTable` MPHF, Bloom semi-join, `ColumnarSoaTable`, and SQLite `IdempotencyStore` shield)**, **LMAX Disruptor Mechanical Sympathy**, **0–3 hot-toggle runtime transport modes**, **offline PQC LAN pairing**, **`embed-minimal` / `embed-ipc` Rust embedding**, **System-1 `Query.gap.decide` v2**, batched DataLoader joins, Cedar authorization, and pure-Rust post-quantum security.

## 1. Quick Decision: CLI Hub, Multi-Mode Gateway, or Embedded Rust SDK

| Integration Need | Path | Starting Artifact |
|---|---|---|
| Stand up a local IPC hub, offline PQC LAN mesh, or HTTP/3 gateway | Install `gap` CLI (`22` subcommands incl. `exec`, `ls`, `search`, `schema`, `decide`, `hub`) | [assets/gap.starter.toml](assets/gap.starter.toml), [assets/policy.starter.cedar](assets/policy.starter.cedar) |
| Embed GAP in-process (`embed-minimal`) or with local IPC (`embed-ipc`) in Rust | Add Git crate dependencies in `Cargo.toml` | [assets/Cargo.snippet.toml](assets/Cargo.snippet.toml), [references/rust-crates-and-sdk.md](references/rust-crates-and-sdk.md) |
| Configure `[transport_modes]`, `[branches.peer]` (`grpc`/`http`/`unix`/`stdio`/`ssh`), `[gateway.response_cache]`, `[limits.cluster_quota]`, 15 backends, `[embeddings]`, `[ingest.enricher]`, `[router]` | Write `gap.toml` sections validated by `EndpointUri` & `GapConfig::validate` | [references/config-12-protocols.md](references/config-12-protocols.md) |
| Connect Claude, Cursor, Antigravity, A2A peers, or AG-UI SSE frontends | Enable `/mcp`, `gap hub start`, `--stdio`, `/ag-ui`, and A2A `AgentCard` | [references/mcp-a2a-agui-integration.md](references/mcp-a2a-agui-integration.md) |
| Enforce PQC (`X25519MLKEM768`, `ML-DSA-65`), peercred, TOFU SAS/QR, scoped LAN `EgressGuard`, Cedar | Configure `pqc_tls_mode`, `lan_allow_cidrs`, `TransportOrigin` Cedar rules | [references/security-pqc-and-cedar.md](references/security-pqc-and-cedar.md) |

## 2. Step-by-Step Integration Workflow

### Step 1 — Install the `gap` CLI or Rust Crates

```bash
# Install the unified `gap` CLI directly from GitHub (crates are not on crates.io yet)
cargo install --git https://github.com/vnknowledge2014/GraphProtocol gap-cli --locked
gap --version
```

For Rust hosts embedding `gap-transport` and `gap-server`:
- `default-features = false, features = ["embed-minimal"]` runs pure in-process `EmbeddedGateway` (`0` active network listeners is valid, `OPS-050`, `FED-014`) with `routes_explicit()`, direct `execute()`/`decide()`, hot `register_branch()`/`unregister_branch()`, and `with_a2a_text_agent()`.
- `default-features = false, features = ["embed-minimal", "embed-ipc"]` (`OPS-055`) adds hardened local IPC (`unix://`, `npipe://`, `stdio://`) without compiling TCP `http_server`, `http3` QUIC, or external WAN adapters.
- Copy crate declarations from [assets/Cargo.snippet.toml](assets/Cargo.snippet.toml) (`rust-version = "1.98.1"`, `edition = "2024"`).

### Step 2 — Configure `gap.toml` (Multi-Mode Transports, Caches, Quotas & PQC)

Start from [assets/gap.starter.toml](assets/gap.starter.toml) and [assets/policy.starter.cedar](assets/policy.starter.cedar):

1. **Profile & PQC TLS:** Set `profile = "prod"` in production (fail-closed TLS secrets, `0600` secret file permissions, `pqc_tls_mode = "hybrid_preferred"` or `"strict_pqc_only"` with `X25519MLKEM768` `0x11EC`).
2. **0–3 Hot-Toggle Transport Modes (`[transport_modes]`, `OPS-050`, `ADR-048`):** Combine `0`, `1`, `2`, or `3` concurrent doors over one `AppState` and identical GAP-QL/Cedar semantics (`OPS-051`):
   - `[transport_modes.local_ipc]`: `unix_socket` (`0700` dir / `0600` socket + `SO_PEERCRED`/`LOCAL_PEERCRED`), `named_pipe` (owner-only DACL), `stdio_enabled`, `allowed_peer_uids`, `stdio_idle_ttl_ms`.
   - `[transport_modes.offline_lan]`: `listen = "127.0.0.1:9444"`, hybrid `ML-DSA-65 + Ed25519` over `X25519MLKEM768` (`lan+pqc://`), `default_peer_trust = "T2"`, `lan_allow_cidrs`, `require_sas_pairing = true`.
   - `[transport_modes.http_server]`: `enabled = true` default (`false` valid for local-only/IPC or `0`-mode embedded use), `listen_override`. Listener `(ip, port)` collisions across modes fail closed at `GapConfig::validate()`.
3. **Caches, LMAX Runtime & Scale (`ADR-048`, `ADR-050`..`ADR-053`):**
   - `SnapshotCache` (`OPS-054`) + `[gateway.fast_path]` (`operation_cache_enabled = true`, `pre_parse_response_cache = true`) + opt-in `[gateway.response_cache]` (`RUN-097`..`099`, `8.8 us` p50 pre-parse hits).
   - `[server.runtime]` (`topology = "work_stealing" | "thread_per_core"`, `wait_strategy = "adaptive"`, `tcp_nodelay = true`, `listen_backlog = 1024`), opt-in `[exec.micro_batch]`, and `[limits.cluster_quota]` (`cluster_replicas >= 1`).
4. **15 Backend Protocols, Declarative Local Peer Subgraphs, `[embeddings]` & `[router]` System-1 v2 (`ADR-054`):** Add `[[branches]]` (`openapi`, `mcp`, `a2a`, `vector`, `peer`, `graphql`, `sql`, `grpc`, `cli`, `code`, `ndc`, `olap`, `surreal`, `browser`, `computer`). For a single-server Supergraph mounting local subgraphs purely via `gap.toml`, `[branches.peer]` / `[[federation.peers]]` accept `transport = "grpc" | "http" | "unix" | "stdio" | "ssh"` (`FED-020`..`022`, `FED-025`, `FED-027`; mandatory 64-hex `sha256` pin for `stdio`, optional `args`, `idle_ttl_ms`, `ssh_identity_file`, `ssh_known_hosts_file`). Add optional `[embeddings]`, optional `[router]` (`gemini_decisions` / `gemini-decision-2`, `jev_lts` / `jev-1.16.0` LTSafe, or `laya_serve` / Laya `0.6.0` `Vega-U` + legacy `gemini_decision_1` / `jev` / `receptron_laya` compat; optional 2-key `NOUL` criteria, `min_confidence` / `max_len`, `tls_ca_secret`, `use_system_ca_bundle = true`, `pqc_tls_mode`, fail-closed `INV-17` fallback & `gap doctor` checks), and `SecretRef` (`env://...`, `file://...`). Validate with:

```bash
gap config check gap.toml
gap doctor --json --config gap.toml
gap serve --config gap.toml
```

### Step 3 — Local Hub CLI, Offline PQC LAN Pairing & Progressive Discovery (`651` Tokens)

Use ergonomic single-shot CLI wrappers (`OPS-053`, auto-connecting to `~/.gap/run/hub.sock` or targeting `unix://`, `lan+pqc://`, `https://`, or `--no-daemon` over `SnapshotCache`):

```bash
# Start auto-hibernating local IPC hub (optionally add --lan and/or --http)
gap hub start --config gap.toml --idle-timeout 300
gap hub status --json

# Pair offline LAN peer via RFC 10073 BLAKE3 SAS / signed QR (defaults to T2 quarantine)
gap hub pair --peer-id edge-node --endpoint lan+pqc://10.20.0.15:9444 --peer-public-key <b64url> --confirm 482-913 --nonce <hex>
gap hub pair --qr-uri "gap-pair://v1/..."
gap hub unpair edge-node   # immediate revocation + cache purge

# Progressive discovery & execution from shell/agents (--json emits deterministic redacted JSON)
gap ls --operations --json
gap search "customer orders" --first 5 --json
gap schema --type-name shop_CustomersResult --json
gap decide --question "Approve small refund?" --candidate approve --candidate deny --kind choice --json
gap exec '{ customer(id: 1) { id name } orders(customer_id: 1) { id total_cents } }' --framing auto --json   # auto | json | binary (GAPB)
```

At runtime over MCP, agents use the 5 fixed meta-tools (`651` tokens total: `gap_search`, `gap_describe`, `gap_query`, `gap_mutate`, `gap_task`) rather than loading full schemas into prompts.

### Step 4 — Verify Security Invariants Before Shipping

- **9 Canonical `EndpointUri` Schemes (`OPS-052`):** Only `exec://`, `stdio://`, `unix://`, `npipe://`, `ssh://`, `lan+pqc://`, `https://`, `h3://`, `grpc://` are valid; shell metacharacters, `..` / `%2e` traversal, `user:pass@`, and leading `-` option injection fail closed.
- **`TransportOrigin` Provenance (`OPS-056`) & `T2` Quarantine (`FED-025`):** Server stamps `transport_origin`, `transport_uid`, and `transport_fingerprint` onto `Principal.attrs` (discarding client spoofing). New `lan+pqc://`, `ssh://`, and `stdio://` peers default strictly to `T2` (read-only, `<gap:untrusted>`, no cross-trust `@join`).
- **Scoped LAN `EgressGuard` (`FED-026`):** `offline_lan` permits private IPs ONLY when both inside `lan_allow_cidrs` AND matching a paired peer; cloud metadata (`169.254.169.254`, `169.254.170.2`, `100.100.100.200`, `fd00:ec2::254`) and HTTP redirects remain unconditionally blocked.
- **Zero-`unsafe` Production Workspace, `v2.0.1` (`M20 r7–r12`) Hardening & `v2.0.0` (`M21`) Adaptive Engine:** All `40/40` workspace crates enforce `#![forbid(unsafe_code)]` with `0` new external crates (`M21`, `v2.0.1`). `v2.0.1` adds the six M20 `r7–r12` security-hardening rounds (`m20_security_hardening` `14/14`: undefined/cyclic fragment bombs, `@skip`/`@include` polymorphic authz, `submitTask` & depth-4 explain-variable & `foreach` persisted-operation bounds, amplification/shadowing/false-positive fixes) and propagates `LimitsConfig` to MCP (`McpFacade`), AG-UI (`AgUiFacade`), and A2A (`ServerA2aTaskBackend`). `[engine]` (`AdaptiveEngineConfig`) configures `bloom_semi_join`, `idempotency_shield`, `quantized_vector_mode` (`auto`), `redactor_automaton`, `cedar_bitset_eval`, `slot_pool_ring`, `semi_join_selectivity_threshold` (`0.20`), `bloom_fpr` (`0.01`), and `max_bloom_bytes` (`262144`, max `4 MiB`). Run `gap doctor` to execute `check_adaptive_engine` (`engine.adaptive`, reporting `HardwareProfile` and verifying the negative-only `SplitBlockBloomFilter` self-test — `OPT-001`, `OPT-016`). Probabilistic filters MUST remain strictly negative-only (`0%` FN, never granting `Allow` or bypassing Cedar `INV-04`). Destructive approvals use `gap-approval-v2` (tenant, branch, and TTL bound); `gap-ngc-computer` emits multi-row SDL/wire records for `computerListWindows` and `computerFindNodes` with camelCase `AxNode` keys and Ed25519 `ApprovalProof`; `gap-ngc-browser` emits full typed SDL, terminal `Chunk::Complete`, WebMCP `Permissions-Policy` enforcement, and blocks `file://` secret reads.
- **Zero RSA-2048, Zero Unpinned Egress, Zero Hot-Path ML (`ARC-002`):** RSA `< 4096` bits rejected; outbound HTTP/gRPC/S1 HTTPS traverses `gap-net` (`use_system_ca_bundle` / `tls_ca_secret` / `pqc_tls_mode`); `gap-s1` stays non-generative (`INV-17` fail-closed fallback, `RTE-067` calibration invalidation).

## 3. References and Validation

- **Detailed crate/SDK guide (`embed-minimal`, `embed-ipc`, `SnapshotCache`, `DistributedStore`):** [references/rust-crates-and-sdk.md](references/rust-crates-and-sdk.md)
- **All 15 protocols, `[branches.browser]`, `[branches.computer]`, `[transport_modes]`, `[gateway.response_cache]`, `[limits.cluster_quota]`, `[embeddings]`, `[ingest.enricher]`, `[router]`:** [references/config-12-protocols.md](references/config-12-protocols.md)
- **PQC cryptography, `EndpointUri`, RFC 10073 TOFU pairing & Cedar hardening:** [references/security-pqc-and-cedar.md](references/security-pqc-and-cedar.md)
- **MCP / A2A / AG-UI, Uniform GAP-QL & CLI Hub integration:** [references/mcp-a2a-agui-integration.md](references/mcp-a2a-agui-integration.md)
- **Validate this skill bundle locally:** `python3 skills/gap-protocol/scripts/validate-gap-skill.py`
