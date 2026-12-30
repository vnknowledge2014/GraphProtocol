---
name: gap-protocol
description: Use when installing, configuring, embedding, or operating Graph Agent Protocol (GAP v2.2.0) — 18 unified protocols across 43 zero-unsafe crates (`#![forbid(unsafe_code)]`, 67 ADRs, `spec/00`–`23`): A2A dual-tier runtime profiles & opt-in `T0/T1` fleet introspection (`[a2a]`), Tree-sitter 0.27 AST + `BLAKE3` symbol delta + Vectorless `HierarchicalTreeIndex` (`gap-ngc-code`), lazy sandboxed LSP bridge (`gap-ngc-lsp`), universal vectorless docs / Obsidian / 2-tier PDF & Office (`gap-ngc-docs`), `ArtifactRef` + resumable media timelines + Cedar cost-cap (`gap-ngc-media`), M21 Adaptive Engine (`[engine]`, `OPT-001`..`016`), Computer Use (`gap-ngc-browser`, `gap-ngc-computer`), System-1 Decision v2, LMAX Disruptor rings, `GAPB` v1 IPC/LAN, 0-3 hot-toggle transports, GAP-QL (651 tokens), `Query.gap.decide`, `embed-minimal`/`embed-ipc` Rust SDKs, PQC TLS 1.3, and MCP/A2A/AG-UI.
license: Apache-2.0
compatibility: Requires Rust 1.98.1+ (edition 2024) and Cargo; optional Docker Engine for integration databases (SurrealDB v4.0, ClickHouse, Qdrant, Postgres) and optional external binaries (ffmpeg, ffprobe, remotion, libreoffice, LSP servers) for Tier-2 / media / LSP branches.
metadata:
  author: Duy Duc Nguyen <office@infiniteagentlabs.com>
  version: "2.2.0"
  repository: https://github.com/vnknowledge2014/GraphProtocol
---

# Graph Agent Protocol (`GAP v2.2.0`) Integration Skill

Use this skill when building, deploying, or connecting applications and AI agents to **Graph Agent Protocol (`GAP`)** — a Rust-built, typed GraphQL-profile gateway and zero-trust execution plane (`spec/00`–`spec/23`, `ADR-001`..`ADR-067`, **`43/43` `#![forbid(unsafe_code)]`** workspace crates including `gap-s1` after `M20` retired `UNS-001`..`005`) unifying **`18` backend protocols** (`16` NGC adapters + MCP + A2A) behind constant-token progressive discovery (`651` tokens vs `203,421` Direct-MCP at `N=1,000` tools), **Live LibreOffice UNO, AI Video Providers & 40-Lang AST/WASM (`M23` / `v2.2.0`, `ADR-065`..`ADR-067`)**, **Vectorless Knowledge & Media Pipelines (`M22` / `v2.1.1`, `ADR-060`..`ADR-064`)**, **Adaptive Hardware-Symbiotic Engine (`M21`, `OPT-001`..`OPT-016`)**, **LMAX Disruptor Mechanical Sympathy**, **0–3 hot-toggle runtime transport modes**, **offline PQC LAN pairing**, **`embed-minimal` / `embed-ipc` Rust embedding**, **System-1 `Query.gap.decide` v2**, batched DataLoader joins, Cedar authorization, and pure-Rust post-quantum security.

## 1. Quick Decision: CLI Hub, Multi-Mode Gateway, or Embedded Rust SDK

| Integration Need | Path | Starting Artifact |
|---|---|---|
| Stand up a local IPC hub, offline PQC LAN mesh, or HTTP/3 gateway | Install `gap` CLI (`22` subcommands incl. `exec`, `ls`, `search`, `schema`, `decide`, `hub`) | [assets/gap.starter.toml](assets/gap.starter.toml), [assets/policy.starter.cedar](assets/policy.starter.cedar) |
| Embed GAP in-process (`embed-minimal`) or with local IPC (`embed-ipc`) in Rust | Add Git crate dependencies in `Cargo.toml` | [assets/Cargo.snippet.toml](assets/Cargo.snippet.toml), [references/rust-crates-and-sdk.md](references/rust-crates-and-sdk.md) |
| Configure 18 backends (incl. `lsp`, `docs`, `media`), `[a2a]` dual-tier profiles, `[engine]`, `[transport_modes]`, caches, quotas, `[embeddings]`, `[router]` | Write `gap.toml` sections validated by `EndpointUri` & `GapConfig::validate` | [references/config-12-protocols.md](references/config-12-protocols.md) |
| Connect Claude, Cursor, Antigravity, A2A peers, or AG-UI SSE frontends | Enable `/mcp`, `gap hub start`, `--stdio`, `/ag-ui`, and A2A `AgentCard` | [references/mcp-a2a-agui-integration.md](references/mcp-a2a-agui-integration.md) |
| Enforce PQC (`X25519MLKEM768`, `ML-DSA-65`), peercred, TOFU SAS/QR, scoped LAN `EgressGuard`, Cedar, symlink/zip-bomb/cost-cap guards | Configure `pqc_tls_mode`, `lan_allow_cidrs`, `TransportOrigin`, `denied_globs`/`denied_tags`, `max_cost_micros` | [references/security-pqc-and-cedar.md](references/security-pqc-and-cedar.md) |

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

### Step 2 — Configure `gap.toml` (18 Protocols, `[a2a]` Profiles, Transports, Caches & PQC)

Start from [assets/gap.starter.toml](assets/gap.starter.toml) and [assets/policy.starter.cedar](assets/policy.starter.cedar):

1. **Profile & PQC TLS:** Set `profile = "prod"` in production (fail-closed TLS secrets, `0600` secret file permissions, `pqc_tls_mode = "hybrid_preferred"` or `"strict_pqc_only"` with `X25519MLKEM768` `0x11EC`).
2. **0–3 Hot-Toggle Transport Modes (`[transport_modes]`, `OPS-050`, `ADR-048`):** Combine `0`, `1`, `2`, or `3` concurrent doors over one `AppState` and identical GAP-QL/Cedar semantics (`OPS-051`): `[transport_modes.local_ipc]`, `[transport_modes.offline_lan]`, and `[transport_modes.http_server]`. Listener `(ip, port)` collisions fail closed at `GapConfig::validate()`.
3. **Caches, LMAX Runtime, Adaptive Engine & Scale (`ADR-048`..`053`, `ADR-057`..`059`):** `SnapshotCache` (`OPS-054`), `[gateway.fast_path]` (`operation_cache_enabled`, `pre_parse_response_cache`), opt-in `[gateway.response_cache]`, `[server.runtime]`, opt-in `[exec.micro_batch]`, `[limits.cluster_quota]`, and `[engine]` (`AdaptiveEngineConfig`: negative-only Bloom/Fuse8 filters, Aho-Corasick `Redactor`, Cedar bitsets, SQ8/Binary/CSR-HNSW, Block-Max WAND, `SlotPoolRing`).
4. **18 Backend Protocols & `v2.1.1`–`v2.2.0` (`M22`–`M23`) Capabilities (`ADR-060`..`ADR-067`):** Add `[[branches]]` (`openapi`, `mcp`, `a2a`, `vector`, `peer`, `graphql`, `sql`, `grpc`, `cli`, `code`, `ndc`, `olap`, `surreal`, `browser`, `computer`, `lsp`, `docs`, `media`):
   - **A2A Dual-Tier Profiles (`[a2a]`, `spec/21-agent-profiles.md`, `ADR-060`):** Defaults to `runtime_profile = "lite"` (zero fleet disclosure). Opt-in `runtime_profile = "enterprise"` + `fleet_introspection.enabled = true` enforces `require_mtls_or_ipc = true` (required in `prod`), `max_trust_tier <= T1`, Cedar `AdminSchema`, tenant scoping, shared `Arc<Redactor>`, `<gap:untrusted>` spotlighting, and `INV-20` hop guards.
   - **Code AST + Vectorless Index (`gap-ngc-code`, `spec/22`, `ADR-061`, `ADR-067`):** Tree-sitter `0.27.1` grammars covering **40 built-in languages** (`lang-core` 9, `lang-extended` 17, `lang-fp` 10 FP incl. pure-Rust Clojure, 4 structured; `code-all-grammars` default in `gap-cli`), `BLAKE3` content + symbol-level delta (`try_patch_same_topology`), default `retrieval_mode = "vectorless"` (`HierarchicalTreeIndex` L0/L1/L2), sha256-pinned external grammar plugins, and `wasmi` `gap_wasm_grammar_v1` sandbox (`examples/wasm-grammar-pack/`).
   - **Sandboxed LSP Bridge (`gap-ngc-lsp`, `spec/22`, `ADR-062`):** Lazy per-language spawn with idle TTL reaping, absolute pinned binaries (fixed argv, scrubbed env), root-confined `file://` URIs, bounded JSON-RPC frames, read-only default (`allow_writes = false`), and `gap-approval-v2` + replay-guarded symbolic refactors.
   - **Universal Vectorless Docs (`gap-ngc-docs`, `spec/22`, `ADR-063`):** Unifies `obsidian` vaults (frontmatter, tags, `[[wikilinks]]`, `![[embeds]]`, `.canvas` graph), `docs`, 2-tier pure-Rust `pdf` (`lopdf`, explicit `needs_ocr`), and 2-tier `office` (`DOCX`/`XLSX`/`PPTX` via `zip`/`quick-xml`/`calamine`/`rust_xlsxwriter`, opt-in sandboxed LibreOffice, `allow_office_write = false`). Enforces `max_file_bytes`, `max_zip_ratio`, zip-slip/XXE rejection, symlink-safe canonical root confinement, and pre-index `denied_globs`/`denied_tags` redaction.
   - **Media Artifacts & Cost-Cap (`gap-ngc-media`, `spec/23`, `ADR-067`):** Typed `ArtifactRef` envelopes (rejects `data:`/`javascript:`/`about:`/userinfo/traversal, enforces tenant-scoped TTL + `BLAKE3` integrity), staged resumable `MediaProgressCheckpoint` (`cost_spent_micros` tracked server-side), `CostBudgetCap` (`max_cost_micros`, `require_approval_above_micros`), and fixed-argv scrubbed `ffmpeg`/`ffprobe`/`remotion` rendering into tenant-isolated `renders/{t-hash}/{project}/{job}/` paths.
   - **Local Peers, `[embeddings]` & `[router]` System-1 v2:** `[branches.peer]` accepts `grpc|http|unix|stdio|ssh` (64-hex `sha256` pin for `stdio`). Optional `[embeddings]` (`ADR-045`) and `[router]` (`gemini_decisions`, `jev_lts`, `laya_serve` + legacy compat, native `gap-net` HTTPS TLS, fail-closed `INV-17`). Validate with:

```bash
gap config check gap.toml
gap doctor --json --config gap.toml
gap serve --config gap.toml
```

### Step 3 — Local Hub CLI, Offline PQC LAN Pairing & Progressive Discovery (`651` Tokens)

Use single-shot CLI wrappers (`OPS-053`, auto-connecting to `~/.gap/run/hub.sock` or targeting `unix://`, `lan+pqc://`, `https://`, or `--no-daemon` over `SnapshotCache`):

```bash
gap hub start --config gap.toml --idle-timeout 300
gap hub status --json
gap hub pair --peer-id edge-node --endpoint lan+pqc://10.20.0.15:9444 --peer-public-key <b64url> --confirm 482-913 --nonce <hex>
gap hub unpair edge-node

gap ls --operations --json
gap search "customer orders" --first 5 --json
gap schema --type-name shop_CustomersResult --json
gap decide --question "Approve small refund?" --candidate approve --candidate deny --kind choice --json
gap exec '{ customer(id: 1) { id name } orders(customer_id: 1) { id total_cents } }' --framing auto --json
```

At runtime over MCP, agents use the 5 fixed meta-tools (`651` tokens total: `gap_search`, `gap_describe`, `gap_query`, `gap_mutate`, `gap_task`) rather than loading full schemas into prompts.

### Step 4 — Verify Security Invariants Before Shipping

- **9 Canonical `EndpointUri` Schemes (`OPS-052`) & `ArtifactRef` URI Hygiene (`MED-002`):** Only `exec://`, `stdio://`, `unix://`, `npipe://`, `ssh://`, `lan+pqc://`, `https://`, `h3://`, `grpc://` are valid for endpoints; `ArtifactRef` permits only `artifact://`, `file:///`, and `https://` while rejecting `data:`, `javascript:`, `about:`, `@`, `?`, `#`, `%2e`, `%00`, `%5c`, and `..` escapes.
- **`TransportOrigin` Provenance (`OPS-056`) & `T2` Quarantine (`FED-025`):** Server stamps `transport_origin`, `transport_uid`, and `transport_fingerprint` onto `Principal.attrs`. New `lan+pqc://`, `ssh://`, and `stdio://` peers default strictly to `T2`.
- **Scoped LAN `EgressGuard` (`FED-026`):** Permits private IPs ONLY inside `lan_allow_cidrs` matching a paired peer; IMDS and redirects stay unconditionally blocked.
- **Zero-`unsafe` Production Workspace (`43/43` Crates), `M22` Confinement & `M21` Engine:** All **`43/43`** workspace crates enforce `#![forbid(unsafe_code)]`. `gap-ngc-docs` rejects symlinks across every ancestor under `root_dir`, filters `.canvas` graphs through the same `denied_globs`/`denied_tags` check, and denies all 6 mutating ops on `Connector::query` (`ADR-015`). `gap-ngc-lsp` binds approvals with length-prefixed `gap-approval-v2` + bounded replay guard. `gap-ngc-media` binds `ArtifactRef` registration, TTL, and `cost_spent_micros` server-side per tenant. Probabilistic filters (`[engine]`, `OPT-001`) stay strictly negative-only (`0%` FN, never granting `Allow`). Run `gap doctor` to inspect `engine.adaptive`, `cua.branches`, `router`, and `M22` (`lsp`/`docs`/`media`/`a2a`) checks.
- **Zero RSA-2048, Zero Unpinned Egress, Zero Hot-Path ML (`ARC-002`):** RSA `< 4096` bits rejected; outbound HTTP/gRPC/S1 HTTPS traverses `gap-net`; `gap-s1` stays non-generative (`INV-17` fail-closed fallback, `RTE-067` calibration invalidation).

## 3. References and Validation

- **Detailed crate/SDK guide (`43` crates, `embed-minimal`, `embed-ipc`, `SnapshotCache`, `DistributedStore`):** [references/rust-crates-and-sdk.md](references/rust-crates-and-sdk.md)
- **All 18 protocols (incl. `lsp`, `docs`, `media`), `[a2a]` profiles, `[engine]`, `[transport_modes]`, caches, quotas, `[embeddings]`, `[router]`:** [references/config-12-protocols.md](references/config-12-protocols.md)
- **PQC cryptography, `EndpointUri`, RFC 10073 TOFU, `M22` sandbox/zip-bomb/cost-cap & Cedar hardening:** [references/security-pqc-and-cedar.md](references/security-pqc-and-cedar.md)
- **MCP / A2A Dual-Tier / AG-UI, Uniform GAP-QL & CLI Hub integration:** [references/mcp-a2a-agui-integration.md](references/mcp-a2a-agui-integration.md)
- **Validate this skill bundle locally:** `python3 skills/gap-protocol/scripts/validate-gap-skill.py`
