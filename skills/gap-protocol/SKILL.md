---
name: gap-protocol
description: Use when installing, configuring, embedding, or integrating Graph Agent Protocol (GAP v1.2.6) — typed GAP-QL supergraphs, progressive discovery (651 tokens), zero-output-token Query.gap.decide System-1 decisions, modular embed-minimal & wait-free dynamic mesh EmbeddedGatewayBuilder, dual-mode A2A text-agent hook, universal local/cloud [embeddings], 13 Native Graph Connectors, browser-isomorphic TS & Python SDKs, pure-Rust PQC, anti-harvesting, Cedar policies, W3C VC v2.0 receipts, and MCP/A2A/AG-UI facades.
license: Apache-2.0
compatibility: Requires Rust 1.98.1+ (edition 2024) and Cargo; optional Docker Engine for integration databases (SurrealDB v4.0, ClickHouse, Qdrant, Postgres).
metadata:
  author: Duy Duc Nguyen <office@infiniteagentlabs.com>
  version: "1.2.6"
  repository: https://github.com/vnknowledge2014/GraphProtocol
---

# Graph Agent Protocol (`GAP v1.2.6`) Integration Skill

Use this skill when building, deploying, or connecting applications and AI agents to **Graph Agent Protocol (`GAP`)** — a Rust-built, typed GraphQL-profile gateway and zero-trust execution plane unifying **`13` backend protocols** behind constant-token progressive discovery (`651` tokens vs `203,421` Direct-MCP at `N=1,000` tools), zero-output-token System-1 `Query.gap.decide` (`CHOICE`/`SCORE`/`NOUL`), modular `embed-minimal` + wait-free `ArcSwap` dynamic branch mesh (`FED-014`), dual-mode A2A text-agent delegation (`CMP-029`), browser-isomorphic TypeScript/Python SDKs, batched DataLoader joins, Cedar authorization, and pure-Rust post-quantum security.

## 1. Quick Decision: CLI Gateway vs Embedded Rust SDK

| Integration Need | Path | Starting Artifact |
|---|---|---|
| Stand up a gateway in front of REST, SQL, SurrealDB v3/v4, OLAP, MCP, or A2A | Install `gap` CLI (`cargo install --git https://github.com/vnknowledge2014/GraphProtocol gap-cli --locked`) | [assets/gap.starter.toml](assets/gap.starter.toml), [assets/policy.starter.cedar](assets/policy.starter.cedar) |
| Embed a full child/master GAP node (`gap_server::embed::EmbeddedGatewayBuilder`), PQC TLS 1.3 (`X25519MLKEM768`), or ML-DSA-65 W3C receipts in Rust | Add Git crate dependencies in `Cargo.toml` | [assets/Cargo.snippet.toml](assets/Cargo.snippet.toml), [references/rust-crates-and-sdk.md](references/rust-crates-and-sdk.md) |
| Configure all 13 backend connectors (incl. `[branches.a2a]`), `[embeddings]`, `[ingest.enricher]`, or SurrealDB v4 | Write `[[branches]]`, `[embeddings]`, and `[ingest.enricher]` in `gap.toml` | [references/config-12-protocols.md](references/config-12-protocols.md) |
| Connect Claude, Cursor, Antigravity, A2A peers, or AG-UI SSE frontends | Enable `/mcp` (or `gap serve --stdio`), `/ag-ui`, and A2A `AgentCard` | [references/mcp-a2a-agui-integration.md](references/mcp-a2a-agui-integration.md) |
| Enforce post-quantum suites, ban RSA-2048, verify offline receipts, write Cedar rules | Configure `pqc_tls_mode`, `ML-DSA-65`/`87`, and Cedar policies | [references/security-pqc-and-cedar.md](references/security-pqc-and-cedar.md) |

## 2. Step-by-Step Integration Workflow

### Step 1 — Install the `gap` CLI or Rust Crates

```bash
# Install the unified `gap` CLI directly from GitHub (crates are not on crates.io yet)
cargo install --git https://github.com/vnknowledge2014/GraphProtocol gap-cli --locked
gap --version
```

For library consumers embedding `gap-sec`, `gap-net`, `gap-ngc-sdk`, `gap-transport`, or `gap-server` (`default-features = false, features = ["embed-minimal"]`, `routes_explicit`, direct `execute`/`decide`, hot `register_branch`/`unregister_branch`, `with_a2a_text_agent`, and browser-isomorphic TS + Python `decide`/A2A SDKs) in another application, copy dependencies from [assets/Cargo.snippet.toml](assets/Cargo.snippet.toml) (`rust-version = "1.98.1"`, `edition = "2024"`).

### Step 2 — Configure `gap.toml` with PQC Transport and Branches

Start from [assets/gap.starter.toml](assets/gap.starter.toml) and [assets/policy.starter.cedar](assets/policy.starter.cedar):

1. Set `profile = "prod"` for production (anonymous access disabled, fail-closed TLS secrets, strict `0600` key file permissions).
2. Under `[server]`, choose post-quantum TLS 1.3 / HTTP/3 QUIC policy:
   - `pqc_tls_mode = "hybrid_preferred"` (default): offers `X25519MLKEM768` (`0x11EC`) + 256-bit AEADs with `X25519` fallback.
   - `pqc_tls_mode = "strict_pqc_only"`: mandates `X25519MLKEM768` + TLS 1.3 256-bit AEADs and rejects classical-only peers.
3. Add `[[branches]]` for any of the `13` protocols (`openapi`, `mcp`, `a2a`, `vector`, `peer`, `graphql`, `sql`, `grpc`, `cli`, `code`, `ndc`, `olap`, `surreal`), plus optional `[embeddings]` (`in_process`, `openai_compatible`, `ollama`, `gemini`, `cohere`; `allow_cloud_embeddings = false` default, `INV-17` BM25 fallback). Use `{ gap { decide(...) } }` for zero-output-token `CHOICE`/`SCORE`/`NOUL` S1 decisions (`GQL-025`, `RTE-050`) and `SecretRef` (`env://...`, `file://...`) for secrets.
4. Validate before running (`gap doctor` verifies `gateway.anti_recon`, `ingest.enricher`, and `embeddings.provider`):

```bash
gap config check gap.toml
gap doctor --json --config gap.toml
gap serve --config gap.toml
```

### Step 3 — Use Progressive Discovery (`651` Tokens) and Batched Joins

Avoid dumping full upstream OpenAPI/SQL schemas into agent prompts. Connect hosts to the 5 MCP meta-tools (`gap_search`, `gap_describe`, `gap_query`, `gap_mutate`, `gap_task`) or `/graphql`:

1. **Search (`L1`)**: query matching capabilities via `gap_search` (filtered by Cedar visibility bitsets).
2. **Hydrate (`L2`)**: fetch only needed SDL types via `gap_describe` (pinned to approved `desc_hash`).
3. **Execute (`GAP-QL`)**: send batched root + joined child selections via `gap_query` (`INV-18` folds `K` join keys into bounded `foreach` round-trips).
4. **Mutate safely**: route `@sideEffect` operations through `gap_mutate` + `dryRun` + two-person Cedar approval (`approverIsDifferent == true`) and verify signed W3C VC v2.0 execution receipts (`eddsa-jcs-2022` and/or `mldsa65-jcs-2026`).

### Step 4 — Verify Security Invariants Before Shipping

- **Zero RSA-2048:** RSA keys `< 4096` bits are unconditionally rejected; `RS256` JWT validation is off by default (`ML-DSA-65`, `ML-DSA-87`, `Ed25519+ML-DSA-65`, and `EdDSA` supported).
- **Zero Unpinned Egress:** All outbound adapter traffic MUST traverse `gap-net::HttpClient` (`EgressGuard` + `Redactor`); run `python3 tools/check_egress.py` in CI.
- **No LLM Gateway in `gap-s1`:** `gap-s1` provides optional deterministic non-generative System-1 routing (`Laya`, `Jev`, `Gemini Decision 1`). Never wire OpenAI/Anthropic/Ollama chat completions into the execution plane (`ARC-002`).
- **Schema Drift Freeze:** Inspect pending upstream schema changes with `gap proposals list` before approving snapshot swaps (`INV-01`, `INV-08`).

## 3. References and Validation

- **Detailed crate/SDK guide:** [references/rust-crates-and-sdk.md](references/rust-crates-and-sdk.md)
- **All 13 protocol branch configs (incl. `[branches.a2a]`), `[ingest.enricher]`, `[embeddings]` & SurrealDB v4:** [references/config-12-protocols.md](references/config-12-protocols.md)
- **PQC cryptography & Cedar hardening:** [references/security-pqc-and-cedar.md](references/security-pqc-and-cedar.md)
- **MCP / A2A / AG-UI & System-1 architecture:** [references/mcp-a2a-agui-integration.md](references/mcp-a2a-agui-integration.md)
- **Validate this skill bundle locally:** `python3 skills/gap-protocol/scripts/validate-gap-skill.py`
