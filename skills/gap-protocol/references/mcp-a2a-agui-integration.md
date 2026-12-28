# MCP, A2A, AG-UI & System-1 Decision Integration

## 1. Three Open Agent Facades on One Gateway

| Facade | Endpoint / Transport | Contract Highlights |
|---|---|---|
| **MCP `2026-07-28`** | `POST /mcp` or `gap serve --stdio` | Exposes 5 static tools (`gap_search`, `gap_describe`, `gap_query`, `gap_mutate`, `gap_task`) in **`651` constant tokens** (`L0`/`L1`/`L2` progressive disclosure pre-filtered by Cedar visibility bitset `INV-05`). |
| **A2A `v1.0`** | `/.well-known/agent.json`, `/message:send`, `/tasks`, `[branches.a2a]`, `[a2a]` | Dual-tier profiles (`lite` default / `enterprise` opt-in `T0/T1` fleet introspection with mTLS/IPC, Cedar `AdminSchema`, shared `Arc<Redactor>`, `PROF-001`..`008`), durable SQLite lease state machine (`INV-13`), loop detection via monotonic hop counters (`GAP_LOOP_DETECTED`, `INV-20`), JWS-signed `AgentCard` (Ed25519 & `ML-DSA-65`), outbound over `GapNetA2aTransport` (zero bearer passthrough `INV-15`), plus dual-mode `with_a2a_text_agent` hook (`CMP-029`, `ADR-047`). |
| **AG-UI `v1.0`** | `POST /ag-ui` (SSE) | Emits `RUN_STARTED`, `TOOL_CALL_*`, `STATE_SNAPSHOT`, `RUN_FINISHED`; pauses via interrupt when Cedar requires two-person approval on `@sideEffect(IRREVERSIBLE)` mutations. |
| **System-1 `decide`** | `Query.gap.decide` | Zero-output-token (`outputTokens == 0`) `CHOICE` / `SCORE` (object or string `score.legend`) / `NOUL` (full `[0.0, 1.0]` prob, optional 2-key `{"true","false"}` `criteria`) primitive (`GQL-025`, `RTE-047`..`051`) with deterministic `INV-17` fallback; never expands MCP `tools/list`. |

## 2. Why `gap-s1` Has No OpenAI / Anthropic / Ollama Chat Adapters

`gap-s1` (`crates/gap-s1`) implements **non-generative System-1 decision/classification models** (`LayaCandle`, `LayaOrt`, `HttpSidecar`, official `NandhaKishorM/laya` `0.6.0` / `Vega-U` `laya_serve` + legacy `@receptron/laya` `receptron_laya`, TypeSafe `jev_lts` [`jev-1.16.0` LTSafe] + legacy `jev`, and Google `Gemini Decision 2` `gemini_decisions` + legacy `gemini_decision_1`), NOT generative chat or token streaming:

- **Protocol Scope (`spec/01-architecture.md` §1 Non-goals):** GAP is explicitly **"not an LLM gateway or agent loop."** Host agent frameworks (Claude, Cursor, Antigravity, LangGraph, etc.) run the reasoning LLM; GAP sits *behind* the host as a deterministic GraphQL-profile execution & governance plane.
- **Latency, Native `gap-net` HTTPS & Determinism (`ADR-028`, `ADR-054`, `ARC-002`):** System-1 classification runs with `0` generated output tokens (`usage.total_input_tokens`, `total_output_tokens == 0`, spread-aware `score.confidence`, `answer_confidence`, conformal `prediction_set`/`abstain`/`route`/`usage.truncated`, optional 2-key `{"true","false"}` `NOUL` criteria via `DecisionQuestion::NoulWithCriteria`, object or string `score.legend`) over native `gap-net` `https://` PQC TLS (`router.tls_ca_secret`, `router.use_system_ca_bundle`, `router.pqc_tls_mode`). Missing CA trust roots or invalid TLS/auth fail closed to `BaselineRouter` / `GAP_DISCOVERY_DEGRADED` (`INV-17`), distinct `model_id()` prefixes invalidate `CalibrationTable` (`RTE-067`), and `gap doctor` warns in `prod` on legacy `receptron_laya`, rolling `jev-latest`, or legacy `gemini_decision_1` (`RTE-051`). The execution plane has `0` ML crates (`tools/check_layers.py` enforces `ARC-002`).
- **No Unmanaged Key Env Vars (`INV-15`):** GAP isolates all upstream credentials inside its `Vault` (`SecretRef`), `RedactingVault`, and `gap-net` `EgressGuard` rather than passing arbitrary provider keys from shell environment variables into generative SDKs.


## 3. Uniform GAP-QL Across 0–3 Transport Modes & Local Hub CLI (`OPS-050`, `OPS-051`, `OPS-053`)

Every transport mode (`local_ipc` over `unix://` / `npipe://` / `stdio://` / `ssh://`, `offline_lan` over `lan+pqc://`, `http_server` over HTTP/2 + HTTP/3 QUIC + gRPC, and in-process `EmbeddedGateway`) executes the exact same `September 2025` GAP-QL profile (`GQL-001`), `ArcSwap<Snapshot>` (`INV-01`), deterministic Cedar policies (`INV-04`), and `REC-001` receipts — transport framing stays isolated at Layer `L4`.

- **Auto-Hibernating Local Hub:** Run `gap hub start --config gap.toml --idle-timeout 300` (optionally `--lan` / `--http`) so local AI coding agents share one warm `SnapshotCache` + UDS socket (`~/.gap/run/hub.sock`) instead of spawning redundant processes per query.
- **Single-Shot Shell Wrappers:** `gap ls`, `gap search`, `gap schema`, `gap decide`, and `gap exec` all auto-connect to `~/.gap/run/hub.sock` (or target `--target <EndpointUri>` / `--no-daemon`), validate endpoints via `EndpointUri`, redact secrets (`INV-15`), and emit deterministic `--json`.
