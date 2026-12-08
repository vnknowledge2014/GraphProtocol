# MCP, A2A, AG-UI & System-1 Decision Integration

## 1. Three Open Agent Facades on One Gateway

| Facade | Endpoint / Transport | Contract Highlights |
|---|---|---|
| **MCP `2026-07-28`** | `POST /mcp` or `gap serve --stdio` | Exposes 5 static tools (`gap_search`, `gap_describe`, `gap_query`, `gap_mutate`, `gap_task`) in **`651` constant tokens** (`L0`/`L1`/`L2` progressive disclosure pre-filtered by Cedar visibility bitset `INV-05`). |
| **A2A `v1.0`** | `/.well-known/agent.json`, `/message:send`, `/tasks`, `[branches.a2a]` | Durable SQLite lease state machine (`INV-13`), loop detection via monotonic hop counters (`GAP_LOOP_DETECTED`, `INV-20`), JWS-signed `AgentCard` (Ed25519 & `ML-DSA-65`), outbound protocol #13 over `GapNetA2aTransport` (zero bearer passthrough `INV-15`), plus dual-mode `with_a2a_text_agent` hook for natural `{ text }` prompts (`CMP-029`, `ADR-047`). |
| **AG-UI `v1.0`** | `POST /ag-ui` (SSE) | Emits `RUN_STARTED`, `TOOL_CALL_*`, `STATE_SNAPSHOT`, `RUN_FINISHED`; pauses via interrupt when Cedar requires two-person approval on `@sideEffect(IRREVERSIBLE)` mutations. |
| **System-1 `decide`** | `Query.gap.decide` | Zero-output-token (`outputTokens == 0`) `CHOICE` / `SCORE` / `NOUL` classification primitive (`GQL-025`, `RTE-050`) with deterministic `INV-17` fallback; never expands MCP `tools/list`. |

## 2. Why `gap-s1` Has No OpenAI / Anthropic / Ollama Chat Adapters

`gap-s1` (`crates/gap-s1`) implements **non-generative System-1 decision/classification models** (`LayaCandle`, `LayaOrt`, `HttpSidecar` for `@receptron/laya`, `Jev`, and `Gemini Decision 1`), NOT generative chat or token streaming:

- **Protocol Scope (`spec/01-architecture.md` §1 Non-goals):** GAP is explicitly **"not an LLM gateway or agent loop."** Host agent frameworks (Claude, Cursor, Antigravity, LangGraph, etc.) run the reasoning LLM; GAP sits *behind* the host as a deterministic GraphQL-profile execution & governance plane.
- **Latency & Determinism (`ADR-028`, `ARC-002`):** System-1 classification runs in `< 1 ms` locally (0 generated output tokens) on the optional discovery plane (`INV-17`: `BASELINE_FALLBACK` works with no model loaded). The execution plane has `0` ML crates (`tools/check_layers.py` enforces `ARC-002`).
- **No Unmanaged Key Env Vars (`INV-15`):** GAP isolates all upstream credentials inside its `Vault` (`SecretRef`), `RedactingVault`, and `gap-net` `EgressGuard` rather than passing arbitrary provider keys from shell environment variables into generative SDKs.
