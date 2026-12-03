# MCP Host Integration Guides

Normative specification: `CMP-001`–`CMP-009` ([09-compat.md](../../spec/09-compat.md)), `ADR-017` ([01-DECISIONS.md](../01-DECISIONS.md)), `OPS-002` ([08-operations.md](../../spec/08-operations.md)).

## Inbound MCP Facade Overview

Any MCP-speaking agent host connects to `gap-server` over stateless Streamable HTTP (`/mcp`, `CMP-001`, `OPS-002`) or newline-delimited `stdio` (`gap serve --stdio`, `CMP-001`, `SEC-004`) and receives five static GAP meta-tools (`CMP-002`, `CMP-003`, `CMP-008` Gate `G-F1` `<= 1,200` tokens):

| Tool | Hint Posture | Recommended Host Permission (`CMP-009`) | Purpose |
|---|---|---|---|
| `gap_search` | `readOnlyHint: true` | **Auto-approve** | L1 hybrid discovery (`__search`) returning minimal SDL fragments |
| `gap_describe` | `readOnlyHint: true` | **Auto-approve** | L0 `__metaGraph` overview, L2 `__type` SDL expansion, and registered operations |
| `gap_query` | `readOnlyHint: true` | **Auto-approve** | Execute read-only GAP-QL documents (mutations rejected with `GAP_OPERATION_NOT_ALLOWED`) |
| `gap_mutate` | `destructiveHint: true`, `idempotentHint: false` | **Prompt / confirm** | Execute mutations through the side-effect & approval pipeline (`ADR-015`) |
| `gap_task` | `destructiveHint: false` | Policy-scoped (`decide` requires human-approval scope) | Inspect, list, cancel, submit, or decide durable tasks (`ADR-016`) |

Untrusted payloads from `T2` (and configured `T1`) branches are wrapped in `<gap:untrusted source="branch/op">…</gap:untrusted>` (`CMP-007`) and MUST be treated strictly as data (`CMP-003`, `ADR-014`).

## GAP `v1.1` Capabilities Accessible Over the 5-Tool MCP Surface (`ADR-029`..`ADR-032`)

Without adding a single extra MCP tool (keeping `tools/list` invariant at **`651` tokens**, `CMP-008`), connected hosts automatically gain all GAP `v1.1` capabilities:

- **Vector Search (`VEC-001`..`VEC-012`):** Discover and query Cedar-prefiltered Qdrant, `pgvector`, and Chroma spaces through `gap_search` / `gap_query`.
- **Static Dataflow Pipelines (`FLOW-001`..`FLOW-012`):** Execute multi-hop read pipelines (`GapQuery.pipeline`) via `gap_query`, guarded mutating pipelines (`GapMutation.runPipeline`) via `gap_mutate`, and durable bound task pipelines (`TaskStepInput.bindings`) via `gap_task` — cutting multi-hop LLM round-trips while enforcing cross-step Rule-of-Two taint checks.
- **Federated Peer Supergraphs (`FED-001`..`FED-012`):** Query remote peer GAP nodes mounted under `<peer_id>_<peer_branch>_*` prefixes transparently under dual Cedar authorization and `INV-20` loop guards.
- **Portable Execution Receipts (`REC-001`..`REC-010`):** Opt into W3C VC v2.0 `eddsa-jcs-2022` receipts (`extensions.gap.features: ["executionReceipt"]`) and verify them offline via `gap receipt verify`; all returned error envelopes are scrubbed through the bounded `SEC-041` redactor (`ADR-034`).

## Verification Status Across Hosts (`CMP-009`)

| Host | Primary Setup | Verification Status |
|---|---|---|
| Claude Code | `claude mcp add --transport http gap http://127.0.0.1:8080/mcp` | Specified in `CMP-009` |
| Antigravity IDE | `agy mcp add gap http://127.0.0.1:8080/mcp` | CLI form checked against `agy mcp add --help` on 2026-10-26; JSON `serverUrl` snippet is **UNVERIFIED** |
| Cursor | `.cursor/mcp.json` (`mcpServers.gap.url`) | JSON schema snippet is **UNVERIFIED** until tested against a live Cursor client |

## Supported Host Guides (`CMP-009`)

- [Claude Code](claude-code.md)
- [Antigravity IDE](antigravity.md)
- [Cursor](cursor.md)
