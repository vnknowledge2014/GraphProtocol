# GAP ASD-STE100 Technical Manual

## 1. Manual Purpose `[DESCRIPTIVE]`

This manual applies Andrej Karpathy's ASD-STE100 practice to the Graph Agent Protocol (GAP) system. Traditional software documentation often contains long sentences, vague filler phrases, and shifting synonyms. That bloat slows human engineers and confuses AI agents.

This manual adapts aerospace Simplified Technical English (`ASD-STE100`) to remove ambiguity. Every technical noun keeps one name across the entire document set. Every descriptive sentence contains at most 25 words. Every procedural step contains at most 20 words and one action.

## 2. Manual Rules and Chapter Index `[REFERENCE]`

The automated checker [`dist/check-ste100.py`](../../dist/check-ste100.py) audits every file in `docs/ste100/` against the rules below.

| Rule | Limit or Requirement | Scope |
|---|---|---|
| Descriptive sentence length | Maximum 25 words per sentence | `[DESCRIPTIVE]`, `[REFERENCE]`, and callouts |
| Procedural sentence length | Maximum 20 words per sentence | `[PROCEDURAL]` checklists |
| Paragraph size | Maximum 6 sentences per paragraph | All prose sections |
| Voice and tense | Active voice and simple present tense only | All prose sections |
| Step opening verb | Approved imperative verb or `If` condition first | All `[PROCEDURAL]` steps |
| Controlled vocabulary | One term per concept; zero AI-slop filler | All prose sections |

| Chapter | Focus Area | Spec Anchors |
|---|---|---|
| [`00-DICTIONARY.md`](00-DICTIONARY.md) | Approved nouns, approved verbs, and banned filler | `ARC-001`, `CMP-001`, `REC-001` |
| [`01-SYSTEM-OVERVIEW.md`](01-SYSTEM-OVERVIEW.md) | Three-plane architecture, invariants, M8 capabilities, and limits | `ARC-002`, `INV-01`–`INV-20`, `ADR-017`, `ADR-029`–`ADR-036` |
| [`02-OPERATING-PROCEDURES.md`](02-OPERATING-PROCEDURES.md) | Build, HTTP/3, GraphQL, MCP, `AG-UI`, System-1, and receipts | `OPS-005`, `CMP-008`, `CMP-025`, `RTE-047`, `REC-010` |
| [`03-CONNECTORS-AND-INGESTION.md`](03-CONNECTORS-AND-INGESTION.md) | Eight connectors (`vector`, `peer`), proposals, and snapshots | `NGC-001`, `VEC-001`, `FED-001`, `ING-052`, `ADR-012` |
| [`04-SECURITY-AND-FAULT-PROCEDURES.md`](04-SECURITY-AND-FAULT-PROCEDURES.md) | Cedar, `gap-net`, `SEC-041`, receipts, audit, drift, and recovery | `SEC-020`, `SEC-041`, `SEC-075`, `SEC-082`, `SEC-092`, `REC-010` |

## 3. Audit This Manual `[PROCEDURAL]`

1. Open a shell in the GAP repository root.
2. Run the ASD-STE100 compliance linter against this directory.
3. Verify the tool prints `OK: ASD-STE100 score 100/100`.

```bash
python3 dist/check-ste100.py
```
