# Mounting `gap-ngc-lsp` Alongside `serena` and `cocoindex-code`

This example shows how to run GAP's native lazy sandboxed LSP bridge (`gap-ngc-lsp`,
`ADR-062`, `LSP-001`..`LSP-008`) side by side with:

- `gap-ngc-code` (`retrieval_mode = "vectorless"`, `KGR-002`) as the zero-binary structural
  fallback when a language server is not installed (`GAP_UNSUPPORTED_FEATURE` with
  `fallback_hint = "gap-ngc-code"`),
- [`serena`](https://github.com/oraios/serena) mounted over hash-pinned MCP stdio (`trust = "T2"`), and
- [`cocoindex-code`](https://github.com/cocoindex-io/cocoindex) mounted over hash-pinned MCP stdio (`trust = "T2"`).

## Why combine them?

| Layer | Branch | Edge Confidence | Responsibility |
| --- | --- | --- | --- |
| Structural AST | `code` (`gap-ngc-code`) | `HEURISTIC` (`0.80`) for calls/refs | Always-available vectorless symbol tree and fallback |
| Semantic LSP | `lsp` (`gap-ngc-lsp`) | `EXACT` (`1.0`) via `LspSemanticEdge` | Lazy compiler-backed go-to-definition, references, call/type hierarchy, diagnostics, guarded refactors |
| External MCP | `serena` / `cocoindex` | Spotlighted `T2` data (`SEC-083`) | Optional high-level coding tools mounted without exposing raw shells or gateway secrets |

## Setup

1. Compute the SHA-256 digest of every executable you enable (required outside dev mode, `LSP-003` / `SEC-061`):
   ```bash
   shasum -a 256 /usr/local/bin/rust-analyzer
   shasum -a 256 /usr/local/bin/pyright-langserver
   shasum -a 256 /usr/local/bin/serena
   shasum -a 256 /usr/local/bin/cocoindex-code
   ```
2. Replace the placeholder `0000...` `sha256` entries and absolute executable paths in
   [`gap.toml`](./gap.toml).
3. Remove any `[[branches]]` entry for tools you have not installed (or leave `lsp` enabled —
   missing LSP binaries degrade cleanly to `GAP_UNSUPPORTED_FEATURE` pointing to `gap-ngc-code`).

## Security guarantees

- **No shell execution (`SEC-070`, `LSP-003`):** Every subprocess is launched directly via fixed
  `argv` with `env_clear()` and a strict safe env allow-list; gateway bearer tokens, `GAP_*`,
  `*_TOKEN`, `*_SECRET`, `LD_PRELOAD`, and `DYLD_INSERT_LIBRARIES` are never inherited (`LSP-008`).
- **Workspace confinement (`LSP-004`, `INV-09`):** All document paths and `file://` URIs returned
  by an LSP server are canonicalized strictly inside `root_dir`. Out-of-root paths, symlinks,
  and malicious `WorkspaceEdit` targets are rejected fail-closed.
- **Lazy spawning & idle reaping (`LSP-002`, `INV-12`):** Servers spawn on the first semantic
  query for `(tenant_id, language, canonical_root_dir)` and shut down automatically after
  `idle_ttl_ms` or gateway drop.
- **Guarded refactors (`LSP-007`, `ADR-015`):** `allow_writes` defaults to `false`. Previews
  (`dryRun: true`) return deterministic unified diffs without touching disk; actual edits require
  `allow_writes = true`, matching `expectedBlake3` hashes, a tenant-scoped `idempotencyKey`, and
  a valid Ed25519 `ApprovalProof`.
- **Untrusted output spotlighting (`LSP-006`, `SEC-083`):** Hover markdown, diagnostics, and
  symbol labels from LSP servers (plus all `T2` MCP outputs from `serena` / `cocoindex`) are
  wrapped in `<gap:untrusted>` delimiters with spoofed closing tags neutralized.

## Example operations

Read-only queries (`SE_NONE`, `T1`):
- `lsp_definition(path, line, character)`
- `lsp_references(path, line, character, includeDeclaration)` — returns `locations` + `EXACT` (`1.0`) `edges`
- `lsp_hover(path, line, character)` — returns `<gap:untrusted>` spotlighted markdown
- `lsp_call_hierarchy(path, line, character, direction)` — returns `items` + `EXACT` (`1.0`) `edges`
- `lsp_type_hierarchy(path, line, character, direction)`
- `lsp_diagnostics(path)` — pull `textDocument/diagnostic` with bounded `publishDiagnostics` fallback

Guarded mutations (`SE_REVERSIBLE`, `dryRun: true` default):
- `lsp_rename_symbol(path, line, character, newName, expectedBlake3, dryRun, idempotencyKey)`
- `lsp_apply_edit(edits, expectedHashes, dryRun, idempotencyKey)`
- `code_replace_symbol_body(path, startLine, endLine, newBody, expectedBlake3, dryRun, idempotencyKey)`
