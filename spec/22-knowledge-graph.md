# GAP Specification — 22 Knowledge Graph, Tree-Sitter 0.27 AST, Sandboxed LSP & Universal Vectorless Docs

Normative IDs `KGR-001`..`KGR-012`, `LSP-001`..`LSP-008`, `DOC-001`..`DOC-012`. Rationale: `ADR-061`, `ADR-062`, `ADR-063`. Related: `ADR-002`, `ADR-013`, `ADR-020`, `ADR-024`, `ADR-033`, `ARC-002`, `ARC-003`, `ING-060`..`ING-067`, `INV-01`, `INV-04`, `INV-09`, `INV-12`, `INV-15`, `SEC-061`, `SEC-070`, `SEC-083`.

---

## 1. Tree-Sitter 0.27 Multi-Language AST & Vectorless Hierarchical Index (`KGR-001`..`KGR-012`)

- **KGR-001 (Tree-Sitter 0.27 ABI & Feature-Gated Grammar Tiers — `ADR-061`, `ADR-067`, `ADR-002`).**
  - `gap-ngc-code` MUST target the workspace-pinned `tree-sitter` 0.27 runtime and organize 40 built-in languages into `lang-core` (9 default-ready core programming languages), opt-in `lang-extended` (17 extended languages), opt-in `lang-fp` (10 functional-programming languages: 9 Tree-sitter crates + pure-Rust Clojure S-expression parser), and 4 pure-Rust structured parsers (`serde_json`, `toml`, `pulldown-cmark`, pure-Rust YAML/frontmatter).
  - `gap-cli` enables `code-all-grammars` (`lang-extended` + `lang-fp` + `wasm-grammars`) by default while keeping `gap-server`'s `embed-minimal`, `embed-ipc`, and `full` library profiles lean.
  - Only SPDX allow-listed (`Apache-2.0` / `MIT` / `BSD-*` / `ISC` / `MPL-2.0`) ABI-14/15-compatible grammar crates MAY be enabled in-process; unsupported languages MUST fall back cleanly or delegate to explicit external grammar plugins (`KGR-010`) or WASM grammar plugins (`KGR-014`).

- **KGR-002 (RetrievalMode Default `Vectorless` — `ARC-002`).**
  - `RetrievalMode` MUST support `vectorless` (default), `hybrid`, and `dense_only` modes across `CodeBranchSpec` and `DocsBranchSpec`.
  - Under `vectorless` mode, indexing and retrieval MUST operate deterministically with zero embedding model calls, zero vector DB dependency, and zero ML on the request path (`ARC-002`).

- **KGR-003 (`BLAKE3` Content & Symbol-Level Delta Hashing — `ING-062`).**
  - Incremental re-indexing MUST compute `BLAKE3` digests for both full file content and extracted symbol subtrees (`signature + normalized body`) so unchanged files and unchanged symbols skip redundant graph writes and downstream edge rebuilds.
  - Re-indexing an unchanged repository MUST be strictly idempotent and produce zero new node versions (`ING-082`).

- **KGR-004 (Deterministic Symbol & Document Hierarchy).**
  - Extracted symbols and structured document sections MUST form a deterministic hierarchical tree (`Repo -> Directory -> File -> Module/Section -> Symbol`) with stable tenant-scoped IDs and deterministic ordering independent of filesystem walk order.

- **KGR-005 (Exact vs Heuristic Edge Provenance — `ING-060`).**
  - Every graph edge MUST carry `resolution` (`EXACT` or `HEURISTIC`), `confidence` in `[0.0, 1.0]`, and source location spans (`file`, `start_line`, `end_line`). Tree-sitter-derived `CALLS` and `REFERENCES` edges MUST remain labeled `HEURISTIC` unless confirmed by a precise semantic index (SCIP/LSIF or `gap-ngc-lsp`).

- **KGR-006 (Graceful Per-File Parse Error Isolation — `ING-061`).**
  - Syntax errors, malformed UTF-8, oversized files, or unsupported grammar constructs in one file MUST NOT abort indexing of sibling files; partial trees or structured error diagnostics MUST be recorded deterministically.

- **KGR-007 (Hierarchical Summary Budgeting — `ING-063`).**
  - Vectorless retrieval MUST expose tiered progressive-disclosure summaries (L0 file/section tree, L1 symbol signature + short summary, L2 bounded source excerpt) enforcing caller token/byte budgets deterministically without silently overflowing context windows.

- **KGR-008 (Symlink & Path-Traversal Confinement — `INV-09`, `SEC-070`).**
  - Repository walks MUST reject `..` path escapes, NUL bytes, and symlinks resolving outside the configured `root_dir` canonical boundary.

- **KGR-009 (Temporal Tombstoning & Tenant Isolation — `ING-062`, `INV-09`, `ADR-020`).**
  - Deleted files and removed symbols MUST be tombstoned with `valid_to` under the owning `TenantId`; cross-tenant symbol/file visibility MUST remain impossible (`INV-09`, `ING-083`).

- **KGR-010 (Explicit Opt-In External Grammar Plugins — `SEC-061`).**
  - External grammar plugins configured via `CodeBranchSpec.external_grammar_plugins` MUST require an absolute executable path, pinned 64-hex `sha256` digest, and explicit language identifier; unpinned or relative plugin executables MUST be rejected during config validation.

- **KGR-011 (Deterministic Citation & Line-Span Grounding).**
  - Every knowledge-graph answer node returned by `gap-ngc-code` MUST include verifiable `repo_id`, relative path, `blake3` digest, and byte/line span so downstream agents can detect stale citations after edits.

- **KGR-012 (No Unsafe & Bounded Memory Indexing — `ARC-003`).**
  - `gap-ngc-code` MUST enforce `#![forbid(unsafe_code)]`, bounded per-file size caps, bounded AST recursion depth, and bounded parallel worker fan-out to prevent pathological input DoS.

- **KGR-013 (Expanded `lang-extended` & `lang-fp` Grammars — `ADR-067`).**
  - Under feature `lang-extended` (17 languages total), `gap-ngc-code` MUST support Tree-sitter AST extraction for `C#`, `Ruby`, `PHP`, `Bash`, `HTML`, `CSS`, `Swift` (`tree-sitter-swift`), `Kotlin` (`tree-sitter-kotlin-ng`), `SQL` (`tree-sitter-sequel`), `Protobuf` (`tree-sitter-proto`), `GraphQL` (`tree-sitter-graphql`), `Dart` (`tree-sitter-dart`), `Zig` (`tree-sitter-zig`), `Lua` (`tree-sitter-lua`), `HCL`/Terraform (`tree-sitter-hcl`), `Dockerfile`/`Containerfile` (`tree-sitter-containerfile`), and `Solidity` (`tree-sitter-solidity`).
  - Under feature `lang-fp` (10 functional-programming languages total), `gap-ngc-code` MUST support `Haskell`, `OCaml` (`.ml`/`.mli`), `F#` (`.fs`/`.fsi`/`.fsx`), `Elm`, `Elixir`, `Erlang`, `Gleam`, `Scala`, `Nix` (9 Tree-sitter crates), and `Clojure` (pure-Rust S-expression parser), expanding GAP to **40 built-in languages** (`9` `lang-core` + `17` `lang-extended` + `10` `lang-fp` + `4` structured) integrated with `BLAKE3` body/signature deltas and `HierarchicalTreeIndex`.
  - When `lang-extended` or `lang-fp` is disabled, requests for those languages MUST return a structured disabled-feature error naming the required feature without panicking.

- **KGR-014 (`gap_wasm_grammar_v1` Pure-Compute Zero-Import ABI — `ADR-067`, `SEC-061`).**
  - Opt-in WASM grammar plugins configured in `CodeBranchSpec.wasm_grammar_plugins` MUST declare zero host or WASI imports and export strictly `memory`, `gap_alloc(i32) -> i32`, and `gap_extract(i32, i32) -> i64` returning UTF-8 JSON `PluginExtractedFileGraph`.
  - Reproducible reference plugins (`starlark.wasm` for `.bzl`/`BUILD`/`WORKSPACE` and `scheme.wasm` for `.scm`/`.rkt`) are shipped under `examples/wasm-grammar-pack/` alongside readable `.wat` sources and pinned `manifest.json` SHA-256 digests.
  - Any module declaring imports or missing required exports MUST be rejected fail-closed before execution.

- **KGR-015 (WASM `sha256` Pinning, Fuel & Memory Caps — `ADR-067`, `ARC-003`).**
  - Every `WasmGrammarPluginSpec` MUST specify an absolute canonical non-symlink `module_path` (no `..`/metachars, bounded `<= 32 MiB`), a 64-hex `sha256` digest verified prior to `Module::new`, bounded `max_fuel` (`1_000..=500_000_000`), and bounded `max_memory_bytes` (`65_536..=134_217_728`) enforced via `wasmi::ResourceLimiter`.
  - Fuel exhaustion, memory-cap breach, or oversized JSON output (`> MAX_PLUGIN_STDOUT_BYTES`) MUST trap cleanly without crashing the gateway, and derived `CALLS`/`REFERENCES` edges MUST remain labeled `HEURISTIC` (`KGR-005`).

- **KGR-016 (Safe-Rust WASM Feature Gating — `ADR-067`, `ADR-002`).**
  - The `wasm-grammars` feature MUST preserve `#![forbid(unsafe_code)]` across `gap-ngc-code` using SPDX allow-listed `wasmi`; when `wasm-grammars` is not enabled, invoking a configured WASM plugin MUST return clean `GAP_UNSUPPORTED_FEATURE`.

---

## 2. `gap-ngc-lsp` Lazy Sandboxed LSP Bridge (`LSP-001`..`LSP-008`)

- **LSP-001 (Layer L4 Placement, Protocol Tag & Zero ML — `ARC-002`, `ADR-062`).**
  - `gap-ngc-lsp` MUST reside at Layer `L4` in `tools/layers.toml`, be listed under `[forbidden].no_ml`, map `BranchProtocol::Lsp` to `(Protocol::Custom, Some("lsp"))`, and execute zero ML inference (`ARC-002`).

- **LSP-002 (Lazy Per-Language Server Spawn & Idle Reaping — `INV-12`).**
  - Language server subprocesses MUST be spawned lazily on the first semantic request for a language rather than eagerly at gateway startup, and MUST be reaped automatically after a bounded idle TTL or on drop/shutdown via RAII guards (`INV-12`).

- **LSP-003 (Pinned Binary Allow-List & Non-Shell Execution — `SEC-061`, `SEC-070`).**
  - Every configured LSP server binary MUST use an absolute path, pinned 64-hex `sha256` digest (or explicit dev-only allow-list override forbidden in `prod`), fixed `argv` invocation with zero shell expansion, and a scrubbed environment (`SEC-062`, `SEC-070`).

- **LSP-004 (Workspace Root Confinement & URI Validation — `INV-09`).**
  - Every `file://` URI and document path sent to or received from an LSP server MUST canonicalize strictly inside the branch's configured `root_dir`; path escapes, symlink escapes, and non-`file:` schemes MUST be rejected fail-closed.

- **LSP-005 (Bounded JSON-RPC Framing & Deadlines — `INV-12`).**
  - LSP stdio `Content-Length` JSON-RPC frames MUST enforce strict upper byte bounds, reject malformed headers, enforce per-request deadlines, and cap concurrent in-flight requests per server process.

- **LSP-006 (Read-Only Semantic Queries & Untrusted Diagnostics — `SEC-083`).**
  - Read-only queries (`definition`, `references`, `hover`, `documentSymbol`, `workspaceSymbol`, `diagnostics`) MUST NOT mutate workspace files. Text returned by LSP servers (hover markdown, diagnostics, completion docs) MUST be treated as untrusted data and spotlighted (`SEC-083`).

- **LSP-007 (Guarded Symbolic Refactoring & Dry-Run Preview — `INV-04`, `ADR-015`).**
  - Write-capable symbolic refactoring operations (`rename`, `codeAction` workspace edits) MUST default to disabled (`allow_writes = false`), support deterministic dry-run unified-diff preview, validate every target URI inside `root_dir`, and require explicit Cedar `Mutate` authorization + `ApprovalProof` (`NGC-032`) before applying edits atomically.

- **LSP-008 (No Secret Leakage & Zero Unsafe — `INV-15`, `ARC-003`).**
  - `gap-ngc-lsp` MUST declare `#![forbid(unsafe_code)]`, forbid `unwrap/expect/panic/todo/unimplemented` in production code, and scrub environment secrets and bearer tokens so child LSP processes never inherit gateway credentials (`INV-15`).

---

## 3. `gap-ngc-docs` Universal Vectorless Docs, Obsidian, 2-Tier PDF & 2-Tier Office (`DOC-001`..`DOC-012`)

- **DOC-001 (Layer L4 Placement, Protocol Tag & Kind Matrix — `ARC-002`, `ADR-063`).**
  - `gap-ngc-docs` MUST reside at Layer `L4` in `tools/layers.toml`, be listed under `[forbidden].no_ml`, map `BranchProtocol::Docs` to `(Protocol::Custom, Some("docs"))`, and support `DocsBranchKind::{Obsidian, Docs, Pdf, Office}` under a unified vectorless hierarchical document model.

- **DOC-002 (Vectorless Hierarchical Retrieval Default — `KGR-002`).**
  - `DocsBranchSpec.retrieval_mode` MUST default to `RetrievalMode::Vectorless`, indexing documents as `Document -> Heading/Page/Sheet/Slide -> Block` trees with deterministic keyword/BM25 and link-graph traversal requiring zero embedding model or vector DB.

- **DOC-003 (Obsidian Second Brain Vault Support).**
  - When `kind = "obsidian"`, `gap-ngc-docs` MUST parse YAML frontmatter, tags, `[[wikilinks]]`, `![[embeds]]`, headings, and callouts into typed graph nodes/edges (`LINKS_TO`, `EMBEDS`, `TAGGED_WITH`), resolve wikilinks deterministically within the vault boundary, and skip Obsidian internal cache directories unless configured.

- **DOC-004 (Two-Tier Pure-Rust PDF Extraction).**
  - Tier-1 PDF extraction MUST use pure-Rust parsing (`lopdf` or equivalent SPDX-compliant crate) without spawning external shells or loading native C/C++ OCR binaries in the default build, emitting page-indexed text trees with byte/page bounds.
  - Scanned/image-only PDFs needing OCR (Tier-2) MUST return an explicit structured capability indicator (`needs_ocr` / `tier2_unavailable`) rather than fabricating text or silently shelling out.

- **DOC-005 (Two-Tier Office Document Support — `DOCX`, `XLSX`, `PPTX`).**
  - Tier-1 Office reading MUST use pure-Rust ZIP/XML/spreadsheet parsing (`zip` + `quick-xml` / `calamine` / `rust_xlsxwriter` or equivalent compliant pure-Rust crates) to extract structured `DOCX` paragraphs/tables/headings, `XLSX` sheets/cells (bounded rows/cols), and `PPTX` slide titles/text/notes.
  - Tier-2 LibreOffice headless conversion (`libreoffice_bin: Option<String>`) MUST remain strictly opt-in, disabled by default (`None`), require an absolute binary path and `libreoffice_sandbox = true` in `prod`, and run with zero network, scrubbed env, and fixed argv (`SEC-070`).

- **DOC-006 (Fail-Closed Office Write Guard — `ADR-015`).**
  - `DocsBranchSpec.allow_office_write` MUST default to `false`. Enabling Office write/export operations MUST pass explicit Cedar `Mutate` authorization and confine output paths strictly inside `root_dir` with atomic write-and-rename semantics.

- **DOC-007 (Zip-Bomb & XXE Defense — `DOC-005`, `ARC-003`).**
  - All OOXML/ZIP archive readers MUST enforce `max_file_bytes` and `max_zip_ratio` decompression ratio ceilings (rejecting bomb archives before full expansion), reject path-traversal entry names (`..`, leading `/`), and disable XML external entity (XXE) expansion unconditionally.

- **DOC-008 (`denied_globs` & `denied_tags` Privacy Redaction — `INV-09`, `INV-15`).**
  - Files matching `DocsBranchSpec.denied_globs` and Obsidian/Markdown notes carrying any tag in `DocsBranchSpec.denied_tags` MUST be excluded before indexing, linking, or search counting so denied notes remain indistinguishable from absent documents.

- **DOC-009 (Vault & Root Confinement — `INV-09`).**
  - Every filesystem read, wikilink resolution, embed resolution, and Office export MUST canonicalize inside `DocsBranchSpec.root_dir`; symlinks or `..` segments escaping `root_dir` MUST be rejected.

- **DOC-010 (Untrusted Document Content Spotlighting — `SEC-083`).**
  - All extracted document text, PDF strings, spreadsheet cell formulas/values, frontmatter values, and slide notes MUST be treated as untrusted data and spotlighted (`<gap:untrusted>`) when returned to callers (`SEC-083`).

- **DOC-011 (Incremental `BLAKE3` Re-Indexing — `ING-062`).**
  - Document nodes MUST track `BLAKE3` file content digests and tombstones for deleted/newly-denied files so re-indexing skips unchanged documents deterministically.

- **DOC-012 (Zero Unsafe & Strict License Compliance — `ADR-002`, `ARC-003`).**
  - `gap-ngc-docs` MUST enforce `#![forbid(unsafe_code)]`, forbid `unwrap/expect/panic/todo/unimplemented` in production code, and depend solely on SPDX allow-listed crates recorded in `docs/evidence/crate-versions.md`.

- **DOC-013 (Live LibreOffice UNO Bridge Transport Confinement — `ADR-065`, `SEC-075`).**
  - Optional `DocsBranchSpec.uno_bridge` (`LibreOfficeUnoConfigSpec`) MUST accept strictly `unix:///abs/path.sock` or loopback HTTP (`127.0.0.1`, `[::1]`, `localhost`) with explicit `allow_loopback_http = true`, rejecting non-loopback hosts, embedded userinfo, or redirects.
  - Loopback HTTP transport MUST route exclusively through `gap_net::HttpClient`; Unix socket transport MUST be cleanly `#[cfg(unix)]`-gated with `GAP_UNSUPPORTED_FEATURE` on non-Unix platforms.

- **DOC-014 (UNO Bridge Token Auth, Bounds & Spotlighting — `ADR-065`, `INV-15`, `SEC-083`).**
  - Requests to the live UNO bridge MUST send `X-GAP-UNO-Token` resolved from `SecretRef` (verified server-side in constant time via `hmac.compare_digest`), enforce bounded timeouts and `4 MiB` response/request caps, scrub error text via `Arc<Redactor>`, and spotlight returned live document text (`<gap:untrusted>`).

- **DOC-015 (Fail-Closed Live UNO Mutations — `ADR-065`, `INV-04`, `ADR-015`).**
  - `office_live_status` and `office_live_read` MUST remain read-only queries; `office_live_apply` MUST execute strictly via `Connector::mutate`, fail closed unless `allow_office_write && uno_bridge.allow_live_write`, enforce `idempotency_key` replay caching, support `dryRun` previews, and require Ed25519 `ApprovalProof` (`gap-approval-v2` + replay guard) when configured.

- **DOC-016 (Reproducible `.oxt` Extension Packaging — `ADR-065`).**
  - `extensions/gap-libreoffice-uno/` MUST provide Writer, Calc, and Impress UNO handlers (`description.xml`, `META-INF/manifest.xml`, `Addons.xcu`, `python/gap_uno_bridge.py`) and a deterministic `.oxt` archive builder emitting fixed-mtime ZIP output and a SHA-256 digest.
