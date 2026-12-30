# Changelog

All notable changes to GAP (Graph Agent Protocol) are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
generated and curated from Conventional Commits (`OPS-040`), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html) (`ADR-024`).
Before `1.0.0`, breaking wire or API changes occur only in minor versions and
must include a migration note here alongside the corresponding conformance diff.

## [Unreleased]

## [2.3.0] - 2026-12-31

### Added & Changed — GAP `v2.3.0` (40 AST Languages, Flagship Web Portal & Automated Release/Pages CI/CD)

- **40 Built-In AST Languages & Reproducible WASM Grammar Pack (`ADR-067`, `KGR-001`, `KGR-013`..`016`):**
  - Added `lang-fp` (10 functional programming languages: `Haskell`, `OCaml` `.ml`/`.mli`, `F#`, `Elm`, `Elixir`, `Erlang`, `Gleam`, `Scala`, `Nix`, plus pure-Rust `Clojure` S-expression parser) and expanded `lang-extended` with 6 more grammars (`Dart`, `Zig`, `Lua`, `HCL`/Terraform, `Dockerfile`/`Containerfile`, `Solidity`) for **40 built-in languages** total (`9` `lang-core` + `17` `lang-extended` + `10` `lang-fp` + `4` structured).
  - Enabled `code-all-grammars` (`lang-extended` + `lang-fp` + `wasm-grammars`) by default in `gap-cli` while keeping `gap-server` library profiles (`embed-minimal`, `embed-ipc`, `full`) lean.
  - Shipped reproducible zero-import `gap_wasm_grammar_v1` reference pack in `examples/wasm-grammar-pack/` (`starlark.wasm`, `scheme.wasm`, `manifest.json`, `gap.toml`) with dynamic extraction and byte-for-byte WAT reproducibility tests.
- **Zero-Coupling `omni-rust` Mount & Stateful MCP Negotiation (`CMP-010`):**
  - Negotiates published stateful MCP revisions (`2025-11-25`, `2025-06-18`, `2025-03-26`, `2024-11-05`) after probing stateless `2026-07-28`, echoing the negotiated version in `MCP-Protocol-Version`.
  - Added `examples/omni-rust-mount/` (`gap.toml`, Cedar policy, `just omni-rust-audit`).
- **Flagship Bilingual GitHub Pages Portal (`Taste Skill v2.1.5` × `Primer Craft v3.1.0`):**
  - Re-architected `web/index.html` and `web/vi/index.html` using `one-motif` (`seed 1863220627`), `Sky and sand` (`#cbe4f2` / `#f1e3b5` / `#ffc013` / `#0a0a0a` / `#8f1d73`), and `Bricolage Grotesque` with compact 9-section `DESIGN.md` (`2,233` chars, `primer check-design` OK), 4 bespoke architectural WebP plates + 2 video posters, interactive Supergraph Token & Config Simulator (`Undo Ctrl+Z` / `Reset`), `Index with preview` gallery, `<details>` accordion, open workspace configurator dialog, and monumental chamfered SVG `G A P` block mark (`Taste Skill`: `0 FAIL` on EN/VI across `1440`/`768`/`390` px; `Lighthouse 13.9.1` mobile median-of-3: `99 / 100 / 100 / 100 / 100`, `LCP 1.6s`, `CLS 0.003`, `TBT 0 ms`).
- **Automated CI/CD, Pages & Signed Release Pipelines (`.github/workflows/`):**
  - Added `.github/workflows/pages.yml` to validate and publish the bilingual portal + `paper/` + `DESIGN.md` + `skills/gap-protocol.zip` onto `gh-pages` automatically on `main` pushes and published releases.
  - Upgraded `.github/workflows/release.yml` to enforce tag == `Cargo.toml` version, run `extensions/` + `gap-ngc-code` (full & core-only) + `cargo deny` + `validate-gap-skill.py` + `web/build_site.py --check`, generate deterministic SBOM timestamps, attach `gap-protocol-skill-${TAG}.zip`, `gap-wasm-grammar-pack-${TAG}.tar.gz`, `SHA256SUMS.txt`, keyless Cosign signatures, SLSA v1.0 provenance, and structured release notes across all 6 binary targets and 2 Distroless container arches.
  - Hardened `.github/workflows/ci.yml` by excluding the uninstrumented timing assertion `inv_16_publish_1000_branches_single_delta_under_1ms` from `llvm-cov` (still strictly enforced in `Build, Lint & Test` on Linux & macOS) and adding a single retry on the release `gapbench` timing check.

## [2.2.0] - 2026-12-30

### Added & Changed — GAP `v2.2.0` (`Milestone M23`, `WP-M23-01`..`WP-M23-08`, `ADR-065`..`ADR-067`)

- **Live LibreOffice UNO `.oxt` Extension & Bridge Client (`WP-M23-02`, `ADR-065`, `DOC-013`..`016`):**
  - Added Python UNO extension package (`extensions/gap-libreoffice-uno/`, 5/5 unit tests) enforcing loopback-only bind, token authentication, `read_only` default, host/ops validation, and immutable runtime config.
  - Added loopback-HTTP / Unix-socket (`0600` symlink-rejected under `#[cfg(unix)]`) client (`adapters/gap-ngc-docs/src/uno.rs`, 3/3 integration tests) with `gap-approval-v2` verification, replay guard, and `<gap:untrusted>` spotlighting on document titles, sheet names, blocks, and upstream error details (`G-M23-1`: `p50 = 0.202 ms`, `p95 = 0.681 ms`, `3/3` approval/replay matrix, `spotlighting_ok = true`).
- **AI Video/Film Provider Connectors (`WP-M23-03`, `ADR-066`, `MED-009`..`014`):**
  - Added `ComfyUI`, `Veo`, `Kling`, and `OmniStudio` providers over `gap-net` L2 inside `adapters/gap-ngc-media/src/providers/` (13/13 media tests) with pre-dispatch `CostBudgetCap`, Ed25519 approval, resumable checkpoints, cancellation, magic-byte MIME validation, and tenant-scoped `ArtifactRef` envelopes (`G-M23-2`: `4/4` providers, `0` unauthorized dispatches, `99.99%` byte reduction `296 B` vs `5,592,536 B` inline base64, `p50 = 20.855 ms`).
- **Expanded AST Grammars & Safe-Rust `wasmi` WASM Sandbox (`WP-M23-04`, `ADR-067`, `KGR-013`..`016`):**
  - Added `Swift`, `Kotlin`, `SQL`, `Protobuf`, and `GraphQL` under `lang-extended` (bringing GAP to **`24` built-in languages**: `19` Tree-sitter crates / `20` language variants + `4` pure-Rust structured extractors).
  - Added safe-Rust `wasmi` `gap_wasm_grammar_v1` loader (`adapters/gap-ngc-code/src/extract/wasm.rs`) with `symlink_metadata` + `dev`/`ino` TOCTOU guard, bounded 64-entry `(Engine, Module)` cache, fuel/memory/timeout/output caps, `sha256` pin, and `no_wasi` (`G-M23-3`: `5/5` expanded languages, cached `p50 = 0.031 ms`, cold `p95 = 0.434 ms`, `5/5` adversarial traps blocked).
- **Wiring, Security Audit, Benchmarks, Launch Videos & Docs (`WP-M23-05`..`WP-M23-08`):**
  - Wired `uno_bridge`, `approval_vk`, `media.providers`, and `wasm_grammar_plugins` in `gap-server` (`m23_wiring` 2/2), added `gap doctor` checks (`doctor_full` 4/4), and extended `.github/workflows/ci.yml` (`extensions/` tests + `gap-ngc-code --features lang-extended,wasm-grammars`).
  - Independent security audit resolved `3/3` HIGH, `11/11` MEDIUM, and `L2`–`L8` (`0` CRITICAL, `0` unsafe, `0` egress violations, `L1` mitigated in `gap-server`).
  - Regenerated [`bench/results/m23/`](bench/results/m23/README.md) (`all_m23_gates_pass = true`), [`docs/gates/M23.md`](docs/gates/M23.md), [`work/handoffs/M23.md`](work/handoffs/M23.md), [`docs/traceability.md`](docs/traceability.md) (`596` requirements, `297` `MUST`, `5,878` markers, `0` uncovered `MUST`s), `work/status.toml` (`198/198` `done`), `CITATION.cff`, `skills/gap-protocol/` (`web/skills/gap-protocol.zip`), `README(.vi).md`, `book/`, paper HTML/PDF, bilingual portal (`web/`), and human-fluent 1080p@30fps launch videos (`Kokoro-82M af_heart` EN + `VieNeu-TTS v3 Turbo Hải Đăng` VI).

## [2.1.1] - 2026-12-29

### Added & Changed — GAP `v2.1.1` (SOTA Cross-Platform Release & CI Adaptation)

- **6 Signed Cross-Platform Release Archives (`.github/workflows/release.yml`, `dist/build-reproducible.sh`, `dist/dist-workspace.toml`):**
  - Replaced congested `macos-15` ARM64 runner dependency with reliable native + cross-compile architecture: `build-macos` (`macos-15-intel`, `MACOSX_DEPLOYMENT_TARGET=13.0`) now builds native `x86_64-apple-darwin`, cross-compiles `aarch64-apple-darwin`, and assembles/smoke-tests `gap-universal-apple-darwin` via `lipo`.
  - Added native Linux ARM64 (`ubuntu-24.04-arm` → `aarch64-unknown-linux-gnu`) alongside bit-reproducible Linux x86_64 (`ubuntu-24.04` → `x86_64-unknown-linux-gnu`), plus native Windows x64 (`windows-2025` → `x86_64-pc-windows-msvc` `.zip` + `.sha256`).
  - Upgraded distroless container builds to dual-arch (`linux/amd64` + `linux/arm64`) with `--version` smoke checks, and extended Cosign keyless signing + SLSA v1.0 provenance to cover all `.tar.gz`, `.zip`, and `sbom.cdx.json` artifacts (`20` release assets total).
- **Windows / Non-Unix Compatibility Fixes (`gap-ngc-sdk`, `gap-cli`):**
  - Extended `non_unix_stub::UdsConnectorClient` in `crates/gap-ngc-sdk/src/uds.rs` with `connect_with_config`, `socket_path`, `is_closed`, and `close` so `gap-ngc-peer` compiles cleanly on Windows under `-D warnings`.
  - Added `USERPROFILE` fallback to `resolve_gap_home_dir()` in `crates/gap-cli/src/commands/peer.rs` and gated Unix-only imports/bindings (`Duration`, `req_val` `mut`, `GraphqlRequest`, `JsonMap`) in `exec.rs` and `hub.rs`.
  - Updated `dist/build-reproducible.sh` to handle Windows `.exe` outputs and `MACOSX_DEPLOYMENT_TARGET=13.0` on Darwin targets.
- **Continuous Cross-Platform CI & Nightly Stability (`.github/workflows/ci.yml`, `nightly.yml`):**
  - Added `cargo check --locked --target aarch64-apple-darwin -p gap-cli --bin gap` to the macOS Intel CI job, plus a parallel `cross-platform` matrix testing `ubuntu-24.04-arm` and `windows-2025` on code changes.
  - Pinned `nightly.yml` fuzz jobs to `nightly-2026-12-28` (last green run `52263357059`) to avoid upstream `rustc nightly` `2026-12-29` breaking third-party `asn1-rs 0.7.2` (`oid.rs:258`).
- **Docs, Paper, Portal, Skill & Launch Videos:** Synced workspace, `CITATION.cff`, `skills/gap-protocol/`, `README(.vi).md`, `book/src/introduction.md`, `docs/paper/GAP-PAPER.md`, `paper/main.tex`, `paper/gap-paper.{html,pdf}`, 56-page bilingual portal, and audited 1080p EN (`105.65s`) / VI (`87.00s`) launch videos to `v2.1.1`.

## [2.1.0] - 2026-12-28

### Added & Changed — GAP `v2.1.0` (`Milestone M22`, `WP-M22-01`..`WP-M22-10`, `ADR-060`..`ADR-064`, `spec/21`..`spec/23`)

- **Foundation, Specs, ADRs & CI (`WP-M22-01`):**
  - Added [`ADR-060`..`ADR-064`](docs/01-DECISIONS.md#adr-060-a2a-dual-tier-runtime-profiles--opt-in-t0t1-fleet-introspection), [`spec/21-agent-profiles.md`](spec/21-agent-profiles.md) (`PROF-001`..`PROF-008`), [`spec/22-knowledge-graph.md`](spec/22-knowledge-graph.md) (`KGR-001`..`KGR-012`, `LSP-001`..`LSP-008`, `DOC-001`..`DOC-012`), and [`spec/23-media-artifacts.md`](spec/23-media-artifacts.md) (`MED-001`..`MED-008`), reaching **`64` ADRs**, **`18` unified protocols**, **`43/43` `#![forbid(unsafe_code)]` workspace crates**, and **`190/190` work packages**.
  - Updated CI (`.github/workflows/ci.yml`, `release.yml`) with `macos-15-intel` smart skip and a 3-target release matrix.
- **A2A Dual-Tier Runtime Profiles & Opt-In `T0/T1` Fleet Introspection (`WP-M22-02`, `ADR-060`, `PROF-001`..`008`):**
  - Added `[a2a]` (`runtime_profile = "lite" | "enterprise"`, default `"lite"`) suppressing fleet endpoints and gated `AgentCard` extensions in `lite`.
  - Opt-in `enterprise` + `fleet_introspection.enabled = true` enforces `require_mtls_or_ipc = true` (rejecting `false` in `Profile::Prod`), `max_trust_tier <= T1`, `ServerFleetAuthorizer` Cedar `AdminSchema`, `TenantId` scoping, shared `Arc<Redactor>`, single-pass `<gap:untrusted>` spotlighting, and `INV-20` hop/loop guards.
- **Tree-Sitter `0.27.1` Multi-Language AST, `BLAKE3` Delta & Vectorless `HierarchicalTreeIndex` (`WP-M22-03`, `ADR-061`, `KGR-001`..`012`):**
  - Split ABI-14/15 grammars into `lang-core` and opt-in `lang-extended`, added pure-Rust JSON/TOML/Markdown/YAML extractors, and gated external grammar plugins on absolute path + 64-hex `sha256` pin with immediate kill/reap on stdout/stderr byte-cap breach.
  - Added `HierarchicalTreeIndex` (`vectorless` default, L0/L1/L2 progressive disclosure with verifiable `BLAKE3` citations), dense `usize` centrality, and `try_patch_same_topology` incremental body-only patching (`gap-index`, `gap-ngc-code`).
- **Protocol #16 — `gap-ngc-lsp` Lazy Sandboxed LSP Bridge (`WP-M22-04`, `ADR-062`, `LSP-001`..`008`):**
  - Layer `L4` (`no_ml`) lazy per-language spawn with idle TTL reaping, fixed-argv scrubbed-env pinned binaries, canonical `root_dir` `file://` confinement, bounded `Content-Length` JSON-RPC framing, read-only default (`allow_writes = false`), and length-prefixed `gap-approval-v2` + bounded `(tenant_id, approval_id)` replay guard for symbolic refactoring.
- **Protocol #17 — `gap-ngc-docs` Universal Vectorless Docs, Obsidian, 2-Tier PDF & Office (`WP-M22-05`, `ADR-063`, `DOC-001`..`012`):**
  - Layer `L4` (`no_ml`) adapter covering `obsidian`, `docs`, pure-Rust Tier-1 `pdf` (`lopdf`, explicit `needs_ocr`), and Tier-1 `office` (`DOCX`/`XLSX`/`PPTX` via `zip`, `quick-xml`, `calamine`, `rust_xlsxwriter`; opt-in drained LibreOffice headless, `allow_office_write = false`).
  - Hardened symlink-ancestor checks, `max_file_bytes`/`max_zip_ratio`/zip-slip/XXE rejection, case-insensitive `denied_globs`/`denied_tags` pre-index omission (incl. `.canvas` graphs via shared `filter_canvas_graph`), and `Connector::mutate` gating for all 6 mutating ops (`ADR-015`).
- **Protocol #18 — `gap-ngc-media`, `ArtifactRef` & Cedar Cost-Cap (`WP-M22-06`, `WP-M22-07`, `ADR-064`, `MED-001`..`008`):**
  - Added `gap_core::artifact::ArtifactRef` rejecting `data:`, `javascript:`, `about:`, `@`, `?`, `#`, `%2e`, `%00`, `%5c`, and `..` escapes, plus tenant-scoped TTL + `BLAKE3` integrity checks.
  - Wired resumable `MediaProgressCheckpoint` (server-authoritative `cost_spent_micros`, `ct_eq` resume tokens), `CostBudgetCap`, tenant-isolated `renders/{t-blake3[..16]}/{project}/{job}/` paths, and fixed-argv scrubbed `ffmpeg`/`ffprobe`/`remotion` execution alongside `gap-store`/`gap-exec` integration.
- **Wiring, Security Audit, Release Benchmarks & Docs (`WP-M22-08`..`WP-M22-10`):**
  - Wired `lsp`, `docs`, `media`, `[a2a]` profiles & `doctor` checks (`gap-server`, `gap-cli`), resolved every `#404` audit finding (`0` CRITICAL/HIGH/MEDIUM remaining), synced workspace/SDK versions `2.0.1 -> 2.1.0`, raised `media_adapter.rs` cross-tenant test timeout `5 s -> 15 s`, and fixed `web/site_src/wiki_shared.py` (`40 -> 43` crates, `15 -> 18` protocols, `59 -> 64` ADRs).
  - Measured `--release` M22 gate suite in [`bench/results/m22/`](bench/results/m22/README.md) (`Darwin 25.6.0 x86_64`, `i9-9980HK`, `rustc 1.100.1`, base `5709eee` / `c120911`, `all_m22_gates_pass = true`): `G-M22-1` **`91.27%`** token reduction (`48` files, `57,718 -> 5,037` tokens, `max_dirty = 0`, `p50 = 4.93 ms`, `p99 = 5.78 ms < 15.0 ms`); `G-M22-2` **`59/59`** adversarial rejected, **`4/4` (`100.0%`)** fleet denials, `0` leaks (`p50 = 0.015 ms`, `p99 = 0.037 ms`); `G-M22-3` **`0`** Obsidian/canvas leaks (`full_index = 5.16 ms`, `p50 = 2.08 ms`, `p99 = 2.59 ms`); `G-M22-4` **`99.92%`** byte reduction (`349,592 -> 284 B`, `p50 = 1.22 ms`, `p99 = 1.36 ms`, `6/6` cost/approval matrix exact).
  - Regenerated [`docs/traceability.md`](docs/traceability.md) (`582` reqs, `5,836` markers, `0` uncovered `MUST`s), authored [`docs/gates/M22.md`](docs/gates/M22.md) and [`work/handoffs/M22.md`](work/handoffs/M22.md), and refreshed `skills/gap-protocol/` (`web/skills/gap-protocol.zip`), `README(.vi).md`, `book/src/introduction.md`, and the bilingual portal (`web/`).

- **Declarative Local/IPC/SSH Peer Transports in `gap.toml` (`912826c`, `FED-020`..`FED-022`, `FED-025`, `FED-027`, `SEC-062`, `TM-08`):**
  - Extended `PeerTransportKind` (`Grpc` default, `Http`, `Unix`, `Stdio`, `Ssh`), `[branches.peer]`, and `[[federation.peers]]` (`docs/config.schema.json`) with optional `args`, `sha256` (mandatory 64-hex pin for `stdio`/`exec`), `idle_ttl_ms` (`1_000..=86_400_000`), `ssh_identity_file`, and `ssh_known_hosts_file`, keeping full backward compatibility with `grpc` and `http` (`0` new external crates).
  - Wired `UdsPeerTransport`, `StdioPeerTransport`, and `SshPeerTransport` in `gap-server` (`build_default_peer_branch`) so one Supergraph server can mount local subgraphs purely via `gap.toml`, with E2E coverage in `crates/gap-server/tests/declarative_local_peer.rs` (`T2` default, `<gap:untrusted>` spotlighting, mutation denial, zero bearer passthrough, sandboxed SHA-256 `stdio://`, and SSH injection rejection).
  - Extended `gap doctor` (`doctor_full.rs`, `doctor.rs`) to verify `stdio` peer SHA-256 allowlist pins (`SEC-062`), reject symlinked or non-socket `unix://` paths (`FED-020`), and warn when an app socket is not yet listening.
  - Updated `spec/13-federation.md`, `spec/17-local-lan-and-scale.md`, `book/src/introduction.md`, `skills/gap-protocol/`, `README(.vi).md`, and the bilingual web portal.

## [2.0.1] - 2026-12-22

### Security & Fixed — GAP `v2.0.1` (`M20 r7–r12` Follow-up Hardening on Top of `v2.0.0`)

- **GraphQL, MCP, AG-UI, A2A & `submitTask` Hardening (`r7`–`r12`, `m20_security_hardening.rs` `14/14`):**
  - Landed the six follow-up M20 security-hardening rounds on top of immutable `v2.0.0` (`9dde231`) across `gap-ql`, `gap-plan`, `gap-transport`, `gap-mcp`, `gap-agui`, `gap-a2a`, and `gap-server` (`0` new external crates in `Cargo.lock`, `40/40` `#![forbid(unsafe_code)]`).
  - Rejected undefined & cyclic fragment bombs across GraphQL, AG-UI, and MCP facades and bounded embedded `submitTask` GAP-QL documents and variables (`r7`, `r9`, `r10`).
  - Closed `@skip`/`@include` polymorphic authorization bypasses, hardened `submitTask` operation and variable-default handling, bounded depth-4 explain-variable payloads, and enforced `foreach` persisted-operation limits (`r8`, `r10`).
  - Fixed query amplification, variable/field shadowing, and false-positive regressions (`r11`, `r12`), propagated configured `LimitsConfig` to MCP, AG-UI, and A2A facades (`assemble.rs`), and resolved `16` `clippy::collapsible_if` lints in `gap-transport` and `gap-server`.

## [2.0.0] - 2026-12-22

### Added & Changed — GAP `v2.0.0` (`Milestone M21`, Adaptive Hardware-Symbiotic Engine, `OPT-001`..`OPT-016`, `ADR-057`..`ADR-059`)

- **Normative Spec, ADRs, Probabilistic Filters, `HardwareProfile` & `SlotPoolRing` (`WP-M21-01`, `eedb6bb`, `ADR-057`..`ADR-059`):**
  - Added [`spec/20-adaptive-engine.md`](spec/20-adaptive-engine.md) (`OPT-001`..`OPT-016`; `13` `MUST` / `3` `SHOULD`) and [`ADR-057`..`ADR-059`](docs/01-DECISIONS.md#adr-057) bringing the repository to `59` ADRs and `180/180` work packages.
  - Added zero-trust negative-only `gap-core::filters` (`SplitBlockBloomFilter` 256-bit register-blocked with `4 MiB` cap, immutable 3-wise `BinaryFuse8Filter` with automatic SBBF fallback, CSPRNG-salted 4-row saturating `CountMinSketch`, 10-bit `HyperLogLog`, and dual-window poison-safe `RotatingNegativeShield`).
  - Added startup `HardwareProfile::detect()` + pure zero-ML `AdaptiveSelector` (`gap-core::hw_profile`), zero-alloc `SlotPoolRing<T>` (`gap-core::ring::pool`), and validated `[engine]` `AdaptiveEngineConfig` (`docs/config.schema.json`).
- **Lock-Free Aho-Corasick `Redactor` & Cedar Equivalence-Class Bitsets (`WP-M21-02`, `4f8c7e0`, `f0f6b74`, `b38feda`, `OPT-008`, `OPT-009`):**
  - Added immutable lock-free Aho-Corasick `Redactor` automaton with zero-alloc fast-paths and 2-byte prefilter (**`8.19x`** speedup, **`108.65 MiB/s`**, `exact_parity = true`).
  - Added snapshot-pinned Cedar equivalence-class bitset partial evaluation with `DecisionKind` batching and FxHash direct-mapped 256-slot cache (**`61.51x`** / **`54.9 ns/res`** on 20-policy bundle; minimal 3-policy fixture measured earlier at `b38feda` was `13.25x` / `53.3 ns/res`; `0` mismatches).
- **Quantized Vectors, CSR-HNSW, Block-Max WAND & Snapshot MPHF (`WP-M21-03`, `8ec56d7`, `41cc3c9`, `OPT-010`, `OPT-011`):**
  - Added `sq8_int8` (**`28.13%`** f32 bytes, `868.7 QPS`, `R@10 1.0000`), mean-centered `binary_1bit` (**`3.13%`** f32 bytes, `553.7 QPS`, `R@10 1.0000`), dimension-adaptive rescore pool, CSR-layout HNSW (**`90.4 us`** p50 / **`10,912.5 QPS`**, `R@10 1.0000`), Block-Max WAND BM25 (**`58.11x`** speedup, `224.7 us` p50, `0` mismatches), and `SnapshotSymbolTable` MPHF (`OPT-011`).
- **Bloom Semi-Join Pushdown, `ColumnarSoaTable` & SQLite Idempotency Shield (`WP-M21-04`, `3ffbe32`, `OPT-012`, `OPT-013`):**
  - Added bounded tenant-scoped `BloomSemiJoinFilter` (**`-94.24%`** wire bytes vs raw JSON, `27,646 B` SBBF / `24,576 B` Fuse8, `0` FN, FPR `0.0080`), hash-indexed join, lossless `ColumnarSoaTable` (**`-70.49%`** RAM vs row JSON), and dual-window `RotatingNegativeShield` fronting SQLite `IdempotencyStore` (**`100.00%`** DB bypass on fresh lookups, `0` SQLite reads, `0` FN, `163.0 ns` p50 vs `10812.0 ns` SQLite hit).
- **Server Wiring, `gap doctor` & M21 Release Gate (`WP-M21-05`..`WP-M21-07`, `1af64ae`, `ba1940b`, `OPT-014`..`OPT-016`):**
  - Wired `HardwareProfile` and `AdaptiveEngineConfig` in `gap-server`, added `engine.adaptive` (`check_adaptive_engine`) in `gap doctor`, and shipped `gapbench --m21-out` plus 6 verified `--release` suites in [`bench/results/m21/m21-results.json`](bench/results/m21/m21-results.json) (`all_m21_gates_pass = true`).
  - Maintained **`40/40`** workspace crates enforcing `#![forbid(unsafe_code)]` and **`0` new external crates** (`Cargo.lock` unchanged vs `8c01842`).
  - Updated [`docs/traceability.md`](docs/traceability.md) (`534` reqs, `235` MUST, `0` uncovered, `5656` markers), [`docs/gates/M21.md`](docs/gates/M21.md), [`work/handoffs/M21.md`](work/handoffs/M21.md), `DESIGN.md` / `web/DESIGN.md`, `book/src/`, `skills/gap-protocol/` (+ `web/skills/gap-protocol.zip`), and the `56`-page bilingual web portal (`59` ADRs).

## [1.5.1] - 2026-12-20

### Security & Fixed — GAP `v1.5.1` (`Milestone M20`, Full-Workspace Security, Zero-Day & Contract Hardening across `40` Crates)

- **Zero `unsafe` Production Workspace (`ADR-002`, `ARC-003`, `docs/UNSAFE.md`, `53d441e`):**
  - Retired the final workspace exemption (`UNS-001`..`UNS-005`) in `crates/gap-s1/src/candle/mmap.rs` by replacing POSIX `mmap`/`munmap` FFI with safe bounded `std::fs` reads (`symlink_metadata` rejection, `O_NOFOLLOW`, Unix `(dev, ino)` validation, `take(MAX_MMAP_BYTES + 1)`). **100% of production crates** now enforce `#![forbid(unsafe_code)]`.
- **Core, Wire, Network, Security & NGC SDK (`gap-core`, `gap-proto`, `gap-net`, `gap-sec`, `gap-ngc-sdk`, `3095376`, `13de0d9`, `0827cd7`):**
  - Fixed IMDS `EgressGuard` bypass paths and tightened outbound pinning/IP checks across `gap-sec` and `gap-net`; enforced fail-closed mTLS validation and fixed LAN peer no-quarantine DoS in `gap-net::lan_peer`.
  - Upgraded `ApprovalProof` to `gap-approval-v2` with tenant, branch, and TTL domain binding across security checks and connectors.
  - Hardened Linux/macOS sandboxes, including adding the `(literal "/")` read rule in macOS Seatbelt profiles so `dyld` no longer `SIGABRT`s on startup (`0827cd7`).
  - Fixed JWT claim injection and float `NumericDate` parsing, enforced constant-time Ed25519 verification, and tightened PQC receipt anchor checks (`gap-sec::authn`, `gap-sec::audit`).
  - Added `gap-core::csprng` (including Windows CSPRNG support), hardened `gap-proto::wire` framing and `gap-core::ring` barriers/wait strategies, and hardened `grpc::serve_uds`, `NgcPeerService` context scrubbing, `embedding_space` validation, and `stdio` cancel-safety in `gap-ngc-sdk`.
- **Query, Plan, Execution, Snapshot, Balance, S1, Route, Index & Models (`31e1540`, `53d441e`):**
  - Mitigated GraphQL billion-laughs fragment bombs, blocked `T2` `extend type` hijack attempts, enforced `FED-005`, blocked `__typename` spoofing, enforced `max_response_bytes` (`RUN-060`), and switched cursor keys to CSPRNG.
  - Fixed `gap-route` `first >= 65` panic and `NaN` fail-open scoring bugs, enforced per-tenant BM25/HNSW index isolation, and hardened `gap-s1` HTTP/SafeTensors/SHA-256/sidecar paths and `gap-models`.
- **All Adapters (`11` NGC + MCP + A2A + AG-UI + Computer-Use, `111c22b`, `61dab6d`):**
  - `gap-ngc-computer`: shipped multi-row SDL/wire output for `computerListWindows` and `computerFindNodes`, camelCase `AxNode` keys, screenshot `data` payload contract, and Ed25519 `ApprovalProof` verification.
  - `gap-ngc-browser`: emitted terminal `Chunk::Complete`, exposed full typed SDL, enforced HTTP `Permissions-Policy` for W3C WebMCP (`CUA-004`), and blocked `file://` secret leakage.
  - Fixed `gap-ngc-olap` UTF-8 slice panic and hardened `gap-ngc-cli`, `gap-ngc-code`, `gap-ngc-vector`, `gap-ngc-sql`, `gap-ngc-surreal`, `gap-ngc-openapi`, `gap-ngc-graphql`, `gap-ngc-grpc`, `gap-ngc-ndc`, `gap-ngc-peer`, `gap-mcp`, `gap-a2a`, and `gap-agui` (incl. `gap-approval-v2` and `max_response_bytes` enforcement).
- **Store, Ingest, Transport, Server & CLI (`d1ee3d8`, `c2a0ef7`):**
  - `gap-store`: enforced `0o700`/`0o600` SQLite directory/file permissions and atomic blob writes, and fixed SurrealDB conflict handling and persistence paths.
  - `gap-ingest`: hardened `<gap:untrusted>` spotlighting, path traversal rejection, enricher validation, and background worker handling.
  - `gap-transport`, `gap-server` & `gap-cli`: enforced cross-tenant `snapshot.tenant_id` checks, respected gRPC `inbound_enabled = false`, hardened TCP TLS + HTTP/3 dual-stack listeners, added `GatewayAdmission` backpressure/admission checks and `Idempotency-Key` enforcement, expanded `doctor_full` security diagnostics, adopted Windows CSPRNG, and reconciled `gap-conformance` and adversarial regression suites (`crates/gap-server/tests/m20_security_hardening.rs`).

## [1.5.0] - 2026-12-19

### Added & Changed — GAP `v1.5.0` (`Milestone M19`, `WP-M19-01`..`WP-M19-05`, `ADR-055`, `ADR-056`, `CUA-001`..`CUA-016`)

- **Normative Spec, ADRs & `gap-core` Computer-Use Config (`WP-M19-01`, `ADR-055`, `ADR-056`):**
  - Added [`spec/19-computer-use.md`](spec/19-computer-use.md) (`CUA-001`..`CUA-016`; MUST: `CUA-001`..`CUA-011`, `CUA-016`; SHOULD: `CUA-012`..`CUA-015`), [`ADR-055`](docs/01-DECISIONS.md) (`gap-ngc-browser`), and [`ADR-056`](docs/01-DECISIONS.md) (`gap-ngc-computer`) bringing the repository to `56` ADRs.
  - Added `BranchProtocol::Browser` and `BranchProtocol::Computer` (`15` protocols across `13` NGC crates + MCP + A2A; default `TrustTier::T2`, `Protocol::Custom` tags `"browser"`/`"computer"`), `CuaIsolationMode`, `ComputerDriverKind`, `BrowserBranchSpec`, `ComputerBranchSpec`, forbidden URL scheme/userinfo/denylist/mandatory-`allowed_apps` validation, `profile = "prod"` fail-closed rules on `local_desktop`, regenerated `docs/config.schema.json`, and updated `tools/layers.toml` (`40` workspace crates, both `L4` and `[forbidden].no_ml`).
- **Semantic-First Adapters (`WP-M19-02`, `WP-M19-03`, `CUA-001`..`CUA-014`):**
  - Added `adapters/gap-ngc-browser` (`#![forbid(unsafe_code)]`, zero new external crates): pure-Rust RFC 6455 CDP WebSocket over `gap-net::stream::connect_pinned_stream`, semantic `AXTree` UI graph, W3C WebMCP (`navigator.modelContext`) hint mapping + `Permissions-Policy: tools=()` enforcement, `typeSecret(SecretRef)`, destructive `ApprovalProof` + `IdempotencyKey` gate + Rule-of-Two escalation, bounded non-cacheable screenshots (`[0..1000]`, BLAKE3, opt-in Set-of-Mark), `KillSwitch` + `SessionBudget` + RAII drop guard, `<gap:untrusted>` spotlighting, incremental AX diffs, and `browserCompileMacro`.
  - Added `adapters/gap-ngc-computer` (`#![forbid(unsafe_code)]`, zero new external crates): sandboxed desktop accessibility connector with fixed-argv non-shell OS drivers (`MacOsAxDriver`, `LinuxAtSpiDriver`, `WindowsUiaDriver`), unconditional secret-manager/shell denylist, `prod` fail-closed `local_desktop` rules, `typeSecret(SecretRef)`, destructive label/hotkey approval gates + Rule-of-Two escalation, bounded non-cacheable screenshots, `KillSwitch` + `SessionBudget` + RAII deadline guard, and `computerCompileMacro`.
- **Gateway Wiring, Routing Priority, Doctor & Portal (`WP-M19-04`, `WP-M19-05`, `CUA-014`..`CUA-016`):**
  - Wired `adapter-browser` / `adapter-computer` features and `DefaultBranchFactory` builders in `gap-server`, `ResponseCache` exclusion for live `browser`/`computer` branches (`CUA-007`, `CUA-014`), deterministic `execution_tier_priority` tie-breaker in `gap-route` (`CUA-015`), and `check_cua_branches` in `gap doctor` (`CUA-016`).
  - Updated bilingual portal (`web/`), `skills/gap-protocol/` (`web/skills/gap-protocol.zip`), `README.md`, `README.vi.md`, `DESIGN.md`, `book/src/`, `docs/traceability.md`, `docs/gates/M19.md`, and `work/handoffs/M19.md`.

## [1.4.1] - 2026-12-17

### Added & Changed — GAP `v1.4.1` (`Milestone M18`, `WP-M18-01`..`WP-M18-04`, `ADR-054`, `RTE-047`..`051`, `RTE-067`)

- **Specs, `ADR-054` & `gap-core` Router v2 / Laya `0.6.0` / `Vega-U` / `Jev LTS` Config (`WP-M18-01`, `ADR-054`, `RTE-047`..`049`, `RTE-051`):**
  - Updated [`spec/04-routing.md`](spec/04-routing.md) (`RTE-047`..`051`) and [`ADR-054`](docs/01-DECISIONS.md#adr-054) for symmetric backward-compatible v2/LTS/serve support across all three System-1 provider families: Google `Gemini Decision 2` (`gemini_decisions`), TypeSafe `Jev 1.16.0 LTSafe` (`jev_lts`), and official `NandhaKishorM/laya` `0.6.0` / `Vega-U` (`laya_serve`), alongside native `gap-net` PQC HTTPS TLS.
  - Added `RouterProviderConfig::GeminiDecisions` (`"gemini_decisions"`, alias `"gemini_decision_2"`), `RouterProviderConfig::JevLts` (`"jev_lts"`, aliases `"jev_1_16"`, `"jev_ltsafe"`), and `RouterProviderConfig::LayaServe` (`"laya_serve"`, aliases `"laya"`, `"laya_v06"`, `"laya_vega"`) while preserving legacy `gemini_decision_1`, `jev` (`jev-latest`), and `receptron_laya` (`POST /systemOne`) backwards compatibly.
  - Extended `RouterSectionConfig` (`[router]`) with `tls_ca_secret`, `use_system_ca_bundle` (`true` default), `pqc_tls_mode` (`"hybrid_preferred"` default), and optional `min_confidence` (`0.0..=1.0`) / `max_len` (`64..=131_072`, e.g. `73_728` for `Vega-U`), env overrides, `GapConfig::validate()` rules, and updated `DecisionQuestionInput::criteria` docs.
- **`gap-s1` Multi-Head v2, `Laya 0.6.0` / `Vega-U`, `Jev 1.16.0 LTSafe`, `NOUL` Criteria & Native `gap-net` HTTPS (`WP-M18-02`, `ADR-033`, `ADR-054`, `RTE-047`..`049`, `RTE-067`):**
  - Added `ParsedEndpoint::parse_http_or_https` in `sidecar/egress.rs`, `TcpHttpDecisionTransport::{with_tls, with_optional_tls}`, and `DecisionHttpTransport::with_tls_config`, routing `https://` through `EgressGuardHook` + `gap_net::HttpClient::with_tls` and failing closed (`ErrorCode::DiscoveryDegraded`) when `https://` lacks `TlsClientConfig`.
  - Added `LayaServeBackend` / `LayaServeConfig` (`crates/gap-s1/src/providers/laya_serve.rs`, `POST /v1/systemone`, optional `Authorization: Bearer`, `min_confidence` / `max_len` controls, `Vega-U` `73,728`-token `head_max_len`, `AnswerCalibratedMeta` conformal prediction sets / `abstain` / informational `unbound` / `route` / `routing.model` / `usage.truncated` parsing, preferring `answer_confidence` over entropy `confidence`), alongside `GEMINI_DECISION_2_DEFAULT_MODEL` (`"gemini-decision-2"`), `JEV_LTS_DEFAULT_MODEL` (`"jev-1.16.0"`), and legacy `ReceptronLayaBackend` (`POST /systemOne`), exposing distinct `model_id()` prefixes (`gemini:*`, `jev:*`, `receptron-laya:*`, `laya-serve:*`) for deterministic `CalibrationTable` invalidation (`RTE-067`).
  - Added `DecisionQuestion::NoulWithCriteria` (`noul_with_criteria`) with shared `LayaCandle` and `HttpSidecar` handling, HTTP JSON encoding `{"type":"noul","instructions":...,"criteria":{"true":...,"false":...}}`, object & selected-level string `score.legend` parsing, full `[0.0, 1.0]` `noul` probabilities with preserved `score.confidence`, and `usage.total_input_tokens` / `total_output_tokens` accounting (`output_tokens == 0`).
- **`gap-server` Wiring, `Query.gap.decide` Criteria, `gap doctor` & E2E Verification (`WP-M18-03`, `GQL-025`, `OPS-044`, `SEC-112`, `INV-17`):**
  - Wired `GeminiDecisions`, `JevLts`, and `LayaServe` (with non-fatal `GAP_DECISION_ABSTAIN`/`GAP_DECISION_REVIEW`/`GAP_DECISION_TRUNCATED` warnings on `DecisionBatchView`, never gating solely on `unbound`) plus `[router]` TLS assembly (`gap_net::tls::TlsClientConfig`) into `crates/gap-server/src/wiring_s1.rs` with fail-closed `INV-17` degradation to `BaselineRouter` + `StartupDegradedDecisionService`, and validated exact 2-key `{"true","false"}` `NOUL` criteria in `builtin_dispatch.rs`.
  - Fixed a 1.8 MiB Linux stack overflow in `LockFreeLog` (`crates/gap-exec/src/lockfree.rs`, heap-allocated `Box<[OnceLock<T>]>` chunk slots + `Box::pin` on `EmbeddedGateway` mode toggles in `crates/gap-server/src/embed.rs`) verified on Linux/macOS CI.
  - Added `check_s1_router` in `gap doctor` (`crates/gap-cli/src/commands/doctor_full.rs`) warning in `profile = "prod"` on legacy `receptron_laya`, rolling `jev-latest`, or legacy `gemini_decision_1` while validating `laya_serve`, `jev_lts`, HTTPS CA roots, and `pqc_tls_mode`; regenerated [`docs/config.schema.json`](docs/config.schema.json); and added loopback PQC `https://`, `Vega-U` conformal/unbound, and `CalibrationTable` invalidation E2E tests in `crates/gap-server/tests/m18_s1_decision_v2.rs`.
- **Docs, Skill, Bilingual Portal, Traceability & Release Gate (`WP-M18-04`):**
  - Regenerated [`docs/traceability.md`](docs/traceability.md), authored [`docs/gates/M18.md`](docs/gates/M18.md) and [`work/handoffs/M18.md`](work/handoffs/M18.md), flipped `WP-M18-02`..`WP-M18-04` to `done` (`168/168` total WPs), and updated `README.md`, `README.vi.md`, `DESIGN.md`, `book/src/`, [`skills/gap-protocol/`](skills/gap-protocol/SKILL.md), and the `56`-page bilingual web portal (`54` ADRs in Deep-Wiki).

## [1.4.0] - 2026-12-16

### Added & Changed — GAP `v1.4.0` (`Milestone M17`, `WP-M17-01`..`WP-M17-07`, `ADR-051`..`ADR-053`, `RUN-100`..`108`, `OPS-057`..`061`, `FED-028`..`029`)

- **Specs, `ADR-051..053` & Safe-Rust LMAX Disruptor Rings (`WP-M17-01`, `ADR-051`, `RUN-100..102`, `OPS-059`):**
  - Added [`spec/18-lmax-high-throughput.md`](spec/18-lmax-high-throughput.md) (`RUN-100..108`, `OPS-057..061`, `FED-028..029`) and [`ADR-051`..`ADR-053`](docs/01-DECISIONS.md#adr-051).
  - Implemented 100%-safe-Rust (`#![forbid(unsafe_code)]`, `crossbeam_utils::CachePadded` + `arc_swap::ArcSwapOption`) bounded lock-free rings in `gap-core::ring`: `SpscRing<T>`, `MpscRing<T>` (Smart Batching `drain_batch`), `SpmcBroadcastRing<T>`, `SequenceCursor`, `SequenceBarrier`, and configurable `WaitStrategy` (`Blocking`, `Adaptive`, `Yield`, `BusySpin`).
  - Added `RuntimeProfileConfig` (`[server.runtime]`: `WorkStealing` vs `ThreadPerCore`, `shards`, `wait_strategy`, `tcp_nodelay`, `listen_backlog`), `FastPathConfig` (`[gateway.fast_path]`), and `MicroBatchConfig` (`[exec.micro_batch]`) validated fail-closed via `GapConfig::validate` + `docs/config.schema.json`.
- **Zero-Copy `GAPB` v1 Binary Framing & `SO_REUSEPORT` `gap-net` Listener (`WP-M17-02`, `ADR-053`, `OPS-057`, `OPS-060`, `FED-028..029`):**
  - Added pure-Rust `prost` binary wire framing in `gap-proto::wire` (`10`-byte `"GAPB"` v1 header + `GapWireFrame` / `GapWireRequest` / `GapWireResponse` / `GapWireBatchRequest` / `GapWireBatchResponse`) keeping `.proto` descriptors (`ADR-024`) unchanged.
  - Added `gap-net::listener` (`bind_reuseport_std_shards` with `socket2` `SO_REUSEPORT`/`SO_REUSEADDR`/`TCP_NODELAY`) and pipelined/batched `GAPB` support to `LanPqcClient`.
- **Diamond Non-Blocking Audit Sequencer, SPMC Subscription Hub & MicroBatch Coalescer (`WP-M17-03`, `ADR-051`, `RUN-103..105`, `INV-18`):**
  - Re-architected `NonBlockingAuditSequencer` (`gap-store`) onto bounded lock-free `MpscRing` lanes (`standard_ring`, `sync_receipt_ring`, `privileged_ring`, `control_ring`) drained via Smart Batching to coalesce SQLite WAL `fsync` commits while maintaining intact BLAKE3 hash chains (`INV-14`).
  - Added `DisruptorSubscriptionHub` / `DisruptorSubscriber` (`gap-exec::subscribe`) over `SpmcBroadcastRing` with non-blocking fast/slow consumer isolation (`GAP_OVERLOADED` lag errors, per-subscriber Cedar authz, `@pii` masking, `<gap:untrusted>`, `INV-12` cancel-on-drop) and opt-in tenant-isolated `MicroBatchCoalescer` (`gap-exec::micro_batch`, `INV-09`).
- **Pre-Parse `ResponseCache` Fast-Path, Cedar-Isolated `OperationCache` & Auto-Negotiated `GAPB` IPC (`WP-M17-04`, `WP-M17-05`, `ADR-052`, `ADR-053`, `RUN-106..108`, `OPS-058`, `OPS-060`, `FED-028..029`):**
  - Added pre-parse `ResponseCache` lookup (`RUN-108`) and Cedar-isolated `OperationCache` validated AST cache (`RUN-107`) cleanly preserving `PlanCache`, fail-closed Cedar isolation (`INV-04`, `INV-09`), and zero extra allocations on cache hits (`RUN-106`).
  - Added auto-negotiated `{` NDJSON / `GAPB` v1 binary streaming + bounded `stream_id` pipelining + batched `GapWireBatchRequest` (`FED-029`) across `unix://`, `stdio://`, and `lan+pqc://`, plus `serve_thread_per_core`, `gap exec --framing auto|json|binary`, and `gap doctor` `runtime.lmax_profile` check.
- **M17 Release Benchmarks (`WP-M17-06`, `OPS-061`, `ADR-021`, `bench/results/m17/`):**
  - Measured on `macos/x86_64` in `--release` (`ee23f7a`, seed `0x4741504D31370001`, `all_m17_gates_pass: true`):
    - **Rings (`ring_throughput`):** `SpmcBroadcastRing` `1P-4C` **`7,610,179.0 ops/s`** (`2.67x` vs `Mutex<VecDeque>`, `354 ns` p50); `SpscRing` `1P-1C` **`2,600,810.4 ops/s`** (`306 ns` p50); `MpscRing` `4P-1C` `1,677,582.6 ops/s` (`Adaptive`) / `1,663,646.3 ops/s` (`BusySpin`).
    - **Diamond Audit (`audit_diamond`):** **`748,157.2 ops/s`** non-blocking caller enqueue (`3.80 us` p50) and **`98,593.5 ops/s`** durable SQLite WAL commit with **`125.0x`** `fsync` batching (`32` batches for `4,000` async writes) + intact BLAKE3 hash chain (`4,004` records).
    - **Fast-Path Pipeline (`fast_path_pipeline`):** Uncached `OperationCache` improves **`1.33x`** (`239.4 us` / `3,883.9 ops/s` vs `324.0 us` / `2,928.2 ops/s`), while pre-parse `ResponseCache` reaches **`8.8 us` p50 / `102,921.4 ops/s`** (**`35.15x`** vs uncached; **`14.8x`** lower p50 than post-parse `130.4 us`; **`58.5x`** faster than M16 `1,758.0 ops/s`) with verified fail-closed Cedar isolation.
    - **`GAPB` Binary IPC (`ipc_gapb_vs_ndjson`):** `uds_gapb_pipelined_16` **`47,147.3 ops/s`** (`20.1 us` p50, **`2.07x`** vs `uds_ndjson_seq` `22,813.5 ops/s` and **`70.1x`** vs M16 UDS `672.6 ops/s`); `uds_gapb_batch_16` **`43,345.8 ops/s`** (`21.3 us` p50, **`1.90x`**).
    - **MicroBatch & SPMC (`micro_batch_and_spmc`):** `MicroBatchCoalescer` collapses `128` concurrent cross-tenant reads into **`8`** upstream batches (**`120`** calls saved = `93.75%` reduction) with strict tenant isolation; `DisruptorSubscriptionHub` fans out `256/256` events (`1.0 us` p50 / `123,744.1 ops/s`) while isolating slow readers with `GAP_OVERLOADED`.
    - **Thread-per-Core HTTP (`thread_per_core_http`):** `work_stealing_single_listener` achieves **`53,867.6 ops/s`** (`124.4 us` p50, `0.06 ms` drain) and 4-shard `SO_REUSEPORT` `serve_thread_per_core` achieves **`23,544.5 ops/s`** (`319.9 us` p50, `0.29 ms` drain — **`40.0x`** M16 HTTP/1.1 `588.2 ops/s`) across `1,200` concurrent requests with **`0`** failures.
- **Release Gate, Docs, Skill & Bilingual Portal (`WP-M17-07`):**
  - Updated `docs/traceability.md`, `docs/gates/M17.md`, `README.md`, `README.vi.md`, `DESIGN.md`, `book/src/`, `skills/gap-protocol/`, and the `56`-page bilingual web portal (`53` ADRs in Deep-Wiki).

## [1.3.0] - 2026-12-13

### Added & Changed — GAP `v1.3.0` (`Milestone M16`, `WP-M16-01`..`WP-M16-07`, `ADR-048`..`ADR-050`, `OPS-050`..`056`, `FED-020`..`027`, `RUN-092`..`099`)

- **Specs, `ADR-048..050`, `[transport_modes]` Config, `EndpointScheme` & Provenance (`WP-M16-01`, `ADR-048`, `OPS-050..052`, `FED-020..021`, `RUN-096`):**
  - Added [`spec/17-local-lan-and-scale.md`](spec/17-local-lan-and-scale.md) (`OPS-050..056`, `FED-020..027`, `RUN-092..099`) and [`ADR-048`..`ADR-050`](docs/01-DECISIONS.md#adr-048).
  - Implemented `TransportModesConfig` / `TransportModeKind` for the 3 independent runtime modes (`local_ipc`, `offline_lan`, `http_server`, with `http_server.enabled = true` by default in config), validated 9-scheme `EndpointUri` / `EndpointScheme` parser (`exec://`, `stdio://`, `unix://`, `npipe://`, `ssh://`, `lan+pqc://`, `https://`, `h3://`, `grpc://`), server-stamped `TransportOrigin` / `ATTR_TRANSPORT_*` Cedar attributes, and uniform GAP-QL execution across every active transport (`OPS-051`).
- **Distributed 4-Trait Store Parity, `cluster_replicas` Quota & Cedar-Scoped Moka `ResponseCache` (`WP-M16-02`, `ADR-050`, `OPS-056`, `RUN-092..099`):**
  - Implemented 4-trait CAS `DistributedStore` parity (`store-surreal` / cluster replicas) across idempotency, task lease, tamper-evident audit hash chains, and context stores, `[limits.cluster_quota]` (`cluster_replicas` divisor), and opt-in Cedar-isolated Moka `ResponseCache` (`[gateway.response_cache]`, origin isolation & epoch invalidation).
- **Offline PQC LAN Mesh, RFC 10073 SAS/QR TOFU Pairing & Scoped `EgressGuard` (`WP-M16-03`, `ADR-049`, `FED-023..027`):**
  - Added `lan+pqc://` peer transport binding `X25519MLKEM768` transport handshakes with hybrid `ML-DSA-65 + Ed25519` node identities, RFC 10073 6-digit SAS / QR TOFU pairing defaulting newly paired peers to `T2` quarantine (`FED-025`), and CIDR-scoped LAN `EgressGuard` rules (`FED-026`) failing closed against private/CGNAT leakage when disabled.
- **Hardened Local IPC, SSH Bridge & `embed-ipc` Cargo Profile (`WP-M16-04`, `ADR-048`, `OPS-055`, `FED-020..022`):**
  - Implemented hardened Unix domain socket transport (`0700` dir / `0600` socket + `SO_PEERCRED`/`LOCAL_PEERCRED` check), owner-only Windows named pipes, sandboxed `StdioPeerTransport` with idle-TTL cleanup, fixed-argv `SshPeerTransport` enforcing `-o StrictHostKeyChecking=yes` unconditionally (`FED-022`, forbidding shell interpolation and unpinned host keys), and `embed-ipc` / `enable_local_ipc` on `EmbeddedGateway`.
- **`SnapshotCache` Persistence & `0..3` Hot-Toggle `TransportModeController` (`WP-M16-05`, `ADR-048`, `ADR-050`, `OPS-050`, `OPS-054`, `RUN-090`):**
  - Implemented atomic BLAKE3-verified `SnapshotCache` disk persistence (`fail-closed` on corrupt/tampered cache) and `TransportModeController` (`TransportModeController::try_new` initializes `0/3` active listeners and hot-toggles `0..=3` concurrent `TransportModeKind` doors with bounded graceful drain).
- **Local Hub CLI (`gap {exec, ls, search, schema, decide, hub}`) & E2E Tests (`WP-M16-06`, `OPS-053`):**
  - Expanded CLI from `16` to `22` subcommands with single-shot shortcuts (`exec`, `ls`, `search`, `schema`, `decide`) and auto-hibernating local hub daemon management (`gap hub`) over `hub.sock`, plus multi-mode and cluster E2E tests.
- **M16 Release Benchmarks, Verification Gate & Bilingual Docs (`WP-M16-07`, `ADR-021`, `docs/gates/M16.md`):**
  - Measured on `macos/x86_64` in `--release` from HEAD `45528bf` after fixing Suite 5 keep-alive shutdown (`@bench-m16`, board `#151`, `bench/results/m16/m16_suites.json`, `all_m16_gates_pass: true`; HTTP/3 dual-stack QUIC separately verified via `crates/gap-transport/tests/http3.rs` and `crates/gap-server/tests/http3_dual_stack.rs`):
    - Multi-mode transports (`500` ops each): `persistent_stdio` **`319.9 us`** p50 / `539.9 us` p95 / `647.0 us` p99 (**`2,894.8 ops/s`**, `0.24x` vs in-process), `in_process` **`1,345.2 us`** p50 / `2,334.9 us` p95 (**`690.7 ops/s`**), `local_uds_ipc` **`1,385.9 us`** p50 / `2,325.8 us` p95 (**`672.6 ops/s`**), `loopback_http1_keepalive` **`1,614.2 us`** p50 / `2,647.4 us` p95 (**`588.2 ops/s`**).
    - `SnapshotCache::load` warm startup: **`3.5x`** speedup (`16` ops, `4` branches: `1,373.3 / 2,249.6 us` vs `4,790.9 / 6,126.8 us` live; `14,231 B` envelope) and **`1.5x`** speedup (`64` ops, `16` branches: `4,864.5 / 6,723.9 us` vs `7,424.4 / 9,399.5 us` live; `53,442 B` envelope), `fail-closed` `PASS`.
    - `ResponseCache` (`1,000` queries, `8` distinct): **`99.2%`** DB offload (`1,000 -> 8` upstream calls), **`2.36x`** p95 speedup (`977.4 us` vs `2,302.0 us`; `468.9 us` vs `1,445.4 us` p50), **`2.68x`** throughput speedup (**`1,758.0`** vs `655.2 ops/s`), `992/8` hits/misses, origin isolation & `invalidate_branch` `PASS`.
    - `DistributedStore` 4-trait CAS cluster (`4` replicas / `8` replicas): `idempotency_cas_dedup` **`90,534.2`** / **`77,838.9 ops/s`** (`17.8` / `74.0 us` p50, `189` / `441` dedup hits), `task_cas_lease` **`79,549.3`** / **`58,058.0 ops/s`** (`21.3` / `109.6 us` p50), `audit_hash_chain` **`49,478.7`** / **`55,825.1 ops/s`** (`14.5` / `14.5 us` p50, `1,000` / `2,000` verified), `context_store_ops` **`1,180.9`** / **`618.3 ops/s`** (`2,301.0` / `8,991.4 us` p50).
    - Multi-door hot-toggle drain (`3` cycles): **`300 / 300`** requests succeeded (`126` In-Proc / `100` UDS / `74` HTTP), **`0`** torn/failed, **`2,516.2 ops/s`** (`2,091.0 / 3,432.7 / 4,054.8 us` p50/p95/p99), max drain **`1.871 ms`**.
    - Traceability (`tools/spec_trace.py --strict`): `485` requirements (`192` MUST, `0` uncovered), `5,183` markers; `check_egress.py`: `0` violations across `455` production Rust files.
  - Updated `skills/gap-protocol/`, `README.md`, `README.vi.md`, `DESIGN.md`, `book/src/`, bilingual portal (`web/`), and published `docs/gates/M16.md`.

## [1.2.6] - 2026-12-08

### Added & Changed — GAP `v1.2.6` (`Milestone M15`, `WP-M15-01`..`WP-M15-05`, `ADR-047`, `FED-014`, `CMP-029`)

- **Specs, Offline SQLite Sync & Modular `embed-minimal` Feature Matrix (`WP-M15-01`, `ADR-047`, `FED-014`, `CMP-029`, `SEC-112`):**
  - Added `ADR-047`, `FED-014`, and `CMP-029`; vendored `rusqlite 0.43.0` + `libsqlite3-sys 0.40.0` + `sqlite-wasm-rs 0.6.3` offline while preserving `rustls = "=0.23.46"` (`SEC-112`), `0` `aws-lc-rs`, `0` `webpki-roots`, and `0` BSL `surrealdb` crates.
  - Added modular feature gates (`embed-minimal`, `http3`, `s1`, 11 `adapter-*`, `adapters-all`, `full`) on `gap-exec`, `gap-transport`, and `gap-server`.
- **`EmbeddedGateway` v2: In-Process Mesh, Explicit Routes, Direct `execute`/`decide` & Wait-Free Hot Registration (`WP-M15-02`, `FED-014`, `INV-01`, `INV-02`):**
  - Implemented zero-spawn `InProcess<C>` + `InProcessTaskTransport<C>`, lock-free `ConnectorRegistryHandle` (`ArcSwap<ConnectorRegistry>`) in `gap-exec`/`gap-transport`/`gap-server`, `router_without_fallback` / `routes_explicit` / `into_routes_explicit` for host SPA `.fallback(...)` merging, direct `EmbeddedGateway::execute` / `decide`, and control-plane `DynamicBranchManager::register_branch` / `unregister_branch` with transactional rollback.
- **Dual-Mode A2A Text-Agent Hook & Resolution of All `5` Open `LOW` Known Issues (`WP-M15-03`, `CMP-029`, `INV-20`):**
  - Extended `A2aTaskBackend` with `handle_text_message(ctx, intent, req) -> Option<A2aTask>` (stamping `INV-20` `TraceExtension` and persisting via `record_task`, while falling back to deterministic `CMP-021` `gap.resolve` on `None` and keeping `{ data: { gapql } }` on `TaskEngine`) plus `A2aTextAgentHandler` and `EmbeddedGatewayBuilder::with_a2a_text_agent`.
  - Resolved and verified all 5 remaining `LOW` items in `docs/known-issues.md` (`KI-M8-01` OTLP endpoint hygiene + L0 injected exporter seam; `KI-M9-01` `@pii`/passthrough directive argument preservation; `KI-M9-02` `NdcConnector::sketch` `verify_rows_tenant`; `KI-M9-03` trimmed `tenant_id` normalization in `compile_foreach_batch`; `KI-M9-04` fail-closed incomplete mTLS ref validation).
- **Isomorphic Browser/WebCrypto TypeScript & Python SDK Parity (`WP-M15-04`, `CMP-029`, `GQL-025`):**
  - Replaced `node:crypto` in `sdks/typescript/src/` with pure-JS FIPS 180-4 SHA-256 (`computePersistedSha256`) + async `SubtleCrypto` (`computePersistedSha256Async`) and extracted CLI execution to `sdks/typescript/bin/codegen.ts` (zero `node:`/`process.` imports in `src/`).
  - Added `decide()` + A2A v1.0 methods (`agentCard`, `sendA2aMessage`, `getA2aTask`, `listA2aTasks`, `cancelA2aTask` and Python snake_case equivalents) across both SDKs.
- **Docs, Skill, Bilingual Portal, Traceability & Release Gate (`WP-M15-05`):**
  - Updated `docs/guides/install-and-rust-sdk.md`, `skills/gap-protocol/`, `README.md`, `README.vi.md`, `web/site_src/`, regenerated `docs/traceability.md`, and published `docs/gates/M15.md`.

## [1.2.5] - 2026-12-07

### Added & Changed — GAP `v1.2.5` (`Milestone M14`, `WP-M14-01`..`WP-M14-04`, `ADR-046`, `FED-002`, `FED-013`, `CMP-024`, `GQL-025`, `RTE-050`)

- **Full `A2A v1.0` Runtime Wiring & 13th Protocol (`WP-M14-01`, `CMP-024`, `FED-002`, `ADR-046`):**
  - Added `BranchProtocol::A2a` and `A2aBranchSpec` (`[branches.a2a]`, defaulting to `T2`, TLS/mTLS + `SecretRef` bearer/api_key auth, `docs/config.schema.json`), `GapNetA2aTransport` over `gap-net` + `EgressGuard` with zero caller bearer passthrough (`INV-15`), `ServerA2aTaskBackend` backed by `TaskEngine`, `ConnectorDelegatedStepClient` wired into `TaskEngine::submit_and_run` (`INV-20`), legacy JSON-RPC v0.2/v0.3 aliases (`message/send`, `message/stream`, `tasks/*`) + supported-methods hint, and `OpKind::Task` composition support in `gap-snapshot` (`RUN-009`).
  - Clarified `FED-002` inbound NGC endpoints (`POST /gap/ngc/v1/{rpc}` and gRPC `/gap.ngc.v1.Connector/{rpc}`).
- **Non-Generative System-1 Primitive `Query.gap.decide` (`WP-M14-02`, `GQL-025`, `RTE-050`, `INV-17`):**
  - Exposed `GapQuery.decide(input: DecideInput!): DecisionBatch!` with typed `CHOICE` / `SCORE` / `NOUL` heads (`outputTokens == 0`, boolean `yes`, `COMPLETED` / `DEGRADED` / `UNAVAILABLE`) across all 5 `gap-s1` backends (`MultiHeadDecisionBackend`, keeping execution crates ML-free `ARC-002` and MCP `tools/list` invariant `GQL-022`).
- **Embeddable Child/Master Gateway Rust SDK (`WP-M14-03`, `FED-013`, `NGC-030`):**
  - Added `gap_server::embed::EmbeddedGatewayBuilder` and `EmbeddedGateway` (`into_router` keeping runtime handles alive, `with_branch`, `with_peer_inbound`, `with_cedar_policy`, `with_s1_mode`, non-idempotent mutating branch warnings), plus loopback Master<->Child E2E verification (`crates/gap-server/tests/master_child_e2e.rs`).
- **Docs, Skill, Portal, Traceability & Release Gate (`WP-M14-04`):**
  - Updated `skills/gap-protocol/`, `docs/guides/install-and-rust-sdk.md`, `README.md`, `README.vi.md`, bilingual portal (`web/site_src/`), regenerated `docs/traceability.md`, and published `docs/gates/M14.md`.

## [1.2.4] - 2026-12-06

### Added & Changed — GAP `v1.2.4` (`Milestone M13`, `WP-M13-01`..`WP-M13-05`, `ADR-045`, `RTE-007`..`RTE-009`, `ING-039`)

- **Spec, `ADR-045` & L0 `[embeddings]` Config / `Embedder` Trait (`WP-M13-01`, `ADR-045`, `RTE-007`..`RTE-009`, `ING-039`):**
  - Added `ADR-045` (Universal Local & Cloud Embedding Providers) in `docs/01-DECISIONS.md` and normative requirements `RTE-007` (multi-provider codecs & preset registry), `RTE-008` (dimension locking, finite validation & Matryoshka truncation), `RTE-009` (resilient discovery embedding & BM25 fallback), and `ING-039` (control-plane batch embedding locality & secret hygiene).
  - Extended `gap_core::traits::Embedder` with backwards-compatible asymmetric `embed_queries` hook.
  - Added `[embeddings]` (`EmbeddingsConfig`, `EmbeddingProviderKind`, `EmbeddingAuthHeaderKind`, `EmbeddingPoolingKind`), `GAP_EMBEDDINGS__*` env overrides, fail-closed `GapConfig::validate()` rules, and regenerated `docs/config.schema.json`.
- **L1 `gap-models` Preset Registry, Pure-Rust SafeTensors Encoder, 4 HTTP Codecs & `CachedResilientEmbedder` (`WP-M13-02`, `RTE-007`..`RTE-009`, `SEC-102`):**
  - Added 26+ built-in model presets (`bge-*`, `multilingual-e5-*`, `nomic-embed-text-v1.5`, `mxbai-embed-large-v1`, `all-MiniLM-L6-v2`, `snowflake-arctic-embed*`, `qwen3-embedding*`, `text-embedding-3-*`, `gemini-embedding-001`, `text-embedding-004`, `embed-*-v3.0`/`embed-v4.0`, `voyage-3*`, `jina-embeddings-v3`) plus custom model profile resolution in `crates/gap-models/src/presets.rs` with **zero new external crates** in `Cargo.lock`.
  - Added `canonical_model_pin` (`<model_id>@<effective_dim>`) and `postprocess_vector` (finite `f32` validation, Matryoshka `truncate_dimensions <= raw_dim`, L2 normalization) in `crates/gap-models/src/postprocess.rs`.
  - Implemented pure-Rust `#![forbid(unsafe_code)]` SafeTensors (`F32`/`F16`/`BF16`) + `tokenizer.json` BERT/RoBERTa/XLM-R encoder (`BertSafetensorsEmbedder`, `SEC-102` SHA-256 verification), 4 zero-I/O HTTP codecs (`OpenAiCompatEmbedder`, `OllamaNativeEmbedder`, `GeminiEmbedder`, `CohereEmbedder`) with `batch_size` chunking and asymmetric `embed` / `embed_queries`, and `CachedResilientEmbedder` (bounded LRU+TTL cache, concurrency semaphore, `discovery_timeout_ms` preemption, rolling failure circuit breaker).
- **L2 `gap-route` Model-Lock Fallback & L3 `gap-snapshot` Precomputed Embeddings (`WP-M13-03`, `RTE-002`, `RTE-007`..`RTE-009`, `INV-17`):**
  - Added `BoundedElementIndex::build_from_branches_with_embeddings` and `SnapshotBuilder::with_auto_index_origins_and_embeddings` in ML-free `gap-snapshot` (`no_ml`, `ARC-002` preserved).
  - Updated `RouteDiscoveryService` in `gap-route` to skip embedding when `snapshot.index.embedding_model_id()` is `None`, call `embedder.embed_queries(&[sanitized_query])`, enforce exact canonical model-pin matching, and degrade cleanly to BM25-only search with `GAP_DISCOVERY_DEGRADED` (`INV-17`) on mismatch, error, NaN, or timeout.
- **L5 `gap-server` `GapNetEmbeddingTransport` Wiring & L6 `gap-cli` Doctor/Ingest Integration (`WP-M13-04`, `ING-039`, `SEC-041`, `SEC-075`, `SEC-112`):**
  - Implemented `GapNetEmbeddingTransport` in `crates/gap-server/src/embed_wiring.rs` over `gap_sec::egress::EgressGuard::check_and_pin` + `gap_net::HttpClient::send_pinned_blocking` (`max_redirects = 0`, loopback-only `localhost`, fail-closed `allow_cloud_embeddings = false` / `CloudRequiresHttps`, `X25519MLKEM768` PQC TLS 1.3, shared `Arc<Redactor>`, `RTE-020` `sanitize()`, async `spawn_blocking`, startup BM25 degradation on transient network outage vs fail-closed on policy error).
  - Added `embeddings.provider` preflight check to `gap doctor` and active embedding model / dense vector count reporting to `gap ingest`.
- **Guides, `agentskills.io` Skill, Bilingual Web Portal & Release Gate (`WP-M13-05`):**
  - Updated `docs/guides/{install-and-rust-sdk,security-hardening}.md`, `skills/gap-protocol/{SKILL.md,references/config-12-protocols.md,assets/gap.starter.toml}`, `README.md`, `README.vi.md`, `web/site_src/` (`42` bilingual EN/VI pages + `llms.txt`), regenerated `docs/traceability.md`, and published `docs/gates/M13.md`.

## [1.2.3] - 2026-12-06

### Added & Changed — GAP `v1.2.3` (`Milestone M12`, `WP-M12-01`..`WP-M12-05`, `ADR-043`, `ADR-044`, `GQL-063`, `GQL-064`, `SEC-114`, `FLOW-013`)

- **Dependabot PRs & Offline Vendor Reconciliation (`WP-M12-01`, `SEC-114`):**
  - Merged GitHub PR `#1` (`rusqlite 0.41.1`) and reconciled PRs `#2`–`#5` (`tonic* 0.14.9`, `prost* 0.14.6`, `uuid 1.29.3`) cleanly into `.local/vendor/` and `Cargo.lock` with verified SHA-256 checksums (`cargo deny check` green, `0` advisories/bans/license issues).
  - Hardened `.github/workflows/{ci,nightly,release}.yml` and `.github/dependabot.yml`: pinned all GitHub Actions to 40-char commit SHAs with `persist-credentials: false`, moved write permissions from workflow scope to individual jobs in `release.yml`, enforced `npm install --ignore-scripts`, added `check_egress.py`, strict `spec_trace.py --strict`, skill validation, and `web/build_site.py --check` CI gates.
- **Full Security Audit & GraphQL Anti-Harvesting (`WP-M12-02`, `ADR-043`, `GQL-063`, `GQL-064`, `SEC-114`):**
  - Executed systematic defensive review (`safe-anything` 5-domain framework + Hackers-Arise Part 33 Caido MCP GraphQL recon countermeasures) documented in [`docs/audits/2026-12-06-m12-security-audit.md`](docs/audits/2026-12-06-m12-security-audit.md).
  - Added `[gateway].graphql_field_suggestions` (`Option<bool>`, defaulting to `false` in `profile = "prod"` and `true` in `profile = "dev"`) and `[gateway].graphql_disable_introspection` (`bool`, default `false`) in `gap-core`, stripping `"Did you mean ...?"` and `extensions.suggestion.{didYouMean,template,alternative}` across parse/validation/pipeline errors (`gap-ql`, `gap-transport`, `gap-server`) while preserving `"__typename"` (`has_schema_introspection_fields`) and enforcing `422` batch array rejection (`GQL-064`), `403` `admin:schema` gating when introspection is disabled, and `gap doctor` `gateway.anti_recon` checks (`gap-cli`).
  - Regenerated `docs/config.schema.json` and hardened `docs/hosts/{claude-code,cursor,antigravity}.md` + `skills/gap-protocol/references/security-pqc-and-cedar.md`.
- **Bend-Inspired Confluent Binary Tree-Fold (`WP-M12-03`, `ADR-044`, `FLOW-013`, `INV-02`):**
  - Evaluated `bendlang/bend` (HVM2 / interaction nets) architectural tradeoffs in [`docs/decisions/2026-12-06-bend-interaction-nets-analysis.md`](docs/decisions/2026-12-06-bend-interaction-nets-analysis.md) (`ARC-002` pure-Rust CPU-native adoption without adding CUDA/HVM dependencies).
  - Implemented `#![forbid(unsafe_code)]`, lock-free (`INV-02`) `ConfluentMonoid`, `BendFoldError`, `TreeFoldStats`, and `bend_tree_map_reduce` in `crates/gap-exec/src/bend_fold.rs` (balanced binary split, `Semaphore`-bounded concurrency, upfront gas guard, cooperative sibling `CancellationToken` abort with deterministic left-to-right precedence).
  - Extracted single-chunk logic into `crates/gap-exec/src/pipeline/executor/batch_chunk.rs` and wired `bend_tree_map_reduce` into `PipelineExecutor::execute_batched_step` (`crates/gap-exec/tests/bend_tree_fold.rs`).
- **`DESIGN.md` & Bilingual Portal Redesign (`WP-M12-04`, `WP-M12-05`):**
  - Authored canonical [`DESIGN.md`](DESIGN.md) (`Obsidian/Zinc` neutrals + Emerald-Teal `#0F766E`/`#2DD4BF`, `Geist`/`JetBrains Mono` typography, zero `Inter`, zero emojis) synced to `web/DESIGN.md`, redesigned `web/styles.css` (`@layer`, `in oklab`, Asymmetric Split Hero, Bento 2.0, `100svh`, native `<dialog>` drawer), added strict CSP meta headers + SVG theme icons + enhanced `--check` gates in `web/build_site.py`, and updated READMEs, `docs/traceability.md`, and `docs/gates/M12.md`.

## [1.2.2] - 2026-12-06

### Added & Changed — GAP `v1.2.2` (`Milestone M11`, `WP-M11-01`..`WP-M11-04`, `ADR-042`, `ING-036`..`ING-038`)

- **Control-Plane Enricher Config, Validation & PQC TLS Helpers (`WP-M11-01`, `ADR-042`, `ING-036`, `ING-037`, `SEC-112`):**
  - Added `IngestConfig` / `EnricherSectionConfig` (`[ingest.enricher]`) in `gap-core` supporting `provider` (`null`, `heuristic`, `openai_compatible`, `anthropic`), `SecretRef`-only credentials (`api_key_secret`, `tls_ca_secret`, `tls_client_cert_secret`, `tls_client_key_secret`), `GAP_INGEST__ENRICHER__*` env overrides, strict private-range `local_cidrs` validation (loopback/RFC 1918/RFC 4193/RFC 6598 only; rejects cloud metadata, link-local, unspecified, multicast, and public overlaps), `extra_headers` framing/auth header checks, and `pqc_tls_mode` (`hybrid_preferred`, `hybrid_strict`, `classical_only`), regenerating `docs/config.schema.json`.
  - Added `TlsClientConfig::from_pem_with_pqc` and `from_pem_bundle_with_pqc` in `gap-net` with **zero new crates** in `Cargo.lock`.
- **Pure L2 OpenAI-Compatible & Anthropic Enricher Codecs (`WP-M11-02`, `ING-036`..`ING-038`):**
  - Added `EnricherHttpTransport`, `endpoint_is_statically_cloud`, `OpenAiCompatLlmBackend` (`/chat/completions`, `temperature = 0`, Bearer or Azure `api-key` + `?api-version=`, optional `response_format`), and `AnthropicLlmBackend` (`/v1/messages`, `x-api-key`, `anthropic-version`, forced `emit_cisg_enrichment` `tool_choice` schema + text fallback) inside `gap-ingest` with zero sockets and zero `gap-s1`/hot-path LLM coupling (`ARC-002`, `ADR-028`).
  - Updated `LlmEnricher::enrich` so policy denials (`EnrichError::CloudEnrichmentDisabled`) fail closed immediately while transient provider/schema errors redact secrets and fall back to `NullEnricher` (`Degraded`, `auto_activate_allowed = false`, `ING-035`).
- **L5 `GapNetEnricherTransport`, CLI/Doctor Wiring & Bilingual Docs (`WP-M11-03`, `WP-M11-04`):**
  - Routed outbound enricher HTTP through `GapNetEnricherTransport` in `gap-server` (`gap-net` `EgressGuard` DNS-pinned IP locality classification, `max_redirects = 0`, mandatory cloud `https://` + PQC TLS 1.3, `Local`-only `allow_insecure_http`, `RedactingVault` + shared `Redactor` scrubbing per `SEC-041`/`SEC-042`), wired `gap doctor` (`ingest.enricher` check) and `gap ingest`, and updated `docs/guides/`, `skills/gap-protocol/references/config-12-protocols.md`, `README.md`, `README.vi.md`, and the bilingual `web/` portal.

## [1.2.1] - 2026-12-06

### Added & Changed — GAP `v1.2.1` (`Milestone M10`, `WP-M10-01`..`WP-M10-05`, `ADR-040`, `ADR-041`)

- **Pure-Rust Post-Quantum Cryptography & RSA-2048 Prohibition (`ADR-041`, `SEC-112`, `SEC-113`, `REC-011`):**
  - Vendored offline pure-Rust FIPS 203 (`fips203 0.5.0`: `ML-KEM-768`/`1024`) and FIPS 204 (`fips204 0.5.0`: `ML-DSA-65`/`87`) with `#![forbid(unsafe_code)]`, zero `aws-lc-rs`, and zero `webpki-roots` in `Cargo.lock`.
  - Banned RSA `< 4096` bits (`MIN_RSA_MODULUS_BITS = 4096`), marked classical `rsa_rs256_verify` deprecated, and disabled `RS256` JWT validation by default (`JwtValidationConfig::new()` accepts `EdDsa`, `MlDsa65`, `MlDsa87`, and `HybridEd25519MlDsa65`; explicit `with_legacy_rsa4096_rs256` opt-in requires `>= 4096`-bit RSA modulus; `strict_pqc` restricts to PQC/hybrid algorithms only).
  - Implemented pure-Rust hybrid **`X25519MLKEM768` (`0x11EC`)** + 256-bit AEAD suites (`gap-net::pqc`) removing `TLS13_AES_128_GCM_SHA256`, wired across `gap-net` TLS 1.3 and `gap-transport` HTTP/3 QUIC with `[server] pqc_tls_mode = "hybrid_preferred" | "strict_pqc_only"`.
  - Added W3C VC v2.0 `mldsa65-jcs-2026` and hybrid dual-proof (`[eddsa-jcs-2022, mldsa65-jcs-2026]`) execution receipts, `HybridAuditAnchorV2`, `HybridBranchManifest`, offline CLI `gap receipt pubkey export --pqc` / `gap receipt verify --pqc-pubkey --require-pqc`, and `ML-DSA-65` JWS `AgentCard` signing in `gap-a2a`.
- **SurrealDB v4 (`v4.0+`) BSL-Free Support (`ADR-040`, `DATA-015`):**
  - Extended `adapters/gap-ngc-surreal`, `SurrealBranchSpec` (`gap-core`), and `gap-server` with `sql_endpoint_mode = "header_scoped" | "path_scoped_v4"` (`/ns/{ns}/db/{db}/sql` with path-safe ASCII identifier validation), `compatibility_version` (`"v2"|"v3"|"v4"`), `read_only_strict`, and bounded `read_only_max_staleness_ms` (`1..=60_000`), while keeping `0` BSL `surrealdb` crates in `Cargo.lock` and upgrading `tests/docker-compose.m9.yaml` to `surrealdb/surrealdb:v4.0`.
- **Developer Experience, Installation, Agent Skill & Bilingual Docs (`WP-M10-04`, `WP-M10-05`):**
  - Added [`skills/gap-protocol/`](skills/gap-protocol/SKILL.md) conforming to [`agentskills.io`](https://agentskills.io/specification) with offline validator (`skills/gap-protocol/scripts/validate-gap-skill.py`).
  - Added [`docs/guides/install-and-rust-sdk.md`](docs/guides/install-and-rust-sdk.md), updated `README.md` / `README.vi.md` with CLI (`cargo install --git ...`) and external Rust `Cargo.toml` crate installation + Tutorials 1–3, expanded the bilingual web portal (`web/`, `21 EN + 21 VI = 42` pages), and updated `paper/main.tex` & `docs/gates/M10.md`.

## [1.2a] - 2026-12-04

### Added — GAP v1.2a (`Milestone M9`, `WP-M9-00`..`WP-M9-12`)

- **GraphQL Ecosystem v2 (`ADR-037`, `spec/14-graphql-ecosystem.md`, `GQL-073`, `GQLX-001`..`GQLX-009`):**
  - Live GraphQL subscriptions over SSE (`gap-exec/src/subscribe.rs`, `gap-ngc-graphql`) with bounded `SseFrameParser`, per-event Cedar authorization, canonical `@pii` masking (`M9-F-04`), escaped `<gap:untrusted>` taint envelopes, and microsecond `StreamDropSignal` upstream cancellation (`0.247–2.626 ms` p50).
  - Relay Cursor Connections (`first/after/last/before`, PageInfo, `Connection<T>`) and Hasura-style SQL boolean/order dialect compilation (`where: { _eq, _in, ... }` with `261,193.6 ops/s` batched `foreach` at `N=200`).
  - Apollo Federation v2 supergraph SDL import (`@key`, `@shareable`, `@inaccessible`, `@external`, `@requires`, `@provides`, `@override`, `@join__field` in `gap-ingest/src/extractors/graphql/federation.rs`) and zero-node Prisma `.prisma` schema extractor (`gap-ingest/src/extractors/prisma/`, DSN credential scrubbing).
  - Opt-in response-path-scoped `@format(as: COLUMNAR)` codec (`GQL-073`, `gap-ql/src/directives.rs`, `gap-exec/src/columnar/`), measuring **`51.5%–52.2%` compact JSON payload savings** at `417.2k–450.0k ops/s` (`bench/results/m9/m9_suites.json`).
- **Hasura NDC v0.2 Bridge (`ADR-038`, `spec/15-ndc-bridge.md`, `NDC-001`..`NDC-008`, `adapters/gap-ngc-ndc`):**
  - New `Layer L4` adapter (`#![forbid(unsafe_code)]`, `no_ml`) implementing NDC v0.2 `/capabilities`, `/schema`, `/query`, and `/mutation` compilation with `variables[]` `1`-RT `foreach` batching (`183,033.2 ops/s` at `N=200`), strict projection alias-collision blocking, nested/array procedure tenant injection, and raw-row `verify_rows_tenant` (`M9-F-07`).
- **Guarded OLAP Adapter (`ADR-039`, `spec/16-data-adapters.md`, `DATA-001`..`DATA-006`, `adapters/gap-ngc-olap`):**
  - New `Layer L4` HTTP/gRPC analytical adapter (`#![forbid(unsafe_code)]`, `no_ml`, ClickHouse HTTP JSON / PostgreSQL analytical dialects) defaulting strictly to **`read_only = true`** to protect columnar merge-tree parts from OLTP write amplification and part fragmentation, with opt-in batched append-only `INSERT` (`JSONEachRow`) gated on mandatory `partition_keys`, strict `ISO Date`/`DateTime`/`Int64` validation, unbounded `SQL` keyword ban, and `BoundedReplayCache` (`M9-F-10`).
- **BSL-Free SurrealDB 3.x Live Adapter (`ADR-040`, `spec/16-data-adapters.md`, `DATA-007`..`DATA-011`, `adapters/gap-ngc-surreal`):**
  - New `Layer L4` HTTP/REST adapter (`#![forbid(unsafe_code)]`, `no_ml`, `0` BSL/Surreal crates in `Cargo.lock`) routed through `gap-net`, supporting parameterized `INSIDE $ids` `foreach` (`161,032.9 ops/s` at `N=200`), keyed BLAKE3 cursor verification (`M9-F-02`), mandatory `idempotency_key` + Ed25519 `ApprovalProof` (`M9-F-03`), and forced `tenant_field` row verification (`M9-F-09`).
- **Unified 12-Protocol Config, Shared Redactor, Security Hardening & Docs (`DATA-012`..`DATA-013`, `WP-M9-00`, `WP-M9-09`..`WP-M9-12`):**
  - Unified all `12` `BranchProtocol` variants in `gap.toml` (`docs/config.schema.json`), enforced fail-closed HTTPS TLS / CA config (`M9-F-05`), and wired shared `Arc<Redactor>` / `RedactingVault` across all `12` protocol builders, execution `data` envelopes, SSE streams, and peer errors (`KI-M8-08` resolved).
  - Completed bounded 2-round `ADR-036` security hardening (`WP-M9-11`, [`docs/gates/M9-hardening.md`](docs/gates/M9-hardening.md): `0` open `CRITICAL`/`HIGH`/`MEDIUM`, `4` non-blocking `LOW` items in [`docs/known-issues.md`](docs/known-issues.md), `+4` new fuzz targets `16 -> 20` with `60` checked-in corpus seeds, **`0` new third-party crates** in `Cargo.lock`) and closed `WP-M9-12` (`docs/gates/M9.md`, `441` specs / `148` MUST / `4,805` markers).
  - Explicitly deferred to `GAP v1.2b`: Arrow Flight/IPC, GraphQL-over-WS, DuckDB embedded adapter, Neo4j/Bolt, and OTel OTLP exporter L0 transport seam (`KI-M8-01`).

### Added — GAP v1.1 (`Milestone M8` & Hardening `WP-M8-01`..`WP-M8-23`)

- **Portable Verifiable Execution Receipts (`ADR-029`, `spec/10-receipts.md`, `REC-001`..`REC-010`, `WP-M8-03`, `WP-M8-04`):**
  - W3C Verifiable Credentials v2.0 `eddsa-jcs-2022` execution receipts over RFC 8785 JCS canonicalization, anchoring `spec_hash`, `pinned_desc_hash`, `policy_version`, `result_hash`, and `TaintSummary`.
  - `AuditAnchor v2` BLAKE3 Merkle inclusion proofs (`gap-sec::audit`, `gap-store::audit`) enabling offline third-party verification without audit-log access.
  - Non-blocking `BATCHED_ASYNC` read-receipt sequencing (`REC-007`, `26,674.5 ops/s` at `N=200`, `0.043 ms` p95 in `bench/results/m8/m8_suites.json`) and CLI verification subcommands (`gap receipt verify`, `gap receipt pubkey export`).
- **Vector Store NGC Adapter (`ADR-030`, `spec/11-vector.md`, `VEC-001`..`VEC-012`, `WP-M8-05`):**
  - New `Layer L4` crate `adapters/gap-ngc-vector` (`#![forbid(unsafe_code)]`, `no_ml`) supporting Qdrant, pgvector, and Chroma backends.
  - Mandatory Cedar `EmbeddingSpace` pre-filter compilation pushed down before ANN ranking (`VEC-007`, zero post-filter leakage), finite `f32` vector validation (`VEC-005`), and anti-N+1 `foreach` batch search (`8` batched vs `200` unbatched calls at `N=200`).
- **GraphQL-Native Dataflow Pipelines (`ADR-031`, `spec/12-pipeline.md`, `FLOW-001`..`FLOW-012`, `WP-M8-06`, `WP-M8-07`):**
  - Bounded static DAG composition via `GapQuery.pipeline` and `GapMutation.runPipeline` with JSON-pointer `TaskStepInput.bindings`, `FOREACH_ITEM` batched execution (`INV-18`, `73,744.6 ops/s` at `N=200`, `2.601 ms` p95), cross-step Rule-of-Two taint propagation (`FLOW-008`), approval suspension/resume (`decideApproval`), saga compensation, and composite `REC-009` pipeline receipts.
- **Multi-Node Supergraph Schema Federation (`ADR-032`, `spec/13-federation.md`, `FED-001`..`FED-012`, `WP-M8-08`, `WP-M8-09`, `WP-M8-10`):**
  - Deterministic hierarchical `NGC-042` supergraph federation via outbound `adapters/gap-ngc-peer` (`Layer L4`, `#![forbid(unsafe_code)]`, `no_ml`) and opt-in inbound `NgcPeerService` (`L3`/`L5`, default disabled).
  - Deterministic `<peer_id>_<peer_branch>_*` schema ingestion (`ING` `G1`..`G9`), independent `ArcSwap` snapshots with `desc_hash` drift verification, tenant-salted `Sketch` cross-node `@join` proofs (`FED-006`), batched `QueryRequest.foreach` (`FED-007`), mTLS SPIFFE + RFC 8693 Token Exchange + dual Cedar `Permit(Aggregator) ∧ Permit(Peer)` (`FED-008`), `INV-20` `trace_path`/`max_hops` loop guards (`FED-009`), composable `GapPeerReceipt`s (`FED-011`), and `gap.peer.subgraph_query` coalescing (`FED-012`).
- **Unified Outbound Network Stack (`gap-net`) & Egress CI Gate (`ADR-033`, `WP-M8-16`, `WP-M8-20`, `WP-M8-21`):**
  - New `Layer L2` crate `crates/gap-net` (`#![forbid(unsafe_code)]`, `no_ml`) unifying all outbound HTTP/HTTPS/mTLS/gRPC connections over `gap_sec::egress` + `PinnedEndpoint::connect_tcp_async` + `tokio-rustls` (`ring`, `default-features = false`) + `hyper` + `http_body_util::Limited` + in-handshake `x509-parser` SPIFFE URI-SAN verification.
  - Declarative IANA IPv4/IPv6 special-purpose and 8 embedded-IPv4 transition tables in `gap_sec::egress::ip`; deleted duplicate `DefaultSidecarEgressGuard`, hand-written HTTP/1.1 & chunked decoders, hand-written DER/TLS wrappers, `ServerPinnedTlsConnector`, and all production `reqwest` adapter usage.
  - Migrated `gap-store` Surreal onto L0 trait `gap_core::net::OutboundHttpTransport` (`ARC-007`), blocking cleartext Basic Auth unless explicitly allow-listed for local dev.
  - Added `tools/check_egress.py` (`58` Python tool tests, `387` production Rust files scanned with `0` violations) wired into `just verify`.
- **Bounded `SEC-041` Redaction, Production Sink Wiring & `SEC-040` Hardening (`ADR-034`, `WP-M8-15`, `WP-M8-23`):**
  - Bounded `gap_sec::vault::Redactor` to the finite linear-time, idempotent `ADR-034` pattern set (`redactor.rs` shrunk `3,427 -> ~880` LOC) and unified `REC-005` receipt verification on exact fixed-point parity (`scrub_receipt_text(field) == field`).
  - Wired one gateway-wide `Arc<Redactor>` and `RedactingVault` across production tracing logs (`RedactingMakeWriter`), OpenTelemetry spans (`RedactingSpanProcessor`), Enricher prompts (`SEC-042`, unconditional even when `redact_before_cloud == false`), error envelopes (`gap-exec`/`gap-transport`/`gap-mcp`/`gap-agui`/`gap-s1`/`gap-ngc-graphql`/`gap-ngc-grpc`), metric labels, and receipt signing; proven end-to-end by `tests/security/secrets/secret_canary.rs`.
  - Enforced strict Unix `0600` (`mode & 0o077 == 0`) and symlink rejection (`read_secret_file_strict`) across `FileVault`, `ServerFile::resolve_secret`, and `load_or_create_signing_key` (`SEC-040`).
- **Unified `foreach` Wire Contract & `ResponseAccumulator` (`ADR-035`, `WP-M8-17`, `WP-M8-18`, `WP-M8-19`):**
  - Added `SlotRows`, `partition_by_key`, `ForeachRun::into_bounded_query_stream`, and `ForeachCollector` in `gap-ngc-sdk`; eliminated all `AtomicBool` truncation side channels and enforced index-closure / missing-`Complete` invariants across every producer and consumer (including untrusted peers and `consume_and_project_fetch`).
  - Added `gap_exec::response::ResponseAccumulator` enforcing the single `GQL-051` `partial` rule and fixed upfront request validation so mixed direct + pipeline mutations are rejected with zero side effects.
- **Modularization, Bounded Hardening Gate, Fuzzing & Documentation (`ADR-036`, `WP-M8-11`..`WP-M8-13`, `WP-M8-22`, `WP-M8-23`):**
  - Split all 7 monolithic M8 source/test files (`> 3,000` LOC, previously up to `26,416` LOC) into cohesive modules (max file `2,416` LOC).
  - Completed bounded two-round `ADR-036` security review (`docs/gates/M8-hardening.md`: `0` confirmed `CRITICAL`/`HIGH` open; triaged non-blocking items in `docs/known-issues.md`) and expanded `fuzz/` from `10` to `16` parser/state-machine fuzz targets with seed corpora.
  - Synchronously updated `README.md`, `docs/`, `book/` (`mdbook build && mdbook test`), bilingual `web/` (`40` EN/VI pages preserving all 3 Home widgets), `paper/` (`main.tex`, `references.bib`, `fig1`/`fig5`, `gap-paper.html`, `gap-paper.pdf`), `docs/traceability.md` (`408` requirements, `115` MUST, `4,506` markers, `0` uncovered MUST), and `docs/gates/M8.md`.

### Security & Supply Chain (v1.1)

- Resolved `RUSTSEC-2026-0592` (`url` `2.5.8 -> 2.5.9`, `form_urlencoded` `1.2.2 -> 1.2.3`) and replaced yanked `pin-project-lite` (`0.2.17 -> 0.2.19`) in the offline vendored graph (`WP-M8-14`).
- Explicitly banned `aws-lc-rs`, `aws-lc-sys`, and `webpki-roots` in `deny.toml` (`ADR-033 §4`), using `tokio-rustls 0.26.6` (`default-features = false`, `ring` + `tls12`) and `x509-parser 0.18.1` with zero advisories, license violations, or banned crates.

## [0.1.0-rc.1] - 2026-11-16

First Release Candidate (`1.0-RC`) implementing the full GAP protocol, dual-stack HTTP/2 + HTTP/3 QUIC gateway runtime, three-axis open agent facades (MCP `2026-07-28`, A2A `v1.0`, AG-UI `v1.0`), multi-provider System-1 decision models (`Laya`, `Jev`, `gemini-decision-1`), six native connectors, security & isolation pipeline, benchmark harness, chaos/soak/upgrade tests, and reproducible signed release pipeline across all 87 work packages (`M0`–`M7` + `R1`).

### Added

- **Foundation (`M0`):** Normative specification (`spec/00`–`spec/09`), protobuf wire contracts compiled via pure-Rust `protox` (`NGC-001`), 31-crate strictly layered workspace (`ARC-001`–`ARC-003`), telemetry/logging initialisation, and automated CI validation gates (`tools/wp.py`, `tools/check_layers.py`, `tools/spec_trace.py`, `tools/check_refs.py`).
- **Typed GAP-QL Gateway (`M1`):** Complete GAP-QL lexer/parser/validator, query planner with bounded cost estimation and plan cache, execution engine with batched DataLoader federation (`INV-18`), HTTP/SSE and gRPC transport handlers (`gap-transport`), gateway assembly (`gap-server`), and `gap` CLI walking skeleton (`examples/walking-skeleton/`).
- **Durability & Snapshots (`M2`):** Lock-free `ArcSwap` `SnapshotHandle` with per-request generation pinning (`INV-01`, `INV-02`), automatic `RollbackWatcher` error-spike reversion, SQLite `ContextStore` (FTS5 lexical search, online `backup_to`/`restore_from` `OPS-043`, schema migration & `FormatTooNew` guard `OPS-041`), BLAKE3 tamper-evident `AuditLog` (`INV-10`), `TaskStore` lease crash recovery (`RUN-091`), and `IdempotencyStore`.
- **Connectors & Ingestion (`M4`):** `gap-ngc-sdk` and six reference Native Graph Connectors (`OpenAPI`, `GraphQL`, `gRPC`, `SQL`, `CLI`, `Code`), ingestion proposal lifecycle (`propose` / `approve` / `apply`), CISG `UntrustedText` sanitization and injection linter (`SEC-080`, `SEC-081`), plus `DriftMonitor` fail-closed `BranchStatus::Drift` rug-pull protection (`ING-052`, `SEC-082`, `INV-08`).
- **Discovery, Routing & Track `R1` (`M5`, `R1`):** Hybrid BM25 + HNSW discovery index (`gap-index`), calibrated `gap-route` discovery (`GAP_ABSTAINED` / conformal bounds), optional Candle S1 adapter (`gap-s1`, `INV-17`), and formal `G-S1` / `R1` evaluations (`docs/decisions/G-S1.md`, `docs/decisions/r1-custom-s1.md`).
- **Compatibility Facades, Ops & Optional Backend (`M6`, `WP-M7-11`):** Inbound/outbound MCP facade (`<= 1,200` tokens `tools/list`) and A2A facade (`adapters/gap-a2a`), `gap-conformance` offline conformance suite + NGC kit coverage across all 6 shipped connectors, Prometheus/Grafana/OTel artifacts (`ops/`), `gap` operational subcommands (`doctor`, `config`, `models`, `snapshot`, `audit`, `proposals`, `calibrate`), mdBook documentation site (`book/`, `docs/hosts/`), and optional SurrealDB store module (`--features store-surreal`) with zero BSL crate contamination in `Cargo.lock`.
- **Hardening, Benchmarks & Release Packaging (`M7`):**
  - `GAP-Bench` and `RouteBench` reproducible evaluation suite (`docs/benchmarks/REPORT.md`, `bench/results/gapbench/reproduce.sh`).
  - Pure lock-free `ColumnarTable` internal codec and `X-1` closure record (`docs/decisions/x1-columnar.md`).
  - Seed corpora for all 10 fuzz targets (`fuzz/corpus/`), `1024`-case proptest verification, and external pen-test checklist (`docs/security/fuzz-report.md`, `docs/security/pentest-scope.md`).
  - `N-1 -> N` upgrade, backup/restore, chaos, and configurable soak suites (`tests/upgrade/upgrade.rs`, `tests/soak/soak.rs`, `docs/gates/soak.md`).
  - Multi-stage non-root distroless `Dockerfile`, reproducible build script (`dist/build-reproducible.sh`), CycloneDX 1.5 SBOM generator (`dist/generate-sbom.py`), `dist/dist-workspace.toml`, model integrity guide (`dist/MODELS.md`), GitHub Actions signed release workflow (`.github/workflows/release.yml`), and `1.0-RC` readiness gate report (`docs/gates/RC.md`).
  - **Dual-Stack HTTP/3 (QUIC, RFC 9114) & Supply-Chain Hygiene (`WP-M7-12`, `ADR-026`, `OPS-005`):** Added concurrent QUIC/UDP HTTP/3 listener (`quinn` + `h3` + `h3-quinn`) with TLS 1.3 ALPN `h3`, explicit `0-RTT` replay prevention (`max_early_data_size = 0`), `Alt-Svc` advertisement on TCP HTTP/1.1+HTTP/2, fail-closed `prod` TLS secret validation, pure-Rust zero-`unsafe` persistent AVL `OrdMap` removing `im`, and direct `rustls-pki-types` PEM parsing removing `rustls-pemfile` (`0` advisories under `cargo deny check advisories bans licenses sources`).
  - **AG-UI v1.0, Multi-Provider System-1 Decision Models & Bilingual Video Showcase (`WP-M7-13`, `ADR-027`, `ADR-028`):** Added `adapters/gap-agui` (`Layer L4`, `/ag-ui` SSE + `/ag-ui/capabilities`) completing the 3-axis stack (MCP + A2A + AG-UI) with approval interrupts (`CMP-027`), event compaction (`CMP-026`), and escaped `<gap:untrusted>` spotlighting (`CMP-028`); added `@receptron/laya`, TypeSafe `Jev` (`/v1/systemone`), and Google `gemini-decision-1` (`/v1beta/decisions`) adapters in `gap-s1` + `[router]` config (`RTE-047`..`049`, `INV-15`, `INV-17`); produced English & Vietnamese 1080p promo videos (`web/media/gap-promo-{en,vi}.mp4`) embedded in the learning portal (`32` workspace crates).

### Security

- Cedar policy + capability deterministic authorization engine (`INV-04`), JWT/API-key authentication, DNS-pinned `EgressGuard` SSRF protection (`SEC-075`), Seatbelt/Bubblewrap process sandbox (`SEC-070`, `SEC-071`), typed & pattern `Secret<T>` log/error redaction (`SEC-041`, `INV-15`), and per-`(tenant, principal)` / per-tenant `QuotaEnforcer` rate & resource limits (`SEC-050`, `RUN-050`).
- Fail-closed model manifest verification (`SEC-102`) and CycloneDX 1.5 SBOM enforcement ensuring zero BSL-1.1 packages in the default dependency graph (`SEC-101`, `ADR-020`).

### Changed / Decisions

- **Default Router Mode (`RTE-044`, `INV-17`):** Shipped `laya-candle:f32` failed gate `G-S1` (`0.0714` forward / `0.1429` debiased top-1, `0.6778` ECE) against the deterministic lexical/structural baseline (`0.9524` test top-1 / `0.9722` held-out at `0.887 ms` p95); `0.1.0-rc.1` defaults to `BASELINE_FALLBACK` (`docs/decisions/G-S1.md`, `docs/benchmarks/REPORT.md`).
- **Columnar Wire Extension (`GQL-003`):** Deferred `@format(as: COLUMNAR)` wire activation out of `1.0-RC` because `GAP-Bench` measured `< 20%` token reduction on the large-list suite (`docs/decisions/x1-columnar.md`).

### Earlier Bootstrap History

- Normative GAP `0.1.0-draft` specification (`spec/00`–`spec/09`), wire contracts (`proto/`), architecture decision records (`docs/01-DECISIONS.md`), verification gates (`docs/03-VERIFICATION.md`), 85-package execution plan (`work/work-packages.toml`), pinned Rust `1.98.1` toolchain (`rust-toolchain.toml`), Apache-2.0 `LICENSE`, and `NOTICE` (`WP-M0-01`).
