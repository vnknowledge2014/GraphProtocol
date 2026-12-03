# GAP — Graph Agent Protocol

> **Languages:** **English** · [Tiếng Việt (README.vi.md)](README.vi.md)

**Graph Agent Protocol (GAP)** is an Apache-2.0 (`Copyright 2026 Duy Đức Nguyễn (Infinite Agent Labs)`), strongly typed GraphQL-profile gateway and zero-trust governance runtime unifying heterogeneous AI agent backends (OpenAPI REST, GraphQL subgraphs, gRPC, SQL, CLI tools, AST code/doc graphs, external vector stores, federated GAP peer supergraphs, external MCP servers, A2A peer tasks, and AG-UI v1.0 frontends) behind **progressive disclosure**, **batched federation**, **static dataflow pipelines**, **portable W3C VC v2.0 execution receipts**, **dual-stack HTTP/2 + HTTP/3 (QUIC) transport**, **multi-provider System-1 decision models (`Laya`, `Jev`, `gemini-decision-1`)**, **deterministic Cedar authorization**, and **wait-free immutable snapshots**.

**Status (`v1.1` / Milestone M8 + Post-M8 Hardening · `2026-12-03`):** **`109 / 110` work packages complete** (`M0`–`M7`, `R1`, `WP-M8-01`..`WP-M8-12`, and hardening wave `WP-M8-14`..`WP-M8-23` complete; final M8 release gate `WP-M8-13` next), verified end-to-end (`408` spec requirements / `115` MUST / `4,506` test markers across `spec/00`–`spec/13`, `35` layered Rust workspace crates, `8` Native Graph Connectors, `16` CLI subcommands, `16` parser/state-machine fuzz targets, `387` production Rust files with `0` egress violations, `0` confirmed `CRITICAL`/`HIGH` security findings in [`docs/gates/M8-hardening.md`](docs/gates/M8-hardening.md), and `0` `RUSTSEC` advisories via owned AVL `OrdMap`). Canonical repo: [`github.com/vnknowledge2014/GraphProtocol`](https://github.com/vnknowledge2014/GraphProtocol) · Live Docs & Lab (EN / VI), Promo Videos & Paper: [English Docs](https://vnknowledge2014.github.io/GraphProtocol/) · [Vietnamese Docs](https://vnknowledge2014.github.io/GraphProtocol/vi/) ([`/vi.html`](https://vnknowledge2014.github.io/GraphProtocol/vi.html)) · [`/llms.txt`](https://vnknowledge2014.github.io/GraphProtocol/llms.txt) · [Paper HTML](https://vnknowledge2014.github.io/GraphProtocol/paper/gap-paper.html) · [English Video](web/media/gap-promo-en.mp4) · [Vietnamese Video](web/media/gap-promo-vi.mp4).

---

## What Is New in GAP `v1.1` (`M8` + Hardening `ADR-029`..`ADR-036`)

1. **Portable Execution Receipts (`REC-001`..`REC-010`, `ADR-029`):** Opt-in W3C Verifiable Credentials v2.0 JSON-LD receipts signed strictly via Data Integrity `eddsa-jcs-2022`, paired with `AuditAnchor` v2 BLAKE3 Merkle inclusion proofs, non-blocking `BATCHED_ASYNC` read sequencing (`INV-02`), and offline verification via `gap receipt verify` & `gap receipt pubkey export`.
2. **Typed Vector Store NGC Adapter (`VEC-001`..`VEC-012`, `ADR-030`):** Zero-ML (`ARC-002`) `adapters/gap-ngc-vector` driver supporting Qdrant, PostgreSQL `pgvector`, and Chroma with mandatory Cedar `EmbeddingSpace` pre-filters pushed down *before* ANN `topK` ranking (`INV-05`, `INV-09`), finite `f32` validation, and `QueryRequest.foreach` batching (`INV-18`).
3. **GraphQL-Native Static Dataflow Pipelines (`FLOW-001`..`FLOW-012`, `ADR-031`):** Bounded, acyclic static DAG composition via `GapQuery.pipeline`, `GapMutation.runPipeline`, and `TaskStepInput.bindings` (RFC 6901 JSON Pointer bindings, zero scripting/loops), `FOREACH_ITEM` anti-N+1 batching, cross-step Rule-of-Two taint tracking immune to `contextId` rotation, optional `saga: true` compensation, and `REC-009` composite pipeline receipts.
4. **Multi-Node Supergraph Schema Federation (`FED-001`..`FED-012`, `ADR-032`):** Deterministic `NGC-042` hierarchical federation via `adapters/gap-ngc-peer` and opt-in inbound `NgcPeerService`, tenant-salted `Sketch` proofs for cross-node `@join`s, `QueryRequest.foreach` batching, mTLS SPIFFE + RFC 8693 Token Exchange (zero bearer passthrough) + dual Cedar `Permit(Aggregator) ∧ Permit(Peer)`, and `INV-20` loop guards.
5. **Post-M8 Architectural Hardening (`ADR-033`..`ADR-036`, `WP-M8-14`..`WP-M8-23`):**
   - **Unified L2 `crates/gap-net` (`ADR-033`):** Single outbound HTTP/gRPC stack (`hyper` + `tokio-rustls` `ring` + `x509-parser` in-handshake SPIFFE pin, `http_body_util::Limited`), single declarative IANA + embedded-IPv4 `gap_sec::egress` guard, and `tools/check_egress.py` CI gate (`0` violations across `387` production files).
   - **Bounded `SEC-041` Redaction & Strict `0600` Secrets (`ADR-034`):** Linear-time idempotent `Redactor` wired into every production sink (logs, OTel traces, errors, metrics, Enricher inputs, `RedactingVault`), fixed-point `REC-005` receipt verification, and symlink-rejecting `0600` secret file enforcement (`SEC-040`).
   - **Single Foreach & Response Contract (`ADR-035`):** Shared `ForeachCollector` + `SlotRows` + `into_bounded_query_stream` across all producers/consumers (including untrusted peers) and single `ResponseAccumulator` (`GQL-051`) with validate-before-execute.
   - **Bounded Two-Round Security Review (`ADR-036`):** Independent Round 2 gate verdict **`PASS`** (`0` confirmed `CRITICAL`/`HIGH` open, `16` fuzz targets audited; non-blocking items in [`docs/known-issues.md`](docs/known-issues.md)).

---

## Measured Highlights (`1.0-RC` & `v1.1` / `M8`, `ADR-021`)

| Dimension | Measured Value | Evidence Artifact |
|---|---|---|
| Static MCP `2026-07-28` schema cost | **`651` tokens** constant for `N in {10..1,000}` (vs `203,421` Direct-MCP at `N=1,000`) | [`docs/benchmarks/REPORT.md`](docs/benchmarks/REPORT.md) |
| Cross-branch join token reduction (`N=1,000`) | **`99.0%`** uncached (`95.34x`) · **`93.5%`** cached (`15.42x`) · turns `4 -> 2` | [`bench/results/gapbench/baseline.json`](bench/results/gapbench/baseline.json) |
| Code-graph traversal (`24` symbols) | **`119.32x`** uncached · **`208.68x`** cached · turns `11 -> 1` | [`bench/results/gapbench/baseline.json`](bench/results/gapbench/baseline.json) |
| Honest negative crossover (`ADR-017`) | Direct-MCP wins flat `N=10` cached (`547` vs `4,692` tokens) and `N=50` cached (`2,385` vs `4,728`) | [`docs/benchmarks/REPORT.md`](docs/benchmarks/REPORT.md) |
| Deterministic router vs System-1 (`G-S1`) | Baseline **`95.24%`** test / **`97.22%`** held-out top-1 at **`0.887 ms`** p95 (`INV-17` fallback) | [`docs/decisions/G-S1.md`](docs/decisions/G-S1.md) |
| M8 Execution Receipts (`release`, `N=200`) | VC `eddsa-jcs-2022` + Merkle v2: **`2.537 ms`** p50 (**`390.2 ops/s`**) · `BATCHED_ASYNC`: **`0.035 ms`** p50 (**`26,674.5 ops/s`**, `1` vs `200` flushes) | [`bench/results/m8/m8_suites.json`](bench/results/m8/m8_suites.json) |
| M8 Vector NGC (`release`, `N=200`) | Cedar pre-filter + `foreach`: **`18.249 ms`** p50 (**`11,043.6 ops/s`**), **`8` vs `200`** calls (`1` vs `200` RTs) | [`bench/results/m8/m8_suites.json`](bench/results/m8/m8_suites.json) |
| M8 Dataflow Pipeline (`release`, `N=200`) | `FOREACH_ITEM` + Rule-of-Two: **`2.540 ms`** p50 (**`73,744.6 ops/s`**), **`8` vs `200`** calls (`1` vs `200` RTs) | [`bench/results/m8/m8_suites.json`](bench/results/m8/m8_suites.json) |
| M8 Supergraph Federation (`release`, `N=200`) | Peer `foreach` + `INV-20` + `Sketch`: **`9.889 ms`** p50 (**`19,574.6 ops/s`**), **`8` vs `200`** calls (`1` vs `200` RTs) | [`bench/results/m8/m8_suites.json`](bench/results/m8/m8_suites.json) |
| Live cold start / RSS / TCP + HTTP/3 QUIC / `SIGKILL` | **`1,055 ms`** boot · **`9.32 MiB`** idle · **`1,064 req/s`** TCP (`11.54 ms` p95) · **`5,013 req/s`** HTTP/3 QUIC (`2.36 ms` p95, `0-RTT` off, `0` errs) · **`28.86 ms`** `kill -9` recover | [`bench/results/ga_local/report.json`](bench/results/ga_local/report.json) |

---

## Workspace Architecture (`35` Layered Crates, `ARC-001` / `ARC-002`)

| Layer | Crates | Role |
|---|---|---|
| **L0** | `gap-core` | Core domain types, `TenantScope`, owned pure-Rust AVL `OrdMap`, `TextRedactor` + OTel/tracing hooks, `Secret<T>`, config schema |
| **L1** | `gap-proto`, `gap-ql`, `gap-index`, `gap-store`, `gap-sec`, `gap-balance`, `gap-models` | Pure-Rust `protox`, `apollo-compiler` GAP-QL + pipeline AST, BM25/HNSW + visibility bitsets, SQLite (+ opt-in `store-surreal`), Cedar + `egress` + `SEC-041` redactor + W3C VC v2.0 receipts, lock-free P2C/EWMA, pinned model manifests |
| **L2** | `gap-net`, `gap-route`, `gap-plan`, `gap-ingest`, `gap-ngc-sdk` | Unified outbound HTTP/gRPC/TLS/SPIFFE stack (`ADR-033`), discovery router, deterministic planner + `PlanCache`, CISG/drift/proposals, `SlotRows` + `ForeachCollector` NGC SDK (`ADR-035`) |
| **L3** | `gap-snapshot`, `gap-exec`, `gap-s1` | Wait-free `ArcSwap` snapshots + `RollbackWatcher`, batched joins + Dataflow pipelines + `ResponseAccumulator`, optional S1 adapters (`Laya`, `Jev`, `gemini-decision-1`) |
| **L4** | `gap-transport`, `gap-mcp`, `gap-a2a`, `gap-agui`, `gap-ngc-{openapi,grpc,graphql,sql,cli,code,vector,peer}` | Dual-stack HTTP/2 + HTTP/3 QUIC transport, three-axis MCP/A2A/AG-UI facades, and all **8 Native Graph Connectors** (incl. `gap-ngc-vector` and `gap-ngc-peer`) |
| **L5–L6 / Dev** | `gap-server`, `gap-cli`, `gap-conformance`, `gapbench`, `routebench`, `enrichment-bench`, `gap-testkit` | Gateway assembly + `NgcPeerService`, **`16`-subcommand `gap` CLI** (incl. `gap receipt verify` / `pubkey export`), black-box conformance, benchmark harnesses, dev-only testkit |

---

## Quickstart & Local Verification

```bash
# 1. Run 5-minute walking skeleton (REST shop + MCP notes + GraphQL/MCP/AG-UI gateway)
./target/dist/gap config check examples/walking-skeleton/gap.toml
python3 examples/walking-skeleton/fixtures/rest_fixture.py --port 9101 &
python3 examples/walking-skeleton/fixtures/mcp_fixture.py --port 9102 &
./target/dist/gap serve --config examples/walking-skeleton/gap.toml

# 2. Export signing public key and verify a portable W3C VC v2.0 execution receipt offline (REC-010)
./target/dist/gap receipt pubkey export --config examples/walking-skeleton/gap.toml --out gateway.pub.pem
./target/dist/gap receipt verify receipt.json --pubkey gateway.pub.pem --anchor anchor-v2.json

# 3. Reproduce GAP-Bench (incl. M8 deterministic suites) & live GA local runtime drills
./bench/results/gapbench/reproduce.sh
cargo run --release -p gapbench --offline --locked -- --verify-results bench/results/m8
python3 dist/verify-ga-local.py

# 4. Validate specs, workspace layering, egress hygiene, traceability, and paper bundle
python3 tools/wp.py validate && python3 tools/check_layers.py && python3 tools/check_egress.py && python3 tools/spec_trace.py --strict
./paper/build-arxiv-bundle.sh
```

---

## Documentation, Specification & Academic Paper

| Resource | Location |
|---|---|
| **Bilingual Documentation, Learn & Academy Hub (40 EN/VI Pages)** | [`web/README.md`](web/README.md) · [`web/index.html`](web/index.html) (EN) · [`web/learn/graphql-and-gap-basics.html`](web/learn/graphql-and-gap-basics.html) · [`web/academy/index.html`](web/academy/index.html) · [`web/vi/index.html`](web/vi/index.html) (VI) · [`web/llms.txt`](web/llms.txt) · `python3 web/build_site.py` · `python3 web/serve.py --port 8787` |
| **Academic Paper (LaTeX / HTML / PDF / Markdown)** | [`paper/main.tex`](paper/main.tex) · [`paper/gap-paper.pdf`](paper/gap-paper.pdf) · [`paper/gap-paper.html`](paper/gap-paper.html) · [`docs/paper/GAP-PAPER.md`](docs/paper/GAP-PAPER.md) |
| **ASD-STE100 Aircraft Manual (Karpathy Style + Linter)** | [`docs/ste100/README.md`](docs/ste100/README.md) · `python3 dist/check-ste100.py` |
| **arXiv / Zenodo DOI Publication & Linux GA Playbook** | [`docs/paper/PUBLICATION-AND-GA-PLAYBOOK.md`](docs/paper/PUBLICATION-AND-GA-PLAYBOOK.md) · [`dist/set-author.py`](dist/set-author.py) |
| **Release & Hardening Gates (`1.0-RC` + `M8`)** | [`docs/gates/M8-hardening.md`](docs/gates/M8-hardening.md) · [`docs/known-issues.md`](docs/known-issues.md) · [`docs/gates/RC.md`](docs/gates/RC.md) · [`docs/traceability.md`](docs/traceability.md) |
| **Quickstart, Concepts, Connector, Security & Migration Guides** | [`docs/guides/quickstart.md`](docs/guides/quickstart.md) · [`docs/guides/concepts.md`](docs/guides/concepts.md) · [`docs/guides/connector-authoring.md`](docs/guides/connector-authoring.md) · [`docs/guides/security-hardening.md`](docs/guides/security-hardening.md) · [`docs/guides/operations.md`](docs/guides/operations.md) · [`docs/guides/migration.md`](docs/guides/migration.md) |
| **Normative Specification (`00`–`13`), ADRs (`001`–`036`) & Design Review** | [`spec/`](spec/) · [`docs/01-DECISIONS.md`](docs/01-DECISIONS.md) · [`docs/00-REVIEW.md`](docs/00-REVIEW.md) |
| **Wire Contracts & Work Packages (`110` WPs)** | [`proto/`](proto/) · [`work/work-packages.toml`](work/work-packages.toml) · [`work/status.toml`](work/status.toml) |

---

## How to Cite GAP

Standard software and paper citation metadata lives in [`CITATION.cff`](CITATION.cff) and [`.zenodo.json`](.zenodo.json). Author identity & repository URL are managed reproducibly across all citation, LaTeX, and notice files via:

```bash
python3 dist/set-author.py --check
```

`Copyright 2026 Duy Đức Nguyễn (Infinite Agent Labs)` · License: [Apache-2.0](LICENSE) · Provenance & Third-Party Notices: [`NOTICE`](NOTICE)
