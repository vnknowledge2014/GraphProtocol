# System Architecture and Operating Limits `[DESCRIPTIVE]`

## 1. Core Function

The GAP `gateway` unifies REST APIs, SQL databases, gRPC services, GraphQL subgraphs, CLI tools, code graphs, vector stores, and peer GAP nodes. Clients send `GAP-QL` requests over HTTP/1.1, HTTP/2, or HTTP/3 (QUIC). Clients can also call five MCP `facade` tools or stream `/ag-ui` events.

## 2. Three Architectural Planes

GAP separates runtime duties into three distinct planes across `35` layered Rust crates (`ARC-002`):

1. **Plane 1 — Deterministic Execution Plane:** Executes authentication, Cedar policies, query planning, static pipelines, batched joins, and `gap-net` outbound calls with zero ML models.
2. **Plane 2 — Progressive Discovery Plane:** Ranks candidate operations through `L0`, `L1`, and `L2` introspection behind `visibility bitset` filters (`INV-05`).
3. **Plane 3 — Zero-Trust Control Plane:** Stages connector `proposal` objects, pins description hashes, and swaps `snapshot` generations without locks (`INV-01`, `INV-02`).

> **NOTE:** An optional neural router (`gap-s1`) advises Plane 2 discovery only. It never touches typed execution or authorization (`INV-04`, `INV-17`).

## 3. Key System Mechanisms

### Progressive Disclosure (`GQL-020`–`GQL-022`, `CMP-008`)
The MCP `facade` exports five fixed tools (`gap_search`, `gap_describe`, `gap_query`, `gap_mutate`, `gap_task`). The `tools/list` response uses exactly `651` tokens regardless of catalog size (`N = 10` to `1,000` tools). Agents query `__metaGraph` first, search operations with `__search`, and expand selected types with `__type`.

### Batched Joins, Static Pipelines, and Lock-Free Reads (`INV-01`, `INV-02`, `INV-18`, `ADR-031`, `ADR-035`)
Each request pins one immutable `Arc<Snapshot>` upon arrival (`15 ns` load latency) and keeps that `generation` until exit. Zero `Mutex` or `RwLock` locks sit on the read path (`INV-02`). Every connector streams bounded `SlotRows` frames through one shared `ForeachCollector` contract (`ADR-035`). Static `dataflow pipeline` DAGs chain steps via `FOREACH_ITEM` batching, cross-step Rule-of-Two taint tracking, and one `ResponseAccumulator` (`FLOW-006`, `FLOW-008`, `GQL-051`).

### Execution Receipts, Vector Stores, Federation, and Hardening (`ADR-029`–`ADR-036`)
Opt-in `execution receipt` objects use W3C VC v2.0 `eddsa-jcs-2022` signatures and `AuditAnchor` v2 BLAKE3 Merkle proofs (`REC-001`, `REC-004`). Non-blocking `BATCHED_ASYNC` read sequencing keeps hot reads lock-free (`REC-007`, `INV-02`). Each `vector branch` pushes Cedar `EmbeddingSpace` pre-filters before ANN ranking (`VEC-008`). Each `peer supergraph` enforces mTLS SPIFFE, RFC 8693 Token Exchange, dual Cedar checks, and `INV-20` loop guards (`FED-008`, `FED-009`). All outbound HTTP and gRPC clients route through `gap-net` (`0` violations across `387` production files, `ADR-033`).

### Default Router Behavior and External System-1 Models (`RTE-044`, `RTE-047`, `RTE-048`, `G-S1`)
Shipped un-finetuned `laya-candle:f32` weights scored `14.29%` debiased top-1 accuracy at `73.85 ms` p95 on `RouteBench`. The deterministic BM25 plus structural baseline achieved `95.24%` test top-1 accuracy at `0.887 ms` p95. GAP runs on `BASELINE_FALLBACK` by default (`INV-17`). Operators can also attach optional `@receptron/laya`, `Jev`, or `gemini-decision-1` discovery routers under `[router]` without entering Plane 1 execution (`ARC-002`, `INV-17`).

## 4. Measured Operating Limits and Crossover Rules (`ADR-017`, `ADR-021`)

| Regime or Drill | Baseline / Unbatched | GAP Measured Value | Engineering Decision |
|---|---|---|---|
| `tools/list` schema at `N = 1,000` | `203,421` tokens (Direct-MCP) | `651` tokens | GAP holds `O(1)` prompt schema cost (`G-F1` pass) |
| Cross-branch join tokens (`N = 1,000`) | `814,959.8` uncached | `8,547.9` uncached (`0.010x`) | GAP saves `99.0%` uncached tokens (`93.5%` cached) |
| Code-graph comprehension (`24` symbols) | `141,681.3` uncached | `1,187.4` uncached (`0.008x`) | GAP cuts round-trips `11.0 -> 1.0` (`208.7x` cached gain) |
| Small flat cached catalog (`N = 10`) | `547.2` cached | `4,691.9` cached (`8.575x`) | Use Direct-MCP if token budget outweighs security governance |
| M8 receipts (`BATCHED_ASYNC`, `N = 200`) | `200` sync flushes | `0.035 ms` p50 · `26,674.5 ops/s` (`1` flush) | Zero blocking on read path (`REC-007`, `INV-02`) |
| M8 vector batch (`N = 200`, release) | `200` calls / `200` RTs | `18.249 ms` p50 · `8` calls / `1` RT | Cedar pre-filter + `INV-18` pass (`bench/results/m8/`) |
| M8 pipeline batch (`N = 200`, release) | `200` calls / `200` RTs | `2.540 ms` p50 · `8` calls / `1` RT | `73,744.6 ops/s` + Rule-of-Two pass (`FLOW-006`) |
| M8 peer federation (`N = 200`, release) | `200` calls / `200` RTs | `9.889 ms` p50 · `8` calls / `1` RT | `19,574.6 ops/s` + `INV-20` + `Sketch` pass (`FED-007`) |
| Cold start and idle memory (`gap serve`) | `—` | `1,055.03 ms` · `9.32 MiB` RSS | Passes `<= 2,000 ms` and `<= 600 MiB` local gates |
| Mixed TCP load (`800` reqs, `8` threads) | `—` | `1,063.6 req/s` · `11.544 ms` p95 · `0` errs | Meets `VER-032` ratio offline (`ga_local/report.json`) |
| Multiplexed HTTP/3 QUIC load (`8` conns, `800` reqs) | `—` | `5,013.1 req/s` · `2.364 ms` p95 · `0` errs | Zero `0-RTT` replay (`OPS-005`) |
| OS `SIGKILL` (`kill -9`) restart | `—` | `28.86 ms` to HTTP `200 /readyz` | Passes `<= 60,000 ms` recovery gate (`VER-051`) |
