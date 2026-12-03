# GAP-Bench v1 Baseline Results (`ADR-021`, `CMP-008`, `RTE-034`)

Measured in-process end-to-end comparison between **Direct-MCP** (loading all `N` tool schemas into prompt context, plus filesystem grep/read loops for code navigation) and the **GAP MCP `2026-07-28` Facade** (`McpFacade` over `TransportEngine`, `ExecLayer`, `RouteDiscoveryService`, and `SqliteContextStore`).

## Environment & Provenance

- **Git commit:** `2a511b1`
- **Host platform:** `macos/x86_64` (`release` profile)
- **Agent driver:** `scripted`
- **N-sweep:** `[10, 50, 200]`
- **Token estimators:** Primary `GQL-022` `ceil(utf8_bytes / 3.6)`; secondary `ceil(utf8_bytes / 4)`. Cached token accounting bills `1.25x` cold prefix write amortized over suite tasks + `0.10x` cached prefix read per round-trip + `1.0x` dynamic turn tokens.

## Gate Verdicts

| Gate | Criterion | Measured | Verdict |
|---|---|---|---|
| `G-F1` (`CMP-008`) | `gap_tools_list <= 1,200` tokens across `N` | max `651` (`GQL-022`), `586` (`ceil/4`) | **PASS** |
| `G-C1` (M2) | `code_graph` tokens `<= 15%` of file-scan at `>=` accuracy | `0.84%` uncached (`1.000` vs `1.000` accuracy) | **PASS** |
| `__search` Recall@10 (M2) | `recall@10 >= 0.95` across `N` | min `1.0000` | **PASS** |
| `__search` Latency (M2) | `p95 <= 40.0 ms` across `N` | max `1.755 ms` | **PASS** |

## Discovery & Schema Footprint Scaling (`tools/list`, `__metaGraph`, `__search`)

| `N` Tools | Branches | GAP `tools/list` (`GQL-022`) | Direct-MCP `tools/list` (`GQL-022`) | `__metaGraph` Tokens | `__search` Recall@10 | `__search` p50 (ms) | `__search` p95 (ms) |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 10 | 2 | 651 | 1904 | 58 (2 br) | 1.0000 | 0.524 | 1.246 |
| 50 | 5 | 651 | 10066 | 140 (5 br) | 1.0000 | 0.777 | 1.009 |
| 200 | 20 | 651 | 40586 | 558 (20 br) | 1.0000 | 1.411 | 1.755 |

## End-to-End Task Suites (`Direct-MCP` vs `GAP-Facade`)

| Suite | `N` | Direct 1st-Call Prompt | GAP 1st-Call Prompt | Direct Uncached / Succ | GAP Uncached / Succ | Reduction | Direct Cached / Succ | GAP Cached / Succ | Round-Trips (D / G) | Success (D / G) | Latency p50/p95 ms (G) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `api_lookup` | 10 | 1942.3 | 2829.1 | 2041.6 | 5823.0 | 0.35x (285.2%) | 547.2 | 4691.9 | 1.0 / 2.0 | 100% / 100% | 1.195 / 2.247 |
| `cross_branch_join` | 10 | 1956.0 | 4099.0 | 8891.8 | 8517.9 | 1.04x (95.8%) | 2200.5 | 7383.7 | 4.0 / 2.0 | 100% / 100% | 1.900 / 2.104 |
| `api_lookup` | 50 | 10104.7 | 2846.6 | 10205.5 | 5859.5 | 1.74x (57.4%) | 2385.2 | 4728.0 | 1.0 / 2.0 | 100% / 100% | 3.251 / 3.584 |
| `cross_branch_join` | 50 | 10118.0 | 4114.0 | 41539.8 | 8547.9 | 4.86x (20.6%) | 6740.7 | 7413.7 | 4.0 / 2.0 | 100% / 100% | 3.864 / 4.014 |
| `api_lookup` | 200 | 40624.4 | 2850.2 | 40724.3 | 5865.5 | 6.94x (14.4%) | 9251.2 | 4734.9 | 1.0 / 2.0 | 100% / 100% | 10.599 / 11.527 |
| `cross_branch_join` | 200 | 40638.0 | 4114.0 | 163619.8 | 8547.9 | 19.14x (5.2%) | 23717.4 | 7413.7 | 4.0 / 2.0 | 100% / 100% | 10.498 / 10.707 |
| `code_graph` | 24 | 700.0 | 759.0 | 141681.3 | 1187.4 | 119.32x (0.8%) | 137810.4 | 660.4 | 11.0 / 1.0 | 100% / 100% | 1.507 / 3.660 |

## M8 Capability Gate Verdicts (`WP-M8-11`)

| Capability | Invariants | Verdict |
|---|---|---|
| Execution Receipts (`eddsa-jcs-2022` + Merkle v2) | `REC-001`, `REC-002`, `REC-004` | **PASS** |
| Non-Blocking Read Sequencing (`BATCHED_ASYNC`) | `REC-007`, `INV-02` | **PASS** |
| Vector NGC Adapter (Cedar Pre-Filter + `foreach`) | `VEC-007`, `VEC-008`, `INV-18` | **PASS** |
| Dataflow Pipeline (`FOREACH_ITEM` + Rule-of-Two) | `FLOW-006`, `FLOW-008`, `INV-18` | **PASS** |
| Supergraph Federation (`foreach` + `INV-20` + Sketch) | `FED-006`, `FED-007`, `FED-009`, `FED-012`, `INV-20` | **PASS** |

## M8 Deterministic Suites (`Receipts`, `Vector`, `Pipeline`, `Federation`)

| Suite | `N` | Workload | Ops | p50 (ms) | p95 (ms) | p99 (ms) | Throughput (ops/s) | Upstream Calls (Batched / Unbatched) | Round-Trips (B / U) | Verdict |
|---|---:|---|---:|---:|---:|---:|---:|---:|---:|---|
| `receipts` | 10 | `vc_eddsa_jcs_2022_and_merkle_v2` | 10 | 2.468 | 2.751 | 2.751 | 395.4 | 0 / 0 | 1 / 1 | **PASS** |
| `receipts` | 10 | `nonblocking_batched_async_vs_sync_read_receipts` | 10 | 0.034 | 0.086 | 0.086 | 23222.6 | 1 / 10 | 1 / 1 | **PASS** |
| `receipts` | 50 | `vc_eddsa_jcs_2022_and_merkle_v2` | 50 | 2.459 | 2.697 | 2.762 | 402.7 | 0 / 0 | 1 / 1 | **PASS** |
| `receipts` | 50 | `nonblocking_batched_async_vs_sync_read_receipts` | 50 | 0.033 | 0.036 | 0.073 | 27805.9 | 1 / 50 | 1 / 1 | **PASS** |
| `receipts` | 200 | `vc_eddsa_jcs_2022_and_merkle_v2` | 200 | 2.537 | 2.727 | 3.071 | 390.2 | 0 / 0 | 1 / 1 | **PASS** |
| `receipts` | 200 | `nonblocking_batched_async_vs_sync_read_receipts` | 200 | 0.035 | 0.043 | 0.070 | 26674.5 | 1 / 200 | 1 / 1 | **PASS** |
| `vector` | 10 | `cedar_prefilter_and_foreach_batch_search` | 30 | 1.339 | 1.741 | 1.741 | 6723.5 | 1 / 10 | 1 / 10 | **PASS** |
| `vector` | 50 | `cedar_prefilter_and_foreach_batch_search` | 150 | 4.843 | 5.001 | 5.001 | 10280.7 | 2 / 50 | 1 / 50 | **PASS** |
| `vector` | 200 | `cedar_prefilter_and_foreach_batch_search` | 600 | 18.249 | 18.407 | 18.407 | 11043.6 | 8 / 200 | 1 / 200 | **PASS** |
| `pipeline` | 10 | `foreach_item_batched_and_rule_of_two` | 30 | 0.295 | 0.602 | 0.602 | 23395.0 | 1 / 10 | 1 / 10 | **PASS** |
| `pipeline` | 50 | `foreach_item_batched_and_rule_of_two` | 150 | 0.755 | 0.928 | 0.928 | 57497.9 | 2 / 50 | 1 / 50 | **PASS** |
| `pipeline` | 200 | `foreach_item_batched_and_rule_of_two` | 600 | 2.540 | 2.601 | 2.601 | 73744.6 | 8 / 200 | 1 / 200 | **PASS** |
| `federation` | 10 | `peer_foreach_batch_inv20_sketch_and_coalesce` | 30 | 0.990 | 0.992 | 0.992 | 10365.3 | 1 / 10 | 1 / 10 | **PASS** |
| `federation` | 50 | `peer_foreach_batch_inv20_sketch_and_coalesce` | 150 | 3.142 | 3.172 | 3.172 | 15908.6 | 2 / 50 | 1 / 50 | **PASS** |
| `federation` | 200 | `peer_foreach_batch_inv20_sketch_and_coalesce` | 600 | 9.889 | 11.023 | 11.023 | 19574.6 | 8 / 200 | 1 / 200 | **PASS** |
