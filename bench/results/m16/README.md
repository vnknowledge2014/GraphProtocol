# GAP-Bench M16 Capability Results (`GAP v1.3.0`, `ADR-021`, `WP-M16-07`)

- **Git commit:** `45528bf`
- **Platform:** `macos/x86_64` (`release` profile)
- **Deterministic seed:** `0x4741504D31360001`

> **HTTP/3 QUIC Note (`ADR-021`):** Dual-stack HTTP/3 over QUIC (`gap_transport::serve_http3`) continues to be verified via `crates/gap-transport/tests/http3.rs` and `crates/gap-server/tests/http3_dual_stack.rs` without adding extra QUIC client dependency edges to `bench/gapbench/Cargo.toml` or modifying `Cargo.lock`.

## M16 Gate Verdicts

| Gate | Criterion | Verdict |
|---|---|---|
| `transport_matrix` (`OPS-050`, `FED-020..021`) | Identical GraphQL/NGC execution across In-Process, UDS (`0700`/`0600`), Persistent Stdio, and Loopback HTTP/1.1 | **PASS** |
| `snapshot_cache_warm_startup` (`OPS-054`) | Warm BLAKE3-verified `SnapshotCache::load` faster than live `compose_with_active_joins` with fail-closed miss checks | **PASS** |
| `response_cache_offload` (`RUN-097..099`, `OPS-056`) | Moka `ResponseCache` read offload `>= 90%`, origin isolation, and `invalidate_branch` mutation purge | **PASS** |
| `distributed_store_cas` (`RUN-092..095`) | 4-trait `DistributedStore` multi-replica CAS concurrency (`4` & `8` replicas) + intact BLAKE3 audit chain | **PASS** |
| `multidoor_hot_toggle_drain` (`OPS-050`, `RUN-090`) | Concurrent load across UDS/HTTP/In-Process over shared `AppState` with `0` torn/failed in-flight requests | **PASS** |

## Suite 1 — Multi-Mode Transport Matrix (`OPS-050`, `FED-020..021`)

| Mode | Workload | Ops | p50 (us) | p95 (us) | p99 (us) | Mean (us) | Throughput (ops/s) | vs In-Process | Verdict |
|---|---|---:|---:|---:|---:|---:|---:|---:|---|
| `in_process` | `transport_engine_execute` | 500 | 1345.2 | 2334.9 | 2764.7 | 1440.1 | 690.7 | 1.00x | **PASS** |
| `local_uds_ipc` | `local_ipc_uds_ndjson` | 500 | 1385.9 | 2325.8 | 2754.9 | 1479.0 | 672.6 | 1.03x | **PASS** |
| `persistent_stdio` | `stdio_jsonrpc_duplex` | 500 | 319.9 | 539.9 | 647.0 | 338.2 | 2894.8 | 0.24x | **PASS** |
| `loopback_http1_keepalive` | `router_http1_keepalive` | 500 | 1614.2 | 2647.4 | 3583.3 | 1691.8 | 588.2 | 1.20x | **PASS** |

## Suite 2 — `SnapshotCache` Warm Startup (`OPS-054`)

| Ops | Branches | Joins | Live Compose p50/p95 (us) | Warm `SnapshotCache::load` p50/p95 (us) | Speedup | Cache Envelope (B) | Fail-Closed Checks | Verdict |
|---:|---:|---:|---:|---:|---:|---:|---|---|
| 16 | 4 | 1 | 4790.9 / 6126.8 | 1373.3 / 2249.6 | 3.5x | 14231 | PASS | **PASS** |
| 64 | 16 | 1 | 7424.4 / 9399.5 | 4864.5 / 6723.9 | 1.5x | 53442 | PASS | **PASS** |

## Suite 3 — `ResponseCache` Hit/Miss & DB Offload (`RUN-097..099`)

| Queries | Distinct | Uncached p50/p95 (us) | Cached p50/p95 (us) | Uncached / Cached ops/s | P95 Speedup | Upstream Calls (U / C) | DB Offload | Origin Iso / Invalidation | Verdict |
|---:|---:|---:|---:|---:|---:|---:|---:|---|---|
| 1000 | 8 | 1445.4 / 2302.0 | 468.9 / 977.4 | 655.2 / 1758.0 | 2.36x | 1000 / 8 | 99.2% | PASS / PASS | **PASS** |

## Suite 4 — `DistributedStore` 4-Trait Cluster CAS Throughput (`RUN-092..095`)

| Replicas | Workload | Ops | p50 (us) | p95 (us) | p99 (us) | Throughput (ops/s) | Dedup Hits | Audit Appends | Chain Verified | Verdict |
|---:|---|---:|---:|---:|---:|---:|---:|---:|---|---|
| 4 | `idempotency_cas_dedup` | 1000 | 17.8 | 136.5 | 210.7 | 90534.2 | 189 | 0 | PASS | **PASS** |
| 4 | `task_cas_lease` | 1000 | 21.3 | 150.2 | 343.9 | 79549.3 | 0 | 0 | PASS | **PASS** |
| 4 | `audit_hash_chain` | 1000 | 14.5 | 347.9 | 806.9 | 49478.7 | 0 | 1000 | PASS | **PASS** |
| 4 | `context_store_ops` | 1000 | 2301.0 | 8964.7 | 15009.8 | 1180.9 | 0 | 0 | PASS | **PASS** |
| 8 | `idempotency_cas_dedup` | 2000 | 74.0 | 274.5 | 424.8 | 77838.9 | 441 | 0 | PASS | **PASS** |
| 8 | `task_cas_lease` | 2000 | 109.6 | 311.2 | 543.6 | 58058.0 | 0 | 0 | PASS | **PASS** |
| 8 | `audit_hash_chain` | 2000 | 14.5 | 611.3 | 1963.1 | 55825.1 | 0 | 2000 | PASS | **PASS** |
| 8 | `context_store_ops` | 2000 | 8991.4 | 36374.9 | 57395.6 | 618.3 | 0 | 0 | PASS | **PASS** |

## Suite 5 — Multi-Door Hot-Toggle / Concurrent Drain (`OPS-050`, `RUN-090`)

| Toggle Cycles | Total Req | Succeeded | Torn / Failed | In-Proc / UDS / HTTP | p50 / p95 (us) | Throughput (ops/s) | Max Drain (ms) | Verdict |
|---:|---:|---:|---:|---:|---:|---:|---:|---|
| 3 | 300 | 300 | 0 | 126 / 100 / 74 | 2091.0 / 3432.7 | 2516.2 | 1.871 | **PASS** |
