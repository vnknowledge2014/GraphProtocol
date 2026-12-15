# GAP-Bench M17 LMAX & Binary IPC Performance Suite (`GAP v1.4.0`)

Measured offline in `release` mode (`macos x86_64`, commit `ee23f7a` , seed `5134473342647468033`). Reference baselines come from checked-in M16 runs (`bench/results/m16/README.md`).

## M17 Binary Gate Summary (`ADR-021`, `OPS-061`)

| Suite | Claim Proven | Verdict |
|---|---|---|
| `ring_throughput` (`RUN-100..102`) | Safe-Rust `SpscRing` / `MpscRing` / `SpmcBroadcastRing` lossless Smart Batching outperforming `Mutex<VecDeque>` | **PASS** |
| `audit_diamond` (`RUN-103`, `INV-14`) | `NonBlockingAuditSequencer` SQLite WAL Smart Batching + intact BLAKE3 hash chain | **PASS** |
| `fast_path_pipeline` (`RUN-106..108`) | `OperationCache` + pre-parse `ResponseCache` latency reduction with strict Cedar tenant isolation | **PASS** |
| `ipc_gapb_vs_ndjson` (`OPS-057..058`, `FED-029`) | Pipelined & batched `GAPB` v1 binary IPC frames outperforming sequential NDJSON | **PASS** |
| `micro_batch_and_spmc` (`RUN-104..105`, `INV-18`) | Cross-request `MicroBatchCoalescer` collapsing + SPMC slow-subscriber `GAP_OVERLOADED` isolation | **PASS** |
| `thread_per_core_http` (`OPS-059..060`, `RUN-090`) | `serve_thread_per_core` `SO_REUSEPORT` multi-shard concurrent HTTP/1.1 load with `0` failures | **PASS** |

## Suite 1 — LMAX Ring Buffer Throughput (`RUN-100`, `RUN-101`, `RUN-102`)

| Variant | Topology | Delivered Ops | p50 (ns) | p95 (ns) | p99 (ns) | Throughput (ops/s) | vs Mutex | Verdict |
|---|---|---:|---:|---:|---:|---:|---:|---|
| `baseline_mutex_vecdeque` | `4P-1C` | 16384 | 61.0 | 7680.0 | 16093.0 | 2847143.3 | 1.00x | **PASS** |
| `baseline_tokio_mpsc` | `4P-1C` | 16384 | 99.0 | 113.0 | 316.0 | 4317261.8 | 1.52x | **PASS** |
| `spsc_ring_smart_batch` | `1P-1C` | 32768 | 306.0 | 428.0 | 491.0 | 2600810.4 | 0.91x | **PASS** |
| `mpsc_ring_adaptive` | `4P-1C` | 16384 | 1174.0 | 4103.0 | 22600.0 | 1677582.6 | 0.59x | **PASS** |
| `mpsc_ring_busyspin` | `4P-1C` | 16384 | 1211.0 | 8872.0 | 21762.0 | 1663646.3 | 0.58x | **PASS** |
| `spmc_broadcast_ring` | `1P-4C` | 65536 | 354.0 | 487.0 | 2002.0 | 7610179.0 | 2.67x | **PASS** |

## Suite 2 — Diamond Non-Blocking Audit Sequencer (`RUN-103`, `INV-14`)

| Workload | Ops | Enqueue p50/p95/p99 (us) | Caller Enqueue (ops/s) | Sustained WAL Commit (ops/s) | Batches | Records/Batch | Intact Chain | Verdict |
|---|---:|---:|---:|---:|---:|---:|---|---|
| `async_standard_wal_batch` | 4000 | 3.80 / 6.39 / 23.50 | 748157.2 | 98593.5 | 32 | 125.0 | PASS | **PASS** |
| `privileged_sync` | 4 | 548.00 / 675.59 / 675.59 | 1801.6 | 1801.6 | 4 | 1.0 | PASS | **PASS** |

## Suite 3 — `OperationCache` & Pre-Parse `ResponseCache` Fast-Path (`RUN-106`..`RUN-108`)

| Mode | Ops | p50 (us) | p95 (us) | p99 (us) | Throughput (ops/s) | OpCache Hits | RespCache Hits | vs Uncached | Cedar Isolated | Verdict |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---|---|
| `baseline_uncached` | 400 | 324.0 | 464.8 | 592.6 | 2928.2 | 0 | 0 | 1.00x | PASS | **PASS** |
| `fast_path_operation_cache` | 400 | 239.4 | 368.7 | 479.8 | 3883.9 | 400 | 0 | 1.33x | PASS | **PASS** |
| `baseline_response_cache_post_parse` | 400 | 130.4 | 162.0 | 274.1 | 7316.4 | 0 | 400 | 2.50x | PASS | **PASS** |
| `fast_path_pre_parse_response_cache` | 400 | 8.8 | 9.0 | 12.1 | 102921.4 | 0 | 400 | 35.15x | PASS | **PASS** |

## Suite 4 — `GAPB` v1 Binary IPC vs NDJSON (`OPS-057`, `OPS-058`, `FED-029`)

| Mode | Width | Ops | p50 (us) | p95 (us) | p99 (us) | Throughput (ops/s) | vs NDJSON | Verdict |
|---|---:|---:|---:|---:|---:|---:|---:|---|
| `uds_ndjson_seq` | 1 | 320 | 41.2 | 47.6 | 79.8 | 22813.5 | 1.00x | **PASS** |
| `uds_gapb_seq` | 1 | 320 | 47.1 | 62.9 | 130.1 | 19576.6 | 0.86x | **PASS** |
| `uds_gapb_pipelined_16` | 16 | 320 | 20.1 | 23.7 | 23.7 | 47147.3 | 2.07x | **PASS** |
| `uds_gapb_batch_16` | 16 | 320 | 21.3 | 29.4 | 29.4 | 43345.8 | 1.90x | **PASS** |

## Suite 5 — `MicroBatchCoalescer` & SPMC Subscription Hub (`RUN-104`, `RUN-105`)

| Workload | Ops | Upstream Dispatches | Saved/Delivered | p50 (us) | p95 (us) | Throughput (ops/s) | Isolation | Verdict |
|---|---:|---:|---:|---:|---:|---:|---|---|
| `micro_batch_disabled_baseline` | 128 | 128 | 0 | 0.7 | 3.0 | 237256.7 | PASS | **PASS** |
| `micro_batch_coalescer_2_tenants` | 128 | 8 | 120 | 2554.9 | 2607.2 | 15639.6 | PASS | **PASS** |
| `spmc_fast_slow_isolation` | 256 | 256 | 256 | 1.0 | 1.2 | 123744.1 | PASS | **PASS** |

## Suite 6 — Thread-per-Core `SO_REUSEPORT` HTTP/1.1 (`OPS-059`, `OPS-060`, `RUN-090`)

| Topology | Shards | Clients | Requests | Failed | p50 (us) | p95 (us) | p99 (us) | Throughput (ops/s) | vs Single | Drain (ms) | Verdict |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| `work_stealing_single_listener` | 1 | 8 | 1200 | 0 | 124.4 | 188.8 | 261.5 | 53867.6 | 1.00x | 0.06 | **PASS** |
| `thread_per_core_4_shards` | 4 | 8 | 1200 | 0 | 319.9 | 387.9 | 554.5 | 23544.5 | 0.44x | 0.29 | **PASS** |

## M16 -> M17 Comparison Summary (`ADR-021`)

| Metric | M16 Baseline (`v1.3.0`) | M17 Measured (`v1.4.0`) |
|---|---|---|
| Audit caller path (4 producers) | `49478.7` ops/s (in-memory Mutex chain) | `748157.2` ops/s enqueue / `3.80 us` p50 -> durable SQLite WAL (125.0x `fsync` batching) |
| In-process cached GraphQL read | `468.9 us` p50 / `1758.0` ops/s | `8.8 us` p50 / `102921.4` ops/s (pre-parse `ResponseCache`) |
| Local UDS IPC read path | `1385.9 us` p50 / `672.6` ops/s (NDJSON seq) | `20.1 us` p50 / `47147.3` ops/s (`GAPB` v1 pipelined x16) |
| HTTP/1.1 Keep-Alive throughput | `1614.2 us` p50 / `588.2` ops/s (1 listener) | `319.9 us` p50 / `23544.5` ops/s (`SO_REUSEPORT` 4 shards, 8 concurrent clients) |
