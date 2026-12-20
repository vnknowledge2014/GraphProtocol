//! Deterministic M17 LMAX Disruptor, `GAPB` v1 binary IPC, micro-batching, and Thread-per-Core
//! release benchmark suites for GAP v1.4.0 (`WP-M17-06`, `ADR-021`, `ADR-051`..`ADR-053`, `OPS-061`):
//! 1. `ring_throughput` (`RUN-100`, `RUN-101`, `RUN-102`):
//!    `SpscRing` 1P-1C Smart Batching, `MpscRing` 4P-1C (`Adaptive` vs `BusySpin`), and
//!    `SpmcBroadcastRing` 1P-4C broadcast fan-out vs baseline `std::sync::Mutex<VecDeque>` /
//!    `tokio::sync::mpsc`.
//! 2. `audit_diamond` (`RUN-103`, `INV-02`, `INV-14`):
//!    `NonBlockingAuditSequencer` 4-producer concurrent async read enqueue + Smart Batching
//!    SQLite WAL writer commits (`fsync` batching ratio) + privileged sync mutation ordering +
//!    intact BLAKE3 hash chain verification compared against M16 `audit_hash_chain`.
//! 3. `fast_path_pipeline` (`RUN-106`, `RUN-107`, `RUN-108`):
//!    `TransportEngine` throughput and latency across Baseline Uncached, `OperationCache` Fast-Path,
//!    Baseline Post-Parse `ResponseCache` (M16 style), and Pre-Parse `ResponseCache` Fast-Path
//!    (M17 style), with strict Cedar tenant fail-closed isolation checks.
//! 4. `ipc_gapb_vs_ndjson` (`OPS-057`, `OPS-058`, `FED-029`):
//!    Sequential NDJSON vs sequential `GAPB` v1 vs 16-way pipelined `GAPB` v1 vs 16-item batched
//!    `GapWireBatchRequest` over local IPC (`LocalIpcClient`).
//! 5. `micro_batch_and_spmc` (`RUN-104`, `RUN-105`, `INV-18`):
//!    `MicroBatchCoalescer` concurrent identical-key `foreach` collapsing with strict tenant
//!    isolation + `DisruptorSubscriptionHub` fast/slow subscriber lag isolation (`GAP_OVERLOADED`).
//! 6. `thread_per_core_http` (`OPS-059`, `OPS-060`, `RUN-090`):
//!    Single-listener `gap_transport::serve` (`work_stealing`) vs 4-shard `SO_REUSEPORT`
//!    `gap_transport::serve_thread_per_core` under 8-client concurrent keep-alive HTTP/1.1 load and
//!    graceful drain.

use std::collections::VecDeque;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use futures_util::future::BoxFuture;
use gap_core::clock::{Clock, ManualClock, Timestamp};
use gap_core::context::{Principal, PrincipalKind, RequestContext, TraceCtx};
use gap_core::error::{ErrorCode, GapError};
use gap_core::ids::{BranchUid, TenantId};
use gap_core::ring::{MpscRing, SpmcBroadcastRing, SpscRing, TryPushError, WaitStrategy};
use gap_core::runtime_profile::{FastPathConfig, MicroBatchConfig};
use gap_core::snapshot::Snapshot;
use gap_core::traits::{GraphqlEngine as _, GraphqlRequest};
use gap_core::transport_mode::TransportOrigin;
use gap_exec::ConnectorRegistry;
use gap_exec::micro_batch::{
    MicroBatchCoalescer, MicroBatchExecutor, MicroBatchKey, selection_hash_for,
};
use gap_exec::subscribe::{
    AllowAllEventAuthorizer, BranchSubscriptionItem, BranchSubscriptionSpec,
    DisruptorSubscriptionHub,
};
use gap_ngc_sdk::core::{ServerConfig, ServerCore};
use gap_ngc_sdk::testing::{InMemoryGrpcHandle, in_memory_grpc};
use gap_ngc_sdk::uds::CancellationToken;
#[cfg(unix)]
use gap_ngc_sdk::uds::{bind_secure_uds, socket_owner_uid};
use gap_plan::PlanCache;
use gap_sec::authz::{CompiledPolicySet, DEFAULT_CEDAR_SCHEMA, PolicyStore};
use gap_sec::vault::Redactor;
use gap_snapshot::{SnapshotBuilder, SnapshotHandle, compose};
use gap_store::audit::sequencer::{AuditSequencerConfig, NonBlockingAuditSequencer};
use gap_store::audit::{AuditChain, AuditEntry, AuditLog as _, AuditVerifyReport};
#[cfg(not(unix))]
use gap_transport::local_ipc::serve_ndjson_stream;
#[cfg(unix)]
use gap_transport::local_ipc::serve_unix_listener;
use gap_transport::local_ipc::{LocalIpcClient, LocalIpcServeOptions};
use gap_transport::{
    ApiKeyRecord, AppState, Profile, ResponseCache, ResponseCacheConfig, ServeOptions,
    TransportConfig, TransportEngine, TransportMetrics, router, serve, serve_thread_per_core,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::{mpsc as tokio_mpsc, oneshot};
use tokio::task::JoinSet;

#[cfg(unix)]
use crate::m16::ShortSocketDir;
use crate::m16::{
    Http1KeepAliveClient, M16_API_KEY, bench_err, build_shop_mock, capture_git_commit,
    make_in_process_ctx, mean, shop_branch_input, shop_uid, throughput, verify_order_graphql_data,
};
use crate::metrics::percentile;
use crate::synth::BenchError;

/// Fixed deterministic seed for all M17 GAP-Bench workloads (`ADR-021`).
pub const M17_SEED: u64 = 0x4741_504D_3137_0001;

const SUITE1_SPSC_OPS: usize = 32_768;
const SUITE1_MULTI_OPS_PER_PRODUCER: usize = 4_096;
const SUITE1_RING_PRODUCERS: usize = 4;
const SUITE1_SPMC_EVENTS: usize = 16_384;
const SUITE1_SPMC_SUBS: usize = 4;

const SUITE2_AUDIT_PRODUCERS: usize = 4;
const SUITE2_AUDIT_OPS_PER_PRODUCER: usize = 1_000;
const SUITE2_PRIVILEGED_OPS: usize = 4;

const SUITE3_OPS: usize = 400;
const SUITE3_DISTINCT_KEYS: usize = 8;

const SUITE4_OPS: usize = 320;
const SUITE4_PIPELINE_WIDTH: usize = 16;

const SUITE5_COALESCE_ROUNDS: usize = 4;
const SUITE5_CONCURRENT_READERS: usize = 32;
const SUITE5_SPMC_EVENTS: usize = 256;

const SUITE6_HTTP_CLIENTS: usize = 8;
const SUITE6_REQS_PER_CLIENT: usize = 150;
const SUITE6_SHARDS: usize = 4;

// Checked-in M16 measured baselines from `bench/results/m16/README.md` (`ADR-021`).
const M16_BASELINE_AUDIT_4REP_OPS_S: f64 = 49_478.7;
const M16_BASELINE_CACHED_IN_PROCESS_P50_US: f64 = 468.9;
const M16_BASELINE_CACHED_IN_PROCESS_OPS_S: f64 = 1_758.0;
const M16_BASELINE_UDS_IPC_P50_US: f64 = 1_385.9;
const M16_BASELINE_UDS_IPC_OPS_S: f64 = 672.6;
const M16_BASELINE_HTTP1_P50_US: f64 = 1_614.2;
const M16_BASELINE_HTTP1_OPS_S: f64 = 588.2;

/// Environment provenance recorded inside `m17_suites.json` (`ADR-021`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct M17Environment {
    /// Git commit SHA captured at benchmark execution time.
    pub git_commit: String,
    /// Target OS.
    pub os: String,
    /// Target CPU architecture.
    pub arch: String,
    /// Build optimization profile (`release` vs `debug`).
    pub build_profile: String,
    /// Deterministic seed (`M17_SEED`).
    pub seed: u64,
}

/// Suite 1 row measuring LMAX ring throughput vs baseline queues (`RUN-100`, `RUN-101`, `RUN-102`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct M17RingRow {
    /// Suite identifier (`ring_throughput`).
    pub suite: String,
    /// Queue / ring implementation and wait strategy.
    pub variant: String,
    /// Producers / consumers topology (e.g. `1P-1C`, `4P-1C`, `1P-4C`).
    pub topology: String,
    /// Total logical item deliveries verified across all producers/subscribers.
    pub ops_count: usize,
    /// Median (`p50`) per-item enqueue latency in nanoseconds.
    pub p50_ns: f64,
    /// 95th-percentile (`p95`) per-item enqueue latency in nanoseconds.
    pub p95_ns: f64,
    /// 99th-percentile (`p99`) per-item enqueue latency in nanoseconds.
    pub p99_ns: f64,
    /// Aggregate delivered item throughput (`ops / sec`).
    pub throughput_ops_per_sec: f64,
    /// Ratio relative to baseline `mutex_vecdeque_4p1c` (`1.0x` for baseline row).
    pub speedup_vs_mutex: f64,
    /// True if zero items lost/corrupted and sequence checksum matched.
    pub passed: bool,
}

/// Suite 2 row measuring `NonBlockingAuditSequencer` Diamond WAL commits (`RUN-103`, `INV-14`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct M17AuditDiamondRow {
    /// Suite identifier (`audit_diamond`).
    pub suite: String,
    /// Workload label (`async_standard_wal_batch` / `privileged_sync`).
    pub workload: String,
    /// Total audit records committed.
    pub ops_count: usize,
    /// Caller-side non-blocking enqueue `p50` latency in microseconds.
    pub enqueue_p50_us: f64,
    /// Caller-side non-blocking enqueue `p95` latency in microseconds.
    pub enqueue_p95_us: f64,
    /// Caller-side non-blocking enqueue `p99` latency in microseconds.
    pub enqueue_p99_us: f64,
    /// Caller-side enqueue rate (`ops / sec`).
    pub enqueue_ops_per_sec: f64,
    /// End-to-end sustained SQLite WAL durable commit rate through `flush()` (`ops / sec`).
    pub sustained_wal_commit_ops_per_sec: f64,
    /// Committed SQLite WAL batch transactions observed.
    pub committed_batches: u64,
    /// Mean records per WAL transaction (`fsync` reduction ratio).
    pub avg_records_per_batch: f64,
    /// True when `verify_chain` confirms an intact BLAKE3 chain over all committed records.
    pub chain_verified: bool,
    /// Reference M16 4-replica in-memory mutex chain throughput (`ops / sec`).
    pub m16_reference_ops_per_sec: f64,
    /// True if all invariants passed.
    pub passed: bool,
}

/// Suite 3 row measuring `OperationCache` and pre-parse `ResponseCache` fast-path (`RUN-106`..`RUN-108`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct M17FastPathRow {
    /// Suite identifier (`fast_path_pipeline`).
    pub suite: String,
    /// Configuration mode label.
    pub mode: String,
    /// Operations executed.
    pub ops_count: usize,
    /// Median (`p50`) request latency in microseconds.
    pub p50_us: f64,
    /// 95th-percentile (`p95`) request latency in microseconds.
    pub p95_us: f64,
    /// 99th-percentile (`p99`) request latency in microseconds.
    pub p99_us: f64,
    /// Mean latency in microseconds.
    pub mean_us: f64,
    /// Sustained throughput (`ops / sec`).
    pub throughput_ops_per_sec: f64,
    /// `OperationCache` hit count observed during the run.
    pub operation_cache_hits: u64,
    /// `ResponseCache` hit count observed during the run.
    pub response_cache_hits: u64,
    /// Relative speedup vs uncached baseline (`1.0x` on uncached baseline).
    pub speedup_vs_baseline: f64,
    /// True if fail-closed cross-tenant Cedar denial verified with zero leakage.
    pub cedar_isolation_verified: bool,
    /// True if all responses and security invariants passed.
    pub passed: bool,
}

/// Suite 4 row comparing `GAPB` v1 binary IPC modes against NDJSON (`OPS-057`, `OPS-058`, `FED-029`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct M17IpcRow {
    /// Suite identifier (`ipc_gapb_vs_ndjson`).
    pub suite: String,
    /// Wire framing / batching mode.
    pub mode: String,
    /// Operations completed.
    pub ops_count: usize,
    /// Batch / pipeline width (`1` for sequential).
    pub concurrency_width: usize,
    /// Median (`p50`) per-operation latency in microseconds.
    pub p50_us: f64,
    /// 95th-percentile (`p95`) per-operation latency in microseconds.
    pub p95_us: f64,
    /// 99th-percentile (`p99`) per-operation latency in microseconds.
    pub p99_us: f64,
    /// Sustained throughput (`ops / sec`).
    pub throughput_ops_per_sec: f64,
    /// Throughput speedup relative to sequential NDJSON (`1.0x` on baseline).
    pub speedup_vs_ndjson: f64,
    /// True if all GraphQL responses returned valid expected data.
    pub passed: bool,
}

/// Suite 5 row measuring `MicroBatchCoalescer` and SPMC subscription isolation (`RUN-104`, `RUN-105`, `INV-18`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct M17MicroBatchSpmcRow {
    /// Suite identifier (`micro_batch_and_spmc`).
    pub suite: String,
    /// Workload mode label.
    pub workload: String,
    /// Logical operations / events evaluated.
    pub ops_count: usize,
    /// Upstream batch invocations dispatched (or publisher operations for SPMC).
    pub upstream_dispatches: usize,
    /// Upstream calls saved (`coalesced_calls_saved` or non-blocked fast-sub events).
    pub coalesced_or_delivered: usize,
    /// Median (`p50`) per-operation latency in microseconds.
    pub p50_us: f64,
    /// 95th-percentile (`p95`) per-operation latency in microseconds.
    pub p95_us: f64,
    /// Sustained throughput (`ops / sec`).
    pub throughput_ops_per_sec: f64,
    /// True if tenant isolation or slow-subscriber `GAP_OVERLOADED` lag isolation passed.
    pub isolation_verified: bool,
    /// True if all invariants passed.
    pub passed: bool,
}

/// Suite 6 row comparing single-listener HTTP/1.1 vs `ThreadPerCore` `SO_REUSEPORT` (`OPS-059`, `OPS-060`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct M17ThreadPerCoreRow {
    /// Suite identifier (`thread_per_core_http`).
    pub suite: String,
    /// Topology label (`work_stealing_single_listener` vs `thread_per_core_4_shards`).
    pub topology: String,
    /// Configured listener shard count.
    pub shards: usize,
    /// Concurrent persistent keep-alive clients.
    pub concurrent_clients: usize,
    /// Total requests executed.
    pub total_requests: usize,
    /// Failed or torn requests (`0` required).
    pub failed_requests: usize,
    /// Median (`p50`) request latency in microseconds.
    pub p50_us: f64,
    /// 95th-percentile (`p95`) request latency in microseconds.
    pub p95_us: f64,
    /// 99th-percentile (`p99`) request latency in microseconds.
    pub p99_us: f64,
    /// Aggregate request throughput (`ops / sec`).
    pub throughput_ops_per_sec: f64,
    /// Throughput ratio relative to single listener (`1.0x` on baseline).
    pub speedup_vs_single_listener: f64,
    /// Graceful drain completion duration in milliseconds (`RUN-090`).
    pub drain_ms: f64,
    /// True if `failed_requests == 0` and clean shutdown drain succeeded.
    pub passed: bool,
}

/// Binary M17 gate summary (`ADR-021`, `WP-M17-06`, `OPS-061`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct M17GateSummary {
    /// Suite 1: Safe-Rust Disruptor rings deliver 100% lossless accounting and outperform `Mutex<VecDeque>`.
    pub ring_throughput_pass: bool,
    /// Suite 2: `NonBlockingAuditSequencer` coalesces WAL commits with intact BLAKE3 hash chain.
    pub audit_diamond_pass: bool,
    /// Suite 3: `OperationCache` and pre-parse `ResponseCache` beat uncached/post-parse with fail-closed Cedar isolation.
    pub fast_path_pipeline_pass: bool,
    /// Suite 4: `GAPB` v1 binary pipelining and batching significantly outperform sequential NDJSON.
    pub ipc_gapb_pass: bool,
    /// Suite 5: `MicroBatchCoalescer` collapses concurrent reads cleanly and SPMC isolates slow subscribers.
    pub micro_batch_spmc_pass: bool,
    /// Suite 6: `serve_thread_per_core` executes concurrent HTTP load with 0 failures and clean drain.
    pub thread_per_core_pass: bool,
    /// Conjunction of all M17 gates.
    pub all_m17_gates_pass: bool,
}

/// Complete M17 benchmark bundle written to `bench/results/m17/m17_suites.json` (`ADR-021`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct M17SuitesBundle {
    /// Schema identifier (`"gapbench-m17/v1"`).
    pub schema_version: String,
    /// Host, build, and seed provenance.
    pub environment: M17Environment,
    /// Suite 1 rows.
    pub ring_throughput_rows: Vec<M17RingRow>,
    /// Suite 2 rows.
    pub audit_diamond_rows: Vec<M17AuditDiamondRow>,
    /// Suite 3 rows.
    pub fast_path_rows: Vec<M17FastPathRow>,
    /// Suite 4 rows.
    pub ipc_gapb_rows: Vec<M17IpcRow>,
    /// Suite 5 rows.
    pub micro_batch_spmc_rows: Vec<M17MicroBatchSpmcRow>,
    /// Suite 6 rows.
    pub thread_per_core_rows: Vec<M17ThreadPerCoreRow>,
    /// Evaluated M17 gates.
    pub m17_gates: M17GateSummary,
}

fn verdict_label(pass: bool) -> &'static str {
    if pass { "PASS" } else { "FAIL" }
}

fn default_tenant_only_cedar_policy_store() -> Result<Arc<PolicyStore>, BenchError> {
    let policy_src = r#"
        permit(
            principal,
            action in [
                Action::"Discover",
                Action::"Traverse",
                Action::"Mutate",
                Action::"SubmitTask",
                Action::"CancelTask",
                Action::"AdminSchema"
            ],
            resource
        ) when {
            principal.tenant == resource.tenant
        };
        permit(
            principal,
            action == Action::"Execute",
            resource
        ) when {
            principal.tenant == "default"
        };
    "#;
    let compiled = CompiledPolicySet::compile(DEFAULT_CEDAR_SCHEMA, &[policy_src])
        .map_err(|e| bench_err(format!("compile cedar policy: {e:?}")))?;
    Ok(Arc::new(PolicyStore::new(compiled)))
}

struct M17Harness {
    state: Arc<AppState>,
    _shop_grpc: InMemoryGrpcHandle,
}

fn build_m17_harness(
    query_calls: Arc<AtomicUsize>,
    mut_calls: Arc<AtomicUsize>,
    fast_path: FastPathConfig,
    enable_response_cache: bool,
) -> Result<M17Harness, BenchError> {
    let clock = Arc::new(ManualClock::new(1_765_000_000_000));
    let clock_dyn: Arc<dyn Clock> = clock;
    let s_uid = shop_uid()?;

    let mut cfg = TransportConfig::for_profile(Profile::Dev);
    cfg.limits.request_deadline_ms = 30_000;
    cfg.fast_path = fast_path;
    cfg.api_keys.push(ApiKeyRecord::from_raw_key(
        "m17-bench-client",
        M16_API_KEY,
        TenantId::default_tenant(),
        ["read", "read:all", "write", "mutate:run"]
            .into_iter()
            .map(str::to_owned)
            .collect(),
    ));

    let base = Snapshot::empty_for_tenant(0, cfg.default_tenant.clone());
    let comp = compose(&[shop_branch_input(s_uid)?])?;
    let ts = Timestamp::from_unix_millis(1_765_000_000_000)
        .map_err(|e| bench_err(format!("timestamp: {e:?}")))?;
    let snap = SnapshotBuilder::new(&base, comp)
        .built_at(ts)
        .builder("gapbench-m17")
        .build();
    let snapshot_handle = Arc::new(SnapshotHandle::new(snap));

    let srv_cfg = ServerConfig::default()
        .with_clock(Arc::clone(&clock_dyn))
        .with_max_in_flight(512);
    let shop_mock = build_shop_mock(query_calls, mut_calls, None);
    let shop_core = Arc::new(ServerCore::new(shop_mock, srv_cfg));
    let (shop_client, shop_grpc) = in_memory_grpc(shop_core);
    let registry = Arc::new(
        ConnectorRegistry::builder()
            .register(s_uid, Arc::new(shop_client), 256)
            .build(),
    );

    let mut state = AppState::new(
        snapshot_handle,
        registry,
        Arc::new(PlanCache::default()),
        cfg,
        Arc::new(TransportMetrics::new()),
    )
    .with_clock(clock_dyn)
    .with_policy_store(default_tenant_only_cedar_policy_store()?);

    if enable_response_cache {
        let rc = Arc::new(
            ResponseCache::try_new(ResponseCacheConfig::enabled_default())
                .map_err(BenchError::from)?,
        );
        state = state.with_response_cache(rc);
    }

    Ok(M17Harness {
        state: Arc::new(state),
        _shop_grpc: shop_grpc,
    })
}

#[allow(clippy::cast_precision_loss)]
fn push_ns(started: Instant) -> f64 {
    started.elapsed().as_nanos() as f64
}

fn push_mpsc_with_backoff(ring: &MpscRing<u64>, mut val: u64) -> Result<(), String> {
    let mut spins = 0u32;
    loop {
        match ring.try_push(val) {
            Ok(()) => return Ok(()),
            Err(TryPushError::Full(v)) => {
                val = v;
                spins = spins.wrapping_add(1);
                if spins < 32 {
                    std::hint::spin_loop();
                } else {
                    thread::yield_now();
                }
            }
            Err(TryPushError::Closed(_)) => return Err("MpscRing closed early".to_owned()),
        }
    }
}

fn expected_range_sum(n: usize) -> u128 {
    let n128 = n as u128;
    n128.saturating_mul(n128.saturating_sub(1)) / 2
}

fn run_ring_throughput_suite() -> Result<(Vec<M17RingRow>, bool), BenchError> {
    let mut rows = Vec::with_capacity(6);
    let mut all_pass = true;
    let total_4p = SUITE1_RING_PRODUCERS * SUITE1_MULTI_OPS_PER_PRODUCER;

    // 1. Baseline: `std::sync::Mutex<VecDeque<u64>>` (4P-1C)
    let baseline_mutex_ops = {
        let queue = Arc::new(Mutex::new(VecDeque::<u64>::with_capacity(1024)));
        let done_producers = Arc::new(AtomicUsize::new(0));
        let barrier = Arc::new(Barrier::new(SUITE1_RING_PRODUCERS + 1));
        let started = Instant::now();
        let (sum_ok, lats_ns) = thread::scope(|scope| {
            let mut prod_handles = Vec::with_capacity(SUITE1_RING_PRODUCERS);
            for p_idx in 0..SUITE1_RING_PRODUCERS {
                let q = Arc::clone(&queue);
                let dp = Arc::clone(&done_producers);
                let bar = Arc::clone(&barrier);
                prod_handles.push(scope.spawn(move || {
                    let mut lats = Vec::with_capacity(SUITE1_MULTI_OPS_PER_PRODUCER);
                    let base = (p_idx * SUITE1_MULTI_OPS_PER_PRODUCER) as u64;
                    bar.wait();
                    for off in 0..SUITE1_MULTI_OPS_PER_PRODUCER {
                        let val = base + (off as u64);
                        let s = Instant::now();
                        loop {
                            let pushed = match q.lock() {
                                Ok(mut guard) if guard.len() < 1024 => {
                                    guard.push_back(val);
                                    true
                                }
                                Ok(_) => false,
                                Err(_) => return Err("mutex poisoned".to_owned()),
                            };
                            if pushed {
                                break;
                            }
                            thread::yield_now();
                        }
                        lats.push(push_ns(s));
                    }
                    dp.fetch_add(1, Ordering::Release);
                    Ok(lats)
                }));
            }
            let cons_q = Arc::clone(&queue);
            let cons_dp = Arc::clone(&done_producers);
            let cons_bar = Arc::clone(&barrier);
            let cons_h = scope.spawn(move || {
                let mut count = 0usize;
                let mut sum = 0u128;
                let mut local_buf = Vec::with_capacity(64);
                cons_bar.wait();
                loop {
                    local_buf.clear();
                    if let Ok(mut guard) = cons_q.lock() {
                        for _ in 0..64 {
                            match guard.pop_front() {
                                Some(v) => local_buf.push(v),
                                None => break,
                            }
                        }
                    }
                    if local_buf.is_empty() {
                        if cons_dp.load(Ordering::Acquire) == SUITE1_RING_PRODUCERS {
                            let rem = cons_q.lock().map(|g| g.len()).unwrap_or(0);
                            if rem == 0 {
                                break;
                            }
                        }
                        thread::yield_now();
                    } else {
                        for v in &local_buf {
                            count += 1;
                            sum = sum.saturating_add(u128::from(*v));
                        }
                    }
                }
                (count, sum)
            });

            let mut all_lats = Vec::with_capacity(total_4p);
            for h in prod_handles {
                if let Ok(Ok(lats)) = h.join() {
                    all_lats.extend(lats);
                }
            }
            let (cnt, sum) = cons_h.join().unwrap_or((0, 0));
            (
                cnt == total_4p && sum == expected_range_sum(total_4p),
                all_lats,
            )
        });
        let elapsed = started.elapsed();
        let ops_s = throughput(total_4p, elapsed);
        all_pass &= sum_ok;
        rows.push(M17RingRow {
            suite: "ring_throughput".to_owned(),
            variant: "baseline_mutex_vecdeque".to_owned(),
            topology: "4P-1C".to_owned(),
            ops_count: total_4p,
            p50_ns: percentile(&lats_ns, 0.50),
            p95_ns: percentile(&lats_ns, 0.95),
            p99_ns: percentile(&lats_ns, 0.99),
            throughput_ops_per_sec: ops_s,
            speedup_vs_mutex: 1.0,
            passed: sum_ok,
        });
        ops_s
    };

    // 2. Baseline: `tokio::sync::mpsc::channel(1024)` (4P-1C) on isolated OS worker runtime
    {
        let (sum_ok, lats_ns, elapsed) =
            thread::spawn(move || -> Result<(bool, Vec<f64>, Duration), BenchError> {
                let (tx, mut rx) = tokio_mpsc::channel::<u64>(1024);
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()?;
                let started = Instant::now();
                let (sum_ok, lats_ns) = rt.block_on(async move {
                    let mut set = JoinSet::new();
                    for p_idx in 0..SUITE1_RING_PRODUCERS {
                        let p_tx = tx.clone();
                        set.spawn(async move {
                            let mut lats = Vec::with_capacity(SUITE1_MULTI_OPS_PER_PRODUCER);
                            let base = (p_idx * SUITE1_MULTI_OPS_PER_PRODUCER) as u64;
                            for off in 0..SUITE1_MULTI_OPS_PER_PRODUCER {
                                let s = Instant::now();
                                if p_tx.send(base + (off as u64)).await.is_err() {
                                    return Err("tokio mpsc closed".to_owned());
                                }
                                lats.push(push_ns(s));
                            }
                            Ok(lats)
                        });
                    }
                    drop(tx);
                    let mut count = 0usize;
                    let mut sum = 0u128;
                    let mut buf = Vec::with_capacity(64);
                    loop {
                        buf.clear();
                        let n = rx.recv_many(&mut buf, 64).await;
                        if n == 0 {
                            break;
                        }
                        for v in &buf {
                            count += 1;
                            sum = sum.saturating_add(u128::from(*v));
                        }
                    }
                    let mut all_lats = Vec::with_capacity(total_4p);
                    while let Some(res) = set.join_next().await {
                        if let Ok(Ok(lats)) = res {
                            all_lats.extend(lats);
                        }
                    }
                    (
                        count == total_4p && sum == expected_range_sum(total_4p),
                        all_lats,
                    )
                });
                Ok((sum_ok, lats_ns, started.elapsed()))
            })
            .join()
            .map_err(|_| bench_err("tokio mpsc baseline thread panicked"))??;
        let ops_s = throughput(total_4p, elapsed);
        all_pass &= sum_ok;
        rows.push(M17RingRow {
            suite: "ring_throughput".to_owned(),
            variant: "baseline_tokio_mpsc".to_owned(),
            topology: "4P-1C".to_owned(),
            ops_count: total_4p,
            p50_ns: percentile(&lats_ns, 0.50),
            p95_ns: percentile(&lats_ns, 0.95),
            p99_ns: percentile(&lats_ns, 0.99),
            throughput_ops_per_sec: ops_s,
            speedup_vs_mutex: if baseline_mutex_ops > 0.0 {
                ops_s / baseline_mutex_ops
            } else {
                0.0
            },
            passed: sum_ok,
        });
    }

    // 3. `SpscRing` 1P-1C Smart Batching (`RUN-100`, `RUN-102`)
    {
        let ring = SpscRing::<u64>::with_capacity(1024)
            .map_err(|e| bench_err(format!("SpscRing init: {e}")))?;
        let (mut prod, mut cons) = ring.split();
        let barrier = Arc::new(Barrier::new(2));
        let started = Instant::now();
        let (sum_ok, lats_ns) = thread::scope(|scope| {
            let p_bar = Arc::clone(&barrier);
            let p_handle = scope.spawn(move || {
                let mut lats = Vec::with_capacity(SUITE1_SPSC_OPS);
                p_bar.wait();
                for i in 0..SUITE1_SPSC_OPS {
                    let mut val = i as u64;
                    let s = Instant::now();
                    loop {
                        match prod.try_push(val) {
                            Ok(()) => break,
                            Err(TryPushError::Full(v)) => {
                                val = v;
                                std::hint::spin_loop();
                            }
                            Err(TryPushError::Closed(_)) => return Err("spsc closed".to_owned()),
                        }
                    }
                    lats.push(push_ns(s));
                }
                Ok(lats)
            });

            let c_bar = Arc::clone(&barrier);
            let c_handle = scope.spawn(move || {
                let mut count = 0usize;
                let mut sum = 0u128;
                let mut batch = Vec::with_capacity(64);
                c_bar.wait();
                while count < SUITE1_SPSC_OPS {
                    batch.clear();
                    let drained = cons.drain_batch(&mut batch, 64);
                    if drained == 0 {
                        std::hint::spin_loop();
                    } else {
                        for v in &batch {
                            count += 1;
                            sum = sum.saturating_add(u128::from(*v));
                        }
                    }
                }
                (count, sum)
            });

            let lats = p_handle
                .join()
                .unwrap_or(Ok(Vec::new()))
                .unwrap_or_default();
            let (cnt, sum) = c_handle.join().unwrap_or((0, 0));
            (
                cnt == SUITE1_SPSC_OPS
                    && sum == expected_range_sum(SUITE1_SPSC_OPS)
                    && lats.len() == SUITE1_SPSC_OPS,
                lats,
            )
        });
        let elapsed = started.elapsed();
        let ops_s = throughput(SUITE1_SPSC_OPS, elapsed);
        all_pass &= sum_ok;
        rows.push(M17RingRow {
            suite: "ring_throughput".to_owned(),
            variant: "spsc_ring_smart_batch".to_owned(),
            topology: "1P-1C".to_owned(),
            ops_count: SUITE1_SPSC_OPS,
            p50_ns: percentile(&lats_ns, 0.50),
            p95_ns: percentile(&lats_ns, 0.95),
            p99_ns: percentile(&lats_ns, 0.99),
            throughput_ops_per_sec: ops_s,
            speedup_vs_mutex: if baseline_mutex_ops > 0.0 {
                ops_s / baseline_mutex_ops
            } else {
                0.0
            },
            passed: sum_ok,
        });
    }

    // 4. `MpscRing` 4P-1C (`WaitStrategy::Adaptive` and `WaitStrategy::BusySpin`)
    for (variant, strategy) in [
        ("mpsc_ring_adaptive", WaitStrategy::Adaptive),
        ("mpsc_ring_busyspin", WaitStrategy::BusySpin),
    ] {
        let ring = Arc::new(
            MpscRing::<u64>::with_capacity(1024)
                .map_err(|e| bench_err(format!("MpscRing init: {e}")))?,
        );
        let barrier = Arc::new(Barrier::new(SUITE1_RING_PRODUCERS + 1));
        let started = Instant::now();
        let (sum_ok, lats_ns) = thread::scope(|scope| {
            let mut prod_handles = Vec::with_capacity(SUITE1_RING_PRODUCERS);
            for p_idx in 0..SUITE1_RING_PRODUCERS {
                let r = Arc::clone(&ring);
                let bar = Arc::clone(&barrier);
                prod_handles.push(scope.spawn(move || {
                    let mut lats = Vec::with_capacity(SUITE1_MULTI_OPS_PER_PRODUCER);
                    let base = (p_idx * SUITE1_MULTI_OPS_PER_PRODUCER) as u64;
                    bar.wait();
                    for off in 0..SUITE1_MULTI_OPS_PER_PRODUCER {
                        let val = base + (off as u64);
                        let s = Instant::now();
                        match strategy {
                            WaitStrategy::BusySpin => push_mpsc_with_backoff(&r, val)?,
                            WaitStrategy::Adaptive
                            | WaitStrategy::Blocking
                            | WaitStrategy::Yield => {
                                r.push_wait(val, strategy, Some(Duration::from_secs(10)))
                                    .map_err(|e| format!("push_wait: {e}"))?;
                            }
                        }
                        lats.push(push_ns(s));
                    }
                    Ok::<Vec<f64>, String>(lats)
                }));
            }
            let cons_r = Arc::clone(&ring);
            let cons_bar = Arc::clone(&barrier);
            let cons_h = scope.spawn(move || {
                let mut count = 0usize;
                let mut sum = 0u128;
                let mut batch = Vec::with_capacity(64);
                cons_bar.wait();
                while count < total_4p {
                    batch.clear();
                    let n = cons_r.drain_batch(&mut batch, 64);
                    if n == 0 {
                        if strategy == WaitStrategy::BusySpin {
                            std::hint::spin_loop();
                        } else {
                            thread::yield_now();
                        }
                    } else {
                        for v in &batch {
                            count += 1;
                            sum = sum.saturating_add(u128::from(*v));
                        }
                    }
                }
                (count, sum)
            });

            let mut all_lats = Vec::with_capacity(total_4p);
            let mut push_ok = true;
            for h in prod_handles {
                match h.join() {
                    Ok(Ok(lats)) => all_lats.extend(lats),
                    _ => push_ok = false,
                }
            }
            let (cnt, sum) = cons_h.join().unwrap_or((0, 0));
            (
                push_ok && cnt == total_4p && sum == expected_range_sum(total_4p),
                all_lats,
            )
        });
        let elapsed = started.elapsed();
        let ops_s = throughput(total_4p, elapsed);
        all_pass &= sum_ok;
        rows.push(M17RingRow {
            suite: "ring_throughput".to_owned(),
            variant: variant.to_owned(),
            topology: "4P-1C".to_owned(),
            ops_count: total_4p,
            p50_ns: percentile(&lats_ns, 0.50),
            p95_ns: percentile(&lats_ns, 0.95),
            p99_ns: percentile(&lats_ns, 0.99),
            throughput_ops_per_sec: ops_s,
            speedup_vs_mutex: if baseline_mutex_ops > 0.0 {
                ops_s / baseline_mutex_ops
            } else {
                0.0
            },
            passed: sum_ok,
        });
    }

    // 5. `SpmcBroadcastRing` 1P-4C broadcast fan-out (`RUN-104`)
    {
        let ring = Arc::new(
            SpmcBroadcastRing::<u64>::with_capacity(SUITE1_SPMC_EVENTS.next_power_of_two())
                .map_err(|e| bench_err(format!("SpmcBroadcastRing init: {e}")))?,
        );
        let mut subscribers = Vec::with_capacity(SUITE1_SPMC_SUBS);
        for _ in 0..SUITE1_SPMC_SUBS {
            subscribers.push(ring.subscribe());
        }
        let barrier = Arc::new(Barrier::new(SUITE1_SPMC_SUBS + 1));
        let started = Instant::now();
        let (fanout_ok, lats_ns) = thread::scope(|scope| {
            let mut sub_handles = Vec::with_capacity(SUITE1_SPMC_SUBS);
            for mut sub in subscribers {
                let bar = Arc::clone(&barrier);
                sub_handles.push(scope.spawn(move || {
                    let mut count = 0usize;
                    let mut sum = 0u128;
                    let mut buf = Vec::with_capacity(64);
                    bar.wait();
                    while count < SUITE1_SPMC_EVENTS {
                        buf.clear();
                        match sub.try_recv_batch(&mut buf, 64) {
                            Ok(0) => std::hint::spin_loop(),
                            Ok(_) => {
                                for arc in &buf {
                                    count += 1;
                                    sum = sum.saturating_add(u128::from(**arc));
                                }
                            }
                            Err(_) => return (count, sum, false),
                        }
                    }
                    (count, sum, true)
                }));
            }
            let p_ring = Arc::clone(&ring);
            let p_bar = Arc::clone(&barrier);
            let p_h = scope.spawn(move || {
                let mut lats = Vec::with_capacity(SUITE1_SPMC_EVENTS);
                p_bar.wait();
                for i in 0..SUITE1_SPMC_EVENTS {
                    let s = Instant::now();
                    let _seq = p_ring.publish(Arc::new(i as u64));
                    lats.push(push_ns(s));
                }
                lats
            });

            let lats = p_h.join().unwrap_or_default();
            let exp_sum = expected_range_sum(SUITE1_SPMC_EVENTS);
            let mut subs_ok = lats.len() == SUITE1_SPMC_EVENTS;
            for h in sub_handles {
                let (cnt, sum, clean) = h.join().unwrap_or((0, 0, false));
                subs_ok &= clean && cnt == SUITE1_SPMC_EVENTS && sum == exp_sum;
            }
            (subs_ok, lats)
        });
        let elapsed = started.elapsed();
        let delivered = SUITE1_SPMC_EVENTS * SUITE1_SPMC_SUBS;
        let ops_s = throughput(delivered, elapsed);
        all_pass &= fanout_ok;
        rows.push(M17RingRow {
            suite: "ring_throughput".to_owned(),
            variant: "spmc_broadcast_ring".to_owned(),
            topology: "1P-4C".to_owned(),
            ops_count: delivered,
            p50_ns: percentile(&lats_ns, 0.50),
            p95_ns: percentile(&lats_ns, 0.95),
            p99_ns: percentile(&lats_ns, 0.99),
            throughput_ops_per_sec: ops_s,
            speedup_vs_mutex: if baseline_mutex_ops > 0.0 {
                ops_s / baseline_mutex_ops
            } else {
                0.0
            },
            passed: fanout_ok,
        });
    }

    Ok((rows, all_pass))
}

#[allow(clippy::cast_precision_loss)]
fn run_audit_diamond_suite() -> Result<(Vec<M17AuditDiamondRow>, bool), BenchError> {
    let dir = TempDir::new()?;
    let db_path = dir.path().join("m17_audit.db");
    let mut cfg = AuditSequencerConfig::file(&db_path);
    cfg.standard_queue_capacity = 4096;
    cfg.max_batch_len = 128;
    cfg.batch_window_ms = 5;
    cfg.wait_strategy = WaitStrategy::Adaptive;

    let clock = Arc::new(ManualClock::new(1_765_000_000_000));
    let clock_dyn: Arc<dyn Clock> = Arc::clone(&clock) as Arc<dyn Clock>;
    let sequencer = Arc::new(
        NonBlockingAuditSequencer::open_with_clock(cfg, clock_dyn)
            .map_err(|e| bench_err(format!("AuditSequencer open: {e}")))?,
    );
    let tenant = TenantId::new("acme").map_err(|e| bench_err(format!("tenant: {e:?}")))?;
    let chain = AuditChain::Tenant(tenant.scope());
    let plan_hash = "a".repeat(64);
    let total_std = SUITE2_AUDIT_PRODUCERS * SUITE2_AUDIT_OPS_PER_PRODUCER;

    let barrier = Arc::new(Barrier::new(SUITE2_AUDIT_PRODUCERS));
    let started_all = Instant::now();
    let thread_results: Vec<Result<Vec<f64>, String>> = thread::scope(|scope| {
        let mut handles = Vec::with_capacity(SUITE2_AUDIT_PRODUCERS);
        for p_idx in 0..SUITE2_AUDIT_PRODUCERS {
            let seq = Arc::clone(&sequencer);
            let clk = Arc::clone(&clock);
            let bar = Arc::clone(&barrier);
            let ch = chain.clone();
            let ph = plan_hash.clone();
            handles.push(scope.spawn(move || {
                let mut lats_us = Vec::with_capacity(SUITE2_AUDIT_OPS_PER_PRODUCER);
                bar.wait();
                for idx in 0..SUITE2_AUDIT_OPS_PER_PRODUCER {
                    let entry = AuditEntry {
                        ts: clk.now_timestamp(),
                        actor_chain: vec![format!("worker-{p_idx}")],
                        action: "query_exec".to_owned(),
                        resource: "branch:shop".to_owned(),
                        decision: "ALLOW".to_owned(),
                        details_json: format!(r#"{{"p":{p_idx},"i":{idx}}}"#),
                    };
                    let req_id = format!("req-{p_idx}-{idx}");
                    let s = Instant::now();
                    loop {
                        match seq.append_standard_async(
                            &ch,
                            &entry,
                            &req_id,
                            &ph,
                            "gap://audit/pending",
                            None,
                        ) {
                            Ok(_pending) => break,
                            Err(gap_store::error::StoreError::Busy) => thread::yield_now(),
                            Err(err) => return Err(format!("append_standard_async: {err}")),
                        }
                    }
                    lats_us.push(s.elapsed().as_secs_f64() * 1_000_000.0);
                }
                Ok(lats_us)
            }));
        }
        handles
            .into_iter()
            .map(|h| {
                h.join()
                    .unwrap_or_else(|_| Err("audit producer panicked".to_owned()))
            })
            .collect()
    });
    let enqueue_elapsed = started_all.elapsed();
    sequencer
        .flush()
        .map_err(|e| bench_err(format!("AuditSequencer flush: {e}")))?;
    let wal_commit_elapsed = started_all.elapsed();

    let mut all_lats = Vec::with_capacity(total_std);
    for res in thread_results {
        all_lats.extend(res.map_err(bench_err)?);
    }

    let batches_after_std = sequencer.committed_batches().max(1);
    let cursor_after_std = sequencer.committed_cursor().get();

    let mut priv_lats = Vec::with_capacity(SUITE2_PRIVILEGED_OPS);
    let priv_started = Instant::now();
    for idx in 0..SUITE2_PRIVILEGED_OPS {
        let entry = AuditEntry {
            ts: clock.now_timestamp(),
            actor_chain: vec!["admin-op".to_owned()],
            action: "mutation.create_order".to_owned(),
            resource: "branch:shop".to_owned(),
            decision: "ALLOW".to_owned(),
            details_json: format!(r#"{{"priv":{idx}}}"#),
        };
        let s = Instant::now();
        let _rec = sequencer
            .append_privileged(&chain, &entry)
            .map_err(|e| bench_err(format!("append_privileged: {e}")))?;
        priv_lats.push(s.elapsed().as_secs_f64() * 1_000_000.0);
    }
    let priv_elapsed = priv_started.elapsed();
    let priv_batches = sequencer
        .committed_batches()
        .saturating_sub(batches_after_std)
        .max(1);

    let expected_total = u64::try_from(total_std + SUITE2_PRIVILEGED_OPS).unwrap_or(u64::MAX);
    let chain_verified = match sequencer
        .verify_chain(&chain, None)
        .map_err(|e| bench_err(format!("verify_chain: {e}")))?
    {
        AuditVerifyReport::Intact { head_seq, .. } => {
            head_seq == expected_total && cursor_after_std >= (total_std as u64)
        }
        AuditVerifyReport::Inconsistent { .. } => false,
    };

    let avg_batch = (total_std as f64) / (batches_after_std as f64);
    let enq_ops_s = throughput(total_std, enqueue_elapsed);
    let wal_ops_s = throughput(total_std, wal_commit_elapsed);
    let priv_ops_s = throughput(SUITE2_PRIVILEGED_OPS, priv_elapsed);
    let std_pass =
        chain_verified && batches_after_std < (total_std as u64) && all_lats.len() == total_std;
    let priv_pass = chain_verified && priv_lats.len() == SUITE2_PRIVILEGED_OPS;

    let rows = vec![
        M17AuditDiamondRow {
            suite: "audit_diamond".to_owned(),
            workload: "async_standard_wal_batch".to_owned(),
            ops_count: total_std,
            enqueue_p50_us: percentile(&all_lats, 0.50),
            enqueue_p95_us: percentile(&all_lats, 0.95),
            enqueue_p99_us: percentile(&all_lats, 0.99),
            enqueue_ops_per_sec: enq_ops_s,
            sustained_wal_commit_ops_per_sec: wal_ops_s,
            committed_batches: batches_after_std,
            avg_records_per_batch: avg_batch,
            chain_verified,
            m16_reference_ops_per_sec: M16_BASELINE_AUDIT_4REP_OPS_S,
            passed: std_pass,
        },
        M17AuditDiamondRow {
            suite: "audit_diamond".to_owned(),
            workload: "privileged_sync".to_owned(),
            ops_count: SUITE2_PRIVILEGED_OPS,
            enqueue_p50_us: percentile(&priv_lats, 0.50),
            enqueue_p95_us: percentile(&priv_lats, 0.95),
            enqueue_p99_us: percentile(&priv_lats, 0.99),
            enqueue_ops_per_sec: priv_ops_s,
            sustained_wal_commit_ops_per_sec: priv_ops_s,
            committed_batches: priv_batches,
            avg_records_per_batch: (SUITE2_PRIVILEGED_OPS as f64) / (priv_batches as f64),
            chain_verified,
            m16_reference_ops_per_sec: M16_BASELINE_AUDIT_4REP_OPS_S,
            passed: priv_pass,
        },
    ];

    Ok((rows, std_pass && priv_pass))
}

async fn run_fast_path_pipeline_suite() -> Result<(Vec<M17FastPathRow>, bool), BenchError> {
    let queries: Vec<GraphqlRequest> = (1..=SUITE3_DISTINCT_KEYS)
        .map(|k| GraphqlRequest {
            query: Some(format!(
                r#"{{ order(id: "ord-{k}") {{ id sku totalCents }} }}"#
            )),
            operation_name: None,
            variables: Map::new(),
            extensions: Map::new(),
        })
        .collect();

    struct PassConfig {
        mode: &'static str,
        fast_path: FastPathConfig,
        enable_response_cache: bool,
        verify_isolation: bool,
    }

    let passes = [
        PassConfig {
            mode: "baseline_uncached",
            fast_path: FastPathConfig {
                operation_cache_enabled: false,
                operation_cache_max_entries: 0,
                pre_parse_response_cache: false,
            },
            enable_response_cache: false,
            verify_isolation: false,
        },
        PassConfig {
            mode: "fast_path_operation_cache",
            fast_path: FastPathConfig {
                operation_cache_enabled: true,
                operation_cache_max_entries: 4096,
                pre_parse_response_cache: false,
            },
            enable_response_cache: false,
            verify_isolation: true,
        },
        PassConfig {
            mode: "baseline_response_cache_post_parse",
            fast_path: FastPathConfig {
                operation_cache_enabled: false,
                operation_cache_max_entries: 0,
                pre_parse_response_cache: false,
            },
            enable_response_cache: true,
            verify_isolation: false,
        },
        PassConfig {
            mode: "fast_path_pre_parse_response_cache",
            fast_path: FastPathConfig {
                operation_cache_enabled: true,
                operation_cache_max_entries: 4096,
                pre_parse_response_cache: true,
            },
            enable_response_cache: true,
            verify_isolation: true,
        },
    ];

    let mut rows = Vec::with_capacity(passes.len());
    let mut baseline_uncached_ops_s = 0.0;
    let mut baseline_resp_cache_p50 = f64::MAX;
    let mut pre_parse_p50 = f64::MAX;
    let mut all_pass = true;

    for pass in passes {
        let q_calls = Arc::new(AtomicUsize::new(0));
        let m_calls = Arc::new(AtomicUsize::new(0));
        let harness = build_m17_harness(
            Arc::clone(&q_calls),
            Arc::clone(&m_calls),
            pass.fast_path.clone(),
            pass.enable_response_cache,
        )?;
        let engine = TransportEngine::new(Arc::clone(&harness.state));
        let ctx = make_in_process_ctx(
            harness.state.snapshot.pin(),
            "agent-reader",
            TransportOrigin::InProcess,
        )?;

        // Warm all 8 distinct query shapes/cache keys.
        for q in &queries {
            let resp = engine.execute(&ctx, q.clone()).await;
            if !resp.errors.is_empty() || resp.data.is_none() {
                return Err(bench_err(format!(
                    "suite3 warmup error on {}: {:?}",
                    pass.mode, resp.errors
                )));
            }
        }

        let hits_before_op = harness.state.operation_cache.hits();
        let hits_before_resp = harness.state.response_cache.stats().hits;

        let mut lats_us = Vec::with_capacity(SUITE3_OPS);
        let mut ok = true;
        let started = Instant::now();
        for idx in 0..SUITE3_OPS {
            let req = queries[idx % queries.len()].clone();
            let s = Instant::now();
            let resp = engine.execute(&ctx, req).await;
            lats_us.push(s.elapsed().as_secs_f64() * 1_000_000.0);
            ok &= resp.errors.is_empty() && resp.data.is_some();
        }
        let elapsed = started.elapsed();

        let op_hits = harness
            .state
            .operation_cache
            .hits()
            .saturating_sub(hits_before_op);
        let resp_hits = harness
            .state
            .response_cache
            .stats()
            .hits
            .saturating_sub(hits_before_resp);

        let isolation_ok = if pass.verify_isolation {
            let foreign_tenant = TenantId::new("tenant-isolated")
                .map_err(|e| bench_err(format!("foreign tenant: {e:?}")))?;
            let mut foreign_principal = Principal::new(
                "agent-foreign",
                PrincipalKind::Agent,
                foreign_tenant.clone(),
            )
            .with_transport_origin(TransportOrigin::InProcess, None, None);
            foreign_principal.scopes = ["read", "read:all"]
                .into_iter()
                .map(str::to_owned)
                .collect();

            // Layer 1 (`INV-09`): pinning a foreign tenant against `default`'s snapshot fails closed
            // at context construction with `ErrorCode::TenantMismatch`.
            let cross_snap_denied = matches!(
                RequestContext::try_new(
                    BranchUid::new_v7().as_uuid(),
                    foreign_tenant.clone(),
                    foreign_principal.clone(),
                    Instant::now() + Duration::from_secs(30),
                    gap_core::context::Budget::new(500_000),
                    TraceCtx::generate_root(false),
                    0,
                    None,
                    harness.state.snapshot.pin(),
                ),
                Err(ref e) if e.extensions.code == ErrorCode::TenantMismatch
            );

            // Layer 2 (`RUN-106..108`, Cedar): even with its own tenant snapshot on the same
            // `TransportEngine`, `foreign_tenant` misses `OperationCache`/`ResponseCache` and is
            // denied by Cedar (`principal.tenant == "default"`) with `ErrorCode::Forbidden`.
            let foreign_base = Snapshot::empty_for_tenant(0, foreign_tenant.clone());
            let foreign_comp = compose(&[shop_branch_input(shop_uid()?)?])?;
            let foreign_ts = Timestamp::from_unix_millis(1_765_000_000_000)
                .map_err(|e| bench_err(format!("timestamp: {e:?}")))?;
            let foreign_snap = Arc::new(
                SnapshotBuilder::new(&foreign_base, foreign_comp)
                    .built_at(foreign_ts)
                    .builder("gapbench-m17-foreign")
                    .build(),
            );
            let foreign_ctx = RequestContext::try_new(
                BranchUid::new_v7().as_uuid(),
                foreign_tenant,
                foreign_principal,
                Instant::now() + Duration::from_secs(30),
                gap_core::context::Budget::new(500_000),
                TraceCtx::generate_root(false),
                0,
                None,
                foreign_snap,
            )
            .map_err(BenchError::from)?;
            let denied = engine.execute(&foreign_ctx, queries[0].clone()).await;
            let cedar_denied = denied.data.is_none()
                && denied
                    .errors
                    .iter()
                    .any(|e| e.extensions.code == ErrorCode::Forbidden);
            cross_snap_denied && cedar_denied
        } else {
            true
        };

        let p50 = percentile(&lats_us, 0.50);
        let ops_s = throughput(SUITE3_OPS, elapsed);
        if pass.mode == "baseline_uncached" {
            baseline_uncached_ops_s = ops_s;
        } else if pass.mode == "baseline_response_cache_post_parse" {
            baseline_resp_cache_p50 = p50;
        } else if pass.mode == "fast_path_pre_parse_response_cache" {
            pre_parse_p50 = p50;
        }

        let mode_specific_ok = match pass.mode {
            "fast_path_operation_cache" => op_hits > 0 && isolation_ok,
            "baseline_response_cache_post_parse" => resp_hits > 0,
            "fast_path_pre_parse_response_cache" => resp_hits > 0 && isolation_ok,
            _ => true,
        };
        let row_pass = ok && mode_specific_ok;
        all_pass &= row_pass;

        rows.push(M17FastPathRow {
            suite: "fast_path_pipeline".to_owned(),
            mode: pass.mode.to_owned(),
            ops_count: SUITE3_OPS,
            p50_us: p50,
            p95_us: percentile(&lats_us, 0.95),
            p99_us: percentile(&lats_us, 0.99),
            mean_us: mean(&lats_us),
            throughput_ops_per_sec: ops_s,
            operation_cache_hits: op_hits,
            response_cache_hits: resp_hits,
            speedup_vs_baseline: if baseline_uncached_ops_s > 0.0 {
                ops_s / baseline_uncached_ops_s
            } else {
                1.0
            },
            cedar_isolation_verified: isolation_ok,
            passed: row_pass,
        });
    }

    let beat_post_parse = pre_parse_p50 < baseline_resp_cache_p50;
    Ok((rows, all_pass && beat_post_parse))
}

async fn run_ipc_gapb_vs_ndjson_suite() -> Result<(Vec<M17IpcRow>, bool), BenchError> {
    let q_calls = Arc::new(AtomicUsize::new(0));
    let m_calls = Arc::new(AtomicUsize::new(0));
    let harness = build_m17_harness(q_calls, m_calls, FastPathConfig::default(), true)?;

    let shutdown = CancellationToken::new();
    #[cfg(unix)]
    let sock_dir = ShortSocketDir::new("m17-ipc")?;
    #[cfg(unix)]
    let sock_path = sock_dir.socket_path("gap.sock");
    #[cfg(unix)]
    let srv_handle = {
        let listener = bind_secure_uds(&sock_path)?;
        let owner_uid = socket_owner_uid(&sock_path)?;
        let st = Arc::clone(&harness.state);
        let sd = shutdown.clone();
        tokio::spawn(async move {
            serve_unix_listener(
                listener,
                owner_uid,
                st,
                LocalIpcServeOptions {
                    shutdown_grace: Duration::from_secs(2),
                    ..LocalIpcServeOptions::default()
                },
                sd,
            )
            .await
        })
    };

    #[cfg(unix)]
    let (mut ndjson_client, mut gapb_client) = (
        LocalIpcClient::connect_unix(&sock_path).await?,
        LocalIpcClient::connect_unix(&sock_path).await?,
    );
    #[cfg(not(unix))]
    let (srv_handle_gapb, mut ndjson_client, mut gapb_client) = {
        let (c_io1, s_io1) = tokio::io::duplex(256 * 1024);
        let (sr1, sw1) = tokio::io::split(s_io1);
        let (cr1, cw1) = tokio::io::split(c_io1);
        let (c_io2, s_io2) = tokio::io::duplex(256 * 1024);
        let (sr2, sw2) = tokio::io::split(s_io2);
        let (cr2, cw2) = tokio::io::split(c_io2);
        let st1 = Arc::clone(&harness.state);
        let sd1 = shutdown.clone();
        let h1 = tokio::spawn(async move {
            serve_ndjson_stream(
                sr1,
                sw1,
                st1,
                LocalIpcServeOptions {
                    shutdown_grace: Duration::from_secs(2),
                    ..LocalIpcServeOptions::default()
                },
                None,
                sd1,
            )
            .await
        });
        let st2 = Arc::clone(&harness.state);
        let sd2 = shutdown.clone();
        let h2 = tokio::spawn(async move {
            serve_ndjson_stream(
                sr2,
                sw2,
                st2,
                LocalIpcServeOptions {
                    shutdown_grace: Duration::from_secs(2),
                    ..LocalIpcServeOptions::default()
                },
                None,
                sd2,
            )
            .await
        });
        (
            (h1, h2),
            LocalIpcClient::from_io(cr1, cw1),
            LocalIpcClient::from_io(cr2, cw2),
        )
    };

    let req = GraphqlRequest {
        query: Some(r#"{ order(id: "ord-1") { id sku totalCents } }"#.to_owned()),
        ..GraphqlRequest::default()
    };

    // Warmup both NDJSON and GAPB paths so response cache & codec buffers are primed evenly.
    for _ in 0..16 {
        let r1 = ndjson_client.execute(&req).await?;
        let r2 = gapb_client.execute_binary(&req).await?;
        if !r1.errors.is_empty()
            || !verify_order_graphql_data(r1.data.as_ref())
            || !r2.errors.is_empty()
            || !verify_order_graphql_data(r2.data.as_ref())
        {
            return Err(bench_err("IPC warmup response mismatch"));
        }
    }

    let mut rows = Vec::with_capacity(4);
    let mut all_pass = true;

    // 1. Sequential NDJSON
    let mut ndjson_lats = Vec::with_capacity(SUITE4_OPS);
    let mut ndjson_ok = true;
    let nd_started = Instant::now();
    for _ in 0..SUITE4_OPS {
        let s = Instant::now();
        let resp = ndjson_client.execute(&req).await?;
        ndjson_lats.push(s.elapsed().as_secs_f64() * 1_000_000.0);
        ndjson_ok &= resp.errors.is_empty() && verify_order_graphql_data(resp.data.as_ref());
    }
    let ndjson_elapsed = nd_started.elapsed();
    let ndjson_ops_s = throughput(SUITE4_OPS, ndjson_elapsed);
    all_pass &= ndjson_ok;
    rows.push(M17IpcRow {
        suite: "ipc_gapb_vs_ndjson".to_owned(),
        mode: "uds_ndjson_seq".to_owned(),
        ops_count: SUITE4_OPS,
        concurrency_width: 1,
        p50_us: percentile(&ndjson_lats, 0.50),
        p95_us: percentile(&ndjson_lats, 0.95),
        p99_us: percentile(&ndjson_lats, 0.99),
        throughput_ops_per_sec: ndjson_ops_s,
        speedup_vs_ndjson: 1.0,
        passed: ndjson_ok,
    });

    // 2. Sequential `GAPB` v1
    let mut gapb_seq_lats = Vec::with_capacity(SUITE4_OPS);
    let mut gapb_seq_ok = true;
    let gs_started = Instant::now();
    for _ in 0..SUITE4_OPS {
        let s = Instant::now();
        let resp = gapb_client.execute_binary(&req).await?;
        gapb_seq_lats.push(s.elapsed().as_secs_f64() * 1_000_000.0);
        gapb_seq_ok &= resp.errors.is_empty() && verify_order_graphql_data(resp.data.as_ref());
    }
    let gapb_seq_elapsed = gs_started.elapsed();
    let gapb_seq_ops_s = throughput(SUITE4_OPS, gapb_seq_elapsed);
    all_pass &= gapb_seq_ok;
    rows.push(M17IpcRow {
        suite: "ipc_gapb_vs_ndjson".to_owned(),
        mode: "uds_gapb_seq".to_owned(),
        ops_count: SUITE4_OPS,
        concurrency_width: 1,
        p50_us: percentile(&gapb_seq_lats, 0.50),
        p95_us: percentile(&gapb_seq_lats, 0.95),
        p99_us: percentile(&gapb_seq_lats, 0.99),
        throughput_ops_per_sec: gapb_seq_ops_s,
        speedup_vs_ndjson: if ndjson_ops_s > 0.0 {
            gapb_seq_ops_s / ndjson_ops_s
        } else {
            0.0
        },
        passed: gapb_seq_ok,
    });

    let rounds = SUITE4_OPS / SUITE4_PIPELINE_WIDTH;
    // 3. Pipelined `GAPB` v1 (16 concurrent frames)
    let mut gapb_pipe_lats = Vec::with_capacity(rounds);
    let mut gapb_pipe_ok = true;
    let gp_started = Instant::now();
    for _ in 0..rounds {
        let batch_reqs: Vec<(GraphqlRequest, Vec<gap_proto::wire::GapWireHeader>)> = (0
            ..SUITE4_PIPELINE_WIDTH)
            .map(|_| (req.clone(), Vec::new()))
            .collect();
        let s = Instant::now();
        let resps = gapb_client.execute_binary_pipelined(batch_reqs).await?;
        #[allow(clippy::cast_precision_loss)]
        let per_op_us = (s.elapsed().as_secs_f64() * 1_000_000.0) / (SUITE4_PIPELINE_WIDTH as f64);
        gapb_pipe_lats.push(per_op_us);
        gapb_pipe_ok &= resps.len() == SUITE4_PIPELINE_WIDTH
            && resps
                .iter()
                .all(|r| r.errors.is_empty() && verify_order_graphql_data(r.data.as_ref()));
    }
    let gapb_pipe_elapsed = gp_started.elapsed();
    let gapb_pipe_ops_s = throughput(rounds * SUITE4_PIPELINE_WIDTH, gapb_pipe_elapsed);
    all_pass &= gapb_pipe_ok;
    rows.push(M17IpcRow {
        suite: "ipc_gapb_vs_ndjson".to_owned(),
        mode: "uds_gapb_pipelined_16".to_owned(),
        ops_count: rounds * SUITE4_PIPELINE_WIDTH,
        concurrency_width: SUITE4_PIPELINE_WIDTH,
        p50_us: percentile(&gapb_pipe_lats, 0.50),
        p95_us: percentile(&gapb_pipe_lats, 0.95),
        p99_us: percentile(&gapb_pipe_lats, 0.99),
        throughput_ops_per_sec: gapb_pipe_ops_s,
        speedup_vs_ndjson: if ndjson_ops_s > 0.0 {
            gapb_pipe_ops_s / ndjson_ops_s
        } else {
            0.0
        },
        passed: gapb_pipe_ok,
    });

    // 4. Batched `GapWireBatchRequest` (16 items per frame, `FED-029`)
    let mut gapb_batch_lats = Vec::with_capacity(rounds);
    let mut gapb_batch_ok = true;
    let gb_started = Instant::now();
    for _ in 0..rounds {
        let batch_reqs: Vec<(GraphqlRequest, Vec<gap_proto::wire::GapWireHeader>)> = (0
            ..SUITE4_PIPELINE_WIDTH)
            .map(|_| (req.clone(), Vec::new()))
            .collect();
        let s = Instant::now();
        let resps = gapb_client.execute_binary_batch(batch_reqs).await?;
        #[allow(clippy::cast_precision_loss)]
        let per_op_us = (s.elapsed().as_secs_f64() * 1_000_000.0) / (SUITE4_PIPELINE_WIDTH as f64);
        gapb_batch_lats.push(per_op_us);
        gapb_batch_ok &= resps.len() == SUITE4_PIPELINE_WIDTH
            && resps
                .iter()
                .all(|r| r.errors.is_empty() && verify_order_graphql_data(r.data.as_ref()));
    }
    let gapb_batch_elapsed = gb_started.elapsed();
    let gapb_batch_ops_s = throughput(rounds * SUITE4_PIPELINE_WIDTH, gapb_batch_elapsed);
    all_pass &= gapb_batch_ok;
    rows.push(M17IpcRow {
        suite: "ipc_gapb_vs_ndjson".to_owned(),
        mode: "uds_gapb_batch_16".to_owned(),
        ops_count: rounds * SUITE4_PIPELINE_WIDTH,
        concurrency_width: SUITE4_PIPELINE_WIDTH,
        p50_us: percentile(&gapb_batch_lats, 0.50),
        p95_us: percentile(&gapb_batch_lats, 0.95),
        p99_us: percentile(&gapb_batch_lats, 0.99),
        throughput_ops_per_sec: gapb_batch_ops_s,
        speedup_vs_ndjson: if ndjson_ops_s > 0.0 {
            gapb_batch_ops_s / ndjson_ops_s
        } else {
            0.0
        },
        passed: gapb_batch_ok,
    });

    drop(ndjson_client);
    drop(gapb_client);
    shutdown.cancel();
    #[cfg(unix)]
    srv_handle
        .await
        .map_err(|e| bench_err(format!("IPC server join: {e}")))??;
    #[cfg(not(unix))]
    {
        let (h1, h2) = srv_handle_gapb;
        h1.await
            .map_err(|e| bench_err(format!("IPC ndjson server join: {e}")))??;
        h2.await
            .map_err(|e| bench_err(format!("IPC gapb server join: {e}")))??;
    }

    let pipelined_faster = gapb_pipe_ops_s > ndjson_ops_s && gapb_batch_ops_s > ndjson_ops_s;
    Ok((rows, all_pass && pipelined_faster))
}

struct MockMicroBatchExec {
    batches: AtomicUsize,
}

impl MicroBatchExecutor for MockMicroBatchExec {
    fn execute_batch<'a>(
        &'a self,
        _key: &'a MicroBatchKey,
        args: Vec<Option<prost_types::Struct>>,
    ) -> BoxFuture<'a, Result<Vec<Result<Value, GapError>>, GapError>> {
        self.batches.fetch_add(1, Ordering::AcqRel);
        Box::pin(async move {
            Ok(args
                .into_iter()
                .enumerate()
                .map(|(i, _)| Ok(json!({ "id": format!("ord-{i}"), "totalCents": 2500 })))
                .collect())
        })
    }
}

async fn run_micro_batch_and_spmc_suite() -> Result<(Vec<M17MicroBatchSpmcRow>, bool), BenchError> {
    let mut rows = Vec::with_capacity(3);
    let mut all_pass = true;
    let s_uid = shop_uid()?;
    let sel_hash = selection_hash_for(None);
    let tenant_a = TenantId::new("acme").map_err(|e| bench_err(format!("tenant a: {e:?}")))?;
    let tenant_b = TenantId::new("beta").map_err(|e| bench_err(format!("tenant b: {e:?}")))?;

    // 1. Baseline: `MicroBatchConfig { enabled: false }` (uncoalesced)
    let total_reads = SUITE5_COALESCE_ROUNDS * SUITE5_CONCURRENT_READERS;
    {
        let exec = Arc::new(MockMicroBatchExec {
            batches: AtomicUsize::new(0),
        });
        let coalescer = Arc::new(
            MicroBatchCoalescer::new(
                MicroBatchConfig::default(),
                Arc::clone(&exec) as Arc<dyn MicroBatchExecutor>,
            )
            .map_err(BenchError::from)?,
        );
        let key_a = MicroBatchKey {
            tenant: tenant_a.clone(),
            snapshot_gen: 1,
            branch_uid: s_uid,
            operation: "order".to_owned(),
            selection_hash: sel_hash,
        };
        let mut lats_us = Vec::with_capacity(total_reads);
        let mut ok = true;
        let started = Instant::now();
        for _ in 0..SUITE5_COALESCE_ROUNDS {
            let mut set = JoinSet::new();
            for _ in 0..SUITE5_CONCURRENT_READERS {
                let c = Arc::clone(&coalescer);
                let k = key_a.clone();
                set.spawn(async move {
                    let s = Instant::now();
                    let res = c.submit(k, None).await;
                    (s.elapsed().as_secs_f64() * 1_000_000.0, res.is_ok())
                });
            }
            while let Some(res) = set.join_next().await {
                if let Ok((lat, pass)) = res {
                    lats_us.push(lat);
                    ok &= pass;
                } else {
                    ok = false;
                }
            }
        }
        let elapsed = started.elapsed();
        let dispatches = exec.batches.load(Ordering::Acquire);
        ok &= dispatches == total_reads;
        all_pass &= ok;
        rows.push(M17MicroBatchSpmcRow {
            suite: "micro_batch_and_spmc".to_owned(),
            workload: "micro_batch_disabled_baseline".to_owned(),
            ops_count: total_reads,
            upstream_dispatches: dispatches,
            coalesced_or_delivered: 0,
            p50_us: percentile(&lats_us, 0.50),
            p95_us: percentile(&lats_us, 0.95),
            throughput_ops_per_sec: throughput(total_reads, elapsed),
            isolation_verified: true,
            passed: ok,
        });
    }

    // 2. Enabled `MicroBatchCoalescer` with cross-tenant isolation (`RUN-105`, `INV-09`, `INV-18`)
    {
        let exec = Arc::new(MockMicroBatchExec {
            batches: AtomicUsize::new(0),
        });
        let cfg = MicroBatchConfig {
            enabled: true,
            window_us: 300,
            max_batch: 64,
            ring_capacity: 1024,
            wait_strategy: WaitStrategy::Adaptive,
        };
        let coalescer = Arc::new(
            MicroBatchCoalescer::new(cfg, Arc::clone(&exec) as Arc<dyn MicroBatchExecutor>)
                .map_err(BenchError::from)?,
        );
        let key_a = MicroBatchKey {
            tenant: tenant_a.clone(),
            snapshot_gen: 1,
            branch_uid: s_uid,
            operation: "order".to_owned(),
            selection_hash: sel_hash,
        };
        let key_b = MicroBatchKey {
            tenant: tenant_b,
            snapshot_gen: 1,
            branch_uid: s_uid,
            operation: "order".to_owned(),
            selection_hash: sel_hash,
        };

        let mut lats_us = Vec::with_capacity(total_reads);
        let mut ok = true;
        let started = Instant::now();
        for _ in 0..SUITE5_COALESCE_ROUNDS {
            let mut set = JoinSet::new();
            for idx in 0..SUITE5_CONCURRENT_READERS {
                let c = Arc::clone(&coalescer);
                let k = if idx % 2 == 0 {
                    key_a.clone()
                } else {
                    key_b.clone()
                };
                set.spawn(async move {
                    let s = Instant::now();
                    let res = c.submit(k, None).await;
                    (s.elapsed().as_secs_f64() * 1_000_000.0, res.is_ok())
                });
            }
            while let Some(res) = set.join_next().await {
                if let Ok((lat, pass)) = res {
                    lats_us.push(lat);
                    ok &= pass;
                } else {
                    ok = false;
                }
            }
        }
        let elapsed = started.elapsed();
        let metrics = coalescer.metrics();
        let dispatches = exec.batches.load(Ordering::Acquire);
        let coalesced_saved = usize::try_from(metrics.coalesced_calls_saved).unwrap_or(usize::MAX);
        // Must coalesce calls AND keep >= 2 distinct tenant batches per coalesced wave.
        let iso_ok = dispatches >= SUITE5_COALESCE_ROUNDS * 2 && dispatches < total_reads;
        if let Ok(c) = Arc::try_unwrap(coalescer) {
            c.shutdown().await;
        }
        let row_pass = ok && iso_ok && coalesced_saved > 0;
        all_pass &= row_pass;
        rows.push(M17MicroBatchSpmcRow {
            suite: "micro_batch_and_spmc".to_owned(),
            workload: "micro_batch_coalescer_2_tenants".to_owned(),
            ops_count: total_reads,
            upstream_dispatches: dispatches,
            coalesced_or_delivered: coalesced_saved,
            p50_us: percentile(&lats_us, 0.50),
            p95_us: percentile(&lats_us, 0.95),
            throughput_ops_per_sec: throughput(total_reads, elapsed),
            isolation_verified: iso_ok,
            passed: row_pass,
        });
    }

    // 3. `DisruptorSubscriptionHub` SPMC fast/slow subscriber isolation (`RUN-104`, `INV-12`)
    {
        let base = Snapshot::empty_for_tenant(0, tenant_a);
        let comp = compose(&[shop_branch_input(s_uid)?])?;
        let ts = Timestamp::from_unix_millis(1_765_000_000_000)
            .map_err(|e| bench_err(format!("ts: {e:?}")))?;
        let snap = Arc::new(
            SnapshotBuilder::new(&base, comp)
                .built_at(ts)
                .builder("gapbench-spmc")
                .build(),
        );
        let spec = BranchSubscriptionSpec {
            branch_uid: s_uid,
            operation: "orderUpdated".to_owned(),
            response_key: "orderUpdated".to_owned(),
            return_type: Some("Order".to_owned()),
            arguments: None,
            selection: None,
            has_pii_scope: false,
            resume_token: String::new(),
            snapshot_generation: snap.generation,
            request_id: "m17-spmc-bench".to_owned(),
        };
        let hub =
            DisruptorSubscriptionHub::with_capacity(64, snap, spec, Arc::new(Redactor::new()))
                .map_err(|e| bench_err(format!("hub init: {e}")))?;

        let authz: Arc<dyn gap_exec::subscribe::SubscriptionEventAuthorizer> =
            Arc::new(AllowAllEventAuthorizer);
        let mut fast_sub = hub
            .subscribe(Arc::clone(&authz), false)
            .map_err(BenchError::from)?;
        let mut slow_sub = hub.subscribe(authz, false).map_err(BenchError::from)?;

        let mut fast_received = 0usize;
        let mut fast_tainted = true;
        let mut pub_lats_us = Vec::with_capacity(SUITE5_SPMC_EVENTS);
        let started = Instant::now();
        for seq in 0..SUITE5_SPMC_EVENTS {
            let s = Instant::now();
            let _ = hub.publish_payload(json!({ "id": format!("ord-{seq}"), "totalCents": 100 }));
            pub_lats_us.push(s.elapsed().as_secs_f64() * 1_000_000.0);

            for item in fast_sub.try_recv_batch(16) {
                if let BranchSubscriptionItem::Next(val) = item {
                    fast_received += 1;
                    fast_tainted &=
                        val["extensions"]["gap"]["taint"]["tag"] == json!("<gap:untrusted>");
                }
            }
        }
        while fast_received < SUITE5_SPMC_EVENTS {
            let drained = fast_sub.try_recv_batch(32);
            if drained.is_empty() {
                break;
            }
            for item in drained {
                if let BranchSubscriptionItem::Next(val) = item {
                    fast_received += 1;
                    fast_tainted &=
                        val["extensions"]["gap"]["taint"]["tag"] == json!("<gap:untrusted>");
                }
            }
        }
        let elapsed = started.elapsed();

        let slow_items = slow_sub.try_recv_batch(16);
        let slow_lag_detected = slow_items.iter().any(|item| {
            matches!(
                item,
                BranchSubscriptionItem::Error(err) if err.extensions.code == ErrorCode::Overloaded
            )
        });
        drop(slow_sub);
        let active_after_slow_drop = hub.active_subscribers();
        drop(fast_sub);
        hub.close();

        let spmc_ok = fast_received == SUITE5_SPMC_EVENTS
            && fast_tainted
            && slow_lag_detected
            && active_after_slow_drop == 1;
        all_pass &= spmc_ok;
        rows.push(M17MicroBatchSpmcRow {
            suite: "micro_batch_and_spmc".to_owned(),
            workload: "spmc_fast_slow_isolation".to_owned(),
            ops_count: SUITE5_SPMC_EVENTS,
            upstream_dispatches: SUITE5_SPMC_EVENTS,
            coalesced_or_delivered: fast_received,
            p50_us: percentile(&pub_lats_us, 0.50),
            p95_us: percentile(&pub_lats_us, 0.95),
            throughput_ops_per_sec: throughput(SUITE5_SPMC_EVENTS, elapsed),
            isolation_verified: slow_lag_detected && active_after_slow_drop == 1,
            passed: spmc_ok,
        });
    }

    Ok((rows, all_pass))
}

async fn drive_http_load(
    addr: std::net::SocketAddr,
    body: Arc<Vec<u8>>,
) -> (Vec<f64>, usize, Duration) {
    let mut set = JoinSet::new();
    let total = SUITE6_HTTP_CLIENTS * SUITE6_REQS_PER_CLIENT;
    let started = Instant::now();
    for _ in 0..SUITE6_HTTP_CLIENTS {
        let b = Arc::clone(&body);
        set.spawn(async move {
            let Ok(mut client) = Http1KeepAliveClient::connect(addr, M16_API_KEY).await else {
                return (Vec::new(), SUITE6_REQS_PER_CLIENT);
            };
            // Warm connection
            if client.post_graphql(&b).await.is_err() {
                return (Vec::new(), SUITE6_REQS_PER_CLIENT);
            }
            let mut lats = Vec::with_capacity(SUITE6_REQS_PER_CLIENT);
            let mut failures = 0usize;
            for _ in 0..SUITE6_REQS_PER_CLIENT {
                let s = Instant::now();
                match client.post_graphql(&b).await {
                    Ok((200, val)) if verify_order_graphql_data(val.get("data")) => {
                        lats.push(s.elapsed().as_secs_f64() * 1_000_000.0);
                    }
                    _ => failures += 1,
                }
            }
            (lats, failures)
        });
    }
    let mut all_lats = Vec::with_capacity(total);
    let mut total_failures = 0usize;
    while let Some(res) = set.join_next().await {
        match res {
            Ok((lats, f)) => {
                all_lats.extend(lats);
                total_failures += f;
            }
            Err(_) => total_failures += SUITE6_REQS_PER_CLIENT,
        }
    }
    let elapsed = started.elapsed();
    (all_lats, total_failures, elapsed)
}

async fn run_thread_per_core_http_suite() -> Result<(Vec<M17ThreadPerCoreRow>, bool), BenchError> {
    let q_calls = Arc::new(AtomicUsize::new(0));
    let m_calls = Arc::new(AtomicUsize::new(0));
    let harness = build_m17_harness(q_calls, m_calls, FastPathConfig::default(), true)?;

    let body = Arc::new(serde_json::to_vec(&json!({
        "query": "{ order(id: \"ord-1\") { id sku totalCents } }"
    }))?);
    let total_reqs = SUITE6_HTTP_CLIENTS * SUITE6_REQS_PER_CLIENT;

    let mut rows = Vec::with_capacity(2);
    let mut all_pass = true;

    // 1. Single-listener `gap_transport::serve` (`WorkStealing`)
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let single_addr = listener.local_addr()?;
    let (tx_stop, rx_stop) = oneshot::channel::<()>();
    let app = router(Arc::clone(&harness.state));
    let single_handle = tokio::spawn(serve(
        listener,
        app,
        async move {
            let _ = rx_stop.await;
        },
        ServeOptions {
            shutdown_grace: Duration::from_secs(2),
            tcp_nodelay: true,
            listen_backlog: 1024,
            ..ServeOptions::default()
        },
    ));
    let (single_lats, single_failures, single_elapsed) =
        drive_http_load(single_addr, Arc::clone(&body)).await;
    let drain_start = Instant::now();
    let _ = tx_stop.send(());
    single_handle
        .await
        .map_err(|e| bench_err(format!("single serve join: {e}")))??;
    let single_drain_ms = drain_start.elapsed().as_secs_f64() * 1_000.0;
    let single_ops_s = throughput(total_reqs, single_elapsed);
    let single_ok = single_failures == 0 && single_lats.len() == total_reqs;
    all_pass &= single_ok;
    rows.push(M17ThreadPerCoreRow {
        suite: "thread_per_core_http".to_owned(),
        topology: "work_stealing_single_listener".to_owned(),
        shards: 1,
        concurrent_clients: SUITE6_HTTP_CLIENTS,
        total_requests: total_reqs,
        failed_requests: single_failures,
        p50_us: percentile(&single_lats, 0.50),
        p95_us: percentile(&single_lats, 0.95),
        p99_us: percentile(&single_lats, 0.99),
        throughput_ops_per_sec: single_ops_s,
        speedup_vs_single_listener: 1.0,
        drain_ms: single_drain_ms,
        passed: single_ok,
    });

    // 2. Multi-shard `serve_thread_per_core` (`SO_REUSEPORT`, `4` shards)
    let tp_shutdown = CancellationToken::new();
    let tp_state = Arc::clone(&harness.state);
    let (tp_addr, tp_handle) = serve_thread_per_core(
        "127.0.0.1:0"
            .parse()
            .map_err(|e| bench_err(format!("parse addr: {e}")))?,
        SUITE6_SHARDS,
        move || router(Arc::clone(&tp_state)),
        tp_shutdown.clone(),
        ServeOptions {
            shutdown_grace: Duration::from_secs(2),
            tcp_nodelay: true,
            listen_backlog: 1024,
            ..ServeOptions::default()
        },
        None,
    )?;
    let (tp_lats, tp_failures, tp_elapsed) = drive_http_load(tp_addr, body).await;
    let tp_drain_start = Instant::now();
    tp_shutdown.cancel();
    tp_handle.join_async().await?;
    let tp_drain_ms = tp_drain_start.elapsed().as_secs_f64() * 1_000.0;
    let tp_ops_s = throughput(total_reqs, tp_elapsed);
    let tp_ok = tp_failures == 0 && tp_lats.len() == total_reqs;
    all_pass &= tp_ok;
    rows.push(M17ThreadPerCoreRow {
        suite: "thread_per_core_http".to_owned(),
        topology: "thread_per_core_4_shards".to_owned(),
        shards: SUITE6_SHARDS,
        concurrent_clients: SUITE6_HTTP_CLIENTS,
        total_requests: total_reqs,
        failed_requests: tp_failures,
        p50_us: percentile(&tp_lats, 0.50),
        p95_us: percentile(&tp_lats, 0.95),
        p99_us: percentile(&tp_lats, 0.99),
        throughput_ops_per_sec: tp_ops_s,
        speedup_vs_single_listener: if single_ops_s > 0.0 {
            tp_ops_s / single_ops_s
        } else {
            0.0
        },
        drain_ms: tp_drain_ms,
        passed: tp_ok,
    });

    Ok((rows, all_pass))
}

/// Executes all 6 deterministic M17 GAP-Bench LMAX & Binary IPC suites (`ADR-021`, `OPS-061`).
///
/// # Errors
///
/// Returns [`BenchError`] if any transport harness, socket, or I/O setup fails.
pub async fn run_m17_suites() -> Result<M17SuitesBundle, BenchError> {
    let build_profile = if cfg!(debug_assertions) {
        "debug".to_owned()
    } else {
        "release".to_owned()
    };
    let environment = M17Environment {
        git_commit: capture_git_commit(),
        os: std::env::consts::OS.to_owned(),
        arch: std::env::consts::ARCH.to_owned(),
        build_profile,
        seed: M17_SEED,
    };

    let (ring_throughput_rows, ring_throughput_pass) = run_ring_throughput_suite()?;
    let (audit_diamond_rows, audit_diamond_pass) = run_audit_diamond_suite()?;
    let (fast_path_rows, fast_path_pipeline_pass) = run_fast_path_pipeline_suite().await?;
    let (ipc_gapb_rows, ipc_gapb_pass) = run_ipc_gapb_vs_ndjson_suite().await?;
    let (micro_batch_spmc_rows, micro_batch_spmc_pass) = run_micro_batch_and_spmc_suite().await?;
    let (thread_per_core_rows, thread_per_core_pass) = run_thread_per_core_http_suite().await?;

    let all_m17_gates_pass = ring_throughput_pass
        && audit_diamond_pass
        && fast_path_pipeline_pass
        && ipc_gapb_pass
        && micro_batch_spmc_pass
        && thread_per_core_pass;

    Ok(M17SuitesBundle {
        schema_version: "gapbench-m17/v1".to_owned(),
        environment,
        ring_throughput_rows,
        audit_diamond_rows,
        fast_path_rows,
        ipc_gapb_rows,
        micro_batch_spmc_rows,
        thread_per_core_rows,
        m17_gates: M17GateSummary {
            ring_throughput_pass,
            audit_diamond_pass,
            fast_path_pipeline_pass,
            ipc_gapb_pass,
            micro_batch_spmc_pass,
            thread_per_core_pass,
            all_m17_gates_pass,
        },
    })
}

/// Renders deterministic Markdown comparing M17 LMAX results against M16 baselines (`ADR-021`).
#[must_use]
pub fn render_m17_readme(bundle: &M17SuitesBundle) -> String {
    let mut md = String::with_capacity(4096);
    let _ = writeln!(
        md,
        "# GAP-Bench M17 LMAX & Binary IPC Performance Suite (`GAP v1.4.0`)"
    );
    let _ = writeln!(md);
    let _ = writeln!(
        md,
        "Measured offline in `{}` mode (`{} {}`, commit `{}` , seed `{}`). Reference baselines come from checked-in M16 runs (`bench/results/m16/README.md`).",
        bundle.environment.build_profile,
        bundle.environment.os,
        bundle.environment.arch,
        bundle.environment.git_commit,
        bundle.environment.seed,
    );
    let _ = writeln!(md);
    let _ = writeln!(md, "## M17 Binary Gate Summary (`ADR-021`, `OPS-061`)");
    let _ = writeln!(md);
    let _ = writeln!(md, "| Suite | Claim Proven | Verdict |");
    let _ = writeln!(md, "|---|---|---|");
    let _ = writeln!(
        md,
        "| `ring_throughput` (`RUN-100..102`) | Safe-Rust `SpscRing` / `MpscRing` / `SpmcBroadcastRing` lossless Smart Batching outperforming `Mutex<VecDeque>` | **{}** |",
        verdict_label(bundle.m17_gates.ring_throughput_pass)
    );
    let _ = writeln!(
        md,
        "| `audit_diamond` (`RUN-103`, `INV-14`) | `NonBlockingAuditSequencer` SQLite WAL Smart Batching + intact BLAKE3 hash chain | **{}** |",
        verdict_label(bundle.m17_gates.audit_diamond_pass)
    );
    let _ = writeln!(
        md,
        "| `fast_path_pipeline` (`RUN-106..108`) | `OperationCache` + pre-parse `ResponseCache` latency reduction with strict Cedar tenant isolation | **{}** |",
        verdict_label(bundle.m17_gates.fast_path_pipeline_pass)
    );
    let _ = writeln!(
        md,
        "| `ipc_gapb_vs_ndjson` (`OPS-057..058`, `FED-029`) | Pipelined & batched `GAPB` v1 binary IPC frames outperforming sequential NDJSON | **{}** |",
        verdict_label(bundle.m17_gates.ipc_gapb_pass)
    );
    let _ = writeln!(
        md,
        "| `micro_batch_and_spmc` (`RUN-104..105`, `INV-18`) | Cross-request `MicroBatchCoalescer` collapsing + SPMC slow-subscriber `GAP_OVERLOADED` isolation | **{}** |",
        verdict_label(bundle.m17_gates.micro_batch_spmc_pass)
    );
    let _ = writeln!(
        md,
        "| `thread_per_core_http` (`OPS-059..060`, `RUN-090`) | `serve_thread_per_core` `SO_REUSEPORT` multi-shard concurrent HTTP/1.1 load with `0` failures | **{}** |",
        verdict_label(bundle.m17_gates.thread_per_core_pass)
    );

    let _ = writeln!(md);
    let _ = writeln!(
        md,
        "## Suite 1 — LMAX Ring Buffer Throughput (`RUN-100`, `RUN-101`, `RUN-102`)"
    );
    let _ = writeln!(md);
    let _ = writeln!(
        md,
        "| Variant | Topology | Delivered Ops | p50 (ns) | p95 (ns) | p99 (ns) | Throughput (ops/s) | vs Mutex | Verdict |"
    );
    let _ = writeln!(md, "|---|---|---:|---:|---:|---:|---:|---:|---|");
    for r in &bundle.ring_throughput_rows {
        let _ = writeln!(
            md,
            "| `{}` | `{}` | {} | {:.1} | {:.1} | {:.1} | {:.1} | {:.2}x | **{}** |",
            r.variant,
            r.topology,
            r.ops_count,
            r.p50_ns,
            r.p95_ns,
            r.p99_ns,
            r.throughput_ops_per_sec,
            r.speedup_vs_mutex,
            verdict_label(r.passed),
        );
    }

    let _ = writeln!(md);
    let _ = writeln!(
        md,
        "## Suite 2 — Diamond Non-Blocking Audit Sequencer (`RUN-103`, `INV-14`)"
    );
    let _ = writeln!(md);
    let _ = writeln!(
        md,
        "| Workload | Ops | Enqueue p50/p95/p99 (us) | Caller Enqueue (ops/s) | Sustained WAL Commit (ops/s) | Batches | Records/Batch | Intact Chain | Verdict |"
    );
    let _ = writeln!(md, "|---|---:|---:|---:|---:|---:|---:|---|---|");
    for r in &bundle.audit_diamond_rows {
        let _ = writeln!(
            md,
            "| `{}` | {} | {:.2} / {:.2} / {:.2} | {:.1} | {:.1} | {} | {:.1} | {} | **{}** |",
            r.workload,
            r.ops_count,
            r.enqueue_p50_us,
            r.enqueue_p95_us,
            r.enqueue_p99_us,
            r.enqueue_ops_per_sec,
            r.sustained_wal_commit_ops_per_sec,
            r.committed_batches,
            r.avg_records_per_batch,
            verdict_label(r.chain_verified),
            verdict_label(r.passed),
        );
    }

    let _ = writeln!(md);
    let _ = writeln!(
        md,
        "## Suite 3 — `OperationCache` & Pre-Parse `ResponseCache` Fast-Path (`RUN-106`..`RUN-108`)"
    );
    let _ = writeln!(md);
    let _ = writeln!(
        md,
        "| Mode | Ops | p50 (us) | p95 (us) | p99 (us) | Throughput (ops/s) | OpCache Hits | RespCache Hits | vs Uncached | Cedar Isolated | Verdict |"
    );
    let _ = writeln!(md, "|---|---:|---:|---:|---:|---:|---:|---:|---:|---|---|");
    for r in &bundle.fast_path_rows {
        let _ = writeln!(
            md,
            "| `{}` | {} | {:.1} | {:.1} | {:.1} | {:.1} | {} | {} | {:.2}x | {} | **{}** |",
            r.mode,
            r.ops_count,
            r.p50_us,
            r.p95_us,
            r.p99_us,
            r.throughput_ops_per_sec,
            r.operation_cache_hits,
            r.response_cache_hits,
            r.speedup_vs_baseline,
            verdict_label(r.cedar_isolation_verified),
            verdict_label(r.passed),
        );
    }

    let _ = writeln!(md);
    let _ = writeln!(
        md,
        "## Suite 4 — `GAPB` v1 Binary IPC vs NDJSON (`OPS-057`, `OPS-058`, `FED-029`)"
    );
    let _ = writeln!(md);
    let _ = writeln!(
        md,
        "| Mode | Width | Ops | p50 (us) | p95 (us) | p99 (us) | Throughput (ops/s) | vs NDJSON | Verdict |"
    );
    let _ = writeln!(md, "|---|---:|---:|---:|---:|---:|---:|---:|---|");
    for r in &bundle.ipc_gapb_rows {
        let _ = writeln!(
            md,
            "| `{}` | {} | {} | {:.1} | {:.1} | {:.1} | {:.1} | {:.2}x | **{}** |",
            r.mode,
            r.concurrency_width,
            r.ops_count,
            r.p50_us,
            r.p95_us,
            r.p99_us,
            r.throughput_ops_per_sec,
            r.speedup_vs_ndjson,
            verdict_label(r.passed),
        );
    }

    let _ = writeln!(md);
    let _ = writeln!(
        md,
        "## Suite 5 — `MicroBatchCoalescer` & SPMC Subscription Hub (`RUN-104`, `RUN-105`)"
    );
    let _ = writeln!(md);
    let _ = writeln!(
        md,
        "| Workload | Ops | Upstream Dispatches | Saved/Delivered | p50 (us) | p95 (us) | Throughput (ops/s) | Isolation | Verdict |"
    );
    let _ = writeln!(md, "|---|---:|---:|---:|---:|---:|---:|---|---|");
    for r in &bundle.micro_batch_spmc_rows {
        let _ = writeln!(
            md,
            "| `{}` | {} | {} | {} | {:.1} | {:.1} | {:.1} | {} | **{}** |",
            r.workload,
            r.ops_count,
            r.upstream_dispatches,
            r.coalesced_or_delivered,
            r.p50_us,
            r.p95_us,
            r.throughput_ops_per_sec,
            verdict_label(r.isolation_verified),
            verdict_label(r.passed),
        );
    }

    let _ = writeln!(md);
    let _ = writeln!(
        md,
        "## Suite 6 — Thread-per-Core `SO_REUSEPORT` HTTP/1.1 (`OPS-059`, `OPS-060`, `RUN-090`)"
    );
    let _ = writeln!(md);
    let _ = writeln!(
        md,
        "| Topology | Shards | Clients | Requests | Failed | p50 (us) | p95 (us) | p99 (us) | Throughput (ops/s) | vs Single | Drain (ms) | Verdict |"
    );
    let _ = writeln!(
        md,
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|"
    );
    for r in &bundle.thread_per_core_rows {
        let _ = writeln!(
            md,
            "| `{}` | {} | {} | {} | {} | {:.1} | {:.1} | {:.1} | {:.1} | {:.2}x | {:.2} | **{}** |",
            r.topology,
            r.shards,
            r.concurrent_clients,
            r.total_requests,
            r.failed_requests,
            r.p50_us,
            r.p95_us,
            r.p99_us,
            r.throughput_ops_per_sec,
            r.speedup_vs_single_listener,
            r.drain_ms,
            verdict_label(r.passed),
        );
    }

    let _ = writeln!(md);
    let _ = writeln!(md, "## M16 -> M17 Comparison Summary (`ADR-021`)");
    let _ = writeln!(md);
    let _ = writeln!(
        md,
        "| Metric | M16 Baseline (`v1.3.0`) | M17 Measured (`v1.4.0`) |"
    );
    let _ = writeln!(md, "|---|---|---|");
    if let Some(async_audit) = bundle.audit_diamond_rows.first() {
        let _ = writeln!(
            md,
            "| Audit caller path (4 producers) | `{M16_BASELINE_AUDIT_4REP_OPS_S:.1}` ops/s (in-memory Mutex chain) | `{:.1}` ops/s enqueue / `{:.2} us` p50 -> durable SQLite WAL ({:.1}x `fsync` batching) |",
            async_audit.enqueue_ops_per_sec,
            async_audit.enqueue_p50_us,
            async_audit.avg_records_per_batch,
        );
    }
    if let Some(pre) = bundle
        .fast_path_rows
        .iter()
        .find(|r| r.mode == "fast_path_pre_parse_response_cache")
    {
        let _ = writeln!(
            md,
            "| In-process cached GraphQL read | `{M16_BASELINE_CACHED_IN_PROCESS_P50_US:.1} us` p50 / `{M16_BASELINE_CACHED_IN_PROCESS_OPS_S:.1}` ops/s | `{:.1} us` p50 / `{:.1}` ops/s (pre-parse `ResponseCache`) |",
            pre.p50_us, pre.throughput_ops_per_sec,
        );
    }
    if let Some(pipe) = bundle
        .ipc_gapb_rows
        .iter()
        .find(|r| r.mode == "uds_gapb_pipelined_16")
    {
        let _ = writeln!(
            md,
            "| Local UDS IPC read path | `{M16_BASELINE_UDS_IPC_P50_US:.1} us` p50 / `{M16_BASELINE_UDS_IPC_OPS_S:.1}` ops/s (NDJSON seq) | `{:.1} us` p50 / `{:.1}` ops/s (`GAPB` v1 pipelined x{}) |",
            pipe.p50_us, pipe.throughput_ops_per_sec, pipe.concurrency_width,
        );
    }
    if let Some(tpc) = bundle
        .thread_per_core_rows
        .iter()
        .find(|r| r.topology == "thread_per_core_4_shards")
    {
        let _ = writeln!(
            md,
            "| HTTP/1.1 Keep-Alive throughput | `{M16_BASELINE_HTTP1_P50_US:.1} us` p50 / `{M16_BASELINE_HTTP1_OPS_S:.1}` ops/s (1 listener) | `{:.1} us` p50 / `{:.1}` ops/s (`SO_REUSEPORT` {} shards, {} concurrent clients) |",
            tpc.p50_us, tpc.throughput_ops_per_sec, tpc.shards, tpc.concurrent_clients,
        );
    }

    md
}

/// Writes `m17_suites.json` and `README.md` into `out_dir` (`ADR-021`).
///
/// # Errors
///
/// Returns [`BenchError`] on directory creation, serialization, or file write failures.
pub fn write_m17_bundle(out_dir: &Path, bundle: &M17SuitesBundle) -> Result<(), BenchError> {
    fs::create_dir_all(out_dir)?;
    let json_bytes = serde_json::to_vec_pretty(bundle)?;
    fs::write(out_dir.join("m17_suites.json"), json_bytes)?;
    let md = render_m17_readme(bundle);
    fs::write(out_dir.join("README.md"), md)?;
    Ok(())
}

/// Verifies an existing M17 benchmark directory (`m17_suites.json` + `README.md`).
///
/// # Errors
///
/// Returns [`BenchError`] if any required artifact is missing, malformed, or fails M17 gates.
pub fn verify_m17_bundle(dir: &Path) -> Result<M17SuitesBundle, BenchError> {
    let json_bytes = fs::read(dir.join("m17_suites.json"))?;
    let md = fs::read_to_string(dir.join("README.md"))?;
    let bundle: M17SuitesBundle = serde_json::from_slice(&json_bytes)?;

    if bundle.schema_version != "gapbench-m17/v1" {
        return Err(bench_err(format!(
            "unexpected M17 schema_version `{}`",
            bundle.schema_version
        )));
    }
    if bundle.ring_throughput_rows.len() < 6
        || !bundle.ring_throughput_rows.iter().all(|r| r.passed)
    {
        return Err(bench_err(
            "M17 Suite 1 ring_throughput_rows incomplete or failing",
        ));
    }
    if bundle.audit_diamond_rows.len() < 2
        || !bundle
            .audit_diamond_rows
            .iter()
            .all(|r| r.passed && r.chain_verified)
    {
        return Err(bench_err(
            "M17 Suite 2 audit_diamond_rows incomplete or failing",
        ));
    }
    if bundle.fast_path_rows.len() < 4 || !bundle.fast_path_rows.iter().all(|r| r.passed) {
        return Err(bench_err(
            "M17 Suite 3 fast_path_rows incomplete or failing",
        ));
    }
    if bundle.ipc_gapb_rows.len() < 4 || !bundle.ipc_gapb_rows.iter().all(|r| r.passed) {
        return Err(bench_err("M17 Suite 4 ipc_gapb_rows incomplete or failing"));
    }
    if bundle.micro_batch_spmc_rows.len() < 3
        || !bundle.micro_batch_spmc_rows.iter().all(|r| r.passed)
    {
        return Err(bench_err(
            "M17 Suite 5 micro_batch_spmc_rows incomplete or failing",
        ));
    }
    if bundle.thread_per_core_rows.len() < 2
        || !bundle
            .thread_per_core_rows
            .iter()
            .all(|r| r.passed && r.failed_requests == 0)
    {
        return Err(bench_err(
            "M17 Suite 6 thread_per_core_rows incomplete or failing",
        ));
    }
    if !bundle.m17_gates.all_m17_gates_pass {
        return Err(bench_err("M17 overall gate flag is false"));
    }
    for section in [
        "ring_throughput",
        "audit_diamond",
        "fast_path_pipeline",
        "ipc_gapb_vs_ndjson",
        "micro_batch_and_spmc",
        "thread_per_core_http",
    ] {
        if !md.contains(section) {
            return Err(bench_err(format!("M17 README missing `{section}`")));
        }
    }
    Ok(bundle)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use std::path::Path;

    use super::{run_m17_suites, verify_m17_bundle, write_m17_bundle};
    use tempfile::TempDir;

    // spec: OPS-061, RUN-100, RUN-101, RUN-102, RUN-103, RUN-104, RUN-105, RUN-106, RUN-107, RUN-108, OPS-057, OPS-058, OPS-059, OPS-060, FED-028, FED-029
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn m17_suites_meet_all_v14_lmax_gates_and_bundle_roundtrip_verifies() {
        let bundle = run_m17_suites().await.unwrap();
        assert!(bundle.m17_gates.ring_throughput_pass);
        assert!(bundle.m17_gates.audit_diamond_pass);
        assert!(bundle.m17_gates.fast_path_pipeline_pass);
        assert!(bundle.m17_gates.ipc_gapb_pass);
        assert!(bundle.m17_gates.micro_batch_spmc_pass);
        assert!(bundle.m17_gates.thread_per_core_pass);
        assert!(bundle.m17_gates.all_m17_gates_pass);

        let tmp = TempDir::new().unwrap();
        write_m17_bundle(tmp.path(), &bundle).unwrap();
        let verified = verify_m17_bundle(tmp.path()).unwrap();
        assert_eq!(
            verified.ring_throughput_rows.len(),
            bundle.ring_throughput_rows.len()
        );
        assert_eq!(
            verified.audit_diamond_rows.len(),
            bundle.audit_diamond_rows.len()
        );
        assert_eq!(verified.fast_path_rows.len(), bundle.fast_path_rows.len());
        assert_eq!(verified.ipc_gapb_rows.len(), bundle.ipc_gapb_rows.len());
        assert_eq!(
            verified.micro_batch_spmc_rows.len(),
            bundle.micro_batch_spmc_rows.len()
        );
        assert_eq!(
            verified.thread_per_core_rows.len(),
            bundle.thread_per_core_rows.len()
        );

        let checked_in = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../bench/results/m17");
        if checked_in.join("m17_suites.json").exists() {
            verify_m17_bundle(&checked_in).unwrap();
        }
    }
}
