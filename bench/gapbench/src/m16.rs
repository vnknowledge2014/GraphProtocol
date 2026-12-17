//! Deterministic M16 release benchmark suites for GAP v1.3.0 (`WP-M16-07`, `ADR-021`):
//! 1. `transport_matrix` (`OPS-050`, `OPS-051`, `OPS-055`, `FED-020`, `FED-021`):
//!    In-Process (`TransportEngine::execute`) vs Local UDS IPC (`gap_transport::local_ipc`)
//!    vs Persistent Stdio (`gap_ngc_sdk::stdio`) vs Loopback HTTP/1.1 (`gap_transport::serve` / `router`).
//! 2. `snapshot_cache_warm_startup` (`OPS-054`):
//!    Live `compose_with_active_joins` across 16/64 operations vs warm BLAKE3-verified `SnapshotCache::load`.
//! 3. `response_cache_offload` (`RUN-097`..`RUN-099`, `OPS-056`):
//!    Moka `ResponseCache` hit/miss latency, upstream `MockConnector` call offload percentage,
//!    `TransportOrigin` key isolation, and branch-level `invalidate_branch` invalidation.
//! 4. `distributed_store_cas` (`RUN-092`..`RUN-095`, `INV-02`, `INV-09`, `INV-14`):
//!    Multi-replica concurrent `IdempotencyStore` CAS dedup, `TaskStore` lease transitions,
//!    `AuditLog` BLAKE3 hash chaining, and `ContextStore` operations on `InMemoryClusterEngine`.
//! 5. `multidoor_hot_toggle_drain` (`OPS-050`, `RUN-090`, `INV-01`, `INV-02`):
//!    Concurrent GraphQL load across In-Process, UDS, and HTTP doors over shared `AppState`
//!    while enabling and draining UDS/HTTP doors with zero torn or failed in-flight requests.

use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::Barrier;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use futures_util::{StreamExt as _, stream};
use gap_core::clock::{Clock, ManualClock, Timestamp};
use gap_core::context::{Budget, Principal, PrincipalKind, RequestContext, TraceCtx};
use gap_core::ids::{BranchId, BranchUid, TaskId, TenantId};
use gap_core::joingraph::{
    JoinCardinality, JoinEdge, JoinGraph, JoinKeyPair, JoinStatus, JoinStrategy,
};
use gap_core::snapshot::{
    BranchStatus, Endpoint, Protocol, SNAPSHOT_FORMAT_VERSION, Snapshot, TrustTier,
};
use gap_core::traits::{GraphqlEngine as _, GraphqlRequest};
use gap_core::transport_mode::TransportOrigin;
use gap_exec::ConnectorRegistry;
use gap_index::HybridIndexConfig;
use gap_ngc_sdk::connector::CallScope;
use gap_ngc_sdk::core::{ServerConfig, ServerCore};
use gap_ngc_sdk::error::{json_map_to_prost_struct, prost_struct_to_json_map};
use gap_ngc_sdk::mock::MockConnector;
use gap_ngc_sdk::stdio::{StdioClientConfig, StdioRpcClient, serve_stdio_with_shutdown};
use gap_ngc_sdk::testing::{InMemoryGrpcHandle, in_memory_grpc};
use gap_ngc_sdk::uds::CancellationToken;
#[cfg(unix)]
use gap_ngc_sdk::uds::{bind_secure_uds, socket_owner_uid};
use gap_plan::PlanCache;
use gap_proto::ngc::v1::{
    Capabilities as ProtoCapabilities, Complete, ConnectorDescription, Limits as ProtoLimits,
    MetaSummary, MutateResponse, MutationOutcome, OpKind as ProtoOpKind,
    OperationDescriptor as ProtoOp, QueryRequest, QueryResponse, RowSetChunk, SideEffectHint,
    query_response,
};
use gap_sec::authz::{CompiledPolicySet, DEFAULT_CEDAR_SCHEMA, PolicyStore};
use gap_snapshot::{
    BoundedElementIndex, BranchInput, ElementIndexBuildConfig, SnapshotBuilder, SnapshotCache,
    SnapshotCacheError, SnapshotCacheKey, SnapshotCacheMiss, SnapshotHandle, compose,
    compose_with_active_joins,
};
use gap_store::audit::{AuditChain, AuditEntry, AuditLog, AuditVerifyReport};
use gap_store::idempotency::{
    DEFAULT_IDEMPOTENCY_TTL_MS, IdempotencyOutcome, IdempotencyStore, request_fingerprint,
};
use gap_store::tasks::{TaskEventRecord, TaskRecord, TaskStatus, TaskStore, TaskTransitionRequest};
use gap_store::types::{
    Caller, Direction, NewNode, NodeId, NodeType, Provenance, ScopeSpec, TraverseQuery,
};
use gap_store::{ContextStore, DistributedStore, DistributedStoreConfig, InMemoryClusterEngine};
#[cfg(unix)]
use gap_transport::local_ipc::{LocalIpcClient, LocalIpcServeOptions, serve_unix_listener};
use gap_transport::{
    ApiKeyRecord, AppState, Profile, ResponseCache, ResponseCacheConfig, ServeOptions,
    TransportConfig, TransportEngine, TransportMetrics, router, serve,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot, watch};

use crate::metrics::percentile;
use crate::synth::BenchError;

/// Fixed deterministic seed for all M16 GAP-Bench workloads (`ADR-021`).
pub const M16_SEED: u64 = 0x4741_504D_3136_0001;

pub(crate) const M16_API_KEY: &str = "gap_m16_bench_api_key_01";
const SHOP_UID_STR: &str = "018bcfe5-6c01-7010-8101-010101010101";
const CRM_UID_STR: &str = "018bcfe5-6c02-7020-8202-020202020202";

const SUITE1_WARMUP: usize = 32;
const SUITE1_OPS: usize = 500;
const SUITE2_SWEEP_OPS: &[usize] = &[16, 64];
const SUITE2_LIVE_WARMUP: usize = 3;
const SUITE2_LIVE_ITERS: usize = 40;
const SUITE2_WARM_WARMUP: usize = 5;
const SUITE2_WARM_ITERS: usize = 200;
const SUITE3_TOTAL_QUERIES: usize = 1_000;
const SUITE3_DISTINCT_KEYS: usize = 8;
const SUITE4_REPLICAS: &[usize] = &[4, 8];
const SUITE4_OPS_PER_REPLICA: usize = 250;
const SUITE5_TOGGLE_CYCLES: usize = 3;

static SHORT_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone)]
struct SplitMix64(u64);

impl SplitMix64 {
    const fn new(seed: u64) -> Self {
        Self(seed)
    }

    const fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
}

pub(crate) struct ShortSocketDir {
    path: PathBuf,
}

impl ShortSocketDir {
    pub(crate) fn new(tag: &str) -> Result<Self, BenchError> {
        let seq = SHORT_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("gm16-{tag}-{}-{seq}", std::process::id()));
        if path.exists() {
            let _ = fs::remove_dir_all(&path);
        }
        fs::create_dir_all(&path)?;
        Ok(Self { path })
    }

    pub(crate) fn socket_path(&self, name: &str) -> PathBuf {
        self.path.join("r").join(name)
    }
}

impl Drop for ShortSocketDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// Environment provenance recorded inside `m16_suites.json` (`ADR-021`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct M16Environment {
    /// Git commit SHA captured at benchmark execution time.
    pub git_commit: String,
    /// Target OS.
    pub os: String,
    /// Target CPU architecture.
    pub arch: String,
    /// Build optimization profile (`release` vs `debug`).
    pub build_profile: String,
    /// Deterministic PRNG seed (`M16_SEED`).
    pub seed: u64,
}

/// Suite 1 row comparing transport modes on identical GraphQL/NGC requests (`OPS-050`, `FED-020..021`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct M16TransportMatrixRow {
    /// Suite identifier (`transport_matrix`).
    pub suite: String,
    /// Transport mode (`in_process`, `local_uds_ipc`, `persistent_stdio`, `loopback_http1_keepalive`).
    pub mode: String,
    /// Workload descriptor.
    pub workload: String,
    /// Measured operations executed.
    pub ops_count: usize,
    /// Median (`p50`) latency in microseconds.
    pub p50_us: f64,
    /// 95th-percentile (`p95`) latency in microseconds.
    pub p95_us: f64,
    /// 99th-percentile (`p99`) latency in microseconds.
    pub p99_us: f64,
    /// Mean latency in microseconds.
    pub mean_us: f64,
    /// Throughput (`ops / sec`).
    pub throughput_ops_per_sec: f64,
    /// Ratio of `mode.p50_us / in_process.p50_us`.
    pub relative_to_in_process: f64,
    /// Normative spec IDs verified.
    pub invariants_verified: Vec<String>,
    /// True if 100% of responses matched expected payload with zero errors.
    pub passed: bool,
}

/// Suite 2 row comparing live `compose_with_active_joins` vs warm BLAKE3 `SnapshotCache::load` (`OPS-054`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct M16SnapshotCacheRow {
    /// Suite identifier (`snapshot_cache_warm_startup`).
    pub suite: String,
    /// Total GraphQL operations in composed supergraph (`16` or `64`).
    pub operations: usize,
    /// Number of composed branches (`4` or `16`).
    pub branches: usize,
    /// Number of active `@join` edges in the supergraph.
    pub active_joins: usize,
    /// Measured live composition iterations.
    pub iterations_live: usize,
    /// Measured warm cache load iterations.
    pub iterations_warm: usize,
    /// Live composition `p50` latency in microseconds.
    pub live_compose_p50_us: f64,
    /// Live composition `p95` latency in microseconds.
    pub live_compose_p95_us: f64,
    /// Live composition `p99` latency in microseconds.
    pub live_compose_p99_us: f64,
    /// Live composition throughput (`ops / sec`).
    pub live_compose_ops_per_sec: f64,
    /// Warm BLAKE3-verified `SnapshotCache::load` `p50` latency in microseconds.
    pub warm_cache_load_p50_us: f64,
    /// Warm BLAKE3-verified `SnapshotCache::load` `p95` latency in microseconds.
    pub warm_cache_load_p95_us: f64,
    /// Warm BLAKE3-verified `SnapshotCache::load` `p99` latency in microseconds.
    pub warm_cache_load_p99_us: f64,
    /// Warm cache load throughput (`ops / sec`).
    pub warm_cache_load_ops_per_sec: f64,
    /// Speedup ratio (`live_compose_p50_us / warm_cache_load_p50_us`).
    pub speedup_ratio: f64,
    /// Size of the persisted `.snapcache.json` envelope on disk in bytes.
    pub cache_entry_bytes: usize,
    /// Whether fail-closed tamper & model-mismatch miss checks passed.
    pub fail_closed_checks_passed: bool,
    /// Normative spec IDs verified.
    pub invariants_verified: Vec<String>,
    /// True if all integrity checks passed and warm load was faster than live composition.
    pub passed: bool,
}

/// Suite 3 row measuring `ResponseCache` hit/miss latency & upstream offload (`RUN-097..099`, `OPS-056`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct M16ResponseCacheRow {
    /// Suite identifier (`response_cache_offload`).
    pub suite: String,
    /// Workload descriptor.
    pub workload: String,
    /// Total queries executed in each pass (`1,000`).
    pub total_queries: usize,
    /// Number of distinct parameterized queries (`8`).
    pub distinct_queries: usize,
    /// Uncached baseline `p50` latency in microseconds.
    pub uncached_p50_us: f64,
    /// Uncached baseline `p95` latency in microseconds.
    pub uncached_p95_us: f64,
    /// Uncached baseline `p99` latency in microseconds.
    pub uncached_p99_us: f64,
    /// Uncached baseline throughput (`ops / sec`).
    pub uncached_ops_per_sec: f64,
    /// Cached `p50` latency in microseconds.
    pub cached_p50_us: f64,
    /// Cached `p95` latency in microseconds.
    pub cached_p95_us: f64,
    /// Cached `p99` latency in microseconds.
    pub cached_p99_us: f64,
    /// Cached throughput (`ops / sec`).
    pub cached_ops_per_sec: f64,
    /// `uncached_p95_us / cached_p95_us`.
    pub p95_speedup_ratio: f64,
    /// `cached_ops_per_sec / uncached_ops_per_sec`.
    pub throughput_speedup_ratio: f64,
    /// Upstream `MockConnector` calls observed with cache disabled.
    pub upstream_calls_uncached: usize,
    /// Upstream `MockConnector` calls observed with cache enabled.
    pub upstream_calls_cached: usize,
    /// Upstream DB/connector call offload percentage (`(1 - cached / uncached) * 100`).
    pub db_offload_pct: f64,
    /// Recorded `ResponseCache` hits.
    pub cache_hits: u64,
    /// Recorded `ResponseCache` misses.
    pub cache_misses: u64,
    /// Whether `TransportOrigin::LocalUnixSocket` vs `HttpServer` key isolation passed.
    pub origin_isolation_verified: bool,
    /// Whether `invalidate_branch` via `runPipeline` mutation passed.
    pub branch_invalidation_verified: bool,
    /// Normative spec IDs verified.
    pub invariants_verified: Vec<String>,
    /// True if all correctness, isolation, invalidation, and offload checks passed.
    pub passed: bool,
}

/// Suite 4 row measuring `DistributedStore` 4-trait multi-replica CAS throughput (`RUN-092..095`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct M16DistributedStoreRow {
    /// Suite identifier (`distributed_store_cas`).
    pub suite: String,
    /// Number of simulated parallel gateway replicas (`4` or `8`).
    pub replicas: usize,
    /// Workload (`idempotency_cas_dedup`, `task_cas_lease`, `audit_hash_chain`, `context_store_ops`).
    pub workload: String,
    /// Total completed operations across all parallel replicas.
    pub ops_count: usize,
    /// Median (`p50`) per-operation latency in microseconds.
    pub p50_us: f64,
    /// 95th-percentile (`p95`) per-operation latency in microseconds.
    pub p95_us: f64,
    /// 99th-percentile (`p99`) per-operation latency in microseconds.
    pub p99_us: f64,
    /// Aggregate cluster throughput (`ops / sec`).
    pub throughput_ops_per_sec: f64,
    /// Observed cluster CAS conflicts.
    pub cas_conflicts: u64,
    /// Observed cluster idempotency deduplication hits.
    pub idempotency_dedup_hits: u64,
    /// Observed serialized audit appends.
    pub audit_appends: u64,
    /// True when audit chain verification (or trait invariant check) succeeded.
    pub chain_verified: bool,
    /// Normative spec IDs verified.
    pub invariants_verified: Vec<String>,
    /// True if all concurrency and invariant checks passed.
    pub passed: bool,
}

/// Suite 5 row measuring multi-door concurrent GraphQL drain during hot-toggles (`OPS-050`, `RUN-090`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct M16MultiDoorDrainRow {
    /// Suite identifier (`multidoor_hot_toggle_drain`).
    pub suite: String,
    /// Number of full UDS/HTTP enable+drain cycles executed under concurrent load.
    pub toggle_cycles: usize,
    /// Total GraphQL requests dispatched across all doors.
    pub total_requests: usize,
    /// Requests returning valid `data` and zero errors.
    pub succeeded_requests: usize,
    /// Torn, dropped, or failed requests (must be `0`).
    pub failed_or_torn_requests: usize,
    /// Requests served via in-process `TransportEngine`.
    pub in_process_requests: usize,
    /// Requests served via `local_ipc` UDS door.
    pub uds_requests: usize,
    /// Requests served via loopback HTTP/1.1 door.
    pub http_requests: usize,
    /// Median (`p50`) request latency in microseconds.
    pub p50_us: f64,
    /// 95th-percentile (`p95`) request latency in microseconds.
    pub p95_us: f64,
    /// 99th-percentile (`p99`) request latency in microseconds.
    pub p99_us: f64,
    /// Aggregate request throughput (`ops / sec`).
    pub throughput_ops_per_sec: f64,
    /// Maximum graceful drain duration across all UDS/HTTP toggles in milliseconds.
    pub max_drain_ms: f64,
    /// Normative spec IDs verified.
    pub invariants_verified: Vec<String>,
    /// True if `failed_or_torn_requests == 0` and all doors drained cleanly.
    pub passed: bool,
}

/// Binary M16 gate summary (`ADR-021`, `WP-M16-07`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct M16GateSummary {
    /// Suite 1: All 4 transport modes execute identical operations with 0 errors.
    pub transport_matrix_pass: bool,
    /// Suite 2: `SnapshotCache` warm BLAKE3 load beats live composition with fail-closed miss checks.
    pub snapshot_cache_warm_pass: bool,
    /// Suite 3: `ResponseCache` achieves substantial DB offload with origin isolation & mutation invalidation.
    pub response_cache_offload_pass: bool,
    /// Suite 4: `DistributedStore` 4-trait multi-replica CAS concurrency passes with intact audit chain.
    pub distributed_store_cas_pass: bool,
    /// Suite 5: Multi-door hot-toggle drain achieves `0` torn/failed in-flight requests.
    pub multidoor_hot_toggle_drain_pass: bool,
    /// Conjunction of all M16 gates.
    pub all_m16_gates_pass: bool,
}

/// Complete M16 benchmark bundle written to `bench/results/m16/m16_suites.json` (`ADR-021`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct M16SuitesBundle {
    /// Schema identifier (`"gapbench-m16/v1"`).
    pub schema_version: String,
    /// Build, host, git commit, and seed metadata.
    pub environment: M16Environment,
    /// Suite 1 rows.
    pub transport_matrix: Vec<M16TransportMatrixRow>,
    /// Suite 2 rows.
    pub snapshot_cache_rows: Vec<M16SnapshotCacheRow>,
    /// Suite 3 rows.
    pub response_cache_rows: Vec<M16ResponseCacheRow>,
    /// Suite 4 rows.
    pub distributed_store_rows: Vec<M16DistributedStoreRow>,
    /// Suite 5 rows.
    pub multidoor_drain_rows: Vec<M16MultiDoorDrainRow>,
    /// Evaluated M16 gates.
    pub m16_gates: M16GateSummary,
}

pub(crate) fn bench_err(msg: impl Into<String>) -> BenchError {
    BenchError::Cli(msg.into())
}

pub(crate) fn capture_git_commit() -> String {
    Command::new("git")
        .args(["rev-parse", "--short=7", "HEAD"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map_or_else(|| "unknown".to_owned(), |s| s.trim().to_owned())
}

#[allow(clippy::cast_precision_loss)]
pub(crate) fn throughput(ops: usize, elapsed: Duration) -> f64 {
    let secs = elapsed.as_secs_f64();
    if secs > 0.0 { (ops as f64) / secs } else { 0.0 }
}

#[allow(clippy::cast_precision_loss)]
pub(crate) fn mean(samples: &[f64]) -> f64 {
    if samples.is_empty() {
        return 0.0;
    }
    samples.iter().sum::<f64>() / (samples.len() as f64)
}

pub(crate) fn shop_uid() -> Result<BranchUid, BenchError> {
    BranchUid::parse(SHOP_UID_STR).map_err(|e| bench_err(format!("invalid shop uid: {e:?}")))
}

fn crm_uid() -> Result<BranchUid, BenchError> {
    BranchUid::parse(CRM_UID_STR).map_err(|e| bench_err(format!("invalid crm uid: {e:?}")))
}

fn make_op_desc(
    name: &str,
    kind: ProtoOpKind,
    weight: u32,
    se: SideEffectHint,
    idempotent: bool,
) -> ProtoOp {
    ProtoOp {
        name: name.to_owned(),
        kind: kind as i32,
        description: format!("bench.{name}"),
        input_schema: None,
        output_schema: None,
        side_effect_hint: se as i32,
        idempotent_hint: idempotent,
        supports_dry_run: false,
        compensation_operation: String::new(),
        examples: Vec::new(),
        cost_weight: weight,
        pagination: 0,
        key_fields: Vec::new(),
        annotations: HashMap::new(),
    }
}

pub(crate) fn shop_branch_input(uid: BranchUid) -> Result<BranchInput, BenchError> {
    let sdl = r#"
type Order {
    id: ID!
    sku: String!
    totalCents: Int! @cost(weight: 2)
}

type Query {
    shopVersion: String! @cost(weight: 1)
    order(id: ID!): Order @cost(weight: 2)
    shopDrainProbe(seq: Int!): String! @cost(weight: 1)
}

type Mutation {
    createOrder(sku: String!): Order! @cost(weight: 5) @compensate(with: "cancelOrder")
    cancelOrder(sku: String!): Boolean! @cost(weight: 1)
}
"#;
    Ok(BranchInput {
        id: BranchId::new("shop").map_err(|e| bench_err(format!("branch id: {e:?}")))?,
        uid,
        protocol: Protocol::Grpc,
        trust: TrustTier::T0,
        endpoint: Endpoint {
            uri: "https://shop.m16.internal:8443".to_owned(),
            transport: "grpc".to_owned(),
        },
        description: ConnectorDescription {
            connector_id: "shop".to_owned(),
            connector_version: "1.0.0".to_owned(),
            ngc_version: "gap/0.1".to_owned(),
            protocol: gap_proto::ngc::v1::Protocol::Grpc as i32,
            spec_hash: "11".repeat(32),
            capabilities: Some(ProtoCapabilities {
                foreach_batch: true,
                idempotency: true,
                ..ProtoCapabilities::default()
            }),
            limits: Some(ProtoLimits {
                max_batch_size: 64,
                max_in_flight: 128,
                max_page_size: 200,
                default_timeout_ms: 120_000,
                max_response_bytes: 4_194_304,
            }),
            schema_sdl: sdl.to_owned(),
            operations: vec![
                make_op_desc(
                    "shopVersion",
                    ProtoOpKind::Query,
                    1,
                    SideEffectHint::SeNone,
                    true,
                ),
                make_op_desc("order", ProtoOpKind::Query, 2, SideEffectHint::SeNone, true),
                make_op_desc(
                    "shopDrainProbe",
                    ProtoOpKind::Query,
                    1,
                    SideEffectHint::SeNone,
                    true,
                ),
                {
                    let mut op = make_op_desc(
                        "createOrder",
                        ProtoOpKind::Mutation,
                        5,
                        SideEffectHint::SeReversible,
                        false,
                    );
                    op.compensation_operation = "cancelOrder".to_owned();
                    op
                },
                make_op_desc(
                    "cancelOrder",
                    ProtoOpKind::Mutation,
                    1,
                    SideEffectHint::SeReversible,
                    false,
                ),
            ],
            meta: Some(MetaSummary {
                node_categories: Vec::new(),
                edge_predicates: Vec::new(),
                synopsis_hint: "shop-m16".to_owned(),
            }),
            auth: None,
        },
        status: BranchStatus::Active,
    })
}

fn crm_branch_input(uid: BranchUid) -> Result<BranchInput, BenchError> {
    let sdl = r#"
type Lead {
    id: ID!
    email: String!
}

type Query {
    lead(id: ID!): Lead @cost(weight: 2)
}
"#;
    Ok(BranchInput {
        id: BranchId::new("crm").map_err(|e| bench_err(format!("branch id: {e:?}")))?,
        uid,
        protocol: Protocol::Grpc,
        trust: TrustTier::T1,
        endpoint: Endpoint {
            uri: "https://crm.m16.internal:8443".to_owned(),
            transport: "grpc".to_owned(),
        },
        description: ConnectorDescription {
            connector_id: "crm".to_owned(),
            connector_version: "1.0.0".to_owned(),
            ngc_version: "gap/0.1".to_owned(),
            protocol: gap_proto::ngc::v1::Protocol::Grpc as i32,
            spec_hash: "22".repeat(32),
            capabilities: Some(ProtoCapabilities::default()),
            limits: Some(ProtoLimits {
                max_batch_size: 64,
                max_in_flight: 128,
                max_page_size: 200,
                default_timeout_ms: 120_000,
                max_response_bytes: 4_194_304,
            }),
            schema_sdl: sdl.to_owned(),
            operations: vec![make_op_desc(
                "lead",
                ProtoOpKind::Query,
                2,
                SideEffectHint::SeNone,
                true,
            )],
            meta: Some(MetaSummary {
                node_categories: Vec::new(),
                edge_predicates: Vec::new(),
                synopsis_hint: "crm-m16".to_owned(),
            }),
            auth: None,
        },
        status: BranchStatus::Active,
    })
}

fn rows_chunk(rows: Vec<Value>) -> QueryResponse {
    QueryResponse {
        chunk: Some(query_response::Chunk::Rows(RowSetChunk {
            foreach_index: 0,
            rows: rows
                .iter()
                .filter_map(|v| v.as_object().map(json_map_to_prost_struct))
                .collect(),
            last_for_index: true,
            error: None,
        })),
    }
}

fn complete_chunk() -> QueryResponse {
    QueryResponse {
        chunk: Some(query_response::Chunk::Complete(Complete {
            upstream_calls: 1,
            ..Complete::default()
        })),
    }
}

pub(crate) fn build_shop_mock(
    query_calls: Arc<AtomicUsize>,
    mut_calls: Arc<AtomicUsize>,
    drain_gate: Option<(mpsc::UnboundedSender<()>, watch::Receiver<u64>)>,
) -> MockConnector {
    MockConnector::new()
        .on_query(move |req, _scope| {
            let n = query_calls.fetch_add(1, Ordering::SeqCst) + 1;
            let op = req.operation.as_str();
            if op == "shopDrainProbe"
                && let Some((entered_tx, mut release_rx)) = drain_gate.clone()
            {
                let args = req.arguments.as_ref().map(prost_struct_to_json_map);
                let seq = args
                    .as_ref()
                    .and_then(|m| m.get("seq"))
                    .and_then(Value::as_i64)
                    .unwrap_or(0);
                let target = *release_rx.borrow_and_update() + 1;
                let first = stream::once(async move {
                    let _ = entered_tx.send(());
                    let _ = release_rx.wait_for(|&v| v >= target).await;
                    Ok(rows_chunk(vec![json!({
                        "value": format!("drained-{seq}")
                    })]))
                });
                let tail = stream::once(async { Ok(complete_chunk()) });
                return Ok(Box::pin(first.chain(tail)));
            }
            let rows = match op {
                "shopVersion" => vec![json!({ "value": format!("shop-rev-{n}") })],
                "order" => {
                    let args = req.arguments.as_ref().map(prost_struct_to_json_map);
                    let id = args
                        .as_ref()
                        .and_then(|m| m.get("id"))
                        .and_then(Value::as_str)
                        .unwrap_or("ord-1")
                        .to_owned();
                    vec![json!({
                        "id": id,
                        "sku": "SKU-ALPHA",
                        "totalCents": 2500
                    })]
                }
                "shopDrainProbe" => vec![json!({ "value": "drained-fast" })],
                _ => Vec::new(),
            };
            Ok(Box::pin(stream::iter(vec![
                Ok(rows_chunk(rows)),
                Ok(complete_chunk()),
            ])))
        })
        .on_mutate(move |req, _scope| {
            mut_calls.fetch_add(1, Ordering::SeqCst);
            let args = req.arguments.as_ref().map(prost_struct_to_json_map);
            let sku = args
                .as_ref()
                .and_then(|m| m.get("sku"))
                .and_then(Value::as_str)
                .unwrap_or("SKU-NEW")
                .to_owned();
            let mut row = Map::new();
            row.insert("id".to_owned(), json!("ord-created"));
            row.insert("sku".to_owned(), json!(sku));
            row.insert("totalCents".to_owned(), json!(999));
            Ok(MutateResponse {
                outcome: MutationOutcome::OutcomeApplied as i32,
                was_replayed: false,
                result: Some(json_map_to_prost_struct(&row)),
                dry_run_report: None,
                compensation_token: String::new(),
                error: None,
            })
        })
}

fn build_crm_mock(query_calls: Arc<AtomicUsize>) -> MockConnector {
    MockConnector::new().on_query(move |req, _scope| {
        let n = query_calls.fetch_add(1, Ordering::SeqCst) + 1;
        let args = req.arguments.as_ref().map(prost_struct_to_json_map);
        let id = args
            .as_ref()
            .and_then(|m| m.get("id"))
            .and_then(Value::as_str)
            .unwrap_or("lead-1")
            .to_owned();
        let rows = vec![json!({
            "id": id,
            "email": format!("lead-{n}@example.test")
        })];
        Ok(Box::pin(stream::iter(vec![
            Ok(rows_chunk(rows)),
            Ok(complete_chunk()),
        ])))
    })
}

pub(crate) fn permissive_cedar_policy_store() -> Result<Arc<PolicyStore>, BenchError> {
    let policy_src = r#"
        permit(
            principal,
            action in [
                Action::"Discover",
                Action::"Execute",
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
    "#;
    let compiled = CompiledPolicySet::compile(DEFAULT_CEDAR_SCHEMA, &[policy_src])
        .map_err(|e| bench_err(format!("compile cedar policy: {e:?}")))?;
    Ok(Arc::new(PolicyStore::new(compiled)))
}

pub(crate) struct M16TransportHarness {
    pub(crate) state: Arc<AppState>,
    _shop_grpc: InMemoryGrpcHandle,
    _crm_grpc: InMemoryGrpcHandle,
}

pub(crate) fn build_transport_harness(
    shop_mock: MockConnector,
    crm_mock: Option<MockConnector>,
    response_cache: Option<Arc<ResponseCache>>,
) -> Result<M16TransportHarness, BenchError> {
    let clock = Arc::new(ManualClock::new(1_765_000_000_000));
    let clock_dyn: Arc<dyn Clock> = clock;
    let s_uid = shop_uid()?;
    let c_uid = crm_uid()?;

    let mut cfg = TransportConfig::for_profile(Profile::Dev);
    cfg.limits.request_deadline_ms = 30_000;
    cfg.api_keys.push(ApiKeyRecord::from_raw_key(
        "m16-bench-client",
        M16_API_KEY,
        TenantId::default_tenant(),
        ["read", "read:all", "write", "mutate:run"]
            .into_iter()
            .map(str::to_owned)
            .collect(),
    ));

    let base = Snapshot::empty_for_tenant(0, cfg.default_tenant.clone());
    let mut inputs = vec![shop_branch_input(s_uid)?];
    if crm_mock.is_some() {
        inputs.push(crm_branch_input(c_uid)?);
    }
    let comp = compose(&inputs)?;
    let ts = Timestamp::from_unix_millis(1_765_000_000_000)
        .map_err(|e| bench_err(format!("timestamp: {e:?}")))?;
    let snap = SnapshotBuilder::new(&base, comp)
        .built_at(ts)
        .builder("gapbench-m16")
        .build();
    let snapshot_handle = Arc::new(SnapshotHandle::new(snap));

    let srv_cfg = ServerConfig::default()
        .with_clock(Arc::clone(&clock_dyn))
        .with_max_in_flight(256);
    let shop_core = Arc::new(ServerCore::new(shop_mock, srv_cfg.clone()));
    let (shop_client, shop_grpc) = in_memory_grpc(shop_core);
    let mut reg_builder = ConnectorRegistry::builder().register(s_uid, Arc::new(shop_client), 128);

    let crm_grpc = if let Some(crm) = crm_mock {
        let crm_core = Arc::new(ServerCore::new(crm, srv_cfg));
        let (crm_client, crm_h) = in_memory_grpc(crm_core);
        reg_builder = reg_builder.register(c_uid, Arc::new(crm_client), 128);
        crm_h
    } else {
        let dummy = MockConnector::new();
        let crm_core = Arc::new(ServerCore::new(dummy, srv_cfg));
        let (_c, crm_h) = in_memory_grpc(crm_core);
        crm_h
    };
    let registry = Arc::new(reg_builder.build());

    let mut state = AppState::new(
        snapshot_handle,
        registry,
        Arc::new(PlanCache::default()),
        cfg,
        Arc::new(TransportMetrics::new()),
    )
    .with_clock(clock_dyn)
    .with_policy_store(permissive_cedar_policy_store()?);

    if let Some(cache) = response_cache {
        state = state.with_response_cache(cache);
    }

    Ok(M16TransportHarness {
        state: Arc::new(state),
        _shop_grpc: shop_grpc,
        _crm_grpc: crm_grpc,
    })
}

pub(crate) fn make_in_process_ctx(
    snapshot: Arc<Snapshot>,
    principal_id: &str,
    origin: TransportOrigin,
) -> Result<RequestContext, BenchError> {
    let tenant = TenantId::default_tenant();
    let mut principal = Principal::new(principal_id, PrincipalKind::Agent, tenant.clone())
        .with_transport_origin(origin, None, None);
    principal.scopes = ["read", "read:all", "write", "mutate:run"]
        .into_iter()
        .map(str::to_owned)
        .collect();
    RequestContext::try_new(
        BranchUid::new_v7().as_uuid(),
        tenant,
        principal,
        Instant::now() + Duration::from_secs(30),
        Budget::new(500_000),
        TraceCtx::generate_root(false),
        0,
        None,
        snapshot,
    )
    .map_err(BenchError::from)
}

pub(crate) struct Http1KeepAliveClient {
    reader: BufReader<TcpStream>,
    host_header: String,
    auth_header: String,
}

impl Http1KeepAliveClient {
    pub(crate) async fn connect(
        addr: std::net::SocketAddr,
        bearer_key: &str,
    ) -> Result<Self, BenchError> {
        let stream = TcpStream::connect(addr).await?;
        stream.set_nodelay(true)?;
        Ok(Self {
            reader: BufReader::new(stream),
            host_header: addr.to_string(),
            auth_header: format!("Bearer {bearer_key}"),
        })
    }

    pub(crate) async fn post_graphql(&mut self, body: &[u8]) -> Result<(u16, Value), BenchError> {
        let header = format!(
            "POST /graphql HTTP/1.1\r\nHost: {}\r\nAuthorization: {}\r\nContent-Type: application/json\r\nAccept: application/graphql-response+json\r\nConnection: keep-alive\r\nContent-Length: {}\r\n\r\n",
            self.host_header,
            self.auth_header,
            body.len(),
        );
        self.reader.get_mut().write_all(header.as_bytes()).await?;
        self.reader.get_mut().write_all(body).await?;
        self.reader.get_mut().flush().await?;

        let mut status_line = String::new();
        let n = self.reader.read_line(&mut status_line).await?;
        if n == 0 {
            return Err(bench_err("unexpected EOF reading HTTP/1.1 status line"));
        }
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
            .ok_or_else(|| bench_err(format!("malformed HTTP status line: {status_line:?}")))?;

        let mut content_length: Option<usize> = None;
        let mut chunked = false;
        loop {
            let mut line = String::new();
            let read_n = self.reader.read_line(&mut line).await?;
            if read_n == 0 {
                return Err(bench_err("unexpected EOF reading HTTP/1.1 headers"));
            }
            let trimmed = line.trim_end_matches(['\r', '\n']);
            if trimmed.is_empty() {
                break;
            }
            if let Some((name, val)) = trimmed.split_once(':') {
                let name_lower = name.trim().to_ascii_lowercase();
                if name_lower == "content-length" {
                    content_length = val.trim().parse::<usize>().ok();
                } else if name_lower == "transfer-encoding"
                    && val.to_ascii_lowercase().contains("chunked")
                {
                    chunked = true;
                }
            }
        }

        let resp_bytes = if chunked {
            let mut out = Vec::new();
            loop {
                let mut size_line = String::new();
                let sn = self.reader.read_line(&mut size_line).await?;
                if sn == 0 {
                    return Err(bench_err("unexpected EOF reading chunked size"));
                }
                let size_hex = size_line
                    .trim_end_matches(['\r', '\n'])
                    .split(';')
                    .next()
                    .unwrap_or("")
                    .trim();
                let chunk_len = usize::from_str_radix(size_hex, 16)
                    .map_err(|e| bench_err(format!("invalid chunk len {size_hex:?}: {e}")))?;
                if chunk_len == 0 {
                    loop {
                        let mut trailer = String::new();
                        let tn = self.reader.read_line(&mut trailer).await?;
                        if tn == 0 || trailer.trim_end_matches(['\r', '\n']).is_empty() {
                            break;
                        }
                    }
                    break;
                }
                let mut buf = vec![0_u8; chunk_len];
                self.reader.read_exact(&mut buf).await?;
                out.extend_from_slice(&buf);
                let mut crlf = [0_u8; 2];
                self.reader.read_exact(&mut crlf).await?;
            }
            out
        } else if let Some(len) = content_length {
            let mut buf = vec![0_u8; len];
            self.reader.read_exact(&mut buf).await?;
            buf
        } else {
            return Err(bench_err(
                "HTTP/1.1 response missing both Content-Length and chunked encoding",
            ));
        };

        let val: Value = serde_json::from_slice(&resp_bytes)?;
        Ok((status, val))
    }
}

pub(crate) fn verify_order_graphql_data(data: Option<&Value>) -> bool {
    let Some(obj) = data else {
        return false;
    };
    obj["order"]["id"] == json!("ord-1")
        && obj["order"]["sku"] == json!("SKU-ALPHA")
        && obj["order"]["totalCents"] == json!(2500)
}

async fn run_transport_matrix_suite() -> Result<(Vec<M16TransportMatrixRow>, bool), BenchError> {
    let query_calls = Arc::new(AtomicUsize::new(0));
    let mut_calls = Arc::new(AtomicUsize::new(0));
    let harness = build_transport_harness(
        build_shop_mock(Arc::clone(&query_calls), Arc::clone(&mut_calls), None),
        None,
        None,
    )?;

    let gql_query = r#"{ order(id: "ord-1") { id sku totalCents } }"#;
    let gql_req = GraphqlRequest {
        query: Some(gql_query.to_owned()),
        operation_name: None,
        variables: Map::new(),
        extensions: Map::new(),
    };
    let http_body = serde_json::to_vec(&json!({ "query": gql_query }))?;

    let mut rows = Vec::with_capacity(4);
    let mut all_pass = true;

    // 1. In-Process (`TransportEngine::execute`)
    let in_proc_p50: f64;
    {
        let engine = TransportEngine::new(Arc::clone(&harness.state));
        let snap = harness.state.snapshot.pin();
        let ctx = make_in_process_ctx(Arc::clone(&snap), "m16-inproc", TransportOrigin::InProcess)?;
        for _ in 0..SUITE1_WARMUP {
            let resp = engine.execute(&ctx, gql_req.clone()).await;
            if !resp.errors.is_empty() || !verify_order_graphql_data(resp.data.as_ref()) {
                return Err(bench_err(format!("in-process warmup failed: {resp:?}")));
            }
        }
        let mut lats_us = Vec::with_capacity(SUITE1_OPS);
        let mut ok = true;
        let started_all = Instant::now();
        for _ in 0..SUITE1_OPS {
            let s = Instant::now();
            let resp = engine.execute(&ctx, gql_req.clone()).await;
            lats_us.push(s.elapsed().as_secs_f64() * 1_000_000.0);
            ok &= resp.errors.is_empty() && verify_order_graphql_data(resp.data.as_ref());
        }
        let elapsed = started_all.elapsed();
        in_proc_p50 = percentile(&lats_us, 0.50);
        all_pass &= ok;
        rows.push(M16TransportMatrixRow {
            suite: "transport_matrix".to_owned(),
            mode: "in_process".to_owned(),
            workload: "transport_engine_execute".to_owned(),
            ops_count: SUITE1_OPS,
            p50_us: in_proc_p50,
            p95_us: percentile(&lats_us, 0.95),
            p99_us: percentile(&lats_us, 0.99),
            mean_us: mean(&lats_us),
            throughput_ops_per_sec: throughput(SUITE1_OPS, elapsed),
            relative_to_in_process: 1.0,
            invariants_verified: vec!["OPS-050".to_owned(), "OPS-051".to_owned()],
            passed: ok,
        });
    }

    // 2. Local UDS IPC (`gap_transport::local_ipc`)
    #[cfg(unix)]
    {
        let sock_dir = ShortSocketDir::new("s1")?;
        let sock_path = sock_dir.socket_path("h.sock");
        let listener = bind_secure_uds(&sock_path)?;
        let owner_uid = socket_owner_uid(&sock_path)?;
        let dir_mode = fs::symlink_metadata(
            sock_path
                .parent()
                .ok_or_else(|| bench_err("UDS socket missing parent dir"))?,
        )?
        .permissions()
        .mode()
            & 0o777;
        let sock_mode = fs::symlink_metadata(&sock_path)?.permissions().mode() & 0o777;
        let perms_ok = dir_mode == 0o700 && sock_mode == 0o600;

        let shutdown = CancellationToken::new();
        let srv_handle = tokio::spawn({
            let state = Arc::clone(&harness.state);
            let shutdown = shutdown.clone();
            async move {
                serve_unix_listener(
                    listener,
                    owner_uid,
                    state,
                    LocalIpcServeOptions {
                        shutdown_grace: Duration::from_secs(2),
                        ..LocalIpcServeOptions::default()
                    },
                    shutdown,
                )
                .await
            }
        });

        let mut client = LocalIpcClient::connect_unix(&sock_path).await?;
        for _ in 0..SUITE1_WARMUP {
            let resp = client.execute(&gql_req).await?;
            if !resp.errors.is_empty() || !verify_order_graphql_data(resp.data.as_ref()) {
                return Err(bench_err(format!("UDS warmup failed: {resp:?}")));
            }
        }
        let mut lats_us = Vec::with_capacity(SUITE1_OPS);
        let mut ok = perms_ok;
        let started_all = Instant::now();
        for _ in 0..SUITE1_OPS {
            let s = Instant::now();
            let resp = client.execute(&gql_req).await?;
            lats_us.push(s.elapsed().as_secs_f64() * 1_000_000.0);
            ok &= resp.errors.is_empty() && verify_order_graphql_data(resp.data.as_ref());
        }
        let elapsed = started_all.elapsed();
        drop(client);
        shutdown.cancel();
        srv_handle
            .await
            .map_err(|e| bench_err(format!("UDS server task join: {e}")))??;

        let p50 = percentile(&lats_us, 0.50);
        all_pass &= ok;
        rows.push(M16TransportMatrixRow {
            suite: "transport_matrix".to_owned(),
            mode: "local_uds_ipc".to_owned(),
            workload: "local_ipc_uds_ndjson".to_owned(),
            ops_count: SUITE1_OPS,
            p50_us: p50,
            p95_us: percentile(&lats_us, 0.95),
            p99_us: percentile(&lats_us, 0.99),
            mean_us: mean(&lats_us),
            throughput_ops_per_sec: throughput(SUITE1_OPS, elapsed),
            relative_to_in_process: if in_proc_p50 > 0.0 {
                p50 / in_proc_p50
            } else {
                0.0
            },
            invariants_verified: vec![
                "OPS-050".to_owned(),
                "OPS-051".to_owned(),
                "OPS-055".to_owned(),
                "FED-020".to_owned(),
            ],
            passed: ok,
        });
    }

    // 3. Persistent Stdio (`gap_ngc_sdk::stdio::{serve_stdio_with_shutdown, StdioRpcClient}`)
    {
        let stdio_mock = build_shop_mock(
            Arc::new(AtomicUsize::new(0)),
            Arc::new(AtomicUsize::new(0)),
            None,
        );
        let core = Arc::new(ServerCore::new(stdio_mock, ServerConfig::default()));
        let (client_io, server_io) = tokio::io::duplex(256 * 1024);
        let (srv_read, srv_write) = tokio::io::split(server_io);
        let (cli_read, cli_write) = tokio::io::split(client_io);

        let srv_shutdown = CancellationToken::new();
        let cli_shutdown = CancellationToken::new();
        let srv_handle = tokio::spawn({
            let srv_shutdown = srv_shutdown.clone();
            async move {
                serve_stdio_with_shutdown(core, BufReader::new(srv_read), srv_write, srv_shutdown)
                    .await
            }
        });
        let client = StdioRpcClient::from_io_with_shutdown(
            cli_read,
            cli_write,
            StdioClientConfig::default(),
            cli_shutdown.clone(),
        );

        let mut arg_map = Map::new();
        arg_map.insert("id".to_owned(), json!("ord-1"));
        let query_req = QueryRequest {
            operation: "order".to_owned(),
            arguments: Some(json_map_to_prost_struct(&arg_map)),
            ..QueryRequest::default()
        };

        for _ in 0..SUITE1_WARMUP {
            let scope = CallScope::for_test(tokio::time::Instant::now() + Duration::from_secs(10));
            let mut st = client
                .query(query_req.clone(), &scope)
                .await
                .map_err(|e| bench_err(format!("stdio warmup query: {e:?}")))?;
            let mut row_seen = false;
            while let Some(item) = st.next().await {
                let resp = item.map_err(|e| bench_err(format!("stdio warmup item: {e:?}")))?;
                if let Some(query_response::Chunk::Rows(rc)) = resp.chunk {
                    row_seen |= !rc.rows.is_empty();
                }
            }
            if !row_seen {
                return Err(bench_err("stdio warmup produced zero rows"));
            }
        }

        let mut lats_us = Vec::with_capacity(SUITE1_OPS);
        let mut ok = true;
        let started_all = Instant::now();
        for _ in 0..SUITE1_OPS {
            let s = Instant::now();
            let scope = CallScope::for_test(tokio::time::Instant::now() + Duration::from_secs(10));
            let mut st = client
                .query(query_req.clone(), &scope)
                .await
                .map_err(|e| bench_err(format!("stdio query: {e:?}")))?;
            let mut row_seen = false;
            while let Some(item) = st.next().await {
                let resp = item.map_err(|e| bench_err(format!("stdio item: {e:?}")))?;
                if let Some(query_response::Chunk::Rows(rc)) = resp.chunk {
                    row_seen |= !rc.rows.is_empty();
                }
            }
            lats_us.push(s.elapsed().as_secs_f64() * 1_000_000.0);
            ok &= row_seen;
        }
        let elapsed = started_all.elapsed();
        client.close();
        cli_shutdown.cancel();
        srv_shutdown.cancel();
        srv_handle
            .await
            .map_err(|e| bench_err(format!("stdio server join: {e}")))??;

        let p50 = percentile(&lats_us, 0.50);
        all_pass &= ok;
        rows.push(M16TransportMatrixRow {
            suite: "transport_matrix".to_owned(),
            mode: "persistent_stdio".to_owned(),
            workload: "stdio_jsonrpc_duplex".to_owned(),
            ops_count: SUITE1_OPS,
            p50_us: p50,
            p95_us: percentile(&lats_us, 0.95),
            p99_us: percentile(&lats_us, 0.99),
            mean_us: mean(&lats_us),
            throughput_ops_per_sec: throughput(SUITE1_OPS, elapsed),
            relative_to_in_process: if in_proc_p50 > 0.0 {
                p50 / in_proc_p50
            } else {
                0.0
            },
            invariants_verified: vec!["OPS-050".to_owned(), "FED-021".to_owned()],
            passed: ok,
        });
    }

    // 4. Loopback HTTP/1.1 Keep-Alive (`gap_transport::serve` + `gap_transport::router`)
    {
        let tcp_listener = TcpListener::bind("127.0.0.1:0").await?;
        let http_addr = tcp_listener.local_addr()?;
        let (tx_stop, rx_stop) = oneshot::channel::<()>();
        let app = router(Arc::clone(&harness.state));
        let srv_handle = tokio::spawn(serve(
            tcp_listener,
            app,
            async move {
                let _ = rx_stop.await;
            },
            ServeOptions {
                shutdown_grace: Duration::from_secs(2),
                ..ServeOptions::default()
            },
        ));

        let mut http_client = Http1KeepAliveClient::connect(http_addr, M16_API_KEY).await?;
        for _ in 0..SUITE1_WARMUP {
            let (status, val) = http_client.post_graphql(&http_body).await?;
            if status != 200 || !verify_order_graphql_data(val.get("data")) {
                return Err(bench_err(format!(
                    "HTTP warmup failed: status={status} val={val}"
                )));
            }
        }

        let mut lats_us = Vec::with_capacity(SUITE1_OPS);
        let mut ok = true;
        let started_all = Instant::now();
        for _ in 0..SUITE1_OPS {
            let s = Instant::now();
            let (status, val) = http_client.post_graphql(&http_body).await?;
            lats_us.push(s.elapsed().as_secs_f64() * 1_000_000.0);
            let errs_empty = val
                .get("errors")
                .and_then(Value::as_array)
                .is_none_or(Vec::is_empty);
            ok &= status == 200 && errs_empty && verify_order_graphql_data(val.get("data"));
        }
        let elapsed = started_all.elapsed();
        drop(http_client);
        let _ = tx_stop.send(());
        srv_handle
            .await
            .map_err(|e| bench_err(format!("HTTP server join: {e}")))??;

        let p50 = percentile(&lats_us, 0.50);
        all_pass &= ok;
        rows.push(M16TransportMatrixRow {
            suite: "transport_matrix".to_owned(),
            mode: "loopback_http1_keepalive".to_owned(),
            workload: "router_http1_keepalive".to_owned(),
            ops_count: SUITE1_OPS,
            p50_us: p50,
            p95_us: percentile(&lats_us, 0.95),
            p99_us: percentile(&lats_us, 0.99),
            mean_us: mean(&lats_us),
            throughput_ops_per_sec: throughput(SUITE1_OPS, elapsed),
            relative_to_in_process: if in_proc_p50 > 0.0 {
                p50 / in_proc_p50
            } else {
                0.0
            },
            invariants_verified: vec!["OPS-050".to_owned(), "OPS-051".to_owned()],
            passed: ok,
        });
    }

    Ok((rows, all_pass))
}

fn build_snapshot_cache_fixture(
    op_count: usize,
) -> Result<(Vec<BranchInput>, JoinGraph, usize), BenchError> {
    let ops_per_branch = 4usize;
    let branch_count = op_count / ops_per_branch;
    if branch_count < 2 || !op_count.is_multiple_of(ops_per_branch) {
        return Err(bench_err(format!(
            "op_count {op_count} must be >= 8 and divisible by {ops_per_branch}"
        )));
    }

    let mut branches = Vec::with_capacity(branch_count);
    let mut b0_uid = BranchUid::new_v7();
    let mut b1_uid = BranchUid::new_v7();

    for b_idx in 0..branch_count {
        let seed_u8 = u8::try_from(b_idx + 1).unwrap_or(1);
        let uid = BranchUid::from_unix_ms(1_765_000_000_000 + b_idx as u64, [seed_u8; 10]);
        if b_idx == 0 {
            b0_uid = uid;
        } else if b_idx == 1 {
            b1_uid = uid;
        }
        let slug = format!("svc{b_idx}");
        let mut query_fields = String::new();
        let mut ops = Vec::with_capacity(ops_per_branch);
        for op_idx in 0..ops_per_branch {
            let op_name = format!("svc{b_idx}Op{op_idx}");
            let _ = writeln!(
                query_fields,
                "    {op_name}(id: ID!): String @cost(weight: 1)"
            );
            ops.push(make_op_desc(
                &op_name,
                ProtoOpKind::Query,
                1,
                SideEffectHint::SeNone,
                true,
            ));
        }

        let join_type_sdl = if b_idx == 0 {
            r#"
type Customer {
    id: ID!
    items: [String!] @join(to: "svc1Op0", on: [{ from: "id", to: "id" }], cardinality: ONE_TO_MANY, status: ACTIVE)
}
"#
        } else {
            ""
        };
        let sdl = format!("{join_type_sdl}type Query {{\n{query_fields}}}\n");

        branches.push(BranchInput {
            id: BranchId::new(&slug).map_err(|e| bench_err(format!("branch id: {e:?}")))?,
            uid,
            protocol: Protocol::Grpc,
            trust: TrustTier::T0,
            endpoint: Endpoint {
                uri: format!("https://{slug}.m16.internal:8443"),
                transport: "grpc".to_owned(),
            },
            description: ConnectorDescription {
                connector_id: slug.clone(),
                connector_version: "1.0.0".to_owned(),
                ngc_version: "gap/0.1".to_owned(),
                protocol: gap_proto::ngc::v1::Protocol::Grpc as i32,
                spec_hash: format!("{seed_u8:02x}").repeat(32),
                capabilities: Some(ProtoCapabilities {
                    foreach_batch: true,
                    ..ProtoCapabilities::default()
                }),
                limits: Some(ProtoLimits::default()),
                schema_sdl: sdl,
                operations: ops,
                meta: Some(MetaSummary {
                    node_categories: vec!["Entity".to_owned()],
                    edge_predicates: vec!["LINKS".to_owned()],
                    synopsis_hint: format!("{slug} benchmark operations"),
                }),
                auth: None,
            },
            status: BranchStatus::Active,
        });
    }

    let _ = b1_uid;
    let active_joins = JoinGraph::new(vec![JoinEdge {
        id: "j-m16-active".to_owned(),
        source_branch: b0_uid,
        source_type: "svc0_Customer".to_owned(),
        field_name: "items".to_owned(),
        target_operation: "svc1.svc1Op0"
            .parse()
            .map_err(|e| bench_err(format!("target_operation: {e:?}")))?,
        keys: vec![JoinKeyPair {
            source_field: "id".to_owned(),
            target_argument: "id".to_owned(),
        }],
        cardinality: JoinCardinality::OneToMany,
        strategy: JoinStrategy::ForeachBatch,
        allow_per_key_fallback: false,
        max_depth: None,
        status: JoinStatus::Active,
    }]);

    Ok((branches, active_joins, branch_count))
}

fn run_snapshot_cache_suite() -> Result<(Vec<M16SnapshotCacheRow>, bool), BenchError> {
    let mut rows = Vec::with_capacity(SUITE2_SWEEP_OPS.len());
    let mut all_pass = true;
    let model_id = "gap-m16-bench@8";

    for &op_count in SUITE2_SWEEP_OPS {
        let (branches, active_joins, branch_count) = build_snapshot_cache_fixture(op_count)?;

        for _ in 0..SUITE2_LIVE_WARMUP {
            let comp = compose_with_active_joins(&branches, &active_joins)?;
            if comp.joins.active_edge_count() != 1 {
                return Err(bench_err("expected 1 active join edge in warmup compose"));
            }
        }

        let mut live_lats_us = Vec::with_capacity(SUITE2_LIVE_ITERS);
        let mut last_comp = None;
        let live_started = Instant::now();
        for _ in 0..SUITE2_LIVE_ITERS {
            let s = Instant::now();
            let comp = compose_with_active_joins(&branches, &active_joins)?;
            live_lats_us.push(s.elapsed().as_secs_f64() * 1_000_000.0);
            last_comp = Some(comp);
        }
        let live_elapsed = live_started.elapsed();
        let fed_comp = last_comp.ok_or_else(|| bench_err("missing compose result"))?;
        let active_join_count = fed_comp.joins.active_edge_count();

        let tenant_id = TenantId::default_tenant();
        let mut embeddings = BTreeMap::new();
        for b in &fed_comp.composition.branches {
            for op in &b.operations {
                embeddings.insert(format!("op:{}", op.id.as_str()), vec![0.5, 0.5, 0.5, 0.5]);
            }
        }
        let idx_cfg = ElementIndexBuildConfig {
            tenant: tenant_id.clone(),
            index_config: HybridIndexConfig {
                embedding_model_id: Some(model_id.to_owned()),
                ..HybridIndexConfig::default()
            },
            ..ElementIndexBuildConfig::default()
        };
        let index = BoundedElementIndex::build_from_branches_with_embeddings(
            &fed_comp.composition.branches,
            idx_cfg.clone(),
            &BTreeMap::new(),
            Some(&embeddings),
        )
        .map_err(|e| bench_err(format!("build BoundedElementIndex: {e:?}")))?;

        let base = Snapshot::empty_for_tenant(0, tenant_id.clone());
        let ts = Timestamp::from_unix_millis(1_765_000_000_000)
            .map_err(|e| bench_err(format!("timestamp: {e:?}")))?;
        let snap = SnapshotBuilder::new(&base, fed_comp.composition)
            .built_at(ts)
            .builder("gapbench-m16")
            .with_joins(fed_comp.joins)
            .with_auto_index_origins_and_embeddings(idx_cfg, BTreeMap::new(), embeddings)
            .build();

        let tmp = TempDir::new()?;
        let cache = SnapshotCache::new(tmp.path().join("snapshot_cache"));
        let entry_path = cache
            .store_snapshot_with_index(&snap, &index)
            .map_err(|e| bench_err(format!("store_snapshot_with_index: {e}")))?;
        let entry_bytes = fs::metadata(&entry_path)?.len() as usize;
        let key = SnapshotCacheKey::from_snapshot(&snap);

        for _ in 0..SUITE2_WARM_WARMUP {
            let loaded = cache
                .load(&key)
                .map_err(|e| bench_err(format!("warmup SnapshotCache::load: {e}")))?;
            if loaded.summary.operation_count != op_count {
                return Err(bench_err("warmup SnapshotCache operation_count mismatch"));
            }
        }

        let mut warm_lats_us = Vec::with_capacity(SUITE2_WARM_ITERS);
        let mut integrity_ok = true;
        let warm_started = Instant::now();
        for _ in 0..SUITE2_WARM_ITERS {
            let s = Instant::now();
            let loaded = cache
                .load(&key)
                .map_err(|e| bench_err(format!("SnapshotCache::load: {e}")))?;
            warm_lats_us.push(s.elapsed().as_secs_f64() * 1_000_000.0);
            integrity_ok &= loaded.summary.operation_count == op_count
                && loaded.summary.branch_set_hash == snap.branch_set_hash
                && loaded.summary.active_join_count == active_join_count;
        }
        let warm_elapsed = warm_started.elapsed();

        // Verify fail-closed checks: wrong embedding_model_id + corrupted BLAKE3 payload.
        let wrong_model_key = SnapshotCacheKey::new(
            tenant_id,
            SNAPSHOT_FORMAT_VERSION,
            snap.branch_set_hash,
            Some("wrong-embedding-model@16".to_owned()),
        );
        let wrong_model_ok = matches!(
            cache.load(&wrong_model_key),
            Err(SnapshotCacheError::Miss(SnapshotCacheMiss::NotFound))
        );

        let mut raw_bytes = fs::read(&entry_path)?;
        if let Some(last) = raw_bytes.last_mut() {
            *last ^= 0x5A;
        }
        fs::write(&entry_path, &raw_bytes)?;
        let corrupt_ok = matches!(
            cache.load(&key),
            Err(SnapshotCacheError::Miss(
                SnapshotCacheMiss::IntegrityMismatch | SnapshotCacheMiss::CorruptPayload { .. }
            ))
        );
        let fail_closed_checks_passed = integrity_ok && wrong_model_ok && corrupt_ok;

        let live_p50 = percentile(&live_lats_us, 0.50);
        let warm_p50 = percentile(&warm_lats_us, 0.50);
        let speedup_ratio = if warm_p50 > 0.0 {
            live_p50 / warm_p50
        } else {
            0.0
        };
        let passed = fail_closed_checks_passed && speedup_ratio > 1.0;
        all_pass &= passed;

        rows.push(M16SnapshotCacheRow {
            suite: "snapshot_cache_warm_startup".to_owned(),
            operations: op_count,
            branches: branch_count,
            active_joins: active_join_count,
            iterations_live: SUITE2_LIVE_ITERS,
            iterations_warm: SUITE2_WARM_ITERS,
            live_compose_p50_us: live_p50,
            live_compose_p95_us: percentile(&live_lats_us, 0.95),
            live_compose_p99_us: percentile(&live_lats_us, 0.99),
            live_compose_ops_per_sec: throughput(SUITE2_LIVE_ITERS, live_elapsed),
            warm_cache_load_p50_us: warm_p50,
            warm_cache_load_p95_us: percentile(&warm_lats_us, 0.95),
            warm_cache_load_p99_us: percentile(&warm_lats_us, 0.99),
            warm_cache_load_ops_per_sec: throughput(SUITE2_WARM_ITERS, warm_elapsed),
            speedup_ratio,
            cache_entry_bytes: entry_bytes,
            fail_closed_checks_passed,
            invariants_verified: vec![
                "OPS-054".to_owned(),
                "INV-09".to_owned(),
                "ADR-024".to_owned(),
                "ADR-045".to_owned(),
            ],
            passed,
        });
    }

    Ok((rows, all_pass))
}

fn build_zipf_workload(total: usize, distinct: usize, seed: u64) -> Vec<usize> {
    let mut rng = SplitMix64::new(seed);
    let mut schedule = Vec::with_capacity(total);
    // Ensure every distinct key appears at least once early, then 85% hot keys (0..2) / 15% tail.
    for idx in 0..distinct.min(total) {
        schedule.push(idx);
    }
    while schedule.len() < total {
        let r = rng.next_u64() % 100;
        let key = if r < 85 {
            (rng.next_u64() % 2) as usize
        } else {
            2 + ((rng.next_u64() as usize) % (distinct.saturating_sub(2).max(1)))
        };
        schedule.push(key);
    }
    schedule
}

async fn run_response_cache_suite() -> Result<(Vec<M16ResponseCacheRow>, bool), BenchError> {
    let schedule = build_zipf_workload(SUITE3_TOTAL_QUERIES, SUITE3_DISTINCT_KEYS, M16_SEED ^ 3);
    let queries: Vec<GraphqlRequest> = (0..SUITE3_DISTINCT_KEYS)
        .map(|k| GraphqlRequest {
            query: Some(format!(
                r#"{{ order(id: "ord-{k}") {{ id sku totalCents }} }}"#
            )),
            operation_name: None,
            variables: Map::new(),
            extensions: Map::new(),
        })
        .collect();

    // Pass 1: Uncached baseline (`ResponseCache::disabled()`).
    let uncached_shop_calls = Arc::new(AtomicUsize::new(0));
    let uncached_crm_calls = Arc::new(AtomicUsize::new(0));
    let uncached_mut_calls = Arc::new(AtomicUsize::new(0));
    let uncached_harness = build_transport_harness(
        build_shop_mock(
            Arc::clone(&uncached_shop_calls),
            Arc::clone(&uncached_mut_calls),
            None,
        ),
        Some(build_crm_mock(Arc::clone(&uncached_crm_calls))),
        Some(Arc::new(ResponseCache::disabled())),
    )?;
    let uncached_engine = TransportEngine::new(Arc::clone(&uncached_harness.state));
    let uncached_ctx = make_in_process_ctx(
        uncached_harness.state.snapshot.pin(),
        "agent-reader",
        TransportOrigin::InProcess,
    )?;

    for query in queries.iter().take(4) {
        let resp = uncached_engine.execute(&uncached_ctx, query.clone()).await;
        if !resp.errors.is_empty() {
            return Err(bench_err(format!(
                "uncached warmup error: {:?}",
                resp.errors
            )));
        }
    }
    uncached_shop_calls.store(0, Ordering::SeqCst);

    let mut uncached_lats_us = Vec::with_capacity(SUITE3_TOTAL_QUERIES);
    let mut uncached_ok = true;
    let uncached_started = Instant::now();
    for &key_idx in &schedule {
        let s = Instant::now();
        let resp = uncached_engine
            .execute(&uncached_ctx, queries[key_idx].clone())
            .await;
        uncached_lats_us.push(s.elapsed().as_secs_f64() * 1_000_000.0);
        uncached_ok &= resp.errors.is_empty() && resp.data.is_some();
    }
    let uncached_elapsed = uncached_started.elapsed();
    let upstream_calls_uncached = uncached_shop_calls.load(Ordering::SeqCst);

    // Pass 2: Enabled Moka `ResponseCache`.
    let cached_shop_calls = Arc::new(AtomicUsize::new(0));
    let cached_crm_calls = Arc::new(AtomicUsize::new(0));
    let cached_mut_calls = Arc::new(AtomicUsize::new(0));
    let response_cache = Arc::new(
        ResponseCache::try_new(ResponseCacheConfig::enabled_default()).map_err(BenchError::from)?,
    );
    let cached_harness = build_transport_harness(
        build_shop_mock(
            Arc::clone(&cached_shop_calls),
            Arc::clone(&cached_mut_calls),
            None,
        ),
        Some(build_crm_mock(Arc::clone(&cached_crm_calls))),
        Some(Arc::clone(&response_cache)),
    )?;
    let cached_engine = TransportEngine::new(Arc::clone(&cached_harness.state));
    let cached_ctx = make_in_process_ctx(
        cached_harness.state.snapshot.pin(),
        "agent-reader",
        TransportOrigin::InProcess,
    )?;

    let mut cached_lats_us = Vec::with_capacity(SUITE3_TOTAL_QUERIES);
    let mut cached_ok = true;
    let cached_started = Instant::now();
    for &key_idx in &schedule {
        let s = Instant::now();
        let resp = cached_engine
            .execute(&cached_ctx, queries[key_idx].clone())
            .await;
        cached_lats_us.push(s.elapsed().as_secs_f64() * 1_000_000.0);
        cached_ok &= resp.errors.is_empty() && resp.data.is_some();
    }
    let cached_elapsed = cached_started.elapsed();
    let upstream_calls_cached = cached_shop_calls.load(Ordering::SeqCst);
    let stats_after_workload = response_cache.stats();

    // Pass 3: Verify `TransportOrigin` isolation (`OPS-056`, `RUN-097`) & `invalidate_branch` (`RUN-099`).
    let iso_req = GraphqlRequest {
        query: Some("{ shopVersion }".to_owned()),
        ..GraphqlRequest::default()
    };
    let snap = cached_harness.state.snapshot.pin();
    let uds_ctx = make_in_process_ctx(
        Arc::clone(&snap),
        "origin-probe",
        TransportOrigin::LocalUnixSocket,
    )?;
    let http_ctx = make_in_process_ctx(
        Arc::clone(&snap),
        "origin-probe",
        TransportOrigin::HttpServer,
    )?;

    let calls_before_iso = cached_shop_calls.load(Ordering::SeqCst);
    let _ = cached_engine.execute(&uds_ctx, iso_req.clone()).await;
    let calls_after_uds_1 = cached_shop_calls.load(Ordering::SeqCst);
    let _ = cached_engine.execute(&uds_ctx, iso_req.clone()).await;
    let calls_after_uds_2 = cached_shop_calls.load(Ordering::SeqCst);
    let _ = cached_engine.execute(&http_ctx, iso_req.clone()).await;
    let calls_after_http = cached_shop_calls.load(Ordering::SeqCst);
    let origin_isolation_verified = calls_after_uds_1 == calls_before_iso + 1
        && calls_after_uds_2 == calls_after_uds_1
        && calls_after_http == calls_after_uds_2 + 1;

    // Warm `crm` entry too, then mutate `shop` via `runPipeline` and assert `shop` invalidates while `crm` stays cached.
    let crm_req = GraphqlRequest {
        query: Some(r#"{ lead(id: "lead-1") { id email } }"#.to_owned()),
        ..GraphqlRequest::default()
    };
    let _ = cached_engine.execute(&uds_ctx, crm_req.clone()).await;
    let _ = cached_engine.execute(&uds_ctx, crm_req.clone()).await;
    let crm_calls_before_mut = cached_crm_calls.load(Ordering::SeqCst);

    // Mutate `shop` as a separate mutator session so reader session risk (`SEC-084`) stays unchanged
    // and we verify pure `invalidate_branch` selectivity: `shop` invalidates while `crm` stays cached.
    let mut_ctx = make_in_process_ctx(
        Arc::clone(&snap),
        "agent-mutator",
        TransportOrigin::LocalUnixSocket,
    )?;
    let mut_req = GraphqlRequest {
        query: Some(
            r#"mutation { gap { runPipeline(input: { saga: false, steps: [{ id: "m0", gapql: "mutation { createOrder(sku: \"SKU-M16\") { id } }" }] }) { state } } }"#
                .to_owned(),
        ),
        ..GraphqlRequest::default()
    };
    let mut_resp = cached_engine.execute(&mut_ctx, mut_req).await;
    let mut_applied = mut_resp.errors.is_empty()
        && mut_resp
            .data
            .as_ref()
            .is_some_and(|d| d["gap"]["runPipeline"]["state"] == "COMPLETED");
    let invalidation_count = response_cache.stats().invalidations;

    let calls_before_re_read = cached_shop_calls.load(Ordering::SeqCst);
    let _ = cached_engine.execute(&uds_ctx, iso_req).await;
    let calls_after_re_read = cached_shop_calls.load(Ordering::SeqCst);
    let _ = cached_engine.execute(&uds_ctx, crm_req).await;
    let crm_calls_after_mut = cached_crm_calls.load(Ordering::SeqCst);

    let branch_invalidation_verified = mut_applied
        && invalidation_count >= 1
        && calls_after_re_read == calls_before_re_read + 1
        && crm_calls_after_mut == crm_calls_before_mut;

    let uncached_p95 = percentile(&uncached_lats_us, 0.95);
    let cached_p95 = percentile(&cached_lats_us, 0.95);
    let uncached_ops = throughput(SUITE3_TOTAL_QUERIES, uncached_elapsed);
    let cached_ops = throughput(SUITE3_TOTAL_QUERIES, cached_elapsed);

    #[allow(clippy::cast_precision_loss)]
    let db_offload_pct = if upstream_calls_uncached > 0 {
        (1.0 - (upstream_calls_cached as f64) / (upstream_calls_uncached as f64)) * 100.0
    } else {
        0.0
    };
    let p95_speedup_ratio = if cached_p95 > 0.0 {
        uncached_p95 / cached_p95
    } else {
        0.0
    };
    let throughput_speedup_ratio = if uncached_ops > 0.0 {
        cached_ops / uncached_ops
    } else {
        0.0
    };

    let passed = uncached_ok
        && cached_ok
        && upstream_calls_uncached == SUITE3_TOTAL_QUERIES
        && upstream_calls_cached == SUITE3_DISTINCT_KEYS
        && db_offload_pct >= 90.0
        && origin_isolation_verified
        && branch_invalidation_verified;

    let row = M16ResponseCacheRow {
        suite: "response_cache_offload".to_owned(),
        workload: "read_heavy_agent_zipf_workload".to_owned(),
        total_queries: SUITE3_TOTAL_QUERIES,
        distinct_queries: SUITE3_DISTINCT_KEYS,
        uncached_p50_us: percentile(&uncached_lats_us, 0.50),
        uncached_p95_us: uncached_p95,
        uncached_p99_us: percentile(&uncached_lats_us, 0.99),
        uncached_ops_per_sec: uncached_ops,
        cached_p50_us: percentile(&cached_lats_us, 0.50),
        cached_p95_us: cached_p95,
        cached_p99_us: percentile(&cached_lats_us, 0.99),
        cached_ops_per_sec: cached_ops,
        p95_speedup_ratio,
        throughput_speedup_ratio,
        upstream_calls_uncached,
        upstream_calls_cached,
        db_offload_pct,
        cache_hits: stats_after_workload.hits,
        cache_misses: stats_after_workload.misses,
        origin_isolation_verified,
        branch_invalidation_verified,
        invariants_verified: vec![
            "RUN-097".to_owned(),
            "RUN-098".to_owned(),
            "RUN-099".to_owned(),
            "OPS-056".to_owned(),
            "INV-04".to_owned(),
            "INV-09".to_owned(),
        ],
        passed,
    };

    Ok((vec![row], passed))
}

fn ts_after(clock: &ManualClock, ms: i64) -> Result<Timestamp, BenchError> {
    Timestamp::from_unix_millis(clock.now_timestamp().unix_millis() + ms)
        .map_err(|e| bench_err(format!("timestamp: {e:?}")))
}

fn run_distributed_store_suite() -> Result<(Vec<M16DistributedStoreRow>, bool), BenchError> {
    let mut rows = Vec::with_capacity(SUITE4_REPLICAS.len() * 4);
    let mut all_pass = true;

    for &replicas in SUITE4_REPLICAS {
        let total_ops = replicas * SUITE4_OPS_PER_REPLICA;

        // 1. IdempotencyStore CAS reservation / completion / replay dedup (`RUN-094`)
        {
            let clock = Arc::new(ManualClock::new(1_765_000_000_000));
            let engine = Arc::new(InMemoryClusterEngine::new());
            let tenant = TenantId::new("acme")
                .map_err(|e| bench_err(format!("tenant: {e:?}")))?
                .scope();
            let exp = ts_after(&clock, DEFAULT_IDEMPOTENCY_TTL_MS)?;
            let barrier = Arc::new(Barrier::new(replicas));

            let started_all = Instant::now();
            let thread_results: Vec<Result<(Vec<f64>, usize), String>> = thread::scope(|scope| {
                let mut handles = Vec::with_capacity(replicas);
                for rep_idx in 0..replicas {
                    let eng = Arc::clone(&engine);
                    let clk = Arc::clone(&clock);
                    let bar = Arc::clone(&barrier);
                    let ten = tenant.clone();
                    handles.push(scope.spawn(move || {
                        let store = DistributedStore::try_new(
                            eng,
                            clk,
                            DistributedStoreConfig::for_replica(format!("rep-{rep_idx}")),
                        )
                        .map_err(|e| format!("store: {e}"))?;
                        let mut lats = Vec::with_capacity(SUITE4_OPS_PER_REPLICA);
                        let mut ok_ops = 0usize;
                        bar.wait();
                        for idx in 0..SUITE4_OPS_PER_REPLICA {
                            let is_shared = idx % 4 == 0;
                            let key = if is_shared {
                                format!("shared-{}", idx / 4)
                            } else {
                                format!("u-{rep_idx}-{idx}")
                            };
                            let fp = request_fingerprint(key.as_bytes());
                            let s = Instant::now();
                            let outcome = store
                                .check_or_reserve(&ten, &key, fp, exp)
                                .map_err(|e| format!("check_or_reserve: {e}"))?;
                            match outcome {
                                IdempotencyOutcome::Reserved => {
                                    store
                                        .complete(&ten, &key, fp, Some("ok://ref"))
                                        .map_err(|e| format!("complete: {e}"))?;
                                    ok_ops += 1;
                                }
                                IdempotencyOutcome::InProgress
                                | IdempotencyOutcome::Replay { .. } => {
                                    ok_ops += 1;
                                }
                                IdempotencyOutcome::Conflict => {}
                            }
                            lats.push(s.elapsed().as_secs_f64() * 1_000_000.0);
                        }
                        Ok((lats, ok_ops))
                    }));
                }
                handles
                    .into_iter()
                    .map(|h| {
                        h.join()
                            .unwrap_or_else(|_| Err("idempotency worker panicked".to_owned()))
                    })
                    .collect()
            });
            let elapsed = started_all.elapsed();
            let mut all_lats = Vec::with_capacity(total_ops);
            let mut ok_count = 0usize;
            for res in thread_results {
                let (lats, ok_ops) = res.map_err(bench_err)?;
                all_lats.extend(lats);
                ok_count += ok_ops;
            }
            let stats = engine.stats_snapshot();
            let passed = ok_count == total_ops && stats.idempotency_dedup_hits > 0;
            all_pass &= passed;
            rows.push(M16DistributedStoreRow {
                suite: "distributed_store_cas".to_owned(),
                replicas,
                workload: "idempotency_cas_dedup".to_owned(),
                ops_count: total_ops,
                p50_us: percentile(&all_lats, 0.50),
                p95_us: percentile(&all_lats, 0.95),
                p99_us: percentile(&all_lats, 0.99),
                throughput_ops_per_sec: throughput(total_ops, elapsed),
                cas_conflicts: stats.cas_conflicts,
                idempotency_dedup_hits: stats.idempotency_dedup_hits,
                audit_appends: stats.audit_appends,
                chain_verified: true,
                invariants_verified: vec![
                    "RUN-092".to_owned(),
                    "RUN-094".to_owned(),
                    "INV-09".to_owned(),
                ],
                passed,
            });
        }

        // 2. TaskStore CAS lease claim & optimistic transition (`RUN-093`)
        {
            let clock = Arc::new(ManualClock::new(1_765_000_000_000));
            let engine = Arc::new(InMemoryClusterEngine::new());
            let tenant = TenantId::new("acme")
                .map_err(|e| bench_err(format!("tenant: {e:?}")))?
                .scope();
            let t0 = clock.now_timestamp();
            let barrier = Arc::new(Barrier::new(replicas));

            let started_all = Instant::now();
            let thread_results: Vec<Result<(Vec<f64>, usize), String>> = thread::scope(|scope| {
                let mut handles = Vec::with_capacity(replicas);
                for rep_idx in 0..replicas {
                    let eng = Arc::clone(&engine);
                    let clk = Arc::clone(&clock);
                    let bar = Arc::clone(&barrier);
                    let ten = tenant.clone();
                    handles.push(scope.spawn(move || {
                        let store = DistributedStore::try_new(
                            eng,
                            clk.clone(),
                            DistributedStoreConfig::for_replica(format!("task-rep-{rep_idx}")),
                        )
                        .map_err(|e| format!("store: {e}"))?;
                        let worker_id = format!("worker-{rep_idx}");
                        let mut lats = Vec::with_capacity(SUITE4_OPS_PER_REPLICA);
                        let mut ok_ops = 0usize;
                        bar.wait();
                        for idx in 0..SUITE4_OPS_PER_REPLICA {
                            let s = Instant::now();
                            let tid = TaskId::from_unix_ms(
                                1_765_000_000_000 + u64::try_from(idx).unwrap_or(0),
                                [u8::try_from(rep_idx).unwrap_or(0); 10],
                            );
                            let rec = TaskRecord {
                                task_id: tid,
                                status: TaskStatus::Submitted,
                                payload_json: r#"{"step":0}"#.to_owned(),
                                lease_owner: None,
                                lease_expires_at: None,
                                updated_at: t0,
                            };
                            let ev = TaskEventRecord {
                                task_id: tid,
                                seq: 1,
                                status: TaskStatus::Submitted,
                                payload_json: r#"{"init":true}"#.to_owned(),
                                emitted_at: t0,
                            };
                            store
                                .put_task(&ten, &rec, &ev)
                                .map_err(|e| format!("put_task: {e}"))?;
                            let lease_exp = Timestamp::from_unix_millis(t0.unix_millis() + 30_000)
                                .map_err(|e| format!("ts: {e:?}"))?;
                            let (_, _) = store
                                .transition_task(
                                    &ten,
                                    &TaskTransitionRequest {
                                        task_id: tid,
                                        to_status: TaskStatus::Working,
                                        payload_json: None,
                                        lease_owner: Some(Some(worker_id.clone())),
                                        lease_expires_at: Some(Some(lease_exp)),
                                        event_payload_json: r#"{"working":true}"#.to_owned(),
                                        now: t0,
                                    },
                                )
                                .map_err(|e| format!("transition: {e}"))?;
                            let renewed = store
                                .renew_lease(&ten, tid, &worker_id, lease_exp)
                                .map_err(|e| format!("renew: {e}"))?;
                            if renewed {
                                ok_ops += 1;
                            }
                            lats.push(s.elapsed().as_secs_f64() * 1_000_000.0);
                        }
                        Ok((lats, ok_ops))
                    }));
                }
                handles
                    .into_iter()
                    .map(|h| {
                        h.join()
                            .unwrap_or_else(|_| Err("task worker panicked".to_owned()))
                    })
                    .collect()
            });
            let elapsed = started_all.elapsed();
            let mut all_lats = Vec::with_capacity(total_ops);
            let mut ok_count = 0usize;
            for res in thread_results {
                let (lats, ok_ops) = res.map_err(bench_err)?;
                all_lats.extend(lats);
                ok_count += ok_ops;
            }
            let stats = engine.stats_snapshot();
            let passed = ok_count == total_ops;
            all_pass &= passed;
            rows.push(M16DistributedStoreRow {
                suite: "distributed_store_cas".to_owned(),
                replicas,
                workload: "task_cas_lease".to_owned(),
                ops_count: total_ops,
                p50_us: percentile(&all_lats, 0.50),
                p95_us: percentile(&all_lats, 0.95),
                p99_us: percentile(&all_lats, 0.99),
                throughput_ops_per_sec: throughput(total_ops, elapsed),
                cas_conflicts: stats.cas_conflicts,
                idempotency_dedup_hits: stats.idempotency_dedup_hits,
                audit_appends: stats.audit_appends,
                chain_verified: true,
                invariants_verified: vec![
                    "RUN-092".to_owned(),
                    "RUN-093".to_owned(),
                    "INV-02".to_owned(),
                ],
                passed,
            });
        }

        // 3. AuditLog serialized BLAKE3 hash chaining (`RUN-095`, `INV-14`)
        {
            let clock = Arc::new(ManualClock::new(1_765_000_000_000));
            let engine = Arc::new(InMemoryClusterEngine::new());
            let tenant = TenantId::new("acme")
                .map_err(|e| bench_err(format!("tenant: {e:?}")))?
                .scope();
            let chain = AuditChain::Tenant(tenant.clone());
            let barrier = Arc::new(Barrier::new(replicas));

            type AuditThreadOutcome = Result<(Vec<f64>, Vec<u64>), String>;

            let started_all = Instant::now();
            let thread_results: Vec<AuditThreadOutcome> = thread::scope(|scope| {
                let mut handles = Vec::with_capacity(replicas);
                for rep_idx in 0..replicas {
                    let eng = Arc::clone(&engine);
                    let clk = Arc::clone(&clock);
                    let bar = Arc::clone(&barrier);
                    let ch = chain.clone();
                    handles.push(scope.spawn(move || {
                        let store = DistributedStore::try_new(
                            eng,
                            clk.clone(),
                            DistributedStoreConfig::for_replica(format!("audit-rep-{rep_idx}")),
                        )
                        .map_err(|e| format!("store: {e}"))?;
                        let mut lats = Vec::with_capacity(SUITE4_OPS_PER_REPLICA);
                        let mut seqs = Vec::with_capacity(SUITE4_OPS_PER_REPLICA);
                        bar.wait();
                        for idx in 0..SUITE4_OPS_PER_REPLICA {
                            let s = Instant::now();
                            let rec = store
                                .append_chain(
                                    &ch,
                                    &AuditEntry {
                                        ts: clk.now_timestamp(),
                                        actor_chain: vec![format!("rep-{rep_idx}")],
                                        action: "query_exec".to_owned(),
                                        resource: "branch:shop".to_owned(),
                                        decision: "ALLOW".to_owned(),
                                        details_json: format!(r#"{{"rep":{rep_idx},"idx":{idx}}}"#),
                                    },
                                )
                                .map_err(|e| format!("append_chain: {e}"))?;
                            lats.push(s.elapsed().as_secs_f64() * 1_000_000.0);
                            seqs.push(rec.seq);
                        }
                        Ok((lats, seqs))
                    }));
                }
                handles
                    .into_iter()
                    .map(|h| {
                        h.join()
                            .unwrap_or_else(|_| Err("audit worker panicked".to_owned()))
                    })
                    .collect()
            });
            let elapsed = started_all.elapsed();
            let mut all_lats = Vec::with_capacity(total_ops);
            let mut all_seqs = Vec::with_capacity(total_ops);
            for res in thread_results {
                let (lats, seqs) = res.map_err(bench_err)?;
                all_lats.extend(lats);
                all_seqs.extend(seqs);
            }
            all_seqs.sort_unstable();
            let expected_seqs: Vec<u64> =
                (1..=u64::try_from(total_ops).unwrap_or(u64::MAX)).collect();
            let verifier = DistributedStore::try_new(
                Arc::clone(&engine),
                Arc::clone(&clock) as Arc<dyn Clock>,
                DistributedStoreConfig::for_replica("audit-verifier"),
            )?;
            let chain_verified = match verifier.verify_chain(&chain, None)? {
                AuditVerifyReport::Intact { head_seq, .. } => {
                    head_seq == u64::try_from(total_ops).unwrap_or(0) && all_seqs == expected_seqs
                }
                AuditVerifyReport::Inconsistent { .. } => false,
            };
            let stats = engine.stats_snapshot();
            all_pass &= chain_verified;
            rows.push(M16DistributedStoreRow {
                suite: "distributed_store_cas".to_owned(),
                replicas,
                workload: "audit_hash_chain".to_owned(),
                ops_count: total_ops,
                p50_us: percentile(&all_lats, 0.50),
                p95_us: percentile(&all_lats, 0.95),
                p99_us: percentile(&all_lats, 0.99),
                throughput_ops_per_sec: throughput(total_ops, elapsed),
                cas_conflicts: stats.cas_conflicts,
                idempotency_dedup_hits: stats.idempotency_dedup_hits,
                audit_appends: stats.audit_appends,
                chain_verified,
                invariants_verified: vec![
                    "RUN-092".to_owned(),
                    "RUN-095".to_owned(),
                    "INV-14".to_owned(),
                ],
                passed: chain_verified,
            });
        }

        // 4. ContextStore put_batch + get_node + traverse across parallel replicas (`RUN-092`, `INV-09`)
        {
            let clock = Arc::new(ManualClock::new(1_765_000_000_000));
            let engine = Arc::new(InMemoryClusterEngine::new());
            let tenant = TenantId::new("acme")
                .map_err(|e| bench_err(format!("tenant: {e:?}")))?
                .scope();
            let barrier = Arc::new(Barrier::new(replicas));

            let started_all = Instant::now();
            let thread_results: Vec<Result<(Vec<f64>, usize), String>> = thread::scope(|scope| {
                let mut handles = Vec::with_capacity(replicas);
                for rep_idx in 0..replicas {
                    let eng = Arc::clone(&engine);
                    let clk = Arc::clone(&clock);
                    let bar = Arc::clone(&barrier);
                    let ten = tenant.clone();
                    handles.push(scope.spawn(move || {
                        let store = DistributedStore::try_new(
                            eng,
                            clk,
                            DistributedStoreConfig::for_replica(format!("ctx-rep-{rep_idx}")),
                        )
                        .map_err(|e| format!("store: {e}"))?;
                        let caller = Caller::new(format!("agent-{rep_idx}"));
                        let ntype = NodeType::new("Entity").map_err(|e| format!("ntype: {e}"))?;
                        let mut lats = Vec::with_capacity(SUITE4_OPS_PER_REPLICA);
                        let mut ok_ops = 0usize;
                        bar.wait();
                        for idx in 0..SUITE4_OPS_PER_REPLICA {
                            let s = Instant::now();
                            let nid = NodeId::new(format!("n-{rep_idx}-{idx}"))
                                .map_err(|e| format!("nid: {e}"))?;
                            let node = NewNode {
                                id: Some(nid.clone()),
                                node_type: ntype.clone(),
                                label: format!("item-{rep_idx}-{idx}"),
                                summary: Some("distributed benchmark node".to_owned()),
                                props: Map::new(),
                                scope: ScopeSpec::Global,
                                provenance: Provenance::new("m16-bench"),
                            };
                            store
                                .put_batch(&ten, &caller, &[node], &[])
                                .map_err(|e| format!("put_batch: {e}"))?;
                            let got = store
                                .get_node(&ten, &caller, &nid, None)
                                .map_err(|e| format!("get_node: {e}"))?;
                            let trav = store
                                .traverse(
                                    &ten,
                                    &caller,
                                    &TraverseQuery {
                                        from: nid.clone(),
                                        direction: Direction::Both,
                                        edge_types: None,
                                        max_depth: 1,
                                        first: 10,
                                        ..TraverseQuery::new(nid)
                                    },
                                )
                                .map_err(|e| format!("traverse: {e}"))?;
                            if got.is_some() && !trav.nodes.is_empty() {
                                ok_ops += 1;
                            }
                            lats.push(s.elapsed().as_secs_f64() * 1_000_000.0);
                        }
                        Ok((lats, ok_ops))
                    }));
                }
                handles
                    .into_iter()
                    .map(|h| {
                        h.join()
                            .unwrap_or_else(|_| Err("context worker panicked".to_owned()))
                    })
                    .collect()
            });
            let elapsed = started_all.elapsed();
            let mut all_lats = Vec::with_capacity(total_ops);
            let mut ok_count = 0usize;
            for res in thread_results {
                let (lats, ok_ops) = res.map_err(bench_err)?;
                all_lats.extend(lats);
                ok_count += ok_ops;
            }
            let stats = engine.stats_snapshot();
            let passed = ok_count == total_ops;
            all_pass &= passed;
            rows.push(M16DistributedStoreRow {
                suite: "distributed_store_cas".to_owned(),
                replicas,
                workload: "context_store_ops".to_owned(),
                ops_count: total_ops,
                p50_us: percentile(&all_lats, 0.50),
                p95_us: percentile(&all_lats, 0.95),
                p99_us: percentile(&all_lats, 0.99),
                throughput_ops_per_sec: throughput(total_ops, elapsed),
                cas_conflicts: stats.cas_conflicts,
                idempotency_dedup_hits: stats.idempotency_dedup_hits,
                audit_appends: stats.audit_appends,
                chain_verified: true,
                invariants_verified: vec!["RUN-092".to_owned(), "INV-09".to_owned()],
                passed,
            });
        }
    }

    Ok((rows, all_pass))
}

async fn run_multidoor_drain_suite() -> Result<(Vec<M16MultiDoorDrainRow>, bool), BenchError> {
    let query_calls = Arc::new(AtomicUsize::new(0));
    let mut_calls = Arc::new(AtomicUsize::new(0));
    let (entered_tx, mut entered_rx) = mpsc::unbounded_channel::<()>();
    let (release_tx, release_rx) = watch::channel(0_u64);
    let mut release_phase = 0_u64;
    let harness = build_transport_harness(
        build_shop_mock(query_calls, mut_calls, Some((entered_tx, release_rx))),
        None,
        None,
    )?;

    let fast_gql = r#"{ order(id: "ord-1") { id sku totalCents } }"#;
    let fast_req = GraphqlRequest {
        query: Some(fast_gql.to_owned()),
        ..GraphqlRequest::default()
    };
    let fast_http_body = Arc::new(serde_json::to_vec(&json!({ "query": fast_gql }))?);

    // Continuous in-process background workers running across all hot-toggle cycles.
    let inproc_stop = Arc::new(AtomicBool::new(false));
    let mut inproc_handles = Vec::new();
    for worker_id in 0..2 {
        let state = Arc::clone(&harness.state);
        let stop = Arc::clone(&inproc_stop);
        let req = fast_req.clone();
        inproc_handles.push(tokio::spawn(async move {
            let engine = TransportEngine::new(Arc::clone(&state));
            let snap = state.snapshot.pin();
            let ctx = make_in_process_ctx(
                snap,
                &format!("inproc-worker-{worker_id}"),
                TransportOrigin::InProcess,
            )?;
            let mut lats = Vec::new();
            let mut ok = 0usize;
            let mut fail = 0usize;
            while !stop.load(Ordering::Acquire) {
                let s = Instant::now();
                let resp = engine.execute(&ctx, req.clone()).await;
                lats.push(s.elapsed().as_secs_f64() * 1_000_000.0);
                if resp.errors.is_empty() && verify_order_graphql_data(resp.data.as_ref()) {
                    ok += 1;
                } else {
                    fail += 1;
                }
            }
            Ok::<(Vec<f64>, usize, usize), BenchError>((lats, ok, fail))
        }));
    }

    let mut all_lats_us = Vec::new();
    let mut total_ok = 0usize;
    let mut total_fail = 0usize;
    let mut in_process_requests = 0usize;
    let mut uds_requests = 0usize;
    let mut http_requests = 0usize;
    let mut max_drain_ms = 0.0_f64;

    let started_all = Instant::now();

    for cycle in 0..SUITE5_TOGGLE_CYCLES {
        let sock_dir = ShortSocketDir::new("s5")?;
        let sock_path = sock_dir.socket_path(&format!("h{cycle}.sock"));

        // Enable UDS door (0 -> 1).
        #[cfg(unix)]
        let (uds_shutdown, uds_srv_handle, uds_worker_stop, uds_workers) = {
            let listener = bind_secure_uds(&sock_path)?;
            let owner_uid = socket_owner_uid(&sock_path)?;
            let shutdown = CancellationToken::new();
            let srv = tokio::spawn({
                let state = Arc::clone(&harness.state);
                let shutdown = shutdown.clone();
                async move {
                    serve_unix_listener(
                        listener,
                        owner_uid,
                        state,
                        LocalIpcServeOptions {
                            shutdown_grace: Duration::from_secs(3),
                            ..LocalIpcServeOptions::default()
                        },
                        shutdown,
                    )
                    .await
                }
            });
            let stop_flag = Arc::new(AtomicBool::new(false));
            let mut workers = Vec::new();
            for _ in 0..2 {
                let p = sock_path.clone();
                let stp = Arc::clone(&stop_flag);
                let req = fast_req.clone();
                workers.push(tokio::spawn(async move {
                    let mut client = LocalIpcClient::connect_unix(&p).await?;
                    let mut lats = Vec::new();
                    let mut ok = 0usize;
                    let mut fail = 0usize;
                    while !stp.load(Ordering::Acquire) {
                        let s = Instant::now();
                        match client.execute(&req).await {
                            Ok(resp)
                                if resp.errors.is_empty()
                                    && verify_order_graphql_data(resp.data.as_ref()) =>
                            {
                                ok += 1;
                            }
                            _ => {
                                fail += 1;
                            }
                        }
                        lats.push(s.elapsed().as_secs_f64() * 1_000_000.0);
                    }
                    Ok::<(Vec<f64>, usize, usize), BenchError>((lats, ok, fail))
                }));
            }
            (shutdown, srv, stop_flag, workers)
        };

        // Enable HTTP door (1 -> 2).
        let tcp_listener = TcpListener::bind("127.0.0.1:0").await?;
        let http_addr = tcp_listener.local_addr()?;
        let (http_tx, http_rx) = oneshot::channel::<()>();
        let http_srv = tokio::spawn(serve(
            tcp_listener,
            router(Arc::clone(&harness.state)),
            async move {
                let _ = http_rx.await;
            },
            ServeOptions {
                shutdown_grace: Duration::from_secs(3),
                ..ServeOptions::default()
            },
        ));
        let http_stop_flag = Arc::new(AtomicBool::new(false));
        let mut http_workers = Vec::new();
        for _ in 0..2 {
            let stp = Arc::clone(&http_stop_flag);
            let body = Arc::clone(&fast_http_body);
            http_workers.push(tokio::spawn(async move {
                let mut client = Http1KeepAliveClient::connect(http_addr, M16_API_KEY).await?;
                let mut lats = Vec::new();
                let mut ok = 0usize;
                let mut fail = 0usize;
                while !stp.load(Ordering::Acquire) {
                    let s = Instant::now();
                    match client.post_graphql(&body).await {
                        Ok((200, val)) if verify_order_graphql_data(val.get("data")) => {
                            ok += 1;
                        }
                        _ => {
                            fail += 1;
                        }
                    }
                    lats.push(s.elapsed().as_secs_f64() * 1_000_000.0);
                }
                Ok::<(Vec<f64>, usize, usize), BenchError>((lats, ok, fail))
            }));
        }

        // Concurrent 2-door + in-process run window.
        tokio::time::sleep(Duration::from_millis(25)).await;

        // Quiesce background keep-alive HTTP workers cleanly before triggering door graceful drain
        // so only deterministic mid-flight probes are draining during shutdown.
        http_stop_flag.store(true, Ordering::Release);
        for w in http_workers {
            let (lats, ok, fail) = w
                .await
                .map_err(|e| bench_err(format!("HTTP worker join: {e}")))??;
            http_requests += ok + fail;
            total_ok += ok;
            total_fail += fail;
            all_lats_us.extend(lats);
        }

        // Dispatch 4 mid-flight HTTP probe requests, trap them inside MockConnector, then drain HTTP door!
        let mut http_probes = Vec::new();
        for probe_idx in 0..4 {
            let probe_body = serde_json::to_vec(&json!({
                "query": format!("{{ shopDrainProbe(seq: {probe_idx}) }}")
            }))?;
            http_probes.push(tokio::spawn(async move {
                let s = Instant::now();
                let mut client = Http1KeepAliveClient::connect(http_addr, M16_API_KEY).await?;
                let (st, val) = client.post_graphql(&probe_body).await?;
                let lat = s.elapsed().as_secs_f64() * 1_000_000.0;
                let ok = st == 200
                    && val["data"]["shopDrainProbe"]
                        .as_str()
                        .is_some_and(|v| v.starts_with("drained-"));
                Ok::<(f64, bool), BenchError>((lat, ok))
            }));
        }
        for _ in 0..4 {
            tokio::time::timeout(Duration::from_secs(5), entered_rx.recv())
                .await
                .map_err(|_| bench_err("timed out waiting for HTTP drain probes"))?
                .ok_or_else(|| bench_err("entered_rx closed"))?;
        }

        let http_drain_started = Instant::now();
        let _ = http_tx.send(());
        release_phase += 1;
        let _ = release_tx.send(release_phase);

        for p in http_probes {
            let (lat, ok) = p
                .await
                .map_err(|e| bench_err(format!("HTTP probe join: {e}")))??;
            all_lats_us.push(lat);
            http_requests += 1;
            if ok {
                total_ok += 1;
            } else {
                total_fail += 1;
            }
        }
        http_srv
            .await
            .map_err(|e| bench_err(format!("HTTP server join: {e}")))??;
        max_drain_ms = max_drain_ms.max(http_drain_started.elapsed().as_secs_f64() * 1_000.0);

        // Quiesce background UDS workers cleanly, then dispatch 4 mid-flight UDS probes and drain UDS door!
        #[cfg(unix)]
        {
            uds_worker_stop.store(true, Ordering::Release);
            for w in uds_workers {
                let (lats, ok, fail) = w
                    .await
                    .map_err(|e| bench_err(format!("UDS worker join: {e}")))??;
                uds_requests += ok + fail;
                total_ok += ok;
                total_fail += fail;
                all_lats_us.extend(lats);
            }

            let mut uds_probes = Vec::new();
            for probe_idx in 0..4 {
                let p = sock_path.clone();
                uds_probes.push(tokio::spawn(async move {
                    let s = Instant::now();
                    let mut client = LocalIpcClient::connect_unix(&p).await?;
                    let resp = client
                        .execute(&GraphqlRequest {
                            query: Some(format!("{{ shopDrainProbe(seq: {}) }}", probe_idx + 100)),
                            ..GraphqlRequest::default()
                        })
                        .await?;
                    let lat = s.elapsed().as_secs_f64() * 1_000_000.0;
                    let ok = resp.errors.is_empty()
                        && resp.data.as_ref().is_some_and(|d| {
                            d["shopDrainProbe"]
                                .as_str()
                                .is_some_and(|v| v.starts_with("drained-"))
                        });
                    Ok::<(f64, bool), BenchError>((lat, ok))
                }));
            }
            for _ in 0..4 {
                tokio::time::timeout(Duration::from_secs(5), entered_rx.recv())
                    .await
                    .map_err(|_| bench_err("timed out waiting for UDS drain probes"))?
                    .ok_or_else(|| bench_err("entered_rx closed"))?;
            }

            let uds_drain_started = Instant::now();
            uds_shutdown.cancel();
            release_phase += 1;
            let _ = release_tx.send(release_phase);

            for p in uds_probes {
                let (lat, ok) = p
                    .await
                    .map_err(|e| bench_err(format!("UDS probe join: {e}")))??;
                all_lats_us.push(lat);
                uds_requests += 1;
                if ok {
                    total_ok += 1;
                } else {
                    total_fail += 1;
                }
            }
            uds_srv_handle
                .await
                .map_err(|e| bench_err(format!("UDS server join: {e}")))??;
            max_drain_ms = max_drain_ms.max(uds_drain_started.elapsed().as_secs_f64() * 1_000.0);
        }
    }

    inproc_stop.store(true, Ordering::Release);
    for h in inproc_handles {
        let (lats, ok, fail) = h
            .await
            .map_err(|e| bench_err(format!("inproc worker join: {e}")))??;
        in_process_requests += ok + fail;
        total_ok += ok;
        total_fail += fail;
        all_lats_us.extend(lats);
    }
    let elapsed = started_all.elapsed();
    let total_requests = total_ok + total_fail;
    let passed = total_requests > 0 && total_fail == 0 && uds_requests > 0 && http_requests > 0;

    let row = M16MultiDoorDrainRow {
        suite: "multidoor_hot_toggle_drain".to_owned(),
        toggle_cycles: SUITE5_TOGGLE_CYCLES,
        total_requests,
        succeeded_requests: total_ok,
        failed_or_torn_requests: total_fail,
        in_process_requests,
        uds_requests,
        http_requests,
        p50_us: percentile(&all_lats_us, 0.50),
        p95_us: percentile(&all_lats_us, 0.95),
        p99_us: percentile(&all_lats_us, 0.99),
        throughput_ops_per_sec: throughput(total_requests, elapsed),
        max_drain_ms,
        invariants_verified: vec![
            "OPS-050".to_owned(),
            "OPS-051".to_owned(),
            "RUN-090".to_owned(),
            "INV-01".to_owned(),
            "INV-02".to_owned(),
        ],
        passed,
    };

    Ok((vec![row], passed))
}

/// Runs all M16 GAP-Bench suites and evaluates binary M16 capability gates (`ADR-021`, `WP-M16-07`).
///
/// # Errors
///
/// Returns [`BenchError`] if harness setup, transport execution, or cache/store evaluation fails.
pub async fn run_m16_suites() -> Result<M16SuitesBundle, BenchError> {
    let (transport_matrix, transport_matrix_pass) = run_transport_matrix_suite().await?;
    let (snapshot_cache_rows, snapshot_cache_warm_pass) = run_snapshot_cache_suite()?;
    let (response_cache_rows, response_cache_offload_pass) = run_response_cache_suite().await?;
    let (distributed_store_rows, distributed_store_cas_pass) = run_distributed_store_suite()?;
    let (multidoor_drain_rows, multidoor_hot_toggle_drain_pass) =
        run_multidoor_drain_suite().await?;

    let all_m16_gates_pass = !transport_matrix.is_empty()
        && !snapshot_cache_rows.is_empty()
        && !response_cache_rows.is_empty()
        && !distributed_store_rows.is_empty()
        && !multidoor_drain_rows.is_empty()
        && transport_matrix_pass
        && snapshot_cache_warm_pass
        && response_cache_offload_pass
        && distributed_store_cas_pass
        && multidoor_hot_toggle_drain_pass;

    Ok(M16SuitesBundle {
        schema_version: "gapbench-m16/v1".to_owned(),
        environment: M16Environment {
            git_commit: capture_git_commit(),
            os: std::env::consts::OS.to_owned(),
            arch: std::env::consts::ARCH.to_owned(),
            build_profile: if cfg!(debug_assertions) {
                "debug".to_owned()
            } else {
                "release".to_owned()
            },
            seed: M16_SEED,
        },
        transport_matrix,
        snapshot_cache_rows,
        response_cache_rows,
        distributed_store_rows,
        multidoor_drain_rows,
        m16_gates: M16GateSummary {
            transport_matrix_pass,
            snapshot_cache_warm_pass,
            response_cache_offload_pass,
            distributed_store_cas_pass,
            multidoor_hot_toggle_drain_pass,
            all_m16_gates_pass,
        },
    })
}

fn verdict_label(pass: bool) -> &'static str {
    if pass { "PASS" } else { "FAIL" }
}

/// Renders Markdown summary for `bench/results/m16/README.md` (`ADR-021`).
#[must_use]
pub fn render_m16_markdown(bundle: &M16SuitesBundle) -> String {
    let mut md = String::with_capacity(6144);
    let _ = writeln!(
        md,
        "# GAP-Bench M16 Capability Results (`GAP v1.3.0`, `ADR-021`, `WP-M16-07`)"
    );
    let _ = writeln!(md);
    let _ = writeln!(
        md,
        "- **Git commit:** `{}`\n- **Platform:** `{}/{}` (`{}` profile)\n- **Deterministic seed:** `0x{:016X}`",
        bundle.environment.git_commit,
        bundle.environment.os,
        bundle.environment.arch,
        bundle.environment.build_profile,
        bundle.environment.seed,
    );
    let _ = writeln!(md);
    let _ = writeln!(
        md,
        "> **HTTP/3 QUIC Note (`ADR-021`):** Dual-stack HTTP/3 over QUIC (`gap_transport::serve_http3`) continues to be verified via `crates/gap-transport/tests/http3.rs` and `crates/gap-server/tests/http3_dual_stack.rs` without adding extra QUIC client dependency edges to `bench/gapbench/Cargo.toml` or modifying `Cargo.lock`."
    );
    let _ = writeln!(md);
    let _ = writeln!(md, "## M16 Gate Verdicts");
    let _ = writeln!(md);
    let _ = writeln!(md, "| Gate | Criterion | Verdict |");
    let _ = writeln!(md, "|---|---|---|");
    let _ = writeln!(
        md,
        "| `transport_matrix` (`OPS-050`, `FED-020..021`) | Identical GraphQL/NGC execution across In-Process, UDS (`0700`/`0600`), Persistent Stdio, and Loopback HTTP/1.1 | **{}** |",
        verdict_label(bundle.m16_gates.transport_matrix_pass)
    );
    let _ = writeln!(
        md,
        "| `snapshot_cache_warm_startup` (`OPS-054`) | Warm BLAKE3-verified `SnapshotCache::load` faster than live `compose_with_active_joins` with fail-closed miss checks | **{}** |",
        verdict_label(bundle.m16_gates.snapshot_cache_warm_pass)
    );
    let _ = writeln!(
        md,
        "| `response_cache_offload` (`RUN-097..099`, `OPS-056`) | Moka `ResponseCache` read offload `>= 90%`, origin isolation, and `invalidate_branch` mutation purge | **{}** |",
        verdict_label(bundle.m16_gates.response_cache_offload_pass)
    );
    let _ = writeln!(
        md,
        "| `distributed_store_cas` (`RUN-092..095`) | 4-trait `DistributedStore` multi-replica CAS concurrency (`4` & `8` replicas) + intact BLAKE3 audit chain | **{}** |",
        verdict_label(bundle.m16_gates.distributed_store_cas_pass)
    );
    let _ = writeln!(
        md,
        "| `multidoor_hot_toggle_drain` (`OPS-050`, `RUN-090`) | Concurrent load across UDS/HTTP/In-Process over shared `AppState` with `0` torn/failed in-flight requests | **{}** |",
        verdict_label(bundle.m16_gates.multidoor_hot_toggle_drain_pass)
    );

    let _ = writeln!(md);
    let _ = writeln!(
        md,
        "## Suite 1 — Multi-Mode Transport Matrix (`OPS-050`, `FED-020..021`)"
    );
    let _ = writeln!(md);
    let _ = writeln!(
        md,
        "| Mode | Workload | Ops | p50 (us) | p95 (us) | p99 (us) | Mean (us) | Throughput (ops/s) | vs In-Process | Verdict |"
    );
    let _ = writeln!(md, "|---|---|---:|---:|---:|---:|---:|---:|---:|---|");
    for r in &bundle.transport_matrix {
        let _ = writeln!(
            md,
            "| `{}` | `{}` | {} | {:.1} | {:.1} | {:.1} | {:.1} | {:.1} | {:.2}x | **{}** |",
            r.mode,
            r.workload,
            r.ops_count,
            r.p50_us,
            r.p95_us,
            r.p99_us,
            r.mean_us,
            r.throughput_ops_per_sec,
            r.relative_to_in_process,
            verdict_label(r.passed),
        );
    }

    let _ = writeln!(md);
    let _ = writeln!(md, "## Suite 2 — `SnapshotCache` Warm Startup (`OPS-054`)");
    let _ = writeln!(md);
    let _ = writeln!(
        md,
        "| Ops | Branches | Joins | Live Compose p50/p95 (us) | Warm `SnapshotCache::load` p50/p95 (us) | Speedup | Cache Envelope (B) | Fail-Closed Checks | Verdict |"
    );
    let _ = writeln!(md, "|---:|---:|---:|---:|---:|---:|---:|---|---|");
    for r in &bundle.snapshot_cache_rows {
        let _ = writeln!(
            md,
            "| {} | {} | {} | {:.1} / {:.1} | {:.1} / {:.1} | {:.1}x | {} | {} | **{}** |",
            r.operations,
            r.branches,
            r.active_joins,
            r.live_compose_p50_us,
            r.live_compose_p95_us,
            r.warm_cache_load_p50_us,
            r.warm_cache_load_p95_us,
            r.speedup_ratio,
            r.cache_entry_bytes,
            if r.fail_closed_checks_passed {
                "PASS"
            } else {
                "FAIL"
            },
            verdict_label(r.passed),
        );
    }

    let _ = writeln!(md);
    let _ = writeln!(
        md,
        "## Suite 3 — `ResponseCache` Hit/Miss & DB Offload (`RUN-097..099`)"
    );
    let _ = writeln!(md);
    let _ = writeln!(
        md,
        "| Queries | Distinct | Uncached p50/p95 (us) | Cached p50/p95 (us) | Uncached / Cached ops/s | P95 Speedup | Upstream Calls (U / C) | DB Offload | Origin Iso / Invalidation | Verdict |"
    );
    let _ = writeln!(md, "|---:|---:|---:|---:|---:|---:|---:|---:|---|---|");
    for r in &bundle.response_cache_rows {
        let _ = writeln!(
            md,
            "| {} | {} | {:.1} / {:.1} | {:.1} / {:.1} | {:.1} / {:.1} | {:.2}x | {} / {} | {:.1}% | {} / {} | **{}** |",
            r.total_queries,
            r.distinct_queries,
            r.uncached_p50_us,
            r.uncached_p95_us,
            r.cached_p50_us,
            r.cached_p95_us,
            r.uncached_ops_per_sec,
            r.cached_ops_per_sec,
            r.p95_speedup_ratio,
            r.upstream_calls_uncached,
            r.upstream_calls_cached,
            r.db_offload_pct,
            if r.origin_isolation_verified {
                "PASS"
            } else {
                "FAIL"
            },
            if r.branch_invalidation_verified {
                "PASS"
            } else {
                "FAIL"
            },
            verdict_label(r.passed),
        );
    }

    let _ = writeln!(md);
    let _ = writeln!(
        md,
        "## Suite 4 — `DistributedStore` 4-Trait Cluster CAS Throughput (`RUN-092..095`)"
    );
    let _ = writeln!(md);
    let _ = writeln!(
        md,
        "| Replicas | Workload | Ops | p50 (us) | p95 (us) | p99 (us) | Throughput (ops/s) | Dedup Hits | Audit Appends | Chain Verified | Verdict |"
    );
    let _ = writeln!(md, "|---:|---|---:|---:|---:|---:|---:|---:|---:|---|---|");
    for r in &bundle.distributed_store_rows {
        let _ = writeln!(
            md,
            "| {} | `{}` | {} | {:.1} | {:.1} | {:.1} | {:.1} | {} | {} | {} | **{}** |",
            r.replicas,
            r.workload,
            r.ops_count,
            r.p50_us,
            r.p95_us,
            r.p99_us,
            r.throughput_ops_per_sec,
            r.idempotency_dedup_hits,
            r.audit_appends,
            if r.chain_verified { "PASS" } else { "FAIL" },
            verdict_label(r.passed),
        );
    }

    let _ = writeln!(md);
    let _ = writeln!(
        md,
        "## Suite 5 — Multi-Door Hot-Toggle / Concurrent Drain (`OPS-050`, `RUN-090`)"
    );
    let _ = writeln!(md);
    let _ = writeln!(
        md,
        "| Toggle Cycles | Total Req | Succeeded | Torn / Failed | In-Proc / UDS / HTTP | p50 / p95 (us) | Throughput (ops/s) | Max Drain (ms) | Verdict |"
    );
    let _ = writeln!(md, "|---:|---:|---:|---:|---:|---:|---:|---:|---|");
    for r in &bundle.multidoor_drain_rows {
        let _ = writeln!(
            md,
            "| {} | {} | {} | {} | {} / {} / {} | {:.1} / {:.1} | {:.1} | {:.3} | **{}** |",
            r.toggle_cycles,
            r.total_requests,
            r.succeeded_requests,
            r.failed_or_torn_requests,
            r.in_process_requests,
            r.uds_requests,
            r.http_requests,
            r.p50_us,
            r.p95_us,
            r.throughput_ops_per_sec,
            r.max_drain_ms,
            verdict_label(r.passed),
        );
    }

    md
}

/// Persists `m16_suites.json` + `README.md` into `out_dir` (`ADR-021`).
///
/// # Errors
///
/// Returns [`BenchError`] if directory creation, serialization, or file writing fails.
pub fn write_m16_bundle(out_dir: &Path, bundle: &M16SuitesBundle) -> Result<(), BenchError> {
    fs::create_dir_all(out_dir)?;
    let json_path = out_dir.join("m16_suites.json");
    let md_path = out_dir.join("README.md");
    let json_str = serde_json::to_string_pretty(bundle)
        .map_err(|e| bench_err(format!("serialize m16 bundle: {e}")))?;
    fs::write(json_path, format!("{json_str}\n"))?;
    fs::write(md_path, render_m16_markdown(bundle))?;
    Ok(())
}

/// Validates an existing `m16_suites.json` + `README.md` bundle in `dir` (`ADR-021`).
///
/// # Errors
///
/// Returns [`BenchError`] if files are missing, invalid JSON, incomplete, or report failing gates.
pub fn verify_m16_bundle(dir: &Path) -> Result<M16SuitesBundle, BenchError> {
    let json_path = dir.join("m16_suites.json");
    let md_path = dir.join("README.md");
    let raw = fs::read_to_string(&json_path)
        .map_err(|e| bench_err(format!("read `{}`: {e}", json_path.display())))?;
    let bundle: M16SuitesBundle = serde_json::from_str(&raw)
        .map_err(|e| bench_err(format!("parse `{}`: {e}", json_path.display())))?;
    let md = fs::read_to_string(&md_path)
        .map_err(|e| bench_err(format!("read `{}`: {e}", md_path.display())))?;

    if bundle.schema_version != "gapbench-m16/v1" {
        return Err(bench_err(format!(
            "unexpected M16 schema_version `{}`",
            bundle.schema_version
        )));
    }
    for required_mode in ["in_process", "persistent_stdio", "loopback_http1_keepalive"] {
        if !bundle
            .transport_matrix
            .iter()
            .any(|r| r.mode == required_mode)
        {
            return Err(bench_err(format!(
                "missing M16 transport matrix mode `{required_mode}`"
            )));
        }
        if !md.contains(required_mode) {
            return Err(bench_err(format!("M16 README missing `{required_mode}`")));
        }
    }
    #[cfg(unix)]
    if !bundle
        .transport_matrix
        .iter()
        .any(|r| r.mode == "local_uds_ipc")
    {
        return Err(bench_err(
            "missing M16 transport matrix mode `local_uds_ipc`",
        ));
    }

    if !bundle.transport_matrix.iter().all(|r| r.passed) {
        return Err(bench_err("M16 Suite 1 transport_matrix has failing rows"));
    }
    if bundle.snapshot_cache_rows.len() < 2
        || !bundle
            .snapshot_cache_rows
            .iter()
            .all(|r| r.passed && r.fail_closed_checks_passed)
    {
        return Err(bench_err(
            "M16 Suite 2 snapshot_cache_rows incomplete or failing",
        ));
    }
    if bundle.response_cache_rows.is_empty()
        || !bundle.response_cache_rows.iter().all(|r| {
            r.passed
                && r.origin_isolation_verified
                && r.branch_invalidation_verified
                && r.db_offload_pct >= 90.0
        })
    {
        return Err(bench_err(
            "M16 Suite 3 response_cache_rows incomplete or failing",
        ));
    }
    if bundle.distributed_store_rows.len() < 8
        || !bundle
            .distributed_store_rows
            .iter()
            .all(|r| r.passed && r.chain_verified)
    {
        return Err(bench_err(
            "M16 Suite 4 distributed_store_rows incomplete or failing",
        ));
    }
    if bundle.multidoor_drain_rows.is_empty()
        || !bundle
            .multidoor_drain_rows
            .iter()
            .all(|r| r.passed && r.failed_or_torn_requests == 0)
    {
        return Err(bench_err(
            "M16 Suite 5 multidoor_drain_rows incomplete or failing",
        ));
    }
    if !bundle.m16_gates.all_m16_gates_pass {
        return Err(bench_err("M16 overall gate flag is false"));
    }
    for section in [
        "transport_matrix",
        "snapshot_cache_warm_startup",
        "response_cache_offload",
        "distributed_store_cas",
        "multidoor_hot_toggle_drain",
    ] {
        if !md.contains(section) {
            return Err(bench_err(format!("M16 README missing `{section}`")));
        }
    }
    Ok(bundle)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use std::path::Path;

    use super::{run_m16_suites, verify_m16_bundle, write_m16_bundle};
    use tempfile::TempDir;

    // spec: OPS-050, OPS-051, OPS-054, OPS-055, OPS-056, FED-020, FED-021, RUN-090, RUN-092, RUN-093, RUN-094, RUN-095, RUN-097, RUN-098, RUN-099
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn m16_suites_meet_all_v13_gates_and_bundle_roundtrip_verifies() {
        let bundle = run_m16_suites().await.unwrap();
        assert!(bundle.m16_gates.transport_matrix_pass);
        assert!(bundle.m16_gates.snapshot_cache_warm_pass);
        assert!(bundle.m16_gates.response_cache_offload_pass);
        assert!(bundle.m16_gates.distributed_store_cas_pass);
        assert!(bundle.m16_gates.multidoor_hot_toggle_drain_pass);
        assert!(bundle.m16_gates.all_m16_gates_pass);

        let tmp = TempDir::new().unwrap();
        write_m16_bundle(tmp.path(), &bundle).unwrap();
        let verified = verify_m16_bundle(tmp.path()).unwrap();
        assert_eq!(
            verified.transport_matrix.len(),
            bundle.transport_matrix.len()
        );
        assert_eq!(
            verified.snapshot_cache_rows.len(),
            bundle.snapshot_cache_rows.len()
        );
        assert_eq!(
            verified.response_cache_rows.len(),
            bundle.response_cache_rows.len()
        );
        assert_eq!(
            verified.distributed_store_rows.len(),
            bundle.distributed_store_rows.len()
        );
        assert_eq!(
            verified.multidoor_drain_rows.len(),
            bundle.multidoor_drain_rows.len()
        );

        let checked_in = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../bench/results/m16");
        if checked_in.join("m16_suites.json").exists() {
            verify_m16_bundle(&checked_in).unwrap();
        }
    }
}
