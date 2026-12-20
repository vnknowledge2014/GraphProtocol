//! Deterministic M8 suites for GAP-Bench (`ADR-021`, `REC-001`, `REC-007`, `VEC-007`,
//! `VEC-008`, `FLOW-006`, `FLOW-008`, `FED-006`, `FED-007`, `FED-009`, `FED-012`, `INV-18`, `INV-20`).
#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use axum::extract::{Path as AxumPath, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use futures_util::{StreamExt, stream};
use gap_core::clock::ManualClock;
use gap_core::context::{AttrValue, Principal, PrincipalKind};
use gap_core::error::NgcErrorCode;
use gap_core::ids::{BranchId, BranchUid, GroupId, TenantId};
use gap_core::snapshot::{
    BranchDescriptor, BranchLimits, BranchStatus, Capabilities, CostHint, Endpoint,
    FieldCoordinate, FieldOwnership, OpKind, OperationDescriptor, Protocol, SideEffect,
    SideEffectLevel, Snapshot, TrustTier,
};
use gap_core::traits::BoxFuture;
use gap_exec::mutate::ApprovalGate;
use gap_exec::pipeline::{PipelineExecContext, PipelineExecutor, PipelineRuntimeDeps};
use gap_exec::{ConnectorRegistry, InProcess};
use gap_ngc_peer::transport::HttpPeerTransport;
use gap_ngc_peer::{PeerConnector, PeerConnectorConfig};
use gap_ngc_sdk::connector::{BoxStream, CallScope, Connector, NgcResult};
use gap_ngc_sdk::core::ServerConfig;
use gap_ngc_sdk::error::json_map_to_prost_struct;
use gap_ngc_sdk::peer::{
    AllowAllAuthorizer, FailClosedPeerVerifier, InboundPeerContext, NgcPeerBackend, NgcPeerConfig,
    NgcPeerService, NoopPeerReceiptHook, PeerBatchQueryResult,
};
use gap_ngc_vector::backend::QdrantBackend;
use gap_ngc_vector::config::{
    BackendKind, DistanceMetric, MetadataFieldType, SpaceConfig, VectorConfig,
};
use gap_ngc_vector::connector::VectorConnector;
use gap_plan::{DataflowPipelineNode, Plan, PlanConfig, PlanNode, plan_query};
use gap_proto::NGC_WIRE_VERSION;
use gap_proto::ngc::v1::{
    CallContext, Capabilities as ProtoCapabilities, Complete, ConnectorDescription,
    DescribeRequest, DescribeResponse, Limits as ProtoLimits, OpKind as ProtoOpKind,
    OperationDescriptor as ProtoOperationDescriptor, Protocol as ProtoProtocol, QueryRequest,
    QueryResponse, RowSetChunk, SideEffectHint, SketchRequest, SketchResponse, VariableSet,
    query_response,
};
use gap_ql::with_gap_builtins;
use gap_sec::audit::{
    ActorPrincipalKind, AnchorProof, AuditAnchorV2, PendingReceipt, ReceiptBranchBinding,
    ReceiptCredentialSubject, ReceiptDecision, ReceiptVerifyOptions, TaintSummary,
    UnsignedExecutionReceipt, build_merkle_inclusion, compute_chain_commitment,
    pseudonymize_actor_id, sign_execution_receipt, verify_execution_receipt_json,
};
use gap_sec::authz::{
    AuthzAction, AuthzContext, CompiledPolicySet, DEFAULT_CEDAR_POLICIES, DEFAULT_CEDAR_SCHEMA,
    DecisionKind, ResourceAttributes,
};
use gap_sec::crypto::{Ed25519SigningKey, blake3_hash, hex_encode};
use gap_sec::session_risk::{SessionRiskConfig, SessionRiskTracker};
use gap_store::audit::{
    AuditChain, AuditEntry, AuditSequencerConfig, InMemoryAuditLog, NonBlockingAuditSequencer,
};
use gap_store::idempotency::InMemoryIdempotencyStore;
use gap_store::tasks::{InMemoryTaskStore, TaskStatus};
use serde_json::{Map, Value, json};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio::time::Instant as TokioInstant;

use crate::metrics::{M8GateSummary, M8SuiteRow, percentile};
use crate::synth::{BenchError, SuiteFilter};

/// Fixed deterministic seed for all M8 GAP-Bench workloads (`ADR-021`).
pub const M8_SEED: u64 = 0x4741_504D_3800_0001;

const VECTOR_MAX_BATCH_SIZE: usize = 25;
const PIPELINE_MAX_BATCH_SIZE: usize = 25;
const PEER_MAX_BATCH_SIZE: usize = 25;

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

    #[allow(clippy::cast_precision_loss)]
    fn next_unit_f32(&mut self) -> f32 {
        let bits = (self.next_u64() >> 40) as u32;
        ((bits as f32) / 16_777_216.0) * 2.0 - 1.0
    }
}

fn bench_err(msg: impl Into<String>) -> BenchError {
    BenchError::Cli(msg.into())
}

#[allow(clippy::cast_precision_loss)]
fn throughput(ops: usize, elapsed: Duration) -> f64 {
    let secs = elapsed.as_secs_f64();
    if secs > 0.0 { (ops as f64) / secs } else { 0.0 }
}

/// Executes all enabled M8 GAP-Bench suites across `n_values` (`ADR-021`).
pub async fn run_m8_suites(
    suite_filter: SuiteFilter,
    n_values: &[usize],
) -> Result<(Vec<M8SuiteRow>, M8GateSummary), BenchError> {
    let mut rows = Vec::new();
    let mut receipts_vc_and_merkle_pass = true;
    let mut receipts_nonblocking_async_pass = true;
    let mut vector_batching_and_prefilter_pass = true;
    let mut pipeline_foreach_and_taint_pass = true;
    let mut federation_batching_and_inv20_pass = true;

    let mut receipts_evaluated = false;
    let mut vector_evaluated = false;
    let mut pipeline_evaluated = false;
    let mut federation_evaluated = false;

    if suite_filter.includes(SuiteFilter::Receipts) {
        receipts_evaluated = true;
        let (r_rows, vc_ok, async_ok) = run_m8_receipts_suite(n_values)?;
        receipts_vc_and_merkle_pass &= vc_ok;
        receipts_nonblocking_async_pass &= async_ok;
        rows.extend(r_rows);
    }

    if suite_filter.includes(SuiteFilter::Vector) {
        vector_evaluated = true;
        let (v_rows, v_ok) = run_m8_vector_suite(n_values).await?;
        vector_batching_and_prefilter_pass &= v_ok;
        rows.extend(v_rows);
    }

    if suite_filter.includes(SuiteFilter::Pipeline) {
        pipeline_evaluated = true;
        let (p_rows, p_ok) = run_m8_pipeline_suite(n_values).await?;
        pipeline_foreach_and_taint_pass &= p_ok;
        rows.extend(p_rows);
    }

    if suite_filter.includes(SuiteFilter::Federation) {
        federation_evaluated = true;
        let (f_rows, f_ok) = run_m8_federation_suite(n_values).await?;
        federation_batching_and_inv20_pass &= f_ok;
        rows.extend(f_rows);
    }

    let all_m8_gates_pass = !rows.is_empty()
        && rows.iter().all(|r| r.passed)
        && (!receipts_evaluated
            || (receipts_vc_and_merkle_pass && receipts_nonblocking_async_pass))
        && (!vector_evaluated || vector_batching_and_prefilter_pass)
        && (!pipeline_evaluated || pipeline_foreach_and_taint_pass)
        && (!federation_evaluated || federation_batching_and_inv20_pass);

    let summary = M8GateSummary {
        receipts_evaluated,
        receipts_vc_and_merkle_pass,
        receipts_nonblocking_async_pass,
        vector_evaluated,
        vector_batching_and_prefilter_pass,
        pipeline_evaluated,
        pipeline_foreach_and_taint_pass,
        federation_evaluated,
        federation_batching_and_inv20_pass,
        all_m8_gates_pass,
    };

    Ok((rows, summary))
}

fn run_m8_receipts_suite(n_values: &[usize]) -> Result<(Vec<M8SuiteRow>, bool, bool), BenchError> {
    let sk = Ed25519SigningKey::from_seed([0x42_u8; 32])?;
    let vk = sk.verifying_key()?;
    let ts = gap_core::clock::Timestamp::from_unix_millis(1_763_730_000_000)
        .map_err(|e| bench_err(e.to_string()))?;
    let vm = "did:web:gateway.gap.local#gw-ed25519-1";
    let salt = [0x55_u8; 32];
    let chain_comm_bytes = compute_chain_commitment(&salt, "tenant:acme");
    let chain_comm_hex = hex_encode(&chain_comm_bytes);
    let tenant = TenantId::new("acme").map_err(|e| bench_err(e.to_string()))?;
    let chain = AuditChain::Tenant(tenant.scope());

    let mut rows = Vec::with_capacity(n_values.len() * 2);
    let mut vc_merkle_ok = true;
    let mut async_ok = true;

    for &n in n_values {
        let mut rng = SplitMix64::new(M8_SEED ^ (n as u64));
        let mut leaves = Vec::with_capacity(n.max(1));
        for i in 0..n.max(1) {
            let mut raw = [0_u8; 16];
            raw[..8].copy_from_slice(&rng.next_u64().to_le_bytes());
            raw[8..].copy_from_slice(&(i as u64).to_le_bytes());
            leaves.push(blake3_hash(&raw));
        }

        let (root, _) = build_merkle_inclusion(&leaves, 0)?;
        let anchor = AuditAnchorV2::sign(
            ts,
            chain_comm_bytes,
            None,
            root,
            1,
            leaves[leaves.len() - 1],
            u64::try_from(leaves.len()).unwrap_or(1),
            "gw-ed25519-1",
            &sk,
        )?;
        let anchor_opts = ReceiptVerifyOptions {
            anchor: Some(anchor.clone()),
            require_anchor: true,
            ..ReceiptVerifyOptions::default()
        };

        // Workload 1: W3C VC v2.0 `eddsa-jcs-2022` sign + verify + Merkle `AuditAnchorV2` inclusion.
        let mut vc_latencies_ms = Vec::with_capacity(n);
        let vc_started = Instant::now();
        let mut all_verified = true;
        for (idx, leaf) in leaves.iter().enumerate() {
            let iter_start = Instant::now();
            let (_, inclusion) = build_merkle_inclusion(&leaves, idx)?;
            let proof = AnchorProof::new(anchor.clone(), inclusion);
            let req_id = format!("req-rec-{n}-{idx}");
            let unsigned = UnsignedExecutionReceipt {
                id: None,
                issuer: "did:web:gateway.gap.local".to_owned(),
                valid_from: ts,
                credential_subject: ReceiptCredentialSubject {
                    id: format!("urn:gap:exec:{req_id}"),
                    audit_chain_commitment: chain_comm_hex.clone(),
                    request_id: req_id,
                    snapshot_generation: 42,
                    branch_set_hash: hex_encode(&[0x11_u8; 32]),
                    plan_hash: hex_encode(&[0x22_u8; 32]),
                    policy_version_u64: 7,
                    policy_version_hex: hex_encode(&[0x33_u8; 32]),
                    decision: ReceiptDecision::Allow,
                    actor_chain: vec![
                        "agent:planner-1".to_owned(),
                        pseudonymize_actor_id(
                            ActorPrincipalKind::Human,
                            "alice@example.com",
                            &salt,
                        ),
                    ],
                    approval_proof_ref: None,
                    branches: vec![ReceiptBranchBinding {
                        branch_uid: "01930000-0000-7000-8000-000000000001".to_owned(),
                        branch_id: "shop".to_owned(),
                        trust_tier: "T0".to_owned(),
                        spec_hash: hex_encode(&[0x41_u8; 32]),
                        pinned_desc_hash: hex_encode(&[0x42_u8; 32]),
                        operation_id: "shop.orders".to_owned(),
                        operation_desc_hash: hex_encode(&[0x43_u8; 32]),
                    }],
                    args_hash: hex_encode(&[0x61_u8; 32]),
                    result_hash: hex_encode(&[0x62_u8; 32]),
                    taint_summary: Some(TaintSummary {
                        untrusted_input: false,
                        sensitive_access: false,
                        side_effect: false,
                    }),
                    audit_seq: u64::try_from(idx + 1).unwrap_or(1),
                    audit_prev_hash: hex_encode(&[0x71_u8; 32]),
                    audit_record_hash: hex_encode(leaf),
                    anchor_proof: Some(proof),
                    sub_receipts: None,
                },
            };
            let signed = sign_execution_receipt(unsigned, &sk, vm, ts, None)?;
            let json = signed.to_json_string()?;
            match verify_execution_receipt_json(&json, &vk, &anchor_opts) {
                Ok(info) if info.anchor_verified => {}
                _ => {
                    all_verified = false;
                }
            }
            vc_latencies_ms.push(iter_start.elapsed().as_secs_f64() * 1_000.0);
        }
        let vc_elapsed = vc_started.elapsed();
        vc_merkle_ok &= all_verified;
        rows.push(M8SuiteRow {
            suite: "receipts".to_owned(),
            n,
            workload: "vc_eddsa_jcs_2022_and_merkle_v2".to_owned(),
            seed: M8_SEED,
            ops_count: n,
            p50_latency_ms: percentile(&vc_latencies_ms, 0.50),
            p95_latency_ms: percentile(&vc_latencies_ms, 0.95),
            p99_latency_ms: percentile(&vc_latencies_ms, 0.99),
            throughput_ops_per_sec: throughput(n, vc_elapsed),
            upstream_calls_batched: 0,
            upstream_calls_unbatched: 0,
            round_trips_batched: 1,
            round_trips_unbatched: 1,
            invariants_verified: vec![
                "REC-001".to_owned(),
                "REC-002".to_owned(),
                "REC-004".to_owned(),
                "REC-008".to_owned(),
            ],
            passed: all_verified,
        });

        // Workload 2: Non-blocking `BATCHED_ASYNC` vs isolated `sync_read_receipts` (`REC-007`).
        let dir = TempDir::new()?;
        let db_path = dir.path().join(format!("audit_{n}.db"));
        let mut seq_cfg = AuditSequencerConfig::file(&db_path);
        seq_cfg.batch_window_ms = 25;
        seq_cfg.standard_queue_capacity = (n * 2).max(512);
        seq_cfg.sync_receipt_queue_capacity = (n * 2).max(128);
        let sequencer = NonBlockingAuditSequencer::open(seq_cfg)?;
        let plan_hex = hex_encode(&[0x22_u8; 32]);

        let mut async_latencies_ms = Vec::with_capacity(n);
        let mut sync_latencies_ms = Vec::with_capacity(n);
        let mut pending_valid = true;

        let async_started = Instant::now();
        let mut outcomes = Vec::with_capacity(n);
        for i in 0..n {
            let entry = AuditEntry {
                ts,
                actor_chain: vec!["agent:bench".to_owned()],
                action: "query.shop.orders".to_owned(),
                resource: "shop.orders".to_owned(),
                decision: "ALLOW".to_owned(),
                details_json: json!({ "idx": i }).to_string(),
            };
            let t0 = Instant::now();
            let outcome = sequencer.append_standard_async(
                &chain,
                &entry,
                format!("req-async-{n}-{i}"),
                &plan_hex,
                format!("urn:gap:receipt:async-{n}-{i}"),
                None,
            )?;
            let pending = PendingReceipt::new(
                &outcome.pending.receipt_id,
                &outcome.pending.request_id,
                &outcome.pending.plan_hash,
                &outcome.pending.pending_anchor_uri,
                None,
            )?;
            if pending.receipt_status != "PENDING" {
                pending_valid = false;
            }
            async_latencies_ms.push(t0.elapsed().as_secs_f64() * 1_000.0);
            outcomes.push(outcome);
        }
        let async_elapsed = async_started.elapsed();
        sequencer.flush()?;
        for outcome in outcomes {
            let _ = outcome.completion.wait()?;
        }

        let sync_count = n.min(25);
        for i in 0..sync_count {
            let entry = AuditEntry {
                ts,
                actor_chain: vec!["agent:bench".to_owned()],
                action: "query.shop.orders".to_owned(),
                resource: "shop.orders".to_owned(),
                decision: "ALLOW".to_owned(),
                details_json: json!({ "sync_idx": i }).to_string(),
            };
            let t0 = Instant::now();
            let rec = sequencer.append_sync_read_receipt_blocking(&chain, &entry)?;
            if rec.seq == 0 {
                pending_valid = false;
            }
            sync_latencies_ms.push(t0.elapsed().as_secs_f64() * 1_000.0);
        }

        let p95_async = percentile(&async_latencies_ms, 0.95);
        let p95_sync = percentile(&sync_latencies_ms, 0.95);
        let row_ok = pending_valid && p95_async <= p95_sync.max(1.0);
        async_ok &= row_ok;

        rows.push(M8SuiteRow {
            suite: "receipts".to_owned(),
            n,
            workload: "nonblocking_batched_async_vs_sync_read_receipts".to_owned(),
            seed: M8_SEED,
            ops_count: n,
            p50_latency_ms: percentile(&async_latencies_ms, 0.50),
            p95_latency_ms: p95_async,
            p99_latency_ms: percentile(&async_latencies_ms, 0.99),
            throughput_ops_per_sec: throughput(n, async_elapsed),
            upstream_calls_batched: 1,
            upstream_calls_unbatched: n,
            round_trips_batched: 1,
            round_trips_unbatched: 1,
            invariants_verified: vec!["REC-007".to_owned(), "INV-02".to_owned()],
            passed: row_ok,
        });
    }

    Ok((rows, vc_merkle_ok, async_ok))
}

#[derive(Clone)]
struct MockQdrantPoint {
    id: String,
    vector: Vec<f32>,
    payload: Map<String, Value>,
}

struct MockQdrantState {
    points: Vec<MockQdrantPoint>,
    http_calls: AtomicUsize,
    tenant_prefilter_seen: AtomicUsize,
}

fn has_tenant_filter(filter: &Value, expected_tenant: &str) -> bool {
    let Some(must) = filter.get("must").and_then(Value::as_array) else {
        return false;
    };
    must.iter().any(|cond| {
        cond.get("key").and_then(Value::as_str) == Some("tenant_id")
            && cond
                .get("match")
                .and_then(|m| m.get("value"))
                .and_then(Value::as_str)
                == Some(expected_tenant)
    })
}

fn cosine_f32(a: &[f32], b: &[f32]) -> f32 {
    let mut dot = 0.0_f32;
    let mut na = 0.0_f32;
    let mut nb = 0.0_f32;
    for (&x, &y) in a.iter().zip(b.iter()) {
        dot += x * y;
        na += x * x;
        nb += y * y;
    }
    let denom = na.sqrt() * nb.sqrt();
    if denom == 0.0 { 0.0 } else { dot / denom }
}

fn score_qdrant_search(st: &MockQdrantState, body: &Value) -> Vec<Value> {
    let limit = body
        .get("limit")
        .and_then(Value::as_u64)
        .and_then(|v| usize::try_from(v).ok())
        .unwrap_or(5);
    let q_vec: Vec<f32> = body
        .get("vector")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_f64)
                .map(|v| v as f32)
                .collect()
        })
        .unwrap_or_default();
    if let Some(filter) = body.get("filter")
        && has_tenant_filter(filter, "tenant_a")
    {
        st.tenant_prefilter_seen.fetch_add(1, Ordering::AcqRel);
    }
    let mut scored: Vec<(f32, &MockQdrantPoint)> = st
        .points
        .iter()
        .filter(|pt| pt.payload.get("tenant_id").and_then(Value::as_str) == Some("tenant_a"))
        .map(|pt| (cosine_f32(&q_vec, &pt.vector), pt))
        .collect();
    scored.sort_by(|a, b| b.0.total_cmp(&a.0));
    scored
        .into_iter()
        .take(limit)
        .map(|(score, pt)| {
            json!({
                "id": pt.id,
                "score": score,
                "payload": pt.payload
            })
        })
        .collect()
}

async fn qdrant_list_collections() -> Json<Value> {
    Json(json!({ "result": { "collections": [{ "name": "docs" }] }, "status": "ok" }))
}

async fn qdrant_get_collection(AxumPath(col): AxumPath<String>) -> (StatusCode, Json<Value>) {
    if col != "docs" {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "status": { "error": "collection not found" } })),
        );
    }
    (
        StatusCode::OK,
        Json(json!({
            "result": {
                "status": "green",
                "config": { "params": { "vectors": { "size": 16, "distance": "Cosine" } } }
            },
            "status": "ok"
        })),
    )
}

async fn qdrant_search(
    State(st): State<Arc<MockQdrantState>>,
    Json(body): Json<Value>,
) -> Json<Value> {
    st.http_calls.fetch_add(1, Ordering::AcqRel);
    let hits = score_qdrant_search(&st, &body);
    Json(json!({ "result": hits, "status": "ok" }))
}

async fn qdrant_search_batch(
    State(st): State<Arc<MockQdrantState>>,
    Json(body): Json<Value>,
) -> Json<Value> {
    st.http_calls.fetch_add(1, Ordering::AcqRel);
    let searches = body
        .get("searches")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let result: Vec<Value> = searches
        .iter()
        .map(|s| Value::Array(score_qdrant_search(&st, s)))
        .collect();
    Json(json!({ "result": result, "status": "ok" }))
}

async fn spawn_qdrant_mock(
    points: Vec<MockQdrantPoint>,
) -> Result<(String, Arc<MockQdrantState>, JoinHandle<()>), BenchError> {
    let st = Arc::new(MockQdrantState {
        points,
        http_calls: AtomicUsize::new(0),
        tenant_prefilter_seen: AtomicUsize::new(0),
    });
    let app = Router::new()
        .route("/collections", get(qdrant_list_collections))
        .route("/collections/{col}", get(qdrant_get_collection))
        .route("/collections/{col}/points/search", post(qdrant_search))
        .route(
            "/collections/{col}/points/search/batch",
            post(qdrant_search_batch),
        )
        .with_state(Arc::clone(&st));
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    Ok((format!("http://{addr}"), st, handle))
}

async fn run_m8_vector_suite(n_values: &[usize]) -> Result<(Vec<M8SuiteRow>, bool), BenchError> {
    let mut rng = SplitMix64::new(M8_SEED ^ 0x5645_4300);
    let mut points = Vec::with_capacity(40);
    for idx in 0..40_usize {
        let vec_f32: Vec<f32> = (0..16).map(|_| rng.next_unit_f32()).collect();
        let mut payload = Map::new();
        let tenant = if idx % 4 == 0 { "tenant_b" } else { "tenant_a" };
        payload.insert("tenant_id".to_owned(), Value::String(tenant.to_owned()));
        payload.insert("category".to_owned(), Value::String("kb".to_owned()));
        points.push(MockQdrantPoint {
            id: format!("pt-{idx}"),
            vector: vec_f32,
            payload,
        });
    }

    let (endpoint, mock_state, srv_handle) = spawn_qdrant_mock(points).await?;

    let mut schema = BTreeMap::new();
    schema.insert("category".to_owned(), MetadataFieldType::String);
    let space = SpaceConfig::new("docs", 16, DistanceMetric::Cosine).with_metadata_schema(schema);

    let cfg = VectorConfig::new("kb_vec", BackendKind::Qdrant, endpoint)
        .with_allow_insecure(true)
        .with_space(space)
        .with_max_batch_size(u32::try_from(VECTOR_MAX_BATCH_SIZE).unwrap_or(25));
    let backend = QdrantBackend::from_config(&cfg).map_err(|e| bench_err(format!("{e:?}")))?;
    let connector = VectorConnector::new(cfg, backend);

    let space_policy = r#"
@id("permit-bench-vector-space")
permit (
    principal in Group::"readers",
    action == Action::"Execute",
    resource
) when {
    principal.tenant == resource.tenant && resource.space == "docs"
};
"#;
    let policy = CompiledPolicySet::compile(
        DEFAULT_CEDAR_SCHEMA,
        &[DEFAULT_CEDAR_POLICIES, space_policy],
    )?;
    let tenant_a = TenantId::new("tenant_a").map_err(|e| bench_err(e.to_string()))?;
    let mut actor = Principal::new("vec-bench", PrincipalKind::Agent, tenant_a.clone());
    actor.attrs.insert(
        "groups".to_owned(),
        AttrValue::List(vec!["readers".to_owned()]),
    );
    actor.scopes.insert("read:all".to_owned());
    let resource = ResourceAttributes::embedding_space(
        "docs",
        tenant_a.clone(),
        "kb_vec",
        TrustTier::T1,
        SideEffectLevel::None,
    );
    let authz_ctx = AuthzContext::minimal(tenant_a);

    let mut rows = Vec::with_capacity(n_values.len());
    let mut all_ok = true;

    for &n in n_values {
        let mut foreach = Vec::with_capacity(n);
        let mut single_vecs = Vec::with_capacity(n);
        for idx in 0..n {
            let qv: Vec<Value> = (0..16).map(|_| json!(rng.next_unit_f32())).collect();
            let mut vars = Map::new();
            vars.insert("vector".to_owned(), Value::Array(qv.clone()));
            foreach.push(VariableSet {
                index: u32::try_from(idx).unwrap_or(0),
                values: Some(json_map_to_prost_struct(&vars)),
            });
            single_vecs.push(qv);
        }

        // Unbatched N sequential queries baseline.
        mock_state.http_calls.store(0, Ordering::Release);
        for qv in &single_vecs {
            let mut args = Map::new();
            args.insert(
                "input".to_owned(),
                json!({ "space": "docs", "vector": qv, "topK": 3 }),
            );
            let req = QueryRequest {
                operation: "searchVectors".to_owned(),
                arguments: Some(json_map_to_prost_struct(&args)),
                ..QueryRequest::default()
            };
            let mut scope = CallScope::for_test(TokioInstant::now() + Duration::from_secs(5));
            scope.tenant_id = "tenant_a".to_owned();
            let mut strm = connector
                .query(req, scope)
                .await
                .map_err(|e| bench_err(format!("{e:?}")))?;
            while let Some(item) = strm.next().await {
                let _ = item.map_err(|e| bench_err(format!("{e:?}")))?;
            }
        }
        let unbatched_calls = mock_state.http_calls.load(Ordering::Acquire);

        // Batched `QueryRequest.foreach` + Cedar `EmbeddingSpace` gate.
        mock_state.http_calls.store(0, Ordering::Release);
        mock_state.tenant_prefilter_seen.store(0, Ordering::Release);
        let mut base_args = Map::new();
        base_args.insert(
            "input".to_owned(),
            json!({ "space": "docs", "vector": single_vecs[0], "topK": 3 }),
        );
        let batched_req = QueryRequest {
            operation: "searchVectors".to_owned(),
            arguments: Some(json_map_to_prost_struct(&base_args)),
            foreach,
            ..QueryRequest::default()
        };

        let samples = 3_usize;
        let mut latencies_ms = Vec::with_capacity(samples);
        let mut complete_calls = 0_usize;
        let mut cedar_ok = true;
        let started = Instant::now();
        for _ in 0..samples {
            let decision =
                policy.evaluate_single(&actor, AuthzAction::Execute, &resource, &authz_ctx);
            if decision.decision != DecisionKind::Allow {
                cedar_ok = false;
            }
            let t0 = Instant::now();
            let mut scope = CallScope::for_test(TokioInstant::now() + Duration::from_secs(5));
            scope.tenant_id = "tenant_a".to_owned();
            let mut strm = connector
                .query(batched_req.clone(), scope)
                .await
                .map_err(|e| bench_err(format!("{e:?}")))?;
            while let Some(item) = strm.next().await {
                let resp = item.map_err(|e| bench_err(format!("{e:?}")))?;
                if let Some(query_response::Chunk::Complete(c)) = resp.chunk {
                    complete_calls = usize::try_from(c.upstream_calls).unwrap_or(usize::MAX);
                }
            }
            latencies_ms.push(t0.elapsed().as_secs_f64() * 1_000.0);
        }
        let elapsed = started.elapsed();
        let expected_calls = n.div_ceil(VECTOR_MAX_BATCH_SIZE);
        let prefilter_count = mock_state.tenant_prefilter_seen.load(Ordering::Acquire);
        let passed = cedar_ok
            && complete_calls <= expected_calls
            && unbatched_calls == n
            && prefilter_count >= n * samples;
        all_ok &= passed;

        rows.push(M8SuiteRow {
            suite: "vector".to_owned(),
            n,
            workload: "cedar_prefilter_and_foreach_batch_search".to_owned(),
            seed: M8_SEED,
            ops_count: n * samples,
            p50_latency_ms: percentile(&latencies_ms, 0.50),
            p95_latency_ms: percentile(&latencies_ms, 0.95),
            p99_latency_ms: percentile(&latencies_ms, 0.99),
            throughput_ops_per_sec: throughput(n * samples, elapsed),
            upstream_calls_batched: complete_calls,
            upstream_calls_unbatched: unbatched_calls,
            round_trips_batched: 1,
            round_trips_unbatched: n,
            invariants_verified: vec![
                "VEC-007".to_owned(),
                "VEC-008".to_owned(),
                "INV-09".to_owned(),
                "INV-18".to_owned(),
            ],
            passed,
        });
    }

    srv_handle.abort();
    Ok((rows, all_ok))
}

const PIPE_BENCH_SDL: &str = r#"
type shop_Customer @branch(id: "shop", uid: "018bcfe5-6c01-7010-8101-010101010101", protocol: GRPC, trust: T0) {
    id: ID!
    name: String!
}
type shop_Ticket @branch(id: "shop", uid: "018bcfe5-6c01-7010-8101-010101010101", protocol: GRPC, trust: T0) {
    id: ID!
    title: String!
    compensation_token: String
}
type shop_VectorHit @branch(id: "shop", uid: "018bcfe5-6c01-7010-8101-010101010101", protocol: GRPC, trust: T0) {
    id: ID!
    payload: JSON
}
type ext_FeedItem @branch(id: "ext", uid: "018bcfe5-6c03-7030-8303-030303030303", protocol: REST, trust: T2) {
    id: ID!
    payload: JSON
}
type Query {
    customer(id: Int!): shop_Customer @branch(id: "shop", uid: "018bcfe5-6c01-7010-8101-010101010101", protocol: GRPC, trust: T0)
    searchVectors(space: String!, topK: Int = 5): [shop_VectorHit!]! @branch(id: "shop", uid: "018bcfe5-6c01-7010-8101-010101010101", protocol: GRPC, trust: T0)
    untrustedFeed: [ext_FeedItem!]! @branch(id: "ext", uid: "018bcfe5-6c03-7030-8303-030303030303", protocol: REST, trust: T2)
}
type Mutation {
    createTicket(title: String!): shop_Ticket! @branch(id: "shop", uid: "018bcfe5-6c01-7010-8101-010101010101", protocol: GRPC, trust: T0) @sideEffect(level: REVERSIBLE) @compensate(with: "cancelTicket")
    cancelTicket(compensationToken: String): Boolean! @branch(id: "shop", uid: "018bcfe5-6c01-7010-8101-010101010101", protocol: GRPC, trust: T0) @sideEffect(level: NONE)
}
"#;

fn make_pipe_op(
    branch: &str,
    name: &str,
    kind: OpKind,
    side_effect: SideEffectLevel,
    sdl: &str,
    byte: u8,
) -> Result<Arc<OperationDescriptor>, BenchError> {
    let group: GroupId = format!("{byte:02x}")
        .repeat(16)
        .parse()
        .map_err(|e: gap_core::ids::IdValidationError| bench_err(e.to_string()))?;
    let id = format!("{branch}.{name}")
        .parse()
        .map_err(|e: gap_core::ids::IdValidationError| bench_err(e.to_string()))?;
    Ok(Arc::new(OperationDescriptor {
        id,
        group,
        kind,
        side_effect: SideEffect {
            level: side_effect,
            verified: true,
            requires_approval: matches!(
                side_effect,
                SideEffectLevel::Irreversible | SideEffectLevel::Unknown
            ),
        },
        idempotent: true,
        cost: CostHint {
            weight: 1,
            default_list_size: Some(10),
            per_key_weight: 1,
        },
        desc_hash: [byte; 32],
        sdl: Arc::from(sdl),
        examples: Vec::new(),
    }))
}

fn build_pipe_snapshot(
    policy_version: u64,
) -> Result<(Arc<Snapshot>, BranchUid, BranchUid), BenchError> {
    let valid_schema =
        with_gap_builtins(PIPE_BENCH_SDL).map_err(|e| bench_err(format!("{e:?}")))?;
    let s_uid = BranchUid::parse("018bcfe5-6c01-7010-8101-010101010101")
        .map_err(|e| bench_err(e.to_string()))?;
    let e_uid = BranchUid::parse("018bcfe5-6c03-7030-8303-030303030303")
        .map_err(|e| bench_err(e.to_string()))?;

    let shop = Arc::new(BranchDescriptor {
        uid: s_uid,
        id: "shop"
            .parse::<BranchId>()
            .map_err(|e| bench_err(e.to_string()))?,
        protocol: Protocol::Grpc,
        trust: TrustTier::T0,
        endpoint: Endpoint {
            uri: "https://shop.internal:8443".to_owned(),
            transport: "grpc".to_owned(),
        },
        spec_hash: [0x11; 32],
        pinned_desc_hash: [0x12; 32],
        capabilities: Capabilities {
            foreach_batch: true,
            idempotency: true,
            ..Capabilities::default()
        },
        limits: BranchLimits {
            max_batch_size: u32::try_from(PIPELINE_MAX_BATCH_SIZE).unwrap_or(25),
            ..BranchLimits::default()
        },
        synopsis: "Shop".to_owned(),
        operations: vec![
            make_pipe_op(
                "shop",
                "customer",
                OpKind::Query,
                SideEffectLevel::None,
                "customer(id: Int!): shop_Customer",
                0x02,
            )?,
            make_pipe_op(
                "shop",
                "searchVectors",
                OpKind::Query,
                SideEffectLevel::None,
                "searchVectors(space: String!, topK: Int): [shop_VectorHit!]!",
                0x04,
            )?,
            make_pipe_op(
                "shop",
                "createTicket",
                OpKind::Mutation,
                SideEffectLevel::Reversible,
                "createTicket(title: String!): shop_Ticket!",
                0x05,
            )?,
            make_pipe_op(
                "shop",
                "cancelTicket",
                OpKind::Mutation,
                SideEffectLevel::None,
                "cancelTicket(compensationToken: String): Boolean!",
                0x06,
            )?,
        ],
        status: BranchStatus::Active,
        node_categories: Vec::new(),
        edge_predicates: Vec::new(),
        subgraph_query: false,
    });

    let ext = Arc::new(BranchDescriptor {
        uid: e_uid,
        id: "ext"
            .parse::<BranchId>()
            .map_err(|e| bench_err(e.to_string()))?,
        protocol: Protocol::Rest,
        trust: TrustTier::T2,
        endpoint: Endpoint {
            uri: "https://ext.untrusted:8443".to_owned(),
            transport: "rest".to_owned(),
        },
        spec_hash: [0x31; 32],
        pinned_desc_hash: [0x32; 32],
        capabilities: Capabilities::default(),
        limits: BranchLimits::default(),
        synopsis: "Ext".to_owned(),
        operations: vec![make_pipe_op(
            "ext",
            "untrustedFeed",
            OpKind::Query,
            SideEffectLevel::None,
            "untrustedFeed: [ext_FeedItem!]!",
            0x21,
        )?],
        status: BranchStatus::Active,
        node_categories: Vec::new(),
        edge_predicates: Vec::new(),
        subgraph_query: false,
    });

    let mut owners = BTreeMap::new();
    owners.insert(FieldCoordinate::new("Query", "customer"), s_uid);
    owners.insert(FieldCoordinate::new("Query", "searchVectors"), s_uid);
    owners.insert(FieldCoordinate::new("Mutation", "createTicket"), s_uid);
    owners.insert(FieldCoordinate::new("Mutation", "cancelTicket"), s_uid);
    owners.insert(FieldCoordinate::new("Query", "untrustedFeed"), e_uid);

    let mut snap = Snapshot::empty_for_tenant(
        1,
        TenantId::new("acme").map_err(|e| bench_err(e.to_string()))?,
    );
    snap.branches.insert(s_uid, shop);
    snap.branches.insert(e_uid, ext);
    snap.schema = Arc::new(valid_schema.into_inner());
    snap.ownership = Arc::new(FieldOwnership::new(owners));
    snap.policy_version = policy_version;
    snap.branch_set_hash = [0xAA; 32];
    Ok((Arc::new(snap), s_uid, e_uid))
}

fn compile_pipe_doc(
    snap: &Snapshot,
    doc: &str,
) -> Result<(Arc<Plan>, DataflowPipelineNode), BenchError> {
    let plan = plan_query(snap, doc, None, &Map::new(), &PlanConfig::default())
        .map_err(|e| bench_err(format!("{e:?}")))?;
    let PlanNode::DataflowPipeline(ref pipe) = plan.root else {
        return Err(bench_err("expected DataflowPipeline plan node"));
    };
    let owned = (**pipe).clone();
    Ok((Arc::new(plan), owned))
}

struct PipeShopConnector {
    ids: Vec<usize>,
    customer_calls: Arc<AtomicUsize>,
}

impl Connector for PipeShopConnector {
    async fn describe(
        &self,
        _req: DescribeRequest,
        _scope: CallScope,
    ) -> NgcResult<DescribeResponse> {
        Ok(DescribeResponse::default())
    }

    async fn query(
        &self,
        req: QueryRequest,
        _scope: CallScope,
    ) -> NgcResult<BoxStream<QueryResponse>> {
        let ids = self.ids.clone();
        let cc = Arc::clone(&self.customer_calls);
        if req.operation.contains("searchVectors") {
            let mut m = Map::new();
            m.insert("id".to_owned(), Value::String("hit-0".to_owned()));
            m.insert("payload".to_owned(), json!({ "ids": ids }));
            return Ok(Box::pin(stream::iter(vec![
                Ok(QueryResponse {
                    chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                        foreach_index: 0,
                        rows: vec![json_map_to_prost_struct(&m)],
                        last_for_index: true,
                        error: None,
                    })),
                }),
                Ok(QueryResponse {
                    chunk: Some(query_response::Chunk::Complete(Complete {
                        upstream_calls: 1,
                        ..Complete::default()
                    })),
                }),
            ])) as BoxStream<QueryResponse>);
        }
        cc.fetch_add(1, Ordering::AcqRel);
        let mut chunks = Vec::with_capacity(req.foreach.len() + 1);
        for (idx, vs) in req.foreach.iter().enumerate() {
            let cid = vs
                .values
                .as_ref()
                .and_then(|s| s.fields.get("cid"))
                .and_then(|v| match &v.kind {
                    Some(prost_types::value::Kind::NumberValue(x)) => Some(*x as i64),
                    _ => None,
                })
                .unwrap_or(0);
            let mut m = Map::new();
            m.insert("id".to_owned(), json!(cid));
            m.insert("name".to_owned(), json!(format!("Cust-{cid}")));
            chunks.push(Ok(QueryResponse {
                chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                    foreach_index: u32::try_from(idx).unwrap_or(0),
                    rows: vec![json_map_to_prost_struct(&m)],
                    last_for_index: true,
                    error: None,
                })),
            }));
        }
        chunks.push(Ok(QueryResponse {
            chunk: Some(query_response::Chunk::Complete(Complete {
                upstream_calls: 1,
                ..Complete::default()
            })),
        }));
        Ok(Box::pin(stream::iter(chunks)) as BoxStream<QueryResponse>)
    }
}

struct PipeExtConnector;

impl Connector for PipeExtConnector {
    async fn describe(
        &self,
        _req: DescribeRequest,
        _scope: CallScope,
    ) -> NgcResult<DescribeResponse> {
        Ok(DescribeResponse::default())
    }

    async fn query(
        &self,
        _req: QueryRequest,
        _scope: CallScope,
    ) -> NgcResult<BoxStream<QueryResponse>> {
        let mut m = Map::new();
        m.insert("id".to_owned(), Value::String("ext-1".to_owned()));
        m.insert("payload".to_owned(), json!({ "summary": "Untrusted text" }));
        Ok(Box::pin(stream::iter(vec![
            Ok(QueryResponse {
                chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                    foreach_index: 0,
                    rows: vec![json_map_to_prost_struct(&m)],
                    last_for_index: true,
                    error: None,
                })),
            }),
            Ok(QueryResponse {
                chunk: Some(query_response::Chunk::Complete(Complete {
                    upstream_calls: 1,
                    ..Complete::default()
                })),
            }),
        ])) as BoxStream<QueryResponse>)
    }
}

async fn run_m8_pipeline_suite(n_values: &[usize]) -> Result<(Vec<M8SuiteRow>, bool), BenchError> {
    let t2_policy = r#"
@id("permit-t2-untrusted-reads")
permit (
    principal in Group::"operators",
    action == Action::"Execute",
    resource
) when {
    principal.tenant == resource.tenant
        && resource.sideEffect == "NONE"
        && resource.trust == "T2"
};
"#;
    let policy = Arc::new(CompiledPolicySet::compile(
        DEFAULT_CEDAR_SCHEMA,
        &[DEFAULT_CEDAR_POLICIES, t2_policy],
    )?);
    let (snap, s_uid, e_uid) = build_pipe_snapshot(policy.policy_version_u64())?;
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let signing_key = Ed25519SigningKey::from_seed([0x77; 32])?;

    let mut principal = Principal::new(
        "agent-pipe-bench",
        PrincipalKind::Agent,
        TenantId::new("acme").map_err(|e| bench_err(e.to_string()))?,
    );
    principal.attrs.insert(
        "groups".to_owned(),
        AttrValue::List(vec!["operators".to_owned()]),
    );
    principal.scopes.insert("read:customers".to_owned());
    principal.scopes.insert("read:all".to_owned());
    principal.scopes.insert("mutate:run".to_owned());

    let mut rows = Vec::with_capacity(n_values.len());
    let mut all_ok = true;

    for &n in n_values {
        let customer_calls = Arc::new(AtomicUsize::new(0));
        let ids: Vec<usize> = (1..=n).collect();
        let registry = Arc::new(
            ConnectorRegistry::builder()
                .register(
                    s_uid,
                    Arc::new(InProcess::from_connector(
                        PipeShopConnector {
                            ids,
                            customer_calls: Arc::clone(&customer_calls),
                        },
                        gap_ngc_sdk::core::ServerConfig::default().with_clock(clock.clone()),
                    )),
                    32,
                )
                .register(
                    e_uid,
                    Arc::new(InProcess::from_connector(
                        PipeExtConnector,
                        gap_ngc_sdk::core::ServerConfig::default().with_clock(clock.clone()),
                    )),
                    32,
                )
                .build(),
        );

        let mut deps = PipelineRuntimeDeps::new(registry);
        deps.clock = clock.clone();
        deps.policy = Some(Arc::clone(&policy));
        deps.session_risk = Some(Arc::new(SessionRiskTracker::with_clock(
            SessionRiskConfig::default(),
            clock.clone(),
        )));
        deps.audit = Some(Arc::new(InMemoryAuditLog::new()));
        deps.idempotency = Some(Arc::new(InMemoryIdempotencyStore::with_clock(
            clock.clone(),
        )));
        deps.approval_gate = Some(Arc::new(ApprovalGate::new(
            Arc::new(InMemoryTaskStore::new()),
            clock.clone(),
            signing_key.clone(),
        )));
        deps.receipt_signing_key = Some(signing_key.clone());
        let executor = PipelineExecutor::new(deps);

        let foreach_doc = r#"
            query {
              gap {
                pipeline(input: {
                  steps: [
                    { id: "s1", gapql: "{ searchVectors(space: \"public\") { id payload } }" },
                    {
                      id: "s2", dependsOn: ["s1"],
                      gapql: "query ($cid: Int!) { customer(id: $cid) { id name } }",
                      bindings: [{ fromStep: "s1", path: "/searchVectors/0/payload/ids", toVar: "cid", mode: FOREACH_ITEM, onMissing: SKIP }]
                    }
                  ]
                }) { state steps { id status data } }
              }
            }
        "#;
        let (plan, pipe) = compile_pipe_doc(&snap, foreach_doc)?;

        let samples = 3_usize;
        let mut latencies_ms = Vec::with_capacity(samples);
        let mut batched_calls = 0_usize;
        let mut completed_ok = true;
        let started = Instant::now();
        for _ in 0..samples {
            customer_calls.store(0, Ordering::Release);
            let ctx = PipelineExecContext::new(
                Arc::clone(&snap),
                Arc::clone(&plan),
                pipe.clone(),
                principal.clone(),
                TokioInstant::now() + Duration::from_secs(5),
            );
            let t0 = Instant::now();
            let res = executor.execute(&ctx).await;
            latencies_ms.push(t0.elapsed().as_secs_f64() * 1_000.0);
            batched_calls = customer_calls.load(Ordering::Acquire);
            if res.state != TaskStatus::Completed {
                completed_ok = false;
            }
        }
        let elapsed = started.elapsed();

        // Also verify Rule-of-Two `taintedDataflow` escalation (`FLOW-008`).
        let mut_doc = r#"
            mutation {
              gap {
                runPipeline(input: {
                  contextId: "ctx-pipe-bench"
                  idempotencyKey: "idem-pipe-bench"
                  steps: [
                    { id: "s1", gapql: "{ untrustedFeed { id payload } }" },
                    {
                      id: "s2", dependsOn: ["s1"],
                      gapql: "mutation ($t: String!) { createTicket(title: $t) { id title } }",
                      bindings: [{ fromStep: "s1", path: "/untrustedFeed/0/payload/summary", toVar: "t", mode: VALUE }]
                    }
                  ]
                }) { taskId state }
              }
            }
        "#;
        let (mplan, mpipe) = compile_pipe_doc(&snap, mut_doc)?;
        let mctx = PipelineExecContext::new(
            Arc::clone(&snap),
            mplan,
            mpipe,
            principal.clone(),
            TokioInstant::now() + Duration::from_secs(5),
        );
        let taint_res = executor.execute(&mctx).await;
        let taint_ok = taint_res.state == TaskStatus::InputRequired;

        let expected_calls = n.div_ceil(PIPELINE_MAX_BATCH_SIZE);
        let passed = completed_ok && taint_ok && batched_calls <= expected_calls;
        all_ok &= passed;

        rows.push(M8SuiteRow {
            suite: "pipeline".to_owned(),
            n,
            workload: "foreach_item_batched_and_rule_of_two".to_owned(),
            seed: M8_SEED,
            ops_count: n * samples,
            p50_latency_ms: percentile(&latencies_ms, 0.50),
            p95_latency_ms: percentile(&latencies_ms, 0.95),
            p99_latency_ms: percentile(&latencies_ms, 0.99),
            throughput_ops_per_sec: throughput(n * samples, elapsed),
            upstream_calls_batched: batched_calls,
            upstream_calls_unbatched: n,
            round_trips_batched: 1,
            round_trips_unbatched: n,
            invariants_verified: vec![
                "FLOW-006".to_owned(),
                "FLOW-008".to_owned(),
                "INV-18".to_owned(),
            ],
            passed,
        });
    }

    Ok((rows, all_ok))
}

struct BenchPeerBackend {
    batch_calls: AtomicUsize,
    single_calls: AtomicUsize,
    coalesced_calls: AtomicUsize,
    sketch_hashes: Vec<u64>,
}

impl NgcPeerBackend for BenchPeerBackend {
    fn current_snapshot_generation(&self) -> Option<u64> {
        Some(1)
    }

    fn describe<'a>(
        &'a self,
        _ctx: &'a InboundPeerContext,
        _req: DescribeRequest,
    ) -> BoxFuture<'a, NgcResult<DescribeResponse>> {
        Box::pin(async {
            let mut anns = HashMap::new();
            anns.insert("gap.peer.subgraph_query".to_owned(), "true".to_owned());
            Ok(DescribeResponse {
                not_modified: false,
                description: Some(ConnectorDescription {
                    connector_id: "peer-eu".to_owned(),
                    connector_version: "1.0.0".to_owned(),
                    ngc_version: NGC_WIRE_VERSION.to_owned(),
                    protocol: ProtoProtocol::Custom as i32,
                    spec_hash: "aa".repeat(32),
                    capabilities: Some(ProtoCapabilities {
                        foreach_batch: true,
                        sketch: true,
                        ..ProtoCapabilities::default()
                    }),
                    limits: Some(ProtoLimits {
                        max_batch_size: u32::try_from(PEER_MAX_BATCH_SIZE).unwrap_or(25),
                        max_in_flight: 32,
                        max_page_size: 100,
                        default_timeout_ms: 10_000,
                        max_response_bytes: 4_194_304,
                    }),
                    schema_sdl: "type Query { orders_list: String }".to_owned(),
                    operations: vec![ProtoOperationDescriptor {
                        name: "orders.list".to_owned(),
                        kind: ProtoOpKind::Query as i32,
                        description: "List EU orders".to_owned(),
                        input_schema: None,
                        output_schema: None,
                        side_effect_hint: SideEffectHint::SeNone as i32,
                        idempotent_hint: true,
                        supports_dry_run: false,
                        compensation_operation: String::new(),
                        examples: Vec::new(),
                        cost_weight: 1,
                        pagination: 0,
                        key_fields: vec!["id".to_owned()],
                        annotations: anns,
                    }],
                    meta: None,
                    auth: None,
                }),
            })
        })
    }

    fn execute_query_single<'a>(
        &'a self,
        _ctx: &'a InboundPeerContext,
        _req: QueryRequest,
    ) -> BoxFuture<'a, NgcResult<BoxStream<QueryResponse>>> {
        self.single_calls.fetch_add(1, Ordering::AcqRel);
        Box::pin(async {
            let mut m = Map::new();
            m.insert("id".to_owned(), json!("ord-single"));
            Ok(Box::pin(stream::iter(vec![
                Ok(QueryResponse {
                    chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                        foreach_index: 0,
                        rows: vec![json_map_to_prost_struct(&m)],
                        last_for_index: true,
                        error: None,
                    })),
                }),
                Ok(QueryResponse {
                    chunk: Some(query_response::Chunk::Complete(Complete {
                        upstream_calls: 1,
                        ..Complete::default()
                    })),
                }),
            ])) as BoxStream<QueryResponse>)
        })
    }

    fn execute_query_batch<'a>(
        &'a self,
        _ctx: &'a InboundPeerContext,
        _operation: &'a str,
        _base_req: &'a QueryRequest,
        inputs: Vec<Map<String, Value>>,
    ) -> BoxFuture<'a, NgcResult<PeerBatchQueryResult>> {
        self.batch_calls.fetch_add(1, Ordering::AcqRel);
        let per_input_rows = inputs
            .into_iter()
            .enumerate()
            .map(|(i, _)| {
                let mut m = Map::new();
                m.insert("id".to_owned(), json!(format!("ord-{i}")));
                Ok(vec![json_map_to_prost_struct(&m)])
            })
            .collect();
        Box::pin(async move {
            Ok(PeerBatchQueryResult {
                per_input_rows,
                upstream_calls: 1,
                truncated: false,
            })
        })
    }

    fn execute_subgraph_query<'a>(
        &'a self,
        _ctx: &'a InboundPeerContext,
        _req: QueryRequest,
    ) -> BoxFuture<'a, NgcResult<BoxStream<QueryResponse>>> {
        self.coalesced_calls.fetch_add(1, Ordering::AcqRel);
        Box::pin(async {
            let mut m = Map::new();
            m.insert("coalesced".to_owned(), json!(true));
            Ok(Box::pin(stream::iter(vec![
                Ok(QueryResponse {
                    chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                        foreach_index: 0,
                        rows: vec![json_map_to_prost_struct(&m)],
                        last_for_index: true,
                        error: None,
                    })),
                }),
                Ok(QueryResponse {
                    chunk: Some(query_response::Chunk::Complete(Complete {
                        upstream_calls: 1,
                        ..Complete::default()
                    })),
                }),
            ])) as BoxStream<QueryResponse>)
        })
    }

    fn sketch<'a>(
        &'a self,
        _ctx: &'a InboundPeerContext,
        req: SketchRequest,
    ) -> BoxFuture<'a, NgcResult<SketchResponse>> {
        let take_n = usize::try_from(req.sample_size.max(1)).unwrap_or(16);
        let hashes: Vec<u64> = self.sketch_hashes.iter().copied().take(take_n).collect();
        let est = u64::try_from(self.sketch_hashes.len()).unwrap_or(0);
        let sample_count = u32::try_from(hashes.len()).unwrap_or(0);
        Box::pin(async move {
            Ok(SketchResponse {
                distinct_estimate: est,
                null_ratio: 0.0,
                uniqueness_ratio: 1.0,
                bottom_k_hashes: hashes,
                sample_count,
                value_kind: "string".to_owned(),
                exact: true,
            })
        })
    }
}

async fn run_m8_federation_suite(
    n_values: &[usize],
) -> Result<(Vec<M8SuiteRow>, bool), BenchError> {
    let mut rng = SplitMix64::new(M8_SEED ^ 0x4645_4400);
    let mut sketch_hashes: Vec<u64> = (0..64).map(|_| rng.next_u64()).collect();
    sketch_hashes.sort_unstable();
    sketch_hashes.dedup();

    let backend = Arc::new(BenchPeerBackend {
        batch_calls: AtomicUsize::new(0),
        single_calls: AtomicUsize::new(0),
        coalesced_calls: AtomicUsize::new(0),
        sketch_hashes,
    });
    let peer_srv_cfg = NgcPeerConfig {
        inbound_enabled: true,
        node_id: "peer-eu".to_owned(),
        max_hops: 4,
        require_client_cert: false,
        allow_insecure_no_auth: true,
        max_batch_size: PEER_MAX_BATCH_SIZE,
        subgraph_query_enabled: true,
        ..NgcPeerConfig::default()
    };

    let service = NgcPeerService::with_components(
        peer_srv_cfg,
        Arc::clone(&backend),
        Arc::new(FailClosedPeerVerifier),
        Arc::new(AllowAllAuthorizer),
        Arc::new(NoopPeerReceiptHook),
    );
    let core = service.into_server_core(ServerConfig::default());
    let app = NgcPeerService::http_router(core);
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let srv_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let mut client_cfg = PeerConnectorConfig::new("peer-eu", "agg-node", format!("http://{addr}"));
    client_cfg.allow_insecure = true;
    client_cfg.max_batch_size = u32::try_from(PEER_MAX_BATCH_SIZE).unwrap_or(25);
    client_cfg.max_hops = 4;
    let transport =
        HttpPeerTransport::from_config(&client_cfg).map_err(|e| bench_err(format!("{e:?}")))?;
    let connector =
        PeerConnector::new(client_cfg, transport).map_err(|e| bench_err(format!("{e:?}")))?;

    // Verify INV-20 cycle & hop limit rejection (`FED-009`), Sketch (`FED-006`), and subgraph_query (`FED-012`).
    let mut loop_scope = CallScope::for_test(TokioInstant::now() + Duration::from_secs(5));
    loop_scope.tenant_id = "acme".to_owned();
    let loop_req = QueryRequest {
        ctx: Some(CallContext {
            tenant_id: "acme".to_owned(),
            trace_path: vec!["agg-node".to_owned()],
            hop_count: 1,
            remaining_cost_units: 100,
            ..CallContext::default()
        }),
        operation: "orders.list".to_owned(),
        ..QueryRequest::default()
    };
    let loop_rejected = matches!(
        connector.query(loop_req, loop_scope).await,
        Err(ref e) if e.code == NgcErrorCode::FailedPrecondition
    );

    let mut hop_scope = CallScope::for_test(TokioInstant::now() + Duration::from_secs(5));
    hop_scope.tenant_id = "acme".to_owned();
    let hop_req = QueryRequest {
        ctx: Some(CallContext {
            tenant_id: "acme".to_owned(),
            trace_path: vec!["edge".to_owned()],
            hop_count: 4,
            remaining_cost_units: 100,
            ..CallContext::default()
        }),
        operation: "orders.list".to_owned(),
        ..QueryRequest::default()
    };
    let hop_rejected = matches!(
        connector.query(hop_req, hop_scope).await,
        Err(ref e) if e.code == NgcErrorCode::FailedPrecondition
    );

    let base_peer_ctx = CallContext {
        tenant_id: "acme".to_owned(),
        remaining_cost_units: 1_000,
        ..CallContext::default()
    };

    let mut sketch_scope = CallScope::for_test(TokioInstant::now() + Duration::from_secs(5));
    sketch_scope.tenant_id = "acme".to_owned();
    let sketch_resp = connector
        .sketch(
            SketchRequest {
                ctx: Some(base_peer_ctx.clone()),
                operation: "orders.list".to_owned(),
                field_path: "customerId".to_owned(),
                sample_size: 16,
                salt: vec![0xA5_u8; 32],
                bottom_k: 32,
                ..SketchRequest::default()
            },
            sketch_scope,
        )
        .await
        .map_err(|e| bench_err(format!("{e:?}")))?;
    let sketch_ok = !sketch_resp.bottom_k_hashes.is_empty();

    let mut sub_scope = CallScope::for_test(TokioInstant::now() + Duration::from_secs(5));
    sub_scope.tenant_id = "acme".to_owned();
    let mut sub_args = Map::new();
    sub_args.insert(
        "subqueries".to_owned(),
        json!([{ "operation": "orders.list" }]),
    );
    let mut sub_strm = connector
        .query(
            QueryRequest {
                ctx: Some(base_peer_ctx.clone()),
                operation: "gap.peer.subgraph_query".to_owned(),
                arguments: Some(json_map_to_prost_struct(&sub_args)),
                ..QueryRequest::default()
            },
            sub_scope,
        )
        .await
        .map_err(|e| bench_err(format!("{e:?}")))?;
    while let Some(item) = sub_strm.next().await {
        let _ = item.map_err(|e| bench_err(format!("{e:?}")))?;
    }
    let coalesced_ok = backend.coalesced_calls.load(Ordering::Acquire) == 1;

    let mut rows = Vec::with_capacity(n_values.len());
    let mut all_ok = loop_rejected && hop_rejected && sketch_ok && coalesced_ok;

    for &n in n_values {
        let mut foreach = Vec::with_capacity(n);
        for i in 0..n {
            let mut vars = Map::new();
            vars.insert("id".to_owned(), json!(format!("ord-{i}")));
            foreach.push(VariableSet {
                index: u32::try_from(i).unwrap_or(0),
                values: Some(json_map_to_prost_struct(&vars)),
            });
        }

        // Unbatched N sequential queries.
        backend.single_calls.store(0, Ordering::Release);
        for i in 0..n {
            let mut scope = CallScope::for_test(TokioInstant::now() + Duration::from_secs(5));
            scope.tenant_id = "acme".to_owned();
            let mut args = Map::new();
            args.insert("id".to_owned(), Value::String(format!("ord-{i}")));
            let mut strm = connector
                .query(
                    QueryRequest {
                        ctx: Some(base_peer_ctx.clone()),
                        operation: "orders.list".to_owned(),
                        arguments: Some(json_map_to_prost_struct(&args)),
                        ..QueryRequest::default()
                    },
                    scope,
                )
                .await
                .map_err(|e| bench_err(format!("{e:?}")))?;
            while let Some(item) = strm.next().await {
                let _ = item.map_err(|e| bench_err(format!("{e:?}")))?;
            }
        }
        let unbatched_calls = backend.single_calls.load(Ordering::Acquire);

        // Batched `QueryRequest.foreach` over HTTP loopback.
        let samples = 3_usize;
        let mut latencies_ms = Vec::with_capacity(samples);
        let mut batched_calls = 0_usize;
        let req = QueryRequest {
            ctx: Some(base_peer_ctx.clone()),
            operation: "orders.list".to_owned(),
            foreach,
            ..QueryRequest::default()
        };
        let started = Instant::now();
        for _ in 0..samples {
            backend.batch_calls.store(0, Ordering::Release);
            let mut scope = CallScope::for_test(TokioInstant::now() + Duration::from_secs(5));
            scope.tenant_id = "acme".to_owned();
            let t0 = Instant::now();
            let mut strm = connector
                .query(req.clone(), scope)
                .await
                .map_err(|e| bench_err(format!("{e:?}")))?;
            while let Some(item) = strm.next().await {
                let resp = item.map_err(|e| bench_err(format!("{e:?}")))?;
                if let Some(query_response::Chunk::Complete(c)) = resp.chunk {
                    batched_calls = usize::try_from(c.upstream_calls).unwrap_or(usize::MAX);
                }
            }
            latencies_ms.push(t0.elapsed().as_secs_f64() * 1_000.0);
        }
        let elapsed = started.elapsed();

        let expected_calls = n.div_ceil(PEER_MAX_BATCH_SIZE);
        let backend_batched = backend.batch_calls.load(Ordering::Acquire);
        let passed = loop_rejected
            && hop_rejected
            && sketch_ok
            && coalesced_ok
            && unbatched_calls == n
            && batched_calls <= expected_calls
            && backend_batched <= expected_calls;
        all_ok &= passed;

        rows.push(M8SuiteRow {
            suite: "federation".to_owned(),
            n,
            workload: "peer_foreach_batch_inv20_sketch_and_coalesce".to_owned(),
            seed: M8_SEED,
            ops_count: n * samples,
            p50_latency_ms: percentile(&latencies_ms, 0.50),
            p95_latency_ms: percentile(&latencies_ms, 0.95),
            p99_latency_ms: percentile(&latencies_ms, 0.99),
            throughput_ops_per_sec: throughput(n * samples, elapsed),
            upstream_calls_batched: batched_calls,
            upstream_calls_unbatched: unbatched_calls,
            round_trips_batched: 1,
            round_trips_unbatched: n,
            invariants_verified: vec![
                "FED-006".to_owned(),
                "FED-007".to_owned(),
                "FED-009".to_owned(),
                "FED-012".to_owned(),
                "INV-18".to_owned(),
                "INV-20".to_owned(),
            ],
            passed,
        });
    }

    srv_handle.abort();
    Ok((rows, all_ok))
}
