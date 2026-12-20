//! Tests for inbound `NgcPeerService` core, `GrpcClient::*_with_metadata`, and strict struct
//! decoding (`FED-002`, `FED-005`, `FED-007`..`FED-012`, `INV-08`, `INV-09`, `INV-20`, `SEC-011`,
//! `SEC-023`).
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Body;
use futures_util::future::BoxFuture;
use futures_util::{StreamExt, stream};
use gap_core::error::{NgcErrorCode, NgcErrorInfo};
use gap_ngc_sdk::connector::{BoxStream, CallScope, NgcResult};
use gap_ngc_sdk::core::ServerConfig;
use gap_ngc_sdk::error::{MAX_PROTO_STRUCT_DEPTH, prost_struct_to_json_map_strict};
use gap_ngc_sdk::peer::{
    ANN_PEER_SUBGRAPH_QUERY, AllowAllAuthorizer, AuthenticatedPeer, GapPeerReceipt,
    HDR_EMBEDDING_SPACE, HDR_PINNED_DESC_HASH, HDR_REQUEST_PEER_RECEIPT, HDR_TAINTED_DATAFLOW,
    InboundPeerContext, NgcPeerBackend, NgcPeerConfig, NgcPeerService, NoopPeerReceiptHook,
    PeerAction, PeerAuthzDecision, PeerBatchQueryResult, PeerPolicyAuthorizer, PeerReceiptHook,
    PeerTlsEvidence, StaticPeerVerifier, with_peer_tls_evidence,
};
use gap_ngc_sdk::testing::in_memory_grpc;
use gap_proto::ngc::v1::{
    ApprovalProof, CallContext, CancelTaskRequest, Complete, ConnectorDescription, DescribeRequest,
    DescribeResponse, Event, ExplainResponse, GetTaskRequest, HealthRequest, HealthResponse,
    MutateRequest, MutateResponse, MutationOutcome, OperationDescriptor, Principal, PrincipalKind,
    QueryRequest, QueryResponse, RowSetChunk, ServingStatus, SketchRequest, SketchResponse,
    StartTaskRequest, SubscribeRequest, TaskState, TaskStatus, VariableSet, WatchTaskRequest,
    query_response,
};
use http::{Method, Request, StatusCode};
use http_body_util::BodyExt as _;
use prost_types::{Struct, Value, value::Kind};
use serde_json::json;
use tokio::time::Instant;
use tower::ServiceExt as _;

#[derive(Default)]
struct RecordingBackend {
    batch_calls: AtomicU32,
    subgraph_calls: AtomicU32,
    recorded_contexts: Mutex<Vec<InboundPeerContext>>,
    active_gen: u64,
    op_hashes: BTreeMap<String, String>,
}

impl RecordingBackend {
    fn new(active_gen: u64) -> Self {
        Self {
            batch_calls: AtomicU32::new(0),
            subgraph_calls: AtomicU32::new(0),
            recorded_contexts: Mutex::new(Vec::new()),
            active_gen,
            op_hashes: BTreeMap::from([("users_list".to_owned(), "a".repeat(64))]),
        }
    }
}

impl NgcPeerBackend for RecordingBackend {
    fn current_snapshot_generation(&self) -> Option<u64> {
        Some(self.active_gen)
    }

    fn operation_desc_hash(&self, operation: &str) -> Option<String> {
        self.op_hashes.get(operation).cloned()
    }

    fn describe<'a>(
        &'a self,
        ctx: &'a InboundPeerContext,
        _req: DescribeRequest,
    ) -> BoxFuture<'a, NgcResult<DescribeResponse>> {
        self.recorded_contexts
            .lock()
            .expect("lock")
            .push(ctx.clone());
        Box::pin(async {
            Ok(DescribeResponse {
                not_modified: false,
                description: Some(ConnectorDescription {
                    connector_id: "peer-orders".to_owned(),
                    connector_version: "1.0.0".to_owned(),
                    ngc_version: gap_proto::NGC_WIRE_VERSION.to_owned(),
                    spec_hash: "b".repeat(64),
                    schema_sdl: "type Query { users_list: [String!]! }".to_owned(),
                    operations: vec![OperationDescriptor {
                        name: "users_list".to_owned(),
                        ..Default::default()
                    }],
                    ..Default::default()
                }),
            })
        })
    }

    fn execute_query_single<'a>(
        &'a self,
        ctx: &'a InboundPeerContext,
        req: QueryRequest,
    ) -> BoxFuture<'a, NgcResult<BoxStream<QueryResponse>>> {
        self.recorded_contexts
            .lock()
            .expect("lock")
            .push(ctx.clone());
        Box::pin(async move {
            let mut row = Struct::default();
            row.fields.insert(
                "op".to_owned(),
                Value {
                    kind: Some(Kind::StringValue(req.operation)),
                },
            );
            row.fields.insert(
                "hop".to_owned(),
                Value {
                    kind: Some(Kind::NumberValue(f64::from(ctx.forwarded_ctx.hop_count))),
                },
            );
            let items = vec![
                Ok(QueryResponse {
                    chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                        foreach_index: 0,
                        rows: vec![row],
                        last_for_index: true,
                        error: None,
                    })),
                }),
                Ok(QueryResponse {
                    chunk: Some(query_response::Chunk::Complete(Complete {
                        next_cursor: String::new(),
                        truncated: false,
                        rows_total: 1,
                        upstream_calls: 1,
                        latency_us: 10,
                    })),
                }),
            ];
            Ok(Box::pin(stream::iter(items)) as BoxStream<QueryResponse>)
        })
    }

    fn execute_query_batch<'a>(
        &'a self,
        ctx: &'a InboundPeerContext,
        _operation: &'a str,
        _base_req: &'a QueryRequest,
        inputs: Vec<serde_json::Map<String, serde_json::Value>>,
    ) -> BoxFuture<'a, NgcResult<PeerBatchQueryResult>> {
        self.recorded_contexts
            .lock()
            .expect("lock")
            .push(ctx.clone());
        self.batch_calls.fetch_add(1, Ordering::AcqRel);
        Box::pin(async move {
            let mut out = Vec::with_capacity(inputs.len());
            for row_in in inputs {
                if row_in.get("fail").and_then(|v| v.as_bool()) == Some(true) {
                    out.push(Err(NgcErrorInfo::new(
                        NgcErrorCode::NotFound,
                        "key missing",
                    )));
                    continue;
                }
                let mut st = Struct::default();
                if let Some(id) = row_in.get("id").and_then(|v| v.as_str()) {
                    st.fields.insert(
                        "id".to_owned(),
                        Value {
                            kind: Some(Kind::StringValue(id.to_owned())),
                        },
                    );
                }
                out.push(Ok(vec![st]));
            }
            Ok(PeerBatchQueryResult {
                per_input_rows: out,
                upstream_calls: 1,
                truncated: false,
            })
        })
    }

    fn execute_subgraph_query<'a>(
        &'a self,
        ctx: &'a InboundPeerContext,
        req: QueryRequest,
    ) -> BoxFuture<'a, NgcResult<BoxStream<QueryResponse>>> {
        self.subgraph_calls.fetch_add(1, Ordering::AcqRel);
        self.execute_query_single(ctx, req)
    }

    fn mutate<'a>(
        &'a self,
        ctx: &'a InboundPeerContext,
        _req: MutateRequest,
    ) -> BoxFuture<'a, NgcResult<MutateResponse>> {
        self.recorded_contexts
            .lock()
            .expect("lock")
            .push(ctx.clone());
        Box::pin(async {
            Ok(MutateResponse {
                result: None,
                outcome: MutationOutcome::OutcomeApplied as i32,
                was_replayed: false,
                compensation_token: "comp-1".to_owned(),
                error: None,
                dry_run_report: None,
            })
        })
    }

    fn subscribe<'a>(
        &'a self,
        ctx: &'a InboundPeerContext,
        _req: SubscribeRequest,
    ) -> BoxFuture<'a, NgcResult<BoxStream<Event>>> {
        self.recorded_contexts
            .lock()
            .expect("lock")
            .push(ctx.clone());
        Box::pin(async {
            Ok(Box::pin(stream::iter(vec![Ok(Event {
                id: "ev-1".to_owned(),
                ..Default::default()
            })])) as BoxStream<Event>)
        })
    }

    fn start_task<'a>(
        &'a self,
        ctx: &'a InboundPeerContext,
        _req: StartTaskRequest,
    ) -> BoxFuture<'a, NgcResult<TaskStatus>> {
        self.recorded_contexts
            .lock()
            .expect("lock")
            .push(ctx.clone());
        Box::pin(async {
            Ok(TaskStatus {
                task_id: "task-1".to_owned(),
                state: TaskState::Working as i32,
                ..Default::default()
            })
        })
    }

    fn get_task<'a>(
        &'a self,
        ctx: &'a InboundPeerContext,
        req: GetTaskRequest,
    ) -> BoxFuture<'a, NgcResult<TaskStatus>> {
        self.recorded_contexts
            .lock()
            .expect("lock")
            .push(ctx.clone());
        Box::pin(async move {
            Ok(TaskStatus {
                task_id: req.task_id,
                state: TaskState::Completed as i32,
                ..Default::default()
            })
        })
    }

    fn cancel_task<'a>(
        &'a self,
        ctx: &'a InboundPeerContext,
        req: CancelTaskRequest,
    ) -> BoxFuture<'a, NgcResult<TaskStatus>> {
        self.recorded_contexts
            .lock()
            .expect("lock")
            .push(ctx.clone());
        Box::pin(async move {
            Ok(TaskStatus {
                task_id: req.task_id,
                state: TaskState::Canceled as i32,
                ..Default::default()
            })
        })
    }

    fn watch_task<'a>(
        &'a self,
        ctx: &'a InboundPeerContext,
        req: WatchTaskRequest,
    ) -> BoxFuture<'a, NgcResult<BoxStream<TaskStatus>>> {
        self.recorded_contexts
            .lock()
            .expect("lock")
            .push(ctx.clone());
        Box::pin(async move {
            Ok(Box::pin(stream::iter(vec![Ok(TaskStatus {
                task_id: req.task_id,
                state: TaskState::Completed as i32,
                ..Default::default()
            })])) as BoxStream<TaskStatus>)
        })
    }

    fn sketch<'a>(
        &'a self,
        ctx: &'a InboundPeerContext,
        _req: SketchRequest,
    ) -> BoxFuture<'a, NgcResult<SketchResponse>> {
        self.recorded_contexts
            .lock()
            .expect("lock")
            .push(ctx.clone());
        Box::pin(async {
            Ok(SketchResponse {
                distinct_estimate: 2,
                null_ratio: 0.0,
                uniqueness_ratio: 1.0,
                bottom_k_hashes: vec![11, 22],
                sample_count: 2,
                value_kind: "string".to_owned(),
                exact: true,
            })
        })
    }

    fn health<'a>(&'a self, _req: HealthRequest) -> BoxFuture<'a, NgcResult<HealthResponse>> {
        Box::pin(async {
            Ok(HealthResponse {
                status: ServingStatus::Serving as i32,
                version: gap_proto::NGC_WIRE_VERSION.to_owned(),
                details: None,
            })
        })
    }

    fn explain<'a>(
        &'a self,
        ctx: &'a InboundPeerContext,
        _req: QueryRequest,
    ) -> BoxFuture<'a, NgcResult<ExplainResponse>> {
        self.recorded_contexts
            .lock()
            .expect("lock")
            .push(ctx.clone());
        Box::pin(async {
            Ok(ExplainResponse {
                native_query: "SELECT * FROM users".to_owned(),
                details: None,
            })
        })
    }

    fn build_receipt(
        &self,
        _ctx: &InboundPeerContext,
        _operation: &str,
        _result_hash: &str,
    ) -> Option<GapPeerReceipt> {
        Some(GapPeerReceipt {
            peer_node_id: "peer-b".to_owned(),
            peer_spec_hash: "a".repeat(64),
            peer_policy_version_hex: "01".repeat(32),
            peer_audit_record_hash: "c".repeat(64),
            peer_result_hash: "d".repeat(64),
            signature: Some("sig-ed25519".to_owned()),
        })
    }
}

fn permissive_peer_config(inbound_enabled: bool) -> NgcPeerConfig {
    NgcPeerConfig {
        inbound_enabled,
        node_id: "peer-b".to_owned(),
        max_hops: 4,
        require_client_cert: false,
        allow_insecure_no_auth: true,
        max_batch_size: 2,
        max_in_flight: 4,
        ..NgcPeerConfig::default()
    }
}

fn make_ctx(tenant: &str, hop_count: u32, trace_path: Vec<&str>) -> CallContext {
    CallContext {
        tenant_id: tenant.to_owned(),
        request_id: "req-1".to_owned(),
        traceparent: "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01".to_owned(),
        deadline_unix_ms: 0,
        remaining_cost_units: 100,
        principal: Some(Principal {
            id: "svc-agg".to_owned(),
            kind: PrincipalKind::Service as i32,
            delegation_chain: vec!["user-1".to_owned()],
            scopes: vec!["ngc:read".to_owned()],
            attributes: std::collections::HashMap::new(),
        }),
        hop_count,
        trace_path: trace_path.into_iter().map(str::to_owned).collect(),
        idempotency_key: "idem-1".to_owned(),
        snapshot_generation: 0,
    }
}

#[derive(Default)]
struct RecordingReceiptHook {
    receipts: Mutex<Vec<GapPeerReceipt>>,
}

impl PeerReceiptHook for RecordingReceiptHook {
    fn record_receipt<'a>(
        &'a self,
        _ctx: &'a InboundPeerContext,
        receipt: GapPeerReceipt,
    ) -> BoxFuture<'a, NgcResult<()>> {
        self.receipts.lock().expect("lock").push(receipt);
        Box::pin(async { Ok(()) })
    }
}

struct DenySecretPolicyAuthorizer;

impl PeerPolicyAuthorizer for DenySecretPolicyAuthorizer {
    fn authorize<'a>(
        &'a self,
        _peer: &'a AuthenticatedPeer,
        _action: PeerAction,
        operation: &'a str,
        _ctx: &'a InboundPeerContext,
    ) -> BoxFuture<'a, NgcResult<PeerAuthzDecision>> {
        let allowed = operation != "secret_op";
        Box::pin(async move {
            if !allowed {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::PermissionDenied,
                    "policy rule id=cedar-secret-rule-99 denied principal",
                ));
            }
            Ok(PeerAuthzDecision {
                allowed: true,
                tainted_dataflow: false,
                embedding_space: None,
                effective_scopes: vec!["ngc:read".to_owned()],
            })
        })
    }
}

// spec: FED-002
#[tokio::test]
async fn fed_002_disabled_fails_closed_and_enabled_translates_all_rpcs_via_grpc_and_http() {
    let backend = Arc::new(RecordingBackend::new(7));
    let disabled_svc = NgcPeerService::with_components(
        permissive_peer_config(false),
        Arc::clone(&backend),
        Arc::new(StaticPeerVerifier::default()),
        Arc::new(AllowAllAuthorizer),
        Arc::new(NoopPeerReceiptHook),
    );
    let disabled_core = disabled_svc.into_server_core(ServerConfig::default());
    let router = NgcPeerService::<
        RecordingBackend,
        StaticPeerVerifier,
        AllowAllAuthorizer,
        NoopPeerReceiptHook,
    >::http_router(disabled_core);

    let health_req = Request::builder()
        .method(Method::POST)
        .uri("/gap/ngc/v1/Health")
        .header("content-type", "application/json")
        .body(Body::from("{}"))
        .expect("req");
    let health_resp = router.oneshot(health_req).await.expect("resp");
    assert_eq!(health_resp.status(), StatusCode::FORBIDDEN);

    let enabled_svc = NgcPeerService::with_components(
        permissive_peer_config(true),
        Arc::clone(&backend),
        Arc::new(StaticPeerVerifier::default()),
        Arc::new(AllowAllAuthorizer),
        Arc::new(NoopPeerReceiptHook),
    );
    let enabled_core = enabled_svc.into_server_core(ServerConfig::default());
    let (client, _handle) = in_memory_grpc(enabled_core);

    let health = client.health(HealthRequest {}).await.expect("health");
    assert_eq!(health.status, ServingStatus::Serving as i32);

    let desc = client
        .describe(DescribeRequest::default())
        .await
        .expect("describe");
    let op_anns = &desc.description.expect("desc").operations[0].annotations;
    assert_eq!(
        op_anns.get(ANN_PEER_SUBGRAPH_QUERY).map(String::as_str),
        Some("true")
    );

    let mut q_stream = client
        .query(QueryRequest {
            ctx: Some(make_ctx("acme", 1, vec!["agg"])),
            operation: "users_list".to_owned(),
            ..Default::default()
        })
        .await
        .expect("query");
    let first = q_stream.next().await.expect("chunk").expect("ok");
    assert!(matches!(first.chunk, Some(query_response::Chunk::Rows(_))));

    let mut meta = BTreeMap::new();
    meta.insert("x-correlation".to_owned(), "corr-42".to_owned());

    let started = client
        .start_task_with_metadata(
            StartTaskRequest {
                ctx: Some(make_ctx("acme", 1, vec!["agg"])),
                operation: "run_job".to_owned(),
                ..Default::default()
            },
            &meta,
        )
        .await
        .expect("start_task");
    assert_eq!(started.task_id, "task-1");

    let got = client
        .get_task_with_metadata(
            GetTaskRequest {
                ctx: Some(make_ctx("acme", 1, vec!["agg"])),
                task_id: "task-1".to_owned(),
            },
            &meta,
        )
        .await
        .expect("get_task");
    assert_eq!(got.state, TaskState::Completed as i32);

    let mut watch_s = client
        .watch_task_with_metadata(
            WatchTaskRequest {
                ctx: Some(make_ctx("acme", 1, vec!["agg"])),
                task_id: "task-1".to_owned(),
                from_seq: 0,
            },
            &meta,
        )
        .await
        .expect("watch_task");
    let watched = watch_s.next().await.expect("item").expect("ok");
    assert_eq!(watched.task_id, "task-1");

    let canceled = client
        .cancel_task_with_metadata(
            CancelTaskRequest {
                ctx: Some(make_ctx("acme", 1, vec!["agg"])),
                task_id: "task-1".to_owned(),
                reason: "done".to_owned(),
            },
            &meta,
        )
        .await
        .expect("cancel_task");
    assert_eq!(canceled.state, TaskState::Canceled as i32);

    let explained = client
        .explain_with_metadata(
            QueryRequest {
                ctx: Some(make_ctx("acme", 1, vec!["agg"])),
                operation: "users_list".to_owned(),
                ..Default::default()
            },
            &meta,
        )
        .await
        .expect("explain");
    assert_eq!(explained.native_query, "SELECT * FROM users");

    let sketch = client
        .sketch_with_metadata(
            SketchRequest {
                ctx: Some(make_ctx("acme", 1, vec!["agg"])),
                operation: "users_list".to_owned(),
                field_path: "id".to_owned(),
                sample_size: 100,
                salt: b"tenant-salt".to_vec(),
                bottom_k: 16,
                ..Default::default()
            },
            &meta,
        )
        .await
        .expect("sketch");
    assert_eq!(sketch.bottom_k_hashes, vec![11, 22]);

    let health_meta = client
        .health_with_metadata(HealthRequest {}, &meta)
        .await
        .expect("health_with_metadata");
    assert_eq!(health_meta.status, ServingStatus::Serving as i32);

    let ctxs = backend.recorded_contexts.lock().expect("lock");
    assert!(ctxs.iter().any(|c| {
        c.sanitized_metadata
            .get("x-correlation")
            .map(String::as_str)
            == Some("corr-42")
    }));
}

// spec: FED-009, INV-20, NGC-042
#[tokio::test]
async fn inv_20_inbound_rejects_cycle_and_hop_limit_and_propagates_trace_and_budget() {
    let backend = Arc::new(RecordingBackend::new(7));
    let svc = NgcPeerService::with_components(
        permissive_peer_config(true),
        Arc::clone(&backend),
        Arc::new(StaticPeerVerifier::default()),
        Arc::new(AllowAllAuthorizer),
        Arc::new(NoopPeerReceiptHook),
    );
    let core = svc.into_server_core(ServerConfig::default());
    let router = NgcPeerService::<
        RecordingBackend,
        StaticPeerVerifier,
        AllowAllAuthorizer,
        NoopPeerReceiptHook,
    >::http_router(core.clone());

    // 1. Cycle in trace_path -> HTTP 412 + GAP_LOOP_DETECTED
    let loop_body = serde_json::to_vec(&json!({
        "ctx": {
            "tenantId": "acme",
            "hopCount": 2,
            "tracePath": ["agg", "peer-b"],
            "remainingCostUnits": 50
        },
        "operation": "users_list"
    }))
    .expect("json");
    let resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/gap/ngc/v1/Query")
                .header("content-type", "application/json")
                .body(Body::from(loop_body))
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(resp.status(), StatusCode::PRECONDITION_FAILED);
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    let val: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
    assert_eq!(val["details"]["gap_code"], "GAP_LOOP_DETECTED");

    // 2. Hop ceiling exceeded (hop_count = 4, max_hops = 4 -> next = 5 > 4) -> HTTP 412 + GAP_HOP_LIMIT
    let hop_body = serde_json::to_vec(&json!({
        "ctx": {
            "tenantId": "acme",
            "hopCount": 4,
            "tracePath": ["a", "b", "c", "d"],
            "remainingCostUnits": 50
        },
        "operation": "users_list"
    }))
    .expect("json");
    let resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/gap/ngc/v1/Query")
                .header("content-type", "application/json")
                .body(Body::from(hop_body))
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(resp.status(), StatusCode::PRECONDITION_FAILED);
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    let val: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
    assert_eq!(val["details"]["gap_code"], "GAP_HOP_LIMIT");

    // 3. Exhausted cost units -> 429 ResourceExhausted
    let cost_body = serde_json::to_vec(&json!({
        "ctx": {
            "tenantId": "acme",
            "hopCount": 1,
            "tracePath": ["agg"],
            "remainingCostUnits": 0
        },
        "operation": "users_list"
    }))
    .expect("json");
    let resp = router
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/gap/ngc/v1/Query")
                .header("content-type", "application/json")
                .body(Body::from(cost_body))
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);

    // 4. Valid call advances hop_count + trace_path and decrements cost units
    let (client, _handle) = in_memory_grpc(core);
    let mut stream = client
        .query(QueryRequest {
            ctx: Some(make_ctx("acme", 1, vec!["agg"])),
            operation: "users_list".to_owned(),
            ..Default::default()
        })
        .await
        .expect("ok");
    let _ = stream.next().await;

    let ctxs = backend.recorded_contexts.lock().expect("lock");
    let last = ctxs.last().expect("recorded");
    assert_eq!(last.forwarded_ctx.hop_count, 2);
    assert_eq!(last.forwarded_ctx.trace_path, vec!["agg", "peer-b"]);
    assert_eq!(last.forwarded_ctx.remaining_cost_units, 99);
}

// spec: FED-007, INV-18, NGC-020, NGC-026
#[tokio::test]
async fn fed_007_inbound_foreach_deduplicates_batches_isolates_errors_and_reports_upstream_calls() {
    let backend = Arc::new(RecordingBackend::new(7));
    let svc = NgcPeerService::with_components(
        permissive_peer_config(true),
        Arc::clone(&backend),
        Arc::new(StaticPeerVerifier::default()),
        Arc::new(AllowAllAuthorizer),
        Arc::new(NoopPeerReceiptHook),
    );
    let core = svc.into_server_core(ServerConfig::default());
    let (client, _handle) = in_memory_grpc(core);

    let make_vs = |idx: u32, id: &str, fail: bool| -> VariableSet {
        let mut st = Struct::default();
        st.fields.insert(
            "id".to_owned(),
            Value {
                kind: Some(Kind::StringValue(id.to_owned())),
            },
        );
        st.fields.insert(
            "fail".to_owned(),
            Value {
                kind: Some(Kind::BoolValue(fail)),
            },
        );
        VariableSet {
            index: idx,
            values: Some(st),
        }
    };

    // 4 items with 3 distinct variable sets, max_batch_size=2 => ceil(3/2) = 2 batch calls!
    let mut stream = client
        .query(QueryRequest {
            ctx: Some(make_ctx("acme", 1, vec!["agg"])),
            operation: "users_list".to_owned(),
            foreach: vec![
                make_vs(0, "k1", false),
                make_vs(1, "k1", false),
                make_vs(2, "k2", true),
                make_vs(3, "k3", false),
            ],
            ..Default::default()
        })
        .await
        .expect("foreach query");

    let mut seen_errors = Vec::new();
    let mut seen_ok = Vec::new();
    let mut complete_calls = None;
    while let Some(item) = stream.next().await {
        let resp = item.expect("chunk ok");
        match resp.chunk {
            Some(query_response::Chunk::Rows(rc)) => {
                assert!(rc.last_for_index);
                if let Some(err) = rc.error {
                    seen_errors.push((rc.foreach_index, err.code));
                } else {
                    seen_ok.push(rc.foreach_index);
                }
            }
            Some(query_response::Chunk::Complete(c)) => {
                complete_calls = Some(c.upstream_calls);
            }
            None => {}
        }
    }

    assert_eq!(backend.batch_calls.load(Ordering::Acquire), 2);
    assert_eq!(complete_calls, Some(2));
    assert_eq!(seen_errors, vec![(2, NgcErrorCode::NotFound as i32)]);
    seen_ok.sort_unstable();
    assert_eq!(seen_ok, vec![0, 1, 3]);
}

// spec: FED-008, FED-010, SEC-011, SEC-023
#[tokio::test]
async fn fed_008_mtls_zero_bearer_passthrough_uniform_forbidden_and_sketch_readonly() {
    let backend = Arc::new(RecordingBackend::new(7));
    let mut verifier = StaticPeerVerifier {
        require_mtls: true,
        require_token: true,
        ..Default::default()
    };
    verifier
        .allowed_spiffe_ids
        .insert("spiffe://gap.internal/ns/prod/sa/agg".to_owned());
    verifier.tokens.insert(
        "exchanged-sts-token".to_owned(),
        (
            "svc-agg".to_owned(),
            "acme".to_owned(),
            vec!["ngc:read".to_owned()],
        ),
    );

    let cfg = NgcPeerConfig {
        inbound_enabled: true,
        node_id: "peer-b".to_owned(),
        max_hops: 4,
        require_client_cert: true,
        allow_insecure_no_auth: false,
        ..NgcPeerConfig::default()
    };
    let svc = NgcPeerService::with_components(
        cfg,
        Arc::clone(&backend),
        Arc::new(verifier),
        Arc::new(DenySecretPolicyAuthorizer),
        Arc::new(NoopPeerReceiptHook),
    );

    // 1. Missing mTLS fails Unauthenticated
    let mut scope = CallScope::for_test(Instant::now() + Duration::from_secs(10));
    scope.metadata.insert(
        "authorization".to_owned(),
        "Bearer exchanged-sts-token".to_owned(),
    );
    let err = gap_ngc_sdk::connector::Connector::query(
        &svc,
        QueryRequest {
            ctx: Some(make_ctx("acme", 1, vec!["agg"])),
            operation: "users_list".to_owned(),
            ..Default::default()
        },
        scope.clone(),
    )
    .await
    .err()
    .expect("must fail without mTLS");
    assert_eq!(err.code, NgcErrorCode::Unauthenticated);

    // 2. With valid mTLS + bearer token, authorization & JWT/cookie headers NEVER reach backend
    let tls = PeerTlsEvidence {
        chain_verified: true,
        san_uris: vec!["spiffe://gap.internal/ns/prod/sa/agg".to_owned()],
        subject_dn: None,
        sha256_thumbprint: None,
    };
    let mut rich_scope = scope.clone();
    rich_scope.metadata.insert(
        "x-caller-jwt".to_owned(),
        "eyJhbGciOiJub25lIn0.e30.sig".to_owned(),
    );
    rich_scope
        .metadata
        .insert("x-safe-header".to_owned(), "safe-val".to_owned());
    let mut ctx_with_leaked_attr = make_ctx("acme", 1, vec!["agg"]);
    ctx_with_leaked_attr
        .principal
        .as_mut()
        .expect("p")
        .attributes
        .insert("bearer_token".to_owned(), "Bearer leaked-secret".to_owned());

    let stream = with_peer_tls_evidence(
        Some(tls.clone()),
        gap_ngc_sdk::connector::Connector::query(
            &svc,
            QueryRequest {
                ctx: Some(ctx_with_leaked_attr),
                operation: "users_list".to_owned(),
                ..Default::default()
            },
            rich_scope,
        ),
    )
    .await
    .expect("valid auth");
    drop(stream);

    {
        let recorded = backend.recorded_contexts.lock().expect("lock");
        let last = recorded.last().expect("ctx");
        assert!(!last.sanitized_metadata.contains_key("authorization"));
        assert!(!last.sanitized_metadata.contains_key("x-caller-jwt"));
        assert_eq!(
            last.sanitized_metadata
                .get("x-safe-header")
                .map(String::as_str),
            Some("safe-val")
        );
        assert!(
            !last
                .forwarded_ctx
                .principal
                .as_ref()
                .expect("p")
                .attributes
                .contains_key("bearer_token")
        );
    }

    // 3. Policy denial suppresses Cedar rule IDs with uniform "access denied" / GAP_FORBIDDEN
    let denied_err = with_peer_tls_evidence(
        Some(tls.clone()),
        gap_ngc_sdk::connector::Connector::query(
            &svc,
            QueryRequest {
                ctx: Some(make_ctx("acme", 1, vec!["agg"])),
                operation: "secret_op".to_owned(),
                ..Default::default()
            },
            scope.clone(),
        ),
    )
    .await
    .err()
    .expect("secret_op must be denied");
    assert_eq!(denied_err.code, NgcErrorCode::PermissionDenied);
    assert_eq!(denied_err.message(), "access denied");
    assert_eq!(
        denied_err.details.as_ref().and_then(|d| d.get("gap_code")),
        Some(&serde_json::Value::String("GAP_FORBIDDEN".to_owned()))
    );

    // 4. Cross-tenant mismatch fails with uniform GAP_FORBIDDEN
    let tenant_err = with_peer_tls_evidence(
        Some(tls.clone()),
        gap_ngc_sdk::connector::Connector::query(
            &svc,
            QueryRequest {
                ctx: Some(make_ctx("globex", 1, vec!["agg"])),
                operation: "users_list".to_owned(),
                ..Default::default()
            },
            scope.clone(),
        ),
    )
    .await
    .err()
    .expect("cross-tenant mismatch must fail");
    assert_eq!(tenant_err.code, NgcErrorCode::PermissionDenied);
    assert_eq!(tenant_err.message(), "access denied");

    // 5. Sketch rejects write/admin scopes (NGC-052) and Mutate rejects missing ApprovalProof (FED-010)
    let mut bad_sketch_ctx = make_ctx("acme", 1, vec!["agg"]);
    bad_sketch_ctx
        .principal
        .as_mut()
        .expect("p")
        .scopes
        .push("ngc:write".to_owned());
    let sketch_err = with_peer_tls_evidence(
        Some(tls.clone()),
        gap_ngc_sdk::connector::Connector::sketch(
            &svc,
            SketchRequest {
                ctx: Some(bad_sketch_ctx),
                operation: "users_list".to_owned(),
                field_path: "id".to_owned(),
                sample_size: 100,
                salt: b"salt".to_vec(),
                bottom_k: 16,
                ..Default::default()
            },
            scope.clone(),
        ),
    )
    .await
    .expect_err("write scope on sketch must be forbidden");
    assert_eq!(sketch_err.code, NgcErrorCode::PermissionDenied);

    let mutate_err = with_peer_tls_evidence(
        Some(tls),
        gap_ngc_sdk::connector::Connector::mutate(
            &svc,
            MutateRequest {
                ctx: Some(make_ctx("acme", 1, vec!["agg"])),
                operation: "update_user".to_owned(),
                approval: None,
                ..Default::default()
            },
            scope,
        ),
    )
    .await
    .expect_err("missing approval proof must fail");
    assert_eq!(mutate_err.code, NgcErrorCode::PermissionDenied);
}

// spec: FED-005, INV-08, INV-15
#[tokio::test]
async fn fed_005_inv_08_drift_and_strict_proto_struct_rejection() {
    let backend = Arc::new(RecordingBackend::new(42));
    let svc = NgcPeerService::with_components(
        permissive_peer_config(true),
        Arc::clone(&backend),
        Arc::new(StaticPeerVerifier::default()),
        Arc::new(AllowAllAuthorizer),
        Arc::new(NoopPeerReceiptHook),
    );
    let mut scope = CallScope::for_test(Instant::now() + Duration::from_secs(10));
    scope
        .metadata
        .insert(HDR_PINNED_DESC_HASH.to_owned(), "f".repeat(64));

    let err = gap_ngc_sdk::connector::Connector::query(
        &svc,
        QueryRequest {
            ctx: Some(make_ctx("acme", 1, vec!["agg"])),
            operation: "users_list".to_owned(),
            ..Default::default()
        },
        scope,
    )
    .await
    .err()
    .expect("desc_hash mismatch must return DRIFT");
    assert_eq!(err.code, NgcErrorCode::FailedPrecondition);
    assert_eq!(
        err.details.as_ref().and_then(|d| d.get("gap_code")),
        Some(&serde_json::Value::String("DRIFT".to_owned()))
    );

    // Snapshot generation mismatch also returns DRIFT
    let mut gen_ctx = make_ctx("acme", 1, vec!["agg"]);
    gen_ctx.snapshot_generation = 41;
    let gen_err = gap_ngc_sdk::connector::Connector::query(
        &svc,
        QueryRequest {
            ctx: Some(gen_ctx),
            operation: "users_list".to_owned(),
            ..Default::default()
        },
        CallScope::for_test(Instant::now() + Duration::from_secs(10)),
    )
    .await
    .err()
    .expect("generation mismatch must return DRIFT");
    assert_eq!(gen_err.code, NgcErrorCode::FailedPrecondition);
    assert_eq!(
        gen_err.details.as_ref().and_then(|d| d.get("gap_code")),
        Some(&serde_json::Value::String("DRIFT".to_owned()))
    );

    // Strict struct conversion rejects NaN and depth > 64
    let mut nan_st = Struct::default();
    nan_st.fields.insert(
        "score".to_owned(),
        Value {
            kind: Some(Kind::NumberValue(f64::NAN)),
        },
    );
    assert_eq!(
        prost_struct_to_json_map_strict(&nan_st)
            .expect_err("NaN rejected")
            .code,
        NgcErrorCode::InvalidArgument
    );

    let mut deep = Struct::default();
    for _ in 0..=MAX_PROTO_STRUCT_DEPTH {
        let mut outer = Struct::default();
        outer.fields.insert(
            "nested".to_owned(),
            Value {
                kind: Some(Kind::StructValue(deep)),
            },
        );
        deep = outer;
    }
    assert_eq!(
        prost_struct_to_json_map_strict(&deep)
            .expect_err("depth 65 rejected")
            .code,
        NgcErrorCode::InvalidArgument
    );
}

struct TestAllowMutationsAuthorizer;

impl PeerPolicyAuthorizer for TestAllowMutationsAuthorizer {
    fn authorize<'a>(
        &'a self,
        peer: &'a AuthenticatedPeer,
        action: PeerAction,
        operation: &'a str,
        ctx: &'a InboundPeerContext,
    ) -> BoxFuture<'a, NgcResult<PeerAuthzDecision>> {
        AllowAllAuthorizer.authorize(peer, action, operation, ctx)
    }

    fn verify_approval<'a>(
        &'a self,
        _peer: &'a AuthenticatedPeer,
        _req: &'a MutateRequest,
        _ctx: &'a InboundPeerContext,
    ) -> BoxFuture<'a, NgcResult<()>> {
        Box::pin(async { Ok(()) })
    }
}

// spec: FED-011, FED-012
#[tokio::test]
async fn fed_011_and_fed_012_receipt_hook_taint_vector_metadata_and_subgraph_dispatch() {
    let backend = Arc::new(RecordingBackend::new(7));
    let receipt_hook = Arc::new(RecordingReceiptHook::default());
    let svc = NgcPeerService::with_components(
        permissive_peer_config(true),
        Arc::clone(&backend),
        Arc::new(StaticPeerVerifier::default()),
        Arc::new(TestAllowMutationsAuthorizer),
        Arc::clone(&receipt_hook),
    );

    let mut scope = CallScope::for_test(Instant::now() + Duration::from_secs(10));
    scope
        .metadata
        .insert(HDR_TAINTED_DATAFLOW.to_owned(), "true".to_owned());
    scope
        .metadata
        .insert(HDR_EMBEDDING_SPACE.to_owned(), "docs_v1".to_owned());
    scope
        .metadata
        .insert(HDR_REQUEST_PEER_RECEIPT.to_owned(), "true".to_owned());

    let mut sub_args = Struct::default();
    sub_args.fields.insert(
        "subqueries".to_owned(),
        gap_ngc_sdk::error::json_to_prost_value(&json!([
            { "operation": "users_list", "arguments": {} }
        ])),
    );
    let mut stream = gap_ngc_sdk::connector::Connector::query(
        &svc,
        QueryRequest {
            ctx: Some(make_ctx("acme", 1, vec!["agg"])),
            operation: ANN_PEER_SUBGRAPH_QUERY.to_owned(),
            arguments: Some(sub_args),
            ..Default::default()
        },
        scope.clone(),
    )
    .await
    .expect("subgraph query");
    let _ = stream.next().await;

    assert_eq!(backend.subgraph_calls.load(Ordering::Acquire), 1);

    let mut ctx_mutate = make_ctx("acme", 1, vec!["agg"]);
    ctx_mutate.snapshot_generation = 7;
    let mutate_resp = gap_ngc_sdk::connector::Connector::mutate(
        &svc,
        MutateRequest {
            ctx: Some(ctx_mutate),
            operation: "create_order".to_owned(),
            approval: Some(ApprovalProof {
                approval_id: "appr-1".to_owned(),
                decided_by: "admin-1".to_owned(),
                decided_at: None,
                signature: "ed25519-sig".to_owned(),
            }),
            ..Default::default()
        },
        scope,
    )
    .await
    .expect("mutate");
    assert_eq!(mutate_resp.outcome, MutationOutcome::OutcomeApplied as i32);

    let recorded = backend.recorded_contexts.lock().expect("lock");
    let last = recorded.last().expect("ctx");
    assert!(last.tainted_dataflow);
    assert_eq!(last.embedding_space.as_deref(), Some("docs_v1"));

    let receipts = receipt_hook.receipts.lock().expect("receipts");
    assert_eq!(receipts.len(), 2);
    assert_eq!(receipts[0].peer_node_id, "peer-b");
}

// spec: FED-005, INV-08
#[tokio::test]
async fn fed_005_inv_08_caller_desc_hash_hint_cannot_bypass_server_pinned_desc_hashes() {
    let backend = Arc::new(RecordingBackend::new(7));
    let mut cfg = permissive_peer_config(true);
    cfg.pinned_desc_hashes
        .insert("users_list".to_owned(), "e".repeat(64));

    let svc = NgcPeerService::with_components(
        cfg,
        Arc::clone(&backend),
        Arc::new(StaticPeerVerifier::default()),
        Arc::new(AllowAllAuthorizer),
        Arc::new(NoopPeerReceiptHook),
    );

    // Caller supplies `x-gap-desc-hash` matching the backend's actual hash ("a"*64), trying to
    // override the server's pinned `pinned_desc_hashes` ("e"*64). Must STILL fail with DRIFT.
    let mut scope = CallScope::for_test(Instant::now() + Duration::from_secs(10));
    scope
        .metadata
        .insert(HDR_PINNED_DESC_HASH.to_owned(), "a".repeat(64));

    let err = gap_ngc_sdk::connector::Connector::query(
        &svc,
        QueryRequest {
            ctx: Some(make_ctx("acme", 1, vec!["agg"])),
            operation: "users_list".to_owned(),
            ..Default::default()
        },
        scope,
    )
    .await
    .err()
    .expect("caller header must not bypass server pinned_desc_hashes");
    assert_eq!(err.code, NgcErrorCode::FailedPrecondition);
    assert_eq!(
        err.details.as_ref().and_then(|d| d.get("gap_code")),
        Some(&serde_json::Value::String("DRIFT".to_owned()))
    );
}

// spec: FED-002, SEC-023
#[tokio::test]
async fn fed_002_disabled_inbound_fails_forbidden_before_payload_validation_across_rpcs() {
    let backend = Arc::new(RecordingBackend::new(7));
    let mut cfg = permissive_peer_config(false);
    cfg.subgraph_query_enabled = false;
    let svc = NgcPeerService::with_components(
        cfg,
        Arc::clone(&backend),
        Arc::new(StaticPeerVerifier::default()),
        Arc::new(AllowAllAuthorizer),
        Arc::new(NoopPeerReceiptHook),
    );
    let scope = CallScope::for_test(Instant::now() + Duration::from_secs(10));

    let q_empty =
        gap_ngc_sdk::connector::Connector::query(&svc, QueryRequest::default(), scope.clone())
            .await
            .err()
            .expect("disabled query");
    assert_eq!(q_empty.code, NgcErrorCode::PermissionDenied);

    let q_sub = gap_ngc_sdk::connector::Connector::query(
        &svc,
        QueryRequest {
            operation: ANN_PEER_SUBGRAPH_QUERY.to_owned(),
            ..Default::default()
        },
        scope.clone(),
    )
    .await
    .err()
    .expect("disabled subgraph query");
    assert_eq!(q_sub.code, NgcErrorCode::PermissionDenied);

    let m_err =
        gap_ngc_sdk::connector::Connector::mutate(&svc, MutateRequest::default(), scope.clone())
            .await
            .expect_err("disabled mutate");
    assert_eq!(m_err.code, NgcErrorCode::PermissionDenied);

    let s_err = gap_ngc_sdk::connector::Connector::subscribe(
        &svc,
        SubscribeRequest::default(),
        scope.clone(),
    )
    .await
    .err()
    .expect("disabled subscribe");
    assert_eq!(s_err.code, NgcErrorCode::PermissionDenied);

    let t_err = gap_ngc_sdk::connector::Connector::start_task(
        &svc,
        StartTaskRequest::default(),
        scope.clone(),
    )
    .await
    .expect_err("disabled start_task");
    assert_eq!(t_err.code, NgcErrorCode::PermissionDenied);

    let sk_err =
        gap_ngc_sdk::connector::Connector::sketch(&svc, SketchRequest::default(), scope.clone())
            .await
            .expect_err("disabled sketch");
    assert_eq!(sk_err.code, NgcErrorCode::PermissionDenied);

    let ex_err = gap_ngc_sdk::connector::Connector::explain(&svc, QueryRequest::default(), scope)
        .await
        .expect_err("disabled explain");
    assert_eq!(ex_err.code, NgcErrorCode::PermissionDenied);
}

// spec: FED-008, SEC-011
#[tokio::test]
async fn sec_011_extract_bearer_rfc9110_case_insensitive_and_mandatory_whitespace() {
    let backend = Arc::new(RecordingBackend::new(7));
    let mut verifier = StaticPeerVerifier {
        require_mtls: false,
        require_token: true,
        ..Default::default()
    };
    verifier.tokens.insert(
        "exchanged-sts-token".to_owned(),
        (
            "svc-agg".to_owned(),
            "acme".to_owned(),
            vec!["ngc:read".to_owned()],
        ),
    );
    let cfg = NgcPeerConfig {
        inbound_enabled: true,
        node_id: "peer-b".to_owned(),
        max_hops: 4,
        require_client_cert: false,
        allow_insecure_no_auth: false,
        ..NgcPeerConfig::default()
    };
    let svc = NgcPeerService::with_components(
        cfg,
        Arc::clone(&backend),
        Arc::new(verifier),
        Arc::new(AllowAllAuthorizer),
        Arc::new(NoopPeerReceiptHook),
    );

    // Uppercase "BEARER <tok>" succeeds per RFC 9110.
    let mut scope_upper = CallScope::for_test(Instant::now() + Duration::from_secs(10));
    scope_upper.metadata.insert(
        "authorization".to_owned(),
        "BEARER exchanged-sts-token".to_owned(),
    );
    let stream = gap_ngc_sdk::connector::Connector::query(
        &svc,
        QueryRequest {
            ctx: Some(make_ctx("acme", 1, vec!["agg"])),
            operation: "users_list".to_owned(),
            ..Default::default()
        },
        scope_upper,
    )
    .await
    .expect("uppercase BEARER scheme must succeed");
    drop(stream);

    // Missing whitespace "Bearer<tok>" must fail Unauthenticated.
    let mut scope_nospace = CallScope::for_test(Instant::now() + Duration::from_secs(10));
    scope_nospace.metadata.insert(
        "authorization".to_owned(),
        "Bearerexchanged-sts-token".to_owned(),
    );
    let err = gap_ngc_sdk::connector::Connector::query(
        &svc,
        QueryRequest {
            ctx: Some(make_ctx("acme", 1, vec!["agg"])),
            operation: "users_list".to_owned(),
            ..Default::default()
        },
        scope_nospace,
    )
    .await
    .err()
    .expect("Bearer without whitespace must fail");
    assert_eq!(err.code, NgcErrorCode::Unauthenticated);
}

// spec: FED-007, FED-011
#[tokio::test]
async fn fed_007_fed_011_upstream_calls_honest_accounting_and_mutate_result_hash() {
    struct CustomAccountingBackend {
        recorded_result_hashes: Mutex<Vec<String>>,
    }
    impl NgcPeerBackend for CustomAccountingBackend {
        fn describe<'a>(
            &'a self,
            _ctx: &'a InboundPeerContext,
            _req: DescribeRequest,
        ) -> BoxFuture<'a, NgcResult<DescribeResponse>> {
            Box::pin(async { Ok(DescribeResponse::default()) })
        }
        fn execute_query_single<'a>(
            &'a self,
            _ctx: &'a InboundPeerContext,
            _req: QueryRequest,
        ) -> BoxFuture<'a, NgcResult<BoxStream<QueryResponse>>> {
            Box::pin(async { Ok(Box::pin(stream::empty()) as BoxStream<QueryResponse>) })
        }
        fn execute_query_batch<'a>(
            &'a self,
            _ctx: &'a InboundPeerContext,
            _operation: &'a str,
            _base_req: &'a QueryRequest,
            inputs: Vec<serde_json::Map<String, serde_json::Value>>,
        ) -> BoxFuture<'a, NgcResult<PeerBatchQueryResult>> {
            Box::pin(async move {
                Ok(PeerBatchQueryResult {
                    per_input_rows: vec![Ok(Vec::new()); inputs.len()],
                    upstream_calls: 3,
                    truncated: false,
                })
            })
        }
        fn mutate<'a>(
            &'a self,
            _ctx: &'a InboundPeerContext,
            _req: MutateRequest,
        ) -> BoxFuture<'a, NgcResult<MutateResponse>> {
            Box::pin(async {
                let mut st = Struct::default();
                st.fields.insert(
                    "order_id".to_owned(),
                    Value {
                        kind: Some(Kind::StringValue("ord-99".to_owned())),
                    },
                );
                Ok(MutateResponse {
                    result: Some(st),
                    outcome: MutationOutcome::OutcomeApplied as i32,
                    was_replayed: false,
                    compensation_token: "cmp-99".to_owned(),
                    error: None,
                    dry_run_report: None,
                })
            })
        }
        fn subscribe<'a>(
            &'a self,
            _ctx: &'a InboundPeerContext,
            _req: SubscribeRequest,
        ) -> BoxFuture<'a, NgcResult<BoxStream<Event>>> {
            Box::pin(async { Ok(Box::pin(stream::empty()) as BoxStream<Event>) })
        }
        fn start_task<'a>(
            &'a self,
            _ctx: &'a InboundPeerContext,
            _req: StartTaskRequest,
        ) -> BoxFuture<'a, NgcResult<TaskStatus>> {
            Box::pin(async { Ok(TaskStatus::default()) })
        }
        fn get_task<'a>(
            &'a self,
            _ctx: &'a InboundPeerContext,
            _req: GetTaskRequest,
        ) -> BoxFuture<'a, NgcResult<TaskStatus>> {
            Box::pin(async { Ok(TaskStatus::default()) })
        }
        fn cancel_task<'a>(
            &'a self,
            _ctx: &'a InboundPeerContext,
            _req: CancelTaskRequest,
        ) -> BoxFuture<'a, NgcResult<TaskStatus>> {
            Box::pin(async { Ok(TaskStatus::default()) })
        }
        fn watch_task<'a>(
            &'a self,
            _ctx: &'a InboundPeerContext,
            _req: WatchTaskRequest,
        ) -> BoxFuture<'a, NgcResult<BoxStream<TaskStatus>>> {
            Box::pin(async { Ok(Box::pin(stream::empty()) as BoxStream<TaskStatus>) })
        }
        fn sketch<'a>(
            &'a self,
            _ctx: &'a InboundPeerContext,
            _req: SketchRequest,
        ) -> BoxFuture<'a, NgcResult<SketchResponse>> {
            Box::pin(async { Ok(SketchResponse::default()) })
        }
        fn health<'a>(&'a self, _req: HealthRequest) -> BoxFuture<'a, NgcResult<HealthResponse>> {
            Box::pin(async { Ok(HealthResponse::default()) })
        }
        fn explain<'a>(
            &'a self,
            _ctx: &'a InboundPeerContext,
            _req: QueryRequest,
        ) -> BoxFuture<'a, NgcResult<ExplainResponse>> {
            Box::pin(async { Ok(ExplainResponse::default()) })
        }
        fn build_receipt(
            &self,
            _ctx: &InboundPeerContext,
            _operation: &str,
            result_hash: &str,
        ) -> Option<GapPeerReceipt> {
            self.recorded_result_hashes
                .lock()
                .expect("lock")
                .push(result_hash.to_owned());
            Some(GapPeerReceipt {
                peer_node_id: "peer-b".to_owned(),
                peer_spec_hash: "a".repeat(64),
                peer_policy_version_hex: "01".repeat(32),
                peer_audit_record_hash: "c".repeat(64),
                peer_result_hash: result_hash.to_owned(),
                signature: None,
            })
        }
    }

    let backend = Arc::new(CustomAccountingBackend {
        recorded_result_hashes: Mutex::new(Vec::new()),
    });
    let receipt_hook = Arc::new(RecordingReceiptHook::default());
    let svc = NgcPeerService::with_components(
        permissive_peer_config(true),
        Arc::clone(&backend),
        Arc::new(StaticPeerVerifier::default()),
        Arc::new(TestAllowMutationsAuthorizer),
        Arc::clone(&receipt_hook),
    );

    let mut q_stream = gap_ngc_sdk::connector::Connector::query(
        &svc,
        QueryRequest {
            ctx: Some(make_ctx("acme", 1, vec!["agg"])),
            operation: "users_list".to_owned(),
            foreach: vec![VariableSet {
                index: 0,
                values: Some(Struct::default()),
            }],
            ..Default::default()
        },
        CallScope::for_test(Instant::now() + Duration::from_secs(10)),
    )
    .await
    .expect("foreach");

    let mut upstream_calls = None;
    while let Some(item) = q_stream.next().await {
        let resp = item.expect("ok");
        if let Some(query_response::Chunk::Complete(c)) = resp.chunk {
            upstream_calls = Some(c.upstream_calls);
        }
    }
    assert_eq!(upstream_calls, Some(3));

    let mut m_scope = CallScope::for_test(Instant::now() + Duration::from_secs(10));
    m_scope
        .metadata
        .insert(HDR_REQUEST_PEER_RECEIPT.to_owned(), "true".to_owned());
    let _ = gap_ngc_sdk::connector::Connector::mutate(
        &svc,
        MutateRequest {
            ctx: Some(make_ctx("acme", 1, vec!["agg"])),
            operation: "create_order".to_owned(),
            approval: Some(ApprovalProof {
                approval_id: "appr-1".to_owned(),
                decided_by: "admin-1".to_owned(),
                decided_at: None,
                signature: "sig".to_owned(),
            }),
            ..Default::default()
        },
        m_scope,
    )
    .await
    .expect("mutate");

    let hashes = backend.recorded_result_hashes.lock().expect("lock");
    assert_eq!(hashes.len(), 1);
    assert_eq!(hashes[0].len(), 64);
    assert!(
        hashes[0]
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    );
}

// spec: FED-011
#[tokio::test]
async fn fed_011_streaming_query_emits_real_blake3_result_hash_in_http_and_grpc_receipts() {
    use gap_ngc_sdk::core::ServerCore;

    let backend = Arc::new(RecordingBackend::new(9));
    let receipt_hook = Arc::new(RecordingReceiptHook::default());
    let svc = NgcPeerService::with_components(
        permissive_peer_config(true),
        Arc::clone(&backend),
        Arc::new(StaticPeerVerifier::default()),
        Arc::new(TestAllowMutationsAuthorizer),
        Arc::clone(&receipt_hook),
    );

    // 1. Direct Connector::query with HDR_REQUEST_PEER_RECEIPT=true hashes streamed rows after drain.
    let mut scope = CallScope::for_test(Instant::now() + Duration::from_secs(10));
    scope
        .metadata
        .insert(HDR_REQUEST_PEER_RECEIPT.to_owned(), "true".to_owned());
    let mut q_stream = gap_ngc_sdk::connector::Connector::query(
        &svc,
        QueryRequest {
            ctx: Some(make_ctx("acme", 1, vec!["agg"])),
            operation: "users_list".to_owned(),
            ..Default::default()
        },
        scope,
    )
    .await
    .expect("streaming query");
    while let Some(item) = q_stream.next().await {
        let _ = item.expect("row");
    }
    let emitted = receipt_hook.receipts.lock().expect("lock").clone();
    assert_eq!(emitted.len(), 1);
    assert_eq!(emitted[0].peer_result_hash.len(), 64);
    assert_ne!(emitted[0].peer_result_hash, "0".repeat(64));

    // 2. HTTP /gap/ngc/v1/Query propagates x-gap-peer-receipt header.
    let core = Arc::new(ServerCore::new(svc, ServerConfig::default()));
    let app = gap_ngc_sdk::http::router(Arc::clone(&core));
    let req_body = serde_json::to_vec(&json!({
        "ctx": { "tenantId": "acme", "hopCount": 1, "remainingCostUnits": 100, "tracePath": ["agg"] },
        "operation": "users_list"
    }))
    .expect("json");
    let http_resp = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/gap/ngc/v1/Query")
                .header("content-type", "application/json")
                .header("x-gap-execution-receipt", "true")
                .body(Body::from(req_body))
                .expect("req"),
        )
        .await
        .expect("http response");
    assert_eq!(http_resp.status(), StatusCode::OK);
    let hdr_val = http_resp
        .headers()
        .get("x-gap-peer-receipt")
        .expect("x-gap-peer-receipt HTTP header on Query")
        .to_str()
        .expect("utf8");
    let parsed_http_rec: GapPeerReceipt = serde_json::from_str(hdr_val).expect("parse header json");
    assert_eq!(parsed_http_rec.peer_node_id, "peer-b");
    assert_eq!(
        parsed_http_rec.peer_result_hash,
        emitted[0].peer_result_hash
    );

    // 3. gRPC Query & Mutate expose x-gap-peer-receipt in response metadata.
    let (grpc_client, grpc_task) = in_memory_grpc(core);
    let g_meta_in = BTreeMap::from([(HDR_REQUEST_PEER_RECEIPT.to_owned(), "true".to_owned())]);
    let (mut g_stream, q_meta) = grpc_client
        .query_with_metadata_and_response_metadata(
            QueryRequest {
                ctx: Some(make_ctx("acme", 1, vec!["agg"])),
                operation: "users_list".to_owned(),
                ..Default::default()
            },
            &g_meta_in,
        )
        .await
        .expect("grpc query");
    while let Some(item) = g_stream.next().await {
        let _ = item.expect("grpc item");
    }
    assert!(
        q_meta.contains_key("x-gap-peer-receipt"),
        "gRPC Query initial metadata must include x-gap-peer-receipt: {q_meta:?}"
    );
    let (mut_resp, m_meta) = grpc_client
        .mutate_with_metadata_and_response_metadata(
            MutateRequest {
                ctx: Some(make_ctx("acme", 1, vec!["agg"])),
                operation: "create_order".to_owned(),
                approval: Some(ApprovalProof {
                    approval_id: "appr-fed11".to_owned(),
                    decided_by: "admin-1".to_owned(),
                    decided_at: None,
                    signature: "sig".to_owned(),
                }),
                ..Default::default()
            },
            &g_meta_in,
        )
        .await
        .expect("grpc mutate");
    assert_eq!(mut_resp.outcome, MutationOutcome::OutcomeApplied as i32);
    let g_hdr = m_meta
        .get("x-gap-peer-receipt")
        .expect("gRPC Mutate metadata must include x-gap-peer-receipt");
    let parsed_grpc_rec: GapPeerReceipt = serde_json::from_str(g_hdr).expect("parse grpc rec");
    assert_eq!(parsed_grpc_rec.peer_node_id, "peer-b");
    drop(grpc_task);
}

// spec: FED-008, SEC-001
#[test]
fn peer_config_rejects_allow_insecure_no_auth_with_require_client_cert() {
    let cfg = NgcPeerConfig {
        inbound_enabled: true,
        node_id: "peer-invalid".to_owned(),
        require_client_cert: true,
        allow_insecure_no_auth: true,
        ..NgcPeerConfig::default()
    };
    let err = cfg
        .validate()
        .expect_err("allow_insecure_no_auth && require_client_cert must fail validation");
    assert_eq!(err.code, NgcErrorCode::InvalidArgument);
    assert!(
        err.message().contains("require_client_cert"),
        "unexpected message: {}",
        err.message()
    );
}

// spec: FED-008, INV-09, INV-19, SEC-001
#[tokio::test]
async fn static_peer_verifier_rejects_unbound_spiffe_cross_tenant_and_claimed_scope_escalation() {
    use gap_ngc_sdk::peer::{PeerAuthInput, PeerIdentityVerifier};
    use gap_proto::ngc::v1::Principal;

    let mut spiffe_bindings = BTreeMap::new();
    spiffe_bindings.insert(
        "spiffe://cluster.local/ns/gap/sa/peer-acme".to_owned(),
        ("acme".to_owned(), vec!["read:orders".to_owned()]),
    );
    let verifier = StaticPeerVerifier {
        spiffe_bindings,
        require_mtls: true,
        ..StaticPeerVerifier::default()
    };

    // 1. Unbound SPIFFE SAN fails closed (`Unauthenticated`).
    let unbound_tls = PeerTlsEvidence {
        chain_verified: true,
        san_uris: vec!["spiffe://cluster.local/ns/gap/sa/rogue".to_owned()],
        subject_dn: None,
        sha256_thumbprint: None,
    };
    let empty_meta = BTreeMap::new();
    let err_unbound = verifier
        .verify(PeerAuthInput {
            tls_evidence: Some(&unbound_tls),
            bearer_token: None,
            claimed_tenant_id: "acme",
            claimed_principal: None,
            metadata: &empty_meta,
        })
        .await
        .expect_err("unbound SPIFFE must fail closed");
    assert_eq!(err_unbound.code, NgcErrorCode::Unauthenticated);

    // 2. Bound SPIFFE SAN with cross-tenant CallContext fails closed (`PermissionDenied`).
    let acme_tls = PeerTlsEvidence {
        chain_verified: true,
        san_uris: vec!["spiffe://cluster.local/ns/gap/sa/peer-acme".to_owned()],
        subject_dn: None,
        sha256_thumbprint: None,
    };
    let err_tenant = verifier
        .verify(PeerAuthInput {
            tls_evidence: Some(&acme_tls),
            bearer_token: None,
            claimed_tenant_id: "globex",
            claimed_principal: None,
            metadata: &empty_meta,
        })
        .await
        .expect_err("cross-tenant CallContext must fail closed");
    assert_eq!(err_tenant.code, NgcErrorCode::PermissionDenied);

    // 3. Bound SPIFFE SAN ignores untrusted wire `claimed_principal.scopes` escalation.
    let escalated_claim = Principal {
        id: "spiffe://cluster.local/ns/gap/sa/peer-acme".to_owned(),
        kind: 0,
        delegation_chain: Vec::new(),
        scopes: vec!["admin:all".to_owned(), "mutate:all".to_owned()],
        attributes: std::collections::HashMap::new(),
    };
    let authed = verifier
        .verify(PeerAuthInput {
            tls_evidence: Some(&acme_tls),
            bearer_token: None,
            claimed_tenant_id: "acme",
            claimed_principal: Some(&escalated_claim),
            metadata: &empty_meta,
        })
        .await
        .expect("bound SPIFFE with matching tenant must authenticate");
    assert_eq!(authed.tenant_id, "acme");
    assert_eq!(authed.scopes, vec!["read:orders".to_owned()]);
}

// spec: FED-010, NGC-031
#[tokio::test]
async fn fed_010_ngc_031_peer_mutate_dry_run_skips_required_approval_proof_unless_attached() {
    use std::sync::atomic::AtomicBool;

    struct DryRunAwareBackend {
        saw_dry_run: AtomicBool,
        saw_live: AtomicBool,
    }
    impl NgcPeerBackend for DryRunAwareBackend {
        fn describe<'a>(
            &'a self,
            _ctx: &'a InboundPeerContext,
            _req: DescribeRequest,
        ) -> BoxFuture<'a, NgcResult<DescribeResponse>> {
            Box::pin(async { Ok(DescribeResponse::default()) })
        }
        fn execute_query_single<'a>(
            &'a self,
            _ctx: &'a InboundPeerContext,
            _req: QueryRequest,
        ) -> BoxFuture<'a, NgcResult<BoxStream<QueryResponse>>> {
            Box::pin(async { Ok(Box::pin(stream::empty()) as BoxStream<QueryResponse>) })
        }
        fn execute_query_batch<'a>(
            &'a self,
            _ctx: &'a InboundPeerContext,
            _operation: &'a str,
            _base_req: &'a QueryRequest,
            inputs: Vec<serde_json::Map<String, serde_json::Value>>,
        ) -> BoxFuture<'a, NgcResult<PeerBatchQueryResult>> {
            Box::pin(async move {
                Ok(PeerBatchQueryResult {
                    per_input_rows: vec![Ok(Vec::new()); inputs.len()],
                    upstream_calls: 1,
                    truncated: false,
                })
            })
        }
        fn mutate<'a>(
            &'a self,
            _ctx: &'a InboundPeerContext,
            req: MutateRequest,
        ) -> BoxFuture<'a, NgcResult<MutateResponse>> {
            if req.dry_run {
                self.saw_dry_run.store(true, Ordering::SeqCst);
                Box::pin(async {
                    Ok(MutateResponse {
                        outcome: MutationOutcome::OutcomeDryRun as i32,
                        ..Default::default()
                    })
                })
            } else {
                self.saw_live.store(true, Ordering::SeqCst);
                Box::pin(async {
                    Ok(MutateResponse {
                        outcome: MutationOutcome::OutcomeApplied as i32,
                        ..Default::default()
                    })
                })
            }
        }
        fn subscribe<'a>(
            &'a self,
            _ctx: &'a InboundPeerContext,
            _req: SubscribeRequest,
        ) -> BoxFuture<'a, NgcResult<BoxStream<Event>>> {
            Box::pin(async { Ok(Box::pin(stream::empty()) as BoxStream<Event>) })
        }
        fn start_task<'a>(
            &'a self,
            _ctx: &'a InboundPeerContext,
            _req: StartTaskRequest,
        ) -> BoxFuture<'a, NgcResult<TaskStatus>> {
            Box::pin(async { Ok(TaskStatus::default()) })
        }
        fn get_task<'a>(
            &'a self,
            _ctx: &'a InboundPeerContext,
            _req: GetTaskRequest,
        ) -> BoxFuture<'a, NgcResult<TaskStatus>> {
            Box::pin(async { Ok(TaskStatus::default()) })
        }
        fn cancel_task<'a>(
            &'a self,
            _ctx: &'a InboundPeerContext,
            _req: CancelTaskRequest,
        ) -> BoxFuture<'a, NgcResult<TaskStatus>> {
            Box::pin(async { Ok(TaskStatus::default()) })
        }
        fn watch_task<'a>(
            &'a self,
            _ctx: &'a InboundPeerContext,
            _req: WatchTaskRequest,
        ) -> BoxFuture<'a, NgcResult<BoxStream<TaskStatus>>> {
            Box::pin(async { Ok(Box::pin(stream::empty()) as BoxStream<TaskStatus>) })
        }
        fn sketch<'a>(
            &'a self,
            _ctx: &'a InboundPeerContext,
            _req: SketchRequest,
        ) -> BoxFuture<'a, NgcResult<SketchResponse>> {
            Box::pin(async { Ok(SketchResponse::default()) })
        }
        fn health<'a>(&'a self, _req: HealthRequest) -> BoxFuture<'a, NgcResult<HealthResponse>> {
            Box::pin(async { Ok(HealthResponse::default()) })
        }
        fn explain<'a>(
            &'a self,
            _ctx: &'a InboundPeerContext,
            _req: QueryRequest,
        ) -> BoxFuture<'a, NgcResult<ExplainResponse>> {
            Box::pin(async { Ok(ExplainResponse::default()) })
        }
    }

    struct StrictApprovalAuthorizer {
        verify_calls: AtomicU32,
    }
    impl PeerPolicyAuthorizer for StrictApprovalAuthorizer {
        fn authorize<'a>(
            &'a self,
            _peer: &'a AuthenticatedPeer,
            _action: PeerAction,
            _operation: &'a str,
            _ctx: &'a InboundPeerContext,
        ) -> BoxFuture<'a, NgcResult<PeerAuthzDecision>> {
            Box::pin(async {
                Ok(PeerAuthzDecision {
                    allowed: true,
                    tainted_dataflow: false,
                    embedding_space: None,
                    effective_scopes: vec!["mutate:run".to_owned()],
                })
            })
        }
        fn verify_approval<'a>(
            &'a self,
            _peer: &'a AuthenticatedPeer,
            req: &'a MutateRequest,
            _ctx: &'a InboundPeerContext,
        ) -> BoxFuture<'a, NgcResult<()>> {
            self.verify_calls.fetch_add(1, Ordering::SeqCst);
            let ok = req
                .approval
                .as_ref()
                .is_some_and(|p| p.approval_id == "ap-valid" && p.signature == "sig-ok");
            Box::pin(async move {
                if ok {
                    Ok(())
                } else {
                    Err(NgcErrorInfo::new(
                        NgcErrorCode::PermissionDenied,
                        "missing approval",
                    ))
                }
            })
        }
    }

    let backend = Arc::new(DryRunAwareBackend {
        saw_dry_run: AtomicBool::new(false),
        saw_live: AtomicBool::new(false),
    });
    let authorizer = Arc::new(StrictApprovalAuthorizer {
        verify_calls: AtomicU32::new(0),
    });
    let svc = NgcPeerService::with_components(
        permissive_peer_config(true),
        Arc::clone(&backend),
        Arc::new(StaticPeerVerifier::default()),
        Arc::clone(&authorizer),
        Arc::new(NoopPeerReceiptHook),
    );
    let scope = CallScope::for_test(Instant::now() + Duration::from_secs(10));

    // 1. dry_run=true with approval=None skips verify_approval and returns OutcomeDryRun.
    let dry_resp = gap_ngc_sdk::connector::Connector::mutate(
        &svc,
        MutateRequest {
            ctx: Some(make_ctx("acme", 1, vec!["agg"])),
            operation: "orders_create".to_owned(),
            dry_run: true,
            approval: None,
            ..Default::default()
        },
        scope.clone(),
    )
    .await
    .expect("dry_run=true without approval must succeed");
    assert_eq!(dry_resp.outcome, MutationOutcome::OutcomeDryRun as i32);
    assert!(backend.saw_dry_run.load(Ordering::SeqCst));
    assert_eq!(authorizer.verify_calls.load(Ordering::SeqCst), 0);

    // 2. dry_run=true with an invalid attached ApprovalProof still rejects.
    let bad_dry = gap_ngc_sdk::connector::Connector::mutate(
        &svc,
        MutateRequest {
            ctx: Some(make_ctx("acme", 1, vec!["agg"])),
            operation: "orders_create".to_owned(),
            dry_run: true,
            approval: Some(ApprovalProof {
                approval_id: "ap-forged".to_owned(),
                decided_by: "admin".to_owned(),
                signature: "bad".to_owned(),
                ..Default::default()
            }),
            ..Default::default()
        },
        scope.clone(),
    )
    .await
    .expect_err("forged approval on dry_run must still fail");
    assert_eq!(bad_dry.code, NgcErrorCode::PermissionDenied);
    assert_eq!(authorizer.verify_calls.load(Ordering::SeqCst), 1);

    // 3. dry_run=false with approval=None fails closed.
    let live_err = gap_ngc_sdk::connector::Connector::mutate(
        &svc,
        MutateRequest {
            ctx: Some(make_ctx("acme", 1, vec!["agg"])),
            operation: "orders_create".to_owned(),
            dry_run: false,
            approval: None,
            ..Default::default()
        },
        scope,
    )
    .await
    .expect_err("live mutate without approval must fail");
    assert_eq!(live_err.code, NgcErrorCode::PermissionDenied);
    assert!(!backend.saw_live.load(Ordering::SeqCst));
}

// spec: FED-011, VEC-008
#[tokio::test]
async fn subgraph_query_propagates_consistent_authorizer_embedding_space_and_rejects_conflicts() {
    struct SpaceResolvingAuthorizer {
        spaces: BTreeMap<String, Option<String>>,
    }
    impl PeerPolicyAuthorizer for SpaceResolvingAuthorizer {
        fn authorize<'a>(
            &'a self,
            _peer: &'a AuthenticatedPeer,
            _action: PeerAction,
            operation: &'a str,
            _ctx: &'a InboundPeerContext,
        ) -> BoxFuture<'a, NgcResult<PeerAuthzDecision>> {
            let space = self.spaces.get(operation).cloned().flatten();
            let tainted = operation == "tainted_op";
            Box::pin(async move {
                Ok(PeerAuthzDecision {
                    allowed: true,
                    tainted_dataflow: tainted,
                    embedding_space: space,
                    effective_scopes: vec!["ngc:read".to_owned()],
                })
            })
        }
    }

    let backend = Arc::new(RecordingBackend::new(7));
    let authorizer = Arc::new(SpaceResolvingAuthorizer {
        spaces: BTreeMap::from([
            (
                "peer_a_search".to_owned(),
                Some("secret_authorizer_space".to_owned()),
            ),
            ("tainted_op".to_owned(), None),
            ("peer_b_search".to_owned(), Some("other_space".to_owned())),
        ]),
    });
    let svc = NgcPeerService::with_components(
        permissive_peer_config(true),
        Arc::clone(&backend),
        Arc::new(StaticPeerVerifier::default()),
        authorizer,
        Arc::new(NoopPeerReceiptHook),
    );

    // 1. Consistent resolved space (`Some("secret_authorizer_space")` + `None`) propagates to `execute_subgraph_query`.
    let mut args = Struct::default();
    args.fields.insert(
        "subqueries".to_owned(),
        gap_ngc_sdk::error::json_to_prost_value(&json!([
            { "operation": "peer_a_search", "arguments": {} },
            { "operation": "tainted_op", "arguments": {} }
        ])),
    );
    let mut stream = gap_ngc_sdk::connector::Connector::query(
        &svc,
        QueryRequest {
            ctx: Some(make_ctx("acme", 1, vec!["agg"])),
            operation: ANN_PEER_SUBGRAPH_QUERY.to_owned(),
            arguments: Some(args),
            ..Default::default()
        },
        CallScope::for_test(Instant::now() + Duration::from_secs(10)),
    )
    .await
    .expect("consistent subgraph_query succeeds");
    while let Some(item) = stream.next().await {
        let _ = item.expect("chunk");
    }
    let recorded = backend.recorded_contexts.lock().expect("lock").clone();
    assert_eq!(recorded.len(), 1);
    assert_eq!(
        recorded[0].embedding_space.as_deref(),
        Some("secret_authorizer_space")
    );
    assert!(recorded[0].tainted_dataflow);

    // 2. Conflicting authorizer-resolved `embedding_space` values across subqueries fail closed with PermissionDenied.
    let mut conflict_args = Struct::default();
    conflict_args.fields.insert(
        "subqueries".to_owned(),
        gap_ngc_sdk::error::json_to_prost_value(&json!([
            { "operation": "peer_a_search", "arguments": {} },
            { "operation": "peer_b_search", "arguments": {} }
        ])),
    );
    let err = gap_ngc_sdk::connector::Connector::query(
        &svc,
        QueryRequest {
            ctx: Some(make_ctx("acme", 1, vec!["agg"])),
            operation: ANN_PEER_SUBGRAPH_QUERY.to_owned(),
            arguments: Some(conflict_args),
            ..Default::default()
        },
        CallScope::for_test(Instant::now() + Duration::from_secs(10)),
    )
    .await
    .err()
    .expect("conflicting authorizer embedding_space must fail closed");
    assert_eq!(err.code, NgcErrorCode::PermissionDenied);
    assert_eq!(backend.subgraph_calls.load(Ordering::Acquire), 1);
}

// spec: FED-008, SEC-011, INV-15
#[tokio::test]
async fn fed_008_sec_011_inv_15_sanitize_strips_wrapped_b64_and_vtab_bearer_tokens() {
    let backend = Arc::new(RecordingBackend::new(7));
    let mut spiffe_bindings = BTreeMap::new();
    spiffe_bindings.insert(
        "spiffe://cluster.local/ns/gap/sa/peer-acme".to_owned(),
        ("acme".to_owned(), vec!["ngc:read".to_owned()]),
    );
    let verifier = Arc::new(StaticPeerVerifier {
        spiffe_bindings,
        require_mtls: true,
        ..StaticPeerVerifier::default()
    });
    let mut cfg = permissive_peer_config(true);
    cfg.require_client_cert = true;
    cfg.allow_insecure_no_auth = false;

    let svc = NgcPeerService::with_components(
        cfg,
        Arc::clone(&backend),
        verifier,
        Arc::new(AllowAllAuthorizer),
        Arc::new(NoopPeerReceiptHook),
    );

    let payloads = [
        (
            "x-wrapped-note",
            "token:eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln",
        ),
        (
            "x-prefixed-note",
            "jwt=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln",
        ),
        (
            "x-dot-wrapped-note",
            "v1.eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln.end",
        ),
        (
            "x-leading-space-b64-note",
            "IHsiYWxnIjoiSFMyNTYifQ.eyJzdWIiOiIxIn0.c2ln",
        ),
        ("x-vtab-note", "Bearer\x0Bexchanged-sts-token"),
        ("x-ff-note", "Bearer\x0Cexchanged-sts-token"),
    ];

    let mut ctx = make_ctx("acme", 1, vec!["agg"]);
    let principal = ctx.principal.as_mut().expect("principal");
    for (k, v) in payloads {
        principal.attributes.insert(k.to_owned(), v.to_owned());
    }
    principal
        .attributes
        .insert("x-benign-attr".to_owned(), "v1.not-a-jwt.ok".to_owned());

    let mut scope = CallScope::for_test(Instant::now() + Duration::from_secs(10));
    scope.tenant_id = "acme".to_owned();
    for (k, v) in payloads {
        scope.metadata.insert(k.to_owned(), v.to_owned());
    }
    scope
        .metadata
        .insert("x-benign-meta".to_owned(), "corr-123".to_owned());

    let tls = PeerTlsEvidence {
        chain_verified: true,
        san_uris: vec!["spiffe://cluster.local/ns/gap/sa/peer-acme".to_owned()],
        subject_dn: None,
        sha256_thumbprint: None,
    };
    let mut stream = with_peer_tls_evidence(
        Some(tls),
        gap_ngc_sdk::connector::Connector::query(
            &svc,
            QueryRequest {
                ctx: Some(ctx),
                operation: "users_list".to_owned(),
                ..Default::default()
            },
            scope,
        ),
    )
    .await
    .expect("authenticated peer query");
    while let Some(item) = stream.next().await {
        let _ = item.expect("chunk ok");
    }

    let recorded = backend.recorded_contexts.lock().expect("lock");
    let inbound = recorded.last().expect("recorded InboundPeerContext");
    let fwd_attrs = &inbound
        .forwarded_ctx
        .principal
        .as_ref()
        .expect("forwarded principal")
        .attributes;

    for (k, v) in payloads {
        assert!(
            !inbound.sanitized_metadata.contains_key(k),
            "credential payload leaked into sanitized_metadata[{k}]={v:?}: {:?}",
            inbound.sanitized_metadata
        );
        assert!(
            !fwd_attrs.contains_key(k),
            "credential payload leaked into forwarded_ctx.principal.attributes[{k}]={v:?}: {fwd_attrs:?}"
        );
    }
    assert_eq!(
        inbound
            .sanitized_metadata
            .get("x-benign-meta")
            .map(String::as_str),
        Some("corr-123")
    );
    assert_eq!(
        fwd_attrs.get("x-benign-attr").map(String::as_str),
        Some("v1.not-a-jwt.ok")
    );
}

// spec: FED-008, SEC-011, INV-15
#[tokio::test]
async fn fed_008_sec_011_inv_15_sanitize_scrubs_alg_none_wrapped_eq_delim_nbsp_and_principal_id() {
    let backend = Arc::new(RecordingBackend::new(7));
    let mut cfg = permissive_peer_config(true);
    cfg.allow_insecure_no_auth = true;
    cfg.require_client_cert = false;

    let svc = NgcPeerService::with_components(
        cfg,
        Arc::clone(&backend),
        Arc::new(StaticPeerVerifier::default()),
        Arc::new(AllowAllAuthorizer),
        Arc::new(NoopPeerReceiptHook),
    );

    let adv_tokens = [
        (
            "x-alg-none-wrapped",
            "v1.eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0..end",
        ),
        (
            "x-jwt-eq-suffix",
            "jwt=eyJhbGciOiJIUzI1NiJ9.e30.c2lnbmF0dXJl=1",
        ),
        (
            "x-alg-none-trailing",
            "eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0.",
        ),
        ("x-bearer-nbsp", "Bearer\u{00A0}secret_nbsp_token"),
    ];

    // Verify start_task never forwards any adversarial token in `forwarded_ctx.principal.id`,
    // `forwarded_ctx.principal.delegation_chain`, `forwarded_ctx.principal.attributes`,
    // `peer.subject`, or `sanitized_metadata`.
    for (label, token) in adv_tokens {
        let mut ctx = make_ctx("acme", 1, vec!["agg"]);
        let principal = ctx.principal.as_mut().expect("principal");
        principal.id = token.to_owned();
        principal.delegation_chain = vec![token.to_owned(), "agent:safe-1".to_owned()];
        principal
            .attributes
            .insert(label.to_owned(), token.to_owned());
        principal
            .attributes
            .insert("x-benign-attr".to_owned(), "v1.not-a-jwt.ok".to_owned());

        let mut scope = CallScope::for_test(Instant::now() + Duration::from_secs(10));
        scope.tenant_id = "acme".to_owned();
        scope.metadata.insert(label.to_owned(), token.to_owned());
        scope
            .metadata
            .insert("x-benign-meta".to_owned(), "v1.not-a-jwt.ok".to_owned());

        let _status = gap_ngc_sdk::connector::Connector::start_task(
            &svc,
            StartTaskRequest {
                ctx: Some(ctx),
                operation: "users_list".to_owned(),
                ..Default::default()
            },
            scope,
        )
        .await
        .expect("start_task ok");

        let recorded = backend.recorded_contexts.lock().expect("lock");
        let inbound = recorded.last().expect("recorded InboundPeerContext");
        let fwd_p = inbound
            .forwarded_ctx
            .principal
            .as_ref()
            .expect("forwarded principal");
        assert!(
            fwd_p.id.is_empty(),
            "{label}: forwarded_ctx.principal.id leaked token: {:?}",
            fwd_p.id
        );
        assert_eq!(fwd_p.delegation_chain, vec!["agent:safe-1".to_owned()]);
        assert!(!fwd_p.attributes.contains_key(label));
        assert_eq!(
            fwd_p.attributes.get("x-benign-attr").map(String::as_str),
            Some("v1.not-a-jwt.ok")
        );
        assert!(
            !inbound.sanitized_metadata.contains_key(label),
            "{label}: sanitized_metadata leaked token: {:?}",
            inbound.sanitized_metadata
        );
        assert_eq!(
            inbound
                .sanitized_metadata
                .get("x-benign-meta")
                .map(String::as_str),
            Some("v1.not-a-jwt.ok")
        );
        let peer = inbound.peer.as_ref().expect("peer");
        assert_eq!(
            peer.subject, "insecure-dev-peer",
            "{label}: peer.subject leaked token: {:?}",
            peer.subject
        );
        assert_eq!(peer.delegation_chain, vec!["agent:safe-1".to_owned()]);
    }
}

// spec: FED-008, SEC-011, INV-15
#[tokio::test]
async fn fed_008_sec_011_inv_15_inbound_scrubs_credentials_from_call_context_idempotency_key() {
    let backend = Arc::new(RecordingBackend::new(7));
    let mut cfg = permissive_peer_config(true);
    cfg.allow_insecure_no_auth = true;
    cfg.require_client_cert = false;

    let svc = NgcPeerService::with_components(
        cfg,
        Arc::clone(&backend),
        Arc::new(StaticPeerVerifier::default()),
        Arc::new(AllowAllAuthorizer),
        Arc::new(NoopPeerReceiptHook),
    );

    let secret_idem_cases = [
        "Bearer secret-idem-jwt-12345",
        "Bearer \"tok1 tok2\"",
        "Bearer\u{2003}em-space-secret",
        "eyJhbGciOiJkaXIiLCJlbmMiOiJBMTI4R0NNIn0..iv1234.cipher1234.tag1234",
        "v1_eyJ0eXAiOiJKV1QifQ==.eyJzdWIiOiIxIn0.c2ln",
    ];

    for raw_idem in secret_idem_cases {
        let mut ctx = make_ctx("acme", 1, vec!["agg"]);
        ctx.idempotency_key = raw_idem.to_owned();
        let mut scope = CallScope::for_test(Instant::now() + Duration::from_secs(10));
        scope.tenant_id = "acme".to_owned();

        let mut stream = gap_ngc_sdk::connector::Connector::query(
            &svc,
            QueryRequest {
                ctx: Some(ctx),
                operation: "users_list".to_owned(),
                ..Default::default()
            },
            scope,
        )
        .await
        .expect("query succeeds with scrubbed idempotency_key");
        while let Some(item) = stream.next().await {
            let _ = item.expect("chunk ok");
        }

        let recorded = backend.recorded_contexts.lock().expect("lock");
        let inbound = recorded.last().expect("recorded InboundPeerContext");
        assert!(
            inbound.idempotency_key.is_empty(),
            "InboundPeerContext.idempotency_key leaked `{raw_idem}`: {:?}",
            inbound.idempotency_key
        );
        assert!(
            inbound.forwarded_ctx.idempotency_key.is_empty(),
            "forwarded_ctx.idempotency_key leaked `{raw_idem}`: {:?}",
            inbound.forwarded_ctx.idempotency_key
        );
    }

    // Benign idempotency_key is preserved unchanged.
    let mut benign_ctx = make_ctx("acme", 1, vec!["agg"]);
    benign_ctx.idempotency_key = "idem-safe-001".to_owned();
    let mut scope = CallScope::for_test(Instant::now() + Duration::from_secs(10));
    scope.tenant_id = "acme".to_owned();
    let mut stream = gap_ngc_sdk::connector::Connector::query(
        &svc,
        QueryRequest {
            ctx: Some(benign_ctx),
            operation: "users_list".to_owned(),
            ..Default::default()
        },
        scope,
    )
    .await
    .expect("query succeeds with benign idempotency_key");
    while let Some(item) = stream.next().await {
        let _ = item.expect("chunk ok");
    }
    let recorded = backend.recorded_contexts.lock().expect("lock");
    let inbound = recorded.last().expect("recorded InboundPeerContext");
    assert_eq!(inbound.idempotency_key, "idem-safe-001");
    assert_eq!(inbound.forwarded_ctx.idempotency_key, "idem-safe-001");
}

// spec: SEC-011, SEC-041, INV-15
#[tokio::test]
async fn sec_011_sec_041_inv_15_inbound_peer_scrubs_non_bearer_secrets() {
    let backend = Arc::new(RecordingBackend::new(7));
    let mut cfg = permissive_peer_config(true);
    cfg.allow_insecure_no_auth = true;
    cfg.require_client_cert = false;

    let svc = NgcPeerService::with_components(
        cfg,
        Arc::clone(&backend),
        Arc::new(StaticPeerVerifier::default()),
        Arc::new(AllowAllAuthorizer),
        Arc::new(NoopPeerReceiptHook),
    );

    let secret_cases = [
        ("aws_akia", "AKIAIOSFODNN7EXAMPLE"),
        ("github_pat", "ghp_1234567890abcdef1234567890abcdef1234"),
        ("openai_sk", "sk-proj_1234567890abcdef1234"),
        ("slack_xoxb", "xoxb-123456789012-1234567890123-abcdef"),
        (
            "url_userinfo",
            "https://u:pw@host -----BEGIN PRIVATE KEY-----",
        ),
        ("pem_lower", "-----begin private key-----"),
        (
            "long_prefix_jwt",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAeyJhbGciOiJFZERTQSIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyMSIsInNjb3BlIjoiYWRtaW4ifQ.c2lnbmF0dXJlMTIz",
        ),
    ];

    for (label, secret) in secret_cases {
        let mut ctx = make_ctx("acme", 1, vec!["agg"]);
        ctx.idempotency_key = secret.to_owned();
        ctx.principal = Some(Principal {
            id: secret.to_owned(),
            kind: PrincipalKind::Human as i32,
            delegation_chain: vec![secret.to_owned(), "agent:safe-1".to_owned()],
            scopes: vec![secret.to_owned(), "read:orders".to_owned()],
            attributes: std::collections::HashMap::from([
                ("note".to_owned(), secret.to_owned()),
                ("safe_attr".to_owned(), "ok".to_owned()),
            ]),
        });

        let mut scope = CallScope::for_test(Instant::now() + Duration::from_secs(10));
        scope.tenant_id = "acme".to_owned();
        scope
            .metadata
            .insert("x-trace-note".to_owned(), secret.to_owned());
        scope
            .metadata
            .insert("x-benign".to_owned(), "trace-ok".to_owned());

        let mut stream = gap_ngc_sdk::connector::Connector::query(
            &svc,
            QueryRequest {
                ctx: Some(ctx),
                operation: "users_list".to_owned(),
                ..Default::default()
            },
            scope,
        )
        .await
        .expect("query succeeds with scrubbed non-bearer secrets");
        while let Some(item) = stream.next().await {
            let _ = item.expect("chunk ok");
        }

        let recorded = backend.recorded_contexts.lock().expect("lock");
        let inbound = recorded.last().expect("recorded InboundPeerContext");
        assert!(
            inbound.idempotency_key.is_empty(),
            "{label}: leaked idempotency_key: {:?}",
            inbound.idempotency_key
        );
        assert!(
            inbound.forwarded_ctx.idempotency_key.is_empty(),
            "{label}: leaked forwarded_ctx.idempotency_key"
        );
        assert!(
            !inbound.sanitized_metadata.contains_key("x-trace-note"),
            "{label}: leaked x-trace-note in sanitized_metadata: {:?}",
            inbound.sanitized_metadata
        );
        assert_eq!(
            inbound
                .sanitized_metadata
                .get("x-benign")
                .map(String::as_str),
            Some("trace-ok")
        );
        let p = inbound
            .forwarded_ctx
            .principal
            .as_ref()
            .expect("sanitized principal");
        assert!(p.id.is_empty(), "{label}: leaked principal.id");
        assert_eq!(p.delegation_chain, vec!["agent:safe-1".to_owned()]);
        assert_eq!(p.scopes, vec!["read:orders".to_owned()]);
        assert!(
            !p.attributes.contains_key("note"),
            "{label}: leaked note attr"
        );
        assert_eq!(
            p.attributes.get("safe_attr").map(String::as_str),
            Some("ok")
        );
    }
}

// spec: INV-02, SEC-041, FED-008
#[tokio::test]
async fn fed_008_inv_02_inbound_peer_query_jose_whitespace_scan_is_linear_time() {
    let backend = Arc::new(RecordingBackend::new(7));
    let mut cfg = permissive_peer_config(true);
    cfg.allow_insecure_no_auth = true;
    cfg.require_client_cert = false;

    let svc = NgcPeerService::with_components(
        cfg,
        Arc::clone(&backend),
        Arc::new(StaticPeerVerifier::default()),
        Arc::new(AllowAllAuthorizer),
        Arc::new(NoopPeerReceiptHook),
    );

    let dos_payload = format!("{}.bb.cc", "ICAg".repeat(16_000));
    let padded_jwt = format!(
        "{}IHsiYWxnIjoiSFMyNTYifQ.eyJzdWIiOiIxIn0.c2lnX3BhZGRlZA",
        "ICAg".repeat(64)
    );

    let mut ctx = make_ctx("acme", 1, vec!["agg"]);
    ctx.principal = Some(Principal {
        id: "agent:ok".to_owned(),
        kind: PrincipalKind::Agent as i32,
        attributes: std::collections::HashMap::from([
            ("ws".to_owned(), dos_payload.clone()),
            ("leaked_jwt".to_owned(), padded_jwt.clone()),
        ]),
        ..Principal::default()
    });

    let mut scope = CallScope::for_test(Instant::now() + Duration::from_secs(10));
    scope.tenant_id = "acme".to_owned();
    scope
        .metadata
        .insert("x-benign-ws".to_owned(), dos_payload.clone());
    scope.metadata.insert("x-padded-jwt".to_owned(), padded_jwt);

    let start = Instant::now();
    let mut stream = gap_ngc_sdk::connector::Connector::query(
        &svc,
        QueryRequest {
            ctx: Some(ctx),
            operation: "users_list".to_owned(),
            ..Default::default()
        },
        scope,
    )
    .await
    .expect("query succeeds in linear time");
    while let Some(item) = stream.next().await {
        let _ = item.expect("chunk ok");
    }
    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_millis(500),
        "NgcPeerService::query took {elapsed:?} (> 500ms linear budget)"
    );

    let recorded = backend.recorded_contexts.lock().expect("lock");
    let inbound = recorded.last().expect("recorded InboundPeerContext");
    assert_eq!(
        inbound
            .sanitized_metadata
            .get("x-benign-ws")
            .map(String::as_str),
        Some(dos_payload.as_str())
    );
    assert!(!inbound.sanitized_metadata.contains_key("x-padded-jwt"));
    let p = inbound
        .forwarded_ctx
        .principal
        .as_ref()
        .expect("forwarded principal");
    assert_eq!(
        p.attributes.get("ws").map(String::as_str),
        Some(dos_payload.as_str())
    );
    assert!(!p.attributes.contains_key("leaked_jwt"));
}

// spec: FED-011, REC-003
#[tokio::test]
async fn fed_011_rec_003_query_stream_error_omits_peer_receipt_over_grpc_and_http() {
    use gap_ngc_sdk::core::ServerCore;

    #[derive(Clone, Copy)]
    enum StreamMode {
        ImmediateErr,
        MidStreamErr,
        Success,
    }

    struct ModeBackend {
        mode: Mutex<StreamMode>,
    }

    impl NgcPeerBackend for ModeBackend {
        fn current_snapshot_generation(&self) -> Option<u64> {
            Some(7)
        }

        fn operation_desc_hash(&self, _operation: &str) -> Option<String> {
            Some("a".repeat(64))
        }

        fn describe<'a>(
            &'a self,
            _ctx: &'a InboundPeerContext,
            _req: DescribeRequest,
        ) -> BoxFuture<'a, NgcResult<DescribeResponse>> {
            Box::pin(async { Ok(DescribeResponse::default()) })
        }

        fn execute_query_single<'a>(
            &'a self,
            _ctx: &'a InboundPeerContext,
            _req: QueryRequest,
        ) -> BoxFuture<'a, NgcResult<BoxStream<QueryResponse>>> {
            let mode = *self.mode.lock().expect("lock");
            Box::pin(async move {
                let mut row = Struct::default();
                row.fields.insert(
                    "id".to_owned(),
                    Value {
                        kind: Some(Kind::StringValue("row-1".to_owned())),
                    },
                );
                let row_chunk = QueryResponse {
                    chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                        foreach_index: 0,
                        rows: vec![row],
                        last_for_index: false,
                        error: None,
                    })),
                };
                let complete_chunk = QueryResponse {
                    chunk: Some(query_response::Chunk::Complete(Complete {
                        next_cursor: String::new(),
                        truncated: false,
                        rows_total: 1,
                        upstream_calls: 1,
                        latency_us: 5,
                    })),
                };
                let items: Vec<NgcResult<QueryResponse>> = match mode {
                    StreamMode::ImmediateErr => vec![Err(NgcErrorInfo::new(
                        NgcErrorCode::NotFound,
                        "immediate stream failure",
                    ))],
                    StreamMode::MidStreamErr => vec![
                        Ok(row_chunk),
                        Err(NgcErrorInfo::new(
                            NgcErrorCode::Internal,
                            "mid-stream failure",
                        )),
                    ],
                    StreamMode::Success => vec![Ok(row_chunk), Ok(complete_chunk)],
                };
                Ok(Box::pin(stream::iter(items)) as BoxStream<QueryResponse>)
            })
        }

        fn execute_query_batch<'a>(
            &'a self,
            _ctx: &'a InboundPeerContext,
            _operation: &'a str,
            _base_req: &'a QueryRequest,
            inputs: Vec<serde_json::Map<String, serde_json::Value>>,
        ) -> BoxFuture<'a, NgcResult<PeerBatchQueryResult>> {
            Box::pin(async move {
                Ok(PeerBatchQueryResult {
                    per_input_rows: vec![Ok(Vec::new()); inputs.len()],
                    upstream_calls: 1,
                    truncated: false,
                })
            })
        }

        fn mutate<'a>(
            &'a self,
            _ctx: &'a InboundPeerContext,
            _req: MutateRequest,
        ) -> BoxFuture<'a, NgcResult<MutateResponse>> {
            Box::pin(async { Ok(MutateResponse::default()) })
        }

        fn subscribe<'a>(
            &'a self,
            _ctx: &'a InboundPeerContext,
            _req: SubscribeRequest,
        ) -> BoxFuture<'a, NgcResult<BoxStream<Event>>> {
            Box::pin(async { Ok(Box::pin(stream::empty()) as BoxStream<Event>) })
        }

        fn start_task<'a>(
            &'a self,
            _ctx: &'a InboundPeerContext,
            _req: StartTaskRequest,
        ) -> BoxFuture<'a, NgcResult<TaskStatus>> {
            Box::pin(async { Ok(TaskStatus::default()) })
        }

        fn get_task<'a>(
            &'a self,
            _ctx: &'a InboundPeerContext,
            _req: GetTaskRequest,
        ) -> BoxFuture<'a, NgcResult<TaskStatus>> {
            Box::pin(async { Ok(TaskStatus::default()) })
        }

        fn cancel_task<'a>(
            &'a self,
            _ctx: &'a InboundPeerContext,
            _req: CancelTaskRequest,
        ) -> BoxFuture<'a, NgcResult<TaskStatus>> {
            Box::pin(async { Ok(TaskStatus::default()) })
        }

        fn watch_task<'a>(
            &'a self,
            _ctx: &'a InboundPeerContext,
            _req: WatchTaskRequest,
        ) -> BoxFuture<'a, NgcResult<BoxStream<TaskStatus>>> {
            Box::pin(async { Ok(Box::pin(stream::empty()) as BoxStream<TaskStatus>) })
        }

        fn sketch<'a>(
            &'a self,
            _ctx: &'a InboundPeerContext,
            _req: SketchRequest,
        ) -> BoxFuture<'a, NgcResult<SketchResponse>> {
            Box::pin(async { Ok(SketchResponse::default()) })
        }

        fn health<'a>(&'a self, _req: HealthRequest) -> BoxFuture<'a, NgcResult<HealthResponse>> {
            Box::pin(async { Ok(HealthResponse::default()) })
        }

        fn explain<'a>(
            &'a self,
            _ctx: &'a InboundPeerContext,
            _req: QueryRequest,
        ) -> BoxFuture<'a, NgcResult<ExplainResponse>> {
            Box::pin(async { Ok(ExplainResponse::default()) })
        }

        fn build_receipt(
            &self,
            _ctx: &InboundPeerContext,
            _operation: &str,
            result_hash: &str,
        ) -> Option<GapPeerReceipt> {
            Some(GapPeerReceipt {
                peer_node_id: "peer-b".to_owned(),
                peer_spec_hash: "a".repeat(64),
                peer_policy_version_hex: "01".repeat(32),
                peer_audit_record_hash: "c".repeat(64),
                peer_result_hash: result_hash.to_owned(),
                signature: Some("sig-ed25519".to_owned()),
            })
        }
    }

    let backend = Arc::new(ModeBackend {
        mode: Mutex::new(StreamMode::ImmediateErr),
    });
    let receipt_hook = Arc::new(RecordingReceiptHook::default());
    let svc = NgcPeerService::with_components(
        permissive_peer_config(true),
        Arc::clone(&backend),
        Arc::new(StaticPeerVerifier::default()),
        Arc::new(AllowAllAuthorizer),
        Arc::clone(&receipt_hook),
    );
    let core = Arc::new(ServerCore::new(svc, ServerConfig::default()));
    let app = gap_ngc_sdk::http::router(Arc::clone(&core));
    let (grpc_client, _grpc_task) = in_memory_grpc(Arc::clone(&core));
    let g_meta_in = BTreeMap::from([(HDR_REQUEST_PEER_RECEIPT.to_owned(), "true".to_owned())]);

    for (label, mode, expect_ok_prefix) in [
        ("immediate_err", StreamMode::ImmediateErr, false),
        ("mid_stream_err", StreamMode::MidStreamErr, true),
    ] {
        *backend.mode.lock().expect("lock") = mode;

        // 1. HTTP /gap/ngc/v1/Query must NOT emit x-gap-peer-receipt or record a receipt.
        let req_body = serde_json::to_vec(&json!({
            "ctx": { "tenantId": "acme", "hopCount": 1, "remainingCostUnits": 100, "tracePath": ["agg"] },
            "operation": "users_list"
        }))
        .expect("json");
        let http_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/gap/ngc/v1/Query")
                    .header("content-type", "application/json")
                    .header(HDR_REQUEST_PEER_RECEIPT, "true")
                    .body(Body::from(req_body))
                    .expect("req"),
            )
            .await
            .expect("http response");
        assert!(
            !http_resp.headers().contains_key("x-gap-peer-receipt"),
            "{label}: HTTP Query must not emit x-gap-peer-receipt on stream error"
        );
        let body_bytes = http_resp
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes();
        let body_str = String::from_utf8(body_bytes.to_vec()).expect("utf8");
        let lines: Vec<&str> = body_str.lines().collect();
        if expect_ok_prefix {
            assert_eq!(lines.len(), 2, "{label}: expected prefix row + error line");
            assert!(lines[1].contains("\"error\""), "{label}: {lines:?}");
        } else {
            assert_eq!(lines.len(), 1, "{label}: expected single error line");
            assert!(lines[0].contains("\"error\""), "{label}: {lines:?}");
        }
        assert!(
            receipt_hook.receipts.lock().expect("lock").is_empty(),
            "{label}: HTTP stream error must not record receipt"
        );

        // 2. gRPC Query must NOT emit x-gap-peer-receipt or record a receipt.
        let (mut g_stream, q_meta) = grpc_client
            .query_with_metadata_and_response_metadata(
                QueryRequest {
                    ctx: Some(make_ctx("acme", 1, vec!["agg"])),
                    operation: "users_list".to_owned(),
                    ..Default::default()
                },
                &g_meta_in,
            )
            .await
            .expect("grpc stream opens");
        assert!(
            !q_meta.contains_key("x-gap-peer-receipt"),
            "{label}: gRPC Query must not emit x-gap-peer-receipt on stream error: {q_meta:?}"
        );
        let mut ok_count = 0usize;
        let mut saw_err = false;
        while let Some(item) = g_stream.next().await {
            match item {
                Ok(_) => ok_count += 1,
                Err(_) => saw_err = true,
            }
        }
        assert!(saw_err, "{label}: gRPC stream must yield Err");
        assert_eq!(
            ok_count,
            usize::from(expect_ok_prefix),
            "{label}: unexpected ok_count"
        );
        assert!(
            receipt_hook.receipts.lock().expect("lock").is_empty(),
            "{label}: gRPC stream error must not record receipt"
        );
    }

    // 3. Successful query on the same service still generates and emits x-gap-peer-receipt.
    *backend.mode.lock().expect("lock") = StreamMode::Success;
    let ok_body = serde_json::to_vec(&json!({
        "ctx": { "tenantId": "acme", "hopCount": 1, "remainingCostUnits": 100, "tracePath": ["agg"] },
        "operation": "users_list"
    }))
    .expect("json");
    let http_ok = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/gap/ngc/v1/Query")
                .header("content-type", "application/json")
                .header(HDR_REQUEST_PEER_RECEIPT, "true")
                .body(Body::from(ok_body))
                .expect("req"),
        )
        .await
        .expect("http ok");
    assert!(http_ok.headers().contains_key("x-gap-peer-receipt"));

    let (mut g_ok_stream, g_ok_meta) = grpc_client
        .query_with_metadata_and_response_metadata(
            QueryRequest {
                ctx: Some(make_ctx("acme", 1, vec!["agg"])),
                operation: "users_list".to_owned(),
                ..Default::default()
            },
            &g_meta_in,
        )
        .await
        .expect("grpc ok");
    while let Some(item) = g_ok_stream.next().await {
        let _ = item.expect("chunk ok");
    }
    assert!(g_ok_meta.contains_key("x-gap-peer-receipt"));
    assert_eq!(receipt_hook.receipts.lock().expect("lock").len(), 2);
}

// spec: FED-001
#[tokio::test]
async fn fed_001_subgraph_query_with_foreach_returns_invalid_argument_never_not_found() {
    let backend = Arc::new(RecordingBackend::new(7));
    let svc = NgcPeerService::with_components(
        permissive_peer_config(true),
        Arc::clone(&backend),
        Arc::new(StaticPeerVerifier::default()),
        Arc::new(AllowAllAuthorizer),
        Arc::new(NoopPeerReceiptHook),
    );

    let mut args = Struct::default();
    args.fields.insert(
        "subqueries".to_owned(),
        gap_ngc_sdk::error::json_to_prost_value(&json!([
            { "operation": "users_list", "arguments": {} }
        ])),
    );

    let mut vs_vals = Struct::default();
    vs_vals.fields.insert(
        "id".to_owned(),
        Value {
            kind: Some(Kind::StringValue("k1".to_owned())),
        },
    );

    let err = gap_ngc_sdk::connector::Connector::query(
        &svc,
        QueryRequest {
            ctx: Some(make_ctx("acme", 1, vec!["agg"])),
            operation: ANN_PEER_SUBGRAPH_QUERY.to_owned(),
            arguments: Some(args),
            foreach: vec![VariableSet {
                index: 0,
                values: Some(vs_vals),
            }],
            ..Default::default()
        },
        CallScope::for_test(Instant::now() + Duration::from_secs(10)),
    )
    .await
    .err()
    .expect("subgraph_query with non-empty foreach must fail InvalidArgument");

    assert_eq!(err.code, NgcErrorCode::InvalidArgument);
    assert_eq!(backend.batch_calls.load(Ordering::Acquire), 0);
    assert_eq!(backend.subgraph_calls.load(Ordering::Acquire), 0);

    // Also verify HTTP /gap/ngc/v1/Query maps it to HTTP 400 InvalidArgument (not 404 NotFound).
    let core = svc.into_server_core(ServerConfig::default());
    let router = NgcPeerService::<
        RecordingBackend,
        StaticPeerVerifier,
        AllowAllAuthorizer,
        NoopPeerReceiptHook,
    >::http_router(core);
    let body = serde_json::to_vec(&json!({
        "ctx": { "tenantId": "acme", "hopCount": 1, "remainingCostUnits": 100, "tracePath": ["agg"] },
        "operation": ANN_PEER_SUBGRAPH_QUERY,
        "arguments": { "subqueries": [{ "operation": "users_list", "arguments": {} }] },
        "foreach": [{ "index": 0, "values": { "id": "k1" } }]
    }))
    .expect("json");
    let resp = router
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/gap/ngc/v1/Query")
                .header("content-type", "application/json")
                .body(Body::from(body))
                .expect("req"),
        )
        .await
        .expect("http resp");
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}
