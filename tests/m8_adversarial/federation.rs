//! Adversarial verification scenarios 10–12: Supergraph Federation (`FED-005`..`FED-010`,
//! `INV-04`, `INV-06`, `INV-18`, `INV-20`, `ING-052`, `SEC-001`, `SEC-011`).

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::http::StatusCode;
use futures_util::StreamExt;
use gap_core::clock::{ManualClock, Timestamp};
use gap_core::error::{ErrorCode, GapError, GapResult, NgcErrorCode};
use gap_core::ids::{BranchId, BranchUid, GroupId, TenantId};
use gap_core::joingraph::{
    JoinCardinality as CoreJoinCardinality, JoinEdge, JoinGraph, JoinKeyPair as CoreJoinKeyPair,
    JoinStatus, JoinStrategy,
};
use gap_core::snapshot::{
    BranchDescriptor, BranchLimits, BranchStatus, Capabilities as SnapCapabilities, CostHint,
    Endpoint, OpKind as SnapOpKind, OperationDescriptor as SnapOperationDescriptor,
    Protocol as SnapProtocol, SideEffect, SideEffectLevel, Snapshot, TrustTier,
};
use gap_core::traits::BoxFuture;
use gap_exec::join::{
    ForeachBatchFetcher, ForeachChunkOutput, JoinExecConfig, execute_foreach_join,
};
use gap_exec::mutate::{canonical_args_hash, sign_approval_proof_v2};
use gap_ngc_peer::context::prepare_peer_call_context;
use gap_ngc_peer::transport::HttpPeerTransport;
use gap_ngc_peer::{PeerConnector, PeerConnectorConfig};
use gap_ngc_sdk::connector::{BoxStream, CallScope, Connector, NgcResult};
use gap_ngc_sdk::core::{ServerConfig, ServerCore};
use gap_ngc_sdk::error::{json_map_to_prost_struct, prost_struct_to_json_map};
use gap_ngc_sdk::peer::{
    AllowAllAuthorizer, FailClosedPeerVerifier, InboundPeerContext, NgcPeerBackend, NgcPeerConfig,
    NgcPeerService, NoopPeerReceiptHook, PeerBatchQueryResult, PeerTlsEvidence,
};
use gap_plan::join::{JoinFieldPlanRequest, plan_joins_for_fetch};
use gap_plan::pushdown::RequestedPushdown;
use gap_plan::{
    FederatedPlanLimits, Fetch, JoinKeyPair, JoinPlanStrategy, PeerCapabilityIndex, PlanNode,
    Pushdown, SelectionField, plan_federated_joins,
};
use gap_proto::NGC_WIRE_VERSION;
use gap_proto::ngc::v1::{
    CallContext, Capabilities, Complete, ConnectorDescription, DescribeRequest, DescribeResponse,
    Limits, OpKind, OperationDescriptor, Protocol, QueryRequest, QueryResponse, RowSetChunk,
    SideEffectHint, SketchRequest, SketchResponse, VariableSet, query_response,
};
use gap_sec::crypto::{blake3_hash, hex_encode};
use gap_server::assemble::{DefaultBranchFactory, ServerFile, assemble};
use gap_server::runtime_m8::resolve_state_dir;
use serde_json::{Map, Value, json};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use super::helpers::{
    AdvShopFactory, minimal_openapi_doc, post_json, post_mcp_json, post_peer_json, post_raw_bytes,
    setup_policies_dir,
};

struct HeaderSpyPeerBackend {
    captured_headers: Arc<Mutex<Vec<BTreeMap<String, String>>>>,
    batch_calls: Arc<Mutex<usize>>,
}

impl NgcPeerBackend for HeaderSpyPeerBackend {
    fn describe<'a>(
        &'a self,
        _ctx: &'a InboundPeerContext,
        _req: DescribeRequest,
    ) -> BoxFuture<'a, NgcResult<DescribeResponse>> {
        Box::pin(async {
            Ok(DescribeResponse {
                not_modified: false,
                description: Some(ConnectorDescription {
                    connector_id: "peer-eu".to_owned(),
                    connector_version: "1.0.0".to_owned(),
                    ngc_version: NGC_WIRE_VERSION.to_owned(),
                    protocol: Protocol::Custom as i32,
                    spec_hash: "aa".repeat(32),
                    capabilities: Some(Capabilities {
                        foreach_batch: true,
                        sketch: true,
                        ..Capabilities::default()
                    }),
                    limits: Some(Limits {
                        max_batch_size: 2,
                        max_in_flight: 16,
                        max_page_size: 100,
                        default_timeout_ms: 10_000,
                        max_response_bytes: 1_048_576,
                    }),
                    schema_sdl: "type Order { id: ID! } type Query { orders: [Order!]! }"
                        .to_owned(),
                    operations: vec![OperationDescriptor {
                        name: "orders".to_owned(),
                        kind: OpKind::Query as i32,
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
                        annotations: HashMap::new(),
                    }],
                    meta: None,
                    auth: None,
                }),
            })
        })
    }

    fn execute_query_single<'a>(
        &'a self,
        ctx: &'a InboundPeerContext,
        _req: QueryRequest,
    ) -> BoxFuture<'a, NgcResult<BoxStream<QueryResponse>>> {
        self.captured_headers
            .lock()
            .unwrap()
            .push(ctx.sanitized_metadata.clone());
        Box::pin(async {
            let mut m = Map::new();
            m.insert("id".to_owned(), json!("eu-ord-1"));
            Ok(Box::pin(futures_util::stream::iter(vec![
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
        *self.batch_calls.lock().unwrap() += 1;
        let per_input_rows = inputs
            .into_iter()
            .enumerate()
            .map(|(i, inp)| {
                let id_val = inp
                    .get("id")
                    .cloned()
                    .unwrap_or_else(|| json!(format!("eu-{i}")));
                let mut m = Map::new();
                m.insert("id".to_owned(), id_val);
                m.insert("eu_tag".to_owned(), json!("from-peer"));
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
}

struct PeerConnectorBatchFetcher {
    conn: Arc<PeerConnector<HttpPeerTransport>>,
    operation: String,
    keys: Vec<JoinKeyPair>,
}

impl ForeachBatchFetcher for PeerConnectorBatchFetcher {
    fn fetch_batch(
        &self,
        keys: Vec<Vec<Value>>,
    ) -> Pin<Box<dyn Future<Output = GapResult<ForeachChunkOutput>> + Send + '_>> {
        Box::pin(async move {
            let foreach: Vec<VariableSet> = keys
                .iter()
                .enumerate()
                .map(|(idx, tuple)| {
                    let mut m = Map::new();
                    for (pair, val) in self.keys.iter().zip(tuple.iter()) {
                        m.insert(pair.to.clone(), val.clone());
                    }
                    VariableSet {
                        index: u32::try_from(idx).unwrap_or(0),
                        values: Some(json_map_to_prost_struct(&m)),
                    }
                })
                .collect();
            let mut scope = CallScope::for_test(Instant::now() + Duration::from_secs(5));
            scope.tenant_id = "acme".to_owned();
            let mut strm = self
                .conn
                .query(
                    QueryRequest {
                        ctx: Some(CallContext {
                            tenant_id: "acme".to_owned(),
                            remaining_cost_units: 100,
                            ..CallContext::default()
                        }),
                        operation: self.operation.clone(),
                        foreach,
                        ..QueryRequest::default()
                    },
                    scope,
                )
                .await
                .map_err(|e| GapError::new(ErrorCode::BranchError, e.message()))?;
            let mut flat_rows = Vec::new();
            while let Some(item) = strm.next().await {
                let resp = item.map_err(|e| GapError::new(ErrorCode::BranchError, e.message()))?;
                if let Some(query_response::Chunk::Rows(chunk)) = resp.chunk {
                    for row in chunk.rows {
                        flat_rows.push(Value::Object(prost_struct_to_json_map(&row)));
                    }
                }
            }
            let rhs_key_fields: Vec<String> = self.keys.iter().map(|k| k.to.clone()).collect();
            Ok(ForeachChunkOutput::flat(flat_rows, rhs_key_fields, None))
        })
    }
}

struct AdvJoinPeerConnector {
    desc: ConnectorDescription,
    rows: Vec<Value>,
    sketch_keys: Vec<String>,
    sketch_exact: bool,
}

impl Connector for AdvJoinPeerConnector {
    async fn describe(
        &self,
        _req: DescribeRequest,
        _scope: CallScope,
    ) -> NgcResult<DescribeResponse> {
        Ok(DescribeResponse {
            not_modified: false,
            description: Some(self.desc.clone()),
        })
    }

    async fn query(
        &self,
        _req: QueryRequest,
        _scope: CallScope,
    ) -> NgcResult<BoxStream<QueryResponse>> {
        let proto_rows: Vec<prost_types::Struct> = self
            .rows
            .iter()
            .filter_map(Value::as_object)
            .map(json_map_to_prost_struct)
            .collect();
        let items = vec![
            Ok(QueryResponse {
                chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                    foreach_index: 0,
                    rows: proto_rows,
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
        ];
        Ok(Box::pin(futures_util::stream::iter(items)))
    }

    async fn sketch(&self, req: SketchRequest, _scope: CallScope) -> NgcResult<SketchResponse> {
        let mut hashes: Vec<u64> = self
            .sketch_keys
            .iter()
            .map(|k| {
                let mut h = blake3::Hasher::new();
                h.update(&req.salt);
                h.update(k.as_bytes());
                let digest = h.finalize();
                u64::from_le_bytes(digest.as_bytes()[..8].try_into().unwrap())
            })
            .collect();
        hashes.sort_unstable();
        hashes.dedup();
        let n_u64 = u64::try_from(self.sketch_keys.len()).unwrap_or(0);
        let n_u32 = u32::try_from(self.sketch_keys.len()).unwrap_or(u32::MAX);
        Ok(SketchResponse {
            bottom_k_hashes: hashes,
            distinct_estimate: n_u64,
            sample_count: n_u32,
            null_ratio: 0.0,
            value_kind: "string".to_owned(),
            uniqueness_ratio: 1.0,
            exact: self.sketch_exact,
        })
    }
}

async fn spawn_adv_join_peer(
    connector: AdvJoinPeerConnector,
) -> (String, tokio::task::JoinHandle<()>) {
    let core = Arc::new(ServerCore::new(connector, ServerConfig::default()));
    let app = gap_ngc_sdk::http::router(core);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), handle)
}

fn mk_adv_join_peer_desc(id: &str, sdl: &str, op_name: &str) -> ConnectorDescription {
    ConnectorDescription {
        connector_id: id.to_owned(),
        connector_version: "1.0.0".to_owned(),
        ngc_version: NGC_WIRE_VERSION.to_owned(),
        protocol: Protocol::Custom as i32,
        spec_hash: "33".repeat(32),
        capabilities: Some(Capabilities {
            foreach_batch: true,
            sketch: true,
            ..Capabilities::default()
        }),
        limits: Some(Limits {
            max_batch_size: 25,
            max_in_flight: 16,
            max_page_size: 100,
            default_timeout_ms: 10_000,
            max_response_bytes: 1_048_576,
        }),
        schema_sdl: sdl.to_owned(),
        operations: vec![OperationDescriptor {
            name: op_name.to_owned(),
            kind: OpKind::Query as i32,
            description: format!("{id}.{op_name}"),
            input_schema: None,
            output_schema: None,
            side_effect_hint: SideEffectHint::SeNone as i32,
            idempotent_hint: true,
            supports_dry_run: false,
            compensation_operation: String::new(),
            examples: Vec::new(),
            cost_weight: 1,
            pagination: 0,
            key_fields: vec!["email".to_owned()],
            annotations: HashMap::new(),
        }],
        meta: None,
        auth: None,
    }
}

// spec: FED-008, FED-009, INV-20, SEC-011
#[tokio::test]
async fn m8_adv_federation_inv20_loop_hop_limit_and_zero_bearer_passthrough() {
    let clock = ManualClock::new(1_763_730_000_000);
    let mut scope = CallScope::for_test(Instant::now() + Duration::from_secs(5));
    scope.tenant_id = "acme".to_owned();
    let canary_bearer = "Bearer secret-caller-token-never-forward";
    scope
        .metadata
        .insert("authorization".to_owned(), canary_bearer.to_owned());
    scope.metadata.insert(
        "x-api-key".to_owned(),
        "secret-api-key-never-forward".to_owned(),
    );

    // 1. Cycle in trace_path -> GAP_LOOP_DETECTED.
    let loop_ctx = CallContext {
        tenant_id: "acme".to_owned(),
        trace_path: vec!["edge".to_owned(), "local-node".to_owned()],
        hop_count: 1,
        deadline_unix_ms: 1_763_730_050_000,
        remaining_cost_units: 100,
        ..CallContext::default()
    };
    let loop_err = prepare_peer_call_context(
        Some(&loop_ctx),
        &scope,
        "local-node",
        Some("peer-eu"),
        4,
        Duration::from_millis(50),
        5,
        &clock,
    )
    .unwrap_err();
    assert_eq!(loop_err.code, NgcErrorCode::FailedPrecondition);
    assert_eq!(
        loop_err
            .details
            .as_ref()
            .and_then(|d| d.get("gap_code"))
            .and_then(Value::as_str),
        Some("GAP_LOOP_DETECTED")
    );

    // 2. hop_count >= max_hops -> GAP_HOP_LIMIT.
    let hop_ctx = CallContext {
        tenant_id: "acme".to_owned(),
        trace_path: vec!["edge".to_owned()],
        hop_count: 4,
        deadline_unix_ms: 1_763_730_050_000,
        remaining_cost_units: 100,
        ..CallContext::default()
    };
    let hop_err = prepare_peer_call_context(
        Some(&hop_ctx),
        &scope,
        "local-node",
        Some("peer-eu"),
        4,
        Duration::from_millis(50),
        5,
        &clock,
    )
    .unwrap_err();
    assert_eq!(hop_err.code, NgcErrorCode::FailedPrecondition);
    assert_eq!(
        hop_err
            .details
            .as_ref()
            .and_then(|d| d.get("gap_code"))
            .and_then(Value::as_str),
        Some("GAP_HOP_LIMIT")
    );

    // 3. Outbound PeerConnector HTTP call must NEVER forward caller's Authorization / x-api-key.
    let captured_headers = Arc::new(Mutex::new(Vec::new()));
    let backend = Arc::new(HeaderSpyPeerBackend {
        captured_headers: Arc::clone(&captured_headers),
        batch_calls: Arc::new(Mutex::new(0)),
    });
    let srv_cfg = NgcPeerConfig {
        inbound_enabled: true,
        node_id: "peer-eu".to_owned(),
        require_client_cert: false,
        allow_insecure_no_auth: true,
        ..NgcPeerConfig::default()
    };
    let svc = NgcPeerService::with_components(
        srv_cfg,
        backend,
        Arc::new(FailClosedPeerVerifier),
        Arc::new(AllowAllAuthorizer),
        Arc::new(NoopPeerReceiptHook),
    );
    let app = NgcPeerService::http_router(svc.into_server_core(ServerConfig::default()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let mut cfg = PeerConnectorConfig::new("peer-eu", "local-node", format!("http://{addr}"));
    cfg.allow_insecure = true;
    let transport = HttpPeerTransport::from_config(&cfg).unwrap();
    let conn = PeerConnector::new(cfg, transport).unwrap();

    let mut strm = conn
        .query(
            QueryRequest {
                ctx: Some(CallContext {
                    tenant_id: "acme".to_owned(),
                    remaining_cost_units: 100,
                    ..CallContext::default()
                }),
                operation: "orders".to_owned(),
                ..QueryRequest::default()
            },
            scope,
        )
        .await
        .unwrap();
    while let Some(item) = strm.next().await {
        let _ = item.unwrap();
    }
    let seen = captured_headers.lock().unwrap();
    assert_eq!(seen.len(), 1);
    let serialized = serde_json::to_string(&*seen).unwrap();
    assert!(!serialized.contains("secret-caller-token-never-forward"));
    assert!(!serialized.contains("secret-api-key-never-forward"));
    srv_handle.abort();
}

// spec: FED-008, FED-010, SEC-001, INV-04
#[tokio::test]
async fn m8_adv_federation_dual_cedar_mtls_and_forged_approval_replay() {
    let dir = TempDir::new().unwrap();
    let _ = minimal_openapi_doc(dir.path());
    let policies_dir = setup_policies_dir(dir.path(), None);
    let sqlite_path = dir.path().join("state/gap.db");
    let hash_op = hex_encode(&blake3_hash(b"key-operator"));
    let hash_none = hex_encode(&blake3_hash(b"key-noscope"));
    let ca_path = dir.path().join("ca.pem");
    let cert_path = dir.path().join("cert.pem");
    let key_path = dir.path().join("key.pem");
    let (cert_pem, key_pem) =
        gap_transport::Http3TlsConfig::self_signed_pem_for_dev(&["gap.internal".to_owned()])
            .expect("generate mTLS test PEM pair");
    fs::write(&ca_path, &cert_pem).unwrap();
    fs::write(&cert_path, &cert_pem).unwrap();
    fs::write(&key_path, &key_pem).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        for secret_path in [&ca_path, &cert_path, &key_path] {
            fs::set_permissions(secret_path, fs::Permissions::from_mode(0o600)).unwrap();
        }
    }

    let toml_text = format!(
        r#"
profile = "prod"

[storage]
sqlite_path = "{}"

[security]
policy_dir = "{}"

[federation]
node_id = "peer-prod"
inbound_enabled = true
[federation.mtls]
require_client_cert = true
ca_cert_secret = "file://{}"
cert_secret = "file://{}"
key_secret = "file://{}"

[auth]
allow_anonymous = false

[[api_keys]]
id = "operator"
key_hash = "{hash_op}"
tenant = "default"
scopes = ["read:all", "mutate:run"]

[[api_keys]]
id = "noscope"
key_hash = "{hash_none}"
tenant = "default"
scopes = []

[[branches]]
id = "shop"
protocol = "openapi"
trust = "T0"

[branches.openapi]
spec = "shop.openapi.json"
base_url = "https://shop.mock.local"
"#,
        sqlite_path.display(),
        policies_dir.display(),
        ca_path.display(),
        cert_path.display(),
        key_path.display(),
    );
    let sf = ServerFile::load(&{
        let p = dir.path().join("gap.toml");
        fs::write(&p, toml_text).unwrap();
        p
    })
    .unwrap();

    let mutated = Arc::new(Mutex::new(Vec::new()));
    let qcalls = Arc::new(Mutex::new(Vec::new()));
    let assembled = assemble(
        &sf,
        &AdvShopFactory {
            mutated: Arc::clone(&mutated),
            query_calls: qcalls,
            secret_canary: None,
        },
    )
    .await
    .unwrap();
    let app = gap_transport::router(Arc::clone(&assembled.app_state));

    // 1. Missing mTLS evidence or chain_verified=false -> 401 fail closed.
    let (s_missing, _, _) = post_peer_json(
        &app,
        "/gap/ngc/v1/Describe",
        Some("key-operator"),
        json!({}),
        None,
        &[],
    )
    .await;
    assert_eq!(s_missing, StatusCode::UNAUTHORIZED);

    let unverified_tls = PeerTlsEvidence {
        chain_verified: false,
        san_uris: vec!["spiffe://cluster.local/ns/gap/sa/agg".to_owned()],
        subject_dn: None,
        sha256_thumbprint: None,
    };
    let (s_bad_chain, _, _) = post_peer_json(
        &app,
        "/gap/ngc/v1/Describe",
        Some("key-operator"),
        json!({}),
        Some(unverified_tls),
        &[],
    )
    .await;
    assert_eq!(s_bad_chain, StatusCode::UNAUTHORIZED);

    // 2. Verified mTLS with unpermitted scopes -> Cedar denies Query with 403.
    let good_tls = PeerTlsEvidence {
        chain_verified: true,
        san_uris: vec!["spiffe://cluster.local/ns/gap/sa/agg".to_owned()],
        subject_dn: Some("CN=agg".to_owned()),
        sha256_thumbprint: Some("aa".repeat(32)),
    };
    let (s_denied, _, _) = post_peer_json(
        &app,
        "/gap/ngc/v1/Query",
        Some("key-noscope"),
        json!({
            "ctx": { "requestId": "req-adv-1", "tenantId": "default", "remainingCostUnits": 100 },
            "operation": "shop.orders",
            "arguments": { "first": 1 }
        }),
        Some(good_tls.clone()),
        &[],
    )
    .await;
    assert_eq!(s_denied, StatusCode::FORBIDDEN);

    // 3. Forged ApprovalProof on /gap/ngc/v1/Mutate rejected without poisoning replay guard;
    //    valid four-eyes ApprovalProof succeeds once and replay fails.
    let sk =
        gap_server::runtime_m8::load_or_create_approval_signing_key(&sf, &resolve_state_dir(&sf))
            .unwrap();
    let args_hash = canonical_args_hash("shop.deleteOrder", &json!({ "id": "ord-42" }));

    let forged_body = json!({
        "ctx": { "requestId": "req-mut-1", "tenantId": "default", "idempotencyKey": "idem-fed-adv-1", "remainingCostUnits": 100 },
        "operation": "shop.deleteOrder",
        "arguments": { "id": "ord-42" },
        "approval": {
            "approvalId": "01930000-0000-7000-8000-000000000099",
            "decidedBy": "distinct-human-reviewer",
            "decidedAt": "2025-01-01T00:00:00Z",
            "signature": "forged-sig"
        }
    });
    let (s_forged, _, _) = post_peer_json(
        &app,
        "/gap/ngc/v1/Mutate",
        Some("key-operator"),
        forged_body,
        Some(good_tls.clone()),
        &[],
    )
    .await;
    assert_eq!(s_forged, StatusCode::FORBIDDEN);

    // Now mint a real four-eyes ApprovalProof from the server's signing key using a distinct reviewer
    // and the SAME approvalId (verifying forged attempt did not poison replay guard).
    use gap_core::clock::Clock as _;
    let decided_at = gap_core::clock::SystemClock.now_timestamp();
    let decided_at_str = decided_at.to_string();
    let proof = sign_approval_proof_v2(
        &sk,
        "default",
        "shop",
        "01930000-0000-7000-8000-000000000099",
        "distinct-human-reviewer",
        decided_at,
        "shop.deleteOrder",
        args_hash,
        "idem-fed-adv-valid",
    )
    .unwrap();

    // Valid proof works (was NOT poisoned by the forged attempt for the same approvalId).
    let valid_body = json!({
        "ctx": { "requestId": "req-mut-2", "tenantId": "default", "idempotencyKey": "idem-fed-adv-valid", "remainingCostUnits": 100 },
        "operation": "shop.deleteOrder",
        "arguments": { "id": "ord-42" },
        "approval": {
            "approvalId": proof.approval_id,
            "decidedBy": proof.decided_by,
            "decidedAt": decided_at_str,
            "signature": proof.signature
        }
    });
    let (s_valid, _, b_valid) = post_peer_json(
        &app,
        "/gap/ngc/v1/Mutate",
        Some("key-operator"),
        valid_body.clone(),
        Some(good_tls.clone()),
        &[],
    )
    .await;
    assert_eq!(s_valid, StatusCode::OK, "b_valid={b_valid}");
    assert_eq!(mutated.lock().unwrap().as_slice(), ["deleteOrder"]);

    // Replay of the exact same ApprovalProof fails closed (`403`).
    let (s_replay, _, _) = post_peer_json(
        &app,
        "/gap/ngc/v1/Mutate",
        Some("key-operator"),
        valid_body,
        Some(good_tls),
        &[],
    )
    .await;
    assert_eq!(s_replay, StatusCode::FORBIDDEN);
}

// spec: FED-005, FED-006, FED-007, INV-06, INV-18, ING-052
#[tokio::test]
async fn m8_adv_federation_t2_join_isolation_sketch_privacy_and_quarantine_surfaces() {
    // 1. Direct PeerConnector batching (`FED-007`, `INV-18`): 5 items with max_batch_size=2 -> ceil(5/2) = 3.
    let batch_calls = Arc::new(Mutex::new(0_usize));
    let backend = Arc::new(HeaderSpyPeerBackend {
        captured_headers: Arc::new(Mutex::new(Vec::new())),
        batch_calls: Arc::clone(&batch_calls),
    });
    let srv_cfg = NgcPeerConfig {
        inbound_enabled: true,
        node_id: "peer-eu".to_owned(),
        require_client_cert: false,
        allow_insecure_no_auth: true,
        max_batch_size: 2,
        ..NgcPeerConfig::default()
    };
    let svc = NgcPeerService::with_components(
        srv_cfg,
        backend,
        Arc::new(FailClosedPeerVerifier),
        Arc::new(AllowAllAuthorizer),
        Arc::new(NoopPeerReceiptHook),
    );
    let peer_app = NgcPeerService::http_router(svc.into_server_core(ServerConfig::default()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let peer_srv = tokio::spawn(async move {
        let _ = axum::serve(listener, peer_app).await;
    });

    let mut client_cfg =
        PeerConnectorConfig::new("peer-eu", "local-node", format!("http://{addr}"));
    client_cfg.allow_insecure = true;
    client_cfg.max_batch_size = 2;
    client_cfg.trust_tier = TrustTier::T1;
    let conn = PeerConnector::new(
        client_cfg,
        HttpPeerTransport::from_config(&PeerConnectorConfig {
            allow_insecure: true,
            ..PeerConnectorConfig::new("peer-eu", "local-node", format!("http://{addr}"))
        })
        .unwrap(),
    )
    .unwrap();

    let foreach: Vec<VariableSet> = (0..5)
        .map(|i| {
            let mut m = Map::new();
            m.insert("id".to_owned(), json!(format!("ord-{i}")));
            VariableSet {
                index: u32::try_from(i).unwrap(),
                values: Some(json_map_to_prost_struct(&m)),
            }
        })
        .collect();
    let mut scope = CallScope::for_test(Instant::now() + Duration::from_secs(5));
    scope.tenant_id = "acme".to_owned();
    let mut strm = conn
        .query(
            QueryRequest {
                ctx: Some(CallContext {
                    tenant_id: "acme".to_owned(),
                    remaining_cost_units: 100,
                    ..CallContext::default()
                }),
                operation: "orders".to_owned(),
                foreach,
                ..QueryRequest::default()
            },
            scope,
        )
        .await
        .unwrap();
    let mut complete_calls = 0_u32;
    while let Some(item) = strm.next().await {
        if let Some(query_response::Chunk::Complete(c)) = item.unwrap().chunk {
            complete_calls = c.upstream_calls;
        }
    }
    assert_eq!(complete_calls, 3);
    assert_eq!(*batch_calls.lock().unwrap(), 3);

    // 1b. Plan an actual `PlanNode::Join` through `gap-plan` (`plan_joins_for_fetch`) and execute it
    //     through `gap-exec` (`execute_foreach_join`) against the live `PeerConnector` (`FED-007`, `INV-18`).
    *batch_calls.lock().unwrap() = 0;
    let shop_uid = BranchUid::new_v7();
    let peer_uid = BranchUid::new_v7();
    let mk_snap_op = |branch: &str, name: &str| {
        Arc::new(SnapOperationDescriptor {
            id: format!("{branch}.{name}").parse().unwrap(),
            group: GroupId::from_bytes([1_u8; 16]),
            kind: SnapOpKind::Query,
            side_effect: SideEffect {
                level: SideEffectLevel::None,
                verified: true,
                requires_approval: false,
            },
            idempotent: true,
            cost: CostHint {
                weight: 1,
                default_list_size: Some(10),
                per_key_weight: 1,
            },
            desc_hash: [0x11; 32],
            sdl: Arc::from("id: ID!"),
            examples: Vec::new(),
        })
    };
    let b_shop = Arc::new(BranchDescriptor {
        uid: shop_uid,
        id: "shop".parse::<BranchId>().unwrap(),
        protocol: SnapProtocol::Grpc,
        trust: TrustTier::T0,
        endpoint: Endpoint {
            uri: "http://127.0.0.1:9100".to_owned(),
            transport: "http".to_owned(),
        },
        spec_hash: [0x11; 32],
        pinned_desc_hash: [0x11; 32],
        capabilities: SnapCapabilities {
            foreach_batch: true,
            ..SnapCapabilities::default()
        },
        limits: BranchLimits {
            max_batch_size: 25,
            ..BranchLimits::default()
        },
        synopsis: String::new(),
        operations: vec![mk_snap_op("shop", "orders")],
        status: BranchStatus::Active,
        node_categories: Vec::new(),
        edge_predicates: Vec::new(),
        subgraph_query: false,
    });
    let b_peer = Arc::new(BranchDescriptor {
        uid: peer_uid,
        id: "peer_eu".parse::<BranchId>().unwrap(),
        protocol: SnapProtocol::Custom,
        trust: TrustTier::T1,
        endpoint: Endpoint {
            uri: format!("http://{addr}"),
            transport: "http".to_owned(),
        },
        spec_hash: [0x22; 32],
        pinned_desc_hash: [0x22; 32],
        capabilities: SnapCapabilities {
            foreach_batch: true,
            sketch: true,
            ..SnapCapabilities::default()
        },
        limits: BranchLimits {
            max_batch_size: 2,
            ..BranchLimits::default()
        },
        synopsis: String::new(),
        operations: vec![mk_snap_op("peer_eu", "orders")],
        status: BranchStatus::Active,
        node_categories: Vec::new(),
        edge_predicates: Vec::new(),
        subgraph_query: false,
    });
    let mut join_snap = Snapshot::empty_for_tenant(1, TenantId::new("acme").unwrap());
    join_snap.branches.insert(shop_uid, b_shop);
    join_snap.branches.insert(peer_uid, Arc::clone(&b_peer));
    join_snap.joins = Arc::new(JoinGraph::from_active_only(vec![JoinEdge {
        id: "Order.euDetail->peer_eu.orders".to_owned(),
        source_branch: shop_uid,
        source_type: "Order".to_owned(),
        field_name: "euDetail".to_owned(),
        target_operation: "peer_eu.orders".parse().unwrap(),
        keys: vec![CoreJoinKeyPair {
            source_field: "id".to_owned(),
            target_argument: "id".to_owned(),
        }],
        cardinality: CoreJoinCardinality::OneToOne,
        strategy: JoinStrategy::ForeachBatch,
        allow_per_key_fallback: false,
        max_depth: None,
        status: JoinStatus::Active,
    }]));

    let lhs_fetch = Fetch {
        branch: "shop".parse().unwrap(),
        branch_uid: shop_uid,
        operation: "orders".to_owned(),
        arguments: BTreeMap::new(),
        selection: vec![SelectionField::leaf("id")],
        response_key: "orders".to_owned(),
        directives: Vec::new(),
        pushdown: Pushdown::default(),
    };
    let planned_join = plan_joins_for_fetch(
        PlanNode::Fetch(lhs_fetch),
        &join_snap,
        &[JoinFieldPlanRequest {
            source_type: "Order".to_owned(),
            field_name: "euDetail".to_owned(),
            response_key: "euDetail".to_owned(),
            selection: vec![SelectionField::leaf("id"), SelectionField::leaf("eu_tag")],
            arguments: BTreeMap::new(),
            pushdown: RequestedPushdown::default(),
            current_depth: 1,
        }],
    )
    .expect("plan_joins_for_fetch must plan active T1 ForeachBatch join");
    let PlanNode::Join(join_node) = planned_join.node else {
        panic!("expected PlanNode::Join from plan_joins_for_fetch");
    };
    assert_eq!(join_node.strategy, JoinPlanStrategy::ForeachBatch);
    let PlanNode::Fetch(rhs_fetch) = &join_node.rhs else {
        panic!("expected RHS Fetch inside JoinNode");
    };

    let mut join_cfg = JoinExecConfig::with_defaults(
        rhs_fetch.branch.as_str(),
        rhs_fetch.response_key.clone(),
        join_node.cardinality,
        join_node.keys.clone(),
    );
    join_cfg.branch_max_batch_size = usize::try_from(b_peer.limits.max_batch_size).unwrap();
    let conn_arc = Arc::new(conn);
    let fetcher = PeerConnectorBatchFetcher {
        conn: Arc::clone(&conn_arc),
        operation: rhs_fetch.operation.clone(),
        keys: join_node.keys.clone(),
    };
    let lhs_rows = vec![
        json!({ "id": "ord-0" }),
        json!({ "id": Value::Null }),
        json!({ "id": "ord-1" }),
        json!({ "id": "ord-0" }),
        json!({ "id": "ord-2" }),
        json!({ "id": "ord-3" }),
        json!({ "id": "ord-4" }),
    ];
    let join_exec_res = execute_foreach_join(
        lhs_rows,
        &join_cfg,
        &fetcher,
        None,
        &CancellationToken::new(),
    )
    .await
    .expect("JoinNode execute_foreach_join against PeerConnector must succeed");
    assert_eq!(join_exec_res.unique_keys, 5);
    assert!(
        join_exec_res.upstream_calls <= join_exec_res.unique_keys.div_ceil(2),
        "INV-18 violated: {} > ceil(5/2)",
        join_exec_res.upstream_calls
    );
    assert_eq!(join_exec_res.upstream_calls, 3);
    assert_eq!(*batch_calls.lock().unwrap(), 3);
    assert!(!join_exec_res.partial && join_exec_res.errors.is_empty());
    assert_eq!(join_exec_res.rows[1]["euDetail"], Value::Null);
    assert_eq!(join_exec_res.rows[0]["euDetail"]["id"], json!("ord-0"));
    assert_eq!(
        join_exec_res.rows[0]["euDetail"]["eu_tag"],
        json!("from-peer")
    );
    peer_srv.abort();

    // 2. T2 `@join` isolation (`FED-005`, `FED-006`, `INV-06`) + `decideProposal(APPROVE)` gating:
    //    2a. A `T2` peer `@join` (even with `status: ACTIVE` in SDL) stays isolated (`PROPOSED`,
    //        never auto-promoted, rejected by `decideProposal(APPROVE)` and `plan_federated_joins`),
    //        and cannot execute cross-trust joins.
    {
        let t2_dir = TempDir::new().unwrap();
        let t2_policies = setup_policies_dir(t2_dir.path(), None);
        let lhs_sdl = r#"type Query { crm_users: [User!]! @cost(weight: 1, listSize: 5) } type User { id: ID! email: String! ext_notes: [Note!]! @join(to: "ext_t2.ext_notes", on: [{ from: "email", to: "email" }], cardinality: ONE_TO_MANY, status: ACTIVE) } type Note { email: String! body: String! }"#;
        let rhs_sdl = r#"type Query { ext_notes(email: String!): [ExtNote!]! @cost(weight: 1, listSize: 5) } type ExtNote { email: String! body: String! }"#;

        let (lhs_url, lhs_srv) = spawn_adv_join_peer(AdvJoinPeerConnector {
            desc: mk_adv_join_peer_desc("crm", lhs_sdl, "crm_users"),
            rows: vec![json!({ "id": "u-1", "email": "alice@example.com" })],
            sketch_keys: vec!["alice@example.com".to_owned()],
            sketch_exact: true,
        })
        .await;
        let (rhs_url, rhs_srv) = spawn_adv_join_peer(AdvJoinPeerConnector {
            desc: mk_adv_join_peer_desc("ext_t2", rhs_sdl, "ext_notes"),
            rows: vec![json!({ "email": "alice@example.com", "body": "t2-note" })],
            sketch_keys: vec!["alice@example.com".to_owned()],
            sketch_exact: true,
        })
        .await;

        let sqlite_path = t2_dir.path().join("state/gap.db");
        let hash_ro = hex_encode(&blake3_hash(b"key-readonly"));
        let hash_adm = hex_encode(&blake3_hash(b"key-admin"));
        let hash_adm2 = hex_encode(&blake3_hash(b"key-admin2"));
        let toml_text = format!(
            r#"
profile = "dev"

[storage]
sqlite_path = "{}"

[security]
policy_dir = "{}"
four_eyes_approval = true

[auth]
allow_anonymous = false

[[api_keys]]
id = "reader"
key_hash = "{hash_ro}"
tenant = "default"
scopes = ["read:all", "admin:ingest", "admin:schema"]

[[api_keys]]
id = "admin-1"
key_hash = "{hash_adm}"
tenant = "default"
scopes = ["admin", "read:all", "admin:ingest", "admin:schema"]

[[api_keys]]
id = "admin-2"
key_hash = "{hash_adm2}"
tenant = "default"
scopes = ["admin", "read:all", "admin:ingest", "admin:schema"]

[[branches]]
id = "crm"
protocol = "peer"
trust = "T0"

[branches.peer]
endpoint = "{lhs_url}"
transport = "http"
allow_insecure = true

[[branches]]
id = "ext_t2"
protocol = "peer"
trust = "T2"

[branches.peer]
endpoint = "{rhs_url}"
transport = "http"
allow_insecure = true
"#,
            sqlite_path.display(),
            t2_policies.display(),
        );
        let sf = {
            let p = t2_dir.path().join("gap.toml");
            fs::write(&p, toml_text).unwrap();
            ServerFile::load(&p).unwrap()
        };
        let t2_asm = assemble(&sf, &DefaultBranchFactory).await.unwrap();
        let t2_app = gap_transport::router(Arc::clone(&t2_asm.app_state));

        // INV-06: SDL `status: ACTIVE` is stripped; snapshot joins stay empty.
        assert!(
            t2_asm.app_state.snapshot.pin().joins.all_edges().is_empty(),
            "T2 @join must never be auto-promoted to active snapshot joins"
        );

        let (pr_st, pr_body) = post_json(
            &t2_app,
            "/graphql",
            "key-readonly",
            json!({ "query": "{ gap { proposals { nodes { id status kind } } } }" }),
        )
        .await;
        assert_eq!(pr_st, StatusCode::OK, "t2 proposals: {pr_body}");
        let nodes = pr_body["data"]["gap"]["proposals"]["nodes"]
            .as_array()
            .expect("proposals array");
        assert!(
            !nodes.is_empty(),
            "T2 peer @join must be staged in ProposalService: {pr_body}"
        );
        let pid = nodes[0]["id"].as_str().unwrap().to_owned();
        assert_eq!(nodes[0]["status"], "PROPOSED");

        // `decideProposal(APPROVE)` must fail on an unverified `PROPOSED` T2 peer `@join`.
        let (_dp_st, dp_body) = post_json(
            &t2_app,
            "/graphql",
            "key-admin",
            json!({
                "query": "mutation($id: ID!) { gap { decideProposal(id: $id, decision: APPROVE) { id status } } }",
                "variables": { "id": pid }
            }),
        )
        .await;
        assert!(
            dp_body["errors"].is_array(),
            "T2 PROPOSED @join must not be directly promotable via decideProposal: {dp_body}"
        );
        assert!(t2_asm.app_state.snapshot.pin().joins.all_edges().is_empty());

        // Executing the unapproved `@join` field fails closed.
        let (_jq_st, jq_body) = post_json(
            &t2_app,
            "/graphql",
            "key-readonly",
            json!({ "query": "{ crm_users { id email ext_notes { body } } }" }),
        )
        .await;
        assert!(
            jq_body["errors"].is_array(),
            "unapproved T2 @join query must fail closed: {jq_body}"
        );

        // Even with an explicit edge in a synthetic Snapshot, `plan_federated_joins` forbids T0 -> T2 cross-trust joins (`FED-005`).
        let cur_snap = t2_asm.app_state.snapshot.pin();
        let crm_b = cur_snap
            .branches
            .values()
            .find(|b| b.id.as_str() == "crm")
            .unwrap();
        let t2_b = cur_snap
            .branches
            .values()
            .find(|b| b.id.as_str() == "ext_t2")
            .unwrap();
        assert_eq!(t2_b.trust, TrustTier::T2);
        let mut t2_test_snap = (*cur_snap).clone();
        t2_test_snap.joins = Arc::new(JoinGraph::from_active_only(vec![JoinEdge {
            id: "User.ext_notes->ext_t2.ext_notes".to_owned(),
            source_branch: crm_b.uid,
            source_type: "User".to_owned(),
            field_name: "ext_notes".to_owned(),
            target_operation: "ext_t2.ext_notes".parse().unwrap(),
            keys: vec![CoreJoinKeyPair {
                source_field: "email".to_owned(),
                target_argument: "email".to_owned(),
            }],
            cardinality: CoreJoinCardinality::OneToMany,
            strategy: JoinStrategy::ForeachBatch,
            allow_per_key_fallback: false,
            max_depth: None,
            status: JoinStatus::Active,
        }]));
        let fed_err = plan_federated_joins(
            Fetch {
                branch: crm_b.id.clone(),
                branch_uid: crm_b.uid,
                operation: "crm_users".to_owned(),
                arguments: BTreeMap::new(),
                selection: vec![SelectionField::leaf("id"), SelectionField::leaf("email")],
                response_key: "crm_users".to_owned(),
                directives: Vec::new(),
                pushdown: Pushdown::default(),
            },
            &t2_test_snap,
            &[JoinFieldPlanRequest {
                source_type: "User".to_owned(),
                field_name: "ext_notes".to_owned(),
                response_key: "ext_notes".to_owned(),
                selection: vec![SelectionField::leaf("body")],
                arguments: BTreeMap::new(),
                pushdown: RequestedPushdown::default(),
                current_depth: 1,
            }],
            &PeerCapabilityIndex::new(),
            &FederatedPlanLimits::default(),
            5,
        )
        .expect_err("cross-trust T0 -> T2 join must be forbidden by plan_federated_joins");
        assert_eq!(fed_err.code(), ErrorCode::Forbidden);

        lhs_srv.abort();
        rhs_srv.abort();

        // 2b. Verified `T1` peer `@join` (`Sketch` G4 pass -> `AWAITING_APPROVAL`) still stays
        //     isolated pre-approval (`INV-06`), requires two-person `decideProposal(APPROVE)`,
        //     and executes only after explicit approval (`FED-006`).
        let t1_dir = TempDir::new().unwrap();
        let t1_policies = setup_policies_dir(t1_dir.path(), None);
        let lhs_t1_sdl = r#"type Query { crm_users: [User!]! @cost(weight: 1, listSize: 5) } type User { id: ID! email: String! ext_notes: [Note!]! @join(to: "ext_t1.ext_notes", on: [{ from: "email", to: "email" }], cardinality: ONE_TO_MANY, status: ACTIVE) } type Note { email: String! body: String! }"#;
        let rhs_t1_sdl = r#"type Query { ext_notes(email: String!): [ExtNote!]! @cost(weight: 1, listSize: 5) } type ExtNote { email: String! body: String! }"#;
        let (lhs1_url, lhs1_srv) = spawn_adv_join_peer(AdvJoinPeerConnector {
            desc: mk_adv_join_peer_desc("crm", lhs_t1_sdl, "crm_users"),
            rows: vec![json!({ "id": "u-1", "email": "alice@example.com" })],
            sketch_keys: vec!["alice@example.com".to_owned()],
            sketch_exact: true,
        })
        .await;
        let (rhs1_url, rhs1_srv) = spawn_adv_join_peer(AdvJoinPeerConnector {
            desc: mk_adv_join_peer_desc("ext_t1", rhs_t1_sdl, "ext_notes"),
            rows: vec![json!({ "email": "alice@example.com", "body": "joined-note-ok" })],
            sketch_keys: vec!["alice@example.com".to_owned()],
            sketch_exact: true,
        })
        .await;
        let t1_sqlite = t1_dir.path().join("state/gap.db");
        let t1_toml = format!(
            r#"
profile = "dev"

[storage]
sqlite_path = "{}"

[security]
policy_dir = "{}"
four_eyes_approval = true

[auth]
allow_anonymous = false

[[api_keys]]
id = "reader"
key_hash = "{hash_ro}"
tenant = "default"
scopes = ["read:all", "admin:ingest", "admin:schema"]

[[api_keys]]
id = "admin-1"
key_hash = "{hash_adm}"
tenant = "default"
scopes = ["admin", "read:all", "admin:ingest", "admin:schema"]

[[api_keys]]
id = "admin-2"
key_hash = "{hash_adm2}"
tenant = "default"
scopes = ["admin", "read:all", "admin:ingest", "admin:schema"]

[[branches]]
id = "crm"
protocol = "peer"
trust = "T0"

[branches.peer]
endpoint = "{lhs1_url}"
transport = "http"
allow_insecure = true

[[branches]]
id = "ext_t1"
protocol = "peer"
trust = "T1"

[branches.peer]
endpoint = "{rhs1_url}"
transport = "http"
allow_insecure = true
"#,
            t1_sqlite.display(),
            t1_policies.display(),
        );
        let sf1 = {
            let p = t1_dir.path().join("gap.toml");
            fs::write(&p, t1_toml).unwrap();
            ServerFile::load(&p).unwrap()
        };
        let t1_asm = assemble(&sf1, &DefaultBranchFactory).await.unwrap();
        let t1_app = gap_transport::router(Arc::clone(&t1_asm.app_state));

        assert!(t1_asm.app_state.snapshot.pin().joins.all_edges().is_empty());
        let (p1_st, p1_body) = post_json(
            &t1_app,
            "/graphql",
            "key-readonly",
            json!({ "query": "{ gap { proposals { nodes { id status } } } }" }),
        )
        .await;
        assert_eq!(p1_st, StatusCode::OK);
        let p1_nodes = p1_body["data"]["gap"]["proposals"]["nodes"]
            .as_array()
            .unwrap();
        assert_eq!(p1_nodes[0]["status"], "AWAITING_APPROVAL");
        let p1_id = p1_nodes[0]["id"].as_str().unwrap().to_owned();

        // Pre-approval query fails closed.
        let (_pre_st, pre_body) = post_json(
            &t1_app,
            "/graphql",
            "key-readonly",
            json!({ "query": "{ crm_users { id email ext_notes { body } } }" }),
        )
        .await;
        assert!(
            pre_body["errors"].is_array(),
            "pre-approval @join query must fail: {pre_body}"
        );

        // 1st admin approval leaves proposal in AWAITING_APPROVAL (four-eyes).
        let (a1_st, a1_body) = post_json(
            &t1_app,
            "/graphql",
            "key-admin",
            json!({
                "query": "mutation($id: ID!) { gap { decideProposal(id: $id, decision: APPROVE) { id status } } }",
                "variables": { "id": p1_id }
            }),
        )
        .await;
        assert_eq!(a1_st, StatusCode::OK, "admin1 approve: {a1_body}");
        assert_eq!(
            a1_body["data"]["gap"]["decideProposal"]["status"],
            "AWAITING_APPROVAL"
        );
        assert!(t1_asm.app_state.snapshot.pin().joins.all_edges().is_empty());

        // 2nd distinct admin approval promotes to ACTIVE and enables the joined query.
        let (a2_st, a2_body) = post_json(
            &t1_app,
            "/graphql",
            "key-admin2",
            json!({
                "query": "mutation($id: ID!) { gap { decideProposal(id: $id, decision: APPROVE) { id status } } }",
                "variables": { "id": p1_id }
            }),
        )
        .await;
        assert_eq!(a2_st, StatusCode::OK, "admin2 approve: {a2_body}");
        assert_eq!(a2_body["data"]["gap"]["decideProposal"]["status"], "ACTIVE");
        assert!(!t1_asm.app_state.snapshot.pin().joins.all_edges().is_empty());

        let (ok_jq_st, ok_jq_body) = post_json(
            &t1_app,
            "/graphql",
            "key-readonly",
            json!({ "query": "{ crm_users { id email ext_notes { body } } }" }),
        )
        .await;
        assert_eq!(
            ok_jq_st,
            StatusCode::OK,
            "approved @join query: {ok_jq_body}"
        );
        assert_eq!(
            ok_jq_body["data"]["crm_users"][0]["ext_notes"][0]["body"],
            "joined-note-ok"
        );

        lhs1_srv.abort();
        rhs1_srv.abort();
    }

    // 2. Gateway-level T2 quarantine across /graphql, /mcp, /ag-ui, /gap/ngc/v1/* (while __metaGraph stays live),
    //    Sketch privacy (empty salt rejected, zero raw strings), and receipts_enabled=false omits x-gap-peer-receipt.
    let dir = TempDir::new().unwrap();
    let _ = minimal_openapi_doc(dir.path());
    let policies_dir = setup_policies_dir(dir.path(), None);
    let sqlite_path = dir.path().join("state/gap.db");
    let hash_ro = hex_encode(&blake3_hash(b"key-readonly"));
    let hash_adm = hex_encode(&blake3_hash(b"key-admin"));
    let toml_text = format!(
        r#"
profile = "dev"

[storage]
sqlite_path = "{}"

[audit]
sync_read_receipts = false
receipts_enabled = false

[security]
policy_dir = "{}"

[federation]
node_id = "local-node"
inbound_enabled = true
[federation.mtls]
require_client_cert = false

[auth]
allow_anonymous = false

[[api_keys]]
id = "reader"
key_hash = "{hash_ro}"
tenant = "default"
scopes = ["read:all"]

[[api_keys]]
id = "admin"
key_hash = "{hash_adm}"
tenant = "default"
scopes = ["read:all", "mutate:run", "tasks:decide", "admin:ingest", "admin:schema"]

[[branches]]
id = "shop"
protocol = "openapi"
trust = "T0"

[branches.openapi]
spec = "shop.openapi.json"
base_url = "https://shop.mock.local"
"#,
        sqlite_path.display(),
        policies_dir.display(),
    );
    let sf = {
        let p = dir.path().join("gap.toml");
        fs::write(&p, toml_text).unwrap();
        ServerFile::load(&p).unwrap()
    };
    let assembled = assemble(
        &sf,
        &AdvShopFactory {
            mutated: Arc::new(Mutex::new(Vec::new())),
            query_calls: Arc::new(Mutex::new(Vec::new())),
            secret_canary: None,
        },
    )
    .await
    .unwrap();
    let app = gap_transport::router(Arc::clone(&assembled.app_state));

    // Empty salt rejected on /gap/ngc/v1/Sketch (`FED-006`).
    let (s_empty_salt, _, _) = post_peer_json(
        &app,
        "/gap/ngc/v1/Sketch",
        Some("key-readonly"),
        json!({
            "ctx": { "requestId": "sk-empty", "tenantId": "default", "remainingCostUnits": 100 },
            "operation": "shop.orders",
            "fieldPath": "id",
            "sampleSize": 16,
            "salt": ""
        }),
        None,
        &[],
    )
    .await;
    assert_ne!(s_empty_salt, StatusCode::OK);

    // Valid salt emits only 64-bit bottom_k_hashes (zero raw keys).
    let salt_b64 = "c2FsdC1hZHYtMTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM=";
    let (s_sketch, _, b_sketch) = post_peer_json(
        &app,
        "/gap/ngc/v1/Sketch",
        Some("key-readonly"),
        json!({
            "ctx": { "requestId": "sk-ok", "tenantId": "default", "remainingCostUnits": 100 },
            "operation": "shop.orders",
            "fieldPath": "id",
            "sampleSize": 16,
            "bottomK": 32,
            "salt": salt_b64
        }),
        None,
        &[],
    )
    .await;
    assert_eq!(s_sketch, StatusCode::OK, "sketch={b_sketch}");
    let hashes = b_sketch
        .get("bottomKHashes")
        .or_else(|| b_sketch.get("bottom_k_hashes"))
        .and_then(Value::as_array)
        .expect("Sketch response must contain bottomKHashes array");
    assert!(
        !hashes.is_empty(),
        "Sketch bottomKHashes must be non-empty: {b_sketch}"
    );
    assert!(
        hashes.iter().all(|h| {
            h.as_u64().is_some()
                || h.as_str()
                    .is_some_and(|s| !s.is_empty() && s.chars().all(|c| c.is_ascii_digit()))
        }),
        "Sketch bottomKHashes must contain valid 64-bit hash entries: {hashes:?}"
    );
    assert!(!b_sketch.to_string().contains("ord-101"));

    // receipts_enabled = false omits `x-gap-peer-receipt` even when `x-gap-execution-receipt: true`.
    let (s_q_no_rec, hdrs_no_rec, _) = post_peer_json(
        &app,
        "/gap/ngc/v1/Query",
        Some("key-readonly"),
        json!({
            "ctx": { "requestId": "q-norec", "tenantId": "default", "remainingCostUnits": 100 },
            "operation": "shop.orders",
            "arguments": { "first": 1 }
        }),
        None,
        &[("x-gap-execution-receipt", "true")],
    )
    .await;
    assert_eq!(s_q_no_rec, StatusCode::OK);
    assert!(!hdrs_no_rec.contains_key("x-gap-peer-receipt"));

    // Quarantine `shop` branch -> rejected on /graphql, /mcp, /ag-ui, /gap/ngc/v1/* for read:all AND admin,
    // while `__metaGraph` remains live (`ING-052`).
    {
        let cur = assembled.snapshot_handle.pin();
        let mut next = cur.next_generation(
            cur.generation + 1,
            Timestamp::UNIX_EPOCH,
            "adv-quarantine",
            None,
        );
        let updates: Vec<_> = next
            .branches
            .iter()
            .filter_map(|(uid, bd)| {
                if bd.id.as_str() == "shop" {
                    let mut updated = (**bd).clone();
                    updated.status = BranchStatus::Quarantined;
                    Some((*uid, Arc::new(updated)))
                } else {
                    None
                }
            })
            .collect();
        for (uid, bd) in updates {
            next.branches.insert(uid, bd);
        }
        assembled.snapshot_handle.publish(next).unwrap();
    }

    for key in ["key-readonly", "key-admin"] {
        let (_gs, gb) = post_json(
            &app,
            "/graphql",
            key,
            json!({ "query": "{ orders(first: 1) { id } }" }),
        )
        .await;
        assert!(
            gb["errors"].is_array(),
            "quarantined graphql must fail for {key}: {gb}"
        );

        let (_ms, mb) = post_mcp_json(
            &app,
            key,
            "tools/call",
            Some("gap_query"),
            json!({
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": {
                    "name": "gap_query",
                    "arguments": { "query": "{ orders(first: 1) { id } }" },
                    "_meta": {
                        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                        "io.modelcontextprotocol/clientCapabilities": {}
                    }
                }
            }),
        )
        .await;
        let ms_txt = serde_json::to_string(&mb).unwrap();
        assert!(
            ms_txt.contains("QUARANTINED")
                || ms_txt.contains("error")
                || ms_txt.contains("isError"),
            "quarantined mcp must fail for {key}: {ms_txt}"
        );

        let (as_status, agui_raw) = post_raw_bytes(
            &app,
            "/ag-ui",
            key,
            json!({
                "threadId": "t-q",
                "runId": "r-q",
                "forwardedProps": { "gapql": "{ orders(first: 1) { id } }" }
            }),
        )
        .await;
        assert!(
            as_status != StatusCode::OK
                || agui_raw.contains("RUN_ERROR")
                || agui_raw.contains("QUARANTINED"),
            "quarantined ag-ui must fail for {key}: status={as_status}, raw={agui_raw}"
        );

        let (ps, _, _) = post_peer_json(
            &app,
            "/gap/ngc/v1/Query",
            Some(key),
            json!({
                "ctx": { "requestId": "q-quar", "tenantId": "default", "remainingCostUnits": 100 },
                "operation": "shop.orders",
                "arguments": { "first": 1 }
            }),
            None,
            &[],
        )
        .await;
        assert_ne!(
            ps,
            StatusCode::OK,
            "quarantined peer query must fail for {key}"
        );
    }

    // __metaGraph remains live after branch quarantine.
    let (mg_status, mg_body) = post_json(
        &app,
        "/graphql",
        "key-readonly",
        json!({ "query": "{ __metaGraph { branches { id status } } }" }),
    )
    .await;
    assert_eq!(mg_status, StatusCode::OK, "mg={mg_body}");
    assert!(mg_body["data"]["__metaGraph"]["branches"].is_array());
}
