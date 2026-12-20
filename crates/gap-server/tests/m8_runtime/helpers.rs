//! Shared fixtures, mock connectors, HTTP helpers, and receipt verification utilities for `m8_runtime` tests.
#![allow(dead_code, unused_imports)]

pub(crate) use std::collections::HashMap;
pub(crate) use std::fs;
pub(crate) use std::path::{Path, PathBuf};
pub(crate) use std::sync::{Arc, Mutex};

pub(crate) use axum::Router;
pub(crate) use axum::body::Body;
pub(crate) use axum::http::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE};
pub(crate) use axum::http::{Request, StatusCode};
pub(crate) use futures_util::stream;
pub(crate) use gap_core::clock::Clock as _;
pub(crate) use gap_core::config::{BranchProtocol, BranchSpec};
pub(crate) use gap_core::ids::BranchUid;
pub(crate) use gap_core::traits::BoxFuture;
pub(crate) use gap_ngc_sdk::error::json_map_to_prost_struct;
pub(crate) use gap_ngc_sdk::mock::MockConnector;
pub(crate) use gap_proto::ngc::v1::{
    Capabilities, Complete, ConnectorDescription, DescribeResponse, Limits, MutateResponse,
    MutationOutcome, OpKind, OperationDescriptor, Protocol as ProtoProtocol, QueryResponse,
    RowSetChunk, SideEffectHint, query_response,
};
pub(crate) use gap_sec::audit::receipt::{ReceiptVerifyOptions, verify_execution_receipt_json};
pub(crate) use gap_sec::crypto::{blake3_hash, hex_encode};
pub(crate) use gap_server::assemble::{
    Assembled, BranchBuildError, BranchFactory, BranchRuntime, DefaultBranchFactory, ServerFile,
    assemble, assemble_with_persisted_store, derive_branch_uid, wrap_connector,
};
pub(crate) use gap_server::runtime_m8::{
    load_or_create_signing_key, load_policy_store, resolve_state_dir, resolve_vault_reference,
};
pub(crate) use gap_transport::router;
pub(crate) use serde_json::{Map, Value, json};
pub(crate) use tempfile::TempDir;
pub(crate) use tower::ServiceExt;

pub(crate) fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("canonical repo root")
}

pub(crate) fn minimal_openapi_doc(base: &Path) -> PathBuf {
    let spec_path = base.join("shop.openapi.json");
    let spec = json!({
        "openapi": "3.0.3",
        "info": { "title": "M8 Shop", "version": "1.0.0" },
        "paths": {
            "/orders": {
                "get": {
                    "operationId": "orders",
                    "responses": {
                        "200": {
                            "description": "ok",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "array",
                                        "items": {
                                            "type": "object",
                                            "properties": {
                                                "id": { "type": "string" },
                                                "sku": { "type": "string" }
                                            },
                                            "required": ["id", "sku"]
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    });
    fs::write(&spec_path, serde_json::to_vec(&spec).unwrap()).unwrap();
    spec_path
}

pub(crate) fn mock_shop_connector(
    branch_id: &str,
    mutated: Arc<Mutex<Vec<String>>>,
) -> MockConnector {
    let sdl = r#"
type Order {
    id: ID!
    sku: String!
}
type MutOut {
    id: ID!
    ok: Boolean!
}
type Query {
    orders(first: Int): [Order!]!
    order(id: ID!): Order
}
type Mutation {
    createOrder(sku: String!): Order! @compensate(with: "cancelOrder")
    cancelOrder(id: ID!): MutOut!
    deleteOrder(id: ID!): MutOut!
}
"#;
    let op = |name: &str, kind: OpKind, se: SideEffectHint, comp: &str| OperationDescriptor {
        name: name.to_owned(),
        kind: kind as i32,
        description: format!("m8 shop op {name}"),
        input_schema: None,
        output_schema: None,
        side_effect_hint: se as i32,
        idempotent_hint: kind == OpKind::Query || se != SideEffectHint::SeIrreversible,
        supports_dry_run: kind == OpKind::Mutation,
        compensation_operation: comp.to_owned(),
        examples: Vec::new(),
        cost_weight: 1,
        pagination: 0,
        key_fields: vec!["id".to_owned()],
        annotations: HashMap::new(),
    };
    let desc = ConnectorDescription {
        connector_id: branch_id.to_owned(),
        connector_version: "1.0.0".to_owned(),
        ngc_version: "gap/0.1".to_owned(),
        protocol: ProtoProtocol::Grpc as i32,
        spec_hash: "22".repeat(32),
        capabilities: Some(Capabilities {
            foreach_batch: true,
            idempotency: true,
            dry_run: true,
            ..Capabilities::default()
        }),
        limits: Some(Limits {
            max_batch_size: 64,
            max_in_flight: 64,
            max_page_size: 100,
            default_timeout_ms: 10_000,
            max_response_bytes: 1_048_576,
        }),
        schema_sdl: sdl.to_owned(),
        operations: vec![
            op("orders", OpKind::Query, SideEffectHint::SeNone, ""),
            op("order", OpKind::Query, SideEffectHint::SeNone, ""),
            op(
                "createOrder",
                OpKind::Mutation,
                SideEffectHint::SeReversible,
                "cancelOrder",
            ),
            op("cancelOrder", OpKind::Mutation, SideEffectHint::SeNone, ""),
            op(
                "deleteOrder",
                OpKind::Mutation,
                SideEffectHint::SeIrreversible,
                "",
            ),
        ],
        meta: None,
        auth: None,
    };

    MockConnector::new()
        .on_describe(move |_, _| {
            Ok(DescribeResponse {
                description: Some(desc.clone()),
                ..DescribeResponse::default()
            })
        })
        .on_query(|req, _scope| {
            let rows = if req.operation.contains("order") {
                let mut m = Map::new();
                m.insert("id".to_owned(), Value::String("ord-101".to_owned()));
                m.insert("sku".to_owned(), Value::String("sku-alpha".to_owned()));
                vec![json_map_to_prost_struct(&m)]
            } else {
                Vec::new()
            };
            Ok(Box::pin(stream::iter(vec![
                Ok(QueryResponse {
                    chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                        foreach_index: 0,
                        rows,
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
            ])))
        })
        .on_mutate(move |req, _scope| {
            if !req.dry_run {
                mutated.lock().unwrap().push(req.operation.clone());
            }
            let mut m = Map::new();
            m.insert("id".to_owned(), Value::String("ord-999".to_owned()));
            m.insert("sku".to_owned(), Value::String("sku-created".to_owned()));
            m.insert("ok".to_owned(), Value::Bool(true));
            let s = json_map_to_prost_struct(&m);
            Ok(MutateResponse {
                outcome: if req.dry_run {
                    MutationOutcome::OutcomeDryRun as i32
                } else {
                    MutationOutcome::OutcomeApplied as i32
                },
                was_replayed: false,
                result: if req.dry_run { None } else { Some(s.clone()) },
                dry_run_report: if req.dry_run { Some(s) } else { None },
                compensation_token: String::new(),
                error: None,
            })
        })
}

#[derive(Clone)]
pub(crate) struct MockShopFactory {
    pub(crate) mutated: Arc<Mutex<Vec<String>>>,
}

impl BranchFactory for MockShopFactory {
    fn build_branch<'a>(
        &'a self,
        _server_file: &'a ServerFile,
        _branch_index: usize,
        branch: &'a BranchSpec,
        _branch_uid: BranchUid,
    ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
        let mutated = Arc::clone(&self.mutated);
        Box::pin(async move {
            let connector = mock_shop_connector(branch.id.as_str(), mutated);
            wrap_connector(&branch.id, connector).await
        })
    }
}

pub(crate) fn load_server_file(dir: &Path, toml_str: &str) -> ServerFile {
    let path = dir.join("gap.toml");
    fs::write(&path, toml_str).unwrap();
    ServerFile::load(&path).unwrap()
}

pub(crate) fn setup_policies_dir(dir: &Path) -> PathBuf {
    let dst = dir.join("policies");
    fs::create_dir_all(&dst).unwrap();
    let src = repo_root().join("policies");
    fs::copy(
        src.join("schema.cedarschema"),
        dst.join("schema.cedarschema"),
    )
    .unwrap();
    fs::copy(src.join("default.cedar"), dst.join("01_default.cedar")).unwrap();
    fs::write(
        dst.join("02_admin_scopes.cedar"),
        r#"
@id("permit-scoped-admin-and-approval")
permit (
    principal,
    action in [
        Action::"DecideApproval",
        Action::"ProposeSource",
        Action::"DecideProposal",
        Action::"AdminIngest",
        Action::"AdminSchema"
    ],
    resource
) when {
    principal.tenant == resource.tenant && (
        principal.scopes.contains("tasks:decide")
        || principal.scopes.contains("admin:ingest")
        || principal.scopes.contains("admin:schema")
    )
};
"#,
    )
    .unwrap();
    dst
}

pub(crate) fn build_server_toml(
    base: &Path,
    policies_dir: Option<&Path>,
    sync_read_receipts: bool,
    inbound_enabled: bool,
    mtls_require_client_cert: bool,
    trust_tier: &str,
    spotlight: bool,
) -> String {
    let _spec_path = minimal_openapi_doc(base);
    let sqlite_path = base.join("state/gap.db");
    let policy_line = match policies_dir {
        Some(p) => format!("policy_dir = \"{}\"", p.display()),
        None => String::new(),
    };
    let inbound_extra = if inbound_enabled {
        format!(
            r#"
[federation]
node_id = "local-node"
inbound_enabled = true

[federation.mtls]
require_client_cert = {mtls_require_client_cert}
"#
        )
    } else {
        r#"
[federation]
inbound_enabled = false
"#
        .to_owned()
    };
    let hash_ro = hex_encode(&blake3_hash(b"key-readonly"));
    let hash_op = hex_encode(&blake3_hash(b"key-operator"));
    let hash_adm = hex_encode(&blake3_hash(b"key-admin"));
    format!(
        r#"
profile = "dev"

[gateway]
facade_spotlight = {spotlight}

[storage]
sqlite_path = "{}"

[audit]
sync_read_receipts = {sync_read_receipts}
anchor_v2_enabled = true

[auth]
allow_anonymous = false

[security]
{policy_line}

[[api_keys]]
id = "agent-readonly"
key_hash = "{hash_ro}"
tenant = "default"
scopes = ["read:all"]

[[api_keys]]
id = "operator"
key_hash = "{hash_op}"
tenant = "default"
scopes = ["read:all", "mutate:run"]

[[api_keys]]
id = "admin"
key_hash = "{hash_adm}"
tenant = "default"
scopes = ["read:all", "mutate:run", "tasks:decide", "admin:ingest", "admin:schema"]

{inbound_extra}

[[branches]]
id = "shop"
protocol = "openapi"
trust = "{trust_tier}"

[branches.openapi]
spec = "shop.openapi.json"
base_url = "https://shop.mock.local"
"#,
        sqlite_path.display(),
    )
}

pub(crate) async fn post_json(
    app: &Router,
    path: &str,
    bearer: &str,
    body: Value,
) -> (StatusCode, Value) {
    let req = Request::builder()
        .method("POST")
        .uri(path)
        .header(CONTENT_TYPE, "application/json")
        .header(AUTHORIZATION, format!("Bearer {bearer}"))
        .body(Body::from(serde_json::to_vec(&body).unwrap()))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 4 * 1024 * 1024)
        .await
        .unwrap();
    let parsed: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, parsed)
}

pub(crate) async fn post_mcp_json(
    app: &Router,
    bearer: &str,
    mcp_method: &str,
    mcp_name: Option<&str>,
    body: Value,
) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header(CONTENT_TYPE, "application/json")
        .header(ACCEPT, "application/json, text/event-stream")
        .header("MCP-Protocol-Version", "2026-07-28")
        .header("Mcp-Method", mcp_method)
        .header(AUTHORIZATION, format!("Bearer {bearer}"));
    if let Some(name) = mcp_name {
        builder = builder.header("Mcp-Name", name);
    }
    let req = builder
        .body(Body::from(serde_json::to_vec(&body).unwrap()))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 4 * 1024 * 1024)
        .await
        .unwrap();
    let parsed: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, parsed)
}

pub(crate) async fn post_raw_bytes(
    app: &Router,
    path: &str,
    bearer: &str,
    body: Value,
) -> (StatusCode, Vec<u8>) {
    let req = Request::builder()
        .method("POST")
        .uri(path)
        .header(CONTENT_TYPE, "application/json")
        .header(AUTHORIZATION, format!("Bearer {bearer}"))
        .body(Body::from(serde_json::to_vec(&body).unwrap()))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 4 * 1024 * 1024)
        .await
        .unwrap()
        .to_vec();
    (status, bytes)
}

pub(crate) async fn assemble_mock_shop(
    dir: &TempDir,
    use_real_policies: bool,
    sync_read_receipts: bool,
    inbound_enabled: bool,
    mtls_require_client_cert: bool,
    trust_tier: &str,
    spotlight: bool,
) -> (Assembled, Router, Arc<Mutex<Vec<String>>>, ServerFile) {
    let policies = if use_real_policies {
        Some(setup_policies_dir(dir.path()))
    } else {
        None
    };
    let toml_str = build_server_toml(
        dir.path(),
        policies.as_deref(),
        sync_read_receipts,
        inbound_enabled,
        mtls_require_client_cert,
        trust_tier,
        spotlight,
    );
    let sf = load_server_file(dir.path(), &toml_str);
    let mutated = Arc::new(Mutex::new(Vec::new()));
    let factory = MockShopFactory {
        mutated: Arc::clone(&mutated),
    };
    let assembled = assemble(&sf, &factory).await.unwrap();
    let app = router(Arc::clone(&assembled.app_state));
    (assembled, app, mutated, sf)
}

pub(crate) fn verify_receipt_with_anchor_and_commitment(
    receipt_val: &Value,
    vk: &gap_sec::crypto::Ed25519VerifyingKey,
    expected_commitment_hex: &str,
) {
    assert!(
        receipt_val.is_object(),
        "expected W3C VC receipt object, got: {receipt_val}"
    );
    let anchor_json_val = receipt_val
        .pointer("/credentialSubject/anchorProof/anchor")
        .unwrap_or_else(|| {
            panic!("receipt missing credentialSubject.anchorProof.anchor: {receipt_val}")
        });
    let anchor_raw = serde_json::to_string(anchor_json_val).unwrap();
    let sec_anchor_val = gap_sec::json::JsonValue::parse(&anchor_raw).unwrap();
    let anchor_v2 = gap_sec::audit::anchor::AuditAnchorV2::from_json_value(&sec_anchor_val)
        .expect("parse AuditAnchorV2 from receipt anchorProof.anchor");

    let receipt_str = serde_json::to_string(receipt_val).unwrap();
    let verified = gap_sec::audit::receipt::verify_execution_receipt_json(
        &receipt_str,
        vk,
        &gap_sec::audit::receipt::ReceiptVerifyOptions {
            require_anchor: true,
            anchor: Some(anchor_v2),
            ..gap_sec::audit::receipt::ReceiptVerifyOptions::default()
        },
    )
    .unwrap_or_else(|e| panic!("verify_execution_receipt_json failed: {e}; receipt={receipt_val}"));
    assert!(verified.anchor_verified, "anchor_verified must be true");
    assert_eq!(
        verified.receipt.credential_subject.audit_chain_commitment, expected_commitment_hex,
        "receipt auditChainCommitment must match tenant sequencer commitment"
    );
}

#[derive(Clone)]
pub(crate) struct DynamicPeerState {
    pub(crate) describe_resp: Arc<std::sync::RwLock<gap_proto::ngc::v1::DescribeResponse>>,
    pub(crate) rows: Arc<std::sync::RwLock<Vec<Value>>>,
    pub(crate) sketch_exact: bool,
    pub(crate) sketch_keys: Vec<String>,
}

pub(crate) struct DynamicPeerConnector {
    pub(crate) state: DynamicPeerState,
    pub(crate) op_name: String,
    pub(crate) calls: Arc<Mutex<Vec<String>>>,
}

impl gap_ngc_sdk::connector::Connector for DynamicPeerConnector {
    async fn describe(
        &self,
        req: gap_proto::ngc::v1::DescribeRequest,
        _scope: gap_ngc_sdk::connector::CallScope,
    ) -> gap_ngc_sdk::connector::NgcResult<gap_proto::ngc::v1::DescribeResponse> {
        let cur = self.state.describe_resp.read().unwrap().clone();
        if let Some(ref desc) = cur.description
            && !req.known_spec_hash.is_empty()
            && req.known_spec_hash == desc.spec_hash
            && cur.not_modified
        {
            return Ok(gap_proto::ngc::v1::DescribeResponse {
                not_modified: true,
                description: None,
            });
        }
        Ok(cur)
    }

    async fn query(
        &self,
        req: gap_proto::ngc::v1::QueryRequest,
        _scope: gap_ngc_sdk::connector::CallScope,
    ) -> gap_ngc_sdk::connector::NgcResult<
        gap_ngc_sdk::connector::BoxStream<gap_proto::ngc::v1::QueryResponse>,
    > {
        self.calls.lock().unwrap().push(req.operation.clone());
        let rows = self.state.rows.read().unwrap().clone();
        let mut items = Vec::new();
        if !rows.is_empty() {
            let proto_rows: Vec<prost_types::Struct> = rows
                .iter()
                .map(|r| {
                    let map = r.as_object().expect("row obj");
                    gap_ngc_sdk::error::json_map_to_prost_struct(map)
                })
                .collect();
            items.push(Ok(gap_proto::ngc::v1::QueryResponse {
                chunk: Some(gap_proto::ngc::v1::query_response::Chunk::Rows(
                    gap_proto::ngc::v1::RowSetChunk {
                        foreach_index: 0,
                        rows: proto_rows,
                        last_for_index: true,
                        error: None,
                    },
                )),
            }));
        }
        items.push(Ok(gap_proto::ngc::v1::QueryResponse {
            chunk: Some(gap_proto::ngc::v1::query_response::Chunk::Complete(
                gap_proto::ngc::v1::Complete {
                    upstream_calls: 1,
                    ..gap_proto::ngc::v1::Complete::default()
                },
            )),
        }));
        Ok(Box::pin(futures_util::stream::iter(items)))
    }

    async fn sketch(
        &self,
        req: gap_proto::ngc::v1::SketchRequest,
        _scope: gap_ngc_sdk::connector::CallScope,
    ) -> gap_ngc_sdk::connector::NgcResult<gap_proto::ngc::v1::SketchResponse> {
        let mut hashes: Vec<u64> = self
            .state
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
        let n_u64 = u64::try_from(self.state.sketch_keys.len()).unwrap_or(0);
        let n_u32 = u32::try_from(self.state.sketch_keys.len()).unwrap_or(u32::MAX);
        Ok(gap_proto::ngc::v1::SketchResponse {
            bottom_k_hashes: hashes,
            distinct_estimate: n_u64,
            sample_count: n_u32,
            null_ratio: 0.0,
            value_kind: "string".to_owned(),
            uniqueness_ratio: 1.0,
            exact: self.state.sketch_exact,
        })
    }

    async fn explain(
        &self,
        _req: gap_proto::ngc::v1::QueryRequest,
        _scope: gap_ngc_sdk::connector::CallScope,
    ) -> gap_ngc_sdk::connector::NgcResult<gap_proto::ngc::v1::ExplainResponse> {
        Ok(gap_proto::ngc::v1::ExplainResponse {
            native_query: self.op_name.clone(),
            details: None,
        })
    }
}

pub(crate) async fn spawn_http_ngc_peer(
    connector: DynamicPeerConnector,
) -> (String, tokio::task::JoinHandle<()>) {
    let core = Arc::new(gap_ngc_sdk::core::ServerCore::new(
        connector,
        gap_ngc_sdk::core::ServerConfig::default(),
    ));
    let app = gap_ngc_sdk::http::router(core);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), handle)
}

pub(crate) async fn spawn_mock_chroma_v2(
    captured_wheres: Arc<Mutex<Vec<Value>>>,
) -> (String, tokio::task::JoinHandle<()>) {
    use axum::extract::{Path, State};
    use axum::routing::{get, post};

    #[derive(Clone)]
    struct ChromaState {
        captured: Arc<Mutex<Vec<Value>>>,
    }

    async fn list_cols() -> axum::Json<Value> {
        axum::Json(json!([{
            "name": "docs",
            "metadata": { "hnsw:space": "cosine" }
        }]))
    }

    async fn get_col(Path((_t, _d, col)): Path<(String, String, String)>) -> axum::Json<Value> {
        axum::Json(json!({
            "name": col,
            "metadata": { "hnsw:space": "cosine" }
        }))
    }

    async fn query_col(
        State(st): State<ChromaState>,
        axum::Json(body): axum::Json<Value>,
    ) -> axum::Json<Value> {
        if let Some(w) = body.get("where") {
            st.captured.lock().unwrap().push(w.clone());
        }
        axum::Json(json!({
            "ids": [["chroma-doc-1"]],
            "distances": [[0.12]],
            "metadatas": [[{"tenant_id": "acme", "title": "chroma-hit"}]],
            "documents": [["chroma body"]]
        }))
    }

    let app = axum::Router::new()
        .route(
            "/api/v2/tenants/{t}/databases/{d}/collections",
            get(list_cols),
        )
        .route(
            "/api/v2/tenants/{t}/databases/{d}/collections/{col}",
            get(get_col),
        )
        .route(
            "/api/v2/tenants/{t}/databases/{d}/collections/{col}/query",
            post(query_col),
        )
        .with_state(ChromaState {
            captured: captured_wheres,
        });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), handle)
}

pub(crate) type CapturedPgQueries = Arc<Mutex<Vec<(String, Vec<String>)>>>;

pub(crate) async fn spawn_mock_pgvector(
    captured_queries: CapturedPgQueries,
) -> (String, tokio::task::JoinHandle<()>) {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    fn pg_frame(tag: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + 4 + payload.len());
        out.push(tag);
        let len = u32::try_from(4 + payload.len()).unwrap();
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    fn pg_row_desc(cols: &[&str]) -> Vec<u8> {
        let mut p = Vec::new();
        p.extend_from_slice(&(u16::try_from(cols.len()).unwrap()).to_be_bytes());
        for c in cols {
            p.extend_from_slice(c.as_bytes());
            p.push(0);
            p.extend_from_slice(&0_u32.to_be_bytes()); // table oid
            p.extend_from_slice(&0_u16.to_be_bytes()); // col attr
            p.extend_from_slice(&25_u32.to_be_bytes()); // text oid
            p.extend_from_slice(&(-1_i16).to_be_bytes()); // type size
            p.extend_from_slice(&(-1_i32).to_be_bytes()); // type mod
            p.extend_from_slice(&0_u16.to_be_bytes()); // text format
        }
        pg_frame(b'T', &p)
    }

    fn pg_data_row(vals: &[&str]) -> Vec<u8> {
        let mut p = Vec::new();
        p.extend_from_slice(&(u16::try_from(vals.len()).unwrap()).to_be_bytes());
        for v in vals {
            let b = v.as_bytes();
            p.extend_from_slice(&(i32::try_from(b.len()).unwrap()).to_be_bytes());
            p.extend_from_slice(b);
        }
        pg_frame(b'D', &p)
    }

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let cap = Arc::clone(&captured_queries);
            tokio::spawn(async move {
                let mut len_buf = [0_u8; 4];
                if sock.read_exact(&mut len_buf).await.is_err() {
                    return;
                }
                let startup_len = u32::from_be_bytes(len_buf) as usize;
                let mut startup_rest = vec![0_u8; startup_len.saturating_sub(4)];
                if sock.read_exact(&mut startup_rest).await.is_err() {
                    return;
                }
                // AuthenticationOk + ReadyForQuery ('I')
                let mut hello = pg_frame(b'R', &0_u32.to_be_bytes());
                hello.extend_from_slice(&pg_frame(b'Z', b"I"));
                if sock.write_all(&hello).await.is_err() {
                    return;
                }

                let mut last_sql = String::new();
                let mut last_params: Vec<String> = Vec::new();
                loop {
                    let mut hdr = [0_u8; 5];
                    if sock.read_exact(&mut hdr).await.is_err() {
                        break;
                    }
                    let tag = hdr[0];
                    let msg_len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
                    let mut body = vec![0_u8; msg_len.saturating_sub(4)];
                    if sock.read_exact(&mut body).await.is_err() {
                        break;
                    }
                    match tag {
                        b'X' => break,
                        b'P' => {
                            // unnamed stmt \0 sql \0 ...
                            if let Some(first_nul) = body.iter().position(|&b| b == 0) {
                                let after = &body[first_nul + 1..];
                                let end = after.iter().position(|&b| b == 0).unwrap_or(after.len());
                                last_sql = String::from_utf8_lossy(&after[..end]).into_owned();
                            }
                        }
                        b'B' => {
                            last_params.clear();
                            if let Some(n1) = body.iter().position(|&b| b == 0) {
                                let r1 = &body[n1 + 1..];
                                if let Some(n2) = r1.iter().position(|&b| b == 0) {
                                    let r2 = &r1[n2 + 1..];
                                    if r2.len() >= 2 {
                                        let nfmt = u16::from_be_bytes([r2[0], r2[1]]) as usize;
                                        let mut pos = 2 + nfmt * 2;
                                        if pos + 2 <= r2.len() {
                                            let np =
                                                u16::from_be_bytes([r2[pos], r2[pos + 1]]) as usize;
                                            pos += 2;
                                            for _ in 0..np {
                                                if pos + 4 > r2.len() {
                                                    break;
                                                }
                                                let plen = i32::from_be_bytes([
                                                    r2[pos],
                                                    r2[pos + 1],
                                                    r2[pos + 2],
                                                    r2[pos + 3],
                                                ]);
                                                pos += 4;
                                                if plen >= 0 && pos + (plen as usize) <= r2.len() {
                                                    last_params.push(
                                                        String::from_utf8_lossy(
                                                            &r2[pos..pos + (plen as usize)],
                                                        )
                                                        .into_owned(),
                                                    );
                                                    pos += plen as usize;
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        b'S' => {
                            cap.lock()
                                .unwrap()
                                .push((last_sql.clone(), last_params.clone()));
                            let mut resp = Vec::new();
                            if last_sql.contains("information_schema.tables") {
                                resp.extend_from_slice(&pg_row_desc(&["table_name"]));
                                resp.extend_from_slice(&pg_data_row(&["vec_docs"]));
                                resp.extend_from_slice(&pg_frame(b'C', b"SELECT 1\0"));
                            } else if last_sql.contains("ORDER BY") {
                                resp.extend_from_slice(&pg_row_desc(&["id", "score", "payload"]));
                                resp.extend_from_slice(&pg_data_row(&[
                                    "pg-doc-1",
                                    "0.93",
                                    r#"{"tenant_id":"acme","title":"pg-hit"}"#,
                                ]));
                                resp.extend_from_slice(&pg_frame(b'C', b"SELECT 1\0"));
                            } else {
                                resp.extend_from_slice(&pg_row_desc(&["?column?"]));
                                resp.extend_from_slice(&pg_data_row(&["1"]));
                                resp.extend_from_slice(&pg_frame(b'C', b"SELECT 1\0"));
                            }
                            resp.extend_from_slice(&pg_frame(b'Z', b"I"));
                            let _ = sock.write_all(&resp).await;
                        }
                        _ => {}
                    }
                }
            });
        }
    });
    (format!("postgres://{addr}/gap"), handle)
}

pub(crate) struct MockShopWithDefaultFallbackFactory;

impl BranchFactory for MockShopWithDefaultFallbackFactory {
    fn build_branch<'a>(
        &'a self,
        server_file: &'a ServerFile,
        index: usize,
        branch: &'a BranchSpec,
        uid: BranchUid,
    ) -> std::pin::Pin<
        Box<
            dyn futures_util::Future<
                    Output = Result<BranchRuntime, gap_server::assemble::BranchBuildError>,
                > + Send
                + 'a,
        >,
    > {
        Box::pin(async move {
            if branch.id.as_str() == "shop" {
                let mock =
                    mock_shop_connector(branch.id.as_str(), Arc::new(Mutex::new(Vec::new())));
                return wrap_connector(&branch.id, mock).await;
            }
            DefaultBranchFactory
                .build_branch(server_file, index, branch, uid)
                .await
        })
    }
}

#[derive(Clone)]
pub(crate) struct MultiBranchTestFactory;

impl BranchFactory for MultiBranchTestFactory {
    fn build_branch<'a>(
        &'a self,
        _server_file: &'a ServerFile,
        _branch_index: usize,
        branch: &'a BranchSpec,
        _branch_uid: BranchUid,
    ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
        let branch_id = branch.id.clone();
        let id = branch_id.as_str().to_owned();
        Box::pin(async move {
            let (sdl, ops) = match id.as_str() {
                "pub_b" => (
                    r#"
                    type PublicItemsResult { id: ID! label: String! }
                    input CreateItemInput { secret_note: String! }
                    type Query { publicItems: [PublicItemsResult!]! }
                    type Mutation { createItem(input: CreateItemInput!): PublicItemsResult! }
                    "#,
                    vec![
                        OperationDescriptor {
                            name: "publicItems".to_owned(),
                            kind: OpKind::Query as i32,
                            description: "List public items in catalog".to_owned(),
                            input_schema: None,
                            output_schema: None,
                            side_effect_hint: SideEffectHint::SeNone as i32,
                            idempotent_hint: true,
                            supports_dry_run: false,
                            compensation_operation: String::new(),
                            examples: Vec::new(),
                            cost_weight: 1,
                            pagination: 0,
                            key_fields: Vec::new(),
                            annotations: HashMap::new(),
                        },
                        OperationDescriptor {
                            name: "createItem".to_owned(),
                            kind: OpKind::Mutation as i32,
                            description: "Create sensitive item irreversibly".to_owned(),
                            input_schema: None,
                            output_schema: None,
                            side_effect_hint: SideEffectHint::SeIrreversible as i32,
                            idempotent_hint: false,
                            supports_dry_run: true,
                            compensation_operation: String::new(),
                            examples: Vec::new(),
                            cost_weight: 2,
                            pagination: 0,
                            key_fields: Vec::new(),
                            annotations: HashMap::new(),
                        },
                    ],
                ),
                "t2vault" => (
                    r#"
                    type VaultSecretsResult { vault_id: ID! classified_payload: String! }
                    type Query { vaultSecrets: [VaultSecretsResult!]! }
                    "#,
                    vec![OperationDescriptor {
                        name: "vaultSecrets".to_owned(),
                        kind: OpKind::Query as i32,
                        description: "Read classified T2 vault secrets".to_owned(),
                        input_schema: None,
                        output_schema: None,
                        side_effect_hint: SideEffectHint::SeNone as i32,
                        idempotent_hint: true,
                        supports_dry_run: false,
                        compensation_operation: String::new(),
                        examples: Vec::new(),
                        cost_weight: 1,
                        pagination: 0,
                        key_fields: Vec::new(),
                        annotations: HashMap::new(),
                    }],
                ),
                _ => (
                    r#"
                    type QuarData { id: ID! }
                    type Query { quarItems: [QuarData!]! }
                    "#,
                    vec![OperationDescriptor {
                        name: "quarItems".to_owned(),
                        kind: OpKind::Query as i32,
                        description: "Quarantined catalog items".to_owned(),
                        input_schema: None,
                        output_schema: None,
                        side_effect_hint: SideEffectHint::SeNone as i32,
                        idempotent_hint: true,
                        supports_dry_run: false,
                        compensation_operation: String::new(),
                        examples: Vec::new(),
                        cost_weight: 1,
                        pagination: 0,
                        key_fields: Vec::new(),
                        annotations: HashMap::new(),
                    }],
                ),
            };
            let desc = ConnectorDescription {
                connector_id: id.clone(),
                connector_version: "1.0.0".to_owned(),
                ngc_version: "gap/0.1".to_owned(),
                protocol: ProtoProtocol::Grpc as i32,
                spec_hash: "aa".repeat(32),
                capabilities: Some(Capabilities::default()),
                limits: Some(Limits {
                    max_batch_size: 16,
                    max_in_flight: 16,
                    max_page_size: 100,
                    default_timeout_ms: 30_000,
                    max_response_bytes: 4 * 1024 * 1024,
                }),
                schema_sdl: sdl.to_owned(),
                operations: ops,
                meta: None,
                auth: None,
            };
            let connector = MockConnector::new()
                .on_describe(move |_, _| {
                    Ok(DescribeResponse {
                        description: Some(desc.clone()),
                        ..DescribeResponse::default()
                    })
                })
                .on_query(|_, _| {
                    let mut m = Map::new();
                    m.insert("id".to_owned(), Value::String("p1".to_owned()));
                    m.insert("label".to_owned(), Value::String("public".to_owned()));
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
                    ])))
                });
            wrap_connector(&branch_id, connector).await
        })
    }
}

pub(crate) async fn assemble_multi_branch_prod(dir: &TempDir) -> (Assembled, Router) {
    let policies = setup_policies_dir(dir.path());
    let _spec = minimal_openapi_doc(dir.path());
    let sqlite_path = dir.path().join("state/gap.db");
    let hash_unpriv = hex_encode(&blake3_hash(b"key-unpriv"));
    let hash_ro = hex_encode(&blake3_hash(b"key-ro-agent"));
    let toml_text = format!(
        r#"
profile = "prod"

[storage]
sqlite_path = "{}"

[auth]
allow_anonymous = false

[security]
policy_dir = "{}"

[[api_keys]]
id = "unpriv"
key_hash = "{hash_unpriv}"
tenant = "default"
scopes = []

[[api_keys]]
id = "ro-agent"
key_hash = "{hash_ro}"
tenant = "default"
scopes = ["read:all"]

[[branches]]
id = "pub_b"
protocol = "openapi"
trust = "T1"
[branches.openapi]
spec = "shop.openapi.json"
base_url = "https://pub.mock.local"

[[branches]]
id = "t2vault"
protocol = "openapi"
trust = "T2"
[branches.openapi]
spec = "shop.openapi.json"
base_url = "https://t2.mock.local"

[[branches]]
id = "quar"
protocol = "openapi"
trust = "T1"
[branches.openapi]
spec = "shop.openapi.json"
base_url = "https://quar.mock.local"
"#,
        sqlite_path.display(),
        policies.display(),
    );
    let sf = load_server_file(dir.path(), &toml_text);
    let assembled = assemble(&sf, &MultiBranchTestFactory).await.unwrap();

    // Quarantine the `quar` branch in the published snapshot (`ING-052`).
    {
        let cur = assembled.snapshot_handle.pin();
        let mut next =
            cur.next_generation(cur.generation + 1, cur.built_at, "quarantine-quar", None);
        let q_uids: Vec<_> = next
            .branches
            .iter()
            .filter_map(|(u, b)| (b.id.as_str() == "quar").then_some(*u))
            .collect();
        for uid in q_uids {
            if let Some(bd) = next.branches.get(&uid) {
                let mut upd = (**bd).clone();
                upd.status = gap_core::snapshot::BranchStatus::Quarantined;
                next.branches.insert(uid, Arc::new(upd));
            }
        }
        assembled.snapshot_handle.publish(next).unwrap();
    }

    let app = router(Arc::clone(&assembled.app_state));
    (assembled, app)
}

pub(crate) fn mock_shop_connector_with_delete_safe(
    branch_id: &str,
    mutated: Arc<Mutex<Vec<String>>>,
) -> MockConnector {
    let sdl = r#"
type Order {
    id: ID!
    sku: String!
}
type MutOut {
    id: ID!
    ok: Boolean!
}
type Query {
    orders(first: Int): [Order!]!
    order(id: ID!): Order
}
type Mutation {
    createOrder(sku: String!): Order! @compensate(with: "cancelOrder")
    cancelOrder(id: ID!): MutOut!
    deleteOrder(id: ID!): MutOut!
    deleteSafe(id: ID!): MutOut! @compensate(with: "cancelOrder")
}
"#;
    let op = |name: &str, kind: OpKind, se: SideEffectHint, comp: &str| OperationDescriptor {
        name: name.to_owned(),
        kind: kind as i32,
        description: format!("m8 shop op {name}"),
        input_schema: None,
        output_schema: None,
        side_effect_hint: se as i32,
        idempotent_hint: kind == OpKind::Query || se != SideEffectHint::SeIrreversible,
        supports_dry_run: kind == OpKind::Mutation,
        compensation_operation: comp.to_owned(),
        examples: Vec::new(),
        cost_weight: 1,
        pagination: 0,
        key_fields: vec!["id".to_owned()],
        annotations: HashMap::new(),
    };
    let desc = ConnectorDescription {
        connector_id: branch_id.to_owned(),
        connector_version: "1.0.0".to_owned(),
        ngc_version: "gap/0.1".to_owned(),
        protocol: ProtoProtocol::Grpc as i32,
        spec_hash: "22".repeat(32),
        capabilities: Some(Capabilities {
            foreach_batch: true,
            idempotency: true,
            dry_run: true,
            ..Capabilities::default()
        }),
        limits: Some(Limits {
            max_batch_size: 64,
            max_in_flight: 64,
            max_page_size: 100,
            default_timeout_ms: 10_000,
            max_response_bytes: 1_048_576,
        }),
        schema_sdl: sdl.to_owned(),
        operations: vec![
            op("orders", OpKind::Query, SideEffectHint::SeNone, ""),
            op("order", OpKind::Query, SideEffectHint::SeNone, ""),
            op(
                "createOrder",
                OpKind::Mutation,
                SideEffectHint::SeReversible,
                "cancelOrder",
            ),
            op("cancelOrder", OpKind::Mutation, SideEffectHint::SeNone, ""),
            op(
                "deleteOrder",
                OpKind::Mutation,
                SideEffectHint::SeIrreversible,
                "",
            ),
            op(
                "deleteSafe",
                OpKind::Mutation,
                SideEffectHint::SeIrreversible,
                "cancelOrder",
            ),
        ],
        meta: None,
        auth: None,
    };

    MockConnector::new()
        .on_describe(move |_, _| {
            Ok(DescribeResponse {
                description: Some(desc.clone()),
                ..DescribeResponse::default()
            })
        })
        .on_query(|req, _scope| {
            let rows = if req.operation.contains("order") {
                let mut m = Map::new();
                m.insert("id".to_owned(), Value::String("ord-101".to_owned()));
                m.insert("sku".to_owned(), Value::String("sku-alpha".to_owned()));
                vec![json_map_to_prost_struct(&m)]
            } else {
                Vec::new()
            };
            Ok(Box::pin(stream::iter(vec![
                Ok(QueryResponse {
                    chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                        foreach_index: 0,
                        rows,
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
            ])))
        })
        .on_mutate(move |req, _scope| {
            if !req.dry_run {
                mutated.lock().unwrap().push(req.operation.clone());
            }
            let mut m = Map::new();
            m.insert("id".to_owned(), Value::String("ord-999".to_owned()));
            m.insert("sku".to_owned(), Value::String("sku-created".to_owned()));
            m.insert("ok".to_owned(), Value::Bool(true));
            let s = json_map_to_prost_struct(&m);
            Ok(MutateResponse {
                outcome: if req.dry_run {
                    MutationOutcome::OutcomeDryRun as i32
                } else {
                    MutationOutcome::OutcomeApplied as i32
                },
                was_replayed: false,
                result: if req.dry_run { None } else { Some(s.clone()) },
                dry_run_report: if req.dry_run { Some(s) } else { None },
                compensation_token: String::new(),
                error: None,
            })
        })
}

pub(crate) fn expire_pending_task_in_store(
    state_dir: &Path,
    tenant: &gap_core::ids::TenantId,
    task_id_str: &str,
) {
    use gap_store::tasks::{TaskStatus, TaskStore as _, TaskTransitionRequest};
    let store =
        gap_store::tasks::SqliteTaskStore::open(state_dir.join("tasks.db")).expect("open tasks.db");
    let tid: gap_core::ids::TaskId = task_id_str.parse().expect("parse task_id");
    let scope = tenant.scope();
    let rec = store
        .get_task(&scope, tid)
        .expect("get_task")
        .expect("task must exist");
    assert_eq!(rec.status, TaskStatus::InputRequired);
    let mut payload: Value = serde_json::from_str(&rec.payload_json).expect("json payload");
    if let Some(obj) = payload.as_object_mut() {
        if obj.contains_key("expires_at") {
            obj.insert(
                "expires_at".to_owned(),
                Value::String("1970-01-01T00:00:01Z".to_owned()),
            );
        }
        if let Some(pa) = obj
            .get_mut("pending_approval")
            .and_then(Value::as_object_mut)
        {
            pa.insert(
                "expires_at".to_owned(),
                Value::String("1970-01-01T00:00:01Z".to_owned()),
            );
        }
        if let Some(pad) = obj
            .get_mut("pending_approval_detail")
            .and_then(Value::as_object_mut)
        {
            pad.insert(
                "expires_at".to_owned(),
                Value::String("1970-01-01T00:00:01Z".to_owned()),
            );
        }
    }
    let updated_json = serde_json::to_string(&payload).unwrap();
    let now = gap_core::clock::Timestamp::from_unix_millis(1_700_000_000_000).unwrap();
    store
        .transition_task(
            &scope,
            &TaskTransitionRequest {
                task_id: tid,
                to_status: TaskStatus::Working,
                payload_json: Some(updated_json.clone()),
                lease_owner: Some(None),
                lease_expires_at: Some(None),
                event_payload_json: r#"{"phase":"test-expire-step1"}"#.to_owned(),
                now,
            },
        )
        .expect("InputRequired -> Working");
    store
        .transition_task(
            &scope,
            &TaskTransitionRequest {
                task_id: tid,
                to_status: TaskStatus::InputRequired,
                payload_json: Some(updated_json),
                lease_owner: Some(None),
                lease_expires_at: Some(None),
                event_payload_json: r#"{"phase":"test-expire-step2"}"#.to_owned(),
                now,
            },
        )
        .expect("Working -> InputRequired");
}
