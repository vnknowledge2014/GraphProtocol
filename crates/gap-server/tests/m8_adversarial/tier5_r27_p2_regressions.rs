use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::Router;
use axum::body::Body;
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE};
use axum::http::{Request, StatusCode};
use futures_util::stream;
use gap_core::ids::BranchUid;
use gap_core::traits::BoxFuture;
use gap_ngc_sdk::error::json_map_to_prost_struct;
use gap_ngc_sdk::mock::MockConnector;
use gap_proto::ngc::v1::{
    Capabilities, Complete, ConnectorDescription, DescribeResponse, Limits, MutateResponse,
    MutationOutcome, OpKind, OperationDescriptor, Protocol as ProtoProtocol, QueryResponse,
    RowSetChunk, SideEffectHint, query_response,
};
use gap_sec::audit::{ReceiptDecision, ReceiptVerifyOptions, verify_execution_receipt_json};
use gap_sec::crypto::{blake3_hash, hex_encode};
use gap_server::assemble::{
    BranchBuildError, BranchFactory, BranchRuntime, ServerFile, assemble_with_persisted_store,
    wrap_connector,
};
use serde_json::{Value, json};
use tempfile::TempDir;
use tower::ServiceExt as _;

fn repo_root() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("canonical repo root")
}

fn setup_policies(dir: &Path, extra_cedar: Option<&str>) -> std::path::PathBuf {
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
        dst.join("02_roles.cedar"),
        r#"
@id("permit-scoped-approve-decide-r27")
permit (
principal,
action == Action::"DecideApproval",
resource
) when {
principal.tenant == resource.tenant && principal.scopes.contains("tasks:decide")
};
"#,
    )
    .unwrap();
    if let Some(extra) = extra_cedar {
        fs::write(dst.join("03_extra.cedar"), extra).unwrap();
    }
    dst
}

async fn post_graphql(app: &Router, token: &str, body: Value) -> (StatusCode, Value, String) {
    post_graphql_headers(app, token, None, body).await
}

async fn post_graphql_headers(
    app: &Router,
    token: &str,
    idem_key: Option<&str>,
    body: Value,
) -> (StatusCode, Value, String) {
    let mut builder = Request::builder()
        .method("POST")
        .uri("/graphql")
        .header(CONTENT_TYPE, "application/json")
        .header(AUTHORIZATION, format!("Bearer {token}"));
    if let Some(k) = idem_key {
        builder = builder.header("Idempotency-Key", k);
    }
    let req = builder
        .body(Body::from(serde_json::to_vec(&body).unwrap()))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 4 * 1024 * 1024)
        .await
        .unwrap();
    let raw = String::from_utf8_lossy(&bytes).into_owned();
    let parsed: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, parsed, raw)
}

#[derive(Clone)]
struct R27ShopAndKbFactory {
    orders_calls: Arc<AtomicUsize>,
    order_by_input_calls: Arc<AtomicUsize>,
    create_calls: Arc<AtomicUsize>,
    delete_calls: Arc<AtomicUsize>,
    search_calls: Arc<AtomicUsize>,
    dry_run_cap: bool,
}

impl BranchFactory for R27ShopAndKbFactory {
    fn build_branch<'a>(
        &'a self,
        _server_file: &'a ServerFile,
        _branch_index: usize,
        branch: &'a gap_core::config::BranchSpec,
        _branch_uid: BranchUid,
    ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
        let bid = branch.id.as_str().to_owned();
        let orders_calls = Arc::clone(&self.orders_calls);
        let ob_calls = Arc::clone(&self.order_by_input_calls);
        let create_calls = Arc::clone(&self.create_calls);
        let delete_calls = Arc::clone(&self.delete_calls);
        let search_calls = Arc::clone(&self.search_calls);
        let dry_run_cap = self.dry_run_cap;
        Box::pin(async move {
            if bid == "shop" {
                let sdl = r#"
input OrderLookupInput { id: ID! }
type Order { id: ID! sku: String! }
type MutAck { id: ID! ok: Boolean! }
type Query {
orders: [Order!]! @cost(weight: 1)
orderByInput(input: OrderLookupInput!): Order @cost(weight: 2)
}
type Mutation {
createOrder(sku: String!): Order! @sideEffect(level: REVERSIBLE) @compensate(with: "cancelOrder")
cancelOrder(compensationToken: String): Boolean! @sideEffect(level: NONE)
deleteOrder(id: ID!): MutAck! @sideEffect(level: IRREVERSIBLE) @compensate(with: "cancelOrder")
}
"#;
                let desc = ConnectorDescription {
                    connector_id: bid.clone(),
                    connector_version: "1.0.0".to_owned(),
                    ngc_version: "gap/0.1".to_owned(),
                    protocol: ProtoProtocol::Grpc as i32,
                    spec_hash: "e1".repeat(32),
                    capabilities: Some(Capabilities {
                        idempotency: true,
                        dry_run: dry_run_cap,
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
                        OperationDescriptor {
                            name: "orders".to_owned(),
                            kind: OpKind::Query as i32,
                            description: "orders".to_owned(),
                            side_effect_hint: SideEffectHint::SeNone as i32,
                            cost_weight: 1,
                            ..OperationDescriptor::default()
                        },
                        OperationDescriptor {
                            name: "orderByInput".to_owned(),
                            kind: OpKind::Query as i32,
                            description: "orderByInput".to_owned(),
                            side_effect_hint: SideEffectHint::SeNone as i32,
                            cost_weight: 2,
                            ..OperationDescriptor::default()
                        },
                        OperationDescriptor {
                            name: "createOrder".to_owned(),
                            kind: OpKind::Mutation as i32,
                            description: "createOrder".to_owned(),
                            side_effect_hint: SideEffectHint::SeReversible as i32,
                            idempotent_hint: true,
                            compensation_operation: "cancelOrder".to_owned(),
                            cost_weight: 1,
                            ..OperationDescriptor::default()
                        },
                        OperationDescriptor {
                            name: "cancelOrder".to_owned(),
                            kind: OpKind::Mutation as i32,
                            description: "cancelOrder".to_owned(),
                            side_effect_hint: SideEffectHint::SeNone as i32,
                            idempotent_hint: true,
                            cost_weight: 1,
                            ..OperationDescriptor::default()
                        },
                        OperationDescriptor {
                            name: "deleteOrder".to_owned(),
                            kind: OpKind::Mutation as i32,
                            description: "deleteOrder".to_owned(),
                            side_effect_hint: SideEffectHint::SeIrreversible as i32,
                            idempotent_hint: true,
                            compensation_operation: "cancelOrder".to_owned(),
                            cost_weight: 2,
                            ..OperationDescriptor::default()
                        },
                    ],
                    ..ConnectorDescription::default()
                };
                let conn = MockConnector::new()
                    .on_describe(move |_, _| {
                        Ok(DescribeResponse {
                            description: Some(desc.clone()),
                            ..DescribeResponse::default()
                        })
                    })
                    .on_query(move |req, _| {
                        let row = if req.operation.ends_with("orderByInput") {
                            ob_calls.fetch_add(1, Ordering::SeqCst);
                            json!({ "id": "ord-secret", "sku": "secret-sku" })
                        } else {
                            orders_calls.fetch_add(1, Ordering::SeqCst);
                            json!({ "id": "ord-1", "sku": "sku-1" })
                        };
                        Ok(Box::pin(stream::iter(vec![
                            Ok(QueryResponse {
                                chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                    foreach_index: 0,
                                    rows: vec![json_map_to_prost_struct(row.as_object().unwrap())],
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
                    .on_mutate(move |req, _| {
                        if req.operation.ends_with("deleteOrder") {
                            delete_calls.fetch_add(1, Ordering::SeqCst);
                            return Ok(MutateResponse {
                                outcome: MutationOutcome::OutcomeApplied as i32,
                                result: Some(json_map_to_prost_struct(
                                    json!({ "id": "ord-1", "ok": true }).as_object().unwrap(),
                                )),
                                ..MutateResponse::default()
                            });
                        }
                        create_calls.fetch_add(1, Ordering::SeqCst);
                        if req.dry_run {
                            return Ok(MutateResponse {
                                outcome: MutationOutcome::OutcomeDryRun as i32,
                                dry_run_report: Some(json_map_to_prost_struct(
                                    json!({ "id": "dry-1", "sku": "dry-sku" })
                                        .as_object()
                                        .unwrap(),
                                )),
                                ..MutateResponse::default()
                            });
                        }
                        Ok(MutateResponse {
                            outcome: MutationOutcome::OutcomeApplied as i32,
                            result: Some(json_map_to_prost_struct(
                                json!({ "id": "ord-new", "sku": "sku-new" })
                                    .as_object()
                                    .unwrap(),
                            )),
                            compensation_token: "tok-c".to_owned(),
                            ..MutateResponse::default()
                        })
                    });
                wrap_connector(&branch.id, conn).await
            } else {
                let sdl = r#"
input VecInput { space: String! vector: [Float!]! topK: Int! }
type VecHit { id: ID! score: Float! }
type Query {
searchVectors(input: VecInput!): [VecHit!]! @cost(weight: 1)
}
type Mutation {
deletePoints(input: VecInput!): Boolean! @cost(weight: 1) @sideEffect(level: NONE)
}
"#;
                let desc = ConnectorDescription {
                    connector_id: bid.clone(),
                    connector_version: "1.0.0".to_owned(),
                    ngc_version: "gap/0.1".to_owned(),
                    protocol: ProtoProtocol::Grpc as i32,
                    spec_hash: "e2".repeat(32),
                    capabilities: Some(Capabilities {
                        foreach_batch: true,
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
                        OperationDescriptor {
                            name: "searchVectors".to_owned(),
                            kind: OpKind::Query as i32,
                            description: "searchVectors".to_owned(),
                            side_effect_hint: SideEffectHint::SeNone as i32,
                            idempotent_hint: true,
                            cost_weight: 1,
                            ..OperationDescriptor::default()
                        },
                        OperationDescriptor {
                            name: "deletePoints".to_owned(),
                            kind: OpKind::Mutation as i32,
                            description: "deletePoints".to_owned(),
                            side_effect_hint: SideEffectHint::SeNone as i32,
                            idempotent_hint: true,
                            cost_weight: 1,
                            ..OperationDescriptor::default()
                        },
                    ],
                    ..ConnectorDescription::default()
                };
                let conn = MockConnector::new()
                    .on_describe(move |_, _| {
                        Ok(DescribeResponse {
                            description: Some(desc.clone()),
                            ..DescribeResponse::default()
                        })
                    })
                    .on_query(move |_, _| {
                        search_calls.fetch_add(1, Ordering::SeqCst);
                        Ok(Box::pin(stream::iter(vec![
                            Ok(QueryResponse {
                                chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                    foreach_index: 0,
                                    rows: vec![json_map_to_prost_struct(
                                        json!({ "id": "hit-1", "score": 0.99 })
                                            .as_object()
                                            .unwrap(),
                                    )],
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
                    .on_mutate(move |_, _| {
                        delete_calls.fetch_add(1, Ordering::SeqCst);
                        Ok(MutateResponse {
                            outcome: MutationOutcome::OutcomeApplied as i32,
                            result: Some(json_map_to_prost_struct(
                                json!({ "value": true }).as_object().unwrap(),
                            )),
                            ..MutateResponse::default()
                        })
                    });
                wrap_connector(&branch.id, conn).await
            }
        })
    }
}

fn write_r27_server_toml(
    dir: &Path,
    pol_dir: &Path,
    extra_keys: &str,
    include_kb: bool,
) -> ServerFile {
    let openapi_path = dir.join("shop.openapi.json");
    fs::write(
        &openapi_path,
        serde_json::to_vec(&json!({
            "openapi": "3.0.3",
            "info": { "title": "R27 P2", "version": "1.0.0" },
            "paths": {}
        }))
        .unwrap(),
    )
    .unwrap();
    let sqlite_path = dir.join("state/gap.db");
    let hash_op = hex_encode(&blake3_hash(b"key-operator"));
    let hash_adm = hex_encode(&blake3_hash(b"key-admin"));
    let hash_ro = hex_encode(&blake3_hash(b"key-readonly"));
    let kb_section = if include_kb {
        r#"
[[branches]]
id = "kb"
protocol = "openapi"
trust = "T0"
[branches.openapi]
spec = "shop.openapi.json"
base_url = "https://kb.mock.local"
"#
    } else {
        ""
    };
    let toml = format!(
        r#"
profile = "dev"
[gateway]
default_tenant = "acme"
[storage]
sqlite_path = "{}"
[audit]
sync_read_receipts = true
[limits]
max_cost_units = 50000
[auth]
allow_anonymous = false
[security]
policy_dir = "{}"
[[api_keys]]
id = "operator"
key_hash = "{hash_op}"
tenant = "acme"
scopes = ["read:all", "mutate:run", "tasks:submit"]
[[api_keys]]
id = "admin"
key_hash = "{hash_adm}"
tenant = "acme"
scopes = ["read:all", "mutate:run", "tasks:submit", "tasks:decide"]
[[api_keys]]
id = "readonly"
key_hash = "{hash_ro}"
tenant = "acme"
scopes = ["read:all"]
{extra_keys}
[[branches]]
id = "shop"
protocol = "openapi"
trust = "T0"
[branches.openapi]
spec = "shop.openapi.json"
base_url = "https://shop.mock.local"
{kb_section}
"#,
        sqlite_path.display(),
        pol_dir.display(),
    );
    let toml_path = dir.join("gap.toml");
    fs::write(&toml_path, toml).unwrap();
    ServerFile::load(&toml_path).unwrap()
}

// spec: REC-003, REC-009, SEC-021
#[tokio::test]
async fn r27_p2_bug1_direct_mutation_unexecuted_aborts_never_attribute_branch_or_side_effect() {
    let orders_calls = Arc::new(AtomicUsize::new(0));
    let ob_calls = Arc::new(AtomicUsize::new(0));
    let create_calls = Arc::new(AtomicUsize::new(0));
    let delete_calls = Arc::new(AtomicUsize::new(0));
    let search_calls = Arc::new(AtomicUsize::new(0));
    let factory = R27ShopAndKbFactory {
        orders_calls,
        order_by_input_calls: ob_calls,
        create_calls: Arc::clone(&create_calls),
        delete_calls: Arc::clone(&delete_calls),
        search_calls,
        dry_run_cap: false,
    };

    let dir = TempDir::new().unwrap();
    let pol_dir = setup_policies(dir.path(), None);
    let sf = write_r27_server_toml(dir.path(), &pol_dir, "", false);
    let asm = assemble_with_persisted_store(
        &sf,
        &factory,
        Arc::new(gap_ql::InMemoryPersistedStore::new()),
    )
    .await
    .unwrap();
    let app = gap_transport::router(Arc::clone(&asm.app_state));
    let vk = asm
        .app_state
        .receipt_config
        .signing_key
        .as_ref()
        .unwrap()
        .verifying_key()
        .unwrap();

    // 1A. GAP_DRY_RUN_UNSUPPORTED -> create_calls=0, receipt must be DENY, exclude shop.createOrder, sideEffect=false.
    let (st_dry, b_dry, raw_dry) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": r#"mutation @dryRun { createOrder(sku: "dry-x") { id sku } }"#,
            "extensions": { "gap": { "features": ["executionReceipt"] } }
        }),
    )
    .await;
    assert_eq!(st_dry, StatusCode::OK, "raw={raw_dry}");
    assert_eq!(create_calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        b_dry["errors"][0]["extensions"]["code"],
        "GAP_DRY_RUN_UNSUPPORTED"
    );
    let ver_dry = verify_execution_receipt_json(
        &serde_json::to_string(&b_dry["extensions"]["gap"]["receipt"]).unwrap(),
        &vk,
        &ReceiptVerifyOptions::default(),
    )
    .expect("dry_run_unsupported receipt verifies");
    assert_eq!(
        ver_dry.receipt.credential_subject.decision,
        ReceiptDecision::Deny
    );
    assert!(
        !ver_dry
            .receipt
            .credential_subject
            .branches
            .iter()
            .any(|b| b.operation_id == "shop.createOrder"),
        "unexecuted branch must not appear: {raw_dry}"
    );
    assert!(
        !ver_dry
            .receipt
            .credential_subject
            .taint_summary
            .unwrap()
            .side_effect,
        "unexecuted dryRun unsupported must have sideEffect=false: {raw_dry}"
    );

    // 1B. GAP_IDEMPOTENCY_CONFLICT -> create_calls stays 1, conflict receipt is DENY, exclude shop.createOrder, sideEffect=false.
    let (st_ok, _, raw_ok) = post_graphql_headers(
        &app,
        "key-operator",
        Some("r27-idem-key-1"),
        json!({ "query": r#"mutation { createOrder(sku: "sku-a") { id } }"# }),
    )
    .await;
    assert_eq!(st_ok, StatusCode::OK, "raw={raw_ok}");
    assert_eq!(create_calls.load(Ordering::SeqCst), 1);

    let (st_conf, b_conf, raw_conf) = post_graphql_headers(
        &app,
        "key-operator",
        Some("r27-idem-key-1"),
        json!({
            "query": r#"mutation { createOrder(sku: "sku-b") { id } }"#,
            "extensions": { "gap": { "features": ["executionReceipt"] } }
        }),
    )
    .await;
    assert_eq!(st_conf, StatusCode::OK, "raw={raw_conf}");
    assert_eq!(create_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        b_conf["errors"][0]["extensions"]["code"],
        "GAP_IDEMPOTENCY_CONFLICT"
    );
    let ver_conf = verify_execution_receipt_json(
        &serde_json::to_string(&b_conf["extensions"]["gap"]["receipt"]).unwrap(),
        &vk,
        &ReceiptVerifyOptions::default(),
    )
    .expect("idempotency conflict receipt verifies");
    assert_eq!(
        ver_conf.receipt.credential_subject.decision,
        ReceiptDecision::Deny
    );
    assert!(
        !ver_conf
            .receipt
            .credential_subject
            .branches
            .iter()
            .any(|b| b.operation_id == "shop.createOrder"),
        "conflicted unexecuted branch must not appear: {raw_conf}"
    );
    assert!(
        !ver_conf
            .receipt
            .credential_subject
            .taint_summary
            .unwrap()
            .side_effect,
        "conflicted unexecuted mutation must have sideEffect=false: {raw_conf}"
    );

    // 1C & 1D. DirectMutation `GAP_APPROVAL_REQUIRED` and mixed `m1 (Applied) + m2 (GAP_APPROVAL_REQUIRED)`
    // (matching dev profile where DirectMutation reaches MutationPipeline's ApprovalGate).
    let dir_apprv = TempDir::new().unwrap();
    let openapi_apprv = dir_apprv.path().join("shop.openapi.json");
    fs::write(
        &openapi_apprv,
        serde_json::to_vec(&json!({
            "openapi": "3.0.3",
            "info": { "title": "R27 Apprv", "version": "1.0.0" },
            "paths": {}
        }))
        .unwrap(),
    )
    .unwrap();
    let sqlite_apprv = dir_apprv.path().join("state/gap.db");
    let hash_op_apprv = hex_encode(&blake3_hash(b"key-operator"));
    let toml_apprv = format!(
        r#"
profile = "dev"
[gateway]
default_tenant = "acme"
[storage]
sqlite_path = "{}"
[audit]
sync_read_receipts = true
[limits]
max_cost_units = 50000
[auth]
allow_anonymous = false
[[api_keys]]
id = "operator"
key_hash = "{hash_op_apprv}"
tenant = "acme"
scopes = ["read:all", "mutate:run", "tasks:submit"]
[[branches]]
id = "shop"
protocol = "openapi"
trust = "T0"
[branches.openapi]
spec = "shop.openapi.json"
base_url = "https://shop.mock.local"
"#,
        sqlite_apprv.display(),
    );
    let toml_apprv_path = dir_apprv.path().join("gap.toml");
    fs::write(&toml_apprv_path, toml_apprv).unwrap();
    let sf_apprv = ServerFile::load(&toml_apprv_path).unwrap();
    let apprv_creates = Arc::new(AtomicUsize::new(0));
    let apprv_deletes = Arc::new(AtomicUsize::new(0));
    let asm_apprv = assemble_with_persisted_store(
        &sf_apprv,
        &R27ShopAndKbFactory {
            orders_calls: Arc::new(AtomicUsize::new(0)),
            order_by_input_calls: Arc::new(AtomicUsize::new(0)),
            create_calls: Arc::clone(&apprv_creates),
            delete_calls: Arc::clone(&apprv_deletes),
            search_calls: Arc::new(AtomicUsize::new(0)),
            dry_run_cap: false,
        },
        Arc::new(gap_ql::InMemoryPersistedStore::new()),
    )
    .await
    .unwrap();
    let app_apprv = gap_transport::router(Arc::clone(&asm_apprv.app_state));
    let vk_apprv = asm_apprv
        .app_state
        .receipt_config
        .signing_key
        .as_ref()
        .unwrap()
        .verifying_key()
        .unwrap();

    let (st_app, b_app, raw_app) = post_graphql(
        &app_apprv,
        "key-operator",
        json!({
            "query": r#"mutation { deleteOrder(id: "ord-1") { id ok } }"#,
            "extensions": { "gap": { "features": ["executionReceipt"] } }
        }),
    )
    .await;
    assert_eq!(st_app, StatusCode::OK, "raw={raw_app}");
    assert_eq!(apprv_deletes.load(Ordering::SeqCst), 0);
    assert_eq!(
        b_app["errors"][0]["extensions"]["code"],
        "GAP_APPROVAL_REQUIRED"
    );
    let ver_app = verify_execution_receipt_json(
        &serde_json::to_string(&b_app["extensions"]["gap"]["receipt"]).unwrap(),
        &vk_apprv,
        &ReceiptVerifyOptions::default(),
    )
    .expect("approval required receipt verifies");
    assert_eq!(
        ver_app.receipt.credential_subject.decision,
        ReceiptDecision::Deny
    );
    assert!(
        !ver_app
            .receipt
            .credential_subject
            .branches
            .iter()
            .any(|b| b.operation_id == "shop.deleteOrder"),
        "unexecuted deleteOrder must not appear: {raw_app}"
    );
    assert!(
        !ver_app
            .receipt
            .credential_subject
            .taint_summary
            .unwrap()
            .side_effect,
        "unexecuted deleteOrder must have sideEffect=false: {raw_app}"
    );

    // 1D. Mixed m1 (Applied) + m2 (GAP_APPROVAL_REQUIRED) -> PARTIAL_ALLOW, includes m1 only, sideEffect=true.
    let (st_mix, b_mix, raw_mix) = post_graphql(
        &app_apprv,
        "key-operator",
        json!({
            "query": r#"mutation { m1: createOrder(sku: "mix-1") { id } m2: deleteOrder(id: "ord-1") { id ok } }"#,
            "extensions": { "gap": { "features": ["executionReceipt"] } }
        }),
    )
    .await;
    assert_eq!(st_mix, StatusCode::OK, "raw={raw_mix}");
    assert_eq!(apprv_creates.load(Ordering::SeqCst), 1);
    assert_eq!(apprv_deletes.load(Ordering::SeqCst), 0);
    let ver_mix = verify_execution_receipt_json(
        &serde_json::to_string(&b_mix["extensions"]["gap"]["receipt"]).unwrap(),
        &vk_apprv,
        &ReceiptVerifyOptions::default(),
    )
    .expect("mixed receipt verifies");
    assert_eq!(
        ver_mix.receipt.credential_subject.decision,
        ReceiptDecision::PartialAllow
    );
    assert!(
        ver_mix
            .receipt
            .credential_subject
            .branches
            .iter()
            .any(|b| b.operation_id == "shop.createOrder")
            && !ver_mix
                .receipt
                .credential_subject
                .branches
                .iter()
                .any(|b| b.operation_id == "shop.deleteOrder"),
        "mixed receipt must include only applied m1: {raw_mix}"
    );
    assert!(
        ver_mix
            .receipt
            .credential_subject
            .taint_summary
            .unwrap()
            .side_effect
    );

    // 1E. Supported DryRun (`dry_run_cap: true`) -> ALLOW, includes shop.createOrder, sideEffect=false.
    let dir2 = TempDir::new().unwrap();
    let pol_dir2 = setup_policies(dir2.path(), None);
    let sf2 = write_r27_server_toml(dir2.path(), &pol_dir2, "", false);
    let dry_creates = Arc::new(AtomicUsize::new(0));
    let asm2 = assemble_with_persisted_store(
        &sf2,
        &R27ShopAndKbFactory {
            orders_calls: Arc::new(AtomicUsize::new(0)),
            order_by_input_calls: Arc::new(AtomicUsize::new(0)),
            create_calls: Arc::clone(&dry_creates),
            delete_calls: Arc::new(AtomicUsize::new(0)),
            search_calls: Arc::new(AtomicUsize::new(0)),
            dry_run_cap: true,
        },
        Arc::new(gap_ql::InMemoryPersistedStore::new()),
    )
    .await
    .unwrap();
    let app2 = gap_transport::router(Arc::clone(&asm2.app_state));
    let vk2 = asm2
        .app_state
        .receipt_config
        .signing_key
        .as_ref()
        .unwrap()
        .verifying_key()
        .unwrap();
    let (st_dry_ok, b_dry_ok, raw_dry_ok) = post_graphql(
        &app2,
        "key-operator",
        json!({
            "query": r#"mutation @dryRun { createOrder(sku: "dry-ok") { id sku } }"#,
            "extensions": { "gap": { "features": ["executionReceipt"] } }
        }),
    )
    .await;
    assert_eq!(st_dry_ok, StatusCode::OK, "raw={raw_dry_ok}");
    assert_eq!(dry_creates.load(Ordering::SeqCst), 1);
    let ver_dry_ok = verify_execution_receipt_json(
        &serde_json::to_string(&b_dry_ok["extensions"]["gap"]["receipt"]).unwrap(),
        &vk2,
        &ReceiptVerifyOptions::default(),
    )
    .expect("dryRun success receipt verifies");
    assert_eq!(
        ver_dry_ok.receipt.credential_subject.decision,
        ReceiptDecision::Allow
    );
    assert!(
        ver_dry_ok
            .receipt
            .credential_subject
            .branches
            .iter()
            .any(|b| b.operation_id == "shop.createOrder")
    );
    assert!(
        !ver_dry_ok
            .receipt
            .credential_subject
            .taint_summary
            .unwrap()
            .side_effect,
        "dryRun mutation must have sideEffect=false: {raw_dry_ok}"
    );
}

// spec: REC-003, REC-009, FLOW-012, SEC-021
#[tokio::test]
async fn r27_p2_bug2_decide_approval_deny_and_task_poll_exclude_rejected_unexecuted_step() {
    let orders_calls = Arc::new(AtomicUsize::new(0));
    let delete_calls = Arc::new(AtomicUsize::new(0));
    let dir = TempDir::new().unwrap();
    let pol_dir = setup_policies(dir.path(), None);
    let sf = write_r27_server_toml(dir.path(), &pol_dir, "", false);
    let asm = assemble_with_persisted_store(
        &sf,
        &R27ShopAndKbFactory {
            orders_calls: Arc::clone(&orders_calls),
            order_by_input_calls: Arc::new(AtomicUsize::new(0)),
            create_calls: Arc::new(AtomicUsize::new(0)),
            delete_calls: Arc::clone(&delete_calls),
            search_calls: Arc::new(AtomicUsize::new(0)),
            dry_run_cap: false,
        },
        Arc::new(gap_ql::InMemoryPersistedStore::new()),
    )
    .await
    .unwrap();
    let app = gap_transport::router(Arc::clone(&asm.app_state));
    let vk = asm
        .app_state
        .receipt_config
        .signing_key
        .as_ref()
        .unwrap()
        .verifying_key()
        .unwrap();

    // 2A. runPipeline pausing at s1 -> decideApproval(DENY) -> gap.task(id)
    let (st_rp, b_rp, raw_rp) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": r#"mutation {
                gap {
                    runPipeline(input: {
                        steps: [
                            { id: "s0", gapql: "{ orders { id } }" }
                            { id: "s1", dependsOn: ["s0"], gapql: "mutation { deleteOrder(id: \"ord-1\") { id ok } }" }
                        ]
                    }) { taskId state pendingApproval { id } }
                }
            }"#
        }),
    )
    .await;
    assert_eq!(st_rp, StatusCode::OK, "raw={raw_rp}");
    assert_eq!(
        b_rp["data"]["gap"]["runPipeline"]["state"],
        "INPUT_REQUIRED"
    );
    assert_eq!(orders_calls.load(Ordering::SeqCst), 1);
    assert_eq!(delete_calls.load(Ordering::SeqCst), 0);
    let tid_rp = b_rp["data"]["gap"]["runPipeline"]["taskId"]
        .as_str()
        .unwrap()
        .to_owned();
    let aid_rp = b_rp["data"]["gap"]["runPipeline"]["pendingApproval"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let (st_dec_rp, b_dec_rp, raw_dec_rp) = post_graphql(
        &app,
        "key-admin",
        json!({
            "query": format!(r#"mutation {{ gap {{ decideApproval(taskId: "{tid_rp}", approvalId: "{aid_rp}", decision: DENY, note: "no") {{ id state steps {{ id state }} }} }} }}"#),
            "extensions": { "gap": { "features": ["executionReceipt"] } }
        }),
    )
    .await;
    assert_eq!(st_dec_rp, StatusCode::OK, "raw={raw_dec_rp}");
    assert_eq!(
        b_dec_rp["data"]["gap"]["decideApproval"]["state"],
        "REJECTED"
    );
    assert_eq!(delete_calls.load(Ordering::SeqCst), 0);
    let (st_poll_rp, b_poll_rp, raw_poll_rp) = post_graphql(
        &app,
        "key-readonly",
        json!({
            "query": format!(r#"{{ gap {{ task(id: "{tid_rp}") {{ id state }} }} }}"#),
            "extensions": { "gap": { "features": ["executionReceipt"] } }
        }),
    )
    .await;
    assert_eq!(st_poll_rp, StatusCode::OK, "raw={raw_poll_rp}");

    for (label, resp, raw) in [
        ("decideApproval", &b_dec_rp, &raw_dec_rp),
        ("gap.task", &b_poll_rp, &raw_poll_rp),
    ] {
        let prov = resp["extensions"]["gap"]["provenance"]
            .as_array()
            .expect("provenance");
        assert!(
            prov.iter().any(|p| p["operation"] == "shop.orders")
                && !prov.iter().any(|p| p["operation"] == "shop.deleteOrder"),
            "{label} provenance must exclude rejected deleteOrder: {raw}"
        );
        let ver = verify_execution_receipt_json(
            &serde_json::to_string(&resp["extensions"]["gap"]["receipt"]).unwrap(),
            &vk,
            &ReceiptVerifyOptions::default(),
        )
        .expect("vc verifies");
        assert!(
            ver.receipt
                .credential_subject
                .branches
                .iter()
                .any(|b| b.operation_id == "shop.orders")
                && !ver
                    .receipt
                    .credential_subject
                    .branches
                    .iter()
                    .any(|b| b.operation_id == "shop.deleteOrder"),
            "{label} VC branches must exclude rejected deleteOrder: {raw}"
        );
        assert!(
            !ver.receipt
                .credential_subject
                .taint_summary
                .unwrap()
                .side_effect,
            "{label} taintSummary.sideEffect must be false: {raw}"
        );
    }

    // 2B. submitTask(DAG) pausing at s1 -> decideApproval(DENY) -> gap.task(id)
    orders_calls.store(0, Ordering::SeqCst);
    let (st_sub, b_sub, raw_sub) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": r#"mutation {
                gap {
                    submitTask(input: {
                        strategy: DAG
                        steps: [
                            { id: "s0", gapql: "{ orders { id } }" }
                            { id: "s1", dependsOn: ["s0"], gapql: "mutation { deleteOrder(id: \"ord-1\") { id ok } }" }
                        ]
                    }) { id state }
                }
            }"#
        }),
    )
    .await;
    assert_eq!(st_sub, StatusCode::OK, "raw={raw_sub}");
    let tid_sub = b_sub["data"]["gap"]["submitTask"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut aid_sub = String::new();
    for _ in 0..80 {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        let (_, b_t, _) = post_graphql(
            &app,
            "key-readonly",
            json!({
                "query": format!(r#"{{ gap {{ task(id: "{tid_sub}") {{ state pendingApproval {{ id }} }} }} }}"#)
            }),
        )
        .await;
        if b_t["data"]["gap"]["task"]["state"] == "INPUT_REQUIRED" {
            aid_sub = b_t["data"]["gap"]["task"]["pendingApproval"]["id"]
                .as_str()
                .unwrap()
                .to_owned();
            break;
        }
    }
    assert!(!aid_sub.is_empty(), "submitTask must reach INPUT_REQUIRED");

    let (st_dec_sub, b_dec_sub, raw_dec_sub) = post_graphql(
        &app,
        "key-admin",
        json!({
            "query": format!(r#"mutation {{ gap {{ decideApproval(taskId: "{tid_sub}", approvalId: "{aid_sub}", decision: DENY, note: "no") {{ id state }} }} }}"#),
            "extensions": { "gap": { "features": ["executionReceipt"] } }
        }),
    )
    .await;
    assert_eq!(st_dec_sub, StatusCode::OK, "raw={raw_dec_sub}");
    assert_eq!(
        b_dec_sub["data"]["gap"]["decideApproval"]["state"],
        "REJECTED"
    );
    assert_eq!(delete_calls.load(Ordering::SeqCst), 0);
    let ver_dec_sub = verify_execution_receipt_json(
        &serde_json::to_string(&b_dec_sub["extensions"]["gap"]["receipt"]).unwrap(),
        &vk,
        &ReceiptVerifyOptions::default(),
    )
    .expect("submitTask decideApproval DENY vc verifies");
    assert!(
        ver_dec_sub
            .receipt
            .credential_subject
            .branches
            .iter()
            .any(|b| b.operation_id == "shop.orders")
            && !ver_dec_sub
                .receipt
                .credential_subject
                .branches
                .iter()
                .any(|b| b.operation_id == "shop.deleteOrder"),
        "submitTask decideApproval(DENY) VC must exclude rejected deleteOrder: {raw_dec_sub}"
    );
    assert!(
        !ver_dec_sub
            .receipt
            .credential_subject
            .taint_summary
            .unwrap()
            .side_effect
    );
}

// spec: FLOW-007, SEC-021, INV-04
#[tokio::test]
async fn r27_p2_bug3_submit_task_bound_required_input_object_enforces_step0_cedar() {
    let create_calls = Arc::new(AtomicUsize::new(0));
    let ob_calls = Arc::new(AtomicUsize::new(0));
    let dir = TempDir::new().unwrap();
    let pol_dir = setup_policies(
        dir.path(),
        Some(
            r#"
@id("forbid-order-by-input-r27-bug3")
forbid (
principal,
action == Action::"Execute",
resource == Operation::"shop.orderByInput"
);
"#,
        ),
    );
    let sf = write_r27_server_toml(dir.path(), &pol_dir, "", false);
    let asm = assemble_with_persisted_store(
        &sf,
        &R27ShopAndKbFactory {
            orders_calls: Arc::new(AtomicUsize::new(0)),
            order_by_input_calls: Arc::clone(&ob_calls),
            create_calls: Arc::clone(&create_calls),
            delete_calls: Arc::new(AtomicUsize::new(0)),
            search_calls: Arc::new(AtomicUsize::new(0)),
            dry_run_cap: false,
        },
        Arc::new(gap_ql::InMemoryPersistedStore::new()),
    )
    .await
    .unwrap();
    let app = gap_transport::router(Arc::clone(&asm.app_state));

    // 3A. Bound `InputObject!` with required `id: ID!` -> Step-0 must reject with 403 GAP_FORBIDDEN and 0 calls.
    let (st_bound, b_bound, raw_bound) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": r#"mutation {
                gap {
                    submitTask(input: {
                        strategy: DAG
                        steps: [
                            { id: "s0", gapql: "mutation { createOrder(sku: \"s0\") { id } }" }
                            {
                                id: "s1"
                                dependsOn: ["s0"]
                                bindings: [{ fromStep: "s0", path: "/createOrder", toVar: "inp", mode: VALUE }]
                                gapql: "query($inp: shop_OrderLookupInput!) { orderByInput(input: $inp) { id } }"
                            }
                        ]
                    }) { id state }
                }
            }"#
        }),
    )
    .await;
    assert_eq!(st_bound, StatusCode::FORBIDDEN, "raw={raw_bound}");
    assert_eq!(b_bound["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN");
    assert_eq!(create_calls.load(Ordering::SeqCst), 0);
    assert_eq!(ob_calls.load(Ordering::SeqCst), 0);

    // 3B. Invalid static variable `{ inp: {} }` (missing required field) -> must fail closed upfront (0 calls).
    let (st_bad, _, raw_bad) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": r#"mutation {
                gap {
                    submitTask(input: {
                        strategy: DAG
                        steps: [
                            { id: "s0", gapql: "mutation { createOrder(sku: \"s0\") { id } }" }
                            {
                                id: "s1"
                                dependsOn: ["s0"]
                                variables: { inp: {} }
                                gapql: "query($inp: shop_OrderLookupInput!) { orderByInput(input: $inp) { id } }"
                            }
                        ]
                    }) { id state }
                }
            }"#
        }),
    )
    .await;
    assert!(
        st_bad == StatusCode::FORBIDDEN || st_bad == StatusCode::UNPROCESSABLE_ENTITY,
        "expected 403 or 422 on invalid static InputObject! with forbidden op, got {st_bad}: {raw_bad}"
    );
    assert_eq!(create_calls.load(Ordering::SeqCst), 0);
    assert_eq!(ob_calls.load(Ordering::SeqCst), 0);
}

// spec: FLOW-007, VEC-008, SEC-021, INV-04
#[tokio::test]
async fn r27_p2_bug4_submit_task_operation_step_enforces_embedding_space_step0_and_provenance() {
    let create_calls = Arc::new(AtomicUsize::new(0));
    let delete_calls = Arc::new(AtomicUsize::new(0));
    let search_calls = Arc::new(AtomicUsize::new(0));
    let dir = TempDir::new().unwrap();
    let pol_dir = setup_policies(
        dir.path(),
        Some(
            r#"
@id("forbid-secret-space-r27-bug4")
forbid (
principal,
action in [Action::"Execute", Action::"Mutate"],
resource == EmbeddingSpace::"secret-space"
);
"#,
        ),
    );
    let sf = write_r27_server_toml(dir.path(), &pol_dir, "", true);
    let asm = assemble_with_persisted_store(
        &sf,
        &R27ShopAndKbFactory {
            orders_calls: Arc::new(AtomicUsize::new(0)),
            order_by_input_calls: Arc::new(AtomicUsize::new(0)),
            create_calls: Arc::clone(&create_calls),
            delete_calls: Arc::clone(&delete_calls),
            search_calls: Arc::clone(&search_calls),
            dry_run_cap: false,
        },
        Arc::new(gap_ql::InMemoryPersistedStore::new()),
    )
    .await
    .unwrap();
    let app = gap_transport::router(Arc::clone(&asm.app_state));

    // 4A. `Operation` step targeting forbidden `EmbeddingSpace::"secret-space"` -> 403 at Step-0, 0 calls, no provenance.
    let (st_deny, b_deny, raw_deny) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": r#"mutation {
                gap {
                    submitTask(input: {
                        strategy: DAG
                        steps: [
                            { id: "s0", gapql: "mutation { createOrder(sku: \"s0\") { id } }" }
                            {
                                id: "s1"
                                dependsOn: ["s0"]
                                operation: "kb.deletePoints"
                                variables: { input: { space: "secret-space", vector: [1.0, 0.0], topK: 1 } }
                            }
                        ]
                    }) { id state }
                }
            }"#
        }),
    )
    .await;
    assert_eq!(st_deny, StatusCode::FORBIDDEN, "raw={raw_deny}");
    assert_eq!(b_deny["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN");
    assert!(b_deny["extensions"]["gap"]["provenance"].is_null());
    assert_eq!(create_calls.load(Ordering::SeqCst), 0);
    assert_eq!(delete_calls.load(Ordering::SeqCst), 0);
    assert_eq!(search_calls.load(Ordering::SeqCst), 0);

    // 4B. Positive control with `public-space` executes cleanly.
    let (st_ok, b_ok, raw_ok) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": r#"mutation {
                gap {
                    submitTask(input: {
                        strategy: DAG
                        steps: [
                            { id: "s0", gapql: "mutation { createOrder(sku: \"s0\") { id } }" }
                            {
                                id: "s1"
                                dependsOn: ["s0"]
                                operation: "kb.deletePoints"
                                variables: { input: { space: "public-space", vector: [1.0, 0.0], topK: 1 } }
                            }
                        ]
                    }) { id state }
                }
            }"#
        }),
    )
    .await;
    assert_eq!(st_ok, StatusCode::OK, "raw={raw_ok}");
    let tid_ok = b_ok["data"]["gap"]["submitTask"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut settled = Value::Null;
    for _ in 0..80 {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        let (_, b_t, _) = post_graphql(
            &app,
            "key-readonly",
            json!({ "query": format!(r#"{{ gap {{ task(id: "{tid_ok}") {{ state }} }} }}"#) }),
        )
        .await;
        if b_t["data"]["gap"]["task"]["state"] == "COMPLETED" {
            settled = b_t;
            break;
        }
    }
    assert_eq!(settled["data"]["gap"]["task"]["state"], "COMPLETED");
    assert_eq!(create_calls.load(Ordering::SeqCst), 1);
    assert_eq!(delete_calls.load(Ordering::SeqCst), 1);
    assert_eq!(search_calls.load(Ordering::SeqCst), 0);
}

// spec: SEC-021, INV-04
#[tokio::test]
async fn r27_p2_bug5_nullable_root_operation_discover_permitted_execute_forbidden_zero_calls() {
    let orders_calls = Arc::new(AtomicUsize::new(0));
    let ob_calls = Arc::new(AtomicUsize::new(0));
    let create_calls = Arc::new(AtomicUsize::new(0));
    let dir = TempDir::new().unwrap();
    let pol_dir = setup_policies(
        dir.path(),
        Some(
            r#"
@id("permit-discover-all-r27-bug5")
permit (
principal,
action == Action::"Discover",
resource
) when {
principal.tenant == resource.tenant
};
@id("forbid-order-by-input-r27-bug5")
forbid (
principal,
action == Action::"Execute",
resource == Operation::"shop.orderByInput"
);
"#,
        ),
    );
    let sf = write_r27_server_toml(dir.path(), &pol_dir, "", false);
    let asm = assemble_with_persisted_store(
        &sf,
        &R27ShopAndKbFactory {
            orders_calls: Arc::clone(&orders_calls),
            order_by_input_calls: Arc::clone(&ob_calls),
            create_calls: Arc::clone(&create_calls),
            delete_calls: Arc::new(AtomicUsize::new(0)),
            search_calls: Arc::new(AtomicUsize::new(0)),
            dry_run_cap: false,
        },
        Arc::new(gap_ql::InMemoryPersistedStore::new()),
    )
    .await
    .unwrap();
    let app = gap_transport::router(Arc::clone(&asm.app_state));
    let vk = asm
        .app_state
        .receipt_config
        .signing_key
        .as_ref()
        .unwrap()
        .verifying_key()
        .unwrap();

    // 5A. StandardQuery sole nullable forbidden root Operation -> 0 upstream calls, null + GAP_FORBIDDEN.
    let (st_sole, b_sole, raw_sole) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": r#"{ orderByInput(input: { id: "ord-1" }) { id sku } }"#,
            "extensions": { "gap": { "features": ["executionReceipt"] } }
        }),
    )
    .await;
    assert_eq!(st_sole, StatusCode::OK, "raw={raw_sole}");
    assert_eq!(
        ob_calls.load(Ordering::SeqCst),
        0,
        "forbidden nullable root Operation MUST make 0 upstream calls: {raw_sole}"
    );
    assert!(b_sole["data"]["orderByInput"].is_null());
    assert_eq!(b_sole["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN");
    assert_eq!(b_sole["extensions"]["gap"]["cost"]["actual"], 0);
    let ver_sole = verify_execution_receipt_json(
        &serde_json::to_string(&b_sole["extensions"]["gap"]["receipt"]).unwrap(),
        &vk,
        &ReceiptVerifyOptions::default(),
    )
    .expect("sole denied query receipt verifies");
    assert_eq!(
        ver_sole.receipt.credential_subject.decision,
        ReceiptDecision::Deny
    );
    assert!(
        !ver_sole
            .receipt
            .credential_subject
            .branches
            .iter()
            .any(|b| b.operation_id == "shop.orderByInput")
    );

    // 5B. StandardQuery mixed allowed `orders` + forbidden nullable `orderByInput` -> orders=1, ob_calls=0.
    let (st_mix, b_mix, raw_mix) = post_graphql(
        &app,
        "key-operator",
        json!({ "query": r#"{ orders { id } orderByInput(input: { id: "ord-1" }) { id } }"# }),
    )
    .await;
    assert_eq!(st_mix, StatusCode::OK, "raw={raw_mix}");
    assert_eq!(orders_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        ob_calls.load(Ordering::SeqCst),
        0,
        "mixed query must NOT call forbidden orderByInput: {raw_mix}"
    );
    assert_eq!(b_mix["data"]["orders"][0]["id"], "ord-1");
    assert!(b_mix["data"]["orderByInput"].is_null());
    assert_eq!(b_mix["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN");
    assert_eq!(b_mix["extensions"]["gap"]["partial"], true);

    // 5C. submitTask(SINGLE) mixed `orders` + forbidden nullable `orderByInput` -> orders=2, ob_calls=0.
    let (st_sub_s, b_sub_s, raw_sub_s) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": r#"mutation {
                gap {
                    submitTask(input: {
                        strategy: SINGLE
                        steps: [{ id: "s0", gapql: "{ orders { id } orderByInput(input: { id: \"ord-1\" }) { id } }" }]
                    }) { id state steps { id state } }
                }
            }"#,
            "extensions": { "gap": { "features": ["executionReceipt"] } }
        }),
    )
    .await;
    assert_eq!(st_sub_s, StatusCode::OK, "raw={raw_sub_s}");
    assert_eq!(orders_calls.load(Ordering::SeqCst), 2);
    assert_eq!(
        ob_calls.load(Ordering::SeqCst),
        0,
        "submitTask SINGLE mixed must NOT call forbidden orderByInput: {raw_sub_s}"
    );
    assert_eq!(b_sub_s["data"]["gap"]["submitTask"]["state"], "COMPLETED");
    let ver_sub_s = verify_execution_receipt_json(
        &serde_json::to_string(&b_sub_s["extensions"]["gap"]["receipt"]).unwrap(),
        &vk,
        &ReceiptVerifyOptions::default(),
    )
    .expect("submitTask SINGLE receipt verifies");
    assert!(
        ver_sub_s
            .receipt
            .credential_subject
            .branches
            .iter()
            .any(|b| b.operation_id == "shop.orders")
            && !ver_sub_s
                .receipt
                .credential_subject
                .branches
                .iter()
                .any(|b| b.operation_id == "shop.orderByInput")
    );

    // 5D. submitTask(DAG) with s0: createOrder + s1: sole forbidden nullable `orderByInput` -> Step-0 403, 0 calls.
    let (st_sub_d, b_sub_d, raw_sub_d) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": r#"mutation {
                gap {
                    submitTask(input: {
                        strategy: DAG
                        steps: [
                            { id: "s0", gapql: "mutation { createOrder(sku: \"s0\") { id } }" }
                            { id: "s1", dependsOn: ["s0"], gapql: "{ orderByInput(input: { id: \"ord-1\" }) { id } }" }
                        ]
                    }) { id state }
                }
            }"#
        }),
    )
    .await;
    assert_eq!(st_sub_d, StatusCode::FORBIDDEN, "raw={raw_sub_d}");
    assert_eq!(b_sub_d["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN");
    assert_eq!(create_calls.load(Ordering::SeqCst), 0);
    assert_eq!(ob_calls.load(Ordering::SeqCst), 0);
}

struct R27FastPathOracleFactory {
    orders_calls: Arc<AtomicUsize>,
    secret_calls: Arc<AtomicUsize>,
    secret_search_calls: Arc<AtomicUsize>,
    mixed_search_calls: Arc<AtomicUsize>,
}

impl BranchFactory for R27FastPathOracleFactory {
    fn build_branch<'a>(
        &'a self,
        _server: &'a ServerFile,
        _branch_index: usize,
        branch: &'a gap_core::config::BranchSpec,
        _branch_uid: BranchUid,
    ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
        let bid = branch.id.as_str().to_owned();
        let orders_calls = Arc::clone(&self.orders_calls);
        let secret_calls = Arc::clone(&self.secret_calls);
        let secret_search_calls = Arc::clone(&self.secret_search_calls);
        let mixed_search_calls = Arc::clone(&self.mixed_search_calls);
        Box::pin(async move {
            if bid == "vault" {
                let sdl = r#"
type SecretBox { secretVal: String! }
type SecretVault { vaultCode: String! }
type Query {
secretOp: SecretBox @cost(weight: 1)
}
"#;
                let desc = ConnectorDescription {
                    connector_id: bid.clone(),
                    connector_version: "1.0.0".to_owned(),
                    ngc_version: "gap/0.1".to_owned(),
                    protocol: ProtoProtocol::Grpc as i32,
                    spec_hash: "f1".repeat(32),
                    capabilities: Some(Capabilities::default()),
                    limits: Some(Limits {
                        max_batch_size: 64,
                        max_in_flight: 64,
                        max_page_size: 100,
                        default_timeout_ms: 10_000,
                        max_response_bytes: 1_048_576,
                    }),
                    schema_sdl: sdl.to_owned(),
                    operations: vec![OperationDescriptor {
                        name: "secretOp".to_owned(),
                        kind: OpKind::Query as i32,
                        description: "secretOp".to_owned(),
                        side_effect_hint: SideEffectHint::SeNone as i32,
                        cost_weight: 1,
                        ..OperationDescriptor::default()
                    }],
                    ..ConnectorDescription::default()
                };
                let conn = MockConnector::new()
                    .on_describe(move |_, _| {
                        Ok(DescribeResponse {
                            description: Some(desc.clone()),
                            ..DescribeResponse::default()
                        })
                    })
                    .on_query(move |_, _| {
                        secret_calls.fetch_add(1, Ordering::SeqCst);
                        Ok(Box::pin(stream::iter(vec![
                            Ok(QueryResponse {
                                chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                    foreach_index: 0,
                                    rows: vec![json_map_to_prost_struct(
                                        json!({ "secretVal": "top-secret" }).as_object().unwrap(),
                                    )],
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
                wrap_connector(&branch.id, conn).await
            } else {
                let sdl = r#"
type Order { id: ID! sku: String! }
type SecretBox { secretVal: String! }
type SecretVault { vaultCode: String! }
union SecretUnion = SecretBox | SecretVault
union MixedUnion = Order | SecretBox
type Query {
orders: [Order!]! @cost(weight: 1)
secretSearch: [SecretUnion!]! @cost(weight: 1)
mixedSearch: [MixedUnion!]! @cost(weight: 1)
}
"#;
                let desc = ConnectorDescription {
                    connector_id: bid.clone(),
                    connector_version: "1.0.0".to_owned(),
                    ngc_version: "gap/0.1".to_owned(),
                    protocol: ProtoProtocol::Grpc as i32,
                    spec_hash: "f2".repeat(32),
                    capabilities: Some(Capabilities::default()),
                    limits: Some(Limits {
                        max_batch_size: 64,
                        max_in_flight: 64,
                        max_page_size: 100,
                        default_timeout_ms: 10_000,
                        max_response_bytes: 1_048_576,
                    }),
                    schema_sdl: sdl.to_owned(),
                    operations: vec![
                        OperationDescriptor {
                            name: "orders".to_owned(),
                            kind: OpKind::Query as i32,
                            description: "orders".to_owned(),
                            side_effect_hint: SideEffectHint::SeNone as i32,
                            cost_weight: 1,
                            ..OperationDescriptor::default()
                        },
                        OperationDescriptor {
                            name: "secretSearch".to_owned(),
                            kind: OpKind::Query as i32,
                            description: "secretSearch".to_owned(),
                            side_effect_hint: SideEffectHint::SeNone as i32,
                            cost_weight: 1,
                            ..OperationDescriptor::default()
                        },
                        OperationDescriptor {
                            name: "mixedSearch".to_owned(),
                            kind: OpKind::Query as i32,
                            description: "mixedSearch".to_owned(),
                            side_effect_hint: SideEffectHint::SeNone as i32,
                            cost_weight: 1,
                            ..OperationDescriptor::default()
                        },
                    ],
                    ..ConnectorDescription::default()
                };
                let conn = MockConnector::new()
                    .on_describe(move |_, _| {
                        Ok(DescribeResponse {
                            description: Some(desc.clone()),
                            ..DescribeResponse::default()
                        })
                    })
                    .on_query(move |req, _| {
                        let row = if req.operation.ends_with("secretSearch") {
                            secret_search_calls.fetch_add(1, Ordering::SeqCst);
                            json!({ "__typename": "shop_SecretBox", "secretVal": "leak" })
                        } else if req.operation.ends_with("mixedSearch") {
                            mixed_search_calls.fetch_add(1, Ordering::SeqCst);
                            json!({ "__typename": "shop_Order", "id": "ord-mix-1", "sku": "sku-mix" })
                        } else {
                            orders_calls.fetch_add(1, Ordering::SeqCst);
                            json!({ "id": "ord-1", "sku": "sku-1" })
                        };
                        Ok(Box::pin(stream::iter(vec![
                            Ok(QueryResponse {
                                chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                    foreach_index: 0,
                                    rows: vec![json_map_to_prost_struct(
                                        row.as_object().unwrap(),
                                    )],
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
                wrap_connector(&branch.id, conn).await
            }
        })
    }
}

// spec: GQL-062, SEC-023
#[tokio::test]
async fn r27_fast_path_multi_op_and_union_visibility_match_projected_schema_anti_oracle() {
    let orders_calls = Arc::new(AtomicUsize::new(0));
    let secret_calls = Arc::new(AtomicUsize::new(0));
    let secret_search_calls = Arc::new(AtomicUsize::new(0));
    let mixed_search_calls = Arc::new(AtomicUsize::new(0));

    let dir = TempDir::new().unwrap();
    let pol_dir = setup_policies(
        dir.path(),
        Some(
            r#"
@id("forbid-vault-discover-r27")
forbid (
principal,
action == Action::"Discover",
resource in Branch::"vault"
);
@id("forbid-vault-execute-r27")
forbid (
principal,
action == Action::"Execute",
resource in Branch::"vault"
);
@id("forbid-secret-box-discover-r27")
forbid (
principal,
action == Action::"Discover",
resource == Operation::"shop_SecretBox.secretVal"
);
@id("forbid-secret-box-execute-r27")
forbid (
principal,
action == Action::"Execute",
resource == Operation::"shop_SecretBox.secretVal"
);
@id("forbid-secret-vault-discover-r27")
forbid (
principal,
action == Action::"Discover",
resource == Operation::"shop_SecretVault.vaultCode"
);
@id("forbid-secret-vault-execute-r27")
forbid (
principal,
action == Action::"Execute",
resource == Operation::"shop_SecretVault.vaultCode"
);
"#,
        ),
    );
    let openapi_path = dir.path().join("shop.openapi.json");
    fs::write(
        &openapi_path,
        serde_json::to_vec(&json!({
            "openapi": "3.0.3",
            "info": { "title": "R27 FastPath", "version": "1.0.0" },
            "paths": {}
        }))
        .unwrap(),
    )
    .unwrap();
    let sqlite_path = dir.path().join("state/gap.db");
    let hash_op = hex_encode(&blake3_hash(b"key-operator"));
    let toml = format!(
        r#"
profile = "dev"
[gateway]
default_tenant = "acme"
[storage]
sqlite_path = "{}"
[limits]
max_cost_units = 50000
[auth]
allow_anonymous = false
[security]
policy_dir = "{}"
[[api_keys]]
id = "operator"
key_hash = "{hash_op}"
tenant = "acme"
scopes = ["read:all"]
[[branches]]
id = "vault"
protocol = "openapi"
trust = "T0"
[branches.openapi]
spec = "shop.openapi.json"
base_url = "https://vault.mock.local"
[[branches]]
id = "shop"
protocol = "openapi"
trust = "T0"
[branches.openapi]
spec = "shop.openapi.json"
base_url = "https://shop.mock.local"
"#,
        sqlite_path.display(),
        pol_dir.display(),
    );
    let toml_path = dir.path().join("gap.toml");
    fs::write(&toml_path, toml).unwrap();
    let sf = ServerFile::load(&toml_path).unwrap();

    let asm = assemble_with_persisted_store(
        &sf,
        &R27FastPathOracleFactory {
            orders_calls: Arc::clone(&orders_calls),
            secret_calls: Arc::clone(&secret_calls),
            secret_search_calls: Arc::clone(&secret_search_calls),
            mixed_search_calls: Arc::clone(&mixed_search_calls),
        },
        Arc::new(gap_ql::InMemoryPersistedStore::new()),
    )
    .await
    .unwrap();
    let app = gap_transport::router(Arc::clone(&asm.app_state));

    // 1. Multi-operation hidden op vs non-existent op with `operationName: "Op1"` -> identical 403 GAP_FORBIDDEN.
    let (st_hidden_op, b_hidden_op, raw_hidden_op) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": "query Op1 { orders { id } } query Op2 { secretOp { secretVal } }",
            "operationName": "Op1"
        }),
    )
    .await;
    let (st_no_op, b_no_op, raw_no_op) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": "query Op1 { orders { id } } query Op2 { noSuchOp { x } }",
            "operationName": "Op1"
        }),
    )
    .await;
    assert_eq!(st_hidden_op, StatusCode::FORBIDDEN, "raw={raw_hidden_op}");
    assert_eq!(st_no_op, StatusCode::FORBIDDEN, "raw={raw_no_op}");
    assert_eq!(
        b_hidden_op["errors"][0]["extensions"]["code"],
        "GAP_FORBIDDEN"
    );
    assert_eq!(b_no_op["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN");
    assert_eq!(
        b_hidden_op["errors"][0]["message"],
        b_no_op["errors"][0]["message"]
    );
    assert_eq!(orders_calls.load(Ordering::SeqCst), 0);
    assert_eq!(secret_calls.load(Ordering::SeqCst), 0);

    // 2. Multi-operation fragment referencing hidden type vs non-existent type on hidden op -> identical 422 shape, no hidden suggestions.
    let (st_hidden_frag, b_hidden_frag, raw_hidden_frag) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": "query Op1 { orders { id } } query Op2 { mixedSearch { ...SecretFrag } } fragment SecretFrag on shop_SecretBox { secretVal }",
            "operationName": "Op1"
        }),
    )
    .await;
    let (st_no_frag, b_no_frag, raw_no_frag) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": "query Op1 { orders { id } } query Op2 { mixedSearch { ...NoSuchFrag } } fragment NoSuchFrag on NoSuchBox { noSuchVal }",
            "operationName": "Op1"
        }),
    )
    .await;
    assert_eq!(
        st_hidden_frag,
        StatusCode::UNPROCESSABLE_ENTITY,
        "raw={raw_hidden_frag}"
    );
    assert_eq!(st_hidden_frag, st_no_frag, "raw_no_frag={raw_no_frag}");
    assert_eq!(
        b_hidden_frag["errors"].as_array().map(Vec::len),
        b_no_frag["errors"].as_array().map(Vec::len),
        "error count must match non-existent type probe: hidden={raw_hidden_frag} no={raw_no_frag}"
    );
    assert!(
        !raw_hidden_frag.contains("didYouMean")
            && !raw_hidden_frag.contains("SecretVault")
            && !raw_hidden_frag.contains("secretVal"),
        "error must not leak hidden union member or field suggestions: {raw_hidden_frag}"
    );
    assert_eq!(
        b_hidden_frag["errors"][0]["extensions"]["code"],
        b_no_frag["errors"][0]["extensions"]["code"]
    );

    // 3. Hidden-all-members `Union` (`SecretUnion = shop_SecretBox | shop_SecretVault`) must match `project_visible_schema`
    //    (same 403 GAP_FORBIDDEN as a non-existent root query field, and 0 upstream calls).
    let (st_secret_u, b_secret_u, raw_secret_u) = post_graphql(
        &app,
        "key-operator",
        json!({ "query": "query { secretSearch { __typename } }" }),
    )
    .await;
    let (st_nonexistent_u, b_nonexistent_u, raw_nonexistent_u) = post_graphql(
        &app,
        "key-operator",
        json!({ "query": "query { noSuchSearch { __typename } }" }),
    )
    .await;
    assert_eq!(st_secret_u, StatusCode::FORBIDDEN, "raw={raw_secret_u}");
    assert_eq!(
        st_nonexistent_u,
        StatusCode::FORBIDDEN,
        "raw={raw_nonexistent_u}"
    );
    assert_eq!(
        b_secret_u["errors"][0]["extensions"]["code"],
        "GAP_FORBIDDEN"
    );
    assert_eq!(
        b_nonexistent_u["errors"][0]["extensions"]["code"],
        "GAP_FORBIDDEN"
    );
    assert_eq!(
        b_secret_u["errors"][0]["message"],
        b_nonexistent_u["errors"][0]["message"]
    );
    assert_eq!(secret_search_calls.load(Ordering::SeqCst), 0);

    // 4. Multi-operation visible-only fast-path and mixed union visible member both succeed cleanly.
    let (st_vis_multi, b_vis_multi, raw_vis_multi) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": "query Op1 { orders { id } } query Op2 { orders { sku } }",
            "operationName": "Op1"
        }),
    )
    .await;
    assert_eq!(st_vis_multi, StatusCode::OK, "raw={raw_vis_multi}");
    assert_eq!(b_vis_multi["data"]["orders"][0]["id"], "ord-1");
    assert_eq!(orders_calls.load(Ordering::SeqCst), 1);

    let (st_mix_vis, b_mix_vis, raw_mix_vis) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": "query { mixedSearch { __typename ... on shop_Order { id } } }"
        }),
    )
    .await;
    assert_eq!(st_mix_vis, StatusCode::OK, "raw={raw_mix_vis}");
    assert_eq!(b_mix_vis["data"]["mixedSearch"][0]["id"], "ord-mix-1");
    assert_eq!(mixed_search_calls.load(Ordering::SeqCst), 1);
}
