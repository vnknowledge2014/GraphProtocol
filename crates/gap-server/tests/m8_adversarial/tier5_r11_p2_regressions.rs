use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::sync::Arc;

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
use gap_sec::crypto::{blake3_hash, hex_encode};
use gap_server::assemble::{
    BranchBuildError, BranchFactory, BranchRuntime, ServerFile, assemble_with_persisted_store,
    wrap_connector,
};
use serde_json::{Map, Value, json};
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
        dst.join("02_approve_scope.cedar"),
        r#"
@id("permit-scoped-approve-decide")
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

#[derive(Clone)]
struct PiiAdversarialFactory {
    root_orders_pii: bool,
}

impl BranchFactory for PiiAdversarialFactory {
    fn build_branch<'a>(
        &'a self,
        _server_file: &'a ServerFile,
        _branch_index: usize,
        branch: &'a gap_core::config::BranchSpec,
        _branch_uid: BranchUid,
    ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
        let bid = branch.id.as_str().to_owned();
        let root_orders_pii = self.root_orders_pii;
        Box::pin(async move {
            let root_orders_dir = if root_orders_pii {
                " @pii(kind: \"ORDERS\")"
            } else {
                ""
            };
            let sdl = format!(
                r#"
interface Account {{
id: ID!
}}
type UserRecord implements Account {{
id: ID!
secret: String @pii(kind: "SSN")
userNote: String
}}
type OrderRecord implements Account {{
id: ID!
publicTag: String
orderNote: String
}}
union EntityHit = UserRecord | OrderRecord

type Order {{
id: ID!
customerSsn: String @pii(kind: "SSN")
secretNote: String
}}
type OrderResult {{
id: ID!
customerSsn: String @pii(kind: "SSN")
ok: Boolean!
compensation_token: String
}}
type Query {{
orders(first: Int): [Order!]!{root_orders_dir}
recentOrders(first: Int): [Order!]!
orderById(id: ID!): Order
rootSecretToken: String @pii(kind: "TOKEN")
entityHits: [EntityHit!]!
accounts: [Account!]!
}}
type Mutation {{
createPiiOrder(sku: String!): OrderResult! @sideEffect(level: IRREVERSIBLE) @compensate(with: "cancelPiiOrder")
cancelPiiOrder(compensationToken: String): Boolean! @sideEffect(level: NONE)
}}
"#
            );
            let op =
                |name: &str, kind: OpKind, se: SideEffectHint, comp: &str| OperationDescriptor {
                    name: name.to_owned(),
                    kind: kind as i32,
                    description: format!("pii adv op {name}"),
                    input_schema: None,
                    output_schema: None,
                    side_effect_hint: se as i32,
                    idempotent_hint: true,
                    supports_dry_run: kind == OpKind::Mutation,
                    compensation_operation: comp.to_owned(),
                    examples: Vec::new(),
                    cost_weight: 1,
                    pagination: 0,
                    key_fields: vec!["id".to_owned()],
                    annotations: HashMap::new(),
                };
            let desc = ConnectorDescription {
                connector_id: bid.clone(),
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
                schema_sdl: sdl,
                operations: vec![
                    op("orders", OpKind::Query, SideEffectHint::SeNone, ""),
                    op("recentOrders", OpKind::Query, SideEffectHint::SeNone, ""),
                    op("orderById", OpKind::Query, SideEffectHint::SeNone, ""),
                    op("rootSecretToken", OpKind::Query, SideEffectHint::SeNone, ""),
                    op("entityHits", OpKind::Query, SideEffectHint::SeNone, ""),
                    op("accounts", OpKind::Query, SideEffectHint::SeNone, ""),
                    op(
                        "createPiiOrder",
                        OpKind::Mutation,
                        SideEffectHint::SeIrreversible,
                        "cancelPiiOrder",
                    ),
                    op(
                        "cancelPiiOrder",
                        OpKind::Mutation,
                        SideEffectHint::SeNone,
                        "",
                    ),
                ],
                meta: None,
                auth: None,
            };
            let conn = MockConnector::new()
                .on_describe(move |_, _| {
                    Ok(DescribeResponse {
                        description: Some(desc.clone()),
                        ..DescribeResponse::default()
                    })
                })
                .on_query(|req, _| {
                    let op_name = req.operation.as_str();
                    if op_name == "rootSecretToken" || op_name.ends_with(".rootSecretToken") {
                        let mut m = Map::new();
                        m.insert(
                            "rootSecretToken".to_owned(),
                            Value::String("tok-123-45-6789".to_owned()),
                        );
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
                        ])));
                    }
                    if op_name == "entityHits"
                        || op_name.ends_with(".entityHits")
                        || op_name == "accounts"
                        || op_name.ends_with(".accounts")
                    {
                        let mut u = Map::new();
                        u.insert(
                            "__typename".to_owned(),
                            Value::String("shop_UserRecord".to_owned()),
                        );
                        u.insert("id".to_owned(), Value::String("usr-1".to_owned()));
                        u.insert("secret".to_owned(), Value::String("123-45-6789".to_owned()));
                        u.insert(
                            "userNote".to_owned(),
                            Value::String("TOP_SECRET_NOTE".to_owned()),
                        );
                        let mut o = Map::new();
                        o.insert(
                            "__typename".to_owned(),
                            Value::String("shop_OrderRecord".to_owned()),
                        );
                        o.insert("id".to_owned(), Value::String("ord-2".to_owned()));
                        o.insert(
                            "publicTag".to_owned(),
                            Value::String("order-public-val".to_owned()),
                        );
                        o.insert(
                            "orderNote".to_owned(),
                            Value::String("order-note-ok".to_owned()),
                        );
                        return Ok(Box::pin(stream::iter(vec![
                            Ok(QueryResponse {
                                chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                    foreach_index: 0,
                                    rows: vec![
                                        json_map_to_prost_struct(&u),
                                        json_map_to_prost_struct(&o),
                                    ],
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
                        ])));
                    }
                    if !req.foreach.is_empty() {
                        let mut chunks = Vec::with_capacity(req.foreach.len() + 1);
                        for (idx, _vs) in req.foreach.iter().enumerate() {
                            let mut m = Map::new();
                            m.insert("id".to_owned(), Value::String(format!("ord-f-{idx}")));
                            m.insert(
                                "customerSsn".to_owned(),
                                Value::String("123-45-6789".to_owned()),
                            );
                            m.insert(
                                "secretNote".to_owned(),
                                Value::String("TOP_SECRET_NOTE".to_owned()),
                            );
                            chunks.push(Ok(QueryResponse {
                                chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                    foreach_index: idx as u32,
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
                        return Ok(Box::pin(stream::iter(chunks)));
                    }
                    let mut m = Map::new();
                    m.insert("id".to_owned(), Value::String("ord-1".to_owned()));
                    m.insert(
                        "customerSsn".to_owned(),
                        Value::String("123-45-6789".to_owned()),
                    );
                    m.insert(
                        "secretNote".to_owned(),
                        Value::String("TOP_SECRET_NOTE".to_owned()),
                    );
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
                })
                .on_mutate(|_req, _| {
                    let mut m = Map::new();
                    m.insert("id".to_owned(), Value::String("ord-mut-1".to_owned()));
                    m.insert(
                        "customerSsn".to_owned(),
                        Value::String("123-45-6789".to_owned()),
                    );
                    m.insert("ok".to_owned(), Value::Bool(true));
                    m.insert(
                        "compensation_token".to_owned(),
                        Value::String("comp-tok-1".to_owned()),
                    );
                    let s = json_map_to_prost_struct(&m);
                    Ok(MutateResponse {
                        outcome: MutationOutcome::OutcomeApplied as i32,
                        was_replayed: false,
                        result: Some(s),
                        dry_run_report: None,
                        compensation_token: "comp-tok-1".to_owned(),
                        error: None,
                    })
                });
            wrap_connector(&branch.id, conn).await
        })
    }
}

async fn build_pii_gateway(
    dir: &TempDir,
    extra_cedar: Option<&str>,
    root_orders_pii: bool,
    persisted_docs: &[&str],
) -> (gap_server::assemble::Assembled, Router, Vec<String>) {
    let openapi_path = dir.path().join("shop.openapi.json");
    fs::write(
        &openapi_path,
        serde_json::to_vec(&json!({
            "openapi": "3.0.3",
            "info": { "title": "PII Shop", "version": "1.0.0" },
            "paths": {}
        }))
        .unwrap(),
    )
    .unwrap();
    let policies_dir = setup_policies(dir.path(), extra_cedar);
    let sqlite_path = dir.path().join("state/gap.db");
    let hash_op = hex_encode(&blake3_hash(b"key-operator"));
    let hash_pii = hex_encode(&blake3_hash(b"key-pii-reader"));
    let hash_approver = hex_encode(&blake3_hash(b"key-approver"));

    let toml = format!(
        r#"
profile = "dev"

[gateway]
default_tenant = "acme"

[storage]
sqlite_path = "{}"

[audit]
sync_read_receipts = true

[auth]
allow_anonymous = false

[security]
policy_dir = "{}"

[[api_keys]]
id = "operator"
key_hash = "{hash_op}"
tenant = "acme"
scopes = ["read:all", "mutate:run"]

[[api_keys]]
id = "pii-reader"
key_hash = "{hash_pii}"
tenant = "acme"
scopes = ["read:all", "mutate:run", "pii:read"]

[[api_keys]]
id = "approver"
key_hash = "{hash_approver}"
tenant = "acme"
scopes = ["read:all", "tasks:decide"]

[federation]
node_id = "local-node"
inbound_enabled = false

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
    let toml_path = dir.path().join("gap.toml");
    fs::write(&toml_path, toml).unwrap();
    let sf = ServerFile::load(&toml_path).unwrap();

    let mut store = gap_ql::InMemoryPersistedStore::new();
    let mut pids = Vec::new();
    for doc in persisted_docs {
        pids.push(store.register(*doc).as_str().to_owned());
    }
    let assembled = assemble_with_persisted_store(
        &sf,
        &PiiAdversarialFactory { root_orders_pii },
        Arc::new(store),
    )
    .await
    .unwrap();
    let app = gap_transport::router(Arc::clone(&assembled.app_state));
    (assembled, app, pids)
}

async fn post_graphql(app: &Router, token: &str, body: Value) -> (StatusCode, Value, String) {
    let req = Request::builder()
        .method("POST")
        .uri("/graphql")
        .header(CONTENT_TYPE, "application/json")
        .header(AUTHORIZATION, format!("Bearer {token}"))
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

// spec: SEC-021, SEC-023, SEC-111, RUN-061
#[tokio::test]
async fn r11_aliases_break_pii_redaction_and_null_with_error_regression() {
    let forbid_secret_note = r#"
@id("forbid-secret-note")
forbid (
principal,
action == Action::"Execute",
resource
) when {
resource.id == "shop.secretNote"
    || resource.id == "Order.secretNote"
    || resource.id == "shop_Order.secretNote"
};
"#;
    let dir = TempDir::new().unwrap();
    let (_assembled, app, _) = build_pii_gateway(&dir, Some(forbid_secret_note), false, &[]).await;

    // 1. Subfield alias `@pii` (`leaked: customerSsn` -> `"***"`) without `pii:read`.
    let (st, body, raw) = post_graphql(
        &app,
        "key-operator",
        json!({ "query": "{ orders(first: 1) { id leaked: customerSsn } }" }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "raw={raw}");
    assert_eq!(body["data"]["orders"][0]["leaked"], "***", "raw={raw}");
    assert!(!raw.contains("123-45-6789"), "PII leaked: {raw}");

    // With `pii:read`, subfield alias returns plaintext.
    let (st_pii, body_pii, raw_pii) = post_graphql(
        &app,
        "key-pii-reader",
        json!({ "query": "{ orders(first: 1) { id leaked: customerSsn } }" }),
    )
    .await;
    assert_eq!(st_pii, StatusCode::OK, "raw={raw_pii}");
    assert_eq!(body_pii["data"]["orders"][0]["leaked"], "123-45-6789");

    // 2. Root alias around `@pii` subfield (`myOrders: orders`).
    let (st, body, raw) = post_graphql(
        &app,
        "key-operator",
        json!({ "query": "{ myOrders: orders(first: 1) { id customerSsn } }" }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "raw={raw}");
    assert_eq!(
        body["data"]["myOrders"][0]["customerSsn"], "***",
        "raw={raw}"
    );
    assert!(!raw.contains("123-45-6789"), "PII leaked: {raw}");

    // 3. Root alias on root `@pii` scalar (`myToken: rootSecretToken`).
    let (st, body, raw) = post_graphql(
        &app,
        "key-operator",
        json!({ "query": "{ myToken: rootSecretToken }" }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "raw={raw}");
    assert_eq!(body["data"]["myToken"], "***", "raw={raw}");
    assert!(!raw.contains("123-45-6789"), "PII leaked: {raw}");

    // 4. Root alias on root `@pii` object list (`myOrders: orders` when Query.orders has @pii).
    let dir_root_pii = TempDir::new().unwrap();
    let (_assembled_root_pii, app_root_pii, _) =
        build_pii_gateway(&dir_root_pii, None, true, &[]).await;
    let (st, body, raw) = post_graphql(
        &app_root_pii,
        "key-operator",
        json!({ "query": "{ myOrders: orders(first: 1) { id } }" }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "raw={raw}");
    assert_eq!(body["data"]["myOrders"], "***", "raw={raw}");

    // 5. Aliased forbidden nullable field (`leakedNote: secretNote` -> null, GAP_FORBIDDEN, partial: true).
    let (st, body, raw) = post_graphql(
        &app,
        "key-operator",
        json!({ "query": "{ orders(first: 1) { id leakedNote: secretNote } }" }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "raw={raw}");
    assert!(
        body["data"]["orders"][0]["leakedNote"].is_null(),
        "forbidden aliased field must be null: {raw}"
    );
    assert_eq!(
        body["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN",
        "expected GAP_FORBIDDEN: {raw}"
    );
    assert_eq!(
        body["extensions"]["gap"]["partial"], true,
        "expected partial: true on NullWithError: {raw}"
    );
    assert!(
        !raw.contains("TOP_SECRET_NOTE"),
        "forbidden note leaked: {raw}"
    );
}

// spec: SEC-021, SEC-023, SEC-111, RUN-061
#[tokio::test]
async fn r11_polymorphic_union_and_interface_alias_reuse_preserves_decisions() {
    let forbid_user_note = r#"
@id("forbid-user-record-user-note")
forbid (
principal,
action == Action::"Execute",
resource
) when {
resource.id == "shop.userNote" || resource.id == "shop_UserRecord.userNote"
};
"#;
    let dir = TempDir::new().unwrap();
    let (_assembled, app, _) = build_pii_gateway(&dir, Some(forbid_user_note), false, &[]).await;

    // With `__typename`: UserRecord gets masked/nulled while OrderRecord keeps its allowed values.
    let query_with_typename = r#"{
        entityHits {
            __typename
            ... on shop_UserRecord { id x: secret y: userNote }
            ... on shop_OrderRecord { id x: publicTag y: orderNote }
        }
    }"#;
    let (st, body, raw) = post_graphql(
        &app,
        "key-operator",
        json!({ "query": query_with_typename }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "raw={raw}");
    assert_eq!(
        body["data"]["entityHits"][0]["__typename"],
        "shop_UserRecord"
    );
    assert_eq!(body["data"]["entityHits"][0]["x"], "***", "raw={raw}");
    assert!(body["data"]["entityHits"][0]["y"].is_null(), "raw={raw}");
    assert_eq!(
        body["data"]["entityHits"][1]["__typename"],
        "shop_OrderRecord"
    );
    assert_eq!(
        body["data"]["entityHits"][1]["x"], "order-public-val",
        "OrderRecord x must not be clobbered: {raw}"
    );
    assert_eq!(
        body["data"]["entityHits"][1]["y"], "order-note-ok",
        "OrderRecord y must not be clobbered: {raw}"
    );
    assert_eq!(body["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN");
    assert_eq!(body["extensions"]["gap"]["partial"], true);
    assert!(!raw.contains("123-45-6789"), "PII leaked: {raw}");
    assert!(!raw.contains("TOP_SECRET_NOTE"), "note leaked: {raw}");

    // Without `__typename`: fail-closed without dropping/overwriting decisions.
    let query_without_typename = r#"{
        accounts {
            ... on shop_UserRecord { id x: secret y: userNote }
            ... on shop_OrderRecord { id x: publicTag y: orderNote }
        }
    }"#;
    let (st2, body2, raw2) = post_graphql(
        &app,
        "key-operator",
        json!({ "query": query_without_typename }),
    )
    .await;
    assert_eq!(st2, StatusCode::OK, "raw={raw2}");
    assert_eq!(body2["data"]["accounts"][0]["x"], "***", "raw={raw2}");
    assert!(body2["data"]["accounts"][0]["y"].is_null(), "raw={raw2}");
    assert_eq!(body2["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN");
    assert_eq!(body2["extensions"]["gap"]["partial"], true);
    assert!(!raw2.contains("123-45-6789"), "PII leaked: {raw2}");
    assert!(!raw2.contains("TOP_SECRET_NOTE"), "note leaked: {raw2}");
}

// spec: SEC-021, SEC-023, SEC-111, RUN-061
#[tokio::test]
async fn r11_repeated_named_fragment_spread_enforces_authz_and_pii_on_all_spreads() {
    let forbid_secret_note = r#"
@id("forbid-secret-note")
forbid (
principal,
action == Action::"Execute",
resource
) when {
resource.id == "shop.secretNote"
    || resource.id == "Order.secretNote"
    || resource.id == "shop_Order.secretNote"
};
"#;
    let dir = TempDir::new().unwrap();
    let (_assembled, app, _) = build_pii_gateway(&dir, Some(forbid_secret_note), false, &[]).await;

    let query = r#"
        {
            orders(first: 1) { ...F }
            recentOrders(first: 1) { ...F }
        }
        fragment F on shop_Order {
            id
            customerSsn
            secretNote
        }
    "#;
    let (st, body, raw) = post_graphql(&app, "key-operator", json!({ "query": query })).await;
    assert_eq!(st, StatusCode::OK, "raw={raw}");
    assert_eq!(body["data"]["orders"][0]["customerSsn"], "***", "raw={raw}");
    assert!(
        body["data"]["orders"][0]["secretNote"].is_null(),
        "raw={raw}"
    );
    assert_eq!(
        body["data"]["recentOrders"][0]["customerSsn"], "***",
        "second spread must redact PII: {raw}"
    );
    assert!(
        body["data"]["recentOrders"][0]["secretNote"].is_null(),
        "second spread must null forbidden field: {raw}"
    );
    assert_eq!(body["extensions"]["gap"]["partial"], true);
    assert!(!raw.contains("123-45-6789"), "PII leaked: {raw}");
    assert!(!raw.contains("TOP_SECRET_NOTE"), "note leaked: {raw}");
}

// spec: SEC-111, RUN-061, FLOW-007
#[tokio::test]
async fn r11_pipeline_run_pipeline_and_submit_task_mask_pii_without_pii_read_scope() {
    let dir = TempDir::new().unwrap();
    let persisted_doc = r#"
        query PersistedOrders {
            orders(first: 1) { ...PF }
            recentOrders(first: 1) { ...PF }
        }
        fragment PF on shop_Order {
            id
            aliasedSsn: customerSsn
        }
    "#;
    let (_assembled, app, pids) = build_pii_gateway(&dir, None, false, &[persisted_doc]).await;
    let pid = &pids[0];

    // 1. `GapQuery.pipeline` with unaliased, aliased, and repeated fragment `@pii`.
    let pipe_query = r#"
        query {
            gap {
                pipeline(input: {
                    steps: [
                        {
                            id: "s1",
                            gapql: "{ orders(first: 1) { ...F } recentOrders(first: 1) { ...F } } fragment F on shop_Order { id leaked: customerSsn }"
                        }
                    ]
                }) {
                    state
                    steps { id status data }
                }
            }
        }
    "#;
    let (st, body, raw) = post_graphql(&app, "key-operator", json!({ "query": pipe_query })).await;
    assert_eq!(st, StatusCode::OK, "raw={raw}");
    assert_eq!(body["data"]["gap"]["pipeline"]["state"], "COMPLETED");
    let s1_data = &body["data"]["gap"]["pipeline"]["steps"][0]["data"];
    assert_eq!(s1_data["orders"][0]["leaked"], "***", "raw={raw}");
    assert_eq!(s1_data["recentOrders"][0]["leaked"], "***", "raw={raw}");
    assert!(!raw.contains("123-45-6789"), "pipeline leaked PII: {raw}");

    // With `pii:read`, `GapQuery.pipeline` preserves plaintext.
    let (st_p, body_p, raw_p) =
        post_graphql(&app, "key-pii-reader", json!({ "query": pipe_query })).await;
    assert_eq!(st_p, StatusCode::OK, "raw={raw_p}");
    assert_eq!(
        body_p["data"]["gap"]["pipeline"]["steps"][0]["data"]["orders"][0]["leaked"],
        "123-45-6789"
    );
    assert_eq!(
        body_p["data"]["gap"]["pipeline"]["steps"][0]["data"]["recentOrders"][0]["leaked"],
        "123-45-6789"
    );

    // 2. `runPipeline` with `INPUT_REQUIRED` suspension + `decideApproval` resume returning `@pii`.
    let run_pipe_mut = r#"
        mutation {
            gap {
                runPipeline(input: {
                    idempotencyKey: "pipe-pii-approval-1",
                    steps: [
                        { id: "r1", gapql: "{ myOrders: orders(first: 1) { id leaked: customerSsn } }" },
                        { id: "m1", dependsOn: ["r1"], gapql: "mutation { createPiiOrder(sku: \"s1\") { id leakedMutSsn: customerSsn } }" }
                    ]
                }) {
                    taskId
                    state
                    pendingApproval { id }
                    steps { id status data }
                }
            }
        }
    "#;
    let (st_rp, body_rp, raw_rp) =
        post_graphql(&app, "key-operator", json!({ "query": run_pipe_mut })).await;
    assert_eq!(st_rp, StatusCode::OK, "raw={raw_rp}");
    assert_eq!(
        body_rp["data"]["gap"]["runPipeline"]["state"], "INPUT_REQUIRED",
        "raw={raw_rp}"
    );
    assert!(
        !raw_rp.contains("123-45-6789"),
        "suspended runPipeline leaked PII: {raw_rp}"
    );
    let task_id = body_rp["data"]["gap"]["runPipeline"]["taskId"]
        .as_str()
        .expect("taskId")
        .to_owned();
    let approval_id = body_rp["data"]["gap"]["runPipeline"]["pendingApproval"]["id"]
        .as_str()
        .expect("approval id")
        .to_owned();

    let decide_doc = format!(
        r#"mutation {{ gap {{ decideApproval(taskId: "{task_id}", approvalId: "{approval_id}", decision: APPROVE) {{ id state steps {{ id state result }} }} }} }}"#
    );
    let (st_dec, body_dec, raw_dec) =
        post_graphql(&app, "key-approver", json!({ "query": decide_doc })).await;
    assert_eq!(st_dec, StatusCode::OK, "raw={raw_dec}");
    assert_eq!(
        body_dec["data"]["gap"]["decideApproval"]["state"], "COMPLETED",
        "raw={raw_dec}"
    );
    assert_eq!(
        body_dec["data"]["gap"]["decideApproval"]["steps"][0]["result"]["myOrders"][0]["leaked"],
        "***",
        "resumed runPipeline step r1 leaked PII: {raw_dec}"
    );
    assert_eq!(
        body_dec["data"]["gap"]["decideApproval"]["steps"][1]["result"]["createPiiOrder"]["leakedMutSsn"],
        "***",
        "resumed runPipeline step m1 leaked PII: {raw_dec}"
    );
    assert!(
        !raw_dec.contains("123-45-6789"),
        "decideApproval leaked PII: {raw_dec}"
    );

    // 3. `submitTask` GAP-QL steps (inline gapql + persistedOperationId + FOREACH_ITEM).
    let submit_doc = format!(
        r#"mutation {{
            gap {{
                submitTask(input: {{
                    strategy: DAG,
                    steps: [
                        {{ id: "t1", gapql: "{{ orders(first: 1) {{ id leaked: customerSsn }} }}" }},
                        {{ id: "t2", persistedOperationId: "{pid}" }},
                        {{
                            id: "t3",
                            dependsOn: ["t1"],
                            gapql: "query ($oid: ID!) {{ orderById(id: $oid) {{ id leakedForeach: customerSsn }} }}",
                            bindings: [{{ fromStep: "t1", path: "/orders/[*]/id", toVar: "oid", mode: FOREACH_ITEM }}]
                        }}
                    ]
                }}) {{
                    id
                    state
                }}
            }}
        }}"#
    );
    let run_and_poll_task = |token: &'static str| {
        let app = app.clone();
        let submit_doc = submit_doc.clone();
        async move {
            let (st_sub, body_sub, raw_sub) =
                post_graphql(&app, token, json!({ "query": submit_doc })).await;
            assert_eq!(st_sub, StatusCode::OK, "raw={raw_sub}");
            assert!(!raw_sub.contains("123-45-6789") || token == "key-pii-reader");
            let tid = body_sub["data"]["gap"]["submitTask"]["id"]
                .as_str()
                .expect("task id")
                .to_owned();
            let mut final_body = Value::Null;
            let mut final_raw = String::new();
            for _ in 0..80 {
                let (_, b, r) = post_graphql(
                    &app,
                    token,
                    json!({
                        "query": format!(
                            r#"{{ gap {{ task(id: "{tid}") {{ state steps {{ id state result }} }} }} }}"#
                        )
                    }),
                )
                .await;
                let st_str = b["data"]["gap"]["task"]["state"].as_str().unwrap_or("");
                if matches!(st_str, "COMPLETED" | "FAILED" | "CANCELED") {
                    final_body = b;
                    final_raw = r;
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            }
            (final_body, final_raw)
        }
    };

    let (body_sub, raw_sub) = run_and_poll_task("key-operator").await;
    assert_eq!(
        body_sub["data"]["gap"]["task"]["state"], "COMPLETED",
        "raw={raw_sub}"
    );
    let t_steps = body_sub["data"]["gap"]["task"]["steps"]
        .as_array()
        .expect("task steps");
    assert_eq!(
        t_steps[0]["result"]["orders"][0]["leaked"], "***",
        "raw={raw_sub}"
    );
    assert_eq!(
        t_steps[1]["result"]["orders"][0]["aliasedSsn"], "***",
        "raw={raw_sub}"
    );
    assert_eq!(
        t_steps[1]["result"]["recentOrders"][0]["aliasedSsn"], "***",
        "raw={raw_sub}"
    );
    assert_eq!(
        t_steps[2]["result"][0]["orderById"]["leakedForeach"], "***",
        "FOREACH_ITEM leaked PII: {raw_sub}"
    );
    assert!(
        !raw_sub.contains("123-45-6789"),
        "submitTask leaked PII: {raw_sub}"
    );

    // With `pii:read`, `submitTask` preserves plaintext.
    let (body_sub_p, raw_sub_p) = run_and_poll_task("key-pii-reader").await;
    assert_eq!(
        body_sub_p["data"]["gap"]["task"]["state"], "COMPLETED",
        "raw={raw_sub_p}"
    );
    assert_eq!(
        body_sub_p["data"]["gap"]["task"]["steps"][0]["result"]["orders"][0]["leaked"],
        "123-45-6789"
    );
    assert_eq!(
        body_sub_p["data"]["gap"]["task"]["steps"][2]["result"][0]["orderById"]["leakedForeach"],
        "123-45-6789"
    );
}
