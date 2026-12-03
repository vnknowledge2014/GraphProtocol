use std::fs;
use std::path::{Path, PathBuf};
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
    Capabilities, Complete, ConnectorDescription, DescribeResponse, Limits, OpKind,
    OperationDescriptor, Protocol as ProtoProtocol, QueryResponse, RowSetChunk, SideEffectHint,
    query_response,
};
use gap_sec::crypto::{blake3_hash, hex_encode};
use gap_server::assemble::{
    BranchBuildError, BranchFactory, BranchRuntime, ServerFile, assemble_with_persisted_store,
    wrap_connector,
};
use serde_json::{Value, json};
use tempfile::TempDir;
use tower::ServiceExt as _;

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("canonical repo root")
}

fn setup_policies(dir: &Path, extra_cedar: Option<&str>) -> PathBuf {
    let dst = dir.join("policies");
    fs::create_dir_all(&dst).unwrap();
    let src = repo_root().join("policies");
    fs::copy(
        src.join("schema.cedarschema"),
        dst.join("schema.cedarschema"),
    )
    .unwrap();
    fs::copy(src.join("default.cedar"), dst.join("01_default.cedar")).unwrap();
    if let Some(extra) = extra_cedar {
        fs::write(dst.join("02_extra.cedar"), extra).unwrap();
    }
    dst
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

struct R28ShopFactory {
    orders_calls: Arc<AtomicUsize>,
    order_calls: Arc<AtomicUsize>,
    ping_calls: Arc<AtomicUsize>,
    vault_calls: Arc<AtomicUsize>,
}

impl BranchFactory for R28ShopFactory {
    fn build_branch<'a>(
        &'a self,
        _server: &'a ServerFile,
        _branch_index: usize,
        branch: &'a gap_core::config::BranchSpec,
        _branch_uid: BranchUid,
    ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
        let bid = branch.id.as_str().to_owned();
        let orders_calls = Arc::clone(&self.orders_calls);
        let order_calls = Arc::clone(&self.order_calls);
        let ping_calls = Arc::clone(&self.ping_calls);
        let vault_calls = Arc::clone(&self.vault_calls);
        Box::pin(async move {
            let sdl = r#"
type Order { id: ID! sku: String! }
type SecretVault { id: ID! vaultCode: String! }
type Query {
orders: [Order!]! @cost(weight: 1)
order(id: ID!): Order @cost(weight: 1)
ping(label: String): String! @cost(weight: 1)
secretVault(token: String): SecretVault @cost(weight: 1)
}
"#;
            let mk_q = |name: &str| OperationDescriptor {
                name: name.to_owned(),
                kind: OpKind::Query as i32,
                description: name.to_owned(),
                side_effect_hint: SideEffectHint::SeNone as i32,
                idempotent_hint: true,
                cost_weight: 1,
                ..OperationDescriptor::default()
            };
            let desc = ConnectorDescription {
                connector_id: bid.clone(),
                connector_version: "1.0.0".to_owned(),
                ngc_version: "gap/0.1".to_owned(),
                protocol: ProtoProtocol::Grpc as i32,
                spec_hash: "a8".repeat(32),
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
                    mk_q("orders"),
                    mk_q("order"),
                    mk_q("ping"),
                    mk_q("secretVault"),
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
                    if req.operation.ends_with("secretVault") {
                        vault_calls.fetch_add(1, Ordering::SeqCst);
                        let row = json!({ "id": "v-1", "vaultCode": "TOP-SECRET" });
                        return Ok(Box::pin(stream::iter(vec![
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
                        ])));
                    }
                    if req.operation.ends_with("ping") {
                        ping_calls.fetch_add(1, Ordering::SeqCst);
                        let row = json!({ "value": "pong-r28" });
                        return Ok(Box::pin(stream::iter(vec![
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
                        ])));
                    }
                    if req.operation.ends_with("order") && !req.foreach.is_empty() {
                        order_calls.fetch_add(1, Ordering::SeqCst);
                        let mut chunks = Vec::new();
                        for (idx, item) in req.foreach.iter().enumerate() {
                            let id = item
                                .values
                                .as_ref()
                                .and_then(|s| s.fields.get("id"))
                                .and_then(|v| match &v.kind {
                                    Some(prost_types::value::Kind::StringValue(s)) => {
                                        Some(s.clone())
                                    }
                                    _ => None,
                                })
                                .unwrap_or_else(|| "ord-101".to_owned());
                            let row = json!({ "id": id, "sku": "sku-alpha" });
                            chunks.push(Ok(QueryResponse {
                                chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                    foreach_index: u32::try_from(idx).unwrap_or(0),
                                    rows: vec![json_map_to_prost_struct(row.as_object().unwrap())],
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
                    if req.operation.ends_with("order") {
                        order_calls.fetch_add(1, Ordering::SeqCst);
                        let row = json!({ "id": "ord-101", "sku": "sku-alpha" });
                        return Ok(Box::pin(stream::iter(vec![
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
                        ])));
                    }
                    orders_calls.fetch_add(1, Ordering::SeqCst);
                    let row = json!({ "id": "ord-101", "sku": "sku-alpha" });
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
                });
            wrap_connector(&branch.id, conn).await
        })
    }
}

fn write_r28_toml(dir: &Path, pol_dir: &Path, extra_keys: &str) -> ServerFile {
    let openapi_path = dir.join("shop.openapi.json");
    fs::write(
        &openapi_path,
        serde_json::to_vec(&json!({
            "openapi": "3.0.3",
            "info": { "title": "R28 P2", "version": "1.0.0" },
            "paths": {}
        }))
        .unwrap(),
    )
    .unwrap();
    let sqlite_path = dir.join("state/gap.db");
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
scopes = ["read:all", "mutate:run", "tasks:submit"]
{extra_keys}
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
    let toml_path = dir.join("gap.toml");
    fs::write(&toml_path, toml).unwrap();
    ServerFile::load(&toml_path).unwrap()
}

// spec: GQL-062, TM-10, SEC-021
#[tokio::test]
async fn r28_p2_bug1_submit_task_hidden_type_and_operation_oracle_returns_403() {
    let orders_calls = Arc::new(AtomicUsize::new(0));
    let vault_calls = Arc::new(AtomicUsize::new(0));
    let dir = TempDir::new().unwrap();
    let pol_dir = setup_policies(
        dir.path(),
        Some(
            r#"
@id("forbid-secret-vault-r28")
forbid (
principal == Principal::"operator",
action in [Action::"Discover", Action::"Execute"],
resource == Operation::"shop.secretVault"
);
@id("forbid-secret-vault-el-r28")
forbid (
principal == Principal::"operator",
action in [Action::"Discover", Action::"Execute"],
resource == Element::"shop_SecretVault"
);
"#,
        ),
    );
    let hash_adm = hex_encode(&blake3_hash(b"key-admin-vis"));
    let sf = write_r28_toml(
        dir.path(),
        &pol_dir,
        &format!(
            r#"
[[api_keys]]
id = "admin-vis"
key_hash = "{hash_adm}"
tenant = "acme"
scopes = ["read:all", "mutate:run", "tasks:submit"]
"#
        ),
    );
    let asm = assemble_with_persisted_store(
        &sf,
        &R28ShopFactory {
            orders_calls: Arc::clone(&orders_calls),
            order_calls: Arc::new(AtomicUsize::new(0)),
            ping_calls: Arc::new(AtomicUsize::new(0)),
            vault_calls: Arc::clone(&vault_calls),
        },
        Arc::new(gap_ql::InMemoryPersistedStore::new()),
    )
    .await
    .unwrap();
    let app = gap_transport::router(Arc::clone(&asm.app_state));

    // 1. Unknown field on hidden operation/type -> 403 GAP_FORBIDDEN ("access denied"), no leak.
    let (st_field, b_field, raw_field) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": r#"mutation { gap { submitTask(input: { strategy: SINGLE, steps: [{ id: "s0", gapql: "{ secretVault { nonExistentTypo } }" }] }) { id state } } }"#
        }),
    )
    .await;
    assert_eq!(st_field, StatusCode::FORBIDDEN, "raw={raw_field}");
    assert_eq!(
        b_field["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN",
        "raw={raw_field}"
    );
    assert_eq!(
        b_field["errors"][0]["message"], "access denied",
        "raw={raw_field}"
    );
    assert!(
        !raw_field.contains("SecretVault")
            && !raw_field.contains("secretVault")
            && !raw_field.contains("suggestion"),
        "must not leak hidden type/field/suggestion: {raw_field}"
    );

    // 2. Bad argument on hidden operation -> 403 GAP_FORBIDDEN ("access denied"), no leak.
    let (st_arg, b_arg, raw_arg) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": r#"mutation { gap { submitTask(input: { strategy: SINGLE, steps: [{ id: "s0", gapql: "{ secretVault(badArg: 1) { id } }" }] }) { id state } } }"#
        }),
    )
    .await;
    assert_eq!(st_arg, StatusCode::FORBIDDEN, "raw={raw_arg}");
    assert_eq!(
        b_arg["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN",
        "raw={raw_arg}"
    );
    assert_eq!(
        b_arg["errors"][0]["message"], "access denied",
        "raw={raw_arg}"
    );
    assert!(
        !raw_arg.contains("Query.secretVault") && !raw_arg.contains("secretVault"),
        "must not leak hidden operation name: {raw_arg}"
    );

    // 3. Multi-operation and fragment targeting hidden operation -> 403 GAP_FORBIDDEN.
    let (st_multi, b_multi, raw_multi) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": r#"mutation { gap { submitTask(input: { strategy: SINGLE, steps: [{ id: "s0", gapql: "query OpA { orders { id } } query OpB { secretVault { id } }" }] }) { id state } } }"#
        }),
    )
    .await;
    assert_eq!(st_multi, StatusCode::FORBIDDEN, "raw={raw_multi}");
    assert_eq!(b_multi["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN");

    let (st_frag, b_frag, raw_frag) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": r#"mutation { gap { submitTask(input: { strategy: SINGLE, steps: [{ id: "s0", gapql: "fragment F on Query { secretVault { id } } query { ...F }" }] }) { id state } } }"#
        }),
    )
    .await;
    assert_eq!(st_frag, StatusCode::FORBIDDEN, "raw={raw_frag}");
    assert_eq!(b_frag["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN");

    // 4. Visible operation/type with no hidden fields preserves 422 GAP_UNKNOWN_FIELD.
    let (st_vis, b_vis, raw_vis) = post_graphql(
        &app,
        "key-admin-vis",
        json!({
            "query": r#"mutation { gap { submitTask(input: { strategy: SINGLE, steps: [{ id: "s0", gapql: "{ orders { nonExistentTypo } }" }] }) { id state } } }"#
        }),
    )
    .await;
    assert_eq!(st_vis, StatusCode::UNPROCESSABLE_ENTITY, "raw={raw_vis}");
    assert_eq!(
        b_vis["errors"][0]["extensions"]["code"],
        "GAP_UNKNOWN_FIELD"
    );
    assert_eq!(orders_calls.load(Ordering::SeqCst), 0);
    assert_eq!(vault_calls.load(Ordering::SeqCst), 0);
}

// spec: FLOW-007, SEC-021, GQL-060
#[tokio::test]
async fn r28_p2_bug2_submit_task_foreach_item_succeeds_for_execute_without_discover_principal() {
    let orders_calls = Arc::new(AtomicUsize::new(0));
    let order_calls = Arc::new(AtomicUsize::new(0));
    let dir = TempDir::new().unwrap();
    let pol_dir = setup_policies(
        dir.path(),
        Some(
            r#"
@id("permit-exec-only-shop-r28")
permit (
principal == Principal::"exec-only",
action == Action::"Execute",
resource in Branch::"shop"
);
@id("forbid-exec-only-discover-shop-r28")
forbid (
principal == Principal::"exec-only",
action == Action::"Discover",
resource in Branch::"shop"
);
@id("permit-discover-only-shop-r28")
permit (
principal == Principal::"discover-only",
action == Action::"Discover",
resource in Branch::"shop"
);
@id("forbid-discover-only-exec-shop-r28")
forbid (
principal == Principal::"discover-only",
action == Action::"Execute",
resource in Branch::"shop"
);
"#,
        ),
    );
    let hash_exec = hex_encode(&blake3_hash(b"key-exec-only"));
    let hash_disc = hex_encode(&blake3_hash(b"key-discover-only"));
    let sf = write_r28_toml(
        dir.path(),
        &pol_dir,
        &format!(
            r#"
[[api_keys]]
id = "exec-only"
key_hash = "{hash_exec}"
tenant = "acme"
scopes = ["read:all", "mutate:run", "tasks:submit"]
[[api_keys]]
id = "discover-only"
key_hash = "{hash_disc}"
tenant = "acme"
scopes = ["read:all", "mutate:run", "tasks:submit"]
"#
        ),
    );
    let asm = assemble_with_persisted_store(
        &sf,
        &R28ShopFactory {
            orders_calls: Arc::clone(&orders_calls),
            order_calls: Arc::clone(&order_calls),
            ping_calls: Arc::new(AtomicUsize::new(0)),
            vault_calls: Arc::new(AtomicUsize::new(0)),
        },
        Arc::new(gap_ql::InMemoryPersistedStore::new()),
    )
    .await
    .unwrap();
    let app = gap_transport::router(Arc::clone(&asm.app_state));

    // 1. Negative control: Discover-only (Execute forbidden) must fail closed at Step-0 with 403.
    let (st_deny, b_deny, raw_deny) = post_graphql(
        &app,
        "key-discover-only",
        json!({
            "query": r#"mutation {
                gap {
                    submitTask(input: {
                        strategy: DAG
                        steps: [
                            { id: "s0", gapql: "{ orders { id } }" }
                            {
                                id: "s1"
                                dependsOn: ["s0"]
                                bindings: [{ fromStep: "s0", path: "/orders/[*]/id", toVar: "id", mode: FOREACH_ITEM }]
                                gapql: "query($id: ID!) { order(id: $id) { id sku } }"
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
    assert_eq!(orders_calls.load(Ordering::SeqCst), 0);
    assert_eq!(order_calls.load(Ordering::SeqCst), 0);

    // 2. Execute-without-Discover principal succeeds in submitTask DAG FOREACH_ITEM, matching gap.pipeline.
    let (st_sub, b_sub, raw_sub) = post_graphql(
        &app,
        "key-exec-only",
        json!({
            "query": r#"mutation {
                gap {
                    submitTask(input: {
                        strategy: DAG
                        steps: [
                            { id: "s0", gapql: "{ orders { id } }" }
                            {
                                id: "s1"
                                dependsOn: ["s0"]
                                bindings: [{ fromStep: "s0", path: "/orders/[*]/id", toVar: "id", mode: FOREACH_ITEM }]
                                gapql: "query($id: ID!) { order(id: $id) { id sku } }"
                            }
                        ]
                    }) { id state }
                }
            }"#
        }),
    )
    .await;
    assert_eq!(st_sub, StatusCode::OK, "raw={raw_sub}");
    let tid = b_sub["data"]["gap"]["submitTask"]["id"]
        .as_str()
        .unwrap_or_else(|| panic!("expected task id in {raw_sub}"))
        .to_owned();

    let mut settled = Value::Null;
    for _ in 0..80 {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        let (_, b_t, _) = post_graphql(
            &app,
            "key-operator",
            json!({
                "query": format!(r#"{{ gap {{ task(id: "{tid}") {{ id state error {{ code message }} steps {{ id state result error {{ code message }} }} }} }} }}"#)
            }),
        )
        .await;
        let st_str = b_t["data"]["gap"]["task"]["state"].as_str().unwrap_or("");
        if matches!(st_str, "COMPLETED" | "FAILED" | "CANCELED") {
            settled = b_t;
            break;
        }
    }
    assert_eq!(
        settled["data"]["gap"]["task"]["state"], "COMPLETED",
        "Execute-without-Discover FOREACH_ITEM must complete cleanly: {settled}"
    );
    assert_eq!(
        settled["data"]["gap"]["task"]["steps"][1]["state"],
        "COMPLETED"
    );
    assert_eq!(
        settled["data"]["gap"]["task"]["steps"][1]["result"][0]["order"]["sku"],
        "sku-alpha"
    );
    assert_eq!(orders_calls.load(Ordering::SeqCst), 1);
    assert_eq!(order_calls.load(Ordering::SeqCst), 1);
}

// spec: FLOW-003, SEC-021
#[tokio::test]
async fn r28_p2_bug3_submit_task_rejects_bare_composite_operation_upfront_matching_pipeline() {
    let orders_calls = Arc::new(AtomicUsize::new(0));
    let order_calls = Arc::new(AtomicUsize::new(0));
    let ping_calls = Arc::new(AtomicUsize::new(0));
    let vault_calls = Arc::new(AtomicUsize::new(0));
    let dir = TempDir::new().unwrap();
    let pol_dir = setup_policies(
        dir.path(),
        Some(
            r#"
@id("forbid-secret-vault-op-r28")
forbid (
principal == Principal::"operator",
action in [Action::"Discover", Action::"Execute"],
resource == Operation::"shop.secretVault"
);
"#,
        ),
    );
    let sf = write_r28_toml(dir.path(), &pol_dir, "");
    let asm = assemble_with_persisted_store(
        &sf,
        &R28ShopFactory {
            orders_calls: Arc::clone(&orders_calls),
            order_calls: Arc::clone(&order_calls),
            ping_calls: Arc::clone(&ping_calls),
            vault_calls: Arc::clone(&vault_calls),
        },
        Arc::new(gap_ql::InMemoryPersistedStore::new()),
    )
    .await
    .unwrap();
    let app = gap_transport::router(Arc::clone(&asm.app_state));

    // 1. Bare composite list operation (`shop.orders` returning `[Order!]!`) -> 422 GAP_VALIDATION_ERROR upfront, 0 calls.
    let (st_orders, b_orders, raw_orders) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": r#"mutation { gap { submitTask(input: { strategy: SINGLE, steps: [{ id: "s0", operation: "shop.orders" }] }) { id state } } }"#
        }),
    )
    .await;
    assert_eq!(
        st_orders,
        StatusCode::UNPROCESSABLE_ENTITY,
        "raw={raw_orders}"
    );
    assert_eq!(
        b_orders["errors"][0]["extensions"]["code"], "GAP_VALIDATION_ERROR",
        "raw={raw_orders}"
    );
    assert_eq!(orders_calls.load(Ordering::SeqCst), 0);

    // 2. Bare composite nullable object operation (`shop.order` returning `Order`) -> 422 GAP_VALIDATION_ERROR upfront, 0 calls.
    let (st_order, b_order, raw_order) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": r#"mutation { gap { submitTask(input: { strategy: SINGLE, steps: [{ id: "s0", operation: "shop.order", variables: { id: "ord-101" } }] }) { id state } } }"#
        }),
    )
    .await;
    assert_eq!(
        st_order,
        StatusCode::UNPROCESSABLE_ENTITY,
        "raw={raw_order}"
    );
    assert_eq!(
        b_order["errors"][0]["extensions"]["code"], "GAP_VALIDATION_ERROR",
        "raw={raw_order}"
    );
    assert_eq!(order_calls.load(Ordering::SeqCst), 0);

    // 3. Denied composite operation (`shop.secretVault`) fails closed with 403 GAP_FORBIDDEN ("access denied"), without leaking `shop_SecretVault`.
    let (st_sec, b_sec, raw_sec) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": r#"mutation { gap { submitTask(input: { strategy: SINGLE, steps: [{ id: "s0", operation: "shop.secretVault" }] }) { id state } } }"#
        }),
    )
    .await;
    assert_eq!(st_sec, StatusCode::FORBIDDEN, "raw={raw_sec}");
    assert_eq!(b_sec["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN");
    assert!(
        !raw_sec.contains("SecretVault"),
        "denied operation must not leak composite type name: {raw_sec}"
    );
    assert_eq!(vault_calls.load(Ordering::SeqCst), 0);

    // 4. Positive control: scalar operation (`shop.ping` returning `String!`) executes cleanly.
    let (st_ping, b_ping, raw_ping) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": r#"mutation { gap { submitTask(input: { strategy: SINGLE, steps: [{ id: "s0", operation: "shop.ping", variables: { label: "ok" } }] }) { id state steps { id state result } } } }"#
        }),
    )
    .await;
    assert_eq!(st_ping, StatusCode::OK, "raw={raw_ping}");
    assert_eq!(b_ping["data"]["gap"]["submitTask"]["state"], "COMPLETED");
    assert_eq!(
        b_ping["data"]["gap"]["submitTask"]["steps"][0]["result"]["ping"],
        "pong-r28"
    );
    assert_eq!(ping_calls.load(Ordering::SeqCst), 1);
}

// spec: GQL-062, TM-10, SEC-021, FLOW-003
#[tokio::test]
async fn r28_p2_bug4_submit_task_operation_whitespace_and_underscored_forms_enforce_step0_and_provenance()
 {
    let vault_calls = Arc::new(AtomicUsize::new(0));
    let ping_calls = Arc::new(AtomicUsize::new(0));
    let dir = TempDir::new().unwrap();
    let pol_dir = setup_policies(
        dir.path(),
        Some(
            r#"
@id("forbid-secret-vault-op-r28-b4")
forbid (
principal == Principal::"operator",
action in [Action::"Discover", Action::"Execute"],
resource == Operation::"shop.secretVault"
);
@id("forbid-secret-vault-el-r28-b4")
forbid (
principal == Principal::"operator",
action in [Action::"Discover", Action::"Execute"],
resource == Element::"shop_SecretVault"
);
"#,
        ),
    );
    let sf = write_r28_toml(dir.path(), &pol_dir, "");
    let asm = assemble_with_persisted_store(
        &sf,
        &R28ShopFactory {
            orders_calls: Arc::new(AtomicUsize::new(0)),
            order_calls: Arc::new(AtomicUsize::new(0)),
            ping_calls: Arc::clone(&ping_calls),
            vault_calls: Arc::clone(&vault_calls),
        },
        Arc::new(gap_ql::InMemoryPersistedStore::new()),
    )
    .await
    .unwrap();
    let app = gap_transport::router(Arc::clone(&asm.app_state));

    // 1. Whitespace-padded forbidden composite operation (`" shop.secretVault "`) MUST fail closed
    //    with 403 GAP_FORBIDDEN ("access denied") and MUST NOT leak `shop_SecretVault`.
    let (st_ws_forbid, b_ws_forbid, raw_ws_forbid) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": r#"mutation { gap { submitTask(input: { strategy: SINGLE, steps: [{ id: "s0", operation: " shop.secretVault " }] }) { id state } } }"#
        }),
    )
    .await;
    assert_eq!(st_ws_forbid, StatusCode::FORBIDDEN, "raw={raw_ws_forbid}");
    assert_eq!(
        b_ws_forbid["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN",
        "raw={raw_ws_forbid}"
    );
    assert_eq!(
        b_ws_forbid["errors"][0]["message"], "access denied",
        "raw={raw_ws_forbid}"
    );
    assert!(
        !raw_ws_forbid.contains("SecretVault") && !raw_ws_forbid.contains("secretVault"),
        "must not leak forbidden operation or return type: {raw_ws_forbid}"
    );
    assert_eq!(vault_calls.load(Ordering::SeqCst), 0);

    // 2. Bogus/root prefix dot-notation (`"evil.secretVault"`, `"Query.secretVault"`) MUST NOT
    //    resolve `Query.secretVault` and leak `shop_SecretVault`.
    for bogus in ["evil.secretVault", "Query.secretVault"] {
        let (st_bogus, b_bogus, raw_bogus) = post_graphql(
            &app,
            "key-operator",
            json!({
                "query": format!(
                    r#"mutation {{ gap {{ submitTask(input: {{ strategy: SINGLE, steps: [{{ id: "s0", operation: "{bogus}" }}] }}) {{ id state steps {{ id state error {{ code message }} }} }} }} }}"#
                )
            }),
        )
        .await;
        assert!(
            !raw_bogus.contains("SecretVault"),
            "bogus operation `{bogus}` leaked forbidden type: status={st_bogus} body={b_bogus}"
        );
    }
    assert_eq!(vault_calls.load(Ordering::SeqCst), 0);

    // 3. Whitespace-padded permitted scalar operation (`" shop.ping "`) MUST pass Step-0,
    //    execute cleanly, and attribute provenance to `shop`.
    let (st_ws_ok, b_ws_ok, raw_ws_ok) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": r#"mutation { gap { submitTask(input: { strategy: SINGLE, steps: [{ id: "s0", operation: " shop.ping ", variables: { label: "ws" } }] }) { id state steps { id state result } } } }"#
        }),
    )
    .await;
    assert_eq!(st_ws_ok, StatusCode::OK, "raw={raw_ws_ok}");
    assert_eq!(
        b_ws_ok["data"]["gap"]["submitTask"]["state"], "COMPLETED",
        "raw={raw_ws_ok}"
    );
    assert_eq!(
        b_ws_ok["data"]["gap"]["submitTask"]["steps"][0]["result"]["ping"], "pong-r28",
        "raw={raw_ws_ok}"
    );
    assert_eq!(ping_calls.load(Ordering::SeqCst), 1);
    let prov = b_ws_ok["extensions"]["gap"]["provenance"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert!(
        prov.iter().any(|p| p["branch"] == "shop"),
        "expected `shop` branch in provenance for trimmed operation: {raw_ws_ok}"
    );

    // 4. Underscored schema (`Query.shop_secretVault`, `Query.shop_ping`) with branch ops
    //    `shop.secretVault` and `shop.ping`: direct `Query.<branch>_<op>` forms
    //    (`"shop_secretVault"`, `" shop_secretVault "`) MUST fail closed with 403 GAP_FORBIDDEN,
    //    while permitted `" shop_ping "` executes cleanly.
    struct R28UnderscoredShopFactory {
        ping_calls: Arc<AtomicUsize>,
        vault_calls: Arc<AtomicUsize>,
    }

    impl BranchFactory for R28UnderscoredShopFactory {
        fn build_branch<'a>(
            &'a self,
            _server: &'a ServerFile,
            _branch_index: usize,
            branch: &'a gap_core::config::BranchSpec,
            _branch_uid: BranchUid,
        ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
            let bid = branch.id.as_str().to_owned();
            let ping_calls = Arc::clone(&self.ping_calls);
            let vault_calls = Arc::clone(&self.vault_calls);
            Box::pin(async move {
                let sdl = r#"
type SecretVault { id: ID! vaultCode: String! }
type Query {
shop_ping(label: String): String! @cost(weight: 1)
shop_secretVault(token: String): SecretVault @cost(weight: 1)
}
"#;
                let mk_q = |name: &str| OperationDescriptor {
                    name: name.to_owned(),
                    kind: OpKind::Query as i32,
                    description: name.to_owned(),
                    side_effect_hint: SideEffectHint::SeNone as i32,
                    idempotent_hint: true,
                    cost_weight: 1,
                    ..OperationDescriptor::default()
                };
                let desc = ConnectorDescription {
                    connector_id: bid,
                    connector_version: "1.0.0".to_owned(),
                    ngc_version: "gap/0.1".to_owned(),
                    protocol: ProtoProtocol::Grpc as i32,
                    spec_hash: "a9".repeat(32),
                    capabilities: Some(Capabilities::default()),
                    limits: Some(Limits {
                        max_batch_size: 64,
                        max_in_flight: 64,
                        max_page_size: 100,
                        default_timeout_ms: 10_000,
                        max_response_bytes: 1_048_576,
                    }),
                    schema_sdl: sdl.to_owned(),
                    operations: vec![mk_q("shop_ping"), mk_q("shop_secretVault")],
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
                        if req.operation.ends_with("secretVault") {
                            vault_calls.fetch_add(1, Ordering::SeqCst);
                            let row = json!({ "id": "v-1", "vaultCode": "TOP-SECRET" });
                            return Ok(Box::pin(stream::iter(vec![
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
                            ])));
                        }
                        ping_calls.fetch_add(1, Ordering::SeqCst);
                        let row = json!({ "value": "pong-underscored" });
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
                    });
                wrap_connector(&branch.id, conn).await
            })
        }
    }

    let dir2 = TempDir::new().unwrap();
    let pol_dir2 = setup_policies(
        dir2.path(),
        Some(
            r#"
@id("forbid-secret-vault-op-r28-b4-col")
forbid (
principal == Principal::"operator",
action in [Action::"Discover", Action::"Execute"],
resource == Operation::"shop.shop_secretVault"
);
@id("forbid-secret-vault-el-r28-b4-col")
forbid (
principal == Principal::"operator",
action in [Action::"Discover", Action::"Execute"],
resource == Element::"shop_SecretVault"
);
"#,
        ),
    );
    let sf2 = write_r28_toml(dir2.path(), &pol_dir2, "");
    let vault_calls2 = Arc::new(AtomicUsize::new(0));
    let ping_calls2 = Arc::new(AtomicUsize::new(0));
    let asm2 = assemble_with_persisted_store(
        &sf2,
        &R28UnderscoredShopFactory {
            ping_calls: Arc::clone(&ping_calls2),
            vault_calls: Arc::clone(&vault_calls2),
        },
        Arc::new(gap_ql::InMemoryPersistedStore::new()),
    )
    .await
    .unwrap();
    let app2 = gap_transport::router(Arc::clone(&asm2.app_state));

    for op_form in [
        "shop_secretVault",
        " shop_secretVault ",
        "shop.shop_secretVault",
        " shop.shop_secretVault ",
    ] {
        let (st_u, b_u, raw_u) = post_graphql(
            &app2,
            "key-operator",
            json!({
                "query": format!(
                    r#"mutation {{ gap {{ submitTask(input: {{ strategy: SINGLE, steps: [{{ id: "s0", operation: "{op_form}" }}] }}) {{ id state }} }} }}"#
                )
            }),
        )
        .await;
        assert_eq!(st_u, StatusCode::FORBIDDEN, "op={op_form} raw={raw_u}");
        assert_eq!(
            b_u["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN",
            "op={op_form} raw={raw_u}"
        );
        assert_eq!(
            b_u["errors"][0]["message"], "access denied",
            "op={op_form} raw={raw_u}"
        );
        assert!(
            !raw_u.contains("SecretVault") && !raw_u.contains("secretVault"),
            "op={op_form} must not leak hidden type: {raw_u}"
        );
    }
    assert_eq!(vault_calls2.load(Ordering::SeqCst), 0);

    let (st_u_ok, b_u_ok, raw_u_ok) = post_graphql(
        &app2,
        "key-operator",
        json!({
            "query": r#"mutation { gap { submitTask(input: { strategy: SINGLE, steps: [{ id: "s0", operation: " shop_ping ", variables: { label: "ok" } }] }) { id state steps { id state result } } } }"#
        }),
    )
    .await;
    assert_eq!(st_u_ok, StatusCode::OK, "raw={raw_u_ok}");
    assert_eq!(
        b_u_ok["data"]["gap"]["submitTask"]["state"], "COMPLETED",
        "raw={raw_u_ok}"
    );
    assert_eq!(
        b_u_ok["data"]["gap"]["submitTask"]["steps"][0]["result"]["shop_ping"], "pong-underscored",
        "raw={raw_u_ok}"
    );
    assert_eq!(ping_calls2.load(Ordering::SeqCst), 1);

    // 5. SEQUENTIAL strategy with whitespace-padded operation (`" shop_ping "`) also attributes
    //    provenance cleanly via static policy-filtered provenance path.
    let (st_seq, b_seq, raw_seq) = post_graphql(
        &app2,
        "key-operator",
        json!({
            "query": r#"mutation { gap { submitTask(input: { strategy: SEQUENTIAL, steps: [{ id: "s0", operation: " shop_ping ", variables: { label: "seq" } }] }) { id state } } }"#
        }),
    )
    .await;
    assert_eq!(st_seq, StatusCode::OK, "raw={raw_seq}");
    let seq_prov = b_seq["extensions"]["gap"]["provenance"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert!(
        seq_prov.iter().any(|p| p["branch"] == "shop"),
        "expected `shop` branch in SEQUENTIAL provenance for trimmed operation: {raw_seq}"
    );
}
