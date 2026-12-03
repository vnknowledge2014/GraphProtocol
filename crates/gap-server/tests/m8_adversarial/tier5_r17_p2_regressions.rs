use std::collections::HashMap;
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
use gap_sec::crypto::{blake3_hash, hex_encode};
use gap_server::assemble::{
    BranchBuildError, BranchFactory, BranchRuntime, ServerFile, assemble, wrap_connector,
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

#[derive(Clone)]
struct R17ShopAndT2Factory {
    q_calls: Arc<AtomicUsize>,
    m_calls: Arc<AtomicUsize>,
    t2_calls: Arc<AtomicUsize>,
}

impl BranchFactory for R17ShopAndT2Factory {
    fn build_branch<'a>(
        &'a self,
        _server_file: &'a ServerFile,
        _branch_index: usize,
        branch: &'a gap_core::config::BranchSpec,
        _branch_uid: BranchUid,
    ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
        let bid = branch.id.as_str().to_owned();
        let q_calls = Arc::clone(&self.q_calls);
        let m_calls = Arc::clone(&self.m_calls);
        let t2_calls = Arc::clone(&self.t2_calls);
        Box::pin(async move {
            if bid == "shop" {
                let sdl = r#"
type Order { id: ID! sku: String! }
type MutOut { id: ID! ok: Boolean! }
type Query {
orders(first: Int): [Order!]!
}
type Mutation {
createOrder(sku: String!): MutOut! @sideEffect(level: REVERSIBLE) @compensate(with: "cancelOrder")
cancelOrder(compensationToken: String): Boolean! @sideEffect(level: NONE)
reserveItem(sku: String!): MutOut! @sideEffect(level: REVERSIBLE) @compensate(with: "voidReserve")
voidReserve(compensationToken: String): Boolean! @sideEffect(level: NONE)
chargeCard(amount: Int!): MutOut! @sideEffect(level: IRREVERSIBLE) @compensate(with: "refundCard")
refundCard(compensationToken: String): Boolean! @sideEffect(level: NONE)
}
"#;
                let mk_op = |name: &str, kind: OpKind, se: SideEffectHint, comp: &str| {
                    OperationDescriptor {
                        name: name.to_owned(),
                        kind: kind as i32,
                        description: name.to_owned(),
                        side_effect_hint: se as i32,
                        idempotent_hint: true,
                        supports_dry_run: kind == OpKind::Mutation,
                        compensation_operation: comp.to_owned(),
                        cost_weight: 1,
                        annotations: HashMap::new(),
                        ..OperationDescriptor::default()
                    }
                };
                let desc = ConnectorDescription {
                    connector_id: bid.clone(),
                    connector_version: "1.0.0".to_owned(),
                    ngc_version: "gap/0.1".to_owned(),
                    protocol: ProtoProtocol::Grpc as i32,
                    spec_hash: "71".repeat(32),
                    capabilities: Some(Capabilities {
                        foreach_batch: true,
                        idempotency: true,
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
                        mk_op("orders", OpKind::Query, SideEffectHint::SeNone, ""),
                        mk_op(
                            "createOrder",
                            OpKind::Mutation,
                            SideEffectHint::SeReversible,
                            "cancelOrder",
                        ),
                        mk_op("cancelOrder", OpKind::Mutation, SideEffectHint::SeNone, ""),
                        mk_op(
                            "reserveItem",
                            OpKind::Mutation,
                            SideEffectHint::SeReversible,
                            "voidReserve",
                        ),
                        mk_op("voidReserve", OpKind::Mutation, SideEffectHint::SeNone, ""),
                        mk_op(
                            "chargeCard",
                            OpKind::Mutation,
                            SideEffectHint::SeIrreversible,
                            "refundCard",
                        ),
                        mk_op("refundCard", OpKind::Mutation, SideEffectHint::SeNone, ""),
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
                        q_calls.fetch_add(1, Ordering::SeqCst);
                        let rows = vec![json_map_to_prost_struct(
                            json!({ "id": "ord-1", "sku": "sku-1" })
                                .as_object()
                                .unwrap(),
                        )];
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
                    .on_mutate(move |_, _| {
                        let n = m_calls.fetch_add(1, Ordering::SeqCst) + 1;
                        let res = json!({ "id": format!("mut-{n}"), "ok": true });
                        Ok(MutateResponse {
                            outcome: MutationOutcome::OutcomeApplied as i32,
                            was_replayed: false,
                            result: Some(json_map_to_prost_struct(res.as_object().unwrap())),
                            dry_run_report: None,
                            compensation_token: format!("tok-{n}"),
                            error: None,
                        })
                    });
                wrap_connector(&branch.id, conn).await
            } else {
                let sdl = r#"
type SecretOrder { id: ID! note: String! }
type Query {
secretOrders: [SecretOrder!]!
}
"#;
                let desc = ConnectorDescription {
                    connector_id: bid.clone(),
                    connector_version: "1.0.0".to_owned(),
                    ngc_version: "gap/0.1".to_owned(),
                    protocol: ProtoProtocol::Grpc as i32,
                    spec_hash: "72".repeat(32),
                    capabilities: Some(Capabilities {
                        foreach_batch: true,
                        idempotency: true,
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
                    operations: vec![OperationDescriptor {
                        name: "secretOrders".to_owned(),
                        kind: OpKind::Query as i32,
                        description: "secretOrders".to_owned(),
                        side_effect_hint: SideEffectHint::SeNone as i32,
                        idempotent_hint: true,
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
                        t2_calls.fetch_add(1, Ordering::SeqCst);
                        let rows = vec![json_map_to_prost_struct(
                            json!({ "id": "sec-1", "note": "untrusted" })
                                .as_object()
                                .unwrap(),
                        )];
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
                    });
                wrap_connector(&branch.id, conn).await
            }
        })
    }
}

// spec: GQL-002, GQL-010, FLOW-001, FLOW-007, FLOW-008, RUN-070, SEC-021
#[tokio::test]
async fn r17_p2_bug1_bug2_bug4_bug5_http_graphql_regressions() {
    let dir = TempDir::new().unwrap();
    let openapi_path = dir.path().join("shop.openapi.json");
    fs::write(
        &openapi_path,
        serde_json::to_vec(&json!({
            "openapi": "3.0.3",
            "info": { "title": "R17 Shop", "version": "1.0.0" },
            "paths": {}
        }))
        .unwrap(),
    )
    .unwrap();
    let pol_dir = setup_policies(
        dir.path(),
        Some(
            r#"
@id("permit-operator-discover-t2-only")
permit (
principal == Principal::"operator",
action == Action::"Discover",
resource
) when {
principal.tenant == resource.tenant
};
@id("forbid-readonly-create-order")
forbid (
principal == Principal::"readonly",
action == Action::"Mutate",
resource == Operation::"shop.createOrder"
);
"#,
        ),
    );
    let sqlite_path = dir.path().join("state/gap.db");
    let hash_op = hex_encode(&blake3_hash(b"key-operator"));
    let hash_ro = hex_encode(&blake3_hash(b"key-readonly"));
    let toml = format!(
        r#"
profile = "dev"
[gateway]
default_tenant = "acme"
[storage]
sqlite_path = "{}"
[auth]
allow_anonymous = false
[security]
policy_dir = "{}"
[[api_keys]]
id = "operator"
key_hash = "{hash_op}"
tenant = "acme"
scopes = ["read:all", "mutate:run", "tasks:write"]
[[api_keys]]
id = "readonly"
key_hash = "{hash_ro}"
tenant = "acme"
scopes = ["read:all"]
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
[[branches]]
id = "untrusted"
protocol = "openapi"
trust = "T2"
[branches.openapi]
spec = "shop.openapi.json"
base_url = "https://untrusted.mock.local"
"#,
        sqlite_path.display(),
        pol_dir.display(),
    );
    let toml_path = dir.path().join("gap.toml");
    fs::write(&toml_path, toml).unwrap();
    let sf = ServerFile::load(&toml_path).unwrap();
    let q_calls = Arc::new(AtomicUsize::new(0));
    let m_calls = Arc::new(AtomicUsize::new(0));
    let t2_calls = Arc::new(AtomicUsize::new(0));
    let assembled = assemble(
        &sf,
        &R17ShopAndT2Factory {
            q_calls: Arc::clone(&q_calls),
            m_calls: Arc::clone(&m_calls),
            t2_calls: Arc::clone(&t2_calls),
        },
    )
    .await
    .unwrap();
    let app = gap_transport::router(Arc::clone(&assembled.app_state));

    // BUG-1: `@skip(if: true)` and `@include(if: false)` mutations inside `gap.runPipeline` execute 0 mutations.
    let (st_1, b_1, raw_1) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": r#"mutation($inc: Boolean!) {
                gap {
                    runPipeline(input: {
                        steps: [
                            { id: "s0", gapql: "mutation { createOrder(sku: \"should-skip\") @skip(if: true) { id ok } }" },
                            { id: "s1", gapql: "mutation($inc: Boolean!) { createOrder(sku: \"should-skip-inc\") @include(if: $inc) { id ok } }", variables: { inc: $inc } }
                        ]
                    }) { state steps { id status data } }
                }
            }"#,
            "variables": { "inc": false }
        }),
    )
    .await;
    assert_eq!(st_1, StatusCode::OK, "BUG-1: {raw_1}");
    assert_eq!(m_calls.load(Ordering::SeqCst), 0, "BUG-1: {raw_1}");
    assert_eq!(b_1["data"]["gap"]["runPipeline"]["state"], "COMPLETED");
    assert_eq!(
        b_1["data"]["gap"]["runPipeline"]["steps"][0]["data"],
        json!({})
    );
    assert_eq!(
        b_1["data"]["gap"]["runPipeline"]["steps"][1]["data"],
        json!({})
    );
    assert!(
        b_1["extensions"]["gap"]["provenance"].is_null(),
        "BUG-1 prov: {raw_1}"
    );

    // BUG-2: `@skip(if: true)` on `gap` or `traverse` inside `gap.pipeline` does NOT execute or populate `traverse`.
    let (st_2, b_2, raw_2) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": r#"query {
                gap {
                    pipeline(input: {
                        steps: [
                            { id: "s0", gapql: "query { gap @skip(if: true) { traverse(input: { from: { id: \"ord-1\" }, maxDepth: 1 }) { nodes { id } } } }" },
                            { id: "s1", gapql: "query { gap { traverse(input: { from: { id: \"ord-1\" }, maxDepth: 1 }) @include(if: false) { nodes { id } } } }" }
                        ]
                    }) { state steps { id status data } }
                }
            }"#
        }),
    )
    .await;
    assert_eq!(st_2, StatusCode::OK, "BUG-2: {raw_2}");
    assert_eq!(b_2["data"]["gap"]["pipeline"]["state"], "COMPLETED");
    assert_eq!(
        b_2["data"]["gap"]["pipeline"]["steps"][0]["data"],
        json!({})
    );
    assert_eq!(
        b_2["data"]["gap"]["pipeline"]["steps"][1]["data"],
        json!({})
    );
    assert!(
        b_2["extensions"]["gap"]["provenance"].is_null(),
        "BUG-2 prov: {raw_2}"
    );

    // BUG-4a: Mixed `Mutation` combining active `createOrder` + active `gap.runPipeline` fails deterministically before execution (0 calls).
    q_calls.store(0, Ordering::SeqCst);
    m_calls.store(0, Ordering::SeqCst);
    let (st_4a, b_4a, raw_4a) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": r#"mutation {
                createOrder(sku: "mixed-direct") { id ok }
                gap {
                    runPipeline(input: { steps: [{ id: "s0", gapql: "{ orders { id } }" }] }) { state }
                }
            }"#
        }),
    )
    .await;
    assert_eq!(st_4a, StatusCode::UNPROCESSABLE_ENTITY, "BUG-4a: {raw_4a}");
    assert_eq!(
        b_4a["errors"][0]["extensions"]["code"], "GAP_UNSUPPORTED_FEATURE",
        "BUG-4a: {raw_4a}"
    );
    assert_eq!(
        q_calls.load(Ordering::SeqCst),
        0,
        "BUG-4a q_calls: {raw_4a}"
    );
    assert_eq!(
        m_calls.load(Ordering::SeqCst),
        0,
        "BUG-4a m_calls: {raw_4a}"
    );

    // BUG-4b: Unauthorized caller on mixed `createOrder` + `gap.runPipeline` still gets `403 GAP_FORBIDDEN` (0 calls).
    let (st_4b, b_4b, raw_4b) = post_graphql(
        &app,
        "key-readonly",
        json!({
            "query": r#"mutation {
                createOrder(sku: "mixed-unauth") { id ok }
                gap {
                    runPipeline(input: { steps: [{ id: "s0", gapql: "{ orders { id } }" }] }) { state }
                }
            }"#
        }),
    )
    .await;
    assert_eq!(st_4b, StatusCode::FORBIDDEN, "BUG-4b: {raw_4b}");
    assert_eq!(
        b_4b["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN",
        "BUG-4b: {raw_4b}"
    );
    assert_eq!(q_calls.load(Ordering::SeqCst), 0);
    assert_eq!(m_calls.load(Ordering::SeqCst), 0);

    // BUG-4c: Mixed `Mutation` where `gap.runPipeline` is `@skip(if: true)` executes `createOrder` under `DirectMutation`.
    let (st_4c, b_4c, raw_4c) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": r#"mutation {
                createOrder(sku: "direct-only") { id ok }
                gap @skip(if: true) {
                    runPipeline(input: { steps: [{ id: "s0", gapql: "{ orders { id } }" }] }) { state }
                }
            }"#
        }),
    )
    .await;
    assert_eq!(st_4c, StatusCode::OK, "BUG-4c: {raw_4c}");
    assert!(
        b_4c["errors"].is_null(),
        "BUG-4c unexpected errors: {raw_4c}"
    );
    assert_eq!(
        m_calls.load(Ordering::SeqCst),
        1,
        "BUG-4c m_calls: {raw_4c}"
    );
    assert_eq!(
        q_calls.load(Ordering::SeqCst),
        0,
        "BUG-4c q_calls: {raw_4c}"
    );
    assert_eq!(
        b_4c["data"]["createOrder"],
        json!({ "id": "mut-1", "ok": true }),
        "BUG-4c: {raw_4c}"
    );

    // BUG-5: `gap.pipeline` step containing `secretOrders @skip(if: $s) { id }` with `$s = true` returns `200 OK` / `COMPLETED`.
    q_calls.store(0, Ordering::SeqCst);
    t2_calls.store(0, Ordering::SeqCst);
    let (st_5, b_5, raw_5) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": r#"query {
                gap {
                    pipeline(input: {
                        contextId: "ctx-http-bug5"
                        steps: [
                            {
                                id: "s0",
                                gapql: "query($s: Boolean!) { orders { id } secretOrders @skip(if: $s) { id } }",
                                variables: { s: true }
                            }
                        ]
                    }) { state steps { id status data errors { code message } } }
                }
            }"#
        }),
    )
    .await;
    assert_eq!(st_5, StatusCode::OK, "BUG-5: {raw_5}");
    assert_eq!(
        b_5["data"]["gap"]["pipeline"]["state"], "COMPLETED",
        "BUG-5: {raw_5}"
    );
    assert_eq!(
        b_5["data"]["gap"]["pipeline"]["steps"][0]["data"],
        json!({ "orders": [{ "id": "ord-1" }] }),
        "BUG-5: {raw_5}"
    );
    assert_eq!(q_calls.load(Ordering::SeqCst), 1);
    assert_eq!(t2_calls.load(Ordering::SeqCst), 0);
}
