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
        dst.join("02_permit_test.cedar"),
        r#"
@id("permit-all-r36-p2")
permit (
principal,
action in [Action::"Discover", Action::"Execute", Action::"Mutate", Action::"SubmitTask", Action::"DecideApproval"],
resource
) when {
principal.tenant == resource.tenant
};
"#,
    )
    .unwrap();
    if let Some(extra) = extra_cedar {
        fs::write(dst.join("03_extra.cedar"), extra).unwrap();
    }
    dst
}

async fn post_json(
    app: &Router,
    uri: &str,
    bearer: &str,
    body: Value,
) -> (StatusCode, Value, String) {
    let req = Request::builder()
        .method("POST")
        .uri(uri)
        .header(CONTENT_TYPE, "application/json")
        .header(AUTHORIZATION, format!("Bearer {bearer}"))
        .body(Body::from(body.to_string()))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 2 * 1024 * 1024)
        .await
        .unwrap();
    let raw = String::from_utf8_lossy(&bytes).into_owned();
    let parsed: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, parsed, raw)
}

#[derive(Clone)]
struct R36VectorFactory {
    calls: Arc<std::sync::Mutex<Vec<String>>>,
    shop_calls: Arc<AtomicUsize>,
}

impl BranchFactory for R36VectorFactory {
    fn build_branch<'a>(
        &'a self,
        _server_file: &'a ServerFile,
        _branch_index: usize,
        branch: &'a gap_core::config::BranchSpec,
        _branch_uid: BranchUid,
    ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
        let bid = branch.id.as_str().to_owned();
        let calls = Arc::clone(&self.calls);
        let shop_calls = Arc::clone(&self.shop_calls);
        Box::pin(async move {
            if bid == "shop" {
                let sdl = r#"
type Order { id: ID! sku: String! }
type Query {
orders: [Order!]! @cost(weight: 1)
}
"#;
                let desc = ConnectorDescription {
                    connector_id: bid,
                    connector_version: "1.0.0".to_owned(),
                    ngc_version: "gap/0.1".to_owned(),
                    protocol: ProtoProtocol::Grpc as i32,
                    spec_hash: "aa".repeat(32),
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
                    operations: vec![OperationDescriptor {
                        name: "orders".to_owned(),
                        kind: OpKind::Query as i32,
                        description: "orders".to_owned(),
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
                        shop_calls.fetch_add(1, Ordering::SeqCst);
                        let row = json!({ "id": "ord-1", "sku": "public_vec" });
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
                return wrap_connector(&branch.id, conn).await;
            }

            let sdl = r#"
type VecHit { id: ID! score: Float! }
type UpsertRes { ok: Boolean! }
type Query {
searchVectors(space: String!, topK: Int): [VecHit!]! @cost(weight: 1)
searchVectorsPii(space: String!, topK: Int): [VecHit!]! @pii(kind: "email") @cost(weight: 1)
searchVectorsOpPii(space: String, topK: Int): [VecHit!]! @pii(kind: "email") @cost(weight: 1)
searchVectorsQueryEl(space: String!, topK: Int): [VecHit!]! @cost(weight: 1)
searchVectorsOk(space: String!, topK: Int): [VecHit!]! @cost(weight: 1)
pingVectorsPii(space: String!): String! @pii(kind: "email") @cost(weight: 1)
pingVectorsOk(space: String!): String! @cost(weight: 1)
}
type Mutation {
upsertVectors(space: String!, id: ID!): UpsertRes! @compensate(with: "compVectors") @cost(weight: 1)
upsertVectorsPii(space: String!, id: ID!): UpsertRes! @compensate(with: "compVectors") @pii(kind: "email") @cost(weight: 1)
upsertVectorsOk(space: String!, id: ID!): UpsertRes! @compensate(with: "compVectors") @cost(weight: 1)
compVectors(id: ID!): UpsertRes! @cost(weight: 1)
}
"#;
            let mk_q = |name: &str| OperationDescriptor {
                name: name.to_owned(),
                kind: OpKind::Query as i32,
                description: format!("query {name}"),
                side_effect_hint: SideEffectHint::SeNone as i32,
                idempotent_hint: true,
                cost_weight: 1,
                ..OperationDescriptor::default()
            };
            let mk_m = |name: &str| OperationDescriptor {
                name: name.to_owned(),
                kind: OpKind::Mutation as i32,
                description: format!("mutate {name}"),
                side_effect_hint: SideEffectHint::SeReversible as i32,
                idempotent_hint: true,
                cost_weight: 1,
                ..OperationDescriptor::default()
            };
            let desc = ConnectorDescription {
                connector_id: bid,
                connector_version: "1.0.0".to_owned(),
                ngc_version: "gap/0.1".to_owned(),
                protocol: ProtoProtocol::Grpc as i32,
                spec_hash: "bb".repeat(32),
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
                    mk_q("searchVectors"),
                    mk_q("searchVectorsPii"),
                    mk_q("searchVectorsOpPii"),
                    mk_q("searchVectorsQueryEl"),
                    mk_q("searchVectorsOk"),
                    mk_q("pingVectorsPii"),
                    mk_q("pingVectorsOk"),
                    mk_m("upsertVectors"),
                    mk_m("upsertVectorsPii"),
                    mk_m("upsertVectorsOk"),
                    mk_m("compVectors"),
                ],
                ..ConnectorDescription::default()
            };
            let q_calls = Arc::clone(&calls);
            let m_calls = Arc::clone(&calls);
            let conn = MockConnector::new()
                .on_describe(move |_, _| {
                    Ok(DescribeResponse {
                        description: Some(desc.clone()),
                        ..DescribeResponse::default()
                    })
                })
                .on_query(move |req, _| {
                    q_calls.lock().unwrap().push(format!("Q:{}", req.operation));
                    let row = if req.operation.starts_with("pingVectors") {
                        json!({ "value": "pong-vec" })
                    } else {
                        json!({ "id": "hit-1", "score": 0.99 })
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
                    m_calls.lock().unwrap().push(format!("M:{}", req.operation));
                    let mut out = Map::new();
                    out.insert("ok".to_owned(), Value::Bool(true));
                    Ok(MutateResponse {
                        outcome: MutationOutcome::OutcomeApplied as i32,
                        result: Some(json_map_to_prost_struct(&out)),
                        ..MutateResponse::default()
                    })
                });
            wrap_connector(&branch.id, conn).await
        })
    }
}

fn write_r36_toml(dir: &Path, pol_dir: &Path, inbound_peer: bool) -> ServerFile {
    let openapi_path = dir.join("shop.openapi.json");
    fs::write(
        &openapi_path,
        serde_json::to_vec(&json!({
            "openapi": "3.0.3",
            "info": { "title": "R36 P2", "version": "1.0.0" },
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
[federation]
inbound_enabled = {inbound_peer}
node_id = "peer-node"
[federation.mtls]
require_client_cert = false
[[api_keys]]
id = "operator"
key_hash = "{hash_op}"
tenant = "acme"
scopes = ["read:all", "mutate:run", "tasks:submit"]
[[branches]]
id = "shop"
protocol = "openapi"
trust = "T0"
[branches.openapi]
spec = "shop.openapi.json"
base_url = "https://shop.mock.local"
[[branches]]
id = "kb"
protocol = "vector"
trust = "T0"
[branches.vector]
backend = "qdrant"
endpoint = "http://127.0.0.1:6334"
"#,
        sqlite_path.display(),
        pol_dir.display(),
    );
    let toml_path = dir.join("gap.toml");
    fs::write(&toml_path, toml).unwrap();
    ServerFile::load(&toml_path).unwrap()
}

// spec: SEC-021, VEC-008, FLOW-008
#[tokio::test]
async fn r36_p2_bug1_embedding_space_group_and_classification_enforced_in_pipeline_and_siblings() {
    let dir1 = TempDir::new().unwrap();
    let pol_dir1 = setup_policies(dir1.path(), None);
    let sf1 = write_r36_toml(dir1.path(), &pol_dir1, false);
    let calls1 = Arc::new(std::sync::Mutex::new(Vec::new()));
    let shop_calls1 = Arc::new(AtomicUsize::new(0));
    let asm1 = assemble_with_persisted_store(
        &sf1,
        &R36VectorFactory {
            calls: Arc::clone(&calls1),
            shop_calls: Arc::clone(&shop_calls1),
        },
        Arc::new(gap_ql::InMemoryPersistedStore::new()),
    )
    .await
    .unwrap();

    let snap = asm1.app_state.snapshot.pin();
    let kb_bd = snap
        .branches
        .values()
        .find(|b| b.id.as_str() == "kb")
        .expect("kb branch");
    let search_group = kb_bd
        .operations
        .iter()
        .find(|o| o.id.name() == "searchVectors")
        .expect("searchVectors op")
        .group
        .to_string();
    let upsert_group = kb_bd
        .operations
        .iter()
        .find(|o| o.id.name() == "upsertVectors")
        .expect("upsertVectors op")
        .group
        .to_string();
    assert!(!search_group.is_empty());
    assert!(!upsert_group.is_empty());

    let dir = TempDir::new().unwrap();
    let extra = format!(
        r#"
@id("forbid-space-by-group-r36")
forbid (
principal,
action in [Action::"Execute", Action::"Mutate"],
resource is EmbeddingSpace
) when {{
resource.group == "{search_group}" || resource.group == "{upsert_group}"
}};
@id("forbid-space-by-pii-classification-r36")
forbid (
principal,
action in [Action::"Execute", Action::"Mutate"],
resource is EmbeddingSpace
) when {{
resource.classification == "pii"
}};
"#
    );
    let pol_dir = setup_policies(dir.path(), Some(&extra));
    let sf = write_r36_toml(dir.path(), &pol_dir, false);
    let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
    let shop_calls = Arc::new(AtomicUsize::new(0));
    let asm = assemble_with_persisted_store(
        &sf,
        &R36VectorFactory {
            calls: Arc::clone(&calls),
            shop_calls: Arc::clone(&shop_calls),
        },
        Arc::new(gap_ql::InMemoryPersistedStore::new()),
    )
    .await
    .unwrap();
    let app = gap_transport::router(Arc::clone(&asm.app_state));

    // 1. `GapQuery.pipeline` and `GapMutation.runPipeline` denied by `EmbeddingSpace.group`.
    let (st_q_grp, b_q_grp, raw_q_grp) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({
            "query": r#"query { gap { pipeline(input: { steps: [{ id: "s0", gapql: "{ searchVectors(space: \"public_vec\", topK: 1) { id } }" }] }) { state } } }"#
        }),
    )
    .await;
    assert!(
        st_q_grp == StatusCode::OK || st_q_grp == StatusCode::FORBIDDEN,
        "raw={raw_q_grp}"
    );
    if st_q_grp == StatusCode::OK {
        assert_eq!(
            b_q_grp["data"]["gap"]["pipeline"]["state"], "FAILED",
            "raw={raw_q_grp}"
        );
    }
    assert_eq!(
        b_q_grp["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN",
        "raw={raw_q_grp}"
    );
    assert!(calls.lock().unwrap().is_empty(), "0 upstream calls");

    let (st_m_grp, b_m_grp, raw_m_grp) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({
            "query": r#"mutation { gap { runPipeline(input: { steps: [{ id: "s0", gapql: "mutation { upsertVectors(space: \"public_vec\", id: \"1\") { ok } }" }] }) { state } } }"#
        }),
    )
    .await;
    assert!(
        st_m_grp == StatusCode::OK || st_m_grp == StatusCode::FORBIDDEN,
        "raw={raw_m_grp}"
    );
    if st_m_grp == StatusCode::OK {
        assert_eq!(
            b_m_grp["data"]["gap"]["runPipeline"]["state"], "FAILED",
            "raw={raw_m_grp}"
        );
    }
    assert_eq!(
        b_m_grp["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN",
        "raw={raw_m_grp}"
    );
    assert!(calls.lock().unwrap().is_empty(), "0 upstream calls");

    // 2. `GapQuery.pipeline` and `GapMutation.runPipeline` denied by `EmbeddingSpace.classification == "pii"`.
    let (st_q_pii, b_q_pii, raw_q_pii) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({
            "query": r#"query { gap { pipeline(input: { steps: [{ id: "s0", gapql: "{ searchVectorsPii(space: \"public_vec\", topK: 1) { id } }" }] }) { state } } }"#
        }),
    )
    .await;
    assert!(
        st_q_pii == StatusCode::OK || st_q_pii == StatusCode::FORBIDDEN,
        "raw={raw_q_pii}"
    );
    if st_q_pii == StatusCode::OK {
        assert_eq!(
            b_q_pii["data"]["gap"]["pipeline"]["state"], "FAILED",
            "raw={raw_q_pii}"
        );
    }
    assert_eq!(
        b_q_pii["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN",
        "raw={raw_q_pii}"
    );
    assert!(calls.lock().unwrap().is_empty(), "0 upstream calls");

    let (st_m_pii, b_m_pii, raw_m_pii) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({
            "query": r#"mutation { gap { runPipeline(input: { steps: [{ id: "s0", gapql: "mutation { upsertVectorsPii(space: \"public_vec\", id: \"1\") { ok } }" }] }) { state } } }"#
        }),
    )
    .await;
    assert!(
        st_m_pii == StatusCode::OK || st_m_pii == StatusCode::FORBIDDEN,
        "raw={raw_m_pii}"
    );
    if st_m_pii == StatusCode::OK {
        assert_eq!(
            b_m_pii["data"]["gap"]["runPipeline"]["state"], "FAILED",
            "raw={raw_m_pii}"
        );
    }
    assert_eq!(
        b_m_pii["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN",
        "raw={raw_m_pii}"
    );
    assert!(calls.lock().unwrap().is_empty(), "0 upstream calls");

    // 3. Direct mutation (`execute_direct_mutation_with_root_merge` sibling) denied by `EmbeddingSpace.classification == "pii"`.
    let (st_dm_pii, b_dm_pii, raw_dm_pii) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({
            "query": r#"mutation { upsertVectorsPii(space: "public_vec", id: "1") { ok } }"#
        }),
    )
    .await;
    assert_eq!(st_dm_pii, StatusCode::FORBIDDEN, "raw={raw_dm_pii}");
    assert_eq!(
        b_dm_pii["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN",
        "raw={raw_dm_pii}"
    );
    assert!(calls.lock().unwrap().is_empty(), "0 upstream calls");

    // 4. `submitTask` `Operation` step (`authorize_submit_task_parsed_steps` sibling) denied by `EmbeddingSpace.classification == "pii"`.
    let (st_task_op, b_task_op, raw_task_op) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({
            "query": r#"mutation { gap { submitTask(input: { strategy: SINGLE, steps: [{ id: "s0", operation: "kb.pingVectorsPii", variables: { space: "public_vec" } }] }) { id state } } }"#
        }),
    )
    .await;
    assert_eq!(st_task_op, StatusCode::FORBIDDEN, "raw={raw_task_op}");
    assert_eq!(
        b_task_op["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN",
        "raw={raw_task_op}"
    );
    assert!(calls.lock().unwrap().is_empty(), "0 upstream calls");

    // 5. `submitTask` AST-fallback `Gapql` step (`authorize_ast_fallback_cedar` sibling) denied by `EmbeddingSpace.classification == "pii"`.
    //    Bound variable `$topK: Int!` bound from `s0`'s `String` field triggers AST fallback TypeMismatch path.
    let (st_ast_fb, b_ast_fb, raw_ast_fb) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({
            "query": r#"mutation { gap { submitTask(input: { strategy: SEQUENTIAL, steps: [
                { id: "s0", gapql: "{ orders { id } }" },
                { id: "s1", dependsOn: ["s0"], gapql: "query ($topK: Int!) { searchVectorsPii(space: \"public_vec\", topK: $topK) { id } }", bindings: [{ fromStep: "s0", path: "/orders/0/id", toVar: "topK", mode: VALUE, onMissing: FAIL }] }
            ] }) { id state } } }"#
        }),
    )
    .await;
    assert_eq!(st_ast_fb, StatusCode::FORBIDDEN, "raw={raw_ast_fb}");
    assert_eq!(
        b_ast_fb["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN",
        "raw={raw_ast_fb}"
    );
    assert!(calls.lock().unwrap().is_empty(), "0 kb calls");
    assert_eq!(shop_calls.load(Ordering::SeqCst), 0, "0 s0 calls");

    // 6. Positive controls: non-forbidden `searchVectorsOk`, `upsertVectorsOk`, and `pingVectorsOk` succeed.
    let (st_ok_q, b_ok_q, raw_ok_q) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({
            "query": r#"query { gap { pipeline(input: { steps: [{ id: "s0", gapql: "{ searchVectorsOk(space: \"public_vec\", topK: 1) { id } }" }] }) { state } } }"#
        }),
    )
    .await;
    assert_eq!(st_ok_q, StatusCode::OK, "raw={raw_ok_q}");
    assert_eq!(
        b_ok_q["data"]["gap"]["pipeline"]["state"], "COMPLETED",
        "raw={raw_ok_q}"
    );

    let (st_ok_m, b_ok_m, raw_ok_m) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({
            "query": r#"mutation { gap { runPipeline(input: { steps: [{ id: "s0", gapql: "mutation { upsertVectorsOk(space: \"public_vec\", id: \"1\") { ok } }" }] }) { state } } }"#
        }),
    )
    .await;
    assert_eq!(st_ok_m, StatusCode::OK, "raw={raw_ok_m}");
    assert_eq!(
        b_ok_m["data"]["gap"]["runPipeline"]["state"], "COMPLETED",
        "raw={raw_ok_m}"
    );

    let (st_ok_task, b_ok_task, raw_ok_task) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({
            "query": r#"mutation { gap { submitTask(input: { strategy: SINGLE, steps: [{ id: "s0", operation: "kb.pingVectorsOk", variables: { space: "public_vec" } }] }) { id state } } }"#
        }),
    )
    .await;
    assert_eq!(st_ok_task, StatusCode::OK, "raw={raw_ok_task}");
    assert_eq!(
        b_ok_task["data"]["gap"]["submitTask"]["state"], "COMPLETED",
        "raw={raw_ok_task}"
    );
    assert_eq!(
        calls.lock().unwrap().clone(),
        vec![
            "Q:searchVectorsOk".to_owned(),
            "M:kb.upsertVectorsOk".to_owned(),
            "Q:pingVectorsOk".to_owned(),
        ]
    );
}

// spec: FED-005, SEC-021, VEC-008
#[tokio::test]
async fn r36_p2_bug2_inbound_peer_authorizer_enforces_classification_and_element_policies() {
    let dir = TempDir::new().unwrap();
    let extra = r#"
@id("forbid-peer-space-pii-r36")
forbid (
principal,
action in [Action::"Execute", Action::"Mutate"],
resource is EmbeddingSpace
) when {
resource.classification == "pii"
};
@id("forbid-peer-op-pii-r36")
forbid (
principal,
action == Action::"Execute",
resource is Operation
) when {
resource.id == "kb.searchVectorsOpPii" && resource.classification == "pii"
};
@id("forbid-peer-elem-op-r36")
forbid (
principal,
action == Action::"Execute",
resource is Element
) when {
resource.id == "kb.searchVectors"
};
@id("forbid-peer-elem-query-field-r36")
forbid (
principal,
action == Action::"Execute",
resource is Element
) when {
resource.id == "Query.searchVectorsQueryEl"
};
"#;
    let pol_dir = setup_policies(dir.path(), Some(extra));
    let sf = write_r36_toml(dir.path(), &pol_dir, true);
    let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
    let shop_calls = Arc::new(AtomicUsize::new(0));
    let asm = assemble_with_persisted_store(
        &sf,
        &R36VectorFactory {
            calls: Arc::clone(&calls),
            shop_calls,
        },
        Arc::new(gap_ql::InMemoryPersistedStore::new()),
    )
    .await
    .unwrap();
    let app = gap_transport::router(Arc::clone(&asm.app_state));

    // 1. `EmbeddingSpace.classification == "pii"` denies `/gap/ngc/v1/Query`.
    let (st_space_q, b_space_q, raw_space_q) = post_json(
        &app,
        "/gap/ngc/v1/Query",
        "key-operator",
        json!({
            "ctx": { "requestId": "r36-space-q", "tenantId": "acme", "remainingCostUnits": 100 },
            "operation": "kb.searchVectorsPii",
            "arguments": { "space": "public_vec", "topK": 1 }
        }),
    )
    .await;
    assert_eq!(st_space_q, StatusCode::FORBIDDEN, "raw={raw_space_q}");
    assert!(
        raw_space_q.contains("PERMISSION_DENIED") || b_space_q["code"] == "PERMISSION_DENIED",
        "raw={raw_space_q}"
    );
    assert!(calls.lock().unwrap().is_empty(), "0 upstream calls");

    // 2. `EmbeddingSpace.classification == "pii"` denies `/gap/ngc/v1/Mutate`.
    let (st_space_m, _, raw_space_m) = post_json(
        &app,
        "/gap/ngc/v1/Mutate",
        "key-operator",
        json!({
            "ctx": { "requestId": "r36-space-m", "tenantId": "acme", "remainingCostUnits": 100 },
            "operation": "kb.upsertVectorsPii",
            "arguments": { "space": "public_vec", "id": "1" },
            "dryRun": true
        }),
    )
    .await;
    assert_eq!(st_space_m, StatusCode::FORBIDDEN, "raw={raw_space_m}");
    assert!(calls.lock().unwrap().is_empty(), "0 upstream calls");

    // 3. `Operation.classification == "pii"` denies `/gap/ngc/v1/Query` even without `space`.
    let (st_op_pii, _, raw_op_pii) = post_json(
        &app,
        "/gap/ngc/v1/Query",
        "key-operator",
        json!({
            "ctx": { "requestId": "r36-op-pii", "tenantId": "acme", "remainingCostUnits": 100 },
            "operation": "kb.searchVectorsOpPii",
            "arguments": { "topK": 1 }
        }),
    )
    .await;
    assert_eq!(st_op_pii, StatusCode::FORBIDDEN, "raw={raw_op_pii}");
    assert!(calls.lock().unwrap().is_empty(), "0 upstream calls");

    // 4. `Element::"kb.searchVectors"` forbid denies `/gap/ngc/v1/Query`.
    let (st_el_op, _, raw_el_op) = post_json(
        &app,
        "/gap/ngc/v1/Query",
        "key-operator",
        json!({
            "ctx": { "requestId": "r36-el-op", "tenantId": "acme", "remainingCostUnits": 100 },
            "operation": "kb.searchVectors",
            "arguments": { "space": "public_vec", "topK": 1 }
        }),
    )
    .await;
    assert_eq!(st_el_op, StatusCode::FORBIDDEN, "raw={raw_el_op}");
    assert!(calls.lock().unwrap().is_empty(), "0 upstream calls");

    // 5. `Element::"Query.searchVectorsQueryEl"` forbid denies `/gap/ngc/v1/Query`.
    let (st_el_q, _, raw_el_q) = post_json(
        &app,
        "/gap/ngc/v1/Query",
        "key-operator",
        json!({
            "ctx": { "requestId": "r36-el-q", "tenantId": "acme", "remainingCostUnits": 100 },
            "operation": "kb.searchVectorsQueryEl",
            "arguments": { "space": "public_vec", "topK": 1 }
        }),
    )
    .await;
    assert_eq!(st_el_q, StatusCode::FORBIDDEN, "raw={raw_el_q}");
    assert!(calls.lock().unwrap().is_empty(), "0 upstream calls");

    // 6. Positive control: permitted `kb.searchVectorsOk` succeeds (`200 OK`).
    let (st_ok, _, raw_ok) = post_json(
        &app,
        "/gap/ngc/v1/Query",
        "key-operator",
        json!({
            "ctx": { "requestId": "r36-ok", "tenantId": "acme", "remainingCostUnits": 100 },
            "operation": "kb.searchVectorsOk",
            "arguments": { "space": "public_vec", "topK": 1 }
        }),
    )
    .await;
    assert_eq!(st_ok, StatusCode::OK, "raw={raw_ok}");
    assert_eq!(
        calls.lock().unwrap().clone(),
        vec!["Q:searchVectorsOk".to_owned()]
    );
}

// spec: FLOW-009, GQL-051
#[tokio::test]
async fn flow_009_gql_051_decide_approval_preserves_partial_and_errors_on_resume() {
    #[derive(Clone)]
    struct PartialResumeFactory {
        calls: Arc<std::sync::Mutex<Vec<String>>>,
    }
    impl BranchFactory for PartialResumeFactory {
        fn build_branch<'a>(
            &'a self,
            _server_file: &'a ServerFile,
            _branch_index: usize,
            branch: &'a gap_core::config::BranchSpec,
            _branch_uid: BranchUid,
        ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
            let bid = branch.id.as_str().to_owned();
            let calls = Arc::clone(&self.calls);
            Box::pin(async move {
                let sdl = r#"
type MutOut { ok: Boolean! }
type Query { ping: String! }
type Mutation {
irrevStep(id: ID!): MutOut! @sideEffect(level: IRREVERSIBLE)
failMut(id: ID!): MutOut! @sideEffect(level: REVERSIBLE) @compensate(with: "compMut")
compMut(id: ID!): MutOut! @sideEffect(level: REVERSIBLE)
}
"#;
                let desc = ConnectorDescription {
                    connector_id: bid,
                    connector_version: "1.0.0".to_owned(),
                    ngc_version: gap_proto::NGC_WIRE_VERSION.to_owned(),
                    protocol: ProtoProtocol::Custom as i32,
                    spec_hash: String::new(),
                    capabilities: Some(Capabilities::default()),
                    limits: Some(Limits {
                        max_batch_size: 16,
                        max_in_flight: 16,
                        max_page_size: 100,
                        default_timeout_ms: 10_000,
                        max_response_bytes: 1_048_576,
                    }),
                    schema_sdl: sdl.to_owned(),
                    operations: vec![
                        OperationDescriptor {
                            name: "ping".to_owned(),
                            kind: OpKind::Query as i32,
                            description: "ping".to_owned(),
                            side_effect_hint: SideEffectHint::SeNone as i32,
                            ..OperationDescriptor::default()
                        },
                        OperationDescriptor {
                            name: "irrevStep".to_owned(),
                            kind: OpKind::Mutation as i32,
                            description: "irreversible step".to_owned(),
                            side_effect_hint: SideEffectHint::SeIrreversible as i32,
                            idempotent_hint: false,
                            supports_dry_run: true,
                            ..OperationDescriptor::default()
                        },
                        OperationDescriptor {
                            name: "failMut".to_owned(),
                            kind: OpKind::Mutation as i32,
                            description: "failing step".to_owned(),
                            side_effect_hint: SideEffectHint::SeReversible as i32,
                            idempotent_hint: true,
                            supports_dry_run: true,
                            compensation_operation: "compMut".to_owned(),
                            ..OperationDescriptor::default()
                        },
                        OperationDescriptor {
                            name: "compMut".to_owned(),
                            kind: OpKind::Mutation as i32,
                            description: "compensating step".to_owned(),
                            side_effect_hint: SideEffectHint::SeReversible as i32,
                            idempotent_hint: true,
                            supports_dry_run: true,
                            ..OperationDescriptor::default()
                        },
                    ],
                    meta: None,
                    auth: None,
                };
                let conn = MockConnector::new()
                    .on_describe(move |_, _| {
                        Ok(DescribeResponse {
                            not_modified: false,
                            description: Some(desc.clone()),
                        })
                    })
                    .on_mutate(move |req, _| {
                        calls.lock().unwrap().push(req.operation.clone());
                        if req.operation.ends_with("failMut") {
                            return Err(gap_core::error::NgcErrorInfo::new(
                                gap_core::error::NgcErrorCode::UpstreamError,
                                "simulated mutation failure",
                            ));
                        }
                        let mut out = Map::new();
                        out.insert("ok".to_owned(), Value::Bool(true));
                        Ok(MutateResponse {
                            outcome: MutationOutcome::OutcomeApplied as i32,
                            result: Some(json_map_to_prost_struct(&out)),
                            ..MutateResponse::default()
                        })
                    });
                wrap_connector(&branch.id, conn).await
            })
        }
    }

    let dir = TempDir::new().unwrap();
    let pol_dir = setup_policies(dir.path(), None);
    let openapi_path = dir.path().join("shop.openapi.json");
    fs::write(
        &openapi_path,
        serde_json::to_vec(&json!({
            "openapi": "3.0.3",
            "info": { "title": "R37 Partial", "version": "1.0.0" },
            "paths": {}
        }))
        .unwrap(),
    )
    .unwrap();
    let sqlite_path = dir.path().join("state/gap.db");
    let hash_op = hex_encode(&blake3_hash(b"key-operator"));
    let hash_adm = hex_encode(&blake3_hash(b"key-admin"));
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
[[api_keys]]
id = "admin"
key_hash = "{hash_adm}"
tenant = "acme"
scopes = ["read:all", "mutate:run", "tasks:decide", "admin:approval"]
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
    let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
    let asm = assemble_with_persisted_store(
        &sf,
        &PartialResumeFactory {
            calls: Arc::clone(&calls),
        },
        Arc::new(gap_ql::InMemoryPersistedStore::new()),
    )
    .await
    .unwrap();
    let app = gap_transport::router(Arc::clone(&asm.app_state));

    // 1. Wave 0 runs parallel s1 (irrevStep -> INPUT_REQUIRED) and s2 (failMut -> FAILED).
    let (st_run, b_run, raw_run) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({
            "query": r#"mutation { gap { runPipeline(input: { saga: false, failFast: false, steps: [
                { id: "s1", gapql: "mutation { irrevStep(id: \"1\") { ok } }" },
                { id: "s2", gapql: "mutation { failMut(id: \"2\") { ok } }" }
            ] }) { taskId state partial pendingApproval { id } steps { id status errors { code message } } } } }"#
        }),
    )
    .await;
    assert_eq!(st_run, StatusCode::OK, "raw={raw_run}");
    assert_eq!(
        b_run["data"]["gap"]["runPipeline"]["state"], "INPUT_REQUIRED",
        "raw={raw_run}"
    );
    assert_eq!(
        b_run["data"]["gap"]["runPipeline"]["partial"], true,
        "raw={raw_run}"
    );
    assert_eq!(b_run["extensions"]["gap"]["partial"], true, "raw={raw_run}");
    let tid = b_run["data"]["gap"]["runPipeline"]["taskId"]
        .as_str()
        .expect("taskId")
        .to_owned();
    let aid = b_run["data"]["gap"]["runPipeline"]["pendingApproval"]["id"]
        .as_str()
        .expect("approvalId")
        .to_owned();

    // 2. Resume via decideApproval(APPROVE) with an Idempotency-Key.
    let dec_query = format!(
        r#"mutation {{ gap {{ decideApproval(taskId: "{tid}", approvalId: "{aid}", decision: APPROVE) {{ id state steps {{ id state error {{ code message }} }} error {{ code message }} }} }} }}"#
    );
    let send_decide = |idem_key: &str| {
        let app = app.clone();
        let q = dec_query.clone();
        let idem = idem_key.to_owned();
        async move {
            let req = Request::builder()
                .method("POST")
                .uri("/graphql")
                .header(CONTENT_TYPE, "application/json")
                .header(AUTHORIZATION, "Bearer key-admin")
                .header("idempotency-key", idem)
                .body(Body::from(json!({ "query": q }).to_string()))
                .unwrap();
            let resp = app.oneshot(req).await.unwrap();
            let st = resp.status();
            let bytes = axum::body::to_bytes(resp.into_body(), 2 * 1024 * 1024)
                .await
                .unwrap();
            let raw = String::from_utf8_lossy(&bytes).into_owned();
            let val: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
            (st, val, raw)
        }
    };

    let (st_dec, b_dec, raw_dec) = send_decide("idem-r37-partial-resume").await;
    assert_eq!(st_dec, StatusCode::OK, "raw={raw_dec}");
    assert_eq!(
        b_dec["data"]["gap"]["decideApproval"]["state"], "COMPLETED",
        "raw={raw_dec}"
    );
    assert_eq!(
        b_dec["data"]["gap"]["decideApproval"]["steps"][0]["state"], "COMPLETED",
        "raw={raw_dec}"
    );
    assert_eq!(
        b_dec["data"]["gap"]["decideApproval"]["steps"][1]["state"], "FAILED",
        "raw={raw_dec}"
    );
    assert_eq!(
        b_dec["extensions"]["gap"]["partial"], true,
        "decideApproval must preserve extensions.gap.partial=true when settled sibling failed: {raw_dec}"
    );
    let errs = b_dec["errors"]
        .as_array()
        .expect("decideApproval must preserve top-level errors[] for failed sibling");
    assert!(
        errs.iter().any(|e| {
            e["path"] == json!(["s2"])
                && e["message"]
                    .as_str()
                    .unwrap_or("")
                    .contains("simulated mutation failure")
        }),
        "expected s2 failure in top-level errors[]: {raw_dec}"
    );

    // 3. Idempotent replay MUST also preserve `extensions.gap.partial == true` and `errors[]`.
    let (st_rep, b_rep, raw_rep) = send_decide("idem-r37-partial-resume").await;
    assert_eq!(st_rep, StatusCode::OK, "raw={raw_rep}");
    assert_eq!(
        b_rep["extensions"]["gap"]["partial"], true,
        "idempotent replay must preserve extensions.gap.partial=true: {raw_rep}"
    );
    let rep_errs = b_rep["errors"]
        .as_array()
        .expect("idempotent replay must preserve top-level errors[]");
    assert!(
        rep_errs.iter().any(|e| {
            e["path"] == json!(["s2"])
                && e["message"]
                    .as_str()
                    .unwrap_or("")
                    .contains("simulated mutation failure")
        }),
        "expected s2 failure in replayed top-level errors[]: {raw_rep}"
    );
}

// spec: FLOW-007, SEC-021
#[tokio::test]
async fn flow_007_sec_021_submit_task_delegate_enforces_classification_element_and_space_cedar() {
    let dir = TempDir::new().unwrap();
    let extra = r#"
@id("forbid-delegate-branch-r37")
forbid (
principal,
action in [Action::"Execute", Action::"Mutate"],
resource
) when {
resource.branch == "shop"
};
@id("forbid-delegate-elem-r37")
forbid (
principal,
action == Action::"Execute",
resource is Element
) when {
resource.id == "kb.run"
};
@id("forbid-delegate-space-r37")
forbid (
principal,
action == Action::"Execute",
resource is EmbeddingSpace
) when {
resource.id == "restricted_space"
};
"#;
    let pol_dir = setup_policies(dir.path(), Some(extra));
    let sf = write_r36_toml(dir.path(), &pol_dir, false);
    let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
    let shop_calls = Arc::new(AtomicUsize::new(0));
    let asm = assemble_with_persisted_store(
        &sf,
        &R36VectorFactory {
            calls: Arc::clone(&calls),
            shop_calls,
        },
        Arc::new(gap_ql::InMemoryPersistedStore::new()),
    )
    .await
    .unwrap();
    let app = gap_transport::router(Arc::clone(&asm.app_state));

    // 1. Forbidden branch via Delegate must fail closed pre-execution (403).
    let (st_pii, b_pii, raw_pii) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({
            "query": r#"mutation { gap { submitTask(input: { strategy: DAG, steps: [{ id: "d1", delegate: { branch: "shop", message: { topK: 1 } } }] }) { id state } } }"#
        }),
    )
    .await;
    assert_eq!(st_pii, StatusCode::FORBIDDEN, "raw={raw_pii}");
    assert_eq!(b_pii["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN");

    // 2. Forbidden EmbeddingSpace (`restricted_space`) via Delegate must fail closed (403).
    let (st_sp, b_sp, raw_sp) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({
            "query": r#"mutation { gap { submitTask(input: { strategy: DAG, steps: [{ id: "d3", delegate: { branch: "kb", message: { space: "restricted_space" } } }] }) { id state } } }"#
        }),
    )
    .await;
    assert_eq!(st_sp, StatusCode::FORBIDDEN, "raw={raw_sp}");
    assert_eq!(b_sp["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN");

    // 3. Forbidden Element (`kb.run`) via Delegate must fail closed (403).
    let (st_el, b_el, raw_el) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({
            "query": r#"mutation { gap { submitTask(input: { strategy: DAG, steps: [{ id: "d2", delegate: { branch: "kb", message: { space: "public_vec" } } }] }) { id state } } }"#
        }),
    )
    .await;
    assert_eq!(st_el, StatusCode::FORBIDDEN, "raw={raw_el}");
    assert_eq!(b_el["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN");

    // 4. Unknown branch without explicit forbid reaches TaskEngine and fails closed with GAP_BRANCH_UNAVAILABLE (CMP-024).
    let (st_ok, b_ok, raw_ok) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({
            "query": r#"mutation { gap { submitTask(input: { strategy: SINGLE, steps: [{ id: "d4", delegate: { branch: "remote_agent", message: { task: "ping" } } }] }) { id state error { code message } } } }"#
        }),
    )
    .await;
    assert_eq!(st_ok, StatusCode::OK, "raw={raw_ok}");
    assert_eq!(
        b_ok["data"]["gap"]["submitTask"]["state"], "FAILED",
        "raw={raw_ok}"
    );
    assert_eq!(
        b_ok["data"]["gap"]["submitTask"]["error"]["code"], "GAP_BRANCH_UNAVAILABLE",
        "raw={raw_ok}"
    );
}
