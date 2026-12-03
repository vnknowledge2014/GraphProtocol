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
use gap_sec::audit::{
    ReceiptDecision, ReceiptVerifyOptions, canonical_receipt_result_hash,
    verify_execution_receipt_json,
};
use gap_sec::authn::json::JsonValue;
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
    if let Some(extra) = extra_cedar {
        fs::write(dst.join("03_extra.cedar"), extra).unwrap();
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

fn serde_to_sec_json(v: &Value) -> JsonValue {
    JsonValue::parse(&serde_json::to_string(v).unwrap()).unwrap()
}

// spec: FLOW-002, FLOW-007, VEC-008, SEC-021
#[tokio::test]
async fn r26_p2_bug1_submit_task_dynamic_space_binding_rejected_upfront_zero_calls() {
    #[derive(Clone)]
    struct R26Bug1Factory {
        create_calls: Arc<AtomicUsize>,
        search_calls: Arc<AtomicUsize>,
    }

    impl BranchFactory for R26Bug1Factory {
        fn build_branch<'a>(
            &'a self,
            _server_file: &'a ServerFile,
            _branch_index: usize,
            branch: &'a gap_core::config::BranchSpec,
            _branch_uid: BranchUid,
        ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
            let bid = branch.id.as_str().to_owned();
            let create_calls = Arc::clone(&self.create_calls);
            let search_calls = Arc::clone(&self.search_calls);
            Box::pin(async move {
                if bid == "shop" {
                    let sdl = r#"
type OrderResult { id: ID! sku: String! }
type Query { ping: String! @cost(weight: 1) }
type Mutation {
createOrder(sku: String!): OrderResult! @sideEffect(level: REVERSIBLE) @compensate(with: "cancelOrder")
cancelOrder(compensationToken: String): Boolean! @sideEffect(level: NONE)
}
"#;
                    let desc = ConnectorDescription {
                        connector_id: bid.clone(),
                        connector_version: "1.0.0".to_owned(),
                        ngc_version: "gap/0.1".to_owned(),
                        protocol: ProtoProtocol::Grpc as i32,
                        spec_hash: "d1".repeat(32),
                        capabilities: Some(Capabilities {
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
                            OperationDescriptor {
                                name: "ping".to_owned(),
                                kind: OpKind::Query as i32,
                                description: "ping".to_owned(),
                                side_effect_hint: SideEffectHint::SeNone as i32,
                                cost_weight: 1,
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
                        .on_mutate(move |req, _| {
                            create_calls.fetch_add(1, Ordering::SeqCst);
                            let sku = req
                                .arguments
                                .as_ref()
                                .and_then(|s| s.fields.get("sku"))
                                .and_then(|v| match &v.kind {
                                    Some(prost_types::value::Kind::StringValue(s)) => {
                                        Some(s.clone())
                                    }
                                    _ => None,
                                })
                                .unwrap_or_default();
                            Ok(MutateResponse {
                                outcome: MutationOutcome::OutcomeApplied as i32,
                                result: Some(json_map_to_prost_struct(
                                    json!({ "id": "ord-1", "sku": sku }).as_object().unwrap(),
                                )),
                                was_replayed: false,
                                compensation_token: "tok-1".to_owned(),
                                dry_run_report: None,
                                error: None,
                            })
                        });
                    wrap_connector(&branch.id, conn).await
                } else {
                    let sdl = r#"
input VectorSearchInput { space: String! topK: Int }
type VectorHit { id: ID! score: Float! }
type Query {
searchVectors(input: VectorSearchInput!): [VectorHit!]! @cost(weight: 1)
}
"#;
                    let desc = ConnectorDescription {
                        connector_id: bid.clone(),
                        connector_version: "1.0.0".to_owned(),
                        ngc_version: "gap/0.1".to_owned(),
                        protocol: ProtoProtocol::Grpc as i32,
                        spec_hash: "d2".repeat(32),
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
                            name: "searchVectors".to_owned(),
                            kind: OpKind::Query as i32,
                            description: "searchVectors".to_owned(),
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
                        });
                    wrap_connector(&branch.id, conn).await
                }
            })
        }
    }

    let dir = TempDir::new().unwrap();
    let openapi_path = dir.path().join("shop.openapi.json");
    fs::write(
        &openapi_path,
        serde_json::to_vec(&json!({
            "openapi": "3.0.3",
            "info": { "title": "R26 P2 Bug1", "version": "1.0.0" },
            "paths": {}
        }))
        .unwrap(),
    )
    .unwrap();
    let pol_dir = setup_policies(
        dir.path(),
        Some(
            r#"
@id("permit-all-r26-bug1")
permit (
principal,
action in [Action::"Discover", Action::"Execute", Action::"Mutate", Action::"SubmitTask"],
resource
) when {
principal.tenant == resource.tenant
};
@id("forbid-secret-space-r26-bug1")
forbid (
principal,
action == Action::"Execute",
resource == EmbeddingSpace::"secret-space"
);
"#,
        ),
    );
    let sqlite_path = dir.path().join("state/gap.db");
    let hash_op = hex_encode(&blake3_hash(b"key-operator"));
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
[[branches]]
id = "shop"
protocol = "openapi"
trust = "T0"
[branches.openapi]
spec = "shop.openapi.json"
base_url = "https://shop.mock.local"
[[branches]]
id = "kb"
protocol = "openapi"
trust = "T0"
[branches.openapi]
spec = "shop.openapi.json"
base_url = "https://kb.mock.local"
"#,
        sqlite_path.display(),
        pol_dir.display(),
    );
    let toml_path = dir.path().join("gap.toml");
    fs::write(&toml_path, toml).unwrap();
    let sf = ServerFile::load(&toml_path).unwrap();

    let persisted_vec_doc =
        "query ($space: String!) { searchVectors(input: { space: $space, topK: 1 }) { id } }";
    let mut store = gap_ql::InMemoryPersistedStore::new();
    let vec_pid = store.register(persisted_vec_doc).as_str().to_owned();

    let create_calls = Arc::new(AtomicUsize::new(0));
    let search_calls = Arc::new(AtomicUsize::new(0));
    let asm = assemble_with_persisted_store(
        &sf,
        &R26Bug1Factory {
            create_calls: Arc::clone(&create_calls),
            search_calls: Arc::clone(&search_calls),
        },
        Arc::new(store),
    )
    .await
    .unwrap();
    let app = gap_transport::router(Arc::clone(&asm.app_state));

    // 1A. `submitTask` with `Gapql` step binding `/createOrder/sku -> $space` into `searchVectors.input.space` -> 422 GAP_VALIDATION_ERROR, 0 s0/s1 calls.
    let (st_gapql, body_gapql, raw_gapql) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": r#"mutation {
                gap {
                    submitTask(input: {
                        strategy: DAG
                        steps: [
                            { id: "s0", gapql: "mutation { createOrder(sku: \"secret-space\") { id sku } }" },
                            {
                                id: "s1",
                                dependsOn: ["s0"],
                                bindings: [{ fromStep: "s0", path: "/createOrder/sku", toVar: "space", mode: VALUE }],
                                gapql: "query ($space: String!) { searchVectors(input: { space: $space, topK: 1 }) { id } }"
                            }
                        ]
                    }) { id state }
                }
            }"#
        }),
    )
    .await;
    assert_eq!(
        st_gapql,
        StatusCode::UNPROCESSABLE_ENTITY,
        "raw={raw_gapql}"
    );
    assert_eq!(
        body_gapql["errors"][0]["extensions"]["code"],
        "GAP_VALIDATION_ERROR"
    );
    assert_eq!(create_calls.load(Ordering::SeqCst), 0);
    assert_eq!(search_calls.load(Ordering::SeqCst), 0);

    // 1B. `submitTask` with `PersistedOperationId` step binding `/createOrder/sku -> $space` -> 422 GAP_VALIDATION_ERROR, 0 calls.
    let persisted_query = format!(
        r#"mutation {{
            gap {{
                submitTask(input: {{
                    strategy: DAG
                    steps: [
                        {{ id: "s0", gapql: "mutation {{ createOrder(sku: \"secret-space\") {{ id sku }} }}" }},
                        {{
                            id: "s1",
                            dependsOn: ["s0"],
                            bindings: [{{ fromStep: "s0", path: "/createOrder/sku", toVar: "space", mode: VALUE }}],
                            persistedOperationId: "{vec_pid}"
                        }}
                    ]
                }}) {{ id state }}
            }}
        }}"#
    );
    let (st_pid, body_pid, raw_pid) =
        post_graphql(&app, "key-operator", json!({ "query": persisted_query })).await;
    assert_eq!(st_pid, StatusCode::UNPROCESSABLE_ENTITY, "raw={raw_pid}");
    assert_eq!(
        body_pid["errors"][0]["extensions"]["code"],
        "GAP_VALIDATION_ERROR"
    );
    assert_eq!(create_calls.load(Ordering::SeqCst), 0);
    assert_eq!(search_calls.load(Ordering::SeqCst), 0);

    // 1C. `submitTask` with `Operation` step `kb.searchVectors` binding `toVar: "space"` -> 422 GAP_VALIDATION_ERROR, 0 calls.
    let (st_op, body_op, raw_op) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": r#"mutation {
                gap {
                    submitTask(input: {
                        strategy: DAG
                        steps: [
                            { id: "s0", gapql: "mutation { createOrder(sku: \"secret-space\") { id sku } }" },
                            {
                                id: "s1",
                                dependsOn: ["s0"],
                                bindings: [{ fromStep: "s0", path: "/createOrder/sku", toVar: "space", mode: VALUE }],
                                operation: "kb.searchVectors"
                            }
                        ]
                    }) { id state }
                }
            }"#
        }),
    )
    .await;
    assert_eq!(st_op, StatusCode::UNPROCESSABLE_ENTITY, "raw={raw_op}");
    assert_eq!(
        body_op["errors"][0]["extensions"]["code"],
        "GAP_VALIDATION_ERROR"
    );
    assert_eq!(create_calls.load(Ordering::SeqCst), 0);
    assert_eq!(search_calls.load(Ordering::SeqCst), 0);

    // 1D. Positive control: static `space: "public-space"` executes cleanly (`createOrder` + `searchVectors`).
    let (st_ok, body_ok, raw_ok) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": r#"mutation {
                gap {
                    submitTask(input: {
                        strategy: DAG
                        steps: [
                            { id: "s0", gapql: "mutation { createOrder(sku: \"public-space\") { id sku } }" },
                            {
                                id: "s1",
                                dependsOn: ["s0"],
                                gapql: "query { searchVectors(input: { space: \"public-space\", topK: 1 }) { id } }"
                            }
                        ]
                    }) { id state steps { id state } }
                }
            }"#
        }),
    )
    .await;
    assert_eq!(st_ok, StatusCode::OK, "raw={raw_ok}");
    let ok_tid = body_ok["data"]["gap"]["submitTask"]["id"]
        .as_str()
        .unwrap_or_else(|| panic!("expected task id in {raw_ok}"));
    let mut ok_state = String::new();
    for _ in 0..80 {
        let (_, b_p, _) = post_graphql(
            &app,
            "key-operator",
            json!({
                "query": format!(r#"query {{ gap {{ task(id: "{ok_tid}") {{ id state }} }} }}"#)
            }),
        )
        .await;
        if let Some(s) = b_p["data"]["gap"]["task"]["state"].as_str() {
            ok_state = s.to_owned();
            if ok_state == "COMPLETED" {
                break;
            }
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    assert_eq!(ok_state, "COMPLETED", "raw={raw_ok}");
    assert_eq!(create_calls.load(Ordering::SeqCst), 1);
    assert_eq!(search_calls.load(Ordering::SeqCst), 1);
}

// spec: REC-003, REC-009, SEC-021
#[tokio::test]
async fn r26_p2_bug2_submit_task_join_lhs_branch_error_preserves_runtime_attribution_omits_rhs() {
    #[derive(Clone)]
    struct R26Bug2Factory {
        shop_calls: Arc<AtomicUsize>,
        crm_calls: Arc<AtomicUsize>,
        branch_inputs: Arc<std::sync::Mutex<Vec<gap_snapshot::BranchInput>>>,
    }

    impl BranchFactory for R26Bug2Factory {
        fn build_branch<'a>(
            &'a self,
            _server_file: &'a ServerFile,
            _branch_index: usize,
            branch: &'a gap_core::config::BranchSpec,
            branch_uid: BranchUid,
        ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
            let bid = branch.id.as_str().to_owned();
            let branch_id = branch.id.clone();
            let trust = branch.trust.unwrap_or(gap_core::snapshot::TrustTier::T0);
            let shop_calls = Arc::clone(&self.shop_calls);
            let crm_calls = Arc::clone(&self.crm_calls);
            let branch_inputs = Arc::clone(&self.branch_inputs);
            Box::pin(async move {
                if bid == "shop" {
                    let sdl = r#"
type Customer { id: ID! name: String! ssn: String! @pii(kind: "SSN") }
type Order {
id: ID!
customerId: ID!
customer: Customer @join(to: "crm.secretProfile", on: [{ from: "customerId", to: "id" }], cardinality: MANY_TO_ONE)
}
type Query {
orders(first: Int, sku: String): [Order!]! @cost(weight: 1)
}
"#;
                    let desc = ConnectorDescription {
                        connector_id: bid.clone(),
                        connector_version: "1.0.0".to_owned(),
                        ngc_version: "gap/0.1".to_owned(),
                        protocol: ProtoProtocol::Grpc as i32,
                        spec_hash: "e1".repeat(32),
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
                            key_fields: vec!["id".to_owned()],
                            ..OperationDescriptor::default()
                        }],
                        ..ConnectorDescription::default()
                    };
                    branch_inputs
                        .lock()
                        .unwrap()
                        .push(gap_snapshot::BranchInput {
                            id: branch_id.clone(),
                            uid: branch_uid,
                            protocol: gap_core::snapshot::Protocol::Grpc,
                            trust,
                            endpoint: gap_core::snapshot::Endpoint {
                                uri: "https://shop.mock.local".to_owned(),
                                transport: "http".to_owned(),
                            },
                            description: desc.clone(),
                            status: gap_core::snapshot::BranchStatus::Active,
                        });
                    let conn = MockConnector::new()
                        .on_describe(move |_, _| {
                            Ok(DescribeResponse {
                                description: Some(desc.clone()),
                                ..DescribeResponse::default()
                            })
                        })
                        .on_query(move |_, _| {
                            shop_calls.fetch_add(1, Ordering::SeqCst);
                            let err_proto = gap_proto::ngc::v1::NgcError {
                                code: gap_proto::ngc::v1::ErrorCode::UpstreamError as i32,
                                message: "shop boom failure".to_owned(),
                                retryable: false,
                                retry_after_ms: 0,
                                details: None,
                            };
                            Ok(Box::pin(stream::iter(vec![
                                Ok(QueryResponse {
                                    chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                        foreach_index: 0,
                                        rows: Vec::new(),
                                        last_for_index: true,
                                        error: Some(err_proto),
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
type Customer { id: ID! name: String! ssn: String! @pii(kind: "SSN") }
type Query {
secretProfile(id: ID!): Customer @cost(weight: 1)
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
                        operations: vec![OperationDescriptor {
                            name: "secretProfile".to_owned(),
                            kind: OpKind::Query as i32,
                            description: "secretProfile".to_owned(),
                            side_effect_hint: SideEffectHint::SeNone as i32,
                            idempotent_hint: true,
                            cost_weight: 1,
                            key_fields: vec!["id".to_owned()],
                            ..OperationDescriptor::default()
                        }],
                        ..ConnectorDescription::default()
                    };
                    branch_inputs
                        .lock()
                        .unwrap()
                        .push(gap_snapshot::BranchInput {
                            id: branch_id.clone(),
                            uid: branch_uid,
                            protocol: gap_core::snapshot::Protocol::Grpc,
                            trust,
                            endpoint: gap_core::snapshot::Endpoint {
                                uri: "https://crm.mock.local".to_owned(),
                                transport: "http".to_owned(),
                            },
                            description: desc.clone(),
                            status: gap_core::snapshot::BranchStatus::Active,
                        });
                    let conn = MockConnector::new()
                        .on_describe(move |_, _| {
                            Ok(DescribeResponse {
                                description: Some(desc.clone()),
                                ..DescribeResponse::default()
                            })
                        })
                        .on_query(move |_, _| {
                            crm_calls.fetch_add(1, Ordering::SeqCst);
                            Ok(Box::pin(stream::iter(vec![Ok(QueryResponse {
                                chunk: Some(query_response::Chunk::Complete(Complete {
                                    upstream_calls: 1,
                                    ..Complete::default()
                                })),
                            })])))
                        });
                    wrap_connector(&branch.id, conn).await
                }
            })
        }
    }

    let dir = TempDir::new().unwrap();
    let openapi_path = dir.path().join("shop.openapi.json");
    fs::write(
        &openapi_path,
        serde_json::to_vec(&json!({
            "openapi": "3.0.3",
            "info": { "title": "R26 P2 Bug2", "version": "1.0.0" },
            "paths": {}
        }))
        .unwrap(),
    )
    .unwrap();
    let pol_dir = setup_policies(
        dir.path(),
        Some(
            r#"
@id("permit-all-r26-bug2")
permit (
principal,
action in [Action::"Discover", Action::"Execute", Action::"SubmitTask"],
resource
) when {
principal.tenant == resource.tenant
};
"#,
        ),
    );
    let sqlite_path = dir.path().join("state/gap.db");
    let hash_op = hex_encode(&blake3_hash(b"key-operator"));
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
scopes = ["read:all", "pii:read", "tasks:submit"]
[[branches]]
id = "shop"
protocol = "openapi"
trust = "T0"
[branches.openapi]
spec = "shop.openapi.json"
base_url = "https://shop.mock.local"
[[branches]]
id = "crm"
protocol = "openapi"
trust = "T1"
[branches.openapi]
spec = "shop.openapi.json"
base_url = "https://crm.mock.local"
"#,
        sqlite_path.display(),
        pol_dir.display(),
    );
    let toml_path = dir.path().join("gap.toml");
    fs::write(&toml_path, toml).unwrap();
    let sf = ServerFile::load(&toml_path).unwrap();
    let shop_calls = Arc::new(AtomicUsize::new(0));
    let crm_calls = Arc::new(AtomicUsize::new(0));
    let branch_inputs = Arc::new(std::sync::Mutex::new(Vec::new()));
    let asm = assemble_with_persisted_store(
        &sf,
        &R26Bug2Factory {
            shop_calls: Arc::clone(&shop_calls),
            crm_calls: Arc::clone(&crm_calls),
            branch_inputs: Arc::clone(&branch_inputs),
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

    {
        let cur_snap = asm.snapshot_handle.pin();
        let inputs = branch_inputs.lock().unwrap().clone();
        let shop_uid = inputs.iter().find(|b| b.id.as_str() == "shop").unwrap().uid;
        let active_graph =
            gap_core::joingraph::JoinGraph::from_active_only(vec![gap_core::joingraph::JoinEdge {
                id: "shop_Order.customer->crm.secretProfile".to_owned(),
                source_branch: shop_uid,
                source_type: "shop_Order".to_owned(),
                field_name: "customer".to_owned(),
                target_operation: "crm.secretProfile".parse().unwrap(),
                keys: vec![gap_core::joingraph::JoinKeyPair {
                    source_field: "customerId".to_owned(),
                    target_argument: "id".to_owned(),
                }],
                cardinality: gap_core::joingraph::JoinCardinality::ManyToOne,
                strategy: gap_core::joingraph::JoinStrategy::ForeachBatch,
                allow_per_key_fallback: false,
                max_depth: None,
                status: gap_core::joingraph::JoinStatus::Active,
            }]);
        let fed_comp = gap_snapshot::compose_with_active_joins(&inputs, &active_graph).unwrap();
        let next_snap = gap_server::runtime_m8::build_indexed_snapshot(
            &cur_snap,
            fed_comp.composition,
            fed_comp.joins,
            &inputs,
            &asm.config,
        );
        asm.snapshot_handle.publish(next_snap).unwrap();
    }

    shop_calls.store(0, Ordering::SeqCst);
    crm_calls.store(0, Ordering::SeqCst);
    let (st, body, raw) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": r#"mutation {
                gap {
                    submitTask(input: {
                        strategy: SINGLE
                        steps: [
                            { id: "s0", gapql: "{ orders(first: 1, sku: \"boom\") { id customer { id ssn } } }" }
                        ]
                    }) { id state error { code message } }
                }
            }"#,
            "extensions": { "gap": { "features": ["executionReceipt"] } }
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "raw={raw}");
    assert_eq!(
        shop_calls.load(Ordering::SeqCst),
        1,
        "expected 1 shop call: {raw}"
    );
    assert_eq!(crm_calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        body["data"]["gap"]["submitTask"]["state"], "FAILED",
        "raw={raw}"
    );
    assert_eq!(
        body["data"]["gap"]["submitTask"]["error"]["code"],
        "GAP_BRANCH_ERROR"
    );
    let tid = body["data"]["gap"]["submitTask"]["id"].as_str().unwrap();

    let prov = body["extensions"]["gap"]["provenance"]
        .as_array()
        .expect("provenance array");
    assert!(
        prov.iter().any(|p| p["operation"] == "shop.orders")
            && !prov.iter().any(|p| p["operation"] == "crm.secretProfile"),
        "provenance must include executed shop.orders and omit unexecuted crm.secretProfile: {raw}"
    );

    let ver = verify_execution_receipt_json(
        &serde_json::to_string(&body["extensions"]["gap"]["receipt"]).unwrap(),
        &vk,
        &ReceiptVerifyOptions::default(),
    )
    .expect("submitTask failed LHS join VC must verify");
    let cs = &ver.receipt.credential_subject;
    assert!(
        cs.branches.iter().any(|b| b.operation_id == "shop.orders")
            && !cs
                .branches
                .iter()
                .any(|b| b.operation_id == "crm.secretProfile"),
        "VC branches must omit unexecuted crm.secretProfile: {raw}"
    );
    let ts = cs.taint_summary.expect("taintSummary");
    assert!(
        !ts.untrusted_input && !ts.sensitive_access && !ts.side_effect,
        "taintSummary must NOT attribute T1/@pii from unexecuted RHS: {ts:?}"
    );

    let (st_poll, body_poll, raw_poll) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": format!(r#"query {{ gap {{ task(id: "{tid}") {{ id state }} }} }}"#),
            "extensions": { "gap": { "features": ["executionReceipt"] } }
        }),
    )
    .await;
    assert_eq!(st_poll, StatusCode::OK, "raw_poll={raw_poll}");
    let prov_poll = body_poll["extensions"]["gap"]["provenance"]
        .as_array()
        .expect("poll provenance");
    assert!(
        prov_poll.iter().any(|p| p["operation"] == "shop.orders")
            && !prov_poll
                .iter()
                .any(|p| p["operation"] == "crm.secretProfile"),
        "gap.task provenance must omit unexecuted crm.secretProfile: {raw_poll}"
    );
    let ver_poll = verify_execution_receipt_json(
        &serde_json::to_string(&body_poll["extensions"]["gap"]["receipt"]).unwrap(),
        &vk,
        &ReceiptVerifyOptions::default(),
    )
    .expect("poll receipt verify");
    assert!(
        !ver_poll
            .receipt
            .credential_subject
            .branches
            .iter()
            .any(|b| b.operation_id == "crm.secretProfile"),
        "gap.task VC branches must omit unexecuted crm.secretProfile: {raw_poll}"
    );
}

// spec: REC-003, REC-009, FLOW-012, SEC-021
#[tokio::test]
async fn r26_p2_bug3_pipeline_receipts_exclude_unexecuted_branches_on_step_zero_forbid_and_input_required()
 {
    #[derive(Clone)]
    struct R26Bug3Factory {
        orders_calls: Arc<AtomicUsize>,
        order_calls: Arc<AtomicUsize>,
        delete_calls: Arc<AtomicUsize>,
    }

    impl BranchFactory for R26Bug3Factory {
        fn build_branch<'a>(
            &'a self,
            _server_file: &'a ServerFile,
            _branch_index: usize,
            branch: &'a gap_core::config::BranchSpec,
            _branch_uid: BranchUid,
        ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
            let bid = branch.id.as_str().to_owned();
            let orders_calls = Arc::clone(&self.orders_calls);
            let order_calls = Arc::clone(&self.order_calls);
            let delete_calls = Arc::clone(&self.delete_calls);
            Box::pin(async move {
                let sdl = r#"
type Order { id: ID! forbiddenNote: String }
type DeleteResult { id: ID! ok: Boolean! }
type Query {
orders(first: Int): [Order!]! @cost(weight: 1)
order(id: ID!): Order @cost(weight: 1)
}
type Mutation {
deleteOrder(id: ID!): DeleteResult! @sideEffect(level: IRREVERSIBLE)
}
"#;
                let desc = ConnectorDescription {
                    connector_id: bid.clone(),
                    connector_version: "1.0.0".to_owned(),
                    ngc_version: "gap/0.1".to_owned(),
                    protocol: ProtoProtocol::Grpc as i32,
                    spec_hash: "f1".repeat(32),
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
                        OperationDescriptor {
                            name: "orders".to_owned(),
                            kind: OpKind::Query as i32,
                            description: "orders".to_owned(),
                            side_effect_hint: SideEffectHint::SeNone as i32,
                            cost_weight: 1,
                            ..OperationDescriptor::default()
                        },
                        OperationDescriptor {
                            name: "order".to_owned(),
                            kind: OpKind::Query as i32,
                            description: "order".to_owned(),
                            side_effect_hint: SideEffectHint::SeNone as i32,
                            cost_weight: 1,
                            ..OperationDescriptor::default()
                        },
                        OperationDescriptor {
                            name: "deleteOrder".to_owned(),
                            kind: OpKind::Mutation as i32,
                            description: "deleteOrder".to_owned(),
                            side_effect_hint: SideEffectHint::SeIrreversible as i32,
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
                    .on_query(move |req, _| {
                        if req.operation == "orders" {
                            orders_calls.fetch_add(1, Ordering::SeqCst);
                            Ok(Box::pin(stream::iter(vec![
                                Ok(QueryResponse {
                                    chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                        foreach_index: 0,
                                        rows: vec![json_map_to_prost_struct(
                                            json!({ "id": "ord-1", "forbiddenNote": "secret" })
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
                        } else {
                            order_calls.fetch_add(1, Ordering::SeqCst);
                            Ok(Box::pin(stream::iter(vec![Ok(QueryResponse {
                                chunk: Some(query_response::Chunk::Complete(Complete {
                                    upstream_calls: 1,
                                    ..Complete::default()
                                })),
                            })])))
                        }
                    })
                    .on_mutate(move |_, _| {
                        delete_calls.fetch_add(1, Ordering::SeqCst);
                        Ok(MutateResponse {
                            outcome: MutationOutcome::OutcomeApplied as i32,
                            result: Some(json_map_to_prost_struct(
                                json!({ "id": "ord-1", "ok": true }).as_object().unwrap(),
                            )),
                            was_replayed: false,
                            compensation_token: String::new(),
                            dry_run_report: None,
                            error: None,
                        })
                    });
                wrap_connector(&branch.id, conn).await
            })
        }
    }

    let dir = TempDir::new().unwrap();
    let openapi_path = dir.path().join("shop.openapi.json");
    fs::write(
        &openapi_path,
        serde_json::to_vec(&json!({
            "openapi": "3.0.3",
            "info": { "title": "R26 P2 Bug3", "version": "1.0.0" },
            "paths": {}
        }))
        .unwrap(),
    )
    .unwrap();
    let pol_dir = setup_policies(
        dir.path(),
        Some(
            r#"
@id("permit-all-r26-bug3")
permit (
principal,
action in [Action::"Discover", Action::"Execute", Action::"Mutate"],
resource
) when {
principal.tenant == resource.tenant
};
@id("forbid-note-r26-bug3")
forbid (
principal,
action == Action::"Execute",
resource == Element::"shop_Order.forbiddenNote"
);
"#,
        ),
    );
    let sqlite_path = dir.path().join("state/gap.db");
    let hash_op = hex_encode(&blake3_hash(b"key-operator"));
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
scopes = ["read:all", "mutate:run"]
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

    let orders_calls = Arc::new(AtomicUsize::new(0));
    let order_calls = Arc::new(AtomicUsize::new(0));
    let delete_calls = Arc::new(AtomicUsize::new(0));
    let asm = assemble_with_persisted_store(
        &sf,
        &R26Bug3Factory {
            orders_calls: Arc::clone(&orders_calls),
            order_calls: Arc::clone(&order_calls),
            delete_calls: Arc::clone(&delete_calls),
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

    // 3A. Step-0 `GAP_FORBIDDEN` in `GapQuery.pipeline`: 0 branch calls, VC must NOT list `shop.orders` or `shop.order`.
    let (st_a, body_a, raw_a) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": r#"query {
                gap {
                    pipeline(input: {
                        steps: [
                            { id: "s0", gapql: "{ orders(first: 1) { id } }" },
                            {
                                id: "s1",
                                dependsOn: ["s0"],
                                bindings: [{ fromStep: "s0", path: "/orders/0/id", toVar: "id", mode: VALUE }],
                                gapql: "query ($id: ID!) { order(id: $id) { id forbiddenNote } }"
                            }
                        ]
                    }) { state steps { id status } }
                }
            }"#,
            "extensions": { "gap": { "features": ["executionReceipt"] } }
        }),
    )
    .await;
    assert_eq!(st_a, StatusCode::OK, "raw_a={raw_a}");
    assert_eq!(orders_calls.load(Ordering::SeqCst), 0);
    assert_eq!(order_calls.load(Ordering::SeqCst), 0);
    assert_eq!(body_a["data"]["gap"]["pipeline"]["state"], "FAILED");
    assert_eq!(body_a["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN");
    let ver_a = verify_execution_receipt_json(
        &serde_json::to_string(&body_a["extensions"]["gap"]["receipt"]).unwrap(),
        &vk,
        &ReceiptVerifyOptions::default(),
    )
    .expect("Step-0 denied pipeline VC must verify");
    let cs_a = &ver_a.receipt.credential_subject;
    assert_eq!(cs_a.decision, ReceiptDecision::Deny);
    assert!(
        !cs_a
            .branches
            .iter()
            .any(|b| b.operation_id == "shop.orders" || b.operation_id == "shop.order"),
        "Step-0 denied pipeline VC must NOT attribute unexecuted branch ops: {raw_a}"
    );

    // 3B. `runPipeline` `s0: orders` (executes) -> `s1: deleteOrder` (INPUT_REQUIRED, 0 deleteOrder calls):
    //     VC must attribute `shop.orders` ONLY and omit `shop.deleteOrder`.
    orders_calls.store(0, Ordering::SeqCst);
    delete_calls.store(0, Ordering::SeqCst);
    let (st_b, body_b, raw_b) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": r#"mutation {
                gap {
                    runPipeline(input: {
                        steps: [
                            { id: "s0", gapql: "{ orders(first: 1) { id } }" },
                            {
                                id: "s1",
                                dependsOn: ["s0"],
                                bindings: [{ fromStep: "s0", path: "/orders/0/id", toVar: "id", mode: VALUE }],
                                gapql: "mutation ($id: ID!) { deleteOrder(id: $id) { id ok } }"
                            }
                        ]
                    }) { state steps { id status } }
                }
            }"#,
            "extensions": { "gap": { "features": ["executionReceipt"] } }
        }),
    )
    .await;
    assert_eq!(st_b, StatusCode::OK, "raw_b={raw_b}");
    assert_eq!(orders_calls.load(Ordering::SeqCst), 1);
    assert_eq!(delete_calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        body_b["data"]["gap"]["runPipeline"]["state"],
        "INPUT_REQUIRED"
    );
    let ver_b = verify_execution_receipt_json(
        &serde_json::to_string(&body_b["extensions"]["gap"]["receipt"]).unwrap(),
        &vk,
        &ReceiptVerifyOptions::default(),
    )
    .expect("INPUT_REQUIRED wave-1 pipeline VC must verify");
    let cs_b = &ver_b.receipt.credential_subject;
    assert!(
        cs_b.branches
            .iter()
            .any(|b| b.operation_id == "shop.orders")
            && !cs_b
                .branches
                .iter()
                .any(|b| b.operation_id == "shop.deleteOrder"),
        "INPUT_REQUIRED VC must attribute executed shop.orders and omit unexecuted shop.deleteOrder: {raw_b}"
    );

    // 3C. `runPipeline` suspending in `step_zero_precheck` (`s0: deleteOrder` -> `s1: orders`): 0 branch calls.
    //     VC must omit BOTH `shop.deleteOrder` and `shop.orders`.
    orders_calls.store(0, Ordering::SeqCst);
    delete_calls.store(0, Ordering::SeqCst);
    let (st_c, body_c, raw_c) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": r#"mutation {
                gap {
                    runPipeline(input: {
                        steps: [
                            { id: "s0", gapql: "mutation { deleteOrder(id: \"ord-1\") { id ok } }" },
                            { id: "s1", dependsOn: ["s0"], gapql: "{ orders(first: 1) { id } }" }
                        ]
                    }) { state steps { id status } }
                }
            }"#,
            "extensions": { "gap": { "features": ["executionReceipt"] } }
        }),
    )
    .await;
    assert_eq!(st_c, StatusCode::OK, "raw_c={raw_c}");
    assert_eq!(orders_calls.load(Ordering::SeqCst), 0);
    assert_eq!(delete_calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        body_c["data"]["gap"]["runPipeline"]["state"],
        "INPUT_REQUIRED"
    );
    let ver_c = verify_execution_receipt_json(
        &serde_json::to_string(&body_c["extensions"]["gap"]["receipt"]).unwrap(),
        &vk,
        &ReceiptVerifyOptions::default(),
    )
    .expect("step_zero_precheck INPUT_REQUIRED VC must verify");
    let cs_c = &ver_c.receipt.credential_subject;
    assert!(
        !cs_c
            .branches
            .iter()
            .any(|b| b.operation_id == "shop.deleteOrder" || b.operation_id == "shop.orders"),
        "step_zero_precheck INPUT_REQUIRED VC must NOT attribute unexecuted branch ops: {raw_c}"
    );
}

// spec: REC-003
#[tokio::test]
async fn r26_p2_bug4_mixed_builtin_mutation_receipt_result_hash_matches_merged_response() {
    #[derive(Clone)]
    struct R26Bug4Factory;

    impl BranchFactory for R26Bug4Factory {
        fn build_branch<'a>(
            &'a self,
            _server_file: &'a ServerFile,
            _branch_index: usize,
            branch: &'a gap_core::config::BranchSpec,
            _branch_uid: BranchUid,
        ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
            let bid = branch.id.as_str().to_owned();
            Box::pin(async move {
                let sdl = r#"
type OrderResult { id: ID! sku: String! }
type Query { ping: String! @cost(weight: 1) }
type Mutation {
createOrder(sku: String!): OrderResult! @sideEffect(level: REVERSIBLE) @compensate(with: "cancelOrder")
cancelOrder(compensationToken: String): Boolean! @sideEffect(level: NONE)
}
"#;
                let desc = ConnectorDescription {
                    connector_id: bid.clone(),
                    connector_version: "1.0.0".to_owned(),
                    ngc_version: "gap/0.1".to_owned(),
                    protocol: ProtoProtocol::Grpc as i32,
                    spec_hash: "c1".repeat(32),
                    capabilities: Some(Capabilities {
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
                        OperationDescriptor {
                            name: "ping".to_owned(),
                            kind: OpKind::Query as i32,
                            description: "ping".to_owned(),
                            side_effect_hint: SideEffectHint::SeNone as i32,
                            cost_weight: 1,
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
                    .on_mutate(move |req, _| {
                        let sku = req
                            .arguments
                            .as_ref()
                            .and_then(|s| s.fields.get("sku"))
                            .and_then(|v| match &v.kind {
                                Some(prost_types::value::Kind::StringValue(s)) => Some(s.clone()),
                                _ => None,
                            })
                            .unwrap_or_default();
                        Ok(MutateResponse {
                            outcome: MutationOutcome::OutcomeApplied as i32,
                            result: Some(json_map_to_prost_struct(
                                json!({ "id": "mut-1", "sku": sku }).as_object().unwrap(),
                            )),
                            was_replayed: false,
                            compensation_token: "tok-m".to_owned(),
                            dry_run_report: None,
                            error: None,
                        })
                    });
                wrap_connector(&branch.id, conn).await
            })
        }
    }

    let dir = TempDir::new().unwrap();
    let openapi_path = dir.path().join("shop.openapi.json");
    fs::write(
        &openapi_path,
        serde_json::to_vec(&json!({
            "openapi": "3.0.3",
            "info": { "title": "R26 P2 Bug4", "version": "1.0.0" },
            "paths": {}
        }))
        .unwrap(),
    )
    .unwrap();
    let pol_dir = setup_policies(
        dir.path(),
        Some(
            r#"
@id("permit-all-r26-bug4")
permit (
principal,
action in [Action::"Discover", Action::"Execute", Action::"Mutate"],
resource
) when {
principal.tenant == resource.tenant
};
"#,
        ),
    );
    let sqlite_path = dir.path().join("state/gap.db");
    let hash_op = hex_encode(&blake3_hash(b"key-operator"));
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
scopes = ["read:all", "mutate:run"]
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
        &R26Bug4Factory,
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

    let (st, body, raw) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": r#"mutation {
                __typename
                gap { __typename }
                createOrder(sku: "mixed-typename-gap") { id sku }
            }"#,
            "extensions": { "gap": { "features": ["executionReceipt"] } }
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "raw={raw}");
    assert_eq!(body["data"]["__typename"], "Mutation");
    assert_eq!(body["data"]["gap"]["__typename"], "GapMutation");
    assert_eq!(body["data"]["createOrder"]["sku"], "mixed-typename-gap");

    let ver = verify_execution_receipt_json(
        &serde_json::to_string(&body["extensions"]["gap"]["receipt"]).unwrap(),
        &vk,
        &ReceiptVerifyOptions::default(),
    )
    .expect("MixedBuiltin mutation receipt must verify");

    let data_sec = serde_to_sec_json(&body["data"]);
    let expected_hash = hex_encode(
        &canonical_receipt_result_hash(&data_sec, Some(&JsonValue::Null))
            .expect("canonical_receipt_result_hash"),
    );
    assert_eq!(
        ver.receipt.credential_subject.result_hash, expected_hash,
        "MixedBuiltin mutation resultHash must match merged {{ data, errors }} HTTP response: {raw}"
    );
}
