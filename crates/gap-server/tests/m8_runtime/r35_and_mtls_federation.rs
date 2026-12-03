//! Integration tests for `m8_runtime` (`r35_and_mtls_federation`).

use crate::helpers::*;

// spec: INV-04, SEC-021, FLOW-002
#[tokio::test]
async fn r35_p2_bug1_submit_task_pass_null_enforces_nested_element_execute_and_vector_default_deny()
{
    #[derive(Clone)]
    struct R35Bug1Factory {
        calls: Arc<Mutex<Vec<(String, bool)>>>,
    }

    impl BranchFactory for R35Bug1Factory {
        fn build_branch<'a>(
            &'a self,
            _server_file: &'a ServerFile,
            _branch_index: usize,
            branch: &'a BranchSpec,
            _branch_uid: BranchUid,
        ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
            let calls = Arc::clone(&self.calls);
            let bid = branch.id.as_str().to_owned();
            Box::pin(async move {
                if bid == "vec" {
                    let sdl = r#"
                        input VecQueryInput { space: String! vector: [Float!]! topK: Int! }
                        type VecHit { id: ID! score: Float! }
                        type Query {
                            searchVectors(input: VecQueryInput!): [VecHit!]! @cost(weight: 1)
                        }
                    "#;
                    let desc = ConnectorDescription {
                        connector_id: "vec".to_owned(),
                        connector_version: "1.0.0".to_owned(),
                        ngc_version: "gap/0.1".to_owned(),
                        protocol: ProtoProtocol::Grpc as i32,
                        spec_hash: "61".repeat(32),
                        capabilities: Some(Capabilities::default()),
                        limits: Some(Limits {
                            max_batch_size: 16,
                            max_in_flight: 16,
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
                        meta: None,
                        auth: None,
                    };
                    let calls_q = Arc::clone(&calls);
                    let conn = MockConnector::new()
                        .on_describe(move |_, _| {
                            Ok(DescribeResponse {
                                description: Some(desc.clone()),
                                ..DescribeResponse::default()
                            })
                        })
                        .on_query(move |req, _| {
                            calls_q
                                .lock()
                                .unwrap()
                                .push((format!("vec.{}", req.operation), false));
                            let m = json!({ "id": "v1", "score": 0.9 })
                                .as_object()
                                .unwrap()
                                .clone();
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
                    return wrap_connector(&branch.id, conn).await;
                }

                let sdl = r#"
                    type Order {
                        id: Int!
                        secretNote: String!
                    }
                    type Ticket {
                        id: Int!
                    }
                    type Query {
                        ping: String! @cost(weight: 1)
                        order(id: Int!): Order! @cost(weight: 1)
                    }
                    type Mutation {
                        createTicket: Ticket! @sideEffect(level: REVERSIBLE) @cost(weight: 1)
                        createOrder(id: Int!): Order! @sideEffect(level: REVERSIBLE) @cost(weight: 1)
                    }
                "#;
                let desc = ConnectorDescription {
                    connector_id: "shop".to_owned(),
                    connector_version: "1.0.0".to_owned(),
                    ngc_version: "gap/0.1".to_owned(),
                    protocol: ProtoProtocol::Grpc as i32,
                    spec_hash: "62".repeat(32),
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
                            idempotent_hint: true,
                            cost_weight: 1,
                            ..OperationDescriptor::default()
                        },
                        OperationDescriptor {
                            name: "order".to_owned(),
                            kind: OpKind::Query as i32,
                            description: "order".to_owned(),
                            side_effect_hint: SideEffectHint::SeNone as i32,
                            idempotent_hint: true,
                            cost_weight: 1,
                            ..OperationDescriptor::default()
                        },
                        OperationDescriptor {
                            name: "createTicket".to_owned(),
                            kind: OpKind::Mutation as i32,
                            description: "createTicket".to_owned(),
                            side_effect_hint: SideEffectHint::SeReversible as i32,
                            idempotent_hint: true,
                            cost_weight: 1,
                            ..OperationDescriptor::default()
                        },
                        OperationDescriptor {
                            name: "createOrder".to_owned(),
                            kind: OpKind::Mutation as i32,
                            description: "createOrder".to_owned(),
                            side_effect_hint: SideEffectHint::SeReversible as i32,
                            idempotent_hint: true,
                            cost_weight: 1,
                            ..OperationDescriptor::default()
                        },
                    ],
                    meta: None,
                    auth: None,
                };
                let calls_q = Arc::clone(&calls);
                let calls_m = Arc::clone(&calls);
                let conn = MockConnector::new()
                    .on_describe(move |_, _| {
                        Ok(DescribeResponse {
                            description: Some(desc.clone()),
                            ..DescribeResponse::default()
                        })
                    })
                    .on_query(move |req, _| {
                        calls_q
                            .lock()
                            .unwrap()
                            .push((format!("shop.{}", req.operation), false));
                        let m = if req.operation == "order" {
                            json!({ "id": 42, "secretNote": "TOP_SECRET" })
                        } else {
                            json!({ "value": "pong" })
                        };
                        Ok(Box::pin(stream::iter(vec![
                            Ok(QueryResponse {
                                chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                    foreach_index: 0,
                                    rows: vec![json_map_to_prost_struct(m.as_object().unwrap())],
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
                        calls_m
                            .lock()
                            .unwrap()
                            .push((format!("shop.{}", req.operation), req.dry_run));
                        let out = if req.operation == "createOrder" {
                            json!({ "id": 42, "secretNote": "TOP_SECRET_MUT" })
                        } else {
                            json!({ "id": 42 })
                        };
                        Ok(MutateResponse {
                            result: Some(json_map_to_prost_struct(out.as_object().unwrap())),
                            dry_run_report: None,
                            error: None,
                            ..MutateResponse::default()
                        })
                    });
                wrap_connector(&branch.id, conn).await
            })
        }
    }

    let dir = TempDir::new().unwrap();
    let _spec = minimal_openapi_doc(dir.path());
    let policies_dir = dir.path().join("policies");
    std::fs::create_dir_all(&policies_dir).unwrap();
    std::fs::copy(
        repo_root().join("policies/schema.cedarschema"),
        policies_dir.join("schema.cedarschema"),
    )
    .unwrap();
    std::fs::write(
        policies_dir.join("r35_bug1.cedar"),
        r#"
@id("permit-discover-all")
permit (
    principal == Principal::"agent-op",
    action == Action::"Discover",
    resource
) when { principal.tenant == resource.tenant };
@id("permit-submit-task")
permit (
    principal == Principal::"agent-op",
    action in [Action::"SubmitTask", Action::"CancelTask"],
    resource
) when { principal.tenant == resource.tenant };
@id("permit-mut-ops")
permit (
    principal == Principal::"agent-op",
    action == Action::"Mutate",
    resource
) when {
    resource == Operation::"shop.createTicket"
        || resource == Operation::"shop.createOrder"
        || resource == Operation::"shop.id"
        || resource == Element::"shop_Order.id"
        || resource == Element::"shop_Ticket.id"
};
@id("permit-exec-ops")
permit (
    principal == Principal::"agent-op",
    action == Action::"Execute",
    resource
) when {
    resource == Operation::"shop.ping"
        || resource == Operation::"shop.order"
        || resource == Operation::"shop.id"
        || resource == Element::"shop_Order.id"
        || resource == Element::"shop_Ticket.id"
};
@id("permit-vec-space-only")
permit (
    principal == Principal::"agent-op",
    action == Action::"Execute",
    resource == EmbeddingSpace::"docs"
);
@id("forbid-order-secret-note")
forbid (
    principal == Principal::"agent-op",
    action in [Action::"Execute", Action::"Mutate"],
    resource == Element::"shop_Order.secretNote"
);
"#,
    )
    .unwrap();
    let sqlite_path = dir.path().join("state/gap.db");
    let hash_op = hex_encode(&blake3_hash(b"key-operator"));
    let toml_text = format!(
        r#"
profile = "dev"

[storage]
sqlite_path = "{}"

[security]
policy_dir = "{}"

[auth]
allow_anonymous = false

[[api_keys]]
id = "agent-op"
key_hash = "{hash_op}"
tenant = "default"
scopes = ["read:all", "mutate:run", "tasks:write"]

[[branches]]
id = "shop"
protocol = "openapi"
trust = "T0"

[branches.openapi]
spec = "shop.openapi.json"
base_url = "https://shop.mock.local"

[[branches]]
id = "vec"
protocol = "vector"
trust = "T0"

[branches.vector]
backend = "qdrant"
endpoint = "http://127.0.0.1:6334"
allow_insecure = true
"#,
        sqlite_path.display(),
        policies_dir.display(),
    );
    let sf = load_server_file(dir.path(), &toml_text);
    let mut store = gap_ql::InMemoryPersistedStore::new();
    let order_secret_pid = store.register("query($id: Int) { order(id: $id) { id secretNote } }");

    let calls = Arc::new(Mutex::new(Vec::new()));
    let assembled = assemble_with_persisted_store(
        &sf,
        &R35Bug1Factory {
            calls: Arc::clone(&calls),
        },
        Arc::new(store),
    )
    .await
    .unwrap();
    let app = router(Arc::clone(&assembled.app_state));

    // Positive control: `s1` + `s2` selecting ONLY permitted `Element::"Order.id"` (with `$id: Int!` or `$id: Int`)
    let (st_pos, b_pos) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({
            "query": r#"mutation { gap { submitTask(input: { strategy: DAG, steps: [
                { id: "s1", gapql: "mutation { createTicket { id } }" },
                { id: "s2", dependsOn: ["s1"], gapql: "query($id: Int!) { order(id: $id) { id } }", bindings: [{ fromStep: "s1", path: "/createTicket/id", toVar: "id", mode: VALUE }] }
            ] }) { id state } } }"#
        }),
    )
    .await;
    assert_eq!(
        st_pos,
        StatusCode::OK,
        "Bug 1 positive control must return 200 OK: {b_pos}"
    );
    calls.lock().unwrap().clear();

    let cases = vec![
        (
            "gapql_nested_secret_field_pass_null",
            r#"mutation { gap { submitTask(input: { strategy: DAG, steps: [
                { id: "s1", gapql: "mutation { createTicket { id } }" },
                { id: "s2", dependsOn: ["s1"], gapql: "query($id: Int) { order(id: $id) { id secretNote } }", bindings: [{ fromStep: "s1", path: "/createTicket/id", toVar: "id", mode: VALUE, onMissing: PASS_NULL }] }
            ] }) { id state } } }"#.to_owned(),
        ),
        (
            "pid_nested_secret_field_pass_null",
            format!(
                r#"mutation {{ gap {{ submitTask(input: {{ strategy: DAG, steps: [
                    {{ id: "s1", gapql: "mutation {{ createTicket {{ id }} }}" }},
                    {{ id: "s2", dependsOn: ["s1"], persistedOperationId: "{order_secret_pid}", bindings: [{{ fromStep: "s1", path: "/createTicket/id", toVar: "id", mode: VALUE, onMissing: PASS_NULL }}] }}
                ] }}) {{ id state }} }} }}"#
            ),
        ),
        (
            "gapql_mutation_return_secret_field_pass_null",
            r#"mutation { gap { submitTask(input: { strategy: DAG, steps: [
                { id: "s1", gapql: "mutation { createTicket { id } }" },
                { id: "s2", dependsOn: ["s1"], gapql: "mutation($id: Int) { createOrder(id: $id) { id secretNote } }", bindings: [{ fromStep: "s1", path: "/createTicket/id", toVar: "id", mode: VALUE, onMissing: PASS_NULL }] }
            ] }) { id state } } }"#.to_owned(),
        ),
        (
            "vec_op_default_deny_space_permitted_pass_null",
            r#"mutation { gap { submitTask(input: { strategy: DAG, steps: [
                { id: "s1", gapql: "mutation { createTicket { id } }" },
                { id: "s2", dependsOn: ["s1"], gapql: "query($topK: Int) { searchVectors(input: { space: \"docs\", vector: [1.0, 0.0], topK: $topK }) { id } }", bindings: [{ fromStep: "s1", path: "/createTicket/id", toVar: "topK", mode: VALUE, onMissing: PASS_NULL }] }
            ] }) { id state } } }"#.to_owned(),
        ),
    ];

    for (label, query) in cases {
        calls.lock().unwrap().clear();
        let (st, b) = post_json(&app, "/graphql", "key-operator", json!({ "query": query })).await;
        let raw = serde_json::to_string(&b).unwrap();
        assert_eq!(
            st,
            StatusCode::FORBIDDEN,
            "Bug 1 {label} must return 403 GAP_FORBIDDEN: {raw}"
        );
        assert_eq!(
            b["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN",
            "Bug 1 {label} code: {raw}"
        );
        assert_eq!(
            b["errors"][0]["message"], "access denied",
            "Bug 1 {label} message: {raw}"
        );
        assert!(
            calls.lock().unwrap().is_empty(),
            "Bug 1 {label} must make 0 upstream calls (got {:?})",
            *calls.lock().unwrap()
        );
    }
}

// spec: FLOW-003, FLOW-004, SEC-022
#[tokio::test]
async fn r35_p2_bug2_submit_task_pass_null_promotes_runtime_non_null_and_enforces_approval_gate() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    #[derive(Clone)]
    struct R35Bug2Factory {
        seed_val: Arc<Mutex<Value>>,
        order_calls: Arc<AtomicUsize>,
        risky_calls: Arc<AtomicUsize>,
    }

    impl BranchFactory for R35Bug2Factory {
        fn build_branch<'a>(
            &'a self,
            _server_file: &'a ServerFile,
            _branch_index: usize,
            branch: &'a BranchSpec,
            _branch_uid: BranchUid,
        ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
            let seed_val = Arc::clone(&self.seed_val);
            let order_calls = Arc::clone(&self.order_calls);
            let risky_calls = Arc::clone(&self.risky_calls);
            Box::pin(async move {
                let sdl = r#"
                    type Order {
                        id: Int!
                        sku: String!
                    }
                    type Query {
                        seedId: Int @cost(weight: 1)
                        seedIds: [Int]! @cost(weight: 1)
                        order(id: Int!): Order! @cost(weight: 1)
                    }
                    type Mutation {
                        riskyMutate(id: Int!): Order! @sideEffect(level: IRREVERSIBLE) @cost(weight: 1)
                    }
                "#;
                let desc = ConnectorDescription {
                    connector_id: branch.id.as_str().to_owned(),
                    connector_version: "1.0.0".to_owned(),
                    ngc_version: "gap/0.1".to_owned(),
                    protocol: ProtoProtocol::Grpc as i32,
                    spec_hash: "63".repeat(32),
                    capabilities: Some(Capabilities {
                        foreach_batch: true,
                        idempotency: true,
                        ..Capabilities::default()
                    }),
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
                            name: "seedId".to_owned(),
                            kind: OpKind::Query as i32,
                            description: "seedId".to_owned(),
                            side_effect_hint: SideEffectHint::SeNone as i32,
                            idempotent_hint: true,
                            cost_weight: 1,
                            ..OperationDescriptor::default()
                        },
                        OperationDescriptor {
                            name: "seedIds".to_owned(),
                            kind: OpKind::Query as i32,
                            description: "seedIds".to_owned(),
                            side_effect_hint: SideEffectHint::SeNone as i32,
                            idempotent_hint: true,
                            cost_weight: 1,
                            ..OperationDescriptor::default()
                        },
                        OperationDescriptor {
                            name: "order".to_owned(),
                            kind: OpKind::Query as i32,
                            description: "order".to_owned(),
                            side_effect_hint: SideEffectHint::SeNone as i32,
                            idempotent_hint: true,
                            cost_weight: 1,
                            ..OperationDescriptor::default()
                        },
                        OperationDescriptor {
                            name: "riskyMutate".to_owned(),
                            kind: OpKind::Mutation as i32,
                            description: "riskyMutate".to_owned(),
                            side_effect_hint: SideEffectHint::SeIrreversible as i32,
                            idempotent_hint: true,
                            cost_weight: 1,
                            ..OperationDescriptor::default()
                        },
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
                    .on_query(move |req, _| {
                        if req.operation == "seedId" {
                            let val = seed_val.lock().unwrap().clone();
                            let m = json!({ "value": val }).as_object().unwrap().clone();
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
                        if req.operation == "seedIds" {
                            let val = seed_val.lock().unwrap().clone();
                            let arr = val.as_array().cloned().unwrap_or_default();
                            let total = arr.len();
                            let rows: Vec<_> = arr
                                .into_iter()
                                .enumerate()
                                .map(|(idx, v)| {
                                    let m = json!({ "value": v }).as_object().unwrap().clone();
                                    Ok(QueryResponse {
                                        chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                            foreach_index: 0,
                                            rows: vec![json_map_to_prost_struct(&m)],
                                            last_for_index: idx + 1 == total,
                                            error: None,
                                        })),
                                    })
                                })
                                .collect();
                            let mut items = rows;
                            items.push(Ok(QueryResponse {
                                chunk: Some(query_response::Chunk::Complete(Complete {
                                    upstream_calls: 1,
                                    ..Complete::default()
                                })),
                            }));
                            return Ok(Box::pin(stream::iter(items)));
                        }
                        order_calls.fetch_add(1, Ordering::SeqCst);
                        if !req.foreach.is_empty() {
                            let mut chunks = Vec::new();
                            for item in &req.foreach {
                                let id_val = item
                                    .values
                                    .as_ref()
                                    .and_then(|s| s.fields.get("id"))
                                    .and_then(|v| match &v.kind {
                                        Some(prost_types::value::Kind::NumberValue(n)) => {
                                            Some(*n as i64)
                                        }
                                        _ => None,
                                    })
                                    .unwrap_or(1);
                                let m = json!({ "id": id_val, "sku": format!("SKU-{id_val}") })
                                    .as_object()
                                    .unwrap()
                                    .clone();
                                chunks.push(Ok(QueryResponse {
                                    chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                        foreach_index: item.index,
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
                        let m = json!({ "id": 42, "sku": "SKU-42" })
                            .as_object()
                            .unwrap()
                            .clone();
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
                    .on_mutate(move |_req, _| {
                        risky_calls.fetch_add(1, Ordering::SeqCst);
                        let m = json!({ "id": 42, "sku": "RISKY-42" })
                            .as_object()
                            .unwrap()
                            .clone();
                        Ok(MutateResponse {
                            result: Some(json_map_to_prost_struct(&m)),
                            dry_run_report: None,
                            error: None,
                            ..MutateResponse::default()
                        })
                    });
                wrap_connector(&branch.id, conn).await
            })
        }
    }

    let dir = TempDir::new().unwrap();
    let _spec = minimal_openapi_doc(dir.path());
    let policies_dir = setup_policies_dir(dir.path());
    let sqlite_path = dir.path().join("state/gap.db");
    let hash_op = hex_encode(&blake3_hash(b"key-operator"));
    let hash_app = hex_encode(&blake3_hash(b"key-approver"));
    let toml_text = format!(
        r#"
profile = "dev"

[storage]
sqlite_path = "{}"

[security]
policy_dir = "{}"

[auth]
allow_anonymous = false

[[api_keys]]
id = "agent-op"
key_hash = "{hash_op}"
tenant = "default"
scopes = ["read:all", "mutate:run", "tasks:write"]

[[api_keys]]
id = "admin"
key_hash = "{hash_app}"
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
    let sf = load_server_file(dir.path(), &toml_text);
    let mut store = gap_ql::InMemoryPersistedStore::new();
    let order_pid = store.register("query($id: Int) { order(id: $id) { id sku } }");

    let seed_val = Arc::new(Mutex::new(json!(42)));
    let order_calls = Arc::new(AtomicUsize::new(0));
    let risky_calls = Arc::new(AtomicUsize::new(0));
    let assembled = assemble_with_persisted_store(
        &sf,
        &R35Bug2Factory {
            seed_val: Arc::clone(&seed_val),
            order_calls: Arc::clone(&order_calls),
            risky_calls: Arc::clone(&risky_calls),
        },
        Arc::new(store),
    )
    .await
    .unwrap();
    let app = router(Arc::clone(&assembled.app_state));

    async fn poll_task_terminal(app: &axum::Router, tid: &str) -> Value {
        for _ in 0..80 {
            let (st, b) = post_json(
                app,
                "/graphql",
                "key-operator",
                json!({
                    "query": format!(
                        r#"{{ gap {{ task(id: "{tid}") {{ state pendingApproval {{ id }} steps {{ id state result error {{ code message }} }} }} }} }}"#
                    )
                }),
            )
            .await;
            assert_eq!(st, StatusCode::OK, "poll failed: {b}");
            let s = b["data"]["gap"]["task"]["state"].as_str().unwrap_or("");
            if matches!(s, "COMPLETED" | "FAILED" | "CANCELED" | "INPUT_REQUIRED") {
                return b;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        panic!("task {tid} did not settle");
    }

    // 1. `gapql` PASS_NULL with non-null runtime value (`42`) -> COMPLETED
    *seed_val.lock().unwrap() = json!(42);
    let (st1, b1) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({
            "query": r#"mutation { gap { submitTask(input: { strategy: DAG, steps: [
                { id: "s1", gapql: "{ seedId }" },
                { id: "s2", dependsOn: ["s1"], gapql: "query($id: Int) { order(id: $id) { id sku } }", bindings: [{ fromStep: "s1", path: "/seedId", toVar: "id", mode: VALUE, onMissing: PASS_NULL }] }
            ] }) { id state } } }"#
        }),
    )
    .await;
    assert_eq!(st1, StatusCode::OK, "case 1 submit: {b1}");
    let tid1 = b1["data"]["gap"]["submitTask"]["id"].as_str().unwrap();
    let res1 = poll_task_terminal(&app, tid1).await;
    assert_eq!(
        res1["data"]["gap"]["task"]["state"], "COMPLETED",
        "Bug 2 case 1 must complete when runtime value is non-null: {res1}"
    );
    assert_eq!(
        res1["data"]["gap"]["task"]["steps"][1]["result"]["order"]["sku"],
        "SKU-42"
    );

    // 2. `persistedOperationId` PASS_NULL with non-null runtime value -> COMPLETED
    let (st2, b2) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({
            "query": format!(
                r#"mutation {{ gap {{ submitTask(input: {{ strategy: DAG, steps: [
                    {{ id: "s1", gapql: "{{ seedId }}" }},
                    {{ id: "s2", dependsOn: ["s1"], persistedOperationId: "{order_pid}", bindings: [{{ fromStep: "s1", path: "/seedId", toVar: "id", mode: VALUE, onMissing: PASS_NULL }}] }}
                ] }}) {{ id state }} }} }}"#
            )
        }),
    )
    .await;
    assert_eq!(st2, StatusCode::OK, "case 2 submit: {b2}");
    let tid2 = b2["data"]["gap"]["submitTask"]["id"].as_str().unwrap();
    let res2 = poll_task_terminal(&app, tid2).await;
    assert_eq!(
        res2["data"]["gap"]["task"]["state"], "COMPLETED",
        "Bug 2 case 2 persistedOperationId must complete: {res2}"
    );

    // 3. Fragment spread `query($id: Int) { ...OrderFrag }` PASS_NULL with non-null runtime value -> COMPLETED
    let (st3, b3) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({
            "query": r#"mutation { gap { submitTask(input: { strategy: DAG, steps: [
                { id: "s1", gapql: "{ seedId }" },
                { id: "s2", dependsOn: ["s1"], gapql: "fragment OrderFrag on Query { order(id: $id) { id sku } } query($id: Int) { ...OrderFrag }", bindings: [{ fromStep: "s1", path: "/seedId", toVar: "id", mode: VALUE, onMissing: PASS_NULL }] }
            ] }) { id state } } }"#
        }),
    )
    .await;
    assert_eq!(st3, StatusCode::OK, "case 3 submit: {b3}");
    let tid3 = b3["data"]["gap"]["submitTask"]["id"].as_str().unwrap();
    let res3 = poll_task_terminal(&app, tid3).await;
    assert_eq!(
        res3["data"]["gap"]["task"]["state"], "COMPLETED",
        "Bug 2 case 3 fragment spread must complete: {res3}"
    );

    // 4. `null` runtime value passed to `Int!` MUST fail at runtime with `GAP_TYPE_MISMATCH` and 0 order calls
    order_calls.store(0, Ordering::SeqCst);
    *seed_val.lock().unwrap() = Value::Null;
    let (st4, b4) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({
            "query": r#"mutation { gap { submitTask(input: { strategy: DAG, steps: [
                { id: "s1", gapql: "{ seedId }" },
                { id: "s2", dependsOn: ["s1"], gapql: "query($id: Int) { order(id: $id) { id sku } }", bindings: [{ fromStep: "s1", path: "/seedId", toVar: "id", mode: VALUE, onMissing: PASS_NULL }] }
            ] }) { id state } } }"#
        }),
    )
    .await;
    assert_eq!(st4, StatusCode::OK, "case 4 submit: {b4}");
    let tid4 = b4["data"]["gap"]["submitTask"]["id"].as_str().unwrap();
    let res4 = poll_task_terminal(&app, tid4).await;
    assert_eq!(
        res4["data"]["gap"]["task"]["state"], "FAILED",
        "Bug 2 case 4 null runtime value must fail: {res4}"
    );
    assert_eq!(
        res4["data"]["gap"]["task"]["steps"][1]["error"]["code"], "GAP_TYPE_MISMATCH",
        "Bug 2 case 4 error code: {res4}"
    );
    assert_eq!(order_calls.load(Ordering::SeqCst), 0);

    // 5. `IRREVERSIBLE` mutation with PASS_NULL nullable bound var MUST suspend at `ApprovalGate` (`INPUT_REQUIRED`) then complete on approval
    *seed_val.lock().unwrap() = json!(42);
    risky_calls.store(0, Ordering::SeqCst);
    let (st5, b5) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({
            "query": r#"mutation { gap { submitTask(input: { strategy: DAG, steps: [
                { id: "s1", gapql: "{ seedId }" },
                { id: "s2", dependsOn: ["s1"], gapql: "mutation($id: Int) { riskyMutate(id: $id) { id sku } }", bindings: [{ fromStep: "s1", path: "/seedId", toVar: "id", mode: VALUE, onMissing: PASS_NULL }] }
            ] }) { id state } } }"#
        }),
    )
    .await;
    assert_eq!(st5, StatusCode::OK, "case 5 submit: {b5}");
    let tid5 = b5["data"]["gap"]["submitTask"]["id"].as_str().unwrap();
    let res5 = poll_task_terminal(&app, tid5).await;
    assert_eq!(
        res5["data"]["gap"]["task"]["state"], "INPUT_REQUIRED",
        "Bug 2 case 5 irreversible mutation must suspend for approval: {res5}"
    );
    assert_eq!(risky_calls.load(Ordering::SeqCst), 0);
    let app_id = res5["data"]["gap"]["task"]["pendingApproval"]["id"]
        .as_str()
        .expect("pendingApproval id")
        .to_owned();
    let (st_dec, b_dec) = post_json(
        &app,
        "/graphql",
        "key-approver",
        json!({
            "query": format!(
                r#"mutation {{ gap {{ decideApproval(taskId: "{tid5}", approvalId: "{app_id}", decision: APPROVE, note: "approved") {{ id state }} }} }}"#
            )
        }),
    )
    .await;
    assert_eq!(st_dec, StatusCode::OK, "decideApproval: {b_dec}");
    let res5_done = poll_task_terminal(&app, tid5).await;
    assert_eq!(
        res5_done["data"]["gap"]["task"]["state"], "COMPLETED",
        "Bug 2 case 5 after approval must complete: {res5_done}"
    );
    assert_eq!(risky_calls.load(Ordering::SeqCst), 1);

    // 6. `FOREACH_ITEM` with nullable `$id: Int` passed to `order(id: Int!)` executes cleanly when non-null
    *seed_val.lock().unwrap() = json!([10, 20]);
    let (st6, b6) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({
            "query": r#"mutation { gap { submitTask(input: { strategy: DAG, steps: [
                { id: "s1", gapql: "{ seedIds }" },
                { id: "s2", dependsOn: ["s1"], gapql: "query($id: Int) { order(id: $id) { id sku } }", bindings: [{ fromStep: "s1", path: "/seedIds/[*]", toVar: "id", mode: FOREACH_ITEM }] }
            ] }) { id state } } }"#
        }),
    )
    .await;
    assert_eq!(st6, StatusCode::OK, "case 6 submit: {b6}");
    let tid6 = b6["data"]["gap"]["submitTask"]["id"].as_str().unwrap();
    let res6 = poll_task_terminal(&app, tid6).await;
    assert_eq!(
        res6["data"]["gap"]["task"]["state"], "COMPLETED",
        "Bug 2 case 6 foreach non-null must complete: {res6}"
    );
}

// spec: INV-11, SEC-040, FLOW-002
#[tokio::test]
async fn r35_p2_bug3_mcp_run_pipeline_t0_binding_fail_and_fail_fast_skip_not_attributed_to_t2() {
    #[derive(Clone)]
    struct R35Bug3McpFactory;

    impl BranchFactory for R35Bug3McpFactory {
        fn build_branch<'a>(
            &'a self,
            _server_file: &'a ServerFile,
            _branch_index: usize,
            branch: &'a BranchSpec,
            _branch_uid: BranchUid,
        ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
            let bid = branch.id.as_str().to_owned();
            Box::pin(async move {
                if bid == "untrusted" {
                    let sdl = r#"
                        type Query {
                            t2Ping: String! @cost(weight: 1)
                            t2Echo(msg: String!): String! @cost(weight: 1)
                        }
                    "#;
                    let desc = ConnectorDescription {
                        connector_id: "untrusted".to_owned(),
                        connector_version: "1.0.0".to_owned(),
                        ngc_version: "gap/0.1".to_owned(),
                        protocol: ProtoProtocol::Grpc as i32,
                        spec_hash: "71".repeat(32),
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
                                name: "t2Ping".to_owned(),
                                kind: OpKind::Query as i32,
                                description: "t2Ping".to_owned(),
                                side_effect_hint: SideEffectHint::SeNone as i32,
                                idempotent_hint: true,
                                cost_weight: 1,
                                ..OperationDescriptor::default()
                            },
                            OperationDescriptor {
                                name: "t2Echo".to_owned(),
                                kind: OpKind::Query as i32,
                                description: "t2Echo".to_owned(),
                                side_effect_hint: SideEffectHint::SeNone as i32,
                                idempotent_hint: true,
                                cost_weight: 1,
                                ..OperationDescriptor::default()
                            },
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
                        .on_query(|_, _| {
                            let m = json!({ "value": "t2-pong" }).as_object().unwrap().clone();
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
                    return wrap_connector(&branch.id, conn).await;
                }

                let sdl = r#"
                    type Query {
                        ping: String! @cost(weight: 1)
                        echo(msg: String!): String! @cost(weight: 1)
                    }
                "#;
                let desc = ConnectorDescription {
                    connector_id: "trusted".to_owned(),
                    connector_version: "1.0.0".to_owned(),
                    ngc_version: "gap/0.1".to_owned(),
                    protocol: ProtoProtocol::Grpc as i32,
                    spec_hash: "72".repeat(32),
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
                            idempotent_hint: true,
                            cost_weight: 1,
                            ..OperationDescriptor::default()
                        },
                        OperationDescriptor {
                            name: "echo".to_owned(),
                            kind: OpKind::Query as i32,
                            description: "echo".to_owned(),
                            side_effect_hint: SideEffectHint::SeNone as i32,
                            idempotent_hint: true,
                            cost_weight: 1,
                            ..OperationDescriptor::default()
                        },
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
                    .on_query(|_, _| {
                        let m = json!({ "value": "t0-ok" }).as_object().unwrap().clone();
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
                wrap_connector(&branch.id, conn).await
            })
        }
    }

    let dir = TempDir::new().unwrap();
    let _spec = minimal_openapi_doc(dir.path());
    let policies_dir = setup_policies_dir(dir.path());
    std::fs::write(
        policies_dir.join("r35_bug3.cedar"),
        r#"
@id("permit-t2-ping-r35-b3")
permit (
    principal == Principal::"agent-op",
    action in [Action::"Discover", Action::"Execute"],
    resource == Operation::"untrusted.t2Ping"
);
@id("permit-t2-echo-r35-b3")
permit (
    principal == Principal::"agent-op",
    action in [Action::"Discover", Action::"Execute"],
    resource == Operation::"untrusted.t2Echo"
);
"#,
    )
    .unwrap();
    let sqlite_path = dir.path().join("state/gap.db");
    let hash_op = hex_encode(&blake3_hash(b"key-operator"));
    let toml_text = format!(
        r#"
profile = "dev"

[storage]
sqlite_path = "{}"

[security]
policy_dir = "{}"

[auth]
allow_anonymous = false

[[api_keys]]
id = "agent-op"
key_hash = "{hash_op}"
tenant = "default"
scopes = ["read:all", "mutate:run", "tasks:write"]

[[branches]]
id = "trusted"
protocol = "openapi"
trust = "T0"

[branches.openapi]
spec = "shop.openapi.json"
base_url = "https://trusted.mock.local"

[[branches]]
id = "untrusted"
protocol = "openapi"
trust = "T2"

[branches.openapi]
spec = "shop.openapi.json"
base_url = "https://untrusted.mock.local"
"#,
        sqlite_path.display(),
        policies_dir.display(),
    );
    let sf = load_server_file(dir.path(), &toml_text);
    let assembled = assemble_with_persisted_store(
        &sf,
        &R35Bug3McpFactory,
        Arc::new(gap_ql::InMemoryPersistedStore::new()),
    )
    .await
    .unwrap();
    let app = router(Arc::clone(&assembled.app_state));

    // Probe 2a: `seed` (T0) succeeds, `s0` (T0) fails on `onMissing: FAIL`, `s1` (T2) runs `t2Ping` (omitting `steps { id }`).
    let req_2a = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "gap_mutate",
            "_meta": {
                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "io.modelcontextprotocol/clientCapabilities": {},
                "gap": { "idempotencyKey": "idem-r35-2a" }
            },
            "arguments": {
                "idempotency_key": "idem-r35-2a",
                "query": r#"mutation { gap { runPipeline(input: { failFast: false, steps: [
                    { id: "seed", gapql: "{ ping }" },
                    { id: "s0", dependsOn: ["seed"], gapql: "query($m: String!) { echo(msg: $m) }", bindings: [{ fromStep: "seed", path: "/missing", toVar: "m", mode: VALUE, onMissing: FAIL }] },
                    { id: "s1", gapql: "{ t2Ping }" }
                ] }) { state steps { status errors { code message } } } } }"#
            }
        }
    });
    let (st_2a, b_2a) = post_mcp_json(
        &app,
        "key-operator",
        "tools/call",
        Some("gap_mutate"),
        req_2a,
    )
    .await;
    assert_eq!(st_2a, StatusCode::OK, "2a status: {b_2a}");
    let prov_2a = b_2a["result"]["structuredContent"]["extensions"]["gap"]["provenance"]
        .as_array()
        .expect("2a provenance");
    let text_2a = b_2a["result"]["content"][0]["text"].as_str().expect("text");
    assert!(
        prov_2a
            .iter()
            .any(|p| p["stepId"] == "s0" && p["trust"] == "T0"),
        "2a must record s0 T0 provenance: {prov_2a:?}"
    );
    assert!(
        !prov_2a.iter().any(|p| {
            let f = p["field"].as_str().unwrap_or("");
            f.contains("steps[0].errors")
                || f.contains("steps[1].errors")
                || f == "errors[0].message"
        }),
        "2a must NOT attribute T0 steps or gateway binding error to T2: prov={prov_2a:?} text={text_2a}"
    );

    // Probe 2c: `failFast: true` with `s0` (T2) succeeding, `s1` (T0) failing on `onMissing: FAIL`, `s2` (T0) `SKIPPED`.
    let req_2c = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "gap_mutate",
            "_meta": {
                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "io.modelcontextprotocol/clientCapabilities": {},
                "gap": { "idempotencyKey": "idem-r35-2c" }
            },
            "arguments": {
                "idempotency_key": "idem-r35-2c",
                "query": r#"mutation { gap { runPipeline(input: { failFast: true, steps: [
                    { id: "s0", gapql: "{ t2Ping }" },
                    { id: "s1", dependsOn: ["s0"], gapql: "query($m: String!) { echo(msg: $m) }", bindings: [{ fromStep: "s0", path: "/missing", toVar: "m", mode: VALUE, onMissing: FAIL }] },
                    { id: "s2", dependsOn: ["s0"], gapql: "{ ping }" }
                ] }) { state steps { status errors { code message } } } } }"#
            }
        }
    });
    let (st_2c, b_2c) = post_mcp_json(
        &app,
        "key-operator",
        "tools/call",
        Some("gap_mutate"),
        req_2c,
    )
    .await;
    assert_eq!(st_2c, StatusCode::OK, "2c status: {b_2c}");
    let prov_2c = b_2c["result"]["structuredContent"]["extensions"]["gap"]["provenance"]
        .as_array()
        .expect("2c provenance");
    let text_2c = b_2c["result"]["content"][0]["text"].as_str().expect("text");
    assert!(
        prov_2c
            .iter()
            .any(|p| p["stepId"] == "s1" && p["trust"] == "T0")
            && !prov_2c.iter().any(|p| p["stepId"] == "s2"),
        "2c must record s1 T0 provenance and exclude unexecuted SKIPPED s2 per REC-009: {prov_2c:?}"
    );
    assert!(
        !prov_2c.iter().any(|p| {
            let f = p["field"].as_str().unwrap_or("");
            f.contains("steps[1].errors")
                || f.contains("steps[2].errors")
                || f == "errors[0].message"
        }),
        "2c must NOT attribute T0 s1/s2 errors or gateway binding error to T2: prov={prov_2c:?} text={text_2c}"
    );

    // Probe 5A (MCP) & Probe 5B (AG-UI): `failFast: true` and `onMissing: SKIP` omitting `id` (and omitting BOTH `id` & `status`)
    // across both MCP and AG-UI, plus genuine T2 failing step alongside T0 step.
    let probe5a_mcp = json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {
            "name": "gap_mutate",
            "_meta": {
                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "io.modelcontextprotocol/clientCapabilities": {},
                "gap": { "idempotencyKey": "idem-r35-p5a-mcp" }
            },
            "arguments": {
                "idempotency_key": "idem-r35-p5a-mcp",
                "query": r#"mutation { gap { runPipeline(input: { failFast: true, steps: [
                    { id: "s0", gapql: "{ t2Ping }" },
                    { id: "s1", dependsOn: ["s0"], gapql: "query($m: String!) { echo(msg: $m) }", bindings: [{ fromStep: "s0", path: "/missing", toVar: "m", mode: VALUE, onMissing: FAIL }] },
                    { id: "s2", dependsOn: ["s0"], gapql: "{ ping }" }
                ] }) { state steps { errors { code message } } } } }"#
            }
        }
    });
    let (st_5a, b_5a) = post_mcp_json(
        &app,
        "key-operator",
        "tools/call",
        Some("gap_mutate"),
        probe5a_mcp,
    )
    .await;
    assert_eq!(st_5a, StatusCode::OK, "5a status: {b_5a}");
    let prov_5a = b_5a["result"]["structuredContent"]["extensions"]["gap"]["provenance"]
        .as_array()
        .expect("5a provenance");
    let text_5a = b_5a["result"]["content"][0]["text"].as_str().expect("text");
    assert!(
        prov_5a
            .iter()
            .any(|p| p["stepId"] == "s1" && p["trust"] == "T0")
            && !prov_5a.iter().any(|p| p["stepId"] == "s2"),
        "5a must preserve s1 T0 and keep SKIPPED s2 excluded per REC-009: {prov_5a:?}"
    );
    assert!(
        !prov_5a.iter().any(|p| {
            let f = p["field"].as_str().unwrap_or("");
            f.contains("steps[") || f == "errors[0].message"
        }) && !text_5a.contains("<gap:untrusted"),
        "5a MCP omitting id+status must NOT attribute T0 errors to T2: prov={prov_5a:?} text={text_5a}"
    );

    // Probe 5B & Probe 5A on AG-UI (`steps { status errors }` and `steps { errors }`)
    for (label, query) in [
        (
            "agui_ff_with_status",
            r#"mutation { gap { runPipeline(input: { failFast: true, steps: [
                { id: "s0", gapql: "{ t2Ping }" },
                { id: "s1", dependsOn: ["s0"], gapql: "query($m: String!) { echo(msg: $m) }", bindings: [{ fromStep: "s0", path: "/missing", toVar: "m", mode: VALUE, onMissing: FAIL }] },
                { id: "s2", dependsOn: ["s0"], gapql: "{ ping }" }
            ] }) { state steps { status errors { code message } } } } }"#,
        ),
        (
            "agui_ff_omit_status_and_id",
            r#"mutation { gap { runPipeline(input: { failFast: true, steps: [
                { id: "s0", gapql: "{ t2Ping }" },
                { id: "s1", dependsOn: ["s0"], gapql: "query($m: String!) { echo(msg: $m) }", bindings: [{ fromStep: "s0", path: "/missing", toVar: "m", mode: VALUE, onMissing: FAIL }] },
                { id: "s2", dependsOn: ["s0"], gapql: "{ ping }" }
            ] }) { state steps { errors { code message } } } } }"#,
        ),
        (
            "agui_on_missing_skip_omit_status_and_id",
            r#"mutation { gap { runPipeline(input: { failFast: false, steps: [
                { id: "s0", gapql: "{ t2Ping }" },
                { id: "s1", dependsOn: ["s0"], gapql: "query($m: String!) { echo(msg: $m) }", bindings: [{ fromStep: "s0", path: "/missing", toVar: "m", mode: VALUE, onMissing: SKIP }] },
                { id: "s2", dependsOn: ["s0"], gapql: "query($m: String!) { echo(msg: $m) }", bindings: [{ fromStep: "s0", path: "/missing", toVar: "m", mode: VALUE, onMissing: FAIL }] }
            ] }) { state steps { errors { code message } } } } }"#,
        ),
    ] {
        let (agui_st, agui_bytes) = post_raw_bytes(
            &app,
            "/ag-ui",
            "key-operator",
            json!({
                "threadId": format!("th-{label}"),
                "runId": format!("r-{label}"),
                "forwardedProps": {
                    "gapql": {
                        "query": query,
                        "extensions": { "gap": { "idempotencyKey": format!("idem-{label}") } }
                    }
                }
            }),
        )
        .await;
        assert_eq!(agui_st, StatusCode::OK, "{label} status");
        let sse = String::from_utf8_lossy(&agui_bytes);
        assert!(
            !sse.contains("<gap:untrusted"),
            "{label}: T0 errors and SKIPPED [] must NOT be wrapped as T2 in AG-UI SSE: {sse}"
        );
    }

    // Genuine T2 failing step alongside T0 step (`s0(T0)`, `s1(T2 FAILED onMissing: FAIL)`, `s2(T0 SKIPPED)`) omitting `id` and `status`:
    // both MCP and AG-UI MUST still wrap `s1` step error & top-level error as T2!
    let t2_fail_query = r#"mutation { gap { runPipeline(input: { failFast: true, steps: [
        { id: "s0", gapql: "{ ping }" },
        { id: "s1", dependsOn: ["s0"], gapql: "query($m: String!) { t2Echo(msg: $m) }", bindings: [{ fromStep: "s0", path: "/missing", toVar: "m", mode: VALUE, onMissing: FAIL }] },
        { id: "s2", dependsOn: ["s0"], gapql: "{ ping }" }
    ] }) { state steps { errors { code message } } } } }"#;
    let (st_t2m, b_t2m) = post_mcp_json(
        &app,
        "key-operator",
        "tools/call",
        Some("gap_mutate"),
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "gap_mutate",
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                    "io.modelcontextprotocol/clientCapabilities": {},
                    "gap": { "idempotencyKey": "idem-r35-t2-fail-mcp" }
                },
                "arguments": {
                    "idempotency_key": "idem-r35-t2-fail-mcp",
                    "query": t2_fail_query
                }
            }
        }),
    )
    .await;
    assert_eq!(st_t2m, StatusCode::OK, "t2 fail mcp status: {b_t2m}");
    let prov_t2m = b_t2m["result"]["structuredContent"]["extensions"]["gap"]["provenance"]
        .as_array()
        .expect("t2m provenance");
    let text_t2m = b_t2m["result"]["content"][0]["text"]
        .as_str()
        .expect("text");
    assert!(
        prov_t2m
            .iter()
            .any(|p| p["field"] == "gap.runPipeline.steps[1].errors" && p["trust"] == "T2")
            && prov_t2m
                .iter()
                .any(|p| p["field"] == "errors[0].message" && p["trust"] == "T2"),
        "MCP genuine T2 failing step must record T2 provenance on steps[1].errors and errors[0].message: {prov_t2m:?}"
    );
    assert!(
        text_t2m.contains("<gap:untrusted source=\"untrusted/untrusted.t2Echo\">"),
        "MCP genuine T2 failing step must wrap errors as T2: {text_t2m}"
    );

    let (st_t2a, bytes_t2a) = post_raw_bytes(
        &app,
        "/ag-ui",
        "key-operator",
        json!({
            "threadId": "th-t2-fail",
            "runId": "r-t2-fail",
            "forwardedProps": {
                "gapql": {
                    "query": t2_fail_query,
                    "extensions": { "gap": { "idempotencyKey": "idem-r35-t2-fail-agui" } }
                }
            }
        }),
    )
    .await;
    assert_eq!(st_t2a, StatusCode::OK, "t2 fail agui status");
    let sse_t2a = String::from_utf8_lossy(&bytes_t2a);
    let mut tcr_t2a = String::new();
    let mut tmc_t2a = String::new();
    for line in sse_t2a.lines() {
        let Some(payload) = line.strip_prefix("data: ") else {
            continue;
        };
        if let Ok(ev) = serde_json::from_str::<Value>(payload) {
            match ev["type"].as_str() {
                Some("TOOL_CALL_RESULT") => {
                    if let Some(c) = ev["content"].as_str() {
                        tcr_t2a.push_str(c);
                    }
                }
                Some("TEXT_MESSAGE_CONTENT") => {
                    if let Some(d) = ev["delta"].as_str() {
                        tmc_t2a.push_str(d);
                    }
                }
                _ => {}
            }
        }
    }
    for (kind, txt) in [
        ("TOOL_CALL_RESULT", tcr_t2a.as_str()),
        ("TEXT_MESSAGE_CONTENT", tmc_t2a.as_str()),
    ] {
        assert_eq!(
            txt.matches("<gap:untrusted source=\"untrusted/untrusted.t2Echo\">")
                .count(),
            2,
            "AG-UI {kind} genuine T2 failing step must wrap steps[1].errors and errors[0].message: {txt}"
        );
        assert_eq!(
            txt.matches("</gap:untrusted>").count(),
            2,
            "AG-UI {kind} tags must balance: {txt}"
        );
    }
}

// spec: FED-001, FED-002, OPS-002, SEC-040
#[tokio::test]
async fn fed_001_fed_002_ops_002_sec_040_dual_gap_server_https_mtls_federation_and_vault_refs() {
    use gap_core::config::{PeerMtlsConfig, SecretRef};
    use gap_ngc_peer::security::PeerMtlsMaterial;
    use gap_ngc_sdk::connector::CallScope;
    use gap_proto::ngc::v1::SketchRequest;
    use gap_sec::vault::Redactor;
    use gap_server::assemble::assemble_default;
    use gap_server::run::{Shutdown, serve_dual_stack_with_shutdown};
    use gap_server::runtime_m8::ServerFileVaultAdapter;
    use gap_transport::{Http3TlsConfig, ServeOptions, TcpTlsConfig, serve_tls};

    let dir = TempDir::new().unwrap();
    let policies_dir = setup_policies_dir(dir.path());
    fs::write(
        policies_dir.join("02_permit_federation_r37.cedar"),
        r#"
@id("permit-all-r37-fed")
permit (
    principal,
    action in [Action::"Discover", Action::"Execute", Action::"Mutate"],
    resource
) when {
    principal.tenant == resource.tenant
};
"#,
    )
    .unwrap();

    // Generate dev TLS PEM pair for localhost/127.0.0.1 and persist with 0600 permissions.
    let (cert_pem, key_pem) =
        Http3TlsConfig::self_signed_pem_for_dev(&["localhost".to_owned(), "127.0.0.1".to_owned()])
            .expect("generate dev TLS PEM pair");
    let ca_path = dir.path().join("ca.pem");
    let srv_cert_path = dir.path().join("srv.crt");
    let srv_key_path = dir.path().join("srv.key");
    let cli_cert_path = dir.path().join("cli.crt");
    let cli_key_path = dir.path().join("cli.key");
    let bad_perm_path = dir.path().join("bad_perm.key");

    for (p, content) in [
        (&ca_path, cert_pem.as_bytes()),
        (&srv_cert_path, cert_pem.as_bytes()),
        (&srv_key_path, key_pem.as_bytes()),
        (&cli_cert_path, cert_pem.as_bytes()),
        (&cli_key_path, key_pem.as_bytes()),
        (&bad_perm_path, key_pem.as_bytes()),
    ] {
        fs::write(p, content).unwrap();
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        for p in [
            &ca_path,
            &srv_cert_path,
            &srv_key_path,
            &cli_cert_path,
            &cli_key_path,
        ] {
            fs::set_permissions(p, fs::Permissions::from_mode(0o600)).unwrap();
        }
        fs::set_permissions(&bad_perm_path, fs::Permissions::from_mode(0o644)).unwrap();
    }

    // 1. Verify `ServerFileVaultAdapter` + `PeerMtlsMaterial::load_from_vault` resolves BOTH
    //    `file:///...` (0600) and `env://...` `SecretRef`s, while rejecting `0644` files (`SEC-040`).
    let dummy_toml = format!(
        r#"
profile = "dev"
[storage]
sqlite_path = "{}"
"#,
        dir.path().join("vault-check/gap.db").display()
    );
    let mut env_map = std::collections::BTreeMap::new();
    env_map.insert("R37_CA_PEM".to_owned(), cert_pem.clone());
    env_map.insert("R37_CLI_CERT".to_owned(), cert_pem.clone());
    env_map.insert("R37_CLI_KEY".to_owned(), key_pem.clone());
    let dummy_path = dir.path().join("vault-check.toml");
    fs::write(&dummy_path, &dummy_toml).unwrap();
    let sf_vault = ServerFile::load_with_env(&dummy_path, env_map.clone()).unwrap();
    let adapter = ServerFileVaultAdapter::new(&sf_vault);
    let redactor = Redactor::new();

    let file_mtls = PeerMtlsConfig {
        ca_cert_secret: Some(SecretRef::File {
            path: ca_path.display().to_string(),
        }),
        cert_secret: Some(SecretRef::File {
            path: cli_cert_path.display().to_string(),
        }),
        key_secret: Some(SecretRef::File {
            path: cli_key_path.display().to_string(),
        }),
        require_client_cert: true,
    };
    let loaded_file =
        PeerMtlsMaterial::load_from_vault(&adapter, &file_mtls, None, &redactor).unwrap();
    assert!(loaded_file.ca_cert.is_some());
    assert!(loaded_file.client_cert.is_some());
    assert!(loaded_file.client_key.is_some());

    let env_mtls = PeerMtlsConfig {
        ca_cert_secret: Some(SecretRef::Env {
            var: "R37_CA_PEM".to_owned(),
        }),
        cert_secret: Some(SecretRef::Env {
            var: "R37_CLI_CERT".to_owned(),
        }),
        key_secret: Some(SecretRef::Env {
            var: "R37_CLI_KEY".to_owned(),
        }),
        require_client_cert: true,
    };
    let loaded_env =
        PeerMtlsMaterial::load_from_vault(&adapter, &env_mtls, None, &redactor).unwrap();
    assert!(loaded_env.ca_cert.is_some());
    assert!(loaded_env.client_cert.is_some());
    assert!(loaded_env.client_key.is_some());

    #[cfg(unix)]
    {
        let bad_mtls = PeerMtlsConfig {
            ca_cert_secret: Some(SecretRef::File {
                path: ca_path.display().to_string(),
            }),
            cert_secret: Some(SecretRef::File {
                path: cli_cert_path.display().to_string(),
            }),
            key_secret: Some(SecretRef::File {
                path: bad_perm_path.display().to_string(),
            }),
            require_client_cert: true,
        };
        assert!(
            PeerMtlsMaterial::load_from_vault(&adapter, &bad_mtls, None, &redactor).is_err(),
            "0644 file:// key_secret must fail closed"
        );
    }

    // 2. Start an `https://` mTLS RFC 8693 STS server (`require_client_cert = true`).
    let sts_tls = TcpTlsConfig::from_pem(
        cert_pem.as_bytes(),
        key_pem.as_bytes(),
        Some(cert_pem.as_bytes()),
        true,
    )
    .expect("STS TcpTlsConfig");
    let sts_token = "r37-sts-federated-token";
    let sts_hash = hex_encode(&blake3_hash(sts_token.as_bytes()));
    let sts_app = Router::new().route(
        "/token",
        axum::routing::post(move || async move {
            axum::Json(json!({
                "access_token": sts_token,
                "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
                "token_type": "Bearer",
                "expires_in": 300,
                "scope": "read:all"
            }))
        }),
    );
    let sts_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sts_addr = sts_listener.local_addr().unwrap();
    let (sts_stop_tx, sts_stop_rx) = tokio::sync::oneshot::channel::<()>();
    let sts_task = tokio::spawn(async move {
        let _ = serve_tls(
            sts_listener,
            sts_app,
            async move {
                let _ = sts_stop_rx.await;
            },
            ServeOptions::default(),
            sts_tls,
        )
        .await;
    });

    // 3. Start Node B `gap-server` with live `serve_tls` (`require_client_cert = true`),
    //    `federation.inbound_enabled = true`, and `file:///` mTLS secrets.
    let node_b_dir = dir.path().join("node_b");
    fs::create_dir_all(&node_b_dir).unwrap();
    let _ = minimal_openapi_doc(&node_b_dir);
    let node_b_sqlite = node_b_dir.join("state/gap.db");
    let hash_op = hex_encode(&blake3_hash(b"key-operator"));
    let node_b_toml = format!(
        r#"
profile = "dev"

[gateway]
default_tenant = "default"

[storage]
sqlite_path = "{}"

[security]
policy_dir = "{}"

[auth]
allow_anonymous = false

[federation]
inbound_enabled = true
node_id = "node-b"

[federation.mtls]
require_client_cert = true
ca_cert_secret = "file://{}"
cert_secret = "file://{}"
key_secret = "file://{}"

[[api_keys]]
id = "federated-gw"
key_hash = "{sts_hash}"
tenant = "default"
scopes = ["read:all"]

[[branches]]
id = "shop"
protocol = "openapi"
trust = "T0"

[branches.openapi]
spec = "shop.openapi.json"
base_url = "https://shop.mock.local"
"#,
        node_b_sqlite.display(),
        policies_dir.display(),
        ca_path.display(),
        srv_cert_path.display(),
        srv_key_path.display(),
    );
    let sf_b = load_server_file(&node_b_dir, &node_b_toml);
    let mutated_b = Arc::new(Mutex::new(Vec::new()));
    let asm_b = assemble(
        &sf_b,
        &MockShopFactory {
            mutated: Arc::clone(&mutated_b),
        },
    )
    .await
    .expect("assemble Node B");
    assert!(
        asm_b.tcp_tls().is_some(),
        "Node B must configure TcpTlsConfig for inbound mTLS"
    );
    let b_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let b_addr = b_listener.local_addr().unwrap();
    let (b_sig_tx, b_sig_rx) = tokio::sync::mpsc::channel(2);
    let b_shutdown =
        Shutdown::with_signals(Arc::clone(&asm_b.draining), b_sig_rx, Arc::new(|_| {}));
    let b_task = tokio::spawn(async move {
        let _ = serve_dual_stack_with_shutdown(asm_b, b_listener, None, b_shutdown).await;
    });

    // 4. Exercise Node A (`assemble_default`) connecting to Node B over `https://` mTLS + `https://` STS
    //    using BOTH `transport = "http"` and `transport = "grpc"`, plus `file://` AND `env://` secrets!
    for (idx, (transport_kind, use_env_secrets)) in
        [("http", false), ("grpc", false), ("http", true)]
            .into_iter()
            .enumerate()
    {
        let node_a_dir = dir.path().join(format!("node_a_{idx}"));
        fs::create_dir_all(&node_a_dir).unwrap();
        let node_a_sqlite = node_a_dir.join("state/gap.db");
        let (ca_ref_str, cert_ref_str, key_ref_str) = if use_env_secrets {
            (
                "env://R37_CA_PEM".to_owned(),
                "env://R37_CLI_CERT".to_owned(),
                "env://R37_CLI_KEY".to_owned(),
            )
        } else {
            (
                format!("file://{}", ca_path.display()),
                format!("file://{}", cli_cert_path.display()),
                format!("file://{}", cli_key_path.display()),
            )
        };
        let node_a_toml = format!(
            r#"
profile = "dev"

[gateway]
default_tenant = "default"

[storage]
sqlite_path = "{}"

[security]
policy_dir = "{}"

[auth]
allow_anonymous = false

[federation]
inbound_enabled = false
node_id = "node-a-{idx}"

[federation.mtls]
require_client_cert = true
ca_cert_secret = "{ca_ref_str}"
cert_secret = "{cert_ref_str}"
key_secret = "{key_ref_str}"

[federation.token_exchange]
endpoint = "https://{sts_addr}/token"
client_id = "node-a-{idx}"

[[api_keys]]
id = "operator"
key_hash = "{hash_op}"
tenant = "default"
scopes = ["read:all"]

[[branches]]
id = "peer_b"
protocol = "peer"
trust = "T1"

[branches.peer]
endpoint = "https://{b_addr}"
transport = "{transport_kind}"
allow_insecure = true
needs_end_user_delegation = true
resource_indicator = "https://node-b.internal"
"#,
            node_a_sqlite.display(),
            policies_dir.display(),
        );
        let toml_a_path = node_a_dir.join("gap.toml");
        fs::write(&toml_a_path, &node_a_toml).unwrap();
        let sf_a = if use_env_secrets {
            ServerFile::load_with_env(&toml_a_path, env_map.clone()).unwrap()
        } else {
            ServerFile::load(&toml_a_path).unwrap()
        };

        // 4a. Startup Describe + assemble_default succeeds over live https:// mTLS + https:// STS.
        let asm_a = assemble_default(&sf_a).await.unwrap_or_else(|e| {
            panic!("assemble_default ({transport_kind}, env={use_env_secrets}) failed: {e}")
        });
        let app_a = router(Arc::clone(&asm_a.app_state));

        // 4b. Federated GraphQL Query executes end-to-end over https:// mTLS.
        let (q_st, q_body) = post_json(
            &app_a,
            "/graphql",
            "key-operator",
            json!({
                "query": "{ peer_b_shop_orders(first: 1) { id sku } }"
            }),
        )
        .await;
        assert_eq!(
            q_st,
            StatusCode::OK,
            "federated Query ({transport_kind}, env={use_env_secrets}) status={q_st} body={q_body}"
        );
        assert_eq!(
            q_body["data"]["peer_b_shop_orders"][0]["id"], "ord-101",
            "federated Query ({transport_kind}, env={use_env_secrets}) body={q_body}"
        );
        assert_eq!(
            q_body["data"]["peer_b_shop_orders"][0]["sku"], "sku-alpha",
            "federated Query ({transport_kind}, env={use_env_secrets}) body={q_body}"
        );

        // 4c. Sketch over https:// mTLS succeeds for both `http` and `grpc` via PeerConnector.
        let pcfg = gap_ngc_peer::PeerConnectorConfig::from_branch_spec(
            &gap_core::ids::BranchId::new("peer_b").unwrap(),
            &sf_a.config().branches[0].peer.clone().unwrap(),
            &sf_a.config().federation,
            gap_core::snapshot::TrustTier::T1,
        )
        .unwrap();
        let peer_tls = gap_net::TlsClientConfig::from_pem(
            cert_pem.as_bytes(),
            Some(cert_pem.as_bytes()),
            Some(key_pem.as_bytes()),
        )
        .unwrap();
        let sketch_req = SketchRequest {
            ctx: Some(gap_proto::ngc::v1::CallContext {
                request_id: format!("r37-sketch-{idx}"),
                tenant_id: "default".to_owned(),
                remaining_cost_units: 100,
                ..gap_proto::ngc::v1::CallContext::default()
            }),
            operation: "shop.orders".to_owned(),
            field_path: "id".to_owned(),
            arguments: None,
            bottom_k: 16,
            sample_size: 16,
            salt: vec![1_u8; 32],
        };
        let mut sketch_scope =
            CallScope::for_test(tokio::time::Instant::now() + std::time::Duration::from_secs(5));
        sketch_scope.tenant_id = "default".to_owned();
        sketch_scope
            .metadata
            .insert("authorization".to_owned(), format!("Bearer {sts_token}"));

        if transport_kind == "grpc" {
            let mut ep_policy =
                gap_ngc_peer::build_egress_policy(&pcfg.endpoint, true, &pcfg.egress_allow)
                    .unwrap();
            let guard = gap_sec::egress::EgressGuard::new(std::mem::take(&mut ep_policy));
            let pinned = gap_sec::egress::EgressGrpcAdapter::new(guard)
                .prepare_channel_target(&pcfg.endpoint)
                .unwrap();
            let origin_uri: axum::http::Uri =
                format!("https://{}", pinned.host_header).parse().unwrap();
            let tonic_ep =
                tonic::transport::Channel::from_shared(format!("http://{}", pinned.host_header))
                    .unwrap()
                    .origin(origin_uri);
            let pinned_c = pinned.clone();
            let tls_c = peer_tls.with_alpn(vec![b"h2".to_vec()]);
            let ch = tonic_ep
                .connect_with_connector(tower::service_fn(move |_: axum::http::Uri| {
                    let p = pinned_c.clone();
                    let t = tls_c.clone();
                    async move {
                        gap_net::connect_pinned_hyper_io(
                            &p,
                            Some(&t),
                            std::time::Duration::from_secs(5),
                        )
                        .await
                    }
                }))
                .await
                .expect("gRPC mTLS channel");
            let client = gap_ngc_sdk::grpc::GrpcClient::from_channel(ch);
            let s_resp = client
                .sketch_with_metadata(sketch_req, &sketch_scope.metadata)
                .await
                .expect("gRPC mTLS Sketch");
            assert!(
                !s_resp.bottom_k_hashes.is_empty(),
                "expected non-empty gRPC Sketch hashes: {s_resp:?}"
            );
        } else {
            use gap_ngc_peer::PeerTransport as _;
            let http_tp = gap_ngc_peer::HttpPeerTransport::from_config(&pcfg)
                .unwrap()
                .with_tls_config(peer_tls);
            let s_resp = http_tp
                .sketch(sketch_req, sketch_scope.metadata.clone(), &sketch_scope)
                .await
                .expect("HTTP mTLS Sketch");
            assert!(
                !s_resp.bottom_k_hashes.is_empty(),
                "expected non-empty HTTP Sketch hashes: {s_resp:?}"
            );
        }
    }

    let _ = b_sig_tx.send(()).await;
    let _ = sts_stop_tx.send(());
    let _ = tokio::time::timeout(std::time::Duration::from_secs(3), b_task).await;
    let _ = tokio::time::timeout(std::time::Duration::from_secs(3), sts_task).await;
}

// spec: GQL-051, FLOW-008, FLOW-009, FLOW-012, REC-009
#[tokio::test]
async fn wp_m8_18_validate_before_execute_rejects_mixed_and_invalid_mutations_with_zero_side_effects()
 {
    let dir = TempDir::new().unwrap();
    let policies_dir = setup_policies_dir(dir.path());
    let toml_text = build_server_toml(
        dir.path(),
        Some(&policies_dir),
        true,
        false,
        false,
        "T0",
        false,
    );
    let sf = load_server_file(dir.path(), &toml_text);
    let mutated = Arc::new(Mutex::new(Vec::<String>::new()));
    let assembled = assemble(
        &sf,
        &MockShopFactory {
            mutated: Arc::clone(&mutated),
        },
    )
    .await
    .expect("assemble server");
    let app = router(Arc::clone(&assembled.app_state));

    // 1. Mixed direct branch mutation (`createOrder`) + active `gap.runPipeline` (including via
    // GraphQL default variable `$skipDirect: Boolean! = false`) MUST be rejected BEFORE any
    // mutation executes (0 upstream calls).
    let (st_1, body_1) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({
            "query": r#"mutation($skipDirect: Boolean! = false) {
                createOrder(sku: "mixed-direct") @skip(if: $skipDirect) { id sku }
                gap {
                    runPipeline(input: {
                        steps: [{ id: "m0", gapql: "mutation { createOrder(sku: \"mixed-pipe\") { id sku } }" }]
                    }) { state partial steps { id status } }
                }
            }"#
        }),
    )
    .await;
    assert_eq!(st_1, StatusCode::UNPROCESSABLE_ENTITY, "case 1: {body_1}");
    assert_eq!(
        body_1["errors"][0]["extensions"]["code"], "GAP_UNSUPPORTED_FEATURE",
        "case 1: {body_1}"
    );
    assert!(
        mutated.lock().unwrap().is_empty(),
        "case 1 must execute 0 upstream mutations: {:?}",
        mutated.lock().unwrap()
    );

    // 2. Mixed direct branch mutation (`createOrder`) + `@skip(if: true) runPipeline` + active
    // `gap.submitTask` MUST be rejected BEFORE any mutation executes (0 upstream calls, 0 tasks).
    let (st_2, body_2) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({
            "query": r#"mutation {
                createOrder(sku: "direct-with-skipped-pipe") { id sku }
                gap {
                    runPipeline(input: {
                        steps: [{ id: "m0", gapql: "mutation { createOrder(sku: \"skipped-pipe\") { id sku } }" }]
                    }) @skip(if: true) { state }
                    submitTask(input: {
                        strategy: SINGLE
                        steps: [{ id: "t0", gapql: "mutation { createOrder(sku: \"task-step\") { id sku } }" }]
                    }) { id state }
                }
            }"#
        }),
    )
    .await;
    assert_eq!(st_2, StatusCode::UNPROCESSABLE_ENTITY, "case 2: {body_2}");
    assert_eq!(
        body_2["errors"][0]["extensions"]["code"], "GAP_UNSUPPORTED_FEATURE",
        "case 2: {body_2}"
    );
    assert!(
        mutated.lock().unwrap().is_empty(),
        "case 2 must execute 0 upstream mutations: {:?}",
        mutated.lock().unwrap()
    );

    // 3. Unauthorized caller on case 2 still receives `403 GAP_FORBIDDEN` BEFORE execution.
    let (st_3, body_3) = post_json(
        &app,
        "/graphql",
        "key-readonly",
        json!({
            "query": r#"mutation {
                createOrder(sku: "unauth-mixed") { id sku }
                gap {
                    runPipeline(input: {
                        steps: [{ id: "m0", gapql: "mutation { createOrder(sku: \"skipped\") { id sku } }" }]
                    }) @skip(if: true) { state }
                    submitTask(input: {
                        strategy: SINGLE
                        steps: [{ id: "t0", gapql: "{ orders(first: 1) { id } }" }]
                    }) { id state }
                }
            }"#
        }),
    )
    .await;
    assert_eq!(st_3, StatusCode::FORBIDDEN, "case 3: {body_3}");
    assert_eq!(
        body_3["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN",
        "case 3: {body_3}"
    );
    assert!(
        mutated.lock().unwrap().is_empty(),
        "case 3 must execute 0 upstream mutations: {:?}",
        mutated.lock().unwrap()
    );

    // 4. `gap.runPipeline` with conflicting `Idempotency-Key` header vs input MUST be rejected
    // BEFORE executing any pipeline mutation step (0 upstream calls).
    let req_4 = Request::builder()
        .method("POST")
        .uri("/graphql")
        .header(CONTENT_TYPE, "application/json")
        .header(AUTHORIZATION, "Bearer key-operator")
        .header("Idempotency-Key", "hdr-idem-wp-m8-18")
        .body(Body::from(
            serde_json::to_vec(&json!({
                "query": r#"mutation {
                    gap {
                        runPipeline(input: {
                            idempotencyKey: "input-idem-different"
                            steps: [{ id: "m0", gapql: "mutation { createOrder(sku: \"idem-conflict\") { id sku } }" }]
                        }) { state partial }
                    }
                }"#
            }))
            .unwrap(),
        ))
        .unwrap();
    let resp_4 = app.clone().oneshot(req_4).await.unwrap();
    let bytes_4 = axum::body::to_bytes(resp_4.into_body(), 4 * 1024 * 1024)
        .await
        .unwrap();
    let body_4: Value = serde_json::from_slice(&bytes_4).unwrap_or(Value::Null);
    assert_eq!(
        body_4["errors"][0]["extensions"]["code"], "GAP_IDEMPOTENCY_CONFLICT",
        "case 4: {body_4}"
    );
    assert_eq!(
        body_4["extensions"]["gap"]["partial"], false,
        "case 4: {body_4}"
    );
    assert!(
        mutated.lock().unwrap().is_empty(),
        "case 4 must execute 0 upstream mutations: {:?}",
        mutated.lock().unwrap()
    );

    // 5. Multi-subfield built-in mutation (`submitTask(strategy: SINGLE)` + invalid
    // `decideApproval(taskId: "not-a-uuid")`) MUST fail validation BEFORE executing `submitTask`
    // (0 upstream mutations, 0 created tasks, `extensions.gap.partial == false`).
    let (st_5, body_5) = post_json(
        &app,
        "/graphql",
        "key-admin",
        json!({
            "query": r#"mutation {
                gap {
                    t1: submitTask(input: {
                        strategy: SINGLE
                        steps: [{ id: "m0", gapql: "mutation { createOrder(sku: \"should-not-run\") { id sku } }" }]
                    }) { id state }
                    t2: decideApproval(
                        taskId: "not-a-valid-uuid"
                        approvalId: "appr-1"
                        decision: APPROVE
                    ) { id state }
                }
            }"#
        }),
    )
    .await;
    assert_eq!(st_5, StatusCode::OK, "case 5: {body_5}");
    assert!(
        body_5["data"]["gap"]["t1"].is_null(),
        "case 5 submitTask must NOT execute when sibling decideApproval fails validation: {body_5}"
    );
    assert!(
        body_5["data"]["gap"]["t2"].is_null(),
        "case 5 decideApproval must be null: {body_5}"
    );
    assert_eq!(
        body_5["errors"][0]["extensions"]["code"], "GAP_VALIDATION_ERROR",
        "case 5: {body_5}"
    );
    assert_eq!(
        body_5["extensions"]["gap"]["partial"], false,
        "case 5 all-null gap mutation response must have partial=false under GQL-051: {body_5}"
    );
    assert!(
        mutated.lock().unwrap().is_empty(),
        "case 5 must execute 0 upstream mutations: {:?}",
        mutated.lock().unwrap()
    );

    // Verify 0 tasks were persisted in the task store across all 5 rejected mutation requests.
    let (st_tasks, body_tasks) = post_json(
        &app,
        "/graphql",
        "key-admin",
        json!({ "query": "{ gap { tasks { nodes { id state } } } }" }),
    )
    .await;
    assert_eq!(st_tasks, StatusCode::OK, "tasks check: {body_tasks}");
    assert_eq!(
        body_tasks["data"]["gap"]["tasks"]["nodes"]
            .as_array()
            .map(Vec::len),
        Some(0),
        "rejected mutations must create 0 tasks: {body_tasks}"
    );

    // 6. Dev-mode (no policy store) MUST also reject case 2 before executing `createOrder`.
    let dev_dir = TempDir::new().unwrap();
    let dev_toml = build_server_toml(dev_dir.path(), None, true, false, false, "T0", false);
    let dev_sf = load_server_file(dev_dir.path(), &dev_toml);
    let dev_mutated = Arc::new(Mutex::new(Vec::<String>::new()));
    let dev_assembled = assemble(
        &dev_sf,
        &MockShopFactory {
            mutated: Arc::clone(&dev_mutated),
        },
    )
    .await
    .expect("assemble dev server");
    let dev_app = router(Arc::clone(&dev_assembled.app_state));
    let (st_6, body_6) = post_json(
        &dev_app,
        "/graphql",
        "key-operator",
        json!({
            "query": r#"mutation {
                createOrder(sku: "dev-direct-with-skipped-pipe") { id sku }
                gap {
                    runPipeline(input: {
                        steps: [{ id: "m0", gapql: "mutation { createOrder(sku: \"dev-pipe\") { id sku } }" }]
                    }) @skip(if: true) { state }
                    submitTask(input: {
                        strategy: SINGLE
                        steps: [{ id: "t0", gapql: "mutation { createOrder(sku: \"dev-task\") { id sku } }" }]
                    }) { id state }
                }
            }"#
        }),
    )
    .await;
    assert_eq!(st_6, StatusCode::UNPROCESSABLE_ENTITY, "case 6: {body_6}");
    assert_eq!(
        body_6["errors"][0]["extensions"]["code"], "GAP_UNSUPPORTED_FEATURE",
        "case 6: {body_6}"
    );
    assert!(
        dev_mutated.lock().unwrap().is_empty(),
        "case 6 dev-mode mixed mutation must execute 0 upstream mutations: {:?}",
        dev_mutated.lock().unwrap()
    );

    // 7. Pure `gap.pipeline` with zero populated step data (an all-skipped `{}` step plus a
    // failed step) MUST report `partial = false` in BOTH `data.gap.pipeline.partial` AND
    // `extensions.gap.partial` under the single canonical `GQL-051` rule (`ADR-035 §2`).
    let (st_7, body_7) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({
            "query": r#"query {
                gap {
                    pipeline(input: {
                        steps: [
                            { id: "empty", gapql: "query { orders(first: 1) @skip(if: true) { id } }" },
                            { id: "s1", dependsOn: ["empty"], gapql: "query($id: ID!) { order(id: $id) { id } }", bindings: [{ fromStep: "empty", path: "/missing", toVar: "id", mode: VALUE, onMissing: FAIL }] }
                        ]
                    }) { state partial steps { id status data } }
                }
            }"#
        }),
    )
    .await;
    assert_eq!(st_7, StatusCode::OK, "case 7: {body_7}");
    assert_eq!(
        body_7["data"]["gap"]["pipeline"]["steps"][1]["status"], "FAILED",
        "case 7: {body_7}"
    );
    assert_eq!(
        body_7["data"]["gap"]["pipeline"]["partial"], false,
        "case 7 empty-skipped + failed step has zero populated data -> pipeline.partial must be false: {body_7}"
    );
    assert_eq!(
        body_7["extensions"]["gap"]["partial"], false,
        "case 7 extensions.gap.partial must match canonical GQL-051 (false, not true on PipelineResult wrapper): {body_7}"
    );
}
