//! Integration tests for `m8_runtime` (`r32_to_r34_regressions`).

use crate::helpers::*;

// spec: FLOW-003, FLOW-004, GQL-002, SEC-022
#[tokio::test]
async fn r32_p2_bugs1_to_3_pipeline_list_depth_submit_task_coercion_and_operation_vars_http() {
    #[derive(Clone)]
    struct R32ShopFactory {
        calls: Arc<Mutex<Vec<(String, String)>>>,
    }
    impl BranchFactory for R32ShopFactory {
        fn build_branch<'a>(
            &'a self,
            _server_file: &'a ServerFile,
            _branch_index: usize,
            branch: &'a BranchSpec,
            _branch_uid: BranchUid,
        ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
            let calls = Arc::clone(&self.calls);
            let calls_mut = Arc::clone(&self.calls);
            Box::pin(async move {
                let sdl = r#"
type Order {
    id: ID!
    tags: [String!]! @cost(weight: 1, listSize: 5)
}
type Query {
    ping: String! @cost(weight: 1)
    echo(msg: String!): String! @cost(weight: 1)
    orders: [Order!]! @cost(weight: 2, listSize: 20)
    consumeScalar(tag: String!): String! @cost(weight: 1)
    consumeList(tags: [String!]!): String! @cost(weight: 1)
    secretEcho(msg: String!): String! @cost(weight: 1)
}
type Mutation {
    deleteOrder(id: ID!): Boolean! @cost(weight: 2) @sideEffect(level: IRREVERSIBLE)
}
"#;
                let desc = ConnectorDescription {
                    connector_id: branch.id.as_str().to_owned(),
                    connector_version: "1.0.0".to_owned(),
                    ngc_version: "gap/0.1".to_owned(),
                    protocol: ProtoProtocol::Grpc as i32,
                    spec_hash: "32".repeat(32),
                    capabilities: Some(Capabilities {
                        foreach_batch: true,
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
                        OperationDescriptor {
                            name: "orders".to_owned(),
                            kind: OpKind::Query as i32,
                            description: "orders".to_owned(),
                            side_effect_hint: SideEffectHint::SeNone as i32,
                            idempotent_hint: true,
                            cost_weight: 2,
                            ..OperationDescriptor::default()
                        },
                        OperationDescriptor {
                            name: "consumeScalar".to_owned(),
                            kind: OpKind::Query as i32,
                            description: "consumeScalar".to_owned(),
                            side_effect_hint: SideEffectHint::SeNone as i32,
                            idempotent_hint: true,
                            cost_weight: 1,
                            ..OperationDescriptor::default()
                        },
                        OperationDescriptor {
                            name: "consumeList".to_owned(),
                            kind: OpKind::Query as i32,
                            description: "consumeList".to_owned(),
                            side_effect_hint: SideEffectHint::SeNone as i32,
                            idempotent_hint: true,
                            cost_weight: 1,
                            ..OperationDescriptor::default()
                        },
                        OperationDescriptor {
                            name: "secretEcho".to_owned(),
                            kind: OpKind::Query as i32,
                            description: "secretEcho".to_owned(),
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
                            idempotent_hint: false,
                            cost_weight: 2,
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
                        let batch_count = req.foreach.len().max(1);
                        let mut chunks = Vec::new();
                        if req.foreach.is_empty() {
                            calls
                                .lock()
                                .unwrap()
                                .push((req.operation.clone(), format!("{:?}", req.arguments)));
                            if req.operation == "orders" {
                                let rows = vec![
                                    json_map_to_prost_struct(
                                        json!({ "id": "ord-1", "tags": ["t1", "t2"] })
                                            .as_object()
                                            .unwrap(),
                                    ),
                                    json_map_to_prost_struct(
                                        json!({ "id": "ord-2", "tags": ["t3"] })
                                            .as_object()
                                            .unwrap(),
                                    ),
                                ];
                                chunks.push(Ok(QueryResponse {
                                    chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                        foreach_index: 0,
                                        rows,
                                        last_for_index: true,
                                        error: None,
                                    })),
                                }));
                            } else if req.operation == "ping" {
                                let m = json!({ "value": "pong-r32" }).as_object().unwrap().clone();
                                chunks.push(Ok(QueryResponse {
                                    chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                        foreach_index: 0,
                                        rows: vec![json_map_to_prost_struct(&m)],
                                        last_for_index: true,
                                        error: None,
                                    })),
                                }));
                            } else if req.operation == "echo" {
                                let msg = req
                                    .arguments
                                    .as_ref()
                                    .and_then(|s| s.fields.get("msg"))
                                    .and_then(|v| match &v.kind {
                                        Some(prost_types::value::Kind::StringValue(s)) => {
                                            Some(s.clone())
                                        }
                                        _ => None,
                                    })
                                    .unwrap_or_default();
                                let m = json!({ "value": msg }).as_object().unwrap().clone();
                                chunks.push(Ok(QueryResponse {
                                    chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                        foreach_index: 0,
                                        rows: vec![json_map_to_prost_struct(&m)],
                                        last_for_index: true,
                                        error: None,
                                    })),
                                }));
                            } else {
                                let m = json!({ "value": "ok" }).as_object().unwrap().clone();
                                chunks.push(Ok(QueryResponse {
                                    chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                        foreach_index: 0,
                                        rows: vec![json_map_to_prost_struct(&m)],
                                        last_for_index: true,
                                        error: None,
                                    })),
                                }));
                            }
                        } else {
                            for (idx, item) in req.foreach.iter().enumerate() {
                                calls
                                    .lock()
                                    .unwrap()
                                    .push((req.operation.clone(), format!("{:?}", item.values)));
                                let m = json!({ "value": format!("batch-{idx}") })
                                    .as_object()
                                    .unwrap()
                                    .clone();
                                chunks.push(Ok(QueryResponse {
                                    chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                        foreach_index: u32::try_from(idx).unwrap_or(0),
                                        rows: vec![json_map_to_prost_struct(&m)],
                                        last_for_index: true,
                                        error: None,
                                    })),
                                }));
                            }
                        }
                        chunks.push(Ok(QueryResponse {
                            chunk: Some(query_response::Chunk::Complete(Complete {
                                upstream_calls: u32::try_from(batch_count).unwrap_or(1),
                                ..Complete::default()
                            })),
                        }));
                        Ok(Box::pin(stream::iter(chunks)))
                    })
                    .on_mutate(move |req, _| {
                        calls_mut
                            .lock()
                            .unwrap()
                            .push((req.operation.clone(), format!("{:?}", req.arguments)));
                        Ok(gap_proto::ngc::v1::MutateResponse {
                            outcome: gap_proto::ngc::v1::MutationOutcome::OutcomeApplied as i32,
                            was_replayed: false,
                            result: Some(json_map_to_prost_struct(
                                json!({ "value": true }).as_object().unwrap(),
                            )),
                            error: None,
                            dry_run_report: None,
                            compensation_token: String::new(),
                        })
                    });
                wrap_connector(&branch.id, conn).await
            })
        }
    }

    let dir = TempDir::new().unwrap();
    let _spec = minimal_openapi_doc(dir.path());
    let policies_dir = setup_policies_dir(dir.path());
    std::fs::write(
        policies_dir.join("r32_forbid.cedar"),
        r#"
@id("forbid-delete-order-r32")
forbid (
    principal == Principal::"agent-op",
    action in [Action::"Discover", Action::"Execute", Action::"Mutate"],
    resource == Operation::"shop.deleteOrder"
);
@id("forbid-secret-echo-r32")
forbid (
    principal == Principal::"agent-op",
    action in [Action::"Discover", Action::"Execute"],
    resource == Operation::"shop.secretEcho"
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
"#,
        sqlite_path.display(),
        policies_dir.display(),
    );
    let sf = load_server_file(dir.path(), &toml_text);
    let calls = Arc::new(Mutex::new(Vec::new()));
    let assembled = assemble_with_persisted_store(
        &sf,
        &R32ShopFactory {
            calls: Arc::clone(&calls),
        },
        Arc::new(gap_ql::InMemoryPersistedStore::new()),
    )
    .await
    .unwrap();
    let app = router(Arc::clone(&assembled.app_state));

    async fn poll_task(app: &axum::Router, tid: &str) -> Value {
        for _ in 0..80 {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            let (_, b) = post_json(
                app,
                "/graphql",
                "key-operator",
                json!({
                    "query": format!(
                        r#"{{ gap {{ task(id: "{tid}") {{ id state error {{ code message }} steps {{ id state result error {{ code message }} }} }} }} }}"#
                    )
                }),
            )
            .await;
            let st = b["data"]["gap"]["task"]["state"].as_str().unwrap_or("");
            if matches!(st, "COMPLETED" | "FAILED" | "CANCELED" | "INPUT_REQUIRED") {
                return b;
            }
        }
        panic!("task {tid} timed out");
    }

    // Bug 1 — Probe A1 (GapQuery.pipeline FOREACH_ITEM /orders/[*]/tags -> Gapql $tag: String!) -> 422, 0 calls
    calls.lock().unwrap().clear();
    let (st_a1, b_a1) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({
            "query": r#"query { gap { pipeline(input: { steps: [
                { id: "s1", gapql: "{ orders { id tags } }" },
                { id: "s2", dependsOn: ["s1"], gapql: "query($tag: String!) { consumeScalar(tag: $tag) }", bindings: [{ fromStep: "s1", path: "/orders/[*]/tags", toVar: "tag", mode: FOREACH_ITEM }] }
            ] }) { state steps { id status } } } }"#
        }),
    )
    .await;
    assert_eq!(st_a1, StatusCode::UNPROCESSABLE_ENTITY, "A1 body={b_a1}");
    assert_eq!(b_a1["errors"][0]["extensions"]["code"], "GAP_TYPE_MISMATCH");
    assert!(calls.lock().unwrap().is_empty(), "A1 must make 0 calls");

    // Probe A6a (GapQuery.pipeline FOREACH_ITEM /orders/[*]/tags -> Operation shop.consumeScalar) -> 422, 0 calls
    calls.lock().unwrap().clear();
    let (st_a6a, b_a6a) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({
            "query": r#"query { gap { pipeline(input: { steps: [
                { id: "s1", gapql: "{ orders { id tags } }" },
                { id: "s2", dependsOn: ["s1"], operation: "shop.consumeScalar", bindings: [{ fromStep: "s1", path: "/orders/[*]/tags", toVar: "tag", mode: FOREACH_ITEM }] }
            ] }) { state } } }"#
        }),
    )
    .await;
    assert_eq!(st_a6a, StatusCode::UNPROCESSABLE_ENTITY, "A6a body={b_a6a}");
    assert_eq!(
        b_a6a["errors"][0]["extensions"]["code"],
        "GAP_TYPE_MISMATCH"
    );
    assert!(calls.lock().unwrap().is_empty(), "A6a must make 0 calls");

    // Probe A3 (GapQuery.pipeline VALUE /orders/[*]/tags -> 1D $tags: [String!]!) -> 422, 0 calls
    calls.lock().unwrap().clear();
    let (st_a3, b_a3) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({
            "query": r#"query { gap { pipeline(input: { steps: [
                { id: "s1", gapql: "{ orders { id tags } }" },
                { id: "s2", dependsOn: ["s1"], gapql: "query($tags: [String!]!) { consumeList(tags: $tags) }", bindings: [{ fromStep: "s1", path: "/orders/[*]/tags", toVar: "tags", mode: VALUE }] }
            ] }) { state } } }"#
        }),
    )
    .await;
    assert_eq!(st_a3, StatusCode::UNPROCESSABLE_ENTITY, "A3 body={b_a3}");
    assert_eq!(b_a3["errors"][0]["extensions"]["code"], "GAP_TYPE_MISMATCH");
    assert!(calls.lock().unwrap().is_empty(), "A3 must make 0 calls");

    // Probe A2 & A6b (GapQuery.pipeline FOREACH_ITEM /orders/[*]/tags -> $tags: [String!]!) -> 200 COMPLETED
    for (label, target) in [
        (
            "A2",
            r#"gapql: "query($tags: [String!]!) { consumeList(tags: $tags) }""#,
        ),
        ("A6b", r#"operation: "shop.consumeList""#),
    ] {
        calls.lock().unwrap().clear();
        let (st, b) = post_json(
            &app,
            "/graphql",
            "key-operator",
            json!({
                "query": format!(
                    r#"query {{ gap {{ pipeline(input: {{ steps: [
                        {{ id: "s1", gapql: "{{ orders {{ id tags }} }}" }},
                        {{ id: "s2", dependsOn: ["s1"], {target}, bindings: [{{ fromStep: "s1", path: "/orders/[*]/tags", toVar: "tags", mode: FOREACH_ITEM }}] }}
                    ] }}) {{ state steps {{ id status data }} }} }} }}"#
                )
            }),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{label} body={b}");
        assert_eq!(
            b["data"]["gap"]["pipeline"]["state"], "COMPLETED",
            "{label} body={b}"
        );
    }

    // Probe A4 (submitTask FOREACH_ITEM /orders/[*]/tags -> $tag: String!) -> 422 GAP_TYPE_MISMATCH, 0 calls
    calls.lock().unwrap().clear();
    let (st_a4, b_a4) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({
            "query": r#"mutation { gap { submitTask(input: { strategy: DAG, steps: [
                { id: "s1", gapql: "{ orders { id tags } }" },
                { id: "s2", dependsOn: ["s1"], gapql: "query($tag: String!) { consumeScalar(tag: $tag) }", bindings: [{ fromStep: "s1", path: "/orders/[*]/tags", toVar: "tag", mode: FOREACH_ITEM }] }
            ] }) { id state } } }"#
        }),
    )
    .await;
    assert_eq!(st_a4, StatusCode::UNPROCESSABLE_ENTITY, "A4 body={b_a4}");
    assert_eq!(b_a4["errors"][0]["extensions"]["code"], "GAP_TYPE_MISMATCH");
    assert!(calls.lock().unwrap().is_empty(), "A4 must make 0 calls");

    // Probe A5 (submitTask FOREACH_ITEM /orders/[*]/tags -> $tags: [String!]!) -> 200 COMPLETED
    calls.lock().unwrap().clear();
    let (st_a5, b_a5) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({
            "query": r#"mutation { gap { submitTask(input: { strategy: DAG, steps: [
                { id: "s1", gapql: "{ orders { id tags } }" },
                { id: "s2", dependsOn: ["s1"], gapql: "query($tags: [String!]!) { consumeList(tags: $tags) }", bindings: [{ fromStep: "s1", path: "/orders/[*]/tags", toVar: "tags", mode: FOREACH_ITEM }] }
            ] }) { id state } } }"#
        }),
    )
    .await;
    assert_eq!(st_a5, StatusCode::OK, "A5 body={b_a5}");
    let tid_a5 = b_a5["data"]["gap"]["submitTask"]["id"].as_str().unwrap();
    let settled_a5 = poll_task(&app, tid_a5).await;
    assert_eq!(
        settled_a5["data"]["gap"]["task"]["state"], "COMPLETED",
        "A5 settled={settled_a5}"
    );

    // Bug 2 — Probe B1 (submitTask single-object steps) -> 200 COMPLETED
    calls.lock().unwrap().clear();
    let (st_b1, b_b1) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({
            "query": r#"mutation { gap { submitTask(input: { strategy: DAG, steps: { id: "s1", operation: "shop.ping" } }) { id state } } }"#
        }),
    )
    .await;
    assert_eq!(st_b1, StatusCode::OK, "B1 body={b_b1}");
    let tid_b1 = b_b1["data"]["gap"]["submitTask"]["id"].as_str().unwrap();
    let settled_b1 = poll_task(&app, tid_b1).await;
    assert_eq!(
        settled_b1["data"]["gap"]["task"]["state"], "COMPLETED",
        "B1 settled={settled_b1}"
    );

    // Probe B1b (submitTask single-object steps targeting Cedar-forbidden shop.deleteOrder) -> 403 GAP_FORBIDDEN
    calls.lock().unwrap().clear();
    for vars_clause in [
        r#"variables: { id: "1" }"#,
        r#"variables: { bogus: "evil" }"#,
    ] {
        let (st_b1b, b_b1b) = post_json(
            &app,
            "/graphql",
            "key-operator",
            json!({
                "query": format!(
                    r#"mutation {{ gap {{ submitTask(input: {{ strategy: DAG, steps: {{ id: "s1", operation: "shop.deleteOrder", {vars_clause} }} }}) {{ id state }} }} }}"#
                )
            }),
        )
        .await;
        assert_eq!(
            st_b1b,
            StatusCode::FORBIDDEN,
            "B1b ({vars_clause}) body={b_b1b}"
        );
        assert_eq!(b_b1b["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN");
        assert!(calls.lock().unwrap().is_empty());
    }

    // Probe B1c (submitTask single-object bindings & single-scalar dependsOn) -> delivers ord-1 to echo (200 COMPLETED)
    calls.lock().unwrap().clear();
    let (st_b1c, b_b1c) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({
            "query": r#"mutation { gap { submitTask(input: { strategy: DAG, steps: [
                { id: "s1", gapql: "{ orders { id } }" },
                { id: "s2", dependsOn: "s1", operation: "shop.echo", bindings: { fromStep: "s1", path: "/orders/0/id", toVar: "msg", mode: VALUE } }
            ] }) { id state } } }"#
        }),
    )
    .await;
    assert_eq!(st_b1c, StatusCode::OK, "B1c body={b_b1c}");
    let tid_b1c = b_b1c["data"]["gap"]["submitTask"]["id"].as_str().unwrap();
    let settled_b1c = poll_task(&app, tid_b1c).await;
    assert_eq!(
        settled_b1c["data"]["gap"]["task"]["state"], "COMPLETED",
        "B1c settled={settled_b1c}"
    );
    assert_eq!(
        settled_b1c["data"]["gap"]["task"]["steps"][1]["result"]["echo"], "ord-1",
        "B1c step 2 result={settled_b1c}"
    );

    // Bug 3 — Probes B2, B2c, B2d on submitTask Operation step.variables -> 422 upfront, 0 calls
    for (label, vars_part, expected_code) in [
        (
            "B2",
            r#", variables: { msg: 12345, bogusArg: "evil" }"#,
            "GAP_VALIDATION_ERROR",
        ),
        (
            "B2c",
            r#", variables: { msg: "hello", bogusArg: "evil" }"#,
            "GAP_VALIDATION_ERROR",
        ),
        ("B2d", "", "GAP_TYPE_MISMATCH"),
    ] {
        calls.lock().unwrap().clear();
        let (st, b) = post_json(
            &app,
            "/graphql",
            "key-operator",
            json!({
                "query": format!(
                    r#"mutation {{ gap {{ submitTask(input: {{ strategy: DAG, steps: [{{ id: "s1", operation: "shop.echo"{vars_part} }}] }}) {{ id state }} }} }}"#
                )
            }),
        )
        .await;
        assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{label} body={b}");
        assert_eq!(
            b["errors"][0]["extensions"]["code"], expected_code,
            "{label} body={b}"
        );
        assert!(
            calls.lock().unwrap().is_empty(),
            "{label} must make 0 calls"
        );
    }

    // Step-0 403 GAP_FORBIDDEN precedence on hidden query operation (shop.secretEcho) even with invalid vars or bad binding
    calls.lock().unwrap().clear();
    let (st_hidden_op, b_hidden_op) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({
            "query": r#"mutation { gap { submitTask(input: { strategy: DAG, steps: [
                { id: "s1", gapql: "{ orders { id tags } }" },
                { id: "s2", dependsOn: ["s1"], operation: "shop.secretEcho", variables: { bogus: "evil" }, bindings: [{ fromStep: "s1", path: "/orders/[*]/tags", toVar: "msg", mode: FOREACH_ITEM }] }
            ] }) { id state } } }"#
        }),
    )
    .await;
    assert_eq!(
        st_hidden_op,
        StatusCode::FORBIDDEN,
        "hidden op body={b_hidden_op}"
    );
    assert_eq!(
        b_hidden_op["errors"][0]["extensions"]["code"],
        "GAP_FORBIDDEN"
    );
    assert!(calls.lock().unwrap().is_empty());
}

// spec: FLOW-003, FLOW-004, GQL-002, TM-10, GQL-062, SEC-023
#[tokio::test]
async fn r33_p2_bug1_and_bug2_submit_task_gapql_persisted_step_vars_and_hidden_op_anti_oracle() {
    #[derive(Clone)]
    struct R33ShopFactory {
        calls: Arc<Mutex<Vec<(String, String)>>>,
    }

    impl BranchFactory for R33ShopFactory {
        fn build_branch<'a>(
            &'a self,
            _server_file: &'a ServerFile,
            _branch_index: usize,
            branch: &'a BranchSpec,
            _branch_uid: BranchUid,
        ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
            let calls = Arc::clone(&self.calls);
            Box::pin(async move {
                let sdl = r#"
                    type Order {
                        id: ID!
                        tags: [String!]! @cost(weight: 1, listSize: 5)
                    }
                    type Query {
                        ping: String! @cost(weight: 1)
                        orders: [Order!]! @cost(weight: 2, listSize: 20)
                        orderById(id: Int!, limit: Int = 1): Order @cost(weight: 1)
                        consumeScalar(tag: String!): String! @cost(weight: 1)
                        secretEcho(msg: String!): String! @cost(weight: 1)
                    }
                "#;
                let desc = ConnectorDescription {
                    connector_id: branch.id.as_str().to_owned(),
                    connector_version: "1.0.0".to_owned(),
                    ngc_version: "gap/0.1".to_owned(),
                    protocol: ProtoProtocol::Grpc as i32,
                    spec_hash: "33".repeat(32),
                    capabilities: Some(Capabilities {
                        foreach_batch: true,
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
                            name: "ping".to_owned(),
                            kind: OpKind::Query as i32,
                            description: "ping".to_owned(),
                            side_effect_hint: SideEffectHint::SeNone as i32,
                            idempotent_hint: true,
                            cost_weight: 1,
                            ..OperationDescriptor::default()
                        },
                        OperationDescriptor {
                            name: "orders".to_owned(),
                            kind: OpKind::Query as i32,
                            description: "orders".to_owned(),
                            side_effect_hint: SideEffectHint::SeNone as i32,
                            idempotent_hint: true,
                            cost_weight: 1,
                            ..OperationDescriptor::default()
                        },
                        OperationDescriptor {
                            name: "orderById".to_owned(),
                            kind: OpKind::Query as i32,
                            description: "orderById".to_owned(),
                            side_effect_hint: SideEffectHint::SeNone as i32,
                            idempotent_hint: true,
                            cost_weight: 1,
                            ..OperationDescriptor::default()
                        },
                        OperationDescriptor {
                            name: "consumeScalar".to_owned(),
                            kind: OpKind::Query as i32,
                            description: "consumeScalar".to_owned(),
                            side_effect_hint: SideEffectHint::SeNone as i32,
                            idempotent_hint: true,
                            cost_weight: 1,
                            ..OperationDescriptor::default()
                        },
                        OperationDescriptor {
                            name: "secretEcho".to_owned(),
                            kind: OpKind::Query as i32,
                            description: "secretEcho".to_owned(),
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
                    .on_query(move |req, _| {
                        calls
                            .lock()
                            .unwrap()
                            .push((req.operation.clone(), format!("{:?}", req.arguments)));
                        let m = json!({ "value": "pong-r33" }).as_object().unwrap().clone();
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
        policies_dir.join("r33_forbid.cedar"),
        r#"
@id("forbid-secret-echo-r33")
forbid (
    principal == Principal::"agent-op",
    action in [Action::"Discover", Action::"Execute"],
    resource == Operation::"shop.secretEcho"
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
"#,
        sqlite_path.display(),
        policies_dir.display(),
    );
    let sf = load_server_file(dir.path(), &toml_text);
    let mut store = gap_ql::InMemoryPersistedStore::new();
    let order_pid = store.register("query($id: Int!) { orderById(id: $id) { id } }");
    let ping_pid = store.register("{ ping }");
    let secret_pid = store.register("query($msg: String!) { secretEcho(msg: $msg) }");
    let mixed_bound_pid = store.register(
        "query($id: Int!, $tag: String!) { orderById(id: $id) { id } consumeScalar(tag: $tag) }",
    );

    let calls = Arc::new(Mutex::new(Vec::new()));
    let assembled = assemble_with_persisted_store(
        &sf,
        &R33ShopFactory {
            calls: Arc::clone(&calls),
        },
        Arc::new(store),
    )
    .await
    .unwrap();
    let app = router(Arc::clone(&assembled.app_state));

    // Bug 1: submitTask `gapql` & `persistedOperationId` reject invalid/missing/scalar step.variables upfront (422, 0 upstream calls).
    let bug1_cases = [
        (
            "gapql_wrong_type",
            r#"mutation { gap { submitTask(input: { strategy: DAG, steps: [
                { id: "s1", operation: "shop.ping" },
                { id: "s2", dependsOn: ["s1"], gapql: "query($id: Int!) { orderById(id: $id) { id } }", variables: { id: "not-an-int" } }
            ] }) { id state } } }"#.to_owned(),
        ),
        (
            "gapql_missing_required",
            r#"mutation { gap { submitTask(input: { strategy: DAG, steps: [
                { id: "s1", operation: "shop.ping" },
                { id: "s2", dependsOn: ["s1"], gapql: "query($id: Int!) { orderById(id: $id) { id } }" }
            ] }) { id state } } }"#.to_owned(),
        ),
        (
            "gapql_scalar_variables",
            r#"mutation { gap { submitTask(input: { strategy: DAG, steps: [
                { id: "s1", gapql: "{ ping }", variables: "not-an-object" }
            ] }) { id state } } }"#.to_owned(),
        ),
        (
            "gapql_bound_plus_bad_non_bound",
            r#"mutation { gap { submitTask(input: { strategy: DAG, steps: [
                { id: "s1", operation: "shop.ping" },
                { id: "s2", dependsOn: ["s1"], gapql: "query($id: Int!, $tag: String!) { orderById(id: $id) { id } consumeScalar(tag: $tag) }", variables: { id: "not-an-int" }, bindings: [{ fromStep: "s1", path: "/ping", toVar: "tag", mode: VALUE }] }
            ] }) { id state } } }"#.to_owned(),
        ),
        (
            "persisted_wrong_type",
            format!(
                r#"mutation {{ gap {{ submitTask(input: {{ strategy: DAG, steps: [
                    {{ id: "s1", operation: "shop.ping" }},
                    {{ id: "s2", dependsOn: ["s1"], persistedOperationId: "{order_pid}", variables: {{ id: "not-an-int" }} }}
                ] }}) {{ id state }} }} }}"#
            ),
        ),
        (
            "persisted_missing_required",
            format!(
                r#"mutation {{ gap {{ submitTask(input: {{ strategy: DAG, steps: [
                    {{ id: "s1", operation: "shop.ping" }},
                    {{ id: "s2", dependsOn: ["s1"], persistedOperationId: "{order_pid}" }}
                ] }}) {{ id state }} }} }}"#
            ),
        ),
        (
            "persisted_scalar_variables",
            format!(
                r#"mutation {{ gap {{ submitTask(input: {{ strategy: DAG, steps: [
                    {{ id: "s1", persistedOperationId: "{ping_pid}", variables: "not-an-object" }}
                ] }}) {{ id state }} }} }}"#
            ),
        ),
        (
            "persisted_bound_plus_missing_non_bound",
            format!(
                r#"mutation {{ gap {{ submitTask(input: {{ strategy: DAG, steps: [
                    {{ id: "s1", operation: "shop.ping" }},
                    {{ id: "s2", dependsOn: ["s1"], persistedOperationId: "{mixed_bound_pid}", bindings: [{{ fromStep: "s1", path: "/ping", toVar: "tag", mode: VALUE }}] }}
                ] }}) {{ id state }} }} }}"#
            ),
        ),
    ];

    for (label, query) in bug1_cases {
        calls.lock().unwrap().clear();
        let (st, b) = post_json(&app, "/graphql", "key-operator", json!({ "query": query })).await;
        assert_eq!(
            st,
            StatusCode::UNPROCESSABLE_ENTITY,
            "Bug 1 {label} must reject upfront with 422: {b}"
        );
        assert_eq!(
            b["errors"][0]["extensions"]["code"], "GAP_TYPE_MISMATCH",
            "Bug 1 {label} error code: {b}"
        );
        assert!(
            calls.lock().unwrap().is_empty(),
            "Bug 1 {label} must make 0 upstream calls, got {:?}",
            *calls.lock().unwrap()
        );
    }

    // Bug 2: submitTask persistedOperationId (and gapql) targeting Cedar-forbidden shop.secretEcho
    // must return uniform 403 GAP_FORBIDDEN ("access denied") for valid bindings, mismatched bindings,
    // undeclared toVar, and invalid step.variables, with zero `$msg` / `String!` leakage.
    let bug2_cases = [
        (
            "pid_valid_binding",
            format!(
                r#"mutation {{ gap {{ submitTask(input: {{ strategy: DAG, steps: [
                    {{ id: "s1", gapql: "{{ ping }}" }},
                    {{ id: "s2", dependsOn: ["s1"], persistedOperationId: "{secret_pid}", bindings: [{{ fromStep: "s1", path: "/ping", toVar: "msg", mode: VALUE }}] }}
                ] }}) {{ id state }} }} }}"#
            ),
        ),
        (
            "pid_mismatched_binding",
            format!(
                r#"mutation {{ gap {{ submitTask(input: {{ strategy: DAG, steps: [
                    {{ id: "s1", gapql: "{{ orders {{ id tags }} }}" }},
                    {{ id: "s2", dependsOn: ["s1"], persistedOperationId: "{secret_pid}", bindings: [{{ fromStep: "s1", path: "/orders/[*]/tags", toVar: "msg", mode: FOREACH_ITEM }}] }}
                ] }}) {{ id state }} }} }}"#
            ),
        ),
        (
            "pid_undeclared_tovar",
            format!(
                r#"mutation {{ gap {{ submitTask(input: {{ strategy: DAG, steps: [
                    {{ id: "s1", gapql: "{{ ping }}" }},
                    {{ id: "s2", dependsOn: ["s1"], persistedOperationId: "{secret_pid}", bindings: [{{ fromStep: "s1", path: "/ping", toVar: "wrongVar", mode: VALUE }}] }}
                ] }}) {{ id state }} }} }}"#
            ),
        ),
        (
            "pid_bad_variables_type",
            format!(
                r#"mutation {{ gap {{ submitTask(input: {{ strategy: DAG, steps: [
                    {{ id: "s1", persistedOperationId: "{secret_pid}", variables: {{ msg: 123 }} }}
                ] }}) {{ id state }} }} }}"#
            ),
        ),
        (
            "pid_scalar_variables",
            format!(
                r#"mutation {{ gap {{ submitTask(input: {{ strategy: DAG, steps: [
                    {{ id: "s1", persistedOperationId: "{secret_pid}", variables: "not-an-object" }}
                ] }}) {{ id state }} }} }}"#
            ),
        ),
        (
            "pid_missing_variables",
            format!(
                r#"mutation {{ gap {{ submitTask(input: {{ strategy: DAG, steps: [
                    {{ id: "s1", persistedOperationId: "{secret_pid}" }}
                ] }}) {{ id state }} }} }}"#
            ),
        ),
        (
            "gapql_mismatched_binding",
            r#"mutation { gap { submitTask(input: { strategy: DAG, steps: [
                { id: "s1", gapql: "{ orders { id tags } }" },
                { id: "s2", dependsOn: ["s1"], gapql: "query($msg: String!) { secretEcho(msg: $msg) }", bindings: [{ fromStep: "s1", path: "/orders/[*]/tags", toVar: "msg", mode: FOREACH_ITEM }] }
            ] }) { id state } } }"#.to_owned(),
        ),
        (
            "gapql_bad_variables",
            r#"mutation { gap { submitTask(input: { strategy: DAG, steps: [
                { id: "s1", gapql: "query($msg: String!) { secretEcho(msg: $msg) }", variables: { msg: 123 } }
            ] }) { id state } } }"#.to_owned(),
        ),
    ];

    for (label, query) in bug2_cases {
        calls.lock().unwrap().clear();
        let (st, b) = post_json(&app, "/graphql", "key-operator", json!({ "query": query })).await;
        let raw = serde_json::to_string(&b).unwrap();
        assert_eq!(
            st,
            StatusCode::FORBIDDEN,
            "Bug 2 {label} must return uniform 403 GAP_FORBIDDEN: {raw}"
        );
        assert_eq!(b["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN");
        assert_eq!(b["errors"][0]["message"], "access denied");
        assert!(
            !raw.contains("$msg") && !raw.contains("String!") && !raw.contains("secretEcho"),
            "Bug 2 {label} leaked hidden signature: {raw}"
        );
        assert!(
            calls.lock().unwrap().is_empty(),
            "Bug 2 {label} must make 0 upstream calls"
        );
    }
}

// spec: SEC-021, SEC-084, GQL-062
#[tokio::test]
async fn r34_p2_bug1_submit_task_discover_permitted_execute_forbidden_anti_oracle() {
    #[derive(Clone)]
    struct R34Bug1Factory {
        calls: Arc<Mutex<Vec<(String, String)>>>,
    }

    impl BranchFactory for R34Bug1Factory {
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
                        input VectorSearchInput {
                            space: String!
                            vector: [Float!]!
                            topK: Int!
                        }
                        type VectorHit { id: ID! score: Float! }
                        type Query {
                            searchVectors(input: VectorSearchInput!): [VectorHit!]! @cost(weight: 1)
                        }
                    "#;
                    let desc = ConnectorDescription {
                        connector_id: "vec".to_owned(),
                        connector_version: "1.0.0".to_owned(),
                        ngc_version: "gap/0.1".to_owned(),
                        protocol: ProtoProtocol::Grpc as i32,
                        spec_hash: "41".repeat(32),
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
                    let conn = MockConnector::new().on_describe(move |_, _| {
                        Ok(DescribeResponse {
                            description: Some(desc.clone()),
                            ..DescribeResponse::default()
                        })
                    });
                    return wrap_connector(&branch.id, conn).await;
                }

                let sdl = r#"
                    type Order { id: ID! tags: [String!]! }
                    type Query {
                        ping: String! @cost(weight: 1)
                        secretEcho(msg: String!): String! @cost(weight: 1)
                    }
                    type Mutation {
                        secretMutate(sku: String!): String! @sideEffect(level: REVERSIBLE) @cost(weight: 1)
                    }
                "#;
                let desc = ConnectorDescription {
                    connector_id: branch.id.as_str().to_owned(),
                    connector_version: "1.0.0".to_owned(),
                    ngc_version: "gap/0.1".to_owned(),
                    protocol: ProtoProtocol::Grpc as i32,
                    spec_hash: "42".repeat(32),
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
                            name: "secretEcho".to_owned(),
                            kind: OpKind::Query as i32,
                            description: "secretEcho".to_owned(),
                            side_effect_hint: SideEffectHint::SeNone as i32,
                            idempotent_hint: true,
                            cost_weight: 1,
                            ..OperationDescriptor::default()
                        },
                        OperationDescriptor {
                            name: "secretMutate".to_owned(),
                            kind: OpKind::Mutation as i32,
                            description: "secretMutate".to_owned(),
                            side_effect_hint: SideEffectHint::SeReversible as i32,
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
                        calls
                            .lock()
                            .unwrap()
                            .push((req.operation.clone(), format!("{:?}", req.arguments)));
                        let m = json!({ "value": "pong-r34" }).as_object().unwrap().clone();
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
    // Discover is PERMITTED on all three targets, while Execute / Mutate / EmbeddingSpace are FORBIDDEN.
    std::fs::write(
        policies_dir.join("r34_bug1.cedar"),
        r#"
@id("permit-discover-r34")
permit (
    principal == Principal::"agent-op",
    action == Action::"Discover",
    resource
) when {
    principal.tenant == resource.tenant
};
@id("forbid-exec-secret-echo-r34")
forbid (
    principal == Principal::"agent-op",
    action == Action::"Execute",
    resource == Operation::"shop.secretEcho"
);
@id("forbid-mut-secret-mutate-r34")
forbid (
    principal == Principal::"agent-op",
    action == Action::"Mutate",
    resource == Operation::"shop.secretMutate"
);
@id("forbid-vec-space-r34")
forbid (
    principal == Principal::"agent-op",
    action in [Action::"Execute", Action::"Mutate"],
    resource == EmbeddingSpace::"secret_space"
);
@id("forbid-submit-task-no-tasks-r34")
forbid (
    principal == Principal::"agent-no-submit",
    action == Action::"SubmitTask",
    resource
);
"#,
    )
    .unwrap();
    let sqlite_path = dir.path().join("state/gap.db");
    let hash_op = hex_encode(&blake3_hash(b"key-operator"));
    let hash_no_sub = hex_encode(&blake3_hash(b"key-no-submit"));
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
id = "agent-no-submit"
key_hash = "{hash_no_sub}"
tenant = "default"
scopes = ["read:all", "mutate:run"]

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
    let secret_pid = store.register("query($msg: String!) { secretEcho(msg: $msg) }");
    let secret_mut_pid = store.register("mutation($sku: String!) { secretMutate(sku: $sku) }");
    let vec_pid = store
        .register("query($inp: VectorSearchInput!) { searchVectors(input: $inp) { id score } }");

    let calls = Arc::new(Mutex::new(Vec::new()));
    let assembled = assemble_with_persisted_store(
        &sf,
        &R34Bug1Factory {
            calls: Arc::clone(&calls),
        },
        Arc::new(store),
    )
    .await
    .unwrap();
    let app = router(Arc::clone(&assembled.app_state));

    let cases: Vec<(&str, &str, String)> = vec![
        // persistedOperationId with Discover permitted & Execute forbidden
        (
            "pid_missing_vars",
            "key-operator",
            format!(
                r#"mutation {{ gap {{ submitTask(input: {{ strategy: DAG, steps: [{{ id: "s1", persistedOperationId: "{secret_pid}", variables: {{}} }}] }}) {{ id state }} }} }}"#
            ),
        ),
        (
            "pid_wrong_var_type",
            "key-operator",
            format!(
                r#"mutation {{ gap {{ submitTask(input: {{ strategy: DAG, steps: [{{ id: "s1", persistedOperationId: "{secret_pid}", variables: {{ msg: 123 }} }}] }}) {{ id state }} }} }}"#
            ),
        ),
        (
            "pid_scalar_vars",
            "key-operator",
            format!(
                r#"mutation {{ gap {{ submitTask(input: {{ strategy: DAG, steps: [{{ id: "s1", persistedOperationId: "{secret_pid}", variables: "bad" }}] }}) {{ id state }} }} }}"#
            ),
        ),
        (
            "pid_undeclared_tovar",
            "key-operator",
            format!(
                r#"mutation {{ gap {{ submitTask(input: {{ strategy: DAG, steps: [
                    {{ id: "s0", operation: "shop.ping" }},
                    {{ id: "s1", dependsOn: ["s0"], persistedOperationId: "{secret_pid}", bindings: [{{ fromStep: "s0", path: "/ping", toVar: "undeclaredVar", mode: VALUE }}] }}
                ] }}) {{ id state }} }} }}"#
            ),
        ),
        (
            "pid_valid_vars",
            "key-operator",
            format!(
                r#"mutation {{ gap {{ submitTask(input: {{ strategy: DAG, steps: [{{ id: "s1", persistedOperationId: "{secret_pid}", variables: {{ msg: "hi" }} }}] }}) {{ id state }} }} }}"#
            ),
        ),
        // gapql with Discover permitted & Execute forbidden
        (
            "gapql_missing_vars",
            "key-operator",
            r#"mutation { gap { submitTask(input: { strategy: DAG, steps: [{ id: "s1", gapql: "query($msg: String!) { secretEcho(msg: $msg) }", variables: {} }] }) { id state } } }"#.to_owned(),
        ),
        (
            "gapql_wrong_var_type",
            "key-operator",
            r#"mutation { gap { submitTask(input: { strategy: DAG, steps: [{ id: "s1", gapql: "query($msg: String!) { secretEcho(msg: $msg) }", variables: { msg: 123 } }] }) { id state } } }"#.to_owned(),
        ),
        (
            "gapql_undeclared_tovar",
            "key-operator",
            r#"mutation { gap { submitTask(input: { strategy: DAG, steps: [
                { id: "s0", operation: "shop.ping" },
                { id: "s1", dependsOn: ["s0"], gapql: "query($msg: String!) { secretEcho(msg: $msg) }", bindings: [{ fromStep: "s0", path: "/ping", toVar: "undeclaredVar", mode: VALUE }] }
            ] }) { id state } } }"#.to_owned(),
        ),
        // operation with Discover permitted & Execute forbidden
        (
            "op_missing_vars",
            "key-operator",
            r#"mutation { gap { submitTask(input: { strategy: DAG, steps: [{ id: "s1", operation: "shop.secretEcho", variables: {} }] }) { id state } } }"#.to_owned(),
        ),
        (
            "op_wrong_var_type",
            "key-operator",
            r#"mutation { gap { submitTask(input: { strategy: DAG, steps: [{ id: "s1", operation: "shop.secretEcho", variables: { msg: 123 } }] }) { id state } } }"#.to_owned(),
        ),
        (
            "op_undeclared_tovar",
            "key-operator",
            r#"mutation { gap { submitTask(input: { strategy: DAG, steps: [
                { id: "s0", operation: "shop.ping" },
                { id: "s1", dependsOn: ["s0"], operation: "shop.secretEcho", bindings: [{ fromStep: "s0", path: "/ping", toVar: "undeclaredVar", mode: VALUE }] }
            ] }) { id state } } }"#.to_owned(),
        ),
        (
            "op_valid_vars",
            "key-operator",
            r#"mutation { gap { submitTask(input: { strategy: DAG, steps: [{ id: "s1", operation: "shop.secretEcho", variables: { msg: "hi" } }] }) { id state } } }"#.to_owned(),
        ),
        // Mutate forbidden while Discover permitted
        (
            "mut_pid_missing_vars",
            "key-operator",
            format!(
                r#"mutation {{ gap {{ submitTask(input: {{ strategy: DAG, steps: [{{ id: "s1", persistedOperationId: "{secret_mut_pid}", variables: {{}} }}] }}) {{ id state }} }} }}"#
            ),
        ),
        (
            "mut_op_wrong_var_type",
            "key-operator",
            r#"mutation { gap { submitTask(input: { strategy: DAG, steps: [{ id: "s1", operation: "shop.secretMutate", variables: { sku: 999 } }] }) { id state } } }"#.to_owned(),
        ),
        // EmbeddingSpace forbidden while Discover permitted
        (
            "vec_pid_undeclared_tovar",
            "key-operator",
            format!(
                r#"mutation {{ gap {{ submitTask(input: {{ strategy: DAG, steps: [
                    {{ id: "s0", operation: "shop.ping" }},
                    {{ id: "s1", dependsOn: ["s0"], persistedOperationId: "{vec_pid}", variables: {{ inp: {{ space: "secret_space", vector: [0.1], topK: 1 }} }}, bindings: [{{ fromStep: "s0", path: "/ping", toVar: "undeclaredVar", mode: VALUE }}] }}
                ] }}) {{ id state }} }} }}"#
            ),
        ),
        // SubmitTask itself forbidden on visible operation with invalid vars
        (
            "submit_task_forbidden_bad_vars",
            "key-no-submit",
            format!(
                r#"mutation {{ gap {{ submitTask(input: {{ strategy: DAG, steps: [{{ id: "s1", persistedOperationId: "{secret_pid}", variables: {{ msg: 123 }} }}] }}) {{ id state }} }} }}"#
            ),
        ),
    ];

    for (label, api_key, query) in cases {
        calls.lock().unwrap().clear();
        let (st, b) = post_json(&app, "/graphql", api_key, json!({ "query": query })).await;
        let raw = serde_json::to_string(&b).unwrap();
        assert_eq!(
            st,
            StatusCode::FORBIDDEN,
            "Bug 1 {label} must return uniform 403 GAP_FORBIDDEN: {raw}"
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
            !raw.contains("$msg")
                && !raw.contains("$sku")
                && !raw.contains("String!")
                && !raw.contains("undeclaredVar")
                && !raw.contains("secretEcho")
                && !raw.contains("secretMutate"),
            "Bug 1 {label} leaked forbidden info: {raw}"
        );
        assert!(
            calls.lock().unwrap().is_empty(),
            "Bug 1 {label} must make 0 upstream calls"
        );
    }
}

// spec: FLOW-003, FLOW-004, GQL-002
#[tokio::test]
async fn r34_p2_bug2_submit_task_non_bound_ast_type_mismatch_rejected_with_bound_vars() {
    #[derive(Clone)]
    struct R34Bug2Factory {
        calls: Arc<Mutex<Vec<(String, String)>>>,
    }

    impl BranchFactory for R34Bug2Factory {
        fn build_branch<'a>(
            &'a self,
            _server_file: &'a ServerFile,
            _branch_index: usize,
            branch: &'a BranchSpec,
            _branch_uid: BranchUid,
        ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
            let calls = Arc::clone(&self.calls);
            Box::pin(async move {
                let sdl = r#"
                    type Order { id: Int! sku: String! }
                    input OrderFilterInput { minId: Int! }
                    type Query {
                        ping: String! @cost(weight: 1)
                        orderById(id: Int!): Order @cost(weight: 1)
                        orderByFilter(filter: OrderFilterInput!): Order @cost(weight: 1)
                        flagCheck(flag: Boolean!): String! @cost(weight: 1)
                    }
                "#;
                let desc = ConnectorDescription {
                    connector_id: branch.id.as_str().to_owned(),
                    connector_version: "1.0.0".to_owned(),
                    ngc_version: "gap/0.1".to_owned(),
                    protocol: ProtoProtocol::Grpc as i32,
                    spec_hash: "43".repeat(32),
                    capabilities: Some(Capabilities::default()),
                    limits: Some(Limits {
                        max_batch_size: 16,
                        max_in_flight: 16,
                        max_page_size: 100,
                        default_timeout_ms: 10_000,
                        max_response_bytes: 1_048_576,
                    }),
                    schema_sdl: sdl.to_owned(),
                    operations: ["ping", "orderById", "orderByFilter", "flagCheck"]
                        .into_iter()
                        .map(|n| OperationDescriptor {
                            name: n.to_owned(),
                            kind: OpKind::Query as i32,
                            description: n.to_owned(),
                            side_effect_hint: SideEffectHint::SeNone as i32,
                            idempotent_hint: true,
                            cost_weight: 1,
                            ..OperationDescriptor::default()
                        })
                        .collect(),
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
                        calls
                            .lock()
                            .unwrap()
                            .push((req.operation.clone(), format!("{:?}", req.arguments)));
                        let row = if req.operation.ends_with("orderById") {
                            json!({ "id": 1, "sku": "sku-1" })
                        } else if req.operation.ends_with("flagCheck") {
                            json!({ "value": "flag-ok" })
                        } else {
                            json!({ "value": "pong" })
                        };
                        let m = row.as_object().unwrap().clone();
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
"#,
        sqlite_path.display(),
        policies_dir.display(),
    );
    let sf = load_server_file(dir.path(), &toml_text);
    let mut store = gap_ql::InMemoryPersistedStore::new();
    let bad_arg_pid = store.register(
        "query($id: String!, $flag: Boolean) { orderById(id: $id) { id } flagCheck(flag: $flag) }",
    );
    let bad_input_pid = store.register(
        "query($minId: String!, $flag: Boolean) { orderByFilter(filter: { minId: $minId }) { id } flagCheck(flag: $flag) }",
    );
    let ok_pid = store.register(
        "query($id: Int!, $flag: Boolean) { orderById(id: $id) { id } flagCheck(flag: $flag) }",
    );

    let calls = Arc::new(Mutex::new(Vec::new()));
    let assembled = assemble_with_persisted_store(
        &sf,
        &R34Bug2Factory {
            calls: Arc::clone(&calls),
        },
        Arc::new(store),
    )
    .await
    .unwrap();
    let app = router(Arc::clone(&assembled.app_state));

    let bad_cases = [
        (
            "gapql_non_bound_arg_type_mismatch",
            r#"mutation { gap { submitTask(input: { strategy: DAG, steps: [
                { id: "s1", operation: "shop.ping" },
                { id: "s2", dependsOn: ["s1"], gapql: "query($id: String!, $flag: Boolean) { orderById(id: $id) { id } flagCheck(flag: $flag) }", variables: { id: "abc" }, bindings: [{ fromStep: "s1", path: "/missing", toVar: "flag", mode: VALUE, onMissing: PASS_NULL }] }
            ] }) { id state } } }"#.to_owned(),
        ),
        (
            "pid_non_bound_arg_type_mismatch",
            format!(
                r#"mutation {{ gap {{ submitTask(input: {{ strategy: DAG, steps: [
                    {{ id: "s1", operation: "shop.ping" }},
                    {{ id: "s2", dependsOn: ["s1"], persistedOperationId: "{bad_arg_pid}", variables: {{ id: "abc" }}, bindings: [{{ fromStep: "s1", path: "/missing", toVar: "flag", mode: VALUE, onMissing: PASS_NULL }}] }}
                ] }}) {{ id state }} }} }}"#
            ),
        ),
        (
            "gapql_non_bound_input_obj_type_mismatch",
            r#"mutation { gap { submitTask(input: { strategy: DAG, steps: [
                { id: "s1", operation: "shop.ping" },
                { id: "s2", dependsOn: ["s1"], gapql: "query($minId: String!, $flag: Boolean) { orderByFilter(filter: { minId: $minId }) { id } flagCheck(flag: $flag) }", variables: { minId: "abc" }, bindings: [{ fromStep: "s1", path: "/missing", toVar: "flag", mode: VALUE, onMissing: PASS_NULL }] }
            ] }) { id state } } }"#.to_owned(),
        ),
        (
            "pid_non_bound_input_obj_type_mismatch",
            format!(
                r#"mutation {{ gap {{ submitTask(input: {{ strategy: DAG, steps: [
                    {{ id: "s1", operation: "shop.ping" }},
                    {{ id: "s2", dependsOn: ["s1"], persistedOperationId: "{bad_input_pid}", variables: {{ minId: "abc" }}, bindings: [{{ fromStep: "s1", path: "/missing", toVar: "flag", mode: VALUE, onMissing: PASS_NULL }}] }}
                ] }}) {{ id state }} }} }}"#
            ),
        ),
    ];

    for (label, query) in bad_cases {
        calls.lock().unwrap().clear();
        let (st, b) = post_json(&app, "/graphql", "key-operator", json!({ "query": query })).await;
        assert_eq!(
            st,
            StatusCode::UNPROCESSABLE_ENTITY,
            "Bug 2 {label} must reject upfront with 422: {b}"
        );
        assert_eq!(
            b["errors"][0]["extensions"]["code"], "GAP_TYPE_MISMATCH",
            "Bug 2 {label} code: {b}"
        );
        assert!(
            calls.lock().unwrap().is_empty(),
            "Bug 2 {label} must make 0 upstream calls, got {:?}",
            *calls.lock().unwrap()
        );
    }

    // Positive control: nullable bound `$flag: Boolean` into `flagCheck(flag: Boolean!)` with valid non-bound `$id: Int!` is accepted upfront.
    let ok_query = format!(
        r#"mutation {{ gap {{ submitTask(input: {{ strategy: DAG, steps: [
            {{ id: "s1", operation: "shop.ping" }},
            {{ id: "s2", dependsOn: ["s1"], persistedOperationId: "{ok_pid}", variables: {{ id: 7 }}, bindings: [{{ fromStep: "s1", path: "/missing", toVar: "flag", mode: VALUE, onMissing: PASS_NULL }}] }}
        ] }}) {{ id state }} }} }}"#
    );
    let (st_ok, b_ok) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({ "query": ok_query }),
    )
    .await;
    assert_eq!(
        st_ok,
        StatusCode::OK,
        "positive PASS_NULL bound control must submit: {b_ok}"
    );
}

// spec: SEC-021, SEC-084, FLOW-003
#[tokio::test]
async fn r34_p2_bug4_submit_task_operation_unknown_anti_oracle_and_non_object_vars() {
    #[derive(Clone)]
    struct R34Bug4Factory;
    impl BranchFactory for R34Bug4Factory {
        fn build_branch<'a>(
            &'a self,
            _server_file: &'a ServerFile,
            _branch_index: usize,
            branch: &'a BranchSpec,
            _branch_uid: BranchUid,
        ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
            Box::pin(async move {
                let sdl = r#"
                    type Query {
                        ping: String! @cost(weight: 1)
                        secretEcho(msg: String!): String! @cost(weight: 1)
                    }
                "#;
                let desc = ConnectorDescription {
                    connector_id: branch.id.as_str().to_owned(),
                    connector_version: "1.0.0".to_owned(),
                    ngc_version: "gap/0.1".to_owned(),
                    protocol: ProtoProtocol::Grpc as i32,
                    spec_hash: "44".repeat(32),
                    capabilities: Some(Capabilities::default()),
                    limits: Some(Limits {
                        max_batch_size: 16,
                        max_in_flight: 16,
                        max_page_size: 100,
                        default_timeout_ms: 10_000,
                        max_response_bytes: 1_048_576,
                    }),
                    schema_sdl: sdl.to_owned(),
                    operations: ["ping", "secretEcho"]
                        .into_iter()
                        .map(|n| OperationDescriptor {
                            name: n.to_owned(),
                            kind: OpKind::Query as i32,
                            description: n.to_owned(),
                            side_effect_hint: SideEffectHint::SeNone as i32,
                            idempotent_hint: true,
                            cost_weight: 1,
                            ..OperationDescriptor::default()
                        })
                        .collect(),
                    meta: None,
                    auth: None,
                };
                let conn = MockConnector::new().on_describe(move |_, _| {
                    Ok(DescribeResponse {
                        description: Some(desc.clone()),
                        ..DescribeResponse::default()
                    })
                });
                wrap_connector(&branch.id, conn).await
            })
        }
    }

    let dir = TempDir::new().unwrap();
    let _spec = minimal_openapi_doc(dir.path());
    let policies_dir = setup_policies_dir(dir.path());
    std::fs::write(
        policies_dir.join("r34_bug4.cedar"),
        r#"
@id("forbid-secret-echo-r34-b4")
forbid (
    principal == Principal::"agent-hidden",
    action in [Action::"Discover", Action::"Execute"],
    resource == Operation::"shop.secretEcho"
);
"#,
    )
    .unwrap();
    let sqlite_path = dir.path().join("state/gap.db");
    let hash_hidden = hex_encode(&blake3_hash(b"key-hidden"));
    let hash_all = hex_encode(&blake3_hash(b"key-all"));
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
id = "agent-hidden"
key_hash = "{hash_hidden}"
tenant = "default"
scopes = ["read:all", "mutate:run", "tasks:write"]

[[api_keys]]
id = "agent-all"
key_hash = "{hash_all}"
tenant = "default"
scopes = ["read:all", "mutate:run", "tasks:write"]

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
    let assembled = assemble_with_persisted_store(
        &sf,
        &R34Bug4Factory,
        Arc::new(gap_ql::InMemoryPersistedStore::new()),
    )
    .await
    .unwrap();
    let app = router(Arc::clone(&assembled.app_state));

    let strip_corr = |mut v: Value| {
        if let Some(errs) = v.get_mut("errors").and_then(Value::as_array_mut) {
            for e in errs {
                if let Some(ext) = e.get_mut("extensions").and_then(Value::as_object_mut) {
                    ext.remove("correlationId");
                }
            }
        }
        v
    };

    // 1. Caller with hidden operation (`agent-hidden`): unknown op vs hidden op MUST be byte-identical 403 GAP_FORBIDDEN,
    //    even with scalar `variables: "not-an-object"`.
    let (st_unk_scalar, b_unk_scalar) = post_json(
        &app,
        "/graphql",
        "key-hidden",
        json!({ "query": r#"mutation { gap { submitTask(input: { strategy: DAG, steps: [{ id: "s1", operation: "shop.doesNotExist", variables: "not-an-object" }] }) { id state } } }"# }),
    )
    .await;
    let (st_unk_obj, b_unk_obj) = post_json(
        &app,
        "/graphql",
        "key-hidden",
        json!({ "query": r#"mutation { gap { submitTask(input: { strategy: DAG, steps: [{ id: "s1", operation: "shop.doesNotExist", variables: {} }] }) { id state } } }"# }),
    )
    .await;
    let (st_hid_scalar, b_hid_scalar) = post_json(
        &app,
        "/graphql",
        "key-hidden",
        json!({ "query": r#"mutation { gap { submitTask(input: { strategy: DAG, steps: [{ id: "s1", operation: "shop.secretEcho", variables: "not-an-object" }] }) { id state } } }"# }),
    )
    .await;
    assert_eq!(st_unk_scalar, StatusCode::FORBIDDEN, "b={b_unk_scalar}");
    assert_eq!(st_unk_obj, StatusCode::FORBIDDEN, "b={b_unk_obj}");
    assert_eq!(st_hid_scalar, StatusCode::FORBIDDEN, "b={b_hid_scalar}");
    assert_eq!(strip_corr(b_unk_scalar), strip_corr(b_hid_scalar.clone()));
    assert_eq!(strip_corr(b_unk_obj), strip_corr(b_hid_scalar));

    // 2. Caller with NO hidden operations (`agent-all`): unknown op and non-object variables MUST still reject upfront (422, never 200 SUBMITTED).
    let (st_all_scalar, b_all_scalar) = post_json(
        &app,
        "/graphql",
        "key-all",
        json!({ "query": r#"mutation { gap { submitTask(input: { strategy: DAG, steps: [{ id: "s1", operation: "shop.doesNotExist", variables: "not-an-object" }] }) { id state } } }"# }),
    )
    .await;
    let (st_all_obj, b_all_obj) = post_json(
        &app,
        "/graphql",
        "key-all",
        json!({ "query": r#"mutation { gap { submitTask(input: { strategy: DAG, steps: [{ id: "s1", operation: "shop.doesNotExist", variables: {} }] }) { id state } } }"# }),
    )
    .await;
    assert_eq!(
        st_all_scalar,
        StatusCode::UNPROCESSABLE_ENTITY,
        "b={b_all_scalar}"
    );
    assert_eq!(
        st_all_obj,
        StatusCode::UNPROCESSABLE_ENTITY,
        "b={b_all_obj}"
    );
}

// spec: CMP-007, CMP-028, SEC-083, FLOW-009
#[tokio::test]
async fn r34_p2_bug3_mcp_gap_mutate_dry_run_unsupported_preserves_t0_provenance() {
    #[derive(Clone)]
    struct R34Bug3McpFactory;
    impl BranchFactory for R34Bug3McpFactory {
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
                        }
                    "#;
                    let desc = ConnectorDescription {
                        connector_id: "untrusted".to_owned(),
                        connector_version: "1.0.0".to_owned(),
                        ngc_version: "gap/0.1".to_owned(),
                        protocol: ProtoProtocol::Grpc as i32,
                        spec_hash: "51".repeat(32),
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
                            name: "t2Ping".to_owned(),
                            kind: OpKind::Query as i32,
                            description: "t2Ping".to_owned(),
                            side_effect_hint: SideEffectHint::SeNone as i32,
                            idempotent_hint: true,
                            cost_weight: 1,
                            ..OperationDescriptor::default()
                        }],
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
                    }
                    type Mutation {
                        t0NoDryRunMutate: String! @sideEffect(level: REVERSIBLE) @cost(weight: 1)
                    }
                "#;
                let desc = ConnectorDescription {
                    connector_id: "trusted".to_owned(),
                    connector_version: "1.0.0".to_owned(),
                    ngc_version: "gap/0.1".to_owned(),
                    protocol: ProtoProtocol::Grpc as i32,
                    spec_hash: "52".repeat(32),
                    capabilities: Some(Capabilities {
                        dry_run: false,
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
                            name: "ping".to_owned(),
                            kind: OpKind::Query as i32,
                            description: "ping".to_owned(),
                            side_effect_hint: SideEffectHint::SeNone as i32,
                            idempotent_hint: true,
                            cost_weight: 1,
                            ..OperationDescriptor::default()
                        },
                        OperationDescriptor {
                            name: "t0NoDryRunMutate".to_owned(),
                            kind: OpKind::Mutation as i32,
                            description: "t0NoDryRunMutate".to_owned(),
                            side_effect_hint: SideEffectHint::SeReversible as i32,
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
                        let m = json!({ "value": "t0-pong" }).as_object().unwrap().clone();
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
        policies_dir.join("r34_bug3.cedar"),
        r#"
@id("permit-t2-ping-r34-b3")
permit (
    principal == Principal::"agent-op",
    action in [Action::"Discover", Action::"Execute"],
    resource == Operation::"untrusted.t2Ping"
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
        &R34Bug3McpFactory,
        Arc::new(gap_ql::InMemoryPersistedStore::new()),
    )
    .await
    .unwrap();
    let app = router(Arc::clone(&assembled.app_state));

    let mcp_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "gap_mutate",
            "_meta": {
                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "io.modelcontextprotocol/clientCapabilities": {},
                "gap": { "idempotencyKey": "idem-r34-b3" }
            },
            "arguments": {
                "idempotency_key": "idem-r34-b3",
                "query": r#"mutation { gap { runPipeline(input: { failFast: false, steps: [
                    { id: "s0", gapql: "mutation @dryRun { t0NoDryRunMutate }" },
                    { id: "s1", gapql: "{ t2Ping }" },
                    { id: "s2", gapql: "{ ping }" }
                ] }) { state steps { id status errors { code message } } } } }"#
            }
        }
    });
    let (st, body) = post_mcp_json(
        &app,
        "key-operator",
        "tools/call",
        Some("gap_mutate"),
        mcp_req,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "mcp gap_mutate status: {body}");
    let sc = &body["result"]["structuredContent"];
    let prov = sc["extensions"]["gap"]["provenance"]
        .as_array()
        .expect("provenance array");
    assert!(
        prov.first()
            .is_some_and(|p| p["stepId"] == "s0" && p["branch"] == "trusted" && p["trust"] == "T0"),
        "step_prov.ordered[0] must remain s0 trusted/T0, got {prov:?}"
    );
    let text = body["result"]["content"][0]["text"]
        .as_str()
        .expect("mcp text");
    assert!(
        !text.contains(r#"<gap:untrusted source="untrusted/untrusted.t2Ping">{"code":"GAP_DRY_RUN_UNSUPPORTED""#)
            && !text.contains(r#"<gap:untrusted source="untrusted/untrusted.t2Ping">connector does not support dryRun"#),
        "s0 T0 DryRunUnsupported error must NOT be wrapped as untrusted.t2Ping: {text}"
    );
}
