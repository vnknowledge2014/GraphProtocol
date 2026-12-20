//! Integration tests for `m8_runtime` (`approvals_and_r5_r6`).

use crate::helpers::*;

// spec: FLOW-008, FLOW-009
#[tokio::test]
async fn run_pipeline_parallel_mixed_approval_and_failure_cleans_up_approval_and_rolls_back_saga() {
    #[derive(Clone)]
    struct FailOrderFactory {
        mutated: Arc<Mutex<Vec<String>>>,
    }
    impl BranchFactory for FailOrderFactory {
        fn build_branch<'a>(
            &'a self,
            _server_file: &'a ServerFile,
            _branch_index: usize,
            branch: &'a BranchSpec,
            _branch_uid: BranchUid,
        ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
            let bid = branch.id.as_str().to_owned();
            let mutated = Arc::clone(&self.mutated);
            Box::pin(async move {
                let base = mock_shop_connector_with_delete_safe(&bid, mutated);
                let patched = base.on_query(|req, _| {
                    if req.operation.ends_with(".order") || req.operation == "order" {
                        Err(gap_core::error::NgcErrorInfo::new(
                            gap_core::error::NgcErrorCode::NotFound,
                            "missing order",
                        ))
                    } else {
                        let mut m = Map::new();
                        m.insert("id".to_owned(), Value::String("ord-1".to_owned()));
                        m.insert("sku".to_owned(), Value::String("s1".to_owned()));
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
                    }
                });
                wrap_connector(&gap_core::ids::BranchId::new(&bid).unwrap(), patched).await
            })
        }
    }

    let dir = TempDir::new().unwrap();
    let policies = setup_policies_dir(dir.path());
    let toml_str = build_server_toml(dir.path(), Some(&policies), true, false, false, "T0", true);
    let sf = load_server_file(dir.path(), &toml_str);
    let mutated = Arc::new(Mutex::new(Vec::new()));
    let assembled = assemble(
        &sf,
        &FailOrderFactory {
            mutated: Arc::clone(&mutated),
        },
    )
    .await
    .unwrap();
    let app = router(Arc::clone(&assembled.app_state));

    // 1. Wave 0 failFast: true parallel ApprovalRequired + Failed -> FAILED, 0 open INPUT_REQUIRED tasks.
    let (_, w0) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({
            "query": r#"mutation {
                gap {
                    runPipeline(input: {
                        failFast: true,
                        steps: [
                            { id: "s_app", gapql: "mutation { deleteOrder(id: \"1\") { id ok } }" },
                            { id: "s_fail", gapql: "{ order(id: \"missing\") { id } }" }
                        ]
                    }) { state pendingApproval { id } }
                }
            }"#
        }),
    )
    .await;
    assert_eq!(w0["data"]["gap"]["runPipeline"]["state"], "FAILED", "{w0}");
    assert!(w0["data"]["gap"]["runPipeline"]["pendingApproval"].is_null());
    let (_, open1) = post_json(
        &app,
        "/graphql",
        "key-admin",
        json!({ "query": "{ gap { tasks(filter: { state: [INPUT_REQUIRED] }) { nodes { id } } } }" }),
    )
    .await;
    assert_eq!(
        open1["data"]["gap"]["tasks"]["nodes"]
            .as_array()
            .unwrap()
            .len(),
        0,
        "no leaked INPUT_REQUIRED task: {open1}"
    );

    // 2. Wave 0 read -> Wave 1 createOrder -> Wave 2 parallel (bound ApprovalRequired + Failed) under saga: true -> FAILED + compensated + 0 open INPUT_REQUIRED.
    let (_, w1) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({
            "query": r#"mutation {
                gap {
                    runPipeline(input: {
                        saga: true,
                        steps: [
                            { id: "s0", gapql: "{ orders(first: 1) { id } }" },
                            { id: "w0", dependsOn: ["s0"], gapql: "mutation { createOrder(sku: \"par-fail\") { id } }" },
                            {
                                id: "s_app",
                                dependsOn: ["s0", "w0"],
                                gapql: "mutation ($oid: ID!) { deleteSafe(id: $oid) { id ok } }",
                                bindings: [{ fromStep: "s0", path: "/orders/0/id", toVar: "oid", mode: VALUE }]
                            },
                            { id: "s_fail", dependsOn: ["s0", "w0"], gapql: "{ order(id: \"missing\") { id } }" }
                        ]
                    }) { state pendingApproval { id } }
                }
            }"#
        }),
    )
    .await;
    assert_eq!(w1["data"]["gap"]["runPipeline"]["state"], "FAILED", "{w1}");
    assert!(w1["data"]["gap"]["runPipeline"]["pendingApproval"].is_null());
    assert_eq!(
        mutated.lock().unwrap().as_slice(),
        ["shop.createOrder", "shop.cancelOrder"]
    );
    let (_, open2) = post_json(
        &app,
        "/graphql",
        "key-admin",
        json!({ "query": "{ gap { tasks(filter: { state: [INPUT_REQUIRED] }) { nodes { id } } } }" }),
    )
    .await;
    assert_eq!(
        open2["data"]["gap"]["tasks"]["nodes"]
            .as_array()
            .unwrap()
            .len(),
        0,
        "no leaked INPUT_REQUIRED task after saga rollback: {open2}"
    );
}

// spec: RUN-072
#[tokio::test]
async fn submit_task_idempotency_dedup_conflict_validation_and_decide_approval_replay() {
    let dir = TempDir::new().unwrap();
    let (_assembled, app, mutated, _sf) =
        assemble_mock_shop(&dir, true, true, false, false, "T0", true).await;

    // 1. submitTask(SINGLE) dedup + conflict.
    let single_q = r#"mutation {
        gap {
            submitTask(input: {
                strategy: SINGLE,
                idempotencyKey: "sub-single-1",
                steps: [{ id: "s1", gapql: "mutation { createOrder(sku: \"id-s\") { id } }" }]
            }) { id state }
        }
    }"#;
    let (_, r1) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({ "query": single_q }),
    )
    .await;
    let (_, r2) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({ "query": single_q }),
    )
    .await;
    assert_eq!(
        r1["data"]["gap"]["submitTask"]["id"], r2["data"]["gap"]["submitTask"]["id"],
        "{r1} vs {r2}"
    );
    assert_eq!(mutated.lock().unwrap().as_slice(), ["shop.createOrder"]);

    let (_, r_conf) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({
            "query": r#"mutation {
                gap {
                    submitTask(input: {
                        strategy: SINGLE,
                        idempotencyKey: "sub-single-1",
                        steps: [{ id: "s1", gapql: "mutation { createOrder(sku: \"different\") { id } }" }]
                    }) { id state }
                }
            }"#
        }),
    )
    .await;
    assert_eq!(
        r_conf["errors"][0]["extensions"]["code"], "GAP_IDEMPOTENCY_CONFLICT",
        "{r_conf}"
    );

    // 2. submitTask(DAG) dedup.
    let dag_q = r#"mutation {
        gap {
            submitTask(input: {
                strategy: DAG,
                idempotencyKey: "sub-dag-1",
                steps: [{ id: "s1", gapql: "{ orders(first: 1) { id } }" }]
            }) { id state }
        }
    }"#;
    let (_, d1) = post_json(&app, "/graphql", "key-operator", json!({ "query": dag_q })).await;
    let (_, d2) = post_json(&app, "/graphql", "key-operator", json!({ "query": dag_q })).await;
    assert_eq!(
        d1["data"]["gap"]["submitTask"]["id"],
        d2["data"]["gap"]["submitTask"]["id"]
    );

    // 3. Invalid idempotencyKey -> GAP_VALIDATION_ERROR on submitTask & runPipeline.
    let (_, bad_sub) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({
            "query": r#"mutation { gap { submitTask(input: { strategy: SINGLE, idempotencyKey: "", steps: [{ id: "s1", gapql: "{ orders(first: 1) { id } }" }] }) { id } } }"#
        }),
    )
    .await;
    assert_eq!(
        bad_sub["errors"][0]["extensions"]["code"], "GAP_VALIDATION_ERROR",
        "{bad_sub}"
    );
    let (_, bad_pipe) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({
            "query": r#"mutation { gap { runPipeline(input: { idempotencyKey: "bad key\n", steps: [{ id: "s1", gapql: "{ orders(first: 1) { id } }" }] }) { state } } }"#
        }),
    )
    .await;
    assert_eq!(
        bad_pipe["errors"][0]["extensions"]["code"], "GAP_VALIDATION_ERROR",
        "{bad_pipe}"
    );

    // 4. Header vs input conflict on submitTask and runPipeline.
    let hdr_sub_req = Request::builder()
        .method("POST")
        .uri("/graphql")
        .header(CONTENT_TYPE, "application/json")
        .header(AUTHORIZATION, "Bearer key-operator")
        .header("Idempotency-Key", "hdr-a")
        .body(Body::from(
            serde_json::to_vec(&json!({
                "query": r#"mutation { gap { submitTask(input: { strategy: SINGLE, idempotencyKey: "inp-b", steps: [{ id: "s1", gapql: "{ orders(first: 1) { id } }" }] }) { id } } }"#
            }))
            .unwrap(),
        ))
        .unwrap();
    let hdr_sub_resp = app.clone().oneshot(hdr_sub_req).await.unwrap();
    let hdr_sub_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(hdr_sub_resp.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        hdr_sub_json["errors"][0]["extensions"]["code"], "GAP_IDEMPOTENCY_CONFLICT",
        "{hdr_sub_json}"
    );

    // 5. decideApproval idempotent replay via extensions.gap.idempotencyKey.
    mutated.lock().unwrap().clear();
    let (_, susp) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({
            "query": r#"mutation { gap { runPipeline(input: { steps: [{ id: "del", gapql: "mutation { deleteOrder(id: \"ord-1\") { id ok } }" }] }) { taskId state pendingApproval { id } } } }"#
        }),
    )
    .await;
    let tid = susp["data"]["gap"]["runPipeline"]["taskId"]
        .as_str()
        .unwrap();
    let aid = susp["data"]["gap"]["runPipeline"]["pendingApproval"]["id"]
        .as_str()
        .unwrap();
    let decide_payload = json!({
        "query": format!(r#"mutation {{ gap {{ decideApproval(taskId: "{tid}", approvalId: "{aid}", decision: APPROVE) {{ id state }} }} }}"#),
        "extensions": { "gap": { "idempotencyKey": "decide-replay-1" } }
    });
    let (_, dec1) = post_json(&app, "/graphql", "key-admin", decide_payload.clone()).await;
    let (_, dec2) = post_json(&app, "/graphql", "key-admin", decide_payload).await;
    assert_eq!(
        dec1["data"]["gap"]["decideApproval"]["state"], "COMPLETED",
        "{dec1}"
    );
    assert_eq!(
        dec2["data"]["gap"]["decideApproval"]["state"], "COMPLETED",
        "{dec2}"
    );
    assert_eq!(mutated.lock().unwrap().as_slice(), ["shop.deleteOrder"]);
}

// spec: FLOW-008, FLOW-011, RUN-071
#[tokio::test]
async fn submit_task_dag_and_single_irreversible_suspends_and_resumes_cleanly() {
    let dir = TempDir::new().unwrap();
    let (_assembled, app, mutated, _sf) =
        assemble_mock_shop(&dir, true, true, false, false, "T0", true).await;

    // 1. submitTask(DAG) with IRREVERSIBLE deleteOrder suspends at INPUT_REQUIRED (0 orphan tasks) and resumes cleanly.
    let (_, sub_dag) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({
            "query": r#"mutation {
                gap {
                    submitTask(input: {
                        strategy: DAG,
                        steps: [{ id: "del", gapql: "mutation { deleteOrder(id: \"dag-1\") { id ok } }" }]
                    }) { id state pendingApproval { id } }
                }
            }"#
        }),
    )
    .await;
    let tid = sub_dag["data"]["gap"]["submitTask"]["id"]
        .as_str()
        .expect("dag tid")
        .to_owned();
    let mut aid_dag = String::new();
    for _ in 0..40 {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        let (_, tview) = post_json(
            &app,
            "/graphql",
            "key-readonly",
            json!({ "query": format!(r#"{{ gap {{ task(id: "{tid}") {{ state pendingApproval {{ id }} }} }} }}"#) }),
        )
        .await;
        if tview["data"]["gap"]["task"]["state"] == "INPUT_REQUIRED" {
            aid_dag = tview["data"]["gap"]["task"]["pendingApproval"]["id"]
                .as_str()
                .expect("dag aid")
                .to_owned();
            break;
        }
    }
    assert!(
        !aid_dag.is_empty(),
        "submitTask(DAG) must suspend at INPUT_REQUIRED"
    );
    assert!(mutated.lock().unwrap().is_empty());

    let (_, tasks_list) = post_json(
        &app,
        "/graphql",
        "key-admin",
        json!({ "query": "{ gap { tasks { nodes { id state } } } }" }),
    )
    .await;
    assert_eq!(
        tasks_list["data"]["gap"]["tasks"]["nodes"]
            .as_array()
            .unwrap()
            .len(),
        1,
        "must not leak orphan child tasks: {tasks_list}"
    );

    let (_, dec_dag) = post_json(
        &app,
        "/graphql",
        "key-admin",
        json!({
            "query": format!(r#"mutation {{ gap {{ decideApproval(taskId: "{tid}", approvalId: "{aid_dag}", decision: APPROVE) {{ id state }} }} }}"#)
        }),
    )
    .await;
    assert_eq!(
        dec_dag["data"]["gap"]["decideApproval"]["state"], "COMPLETED",
        "{dec_dag}"
    );
    assert_eq!(mutated.lock().unwrap().as_slice(), ["shop.deleteOrder"]);

    // 2. submitTask(SINGLE) with IRREVERSIBLE deleteOrder also suspends at INPUT_REQUIRED and completes on approve.
    mutated.lock().unwrap().clear();
    let (_, sub_single) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({
            "query": r#"mutation {
                gap {
                    submitTask(input: {
                        strategy: SINGLE,
                        steps: [{ id: "del", gapql: "mutation { deleteOrder(id: \"single-1\") { id ok } }" }]
                    }) { id state pendingApproval { id } }
                }
            }"#
        }),
    )
    .await;
    assert_eq!(
        sub_single["data"]["gap"]["submitTask"]["state"], "INPUT_REQUIRED",
        "{sub_single}"
    );
    let tid_s = sub_single["data"]["gap"]["submitTask"]["id"]
        .as_str()
        .unwrap();
    let aid_s = sub_single["data"]["gap"]["submitTask"]["pendingApproval"]["id"]
        .as_str()
        .unwrap();
    let (_, dec_s) = post_json(
        &app,
        "/graphql",
        "key-admin",
        json!({
            "query": format!(r#"mutation {{ gap {{ decideApproval(taskId: "{tid_s}", approvalId: "{aid_s}", decision: APPROVE) {{ id state }} }} }}"#)
        }),
    )
    .await;
    assert_eq!(
        dec_s["data"]["gap"]["decideApproval"]["state"], "COMPLETED",
        "{dec_s}"
    );
    assert_eq!(mutated.lock().unwrap().as_slice(), ["shop.deleteOrder"]);
}

// spec: FED-012, FED-002
#[tokio::test]
async fn r5_p1_subgraph_query_and_describe_capabilities() {
    let dir = TempDir::new().unwrap();
    let _spec = minimal_openapi_doc(dir.path());
    let policies_dir = setup_policies_dir(dir.path());
    let sqlite_path = dir.path().join("state/gap.db");
    let hash_ro = hex_encode(&blake3_hash(b"key-readonly"));
    let toml_text = format!(
        r#"
profile = "dev"

[storage]
sqlite_path = "{}"

[security]
policy_dir = "{}"

[federation]
node_id = "peer-r5-p1"
inbound_enabled = true

[federation.mtls]
require_client_cert = false

[auth]
allow_anonymous = false

[[api_keys]]
id = "agent-ro"
key_hash = "{hash_ro}"
tenant = "default"
scopes = ["read:all"]

[[branches]]
id = "shop"
protocol = "openapi"
trust = "T0"

[branches.openapi]
spec = "shop.openapi.json"
base_url = "https://shop.mock.local"

[[branches]]
id = "ext"
protocol = "openapi"
trust = "T2"

[branches.openapi]
spec = "shop.openapi.json"
base_url = "https://ext.mock.local"
"#,
        sqlite_path.display(),
        policies_dir.display(),
    );
    let sf = load_server_file(dir.path(), &toml_text);

    #[derive(Clone)]
    struct SubgraphPeerFactory;
    impl BranchFactory for SubgraphPeerFactory {
        fn build_branch<'a>(
            &'a self,
            _server_file: &'a ServerFile,
            _branch_index: usize,
            branch: &'a BranchSpec,
            _branch_uid: BranchUid,
        ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
            Box::pin(async move {
                let id = branch.id.as_str();
                let sdl = if id == "ext" {
                    "type ExtOrder { id: ID! sku: String! } type Query { ext_orders(first: Int): [ExtOrder!]! }"
                } else {
                    "type Order { id: ID! sku: String! } type Query { orders(first: Int): [Order!]! }"
                };
                let op_name = if id == "ext" { "ext_orders" } else { "orders" };
                let desc = ConnectorDescription {
                    connector_id: id.to_owned(),
                    connector_version: "1.0.0".to_owned(),
                    ngc_version: "gap/0.1".to_owned(),
                    protocol: ProtoProtocol::Grpc as i32,
                    spec_hash: "33".repeat(32),
                    capabilities: Some(Capabilities {
                        foreach_batch: true,
                        idempotency: true,
                        ..Capabilities::default()
                    }),
                    limits: Some(Limits::default()),
                    schema_sdl: sdl.to_owned(),
                    operations: vec![OperationDescriptor {
                        name: op_name.to_owned(),
                        kind: OpKind::Query as i32,
                        side_effect_hint: SideEffectHint::SeNone as i32,
                        idempotent_hint: true,
                        cost_weight: 1,
                        ..OperationDescriptor::default()
                    }],
                    ..ConnectorDescription::default()
                };
                let desc_ret = desc.clone();
                let id_owned = id.to_owned();
                let conn = MockConnector::new()
                    .on_describe(move |_, _| {
                        Ok(DescribeResponse {
                            description: Some(desc_ret.clone()),
                            ..DescribeResponse::default()
                        })
                    })
                    .on_query(move |req, _| {
                        let mut m = Map::new();
                        m.insert(
                            "id".to_owned(),
                            Value::String(format!("{id_owned}-{}", req.operation)),
                        );
                        m.insert("sku".to_owned(), Value::String("sku-sg".to_owned()));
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

    let assembled = assemble(&sf, &SubgraphPeerFactory).await.unwrap();
    let app = router(Arc::clone(&assembled.app_state));

    // 1. Describe must accurately advertise `tasks: false, explain: false` (omitted in proto3 JSON).
    let (desc_st, desc_body) =
        post_json(&app, "/gap/ngc/v1/Describe", "key-readonly", json!({})).await;
    assert_eq!(desc_st, StatusCode::OK, "describe: {desc_body}");
    assert_eq!(
        desc_body["description"]["capabilities"]["sketch"],
        json!(true)
    );
    assert!(
        !desc_body["description"]["capabilities"]["tasks"]
            .as_bool()
            .unwrap_or(false),
        "tasks capability must be false: {desc_body}"
    );
    assert!(
        !desc_body["description"]["capabilities"]["explain"]
            .as_bool()
            .unwrap_or(false),
        "explain capability must be false: {desc_body}"
    );

    // 2. Permitted T0 subqueries coalesce and return rows per subquery index.
    let ok_req = Request::builder()
        .method("POST")
        .uri("/gap/ngc/v1/Query")
        .header(CONTENT_TYPE, "application/json")
        .header(AUTHORIZATION, "Bearer key-readonly")
        .body(Body::from(
            json!({
                "ctx": { "requestId": "req-sg-ok", "tenantId": "default", "remainingCostUnits": 100 },
                "operation": "gap.peer.subgraph_query",
                "arguments": {
                    "subqueries": [
                        { "alias": "a", "operation": "shop.orders", "arguments": { "first": 1 } },
                        { "alias": "b", "operation": "shop.orders", "arguments": { "first": 1 } }
                    ]
                }
            })
            .to_string(),
        ))
        .unwrap();
    let ok_resp = app.clone().oneshot(ok_req).await.unwrap();
    assert_eq!(ok_resp.status(), StatusCode::OK);
    let ok_bytes = axum::body::to_bytes(ok_resp.into_body(), 4 * 1024 * 1024)
        .await
        .unwrap();
    let ok_text = String::from_utf8_lossy(&ok_bytes);
    assert!(
        ok_text.contains("shop-orders"),
        "expected shop-orders rows in subgraph_query response: {ok_text}"
    );
    assert!(
        ok_text.contains("\"foreachIndex\":1"),
        "expected second subquery foreachIndex=1 in subgraph_query response: {ok_text}"
    );

    // 3. Mixed T0 + T2 subqueries fail closed with 403 Forbidden (per-subquery Cedar check).
    let (deny_st, deny_body) = post_json(
        &app,
        "/gap/ngc/v1/Query",
        "key-readonly",
        json!({
            "ctx": { "requestId": "req-sg-deny", "tenantId": "default", "remainingCostUnits": 100 },
            "operation": "gap.peer.subgraph_query",
            "arguments": {
                "subqueries": [
                    { "alias": "a", "operation": "shop.orders", "arguments": { "first": 1 } },
                    { "alias": "b", "operation": "ext.ext_orders", "arguments": { "first": 1 } }
                ]
            }
        }),
    )
    .await;
    assert_eq!(
        deny_st,
        StatusCode::FORBIDDEN,
        "mixed T0+T2 subgraph_query must fail closed: {deny_body}"
    );
}

// spec: FED-005, FED-008, SEC-075
#[tokio::test]
async fn r5_p1_grpc_peer_blocks_insecure_loopback_and_untrusted_https() {
    use gap_core::config::PeerBranchSpec;
    use gap_core::ids::BranchId;
    use gap_core::snapshot::TrustTier;
    use gap_server::runtime_m8::build_default_peer_branch;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let dir = TempDir::new().unwrap();
    let sqlite_path = dir.path().join("state/gap.db");
    let sf = load_server_file(
        dir.path(),
        &format!(
            r#"
profile = "dev"
[storage]
sqlite_path = "{}"
"#,
            sqlite_path.display()
        ),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accepts = Arc::new(AtomicUsize::new(0));
    let accepts_srv = Arc::clone(&accepts);
    let srv = tokio::spawn(async move {
        while let Ok((_sock, _)) = listener.accept().await {
            accepts_srv.fetch_add(1, Ordering::SeqCst);
        }
    });

    let bid = BranchId::new("peer_a").unwrap();
    let http_spec: PeerBranchSpec = serde_json::from_value(json!({
        "endpoint": format!("http://{addr}"),
        "transport": "grpc",
        "allow_insecure": false,
    }))
    .unwrap();
    let err_http = build_default_peer_branch(&sf, 0, &bid, TrustTier::T1, &http_spec)
        .await
        .expect_err("allow_insecure=false must reject loopback gRPC peer before TCP connect");
    assert!(
        err_http.to_string().contains("egress")
            || err_http.to_string().contains("loopback")
            || err_http.to_string().contains("insecure")
            || err_http
                .to_string()
                .contains("cleartext http:// scheme denied"),
        "unexpected error: {err_http}"
    );
    assert_eq!(accepts.load(Ordering::SeqCst), 0);

    let https_spec: PeerBranchSpec = serde_json::from_value(json!({
        "endpoint": format!("https://{addr}"),
        "transport": "grpc",
        "allow_insecure": true,
    }))
    .unwrap();
    let err_https_mtls = build_default_peer_branch(&sf, 0, &bid, TrustTier::T1, &https_spec)
        .await
        .expect_err("https:// gRPC peer without mTLS client material must fail closed");
    assert!(
        err_https_mtls
            .to_string()
            .contains("mTLS requires client certificate"),
        "unexpected https mTLS error: {err_https_mtls}"
    );

    let sf_no_mtls = load_server_file(
        dir.path(),
        &format!(
            r#"
profile = "dev"
[storage]
sqlite_path = "{}"
[federation.mtls]
require_client_cert = false
"#,
            sqlite_path.display()
        ),
    );
    let err_https = build_default_peer_branch(&sf_no_mtls, 0, &bid, TrustTier::T1, &https_spec)
        .await
        .expect_err("https:// gRPC peer without CA must fail closed");
    assert!(
        err_https.to_string().contains("tls_ca_secret"),
        "unexpected https CA error: {err_https}"
    );
    assert_eq!(accepts.load(Ordering::SeqCst), 0);
    srv.abort();
}

// spec: FED-007
#[tokio::test]
async fn r5_p1_peer_batch_query_forwards_upstream_calls() {
    let dir = TempDir::new().unwrap();
    let _spec = minimal_openapi_doc(dir.path());
    let policies_dir = setup_policies_dir(dir.path());
    let sqlite_path = dir.path().join("state/gap.db");
    let hash_ro = hex_encode(&blake3_hash(b"key-readonly"));
    let toml_text = format!(
        r#"
profile = "dev"

[storage]
sqlite_path = "{}"

[security]
policy_dir = "{}"

[federation]
node_id = "peer-batch-calls"
inbound_enabled = true

[federation.mtls]
require_client_cert = false

[auth]
allow_anonymous = false

[[api_keys]]
id = "agent-ro"
key_hash = "{hash_ro}"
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
        sqlite_path.display(),
        policies_dir.display(),
    );
    let sf = load_server_file(dir.path(), &toml_text);

    #[derive(Clone)]
    struct MultiCallFactory;
    impl BranchFactory for MultiCallFactory {
        fn build_branch<'a>(
            &'a self,
            _server_file: &'a ServerFile,
            _branch_index: usize,
            branch: &'a BranchSpec,
            _branch_uid: BranchUid,
        ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
            Box::pin(async move {
                let desc = ConnectorDescription {
                    connector_id: branch.id.as_str().to_owned(),
                    connector_version: "1.0.0".to_owned(),
                    ngc_version: "gap/0.1".to_owned(),
                    protocol: ProtoProtocol::Grpc as i32,
                    spec_hash: "44".repeat(32),
                    capabilities: Some(Capabilities {
                        foreach_batch: true,
                        idempotency: true,
                        ..Capabilities::default()
                    }),
                    limits: Some(Limits::default()),
                    schema_sdl: "type Order { id: ID! sku: String! } type Query { orders(first: Int): [Order!]! }".to_owned(),
                    operations: vec![OperationDescriptor {
                        name: "orders".to_owned(),
                        kind: OpKind::Query as i32,
                        side_effect_hint: SideEffectHint::SeNone as i32,
                        idempotent_hint: true,
                        cost_weight: 1,
                        ..OperationDescriptor::default()
                    }],
                    ..ConnectorDescription::default()
                };
                let desc_ret = desc.clone();
                let conn = MockConnector::new()
                    .on_describe(move |_, _| {
                        Ok(DescribeResponse {
                            description: Some(desc_ret.clone()),
                            ..DescribeResponse::default()
                        })
                    })
                    .on_query(|req, _| {
                        let rows: Vec<QueryResponse> = req
                            .foreach
                            .iter()
                            .enumerate()
                            .map(|(i, _)| {
                                let mut m = Map::new();
                                m.insert("id".to_owned(), Value::String(format!("ord-{i}")));
                                m.insert("sku".to_owned(), Value::String("sku".to_owned()));
                                QueryResponse {
                                    chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                        foreach_index: u32::try_from(i).unwrap_or(0),
                                        rows: vec![json_map_to_prost_struct(&m)],
                                        last_for_index: true,
                                        error: None,
                                    })),
                                }
                            })
                            .chain(std::iter::once(QueryResponse {
                                chunk: Some(query_response::Chunk::Complete(Complete {
                                    upstream_calls: 4,
                                    rows_total: 2,
                                    ..Complete::default()
                                })),
                            }))
                            .collect();
                        Ok(Box::pin(stream::iter(rows.into_iter().map(Ok))))
                    });
                wrap_connector(&branch.id, conn).await
            })
        }
    }

    let assembled = assemble(&sf, &MultiCallFactory).await.unwrap();
    let app = router(Arc::clone(&assembled.app_state));
    let req = Request::builder()
        .method("POST")
        .uri("/gap/ngc/v1/Query")
        .header(CONTENT_TYPE, "application/json")
        .header(AUTHORIZATION, "Bearer key-readonly")
        .body(Body::from(
            json!({
                "ctx": { "requestId": "req-batch-calls", "tenantId": "default", "remainingCostUnits": 100 },
                "operation": "shop.orders",
                "foreach": [
                    { "index": 0, "values": { "first": 1 } },
                    { "index": 1, "values": { "first": 1 } }
                ]
            })
            .to_string(),
        ))
        .unwrap();
    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), 4 * 1024 * 1024)
        .await
        .unwrap();
    let text = String::from_utf8_lossy(&bytes);
    assert!(
        text.contains("\"upstreamCalls\":4"),
        "ServerPeerBackend::execute_query_batch must forward Complete.upstream_calls=4: {text}"
    );
}

// spec: REC-006, REC-007
#[tokio::test]
async fn r5_p1_task_and_async_pending_receipt_resolve_to_signed_vc_via_graphql_and_mcp() {
    let dir = TempDir::new().unwrap();
    let policies_dir = setup_policies_dir(dir.path());
    let toml_text = build_server_toml(
        dir.path(),
        Some(&policies_dir),
        false, // sync_read_receipts = false
        false,
        false,
        "T0",
        false,
    );
    let sf = load_server_file(dir.path(), &toml_text);
    let state_dir = resolve_state_dir(&sf);
    let (signing_key, _) = load_or_create_signing_key(&sf, &state_dir).unwrap();
    let verifying_key = signing_key.verifying_key().unwrap();
    let mutated = Arc::new(Mutex::new(Vec::new()));
    let assembled = assemble(&sf, &MockShopFactory { mutated }).await.unwrap();
    let app = router(Arc::clone(&assembled.app_state));

    // 1. Completed submitTask emits a signed VC receipt even under sync_read_receipts = false.
    let (sub_st, sub_body) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({
            "query": r#"mutation {
                gap {
                    submitTask(input: {
                        strategy: SINGLE,
                        steps: [{ id: "q1", gapql: "{ orders(first: 1) { id sku } }" }]
                    }) { id state }
                }
            }"#,
            "extensions": { "gap": { "features": ["executionReceipt"] } }
        }),
    )
    .await;
    assert_eq!(sub_st, StatusCode::OK, "submitTask: {sub_body}");
    assert_eq!(sub_body["data"]["gap"]["submitTask"]["state"], "COMPLETED");
    let tid = sub_body["data"]["gap"]["submitTask"]["id"]
        .as_str()
        .expect("task id");
    let sub_vc = &sub_body["extensions"]["gap"]["receipt"];
    assert!(
        sub_vc["proof"]["proofValue"].is_string(),
        "submitTask receipt must be signed VC: {sub_vc}"
    );

    // 2. GraphQL `task(id)` returns a signed VC (not null/pending) when completed.
    let (get_st, get_body) = post_json(
        &app,
        "/graphql",
        "key-readonly",
        json!({
            "query": format!(r#"{{ gap {{ task(id: "{tid}") {{ id state }} }} }}"#),
            "extensions": { "gap": { "features": ["executionReceipt"] } }
        }),
    )
    .await;
    assert_eq!(get_st, StatusCode::OK, "task(id): {get_body}");
    let gql_task_vc = &get_body["extensions"]["gap"]["receipt"];
    assert!(
        gql_task_vc["proof"]["proofValue"].is_string(),
        "GraphQL task(id) must emit signed VC for terminal task: {gql_task_vc}"
    );
    verify_execution_receipt_json(
        &serde_json::to_string(gql_task_vc).unwrap(),
        &verifying_key,
        &ReceiptVerifyOptions::default(),
    )
    .expect("GraphQL task(id) VC must verify");

    // 3. MCP gap://tasks/{id}/receipt returns the signed VC, while gap://task/{id} strips raw VC proof.
    let mcp_meta = json!({
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientCapabilities": {}
    });
    let task_receipt_uri = format!("gap://tasks/{tid}/receipt");
    let (res_st, res_body) = post_mcp_json(
        &app,
        "key-readonly",
        "resources/read",
        Some(&task_receipt_uri),
        json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "resources/read",
            "params": { "uri": task_receipt_uri, "_meta": mcp_meta }
        }),
    )
    .await;
    assert_eq!(res_st, StatusCode::OK, "mcp task receipt read: {res_body}");
    let task_rcp_text = res_body["result"]["contents"][0]["text"]
        .as_str()
        .expect("task receipt resource text");
    verify_execution_receipt_json(
        task_rcp_text,
        &verifying_key,
        &ReceiptVerifyOptions::default(),
    )
    .expect("MCP gap://tasks/{id}/receipt VC must verify");

    let task_uri = format!("gap://task/{tid}");
    let (task_res_st, task_res_body) = post_mcp_json(
        &app,
        "key-readonly",
        "resources/read",
        Some(&task_uri),
        json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "resources/read",
            "params": { "uri": task_uri, "_meta": mcp_meta }
        }),
    )
    .await;
    assert_eq!(task_res_st, StatusCode::OK);
    let task_res_text = task_res_body["result"]["contents"][0]["text"]
        .as_str()
        .unwrap();
    assert!(
        !task_res_text.contains("proofValue"),
        "gap://task/{{id}} must strip raw VC proof: {task_res_text}"
    );

    // 4. Async read emits PendingReceipt with gap://receipts/{id} that resolves to a signed VC!
    let (q_st, q_body) = post_json(
        &app,
        "/graphql",
        "key-readonly",
        json!({
            "query": "{ orders(first: 1) { id sku } }",
            "extensions": { "gap": { "features": ["executionReceipt"] } }
        }),
    )
    .await;
    assert_eq!(q_st, StatusCode::OK, "async read query: {q_body}");
    let pending = &q_body["extensions"]["gap"]["receipt"];
    assert_eq!(
        pending["receiptStatus"], "PENDING",
        "expected PendingReceipt: {pending}"
    );
    let pending_uri = pending["pendingAnchorUri"]
        .as_str()
        .expect("pendingAnchorUri");
    assert!(
        pending_uri.starts_with("gap://receipts/"),
        "unexpected pending URI: {pending_uri}"
    );

    let (rcp_st, rcp_body) = post_mcp_json(
        &app,
        "key-readonly",
        "resources/read",
        Some(pending_uri),
        json!({
            "jsonrpc": "2.0",
            "id": 12,
            "method": "resources/read",
            "params": { "uri": pending_uri, "_meta": mcp_meta }
        }),
    )
    .await;
    assert_eq!(
        rcp_st,
        StatusCode::OK,
        "mcp pending receipt read: {rcp_body}"
    );
    let rcp_text = rcp_body["result"]["contents"][0]["text"]
        .as_str()
        .expect("resolved pending receipt text");
    verify_execution_receipt_json(rcp_text, &verifying_key, &ReceiptVerifyOptions::default())
        .expect("resolved gap://receipts/{id} VC must verify");
}

// spec: FLOW-008, SEC-084
#[tokio::test]
async fn r6_p2_submit_task_dag_t1_to_reversible_mutation_suspends_at_input_required() {
    let dir = TempDir::new().unwrap();
    let _spec = minimal_openapi_doc(dir.path());
    let policies_dir = setup_policies_dir(dir.path());
    let sqlite_path = dir.path().join("state/gap.db");
    let hash_op = hex_encode(&blake3_hash(b"key-operator"));
    let hash_ad = hex_encode(&blake3_hash(b"key-admin"));
    let hash_ro = hex_encode(&blake3_hash(b"key-readonly"));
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
id = "agent-ro"
key_hash = "{hash_ro}"
tenant = "default"
scopes = ["read:all"]

[[api_keys]]
id = "operator-1"
key_hash = "{hash_op}"
tenant = "default"
scopes = ["read:all", "mutate:run"]

[[api_keys]]
id = "admin-1"
key_hash = "{hash_ad}"
tenant = "default"
scopes = ["read:all", "mutate:run", "admin:approval", "admin:schema", "admin:ingest"]

[[branches]]
id = "kb"
protocol = "openapi"
trust = "T1"

[branches.openapi]
spec = "shop.openapi.json"
base_url = "https://kb.mock.local"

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

    #[derive(Clone)]
    struct KbAndShopFactory {
        mutated: Arc<Mutex<Vec<String>>>,
    }
    impl BranchFactory for KbAndShopFactory {
        fn build_branch<'a>(
            &'a self,
            _server_file: &'a ServerFile,
            _branch_index: usize,
            branch: &'a BranchSpec,
            _branch_uid: BranchUid,
        ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
            let id = branch.id.as_str().to_owned();
            let mutated = Arc::clone(&self.mutated);
            Box::pin(async move {
                if id == "kb" {
                    let kb_sdl = r#"
type KbDoc { id: ID! text: String! }
type Query { kbDocs: [KbDoc!]! }
"#;
                    let desc = ConnectorDescription {
                        connector_id: "kb".to_owned(),
                        connector_version: "1.0.0".to_owned(),
                        ngc_version: "gap/0.1".to_owned(),
                        protocol: ProtoProtocol::Grpc as i32,
                        spec_hash: "11".repeat(32),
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
                        schema_sdl: kb_sdl.to_owned(),
                        operations: vec![OperationDescriptor {
                            name: "kbDocs".to_owned(),
                            kind: OpKind::Query as i32,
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
                        .on_query(|_, _| {
                            let mut m = Map::new();
                            m.insert("id".to_owned(), Value::String("doc-t1".to_owned()));
                            m.insert(
                                "text".to_owned(),
                                Value::String("untrusted-t1-sku".to_owned()),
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
                        });
                    wrap_connector(&branch.id, conn).await
                } else {
                    let conn = mock_shop_connector(&id, mutated);
                    wrap_connector(&branch.id, conn).await
                }
            })
        }
    }

    let mutated = Arc::new(Mutex::new(Vec::new()));
    let assembled = assemble(
        &sf,
        &KbAndShopFactory {
            mutated: Arc::clone(&mutated),
        },
    )
    .await
    .unwrap();
    let app = router(Arc::clone(&assembled.app_state));

    let (st, body) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({
            "query": r#"mutation {
                gap {
                    submitTask(input: {
                        strategy: DAG,
                        steps: [
                            { id: "s0", gapql: "{ kbDocs { id text } }" },
                            {
                                id: "s1",
                                dependsOn: ["s0"],
                                gapql: "mutation ($sku: String!) { createOrder(sku: $sku) { id sku } }",
                                bindings: [{ fromStep: "s0", path: "/kbDocs/0/text", toVar: "sku", mode: VALUE }]
                            }
                        ]
                    }) { id state }
                }
            }"#
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "submitTask: {body}");
    let tid = body["data"]["gap"]["submitTask"]["id"]
        .as_str()
        .expect("task id")
        .to_owned();

    let mut approval_id = String::new();
    let mut last_view = Value::Null;
    for _ in 0..50 {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        let (_, tview) = post_json(
            &app,
            "/graphql",
            "key-readonly",
            json!({
                "query": format!(r#"{{ gap {{ task(id: "{tid}") {{ state pendingApproval {{ id action sideEffect }} }} }} }}"#)
            }),
        )
        .await;
        last_view = tview.clone();
        if tview["data"]["gap"]["task"]["state"] == "INPUT_REQUIRED" {
            approval_id = tview["data"]["gap"]["task"]["pendingApproval"]["id"]
                .as_str()
                .expect("approval id")
                .to_owned();
            break;
        }
    }
    assert!(
        !approval_id.is_empty(),
        "submitTask(DAG) with T1 -> REVERSIBLE binding MUST suspend at INPUT_REQUIRED, got: {last_view}"
    );
    assert_eq!(
        last_view["data"]["gap"]["task"]["pendingApproval"]["action"],
        "shop.createOrder"
    );
    assert_eq!(
        last_view["data"]["gap"]["task"]["pendingApproval"]["sideEffect"],
        "REVERSIBLE"
    );
    assert!(
        mutated.lock().unwrap().is_empty(),
        "0 mutations must execute before approval: {:?}",
        *mutated.lock().unwrap()
    );

    let (_, dec) = post_json(
        &app,
        "/graphql",
        "key-admin",
        json!({
            "query": format!(r#"mutation {{ gap {{ decideApproval(taskId: "{tid}", approvalId: "{approval_id}", decision: APPROVE) {{ id state }} }} }}"#)
        }),
    )
    .await;
    assert_eq!(
        dec["data"]["gap"]["decideApproval"]["state"], "COMPLETED",
        "decideApproval must resume and complete T1 -> REVERSIBLE task: {dec}"
    );
    assert_eq!(mutated.lock().unwrap().as_slice(), ["shop.createOrder"]);
}

// spec: FLOW-011, RUN-074, RUN-084
#[tokio::test]
async fn r6_p2_cancel_task_saga_compensation_failure_surfaces_needs_manual_intervention() {
    #[derive(Clone)]
    struct FailingCompFactory {
        mutated: Arc<Mutex<Vec<String>>>,
    }
    impl BranchFactory for FailingCompFactory {
        fn build_branch<'a>(
            &'a self,
            _server_file: &'a ServerFile,
            _branch_index: usize,
            branch: &'a BranchSpec,
            _branch_uid: BranchUid,
        ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
            let bid = branch.id.as_str().to_owned();
            let mutated = Arc::clone(&self.mutated);
            Box::pin(async move {
                let base = mock_shop_connector_with_delete_safe(&bid, Arc::clone(&mutated));
                let patched = base.on_mutate(move |req, _scope| {
                    if !req.dry_run {
                        mutated.lock().unwrap().push(req.operation.clone());
                    }
                    if req.operation.ends_with("cancelOrder") {
                        return Err(gap_core::error::NgcErrorInfo::new(
                            gap_core::error::NgcErrorCode::Unavailable,
                            "compensation endpoint down",
                        ));
                    }
                    let mut m = Map::new();
                    m.insert("id".to_owned(), Value::String("ord-999".to_owned()));
                    m.insert("sku".to_owned(), Value::String("sku-created".to_owned()));
                    m.insert("ok".to_owned(), Value::Bool(true));
                    let s = json_map_to_prost_struct(&m);
                    Ok(MutateResponse {
                        outcome: MutationOutcome::OutcomeApplied as i32,
                        was_replayed: false,
                        result: Some(s),
                        dry_run_report: None,
                        compensation_token: String::new(),
                        error: None,
                    })
                });
                wrap_connector(&branch.id, patched).await
            })
        }
    }

    let dir = TempDir::new().unwrap();
    let policies = setup_policies_dir(dir.path());
    let toml_str = build_server_toml(dir.path(), Some(&policies), true, true, false, "T0", true);
    let sf = load_server_file(dir.path(), &toml_str);
    let mutated = Arc::new(Mutex::new(Vec::new()));
    let assembled = assemble(
        &sf,
        &FailingCompFactory {
            mutated: Arc::clone(&mutated),
        },
    )
    .await
    .unwrap();
    let app = router(Arc::clone(&assembled.app_state));

    // A. submitTask(DAG, saga: true) suspended at s1 -> cancelTask surfaces FAILED + needs_manual_intervention.
    let (_, sub_body) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({
            "query": r#"mutation {
                gap {
                    submitTask(input: {
                        strategy: DAG,
                        saga: true,
                        steps: [
                            { id: "s0", gapql: "mutation { createOrder(sku: \"saga-cancel-1\") { id sku } }" },
                            { id: "s1", dependsOn: ["s0"], gapql: "mutation { deleteSafe(id: \"ord-999\") { id ok } }" }
                        ]
                    }) { id state }
                }
            }"#
        }),
    )
    .await;
    let tid_a = sub_body["data"]["gap"]["submitTask"]["id"]
        .as_str()
        .expect("tid_a")
        .to_owned();
    let mut paused_a = false;
    for _ in 0..50 {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        let (_, tview) = post_json(
            &app,
            "/graphql",
            "key-readonly",
            json!({ "query": format!(r#"{{ gap {{ task(id: "{tid_a}") {{ state }} }} }}"#) }),
        )
        .await;
        if tview["data"]["gap"]["task"]["state"] == "INPUT_REQUIRED" {
            paused_a = true;
            break;
        }
    }
    assert!(paused_a, "submitTask(DAG, saga: true) must pause at s1");

    let (can_st_a, can_body_a) = post_json(
        &app,
        "/graphql",
        "key-admin",
        json!({
            "query": format!(r#"mutation {{ gap {{ cancelTask(id: "{tid_a}", reason: "user abort") {{ id state error {{ code message }} }} }} }}"#)
        }),
    )
    .await;
    assert_eq!(can_st_a, StatusCode::OK, "cancelTask A: {can_body_a}");
    assert_eq!(
        can_body_a["data"]["gap"]["cancelTask"]["state"], "FAILED",
        "cancelTask on failed saga compensation must surface FAILED: {can_body_a}"
    );
    assert!(
        can_body_a["data"]["gap"]["cancelTask"]["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("needs_manual_intervention"),
        "{can_body_a}"
    );

    // B. runPipeline(saga: true) suspended at s2 after s1 executed -> cancelTask surfaces FAILED + needs_manual_intervention.
    mutated.lock().unwrap().clear();
    let (_, pipe_body) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({
            "query": r#"mutation {
                gap {
                    runPipeline(input: {
                        saga: true,
                        steps: [
                            { id: "s0", gapql: "{ orders(first: 1) { id } }" },
                            { id: "s1", dependsOn: ["s0"], gapql: "mutation { createOrder(sku: \"pipe-cancel-1\") { id sku } }" },
                            {
                                id: "s2",
                                dependsOn: ["s0", "s1"],
                                gapql: "mutation ($oid: ID!) { deleteSafe(id: $oid) { id ok } }",
                                bindings: [{ fromStep: "s0", path: "/orders/0/id", toVar: "oid", mode: VALUE }]
                            }
                        ]
                    }) { taskId state pendingApproval { id } }
                }
            }"#
        }),
    )
    .await;
    assert_eq!(
        pipe_body["data"]["gap"]["runPipeline"]["state"], "INPUT_REQUIRED",
        "{pipe_body}"
    );
    let tid_b = pipe_body["data"]["gap"]["runPipeline"]["taskId"]
        .as_str()
        .expect("tid_b")
        .to_owned();
    let (can_st_b, can_body_b) = post_json(
        &app,
        "/graphql",
        "key-admin",
        json!({
            "query": format!(r#"mutation {{ gap {{ cancelTask(id: "{tid_b}", reason: "user abort") {{ id state error {{ code message }} }} }} }}"#)
        }),
    )
    .await;
    assert_eq!(can_st_b, StatusCode::OK, "cancelTask B: {can_body_b}");
    assert_eq!(
        can_body_b["data"]["gap"]["cancelTask"]["state"], "FAILED",
        "cancelTask on failed runPipeline saga compensation must surface FAILED: {can_body_b}"
    );
    assert!(
        can_body_b["data"]["gap"]["cancelTask"]["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("needs_manual_intervention"),
        "{can_body_b}"
    );
}

// spec: FLOW-003, FLOW-006
#[tokio::test]
async fn r6_p2_run_pipeline_foreach_item_on_mutation_rejects_before_prior_wave_executes() {
    let dir = TempDir::new().unwrap();
    let (_assembled, app, mutated, _sf) =
        assemble_mock_shop(&dir, true, true, false, false, "T0", true).await;

    let (st, body) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({
            "query": r#"mutation {
                gap {
                    runPipeline(input: {
                        steps: [
                            { id: "s0", gapql: "{ orders(first: 2) { id sku } }" },
                            { id: "s1", gapql: "mutation { createOrder(sku: \"pre-wave\") { id } }" },
                            {
                                id: "s2",
                                dependsOn: ["s0", "s1"],
                                gapql: "mutation ($sku: String!) { createOrder(sku: $sku) { id } }",
                                bindings: [{ fromStep: "s0", path: "/orders/[*]/sku", toVar: "sku", mode: FOREACH_ITEM }]
                            }
                        ]
                    }) { state partial steps { id status } }
                }
            }"#
        }),
    )
    .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "response: {body}");
    assert_eq!(
        body["errors"][0]["extensions"]["code"], "GAP_UNSUPPORTED_FEATURE",
        "PlanLayer must reject FOREACH_ITEM targeting Mutation pre-execution: {body}"
    );
    assert!(
        mutated.lock().unwrap().is_empty(),
        "prior-wave mutation s1 MUST NOT execute when s2 FOREACH_ITEM targets Mutation: {:?}",
        *mutated.lock().unwrap()
    );
}

// spec: FLOW-012, REC-006, REC-009
#[tokio::test]
async fn r6_p2_submit_task_bound_gapql_mutation_included_in_signed_receipt_and_provenance() {
    let dir = TempDir::new().unwrap();
    let (_assembled, app, mutated, sf) =
        assemble_mock_shop(&dir, true, true, false, false, "T0", true).await;
    let state_dir = resolve_state_dir(&sf);
    let (signing_key, _) = load_or_create_signing_key(&sf, &state_dir).unwrap();
    let verifying_key = signing_key.verifying_key().unwrap();

    let (st, sub_body) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({
            "query": r#"mutation {
                gap {
                    submitTask(input: {
                        strategy: DAG,
                        steps: [
                            { id: "s0", gapql: "{ orders(first: 1) { id sku } }" },
                            {
                                id: "s1",
                                dependsOn: ["s0"],
                                gapql: "mutation ($sku: String!) { createOrder(sku: $sku) { id } }",
                                bindings: [{ fromStep: "s0", path: "/orders/0/sku", toVar: "sku", mode: VALUE }]
                            }
                        ]
                    }) { id state }
                }
            }"#,
            "extensions": { "gap": { "features": ["executionReceipt"] } }
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "submitTask: {sub_body}");
    let prov = sub_body["extensions"]["gap"]["provenance"]
        .as_array()
        .expect("provenance array");
    let prov_ops: Vec<(&str, &str)> = prov
        .iter()
        .map(|p| {
            (
                p["stepId"].as_str().unwrap_or(""),
                p["operation"].as_str().unwrap_or(""),
            )
        })
        .collect();
    assert!(
        prov_ops.contains(&("s0", "shop.orders")) && prov_ops.contains(&("s1", "shop.createOrder")),
        "provenance must include both s0 (shop.orders) and bound s1 (shop.createOrder): {prov_ops:?}"
    );
    assert!(
        !prov_ops
            .iter()
            .any(|(_, op)| *op == "shop.id" || *op == "shop.sku"),
        "provenance must not emit non-operation scalar subfields: {prov_ops:?}"
    );

    let tid = sub_body["data"]["gap"]["submitTask"]["id"]
        .as_str()
        .expect("tid");
    let mut completed_body = Value::Null;
    for _ in 0..50 {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        let (_, tview) = post_json(
            &app,
            "/graphql",
            "key-readonly",
            json!({
                "query": format!(r#"{{ gap {{ task(id: "{tid}") {{ id state }} }} }}"#),
                "extensions": { "gap": { "features": ["executionReceipt"] } }
            }),
        )
        .await;
        if tview["data"]["gap"]["task"]["state"] == "COMPLETED" {
            completed_body = tview;
            break;
        }
    }
    assert_eq!(
        completed_body["data"]["gap"]["task"]["state"], "COMPLETED",
        "task did not complete: {completed_body}"
    );
    assert_eq!(mutated.lock().unwrap().as_slice(), ["shop.createOrder"]);

    let vc = &completed_body["extensions"]["gap"]["receipt"];
    assert!(
        vc["proof"]["proofValue"].is_string(),
        "expected signed VC: {vc}"
    );
    verify_execution_receipt_json(
        &serde_json::to_string(vc).unwrap(),
        &verifying_key,
        &ReceiptVerifyOptions::default(),
    )
    .expect("receipt VC must verify");

    let branches = vc["credentialSubject"]["branches"]
        .as_array()
        .expect("branches");
    let op_ids: Vec<&str> = branches
        .iter()
        .filter_map(|b| b["operationId"].as_str())
        .collect();
    assert_eq!(
        op_ids,
        vec!["shop.createOrder", "shop.orders"],
        "receipt branches must include exact root operations without leaf scalar fields: {op_ids:?}"
    );
    assert_eq!(
        vc["credentialSubject"]["taintSummary"]["sideEffect"], true,
        "taintSummary.sideEffect must be true when bound mutation step executed: {vc}"
    );
}

// spec: FED-010, NGC-031
#[tokio::test]
async fn r6_p1_f5_peer_inbound_mutate_dry_run_skips_approval_and_preserves_replay_guard() {
    use gap_exec::mutate::ApprovalGate;
    use gap_store::tasks::InMemoryTaskStore;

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

[federation]
node_id = "peer-dry-run"
inbound_enabled = true

[federation.mtls]
require_client_cert = false

[auth]
allow_anonymous = false

[[api_keys]]
id = "operator-1"
key_hash = "{hash_op}"
tenant = "default"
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
        policies_dir.display(),
    );
    let sf = load_server_file(dir.path(), &toml_text);
    let mutated = Arc::new(Mutex::new(Vec::new()));
    let assembled = assemble(
        &sf,
        &MockShopFactory {
            mutated: Arc::clone(&mutated),
        },
    )
    .await
    .unwrap();
    let app = router(Arc::clone(&assembled.app_state));

    // 1. dryRun=true with approval=None succeeds with OUTCOME_DRY_RUN and executes 0 live mutations.
    let (dry_st, dry_body) = post_json(
        &app,
        "/gap/ngc/v1/Mutate",
        "key-operator",
        json!({
            "ctx": {
                "requestId": "req-dry-1",
                "tenantId": "default",
                "idempotencyKey": "idem-dry-peer-1",
                "remainingCostUnits": 100
            },
            "operation": "shop.createOrder",
            "arguments": { "sku": "sku-dry" },
            "dryRun": true
        }),
    )
    .await;
    assert_eq!(
        dry_st,
        StatusCode::OK,
        "peer dryRun without approval: {dry_body}"
    );
    assert_eq!(dry_body["outcome"], "OUTCOME_DRY_RUN", "{dry_body}");
    assert!(mutated.lock().unwrap().is_empty());

    // 2. Build a real ApprovalProof signed by the server's signing key for ("shop.createOrder", args_hash, "idem-live-peer-1").
    let state_dir = resolve_state_dir(&sf);
    let signing_key =
        gap_server::runtime_m8::load_or_create_approval_signing_key(&sf, &state_dir).unwrap();
    let gate = ApprovalGate::new(
        Arc::new(InMemoryTaskStore::new()),
        Arc::new(gap_core::clock::SystemClock),
        signing_key,
    );
    let tenant = gap_core::ids::TenantScope::new(gap_core::ids::TenantId::default_tenant());
    let pending = gate
        .request_approval(
            &tenant,
            "operator-1",
            "shop",
            "shop.createOrder",
            gap_core::snapshot::SideEffectLevel::Reversible,
            &json!({ "sku": "sku-live" }),
            "idem-live-peer-1",
            true,
        )
        .unwrap();
    let decision = gate
        .decide_approval(&tenant, pending.task_id, "admin-approver", true, Some("ok"))
        .unwrap();
    let proof = match decision {
        gap_exec::mutate::ApprovalDecisionOutcome::Approved { proof, .. } => proof,
        other => panic!("expected approved proof, got {other:?}"),
    };
    let decided_at_str = proof.decided_at.as_ref().map(|ts| {
        let nanos = i128::from(ts.seconds) * 1_000_000_000 + i128::from(ts.nanos);
        gap_core::clock::Timestamp::from_unix_nanos(nanos)
            .unwrap()
            .to_string()
    });
    let proof_json = json!({
        "approvalId": proof.approval_id,
        "decidedBy": proof.decided_by,
        "decidedAt": decided_at_str,
        "signature": proof.signature,
    });

    // 3. dryRun=true WITH valid ApprovalProof succeeds AND does NOT consume replay_guard.
    let (dry_proof_st, dry_proof_body) = post_json(
        &app,
        "/gap/ngc/v1/Mutate",
        "key-operator",
        json!({
            "ctx": {
                "requestId": "req-dry-2",
                "tenantId": "default",
                "idempotencyKey": "idem-live-peer-1",
                "remainingCostUnits": 100
            },
            "operation": "shop.createOrder",
            "arguments": { "sku": "sku-live" },
            "dryRun": true,
            "approval": proof_json
        }),
    )
    .await;
    assert_eq!(
        dry_proof_st,
        StatusCode::OK,
        "dryRun with valid approval proof must succeed: {dry_proof_body}"
    );
    assert_eq!(dry_proof_body["outcome"], "OUTCOME_DRY_RUN");
    assert!(mutated.lock().unwrap().is_empty());

    // 4. Subsequent live dryRun=false with the SAME ApprovalProof succeeds (replay_guard was not consumed).
    let (live_st, live_body) = post_json(
        &app,
        "/gap/ngc/v1/Mutate",
        "key-operator",
        json!({
            "ctx": {
                "requestId": "req-live-1",
                "tenantId": "default",
                "idempotencyKey": "idem-live-peer-1",
                "remainingCostUnits": 100
            },
            "operation": "shop.createOrder",
            "arguments": { "sku": "sku-live" },
            "dryRun": false,
            "approval": proof_json
        }),
    )
    .await;
    assert_eq!(
        live_st,
        StatusCode::OK,
        "live mutate after dryRun must still accept the unconsumed ApprovalProof: {live_body}"
    );
    assert_eq!(live_body["outcome"], "OUTCOME_APPLIED");
    assert_eq!(mutated.lock().unwrap().as_slice(), ["createOrder"]);

    // 5. dryRun=true with a forged ApprovalProof fails closed (403 Forbidden).
    let (forged_st, _) = post_json(
        &app,
        "/gap/ngc/v1/Mutate",
        "key-operator",
        json!({
            "ctx": {
                "requestId": "req-dry-forged",
                "tenantId": "default",
                "idempotencyKey": "idem-dry-forged",
                "remainingCostUnits": 100
            },
            "operation": "shop.createOrder",
            "arguments": { "sku": "sku-dry" },
            "dryRun": true,
            "approval": {
                "approvalId": proof.approval_id,
                "decidedBy": "admin-approver",
                "signature": "forged-sig"
            }
        }),
    )
    .await;
    assert_eq!(forged_st, StatusCode::FORBIDDEN);
}

// spec: FLOW-008, SEC-084
#[tokio::test]
async fn r7_p2_submit_task_approved_t1_commits_session_risk_and_blocks_followup_reversible_mutation()
 {
    let dir = TempDir::new().unwrap();
    let _spec = minimal_openapi_doc(dir.path());
    let policies_dir = setup_policies_dir(dir.path());
    let sqlite_path = dir.path().join("state/gap.db");
    let hash_op = hex_encode(&blake3_hash(b"key-operator"));
    let hash_ad = hex_encode(&blake3_hash(b"key-admin"));
    let hash_ro = hex_encode(&blake3_hash(b"key-readonly"));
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
id = "agent-ro"
key_hash = "{hash_ro}"
tenant = "default"
scopes = ["read:all"]

[[api_keys]]
id = "operator-1"
key_hash = "{hash_op}"
tenant = "default"
scopes = ["read:all", "mutate:run"]

[[api_keys]]
id = "admin-1"
key_hash = "{hash_ad}"
tenant = "default"
scopes = ["read:all", "mutate:run", "admin:approval", "tasks:decide", "admin:schema", "admin:ingest"]

[[branches]]
id = "kb"
protocol = "openapi"
trust = "T1"

[branches.openapi]
spec = "shop.openapi.json"
base_url = "https://kb.mock.local"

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

    #[derive(Clone)]
    struct KbAndShopFactory {
        mutated: Arc<Mutex<Vec<String>>>,
    }
    impl BranchFactory for KbAndShopFactory {
        fn build_branch<'a>(
            &'a self,
            _server_file: &'a ServerFile,
            _branch_index: usize,
            branch: &'a BranchSpec,
            _branch_uid: BranchUid,
        ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
            let id = branch.id.as_str().to_owned();
            let mutated = Arc::clone(&self.mutated);
            Box::pin(async move {
                if id == "kb" {
                    let kb_sdl = r#"
type KbDoc { id: ID! text: String! }
type Query { kbDocs: [KbDoc!]! }
"#;
                    let desc = ConnectorDescription {
                        connector_id: "kb".to_owned(),
                        connector_version: "1.0.0".to_owned(),
                        ngc_version: "gap/0.1".to_owned(),
                        protocol: ProtoProtocol::Grpc as i32,
                        spec_hash: "11".repeat(32),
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
                        schema_sdl: kb_sdl.to_owned(),
                        operations: vec![OperationDescriptor {
                            name: "kbDocs".to_owned(),
                            kind: OpKind::Query as i32,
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
                        .on_query(|_, _| {
                            let mut m = Map::new();
                            m.insert("id".to_owned(), Value::String("doc-t1".to_owned()));
                            m.insert("text".to_owned(), Value::String("sku-t1-risk".to_owned()));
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
                } else {
                    let conn = mock_shop_connector(&id, mutated);
                    wrap_connector(&branch.id, conn).await
                }
            })
        }
    }

    let mutated = Arc::new(Mutex::new(Vec::new()));
    let assembled = assemble(
        &sf,
        &KbAndShopFactory {
            mutated: Arc::clone(&mutated),
        },
    )
    .await
    .unwrap();
    let app = router(Arc::clone(&assembled.app_state));

    let (st, body) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({
            "query": r#"mutation {
                gap {
                    submitTask(input: {
                        contextId: "ctx-r7-session-risk",
                        strategy: DAG,
                        steps: [
                            { id: "s0", gapql: "{ kbDocs { id text } }" },
                            {
                                id: "s1",
                                dependsOn: ["s0"],
                                gapql: "mutation ($sku: String!) { createOrder(sku: $sku) { id sku } }",
                                bindings: [{ fromStep: "s0", path: "/kbDocs/0/text", toVar: "sku", mode: VALUE }]
                            }
                        ]
                    }) { id state }
                }
            }"#
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "submitTask: {body}");
    let tid = body["data"]["gap"]["submitTask"]["id"]
        .as_str()
        .expect("tid")
        .to_owned();

    let mut approval_id = String::new();
    for _ in 0..50 {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        let (_, tview) = post_json(
            &app,
            "/graphql",
            "key-readonly",
            json!({
                "query": format!(r#"{{ gap {{ task(id: "{tid}") {{ state pendingApproval {{ id }} }} }} }}"#)
            }),
        )
        .await;
        if tview["data"]["gap"]["task"]["state"] == "INPUT_REQUIRED" {
            approval_id = tview["data"]["gap"]["task"]["pendingApproval"]["id"]
                .as_str()
                .expect("aid")
                .to_owned();
            break;
        }
    }
    assert!(!approval_id.is_empty(), "task must pause at INPUT_REQUIRED");

    let (_, dec) = post_json(
        &app,
        "/graphql",
        "key-admin",
        json!({
            "query": format!(r#"mutation {{ gap {{ decideApproval(taskId: "{tid}", approvalId: "{approval_id}", decision: APPROVE) {{ id state }} }} }}"#)
        }),
    )
    .await;
    assert_eq!(
        dec["data"]["gap"]["decideApproval"]["state"], "COMPLETED",
        "{dec}"
    );
    assert_eq!(mutated.lock().unwrap().as_slice(), ["shop.createOrder"]);

    // Follow-up unapproved REVERSIBLE mutation in the SAME contextId must be rejected 403 GAP_FORBIDDEN.
    let (fu_st, fu_body) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({
            "query": r#"mutation { createOrder(sku: "unapproved-followup") { id sku } }"#,
            "extensions": { "gap": { "contextId": "ctx-r7-session-risk" } }
        }),
    )
    .await;
    assert_eq!(
        fu_st,
        StatusCode::FORBIDDEN,
        "expected 403 GAP_FORBIDDEN, got: {fu_body}"
    );
    assert_eq!(fu_body["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN");
    assert_eq!(
        mutated.lock().unwrap().as_slice(),
        ["shop.createOrder"],
        "0 additional mutations allowed after session risk escalated"
    );
}
