//! Integration tests for `m8_runtime` (`tasks_and_direct_mutations`).

use crate::helpers::*;

// spec: FLOW-001, FLOW-003, FLOW-011
#[tokio::test]
async fn submit_task_executes_operation_persisted_operation_id_and_saga_compensation() {
    let dir = TempDir::new().unwrap();
    let policies = setup_policies_dir(dir.path());
    let toml_str = build_server_toml(dir.path(), Some(&policies), true, false, false, "T0", true);
    let sf = load_server_file(dir.path(), &toml_str);

    let mut store = gap_ql::InMemoryPersistedStore::new();
    let orders_doc = "{ orders(first: 1) { id sku } }";
    let orders_pid = store.register(orders_doc);

    let mutated = Arc::new(Mutex::new(Vec::new()));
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
            let mutated = Arc::clone(&self.mutated);
            Box::pin(async move {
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
    ordersCount(first: Int): Int!
}
type Mutation {
    createOrder(sku: String!): Order! @compensate(with: "cancelOrder")
    cancelOrder(id: ID!): MutOut!
    deleteOrder(id: ID!): MutOut!
}
"#;
                let op = |name: &str, kind: OpKind, se: SideEffectHint, comp: &str| {
                    OperationDescriptor {
                        name: name.to_owned(),
                        kind: kind as i32,
                        description: format!("m8 shop op {name}"),
                        input_schema: None,
                        output_schema: None,
                        side_effect_hint: se as i32,
                        idempotent_hint: kind == OpKind::Query
                            || se != SideEffectHint::SeIrreversible,
                        supports_dry_run: kind == OpKind::Mutation,
                        compensation_operation: comp.to_owned(),
                        examples: Vec::new(),
                        cost_weight: 1,
                        pagination: 0,
                        key_fields: vec!["id".to_owned()],
                        annotations: HashMap::new(),
                    }
                };
                let desc = ConnectorDescription {
                    connector_id: branch.id.as_str().to_owned(),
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
                        op("ordersCount", OpKind::Query, SideEffectHint::SeNone, ""),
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
                let mut conn = mock_shop_connector(branch.id.as_str(), mutated);
                conn = conn
                    .on_describe(move |_, _| {
                        Ok(DescribeResponse {
                            description: Some(desc.clone()),
                            ..DescribeResponse::default()
                        })
                    })
                    .on_query(|req, _scope| {
                        if req.operation == "order" || req.operation == "shop.order" {
                            return Err(gap_core::error::NgcErrorInfo::new(
                                gap_core::error::NgcErrorCode::UpstreamError,
                                "order lookup failed",
                            ));
                        }
                        let mut m = Map::new();
                        if req.operation.ends_with("ordersCount") {
                            m.insert("value".to_owned(), Value::from(7));
                        } else {
                            m.insert("id".to_owned(), Value::String("ord-101".to_owned()));
                            m.insert("sku".to_owned(), Value::String("sku-alpha".to_owned()));
                        }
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

    let assembled = assemble_with_persisted_store(
        &sf,
        &FailOrderFactory {
            mutated: Arc::clone(&mutated),
        },
        Arc::new(store),
    )
    .await
    .unwrap();
    let app = router(Arc::clone(&assembled.app_state));

    // 1. `submitTask` with scalar `operation: "shop.ordersCount"`
    let (op_st, op_body) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({
            "query": r#"mutation { gap { submitTask(input: { strategy: SINGLE, steps: [{ id: "s1", operation: "shop.ordersCount", variables: { first: 1 } }] }) { id state steps { id state result error { code message } } } } }"#
        }),
    )
    .await;
    assert_eq!(op_st, StatusCode::OK, "submitTask operation: {op_body}");
    assert_eq!(op_body["data"]["gap"]["submitTask"]["state"], "COMPLETED");
    assert_eq!(
        op_body["data"]["gap"]["submitTask"]["steps"][0]["result"]["ordersCount"],
        7
    );

    // 2. `submitTask` with registered `persistedOperationId`
    let (pid_st, pid_body) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({
            "query": format!(r#"mutation {{ gap {{ submitTask(input: {{ strategy: SINGLE, steps: [{{ id: "s1", persistedOperationId: "{orders_pid}" }}] }}) {{ id state steps {{ id state result error {{ code message }} }} }} }} }}"#)
        }),
    )
    .await;
    assert_eq!(
        pid_st,
        StatusCode::OK,
        "submitTask persistedOperationId: {pid_body}"
    );
    assert_eq!(pid_body["data"]["gap"]["submitTask"]["state"], "COMPLETED");
    assert_eq!(
        pid_body["data"]["gap"]["submitTask"]["steps"][0]["result"]["orders"][0]["sku"],
        "sku-alpha"
    );

    // 3. `submitTask` with `saga: true` where step 1 executes `createOrder` (@compensate `cancelOrder`)
    //    and step 2 fails on `order(id: "fail")`, triggering automatic `@compensate` (`cancelOrder`).
    let (saga_st, saga_body) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({
            "query": r#"mutation { gap { submitTask(input: { strategy: SEQUENTIAL, saga: true, steps: [{ id: "s1", gapql: "mutation { createOrder(sku: \"saga-sku\") { id sku } }" }, { id: "s2", dependsOn: ["s1"], gapql: "{ order(id: \"fail\") { id } }" }] }) { id state } } }"#
        }),
    )
    .await;
    assert_eq!(saga_st, StatusCode::OK, "submitTask saga: {saga_body}");
    let saga_tid = saga_body["data"]["gap"]["submitTask"]["id"]
        .as_str()
        .expect("saga task id")
        .to_owned();

    let mut final_state = String::new();
    for _ in 0..40 {
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        let (_, poll_body) = post_json(
            &app,
            "/graphql",
            "key-readonly",
            json!({
                "query": format!(r#"{{ gap {{ task(id: "{saga_tid}") {{ id state error {{ code message }} }} }} }}"#)
            }),
        )
        .await;
        final_state = poll_body["data"]["gap"]["task"]["state"]
            .as_str()
            .unwrap_or("")
            .to_owned();
        if matches!(final_state.as_str(), "FAILED" | "COMPLETED" | "CANCELED") {
            break;
        }
    }
    assert_eq!(final_state, "FAILED");
    let ops = mutated.lock().unwrap().clone();
    assert_eq!(
        ops,
        vec!["shop.createOrder".to_owned(), "shop.cancelOrder".to_owned()],
        "saga submitTask failure on s2 must execute reverse @compensate cancelOrder: {ops:?}"
    );
}

// spec: REC-003, REC-009, RUN-072
#[tokio::test]
async fn direct_mutation_multi_field_idempotency_taint_summary_and_approval_proof_ref() {
    let dir = TempDir::new().unwrap();
    // 1. T1 multi-field direct mutation with shared Idempotency-Key + executionReceipt
    let (_assembled_t1, app_t1, mutated_t1, _sf_t1) =
        assemble_mock_shop(&dir, true, true, false, false, "T1", true).await;

    let multi_body = json!({
        "query": r#"mutation { m1: createOrder(sku: "sku-1") { id } m2: cancelOrder(id: "ord-1") { id ok } }"#,
        "extensions": { "gap": { "features": ["executionReceipt"] } }
    });
    let req1 = Request::builder()
        .method("POST")
        .uri("/graphql")
        .header(CONTENT_TYPE, "application/json")
        .header(AUTHORIZATION, "Bearer key-operator")
        .header("Idempotency-Key", "idem-multi-direct-1")
        .body(Body::from(serde_json::to_vec(&multi_body).unwrap()))
        .unwrap();
    let resp1 = app_t1.clone().oneshot(req1).await.unwrap();
    assert_eq!(resp1.status(), StatusCode::OK);
    let b1: Value = serde_json::from_slice(
        &axum::body::to_bytes(resp1.into_body(), 4 * 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(
        b1["errors"].as_array().is_none_or(Vec::is_empty),
        "multi-field direct mutation must not collide on Idempotency-Key: {b1}"
    );
    assert_eq!(b1["data"]["m1"]["id"], "ord-999");
    assert_eq!(b1["data"]["m2"]["ok"], true);
    assert_eq!(
        b1["extensions"]["gap"]["receipt"]["credentialSubject"]["taintSummary"]["untrustedInput"],
        true,
        "T1 direct mutation receipt must report untrustedInput=true: {b1}"
    );
    assert_eq!(
        b1["extensions"]["gap"]["receipt"]["credentialSubject"]["taintSummary"]["sideEffect"],
        true
    );

    // Replay with the same Idempotency-Key returns cached results without re-calling upstream.
    let before_replay_len = mutated_t1.lock().unwrap().len();
    let req_replay = Request::builder()
        .method("POST")
        .uri("/graphql")
        .header(CONTENT_TYPE, "application/json")
        .header(AUTHORIZATION, "Bearer key-operator")
        .header("Idempotency-Key", "idem-multi-direct-1")
        .body(Body::from(serde_json::to_vec(&multi_body).unwrap()))
        .unwrap();
    let resp_replay = app_t1.clone().oneshot(req_replay).await.unwrap();
    assert_eq!(resp_replay.status(), StatusCode::OK);
    let b_replay: Value = serde_json::from_slice(
        &axum::body::to_bytes(resp_replay.into_body(), 4 * 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(b_replay["data"]["m1"]["id"], "ord-999");
    assert_eq!(mutated_t1.lock().unwrap().len(), before_replay_len);

    // 2. Approved IRREVERSIBLE direct mutation populates `approvalProofRef` in receipt,
    //    while forged ApprovalProof fails closed (`403 Forbidden`).
    let dir0 = TempDir::new().unwrap();
    let (_assembled_t0, app_t0, mutated_t0, sf_t0) =
        assemble_mock_shop(&dir0, true, true, false, false, "T0", true).await;

    let forged_req = Request::builder()
        .method("POST")
        .uri("/graphql")
        .header(CONTENT_TYPE, "application/json")
        .header(AUTHORIZATION, "Bearer key-operator")
        .header("Idempotency-Key", "idem-direct-irrev-1")
        .body(Body::from(
            serde_json::to_vec(&json!({
                "query": r#"mutation { deleteOrder(id: "ord-77") { id ok } }"#,
                "extensions": {
                    "gap": {
                        "features": ["executionReceipt"],
                        "approval": {
                            "approvalId": "appr-direct-forged",
                            "decidedBy": "admin",
                            "decidedAt": "2025-01-01T00:00:00Z",
                            "idempotencyKey": "idem-direct-irrev-1",
                            "signature": "Zm9yZ2VkLXNpZw=="
                        }
                    }
                }
            }))
            .unwrap(),
        ))
        .unwrap();
    let forged_resp = app_t0.clone().oneshot(forged_req).await.unwrap();
    assert_eq!(forged_resp.status(), StatusCode::FORBIDDEN);
    assert!(mutated_t0.lock().unwrap().is_empty());

    let state_dir = resolve_state_dir(&sf_t0);
    let sk =
        gap_server::runtime_m8::load_or_create_approval_signing_key(&sf_t0, &state_dir).unwrap();
    let approval_id = "appr-direct-irrev-1";
    let args_hash =
        gap_exec::mutate::canonical_args_hash("shop.deleteOrder", &json!({ "id": "ord-77" }));
    let decided_at = gap_core::clock::SystemClock.now_timestamp();
    let decided_at_str = decided_at.to_string();
    let real_proof = gap_exec::mutate::sign_approval_proof_v2(
        &sk,
        "default",
        "shop",
        approval_id,
        "admin",
        decided_at,
        "shop.deleteOrder",
        args_hash,
        "idem-direct-irrev-1",
    )
    .unwrap();

    let approved_req = Request::builder()
        .method("POST")
        .uri("/graphql")
        .header(CONTENT_TYPE, "application/json")
        .header(AUTHORIZATION, "Bearer key-operator")
        .header("Idempotency-Key", "idem-direct-irrev-1")
        .body(Body::from(
            serde_json::to_vec(&json!({
                "query": r#"mutation { deleteOrder(id: "ord-77") { id ok } }"#,
                "extensions": {
                    "gap": {
                        "features": ["executionReceipt"],
                        "approval": {
                            "approvalId": real_proof.approval_id,
                            "decidedBy": real_proof.decided_by,
                            "decidedAt": decided_at_str,
                            "idempotencyKey": "idem-direct-irrev-1",
                            "signature": real_proof.signature
                        }
                    }
                }
            }))
            .unwrap(),
        ))
        .unwrap();
    let app_resp = app_t0.clone().oneshot(approved_req).await.unwrap();
    assert_eq!(app_resp.status(), StatusCode::OK);
    let app_b: Value = serde_json::from_slice(
        &axum::body::to_bytes(app_resp.into_body(), 4 * 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(app_b["data"]["deleteOrder"]["ok"], true);
    assert_eq!(
        app_b["extensions"]["gap"]["receipt"]["credentialSubject"]["approvalProofRef"]["approvalId"],
        approval_id,
        "approved direct mutation receipt must populate approvalProofRef: {app_b}"
    );
}

// spec: FLOW-001, FLOW-008, RUN-071
#[tokio::test]
async fn multi_stage_run_pipeline_suspends_twice_and_completes_both_irreversible_steps() {
    let dir = TempDir::new().unwrap();
    let (_assembled, app, mutated, _sf) =
        assemble_mock_shop(&dir, true, true, false, false, "T0", true).await;

    let (p_st, p_body) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({
            "query": r#"mutation { gap { runPipeline(input: { saga: false, idempotencyKey: "multi-stage-pipe-1", steps: [{ id: "s0", gapql: "{ orders(first: 1) { id } }" }, { id: "s1", dependsOn: ["s0"], gapql: "mutation { deleteOrder(id: \"ord-1\") { id ok } }" }, { id: "s2", dependsOn: ["s1"], gapql: "mutation { deleteOrder(id: \"ord-2\") { id ok } }" }] }) { taskId state pendingApproval { id action } steps { id status } } } }"#
        }),
    )
    .await;
    assert_eq!(p_st, StatusCode::OK, "initial runPipeline: {p_body}");
    assert_eq!(
        p_body["data"]["gap"]["runPipeline"]["state"],
        "INPUT_REQUIRED"
    );
    let task1 = p_body["data"]["gap"]["runPipeline"]["taskId"]
        .as_str()
        .expect("task1")
        .to_owned();
    let appr1 = p_body["data"]["gap"]["runPipeline"]["pendingApproval"]["id"]
        .as_str()
        .expect("appr1")
        .to_owned();
    assert!(mutated.lock().unwrap().is_empty());

    // First approval executes s1 and suspends at s2 with a new taskId & pendingApproval.
    let (d1_st, d1_body) = post_json(
        &app,
        "/graphql",
        "key-admin",
        json!({
            "query": "mutation($tid: ID!, $aid: ID!) { gap { decideApproval(taskId: $tid, approvalId: $aid, decision: APPROVE) { id state pendingApproval { id action } steps { id state } } } }",
            "variables": { "tid": task1, "aid": appr1 }
        }),
    )
    .await;
    assert_eq!(d1_st, StatusCode::OK, "1st decideApproval: {d1_body}");
    assert_eq!(
        d1_body["data"]["gap"]["decideApproval"]["state"],
        "INPUT_REQUIRED"
    );
    let task2 = d1_body["data"]["gap"]["decideApproval"]["id"]
        .as_str()
        .expect("task2")
        .to_owned();
    assert_ne!(task2, task1, "2nd suspension must expose new task2 id");
    let appr2 = d1_body["data"]["gap"]["decideApproval"]["pendingApproval"]["id"]
        .as_str()
        .expect("2nd pendingApproval must be populated")
        .to_owned();
    assert_eq!(mutated.lock().unwrap().len(), 1);

    // Second approval executes s2 and completes the pipeline.
    let (d2_st, d2_body) = post_json(
        &app,
        "/graphql",
        "key-admin",
        json!({
            "query": "mutation($tid: ID!, $aid: ID!) { gap { decideApproval(taskId: $tid, approvalId: $aid, decision: APPROVE) { id state pendingApproval { id } steps { id state } } } }",
            "variables": { "tid": task2, "aid": appr2 }
        }),
    )
    .await;
    assert_eq!(d2_st, StatusCode::OK, "2nd decideApproval: {d2_body}");
    assert_eq!(
        d2_body["data"]["gap"]["decideApproval"]["state"],
        "COMPLETED"
    );
    assert_eq!(
        d2_body["data"]["gap"]["decideApproval"]["steps"][2]["state"],
        "COMPLETED"
    );
    assert_eq!(
        mutated.lock().unwrap().len(),
        2,
        "both s1 and s2 IRREVERSIBLE deleteOrder mutations must have executed exactly once each"
    );
}

// spec: REC-003, INV-14
#[tokio::test]
async fn direct_mutation_forged_approval_on_reversible_and_mixed_failure_omit_approval_proof_ref() {
    let dir = TempDir::new().unwrap();
    let policies = setup_policies_dir(dir.path());
    let toml_str = build_server_toml(dir.path(), Some(&policies), true, false, false, "T0", true);
    let sf = load_server_file(dir.path(), &toml_str);

    let mutated = Arc::new(Mutex::new(Vec::new()));
    #[derive(Clone)]
    struct FailDeleteFactory {
        mutated: Arc<Mutex<Vec<String>>>,
    }
    impl BranchFactory for FailDeleteFactory {
        fn build_branch<'a>(
            &'a self,
            _server_file: &'a ServerFile,
            _branch_index: usize,
            branch: &'a BranchSpec,
            _branch_uid: BranchUid,
        ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
            let mutated = Arc::clone(&self.mutated);
            Box::pin(async move {
                let mut conn = mock_shop_connector(branch.id.as_str(), Arc::clone(&mutated));
                conn = conn.on_mutate(move |req, _scope| {
                    mutated.lock().unwrap().push(req.operation.clone());
                    if req.operation == "shop.deleteOrder" || req.operation == "deleteOrder" {
                        return Err(gap_core::error::NgcErrorInfo::new(
                            gap_core::error::NgcErrorCode::UpstreamError,
                            "delete failed downstream",
                        ));
                    }
                    let mut m = Map::new();
                    m.insert("id".to_owned(), Value::String("ord-999".to_owned()));
                    m.insert("sku".to_owned(), Value::String("sku-rev".to_owned()));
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
                wrap_connector(&branch.id, conn).await
            })
        }
    }

    let assembled = assemble(
        &sf,
        &FailDeleteFactory {
            mutated: Arc::clone(&mutated),
        },
    )
    .await
    .unwrap();
    let app = router(Arc::clone(&assembled.app_state));

    // 1. Forged ApprovalProof on a REVERSIBLE direct mutation must NEVER populate `approvalProofRef`.
    let forged_rev_req = Request::builder()
        .method("POST")
        .uri("/graphql")
        .header(CONTENT_TYPE, "application/json")
        .header(AUTHORIZATION, "Bearer key-operator")
        .header("Idempotency-Key", "idem-forged-rev-1")
        .body(Body::from(
            serde_json::to_vec(&json!({
                "query": r#"mutation { createOrder(sku: "sku-forged-rev") { id } }"#,
                "extensions": {
                    "gap": {
                        "features": ["executionReceipt"],
                        "approval": {
                            "approvalId": "appr-forged-rev",
                            "decidedBy": "admin",
                            "decidedAt": "2025-01-01T00:00:00Z",
                            "idempotencyKey": "idem-forged-rev-1",
                            "signature": "Zm9yZ2VkLXNpZw=="
                        }
                    }
                }
            }))
            .unwrap(),
        ))
        .unwrap();
    let forged_rev_resp = app.clone().oneshot(forged_rev_req).await.unwrap();
    assert_eq!(forged_rev_resp.status(), StatusCode::OK);
    let forged_rev_body: Value = serde_json::from_slice(
        &axum::body::to_bytes(forged_rev_resp.into_body(), 4 * 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(forged_rev_body["data"]["createOrder"]["id"], "ord-999");
    let receipt1 = &forged_rev_body["extensions"]["gap"]["receipt"];
    assert!(
        receipt1.is_object(),
        "expected executionReceipt on REVERSIBLE mutation: {forged_rev_body}"
    );
    assert!(
        receipt1["credentialSubject"]["approvalProofRef"].is_null(),
        "forged ApprovalProof on REVERSIBLE mutation must NOT populate approvalProofRef: {receipt1}"
    );

    // 2. Mixed `{ m1: createOrder (Reversible), m2: deleteOrder (Irreversible, fails downstream) }`:
    //    even with a valid ApprovalProof for m2, m1 applying while m2 fails must NOT attest approvalProofRef.
    let state_dir = resolve_state_dir(&sf);
    let sk = gap_server::runtime_m8::load_or_create_approval_signing_key(&sf, &state_dir).unwrap();
    let args_hash =
        gap_exec::mutate::canonical_args_hash("shop.deleteOrder", &json!({ "id": "ord-fail" }));
    let decided_at = gap_core::clock::SystemClock.now_timestamp();
    let decided_at_str = decided_at.to_string();
    let proof_m2 = gap_exec::mutate::sign_approval_proof_v2(
        &sk,
        "default",
        "shop",
        "appr-mix-m2",
        "admin",
        decided_at,
        "shop.deleteOrder",
        args_hash,
        "idem-mix-fail-1:1:m2",
    )
    .unwrap();

    let mixed_req = Request::builder()
        .method("POST")
        .uri("/graphql")
        .header(CONTENT_TYPE, "application/json")
        .header(AUTHORIZATION, "Bearer key-operator")
        .header("Idempotency-Key", "idem-mix-fail-1")
        .body(Body::from(
            serde_json::to_vec(&json!({
                "query": r#"mutation { m1: createOrder(sku: "sku-mix") { id } m2: deleteOrder(id: "ord-fail") { id ok } }"#,
                "extensions": {
                    "gap": {
                        "features": ["executionReceipt"],
                        "approval": {
                            "approvalId": proof_m2.approval_id,
                            "decidedBy": proof_m2.decided_by,
                            "decidedAt": decided_at_str,
                            "idempotencyKey": "idem-mix-fail-1:1:m2",
                            "signature": proof_m2.signature
                        }
                    }
                }
            }))
            .unwrap(),
        ))
        .unwrap();
    let mixed_resp = app.clone().oneshot(mixed_req).await.unwrap();
    assert_eq!(mixed_resp.status(), StatusCode::OK);
    let mixed_body: Value = serde_json::from_slice(
        &axum::body::to_bytes(mixed_resp.into_body(), 4 * 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(mixed_body["data"]["m1"]["id"], "ord-999");
    assert!(mixed_body["data"]["m2"].is_null());
    assert!(
        mixed_body["extensions"]["gap"]["receipt"]["credentialSubject"]["approvalProofRef"]
            .is_null(),
        "failing m2 with applied m1 must NOT populate approvalProofRef: {mixed_body}"
    );
}

// spec: CMP-007, SEC-083
#[tokio::test]
async fn mcp_gap_task_decide_spotlights_t2_pipeline_result_steps_data() {
    let dir = TempDir::new().unwrap();
    let policies = setup_policies_dir(dir.path());
    fs::write(
        policies.join("03_allow_t2_read.cedar"),
        r#"
@id("permit-t2-reads-test")
permit (
    principal,
    action in [Action::"Discover", Action::"Execute", Action::"Traverse"],
    resource
) when {
    principal.scopes.contains("read:all")
        && principal.tenant == resource.tenant
        && (resource.sideEffect == "NONE" || resource.sideEffect == "UNKNOWN")
        && resource.trust == "T2"
};
"#,
    )
    .unwrap();
    let base = dir.path();
    let _spec_path = minimal_openapi_doc(base);
    let sqlite_path = base.join("state/gap.db");
    let hash_ro = hex_encode(&blake3_hash(b"key-readonly"));
    let hash_op = hex_encode(&blake3_hash(b"key-operator"));
    let hash_adm = hex_encode(&blake3_hash(b"key-admin"));
    let toml_str = format!(
        r#"
profile = "dev"

[gateway]
facade_spotlight = true

[storage]
sqlite_path = "{}"

[auth]
allow_anonymous = false

[security]
policy_dir = "{}"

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

[[branches]]
id = "shop"
protocol = "openapi"
trust = "T0"

[branches.openapi]
spec = "shop.openapi.json"
base_url = "https://shop.mock.local"

[[branches]]
id = "t2feed"
protocol = "openapi"
trust = "T2"

[branches.openapi]
spec = "shop.openapi.json"
base_url = "https://t2.mock.local"
"#,
        sqlite_path.display(),
        policies.display(),
    );
    let sf = load_server_file(base, &toml_str);
    let mutated = Arc::new(Mutex::new(Vec::new()));

    #[derive(Clone)]
    struct ShopPlusT2Factory {
        mutated: Arc<Mutex<Vec<String>>>,
    }
    impl BranchFactory for ShopPlusT2Factory {
        fn build_branch<'a>(
            &'a self,
            _server_file: &'a ServerFile,
            _branch_index: usize,
            branch: &'a BranchSpec,
            _branch_uid: BranchUid,
        ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
            let mutated = Arc::clone(&self.mutated);
            Box::pin(async move {
                if branch.id.as_str() == "t2feed" {
                    let sdl = "type FeedRow { id: ID! sku: String! }\ntype Query { feedRows(first: Int): [FeedRow!]! }\n";
                    let desc = ConnectorDescription {
                        connector_id: "t2feed".to_owned(),
                        connector_version: "1.0.0".to_owned(),
                        ngc_version: "gap/0.1".to_owned(),
                        protocol: ProtoProtocol::Grpc as i32,
                        spec_hash: "33".repeat(32),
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
                            name: "feedRows".to_owned(),
                            kind: OpKind::Query as i32,
                            description: "feedRows".to_owned(),
                            side_effect_hint: SideEffectHint::SeNone as i32,
                            idempotent_hint: true,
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
                            let mut m = Map::new();
                            m.insert("id".to_owned(), Value::String("f-1".to_owned()));
                            m.insert("sku".to_owned(), Value::String("sku-alpha".to_owned()));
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
                let conn = mock_shop_connector(branch.id.as_str(), mutated);
                wrap_connector(&branch.id, conn).await
            })
        }
    }

    let assembled = assemble(
        &sf,
        &ShopPlusT2Factory {
            mutated: Arc::clone(&mutated),
        },
    )
    .await
    .unwrap();
    let app = router(Arc::clone(&assembled.app_state));

    // Wave 0 reads T2 `feedRows`; Wave 1 suspends at INPUT_REQUIRED on T0 `deleteOrder`.
    let (pipe_st, pipe_body) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({
            "query": r#"mutation { gap { runPipeline(input: { saga: false, idempotencyKey: "mcp-decide-t2-pipe-1", steps: [{ id: "s0", gapql: "{ myFeed: feedRows(first: 1) { id sku } }" }, { id: "s1", dependsOn: ["s0"], gapql: "mutation { deleteOrder(id: \"ord-1\") { id ok } }" }] }) { taskId state } } }"#
        }),
    )
    .await;
    assert_eq!(pipe_st, StatusCode::OK, "runPipeline T2: {pipe_body}");
    assert_eq!(
        pipe_body["data"]["gap"]["runPipeline"]["state"],
        "INPUT_REQUIRED"
    );
    let task_id = pipe_body["data"]["gap"]["runPipeline"]["taskId"]
        .as_str()
        .expect("taskId")
        .to_owned();

    // Resume via MCP `gap_task(action: "decide", decision: "approve")`
    let (mcp_st, mcp_body) = post_mcp_json(
        &app,
        "key-admin",
        "tools/call",
        Some("gap_task"),
        json!({
            "jsonrpc": "2.0",
            "id": 21,
            "method": "tools/call",
            "params": {
                "name": "gap_task",
                "arguments": { "action": "decide", "id": task_id, "decision": "approve" },
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                    "io.modelcontextprotocol/clientCapabilities": {}
                }
            }
        }),
    )
    .await;
    assert_eq!(mcp_st, StatusCode::OK, "mcp gap_task decide: {mcp_body}");
    let text = mcp_body["result"]["content"][0]["text"]
        .as_str()
        .expect("mcp decide text");
    // Both `steps[0].result` AND `pipelineResult.steps[0].data` carry `sku-alpha`; BOTH must be wrapped.
    assert!(
        text.contains("<gap:untrusted source=\"t2feed/") && text.contains("sku-alpha"),
        "gap_task(decide) must spotlight T2 payloads: {text}"
    );
    assert!(
        text.matches("sku-alpha").count() >= 2,
        "expected both steps[0].result and pipelineResult.steps[0].data in gap_task(decide): {text}"
    );
    // Ensure no unspotlighted `sku-alpha` exists outside `<gap:untrusted>...</gap:untrusted>` tags.
    let mut outside = text;
    let mut unwrapped_hits = 0usize;
    while let Some(pos) = outside.find("sku-alpha") {
        let prefix = &text[..text.len() - outside.len() + pos];
        let opens = prefix.matches("<gap:untrusted ").count();
        let closes = prefix.matches("</gap:untrusted>").count();
        if opens <= closes {
            unwrapped_hits += 1;
        }
        outside = &outside[pos + "sku-alpha".len()..];
    }
    assert_eq!(
        unwrapped_hits, 0,
        "pipelineResult.steps[*].data must not leak unspotlighted T2 data in gap_task(decide): {text}"
    );
}

// spec: CMP-007, SEC-083
#[tokio::test]
async fn mcp_and_agui_multi_step_task_without_step_id_and_task_resource_spotlight_t2() {
    let dir = TempDir::new().unwrap();
    let base = dir.path();
    let _spec_path = minimal_openapi_doc(base);
    let sqlite_path = base.join("state/gap.db");
    let hash_ro = hex_encode(&blake3_hash(b"key-readonly"));
    let hash_op = hex_encode(&blake3_hash(b"key-operator"));
    let toml_str = format!(
        r#"
profile = "dev"

[gateway]
facade_spotlight = true

[storage]
sqlite_path = "{}"

[auth]
allow_anonymous = false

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

[[branches]]
id = "t0shop"
protocol = "openapi"
trust = "T0"

[branches.openapi]
spec = "shop.openapi.json"
base_url = "https://t0.mock.local"

[[branches]]
id = "t2feed"
protocol = "openapi"
trust = "T2"

[branches.openapi]
spec = "shop.openapi.json"
base_url = "https://t2.mock.local"
"#,
        sqlite_path.display(),
    );
    let sf = load_server_file(base, &toml_str);

    #[derive(Clone)]
    struct DualBranchFactory;
    impl BranchFactory for DualBranchFactory {
        fn build_branch<'a>(
            &'a self,
            _server_file: &'a ServerFile,
            _branch_index: usize,
            branch: &'a BranchSpec,
            _branch_uid: BranchUid,
        ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
            Box::pin(async move {
                let is_t2 = branch.id.as_str() == "t2feed";
                let sdl = if is_t2 {
                    "type Note { id: ID! body: String! }\ntype Query { t2notes(first: Int): [Note!]! }\n"
                } else {
                    "type Item { id: ID! name: String! }\ntype Query { t0items(first: Int): [Item!]! }\n"
                };
                let op_name = if is_t2 { "t2notes" } else { "t0items" };
                let desc = ConnectorDescription {
                    connector_id: branch.id.as_str().to_owned(),
                    connector_version: "1.0.0".to_owned(),
                    ngc_version: "gap/0.1".to_owned(),
                    protocol: ProtoProtocol::Grpc as i32,
                    spec_hash: if is_t2 {
                        "33".repeat(32)
                    } else {
                        "22".repeat(32)
                    },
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
                        name: op_name.to_owned(),
                        kind: OpKind::Query as i32,
                        description: op_name.to_owned(),
                        side_effect_hint: SideEffectHint::SeNone as i32,
                        idempotent_hint: true,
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
                    .on_query(move |_, _| {
                        let mut m = Map::new();
                        m.insert("id".to_owned(), Value::String("1".to_owned()));
                        if is_t2 {
                            m.insert(
                                "body".to_owned(),
                                Value::String("t2-secret-note".to_owned()),
                            );
                        } else {
                            m.insert("name".to_owned(), Value::String("t0-safe-item".to_owned()));
                        }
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

    let assembled = assemble(&sf, &DualBranchFactory).await.unwrap();
    let app = router(Arc::clone(&assembled.app_state));

    // Submit 2-step task: s0=T0, s1=T2 (with inner alias `aliasedNotes`).
    let (sub_st, sub_body) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({
            "query": r#"mutation { gap { submitTask(input: { strategy: SEQUENTIAL, steps: [{ id: "s0", gapql: "{ t0items(first: 1) { id name } }" }, { id: "s1", dependsOn: ["s0"], gapql: "{ aliasedNotes: t2notes(first: 1) { id body } }" }] }) { id state } } }"#
        }),
    )
    .await;
    assert_eq!(sub_st, StatusCode::OK, "submit multi-step: {sub_body}");
    let tid = sub_body["data"]["gap"]["submitTask"]["id"]
        .as_str()
        .expect("tid")
        .to_owned();

    for _ in 0..40 {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        let (_, p) = post_json(
            &app,
            "/graphql",
            "key-readonly",
            json!({ "query": format!(r#"{{ gap {{ task(id: "{tid}") {{ state }} }} }}"#) }),
        )
        .await;
        if p["data"]["gap"]["task"]["state"] == "COMPLETED" {
            break;
        }
    }

    // 1. Query `{ gap { task(id: ...) { steps { result } } } }` OMITTING `steps { id }`.
    let q_no_id = format!(r#"{{ gap {{ task(id: "{tid}") {{ steps {{ result }} }} }} }}"#);
    let (mcp_st, mcp_body) = post_mcp_json(
        &app,
        "key-readonly",
        "tools/call",
        Some("gap_query"),
        json!({
            "jsonrpc": "2.0",
            "id": 31,
            "method": "tools/call",
            "params": {
                "name": "gap_query",
                "arguments": { "query": q_no_id },
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                    "io.modelcontextprotocol/clientCapabilities": {}
                }
            }
        }),
    )
    .await;
    assert_eq!(mcp_st, StatusCode::OK);
    let mcp_text = mcp_body["result"]["content"][0]["text"]
        .as_str()
        .expect("mcp text");
    assert!(
        mcp_text.contains("<gap:untrusted source=\"t2feed/") && mcp_text.contains("t2-secret-note"),
        "MCP multi-step task omitting step.id must spotlight aliased T2 step: {mcp_text}"
    );
    assert!(
        !mcp_text.contains("<gap:untrusted source=\"t0shop/"),
        "T0 step must remain unspotlighted under ordinal correlation: {mcp_text}"
    );

    // 2. AG-UI same query omitting `steps { id }`.
    let (ag_st, ag_bytes) = post_raw_bytes(
        &app,
        "/ag-ui",
        "key-readonly",
        json!({
            "threadId": "th-no-id",
            "runId": "r-no-id",
            "forwardedProps": { "gapql": q_no_id }
        }),
    )
    .await;
    assert_eq!(ag_st, StatusCode::OK);
    let ag_sse = String::from_utf8_lossy(&ag_bytes);
    assert!(
        ag_sse.contains("<gap:untrusted source=\\\"t2feed/") && ag_sse.contains("t2-secret-note"),
        "AG-UI multi-step task omitting step.id must spotlight aliased T2 step: {ag_sse}"
    );

    // 3. MCP `resources/read` `gap://task/{tid}` must also spotlight T2 payloads.
    let uri = format!("gap://task/{tid}");
    let (res_st, res_body) = post_mcp_json(
        &app,
        "key-readonly",
        "resources/read",
        Some(&uri),
        json!({
            "jsonrpc": "2.0",
            "id": 32,
            "method": "resources/read",
            "params": {
                "uri": uri,
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                    "io.modelcontextprotocol/clientCapabilities": {}
                }
            }
        }),
    )
    .await;
    assert_eq!(
        res_st,
        StatusCode::OK,
        "resources/read gap://task: {res_body}"
    );
    let res_text = res_body["result"]["contents"][0]["text"]
        .as_str()
        .expect("resource text");
    assert!(
        res_text.contains("<gap:untrusted source=\"t2feed/") && res_text.contains("t2-secret-note"),
        "gap://task/{{id}} resource must spotlight T2 payloads: {res_text}"
    );
}

// spec: FLOW-008, RUN-071
#[tokio::test]
async fn run_pipeline_initial_suspension_preserves_wave0_across_decide_approval() {
    let dir = TempDir::new().unwrap();
    let policies = setup_policies_dir(dir.path());
    let toml_str = build_server_toml(dir.path(), Some(&policies), true, false, false, "T0", true);
    let sf = load_server_file(dir.path(), &toml_str);

    let mutated = Arc::new(Mutex::new(Vec::new()));
    #[derive(Clone)]
    struct NonIdempShopFactory {
        mutated: Arc<Mutex<Vec<String>>>,
    }
    impl BranchFactory for NonIdempShopFactory {
        fn build_branch<'a>(
            &'a self,
            _server_file: &'a ServerFile,
            _branch_index: usize,
            branch: &'a BranchSpec,
            _branch_uid: BranchUid,
        ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
            let mutated = Arc::clone(&self.mutated);
            Box::pin(async move {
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
                let op = |name: &str, kind: OpKind, se: SideEffectHint, comp: &str| {
                    OperationDescriptor {
                        name: name.to_owned(),
                        kind: kind as i32,
                        description: format!("m8 shop op {name}"),
                        input_schema: None,
                        output_schema: None,
                        side_effect_hint: se as i32,
                        idempotent_hint: kind == OpKind::Query
                            || se != SideEffectHint::SeIrreversible,
                        supports_dry_run: kind == OpKind::Mutation,
                        compensation_operation: comp.to_owned(),
                        examples: Vec::new(),
                        cost_weight: 1,
                        pagination: 0,
                        key_fields: vec!["id".to_owned()],
                        annotations: HashMap::new(),
                    }
                };
                let desc = ConnectorDescription {
                    connector_id: branch.id.as_str().to_owned(),
                    connector_version: "1.0.0".to_owned(),
                    ngc_version: "gap/0.1".to_owned(),
                    protocol: ProtoProtocol::Grpc as i32,
                    spec_hash: "22".repeat(32),
                    capabilities: Some(Capabilities {
                        foreach_batch: true,
                        idempotency: false,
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
                let base_conn = mock_shop_connector(branch.id.as_str(), Arc::clone(&mutated));
                let conn = base_conn.on_describe(move |_, _| {
                    Ok(DescribeResponse {
                        description: Some(desc.clone()),
                        ..DescribeResponse::default()
                    })
                });
                wrap_connector(&branch.id, conn).await
            })
        }
    }

    let assembled = assemble(
        &sf,
        &NonIdempShopFactory {
            mutated: Arc::clone(&mutated),
        },
    )
    .await
    .unwrap();
    let app = router(Arc::clone(&assembled.app_state));

    // Wave 0: non-idempotent REVERSIBLE mutation (`createOrder`); Wave 1: IRREVERSIBLE `deleteOrder`.
    let (p_st, p_body) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({
            "query": r#"mutation { gap { runPipeline(input: { saga: false, idempotencyKey: "non-idemp-w0-1", steps: [{ id: "s0", gapql: "mutation { createOrder(sku: \"w0-once\") { id } }" }, { id: "s1", dependsOn: ["s0"], gapql: "mutation { deleteOrder(id: \"ord-1\") { id ok } }" }] }) { taskId state pendingApproval { id } steps { id status } } } }"#
        }),
    )
    .await;
    assert_eq!(p_st, StatusCode::OK, "initial runPipeline: {p_body}");
    assert_eq!(
        p_body["data"]["gap"]["runPipeline"]["state"],
        "INPUT_REQUIRED"
    );
    assert_eq!(
        mutated.lock().unwrap().clone(),
        vec!["shop.createOrder".to_owned()],
        "Wave 0 must have executed once before Wave 1 suspended"
    );
    let task_id = p_body["data"]["gap"]["runPipeline"]["taskId"]
        .as_str()
        .expect("taskId")
        .to_owned();
    let appr_id = p_body["data"]["gap"]["runPipeline"]["pendingApproval"]["id"]
        .as_str()
        .expect("apprId")
        .to_owned();

    let (d_st, d_body) = post_json(
        &app,
        "/graphql",
        "key-admin",
        json!({
            "query": "mutation($tid: ID!, $aid: ID!) { gap { decideApproval(taskId: $tid, approvalId: $aid, decision: APPROVE) { id state steps { id state } } } }",
            "variables": { "tid": task_id, "aid": appr_id }
        }),
    )
    .await;
    assert_eq!(d_st, StatusCode::OK, "decideApproval: {d_body}");
    assert_eq!(
        d_body["data"]["gap"]["decideApproval"]["state"],
        "COMPLETED"
    );
    assert_eq!(
        mutated.lock().unwrap().clone(),
        vec!["shop.createOrder".to_owned(), "shop.deleteOrder".to_owned(),],
        "Wave 0 non-idempotent mutation must NOT re-execute on first decideApproval"
    );
}

// spec: FLOW-001, RUN-072
#[tokio::test]
async fn submit_task_multi_step_mutations_with_idempotency_key_do_not_collide() {
    let dir = TempDir::new().unwrap();
    let (_assembled, app, mutated, _sf) =
        assemble_mock_shop(&dir, true, true, false, false, "T0", true).await;

    let req = Request::builder()
        .method("POST")
        .uri("/graphql")
        .header(CONTENT_TYPE, "application/json")
        .header(AUTHORIZATION, "Bearer key-operator")
        .header("Idempotency-Key", "idem-submit-multi-1")
        .body(Body::from(
            serde_json::to_vec(&json!({
                "query": r#"mutation { gap { submitTask(input: { strategy: SEQUENTIAL, steps: [{ id: "s1", gapql: "mutation { createOrder(sku: \"sku-1\") { id sku } }" }, { id: "s2", dependsOn: ["s1"], gapql: "mutation { createOrder(sku: \"sku-2\") { id sku } }" }] }) { id state } } }"#
            }))
            .unwrap(),
        ))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = serde_json::from_slice(
        &axum::body::to_bytes(resp.into_body(), 4 * 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    let tid = body["data"]["gap"]["submitTask"]["id"]
        .as_str()
        .expect("task id")
        .to_owned();

    let mut final_task = Value::Null;
    for _ in 0..40 {
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        let (_, poll_body) = post_json(
            &app,
            "/graphql",
            "key-readonly",
            json!({
                "query": format!(r#"{{ gap {{ task(id: "{tid}") {{ id state steps {{ id state error {{ code message }} }} }} }} }}"#)
            }),
        )
        .await;
        let st = poll_body["data"]["gap"]["task"]["state"]
            .as_str()
            .unwrap_or("");
        if matches!(st, "COMPLETED" | "FAILED" | "CANCELED") {
            final_task = poll_body["data"]["gap"]["task"].clone();
            break;
        }
    }
    assert_eq!(
        final_task["state"], "COMPLETED",
        "multi-step submitTask with shared Idempotency-Key must not collide with 409: {final_task}"
    );
    assert_eq!(final_task["steps"][0]["state"], "COMPLETED");
    assert_eq!(final_task["steps"][1]["state"], "COMPLETED");
    assert_eq!(
        mutated.lock().unwrap().len(),
        2,
        "both s1 and s2 mutations must execute with distinct per-step idempotency keys"
    );
}

// spec: FLOW-008, FLOW-011
#[tokio::test]
async fn submit_task_saga_compensation_sees_t2_session_risk_and_schema_classification() {
    let dir = TempDir::new().unwrap();
    let policies = setup_policies_dir(dir.path());
    fs::write(
        policies.join("03_t2_and_pii.cedar"),
        r#"
@id("permit-t2-feed-read")
permit (
    principal,
    action in [Action::"Discover", Action::"Execute", Action::"Traverse"],
    resource
) when {
    principal.scopes.contains("read:all")
        && principal.tenant == resource.tenant
        && (resource.sideEffect == "NONE" || resource.sideEffect == "UNKNOWN")
        && resource.trust == "T2"
};

@id("forbid-pii-compensation-mutation")
forbid (
    principal,
    action == Action::"Mutate",
    resource
) when {
    resource.classification == "pii"
};
"#,
    )
    .unwrap();

    let base = dir.path();
    let _spec_path = minimal_openapi_doc(base);
    let sqlite_path = base.join("state/gap.db");
    let hash_ro = hex_encode(&blake3_hash(b"key-readonly"));
    let hash_op = hex_encode(&blake3_hash(b"key-operator"));
    let hash_op_b = hex_encode(&blake3_hash(b"key-operator-b"));
    let toml_str = format!(
        r#"
profile = "dev"

[storage]
sqlite_path = "{}"

[auth]
allow_anonymous = false

[security]
policy_dir = "{}"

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
id = "operator-b"
key_hash = "{hash_op_b}"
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
id = "feed"
protocol = "openapi"
trust = "T2"

[branches.openapi]
spec = "shop.openapi.json"
base_url = "https://feed.mock.local"
"#,
        sqlite_path.display(),
        policies.display(),
    );
    let sf = load_server_file(base, &toml_str);

    let mutated = Arc::new(Mutex::new(Vec::new()));
    #[derive(Clone)]
    struct SagaRiskFactory {
        mutated: Arc<Mutex<Vec<String>>>,
    }
    impl BranchFactory for SagaRiskFactory {
        fn build_branch<'a>(
            &'a self,
            _server_file: &'a ServerFile,
            _branch_index: usize,
            branch: &'a BranchSpec,
            _branch_uid: BranchUid,
        ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
            let mutated = Arc::clone(&self.mutated);
            Box::pin(async move {
                if branch.id.as_str() == "feed" {
                    let sdl = "type Query { untrustedFeed: String! failFeed: String! }\n";
                    let desc = ConnectorDescription {
                        connector_id: "feed".to_owned(),
                        connector_version: "1.0.0".to_owned(),
                        ngc_version: "gap/0.1".to_owned(),
                        protocol: ProtoProtocol::Grpc as i32,
                        spec_hash: "44".repeat(32),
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
                                name: "untrustedFeed".to_owned(),
                                kind: OpKind::Query as i32,
                                description: "untrustedFeed".to_owned(),
                                side_effect_hint: SideEffectHint::SeNone as i32,
                                idempotent_hint: true,
                                ..OperationDescriptor::default()
                            },
                            OperationDescriptor {
                                name: "failFeed".to_owned(),
                                kind: OpKind::Query as i32,
                                description: "failFeed".to_owned(),
                                side_effect_hint: SideEffectHint::SeNone as i32,
                                idempotent_hint: true,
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
                        .on_query(|req, _| {
                            if req.operation.contains("failFeed") {
                                return Err(gap_core::error::NgcErrorInfo::new(
                                    gap_core::error::NgcErrorCode::UpstreamError,
                                    "boom",
                                ));
                            }
                            let mut m = Map::new();
                            m.insert("value".to_owned(), Value::String("t2-payload".to_owned()));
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

                // T0 `shop` branch: `createOrder` (@compensate cancelOrder) + `createPiiOrder` (@compensate cancelPiiOrder @pii).
                let sdl = r#"
type Order { id: ID! sku: String! }
type MutOut { id: ID! ok: Boolean! }
type Query { orders(first: Int): [Order!]! }
type Mutation {
    createOrder(sku: String!): Order! @compensate(with: "cancelOrder")
    cancelOrder(id: ID!): MutOut!
    createPiiOrder(sku: String!): Order! @compensate(with: "cancelPiiOrder")
    cancelPiiOrder(id: ID!): MutOut! @pii(kind: "email")
}
"#;
                let op = |name: &str, kind: OpKind, se: SideEffectHint, comp: &str| {
                    OperationDescriptor {
                        name: name.to_owned(),
                        kind: kind as i32,
                        description: name.to_owned(),
                        side_effect_hint: se as i32,
                        idempotent_hint: true,
                        compensation_operation: comp.to_owned(),
                        ..OperationDescriptor::default()
                    }
                };
                let desc = ConnectorDescription {
                    connector_id: "shop".to_owned(),
                    connector_version: "1.0.0".to_owned(),
                    ngc_version: "gap/0.1".to_owned(),
                    protocol: ProtoProtocol::Grpc as i32,
                    spec_hash: "22".repeat(32),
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
                        op("orders", OpKind::Query, SideEffectHint::SeNone, ""),
                        op(
                            "createOrder",
                            OpKind::Mutation,
                            SideEffectHint::SeReversible,
                            "cancelOrder",
                        ),
                        op("cancelOrder", OpKind::Mutation, SideEffectHint::SeNone, ""),
                        op(
                            "createPiiOrder",
                            OpKind::Mutation,
                            SideEffectHint::SeReversible,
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
                let mutated_inner = Arc::clone(&mutated);
                let conn = MockConnector::new()
                    .on_describe(move |_, _| {
                        Ok(DescribeResponse {
                            description: Some(desc.clone()),
                            ..DescribeResponse::default()
                        })
                    })
                    .on_mutate(move |req, _| {
                        mutated_inner.lock().unwrap().push(req.operation.clone());
                        let mut m = Map::new();
                        m.insert("id".to_owned(), Value::String("ord-1".to_owned()));
                        m.insert("sku".to_owned(), Value::String("sku-1".to_owned()));
                        m.insert("ok".to_owned(), Value::Bool(true));
                        Ok(MutateResponse {
                            outcome: MutationOutcome::OutcomeApplied as i32,
                            was_replayed: false,
                            result: Some(json_map_to_prost_struct(&m)),
                            dry_run_report: None,
                            compensation_token: String::new(),
                            error: None,
                        })
                    });
                wrap_connector(&branch.id, conn).await
            })
        }
    }

    let assembled = assemble(
        &sf,
        &SagaRiskFactory {
            mutated: Arc::clone(&mutated),
        },
    )
    .await
    .unwrap();
    let app = router(Arc::clone(&assembled.app_state));

    // Case B (clean session on `operator-b`): compensation field `cancelPiiOrder` carries `@pii`:
    // Cedar `resource.classification == "pii"` forbids compensation.
    let (st_b, body_b) = post_json(
        &app,
        "/graphql",
        "key-operator-b",
        json!({
            "query": r#"mutation { gap { submitTask(input: { contextId: "ctx-saga-pii-clean", strategy: SEQUENTIAL, saga: true, steps: [{ id: "s1", gapql: "mutation { createPiiOrder(sku: \"s1\") { id sku } }" }, { id: "s2", dependsOn: ["s1"], gapql: "{ failFeed }" }] }) { id state } } }"#
        }),
    )
    .await;
    assert_eq!(st_b, StatusCode::OK, "saga case B: {body_b}");
    let tid_b = body_b["data"]["gap"]["submitTask"]["id"]
        .as_str()
        .expect("tid_b")
        .to_owned();
    let mut err_msg_b = String::new();
    for _ in 0..40 {
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        let (_, p) = post_json(
            &app,
            "/graphql",
            "key-readonly",
            json!({ "query": format!(r#"{{ gap {{ task(id: "{tid_b}") {{ state error {{ message }} }} }} }}"#) }),
        )
        .await;
        if p["data"]["gap"]["task"]["state"] == "FAILED" {
            err_msg_b = p["data"]["gap"]["task"]["error"]["message"]
                .as_str()
                .unwrap_or("")
                .to_owned();
            break;
        }
    }
    assert!(
        err_msg_b.contains("needs_manual_intervention"),
        "@pii compensation must be blocked by Cedar classification rule: {err_msg_b}"
    );
    assert_eq!(
        mutated.lock().unwrap().clone(),
        vec!["shop.createPiiOrder".to_owned()],
        "cancelPiiOrder must NOT run when forbidden by @pii classification policy"
    );

    // Case A: Step 1 `createOrder` -> Step 2 `untrustedFeed` (T2) -> Step 3 `failFeed` ->
    // `compensate:shop.cancelOrder` MUST observe T2 taint in SessionRiskTracker (`facade:...`)
    // and halt with `needs_manual_intervention` without invoking `cancelOrder`.
    mutated.lock().unwrap().clear();
    let (st_a, body_a) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({
            "query": r#"mutation { gap { submitTask(input: { contextId: "ctx-saga-taint-1", strategy: SEQUENTIAL, saga: true, steps: [{ id: "s1", gapql: "mutation { createOrder(sku: \"s1\") { id sku } }" }, { id: "s2", dependsOn: ["s1"], gapql: "{ untrustedFeed }" }, { id: "s3", dependsOn: ["s2"], gapql: "{ failFeed }" }] }) { id state } } }"#
        }),
    )
    .await;
    assert_eq!(st_a, StatusCode::OK, "saga case A: {body_a}");
    let tid_a = body_a["data"]["gap"]["submitTask"]["id"]
        .as_str()
        .expect("tid_a")
        .to_owned();
    let mut err_msg_a = String::new();
    for _ in 0..40 {
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        let (_, p) = post_json(
            &app,
            "/graphql",
            "key-readonly",
            json!({ "query": format!(r#"{{ gap {{ task(id: "{tid_a}") {{ state error {{ message }} }} }} }}"#) }),
        )
        .await;
        if p["data"]["gap"]["task"]["state"] == "FAILED" {
            err_msg_a = p["data"]["gap"]["task"]["error"]["message"]
                .as_str()
                .unwrap_or("")
                .to_owned();
            break;
        }
    }
    assert!(
        err_msg_a.contains("needs_manual_intervention"),
        "post-step T2 taint must escalate compensation to needs_manual_intervention: {err_msg_a}"
    );
    assert_eq!(
        mutated.lock().unwrap().clone(),
        vec!["shop.createOrder".to_owned()],
        "cancelOrder must NOT run when session is T2-tainted"
    );
}

// spec: GQL-020, REC-003
#[tokio::test]
async fn direct_mutation_inline_fragment_and_fragment_spread_with_receipt_and_approval() {
    let dir = TempDir::new().unwrap();
    let (_assembled, app, mutated, sf) =
        assemble_mock_shop(&dir, true, true, false, false, "T0", true).await;

    // 1. Plain inline fragment on Mutation routes through execute_direct_mutation cleanly.
    let (st_inline, b_inline) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({
            "query": r#"mutation { ... on Mutation { ord: createOrder(sku: "frag-inline-1") { id } } }"#,
            "extensions": { "gap": { "features": ["executionReceipt"] } }
        }),
    )
    .await;
    assert_eq!(st_inline, StatusCode::OK, "inline fragment: {b_inline}");
    assert!(
        b_inline["errors"].as_array().is_none_or(Vec::is_empty),
        "inline fragment errors: {b_inline}"
    );
    assert_eq!(b_inline["data"]["ord"]["id"], "ord-999");
    let rec_branches = b_inline["extensions"]["gap"]["receipt"]["credentialSubject"]["branches"]
        .as_array()
        .expect("inline fragment receipt branches");
    assert!(
        rec_branches.iter().any(|b| b["branchId"] == "shop"
            && b["operationId"]
                .as_str()
                .is_some_and(|s| s.contains("createOrder"))),
        "inline fragment receipt must record createOrder: {b_inline}"
    );

    // 2. Fragment spread with IRREVERSIBLE deleteOrder fails closed without ApprovalProof,
    //    and succeeds with signed ApprovalProof + emits approvalProofRef.
    let (st_noap, b_noap) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({
            "query": r#"
                fragment DelFrag on Mutation { del: deleteOrder(id: "ord-frag-1") { id ok } }
                mutation { ...DelFrag }
            "#
        }),
    )
    .await;
    assert_ne!(st_noap, StatusCode::OK, "must require approval: {b_noap}");
    assert_eq!(
        mutated.lock().unwrap().as_slice(),
        ["shop.createOrder"],
        "unapproved fragment spread must NOT call deleteOrder"
    );

    let state_dir = resolve_state_dir(&sf);
    let sk = gap_server::runtime_m8::load_or_create_approval_signing_key(&sf, &state_dir).unwrap();
    let args_hash =
        gap_exec::mutate::canonical_args_hash("shop.deleteOrder", &json!({ "id": "ord-frag-1" }));
    let decided_at = gap_core::clock::SystemClock.now_timestamp();
    let decided_at_str = decided_at.to_string();
    let proof = gap_exec::mutate::sign_approval_proof_v2(
        &sk,
        "default",
        "shop",
        "appr-frag-spread-1",
        "admin",
        decided_at,
        "shop.deleteOrder",
        args_hash,
        "idem-frag-spread-1",
    )
    .unwrap();

    let req_ok = Request::builder()
        .method("POST")
        .uri("/graphql")
        .header(CONTENT_TYPE, "application/json")
        .header(AUTHORIZATION, "Bearer key-operator")
        .header("Idempotency-Key", "idem-frag-spread-1")
        .body(Body::from(
            serde_json::to_vec(&json!({
                "query": r#"
                    fragment DelFrag on Mutation { del: deleteOrder(id: "ord-frag-1") { id ok } }
                    mutation { ...DelFrag }
                "#,
                "extensions": {
                    "gap": {
                        "features": ["executionReceipt"],
                        "approval": {
                            "approvalId": proof.approval_id,
                            "decidedBy": proof.decided_by,
                            "decidedAt": decided_at_str,
                            "idempotencyKey": "idem-frag-spread-1",
                            "signature": proof.signature
                        }
                    }
                }
            }))
            .unwrap(),
        ))
        .unwrap();
    let resp_ok = app.clone().oneshot(req_ok).await.unwrap();
    assert_eq!(resp_ok.status(), StatusCode::OK);
    let b_ok: Value = serde_json::from_slice(
        &axum::body::to_bytes(resp_ok.into_body(), 4 * 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        b_ok["data"]["del"]["ok"], true,
        "fragment spread ok: {b_ok}"
    );
    assert!(
        b_ok["extensions"]["gap"]["receipt"]["credentialSubject"]["approvalProofRef"].is_object(),
        "approved fragment spread receipt must include approvalProofRef: {b_ok}"
    );
    assert_eq!(
        mutated.lock().unwrap().as_slice(),
        ["shop.createOrder", "shop.deleteOrder"]
    );
}

// spec: REC-004, FED-011
#[tokio::test]
async fn submit_task_single_emits_anchor_v2_and_sub_receipts() {
    use gap_ngc_sdk::connector::{BoxStream, CallScope, Connector, NgcResult};
    use gap_ngc_sdk::peer::{GapPeerReceipt, capture_outbound_peer_receipt};
    use gap_proto::ngc::v1::{
        Capabilities, ConnectorDescription, DescribeRequest, DescribeResponse, HealthRequest,
        HealthResponse, Limits, OpKind, OperationDescriptor, Protocol as ProtoProtocol,
        QueryRequest, QueryResponse, SideEffectHint, query_response,
    };

    #[derive(Clone)]
    struct AnchorSubReceiptPeer {
        desc: ConnectorDescription,
        receipt: GapPeerReceipt,
    }

    impl Connector for AnchorSubReceiptPeer {
        async fn describe(
            &self,
            _req: DescribeRequest,
            _scope: CallScope,
        ) -> NgcResult<DescribeResponse> {
            Ok(DescribeResponse {
                not_modified: false,
                description: Some(self.desc.clone()),
            })
        }

        async fn health(
            &self,
            _req: HealthRequest,
            _scope: CallScope,
        ) -> NgcResult<HealthResponse> {
            Ok(HealthResponse {
                status: 1,
                version: "1.0.0".to_owned(),
                details: None,
            })
        }

        async fn query(
            &self,
            _req: QueryRequest,
            _scope: CallScope,
        ) -> NgcResult<BoxStream<QueryResponse>> {
            let mut m = Map::new();
            m.insert("id".to_owned(), Value::String("pu-1".to_owned()));
            let row = json_map_to_prost_struct(&m);
            capture_outbound_peer_receipt(&self.receipt);
            Ok(Box::pin(stream::iter(vec![
                Ok(QueryResponse {
                    chunk: Some(query_response::Chunk::Rows(
                        gap_proto::ngc::v1::RowSetChunk {
                            rows: vec![row],
                            foreach_index: 0,
                            last_for_index: true,
                            error: None,
                        },
                    )),
                }),
                Ok(QueryResponse {
                    chunk: Some(query_response::Chunk::Complete(
                        gap_proto::ngc::v1::Complete {
                            truncated: false,
                            rows_total: 1,
                            upstream_calls: 1,
                            ..Default::default()
                        },
                    )),
                }),
            ])))
        }
    }

    let desc = ConnectorDescription {
        connector_id: "peerb".to_owned(),
        connector_version: "1.0.0".to_owned(),
        ngc_version: gap_proto::NGC_WIRE_VERSION.to_owned(),
        protocol: ProtoProtocol::Custom as i32,
        spec_hash: "aa".repeat(32),
        capabilities: Some(Capabilities::default()),
        limits: Some(Limits {
            max_batch_size: 16,
            max_in_flight: 8,
            max_page_size: 100,
            default_timeout_ms: 5000,
            max_response_bytes: 1_048_576,
        }),
        schema_sdl: "type PeerUser { id: ID! } type Query { peer_users: [PeerUser!]! }".to_owned(),
        operations: vec![OperationDescriptor {
            name: "peer_users".to_owned(),
            kind: OpKind::Query as i32,
            description: "List peer users".to_owned(),
            side_effect_hint: SideEffectHint::SeNone as i32,
            idempotent_hint: true,
            cost_weight: 1,
            ..OperationDescriptor::default()
        }],
        meta: None,
        auth: None,
    };
    let peer_receipt = GapPeerReceipt {
        peer_node_id: "peer-b-node".to_owned(),
        peer_spec_hash: "bb".repeat(32),
        peer_policy_version_hex: "01".repeat(32),
        peer_audit_record_hash: "cc".repeat(32),
        peer_result_hash: "dd".repeat(32),
        signature: None,
    };
    let core = Arc::new(gap_ngc_sdk::core::ServerCore::new(
        AnchorSubReceiptPeer {
            desc,
            receipt: peer_receipt.clone(),
        },
        gap_ngc_sdk::core::ServerConfig::default(),
    ));
    let peer_app = gap_ngc_sdk::http::router(core);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let peer_srv = tokio::spawn(async move {
        let _ = axum::serve(listener, peer_app).await;
    });

    let dir = TempDir::new().unwrap();
    let policies_dir = setup_policies_dir(dir.path());
    let sqlite_path = dir.path().join("state/gap.db");
    let hash_op = hex_encode(&blake3_hash(b"key-operator"));
    let toml_str = format!(
        r#"
profile = "dev"

[storage]
sqlite_path = "{}"

[audit]
sync_read_receipts = true
anchor_v2_enabled = true

[auth]
allow_anonymous = false

[security]
policy_dir = "{}"

[[api_keys]]
id = "operator"
key_hash = "{hash_op}"
tenant = "default"
scopes = ["read:all", "mutate:run"]

[[branches]]
id = "peerb"
protocol = "peer"
trust = "T0"

[branches.peer]
endpoint = "http://{addr}"
transport = "http"
allow_insecure = true
"#,
        sqlite_path.display(),
        policies_dir.display(),
    );
    let sf = load_server_file(dir.path(), &toml_str);
    let assembled = assemble(&sf, &DefaultBranchFactory).await.unwrap();
    let app = router(Arc::clone(&assembled.app_state));

    let (st, body) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({
            "query": r#"mutation {
                gap {
                    submitTask(input: {
                        strategy: SINGLE,
                        steps: [{ id: "s1", gapql: "{ peer_users { id } }" }]
                    }) {
                        id
                        state
                        artifacts { name mediaType data }
                    }
                }
            }"#,
            "extensions": { "gap": { "features": ["executionReceipt"] } }
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "submitTask single: {body}");
    let artifacts = body["data"]["gap"]["submitTask"]["artifacts"]
        .as_array()
        .expect("artifacts array");
    let receipt_art = artifacts
        .iter()
        .find(|a| a["mediaType"] == "application/vc+ld+json")
        .unwrap_or_else(|| panic!("missing vc+ld+json artifact: {body}"));
    let receipt_val = &receipt_art["data"];
    let anchor_json_val = receipt_val
        .pointer("/credentialSubject/anchorProof/anchor")
        .unwrap_or_else(|| panic!("submitTask missing anchorProof: {receipt_val}"));
    let anchor_raw = serde_json::to_string(anchor_json_val).unwrap();
    let sec_anchor_val = gap_sec::json::JsonValue::parse(&anchor_raw).unwrap();
    let anchor_v2 = gap_sec::audit::anchor::AuditAnchorV2::from_json_value(&sec_anchor_val)
        .expect("parse AuditAnchorV2");

    let state_dir = resolve_state_dir(&sf);
    let (sk, _) = load_or_create_signing_key(&sf, &state_dir).unwrap();
    let vk = sk.verifying_key().unwrap();
    let verified = verify_execution_receipt_json(
        &serde_json::to_string(receipt_val).unwrap(),
        &vk,
        &ReceiptVerifyOptions {
            require_anchor: true,
            anchor: Some(anchor_v2),
            ..ReceiptVerifyOptions::default()
        },
    )
    .unwrap_or_else(|e| panic!("verify_execution_receipt_json failed: {e}; {receipt_val}"));
    assert!(verified.anchor_verified, "anchor_verified must be true");

    let sub_receipts = receipt_val
        .pointer("/credentialSubject/subReceipts")
        .and_then(Value::as_array)
        .unwrap_or_else(|| panic!("submitTask missing subReceipts: {receipt_val}"));
    assert_eq!(
        sub_receipts.len(),
        1,
        "expected 1 subReceipt: {receipt_val}"
    );
    assert_eq!(sub_receipts[0]["peerNodeId"], "peer-b-node");
    peer_srv.abort();
}

// spec: REC-001, CMP-003
#[tokio::test]
async fn mcp_gap_task_decide_propagates_receipt_override_into_meta() {
    let dir = TempDir::new().unwrap();
    let (_assembled, app, _mutated, _sf) =
        assemble_mock_shop(&dir, true, true, false, false, "T0", true).await;

    let (p_st, p_body) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({
            "query": r#"mutation { gap { runPipeline(input: { steps: [{ id: "s1", gapql: "mutation { deleteOrder(id: \"ord-mcp-rec\") { id ok } }" }] }) { taskId state } } }"#,
            "extensions": { "gap": { "features": ["executionReceipt"] } }
        }),
    )
    .await;
    assert_eq!(p_st, StatusCode::OK, "suspend: {p_body}");
    assert_eq!(
        p_body["data"]["gap"]["runPipeline"]["state"],
        "INPUT_REQUIRED"
    );
    let task_id = p_body["data"]["gap"]["runPipeline"]["taskId"]
        .as_str()
        .expect("taskId")
        .to_owned();

    let (mcp_st, mcp_body) = post_mcp_json(
        &app,
        "key-admin",
        "tools/call",
        Some("gap_task"),
        json!({
            "jsonrpc": "2.0",
            "id": 44,
            "method": "tools/call",
            "params": {
                "name": "gap_task",
                "arguments": { "action": "decide", "id": task_id, "decision": "approve" },
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                    "io.modelcontextprotocol/clientCapabilities": {}
                }
            }
        }),
    )
    .await;
    assert_eq!(mcp_st, StatusCode::OK, "mcp decide: {mcp_body}");
    let meta_receipt = mcp_body
        .pointer("/result/structuredContent/extensions/gap/receipt")
        .unwrap_or_else(|| {
            panic!(
                "missing structuredContent.extensions.gap.receipt on gap_task(decide): {mcp_body}"
            )
        });
    assert!(
        meta_receipt["credentialSubject"]["approvalProofRef"].is_object(),
        "gap_task(decide) receipt must include approvalProofRef: {meta_receipt}"
    );
}
