//! Integration tests for `m8_runtime` (`peer_cedar_and_expiry`).

use crate::helpers::*;

// spec: FLOW-007
#[tokio::test]
async fn submit_task_rejects_multi_mutation_single_step_upfront() {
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
    let mut store = gap_ql::InMemoryPersistedStore::new();
    let multi_mut_doc = r#"mutation MultiMut { m1: deleteOrder(id: "o1") { id ok } m2: deleteOrder(id: "o2") { id ok } }"#;
    let multi_pid = store.register(multi_mut_doc);
    let store = Arc::new(store);

    let mutated = Arc::new(Mutex::new(Vec::new()));
    let assembled = assemble_with_persisted_store(
        &sf,
        &MockShopFactory {
            mutated: Arc::clone(&mutated),
        },
        store,
    )
    .await
    .unwrap();
    let app = router(Arc::clone(&assembled.app_state));

    // 1. Inline gapql step with multiple mutations must be rejected upfront with GAP_VALIDATION_ERROR.
    let (st_inline, b_inline) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({
            "query": r#"mutation {
                gap {
                    submitTask(input: {
                        steps: [{
                            id: "s0",
                            gapql: "mutation { m1: deleteOrder(id: \"o1\") { id ok } m2: deleteOrder(id: \"o2\") { id ok } }"
                        }]
                    }) { id state }
                }
            }"#
        }),
    )
    .await;
    assert_eq!(st_inline, StatusCode::OK, "{b_inline}");
    assert_eq!(
        b_inline["errors"][0]["extensions"]["code"], "GAP_VALIDATION_ERROR",
        "multi-mutation inline submitTask step must fail with GAP_VALIDATION_ERROR: {b_inline}"
    );
    assert!(b_inline["data"]["gap"]["submitTask"].is_null());

    // 2. PersistedOperationId step with multiple mutations must also be rejected upfront.
    let (st_pid, b_pid) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({
            "query": format!(r#"mutation {{
                gap {{
                    submitTask(input: {{
                        steps: [{{ id: "s0", persistedOperationId: "{multi_pid}" }}]
                    }}) {{ id state }}
                }}
            }}"#)
        }),
    )
    .await;
    assert_eq!(st_pid, StatusCode::OK, "{b_pid}");
    assert_eq!(
        b_pid["errors"][0]["extensions"]["code"], "GAP_VALIDATION_ERROR",
        "multi-mutation persisted submitTask step must fail with GAP_VALIDATION_ERROR: {b_pid}"
    );
    assert!(mutated.lock().unwrap().is_empty());
}

// spec: REC-007, FLOW-001
#[tokio::test]
async fn query_gap_pipeline_async_read_receipt_registers_and_resolves_via_get_async_receipt() {
    let dir = TempDir::new().unwrap();
    let policies_dir = setup_policies_dir(dir.path());
    let toml_text = build_server_toml(
        dir.path(),
        Some(&policies_dir),
        false,
        false,
        false,
        "T0",
        false,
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

    let (st, body) = post_json(
        &app,
        "/graphql",
        "key-readonly",
        json!({
            "query": r#"query {
                gap {
                    pipeline(input: {
                        steps: [{ id: "s0", gapql: "{ orders(first: 1) { id sku } }" }]
                    }) {
                        state
                        steps { id status data }
                    }
                }
            }"#,
            "extensions": { "gap": { "features": ["executionReceipt"] } }
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(
        body["data"]["gap"]["pipeline"]["state"], "COMPLETED",
        "{body}"
    );

    let pending = &body["extensions"]["gap"]["receipt"];
    assert_eq!(pending["receiptStatus"], "PENDING", "{body}");
    let receipt_id = pending["receiptId"]
        .as_str()
        .expect("PendingReceipt.receiptId");
    assert!(
        pending["pendingAnchorUri"]
            .as_str()
            .unwrap_or("")
            .starts_with("gap://receipts/"),
        "{pending}"
    );

    let seq = assembled
        .app_state
        .audit_sequencer
        .as_ref()
        .expect("audit_sequencer");
    let resolved = seq
        .get_async_receipt(&gap_core::ids::TenantId::default_tenant(), receipt_id)
        .await
        .expect("get_async_receipt result")
        .expect("Query.gap.pipeline PendingReceipt must resolve to Some(vc), not None");

    assert_eq!(
        resolved["credentialSubject"]["branches"][0]["operationId"], "shop.orders",
        "{resolved}"
    );
    let vk = assembled
        .app_state
        .receipt_config
        .signing_key
        .as_ref()
        .unwrap()
        .verifying_key()
        .unwrap();
    verify_execution_receipt_json(
        &serde_json::to_string(&resolved).unwrap(),
        &vk,
        &ReceiptVerifyOptions::default(),
    )
    .expect("finalized async Query.gap.pipeline receipt must verify");
}

// spec: REC-006, FLOW-011
#[tokio::test]
async fn cancel_task_emits_task_receipt_branches_and_preserves_run_pipeline_steps_without_pending_approval()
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
    let mutated = Arc::new(Mutex::new(Vec::new()));

    #[derive(Clone)]
    struct CancelReceiptShopFactory {
        mutated: Arc<Mutex<Vec<String>>>,
    }
    impl BranchFactory for CancelReceiptShopFactory {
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
type Order { id: ID! sku: String! }
type MutOut { id: ID! ok: Boolean! }
type Query { orders(first: Int): [Order!]! }
type Mutation {
    createOrder(sku: String!): Order! @compensate(with: "cancelOrder")
    deleteOrder(id: ID!): MutOut! @compensate(with: "cancelOrder")
    cancelOrder(id: ID!): MutOut!
}
"#;
                let mk_q = |name: &str| OperationDescriptor {
                    name: name.to_owned(),
                    kind: OpKind::Query as i32,
                    description: format!("q {name}"),
                    side_effect_hint: SideEffectHint::SeNone as i32,
                    idempotent_hint: true,
                    cost_weight: 1,
                    ..OperationDescriptor::default()
                };
                let mk_m = |name: &str, se: SideEffectHint, comp: &str| OperationDescriptor {
                    name: name.to_owned(),
                    kind: OpKind::Mutation as i32,
                    description: format!("m {name}"),
                    side_effect_hint: se as i32,
                    idempotent_hint: true,
                    supports_dry_run: true,
                    compensation_operation: comp.to_owned(),
                    cost_weight: 1,
                    ..OperationDescriptor::default()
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
                        mk_q("orders"),
                        mk_m("createOrder", SideEffectHint::SeReversible, "cancelOrder"),
                        mk_m("deleteOrder", SideEffectHint::SeIrreversible, "cancelOrder"),
                        mk_m("cancelOrder", SideEffectHint::SeNone, ""),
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
                    .on_mutate(move |req, _| {
                        mutated.lock().unwrap().push(req.operation.clone());
                        let mut out = Map::new();
                        out.insert("id".to_owned(), Value::String("ord-999".to_owned()));
                        out.insert("sku".to_owned(), Value::String("can-a".to_owned()));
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

    let assembled = assemble(
        &sf,
        &CancelReceiptShopFactory {
            mutated: Arc::clone(&mutated),
        },
    )
    .await
    .unwrap();
    let app = router(Arc::clone(&assembled.app_state));

    // Part A: submitTask(DAG, saga: true) suspended at s1 -> cancelTask emits receipt with task's real branches (NOT gap.builtin).
    let (sub_st, sub_body) = post_json(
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
                            { id: "s0", gapql: "mutation { createOrder(sku: \"can-a\") { id sku } }" },
                            { id: "s1", dependsOn: ["s0"], gapql: "mutation { deleteOrder(id: \"ord-999\") { id ok } }" }
                        ]
                    }) { id state }
                }
            }"#
        }),
    )
    .await;
    assert_eq!(sub_st, StatusCode::OK, "{sub_body}");
    let tid_a = sub_body["data"]["gap"]["submitTask"]["id"]
        .as_str()
        .expect("tid_a")
        .to_owned();
    let mut paused_a = false;
    for _ in 0..50 {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        let (_, tv) = post_json(
            &app,
            "/graphql",
            "key-readonly",
            json!({ "query": format!(r#"{{ gap {{ task(id: "{tid_a}") {{ state }} }} }}"#) }),
        )
        .await;
        if tv["data"]["gap"]["task"]["state"] == "INPUT_REQUIRED" {
            paused_a = true;
            break;
        }
    }
    assert!(paused_a, "submitTask must pause at INPUT_REQUIRED");

    let (can_st_a, can_body_a) = post_json(
        &app,
        "/graphql",
        "key-admin",
        json!({
            "query": format!(r#"mutation {{ gap {{ cancelTask(id: "{tid_a}", reason: "abort-a") {{ id state pendingApproval {{ id }} steps {{ id state }} }} }} }}"#),
            "extensions": { "gap": { "features": ["executionReceipt"] } }
        }),
    )
    .await;
    assert_eq!(can_st_a, StatusCode::OK, "{can_body_a}");
    assert_eq!(
        can_body_a["data"]["gap"]["cancelTask"]["state"], "CANCELED",
        "{can_body_a}"
    );
    assert!(
        can_body_a["data"]["gap"]["cancelTask"]["pendingApproval"].is_null(),
        "cancelTask must clear pendingApproval: {can_body_a}"
    );
    let branches_a = can_body_a["extensions"]["gap"]["receipt"]["credentialSubject"]["branches"]
        .as_array()
        .expect("cancelTask receipt branches");
    let op_ids_a: Vec<&str> = branches_a
        .iter()
        .filter_map(|b| b["operationId"].as_str())
        .collect();
    assert!(
        !op_ids_a.contains(&"gap.builtin"),
        "cancelTask must NOT emit bogus gap.builtin receipt: {op_ids_a:?}"
    );
    assert!(
        op_ids_a.contains(&"shop.createOrder") && !op_ids_a.contains(&"shop.deleteOrder"),
        "cancelTask receipt must list executed shop.createOrder and exclude unexecuted CANCELED shop.deleteOrder: {op_ids_a:?}"
    );
    assert_eq!(
        mutated.lock().unwrap().as_slice(),
        ["shop.createOrder", "shop.cancelOrder"]
    );

    // Part B: runPipeline(saga: true) suspended at s0 -> cancelTask preserves steps, clears pendingApproval, and emits real branches.
    mutated.lock().unwrap().clear();
    let (pipe_st, pipe_body) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({
            "query": r#"mutation {
                gap {
                    runPipeline(input: {
                        saga: true,
                        steps: [
                            { id: "s0", gapql: "mutation { deleteOrder(id: \"ord-1\") { id ok } }" },
                            { id: "s1", dependsOn: ["s0"], gapql: "mutation { createOrder(sku: \"after\") { id } }" }
                        ]
                    }) {
                        taskId
                        state
                        steps { id status }
                    }
                }
            }"#
        }),
    )
    .await;
    assert_eq!(pipe_st, StatusCode::OK, "{pipe_body}");
    assert_eq!(
        pipe_body["data"]["gap"]["runPipeline"]["state"], "INPUT_REQUIRED",
        "{pipe_body}"
    );
    let tid_b = pipe_body["data"]["gap"]["runPipeline"]["taskId"]
        .as_str()
        .unwrap();

    let (can_st_b, can_body_b) = post_json(
        &app,
        "/graphql",
        "key-admin",
        json!({
            "query": format!(r#"mutation {{ gap {{ cancelTask(id: "{tid_b}", reason: "abort-b") {{ id state pendingApproval {{ id }} steps {{ id state }} }} }} }}"#),
            "extensions": { "gap": { "features": ["executionReceipt"] } }
        }),
    )
    .await;
    assert_eq!(can_st_b, StatusCode::OK, "{can_body_b}");
    let view_b = &can_body_b["data"]["gap"]["cancelTask"];
    assert_eq!(view_b["state"], "CANCELED", "{can_body_b}");
    assert!(
        view_b["pendingApproval"].is_null(),
        "cancelTask on runPipeline must clear pendingApproval: {can_body_b}"
    );
    assert_eq!(
        view_b["steps"].as_array().map(Vec::len),
        Some(2),
        "cancelTask on runPipeline must preserve steps (never wipe to []): {can_body_b}"
    );
    let branches_b = can_body_b["extensions"]["gap"]["receipt"]["credentialSubject"]["branches"]
        .as_array()
        .expect("cancelTask receipt branches for runPipeline");
    let op_ids_b: Vec<&str> = branches_b
        .iter()
        .filter_map(|b| b["operationId"].as_str())
        .collect();
    assert!(
        !op_ids_b.contains(&"gap.builtin"),
        "cancelTask on runPipeline must NOT emit bogus gap.builtin receipt: {op_ids_b:?}"
    );
    assert!(
        !op_ids_b.contains(&"shop.deleteOrder") && !op_ids_b.contains(&"shop.createOrder"),
        "cancelTask on unexecuted runPipeline steps must NOT falsely attribute CANCELED branches: {op_ids_b:?}"
    );
    assert_eq!(
        can_body_b["extensions"]["gap"]["receipt"]["credentialSubject"]["decision"], "DENY",
        "canceled runPipeline with 0 executed steps must record decision=DENY: {can_body_b}"
    );

    // Subsequent `query { gap { task(id) } }` must also preserve steps and null pendingApproval.
    let (q_st, q_body) = post_json(
        &app,
        "/graphql",
        "key-readonly",
        json!({
            "query": format!(r#"{{ gap {{ task(id: "{tid_b}") {{ id state pendingApproval {{ id }} steps {{ id state }} }} }} }}"#)
        }),
    )
    .await;
    assert_eq!(q_st, StatusCode::OK, "{q_body}");
    assert_eq!(q_body["data"]["gap"]["task"]["state"], "CANCELED");
    assert!(q_body["data"]["gap"]["task"]["pendingApproval"].is_null());
    assert_eq!(
        q_body["data"]["gap"]["task"]["steps"]
            .as_array()
            .map(Vec::len),
        Some(2)
    );
}

// spec: FED-008, FED-011, INV-04, VEC-008
#[tokio::test]
async fn peer_inbound_omitted_embedding_space_header_still_enforces_cedar_across_query_foreach_subgraph_and_mutate()
 {
    use gap_exec::mutate::{canonical_args_hash, sign_approval_proof_v2};

    let dir = TempDir::new().unwrap();
    let policies_dir = setup_policies_dir(dir.path());
    fs::write(
        policies_dir.join("03_forbid_secret_space.cedar"),
        r#"
forbid (
    principal,
    action == Action::"Execute",
    resource == EmbeddingSpace::"secret-space"
);
forbid (
    principal,
    action == Action::"Mutate",
    resource == EmbeddingSpace::"secret-space"
);
"#,
    )
    .unwrap();
    let toml_text = build_server_toml(
        dir.path(),
        Some(&policies_dir),
        true,
        true,
        false,
        "T0",
        false,
    );
    let sf = load_server_file(dir.path(), &toml_text);

    let downstream_calls: Arc<Mutex<Vec<(String, Value)>>> = Arc::new(Mutex::new(Vec::new()));
    #[derive(Clone)]
    struct SpaceCheckFactory {
        calls_log: Arc<Mutex<Vec<(String, Value)>>>,
    }
    impl BranchFactory for SpaceCheckFactory {
        fn build_branch<'a>(
            &'a self,
            _server_file: &'a ServerFile,
            _branch_index: usize,
            branch: &'a BranchSpec,
            _branch_uid: BranchUid,
        ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
            let calls_log = Arc::clone(&self.calls_log);
            Box::pin(async move {
                let sdl = r#"
input VectorSearchInput { space: String! topK: Int }
input VectorUpsertInput { space: String! id: ID! }
type VectorHit { id: ID! score: Float! }
type UpsertResult { ok: Boolean! }
type Query {
    searchVectors(input: VectorSearchInput!): [VectorHit!]!
    orders(space: String): [VectorHit!]!
}
type Mutation {
    upsertPoints(input: VectorUpsertInput!): UpsertResult!
    deleteSpace(space: String!): UpsertResult!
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
                    cost_weight: 2,
                    ..OperationDescriptor::default()
                };
                let desc = ConnectorDescription {
                    connector_id: branch.id.as_str().to_owned(),
                    connector_version: "1.0.0".to_owned(),
                    ngc_version: "gap/0.1".to_owned(),
                    protocol: ProtoProtocol::Grpc as i32,
                    spec_hash: "33".repeat(32),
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
                        mk_q("searchVectors"),
                        mk_q("orders"),
                        mk_m("upsertPoints"),
                        mk_m("deleteSpace"),
                    ],
                    meta: None,
                    auth: None,
                };
                let q_log = Arc::clone(&calls_log);
                let m_log = Arc::clone(&calls_log);
                let conn = MockConnector::new()
                    .on_describe(move |_, _| {
                        Ok(DescribeResponse {
                            description: Some(desc.clone()),
                            ..DescribeResponse::default()
                        })
                    })
                    .on_query(move |req, _| {
                        let args_val = req
                            .arguments
                            .as_ref()
                            .map(|s| {
                                Value::Object(
                                    gap_ngc_sdk::error::prost_struct_to_json_map_strict(s)
                                        .unwrap_or_default(),
                                )
                            })
                            .unwrap_or(Value::Null);
                        q_log
                            .lock()
                            .unwrap()
                            .push((format!("query:{}", req.operation), args_val));
                        let mut row = Map::new();
                        row.insert("id".to_owned(), Value::String("pt-1".to_owned()));
                        row.insert("score".to_owned(), json!(0.99));
                        if req.foreach.is_empty() {
                            Ok(Box::pin(stream::iter(vec![
                                Ok(QueryResponse {
                                    chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                        foreach_index: 0,
                                        rows: vec![json_map_to_prost_struct(&row)],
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
                            let mut items = Vec::new();
                            for vs in &req.foreach {
                                items.push(Ok(QueryResponse {
                                    chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                        foreach_index: vs.index,
                                        rows: vec![json_map_to_prost_struct(&row)],
                                        last_for_index: true,
                                        error: None,
                                    })),
                                }));
                            }
                            items.push(Ok(QueryResponse {
                                chunk: Some(query_response::Chunk::Complete(Complete {
                                    upstream_calls: 1,
                                    ..Complete::default()
                                })),
                            }));
                            Ok(Box::pin(stream::iter(items)))
                        }
                    })
                    .on_mutate(move |req, _| {
                        let args_val = req
                            .arguments
                            .as_ref()
                            .map(|s| {
                                Value::Object(
                                    gap_ngc_sdk::error::prost_struct_to_json_map_strict(s)
                                        .unwrap_or_default(),
                                )
                            })
                            .unwrap_or(Value::Null);
                        m_log
                            .lock()
                            .unwrap()
                            .push((format!("mutate:{}", req.operation), args_val));
                        let mut res = Map::new();
                        res.insert("ok".to_owned(), Value::Bool(true));
                        Ok(MutateResponse {
                            outcome: MutationOutcome::OutcomeApplied as i32,
                            result: Some(json_map_to_prost_struct(&res)),
                            ..MutateResponse::default()
                        })
                    });
                wrap_connector(&branch.id, conn).await
            })
        }
    }

    let assembled = assemble(
        &sf,
        &SpaceCheckFactory {
            calls_log: Arc::clone(&downstream_calls),
        },
    )
    .await
    .unwrap();
    let app = router(Arc::clone(&assembled.app_state));

    // 1a. Single Query with `arguments.input.space = "secret-space"` and NO x-gap-embedding-space -> 403, 0 calls.
    let (st_q_input, body_q_input) = post_json(
        &app,
        "/gap/ngc/v1/Query",
        "key-readonly",
        json!({
            "ctx": { "requestId": "r-q-input-secret", "tenantId": "default", "remainingCostUnits": 100 },
            "operation": "shop.searchVectors",
            "arguments": { "input": { "space": "secret-space", "topK": 5 } }
        }),
    )
    .await;
    assert_eq!(
        st_q_input,
        StatusCode::FORBIDDEN,
        "omitted header must NOT bypass EmbeddingSpace forbid on input.space: {body_q_input}"
    );
    assert!(downstream_calls.lock().unwrap().is_empty());

    // 1b. Single Query with `arguments.space = "secret-space"` and NO x-gap-embedding-space -> 403, 0 calls.
    let (st_q_top, body_q_top) = post_json(
        &app,
        "/gap/ngc/v1/Query",
        "key-readonly",
        json!({
            "ctx": { "requestId": "r-q-top-secret", "tenantId": "default", "remainingCostUnits": 100 },
            "operation": "shop.orders",
            "arguments": { "space": "secret-space" }
        }),
    )
    .await;
    assert_eq!(
        st_q_top,
        StatusCode::FORBIDDEN,
        "omitted header must NOT bypass EmbeddingSpace forbid on arguments.space: {body_q_top}"
    );
    assert!(downstream_calls.lock().unwrap().is_empty());

    // 2. Foreach Query where one item targets `secret-space` and NO header -> 403, 0 calls.
    let (st_foreach, body_foreach) = post_json(
        &app,
        "/gap/ngc/v1/Query",
        "key-readonly",
        json!({
            "ctx": { "requestId": "r-foreach-secret", "tenantId": "default", "remainingCostUnits": 100 },
            "operation": "shop.searchVectors",
            "foreach": [
                { "index": 0, "values": { "input": { "space": "public-space", "topK": 2 } } },
                { "index": 1, "values": { "input": { "space": "secret-space", "topK": 2 } } }
            ]
        }),
    )
    .await;
    assert_eq!(
        st_foreach,
        StatusCode::FORBIDDEN,
        "foreach targeting forbidden EmbeddingSpace without header must return 403: {body_foreach}"
    );
    assert!(downstream_calls.lock().unwrap().is_empty());

    // 3. Subgraph query where a subquery targets `secret-space` and NO header -> 403, 0 calls.
    let (st_sub, body_sub) = post_json(
        &app,
        "/gap/ngc/v1/Query",
        "key-readonly",
        json!({
            "ctx": { "requestId": "r-subgraph-secret", "tenantId": "default", "remainingCostUnits": 100 },
            "operation": gap_ngc_sdk::peer::ANN_PEER_SUBGRAPH_QUERY,
            "arguments": {
                "subqueries": [
                    { "operation": "shop.orders", "arguments": { "space": "public-space" } },
                    { "operation": "shop.searchVectors", "arguments": { "input": { "space": "secret-space", "topK": 3 } } }
                ]
            }
        }),
    )
    .await;
    assert_eq!(
        st_sub,
        StatusCode::FORBIDDEN,
        "subgraph_query targeting forbidden EmbeddingSpace without header must return 403: {body_sub}"
    );
    assert!(downstream_calls.lock().unwrap().is_empty());

    // 4a. Mutate with `arguments.input.space = "secret-space"` (with valid ApprovalProof) and NO header -> 403, 0 calls.
    let state_dir = resolve_state_dir(&sf);
    let sk = gap_server::runtime_m8::load_or_create_approval_signing_key(&sf, &state_dir).unwrap();
    let decided_at = gap_core::clock::SystemClock.now_timestamp();
    let decided_at_str = decided_at.to_string();

    let secret_mut_args = json!({ "input": { "space": "secret-space", "id": "p-1" } });
    let secret_mut_proof = sign_approval_proof_v2(
        &sk,
        "default",
        "shop",
        "appr-secret-mut-1",
        "admin",
        decided_at,
        "shop.upsertPoints",
        canonical_args_hash("shop.upsertPoints", &secret_mut_args),
        "idem-secret-mut-1",
    )
    .unwrap();
    let (st_mut_input, body_mut_input) = post_json(
        &app,
        "/gap/ngc/v1/Mutate",
        "key-operator",
        json!({
            "ctx": {
                "requestId": "r-m-input-secret",
                "tenantId": "default",
                "remainingCostUnits": 100,
                "idempotencyKey": "idem-secret-mut-1"
            },
            "operation": "shop.upsertPoints",
            "arguments": secret_mut_args,
            "approval": {
                "approvalId": secret_mut_proof.approval_id,
                "decidedBy": secret_mut_proof.decided_by,
                "decidedAt": decided_at_str,
                "signature": secret_mut_proof.signature
            }
        }),
    )
    .await;
    assert_eq!(
        st_mut_input,
        StatusCode::FORBIDDEN,
        "Mutate input.space=secret-space without header must return 403: {body_mut_input}"
    );
    assert!(downstream_calls.lock().unwrap().is_empty());

    // 4b. Mutate with `arguments.space = "secret-space"` and NO header -> 403, 0 calls.
    let secret_del_args = json!({ "space": "secret-space" });
    let secret_del_proof = sign_approval_proof_v2(
        &sk,
        "default",
        "shop",
        "appr-secret-del-1",
        "admin",
        decided_at,
        "shop.deleteSpace",
        canonical_args_hash("shop.deleteSpace", &secret_del_args),
        "idem-secret-del-1",
    )
    .unwrap();
    let (st_mut_top, body_mut_top) = post_json(
        &app,
        "/gap/ngc/v1/Mutate",
        "key-operator",
        json!({
            "ctx": {
                "requestId": "r-m-top-secret",
                "tenantId": "default",
                "remainingCostUnits": 100,
                "idempotencyKey": "idem-secret-del-1"
            },
            "operation": "shop.deleteSpace",
            "arguments": secret_del_args,
            "approval": {
                "approvalId": secret_del_proof.approval_id,
                "decidedBy": secret_del_proof.decided_by,
                "decidedAt": decided_at_str,
                "signature": secret_del_proof.signature
            }
        }),
    )
    .await;
    assert_eq!(
        st_mut_top,
        StatusCode::FORBIDDEN,
        "Mutate arguments.space=secret-space without header must return 403: {body_mut_top}"
    );
    assert!(downstream_calls.lock().unwrap().is_empty());

    // 5. Permitted embedding space (`public-space`) WITHOUT x-gap-embedding-space succeeds (200 OK).
    let (st_ok_single, body_ok_single) = post_json(
        &app,
        "/gap/ngc/v1/Query",
        "key-readonly",
        json!({
            "ctx": { "requestId": "r-ok-single", "tenantId": "default", "remainingCostUnits": 100 },
            "operation": "shop.searchVectors",
            "arguments": { "input": { "space": "public-space", "topK": 5 } }
        }),
    )
    .await;
    assert_eq!(st_ok_single, StatusCode::OK, "{body_ok_single}");

    let (st_ok_foreach, body_ok_foreach) = post_json(
        &app,
        "/gap/ngc/v1/Query",
        "key-readonly",
        json!({
            "ctx": { "requestId": "r-ok-foreach", "tenantId": "default", "remainingCostUnits": 100 },
            "operation": "shop.searchVectors",
            "foreach": [
                { "index": 0, "values": { "input": { "space": "public-space", "topK": 2 } } },
                { "index": 1, "values": { "space": "public-space-2" } }
            ]
        }),
    )
    .await;
    assert_eq!(st_ok_foreach, StatusCode::OK, "{body_ok_foreach}");

    let (st_ok_sub, body_ok_sub) = post_json(
        &app,
        "/gap/ngc/v1/Query",
        "key-readonly",
        json!({
            "ctx": { "requestId": "r-ok-sub", "tenantId": "default", "remainingCostUnits": 100 },
            "operation": gap_ngc_sdk::peer::ANN_PEER_SUBGRAPH_QUERY,
            "arguments": {
                "subqueries": [
                    { "operation": "shop.orders", "arguments": { "space": "public-space" } },
                    { "operation": "shop.searchVectors", "arguments": { "input": { "space": "public-space-2", "topK": 3 } } }
                ]
            }
        }),
    )
    .await;
    assert_eq!(st_ok_sub, StatusCode::OK, "{body_ok_sub}");

    let ok_mut_args = json!({ "input": { "space": "public-space", "id": "p-2" } });
    let ok_mut_proof = sign_approval_proof_v2(
        &sk,
        "default",
        "shop",
        "appr-ok-mut-1",
        "admin",
        decided_at,
        "shop.upsertPoints",
        canonical_args_hash("shop.upsertPoints", &ok_mut_args),
        "idem-ok-mut-1",
    )
    .unwrap();
    let (st_ok_mut, body_ok_mut) = post_json(
        &app,
        "/gap/ngc/v1/Mutate",
        "key-operator",
        json!({
            "ctx": {
                "requestId": "r-ok-mut",
                "tenantId": "default",
                "remainingCostUnits": 100,
                "idempotencyKey": "idem-ok-mut-1"
            },
            "operation": "shop.upsertPoints",
            "arguments": ok_mut_args,
            "approval": {
                "approvalId": ok_mut_proof.approval_id,
                "decidedBy": ok_mut_proof.decided_by,
                "decidedAt": decided_at_str,
                "signature": ok_mut_proof.signature
            }
        }),
    )
    .await;
    assert_eq!(st_ok_mut, StatusCode::OK, "{body_ok_mut}");
    assert_eq!(downstream_calls.lock().unwrap().len(), 5);
}

// spec: FED-008, FED-011, INV-04, VEC-008
#[tokio::test]
async fn peer_inbound_delete_points_compensation_and_original_args_cannot_bypass_cedar() {
    use gap_exec::mutate::{canonical_args_hash, sign_approval_proof_v2};

    async fn post_json_with_opt_space(
        app: &Router,
        path: &str,
        bearer: &str,
        space_header: Option<&str>,
        body: Value,
    ) -> (StatusCode, Value) {
        let mut builder = Request::builder()
            .method("POST")
            .uri(path)
            .header(CONTENT_TYPE, "application/json")
            .header(AUTHORIZATION, format!("Bearer {bearer}"));
        if let Some(sp) = space_header {
            builder = builder.header("x-gap-embedding-space", sp);
        }
        let req = builder
            .body(Body::from(serde_json::to_vec(&body).unwrap()))
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), 4 * 1024 * 1024)
            .await
            .unwrap();
        let parsed: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, parsed)
    }

    let dir = TempDir::new().unwrap();
    let policies_dir = setup_policies_dir(dir.path());
    fs::write(
        policies_dir.join("03_forbid_secret_space.cedar"),
        r#"
forbid (
    principal,
    action == Action::"Execute",
    resource == EmbeddingSpace::"secret-space"
);
forbid (
    principal,
    action == Action::"Mutate",
    resource == EmbeddingSpace::"secret-space"
);
"#,
    )
    .unwrap();
    let toml_text = build_server_toml(
        dir.path(),
        Some(&policies_dir),
        true,
        true,
        false,
        "T0",
        false,
    );
    let sf = load_server_file(dir.path(), &toml_text);

    let downstream_calls: Arc<Mutex<Vec<(String, Value)>>> = Arc::new(Mutex::new(Vec::new()));
    #[derive(Clone)]
    struct DeleteCheckFactory {
        calls_log: Arc<Mutex<Vec<(String, Value)>>>,
    }
    impl BranchFactory for DeleteCheckFactory {
        fn build_branch<'a>(
            &'a self,
            _server_file: &'a ServerFile,
            _branch_index: usize,
            branch: &'a BranchSpec,
            _branch_uid: BranchUid,
        ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
            let calls_log = Arc::clone(&self.calls_log);
            Box::pin(async move {
                let sdl = r#"
input VectorDeleteInput { space: String! ids: [ID!] }
type DeleteResult { deleted: Int! }
type Query {
    ping: String!
}
type Mutation {
    deletePoints(space: String, ids: [ID!], compensationToken: String): DeleteResult!
}
"#;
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
                    limits: Some(Limits {
                        max_batch_size: 64,
                        max_in_flight: 64,
                        max_page_size: 100,
                        default_timeout_ms: 5_000,
                        max_response_bytes: 1024 * 1024,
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
                            name: "deletePoints".to_owned(),
                            kind: OpKind::Mutation as i32,
                            description: "delete points".to_owned(),
                            side_effect_hint: SideEffectHint::SeReversible as i32,
                            idempotent_hint: true,
                            cost_weight: 2,
                            ..OperationDescriptor::default()
                        },
                    ],
                    meta: None,
                    auth: None,
                };
                let m_log = Arc::clone(&calls_log);
                let conn = MockConnector::new()
                    .on_describe(move |_, _| {
                        Ok(DescribeResponse {
                            description: Some(desc.clone()),
                            ..DescribeResponse::default()
                        })
                    })
                    .on_query(|_req, _scope| {
                        let mut row = Map::new();
                        row.insert("ping".to_owned(), Value::String("pong".to_owned()));
                        Ok(Box::pin(futures_util::stream::iter(vec![
                            Ok(QueryResponse {
                                chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                    foreach_index: 0,
                                    rows: vec![json_map_to_prost_struct(&row)],
                                    last_for_index: true,
                                    error: None,
                                })),
                            }),
                            Ok(QueryResponse {
                                chunk: Some(query_response::Chunk::Complete(Complete::default())),
                            }),
                        ])))
                    })
                    .on_mutate(move |req, _scope| {
                        let args_json = req
                            .arguments
                            .as_ref()
                            .map(|s| {
                                Value::Object(
                                    gap_ngc_sdk::error::prost_struct_to_json_map_strict(s)
                                        .unwrap_or_default(),
                                )
                            })
                            .unwrap_or(Value::Null);
                        m_log
                            .lock()
                            .unwrap()
                            .push((req.operation.clone(), args_json));
                        let mut res = Map::new();
                        res.insert("deleted".to_owned(), json!(1));
                        Ok(MutateResponse {
                            result: Some(json_map_to_prost_struct(&res)),
                            outcome: MutationOutcome::OutcomeApplied as i32,
                            was_replayed: false,
                            compensation_token: String::new(),
                            error: None,
                            dry_run_report: None,
                        })
                    });
                wrap_connector(&branch.id, conn).await
            })
        }
    }

    let assembled = assemble(
        &sf,
        &DeleteCheckFactory {
            calls_log: Arc::clone(&downstream_calls),
        },
    )
    .await
    .unwrap();
    let app = router(Arc::clone(&assembled.app_state));
    let state_dir = resolve_state_dir(&sf);
    let sk = gap_server::runtime_m8::load_or_create_approval_signing_key(&sf, &state_dir).unwrap();
    let decided_at = gap_core::clock::SystemClock.now_timestamp();
    let decided_at_str = decided_at.to_string();

    // 1. originalArguments smuggling `secret-space` while top-level `space` AND header say `public-space`.
    let orig_smuggle_args = json!({
        "space": "public-space",
        "originalArguments": {
            "input": {
                "space": "secret-space",
                "points": [{ "id": "p1" }]
            }
        }
    });
    for (idx, hdr) in [None, Some("public-space")].into_iter().enumerate() {
        let idem = format!("idem-orig-smuggle-{idx}");
        let proof = sign_approval_proof_v2(
            &sk,
            "default",
            "shop",
            &format!("appr-orig-{idx}"),
            "admin",
            decided_at,
            "shop.deletePoints",
            canonical_args_hash("shop.deletePoints", &orig_smuggle_args),
            &idem,
        )
        .unwrap();
        let (st, body) = post_json_with_opt_space(
            &app,
            "/gap/ngc/v1/Mutate",
            "key-operator",
            hdr,
            json!({
                "ctx": {
                    "requestId": format!("r-orig-{idx}"),
                    "tenantId": "default",
                    "remainingCostUnits": 100,
                    "idempotencyKey": idem
                },
                "operation": "shop.deletePoints",
                "arguments": orig_smuggle_args,
                "approval": {
                    "approvalId": proof.approval_id,
                    "decidedBy": proof.decided_by,
                    "decidedAt": decided_at_str,
                    "signature": proof.signature
                }
            }),
        )
        .await;
        assert_eq!(
            st,
            StatusCode::FORBIDDEN,
            "originalArguments secret-space must return 403 (hdr={hdr:?}): {body}"
        );
        assert!(downstream_calls.lock().unwrap().is_empty());
    }

    // 2. compensationToken smuggling `secret-space` while top-level `space` AND header say `public-space`.
    let tok_smuggle_args = json!({
        "space": "public-space",
        "compensationToken": "{\"space\":\"secret-space\",\"ids\":[\"p1\"]}"
    });
    for (idx, hdr) in [None, Some("public-space")].into_iter().enumerate() {
        let idem = format!("idem-tok-smuggle-{idx}");
        let proof = sign_approval_proof_v2(
            &sk,
            "default",
            "shop",
            &format!("appr-tok-{idx}"),
            "admin",
            decided_at,
            "shop.deletePoints",
            canonical_args_hash("shop.deletePoints", &tok_smuggle_args),
            &idem,
        )
        .unwrap();
        let (st, body) = post_json_with_opt_space(
            &app,
            "/gap/ngc/v1/Mutate",
            "key-operator",
            hdr,
            json!({
                "ctx": {
                    "requestId": format!("r-tok-{idx}"),
                    "tenantId": "default",
                    "remainingCostUnits": 100,
                    "idempotencyKey": idem
                },
                "operation": "shop.deletePoints",
                "arguments": tok_smuggle_args,
                "approval": {
                    "approvalId": proof.approval_id,
                    "decidedBy": proof.decided_by,
                    "decidedAt": decided_at_str,
                    "signature": proof.signature
                }
            }),
        )
        .await;
        assert_eq!(
            st,
            StatusCode::FORBIDDEN,
            "compensationToken secret-space must return 403 (hdr={hdr:?}): {body}"
        );
        assert!(downstream_calls.lock().unwrap().is_empty());
    }

    // 3. Legitimate compensationToken for `public-space` without header succeeds (200 OK).
    let ok_comp_args = json!({
        "compensationToken": "{\"space\":\"public-space\",\"ids\":[\"p1\"]}"
    });
    let ok_proof = sign_approval_proof_v2(
        &sk,
        "default",
        "shop",
        "appr-comp-ok",
        "admin",
        decided_at,
        "shop.deletePoints",
        canonical_args_hash("shop.deletePoints", &ok_comp_args),
        "idem-comp-ok",
    )
    .unwrap();
    let (st_ok, body_ok) = post_json_with_opt_space(
        &app,
        "/gap/ngc/v1/Mutate",
        "key-operator",
        None,
        json!({
            "ctx": {
                "requestId": "r-comp-ok",
                "tenantId": "default",
                "remainingCostUnits": 100,
                "idempotencyKey": "idem-comp-ok"
            },
            "operation": "shop.deletePoints",
            "arguments": ok_comp_args,
            "approval": {
                "approvalId": ok_proof.approval_id,
                "decidedBy": ok_proof.decided_by,
                "decidedAt": decided_at_str,
                "signature": ok_proof.signature
            }
        }),
    )
    .await;
    assert_eq!(st_ok, StatusCode::OK, "{body_ok}");
    assert_eq!(downstream_calls.lock().unwrap().len(), 1);
}

// spec: FED-008, FED-011, INV-04, VEC-008
#[tokio::test]
async fn peer_inbound_foreach_placeholder_var_cannot_bypass_cedar() {
    async fn post_json_with_opt_space(
        app: &Router,
        path: &str,
        bearer: &str,
        space_header: Option<&str>,
        body: Value,
    ) -> (StatusCode, Value) {
        let mut builder = Request::builder()
            .method("POST")
            .uri(path)
            .header(CONTENT_TYPE, "application/json")
            .header(AUTHORIZATION, format!("Bearer {bearer}"));
        if let Some(sp) = space_header {
            builder = builder.header("x-gap-embedding-space", sp);
        }
        let req = builder
            .body(Body::from(serde_json::to_vec(&body).unwrap()))
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), 4 * 1024 * 1024)
            .await
            .unwrap();
        let parsed: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, parsed)
    }

    let dir = TempDir::new().unwrap();
    let policies_dir = setup_policies_dir(dir.path());
    fs::write(
        policies_dir.join("03_forbid_secret_space.cedar"),
        r#"
forbid (
    principal,
    action == Action::"Execute",
    resource == EmbeddingSpace::"secret-space"
);
"#,
    )
    .unwrap();
    let toml_text = build_server_toml(
        dir.path(),
        Some(&policies_dir),
        true,
        true,
        false,
        "T0",
        false,
    );
    let sf = load_server_file(dir.path(), &toml_text);

    let downstream_calls: Arc<Mutex<Vec<(String, Value)>>> = Arc::new(Mutex::new(Vec::new()));
    #[derive(Clone)]
    struct ForeachPlaceholderFactory {
        calls_log: Arc<Mutex<Vec<(String, Value)>>>,
    }
    impl BranchFactory for ForeachPlaceholderFactory {
        fn build_branch<'a>(
            &'a self,
            _server_file: &'a ServerFile,
            _branch_index: usize,
            branch: &'a BranchSpec,
            _branch_uid: BranchUid,
        ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
            let calls_log = Arc::clone(&self.calls_log);
            Box::pin(async move {
                let sdl = r#"
input VectorSearchInput { space: String! vector: [Float!]! topK: Int }
type VectorHit { id: ID! score: Float! }
type Query {
    searchVectors(input: VectorSearchInput!): [VectorHit!]!
}
"#;
                let desc = ConnectorDescription {
                    connector_id: branch.id.as_str().to_owned(),
                    connector_version: "1.0.0".to_owned(),
                    ngc_version: "gap/0.1".to_owned(),
                    protocol: ProtoProtocol::Grpc as i32,
                    spec_hash: "55".repeat(32),
                    capabilities: Some(Capabilities {
                        foreach_batch: true,
                        idempotency: true,
                        ..Capabilities::default()
                    }),
                    limits: Some(Limits {
                        max_batch_size: 64,
                        max_in_flight: 64,
                        max_page_size: 100,
                        default_timeout_ms: 5_000,
                        max_response_bytes: 1024 * 1024,
                    }),
                    schema_sdl: sdl.to_owned(),
                    operations: vec![OperationDescriptor {
                        name: "searchVectors".to_owned(),
                        kind: OpKind::Query as i32,
                        description: "search vectors".to_owned(),
                        side_effect_hint: SideEffectHint::SeNone as i32,
                        idempotent_hint: true,
                        cost_weight: 1,
                        ..OperationDescriptor::default()
                    }],
                    meta: None,
                    auth: None,
                };
                let q_log = Arc::clone(&calls_log);
                let conn = MockConnector::new()
                    .on_describe(move |_, _| {
                        Ok(DescribeResponse {
                            description: Some(desc.clone()),
                            ..DescribeResponse::default()
                        })
                    })
                    .on_query(move |req, _scope| {
                        let args_json = req
                            .arguments
                            .as_ref()
                            .map(|s| {
                                Value::Object(
                                    gap_ngc_sdk::error::prost_struct_to_json_map_strict(s)
                                        .unwrap_or_default(),
                                )
                            })
                            .unwrap_or(Value::Null);
                        q_log
                            .lock()
                            .unwrap()
                            .push((req.operation.clone(), args_json));
                        let mut row = Map::new();
                        row.insert("id".to_owned(), Value::String("hit-1".to_owned()));
                        row.insert("score".to_owned(), json!(0.99));
                        let chunks: Vec<gap_ngc_sdk::connector::NgcResult<QueryResponse>> = req
                            .foreach
                            .iter()
                            .enumerate()
                            .map(|(i, _)| {
                                Ok(QueryResponse {
                                    chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                        foreach_index: u32::try_from(i).unwrap_or(0),
                                        rows: vec![json_map_to_prost_struct(&row)],
                                        last_for_index: true,
                                        error: None,
                                    })),
                                })
                            })
                            .chain(std::iter::once(Ok(QueryResponse {
                                chunk: Some(query_response::Chunk::Complete(Complete::default())),
                            })))
                            .collect();
                        Ok(Box::pin(futures_util::stream::iter(chunks)))
                    });
                wrap_connector(&branch.id, conn).await
            })
        }
    }

    let assembled = assemble(
        &sf,
        &ForeachPlaceholderFactory {
            calls_log: Arc::clone(&downstream_calls),
        },
    )
    .await
    .unwrap();
    let app = router(Arc::clone(&assembled.app_state));

    // 1. Omitted header + `input.space = "$target"` + `foreach[0].values.target = "secret-space"` -> 403, 0 calls.
    let (st_secret, body_secret) = post_json_with_opt_space(
        &app,
        "/gap/ngc/v1/Query",
        "key-readonly",
        None,
        json!({
            "ctx": { "requestId": "r-ph-secret", "tenantId": "default", "remainingCostUnits": 100 },
            "operation": "shop.searchVectors",
            "arguments": { "input": { "space": "$target", "vector": [1.0, 0.0], "topK": 5 } },
            "foreach": [{ "index": 0, "values": { "target": "secret-space" } }]
        }),
    )
    .await;
    assert_eq!(
        st_secret,
        StatusCode::FORBIDDEN,
        "$target=secret-space without header must return 403: {body_secret}"
    );
    assert!(downstream_calls.lock().unwrap().is_empty());

    // 2. Pinned header `public-space` + `input.space = "$target"` + `target = "secret-space"` -> 403, 0 calls.
    let (st_hdr_secret, body_hdr_secret) = post_json_with_opt_space(
        &app,
        "/gap/ngc/v1/Query",
        "key-readonly",
        Some("public-space"),
        json!({
            "ctx": { "requestId": "r-ph-hdr-secret", "tenantId": "default", "remainingCostUnits": 100 },
            "operation": "shop.searchVectors",
            "arguments": { "input": { "space": "$target", "vector": [1.0, 0.0], "topK": 5 } },
            "foreach": [{ "index": 0, "values": { "target": "secret-space" } }]
        }),
    )
    .await;
    assert_eq!(
        st_hdr_secret,
        StatusCode::FORBIDDEN,
        "$target=secret-space with public-space header must return 403: {body_hdr_secret}"
    );
    assert!(downstream_calls.lock().unwrap().is_empty());

    // 3. Unresolved `$target` (empty foreach or missing key) fails closed (400 Bad Request, 0 calls).
    let (st_unresolved, body_unresolved) = post_json_with_opt_space(
        &app,
        "/gap/ngc/v1/Query",
        "key-readonly",
        None,
        json!({
            "ctx": { "requestId": "r-ph-unresolved", "tenantId": "default", "remainingCostUnits": 100 },
            "operation": "shop.searchVectors",
            "arguments": { "input": { "space": "$target", "vector": [1.0, 0.0], "topK": 5 } },
            "foreach": []
        }),
    )
    .await;
    assert_eq!(
        st_unresolved,
        StatusCode::BAD_REQUEST,
        "unresolved $target must fail closed: {body_unresolved}"
    );
    assert!(downstream_calls.lock().unwrap().is_empty());

    // 4. Omitted header + `input.space = "$target"` + `foreach[0].values.target = "public-space"` -> 200 OK.
    let (st_ok, body_ok) = post_json_with_opt_space(
        &app,
        "/gap/ngc/v1/Query",
        "key-readonly",
        None,
        json!({
            "ctx": { "requestId": "r-ph-ok", "tenantId": "default", "remainingCostUnits": 100 },
            "operation": "shop.searchVectors",
            "arguments": { "input": { "space": "$target", "vector": [1.0, 0.0], "topK": 5 } },
            "foreach": [{ "index": 0, "values": { "target": "public-space" } }]
        }),
    )
    .await;
    assert_eq!(st_ok, StatusCode::OK, "{body_ok}");
    assert_eq!(downstream_calls.lock().unwrap().len(), 1);
}

// spec: REC-004, REC-007
#[tokio::test]
async fn concurrent_executions_across_anchor_v2_threshold_all_receive_valid_receipts_and_anchor_proofs()
 {
    use gap_transport::AuditSequencerHook as _;

    // 1. Direct `ServerAuditSequencerHook` concurrency across threshold (`seq = 1..=4`):
    //    no `StoreError::Conflict` and no dropped `anchorProof`s.
    let dir_hook = TempDir::new().unwrap();
    let mut seq_cfg =
        gap_store::audit::AuditSequencerConfig::file(dir_hook.path().join("audit.db"));
    seq_cfg.sync_read_receipts = true;
    let clock: Arc<dyn gap_core::clock::Clock> = Arc::new(gap_core::clock::SystemClock);
    let seq = Arc::new(
        gap_store::audit::NonBlockingAuditSequencer::open_with_clock(seq_cfg, Arc::clone(&clock))
            .expect("open sequencer"),
    );
    let hook = Arc::new(gap_server::runtime_m8::ServerAuditSequencerHook::new(
        Arc::clone(&seq),
        clock,
        600,
    ));
    let tenant = gap_core::ids::TenantId::new("default").unwrap();
    let chain = gap_store::audit::AuditChain::Tenant(tenant.scope());
    let sk = gap_sec::crypto::Ed25519SigningKey::from_seed([0x33_u8; 32]).unwrap();
    let vk = sk.verifying_key().unwrap();
    for i in 1..=4_i64 {
        let entry = gap_store::audit::AuditEntry {
            ts: gap_core::clock::Timestamp::from_unix_millis(1_700_000_000_000 + i * 10).unwrap(),
            actor_chain: vec!["agent:conc".to_owned()],
            action: "gap.runPipeline".to_owned(),
            resource: "shop.orders".to_owned(),
            decision: "ALLOW".to_owned(),
            details_json: "{}".to_owned(),
        };
        let rec = seq.append_privileged(&chain, &entry).unwrap();
        assert_eq!(rec.seq, u64::try_from(i).unwrap());
    }
    let mut hook_tasks = Vec::new();
    for task_idx in 0..8_u64 {
        let h = Arc::clone(&hook);
        let t = tenant.clone();
        let sk_c = sk.clone();
        let target_seq = (task_idx % 4) + 1;
        hook_tasks.push(tokio::spawn(async move {
            h.maybe_anchor_and_inclusion_proof(&t, target_seq, &sk_c, "gw-conc-k1", true)
        }));
    }
    for res in futures_util::future::join_all(hook_tasks).await {
        let proof = res
            .expect("join")
            .expect("concurrent maybe_anchor_and_inclusion_proof must not return Conflict")
            .expect("seq 1..=4 crossing threshold must receive anchorProof");
        proof
            .anchor
            .verify_signature(&vk)
            .expect("AuditAnchorV2 signature must verify");
    }

    // 2. Concurrent `/graphql` `runPipeline` executions through `execute_pipeline_stage`
    //    must never drop `receipt` (`pipe_res.receipt = None`) or return checkpoint errors.
    let dir = TempDir::new().unwrap();
    let policies = setup_policies_dir(dir.path());
    let toml_str = build_server_toml(dir.path(), Some(&policies), true, false, false, "T1", false);
    let sf = load_server_file(dir.path(), &toml_str);
    let mutated = Arc::new(Mutex::new(Vec::new()));
    let assembled = assemble(&sf, &MockShopFactory { mutated }).await.unwrap();
    let state_dir = resolve_state_dir(&sf);
    let (signing_key, _) = load_or_create_signing_key(&sf, &state_dir).unwrap();
    let verifying_key = signing_key.verifying_key().unwrap();
    let expected_comm = assembled
        .app_state
        .audit_sequencer
        .as_ref()
        .unwrap()
        .ensure_chain_commitment(&gap_core::ids::TenantId::new("default").unwrap())
        .unwrap();
    let app = router(Arc::clone(&assembled.app_state));

    // Warm up seq 1, then run 8 concurrent `runPipeline` calls crossing the `>= 2` anchor threshold.
    let (warm_st, warm_body) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({
            "query": "{ orders(first: 1) { id sku } }",
            "extensions": { "gap": { "features": ["executionReceipt"], "requires": ["executionReceipt"] } }
        }),
    )
    .await;
    assert_eq!(warm_st, StatusCode::OK, "warmup: {warm_body}");
    verify_receipt_with_anchor_and_commitment(
        &warm_body["extensions"]["gap"]["receipt"],
        &verifying_key,
        &expected_comm,
    );

    let futs = (0..8).map(|_| {
        let app_c = app.clone();
        async move {
            post_json(
                &app_c,
                "/graphql",
                "key-operator",
                json!({
                    "query": r#"mutation { gap { runPipeline(input: { steps: [{ id: "r0", gapql: "{ orders(first: 1) { id sku } }" }] }) { state steps { id status } } } }"#,
                    "extensions": { "gap": { "features": ["executionReceipt"], "requires": ["executionReceipt"] } }
                }),
            )
            .await
            .1
        }
    });
    let bodies: Vec<Value> = futures_util::future::join_all(futs).await;
    let mut anchored_receipts = Vec::new();
    for (idx, body) in bodies.iter().enumerate() {
        assert!(
            body.get("errors").is_none() || body["errors"].as_array().is_some_and(Vec::is_empty),
            "concurrent execution #{idx} failed with error: {body}"
        );
        let receipt = &body["extensions"]["gap"]["receipt"];
        assert!(
            receipt.is_object(),
            "concurrent execution #{idx} dropped receipt: {body}"
        );
        let receipt_str = serde_json::to_string(receipt).unwrap();
        verify_execution_receipt_json(
            &receipt_str,
            &verifying_key,
            &ReceiptVerifyOptions::default(),
        )
        .unwrap_or_else(|e| panic!("receipt #{idx} failed VC verification: {e}; {body}"));
        if receipt
            .pointer("/credentialSubject/anchorProof/anchor")
            .is_some()
        {
            verify_receipt_with_anchor_and_commitment(receipt, &verifying_key, &expected_comm);
            anchored_receipts.push(idx);
        }
    }
    assert!(
        anchored_receipts.len() >= 2,
        "expected concurrent requests across anchor threshold to emit verified anchorProofs, got {anchored_receipts:?}"
    );
}

// spec: FLOW-011, RUN-085, REC-006
#[tokio::test]
async fn expired_decide_approval_runs_saga_rollback_preserves_steps_and_emits_receipt() {
    #[derive(Clone)]
    struct DeleteSafeFactory {
        mutated: Arc<Mutex<Vec<String>>>,
    }
    impl BranchFactory for DeleteSafeFactory {
        fn build_branch<'a>(
            &'a self,
            _server_file: &'a ServerFile,
            _branch_index: usize,
            branch: &'a BranchSpec,
            _branch_uid: BranchUid,
        ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
            let mutated = Arc::clone(&self.mutated);
            Box::pin(async move {
                let connector = mock_shop_connector_with_delete_safe(branch.id.as_str(), mutated);
                wrap_connector(&branch.id, connector).await
            })
        }
    }

    let dir = TempDir::new().unwrap();
    let policies = setup_policies_dir(dir.path());
    let toml_str = build_server_toml(dir.path(), Some(&policies), true, false, false, "T1", false);
    let sf = load_server_file(dir.path(), &toml_str);
    let mutated = Arc::new(Mutex::new(Vec::new()));
    let assembled = assemble(
        &sf,
        &DeleteSafeFactory {
            mutated: Arc::clone(&mutated),
        },
    )
    .await
    .unwrap();
    let state_dir = resolve_state_dir(&sf);
    let (signing_key, _) = load_or_create_signing_key(&sf, &state_dir).unwrap();
    let verifying_key = signing_key.verifying_key().unwrap();
    let tenant = gap_core::ids::TenantId::new("default").unwrap();
    let app = router(Arc::clone(&assembled.app_state));

    for (mode, decision_str) in [
        ("runPipeline", "APPROVE"),
        ("runPipeline", "DENY"),
        ("submitTask", "APPROVE"),
        ("submitTask", "DENY"),
    ] {
        mutated.lock().unwrap().clear();
        let (tid, aid, expected_steps) = if mode == "runPipeline" {
            let (st, body) = post_json(
                &app,
                "/graphql",
                "key-operator",
                json!({
                    "query": r#"mutation {
                        gap {
                            runPipeline(input: {
                                saga: true,
                                steps: [
                                    { id: "r0", gapql: "{ orders(first: 1) { id } }" },
                                    { id: "s0", dependsOn: ["r0"], gapql: "mutation { createOrder(sku: \"exp-1\") { id sku } }" },
                                    { id: "s1", dependsOn: ["s0"], gapql: "mutation($oid: ID!) { deleteSafe(id: $oid) { id ok } }", bindings: [{ fromStep: "s0", path: "/createOrder/id", toVar: "oid", mode: VALUE }] }
                                ]
                            }) { taskId state pendingApproval { id } }
                        }
                    }"#
                }),
            )
            .await;
            assert_eq!(st, StatusCode::OK, "{mode} {decision_str}: {body}");
            assert_eq!(
                body["data"]["gap"]["runPipeline"]["state"], "INPUT_REQUIRED",
                "{body}"
            );
            (
                body["data"]["gap"]["runPipeline"]["taskId"]
                    .as_str()
                    .unwrap()
                    .to_owned(),
                body["data"]["gap"]["runPipeline"]["pendingApproval"]["id"]
                    .as_str()
                    .unwrap()
                    .to_owned(),
                3usize,
            )
        } else {
            let (st, body) = post_json(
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
                                    { id: "s0", gapql: "mutation { createOrder(sku: \"exp-task-1\") { id sku } }" },
                                    { id: "s1", dependsOn: ["s0"], gapql: "mutation { deleteSafe(id: \"ord-999\") { id ok } }" }
                                ]
                            }) { id state }
                        }
                    }"#
                }),
            )
            .await;
            assert_eq!(st, StatusCode::OK, "{mode} {decision_str}: {body}");
            let tid = body["data"]["gap"]["submitTask"]["id"]
                .as_str()
                .unwrap()
                .to_owned();
            let mut aid = String::new();
            for _ in 0..50 {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                let (_, tv) = post_json(
                    &app,
                    "/graphql",
                    "key-readonly",
                    json!({ "query": format!(r#"{{ gap {{ task(id: "{tid}") {{ state pendingApproval {{ id }} }} }} }}"#) }),
                )
                .await;
                if tv["data"]["gap"]["task"]["state"] == "INPUT_REQUIRED" {
                    aid = tv["data"]["gap"]["task"]["pendingApproval"]["id"]
                        .as_str()
                        .unwrap()
                        .to_owned();
                    break;
                }
            }
            assert!(!aid.is_empty(), "{mode} {decision_str}: did not suspend");
            (tid, aid, 2usize)
        };

        assert_eq!(
            *mutated.lock().unwrap(),
            vec!["shop.createOrder".to_owned()],
            "forward mutation must have run before expiry for {mode}/{decision_str}"
        );

        expire_pending_task_in_store(&state_dir, &tenant, &tid);

        let (dec_st, dec_body) = post_json(
            &app,
            "/graphql",
            "key-admin",
            json!({
                "query": format!(
                    r#"mutation {{ gap {{ decideApproval(taskId: "{tid}", approvalId: "{aid}", decision: {decision_str}) {{ id state lastSeq steps {{ id state error {{ code message }} }} error {{ code message }} }} }} }}"#
                ),
                "extensions": { "gap": { "features": ["executionReceipt"], "requires": ["executionReceipt"] } }
            }),
        )
        .await;
        assert_eq!(dec_st, StatusCode::OK, "{mode} {decision_str}: {dec_body}");
        let dec = &dec_body["data"]["gap"]["decideApproval"];
        assert_eq!(
            dec["state"], "REJECTED",
            "{mode} {decision_str}: {dec_body}"
        );
        assert_eq!(
            dec["error"]["code"], "GAP_FORBIDDEN",
            "{mode} {decision_str}: {dec_body}"
        );
        assert_eq!(
            dec["error"]["message"], "approval expired",
            "{mode} {decision_str}: {dec_body}"
        );
        assert!(
            dec["lastSeq"].as_u64().unwrap_or(0) > 0,
            "lastSeq must be non-zero for {mode} {decision_str}: {dec_body}"
        );
        let steps = dec["steps"]
            .as_array()
            .expect("steps array must be preserved");
        assert_eq!(
            steps.len(),
            expected_steps,
            "steps must not be wiped for {mode} {decision_str}: {dec_body}"
        );
        assert_eq!(
            steps.last().unwrap()["state"],
            "REJECTED",
            "suspended step must be REJECTED for {mode} {decision_str}: {dec_body}"
        );
        assert_eq!(
            *mutated.lock().unwrap(),
            vec!["shop.createOrder".to_owned(), "shop.cancelOrder".to_owned()],
            "@compensate shop.cancelOrder MUST run on expired {mode}/{decision_str}"
        );
        let prov = dec_body["extensions"]["gap"]["provenance"]
            .as_array()
            .expect("provenance must be emitted on expired decideApproval");
        assert!(!prov.is_empty(), "{mode} {decision_str}: {dec_body}");
        let rcp = &dec_body["extensions"]["gap"]["receipt"];
        assert!(
            rcp.is_object(),
            "executionReceipt must be emitted on expired {mode} {decision_str}: {dec_body}"
        );
        verify_execution_receipt_json(
            &serde_json::to_string(rcp).unwrap(),
            &verifying_key,
            &ReceiptVerifyOptions::default(),
        )
        .unwrap_or_else(|e| panic!("receipt verify failed for {mode} {decision_str}: {e}; {rcp}"));

        // Verify persisted `task(id)` view also retains steps & state.
        let (_, tv_after) = post_json(
            &app,
            "/graphql",
            "key-readonly",
            json!({ "query": format!(r#"{{ gap {{ task(id: "{tid}") {{ id state steps {{ id state }} error {{ code message }} }} }} }}"#) }),
        )
        .await;
        assert_eq!(
            tv_after["data"]["gap"]["task"]["state"], "REJECTED",
            "{tv_after}"
        );
        assert_eq!(
            tv_after["data"]["gap"]["task"]["error"]["message"], "approval expired",
            "{tv_after}"
        );
        assert_eq!(
            tv_after["data"]["gap"]["task"]["steps"]
                .as_array()
                .map(Vec::len),
            Some(expected_steps),
            "persisted task view must keep steps: {tv_after}"
        );
    }
}

// spec: FLOW-008, RUN-081, RUN-085
#[tokio::test]
async fn submit_task_dev_without_policy_dir_suspends_irreversible_at_input_required_without_orphan_tasks()
 {
    #[derive(Clone)]
    struct DeleteSafeFactory {
        mutated: Arc<Mutex<Vec<String>>>,
    }
    impl BranchFactory for DeleteSafeFactory {
        fn build_branch<'a>(
            &'a self,
            _server_file: &'a ServerFile,
            _branch_index: usize,
            branch: &'a BranchSpec,
            _branch_uid: BranchUid,
        ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
            let mutated = Arc::clone(&self.mutated);
            Box::pin(async move {
                let connector = mock_shop_connector_with_delete_safe(branch.id.as_str(), mutated);
                wrap_connector(&branch.id, connector).await
            })
        }
    }

    let dir = TempDir::new().unwrap();
    // Intentionally omit `policy_dir` (and do not create `policies/` under `dir.path()`) in `profile = "dev"`.
    let toml_str = build_server_toml(dir.path(), None, true, false, false, "T1", false);
    let sf = load_server_file(dir.path(), &toml_str);
    assert!(
        load_policy_store(&sf).unwrap().is_none(),
        "dev without policy_dir must have policy_store = None"
    );
    let mutated = Arc::new(Mutex::new(Vec::new()));
    let assembled = assemble(
        &sf,
        &DeleteSafeFactory {
            mutated: Arc::clone(&mutated),
        },
    )
    .await
    .unwrap();
    let app = router(Arc::clone(&assembled.app_state));

    let (sub_st, sub_body) = post_json(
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
                            { id: "s0", gapql: "mutation { createOrder(sku: \"dev-no-pol-1\") { id sku } }" },
                            { id: "s1", dependsOn: ["s0"], gapql: "mutation { deleteSafe(id: \"ord-999\") { id ok } }" }
                        ]
                    }) { id state }
                }
            }"#
        }),
    )
    .await;
    assert_eq!(sub_st, StatusCode::OK, "submitTask response: {sub_body}");
    let tid = sub_body["data"]["gap"]["submitTask"]["id"]
        .as_str()
        .expect("submitTask id")
        .to_owned();

    let mut settled_state = String::new();
    let mut aid = String::new();
    for _ in 0..50 {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        let (_, tv) = post_json(
            &app,
            "/graphql",
            "key-readonly",
            json!({ "query": format!(r#"{{ gap {{ task(id: "{tid}") {{ state pendingApproval {{ id }} error {{ code message }} }} }} }}"#) }),
        )
        .await;
        let st_str = tv["data"]["gap"]["task"]["state"]
            .as_str()
            .unwrap_or("")
            .to_owned();
        if matches!(
            st_str.as_str(),
            "INPUT_REQUIRED" | "FAILED" | "COMPLETED" | "REJECTED"
        ) {
            settled_state = st_str;
            aid = tv["data"]["gap"]["task"]["pendingApproval"]["id"]
                .as_str()
                .unwrap_or("")
                .to_owned();
            break;
        }
    }
    assert_eq!(
        settled_state, "INPUT_REQUIRED",
        "dev without policy_dir must pause SeIrreversible at INPUT_REQUIRED without falling through to GAP_APPROVAL_REQUIRED"
    );
    assert!(!aid.is_empty(), "pendingApproval id must be present");
    assert_eq!(
        *mutated.lock().unwrap(),
        vec!["shop.createOrder".to_owned()]
    );

    // Verify zero orphan ApprovalGate tasks were minted.
    let (_, list_body) = post_json(
        &app,
        "/graphql",
        "key-readonly",
        json!({ "query": "{ gap { tasks(first: 20) { nodes { id state } } } }" }),
    )
    .await;
    let nodes = list_body["data"]["gap"]["tasks"]["nodes"]
        .as_array()
        .expect("tasks.nodes");
    assert_eq!(
        nodes.len(),
        1,
        "must have zero orphan tasks in dev without policy_dir: {list_body}"
    );
    assert_eq!(nodes[0]["id"], tid);

    // Approve with four-eyes admin key -> completes cleanly!
    let (dec_st, dec_body) = post_json(
        &app,
        "/graphql",
        "key-admin",
        json!({
            "query": format!(
                r#"mutation {{ gap {{ decideApproval(taskId: "{tid}", approvalId: "{aid}", decision: APPROVE) {{ id state steps {{ id state }} }} }} }}"#
            )
        }),
    )
    .await;
    assert_eq!(dec_st, StatusCode::OK, "decideApproval: {dec_body}");
    assert_eq!(
        dec_body["data"]["gap"]["decideApproval"]["state"], "COMPLETED",
        "{dec_body}"
    );
    assert_eq!(
        dec_body["data"]["gap"]["decideApproval"]["steps"]
            .as_array()
            .map(Vec::len),
        Some(2),
        "{dec_body}"
    );
    assert_eq!(
        *mutated.lock().unwrap(),
        vec!["shop.createOrder".to_owned(), "shop.deleteSafe".to_owned()]
    );
}

// spec: FLOW-011, RUN-074
#[tokio::test]
async fn submit_task_saga_with_inline_fragment_and_named_fragment_spread_runs_compensate() {
    let dir = TempDir::new().unwrap();
    let policies = setup_policies_dir(dir.path());
    let toml_str = build_server_toml(dir.path(), Some(&policies), true, false, false, "T0", true);
    let sf = load_server_file(dir.path(), &toml_str);

    let mutated = Arc::new(Mutex::new(Vec::new()));
    #[derive(Clone)]
    struct FailQueryFactory {
        mutated: Arc<Mutex<Vec<String>>>,
    }
    impl BranchFactory for FailQueryFactory {
        fn build_branch<'a>(
            &'a self,
            _server_file: &'a ServerFile,
            _branch_index: usize,
            branch: &'a BranchSpec,
            _branch_uid: BranchUid,
        ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
            let mutated = Arc::clone(&self.mutated);
            Box::pin(async move {
                let mut conn = mock_shop_connector(branch.id.as_str(), mutated);
                conn = conn.on_query(|_req, _scope| {
                    Err(gap_core::error::NgcErrorInfo::new(
                        gap_core::error::NgcErrorCode::UpstreamError,
                        "intentional step 2 failure",
                    ))
                });
                wrap_connector(&branch.id, conn).await
            })
        }
    }

    let assembled = assemble_with_persisted_store(
        &sf,
        &FailQueryFactory {
            mutated: Arc::clone(&mutated),
        },
        Arc::new(gap_ql::InMemoryPersistedStore::new()),
    )
    .await
    .unwrap();
    let app = router(Arc::clone(&assembled.app_state));

    for (label, step1_doc) in [
        (
            "inline_fragment",
            r#"mutation { ... on Mutation { createOrder(sku: "frag") { id } } }"#,
        ),
        (
            "fragment_spread",
            r#"mutation Op { ...MFrag } fragment MFrag on Mutation { createOrder(sku: "spread") { id } }"#,
        ),
    ] {
        mutated.lock().unwrap().clear();
        let step1_lit = serde_json::to_string(step1_doc).unwrap();
        let query = format!(
            r#"
                mutation {{
                  gap {{
                    submitTask(input: {{
                      strategy: SEQUENTIAL
                      saga: true
                      steps: [
                        {{ id: "s1", gapql: {step1_lit} }},
                        {{ id: "s2", dependsOn: ["s1"], gapql: "{{ order(id: \"fail\") {{ id }} }}" }}
                      ]
                    }}) {{
                      id
                      state
                    }}
                  }}
                }}
            "#
        );
        let (saga_st, saga_body) =
            post_json(&app, "/graphql", "key-operator", json!({ "query": query })).await;
        assert_eq!(saga_st, StatusCode::OK, "{label} submitTask: {saga_body}");
        let tid = saga_body["data"]["gap"]["submitTask"]["id"]
            .as_str()
            .expect("task id")
            .to_owned();

        let mut final_state = String::new();
        for _ in 0..50 {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            let (_, poll_body) = post_json(
                &app,
                "/graphql",
                "key-readonly",
                json!({
                    "query": format!(r#"{{ gap {{ task(id: "{tid}") {{ id state error {{ code message }} }} }} }}"#)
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
        assert_eq!(final_state, "FAILED", "{label} must settle to FAILED");
        let ops = mutated.lock().unwrap().clone();
        assert_eq!(
            ops,
            vec!["shop.createOrder".to_owned(), "shop.cancelOrder".to_owned()],
            "{label}: saga rollback MUST invoke shop.cancelOrder when step 1 uses fragments: {ops:?}"
        );
    }
}
