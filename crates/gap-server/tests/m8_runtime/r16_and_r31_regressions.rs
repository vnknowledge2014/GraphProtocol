//! Integration tests for `m8_runtime` (`r16_and_r31_regressions`).

use crate::helpers::*;

// spec: RUN-005, FLOW-005, FLOW-006
#[tokio::test]
async fn submit_task_foreach_item_enforces_configured_limits_max_cost_units() {
    #[derive(Clone)]
    struct CostedQueryFactory {
        queries: Arc<Mutex<Vec<String>>>,
    }
    impl BranchFactory for CostedQueryFactory {
        fn build_branch<'a>(
            &'a self,
            _server_file: &'a ServerFile,
            _branch_index: usize,
            branch: &'a BranchSpec,
            _branch_uid: BranchUid,
        ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
            let queries = Arc::clone(&self.queries);
            Box::pin(async move {
                let sdl = r#"
type Order { id: ID! }
type ExpensiveItem { id: ID! }
type Query {
    orders: [Order!]! @cost(weight: 1, listSize: 2)
    expensive(id: ID!): ExpensiveItem @cost(weight: 500)
    heavy(id: ID!): ExpensiveItem @cost(weight: 12000)
}
"#;
                let op = |name: &str, cost_weight: u32| OperationDescriptor {
                    name: name.to_owned(),
                    kind: OpKind::Query as i32,
                    description: format!("costed op {name}"),
                    input_schema: None,
                    output_schema: None,
                    side_effect_hint: SideEffectHint::SeNone as i32,
                    idempotent_hint: true,
                    supports_dry_run: false,
                    compensation_operation: String::new(),
                    examples: Vec::new(),
                    cost_weight,
                    pagination: 0,
                    key_fields: vec!["id".to_owned()],
                    annotations: HashMap::new(),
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
                    operations: vec![op("orders", 1), op("expensive", 500), op("heavy", 12_000)],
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
                    .on_query(move |req, _scope| {
                        queries.lock().unwrap().push(req.operation.clone());
                        if req.operation.ends_with("orders") {
                            let mut r1 = Map::new();
                            r1.insert("id".to_owned(), Value::String("o-1".to_owned()));
                            let mut r2 = Map::new();
                            r2.insert("id".to_owned(), Value::String("o-2".to_owned()));
                            return Ok(Box::pin(stream::iter(vec![
                                Ok(QueryResponse {
                                    chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                        foreach_index: 0,
                                        rows: vec![
                                            json_map_to_prost_struct(&r1),
                                            json_map_to_prost_struct(&r2),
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
                        let mut chunks = Vec::new();
                        for idx in 0..req.foreach.len() {
                            let mut m = Map::new();
                            m.insert("id".to_owned(), Value::String(format!("val-{idx}")));
                            chunks.push(Ok(QueryResponse {
                                chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                    foreach_index: u32::try_from(idx).unwrap_or(0),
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
                        Ok(Box::pin(stream::iter(chunks)))
                    });
                wrap_connector(&branch.id, conn).await
            })
        }
    }

    // 1. Tight [limits] max_cost_units = 200 MUST reject FOREACH_ITEM step with cost > 200 and 0 downstream calls.
    let dir1 = TempDir::new().unwrap();
    let policies1 = setup_policies_dir(dir1.path());
    let base_toml1 = build_server_toml(
        dir1.path(),
        Some(&policies1),
        false,
        false,
        false,
        "T0",
        false,
    );
    let toml1 = format!("{base_toml1}\n[limits]\nmax_cost_units = 200\n");
    let sf1 = load_server_file(dir1.path(), &toml1);
    let queries1 = Arc::new(Mutex::new(Vec::new()));
    let assembled1 = assemble_with_persisted_store(
        &sf1,
        &CostedQueryFactory {
            queries: Arc::clone(&queries1),
        },
        Arc::new(gap_ql::InMemoryPersistedStore::new()),
    )
    .await
    .unwrap();
    let app1 = router(Arc::clone(&assembled1.app_state));

    let (st1, body1) = post_json(
        &app1,
        "/graphql",
        "key-operator",
        json!({
            "query": r#"
                mutation {
                  gap {
                    submitTask(input: {
                      strategy: DAG
                      steps: [
                        { id: "s1", gapql: "{ orders { id } }" },
                        {
                          id: "s2",
                          dependsOn: ["s1"],
                          gapql: "query ($id: ID!) { expensive(id: $id) { id } }",
                          bindings: [{ fromStep: "s1", path: "/orders/[*]/id", toVar: "id", mode: FOREACH_ITEM }]
                        }
                      ]
                    }) { id state }
                  }
                }
            "#
        }),
    )
    .await;
    assert_eq!(st1, StatusCode::OK, "submitTask tight limits: {body1}");
    let tid1 = body1["data"]["gap"]["submitTask"]["id"]
        .as_str()
        .expect("tid1")
        .to_owned();

    let mut settled1 = Value::Null;
    for _ in 0..50 {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        let (_, poll) = post_json(
            &app1,
            "/graphql",
            "key-readonly",
            json!({
                "query": format!(r#"{{ gap {{ task(id: "{tid1}") {{ id state error {{ code message }} }} }} }}"#)
            }),
        )
        .await;
        let done = matches!(
            poll["data"]["gap"]["task"]["state"].as_str().unwrap_or(""),
            "FAILED" | "COMPLETED" | "CANCELED"
        );
        settled1 = poll;
        if done {
            break;
        }
    }
    assert_eq!(
        settled1["data"]["gap"]["task"]["state"], "FAILED",
        "expensive FOREACH_ITEM must fail under max_cost_units=200: {settled1}"
    );
    assert_eq!(
        settled1["data"]["gap"]["task"]["error"]["code"], "GAP_COMPLEXITY_EXCEEDED",
        "expected GAP_COMPLEXITY_EXCEEDED on task error: {settled1}"
    );
    let qlog1 = queries1.lock().unwrap().clone();
    assert!(
        !qlog1.iter().any(|op| op.ends_with("expensive")),
        "expensive step must have 0 downstream calls when exceeding max_cost_units=200: {qlog1:?}"
    );

    // 2. Raised [limits] max_cost_units = 30000 MUST NOT be clamped down to PlanConfig::default() (10000).
    let dir2 = TempDir::new().unwrap();
    let policies2 = setup_policies_dir(dir2.path());
    let base_toml2 = build_server_toml(
        dir2.path(),
        Some(&policies2),
        false,
        false,
        false,
        "T0",
        false,
    );
    let toml2 = format!("{base_toml2}\n[limits]\nmax_cost_units = 30000\n");
    let sf2 = load_server_file(dir2.path(), &toml2);
    let queries2 = Arc::new(Mutex::new(Vec::new()));
    let assembled2 = assemble_with_persisted_store(
        &sf2,
        &CostedQueryFactory {
            queries: Arc::clone(&queries2),
        },
        Arc::new(gap_ql::InMemoryPersistedStore::new()),
    )
    .await
    .unwrap();
    let app2 = router(Arc::clone(&assembled2.app_state));

    let (st2, body2) = post_json(
        &app2,
        "/graphql",
        "key-operator",
        json!({
            "query": r#"
                mutation {
                  gap {
                    submitTask(input: {
                      strategy: DAG
                      steps: [
                        { id: "s1", gapql: "{ orders { id } }" },
                        {
                          id: "s2",
                          dependsOn: ["s1"],
                          gapql: "query ($id: ID!) { heavy(id: $id) { id } }",
                          bindings: [{ fromStep: "s1", path: "/orders/[*]/id", toVar: "id", mode: FOREACH_ITEM }]
                        }
                      ]
                    }) { id state }
                  }
                }
            "#
        }),
    )
    .await;
    assert_eq!(st2, StatusCode::OK, "submitTask raised limits: {body2}");
    let tid2 = body2["data"]["gap"]["submitTask"]["id"]
        .as_str()
        .expect("tid2")
        .to_owned();

    let mut settled2 = Value::Null;
    for _ in 0..50 {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        let (_, poll) = post_json(
            &app2,
            "/graphql",
            "key-readonly",
            json!({
                "query": format!(r#"{{ gap {{ task(id: "{tid2}") {{ id state error {{ code message }} steps {{ id state result }} }} }} }}"#)
            }),
        )
        .await;
        let st = poll["data"]["gap"]["task"]["state"].as_str().unwrap_or("");
        if matches!(st, "FAILED" | "COMPLETED" | "CANCELED") {
            settled2 = poll;
            break;
        }
    }
    assert_eq!(
        settled2["data"]["gap"]["task"]["state"], "COMPLETED",
        "heavy FOREACH_ITEM (cost 2*12001=24002 <= 30000) must succeed when max_cost_units=30000: {settled2}"
    );
    let qlog2 = queries2.lock().unwrap().clone();
    assert!(
        qlog2.iter().any(|op| op.ends_with("heavy")),
        "heavy step must execute under raised max_cost_units=30000: {qlog2:?}"
    );
}

// spec: FED-008, INV-04, RUN-071, SEC-012
#[tokio::test]
async fn r16_p2_bug1_peer_inbound_and_decide_approval_deny_four_eyes_across_delegation() {
    let dir = TempDir::new().unwrap();
    let policies = setup_policies_dir(dir.path());
    fs::write(
        policies.join("03_delegator.cedar"),
        r#"
@id("permit-delegator-alice")
permit (
    principal == Principal::"end-user-alice",
    action in [Action::"Discover", Action::"Execute", Action::"Mutate", Action::"SubmitTask"],
    resource
) when {
    principal.tenant == resource.tenant
};
@id("permit-approver-alice-for-gate-test")
permit (
    principal == Principal::"end-user-alice",
    action == Action::"DecideApproval",
    resource
) when {
    principal.tenant == resource.tenant
};
@id("permit-approver-bob-delegate")
permit (
    principal,
    action in [Action::"DecideApproval", Action::"Discover", Action::"Execute"],
    resource
) when {
    principal.tenant == resource.tenant
        && (principal == Principal::"bob-agent"
            || principal == Principal::"agent-delegate"
            || principal == Principal::"carol-approver")
};
"#,
    )
    .unwrap();
    let toml_str = build_server_toml(dir.path(), Some(&policies), true, true, false, "T0", false);
    let sf = load_server_file(dir.path(), &toml_str);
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

    let state_dir = resolve_state_dir(&sf);
    let signing_key =
        gap_server::runtime_m8::load_or_create_approval_signing_key(&sf, &state_dir).unwrap();
    let gate = gap_exec::mutate::ApprovalGate::new(
        Arc::new(gap_store::tasks::InMemoryTaskStore::new()),
        Arc::new(gap_core::clock::SystemClock),
        signing_key,
    );
    let tenant = gap_core::ids::TenantScope::new(gap_core::ids::TenantId::default_tenant());
    let pending_self = gate
        .request_approval(
            &tenant,
            "unrelated-requester",
            "shop",
            "shop.createOrder",
            gap_core::snapshot::SideEffectLevel::Reversible,
            &json!({ "sku": "sku-bug1-self" }),
            "idem-bug1-peer-self",
            true,
        )
        .unwrap();
    let dec_self = gate
        .decide_approval(
            &tenant,
            pending_self.task_id,
            "admin-approver",
            true,
            Some("ok"),
        )
        .unwrap();
    let self_proof = match dec_self {
        gap_exec::mutate::ApprovalDecisionOutcome::Approved { proof, .. } => proof,
        other => panic!("expected approved proof, got {other:?}"),
    };
    let ts_to_str = |p: &gap_proto::ngc::v1::ApprovalProof| {
        p.decided_at.as_ref().map(|ts| {
            let nanos = i128::from(ts.seconds) * 1_000_000_000 + i128::from(ts.nanos);
            gap_core::clock::Timestamp::from_unix_nanos(nanos)
                .unwrap()
                .to_string()
        })
    };

    // Probe 4B: Inbound /gap/ngc/v1/Mutate with `delegationChain: ["admin-approver"]` and
    // `approval.decidedBy: "admin-approver"` MUST be rejected (403 Forbidden), even when `peer.subject` differs.
    let (st_self, body_self) = post_json(
        &app,
        "/gap/ngc/v1/Mutate",
        "key-operator",
        json!({
            "ctx": {
                "requestId": "req-bug1-4b-self",
                "tenantId": "default",
                "idempotencyKey": "idem-bug1-peer-self",
                "remainingCostUnits": 100,
                "principal": {
                    "id": "agent-proxy",
                    "kind": 3,
                    "delegationChain": ["admin-approver"],
                    "scopes": ["read:all", "mutate:run"]
                }
            },
            "operation": "shop.createOrder",
            "arguments": { "sku": "sku-bug1-self" },
            "dryRun": false,
            "approval": {
                "approvalId": self_proof.approval_id,
                "decidedBy": self_proof.decided_by,
                "decidedAt": ts_to_str(&self_proof),
                "signature": self_proof.signature
            }
        }),
    )
    .await;
    assert_eq!(
        st_self,
        StatusCode::FORBIDDEN,
        "Probe 4B: peer inbound must deny four-eyes self-approval across delegationChain: {body_self}"
    );
    assert!(mutated.lock().unwrap().is_empty());

    // Control: independent approver ("carol-approver") succeeds.
    let pending_ok = gate
        .request_approval(
            &tenant,
            "unrelated-requester",
            "shop",
            "shop.createOrder",
            gap_core::snapshot::SideEffectLevel::Reversible,
            &json!({ "sku": "sku-bug1-ok" }),
            "idem-bug1-peer-ok",
            true,
        )
        .unwrap();
    let dec_ok = gate
        .decide_approval(
            &tenant,
            pending_ok.task_id,
            "carol-approver",
            true,
            Some("ok"),
        )
        .unwrap();
    let ok_proof = match dec_ok {
        gap_exec::mutate::ApprovalDecisionOutcome::Approved { proof, .. } => proof,
        other => panic!("expected approved proof, got {other:?}"),
    };
    let (st_ok, body_ok) = post_json(
        &app,
        "/gap/ngc/v1/Mutate",
        "key-operator",
        json!({
            "ctx": {
                "requestId": "req-bug1-4b-ok",
                "tenantId": "default",
                "idempotencyKey": "idem-bug1-peer-ok",
                "remainingCostUnits": 100,
                "principal": {
                    "id": "agent-proxy",
                    "kind": 3,
                    "delegationChain": ["admin-approver"],
                    "scopes": ["read:all", "mutate:run"]
                }
            },
            "operation": "shop.createOrder",
            "arguments": { "sku": "sku-bug1-ok" },
            "dryRun": false,
            "approval": {
                "approvalId": ok_proof.approval_id,
                "decidedBy": ok_proof.decided_by,
                "decidedAt": ts_to_str(&ok_proof),
                "signature": ok_proof.signature
            }
        }),
    )
    .await;
    assert_eq!(
        st_ok,
        StatusCode::OK,
        "independent approver must succeed: {body_ok}"
    );
    assert_eq!(body_ok["outcome"], "OUTCOME_APPLIED", "{body_ok}");

    // Part B: Built-in decideApproval denies self-approval across requester_delegation and approver delegation.
    let hook = assembled
        .app_state
        .builtin_dispatcher
        .clone()
        .expect("builtin_dispatcher");
    let snap = assembled.app_state.snapshot.pin();
    let valid_schema = gap_ql::Valid::assume_valid_ref(snap.schema.as_ref());

    let mut delegated_req = gap_core::context::Principal::new(
        "agent-delegate",
        gap_core::context::PrincipalKind::Agent,
        gap_core::ids::TenantId::default_tenant(),
    );
    delegated_req.scopes.insert("read:all".to_owned());
    delegated_req.scopes.insert("mutate:run".to_owned());
    delegated_req.delegation.push(gap_core::context::ActorRef {
        id: "end-user-alice".to_owned(),
        kind: gap_core::context::PrincipalKind::Human,
    });

    let submit_doc = r#"mutation { gap { submitTask(input: { strategy: DAG, steps: [{ id: "s0", gapql: "mutation { deleteOrder(id: \"ord-bug1\") { id ok } }" }] }) { id state pendingApproval { id } } } }"#;
    let submit_val =
        gap_ql::validate_document(valid_schema, submit_doc, None, &Map::new()).unwrap();
    let sub_resp = hook
        .execute_builtin(gap_transport::BuiltinExecRequest {
            request_id: "req-bug1-sub",
            principal: &delegated_req,
            snapshot: &snap,
            validated: &submit_val,
            raw_variables: &Map::new(),
            persisted_store: assembled.app_state.persisted_store.as_ref(),
            request_receipt: false,
            sync_read_receipts: true,
            deadline: (std::time::Instant::now() + std::time::Duration::from_secs(10)).into(),
            cancel: tokio_util::sync::CancellationToken::new(),
            limits: assembled.app_state.config.exec,
            approval_proofs: std::collections::BTreeMap::new(),
            idempotency_key: None,
            context_id: None,
        })
        .await
        .expect("submitTask");
    let tid = serde_json::to_value(sub_resp.data.unwrap()).unwrap()["gap"]["submitTask"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let poll_doc =
        format!(r#"{{ gap {{ task(id: "{tid}") {{ id state pendingApproval {{ id }} }} }} }}"#);
    let poll_val = gap_ql::validate_document(valid_schema, &poll_doc, None, &Map::new()).unwrap();
    let mut approval_id = String::new();
    for _ in 0..50 {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        let t_resp = hook
            .execute_builtin(gap_transport::BuiltinExecRequest {
                request_id: "req-bug1-poll",
                principal: &delegated_req,
                snapshot: &snap,
                validated: &poll_val,
                raw_variables: &Map::new(),
                persisted_store: assembled.app_state.persisted_store.as_ref(),
                request_receipt: false,
                sync_read_receipts: true,
                deadline: (std::time::Instant::now() + std::time::Duration::from_secs(10)).into(),
                cancel: tokio_util::sync::CancellationToken::new(),
                limits: assembled.app_state.config.exec,
                approval_proofs: std::collections::BTreeMap::new(),
                idempotency_key: None,
                context_id: None,
            })
            .await
            .unwrap();
        let tv = serde_json::to_value(t_resp.data.unwrap()).unwrap();
        if tv["gap"]["task"]["state"] == "INPUT_REQUIRED" {
            approval_id = tv["gap"]["task"]["pendingApproval"]["id"]
                .as_str()
                .unwrap()
                .to_owned();
            break;
        }
    }
    assert!(!approval_id.is_empty(), "task must reach INPUT_REQUIRED");

    let dec_doc = format!(
        r#"mutation {{ gap {{ decideApproval(taskId: "{tid}", approvalId: "{approval_id}", decision: APPROVE) {{ id state }} }} }}"#
    );
    let dec_val = gap_ql::validate_document(valid_schema, &dec_doc, None, &Map::new()).unwrap();

    // Delegator `end-user-alice` cannot self-approve a task she delegated.
    let mut alice_approver = gap_core::context::Principal::new(
        "end-user-alice",
        gap_core::context::PrincipalKind::Human,
        gap_core::ids::TenantId::default_tenant(),
    );
    alice_approver.scopes.insert("tasks:decide".to_owned());
    let alice_dec = hook
        .execute_builtin(gap_transport::BuiltinExecRequest {
            request_id: "req-bug1-alice-dec",
            principal: &alice_approver,
            snapshot: &snap,
            validated: &dec_val,
            raw_variables: &Map::new(),
            persisted_store: assembled.app_state.persisted_store.as_ref(),
            request_receipt: false,
            sync_read_receipts: true,
            deadline: (std::time::Instant::now() + std::time::Duration::from_secs(10)).into(),
            cancel: tokio_util::sync::CancellationToken::new(),
            limits: assembled.app_state.config.exec,
            approval_proofs: std::collections::BTreeMap::new(),
            idempotency_key: None,
            context_id: None,
        })
        .await
        .unwrap();
    assert!(
        alice_dec
            .errors
            .iter()
            .any(|e| e.extensions.code == gap_core::error::ErrorCode::Forbidden),
        "delegator alice must not self-approve delegated task: {:?}",
        alice_dec.errors
    );

    // Approver acting on behalf of `agent-delegate` cannot self-approve either.
    let mut bob_approver = gap_core::context::Principal::new(
        "bob-agent",
        gap_core::context::PrincipalKind::Agent,
        gap_core::ids::TenantId::default_tenant(),
    );
    bob_approver.scopes.insert("tasks:decide".to_owned());
    bob_approver.delegation.push(gap_core::context::ActorRef {
        id: "agent-delegate".to_owned(),
        kind: gap_core::context::PrincipalKind::Agent,
    });
    let bob_dec = hook
        .execute_builtin(gap_transport::BuiltinExecRequest {
            request_id: "req-bug1-bob-dec",
            principal: &bob_approver,
            snapshot: &snap,
            validated: &dec_val,
            raw_variables: &Map::new(),
            persisted_store: assembled.app_state.persisted_store.as_ref(),
            request_receipt: false,
            sync_read_receipts: true,
            deadline: (std::time::Instant::now() + std::time::Duration::from_secs(10)).into(),
            cancel: tokio_util::sync::CancellationToken::new(),
            limits: assembled.app_state.config.exec,
            approval_proofs: std::collections::BTreeMap::new(),
            idempotency_key: None,
            context_id: None,
        })
        .await
        .unwrap();
    assert!(
        bob_dec
            .errors
            .iter()
            .any(|e| e.extensions.code == gap_core::error::ErrorCode::Forbidden),
        "approver delegating for requester must not self-approve: {:?}",
        bob_dec.errors
    );

    // Independent carol succeeds.
    let mut carol_approver = gap_core::context::Principal::new(
        "carol-approver",
        gap_core::context::PrincipalKind::Human,
        gap_core::ids::TenantId::default_tenant(),
    );
    carol_approver.scopes.insert("tasks:decide".to_owned());
    let carol_dec = hook
        .execute_builtin(gap_transport::BuiltinExecRequest {
            request_id: "req-bug1-carol-dec",
            principal: &carol_approver,
            snapshot: &snap,
            validated: &dec_val,
            raw_variables: &Map::new(),
            persisted_store: assembled.app_state.persisted_store.as_ref(),
            request_receipt: false,
            sync_read_receipts: true,
            deadline: (std::time::Instant::now() + std::time::Duration::from_secs(10)).into(),
            cancel: tokio_util::sync::CancellationToken::new(),
            limits: assembled.app_state.config.exec,
            approval_proofs: std::collections::BTreeMap::new(),
            idempotency_key: None,
            context_id: None,
        })
        .await
        .unwrap();
    assert!(
        carol_dec.errors.is_empty(),
        "independent approver must succeed: {:?}",
        carol_dec.errors
    );
}

// spec: SEC-012
#[tokio::test]
async fn r16_p2_bug2_delegated_approve_decide_and_direct_mutation_pii_enforced_across_delegators() {
    #[derive(Clone, Default)]
    struct PiiShopFactory;
    impl BranchFactory for PiiShopFactory {
        fn build_branch<'a>(
            &'a self,
            _server_file: &'a ServerFile,
            _branch_index: usize,
            branch: &'a BranchSpec,
            _branch_uid: BranchUid,
        ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
            let bid = branch.id.as_str().to_owned();
            Box::pin(async move {
                let sdl = r#"
type OrderWithPii {
    id: ID!
    sku: String!
    secretSsn: String @pii(kind: "SSN")
}
type Query {
    orders: [OrderWithPii!]!
}
type Mutation {
    createOrder(sku: String!): OrderWithPii! @sideEffect(level: REVERSIBLE) @compensate(with: "cancelOrder")
    cancelOrder(id: ID!): OrderWithPii!
}
"#;
                let mk_op = |name: &str, kind: OpKind, comp: &str| OperationDescriptor {
                    name: name.to_owned(),
                    kind: kind as i32,
                    description: format!("op {name}"),
                    side_effect_hint: if kind == OpKind::Mutation && comp.is_empty() {
                        SideEffectHint::SeNone as i32
                    } else if kind == OpKind::Mutation {
                        SideEffectHint::SeReversible as i32
                    } else {
                        SideEffectHint::SeNone as i32
                    },
                    compensation_operation: comp.to_owned(),
                    idempotent_hint: kind == OpKind::Query || comp.is_empty(),
                    supports_dry_run: true,
                    cost_weight: 1,
                    ..OperationDescriptor::default()
                };
                let desc = ConnectorDescription {
                    connector_id: bid.clone(),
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
                        default_timeout_ms: 10_000,
                        max_response_bytes: 1_048_576,
                    }),
                    schema_sdl: sdl.to_owned(),
                    operations: vec![
                        mk_op("orders", OpKind::Query, ""),
                        mk_op("createOrder", OpKind::Mutation, "cancelOrder"),
                        mk_op("cancelOrder", OpKind::Mutation, ""),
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
                    .on_query(|_qreq, _| {
                        let row =
                            json!({ "id": "ord-1", "sku": "sku-1", "secretSsn": "123-45-6789" });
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
                    .on_mutate(|mreq, _| {
                        let sku = mreq
                            .arguments
                            .as_ref()
                            .and_then(|s| s.fields.get("sku"))
                            .and_then(|v| match &v.kind {
                                Some(prost_types::value::Kind::StringValue(s)) => Some(s.clone()),
                                _ => None,
                            })
                            .unwrap_or_else(|| "sku".to_owned());
                        let res = json!({
                            "id": format!("mut-{sku}"),
                            "sku": sku,
                            "secretSsn": "123-45-6789"
                        });
                        Ok(MutateResponse {
                            outcome: MutationOutcome::OutcomeApplied as i32,
                            was_replayed: false,
                            result: Some(json_map_to_prost_struct(res.as_object().unwrap())),
                            dry_run_report: None,
                            compensation_token: "tok-pii".to_owned(),
                            error: None,
                        })
                    });
                wrap_connector(&branch.id, conn).await
            })
        }
    }

    let dir = TempDir::new().unwrap();
    let policies = dir.path().join("policies");
    fs::create_dir_all(&policies).unwrap();
    let src = repo_root().join("policies");
    fs::copy(
        src.join("schema.cedarschema"),
        policies.join("schema.cedarschema"),
    )
    .unwrap();
    fs::copy(src.join("default.cedar"), policies.join("01_default.cedar")).unwrap();
    // Grant end-user-alice Execute/Mutate/SubmitTask/Discover and ReadPii, intentionally omitting DecideApproval.
    // Grant operator-agent full actions including DecideApproval and ReadPii.
    fs::write(
        policies.join("02_deleg_bug2.cedar"),
        r#"
@id("permit-alice-no-decide")
permit (
    principal == Principal::"end-user-alice",
    action in [Action::"Discover", Action::"Execute", Action::"Mutate", Action::"SubmitTask"],
    resource
) when {
    principal.tenant == resource.tenant
};
@id("permit-agent-full")
permit (
    principal == Principal::"operator-agent",
    action in [Action::"Discover", Action::"Execute", Action::"Mutate", Action::"SubmitTask", Action::"DecideApproval"],
    resource
) when {
    principal.tenant == resource.tenant
};
"#,
    )
    .unwrap();
    let toml_str = build_server_toml(dir.path(), Some(&policies), true, false, false, "T0", false);
    let sf = load_server_file(dir.path(), &toml_str);
    let assembled = assemble(&sf, &PiiShopFactory).await.unwrap();
    let state = Arc::clone(&assembled.app_state);
    let snap = state.snapshot.pin().clone();
    let valid_schema = gap_ql::Valid::assume_valid_ref(snap.schema.as_ref());

    let mk_authz_req = |principal: gap_core::context::Principal, doc: &str, is_pipeline: bool| {
        let validated = gap_ql::validate_document(valid_schema, doc, None, &Map::new()).unwrap();
        gap_transport::pipeline::AuthzRequest {
            request_id: "req-bug2".to_owned(),
            trace: gap_core::context::TraceCtx {
                trace_id: [1; 16],
                span_id: [1; 8],
                trace_flags: 1,
                tracestate: None,
                path: Vec::new(),
            },
            media: gap_transport::operation::NegotiatedMedia::GraphqlResponseJson,
            request_span: tracing::Span::none(),
            principal,
            snapshot: Arc::clone(&snap),
            http_req: gap_transport::operation::ParsedHttpGraphqlRequest {
                query: Some(doc.to_owned()),
                operation_name: None,
                variables: None,
                extensions: None,
                raw_bytes: doc.len(),
                is_get: false,
            },
            operation_id: gap_ql::PersistedOperationId::from_document(doc),
            is_registered: false,
            validated,
            directives: gap_ql::ExecutableDirectives::default(),
            client_cost_budget: None,
            include_tokens_estimate: false,
            deadline: (std::time::Instant::now() + std::time::Duration::from_secs(10)).into(),
            cancel: tokio_util::sync::CancellationToken::new(),
            is_pipeline,
            request_receipt: false,
            requires_receipt: false,
            dry_run: None,
            approval: None,
            context_id: Some("ctx-bug2".to_owned()),
            idempotency_key: Some("idem-bug2".to_owned()),
            auth_session_id: "sess-bug2".to_owned(),
            pre_parse_fast_path_key: None,
            skip_wire_serialization: false,
        }
    };

    // Probe 5: Agent holds `approve:decide` + Cedar `DecideApproval`, delegator `end-user-alice` lacks both.
    let mut agent_with_alice = gap_core::context::Principal::new(
        "operator-agent",
        gap_core::context::PrincipalKind::Agent,
        gap_core::ids::TenantId::default_tenant(),
    );
    agent_with_alice.scopes.insert("read:all".to_owned());
    agent_with_alice.scopes.insert("mutate:run".to_owned());
    agent_with_alice.scopes.insert("tasks:write".to_owned());
    agent_with_alice.scopes.insert("approve:decide".to_owned());
    agent_with_alice.scopes.insert("pii:read".to_owned());
    agent_with_alice
        .delegation
        .push(gap_core::context::ActorRef {
            id: "end-user-alice".to_owned(),
            kind: gap_core::context::PrincipalKind::Human,
        });

    // Check 1: delegator inherits scopes but lacks Cedar `DecideApproval` permit -> denied.
    let decide_doc = r#"mutation { gap { decideApproval(taskId: "t-1", approvalId: "a-1", decision: APPROVE) { id state } } }"#;
    let err_cedar = gap_transport::m8_runtime::evaluate_authz(
        &state,
        &mk_authz_req(agent_with_alice.clone(), decide_doc, false),
        gap_transport::m8_runtime::OperationDispatchKind::Builtin,
    )
    .expect_err("Probe 5: delegator without DecideApproval Cedar permit must be denied");
    assert!(matches!(
        err_cedar,
        gap_transport::pipeline::PipelineError::Transport {
            status: StatusCode::FORBIDDEN,
            ..
        }
    ));

    // Check 2: delegator scoped down via `delegator:end-user-alice:scopes` without `approve:decide` -> fallback also denies.
    let mut agent_scoped_alice = agent_with_alice.clone();
    agent_scoped_alice.attrs.insert(
        "delegator:end-user-alice:scopes".to_owned(),
        gap_core::context::AttrValue::List(vec!["read:all".to_owned(), "mutate:run".to_owned()]),
    );
    let err_scope = gap_transport::m8_runtime::evaluate_authz(
        &state,
        &mk_authz_req(agent_scoped_alice.clone(), decide_doc, false),
        gap_transport::m8_runtime::OperationDispatchKind::Builtin,
    )
    .expect_err("Probe 5: delegator without approve:decide scope must be denied");
    assert!(matches!(
        err_scope,
        gap_transport::pipeline::PipelineError::Transport {
            status: StatusCode::FORBIDDEN,
            ..
        }
    ));

    // Probe 5B & 10: `delegation_principals` preserves `scopes`/`groups` matching `synthesize_delegator_principal`,
    // allowing legitimate delegated `StandardQuery` (`orders`) and `submitTask`.
    let synth = gap_transport::m8_runtime::delegation_principals(&agent_with_alice);
    assert_eq!(synth.len(), 1);
    assert!(synth[0].scopes.contains("read:all"));
    assert!(synth[0].scopes.contains("mutate:run"));

    let query_doc = "{ orders { id sku } }";
    let q_authz = gap_transport::m8_runtime::evaluate_authz(
        &state,
        &mk_authz_req(agent_with_alice.clone(), query_doc, false),
        gap_transport::m8_runtime::OperationDispatchKind::StandardQuery,
    )
    .expect("Probe 5B: delegated StandardQuery must succeed");
    assert_eq!(
        q_authz.dispatch_kind,
        gap_transport::m8_runtime::OperationDispatchKind::StandardQuery
    );

    let submit_doc = r#"mutation { gap { submitTask(input: { strategy: SINGLE, steps: [{ id: "s0", gapql: "{ orders { id } }" }] }) { id state } } }"#;
    let sub_authz = gap_transport::m8_runtime::evaluate_authz(
        &state,
        &mk_authz_req(agent_with_alice.clone(), submit_doc, false),
        gap_transport::m8_runtime::OperationDispatchKind::Builtin,
    )
    .expect("Probe 10: delegated submitTask must succeed");
    assert_eq!(
        sub_authz.dispatch_kind,
        gap_transport::m8_runtime::OperationDispatchKind::Builtin
    );

    // Caveat: `execute_direct_mutation` `principal_has_pii_read` enforces PII read across BOTH caller and delegators.
    use tower::Layer as _;
    let exec_stack = gap_transport::pipeline::PlanLayer {
        state: Arc::clone(&state),
    }
    .layer(gap_transport::pipeline::TransportExecService {
        state: Arc::clone(&state),
    });

    let mut mut_no_pii_doc = r#"mutation { createOrder(sku: "no-pii") { id secretSsn } }"#;
    let mut_req_no_pii = mk_authz_req(agent_scoped_alice, mut_no_pii_doc, false);
    let out_no_pii = gap_transport::m8_runtime::evaluate_authz(
        &state,
        &mut_req_no_pii,
        gap_transport::m8_runtime::OperationDispatchKind::DirectMutation,
    )
    .expect("authz direct mutation without delegator pii:read");
    let resp_no_pii = exec_stack
        .clone()
        .oneshot(gap_transport::pipeline::PlanStageRequest {
            inner: mut_req_no_pii,
            authz_outcome: out_no_pii,
        })
        .await
        .expect("exec direct mutation no pii");
    let gap_transport::pipeline::PipelineOutput::Assembled(payload_no_pii) = resp_no_pii else {
        panic!("expected Assembled payload");
    };
    let json_no_pii: Value = serde_json::from_slice(&payload_no_pii.body_bytes).unwrap();
    assert_eq!(
        json_no_pii["data"]["createOrder"]["id"], "mut-no-pii",
        "createOrder must succeed: {json_no_pii}"
    );
    assert_eq!(
        json_no_pii["data"]["createOrder"]["secretSsn"], "***",
        "delegator lacking pii:read must trigger @pii redaction in execute_direct_mutation: {json_no_pii}"
    );
    let raw_no_pii = String::from_utf8_lossy(&payload_no_pii.body_bytes);
    assert!(
        !raw_no_pii.contains("123-45-6789"),
        "PII leaked: {raw_no_pii}"
    );

    mut_no_pii_doc = r#"mutation { createOrder(sku: "with-pii") { id secretSsn } }"#;
    let mut mut_req_with_pii = mk_authz_req(agent_with_alice, mut_no_pii_doc, false);
    mut_req_with_pii.idempotency_key = Some("idem-bug2-with-pii".to_owned());
    let out_with_pii = gap_transport::m8_runtime::evaluate_authz(
        &state,
        &mut_req_with_pii,
        gap_transport::m8_runtime::OperationDispatchKind::DirectMutation,
    )
    .expect("authz direct mutation with delegator pii:read");
    let resp_with_pii = exec_stack
        .oneshot(gap_transport::pipeline::PlanStageRequest {
            inner: mut_req_with_pii,
            authz_outcome: out_with_pii,
        })
        .await
        .expect("exec direct mutation with pii");
    let gap_transport::pipeline::PipelineOutput::Assembled(payload_with_pii) = resp_with_pii else {
        panic!("expected Assembled payload");
    };
    let json_with_pii: Value = serde_json::from_slice(&payload_with_pii.body_bytes).unwrap();
    assert_eq!(
        json_with_pii["data"]["createOrder"]["secretSsn"], "123-45-6789",
        "delegator holding pii:read + Cedar ReadPii must preserve @pii field: {json_with_pii}"
    );
}

// spec: FLOW-006, FED-011, GQL-041
#[tokio::test]
async fn limits_allow_per_key_fallback_true_in_gap_toml_executes_unbatchable_crm_foreach_fallback()
{
    #[derive(Clone)]
    struct FallbackFactory {
        crm_calls: Arc<Mutex<Vec<String>>>,
    }
    impl BranchFactory for FallbackFactory {
        fn build_branch<'a>(
            &'a self,
            _server_file: &'a ServerFile,
            _branch_index: usize,
            branch: &'a BranchSpec,
            _branch_uid: BranchUid,
        ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
            let crm_calls = Arc::clone(&self.crm_calls);
            Box::pin(async move {
                let id = branch.id.as_str().to_owned();
                if id == "shop" {
                    let sdl = r#"
type Doc { id: ID! ids: [ID!]! }
type Query { getDoc: Doc! @cost(weight: 1) }
"#;
                    let desc = ConnectorDescription {
                        connector_id: "shop".to_owned(),
                        connector_version: "1.0.0".to_owned(),
                        ngc_version: "gap/0.1".to_owned(),
                        protocol: ProtoProtocol::Grpc as i32,
                        spec_hash: "11".repeat(32),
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
                        operations: vec![OperationDescriptor {
                            name: "getDoc".to_owned(),
                            kind: OpKind::Query as i32,
                            description: "getDoc".to_owned(),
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
                            let mut m = Map::new();
                            m.insert("id".to_owned(), json!("d1"));
                            m.insert("ids".to_owned(), json!(["lead-1", "lead-2", "lead-3"]));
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
                    let sdl = r#"
type Lead { id: ID! email: String! }
type Query { crmLead(id: ID!): Lead! @cost(weight: 1) }
"#;
                    let desc = ConnectorDescription {
                        connector_id: "crm".to_owned(),
                        connector_version: "1.0.0".to_owned(),
                        ngc_version: "gap/0.1".to_owned(),
                        protocol: ProtoProtocol::Grpc as i32,
                        spec_hash: "22".repeat(32),
                        capabilities: Some(Capabilities {
                            foreach_batch: false,
                            ..Capabilities::default()
                        }),
                        limits: Some(Limits {
                            max_batch_size: 0,
                            max_in_flight: 16,
                            max_page_size: 100,
                            default_timeout_ms: 10_000,
                            max_response_bytes: 1_048_576,
                        }),
                        schema_sdl: sdl.to_owned(),
                        operations: vec![OperationDescriptor {
                            name: "crmLead".to_owned(),
                            kind: OpKind::Query as i32,
                            description: "crmLead".to_owned(),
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
                        .on_query(move |req, _| {
                            let id_val = req
                                .foreach
                                .first()
                                .and_then(|vs| vs.values.as_ref())
                                .or(req.arguments.as_ref())
                                .and_then(|s| s.fields.get("id"))
                                .and_then(|v| match &v.kind {
                                    Some(prost_types::value::Kind::StringValue(s)) => {
                                        Some(s.clone())
                                    }
                                    _ => None,
                                })
                                .unwrap_or_default();
                            crm_calls.lock().unwrap().push(id_val.clone());
                            let mut m = Map::new();
                            m.insert("id".to_owned(), Value::String(id_val.clone()));
                            m.insert(
                                "email".to_owned(),
                                Value::String(format!("{id_val}@crm.local")),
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
                }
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

[limits]
allow_per_key_fallback = true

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
id = "crm"
protocol = "openapi"
trust = "T0"

[branches.openapi]
spec = "shop.openapi.json"
base_url = "https://crm.mock.local"
"#,
        sqlite_path.display(),
        policies_dir.display(),
    );
    let sf = load_server_file(dir.path(), &toml_text);
    let crm_calls = Arc::new(Mutex::new(Vec::new()));
    let assembled = assemble(
        &sf,
        &FallbackFactory {
            crm_calls: Arc::clone(&crm_calls),
        },
    )
    .await
    .unwrap();

    assert!(
        assembled.app_state.config.limits.allow_per_key_fallback,
        "LimitsConfig.allow_per_key_fallback must be true from gap.toml"
    );
    assert!(
        assembled.app_state.receipt_config.allow_per_key_fallback,
        "receipt_config.allow_per_key_fallback must propagate from cfg.limits.allow_per_key_fallback"
    );

    let app = router(Arc::clone(&assembled.app_state));
    let (st, body) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({
            "query": r#"
                query {
                  gap {
                    pipeline(input: {
                      steps: [
                        { id: "s1", gapql: "{ getDoc { id ids } }" },
                        {
                          id: "s2", dependsOn: ["s1"],
                          gapql: "query ($lid: ID!) { crmLead(id: $lid) { id email } }",
                          bindings: [{ fromStep: "s1", path: "/getDoc/ids", toVar: "lid", mode: FOREACH_ITEM }]
                        }
                      ]
                    }) { state steps { id status data } }
                  }
                }
            "#
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "unexpected status {st}: {body}");
    assert!(
        body["errors"].is_null() || body["errors"].as_array().is_some_and(Vec::is_empty),
        "expected zero errors when allow_per_key_fallback=true, got: {body}"
    );
    assert_eq!(
        body["data"]["gap"]["pipeline"]["state"], "COMPLETED",
        "expected COMPLETED pipeline: {body}"
    );
    let mut recorded = crm_calls.lock().unwrap().clone();
    recorded.sort();
    assert_eq!(recorded, vec!["lead-1", "lead-2", "lead-3"]);

    // Also verify `submitTask` FOREACH_ITEM path in `GatewayGapqlStepRunner` honors `allow_per_key_fallback = true`.
    crm_calls.lock().unwrap().clear();
    let (st_task, body_task) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({
            "query": r#"
                mutation {
                  gap {
                    submitTask(input: {
                      strategy: DAG
                      steps: [
                        { id: "s1", gapql: "{ getDoc { id ids } }" },
                        {
                          id: "s2", dependsOn: ["s1"],
                          gapql: "query ($lid: ID!) { crmLead(id: $lid) { id email } }",
                          bindings: [{ fromStep: "s1", path: "/getDoc/ids", toVar: "lid", mode: FOREACH_ITEM }]
                        }
                      ]
                    }) { id state }
                  }
                }
            "#
        }),
    )
    .await;
    assert_eq!(
        st_task,
        StatusCode::OK,
        "submitTask status {st_task}: {body_task}"
    );
    let tid = body_task["data"]["gap"]["submitTask"]["id"]
        .as_str()
        .expect("task id")
        .to_owned();
    let mut settled = Value::Null;
    for _ in 0..40 {
        let (st_t, b_t) = post_json(
            &app,
            "/graphql",
            "key-operator",
            json!({
                "query": format!(r#"query {{ gap {{ task(id: "{tid}") {{ id state steps {{ id state }} }} }} }}"#)
            }),
        )
        .await;
        assert_eq!(st_t, StatusCode::OK, "poll task failed: {b_t}");
        let state_str = b_t["data"]["gap"]["task"]["state"].as_str().unwrap_or("");
        if state_str == "COMPLETED" || state_str == "FAILED" {
            settled = b_t;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    assert_eq!(
        settled["data"]["gap"]["task"]["state"], "COMPLETED",
        "submitTask FOREACH_ITEM with allow_per_key_fallback=true must complete: {settled}"
    );
    let mut recorded_task = crm_calls.lock().unwrap().clone();
    recorded_task.sort();
    assert_eq!(recorded_task, vec!["lead-1", "lead-2", "lead-3"]);
}

// spec: FLOW-003, FLOW-004, FLOW-006, GQL-002
#[tokio::test]
async fn r31_p2_operation_bindings_variables_submit_task_and_fallback_audit_http() {
    #[derive(Clone)]
    struct R31Factory {
        crm_calls: Arc<Mutex<Vec<(String, String)>>>,
        shop_calls: Arc<Mutex<Vec<String>>>,
    }
    impl BranchFactory for R31Factory {
        fn build_branch<'a>(
            &'a self,
            _server_file: &'a ServerFile,
            _branch_index: usize,
            branch: &'a BranchSpec,
            _branch_uid: BranchUid,
        ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
            let crm_calls = Arc::clone(&self.crm_calls);
            let shop_calls = Arc::clone(&self.shop_calls);
            Box::pin(async move {
                let id = branch.id.as_str().to_owned();
                if id == "shop" {
                    let sdl = r#"
type Doc { id: ID! ids: [ID!]! }
type Customer { id: Int! name: String! }
type Query {
    getDoc: Doc! @cost(weight: 1)
    customer(id: Int!): Customer @cost(weight: 1)
}
"#;
                    let desc = ConnectorDescription {
                        connector_id: "shop".to_owned(),
                        connector_version: "1.0.0".to_owned(),
                        ngc_version: "gap/0.1".to_owned(),
                        protocol: ProtoProtocol::Grpc as i32,
                        spec_hash: "11".repeat(32),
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
                                name: "getDoc".to_owned(),
                                kind: OpKind::Query as i32,
                                description: "getDoc".to_owned(),
                                side_effect_hint: SideEffectHint::SeNone as i32,
                                idempotent_hint: true,
                                cost_weight: 1,
                                ..OperationDescriptor::default()
                            },
                            OperationDescriptor {
                                name: "customer".to_owned(),
                                kind: OpKind::Query as i32,
                                description: "customer".to_owned(),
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
                            shop_calls.lock().unwrap().push(req.operation.clone());
                            let mut m = Map::new();
                            if req.operation == "getDoc" {
                                m.insert("id".to_owned(), json!("d1"));
                                m.insert("ids".to_owned(), json!(["lead-1", "lead-2"]));
                            } else {
                                m.insert("id".to_owned(), json!(1));
                                m.insert("name".to_owned(), json!("Alice"));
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
                } else {
                    let sdl = r#"
type Lead { id: ID! email: String! }
type Query {
    ping: String! @cost(weight: 1)
    echo(msg: String!): String! @cost(weight: 1)
    crmLead(id: ID!): Lead! @cost(weight: 1)
}
"#;
                    let desc = ConnectorDescription {
                        connector_id: "crm".to_owned(),
                        connector_version: "1.0.0".to_owned(),
                        ngc_version: "gap/0.1".to_owned(),
                        protocol: ProtoProtocol::Grpc as i32,
                        spec_hash: "22".repeat(32),
                        capabilities: Some(Capabilities {
                            foreach_batch: false,
                            ..Capabilities::default()
                        }),
                        limits: Some(Limits {
                            max_batch_size: 0,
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
                                name: "crmLead".to_owned(),
                                kind: OpKind::Query as i32,
                                description: "crmLead".to_owned(),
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
                            crm_calls
                                .lock()
                                .unwrap()
                                .push((req.operation.clone(), format!("{:?}", req.arguments)));
                            let mut m = Map::new();
                            if req.operation == "ping" {
                                m.insert(
                                    "value".to_owned(),
                                    Value::String("hello_from_crm".to_owned()),
                                );
                            } else if req.operation == "echo" {
                                m.insert("value".to_owned(), Value::String("echoed_ok".to_owned()));
                            } else {
                                let id_val = req
                                    .foreach
                                    .first()
                                    .and_then(|vs| vs.values.as_ref())
                                    .or(req.arguments.as_ref())
                                    .and_then(|s| s.fields.get("id"))
                                    .and_then(|v| match &v.kind {
                                        Some(prost_types::value::Kind::StringValue(s)) => {
                                            Some(s.clone())
                                        }
                                        _ => None,
                                    })
                                    .unwrap_or_default();
                                m.insert("id".to_owned(), Value::String(id_val.clone()));
                                m.insert(
                                    "email".to_owned(),
                                    Value::String(format!("{id_val}@crm.local")),
                                );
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
                }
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

[limits]
allow_per_key_fallback = true

[audit]
receipts_enabled = true
sync_read_receipts = true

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
id = "crm"
protocol = "openapi"
trust = "T0"

[branches.openapi]
spec = "shop.openapi.json"
base_url = "https://crm.mock.local"
"#,
        sqlite_path.display(),
        policies_dir.display(),
    );
    let sf = load_server_file(dir.path(), &toml_text);
    let crm_calls = Arc::new(Mutex::new(Vec::new()));
    let shop_calls = Arc::new(Mutex::new(Vec::new()));
    let mut store = gap_ql::InMemoryPersistedStore::new();
    let reg_doc = r#"query ($cid: Int!) { customer(id: $cid) { id } }"#;
    let reg_pid = store.register(reg_doc);
    let assembled = assemble_with_persisted_store(
        &sf,
        &R31Factory {
            crm_calls: Arc::clone(&crm_calls),
            shop_calls: Arc::clone(&shop_calls),
        },
        Arc::new(store),
    )
    .await
    .unwrap();
    let app = router(Arc::clone(&assembled.app_state));

    // Bug 1 HTTP: `operation` undeclared `toVar` + wrong-type/undeclared `variables` -> 422, 0 calls.
    let (st_1a, b_1a) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({
            "query": r#"query { gap { pipeline(input: { steps: [{ id: "s1", operation: "crm.ping" }, { id: "s2", dependsOn: ["s1"], operation: "crm.echo", variables: { msg: "hi" }, bindings: [{ fromStep: "s1", path: "/ping", toVar: "undeclaredEvilArg", mode: VALUE }] }] }) { state } } }"#
        }),
    )
    .await;
    assert_eq!(st_1a, StatusCode::UNPROCESSABLE_ENTITY, "body={b_1a}");
    assert_eq!(
        b_1a["errors"][0]["extensions"]["code"],
        "GAP_VALIDATION_ERROR"
    );
    assert!(crm_calls.lock().unwrap().is_empty());

    let (st_1c, b_1c) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({
            "query": r#"query { gap { pipeline(input: { steps: [{ id: "s1", operation: "crm.echo", variables: { msg: 12345, bogusArg: "evil" } }] }) { state } } }"#
        }),
    )
    .await;
    assert_eq!(st_1c, StatusCode::UNPROCESSABLE_ENTITY, "body={b_1c}");
    assert!(crm_calls.lock().unwrap().is_empty());

    // Bug 2 HTTP: `crm.ping` (String!) -> `$cid: Int!` and `FOREACH_ITEM` -> 422 GAP_TYPE_MISMATCH, 0 calls.
    let (st_2a, b_2a) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({
            "query": r#"query { gap { pipeline(input: { steps: [{ id: "s1", operation: "crm.ping" }, { id: "s2", dependsOn: ["s1"], gapql: "query ($cid: Int!) { customer(id: $cid) { id } }", bindings: [{ fromStep: "s1", path: "/ping", toVar: "cid", mode: VALUE }] }] }) { state } } }"#
        }),
    )
    .await;
    assert_eq!(st_2a, StatusCode::UNPROCESSABLE_ENTITY, "body={b_2a}");
    assert_eq!(b_2a["errors"][0]["extensions"]["code"], "GAP_TYPE_MISMATCH");
    assert!(
        crm_calls.lock().unwrap().is_empty(),
        "wave 0 s1 must not run"
    );

    let (st_2b, b_2b) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({
            "query": r#"query { gap { pipeline(input: { steps: [{ id: "s1", operation: "crm.ping" }, { id: "s2", dependsOn: ["s1"], operation: "crm.echo", bindings: [{ fromStep: "s1", path: "/ping", toVar: "msg", mode: FOREACH_ITEM }] }] }) { state } } }"#
        }),
    )
    .await;
    assert_eq!(st_2b, StatusCode::UNPROCESSABLE_ENTITY, "body={b_2b}");
    assert_eq!(b_2b["errors"][0]["extensions"]["code"], "GAP_TYPE_MISMATCH");
    assert!(crm_calls.lock().unwrap().is_empty());

    // Bug 3 HTTP: `submitTask` undeclared `toVar` on `gapql`, `persistedOperationId`, and `operation` -> 422 GAP_VALIDATION_ERROR.
    for (label, target_field) in [
        (
            "gapql",
            r#"gapql: "query { echo(msg: \"ok\") }""#.to_owned(),
        ),
        (
            "persistedOperationId",
            format!(r#"persistedOperationId: "{reg_pid}""#),
        ),
        (
            "operation",
            r#"operation: "crm.echo", variables: { msg: "ok" }"#.to_owned(),
        ),
    ] {
        let (st_3, b_3) = post_json(
            &app,
            "/graphql",
            "key-operator",
            json!({
                "query": format!(
                    r#"mutation {{ gap {{ submitTask(input: {{ strategy: DAG, steps: [{{ id: "t1", operation: "crm.ping" }}, {{ id: "t2", dependsOn: ["t1"], {target_field}, bindings: [{{ fromStep: "t1", path: "/ping", toVar: "undeclaredVar" }}] }}] }}) {{ id state }} }} }}"#
                )
            }),
        )
        .await;
        assert_eq!(
            st_3,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{label} submitTask body={b_3}"
        );
        assert_eq!(
            b_3["errors"][0]["extensions"]["code"], "GAP_VALIDATION_ERROR",
            "{label} body={b_3}"
        );
    }

    // Bug 4 HTTP: `allow_per_key_fallback = true` records `"per_key_fallback_used": true` in `audit.db`
    // both WITH and WITHOUT `executionReceipt`.
    let fallback_query = r#"
        query {
          gap {
            pipeline(input: {
              steps: [
                { id: "s1", gapql: "{ getDoc { id ids } }" },
                {
                  id: "s2", dependsOn: ["s1"],
                  gapql: "query ($lid: ID!) { crmLead(id: $lid) { id email } }",
                  bindings: [{ fromStep: "s1", path: "/getDoc/ids", toVar: "lid", mode: FOREACH_ITEM }]
                }
              ]
            }) { state steps { id status data } }
          }
        }
    "#;
    let (st_4a, b_4a) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({
            "query": fallback_query,
            "extensions": { "gap": { "features": ["executionReceipt"] } }
        }),
    )
    .await;
    assert_eq!(st_4a, StatusCode::OK, "body={b_4a}");
    assert_eq!(b_4a["data"]["gap"]["pipeline"]["state"], "COMPLETED");

    let (st_4b, b_4b) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({
            "query": fallback_query
        }),
    )
    .await;
    assert_eq!(st_4b, StatusCode::OK, "body={b_4b}");
    assert_eq!(b_4b["data"]["gap"]["pipeline"]["state"], "COMPLETED");

    let audit_log = gap_store::audit::SqliteAuditLog::open(
        gap_store::audit::SqliteAuditConfig::file(dir.path().join("state/audit.db")),
    )
    .unwrap();
    let recs = audit_log
        .list_records(
            &gap_store::audit::AuditChain::Tenant(
                gap_core::ids::TenantId::default_tenant().scope(),
            ),
            1,
            100,
        )
        .unwrap();
    let pipe_recs: Vec<_> = recs
        .iter()
        .filter(|r| r.entry.action == "gap.pipeline")
        .collect();
    assert_eq!(
        pipe_recs.len(),
        2,
        "expected 2 gap.pipeline audit records (with & without executionReceipt): {pipe_recs:?}"
    );
    for rec in pipe_recs {
        let det: Value = serde_json::from_str(&rec.entry.details_json).unwrap();
        assert_eq!(
            det["per_key_fallback_used"],
            json!(true),
            "audit record missing per_key_fallback_used=true: {det}"
        );
    }
}
