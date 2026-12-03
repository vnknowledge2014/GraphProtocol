//! Integration tests for `m8_runtime` (`r7_and_peer_headers`).

use crate::helpers::*;

// spec: REC-009, FLOW-008, FLOW-012
#[tokio::test]
async fn r7_p2_submit_task_transitive_dag_t1_t0_mutate_receipt_marks_untrusted_input() {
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

[audit]
sync_read_receipts = true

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
scopes = ["read:all", "mutate:run", "admin:approval", "tasks:decide"]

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
                        capabilities: Some(Capabilities::default()),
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
                            m.insert("text".to_owned(), Value::String("ord-101".to_owned()));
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
                    wrap_connector(&branch.id, mock_shop_connector(&id, mutated)).await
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

    // Transitive DAG: s0 (T1 kbDocs) -> s1 (T0 order) -> s2 (T0 createOrder)
    let (st, sub) = post_json(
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
                                gapql: "query ($id: ID!) { order(id: $id) { id sku } }",
                                bindings: [{ fromStep: "s0", path: "/kbDocs/0/text", toVar: "id", mode: VALUE }]
                            },
                            {
                                id: "s2",
                                dependsOn: ["s1"],
                                gapql: "mutation ($sku: String!) { createOrder(sku: $sku) { id sku } }",
                                bindings: [{ fromStep: "s1", path: "/order/sku", toVar: "sku", mode: VALUE }]
                            }
                        ]
                    }) { id state }
                }
            }"#
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "submitTask: {sub}");
    let tid = sub["data"]["gap"]["submitTask"]["id"]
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
            json!({ "query": format!(r#"{{ gap {{ task(id: "{tid}") {{ state pendingApproval {{ id }} }} }} }}"#) }),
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
    assert!(
        !approval_id.is_empty(),
        "transitive T1->T0->Mutate must pause"
    );

    let (_, dec) = post_json(
        &app,
        "/graphql",
        "key-admin",
        json!({
            "query": format!(r#"mutation {{ gap {{ decideApproval(taskId: "{tid}", approvalId: "{approval_id}", decision: APPROVE) {{ id state }} }} }}"#),
            "extensions": { "gap": { "features": ["executionReceipt"] } }
        }),
    )
    .await;
    assert_eq!(
        dec["data"]["gap"]["decideApproval"]["state"], "COMPLETED",
        "{dec}"
    );
    let dec_rcp = &dec["extensions"]["gap"]["receipt"];
    assert_eq!(
        dec_rcp["credentialSubject"]["taintSummary"]["untrustedInput"], true,
        "decideApproval receipt must mark untrustedInput=true for transitive T1->T0->Mutate: {dec_rcp}"
    );
    assert_eq!(
        dec_rcp["credentialSubject"]["taintSummary"]["sideEffect"],
        true
    );

    let (_, task_q) = post_json(
        &app,
        "/graphql",
        "key-readonly",
        json!({
            "query": format!(r#"{{ gap {{ task(id: "{tid}") {{ id state }} }} }}"#),
            "extensions": { "gap": { "features": ["executionReceipt"] } }
        }),
    )
    .await;
    let task_rcp = &task_q["extensions"]["gap"]["receipt"];
    assert_eq!(
        task_rcp["credentialSubject"]["taintSummary"]["untrustedInput"], true,
        "task(id) receipt must mark untrustedInput=true for transitive T1->T0->Mutate: {task_rcp}"
    );
    assert_eq!(
        task_rcp["credentialSubject"]["taintSummary"]["sideEffect"],
        true
    );
}

// spec: REC-003, REC-005, REC-006, SEC-012
#[tokio::test]
async fn r7_p2_delegated_submit_task_and_decide_approval_emit_actor_chain_and_approval_proof_ref() {
    let dir = TempDir::new().unwrap();
    let policies = setup_policies_dir(dir.path());
    fs::write(
        policies.join("03_delegator.cedar"),
        r#"
@id("permit-test-delegator-alice")
permit (
    principal == Principal::"end-user-alice",
    action in [Action::"Discover", Action::"Execute", Action::"Mutate", Action::"SubmitTask"],
    resource
) when {
    principal.tenant == resource.tenant
};
"#,
    )
    .unwrap();
    let toml_str = build_server_toml(dir.path(), Some(&policies), true, true, false, "T0", true);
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
    let state_dir = resolve_state_dir(&sf);
    let (signing_key, _) = load_or_create_signing_key(&sf, &state_dir).unwrap();
    let verifying_key = signing_key.verifying_key().unwrap();

    let hook = assembled
        .app_state
        .builtin_dispatcher
        .clone()
        .expect("builtin_dispatcher");
    let snap = assembled.app_state.snapshot.pin();
    let valid_schema = gap_ql::Valid::assume_valid_ref(snap.schema.as_ref());

    let mut delegated_principal = gap_core::context::Principal::new(
        "agent-delegate",
        gap_core::context::PrincipalKind::Agent,
        gap_core::ids::TenantId::default_tenant(),
    );
    delegated_principal.scopes.insert("read:all".to_owned());
    delegated_principal.scopes.insert("mutate:run".to_owned());
    delegated_principal
        .delegation
        .push(gap_core::context::ActorRef {
            id: "end-user-alice".to_owned(),
            kind: gap_core::context::PrincipalKind::Human,
        });

    let mut approver_principal = gap_core::context::Principal::new(
        "admin-approver",
        gap_core::context::PrincipalKind::Human,
        gap_core::ids::TenantId::default_tenant(),
    );
    approver_principal.scopes.insert("read:all".to_owned());
    approver_principal.scopes.insert("mutate:run".to_owned());
    approver_principal
        .scopes
        .insert("admin:approval".to_owned());
    approver_principal.scopes.insert("tasks:decide".to_owned());

    let submit_doc = r#"mutation { gap { submitTask(input: { strategy: DAG, steps: [{ id: "s0", gapql: "mutation { deleteOrder(id: \"ord-1\") { id ok } }" }] }) { id state pendingApproval { id } } } }"#;
    let submit_val =
        gap_ql::validate_document(valid_schema, submit_doc, None, &Map::new()).unwrap();
    let sub_resp = hook
        .execute_builtin(gap_transport::BuiltinExecRequest {
            request_id: "req-del-sub",
            principal: &delegated_principal,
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
        .expect("submitTask response");
    let sub_json = serde_json::to_value(sub_resp.data.expect("submit data")).unwrap();
    let tid = sub_json["gap"]["submitTask"]["id"]
        .as_str()
        .expect("tid")
        .to_owned();

    let task_q_doc =
        format!(r#"{{ gap {{ task(id: "{tid}") {{ id state pendingApproval {{ id }} }} }} }}"#);
    let task_q_val =
        gap_ql::validate_document(valid_schema, &task_q_doc, None, &Map::new()).unwrap();
    let mut approval_id = String::new();
    for _ in 0..50 {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        let t_resp = hook
            .execute_builtin(gap_transport::BuiltinExecRequest {
                request_id: "req-del-poll",
                principal: &delegated_principal,
                snapshot: &snap,
                validated: &task_q_val,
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
            .expect("task poll");
        let tv = serde_json::to_value(t_resp.data.unwrap()).unwrap();
        if tv["gap"]["task"]["state"] == "INPUT_REQUIRED" {
            approval_id = tv["gap"]["task"]["pendingApproval"]["id"]
                .as_str()
                .expect("aid")
                .to_owned();
            break;
        }
    }
    assert!(!approval_id.is_empty(), "task must pause at INPUT_REQUIRED");

    let dec_doc = format!(
        r#"mutation {{ gap {{ decideApproval(taskId: "{tid}", approvalId: "{approval_id}", decision: APPROVE) {{ id state }} }} }}"#
    );
    let dec_val = gap_ql::validate_document(valid_schema, &dec_doc, None, &Map::new()).unwrap();
    let dec_resp = hook
        .execute_builtin(gap_transport::BuiltinExecRequest {
            request_id: "req-del-dec",
            principal: &approver_principal,
            snapshot: &snap,
            validated: &dec_val,
            raw_variables: &Map::new(),
            persisted_store: assembled.app_state.persisted_store.as_ref(),
            request_receipt: true,
            sync_read_receipts: true,
            deadline: (std::time::Instant::now() + std::time::Duration::from_secs(10)).into(),
            cancel: tokio_util::sync::CancellationToken::new(),
            limits: assembled.app_state.config.exec,
            approval_proofs: std::collections::BTreeMap::new(),
            idempotency_key: None,
            context_id: None,
        })
        .await
        .expect("decideApproval");
    let dec_rcp = dec_resp
        .extensions
        .receipt
        .as_ref()
        .map(|g| serde_json::to_value(g).unwrap())
        .expect("decideApproval receipt");
    let dec_rcp_str = serde_json::to_string(&dec_rcp).unwrap();
    verify_execution_receipt_json(
        &dec_rcp_str,
        &verifying_key,
        &ReceiptVerifyOptions::default(),
    )
    .expect("decideApproval receipt VC must verify");
    let salt = &assembled.app_state.receipt_config.tenant_salt;
    let expected_alice = gap_sec::audit::receipt::pseudonymize_actor_id(
        gap_sec::audit::receipt::ActorPrincipalKind::Human,
        "end-user-alice",
        salt,
    );
    let expected_agent = gap_sec::audit::receipt::pseudonymize_actor_id(
        gap_sec::audit::receipt::ActorPrincipalKind::Agent,
        "agent-delegate",
        salt,
    );
    let expected_approver = gap_sec::audit::receipt::pseudonymize_actor_id(
        gap_sec::audit::receipt::ActorPrincipalKind::Human,
        "admin-approver",
        salt,
    );
    assert_eq!(
        dec_rcp["credentialSubject"]["actorChain"],
        json!([expected_alice, expected_agent]),
        "decideApproval receipt must preserve full actorChain: {dec_rcp}"
    );
    assert_eq!(
        dec_rcp["credentialSubject"]["approvalProofRef"]["approvalId"],
        approval_id
    );
    assert_eq!(
        dec_rcp["credentialSubject"]["approvalProofRef"]["decidedBy"],
        expected_approver
    );

    let final_resp = hook
        .execute_builtin(gap_transport::BuiltinExecRequest {
            request_id: "req-del-task",
            principal: &delegated_principal,
            snapshot: &snap,
            validated: &task_q_val,
            raw_variables: &Map::new(),
            persisted_store: assembled.app_state.persisted_store.as_ref(),
            request_receipt: true,
            sync_read_receipts: true,
            deadline: (std::time::Instant::now() + std::time::Duration::from_secs(10)).into(),
            cancel: tokio_util::sync::CancellationToken::new(),
            limits: assembled.app_state.config.exec,
            approval_proofs: std::collections::BTreeMap::new(),
            idempotency_key: None,
            context_id: None,
        })
        .await
        .expect("task(id)");
    let task_rcp = final_resp
        .extensions
        .receipt
        .as_ref()
        .map(|g| serde_json::to_value(g).unwrap())
        .expect("task(id) receipt");
    let task_rcp_str = serde_json::to_string(&task_rcp).unwrap();
    verify_execution_receipt_json(
        &task_rcp_str,
        &verifying_key,
        &ReceiptVerifyOptions::default(),
    )
    .expect("task(id) receipt VC must verify");
    assert_eq!(
        task_rcp["credentialSubject"]["actorChain"],
        json!([expected_alice, expected_agent]),
        "task(id) receipt must preserve full actorChain: {task_rcp}"
    );
    assert_eq!(
        task_rcp["credentialSubject"]["approvalProofRef"]["approvalId"], approval_id,
        "task(id) receipt must preserve approvalProofRef: {task_rcp}"
    );
    assert_eq!(
        task_rcp["credentialSubject"]["approvalProofRef"]["decidedBy"],
        expected_approver
    );
}

// spec: FLOW-011, RUN-074, RUN-084
#[tokio::test]
async fn r7_p2_decide_approval_deny_saga_comp_failure_and_run_pipeline_rejection_and_submit_task_saga_validation()
 {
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
    let state_dir = resolve_state_dir(&sf);
    let (signing_key, _) = load_or_create_signing_key(&sf, &state_dir).unwrap();
    let verifying_key = signing_key.verifying_key().unwrap();
    let app = router(Arc::clone(&assembled.app_state));

    // Subcase C: submitTask(saga: true) with deleteOrder (no @compensate) rejects upfront.
    let (val_st, val_body) = post_json(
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
                            { id: "s0", gapql: "mutation { deleteOrder(id: \"ord-1\") { id ok } }" }
                        ]
                    }) { id state }
                }
            }"#
        }),
    )
    .await;
    assert_eq!(val_st, StatusCode::OK, "validation body: {val_body}");
    assert_eq!(
        val_body["errors"][0]["extensions"]["code"], "GAP_VALIDATION_ERROR",
        "submitTask(saga: true) must reject missing @compensate upfront: {val_body}"
    );
    assert!(mutated.lock().unwrap().is_empty());

    // Subcase A: decideApproval(DENY) on saga: true where cancelOrder fails -> FAILED + needs_manual_intervention.
    let (_, sub_a) = post_json(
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
                            { id: "s0", gapql: "mutation { createOrder(sku: \"saga-deny-1\") { id sku } }" },
                            { id: "s1", dependsOn: ["s0"], gapql: "mutation { deleteSafe(id: \"ord-999\") { id ok } }" }
                        ]
                    }) { id state }
                }
            }"#
        }),
    )
    .await;
    let tid_a = sub_a["data"]["gap"]["submitTask"]["id"]
        .as_str()
        .expect("tid_a")
        .to_owned();
    let mut aid_a = String::new();
    for _ in 0..50 {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        let (_, tv) = post_json(
            &app,
            "/graphql",
            "key-readonly",
            json!({ "query": format!(r#"{{ gap {{ task(id: "{tid_a}") {{ state pendingApproval {{ id }} }} }} }}"#) }),
        )
        .await;
        if tv["data"]["gap"]["task"]["state"] == "INPUT_REQUIRED" {
            aid_a = tv["data"]["gap"]["task"]["pendingApproval"]["id"]
                .as_str()
                .expect("aid_a")
                .to_owned();
            break;
        }
    }
    assert!(!aid_a.is_empty(), "subcase A must pause at INPUT_REQUIRED");

    let (den_st, den_body) = post_json(
        &app,
        "/graphql",
        "key-admin",
        json!({
            "query": format!(r#"mutation {{ gap {{ decideApproval(taskId: "{tid_a}", approvalId: "{aid_a}", decision: DENY, note: "abort saga") {{ id state error {{ code message }} }} }} }}"#)
        }),
    )
    .await;
    assert_eq!(den_st, StatusCode::OK, "deny response: {den_body}");
    assert_eq!(
        den_body["data"]["gap"]["decideApproval"]["state"], "FAILED",
        "compensation failure on DENY must transition task to FAILED: {den_body}"
    );
    let err_msg_a = den_body["data"]["gap"]["decideApproval"]["error"]["message"]
        .as_str()
        .unwrap_or("");
    assert!(
        err_msg_a.contains("needs_manual_intervention"),
        "expected needs_manual_intervention in decideApproval error: {den_body}"
    );
    let (_, tv_a) = post_json(
        &app,
        "/graphql",
        "key-readonly",
        json!({ "query": format!(r#"{{ gap {{ task(id: "{tid_a}") {{ id state error {{ code message }} }} }} }}"#) }),
    )
    .await;
    assert_eq!(tv_a["data"]["gap"]["task"]["state"], "FAILED", "{tv_a}");
    assert!(
        tv_a["data"]["gap"]["task"]["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("needs_manual_intervention"),
        "task(id) must persist needs_manual_intervention on FAILED task: {tv_a}"
    );

    // Subcase B: runPipeline(saga: false) -> decideApproval(DENY) -> task(id) preserves rejection error & receipt.
    let (_, rp_body) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({
            "query": r#"mutation {
                gap {
                    runPipeline(input: {
                        steps: [
                            { id: "p0", gapql: "mutation { deleteSafe(id: \"ord-2\") { id ok } }" }
                        ]
                    }) { taskId state pendingApproval { id } }
                }
            }"#
        }),
    )
    .await;
    let tid_b = rp_body["data"]["gap"]["runPipeline"]["taskId"]
        .as_str()
        .expect("tid_b")
        .to_owned();
    let aid_b = rp_body["data"]["gap"]["runPipeline"]["pendingApproval"]["id"]
        .as_str()
        .expect("aid_b")
        .to_owned();
    let (_, dec_b) = post_json(
        &app,
        "/graphql",
        "key-admin",
        json!({
            "query": format!(r#"mutation {{ gap {{ decideApproval(taskId: "{tid_b}", approvalId: "{aid_b}", decision: DENY, note: "policy-denied") {{ id state error {{ code message }} }} }} }}"#)
        }),
    )
    .await;
    assert_eq!(
        dec_b["data"]["gap"]["decideApproval"]["state"], "REJECTED",
        "{dec_b}"
    );

    let (_, tv_b) = post_json(
        &app,
        "/graphql",
        "key-readonly",
        json!({
            "query": format!(r#"{{ gap {{ task(id: "{tid_b}") {{ id state error {{ code message }} }} }} }}"#),
            "extensions": { "gap": { "features": ["executionReceipt"] } }
        }),
    )
    .await;
    assert_eq!(tv_b["data"]["gap"]["task"]["state"], "REJECTED", "{tv_b}");
    let err_msg_b = tv_b["data"]["gap"]["task"]["error"]["message"]
        .as_str()
        .unwrap_or("");
    assert!(
        err_msg_b.contains("policy-denied") && !err_msg_b.contains("approval_expired"),
        "rejected runPipeline task must preserve rejection error (not approval_expired): {tv_b}"
    );
    let rcp_b = &tv_b["extensions"]["gap"]["receipt"];
    verify_execution_receipt_json(
        &serde_json::to_string(rcp_b).unwrap(),
        &verifying_key,
        &ReceiptVerifyOptions::default(),
    )
    .expect("rejected runPipeline task receipt must verify");
    let ops_b = rcp_b["credentialSubject"]["branches"]
        .as_array()
        .expect("branches array");
    assert!(
        !ops_b.iter().any(|b| b["operationId"]
            .as_str()
            .unwrap_or("")
            .contains("deleteSafe"))
            && ops_b.iter().any(|b| b["operationId"] == "gap.submitTask"),
        "rejected unexecuted runPipeline task receipt must NOT falsely attribute deleteSafe: {rcp_b}"
    );
    assert_eq!(rcp_b["credentialSubject"]["decision"], "DENY", "{rcp_b}");
    assert_eq!(
        rcp_b["credentialSubject"]["taintSummary"]["sideEffect"], false,
        "{rcp_b}"
    );
}

// spec: REC-009, VEC-011
#[tokio::test]
async fn r7_p2_t1_readonly_pipeline_and_submit_task_emit_untrusted_input_true() {
    let dir = TempDir::new().unwrap();
    let _spec = minimal_openapi_doc(dir.path());
    let policies_dir = setup_policies_dir(dir.path());
    let toml_text = build_server_toml(
        dir.path(),
        Some(&policies_dir),
        true,
        false,
        false,
        "T1",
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

    // 1. Read-only GapQuery.pipeline against T1 branch.
    let (p_st, p_body) = post_json(
        &app,
        "/graphql",
        "key-readonly",
        json!({
            "query": r#"{ gap { pipeline(input: { steps: [{ id: "s0", gapql: "{ orders(first: 1) { id sku } }" }] }) { state } } }"#,
            "extensions": { "gap": { "features": ["executionReceipt"] } }
        }),
    )
    .await;
    assert_eq!(p_st, StatusCode::OK, "pipeline: {p_body}");
    assert_eq!(
        p_body["data"]["gap"]["pipeline"]["state"], "COMPLETED",
        "{p_body}"
    );
    let p_rcp = &p_body["extensions"]["gap"]["receipt"];
    assert_eq!(
        p_rcp["credentialSubject"]["taintSummary"]["untrustedInput"], true,
        "T1 read-only GapQuery.pipeline must set untrustedInput=true: {p_rcp}"
    );
    assert_eq!(
        p_rcp["credentialSubject"]["taintSummary"]["sideEffect"],
        false
    );

    // 2. Read-only submitTask(SINGLE) against T1 branch.
    let (t_st, t_body) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({
            "query": r#"mutation { gap { submitTask(input: { strategy: SINGLE, steps: [{ id: "s0", gapql: "{ orders(first: 1) { id sku } }" }] }) { id state } } }"#,
            "extensions": { "gap": { "features": ["executionReceipt"] } }
        }),
    )
    .await;
    assert_eq!(t_st, StatusCode::OK, "submitTask: {t_body}");
    assert_eq!(
        t_body["data"]["gap"]["submitTask"]["state"], "COMPLETED",
        "{t_body}"
    );
    let t_rcp = &t_body["extensions"]["gap"]["receipt"];
    assert_eq!(
        t_rcp["credentialSubject"]["taintSummary"]["untrustedInput"], true,
        "T1 read-only submitTask must set untrustedInput=true: {t_rcp}"
    );
    assert_eq!(
        t_rcp["credentialSubject"]["taintSummary"]["sideEffect"],
        false
    );
}

// spec: REC-007
#[tokio::test]
async fn r7_p2_async_batched_read_receipt_immediate_get_async_receipt_succeeds() {
    let dir = TempDir::new().unwrap();
    let (assembled, _app, _, _) =
        assemble_mock_shop(&dir, false, false, false, false, "T0", false).await;
    let verifying_key = assembled
        .app_state
        .receipt_config
        .signing_key
        .as_ref()
        .expect("signing_key")
        .verifying_key()
        .expect("verifying_key");

    let mut seq_cfg = gap_store::audit::AuditSequencerConfig::in_memory();
    seq_cfg.batch_window_ms = 80;
    seq_cfg.sync_read_receipts = false;
    let clock: Arc<dyn gap_core::clock::Clock> = Arc::new(gap_core::clock::SystemClock);
    let seq = Arc::new(
        gap_store::audit::NonBlockingAuditSequencer::open_with_clock(seq_cfg, Arc::clone(&clock))
            .expect("open sequencer"),
    );
    let hook = Arc::new(gap_server::runtime_m8::ServerAuditSequencerHook::new(
        seq, clock, 0,
    ));

    let base = &assembled.app_state;
    let mut receipt_cfg = base.receipt_config.clone();
    receipt_cfg.receipts_enabled = true;
    receipt_cfg.sync_read_receipts = false;

    let mut state = gap_transport::AppState::try_new(
        Arc::clone(&base.snapshot),
        Arc::clone(&base.registry),
        Arc::clone(&base.plan_cache),
        base.config.clone(),
        Arc::clone(&base.metrics),
    )
    .unwrap()
    .with_receipt_config(receipt_cfg)
    .with_audit_sequencer(Arc::clone(&hook) as Arc<dyn gap_transport::AuditSequencerHook>);
    if let Some(ref ps) = base.policy_store {
        state = state.with_policy_store(Arc::clone(ps));
    }
    if let Some(ref bd) = base.builtin_dispatcher {
        state = state.with_builtin_dispatcher(Arc::clone(bd));
    }
    let app = router(Arc::new(state));

    let (st_q, q_body) = post_json(
        &app,
        "/graphql",
        "key-readonly",
        json!({
            "query": "{ orders(first: 1) { id sku } }",
            "extensions": { "gap": { "features": ["executionReceipt"] } }
        }),
    )
    .await;
    assert_eq!(st_q, StatusCode::OK, "query: {q_body}");
    let pending_uri = q_body["extensions"]["gap"]["receipt"]["pendingAnchorUri"]
        .as_str()
        .expect("pendingAnchorUri")
        .to_owned();
    let rid = pending_uri
        .strip_prefix("gap://receipts/")
        .expect("gap://receipts/ prefix");

    // Immediately call get_async_receipt across two concurrent consumers before 80ms batch window flushes.
    use gap_transport::AuditSequencerHook as _;
    let tenant = gap_core::ids::TenantId::default_tenant();
    let (r1, r2) = tokio::join!(
        hook.get_async_receipt(&tenant, rid),
        hook.get_async_receipt(&tenant, rid),
    );
    let vc1 = r1
        .expect("immediate get_async_receipt 1 must succeed")
        .expect("receipt 1 must be Some(vc)");
    let vc2 = r2
        .expect("immediate get_async_receipt 2 must succeed")
        .expect("receipt 2 must be Some(vc)");
    assert_eq!(vc1, vc2);
    let vc_json = serde_json::to_string(&vc1).unwrap();
    verify_execution_receipt_json(&vc_json, &verifying_key, &ReceiptVerifyOptions::default())
        .expect("immediate async batched read receipt VC must resolve and verify");
}

// spec: FLOW-002, FLOW-007
#[tokio::test]
async fn r7_p2_gap_query_pipeline_rejects_active_join_with_unsupported_feature() {
    #[derive(Clone)]
    struct JoinPipelineFactory {
        branch_inputs: Arc<Mutex<Vec<gap_snapshot::BranchInput>>>,
        query_calls: Arc<Mutex<Vec<String>>>,
    }
    impl BranchFactory for JoinPipelineFactory {
        fn build_branch<'a>(
            &'a self,
            _server_file: &'a ServerFile,
            _branch_index: usize,
            branch: &'a BranchSpec,
            branch_uid: BranchUid,
        ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
            let branch_inputs = Arc::clone(&self.branch_inputs);
            let query_calls = Arc::clone(&self.query_calls);
            let branch_id = branch.id.clone();
            let trust = branch.trust;
            Box::pin(async move {
                let id = branch.id.as_str().to_owned();
                let (sdl, ops) = if id == "users" {
                    (
                        r#"
type User {
    id: ID!
    ext_notes: [ExtNote!]! @join(to: "ext.ext_notes", on: [{ from: "id", to: "user_id" }], cardinality: ONE_TO_MANY)
}
type ExtNote { id: ID! user_id: ID! body: String! }
type Query { users: [User!]! @cost(weight: 1, listSize: 5) }
"#,
                        vec![OperationDescriptor {
                            name: "users".to_owned(),
                            kind: OpKind::Query as i32,
                            description: "T0 users".to_owned(),
                            side_effect_hint: SideEffectHint::SeNone as i32,
                            idempotent_hint: true,
                            cost_weight: 1,
                            ..OperationDescriptor::default()
                        }],
                    )
                } else {
                    (
                        r#"
type ExtNote { id: ID! user_id: ID! body: String! }
type Query { ext_notes(user_id: ID!): [ExtNote!]! @cost(weight: 1, listSize: 5) }
"#,
                        vec![OperationDescriptor {
                            name: "ext_notes".to_owned(),
                            kind: OpKind::Query as i32,
                            description: "T2 notes".to_owned(),
                            side_effect_hint: SideEffectHint::SeNone as i32,
                            idempotent_hint: true,
                            cost_weight: 1,
                            key_fields: vec!["user_id".to_owned()],
                            ..OperationDescriptor::default()
                        }],
                    )
                };
                let desc = ConnectorDescription {
                    connector_id: id.clone(),
                    connector_version: "1.0.0".to_owned(),
                    ngc_version: "gap/0.1".to_owned(),
                    protocol: ProtoProtocol::Grpc as i32,
                    spec_hash: "cc".repeat(32),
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
                    operations: ops,
                    meta: None,
                    auth: None,
                };
                branch_inputs
                    .lock()
                    .unwrap()
                    .push(gap_snapshot::BranchInput {
                        id: branch_id,
                        uid: branch_uid,
                        protocol: gap_core::snapshot::Protocol::Grpc,
                        trust: trust.unwrap_or(gap_core::snapshot::TrustTier::T2),
                        endpoint: gap_core::snapshot::Endpoint {
                            uri: format!("https://{id}.mock.local"),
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
                    .on_query(move |req, _| {
                        query_calls.lock().unwrap().push(req.operation.clone());
                        Ok(Box::pin(stream::iter(vec![Ok(QueryResponse {
                            chunk: Some(query_response::Chunk::Complete(Complete {
                                upstream_calls: 1,
                                ..Complete::default()
                            })),
                        })])))
                    });
                wrap_connector(&branch.id, conn).await
            })
        }
    }

    let dir = TempDir::new().unwrap();
    let _spec = minimal_openapi_doc(dir.path());
    let policies_dir = setup_policies_dir(dir.path());
    fs::write(
        policies_dir.join("03_t2_read.cedar"),
        r#"
@id("permit-test-t2-read")
permit (
    principal,
    action in [Action::"Discover", Action::"Execute", Action::"Traverse"],
    resource
) when {
    principal.scopes.contains("read:t2")
        && (resource.sideEffect == "NONE" || resource.sideEffect == "UNKNOWN")
        && principal.tenant == resource.tenant
};
"#,
    )
    .unwrap();
    let sqlite_path = dir.path().join("state/gap.db");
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
scopes = ["read:all", "read:t2"]

[[branches]]
id = "users"
protocol = "openapi"
trust = "T0"

[branches.openapi]
spec = "shop.openapi.json"
base_url = "https://users.mock.local"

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
    let branch_inputs = Arc::new(Mutex::new(Vec::new()));
    let query_calls = Arc::new(Mutex::new(Vec::new()));
    let assembled = assemble(
        &sf,
        &JoinPipelineFactory {
            branch_inputs: Arc::clone(&branch_inputs),
            query_calls: Arc::clone(&query_calls),
        },
    )
    .await
    .unwrap();

    // Promote active @join edge in Snapshot (`users_User.ext_notes -> ext.ext_notes`).
    let cur_snap = assembled.snapshot_handle.pin();
    let inputs = branch_inputs.lock().unwrap().clone();
    let users_uid = inputs
        .iter()
        .find(|b| b.id.as_str() == "users")
        .unwrap()
        .uid;
    let active_graph =
        gap_core::joingraph::JoinGraph::from_active_only(vec![gap_core::joingraph::JoinEdge {
            id: "users_User.ext_notes->ext.ext_notes".to_owned(),
            source_branch: users_uid,
            source_type: "users_User".to_owned(),
            field_name: "ext_notes".to_owned(),
            target_operation: "ext.ext_notes".parse().unwrap(),
            keys: vec![gap_core::joingraph::JoinKeyPair {
                source_field: "id".to_owned(),
                target_argument: "user_id".to_owned(),
            }],
            cardinality: gap_core::joingraph::JoinCardinality::OneToMany,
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
        &assembled.config,
    );
    assembled.snapshot_handle.publish(next_snap).unwrap();
    query_calls.lock().unwrap().clear();

    let app = router(Arc::clone(&assembled.app_state));
    let (st, body) = post_json(
        &app,
        "/graphql",
        "key-readonly",
        json!({
            "query": r#"{ gap { pipeline(input: { steps: [{ id: "s0", gapql: "{ users { id ext_notes { id body } } }" }] }) { state } } }"#
        }),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::UNPROCESSABLE_ENTITY,
        "GapQuery.pipeline with active @join must be rejected 422 GAP_UNSUPPORTED_FEATURE: {body}"
    );
    assert_eq!(
        body["errors"][0]["extensions"]["code"], "GAP_UNSUPPORTED_FEATURE",
        "expected GAP_UNSUPPORTED_FEATURE: {body}"
    );
    assert!(
        query_calls.lock().unwrap().is_empty(),
        "0 upstream calls must occur when active @join in pipeline is rejected: {:?}",
        *query_calls.lock().unwrap()
    );
}

// spec: FED-008, INV-04, VEC-008
#[tokio::test]
async fn peer_inbound_embedding_space_header_cannot_bypass_operation_cedar_forbid_and_rejects_arg_mismatch()
 {
    let dir = TempDir::new().unwrap();
    let policies_dir = setup_policies_dir(dir.path());
    fs::write(
        policies_dir.join("03_forbid_secret_op.cedar"),
        r#"
forbid (
    principal,
    action == Action::"Execute",
    resource == Operation::"shop.secretOp"
);
forbid (
    principal == Principal::"banned-delegator",
    action == Action::"Execute",
    resource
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

    let downstream_args: Arc<Mutex<Vec<(String, Value)>>> = Arc::new(Mutex::new(Vec::new()));
    #[derive(Clone)]
    struct SecretOpFactory {
        args_log: Arc<Mutex<Vec<(String, Value)>>>,
    }
    impl BranchFactory for SecretOpFactory {
        fn build_branch<'a>(
            &'a self,
            _server_file: &'a ServerFile,
            _branch_index: usize,
            branch: &'a BranchSpec,
            _branch_uid: BranchUid,
        ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
            let args_log = Arc::clone(&self.args_log);
            Box::pin(async move {
                let sdl = r#"
type Order { id: ID! sku: String! }
type SecretOut { secret: String! }
type Query {
    orders(space: String): [Order!]!
    secretOp(space: String): SecretOut!
}
"#;
                let mk_op = |name: &str| OperationDescriptor {
                    name: name.to_owned(),
                    kind: OpKind::Query as i32,
                    description: format!("op {name}"),
                    side_effect_hint: SideEffectHint::SeNone as i32,
                    idempotent_hint: true,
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
                    operations: vec![mk_op("orders"), mk_op("secretOp")],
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
                        args_log
                            .lock()
                            .unwrap()
                            .push((req.operation.clone(), args_val));
                        let mut row = Map::new();
                        row.insert("id".to_owned(), Value::String("ord-1".to_owned()));
                        row.insert("sku".to_owned(), Value::String("sku-1".to_owned()));
                        row.insert("secret".to_owned(), Value::String("top-secret".to_owned()));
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
                    });
                wrap_connector(&branch.id, conn).await
            })
        }
    }

    let assembled = assemble(
        &sf,
        &SecretOpFactory {
            args_log: Arc::clone(&downstream_args),
        },
    )
    .await
    .unwrap();
    let app = router(Arc::clone(&assembled.app_state));

    // 1. Baseline: Operation::"shop.secretOp" without header returns 403 Forbidden.
    let (st_no_hdr, _) = post_json(
        &app,
        "/gap/ngc/v1/Query",
        "key-readonly",
        json!({
            "ctx": { "requestId": "r-no-hdr", "tenantId": "default", "remainingCostUnits": 100 },
            "operation": "shop.secretOp",
            "arguments": { "space": "public-space" }
        }),
    )
    .await;
    assert_eq!(st_no_hdr, StatusCode::FORBIDDEN);

    // 2. With x-gap-embedding-space: public-space header, Operation::"shop.secretOp" forbid MUST STILL hold (403).
    let req_bypass = Request::builder()
        .method("POST")
        .uri("/gap/ngc/v1/Query")
        .header(CONTENT_TYPE, "application/json")
        .header(AUTHORIZATION, "Bearer key-readonly")
        .header(gap_ngc_sdk::peer::HDR_EMBEDDING_SPACE, "public-space")
        .body(Body::from(
            json!({
                "ctx": { "requestId": "r-hdr-bypass", "tenantId": "default", "remainingCostUnits": 100 },
                "operation": "shop.secretOp",
                "arguments": { "space": "forbidden-space" }
            })
            .to_string(),
        ))
        .unwrap();
    let resp_bypass = app.clone().oneshot(req_bypass).await.unwrap();
    assert_eq!(
        resp_bypass.status(),
        StatusCode::FORBIDDEN,
        "x-gap-embedding-space must NEVER bypass Operation Cedar forbid"
    );
    assert!(downstream_args.lock().unwrap().is_empty());

    // 3. Allowed operation with mismatched arguments.space vs x-gap-embedding-space must fail closed (403).
    let req_mismatch = Request::builder()
        .method("POST")
        .uri("/gap/ngc/v1/Query")
        .header(CONTENT_TYPE, "application/json")
        .header(AUTHORIZATION, "Bearer key-readonly")
        .header(gap_ngc_sdk::peer::HDR_EMBEDDING_SPACE, "public-space")
        .body(Body::from(
            json!({
                "ctx": { "requestId": "r-mismatch", "tenantId": "default", "remainingCostUnits": 100 },
                "operation": "shop.orders",
                "arguments": { "space": "forbidden-space" }
            })
            .to_string(),
        ))
        .unwrap();
    let resp_mismatch = app.clone().oneshot(req_mismatch).await.unwrap();
    assert_eq!(
        resp_mismatch.status(),
        StatusCode::FORBIDDEN,
        "mismatched arguments.space must be rejected"
    );
    assert!(downstream_args.lock().unwrap().is_empty());

    // 4. Delegation chain forbid must be enforced via evaluate_with_delegators.
    let (st_deleg, _) = post_json(
        &app,
        "/gap/ngc/v1/Query",
        "key-readonly",
        json!({
            "ctx": {
                "requestId": "r-deleg-forbid",
                "tenantId": "default",
                "remainingCostUnits": 100,
                "principal": {
                    "id": "agent-readonly",
                    "kind": 3,
                    "delegationChain": ["banned-delegator"],
                    "scopes": ["read:all"]
                }
            },
            "operation": "shop.orders",
            "arguments": { "space": "public-space" }
        }),
    )
    .await;
    assert_eq!(
        st_deleg,
        StatusCode::FORBIDDEN,
        "forbidden delegator in delegationChain must deny call"
    );
    assert!(downstream_args.lock().unwrap().is_empty());

    // 5. Allowed operation with matching x-gap-embedding-space and arguments.space succeeds (200).
    let req_ok = Request::builder()
        .method("POST")
        .uri("/gap/ngc/v1/Query")
        .header(CONTENT_TYPE, "application/json")
        .header(AUTHORIZATION, "Bearer key-readonly")
        .header(gap_ngc_sdk::peer::HDR_EMBEDDING_SPACE, "public-space")
        .body(Body::from(
            json!({
                "ctx": { "requestId": "r-ok", "tenantId": "default", "remainingCostUnits": 100 },
                "operation": "shop.orders",
                "arguments": { "space": "public-space" }
            })
            .to_string(),
        ))
        .unwrap();
    let resp_ok = app.clone().oneshot(req_ok).await.unwrap();
    assert_eq!(resp_ok.status(), StatusCode::OK);
    assert_eq!(downstream_args.lock().unwrap().len(), 1);
}

// spec: FED-009, INV-20
#[tokio::test]
async fn peer_inbound_backend_forwards_advanced_hop_count_trace_path_and_triggers_loop_hop_limits()
{
    #[derive(Clone)]
    struct CtxCaptureFactory {
        ctxs: Arc<Mutex<Vec<Option<gap_proto::ngc::v1::CallContext>>>>,
    }
    impl BranchFactory for CtxCaptureFactory {
        fn build_branch<'a>(
            &'a self,
            _server_file: &'a ServerFile,
            _branch_index: usize,
            branch: &'a BranchSpec,
            _branch_uid: BranchUid,
        ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
            let ctxs_q = Arc::clone(&self.ctxs);
            let ctxs_m = Arc::clone(&self.ctxs);
            Box::pin(async move {
                let sdl = r#"
type Order { id: ID! sku: String! }
type MutOut { id: ID! ok: Boolean! }
type Query { orders(first: Int): [Order!]! }
type Mutation { createOrder(sku: String!): Order! @compensate(with: "cancelOrder") cancelOrder(id: ID!): MutOut! }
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
                let mk_m = |name: &str| OperationDescriptor {
                    name: name.to_owned(),
                    kind: OpKind::Mutation as i32,
                    description: format!("m {name}"),
                    side_effect_hint: SideEffectHint::SeReversible as i32,
                    idempotent_hint: true,
                    supports_dry_run: true,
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
                    operations: vec![mk_q("orders"), mk_m("createOrder"), mk_m("cancelOrder")],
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
                        ctxs_q.lock().unwrap().push(req.ctx.clone());
                        let mut row = Map::new();
                        row.insert("id".to_owned(), Value::String("ord-1".to_owned()));
                        row.insert("sku".to_owned(), Value::String("sku-1".to_owned()));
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
                    })
                    .on_mutate(move |req, _| {
                        ctxs_m.lock().unwrap().push(req.ctx.clone());
                        let mut out = Map::new();
                        out.insert("id".to_owned(), Value::String("ord-1".to_owned()));
                        out.insert("sku".to_owned(), Value::String("sku-1".to_owned()));
                        out.insert("ok".to_owned(), Value::Bool(true));
                        Ok(MutateResponse {
                            outcome: MutationOutcome::OutcomeDryRun as i32,
                            dry_run_report: Some(json_map_to_prost_struct(&out)),
                            ..MutateResponse::default()
                        })
                    });
                wrap_connector(&branch.id, conn).await
            })
        }
    }

    let make_node = |dir: &Path, node_id: &str, max_hops: u8| {
        let policies_dir = setup_policies_dir(dir);
        let mut toml_text =
            build_server_toml(dir, Some(&policies_dir), true, true, false, "T0", false);
        toml_text = toml_text.replace(
            "node_id = \"local-node\"",
            &format!("node_id = \"{node_id}\"\nmax_hops = {max_hops}"),
        );
        load_server_file(dir, &toml_text)
    };

    let dir_b = TempDir::new().unwrap();
    let sf_b = make_node(dir_b.path(), "node-b", 4);
    let captured_b: Arc<Mutex<Vec<Option<gap_proto::ngc::v1::CallContext>>>> =
        Arc::new(Mutex::new(Vec::new()));
    let assembled_b = assemble(
        &sf_b,
        &CtxCaptureFactory {
            ctxs: Arc::clone(&captured_b),
        },
    )
    .await
    .unwrap();
    let app_b = router(Arc::clone(&assembled_b.app_state));

    let dir_c = TempDir::new().unwrap();
    let sf_c = make_node(dir_c.path(), "node-c", 2);
    let captured_c: Arc<Mutex<Vec<Option<gap_proto::ngc::v1::CallContext>>>> =
        Arc::new(Mutex::new(Vec::new()));
    let assembled_c = assemble(
        &sf_c,
        &CtxCaptureFactory {
            ctxs: Arc::clone(&captured_c),
        },
    )
    .await
    .unwrap();
    let app_c = router(Arc::clone(&assembled_c.app_state));

    let future_deadline = {
        use gap_core::clock::Clock as _;
        gap_core::clock::SystemClock.now_timestamp().unix_millis() + 15_000
    };
    let incoming_ctx = json!({
        "tenantId": "default",
        "requestId": "req-hop-1",
        "deadlineUnixMs": future_deadline,
        "remainingCostUnits": 100,
        "hopCount": 1,
        "tracePath": ["node-a"],
        "idempotencyKey": "idem-hop-1"
    });

    // 1. Single Query
    let (st_single, body_single) = post_json(
        &app_b,
        "/gap/ngc/v1/Query",
        "key-readonly",
        json!({
            "ctx": incoming_ctx,
            "operation": "shop.orders",
            "arguments": { "first": 1 }
        }),
    )
    .await;
    assert_eq!(st_single, StatusCode::OK, "single query: {body_single}");

    // 2. Foreach Batch Query
    let (st_batch, body_batch) = post_json(
        &app_b,
        "/gap/ngc/v1/Query",
        "key-readonly",
        json!({
            "ctx": incoming_ctx,
            "operation": "shop.orders",
            "foreach": [{ "index": 0, "values": { "first": 1 } }]
        }),
    )
    .await;
    assert_eq!(st_batch, StatusCode::OK, "batch query: {body_batch}");

    // 3. Subgraph Query
    let (st_sub, body_sub) = post_json(
        &app_b,
        "/gap/ngc/v1/Query",
        "key-readonly",
        json!({
            "ctx": incoming_ctx,
            "operation": "gap.peer.subgraph_query",
            "arguments": {
                "subqueries": [{ "operation": "shop.orders", "arguments": { "first": 1 } }]
            }
        }),
    )
    .await;
    assert_eq!(st_sub, StatusCode::OK, "subgraph query: {body_sub}");

    // 4. Dry-run Mutate
    let (st_mut, body_mut) = post_json(
        &app_b,
        "/gap/ngc/v1/Mutate",
        "key-operator",
        json!({
            "ctx": incoming_ctx,
            "operation": "shop.createOrder",
            "arguments": { "sku": "hop-sku" },
            "dryRun": true
        }),
    )
    .await;
    assert_eq!(st_mut, StatusCode::OK, "dry-run mutate: {body_mut}");

    let downstream = captured_b.lock().unwrap().clone();
    assert_eq!(downstream.len(), 4);
    for ctx_opt in &downstream {
        let c = ctx_opt
            .as_ref()
            .expect("downstream CallContext must be forwarded");
        assert_eq!(c.hop_count, 2, "hop_count must advance to incoming + 1");
        assert_eq!(
            c.trace_path,
            vec!["node-a".to_owned(), "node-b".to_owned()],
            "trace_path must append local node_id"
        );
        assert_eq!(c.deadline_unix_ms, future_deadline);
    }

    let fwd = downstream[0].as_ref().unwrap();
    let fwd_json = json!({
        "tenantId": fwd.tenant_id,
        "requestId": fwd.request_id,
        "deadlineUnixMs": fwd.deadline_unix_ms,
        "remainingCostUnits": fwd.remaining_cost_units,
        "hopCount": fwd.hop_count,
        "tracePath": fwd.trace_path,
        "idempotencyKey": fwd.idempotency_key,
    });

    // 5. Forwarding to node-c (max_hops = 2) triggers GAP_HOP_LIMIT (412 PreconditionFailed).
    let (st_hop_limit, body_hop_limit) = post_json(
        &app_c,
        "/gap/ngc/v1/Query",
        "key-readonly",
        json!({
            "ctx": fwd_json,
            "operation": "shop.orders",
            "arguments": { "first": 1 }
        }),
    )
    .await;
    assert_eq!(
        st_hop_limit,
        StatusCode::PRECONDITION_FAILED,
        "{body_hop_limit}"
    );
    assert_eq!(
        body_hop_limit["details"]["gap_code"], "GAP_HOP_LIMIT",
        "{body_hop_limit}"
    );

    // 6. Forwarding back into node-b (trace_path already contains "node-b") triggers GAP_LOOP_DETECTED.
    let (st_loop, body_loop) = post_json(
        &app_b,
        "/gap/ngc/v1/Query",
        "key-readonly",
        json!({
            "ctx": fwd_json,
            "operation": "shop.orders",
            "arguments": { "first": 1 }
        }),
    )
    .await;
    assert_eq!(st_loop, StatusCode::PRECONDITION_FAILED, "{body_loop}");
    assert_eq!(
        body_loop["details"]["gap_code"], "GAP_LOOP_DETECTED",
        "{body_loop}"
    );
}

// spec: FLOW-008, FLOW-011
#[tokio::test]
async fn run_pipeline_saga_wave0_mutation_and_wave1_bound_approval_completes_on_approve_and_rolls_back_on_deny()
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
    let mutated: Arc<Mutex<Vec<(String, Value)>>> = Arc::new(Mutex::new(Vec::new()));

    #[derive(Clone)]
    struct ArchiveShopFactory {
        mutated: Arc<Mutex<Vec<(String, Value)>>>,
    }
    impl BranchFactory for ArchiveShopFactory {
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
    archiveOrder(id: ID!): MutOut! @compensate(with: "cancelOrder")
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
                        mk_m(
                            "archiveOrder",
                            SideEffectHint::SeIrreversible,
                            "cancelOrder",
                        ),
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
                    .on_query(|_, _| {
                        let mut row = Map::new();
                        row.insert("id".to_owned(), Value::String("ord-101".to_owned()));
                        row.insert("sku".to_owned(), Value::String("sku-1".to_owned()));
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
                        mutated
                            .lock()
                            .unwrap()
                            .push((req.operation.clone(), args_val));
                        let mut out = Map::new();
                        out.insert("id".to_owned(), Value::String("ord-saga-999".to_owned()));
                        out.insert("sku".to_owned(), Value::String("saga-init".to_owned()));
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
        &ArchiveShopFactory {
            mutated: Arc::clone(&mutated),
        },
    )
    .await
    .unwrap();
    let app = router(Arc::clone(&assembled.app_state));

    // Part A: Wave-0 mutation + Wave-1 bound approval-gated mutation -> APPROVE -> COMPLETED.
    let (st1, b1) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({
            "query": r#"mutation {
                gap {
                    runPipeline(input: {
                        saga: true,
                        steps: [
                            { id: "s0", gapql: "mutation { createOrder(sku: \"saga-init\") { id sku } }" },
                            {
                                id: "s1",
                                dependsOn: ["s0"],
                                gapql: "mutation($oid: ID!) { archiveOrder(id: $oid) { id ok } }",
                                bindings: [{ fromStep: "s0", path: "/createOrder/id", toVar: "oid" }]
                            }
                        ]
                    }) {
                        taskId
                        state
                        pendingApproval { id action }
                        steps { id status }
                    }
                }
            }"#
        }),
    )
    .await;
    assert_eq!(st1, StatusCode::OK, "{b1}");
    assert_eq!(
        b1["data"]["gap"]["runPipeline"]["state"], "INPUT_REQUIRED",
        "{b1}"
    );
    assert!(
        mutated.lock().unwrap().is_empty(),
        "Wave 0 must not mutate before Step 0 approval"
    );
    let tid1 = b1["data"]["gap"]["runPipeline"]["taskId"].as_str().unwrap();
    let aid1 = b1["data"]["gap"]["runPipeline"]["pendingApproval"]["id"]
        .as_str()
        .unwrap();

    let (st_app, b_app) = post_json(
        &app,
        "/graphql",
        "key-admin",
        json!({
            "query": format!(r#"mutation {{
                gap {{
                    decideApproval(taskId: "{tid1}", approvalId: "{aid1}", decision: APPROVE) {{
                        id
                        state
                        error {{ code message }}
                        steps {{ id state result }}
                    }}
                }}
            }}"#)
        }),
    )
    .await;
    assert_eq!(st_app, StatusCode::OK, "{b_app}");
    assert_eq!(
        b_app["data"]["gap"]["decideApproval"]["state"], "COMPLETED",
        "bound saga pipeline must complete after APPROVE: {b_app}"
    );
    let mlog = mutated.lock().unwrap().clone();
    assert_eq!(
        mlog.len(),
        2,
        "must execute createOrder then archiveOrder: {mlog:?}"
    );
    assert_eq!(mlog[0].0, "shop.createOrder");
    assert_eq!(mlog[1].0, "shop.archiveOrder");
    assert_eq!(mlog[1].1["id"], "ord-saga-999");

    // Part B: Wave-0 read -> Wave-1 createOrder -> Wave-2 bound archiveOrder -> DENY -> REJECTED + saga rollback.
    mutated.lock().unwrap().clear();
    let (st2, b2) = post_json(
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
                            { id: "s1", dependsOn: ["s0"], gapql: "mutation { createOrder(sku: \"saga-rb\") { id } }" },
                            {
                                id: "s2",
                                dependsOn: ["s1"],
                                gapql: "mutation($oid: ID!) { archiveOrder(id: $oid) { id ok } }",
                                bindings: [{ fromStep: "s1", path: "/createOrder/id", toVar: "oid" }]
                            }
                        ]
                    }) {
                        taskId
                        state
                        pendingApproval { id action }
                    }
                }
            }"#
        }),
    )
    .await;
    assert_eq!(st2, StatusCode::OK, "{b2}");
    assert_eq!(
        b2["data"]["gap"]["runPipeline"]["state"], "INPUT_REQUIRED",
        "{b2}"
    );
    assert_eq!(
        mutated
            .lock()
            .unwrap()
            .iter()
            .map(|(op, _)| op.as_str())
            .collect::<Vec<_>>(),
        vec!["shop.createOrder"]
    );
    let tid2 = b2["data"]["gap"]["runPipeline"]["taskId"].as_str().unwrap();
    let aid2 = b2["data"]["gap"]["runPipeline"]["pendingApproval"]["id"]
        .as_str()
        .unwrap();

    let (st_deny, b_deny) = post_json(
        &app,
        "/graphql",
        "key-admin",
        json!({
            "query": format!(r#"mutation {{
                gap {{
                    decideApproval(taskId: "{tid2}", approvalId: "{aid2}", decision: DENY, note: "reject bound saga") {{
                        id
                        state
                    }}
                }}
            }}"#)
        }),
    )
    .await;
    assert_eq!(st_deny, StatusCode::OK, "{b_deny}");
    assert_eq!(
        b_deny["data"]["gap"]["decideApproval"]["state"], "REJECTED",
        "{b_deny}"
    );
    assert_eq!(
        mutated
            .lock()
            .unwrap()
            .iter()
            .map(|(op, _)| op.as_str())
            .collect::<Vec<_>>(),
        vec!["shop.createOrder", "shop.cancelOrder"],
        "DENY must trigger reverse @compensate rollback for Wave-1 createOrder"
    );
}

// spec: FLOW-002, FLOW-004
#[tokio::test]
async fn submit_task_with_persisted_operation_id_rejects_nested_pipeline_and_submit_task() {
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

    let nested_pipe_doc = r#"query NestedPipe { gap { pipeline(input: { steps: [{ id: "inner", gapql: "{ orders(first: 1) { id } }" }] }) { state } } }"#;
    let nested_task_doc = r#"mutation NestedTask { gap { submitTask(input: { steps: [{ id: "inner", gapql: "{ orders(first: 1) { id } }" }] }) { id state } } }"#;
    let pipe_pid = store.register(nested_pipe_doc);
    let task_pid = store.register(nested_task_doc);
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

    for (label, pid) in [("gap.pipeline", &pipe_pid), ("gap.submitTask", &task_pid)] {
        let (st, body) = post_json(
            &app,
            "/graphql",
            "key-operator",
            json!({
                "query": format!(r#"mutation {{
                    gap {{
                        submitTask(input: {{
                            steps: [{{ id: "s0", persistedOperationId: "{pid}" }}]
                        }}) {{ id state }}
                    }}
                }}"#)
            }),
        )
        .await;
        assert_eq!(
            st,
            StatusCode::UNPROCESSABLE_ENTITY,
            "submitTask persistedOperationId pointing to {label} must reject 422: {body}"
        );
        assert_eq!(
            body["errors"][0]["extensions"]["code"], "GAP_OPERATION_NOT_ALLOWED",
            "expected GAP_OPERATION_NOT_ALLOWED for {label}: {body}"
        );
    }
    assert!(mutated.lock().unwrap().is_empty());
}
