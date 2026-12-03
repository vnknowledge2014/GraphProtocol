//! `tier5_r18_p2_regressions::r22_r23` adversarial regression tests.

use super::*;

// spec: FLOW-003, FLOW-006, FLOW-008, REC-009, SEC-083
#[tokio::test]
async fn r22_p2_bug3_run_pipeline_deny_and_cancel_exclude_all_false_foreach_from_provenance_and_vc()
{
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Clone)]
    struct R22PipelineSuspendFactory {
        q_calls: Arc<AtomicUsize>,
        m_calls: Arc<AtomicUsize>,
        t2_calls: Arc<AtomicUsize>,
    }

    impl BranchFactory for R22PipelineSuspendFactory {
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
type BatchItems { items: [Boolean!]! }
type MutAck { id: ID! ok: Boolean! }
type Query {
getBatchItems: BatchItems! @cost(weight: 1)
}
type Mutation {
chargeCard(amount: Int!): MutAck! @sideEffect(level: IRREVERSIBLE) @compensate(with: "refundCard")
refundCard(compensationToken: String): Boolean! @sideEffect(level: NONE)
}
"#;
                    let desc = ConnectorDescription {
                        connector_id: bid.clone(),
                        connector_version: "1.0.0".to_owned(),
                        ngc_version: "gap/0.1".to_owned(),
                        protocol: ProtoProtocol::Grpc as i32,
                        spec_hash: "64".repeat(32),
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
                                name: "getBatchItems".to_owned(),
                                kind: OpKind::Query as i32,
                                description: "getBatchItems".to_owned(),
                                side_effect_hint: SideEffectHint::SeNone as i32,
                                idempotent_hint: true,
                                cost_weight: 1,
                                ..OperationDescriptor::default()
                            },
                            OperationDescriptor {
                                name: "chargeCard".to_owned(),
                                kind: OpKind::Mutation as i32,
                                description: "chargeCard".to_owned(),
                                side_effect_hint: SideEffectHint::SeIrreversible as i32,
                                idempotent_hint: false,
                                compensation_operation: "refundCard".to_owned(),
                                cost_weight: 1,
                                ..OperationDescriptor::default()
                            },
                            OperationDescriptor {
                                name: "refundCard".to_owned(),
                                kind: OpKind::Mutation as i32,
                                description: "refundCard".to_owned(),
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
                        .on_query(move |_, _| {
                            q_calls.fetch_add(1, Ordering::SeqCst);
                            let row = json!({ "items": [false, false] });
                            Ok(Box::pin(stream::iter(vec![
                                Ok(QueryResponse {
                                    chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                        foreach_index: 0,
                                        rows: vec![json_map_to_prost_struct(
                                            row.as_object().unwrap(),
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
type SecretOrder { id: ID! note: String! @pii(kind: "NOTE") }
type Query {
secretOrders: [SecretOrder!]! @auth(policy: "secret")
}
"#;
                    let desc = ConnectorDescription {
                        connector_id: bid.clone(),
                        connector_version: "1.0.0".to_owned(),
                        ngc_version: "gap/0.1".to_owned(),
                        protocol: ProtoProtocol::Grpc as i32,
                        spec_hash: "65".repeat(32),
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
                            let row = json!({ "id": "sec-1", "note": "secret" });
                            Ok(Box::pin(stream::iter(vec![
                                Ok(QueryResponse {
                                    chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                        foreach_index: 0,
                                        rows: vec![json_map_to_prost_struct(
                                            row.as_object().unwrap(),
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
            "info": { "title": "R22 P2 Bug3", "version": "1.0.0" },
            "paths": {}
        }))
        .unwrap(),
    )
    .unwrap();
    let pol_dir = setup_policies(
        dir.path(),
        Some(
            r#"
@id("permit-operator-discover-t2")
permit (
principal == Principal::"operator",
action == Action::"Discover",
resource
) when {
principal.tenant == resource.tenant
};
@id("permit-operator-execute-t2")
permit (
principal == Principal::"operator",
action == Action::"Execute",
resource
) when {
principal.tenant == resource.tenant &&
resource.branch == "untrusted"
};
"#,
        ),
    );
    let sqlite_path = dir.path().join("state/gap.db");
    let hash_op = hex_encode(&blake3_hash(b"key-operator"));
    let hash_ap = hex_encode(&blake3_hash(b"key-approver"));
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
scopes = ["read:all", "mutate:run", "tasks:write"]
[[api_keys]]
id = "approver"
key_hash = "{hash_ap}"
tenant = "acme"
scopes = ["read:all", "mutate:run", "approve:decide"]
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
    let asm = assemble(
        &sf,
        &R22PipelineSuspendFactory {
            q_calls: Arc::clone(&q_calls),
            m_calls: Arc::clone(&m_calls),
            t2_calls: Arc::clone(&t2_calls),
        },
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

    let assert_no_t2_prov_vc = |body: &Value, raw: &str, label: &str| {
        let prov = body["extensions"]["gap"]["provenance"]
            .as_array()
            .unwrap_or_else(|| panic!("{label} missing provenance: {raw}"));
        assert!(
            prov.iter().any(|p| p["operation"] == "shop.getBatchItems"),
            "{label} executed s0 must remain in provenance: {raw}"
        );
        assert!(
            !prov
                .iter()
                .any(|p| p["operation"] == "untrusted.secretOrders" || p["stepId"] == "s1"),
            "{label} provenance must exclude unexecuted T2 step s1: {raw}"
        );
        let rcp = &body["extensions"]["gap"]["receipt"];
        let ver = verify_execution_receipt_json(
            &serde_json::to_string(rcp).unwrap(),
            &vk,
            &ReceiptVerifyOptions::default(),
        )
        .unwrap_or_else(|e| panic!("{label} receipt verify ({e}): {raw}"));
        assert!(
            !ver.receipt
                .credential_subject
                .branches
                .iter()
                .any(|b| b.operation_id == "untrusted.secretOrders"),
            "{label} VC branches must exclude unexecuted T2 step s1: {rcp:?}"
        );
        let ts = ver
            .receipt
            .credential_subject
            .taint_summary
            .unwrap_or_else(|| panic!("{label} missing taintSummary"));
        assert!(
            !ts.untrusted_input && !ts.sensitive_access,
            "{label} taintSummary must have untrustedInput=false & sensitiveAccess=false: {ts:?}"
        );
    };

    let pipeline_query = r#"mutation {
        gap {
            runPipeline(input: {
                steps: [
                    { id: "s0", gapql: "query { getBatchItems { items } }" }
                    {
                        id: "s1"
                        dependsOn: ["s0"]
                        bindings: [{ fromStep: "s0", path: "/getBatchItems/items/[*]", toVar: "useSecret", mode: FOREACH_ITEM }]
                        gapql: "query($useSecret: Boolean = false) { secretOrders @include(if: $useSecret) { id note } }"
                    }
                    {
                        id: "s2"
                        dependsOn: ["s1"]
                        gapql: "mutation { chargeCard(amount: 10) { id ok } }"
                    }
                ]
            }) {
                taskId
                state
                pendingApproval { id action sideEffect }
            }
        }
    }"#;

    // 1. `runPipeline` with prior `FOREACH_ITEM` all-false `@include` -> `INPUT_REQUIRED` -> `decideApproval(DENY)`.
    t2_calls.store(0, Ordering::SeqCst);
    m_calls.store(0, Ordering::SeqCst);
    let (st_rp1, b_rp1, raw_rp1) =
        post_graphql(&app, "key-operator", json!({ "query": pipeline_query })).await;
    assert_eq!(st_rp1, StatusCode::OK, "rp1: {raw_rp1}");
    assert_eq!(
        b_rp1["data"]["gap"]["runPipeline"]["state"], "INPUT_REQUIRED",
        "{raw_rp1}"
    );
    let tid_1 = b_rp1["data"]["gap"]["runPipeline"]["taskId"]
        .as_str()
        .unwrap()
        .to_owned();
    let aid_1 = b_rp1["data"]["gap"]["runPipeline"]["pendingApproval"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let (st_dec1, b_dec1, raw_dec1) = post_graphql(
        &app,
        "key-approver",
        json!({
            "query": format!(r#"mutation {{ gap {{ decideApproval(taskId: "{tid_1}", approvalId: "{aid_1}", decision: DENY, note: "deny-all-false") {{ id state }} }} }}"#),
            "extensions": { "gap": { "features": ["executionReceipt"] } }
        }),
    )
    .await;
    assert_eq!(st_dec1, StatusCode::OK, "dec1: {raw_dec1}");
    assert_eq!(b_dec1["data"]["gap"]["decideApproval"]["state"], "REJECTED");
    assert_eq!(t2_calls.load(Ordering::SeqCst), 0);
    assert_eq!(m_calls.load(Ordering::SeqCst), 0);
    assert_no_t2_prov_vc(&b_dec1, &raw_dec1, "decideApproval(DENY)");

    // 2. `runPipeline` with prior `FOREACH_ITEM` all-false `@include` -> `INPUT_REQUIRED` -> `cancelTask`.
    t2_calls.store(0, Ordering::SeqCst);
    m_calls.store(0, Ordering::SeqCst);
    let (st_rp2, b_rp2, raw_rp2) =
        post_graphql(&app, "key-operator", json!({ "query": pipeline_query })).await;
    assert_eq!(st_rp2, StatusCode::OK, "rp2: {raw_rp2}");
    let tid_2 = b_rp2["data"]["gap"]["runPipeline"]["taskId"]
        .as_str()
        .unwrap()
        .to_owned();

    let (st_can2, b_can2, raw_can2) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": format!(r#"mutation {{ gap {{ cancelTask(id: "{tid_2}", reason: "cancel-all-false") {{ id state }} }} }}"#),
            "extensions": { "gap": { "features": ["executionReceipt"] } }
        }),
    )
    .await;
    assert_eq!(st_can2, StatusCode::OK, "cancel2: {raw_can2}");
    assert_eq!(b_can2["data"]["gap"]["cancelTask"]["state"], "CANCELED");
    assert_eq!(t2_calls.load(Ordering::SeqCst), 0);
    assert_eq!(m_calls.load(Ordering::SeqCst), 0);
    assert_no_t2_prov_vc(&b_can2, &raw_can2, "cancelTask");

    // 3. `runPipeline` with prior `FOREACH_ITEM` all-false `@include` -> `INPUT_REQUIRED` -> expired approval.
    t2_calls.store(0, Ordering::SeqCst);
    m_calls.store(0, Ordering::SeqCst);
    let (st_rp3, b_rp3, raw_rp3) =
        post_graphql(&app, "key-operator", json!({ "query": pipeline_query })).await;
    assert_eq!(st_rp3, StatusCode::OK, "rp3: {raw_rp3}");
    let tid_3 = b_rp3["data"]["gap"]["runPipeline"]["taskId"]
        .as_str()
        .unwrap()
        .to_owned();
    let aid_3 = b_rp3["data"]["gap"]["runPipeline"]["pendingApproval"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    {
        use gap_core::ids::TenantId;
        use gap_store::tasks::{TaskStatus, TaskStore as _, TaskTransitionRequest};
        let store = gap_store::tasks::SqliteTaskStore::open(dir.path().join("state/tasks.db"))
            .expect("open tasks.db");
        let tid: gap_core::ids::TaskId = tid_3.parse().expect("parse tid_3");
        let scope = TenantId::new("acme").unwrap().scope();
        let rec = store.get_task(&scope, tid).unwrap().unwrap();
        let mut payload: Value = serde_json::from_str(&rec.payload_json).unwrap();
        if let Some(obj) = payload.as_object_mut() {
            if obj.contains_key("expires_at") {
                obj.insert(
                    "expires_at".to_owned(),
                    Value::String("1970-01-01T00:00:01Z".to_owned()),
                );
            }
            if let Some(pa) = obj
                .get_mut("pending_approval")
                .and_then(Value::as_object_mut)
            {
                pa.insert(
                    "expires_at".to_owned(),
                    Value::String("1970-01-01T00:00:01Z".to_owned()),
                );
            }
        }
        let updated_json = serde_json::to_string(&payload).unwrap();
        let now = gap_core::clock::Timestamp::from_unix_millis(1_700_000_000_000).unwrap();
        store
            .transition_task(
                &scope,
                &TaskTransitionRequest {
                    task_id: tid,
                    to_status: TaskStatus::Working,
                    payload_json: Some(updated_json.clone()),
                    lease_owner: Some(None),
                    lease_expires_at: Some(None),
                    event_payload_json: r#"{"phase":"test-expire-step1"}"#.to_owned(),
                    now,
                },
            )
            .expect("InputRequired -> Working");
        store
            .transition_task(
                &scope,
                &TaskTransitionRequest {
                    task_id: tid,
                    to_status: TaskStatus::InputRequired,
                    payload_json: Some(updated_json),
                    lease_owner: Some(None),
                    lease_expires_at: Some(None),
                    event_payload_json: r#"{"phase":"test-expire-step2"}"#.to_owned(),
                    now,
                },
            )
            .expect("Working -> InputRequired");
    }
    let (st_exp3, b_exp3, raw_exp3) = post_graphql(
        &app,
        "key-approver",
        json!({
            "query": format!(r#"mutation {{ gap {{ decideApproval(taskId: "{tid_3}", approvalId: "{aid_3}", decision: APPROVE) {{ id state }} }} }}"#),
            "extensions": { "gap": { "features": ["executionReceipt"] } }
        }),
    )
    .await;
    assert_eq!(st_exp3, StatusCode::OK, "exp3: {raw_exp3}");
    assert_eq!(b_exp3["data"]["gap"]["decideApproval"]["state"], "REJECTED");
    assert_eq!(t2_calls.load(Ordering::SeqCst), 0);
    assert_eq!(m_calls.load(Ordering::SeqCst), 0);
    assert_no_t2_prov_vc(&b_exp3, &raw_exp3, "expired decideApproval");
}

// spec: FLOW-003, FLOW-006, FLOW-008, REC-009, INV-15
#[tokio::test]
async fn r23_p2_bug1_submit_task_reload_preserves_false_and_partial_foreach_runtime_provenance_and_vc()
 {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    #[derive(Clone)]
    struct R23ReloadFactory {
        q_calls: Arc<AtomicUsize>,
        t2_calls: Arc<AtomicUsize>,
        emit_true_second: Arc<AtomicBool>,
    }

    impl BranchFactory for R23ReloadFactory {
        fn build_branch<'a>(
            &'a self,
            _server_file: &'a ServerFile,
            _branch_index: usize,
            branch: &'a gap_core::config::BranchSpec,
            _branch_uid: BranchUid,
        ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
            let bid = branch.id.as_str().to_owned();
            let q_calls = Arc::clone(&self.q_calls);
            let t2_calls = Arc::clone(&self.t2_calls);
            let emit_true_second = Arc::clone(&self.emit_true_second);
            Box::pin(async move {
                if bid == "shop" {
                    let sdl = r#"
type BatchItems { items: [Boolean!]! }
type Query {
getBatchItems: BatchItems! @cost(weight: 1)
}
"#;
                    let desc = ConnectorDescription {
                        connector_id: bid.clone(),
                        connector_version: "1.0.0".to_owned(),
                        ngc_version: "gap/0.1".to_owned(),
                        protocol: ProtoProtocol::Grpc as i32,
                        spec_hash: "71".repeat(32),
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
                            name: "getBatchItems".to_owned(),
                            kind: OpKind::Query as i32,
                            description: "getBatchItems".to_owned(),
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
                            q_calls.fetch_add(1, Ordering::SeqCst);
                            let second = emit_true_second.load(Ordering::SeqCst);
                            let row = json!({ "items": [false, second] });
                            Ok(Box::pin(stream::iter(vec![
                                Ok(QueryResponse {
                                    chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                        foreach_index: 0,
                                        rows: vec![json_map_to_prost_struct(
                                            row.as_object().unwrap(),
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
                } else {
                    let sdl = r#"
type SecretOrder { id: ID! note: String! @pii(kind: "NOTE") }
type Query {
secretOrders: [SecretOrder!]! @auth(policy: "secret")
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
                            let row = json!({ "id": "sec-1", "note": "secret" });
                            Ok(Box::pin(stream::iter(vec![
                                Ok(QueryResponse {
                                    chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                        foreach_index: 0,
                                        rows: vec![json_map_to_prost_struct(
                                            row.as_object().unwrap(),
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
            "info": { "title": "R23 P2 Bug1", "version": "1.0.0" },
            "paths": {}
        }))
        .unwrap(),
    )
    .unwrap();
    let pol_dir = setup_policies(
        dir.path(),
        Some(
            r#"
@id("permit-operator-discover-all")
permit (
principal == Principal::"operator",
action == Action::"Discover",
resource
) when {
principal.tenant == resource.tenant
};
@id("permit-operator-execute-t2")
permit (
principal == Principal::"operator",
action == Action::"Execute",
resource
) when {
principal.tenant == resource.tenant &&
resource.branch == "untrusted"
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
scopes = ["read:all", "mutate:run", "tasks:write"]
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
    let t2_calls = Arc::new(AtomicUsize::new(0));
    let emit_true_second = Arc::new(AtomicBool::new(false));
    let factory = R23ReloadFactory {
        q_calls: Arc::clone(&q_calls),
        t2_calls: Arc::clone(&t2_calls),
        emit_true_second: Arc::clone(&emit_true_second),
    };

    let asm1 = assemble(&sf, &factory).await.unwrap();
    let app1 = gap_transport::router(Arc::clone(&asm1.app_state));

    let submit_query = r#"mutation {
        gap {
            submitTask(input: {
                strategy: DAG
                steps: [
                    { id: "s0", gapql: "query { getBatchItems { items } }" }
                    {
                        id: "s1"
                        dependsOn: ["s0"]
                        bindings: [{ fromStep: "s0", path: "/getBatchItems/items/[*]", toVar: "useSecret", mode: FOREACH_ITEM }]
                        gapql: "query($useSecret: Boolean = false) { secretOrders @include(if: $useSecret) { id note } }"
                    }
                ]
            }) { id state }
        }
    }"#;

    let poll_completed = |app: axum::Router, tid: String| async move {
        for _ in 0..80 {
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            let (st, body, raw) = post_graphql(
                &app,
                "key-operator",
                json!({
                    "query": format!(r#"{{ gap {{ task(id: "{tid}") {{ id state steps {{ id state }} }} }} }}"#),
                    "extensions": { "gap": { "features": ["executionReceipt"] } }
                }),
            )
            .await;
            assert_eq!(st, StatusCode::OK, "poll: {raw}");
            if body["data"]["gap"]["task"]["state"] == "COMPLETED" {
                return (body, raw);
            }
        }
        panic!("task {tid} did not complete in time");
    };

    // Case 1: all-false non-empty batch `[false, false]` -> T2 unexecuted live AND after fresh SQLite reload.
    let (st_sub1, b_sub1, raw_sub1) =
        post_graphql(&app1, "key-operator", json!({ "query": submit_query })).await;
    assert_eq!(st_sub1, StatusCode::OK, "sub1: {raw_sub1}");
    let tid1 = b_sub1["data"]["gap"]["submitTask"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let (b_live1, raw_live1) = poll_completed(app1.clone(), tid1.clone()).await;
    assert_eq!(t2_calls.load(Ordering::SeqCst), 0);

    let check_false_batch = |body: &Value, raw: &str, vk: &_, label: &str| {
        let prov = body["extensions"]["gap"]["provenance"]
            .as_array()
            .unwrap_or_else(|| panic!("{label} missing provenance: {raw}"));
        assert!(
            prov.iter().any(|p| p["operation"] == "shop.getBatchItems"),
            "{label} must preserve s0 in provenance: {raw}"
        );
        assert!(
            !prov
                .iter()
                .any(|p| p["operation"] == "untrusted.secretOrders" || p["stepId"] == "s1"),
            "{label} provenance must exclude unexecuted T2 step s1: {raw}"
        );
        let rcp = &body["extensions"]["gap"]["receipt"];
        let ver = verify_execution_receipt_json(
            &serde_json::to_string(rcp).unwrap(),
            vk,
            &ReceiptVerifyOptions::default(),
        )
        .unwrap_or_else(|e| panic!("{label} receipt verify ({e}): {raw}"));
        assert!(
            !ver.receipt
                .credential_subject
                .branches
                .iter()
                .any(|b| b.operation_id == "untrusted.secretOrders"),
            "{label} VC branches must exclude unexecuted T2 step s1: {rcp:?}"
        );
        let ts = ver
            .receipt
            .credential_subject
            .taint_summary
            .unwrap_or_else(|| panic!("{label} missing taintSummary"));
        assert!(
            !ts.untrusted_input && !ts.sensitive_access && !ts.side_effect,
            "{label} taintSummary must be clean: {ts:?}"
        );
    };

    let vk1 = asm1
        .app_state
        .receipt_config
        .signing_key
        .as_ref()
        .unwrap()
        .verifying_key()
        .unwrap();
    check_false_batch(&b_live1, &raw_live1, &vk1, "live false_batch");

    // Positive control `[false, true]` on asm1 BEFORE reload so both cases survive SQLite reload.
    emit_true_second.store(true, Ordering::SeqCst);
    let (st_sub2, b_sub2, raw_sub2) =
        post_graphql(&app1, "key-operator", json!({ "query": submit_query })).await;
    assert_eq!(st_sub2, StatusCode::OK, "sub2: {raw_sub2}");
    let tid2 = b_sub2["data"]["gap"]["submitTask"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let _ = poll_completed(app1, tid2.clone()).await;
    assert_eq!(t2_calls.load(Ordering::SeqCst), 1);

    drop(asm1);

    // Fresh assemble() on the SAME SQLite DB (empty in-memory TaskStepRuntimeTracker).
    let asm2 = assemble(&sf, &factory).await.unwrap();
    let app2 = gap_transport::router(Arc::clone(&asm2.app_state));
    let vk2 = asm2
        .app_state
        .receipt_config
        .signing_key
        .as_ref()
        .unwrap()
        .verifying_key()
        .unwrap();

    let (st_rel1, b_rel1, raw_rel1) = post_graphql(
        &app2,
        "key-operator",
        json!({
            "query": format!(r#"{{ gap {{ task(id: "{tid1}") {{ id state steps {{ id state }} }} }} }}"#),
            "extensions": { "gap": { "features": ["executionReceipt"] } }
        }),
    )
    .await;
    assert_eq!(st_rel1, StatusCode::OK, "reload1: {raw_rel1}");
    check_false_batch(&b_rel1, &raw_rel1, &vk2, "reloaded false_batch");

    let (st_rel2, b_rel2, raw_rel2) = post_graphql(
        &app2,
        "key-operator",
        json!({
            "query": format!(r#"{{ gap {{ task(id: "{tid2}") {{ id state steps {{ id state }} }} }} }}"#),
            "extensions": { "gap": { "features": ["executionReceipt"] } }
        }),
    )
    .await;
    assert_eq!(st_rel2, StatusCode::OK, "reload2: {raw_rel2}");
    let prov2 = b_rel2["extensions"]["gap"]["provenance"]
        .as_array()
        .unwrap();
    assert!(
        prov2
            .iter()
            .any(|p| p["operation"] == "untrusted.secretOrders"),
        "reloaded partial_true must retain executed T2 provenance: {raw_rel2}"
    );
    let ver2 = verify_execution_receipt_json(
        &serde_json::to_string(&b_rel2["extensions"]["gap"]["receipt"]).unwrap(),
        &vk2,
        &ReceiptVerifyOptions::default(),
    )
    .unwrap();
    assert!(
        ver2.receipt
            .credential_subject
            .branches
            .iter()
            .any(|b| b.operation_id == "untrusted.secretOrders"),
        "reloaded partial_true VC branches must retain executed T2 branch"
    );
    assert!(
        ver2.receipt
            .credential_subject
            .taint_summary
            .unwrap()
            .untrusted_input,
        "reloaded partial_true taintSummary.untrustedInput must be true"
    );
}

// spec: FLOW-006, FLOW-008, FLOW-011, REC-009, SEC-083
#[tokio::test]
async fn r23_p2_bug2_run_pipeline_multiwave_false_foreach_t2_allows_t0_saga_rollback_and_does_not_poison_session()
 {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    #[derive(Clone)]
    struct R23MultiwaveSagaFactory {
        q_calls: Arc<AtomicUsize>,
        m_calls: Arc<AtomicUsize>,
        comp_calls: Arc<AtomicUsize>,
        t2_calls: Arc<AtomicUsize>,
        include_true: Arc<AtomicBool>,
    }

    impl BranchFactory for R23MultiwaveSagaFactory {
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
            let comp_calls = Arc::clone(&self.comp_calls);
            let t2_calls = Arc::clone(&self.t2_calls);
            let include_true = Arc::clone(&self.include_true);
            Box::pin(async move {
                if bid == "shop" {
                    let sdl = r#"
type BatchItems { items: [Boolean!]! }
type MutAck { id: ID! ok: Boolean! }
type Query {
getBatchItems: BatchItems! @cost(weight: 1)
}
type Mutation {
chargeCard(amount: Int!): MutAck! @sideEffect(level: REVERSIBLE) @compensate(with: "refundCard")
refundCard(compensationToken: String): Boolean! @sideEffect(level: NONE)
deleteSafe(id: ID!): MutAck! @sideEffect(level: IRREVERSIBLE) @compensate(with: "refundCard")
}
"#;
                    let desc = ConnectorDescription {
                        connector_id: bid.clone(),
                        connector_version: "1.0.0".to_owned(),
                        ngc_version: "gap/0.1".to_owned(),
                        protocol: ProtoProtocol::Grpc as i32,
                        spec_hash: "73".repeat(32),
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
                                name: "getBatchItems".to_owned(),
                                kind: OpKind::Query as i32,
                                description: "getBatchItems".to_owned(),
                                side_effect_hint: SideEffectHint::SeNone as i32,
                                idempotent_hint: true,
                                cost_weight: 1,
                                ..OperationDescriptor::default()
                            },
                            OperationDescriptor {
                                name: "chargeCard".to_owned(),
                                kind: OpKind::Mutation as i32,
                                description: "chargeCard".to_owned(),
                                side_effect_hint: SideEffectHint::SeReversible as i32,
                                idempotent_hint: false,
                                compensation_operation: "refundCard".to_owned(),
                                cost_weight: 1,
                                ..OperationDescriptor::default()
                            },
                            OperationDescriptor {
                                name: "refundCard".to_owned(),
                                kind: OpKind::Mutation as i32,
                                description: "refundCard".to_owned(),
                                side_effect_hint: SideEffectHint::SeNone as i32,
                                idempotent_hint: true,
                                cost_weight: 1,
                                ..OperationDescriptor::default()
                            },
                            OperationDescriptor {
                                name: "deleteSafe".to_owned(),
                                kind: OpKind::Mutation as i32,
                                description: "deleteSafe".to_owned(),
                                side_effect_hint: SideEffectHint::SeIrreversible as i32,
                                idempotent_hint: false,
                                compensation_operation: "refundCard".to_owned(),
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
                        .on_query(move |_, _| {
                            q_calls.fetch_add(1, Ordering::SeqCst);
                            let items = if include_true.load(Ordering::SeqCst) {
                                json!([false, true])
                            } else {
                                json!([false, false])
                            };
                            let row = json!({ "items": items });
                            Ok(Box::pin(stream::iter(vec![
                                Ok(QueryResponse {
                                    chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                        foreach_index: 0,
                                        rows: vec![json_map_to_prost_struct(
                                            row.as_object().unwrap(),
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
                        })
                        .on_mutate(move |req, _| {
                            if req.operation.ends_with("refundCard") {
                                comp_calls.fetch_add(1, Ordering::SeqCst);
                                let res = Value::Bool(true);
                                let mut m = serde_json::Map::new();
                                m.insert("refundCard".to_owned(), res);
                                return Ok(MutateResponse {
                                    outcome: MutationOutcome::OutcomeApplied as i32,
                                    was_replayed: false,
                                    result: Some(json_map_to_prost_struct(&m)),
                                    dry_run_report: None,
                                    compensation_token: String::new(),
                                    error: None,
                                });
                            }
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
type SecretOrder { id: ID! note: String! @pii(kind: "NOTE") }
type Query {
secretOrders: [SecretOrder!]! @auth(policy: "secret")
}
"#;
                    let desc = ConnectorDescription {
                        connector_id: bid.clone(),
                        connector_version: "1.0.0".to_owned(),
                        ngc_version: "gap/0.1".to_owned(),
                        protocol: ProtoProtocol::Grpc as i32,
                        spec_hash: "74".repeat(32),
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
                            let row = json!({ "id": "sec-1", "note": "secret" });
                            Ok(Box::pin(stream::iter(vec![
                                Ok(QueryResponse {
                                    chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                        foreach_index: 0,
                                        rows: vec![json_map_to_prost_struct(
                                            row.as_object().unwrap(),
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
            "info": { "title": "R23 P2 Bug2", "version": "1.0.0" },
            "paths": {}
        }))
        .unwrap(),
    )
    .unwrap();
    let pol_dir = setup_policies(
        dir.path(),
        Some(
            r#"
@id("permit-operator-discover-all")
permit (
principal == Principal::"operator",
action == Action::"Discover",
resource
) when {
principal.tenant == resource.tenant
};
@id("permit-operator-execute-t2")
permit (
principal == Principal::"operator",
action == Action::"Execute",
resource
) when {
principal.tenant == resource.tenant &&
resource.branch == "untrusted"
};
"#,
        ),
    );
    let sqlite_path = dir.path().join("state/gap.db");
    let hash_op = hex_encode(&blake3_hash(b"key-operator"));
    let hash_ap = hex_encode(&blake3_hash(b"key-approver"));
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
scopes = ["read:all", "mutate:run", "tasks:write"]
[[api_keys]]
id = "approver"
key_hash = "{hash_ap}"
tenant = "acme"
scopes = ["read:all", "mutate:run", "approve:decide"]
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
    let comp_calls = Arc::new(AtomicUsize::new(0));
    let t2_calls = Arc::new(AtomicUsize::new(0));
    let include_true = Arc::new(AtomicBool::new(false));
    let asm = assemble(
        &sf,
        &R23MultiwaveSagaFactory {
            q_calls: Arc::clone(&q_calls),
            m_calls: Arc::clone(&m_calls),
            comp_calls: Arc::clone(&comp_calls),
            t2_calls: Arc::clone(&t2_calls),
            include_true: Arc::clone(&include_true),
        },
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

    let dep_pipeline_query = r#"mutation {
        gap {
            runPipeline(input: {
                saga: true
                steps: [
                    { id: "s0", gapql: "query { getBatchItems { items } }" }
                    {
                        id: "s1"
                        dependsOn: ["s0"]
                        bindings: [{ fromStep: "s0", path: "/getBatchItems/items/[*]", toVar: "useSecret", mode: FOREACH_ITEM }]
                        gapql: "query($useSecret: Boolean = false) { secretOrders @include(if: $useSecret) { id note } }"
                    }
                    {
                        id: "s2"
                        dependsOn: ["s1"]
                        gapql: "mutation { chargeCard(amount: 42) { id ok } }"
                    }
                    {
                        id: "s3"
                        dependsOn: ["s2"]
                        bindings: [{ fromStep: "s2", path: "/chargeCard/id", toVar: "oid", mode: VALUE }]
                        gapql: "mutation($oid: ID!) { deleteSafe(id: $oid) { id ok } }"
                    }
                ]
            }) {
                taskId
                state
                pendingApproval { id action }
            }
        }
    }"#;

    let par_pipeline_query = r#"mutation {
        gap {
            runPipeline(input: {
                saga: true
                steps: [
                    { id: "s0", gapql: "query { getBatchItems { items } }" }
                    {
                        id: "s1"
                        dependsOn: ["s0"]
                        bindings: [{ fromStep: "s0", path: "/getBatchItems/items/[*]", toVar: "useSecret", mode: FOREACH_ITEM }]
                        gapql: "query($useSecret: Boolean = false) { secretOrders @include(if: $useSecret) { id note } }"
                    }
                    {
                        id: "s2"
                        dependsOn: ["s0"]
                        gapql: "mutation { chargeCard(amount: 42) { id ok } }"
                    }
                    {
                        id: "s3"
                        dependsOn: ["s2"]
                        bindings: [{ fromStep: "s2", path: "/chargeCard/id", toVar: "oid", mode: VALUE }]
                        gapql: "mutation($oid: ID!) { deleteSafe(id: $oid) { id ok } }"
                    }
                ]
            }) {
                taskId
                state
                pendingApproval { id action }
            }
        }
    }"#;

    let assert_clean_rollback_and_session =
        |body: &Value, raw: &str, expected_state: &str, label: &str, path_key: &str| {
            assert_eq!(
                body["data"]["gap"][path_key]["state"], expected_state,
                "{label}: {raw}"
            );
            let rcp = &body["extensions"]["gap"]["receipt"];
            let ver = verify_execution_receipt_json(
                &serde_json::to_string(rcp).unwrap(),
                &vk,
                &ReceiptVerifyOptions::default(),
            )
            .unwrap_or_else(|e| panic!("{label} receipt verify ({e}): {raw}"));
            assert!(
                !ver.receipt
                    .credential_subject
                    .branches
                    .iter()
                    .any(|b| b.operation_id == "untrusted.secretOrders"),
                "{label} VC branches must exclude unexecuted T2: {rcp:?}"
            );
            let ts = ver
                .receipt
                .credential_subject
                .taint_summary
                .unwrap_or_else(|| panic!("{label} missing taintSummary"));
            assert!(
                !ts.untrusted_input && !ts.sensitive_access && ts.side_effect,
                "{label} taintSummary must have untrustedInput=false, sensitiveAccess=false, sideEffect=true: {ts:?}"
            );
        };

    let assert_session_not_poisoned = |app: axum::Router, label: &'static str| async move {
        let (st, body, raw) = post_graphql(
            &app,
            "key-operator",
            json!({
                "query": r#"mutation { gap { runPipeline(input: { steps: [{ id: "chk", gapql: "mutation { refundCard(compensationToken: \"tok-ok\") }" }] }) { taskId state } } }"#,
            }),
        )
        .await;
        assert_eq!(
            st,
            StatusCode::OK,
            "{label} follow-up must not be 403-poisoned: {raw}"
        );
        assert_eq!(
            body["data"]["gap"]["runPipeline"]["state"], "COMPLETED",
            "{label} follow-up T0/NONE mutation must complete cleanly: {raw}"
        );
    };

    // SUBCASE 3A: dependent s2 on all-false T2 s1 -> decideApproval(DENY) rolls back cleanly.
    m_calls.store(0, Ordering::SeqCst);
    comp_calls.store(0, Ordering::SeqCst);
    t2_calls.store(0, Ordering::SeqCst);
    let (st_a, b_a, raw_a) =
        post_graphql(&app, "key-operator", json!({ "query": dep_pipeline_query })).await;
    assert_eq!(st_a, StatusCode::OK, "3A submit: {raw_a}");
    assert_eq!(t2_calls.load(Ordering::SeqCst), 0, "3A raw_a: {raw_a}");
    assert_eq!(m_calls.load(Ordering::SeqCst), 1, "3A raw_a: {raw_a}");
    let tid_a = b_a["data"]["gap"]["runPipeline"]["taskId"]
        .as_str()
        .unwrap()
        .to_owned();
    let aid_a = b_a["data"]["gap"]["runPipeline"]["pendingApproval"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let (st_da, b_da, raw_da) = post_graphql(
        &app,
        "key-approver",
        json!({
            "query": format!(r#"mutation {{ gap {{ decideApproval(taskId: "{tid_a}", approvalId: "{aid_a}", decision: DENY) {{ id state error {{ code message }} }} }} }}"#),
            "extensions": { "gap": { "features": ["executionReceipt"] } }
        }),
    )
    .await;
    assert_eq!(st_da, StatusCode::OK, "3A deny: {raw_da}");
    assert_eq!(
        comp_calls.load(Ordering::SeqCst),
        1,
        "3A must run shop.refundCard"
    );
    assert_clean_rollback_and_session(&b_da, &raw_da, "REJECTED", "3A", "decideApproval");
    assert_session_not_poisoned(app.clone(), "3A").await;

    // SUBCASE 3B: dependent s2 on all-false T2 s1 -> cancelTask rolls back cleanly.
    m_calls.store(0, Ordering::SeqCst);
    comp_calls.store(0, Ordering::SeqCst);
    t2_calls.store(0, Ordering::SeqCst);
    let (st_b, b_b, raw_b) =
        post_graphql(&app, "key-operator", json!({ "query": dep_pipeline_query })).await;
    assert_eq!(st_b, StatusCode::OK, "3B submit: {raw_b}");
    assert_eq!(t2_calls.load(Ordering::SeqCst), 0, "3B raw_b: {raw_b}");
    assert_eq!(m_calls.load(Ordering::SeqCst), 1, "3B raw_b: {raw_b}");
    let tid_b = b_b["data"]["gap"]["runPipeline"]["taskId"]
        .as_str()
        .unwrap()
        .to_owned();
    let (st_cb, b_cb, raw_cb) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": format!(r#"mutation {{ gap {{ cancelTask(id: "{tid_b}") {{ id state error {{ code message }} }} }} }}"#),
            "extensions": { "gap": { "features": ["executionReceipt"] } }
        }),
    )
    .await;
    assert_eq!(st_cb, StatusCode::OK, "3B cancel: {raw_cb}");
    assert_eq!(
        comp_calls.load(Ordering::SeqCst),
        1,
        "3B must run shop.refundCard"
    );
    assert_clean_rollback_and_session(&b_cb, &raw_cb, "CANCELED", "3B", "cancelTask");
    assert_session_not_poisoned(app.clone(), "3B").await;

    // SUBCASE 3D: parallel s1 (all-false T2+@pii) & s2 (chargeCard) -> decideApproval(DENY) AND cancelTask.
    for use_cancel in [false, true] {
        m_calls.store(0, Ordering::SeqCst);
        comp_calls.store(0, Ordering::SeqCst);
        t2_calls.store(0, Ordering::SeqCst);
        let (st_d, b_d, raw_d) =
            post_graphql(&app, "key-operator", json!({ "query": par_pipeline_query })).await;
        assert_eq!(st_d, StatusCode::OK, "3D submit: {raw_d}");
        assert_eq!(t2_calls.load(Ordering::SeqCst), 0, "3D raw_d: {raw_d}");
        assert_eq!(m_calls.load(Ordering::SeqCst), 1, "3D raw_d: {raw_d}");
        let tid_d = b_d["data"]["gap"]["runPipeline"]["taskId"]
            .as_str()
            .unwrap()
            .to_owned();
        if use_cancel {
            let (st_cd, b_cd, raw_cd) = post_graphql(
                &app,
                "key-operator",
                json!({
                    "query": format!(r#"mutation {{ gap {{ cancelTask(id: "{tid_d}") {{ id state error {{ code message }} }} }} }}"#),
                    "extensions": { "gap": { "features": ["executionReceipt"] } }
                }),
            )
            .await;
            assert_eq!(st_cd, StatusCode::OK, "3D cancel: {raw_cd}");
            assert_eq!(
                comp_calls.load(Ordering::SeqCst),
                1,
                "3D cancel must refund"
            );
            assert_clean_rollback_and_session(
                &b_cd,
                &raw_cd,
                "CANCELED",
                "3D-cancel",
                "cancelTask",
            );
        } else {
            let aid_d = b_d["data"]["gap"]["runPipeline"]["pendingApproval"]["id"]
                .as_str()
                .unwrap()
                .to_owned();
            let (st_dd, b_dd, raw_dd) = post_graphql(
                &app,
                "key-approver",
                json!({
                    "query": format!(r#"mutation {{ gap {{ decideApproval(taskId: "{tid_d}", approvalId: "{aid_d}", decision: DENY) {{ id state error {{ code message }} }} }} }}"#),
                    "extensions": { "gap": { "features": ["executionReceipt"] } }
                }),
            )
            .await;
            assert_eq!(st_dd, StatusCode::OK, "3D deny: {raw_dd}");
            assert_eq!(comp_calls.load(Ordering::SeqCst), 1, "3D deny must refund");
            assert_clean_rollback_and_session(
                &b_dd,
                &raw_dd,
                "REJECTED",
                "3D-deny",
                "decideApproval",
            );
        }
        assert_session_not_poisoned(app.clone(), "3D").await;
    }

    // SUBCASE 3E: parallel s1 ([false, true] T2+@pii) & s2 (chargeCard REVERSIBLE) ->
    // s1 executes (t2_calls == 1) and s2 MUST pause with INPUT_REQUIRED BEFORE mutating (m_calls == 0).
    include_true.store(true, Ordering::SeqCst);
    m_calls.store(0, Ordering::SeqCst);
    comp_calls.store(0, Ordering::SeqCst);
    t2_calls.store(0, Ordering::SeqCst);
    let (st_e, b_e, raw_e) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": par_pipeline_query,
            "extensions": { "gap": { "features": ["executionReceipt"] } }
        }),
    )
    .await;
    assert_eq!(st_e, StatusCode::OK, "3E submit: {raw_e}");
    assert_eq!(
        b_e["data"]["gap"]["runPipeline"]["state"], "INPUT_REQUIRED",
        "3E must pause s2 for Rule-of-Two approval: {raw_e}"
    );
    assert_eq!(
        b_e["data"]["gap"]["runPipeline"]["pendingApproval"]["action"], "shop.chargeCard",
        "3E must suspend on s2 chargeCard, not reach s3: {raw_e}"
    );
    assert_eq!(
        t2_calls.load(Ordering::SeqCst),
        1,
        "3E must execute s1 on [false, true]: {raw_e}"
    );
    assert_eq!(
        m_calls.load(Ordering::SeqCst),
        0,
        "3E must block s2 chargeCard before mutating when s1 ran T2+@pii: {raw_e}"
    );
}

// spec: FLOW-007, SEC-021, SEC-023, TM-21, REC-001
#[tokio::test]
async fn r23_p2_bug3_submit_task_sequential_step0_rejects_forbidden_nonnull_join_before_s0_and_excludes_denied_nullable_join_provenance()
 {
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Clone)]
    struct R23JoinStepsFactory {
        shop_calls: Arc<AtomicUsize>,
        crm_calls: Arc<AtomicUsize>,
        erp_calls: Arc<AtomicUsize>,
    }

    impl BranchFactory for R23JoinStepsFactory {
        fn build_branch<'a>(
            &'a self,
            _server_file: &'a ServerFile,
            _branch_index: usize,
            branch: &'a gap_core::config::BranchSpec,
            _branch_uid: BranchUid,
        ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
            let bid = branch.id.as_str().to_owned();
            let shop_calls = Arc::clone(&self.shop_calls);
            let crm_calls = Arc::clone(&self.crm_calls);
            let erp_calls = Arc::clone(&self.erp_calls);
            Box::pin(async move {
                if bid == "shop" {
                    let sdl = r#"
type Order { id: ID! customerId: ID! }
type Query { orders: [Order!]! @cost(weight: 1) }
"#;
                    let desc = ConnectorDescription {
                        connector_id: bid.clone(),
                        connector_version: "1.0.0".to_owned(),
                        ngc_version: "gap/0.1".to_owned(),
                        protocol: ProtoProtocol::Grpc as i32,
                        spec_hash: "81".repeat(32),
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
                    let conn = MockConnector::new()
                        .on_describe(move |_, _| {
                            Ok(DescribeResponse {
                                description: Some(desc.clone()),
                                ..DescribeResponse::default()
                            })
                        })
                        .on_query(move |_, _| {
                            shop_calls.fetch_add(1, Ordering::SeqCst);
                            let row = json!({ "id": "ord-1", "customerId": "cust-1" });
                            Ok(Box::pin(stream::iter(vec![
                                Ok(QueryResponse {
                                    chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                        foreach_index: 0,
                                        rows: vec![json_map_to_prost_struct(
                                            row.as_object().unwrap(),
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
                } else if bid == "crm" {
                    let sdl = r#"
type Company { id: ID! title: String! }
type Customer {
id: ID!
companyId: ID!
company: Company @join(to: "erp.companyById", on: [{ from: "companyId", to: "id" }], cardinality: MANY_TO_ONE)
strictCompany: Company! @join(to: "erp.companyById", on: [{ from: "companyId", to: "id" }], cardinality: MANY_TO_ONE)
}
type Query {
custById(id: ID!): Customer @cost(weight: 1)
}
"#;
                    let desc = ConnectorDescription {
                        connector_id: bid.clone(),
                        connector_version: "1.0.0".to_owned(),
                        ngc_version: "gap/0.1".to_owned(),
                        protocol: ProtoProtocol::Grpc as i32,
                        spec_hash: "82".repeat(32),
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
                            name: "custById".to_owned(),
                            kind: OpKind::Query as i32,
                            description: "custById".to_owned(),
                            side_effect_hint: SideEffectHint::SeNone as i32,
                            idempotent_hint: true,
                            cost_weight: 1,
                            key_fields: vec!["id".to_owned()],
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
                            crm_calls.fetch_add(1, Ordering::SeqCst);
                            let row = json!({ "id": "cust-1", "companyId": "comp-1" });
                            Ok(Box::pin(stream::iter(vec![
                                Ok(QueryResponse {
                                    chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                        foreach_index: 0,
                                        rows: vec![json_map_to_prost_struct(
                                            row.as_object().unwrap(),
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
                } else {
                    let sdl = r#"
type Company { id: ID! title: String! }
type Query {
companyById(id: ID!): Company @cost(weight: 1)
}
"#;
                    let desc = ConnectorDescription {
                        connector_id: bid.clone(),
                        connector_version: "1.0.0".to_owned(),
                        ngc_version: "gap/0.1".to_owned(),
                        protocol: ProtoProtocol::Grpc as i32,
                        spec_hash: "83".repeat(32),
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
                            name: "companyById".to_owned(),
                            kind: OpKind::Query as i32,
                            description: "companyById".to_owned(),
                            side_effect_hint: SideEffectHint::SeNone as i32,
                            idempotent_hint: true,
                            cost_weight: 1,
                            key_fields: vec!["id".to_owned()],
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
                            erp_calls.fetch_add(1, Ordering::SeqCst);
                            let row = json!({ "id": "comp-1", "title": "Acme Corp" });
                            Ok(Box::pin(stream::iter(vec![
                                Ok(QueryResponse {
                                    chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                        foreach_index: 0,
                                        rows: vec![json_map_to_prost_struct(
                                            row.as_object().unwrap(),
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
            "info": { "title": "R23 P2 Bug3", "version": "1.0.0" },
            "paths": {}
        }))
        .unwrap(),
    )
    .unwrap();
    let pol_dir = setup_policies(
        dir.path(),
        Some(
            r#"
@id("permit-operator-discover")
permit (
principal == Principal::"operator",
action == Action::"Discover",
resource
) when {
principal.tenant == resource.tenant
};
@id("forbid-operator-erp-company")
forbid (
principal == Principal::"operator",
action == Action::"Execute",
resource == Operation::"erp.companyById"
);
@id("permit-adm1-adm2-joins")
permit (
principal,
action in [Action::"Discover", Action::"ProposeSource", Action::"DecideProposal", Action::"AdminSchema", Action::"AdminIngest"],
resource
) when {
(principal == Principal::"adm1" || principal == Principal::"adm2") &&
principal.tenant == resource.tenant
};
"#,
        ),
    );
    let sqlite_path = dir.path().join("state/gap.db");
    let hash_op = hex_encode(&blake3_hash(b"key-operator"));
    let hash_adm1 = hex_encode(&blake3_hash(b"key-adm1"));
    let hash_adm2 = hex_encode(&blake3_hash(b"key-adm2"));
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
scopes = ["read:all", "mutate:run", "tasks:write"]
[[api_keys]]
id = "adm1"
key_hash = "{hash_adm1}"
tenant = "acme"
scopes = ["admin", "read:all", "admin:ingest", "admin:schema", "tasks:decide"]
[[api_keys]]
id = "adm2"
key_hash = "{hash_adm2}"
tenant = "acme"
scopes = ["admin", "read:all", "admin:ingest", "admin:schema", "tasks:decide"]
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
id = "crm"
protocol = "openapi"
trust = "T0"
[branches.openapi]
spec = "shop.openapi.json"
base_url = "https://crm.mock.local"
[[branches]]
id = "erp"
protocol = "openapi"
trust = "T0"
[branches.openapi]
spec = "shop.openapi.json"
base_url = "https://erp.mock.local"
"#,
        sqlite_path.display(),
        pol_dir.display(),
    );
    let toml_path = dir.path().join("gap.toml");
    fs::write(&toml_path, toml).unwrap();
    let sf = ServerFile::load(&toml_path).unwrap();
    let shop_calls = Arc::new(AtomicUsize::new(0));
    let crm_calls = Arc::new(AtomicUsize::new(0));
    let erp_calls = Arc::new(AtomicUsize::new(0));
    let asm = assemble(
        &sf,
        &R23JoinStepsFactory {
            shop_calls: Arc::clone(&shop_calls),
            crm_calls: Arc::clone(&crm_calls),
            erp_calls: Arc::clone(&erp_calls),
        },
    )
    .await
    .unwrap();
    let app = gap_transport::router(Arc::clone(&asm.app_state));

    // Activate all @join edge proposals cleanly.
    let (st_p, b_p, raw_p) = post_graphql(
        &app,
        "key-adm1",
        json!({ "query": "{ gap { proposals { nodes { id status } } } }" }),
    )
    .await;
    assert_eq!(st_p, StatusCode::OK, "proposals: {raw_p}");
    for node in b_p["data"]["gap"]["proposals"]["nodes"].as_array().unwrap() {
        let pid = node["id"].as_str().unwrap();
        let (_, b1, _) = post_graphql(
            &app,
            "key-adm1",
            json!({
                "query": "mutation($id: ID!) { gap { decideProposal(id: $id, decision: APPROVE) { id status } } }",
                "variables": { "id": pid }
            }),
        )
        .await;
        if b1["data"]["gap"]["decideProposal"]["status"] != "ACTIVE" {
            let (_, b2, r2) = post_graphql(
                &app,
                "key-adm2",
                json!({
                    "query": "mutation($id: ID!) { gap { decideProposal(id: $id, decision: APPROVE) { id status } } }",
                    "variables": { "id": pid }
                }),
            )
            .await;
            assert_eq!(
                b2["data"]["gap"]["decideProposal"]["status"], "ACTIVE",
                "{r2}"
            );
        }
    }
    assert!(
        !asm.app_state.snapshot.pin().joins.all_edges().is_empty(),
        "join edges must be active"
    );
    shop_calls.store(0, Ordering::SeqCst);
    crm_calls.store(0, Ordering::SeqCst);
    erp_calls.store(0, Ordering::SeqCst);

    // Part A: SEQUENTIAL submitTask with allowed s0 and forbidden non-null nested @join in s1.
    // Step 0 authz MUST reject with 403 GAP_FORBIDDEN BEFORE s0 executes (shop_calls == 0).
    let q_nonnull = r#"mutation {
        gap {
            submitTask(input: {
                strategy: SEQUENTIAL
                steps: [
                    { id: "s0", gapql: "query { orders { id customerId } }" }
                    {
                        id: "s1"
                        dependsOn: ["s0"]
                        bindings: [{ fromStep: "s0", path: "/orders/0/customerId", toVar: "cid" }]
                        gapql: "query($cid: ID!) { custById(id: $cid) { id strictCompany { id title } } }"
                    }
                ]
            }) { id state }
        }
    }"#;
    let (st_nn, b_nn, raw_nn) =
        post_graphql(&app, "key-operator", json!({ "query": q_nonnull })).await;
    assert_eq!(
        st_nn,
        StatusCode::FORBIDDEN,
        "nonnull join s1 must 403 at Step 0: {raw_nn}"
    );
    assert_eq!(
        b_nn["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN",
        "{raw_nn}"
    );
    assert_eq!(
        shop_calls.load(Ordering::SeqCst),
        0,
        "s0 must NOT execute before s1 Step-0 authz fails"
    );
    assert_eq!(crm_calls.load(Ordering::SeqCst), 0);
    assert_eq!(erp_calls.load(Ordering::SeqCst), 0);
    assert!(
        b_nn["extensions"]["gap"]["provenance"].is_null(),
        "rejected submitTask must not emit unexecuted provenance: {raw_nn}"
    );

    // Part B: SEQUENTIAL submitTask with allowed s0 and forbidden nullable @join in s1.
    // Immediate submitTask provenance & polled task provenance must exclude erp.companyById.
    let q_nullable = r#"mutation {
        gap {
            submitTask(input: {
                strategy: SEQUENTIAL
                steps: [
                    { id: "s0", gapql: "query { orders { id customerId } }" }
                    {
                        id: "s1"
                        dependsOn: ["s0"]
                        bindings: [{ fromStep: "s0", path: "/orders/0/customerId", toVar: "cid" }]
                        gapql: "query($cid: ID!) { custById(id: $cid) { id company { id title } } }"
                    }
                ]
            }) { id state }
        }
    }"#;
    let (st_nu, b_nu, raw_nu) =
        post_graphql(&app, "key-operator", json!({ "query": q_nullable })).await;
    assert_eq!(st_nu, StatusCode::OK, "nullable join submitTask: {raw_nu}");
    let sub_prov = b_nu["extensions"]["gap"]["provenance"]
        .as_array()
        .unwrap_or_else(|| panic!("missing provenance: {raw_nu}"));
    assert!(
        !sub_prov.iter().any(|p| p["operation"] == "erp.companyById"),
        "submitTask provenance must exclude denied nullable @join erp.companyById: {raw_nu}"
    );
    let tid_nu = b_nu["data"]["gap"]["submitTask"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut completed_body = Value::Null;
    for _ in 0..80 {
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        let (st_t, b_t, raw_t) = post_graphql(
            &app,
            "key-operator",
            json!({ "query": format!(r#"{{ gap {{ task(id: "{tid_nu}") {{ id state }} }} }}"#) }),
        )
        .await;
        assert_eq!(st_t, StatusCode::OK, "poll: {raw_t}");
        if b_t["data"]["gap"]["task"]["state"] == "COMPLETED" {
            completed_body = b_t;
            break;
        }
    }
    assert_eq!(
        completed_body["data"]["gap"]["task"]["state"], "COMPLETED",
        "nullable join task must complete"
    );
    assert_eq!(shop_calls.load(Ordering::SeqCst), 1);
    assert_eq!(crm_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        erp_calls.load(Ordering::SeqCst),
        0,
        "denied nullable @join must not call erp"
    );
    let poll_prov = completed_body["extensions"]["gap"]["provenance"]
        .as_array()
        .unwrap();
    assert!(
        poll_prov.iter().any(|p| p["operation"] == "shop.orders")
            && poll_prov.iter().any(|p| p["operation"] == "crm.custById"),
        "polled provenance must retain executed branches: {completed_body}"
    );
    assert!(
        !poll_prov
            .iter()
            .any(|p| p["operation"] == "erp.companyById"),
        "polled provenance must exclude denied nullable @join erp.companyById: {completed_body}"
    );
}
