//! `tier5_r18_p2_regressions::r18_to_r20` adversarial regression tests.

use super::*;

// spec: REC-001, REC-006, REC-007, FLOW-001
#[tokio::test]
async fn r18_p2_bug1_mixed_query_pipeline_receipt_and_provenance_sync_and_async() {
    let mixed_query = json!({
        "query": r#"query {
            secretOrders { id }
            gap {
                pipeline(input: {
                    steps: [{ id: "s0", gapql: "{ orders { id } }" }]
                }) { state steps { id status data } }
            }
        }"#,
        "extensions": { "gap": { "features": ["executionReceipt"] } }
    });

    // 1. Sync read receipt mode (`sync_read_receipts = true`): signed VC + provenance must include both `shop.orders` and `untrusted.secretOrders`.
    let dir_sync = TempDir::new().unwrap();
    let (asm_sync, app_sync, q_sync, _, t2_sync) = build_r18_gateway(&dir_sync, true).await;
    let (st_sync, body_sync, raw_sync) =
        post_graphql(&app_sync, "key-operator", mixed_query.clone()).await;
    assert_eq!(st_sync, StatusCode::OK, "sync mixed query: {raw_sync}");
    assert_eq!(q_sync.load(Ordering::SeqCst), 1);
    assert_eq!(t2_sync.load(Ordering::SeqCst), 1);
    assert_eq!(
        body_sync["data"]["secretOrders"],
        json!([{ "id": "sec-1" }])
    );
    assert_eq!(
        body_sync["data"]["gap"]["pipeline"]["state"], "COMPLETED",
        "{raw_sync}"
    );

    let prov_sync = body_sync["extensions"]["gap"]["provenance"]
        .as_array()
        .expect("provenance array");
    assert!(
        prov_sync.iter().any(|p| {
            p["branch"] == "shop"
                && p["operation"] == "shop.orders"
                && p["stepId"] == "s0"
                && p["trust"] == "T0"
        }),
        "provenance must include shop.orders: {raw_sync}"
    );
    assert!(
        prov_sync.iter().any(|p| {
            p["branch"] == "untrusted"
                && p["operation"] == "untrusted.secretOrders"
                && p["trust"] == "T2"
        }),
        "provenance must include untrusted.secretOrders: {raw_sync}"
    );

    let rcp_sync = &body_sync["extensions"]["gap"]["receipt"];
    assert!(rcp_sync.is_object(), "expected sync receipt: {raw_sync}");
    let vk_sync = asm_sync
        .app_state
        .receipt_config
        .signing_key
        .as_ref()
        .unwrap()
        .verifying_key()
        .unwrap();
    let verified_sync = verify_execution_receipt_json(
        &serde_json::to_string(rcp_sync).unwrap(),
        &vk_sync,
        &ReceiptVerifyOptions::default(),
    )
    .expect("sync mixed query receipt must verify");
    let cs_sync = &verified_sync.receipt.credential_subject;
    assert!(
        cs_sync
            .branches
            .iter()
            .any(|b| b.branch_id == "shop" && b.operation_id == "shop.orders"),
        "sync receipt missing shop.orders: {rcp_sync}"
    );
    assert!(
        cs_sync.branches.iter().any(|b| {
            b.branch_id == "untrusted"
                && b.operation_id == "untrusted.secretOrders"
                && b.trust_tier == "T2"
        }),
        "sync receipt missing untrusted.secretOrders: {rcp_sync}"
    );
    let ts_sync = cs_sync.taint_summary.expect("taintSummary");
    assert!(
        ts_sync.untrusted_input,
        "expected untrustedInput=true: {rcp_sync}"
    );
    assert!(
        ts_sync.sensitive_access,
        "expected sensitiveAccess=true: {rcp_sync}"
    );
    assert!(
        !ts_sync.side_effect,
        "expected sideEffect=false: {rcp_sync}"
    );

    // 2. Async batched read receipt mode (`sync_read_receipts = false`): resolved VC must include both branches + taint flags.
    let dir_async = TempDir::new().unwrap();
    let (asm_async, app_async, _, _, _) = build_r18_gateway(&dir_async, false).await;
    let (st_async, body_async, raw_async) =
        post_graphql(&app_async, "key-operator", mixed_query).await;
    assert_eq!(st_async, StatusCode::OK, "async mixed query: {raw_async}");
    let pending = &body_async["extensions"]["gap"]["receipt"];
    assert_eq!(pending["receiptStatus"], "PENDING", "{raw_async}");
    let receipt_id = pending["receiptId"].as_str().expect("receiptId");
    let seq = asm_async
        .app_state
        .audit_sequencer
        .as_ref()
        .expect("audit_sequencer");
    let tenant = TenantId::new("acme").unwrap();
    let resolved = seq
        .get_async_receipt(&tenant, receipt_id)
        .await
        .expect("get_async_receipt")
        .expect("resolved async VC");
    let vk_async = asm_async
        .app_state
        .receipt_config
        .signing_key
        .as_ref()
        .unwrap()
        .verifying_key()
        .unwrap();
    let verified_async = verify_execution_receipt_json(
        &serde_json::to_string(&resolved).unwrap(),
        &vk_async,
        &ReceiptVerifyOptions::default(),
    )
    .expect("async mixed query receipt must verify");
    let cs_async = &verified_async.receipt.credential_subject;
    assert!(
        cs_async
            .branches
            .iter()
            .any(|b| b.branch_id == "shop" && b.operation_id == "shop.orders"),
        "async receipt missing shop.orders: {resolved}"
    );
    assert!(
        cs_async.branches.iter().any(|b| {
            b.branch_id == "untrusted"
                && b.operation_id == "untrusted.secretOrders"
                && b.trust_tier == "T2"
        }),
        "async receipt missing untrusted.secretOrders: {resolved}"
    );
    let ts_async = cs_async.taint_summary.expect("async taintSummary");
    assert!(ts_async.untrusted_input);
    assert!(ts_async.sensitive_access);
    assert!(!ts_async.side_effect);
}

// spec: GQL-002, GQL-010, FLOW-007, FLOW-008, SEC-021, RUN-070
#[tokio::test]
async fn r18_p2_bug2_submit_task_respects_skip_and_include_directives() {
    let dir = TempDir::new().unwrap();
    let (_asm, app, _q_calls, m_calls, t2_calls) = build_r18_gateway(&dir, true).await;

    // Probe 3A: `@skip(if: true)` and `@include(if: $inc)` (`false`) on IRREVERSIBLE `chargeCard`
    // must NOT trigger `INPUT_REQUIRED` or emit `shop.chargeCard` provenance.
    let (st_3a, b_3a, raw_3a) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": r#"mutation {
                gap {
                    submitTask(input: {
                        strategy: SINGLE
                        steps: [{
                            id: "t0"
                            gapql: "mutation { chargeCard(amount: 10) @skip(if: true) { id ok } }"
                        }]
                    }) {
                        id
                        state
                        pendingApproval { id action sideEffect }
                    }
                }
            }"#
        }),
    )
    .await;
    assert_eq!(st_3a, StatusCode::OK, "Probe 3A literal skip: {raw_3a}");
    assert_eq!(
        m_calls.load(Ordering::SeqCst),
        0,
        "Probe 3A m_calls: {raw_3a}"
    );
    assert_eq!(
        b_3a["data"]["gap"]["submitTask"]["state"], "COMPLETED",
        "Probe 3A must complete without false INPUT_REQUIRED: {raw_3a}"
    );
    assert!(
        b_3a["data"]["gap"]["submitTask"]["pendingApproval"].is_null(),
        "Probe 3A must not have pendingApproval: {raw_3a}"
    );
    assert!(
        b_3a["extensions"]["gap"]["provenance"].is_null(),
        "Probe 3A must not emit skipped chargeCard provenance: {raw_3a}"
    );

    let (st_3a_var, b_3a_var, raw_3a_var) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": r#"mutation($inc: Boolean!) {
                gap {
                    submitTask(input: {
                        strategy: SINGLE
                        steps: [{
                            id: "t0"
                            gapql: "mutation($inc: Boolean!) { chargeCard(amount: 10) @include(if: $inc) { id ok } }"
                            variables: { inc: $inc }
                        }]
                    }) {
                        id
                        state
                        pendingApproval { id action sideEffect }
                    }
                }
            }"#,
            "variables": { "inc": false }
        }),
    )
    .await;
    assert_eq!(
        st_3a_var,
        StatusCode::OK,
        "Probe 3A var include: {raw_3a_var}"
    );
    assert_eq!(m_calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        b_3a_var["data"]["gap"]["submitTask"]["state"], "COMPLETED",
        "Probe 3A var include must complete without false INPUT_REQUIRED: {raw_3a_var}"
    );

    // Probe 3B: `@skip(if: $skipOrder)` `createOrder` + active `reserveItem` must NOT fail
    // `FLOW-007` multi-mutation validation; only `reserveItem` executes.
    m_calls.store(0, Ordering::SeqCst);
    let (st_3b, b_3b, raw_3b) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": r#"mutation($skipOrder: Boolean!) {
                gap {
                    submitTask(input: {
                        strategy: SINGLE
                        steps: [{
                            id: "t0"
                            gapql: "mutation($skipOrder: Boolean!) { createOrder(sku: \"a\") @skip(if: $skipOrder) { id } reserveItem(sku: \"b\") { id ok } }"
                            variables: { skipOrder: $skipOrder }
                        }]
                    }) {
                        id
                        state
                        pendingApproval { id action sideEffect }
                    }
                }
            }"#,
            "variables": { "skipOrder": true }
        }),
    )
    .await;
    assert_eq!(st_3b, StatusCode::OK, "Probe 3B: {raw_3b}");
    assert!(
        b_3b["errors"].is_null(),
        "Probe 3B unexpected errors: {raw_3b}"
    );
    assert_eq!(
        b_3b["data"]["gap"]["submitTask"]["state"], "COMPLETED",
        "Probe 3B state: {raw_3b}"
    );
    assert_eq!(
        m_calls.load(Ordering::SeqCst),
        1,
        "Probe 3B m_calls: {raw_3b}"
    );
    let prov_3b = b_3b["extensions"]["gap"]["provenance"]
        .as_array()
        .expect("Probe 3B provenance");
    assert!(
        prov_3b.iter().any(|p| p["operation"] == "shop.reserveItem"),
        "Probe 3B provenance missing shop.reserveItem: {raw_3b}"
    );
    assert!(
        !prov_3b.iter().any(|p| p["operation"] == "shop.createOrder"),
        "Probe 3B provenance must exclude skipped shop.createOrder: {raw_3b}"
    );

    // Probe 3C: DAG with `s0: secretOrders @skip(if: $s)` -> `s1: createOrder` (T0 REVERSIBLE)
    // must execute `createOrder` cleanly with 0 T2 calls, no false T2 provenance, and no false INPUT_REQUIRED.
    m_calls.store(0, Ordering::SeqCst);
    t2_calls.store(0, Ordering::SeqCst);
    let (st_3c, b_3c, raw_3c) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": r#"mutation($s: Boolean!) {
                gap {
                    submitTask(input: {
                        strategy: DAG
                        contextId: "ctx-r18-probe3c"
                        steps: [
                            {
                                id: "s0"
                                gapql: "query($s: Boolean!) { secretOrders @skip(if: $s) { id note } }"
                                variables: { s: $s }
                            }
                            {
                                id: "s1"
                                dependsOn: ["s0"]
                                gapql: "mutation { createOrder(sku: \"x\") { id ok } }"
                            }
                        ]
                    }) { id state }
                }
            }"#,
            "variables": { "s": true }
        }),
    )
    .await;
    assert_eq!(st_3c, StatusCode::OK, "Probe 3C submit: {raw_3c}");
    let task_id = b_3c["data"]["gap"]["submitTask"]["id"]
        .as_str()
        .expect("task id")
        .to_owned();
    let mut final_body = Value::Null;
    let mut final_raw = String::new();
    for _ in 0..50 {
        let (st_poll, body_poll, raw_poll) = post_graphql(
            &app,
            "key-operator",
            json!({
                "query": format!(
                    r#"query {{ gap {{ task(id: "{task_id}") {{ id state pendingApproval {{ id action sideEffect }} }} }} }}"#
                )
            }),
        )
        .await;
        assert_eq!(st_poll, StatusCode::OK, "Probe 3C poll: {raw_poll}");
        let done = !matches!(
            body_poll["data"]["gap"]["task"]["state"]
                .as_str()
                .unwrap_or(""),
            "SUBMITTED" | "WORKING"
        );
        final_body = body_poll;
        final_raw = raw_poll;
        if done {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(
        final_body["data"]["gap"]["task"]["state"], "COMPLETED",
        "Probe 3C must complete without false T2 taint/INPUT_REQUIRED: {final_raw}"
    );
    assert_eq!(
        t2_calls.load(Ordering::SeqCst),
        0,
        "Probe 3C t2_calls: {final_raw}"
    );
    assert_eq!(
        m_calls.load(Ordering::SeqCst),
        1,
        "Probe 3C m_calls: {final_raw}"
    );
    let prov_3c = final_body["extensions"]["gap"]["provenance"]
        .as_array()
        .expect("Probe 3C provenance");
    assert!(
        prov_3c.iter().any(|p| p["operation"] == "shop.createOrder"),
        "Probe 3C provenance missing shop.createOrder: {final_raw}"
    );
    assert!(
        !prov_3c
            .iter()
            .any(|p| p["operation"] == "untrusted.secretOrders"),
        "Probe 3C provenance must not contain skipped untrusted.secretOrders: {final_raw}"
    );
}

// spec: GQL-002, FLOW-007, RUN-070
#[tokio::test]
async fn r18_p2_bug3_builtin_mixed_mutation_rejected_upfront_and_skip_delegated() {
    let dir = TempDir::new().unwrap();
    let (_asm, app, q_calls, m_calls, t2_calls) = build_r18_gateway(&dir, true).await;

    // 1. Mixed `Mutation` with active `createOrder` + active `gap.submitTask` (both field orders)
    // must fail upfront with `422 GAP_UNSUPPORTED_FEATURE` and 0 executions / 0 tasks created.
    for query in [
        r#"mutation {
            createOrder(sku: "mixed-sub-1") { id ok }
            gap { submitTask(input: { strategy: DAG, steps: [{ id: "t0", gapql: "{ secretOrders { id } }" }] }) { id state } }
        }"#,
        r#"mutation {
            gap { submitTask(input: { strategy: DAG, steps: [{ id: "t0", gapql: "{ secretOrders { id } }" }] }) { id state } }
            createOrder(sku: "mixed-sub-2") { id ok }
        }"#,
    ] {
        let (st, b, raw) = post_graphql(&app, "key-operator", json!({ "query": query })).await;
        assert_eq!(
            st,
            StatusCode::UNPROCESSABLE_ENTITY,
            "mixed submitTask: {raw}"
        );
        assert_eq!(
            b["errors"][0]["extensions"]["code"], "GAP_UNSUPPORTED_FEATURE",
            "mixed submitTask: {raw}"
        );
        assert_eq!(q_calls.load(Ordering::SeqCst), 0);
        assert_eq!(m_calls.load(Ordering::SeqCst), 0);
        assert_eq!(t2_calls.load(Ordering::SeqCst), 0);
    }

    // Verify no tasks were created in background and `createOrder` was NOT tainted.
    let (st_tasks, b_tasks, raw_tasks) = post_graphql(
        &app,
        "key-operator",
        json!({ "query": "{ gap { tasks { nodes { id } } } }" }),
    )
    .await;
    assert_eq!(st_tasks, StatusCode::OK, "{raw_tasks}");
    assert_eq!(
        b_tasks["data"]["gap"]["tasks"]["nodes"]
            .as_array()
            .map(Vec::len),
        Some(0),
        "rejected mixed submitTask must not persist any task: {raw_tasks}"
    );

    // 2. Mixed `Mutation` with `gap.cancelTask` (`operator`) and `gap.decideApproval` (`approver`)
    // also fail upfront (`422 GAP_UNSUPPORTED_FEATURE`).
    for (token, query) in [
        (
            "key-operator",
            r#"mutation {
                createOrder(sku: "mixed-cancel") { id ok }
                gap { cancelTask(id: "018bcfe5-6c00-7000-8000-000000000001", reason: "x") { id state } }
            }"#,
        ),
        (
            "key-approver",
            r#"mutation {
                createOrder(sku: "mixed-decide") { id ok }
                gap { decideApproval(taskId: "018bcfe5-6c00-7000-8000-000000000001", approvalId: "018bcfe5-6c00-7000-8000-000000000002", decision: APPROVE) { id state } }
            }"#,
        ),
    ] {
        let (st, b, raw) = post_graphql(&app, token, json!({ "query": query })).await;
        assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "mixed builtin: {raw}");
        assert_eq!(
            b["errors"][0]["extensions"]["code"], "GAP_UNSUPPORTED_FEATURE",
            "mixed builtin: {raw}"
        );
        assert_eq!(m_calls.load(Ordering::SeqCst), 0);
    }

    // 3. Unauthorized caller (`readonly`) on mixed `createOrder` + `gap.submitTask` gets `403 GAP_FORBIDDEN` (0 calls).
    let (st_ro, b_ro, raw_ro) = post_graphql(
        &app,
        "key-readonly",
        json!({
            "query": r#"mutation {
                createOrder(sku: "mixed-unauth") { id ok }
                gap { submitTask(input: { strategy: SINGLE, steps: [{ id: "t0", gapql: "{ orders { id } }" }] }) { id state } }
            }"#
        }),
    )
    .await;
    assert_eq!(st_ro, StatusCode::FORBIDDEN, "mixed readonly: {raw_ro}");
    assert_eq!(
        b_ro["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN",
        "mixed readonly: {raw_ro}"
    );
    assert_eq!(m_calls.load(Ordering::SeqCst), 0);

    // 4. `createOrder` + `gap { submitTask(...) @skip(if: true) { id state } }` delegates cleanly to `DirectMutation`.
    let (st_skip_sub, b_skip_sub, raw_skip_sub) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": r#"mutation {
                createOrder(sku: "mixed-skip-sub") { id ok }
                gap {
                    submitTask(input: { strategy: SINGLE, steps: [{ id: "t0", gapql: "{ orders { id } }" }] }) @skip(if: true) { id state }
                }
            }"#
        }),
    )
    .await;
    assert_eq!(
        st_skip_sub,
        StatusCode::OK,
        "skip submitTask subfield: {raw_skip_sub}"
    );
    assert!(
        b_skip_sub["errors"].is_null(),
        "unexpected errors on skip submitTask subfield: {raw_skip_sub}"
    );
    assert_eq!(m_calls.load(Ordering::SeqCst), 1, "{raw_skip_sub}");
    assert_eq!(
        b_skip_sub["data"]["createOrder"],
        json!({ "id": "mut-1", "ok": true }),
        "{raw_skip_sub}"
    );

    // 5. `createOrder` + `gap @skip(if: true) { submitTask(...) { id state } }` also executes `createOrder`.
    let (st_skip_gap, b_skip_gap, raw_skip_gap) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": r#"mutation {
                createOrder(sku: "mixed-skip-gap") { id ok }
                gap @skip(if: true) {
                    submitTask(input: { strategy: SINGLE, steps: [{ id: "t0", gapql: "{ orders { id } }" }] }) { id state }
                }
            }"#
        }),
    )
    .await;
    assert_eq!(
        st_skip_gap,
        StatusCode::OK,
        "skip gap field: {raw_skip_gap}"
    );
    assert!(
        b_skip_gap["errors"].is_null(),
        "unexpected errors on skip gap field: {raw_skip_gap}"
    );
    assert_eq!(m_calls.load(Ordering::SeqCst), 2, "{raw_skip_gap}");
    assert_eq!(
        b_skip_gap["data"]["createOrder"],
        json!({ "id": "mut-2", "ok": true }),
        "{raw_skip_gap}"
    );
}

// spec: REC-001, REC-006, REC-007, CMP-028, SEC-083
#[tokio::test]
async fn r19_p2_bug1_mixed_query_builtin_tasks_and_task_receipt_and_provenance() {
    // 1. Sync read receipt mode (`sync_read_receipts = true`):
    let dir = TempDir::new().unwrap();
    let (asm, app, _q_calls, _m_calls, t2_calls) = build_r18_gateway(&dir, true).await;
    let vk = asm
        .app_state
        .receipt_config
        .signing_key
        .as_ref()
        .unwrap()
        .verifying_key()
        .unwrap();

    // Create a completed T0 task (`shop.orders`) and an `INPUT_REQUIRED` task (`shop.chargeCard`).
    let (st_t0, b_t0, raw_t0) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": r#"mutation {
                gap {
                    submitTask(input: {
                        strategy: SINGLE
                        steps: [{ id: "s0", gapql: "{ orders { id } }" }]
                    }) { id state }
                }
            }"#
        }),
    )
    .await;
    assert_eq!(st_t0, StatusCode::OK, "t0 submit: {raw_t0}");
    assert_eq!(b_t0["data"]["gap"]["submitTask"]["state"], "COMPLETED");
    let completed_tid = b_t0["data"]["gap"]["submitTask"]["id"]
        .as_str()
        .expect("completed_tid")
        .to_owned();

    let (st_ir, b_ir, raw_ir) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": r#"mutation {
                gap {
                    submitTask(input: {
                        strategy: SINGLE
                        steps: [{ id: "s0", gapql: "mutation { chargeCard(amount: 10) { id ok } }" }]
                    }) { id state }
                }
            }"#
        }),
    )
    .await;
    assert_eq!(st_ir, StatusCode::OK, "ir submit: {raw_ir}");
    assert_eq!(b_ir["data"]["gap"]["submitTask"]["state"], "INPUT_REQUIRED");
    let input_req_tid = b_ir["data"]["gap"]["submitTask"]["id"]
        .as_str()
        .expect("input_req_tid")
        .to_owned();

    // PROBE_A1: Mixed `secretOrders` (T2) + `gap.tasks` must include `untrusted.secretOrders` in provenance & receipt.
    let (st_a1, b_a1, raw_a1) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": r#"query {
                secretOrders { id }
                gap { tasks { nodes { id } } }
            }"#,
            "extensions": { "gap": { "features": ["executionReceipt"] } }
        }),
    )
    .await;
    assert_eq!(st_a1, StatusCode::OK, "PROBE_A1: {raw_a1}");
    assert_eq!(t2_calls.load(Ordering::SeqCst), 1);
    assert_eq!(b_a1["data"]["secretOrders"], json!([{ "id": "sec-1" }]));
    let prov_a1 = b_a1["extensions"]["gap"]["provenance"]
        .as_array()
        .expect("PROBE_A1 provenance");
    assert!(
        prov_a1
            .iter()
            .any(|p| p["operation"] == "untrusted.secretOrders" && p["trust"] == "T2"),
        "PROBE_A1 provenance must include untrusted.secretOrders: {raw_a1}"
    );
    let rcp_a1 = &b_a1["extensions"]["gap"]["receipt"];
    let ver_a1 = verify_execution_receipt_json(
        &serde_json::to_string(rcp_a1).unwrap(),
        &vk,
        &ReceiptVerifyOptions::default(),
    )
    .expect("PROBE_A1 receipt must verify");
    assert!(
        ver_a1
            .receipt
            .credential_subject
            .branches
            .iter()
            .any(|b| b.operation_id == "untrusted.secretOrders" && b.trust_tier == "T2"),
        "PROBE_A1 receipt missing T2 branch: {rcp_a1}"
    );
    let ts_a1 = ver_a1
        .receipt
        .credential_subject
        .taint_summary
        .expect("PROBE_A1 taintSummary");
    assert!(ts_a1.untrusted_input, "PROBE_A1 untrustedInput: {rcp_a1}");
    assert!(ts_a1.sensitive_access, "PROBE_A1 sensitiveAccess: {rcp_a1}");

    // PROBE_A2: Mixed `secretOrders` (T2) + `gap.task(id: completed_T0)` must NOT let polled T0 receipt shadow T2 branch/taint.
    let (st_a2, b_a2, raw_a2) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": format!(r#"query {{
                secretOrders {{ id }}
                gap {{ task(id: "{completed_tid}") {{ id state }} }}
            }}"#),
            "extensions": { "gap": { "features": ["executionReceipt"] } }
        }),
    )
    .await;
    assert_eq!(st_a2, StatusCode::OK, "PROBE_A2: {raw_a2}");
    assert_eq!(b_a2["data"]["secretOrders"], json!([{ "id": "sec-1" }]));
    assert_eq!(b_a2["data"]["gap"]["task"]["state"], "COMPLETED");
    let prov_a2 = b_a2["extensions"]["gap"]["provenance"]
        .as_array()
        .expect("PROBE_A2 provenance");
    assert!(
        prov_a2
            .iter()
            .any(|p| p["operation"] == "untrusted.secretOrders" && p["trust"] == "T2"),
        "PROBE_A2 provenance must include untrusted.secretOrders: {raw_a2}"
    );
    let rcp_a2 = &b_a2["extensions"]["gap"]["receipt"];
    let ver_a2 = verify_execution_receipt_json(
        &serde_json::to_string(rcp_a2).unwrap(),
        &vk,
        &ReceiptVerifyOptions::default(),
    )
    .expect("PROBE_A2 receipt must verify");
    let cs_a2 = &ver_a2.receipt.credential_subject;
    assert!(
        cs_a2
            .branches
            .iter()
            .any(|b| b.operation_id == "untrusted.secretOrders" && b.trust_tier == "T2"),
        "PROBE_A2 receipt missing untrusted.secretOrders: {rcp_a2}"
    );
    assert!(
        cs_a2
            .branches
            .iter()
            .any(|b| b.operation_id == "shop.orders" && b.trust_tier == "T0"),
        "PROBE_A2 receipt missing shop.orders: {rcp_a2}"
    );
    let ts_a2 = cs_a2.taint_summary.expect("PROBE_A2 taintSummary");
    assert!(ts_a2.untrusted_input, "PROBE_A2 untrustedInput: {rcp_a2}");
    assert!(ts_a2.sensitive_access, "PROBE_A2 sensitiveAccess: {rcp_a2}");
    assert!(!ts_a2.side_effect, "PROBE_A2 sideEffect: {rcp_a2}");

    // PROBE_A3: Mixed `secretOrders` (T2) + `gap.task(id: INPUT_REQUIRED)` with `sync_read_receipts = true`
    // must NOT return `PendingReceipt`; it must emit a sync signed W3C VC with T2 provenance & taint.
    let (st_a3, b_a3, raw_a3) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": format!(r#"query {{
                secretOrders {{ id }}
                gap {{ task(id: "{input_req_tid}") {{ id state }} }}
            }}"#),
            "extensions": { "gap": { "features": ["executionReceipt"] } }
        }),
    )
    .await;
    assert_eq!(st_a3, StatusCode::OK, "PROBE_A3: {raw_a3}");
    assert_eq!(b_a3["data"]["secretOrders"], json!([{ "id": "sec-1" }]));
    assert_eq!(b_a3["data"]["gap"]["task"]["state"], "INPUT_REQUIRED");
    let prov_a3 = b_a3["extensions"]["gap"]["provenance"]
        .as_array()
        .expect("PROBE_A3 provenance");
    assert!(
        prov_a3
            .iter()
            .any(|p| p["operation"] == "untrusted.secretOrders" && p["trust"] == "T2"),
        "PROBE_A3 provenance missing untrusted.secretOrders: {raw_a3}"
    );
    let rcp_a3 = &b_a3["extensions"]["gap"]["receipt"];
    assert!(
        rcp_a3.get("receiptStatus").is_none(),
        "PROBE_A3 must not emit PendingReceipt when sync_read_receipts=true: {rcp_a3}"
    );
    let ver_a3 = verify_execution_receipt_json(
        &serde_json::to_string(rcp_a3).unwrap(),
        &vk,
        &ReceiptVerifyOptions::default(),
    )
    .expect("PROBE_A3 sync receipt must verify");
    assert!(
        ver_a3
            .receipt
            .credential_subject
            .branches
            .iter()
            .any(|b| b.operation_id == "untrusted.secretOrders" && b.trust_tier == "T2"),
        "PROBE_A3 receipt missing untrusted.secretOrders: {rcp_a3}"
    );
    let ts_a3 = ver_a3
        .receipt
        .credential_subject
        .taint_summary
        .expect("PROBE_A3 taintSummary");
    assert!(ts_a3.untrusted_input, "PROBE_A3 untrustedInput: {rcp_a3}");
    assert!(ts_a3.sensitive_access, "PROBE_A3 sensitiveAccess: {rcp_a3}");
}

// spec: FLOW-007, FLOW-011, REC-001, REC-009, SEC-083
#[tokio::test]
async fn r19_p2_bug2_submit_task_bindings_skip_include_enforcement_saga_and_receipt() {
    let dir = TempDir::new().unwrap();
    let (asm, app, _q_calls, m_calls, comp_calls, t2_calls) = build_r19_gateway(&dir, true).await;
    let vk = asm
        .app_state
        .receipt_config
        .signing_key
        .as_ref()
        .unwrap()
        .verifying_key()
        .unwrap();

    // PROBE_B1: `submitTask` with `VALUE` binding to `$run` enabling 2 mutations via `@include(if: $run)`
    // must fail upfront with `GAP_VALIDATION_ERROR` (`FLOW-007`).
    let (st_b1, b_b1, raw_b1) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": r#"mutation {
                gap {
                    submitTask(input: {
                        strategy: DAG
                        steps: [
                            { id: "s0", gapql: "query { getFlag { ok } }" }
                            {
                                id: "s1"
                                dependsOn: ["s0"]
                                bindings: [{ fromStep: "s0", path: "/getFlag/ok", toVar: "run", mode: VALUE }]
                                gapql: "mutation($run: Boolean = false) { createOrder(sku: \"b1\") @include(if: $run) { id ok } reserveItem(sku: \"b2\") @include(if: $run) { id ok } }"
                            }
                        ]
                    }) { id state }
                }
            }"#
        }),
    )
    .await;
    assert_eq!(st_b1, StatusCode::OK, "PROBE_B1: {raw_b1}");
    assert_eq!(
        b_b1["errors"][0]["extensions"]["code"], "GAP_VALIDATION_ERROR",
        "PROBE_B1 must reject multi-mutation step gated by bound variable: {raw_b1}"
    );
    assert_eq!(m_calls.load(Ordering::SeqCst), 0);

    // PROBE_B2A: `saga: true` with uncompensated mutation gated by bound variable must fail upfront (`FLOW-011`).
    let (st_b2a, b_b2a, raw_b2a) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": r#"mutation {
                gap {
                    submitTask(input: {
                        strategy: DAG
                        saga: true
                        steps: [
                            { id: "s0", gapql: "query { getFlag { ok } }" }
                            {
                                id: "s1"
                                dependsOn: ["s0"]
                                bindings: [{ fromStep: "s0", path: "/getFlag/ok", toVar: "run", mode: VALUE }]
                                gapql: "mutation($run: Boolean = false) { uncompMut(x: \"u\") @include(if: $run) { id ok } }"
                            }
                        ]
                    }) { id state }
                }
            }"#
        }),
    )
    .await;
    assert_eq!(st_b2a, StatusCode::OK, "PROBE_B2A: {raw_b2a}");
    assert_eq!(
        b_b2a["errors"][0]["extensions"]["code"], "GAP_VALIDATION_ERROR",
        "PROBE_B2A must reject uncompensated mutation gated by bound variable: {raw_b2a}"
    );
    assert_eq!(m_calls.load(Ordering::SeqCst), 0);

    // PROBE_B2B: `saga: true` with `createOrder @include(if: $run)` (`$run = true` via VALUE binding)
    // followed by failing `s2` must run `cancelOrder` compensation (`comp_calls == 1`) and emit accurate receipt/provenance.
    m_calls.store(0, Ordering::SeqCst);
    comp_calls.store(0, Ordering::SeqCst);
    let (st_b2b, b_b2b, raw_b2b) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": r#"mutation {
                gap {
                    submitTask(input: {
                        strategy: DAG
                        saga: true
                        steps: [
                            { id: "s0", gapql: "query { getFlag { ok } }" }
                            {
                                id: "s1"
                                dependsOn: ["s0"]
                                bindings: [{ fromStep: "s0", path: "/getFlag/ok", toVar: "run", mode: VALUE }]
                                gapql: "mutation($run: Boolean = false) { createOrder(sku: \"saga-ok\") @include(if: $run) { id ok } }"
                            }
                            {
                                id: "s2"
                                dependsOn: ["s1"]
                                gapql: "query { failStep }"
                            }
                        ]
                    }) { id state }
                }
            }"#
        }),
    )
    .await;
    assert_eq!(st_b2b, StatusCode::OK, "PROBE_B2B submit: {raw_b2b}");
    let tid_b2b = b_b2b["data"]["gap"]["submitTask"]["id"]
        .as_str()
        .expect("tid_b2b")
        .to_owned();
    let (poll_b2b, raw_poll_b2b) = poll_task_terminal(&app, &tid_b2b, true).await;
    assert_eq!(
        poll_b2b["data"]["gap"]["task"]["state"], "FAILED",
        "PROBE_B2B state: {raw_poll_b2b}"
    );
    assert_eq!(m_calls.load(Ordering::SeqCst), 1, "PROBE_B2B m_calls");
    assert_eq!(
        comp_calls.load(Ordering::SeqCst),
        1,
        "PROBE_B2B must execute cancelOrder compensation: {raw_poll_b2b}"
    );
    let prov_b2b = poll_b2b["extensions"]["gap"]["provenance"]
        .as_array()
        .expect("PROBE_B2B provenance");
    assert!(
        prov_b2b
            .iter()
            .any(|p| p["operation"] == "shop.createOrder"),
        "PROBE_B2B provenance missing shop.createOrder: {raw_poll_b2b}"
    );
    let rcp_b2b = &poll_b2b["extensions"]["gap"]["receipt"];
    let ver_b2b = verify_execution_receipt_json(
        &serde_json::to_string(rcp_b2b).unwrap(),
        &vk,
        &ReceiptVerifyOptions::default(),
    )
    .expect("PROBE_B2B receipt must verify");
    assert!(
        ver_b2b
            .receipt
            .credential_subject
            .branches
            .iter()
            .any(|b| b.operation_id == "shop.createOrder"),
        "PROBE_B2B receipt missing shop.createOrder: {rcp_b2b}"
    );
    assert!(
        ver_b2b
            .receipt
            .credential_subject
            .taint_summary
            .is_some_and(|t| t.side_effect),
        "PROBE_B2B receipt sideEffect must be true: {rcp_b2b}"
    );

    // PROBE_B2B negative check: when `$run = false` at runtime, `createOrder` did NOT execute,
    // so `cancelOrder` must NOT falsely run (`comp_calls == 0`) and `shop.createOrder` must not appear.
    m_calls.store(0, Ordering::SeqCst);
    comp_calls.store(0, Ordering::SeqCst);
    let (st_b2b_false, b_b2b_false, raw_b2b_false) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": r#"mutation {
                gap {
                    submitTask(input: {
                        strategy: DAG
                        saga: true
                        steps: [
                            { id: "s0", gapql: "query { getFlagFalse { ok } }" }
                            {
                                id: "s1"
                                dependsOn: ["s0"]
                                bindings: [{ fromStep: "s0", path: "/getFlagFalse/ok", toVar: "run", mode: VALUE }]
                                gapql: "mutation($run: Boolean = false) { createOrder(sku: \"saga-skip\") @include(if: $run) { id ok } }"
                            }
                            {
                                id: "s2"
                                dependsOn: ["s1"]
                                gapql: "query { failStep }"
                            }
                        ]
                    }) { id state }
                }
            }"#
        }),
    )
    .await;
    assert_eq!(
        st_b2b_false,
        StatusCode::OK,
        "PROBE_B2B false submit: {raw_b2b_false}"
    );
    let tid_b2b_false = b_b2b_false["data"]["gap"]["submitTask"]["id"]
        .as_str()
        .expect("tid_b2b_false")
        .to_owned();
    let (poll_b2b_false, raw_poll_b2b_false) = poll_task_terminal(&app, &tid_b2b_false, true).await;
    assert_eq!(poll_b2b_false["data"]["gap"]["task"]["state"], "FAILED");
    assert_eq!(m_calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        comp_calls.load(Ordering::SeqCst),
        0,
        "skipped conditional mutation must not be compensated: {raw_poll_b2b_false}"
    );
    let prov_b2b_false = poll_b2b_false["extensions"]["gap"]["provenance"]
        .as_array()
        .expect("PROBE_B2B false provenance");
    assert!(
        !prov_b2b_false
            .iter()
            .any(|p| p["operation"] == "shop.createOrder"),
        "skipped mutation must not appear in provenance: {raw_poll_b2b_false}"
    );

    // PROBE_B3: `s0 (getFlag)` -> `s1 (VALUE -> $fetch, secretOrders @include(if: $fetch))` -> `s2 (createOrder)`
    // must propagate runtime `T2` taint to `s2` (`INPUT_REQUIRED`), execute 0 mutations, and include `untrusted.secretOrders` in provenance.
    m_calls.store(0, Ordering::SeqCst);
    t2_calls.store(0, Ordering::SeqCst);
    let (st_b3, b_b3, raw_b3) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": r#"mutation {
                gap {
                    submitTask(input: {
                        strategy: DAG
                        steps: [
                            { id: "s0", gapql: "query { getFlag { ok } }" }
                            {
                                id: "s1"
                                dependsOn: ["s0"]
                                bindings: [{ fromStep: "s0", path: "/getFlag/ok", toVar: "fetch", mode: VALUE }]
                                gapql: "query($fetch: Boolean = false) { secretOrders @include(if: $fetch) { id note } }"
                            }
                            {
                                id: "s2"
                                dependsOn: ["s1"]
                                gapql: "mutation { createOrder(sku: \"tainted\") { id ok } }"
                            }
                        ]
                    }) { id state }
                }
            }"#
        }),
    )
    .await;
    assert_eq!(st_b3, StatusCode::OK, "PROBE_B3 submit: {raw_b3}");
    let tid_b3 = b_b3["data"]["gap"]["submitTask"]["id"]
        .as_str()
        .expect("tid_b3")
        .to_owned();
    let (poll_b3, raw_poll_b3) = poll_task_terminal(&app, &tid_b3, false).await;
    assert_eq!(
        poll_b3["data"]["gap"]["task"]["state"], "INPUT_REQUIRED",
        "PROBE_B3 runtime T2 taint must gate downstream REVERSIBLE mutation: {raw_poll_b3}"
    );
    assert_eq!(t2_calls.load(Ordering::SeqCst), 1);
    assert_eq!(m_calls.load(Ordering::SeqCst), 0);
    let prov_b3 = poll_b3["extensions"]["gap"]["provenance"]
        .as_array()
        .expect("PROBE_B3 provenance");
    assert!(
        prov_b3
            .iter()
            .any(|p| p["operation"] == "untrusted.secretOrders" && p["trust"] == "T2"),
        "PROBE_B3 provenance missing untrusted.secretOrders: {raw_poll_b3}"
    );

    // PROBE_B3B (fresh gateway): `s0 (getFlag)` -> `s1 (VALUE -> $fetch, secretOrders @include(if: $fetch))` -> `s2 (orders)`
    // completes with `t2_calls == 1`, emits `untrusted.secretOrders` in provenance and signed VC `branches` + `taintSummary.untrustedInput == true`.
    let dir_b3b = TempDir::new().unwrap();
    let (asm_b3b, app_b3b, q_b3b, _m_b3b, _comp_b3b, t2_b3b) =
        build_r19_gateway(&dir_b3b, true).await;
    let vk_b3b = asm_b3b
        .app_state
        .receipt_config
        .signing_key
        .as_ref()
        .unwrap()
        .verifying_key()
        .unwrap();
    let (st_b3b, b_b3b, raw_b3b) = post_graphql(
        &app_b3b,
        "key-operator",
        json!({
            "query": r#"mutation {
                gap {
                    submitTask(input: {
                        strategy: DAG
                        steps: [
                            { id: "s0", gapql: "query { getFlag { ok } }" }
                            {
                                id: "s1"
                                dependsOn: ["s0"]
                                bindings: [{ fromStep: "s0", path: "/getFlag/ok", toVar: "fetch", mode: VALUE }]
                                gapql: "query($fetch: Boolean = false) { secretOrders @include(if: $fetch) { id note } }"
                            }
                            {
                                id: "s2"
                                dependsOn: ["s1"]
                                gapql: "query { orders { id } }"
                            }
                        ]
                    }) { id state }
                }
            }"#
        }),
    )
    .await;
    assert_eq!(st_b3b, StatusCode::OK, "PROBE_B3B submit: {raw_b3b}");
    let tid_b3b = b_b3b["data"]["gap"]["submitTask"]["id"]
        .as_str()
        .expect("tid_b3b")
        .to_owned();
    let (poll_b3b, raw_poll_b3b) = poll_task_terminal(&app_b3b, &tid_b3b, true).await;
    assert_eq!(
        poll_b3b["data"]["gap"]["task"]["state"], "COMPLETED",
        "PROBE_B3B state: {raw_poll_b3b}"
    );
    assert_eq!(t2_b3b.load(Ordering::SeqCst), 1);
    assert_eq!(q_b3b.load(Ordering::SeqCst), 2);
    let prov_b3b = poll_b3b["extensions"]["gap"]["provenance"]
        .as_array()
        .expect("PROBE_B3B provenance");
    assert!(
        prov_b3b
            .iter()
            .any(|p| p["operation"] == "untrusted.secretOrders" && p["trust"] == "T2"),
        "PROBE_B3B provenance missing untrusted.secretOrders: {raw_poll_b3b}"
    );
    let rcp_b3b = &poll_b3b["extensions"]["gap"]["receipt"];
    let ver_b3b = verify_execution_receipt_json(
        &serde_json::to_string(rcp_b3b).unwrap(),
        &vk_b3b,
        &ReceiptVerifyOptions::default(),
    )
    .expect("PROBE_B3B receipt must verify");
    let cs_b3b = &ver_b3b.receipt.credential_subject;
    assert!(
        cs_b3b
            .branches
            .iter()
            .any(|b| b.operation_id == "untrusted.secretOrders" && b.trust_tier == "T2"),
        "PROBE_B3B receipt missing untrusted.secretOrders: {rcp_b3b}"
    );
    assert!(
        cs_b3b
            .branches
            .iter()
            .any(|b| b.operation_id == "shop.getFlag"),
        "PROBE_B3B receipt missing shop.getFlag: {rcp_b3b}"
    );
    assert!(
        cs_b3b
            .branches
            .iter()
            .any(|b| b.operation_id == "shop.orders"),
        "PROBE_B3B receipt missing shop.orders: {rcp_b3b}"
    );
    let ts_b3b = cs_b3b.taint_summary.expect("PROBE_B3B taintSummary");
    assert!(
        ts_b3b.untrusted_input,
        "PROBE_B3B untrustedInput: {rcp_b3b}"
    );
    assert!(
        ts_b3b.sensitive_access,
        "PROBE_B3B sensitiveAccess: {rcp_b3b}"
    );
    assert!(!ts_b3b.side_effect, "PROBE_B3B sideEffect: {rcp_b3b}");
}

// spec: GQL-002, RUN-011
#[tokio::test]
async fn r19_p2_bug3_mixed_pipeline_with_search_and_metagraph() {
    let dir = TempDir::new().unwrap();
    let (asm, app, q_calls, _m_calls, _t2_calls) = build_r18_gateway(&dir, true).await;
    let vk = asm
        .app_state
        .receipt_config
        .signing_key
        .as_ref()
        .unwrap()
        .verifying_key()
        .unwrap();

    // 1. PROBE_C1: `__search` mixed with `gap.pipeline` returns both `__search` and `gap.pipeline`.
    let (st_c1, b_c1, raw_c1) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": r#"query {
                __search(query: "order") { tokensEstimate hits { branch name } }
                gap {
                    pipeline(input: { steps: [{ id: "s0", gapql: "{ orders { id } }" }] }) {
                        state
                        steps { id status data }
                    }
                }
            }"#,
            "extensions": { "gap": { "features": ["executionReceipt"] } }
        }),
    )
    .await;
    assert_eq!(st_c1, StatusCode::OK, "PROBE_C1: {raw_c1}");
    assert!(b_c1["errors"].is_null(), "PROBE_C1 errors: {raw_c1}");
    assert_eq!(q_calls.load(Ordering::SeqCst), 1);
    assert!(
        !b_c1["data"]["__search"]["hits"]
            .as_array()
            .is_none_or(Vec::is_empty),
        "PROBE_C1 missing __search hits: {raw_c1}"
    );
    assert_eq!(b_c1["data"]["gap"]["pipeline"]["state"], "COMPLETED");
    let rcp_c1 = &b_c1["extensions"]["gap"]["receipt"];
    verify_execution_receipt_json(
        &serde_json::to_string(rcp_c1).unwrap(),
        &vk,
        &ReceiptVerifyOptions::default(),
    )
    .expect("PROBE_C1 receipt must verify");

    // 2. PROBE_C2: Aliased `__metaGraph` mixed with `gap.pipeline`, plus `@skip` / inline fragment handling.
    let (st_c2, b_c2, raw_c2) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": r#"query($skipSearch: Boolean!) {
                mgAlias: __metaGraph { generation branches { id } }
                ... on Query {
                    __search(query: "order") @skip(if: $skipSearch) { tokensEstimate }
                }
                gap {
                    pipeline(input: { steps: [{ id: "s0", gapql: "{ orders { id } }" }] }) {
                        state
                    }
                }
            }"#,
            "variables": { "skipSearch": true },
            "extensions": { "gap": { "features": ["executionReceipt"] } }
        }),
    )
    .await;
    assert_eq!(st_c2, StatusCode::OK, "PROBE_C2: {raw_c2}");
    assert!(b_c2["errors"].is_null(), "PROBE_C2 errors: {raw_c2}");
    assert!(
        !b_c2["data"]["mgAlias"]["branches"]
            .as_array()
            .is_none_or(Vec::is_empty),
        "PROBE_C2 missing mgAlias __metaGraph result: {raw_c2}"
    );
    assert!(
        b_c2["data"].get("__search").is_none(),
        "PROBE_C2 skipped __search must be omitted: {raw_c2}"
    );
    assert_eq!(b_c2["data"]["gap"]["pipeline"]["state"], "COMPLETED");
    let rcp_c2 = &b_c2["extensions"]["gap"]["receipt"];
    verify_execution_receipt_json(
        &serde_json::to_string(rcp_c2).unwrap(),
        &vk,
        &ReceiptVerifyOptions::default(),
    )
    .expect("PROBE_C2 receipt must verify");
}

// spec: GQL-002, RUN-011, FLOW-001
#[tokio::test]
async fn r20_p2_bug1_nested_fragments_mixed_pipeline_and_builtin() {
    let dir = TempDir::new().unwrap();
    let (asm, app, q_calls, m_calls, _t2_calls) = build_r18_gateway(&dir, true).await;
    let vk = asm
        .app_state
        .receipt_config
        .signing_key
        .as_ref()
        .unwrap()
        .verifying_key()
        .unwrap();

    // PROBE_1A: `query { ...FragA }` where `FragA -> FragB` and `FragB` selects `__search` + `gap { pipeline }`
    let (st_1a, b_1a, raw_1a) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": r#"
                fragment FragA on Query { ...FragB }
                fragment FragB on Query {
                    __search(query: "order") { tokensEstimate hits { branch name } }
                    gap {
                        pipeline(input: { steps: [{ id: "s0", gapql: "{ orders { id } }" }] }) {
                            state
                            steps { id status data }
                        }
                    }
                }
                query { ...FragA }
            "#,
            "extensions": { "gap": { "features": ["executionReceipt"] } }
        }),
    )
    .await;
    assert_eq!(st_1a, StatusCode::OK, "PROBE_1A: {raw_1a}");
    assert!(b_1a["errors"].is_null(), "PROBE_1A errors: {raw_1a}");
    assert_eq!(q_calls.load(Ordering::SeqCst), 1);
    assert!(
        !b_1a["data"]["__search"]["hits"]
            .as_array()
            .is_none_or(Vec::is_empty),
        "PROBE_1A __search hits: {raw_1a}"
    );
    assert_eq!(b_1a["data"]["gap"]["pipeline"]["state"], "COMPLETED");
    verify_execution_receipt_json(
        &serde_json::to_string(&b_1a["extensions"]["gap"]["receipt"]).unwrap(),
        &vk,
        &ReceiptVerifyOptions::default(),
    )
    .expect("PROBE_1A receipt must verify");

    // PROBE_1A2: `query { gap { ...GapFragA } }` where `GapFragA -> GapFragB` selects `tasks` + `pipeline`
    let (st_1a2, b_1a2, raw_1a2) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": r#"
                fragment GapFragA on GapQuery { ...GapFragB }
                fragment GapFragB on GapQuery {
                    tasks { nodes { id } }
                    pipeline(input: { steps: [{ id: "s0", gapql: "{ orders { id } }" }] }) {
                        state
                        steps { id status }
                    }
                }
                query { gap { ...GapFragA } }
            "#,
            "extensions": { "gap": { "features": ["executionReceipt"] } }
        }),
    )
    .await;
    assert_eq!(st_1a2, StatusCode::OK, "PROBE_1A2: {raw_1a2}");
    assert!(b_1a2["errors"].is_null(), "PROBE_1A2 errors: {raw_1a2}");
    assert!(
        b_1a2["data"]["gap"]["tasks"]["nodes"].is_array(),
        "PROBE_1A2 tasks: {raw_1a2}"
    );
    assert_eq!(b_1a2["data"]["gap"]["pipeline"]["state"], "COMPLETED");

    // PROBE_1B: `mutation { ...MutFragA gap { runPipeline } }` where `MutFragA -> MutFragB` selects only `__typename`
    let (st_1b, b_1b, raw_1b) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": r#"
                fragment MutFragA on Mutation { ...MutFragB }
                fragment MutFragB on Mutation {
                    __typename
                    createOrder(sku: "skipped-mut") @skip(if: true) { id ok }
                }
                mutation {
                    ...MutFragA
                    gap {
                        runPipeline(input: {
                            steps: [{ id: "s0", gapql: "mutation { createOrder(sku: \"frag-ok\") { id ok } }" }]
                        }) {
                            state
                            steps { id status data }
                        }
                    }
                }
            "#,
            "extensions": { "gap": { "features": ["executionReceipt"] } }
        }),
    )
    .await;
    assert_eq!(st_1b, StatusCode::OK, "PROBE_1B: {raw_1b}");
    assert!(b_1b["errors"].is_null(), "PROBE_1B errors: {raw_1b}");
    assert_eq!(b_1b["data"]["__typename"], "Mutation");
    assert_eq!(b_1b["data"]["gap"]["runPipeline"]["state"], "COMPLETED");
    assert_eq!(m_calls.load(Ordering::SeqCst), 1);

    // PROBE_1C: `query { ...QFragA gap { pipeline } }` where `QFragA -> QFragB` selects `gap { tasks }`
    let (st_1c, b_1c, raw_1c) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": r#"
                fragment QFragA on Query { ...QFragB }
                fragment QFragB on Query { gap { tasks { nodes { id } } } }
                query {
                    ...QFragA
                    gap {
                        pipeline(input: { steps: [{ id: "s0", gapql: "{ orders { id } }" }] }) {
                            state
                        }
                    }
                }
            "#,
            "extensions": { "gap": { "features": ["executionReceipt"] } }
        }),
    )
    .await;
    assert_eq!(st_1c, StatusCode::OK, "PROBE_1C: {raw_1c}");
    assert!(b_1c["errors"].is_null(), "PROBE_1C errors: {raw_1c}");
    assert!(
        b_1c["data"]["gap"]["tasks"]["nodes"].is_array(),
        "PROBE_1C tasks: {raw_1c}"
    );
    assert_eq!(b_1c["data"]["gap"]["pipeline"]["state"], "COMPLETED");
}

// spec: REC-001, REC-006, REC-009, FLOW-011
#[tokio::test]
async fn r20_p2_bug2_submit_task_single_input_required_does_not_poison_terminal_receipt() {
    let dir = TempDir::new().unwrap();
    let (asm, app, _q_calls, m_calls, _t2_calls) = build_r18_gateway(&dir, true).await;
    let vk = asm
        .app_state
        .receipt_config
        .signing_key
        .as_ref()
        .unwrap()
        .verifying_key()
        .unwrap();

    // 1. Subcase A: `submitTask(strategy: SINGLE)` pausing at `INPUT_REQUIRED` -> `decideApproval(APPROVE)` -> `gap.task(id)`
    let (st_sub_a, b_sub_a, raw_sub_a) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": r#"mutation {
                gap {
                    submitTask(input: {
                        strategy: SINGLE
                        steps: [{ id: "s0", gapql: "mutation { chargeCard(amount: 10) { id ok } }" }]
                    }) {
                        id
                        state
                        pendingApproval { id action sideEffect }
                    }
                }
            }"#,
            "extensions": { "gap": { "features": ["executionReceipt"] } }
        }),
    )
    .await;
    assert_eq!(st_sub_a, StatusCode::OK, "submit A: {raw_sub_a}");
    assert_eq!(
        b_sub_a["data"]["gap"]["submitTask"]["state"],
        "INPUT_REQUIRED"
    );
    assert_eq!(m_calls.load(Ordering::SeqCst), 0);
    let rcp_sub_a = &b_sub_a["extensions"]["gap"]["receipt"];
    assert_eq!(
        rcp_sub_a["receiptStatus"], "PENDING",
        "INPUT_REQUIRED submitTask(SINGLE) must emit PendingReceipt, not a cached VC: {raw_sub_a}"
    );
    assert!(rcp_sub_a.get("credentialSubject").is_none());

    let tid_a = b_sub_a["data"]["gap"]["submitTask"]["id"]
        .as_str()
        .expect("tid_a")
        .to_owned();
    let aid_a = b_sub_a["data"]["gap"]["submitTask"]["pendingApproval"]["id"]
        .as_str()
        .expect("aid_a")
        .to_owned();

    let (st_dec_a, b_dec_a, raw_dec_a) = post_graphql(
        &app,
        "key-approver",
        json!({
            "query": format!(r#"mutation {{
                gap {{
                    decideApproval(taskId: "{tid_a}", approvalId: "{aid_a}", decision: APPROVE) {{
                        id
                        state
                        steps {{ id state result }}
                    }}
                }}
            }}"#),
            "extensions": { "gap": { "features": ["executionReceipt"] } }
        }),
    )
    .await;
    assert_eq!(st_dec_a, StatusCode::OK, "decide A: {raw_dec_a}");
    assert_eq!(
        b_dec_a["data"]["gap"]["decideApproval"]["state"],
        "COMPLETED"
    );
    assert_eq!(m_calls.load(Ordering::SeqCst), 1);

    let rcp_dec_a = &b_dec_a["extensions"]["gap"]["receipt"];
    let ver_dec_a = verify_execution_receipt_json(
        &serde_json::to_string(rcp_dec_a).unwrap(),
        &vk,
        &ReceiptVerifyOptions::default(),
    )
    .expect("decideApproval terminal VC must verify");
    let cs_dec_a = &ver_dec_a.receipt.credential_subject;
    assert_eq!(
        format!("{:?}", cs_dec_a.decision),
        "Allow",
        "completed receipt must have decision=Allow: {rcp_dec_a}"
    );
    assert!(
        cs_dec_a.approval_proof_ref.is_some(),
        "completed receipt must include approvalProofRef: {rcp_dec_a}"
    );

    let (st_poll_a, b_poll_a, raw_poll_a) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": format!(r#"query {{ gap {{ task(id: "{tid_a}") {{ id state }} }} }}"#),
            "extensions": { "gap": { "features": ["executionReceipt"] } }
        }),
    )
    .await;
    assert_eq!(st_poll_a, StatusCode::OK, "poll A: {raw_poll_a}");
    assert_eq!(b_poll_a["data"]["gap"]["task"]["state"], "COMPLETED");
    let rcp_poll_a = &b_poll_a["extensions"]["gap"]["receipt"];
    let ver_poll_a = verify_execution_receipt_json(
        &serde_json::to_string(rcp_poll_a).unwrap(),
        &vk,
        &ReceiptVerifyOptions::default(),
    )
    .expect("gap.task poll terminal VC must verify");
    assert_eq!(
        format!("{:?}", ver_poll_a.receipt.credential_subject.decision),
        "Allow"
    );
    assert!(
        ver_poll_a
            .receipt
            .credential_subject
            .approval_proof_ref
            .is_some()
    );
    assert_eq!(
        ver_poll_a.receipt.credential_subject.result_hash,
        cs_dec_a.result_hash
    );

    // 2. Subcase B: `submitTask(strategy: SINGLE)` pausing at `INPUT_REQUIRED` -> `cancelTask` -> terminal `CANCELED` VC
    m_calls.store(0, Ordering::SeqCst);
    let (st_sub_b, b_sub_b, raw_sub_b) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": r#"mutation {
                gap {
                    submitTask(input: {
                        strategy: SINGLE
                        steps: [{ id: "s0", gapql: "mutation { chargeCard(amount: 20) { id ok } }" }]
                    }) { id state }
                }
            }"#,
            "extensions": { "gap": { "features": ["executionReceipt"] } }
        }),
    )
    .await;
    assert_eq!(st_sub_b, StatusCode::OK, "submit B: {raw_sub_b}");
    assert_eq!(
        b_sub_b["data"]["gap"]["submitTask"]["state"],
        "INPUT_REQUIRED"
    );
    assert_eq!(
        b_sub_b["extensions"]["gap"]["receipt"]["receiptStatus"],
        "PENDING"
    );
    let tid_b = b_sub_b["data"]["gap"]["submitTask"]["id"]
        .as_str()
        .expect("tid_b")
        .to_owned();

    let (st_can_b, b_can_b, raw_can_b) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": format!(r#"mutation {{ gap {{ cancelTask(id: "{tid_b}", reason: "user-abort") {{ id state }} }} }}"#),
            "extensions": { "gap": { "features": ["executionReceipt"] } }
        }),
    )
    .await;
    assert_eq!(st_can_b, StatusCode::OK, "cancel B: {raw_can_b}");
    assert_eq!(b_can_b["data"]["gap"]["cancelTask"]["state"], "CANCELED");
    assert_eq!(m_calls.load(Ordering::SeqCst), 0);
    let rcp_can_b = &b_can_b["extensions"]["gap"]["receipt"];
    let ver_can_b = verify_execution_receipt_json(
        &serde_json::to_string(rcp_can_b).unwrap(),
        &vk,
        &ReceiptVerifyOptions::default(),
    )
    .expect("cancelTask terminal VC must verify");
    assert_eq!(
        format!("{:?}", ver_can_b.receipt.credential_subject.decision),
        "Deny",
        "canceled task with 0 completed steps must have decision=Deny: {rcp_can_b}"
    );
}

// spec: REC-001, REC-009, SEC-083, CMP-028
#[tokio::test]
async fn r20_p2_bug3_unexecuted_submitted_and_failed_steps_excluded_from_provenance_and_receipt() {
    let dir = TempDir::new().unwrap();
    let (asm, app, q_calls, m_calls, _comp_calls, t2_calls) = build_r19_gateway(&dir, true).await;
    let vk = asm
        .app_state
        .receipt_config
        .signing_key
        .as_ref()
        .unwrap()
        .verifying_key()
        .unwrap();

    // 1. Upstream `s0: failStep` fails at branch; downstream `s1: secretOrders` (T2) and `s2: createOrder` (Mutation)
    // stay `SUBMITTED` (`t2_calls == 0`, `m_calls == 0`). Neither `s1` nor `s2` may appear in provenance, VC `branches`, or `taintSummary`.
    let (st_1, b_1, raw_1) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": r#"mutation {
                gap {
                    submitTask(input: {
                        strategy: DAG
                        steps: [
                            { id: "s0", gapql: "query { failStep }" }
                            { id: "s1", dependsOn: ["s0"], gapql: "query { secretOrders { id note } }" }
                            { id: "s2", dependsOn: ["s1"], gapql: "mutation { createOrder(sku: \"never\") { id ok } }" }
                        ]
                    }) { id state }
                }
            }"#
        }),
    )
    .await;
    assert_eq!(st_1, StatusCode::OK, "submit 1: {raw_1}");
    let tid_1 = b_1["data"]["gap"]["submitTask"]["id"]
        .as_str()
        .expect("tid_1")
        .to_owned();
    let (poll_1, raw_poll_1) = poll_task_terminal(&app, &tid_1, true).await;
    assert_eq!(
        poll_1["data"]["gap"]["task"]["state"], "FAILED",
        "poll 1: {raw_poll_1}"
    );
    assert_eq!(q_calls.load(Ordering::SeqCst), 1);
    assert_eq!(t2_calls.load(Ordering::SeqCst), 0);
    assert_eq!(m_calls.load(Ordering::SeqCst), 0);

    let prov_1 = poll_1["extensions"]["gap"]["provenance"]
        .as_array()
        .expect("poll_1 provenance");
    assert!(
        prov_1.iter().any(|p| p["operation"] == "shop.failStep"),
        "executed failStep must appear in provenance: {raw_poll_1}"
    );
    assert!(
        !prov_1
            .iter()
            .any(|p| p["operation"] == "untrusted.secretOrders"
                || p["operation"] == "shop.createOrder"),
        "unexecuted SUBMITTED steps must NOT appear in provenance: {raw_poll_1}"
    );

    let rcp_1 = &poll_1["extensions"]["gap"]["receipt"];
    let ver_1 = verify_execution_receipt_json(
        &serde_json::to_string(rcp_1).unwrap(),
        &vk,
        &ReceiptVerifyOptions::default(),
    )
    .expect("poll_1 receipt must verify");
    let cs_1 = &ver_1.receipt.credential_subject;
    assert!(
        cs_1.branches
            .iter()
            .any(|b| b.operation_id == "shop.failStep"),
        "executed failStep must be in VC branches: {rcp_1}"
    );
    assert!(
        !cs_1.branches.iter().any(|b| {
            b.operation_id == "untrusted.secretOrders" || b.operation_id == "shop.createOrder"
        }),
        "unexecuted SUBMITTED steps must NOT be in VC branches: {rcp_1}"
    );
    let ts_1 = cs_1.taint_summary.expect("poll_1 taintSummary");
    assert!(!ts_1.untrusted_input, "false untrustedInput: {rcp_1}");
    assert!(!ts_1.sensitive_access, "false sensitiveAccess: {rcp_1}");
    assert!(!ts_1.side_effect, "false sideEffect: {rcp_1}");

    // 2. Step `s1` fails BEFORE branch invocation (missing/null required Boolean! for `@include`) -> `s1` is `FAILED` with `t2_calls == 0`,
    // and `s2` stays `SUBMITTED` with `m_calls == 0`. Neither `s1` nor `s2` may appear in provenance, VC `branches`, or `taintSummary`.
    q_calls.store(0, Ordering::SeqCst);
    t2_calls.store(0, Ordering::SeqCst);
    m_calls.store(0, Ordering::SeqCst);
    let (st_2, b_2, raw_2) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": r#"mutation {
                gap {
                    submitTask(input: {
                        strategy: DAG
                        steps: [
                            { id: "s0", gapql: "query { getFlag { ok } }" }
                            {
                                id: "s1"
                                dependsOn: ["s0"]
                                bindings: [{ fromStep: "s0", path: "/nonexistent/flag", toVar: "fetch", mode: VALUE, onMissing: PASS_NULL }]
                                gapql: "query($fetch: Boolean) { secretOrders @include(if: $fetch) { id note } }"
                            }
                            { id: "s2", dependsOn: ["s1"], gapql: "mutation { createOrder(sku: \"never-2\") { id ok } }" }
                        ]
                    }) { id state }
                }
            }"#
        }),
    )
    .await;
    assert_eq!(st_2, StatusCode::OK, "submit 2: {raw_2}");
    let tid_2 = b_2["data"]["gap"]["submitTask"]["id"]
        .as_str()
        .expect("tid_2")
        .to_owned();
    let (poll_2, raw_poll_2) = poll_task_terminal(&app, &tid_2, true).await;
    assert_eq!(
        poll_2["data"]["gap"]["task"]["state"], "FAILED",
        "poll 2: {raw_poll_2}"
    );
    assert_eq!(q_calls.load(Ordering::SeqCst), 1);
    assert_eq!(t2_calls.load(Ordering::SeqCst), 0);
    assert_eq!(m_calls.load(Ordering::SeqCst), 0);

    let prov_2 = poll_2["extensions"]["gap"]["provenance"]
        .as_array()
        .expect("poll_2 provenance");
    assert!(
        prov_2.iter().any(|p| p["operation"] == "shop.getFlag"),
        "executed getFlag must be in provenance: {raw_poll_2}"
    );
    assert!(
        !prov_2
            .iter()
            .any(|p| p["operation"] == "untrusted.secretOrders"
                || p["operation"] == "shop.createOrder"),
        "pre-branch FAILED/SUBMITTED steps must NOT appear in provenance: {raw_poll_2}"
    );
    let rcp_2 = &poll_2["extensions"]["gap"]["receipt"];
    let ver_2 = verify_execution_receipt_json(
        &serde_json::to_string(rcp_2).unwrap(),
        &vk,
        &ReceiptVerifyOptions::default(),
    )
    .expect("poll_2 receipt must verify");
    let cs_2 = &ver_2.receipt.credential_subject;
    assert!(
        !cs_2.branches.iter().any(|b| {
            b.operation_id == "untrusted.secretOrders" || b.operation_id == "shop.createOrder"
        }),
        "pre-branch FAILED/SUBMITTED steps must NOT appear in VC branches: {rcp_2}"
    );
    let ts_2 = cs_2.taint_summary.expect("poll_2 taintSummary");
    assert!(!ts_2.untrusted_input, "false untrustedInput: {rcp_2}");
    assert!(!ts_2.sensitive_access, "false sensitiveAccess: {rcp_2}");
    assert!(!ts_2.side_effect, "false sideEffect: {rcp_2}");
}

// spec: FLOW-003, FLOW-006, FLOW-008, REC-009
#[tokio::test]
async fn r20_p2_bug4_submit_task_foreach_item_include_directive_and_runtime_tracker() {
    let dir = TempDir::new().unwrap();
    let openapi_path = dir.path().join("shop.openapi.json");
    fs::write(
        &openapi_path,
        serde_json::to_vec(&json!({
            "openapi": "3.0.3",
            "info": { "title": "R20 Foreach", "version": "1.0.0" },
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
    let toml = format!(
        r#"
profile = "dev"
[gateway]
default_tenant = "acme"
[storage]
sqlite_path = "{}"
[audit]
sync_read_receipts = true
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
    let asm = assemble(
        &sf,
        &R20ForeachFactory {
            q_calls: Arc::clone(&q_calls),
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

    // 1. Mixed `[false, true]` `FOREACH_ITEM` -> `@include(if: $useSecret)` must succeed,
    // execute `secretOrders` once, and record `untrusted.secretOrders` in `TaskStepRuntimeTracker` (provenance & VC).
    let (st_mix, b_mix, raw_mix) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": r#"mutation {
                gap {
                    submitTask(input: {
                        strategy: DAG
                        steps: [
                            { id: "s0", gapql: "query { getBatchMixed { items } }" }
                            {
                                id: "s1"
                                dependsOn: ["s0"]
                                bindings: [{ fromStep: "s0", path: "/getBatchMixed/items/[*]", toVar: "useSecret", mode: FOREACH_ITEM }]
                                gapql: "query($useSecret: Boolean = false) { secretOrders @include(if: $useSecret) { id note } }"
                            }
                            { id: "s2", dependsOn: ["s1"], gapql: "query { orders { id } }" }
                        ]
                    }) { id state }
                }
            }"#
        }),
    )
    .await;
    assert_eq!(st_mix, StatusCode::OK, "submit mixed: {raw_mix}");
    let tid_mix = b_mix["data"]["gap"]["submitTask"]["id"]
        .as_str()
        .expect("tid_mix")
        .to_owned();
    let (poll_mix, raw_poll_mix) = poll_task_terminal(&app, &tid_mix, true).await;
    assert_eq!(
        poll_mix["data"]["gap"]["task"]["state"], "COMPLETED",
        "mixed FOREACH_ITEM must complete: {raw_poll_mix}"
    );
    assert_eq!(t2_calls.load(Ordering::SeqCst), 1);
    assert_eq!(q_calls.load(Ordering::SeqCst), 2);
    let prov_mix = poll_mix["extensions"]["gap"]["provenance"]
        .as_array()
        .expect("poll_mix provenance");
    assert!(
        prov_mix
            .iter()
            .any(|p| p["operation"] == "untrusted.secretOrders" && p["trust"] == "T2"),
        "mixed FOREACH_ITEM provenance must include untrusted.secretOrders: {raw_poll_mix}"
    );
    let ver_mix = verify_execution_receipt_json(
        &serde_json::to_string(&poll_mix["extensions"]["gap"]["receipt"]).unwrap(),
        &vk,
        &ReceiptVerifyOptions::default(),
    )
    .expect("poll_mix receipt must verify");
    assert!(
        ver_mix
            .receipt
            .credential_subject
            .branches
            .iter()
            .any(|b| b.operation_id == "untrusted.secretOrders" && b.trust_tier == "T2"),
        "mixed FOREACH_ITEM VC branches must include untrusted.secretOrders"
    );
    let ts_mix = ver_mix
        .receipt
        .credential_subject
        .taint_summary
        .expect("poll_mix taintSummary");
    assert!(ts_mix.untrusted_input);
    assert!(ts_mix.sensitive_access);

    // 2. All-false `[false, false]` `FOREACH_ITEM` -> `@include(if: $useSecret)` must complete with `t2_calls == 0`
    // and MUST NOT attribute `untrusted.secretOrders` in provenance, VC `branches`, or `taintSummary`.
    q_calls.store(0, Ordering::SeqCst);
    t2_calls.store(0, Ordering::SeqCst);
    let (st_false, b_false, raw_false) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": r#"mutation {
                gap {
                    submitTask(input: {
                        strategy: DAG
                        steps: [
                            { id: "s0", gapql: "query { getBatchAllFalse { items } }" }
                            {
                                id: "s1"
                                dependsOn: ["s0"]
                                bindings: [{ fromStep: "s0", path: "/getBatchAllFalse/items/[*]", toVar: "useSecret", mode: FOREACH_ITEM }]
                                gapql: "query($useSecret: Boolean = false) { secretOrders @include(if: $useSecret) { id note } }"
                            }
                            { id: "s2", dependsOn: ["s1"], gapql: "query { orders { id } }" }
                        ]
                    }) { id state }
                }
            }"#
        }),
    )
    .await;
    assert_eq!(st_false, StatusCode::OK, "submit all-false: {raw_false}");
    let tid_false = b_false["data"]["gap"]["submitTask"]["id"]
        .as_str()
        .expect("tid_false")
        .to_owned();
    let (poll_false, raw_poll_false) = poll_task_terminal(&app, &tid_false, true).await;
    assert_eq!(
        poll_false["data"]["gap"]["task"]["state"], "COMPLETED",
        "all-false FOREACH_ITEM must complete: {raw_poll_false}"
    );
    assert_eq!(t2_calls.load(Ordering::SeqCst), 0);
    assert_eq!(q_calls.load(Ordering::SeqCst), 2);
    let prov_false = poll_false["extensions"]["gap"]["provenance"]
        .as_array()
        .expect("poll_false provenance");
    assert!(
        !prov_false
            .iter()
            .any(|p| p["operation"] == "untrusted.secretOrders"),
        "all-false FOREACH_ITEM provenance must NOT attribute skipped untrusted.secretOrders: {raw_poll_false}"
    );
    let ver_false = verify_execution_receipt_json(
        &serde_json::to_string(&poll_false["extensions"]["gap"]["receipt"]).unwrap(),
        &vk,
        &ReceiptVerifyOptions::default(),
    )
    .expect("poll_false receipt must verify");
    assert!(
        !ver_false
            .receipt
            .credential_subject
            .branches
            .iter()
            .any(|b| b.operation_id == "untrusted.secretOrders"),
        "all-false FOREACH_ITEM VC branches must NOT attribute skipped untrusted.secretOrders"
    );
    let ts_false = ver_false
        .receipt
        .credential_subject
        .taint_summary
        .expect("poll_false taintSummary");
    assert!(!ts_false.untrusted_input);
    assert!(!ts_false.sensitive_access);
}
