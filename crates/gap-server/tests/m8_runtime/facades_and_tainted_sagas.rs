//! Integration tests for `m8_runtime` (`facades_and_tainted_sagas`).

use crate::helpers::*;

// spec: FLOW-008, FLOW-011, NGC-032
#[tokio::test]
async fn tainted_saga_run_pipeline_bound_and_static_mutations_single_decide_approval_e2e() {
    let dir = TempDir::new().unwrap();
    let policies = setup_policies_dir(dir.path());
    fs::write(
        policies.join("03_t2_read.cedar"),
        r#"
@id("permit-t2-read-saga")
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

    let mut toml_str =
        build_server_toml(dir.path(), Some(&policies), true, false, false, "T1", true);
    toml_str.push_str(
        r#"

[[branches]]
id = "ext"
protocol = "openapi"
trust = "T2"

[branches.openapi]
spec = "shop.openapi.json"
base_url = "https://ext.mock.local"
"#,
    );
    let sf = load_server_file(dir.path(), &toml_str);
    let mutated = Arc::new(Mutex::new(Vec::new()));

    #[derive(Clone)]
    struct T2PlusT1Factory {
        mutated: Arc<Mutex<Vec<String>>>,
    }

    impl BranchFactory for T2PlusT1Factory {
        fn build_branch<'a>(
            &'a self,
            _server_file: &'a ServerFile,
            _branch_index: usize,
            branch: &'a BranchSpec,
            _branch_uid: BranchUid,
        ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
            let mutated = Arc::clone(&self.mutated);
            Box::pin(async move {
                if branch.id.as_str() == "ext" {
                    let sdl = "type ExtNote { id: ID! sku: String! }\ntype Query { ext_notes: [ExtNote!]! }\n";
                    let desc = ConnectorDescription {
                        connector_id: "ext".to_owned(),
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
                        operations: vec![OperationDescriptor {
                            name: "ext_notes".to_owned(),
                            kind: OpKind::Query as i32,
                            description: "T2 external notes".to_owned(),
                            input_schema: None,
                            output_schema: None,
                            side_effect_hint: SideEffectHint::SeNone as i32,
                            idempotent_hint: true,
                            supports_dry_run: false,
                            compensation_operation: String::new(),
                            examples: Vec::new(),
                            cost_weight: 1,
                            pagination: 0,
                            key_fields: vec!["id".to_owned()],
                            annotations: HashMap::new(),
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
                            m.insert("id".to_owned(), Value::String("ext-1".to_owned()));
                            m.insert("sku".to_owned(), Value::String("tainted-sku".to_owned()));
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
                let connector = mock_shop_connector(branch.id.as_str(), mutated);
                wrap_connector(&branch.id, connector).await
            })
        }
    }

    let factory = T2PlusT1Factory {
        mutated: Arc::clone(&mutated),
    };
    let assembled = assemble(&sf, &factory).await.unwrap();
    let app = router(Arc::clone(&assembled.app_state));

    let pipe_query = r#"
        mutation {
          gap {
            runPipeline(input: {
              saga: true
              idempotencyKey: "http-tainted-saga-1"
              steps: [
                { id: "s1", gapql: "{ ext_notes { id sku } }" },
                {
                  id: "s2", dependsOn: ["s1"],
                  gapql: "mutation ($sku: String!) { createOrder(sku: $sku) { id sku } }",
                  bindings: [{ fromStep: "s1", path: "/ext_notes/0/sku", toVar: "sku", mode: VALUE }]
                },
                { id: "s3", dependsOn: ["s2"], gapql: "mutation { createOrder(sku: \"static-sku\") { id sku } }" }
              ]
            }) { taskId state pendingApproval { id action summary } }
          }
        }
    "#;

    let (r_st, r_body) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({ "query": pipe_query }),
    )
    .await;
    assert_eq!(r_st, StatusCode::OK, "runPipeline body: {r_body}");
    let run_res = &r_body["data"]["gap"]["runPipeline"];
    assert_eq!(run_res["state"], "INPUT_REQUIRED", "body: {r_body}");
    assert!(mutated.lock().unwrap().is_empty());
    let summary = run_res["pendingApproval"]["summary"].as_str().unwrap();
    assert!(
        summary.contains("step `s2` `shop.createOrder`"),
        "pendingApproval summary must disclose bound step s2: {summary}"
    );

    let task_id = run_res["taskId"].as_str().unwrap().to_owned();
    let approval_id = run_res["pendingApproval"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // 1. Self-approval by requester fails four-eyes check.
    let (self_st, self_body) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({
            "query": "mutation ($tid: ID!, $aid: ID!) { gap { decideApproval(taskId: $tid, approvalId: $aid, decision: APPROVE) { state } } }",
            "variables": { "tid": task_id, "aid": approval_id }
        }),
    )
    .await;
    assert!(
        self_st != StatusCode::OK
            || self_body
                .get("errors")
                .is_some_and(|e| e.as_array().is_some_and(|a| !a.is_empty())),
        "self-approval must fail closed: status={self_st} body={self_body}"
    );
    assert!(mutated.lock().unwrap().is_empty());

    // 2. Single distinct admin approval completes BOTH bound (s2) and static (s3) mutations.
    let (ok_st, ok_body) = post_json(
        &app,
        "/graphql",
        "key-admin",
        json!({
            "query": "mutation ($tid: ID!, $aid: ID!) { gap { decideApproval(taskId: $tid, approvalId: $aid, decision: APPROVE) { state steps { id state } } } }",
            "variables": { "tid": task_id, "aid": approval_id }
        }),
    )
    .await;
    assert_eq!(ok_st, StatusCode::OK, "decideApproval body: {ok_body}");
    assert_eq!(
        ok_body["data"]["gap"]["decideApproval"]["state"], "COMPLETED",
        "single decideApproval must complete tainted bound+static saga: {ok_body}"
    );
    assert_eq!(
        *mutated.lock().unwrap(),
        vec!["shop.createOrder".to_owned(), "shop.createOrder".to_owned()]
    );

    // 3. Rejection via DENY executes 0 mutations.
    mutated.lock().unwrap().clear();
    let pipe_query_rej = pipe_query.replace("http-tainted-saga-1", "http-tainted-saga-2");
    let (rj_st, rj_body) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({ "query": pipe_query_rej }),
    )
    .await;
    assert_eq!(rj_st, StatusCode::OK, "runPipeline reject: {rj_body}");
    let tid2 = rj_body["data"]["gap"]["runPipeline"]["taskId"]
        .as_str()
        .unwrap()
        .to_owned();
    let aid2 = rj_body["data"]["gap"]["runPipeline"]["pendingApproval"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let (den_st, den_body) = post_json(
        &app,
        "/graphql",
        "key-admin",
        json!({
            "query": "mutation ($tid: ID!, $aid: ID!) { gap { decideApproval(taskId: $tid, approvalId: $aid, decision: DENY, note: \"nope\") { state } } }",
            "variables": { "tid": tid2, "aid": aid2 }
        }),
    )
    .await;
    assert_eq!(den_st, StatusCode::OK, "deny decideApproval: {den_body}");
    assert_eq!(
        den_body["data"]["gap"]["decideApproval"]["state"],
        "REJECTED"
    );
    assert!(mutated.lock().unwrap().is_empty());
}

// spec: CMP-007, CMP-028, SEC-083
#[tokio::test]
async fn mcp_and_agui_pipeline_steps_spotlight_t2_branch_data() {
    let dir = TempDir::new().unwrap();
    let (_assembled, app, _mutated, _sf) =
        assemble_mock_shop(&dir, false, true, false, false, "T2", true).await;

    let pipe_query = r#"{ gap { pipeline(input: { steps: [{ id: "s1", gapql: "{ orders(first: 1) { id sku } }" }] }) { taskId state steps { id status data } } } }"#;

    // 1. MCP `POST /mcp` tools/call `gap_query` executing `gap { pipeline }` over a T2 branch.
    let (init_st, init_body) = post_mcp_json(
        &app,
        "key-readonly",
        "server/discover",
        None,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "server/discover",
            "params": {
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                    "io.modelcontextprotocol/clientCapabilities": {}
                }
            }
        }),
    )
    .await;
    assert_eq!(init_st, StatusCode::OK, "mcp discover: {init_body}");

    let (mcp_st, mcp_body) = post_mcp_json(
        &app,
        "key-readonly",
        "tools/call",
        Some("gap_query"),
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "gap_query",
                "arguments": { "query": pipe_query },
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                    "io.modelcontextprotocol/clientCapabilities": {}
                }
            }
        }),
    )
    .await;
    assert_eq!(mcp_st, StatusCode::OK, "mcp pipeline call: {mcp_body}");
    let mcp_text = mcp_body["result"]["content"][0]["text"]
        .as_str()
        .expect("mcp content text");
    assert!(
        mcp_text.contains("<gap:untrusted source=\"shop/shop.orders\">"),
        "MCP pipeline step data from T2 branch must be spotlighted: {mcp_text}"
    );
    assert!(
        mcp_text.contains("sku-alpha") && mcp_text.contains("</gap:untrusted>"),
        "MCP spotlight wrapper must enclose T2 step payload: {mcp_text}"
    );
    let prov = mcp_body["result"]["structuredContent"]["extensions"]["gap"]["provenance"]
        .as_array()
        .expect("extensions.gap.provenance must be populated for T2 pipeline step");
    assert!(
        prov.iter()
            .any(|p| p["branch"] == "shop" && p["trust"] == "T2"),
        "expected T2 shop provenance entry, got: {prov:?}"
    );

    // 2. AG-UI `POST /ag-ui` executing the same `gap { pipeline }` query over a T2 branch.
    let (agui_st, agui_bytes) = post_raw_bytes(
        &app,
        "/ag-ui",
        "key-readonly",
        json!({
            "threadId": "th-pipe-t2",
            "runId": "r-pipe-t2",
            "forwardedProps": {
                "gapql": pipe_query
            }
        }),
    )
    .await;
    assert_eq!(agui_st, StatusCode::OK);
    let sse = String::from_utf8_lossy(&agui_bytes);
    let mut tool_contents = Vec::new();
    let mut text_deltas = Vec::new();
    for line in sse.lines() {
        let Some(payload) = line.strip_prefix("data: ") else {
            continue;
        };
        if let Ok(ev) = serde_json::from_str::<Value>(payload) {
            match ev["type"].as_str() {
                Some("TOOL_CALL_RESULT") => {
                    if let Some(c) = ev["content"].as_str() {
                        tool_contents.push(c.to_owned());
                    }
                }
                Some("TEXT_MESSAGE_CONTENT") => {
                    if let Some(d) = ev["delta"].as_str() {
                        text_deltas.push(d.to_owned());
                    }
                }
                _ => {}
            }
        }
    }
    let joined_tcr = tool_contents.join("");
    let joined_txt = text_deltas.join("");
    assert!(
        joined_tcr.contains("<gap:untrusted source=\"shop/shop.orders\">"),
        "AG-UI TOOL_CALL_RESULT must spotlight T2 pipeline step data: {joined_tcr}"
    );
    assert!(
        joined_txt.contains("<gap:untrusted source=\"shop/shop.orders\">"),
        "AG-UI TEXT_MESSAGE_CONTENT must spotlight T2 pipeline step data: {joined_txt}"
    );
}

// spec: REC-007
#[tokio::test]
async fn async_read_receipt_sequencer_backpressure_never_emits_dangling_pending_uri() {
    use gap_core::error::{ErrorCode, GapError};
    use gap_core::ids::TenantId;
    use gap_sec::audit::anchor::AnchorProof;
    use gap_sec::audit::receipt::PendingReceipt;
    use gap_sec::crypto::Ed25519SigningKey;
    use gap_transport::{AppState, AuditRecordMeta, AuditSequencerHook};

    #[derive(Debug)]
    struct BusySequencerHook;

    impl AuditSequencerHook for BusySequencerHook {
        fn ensure_chain_commitment(&self, _tenant: &TenantId) -> Result<String, GapError> {
            Ok("00".repeat(32))
        }

        fn append_standard_async(
            &self,
            _tenant: &TenantId,
            _actor_chain: Vec<String>,
            _action: &str,
            _resource: &str,
            _decision: &str,
            _details_json: &str,
            _request_id: &str,
            _plan_hash: &str,
            _pending_anchor_uri: &str,
            _task_id: Option<String>,
        ) -> Result<PendingReceipt, GapError> {
            Err(GapError::new(
                ErrorCode::Overloaded,
                "audit sequencer bounded MPSC queue saturated",
            ))
        }

        fn append_sync_read_receipt(
            &self,
            _tenant: &TenantId,
            _actor_chain: Vec<String>,
            _action: &str,
            _resource: &str,
            _decision: &str,
            _details_json: &str,
        ) -> Result<AuditRecordMeta, GapError> {
            Err(GapError::new(ErrorCode::Overloaded, "busy"))
        }

        fn append_privileged(
            &self,
            _tenant: &TenantId,
            _actor_chain: Vec<String>,
            _action: &str,
            _resource: &str,
            _decision: &str,
            _details_json: &str,
        ) -> Result<AuditRecordMeta, GapError> {
            Err(GapError::new(ErrorCode::Overloaded, "busy"))
        }

        fn maybe_anchor_and_inclusion_proof(
            &self,
            _tenant: &TenantId,
            _seq: u64,
            _signing_key: &Ed25519SigningKey,
            _key_id: &str,
            _pseudonymous_chain_id: bool,
        ) -> Result<Option<AnchorProof>, GapError> {
            Ok(None)
        }
    }

    let dir = TempDir::new().unwrap();
    let (assembled, _app, _, _) =
        assemble_mock_shop(&dir, true, false, false, false, "T0", false).await;

    let base = &assembled.app_state;
    let mut receipt_cfg = base.receipt_config.clone();
    receipt_cfg.receipts_enabled = true;
    receipt_cfg.sync_read_receipts = false;

    // 1. Saturated/backpressured `AuditSequencerHook` returns `StoreError::Busy` ->
    //    must surface an error and NEVER emit a synthetic `gap://receipts/...` URI.
    let mut busy_state = AppState::try_new(
        Arc::clone(&base.snapshot),
        Arc::clone(&base.registry),
        Arc::clone(&base.plan_cache),
        base.config.clone(),
        Arc::clone(&base.metrics),
    )
    .unwrap()
    .with_receipt_config(receipt_cfg.clone())
    .with_audit_sequencer(Arc::new(BusySequencerHook));
    if let Some(ref ps) = base.policy_store {
        busy_state = busy_state.with_policy_store(Arc::clone(ps));
    }
    let busy_app = router(Arc::new(busy_state));

    let (st_busy, body_busy) = post_json(
        &busy_app,
        "/graphql",
        "key-readonly",
        json!({
            "query": "{ orders(first: 1) { id sku } }",
            "extensions": { "gap": { "features": ["executionReceipt"] } }
        }),
    )
    .await;
    assert_eq!(st_busy, StatusCode::OK, "busy response: {body_busy}");
    let busy_text = serde_json::to_string(&body_busy).unwrap();
    assert!(
        !busy_text.contains("gap://receipts/"),
        "backpressured sequencer must NEVER emit a dangling synthetic gap://receipts/ URI: {busy_text}"
    );
    assert!(
        body_busy["extensions"]["gap"]["receipt"].is_null(),
        "receipt must be omitted on sequencer backpressure: {body_busy}"
    );
    assert!(
        body_busy["errors"].as_array().is_some_and(|errs| errs
            .iter()
            .any(|e| e["extensions"]["code"] == "GAP_OVERLOADED")),
        "expected explicit GAP_OVERLOADED error when sequencer rejects async enqueue: {body_busy}"
    );

    // 2. When `audit_sequencer` is `None` under `!sync_read_receipts`, no synthetic PendingReceipt is emitted.
    let mut no_seq_state = AppState::try_new(
        Arc::clone(&base.snapshot),
        Arc::clone(&base.registry),
        Arc::clone(&base.plan_cache),
        base.config.clone(),
        Arc::clone(&base.metrics),
    )
    .unwrap()
    .with_receipt_config(receipt_cfg);
    if let Some(ref ps) = base.policy_store {
        no_seq_state = no_seq_state.with_policy_store(Arc::clone(ps));
    }
    let no_seq_app = router(Arc::new(no_seq_state));

    let (st_none, body_none) = post_json(
        &no_seq_app,
        "/graphql",
        "key-readonly",
        json!({
            "query": "{ orders(first: 1) { id sku } }",
            "extensions": { "gap": { "features": ["executionReceipt"] } }
        }),
    )
    .await;
    assert_eq!(
        st_none,
        StatusCode::OK,
        "no-sequencer response: {body_none}"
    );
    let none_text = serde_json::to_string(&body_none).unwrap();
    assert!(
        !none_text.contains("gap://receipts/"),
        "missing sequencer must never synthesize dangling gap://receipts/ URI: {none_text}"
    );
    assert!(body_none["extensions"]["gap"]["receipt"].is_null());
}

// spec: FED-003, FED-005, FED-008
#[tokio::test]
async fn inbound_peer_underscore_operation_enforces_branch_cedar_and_pinned_desc_hash() {
    let dir = TempDir::new().unwrap();
    let _spec = minimal_openapi_doc(dir.path());
    let policies_dir = setup_policies_dir(dir.path());
    let sqlite_path = dir.path().join("state/gap.db");
    let hash_ro = hex_encode(&blake3_hash(b"key-readonly"));
    let hash_op = hex_encode(&blake3_hash(b"key-operator"));
    let toml_text = format!(
        r#"
profile = "dev"

[storage]
sqlite_path = "{}"

[security]
policy_dir = "{}"

[federation]
node_id = "peer-underscore-test"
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

[[api_keys]]
id = "operator"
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
    let mutated = Arc::new(Mutex::new(Vec::new()));

    #[derive(Clone)]
    struct TwoBranchOpFactory {
        mutated: Arc<Mutex<Vec<String>>>,
    }
    impl BranchFactory for TwoBranchOpFactory {
        fn build_branch<'a>(
            &'a self,
            _server_file: &'a ServerFile,
            _branch_index: usize,
            branch: &'a BranchSpec,
            _branch_uid: BranchUid,
        ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
            let m = Arc::clone(&self.mutated);
            Box::pin(async move {
                let id = branch.id.as_str();
                let sdl = if id == "ext" {
                    r#"
type ExtOrder { id: ID! sku: String! }
type ExtMutOut { id: ID! ok: Boolean! }
type Query { ext_orders(first: Int): [ExtOrder!]! }
type Mutation { ext_deleteOrder(id: ID!): ExtMutOut! }
"#
                } else {
                    r#"
type Order { id: ID! sku: String! }
type MutOut { id: ID! ok: Boolean! }
type Query { orders(first: Int): [Order!]! }
type Mutation { createOrder(sku: String!): Order! }
"#
                };
                let ops = if id == "ext" {
                    vec![
                        OperationDescriptor {
                            name: "ext_orders".to_owned(),
                            kind: OpKind::Query as i32,
                            description: "T2 query".to_owned(),
                            side_effect_hint: SideEffectHint::SeNone as i32,
                            idempotent_hint: true,
                            cost_weight: 1,
                            ..OperationDescriptor::default()
                        },
                        OperationDescriptor {
                            name: "ext_deleteOrder".to_owned(),
                            kind: OpKind::Mutation as i32,
                            description: "T2 delete".to_owned(),
                            side_effect_hint: SideEffectHint::SeIrreversible as i32,
                            cost_weight: 1,
                            ..OperationDescriptor::default()
                        },
                    ]
                } else {
                    vec![
                        OperationDescriptor {
                            name: "orders".to_owned(),
                            kind: OpKind::Query as i32,
                            description: "T0 query".to_owned(),
                            side_effect_hint: SideEffectHint::SeNone as i32,
                            idempotent_hint: true,
                            cost_weight: 1,
                            ..OperationDescriptor::default()
                        },
                        OperationDescriptor {
                            name: "createOrder".to_owned(),
                            kind: OpKind::Mutation as i32,
                            description: "T0 create".to_owned(),
                            side_effect_hint: SideEffectHint::SeReversible as i32,
                            idempotent_hint: true,
                            cost_weight: 1,
                            ..OperationDescriptor::default()
                        },
                    ]
                };
                let desc = ConnectorDescription {
                    connector_id: id.to_owned(),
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
                    operations: ops,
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
                        row.insert("sku".to_owned(), Value::String("sku-alpha".to_owned()));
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
                        m.lock().unwrap().push(req.operation.clone());
                        let mut out = Map::new();
                        out.insert("id".to_owned(), Value::String("ord-new".to_owned()));
                        out.insert("sku".to_owned(), Value::String("s".to_owned()));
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
        &TwoBranchOpFactory {
            mutated: Arc::clone(&mutated),
        },
    )
    .await
    .unwrap();
    let app = router(Arc::clone(&assembled.app_state));

    // 1. Underscore-form Query targeting T2 branch (`ext_ext_orders`) must resolve to branch `ext` (T2)
    //    and be denied by Cedar (403 Forbidden), never falling back to branch="peer" with T0/default.
    let (ext_st, ext_body) = post_json(
        &app,
        "/gap/ngc/v1/Query",
        "key-readonly",
        json!({
            "ctx": { "requestId": "req-u-t2", "tenantId": "default", "remainingCostUnits": 100 },
            "operation": "ext_ext_orders",
            "arguments": { "first": 1 }
        }),
    )
    .await;
    assert_eq!(
        ext_st,
        StatusCode::FORBIDDEN,
        "underscore T2 operation must be forbidden by Cedar: {ext_body}"
    );

    // 2. Underscore-form Query targeting T0 branch (`shop_orders`) must still enforce `x-gap-desc-hash`
    //    drift pinning (cannot bypass `operation_desc_hash_for_ctx` via underscore form).
    let drift_req = Request::builder()
        .method("POST")
        .uri("/gap/ngc/v1/Query")
        .header(CONTENT_TYPE, "application/json")
        .header(AUTHORIZATION, "Bearer key-readonly")
        .header(gap_ngc_sdk::peer::HDR_PINNED_DESC_HASH, "ff".repeat(32))
        .body(Body::from(
            json!({
                "ctx": { "requestId": "req-u-drift", "tenantId": "default", "remainingCostUnits": 100 },
                "operation": "shop_orders",
                "arguments": { "first": 1 }
            })
            .to_string(),
        ))
        .unwrap();
    let drift_resp = app.clone().oneshot(drift_req).await.unwrap();
    assert_eq!(
        drift_resp.status(),
        StatusCode::PRECONDITION_FAILED,
        "mismatched x-gap-desc-hash on underscore operation must trigger DRIFT (412)"
    );

    // 3. Underscore-form Query on `shop_orders` with matching desc_hash succeeds.
    let snap = assembled.snapshot_handle.pin();
    let shop_desc_hash = snap
        .branches
        .values()
        .find(|b| b.id.as_str() == "shop")
        .and_then(|b| b.operations.iter().find(|o| o.id.name() == "orders"))
        .map(|o| hex_encode(&o.desc_hash))
        .expect("shop.orders desc_hash");
    let ok_req = Request::builder()
        .method("POST")
        .uri("/gap/ngc/v1/Query")
        .header(CONTENT_TYPE, "application/json")
        .header(AUTHORIZATION, "Bearer key-readonly")
        .header(gap_ngc_sdk::peer::HDR_PINNED_DESC_HASH, shop_desc_hash)
        .body(Body::from(
            json!({
                "ctx": { "requestId": "req-u-ok", "tenantId": "default", "remainingCostUnits": 100 },
                "operation": "shop_orders",
                "arguments": { "first": 1 }
            })
            .to_string(),
        ))
        .unwrap();
    let ok_resp = app.clone().oneshot(ok_req).await.unwrap();
    assert_eq!(ok_resp.status(), StatusCode::OK);

    // 4. Underscore-form Mutate on T2 branch (`ext_ext_deleteOrder`) must be forbidden by Cedar (403).
    let (mut_st, mut_body) = post_json(
        &app,
        "/gap/ngc/v1/Mutate",
        "key-operator",
        json!({
            "ctx": {
                "requestId": "req-u-mut-t2",
                "tenantId": "default",
                "remainingCostUnits": 100,
                "idempotencyKey": "idem-u-t2"
            },
            "operation": "ext_ext_deleteOrder",
            "arguments": { "id": "ord-1" }
        }),
    )
    .await;
    assert_eq!(
        mut_st,
        StatusCode::FORBIDDEN,
        "underscore T2 mutation must be forbidden by Cedar: {mut_body}"
    );
    assert!(mutated.lock().unwrap().is_empty());
}

// spec: FED-005, FED-008, INV-04, SEC-084
#[tokio::test]
async fn join_rhs_t2_branch_escalates_session_risk_and_enforces_rhs_cedar_forbid() {
    #[derive(Clone)]
    struct JoinT2RhsFactory {
        mutated: Arc<Mutex<Vec<String>>>,
        branch_inputs: Arc<Mutex<Vec<gap_snapshot::BranchInput>>>,
    }
    impl BranchFactory for JoinT2RhsFactory {
        fn build_branch<'a>(
            &'a self,
            _server_file: &'a ServerFile,
            _branch_index: usize,
            branch: &'a BranchSpec,
            branch_uid: BranchUid,
        ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
            let mutated = Arc::clone(&self.mutated);
            let branch_inputs = Arc::clone(&self.branch_inputs);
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
type MutOut { id: ID! ok: Boolean! }
type Query { users: [User!]! @cost(weight: 1, listSize: 5) }
type Mutation { createOrder(sku: String!): MutOut! @cost(weight: 1) }
"#,
                        vec![
                            OperationDescriptor {
                                name: "users".to_owned(),
                                kind: OpKind::Query as i32,
                                description: "T0 users".to_owned(),
                                side_effect_hint: SideEffectHint::SeNone as i32,
                                idempotent_hint: true,
                                cost_weight: 1,
                                ..OperationDescriptor::default()
                            },
                            OperationDescriptor {
                                name: "createOrder".to_owned(),
                                kind: OpKind::Mutation as i32,
                                description: "T0 reversible create".to_owned(),
                                side_effect_hint: SideEffectHint::SeReversible as i32,
                                idempotent_hint: true,
                                cost_weight: 1,
                                ..OperationDescriptor::default()
                            },
                        ],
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
                    .on_query(move |_, _| {
                        let row = if id == "users" {
                            json!({ "id": "u-1" })
                        } else {
                            json!({ "id": "n-1", "user_id": "u-1", "body": "untrusted-rhs-note" })
                        };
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
                    .on_mutate(move |req, _| {
                        mutated.lock().unwrap().push(req.operation.clone());
                        let row = json!({ "id": "ord-1", "ok": true });
                        Ok(MutateResponse {
                            outcome: MutationOutcome::OutcomeApplied as i32,
                            result: Some(json_map_to_prost_struct(row.as_object().unwrap())),
                            ..MutateResponse::default()
                        })
                    });
                wrap_connector(&branch.id, conn).await
            })
        }
    }

    let hash_op = hex_encode(&blake3_hash(b"key-operator"));
    let hash_adm1 = hex_encode(&blake3_hash(b"key-adm1"));
    let hash_adm2 = hex_encode(&blake3_hash(b"key-adm2"));
    let build_join_app = |allow_t2_read: bool| {
        let dir = TempDir::new().unwrap();
        let _spec = minimal_openapi_doc(dir.path());
        let policies_dir = setup_policies_dir(dir.path());
        if allow_t2_read {
            fs::write(
                policies_dir.join("03_t2_read.cedar"),
                r#"
@id("permit-t2-join-read")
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
        }
        let sqlite_path = dir.path().join("state/gap.db");
        let toml_text = format!(
            r#"
profile = "dev"

[storage]
sqlite_path = "{}"

[security]
policy_dir = "{}"
four_eyes_approval = true

[auth]
allow_anonymous = false

[[api_keys]]
id = "operator"
key_hash = "{hash_op}"
tenant = "default"
scopes = ["read:all", "mutate:run"]

[[api_keys]]
id = "adm1"
key_hash = "{hash_adm1}"
tenant = "default"
scopes = ["admin", "read:all", "admin:ingest", "admin:schema", "tasks:decide"]

[[api_keys]]
id = "adm2"
key_hash = "{hash_adm2}"
tenant = "default"
scopes = ["admin", "read:all", "admin:ingest", "admin:schema", "tasks:decide"]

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
        let mutated = Arc::new(Mutex::new(Vec::new()));
        let branch_inputs = Arc::new(Mutex::new(Vec::new()));
        let sf = load_server_file(dir.path(), &toml_text);
        async move {
            let assembled = assemble(
                &sf,
                &JoinT2RhsFactory {
                    mutated: Arc::clone(&mutated),
                    branch_inputs: Arc::clone(&branch_inputs),
                },
            )
            .await
            .unwrap();
            let app = router(Arc::clone(&assembled.app_state));
            // Startup ING-003 / FED-005: T2 @join remains PROPOSED and is not promotable via decideProposal.
            assert_eq!(
                assembled.app_state.snapshot.pin().joins.active_edge_count(),
                0
            );
            let (pr_st, pr_body) = post_json(
                &app,
                "/graphql",
                "key-adm1",
                json!({ "query": "{ gap { proposals { nodes { id status } } } }" }),
            )
            .await;
            assert_eq!(pr_st, StatusCode::OK, "proposals: {pr_body}");
            assert_eq!(
                pr_body["data"]["gap"]["proposals"]["nodes"][0]["status"],
                "PROPOSED"
            );
            let pid = pr_body["data"]["gap"]["proposals"]["nodes"][0]["id"]
                .as_str()
                .expect("proposal id")
                .to_owned();
            let (_a1_st, a1_body) = post_json(
                &app,
                "/graphql",
                "key-adm1",
                json!({
                    "query": "mutation($id: ID!) { gap { decideProposal(id: $id, decision: APPROVE) { id status } } }",
                    "variables": { "id": pid }
                }),
            )
            .await;
            assert!(
                a1_body["errors"].is_array(),
                "PROPOSED T2 @join must not be directly promotable via decideProposal: {a1_body}"
            );

            // Install defense-in-depth Snapshot with active T0 -> T2 @join edge to exercise
            // `RequestPolicyVisibility` + `evaluate_authz` + `SessionRiskTracker` on RHS T2 reads.
            let cur_snap = assembled.snapshot_handle.pin();
            let inputs = branch_inputs.lock().unwrap().clone();
            let users_uid = inputs
                .iter()
                .find(|b| b.id.as_str() == "users")
                .unwrap()
                .uid;
            let active_graph = gap_core::joingraph::JoinGraph::from_active_only(vec![
                gap_core::joingraph::JoinEdge {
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
                },
            ]);
            let fed_comp = gap_snapshot::compose_with_active_joins(&inputs, &active_graph).unwrap();
            let next_snap = gap_server::runtime_m8::build_indexed_snapshot(
                &cur_snap,
                fed_comp.composition,
                fed_comp.joins,
                &inputs,
                &assembled.config,
            );
            assembled.snapshot_handle.publish(next_snap).unwrap();
            assert_eq!(
                assembled.app_state.snapshot.pin().joins.active_edge_count(),
                1
            );
            (dir, assembled, app, mutated)
        }
    };

    // Part A: Default Cedar denies T2 RHS `@join` field (`ext_notes`) with 403 GAP_FORBIDDEN even though LHS (`users`) is T0.
    let (_dir_a, _asm_a, app_a, _mut_a) = build_join_app(false).await;
    let (deny_st, deny_body) = post_json(
        &app_a,
        "/graphql",
        "key-operator",
        json!({ "query": "{ users { id ext_notes { id body } } }" }),
    )
    .await;
    assert_eq!(deny_st, StatusCode::FORBIDDEN, "rhs deny body: {deny_body}");
    assert!(
        deny_body["errors"]
            .as_array()
            .is_some_and(|e| e.iter().any(|x| x["extensions"]["code"] == "GAP_FORBIDDEN")),
        "RHS T2 @join field must trigger GAP_FORBIDDEN under default Cedar: {deny_body}"
    );
    assert!(
        deny_body["data"].is_null(),
        "forbidden RHS T2 @join query must return no data: {deny_body}"
    );
    assert!(
        !serde_json::to_string(&deny_body)
            .unwrap()
            .contains("untrusted-rhs-note"),
        "forbidden RHS T2 @join must not leak RHS data: {deny_body}"
    );

    // Part B: Even with T2 read permitted by Cedar, FED-005 normatively excludes T2 branches from
    // cross-trust `@join` edges (`spec/13-federation.md`, `spec/17-local-lan-and-scale.md`).
    // Querying the synthetic T0 -> T2 `@join` must still fail closed with `GAP_FORBIDDEN`, while
    // reading the T2 branch directly escalates `SessionRiskTracker` (`Rule-of-Two` A-taint) and
    // blocks a subsequent REVERSIBLE `createOrder` in the same session without human approval.
    let (_dir_b, asm_b, app_b, mut_b) = build_join_app(true).await;
    let (join_st, join_body) = post_json(
        &app_b,
        "/graphql",
        "key-operator",
        json!({ "query": "{ users { id ext_notes { id body } } }" }),
    )
    .await;
    assert_eq!(
        join_st,
        StatusCode::UNPROCESSABLE_ENTITY,
        "FED-005 forbids cross-trust T0 -> T2 @join even when Cedar permits T2 read: {join_body}"
    );
    assert!(
        join_body["errors"]
            .as_array()
            .is_some_and(|e| e.iter().any(|x| x["extensions"]["code"] == "GAP_FORBIDDEN")),
        "expected GAP_FORBIDDEN from FED-005 cross-trust T2 join guard: {join_body}"
    );

    let (ok_st, ok_body) = post_json(
        &app_b,
        "/graphql",
        "key-operator",
        json!({ "query": r#"{ ext_notes(user_id: "u-1") { id body } }"# }),
    )
    .await;
    assert_eq!(ok_st, StatusCode::OK, "direct t2 read body: {ok_body}");
    assert_eq!(
        ok_body["data"]["ext_notes"][0]["body"],
        "untrusted-rhs-note"
    );

    let principal = gap_core::context::Principal::new(
        "operator",
        gap_core::context::PrincipalKind::Service,
        gap_core::ids::TenantId::default_tenant(),
    );
    let fallback_ctx = format!("{}:{}:", principal.tenant.as_str(), principal.id);
    let (authz_ctx, assessment) = asm_b.app_state.session_risk.authz_context_for_principal(
        &principal,
        &fallback_ctx,
        gap_sec::session_risk::ActionRiskContribution {
            ingests_untrusted: false,
            accesses_sensitive: false,
            side_effect: gap_core::snapshot::SideEffectLevel::Reversible,
        },
        false,
    );
    assert!(
        assessment.prior_flags.a_ingested_untrusted
            && assessment.tainted_dataflow
            && authz_ctx.tainted_dataflow,
        "T2 RHS @join read must escalate SessionRiskTracker A-taint & tainted_dataflow on subsequent mutation: {assessment:?}"
    );

    let (mut_st, mut_body) = post_json(
        &app_b,
        "/graphql",
        "key-operator",
        json!({ "query": r#"mutation { createOrder(sku: "s1") { id ok } }"# }),
    )
    .await;
    assert_ne!(
        mut_st,
        StatusCode::OK,
        "unapproved REVERSIBLE mutation after T2 RHS @join must fail closed: {mut_body}"
    );
    assert!(
        mut_body["errors"]
            .as_array()
            .is_some_and(|e| e.iter().any(|x| x["extensions"]["code"] == "GAP_FORBIDDEN")),
        "expected GAP_FORBIDDEN after T2 RHS @join taint escalation: {mut_body}"
    );
    assert!(mut_b.lock().unwrap().is_empty());
}

// spec: FED-008, INV-09, INV-19, SEC-001, SEC-012
#[tokio::test]
async fn inbound_peer_mtls_only_rejects_cross_tenant_and_unbound_spiffe_on_server() {
    use gap_ngc_sdk::peer::{PeerTlsEvidence, with_peer_tls_evidence};

    let dir = TempDir::new().unwrap();
    let _ = minimal_openapi_doc(dir.path());
    let policies_dir = setup_policies_dir(dir.path());
    let sqlite_path = dir.path().join("state/gap.db");
    let hash_spiffe = hex_encode(&blake3_hash(b"mtls-only-placeholder-secret"));
    let ca_path = dir.path().join("ca.pem");
    let cert_path = dir.path().join("cert.pem");
    let key_path = dir.path().join("key.pem");
    let (cert_pem, key_pem) =
        gap_transport::Http3TlsConfig::self_signed_pem_for_dev(&["gap.internal".to_owned()])
            .expect("generate mTLS test PEM pair");
    fs::write(&ca_path, &cert_pem).unwrap();
    fs::write(&cert_path, &cert_pem).unwrap();
    fs::write(&key_path, &key_pem).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        for secret_path in [&ca_path, &cert_path, &key_path] {
            fs::set_permissions(secret_path, fs::Permissions::from_mode(0o600)).unwrap();
        }
    }

    let toml_text = format!(
        r#"
profile = "prod"

[gateway]
default_tenant = "acme"

[storage]
sqlite_path = "{}"

[security]
policy_dir = "{}"

[federation]
node_id = "peer-mtls-only"
inbound_enabled = true

[federation.mtls]
require_client_cert = true
ca_cert_secret = "file://{}"
cert_secret = "file://{}"
key_secret = "file://{}"

[auth]
allow_anonymous = false

[[api_keys]]
id = "spiffe://cluster.local/ns/gap/sa/agg-acme"
key_hash = "{hash_spiffe}"
tenant = "acme"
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
        ca_path.display(),
        cert_path.display(),
        key_path.display(),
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

    let mk_mtls_only_req = |uri: &str, body: Value| {
        Request::builder()
            .method("POST")
            .uri(uri)
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .unwrap()
    };

    // 1. Unbound SPIFFE SAN without bearer token -> 401 Unauthorized.
    let rogue_tls = PeerTlsEvidence {
        chain_verified: true,
        san_uris: vec!["spiffe://cluster.local/ns/gap/sa/rogue".to_owned()],
        subject_dn: Some("CN=rogue".to_owned()),
        sha256_thumbprint: Some("bb".repeat(32)),
    };
    let rogue_resp = with_peer_tls_evidence(
        Some(rogue_tls),
        app.clone().oneshot(mk_mtls_only_req(
            "/gap/ngc/v1/Query",
            json!({
                "ctx": { "requestId": "req-rogue", "tenantId": "acme", "remainingCostUnits": 100 },
                "operation": "shop.orders",
                "arguments": { "first": 1 }
            }),
        )),
    )
    .await
    .unwrap();
    assert_eq!(rogue_resp.status(), StatusCode::UNAUTHORIZED);

    // 2. Bound SPIFFE SAN attempting cross-tenant CallContext (`globex` != `acme`) -> 403 Forbidden.
    let acme_tls = PeerTlsEvidence {
        chain_verified: true,
        san_uris: vec!["spiffe://cluster.local/ns/gap/sa/agg-acme".to_owned()],
        subject_dn: Some("CN=agg-acme".to_owned()),
        sha256_thumbprint: Some("aa".repeat(32)),
    };
    let cross_tenant_resp = with_peer_tls_evidence(
        Some(acme_tls.clone()),
        app.clone().oneshot(mk_mtls_only_req(
            "/gap/ngc/v1/Query",
            json!({
                "ctx": { "requestId": "req-xtenant", "tenantId": "globex", "remainingCostUnits": 100 },
                "operation": "shop.orders",
                "arguments": { "first": 1 }
            }),
        )),
    )
    .await
    .unwrap();
    assert_eq!(cross_tenant_resp.status(), StatusCode::FORBIDDEN);

    // 3. Bound SPIFFE SAN with matching tenant `acme` succeeds on read (`read:all`),
    //    but ignores wire `claimed_principal.scopes` escalation (`mutate:run` / `admin:all`).
    let ok_query_resp = with_peer_tls_evidence(
        Some(acme_tls.clone()),
        app.clone().oneshot(mk_mtls_only_req(
            "/gap/ngc/v1/Query",
            json!({
                "ctx": { "requestId": "req-mtls-ok", "tenantId": "acme", "remainingCostUnits": 100 },
                "operation": "shop.orders",
                "arguments": { "first": 1 }
            }),
        )),
    )
    .await
    .unwrap();
    assert_eq!(ok_query_resp.status(), StatusCode::OK);

    let escalated_mut_resp = with_peer_tls_evidence(
        Some(acme_tls),
        app.oneshot(mk_mtls_only_req(
            "/gap/ngc/v1/Mutate",
            json!({
                "ctx": {
                    "requestId": "req-mtls-esc",
                    "tenantId": "acme",
                    "remainingCostUnits": 100,
                    "idempotencyKey": "idem-mtls-esc",
                    "principal": {
                        "id": "spiffe://cluster.local/ns/gap/sa/agg-acme",
                        "scopes": ["admin:all", "mutate:run"]
                    }
                },
                "operation": "shop.createOrder",
                "arguments": { "sku": "esc" }
            }),
        )),
    )
    .await
    .unwrap();
    assert_eq!(
        escalated_mut_resp.status(),
        StatusCode::FORBIDDEN,
        "wire claimed_principal.scopes must never escalate mTLS-only peer permissions"
    );
    assert!(mutated.lock().unwrap().is_empty());
}

// spec: INV-01, FED-002, FED-011
#[tokio::test]
async fn inbound_peer_rpc_pins_single_snapshot_generation_across_concurrent_swap() {
    let dir = TempDir::new().unwrap();
    let _ = minimal_openapi_doc(dir.path());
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

[audit]
receipts_enabled = true

[federation]
node_id = "peer-pin-test"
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

    let swap_target: Arc<Mutex<Option<Arc<gap_snapshot::SnapshotHandle>>>> =
        Arc::new(Mutex::new(None));
    let swap_in_query = Arc::clone(&swap_target);
    let swapped_gen = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let swapped_gen_in_query = Arc::clone(&swapped_gen);

    #[derive(Clone)]
    struct MidRpcSwapFactory {
        swap_target: Arc<Mutex<Option<Arc<gap_snapshot::SnapshotHandle>>>>,
        swapped_gen: Arc<std::sync::atomic::AtomicU64>,
    }
    impl BranchFactory for MidRpcSwapFactory {
        fn build_branch<'a>(
            &'a self,
            _server_file: &'a ServerFile,
            _branch_index: usize,
            branch: &'a BranchSpec,
            _branch_uid: BranchUid,
        ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
            let swap_target = Arc::clone(&self.swap_target);
            let swapped_gen = Arc::clone(&self.swapped_gen);
            Box::pin(async move {
                let mut conn =
                    mock_shop_connector(branch.id.as_str(), Arc::new(Mutex::new(Vec::new())));
                conn = conn.on_query(move |_req, _scope| {
                    if let Some(handle) = swap_target.lock().unwrap().as_ref().cloned() {
                        let cur = handle.pin();
                        let mut next = (*cur).clone();
                        next.generation = cur.generation + 1;
                        next.branch_set_hash = [0x99; 32];
                        let published = handle.publish(next).expect("publish gen+1 mid-RPC");
                        swapped_gen.store(published, std::sync::atomic::Ordering::Release);
                    }
                    let mut m = Map::new();
                    m.insert("id".to_owned(), Value::String("ord-pinned".to_owned()));
                    m.insert("sku".to_owned(), Value::String("sku-pinned".to_owned()));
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

    let sf = load_server_file(dir.path(), &toml_text);
    let assembled = assemble(
        &sf,
        &MidRpcSwapFactory {
            swap_target: swap_in_query,
            swapped_gen: swapped_gen_in_query,
        },
    )
    .await
    .unwrap();
    let initial_snap = assembled.snapshot_handle.pin();
    let gen1_spec_hash = hex_encode(&initial_snap.branch_set_hash);
    assert_eq!(initial_snap.generation, 1);
    *swap_target.lock().unwrap() = Some(Arc::clone(&assembled.snapshot_handle));

    let app = router(Arc::clone(&assembled.app_state));
    let req = Request::builder()
        .method("POST")
        .uri("/gap/ngc/v1/Query")
        .header(CONTENT_TYPE, "application/json")
        .header(AUTHORIZATION, "Bearer key-readonly")
        .header(gap_ngc_sdk::peer::HDR_REQUEST_PEER_RECEIPT, "true")
        .body(Body::from(
            json!({
                "ctx": {
                    "requestId": "req-pin-toctou",
                    "tenantId": "default",
                    "remainingCostUnits": 100,
                    "snapshotGeneration": 1
                },
                "operation": "shop.orders",
                "arguments": { "first": 1 }
            })
            .to_string(),
        ))
        .unwrap();
    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        swapped_gen.load(std::sync::atomic::Ordering::Acquire),
        2,
        "SnapshotHandle must have swapped from gen 1 to gen 2 mid-RPC"
    );
    assert_eq!(assembled.snapshot_handle.generation(), 2);

    let hdr_val = resp
        .headers()
        .get(gap_ngc_sdk::peer::HDR_PEER_RECEIPT)
        .expect("x-gap-peer-receipt header must be present")
        .to_str()
        .unwrap()
        .to_owned();
    let receipt: Value = serde_json::from_str(&hdr_val).unwrap();
    assert_eq!(
        receipt["peerSpecHash"], gen1_spec_hash,
        "GapPeerReceipt must pin gen 1 branch_set_hash even after gen 2 swapped mid-RPC: {receipt}"
    );
    assert_ne!(receipt["peerSpecHash"], "99".repeat(32));
}

// spec: CMP-007, CMP-028, SEC-083
#[tokio::test]
async fn mcp_and_agui_aliased_mygap_mypipe_spotlights_t2_branch_data() {
    let dir = TempDir::new().unwrap();
    let (_assembled, app, _mutated, _sf) =
        assemble_mock_shop(&dir, false, true, false, false, "T2", true).await;

    let pipe_query = r#"{ myGap: gap { myPipe: pipeline(input: { steps: [{ id: "s1", gapql: "{ orders(first: 1) { id sku } }" }] }) { mySteps: steps { id myData: data } } } }"#;

    let (init_st, _) = post_mcp_json(
        &app,
        "key-readonly",
        "server/discover",
        None,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "server/discover",
            "params": {
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                    "io.modelcontextprotocol/clientCapabilities": {}
                }
            }
        }),
    )
    .await;
    assert_eq!(init_st, StatusCode::OK);

    let (mcp_st, mcp_body) = post_mcp_json(
        &app,
        "key-readonly",
        "tools/call",
        Some("gap_query"),
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "gap_query",
                "arguments": { "query": pipe_query },
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                    "io.modelcontextprotocol/clientCapabilities": {}
                }
            }
        }),
    )
    .await;
    assert_eq!(mcp_st, StatusCode::OK, "mcp aliased pipeline: {mcp_body}");
    assert!(
        mcp_body["result"]["structuredContent"]["data"]["myGap"]["myPipe"].is_object(),
        "outer myGap.myPipe alias must be preserved: {mcp_body}"
    );
    let mcp_text = mcp_body["result"]["content"][0]["text"]
        .as_str()
        .expect("mcp content text");
    assert!(
        mcp_text.contains("<gap:untrusted source=\"shop/shop.orders\">"),
        "MCP aliased myGap.myPipe T2 step must be spotlighted: {mcp_text}"
    );
    assert!(
        mcp_text.contains("sku-alpha") && mcp_text.contains("</gap:untrusted>"),
        "MCP spotlight wrapper must enclose T2 payload: {mcp_text}"
    );

    let (agui_st, agui_bytes) = post_raw_bytes(
        &app,
        "/ag-ui",
        "key-readonly",
        json!({
            "threadId": "th-alias-pipe-t2",
            "runId": "r-alias-pipe-t2",
            "forwardedProps": { "gapql": pipe_query }
        }),
    )
    .await;
    assert_eq!(agui_st, StatusCode::OK);
    let sse = String::from_utf8_lossy(&agui_bytes);
    let mut tool_contents = Vec::new();
    let mut text_deltas = Vec::new();
    for line in sse.lines() {
        let Some(payload) = line.strip_prefix("data: ") else {
            continue;
        };
        let Ok(ev) = serde_json::from_str::<Value>(payload) else {
            continue;
        };
        match ev["type"].as_str() {
            Some("TOOL_CALL_RESULT") => {
                if let Some(c) = ev["content"].as_str() {
                    tool_contents.push(c.to_owned());
                }
            }
            Some("TEXT_MESSAGE_CONTENT") => {
                if let Some(d) = ev["delta"].as_str() {
                    text_deltas.push(d.to_owned());
                }
            }
            _ => {}
        }
    }
    let combined_tool = tool_contents.join("");
    let combined_text = text_deltas.join("");
    assert!(
        combined_tool.contains("<gap:untrusted source=\"shop/shop.orders\">")
            && combined_tool.contains("sku-alpha")
            && combined_tool.contains("</gap:untrusted>"),
        "AG-UI TOOL_CALL_RESULT must spotlight aliased myGap.myPipe T2 payload: {combined_tool}"
    );
    assert!(
        combined_text.contains("<gap:untrusted source=\"shop/shop.orders\">")
            && combined_text.contains("sku-alpha"),
        "AG-UI TEXT_MESSAGE_CONTENT must spotlight aliased myGap.myPipe T2 payload: {combined_text}"
    );
}

// spec: CMP-007, SEC-083
#[tokio::test]
async fn mcp_gap_task_and_gap_task_aliased_steps_spotlight_t2_steps_and_artifacts() {
    let dir = TempDir::new().unwrap();
    let (_assembled, app, _mutated, _sf) =
        assemble_mock_shop(&dir, false, true, false, false, "T2", true).await;

    let (sub_st, sub_body) = post_json(
        &app,
        "/graphql",
        "key-readonly",
        json!({
            "query": r#"mutation { gap { submitTask(input: { strategy: SINGLE, steps: [{ id: "s1", gapql: "{ myOrders: orders(first: 1) { id sku } }" }] }) { id state } } }"#
        }),
    )
    .await;
    assert_eq!(sub_st, StatusCode::OK, "submitTask: {sub_body}");
    let tid = sub_body["data"]["gap"]["submitTask"]["id"]
        .as_str()
        .expect("task id")
        .to_owned();
    assert_eq!(sub_body["data"]["gap"]["submitTask"]["state"], "COMPLETED");

    // 1. MCP `gap_task` get
    let (get_st, get_body) = post_mcp_json(
        &app,
        "key-readonly",
        "tools/call",
        Some("gap_task"),
        json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "gap_task",
                "arguments": { "action": "get", "id": tid },
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                    "io.modelcontextprotocol/clientCapabilities": {}
                }
            }
        }),
    )
    .await;
    assert_eq!(get_st, StatusCode::OK, "mcp gap_task get: {get_body}");
    let get_text = get_body["result"]["content"][0]["text"]
        .as_str()
        .expect("gap_task get text");
    assert!(
        get_text.contains("<gap:untrusted source=\"shop/") && get_text.contains("sku-alpha"),
        "gap_task get must spotlight T2 aliased step result & artifact data: {get_text}"
    );
    // Both `steps[0].result` and `artifacts[0].data` must be wrapped (2 occurrences of spotlight tag).
    assert!(
        get_text.matches("<gap:untrusted source=\"shop/").count() >= 2,
        "expected both step result and artifact data spotlighted in gap_task get: {get_text}"
    );
    assert_eq!(
        get_body["result"]["structuredContent"]["data"]["task"]["steps"][0]["result"]["myOrders"]
            [0]["sku"],
        "sku-alpha"
    );

    // 2. MCP `gap_task` list
    let (list_st, list_body) = post_mcp_json(
        &app,
        "key-readonly",
        "tools/call",
        Some("gap_task"),
        json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "gap_task",
                "arguments": { "action": "list" },
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                    "io.modelcontextprotocol/clientCapabilities": {}
                }
            }
        }),
    )
    .await;
    assert_eq!(list_st, StatusCode::OK, "mcp gap_task list: {list_body}");
    let list_text = list_body["result"]["content"][0]["text"]
        .as_str()
        .expect("gap_task list text");
    assert!(
        list_text.matches("<gap:untrusted source=\"shop/").count() >= 2,
        "gap_task list must spotlight T2 task steps & artifacts: {list_text}"
    );

    // 3. MCP `gap_query` `{ gap { task(id: ...) { ... } } }`
    let task_q = format!(
        r#"{{ gap {{ task(id: "{tid}") {{ id state steps {{ id state result }} artifacts {{ id mediaType data }} }} }} }}"#
    );
    let (gq_st, gq_body) = post_mcp_json(
        &app,
        "key-readonly",
        "tools/call",
        Some("gap_query"),
        json!({
            "jsonrpc": "2.0",
            "id": 12,
            "method": "tools/call",
            "params": {
                "name": "gap_query",
                "arguments": { "query": task_q },
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                    "io.modelcontextprotocol/clientCapabilities": {}
                }
            }
        }),
    )
    .await;
    assert_eq!(gq_st, StatusCode::OK, "mcp gap.task: {gq_body}");
    let gq_text = gq_body["result"]["content"][0]["text"]
        .as_str()
        .expect("mcp gap.task text");
    assert!(
        gq_text.matches("<gap:untrusted source=\"shop/").count() >= 2,
        "mcp gap.task must spotlight both aliased step result and artifact data: {gq_text}"
    );

    // 4. AG-UI `{ gap { task(id: ...) { ... } } }`
    let (ag_st, ag_bytes) = post_raw_bytes(
        &app,
        "/ag-ui",
        "key-readonly",
        json!({
            "threadId": "th-task-t2",
            "runId": "r-task-t2",
            "forwardedProps": { "gapql": task_q }
        }),
    )
    .await;
    assert_eq!(ag_st, StatusCode::OK);
    let ag_sse = String::from_utf8_lossy(&ag_bytes);
    assert!(
        ag_sse.matches("<gap:untrusted source=\\\"shop/").count() >= 2,
        "AG-UI gap.task must spotlight T2 aliased step result & artifact data: {ag_sse}"
    );
}

// spec: CMP-027, FLOW-011
#[tokio::test]
async fn agui_deny_interrupt_resume_transitions_real_approval_gate_task_to_rejected() {
    let dir = TempDir::new().unwrap();
    let (_assembled, app, mutated, _sf) =
        assemble_mock_shop(&dir, true, true, false, false, "T0", true).await;

    let (pipe_st, pipe_body) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({
            "query": r#"mutation { gap { runPipeline(input: { steps: [{ id: "s1", gapql: "mutation { deleteOrder(id: \"ord-1\") { id ok } }" }] }) { taskId state pendingApproval { id } } } }"#
        }),
    )
    .await;
    assert_eq!(pipe_st, StatusCode::OK, "runPipeline: {pipe_body}");
    assert_eq!(
        pipe_body["data"]["gap"]["runPipeline"]["state"],
        "INPUT_REQUIRED"
    );
    let task_id = pipe_body["data"]["gap"]["runPipeline"]["taskId"]
        .as_str()
        .expect("taskId")
        .to_owned();
    let approval_id = pipe_body["data"]["gap"]["runPipeline"]["pendingApproval"]["id"]
        .as_str()
        .expect("approvalId")
        .to_owned();

    let (agui_st, agui_bytes) = post_raw_bytes(
        &app,
        "/ag-ui",
        "key-admin",
        json!({
            "threadId": "th-deny-real",
            "runId": "r-deny-real",
            "resume": [{
                "interruptId": task_id,
                "status": "deny",
                "payload": {
                    "approvalId": approval_id,
                    "reason": "human rejected"
                }
            }]
        }),
    )
    .await;
    assert_eq!(agui_st, StatusCode::OK);
    let sse = String::from_utf8_lossy(&agui_bytes);
    assert!(
        !sse.contains("\"type\":\"RUN_ERROR\""),
        "AG-UI deny resume must not emit RUN_ERROR: {sse}"
    );
    assert!(
        sse.contains("\\\"decision\\\":\\\"DENY\\\"") || sse.contains("\"decision\":\"DENY\""),
        "AG-UI deny resume must send ApprovalDecision DENY: {sse}"
    );
    assert!(
        sse.contains("REJECTED") && sse.contains("\"type\":\"RUN_FINISHED\""),
        "AG-UI deny resume must emit REJECTED and RUN_FINISHED: {sse}"
    );

    let (task_st, task_body) = post_json(
        &app,
        "/graphql",
        "key-readonly",
        json!({
            "query": format!(r#"{{ gap {{ task(id: "{task_id}") {{ id state }} }} }}"#)
        }),
    )
    .await;
    assert_eq!(task_st, StatusCode::OK);
    assert_eq!(task_body["data"]["gap"]["task"]["state"], "REJECTED");
    assert!(mutated.lock().unwrap().is_empty());
}
