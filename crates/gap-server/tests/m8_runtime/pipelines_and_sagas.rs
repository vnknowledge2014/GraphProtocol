//! Integration tests for `m8_runtime` (`pipelines_and_sagas`).

use crate::helpers::*;

// spec: FED-006, SEC-075
#[tokio::test]
async fn fetch_remote_sketch_enforces_egress_guard_and_forwards_auth_metadata() {
    use axum::http::HeaderMap;
    use gap_ngc_sdk::connector::{BoxStream, CallScope, Connector, NgcResult};
    use gap_proto::ngc::v1::{
        Capabilities, ConnectorDescription, DescribeRequest, DescribeResponse, HealthRequest,
        HealthResponse, Limits, OpKind, OperationDescriptor, Protocol as ProtoProtocol,
        QueryRequest, QueryResponse, SideEffectHint, SketchRequest, SketchResponse,
    };

    #[derive(Clone)]
    struct SketchPeer {
        desc: ConnectorDescription,
    }
    impl Connector for SketchPeer {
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
            Ok(Box::pin(stream::empty()))
        }
        async fn sketch(
            &self,
            _req: SketchRequest,
            _scope: CallScope,
        ) -> NgcResult<SketchResponse> {
            Ok(SketchResponse {
                bottom_k_hashes: vec![1, 2, 3],
                exact: true,
                ..SketchResponse::default()
            })
        }
    }

    let mk_desc = |id: &str, sdl: &str, op: &str| ConnectorDescription {
        connector_id: id.to_owned(),
        connector_version: "1.0.0".to_owned(),
        ngc_version: gap_proto::NGC_WIRE_VERSION.to_owned(),
        protocol: ProtoProtocol::Custom as i32,
        spec_hash: "cc".repeat(32),
        capabilities: Some(Capabilities {
            foreach_batch: true,
            sketch: true,
            ..Capabilities::default()
        }),
        limits: Some(Limits {
            max_batch_size: 16,
            max_in_flight: 8,
            max_page_size: 100,
            default_timeout_ms: 5000,
            max_response_bytes: 1_048_576,
        }),
        schema_sdl: sdl.to_owned(),
        operations: vec![OperationDescriptor {
            name: op.to_owned(),
            kind: OpKind::Query as i32,
            description: format!("List {id}"),
            side_effect_hint: SideEffectHint::SeNone as i32,
            idempotent_hint: true,
            cost_weight: 1,
            key_fields: vec!["email".to_owned()],
            ..OperationDescriptor::default()
        }],
        meta: None,
        auth: None,
    };

    let lhs_sdl = r#"type Query { crm_users: [User!]! @cost(weight: 1, listSize: 5) } type User { id: ID! email: String! ext_notes: [Note!]! @join(to: "ext.ext_notes", on: [{ from: "email", to: "email" }], cardinality: ONE_TO_MANY) } type Note { email: String! body: String! }"#;
    let rhs_sdl = r#"type Query { ext_notes(email: String!): [ExtNote!]! @cost(weight: 1, listSize: 5) } type ExtNote { email: String! body: String! }"#;

    let lhs_core = Arc::new(gap_ngc_sdk::core::ServerCore::new(
        SketchPeer {
            desc: mk_desc("crm", lhs_sdl, "crm_users"),
        },
        gap_ngc_sdk::core::ServerConfig::default(),
    ));
    let lhs_app = gap_ngc_sdk::http::router(lhs_core);
    let lhs_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let lhs_addr = lhs_listener.local_addr().unwrap();
    let lhs_srv = tokio::spawn(async move {
        let _ = axum::serve(lhs_listener, lhs_app).await;
    });

    let captured_sketch_headers = Arc::new(Mutex::new(Vec::<Vec<(String, String)>>::new()));
    let captured_inner = Arc::clone(&captured_sketch_headers);
    let rhs_core = Arc::new(gap_ngc_sdk::core::ServerCore::new(
        SketchPeer {
            desc: mk_desc("ext", rhs_sdl, "ext_notes"),
        },
        gap_ngc_sdk::core::ServerConfig::default(),
    ));
    let rhs_app = gap_ngc_sdk::http::router(rhs_core).layer(axum::middleware::from_fn(
        move |headers: HeaderMap, req: axum::http::Request<Body>, next: axum::middleware::Next| {
            let captured = Arc::clone(&captured_inner);
            async move {
                if req.uri().path().to_ascii_lowercase().contains("sketch") {
                    let hdrs = headers
                        .iter()
                        .map(|(k, v)| (k.as_str().to_owned(), v.to_str().unwrap_or("").to_owned()))
                        .collect();
                    captured.lock().unwrap().push(hdrs);
                }
                next.run(req).await
            }
        },
    ));
    let rhs_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let rhs_addr = rhs_listener.local_addr().unwrap();
    let rhs_srv = tokio::spawn(async move {
        let _ = axum::serve(rhs_listener, rhs_app).await;
    });

    let dir = TempDir::new().unwrap();
    let policies_dir = setup_policies_dir(dir.path());
    let sqlite_path = dir.path().join("state/gap.db");
    let toml_ok = format!(
        r#"
profile = "dev"

[storage]
sqlite_path = "{}"

[security]
policy_dir = "{}"

[auth]
allow_anonymous = false

[[branches]]
id = "crm"
protocol = "peer"
trust = "T0"

[branches.peer]
endpoint = "http://{lhs_addr}"
transport = "http"
allow_insecure = true

[[branches]]
id = "ext"
protocol = "peer"
trust = "T1"

[branches.peer]
endpoint = "http://{rhs_addr}"
transport = "http"
allow_insecure = true
"#,
        sqlite_path.display(),
        policies_dir.display(),
    );
    let sf_ok = load_server_file(dir.path(), &toml_ok);
    let assembled = assemble(&sf_ok, &DefaultBranchFactory).await.unwrap();
    let hdrs = captured_sketch_headers.lock().unwrap();
    assert!(
        !hdrs.is_empty(),
        "expected /Sketch request during startup join"
    );
    assert!(
        hdrs[0]
            .iter()
            .any(|(k, v)| k == "x-request-id" && !v.is_empty()),
        "fetch_remote_sketch must forward x-request-id metadata: {:?}",
        hdrs[0]
    );
    assert!(
        hdrs[0]
            .iter()
            .any(|(k, v)| k == "x-gap-tenant" && !v.is_empty()),
        "fetch_remote_sketch must forward x-gap-tenant metadata: {:?}",
        hdrs[0]
    );
    drop(hdrs);
    let _ = assembled;
    lhs_srv.abort();
    rhs_srv.abort();
}

// spec: FLOW-008, FLOW-009, RUN-071
#[tokio::test]
async fn run_pipeline_fail_fast_false_does_not_reexecute_failed_wave0_on_decide_approval() {
    let dir = TempDir::new().unwrap();
    let policies = setup_policies_dir(dir.path());
    let toml_str = build_server_toml(dir.path(), Some(&policies), true, false, false, "T0", true);
    let sf = load_server_file(dir.path(), &toml_str);

    let create_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mutated = Arc::new(Mutex::new(Vec::new()));

    #[derive(Clone)]
    struct FailOnceFactory {
        create_calls: Arc<std::sync::atomic::AtomicUsize>,
        mutated: Arc<Mutex<Vec<String>>>,
    }
    impl BranchFactory for FailOnceFactory {
        fn build_branch<'a>(
            &'a self,
            _server_file: &'a ServerFile,
            _branch_index: usize,
            branch: &'a BranchSpec,
            _branch_uid: BranchUid,
        ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
            let create_calls = Arc::clone(&self.create_calls);
            let mutated = Arc::clone(&self.mutated);
            Box::pin(async move {
                let mut_clone = Arc::clone(&mutated);
                let conn = mock_shop_connector(branch.id.as_str(), Arc::clone(&mutated)).on_mutate(
                    move |req, _| {
                        mut_clone.lock().unwrap().push(req.operation.clone());
                        if req.operation == "shop.createOrder" || req.operation == "createOrder" {
                            let n = create_calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                            if n == 0 {
                                return Err(gap_core::error::NgcErrorInfo::new(
                                    gap_core::error::NgcErrorCode::UpstreamError,
                                    "transient w0 failure",
                                ));
                            }
                        }
                        let mut m = Map::new();
                        m.insert("id".to_owned(), Value::String("ord-resumed".to_owned()));
                        m.insert("ok".to_owned(), Value::Bool(true));
                        Ok(gap_proto::ngc::v1::MutateResponse {
                            outcome: gap_proto::ngc::v1::MutationOutcome::OutcomeApplied as i32,
                            result: Some(json_map_to_prost_struct(&m)),
                            ..Default::default()
                        })
                    },
                );
                wrap_connector(&branch.id, conn).await
            })
        }
    }

    let assembled = assemble(
        &sf,
        &FailOnceFactory {
            create_calls: Arc::clone(&create_calls),
            mutated: Arc::clone(&mutated),
        },
    )
    .await
    .unwrap();
    let app = router(Arc::clone(&assembled.app_state));

    let (p_st, p_body) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({
            "query": r#"mutation {
                gap {
                    runPipeline(input: {
                        failFast: false,
                        saga: false,
                        idempotencyKey: "ff-false-w0-fail-1",
                        steps: [
                            { id: "w0_fail", gapql: "mutation { createOrder(sku: \"fail-once\") { id } }" },
                            { id: "w0_ok", gapql: "{ orders(first: 1) { id } }" },
                            { id: "w1_apv", dependsOn: ["w0_ok"], gapql: "mutation { deleteOrder(id: \"ord-1\") { id ok } }" }
                        ]
                    }) {
                        taskId
                        state
                        partial
                        pendingApproval { id }
                        steps { id status }
                    }
                }
            }"#
        }),
    )
    .await;
    assert_eq!(p_st, StatusCode::OK, "initial runPipeline: {p_body}");
    assert_eq!(
        p_body["data"]["gap"]["runPipeline"]["state"],
        "INPUT_REQUIRED"
    );
    assert_eq!(
        create_calls.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "w0_fail must execute once on initial runPipeline"
    );
    let task_id = p_body["data"]["gap"]["runPipeline"]["taskId"]
        .as_str()
        .unwrap()
        .to_owned();
    let approval_id = p_body["data"]["gap"]["runPipeline"]["pendingApproval"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let (a_st, a_body) = post_json(
        &app,
        "/graphql",
        "key-admin",
        json!({
            "query": format!(
                r#"mutation {{ gap {{ decideApproval(taskId: "{task_id}", approvalId: "{approval_id}", decision: APPROVE) {{ id state steps {{ id state error {{ code message }} }} }} }} }}"#
            )
        }),
    )
    .await;
    assert_eq!(a_st, StatusCode::OK, "decideApproval: {a_body}");
    assert_eq!(
        create_calls.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "w0_fail MUST NOT re-execute on decideApproval resume"
    );
    let task_steps = a_body["data"]["gap"]["decideApproval"]["steps"]
        .as_array()
        .expect("decideApproval.steps");
    let w0_fail_step = task_steps.iter().find(|s| s["id"] == "w0_fail").unwrap();
    assert_eq!(
        w0_fail_step["state"], "FAILED",
        "w0_fail must stay FAILED after resume: {a_body}"
    );
    assert!(
        w0_fail_step["error"]["code"].is_string(),
        "w0_fail error must be preserved after resume: {a_body}"
    );
    let w1_apv_step = task_steps.iter().find(|s| s["id"] == "w1_apv").unwrap();
    assert_eq!(
        w1_apv_step["state"], "COMPLETED",
        "w1_apv must complete after approval: {a_body}"
    );
}

// spec: RUN-072, FLOW-011
#[tokio::test]
async fn run_pipeline_saga_with_250_byte_idempotency_key_and_long_step_id_succeeds() {
    let dir = TempDir::new().unwrap();
    let policies = setup_policies_dir(dir.path());
    let toml_str = build_server_toml(dir.path(), Some(&policies), true, false, false, "T0", true);
    let sf = load_server_file(dir.path(), &toml_str);

    let seen_keys = Arc::new(Mutex::new(Vec::<(String, String)>::new()));
    #[derive(Clone)]
    struct IdemSagaFactory {
        seen_keys: Arc<Mutex<Vec<(String, String)>>>,
    }
    impl BranchFactory for IdemSagaFactory {
        fn build_branch<'a>(
            &'a self,
            _server_file: &'a ServerFile,
            _branch_index: usize,
            branch: &'a BranchSpec,
            _branch_uid: BranchUid,
        ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
            let seen_keys = Arc::clone(&self.seen_keys);
            Box::pin(async move {
                let sdl = r#"
type Order { id: ID! sku: String! }
type MutOut { id: ID! ok: Boolean! }
type Query { orders(first: Int): [Order!]! failFeed: String! }
type Mutation {
    createOrder(sku: String!): Order! @compensate(with: "cancelOrder")
    cancelOrder(id: ID!): MutOut!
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
                    connector_id: branch.id.as_str().to_owned(),
                    connector_version: "1.0.0".to_owned(),
                    ngc_version: "gap/0.1".to_owned(),
                    protocol: ProtoProtocol::Grpc as i32,
                    spec_hash: "22".repeat(32),
                    capabilities: Some(Capabilities {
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
                        op("orders", OpKind::Query, SideEffectHint::SeNone, ""),
                        op("failFeed", OpKind::Query, SideEffectHint::SeNone, ""),
                        op(
                            "createOrder",
                            OpKind::Mutation,
                            SideEffectHint::SeReversible,
                            "cancelOrder",
                        ),
                        op("cancelOrder", OpKind::Mutation, SideEffectHint::SeNone, ""),
                    ],
                    meta: None,
                    auth: None,
                };
                let keys_inner = Arc::clone(&seen_keys);
                let conn = MockConnector::new()
                    .on_describe(move |_, _| {
                        Ok(DescribeResponse {
                            description: Some(desc.clone()),
                            ..DescribeResponse::default()
                        })
                    })
                    .on_query(|req, _| {
                        if req.operation == "failFeed" {
                            return Err(gap_core::error::NgcErrorInfo::new(
                                gap_core::error::NgcErrorCode::UpstreamError,
                                "trigger saga rollback",
                            ));
                        }
                        Ok(Box::pin(stream::empty()))
                    })
                    .on_mutate(move |req, _| {
                        let k = req
                            .ctx
                            .as_ref()
                            .map(|c| c.idempotency_key.clone())
                            .unwrap_or_default();
                        keys_inner.lock().unwrap().push((req.operation.clone(), k));
                        let mut m = Map::new();
                        m.insert("id".to_owned(), Value::String("ord-long".to_owned()));
                        m.insert("sku".to_owned(), Value::String("sku-long".to_owned()));
                        m.insert("ok".to_owned(), Value::Bool(true));
                        Ok(gap_proto::ngc::v1::MutateResponse {
                            outcome: gap_proto::ngc::v1::MutationOutcome::OutcomeApplied as i32,
                            result: Some(json_map_to_prost_struct(&m)),
                            ..Default::default()
                        })
                    });
                wrap_connector(&branch.id, conn).await
            })
        }
    }

    let assembled = assemble(
        &sf,
        &IdemSagaFactory {
            seen_keys: Arc::clone(&seen_keys),
        },
    )
    .await
    .unwrap();
    let app = router(Arc::clone(&assembled.app_state));

    let key_250 = "k".repeat(250);
    let long_step = format!("step_{}", "a".repeat(80));
    let query = format!(
        r#"mutation {{ gap {{ runPipeline(input: {{ saga: true, steps: [{{ id: "{long_step}", gapql: "mutation {{ createOrder(sku: \"s1\") {{ id }} }}" }}, {{ id: "s2", dependsOn: ["{long_step}"], gapql: "{{ failFeed }}" }}] }}) {{ state partial steps {{ id status }} }} }} }}"#
    );
    let req = Request::builder()
        .method("POST")
        .uri("/graphql")
        .header(CONTENT_TYPE, "application/json")
        .header(AUTHORIZATION, "Bearer key-operator")
        .header("Idempotency-Key", key_250)
        .body(Body::from(
            serde_json::to_vec(&json!({ "query": query })).unwrap(),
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
    assert_eq!(
        body["data"]["gap"]["runPipeline"]["state"], "FAILED",
        "long idem saga: {body}"
    );
    assert_eq!(
        body["data"]["gap"]["runPipeline"]["partial"], true,
        "long idem saga partial: {body}"
    );
    assert!(
        !body["errors"].to_string().contains("1..=256 bytes"),
        "long 250B idempotency key must not fail idempotency_key validation: {body}"
    );
    let keys = seen_keys.lock().unwrap();
    assert_eq!(
        keys.len(),
        2,
        "expected createOrder + cancelOrder: {keys:?}"
    );
    assert_eq!(keys[0].0, "shop.createOrder");
    assert_eq!(keys[1].0, "shop.cancelOrder");
    for (op, k) in keys.iter() {
        assert!(
            k.len() <= 256,
            "derived key for {op} exceeded 256 bytes ({} bytes): {k}",
            k.len()
        );
    }
}

// spec: FLOW-001, FLOW-003, FLOW-006
#[tokio::test]
async fn submit_task_dag_foreach_item_dispatches_single_batched_query() {
    let dir = TempDir::new().unwrap();
    let policies = setup_policies_dir(dir.path());
    let toml_str = build_server_toml(dir.path(), Some(&policies), true, false, false, "T0", true);
    let sf = load_server_file(dir.path(), &toml_str);

    let order_batches = Arc::new(Mutex::new(Vec::<Vec<String>>::new()));
    #[derive(Clone)]
    struct ForeachTaskFactory {
        order_batches: Arc<Mutex<Vec<Vec<String>>>>,
    }
    impl BranchFactory for ForeachTaskFactory {
        fn build_branch<'a>(
            &'a self,
            _server_file: &'a ServerFile,
            _branch_index: usize,
            branch: &'a BranchSpec,
            _branch_uid: BranchUid,
        ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
            let order_batches = Arc::clone(&self.order_batches);
            Box::pin(async move {
                let conn =
                    mock_shop_connector(branch.id.as_str(), Arc::new(Mutex::new(Vec::new())))
                        .on_query(move |req, _| {
                            if req.operation == "orders" {
                                let rows = ["ord-10", "ord-20"]
                                    .into_iter()
                                    .map(|id| {
                                        let mut m = Map::new();
                                        m.insert("id".to_owned(), Value::String(id.to_owned()));
                                        m.insert(
                                            "sku".to_owned(),
                                            Value::String("sku-list".to_owned()),
                                        );
                                        json_map_to_prost_struct(&m)
                                    })
                                    .collect();
                                return Ok(Box::pin(stream::iter(vec![
                                    Ok(gap_proto::ngc::v1::QueryResponse {
                                        chunk: Some(
                                            gap_proto::ngc::v1::query_response::Chunk::Rows(
                                                gap_proto::ngc::v1::RowSetChunk {
                                                    rows,
                                                    foreach_index: 0,
                                                    last_for_index: true,
                                                    error: None,
                                                },
                                            ),
                                        ),
                                    }),
                                    Ok(gap_proto::ngc::v1::QueryResponse {
                                        chunk: Some(
                                            gap_proto::ngc::v1::query_response::Chunk::Complete(
                                                gap_proto::ngc::v1::Complete {
                                                    truncated: false,
                                                    rows_total: 2,
                                                    upstream_calls: 1,
                                                    ..Default::default()
                                                },
                                            ),
                                        ),
                                    }),
                                ])));
                            }
                            if req.operation == "order" {
                                let mut ids = Vec::new();
                                let mut chunks = Vec::new();
                                for (idx, k) in req.foreach.iter().enumerate() {
                                    let id_str = k
                                        .values
                                        .as_ref()
                                        .and_then(|s| s.fields.get("id"))
                                        .and_then(|v| match &v.kind {
                                            Some(prost_types::value::Kind::StringValue(s)) => {
                                                Some(s.clone())
                                            }
                                            _ => None,
                                        })
                                        .unwrap_or_default();
                                    ids.push(id_str.clone());
                                    let mut m = Map::new();
                                    m.insert("id".to_owned(), Value::String(id_str.clone()));
                                    m.insert(
                                        "sku".to_owned(),
                                        Value::String(format!("sku-for-{id_str}")),
                                    );
                                    chunks.push(Ok(gap_proto::ngc::v1::QueryResponse {
                                        chunk: Some(
                                            gap_proto::ngc::v1::query_response::Chunk::Rows(
                                                gap_proto::ngc::v1::RowSetChunk {
                                                    rows: vec![json_map_to_prost_struct(&m)],
                                                    foreach_index: u32::try_from(idx).unwrap_or(0),
                                                    last_for_index: true,
                                                    error: None,
                                                },
                                            ),
                                        ),
                                    }));
                                }
                                order_batches.lock().unwrap().push(ids);
                                chunks.push(Ok(gap_proto::ngc::v1::QueryResponse {
                                    chunk: Some(
                                        gap_proto::ngc::v1::query_response::Chunk::Complete(
                                            gap_proto::ngc::v1::Complete {
                                                truncated: false,
                                                rows_total: req.foreach.len() as u64,
                                                upstream_calls: 1,
                                                ..Default::default()
                                            },
                                        ),
                                    ),
                                }));
                                return Ok(Box::pin(stream::iter(chunks)));
                            }
                            Ok(Box::pin(stream::empty()))
                        });
                wrap_connector(&branch.id, conn).await
            })
        }
    }

    let assembled = assemble(
        &sf,
        &ForeachTaskFactory {
            order_batches: Arc::clone(&order_batches),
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
                            { id: "s1", gapql: "{ orders(first: 2) { id sku } }" },
                            {
                                id: "s2",
                                dependsOn: ["s1"],
                                gapql: "query ($oid: ID!) { order(id: $oid) { id sku } }",
                                bindings: [{ fromStep: "s1", path: "/orders/[*]/id", toVar: "oid", mode: FOREACH_ITEM }]
                            }
                        ]
                    }) { id state }
                }
            }"#
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "submitTask DAG foreach: {body}");
    let tid = body["data"]["gap"]["submitTask"]["id"]
        .as_str()
        .expect("task id")
        .to_owned();

    let mut final_task = Value::Null;
    for _ in 0..40 {
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        let (_, p) = post_json(
            &app,
            "/graphql",
            "key-readonly",
            json!({ "query": format!(r#"{{ gap {{ task(id: "{tid}") {{ state steps {{ id state result error {{ code message }} }} }} }} }}"#) }),
        )
        .await;
        let st_str = p["data"]["gap"]["task"]["state"].as_str().unwrap_or("");
        if st_str == "COMPLETED" || st_str == "FAILED" {
            final_task = p;
            break;
        }
    }
    assert_eq!(
        final_task["data"]["gap"]["task"]["state"], "COMPLETED",
        "submitTask FOREACH_ITEM failed: {final_task}"
    );
    let batches = order_batches.lock().unwrap();
    assert_eq!(
        batches.len(),
        1,
        "expected 1 batched foreach call: {batches:?}"
    );
    assert_eq!(batches[0], vec!["ord-10".to_owned(), "ord-20".to_owned()]);
    let s2_res = final_task["data"]["gap"]["task"]["steps"][1]["result"]
        .as_array()
        .expect("ordered foreach JSON array");
    assert_eq!(s2_res.len(), 2, "expected 2 ordered results: {final_task}");
    assert_eq!(s2_res[0]["order"]["sku"], "sku-for-ord-10");
    assert_eq!(s2_res[1]["order"]["sku"], "sku-for-ord-20");
}

// spec: ING-052, FED-005
#[tokio::test]
async fn pipeline_and_cached_plan_reject_quarantined_and_disabled_branches() {
    let dir = TempDir::new().unwrap();
    let (assembled, app, _mutated, _sf) =
        assemble_mock_shop(&dir, false, false, false, false, "T0", true).await;

    let pipe_query = json!({
        "query": r#"query { gap { pipeline(input: { steps: [{ id: "s1", gapql: "{ orders(first: 1) { id } }" }] }) { state } } }"#
    });
    let mut_pipe_query = json!({
        "query": r#"mutation { gap { runPipeline(input: { steps: [{ id: "s1", gapql: "{ orders(first: 1) { id } }" }] }) { state } } }"#
    });

    // 1. Warm PlanCache on healthy `shop` branch.
    let (st_ok, b_ok) = post_json(&app, "/graphql", "key-readonly", pipe_query.clone()).await;
    assert_eq!(st_ok, StatusCode::OK, "warm pipeline: {b_ok}");
    assert_eq!(b_ok["data"]["gap"]["pipeline"]["state"], "COMPLETED");

    // 2. Swap snapshot to mark `shop` as Quarantined -> must fail closed (422 GAP_BRANCH_QUARANTINED).
    let cur = assembled.snapshot_handle.pin();
    let mut q_snap = cur.next_generation(cur.generation + 1, cur.built_at, "quarantine-shop", None);
    let q_uids: Vec<_> = q_snap
        .branches
        .iter()
        .filter_map(|(u, b)| (b.id.as_str() == "shop").then_some(*u))
        .collect();
    for uid in q_uids {
        if let Some(bd) = q_snap.branches.get(&uid) {
            let mut next_bd = (**bd).clone();
            next_bd.status = gap_core::snapshot::BranchStatus::Quarantined;
            q_snap.branches.insert(uid, Arc::new(next_bd));
        }
    }
    assembled.snapshot_handle.publish(q_snap).unwrap();

    let (st_q_query, b_q_query) =
        post_json(&app, "/graphql", "key-readonly", pipe_query.clone()).await;
    assert_eq!(
        st_q_query,
        StatusCode::UNPROCESSABLE_ENTITY,
        "quarantined pipeline query must fail closed: {b_q_query}"
    );
    assert_eq!(
        b_q_query["errors"][0]["extensions"]["code"],
        "GAP_BRANCH_QUARANTINED"
    );

    let (st_q_mut, b_q_mut) =
        post_json(&app, "/graphql", "key-operator", mut_pipe_query.clone()).await;
    assert_eq!(
        st_q_mut,
        StatusCode::UNPROCESSABLE_ENTITY,
        "quarantined runPipeline must fail closed: {b_q_mut}"
    );
    assert_eq!(
        b_q_mut["errors"][0]["extensions"]["code"],
        "GAP_BRANCH_QUARANTINED"
    );

    // 3. Swap snapshot to mark `shop` as Disabled -> must fail closed (422 GAP_BRANCH_UNAVAILABLE).
    let cur2 = assembled.snapshot_handle.pin();
    let mut d_snap = cur2.next_generation(cur2.generation + 1, cur2.built_at, "disable-shop", None);
    let d_uids: Vec<_> = d_snap
        .branches
        .iter()
        .filter_map(|(u, b)| (b.id.as_str() == "shop").then_some(*u))
        .collect();
    for uid in d_uids {
        if let Some(bd) = d_snap.branches.get(&uid) {
            let mut next_bd = (**bd).clone();
            next_bd.status = gap_core::snapshot::BranchStatus::Disabled;
            d_snap.branches.insert(uid, Arc::new(next_bd));
        }
    }
    assembled.snapshot_handle.publish(d_snap).unwrap();

    let (st_d_mut, b_d_mut) = post_json(&app, "/graphql", "key-operator", mut_pipe_query).await;
    assert_eq!(
        st_d_mut,
        StatusCode::UNPROCESSABLE_ENTITY,
        "disabled runPipeline must fail closed: {b_d_mut}"
    );
    assert_eq!(
        b_d_mut["errors"][0]["extensions"]["code"],
        "GAP_BRANCH_UNAVAILABLE"
    );
}

// spec: REC-006
#[tokio::test]
async fn mcp_gap_task_submit_and_decide_negotiate_execution_receipt_and_fail_closed() {
    // 1. Enabled receipts: `gap_task(action: "submit")` + `gap_task(action: "decide")` honor
    // `_meta.gap.features: ["executionReceipt"]` and keep `content[0].text` receipt-stripped.
    let dir_on = TempDir::new().unwrap();
    let (_assembled_on, app_on, _mut_on, _sf_on) =
        assemble_mock_shop(&dir_on, true, true, false, false, "T0", true).await;

    let (sub_st, sub_body) = post_mcp_json(
        &app_on,
        "key-operator",
        "tools/call",
        Some("gap_task"),
        json!({
            "jsonrpc": "2.0",
            "id": 101,
            "method": "tools/call",
            "params": {
                "name": "gap_task",
                "arguments": {
                    "action": "submit",
                    "input": {
                        "strategy": "SINGLE",
                        "steps": [{ "id": "s1", "gapql": "{ orders(first: 1) { id sku } }" }]
                    }
                },
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                    "io.modelcontextprotocol/clientCapabilities": {},
                    "gap": { "features": ["executionReceipt"] }
                }
            }
        }),
    )
    .await;
    assert_eq!(sub_st, StatusCode::OK, "mcp gap_task submit: {sub_body}");
    assert_eq!(sub_body["result"]["isError"], false);
    let sub_receipt = sub_body
        .pointer("/result/structuredContent/extensions/gap/receipt")
        .unwrap_or_else(|| panic!("missing receipt on gap_task(submit): {sub_body}"));
    assert_eq!(
        sub_receipt["type"],
        json!(["VerifiableCredential", "GapExecutionReceipt"])
    );
    let sub_text = sub_body["result"]["content"][0]["text"]
        .as_str()
        .expect("text");
    assert!(
        !sub_text.contains("DataIntegrityProof"),
        "content[0].text must strip receipt: {sub_text}"
    );

    // `runPipeline` WITHOUT `executionReceipt`, then `gap_task(action: "decide")` WITH `_meta.gap.features: ["executionReceipt"]`.
    let (p_st, p_body) = post_json(
        &app_on,
        "/graphql",
        "key-operator",
        json!({
            "query": r#"mutation { gap { runPipeline(input: { steps: [{ id: "s1", gapql: "mutation { deleteOrder(id: \"ord-mcp-u1\") { id ok } }" }] }) { taskId state } } }"#
        }),
    )
    .await;
    assert_eq!(p_st, StatusCode::OK, "suspend without receipt: {p_body}");
    let tid = p_body["data"]["gap"]["runPipeline"]["taskId"]
        .as_str()
        .expect("taskId")
        .to_owned();

    let (dec_st, dec_body) = post_mcp_json(
        &app_on,
        "key-admin",
        "tools/call",
        Some("gap_task"),
        json!({
            "jsonrpc": "2.0",
            "id": 102,
            "method": "tools/call",
            "params": {
                "name": "gap_task",
                "arguments": { "action": "decide", "id": tid, "decision": "approve" },
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                    "io.modelcontextprotocol/clientCapabilities": {},
                    "gap": { "features": ["executionReceipt"] }
                }
            }
        }),
    )
    .await;
    assert_eq!(dec_st, StatusCode::OK, "mcp gap_task decide: {dec_body}");
    let dec_receipt = dec_body
        .pointer("/result/structuredContent/extensions/gap/receipt")
        .unwrap_or_else(|| panic!("missing receipt on gap_task(decide): {dec_body}"));
    assert_eq!(
        dec_receipt["type"],
        json!(["VerifiableCredential", "GapExecutionReceipt"])
    );
    let dec_text = dec_body["result"]["content"][0]["text"]
        .as_str()
        .expect("text");
    assert!(
        !dec_text.contains("DataIntegrityProof"),
        "content[0].text must strip receipt on decide: {dec_text}"
    );

    // 2. Disabled receipts: `gap_task` with `_meta.gap.requires: ["executionReceipt"]` MUST fail closed with `GAP_UNSUPPORTED_FEATURE`.
    let dir_off = TempDir::new().unwrap();
    let policies_off = setup_policies_dir(dir_off.path());
    let mut toml_off = build_server_toml(
        dir_off.path(),
        Some(&policies_off),
        true,
        false,
        false,
        "T0",
        true,
    );
    toml_off = toml_off.replace(
        "[audit]\nsync_read_receipts = true",
        "[audit]\nreceipts_enabled = false\nsync_read_receipts = true",
    );
    let sf_off = load_server_file(dir_off.path(), &toml_off);
    let assembled_off = assemble(
        &sf_off,
        &MockShopFactory {
            mutated: Arc::new(Mutex::new(Vec::new())),
        },
    )
    .await
    .unwrap();
    let app_off = router(Arc::clone(&assembled_off.app_state));

    let (fail_st, fail_body) = post_mcp_json(
        &app_off,
        "key-operator",
        "tools/call",
        Some("gap_task"),
        json!({
            "jsonrpc": "2.0",
            "id": 103,
            "method": "tools/call",
            "params": {
                "name": "gap_task",
                "arguments": {
                    "action": "submit",
                    "input": {
                        "strategy": "SINGLE",
                        "steps": [{ "id": "s1", "gapql": "{ orders(first: 1) { id } }" }]
                    }
                },
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                    "io.modelcontextprotocol/clientCapabilities": {},
                    "gap": { "requires": ["executionReceipt"] }
                }
            }
        }),
    )
    .await;
    assert_eq!(
        fail_st,
        StatusCode::OK,
        "mcp disabled requires: {fail_body}"
    );
    assert_eq!(fail_body["result"]["isError"], true);
    assert_eq!(
        fail_body["result"]["structuredContent"]["errors"][0]["extensions"]["code"],
        "GAP_UNSUPPORTED_FEATURE"
    );
}

// spec: REC-006, REC-007
#[tokio::test]
async fn submit_task_dag_with_execution_receipt_emits_pending_receipt_not_premature_allow_vc() {
    let dir = TempDir::new().unwrap();
    let (_assembled, app, _mutated, _sf) =
        assemble_mock_shop(&dir, true, true, false, false, "T0", true).await;

    let (st, body) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({
            "query": r#"mutation {
                gap {
                    submitTask(input: {
                        strategy: DAG,
                        steps: [{ id: "s1", gapql: "{ orders(first: 1) { id } }" }]
                    }) {
                        id
                        state
                        artifacts { name mediaType }
                    }
                }
            }"#,
            "extensions": { "gap": { "features": ["executionReceipt"] } }
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "submitTask DAG: {body}");
    assert_eq!(body["data"]["gap"]["submitTask"]["state"], "SUBMITTED");
    let artifacts = body["data"]["gap"]["submitTask"]["artifacts"]
        .as_array()
        .expect("artifacts");
    assert!(
        !artifacts
            .iter()
            .any(|a| a["mediaType"] == "application/vc+ld+json"),
        "SUBMITTED DAG task must NOT emit premature finalized VC artifact: {body}"
    );
    let receipt = &body["extensions"]["gap"]["receipt"];
    assert_eq!(
        receipt["receiptStatus"], "PENDING",
        "SUBMITTED DAG task must emit PendingReceipt envelope: {body}"
    );
}

// spec: REC-003, REC-009
#[tokio::test]
async fn standard_graphql_pii_query_sets_taint_summary_sensitive_access_true() {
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
                    type Order {
                        id: ID!
                        customerSsn: String @pii(kind: "SSN")
                    }
                    type Query {
                        orders(first: Int): [Order!]!
                    }
                "#;
                let desc = ConnectorDescription {
                    connector_id: bid.clone(),
                    connector_version: "1.0.0".to_owned(),
                    ngc_version: "gap/0.1".to_owned(),
                    protocol: ProtoProtocol::Grpc as i32,
                    spec_hash: "22".repeat(32),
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
                        name: "orders".to_owned(),
                        kind: OpKind::Query as i32,
                        description: "orders with pii".to_owned(),
                        side_effect_hint: SideEffectHint::SeNone as i32,
                        idempotent_hint: true,
                        cost_weight: 1,
                        key_fields: vec!["id".to_owned()],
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
                        m.insert("id".to_owned(), Value::String("ord-1".to_owned()));
                        m.insert(
                            "customerSsn".to_owned(),
                            Value::String("123-45-6789".to_owned()),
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
                wrap_connector(&gap_core::ids::BranchId::new(&bid).unwrap(), conn).await
            })
        }
    }

    let dir = TempDir::new().unwrap();
    let policies = setup_policies_dir(dir.path());
    let toml_str = build_server_toml(dir.path(), Some(&policies), true, false, false, "T0", true);
    let sf = load_server_file(dir.path(), &toml_str);
    let assembled = assemble(&sf, &PiiShopFactory).await.unwrap();
    let app = router(Arc::clone(&assembled.app_state));

    let (st, body) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({
            "query": "{ orders(first: 1) { id customerSsn } }",
            "extensions": { "gap": { "features": ["executionReceipt"] } }
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "standard pii query: {body}");
    assert_eq!(
        body["extensions"]["gap"]["receipt"]["credentialSubject"]["taintSummary"]["sensitiveAccess"],
        true,
        "standard /graphql @pii query must set taintSummary.sensitiveAccess == true: {body}"
    );
}

// spec: FLOW-009, RUN-074
#[tokio::test]
async fn submit_task_dag_foreach_all_null_chunk_errors_fails_and_triggers_saga_compensation() {
    #[derive(Clone)]
    struct AllErrForeachFactory {
        mutated: Arc<Mutex<Vec<String>>>,
    }
    impl BranchFactory for AllErrForeachFactory {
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
                let base = mock_shop_connector(&bid, mutated);
                let patched = base.on_query(|req, _| {
                    if req.operation.ends_with(".orders") || req.operation == "orders" {
                        let mut m1 = Map::new();
                        m1.insert("id".to_owned(), Value::String("ord-101".to_owned()));
                        m1.insert("sku".to_owned(), Value::String("s1".to_owned()));
                        let mut m2 = Map::new();
                        m2.insert("id".to_owned(), Value::String("ord-102".to_owned()));
                        m2.insert("sku".to_owned(), Value::String("s2".to_owned()));
                        Ok(Box::pin(stream::iter(vec![
                            Ok(QueryResponse {
                                chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                    foreach_index: 0,
                                    rows: vec![
                                        json_map_to_prost_struct(&m1),
                                        json_map_to_prost_struct(&m2),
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
                        ])))
                    } else {
                        let count = req.foreach.len().max(1);
                        let mut chunks = Vec::with_capacity(count + 1);
                        for idx in 0..count {
                            chunks.push(Ok(QueryResponse {
                                chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                    foreach_index: u32::try_from(idx).unwrap_or(0),
                                    rows: Vec::new(),
                                    last_for_index: true,
                                    error: Some(gap_proto::ngc::v1::NgcError {
                                        code: gap_proto::ngc::v1::ErrorCode::NotFound as i32,
                                        message: format!("order item {idx} not found"),
                                        retryable: false,
                                        retry_after_ms: 0,
                                        details: None,
                                    }),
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
        &AllErrForeachFactory {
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
                        saga: true,
                        steps: [
                            { id: "s0", gapql: "{ orders(first: 2) { id } }" },
                            { id: "s1", gapql: "mutation { createOrder(sku: \"saga-fe\") { id sku } }" },
                            {
                                id: "s2",
                                dependsOn: ["s0", "s1"],
                                gapql: "query ($oid: ID!) { order(id: $oid) { id } }",
                                bindings: [{ fromStep: "s0", path: "/orders/[*]/id", toVar: "oid", mode: FOREACH_ITEM }]
                            }
                        ]
                    }) { id state }
                }
            }"#
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "submitTask saga foreach: {body}");
    let tid = body["data"]["gap"]["submitTask"]["id"]
        .as_str()
        .expect("task id")
        .to_owned();

    let mut final_task = Value::Null;
    for _ in 0..60 {
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        let (_, p) = post_json(
            &app,
            "/graphql",
            "key-readonly",
            json!({
                "query": format!(r#"{{ gap {{ task(id: "{tid}") {{ state steps {{ id state result error {{ code message }} }} }} }} }}"#)
            }),
        )
        .await;
        let st_str = p["data"]["gap"]["task"]["state"].as_str().unwrap_or("");
        if matches!(st_str, "COMPLETED" | "FAILED" | "CANCELED") {
            final_task = p;
            break;
        }
    }
    assert_eq!(
        final_task["data"]["gap"]["task"]["state"], "FAILED",
        "all-null FOREACH_ITEM chunk errors must fail DAG task: {final_task}"
    );
    assert_eq!(
        final_task["data"]["gap"]["task"]["steps"][2]["state"], "FAILED",
        "s2 must transition to FAILED: {final_task}"
    );
    let ops = mutated.lock().unwrap().clone();
    assert_eq!(
        ops,
        vec!["shop.createOrder".to_owned(), "shop.cancelOrder".to_owned()],
        "saga rollback must invoke @compensate cancelOrder after all-null FOREACH_ITEM failure: {ops:?}"
    );
}

// spec: FLOW-008, RUN-071, FLOW-011
#[tokio::test]
async fn run_pipeline_multi_mutation_single_step_saga_false_and_true_approve_cleanly() {
    #[derive(Clone)]
    struct MultiMutShopFactory {
        mutated: Arc<Mutex<Vec<(String, String)>>>,
    }
    impl BranchFactory for MultiMutShopFactory {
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
                let sdl = r#"
                    type Order { id: ID! sku: String! }
                    type MutOut { id: ID! ok: Boolean! }
                    type Query { orders(first: Int): [Order!]! }
                    type Mutation {
                        deleteOrder(id: ID!): MutOut!
                        deleteSafe(id: ID!): MutOut! @compensate(with: "cancelOrder")
                        cancelOrder(id: ID!): MutOut!
                    }
                "#;
                let op = |name: &str, kind: OpKind, se: SideEffectHint, comp: &str| {
                    OperationDescriptor {
                        name: name.to_owned(),
                        kind: kind as i32,
                        description: format!("op {name}"),
                        side_effect_hint: se as i32,
                        idempotent_hint: se != SideEffectHint::SeIrreversible,
                        supports_dry_run: true,
                        compensation_operation: comp.to_owned(),
                        cost_weight: 1,
                        key_fields: vec!["id".to_owned()],
                        ..OperationDescriptor::default()
                    }
                };
                let desc = ConnectorDescription {
                    connector_id: bid.clone(),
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
                        op(
                            "deleteOrder",
                            OpKind::Mutation,
                            SideEffectHint::SeIrreversible,
                            "",
                        ),
                        op(
                            "deleteSafe",
                            OpKind::Mutation,
                            SideEffectHint::SeIrreversible,
                            "cancelOrder",
                        ),
                        op("cancelOrder", OpKind::Mutation, SideEffectHint::SeNone, ""),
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
                        let args_str = serde_json::to_string(
                            &req.arguments
                                .as_ref()
                                .map(gap_ngc_sdk::error::prost_struct_to_json_map)
                                .unwrap_or_default(),
                        )
                        .unwrap_or_default();
                        mutated
                            .lock()
                            .unwrap()
                            .push((req.operation.clone(), args_str));
                        let mut m = Map::new();
                        m.insert("id".to_owned(), Value::String("ord-del".to_owned()));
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
                wrap_connector(&gap_core::ids::BranchId::new(&bid).unwrap(), conn).await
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
        &MultiMutShopFactory {
            mutated: Arc::clone(&mutated),
        },
    )
    .await
    .unwrap();
    let app = router(Arc::clone(&assembled.app_state));

    for (saga_flag, op_name) in [(false, "deleteOrder"), (true, "deleteSafe")] {
        mutated.lock().unwrap().clear();
        let query = format!(
            r#"mutation {{ gap {{ runPipeline(input: {{ saga: {saga_flag}, steps: [{{ id: "s1", gapql: "mutation {{ d1: {op_name}(id: \"ord-1\") {{ id ok }} d2: {op_name}(id: \"ord-2\") {{ id ok }} }}" }}] }}) {{ taskId state steps {{ id status data errors {{ code message }} }} pendingApproval {{ id action }} }} }} }}"#
        );
        let (st0, b0) =
            post_json(&app, "/graphql", "key-operator", json!({ "query": query })).await;
        assert_eq!(st0, StatusCode::OK, "saga={saga_flag} run0: {b0}");
        assert_eq!(b0["data"]["gap"]["runPipeline"]["state"], "INPUT_REQUIRED");
        let t1 = b0["data"]["gap"]["runPipeline"]["taskId"]
            .as_str()
            .expect("t1")
            .to_owned();
        let a1 = b0["data"]["gap"]["runPipeline"]["pendingApproval"]["id"]
            .as_str()
            .expect("a1")
            .to_owned();

        let (st1, b1) = post_json(
            &app,
            "/graphql",
            "key-admin",
            json!({
                "query": format!(r#"mutation {{ gap {{ decideApproval(taskId: "{t1}", approvalId: "{a1}", decision: APPROVE) {{ id state error {{ code message }} pendingApproval {{ id action }} }} }} }}"#)
            }),
        )
        .await;
        assert_eq!(st1, StatusCode::OK, "saga={saga_flag} dec1: {b1}");
        assert_eq!(
            b1["data"]["gap"]["decideApproval"]["state"], "INPUT_REQUIRED",
            "approving d1 must suspend cleanly for d2 without GAP_FORBIDDEN (saga={saga_flag}): {b1}"
        );
        let t2 = b1["data"]["gap"]["decideApproval"]["id"]
            .as_str()
            .expect("t2")
            .to_owned();
        let a2 = b1["data"]["gap"]["decideApproval"]["pendingApproval"]["id"]
            .as_str()
            .expect("a2")
            .to_owned();

        let (st2, b2) = post_json(
            &app,
            "/graphql",
            "key-admin",
            json!({
                "query": format!(r#"mutation {{ gap {{ decideApproval(taskId: "{t2}", approvalId: "{a2}", decision: APPROVE) {{ id state error {{ code message }} steps {{ id state result }} }} }} }}"#)
            }),
        )
        .await;
        assert_eq!(st2, StatusCode::OK, "saga={saga_flag} dec2: {b2}");
        assert_eq!(
            b2["data"]["gap"]["decideApproval"]["state"], "COMPLETED",
            "approving d2 must complete cleanly (saga={saga_flag}): {b2}"
        );
        assert_eq!(
            mutated.lock().unwrap().len(),
            2,
            "both d1 and d2 must execute once (saga={saga_flag}): {:?}",
            *mutated.lock().unwrap()
        );
    }
}

// spec: FLOW-008, RUN-071, RUN-081
#[tokio::test]
async fn run_pipeline_parallel_wave0_irreversible_steps_no_orphan_tasks_and_approve_cleanly() {
    let dir = TempDir::new().unwrap();
    let (_assembled, app, mutated, _sf) =
        assemble_mock_shop(&dir, true, true, false, false, "T0", true).await;

    let (st0, b0) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({
            "query": r#"mutation {
                gap {
                    runPipeline(input: {
                        saga: false,
                        steps: [
                            { id: "s0a", gapql: "mutation { deleteOrder(id: \"ord-a\") { id ok } }" },
                            { id: "s0b", gapql: "mutation { deleteOrder(id: \"ord-b\") { id ok } }" }
                        ]
                    }) {
                        taskId
                        state
                        steps { id status }
                        pendingApproval { id action }
                    }
                }
            }"#
        }),
    )
    .await;
    assert_eq!(st0, StatusCode::OK, "parallel run0: {b0}");
    assert_eq!(b0["data"]["gap"]["runPipeline"]["state"], "INPUT_REQUIRED");
    let t1 = b0["data"]["gap"]["runPipeline"]["taskId"]
        .as_str()
        .expect("t1")
        .to_owned();
    let a1 = b0["data"]["gap"]["runPipeline"]["pendingApproval"]["id"]
        .as_str()
        .expect("a1")
        .to_owned();

    let (_, list1) = post_json(
        &app,
        "/graphql",
        "key-admin",
        json!({ "query": "{ gap { tasks(filter: { state: [INPUT_REQUIRED] }) { nodes { id } } } }" }),
    )
    .await;
    let open1 = list1["data"]["gap"]["tasks"]["nodes"]
        .as_array()
        .expect("nodes1");
    assert_eq!(
        open1.len(),
        1,
        "parallel Wave-0 suspension must create exactly 1 INPUT_REQUIRED task (zero orphans): {list1}"
    );
    assert_eq!(open1[0]["id"], t1);

    let (st1, b1) = post_json(
        &app,
        "/graphql",
        "key-admin",
        json!({
            "query": format!(r#"mutation {{ gap {{ decideApproval(taskId: "{t1}", approvalId: "{a1}", decision: APPROVE) {{ id state error {{ code message }} pendingApproval {{ id action }} }} }} }}"#)
        }),
    )
    .await;
    assert_eq!(st1, StatusCode::OK, "parallel dec1: {b1}");
    assert_eq!(
        b1["data"]["gap"]["decideApproval"]["state"], "INPUT_REQUIRED",
        "approving first parallel step must advance cleanly to second step: {b1}"
    );
    let t2 = b1["data"]["gap"]["decideApproval"]["id"]
        .as_str()
        .expect("t2")
        .to_owned();
    let a2 = b1["data"]["gap"]["decideApproval"]["pendingApproval"]["id"]
        .as_str()
        .expect("a2")
        .to_owned();

    let (_, list2) = post_json(
        &app,
        "/graphql",
        "key-admin",
        json!({ "query": "{ gap { tasks(filter: { state: [INPUT_REQUIRED] }) { nodes { id } } } }" }),
    )
    .await;
    let open2 = list2["data"]["gap"]["tasks"]["nodes"]
        .as_array()
        .expect("nodes2");
    assert_eq!(
        open2.len(),
        1,
        "second suspension must have exactly 1 INPUT_REQUIRED task: {list2}"
    );
    assert_eq!(open2[0]["id"], t2);

    let (st2, b2) = post_json(
        &app,
        "/graphql",
        "key-admin",
        json!({
            "query": format!(r#"mutation {{ gap {{ decideApproval(taskId: "{t2}", approvalId: "{a2}", decision: APPROVE) {{ id state error {{ code message }} }} }} }}"#)
        }),
    )
    .await;
    assert_eq!(st2, StatusCode::OK, "parallel dec2: {b2}");
    assert_eq!(
        b2["data"]["gap"]["decideApproval"]["state"], "COMPLETED",
        "approving second parallel step must complete pipeline: {b2}"
    );
    let (_, list3) = post_json(
        &app,
        "/graphql",
        "key-admin",
        json!({ "query": "{ gap { tasks(filter: { state: [INPUT_REQUIRED] }) { nodes { id } } } }" }),
    )
    .await;
    assert_eq!(
        list3["data"]["gap"]["tasks"]["nodes"]
            .as_array()
            .expect("nodes3")
            .len(),
        0,
        "zero INPUT_REQUIRED tasks may remain after completion: {list3}"
    );
    assert_eq!(mutated.lock().unwrap().len(), 2);
}

// spec: RUN-072
#[tokio::test]
async fn extensions_gap_idempotency_key_deduplicates_direct_mutation_and_run_pipeline_and_detects_header_conflict()
 {
    let dir = TempDir::new().unwrap();
    let (_assembled, app, mutated, _sf) =
        assemble_mock_shop(&dir, true, true, false, false, "T0", true).await;

    // 1. Direct mutation sent twice with `extensions.gap.idempotencyKey` (no HTTP header) executes once.
    let direct_payload = json!({
        "query": r#"mutation { createOrder(sku: "ext-idem") { id sku } }"#,
        "extensions": { "gap": { "idempotencyKey": "client-ext-idem-42" } }
    });
    let (s1, r1) = post_json(&app, "/graphql", "key-operator", direct_payload.clone()).await;
    let (s2, r2) = post_json(&app, "/graphql", "key-operator", direct_payload).await;
    assert_eq!(s1, StatusCode::OK, "direct1: {r1}");
    assert_eq!(s2, StatusCode::OK, "direct2: {r2}");
    assert_eq!(
        mutated.lock().unwrap().len(),
        1,
        "direct mutation with repeated extensions.gap.idempotencyKey must execute once: {:?}",
        *mutated.lock().unwrap()
    );

    // 2. `runPipeline` sent twice with `extensions.gap.idempotencyKey` executes once.
    mutated.lock().unwrap().clear();
    let pipe_payload = json!({
        "query": r#"mutation { gap { runPipeline(input: { steps: [{ id: "s1", gapql: "mutation { createOrder(sku: \"pipe-idem\") { id sku } }" }] }) { state } } }"#,
        "extensions": { "gap": { "idempotencyKey": "pipe-ext-idem-99" } }
    });
    let (ps1, pr1) = post_json(&app, "/graphql", "key-operator", pipe_payload.clone()).await;
    let (ps2, pr2) = post_json(&app, "/graphql", "key-operator", pipe_payload).await;
    assert_eq!(ps1, StatusCode::OK, "pipe1: {pr1}");
    assert_eq!(ps2, StatusCode::OK, "pipe2: {pr2}");
    assert_eq!(pr1["data"]["gap"]["runPipeline"]["state"], "COMPLETED");
    assert_eq!(pr2["data"]["gap"]["runPipeline"]["state"], "COMPLETED");
    assert_eq!(
        mutated.lock().unwrap().len(),
        1,
        "runPipeline with repeated extensions.gap.idempotencyKey must execute once: {:?}",
        *mutated.lock().unwrap()
    );

    // 3. Conflicting HTTP `Idempotency-Key` header + `extensions.gap.idempotencyKey` fails closed with GAP_IDEMPOTENCY_CONFLICT.
    let conflict_req = Request::builder()
        .method("POST")
        .uri("/graphql")
        .header(CONTENT_TYPE, "application/json")
        .header(AUTHORIZATION, "Bearer key-operator")
        .header("Idempotency-Key", "hdr-key-1")
        .body(Body::from(
            serde_json::to_vec(&json!({
                "query": r#"mutation { createOrder(sku: "conflict") { id } }"#,
                "extensions": { "gap": { "idempotencyKey": "ext-key-2" } }
            }))
            .unwrap(),
        ))
        .unwrap();
    let conflict_resp = app.clone().oneshot(conflict_req).await.unwrap();
    assert_eq!(conflict_resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let conflict_bytes = axum::body::to_bytes(conflict_resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let conflict_json: Value = serde_json::from_slice(&conflict_bytes).unwrap();
    assert_eq!(
        conflict_json["errors"][0]["extensions"]["code"],
        "GAP_IDEMPOTENCY_CONFLICT"
    );
}

// spec: FLOW-009, RUN-074
#[tokio::test]
async fn query_pipeline_and_run_pipeline_saga_foreach_all_null_chunk_errors_fail_cleanly() {
    #[derive(Clone)]
    struct ForeachErrFactory {
        mutated: Arc<Mutex<Vec<String>>>,
    }
    impl BranchFactory for ForeachErrFactory {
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
                let base = mock_shop_connector(&bid, mutated);
                let patched = base.on_query(|req, _| {
                    if req.operation.ends_with(".orders") || req.operation == "orders" {
                        let mut m1 = Map::new();
                        m1.insert("id".to_owned(), Value::String("ord-1".to_owned()));
                        m1.insert("sku".to_owned(), Value::String("s1".to_owned()));
                        let mut m2 = Map::new();
                        m2.insert("id".to_owned(), Value::String("ord-2".to_owned()));
                        m2.insert("sku".to_owned(), Value::String("s2".to_owned()));
                        Ok(Box::pin(stream::iter(vec![
                            Ok(QueryResponse {
                                chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                    foreach_index: 0,
                                    rows: vec![
                                        json_map_to_prost_struct(&m1),
                                        json_map_to_prost_struct(&m2),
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
                        ])))
                    } else {
                        let count = req.foreach.len().max(1);
                        let mut chunks = Vec::with_capacity(count + 1);
                        for idx in 0..count {
                            chunks.push(Ok(QueryResponse {
                                chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                    foreach_index: u32::try_from(idx).unwrap_or(0),
                                    rows: Vec::new(),
                                    last_for_index: true,
                                    error: Some(gap_proto::ngc::v1::NgcError {
                                        code: gap_proto::ngc::v1::ErrorCode::NotFound as i32,
                                        message: format!("batch item {idx} not found"),
                                        retryable: false,
                                        retry_after_ms: 0,
                                        details: None,
                                    }),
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
        &ForeachErrFactory {
            mutated: Arc::clone(&mutated),
        },
    )
    .await
    .unwrap();
    let app = router(Arc::clone(&assembled.app_state));

    // 1. Query.gap.pipeline(failFast: true): s1 fails -> Wave 2 s2 is SKIPPED.
    let (qs, qbody) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({
            "query": r#"{
                gap {
                    pipeline(input: {
                        failFast: true,
                        steps: [
                            { id: "s0", gapql: "{ orders(first: 2) { id } }" },
                            {
                                id: "s1",
                                dependsOn: ["s0"],
                                gapql: "query ($oid: ID!) { order(id: $oid) { id } }",
                                bindings: [{ fromStep: "s0", path: "/orders/[*]/id", toVar: "oid", mode: FOREACH_ITEM }]
                            },
                            { id: "s2", dependsOn: ["s1"], gapql: "{ orders(first: 1) { id } }" }
                        ]
                    }) { state steps { id status } }
                }
            }"#
        }),
    )
    .await;
    assert_eq!(qs, StatusCode::OK, "query pipeline: {qbody}");
    assert_eq!(
        qbody["data"]["gap"]["pipeline"]["state"], "FAILED",
        "{qbody}"
    );
    let qsteps = qbody["data"]["gap"]["pipeline"]["steps"]
        .as_array()
        .expect("steps");
    assert_eq!(qsteps[1]["id"], "s1");
    assert_eq!(qsteps[1]["status"], "FAILED", "{qbody}");
    assert_eq!(qsteps[2]["id"], "s2");
    assert_eq!(qsteps[2]["status"], "SKIPPED", "{qbody}");

    // 2. Mutation.gap.runPipeline(saga: true): s2 fails -> s1 createOrder compensated via cancelOrder.
    let (ms, mbody) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({
            "query": r#"mutation {
                gap {
                    runPipeline(input: {
                        saga: true,
                        steps: [
                            { id: "s0", gapql: "{ orders(first: 2) { id } }" },
                            { id: "s1", gapql: "mutation { createOrder(sku: \"saga-fe\") { id sku } }" },
                            {
                                id: "s2",
                                dependsOn: ["s0", "s1"],
                                gapql: "query ($oid: ID!) { order(id: $oid) { id } }",
                                bindings: [{ fromStep: "s0", path: "/orders/[*]/id", toVar: "oid", mode: FOREACH_ITEM }]
                            }
                        ]
                    }) { state steps { id status } }
                }
            }"#
        }),
    )
    .await;
    assert_eq!(ms, StatusCode::OK, "runPipeline saga: {mbody}");
    assert_eq!(
        mbody["data"]["gap"]["runPipeline"]["state"], "FAILED",
        "{mbody}"
    );
    assert_eq!(
        mutated.lock().unwrap().as_slice(),
        ["shop.createOrder", "shop.cancelOrder"]
    );
}

// spec: FLOW-008, FLOW-011, RUN-071
#[tokio::test]
async fn run_pipeline_multi_wave_saga_suspension_approves_denies_and_cancels_cleanly() {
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
            let bid = branch.id.as_str().to_owned();
            let mutated = Arc::clone(&self.mutated);
            Box::pin(async move {
                let conn = mock_shop_connector_with_delete_safe(&bid, mutated);
                wrap_connector(&gap_core::ids::BranchId::new(&bid).unwrap(), conn).await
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
        &DeleteSafeFactory {
            mutated: Arc::clone(&mutated),
        },
    )
    .await
    .unwrap();
    let app = router(Arc::clone(&assembled.app_state));

    let multi_wave_query = r#"mutation {
        gap {
            runPipeline(input: {
                saga: true,
                steps: [
                    { id: "s0", gapql: "{ orders(first: 1) { id } }" },
                    { id: "s1", dependsOn: ["s0"], gapql: "mutation { createOrder(sku: \"mw-1\") { id sku } }" },
                    {
                        id: "s2",
                        dependsOn: ["s0", "s1"],
                        gapql: "mutation ($oid: ID!) { deleteSafe(id: $oid) { id ok } }",
                        bindings: [{ fromStep: "s0", path: "/orders/0/id", toVar: "oid", mode: VALUE }]
                    }
                ]
            }) { taskId state pendingApproval { id } }
        }
    }"#;

    // A. Approve path: s1 executes once before suspension, s2 executes after approve.
    let (s_a, b_a) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({ "query": multi_wave_query }),
    )
    .await;
    assert_eq!(s_a, StatusCode::OK, "approve init: {b_a}");
    assert_eq!(
        b_a["data"]["gap"]["runPipeline"]["state"], "INPUT_REQUIRED",
        "{b_a}"
    );
    assert_eq!(mutated.lock().unwrap().as_slice(), ["shop.createOrder"]);
    let tid_a = b_a["data"]["gap"]["runPipeline"]["taskId"]
        .as_str()
        .expect("tid_a")
        .to_owned();
    let aid_a = b_a["data"]["gap"]["runPipeline"]["pendingApproval"]["id"]
        .as_str()
        .expect("aid_a")
        .to_owned();
    let (_, d_a) = post_json(
        &app,
        "/graphql",
        "key-admin",
        json!({
            "query": format!(r#"mutation {{ gap {{ decideApproval(taskId: "{tid_a}", approvalId: "{aid_a}", decision: APPROVE) {{ id state }} }} }}"#)
        }),
    )
    .await;
    assert_eq!(
        d_a["data"]["gap"]["decideApproval"]["state"], "COMPLETED",
        "{d_a}"
    );
    assert_eq!(
        mutated.lock().unwrap().as_slice(),
        ["shop.createOrder", "shop.deleteSafe"]
    );

    // B. Deny path: s1 compensated via shop.cancelOrder.
    mutated.lock().unwrap().clear();
    let (_, b_b) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({ "query": multi_wave_query }),
    )
    .await;
    assert_eq!(
        b_b["data"]["gap"]["runPipeline"]["state"], "INPUT_REQUIRED",
        "{b_b}"
    );
    let tid_b = b_b["data"]["gap"]["runPipeline"]["taskId"]
        .as_str()
        .expect("tid_b")
        .to_owned();
    let aid_b = b_b["data"]["gap"]["runPipeline"]["pendingApproval"]["id"]
        .as_str()
        .expect("aid_b")
        .to_owned();
    let (_, d_b) = post_json(
        &app,
        "/graphql",
        "key-admin",
        json!({
            "query": format!(r#"mutation {{ gap {{ decideApproval(taskId: "{tid_b}", approvalId: "{aid_b}", decision: DENY, note: "nope") {{ id state }} }} }}"#)
        }),
    )
    .await;
    assert_eq!(
        d_b["data"]["gap"]["decideApproval"]["state"], "REJECTED",
        "{d_b}"
    );
    assert_eq!(
        mutated.lock().unwrap().as_slice(),
        ["shop.createOrder", "shop.cancelOrder"]
    );

    // C. cancelTask path while suspended under saga: s1 compensated via shop.cancelOrder.
    mutated.lock().unwrap().clear();
    let (_, b_c) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({ "query": multi_wave_query }),
    )
    .await;
    assert_eq!(
        b_c["data"]["gap"]["runPipeline"]["state"], "INPUT_REQUIRED",
        "{b_c}"
    );
    let tid_c = b_c["data"]["gap"]["runPipeline"]["taskId"]
        .as_str()
        .expect("tid_c")
        .to_owned();
    let (_, d_c) = post_json(
        &app,
        "/graphql",
        "key-admin",
        json!({
            "query": format!(r#"mutation {{ gap {{ cancelTask(id: "{tid_c}") {{ state }} }} }}"#)
        }),
    )
    .await;
    assert_eq!(
        d_c["data"]["gap"]["cancelTask"]["state"], "CANCELED",
        "{d_c}"
    );
    assert_eq!(
        mutated.lock().unwrap().as_slice(),
        ["shop.createOrder", "shop.cancelOrder"]
    );

    // D. Single-step reversible + irreversible after Wave 0 read: denies and rolls back cleanly.
    mutated.lock().unwrap().clear();
    let (_, b_d) = post_json(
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
                            {
                                id: "s1",
                                dependsOn: ["s0"],
                                gapql: "mutation ($oid: ID!) { d1: createOrder(sku: \"single-step\") { id } d2: deleteSafe(id: $oid) { id ok } }",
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
        b_d["data"]["gap"]["runPipeline"]["state"], "INPUT_REQUIRED",
        "{b_d}"
    );
    let tid_d = b_d["data"]["gap"]["runPipeline"]["taskId"]
        .as_str()
        .expect("tid_d")
        .to_owned();
    let aid_d = b_d["data"]["gap"]["runPipeline"]["pendingApproval"]["id"]
        .as_str()
        .expect("aid_d")
        .to_owned();
    let (_, d_d) = post_json(
        &app,
        "/graphql",
        "key-admin",
        json!({
            "query": format!(r#"mutation {{ gap {{ decideApproval(taskId: "{tid_d}", approvalId: "{aid_d}", decision: DENY) {{ id state }} }} }}"#)
        }),
    )
    .await;
    assert_eq!(
        d_d["data"]["gap"]["decideApproval"]["state"], "REJECTED",
        "{d_d}"
    );
    assert_eq!(
        mutated.lock().unwrap().as_slice(),
        ["shop.createOrder", "shop.cancelOrder"]
    );
}
