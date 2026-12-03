//! `tier5_r14_p2_regressions::r14_r15` adversarial regression tests.

use super::*;

// spec: SEC-021, SEC-023, RUN-061
#[tokio::test]
async fn r14_direct_mutation_enforces_cedar_forbid_on_object_interface_and_union() {
    let dir = TempDir::new().unwrap();
    let omit_typename = Arc::new(AtomicBool::new(false));
    let (_assembled, app) = build_poly_authz_gateway(dir.path(), Arc::clone(&omit_typename)).await;

    // PROBE_5C: Direct mutation returning concrete `Object` nulls forbidden `compensation_token`.
    let q_5c = r#"mutation { createOrder(sku: "x") { id ok compensation_token } }"#;
    let (st_5c, body_5c, raw_5c) =
        post_graphql(&app, "key-operator", json!({ "query": q_5c })).await;
    assert_eq!(st_5c, StatusCode::OK, "raw={raw_5c}");
    assert_eq!(
        body_5c["data"]["createOrder"]["id"], "ord-mut-1",
        "raw={raw_5c}"
    );
    assert_eq!(body_5c["data"]["createOrder"]["ok"], true);
    assert!(
        body_5c["data"]["createOrder"]["compensation_token"].is_null(),
        "raw={raw_5c}"
    );
    assert_eq!(
        body_5c["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN",
        "raw={raw_5c}"
    );
    assert_eq!(body_5c["extensions"]["gap"]["partial"], true);
    assert!(!raw_5c.contains("comp-tok-secret"), "raw={raw_5c}");

    // PROBE_5B: Direct mutation returning `Union` nulls forbidden `secretNote`, masks `@pii`,
    // allows clean `PublicHit`, and fails closed when `__typename` is omitted.
    let q_5b = r#"mutation($kind: String!) {
        createEntityHit(kind: $kind) {
            ... on shop_PublicHit { id label }
            ... on shop_SecretHit { id secretNote secretPii }
        }
    }"#;
    let (st_5b, body_5b, raw_5b) = post_graphql(
        &app,
        "key-operator",
        json!({ "query": q_5b, "variables": { "kind": "secret" } }),
    )
    .await;
    assert_eq!(st_5b, StatusCode::OK, "raw={raw_5b}");
    assert_eq!(body_5b["data"]["createEntityHit"]["id"], "mut-hit-1");
    assert!(
        body_5b["data"]["createEntityHit"]["secretNote"].is_null(),
        "raw={raw_5b}"
    );
    assert_eq!(body_5b["data"]["createEntityHit"]["secretPii"], "***");
    assert_eq!(
        body_5b["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN",
        "raw={raw_5b}"
    );
    assert_eq!(body_5b["extensions"]["gap"]["partial"], true);
    assert!(
        !raw_5b.contains("MUTATION_UNION_SECRET") && !raw_5b.contains("123-45-6789"),
        "raw={raw_5b}"
    );

    let (st_pub, body_pub, raw_pub) = post_graphql(
        &app,
        "key-operator",
        json!({ "query": q_5b, "variables": { "kind": "public" } }),
    )
    .await;
    assert_eq!(st_pub, StatusCode::OK, "raw={raw_pub}");
    assert_eq!(
        body_pub["data"]["createEntityHit"],
        json!({ "id": "mut-hit-2", "label": "pub-ok" }),
        "raw={raw_pub}"
    );
    assert!(
        body_pub["errors"].is_null() || body_pub["errors"] == json!([]),
        "raw={raw_pub}"
    );
    assert_eq!(body_pub["extensions"]["gap"]["partial"], false);

    let (st_omit, body_omit, raw_omit) = post_graphql(
        &app,
        "key-operator",
        json!({ "query": q_5b, "variables": { "kind": "omit_typename" } }),
    )
    .await;
    assert_eq!(st_omit, StatusCode::OK, "raw={raw_omit}");
    assert!(
        body_omit["data"]["createEntityHit"]["secretNote"].is_null(),
        "raw={raw_omit}"
    );
    assert_eq!(
        body_omit["errors"][0]["extensions"]["code"],
        "GAP_FORBIDDEN"
    );
    assert!(
        !raw_omit.contains("MUTATION_UNION_SECRET"),
        "raw={raw_omit}"
    );

    // Direct mutation returning `Interface` enforces implementor Cedar forbid + omitted `__typename` fail-closed.
    let q_iface = r#"mutation($kind: String!) {
        createAccount(kind: $kind) {
            id
            ... on shop_PublicAccount { label }
            ... on shop_SecretAccount { label secretField }
        }
    }"#;
    let (st_if, body_if, raw_if) = post_graphql(
        &app,
        "key-operator",
        json!({ "query": q_iface, "variables": { "kind": "secret" } }),
    )
    .await;
    assert_eq!(st_if, StatusCode::OK, "raw={raw_if}");
    assert_eq!(body_if["data"]["createAccount"]["id"], "acc-mut-1");
    assert!(
        body_if["data"]["createAccount"]["secretField"].is_null(),
        "raw={raw_if}"
    );
    assert_eq!(body_if["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN");
    assert!(!raw_if.contains("TOP_SECRET_ACC"), "raw={raw_if}");

    let (st_if_omit, body_if_omit, raw_if_omit) = post_graphql(
        &app,
        "key-operator",
        json!({ "query": q_iface, "variables": { "kind": "omit_typename" } }),
    )
    .await;
    assert_eq!(st_if_omit, StatusCode::OK, "raw={raw_if_omit}");
    assert!(
        body_if_omit["data"]["createAccount"]["secretField"].is_null(),
        "raw={raw_if_omit}"
    );
    assert_eq!(
        body_if_omit["errors"][0]["extensions"]["code"],
        "GAP_FORBIDDEN"
    );
    assert!(!raw_if_omit.contains("TOP_SECRET_ACC"), "raw={raw_if_omit}");
}

// spec: SEC-021, SEC-023, FLOW-007, RUN-061
#[tokio::test]
async fn r14_pipeline_run_pipeline_and_submit_task_enforce_interface_and_union_cedar_forbid() {
    let dir = TempDir::new().unwrap();
    let omit_typename = Arc::new(AtomicBool::new(false));
    let (_assembled, app) = build_poly_authz_gateway(dir.path(), Arc::clone(&omit_typename)).await;

    // PROBE_3B: `GapQuery.pipeline` on Interface & Union.
    let q_3b = json!({
        "query": r#"query {
            gap {
                pipeline(input: { steps: [
                    { id: "iface", gapql: "{ accounts { id ... on shop_PublicAccount { label } ... on shop_SecretAccount { secretField } } }" },
                    { id: "union", gapql: "{ entityHits { ... on shop_PublicHit { id label } ... on shop_SecretHit { id secretNote secretPii } } }" }
                ]}) {
                    partial
                    state
                    steps { id status data errors { message code } }
                }
            }
        }"#
    });
    let (st_3b, body_3b, raw_3b) = post_graphql(&app, "key-operator", q_3b.clone()).await;
    assert_eq!(st_3b, StatusCode::OK, "raw={raw_3b}");
    assert_eq!(
        body_3b["data"]["gap"]["pipeline"]["state"], "COMPLETED",
        "raw={raw_3b}"
    );
    let s_iface = &body_3b["data"]["gap"]["pipeline"]["steps"][0];
    assert_eq!(s_iface["data"]["accounts"][0]["id"], "acc-1");
    assert!(s_iface["data"]["accounts"][0]["secretField"].is_null());
    assert_eq!(
        s_iface["data"]["accounts"][1],
        json!({ "id": "acc-2", "label": "public" })
    );
    assert_eq!(s_iface["errors"][0]["code"], "GAP_FORBIDDEN");
    let s_union = &body_3b["data"]["gap"]["pipeline"]["steps"][1];
    assert_eq!(s_union["data"]["entityHits"][0]["id"], "hit-1");
    assert!(s_union["data"]["entityHits"][0]["secretNote"].is_null());
    assert_eq!(s_union["data"]["entityHits"][0]["secretPii"], "***");
    assert_eq!(
        s_union["data"]["entityHits"][1],
        json!({ "id": "hit-2", "label": "pub" })
    );
    assert_eq!(s_union["errors"][0]["code"], "GAP_FORBIDDEN");
    assert!(
        !raw_3b.contains("TOP_SECRET_ACCOUNT_KEY")
            && !raw_3b.contains("LEAKED_UNION_SECRET")
            && !raw_3b.contains("123-45-6789"),
        "PROBE_3B leaked secrets: {raw_3b}"
    );

    // PROBE_3C: `GapMutation.runPipeline` on Interface query, Union query, and Union mutation.
    let q_3c = json!({
        "query": r#"mutation {
            gap {
                runPipeline(input: { steps: [
                    { id: "iface", gapql: "{ accounts { id ... on shop_PublicAccount { label } ... on shop_SecretAccount { secretField } } }" },
                    { id: "union", gapql: "{ entityHits { ... on shop_PublicHit { id label } ... on shop_SecretHit { id secretNote secretPii } } }" },
                    { id: "mutUnion", gapql: "mutation { createEntityHit(kind: \"secret\") { ... on shop_PublicHit { id label } ... on shop_SecretHit { id secretNote secretPii } } }" }
                ]}) {
                    partial
                    state
                    steps { id status data errors { message code } }
                }
            }
        }"#
    });
    let (st_3c, body_3c, raw_3c) = post_graphql(&app, "key-operator", q_3c).await;
    assert_eq!(st_3c, StatusCode::OK, "raw={raw_3c}");
    let rp = &body_3c["data"]["gap"]["runPipeline"];
    assert_eq!(rp["state"], "COMPLETED", "raw={raw_3c}");
    let rp_steps = rp["steps"].as_array().expect("runPipeline steps");
    let rp_iface = rp_steps.iter().find(|s| s["id"] == "iface").expect("iface");
    let rp_union = rp_steps.iter().find(|s| s["id"] == "union").expect("union");
    let rp_mut = rp_steps
        .iter()
        .find(|s| s["id"] == "mutUnion")
        .expect("mutUnion");
    assert!(rp_iface["data"]["accounts"][0]["secretField"].is_null());
    assert_eq!(rp_iface["errors"][0]["code"], "GAP_FORBIDDEN");
    assert!(rp_union["data"]["entityHits"][0]["secretNote"].is_null());
    assert_eq!(rp_union["errors"][0]["code"], "GAP_FORBIDDEN");
    assert_eq!(rp_mut["status"], "COMPLETED", "raw={raw_3c}");
    assert!(
        rp_mut["data"]["createEntityHit"]["secretNote"].is_null(),
        "raw={raw_3c}"
    );
    assert_eq!(
        rp_mut["data"]["createEntityHit"]["secretPii"], "***",
        "raw={raw_3c}"
    );
    assert_eq!(rp_mut["errors"][0]["code"], "GAP_FORBIDDEN", "raw={raw_3c}");
    assert!(
        !raw_3c.contains("TOP_SECRET_ACCOUNT_KEY")
            && !raw_3c.contains("LEAKED_UNION_SECRET")
            && !raw_3c.contains("MUTATION_UNION_SECRET")
            && !raw_3c.contains("123-45-6789"),
        "PROBE_3C leaked secrets: {raw_3c}"
    );

    // `submitTask` shares `PipelineExecutor` and must enforce the same Cedar rules.
    let q_task = json!({
        "query": r#"mutation {
            gap {
                submitTask(input: {
                    strategy: DAG,
                    steps: [
                        { id: "iface", gapql: "{ accounts { id ... on shop_PublicAccount { label } ... on shop_SecretAccount { secretField } } }" },
                        { id: "union", gapql: "{ entityHits { ... on shop_PublicHit { id label } ... on shop_SecretHit { id secretNote secretPii } } }" }
                    ]
                }) { id state }
            }
        }"#
    });
    let (st_t, body_t, raw_t) = post_graphql(&app, "key-operator", q_task).await;
    assert_eq!(st_t, StatusCode::OK, "raw={raw_t}");
    let tid = body_t["data"]["gap"]["submitTask"]["id"]
        .as_str()
        .unwrap_or_else(|| panic!("task id missing: {raw_t}"));
    let mut final_body = Value::Null;
    let mut final_raw = String::new();
    for _ in 0..80 {
        let (_, b, r) = post_graphql(
            &app,
            "key-operator",
            json!({
                "query": format!(
                    r#"{{ gap {{ task(id: "{tid}") {{ state steps {{ id state result }} }} }} }}"#
                )
            }),
        )
        .await;
        let s = b["data"]["gap"]["task"]["state"].as_str().unwrap_or("");
        if matches!(s, "COMPLETED" | "FAILED" | "CANCELED") {
            final_body = b;
            final_raw = r;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    assert_eq!(
        final_body["data"]["gap"]["task"]["state"], "COMPLETED",
        "raw={final_raw}"
    );
    assert!(
        !final_raw.contains("TOP_SECRET_ACCOUNT_KEY")
            && !final_raw.contains("LEAKED_UNION_SECRET")
            && !final_raw.contains("123-45-6789"),
        "submitTask leaked secrets: {final_raw}"
    );

    // Omitted `__typename` on `Interface` / `Union` in `GapQuery.pipeline` fails closed.
    omit_typename.store(true, Ordering::SeqCst);
    let (st_omit, body_omit, raw_omit) = post_graphql(&app, "key-operator", q_3b).await;
    assert_eq!(st_omit, StatusCode::OK, "raw={raw_omit}");
    assert!(
        !raw_omit.contains("TOP_SECRET_ACCOUNT_KEY")
            && !raw_omit.contains("LEAKED_UNION_SECRET")
            && !raw_omit.contains("123-45-6789"),
        "omitted __typename leaked secrets in pipeline: {raw_omit}"
    );
    assert!(
        !body_omit["data"]["gap"]["pipeline"]["steps"][0]["errors"]
            .as_array()
            .is_none_or(Vec::is_empty),
        "raw={raw_omit}"
    );
}

// spec: FED-007, GQL-002, GQL-051, FLOW-005, FLOW-007, RUN-013
#[tokio::test]
async fn r14_join_fragment_coalescing_parallel_top_null_and_pipeline_directives() {
    #[derive(Clone)]
    struct R14FedFactory {
        shop_orders_calls: Arc<AtomicUsize>,
        shop_recent_calls: Arc<AtomicUsize>,
        crm_calls: Arc<AtomicUsize>,
        hr_calls: Arc<AtomicUsize>,
    }

    impl BranchFactory for R14FedFactory {
        fn build_branch<'a>(
            &'a self,
            _server_file: &'a ServerFile,
            _branch_index: usize,
            branch: &'a gap_core::config::BranchSpec,
            _branch_uid: BranchUid,
        ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
            let bid = branch.id.as_str().to_owned();
            let shop_orders_calls = Arc::clone(&self.shop_orders_calls);
            let shop_recent_calls = Arc::clone(&self.shop_recent_calls);
            let crm_calls = Arc::clone(&self.crm_calls);
            let hr_calls = Arc::clone(&self.hr_calls);
            Box::pin(async move {
                let mk_q = |name: &str| OperationDescriptor {
                    name: name.to_owned(),
                    kind: OpKind::Query as i32,
                    description: format!("op {name}"),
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
                };
                let mk_m = |name: &str| OperationDescriptor {
                    name: name.to_owned(),
                    kind: OpKind::Mutation as i32,
                    description: format!("op {name}"),
                    input_schema: None,
                    output_schema: None,
                    side_effect_hint: SideEffectHint::SeReversible as i32,
                    idempotent_hint: true,
                    supports_dry_run: false,
                    compensation_operation: "cancelOrder".to_owned(),
                    examples: Vec::new(),
                    cost_weight: 1,
                    pagination: 0,
                    key_fields: Vec::new(),
                    annotations: HashMap::new(),
                };
                let (sdl, ops) = match bid.as_str() {
                    "shop" => (
                        r#"
type Order {
id: ID!
customerId: ID!
customer: Customer @join(to: "crm.customerById", on: [{ from: "customerId", to: "id" }], cardinality: MANY_TO_ONE)
}
type Customer {
id: ID!
name: String
org: Org
}
type Org {
id: ID!
name: String
}
type OrderResult {
id: ID!
ok: Boolean!
compensation_token: String
}
type Query {
orders(first: Int): [Order!]! @cost(weight: 1, listSize: 5)
recentOrders(first: Int): [Order!]! @cost(weight: 1, listSize: 5)
nonNullFail: String! @cost(weight: 1)
}
type Mutation {
createOrder(sku: String!): OrderResult! @sideEffect(level: REVERSIBLE) @compensate(with: "cancelOrder")
cancelOrder(compensationToken: String): Boolean! @sideEffect(level: NONE)
}
"#,
                        vec![
                            mk_q("orders"),
                            mk_q("recentOrders"),
                            mk_q("nonNullFail"),
                            mk_m("createOrder"),
                            OperationDescriptor {
                                kind: OpKind::Mutation as i32,
                                side_effect_hint: SideEffectHint::SeNone as i32,
                                compensation_operation: String::new(),
                                ..mk_q("cancelOrder")
                            },
                        ],
                    ),
                    "crm" => (
                        r#"
type Customer {
id: ID!
name: String
orgId: ID!
org: Org @join(to: "hr.orgById", on: [{ from: "orgId", to: "id" }], cardinality: MANY_TO_ONE)
}
type Org {
id: ID!
name: String
}
type Query {
customerById(id: ID!): Customer @cost(weight: 1)
}
"#,
                        vec![mk_q("customerById")],
                    ),
                    _ => (
                        r#"
type Org {
id: ID!
name: String
}
type Query {
orgById(id: ID!): Org @cost(weight: 1)
}
"#,
                        vec![mk_q("orgById")],
                    ),
                };

                let desc = ConnectorDescription {
                    connector_id: bid.clone(),
                    connector_version: "1.0.0".to_owned(),
                    ngc_version: "gap/0.1".to_owned(),
                    protocol: ProtoProtocol::Grpc as i32,
                    spec_hash: "61".repeat(32),
                    capabilities: Some(Capabilities {
                        foreach_batch: true,
                        idempotency: true,
                        ..Capabilities::default()
                    }),
                    limits: Some(Limits {
                        max_batch_size: 32,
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

                let mut conn = MockConnector::new().on_describe(move |_, _| {
                    Ok(DescribeResponse {
                        description: Some(desc.clone()),
                        ..DescribeResponse::default()
                    })
                });
                if bid == "shop" {
                    conn = conn
                        .on_query(move |qreq, _| {
                            let op_name = qreq
                                .operation
                                .rsplit('.')
                                .next()
                                .unwrap_or(qreq.operation.as_str());
                            match op_name {
                                "orders" => {
                                    shop_orders_calls.fetch_add(1, Ordering::SeqCst);
                                    let mut row = Map::new();
                                    row.insert("id".to_owned(), Value::String("ord-1".to_owned()));
                                    row.insert(
                                        "customerId".to_owned(),
                                        Value::String("cust-1".to_owned()),
                                    );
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
                                            chunk: Some(query_response::Chunk::Complete(
                                                Complete {
                                                    upstream_calls: 1,
                                                    ..Complete::default()
                                                },
                                            )),
                                        }),
                                    ])))
                                }
                                "recentOrders" => {
                                    shop_recent_calls.fetch_add(1, Ordering::SeqCst);
                                    let mut row = Map::new();
                                    row.insert("id".to_owned(), Value::String("ord-1".to_owned()));
                                    row.insert(
                                        "customerId".to_owned(),
                                        Value::String("cust-1".to_owned()),
                                    );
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
                                            chunk: Some(query_response::Chunk::Complete(
                                                Complete {
                                                    upstream_calls: 1,
                                                    ..Complete::default()
                                                },
                                            )),
                                        }),
                                    ])))
                                }
                                "nonNullFail" => Ok(Box::pin(stream::iter(vec![Err(
                                    gap_core::error::NgcErrorInfo::new(
                                        gap_core::error::NgcErrorCode::UpstreamError,
                                        "upstream_nonnull_boom",
                                    ),
                                )]))),
                                _ => Ok(Box::pin(stream::iter(vec![Ok(QueryResponse {
                                    chunk: Some(query_response::Chunk::Complete(
                                        Complete::default(),
                                    )),
                                })]))),
                            }
                        })
                        .on_mutate(|_mreq, _| {
                            let mut res = Map::new();
                            res.insert("id".to_owned(), Value::String("ord-mut-1".to_owned()));
                            res.insert("ok".to_owned(), Value::Bool(true));
                            res.insert(
                                "compensation_token".to_owned(),
                                Value::String("comp-tok-secret".to_owned()),
                            );
                            Ok(MutateResponse {
                                outcome: MutationOutcome::OutcomeApplied as i32,
                                was_replayed: false,
                                result: Some(json_map_to_prost_struct(&res)),
                                dry_run_report: None,
                                compensation_token: "comp-tok-secret".to_owned(),
                                error: None,
                            })
                        });
                } else if bid == "crm" {
                    conn = conn.on_query(move |qreq, _| {
                        crm_calls.fetch_add(1, Ordering::SeqCst);
                        let count = qreq.foreach.len().max(1);
                        let mut resps = Vec::new();
                        for idx in 0..count {
                            let mut row = Map::new();
                            row.insert("id".to_owned(), Value::String("cust-1".to_owned()));
                            row.insert("name".to_owned(), Value::String("Alice".to_owned()));
                            row.insert("orgId".to_owned(), Value::String("org-1".to_owned()));
                            resps.push(Ok(QueryResponse {
                                chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                    foreach_index: u32::try_from(idx).unwrap_or(0),
                                    rows: vec![json_map_to_prost_struct(&row)],
                                    last_for_index: true,
                                    error: None,
                                })),
                            }));
                        }
                        resps.push(Ok(QueryResponse {
                            chunk: Some(query_response::Chunk::Complete(Complete {
                                upstream_calls: 1,
                                ..Complete::default()
                            })),
                        }));
                        Ok(Box::pin(stream::iter(resps)))
                    });
                } else {
                    conn = conn.on_query(move |qreq, _| {
                        hr_calls.fetch_add(1, Ordering::SeqCst);
                        let count = qreq.foreach.len().max(1);
                        let mut resps = Vec::new();
                        for idx in 0..count {
                            let mut row = Map::new();
                            row.insert("id".to_owned(), Value::String("org-1".to_owned()));
                            row.insert("name".to_owned(), Value::String("Acme Corp".to_owned()));
                            resps.push(Ok(QueryResponse {
                                chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                    foreach_index: u32::try_from(idx).unwrap_or(0),
                                    rows: vec![json_map_to_prost_struct(&row)],
                                    last_for_index: true,
                                    error: None,
                                })),
                            }));
                        }
                        resps.push(Ok(QueryResponse {
                            chunk: Some(query_response::Chunk::Complete(Complete {
                                upstream_calls: 1,
                                ..Complete::default()
                            })),
                        }));
                        Ok(Box::pin(stream::iter(resps)))
                    });
                }
                wrap_connector(&branch.id, conn).await
            })
        }
    }

    let dir = TempDir::new().unwrap();
    let openapi_path = dir.path().join("shop.openapi.json");
    fs::write(
        &openapi_path,
        serde_json::to_vec(&json!({
            "openapi": "3.0.3",
            "info": { "title": "R14 Fed Shop", "version": "1.0.0" },
            "paths": {}
        }))
        .unwrap(),
    )
    .unwrap();
    let pol_dir = setup_policies(
        dir.path(),
        Some(
            r#"
@id("permit-scoped-ingest-admin")
permit (
principal,
action in [Action::"ProposeSource", Action::"DecideProposal", Action::"AdminIngest"],
resource
) when {
principal.tenant == resource.tenant && principal.scopes.contains("admin:ingest")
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
[auth]
allow_anonymous = false
[security]
policy_dir = "{}"
four_eyes_approval = true
[[api_keys]]
id = "operator"
key_hash = "{hash_op}"
tenant = "acme"
scopes = ["read:all", "mutate:run"]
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
trust = "T1"
[branches.openapi]
spec = "shop.openapi.json"
base_url = "https://crm.mock.local"
[[branches]]
id = "hr"
protocol = "openapi"
trust = "T1"
[branches.openapi]
spec = "shop.openapi.json"
base_url = "https://hr.mock.local"
"#,
        sqlite_path.display(),
        pol_dir.display(),
    );
    let toml_path = dir.path().join("gap.toml");
    fs::write(&toml_path, toml).unwrap();
    let sf = ServerFile::load(&toml_path).unwrap();

    let shop_orders_calls = Arc::new(AtomicUsize::new(0));
    let shop_recent_calls = Arc::new(AtomicUsize::new(0));
    let crm_calls = Arc::new(AtomicUsize::new(0));
    let hr_calls = Arc::new(AtomicUsize::new(0));
    let factory = R14FedFactory {
        shop_orders_calls: Arc::clone(&shop_orders_calls),
        shop_recent_calls: Arc::clone(&shop_recent_calls),
        crm_calls: Arc::clone(&crm_calls),
        hr_calls: Arc::clone(&hr_calls),
    };
    let assembled = assemble(&sf, &factory).await.unwrap();
    let app = gap_transport::router(Arc::clone(&assembled.app_state));

    // Approve the 2 proposed @join edges so `shop_Order.customer` and `crm_Customer.org` become active.
    let (_, body_pr, raw_pr) = post_graphql(
        &app,
        "key-adm1",
        json!({ "query": "{ gap { proposals { nodes { id status } } } }" }),
    )
    .await;
    let nodes = body_pr["data"]["gap"]["proposals"]["nodes"]
        .as_array()
        .expect("proposals array");
    assert_eq!(nodes.len(), 2, "expected 2 join proposals: {raw_pr}");
    for node in nodes {
        let pid = node["id"].as_str().expect("id");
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
            let (_, b2, raw2) = post_graphql(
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
                "raw={raw2}"
            );
        }
    }

    // PROBE_1A: Fragment splits on same `@join` field coalesce into 1 upstream RPC and merge fields.
    crm_calls.store(0, Ordering::SeqCst);
    let q_1a = r#"
        fragment FragA on shop_Order { customer { id } }
        fragment FragB on shop_Order { customer { name } }
        query { orders(first: 1) { id ...FragA ...FragB } }
    "#;
    let (st_1a, body_1a, raw_1a) =
        post_graphql(&app, "key-operator", json!({ "query": q_1a })).await;
    assert_eq!(st_1a, StatusCode::OK, "raw={raw_1a}");
    assert_eq!(crm_calls.load(Ordering::SeqCst), 1, "raw={raw_1a}");
    assert_eq!(
        body_1a["data"]["orders"][0]["customer"],
        json!({ "id": "cust-1", "name": "Alice" }),
        "raw={raw_1a}"
    );

    // PROBE_1B: Repeated `@join` field selections including chained hop coalesce into 1 CRM + 1 HR RPC.
    crm_calls.store(0, Ordering::SeqCst);
    hr_calls.store(0, Ordering::SeqCst);
    let q_1b = "{ orders(first: 1) { id customer { id } customer { org { name } } } }";
    let (st_1b, body_1b, raw_1b) =
        post_graphql(&app, "key-operator", json!({ "query": q_1b })).await;
    assert_eq!(st_1b, StatusCode::OK, "raw={raw_1b}");
    assert_eq!(crm_calls.load(Ordering::SeqCst), 1, "raw={raw_1b}");
    assert_eq!(hr_calls.load(Ordering::SeqCst), 1, "raw={raw_1b}");
    assert_eq!(
        body_1b["data"]["orders"][0]["customer"],
        json!({ "id": "cust-1", "org": { "name": "Acme Corp" } }),
        "raw={raw_1b}"
    );

    // PROBE_2B: `PlanNode::Parallel` with `@join` propagates `PropagateTopNull` (`data: null`) when sibling non-null errors.
    let q_2b = "{ orders(first: 1) { id customer { id } } nonNullFail }";
    let (st_2b, body_2b, raw_2b) =
        post_graphql(&app, "key-operator", json!({ "query": q_2b })).await;
    assert_eq!(st_2b, StatusCode::OK, "raw={raw_2b}");
    assert!(body_2b["data"].is_null(), "expected data:null: {raw_2b}");
    assert_eq!(
        body_2b["errors"][0]["extensions"]["code"],
        "GAP_BRANCH_ERROR"
    );
    assert_eq!(body_2b["extensions"]["gap"]["partial"], false);

    // PROBE_4A: `GapMutation.runPipeline` evaluates `@skip`/`@include` on mutation subfields and emits `__typename`.
    let q_4a = json!({
        "query": r#"mutation {
            gap {
                runPipeline(input: {
                    steps: [{
                        id: "m1",
                        gapql: "mutation { createOrder(sku: \"x\") { id __typename ok @skip(if: true) compensation_token @include(if: false) } }"
                    }]
                }) {
                    state
                    steps { id status data errors { message } }
                }
            }
        }"#
    });
    let (st_4a, body_4a, raw_4a) = post_graphql(&app, "key-operator", q_4a).await;
    assert_eq!(st_4a, StatusCode::OK, "raw={raw_4a}");
    assert_eq!(body_4a["data"]["gap"]["runPipeline"]["state"], "COMPLETED");
    assert_eq!(
        body_4a["data"]["gap"]["runPipeline"]["steps"][0]["data"]["createOrder"],
        json!({ "id": "ord-mut-1", "__typename": "shop_OrderResult" }),
        "raw={raw_4a}"
    );

    // PROBE_4B: `GapQuery.pipeline` evaluates `@skip`/`@include` on root operation fields before calling connectors.
    shop_orders_calls.store(0, Ordering::SeqCst);
    shop_recent_calls.store(0, Ordering::SeqCst);
    let q_4b = json!({
        "query": r#"query {
            gap {
                pipeline(input: {
                    steps: [{
                        id: "s1",
                        gapql: "{ orders(first: 1) @skip(if: true) { id } recentOrders(first: 1) { id } }"
                    }]
                }) {
                    state
                    steps { id status data errors { message } }
                }
            }
        }"#
    });
    let (st_4b, body_4b, raw_4b) = post_graphql(&app, "key-operator", q_4b).await;
    assert_eq!(st_4b, StatusCode::OK, "raw={raw_4b}");
    assert_eq!(shop_orders_calls.load(Ordering::SeqCst), 0, "raw={raw_4b}");
    assert_eq!(shop_recent_calls.load(Ordering::SeqCst), 1, "raw={raw_4b}");
    assert_eq!(
        body_4b["data"]["gap"]["pipeline"]["steps"][0]["data"],
        json!({ "recentOrders": [{ "id": "ord-1" }] }),
        "raw={raw_4b}"
    );
}

// spec: GQL-002, FLOW-001, FLOW-005
#[tokio::test]
async fn r15_outer_gap_pipeline_run_pipeline_and_submit_task_directives_aliases_and_projection() {
    #[derive(Clone)]
    struct R15OuterDirectiveFactory {
        orders_calls: Arc<AtomicUsize>,
        create_order_calls: Arc<AtomicUsize>,
        user_calls: Arc<AtomicUsize>,
        user_selections: Arc<std::sync::Mutex<Vec<Vec<String>>>>,
    }

    impl BranchFactory for R15OuterDirectiveFactory {
        fn build_branch<'a>(
            &'a self,
            _server_file: &'a ServerFile,
            _branch_index: usize,
            branch: &'a gap_core::config::BranchSpec,
            _branch_uid: BranchUid,
        ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
            let branch_id = branch.id.clone();
            let bid = branch.id.as_str().to_owned();
            let orders_calls = Arc::clone(&self.orders_calls);
            let create_order_calls = Arc::clone(&self.create_order_calls);
            let user_calls = Arc::clone(&self.user_calls);
            let user_selections = Arc::clone(&self.user_selections);
            Box::pin(async move {
                let sdl = r#"
type Order {
id: ID!
sku: String!
}
type OrderResult {
id: ID!
ok: Boolean!
}
type UserRef {
uid: ID!
wantEmail: Boolean!
}
type User {
id: ID!
name: String!
email: String
}
type Query {
orders(first: Int): [Order!]! @cost(weight: 1, listSize: 5)
userRefs: [UserRef!]! @cost(weight: 1, listSize: 5)
userById(id: ID!): User @cost(weight: 1)
}
type Mutation {
createOrder(sku: String!): OrderResult! @sideEffect(level: REVERSIBLE) @compensate(with: "cancelOrder")
cancelOrder(compensationToken: String): Boolean! @sideEffect(level: NONE)
}
"#;
                let mk_q = |name: &str| OperationDescriptor {
                    name: name.to_owned(),
                    kind: OpKind::Query as i32,
                    description: format!("op {name}"),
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
                };
                let mk_m = |name: &str, se: SideEffectHint, comp: &str| OperationDescriptor {
                    name: name.to_owned(),
                    kind: OpKind::Mutation as i32,
                    description: format!("op {name}"),
                    input_schema: None,
                    output_schema: None,
                    side_effect_hint: se as i32,
                    idempotent_hint: true,
                    supports_dry_run: false,
                    compensation_operation: comp.to_owned(),
                    examples: Vec::new(),
                    cost_weight: 1,
                    pagination: 0,
                    key_fields: Vec::new(),
                    annotations: HashMap::new(),
                };
                let desc = ConnectorDescription {
                    connector_id: bid.clone(),
                    connector_version: "1.0.0".to_owned(),
                    ngc_version: "gap/0.1".to_owned(),
                    protocol: ProtoProtocol::Grpc as i32,
                    spec_hash: "71".repeat(32),
                    capabilities: Some(Capabilities {
                        foreach_batch: true,
                        idempotency: true,
                        ..Capabilities::default()
                    }),
                    limits: Some(Limits {
                        max_batch_size: 32,
                        max_in_flight: 16,
                        max_page_size: 100,
                        default_timeout_ms: 10_000,
                        max_response_bytes: 1_048_576,
                    }),
                    schema_sdl: sdl.to_owned(),
                    operations: vec![
                        mk_q("orders"),
                        mk_q("userRefs"),
                        mk_q("userById"),
                        mk_m("createOrder", SideEffectHint::SeReversible, "cancelOrder"),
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
                    .on_query(move |qreq, _| {
                        let op_name = qreq
                            .operation
                            .rsplit('.')
                            .next()
                            .unwrap_or(qreq.operation.as_str());
                        match op_name {
                            "orders" => {
                                orders_calls.fetch_add(1, Ordering::SeqCst);
                                let rows = vec![
                                    json_map_to_prost_struct(
                                        json!({ "id": "ord-1", "sku": "sku-1" })
                                            .as_object()
                                            .unwrap(),
                                    ),
                                    json_map_to_prost_struct(
                                        json!({ "id": "ord-2", "sku": "sku-2" })
                                            .as_object()
                                            .unwrap(),
                                    ),
                                ];
                                Ok(Box::pin(stream::iter(vec![
                                    Ok(QueryResponse {
                                        chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                            foreach_index: 0,
                                            rows,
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
                            "userRefs" => {
                                let rows = vec![
                                    json_map_to_prost_struct(
                                        json!({ "uid": "u0", "wantEmail": true })
                                            .as_object()
                                            .unwrap(),
                                    ),
                                    json_map_to_prost_struct(
                                        json!({ "uid": "u1", "wantEmail": false })
                                            .as_object()
                                            .unwrap(),
                                    ),
                                ];
                                Ok(Box::pin(stream::iter(vec![
                                    Ok(QueryResponse {
                                        chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                            foreach_index: 0,
                                            rows,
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
                            "userById" => {
                                user_calls.fetch_add(1, Ordering::SeqCst);
                                let sel_names: Vec<String> = qreq
                                    .selection
                                    .as_ref()
                                    .map(|s| s.fields.iter().map(|f| f.name.clone()).collect())
                                    .unwrap_or_default();
                                user_selections.lock().unwrap().push(sel_names.clone());
                                let mut resps = Vec::new();
                                for (idx, _vs) in qreq.foreach.iter().enumerate() {
                                    let uid = format!("u-{idx}");
                                    let mut row = Map::new();
                                    for f in &sel_names {
                                        match f.as_str() {
                                            "id" => {
                                                row.insert(
                                                    "id".to_owned(),
                                                    Value::String(uid.clone()),
                                                );
                                            }
                                            "name" => {
                                                row.insert(
                                                    "name".to_owned(),
                                                    Value::String(format!("User {idx}")),
                                                );
                                            }
                                            "email" => {
                                                row.insert(
                                                    "email".to_owned(),
                                                    Value::String(format!("u{idx}@example.test")),
                                                );
                                            }
                                            _ => {}
                                        }
                                    }
                                    resps.push(Ok(QueryResponse {
                                        chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                            foreach_index: idx as u32,
                                            rows: vec![json_map_to_prost_struct(&row)],
                                            last_for_index: true,
                                            error: None,
                                        })),
                                    }));
                                }
                                resps.push(Ok(QueryResponse {
                                    chunk: Some(query_response::Chunk::Complete(Complete {
                                        upstream_calls: 1,
                                        ..Complete::default()
                                    })),
                                }));
                                Ok(Box::pin(stream::iter(resps)))
                            }
                            _ => Ok(Box::pin(stream::iter(vec![Ok(QueryResponse {
                                chunk: Some(query_response::Chunk::Complete(Complete::default())),
                            })]))),
                        }
                    })
                    .on_mutate(move |mreq, _| {
                        let op_name = mreq
                            .operation
                            .rsplit('.')
                            .next()
                            .unwrap_or(mreq.operation.as_str());
                        if op_name == "createOrder" {
                            create_order_calls.fetch_add(1, Ordering::SeqCst);
                        }
                        let res = json!({ "id": "ord-mut-r15", "ok": true });
                        Ok(MutateResponse {
                            outcome: MutationOutcome::OutcomeApplied as i32,
                            was_replayed: false,
                            result: Some(json_map_to_prost_struct(res.as_object().unwrap())),
                            dry_run_report: None,
                            compensation_token: "tok-r15".to_owned(),
                            error: None,
                        })
                    });
                wrap_connector(&branch_id, conn).await
            })
        }
    }

    let dir = TempDir::new().unwrap();
    let openapi_path = dir.path().join("shop.openapi.json");
    fs::write(
        &openapi_path,
        serde_json::to_vec(&json!({
            "openapi": "3.0.3",
            "info": { "title": "R15 Directives Shop", "version": "1.0.0" },
            "paths": {}
        }))
        .unwrap(),
    )
    .unwrap();
    let pol_dir = setup_policies(dir.path(), None);
    let sqlite_path = dir.path().join("state/gap.db");
    let hash_op = hex_encode(&blake3_hash(b"key-operator"));
    let toml = format!(
        r#"
profile = "dev"
[gateway]
default_tenant = "acme"
[storage]
sqlite_path = "{}"
[auth]
allow_anonymous = false
[security]
policy_dir = "{}"
[[api_keys]]
id = "operator"
key_hash = "{hash_op}"
tenant = "acme"
scopes = ["read:all", "mutate:run"]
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
"#,
        sqlite_path.display(),
        pol_dir.display(),
    );
    let toml_path = dir.path().join("gap.toml");
    fs::write(&toml_path, toml).unwrap();
    let sf = ServerFile::load(&toml_path).unwrap();

    let orders_calls = Arc::new(AtomicUsize::new(0));
    let create_order_calls = Arc::new(AtomicUsize::new(0));
    let user_calls = Arc::new(AtomicUsize::new(0));
    let user_selections = Arc::new(std::sync::Mutex::new(Vec::new()));
    let factory = R15OuterDirectiveFactory {
        orders_calls: Arc::clone(&orders_calls),
        create_order_calls: Arc::clone(&create_order_calls),
        user_calls: Arc::clone(&user_calls),
        user_selections: Arc::clone(&user_selections),
    };
    let assembled = assemble(&sf, &factory).await.unwrap();
    let app = gap_transport::router(Arc::clone(&assembled.app_state));

    // PROBE_3A: Outer `gap`, `pipeline`, and `PipelineResult` honor aliases, fragments, `__typename`,
    // field projection, and nested `@include`/`@skip` directives.
    let q_3a = json!({
        "query": r#"
            fragment PipeFrag on PipelineResult {
                myState: state
                mySteps: steps {
                    stepId: id
                    stepData: data @include(if: $withData)
                }
            }
            query($withData: Boolean!) {
                myGap: gap {
                    __typename
                    myPipe: pipeline(input: {
                        steps: [{ id: "s0", gapql: "{ orders(first: 1) { id } }" }]
                    }) {
                        __typename
                        ...PipeFrag
                    }
                }
            }
        "#,
        "variables": { "withData": false }
    });
    let (st_3a, body_3a, raw_3a) = post_graphql(&app, "key-operator", q_3a).await;
    assert_eq!(st_3a, StatusCode::OK, "raw={raw_3a}");
    assert_eq!(orders_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        body_3a["data"],
        json!({
            "myGap": {
                "__typename": "GapQuery",
                "myPipe": {
                    "__typename": "PipelineResult",
                    "myState": "COMPLETED",
                    "mySteps": [{ "stepId": "s0" }]
                }
            }
        }),
        "PROBE_3A projection/aliasing mismatch: {raw_3a}"
    );

    // PROBE_3B: `pipeline(...) @skip(if: true)` omits `pipeline` and makes 0 upstream calls.
    orders_calls.store(0, Ordering::SeqCst);
    let q_3b = json!({
        "query": r#"query($skip: Boolean!) {
            gap {
                pipeline(input: { steps: [{ id: "s0", gapql: "{ orders(first: 1) { id } }" }] }) @skip(if: $skip) {
                    state
                }
            }
        }"#,
        "variables": { "skip": true }
    });
    let (st_3b, body_3b, raw_3b) = post_graphql(&app, "key-operator", q_3b).await;
    assert_eq!(st_3b, StatusCode::OK, "raw={raw_3b}");
    assert_eq!(orders_calls.load(Ordering::SeqCst), 0, "raw={raw_3b}");
    assert_eq!(body_3b["data"], json!({ "gap": {} }), "raw={raw_3b}");
    assert_eq!(body_3b["extensions"]["gap"]["cost"]["actual"], 0);

    // PROBE_3C: `runPipeline(...) @include(if: false)` never executes upstream mutations or emits receipts.
    create_order_calls.store(0, Ordering::SeqCst);
    let q_3c = json!({
        "query": r#"mutation($inc: Boolean!) {
            gap {
                runPipeline(input: {
                    steps: [{ id: "m0", gapql: "mutation { createOrder(sku: \"outer-skip\") { id } }" }]
                }) @include(if: $inc) {
                    state
                }
            }
        }"#,
        "variables": { "inc": false },
        "extensions": { "gap": { "features": ["executionReceipt"] } }
    });
    let (st_3c, body_3c, raw_3c) = post_graphql(&app, "key-operator", q_3c).await;
    assert_eq!(st_3c, StatusCode::OK, "raw={raw_3c}");
    assert_eq!(
        create_order_calls.load(Ordering::SeqCst),
        0,
        "skipped runPipeline must NEVER execute upstream mutation: {raw_3c}"
    );
    assert_eq!(body_3c["data"], json!({ "gap": {} }), "raw={raw_3c}");
    assert_eq!(body_3c["extensions"]["gap"]["cost"]["actual"], 0);
    assert!(body_3c["extensions"]["gap"]["receipt"].is_null());

    // PROBE_7C: `gap @skip(if: true)` and `gap @include(if: false)` skip both pipeline and runPipeline.
    orders_calls.store(0, Ordering::SeqCst);
    create_order_calls.store(0, Ordering::SeqCst);
    let q_7c_read = json!({
        "query": r#"query {
            gap @skip(if: true) {
                pipeline(input: { steps: [{ id: "s0", gapql: "{ orders(first: 1) { id } }" }] }) { state }
            }
        }"#
    });
    let (st_7c_r, body_7c_r, raw_7c_r) = post_graphql(&app, "key-operator", q_7c_read).await;
    assert_eq!(st_7c_r, StatusCode::OK, "raw={raw_7c_r}");
    assert_eq!(orders_calls.load(Ordering::SeqCst), 0, "raw={raw_7c_r}");
    assert_eq!(body_7c_r["data"], json!({}), "raw={raw_7c_r}");

    let q_7c_mut = json!({
        "query": r#"mutation {
            gap @include(if: false) {
                runPipeline(input: { steps: [{ id: "m0", gapql: "mutation { createOrder(sku: \"gap-skip\") { id } }" }] }) { state }
            }
        }"#
    });
    let (st_7c_m, body_7c_m, raw_7c_m) = post_graphql(&app, "key-operator", q_7c_mut).await;
    assert_eq!(st_7c_m, StatusCode::OK, "raw={raw_7c_m}");
    assert_eq!(
        create_order_calls.load(Ordering::SeqCst),
        0,
        "raw={raw_7c_m}"
    );
    assert_eq!(body_7c_m["data"], json!({}), "raw={raw_7c_m}");

    // PROBE_6C: `submitTask` honors `@skip`/`@include` on `gap` and `submitTask`, plus aliases/projection/fragments.
    orders_calls.store(0, Ordering::SeqCst);
    let q_6c_skip_task = json!({
        "query": r#"mutation {
            gap {
                myTask: submitTask(input: {
                    strategy: SINGLE,
                    steps: [{ id: "s0", gapql: "{ orders(first: 1) { id } }" }]
                }) @skip(if: true) {
                    myId: id
                }
            }
        }"#
    });
    let (st_6c_1, body_6c_1, raw_6c_1) = post_graphql(&app, "key-operator", q_6c_skip_task).await;
    assert_eq!(st_6c_1, StatusCode::OK, "raw={raw_6c_1}");
    assert_eq!(orders_calls.load(Ordering::SeqCst), 0, "raw={raw_6c_1}");
    assert_eq!(body_6c_1["data"], json!({ "gap": {} }), "raw={raw_6c_1}");

    let q_6c_skip_gap = json!({
        "query": r#"mutation {
            gap @skip(if: true) {
                myTask: submitTask(input: {
                    strategy: SINGLE,
                    steps: [{ id: "s0", gapql: "{ orders(first: 1) { id } }" }]
                }) {
                    myId: id
                }
            }
        }"#
    });
    let (st_6c_2, body_6c_2, raw_6c_2) = post_graphql(&app, "key-operator", q_6c_skip_gap).await;
    assert_eq!(st_6c_2, StatusCode::OK, "raw={raw_6c_2}");
    assert_eq!(orders_calls.load(Ordering::SeqCst), 0, "raw={raw_6c_2}");
    assert_eq!(body_6c_2["data"], json!({}), "raw={raw_6c_2}");

    let q_6c_project = json!({
        "query": r#"
            fragment TaskPick on Task {
                myId: id
                myState: state
                mySteps: steps {
                    stepId: id
                }
            }
            mutation {
                myGap: gap {
                    __typename
                    myTask: submitTask(input: {
                        strategy: SINGLE,
                        steps: [{ id: "s0", gapql: "{ orders(first: 1) { id } }" }]
                    }) {
                        __typename
                        ...TaskPick
                    }
                }
            }
        "#
    });
    let (st_6c_3, body_6c_3, raw_6c_3) = post_graphql(&app, "key-operator", q_6c_project).await;
    assert_eq!(st_6c_3, StatusCode::OK, "raw={raw_6c_3}");
    assert_eq!(orders_calls.load(Ordering::SeqCst), 1, "raw={raw_6c_3}");
    let my_task = body_6c_3["data"]["myGap"]["myTask"]
        .as_object()
        .expect("myTask object");
    assert_eq!(
        body_6c_3["data"]["myGap"]["__typename"], "GapMutation",
        "raw={raw_6c_3}"
    );
    assert_eq!(my_task["__typename"], "Task", "raw={raw_6c_3}");
    assert!(my_task["myId"].is_string(), "raw={raw_6c_3}");
    assert_eq!(my_task["myState"], "COMPLETED", "raw={raw_6c_3}");
    assert_eq!(
        my_task["mySteps"],
        json!([{ "stepId": "s0" }]),
        "raw={raw_6c_3}"
    );
    assert_eq!(
        my_task.len(),
        4,
        "unselected Task fields must be omitted: {raw_6c_3}"
    );

    // PROBE_6D (`FLOW-003`, `FLOW-006`, `GQL-002`): `FOREACH_ITEM` preserves item-directive subfields
    // in `QueryRequest.selection` and projects each item using its own bound variables.
    user_calls.store(0, Ordering::SeqCst);
    user_selections.lock().unwrap().clear();
    let q_6d = json!({
        "query": r#"query {
            gap {
                pipeline(input: {
                    steps: [
                        { id: "s0", gapql: "{ userRefs { uid wantEmail } }" },
                        {
                            id: "s1",
                            dependsOn: ["s0"],
                            gapql: "query($wantEmail: Boolean!) { userById(id: \"u-fixed\") { id name email @include(if: $wantEmail) } }",
                            bindings: [
                                { fromStep: "s0", path: "/userRefs/[*]/wantEmail", toVar: "wantEmail", mode: FOREACH_ITEM }
                            ]
                        }
                    ]
                }) {
                    state
                    steps { id status data errors { code message } }
                }
            }
        }"#
    });
    let (st_6d, body_6d, raw_6d) = post_graphql(&app, "key-operator", q_6d).await;
    assert_eq!(st_6d, StatusCode::OK, "raw={raw_6d}");
    assert_eq!(user_calls.load(Ordering::SeqCst), 1, "raw={raw_6d}");
    let sels = user_selections.lock().unwrap().clone();
    assert_eq!(sels.len(), 1);
    assert!(
        sels[0].contains(&"email".to_owned()),
        "FOREACH_ITEM must include item-directive subfield `email` in QueryRequest.selection: {sels:?}"
    );
    let s1_data = &body_6d["data"]["gap"]["pipeline"]["steps"][1]["data"];
    assert_eq!(
        s1_data[0]["userById"],
        json!({ "id": "u-0", "name": "User 0", "email": "u0@example.test" }),
        "raw={raw_6d}"
    );
    assert_eq!(
        s1_data[1]["userById"],
        json!({ "id": "u-1", "name": "User 1" }),
        "raw={raw_6d}"
    );
}

// spec: SEC-021, SEC-023, FLOW-007
#[tokio::test]
async fn r15_interface_unfragmented_base_vs_explicit_sibling_fragment_authz_behavior() {
    let dir = TempDir::new().unwrap();
    let omit_typename = Arc::new(AtomicBool::new(false));
    let (_assembled, app) = build_poly_authz_gateway(dir.path(), Arc::clone(&omit_typename)).await;

    // 1. StandardQuery on `{ accounts { id ... on shop_SecretAccount { secretField } } }`:
    // executes and nulls `secretField` on `SecretAccount` while preserving `PublicAccount`.
    let q_std = "{ accounts { id ... on shop_SecretAccount { secretField } } }";
    let (st_std, body_std, raw_std) =
        post_graphql(&app, "key-operator", json!({ "query": q_std })).await;
    assert_eq!(st_std, StatusCode::OK, "raw={raw_std}");
    assert_eq!(body_std["data"]["accounts"][0]["id"], "acc-1");
    assert!(body_std["data"]["accounts"][0]["secretField"].is_null());
    assert_eq!(body_std["data"]["accounts"][1], json!({ "id": "acc-2" }));
    assert!(!raw_std.contains("TOP_SECRET_ACCOUNT_KEY"));

    // 2. GapQuery.pipeline with un-fragmented base + forbidden concrete fragment (`FLOW-007` Step 0):
    // fails closed at Step 0 (`SKIPPED`, `GAP_FORBIDDEN`) matching `pipeline_execution.rs:4206`.
    let q_pipe_unfrag = json!({
        "query": r#"query {
            gap {
                pipeline(input: {
                    steps: [
                        { id: "s0", gapql: "{ accounts { id ... on shop_SecretAccount { secretField } } }" }
                    ]
                }) {
                    state
                    steps { id status data }
                }
            }
        }"#
    });
    let (st_pu, body_pu, raw_pu) = post_graphql(&app, "key-operator", q_pipe_unfrag).await;
    assert_eq!(st_pu, StatusCode::OK, "raw={raw_pu}");
    assert_eq!(
        body_pu["data"]["gap"]["pipeline"]["state"], "FAILED",
        "raw={raw_pu}"
    );
    assert_eq!(
        body_pu["data"]["gap"]["pipeline"]["steps"][0]["status"], "SKIPPED",
        "raw={raw_pu}"
    );
    assert_eq!(
        body_pu["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN",
        "raw={raw_pu}"
    );

    // 3. GapQuery.pipeline with explicit allowed concrete sibling fragment returns `200 OK` / `COMPLETED`.
    let q_pipe_explicit = json!({
        "query": r#"query {
            gap {
                pipeline(input: {
                    steps: [
                        { id: "s0", gapql: "{ accounts { __typename ... on shop_PublicAccount { id } ... on shop_SecretAccount { secretField } } }" }
                    ]
                }) {
                    state
                    steps { id status data errors { code } }
                }
            }
        }"#
    });
    let (st_pe, body_pe, raw_pe) = post_graphql(&app, "key-operator", q_pipe_explicit).await;
    assert_eq!(st_pe, StatusCode::OK, "raw={raw_pe}");
    assert_eq!(
        body_pe["data"]["gap"]["pipeline"]["state"], "COMPLETED",
        "raw={raw_pe}"
    );
    assert_eq!(
        body_pe["data"]["gap"]["pipeline"]["steps"][0]["data"]["accounts"][1],
        json!({ "__typename": "shop_PublicAccount", "id": "acc-2" }),
        "raw={raw_pe}"
    );
    assert!(!raw_pe.contains("TOP_SECRET_ACCOUNT_KEY"));
}

// spec: GQL-020, GQL-030, FLOW-001
#[tokio::test]
async fn r16_p2_bug3_outer_gap_directives_and_mixed_root_introspection() {
    #[derive(Clone)]
    struct ShopOnlyFactory {
        orders_calls: Arc<AtomicUsize>,
    }
    impl BranchFactory for ShopOnlyFactory {
        fn build_branch<'a>(
            &'a self,
            _server_file: &'a ServerFile,
            _branch_index: usize,
            branch: &'a gap_core::config::BranchSpec,
            _branch_uid: BranchUid,
        ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
            let bid = branch.id.as_str().to_owned();
            let orders_calls = Arc::clone(&self.orders_calls);
            Box::pin(async move {
                let sdl = r#"
type Order { id: ID! sku: String! }
type Query { orders(first: Int): [Order!]! }
"#;
                let desc = ConnectorDescription {
                    connector_id: bid.clone(),
                    connector_version: "1.0.0".to_owned(),
                    ngc_version: "gap/0.1".to_owned(),
                    protocol: ProtoProtocol::Grpc as i32,
                    spec_hash: "61".repeat(32),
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
                        name: "orders".to_owned(),
                        kind: OpKind::Query as i32,
                        description: "orders".to_owned(),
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
                    .on_query(move |_qreq, _| {
                        orders_calls.fetch_add(1, Ordering::SeqCst);
                        let rows = vec![json_map_to_prost_struct(
                            json!({ "id": "ord-1", "sku": "sku-1" })
                                .as_object()
                                .unwrap(),
                        )];
                        Ok(Box::pin(stream::iter(vec![
                            Ok(QueryResponse {
                                chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                    foreach_index: 0,
                                    rows,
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
    let openapi_path = dir.path().join("shop.openapi.json");
    fs::write(
        &openapi_path,
        serde_json::to_vec(&json!({
            "openapi": "3.0.3",
            "info": { "title": "Bug3 Shop", "version": "1.0.0" },
            "paths": {}
        }))
        .unwrap(),
    )
    .unwrap();
    let pol_dir = setup_policies(dir.path(), None);
    let sqlite_path = dir.path().join("state/gap.db");
    let hash_op = hex_encode(&blake3_hash(b"key-operator"));
    let hash_ro = hex_encode(&blake3_hash(b"key-readonly"));
    let toml = format!(
        r#"
profile = "dev"
[gateway]
default_tenant = "acme"
[storage]
sqlite_path = "{}"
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
id = "readonly"
key_hash = "{hash_ro}"
tenant = "acme"
scopes = ["read:all"]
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
"#,
        sqlite_path.display(),
        pol_dir.display(),
    );
    let toml_path = dir.path().join("gap.toml");
    fs::write(&toml_path, toml).unwrap();
    let sf = ServerFile::load(&toml_path).unwrap();
    let orders_calls = Arc::new(AtomicUsize::new(0));
    let assembled = assemble(
        &sf,
        &ShopOnlyFactory {
            orders_calls: Arc::clone(&orders_calls),
        },
    )
    .await
    .unwrap();
    let app = gap_transport::router(Arc::clone(&assembled.app_state));

    // Probe 1A: skipped gap.pipeline executes 0 steps and returns `{ gap: {} }`.
    let (st_1a, b_1a, raw_1a) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": r#"query($s: Boolean!) {
                gap {
                    pipeline(input: { steps: [{ id: "s0", gapql: "{ orders(first: 1) { id } }" }] }) @skip(if: $s) {
                        state
                    }
                }
            }"#,
            "variables": { "s": true }
        }),
    )
    .await;
    assert_eq!(st_1a, StatusCode::OK, "Probe 1A: {raw_1a}");
    assert_eq!(b_1a["data"], json!({ "gap": {} }), "Probe 1A: {raw_1a}");
    assert_eq!(orders_calls.load(Ordering::SeqCst), 0);

    // Probe 1B: skipped pipeline alongside active metaGraph returns metaGraph and omits pipeline.
    let (st_1b, b_1b, raw_1b) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": r#"query {
                gap {
                    mg: metaGraph { generation }
                    p: pipeline(input: { steps: [{ id: "s0", gapql: "{ orders(first: 1) { id } }" }] }) @skip(if: true) {
                        state
                    }
                }
            }"#
        }),
    )
    .await;
    assert_eq!(st_1b, StatusCode::OK, "Probe 1B: {raw_1b}");
    assert_eq!(
        b_1b["data"]["gap"]["mg"]["generation"], 1,
        "Probe 1B: {raw_1b}"
    );
    assert!(b_1b["data"]["gap"]["p"].is_null(), "Probe 1B: {raw_1b}");
    assert_eq!(orders_calls.load(Ordering::SeqCst), 0);

    // Probe 1C: skipped p2 alongside active p1 does not trip max-1-pipeline limit.
    let (st_1c, b_1c, raw_1c) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": r#"query {
                gap {
                    p2: pipeline(input: { steps: [{ id: "skip", gapql: "{ orders(first: 1) { id } }" }] }) @skip(if: true) {
                        state
                    }
                    p1: pipeline(input: { steps: [{ id: "s0", gapql: "{ orders(first: 1) { id } }" }] }) {
                        state
                        steps { id status data }
                    }
                }
            }"#
        }),
    )
    .await;
    assert_eq!(st_1c, StatusCode::OK, "Probe 1C: {raw_1c}");
    assert_eq!(
        b_1c["data"]["gap"]["p1"]["state"], "COMPLETED",
        "Probe 1C: {raw_1c}"
    );
    assert!(b_1c["data"]["gap"]["p2"].is_null(), "Probe 1C: {raw_1c}");
    assert_eq!(orders_calls.load(Ordering::SeqCst), 1);

    // Probe 1D: skipped `gap` alongside `orders`, AND active `gap.metaGraph` alongside `orders`.
    orders_calls.store(0, Ordering::SeqCst);
    let (st_1d_skip, b_1d_skip, raw_1d_skip) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": r#"query {
                gap @skip(if: true) {
                    pipeline(input: { steps: [{ id: "s0", gapql: "{ orders(first: 1) { id } }" }] }) { state }
                }
                orders(first: 1) { id }
            }"#
        }),
    )
    .await;
    assert_eq!(st_1d_skip, StatusCode::OK, "Probe 1D skip: {raw_1d_skip}");
    assert_eq!(
        b_1d_skip["data"],
        json!({ "orders": [{ "id": "ord-1" }] }),
        "Probe 1D skip: {raw_1d_skip}"
    );

    let (st_1d_mix, b_1d_mix, raw_1d_mix) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": r#"query {
                gap { metaGraph { generation } }
                orders(first: 1) { id }
            }"#
        }),
    )
    .await;
    assert_eq!(st_1d_mix, StatusCode::OK, "Probe 1D mixed: {raw_1d_mix}");
    assert_eq!(
        b_1d_mix["data"],
        json!({ "gap": { "metaGraph": { "generation": 1 } }, "orders": [{ "id": "ord-1" }] }),
        "Probe 1D mixed: {raw_1d_mix}"
    );

    // Probe 1E: active `gap.metaGraph` alongside `__schema` introspection.
    let (st_1e, b_1e, raw_1e) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": r#"query {
                __schema { queryType { name } }
                gap { metaGraph { generation } }
            }"#
        }),
    )
    .await;
    assert_eq!(st_1e, StatusCode::OK, "Probe 1E: {raw_1e}");
    assert_eq!(
        b_1e["data"]["__schema"]["queryType"]["name"], "Query",
        "Probe 1E: {raw_1e}"
    );
    assert_eq!(
        b_1e["data"]["gap"]["metaGraph"]["generation"], 1,
        "Probe 1E: {raw_1e}"
    );

    // Probe 1F: readonly caller with `@skip(if: true)` on `submitTask` is NOT rejected with 403.
    let (st_1f, b_1f, raw_1f) = post_graphql(
        &app,
        "key-readonly",
        json!({
            "query": r#"mutation {
                gap {
                    submitTask(input: {
                        strategy: SINGLE,
                        steps: [{ id: "s0", gapql: "{ orders(first: 1) { id } }" }]
                    }) @skip(if: true) { id }
                }
            }"#
        }),
    )
    .await;
    assert_eq!(st_1f, StatusCode::OK, "Probe 1F: {raw_1f}");
    assert_eq!(b_1f["data"], json!({ "gap": {} }), "Probe 1F: {raw_1f}");
}
