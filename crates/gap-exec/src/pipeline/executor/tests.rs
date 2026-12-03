use serde_json::json;

use super::*;

// spec: SEC-111, RUN-061, FLOW-007
#[test]
fn mutation_pii_redaction_ignores_spoofed_typename() {
    let sdl = r#"
        directive @pii(kind: String) on FIELD_DEFINITION
        type shop_OrderResult {
            id: ID!
            customerSsn: String @pii(kind: "SSN")
            ok: Boolean!
        }
        type shop_PublicNote {
            id: ID!
            customerSsn: String
            ok: Boolean!
        }
        interface AccountResult {
            id: ID!
        }
        type UserAccountResult implements AccountResult {
            id: ID!
            customerSsn: String @pii(kind: "SSN")
        }
        type Query { ping: String }
    "#;
    let schema = apollo_compiler::Schema::parse_and_validate(sdl, "mut.graphql").unwrap();
    let raw = json!({
        "__typename": "shop_PublicNote",
        "id": "ord-mut-1",
        "customerSsn": "123-45-6789",
        "ok": true
    });
    let sels = vec![
        SelectionField::leaf("id"),
        SelectionField {
            name: "customerSsn".to_owned(),
            alias: Some("leaked".to_owned()),
            directives: Vec::new(),
            type_condition: None,
            children: Vec::new(),
        },
    ];

    // Selected mutation fields must redact despite spoofed `__typename: shop_PublicNote`.
    let vars = serde_json::Map::new();
    let projected =
        project_mutation_result_with_pii(&schema, "shop_OrderResult", &raw, &sels, &vars, false)
            .unwrap();
    assert_eq!(projected["id"], "ord-mut-1");
    assert_eq!(projected["leaked"], "***");

    // Unselected mutation fields must also redact and overwrite spoofed `__typename`.
    let unselected = redact_unselected_mutation_pii(&schema, "shop_OrderResult", &raw, 0);
    assert_eq!(unselected["customerSsn"], "***");
    assert_eq!(unselected["__typename"], "shop_OrderResult");

    // Interface return type with spoofed non-implementor `__typename` must fail closed.
    let iface_projected =
        project_mutation_result_with_pii(&schema, "AccountResult", &raw, &sels, &vars, false)
            .unwrap();
    assert_eq!(iface_projected["leaked"], "***");
}

// spec: SEC-111, RUN-061, FLOW-007
#[test]
fn union_mutation_omitted_typename_redacts_nested_pii_across_all_members() {
    let sdl = r#"
        directive @pii(kind: String) on FIELD_DEFINITION
        type PublicDetails {
            label: String
            ssn: String
        }
        type SecretDetails {
            label: String
            ssn: String @pii(kind: "SSN")
        }
        type PublicOutcome {
            id: ID!
            details: PublicDetails
        }
        type SecretOutcome {
            id: ID!
            details: SecretDetails
        }
        union MutOutcome = PublicOutcome | SecretOutcome
        type Query { ping: String }
    "#;
    let schema = apollo_compiler::Schema::parse_and_validate(sdl, "union_mut.graphql").unwrap();
    let raw_omitted = json!({
        "id": "m-1",
        "details": { "label": "ok", "ssn": "999-88-7777" }
    });
    let sels = vec![
        SelectionField::leaf("id"),
        SelectionField {
            name: "details".to_owned(),
            alias: None,
            directives: Vec::new(),
            type_condition: None,
            children: vec![SelectionField::leaf("label")],
        },
        SelectionField {
            name: "details".to_owned(),
            alias: None,
            directives: Vec::new(),
            type_condition: None,
            children: vec![SelectionField::leaf("ssn")],
        },
    ];

    let vars = serde_json::Map::new();
    let projected =
        project_mutation_result_with_pii(&schema, "MutOutcome", &raw_omitted, &sels, &vars, false)
            .unwrap();
    assert_eq!(projected["details"]["ssn"], "***");
    assert_eq!(projected["details"]["label"], "ok");

    let unselected = redact_unselected_mutation_pii(&schema, "MutOutcome", &raw_omitted, 0);
    assert_eq!(unselected["details"]["ssn"], "***");

    // When __typename explicitly identifies PublicOutcome, PublicDetails.ssn is not @pii.
    let raw_public = json!({
        "__typename": "PublicOutcome",
        "id": "m-2",
        "details": { "label": "public", "ssn": "non-pii-ref" }
    });
    let projected_pub =
        project_mutation_result_with_pii(&schema, "MutOutcome", &raw_public, &sels, &vars, false)
            .unwrap();
    assert_eq!(projected_pub["details"]["ssn"], "non-pii-ref");
}

// spec: GQL-002, FLOW-007
#[test]
fn mutation_projection_evaluates_skip_include_and_emits_typename() {
    let sdl = r#"
        type OrderResult {
            id: ID!
            ok: Boolean!
            compensation_token: String
        }
        type Query { ping: String }
    "#;
    let schema = apollo_compiler::Schema::parse_and_validate(sdl, "mut_dir.graphql").unwrap();
    let raw = json!({
        "id": "ord-mut-1",
        "ok": true,
        "compensation_token": "comp-tok-secret"
    });
    let sels = vec![
        SelectionField::leaf("id"),
        SelectionField::leaf("__typename"),
        SelectionField {
            name: "ok".to_owned(),
            alias: None,
            directives: vec![gap_plan::ir::SelectionDirective {
                name: "skip".to_owned(),
                if_arg: gap_plan::ir::ArgValue::Literal(json!(true)),
            }],
            type_condition: None,
            children: Vec::new(),
        },
        SelectionField {
            name: "compensation_token".to_owned(),
            alias: None,
            directives: vec![gap_plan::ir::SelectionDirective {
                name: "include".to_owned(),
                if_arg: gap_plan::ir::ArgValue::Literal(json!(false)),
            }],
            type_condition: None,
            children: Vec::new(),
        },
    ];
    let vars = serde_json::Map::new();
    let projected =
        project_mutation_result_with_pii(&schema, "OrderResult", &raw, &sels, &vars, false)
            .unwrap();
    assert_eq!(
        projected,
        json!({
            "id": "ord-mut-1",
            "__typename": "OrderResult"
        })
    );
}

// spec: NGC-020, NGC-096, FLOW-009
#[tokio::test]
async fn foreach_item_consumer_enforces_foreach_collector_and_isolates_failed_batches() {
    use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};

    use futures_util::stream;
    use gap_core::clock::ManualClock;
    use gap_core::context::PrincipalKind;
    use gap_core::error::{NgcErrorCode, NgcErrorInfo};
    use gap_core::ids::{BranchId, GroupId, OperationId, TenantId};
    use gap_core::snapshot::{
        BranchDescriptor, BranchStatus, Capabilities, CostHint, Endpoint, FieldCoordinate,
        FieldOwnership, OperationDescriptor, Protocol, SideEffect,
    };
    use gap_ngc_sdk::core::ServerConfig;
    use gap_ngc_sdk::error::ngc_error_to_proto;
    use gap_ngc_sdk::mock::MockConnector;
    use gap_plan::{PlanConfig, plan_query};
    use gap_proto::ngc::v1::{Complete, RowSetChunk};
    use gap_ql::with_gap_builtins;

    use crate::InProcess;

    let shop_uid = BranchUid::parse("018bcfe5-6c01-7010-8101-010101010101").expect("uid");
    let sdl = r#"
        type Seed @branch(id: "shop", uid: "018bcfe5-6c01-7010-8101-010101010101", protocol: GRPC, trust: T0) {
            ids: JSON
        }
        type Customer @branch(id: "shop", uid: "018bcfe5-6c01-7010-8101-010101010101", protocol: GRPC, trust: T0) {
            id: Int!
            name: String!
        }
        type Query {
            seed: [Seed!]! @branch(id: "shop", uid: "018bcfe5-6c01-7010-8101-010101010101", protocol: GRPC, trust: T0)
            customer(id: Int!): Customer @branch(id: "shop", uid: "018bcfe5-6c01-7010-8101-010101010101", protocol: GRPC, trust: T0)
        }
    "#;
    let schema = with_gap_builtins(sdl).expect("schema").into_inner();
    let shop_id = BranchId::new("shop").expect("shop");

    let mk_op = |name: &str, op_sdl: &str, byte: u8| {
        let group: GroupId = format!("{byte:02x}").repeat(16).parse().expect("group");
        Arc::new(OperationDescriptor {
            id: OperationId::new(format!("shop.{name}")).expect("op id"),
            group,
            kind: OpKind::Query,
            side_effect: SideEffect {
                level: SideEffectLevel::None,
                verified: true,
                requires_approval: false,
            },
            idempotent: true,
            cost: CostHint {
                weight: 1,
                default_list_size: Some(10),
                per_key_weight: 1,
            },
            desc_hash: [byte; 32],
            sdl: Arc::from(op_sdl),
            examples: Vec::new(),
        })
    };

    let mut snap = Snapshot::empty_for_tenant(1, TenantId::new("acme").expect("tenant"));
    snap.schema = Arc::new(schema);
    let mut owners = BTreeMap::new();
    owners.insert(FieldCoordinate::new("Query", "seed"), shop_uid);
    owners.insert(FieldCoordinate::new("Query", "customer"), shop_uid);
    snap.ownership = Arc::new(FieldOwnership::new(owners));
    snap.branches.insert(
        shop_uid,
        Arc::new(BranchDescriptor {
            id: shop_id,
            uid: shop_uid,
            protocol: Protocol::Grpc,
            trust: TrustTier::T0,
            endpoint: Endpoint {
                uri: "https://shop.internal:8443".to_owned(),
                transport: "grpc".to_owned(),
            },
            capabilities: Capabilities {
                foreach_batch: true,
                ..Capabilities::default()
            },
            limits: BranchLimits {
                max_batch_size: 2,
                ..BranchLimits::default()
            },
            spec_hash: [0x11; 32],
            pinned_desc_hash: [0x22; 32],
            synopsis: "shop".to_owned(),
            operations: vec![
                mk_op("seed", "seed: [Seed!]!", 0x01),
                mk_op("customer", "customer(id: Int!): Customer", 0x02),
            ],
            node_categories: Vec::new(),
            edge_predicates: Vec::new(),
            status: BranchStatus::Active,
            subgraph_query: false,
        }),
    );
    let snap = Arc::new(snap);

    let doc = r#"
        query {
          gap {
            pipeline(input: {
              steps: [
                { id: "s1", gapql: "{ seed { ids } }" },
                {
                  id: "s2", dependsOn: ["s1"],
                  gapql: "query ($cid: Int!) { customer(id: $cid) { id name } }",
                  bindings: [{ fromStep: "s1", path: "/seed/0/ids", toVar: "cid", mode: FOREACH_ITEM, onMissing: SKIP }]
                }
              ]
            }) { state partial steps { id status data errors { code message } } }
          }
        }
    "#;
    let plan = Arc::new(
        plan_query(
            &snap,
            doc,
            None,
            &serde_json::Map::new(),
            &PlanConfig::default(),
        )
        .expect("plan"),
    );
    let PlanNode::DataflowPipeline(ref pipe_box) = plan.root else {
        panic!("expected DataflowPipeline root");
    };
    let pipe = (**pipe_box).clone();

    let mk_row = |id: i64| {
        json_map_to_prost_struct(
            json!({ "id": id, "name": format!("Cust-{id}") })
                .as_object()
                .expect("obj"),
        )
    };
    let complete = || {
        Ok(QueryResponse {
            chunk: Some(query_response::Chunk::Complete(Complete {
                upstream_calls: 1,
                ..Complete::default()
            })),
        })
    };

    type MockForeachHandler = Arc<
        dyn Fn(
                &QueryRequest,
            ) -> gap_ngc_sdk::connector::NgcResult<
                Vec<gap_ngc_sdk::connector::NgcResult<QueryResponse>>,
            > + Send
            + Sync,
    >;
    let run_case = |seed_ids: serde_json::Value, handler: MockForeachHandler| {
        let snap = Arc::clone(&snap);
        let plan = Arc::clone(&plan);
        let pipe = pipe.clone();
        async move {
            let clock = Arc::new(ManualClock::new(1_700_000_000_000));
            let mock = MockConnector::new().on_query(move |req, _scope| {
                if req.operation == "seed" {
                    let st = json_map_to_prost_struct(
                        json!({ "ids": seed_ids }).as_object().expect("obj"),
                    );
                    return Ok(Box::pin(stream::iter(vec![
                        Ok(QueryResponse {
                            chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                foreach_index: 0,
                                rows: vec![st],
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
                let items = handler(&req)?;
                Ok(Box::pin(stream::iter(items)))
            });
            let branch = Arc::new(InProcess::from_connector(
                mock,
                ServerConfig::default().with_clock(clock.clone()),
            ));
            let registry = Arc::new(
                ConnectorRegistry::builder()
                    .register(shop_uid, branch, 8)
                    .build(),
            );
            let mut deps = PipelineRuntimeDeps::new(registry);
            deps.clock = clock;
            let exec = PipelineExecutor::new(deps);
            let ctx = PipelineExecContext::new(
                snap,
                plan,
                pipe,
                Principal::new(
                    "agent-1",
                    PrincipalKind::Agent,
                    TenantId::new("acme").expect("tenant"),
                ),
                Instant::now() + Duration::from_secs(5),
            );
            exec.execute(&ctx).await
        }
    };

    // 1. Unknown foreach_index -> rejected as BranchError (step fails).
    let res_unknown = run_case(
        json!([1, 2]),
        Arc::new(move |_req| {
            Ok(vec![
                Ok(QueryResponse {
                    chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                        foreach_index: 99,
                        rows: vec![mk_row(1)],
                        last_for_index: true,
                        error: None,
                    })),
                }),
                complete(),
            ])
        }),
    )
    .await;
    assert_eq!(res_unknown.steps[1].status, PipelineStepStatus::Failed);
    assert_eq!(
        res_unknown.steps[1].errors[0].code(),
        ErrorCode::BranchError
    );

    // 2. Double close -> rejected as BranchError.
    let res_double = run_case(
        json!([1, 2]),
        Arc::new(move |_req| {
            Ok(vec![
                Ok(QueryResponse {
                    chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                        foreach_index: 0,
                        rows: vec![mk_row(1)],
                        last_for_index: true,
                        error: None,
                    })),
                }),
                Ok(QueryResponse {
                    chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                        foreach_index: 0,
                        rows: Vec::new(),
                        last_for_index: true,
                        error: None,
                    })),
                }),
                Ok(QueryResponse {
                    chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                        foreach_index: 1,
                        rows: vec![mk_row(2)],
                        last_for_index: true,
                        error: None,
                    })),
                }),
                complete(),
            ])
        }),
    )
    .await;
    assert_eq!(res_double.steps[1].status, PipelineStepStatus::Failed);
    assert_eq!(res_double.steps[1].errors[0].code(), ErrorCode::BranchError);

    // 3. Row after close -> rejected as BranchError.
    let res_after = run_case(
        json!([1, 2]),
        Arc::new(move |_req| {
            Ok(vec![
                Ok(QueryResponse {
                    chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                        foreach_index: 0,
                        rows: vec![mk_row(1)],
                        last_for_index: true,
                        error: None,
                    })),
                }),
                Ok(QueryResponse {
                    chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                        foreach_index: 0,
                        rows: vec![mk_row(99)],
                        last_for_index: false,
                        error: None,
                    })),
                }),
                Ok(QueryResponse {
                    chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                        foreach_index: 1,
                        rows: vec![mk_row(2)],
                        last_for_index: true,
                        error: None,
                    })),
                }),
                complete(),
            ])
        }),
    )
    .await;
    assert_eq!(res_after.steps[1].status, PipelineStepStatus::Failed);
    assert_eq!(res_after.steps[1].errors[0].code(), ErrorCode::BranchError);

    // 4. Missing close on index 1 -> rejected as BranchError.
    let res_missing_close = run_case(
        json!([1, 2]),
        Arc::new(move |_req| {
            Ok(vec![
                Ok(QueryResponse {
                    chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                        foreach_index: 0,
                        rows: vec![mk_row(1)],
                        last_for_index: true,
                        error: None,
                    })),
                }),
                Ok(QueryResponse {
                    chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                        foreach_index: 1,
                        rows: vec![mk_row(2)],
                        last_for_index: false,
                        error: None,
                    })),
                }),
                complete(),
            ])
        }),
    )
    .await;
    assert_eq!(
        res_missing_close.steps[1].status,
        PipelineStepStatus::Failed
    );
    assert_eq!(
        res_missing_close.steps[1].errors[0].code(),
        ErrorCode::BranchError
    );

    // 5. Missing Complete -> partial = true with truncation error (never silently clean).
    let res_no_complete = run_case(
        json!([1, 2]),
        Arc::new(move |_req| {
            Ok(vec![
                Ok(QueryResponse {
                    chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                        foreach_index: 0,
                        rows: vec![mk_row(1)],
                        last_for_index: true,
                        error: None,
                    })),
                }),
                Ok(QueryResponse {
                    chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                        foreach_index: 1,
                        rows: vec![mk_row(2)],
                        last_for_index: true,
                        error: None,
                    })),
                }),
            ])
        }),
    )
    .await;
    assert!(
        res_no_complete.partial,
        "missing Complete must set partial=true: {res_no_complete:?}"
    );
    assert!(
        res_no_complete.steps[1]
            .errors
            .iter()
            .any(|e| e.code() == ErrorCode::PartialResult),
        "missing Complete must emit PartialResult truncation error: {:?}",
        res_no_complete.steps[1].errors
    );

    // 6. Per-index error fails only its own index; sibling index succeeds.
    let res_per_idx = run_case(
        json!([1, 2]),
        Arc::new(move |_req| {
            let err1 = NgcErrorInfo::new(NgcErrorCode::NotFound, "cust 2 missing");
            Ok(vec![
                Ok(QueryResponse {
                    chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                        foreach_index: 0,
                        rows: vec![mk_row(1)],
                        last_for_index: true,
                        error: None,
                    })),
                }),
                Ok(QueryResponse {
                    chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                        foreach_index: 1,
                        rows: Vec::new(),
                        last_for_index: true,
                        error: Some(ngc_error_to_proto(&err1)),
                    })),
                }),
                complete(),
            ])
        }),
    )
    .await;
    assert!(res_per_idx.partial);
    assert_eq!(res_per_idx.steps[1].status, PipelineStepStatus::Completed);
    let arr = res_per_idx.steps[1]
        .data
        .as_ref()
        .and_then(serde_json::Value::as_array)
        .expect("array");
    assert_eq!(arr[0]["customer"]["name"], "Cust-1");
    assert!(arr[1].is_null());
    assert_eq!(res_per_idx.steps[1].errors.len(), 1);

    // 7. Multi-batch (max_batch_size = 2, 4 items -> 2 batches): failed batch 1 fails ONLY indices [2, 3]; batch 0 [0, 1] succeeds.
    let batch_no = Arc::new(AtomicUsize::new(0));
    let bn = Arc::clone(&batch_no);
    let res_multi_batch = run_case(
        json!([1, 2, 3, 4]),
        Arc::new(move |_req| {
            let call = bn.fetch_add(1, AtomicOrdering::SeqCst);
            if call == 1 {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::UpstreamError,
                    "second batch failed",
                ));
            }
            Ok(vec![
                Ok(QueryResponse {
                    chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                        foreach_index: 0,
                        rows: vec![mk_row(1)],
                        last_for_index: true,
                        error: None,
                    })),
                }),
                Ok(QueryResponse {
                    chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                        foreach_index: 1,
                        rows: vec![mk_row(2)],
                        last_for_index: true,
                        error: None,
                    })),
                }),
                complete(),
            ])
        }),
    )
    .await;
    assert!(
        res_multi_batch.partial,
        "multi-batch partial failure must set partial=true: {res_multi_batch:?}"
    );
    assert_eq!(
        res_multi_batch.steps[1].status,
        PipelineStepStatus::Completed
    );
    let arr2 = res_multi_batch.steps[1]
        .data
        .as_ref()
        .and_then(serde_json::Value::as_array)
        .expect("array");
    assert_eq!(arr2.len(), 4);
    assert_eq!(arr2[0]["customer"]["name"], "Cust-1");
    assert_eq!(arr2[1]["customer"]["name"], "Cust-2");
    assert!(arr2[2].is_null());
    assert!(arr2[3].is_null());
    assert_eq!(res_multi_batch.steps[1].errors.len(), 2);
}
