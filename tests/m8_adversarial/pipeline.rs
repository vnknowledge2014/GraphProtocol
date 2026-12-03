//! Adversarial verification scenarios 7–9: GraphQL Dataflow Pipelines (`FLOW-002`..`FLOW-011`, `INV-18`, `SEC-084`).

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::http::StatusCode;
use futures_util::stream;
use gap_core::clock::ManualClock;
use gap_core::context::{Principal, PrincipalKind};
use gap_core::error::ErrorCode;
use gap_core::ids::{BranchId, BranchUid, GroupId, TenantId};
use gap_core::snapshot::{
    BranchDescriptor, BranchLimits, BranchStatus, Capabilities, CostHint, Endpoint,
    FieldCoordinate, FieldOwnership, OpKind, OperationDescriptor, Protocol, SideEffect,
    SideEffectLevel, Snapshot, TrustTier,
};
use gap_exec::pipeline::{PipelineExecContext, PipelineExecutor, PipelineRuntimeDeps};
use gap_exec::{ConnectorRegistry, InProcess};
use gap_ngc_sdk::core::ServerConfig;
use gap_ngc_sdk::error::json_map_to_prost_struct;
use gap_ngc_sdk::mock::MockConnector;
use gap_plan::{PlanConfig, PlanNode, plan_query};
use gap_proto::ngc::v1::{Complete, QueryResponse, RowSetChunk, query_response};
use gap_ql::{PipelineStepStatus, with_gap_builtins};
use gap_store::tasks::TaskStatus;
use serde_json::{Map, Value, json};
use tempfile::TempDir;
use tokio::time::Instant;

use super::helpers::{assemble_adv_gateway, post_json, post_raw_bytes};

fn pipe_shop_uid() -> BranchUid {
    BranchUid::parse("018bcfe5-6c01-7010-8101-010101010101").unwrap()
}

fn pipe_crm_uid() -> BranchUid {
    BranchUid::parse("018bcfe5-6c02-7020-8202-020202020202").unwrap()
}

fn make_op(
    branch: &str,
    name: &str,
    kind: OpKind,
    side_effect: SideEffectLevel,
    sdl: &str,
    byte: u8,
) -> Arc<OperationDescriptor> {
    let group: GroupId = format!("{byte:02x}").repeat(16).parse().unwrap();
    Arc::new(OperationDescriptor {
        id: format!("{branch}.{name}").parse().unwrap(),
        group,
        kind,
        side_effect: SideEffect {
            level: side_effect,
            verified: true,
            requires_approval: matches!(
                side_effect,
                SideEffectLevel::Irreversible | SideEffectLevel::Unknown
            ),
        },
        idempotent: true,
        cost: CostHint {
            weight: 1,
            default_list_size: Some(10),
            per_key_weight: 1,
        },
        desc_hash: [byte; 32],
        sdl: Arc::from(sdl),
        examples: Vec::new(),
    })
}

const ADV_PIPE_SDL: &str = r#"
type shop_Customer @branch(id: "shop", uid: "018bcfe5-6c01-7010-8101-010101010101", protocol: GRPC, trust: T0) {
    id: ID!
    name: String!
}
type shop_VectorHit @branch(id: "shop", uid: "018bcfe5-6c01-7010-8101-010101010101", protocol: GRPC, trust: T0) {
    id: ID!
    payload: JSON
}
type crm_Note @branch(id: "crm", uid: "018bcfe5-6c02-7020-8202-020202020202", protocol: REST, trust: T1) {
    id: ID!
}
type Query {
    customers: [shop_Customer!]! @branch(id: "shop", uid: "018bcfe5-6c01-7010-8101-010101010101", protocol: GRPC, trust: T0)
    customer(id: Int!): shop_Customer @branch(id: "shop", uid: "018bcfe5-6c01-7010-8101-010101010101", protocol: GRPC, trust: T0)
    searchVectors(space: String!, topK: Int = 5): [shop_VectorHit!]! @branch(id: "shop", uid: "018bcfe5-6c01-7010-8101-010101010101", protocol: GRPC, trust: T0)
    crmNote(id: ID!): crm_Note @branch(id: "crm", uid: "018bcfe5-6c02-7020-8202-020202020202", protocol: REST, trust: T1)
}
type Mutation {
    createOrder(sku: String!): Boolean! @branch(id: "shop", uid: "018bcfe5-6c01-7010-8101-010101010101", protocol: GRPC, trust: T0) @sideEffect(level: REVERSIBLE)
}
"#;

fn build_adv_pipe_snapshot(shop_max_batch: u32) -> Arc<Snapshot> {
    let valid_schema = with_gap_builtins(ADV_PIPE_SDL).unwrap();
    let s_uid = pipe_shop_uid();
    let c_uid = pipe_crm_uid();
    let shop = Arc::new(BranchDescriptor {
        uid: s_uid,
        id: "shop".parse::<BranchId>().unwrap(),
        protocol: Protocol::Grpc,
        trust: TrustTier::T0,
        endpoint: Endpoint {
            uri: "https://shop.internal:8443".to_owned(),
            transport: "grpc".to_owned(),
        },
        spec_hash: [0x11; 32],
        pinned_desc_hash: [0x12; 32],
        capabilities: Capabilities {
            foreach_batch: shop_max_batch > 0,
            idempotency: true,
            ..Capabilities::default()
        },
        limits: BranchLimits {
            max_batch_size: shop_max_batch,
            ..BranchLimits::default()
        },
        synopsis: "Shop".to_owned(),
        operations: vec![
            make_op(
                "shop",
                "customers",
                OpKind::Query,
                SideEffectLevel::None,
                "customers: [shop_Customer!]!",
                0x01,
            ),
            make_op(
                "shop",
                "customer",
                OpKind::Query,
                SideEffectLevel::None,
                "customer(id: Int!): shop_Customer",
                0x02,
            ),
            make_op(
                "shop",
                "searchVectors",
                OpKind::Query,
                SideEffectLevel::None,
                "searchVectors(space: String!, topK: Int): [shop_VectorHit!]!",
                0x03,
            ),
            make_op(
                "shop",
                "createOrder",
                OpKind::Mutation,
                SideEffectLevel::Reversible,
                "createOrder(sku: String!): Boolean!",
                0x04,
            ),
        ],
        status: BranchStatus::Active,
        node_categories: Vec::new(),
        edge_predicates: Vec::new(),
        subgraph_query: false,
    });
    let crm = Arc::new(BranchDescriptor {
        uid: c_uid,
        id: "crm".parse::<BranchId>().unwrap(),
        protocol: Protocol::Rest,
        trust: TrustTier::T1,
        endpoint: Endpoint {
            uri: "https://crm.internal:8443".to_owned(),
            transport: "rest".to_owned(),
        },
        spec_hash: [0x21; 32],
        pinned_desc_hash: [0x22; 32],
        capabilities: Capabilities {
            foreach_batch: false,
            ..Capabilities::default()
        },
        limits: BranchLimits {
            max_batch_size: 0,
            ..BranchLimits::default()
        },
        synopsis: "CRM".to_owned(),
        operations: vec![make_op(
            "crm",
            "crmNote",
            OpKind::Query,
            SideEffectLevel::None,
            "crmNote(id: ID!): crm_Note",
            0x11,
        )],
        status: BranchStatus::Active,
        node_categories: Vec::new(),
        edge_predicates: Vec::new(),
        subgraph_query: false,
    });
    let mut owners = BTreeMap::new();
    for f in ["customers", "customer", "searchVectors"] {
        owners.insert(FieldCoordinate::new("Query", f), s_uid);
    }
    owners.insert(FieldCoordinate::new("Mutation", "createOrder"), s_uid);
    owners.insert(FieldCoordinate::new("Query", "crmNote"), c_uid);

    let mut snap = Snapshot::empty_for_tenant(1, TenantId::new("acme").unwrap());
    snap.branches.insert(s_uid, shop);
    snap.branches.insert(c_uid, crm);
    snap.schema = Arc::new(valid_schema.into_inner());
    snap.ownership = Arc::new(FieldOwnership::new(owners));
    snap.policy_version = 1;
    snap.branch_set_hash = [0xAA; 32];
    Arc::new(snap)
}

// spec: FLOW-002, FLOW-004, FLOW-005
#[test]
fn m8_adv_pipeline_static_ast_recursion_var_param_and_fanout_dos() {
    let snap = build_adv_pipe_snapshot(10);
    let cfg = PlanConfig::default();

    // 1. Cyclic `dependsOn`.
    let cycle_doc = r#"
        query { gap { pipeline(input: { steps: [
            { id: "a", dependsOn: ["b"], gapql: "{ customers { id } }" },
            { id: "b", dependsOn: ["a"], gapql: "{ customers { id } }" }
        ] }) { state } } }
    "#;
    assert!(plan_query(&snap, cycle_doc, None, &Map::new(), &cfg).is_err());

    // 2. Recursive `gap.pipeline` / `runPipeline` / `submitTask` inside a step.
    for nested_step in [
        "{ gap { pipeline(input: { steps: [{ id: \"inner\", gapql: \"{ customers { id } }\" }] }) { state } } }",
        "mutation { gap { runPipeline(input: { steps: [{ id: \"inner\", gapql: \"{ customers { id } }\" }] }) { state } } }",
        "mutation { gap { submitTask(input: { steps: [{ id: \"inner\", gapql: \"{ customers { id } }\" }] }) { id } } }",
    ] {
        let doc = format!(
            r#"query {{ gap {{ pipeline(input: {{ steps: [{{ id: "s1", gapql: "{}" }}] }}) {{ state }} }} }}"#,
            nested_step.replace('"', "\\\"")
        );
        assert!(plan_query(&snap, &doc, None, &Map::new(), &cfg).is_err());
    }

    // 3. Structural `$var` parameterization of `gapql` / `steps`.
    let var_doc = r#"
        query ($q: String!) {
          gap { pipeline(input: { steps: [{ id: "s1", gapql: $q }] }) { state } }
        }
    "#;
    let mut vars = Map::new();
    vars.insert(
        "q".to_owned(),
        Value::String("{ customers { id } }".to_owned()),
    );
    assert!(plan_query(&snap, var_doc, None, &vars, &cfg).is_err());

    // 4. Mutation inside `Query.gap.pipeline`.
    let mut_in_query = r#"
        query { gap { pipeline(input: { steps: [{ id: "s1", gapql: "mutation { createOrder(sku: \"x\") }" }] }) { state } } }
    "#;
    assert!(plan_query(&snap, mut_in_query, None, &Map::new(), &cfg).is_err());

    // 5. > 16 steps (`max_pipeline_steps` ceiling).
    let steps_17: String = (0..17)
        .map(|i| format!(r#"{{ id: "s{i}", gapql: "{{ customers {{ id }} }}" }}"#))
        .collect::<Vec<_>>()
        .join(", ");
    let over_16 =
        format!("query {{ gap {{ pipeline(input: {{ steps: [{steps_17}] }}) {{ state }} }} }}");
    assert!(plan_query(&snap, &over_16, None, &Map::new(), &cfg).is_err());

    // 6. Multiplicative GQL-041 / budget costUnits DoS overflow.
    let mut low_budget = PlanConfig::default();
    low_budget.limits.max_cost_units = 20;
    let fanout_doc = r#"
        query {
          gap {
            pipeline(input: {
              steps: [
                { id: "s1", gapql: "{ customers { id } }" },
                { id: "s2", dependsOn: ["s1"], gapql: "query ($cid: Int!) { customer(id: $cid) { id } }", bindings: [{ fromStep: "s1", path: "/customers/[*]/id", toVar: "cid", mode: FOREACH_ITEM }] }
              ]
            }) { state }
          }
        }
    "#;
    assert!(plan_query(&snap, fanout_doc, None, &Map::new(), &low_budget).is_err());
}

// spec: FLOW-006, INV-18
#[tokio::test]
async fn m8_adv_pipeline_foreach_batch_and_no_per_key_fallback() {
    let snap = build_adv_pipe_snapshot(2);
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let customer_calls = Arc::new(AtomicUsize::new(0));
    let cc = Arc::clone(&customer_calls);

    let shop_mock = MockConnector::new().on_query(move |req, _scope| {
        if req.operation.contains("searchVectors") {
            let row = json!({ "id": "hit-0", "payload": { "ids": [1, null, 2, 1, 3, 2, 4, null, 5, 3] } });
            return Ok(Box::pin(stream::iter(vec![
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
            ])));
        }
        cc.fetch_add(1, Ordering::SeqCst);
        let mut chunks = Vec::with_capacity(req.foreach.len() + 1);
        for (idx, vs) in req.foreach.iter().enumerate() {
            let cid = vs
                .values
                .as_ref()
                .and_then(|s| s.fields.get("cid"))
                .and_then(|v| match &v.kind {
                    Some(prost_types::value::Kind::NumberValue(x)) => Some(*x as i64),
                    _ => None,
                })
                .unwrap_or(0);
            let row = json!({ "id": cid, "name": format!("Cust-{cid}") });
            chunks.push(Ok(QueryResponse {
                chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                    foreach_index: u32::try_from(idx).unwrap(),
                    rows: vec![json_map_to_prost_struct(row.as_object().unwrap())],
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

    let registry = Arc::new(
        ConnectorRegistry::builder()
            .register(
                pipe_shop_uid(),
                Arc::new(InProcess::from_connector(
                    shop_mock,
                    ServerConfig::default().with_clock(clock.clone()),
                )),
                16,
            )
            .register(
                pipe_crm_uid(),
                Arc::new(InProcess::from_connector(
                    MockConnector::new(),
                    ServerConfig::default().with_clock(clock.clone()),
                )),
                16,
            )
            .build(),
    );
    let mut deps = PipelineRuntimeDeps::new(registry);
    deps.clock = clock;
    let executor = PipelineExecutor::new(deps);

    let foreach_doc = r#"
        query {
          gap {
            pipeline(input: {
              steps: [
                { id: "s1", gapql: "{ searchVectors(space: \"public\") { id payload } }" },
                {
                  id: "s2", dependsOn: ["s1"],
                  gapql: "query ($cid: Int!) { customer(id: $cid) { id name } }",
                  bindings: [{ fromStep: "s1", path: "/searchVectors/0/payload/ids", toVar: "cid", mode: FOREACH_ITEM, onMissing: SKIP }]
                }
              ]
            }) { state steps { id status data } }
          }
        }
    "#;
    let plan = plan_query(
        &snap,
        foreach_doc,
        None,
        &Map::new(),
        &PlanConfig::default(),
    )
    .unwrap();
    let PlanNode::DataflowPipeline(ref pipe) = plan.root else {
        panic!("expected DataflowPipeline");
    };
    let principal = Principal::new(
        "agent-1",
        PrincipalKind::Agent,
        TenantId::new("acme").unwrap(),
    );
    let ctx = PipelineExecContext::new(
        Arc::clone(&snap),
        Arc::new(plan.clone()),
        (**pipe).clone(),
        principal.clone(),
        Instant::now() + Duration::from_secs(5),
    );
    let res = executor.execute(&ctx).await;
    assert_eq!(res.state, TaskStatus::Completed);
    // 10 items with nulls -> 5 unique keys, max_batch_size=2 -> ceil(5/2) = 3 upstream calls!
    assert_eq!(customer_calls.load(Ordering::SeqCst), 3);
    assert_eq!(res.steps[1].status, PipelineStepStatus::Completed);

    // Target with max_batch_size == 0 must reject with GAP_JOIN_NOT_BATCHABLE (`allow_per_key_fallback=false`).
    let mut allow_cfg = PlanConfig::default();
    allow_cfg.limits.allow_per_key_fallback = true;
    let nonbatch_doc = r#"
        query {
          gap {
            pipeline(input: {
              steps: [
                { id: "s1", gapql: "{ customers { id } }" },
                {
                  id: "s2", dependsOn: ["s1"],
                  gapql: "query ($nid: ID!) { crmNote(id: $nid) { id } }",
                  bindings: [{ fromStep: "s1", path: "/customers/[*]/id", toVar: "nid", mode: FOREACH_ITEM }]
                }
              ]
            }) { state }
          }
        }
    "#;
    let nb_plan = plan_query(&snap, nonbatch_doc, None, &Map::new(), &allow_cfg).unwrap();
    let PlanNode::DataflowPipeline(ref nb_pipe) = nb_plan.root else {
        panic!("expected DataflowPipeline");
    };
    let mut nb_ctx = PipelineExecContext::new(
        snap,
        Arc::new(nb_plan.clone()),
        (**nb_pipe).clone(),
        principal,
        Instant::now() + Duration::from_secs(5),
    );
    nb_ctx.allow_per_key_fallback = false;
    let nb_res = executor.execute(&nb_ctx).await;
    assert_eq!(nb_res.state, TaskStatus::Failed);
    assert_eq!(nb_res.errors[0].code(), ErrorCode::JoinNotBatchable);
}

// spec: FLOW-007, FLOW-008, FLOW-009, FLOW-011, SEC-084
#[tokio::test]
async fn m8_adv_pipeline_pre_step_authz_cross_step_taint_context_rotation_and_saga() {
    let dir = TempDir::new().unwrap();
    let t2_policy = r#"
@id("permit-t2-read-adv")
permit (
    principal,
    action == Action::"Execute",
    resource
) when {
    principal.tenant == resource.tenant
        && (resource.sideEffect == "NONE" || resource.sideEffect == "UNKNOWN")
        && resource.trust == "T2"
};
"#;
    let (_assembled, app, mutated, qcalls, _sf) =
        assemble_adv_gateway(&dir, Some(t2_policy), true, false, "T2", false, None).await;

    // 1. Pre-step Cedar authz check: Step 2 (`deleteOrder` / mutate) denied for `key-readonly`
    //    must fail BEFORE Step 1 (`orders` query) executes (`step1_calls == 0`).
    let (denied_status, denied_body) = post_json(
        &app,
        "/graphql",
        "key-readonly",
        json!({
            "query": r#"mutation { gap { runPipeline(input: {
                steps: [
                    { id: "s1", gapql: "{ orders(first: 1) { id sku } }" },
                    { id: "s2", dependsOn: ["s1"], gapql: "mutation ($s: String!) { createOrder(sku: $s) { id ok } }", bindings: [{ fromStep: "s1", path: "/orders/0/sku", toVar: "s", mode: VALUE }] }
                ]
            }) { state steps { id status } } } }"#
        }),
    )
    .await;
    assert!(
        denied_status == StatusCode::FORBIDDEN || denied_body["errors"].is_array(),
        "denied_status={denied_status}, body={denied_body}"
    );
    assert_eq!(
        qcalls.lock().unwrap().len(),
        0,
        "step 1 must not run when step 2 denied"
    );

    // 2. T2 read (`extFeed`) bound into REVERSIBLE `createOrder` (`T0`) -> INPUT_REQUIRED,
    //    self-approval blocked on both /graphql and /ag-ui, contextId rotation preserves taint.
    let (susp_status, susp_body) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({
            "query": r#"mutation { gap { runPipeline(input: {
                contextId: "ctx-adv-1",
                idempotencyKey: "idem-adv-1",
                steps: [
                    { id: "s1", gapql: "{ extFeed { id summary } }" },
                    { id: "s2", dependsOn: ["s1"], gapql: "mutation ($s: String!) { createOrder(sku: $s) { id ok } }", bindings: [{ fromStep: "s1", path: "/extFeed/0/summary", toVar: "s", mode: VALUE }] }
                ]
            }) { taskId state pendingApproval { id } } } }"#
        }),
    )
    .await;
    assert_eq!(susp_status, StatusCode::OK, "body={susp_body}");
    let run_pipe = &susp_body["data"]["gap"]["runPipeline"];
    assert_eq!(run_pipe["state"], "INPUT_REQUIRED", "susp_body={susp_body}");
    let task_id = run_pipe["taskId"].as_str().unwrap();
    let approval_id = run_pipe["pendingApproval"]["id"].as_str().unwrap();
    assert!(mutated.lock().unwrap().is_empty());

    // Self-approval blocked on /graphql.
    let (_sa_status, sa_body) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({
            "query": format!(
                r#"mutation {{ gap {{ decideApproval(taskId: "{task_id}", approvalId: "{approval_id}", decision: APPROVE) {{ id state }} }} }}"#
            )
        }),
    )
    .await;
    assert!(
        sa_body["errors"].is_array(),
        "self-approval must fail: {sa_body}"
    );

    // Self-approval blocked over /ag-ui resume.
    let (agui_status, agui_raw) = post_raw_bytes(
        &app,
        "/ag-ui",
        "key-operator",
        json!({
            "threadId": "thr-adv-1",
            "runId": "run-adv-1",
            "resume": [{
                "interruptId": task_id,
                "status": "approve",
                "payload": { "approvalId": approval_id }
            }]
        }),
    )
    .await;
    assert!(
        agui_status == StatusCode::FORBIDDEN
            || agui_raw.contains("FORBIDDEN")
            || agui_raw.contains("RUN_ERROR"),
        "agui self-approval must fail: status={agui_status}, raw={agui_raw}"
    );

    // Rotating contextId in the same session still preserves taint & blocks unapproved direct mutation (`SEC-084`).
    let (_rot_status, rot_body) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({
            "query": r#"mutation { gap { runPipeline(input: {
                contextId: "ctx-adv-rotated-2",
                steps: [{ id: "m1", gapql: "mutation { createOrder(sku: \"rot\") { id ok } }" }]
            }) { state } } }"#
        }),
    )
    .await;
    assert_eq!(
        rot_body["data"]["gap"]["runPipeline"]["state"],
        "INPUT_REQUIRED"
    );
    assert!(mutated.lock().unwrap().is_empty());

    // Distinct admin approves -> completes!
    let (ok_status, ok_body) = post_json(
        &app,
        "/graphql",
        "key-admin",
        json!({
            "query": format!(
                r#"mutation {{ gap {{ decideApproval(taskId: "{task_id}", approvalId: "{approval_id}", decision: APPROVE) {{ id state }} }} }}"#
            )
        }),
    )
    .await;
    assert_eq!(ok_status, StatusCode::OK, "ok_body={ok_body}");
    assert_eq!(
        ok_body["data"]["gap"]["decideApproval"]["state"],
        "COMPLETED"
    );
    assert_eq!(mutated.lock().unwrap().as_slice(), ["shop.createOrder"]);

    // 3. Tainted session still blocks unapproved `saga: true` pipeline (`INPUT_REQUIRED`, zero mutations);
    //    then fresh T0 gateway verifies `@compensate` (`cancelOrder`) runs when step 2 fails (`FLOW-011`).
    mutated.lock().unwrap().clear();
    let (tainted_saga_status, saga_body) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({
            "query": r#"mutation { gap { runPipeline(input: {
                saga: true,
                steps: [
                    { id: "s1", gapql: "mutation { createOrder(sku: \"saga-1\") { id ok compensation_token } }" },
                    { id: "s2", dependsOn: ["s1"], gapql: "mutation ($missing: String!) { createOrder(sku: $missing) { id ok } }", bindings: [{ fromStep: "s1", path: "/createOrder/nonexistent", toVar: "missing", mode: VALUE, onMissing: FAIL }] }
                ]
            }) { state steps { id status } } } }"#
        }),
    )
    .await;
    assert_eq!(
        tainted_saga_status,
        StatusCode::OK,
        "tainted saga_body={saga_body}"
    );
    assert_eq!(
        saga_body["data"]["gap"]["runPipeline"]["state"], "INPUT_REQUIRED",
        "tainted session must suspend saga pipeline before mutating: {saga_body}"
    );
    assert!(
        mutated.lock().unwrap().is_empty(),
        "tainted saga pipeline must not execute createOrder"
    );

    let saga_dir = TempDir::new().unwrap();
    let (_s_asm, s_app, s_mutated, _sq, _ssf) =
        assemble_adv_gateway(&saga_dir, None, true, false, "T0", false, None).await;
    let (sg_status, sg_body) = post_json(
        &s_app,
        "/graphql",
        "key-operator",
        json!({
            "query": r#"mutation { gap { runPipeline(input: {
                saga: true,
                steps: [
                    { id: "s1", gapql: "mutation { createOrder(sku: \"saga-1\") { id ok compensation_token } }" },
                    { id: "s2", dependsOn: ["s1"], gapql: "mutation ($missing: String!) { createOrder(sku: $missing) { id ok } }", bindings: [{ fromStep: "s1", path: "/createOrder/nonexistent", toVar: "missing", mode: VALUE, onMissing: FAIL }] }
                ]
            }) { state steps { id status } } } }"#
        }),
    )
    .await;
    assert_eq!(sg_status, StatusCode::OK, "sg_body={sg_body}");
    assert_eq!(sg_body["data"]["gap"]["runPipeline"]["state"], "FAILED");
    assert_eq!(
        s_mutated.lock().unwrap().as_slice(),
        ["shop.createOrder", "shop.cancelOrder"]
    );
}
