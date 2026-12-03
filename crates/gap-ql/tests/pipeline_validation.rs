//! Integration tests for GAP-QL dataflow pipeline validation (`FLOW-001`..`FLOW-004`,
//! `GQL-060`, `GQL-061`, `GQL-062`).

use apollo_compiler::Schema;
use apollo_compiler::validation::Valid;
use gap_core::config::{LimitsConfig, OperationMode};
use gap_core::error::ErrorCode;
use gap_ql::{
    AllowAllVisibility, EmptyPersistedStore, FrontendConfig, GraphQlRequest, HiddenSetVisibility,
    InMemoryPersistedStore, PersistedOperationId, ValidatedStepTarget, Visibility,
    extract_and_validate_pipeline, prepare_request_single, project_visible_schema,
    validate_document, validate_query, with_gap_builtins,
};
use serde_json::json;

fn pipeline_schema() -> Valid<Schema> {
    with_gap_builtins(
        r#"
        enum TicketPriority {
            LOW
            MEDIUM
            HIGH
        }
        input OneOfFilter @oneOf {
            byId: Int
            byName: String
        }
        type Query {
            ping: String! @cost(weight: 1)
            customers(limit: Int): [Customer!]! @cost(weight: 2, listSize: 100)
            customer(id: Int!): Customer @cost(weight: 2)
            byPriority(p: TicketPriority!, lim: Int!): [Customer!]! @cost(weight: 2, listSize: 20)
            byOneOf(filter: OneOfFilter!, lim: Int!): [Customer!]! @cost(weight: 2, listSize: 20)
            orders(customer_id: Int, limit: Int): [Order!]! @cost(weight: 2, listSize: 100)
            order(id: Int!): Order @cost(weight: 2)
            searchVectors(input: VectorSearchInput!): [VectorSearchHit!]! @cost(weight: 3, listSize: 20)
            secretLedger(id: Int!): String! @cost(weight: 5)
        }
        type Mutation {
            createTicket(input: TicketInput!): Ticket! @cost(weight: 4)
            deleteDraft(id: ID!): Boolean! @cost(weight: 2)
        }
        type Customer {
            id: Int!
            name: String!
        }
        type Order {
            id: Int!
            customer_id: Int!
            status: String!
        }
        input VectorSearchInput {
            space: String!
            vector: [Float!]!
            topK: Int!
        }
        type VectorSearchHit {
            id: ID!
            score: Float!
            payload: JSON
        }
        input TicketInput {
            title: String!
            customerName: String
        }
        type Ticket {
            id: ID!
            status: String!
        }
        "#,
    )
    .expect("compose pipeline test schema")
}

// spec: FLOW-001, FLOW-002, FLOW-003
#[test]
fn valid_read_mutating_and_task_pipelines_validate_cleanly() {
    let schema = pipeline_schema();
    let store = InMemoryPersistedStore::new();
    let cfg = FrontendConfig::default();
    let vis = AllowAllVisibility::default();

    // 1. Read-only GapQuery.pipeline with VALUE binding + outer $cid in variables
    let vars = json!({ "cid": 7 });
    let read_q = r#"
        query ReadPipe($cid: Int!) {
          gap {
            pipeline(input: {
              contextId: "ctx-1"
              failFast: true
              steps: [
                { id: "s1", gapql: "{ customers { id name } }" },
                {
                  id: "s2", dependsOn: ["s1"],
                  gapql: "query ($cid: Int!) { customer(id: $cid) { id name } }",
                  bindings: [{ fromStep: "s1", path: "/customers/0/id", toVar: "cid", mode: VALUE }]
                },
                {
                  id: "s3",
                  gapql: "query ($cid: Int!) { customer(id: $cid) { id } }",
                  variables: { cid: $cid }
                }
              ]
            }) { state partial steps { id status data } }
          }
        }
    "#;
    let prep = prepare_request_single(
        &schema,
        &GraphQlRequest {
            query: Some(read_q),
            variables: vars.as_object(),
            ..GraphQlRequest::default()
        },
        &cfg,
        &vis,
        &store,
    )
    .expect("valid read pipeline");
    let extracted = extract_and_validate_pipeline(
        &schema,
        &prep.validated,
        &cfg.limits,
        cfg.operation_mode,
        prep.is_registered,
        &store,
        &vis,
    )
    .expect("extract")
    .expect("some pipeline");
    assert_eq!(extracted.steps.len(), 3);
    assert_eq!(extracted.waves.len(), 2);

    // 2. GapMutation.runPipeline with saga + idempotencyKey + leaf operation
    let mut_q = r#"
        mutation RunPipe {
          gap {
            runPipeline(input: {
              saga: true
              idempotencyKey: "idem-1"
              steps: [
                { id: "m1", gapql: "mutation { createTicket(input: { title: \"hello\" }) { id status } }" },
                { id: "m2", dependsOn: ["m1"], operation: "ping" }
              ]
            }) { state steps { id status data } }
          }
        }
    "#;
    prepare_request_single(
        &schema,
        &GraphQlRequest {
            query: Some(mut_q),
            ..GraphQlRequest::default()
        },
        &cfg,
        &vis,
        &store,
    )
    .expect("valid mutating pipeline");

    // 3. Inline SubmitTaskInput with bindings + saga validates; top-level $in variable is rejected (FLOW-004).
    let inline_task_q = r#"
        mutation SubmitInline {
          gap {
            submitTask(input: {
              strategy: DAG
              saga: true
              steps: [
                { id: "t1", gapql: "{ customers { id } }" },
                {
                  id: "t2", dependsOn: ["t1"],
                  gapql: "query ($cid: Int!) { customer(id: $cid) { id } }",
                  bindings: [{ fromStep: "t1", path: "/customers/0/id", toVar: "cid", mode: VALUE }]
                }
              ]
            }) { id state }
          }
        }
    "#;
    prepare_request_single(
        &schema,
        &GraphQlRequest {
            query: Some(inline_task_q),
            ..GraphQlRequest::default()
        },
        &cfg,
        &vis,
        &store,
    )
    .expect("valid inline submitTask");

    let var_task_vars = json!({
        "in": {
            "strategy": "DAG",
            "saga": false,
            "steps": [{ "id": "t1", "operation": "ping" }]
        }
    });
    let var_err = prepare_request_single(
        &schema,
        &GraphQlRequest {
            query: Some(
                "mutation ($in: SubmitTaskInput!) { gap { submitTask(input: $in) { id } } }",
            ),
            variables: var_task_vars.as_object(),
            ..GraphQlRequest::default()
        },
        &cfg,
        &vis,
        &store,
    )
    .expect_err("SubmitTaskInput via top-level $var must be rejected per FLOW-004");
    assert_eq!(var_err.code(), ErrorCode::ValidationError);
}

// spec: FLOW-004
#[test]
fn structural_vars_are_rejected_everywhere_except_step_variables() {
    let schema = pipeline_schema();
    let bad_queries = [
        (
            "query($in: PipelineInput!) { gap { pipeline(input: $in) { state } } }",
            json!({ "in": { "steps": [{ "id": "s1", "gapql": "{ ping }" }] } }),
        ),
        (
            "query($steps: [PipelineStepInput!]!) { gap { pipeline(input: { steps: $steps }) { state } } }",
            json!({ "steps": [{ "id": "s1", "gapql": "{ ping }" }] }),
        ),
        (
            r#"query($sid: ID!) { gap { pipeline(input: { steps: [{ id: $sid, gapql: "{ ping }" }] }) { state } } }"#,
            json!({ "sid": "s1" }),
        ),
        (
            r#"query($g: String!) { gap { pipeline(input: { steps: [{ id: "s1", gapql: $g }] }) { state } } }"#,
            json!({ "g": "{ ping }" }),
        ),
        (
            r#"query($op: String!) { gap { pipeline(input: { steps: [{ id: "s1", operation: $op }] }) { state } } }"#,
            json!({ "op": "ping" }),
        ),
        (
            r#"query($pid: String!) { gap { pipeline(input: { steps: [{ id: "s1", persistedOperationId: $pid }] }) { state } } }"#,
            json!({ "pid": "0".repeat(64) }),
        ),
        (
            r#"query($b: [StepBindingInput!]) { gap { pipeline(input: { steps: [{ id: "s1", gapql: "{ customers { id } }" }, { id: "s2", dependsOn: ["s1"], gapql: "query($c: Int!){ customer(id:$c){id} }", bindings: $b }] }) { state } } }"#,
            json!({ "b": [{ "fromStep": "s1", "path": "/customers/0/id", "toVar": "c" }] }),
        ),
        (
            r#"query($p: String!) { gap { pipeline(input: { steps: [{ id: "s1", gapql: "{ customers { id } }" }, { id: "s2", dependsOn: ["s1"], gapql: "query($c: Int!){ customer(id:$c){id} }", bindings: [{ fromStep: "s1", path: $p, toVar: "c" }] }] }) { state } } }"#,
            json!({ "p": "/customers/0/id" }),
        ),
        (
            r#"query($m: BindingMode) { gap { pipeline(input: { steps: [{ id: "s1", gapql: "{ customers { id } }" }, { id: "s2", dependsOn: ["s1"], gapql: "query($c: Int!){ customer(id:$c){id} }", bindings: [{ fromStep: "s1", path: "/customers/0/id", toVar: "c", mode: $m }] }] }) { state } } }"#,
            json!({ "m": "VALUE" }),
        ),
        (
            r#"query($ff: Boolean) { gap { pipeline(input: { failFast: $ff, steps: [{ id: "s1", gapql: "{ ping }" }] }) { state } } }"#,
            json!({ "ff": true }),
        ),
        (
            r#"mutation($saga: Boolean) { gap { runPipeline(input: { saga: $saga, steps: [{ id: "s1", gapql: "{ ping }" }] }) { state } } }"#,
            json!({ "saga": true }),
        ),
    ];

    for (q, vars) in bad_queries {
        let errs = validate_document(&schema, q, None, vars.as_object().expect("obj"))
            .expect_err(&format!("expected failure for: {q}"));
        assert_eq!(errs[0].code(), ErrorCode::ValidationError, "{q}: {errs:?}");
    }
}

// spec: FLOW-002, FLOW-004
#[test]
fn dag_bounds_cycles_nested_pipelines_and_dynamic_space_rejected() {
    let schema = pipeline_schema();
    let store = EmptyPersistedStore;
    let vis = AllowAllVisibility::default();

    // Empty steps rejects mentioning `PipelineInput` (required by capability probe)
    let empty_err = validate_query(
        &schema,
        "{ gap { pipeline(input: { steps: [] }) { state } } }",
    )
    .expect_err("empty steps must fail");
    assert_eq!(empty_err.code(), ErrorCode::ValidationError);
    assert!(empty_err.message().contains("PipelineInput"));

    // > max_pipeline_steps (default 16) -> GAP_COMPLEXITY_EXCEEDED
    let seventeen_steps: Vec<String> = (0..17)
        .map(|i| format!(r#"{{ id: "s{i}", gapql: "{{ ping }}" }}"#))
        .collect();
    let too_many_q = format!(
        "{{ gap {{ pipeline(input: {{ steps: [{}] }}) {{ state }} }} }}",
        seventeen_steps.join(",")
    );
    let too_many_err = prepare_request_single(
        &schema,
        &GraphQlRequest {
            query: Some(&too_many_q),
            ..GraphQlRequest::default()
        },
        &FrontendConfig::default(),
        &vis,
        &store,
    )
    .expect_err("17 steps > 16 must fail");
    assert_eq!(too_many_err.code(), ErrorCode::ComplexityExceeded);

    // 3-node cycle -> GAP_CYCLE_UNBOUNDED
    let cyc3 = validate_query(
        &schema,
        r#"{ gap { pipeline(input: { steps: [
            { id: "a", dependsOn: ["c"], gapql: "{ ping }" },
            { id: "b", dependsOn: ["a"], gapql: "{ ping }" },
            { id: "c", dependsOn: ["b"], gapql: "{ ping }" }
        ] }) { state } } }"#,
    )
    .expect_err("3-node cycle");
    assert_eq!(cyc3.code(), ErrorCode::CycleUnbounded);

    // Nested pipeline via operation / persistedOperationId / fragment -> GAP_OPERATION_NOT_ALLOWED
    let nested_op = validate_query(
        &schema,
        r#"{ gap { pipeline(input: { steps: [{ id: "n", operation: "gap.pipeline" }] }) { state } } }"#,
    )
    .expect_err("nested operation");
    assert_eq!(nested_op.code(), ErrorCode::OperationNotAllowed);

    let nested_frag = validate_query(
        &schema,
        r#"{ gap { pipeline(input: { steps: [{ id: "n", gapql: "query { ...F } fragment F on Query { gap { runPipeline(input: { steps: [] }) { state } } }" }] }) { state } } }"#,
    )
    .expect_err("nested fragment pipeline");
    assert_eq!(nested_frag.code(), ErrorCode::OperationNotAllowed);

    // Mutation inside Query.gap.pipeline -> GAP_OPERATION_NOT_ALLOWED
    let mut_in_read = validate_query(
        &schema,
        r#"{ gap { pipeline(input: { steps: [{ id: "m", gapql: "mutation { createTicket(input: { title: \"x\" }) { id } }" }] }) { state } } }"#,
    )
    .expect_err("mutation in read pipeline");
    assert_eq!(mut_in_read.code(), ErrorCode::OperationNotAllowed);

    // Dynamic space binding into searchVectors(input: { space: $sp }) -> GAP_VALIDATION_ERROR
    let dyn_space = validate_query(
        &schema,
        r#"{
          gap {
            pipeline(input: {
              steps: [
                { id: "s1", gapql: "{ searchVectors(input: { space: \"docs\", vector: [1.0, 0.0], topK: 1 }) { id payload } }" },
                {
                  id: "s2", dependsOn: ["s1"],
                  gapql: "query ($sp: String!) { searchVectors(input: { space: $sp, vector: [1.0, 0.0], topK: 1 }) { id } }",
                  bindings: [{ fromStep: "s1", path: "/searchVectors/0/payload/spaceName", toVar: "sp", mode: VALUE }]
                }
              ]
            }) { state }
          }
        }"#,
    )
    .expect_err("dynamic space binding must fail");
    assert_eq!(dyn_space.code(), ErrorCode::ValidationError);

    // Transitive ancestor binding (`d` dependsOn `c` -> `b`) is allowed (`test_flow_002` diamond)
    validate_query(
        &schema,
        r#"{
          gap {
            pipeline(input: {
              steps: [
                { id: "a", gapql: "{ customers { id } }" },
                { id: "b", gapql: "{ orders { id customer_id } }" },
                { id: "c", dependsOn: ["a", "b"], gapql: "query($cid: Int!){ customer(id:$cid){id} }", bindings: [{ fromStep: "b", path: "/orders/0/customer_id", toVar: "cid" }] },
                { id: "d", dependsOn: ["c"], gapql: "query($oid: Int!){ order(id:$oid){id} }", bindings: [{ fromStep: "b", path: "/orders/0/id", toVar: "oid" }] }
              ]
            }) { state }
          }
        }"#,
    )
    .expect("transitive ancestor binding allowed");

    // Non-ancestor binding rejected
    let missing_dep = validate_query(
        &schema,
        r#"{
          gap {
            pipeline(input: {
              steps: [
                { id: "s1", gapql: "{ customers { id } }" },
                { id: "s2", gapql: "query($cid: Int!){ customer(id:$cid){id} }", bindings: [{ fromStep: "s1", path: "/customers/0/id", toVar: "cid" }] }
              ]
            }) { state }
          }
        }"#,
    )
    .expect_err("fromStep not in dependsOn");
    assert_eq!(missing_dep.code(), ErrorCode::ValidationError);
}

// spec: FLOW-003
#[test]
fn static_path_type_check_scalar_json_unselected_paths_and_bare_operation_rules() {
    let schema = pipeline_schema();

    // 1. Statically incompatible type (String! -> Int!) -> GAP_TYPE_MISMATCH
    let err_mismatch = validate_query(
        &schema,
        r#"{
          gap {
            pipeline(input: {
              steps: [
                { id: "s1", gapql: "{ customers { id name } }" },
                {
                  id: "s2", dependsOn: ["s1"],
                  gapql: "query ($cid: Int!) { customer(id: $cid) { id } }",
                  bindings: [{ fromStep: "s1", path: "/customers/0/name", toVar: "cid", mode: VALUE }]
                }
              ]
            }) { state }
          }
        }"#,
    )
    .expect_err("String! -> Int! must fail statically");
    assert_eq!(err_mismatch.code(), ErrorCode::TypeMismatch);

    // 2. PASS_NULL into non-null Int! -> GAP_TYPE_MISMATCH
    let err_pass_null = validate_query(
        &schema,
        r#"{
          gap {
            pipeline(input: {
              steps: [
                { id: "s1", gapql: "{ customers { id } }" },
                {
                  id: "s2", dependsOn: ["s1"],
                  gapql: "query ($cid: Int!) { customer(id: $cid) { id } }",
                  bindings: [{ fromStep: "s1", path: "/nonexistent/field", toVar: "cid", onMissing: PASS_NULL }]
                }
              ]
            }) { state }
          }
        }"#,
    )
    .expect_err("PASS_NULL into non-null var must fail");
    assert_eq!(err_pass_null.code(), ErrorCode::TypeMismatch);

    // 3. PASS_NULL into nullable $lim: Int with unselected /nonexistent/field passes static validation
    validate_query(
        &schema,
        r#"{
          gap {
            pipeline(input: {
              steps: [
                { id: "s1", gapql: "{ customers { id } }" },
                {
                  id: "s2", dependsOn: ["s1"],
                  gapql: "query ($lim: Int) { customers(limit: $lim) { id } }",
                  bindings: [{ fromStep: "s1", path: "/nonexistent/field", toVar: "lim", onMissing: PASS_NULL }]
                }
              ]
            }) { state }
          }
        }"#,
    )
    .expect("PASS_NULL into nullable variable with missing path passes to runtime");

    // 4. `scalar JSON` boundary (`/searchVectors/0/payload/ticketId`) passes static validation
    validate_query(
        &schema,
        r#"{
          gap {
            pipeline(input: {
              steps: [
                { id: "s1", gapql: "{ searchVectors(input: { space: \"docs\", vector: [1.0, 0.0], topK: 1 }) { id payload } }" },
                {
                  id: "s2", dependsOn: ["s1"],
                  gapql: "query ($cid: Int!) { customer(id: $cid) { id } }",
                  bindings: [{ fromStep: "s1", path: "/searchVectors/0/payload/ticketId", toVar: "cid", mode: VALUE }]
                }
              ]
            }) { state }
          }
        }"#,
    )
    .expect("scalar JSON boundary passes static check for runtime validation");

    // 5. Chained FOREACH_ITEM path `/[*]/orders/[*]/id` passes static type check
    validate_query(
        &schema,
        r#"{
          gap {
            pipeline(input: {
              steps: [
                { id: "s1", gapql: "{ customers(limit: 5) { id } }" },
                {
                  id: "s2", dependsOn: ["s1"],
                  gapql: "query ($cid: Int!) { orders(customer_id: $cid, limit: 5) { id } }",
                  bindings: [{ fromStep: "s1", path: "/customers/[*]/id", toVar: "cid", mode: FOREACH_ITEM }]
                },
                {
                  id: "s3", dependsOn: ["s2"],
                  gapql: "query ($oid: Int!) { order(id: $oid) { id } }",
                  bindings: [{ fromStep: "s2", path: "/[*]/orders/[*]/id", toVar: "oid", mode: FOREACH_ITEM }]
                }
              ]
            }) { state }
          }
        }"#,
    )
    .expect("chained FOREACH_ITEM path /[*]/orders/[*]/id validates");

    // 6. Bare composite-returning `operation` without selection set rejected (`SEC-021`)
    let err_composite = validate_query(
        &schema,
        r#"{ gap { pipeline(input: { steps: [{ id: "s1", operation: "customers" }] }) { state } } }"#,
    )
    .expect_err("bare composite operation must fail");
    assert_eq!(err_composite.code(), ErrorCode::ValidationError);

    // 7. Invalid JSONPath pointer rejected (`GAP_VALIDATION_ERROR`)
    let err_ptr = validate_query(
        &schema,
        r#"{
          gap {
            pipeline(input: {
              steps: [
                { id: "s1", gapql: "{ customers { id } }" },
                {
                  id: "s2", dependsOn: ["s1"],
                  gapql: "query ($cid: Int!) { customer(id: $cid) { id } }",
                  bindings: [{ fromStep: "s1", path: "$.hits..id", toVar: "cid" }]
                }
              ]
            }) { state }
          }
        }"#,
    )
    .expect_err("JSONPath syntax must fail");
    assert_eq!(err_ptr.code(), ErrorCode::ValidationError);
}

// spec: FLOW-004, GQL-060, GQL-061, GQL-062
#[test]
fn hybrid_safelist_persisted_steps_and_visibility_oracle_suppression() {
    let schema = pipeline_schema();
    let mut store = InMemoryPersistedStore::new();
    let reg_mut_step =
        r#"mutation ($title: String!) { createTicket(input: { title: $title }) { id status } }"#;
    let reg_mut_id = store.register(reg_mut_step);
    let missing_id = PersistedOperationId::from_document("mutation { deleteDraft(id: \"1\") }");

    let hybrid_cfg = FrontendConfig {
        operation_mode: OperationMode::Hybrid,
        limits: LimitsConfig::default(),
        ..FrontendConfig::default()
    };
    let safelist_cfg = FrontendConfig {
        operation_mode: OperationMode::Safelist,
        ..FrontendConfig::default()
    };
    let vis = HiddenSetVisibility::new().hide_field("Query", "secretLedger");

    // 1. Hybrid allows inline read Query.gap.pipeline
    prepare_request_single(
        &schema,
        &GraphQlRequest {
            query: Some(r#"{ gap { pipeline(input: { steps: [{ id: "s1", gapql: "{ ping }" }] }) { state } } }"#),
            ..GraphQlRequest::default()
        },
        &hybrid_cfg,
        &vis,
        &store,
    )
    .expect("hybrid allows inline read pipeline");

    // 2. Hybrid rejects inline mutation `gapql` in runPipeline with GAP_OPERATION_NOT_ALLOWED
    let err_inline_mut = prepare_request_single(
        &schema,
        &GraphQlRequest {
            query: Some(
                r#"mutation { gap { runPipeline(input: { steps: [{ id: "m1", gapql: "mutation { createTicket(input: { title: \"x\" }) { id } }" }] }) { state } } }"#,
            ),
            ..GraphQlRequest::default()
        },
        &hybrid_cfg,
        &vis,
        &store,
    )
    .expect_err("hybrid rejects inline mutation gapql in runPipeline");
    assert_eq!(err_inline_mut.code(), ErrorCode::OperationNotAllowed);

    // 3. Hybrid returns GAP_PERSISTED_OPERATION_NOT_FOUND for unregistered step `persistedOperationId`
    let unreg_q = format!(
        r#"mutation {{ gap {{ runPipeline(input: {{ steps: [{{ id: "m1", persistedOperationId: "{}" }}] }}) {{ state }} }} }}"#,
        missing_id.as_str()
    );
    let err_missing = prepare_request_single(
        &schema,
        &GraphQlRequest {
            query: Some(&unreg_q),
            ..GraphQlRequest::default()
        },
        &hybrid_cfg,
        &vis,
        &store,
    )
    .expect_err("unregistered persisted step must return PersistedOperationNotFound");
    assert_eq!(err_missing.code(), ErrorCode::PersistedOperationNotFound);

    // 4. Hybrid succeeds for registered persistedOperationId in runPipeline
    let reg_q = format!(
        r#"mutation {{ gap {{ runPipeline(input: {{ idempotencyKey: "k1", steps: [{{ id: "m1", persistedOperationId: "{}", variables: {{ title: "ok" }} }}] }}) {{ state }} }} }}"#,
        reg_mut_id.as_str()
    );
    prepare_request_single(
        &schema,
        &GraphQlRequest {
            query: Some(&reg_q),
            ..GraphQlRequest::default()
        },
        &hybrid_cfg,
        &vis,
        &store,
    )
    .expect("hybrid allows runPipeline with registered persistedOperationId");

    // 5. Safelist rejects unregistered outer pipeline
    let err_safelist = prepare_request_single(
        &schema,
        &GraphQlRequest {
            query: Some(r#"{ gap { pipeline(input: { steps: [{ id: "s1", gapql: "{ ping }" }] }) { state } } }"#),
            ..GraphQlRequest::default()
        },
        &safelist_cfg,
        &vis,
        &store,
    )
    .expect_err("safelist rejects unregistered pipeline");
    assert_eq!(err_safelist.code(), ErrorCode::OperationNotAllowed);

    // 6. GQL-062 hidden field parity inside step `gapql`
    let err_hidden = prepare_request_single(
        &schema,
        &GraphQlRequest {
            query: Some(r#"{ gap { pipeline(input: { steps: [{ id: "s1", gapql: "{ secretLedger(id: 1) }" }] }) { state } } }"#),
            ..GraphQlRequest::default()
        },
        &FrontendConfig::default(),
        &vis,
        &store,
    )
    .expect_err("hidden field inside step gapql must fail");
    let err_absent = prepare_request_single(
        &schema,
        &GraphQlRequest {
            query: Some(r#"{ gap { pipeline(input: { steps: [{ id: "s1", gapql: "{ nonexistentField(id: 1) }" }] }) { state } } }"#),
            ..GraphQlRequest::default()
        },
        &FrontendConfig::default(),
        &vis,
        &store,
    )
    .expect_err("absent field inside step gapql must fail");
    assert_eq!(err_hidden.code(), ErrorCode::UnknownField);
    assert_eq!(err_absent.code(), ErrorCode::UnknownField);
    assert_eq!(err_hidden.suggestion(), err_absent.suggestion());
}

// spec: FLOW-004, GQL-002
#[test]
fn bound_step_non_bound_variables_enforce_full_graphql_coercion() {
    let schema = pipeline_schema();
    let store = EmptyPersistedStore;
    let cfg = FrontendConfig::default();
    let vis = AllowAllVisibility::default();

    // 1. Invalid Enum on bound step -> TypeMismatch
    let q_enum = r#"
        query($pr: String!) {
          gap {
            pipeline(input: {
              steps: [
                { id: "s1", gapql: "{ customers { id } }" },
                {
                  id: "s2", dependsOn: ["s1"],
                  gapql: "query($cid: Int!, $pr: TicketPriority!) { byPriority(p: $pr, lim: $cid) { id } }",
                  variables: { pr: $pr },
                  bindings: [{ fromStep: "s1", path: "/customers/0/id", toVar: "cid" }]
                }
              ]
            }) { state }
          }
        }
    "#;
    let err_enum = prepare_request_single(
        &schema,
        &GraphQlRequest {
            query: Some(q_enum),
            variables: json!({ "pr": "BOGUS_ENUM" }).as_object(),
            ..GraphQlRequest::default()
        },
        &cfg,
        &vis,
        &store,
    )
    .expect_err("invalid enum on bound step must fail");
    assert_eq!(err_enum.code(), ErrorCode::TypeMismatch);

    // 2. 32-bit Int overflow (> i32::MAX) on bound step -> TypeMismatch
    let q_int = r#"
        {
          gap {
            pipeline(input: {
              steps: [
                { id: "s1", gapql: "{ customers { id } }" },
                {
                  id: "s2", dependsOn: ["s1"],
                  gapql: "query($cid: Int!, $lim: Int!) { byPriority(p: HIGH, lim: $lim) { id } customer(id: $cid) { id } }",
                  variables: { lim: 5000000000 },
                  bindings: [{ fromStep: "s1", path: "/customers/0/id", toVar: "cid" }]
                }
              ]
            }) { state }
          }
        }
    "#;
    let err_int = prepare_request_single(
        &schema,
        &GraphQlRequest {
            query: Some(q_int),
            ..GraphQlRequest::default()
        },
        &cfg,
        &vis,
        &store,
    )
    .expect_err("Int > i32::MAX on bound step must fail");
    assert_eq!(err_int.code(), ErrorCode::TypeMismatch);

    // 3. Non-object InputObject, missing required field, and unknown field on bound step -> TypeMismatch
    let q_input_obj = r#"
        query($inp: JSON!) {
          gap {
            pipeline(input: {
              steps: [
                { id: "s1", gapql: "{ customers { id } }" },
                {
                  id: "s2", dependsOn: ["s1"],
                  gapql: "query($cid: Int!, $inp: VectorSearchInput!) { customer(id: $cid) { id } searchVectors(input: $inp) { id } }",
                  variables: { inp: $inp },
                  bindings: [{ fromStep: "s1", path: "/customers/0/id", toVar: "cid" }]
                }
              ]
            }) { state }
          }
        }
    "#;
    for bad_inp in [
        json!({ "inp": "not_an_object" }),
        json!({ "inp": { "space": "docs", "topK": 1 } }),
        json!({ "inp": { "space": "docs", "vector": [1.0], "topK": 1, "bogusField": 123 } }),
    ] {
        let err_inp = prepare_request_single(
            &schema,
            &GraphQlRequest {
                query: Some(q_input_obj),
                variables: bad_inp.as_object(),
                ..GraphQlRequest::default()
            },
            &cfg,
            &vis,
            &store,
        )
        .expect_err(&format!(
            "invalid InputObject {bad_inp} on bound step must fail"
        ));
        assert_eq!(err_inp.code(), ErrorCode::TypeMismatch, "{bad_inp}");
    }

    // 4. Valid Enum + InputObject on bound step succeeds and populates coerced_variables
    let q_valid = r#"
        query($pr: TicketPriority!, $inp: VectorSearchInput!) {
          gap {
            pipeline(input: {
              steps: [
                { id: "s1", gapql: "{ customers { id } }" },
                {
                  id: "s2", dependsOn: ["s1"],
                  gapql: "query($cid: Int!, $pr: TicketPriority!, $inp: VectorSearchInput!) { byPriority(p: $pr, lim: $cid) { id } searchVectors(input: $inp) { id } }",
                  variables: { pr: $pr, inp: $inp },
                  bindings: [{ fromStep: "s1", path: "/customers/0/id", toVar: "cid" }]
                }
              ]
            }) { state }
          }
        }
    "#;
    let valid_vars = json!({
        "pr": "HIGH",
        "inp": { "space": "docs", "vector": [1.0, 0.5], "topK": 2 }
    });
    let prep = prepare_request_single(
        &schema,
        &GraphQlRequest {
            query: Some(q_valid),
            variables: valid_vars.as_object(),
            ..GraphQlRequest::default()
        },
        &cfg,
        &vis,
        &store,
    )
    .expect("valid bound step with non-bound Enum & InputObject");
    let pipe = extract_and_validate_pipeline(
        &schema,
        &prep.validated,
        &cfg.limits,
        cfg.operation_mode,
        prep.is_registered,
        &store,
        &vis,
    )
    .expect("extract")
    .expect("some pipeline");
    let ValidatedStepTarget::Gapql {
        validated: s2_val, ..
    } = &pipe.steps[1].target
    else {
        panic!("expected Gapql target for s2");
    };
    assert_eq!(
        s2_val.coerced_variables.get("pr").and_then(|v| v.as_str()),
        Some("HIGH")
    );
    assert!(s2_val.coerced_variables.get("inp").is_some());
    assert!(s2_val.coerced_variables.get("cid").is_none());
}

// spec: FLOW-002, FLOW-005
#[test]
fn configurable_max_pipeline_steps_allows_17_and_rejects_21() {
    let schema = pipeline_schema();
    let store = EmptyPersistedStore;
    let vis = AllowAllVisibility::default();
    let cfg_20 = FrontendConfig {
        limits: LimitsConfig {
            max_pipeline_steps: 20,
            ..LimitsConfig::default()
        },
        ..FrontendConfig::default()
    };

    let make_pipe = |n: usize| -> String {
        let steps: Vec<String> = (0..n)
            .map(|i| format!(r#"{{ id: "s{i}", gapql: "{{ ping }}" }}"#))
            .collect();
        format!(
            "{{ gap {{ pipeline(input: {{ steps: [{}] }}) {{ state }} }} }}",
            steps.join(",")
        )
    };

    prepare_request_single(
        &schema,
        &GraphQlRequest {
            query: Some(&make_pipe(17)),
            ..GraphQlRequest::default()
        },
        &cfg_20,
        &vis,
        &store,
    )
    .expect("17 steps must succeed when max_pipeline_steps = 20");

    let err_21 = prepare_request_single(
        &schema,
        &GraphQlRequest {
            query: Some(&make_pipe(21)),
            ..GraphQlRequest::default()
        },
        &cfg_20,
        &vis,
        &store,
    )
    .expect_err("21 steps must fail when max_pipeline_steps = 20");
    assert_eq!(err_21.code(), ErrorCode::ComplexityExceeded);
}

// spec: FLOW-004
#[test]
fn submit_task_single_object_list_coercion_rejects_structural_vars() {
    let schema = pipeline_schema();
    let store = EmptyPersistedStore;
    let cfg = FrontendConfig::default();
    let vis = AllowAllVisibility::default();

    let bad_single_obj = r#"mutation($g: String!) { gap { submitTask(input: { steps: { id: "t1", gapql: $g } }) { id } } }"#;
    let err = prepare_request_single(
        &schema,
        &GraphQlRequest {
            query: Some(bad_single_obj),
            variables: json!({ "g": "{ ping }" }).as_object(),
            ..GraphQlRequest::default()
        },
        &cfg,
        &vis,
        &store,
    )
    .expect_err("single-object coerced submitTask step with $g must fail");
    assert_eq!(err.code(), ErrorCode::ValidationError);

    let bad_steps_var = r#"mutation($steps: [TaskStepInput!]!) { gap { submitTask(input: { steps: $steps }) { id } } }"#;
    let err_steps = prepare_request_single(
        &schema,
        &GraphQlRequest {
            query: Some(bad_steps_var),
            variables: json!({ "steps": [{ "id": "t1", "operation": "ping" }] }).as_object(),
            ..GraphQlRequest::default()
        },
        &cfg,
        &vis,
        &store,
    )
    .expect_err("submitTask(input: { steps: $steps }) must fail");
    assert_eq!(err_steps.code(), ErrorCode::ValidationError);

    // Valid single-object coerced submitTask step with variables: { cid: $cid } succeeds
    let good_single_obj = r#"
        mutation($cid: Int!) {
          gap {
            submitTask(input: {
              steps: {
                id: "t1",
                gapql: "query($cid: Int!){ customer(id:$cid){id} }",
                variables: { cid: $cid }
              }
            }) { id }
          }
        }
    "#;
    prepare_request_single(
        &schema,
        &GraphQlRequest {
            query: Some(good_single_obj),
            variables: json!({ "cid": 7 }).as_object(),
            ..GraphQlRequest::default()
        },
        &cfg,
        &vis,
        &store,
    )
    .expect("single-object submitTask step using step variables must pass");
}

// spec: FLOW-004, GQL-002, GQL-043
#[test]
fn step_selection_set_input_rules_enforce_oneof_and_traverse_scopes_with_bound_vars() {
    let schema = pipeline_schema();
    let mut store = InMemoryPersistedStore::new();
    let bad_persisted_oneof = store.register("{ byOneOf(filter: { byId: null }, lim: 1) { id } }");
    let bad_persisted_scopes = store.register(
        r#"{ gap { traverse(input: { from: { id: "n1" }, maxDepth: 2, scopes: [] }) { truncated } } }"#,
    );
    let cfg = FrontendConfig::default();
    let vis = AllowAllVisibility::default();

    // 1. Reject literal @oneOf `{ byId: null }` in unbound and bound steps -> ValidationError
    for q in [
        r#"{ gap { pipeline(input: { steps: [{ id: "s1", gapql: "{ byOneOf(filter: { byId: null }, lim: 1) { id } }" }] }) { state } } }"#,
        r#"{
          gap {
            pipeline(input: {
              steps: [
                { id: "s1", gapql: "{ customers { id } }" },
                {
                  id: "s2", dependsOn: ["s1"],
                  gapql: "query($cid: Int!) { byOneOf(filter: { byId: null }, lim: $cid) { id } }",
                  bindings: [{ fromStep: "s1", path: "/customers/0/id", toVar: "cid" }]
                }
              ]
            }) { state }
          }
        }"#,
    ] {
        let err = prepare_request_single(
            &schema,
            &GraphQlRequest {
                query: Some(q),
                ..GraphQlRequest::default()
            },
            &cfg,
            &vis,
            &store,
        )
        .expect_err("literal @oneOf null field inside step must fail");
        assert_eq!(err.code(), ErrorCode::ValidationError, "{q}");
    }

    // 2. Reject non-bound `$id: null` in @oneOf `{ byId: $id }` (direct, bound step, and fragment spread)
    let q_nonbound_null_oneof = r#"
        query($id: Int) {
          gap {
            pipeline(input: {
              steps: [
                { id: "s1", gapql: "{ customers { id } }" },
                {
                  id: "s2", dependsOn: ["s1"],
                  gapql: "query($cid: Int!, $id: Int) { byOneOf(filter: { byId: $id }, lim: $cid) { id } }",
                  variables: { id: $id },
                  bindings: [{ fromStep: "s1", path: "/customers/0/id", toVar: "cid" }]
                }
              ]
            }) { state }
          }
        }
    "#;
    for vars in [json!({ "id": null }), json!({})] {
        let err = prepare_request_single(
            &schema,
            &GraphQlRequest {
                query: Some(q_nonbound_null_oneof),
                variables: vars.as_object(),
                ..GraphQlRequest::default()
            },
            &cfg,
            &vis,
            &store,
        )
        .expect_err("non-bound null/omitted variable in @oneOf must fail");
        assert_eq!(err.code(), ErrorCode::ValidationError);
    }

    let q_frag_null_oneof = r#"
        query($id: Int) {
          gap {
            pipeline(input: {
              steps: [
                { id: "s1", gapql: "{ customers { id } }" },
                {
                  id: "s2", dependsOn: ["s1"],
                  gapql: "query($cid: Int!, $id: Int) { customer(id: $cid) { id } ...F } fragment F on Query { byOneOf(filter: { byId: $id }, lim: 1) { id } }",
                  variables: { id: $id },
                  bindings: [{ fromStep: "s1", path: "/customers/0/id", toVar: "cid" }]
                }
              ]
            }) { state }
          }
        }
    "#;
    let err_frag = prepare_request_single(
        &schema,
        &GraphQlRequest {
            query: Some(q_frag_null_oneof),
            variables: json!({ "id": null }).as_object(),
            ..GraphQlRequest::default()
        },
        &cfg,
        &vis,
        &store,
    )
    .expect_err("fragment spread @oneOf null variable inside step must fail");
    assert_eq!(err_frag.code(), ErrorCode::ValidationError);

    // 3. Reject `TraverseInput.scopes: []` (literal and `$sc: []`, unbound, bound, and fragment)
    let q_literal_empty_scopes = r#"{ gap { pipeline(input: { steps: [{ id: "s1", gapql: "{ gap { traverse(input: { from: { id: \"n1\" }, maxDepth: 2, scopes: [] }) { truncated } } }" }] }) { state } } }"#;
    let err_lit_sc = prepare_request_single(
        &schema,
        &GraphQlRequest {
            query: Some(q_literal_empty_scopes),
            ..GraphQlRequest::default()
        },
        &cfg,
        &vis,
        &store,
    )
    .expect_err("literal TraverseInput.scopes: [] in step must fail");
    assert_eq!(err_lit_sc.code(), ErrorCode::ValidationError);

    let q_var_empty_scopes = r#"
        query($sc: [ContextScope!]) {
          gap {
            pipeline(input: {
              steps: [
                { id: "s1", gapql: "{ customers { id } }" },
                {
                  id: "s2", dependsOn: ["s1"],
                  gapql: "query($cid: Int!, $sc: [ContextScope!]) { customer(id: $cid) { id } gap { traverse(input: { from: { id: \"n1\" }, maxDepth: 2, scopes: $sc }) { truncated } } }",
                  variables: { sc: $sc },
                  bindings: [{ fromStep: "s1", path: "/customers/0/id", toVar: "cid" }]
                }
              ]
            }) { state }
          }
        }
    "#;
    let err_var_sc = prepare_request_single(
        &schema,
        &GraphQlRequest {
            query: Some(q_var_empty_scopes),
            variables: json!({ "sc": [] }).as_object(),
            ..GraphQlRequest::default()
        },
        &cfg,
        &vis,
        &store,
    )
    .expect_err("$sc: [] in TraverseInput.scopes in step must fail");
    assert_eq!(err_var_sc.code(), ErrorCode::ValidationError);

    // 4. Reject persistedOperationId steps violating @oneOf AST or TraverseInput.scopes: []
    for pid in [bad_persisted_oneof.as_str(), bad_persisted_scopes.as_str()] {
        let q_pid = format!(
            r#"{{ gap {{ pipeline(input: {{ steps: [{{ id: "s1", persistedOperationId: "{pid}" }}] }}) {{ state }} }} }}"#
        );
        let err_pid = prepare_request_single(
            &schema,
            &GraphQlRequest {
                query: Some(&q_pid),
                ..GraphQlRequest::default()
            },
            &cfg,
            &vis,
            &store,
        )
        .expect_err("persisted step selection-set input rule violation must fail");
        assert_eq!(err_pid.code(), ErrorCode::ValidationError, "{pid}");
    }

    // 5. Positive: bound `$cid` inside `@oneOf` `{ byId: $cid }` MUST NOT be treated as `null`
    let q_bound_oneof = r#"
        {
          gap {
            pipeline(input: {
              steps: [
                { id: "s1", gapql: "{ customers { id } }" },
                {
                  id: "s2", dependsOn: ["s1"],
                  gapql: "query($cid: Int!) { byOneOf(filter: { byId: $cid }, lim: 1) { id } }",
                  bindings: [{ fromStep: "s1", path: "/customers/0/id", toVar: "cid" }]
                }
              ]
            }) { state }
          }
        }
    "#;
    prepare_request_single(
        &schema,
        &GraphQlRequest {
            query: Some(q_bound_oneof),
            ..GraphQlRequest::default()
        },
        &cfg,
        &vis,
        &store,
    )
    .expect("bound variable in @oneOf input field must pass static validation");

    // Non-empty non-bound `$sc` and non-null `$id` also pass
    prepare_request_single(
        &schema,
        &GraphQlRequest {
            query: Some(q_nonbound_null_oneof),
            variables: json!({ "id": 42 }).as_object(),
            ..GraphQlRequest::default()
        },
        &cfg,
        &vis,
        &store,
    )
    .expect("non-null non-bound @oneOf variable must pass");
    prepare_request_single(
        &schema,
        &GraphQlRequest {
            query: Some(q_var_empty_scopes),
            variables: json!({ "sc": ["TASK"] }).as_object(),
            ..GraphQlRequest::default()
        },
        &cfg,
        &vis,
        &store,
    )
    .expect("non-empty non-bound TraverseInput.scopes must pass");

    let q_bound_scopes = r#"
        {
          gap {
            pipeline(input: {
              steps: [
                { id: "s1", gapql: "{ searchVectors(input: { space: \"docs\", vector: [1.0, 0.0], topK: 1 }) { id payload } }" },
                {
                  id: "s2", dependsOn: ["s1"],
                  gapql: "query($sc: [ContextScope!]) { gap { traverse(input: { from: { id: \"n1\" }, maxDepth: 2, scopes: $sc }) { truncated } } }",
                  bindings: [{ fromStep: "s1", path: "/searchVectors/0/payload/scopes", toVar: "sc" }]
                }
              ]
            }) { state }
          }
        }
    "#;
    prepare_request_single(
        &schema,
        &GraphQlRequest {
            query: Some(q_bound_scopes),
            ..GraphQlRequest::default()
        },
        &cfg,
        &vis,
        &store,
    )
    .expect("bound variable in TraverseInput.scopes must pass static validation");
}

// spec: FLOW-002, FLOW-004
#[test]
fn submit_task_rejects_top_level_input_variable_wrapper() {
    let schema = pipeline_schema();
    let store = EmptyPersistedStore;
    let cfg = FrontendConfig::default();
    let vis = AllowAllVisibility::default();

    let bad_var_input =
        r#"mutation($inp: SubmitTaskInput!) { gap { submitTask(input: $inp) { id } } }"#;
    let err = prepare_request_single(
        &schema,
        &GraphQlRequest {
            query: Some(bad_var_input),
            variables: json!({
                "inp": {
                    "steps": [{ "id": "s1", "gapql": "mutation { gap { submitTask(input: { steps: [{ id: \"inner\", gapql: \"{ ping }\" }] }) { id } } }" }]
                }
            })
            .as_object(),
            ..GraphQlRequest::default()
        },
        &cfg,
        &vis,
        &store,
    )
    .expect_err("submitTask(input: $inp) variable parameterization must fail static AST validation");
    assert_eq!(err.code(), ErrorCode::ValidationError);
}

// spec: FLOW-004
#[test]
fn submit_task_rejects_structural_var_on_saga_and_strategy() {
    let schema = pipeline_schema();
    let store = EmptyPersistedStore;
    let cfg = FrontendConfig::default();
    let vis = AllowAllVisibility::default();

    let bad_queries = [
        (
            "mutation($s: Boolean!) { gap { submitTask(input: { saga: $s, steps: [{ id: \"s1\", gapql: \"{ ping }\" }] }) { id } } }",
            json!({ "s": true }),
        ),
        (
            "mutation($st: TaskStrategy!) { gap { submitTask(input: { strategy: $st, steps: [{ id: \"s1\", gapql: \"{ ping }\" }] }) { id } } }",
            json!({ "st": "DAG" }),
        ),
        (
            "mutation($d: Int!) { gap { submitTask(input: { deadlineMs: $d, steps: [{ id: \"s1\", gapql: \"{ ping }\" }] }) { id } } }",
            json!({ "d": 1000 }),
        ),
        (
            "mutation($c: ID) { gap { submitTask(input: { contextId: $c, steps: [{ id: \"s1\", operation: \"ping\" }] }) { id } } }",
            json!({ "c": "ctx-1" }),
        ),
    ];

    for (q, vars) in bad_queries {
        let err = prepare_request_single(
            &schema,
            &GraphQlRequest {
                query: Some(q),
                variables: vars.as_object(),
                ..GraphQlRequest::default()
            },
            &cfg,
            &vis,
            &store,
        )
        .expect_err(&format!("structural $var must be rejected: {q}"));
        assert_eq!(err.code(), ErrorCode::ValidationError, "query: {q}");
    }
}

// spec: FLOW-002, FLOW-003, VEC-008
#[test]
fn bare_vector_operation_step_rejects_dynamic_space_and_input_bindings() {
    let schema = with_gap_builtins(
        r#"
        type Query {
            customers: [Customer!]! @cost(weight: 1, listSize: 5)
        }
        type Mutation {
            deletePoints(space: String!, ids: [ID!]!): Boolean! @cost(weight: 2)
            upsertPoints(input: UpsertPointsInput!): Boolean! @cost(weight: 2)
        }
        type Customer {
            id: ID!
            spaceName: String!
        }
        input UpsertPointsInput {
            space: String!
            id: ID!
        }
        "#,
    )
    .expect("compose vector op schema");
    let store = EmptyPersistedStore;
    let cfg = FrontendConfig::default();
    let vis = AllowAllVisibility::default();

    let err_space = prepare_request_single(
        &schema,
        &GraphQlRequest {
            query: Some(
                r#"mutation {
                  gap {
                    runPipeline(input: {
                      steps: [
                        { id: "s1", gapql: "{ customers { spaceName } }" },
                        {
                          id: "s2", dependsOn: ["s1"],
                          operation: "deletePoints",
                          variables: { ids: ["p1"] },
                          bindings: [{ fromStep: "s1", path: "/customers/0/spaceName", toVar: "space", mode: VALUE }]
                        }
                      ]
                    }) { state }
                  }
                }"#,
            ),
            ..GraphQlRequest::default()
        },
        &cfg,
        &vis,
        &store,
    )
    .expect_err("bare operation deletePoints with toVar: space must fail validation");
    assert_eq!(err_space.code(), ErrorCode::ValidationError);

    let err_input = prepare_request_single(
        &schema,
        &GraphQlRequest {
            query: Some(
                r#"mutation {
                  gap {
                    runPipeline(input: {
                      steps: [
                        { id: "s1", gapql: "{ customers { id spaceName } }" },
                        {
                          id: "s2", dependsOn: ["s1"],
                          operation: "upsertPoints",
                          bindings: [{ fromStep: "s1", path: "/customers/0", toVar: "input", mode: VALUE }]
                        }
                      ]
                    }) { state }
                  }
                }"#,
            ),
            ..GraphQlRequest::default()
        },
        &cfg,
        &vis,
        &store,
    )
    .expect_err("bare operation upsertPoints with toVar: input must fail validation");
    assert_eq!(err_input.code(), ErrorCode::ValidationError);
}

// spec: FLOW-003, FLOW-005
#[test]
fn dotted_operation_requires_matching_branch_ownership_and_rejects_bogus_prefix() {
    let schema = with_gap_builtins(
        r#"
        type Query {
            ping: String! @branch(id: "alpha", uid: "018bcfe5-6c01-7010-8101-010101010101", protocol: GRPC, trust: T0) @cost(weight: 1)
            alpha_echo: String! @branch(id: "alpha", uid: "018bcfe5-6c01-7010-8101-010101010101", protocol: GRPC, trust: T0) @cost(weight: 1)
        }
        "#,
    )
    .expect("compose branch-tagged schema");
    let store = EmptyPersistedStore;
    let cfg = FrontendConfig::default();
    let vis = AllowAllVisibility::default();

    // 1. Valid branch-qualified and whitespace-padded operation names succeed.
    for valid_op in [
        "alpha.ping",
        " alpha.ping ",
        "alpha.echo",
        "alpha.alpha_echo",
    ] {
        let q = format!(
            r#"{{ gap {{ pipeline(input: {{ steps: [{{ id: "s1", operation: "{valid_op}" }}] }}) {{ state }} }} }}"#
        );
        let prep = prepare_request_single(
            &schema,
            &GraphQlRequest {
                query: Some(&q),
                ..GraphQlRequest::default()
            },
            &cfg,
            &vis,
            &store,
        )
        .unwrap_or_else(|e| panic!("valid `{valid_op}` must succeed: {e:?}"));
        let extracted = extract_and_validate_pipeline(
            &schema,
            &prep.validated,
            &cfg.limits,
            cfg.operation_mode,
            prep.is_registered,
            &store,
            &vis,
        )
        .expect("extract")
        .expect("some pipeline");
        assert_eq!(extracted.steps.len(), 1);
    }

    // 2. Nonexistent or wrong branch prefix MUST be rejected with UnknownField (no cross-branch aliasing).
    for bad_op in [
        "nonexistent_branch.ping",
        "beta.ping",
        "beta.alpha_echo",
        "Query.ping",
    ] {
        let q = format!(
            r#"{{ gap {{ pipeline(input: {{ steps: [{{ id: "s1", operation: "{bad_op}" }}] }}) {{ state }} }} }}"#
        );
        let err = validate_query(&schema, &q)
            .expect_err(&format!("bogus prefix `{bad_op}` must be rejected"));
        assert_eq!(err.code(), ErrorCode::UnknownField, "bad_op={bad_op}");

        let prep_err = prepare_request_single(
            &schema,
            &GraphQlRequest {
                query: Some(&q),
                ..GraphQlRequest::default()
            },
            &cfg,
            &vis,
            &store,
        )
        .expect_err(&format!("prepare_request must reject `{bad_op}`"));
        assert_eq!(prep_err.code(), ErrorCode::UnknownField, "bad_op={bad_op}");
    }
}

// spec: FLOW-002, FLOW-004
#[test]
fn whitespace_padded_forbidden_nested_pipeline_operations_are_rejected_with_operation_not_allowed()
{
    let schema = pipeline_schema();
    let store = EmptyPersistedStore;
    let cfg = FrontendConfig::default();
    let vis = AllowAllVisibility::default();

    for forbidden in [
        " gap.pipeline ",
        " gap.runPipeline ",
        " gap.submitTask ",
        "\tpipeline\t",
        " alpha.pipeline ",
    ] {
        let q_pipe = format!(
            r#"{{ gap {{ pipeline(input: {{ steps: [{{ id: "s1", operation: "{forbidden}" }}] }}) {{ state }} }} }}"#
        );
        let err_pipe = gap_ql::prepare_request(
            &schema,
            &GraphQlRequest {
                query: Some(&q_pipe),
                ..GraphQlRequest::default()
            },
            &cfg,
            &vis,
            &store,
        )
        .expect_err(&format!("gap.pipeline with `{forbidden}` must fail"));
        assert_eq!(
            err_pipe[0].code(),
            ErrorCode::OperationNotAllowed,
            "gap.pipeline `{forbidden}` -> {err_pipe:?}"
        );

        let q_run = format!(
            r#"mutation {{ gap {{ runPipeline(input: {{ steps: [{{ id: "s1", operation: "{forbidden}" }}] }}) {{ state }} }} }}"#
        );
        let err_run = gap_ql::prepare_request(
            &schema,
            &GraphQlRequest {
                query: Some(&q_run),
                ..GraphQlRequest::default()
            },
            &cfg,
            &vis,
            &store,
        )
        .expect_err(&format!("gap.runPipeline with `{forbidden}` must fail"));
        assert_eq!(
            err_run[0].code(),
            ErrorCode::OperationNotAllowed,
            "gap.runPipeline `{forbidden}` -> {err_run:?}"
        );

        let q_task = format!(
            r#"mutation {{ gap {{ submitTask(input: {{ strategy: DAG, steps: [{{ id: "s1", operation: "{forbidden}" }}] }}) {{ id }} }} }}"#
        );
        let err_task = gap_ql::prepare_request(
            &schema,
            &GraphQlRequest {
                query: Some(&q_task),
                ..GraphQlRequest::default()
            },
            &cfg,
            &vis,
            &store,
        )
        .expect_err(&format!("submitTask with `{forbidden}` must fail"));
        assert_eq!(
            err_task[0].code(),
            ErrorCode::OperationNotAllowed,
            "submitTask `{forbidden}` -> {err_task:?}"
        );
    }
}

// spec: FLOW-003, FLOW-004, GQL-002
#[test]
fn operation_steps_validate_to_var_step_variables_and_static_producer_types() {
    let schema = with_gap_builtins(
        r#"
        type Query {
            ping: String! @cost(weight: 1)
            echo(msg: String!, count: Int = 1): String! @cost(weight: 1)
            customer(id: Int!): Customer @cost(weight: 1)
            ids: [Int!]! @cost(weight: 1)
            getJson: JSON! @cost(weight: 1)
        }
        type Customer {
            id: Int!
            name: String!
        }
        "#,
    )
    .expect("compose test schema");
    let mut store = InMemoryPersistedStore::new();
    let reg_customer_doc = r#"query($cid: Int!) { customer(id: $cid) { id } }"#;
    let reg_pid = store.register(reg_customer_doc);
    let cfg = FrontendConfig::default();
    let vis = AllowAllVisibility::default();

    // Bug 1a: `StepTargetAst::Operation` undeclared `toVar` MUST fail with ValidationError.
    let q_undeclared_tovar = r#"
        {
          gap {
            pipeline(input: {
              steps: [
                { id: "s1", operation: "ping" },
                {
                  id: "s2", dependsOn: ["s1"],
                  operation: "echo",
                  variables: { msg: "hi" },
                  bindings: [{ fromStep: "s1", path: "/ping", toVar: "undeclaredEvilArg", mode: VALUE }]
                }
              ]
            }) { state }
          }
        }
    "#;
    let err_tovar = prepare_request_single(
        &schema,
        &GraphQlRequest {
            query: Some(q_undeclared_tovar),
            ..GraphQlRequest::default()
        },
        &cfg,
        &vis,
        &store,
    )
    .expect_err("Operation step with undeclared toVar must fail validation");
    assert_eq!(err_tovar.code(), ErrorCode::ValidationError);

    // Bug 1b: `StepTargetAst::Operation` wrong-type / undeclared / missing required `step.variables`.
    let q_wrong_type = r#"
        {
          gap {
            pipeline(input: {
              steps: [
                { id: "s1", operation: "echo", variables: { msg: 12345 } }
              ]
            }) { state }
          }
        }
    "#;
    let err_wrong = validate_query(&schema, q_wrong_type)
        .expect_err("Operation step with wrong-type variables must fail");
    assert_eq!(err_wrong.code(), ErrorCode::TypeMismatch);

    let q_bogus_var = r#"
        {
          gap {
            pipeline(input: {
              steps: [
                { id: "s1", operation: "echo", variables: { msg: "hi", bogusArg: "evil" } }
              ]
            }) { state }
          }
        }
    "#;
    let err_bogus = validate_query(&schema, q_bogus_var)
        .expect_err("Operation step with undeclared variable key must fail");
    assert_eq!(err_bogus.code(), ErrorCode::ValidationError);

    let q_missing_req = r#"
        {
          gap {
            pipeline(input: {
              steps: [
                { id: "s1", operation: "echo" }
              ]
            }) { state }
          }
        }
    "#;
    let err_missing = validate_query(&schema, q_missing_req)
        .expect_err("Operation step missing required non-null arg must fail");
    assert_eq!(err_missing.code(), ErrorCode::TypeMismatch);

    // Bug 2a: `ValidatedStepTarget::Operation` producer `String!` -> consumer `$cid: Int!` MUST fail pre-execution (`GAP_TYPE_MISMATCH`).
    let q_type_mismatch = r#"
        {
          gap {
            pipeline(input: {
              steps: [
                { id: "s1", operation: "ping" },
                {
                  id: "s2", dependsOn: ["s1"],
                  gapql: "query ($cid: Int!) { customer(id: $cid) { id } }",
                  bindings: [{ fromStep: "s1", path: "/ping", toVar: "cid", mode: VALUE }]
                }
              ]
            }) { state }
          }
        }
    "#;
    let err_mismatch = validate_query(&schema, q_type_mismatch)
        .expect_err("Operation producer String! -> Int! must fail with TypeMismatch");
    assert_eq!(err_mismatch.code(), ErrorCode::TypeMismatch);

    // Bug 2b: `ValidatedStepTarget::Operation` scalar `String!` producer with `FOREACH_ITEM` MUST fail (`GAP_TYPE_MISMATCH`).
    let q_scalar_foreach = r#"
        {
          gap {
            pipeline(input: {
              steps: [
                { id: "s1", operation: "ping" },
                {
                  id: "s2", dependsOn: ["s1"],
                  operation: "echo",
                  bindings: [{ fromStep: "s1", path: "/ping", toVar: "msg", mode: FOREACH_ITEM }]
                }
              ]
            }) { state }
          }
        }
    "#;
    let err_scalar_fe = validate_query(&schema, q_scalar_foreach)
        .expect_err("Operation scalar producer with FOREACH_ITEM must fail with TypeMismatch");
    assert_eq!(err_scalar_fe.code(), ErrorCode::TypeMismatch);

    // Bug 2c: `JSON!` scalar boundary on `Operation` producer remains valid for `FOREACH_ITEM`.
    let q_json_ok = r#"
        {
          gap {
            pipeline(input: {
              steps: [
                { id: "s1", operation: "getJson" },
                {
                  id: "s2", dependsOn: ["s1"],
                  gapql: "query ($cid: Int!) { customer(id: $cid) { id } }",
                  bindings: [{ fromStep: "s1", path: "/getJson/ids", toVar: "cid", mode: FOREACH_ITEM }]
                }
              ]
            }) { state }
          }
        }
    "#;
    validate_query(&schema, q_json_ok)
        .expect("JSON scalar boundary on Operation must remain valid");

    // Bug 3: `Mutation.gap.submitTask` rejects undeclared `toVar` on `gapql`, `persistedOperationId`, and `operation`.
    let task_gapql = r#"
        mutation {
          gap {
            submitTask(input: {
              strategy: DAG
              steps: [
                { id: "t1", operation: "ping" },
                {
                  id: "t2", dependsOn: ["t1"],
                  gapql: "query { echo(msg: \"ok\") }",
                  bindings: [{ fromStep: "t1", path: "/ping", toVar: "undeclaredVar" }]
                }
              ]
            }) { id state }
          }
        }
    "#;
    let err_task_gapql = prepare_request_single(
        &schema,
        &GraphQlRequest {
            query: Some(task_gapql),
            ..GraphQlRequest::default()
        },
        &cfg,
        &vis,
        &store,
    )
    .expect_err("submitTask gapql undeclared toVar must fail");
    assert_eq!(err_task_gapql.code(), ErrorCode::ValidationError);

    let task_pid = format!(
        r#"
        mutation {{
          gap {{
            submitTask(input: {{
              strategy: DAG
              steps: [
                {{ id: "t1", operation: "ping" }},
                {{
                  id: "t2", dependsOn: ["t1"],
                  persistedOperationId: "{reg_pid}",
                  bindings: [{{ fromStep: "t1", path: "/ping", toVar: "undeclaredVar" }}]
                }}
              ]
            }}) {{ id state }}
          }}
        }}
    "#
    );
    let err_task_pid = prepare_request_single(
        &schema,
        &GraphQlRequest {
            query: Some(&task_pid),
            ..GraphQlRequest::default()
        },
        &cfg,
        &vis,
        &store,
    )
    .expect_err("submitTask persistedOperationId undeclared toVar must fail");
    assert_eq!(err_task_pid.code(), ErrorCode::ValidationError);

    let task_op = r#"
        mutation {
          gap {
            submitTask(input: {
              strategy: DAG
              steps: [
                { id: "t1", operation: "ping" },
                {
                  id: "t2", dependsOn: ["t1"],
                  operation: "echo",
                  variables: { msg: "ok" },
                  bindings: [{ fromStep: "t1", path: "/ping", toVar: "undeclaredVar" }]
                }
              ]
            }) { id state }
          }
        }
    "#;
    let err_task_op = prepare_request_single(
        &schema,
        &GraphQlRequest {
            query: Some(task_op),
            ..GraphQlRequest::default()
        },
        &cfg,
        &vis,
        &store,
    )
    .expect_err("submitTask operation undeclared toVar must fail");
    assert_eq!(err_task_op.code(), ErrorCode::ValidationError);
}

// spec: FLOW-003, FLOW-004, GQL-002
#[test]
fn r32_p2_bug1_static_binding_list_nesting_depth_and_submit_task_type_checks() {
    let schema = with_gap_builtins(
        r#"
        type Order {
            id: ID!
            tags: [String!]!
        }
        type Query {
            ping: String! @cost(weight: 1)
            orders: [Order!]! @cost(weight: 2, listSize: 20)
            matrix: [[String!]!]! @cost(weight: 2, listSize: 20)
            consumeScalar(tag: String!): String! @cost(weight: 1)
            consumeList(tags: [String!]!): String! @cost(weight: 1)
            consumeMatrix(m: [[String!]!]!): String! @cost(weight: 1)
            consumeJson(j: JSON!): String! @cost(weight: 1)
            consumeJsonList(jl: [JSON!]!): String! @cost(weight: 1)
        }
        "#,
    )
    .expect("compose nested list test schema");
    let store = InMemoryPersistedStore::new();
    let cfg = FrontendConfig::default();
    let vis = AllowAllVisibility::default();

    // Probe A1: GapQuery.pipeline FOREACH_ITEM /orders/[*]/tags -> $tag: String! must fail with TypeMismatch.
    let a1 = r#"
        {
          gap {
            pipeline(input: {
              steps: [
                { id: "s1", gapql: "{ orders { id tags } }" },
                {
                  id: "s2", dependsOn: ["s1"],
                  gapql: "query($tag: String!) { consumeScalar(tag: $tag) }",
                  bindings: [{ fromStep: "s1", path: "/orders/[*]/tags", toVar: "tag", mode: FOREACH_ITEM }]
                }
              ]
            }) { state }
          }
        }
    "#;
    assert_eq!(
        validate_query(&schema, a1)
            .expect_err("A1 must fail")
            .code(),
        ErrorCode::TypeMismatch
    );

    // Probe A6a: GapQuery.pipeline FOREACH_ITEM /orders/[*]/tags -> Operation consumeScalar(tag: String!) must fail.
    let a6a = r#"
        {
          gap {
            pipeline(input: {
              steps: [
                { id: "s1", gapql: "{ orders { id tags } }" },
                {
                  id: "s2", dependsOn: ["s1"],
                  operation: "consumeScalar",
                  bindings: [{ fromStep: "s1", path: "/orders/[*]/tags", toVar: "tag", mode: FOREACH_ITEM }]
                }
              ]
            }) { state }
          }
        }
    "#;
    assert_eq!(
        validate_query(&schema, a6a)
            .expect_err("A6a must fail")
            .code(),
        ErrorCode::TypeMismatch
    );

    // Probe A2 & A6b: FOREACH_ITEM /orders/[*]/tags -> [String!]! must pass (Gapql and Operation).
    let a2 = r#"
        {
          gap {
            pipeline(input: {
              steps: [
                { id: "s1", gapql: "{ orders { id tags } }" },
                {
                  id: "s2", dependsOn: ["s1"],
                  gapql: "query($tags: [String!]!) { consumeList(tags: $tags) }",
                  bindings: [{ fromStep: "s1", path: "/orders/[*]/tags", toVar: "tags", mode: FOREACH_ITEM }]
                }
              ]
            }) { state }
          }
        }
    "#;
    validate_query(&schema, a2).expect("A2 must pass");

    let a6b = r#"
        {
          gap {
            pipeline(input: {
              steps: [
                { id: "s1", gapql: "{ orders { id tags } }" },
                {
                  id: "s2", dependsOn: ["s1"],
                  operation: "consumeList",
                  bindings: [{ fromStep: "s1", path: "/orders/[*]/tags", toVar: "tags", mode: FOREACH_ITEM }]
                }
              ]
            }) { state }
          }
        }
    "#;
    validate_query(&schema, a6b).expect("A6b must pass");

    // Probe A3: VALUE /orders/[*]/tags -> 1D [String!]! must fail; 2D [[String!]!]! must pass.
    let a3 = r#"
        {
          gap {
            pipeline(input: {
              steps: [
                { id: "s1", gapql: "{ orders { id tags } }" },
                {
                  id: "s2", dependsOn: ["s1"],
                  gapql: "query($tags: [String!]!) { consumeList(tags: $tags) }",
                  bindings: [{ fromStep: "s1", path: "/orders/[*]/tags", toVar: "tags", mode: VALUE }]
                }
              ]
            }) { state }
          }
        }
    "#;
    assert_eq!(
        validate_query(&schema, a3)
            .expect_err("A3 must fail")
            .code(),
        ErrorCode::TypeMismatch
    );

    let a3_2d = r#"
        {
          gap {
            pipeline(input: {
              steps: [
                { id: "s1", gapql: "{ orders { id tags } }" },
                {
                  id: "s2", dependsOn: ["s1"],
                  operation: "consumeMatrix",
                  bindings: [{ fromStep: "s1", path: "/orders/[*]/tags", toVar: "m", mode: VALUE }]
                }
              ]
            }) { state }
          }
        }
    "#;
    validate_query(&schema, a3_2d).expect("2D matrix VALUE binding must pass");

    // Nested wildcard /orders/[*]/tags/[*] -> FOREACH_ITEM String! and /matrix -> FOREACH_ITEM [String!]! pass.
    let double_wc = r#"
        {
          gap {
            pipeline(input: {
              steps: [
                { id: "s1", gapql: "{ orders { tags } }" },
                {
                  id: "s2", dependsOn: ["s1"],
                  operation: "consumeScalar",
                  bindings: [{ fromStep: "s1", path: "/orders/[*]/tags/[*]", toVar: "tag", mode: FOREACH_ITEM }]
                }
              ]
            }) { state }
          }
        }
    "#;
    validate_query(&schema, double_wc).expect("double wildcard FOREACH_ITEM String! must pass");

    let matrix_fe = r#"
        {
          gap {
            pipeline(input: {
              steps: [
                { id: "s1", gapql: "{ matrix }" },
                {
                  id: "s2", dependsOn: ["s1"],
                  operation: "consumeList",
                  bindings: [{ fromStep: "s1", path: "/matrix", toVar: "tags", mode: FOREACH_ITEM }]
                }
              ]
            }) { state }
          }
        }
    "#;
    validate_query(&schema, matrix_fe).expect("non-projected 2D matrix FOREACH_ITEM 1D must pass");

    let matrix_fe_scalar = r#"
        {
          gap {
            pipeline(input: {
              steps: [
                { id: "s1", gapql: "{ matrix }" },
                {
                  id: "s2", dependsOn: ["s1"],
                  operation: "consumeScalar",
                  bindings: [{ fromStep: "s1", path: "/matrix", toVar: "tag", mode: FOREACH_ITEM }]
                }
              ]
            }) { state }
          }
        }
    "#;
    assert_eq!(
        validate_query(&schema, matrix_fe_scalar)
            .expect_err("non-projected 2D matrix FOREACH_ITEM 0D must fail")
            .code(),
        ErrorCode::TypeMismatch
    );

    // JSON boundary target depth 0 accepts nested lists; [JSON!]! requires list depth >= 1.
    let json_target_ok = r#"
        {
          gap {
            pipeline(input: {
              steps: [
                { id: "s1", gapql: "{ orders { tags } }" },
                {
                  id: "s2", dependsOn: ["s1"],
                  operation: "consumeJson",
                  bindings: [{ fromStep: "s1", path: "/orders/[*]/tags", toVar: "j", mode: VALUE }]
                }
              ]
            }) { state }
          }
        }
    "#;
    validate_query(&schema, json_target_ok).expect("JSON! accepts 2D list");

    let json_list_bad = r#"
        {
          gap {
            pipeline(input: {
              steps: [
                { id: "s1", operation: "ping" },
                {
                  id: "s2", dependsOn: ["s1"],
                  operation: "consumeJsonList",
                  bindings: [{ fromStep: "s1", path: "/ping", toVar: "jl", mode: VALUE }]
                }
              ]
            }) { state }
          }
        }
    "#;
    assert_eq!(
        validate_query(&schema, json_list_bad)
            .expect_err("scalar String! -> [JSON!]! must fail")
            .code(),
        ErrorCode::TypeMismatch
    );

    // Probe A4 & A5: submitTask must run static binding type checks pre-execution.
    let a4_submit = r#"
        mutation {
          gap {
            submitTask(input: {
              strategy: DAG,
              steps: [
                { id: "s1", gapql: "{ orders { id tags } }" },
                {
                  id: "s2", dependsOn: ["s1"],
                  gapql: "query($tag: String!) { consumeScalar(tag: $tag) }",
                  bindings: [{ fromStep: "s1", path: "/orders/[*]/tags", toVar: "tag", mode: FOREACH_ITEM }]
                }
              ]
            }) { id state }
          }
        }
    "#;
    let err_a4 = prepare_request_single(
        &schema,
        &GraphQlRequest {
            query: Some(a4_submit),
            ..GraphQlRequest::default()
        },
        &cfg,
        &vis,
        &store,
    )
    .expect_err("A4 submitTask static binding mismatch must fail");
    assert_eq!(err_a4.code(), ErrorCode::TypeMismatch);

    let a5_submit = r#"
        mutation {
          gap {
            submitTask(input: {
              strategy: DAG,
              steps: [
                { id: "s1", gapql: "{ orders { id tags } }" },
                {
                  id: "s2", dependsOn: ["s1"],
                  gapql: "query($tags: [String!]!) { consumeList(tags: $tags) }",
                  bindings: [{ fromStep: "s1", path: "/orders/[*]/tags", toVar: "tags", mode: FOREACH_ITEM }]
                }
              ]
            }) { id state }
          }
        }
    "#;
    prepare_request_single(
        &schema,
        &GraphQlRequest {
            query: Some(a5_submit),
            ..GraphQlRequest::default()
        },
        &cfg,
        &vis,
        &store,
    )
    .expect("A5 submitTask valid [String!]! FOREACH_ITEM must pass");
}

// spec: FLOW-003, FLOW-004, GQL-002
#[test]
fn r32_p2_bug3_submit_task_operation_step_variables_validated_pre_execution() {
    let schema = with_gap_builtins(
        r#"
        type Query {
            ping: String! @cost(weight: 1)
            echo(msg: String!, count: Int = 1): String! @cost(weight: 1)
        }
        "#,
    )
    .expect("compose test schema");
    let store = InMemoryPersistedStore::new();
    let cfg = FrontendConfig::default();
    let vis = AllowAllVisibility::default();

    // Undeclared variable key -> ValidationError
    let q_bogus = r#"
        mutation {
          gap {
            submitTask(input: {
              strategy: DAG,
              steps: [{ id: "s1", operation: "echo", variables: { msg: "hello", bogusArg: "evil" } }]
            }) { id state }
          }
        }
    "#;
    let err_bogus = prepare_request_single(
        &schema,
        &GraphQlRequest {
            query: Some(q_bogus),
            ..GraphQlRequest::default()
        },
        &cfg,
        &vis,
        &store,
    )
    .expect_err("submitTask undeclared step.variables key must fail");
    assert_eq!(err_bogus.code(), ErrorCode::ValidationError);

    // Wrong scalar type -> TypeMismatch
    let q_wrong = r#"
        mutation {
          gap {
            submitTask(input: {
              strategy: DAG,
              steps: [{ id: "s1", operation: "echo", variables: { msg: 12345 } }]
            }) { id state }
          }
        }
    "#;
    let err_wrong = prepare_request_single(
        &schema,
        &GraphQlRequest {
            query: Some(q_wrong),
            ..GraphQlRequest::default()
        },
        &cfg,
        &vis,
        &store,
    )
    .expect_err("submitTask wrong scalar type in step.variables must fail");
    assert_eq!(err_wrong.code(), ErrorCode::TypeMismatch);

    // Missing required non-null argument without default -> TypeMismatch
    let q_missing = r#"
        mutation {
          gap {
            submitTask(input: {
              strategy: DAG,
              steps: [{ id: "s1", operation: "echo" }]
            }) { id state }
          }
        }
    "#;
    let err_missing = prepare_request_single(
        &schema,
        &GraphQlRequest {
            query: Some(q_missing),
            ..GraphQlRequest::default()
        },
        &cfg,
        &vis,
        &store,
    )
    .expect_err("submitTask missing required arg in step.variables must fail");
    assert_eq!(err_missing.code(), ErrorCode::TypeMismatch);

    // Valid outer $var substitution into submitTask step.variables passes; incompatible outer $var fails.
    let q_outer_var = r#"
        mutation($m: String!) {
          gap {
            submitTask(input: {
              strategy: SINGLE,
              steps: { id: "s1", operation: "echo", variables: { msg: $m } }
            }) { id state }
          }
        }
    "#;
    let vars_ok = json!({ "m": "hello" });
    prepare_request_single(
        &schema,
        &GraphQlRequest {
            query: Some(q_outer_var),
            variables: vars_ok.as_object(),
            ..GraphQlRequest::default()
        },
        &cfg,
        &vis,
        &store,
    )
    .expect("valid outer $var in single-object submitTask step.variables must pass");

    let q_outer_bad = r#"
        mutation($n: Int!) {
          gap {
            submitTask(input: {
              strategy: SINGLE,
              steps: { id: "s1", operation: "echo", variables: { msg: $n } }
            }) { id state }
          }
        }
    "#;
    let vars_bad = json!({ "n": 42 });
    let err_outer_bad = prepare_request_single(
        &schema,
        &GraphQlRequest {
            query: Some(q_outer_bad),
            variables: vars_bad.as_object(),
            ..GraphQlRequest::default()
        },
        &cfg,
        &vis,
        &store,
    )
    .expect_err("incompatible outer $var in submitTask step.variables must fail");
    assert_eq!(err_outer_bad.code(), ErrorCode::TypeMismatch);
}

// spec: FLOW-003, FLOW-004, GQL-002, TM-10, GQL-062, SEC-023
#[test]
fn r33_p2_bug1_submit_task_gapql_and_persisted_step_variables_validated_pre_execution() {
    let schema = with_gap_builtins(
        r#"
        type Order { id: Int! sku: String! }
        type Query {
            ping: String! @cost(weight: 1)
            orderById(id: Int!, limit: Int = 5): Order @cost(weight: 1)
            secretEcho(msg: String!): String! @cost(weight: 1)
        }
        "#,
    )
    .expect("compose test schema");
    let mut store = InMemoryPersistedStore::new();
    let order_pid = store.register(
        "query($id: Int!, $limit: Int = 5) { orderById(id: $id, limit: $limit) { id sku } }",
    );
    let ping_pid = store.register("{ ping }");
    let secret_pid = store.register("query($msg: String!) { secretEcho(msg: $msg) }");
    let cfg = FrontendConfig::default();
    let vis = AllowAllVisibility::default();

    // 1. Non-object step.variables on Gapql & PersistedOperationId -> TypeMismatch
    for step in [
        r#"{ id: "s1", gapql: "{ ping }", variables: "not-an-object" }"#.to_owned(),
        format!(
            r#"{{ id: "s1", persistedOperationId: "{ping_pid}", variables: "not-an-object" }}"#
        ),
    ] {
        let q = format!(
            "mutation {{ gap {{ submitTask(input: {{ strategy: DAG, steps: [{step}] }}) {{ id state }} }} }}"
        );
        let err = prepare_request_single(
            &schema,
            &GraphQlRequest {
                query: Some(&q),
                ..GraphQlRequest::default()
            },
            &cfg,
            &vis,
            &store,
        )
        .expect_err("non-object step.variables must fail upfront");
        assert_eq!(err.code(), ErrorCode::TypeMismatch, "step={step}");
    }

    // 2. Wrong scalar variable type on Gapql & PersistedOperationId -> TypeMismatch
    for step in [
        r#"{ id: "s1", gapql: "query($id: Int!) { orderById(id: $id) { id } }", variables: { id: "not-an-int" } }"#.to_owned(),
        format!(r#"{{ id: "s1", persistedOperationId: "{order_pid}", variables: {{ id: "not-an-int" }} }}"#),
    ] {
        let q = format!(
            "mutation {{ gap {{ submitTask(input: {{ strategy: DAG, steps: [{step}] }}) {{ id state }} }} }}"
        );
        let err = prepare_request_single(
            &schema,
            &GraphQlRequest {
                query: Some(&q),
                ..GraphQlRequest::default()
            },
            &cfg,
            &vis,
            &store,
        )
        .expect_err("wrong variable type in step.variables must fail upfront");
        assert_eq!(err.code(), ErrorCode::TypeMismatch, "step={step}");
    }

    // 3. Missing required non-null variable not supplied by bindings -> TypeMismatch
    for step in [
        r#"{ id: "s1", gapql: "query($id: Int!) { orderById(id: $id) { id } }" }"#.to_owned(),
        format!(r#"{{ id: "s1", persistedOperationId: "{order_pid}" }}"#),
    ] {
        let q = format!(
            "mutation {{ gap {{ submitTask(input: {{ strategy: DAG, steps: [{step}] }}) {{ id state }} }} }}"
        );
        let err = prepare_request_single(
            &schema,
            &GraphQlRequest {
                query: Some(&q),
                ..GraphQlRequest::default()
            },
            &cfg,
            &vis,
            &store,
        )
        .expect_err("missing required non-null variable must fail upfront");
        assert_eq!(err.code(), ErrorCode::TypeMismatch, "step={step}");
    }

    // 4. Positive control: required variable supplied via bindings passes cleanly.
    for step2 in [
        r#"{ id: "s2", dependsOn: ["s1"], gapql: "query($id: Int!) { orderById(id: $id) { id } }", bindings: [{ fromStep: "s1", path: "/orderById/id", toVar: "id", mode: VALUE }] }"#.to_owned(),
        format!(r#"{{ id: "s2", dependsOn: ["s1"], persistedOperationId: "{order_pid}", bindings: [{{ fromStep: "s1", path: "/orderById/id", toVar: "id", mode: VALUE }}] }}"#),
    ] {
        let q = format!(
            r#"mutation {{ gap {{ submitTask(input: {{ strategy: DAG, steps: [{{ id: "s1", gapql: "{{ orderById(id: 1) {{ id }} }}" }}, {step2}] }}) {{ id state }} }} }}"#
        );
        prepare_request_single(
            &schema,
            &GraphQlRequest {
                query: Some(&q),
                ..GraphQlRequest::default()
            },
            &cfg,
            &vis,
            &store,
        )
        .expect("bound required variable must pass");
    }

    // 5. Anti-oracle: when `secretEcho` is hidden by Visibility, `persistedOperationId`
    //    must NOT leak `$msg: String!` or undeclared `toVar` errors from gap-ql.
    struct HideSecretEcho;
    impl Visibility for HideSecretEcho {
        fn can_see_type(&self, type_name: &str) -> bool {
            let _ = type_name;
            true
        }
        fn can_see_field(&self, parent_type: &str, field_name: &str) -> bool {
            !(parent_type == "Query" && field_name == "secretEcho")
        }
    }
    let projected = project_visible_schema(&schema, &HideSecretEcho);
    let q_hidden_pid = format!(
        r#"mutation {{ gap {{ submitTask(input: {{ strategy: DAG, steps: [{{ id: "s1", gapql: "{{ ping }}" }}, {{ id: "s2", dependsOn: ["s1"], persistedOperationId: "{secret_pid}", bindings: [{{ fromStep: "s1", path: "/ping", toVar: "wrongVar", mode: VALUE }}], variables: {{ msg: 123 }} }}] }}) {{ id state }} }} }}"#
    );
    prepare_request_single(
        &projected,
        &GraphQlRequest {
            query: Some(&q_hidden_pid),
            ..GraphQlRequest::default()
        },
        &cfg,
        &HideSecretEcho,
        &store,
    )
    .expect("hidden persistedOperationId must defer cleanly to Step-0 authz without leaking variable info");
}
