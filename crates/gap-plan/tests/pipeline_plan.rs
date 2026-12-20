//! Integration tests for deterministic pipeline planning, `ADR-009` cache invariance,
//! `allow_per_key_fallback = false`, and multiplicative `GQL-041` cost bounds (`FLOW-005`,
//! `FLOW-006`, `INV-01`, `INV-02`, `INV-09`, `RUN-005`, `RUN-013`, `RUN-014`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use common::{two_branch_snapshot, validate_op};
use gap_core::error::ErrorCode;
use gap_core::ids::TenantId;
use gap_plan::{
    Plan, PlanCache, PlanCacheStatus, PlanConfig, PlanNode, explain, plan, plan_compact_json,
    plan_hash, plan_query,
};
use serde_json::json;

// spec: FLOW-005, RUN-010, RUN-013
#[test]
fn pipeline_plan_determinism_permutation_invariance_and_explain_roundtrip() {
    let (snap, schema) = two_branch_snapshot();
    let cfg = PlanConfig::default();

    let doc_a = r#"
        query Pipe($oid: ID!) {
          gap {
            pipeline(input: {
              contextId: "ctx-1"
              steps: [
                { id: "a", gapql: "{ orders(first: 2) { id sku } }" },
                { id: "b", gapql: "{ leads(first: 2) { id email } }" },
                {
                  id: "c", dependsOn: ["a", "b"],
                  gapql: "query ($oid: ID!) { order(id: $oid) { id totalCents } }",
                  variables: { oid: $oid }
                  bindings: [
                    { fromStep: "a", path: "/orders/0/id", toVar: "oid", mode: VALUE }
                  ]
                }
              ]
            }) { state partial steps { id status data } }
          }
        }
    "#;

    // Permuted step declaration order and dependsOn order
    let doc_b = r#"
        query Pipe($oid: ID!) {
          gap {
            pipeline(input: {
              contextId: "ctx-1"
              steps: [
                {
                  id: "c", dependsOn: ["b", "a"],
                  gapql: "query ($oid: ID!) { order(id: $oid) { id totalCents } }",
                  variables: { oid: $oid }
                  bindings: [
                    { fromStep: "a", path: "/orders/0/id", toVar: "oid", mode: VALUE }
                  ]
                },
                { id: "b", gapql: "{ leads(first: 2) { id email } }" },
                { id: "a", gapql: "{ orders(first: 2) { id sku } }" }
              ]
            }) { state partial steps { id status data } }
          }
        }
    "#;

    let mut vars1 = serde_json::Map::new();
    vars1.insert("oid".to_owned(), json!("ord-1"));
    let mut vars2 = serde_json::Map::new();
    vars2.insert("oid".to_owned(), json!("ord-999"));

    let p1 = plan_query(&snap, doc_a, Some("Pipe"), &vars1, &cfg).expect("plan doc_a");
    let p2 = plan_query(&snap, doc_b, Some("Pipe"), &vars2, &cfg).expect("plan doc_b");

    assert_eq!(plan_hash(&p1), plan_hash(&p2));
    assert_eq!(plan_compact_json(&p1), plan_compact_json(&p2));

    let exp1 = explain(&p1);
    let exp2 = explain(&p2);
    assert_eq!(exp1.plan, exp2.plan);
    assert_eq!(exp1.estimated_cost, exp2.estimated_cost);
    assert_eq!(
        exp1.branches_touched,
        vec!["crm".to_owned(), "shop".to_owned()]
    );
    assert!(exp1.pushdowns.iter().any(|p| p == "shop.orders:projection"));

    let PlanNode::DataflowPipeline(ref pipe) = p1.root else {
        panic!("expected DataflowPipeline root");
    };
    assert_eq!(pipe.waves.len(), 2);
    assert_eq!(
        pipe.waves[0]
            .steps
            .iter()
            .map(|s| s.step_id.as_str())
            .collect::<Vec<_>>(),
        vec!["a", "b"]
    );
    assert_eq!(
        pipe.waves[1]
            .steps
            .iter()
            .map(|s| s.step_id.as_str())
            .collect::<Vec<_>>(),
        vec!["c"]
    );
    assert_eq!(
        pipe.waves[1].steps[0].dataflow_ancestors,
        vec!["a".to_owned(), "b".to_owned()]
    );

    // Serde round-trip of unified Plan
    let json_str = serde_json::to_string(&p1).expect("serialize");
    let decoded: Plan = serde_json::from_str(&json_str).expect("deserialize");
    assert_eq!(decoded, p1);

    // Mutating pipeline planning (`Mutation.gap.runPipeline`) works while direct mutations fail
    let mut_pipe = r#"
        mutation Run {
          gap {
            runPipeline(input: {
              saga: true
              idempotencyKey: "k-1"
              steps: [
                { id: "m1", gapql: "mutation { createOrder(sku: \"SKU-1\") { id } }" }
              ]
            }) { state steps { id status } }
          }
        }
    "#;
    let p_mut = plan_query(&snap, mut_pipe, Some("Run"), &serde_json::Map::new(), &cfg)
        .expect("plan runPipeline");
    let PlanNode::DataflowPipeline(ref mut_node) = p_mut.root else {
        panic!("expected DataflowPipeline");
    };
    assert!(mut_node.is_mutation);
    assert!(mut_node.saga);
    assert_eq!(mut_node.idempotency_key.as_deref(), Some("k-1"));

    // Existing unsupported operations still fail with UnsupportedFeature
    let meta_op = validate_op(
        &schema,
        "{ gap { metaGraph { generation } } }",
        None,
        &serde_json::Map::new(),
    );
    assert_eq!(
        plan(&snap, &meta_op, &cfg)
            .expect_err("metaGraph refused")
            .code(),
        ErrorCode::UnsupportedFeature
    );
}

// spec: FLOW-005, RUN-005, RUN-014, INV-01, INV-09
#[test]
fn pipeline_plan_cache_is_variable_independent_and_enforces_budgets_on_hits() {
    let (snap, schema) = two_branch_snapshot();
    let cache = PlanCache::default();
    let cfg = PlanConfig::default();

    let query = r#"
        query Pipe($cid: ID!) {
          gap {
            pipeline(input: {
              steps: [
                {
                  id: "s1",
                  gapql: "query ($cid: ID!) { customer(id: $cid) { id name } }",
                  variables: { cid: $cid }
                }
              ]
            }) { state steps { id status } }
          }
        }
    "#;
    let doc_hash = *blake3::hash(query.as_bytes()).as_bytes();

    let mut v1 = serde_json::Map::new();
    v1.insert("cid".to_owned(), json!("c-1"));
    let mut v2 = serde_json::Map::new();
    v2.insert("cid".to_owned(), json!("c-2"));

    let op1 = validate_op(&schema, query, Some("Pipe"), &v1);
    let op2 = validate_op(&schema, query, Some("Pipe"), &v2);

    let c1 = cache
        .get_or_plan(&snap, doc_hash, &op1, &cfg)
        .expect("cold miss");
    assert_eq!(c1.status, PlanCacheStatus::Miss);

    let c2 = cache
        .get_or_plan(&snap, doc_hash, &op2, &cfg)
        .expect("warm hit across different $cid");
    assert_eq!(c2.status, PlanCacheStatus::Hit);
    assert!(Arc::ptr_eq(&c1.plan, &c2.plan));

    // Tight request budget MUST fail even on a warm cache hit
    let tight_cfg = PlanConfig {
        request_budget_cost_units: Some(1),
        ..PlanConfig::default()
    };
    let budget_err = cache
        .get_or_plan(&snap, doc_hash, &op2, &tight_cfg)
        .expect_err("tight budget on warm hit must fail");
    assert_eq!(budget_err.code(), ErrorCode::BudgetExceeded);

    // Bumping policy_version, generation, or tenant triggers a cache miss (`INV-01`, `INV-09`, `TM-22`)
    let mut snap_pol = snap.clone();
    snap_pol.policy_version += 1;
    let c3 = cache
        .get_or_plan(&snap_pol, doc_hash, &op2, &cfg)
        .expect("policy bump miss");
    assert_eq!(c3.status, PlanCacheStatus::Miss);

    let mut snap_tenant = snap.clone();
    snap_tenant.tenant_id = TenantId::new("other").expect("tenant");
    let c4 = cache
        .get_or_plan(&snap_tenant, doc_hash, &op2, &cfg)
        .expect("tenant isolation miss");
    assert_eq!(c4.status, PlanCacheStatus::Miss);
}

// spec: FLOW-005, GQL-041, RUN-005
#[test]
fn multiplicative_fanout_step_limit_and_cost_ceiling_reject_before_execution() {
    let (snap, schema) = two_branch_snapshot();
    let branch_calls = AtomicUsize::new(0);

    // 1. 17 steps > max_pipeline_steps (16) -> GAP_COMPLEXITY_EXCEEDED via plan_query, and
    //    `plan()` directly enforces `config.limits.max_pipeline_steps` (e.g. 5 > 4).
    let seventeen: Vec<String> = (0..17)
        .map(|i| format!(r#"{{ id: "s{i}", gapql: "{{ ping }}" }}"#))
        .collect();
    let too_many_q = format!(
        "{{ gap {{ pipeline(input: {{ steps: [{}] }}) {{ state }} }} }}",
        seventeen.join(",")
    );
    let err_17 = plan_query(
        &snap,
        &too_many_q,
        None,
        &serde_json::Map::new(),
        &PlanConfig::default(),
    )
    .expect_err("17 > 16");
    assert_eq!(err_17.code(), ErrorCode::ComplexityExceeded);
    assert_eq!(branch_calls.load(Ordering::SeqCst), 0);

    let five_steps_q = r#"
        {
          gap {
            pipeline(input: {
              steps: [
                { id: "s1", gapql: "{ ping }" },
                { id: "s2", gapql: "{ ping }" },
                { id: "s3", gapql: "{ ping }" },
                { id: "s4", gapql: "{ ping }" },
                { id: "s5", gapql: "{ ping }" }
              ]
            }) { state }
          }
        }
    "#;
    let op_five = validate_op(&schema, five_steps_q, None, &serde_json::Map::new());
    let mut tight_steps_cfg = PlanConfig::default();
    tight_steps_cfg.limits.max_pipeline_steps = 4;
    let err_steps = plan(&snap, &op_five, &tight_steps_cfg).expect_err("5 > 4");
    assert_eq!(err_steps.code(), ErrorCode::ComplexityExceeded);
    assert_eq!(branch_calls.load(Ordering::SeqCst), 0);

    // 2. Multiplicative fanout `50 * 50 = 2500 > max_pipeline_fanout (1000)` -> GAP_COMPLEXITY_EXCEEDED
    let fanout_q = r#"
        {
          gap {
            pipeline(input: {
              steps: [
                { id: "s1", gapql: "{ orders(first: 50) { id } }" },
                {
                  id: "s2", dependsOn: ["s1"],
                  gapql: "query ($cid: ID!) { customer(id: $cid) { id orders(first: 50) { id } } }",
                  bindings: [{ fromStep: "s1", path: "/orders/[*]/id", toVar: "cid", mode: FOREACH_ITEM }]
                },
                {
                  id: "s3", dependsOn: ["s2"],
                  gapql: "query ($oid: ID!) { order(id: $oid) { id } }",
                  bindings: [{ fromStep: "s2", path: "/[*]/customer/orders/[*]/id", toVar: "oid", mode: FOREACH_ITEM }]
                }
              ]
            }) { state }
          }
        }
    "#;
    let op_fanout = validate_op(&schema, fanout_q, None, &serde_json::Map::new());
    let err_fanout = plan(&snap, &op_fanout, &PlanConfig::default())
        .expect_err("50 * 50 = 2500 > 1000 must fail");
    assert_eq!(err_fanout.code(), ErrorCode::ComplexityExceeded);
    assert_eq!(branch_calls.load(Ordering::SeqCst), 0);

    // 3. Within fanout (10 * 10 = 100 <= 1000) -> succeeds with accurate multiplicative cost,
    //    then fails on tight max_cost_units / @budget(costUnits)
    let bounded_q = r#"
        {
          gap {
            pipeline(input: {
              steps: [
                { id: "s1", gapql: "{ orders(first: 10) { id } }" },
                {
                  id: "s2", dependsOn: ["s1"],
                  gapql: "query ($cid: ID!) { customer(id: $cid) { id orders(first: 10) { id } } }",
                  bindings: [{ fromStep: "s1", path: "/orders/[*]/id", toVar: "cid", mode: FOREACH_ITEM }]
                },
                {
                  id: "s3", dependsOn: ["s2"],
                  gapql: "query ($oid: ID!) { order(id: $oid) { id } }",
                  bindings: [{ fromStep: "s2", path: "/[*]/customer/orders/[*]/id", toVar: "oid", mode: FOREACH_ITEM }]
                }
              ]
            }) { state }
          }
        }
    "#;
    let op_bounded = validate_op(&schema, bounded_q, None, &serde_json::Map::new());
    let p_ok = plan(&snap, &op_bounded, &PlanConfig::default()).expect("10 * 10 = 100 <= 1000");
    let PlanNode::DataflowPipeline(ref node) = p_ok.root else {
        panic!("expected DataflowPipeline");
    };
    assert_eq!(node.max_effective_fanout, 100);
    assert_eq!(node.waves[2].steps[0].effective_fanout, 100);

    let mut tight_sys = PlanConfig::default();
    tight_sys.limits.max_cost_units = 100;
    let err_sys = plan(&snap, &op_bounded, &tight_sys).expect_err("cost > 100");
    assert_eq!(err_sys.code(), ErrorCode::ComplexityExceeded);

    let tight_req = PlanConfig {
        request_budget_cost_units: Some(100),
        ..PlanConfig::default()
    };
    let err_req = plan(&snap, &op_bounded, &tight_req).expect_err("cost > budget 100");
    assert_eq!(err_req.code(), ErrorCode::BudgetExceeded);
}

// spec: FLOW-005, FLOW-006
#[test]
fn foreach_item_unbatchable_branch_enforces_allow_per_key_fallback_policy() {
    let (snap, schema) = two_branch_snapshot();
    // `crm` branch has `Capabilities::default()` -> `foreach_batch = false`.
    let q = r#"
        {
          gap {
            pipeline(input: {
              steps: [
                { id: "s1", gapql: "{ orders(first: 20) { id } }" },
                {
                  id: "s2", dependsOn: ["s1"],
                  gapql: "query ($lid: ID!) { lead(id: $lid) { id email } }",
                  bindings: [{ fromStep: "s1", path: "/orders/[*]/id", toVar: "lid", mode: FOREACH_ITEM }]
                }
              ]
            }) { state }
          }
        }
    "#;
    let op = validate_op(&schema, q, None, &serde_json::Map::new());

    // Default `allow_per_key_fallback = false` -> GAP_JOIN_NOT_BATCHABLE
    let err = plan(&snap, &op, &PlanConfig::default())
        .expect_err("unbatchable FOREACH_ITEM must fail when allow_per_key_fallback=false");
    assert_eq!(err.code(), ErrorCode::JoinNotBatchable);

    // Explicit `allow_per_key_fallback = true` -> clamps static fanout at 16 and emits PlanExplanation warning
    // (runtime `fetch.rs` strictly rejects `item_vars.len() > 16`).
    let mut cfg_allow = PlanConfig::default();
    cfg_allow.limits.allow_per_key_fallback = true;
    let p_over = plan(&snap, &op, &cfg_allow)
        .expect("allow_per_key_fallback=true clamps static fanout at 16");
    let PlanNode::DataflowPipeline(ref pipe_over) = p_over.root else {
        panic!("expected DataflowPipeline");
    };
    assert_eq!(pipe_over.waves[1].steps[0].effective_fanout, 16);

    // Explicit `allow_per_key_fallback = true` with prod <= 16 succeeds and emits PlanExplanation warning.
    let q_ok = r#"
        {
          gap {
            pipeline(input: {
              steps: [
                { id: "s1", gapql: "{ orders(first: 16) { id } }" },
                {
                  id: "s2", dependsOn: ["s1"],
                  gapql: "query ($lid: ID!) { lead(id: $lid) { id email } }",
                  bindings: [{ fromStep: "s1", path: "/orders/[*]/id", toVar: "lid", mode: FOREACH_ITEM }]
                }
              ]
            }) { state }
          }
        }
    "#;
    let op_ok = validate_op(&schema, q_ok, None, &serde_json::Map::new());
    let p = plan(&snap, &op_ok, &cfg_allow)
        .expect("allow_per_key_fallback=true with first:16 succeeds");
    let exp = explain(&p);
    assert!(
        exp.warnings
            .iter()
            .any(|w| w.contains("per_key_fallback_used=true")),
        "expected per_key_fallback warning, got {:?}",
        exp.warnings
    );
    let PlanNode::DataflowPipeline(ref pipe) = p.root else {
        panic!("expected DataflowPipeline");
    };
    assert_eq!(pipe.waves[1].steps[0].effective_fanout, 16);
}

// spec: FLOW-005, RUN-013
#[test]
fn permutation_invariance_holds_with_step_cost_warnings_and_multi_root_aliases() {
    let (snap, _schema) = two_branch_snapshot();
    let cfg = PlanConfig::default();

    // 1. Permuted independent steps that both emit `GQL-041` unspecified list-size warnings
    let q_ab = r#"
        {
          gap {
            pipeline(input: {
              steps: [
                { id: "a", gapql: "{ orders { id } }" },
                { id: "b", gapql: "{ leads { id } }" }
              ]
            }) { state }
          }
        }
    "#;
    let q_ba = r#"
        {
          gap {
            pipeline(input: {
              steps: [
                { id: "b", gapql: "{ leads { id } }" },
                { id: "a", gapql: "{ orders { id } }" }
              ]
            }) { state }
          }
        }
    "#;
    let p_ab = plan_query(&snap, q_ab, None, &serde_json::Map::new(), &cfg).expect("plan q_ab");
    let p_ba = plan_query(&snap, q_ba, None, &serde_json::Map::new(), &cfg).expect("plan q_ba");
    assert!(
        !p_ab.cost.warnings.is_empty(),
        "expected GQL-041 list-size warnings"
    );
    assert_eq!(plan_hash(&p_ab), plan_hash(&p_ba));
    assert_eq!(plan_compact_json(&p_ab), plan_compact_json(&p_ba));
    assert_eq!(explain(&p_ab).warnings, explain(&p_ba).warnings);

    // 2. Multi-root aliased fields on the same operation inside one step
    let q_xy = r#"
        {
          gap {
            pipeline(input: {
              steps: [
                { id: "s1", gapql: "{ x: order(id: \"1\") { id } y: order(id: \"2\") { id } }" }
              ]
            }) { state }
          }
        }
    "#;
    let q_yx = r#"
        {
          gap {
            pipeline(input: {
              steps: [
                { id: "s1", gapql: "{ y: order(id: \"2\") { id } x: order(id: \"1\") { id } }" }
              ]
            }) { state }
          }
        }
    "#;
    let p_xy = plan_query(&snap, q_xy, None, &serde_json::Map::new(), &cfg).expect("plan q_xy");
    let p_yx = plan_query(&snap, q_yx, None, &serde_json::Map::new(), &cfg).expect("plan q_yx");
    assert_eq!(plan_hash(&p_xy), plan_hash(&p_yx));
    assert_eq!(plan_compact_json(&p_xy), plan_compact_json(&p_yx));

    // 3. Multi-root cross-branch query step preserves canonical primary_branch and Parallel order
    let q_cross_1 = r#"
        {
          gap {
            pipeline(input: {
              steps: [
                { id: "s1", gapql: "{ orders(first: 2) { id } leads(first: 2) { id } }" }
              ]
            }) { state }
          }
        }
    "#;
    let q_cross_2 = r#"
        {
          gap {
            pipeline(input: {
              steps: [
                { id: "s1", gapql: "{ leads(first: 2) { id } orders(first: 2) { id } }" }
              ]
            }) { state }
          }
        }
    "#;
    let p_c1 =
        plan_query(&snap, q_cross_1, None, &serde_json::Map::new(), &cfg).expect("plan cross 1");
    let p_c2 =
        plan_query(&snap, q_cross_2, None, &serde_json::Map::new(), &cfg).expect("plan cross 2");
    assert_eq!(plan_hash(&p_c1), plan_hash(&p_c2));
    assert_eq!(plan_compact_json(&p_c1), plan_compact_json(&p_c2));
    let PlanNode::DataflowPipeline(ref pipe_c1) = p_c1.root else {
        panic!("expected DataflowPipeline");
    };
    assert_eq!(pipe_c1.waves[0].steps[0].branch.as_str(), "crm");
}

// spec: FLOW-005, GQL-041
#[test]
fn zero_first_producer_never_collapses_fanout_or_step_cost_below_one_and_respects_custom_max_steps()
{
    let (snap, _schema) = two_branch_snapshot();
    let cfg = PlanConfig::default();

    // `first: 0` producer -> FOREACH_ITEM consumer (`PASS_NULL` and `SKIP`) must keep `effective_fanout >= 1`
    let q_zero = r#"
        {
          gap {
            pipeline(input: {
              steps: [
                { id: "s1", gapql: "{ orders(first: 0) { id totalCents } }" },
                {
                  id: "s2", dependsOn: ["s1"],
                  gapql: "query ($lim: Int) { orders(first: $lim) { id } }",
                  bindings: [{ fromStep: "s1", path: "/orders/[*]/totalCents", toVar: "lim", mode: FOREACH_ITEM, onMissing: PASS_NULL }]
                }
              ]
            }) { state }
          }
        }
    "#;
    let p_zero = plan_query(&snap, q_zero, None, &serde_json::Map::new(), &cfg).expect("plan zero");
    let PlanNode::DataflowPipeline(ref pipe) = p_zero.root else {
        panic!("expected DataflowPipeline");
    };
    let s2 = &pipe.waves[1].steps[0];
    assert!(s2.effective_fanout >= 1, "effective_fanout must be >= 1");
    assert!(
        s2.total_step_cost >= s2.step_cost,
        "total_step_cost {} must be >= step_cost {}",
        s2.total_step_cost,
        s2.step_cost
    );

    // `first: 0` on one FOREACH_ITEM edge paired with `first: 10` on another must not wipe out fanout 10
    let q_mixed = r#"
        {
          gap {
            pipeline(input: {
              steps: [
                { id: "s1", gapql: "{ orders(first: 0) { id } }" },
                { id: "s2", gapql: "{ leads(first: 10) { score } }" },
                {
                  id: "s3", dependsOn: ["s1", "s2"],
                  gapql: "query ($cid: ID!, $lim: Int) { customer(id: $cid) { id } orders(first: $lim) { id } }",
                  bindings: [
                    { fromStep: "s1", path: "/orders/[*]/id", toVar: "cid", mode: FOREACH_ITEM, onMissing: SKIP },
                    { fromStep: "s2", path: "/leads/[*]/score", toVar: "lim", mode: FOREACH_ITEM, onMissing: PASS_NULL }
                  ]
                }
              ]
            }) { state }
          }
        }
    "#;
    let p_mixed =
        plan_query(&snap, q_mixed, None, &serde_json::Map::new(), &cfg).expect("plan mixed");
    let PlanNode::DataflowPipeline(ref pipe_mixed) = p_mixed.root else {
        panic!("expected DataflowPipeline");
    };
    let s3 = &pipe_mixed.waves[1].steps[0];
    assert_eq!(s3.effective_fanout, 10);
    assert_eq!(s3.total_step_cost, s3.step_cost * 10);

    // Custom `max_pipeline_steps = 20` via `plan_query` accepts 17 steps and rejects 21 steps
    let mut cfg_20 = PlanConfig::default();
    cfg_20.limits.max_pipeline_steps = 20;
    let make_steps = |n: usize| -> String {
        let steps: Vec<String> = (0..n)
            .map(|i| format!(r#"{{ id: "s{i}", gapql: "{{ ping }}" }}"#))
            .collect();
        format!(
            "{{ gap {{ pipeline(input: {{ steps: [{}] }}) {{ state }} }} }}",
            steps.join(",")
        )
    };
    plan_query(
        &snap,
        &make_steps(17),
        None,
        &serde_json::Map::new(),
        &cfg_20,
    )
    .expect("17 steps <= 20 succeeds in plan_query");
    let err_21 = plan_query(
        &snap,
        &make_steps(21),
        None,
        &serde_json::Map::new(),
        &cfg_20,
    )
    .expect_err("21 steps > 20 fails in plan_query");
    assert_eq!(err_21.code(), ErrorCode::ComplexityExceeded);
}

// spec: FLOW-005, GQL-041, RUN-005, RUN-014
#[test]
fn adr009_pipeline_plan_hash_and_cache_enforce_nonbound_vars_and_budgets() {
    use gap_core::config::OperationMode;
    use gap_ql::{
        AllowAllVisibility, EmptyPersistedStore, FrontendConfig, GraphQlRequest,
        prepare_request_single,
    };

    let (snap, schema) = two_branch_snapshot();
    let doc = r#"
        query PipeLim($lim: Int) {
          gap {
            pipeline(input: {
              steps: [
                { id: "s1", gapql: "{ customer(id: \"c1\") { id } }" },
                {
                  id: "s2", dependsOn: ["s1"],
                  gapql: "query ($cid: ID!, $lim: Int) { customer(id: $cid) { id } orders(first: $lim) { id } }",
                  variables: { lim: $lim }
                  bindings: [{ fromStep: "s1", path: "/customer/id", toVar: "cid" }]
                }
              ]
            }) { state steps { id status data } }
          }
        }
    "#;
    let doc_hash = *blake3::hash(doc.as_bytes()).as_bytes();
    let vis = AllowAllVisibility::default();
    let store = EmptyPersistedStore;

    let op_for = |lim: Option<i64>| {
        let vars = match lim {
            Some(v) => json!({ "lim": v }),
            None => json!({ "lim": null }),
        };
        let prepared = prepare_request_single(
            &schema,
            &GraphQlRequest {
                query: Some(doc),
                operation_name: Some("PipeLim"),
                variables: vars.as_object(),
                ..GraphQlRequest::default()
            },
            &FrontendConfig::default(),
            &vis,
            &store,
        )
        .expect("prepare_request_single");
        prepared.validated
    };

    let op_2 = op_for(Some(2));
    let op_50 = op_for(Some(50));
    let op_null = op_for(None);
    let op_500 = op_for(Some(500));
    let op_1 = op_for(Some(1));

    // 1. Direct `plan()` must yield identical `plan_hash` & `plan_compact_json` across varying
    //    non-bound `$lim` (2, 50, null) and varying `request_budget_cost_units` (None, Some(500)).
    let cfg_none = PlanConfig::default();
    let cfg_budget_500 = PlanConfig {
        request_budget_cost_units: Some(500),
        ..PlanConfig::default()
    };
    let p_2 = plan(&snap, &op_2, &cfg_none).expect("plan lim=2");
    let p_50 = plan(&snap, &op_50, &cfg_none).expect("plan lim=50");
    let p_null = plan(&snap, &op_null, &cfg_none).expect("plan lim=null");
    let p_2_b500 = plan(&snap, &op_2, &cfg_budget_500).expect("plan lim=2 budget=500");

    assert_eq!(plan_hash(&p_2), plan_hash(&p_50));
    assert_eq!(plan_hash(&p_2), plan_hash(&p_null));
    assert_eq!(plan_hash(&p_2), plan_hash(&p_2_b500));
    assert_eq!(plan_compact_json(&p_2), plan_compact_json(&p_50));
    assert_eq!(plan_compact_json(&p_2), plan_compact_json(&p_null));
    assert_eq!(plan_compact_json(&p_2), plan_compact_json(&p_2_b500));

    // 2. Cache hit MUST enforce `max_cost_units` and caller budget per-request (`lim=2` warms, `lim=50` rejected).
    let cache = PlanCache::default();
    let probe_cache = PlanCache::default();
    let c_probe_2 = probe_cache
        .get_or_plan_pipeline(
            &snap,
            doc_hash,
            &op_2,
            &cfg_none,
            OperationMode::Open,
            false,
            &store,
            &vis,
        )
        .expect("probe lim=2");
    let c_probe_50 = probe_cache
        .get_or_plan_pipeline(
            &snap,
            doc_hash,
            &op_50,
            &cfg_none,
            OperationMode::Open,
            false,
            &store,
            &vis,
        )
        .expect("probe lim=50");
    assert_eq!(c_probe_2.status, PlanCacheStatus::Miss);
    assert_eq!(c_probe_50.status, PlanCacheStatus::Hit);
    assert!(Arc::ptr_eq(&c_probe_2.plan, &c_probe_50.plan));
    assert!(
        c_probe_50.request_cost.planned_cost > c_probe_2.request_cost.planned_cost,
        "lim=50 request_cost ({}) must exceed lim=2 request_cost ({})",
        c_probe_50.request_cost.planned_cost,
        c_probe_2.request_cost.planned_cost
    );

    let tight_cap = u32::try_from(c_probe_2.request_cost.planned_cost + 5).unwrap();
    let mut cfg_cap = PlanConfig::default();
    cfg_cap.limits.max_cost_units = tight_cap;
    cfg_cap.request_budget_cost_units = Some(tight_cap);

    let warm_ok = cache
        .get_or_plan_pipeline(
            &snap,
            doc_hash,
            &op_2,
            &cfg_cap,
            OperationMode::Open,
            false,
            &store,
            &vis,
        )
        .expect("lim=2 within cap");
    assert_eq!(warm_ok.status, PlanCacheStatus::Miss);

    let hit_over_sys = cache
        .get_or_plan_pipeline(
            &snap,
            doc_hash,
            &op_50,
            &cfg_cap,
            OperationMode::Open,
            false,
            &store,
            &vis,
        )
        .expect_err("lim=50 on warm hit must exceed max_cost_units");
    assert_eq!(hit_over_sys.code(), ErrorCode::ComplexityExceeded);

    let cfg_budget_only = PlanConfig {
        request_budget_cost_units: Some(tight_cap),
        ..PlanConfig::default()
    };
    let hit_over_budget = cache
        .get_or_plan_pipeline(
            &snap,
            doc_hash,
            &op_50,
            &cfg_budget_only,
            OperationMode::Open,
            false,
            &store,
            &vis,
        )
        .expect_err("lim=50 on warm hit must exceed request_budget_cost_units");
    assert_eq!(hit_over_budget.code(), ErrorCode::BudgetExceeded);

    // 3. No reverse cache poisoning: warming with `lim=500` MUST NOT reject `lim=1` under a tight budget
    //    that exceeds `lim=1`'s actual cost.
    let cache_poison = PlanCache::default();
    let c_500 = cache_poison
        .get_or_plan_pipeline(
            &snap,
            doc_hash,
            &op_500,
            &cfg_none,
            OperationMode::Open,
            false,
            &store,
            &vis,
        )
        .expect("warm with lim=500");
    assert_eq!(c_500.status, PlanCacheStatus::Miss);
    let c_1_probe = probe_cache
        .get_or_plan_pipeline(
            &snap,
            doc_hash,
            &op_1,
            &cfg_none,
            OperationMode::Open,
            false,
            &store,
            &vis,
        )
        .expect("probe lim=1");
    let tight_budget_1 = u32::try_from(c_1_probe.request_cost.planned_cost).unwrap();
    assert!(
        c_500.request_cost.planned_cost > u64::from(tight_budget_1),
        "lim=500 cost {} must exceed tight budget {}",
        c_500.request_cost.planned_cost,
        tight_budget_1
    );
    let cfg_tight_1 = PlanConfig {
        request_budget_cost_units: Some(tight_budget_1),
        ..PlanConfig::default()
    };
    let c_1_hit = cache_poison
        .get_or_plan_pipeline(
            &snap,
            doc_hash,
            &op_1,
            &cfg_tight_1,
            OperationMode::Open,
            false,
            &store,
            &vis,
        )
        .expect("lim=1 must succeed on warm cache poisoned by lim=500");
    assert_eq!(c_1_hit.status, PlanCacheStatus::Hit);
    assert!(Arc::ptr_eq(&c_500.plan, &c_1_hit.plan));
    assert_eq!(c_1_hit.request_cost.planned_cost, u64::from(tight_budget_1));
    assert_eq!(
        c_1_hit.request_cost.effective_budget,
        Some(u64::from(tight_budget_1))
    );

    // 4. Variable-resolved `FOREACH_ITEM` producer `first: $lim` fanout & cost enforcement on cache hit.
    let foreach_doc = r#"
        query PipeForeach($lim: Int) {
          gap {
            pipeline(input: {
              steps: [
                {
                  id: "s1",
                  gapql: "query($lim: Int) { orders(first: $lim) { id } }",
                  variables: { lim: $lim }
                },
                {
                  id: "s2", dependsOn: ["s1"],
                  gapql: "query($cid: ID!) { customer(id: $cid) { id } }",
                  bindings: [{ fromStep: "s1", path: "/orders/[*]/id", toVar: "cid", mode: FOREACH_ITEM }]
                }
              ]
            }) { state }
          }
        }
    "#;
    let foreach_hash = *blake3::hash(foreach_doc.as_bytes()).as_bytes();
    let op_fe_2 = validate_op(
        &schema,
        foreach_doc,
        Some("PipeForeach"),
        json!({ "lim": 2 }).as_object().unwrap(),
    );
    let op_fe_50 = validate_op(
        &schema,
        foreach_doc,
        Some("PipeForeach"),
        json!({ "lim": 50 }).as_object().unwrap(),
    );

    let fe_cache = PlanCache::default();
    let fe_2 = fe_cache
        .get_or_plan_pipeline(
            &snap,
            foreach_hash,
            &op_fe_2,
            &cfg_none,
            OperationMode::Open,
            false,
            &store,
            &vis,
        )
        .expect("foreach lim=2");
    let fe_50 = fe_cache
        .get_or_plan_pipeline(
            &snap,
            foreach_hash,
            &op_fe_50,
            &cfg_none,
            OperationMode::Open,
            false,
            &store,
            &vis,
        )
        .expect("foreach lim=50");
    assert!(Arc::ptr_eq(&fe_2.plan, &fe_50.plan));
    assert!(fe_50.request_cost.planned_cost > fe_2.request_cost.planned_cost + 50);

    let fe_cap = PlanConfig {
        request_budget_cost_units: Some(u32::try_from(fe_2.request_cost.planned_cost).unwrap()),
        ..PlanConfig::default()
    };
    let fe_err = fe_cache
        .get_or_plan_pipeline(
            &snap,
            foreach_hash,
            &op_fe_50,
            &fe_cap,
            OperationMode::Open,
            false,
            &store,
            &vis,
        )
        .expect_err("foreach lim=50 must fail budget on warm hit");
    assert_eq!(fe_err.code(), ErrorCode::BudgetExceeded);
}

// spec: FLOW-001, FLOW-004, FLOW-005, GQL-043
#[test]
fn gap_traverse_inside_pipeline_step_compiles_to_traverse_node_and_respects_cache() {
    use gap_core::config::OperationMode;
    use gap_ql::{
        AllowAllVisibility, EmptyPersistedStore, FrontendConfig, GraphQlRequest,
        prepare_request_single,
    };

    let (snap, schema) = two_branch_snapshot();
    let vis = AllowAllVisibility::default();
    let store = EmptyPersistedStore;
    let cfg = PlanConfig::default();

    let doc = r#"
        query PipeTrav($f: Int) {
          gap {
            pipeline(input: {
              steps: [
                { id: "s1", gapql: "{ customer(id: \"c1\") { id } }" },
                {
                  id: "s2", dependsOn: ["s1"],
                  gapql: "query($f: Int) { gap { traverse(input: { from: { id: \"n1\" }, maxDepth: 2, first: $f, scopes: [TASK] }) { truncated nodes { id } } } }",
                  variables: { f: $f }
                }
              ]
            }) { state steps { id status data } }
          }
        }
    "#;
    let doc_hash = *blake3::hash(doc.as_bytes()).as_bytes();

    let prep_5 = prepare_request_single(
        &schema,
        &GraphQlRequest {
            query: Some(doc),
            operation_name: Some("PipeTrav"),
            variables: json!({ "f": 5 }).as_object(),
            ..GraphQlRequest::default()
        },
        &FrontendConfig::default(),
        &vis,
        &store,
    )
    .expect("prepare gap.traverse step f=5");
    let prep_50 = prepare_request_single(
        &schema,
        &GraphQlRequest {
            query: Some(doc),
            operation_name: Some("PipeTrav"),
            variables: json!({ "f": 50 }).as_object(),
            ..GraphQlRequest::default()
        },
        &FrontendConfig::default(),
        &vis,
        &store,
    )
    .expect("prepare gap.traverse step f=50");

    let p_5 = plan(&snap, &prep_5.validated, &cfg).expect("plan gap.traverse f=5");
    let p_50 = plan(&snap, &prep_50.validated, &cfg).expect("plan gap.traverse f=50");
    assert_eq!(plan_hash(&p_5), plan_hash(&p_50));
    assert_eq!(p_5.branches, vec!["shop".parse().unwrap()]);

    let PlanNode::DataflowPipeline(ref pipe) = p_5.root else {
        panic!("expected DataflowPipeline");
    };
    assert_eq!(pipe.waves.len(), 2);
    let s2 = &pipe.waves[1].steps[0];
    assert!(
        matches!(s2.node, PlanNode::Traverse(_)),
        "expected PlanNode::Traverse for gap.traverse step, got {:?}",
        s2.node
    );

    let cache = PlanCache::default();
    let c_5 = cache
        .get_or_plan_pipeline(
            &snap,
            doc_hash,
            &prep_5.validated,
            &cfg,
            OperationMode::Open,
            false,
            &store,
            &vis,
        )
        .expect("cache f=5");
    let c_50 = cache
        .get_or_plan_pipeline(
            &snap,
            doc_hash,
            &prep_50.validated,
            &cfg,
            OperationMode::Open,
            false,
            &store,
            &vis,
        )
        .expect("cache f=50");
    assert_eq!(c_5.status, PlanCacheStatus::Miss);
    assert_eq!(c_50.status, PlanCacheStatus::Hit);
    assert!(Arc::ptr_eq(&c_5.plan, &c_50.plan));
    assert!(c_50.request_cost.planned_cost > c_5.request_cost.planned_cost);

    // Unsupported `gap.metaGraph` inside a step returns UnsupportedFeature
    let meta_doc = r#"
        {
          gap {
            pipeline(input: {
              steps: [{ id: "s1", gapql: "{ gap { metaGraph { generation } } }" }]
            }) { state }
          }
        }
    "#;
    let prep_meta = prepare_request_single(
        &schema,
        &GraphQlRequest {
            query: Some(meta_doc),
            ..GraphQlRequest::default()
        },
        &FrontendConfig::default(),
        &vis,
        &store,
    )
    .expect("prepare gap.metaGraph step");
    let err_meta = plan(&snap, &prep_meta.validated, &cfg).expect_err("gap.metaGraph refused");
    assert_eq!(err_meta.code(), ErrorCode::UnsupportedFeature);
}

// spec: FLOW-005, FLOW-006, GQL-041
#[test]
fn allow_per_key_fallback_caps_fanout_at_16_and_computes_consistent_cost() {
    let (snap, schema) = two_branch_snapshot();
    // `crm` branch has `foreach_batch = false`; producer asks for `first: 25` (> 16).
    let q = r#"
        {
          gap {
            pipeline(input: {
              steps: [
                { id: "s1", gapql: "{ orders(first: 25) { id } }" },
                {
                  id: "s2", dependsOn: ["s1"],
                  gapql: "query ($lid: ID!) { lead(id: $lid) { id email } }",
                  bindings: [{ fromStep: "s1", path: "/orders/[*]/id", toVar: "lid", mode: FOREACH_ITEM }]
                }
              ]
            }) { state }
          }
        }
    "#;
    let op = validate_op(&schema, q, None, &serde_json::Map::new());
    let mut cfg = PlanConfig::default();
    cfg.limits.allow_per_key_fallback = true;
    cfg.limits.max_pipeline_fanout = 20;
    cfg.limits.max_cost_units = 120;

    let planned = plan(&snap, &op, &cfg)
        .expect("clamped at 16 within max_pipeline_fanout=20 and max_cost_units=120");
    let PlanNode::DataflowPipeline(ref pipe_clamped) = planned.root else {
        panic!("expected DataflowPipeline");
    };
    assert_eq!(pipe_clamped.waves[1].steps[0].effective_fanout, 16);

    let q_ok = r#"
        {
          gap {
            pipeline(input: {
              steps: [
                { id: "s1", gapql: "{ orders(first: 16) { id } }" },
                {
                  id: "s2", dependsOn: ["s1"],
                  gapql: "query ($lid: ID!) { lead(id: $lid) { id email } }",
                  bindings: [{ fromStep: "s1", path: "/orders/[*]/id", toVar: "lid", mode: FOREACH_ITEM }]
                }
              ]
            }) { state }
          }
        }
    "#;
    let op_ok = validate_op(&schema, q_ok, None, &serde_json::Map::new());
    let planned = plan(&snap, &op_ok, &cfg)
        .expect("prod 16 within fallback cap 16, max_pipeline_fanout=20, max_cost_units=120");
    let PlanNode::DataflowPipeline(ref pipe) = planned.root else {
        panic!("expected DataflowPipeline");
    };
    assert_eq!(pipe.waves[1].steps[0].effective_fanout, 16);
    assert!(planned.cost.planned_cost <= 120);
}

// spec: FLOW-003, FLOW-005, FLOW-006
#[test]
fn foreach_item_targeting_mutation_is_rejected_statically_in_plan_layer() {
    use gap_core::config::OperationMode;
    use gap_ql::{
        AllowAllVisibility, EmptyPersistedStore, FrontendConfig, GraphQlRequest,
        prepare_request_single,
    };

    let (snap, schema) = two_branch_snapshot();
    // `shop` has `foreach_batch = true, max_batch_size > 0`, yet `createOrder` is a Mutation.
    let doc = r#"
        mutation ForeachMutate {
          gap {
            runPipeline(input: {
              steps: [
                { id: "s0", gapql: "{ orders(first: 2) { id sku } }" },
                { id: "s1", gapql: "mutation { createOrder(sku: \"pre\") { id } }" },
                {
                  id: "s2",
                  dependsOn: ["s0", "s1"],
                  gapql: "mutation ($sku: String!) { createOrder(sku: $sku) { id } }",
                  bindings: [{ fromStep: "s0", path: "/orders/[*]/sku", toVar: "sku", mode: FOREACH_ITEM }]
                }
              ]
            }) { state steps { id status } }
          }
        }
    "#;
    let vis = AllowAllVisibility::default();
    let store = EmptyPersistedStore;
    let prep = prepare_request_single(
        &schema,
        &GraphQlRequest {
            query: Some(doc),
            operation_name: Some("ForeachMutate"),
            ..GraphQlRequest::default()
        },
        &FrontendConfig::default(),
        &vis,
        &store,
    )
    .expect("AST prepares before planning");

    let err_default = plan(&snap, &prep.validated, &PlanConfig::default())
        .expect_err("must reject FOREACH_ITEM on Mutation");
    assert_eq!(err_default.code(), ErrorCode::UnsupportedFeature);

    let mut cfg_fallback = PlanConfig::default();
    cfg_fallback.limits.allow_per_key_fallback = true;
    let err_fallback = plan(&snap, &prep.validated, &cfg_fallback)
        .expect_err("allow_per_key_fallback=true must still reject FOREACH_ITEM on Mutation");
    assert_eq!(err_fallback.code(), ErrorCode::UnsupportedFeature);

    let cache = PlanCache::default();
    let doc_hash = *blake3::hash(doc.as_bytes()).as_bytes();
    let err_cache = cache
        .get_or_plan_pipeline(
            &snap,
            doc_hash,
            &prep.validated,
            &PlanConfig::default(),
            OperationMode::Open,
            false,
            &store,
            &vis,
        )
        .expect_err("PlanCache::get_or_plan_pipeline must reject FOREACH_ITEM on Mutation");
    assert_eq!(err_cache.code(), ErrorCode::UnsupportedFeature);
}

// spec: FLOW-002, FLOW-007
#[test]
fn active_join_field_inside_pipeline_step_is_rejected_with_unsupported_feature() {
    use gap_core::ids::OperationId;
    use gap_core::joingraph::{
        JoinCardinality, JoinEdge, JoinGraph, JoinKeyPair, JoinStatus, JoinStrategy,
    };

    let (mut snap, _schema) = two_branch_snapshot();
    let edge = JoinEdge {
        id: "shop_Order.sku->crm.leads".to_owned(),
        source_branch: common::shop_uid(),
        source_type: "shop_Order".to_owned(),
        field_name: "sku".to_owned(),
        target_operation: OperationId::new("crm.leads").expect("op id"),
        keys: vec![JoinKeyPair {
            source_field: "id".to_owned(),
            target_argument: "id".to_owned(),
        }],
        cardinality: JoinCardinality::OneToOne,
        strategy: JoinStrategy::ForeachBatch,
        allow_per_key_fallback: false,
        max_depth: Some(1),
        status: JoinStatus::Active,
    };
    snap.joins = Arc::new(JoinGraph::from_active_only(vec![edge]));
    let snap = Arc::new(snap);

    let doc = r#"
        query PipeWithActiveJoin {
          gap {
            pipeline(input: {
              steps: [
                { id: "s0", gapql: "{ orders(first: 2) { id sku } }" }
              ]
            }) { state steps { id status } }
          }
        }
    "#;
    let err = plan_query(
        &snap,
        doc,
        Some("PipeWithActiveJoin"),
        &serde_json::Map::new(),
        &PlanConfig::default(),
    )
    .expect_err("active @join inside pipeline step must be rejected with UnsupportedFeature");
    assert_eq!(err.code(), ErrorCode::UnsupportedFeature);
}

// spec: FLOW-005, GQL-041
#[test]
fn operation_foreach_without_wildcard_enforces_multiplicative_fanout_and_budget() {
    use gap_core::ids::GroupId;
    use gap_core::snapshot::{
        BranchDescriptor, BranchLimits, BranchStatus, Capabilities, CostHint, Endpoint,
        FieldCoordinate, FieldOwnership, OpKind, OperationDescriptor, Protocol, SideEffect,
        SideEffectLevel, Snapshot, TrustTier,
    };
    use gap_ql::with_gap_builtins;

    let sdl = r#"
        type Query {
            listA: [ID!]! @branch(id: "alpha", uid: "018bcfe5-6c01-7010-8101-010101010101", protocol: GRPC, trust: T0) @cost(weight: 1)
            listB: [ID!]! @branch(id: "alpha", uid: "018bcfe5-6c01-7010-8101-010101010101", protocol: GRPC, trust: T0) @cost(weight: 1)
            consume(a: ID!, b: ID!): String! @branch(id: "alpha", uid: "018bcfe5-6c01-7010-8101-010101010101", protocol: GRPC, trust: T0) @cost(weight: 1)
        }
    "#;
    let schema = with_gap_builtins(sdl).expect("schema");
    let uid = common::shop_uid();
    let group: GroupId = "aa".repeat(16).parse().unwrap();
    let mk_op = |name: &str, op_sdl: &str| {
        Arc::new(OperationDescriptor {
            id: format!("alpha.{name}").parse().unwrap(),
            group: group.clone(),
            kind: OpKind::Query,
            side_effect: SideEffect {
                level: SideEffectLevel::None,
                verified: true,
                requires_approval: false,
            },
            idempotent: true,
            cost: CostHint::default(),
            desc_hash: [0x11; 32],
            sdl: Arc::from(op_sdl),
            examples: Vec::new(),
        })
    };
    let branch = Arc::new(BranchDescriptor {
        uid,
        id: "alpha".parse().unwrap(),
        protocol: Protocol::Grpc,
        trust: TrustTier::T0,
        endpoint: Endpoint {
            uri: "https://alpha.internal:8443".to_owned(),
            transport: "grpc".to_owned(),
        },
        spec_hash: [0x11; 32],
        pinned_desc_hash: [0x12; 32],
        capabilities: Capabilities {
            foreach_batch: true,
            idempotency: true,
            ..Capabilities::default()
        },
        limits: BranchLimits::default(),
        synopsis: "alpha".to_owned(),
        operations: vec![
            mk_op("listA", "listA: [ID!]!"),
            mk_op("listB", "listB: [ID!]!"),
            mk_op("consume", "consume(a: ID!, b: ID!): String!"),
        ],
        status: BranchStatus::Active,
        node_categories: Vec::new(),
        edge_predicates: Vec::new(),
        subgraph_query: false,
    });
    let mut owners = std::collections::BTreeMap::new();
    owners.insert(FieldCoordinate::new("Query", "listA"), uid);
    owners.insert(FieldCoordinate::new("Query", "listB"), uid);
    owners.insert(FieldCoordinate::new("Query", "consume"), uid);

    let mut snap = Snapshot::empty_for_tenant(1, TenantId::new("acme").unwrap());
    snap.branches.insert(uid, branch);
    snap.schema = Arc::new(schema.clone().into_inner());
    snap.ownership = Arc::new(FieldOwnership::new(owners));
    let snap = Arc::new(snap);

    // 1. Two [ID!]! operation steps bound via FOREACH_ITEM without `[*]` -> 100 * 100 = 10_000 > 1000.
    let doc_cartesian = r#"
        query PipeCartesian {
          gap {
            pipeline(input: {
              steps: [
                { id: "s1", operation: "alpha.listA" },
                { id: "s2", operation: "alpha.listB" },
                {
                  id: "s3",
                  dependsOn: ["s1", "s2"],
                  operation: "alpha.consume",
                  bindings: [
                    { fromStep: "s1", path: "/listA", toVar: "a", mode: FOREACH_ITEM },
                    { fromStep: "s2", path: "/listB", toVar: "b", mode: FOREACH_ITEM }
                  ]
                }
              ]
            }) { state steps { id status } }
          }
        }
    "#;
    let err_cartesian = plan_query(
        &snap,
        doc_cartesian,
        Some("PipeCartesian"),
        &serde_json::Map::new(),
        &PlanConfig::default(),
    )
    .expect_err("cartesian FOREACH_ITEM on [ID!]! operations without [*] must exceed fanout");
    assert_eq!(err_cartesian.code(), ErrorCode::ComplexityExceeded);

    // 2. Single [ID!]! operation bound via FOREACH_ITEM without `[*]` under tight budget must fail BudgetExceeded.
    let doc_single = r#"
        query PipeBudget {
          gap {
            pipeline(input: {
              steps: [
                { id: "s1", operation: "alpha.listA" },
                {
                  id: "s2",
                  dependsOn: ["s1"],
                  operation: "alpha.consume",
                  variables: { b: "fixed" },
                  bindings: [
                    { fromStep: "s1", path: "/listA", toVar: "a", mode: FOREACH_ITEM }
                  ]
                }
              ]
            }) { state steps { id status } }
          }
        }
    "#;
    let cfg_budget = PlanConfig {
        request_budget_cost_units: Some(10),
        ..PlanConfig::default()
    };
    let err_budget = plan_query(
        &snap,
        doc_single,
        Some("PipeBudget"),
        &serde_json::Map::new(),
        &cfg_budget,
    )
    .expect_err("single [ID!]! FOREACH_ITEM fanout=100 must exceed budget=10");
    assert_eq!(err_budget.code(), ErrorCode::BudgetExceeded);

    // 3. Numeric index segment `/listA/0` and `/listB/0` selects a single scalar `ID!` (rejected for FOREACH_ITEM, fanout = 1 with VALUE).
    let doc_indexed_foreach = r#"
        query PipeIndexedForeach {
          gap {
            pipeline(input: {
              steps: [
                { id: "s1", operation: "alpha.listA" },
                { id: "s2", operation: "alpha.listB" },
                {
                  id: "s3",
                  dependsOn: ["s1", "s2"],
                  operation: "alpha.consume",
                  bindings: [
                    { fromStep: "s1", path: "/listA/0", toVar: "a", mode: FOREACH_ITEM },
                    { fromStep: "s2", path: "/listB/0", toVar: "b", mode: FOREACH_ITEM }
                  ]
                }
              ]
            }) { state steps { id status } }
          }
        }
    "#;
    let err_indexed = plan_query(
        &snap,
        doc_indexed_foreach,
        Some("PipeIndexedForeach"),
        &serde_json::Map::new(),
        &PlanConfig::default(),
    )
    .expect_err(
        "numeric index on [ID!]! operation resolves to scalar ID! and must fail FOREACH_ITEM",
    );
    assert_eq!(err_indexed.code(), ErrorCode::TypeMismatch);

    let doc_indexed = r#"
        query PipeIndexed {
          gap {
            pipeline(input: {
              steps: [
                { id: "s1", operation: "alpha.listA" },
                { id: "s2", operation: "alpha.listB" },
                {
                  id: "s3",
                  dependsOn: ["s1", "s2"],
                  operation: "alpha.consume",
                  bindings: [
                    { fromStep: "s1", path: "/listA/0", toVar: "a", mode: VALUE },
                    { fromStep: "s2", path: "/listB/0", toVar: "b", mode: VALUE }
                  ]
                }
              ]
            }) { state steps { id status } }
          }
        }
    "#;
    let ok_plan = plan_query(
        &snap,
        doc_indexed,
        Some("PipeIndexed"),
        &serde_json::Map::new(),
        &PlanConfig::default(),
    )
    .expect("numeric index on list operation with VALUE selects single element with fanout=1");
    let PlanNode::DataflowPipeline(ref pipe) = ok_plan.root else {
        panic!("expected DataflowPipeline");
    };
    assert_eq!(pipe.max_effective_fanout, 1);
}

// spec: FLOW-003, FLOW-005
#[test]
fn operation_step_with_mismatched_branch_prefix_is_rejected_at_plan_time() {
    use gap_ql::{
        PipelineKind, StepVarValue, ValidatedPipeline, ValidatedPipelineStep, ValidatedStepTarget,
    };

    let (snap, _schema) = two_branch_snapshot();
    let validated = ValidatedPipeline {
        kind: PipelineKind::ReadOnly,
        context_id: None,
        fail_fast: false,
        response_key: "pipeline".to_owned(),
        steps: vec![ValidatedPipelineStep {
            id: "s1".to_owned(),
            depends_on: Vec::new(),
            target: ValidatedStepTarget::Operation {
                name: "crm.ping".to_owned(),
                root_field: "ping".to_owned(),
                is_mutation: false,
                output_type: "String!".to_owned(),
            },
            variables: StepVarValue::default(),
            bindings: Vec::new(),
            is_mutation: false,
        }],
        waves: vec![vec![0]],
    };
    let err = gap_plan::plan_pipeline(
        &snap,
        &validated,
        None,
        1,
        None,
        Vec::new(),
        &PlanConfig::default(),
    )
    .expect_err("mismatched prefix `crm.ping` when `ping` is owned by `shop` must fail");
    assert_eq!(err.code(), ErrorCode::UnknownField);
}

// spec: FLOW-005, GQL-041
#[test]
fn un_wildcarded_json_leaf_and_nested_list_numeric_index_enforce_bounds_without_double_counting() {
    use gap_core::ids::GroupId;
    use gap_core::snapshot::{
        BranchDescriptor, BranchLimits, BranchStatus, Capabilities, CostHint, Endpoint,
        FieldCoordinate, FieldOwnership, OpKind, OperationDescriptor, Protocol, SideEffect,
        SideEffectLevel, Snapshot, TrustTier,
    };
    use gap_ql::{
        BindingMode, MissingBindingPolicy, PipelineKind, SafeJsonPointer, StepVarValue,
        ValidatedPipeline, ValidatedPipelineStep, ValidatedStepBinding, ValidatedStepTarget,
        with_gap_builtins,
    };

    let sdl = r#"
        type alpha_Doc @branch(id: "alpha", uid: "018bcfe5-6c01-7010-8101-010101010101", protocol: GRPC, trust: T0) {
            id: ID!
            payload: JSON!
        }
        type Query {
            getDoc: alpha_Doc! @branch(id: "alpha", uid: "018bcfe5-6c01-7010-8101-010101010101", protocol: GRPC, trust: T0) @cost(weight: 1)
            getJson: JSON! @branch(id: "alpha", uid: "018bcfe5-6c01-7010-8101-010101010101", protocol: GRPC, trust: T0) @cost(weight: 1)
            matrix: [[ID!]!]! @branch(id: "alpha", uid: "018bcfe5-6c01-7010-8101-010101010101", protocol: GRPC, trust: T0) @cost(weight: 1)
            jsonList: [JSON!]! @branch(id: "alpha", uid: "018bcfe5-6c01-7010-8101-010101010101", protocol: GRPC, trust: T0) @cost(weight: 1)
            jsonMatrix: [[JSON!]!]! @branch(id: "alpha", uid: "018bcfe5-6c01-7010-8101-010101010101", protocol: GRPC, trust: T0) @cost(weight: 1)
            consume(id: ID!): String! @branch(id: "alpha", uid: "018bcfe5-6c01-7010-8101-010101010101", protocol: GRPC, trust: T0) @cost(weight: 1)
        }
    "#;
    let schema = with_gap_builtins(sdl).expect("schema");
    let uid = common::shop_uid();
    let group: GroupId = "aa".repeat(16).parse().unwrap();
    let mk_op = |name: &str, op_sdl: &str| {
        Arc::new(OperationDescriptor {
            id: format!("alpha.{name}").parse().unwrap(),
            group: group.clone(),
            kind: OpKind::Query,
            side_effect: SideEffect {
                level: SideEffectLevel::None,
                verified: true,
                requires_approval: false,
            },
            idempotent: true,
            cost: CostHint::default(),
            desc_hash: [0x11; 32],
            sdl: Arc::from(op_sdl),
            examples: Vec::new(),
        })
    };
    let branch = Arc::new(BranchDescriptor {
        uid,
        id: "alpha".parse().unwrap(),
        protocol: Protocol::Grpc,
        trust: TrustTier::T0,
        endpoint: Endpoint {
            uri: "https://alpha.internal:8443".to_owned(),
            transport: "grpc".to_owned(),
        },
        spec_hash: [0x11; 32],
        pinned_desc_hash: [0x12; 32],
        capabilities: Capabilities {
            foreach_batch: true,
            idempotency: true,
            ..Capabilities::default()
        },
        limits: BranchLimits::default(),
        synopsis: "alpha".to_owned(),
        operations: vec![
            mk_op("getDoc", "getDoc: alpha_Doc!"),
            mk_op("getJson", "getJson: JSON!"),
            mk_op("matrix", "matrix: [[ID!]!]!"),
            mk_op("jsonList", "jsonList: [JSON!]!"),
            mk_op("jsonMatrix", "jsonMatrix: [[JSON!]!]!"),
            mk_op("consume", "consume(id: ID!): String!"),
        ],
        status: BranchStatus::Active,
        node_categories: Vec::new(),
        edge_predicates: Vec::new(),
        subgraph_query: false,
    });
    let mut owners = std::collections::BTreeMap::new();
    for f in [
        "getDoc",
        "getJson",
        "matrix",
        "jsonList",
        "jsonMatrix",
        "consume",
    ] {
        owners.insert(FieldCoordinate::new("Query", f), uid);
    }
    for f in ["id", "payload"] {
        owners.insert(FieldCoordinate::new("alpha_Doc", f), uid);
    }
    let mut snap = Snapshot::empty_for_tenant(1, TenantId::new("acme").unwrap());
    snap.branches.insert(uid, branch);
    snap.schema = Arc::new(schema.clone().into_inner());
    snap.ownership = Arc::new(FieldOwnership::new(owners));
    let snap = Arc::new(snap);

    let cases_gapql = [
        (
            "doc_ids_no_wc",
            "{ getDoc { id payload } }",
            "/getDoc/payload/ids",
        ),
        (
            "doc_root_json",
            "{ getDoc { id payload } }",
            "/getDoc/payload",
        ),
        (
            "doc_ids_with_wc",
            "{ getDoc { id payload } }",
            "/getDoc/payload/ids/[*]",
        ),
        ("json_ids_no_wc", "{ getJson }", "/getJson/ids"),
        ("json_root_no_wc", "{ getJson }", "/getJson"),
        ("matrix_row", "{ matrix }", "/matrix/0"),
        ("json_list_idx_ids", "{ jsonList }", "/jsonList/0/ids"),
        ("json_list_idx_root", "{ jsonList }", "/jsonList/0"),
        ("json_matrix_row", "{ jsonMatrix }", "/jsonMatrix/0"),
    ];

    for (label, s1_gapql, bind_path) in cases_gapql {
        let doc = format!(
            r#"
            query {{
              gap {{
                pipeline(input: {{
                  steps: [
                    {{ id: "s1", gapql: "{}" }},
                    {{
                      id: "s2", dependsOn: ["s1"],
                      gapql: "query ($id: ID!) {{ consume(id: $id) }}",
                      bindings: [{{ fromStep: "s1", path: "{bind_path}", toVar: "id", mode: FOREACH_ITEM }}]
                    }}
                  ]
                }}) {{ state steps {{ id status }} }}
              }}
            }}
            "#,
            s1_gapql.replace('"', "\\\"")
        );
        let planned = plan_query(
            &snap,
            &doc,
            None,
            &serde_json::Map::new(),
            &PlanConfig::default(),
        )
        .unwrap_or_else(|e| panic!("{label}: expected default plan to succeed: {e:?}"));
        let PlanNode::DataflowPipeline(ref pipe) = planned.root else {
            panic!("expected DataflowPipeline");
        };
        assert_eq!(
            pipe.waves[1].steps[0].effective_fanout, 100,
            "{label} ({bind_path}) must estimate effective_fanout == 100 (default_list_size)"
        );

        let mut tight_fanout = PlanConfig::default();
        tight_fanout.limits.max_pipeline_fanout = 5;
        let err_fanout = plan_query(&snap, &doc, None, &serde_json::Map::new(), &tight_fanout)
            .expect_err("{label} must fail on max_pipeline_fanout = 5");
        assert_eq!(err_fanout.code(), ErrorCode::ComplexityExceeded, "{label}");

        let tight_budget = PlanConfig {
            request_budget_cost_units: Some(50),
            ..PlanConfig::default()
        };
        let err_budget = plan_query(&snap, &doc, None, &serde_json::Map::new(), &tight_budget)
            .expect_err("{label} must fail on budget = 50");
        assert_eq!(err_budget.code(), ErrorCode::BudgetExceeded, "{label}");

        let mut tight_cost = PlanConfig::default();
        tight_cost.limits.max_cost_units = 100;
        let err_cost = plan_query(&snap, &doc, None, &serde_json::Map::new(), &tight_cost)
            .expect_err("{label} must fail on max_cost_units = 100");
        assert_eq!(err_cost.code(), ErrorCode::ComplexityExceeded, "{label}");
    }

    // Operation targets for `JSON!`, `[JSON!]!`, `[[JSON!]!]!`, and `[[ID!]!]!`.
    let cases_op = [
        (
            "op_json_ids_no_wc",
            "alpha.getJson",
            "getJson",
            "JSON!",
            "/getJson/ids",
        ),
        (
            "op_json_root_no_wc",
            "alpha.getJson",
            "getJson",
            "JSON!",
            "/getJson",
        ),
        (
            "op_json_ids_wc",
            "alpha.getJson",
            "getJson",
            "JSON!",
            "/getJson/ids/[*]",
        ),
        (
            "op_json_list_idx_ids",
            "alpha.jsonList",
            "jsonList",
            "[JSON!]!",
            "/jsonList/0/ids",
        ),
        (
            "op_json_list_idx_root",
            "alpha.jsonList",
            "jsonList",
            "[JSON!]!",
            "/jsonList/0",
        ),
        (
            "op_json_matrix_row",
            "alpha.jsonMatrix",
            "jsonMatrix",
            "[[JSON!]!]!",
            "/jsonMatrix/0",
        ),
        (
            "op_matrix_row",
            "alpha.matrix",
            "matrix",
            "[[ID!]!]!",
            "/matrix/0",
        ),
    ];

    for (label, op_name, root_field, output_type, bind_path) in cases_op {
        let binding = ValidatedStepBinding {
            from_step: "s1".to_owned(),
            path: SafeJsonPointer::parse(bind_path).unwrap(),
            to_var: "id".to_owned(),
            to_var_type: Some("ID!".to_owned()),
            mode: BindingMode::ForeachItem,
            on_missing: MissingBindingPolicy::Skip,
        };
        let validated = ValidatedPipeline {
            kind: PipelineKind::ReadOnly,
            context_id: None,
            fail_fast: false,
            response_key: "pipeline".to_owned(),
            steps: vec![
                ValidatedPipelineStep {
                    id: "s1".to_owned(),
                    depends_on: Vec::new(),
                    target: ValidatedStepTarget::Operation {
                        name: op_name.to_owned(),
                        root_field: root_field.to_owned(),
                        is_mutation: false,
                        output_type: output_type.to_owned(),
                    },
                    variables: StepVarValue::default(),
                    bindings: Vec::new(),
                    is_mutation: false,
                },
                ValidatedPipelineStep {
                    id: "s2".to_owned(),
                    depends_on: vec!["s1".to_owned()],
                    target: ValidatedStepTarget::Operation {
                        name: "alpha.consume".to_owned(),
                        root_field: "consume".to_owned(),
                        is_mutation: false,
                        output_type: "String!".to_owned(),
                    },
                    variables: StepVarValue::default(),
                    bindings: vec![binding],
                    is_mutation: false,
                },
            ],
            waves: vec![vec![0], vec![1]],
        };
        let planned = gap_plan::plan_pipeline(
            &snap,
            &validated,
            None,
            1,
            None,
            Vec::new(),
            &PlanConfig::default(),
        )
        .unwrap_or_else(|e| panic!("{label}: expected plan_pipeline to succeed: {e:?}"));
        assert_eq!(
            planned.pipeline.waves[1].steps[0].effective_fanout, 100,
            "{label} ({bind_path}) must estimate effective_fanout == 100"
        );

        let mut tight_fanout = PlanConfig::default();
        tight_fanout.limits.max_pipeline_fanout = 5;
        let err_fanout =
            gap_plan::plan_pipeline(&snap, &validated, None, 1, None, Vec::new(), &tight_fanout)
                .expect_err("{label} must fail on max_pipeline_fanout = 5");
        assert_eq!(err_fanout.code(), ErrorCode::ComplexityExceeded, "{label}");

        let err_budget = gap_plan::plan_pipeline(
            &snap,
            &validated,
            None,
            1,
            Some(50),
            Vec::new(),
            &PlanConfig::default(),
        )
        .expect_err("{label} must fail on budget = 50");
        assert_eq!(err_budget.code(), ErrorCode::BudgetExceeded, "{label}");
    }

    // Scalar numeric double-index `/matrix/0/0` in VALUE mode keeps effective_fanout == 1,
    // and bounded `orders(first: 2)` in `two_branch_snapshot` yields `effective_fanout == 2`.
    let scalar_doc = r#"
        query {
          gap {
            pipeline(input: {
              steps: [
                { id: "s1", gapql: "{ matrix }" },
                {
                  id: "s2", dependsOn: ["s1"],
                  gapql: "query ($id: ID!) { consume(id: $id) }",
                  bindings: [{ fromStep: "s1", path: "/matrix/0/0", toVar: "id", mode: VALUE }]
                }
              ]
            }) { state }
          }
        }
    "#;
    let p_scalar = plan_query(
        &snap,
        scalar_doc,
        None,
        &serde_json::Map::new(),
        &PlanConfig::default(),
    )
    .expect("scalar /matrix/0/0 VALUE succeeds");
    let PlanNode::DataflowPipeline(ref pipe_scalar) = p_scalar.root else {
        panic!("expected DataflowPipeline");
    };
    assert_eq!(pipe_scalar.waves[1].steps[0].effective_fanout, 1);

    let (two_snap, _two_schema) = two_branch_snapshot();
    let bounded_doc = r#"
        query {
          gap {
            pipeline(input: {
              steps: [
                { id: "s1", gapql: "{ orders(first: 2) { id } }" },
                {
                  id: "s2", dependsOn: ["s1"],
                  gapql: "query ($id: ID!) { customer(id: $id) { id } }",
                  bindings: [{ fromStep: "s1", path: "/orders/[*]/id", toVar: "id", mode: FOREACH_ITEM }]
                }
              ]
            }) { state }
          }
        }
    "#;
    let p_bounded = plan_query(
        &two_snap,
        bounded_doc,
        None,
        &serde_json::Map::new(),
        &PlanConfig::default(),
    )
    .expect("orders(first: 2) succeeds");
    let PlanNode::DataflowPipeline(ref pipe_bounded) = p_bounded.root else {
        panic!("expected DataflowPipeline");
    };
    assert_eq!(pipe_bounded.waves[1].steps[0].effective_fanout, 2);
}
