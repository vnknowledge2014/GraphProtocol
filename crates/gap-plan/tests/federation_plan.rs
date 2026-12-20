//! Integration tests for federated cross-node join planning, `gap.peer.subgraph_query`
//! coalescing, `FED-005` `T2` cross-trust exclusion, `FED-007` `foreach` batch ceilings,
//! `FED-009` cost budgets, and `INV-01`/`INV-02` plan cache pinning (`FED-005`, `FED-007`,
//! `FED-009`, `FED-012`, `INV-01`, `INV-02`, `INV-06`, `INV-08`, `INV-18`, `RUN-005`,
//! `RUN-013`, `RUN-014`, `RUN-020`, `RUN-027`).
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::Arc;

use gap_core::error::ErrorCode;
use gap_core::ids::{BranchId, BranchUid, GroupId, OperationId};
use gap_core::joingraph::{
    JoinCardinality, JoinEdge, JoinGraph, JoinKeyPair, JoinStatus, JoinStrategy,
};
use gap_core::snapshot::{
    BranchDescriptor, BranchLimits, BranchStatus, Capabilities, CostHint, Endpoint, OpKind,
    OperationDescriptor, Protocol, SideEffect, SideEffectLevel, Snapshot, TrustTier,
};
use gap_plan::join::JoinFieldPlanRequest;
use gap_plan::pushdown::RequestedPushdown;
use gap_plan::{
    ArgValue, FederatedPlanLimits, Fetch, PeerBranchMeta, PeerCapabilityIndex, PlanCache,
    PlanCacheConfig, PlanCacheStatus, PlanConfig, PlanNode, Pushdown, SUBGRAPH_QUERY_OPERATION,
    SelectionDirective, SelectionField, compute_federated_remaining_cost, expected_upstream_calls,
    plan_compact_json, plan_federated_joins, plan_hash,
};
use gap_ql::CostEstimate;

fn make_branch(
    slug: &str,
    trust: TrustTier,
    status: BranchStatus,
    max_batch: u32,
    op_name: &str,
    cost_weight: u32,
    spec_byte: u8,
) -> Arc<BranchDescriptor> {
    let uid = BranchUid::new_v7();
    let branch_id: BranchId = slug.parse().expect("branch");
    let op_id: OperationId = format!("{slug}.{op_name}").parse().expect("op");
    Arc::new(BranchDescriptor {
        uid,
        id: branch_id,
        protocol: Protocol::Custom,
        trust,
        endpoint: Endpoint {
            uri: format!("http://127.0.0.1:9200/{slug}"),
            transport: "http".to_owned(),
        },
        spec_hash: [spec_byte; 32],
        pinned_desc_hash: [spec_byte; 32],
        capabilities: Capabilities {
            foreach_batch: max_batch > 0,
            ..Capabilities::default()
        },
        limits: BranchLimits {
            max_batch_size: max_batch,
            ..BranchLimits::default()
        },
        synopsis: String::new(),
        operations: vec![Arc::new(OperationDescriptor {
            id: op_id,
            group: GroupId::from_bytes([1u8; 16]),
            kind: OpKind::Query,
            side_effect: SideEffect {
                level: SideEffectLevel::None,
                verified: true,
                requires_approval: false,
            },
            idempotent: true,
            cost: CostHint {
                weight: cost_weight,
                default_list_size: Some(10),
                per_key_weight: 1,
            },
            desc_hash: [spec_byte; 32],
            sdl: Arc::from("field: String"),
            examples: Vec::new(),
        })],
        status,
        node_categories: Vec::new(),
        edge_predicates: Vec::new(),
        subgraph_query: false,
    })
}

fn hex_byte(b: u8) -> String {
    format!("{b:02x}").repeat(32)
}

fn active_edge(
    id: &str,
    src_uid: BranchUid,
    src_type: &str,
    field: &str,
    target_op: &str,
) -> JoinEdge {
    JoinEdge {
        id: id.to_owned(),
        source_branch: src_uid,
        source_type: src_type.to_owned(),
        field_name: field.to_owned(),
        target_operation: target_op.parse().expect("op"),
        keys: vec![JoinKeyPair {
            source_field: "id".to_owned(),
            target_argument: "customer_id".to_owned(),
        }],
        cardinality: JoinCardinality::OneToMany,
        strategy: JoinStrategy::ForeachBatch,
        allow_per_key_fallback: false,
        max_depth: None,
        status: JoinStatus::Active,
    }
}

fn base_lhs_fetch(branch: &BranchDescriptor, op_name: &str) -> Fetch {
    Fetch {
        branch: branch.id.clone(),
        branch_uid: branch.uid,
        operation: op_name.to_owned(),
        arguments: BTreeMap::new(),
        selection: vec![SelectionField::leaf("id")],
        response_key: op_name.to_owned(),
        directives: Vec::new(),
        pushdown: Pushdown::default(),
    }
}

fn join_req(source_type: &str, field: &str, depth: u8) -> JoinFieldPlanRequest {
    JoinFieldPlanRequest {
        source_type: source_type.to_owned(),
        field_name: field.to_owned(),
        response_key: field.to_owned(),
        selection: vec![SelectionField::leaf("id")],
        arguments: BTreeMap::new(),
        pushdown: RequestedPushdown::default(),
        current_depth: depth,
    }
}

// spec: FED-012, INV-01, RUN-013
#[test]
fn fed_012_coalesces_distinct_branches_on_same_peer_and_reduces_round_trips() {
    let b_users = make_branch(
        "peer_p_users",
        TrustTier::T1,
        BranchStatus::Active,
        100,
        "users_list",
        2,
        0x11,
    );
    let b_orders = make_branch(
        "peer_p_orders",
        TrustTier::T1,
        BranchStatus::Active,
        100,
        "orders_list",
        3,
        0x22,
    );
    let b_invoices = make_branch(
        "peer_p_invoices",
        TrustTier::T1,
        BranchStatus::Active,
        100,
        "invoices_list",
        4,
        0x33,
    );

    let mut snap = Snapshot::empty(5);
    snap.branches.insert(b_users.uid, Arc::clone(&b_users));
    snap.branches.insert(b_orders.uid, Arc::clone(&b_orders));
    snap.branches
        .insert(b_invoices.uid, Arc::clone(&b_invoices));
    snap.joins = Arc::new(JoinGraph::from_active_only(vec![
        active_edge(
            "e1",
            b_users.uid,
            "Customer",
            "orders",
            "peer_p_orders.orders_list",
        ),
        active_edge(
            "e2",
            b_users.uid,
            "Customer",
            "invoices",
            "peer_p_invoices.invoices_list",
        ),
    ]));

    let mut peer_idx = PeerCapabilityIndex::new();
    for (b, remote) in [
        (&b_users, "users_list"),
        (&b_orders, "orders_list"),
        (&b_invoices, "invoices_list"),
    ] {
        peer_idx.insert(PeerBranchMeta {
            branch_uid: b.uid,
            branch_id: b.id.clone(),
            peer_node_id: "peer-p".to_owned(),
            peer_branch_id: b.id.to_string(),
            peer_spec_hash: hex_byte(b.spec_hash[0]),
            peer_snapshot_generation: 77,
            supports_subgraph_query: true,
            remote_operations: BTreeMap::from([(remote.to_owned(), remote.to_owned())]),
        });
    }

    let lhs = base_lhs_fetch(&b_users, "users_list");
    let reqs_a = vec![
        join_req("Customer", "orders", 1),
        join_req("Customer", "invoices", 1),
    ];
    let reqs_b = vec![
        join_req("Customer", "invoices", 1),
        join_req("Customer", "orders", 1),
    ];

    let plan_a = plan_federated_joins(
        lhs.clone(),
        &snap,
        &reqs_a,
        &peer_idx,
        &FederatedPlanLimits::default(),
        10,
    )
    .expect("plan_a");
    let plan_b = plan_federated_joins(
        lhs,
        &snap,
        &reqs_b,
        &peer_idx,
        &FederatedPlanLimits::default(),
        10,
    )
    .expect("plan_b");

    assert!(plan_a.used_coalescing);
    assert_eq!(plan_a.coalesced_queries.len(), 1);
    let cq = &plan_a.coalesced_queries[0];
    assert_eq!(cq.peer_node_id, "peer-p");
    assert_eq!(cq.aggregator_snapshot_generation, 5);
    assert_eq!(cq.pinned_peer_generation, 77);
    assert_eq!(cq.coalesced_round_trips, 1);
    assert_eq!(cq.uncoalesced_round_trips, 3);
    assert!(matches!(&plan_a.node, PlanNode::Fetch(f) if f.operation == SUBGRAPH_QUERY_OPERATION));

    // Deterministic regardless of selection/request ordering (`RUN-013`).
    let ir_a = plan_a.into_plan(&snap, Some("Portfolio".to_owned()), None);
    let ir_b = plan_b.into_plan(&snap, Some("Portfolio".to_owned()), None);
    assert_eq!(plan_hash(&ir_a), plan_hash(&ir_b));
    assert_eq!(plan_compact_json(&ir_a), plan_compact_json(&ir_b));
}

// spec: FED-012, INV-06, RUN-027
#[test]
fn fed_012_falls_back_when_subgraph_query_unadvertised_or_multi_hop_or_cross_peer() {
    let b_users = make_branch(
        "peer_a_users",
        TrustTier::T1,
        BranchStatus::Active,
        100,
        "users_list",
        2,
        0x11,
    );
    let b_orders = make_branch(
        "peer_b_orders",
        TrustTier::T1,
        BranchStatus::Active,
        100,
        "orders_list",
        3,
        0x22,
    );

    let mut snap = Snapshot::empty(1);
    snap.branches.insert(b_users.uid, Arc::clone(&b_users));
    snap.branches.insert(b_orders.uid, Arc::clone(&b_orders));
    snap.joins = Arc::new(JoinGraph::from_active_only(vec![active_edge(
        "e1",
        b_users.uid,
        "Customer",
        "orders",
        "peer_b_orders.orders_list",
    )]));

    let mut peer_idx = PeerCapabilityIndex::new();
    peer_idx.insert(PeerBranchMeta {
        branch_uid: b_users.uid,
        branch_id: b_users.id.clone(),
        peer_node_id: "peer-a".to_owned(),
        peer_branch_id: "users".to_owned(),
        peer_spec_hash: hex_byte(0x11),
        peer_snapshot_generation: 1,
        supports_subgraph_query: false,
        remote_operations: BTreeMap::new(),
    });
    peer_idx.insert(PeerBranchMeta {
        branch_uid: b_orders.uid,
        branch_id: b_orders.id.clone(),
        peer_node_id: "peer-b".to_owned(),
        peer_branch_id: "orders".to_owned(),
        peer_spec_hash: hex_byte(0x22),
        peer_snapshot_generation: 1,
        supports_subgraph_query: true,
        remote_operations: BTreeMap::new(),
    });

    // Different peers (peer-a vs peer-b) -> standard PlanNode::Join fallback.
    let p_diff = plan_federated_joins(
        base_lhs_fetch(&b_users, "users_list"),
        &snap,
        &[join_req("Customer", "orders", 1)],
        &peer_idx,
        &FederatedPlanLimits::default(),
        5,
    )
    .expect("fallback plan");
    assert!(!p_diff.used_coalescing);
    assert_eq!(p_diff.node, p_diff.fallback_plan);
    assert!(matches!(p_diff.node, PlanNode::Join(_)));

    // Multi-hop (depth == 2) on same peer also falls back cleanly.
    peer_idx.insert(PeerBranchMeta {
        branch_uid: b_orders.uid,
        branch_id: b_orders.id.clone(),
        peer_node_id: "peer-a".to_owned(),
        peer_branch_id: "orders".to_owned(),
        peer_spec_hash: hex_byte(0x22),
        peer_snapshot_generation: 1,
        supports_subgraph_query: true,
        remote_operations: BTreeMap::new(),
    });
    let p_hop2 = plan_federated_joins(
        base_lhs_fetch(&b_users, "users_list"),
        &snap,
        &[join_req("Customer", "orders", 2)],
        &peer_idx,
        &FederatedPlanLimits::default(),
        5,
    )
    .expect("depth 2 fallback");
    assert!(!p_hop2.used_coalescing);
    assert_eq!(p_hop2.node, p_hop2.fallback_plan);
}

// spec: INV-01, INV-02, FED-005, FED-012, RUN-014
#[test]
fn inv_01_peer_generation_mismatch_and_plan_cache_generation_pinning() {
    let b_users = make_branch(
        "peer_p_users",
        TrustTier::T1,
        BranchStatus::Active,
        100,
        "users_list",
        2,
        0x11,
    );
    let b_orders = make_branch(
        "peer_p_orders",
        TrustTier::T1,
        BranchStatus::Active,
        100,
        "orders_list",
        3,
        0x22,
    );

    let mut snap = Snapshot::empty(10);
    snap.branches.insert(b_users.uid, Arc::clone(&b_users));
    snap.branches.insert(b_orders.uid, Arc::clone(&b_orders));
    snap.joins = Arc::new(JoinGraph::from_active_only(vec![active_edge(
        "e1",
        b_users.uid,
        "Customer",
        "orders",
        "peer_p_orders.orders_list",
    )]));

    let mut peer_idx = PeerCapabilityIndex::new();
    peer_idx.insert(PeerBranchMeta {
        branch_uid: b_users.uid,
        branch_id: b_users.id.clone(),
        peer_node_id: "peer-p".to_owned(),
        peer_branch_id: "users".to_owned(),
        peer_spec_hash: hex_byte(0x11),
        peer_snapshot_generation: 100,
        supports_subgraph_query: true,
        remote_operations: BTreeMap::new(),
    });
    peer_idx.insert(PeerBranchMeta {
        branch_uid: b_orders.uid,
        branch_id: b_orders.id.clone(),
        peer_node_id: "peer-p".to_owned(),
        peer_branch_id: "orders".to_owned(),
        peer_spec_hash: hex_byte(0x22),
        peer_snapshot_generation: 101,
        supports_subgraph_query: true,
        remote_operations: BTreeMap::new(),
    });

    // Conflicting peer generations across branches on the same peer fail closed with BranchDrift.
    let err = plan_federated_joins(
        base_lhs_fetch(&b_users, "users_list"),
        &snap,
        &[join_req("Customer", "orders", 1)],
        &peer_idx,
        &FederatedPlanLimits::default(),
        1,
    )
    .expect_err("generation mismatch must fail closed");
    assert_eq!(err.code(), ErrorCode::BranchDrift);

    // Fix generation alignment -> test PlanCache::get_or_plan_federated hit + generation bump miss.
    peer_idx.insert(PeerBranchMeta {
        branch_uid: b_orders.uid,
        branch_id: b_orders.id.clone(),
        peer_node_id: "peer-p".to_owned(),
        peer_branch_id: "orders".to_owned(),
        peer_spec_hash: hex_byte(0x22),
        peer_snapshot_generation: 100,
        supports_subgraph_query: true,
        remote_operations: BTreeMap::new(),
    });

    let cache = PlanCache::new(PlanCacheConfig::default());
    let doc_hash = [0xaa; 32];
    let cfg = PlanConfig::default();

    let first = cache
        .get_or_plan_federated(&snap, doc_hash, Some("Q".to_owned()), &cfg, || {
            let fjp = plan_federated_joins(
                base_lhs_fetch(&b_users, "users_list"),
                &snap,
                &[join_req("Customer", "orders", 1)],
                &peer_idx,
                &FederatedPlanLimits::default(),
                5,
            )?;
            let plan = fjp.into_plan(&snap, Some("Q".to_owned()), None);
            let cost = CostEstimate {
                planned_cost: plan.cost.planned_cost,
                effective_budget: None,
                warnings: Vec::new(),
            };
            Ok((plan, cost))
        })
        .expect("miss");
    assert_eq!(first.status, PlanCacheStatus::Miss);

    let second = cache
        .get_or_plan_federated(&snap, doc_hash, Some("Q".to_owned()), &cfg, || {
            unreachable!("cache hit must not invoke closure")
        })
        .expect("hit");
    assert_eq!(second.status, PlanCacheStatus::Hit);

    // Bump snapshot generation -> cache misses cleanly (INV-01).
    let mut snap2 = snap.clone();
    snap2.generation = 11;
    let third = cache
        .get_or_plan_federated(&snap2, doc_hash, Some("Q".to_owned()), &cfg, || {
            let fjp = plan_federated_joins(
                base_lhs_fetch(&b_users, "users_list"),
                &snap2,
                &[join_req("Customer", "orders", 1)],
                &peer_idx,
                &FederatedPlanLimits::default(),
                5,
            )?;
            let plan = fjp.into_plan(&snap2, Some("Q".to_owned()), None);
            let cost = CostEstimate {
                planned_cost: plan.cost.planned_cost,
                effective_budget: None,
                warnings: Vec::new(),
            };
            Ok((plan, cost))
        })
        .expect("gen bump miss");
    assert_eq!(third.status, PlanCacheStatus::Miss);
}

// spec: FED-007, INV-18, RUN-020
#[test]
fn fed_007_cross_node_foreach_batching_and_upstream_calls_bound() {
    assert_eq!(expected_upstream_calls(500, 100, 1_000).expect("calls"), 5);
    assert_eq!(expected_upstream_calls(501, 100, 1_000).expect("calls"), 6);
    assert_eq!(
        expected_upstream_calls(100, 0, 1_000)
            .expect_err("zero max_batch_size")
            .code(),
        ErrorCode::JoinNotBatchable
    );
}

// spec: FED-009, RUN-005, GQL-041
#[test]
fn fed_009_operation_cost_weight_and_budget_enforcement() {
    let b_users = make_branch(
        "users",
        TrustTier::T1,
        BranchStatus::Active,
        100,
        "users_list",
        10,
        0x11,
    );
    let b_orders = make_branch(
        "orders",
        TrustTier::T1,
        BranchStatus::Active,
        100,
        "orders_list",
        50,
        0x22,
    );

    let mut snap = Snapshot::empty(1);
    snap.branches.insert(b_users.uid, Arc::clone(&b_users));
    snap.branches.insert(b_orders.uid, Arc::clone(&b_orders));
    snap.joins = Arc::new(JoinGraph::from_active_only(vec![active_edge(
        "e1",
        b_users.uid,
        "Customer",
        "orders",
        "orders.orders_list",
    )]));

    let err_budget = plan_federated_joins(
        base_lhs_fetch(&b_users, "users_list"),
        &snap,
        &[join_req("Customer", "orders", 1)],
        &PeerCapabilityIndex::new(),
        &FederatedPlanLimits {
            max_cost_units: 10_000,
            request_budget_cost_units: Some(30),
            ..FederatedPlanLimits::default()
        },
        20,
    )
    .expect_err("exceeds request budget");
    assert_eq!(err_budget.code(), ErrorCode::BudgetExceeded);

    let err_complex = plan_federated_joins(
        base_lhs_fetch(&b_users, "users_list"),
        &snap,
        &[join_req("Customer", "orders", 1)],
        &PeerCapabilityIndex::new(),
        &FederatedPlanLimits {
            max_cost_units: 30,
            request_budget_cost_units: None,
            ..FederatedPlanLimits::default()
        },
        20,
    )
    .expect_err("exceeds max_cost_units");
    assert_eq!(err_complex.code(), ErrorCode::ComplexityExceeded);

    assert_eq!(compute_federated_remaining_cost(100, 40).expect("rem"), 60);
    assert_eq!(
        compute_federated_remaining_cost(40, 41)
            .expect_err("over")
            .code(),
        ErrorCode::BudgetExceeded
    );
}

// spec: FED-005, INV-08
#[test]
fn fed_005_t2_cross_trust_join_excluded_and_spec_hash_drift_rejected() {
    let b_t1 = make_branch(
        "users_t1",
        TrustTier::T1,
        BranchStatus::Active,
        100,
        "users_list",
        2,
        0x11,
    );
    let b_t2 = make_branch(
        "orders_t2",
        TrustTier::T2,
        BranchStatus::Active,
        100,
        "orders_list",
        2,
        0x22,
    );

    let mut snap = Snapshot::empty(1);
    snap.branches.insert(b_t1.uid, Arc::clone(&b_t1));
    snap.branches.insert(b_t2.uid, Arc::clone(&b_t2));
    snap.joins = Arc::new(JoinGraph::from_active_only(vec![active_edge(
        "e1",
        b_t1.uid,
        "Customer",
        "orders",
        "orders_t2.orders_list",
    )]));

    let cross_err = plan_federated_joins(
        base_lhs_fetch(&b_t1, "users_list"),
        &snap,
        &[join_req("Customer", "orders", 1)],
        &PeerCapabilityIndex::new(),
        &FederatedPlanLimits::default(),
        5,
    )
    .expect_err("T2 cross-trust join forbidden");
    assert_eq!(cross_err.code(), ErrorCode::Forbidden);

    // Same trust tier T2 -> T2 with mismatched peer_spec_hash -> BranchDrift.
    let b_t2_lhs = make_branch(
        "users_t2",
        TrustTier::T2,
        BranchStatus::Active,
        100,
        "users_list",
        2,
        0x11,
    );
    let mut snap_same = Snapshot::empty(1);
    snap_same
        .branches
        .insert(b_t2_lhs.uid, Arc::clone(&b_t2_lhs));
    snap_same.branches.insert(b_t2.uid, Arc::clone(&b_t2));
    snap_same.joins = Arc::new(JoinGraph::from_active_only(vec![active_edge(
        "e1",
        b_t2_lhs.uid,
        "Customer",
        "orders",
        "orders_t2.orders_list",
    )]));

    let mut peer_idx = PeerCapabilityIndex::new();
    peer_idx.insert(PeerBranchMeta {
        branch_uid: b_t2.uid,
        branch_id: b_t2.id.clone(),
        peer_node_id: "peer-o".to_owned(),
        peer_branch_id: "orders".to_owned(),
        peer_spec_hash: hex_byte(0x99),
        peer_snapshot_generation: 1,
        supports_subgraph_query: false,
        remote_operations: BTreeMap::new(),
    });

    let drift_err = plan_federated_joins(
        base_lhs_fetch(&b_t2_lhs, "users_list"),
        &snap_same,
        &[join_req("Customer", "orders", 1)],
        &peer_idx,
        &FederatedPlanLimits::default(),
        5,
    )
    .expect_err("spec_hash mismatch must return BranchDrift");
    assert_eq!(drift_err.code(), ErrorCode::BranchDrift);
}

// spec: FED-012, RUN-014
#[test]
fn fed_012_to_fetch_preserves_lhs_and_subquery_fidelity_and_joins_when_lhs_remote() {
    let b_local_users = make_branch(
        "local_users",
        TrustTier::T1,
        BranchStatus::Active,
        100,
        "users_list",
        2,
        0x10,
    );
    let b_orders = make_branch(
        "peer_p_orders",
        TrustTier::T1,
        BranchStatus::Active,
        100,
        "orders_list",
        3,
        0x22,
    );
    let b_invoices = make_branch(
        "peer_p_invoices",
        TrustTier::T1,
        BranchStatus::Active,
        100,
        "invoices_list",
        4,
        0x33,
    );

    let mut snap = Snapshot::empty(7);
    snap.branches
        .insert(b_local_users.uid, Arc::clone(&b_local_users));
    snap.branches.insert(b_orders.uid, Arc::clone(&b_orders));
    snap.branches
        .insert(b_invoices.uid, Arc::clone(&b_invoices));
    snap.joins = Arc::new(JoinGraph::from_active_only(vec![
        active_edge(
            "e1",
            b_local_users.uid,
            "Customer",
            "orders",
            "peer_p_orders.orders_list",
        ),
        active_edge(
            "e2",
            b_local_users.uid,
            "Customer",
            "invoices",
            "peer_p_invoices.invoices_list",
        ),
    ]));

    let mut peer_idx = PeerCapabilityIndex::new();
    for (b, remote) in [(&b_orders, "orders_list"), (&b_invoices, "invoices_list")] {
        peer_idx.insert(PeerBranchMeta {
            branch_uid: b.uid,
            branch_id: b.id.clone(),
            peer_node_id: "peer-p".to_owned(),
            peer_branch_id: b.id.to_string(),
            peer_spec_hash: hex_byte(b.spec_hash[0]),
            peer_snapshot_generation: 88,
            supports_subgraph_query: true,
            remote_operations: BTreeMap::from([(remote.to_owned(), remote.to_owned())]),
        });
    }

    let mut lhs = base_lhs_fetch(&b_local_users, "users_list");
    lhs.arguments.insert(
        "status".to_owned(),
        ArgValue::Literal(serde_json::json!("ACTIVE")),
    );
    lhs.directives.push(SelectionDirective {
        name: "include".to_owned(),
        if_arg: ArgValue::Variable("withUsers".to_owned()),
    });
    lhs.pushdown.limit = Some(25);

    let mut req_orders = join_req("Customer", "orders", 1);
    req_orders.arguments.insert(
        "currency".to_owned(),
        ArgValue::Literal(serde_json::json!("USD")),
    );
    req_orders.selection = vec![
        SelectionField::leaf("order_id"),
        SelectionField::leaf("total"),
    ];
    req_orders.pushdown = RequestedPushdown {
        limit: Some(10),
        order_by: vec!["created_at DESC".to_owned()],
        predicate: None,
        ..RequestedPushdown::default()
    };

    let req_invoices = join_req("Customer", "invoices", 1);

    let plan = plan_federated_joins(
        lhs,
        &snap,
        &[req_orders, req_invoices],
        &peer_idx,
        &FederatedPlanLimits::default(),
        5,
    )
    .expect("plan with local LHS + 2 branches on peer-p");
    assert!(plan.used_coalescing);

    // LHS is NOT on peer-p -> root MUST be PlanNode::Join (not Sequence) binding LHS to coalesced Fetch.
    let PlanNode::Join(join_node) = &plan.node else {
        panic!(
            "expected PlanNode::Join when LHS is not on peer-p, got {:?}",
            plan.node
        );
    };
    assert!(matches!(&join_node.lhs, PlanNode::Fetch(f) if f.operation == "users_list"));
    let PlanNode::Fetch(rhs_fetch) = &join_node.rhs else {
        panic!("expected coalesced Fetch on RHS");
    };
    assert_eq!(rhs_fetch.operation, SUBGRAPH_QUERY_OPERATION);
    assert!(!join_node.keys.is_empty());

    let Some(ArgValue::List(subqueries)) = rhs_fetch.arguments.get("subqueries") else {
        panic!("expected subqueries list");
    };
    assert_eq!(subqueries.len(), 2);
    let orders_sub = subqueries
        .iter()
        .find_map(|s| match s {
            ArgValue::Object(m)
                if matches!(m.get("field_name"), Some(ArgValue::Literal(serde_json::Value::String(n))) if n == "orders") =>
            {
                Some(m)
            }
            _ => None,
        })
        .expect("orders subquery");
    assert!(
        matches!(orders_sub.get("keys"), Some(ArgValue::Literal(serde_json::Value::Array(k))) if !k.is_empty())
    );
    assert!(matches!(
        orders_sub.get("arguments"),
        Some(ArgValue::Object(args))
            if matches!(args.get("currency"), Some(ArgValue::Literal(serde_json::Value::String(c))) if c == "USD")
    ));
    assert!(
        matches!(orders_sub.get("selection"), Some(ArgValue::Literal(serde_json::Value::Array(sel))) if sel.len() == 2)
    );

    // When LHS IS on peer-p, to_fetch() preserves lhs_arguments, lhs_directives, and lhs_pushdown.
    peer_idx.insert(PeerBranchMeta {
        branch_uid: b_local_users.uid,
        branch_id: b_local_users.id.clone(),
        peer_node_id: "peer-p".to_owned(),
        peer_branch_id: "users".to_owned(),
        peer_spec_hash: hex_byte(b_local_users.spec_hash[0]),
        peer_snapshot_generation: 88,
        supports_subgraph_query: true,
        remote_operations: BTreeMap::from([("users_list".to_owned(), "users_list".to_owned())]),
    });
    let mut lhs2 = base_lhs_fetch(&b_local_users, "users_list");
    lhs2.arguments.insert(
        "tenantFilter".to_owned(),
        ArgValue::Variable("tf".to_owned()),
    );
    lhs2.directives.push(SelectionDirective {
        name: "skip".to_owned(),
        if_arg: ArgValue::Literal(serde_json::json!(false)),
    });
    lhs2.pushdown.limit = Some(50);

    let same_peer_plan = plan_federated_joins(
        lhs2,
        &snap,
        &[
            join_req("Customer", "orders", 1),
            join_req("Customer", "invoices", 1),
        ],
        &peer_idx,
        &FederatedPlanLimits::default(),
        5,
    )
    .expect("same-peer plan");
    let PlanNode::Fetch(cq_fetch) = &same_peer_plan.node else {
        panic!("expected single coalesced Fetch");
    };
    assert!(cq_fetch.arguments.contains_key("lhs_arguments"));
    assert!(cq_fetch.arguments.contains_key("lhs_directives"));
    assert!(cq_fetch.arguments.contains_key("lhs_pushdown"));
    assert_eq!(cq_fetch.directives.len(), 1);
    assert_eq!(cq_fetch.pushdown.limit, Some(50));
}

// spec: FED-009, INV-20, INV-01
#[test]
fn fed_009_inv_20_max_hops_bounds_and_multi_depth_peer_generation_consistency() {
    let b_users = make_branch(
        "peer_p_users",
        TrustTier::T1,
        BranchStatus::Active,
        100,
        "users_list",
        2,
        0x11,
    );
    let b_orders = make_branch(
        "peer_p_orders",
        TrustTier::T1,
        BranchStatus::Active,
        100,
        "orders_list",
        3,
        0x22,
    );

    let mut snap = Snapshot::empty(1);
    snap.branches.insert(b_users.uid, Arc::clone(&b_users));
    snap.branches.insert(b_orders.uid, Arc::clone(&b_orders));
    snap.joins = Arc::new(JoinGraph::from_active_only(vec![active_edge(
        "e1",
        b_users.uid,
        "Customer",
        "orders",
        "peer_p_orders.orders_list",
    )]));

    // Invalid max_hops (0 or 17) must fail closed.
    let err_zero = plan_federated_joins(
        base_lhs_fetch(&b_users, "users_list"),
        &snap,
        &[join_req("Customer", "orders", 1)],
        &PeerCapabilityIndex::new(),
        &FederatedPlanLimits {
            max_hops: 0,
            ..FederatedPlanLimits::default()
        },
        1,
    )
    .expect_err("max_hops=0 rejected");
    assert_eq!(err_zero.code(), ErrorCode::ValidationError);

    let err_over = plan_federated_joins(
        base_lhs_fetch(&b_users, "users_list"),
        &snap,
        &[join_req("Customer", "orders", 1)],
        &PeerCapabilityIndex::new(),
        &FederatedPlanLimits {
            max_hops: 17,
            ..FederatedPlanLimits::default()
        },
        1,
    )
    .expect_err("max_hops=17 rejected");
    assert_eq!(err_over.code(), ErrorCode::ValidationError);

    // current_depth == 0 or current_depth > limits.max_hops -> DepthExceeded.
    let err_d0 = plan_federated_joins(
        base_lhs_fetch(&b_users, "users_list"),
        &snap,
        &[join_req("Customer", "orders", 0)],
        &PeerCapabilityIndex::new(),
        &FederatedPlanLimits::default(),
        1,
    )
    .expect_err("depth 0 rejected");
    assert_eq!(err_d0.code(), ErrorCode::DepthExceeded);

    let err_d5 = plan_federated_joins(
        base_lhs_fetch(&b_users, "users_list"),
        &snap,
        &[join_req("Customer", "orders", 5)],
        &PeerCapabilityIndex::new(),
        &FederatedPlanLimits::default(),
        1,
    )
    .expect_err("depth 5 > max_hops 4 rejected");
    assert_eq!(err_d5.code(), ErrorCode::DepthExceeded);

    // Conflicting peer_snapshot_generation at depth == 2 MUST also fail closed with BranchDrift.
    let mut peer_idx = PeerCapabilityIndex::new();
    peer_idx.insert(PeerBranchMeta {
        branch_uid: b_users.uid,
        branch_id: b_users.id.clone(),
        peer_node_id: "peer-p".to_owned(),
        peer_branch_id: "users".to_owned(),
        peer_spec_hash: hex_byte(0x11),
        peer_snapshot_generation: 100,
        supports_subgraph_query: true,
        remote_operations: BTreeMap::new(),
    });
    peer_idx.insert(PeerBranchMeta {
        branch_uid: b_orders.uid,
        branch_id: b_orders.id.clone(),
        peer_node_id: "peer-p".to_owned(),
        peer_branch_id: "orders".to_owned(),
        peer_spec_hash: hex_byte(0x22),
        peer_snapshot_generation: 101,
        supports_subgraph_query: true,
        remote_operations: BTreeMap::new(),
    });
    let err_gen_d2 = plan_federated_joins(
        base_lhs_fetch(&b_users, "users_list"),
        &snap,
        &[join_req("Customer", "orders", 2)],
        &peer_idx,
        &FederatedPlanLimits::default(),
        1,
    )
    .expect_err("depth 2 generation conflict must fail closed");
    assert_eq!(err_gen_d2.code(), ErrorCode::BranchDrift);
}

// spec: FED-005, INV-04, INV-08, RUN-014
#[test]
fn m20_batch2a_zero_spec_hash_and_cache_hit_recost_regressions() {
    let b_users_arc = make_branch(
        "peer_p_users",
        TrustTier::T1,
        BranchStatus::Active,
        100,
        "users_list",
        2,
        0x11,
    );
    let b_orders = make_branch(
        "peer_p_orders",
        TrustTier::T1,
        BranchStatus::Active,
        100,
        "orders_list",
        3,
        0x22,
    );
    let mut snap = Snapshot::empty(5);
    snap.branches
        .insert(b_users_arc.uid, Arc::clone(&b_users_arc));
    snap.branches.insert(b_orders.uid, Arc::clone(&b_orders));
    snap.joins = Arc::new(JoinGraph::from_active_only(vec![active_edge(
        "e1",
        b_users_arc.uid,
        "Customer",
        "orders",
        "peer_p_orders.orders_list",
    )]));

    // 1. Zeroed `branch.spec_hash` fails closed with `BranchDrift`.
    let mut b_users = (*b_users_arc).clone();
    b_users.spec_hash = [0u8; 32];
    snap.branches.insert(b_users.uid, Arc::new(b_users.clone()));
    let mut peer_idx = PeerCapabilityIndex::new();
    peer_idx.insert(PeerBranchMeta {
        branch_uid: b_users.uid,
        branch_id: b_users.id.clone(),
        peer_node_id: "peer-p".to_owned(),
        peer_branch_id: "peer_p_users".to_owned(),
        peer_spec_hash: hex_byte(0x11),
        peer_snapshot_generation: 100,
        supports_subgraph_query: true,
        remote_operations: BTreeMap::new(),
    });
    peer_idx.insert(PeerBranchMeta {
        branch_uid: b_orders.uid,
        branch_id: b_orders.id.clone(),
        peer_node_id: "peer-p".to_owned(),
        peer_branch_id: "peer_p_orders".to_owned(),
        peer_spec_hash: hex_byte(0x22),
        peer_snapshot_generation: 100,
        supports_subgraph_query: true,
        remote_operations: BTreeMap::new(),
    });
    let err_zero = plan_federated_joins(
        base_lhs_fetch(&b_users, "users_list"),
        &snap,
        &[join_req("Customer", "orders", 1)],
        &peer_idx,
        &FederatedPlanLimits::default(),
        1,
    )
    .expect_err("zeroed spec_hash must fail closed");
    assert_eq!(err_zero.code(), ErrorCode::BranchDrift);

    // 2. Empty `meta.peer_spec_hash` fails closed with `BranchDrift`.
    b_users.spec_hash = [0x11; 32];
    snap.branches.insert(b_users.uid, Arc::new(b_users.clone()));
    let mut peer_idx_empty = PeerCapabilityIndex::new();
    peer_idx_empty.insert(PeerBranchMeta {
        branch_uid: b_users.uid,
        branch_id: b_users.id.clone(),
        peer_node_id: "peer-p".to_owned(),
        peer_branch_id: "peer_p_users".to_owned(),
        peer_spec_hash: String::new(),
        peer_snapshot_generation: 100,
        supports_subgraph_query: true,
        remote_operations: BTreeMap::new(),
    });
    peer_idx_empty.insert(PeerBranchMeta {
        branch_uid: b_orders.uid,
        branch_id: b_orders.id.clone(),
        peer_node_id: "peer-p".to_owned(),
        peer_branch_id: "peer_p_orders".to_owned(),
        peer_spec_hash: hex_byte(0x22),
        peer_snapshot_generation: 100,
        supports_subgraph_query: true,
        remote_operations: BTreeMap::new(),
    });
    let err_empty = plan_federated_joins(
        base_lhs_fetch(&b_users, "users_list"),
        &snap,
        &[join_req("Customer", "orders", 1)],
        &peer_idx_empty,
        &FederatedPlanLimits::default(),
        1,
    )
    .expect_err("empty peer_spec_hash must fail closed");
    assert_eq!(err_empty.code(), ErrorCode::BranchDrift);

    // 3. `get_or_plan_federated_for_operation` re-costs Request 2's variables on cache hit.
    // Per GQL-041, `items(first: $n) { id }` costs `1 + min(n, default_list_size=100)`, so
    // `n=2` costs `3 <= 100` while `n=5000` clamps to `100` and costs `101 > 100`.
    let sdl = "type Item { id: ID! } type Query { items(first: Int!): [Item!]! }";
    let schema =
        apollo_compiler::Schema::parse_and_validate(sdl, "recost.graphql").expect("schema");
    let mut vars_small = serde_json::Map::new();
    vars_small.insert("n".to_owned(), serde_json::json!(2));
    let mut vars_big = serde_json::Map::new();
    vars_big.insert("n".to_owned(), serde_json::json!(5000));
    let doc_small = gap_ql::validate_document(
        &schema,
        "query($n: Int!) { items(first: $n) { id } }",
        None,
        &vars_small,
    )
    .expect("small valid");
    let doc_big = gap_ql::validate_document(
        &schema,
        "query($n: Int!) { items(first: $n) { id } }",
        None,
        &vars_big,
    )
    .expect("big valid");
    let mut cfg = PlanConfig::default();
    cfg.limits.max_cost_units = 100;
    let cache = PlanCache::default();
    let doc_hash = [0x44; 32];
    let build_plan = || {
        let est = CostEstimate {
            planned_cost: 2,
            effective_budget: None,
            warnings: Vec::new(),
        };
        let plan = gap_plan::Plan {
            root: PlanNode::Fetch(base_lhs_fetch(&b_orders, "orders_list")),
            operation_name: None,
            cost: est.clone().into(),
            branches: vec![b_orders.id.clone()],
            policy_version: snap.policy_version,
        };
        Ok((plan, est))
    };
    let hit1 = cache
        .get_or_plan_federated_for_operation(&snap, doc_hash, &doc_small, &cfg, build_plan)
        .expect("small request caches");
    assert_eq!(hit1.status, PlanCacheStatus::Miss);
    let err_big = cache
        .get_or_plan_federated_for_operation(&snap, doc_hash, &doc_big, &cfg, build_plan)
        .expect_err("large Request 2 variables must fail ComplexityExceeded on cache hit");
    assert_eq!(err_big.code(), ErrorCode::ComplexityExceeded);
}
