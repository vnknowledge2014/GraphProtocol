//! Integration tests for federated snapshot composition, `INV-06` active-only `@join`
//! projection, bounded `10,000+` `ElementIndex` with Cedar pre-rank masking (`FED-004`, `INV-05`),
//! and lock-free `SnapshotHandle::pin()` (`INV-01`, `INV-02`).
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use apollo_compiler::schema::ExtendedType;
use gap_core::ids::{BranchId, BranchUid, GroupId, OperationId, TenantId};
use gap_core::joingraph::{
    JoinCardinality, JoinEdge, JoinGraph, JoinKeyPair, JoinStatus, JoinStrategy,
};
use gap_core::snapshot::{
    BranchDescriptor, BranchLimits, BranchStatus, Capabilities, CostHint, Endpoint, OpKind,
    OperationDescriptor, Protocol, SideEffect, SideEffectLevel, Snapshot, TrustTier,
};
use gap_core::traits::ElementSearch;
use gap_proto::ngc::v1::{
    ConnectorDescription, MetaSummary, OpKind as ProtoOpKind,
    OperationDescriptor as ProtoOperationDescriptor, SideEffectHint,
};
use gap_ql::visibility::Visibility;
use gap_snapshot::compose::compute_peer_operation_desc_hash;
use gap_snapshot::incremental::IncrementalComposer;
use gap_snapshot::{
    BoundedElementIndex, BranchInput, ElementIndexBuildConfig, MAX_META_SUMMARY_BYTES,
    MAX_META_SUMMARY_TOKENS, SnapshotBuilder, SnapshotHandle, compose, compose_with_active_joins,
    truncate_meta_summary,
};

fn make_peer_branch(
    branch_slug: &str,
    sdl: &str,
    ops: Vec<ProtoOperationDescriptor>,
    status: BranchStatus,
) -> BranchInput {
    let id: BranchId = branch_slug.parse().expect("branch id");
    BranchInput {
        id,
        uid: BranchUid::new_v7(),
        protocol: Protocol::Custom,
        trust: TrustTier::T2,
        endpoint: Endpoint {
            uri: format!("http://127.0.0.1:9100/{branch_slug}"),
            transport: "http".to_owned(),
        },
        description: ConnectorDescription {
            connector_id: format!("peer-{branch_slug}"),
            connector_version: "1.0.0".to_owned(),
            ngc_version: gap_proto::NGC_WIRE_VERSION.to_owned(),
            protocol: gap_proto::ngc::v1::Protocol::Custom as i32,
            spec_hash: "a".repeat(64),
            schema_sdl: sdl.to_owned(),
            operations: ops,
            meta: Some(MetaSummary {
                node_categories: vec!["Customer".to_owned()],
                edge_predicates: vec!["orders".to_owned()],
                synopsis_hint: "Federated peer branch summary".to_owned(),
            }),
            ..Default::default()
        },
        status,
    }
}

fn proto_op(name: &str, remote_name: Option<&str>) -> ProtoOperationDescriptor {
    let mut annotations = std::collections::HashMap::new();
    if let Some(remote) = remote_name {
        annotations.insert("gap.peer.remote_operation".to_owned(), remote.to_owned());
        annotations.insert("gap.peer.node_id".to_owned(), "peer_u".to_owned());
        annotations.insert("gap.peer.branch_id".to_owned(), "users".to_owned());
    }
    ProtoOperationDescriptor {
        name: name.to_owned(),
        kind: ProtoOpKind::Query as i32,
        description: format!("Execute {name}"),
        side_effect_hint: SideEffectHint::SeNone as i32,
        cost_weight: 2,
        annotations,
        ..Default::default()
    }
}

// spec: INV-06, GQL-030, FED-006
#[test]
fn inv_06_unapproved_join_excluded_from_schema_and_joingraph() {
    let peer_u_sdl = r#"
        type Customer {
          id: ID!
          orders: [String!] @join(to: "orders_orders_list", on: [{ from: "id", to: "customer_id" }], cardinality: ONE_TO_MANY, status: ACTIVE)
        }
        type Query {
          users_list: [Customer!]!
        }
    "#;
    let peer_o_sdl = r#"
        type Order {
          id: ID!
          customer_id: String!
        }
        type Query {
          orders_list(customer_id: String): [Order!]!
        }
    "#;

    let branch_u = make_peer_branch(
        "users",
        peer_u_sdl,
        vec![proto_op("users_users_list", Some("users_list"))],
        BranchStatus::Active,
    );
    let branch_o = make_peer_branch(
        "orders",
        peer_o_sdl,
        vec![proto_op("orders_orders_list", Some("orders_list"))],
        BranchStatus::Active,
    );
    let inputs = vec![branch_u.clone(), branch_o];

    // 1. Before approval: Proposed-only (even though SDL authored `status: ACTIVE`), field `orders` MUST be absent!
    let proposed_only = JoinGraph::new(vec![JoinEdge {
        id: "j-proposed".to_owned(),
        source_branch: branch_u.uid,
        source_type: "users_Customer".to_owned(),
        field_name: "orders".to_owned(),
        target_operation: "orders.orders_orders_list".parse().expect("op"),
        keys: vec![JoinKeyPair {
            source_field: "id".to_owned(),
            target_argument: "customer_id".to_owned(),
        }],
        cardinality: JoinCardinality::OneToMany,
        strategy: JoinStrategy::ForeachBatch,
        allow_per_key_fallback: false,
        max_depth: None,
        status: JoinStatus::Proposed,
    }]);

    let pre_comp = compose_with_active_joins(&inputs, &proposed_only).expect("compose");
    assert_eq!(pre_comp.pending_joins.len(), 1);
    assert_eq!(
        pre_comp.pending_joins[0].forced_status,
        JoinStatus::Proposed
    );
    assert_eq!(
        pre_comp.pending_joins[0].declared_status.as_deref(),
        Some("ACTIVE")
    );
    assert_eq!(pre_comp.joins.active_edge_count(), 0);

    let ExtendedType::Object(cust_pre) = &pre_comp.composition.schema.types["users_Customer"]
    else {
        panic!("expected users_Customer object");
    };
    assert!(
        !cust_pre.fields.contains_key("orders"),
        "INV-06 violation: unapproved @join field `orders` leaked into Schema!"
    );
    assert!(
        !pre_comp.composition.sdl.contains("orders:"),
        "INV-06 violation: unapproved @join field `orders` leaked into SDL!"
    );

    let base_snap = Snapshot::empty(0);
    let snap_pre = SnapshotBuilder::new(&base_snap, pre_comp.composition)
        .with_joins(proposed_only)
        .build();
    assert_eq!(snap_pre.joins.active_edge_count(), 0);

    // 2. After two-person approval (`JoinStatus::Active`): `users_Customer.orders` and `Snapshot.joins` exist.
    let active_graph = JoinGraph::new(vec![JoinEdge {
        id: "j-active".to_owned(),
        source_branch: branch_u.uid,
        source_type: "users_Customer".to_owned(),
        field_name: "orders".to_owned(),
        target_operation: "orders.orders_orders_list".parse().expect("op"),
        keys: vec![JoinKeyPair {
            source_field: "id".to_owned(),
            target_argument: "customer_id".to_owned(),
        }],
        cardinality: JoinCardinality::OneToMany,
        strategy: JoinStrategy::ForeachBatch,
        allow_per_key_fallback: false,
        max_depth: None,
        status: JoinStatus::Active,
    }]);

    let post_comp = compose_with_active_joins(&inputs, &active_graph).expect("compose active");
    assert_eq!(post_comp.joins.active_edge_count(), 1);
    let ExtendedType::Object(cust_post) = &post_comp.composition.schema.types["users_Customer"]
    else {
        panic!("expected users_Customer object");
    };
    assert!(cust_post.fields.contains_key("orders"));

    let snap_post = SnapshotBuilder::new(&snap_pre, post_comp.composition)
        .with_joins(active_graph)
        .build();
    assert_eq!(snap_post.joins.active_edge_count(), 1);
    assert!(snap_post.joins.lookup("users_Customer", "orders").is_some());
}

// spec: FED-003, FED-006
#[test]
fn peer_namespace_root_op_and_type_composition_avoids_collisions() {
    let sdl_a = "type Customer { id: ID! } type Query { list: [Customer!]! }";
    let sdl_b = "type Customer { id: ID! } type Query { list: [Customer!]! }";

    let branch_a = make_peer_branch(
        "peer_a_crm",
        sdl_a,
        vec![proto_op("peer_a_crm_list", Some("list"))],
        BranchStatus::Active,
    );
    let branch_b = make_peer_branch(
        "peer_b_crm",
        sdl_b,
        vec![proto_op("peer_b_crm_list", Some("list"))],
        BranchStatus::Active,
    );

    let comp = compose_with_active_joins(&[branch_a, branch_b], &JoinGraph::empty())
        .expect("reconciled peer ops must not collide");
    let ExtendedType::Object(q) = &comp.composition.schema.types["Query"] else {
        panic!("Query object");
    };
    assert!(q.fields.contains_key("peer_a_crm_list"));
    assert!(q.fields.contains_key("peer_b_crm_list"));
    assert!(
        comp.composition
            .schema
            .types
            .contains_key("peer_a_crm_Customer")
    );
    assert!(
        comp.composition
            .schema
            .types
            .contains_key("peer_b_crm_Customer")
    );
}

struct DenyPrefixVisibility {
    blocked_prefix: &'static str,
}

impl Visibility for DenyPrefixVisibility {
    fn can_see_field(&self, _parent_type: &str, field_name: &str) -> bool {
        !field_name.starts_with(self.blocked_prefix)
    }
}

// spec: FED-004, INV-05, GQL-022
#[test]
fn inv_05_element_index_10k_ops_bounded_and_visibility_masked_before_rank() {
    let uid = BranchUid::new_v7();
    let branch_id: BranchId = "catalog_eu".parse().expect("branch id");

    let mut ops = Vec::with_capacity(10_050);
    for i in 0..10_050 {
        let name = if i < 20 {
            format!("secret_invoice_{i}")
        } else {
            format!("public_invoice_{i}")
        };
        let op_id: OperationId = format!("catalog_eu.{name}").parse().expect("op id");
        ops.push(Arc::new(OperationDescriptor {
            id: op_id,
            group: GroupId::from_bytes([(i % 255) as u8; 16]),
            kind: OpKind::Query,
            side_effect: SideEffect {
                level: SideEffectLevel::None,
                verified: true,
                requires_approval: false,
            },
            idempotent: true,
            cost: CostHint::default(),
            desc_hash: [0u8; 32],
            sdl: Arc::from("invoice search operation with many extra words to test truncation limit across twenty four tokens and ninety bytes cap"),
            examples: Vec::new(),
        }));
    }

    let long_synopsis = "word ".repeat(50);
    let truncated = truncate_meta_summary(
        &long_synopsis,
        MAX_META_SUMMARY_TOKENS,
        MAX_META_SUMMARY_BYTES,
    );
    assert!(truncated.split_whitespace().count() <= MAX_META_SUMMARY_TOKENS);
    assert!(truncated.len() <= MAX_META_SUMMARY_BYTES);

    let branch = Arc::new(BranchDescriptor {
        uid,
        id: branch_id,
        protocol: Protocol::Custom,
        trust: TrustTier::T2,
        endpoint: Endpoint {
            uri: "http://127.0.0.1:9101".to_owned(),
            transport: "http".to_owned(),
        },
        spec_hash: [0x11; 32],
        pinned_desc_hash: [0x22; 32],
        capabilities: Capabilities::default(),
        limits: BranchLimits::default(),
        synopsis: long_synopsis,
        operations: ops,
        status: BranchStatus::Active,
        node_categories: Vec::new(),
        edge_predicates: Vec::new(),
        subgraph_query: false,
    });

    let index = BoundedElementIndex::build_from_branches(
        &[Arc::clone(&branch)],
        ElementIndexBuildConfig::default(),
        &BTreeMap::new(),
    )
    .expect("index build for 10k+ ops");
    assert_eq!(index.element_count(), 10_050);

    let mut snap = Snapshot::empty(1);
    snap.branches.insert(uid, branch);

    let vis = DenyPrefixVisibility {
        blocked_prefix: "secret_",
    };
    let bitset = index.build_visibility_bitset(&snap, &vis);
    assert_eq!(bitset.visible_count(), 10_030);

    let scope = TenantId::default_tenant().scope();
    let hits = index
        .search_masked(&scope, "invoice", None, &bitset, 10)
        .expect("masked search");
    assert_eq!(hits.len(), 10);
    let names: BTreeSet<String> = hits
        .iter()
        .filter_map(|h| h.operation_id.as_ref().map(|o| o.name().to_owned()))
        .collect();
    assert!(names.iter().all(|n| n.starts_with("public_")));
}

// spec: INV-01, INV-02, FED-005
#[test]
fn inv_02_snapshot_handle_pin_remains_lock_free_with_index_and_joins() {
    let branch_u = make_peer_branch(
        "users",
        "type Customer { id: ID! } type Query { users_list: [Customer!]! }",
        vec![proto_op("users_users_list", Some("users_list"))],
        BranchStatus::Active,
    );
    let comp = compose_with_active_joins(&[branch_u], &JoinGraph::empty()).expect("compose");
    let base = Snapshot::empty(0);
    let snap1 = SnapshotBuilder::new(&base, comp.composition)
        .with_auto_index(ElementIndexBuildConfig::default())
        .build();
    assert_eq!(snap1.generation, 1);
    assert_eq!(snap1.index.element_count(), 1);

    let handle = SnapshotHandle::new(snap1);
    let pinned_gen1 = handle.pin();
    assert_eq!(pinned_gen1.generation, 1);
    assert_eq!(handle.generation(), 1);
}

// spec: INV-06, GQL-030, FED-006
#[test]
fn inv_06_snapshot_builder_with_joins_strips_unapproved_object_extend_and_interface_joins() {
    let peer_u_sdl = r#"
        interface CustomerEntity {
          id: ID!
          iface_orders: [String!] @join(to: "orders_orders_list", on: [{ from: "id", to: "customer_id" }], cardinality: ONE_TO_MANY, status: ACTIVE)
        }
        type Customer implements CustomerEntity {
          id: ID!
          iface_orders: [String!] @join(to: "orders_orders_list", on: [{ from: "id", to: "customer_id" }], cardinality: ONE_TO_MANY, status: ACTIVE)
          orders: [String!] @join(to: "orders_orders_list", on: [{ from: "id", to: "customer_id" }], cardinality: ONE_TO_MANY, status: ACTIVE)
        }
        extend type Customer {
          ext_orders: [String!] @join(to: "orders_orders_list", on: [{ from: "id", to: "customer_id" }], cardinality: ONE_TO_MANY, status: ACTIVE)
        }
        type Query {
          users_list: [Customer!]!
        }
    "#;
    let peer_o_sdl = r#"
        type Order {
          id: ID!
          customer_id: String!
        }
        type Query {
          orders_list(customer_id: String): [Order!]!
        }
    "#;

    let branch_u = make_peer_branch(
        "users",
        peer_u_sdl,
        vec![proto_op("users_users_list", Some("users_list"))],
        BranchStatus::Active,
    );
    let branch_o = make_peer_branch(
        "orders",
        peer_o_sdl,
        vec![proto_op("orders_orders_list", Some("orders_list"))],
        BranchStatus::Active,
    );
    let inputs = vec![branch_u.clone(), branch_o];

    // Legacy compose() keeps PROPOSED @join fields AND compose_internal injects Query.__search/__metaGraph.
    let comp = compose(&inputs).expect("compose");
    let proposed_only = JoinGraph::new(vec![JoinEdge {
        id: "j-proposed".to_owned(),
        source_branch: branch_u.uid,
        source_type: "users_Customer".to_owned(),
        field_name: "orders".to_owned(),
        target_operation: "orders.orders_orders_list".parse().expect("op"),
        keys: vec![JoinKeyPair {
            source_field: "id".to_owned(),
            target_argument: "customer_id".to_owned(),
        }],
        cardinality: JoinCardinality::OneToMany,
        strategy: JoinStrategy::ForeachBatch,
        allow_per_key_fallback: false,
        max_depth: None,
        status: JoinStatus::Proposed,
    }]);

    let snap = SnapshotBuilder::new(&Snapshot::empty(0), comp)
        .with_joins(proposed_only)
        .build();
    assert_eq!(snap.joins.active_edge_count(), 0);
    let ExtendedType::Object(cust) = &snap.schema.types["users_Customer"] else {
        panic!("expected users_Customer");
    };
    assert!(!cust.fields.contains_key("orders"));
    assert!(!cust.fields.contains_key("ext_orders"));
    assert!(!cust.fields.contains_key("iface_orders"));

    let ExtendedType::Interface(iface) = &snap.schema.types["users_CustomerEntity"] else {
        panic!("expected users_CustomerEntity");
    };
    assert!(!iface.fields.contains_key("iface_orders"));

    // Programmatic introspection fields survive strip_inactive_join_fields cleanly.
    let ExtendedType::Object(query) = &snap.schema.types["Query"] else {
        panic!("expected Query");
    };
    assert!(query.fields.contains_key("__search"));
    assert!(query.fields.contains_key("__metaGraph"));

    // compose_with_active_joins also filters InterfaceTypeDefinition/Extension when inactive,
    // and IncrementalComposer::quarantine_branch_and_build strips/quarantines joins cleanly.
    let active_graph = JoinGraph::new(vec![
        JoinEdge {
            id: "j-iface".to_owned(),
            source_branch: branch_u.uid,
            source_type: "users_CustomerEntity".to_owned(),
            field_name: "iface_orders".to_owned(),
            target_operation: "orders.orders_orders_list".parse().expect("op"),
            keys: vec![JoinKeyPair {
                source_field: "id".to_owned(),
                target_argument: "customer_id".to_owned(),
            }],
            cardinality: JoinCardinality::OneToMany,
            strategy: JoinStrategy::ForeachBatch,
            allow_per_key_fallback: false,
            max_depth: None,
            status: JoinStatus::Active,
        },
        JoinEdge {
            id: "j-obj-iface".to_owned(),
            source_branch: branch_u.uid,
            source_type: "users_Customer".to_owned(),
            field_name: "iface_orders".to_owned(),
            target_operation: "orders.orders_orders_list".parse().expect("op"),
            keys: vec![JoinKeyPair {
                source_field: "id".to_owned(),
                target_argument: "customer_id".to_owned(),
            }],
            cardinality: JoinCardinality::OneToMany,
            strategy: JoinStrategy::ForeachBatch,
            allow_per_key_fallback: false,
            max_depth: None,
            status: JoinStatus::Active,
        },
    ]);
    let fed_active = compose_with_active_joins(&inputs, &active_graph).expect("compose active");
    let snap_active = SnapshotBuilder::new(&Snapshot::empty(0), fed_active.composition)
        .with_joins(active_graph)
        .build();
    assert_eq!(snap_active.joins.active_edge_count(), 2);

    let mut incr = IncrementalComposer::new();
    let (quarantined_snap, _) = incr
        .quarantine_branch_and_build(
            &snap_active,
            &inputs,
            branch_u.uid,
            gap_core::clock::Timestamp::UNIX_EPOCH,
            "quarantine-test",
            None,
        )
        .expect("quarantine");
    assert_eq!(quarantined_snap.joins.active_edge_count(), 0);
    let ExtendedType::Object(q_cust) = &quarantined_snap.schema.types["users_Customer"] else {
        panic!("expected users_Customer");
    };
    assert!(!q_cust.fields.contains_key("orders"));
    assert!(!q_cust.fields.contains_key("ext_orders"));
    assert!(!q_cust.fields.contains_key("iface_orders"));
}

// spec: FED-005, SEC-082
#[test]
fn fed_005_compute_peer_operation_desc_hash_strips_five_peer_origin_keys_only() {
    use prost_types::{Struct, Value, value::Kind};

    let branch_id: BranchId = "users".parse().expect("branch id");
    let mut base = proto_op("users_list", None);
    let mut input_fields = BTreeMap::new();
    input_fields.insert(
        "\u{FFFF}".to_owned(),
        Value {
            kind: Some(Kind::NumberValue(1e21)),
        },
    );
    input_fields.insert(
        "\u{1F600}".to_owned(),
        Value {
            kind: Some(Kind::NumberValue(-0.0)),
        },
    );
    input_fields.insert(
        "esc".to_owned(),
        Value {
            kind: Some(Kind::StringValue("a\0b'c".to_owned())),
        },
    );
    base.input_schema = Some(Struct {
        fields: input_fields.into_iter().collect(),
    });
    base.annotations
        .insert("gap.peer.subgraph_query".to_owned(), "true".to_owned());
    let h_base = compute_peer_operation_desc_hash(&branch_id, &base).expect("hash base");

    let mut with_origin = base.clone();
    with_origin
        .annotations
        .insert("gap.peer.node_id".to_owned(), "peer-u".to_owned());
    with_origin
        .annotations
        .insert("gap.peer.branch_id".to_owned(), "users".to_owned());
    with_origin
        .annotations
        .insert("gap.peer.spec_hash".to_owned(), "f".repeat(64));
    with_origin
        .annotations
        .insert("gap.peer.desc_hash".to_owned(), "e".repeat(64));
    with_origin
        .annotations
        .insert("gap.peer.remote_operation".to_owned(), "list".to_owned());
    let h_origin = compute_peer_operation_desc_hash(&branch_id, &with_origin).expect("hash origin");
    assert_eq!(h_base, h_origin);

    let mut without_subgraph = base;
    without_subgraph
        .annotations
        .remove("gap.peer.subgraph_query");
    let h_no_sub =
        compute_peer_operation_desc_hash(&branch_id, &without_subgraph).expect("hash no sub");
    assert_ne!(h_base, h_no_sub);
}

// spec: FED-005, FED-006, INV-06, ING-052
#[test]
fn quarantine_branch_and_publish_quarantines_rhs_target_join_and_strips_schema() {
    use gap_core::joingraph::{
        JoinCardinality, JoinEdge, JoinGraph, JoinKeyPair, JoinStatus, JoinStrategy,
    };
    use gap_snapshot::compose::compose_with_active_joins;
    use gap_snapshot::handle::SnapshotBuilder;
    use gap_snapshot::publisher::{PublisherActor, PublisherConfig};

    let branch_u = make_peer_branch(
        "users",
        r#"
            type Customer {
              id: ID!
              orders: [String!] @join(to: "orders_orders_list", on: [{ from: "id", to: "customer_id" }], cardinality: ONE_TO_MANY, status: ACTIVE)
            }
            type Query {
              users_customer(id: ID!): Customer
            }
        "#,
        vec![proto_op("users_users_customer", Some("users_customer"))],
        BranchStatus::Active,
    );
    let branch_o = make_peer_branch(
        "orders",
        r#"
            type Order {
              id: ID!
              customer_id: String!
            }
            type Query {
              orders_list(customer_id: String): [Order!]!
            }
        "#,
        vec![proto_op("orders_orders_list", Some("orders_list"))],
        BranchStatus::Active,
    );
    let inputs = vec![branch_u.clone(), branch_o.clone()];
    let active_graph = JoinGraph::new(vec![JoinEdge {
        id: "j-rhs-target".to_owned(),
        source_branch: branch_u.uid,
        source_type: "users_Customer".to_owned(),
        field_name: "orders".to_owned(),
        target_operation: "orders.orders_orders_list".parse().expect("op"),
        keys: vec![JoinKeyPair {
            source_field: "id".to_owned(),
            target_argument: "customer_id".to_owned(),
        }],
        cardinality: JoinCardinality::OneToMany,
        strategy: JoinStrategy::ForeachBatch,
        allow_per_key_fallback: false,
        max_depth: None,
        status: JoinStatus::Active,
    }]);
    let fed = compose_with_active_joins(&inputs, &active_graph).expect("compose active");
    let snap = SnapshotBuilder::new(&Snapshot::empty(0), fed.composition)
        .with_joins(active_graph)
        .build();
    assert_eq!(snap.joins.active_edge_count(), 1);
    let ExtendedType::Object(cust_before) = &snap.schema.types["users_Customer"] else {
        panic!("expected users_Customer");
    };
    assert!(cust_before.fields.contains_key("orders"));

    let gen1 = snap.generation;
    let pub_actor = PublisherActor::new(
        snap,
        PublisherConfig {
            min_prewarm_pass_rate: 0.0,
            ..PublisherConfig::default()
        },
    );

    // Quarantine the RHS `target_branch` (`branch_o`) while `branch_u` stays Active.
    let _record = pub_actor
        .quarantine_branch_and_publish(branch_o.uid, gen1, gen1, "rhs drift detected")
        .expect("quarantine RHS branch");

    let after = pub_actor.pin();
    assert_eq!(
        after.joins.active_edge_count(),
        0,
        "quarantining RHS target_branch must quarantine the active join edge"
    );
    assert_eq!(
        after.branches.get(&branch_u.uid).map(|b| b.status),
        Some(BranchStatus::Active)
    );
    assert_eq!(
        after.branches.get(&branch_o.uid).map(|b| b.status),
        Some(BranchStatus::Quarantined)
    );
    let ExtendedType::Object(cust_after) = &after.schema.types["users_Customer"] else {
        panic!("expected users_Customer");
    };
    assert!(
        !cust_after.fields.contains_key("orders"),
        "quarantined RHS @join field must be stripped from published schema"
    );
}
