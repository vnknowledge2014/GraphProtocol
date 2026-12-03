//! `tier5_r18_p2_regressions::r23_r24` adversarial regression tests.

use super::*;

// spec: REC-001, SEC-021, SEC-023
#[tokio::test]
async fn r23_p2_bug4_mixed_builtin_metagraph_and_standard_query_excludes_denied_nullable_join_from_provenance()
 {
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Clone)]
    struct R23MixedJoinFactory {
        shop_calls: Arc<AtomicUsize>,
        crm_calls: Arc<AtomicUsize>,
        erp_calls: Arc<AtomicUsize>,
    }

    impl BranchFactory for R23MixedJoinFactory {
        fn build_branch<'a>(
            &'a self,
            _server_file: &'a ServerFile,
            _branch_index: usize,
            branch: &'a gap_core::config::BranchSpec,
            _branch_uid: BranchUid,
        ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
            let bid = branch.id.as_str().to_owned();
            let shop_calls = Arc::clone(&self.shop_calls);
            let crm_calls = Arc::clone(&self.crm_calls);
            let erp_calls = Arc::clone(&self.erp_calls);
            Box::pin(async move {
                if bid == "shop" {
                    let sdl = r#"
type Company { id: ID! title: String! }
type Customer { id: ID! name: String! company: Company }
type Order {
id: ID!
customerId: ID!
customer: Customer @join(to: "crm.custById", on: [{ from: "customerId", to: "id" }], cardinality: MANY_TO_ONE)
}
type Query {
orders: [Order!]! @cost(weight: 1)
}
"#;
                    let desc = ConnectorDescription {
                        connector_id: bid.clone(),
                        connector_version: "1.0.0".to_owned(),
                        ngc_version: "gap/0.1".to_owned(),
                        protocol: ProtoProtocol::Grpc as i32,
                        spec_hash: "84".repeat(32),
                        capabilities: Some(Capabilities {
                            foreach_batch: true,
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
                            key_fields: vec!["id".to_owned()],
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
                        .on_query(move |_, _| {
                            shop_calls.fetch_add(1, Ordering::SeqCst);
                            let row = json!({ "id": "ord-1", "customerId": "cust-1" });
                            Ok(Box::pin(stream::iter(vec![
                                Ok(QueryResponse {
                                    chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                        foreach_index: 0,
                                        rows: vec![json_map_to_prost_struct(
                                            row.as_object().unwrap(),
                                        )],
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
                } else if bid == "crm" {
                    let sdl = r#"
type Company { id: ID! title: String! }
type Customer {
id: ID!
name: String!
companyId: ID!
company: Company @join(to: "erp.companyById", on: [{ from: "companyId", to: "id" }], cardinality: MANY_TO_ONE)
}
type Query {
custById(id: ID!): Customer @cost(weight: 1)
}
"#;
                    let desc = ConnectorDescription {
                        connector_id: bid.clone(),
                        connector_version: "1.0.0".to_owned(),
                        ngc_version: "gap/0.1".to_owned(),
                        protocol: ProtoProtocol::Grpc as i32,
                        spec_hash: "85".repeat(32),
                        capabilities: Some(Capabilities {
                            foreach_batch: true,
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
                            name: "custById".to_owned(),
                            kind: OpKind::Query as i32,
                            description: "custById".to_owned(),
                            side_effect_hint: SideEffectHint::SeNone as i32,
                            idempotent_hint: true,
                            cost_weight: 1,
                            key_fields: vec!["id".to_owned()],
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
                        .on_query(move |_, _| {
                            crm_calls.fetch_add(1, Ordering::SeqCst);
                            let row = json!({
                                "id": "cust-1",
                                "name": "Alice",
                                "companyId": "comp-1"
                            });
                            Ok(Box::pin(stream::iter(vec![
                                Ok(QueryResponse {
                                    chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                        foreach_index: 0,
                                        rows: vec![json_map_to_prost_struct(
                                            row.as_object().unwrap(),
                                        )],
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
                } else {
                    let sdl = r#"
type Company { id: ID! title: String! }
type Query {
companyById(id: ID!): Company @cost(weight: 1)
}
"#;
                    let desc = ConnectorDescription {
                        connector_id: bid.clone(),
                        connector_version: "1.0.0".to_owned(),
                        ngc_version: "gap/0.1".to_owned(),
                        protocol: ProtoProtocol::Grpc as i32,
                        spec_hash: "86".repeat(32),
                        capabilities: Some(Capabilities {
                            foreach_batch: true,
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
                            name: "companyById".to_owned(),
                            kind: OpKind::Query as i32,
                            description: "companyById".to_owned(),
                            side_effect_hint: SideEffectHint::SeNone as i32,
                            idempotent_hint: true,
                            cost_weight: 1,
                            key_fields: vec!["id".to_owned()],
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
                        .on_query(move |_, _| {
                            erp_calls.fetch_add(1, Ordering::SeqCst);
                            let row = json!({ "id": "comp-1", "title": "Acme Corp" });
                            Ok(Box::pin(stream::iter(vec![
                                Ok(QueryResponse {
                                    chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                        foreach_index: 0,
                                        rows: vec![json_map_to_prost_struct(
                                            row.as_object().unwrap(),
                                        )],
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
                }
            })
        }
    }

    let dir = TempDir::new().unwrap();
    let openapi_path = dir.path().join("shop.openapi.json");
    fs::write(
        &openapi_path,
        serde_json::to_vec(&json!({
            "openapi": "3.0.3",
            "info": { "title": "R23 P2 Bug4", "version": "1.0.0" },
            "paths": {}
        }))
        .unwrap(),
    )
    .unwrap();
    let pol_dir = setup_policies(
        dir.path(),
        Some(
            r#"
@id("permit-operator-discover")
permit (
principal == Principal::"operator",
action == Action::"Discover",
resource
) when {
principal.tenant == resource.tenant
};
@id("forbid-crm-customer-company-elem")
forbid (
principal == Principal::"operator",
action == Action::"Execute",
resource == Element::"crm_Customer.company"
);
@id("permit-adm1-adm2-joins-bug4")
permit (
principal,
action in [Action::"Discover", Action::"ProposeSource", Action::"DecideProposal", Action::"AdminSchema", Action::"AdminIngest"],
resource
) when {
(principal == Principal::"adm1" || principal == Principal::"adm2") &&
principal.tenant == resource.tenant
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
[limits]
max_cost_units = 50000
[auth]
allow_anonymous = false
[security]
policy_dir = "{}"
[[api_keys]]
id = "operator"
key_hash = "{hash_op}"
tenant = "acme"
scopes = ["read:all"]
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
trust = "T0"
[branches.openapi]
spec = "shop.openapi.json"
base_url = "https://crm.mock.local"
[[branches]]
id = "erp"
protocol = "openapi"
trust = "T0"
[branches.openapi]
spec = "shop.openapi.json"
base_url = "https://erp.mock.local"
"#,
        sqlite_path.display(),
        pol_dir.display(),
    );
    let toml_path = dir.path().join("gap.toml");
    fs::write(&toml_path, toml).unwrap();
    let sf = ServerFile::load(&toml_path).unwrap();
    let shop_calls = Arc::new(AtomicUsize::new(0));
    let crm_calls = Arc::new(AtomicUsize::new(0));
    let erp_calls = Arc::new(AtomicUsize::new(0));
    let asm = assemble(
        &sf,
        &R23MixedJoinFactory {
            shop_calls: Arc::clone(&shop_calls),
            crm_calls: Arc::clone(&crm_calls),
            erp_calls: Arc::clone(&erp_calls),
        },
    )
    .await
    .unwrap();
    let app = gap_transport::router(Arc::clone(&asm.app_state));

    let (_, b_p, raw_p) = post_graphql(
        &app,
        "key-adm1",
        json!({ "query": "{ gap { proposals { nodes { id status } } } }" }),
    )
    .await;
    for node in b_p["data"]["gap"]["proposals"]["nodes"]
        .as_array()
        .unwrap_or_else(|| panic!("proposals missing: {raw_p}"))
    {
        let pid = node["id"].as_str().unwrap();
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
            let (_, b2, r2) = post_graphql(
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
                "{r2}"
            );
        }
    }
    assert!(
        asm.app_state
            .snapshot
            .pin()
            .joins
            .all_edges()
            .iter()
            .any(|e| e.source_type == "crm_Customer" && e.field_name == "company"),
        "crm_Customer.company join edge must be active: {:?}",
        asm.app_state.snapshot.pin().joins.all_edges()
    );
    shop_calls.store(0, Ordering::SeqCst);
    crm_calls.store(0, Ordering::SeqCst);
    erp_calls.store(0, Ordering::SeqCst);

    let mixed_q = r#"{
        gap { metaGraph { branches { id } } }
        orders {
            id
            customer {
                id
                name
                company { id title }
            }
        }
    }"#;
    let (st, body, raw) = post_graphql(&app, "key-operator", json!({ "query": mixed_q })).await;
    assert_eq!(st, StatusCode::OK, "mixed query: {raw}");
    assert_eq!(shop_calls.load(Ordering::SeqCst), 1);
    assert_eq!(crm_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        erp_calls.load(Ordering::SeqCst),
        0,
        "denied nullable @join must not invoke erp"
    );
    assert!(
        body["data"]["gap"]["metaGraph"]["branches"]
            .as_array()
            .is_some_and(|a| !a.is_empty()),
        "metaGraph must be populated: {raw}"
    );
    assert!(
        body["data"]["orders"][0]["customer"]["company"].is_null(),
        "forbidden nullable @join must resolve to null: {raw}"
    );
    assert_eq!(
        body["extensions"]["gap"]["partial"], true,
        "partial must be true: {raw}"
    );
    assert!(
        body["errors"].as_array().is_some_and(|errs| errs
            .iter()
            .any(|e| e["extensions"]["code"] == "GAP_FORBIDDEN")),
        "GAP_FORBIDDEN error must be emitted for denied @join: {raw}"
    );
    let prov = body["extensions"]["gap"]["provenance"]
        .as_array()
        .unwrap_or_else(|| panic!("mixed response missing provenance: {raw}"));
    assert!(
        prov.iter().any(|p| p["operation"] == "shop.orders"),
        "provenance must include shop.orders: {raw}"
    );
    assert!(
        prov.iter().any(|p| p["operation"] == "crm.custById"),
        "provenance must include crm.custById: {raw}"
    );
    assert!(
        !prov
            .iter()
            .any(|p| p["branch"] == "erp" || p["operation"] == "erp.companyById"),
        "provenance must exclude Cedar-denied unexecuted @join erp.companyById: {raw}"
    );
}

// spec: FLOW-007, FLOW-003, SEC-021, INV-04
#[tokio::test]
async fn r24_p2_bug1_colliding_variables_and_bindings_cannot_bypass_cedar_or_step0_authz() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Clone)]
    struct R24CollidingVarFactory {
        shop_calls: Arc<AtomicUsize>,
        t2_calls: Arc<AtomicUsize>,
        mut_calls: Arc<AtomicUsize>,
        allowed_calls: Arc<AtomicUsize>,
    }

    impl BranchFactory for R24CollidingVarFactory {
        fn build_branch<'a>(
            &'a self,
            _server_file: &'a ServerFile,
            _branch_index: usize,
            branch: &'a gap_core::config::BranchSpec,
            _branch_uid: BranchUid,
        ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
            let bid = branch.id.as_str().to_owned();
            let shop_calls = Arc::clone(&self.shop_calls);
            let t2_calls = Arc::clone(&self.t2_calls);
            let mut_calls = Arc::clone(&self.mut_calls);
            let allowed_calls = Arc::clone(&self.allowed_calls);
            Box::pin(async move {
                if bid == "shop" {
                    let sdl = r#"
type FlagResult { flag: Boolean! }
type MutAck { id: ID! ok: Boolean! }
type PublicOrder { id: ID! }
type Query {
getFlag(val: Boolean): FlagResult! @cost(weight: 1)
publicOrders: [PublicOrder!]! @cost(weight: 1)
}
type Mutation {
deleteOrder(id: ID!): MutAck! @sideEffect(level: IRREVERSIBLE) @compensate(with: "noopComp")
noopComp(compensationToken: String): Boolean! @sideEffect(level: NONE)
}
"#;
                    let desc = ConnectorDescription {
                        connector_id: bid.clone(),
                        connector_version: "1.0.0".to_owned(),
                        ngc_version: "gap/0.1".to_owned(),
                        protocol: ProtoProtocol::Grpc as i32,
                        spec_hash: "91".repeat(32),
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
                        operations: vec![
                            OperationDescriptor {
                                name: "getFlag".to_owned(),
                                kind: OpKind::Query as i32,
                                description: "getFlag".to_owned(),
                                side_effect_hint: SideEffectHint::SeNone as i32,
                                idempotent_hint: true,
                                cost_weight: 1,
                                ..OperationDescriptor::default()
                            },
                            OperationDescriptor {
                                name: "publicOrders".to_owned(),
                                kind: OpKind::Query as i32,
                                description: "publicOrders".to_owned(),
                                side_effect_hint: SideEffectHint::SeNone as i32,
                                idempotent_hint: true,
                                cost_weight: 1,
                                ..OperationDescriptor::default()
                            },
                            OperationDescriptor {
                                name: "deleteOrder".to_owned(),
                                kind: OpKind::Mutation as i32,
                                description: "deleteOrder".to_owned(),
                                side_effect_hint: SideEffectHint::SeIrreversible as i32,
                                idempotent_hint: false,
                                compensation_operation: "noopComp".to_owned(),
                                cost_weight: 1,
                                ..OperationDescriptor::default()
                            },
                            OperationDescriptor {
                                name: "noopComp".to_owned(),
                                kind: OpKind::Mutation as i32,
                                description: "noopComp".to_owned(),
                                side_effect_hint: SideEffectHint::SeNone as i32,
                                idempotent_hint: true,
                                cost_weight: 1,
                                ..OperationDescriptor::default()
                            },
                        ],
                        ..ConnectorDescription::default()
                    };
                    let conn = MockConnector::new()
                        .on_describe(move |_, _| {
                            Ok(DescribeResponse {
                                description: Some(desc.clone()),
                                ..DescribeResponse::default()
                            })
                        })
                        .on_query(move |req, _| {
                            if req.operation == "publicOrders" {
                                allowed_calls.fetch_add(1, Ordering::SeqCst);
                                let row = json!({ "id": "pub-1" });
                                return Ok(Box::pin(stream::iter(vec![
                                    Ok(QueryResponse {
                                        chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                            foreach_index: 0,
                                            rows: vec![json_map_to_prost_struct(
                                                row.as_object().unwrap(),
                                            )],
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
                            shop_calls.fetch_add(1, Ordering::SeqCst);
                            let val = req
                                .arguments
                                .as_ref()
                                .and_then(|s| s.fields.get("val"))
                                .and_then(|v| match v.kind {
                                    Some(prost_types::value::Kind::BoolValue(b)) => Some(b),
                                    _ => None,
                                })
                                .unwrap_or(false);
                            let row = json!({ "flag": val });
                            Ok(Box::pin(stream::iter(vec![
                                Ok(QueryResponse {
                                    chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                        foreach_index: 0,
                                        rows: vec![json_map_to_prost_struct(
                                            row.as_object().unwrap(),
                                        )],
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
                        .on_mutate(move |_, _| {
                            mut_calls.fetch_add(1, Ordering::SeqCst);
                            let res = json!({ "id": "del-1", "ok": true });
                            Ok(MutateResponse {
                                outcome: MutationOutcome::OutcomeApplied as i32,
                                was_replayed: false,
                                result: Some(json_map_to_prost_struct(res.as_object().unwrap())),
                                dry_run_report: None,
                                compensation_token: "tok-1".to_owned(),
                                error: None,
                            })
                        });
                    wrap_connector(&branch.id, conn).await
                } else {
                    let sdl = r#"
type SecretOrder { id: ID! note: String! }
type Query {
secretOrders: [SecretOrder!]! @cost(weight: 1)
}
"#;
                    let desc = ConnectorDescription {
                        connector_id: bid.clone(),
                        connector_version: "1.0.0".to_owned(),
                        ngc_version: "gap/0.1".to_owned(),
                        protocol: ProtoProtocol::Grpc as i32,
                        spec_hash: "92".repeat(32),
                        capabilities: Some(Capabilities {
                            foreach_batch: true,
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
                            name: "secretOrders".to_owned(),
                            kind: OpKind::Query as i32,
                            description: "secretOrders".to_owned(),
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
                        .on_query(move |_, _| {
                            t2_calls.fetch_add(1, Ordering::SeqCst);
                            let row = json!({ "id": "s-1", "note": "secret" });
                            Ok(Box::pin(stream::iter(vec![
                                Ok(QueryResponse {
                                    chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                        foreach_index: 0,
                                        rows: vec![json_map_to_prost_struct(
                                            row.as_object().unwrap(),
                                        )],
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
                }
            })
        }
    }

    let dir = TempDir::new().unwrap();
    let openapi_path = dir.path().join("shop.openapi.json");
    fs::write(
        &openapi_path,
        serde_json::to_vec(&json!({
            "openapi": "3.0.3",
            "info": { "title": "R24 P2 Bug1", "version": "1.0.0" },
            "paths": {}
        }))
        .unwrap(),
    )
    .unwrap();
    let pol_dir = setup_policies(
        dir.path(),
        Some(
            r#"
@id("permit-operator-discover")
permit (
principal == Principal::"operator",
action == Action::"Discover",
resource
) when {
principal.tenant == resource.tenant
};
@id("forbid-operator-secret-orders")
forbid (
principal == Principal::"operator",
action == Action::"Execute",
resource == Operation::"untrusted.secretOrders"
);
@id("forbid-operator-delete-order")
forbid (
principal == Principal::"operator",
action == Action::"Mutate",
resource == Operation::"shop.deleteOrder"
);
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
[limits]
max_cost_units = 50000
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
    let shop_calls = Arc::new(AtomicUsize::new(0));
    let t2_calls = Arc::new(AtomicUsize::new(0));
    let mut_calls = Arc::new(AtomicUsize::new(0));
    let allowed_calls = Arc::new(AtomicUsize::new(0));
    let asm = assemble(
        &sf,
        &R24CollidingVarFactory {
            shop_calls: Arc::clone(&shop_calls),
            t2_calls: Arc::clone(&t2_calls),
            mut_calls: Arc::clone(&mut_calls),
            allowed_calls: Arc::clone(&allowed_calls),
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

    // PROBE 2A: `gap.pipeline` with colliding `variables: { skipSecret: true }` + `bindings[].toVar: "skipSecret"`
    // MUST reject at Step 0 with `GAP_FORBIDDEN` (`shop_calls == 0`, `t2_calls == 0`).
    shop_calls.store(0, Ordering::SeqCst);
    t2_calls.store(0, Ordering::SeqCst);
    let (st_2a, b_2a, raw_2a) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": r#"query {
                gap {
                    pipeline(input: {
                        steps: [
                            { id: "s0", gapql: "query { getFlag(val: false) { flag } }" }
                            {
                                id: "s1"
                                dependsOn: ["s0"]
                                bindings: [{ fromStep: "s0", path: "/getFlag/flag", toVar: "skipSecret", mode: VALUE }]
                                variables: { skipSecret: true }
                                gapql: "query($skipSecret: Boolean!) { secretOrders @skip(if: $skipSecret) { id note } }"
                            }
                        ]
                    }) { state steps { id status data errors { code message } } }
                }
            }"#
        }),
    )
    .await;
    assert!(
        st_2a == StatusCode::OK || st_2a == StatusCode::FORBIDDEN,
        "PROBE 2A unexpected status {st_2a}: {raw_2a}"
    );
    assert_eq!(
        shop_calls.load(Ordering::SeqCst),
        0,
        "PROBE 2A must reject at Step 0 before s0 runs: {raw_2a}"
    );
    assert_eq!(
        t2_calls.load(Ordering::SeqCst),
        0,
        "PROBE 2A must NOT execute forbidden untrusted.secretOrders: {raw_2a}"
    );
    assert!(
        b_2a["errors"]
            .as_array()
            .is_some_and(|e| e.iter().any(|x| x["extensions"]["code"] == "GAP_FORBIDDEN"))
            || b_2a["data"]["gap"]["pipeline"]["state"] == "FAILED",
        "PROBE 2A expected GAP_FORBIDDEN / FAILED: {raw_2a}"
    );
    assert!(
        !raw_2a.contains("\"secret\""),
        "PROBE 2A leaked forbidden secretOrders data: {raw_2a}"
    );

    // PROBE 2B: `submitTask` with colliding `variables: { skipSecret: true }` (and null type-mismatch variant)
    // MUST reject synchronously at Step 0 with 403 `GAP_FORBIDDEN` (`shop_calls == 0`, `t2_calls == 0`).
    for colliding_vars in [json!({ "skipSecret": true }), json!({ "skipSecret": null })] {
        shop_calls.store(0, Ordering::SeqCst);
        t2_calls.store(0, Ordering::SeqCst);
        let (st_2b, b_2b, raw_2b) = post_graphql(
            &app,
            "key-operator",
            json!({
                "query": r#"mutation($v: JSON!) {
                    gap {
                        submitTask(input: {
                            strategy: DAG
                            steps: [
                                { id: "s0", gapql: "query { getFlag(val: false) { flag } }" }
                                {
                                    id: "s1"
                                    dependsOn: ["s0"]
                                    bindings: [{ fromStep: "s0", path: "/getFlag/flag", toVar: "skipSecret", mode: VALUE }]
                                    variables: $v
                                    gapql: "query($skipSecret: Boolean!) { secretOrders @skip(if: $skipSecret) { id note } }"
                                }
                            ]
                        }) { id state }
                    }
                }"#,
                "variables": { "v": colliding_vars }
            }),
        )
        .await;
        assert_eq!(
            st_2b,
            StatusCode::FORBIDDEN,
            "PROBE 2B must reject synchronously with 403 for {colliding_vars}: {raw_2b}"
        );
        assert_eq!(
            b_2b["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN",
            "PROBE 2B expected GAP_FORBIDDEN: {raw_2b}"
        );
        assert_eq!(
            shop_calls.load(Ordering::SeqCst),
            0,
            "PROBE 2B must NOT run s0 before Step-0 authz rejects: {raw_2b}"
        );
        assert_eq!(t2_calls.load(Ordering::SeqCst), 0);
    }

    // PROBE 2C: `runPipeline(saga: true)` on Cedar-forbidden mutation `shop.deleteOrder`
    // with colliding `variables: { skipMut: true }` MUST reject at Step 0 (`shop_calls == 0`, `mut_calls == 0`).
    shop_calls.store(0, Ordering::SeqCst);
    mut_calls.store(0, Ordering::SeqCst);
    let (st_2c, b_2c, raw_2c) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": r#"mutation {
                gap {
                    runPipeline(input: {
                        saga: true
                        steps: [
                            { id: "s0", gapql: "query { getFlag(val: false) { flag } }" }
                            {
                                id: "s1"
                                dependsOn: ["s0"]
                                bindings: [{ fromStep: "s0", path: "/getFlag/flag", toVar: "skipMut", mode: VALUE }]
                                variables: { skipMut: true }
                                gapql: "mutation($skipMut: Boolean!) { deleteOrder(id: \"ord-1\") @skip(if: $skipMut) { id ok } }"
                            }
                        ]
                    }) { state steps { id status data errors { code message } } }
                }
            }"#
        }),
    )
    .await;
    assert!(
        st_2c == StatusCode::OK || st_2c == StatusCode::FORBIDDEN,
        "PROBE 2C unexpected status {st_2c}: {raw_2c}"
    );
    assert_eq!(
        shop_calls.load(Ordering::SeqCst),
        0,
        "PROBE 2C must reject at Step 0 before s0 runs: {raw_2c}"
    );
    assert_eq!(mut_calls.load(Ordering::SeqCst), 0);
    assert!(
        b_2c["errors"]
            .as_array()
            .is_some_and(|e| e.iter().any(|x| x["extensions"]["code"] == "GAP_FORBIDDEN"))
            || b_2c["data"]["gap"]["runPipeline"]["state"] == "FAILED",
        "PROBE 2C expected GAP_FORBIDDEN / FAILED: {raw_2c}"
    );

    // Positive control: permitted `shop.publicOrders` with colliding `variables: { skipPub: false }`
    // overridden by runtime VALUE binding `skipPub = true` must execute s0 (`shop_calls == 1`),
    // skip s1 (`allowed_calls == 0`), and exclude `shop.publicOrders` from provenance & VC receipt.
    shop_calls.store(0, Ordering::SeqCst);
    allowed_calls.store(0, Ordering::SeqCst);
    let (st_pos, b_pos, raw_pos) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": r#"query {
                gap {
                    pipeline(input: {
                        steps: [
                            { id: "s0", gapql: "query { getFlag(val: true) { flag } }" }
                            {
                                id: "s1"
                                dependsOn: ["s0"]
                                bindings: [{ fromStep: "s0", path: "/getFlag/flag", toVar: "skipPub", mode: VALUE }]
                                variables: { skipPub: false }
                                gapql: "query($skipPub: Boolean!) { publicOrders @skip(if: $skipPub) { id } }"
                            }
                        ]
                    }) { state steps { id status data } }
                }
            }"#,
            "extensions": { "gap": { "features": ["executionReceipt"] } }
        }),
    )
    .await;
    assert_eq!(st_pos, StatusCode::OK, "positive control: {raw_pos}");
    assert_eq!(b_pos["data"]["gap"]["pipeline"]["state"], "COMPLETED");
    assert_eq!(shop_calls.load(Ordering::SeqCst), 1);
    assert_eq!(allowed_calls.load(Ordering::SeqCst), 0);
    let prov_pos = b_pos["extensions"]["gap"]["provenance"]
        .as_array()
        .expect("pos provenance");
    assert!(
        !prov_pos
            .iter()
            .any(|p| p["operation"] == "shop.publicOrders"),
        "runtime-skipped publicOrders must not be in provenance: {raw_pos}"
    );
    let ver_pos = verify_execution_receipt_json(
        &serde_json::to_string(&b_pos["extensions"]["gap"]["receipt"]).unwrap(),
        &vk,
        &ReceiptVerifyOptions::default(),
    )
    .expect("pos receipt must verify");
    assert!(
        !ver_pos
            .receipt
            .credential_subject
            .branches
            .iter()
            .any(|b| b.operation_id == "shop.publicOrders"),
        "runtime-skipped publicOrders must not be in VC branches: {raw_pos}"
    );
}

// spec: REC-003, REC-009, SEC-021, SEC-023
#[tokio::test]
async fn r24_p2_bug2_standard_query_and_mixed_builtin_receipts_exclude_unexecuted_joins_and_taint()
{
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Clone)]
    struct R24JoinReceiptFactory {
        shop_calls: Arc<AtomicUsize>,
        crm_calls: Arc<AtomicUsize>,
        return_mode: Arc<AtomicUsize>, // 0 = empty [], 1 = DeniedNode only, 2 = non-empty Order
    }

    impl BranchFactory for R24JoinReceiptFactory {
        fn build_branch<'a>(
            &'a self,
            _server_file: &'a ServerFile,
            _branch_index: usize,
            branch: &'a gap_core::config::BranchSpec,
            _branch_uid: BranchUid,
        ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
            let bid = branch.id.as_str().to_owned();
            let shop_calls = Arc::clone(&self.shop_calls);
            let crm_calls = Arc::clone(&self.crm_calls);
            let return_mode = Arc::clone(&self.return_mode);
            Box::pin(async move {
                if bid == "shop" {
                    let sdl = r#"
type Customer { id: ID! name: String! note: String! }
interface Node { id: ID! }
type AllowedNode implements Node {
id: ID!
customerId: ID!
customer: Customer @join(to: "crm.custById", on: [{ from: "customerId", to: "id" }], cardinality: MANY_TO_ONE)
}
type DeniedNode implements Node {
id: ID!
customerId: ID!
customer: Customer @join(to: "crm.custById", on: [{ from: "customerId", to: "id" }], cardinality: MANY_TO_ONE)
}
type Order {
id: ID!
customerId: ID!
customer: Customer @join(to: "crm.custById", on: [{ from: "customerId", to: "id" }], cardinality: MANY_TO_ONE)
}
type Query {
orders: [Order!]! @cost(weight: 1)
nodes: [Node!]! @cost(weight: 1)
}
"#;
                    let desc = ConnectorDescription {
                        connector_id: bid.clone(),
                        connector_version: "1.0.0".to_owned(),
                        ngc_version: "gap/0.1".to_owned(),
                        protocol: ProtoProtocol::Grpc as i32,
                        spec_hash: "93".repeat(32),
                        capabilities: Some(Capabilities {
                            foreach_batch: true,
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
                            OperationDescriptor {
                                name: "orders".to_owned(),
                                kind: OpKind::Query as i32,
                                description: "orders".to_owned(),
                                side_effect_hint: SideEffectHint::SeNone as i32,
                                idempotent_hint: true,
                                cost_weight: 1,
                                key_fields: vec!["id".to_owned()],
                                ..OperationDescriptor::default()
                            },
                            OperationDescriptor {
                                name: "nodes".to_owned(),
                                kind: OpKind::Query as i32,
                                description: "nodes".to_owned(),
                                side_effect_hint: SideEffectHint::SeNone as i32,
                                idempotent_hint: true,
                                cost_weight: 1,
                                key_fields: vec!["id".to_owned()],
                                ..OperationDescriptor::default()
                            },
                        ],
                        ..ConnectorDescription::default()
                    };
                    let conn = MockConnector::new()
                        .on_describe(move |_, _| {
                            Ok(DescribeResponse {
                                description: Some(desc.clone()),
                                ..DescribeResponse::default()
                            })
                        })
                        .on_query(move |req, _| {
                            shop_calls.fetch_add(1, Ordering::SeqCst);
                            let mode = return_mode.load(Ordering::SeqCst);
                            let rows = if req.operation == "nodes" && mode == 1 {
                                vec![json_map_to_prost_struct(
                                    json!({
                                        "__typename": "shop_DeniedNode",
                                        "id": "n-1",
                                        "customerId": "cust-1"
                                    })
                                    .as_object()
                                    .unwrap(),
                                )]
                            } else if req.operation == "nodes" && mode == 2 {
                                vec![json_map_to_prost_struct(
                                    json!({
                                        "__typename": "shop_AllowedNode",
                                        "id": "n-2",
                                        "customerId": "cust-1"
                                    })
                                    .as_object()
                                    .unwrap(),
                                )]
                            } else if req.operation == "orders" && mode == 2 {
                                vec![json_map_to_prost_struct(
                                    json!({
                                        "id": "ord-1",
                                        "customerId": "cust-1"
                                    })
                                    .as_object()
                                    .unwrap(),
                                )]
                            } else {
                                Vec::new()
                            };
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
                } else {
                    let sdl = r#"
type Customer { id: ID! name: String! note: String! @pii(kind: "NOTE") }
type Query {
custById(id: ID!): Customer @cost(weight: 1)
}
"#;
                    let desc = ConnectorDescription {
                        connector_id: bid.clone(),
                        connector_version: "1.0.0".to_owned(),
                        ngc_version: "gap/0.1".to_owned(),
                        protocol: ProtoProtocol::Grpc as i32,
                        spec_hash: "94".repeat(32),
                        capabilities: Some(Capabilities {
                            foreach_batch: true,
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
                            name: "custById".to_owned(),
                            kind: OpKind::Query as i32,
                            description: "custById".to_owned(),
                            side_effect_hint: SideEffectHint::SeNone as i32,
                            idempotent_hint: true,
                            cost_weight: 1,
                            key_fields: vec!["id".to_owned()],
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
                        .on_query(move |_, _| {
                            crm_calls.fetch_add(1, Ordering::SeqCst);
                            let row = json!({
                                "id": "cust-1",
                                "name": "Alice",
                                "note": "pii-secret"
                            });
                            Ok(Box::pin(stream::iter(vec![
                                Ok(QueryResponse {
                                    chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                        foreach_index: 0,
                                        rows: vec![json_map_to_prost_struct(
                                            row.as_object().unwrap(),
                                        )],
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
                }
            })
        }
    }

    let dir = TempDir::new().unwrap();
    let openapi_path = dir.path().join("shop.openapi.json");
    fs::write(
        &openapi_path,
        serde_json::to_vec(&json!({
            "openapi": "3.0.3",
            "info": { "title": "R24 P2 Bug2", "version": "1.0.0" },
            "paths": {}
        }))
        .unwrap(),
    )
    .unwrap();
    let pol_dir = setup_policies(
        dir.path(),
        Some(
            r#"
@id("permit-operator-discover")
permit (
principal == Principal::"operator",
action == Action::"Discover",
resource
) when {
principal.tenant == resource.tenant
};
@id("forbid-denied-node-customer")
forbid (
principal == Principal::"operator",
action == Action::"Execute",
resource == Element::"shop_DeniedNode.customer"
);
@id("permit-adm1-adm2-joins-r24")
permit (
principal,
action in [Action::"Discover", Action::"ProposeSource", Action::"DecideProposal", Action::"AdminSchema", Action::"AdminIngest"],
resource
) when {
(principal == Principal::"adm1" || principal == Principal::"adm2") &&
principal.tenant == resource.tenant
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
[audit]
sync_read_receipts = true
[limits]
max_cost_units = 50000
[auth]
allow_anonymous = false
[security]
policy_dir = "{}"
[[api_keys]]
id = "operator"
key_hash = "{hash_op}"
tenant = "acme"
scopes = ["read:all"]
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
"#,
        sqlite_path.display(),
        pol_dir.display(),
    );
    let toml_path = dir.path().join("gap.toml");
    fs::write(&toml_path, toml).unwrap();
    let sf = ServerFile::load(&toml_path).unwrap();
    let shop_calls = Arc::new(AtomicUsize::new(0));
    let crm_calls = Arc::new(AtomicUsize::new(0));
    let return_mode = Arc::new(AtomicUsize::new(2));
    let asm = assemble(
        &sf,
        &R24JoinReceiptFactory {
            shop_calls: Arc::clone(&shop_calls),
            crm_calls: Arc::clone(&crm_calls),
            return_mode: Arc::clone(&return_mode),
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

    let (_, b_p, raw_p) = post_graphql(
        &app,
        "key-adm1",
        json!({ "query": "{ gap { proposals { nodes { id status } } } }" }),
    )
    .await;
    for node in b_p["data"]["gap"]["proposals"]["nodes"]
        .as_array()
        .unwrap_or_else(|| panic!("proposals missing: {raw_p}"))
    {
        let pid = node["id"].as_str().unwrap();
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
            let (_, b2, r2) = post_graphql(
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
                "{r2}"
            );
        }
    }
    assert!(
        !asm.app_state.snapshot.pin().joins.all_edges().is_empty(),
        "join edges must be active"
    );

    // PROBE 1A: StandardQuery empty LHS -> crm_calls == 0, receipt excludes crm.custById, taint clean.
    return_mode.store(0, Ordering::SeqCst);
    shop_calls.store(0, Ordering::SeqCst);
    crm_calls.store(0, Ordering::SeqCst);
    let (st_1a, b_1a, raw_1a) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": "{ orders { id customer { id name note } } }",
            "extensions": { "gap": { "features": ["executionReceipt"] } }
        }),
    )
    .await;
    assert_eq!(st_1a, StatusCode::OK, "PROBE 1A: {raw_1a}");
    assert_eq!(shop_calls.load(Ordering::SeqCst), 1);
    assert_eq!(crm_calls.load(Ordering::SeqCst), 0);
    let ver_1a = verify_execution_receipt_json(
        &serde_json::to_string(&b_1a["extensions"]["gap"]["receipt"]).unwrap(),
        &vk,
        &ReceiptVerifyOptions::default(),
    )
    .expect("PROBE 1A receipt verify");
    let cs_1a = &ver_1a.receipt.credential_subject;
    assert!(
        cs_1a
            .branches
            .iter()
            .any(|b| b.operation_id == "shop.orders")
            && !cs_1a
                .branches
                .iter()
                .any(|b| b.operation_id == "crm.custById"),
        "PROBE 1A VC branches must exclude unexecuted crm.custById: {raw_1a}"
    );
    let ts_1a = cs_1a.taint_summary.expect("PROBE 1A taintSummary");
    assert!(
        !ts_1a.untrusted_input && !ts_1a.sensitive_access && !ts_1a.side_effect,
        "PROBE 1A taintSummary must be clean: {ts_1a:?}"
    );

    // PROBE 1B: MixedBuiltin empty LHS -> provenance & VC branches match and exclude crm.custById, taint clean.
    shop_calls.store(0, Ordering::SeqCst);
    crm_calls.store(0, Ordering::SeqCst);
    let (st_1b, b_1b, raw_1b) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": "{ gap { metaGraph { branches { id } } } orders { id customer { id name note } } }",
            "extensions": { "gap": { "features": ["executionReceipt"] } }
        }),
    )
    .await;
    assert_eq!(st_1b, StatusCode::OK, "PROBE 1B: {raw_1b}");
    assert_eq!(shop_calls.load(Ordering::SeqCst), 1);
    assert_eq!(crm_calls.load(Ordering::SeqCst), 0);
    let prov_1b = b_1b["extensions"]["gap"]["provenance"]
        .as_array()
        .expect("PROBE 1B provenance");
    assert!(
        !prov_1b.iter().any(|p| p["operation"] == "crm.custById"),
        "PROBE 1B provenance must exclude crm.custById: {raw_1b}"
    );
    let ver_1b = verify_execution_receipt_json(
        &serde_json::to_string(&b_1b["extensions"]["gap"]["receipt"]).unwrap(),
        &vk,
        &ReceiptVerifyOptions::default(),
    )
    .expect("PROBE 1B receipt verify");
    let cs_1b = &ver_1b.receipt.credential_subject;
    assert!(
        cs_1b
            .branches
            .iter()
            .any(|b| b.operation_id == "shop.orders")
            && !cs_1b
                .branches
                .iter()
                .any(|b| b.operation_id == "crm.custById"),
        "PROBE 1B VC branches must match provenance and exclude crm.custById: {raw_1b}"
    );
    let ts_1b = cs_1b.taint_summary.expect("PROBE 1B taintSummary");
    assert!(
        !ts_1b.untrusted_input && !ts_1b.sensitive_access && !ts_1b.side_effect,
        "PROBE 1B taintSummary must be clean: {ts_1b:?}"
    );

    // PROBE 1C: MixedBuiltin polymorphic DeniedNode-only -> crm_calls == 0, branches excludes crm.custById, taint clean.
    return_mode.store(1, Ordering::SeqCst);
    shop_calls.store(0, Ordering::SeqCst);
    crm_calls.store(0, Ordering::SeqCst);
    let (st_1c, b_1c, raw_1c) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": "{ gap { metaGraph { branches { id } } } nodes { __typename id ... on shop_AllowedNode { customer { id note } } ... on shop_DeniedNode { customer { id note } } } }",
            "extensions": { "gap": { "features": ["executionReceipt"] } }
        }),
    )
    .await;
    assert_eq!(st_1c, StatusCode::OK, "PROBE 1C: {raw_1c}");
    assert_eq!(shop_calls.load(Ordering::SeqCst), 1);
    assert_eq!(crm_calls.load(Ordering::SeqCst), 0);
    let ver_1c = verify_execution_receipt_json(
        &serde_json::to_string(&b_1c["extensions"]["gap"]["receipt"]).unwrap(),
        &vk,
        &ReceiptVerifyOptions::default(),
    )
    .expect("PROBE 1C receipt verify");
    let cs_1c = &ver_1c.receipt.credential_subject;
    assert!(
        cs_1c
            .branches
            .iter()
            .any(|b| b.operation_id == "shop.nodes")
            && !cs_1c
                .branches
                .iter()
                .any(|b| b.operation_id == "crm.custById"),
        "PROBE 1C VC branches must exclude crm.custById: {raw_1c}"
    );
    let ts_1c = cs_1c.taint_summary.expect("PROBE 1C taintSummary");
    assert!(
        !ts_1c.untrusted_input && !ts_1c.sensitive_access && !ts_1c.side_effect,
        "PROBE 1C taintSummary must not mark sensitiveAccess=true from denied/unexecuted join: {ts_1c:?}"
    );

    // PROBE 1D (sibling MixedPipeline empty LHS): provenance & VC branches exclude crm.custById, taint clean.
    return_mode.store(0, Ordering::SeqCst);
    shop_calls.store(0, Ordering::SeqCst);
    crm_calls.store(0, Ordering::SeqCst);
    let (st_1d, b_1d, raw_1d) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": r#"{
                gap {
                    pipeline(input: {
                        steps: [{ id: "s0", gapql: "{ orders { id } }" }]
                    }) { state }
                }
                orders { id customer { id name note } }
            }"#,
            "extensions": { "gap": { "features": ["executionReceipt"] } }
        }),
    )
    .await;
    assert_eq!(st_1d, StatusCode::OK, "PROBE 1D MixedPipeline: {raw_1d}");
    assert_eq!(crm_calls.load(Ordering::SeqCst), 0);
    let prov_1d = b_1d["extensions"]["gap"]["provenance"]
        .as_array()
        .expect("PROBE 1D provenance");
    assert!(
        !prov_1d.iter().any(|p| p["operation"] == "crm.custById"),
        "PROBE 1D provenance must exclude crm.custById: {raw_1d}"
    );
    let ver_1d = verify_execution_receipt_json(
        &serde_json::to_string(&b_1d["extensions"]["gap"]["receipt"]).unwrap(),
        &vk,
        &ReceiptVerifyOptions::default(),
    )
    .expect("PROBE 1D receipt verify");
    let cs_1d = &ver_1d.receipt.credential_subject;
    assert!(
        cs_1d
            .branches
            .iter()
            .any(|b| b.operation_id == "shop.orders")
            && !cs_1d
                .branches
                .iter()
                .any(|b| b.operation_id == "crm.custById"),
        "PROBE 1D VC branches must exclude crm.custById: {raw_1d}"
    );
    let ts_1d = cs_1d.taint_summary.expect("PROBE 1D taintSummary");
    assert!(
        !ts_1d.untrusted_input && !ts_1d.sensitive_access && !ts_1d.side_effect,
        "PROBE 1D taintSummary must be clean: {ts_1d:?}"
    );

    // Positive control: StandardQuery & MixedBuiltin with non-empty LHS (`crm_calls == 1`)
    // MUST include crm.custById in branches and set untrustedInput=true, sensitiveAccess=true.
    return_mode.store(2, Ordering::SeqCst);
    shop_calls.store(0, Ordering::SeqCst);
    crm_calls.store(0, Ordering::SeqCst);
    let (st_pos, b_pos, raw_pos) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": "{ gap { metaGraph { branches { id } } } orders { id customer { id name note } } }",
            "extensions": { "gap": { "features": ["executionReceipt"] } }
        }),
    )
    .await;
    assert_eq!(st_pos, StatusCode::OK, "positive join: {raw_pos}");
    assert_eq!(shop_calls.load(Ordering::SeqCst), 1);
    assert_eq!(crm_calls.load(Ordering::SeqCst), 1);
    let ver_pos = verify_execution_receipt_json(
        &serde_json::to_string(&b_pos["extensions"]["gap"]["receipt"]).unwrap(),
        &vk,
        &ReceiptVerifyOptions::default(),
    )
    .expect("positive join receipt verify");
    let cs_pos = &ver_pos.receipt.credential_subject;
    assert!(
        cs_pos
            .branches
            .iter()
            .any(|b| b.operation_id == "shop.orders")
            && cs_pos
                .branches
                .iter()
                .any(|b| b.operation_id == "crm.custById"),
        "positive join VC branches must include executed crm.custById: {raw_pos}"
    );
    let ts_pos = cs_pos.taint_summary.expect("positive join taintSummary");
    assert!(
        ts_pos.untrusted_input && ts_pos.sensitive_access && !ts_pos.side_effect,
        "positive join taintSummary must mark untrustedInput=true and sensitiveAccess=true: {ts_pos:?}"
    );
}
