//! `tier5_r14_p2_regressions::r16` adversarial regression tests.

use super::*;

// spec: GQL-020, SEC-084
#[tokio::test]
async fn r16_p2_bug4_standard_query_skipped_t2_does_not_deny_or_poison_session_risk() {
    #[derive(Clone)]
    struct T0AndT2Factory {
        t2_calls: Arc<AtomicUsize>,
        mut_calls: Arc<AtomicUsize>,
    }
    impl BranchFactory for T0AndT2Factory {
        fn build_branch<'a>(
            &'a self,
            _server_file: &'a ServerFile,
            _branch_index: usize,
            branch: &'a gap_core::config::BranchSpec,
            _branch_uid: BranchUid,
        ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
            let bid = branch.id.as_str().to_owned();
            let t2_calls = Arc::clone(&self.t2_calls);
            let mut_calls = Arc::clone(&self.mut_calls);
            Box::pin(async move {
                if bid == "shop" {
                    let sdl = r#"
type Order { id: ID! sku: String! }
type MutationOut { id: ID! ok: Boolean! }
type Query { orders: [Order!]! }
type Mutation { createOrder(sku: String!): MutationOut! @sideEffect(level: REVERSIBLE) @compensate(with: "cancelOrder") cancelOrder(id: ID!): MutationOut! }
"#;
                    let desc = ConnectorDescription {
                        connector_id: bid.clone(),
                        connector_version: "1.0.0".to_owned(),
                        ngc_version: "gap/0.1".to_owned(),
                        protocol: ProtoProtocol::Grpc as i32,
                        spec_hash: "62".repeat(32),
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
                                name: "orders".to_owned(),
                                kind: OpKind::Query as i32,
                                description: "orders".to_owned(),
                                side_effect_hint: SideEffectHint::SeNone as i32,
                                idempotent_hint: true,
                                cost_weight: 1,
                                ..OperationDescriptor::default()
                            },
                            OperationDescriptor {
                                name: "createOrder".to_owned(),
                                kind: OpKind::Mutation as i32,
                                description: "createOrder".to_owned(),
                                side_effect_hint: SideEffectHint::SeReversible as i32,
                                compensation_operation: "cancelOrder".to_owned(),
                                idempotent_hint: false,
                                supports_dry_run: true,
                                cost_weight: 1,
                                ..OperationDescriptor::default()
                            },
                            OperationDescriptor {
                                name: "cancelOrder".to_owned(),
                                kind: OpKind::Mutation as i32,
                                description: "cancelOrder".to_owned(),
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
                        .on_query(|_, _| {
                            let rows = vec![json_map_to_prost_struct(
                                json!({ "id": "ord-t0", "sku": "sku-t0" })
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
                        })
                        .on_mutate(move |_, _| {
                            mut_calls.fetch_add(1, Ordering::SeqCst);
                            let res = json!({ "id": "mut-t0", "ok": true });
                            Ok(MutateResponse {
                                outcome: MutationOutcome::OutcomeApplied as i32,
                                was_replayed: false,
                                result: Some(json_map_to_prost_struct(res.as_object().unwrap())),
                                dry_run_report: None,
                                compensation_token: "tok-t0".to_owned(),
                                error: None,
                            })
                        });
                    wrap_connector(&branch.id, conn).await
                } else {
                    let sdl = r#"
type Review { id: ID! note: String! }
type Query { t2Reviews: [Review!]! }
"#;
                    let desc = ConnectorDescription {
                        connector_id: bid.clone(),
                        connector_version: "1.0.0".to_owned(),
                        ngc_version: "gap/0.1".to_owned(),
                        protocol: ProtoProtocol::Grpc as i32,
                        spec_hash: "63".repeat(32),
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
                            name: "t2Reviews".to_owned(),
                            kind: OpKind::Query as i32,
                            description: "t2Reviews".to_owned(),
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
                            let rows = vec![json_map_to_prost_struct(
                                json!({ "id": "rev-1", "note": "untrusted-note" })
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
            "info": { "title": "Bug4 Shop", "version": "1.0.0" },
            "paths": {}
        }))
        .unwrap(),
    )
    .unwrap();
    // Permit Discover (not Execute) on T2 for `operator` so `t2Reviews` is visible in the
    // projected schema while still forbidden to execute; permit T2 read for `operator-t2-read`
    // so we can verify `SessionRiskTracker` tainting directly.
    let pol_dir = setup_policies(
        dir.path(),
        Some(
            r#"
@id("permit-operator-discover-t2-only")
permit (
principal == Principal::"operator",
action == Action::"Discover",
resource
) when {
principal.tenant == resource.tenant
};
@id("permit-t2-read-for-risk-probe")
permit (
principal == Principal::"operator-t2-read",
action in [Action::"Discover", Action::"Execute", Action::"Mutate"],
resource
) when {
principal.tenant == resource.tenant
};
"#,
        ),
    );
    let sqlite_path = dir.path().join("state/gap.db");
    let hash_op = hex_encode(&blake3_hash(b"key-operator"));
    let hash_t2 = hex_encode(&blake3_hash(b"key-op-t2"));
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
[[api_keys]]
id = "operator-t2-read"
key_hash = "{hash_t2}"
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
    let t2_calls = Arc::new(AtomicUsize::new(0));
    let mut_calls = Arc::new(AtomicUsize::new(0));
    let assembled = assemble(
        &sf,
        &T0AndT2Factory {
            t2_calls: Arc::clone(&t2_calls),
            mut_calls: Arc::clone(&mut_calls),
        },
    )
    .await
    .unwrap();
    let app = gap_transport::router(Arc::clone(&assembled.app_state));

    let q = r#"query($inc: Boolean!) { orders { id } t2Reviews @include(if: $inc) { id note } }"#;
    // Probe 7: operator (forbidden on T2) skips `t2Reviews` -> 200 OK with `orders`, 0 T2 calls.
    let (st_p7, b_p7, raw_p7) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": q,
            "variables": { "inc": false },
            "extensions": { "gap": { "contextId": "ctx-probe7-op" } }
        }),
    )
    .await;
    assert_eq!(st_p7, StatusCode::OK, "Probe 7: {raw_p7}");
    assert_eq!(
        b_p7["data"],
        json!({ "orders": [{ "id": "ord-t0" }] }),
        "Probe 7: {raw_p7}"
    );
    assert_eq!(t2_calls.load(Ordering::SeqCst), 0);

    // Probe 7B: operator-t2-read skips `t2Reviews` in context `ctx-probe7-clean`, then executes `runPipeline`
    // mutation in the same context -> MUST NOT be poisoned with T2 taint!
    let (st_7b_q, b_7b_q, raw_7b_q) = post_graphql(
        &app,
        "key-op-t2",
        json!({
            "query": q,
            "variables": { "inc": false },
            "extensions": { "gap": { "contextId": "ctx-probe7-clean" } }
        }),
    )
    .await;
    assert_eq!(st_7b_q, StatusCode::OK, "Probe 7B read: {raw_7b_q}");
    assert_eq!(
        b_7b_q["data"],
        json!({ "orders": [{ "id": "ord-t0" }] }),
        "Probe 7B read: {raw_7b_q}"
    );
    assert_eq!(t2_calls.load(Ordering::SeqCst), 0);

    let pipe_mut = json!({
        "query": r#"mutation {
            gap {
                runPipeline(input: {
                    steps: [{ id: "m0", gapql: "mutation { createOrder(sku: \"after-skip\") { id ok } }" }]
                }) { state steps { id status } }
            }
        }"#,
        "extensions": { "gap": { "contextId": "ctx-probe7-clean" } }
    });
    let (st_7b_m, b_7b_m, raw_7b_m) = post_graphql(&app, "key-op-t2", pipe_mut).await;
    assert_eq!(st_7b_m, StatusCode::OK, "Probe 7B mut: {raw_7b_m}");
    assert_eq!(
        b_7b_m["data"]["gap"]["runPipeline"]["state"], "COMPLETED",
        "skipped T2 field must NOT poison SessionRiskTracker: {raw_7b_m}"
    );
    assert_eq!(mut_calls.load(Ordering::SeqCst), 1);

    // Probe 7C control: actually executing `t2Reviews` (`inc = true`) in `ctx-probe7-tainted` DOES taint the session
    // and blocks subsequent `runPipeline` mutation (`forbid-mutate-tainted-dataflow`).
    let (st_7c_q, _, raw_7c_q) = post_graphql(
        &app,
        "key-op-t2",
        json!({
            "query": q,
            "variables": { "inc": true },
            "extensions": { "gap": { "contextId": "ctx-probe7-tainted" } }
        }),
    )
    .await;
    assert_eq!(st_7c_q, StatusCode::OK, "Probe 7C T2 read: {raw_7c_q}");
    assert_eq!(t2_calls.load(Ordering::SeqCst), 1);

    let mut_calls_before = mut_calls.load(Ordering::SeqCst);
    let (_st_7c_m, b_7c_m, raw_7c_m) = post_graphql(
        &app,
        "key-op-t2",
        json!({
            "query": r#"mutation {
                gap {
                    runPipeline(input: {
                        steps: [{ id: "m0", gapql: "mutation { createOrder(sku: \"after-t2\") { id ok } }" }]
                    }) { state steps { id status } }
                }
            }"#,
            "extensions": { "gap": { "contextId": "ctx-probe7-tainted" } }
        }),
    )
    .await;
    assert_ne!(
        b_7c_m["data"]["gap"]["runPipeline"]["state"], "COMPLETED",
        "active T2 read must still taint SessionRiskTracker and block mutation: {raw_7c_m}"
    );
    assert_eq!(mut_calls.load(Ordering::SeqCst), mut_calls_before);
}

// spec: GQL-040
#[tokio::test]
async fn r16_p2_bug5_gap_traverse_unwraps_input_argument() {
    #[derive(Clone, Default)]
    struct EmptyShopFactory;
    impl BranchFactory for EmptyShopFactory {
        fn build_branch<'a>(
            &'a self,
            _server_file: &'a ServerFile,
            _branch_index: usize,
            branch: &'a gap_core::config::BranchSpec,
            _branch_uid: BranchUid,
        ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
            let bid = branch.id.as_str().to_owned();
            Box::pin(async move {
                let desc = ConnectorDescription {
                    connector_id: bid.clone(),
                    connector_version: "1.0.0".to_owned(),
                    ngc_version: "gap/0.1".to_owned(),
                    protocol: ProtoProtocol::Grpc as i32,
                    spec_hash: "64".repeat(32),
                    capabilities: Some(Capabilities::default()),
                    limits: Some(Limits {
                        max_batch_size: 64,
                        max_in_flight: 64,
                        max_page_size: 100,
                        default_timeout_ms: 10_000,
                        max_response_bytes: 1_048_576,
                    }),
                    schema_sdl: "type Query { ping: String! }".to_owned(),
                    operations: vec![OperationDescriptor {
                        name: "ping".to_owned(),
                        kind: OpKind::Query as i32,
                        description: "ping".to_owned(),
                        side_effect_hint: SideEffectHint::SeNone as i32,
                        idempotent_hint: true,
                        cost_weight: 1,
                        ..OperationDescriptor::default()
                    }],
                    ..ConnectorDescription::default()
                };
                let conn = MockConnector::new().on_describe(move |_, _| {
                    Ok(DescribeResponse {
                        description: Some(desc.clone()),
                        ..DescribeResponse::default()
                    })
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
            "info": { "title": "Bug5 Shop", "version": "1.0.0" },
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
    let assembled = assemble(&sf, &EmptyShopFactory).await.unwrap();
    let app = gap_transport::router(Arc::clone(&assembled.app_state));

    // Probe 3: `gap.traverse(input: { from: { id: "ord-1" }, maxDepth: 2 })` must unwrap `input`.
    let (st, body, raw) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": r#"query {
                gap {
                    traverse(input: { from: { id: "ord-1" }, maxDepth: 2 }) {
                        nodes { id type label }
                        edges { id type from to }
                        pageInfo { hasNextPage }
                        truncated
                        stats { visited returned depthReached tokensEstimate }
                    }
                }
            }"#
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "Probe 3: {raw}");
    assert!(body["errors"].is_null(), "Probe 3 unexpected errors: {raw}");
    assert!(
        body["data"]["gap"]["traverse"]["nodes"].is_array(),
        "Probe 3: {raw}"
    );
    assert!(
        body["data"]["gap"]["traverse"]["edges"].is_array(),
        "Probe 3: {raw}"
    );
    assert!(
        body["data"]["gap"]["traverse"]["stats"]["visited"].is_u64(),
        "Probe 3: {raw}"
    );
    assert!(
        body["data"]["gap"]["traverse"]["pageInfo"]["hasNextPage"].is_boolean(),
        "Probe 3: {raw}"
    );
}

// spec: GQL-010, GQL-062, SEC-020, TM-10
#[tokio::test]
async fn r16_p2_bug6_hidden_type_anti_oracle_returns_byte_identical_403_and_422_when_no_hidden_fields()
 {
    #[derive(Clone, Default)]
    struct HiddenFieldShopFactory;
    impl BranchFactory for HiddenFieldShopFactory {
        fn build_branch<'a>(
            &'a self,
            _server_file: &'a ServerFile,
            _branch_index: usize,
            branch: &'a gap_core::config::BranchSpec,
            _branch_uid: BranchUid,
        ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
            let bid = branch.id.as_str().to_owned();
            Box::pin(async move {
                let sdl = r#"
type Order { id: ID! }
type Query {
orders: [Order!]!
extNotes: String!
}
"#;
                let mk_q = |name: &str| OperationDescriptor {
                    name: name.to_owned(),
                    kind: OpKind::Query as i32,
                    description: name.to_owned(),
                    side_effect_hint: SideEffectHint::SeNone as i32,
                    idempotent_hint: true,
                    cost_weight: 1,
                    ..OperationDescriptor::default()
                };
                let desc = ConnectorDescription {
                    connector_id: bid.clone(),
                    connector_version: "1.0.0".to_owned(),
                    ngc_version: "gap/0.1".to_owned(),
                    protocol: ProtoProtocol::Grpc as i32,
                    spec_hash: "65".repeat(32),
                    capabilities: Some(Capabilities::default()),
                    limits: Some(Limits {
                        max_batch_size: 64,
                        max_in_flight: 64,
                        max_page_size: 100,
                        default_timeout_ms: 10_000,
                        max_response_bytes: 1_048_576,
                    }),
                    schema_sdl: sdl.to_owned(),
                    operations: vec![mk_q("orders"), mk_q("extNotes")],
                    ..ConnectorDescription::default()
                };
                let conn = MockConnector::new().on_describe(move |_, _| {
                    Ok(DescribeResponse {
                        description: Some(desc.clone()),
                        ..DescribeResponse::default()
                    })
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
            "info": { "title": "Bug6 Shop", "version": "1.0.0" },
            "paths": {}
        }))
        .unwrap(),
    )
    .unwrap();
    let pol_dir = setup_policies(
        dir.path(),
        Some(
            r#"
@id("forbid-ext-notes-operator2")
forbid (
principal == Principal::"operator2",
action in [Action::"Discover", Action::"Execute"],
resource == Operation::"shop.extNotes"
);
"#,
        ),
    );
    let sqlite_path = dir.path().join("state/gap.db");
    let hash_op = hex_encode(&blake3_hash(b"key-operator"));
    let hash_op2 = hex_encode(&blake3_hash(b"key-operator2"));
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
scopes = ["read:all"]
[[api_keys]]
id = "operator2"
key_hash = "{hash_op2}"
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
    let assembled = assemble(&sf, &HiddenFieldShopFactory).await.unwrap();
    let app = gap_transport::router(Arc::clone(&assembled.app_state));

    let strip_corr = |v: &Value| -> String {
        let mut cloned = v.clone();
        if let Some(errs) = cloned.get_mut("errors").and_then(Value::as_array_mut) {
            for e in errs {
                if let Some(ext) = e.get_mut("extensions").and_then(Value::as_object_mut) {
                    ext.remove("correlationId");
                }
            }
        }
        serde_json::to_string(&cloned).unwrap()
    };

    // 1. For `operator2` (who has hidden field `extNotes` on `Query`), `{ extNotes }` and
    //    `{ nonexistentField }` MUST return byte-identical 403 GAP_FORBIDDEN after stripping
    //    `correlationId`, eliminating any 403 vs 422 field-existence oracle (`TM-10`, `GQL-062`).
    let (st_hidden, b_hidden, raw_hidden) =
        post_graphql(&app, "key-operator2", json!({ "query": "{ extNotes }" })).await;
    assert_eq!(
        st_hidden,
        StatusCode::FORBIDDEN,
        "operator2 extNotes: {raw_hidden}"
    );
    assert_eq!(
        b_hidden["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN",
        "operator2 extNotes: {raw_hidden}"
    );

    let (st_unk2, b_unk2, raw_unk2) = post_graphql(
        &app,
        "key-operator2",
        json!({ "query": "{ nonexistentField }" }),
    )
    .await;
    assert_eq!(
        st_unk2,
        StatusCode::FORBIDDEN,
        "operator2 nonexistentField: {raw_unk2}"
    );
    assert_eq!(
        b_unk2["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN",
        "operator2 nonexistentField: {raw_unk2}"
    );
    assert_eq!(
        strip_corr(&b_hidden),
        strip_corr(&b_unk2),
        "TM-10 anti-oracle: hidden and nonexistent fields must be byte-identical after stripping correlationId: hidden={raw_hidden} unk={raw_unk2}"
    );

    // 2. For `operator` (who has NO hidden fields on `Query`), `{ nonexistentField }` returns
    //    422 GAP_UNKNOWN_FIELD (`GQL-010`).
    let (st_unk1, b_unk1, raw_unk1) = post_graphql(
        &app,
        "key-operator",
        json!({ "query": "{ nonexistentField }" }),
    )
    .await;
    assert_eq!(
        st_unk1,
        StatusCode::UNPROCESSABLE_ENTITY,
        "operator nonexistentField: {raw_unk1}"
    );
    assert_eq!(
        b_unk1["errors"][0]["extensions"]["code"], "GAP_UNKNOWN_FIELD",
        "operator nonexistentField: {raw_unk1}"
    );
}
