//! `tier5_r18_p2_regressions::r21_r22` adversarial regression tests.

use super::*;

// spec: SEC-021, SEC-022, SEC-023, FLOW-007
#[tokio::test]
async fn r21_p2_bug1_cedar_element_and_operation_forbid_parity_across_graphql_and_pipelines() {
    #[derive(Clone)]
    struct CrmCedarFactory {
        crm_calls: Arc<AtomicUsize>,
    }
    impl BranchFactory for CrmCedarFactory {
        fn build_branch<'a>(
            &'a self,
            _server_file: &'a ServerFile,
            _branch_index: usize,
            branch: &'a gap_core::config::BranchSpec,
            _branch_uid: BranchUid,
        ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
            let bid = branch.id.as_str().to_owned();
            let crm_calls = Arc::clone(&self.crm_calls);
            Box::pin(async move {
                let sdl = r#"
interface Account {
id: ID!
internalFlag: String
}
type Customer implements Account {
id: ID!
email: String @pii(kind: "EMAIL")
internalFlag: String
hiddenByElement: String
branchElemSecret: String
branchOpSecret: String
}
type Partner implements Account {
id: ID!
email: String
internalFlag: String
publicNote: String
hiddenByOperation: String
}
union EntityHit = Customer | Partner
type Query {
searchEntities: [EntityHit!]!
customerById(id: ID!): Customer
accounts: [Account!]!
}
type Mutation {
updatePartner(id: ID!): Partner @sideEffect(level: REVERSIBLE)
}
"#;
                let desc = ConnectorDescription {
                    connector_id: bid.clone(),
                    connector_version: "1.0.0".to_owned(),
                    ngc_version: "gap/0.1".to_owned(),
                    protocol: ProtoProtocol::Grpc as i32,
                    spec_hash: "c1".repeat(32),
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
                            name: "searchEntities".to_owned(),
                            kind: OpKind::Query as i32,
                            description: "searchEntities".to_owned(),
                            side_effect_hint: SideEffectHint::SeNone as i32,
                            idempotent_hint: true,
                            cost_weight: 1,
                            ..OperationDescriptor::default()
                        },
                        OperationDescriptor {
                            name: "customerById".to_owned(),
                            kind: OpKind::Query as i32,
                            description: "customerById".to_owned(),
                            side_effect_hint: SideEffectHint::SeNone as i32,
                            idempotent_hint: true,
                            cost_weight: 1,
                            ..OperationDescriptor::default()
                        },
                        OperationDescriptor {
                            name: "accounts".to_owned(),
                            kind: OpKind::Query as i32,
                            description: "accounts".to_owned(),
                            side_effect_hint: SideEffectHint::SeNone as i32,
                            idempotent_hint: true,
                            cost_weight: 1,
                            ..OperationDescriptor::default()
                        },
                        OperationDescriptor {
                            name: "updatePartner".to_owned(),
                            kind: OpKind::Mutation as i32,
                            description: "updatePartner".to_owned(),
                            side_effect_hint: SideEffectHint::SeReversible as i32,
                            idempotent_hint: true,
                            cost_weight: 1,
                            ..OperationDescriptor::default()
                        },
                    ],
                    ..ConnectorDescription::default()
                };
                let c_q = Arc::clone(&crm_calls);
                let c_m = Arc::clone(&crm_calls);
                let conn = MockConnector::new()
                    .on_describe(move |_, _| {
                        Ok(DescribeResponse {
                            description: Some(desc.clone()),
                            ..DescribeResponse::default()
                        })
                    })
                    .on_query(move |req, _| {
                        c_q.fetch_add(1, Ordering::SeqCst);
                        let rows = if req.operation == "customerById"
                            || req.operation == "crm.customerById"
                        {
                            vec![json_map_to_prost_struct(
                                json!({
                                    "id": "cust-1",
                                    "email": "cust@example.com",
                                    "internalFlag": "vip-secret",
                                    "hiddenByElement": "hidden-elem",
                                    "branchElemSecret": "branch-elem-secret",
                                    "branchOpSecret": "branch-op-secret"
                                })
                                .as_object()
                                .unwrap(),
                            )]
                        } else {
                            vec![
                                json_map_to_prost_struct(
                                    json!({
                                        "__typename": "crm_Customer",
                                        "id": "cust-1",
                                        "email": "cust@example.com",
                                        "internalFlag": "vip-secret",
                                        "hiddenByElement": "hidden-elem",
                                        "branchElemSecret": "branch-elem-secret",
                                        "branchOpSecret": "branch-op-secret"
                                    })
                                    .as_object()
                                    .unwrap(),
                                ),
                                json_map_to_prost_struct(
                                    json!({
                                        "__typename": "crm_Partner",
                                        "id": "part-1",
                                        "email": "partner@example.com",
                                        "internalFlag": "partner-ok",
                                        "publicNote": "ok",
                                        "hiddenByOperation": "hidden-op"
                                    })
                                    .as_object()
                                    .unwrap(),
                                ),
                            ]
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
                    })
                    .on_mutate(move |_, _| {
                        c_m.fetch_add(1, Ordering::SeqCst);
                        let res = json!({
                            "id": "part-1",
                            "email": "partner@example.com",
                            "publicNote": "ok"
                        });
                        Ok(MutateResponse {
                            outcome: MutationOutcome::OutcomeApplied as i32,
                            was_replayed: false,
                            result: Some(json_map_to_prost_struct(res.as_object().unwrap())),
                            dry_run_report: None,
                            compensation_token: "tok-part-1".to_owned(),
                            error: None,
                        })
                    });
                wrap_connector(&branch.id, conn).await
            })
        }
    }

    let dir = TempDir::new().unwrap();
    let openapi_path = dir.path().join("crm.openapi.json");
    fs::write(
        &openapi_path,
        serde_json::to_vec(&json!({
            "openapi": "3.0.3",
            "info": { "title": "R21 CRM", "version": "1.0.0" },
            "paths": {}
        }))
        .unwrap(),
    )
    .unwrap();
    let pol_dir = setup_policies(
        dir.path(),
        Some(
            r#"
@id("forbid-customer-internal-flag-element")
forbid (
principal,
action == Action::"Execute",
resource == Element::"crm_Customer.internalFlag"
);
@id("forbid-partner-public-note-operation")
forbid (
principal,
action == Action::"Execute",
resource == Operation::"crm_Partner.publicNote"
);
@id("forbid-customer-hidden-by-element")
forbid (
principal,
action in [Action::"Discover", Action::"Execute"],
resource == Element::"crm_Customer.hiddenByElement"
);
@id("forbid-partner-hidden-by-operation")
forbid (
principal,
action in [Action::"Discover", Action::"Execute"],
resource == Operation::"crm_Partner.hiddenByOperation"
);
@id("forbid-branch-elem-secret")
forbid (
principal,
action == Action::"Execute",
resource == Element::"crm.branchElemSecret"
);
@id("forbid-branch-op-secret")
forbid (
principal,
action == Action::"Execute",
resource == Operation::"crm.branchOpSecret"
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
id = "crm"
protocol = "openapi"
trust = "T0"
[branches.openapi]
spec = "crm.openapi.json"
base_url = "https://crm.mock.local"
"#,
        sqlite_path.display(),
        pol_dir.display(),
    );
    let toml_path = dir.path().join("gap.toml");
    fs::write(&toml_path, toml).unwrap();
    let sf = ServerFile::load(&toml_path).unwrap();
    let crm_calls = Arc::new(AtomicUsize::new(0));
    let asm = assemble(
        &sf,
        &CrmCedarFactory {
            crm_calls: Arc::clone(&crm_calls),
        },
    )
    .await
    .unwrap();
    let app = gap_transport::router(Arc::clone(&asm.app_state));

    // 1. Standard GraphQL Union query: both `Element::"crm_Customer.internalFlag"` and
    // `Operation::"crm_Partner.publicNote"` MUST be nulled with `GAP_FORBIDDEN` (never leaked).
    let (st_std_union, b_std_union, raw_std_union) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": r#"{
                searchEntities {
                    __typename
                    ... on crm_Customer { id email internalFlag }
                    ... on crm_Partner { id email publicNote }
                }
            }"#
        }),
    )
    .await;
    assert_eq!(st_std_union, StatusCode::OK, "std union: {raw_std_union}");
    assert_eq!(
        b_std_union["data"]["searchEntities"][0]["internalFlag"],
        Value::Null,
        "Element::crm_Customer.internalFlag forbid MUST null internalFlag in standard GraphQL: {raw_std_union}"
    );
    assert_eq!(
        b_std_union["data"]["searchEntities"][1]["publicNote"],
        Value::Null,
        "Operation::crm_Partner.publicNote forbid MUST null publicNote in standard GraphQL: {raw_std_union}"
    );
    assert!(
        !raw_std_union.contains("vip-secret"),
        "std union leaked internalFlag: {raw_std_union}"
    );
    let std_errs = b_std_union["errors"].as_array().expect("std errors");
    assert!(
        std_errs.len() >= 2
            && std_errs
                .iter()
                .all(|e| e["extensions"]["code"] == "GAP_FORBIDDEN"),
        "std union expected GAP_FORBIDDEN errors: {raw_std_union}"
    );

    // 2. Standard GraphQL Object query: branch-qualified Element:: and Operation:: forbids.
    let (st_std_obj, b_std_obj, raw_std_obj) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": r#"{ customerById(id: "cust-1") { id branchElemSecret branchOpSecret } }"#
        }),
    )
    .await;
    assert_eq!(st_std_obj, StatusCode::OK, "std obj: {raw_std_obj}");
    assert_eq!(
        b_std_obj["data"]["customerById"]["branchElemSecret"],
        Value::Null,
        "Element::crm.branchElemSecret MUST be nulled: {raw_std_obj}"
    );
    assert_eq!(
        b_std_obj["data"]["customerById"]["branchOpSecret"],
        Value::Null,
        "Operation::crm.branchOpSecret MUST be nulled: {raw_std_obj}"
    );

    // 3. `gap.pipeline` Union query with BOTH fragments forbidden -> fails Step 0 (`0` calls), never leaks.
    crm_calls.store(0, Ordering::SeqCst);
    let (st_pipe_union, b_pipe_union, raw_pipe_union) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": r#"query {
                gap {
                    pipeline(input: {
                        steps: [{
                            id: "s0"
                            gapql: "{ searchEntities { __typename ... on crm_Customer { id email internalFlag } ... on crm_Partner { id email publicNote } } }"
                        }]
                    }) { state steps { id status data } }
                }
            }"#
        }),
    )
    .await;
    assert!(
        st_pipe_union == StatusCode::OK || st_pipe_union == StatusCode::FORBIDDEN,
        "pipe union status: {st_pipe_union} {raw_pipe_union}"
    );
    assert!(
        !raw_pipe_union.contains("vip-secret")
            && b_pipe_union["data"]["gap"]["pipeline"]["steps"][0]["data"]["searchEntities"][1]["publicNote"]
                != json!("ok"),
        "pipe union MUST NOT leak Element or Operation forbidden fields: {raw_pipe_union}"
    );
    assert_eq!(
        crm_calls.load(Ordering::SeqCst),
        0,
        "pipe union must fail at Step 0 with 0 branch calls: {raw_pipe_union}"
    );

    // 4. `gap.pipeline` selecting only `... on crm_Partner { id publicNote }` -> Operation:: forbid at Step 0.
    crm_calls.store(0, Ordering::SeqCst);
    let (_st_pipe_op, b_pipe_op, raw_pipe_op) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": r#"query {
                gap {
                    pipeline(input: {
                        steps: [{
                            id: "s0"
                            gapql: "{ searchEntities { __typename ... on crm_Partner { id publicNote } } }"
                        }]
                    }) { state steps { id status data } }
                }
            }"#
        }),
    )
    .await;
    assert_eq!(
        crm_calls.load(Ordering::SeqCst),
        0,
        "pipe Operation:: forbid must reject before branch call: {raw_pipe_op}"
    );
    assert!(
        b_pipe_op["data"]["gap"]["pipeline"]["state"] == "FAILED"
            || b_pipe_op["errors"]
                .as_array()
                .is_some_and(|e| e.iter().any(|x| x["extensions"]["code"] == "GAP_FORBIDDEN")),
        "pipe Operation:: forbid expected FAILED/GAP_FORBIDDEN: {raw_pipe_op}"
    );

    // 5. `gap.pipeline` Object query: branch-qualified Element:: and Operation:: forbids.
    for field in ["branchElemSecret", "branchOpSecret"] {
        crm_calls.store(0, Ordering::SeqCst);
        let (_st, b, raw) = post_graphql(
            &app,
            "key-operator",
            json!({
                "query": format!(r#"query {{
                    gap {{
                        pipeline(input: {{
                            steps: [{{
                                id: "s0"
                                gapql: "{{ customerById(id: \"cust-1\") {{ id {field} }} }}"
                            }}]
                        }}) {{ state steps {{ id status data }} }}
                    }}
                }}"#)
            }),
        )
        .await;
        assert_eq!(
            crm_calls.load(Ordering::SeqCst),
            0,
            "pipe {field} forbid must reject before branch call: {raw}"
        );
        assert!(
            b["data"]["gap"]["pipeline"]["state"] == "FAILED"
                || b["errors"].as_array().is_some_and(|e| {
                    e.iter().any(|x| x["extensions"]["code"] == "GAP_FORBIDDEN")
                }),
            "pipe {field} expected FAILED/GAP_FORBIDDEN: {raw}"
        );
    }

    // 6. `runPipeline` mutation returning `crm_Partner.publicNote` (forbidden on `Execute`).
    crm_calls.store(0, Ordering::SeqCst);
    let (_st_rp, b_rp, raw_rp) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": r#"mutation {
                gap {
                    runPipeline(input: {
                        steps: [{
                            id: "m0"
                            gapql: "mutation { updatePartner(id: \"part-1\") { id publicNote } }"
                        }]
                    }) { state steps { id status data } }
                }
            }"#
        }),
    )
    .await;
    assert_eq!(
        crm_calls.load(Ordering::SeqCst),
        0,
        "runPipeline Operation::crm_Partner.publicNote forbid must reject before mutate call: {raw_rp}"
    );
    assert!(
        b_rp["data"]["gap"]["runPipeline"]["state"] == "FAILED"
            || b_rp["errors"]
                .as_array()
                .is_some_and(|e| e.iter().any(|x| x["extensions"]["code"] == "GAP_FORBIDDEN")),
        "runPipeline Operation:: forbid expected FAILED/GAP_FORBIDDEN: {raw_rp}"
    );

    // 7. Introspection `__type` visibility MUST hide both `Element::` and `Operation::` `Discover`-forbidden subfields.
    let (st_intro, b_intro, raw_intro) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": r#"{
                cust: __type(name: "crm_Customer") { fields { name } }
                part: __type(name: "crm_Partner") { fields { name } }
            }"#
        }),
    )
    .await;
    assert_eq!(st_intro, StatusCode::OK, "intro: {raw_intro}");
    let cust_fields: Vec<&str> = b_intro["data"]["cust"]["fields"]
        .as_array()
        .expect("cust fields")
        .iter()
        .filter_map(|f| f["name"].as_str())
        .collect();
    let part_fields: Vec<&str> = b_intro["data"]["part"]["fields"]
        .as_array()
        .expect("part fields")
        .iter()
        .filter_map(|f| f["name"].as_str())
        .collect();
    assert!(
        !cust_fields.contains(&"hiddenByElement"),
        "Element:: Discover forbid must hide crm_Customer.hiddenByElement from introspection: {cust_fields:?}"
    );
    assert!(
        !part_fields.contains(&"hiddenByOperation"),
        "Operation:: Discover forbid must hide crm_Partner.hiddenByOperation from introspection: {part_fields:?}"
    );

    // 8. Querying hidden fields directly yields 403 GAP_FORBIDDEN.
    for (ty_query, label) in [
        (
            r#"{ customerById(id: "cust-1") { id hiddenByElement } }"#,
            "hiddenByElement",
        ),
        (
            r#"{ searchEntities { ... on crm_Partner { id hiddenByOperation } } }"#,
            "hiddenByOperation",
        ),
    ] {
        let (st_hid, b_hid, raw_hid) =
            post_graphql(&app, "key-operator", json!({ "query": ty_query })).await;
        assert_eq!(
            st_hid,
            StatusCode::FORBIDDEN,
            "{label} must return 403 GAP_FORBIDDEN: {raw_hid}"
        );
        assert_eq!(
            b_hid["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN",
            "{label}: {raw_hid}"
        );
    }
}

// spec: FLOW-003, FLOW-006, FLOW-008, REC-009
#[tokio::test]
async fn r21_p2_bug2_pipeline_and_run_pipeline_skipped_steps_exclude_provenance_vc_and_taint() {
    let dir = TempDir::new().unwrap();
    let openapi_path = dir.path().join("shop.openapi.json");
    fs::write(
        &openapi_path,
        serde_json::to_vec(&json!({
            "openapi": "3.0.3",
            "info": { "title": "R21 Bug2", "version": "1.0.0" },
            "paths": {}
        }))
        .unwrap(),
    )
    .unwrap();
    let pol_dir = setup_policies(
        dir.path(),
        Some(
            r#"
@id("permit-operator-discover-t2")
permit (
principal == Principal::"operator",
action == Action::"Discover",
resource
) when {
principal.tenant == resource.tenant
};
@id("permit-operator-execute-t2")
permit (
principal == Principal::"operator",
action == Action::"Execute",
resource
) when {
principal.tenant == resource.tenant &&
resource.branch == "untrusted"
};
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
    let q_calls = Arc::new(AtomicUsize::new(0));
    let t2_calls = Arc::new(AtomicUsize::new(0));
    let asm = assemble(
        &sf,
        &R20ForeachFactory {
            q_calls: Arc::clone(&q_calls),
            t2_calls: Arc::clone(&t2_calls),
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

    let assert_no_t2_leak = |body: &Value, raw: &str, step_path: &str, label: &str| {
        let prov = body["extensions"]["gap"]["provenance"]
            .as_array()
            .unwrap_or_else(|| panic!("{label} provenance array missing: {raw}"));
        assert!(
            !prov
                .iter()
                .any(|p| p["operation"] == "untrusted.secretOrders"),
            "{label} provenance must NOT include unexecuted untrusted.secretOrders: {raw}"
        );
        let rcp = &body["extensions"]["gap"]["receipt"];
        let ver = verify_execution_receipt_json(
            &serde_json::to_string(rcp).unwrap(),
            &vk,
            &ReceiptVerifyOptions::default(),
        )
        .unwrap_or_else(|e| panic!("{label} receipt must verify ({e}): {raw}"));
        assert!(
            !ver.receipt
                .credential_subject
                .branches
                .iter()
                .any(|b| b.operation_id == "untrusted.secretOrders"),
            "{label} VC branches must NOT include unexecuted untrusted.secretOrders: {rcp:?}"
        );
        let ts = ver
            .receipt
            .credential_subject
            .taint_summary
            .unwrap_or_else(|| panic!("{label} taintSummary missing"));
        assert!(
            !ts.untrusted_input,
            "{label} taintSummary.untrustedInput must be false (step={step_path}): {ts:?}"
        );
        assert!(
            !ts.sensitive_access,
            "{label} taintSummary.sensitiveAccess must be false (step={step_path}): {ts:?}"
        );
        assert!(
            !ts.side_effect,
            "{label} taintSummary.sideEffect must be false (step={step_path}): {ts:?}"
        );
    };

    // 1. `gap.pipeline` with all-false `[false, false]` `FOREACH_ITEM` -> `@include(if: $useSecret)`.
    q_calls.store(0, Ordering::SeqCst);
    t2_calls.store(0, Ordering::SeqCst);
    let (st_q_ff, b_q_ff, raw_q_ff) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": r#"query {
                gap {
                    pipeline(input: {
                        steps: [
                            { id: "s0", gapql: "query { getBatchAllFalse { items } }" }
                            {
                                id: "s1"
                                dependsOn: ["s0"]
                                bindings: [{ fromStep: "s0", path: "/getBatchAllFalse/items/[*]", toVar: "useSecret", mode: FOREACH_ITEM }]
                                gapql: "query($useSecret: Boolean = false) { secretOrders @include(if: $useSecret) { id note } }"
                            }
                        ]
                    }) { state steps { id status } }
                }
            }"#,
            "extensions": { "gap": { "features": ["executionReceipt"] } }
        }),
    )
    .await;
    assert_eq!(
        st_q_ff,
        StatusCode::OK,
        "query foreach all-false: {raw_q_ff}"
    );
    assert_eq!(
        b_q_ff["data"]["gap"]["pipeline"]["state"], "COMPLETED",
        "{raw_q_ff}"
    );
    assert_eq!(t2_calls.load(Ordering::SeqCst), 0);
    assert_no_t2_leak(
        &b_q_ff,
        &raw_q_ff,
        "pipeline",
        "gap.pipeline all-false FOREACH_ITEM",
    );

    // 2. `runPipeline` with all-false `[false, false]` `FOREACH_ITEM` -> `@include(if: $useSecret)`.
    q_calls.store(0, Ordering::SeqCst);
    t2_calls.store(0, Ordering::SeqCst);
    let (st_m_ff, b_m_ff, raw_m_ff) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": r#"mutation {
                gap {
                    runPipeline(input: {
                        steps: [
                            { id: "s0", gapql: "query { getBatchAllFalse { items } }" }
                            {
                                id: "s1"
                                dependsOn: ["s0"]
                                bindings: [{ fromStep: "s0", path: "/getBatchAllFalse/items/[*]", toVar: "useSecret", mode: FOREACH_ITEM }]
                                gapql: "query($useSecret: Boolean = false) { secretOrders @include(if: $useSecret) { id note } }"
                            }
                        ]
                    }) { state steps { id status } }
                }
            }"#,
            "extensions": { "gap": { "features": ["executionReceipt"] } }
        }),
    )
    .await;
    assert_eq!(st_m_ff, StatusCode::OK, "mut foreach all-false: {raw_m_ff}");
    assert_eq!(
        b_m_ff["data"]["gap"]["runPipeline"]["state"], "COMPLETED",
        "{raw_m_ff}"
    );
    assert_eq!(t2_calls.load(Ordering::SeqCst), 0);
    assert_no_t2_leak(
        &b_m_ff,
        &raw_m_ff,
        "runPipeline",
        "runPipeline all-false FOREACH_ITEM",
    );

    // 3. `gap.pipeline` with `onMissing: SKIP` on T2 step (`t2_calls == 0`).
    q_calls.store(0, Ordering::SeqCst);
    t2_calls.store(0, Ordering::SeqCst);
    let (st_q_skip, b_q_skip, raw_q_skip) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": r#"query {
                gap {
                    pipeline(input: {
                        steps: [
                            { id: "s0", gapql: "query { orders { id } }" }
                            {
                                id: "s1"
                                dependsOn: ["s0"]
                                bindings: [{ fromStep: "s0", path: "/orders/missingFlag", toVar: "useSecret", mode: VALUE, onMissing: SKIP }]
                                gapql: "query($useSecret: Boolean = false) { secretOrders @include(if: $useSecret) { id note } }"
                            }
                        ]
                    }) { state steps { id status } }
                }
            }"#,
            "extensions": { "gap": { "features": ["executionReceipt"] } }
        }),
    )
    .await;
    assert_eq!(
        st_q_skip,
        StatusCode::OK,
        "query onMissing SKIP: {raw_q_skip}"
    );
    assert_eq!(
        b_q_skip["data"]["gap"]["pipeline"]["steps"][1]["status"], "SKIPPED",
        "{raw_q_skip}"
    );
    assert_eq!(t2_calls.load(Ordering::SeqCst), 0);
    assert_no_t2_leak(
        &b_q_skip,
        &raw_q_skip,
        "pipeline",
        "gap.pipeline onMissing: SKIP",
    );

    // 4. `runPipeline` with `onMissing: SKIP` on T2 step (`t2_calls == 0`).
    q_calls.store(0, Ordering::SeqCst);
    t2_calls.store(0, Ordering::SeqCst);
    let (st_m_skip, b_m_skip, raw_m_skip) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": r#"mutation {
                gap {
                    runPipeline(input: {
                        steps: [
                            { id: "s0", gapql: "query { orders { id } }" }
                            {
                                id: "s1"
                                dependsOn: ["s0"]
                                bindings: [{ fromStep: "s0", path: "/orders/missingFlag", toVar: "useSecret", mode: VALUE, onMissing: SKIP }]
                                gapql: "query($useSecret: Boolean = false) { secretOrders @include(if: $useSecret) { id note } }"
                            }
                        ]
                    }) { state steps { id status } }
                }
            }"#,
            "extensions": { "gap": { "features": ["executionReceipt"] } }
        }),
    )
    .await;
    assert_eq!(
        st_m_skip,
        StatusCode::OK,
        "mut onMissing SKIP: {raw_m_skip}"
    );
    assert_eq!(
        b_m_skip["data"]["gap"]["runPipeline"]["steps"][1]["status"], "SKIPPED",
        "{raw_m_skip}"
    );
    assert_eq!(t2_calls.load(Ordering::SeqCst), 0);
    assert_no_t2_leak(
        &b_m_skip,
        &raw_m_skip,
        "runPipeline",
        "runPipeline onMissing: SKIP",
    );
}

// spec: REC-009, FLOW-011, FLOW-012, SEC-083
#[tokio::test]
async fn r21_p2_bug3_run_pipeline_deny_and_expired_approval_exclude_canceled_steps_from_provenance()
{
    let dir = TempDir::new().unwrap();
    let (_asm, app, q_calls, m_calls, t2_calls) = build_r18_gateway(&dir, true).await;

    let expire_task_in_store = |state_dir: &Path, task_id_str: &str| {
        use gap_core::ids::TenantId;
        use gap_store::tasks::{TaskStatus, TaskStore as _, TaskTransitionRequest};
        let store = gap_store::tasks::SqliteTaskStore::open(state_dir.join("tasks.db"))
            .expect("open tasks.db");
        let tid: gap_core::ids::TaskId = task_id_str.parse().expect("parse task_id");
        let scope = TenantId::new("acme").unwrap().scope();
        let rec = store
            .get_task(&scope, tid)
            .expect("get_task")
            .expect("task must exist");
        assert_eq!(rec.status, TaskStatus::InputRequired);
        let mut payload: Value = serde_json::from_str(&rec.payload_json).expect("json payload");
        if let Some(obj) = payload.as_object_mut() {
            if obj.contains_key("expires_at") {
                obj.insert(
                    "expires_at".to_owned(),
                    Value::String("1970-01-01T00:00:01Z".to_owned()),
                );
            }
            if let Some(pa) = obj
                .get_mut("pending_approval")
                .and_then(Value::as_object_mut)
            {
                pa.insert(
                    "expires_at".to_owned(),
                    Value::String("1970-01-01T00:00:01Z".to_owned()),
                );
            }
            if let Some(pad) = obj
                .get_mut("pending_approval_detail")
                .and_then(Value::as_object_mut)
            {
                pad.insert(
                    "expires_at".to_owned(),
                    Value::String("1970-01-01T00:00:01Z".to_owned()),
                );
            }
        }
        let updated_json = serde_json::to_string(&payload).unwrap();
        let now = gap_core::clock::Timestamp::from_unix_millis(1_700_000_000_000).unwrap();
        store
            .transition_task(
                &scope,
                &TaskTransitionRequest {
                    task_id: tid,
                    to_status: TaskStatus::Working,
                    payload_json: Some(updated_json.clone()),
                    lease_owner: Some(None),
                    lease_expires_at: Some(None),
                    event_payload_json: r#"{"phase":"test-expire-step1"}"#.to_owned(),
                    now,
                },
            )
            .expect("InputRequired -> Working");
        store
            .transition_task(
                &scope,
                &TaskTransitionRequest {
                    task_id: tid,
                    to_status: TaskStatus::InputRequired,
                    payload_json: Some(updated_json),
                    lease_owner: Some(None),
                    lease_expires_at: Some(None),
                    event_payload_json: r#"{"phase":"test-expire-step2"}"#.to_owned(),
                    now,
                },
            )
            .expect("Working -> InputRequired");
    };

    // 1. `runPipeline` -> `INPUT_REQUIRED` at `s1: shop.chargeCard`, downstream `s2: untrusted.secretOrders` (`T2`),
    // followed by `decideApproval(decision: DENY)`.
    let (st_rp1, b_rp1, raw_rp1) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": r#"mutation {
                gap {
                    runPipeline(input: {
                        steps: [
                            { id: "s0", gapql: "query { orders { id } }" }
                            { id: "s1", dependsOn: ["s0"], gapql: "mutation { chargeCard(amount: 10) { id ok } }" }
                            { id: "s2", dependsOn: ["s1"], gapql: "query { secretOrders { id note } }" }
                        ]
                    }) {
                        taskId
                        state
                        pendingApproval { id action sideEffect }
                    }
                }
            }"#
        }),
    )
    .await;
    assert_eq!(st_rp1, StatusCode::OK, "rp1: {raw_rp1}");
    assert_eq!(
        b_rp1["data"]["gap"]["runPipeline"]["state"], "INPUT_REQUIRED",
        "{raw_rp1}"
    );
    let tid_1 = b_rp1["data"]["gap"]["runPipeline"]["taskId"]
        .as_str()
        .unwrap()
        .to_owned();
    let aid_1 = b_rp1["data"]["gap"]["runPipeline"]["pendingApproval"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let (st_dec1, b_dec1, raw_dec1) = post_graphql(
        &app,
        "key-approver",
        json!({
            "query": format!(r#"mutation {{
                gap {{
                    decideApproval(taskId: "{tid_1}", approvalId: "{aid_1}", decision: DENY, note: "deny-test") {{
                        id
                        state
                        steps {{ id state }}
                    }}
                }}
            }}"#),
            "extensions": { "gap": { "features": ["executionReceipt"] } }
        }),
    )
    .await;
    assert_eq!(st_dec1, StatusCode::OK, "dec1: {raw_dec1}");
    assert_eq!(
        b_dec1["data"]["gap"]["decideApproval"]["state"], "REJECTED",
        "{raw_dec1}"
    );
    assert_eq!(q_calls.load(Ordering::SeqCst), 1);
    assert_eq!(m_calls.load(Ordering::SeqCst), 0);
    assert_eq!(t2_calls.load(Ordering::SeqCst), 0);
    let prov_1 = b_dec1["extensions"]["gap"]["provenance"]
        .as_array()
        .expect("dec1 provenance");
    assert!(
        prov_1.iter().any(|p| p["operation"] == "shop.orders"),
        "executed s0 shop.orders must remain in provenance: {raw_dec1}"
    );
    assert!(
        !prov_1
            .iter()
            .any(|p| p["operation"] == "untrusted.secretOrders" || p["stepId"] == "s2"),
        "DENY decideApproval MUST NOT attribute unexecuted CANCELED s2 in provenance: {raw_dec1}"
    );

    // 2. Expired approval on `runPipeline` -> `decideApproval(decision: APPROVE)` hits expiration path.
    q_calls.store(0, Ordering::SeqCst);
    m_calls.store(0, Ordering::SeqCst);
    t2_calls.store(0, Ordering::SeqCst);
    let (st_rp2, b_rp2, raw_rp2) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": r#"mutation {
                gap {
                    runPipeline(input: {
                        steps: [
                            { id: "s0", gapql: "query { orders { id } }" }
                            { id: "s1", dependsOn: ["s0"], gapql: "mutation { chargeCard(amount: 20) { id ok } }" }
                            { id: "s2", dependsOn: ["s1"], gapql: "query { secretOrders { id note } }" }
                        ]
                    }) {
                        taskId
                        state
                        pendingApproval { id action sideEffect }
                    }
                }
            }"#
        }),
    )
    .await;
    assert_eq!(st_rp2, StatusCode::OK, "rp2: {raw_rp2}");
    let tid_2 = b_rp2["data"]["gap"]["runPipeline"]["taskId"]
        .as_str()
        .unwrap()
        .to_owned();
    let aid_2 = b_rp2["data"]["gap"]["runPipeline"]["pendingApproval"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    expire_task_in_store(&dir.path().join("state"), &tid_2);

    let (st_dec2, b_dec2, raw_dec2) = post_graphql(
        &app,
        "key-approver",
        json!({
            "query": format!(r#"mutation {{
                gap {{
                    decideApproval(taskId: "{tid_2}", approvalId: "{aid_2}", decision: APPROVE) {{
                        id
                        state
                        steps {{ id state }}
                    }}
                }}
            }}"#),
            "extensions": { "gap": { "features": ["executionReceipt"] } }
        }),
    )
    .await;
    assert_eq!(st_dec2, StatusCode::OK, "dec2 expired: {raw_dec2}");
    assert_eq!(
        b_dec2["data"]["gap"]["decideApproval"]["state"], "REJECTED",
        "{raw_dec2}"
    );
    assert_eq!(q_calls.load(Ordering::SeqCst), 1);
    assert_eq!(m_calls.load(Ordering::SeqCst), 0);
    assert_eq!(t2_calls.load(Ordering::SeqCst), 0);
    let prov_2 = b_dec2["extensions"]["gap"]["provenance"]
        .as_array()
        .expect("dec2 provenance");
    assert!(
        !prov_2
            .iter()
            .any(|p| p["operation"] == "untrusted.secretOrders" || p["stepId"] == "s2"),
        "expired decideApproval MUST NOT attribute unexecuted CANCELED s2 in provenance: {raw_dec2}"
    );
}

// spec: SEC-021, SEC-022, SEC-023, FED-007
#[tokio::test]
async fn r22_p2_bug1_live_join_lhs_execute_forbid_enforced_with_zero_rhs_calls() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Clone)]
    struct LhsJoinForbidFactory {
        crm_calls: Arc<AtomicUsize>,
    }

    impl BranchFactory for LhsJoinForbidFactory {
        fn build_branch<'a>(
            &'a self,
            _server_file: &'a ServerFile,
            _branch_index: usize,
            branch: &'a gap_core::config::BranchSpec,
            _branch_uid: BranchUid,
        ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
            let bid = branch.id.as_str().to_owned();
            let crm_calls = Arc::clone(&self.crm_calls);
            Box::pin(async move {
                let (sdl, ops) = if bid == "shop" {
                    (
                        r#"
type Order {
id: ID!
customerId: ID!
customerEmail: String!
customer: Customer @join(to: "crm.customerById", on: [{ from: "customerId", to: "id" }], cardinality: ONE_TO_ONE)
custByEmail: Customer @join(to: "crm.customerByEmail", on: [{ from: "customerEmail", to: "email" }], cardinality: ONE_TO_ONE)
strictCustomer: Customer! @join(to: "crm.customerById", on: [{ from: "customerId", to: "id" }], cardinality: ONE_TO_ONE)
allowedCustomer: Customer @join(to: "crm.customerById", on: [{ from: "customerId", to: "id" }], cardinality: ONE_TO_ONE)
}
type Customer {
id: ID!
name: String!
email: String!
}
type Query {
orders: [Order!]! @cost(weight: 1, listSize: 5)
}
"#,
                        vec![OperationDescriptor {
                            name: "orders".to_owned(),
                            kind: OpKind::Query as i32,
                            description: "list orders".to_owned(),
                            side_effect_hint: SideEffectHint::SeNone as i32,
                            idempotent_hint: true,
                            cost_weight: 1,
                            ..OperationDescriptor::default()
                        }],
                    )
                } else {
                    (
                        r#"
type Customer {
id: ID!
name: String!
email: String!
}
type Query {
customerById(id: ID!): Customer @cost(weight: 1)
customerByEmail(email: String!): Customer @cost(weight: 1)
}
"#,
                        vec![
                            OperationDescriptor {
                                name: "customerById".to_owned(),
                                kind: OpKind::Query as i32,
                                description: "lookup customer by id".to_owned(),
                                side_effect_hint: SideEffectHint::SeNone as i32,
                                idempotent_hint: true,
                                cost_weight: 1,
                                ..OperationDescriptor::default()
                            },
                            OperationDescriptor {
                                name: "customerByEmail".to_owned(),
                                kind: OpKind::Query as i32,
                                description: "lookup customer by email".to_owned(),
                                side_effect_hint: SideEffectHint::SeNone as i32,
                                idempotent_hint: true,
                                cost_weight: 1,
                                ..OperationDescriptor::default()
                            },
                        ],
                    )
                };
                let desc = ConnectorDescription {
                    connector_id: bid.clone(),
                    connector_version: "1.0.0".to_owned(),
                    ngc_version: "gap/0.1".to_owned(),
                    protocol: ProtoProtocol::Grpc as i32,
                    spec_hash: "61".repeat(32),
                    capabilities: Some(Capabilities {
                        foreach_batch: true,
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
                    ..ConnectorDescription::default()
                };
                let bid_q = bid.clone();
                let conn = MockConnector::new()
                    .on_describe(move |_, _| {
                        Ok(DescribeResponse {
                            description: Some(desc.clone()),
                            ..DescribeResponse::default()
                        })
                    })
                    .on_query(move |req, _| {
                        if bid_q == "shop" {
                            let row = json!({
                                "id": "ord-1",
                                "customerId": "cust-1",
                                "customerEmail": "alice@example.com"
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
                        } else {
                            crm_calls.fetch_add(1, Ordering::SeqCst);
                            let row_count = req.foreach.len().max(1);
                            let mut chunks = Vec::with_capacity(row_count + 1);
                            for idx in 0..row_count {
                                let row = json!({
                                    "id": "cust-1",
                                    "name": "Alice",
                                    "email": "alice@example.com"
                                });
                                chunks.push(Ok(QueryResponse {
                                    chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                        foreach_index: idx as u32,
                                        rows: vec![json_map_to_prost_struct(
                                            row.as_object().unwrap(),
                                        )],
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
                        }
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
            "info": { "title": "R22 P2 Bug1", "version": "1.0.0" },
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
@id("permit-operator-discover-all")
permit (
principal == Principal::"operator",
action == Action::"Discover",
resource
) when {
principal.tenant == resource.tenant
};
@id("permit-operator-execute-shop-crm")
permit (
principal == Principal::"operator",
action == Action::"Execute",
resource
) when {
principal.tenant == resource.tenant &&
(resource.branch == "shop" || resource.branch == "crm")
};
@id("forbid-lhs-element-customer")
forbid (
principal == Principal::"operator",
action == Action::"Execute",
resource == Element::"shop_Order.customer"
);
@id("forbid-lhs-operation-cust-by-email")
forbid (
principal == Principal::"operator",
action == Action::"Execute",
resource == Operation::"shop_Order.custByEmail"
);
@id("forbid-lhs-branch-strict-customer")
forbid (
principal == Principal::"operator",
action == Action::"Execute",
resource == Operation::"shop.strictCustomer"
);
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
"#,
        sqlite_path.display(),
        pol_dir.display(),
    );
    let toml_path = dir.path().join("gap.toml");
    fs::write(&toml_path, toml).unwrap();
    let sf = ServerFile::load(&toml_path).unwrap();
    let crm_calls = Arc::new(AtomicUsize::new(0));
    let asm = assemble(
        &sf,
        &LhsJoinForbidFactory {
            crm_calls: Arc::clone(&crm_calls),
        },
    )
    .await
    .unwrap();
    let app = gap_transport::router(Arc::clone(&asm.app_state));

    // Promote all 3 @join proposals to active edges.
    let (st_pr, body_pr, raw_pr) = post_graphql(
        &app,
        "key-adm1",
        json!({ "query": "{ gap { proposals { nodes { id status } } } }" }),
    )
    .await;
    assert_eq!(st_pr, StatusCode::OK, "proposals: {raw_pr}");
    let proposals = body_pr["data"]["gap"]["proposals"]["nodes"]
        .as_array()
        .expect("proposals array");
    assert!(!proposals.is_empty(), "expected proposals: {raw_pr}");
    for p in proposals {
        let pid = p["id"].as_str().expect("proposal id");
        let (st1, b1, r1) = post_graphql(
            &app,
            "key-adm1",
            json!({
                "query": "mutation($id: ID!) { gap { decideProposal(id: $id, decision: APPROVE) { id status } } }",
                "variables": { "id": pid }
            }),
        )
        .await;
        assert_eq!(st1, StatusCode::OK, "approve1: {r1}");
        if b1["data"]["gap"]["decideProposal"]["status"] != "ACTIVE" {
            let (st2, b2, r2) = post_graphql(
                &app,
                "key-adm2",
                json!({
                    "query": "mutation($id: ID!) { gap { decideProposal(id: $id, decision: APPROVE) { id status } } }",
                    "variables": { "id": pid }
                }),
            )
            .await;
            assert_eq!(st2, StatusCode::OK, "approve2: {r2}");
            assert_eq!(
                b2["data"]["gap"]["decideProposal"]["status"], "ACTIVE",
                "raw={r2}"
            );
        }
    }
    assert!(
        asm.app_state.snapshot.pin().joins.active_edge_count() >= 3,
        "expected active @join edges"
    );

    // 1. Discover introspection remains intact when Action::"Discover" is permitted.
    let (st_intro, b_intro, raw_intro) = post_graphql(
        &app,
        "key-operator",
        json!({ "query": r#"{ __type(name: "shop_Order") { fields { name } } }"# }),
    )
    .await;
    assert_eq!(st_intro, StatusCode::OK, "intro: {raw_intro}");
    let field_names: Vec<&str> = b_intro["data"]["__type"]["fields"]
        .as_array()
        .expect("fields array")
        .iter()
        .filter_map(|f| f["name"].as_str())
        .collect();
    for expected in [
        "customer",
        "custByEmail",
        "strictCustomer",
        "allowedCustomer",
    ] {
        assert!(
            field_names.contains(&expected),
            "Discover permitted must keep `{expected}` visible in __type: {field_names:?}"
        );
    }

    // 2. Allowed @join executes normally (`crm_calls == 1`).
    crm_calls.store(0, Ordering::SeqCst);
    let (st_ok, b_ok, raw_ok) = post_graphql(
        &app,
        "key-operator",
        json!({ "query": "{ orders { id allowedCustomer { id name } } }" }),
    )
    .await;
    assert_eq!(st_ok, StatusCode::OK, "allowed join: {raw_ok}");
    assert_eq!(crm_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        b_ok["data"]["orders"][0]["allowedCustomer"]["name"],
        "Alice"
    );

    // 3. `Element::"shop_Order.customer"` Execute forbid on nullable `@join` field -> 0 RHS calls, null + GAP_FORBIDDEN.
    crm_calls.store(0, Ordering::SeqCst);
    let (st_el, b_el, raw_el) = post_graphql(
        &app,
        "key-operator",
        json!({ "query": "{ orders { id customer { id name } } }" }),
    )
    .await;
    assert_eq!(
        crm_calls.load(Ordering::SeqCst),
        0,
        "Element::shop_Order.customer Execute forbid MUST make 0 RHS calls (status={st_el}): {raw_el}"
    );
    assert!(
        b_el["errors"]
            .as_array()
            .is_some_and(|e| e.iter().any(|x| x["extensions"]["code"] == "GAP_FORBIDDEN")),
        "Element::shop_Order.customer Execute forbid MUST emit GAP_FORBIDDEN: {raw_el}"
    );
    assert!(
        b_el["data"]["orders"][0]["customer"].is_null(),
        "forbidden nullable @join field must be nulled: {raw_el}"
    );

    // 4. `Operation::"shop_Order.custByEmail"` Execute forbid on nullable `@join` field -> 0 RHS calls, null + GAP_FORBIDDEN.
    crm_calls.store(0, Ordering::SeqCst);
    let (st_op, b_op, raw_op) = post_graphql(
        &app,
        "key-operator",
        json!({ "query": "{ orders { id custByEmail { id name } } }" }),
    )
    .await;
    assert_eq!(
        crm_calls.load(Ordering::SeqCst),
        0,
        "Operation::shop_Order.custByEmail Execute forbid MUST make 0 RHS calls (status={st_op}): {raw_op}"
    );
    assert!(
        b_op["errors"]
            .as_array()
            .is_some_and(|e| e.iter().any(|x| x["extensions"]["code"] == "GAP_FORBIDDEN")),
        "Operation::shop_Order.custByEmail Execute forbid MUST emit GAP_FORBIDDEN: {raw_op}"
    );
    assert!(
        b_op["data"]["orders"][0]["custByEmail"].is_null(),
        "forbidden nullable @join field must be nulled: {raw_op}"
    );

    // 5. `Operation::"shop.strictCustomer"` (branch-qualified LHS @join) Execute forbid on non-null `@join` -> 403 GAP_FORBIDDEN, 0 RHS calls.
    crm_calls.store(0, Ordering::SeqCst);
    let (st_br, b_br, raw_br) = post_graphql(
        &app,
        "key-operator",
        json!({ "query": "{ orders { id strictCustomer { id name } } }" }),
    )
    .await;
    assert_eq!(
        st_br,
        StatusCode::FORBIDDEN,
        "Operation::shop.strictCustomer non-null Execute forbid MUST return 403: {raw_br}"
    );
    assert_eq!(
        crm_calls.load(Ordering::SeqCst),
        0,
        "Operation::shop.strictCustomer Execute forbid MUST make 0 RHS calls: {raw_br}"
    );
    assert!(
        b_br["errors"]
            .as_array()
            .is_some_and(|e| e.iter().any(|x| x["extensions"]["code"] == "GAP_FORBIDDEN")),
        "Operation::shop.strictCustomer Execute forbid MUST emit GAP_FORBIDDEN: {raw_br}"
    );
}

// spec: FLOW-003, FLOW-006, FLOW-008, REC-009
#[tokio::test]
async fn r22_p2_bug2_submit_task_on_missing_skip_excludes_unexecuted_t2_from_task_poll_and_vc() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Clone)]
    struct R22SubmitSkipFactory {
        q_calls: Arc<AtomicUsize>,
        t2_calls: Arc<AtomicUsize>,
    }

    impl BranchFactory for R22SubmitSkipFactory {
        fn build_branch<'a>(
            &'a self,
            _server_file: &'a ServerFile,
            _branch_index: usize,
            branch: &'a gap_core::config::BranchSpec,
            _branch_uid: BranchUid,
        ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
            let bid = branch.id.as_str().to_owned();
            let q_calls = Arc::clone(&self.q_calls);
            let t2_calls = Arc::clone(&self.t2_calls);
            Box::pin(async move {
                if bid == "shop" {
                    let sdl = r#"
type Order { id: ID! sku: String! }
type BatchItems { items: [Boolean!]! }
type Query {
orders: [Order!]! @cost(weight: 1, listSize: 5)
getEmptyBatch: BatchItems! @cost(weight: 1)
}
"#;
                    let mk_op = |name: &str| OperationDescriptor {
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
                        spec_hash: "62".repeat(32),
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
                        operations: vec![mk_op("orders"), mk_op("getEmptyBatch")],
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
                            q_calls.fetch_add(1, Ordering::SeqCst);
                            let row = if req.operation == "getEmptyBatch"
                                || req.operation == "shop.getEmptyBatch"
                            {
                                json!({ "items": [] })
                            } else {
                                json!({ "id": "ord-1", "sku": "sku-1" })
                            };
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
type SecretOrder { id: ID! note: String! @pii(kind: "NOTE") }
type Query {
secretOrders: [SecretOrder!]! @auth(policy: "secret")
}
"#;
                    let desc = ConnectorDescription {
                        connector_id: bid.clone(),
                        connector_version: "1.0.0".to_owned(),
                        ngc_version: "gap/0.1".to_owned(),
                        protocol: ProtoProtocol::Grpc as i32,
                        spec_hash: "63".repeat(32),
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
                            let row = json!({ "id": "sec-1", "note": "secret" });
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
            "info": { "title": "R22 P2 Bug2", "version": "1.0.0" },
            "paths": {}
        }))
        .unwrap(),
    )
    .unwrap();
    let pol_dir = setup_policies(
        dir.path(),
        Some(
            r#"
@id("permit-operator-discover-t2")
permit (
principal == Principal::"operator",
action == Action::"Discover",
resource
) when {
principal.tenant == resource.tenant
};
@id("permit-operator-execute-t2")
permit (
principal == Principal::"operator",
action == Action::"Execute",
resource
) when {
principal.tenant == resource.tenant &&
resource.branch == "untrusted"
};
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
    let q_calls = Arc::new(AtomicUsize::new(0));
    let t2_calls = Arc::new(AtomicUsize::new(0));
    let asm = assemble(
        &sf,
        &R22SubmitSkipFactory {
            q_calls: Arc::clone(&q_calls),
            t2_calls: Arc::clone(&t2_calls),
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

    let poll_and_assert_no_t2 = |tid: String, label: &'static str| {
        let app = app.clone();
        let vk = vk.clone();
        async move {
            let mut final_body = Value::Null;
            let mut final_raw = String::new();
            for _ in 0..80 {
                let (st, body, raw) = post_graphql(
                    &app,
                    "key-operator",
                    json!({
                        "query": format!(r#"query {{ gap {{ task(id: "{tid}") {{ id state steps {{ id state }} }} }} }}"#),
                        "extensions": { "gap": { "features": ["executionReceipt"] } }
                    }),
                )
                .await;
                assert_eq!(st, StatusCode::OK, "{label} poll: {raw}");
                if body["data"]["gap"]["task"]["state"] == "COMPLETED" {
                    final_body = body;
                    final_raw = raw;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            assert_eq!(
                final_body["data"]["gap"]["task"]["state"], "COMPLETED",
                "{label}: {final_raw}"
            );
            let prov = final_body["extensions"]["gap"]["provenance"]
                .as_array()
                .unwrap_or_else(|| panic!("{label} missing provenance: {final_raw}"));
            assert!(
                !prov
                    .iter()
                    .any(|p| p["operation"] == "untrusted.secretOrders" || p["stepId"] == "s1"),
                "{label} provenance must exclude skipped T2 step s1: {final_raw}"
            );
            let rcp = &final_body["extensions"]["gap"]["receipt"];
            let ver = verify_execution_receipt_json(
                &serde_json::to_string(rcp).unwrap(),
                &vk,
                &ReceiptVerifyOptions::default(),
            )
            .unwrap_or_else(|e| panic!("{label} receipt verify ({e}): {final_raw}"));
            assert!(
                !ver.receipt
                    .credential_subject
                    .branches
                    .iter()
                    .any(|b| b.operation_id == "untrusted.secretOrders"),
                "{label} VC branches must exclude skipped T2 step s1: {rcp:?}"
            );
            let ts = ver
                .receipt
                .credential_subject
                .taint_summary
                .unwrap_or_else(|| panic!("{label} missing taintSummary"));
            assert!(
                !ts.untrusted_input && !ts.sensitive_access && !ts.side_effect,
                "{label} taintSummary must all be false: {ts:?}"
            );
        }
    };

    // Case 1: `submitTask` with `FOREACH_ITEM` empty `[]` + `onMissing: SKIP` on T2 @pii step.
    t2_calls.store(0, Ordering::SeqCst);
    let (st_sub1, b_sub1, raw_sub1) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": r#"mutation {
                gap {
                    submitTask(input: {
                        strategy: DAG
                        steps: [
                            { id: "s0", gapql: "query { getEmptyBatch { items } }" }
                            {
                                id: "s1"
                                dependsOn: ["s0"]
                                bindings: [{ fromStep: "s0", path: "/getEmptyBatch/items/[*]", toVar: "useSecret", mode: FOREACH_ITEM, onMissing: SKIP }]
                                gapql: "query($useSecret: Boolean = false) { secretOrders @include(if: $useSecret) { id note } }"
                            }
                        ]
                    }) { id state }
                }
            }"#
        }),
    )
    .await;
    assert_eq!(st_sub1, StatusCode::OK, "sub1: {raw_sub1}");
    let tid_1 = b_sub1["data"]["gap"]["submitTask"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    poll_and_assert_no_t2(tid_1, "submitTask FOREACH_ITEM empty onMissing: SKIP").await;
    assert_eq!(t2_calls.load(Ordering::SeqCst), 0);

    // Case 2: `submitTask` with `VALUE` missing path + `onMissing: SKIP` on T2 @pii step.
    t2_calls.store(0, Ordering::SeqCst);
    let (st_sub2, b_sub2, raw_sub2) = post_graphql(
        &app,
        "key-operator",
        json!({
            "query": r#"mutation {
                gap {
                    submitTask(input: {
                        strategy: DAG
                        steps: [
                            { id: "s0", gapql: "query { orders { id } }" }
                            {
                                id: "s1"
                                dependsOn: ["s0"]
                                bindings: [{ fromStep: "s0", path: "/orders/missingFlag", toVar: "useSecret", mode: VALUE, onMissing: SKIP }]
                                gapql: "query($useSecret: Boolean = false) { secretOrders @include(if: $useSecret) { id note } }"
                            }
                        ]
                    }) { id state }
                }
            }"#
        }),
    )
    .await;
    assert_eq!(st_sub2, StatusCode::OK, "sub2: {raw_sub2}");
    let tid_2 = b_sub2["data"]["gap"]["submitTask"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    poll_and_assert_no_t2(tid_2, "submitTask VALUE missing onMissing: SKIP").await;
    assert_eq!(t2_calls.load(Ordering::SeqCst), 0);
}
