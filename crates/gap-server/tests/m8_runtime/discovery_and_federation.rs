//! Integration tests for `m8_runtime` (`discovery_and_federation`).

use crate::helpers::*;

// spec: GQL-011, GQL-062, RTE-010, RTE-011, INV-04, INV-05, TM-10
#[tokio::test]
async fn discovery_resolve_search_metagraph_and_explain_enforce_cedar_visibility() {
    let dir = TempDir::new().unwrap();
    let (_assembled, app) = assemble_multi_branch_prod(&dir).await;

    // 1a. `gap.resolve` for `key-ro-agent` (who can see `pub_b.publicItems`) on denied `t2vault`
    //     intent -> ABSTAINED(NO_MATCH), byte-identical to `nonexistentOp` (zero existence oracle).
    let (res_t2_st, res_t2_body) = post_json(
        &app,
        "/graphql",
        "key-ro-agent",
        json!({ "query": r#"{ gap { resolve(intent: "vaultSecrets") { outcome abstentionReason candidates { operation { id branch kind } skeleton sdl } } } }"# }),
    )
    .await;
    let (res_none_st, res_none_body) = post_json(
        &app,
        "/graphql",
        "key-ro-agent",
        json!({ "query": r#"{ gap { resolve(intent: "nonexistentOp") { outcome abstentionReason candidates { operation { id branch kind } skeleton sdl } } } }"# }),
    )
    .await;
    assert_eq!(res_t2_st, StatusCode::OK, "resolve T2: {res_t2_body}");
    assert_eq!(
        res_none_st,
        StatusCode::OK,
        "resolve bogus: {res_none_body}"
    );
    assert_eq!(
        res_t2_body["data"]["gap"]["resolve"]["outcome"],
        "ABSTAINED"
    );
    assert_eq!(
        res_t2_body["data"]["gap"]["resolve"]["abstentionReason"],
        "NO_MATCH"
    );
    assert_eq!(
        res_t2_body["data"]["gap"]["resolve"]["candidates"],
        json!([])
    );
    assert_eq!(
        res_t2_body, res_none_body,
        "hidden T2 intent must return byte-identical NO_MATCH response to nonexistentOp"
    );
    assert!(
        !serde_json::to_string(&res_t2_body)
            .unwrap()
            .contains("t2vault"),
        "denied T2 branch leaked in resolve: {res_t2_body}"
    );

    // 1b. When branch constraints narrow `key-ro-agent` to zero visible eligible operations
    //     (e.g. `t2vault` vs `nonexistentBranch`), BOTH `vaultSecrets` and `publicItems`
    //     intents return identical `EMPTY_VISIBLE_SET` (`RTE-011`, `TM-10`).
    let (empty_t2_st, empty_t2_body) = post_json(
        &app,
        "/graphql",
        "key-ro-agent",
        json!({ "query": r#"{ gap { resolve(intent: "vaultSecrets", constraints: { branches: ["t2vault"] }) { outcome abstentionReason candidates { operation { id } } } } }"# }),
    )
    .await;
    let (empty_pub_st, empty_pub_body) = post_json(
        &app,
        "/graphql",
        "key-ro-agent",
        json!({ "query": r#"{ gap { resolve(intent: "publicItems", constraints: { branches: ["nonexistentBranch"] }) { outcome abstentionReason candidates { operation { id } } } } }"# }),
    )
    .await;
    assert_eq!(empty_t2_st, StatusCode::OK);
    assert_eq!(empty_pub_st, StatusCode::OK);
    assert_eq!(
        empty_t2_body["data"]["gap"]["resolve"]["abstentionReason"],
        "EMPTY_VISIBLE_SET"
    );
    assert_eq!(empty_t2_body, empty_pub_body);

    // 2. `gap.resolve` on mixed `item` intent excludes IRREVERSIBLE `createItem` and quarantined `quar`.
    let (res_pub_st, res_pub_body) = post_json(
        &app,
        "/graphql",
        "key-ro-agent",
        json!({ "query": r#"{ gap { resolve(intent: "item") { outcome candidates { operation { id branch } skeleton sdl } } } }"# }),
    )
    .await;
    assert_eq!(res_pub_st, StatusCode::OK, "resolve pub: {res_pub_body}");
    let res_pub_str = serde_json::to_string(&res_pub_body).unwrap();
    assert!(
        !res_pub_str.contains("createItem"),
        "IRREVERSIBLE op leaked: {res_pub_str}"
    );
    assert!(
        !res_pub_str.contains("quar"),
        "quarantined branch leaked: {res_pub_str}"
    );

    // 3. `__search` hides `t2vault`, `createItem`, and `quar`.
    for term in ["vault", "createItem", "quar"] {
        let (s_st, s_body) = post_json(
            &app,
            "/graphql",
            "key-ro-agent",
            json!({ "query": format!(r#"{{ __search(query: "{term}", first: 20) {{ hits {{ branch name }} }} }}"#) }),
        )
        .await;
        assert_eq!(s_st, StatusCode::OK, "__search({term}): {s_body}");
        assert_eq!(
            s_body["data"]["__search"]["hits"],
            json!([]),
            "__search leaked denied branch/op for `{term}`: {s_body}"
        );
    }

    // 4. `__metaGraph` omits `t2vault`, `quar`, and `createItem` from branch list & counts.
    let (mg_st, mg_body) = post_json(
        &app,
        "/graphql",
        "key-ro-agent",
        json!({ "query": "{ __metaGraph { branches { id operationCount readOnlyCount mutatingCount } } }" }),
    )
    .await;
    assert_eq!(mg_st, StatusCode::OK, "__metaGraph: {mg_body}");
    let branches = mg_body["data"]["__metaGraph"]["branches"]
        .as_array()
        .expect("branches array");
    assert_eq!(branches.len(), 1, "only pub_b must be visible: {mg_body}");
    assert_eq!(branches[0]["id"], "pub_b");
    assert_eq!(branches[0]["operationCount"], 1);
    assert_eq!(branches[0]["readOnlyCount"], 1);
    assert_eq!(branches[0]["mutatingCount"], 0);

    // 5. `gap.explain` rejects hidden `t2vault` and `createItem` identically to nonexistent fields.
    let (_ex_hid_st, ex_hid_body) = post_json(
        &app,
        "/graphql",
        "key-ro-agent",
        json!({ "query": r#"{ gap { explain(document: "{ vaultSecrets { vault_id } }") { estimatedCost } } }"# }),
    )
    .await;
    let (_ex_unk_st, ex_unk_body) = post_json(
        &app,
        "/graphql",
        "key-ro-agent",
        json!({ "query": r#"{ gap { explain(document: "{ noSuchField { id } }") { estimatedCost } } }"# }),
    )
    .await;
    assert_eq!(
        ex_hid_body["errors"][0]["extensions"]["code"],
        ex_unk_body["errors"][0]["extensions"]["code"],
        "explain hidden vs unknown code mismatch: hid={ex_hid_body}, unk={ex_unk_body}"
    );
    assert_eq!(
        ex_hid_body["errors"][0]["extensions"]["code"],
        "GAP_UNKNOWN_FIELD"
    );
}

// spec: GQL-024, GQL-062, ING-052, INV-04, INV-05
#[tokio::test]
async fn introspection_prunes_unreachable_types_and_enforces_side_effect_and_status() {
    let dir = TempDir::new().unwrap();
    let (_assembled, app) = assemble_multi_branch_prod(&dir).await;

    // 1. Unprivileged principal (`scopes: []`): denied T1 type returns null via `__type`.
    let (u_st, u_body) = post_json(
        &app,
        "/graphql",
        "key-unpriv",
        json!({ "query": r#"{ t: __type(name: "pub_b_PublicItemsResult") { name fields { name } } }"# }),
    )
    .await;
    assert_eq!(u_st, StatusCode::OK, "unpriv __type: {u_body}");
    assert_eq!(
        u_body["data"]["t"],
        Value::Null,
        "unpriv must not see denied T1 type via __type: {u_body}"
    );

    // 2. `ro-agent` (`read:all`): `Mutation.createItem` (`IRREVERSIBLE`), `t2vault_*`,
    //    `pub_b_CreateItemInput`, and `quar_*` must all be hidden, while visible `pub_b_PublicItemsResult` remains.
    let (r_st, r_body) = post_json(
        &app,
        "/graphql",
        "key-ro-agent",
        json!({
            "query": r#"{
                publicItems { id }
                s: __schema {
                    queryType { fields { name } }
                    mutationType { fields { name } }
                    types { name }
                }
                t2: __type(name: "t2vault_VaultSecretsResult") { name }
                mutIn: __type(name: "pub_b_CreateItemInput") { name }
                quarTy: __type(name: "quar_QuarData") { name }
                pubTy: __type(name: "pub_b_PublicItemsResult") { name fields { name } }
            }"#
        }),
    )
    .await;
    assert_eq!(
        r_st,
        StatusCode::OK,
        "ro-agent mixed introspection: {r_body}"
    );
    assert_eq!(
        r_body["data"]["t2"],
        Value::Null,
        "T2 type leaked: {r_body}"
    );
    assert_eq!(
        r_body["data"]["mutIn"],
        Value::Null,
        "unauthorized Mutation input type leaked: {r_body}"
    );
    assert_eq!(
        r_body["data"]["quarTy"],
        Value::Null,
        "quarantined branch type leaked: {r_body}"
    );
    assert_eq!(
        r_body["data"]["pubTy"]["name"], "pub_b_PublicItemsResult",
        "r_body={r_body}"
    );

    let mut_fields = r_body["data"]["s"]["mutationType"]["fields"]
        .as_array()
        .expect("mutationType.fields");
    assert!(
        !mut_fields.iter().any(|f| f["name"] == "createItem"),
        "IRREVERSIBLE Mutation.createItem leaked to ro-agent: {r_body}"
    );
    let schema_types: Vec<&str> = r_body["data"]["s"]["types"]
        .as_array()
        .expect("types")
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert!(!schema_types.contains(&"t2vault_VaultSecretsResult"));
    assert!(!schema_types.contains(&"pub_b_CreateItemInput"));
    assert!(!schema_types.contains(&"quar_QuarData"));
    assert!(schema_types.contains(&"pub_b_PublicItemsResult"));
}

// spec: GQL-062, TM-10
#[tokio::test]
async fn operation_service_eliminates_hidden_vs_unknown_field_existence_oracle() {
    let dir = TempDir::new().unwrap();
    let (_assembled, app) = assemble_multi_branch_prod(&dir).await;

    let strip_corr = |mut v: Value| -> Value {
        if let Some(errs) = v.get_mut("errors").and_then(Value::as_array_mut) {
            for e in errs {
                if let Some(ext) = e.get_mut("extensions").and_then(Value::as_object_mut) {
                    ext.remove("correlationId");
                }
            }
        }
        v
    };

    let (st_hid, body_hid) = post_json(
        &app,
        "/graphql",
        "key-ro-agent",
        json!({ "query": "{ vaultSecrets { vault_id } }" }),
    )
    .await;
    let (st_quar, body_quar) = post_json(
        &app,
        "/graphql",
        "key-unpriv",
        json!({ "query": "{ quarItems { id } }" }),
    )
    .await;
    let (st_unpriv_unk, body_unpriv_unk) = post_json(
        &app,
        "/graphql",
        "key-unpriv",
        json!({ "query": "{ nonexistentField { id } }" }),
    )
    .await;
    let (st_unk, body_unk) = post_json(
        &app,
        "/graphql",
        "key-ro-agent",
        json!({ "query": "{ nonexistentField { id } }" }),
    )
    .await;
    let (st_mut, body_mut) = post_json(
        &app,
        "/graphql",
        "key-ro-agent",
        json!({ "query": r#"mutation { createItem(input: { secret_note: "x" }) { id } }"# }),
    )
    .await;
    let (st_mut_unk, body_mut_unk) = post_json(
        &app,
        "/graphql",
        "key-ro-agent",
        json!({ "query": r#"mutation { noSuchMut { id } }"# }),
    )
    .await;

    assert_eq!(st_hid, StatusCode::FORBIDDEN, "body_hid={body_hid}");
    assert_eq!(st_quar, StatusCode::FORBIDDEN, "body_quar={body_quar}");
    assert_eq!(
        st_unpriv_unk,
        StatusCode::FORBIDDEN,
        "body_unpriv_unk={body_unpriv_unk}"
    );
    assert_eq!(st_unk, StatusCode::FORBIDDEN, "body_unk={body_unk}");
    assert_eq!(body_hid["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN");
    assert_eq!(body_unk["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN");
    assert_eq!(
        strip_corr(body_hid),
        strip_corr(body_unk),
        "hidden T2 field response must be byte-identical to unknown field"
    );
    assert_eq!(
        strip_corr(body_quar),
        strip_corr(body_unpriv_unk),
        "unauthorized quarantined field response must be byte-identical to unknown field"
    );
    assert_eq!(
        st_mut,
        StatusCode::UNPROCESSABLE_ENTITY,
        "body_mut={body_mut}"
    );
    assert_eq!(
        st_mut_unk,
        StatusCode::UNPROCESSABLE_ENTITY,
        "body_mut_unk={body_mut_unk}"
    );
    assert_eq!(
        strip_corr(body_mut),
        strip_corr(body_mut_unk),
        "unauthorized Mutation response must be byte-identical to unknown Mutation"
    );
}

// spec: GQL-001, REC-006, REC-009, FED-006
#[tokio::test]
async fn direct_mutation_typename_single_task_receipt_and_nonpaginated_sketch() {
    let dir = TempDir::new().unwrap();
    let (_assembled, app, _mutated, _sf) =
        assemble_mock_shop(&dir, false, true, true, false, "T1", false).await;

    // 1. DirectMutation resolves root `__typename` -> `"Mutation"`.
    let (m_st, m_body) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({ "query": r#"mutation { createOrder(sku: "sku-tn") { id } tn: __typename }"# }),
    )
    .await;
    assert_eq!(m_st, StatusCode::OK, "direct mutation __typename: {m_body}");
    assert_eq!(m_body["data"]["createOrder"]["id"], "ord-999");
    assert_eq!(m_body["data"]["tn"], "Mutation");

    // 2. `submitTask(strategy: SINGLE)` produces `application/vc+ld+json` receipt with real branch bindings.
    let (t_st, t_body) = post_json(
        &app,
        "/graphql",
        "key-operator",
        json!({
            "query": r#"mutation {
                gap {
                    submitTask(input: {
                        strategy: SINGLE,
                        steps: [{ id: "s1", gapql: "{ orders(first: 1) { id } }" }]
                    }) {
                        state
                        artifacts { name mediaType data }
                    }
                }
            }"#,
            "extensions": { "gap": { "features": ["executionReceipt"] } }
        }),
    )
    .await;
    assert_eq!(t_st, StatusCode::OK, "submitTask single: {t_body}");
    let artifacts = t_body["data"]["gap"]["submitTask"]["artifacts"]
        .as_array()
        .expect("artifacts array");
    let receipt_art = artifacts
        .iter()
        .find(|a| a["mediaType"] == "application/vc+ld+json")
        .unwrap_or_else(|| panic!("missing application/vc+ld+json artifact: {t_body}"));
    let receipt_val = &receipt_art["data"];
    let branches = receipt_val["credentialSubject"]["branches"]
        .as_array()
        .expect("receipt branches");
    assert!(
        branches.iter().any(|b| b["branchId"] == "shop"
            && b["operationId"]
                .as_str()
                .is_some_and(|s| s.contains("orders"))),
        "Single submitTask receipt must bind real executed branch/op: {receipt_val}"
    );

    // 3. `compute_local_branch_sketch` falls back to `page: None` when branch rejects pagination.
    let dir2 = TempDir::new().unwrap();
    let _spec2 = minimal_openapi_doc(dir2.path());
    let sqlite2 = dir2.path().join("state/gap.db");
    let hash_ro = hex_encode(&blake3_hash(b"key-sketch-ro"));
    let toml2 = format!(
        r#"
profile = "dev"

[storage]
sqlite_path = "{}"

[auth]
allow_anonymous = false

[federation]
node_id = "sketch-nopage-node"
inbound_enabled = true
[federation.mtls]
require_client_cert = false

[[api_keys]]
id = "sketch-ro"
key_hash = "{hash_ro}"
tenant = "default"
scopes = ["read:all", "ngc:read"]

[[branches]]
id = "shop"
protocol = "openapi"
trust = "T1"
[branches.openapi]
spec = "shop.openapi.json"
base_url = "http://127.0.0.1:9"
allow_insecure_upstream = true
"#,
        sqlite2.display(),
    );
    let sf2 = load_server_file(dir2.path(), &toml2);

    #[derive(Clone)]
    struct NonPaginatedShopFactory;
    impl BranchFactory for NonPaginatedShopFactory {
        fn build_branch<'a>(
            &'a self,
            _server_file: &'a ServerFile,
            _branch_index: usize,
            branch: &'a BranchSpec,
            _branch_uid: BranchUid,
        ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
            let branch_id = branch.id.clone();
            let id = branch_id.as_str().to_owned();
            Box::pin(async move {
                let sdl = "type Order { id: ID! sku: String! } type Query { orders: [Order!]! }";
                let desc = ConnectorDescription {
                    connector_id: id.clone(),
                    connector_version: "1.0.0".to_owned(),
                    ngc_version: "gap/0.1".to_owned(),
                    protocol: ProtoProtocol::Grpc as i32,
                    spec_hash: "bb".repeat(32),
                    capabilities: Some(Capabilities::default()),
                    limits: Some(Limits {
                        max_batch_size: 16,
                        max_in_flight: 16,
                        max_page_size: 100,
                        default_timeout_ms: 30_000,
                        max_response_bytes: 4 * 1024 * 1024,
                    }),
                    schema_sdl: sdl.to_owned(),
                    operations: vec![OperationDescriptor {
                        name: "orders".to_owned(),
                        kind: OpKind::Query as i32,
                        description: "orders".to_owned(),
                        input_schema: None,
                        output_schema: None,
                        side_effect_hint: SideEffectHint::SeNone as i32,
                        idempotent_hint: true,
                        supports_dry_run: false,
                        compensation_operation: String::new(),
                        examples: Vec::new(),
                        cost_weight: 1,
                        pagination: 0,
                        key_fields: Vec::new(),
                        annotations: HashMap::new(),
                    }],
                    meta: None,
                    auth: None,
                };
                let connector = MockConnector::new()
                    .on_describe(move |_, _| {
                        Ok(DescribeResponse {
                            description: Some(desc.clone()),
                            ..DescribeResponse::default()
                        })
                    })
                    .on_query(|req, _scope| {
                        if req.page.is_some() {
                            return Err(gap_core::error::NgcErrorInfo::new(
                                gap_core::error::NgcErrorCode::InvalidArgument,
                                "operation does not support pagination",
                            ));
                        }
                        let mut m1 = Map::new();
                        m1.insert("id".to_owned(), Value::String("o-1".to_owned()));
                        m1.insert("sku".to_owned(), Value::String("s-1".to_owned()));
                        let mut m2 = Map::new();
                        m2.insert("id".to_owned(), Value::String("o-2".to_owned()));
                        m2.insert("sku".to_owned(), Value::String("s-2".to_owned()));
                        Ok(Box::pin(stream::iter(vec![
                            Ok(QueryResponse {
                                chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                    foreach_index: 0,
                                    rows: vec![
                                        json_map_to_prost_struct(&m1),
                                        json_map_to_prost_struct(&m2),
                                    ],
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
                wrap_connector(&branch_id, connector).await
            })
        }
    }

    let assembled2 = assemble(&sf2, &NonPaginatedShopFactory).await.unwrap();
    let app2 = router(Arc::clone(&assembled2.app_state));
    let (sk_st, sk_body) = post_json(
        &app2,
        "/gap/ngc/v1/Sketch",
        "key-sketch-ro",
        json!({
            "ctx": { "requestId": "req-sk-nopage", "tenantId": "default", "remainingCostUnits": 5 },
            "operation": "shop.orders",
            "fieldPath": "id",
            "sampleSize": 10,
            "bottomK": 8,
            "salt": "AQIDBA=="
        }),
    )
    .await;
    assert_eq!(
        sk_st,
        StatusCode::OK,
        "non-paginated Sketch must succeed: {sk_body}"
    );
    assert_eq!(sk_body["sampleCount"], 2, "sketch sampleCount: {sk_body}");
}

// spec: RTE-010, RTE-032, GQL-062
#[tokio::test]
async fn resolve_pre_ranks_branch_and_side_effect_constraints_past_top_50() {
    let dir = TempDir::new().unwrap();
    let _spec = minimal_openapi_doc(dir.path());
    let sqlite_path = dir.path().join("state/gap.db");
    let hash_ro = hex_encode(&blake3_hash(b"key-pre-rank"));
    let toml_text = format!(
        r#"
profile = "dev"

[storage]
sqlite_path = "{}"

[auth]
allow_anonymous = false

[[api_keys]]
id = "pre-rank"
key_hash = "{hash_ro}"
tenant = "default"
scopes = ["read:all"]

[[branches]]
id = "excluded_b"
protocol = "openapi"
trust = "T1"
[branches.openapi]
spec = "shop.openapi.json"
base_url = "https://excl.mock.local"

[[branches]]
id = "allowed_b"
protocol = "openapi"
trust = "T1"
[branches.openapi]
spec = "shop.openapi.json"
base_url = "https://allow.mock.local"
"#,
        sqlite_path.display(),
    );
    let sf = load_server_file(dir.path(), &toml_text);

    #[derive(Clone)]
    struct ManyOpsFactory;
    impl BranchFactory for ManyOpsFactory {
        fn build_branch<'a>(
            &'a self,
            _server_file: &'a ServerFile,
            _branch_index: usize,
            branch: &'a BranchSpec,
            _branch_uid: BranchUid,
        ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
            let branch_id = branch.id.clone();
            let id = branch_id.as_str().to_owned();
            Box::pin(async move {
                let mut sdl = String::from("type Widget { id: ID! } type Query { ");
                let mut ops = Vec::new();
                if id == "excluded_b" {
                    for i in 0..60 {
                        let name = format!("widget_excl_{i}");
                        sdl.push_str(&format!("{name}: [Widget!]! "));
                        ops.push(OperationDescriptor {
                            name,
                            kind: OpKind::Query as i32,
                            description: "widget catalog lookup".to_owned(),
                            input_schema: None,
                            output_schema: None,
                            side_effect_hint: SideEffectHint::SeNone as i32,
                            idempotent_hint: true,
                            supports_dry_run: false,
                            compensation_operation: String::new(),
                            examples: Vec::new(),
                            cost_weight: 1,
                            pagination: 0,
                            key_fields: Vec::new(),
                            annotations: HashMap::new(),
                        });
                    }
                    sdl.push('}');
                } else {
                    sdl.push_str("widgetTarget: [Widget!]! } type Mutation { ");
                    ops.push(OperationDescriptor {
                        name: "widgetTarget".to_owned(),
                        kind: OpKind::Query as i32,
                        description: "widget".to_owned(),
                        input_schema: None,
                        output_schema: None,
                        side_effect_hint: SideEffectHint::SeNone as i32,
                        idempotent_hint: true,
                        supports_dry_run: false,
                        compensation_operation: String::new(),
                        examples: Vec::new(),
                        cost_weight: 1,
                        pagination: 0,
                        key_fields: Vec::new(),
                        annotations: HashMap::new(),
                    });
                    for i in 0..60 {
                        let name = format!("widget_mut_{i}");
                        sdl.push_str(&format!("{name}: Widget! "));
                        ops.push(OperationDescriptor {
                            name,
                            kind: OpKind::Mutation as i32,
                            description: "widget".to_owned(),
                            input_schema: None,
                            output_schema: None,
                            side_effect_hint: SideEffectHint::SeIrreversible as i32,
                            idempotent_hint: false,
                            supports_dry_run: false,
                            compensation_operation: String::new(),
                            examples: Vec::new(),
                            cost_weight: 1,
                            pagination: 0,
                            key_fields: Vec::new(),
                            annotations: HashMap::new(),
                        });
                    }
                    sdl.push('}');
                }
                let desc = ConnectorDescription {
                    connector_id: id,
                    connector_version: "1.0.0".to_owned(),
                    ngc_version: "gap/0.1".to_owned(),
                    protocol: ProtoProtocol::Grpc as i32,
                    spec_hash: "cc".repeat(32),
                    capabilities: Some(Capabilities::default()),
                    limits: Some(Limits {
                        max_batch_size: 16,
                        max_in_flight: 16,
                        max_page_size: 100,
                        default_timeout_ms: 30_000,
                        max_response_bytes: 4 * 1024 * 1024,
                    }),
                    schema_sdl: sdl,
                    operations: ops,
                    meta: None,
                    auth: None,
                };
                let connector = MockConnector::new().on_describe(move |_, _| {
                    Ok(DescribeResponse {
                        description: Some(desc.clone()),
                        ..DescribeResponse::default()
                    })
                });
                wrap_connector(&branch_id, connector).await
            })
        }
    }

    let assembled = assemble(&sf, &ManyOpsFactory).await.unwrap();
    let app = router(Arc::clone(&assembled.app_state));

    let (st, body) = post_json(
        &app,
        "/graphql",
        "key-pre-rank",
        json!({
            "query": r#"{ gap { resolve(intent: "widget", constraints: { branches: ["allowed_b"], maxSideEffect: NONE }) { outcome candidates { operation { id branch } } } } }"#
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "resolve pre-rank: {body}");
    assert_eq!(body["data"]["gap"]["resolve"]["outcome"], "CONFIDENT");
    assert_eq!(
        body["data"]["gap"]["resolve"]["candidates"][0]["operation"]["id"],
        "allowed_b.widgetTarget"
    );
}

// spec: GQL-062, TM-10, FLOW-007
#[tokio::test]
async fn pipeline_visibility_eliminates_existence_oracle_and_scopes_unknown_argument() {
    let dir = TempDir::new().unwrap();
    let policies = setup_policies_dir(dir.path());
    let _spec = minimal_openapi_doc(dir.path());
    let sqlite_path = dir.path().join("state/gap.db");
    let hash_unpriv = hex_encode(&blake3_hash(b"key-unpriv"));
    let hash_ro = hex_encode(&blake3_hash(b"key-ro-agent"));
    let hash_op = hex_encode(&blake3_hash(b"key-op-user"));
    let toml_text = format!(
        r#"
profile = "prod"

[storage]
sqlite_path = "{}"

[auth]
allow_anonymous = false

[security]
policy_dir = "{}"

[[api_keys]]
id = "unpriv"
key_hash = "{hash_unpriv}"
tenant = "default"
scopes = []

[[api_keys]]
id = "ro-agent"
key_hash = "{hash_ro}"
tenant = "default"
scopes = ["read:all"]

[[api_keys]]
id = "op-user"
key_hash = "{hash_op}"
tenant = "default"
scopes = ["read:all", "mutate:run"]

[[branches]]
id = "pub_b"
protocol = "openapi"
trust = "T1"
[branches.openapi]
spec = "shop.openapi.json"
base_url = "https://pub.mock.local"

[[branches]]
id = "t2vault"
protocol = "openapi"
trust = "T2"
[branches.openapi]
spec = "shop.openapi.json"
base_url = "https://t2.mock.local"

[[branches]]
id = "quar"
protocol = "openapi"
trust = "T1"
[branches.openapi]
spec = "shop.openapi.json"
base_url = "https://quar.mock.local"
"#,
        sqlite_path.display(),
        policies.display(),
    );
    let sf = load_server_file(dir.path(), &toml_text);
    let assembled = assemble(&sf, &MultiBranchTestFactory).await.unwrap();

    // Quarantine `quar` branch.
    {
        let cur = assembled.snapshot_handle.pin();
        let mut next =
            cur.next_generation(cur.generation + 1, cur.built_at, "quarantine-quar", None);
        let q_uids: Vec<_> = next
            .branches
            .iter()
            .filter_map(|(u, b)| (b.id.as_str() == "quar").then_some(*u))
            .collect();
        for uid in q_uids {
            if let Some(bd) = next.branches.get(&uid) {
                let mut upd = (**bd).clone();
                upd.status = gap_core::snapshot::BranchStatus::Quarantined;
                next.branches.insert(uid, Arc::new(upd));
            }
        }
        assembled.snapshot_handle.publish(next).unwrap();
    }

    // Register hidden operations in `InMemoryPersistedStore` so `persistedOperationId`
    // oracle suppression is tested end-to-end.
    let mut store = gap_ql::InMemoryPersistedStore::new();
    let t2_doc = "{ vaultSecrets { vault_id } }";
    let t2_pid = store.register(t2_doc);

    let mut_doc = r#"mutation { createItem(input: { secret_note: "x" }) { id } }"#;
    let mut_pid = store.register(mut_doc);

    let quar_doc = "{ quarItems { id } }";
    let quar_pid = store.register(quar_doc);

    let bogus_pid = "f".repeat(64);

    let mut custom_state = gap_transport::AppState::new(
        Arc::clone(&assembled.app_state.snapshot),
        Arc::clone(&assembled.app_state.registry),
        Arc::clone(&assembled.app_state.plan_cache),
        assembled.app_state.config.clone(),
        Arc::clone(&assembled.app_state.metrics),
    )
    .with_clock(Arc::clone(&assembled.app_state.clock))
    .with_persisted_store(Arc::new(store))
    .with_api_key_verifier(Arc::clone(&assembled.app_state.api_key_verifier))
    .with_admission_policy(Arc::clone(&assembled.app_state.admission))
    .with_session_risk(Arc::clone(&assembled.app_state.session_risk))
    .with_redactor(Arc::clone(&assembled.app_state.redactor));
    if let Some(ref ps) = assembled.app_state.policy_store {
        custom_state = custom_state.with_policy_store(Arc::clone(ps));
    }
    if let Some(ref dl) = assembled.app_state.decision_logger {
        custom_state = custom_state.with_decision_logger(Arc::clone(dl));
    }
    if let Some(ref pd) = assembled.app_state.pipeline_deps {
        custom_state = custom_state.with_pipeline_deps(pd.clone());
    }
    if let Some(ref bd) = assembled.app_state.builtin_dispatcher {
        custom_state = custom_state.with_builtin_dispatcher(Arc::clone(bd));
    }
    let app = router(Arc::new(custom_state));

    let strip_corr = |mut v: Value| -> Value {
        if let Some(errs) = v.get_mut("errors").and_then(Value::as_array_mut) {
            for e in errs {
                if let Some(ext) = e.get_mut("extensions").and_then(Value::as_object_mut) {
                    ext.remove("correlationId");
                }
            }
        }
        v
    };
    let normalize_pid = |v: Value, pid: &str| -> Value {
        let s = serde_json::to_string(&strip_corr(v))
            .unwrap()
            .replace(pid, "<PID>");
        serde_json::from_str(&s).unwrap()
    };

    // 1. `gap.pipeline` with `gapql`: hidden T2 vs totallyBogus -> byte-identical 403 GAP_FORBIDDEN (`GQL-062`, `TM-10`).
    let (st_g_t2, b_g_t2) = post_json(
        &app,
        "/graphql",
        "key-ro-agent",
        json!({ "query": r#"{ gap { pipeline(input: { steps: [{ id: "s1", gapql: "{ vaultSecrets { vault_id } }", bindings: [] }] }) { state } } }"# }),
    )
    .await;
    let (st_g_unk, b_g_unk) = post_json(
        &app,
        "/graphql",
        "key-ro-agent",
        json!({ "query": r#"{ gap { pipeline(input: { steps: [{ id: "s1", gapql: "{ totallyBogus { id } }", bindings: [] }] }) { state } } }"# }),
    )
    .await;
    assert_eq!(st_g_t2, StatusCode::FORBIDDEN);
    assert_eq!(st_g_unk, StatusCode::FORBIDDEN);
    assert_eq!(strip_corr(b_g_t2), strip_corr(b_g_unk));

    // 2. `gap.runPipeline` with `gapql`: hidden IRREVERSIBLE mutation vs bogusMut -> byte-identical.
    let (st_rp_mut, b_rp_mut) = post_json(
        &app,
        "/graphql",
        "key-op-user",
        json!({ "query": r#"mutation { gap { runPipeline(input: { steps: [{ id: "s1", gapql: "mutation { createItem(input: { secret_note: \"x\" }) { id } }", bindings: [] }] }) { state } } }"# }),
    )
    .await;
    let (st_rp_unk, b_rp_unk) = post_json(
        &app,
        "/graphql",
        "key-op-user",
        json!({ "query": r#"mutation { gap { runPipeline(input: { steps: [{ id: "s1", gapql: "mutation { bogusMut { id } }", bindings: [] }] }) { state } } }"# }),
    )
    .await;
    assert_eq!(st_rp_mut, st_rp_unk);
    assert_eq!(strip_corr(b_rp_mut), strip_corr(b_rp_unk));

    // 3. `gap.pipeline` & `gap.runPipeline` with bare `operation:`: hidden vs bogus -> byte-identical 403 GAP_FORBIDDEN.
    let (st_op_t2, b_op_t2) = post_json(
        &app,
        "/graphql",
        "key-ro-agent",
        json!({ "query": r#"{ gap { pipeline(input: { steps: [{ id: "s1", operation: "vaultSecrets", bindings: [] }] }) { state } } }"# }),
    )
    .await;
    let (st_op_unk, b_op_unk) = post_json(
        &app,
        "/graphql",
        "key-ro-agent",
        json!({ "query": r#"{ gap { pipeline(input: { steps: [{ id: "s1", operation: "totallyBogus", bindings: [] }] }) { state } } }"# }),
    )
    .await;
    assert_eq!(st_op_t2, StatusCode::FORBIDDEN);
    assert_eq!(st_op_unk, StatusCode::FORBIDDEN);
    assert!(
        !serde_json::to_string(&b_op_t2)
            .unwrap()
            .contains("VaultSecretsResult"),
        "hidden return type leaked: {b_op_t2}"
    );
    assert_eq!(strip_corr(b_op_t2), strip_corr(b_op_unk));

    // 4. `persistedOperationId`: registered hidden T2, registered hidden IRREVERSIBLE,
    //    vs unregistered ID -> byte-identical 422 GAP_PERSISTED_OPERATION_NOT_FOUND
    //    (zero `cost.planned` leak); and `quarItems` (authorized T1 when active) surfaces
    //    `GAP_BRANCH_QUARANTINED` for `key-ro-agent` while `key-unpriv` is rejected before pipeline.
    let (st_p_t2, b_p_t2) = post_json(
        &app,
        "/graphql",
        "key-ro-agent",
        json!({ "query": format!(r#"{{ gap {{ pipeline(input: {{ steps: [{{ id: "s1", persistedOperationId: "{t2_pid}", bindings: [] }}] }}) {{ state }} }} }}"#) }),
    )
    .await;
    let (st_p_mut, b_p_mut) = post_json(
        &app,
        "/graphql",
        "key-ro-agent",
        json!({ "query": format!(r#"{{ gap {{ pipeline(input: {{ steps: [{{ id: "s1", persistedOperationId: "{mut_pid}", bindings: [] }}] }}) {{ state }} }} }}"#) }),
    )
    .await;
    let (st_p_quar, b_p_quar) = post_json(
        &app,
        "/graphql",
        "key-ro-agent",
        json!({ "query": format!(r#"{{ gap {{ pipeline(input: {{ steps: [{{ id: "s1", persistedOperationId: "{quar_pid}", bindings: [] }}] }}) {{ state }} }} }}"#) }),
    )
    .await;
    let (st_p_bogus, b_p_bogus) = post_json(
        &app,
        "/graphql",
        "key-ro-agent",
        json!({ "query": format!(r#"{{ gap {{ pipeline(input: {{ steps: [{{ id: "s1", persistedOperationId: "{bogus_pid}", bindings: [] }}] }}) {{ state }} }} }}"#) }),
    )
    .await;
    assert_eq!(st_p_t2, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(st_p_mut, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(st_p_quar, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(st_p_bogus, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        b_p_t2["errors"][0]["extensions"]["code"],
        "GAP_PERSISTED_OPERATION_NOT_FOUND"
    );
    assert_eq!(
        normalize_pid(b_p_t2, t2_pid.as_str()),
        normalize_pid(b_p_bogus.clone(), &bogus_pid)
    );
    assert_eq!(
        normalize_pid(b_p_mut, mut_pid.as_str()),
        normalize_pid(b_p_bogus, &bogus_pid)
    );
    assert_eq!(
        b_p_quar["errors"][0]["extensions"]["code"],
        "GAP_BRANCH_QUARANTINED"
    );

    let (st_rpm_pid, b_rpm_pid) = post_json(
        &app,
        "/graphql",
        "key-op-user",
        json!({ "query": format!(r#"mutation {{ gap {{ runPipeline(input: {{ steps: [{{ id: "s1", persistedOperationId: "{t2_pid}", bindings: [] }}] }}) {{ state }} }} }}"#) }),
    )
    .await;
    let (st_rpb_pid, b_rpb_pid) = post_json(
        &app,
        "/graphql",
        "key-op-user",
        json!({ "query": format!(r#"mutation {{ gap {{ runPipeline(input: {{ steps: [{{ id: "s1", persistedOperationId: "{bogus_pid}", bindings: [] }}] }}) {{ state }} }} }}"#) }),
    )
    .await;
    assert_eq!(st_rpm_pid, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(st_rpb_pid, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        normalize_pid(b_rpm_pid, t2_pid.as_str()),
        normalize_pid(b_rpb_pid, &bogus_pid)
    );

    // 5. Minor #1: unknown argument on visible field (`publicItems(typoArg: 1)`) returns
    //    422 GAP_UNKNOWN_ARGUMENT rather than 403 GAP_FORBIDDEN even when Query has hidden fields.
    let (st_arg, b_arg) = post_json(
        &app,
        "/graphql",
        "key-ro-agent",
        json!({ "query": "{ publicItems(typoArg: 1) { id } }" }),
    )
    .await;
    assert_eq!(
        st_arg,
        StatusCode::UNPROCESSABLE_ENTITY,
        "visible field unknown arg must return 422, got {b_arg}"
    );
    assert_eq!(
        b_arg["errors"][0]["extensions"]["code"],
        "GAP_UNKNOWN_ARGUMENT"
    );
}

// spec: NGC-027, RUN-060, FED-007
#[tokio::test]
async fn join_foreach_and_peer_batch_propagate_truncation_and_chunk_errors() {
    use gap_core::config::LimitsConfig;
    use gap_core::error::NgcErrorInfo;
    use gap_ngc_sdk::peer::{
        AuthenticatedPeer, InboundPeerContext, NgcPeerBackend, NgcPeerConfig, NgcPeerService,
    };
    use gap_proto::ngc::v1::{
        ErrorCode as ProtoErrorCode, NgcError as ProtoNgcError, QueryRequest, VariableSet,
    };

    // Part A: `RegistryForeachFetcher::fetch_batch` via live `@join` over `Router` ->
    // `Complete { truncated: true }` surfaces `GAP_RESPONSE_TOO_LARGE` without returning truncated RHS rows;
    // `RowSetChunk { error: Some(...) }` surfaces the branch error.
    let dir = TempDir::new().unwrap();
    let _spec = minimal_openapi_doc(dir.path());
    let policies_dir = setup_policies_dir(dir.path());
    let sqlite_path = dir.path().join("state/gap.db");
    let hash_ro = hex_encode(&blake3_hash(b"key-join-trunc"));
    let hash_adm1 = hex_encode(&blake3_hash(b"key-join-adm1"));
    let hash_adm2 = hex_encode(&blake3_hash(b"key-join-adm2"));
    let mk_join_toml = |db: &Path, pol: &Path| {
        format!(
            r#"
profile = "dev"

[storage]
sqlite_path = "{}"

[auth]
allow_anonymous = false

[security]
policy_dir = "{}"
four_eyes_approval = true

[[api_keys]]
id = "join-ro"
key_hash = "{hash_ro}"
tenant = "default"
scopes = ["read:all"]

[[api_keys]]
id = "join-adm1"
key_hash = "{hash_adm1}"
tenant = "default"
scopes = ["admin", "read:all", "admin:ingest", "admin:schema", "tasks:decide"]

[[api_keys]]
id = "join-adm2"
key_hash = "{hash_adm2}"
tenant = "default"
scopes = ["admin", "read:all", "admin:ingest", "admin:schema", "tasks:decide"]

[[branches]]
id = "users"
protocol = "openapi"
trust = "T1"
[branches.openapi]
spec = "shop.openapi.json"
base_url = "https://users.mock.local"

[[branches]]
id = "orders"
protocol = "openapi"
trust = "T1"
[branches.openapi]
spec = "shop.openapi.json"
base_url = "https://orders.mock.local"
"#,
            db.display(),
            pol.display(),
        )
    };
    let sf = load_server_file(dir.path(), &mk_join_toml(&sqlite_path, &policies_dir));

    #[derive(Clone)]
    struct JoinTruncFactory {
        emit_chunk_error: bool,
        active_query: Arc<std::sync::atomic::AtomicBool>,
    }
    impl BranchFactory for JoinTruncFactory {
        fn build_branch<'a>(
            &'a self,
            _server_file: &'a ServerFile,
            _branch_index: usize,
            branch: &'a BranchSpec,
            _branch_uid: BranchUid,
        ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
            let branch_id = branch.id.clone();
            let id = branch_id.as_str().to_owned();
            let emit_chunk_error = self.emit_chunk_error;
            let active_query = Arc::clone(&self.active_query);
            Box::pin(async move {
                let (sdl, ops) = if id == "users" {
                    (
                        r#"
                        type User {
                            id: ID!
                            name: String!
                            orders: [Order!]! @join(to: "orders.byUser", on: [{ from: "id", to: "user_id" }], cardinality: ONE_TO_MANY)
                        }
                        type Order { id: ID! user_id: ID! }
                        type Query { users: [User!]! @cost(weight: 1, listSize: 5) }
                        "#,
                        vec![OperationDescriptor {
                            name: "users".to_owned(),
                            kind: OpKind::Query as i32,
                            description: "list users".to_owned(),
                            input_schema: None,
                            output_schema: None,
                            side_effect_hint: SideEffectHint::SeNone as i32,
                            idempotent_hint: true,
                            supports_dry_run: false,
                            compensation_operation: String::new(),
                            examples: Vec::new(),
                            cost_weight: 1,
                            pagination: 0,
                            key_fields: Vec::new(),
                            annotations: HashMap::new(),
                        }],
                    )
                } else {
                    (
                        r#"
                        type Order { id: ID! user_id: ID! }
                        type Query { byUser(user_id: ID!): [Order!]! @cost(weight: 1, listSize: 5) }
                        "#,
                        vec![OperationDescriptor {
                            name: "byUser".to_owned(),
                            kind: OpKind::Query as i32,
                            description: "orders by user".to_owned(),
                            input_schema: None,
                            output_schema: None,
                            side_effect_hint: SideEffectHint::SeNone as i32,
                            idempotent_hint: true,
                            supports_dry_run: false,
                            compensation_operation: String::new(),
                            examples: Vec::new(),
                            cost_weight: 1,
                            pagination: 0,
                            key_fields: vec!["user_id".to_owned()],
                            annotations: HashMap::new(),
                        }],
                    )
                };
                let desc = ConnectorDescription {
                    connector_id: id.clone(),
                    connector_version: "1.0.0".to_owned(),
                    ngc_version: "gap/0.1".to_owned(),
                    protocol: ProtoProtocol::Grpc as i32,
                    spec_hash: "dd".repeat(32),
                    capabilities: Some(Capabilities {
                        foreach_batch: true,
                        ..Capabilities::default()
                    }),
                    limits: Some(Limits {
                        max_batch_size: 16,
                        max_in_flight: 16,
                        max_page_size: 100,
                        default_timeout_ms: 30_000,
                        max_response_bytes: 4 * 1024 * 1024,
                    }),
                    schema_sdl: sdl.to_owned(),
                    operations: ops,
                    meta: None,
                    auth: None,
                };
                let connector = MockConnector::new()
                    .on_describe(move |_, _| {
                        Ok(DescribeResponse {
                            description: Some(desc.clone()),
                            ..DescribeResponse::default()
                        })
                    })
                    .on_query(move |_, _| {
                        let is_live = active_query.load(std::sync::atomic::Ordering::Acquire);
                        if id == "users" {
                            let mut u = Map::new();
                            u.insert("id".to_owned(), Value::String("u-1".to_owned()));
                            u.insert("name".to_owned(), Value::String("Alice".to_owned()));
                            Ok(Box::pin(stream::iter(vec![
                                Ok(QueryResponse {
                                    chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                        foreach_index: 0,
                                        rows: vec![json_map_to_prost_struct(&u)],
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
                        } else if is_live && emit_chunk_error {
                            Ok(Box::pin(stream::iter(vec![Ok(QueryResponse {
                                chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                    foreach_index: 0,
                                    rows: Vec::new(),
                                    last_for_index: true,
                                    error: Some(ProtoNgcError {
                                        code: ProtoErrorCode::UpstreamError as i32,
                                        message: "rhs chunk failed".to_owned(),
                                        retryable: false,
                                        retry_after_ms: 0,
                                        details: None,
                                    }),
                                })),
                            })])))
                        } else {
                            let mut o = Map::new();
                            o.insert("id".to_owned(), Value::String("ord-trunc".to_owned()));
                            o.insert("user_id".to_owned(), Value::String("u-1".to_owned()));
                            Ok(Box::pin(stream::iter(vec![
                                Ok(QueryResponse {
                                    chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                        foreach_index: 0,
                                        rows: vec![json_map_to_prost_struct(&o)],
                                        last_for_index: true,
                                        error: None,
                                    })),
                                }),
                                Ok(QueryResponse {
                                    chunk: Some(query_response::Chunk::Complete(Complete {
                                        truncated: is_live,
                                        rows_total: 1,
                                        upstream_calls: 1,
                                        ..Complete::default()
                                    })),
                                }),
                            ])))
                        }
                    });
                wrap_connector(&branch_id, connector).await
            })
        }
    }

    let promote_join = |app: &Router, assembled: &Assembled| {
        let app = app.clone();
        let snap_handle = Arc::clone(&assembled.app_state.snapshot);
        async move {
            let (pr_st, pr_body) = post_json(
                &app,
                "/graphql",
                "key-join-adm1",
                json!({ "query": "{ gap { proposals { nodes { id status } } } }" }),
            )
            .await;
            assert_eq!(pr_st, StatusCode::OK, "proposals: {pr_body}");
            let pid = pr_body["data"]["gap"]["proposals"]["nodes"][0]["id"]
                .as_str()
                .expect("proposal id")
                .to_owned();
            let (a1_st, a1_body) = post_json(
                &app,
                "/graphql",
                "key-join-adm1",
                json!({
                    "query": "mutation($id: ID!) { gap { decideProposal(id: $id, decision: APPROVE) { id status } } }",
                    "variables": { "id": pid }
                }),
            )
            .await;
            assert_eq!(a1_st, StatusCode::OK, "adm1 approve: {a1_body}");
            if a1_body["data"]["gap"]["decideProposal"]["status"] != "ACTIVE" {
                let (a2_st, a2_body) = post_json(
                    &app,
                    "/graphql",
                    "key-join-adm2",
                    json!({
                        "query": "mutation($id: ID!) { gap { decideProposal(id: $id, decision: APPROVE) { id status } } }",
                        "variables": { "id": pid }
                    }),
                )
                .await;
                assert_eq!(a2_st, StatusCode::OK, "adm2 approve: {a2_body}");
                assert_eq!(
                    a2_body["data"]["gap"]["decideProposal"]["status"], "ACTIVE",
                    "adm2 must activate @join: {a2_body}"
                );
            }
            assert!(
                !snap_handle.pin().joins.all_edges().is_empty(),
                "snapshot must activate @join after approval"
            );
        }
    };

    let active_trunc = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let assembled_trunc = assemble(
        &sf,
        &JoinTruncFactory {
            emit_chunk_error: false,
            active_query: Arc::clone(&active_trunc),
        },
    )
    .await
    .unwrap();
    let app_trunc = router(Arc::clone(&assembled_trunc.app_state));
    promote_join(&app_trunc, &assembled_trunc).await;
    active_trunc.store(true, std::sync::atomic::Ordering::Release);
    let (j_st, j_body) = post_json(
        &app_trunc,
        "/graphql",
        "key-join-trunc",
        json!({ "query": "{ users { id orders { id } } }" }),
    )
    .await;
    assert_eq!(j_st, StatusCode::OK, "join truncated: {j_body}");
    assert_eq!(
        j_body["errors"][0]["extensions"]["code"], "GAP_RESPONSE_TOO_LARGE",
        "truncated join RHS must emit GAP_RESPONSE_TOO_LARGE: {j_body}"
    );
    assert!(
        !serde_json::to_string(&j_body)
            .unwrap()
            .contains("ord-trunc"),
        "truncated RHS rows must never be returned: {j_body}"
    );

    let dir_err = TempDir::new().unwrap();
    let _spec_err = minimal_openapi_doc(dir_err.path());
    let pol_err = setup_policies_dir(dir_err.path());
    let sf_err = load_server_file(
        dir_err.path(),
        &mk_join_toml(&dir_err.path().join("state/gap.db"), &pol_err),
    );
    let active_err = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let assembled_err = assemble(
        &sf_err,
        &JoinTruncFactory {
            emit_chunk_error: true,
            active_query: Arc::clone(&active_err),
        },
    )
    .await
    .unwrap();
    let app_err = router(Arc::clone(&assembled_err.app_state));
    promote_join(&app_err, &assembled_err).await;
    active_err.store(true, std::sync::atomic::Ordering::Release);
    let (je_st, je_body) = post_json(
        &app_err,
        "/graphql",
        "key-join-trunc",
        json!({ "query": "{ users { id orders { id } } }" }),
    )
    .await;
    assert_eq!(je_st, StatusCode::OK, "join chunk error: {je_body}");
    assert!(
        je_body["errors"].as_array().is_some_and(|e| !e.is_empty()),
        "chunk.error on join RHS must surface in errors: {je_body}"
    );

    // Part B: `NgcPeerService::query` + `PeerBatchQueryResult { truncated }` -> `Complete.truncated = true`
    use gap_ngc_sdk::connector::BoxStream;
    use gap_ngc_sdk::peer::{
        AllowAllAuthorizer, NoopPeerReceiptHook, PeerAuthInput, PeerIdentityVerifier,
    };
    use gap_proto::ngc::v1::DescribeRequest;

    struct AllowPeerVerifier;
    impl PeerIdentityVerifier for AllowPeerVerifier {
        fn verify<'a>(
            &'a self,
            _input: PeerAuthInput<'a>,
        ) -> BoxFuture<'a, gap_ngc_sdk::connector::NgcResult<AuthenticatedPeer>> {
            Box::pin(async {
                Ok(AuthenticatedPeer {
                    subject: "agg".to_owned(),
                    tenant_id: "default".to_owned(),
                    spiffe_id: None,
                    scopes: vec!["read:all".to_owned()],
                    delegation_chain: Vec::new(),
                    verified_via_mtls: true,
                    verified_via_token: true,
                })
            })
        }
    }

    struct TruncPeerBackend;
    impl NgcPeerBackend for TruncPeerBackend {
        fn describe<'a>(
            &'a self,
            _ctx: &'a InboundPeerContext,
            _req: DescribeRequest,
        ) -> BoxFuture<'a, gap_ngc_sdk::connector::NgcResult<DescribeResponse>> {
            Box::pin(async { Ok(DescribeResponse::default()) })
        }
        fn execute_query_single<'a>(
            &'a self,
            _ctx: &'a InboundPeerContext,
            _req: QueryRequest,
        ) -> BoxFuture<'a, gap_ngc_sdk::connector::NgcResult<BoxStream<QueryResponse>>> {
            Box::pin(async { Ok(Box::pin(stream::empty()) as BoxStream<QueryResponse>) })
        }
        fn execute_query_batch<'a>(
            &'a self,
            _ctx: &'a InboundPeerContext,
            _operation: &'a str,
            _base_req: &'a QueryRequest,
            inputs: Vec<Map<String, Value>>,
        ) -> BoxFuture<'a, gap_ngc_sdk::connector::NgcResult<gap_ngc_sdk::peer::PeerBatchQueryResult>>
        {
            let mut per_input_rows = Vec::with_capacity(inputs.len());
            for (idx, _) in inputs.iter().enumerate() {
                if idx == 1 {
                    per_input_rows.push(Err(NgcErrorInfo::new(
                        gap_core::error::NgcErrorCode::UpstreamError,
                        "row idx 1 failed",
                    )));
                } else {
                    let mut m = Map::new();
                    m.insert("id".to_owned(), Value::String(format!("r-{idx}")));
                    per_input_rows.push(Ok(vec![json_map_to_prost_struct(&m)]));
                }
            }
            Box::pin(async move {
                Ok(gap_ngc_sdk::peer::PeerBatchQueryResult {
                    per_input_rows,
                    upstream_calls: 1,
                    truncated: true,
                })
            })
        }
    }

    let mut peer_cfg = NgcPeerConfig::from_core(&Default::default(), &LimitsConfig::default());
    peer_cfg.inbound_enabled = true;
    peer_cfg.require_client_cert = false;
    peer_cfg.allow_insecure_no_auth = true;
    let peer_svc = NgcPeerService::with_components(
        peer_cfg,
        Arc::new(TruncPeerBackend),
        Arc::new(AllowPeerVerifier),
        Arc::new(AllowAllAuthorizer),
        Arc::new(NoopPeerReceiptHook),
    );
    let mut call_scope = gap_ngc_sdk::connector::CallScope::for_test(
        tokio::time::Instant::now() + std::time::Duration::from_secs(5),
    );
    call_scope.tenant_id = "default".to_owned();
    let mut peer_stream = gap_ngc_sdk::connector::Connector::query(
        &peer_svc,
        QueryRequest {
            ctx: Some(gap_proto::ngc::v1::CallContext {
                request_id: "peer-trunc-1".to_owned(),
                tenant_id: "default".to_owned(),
                remaining_cost_units: 100,
                ..Default::default()
            }),
            operation: "items".to_owned(),
            foreach: vec![
                VariableSet {
                    index: 0,
                    values: Some(json_map_to_prost_struct(
                        json!({"k": "a"}).as_object().unwrap(),
                    )),
                },
                VariableSet {
                    index: 1,
                    values: Some(json_map_to_prost_struct(
                        json!({"k": "b"}).as_object().unwrap(),
                    )),
                },
            ],
            ..Default::default()
        },
        call_scope,
    )
    .await
    .expect("peer foreach query");

    use futures_util::StreamExt as _;
    let mut saw_complete_truncated = false;
    let mut saw_idx1_err = false;
    while let Some(item) = peer_stream.next().await {
        let resp = item.expect("stream item");
        match resp.chunk {
            Some(query_response::Chunk::Rows(rc))
                if rc.foreach_index == 1 && rc.error.is_some() =>
            {
                saw_idx1_err = true;
            }
            Some(query_response::Chunk::Complete(c)) => {
                saw_complete_truncated = c.truncated;
            }
            _ => {}
        }
    }
    assert!(
        saw_idx1_err,
        "peer foreach must preserve per-index RowSetChunk.error"
    );
    assert!(
        saw_complete_truncated,
        "NgcPeerService must propagate PeerBatchQueryResult.truncated onto Complete.truncated"
    );
}

// spec: FED-002, FED-005, INV-01
#[tokio::test]
async fn federated_agg_gen2_queries_peer_gen1_without_drift_and_propagates_truncation() {
    use std::sync::atomic::{AtomicBool, Ordering};

    let peer_dir = TempDir::new().unwrap();
    let peer_pol = setup_policies_dir(peer_dir.path());
    let peer_db = peer_dir.path().join("state/peer.db");
    let peer_toml = format!(
        r#"
profile = "dev"

[storage]
sqlite_path = "{}"

[auth]
allow_anonymous = true

[security]
policy_dir = "{}"

[federation]
inbound_enabled = true
node_id = "peer-orders"
max_hops = 4
mtls = {{ require_client_cert = false }}

[[branches]]
id = "orders"
protocol = "openapi"
trust = "T1"
[branches.openapi]
spec = "shop.openapi.json"
base_url = "https://orders.mock.local"
"#,
        peer_db.display(),
        peer_pol.display(),
    );
    let _peer_spec = minimal_openapi_doc(peer_dir.path());
    let peer_sf = load_server_file(peer_dir.path(), &peer_toml);

    let truncate_orders = Arc::new(AtomicBool::new(false));

    #[derive(Clone)]
    struct PeerOrdersFactory {
        truncate_orders: Arc<AtomicBool>,
    }

    impl BranchFactory for PeerOrdersFactory {
        fn build_branch<'a>(
            &'a self,
            _server_file: &'a ServerFile,
            _branch_index: usize,
            branch: &'a BranchSpec,
            _branch_uid: BranchUid,
        ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
            let branch_id = branch.id.clone();
            let truncate_flag = Arc::clone(&self.truncate_orders);
            Box::pin(async move {
                let sdl = r#"
                type Order { id: ID! user_id: ID! }
                type Query { byUser(user_id: ID!): [Order!]! @cost(weight: 1, listSize: 5) }
                "#;
                let desc = ConnectorDescription {
                    connector_id: "orders".to_owned(),
                    connector_version: "1.0.0".to_owned(),
                    ngc_version: gap_proto::NGC_WIRE_VERSION.to_owned(),
                    protocol: ProtoProtocol::Grpc as i32,
                    spec_hash: "ee".repeat(32),
                    capabilities: Some(Capabilities {
                        foreach_batch: true,
                        ..Capabilities::default()
                    }),
                    limits: Some(Limits {
                        max_batch_size: 16,
                        max_in_flight: 16,
                        max_page_size: 100,
                        default_timeout_ms: 30_000,
                        max_response_bytes: 4 * 1024 * 1024,
                    }),
                    schema_sdl: sdl.to_owned(),
                    operations: vec![OperationDescriptor {
                        name: "byUser".to_owned(),
                        kind: OpKind::Query as i32,
                        description: "orders by user".to_owned(),
                        input_schema: None,
                        output_schema: None,
                        side_effect_hint: SideEffectHint::SeNone as i32,
                        idempotent_hint: true,
                        supports_dry_run: false,
                        compensation_operation: String::new(),
                        examples: Vec::new(),
                        cost_weight: 1,
                        pagination: 0,
                        key_fields: vec!["user_id".to_owned()],
                        annotations: HashMap::new(),
                    }],
                    meta: None,
                    auth: None,
                };
                let connector = MockConnector::new()
                    .on_describe(move |_, _| {
                        Ok(DescribeResponse {
                            description: Some(desc.clone()),
                            ..DescribeResponse::default()
                        })
                    })
                    .on_query(move |req, _| {
                        let is_trunc = truncate_flag.load(Ordering::Acquire);
                        if req.foreach.is_empty() {
                            let mut o = Map::new();
                            o.insert(
                                "id".to_owned(),
                                Value::String(if is_trunc {
                                    "ord-secret-trunc".to_owned()
                                } else {
                                    "ord-direct-1".to_owned()
                                }),
                            );
                            o.insert("user_id".to_owned(), Value::String("u-1".to_owned()));
                            return Ok(Box::pin(stream::iter(vec![
                                Ok(QueryResponse {
                                    chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                        foreach_index: 0,
                                        rows: vec![json_map_to_prost_struct(&o)],
                                        last_for_index: true,
                                        error: None,
                                    })),
                                }),
                                Ok(QueryResponse {
                                    chunk: Some(query_response::Chunk::Complete(Complete {
                                        truncated: is_trunc,
                                        rows_total: 1,
                                        upstream_calls: 1,
                                        ..Complete::default()
                                    })),
                                }),
                            ])));
                        }

                        let mut chunks = Vec::with_capacity(req.foreach.len() + 1);
                        for (idx, vs) in req.foreach.iter().enumerate() {
                            let uid = vs
                                .values
                                .as_ref()
                                .and_then(|st| st.fields.get("user_id"))
                                .and_then(|v| match &v.kind {
                                    Some(prost_types::value::Kind::StringValue(s)) => {
                                        Some(s.clone())
                                    }
                                    _ => None,
                                })
                                .unwrap_or_else(|| "u-1".to_owned());
                            let mut o = Map::new();
                            o.insert(
                                "id".to_owned(),
                                Value::String(if is_trunc {
                                    format!("ord-secret-trunc-{uid}")
                                } else {
                                    format!("ord-{uid}")
                                }),
                            );
                            o.insert("user_id".to_owned(), Value::String(uid));
                            chunks.push(Ok(QueryResponse {
                                chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                    foreach_index: u32::try_from(idx).unwrap_or(0),
                                    rows: vec![json_map_to_prost_struct(&o)],
                                    last_for_index: true,
                                    error: None,
                                })),
                            }));
                        }
                        chunks.push(Ok(QueryResponse {
                            chunk: Some(query_response::Chunk::Complete(Complete {
                                truncated: is_trunc,
                                rows_total: u64::try_from(req.foreach.len()).unwrap_or(0),
                                upstream_calls: 1,
                                ..Complete::default()
                            })),
                        }));
                        Ok(Box::pin(stream::iter(chunks)))
                    });
                wrap_connector(&branch_id, connector).await
            })
        }
    }

    let peer_assembled = assemble(
        &peer_sf,
        &PeerOrdersFactory {
            truncate_orders: Arc::clone(&truncate_orders),
        },
    )
    .await
    .expect("assemble peer_orders");
    assert_eq!(peer_assembled.snapshot_handle.generation(), 1);
    let peer_router = router(Arc::clone(&peer_assembled.app_state));
    let peer_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let peer_addr = peer_listener.local_addr().unwrap();
    let peer_srv = tokio::spawn(async move {
        let _ = axum::serve(peer_listener, peer_router).await;
    });

    // Assemble aggregator with local `users` branch + live `protocol = "peer"` branch (`PeerConnector`).
    let agg_dir = TempDir::new().unwrap();
    let agg_pol = setup_policies_dir(agg_dir.path());
    let _agg_spec = minimal_openapi_doc(agg_dir.path());
    let agg_db = agg_dir.path().join("state/agg.db");
    let hash_ro = hex_encode(&blake3_hash(b"key-fed-ro"));
    let hash_adm1 = hex_encode(&blake3_hash(b"key-fed-adm1"));
    let hash_adm2 = hex_encode(&blake3_hash(b"key-fed-adm2"));
    let agg_toml = format!(
        r#"
profile = "dev"

[storage]
sqlite_path = "{}"

[auth]
allow_anonymous = false

[security]
policy_dir = "{}"
four_eyes_approval = true

[federation]
node_id = "agg-node"
max_hops = 4

[[api_keys]]
id = "fed-ro"
key_hash = "{hash_ro}"
tenant = "default"
scopes = ["read:all"]

[[api_keys]]
id = "fed-adm1"
key_hash = "{hash_adm1}"
tenant = "default"
scopes = ["admin", "read:all", "admin:ingest", "admin:schema", "tasks:decide"]

[[api_keys]]
id = "fed-adm2"
key_hash = "{hash_adm2}"
tenant = "default"
scopes = ["admin", "read:all", "admin:ingest", "admin:schema", "tasks:decide"]

[[branches]]
id = "users"
protocol = "openapi"
trust = "T1"
[branches.openapi]
spec = "shop.openapi.json"
base_url = "https://users.mock.local"

[[branches]]
id = "peer_orders"
protocol = "peer"
trust = "T1"
[branches.peer]
endpoint = "http://{peer_addr}"
transport = "http"
allow_insecure = true
"#,
        agg_db.display(),
        agg_pol.display(),
    );
    let agg_sf = load_server_file(agg_dir.path(), &agg_toml);

    #[derive(Clone)]
    struct AggWithRealPeerFactory;
    impl BranchFactory for AggWithRealPeerFactory {
        fn build_branch<'a>(
            &'a self,
            server_file: &'a ServerFile,
            branch_index: usize,
            branch: &'a BranchSpec,
            branch_uid: BranchUid,
        ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
            if branch.protocol == BranchProtocol::Peer {
                return DefaultBranchFactory.build_branch(
                    server_file,
                    branch_index,
                    branch,
                    branch_uid,
                );
            }
            let branch_id = branch.id.clone();
            Box::pin(async move {
                let sdl = r#"
                type User {
                    id: ID!
                    name: String!
                    orders: [Order!]! @join(to: "peer_orders.peer_orders_orders_byUser", on: [{ from: "id", to: "user_id" }], cardinality: ONE_TO_MANY)
                }
                type Order { id: ID! user_id: ID! }
                type Query { users: [User!]! @cost(weight: 1, listSize: 5) }
                "#;
                let desc = ConnectorDescription {
                    connector_id: "users".to_owned(),
                    connector_version: "1.0.0".to_owned(),
                    ngc_version: gap_proto::NGC_WIRE_VERSION.to_owned(),
                    protocol: ProtoProtocol::Grpc as i32,
                    spec_hash: "ff".repeat(32),
                    capabilities: Some(Capabilities {
                        foreach_batch: true,
                        ..Capabilities::default()
                    }),
                    limits: Some(Limits {
                        max_batch_size: 16,
                        max_in_flight: 16,
                        max_page_size: 100,
                        default_timeout_ms: 30_000,
                        max_response_bytes: 4 * 1024 * 1024,
                    }),
                    schema_sdl: sdl.to_owned(),
                    operations: vec![OperationDescriptor {
                        name: "users".to_owned(),
                        kind: OpKind::Query as i32,
                        description: "list users".to_owned(),
                        input_schema: None,
                        output_schema: None,
                        side_effect_hint: SideEffectHint::SeNone as i32,
                        idempotent_hint: true,
                        supports_dry_run: false,
                        compensation_operation: String::new(),
                        examples: Vec::new(),
                        cost_weight: 1,
                        pagination: 0,
                        key_fields: Vec::new(),
                        annotations: HashMap::new(),
                    }],
                    meta: None,
                    auth: None,
                };
                let connector = MockConnector::new()
                    .on_describe(move |_, _| {
                        Ok(DescribeResponse {
                            description: Some(desc.clone()),
                            ..DescribeResponse::default()
                        })
                    })
                    .on_query(|_, _| {
                        let mut u = Map::new();
                        u.insert("id".to_owned(), Value::String("u-1".to_owned()));
                        u.insert("name".to_owned(), Value::String("Alice".to_owned()));
                        Ok(Box::pin(stream::iter(vec![
                            Ok(QueryResponse {
                                chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                    foreach_index: 0,
                                    rows: vec![json_map_to_prost_struct(&u)],
                                    last_for_index: true,
                                    error: None,
                                })),
                            }),
                            Ok(QueryResponse {
                                chunk: Some(query_response::Chunk::Complete(Complete {
                                    rows_total: 1,
                                    upstream_calls: 1,
                                    ..Complete::default()
                                })),
                            }),
                        ])))
                    });
                wrap_connector(&branch_id, connector).await
            })
        }
    }

    let agg_assembled = assemble(&agg_sf, &AggWithRealPeerFactory)
        .await
        .expect("assemble agg with real peer_orders");
    assert_eq!(agg_assembled.snapshot_handle.generation(), 1);
    let agg_app = router(Arc::clone(&agg_assembled.app_state));

    // Approve `@join` via two admins -> bumps `agg` to `generation = 2` while `peer_orders` stays at `1`.
    let (pr_st, pr_body) = post_json(
        &agg_app,
        "/graphql",
        "key-fed-adm1",
        json!({ "query": "{ gap { proposals { nodes { id status } } } }" }),
    )
    .await;
    assert_eq!(pr_st, StatusCode::OK, "proposals: {pr_body}");
    let pid = pr_body["data"]["gap"]["proposals"]["nodes"][0]["id"]
        .as_str()
        .expect("join proposal id")
        .to_owned();
    let (a1_st, a1_body) = post_json(
        &agg_app,
        "/graphql",
        "key-fed-adm1",
        json!({
            "query": "mutation($id: ID!) { gap { decideProposal(id: $id, decision: APPROVE) { id status } } }",
            "variables": { "id": pid }
        }),
    )
    .await;
    assert_eq!(a1_st, StatusCode::OK, "adm1 approve: {a1_body}");
    if a1_body["data"]["gap"]["decideProposal"]["status"] != "ACTIVE" {
        let (a2_st, a2_body) = post_json(
            &agg_app,
            "/graphql",
            "key-fed-adm2",
            json!({
                "query": "mutation($id: ID!) { gap { decideProposal(id: $id, decision: APPROVE) { id status } } }",
                "variables": { "id": pid }
            }),
        )
        .await;
        assert_eq!(a2_st, StatusCode::OK, "adm2 approve: {a2_body}");
        assert_eq!(
            a2_body["data"]["gap"]["decideProposal"]["status"], "ACTIVE",
            "adm2 must activate @join: {a2_body}"
        );
    }

    assert_eq!(agg_assembled.snapshot_handle.generation(), 2);
    assert_eq!(peer_assembled.snapshot_handle.generation(), 1);

    // 1. Direct federated query from `agg` (gen=2) -> `peer_orders` (gen=1) succeeds without DRIFT.
    let (dq_st, dq_body) = post_json(
        &agg_app,
        "/graphql",
        "key-fed-ro",
        json!({ "query": r#"{ peer_orders_orders_byUser(user_id: "u-1") { id user_id } }"# }),
    )
    .await;
    assert_eq!(dq_st, StatusCode::OK, "direct federated query: {dq_body}");
    assert!(
        dq_body["errors"].is_null() || dq_body["errors"].as_array().is_some_and(Vec::is_empty),
        "direct federated query at agg gen=2 vs peer gen=1 must not fail with DRIFT: {dq_body}"
    );
    assert_eq!(
        dq_body["data"]["peer_orders_orders_byUser"][0]["id"],
        "ord-direct-1"
    );
    assert_eq!(dq_body["extensions"]["gap"]["generation"], 2);

    // 2. `@join` query from `agg` (gen=2) -> `peer_orders` (gen=1) succeeds without DRIFT.
    let (jq_st, jq_body) = post_json(
        &agg_app,
        "/graphql",
        "key-fed-ro",
        json!({ "query": "{ users { id name orders { id user_id } } }" }),
    )
    .await;
    assert_eq!(jq_st, StatusCode::OK, "join federated query: {jq_body}");
    assert!(
        jq_body["errors"].is_null() || jq_body["errors"].as_array().is_some_and(Vec::is_empty),
        "@join query at agg gen=2 vs peer gen=1 must not fail with DRIFT: {jq_body}"
    );
    assert_eq!(jq_body["data"]["users"][0]["id"], "u-1");
    assert_eq!(jq_body["data"]["users"][0]["orders"][0]["id"], "ord-u-1");
    assert_eq!(jq_body["extensions"]["gap"]["generation"], 2);

    // 3. When `peer_orders` truncates (`Complete.truncated = true`), both direct and `@join` queries
    //    at `agg` gen=2 vs `peer_orders` gen=1 surface `GAP_RESPONSE_TOO_LARGE` (NOT `DRIFT`)
    //    and leak zero truncated rows.
    truncate_orders.store(true, Ordering::Release);

    let (dt_st, dt_body) = post_json(
        &agg_app,
        "/graphql",
        "key-fed-ro",
        json!({ "query": r#"{ peer_orders_orders_byUser(user_id: "u-1") { id user_id } }"# }),
    )
    .await;
    assert_eq!(dt_st, StatusCode::OK, "direct truncated query: {dt_body}");
    assert_eq!(
        dt_body["errors"][0]["extensions"]["code"], "GAP_RESPONSE_TOO_LARGE",
        "truncated direct federated query must surface GAP_RESPONSE_TOO_LARGE: {dt_body}"
    );
    assert!(
        !serde_json::to_string(&dt_body)
            .unwrap()
            .contains("ord-secret-trunc"),
        "truncated direct response leaked secret row: {dt_body}"
    );

    let (jt_st, jt_body) = post_json(
        &agg_app,
        "/graphql",
        "key-fed-ro",
        json!({ "query": "{ users { id name orders { id user_id } } }" }),
    )
    .await;
    assert_eq!(jt_st, StatusCode::OK, "join truncated query: {jt_body}");
    assert_eq!(
        jt_body["errors"][0]["extensions"]["code"], "GAP_RESPONSE_TOO_LARGE",
        "truncated @join query across real peers must surface GAP_RESPONSE_TOO_LARGE: {jt_body}"
    );
    assert!(
        !serde_json::to_string(&jt_body)
            .unwrap()
            .contains("ord-secret-trunc"),
        "truncated @join response leaked secret row: {jt_body}"
    );

    peer_srv.abort();
}
