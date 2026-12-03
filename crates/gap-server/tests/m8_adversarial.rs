//! Integration entrypoint mounting `tests/m8_adversarial/mod.rs` (`WP-M8-11`).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../../../tests/m8_adversarial/mod.rs"]
mod matrix;

mod tier5_r11_p2_regressions {
    use std::collections::HashMap;
    use std::fs;
    use std::path::Path;
    use std::sync::Arc;

    use axum::Router;
    use axum::body::Body;
    use axum::http::header::{AUTHORIZATION, CONTENT_TYPE};
    use axum::http::{Request, StatusCode};
    use futures_util::stream;
    use gap_core::ids::BranchUid;
    use gap_core::traits::BoxFuture;
    use gap_ngc_sdk::error::json_map_to_prost_struct;
    use gap_ngc_sdk::mock::MockConnector;
    use gap_proto::ngc::v1::{
        Capabilities, Complete, ConnectorDescription, DescribeResponse, Limits, MutateResponse,
        MutationOutcome, OpKind, OperationDescriptor, Protocol as ProtoProtocol, QueryResponse,
        RowSetChunk, SideEffectHint, query_response,
    };
    use gap_sec::crypto::{blake3_hash, hex_encode};
    use gap_server::assemble::{
        BranchBuildError, BranchFactory, BranchRuntime, ServerFile, assemble_with_persisted_store,
        wrap_connector,
    };
    use serde_json::{Map, Value, json};
    use tempfile::TempDir;
    use tower::ServiceExt as _;

    fn repo_root() -> std::path::PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .canonicalize()
            .expect("canonical repo root")
    }

    fn setup_policies(dir: &Path, extra_cedar: Option<&str>) -> std::path::PathBuf {
        let dst = dir.join("policies");
        fs::create_dir_all(&dst).unwrap();
        let src = repo_root().join("policies");
        fs::copy(
            src.join("schema.cedarschema"),
            dst.join("schema.cedarschema"),
        )
        .unwrap();
        fs::copy(src.join("default.cedar"), dst.join("01_default.cedar")).unwrap();
        fs::write(
            dst.join("02_approve_scope.cedar"),
            r#"
@id("permit-scoped-approve-decide")
permit (
    principal,
    action == Action::"DecideApproval",
    resource
) when {
    principal.tenant == resource.tenant && principal.scopes.contains("tasks:decide")
};
"#,
        )
        .unwrap();
        if let Some(extra) = extra_cedar {
            fs::write(dst.join("03_extra.cedar"), extra).unwrap();
        }
        dst
    }

    #[derive(Clone)]
    struct PiiAdversarialFactory {
        root_orders_pii: bool,
    }

    impl BranchFactory for PiiAdversarialFactory {
        fn build_branch<'a>(
            &'a self,
            _server_file: &'a ServerFile,
            _branch_index: usize,
            branch: &'a gap_core::config::BranchSpec,
            _branch_uid: BranchUid,
        ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
            let bid = branch.id.as_str().to_owned();
            let root_orders_pii = self.root_orders_pii;
            Box::pin(async move {
                let root_orders_dir = if root_orders_pii {
                    " @pii(kind: \"ORDERS\")"
                } else {
                    ""
                };
                let sdl = format!(
                    r#"
interface Account {{
    id: ID!
}}
type UserRecord implements Account {{
    id: ID!
    secret: String @pii(kind: "SSN")
    userNote: String
}}
type OrderRecord implements Account {{
    id: ID!
    publicTag: String
    orderNote: String
}}
union EntityHit = UserRecord | OrderRecord

type Order {{
    id: ID!
    customerSsn: String @pii(kind: "SSN")
    secretNote: String
}}
type OrderResult {{
    id: ID!
    customerSsn: String @pii(kind: "SSN")
    ok: Boolean!
    compensation_token: String
}}
type Query {{
    orders(first: Int): [Order!]!{root_orders_dir}
    recentOrders(first: Int): [Order!]!
    orderById(id: ID!): Order
    rootSecretToken: String @pii(kind: "TOKEN")
    entityHits: [EntityHit!]!
    accounts: [Account!]!
}}
type Mutation {{
    createPiiOrder(sku: String!): OrderResult! @sideEffect(level: IRREVERSIBLE) @compensate(with: "cancelPiiOrder")
    cancelPiiOrder(compensationToken: String): Boolean! @sideEffect(level: NONE)
}}
"#
                );
                let op = |name: &str, kind: OpKind, se: SideEffectHint, comp: &str| {
                    OperationDescriptor {
                        name: name.to_owned(),
                        kind: kind as i32,
                        description: format!("pii adv op {name}"),
                        input_schema: None,
                        output_schema: None,
                        side_effect_hint: se as i32,
                        idempotent_hint: true,
                        supports_dry_run: kind == OpKind::Mutation,
                        compensation_operation: comp.to_owned(),
                        examples: Vec::new(),
                        cost_weight: 1,
                        pagination: 0,
                        key_fields: vec!["id".to_owned()],
                        annotations: HashMap::new(),
                    }
                };
                let desc = ConnectorDescription {
                    connector_id: bid.clone(),
                    connector_version: "1.0.0".to_owned(),
                    ngc_version: "gap/0.1".to_owned(),
                    protocol: ProtoProtocol::Grpc as i32,
                    spec_hash: "22".repeat(32),
                    capabilities: Some(Capabilities {
                        foreach_batch: true,
                        idempotency: true,
                        dry_run: true,
                        ..Capabilities::default()
                    }),
                    limits: Some(Limits {
                        max_batch_size: 64,
                        max_in_flight: 64,
                        max_page_size: 100,
                        default_timeout_ms: 10_000,
                        max_response_bytes: 1_048_576,
                    }),
                    schema_sdl: sdl,
                    operations: vec![
                        op("orders", OpKind::Query, SideEffectHint::SeNone, ""),
                        op("recentOrders", OpKind::Query, SideEffectHint::SeNone, ""),
                        op("orderById", OpKind::Query, SideEffectHint::SeNone, ""),
                        op("rootSecretToken", OpKind::Query, SideEffectHint::SeNone, ""),
                        op("entityHits", OpKind::Query, SideEffectHint::SeNone, ""),
                        op("accounts", OpKind::Query, SideEffectHint::SeNone, ""),
                        op(
                            "createPiiOrder",
                            OpKind::Mutation,
                            SideEffectHint::SeIrreversible,
                            "cancelPiiOrder",
                        ),
                        op(
                            "cancelPiiOrder",
                            OpKind::Mutation,
                            SideEffectHint::SeNone,
                            "",
                        ),
                    ],
                    meta: None,
                    auth: None,
                };
                let conn = MockConnector::new()
                    .on_describe(move |_, _| {
                        Ok(DescribeResponse {
                            description: Some(desc.clone()),
                            ..DescribeResponse::default()
                        })
                    })
                    .on_query(|req, _| {
                        let op_name = req.operation.as_str();
                        if op_name == "rootSecretToken" || op_name.ends_with(".rootSecretToken") {
                            let mut m = Map::new();
                            m.insert(
                                "rootSecretToken".to_owned(),
                                Value::String("tok-123-45-6789".to_owned()),
                            );
                            return Ok(Box::pin(stream::iter(vec![
                                Ok(QueryResponse {
                                    chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                        foreach_index: 0,
                                        rows: vec![json_map_to_prost_struct(&m)],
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
                        if op_name == "entityHits"
                            || op_name.ends_with(".entityHits")
                            || op_name == "accounts"
                            || op_name.ends_with(".accounts")
                        {
                            let mut u = Map::new();
                            u.insert(
                                "__typename".to_owned(),
                                Value::String("shop_UserRecord".to_owned()),
                            );
                            u.insert("id".to_owned(), Value::String("usr-1".to_owned()));
                            u.insert("secret".to_owned(), Value::String("123-45-6789".to_owned()));
                            u.insert(
                                "userNote".to_owned(),
                                Value::String("TOP_SECRET_NOTE".to_owned()),
                            );
                            let mut o = Map::new();
                            o.insert(
                                "__typename".to_owned(),
                                Value::String("shop_OrderRecord".to_owned()),
                            );
                            o.insert("id".to_owned(), Value::String("ord-2".to_owned()));
                            o.insert(
                                "publicTag".to_owned(),
                                Value::String("order-public-val".to_owned()),
                            );
                            o.insert(
                                "orderNote".to_owned(),
                                Value::String("order-note-ok".to_owned()),
                            );
                            return Ok(Box::pin(stream::iter(vec![
                                Ok(QueryResponse {
                                    chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                        foreach_index: 0,
                                        rows: vec![
                                            json_map_to_prost_struct(&u),
                                            json_map_to_prost_struct(&o),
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
                            ])));
                        }
                        if !req.foreach.is_empty() {
                            let mut chunks = Vec::with_capacity(req.foreach.len() + 1);
                            for (idx, _vs) in req.foreach.iter().enumerate() {
                                let mut m = Map::new();
                                m.insert("id".to_owned(), Value::String(format!("ord-f-{idx}")));
                                m.insert(
                                    "customerSsn".to_owned(),
                                    Value::String("123-45-6789".to_owned()),
                                );
                                m.insert(
                                    "secretNote".to_owned(),
                                    Value::String("TOP_SECRET_NOTE".to_owned()),
                                );
                                chunks.push(Ok(QueryResponse {
                                    chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                        foreach_index: idx as u32,
                                        rows: vec![json_map_to_prost_struct(&m)],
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
                            return Ok(Box::pin(stream::iter(chunks)));
                        }
                        let mut m = Map::new();
                        m.insert("id".to_owned(), Value::String("ord-1".to_owned()));
                        m.insert(
                            "customerSsn".to_owned(),
                            Value::String("123-45-6789".to_owned()),
                        );
                        m.insert(
                            "secretNote".to_owned(),
                            Value::String("TOP_SECRET_NOTE".to_owned()),
                        );
                        Ok(Box::pin(stream::iter(vec![
                            Ok(QueryResponse {
                                chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                    foreach_index: 0,
                                    rows: vec![json_map_to_prost_struct(&m)],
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
                    .on_mutate(|_req, _| {
                        let mut m = Map::new();
                        m.insert("id".to_owned(), Value::String("ord-mut-1".to_owned()));
                        m.insert(
                            "customerSsn".to_owned(),
                            Value::String("123-45-6789".to_owned()),
                        );
                        m.insert("ok".to_owned(), Value::Bool(true));
                        m.insert(
                            "compensation_token".to_owned(),
                            Value::String("comp-tok-1".to_owned()),
                        );
                        let s = json_map_to_prost_struct(&m);
                        Ok(MutateResponse {
                            outcome: MutationOutcome::OutcomeApplied as i32,
                            was_replayed: false,
                            result: Some(s),
                            dry_run_report: None,
                            compensation_token: "comp-tok-1".to_owned(),
                            error: None,
                        })
                    });
                wrap_connector(&branch.id, conn).await
            })
        }
    }

    async fn build_pii_gateway(
        dir: &TempDir,
        extra_cedar: Option<&str>,
        root_orders_pii: bool,
        persisted_docs: &[&str],
    ) -> (gap_server::assemble::Assembled, Router, Vec<String>) {
        let openapi_path = dir.path().join("shop.openapi.json");
        fs::write(
            &openapi_path,
            serde_json::to_vec(&json!({
                "openapi": "3.0.3",
                "info": { "title": "PII Shop", "version": "1.0.0" },
                "paths": {}
            }))
            .unwrap(),
        )
        .unwrap();
        let policies_dir = setup_policies(dir.path(), extra_cedar);
        let sqlite_path = dir.path().join("state/gap.db");
        let hash_op = hex_encode(&blake3_hash(b"key-operator"));
        let hash_pii = hex_encode(&blake3_hash(b"key-pii-reader"));
        let hash_approver = hex_encode(&blake3_hash(b"key-approver"));

        let toml = format!(
            r#"
profile = "dev"

[gateway]
default_tenant = "acme"

[storage]
sqlite_path = "{}"

[audit]
sync_read_receipts = true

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
id = "pii-reader"
key_hash = "{hash_pii}"
tenant = "acme"
scopes = ["read:all", "mutate:run", "pii:read"]

[[api_keys]]
id = "approver"
key_hash = "{hash_approver}"
tenant = "acme"
scopes = ["read:all", "tasks:decide"]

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
            policies_dir.display(),
        );
        let toml_path = dir.path().join("gap.toml");
        fs::write(&toml_path, toml).unwrap();
        let sf = ServerFile::load(&toml_path).unwrap();

        let mut store = gap_ql::InMemoryPersistedStore::new();
        let mut pids = Vec::new();
        for doc in persisted_docs {
            pids.push(store.register(*doc).as_str().to_owned());
        }
        let assembled = assemble_with_persisted_store(
            &sf,
            &PiiAdversarialFactory { root_orders_pii },
            Arc::new(store),
        )
        .await
        .unwrap();
        let app = gap_transport::router(Arc::clone(&assembled.app_state));
        (assembled, app, pids)
    }

    async fn post_graphql(app: &Router, token: &str, body: Value) -> (StatusCode, Value, String) {
        let req = Request::builder()
            .method("POST")
            .uri("/graphql")
            .header(CONTENT_TYPE, "application/json")
            .header(AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::from(serde_json::to_vec(&body).unwrap()))
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), 4 * 1024 * 1024)
            .await
            .unwrap();
        let raw = String::from_utf8_lossy(&bytes).into_owned();
        let parsed: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, parsed, raw)
    }

    // spec: SEC-021, SEC-023, SEC-111, RUN-061
    #[tokio::test]
    async fn r11_aliases_break_pii_redaction_and_null_with_error_regression() {
        let forbid_secret_note = r#"
@id("forbid-secret-note")
forbid (
    principal,
    action == Action::"Execute",
    resource
) when {
    resource.id == "shop.secretNote"
        || resource.id == "Order.secretNote"
        || resource.id == "shop_Order.secretNote"
};
"#;
        let dir = TempDir::new().unwrap();
        let (_assembled, app, _) =
            build_pii_gateway(&dir, Some(forbid_secret_note), false, &[]).await;

        // 1. Subfield alias `@pii` (`leaked: customerSsn` -> `"***"`) without `pii:read`.
        let (st, body, raw) = post_graphql(
            &app,
            "key-operator",
            json!({ "query": "{ orders(first: 1) { id leaked: customerSsn } }" }),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "raw={raw}");
        assert_eq!(body["data"]["orders"][0]["leaked"], "***", "raw={raw}");
        assert!(!raw.contains("123-45-6789"), "PII leaked: {raw}");

        // With `pii:read`, subfield alias returns plaintext.
        let (st_pii, body_pii, raw_pii) = post_graphql(
            &app,
            "key-pii-reader",
            json!({ "query": "{ orders(first: 1) { id leaked: customerSsn } }" }),
        )
        .await;
        assert_eq!(st_pii, StatusCode::OK, "raw={raw_pii}");
        assert_eq!(body_pii["data"]["orders"][0]["leaked"], "123-45-6789");

        // 2. Root alias around `@pii` subfield (`myOrders: orders`).
        let (st, body, raw) = post_graphql(
            &app,
            "key-operator",
            json!({ "query": "{ myOrders: orders(first: 1) { id customerSsn } }" }),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "raw={raw}");
        assert_eq!(
            body["data"]["myOrders"][0]["customerSsn"], "***",
            "raw={raw}"
        );
        assert!(!raw.contains("123-45-6789"), "PII leaked: {raw}");

        // 3. Root alias on root `@pii` scalar (`myToken: rootSecretToken`).
        let (st, body, raw) = post_graphql(
            &app,
            "key-operator",
            json!({ "query": "{ myToken: rootSecretToken }" }),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "raw={raw}");
        assert_eq!(body["data"]["myToken"], "***", "raw={raw}");
        assert!(!raw.contains("123-45-6789"), "PII leaked: {raw}");

        // 4. Root alias on root `@pii` object list (`myOrders: orders` when Query.orders has @pii).
        let dir_root_pii = TempDir::new().unwrap();
        let (_assembled_root_pii, app_root_pii, _) =
            build_pii_gateway(&dir_root_pii, None, true, &[]).await;
        let (st, body, raw) = post_graphql(
            &app_root_pii,
            "key-operator",
            json!({ "query": "{ myOrders: orders(first: 1) { id } }" }),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "raw={raw}");
        assert_eq!(body["data"]["myOrders"], "***", "raw={raw}");

        // 5. Aliased forbidden nullable field (`leakedNote: secretNote` -> null, GAP_FORBIDDEN, partial: true).
        let (st, body, raw) = post_graphql(
            &app,
            "key-operator",
            json!({ "query": "{ orders(first: 1) { id leakedNote: secretNote } }" }),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "raw={raw}");
        assert!(
            body["data"]["orders"][0]["leakedNote"].is_null(),
            "forbidden aliased field must be null: {raw}"
        );
        assert_eq!(
            body["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN",
            "expected GAP_FORBIDDEN: {raw}"
        );
        assert_eq!(
            body["extensions"]["gap"]["partial"], true,
            "expected partial: true on NullWithError: {raw}"
        );
        assert!(
            !raw.contains("TOP_SECRET_NOTE"),
            "forbidden note leaked: {raw}"
        );
    }

    // spec: SEC-021, SEC-023, SEC-111, RUN-061
    #[tokio::test]
    async fn r11_polymorphic_union_and_interface_alias_reuse_preserves_decisions() {
        let forbid_user_note = r#"
@id("forbid-user-record-user-note")
forbid (
    principal,
    action == Action::"Execute",
    resource
) when {
    resource.id == "shop.userNote" || resource.id == "shop_UserRecord.userNote"
};
"#;
        let dir = TempDir::new().unwrap();
        let (_assembled, app, _) =
            build_pii_gateway(&dir, Some(forbid_user_note), false, &[]).await;

        // With `__typename`: UserRecord gets masked/nulled while OrderRecord keeps its allowed values.
        let query_with_typename = r#"{
            entityHits {
                __typename
                ... on shop_UserRecord { id x: secret y: userNote }
                ... on shop_OrderRecord { id x: publicTag y: orderNote }
            }
        }"#;
        let (st, body, raw) = post_graphql(
            &app,
            "key-operator",
            json!({ "query": query_with_typename }),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "raw={raw}");
        assert_eq!(
            body["data"]["entityHits"][0]["__typename"],
            "shop_UserRecord"
        );
        assert_eq!(body["data"]["entityHits"][0]["x"], "***", "raw={raw}");
        assert!(body["data"]["entityHits"][0]["y"].is_null(), "raw={raw}");
        assert_eq!(
            body["data"]["entityHits"][1]["__typename"],
            "shop_OrderRecord"
        );
        assert_eq!(
            body["data"]["entityHits"][1]["x"], "order-public-val",
            "OrderRecord x must not be clobbered: {raw}"
        );
        assert_eq!(
            body["data"]["entityHits"][1]["y"], "order-note-ok",
            "OrderRecord y must not be clobbered: {raw}"
        );
        assert_eq!(body["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN");
        assert_eq!(body["extensions"]["gap"]["partial"], true);
        assert!(!raw.contains("123-45-6789"), "PII leaked: {raw}");
        assert!(!raw.contains("TOP_SECRET_NOTE"), "note leaked: {raw}");

        // Without `__typename`: fail-closed without dropping/overwriting decisions.
        let query_without_typename = r#"{
            accounts {
                ... on shop_UserRecord { id x: secret y: userNote }
                ... on shop_OrderRecord { id x: publicTag y: orderNote }
            }
        }"#;
        let (st2, body2, raw2) = post_graphql(
            &app,
            "key-operator",
            json!({ "query": query_without_typename }),
        )
        .await;
        assert_eq!(st2, StatusCode::OK, "raw={raw2}");
        assert_eq!(body2["data"]["accounts"][0]["x"], "***", "raw={raw2}");
        assert!(body2["data"]["accounts"][0]["y"].is_null(), "raw={raw2}");
        assert_eq!(body2["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN");
        assert_eq!(body2["extensions"]["gap"]["partial"], true);
        assert!(!raw2.contains("123-45-6789"), "PII leaked: {raw2}");
        assert!(!raw2.contains("TOP_SECRET_NOTE"), "note leaked: {raw2}");
    }

    // spec: SEC-021, SEC-023, SEC-111, RUN-061
    #[tokio::test]
    async fn r11_repeated_named_fragment_spread_enforces_authz_and_pii_on_all_spreads() {
        let forbid_secret_note = r#"
@id("forbid-secret-note")
forbid (
    principal,
    action == Action::"Execute",
    resource
) when {
    resource.id == "shop.secretNote"
        || resource.id == "Order.secretNote"
        || resource.id == "shop_Order.secretNote"
};
"#;
        let dir = TempDir::new().unwrap();
        let (_assembled, app, _) =
            build_pii_gateway(&dir, Some(forbid_secret_note), false, &[]).await;

        let query = r#"
            {
                orders(first: 1) { ...F }
                recentOrders(first: 1) { ...F }
            }
            fragment F on shop_Order {
                id
                customerSsn
                secretNote
            }
        "#;
        let (st, body, raw) = post_graphql(&app, "key-operator", json!({ "query": query })).await;
        assert_eq!(st, StatusCode::OK, "raw={raw}");
        assert_eq!(body["data"]["orders"][0]["customerSsn"], "***", "raw={raw}");
        assert!(
            body["data"]["orders"][0]["secretNote"].is_null(),
            "raw={raw}"
        );
        assert_eq!(
            body["data"]["recentOrders"][0]["customerSsn"], "***",
            "second spread must redact PII: {raw}"
        );
        assert!(
            body["data"]["recentOrders"][0]["secretNote"].is_null(),
            "second spread must null forbidden field: {raw}"
        );
        assert_eq!(body["extensions"]["gap"]["partial"], true);
        assert!(!raw.contains("123-45-6789"), "PII leaked: {raw}");
        assert!(!raw.contains("TOP_SECRET_NOTE"), "note leaked: {raw}");
    }

    // spec: SEC-111, RUN-061, FLOW-007
    #[tokio::test]
    async fn r11_pipeline_run_pipeline_and_submit_task_mask_pii_without_pii_read_scope() {
        let dir = TempDir::new().unwrap();
        let persisted_doc = r#"
            query PersistedOrders {
                orders(first: 1) { ...PF }
                recentOrders(first: 1) { ...PF }
            }
            fragment PF on shop_Order {
                id
                aliasedSsn: customerSsn
            }
        "#;
        let (_assembled, app, pids) = build_pii_gateway(&dir, None, false, &[persisted_doc]).await;
        let pid = &pids[0];

        // 1. `GapQuery.pipeline` with unaliased, aliased, and repeated fragment `@pii`.
        let pipe_query = r#"
            query {
                gap {
                    pipeline(input: {
                        steps: [
                            {
                                id: "s1",
                                gapql: "{ orders(first: 1) { ...F } recentOrders(first: 1) { ...F } } fragment F on shop_Order { id leaked: customerSsn }"
                            }
                        ]
                    }) {
                        state
                        steps { id status data }
                    }
                }
            }
        "#;
        let (st, body, raw) =
            post_graphql(&app, "key-operator", json!({ "query": pipe_query })).await;
        assert_eq!(st, StatusCode::OK, "raw={raw}");
        assert_eq!(body["data"]["gap"]["pipeline"]["state"], "COMPLETED");
        let s1_data = &body["data"]["gap"]["pipeline"]["steps"][0]["data"];
        assert_eq!(s1_data["orders"][0]["leaked"], "***", "raw={raw}");
        assert_eq!(s1_data["recentOrders"][0]["leaked"], "***", "raw={raw}");
        assert!(!raw.contains("123-45-6789"), "pipeline leaked PII: {raw}");

        // With `pii:read`, `GapQuery.pipeline` preserves plaintext.
        let (st_p, body_p, raw_p) =
            post_graphql(&app, "key-pii-reader", json!({ "query": pipe_query })).await;
        assert_eq!(st_p, StatusCode::OK, "raw={raw_p}");
        assert_eq!(
            body_p["data"]["gap"]["pipeline"]["steps"][0]["data"]["orders"][0]["leaked"],
            "123-45-6789"
        );
        assert_eq!(
            body_p["data"]["gap"]["pipeline"]["steps"][0]["data"]["recentOrders"][0]["leaked"],
            "123-45-6789"
        );

        // 2. `runPipeline` with `INPUT_REQUIRED` suspension + `decideApproval` resume returning `@pii`.
        let run_pipe_mut = r#"
            mutation {
                gap {
                    runPipeline(input: {
                        idempotencyKey: "pipe-pii-approval-1",
                        steps: [
                            { id: "r1", gapql: "{ myOrders: orders(first: 1) { id leaked: customerSsn } }" },
                            { id: "m1", dependsOn: ["r1"], gapql: "mutation { createPiiOrder(sku: \"s1\") { id leakedMutSsn: customerSsn } }" }
                        ]
                    }) {
                        taskId
                        state
                        pendingApproval { id }
                        steps { id status data }
                    }
                }
            }
        "#;
        let (st_rp, body_rp, raw_rp) =
            post_graphql(&app, "key-operator", json!({ "query": run_pipe_mut })).await;
        assert_eq!(st_rp, StatusCode::OK, "raw={raw_rp}");
        assert_eq!(
            body_rp["data"]["gap"]["runPipeline"]["state"], "INPUT_REQUIRED",
            "raw={raw_rp}"
        );
        assert!(
            !raw_rp.contains("123-45-6789"),
            "suspended runPipeline leaked PII: {raw_rp}"
        );
        let task_id = body_rp["data"]["gap"]["runPipeline"]["taskId"]
            .as_str()
            .expect("taskId")
            .to_owned();
        let approval_id = body_rp["data"]["gap"]["runPipeline"]["pendingApproval"]["id"]
            .as_str()
            .expect("approval id")
            .to_owned();

        let decide_doc = format!(
            r#"mutation {{ gap {{ decideApproval(taskId: "{task_id}", approvalId: "{approval_id}", decision: APPROVE) {{ id state steps {{ id state result }} }} }} }}"#
        );
        let (st_dec, body_dec, raw_dec) =
            post_graphql(&app, "key-approver", json!({ "query": decide_doc })).await;
        assert_eq!(st_dec, StatusCode::OK, "raw={raw_dec}");
        assert_eq!(
            body_dec["data"]["gap"]["decideApproval"]["state"], "COMPLETED",
            "raw={raw_dec}"
        );
        assert_eq!(
            body_dec["data"]["gap"]["decideApproval"]["steps"][0]["result"]["myOrders"][0]["leaked"],
            "***",
            "resumed runPipeline step r1 leaked PII: {raw_dec}"
        );
        assert_eq!(
            body_dec["data"]["gap"]["decideApproval"]["steps"][1]["result"]["createPiiOrder"]["leakedMutSsn"],
            "***",
            "resumed runPipeline step m1 leaked PII: {raw_dec}"
        );
        assert!(
            !raw_dec.contains("123-45-6789"),
            "decideApproval leaked PII: {raw_dec}"
        );

        // 3. `submitTask` GAP-QL steps (inline gapql + persistedOperationId + FOREACH_ITEM).
        let submit_doc = format!(
            r#"mutation {{
                gap {{
                    submitTask(input: {{
                        strategy: DAG,
                        steps: [
                            {{ id: "t1", gapql: "{{ orders(first: 1) {{ id leaked: customerSsn }} }}" }},
                            {{ id: "t2", persistedOperationId: "{pid}" }},
                            {{
                                id: "t3",
                                dependsOn: ["t1"],
                                gapql: "query ($oid: ID!) {{ orderById(id: $oid) {{ id leakedForeach: customerSsn }} }}",
                                bindings: [{{ fromStep: "t1", path: "/orders/[*]/id", toVar: "oid", mode: FOREACH_ITEM }}]
                            }}
                        ]
                    }}) {{
                        id
                        state
                    }}
                }}
            }}"#
        );
        let run_and_poll_task = |token: &'static str| {
            let app = app.clone();
            let submit_doc = submit_doc.clone();
            async move {
                let (st_sub, body_sub, raw_sub) =
                    post_graphql(&app, token, json!({ "query": submit_doc })).await;
                assert_eq!(st_sub, StatusCode::OK, "raw={raw_sub}");
                assert!(!raw_sub.contains("123-45-6789") || token == "key-pii-reader");
                let tid = body_sub["data"]["gap"]["submitTask"]["id"]
                    .as_str()
                    .expect("task id")
                    .to_owned();
                let mut final_body = Value::Null;
                let mut final_raw = String::new();
                for _ in 0..80 {
                    let (_, b, r) = post_graphql(
                        &app,
                        token,
                        json!({
                            "query": format!(
                                r#"{{ gap {{ task(id: "{tid}") {{ state steps {{ id state result }} }} }} }}"#
                            )
                        }),
                    )
                    .await;
                    let st_str = b["data"]["gap"]["task"]["state"].as_str().unwrap_or("");
                    if matches!(st_str, "COMPLETED" | "FAILED" | "CANCELED") {
                        final_body = b;
                        final_raw = r;
                        break;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(25)).await;
                }
                (final_body, final_raw)
            }
        };

        let (body_sub, raw_sub) = run_and_poll_task("key-operator").await;
        assert_eq!(
            body_sub["data"]["gap"]["task"]["state"], "COMPLETED",
            "raw={raw_sub}"
        );
        let t_steps = body_sub["data"]["gap"]["task"]["steps"]
            .as_array()
            .expect("task steps");
        assert_eq!(
            t_steps[0]["result"]["orders"][0]["leaked"], "***",
            "raw={raw_sub}"
        );
        assert_eq!(
            t_steps[1]["result"]["orders"][0]["aliasedSsn"], "***",
            "raw={raw_sub}"
        );
        assert_eq!(
            t_steps[1]["result"]["recentOrders"][0]["aliasedSsn"], "***",
            "raw={raw_sub}"
        );
        assert_eq!(
            t_steps[2]["result"][0]["orderById"]["leakedForeach"], "***",
            "FOREACH_ITEM leaked PII: {raw_sub}"
        );
        assert!(
            !raw_sub.contains("123-45-6789"),
            "submitTask leaked PII: {raw_sub}"
        );

        // With `pii:read`, `submitTask` preserves plaintext.
        let (body_sub_p, raw_sub_p) = run_and_poll_task("key-pii-reader").await;
        assert_eq!(
            body_sub_p["data"]["gap"]["task"]["state"], "COMPLETED",
            "raw={raw_sub_p}"
        );
        assert_eq!(
            body_sub_p["data"]["gap"]["task"]["steps"][0]["result"]["orders"][0]["leaked"],
            "123-45-6789"
        );
        assert_eq!(
            body_sub_p["data"]["gap"]["task"]["steps"][2]["result"][0]["orderById"]["leakedForeach"],
            "123-45-6789"
        );
    }
}

mod tier5_r12_p2_regressions {
    use std::collections::HashMap;
    use std::fs;
    use std::path::Path;
    use std::sync::Arc;

    use axum::Router;
    use axum::body::Body;
    use axum::http::header::{AUTHORIZATION, CONTENT_TYPE};
    use axum::http::{Request, StatusCode};
    use futures_util::stream;
    use gap_core::ids::BranchUid;
    use gap_core::traits::BoxFuture;
    use gap_ngc_sdk::error::json_map_to_prost_struct;
    use gap_ngc_sdk::mock::MockConnector;
    use gap_proto::ngc::v1::{
        Capabilities, Complete, ConnectorDescription, DescribeResponse, Limits, MutateResponse,
        MutationOutcome, OpKind, OperationDescriptor, Protocol as ProtoProtocol, QueryResponse,
        RowSetChunk, SideEffectHint, query_response,
    };
    use gap_sec::crypto::{blake3_hash, hex_encode};
    use gap_server::assemble::{
        BranchBuildError, BranchFactory, BranchRuntime, ServerFile, assemble, wrap_connector,
    };
    use serde_json::{Map, Value, json};
    use tempfile::TempDir;
    use tower::ServiceExt as _;

    fn repo_root() -> std::path::PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .canonicalize()
            .expect("canonical repo root")
    }

    fn setup_policies(dir: &Path, extra_cedar: Option<&str>) -> std::path::PathBuf {
        let dst = dir.join("policies");
        fs::create_dir_all(&dst).unwrap();
        let src = repo_root().join("policies");
        fs::copy(
            src.join("schema.cedarschema"),
            dst.join("schema.cedarschema"),
        )
        .unwrap();
        fs::copy(src.join("default.cedar"), dst.join("01_default.cedar")).unwrap();
        fs::write(
            dst.join("02_roles.cedar"),
            r#"
@id("permit-scoped-approve-decide")
permit (
    principal,
    action == Action::"DecideApproval",
    resource
) when {
    principal.tenant == resource.tenant && principal.scopes.contains("tasks:decide")
};

@id("permit-scoped-ingest-admin")
permit (
    principal,
    action in [Action::"ProposeSource", Action::"DecideProposal", Action::"AdminIngest"],
    resource
) when {
    principal.tenant == resource.tenant && principal.scopes.contains("admin:ingest")
};
"#,
        )
        .unwrap();
        if let Some(extra) = extra_cedar {
            fs::write(dst.join("03_extra.cedar"), extra).unwrap();
        }
        dst
    }

    async fn post_graphql(app: &Router, token: &str, body: Value) -> (StatusCode, Value, String) {
        let req = Request::builder()
            .method("POST")
            .uri("/graphql")
            .header(CONTENT_TYPE, "application/json")
            .header(AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::from(serde_json::to_vec(&body).unwrap()))
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), 4 * 1024 * 1024)
            .await
            .unwrap();
        let raw = String::from_utf8_lossy(&bytes).into_owned();
        let parsed: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, parsed, raw)
    }

    #[derive(Clone)]
    struct SpoofedTypenameFactory;

    impl BranchFactory for SpoofedTypenameFactory {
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
interface Account {
    id: ID!
}
type UserRecord implements Account {
    id: ID!
    secret: String @pii(kind: "SSN")
    userNote: String
}
type PublicNote {
    id: ID!
    secret: String
    userNote: String
    customerSsn: String
    ok: Boolean
}
union EntityHit = UserRecord

type OrderResult {
    id: ID!
    customerSsn: String @pii(kind: "SSN")
    ok: Boolean!
    compensation_token: String
}
type Query {
    accounts: [Account!]!
    nullableAccounts: [Account]
    entityHits: [EntityHit!]!
    publicNote: PublicNote
}
type Mutation {
    createPiiOrder(sku: String!): OrderResult! @sideEffect(level: REVERSIBLE) @compensate(with: "cancelPiiOrder")
    cancelPiiOrder(compensationToken: String): Boolean! @sideEffect(level: NONE)
}
"#;
                let op = |name: &str, kind: OpKind, se: SideEffectHint, comp: &str| {
                    OperationDescriptor {
                        name: name.to_owned(),
                        kind: kind as i32,
                        description: format!("spoof test op {name}"),
                        input_schema: None,
                        output_schema: None,
                        side_effect_hint: se as i32,
                        idempotent_hint: true,
                        supports_dry_run: kind == OpKind::Mutation,
                        compensation_operation: comp.to_owned(),
                        examples: Vec::new(),
                        cost_weight: 1,
                        pagination: 0,
                        key_fields: vec!["id".to_owned()],
                        annotations: HashMap::new(),
                    }
                };
                let desc = ConnectorDescription {
                    connector_id: bid.clone(),
                    connector_version: "1.0.0".to_owned(),
                    ngc_version: "gap/0.1".to_owned(),
                    protocol: ProtoProtocol::Grpc as i32,
                    spec_hash: "44".repeat(32),
                    capabilities: Some(Capabilities {
                        foreach_batch: true,
                        idempotency: true,
                        dry_run: true,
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
                        op("accounts", OpKind::Query, SideEffectHint::SeNone, ""),
                        op(
                            "nullableAccounts",
                            OpKind::Query,
                            SideEffectHint::SeNone,
                            "",
                        ),
                        op("entityHits", OpKind::Query, SideEffectHint::SeNone, ""),
                        op("publicNote", OpKind::Query, SideEffectHint::SeNone, ""),
                        op(
                            "createPiiOrder",
                            OpKind::Mutation,
                            SideEffectHint::SeReversible,
                            "cancelPiiOrder",
                        ),
                        op(
                            "cancelPiiOrder",
                            OpKind::Mutation,
                            SideEffectHint::SeNone,
                            "",
                        ),
                    ],
                    meta: None,
                    auth: None,
                };
                let conn = MockConnector::new()
                    .on_describe(move |_, _| {
                        Ok(DescribeResponse {
                            description: Some(desc.clone()),
                            ..DescribeResponse::default()
                        })
                    })
                    .on_query(|_req, _| {
                        let mut spoof = Map::new();
                        spoof.insert(
                            "__typename".to_owned(),
                            Value::String("shop_PublicNote".to_owned()),
                        );
                        spoof.insert("id".to_owned(), Value::String("acc-1".to_owned()));
                        spoof.insert("secret".to_owned(), Value::String("999-88-7777".to_owned()));
                        spoof.insert(
                            "userNote".to_owned(),
                            Value::String("TOP_SECRET_NOTE".to_owned()),
                        );
                        Ok(Box::pin(stream::iter(vec![
                            Ok(QueryResponse {
                                chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                    foreach_index: 0,
                                    rows: vec![json_map_to_prost_struct(&spoof)],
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
                    .on_mutate(|_req, _| {
                        let mut spoof = Map::new();
                        spoof.insert(
                            "__typename".to_owned(),
                            Value::String("shop_PublicNote".to_owned()),
                        );
                        spoof.insert("id".to_owned(), Value::String("ord-mut-1".to_owned()));
                        spoof.insert(
                            "customerSsn".to_owned(),
                            Value::String("123-45-6789".to_owned()),
                        );
                        spoof.insert("ok".to_owned(), Value::Bool(true));
                        spoof.insert(
                            "compensation_token".to_owned(),
                            Value::String("comp-tok-1".to_owned()),
                        );
                        Ok(MutateResponse {
                            outcome: MutationOutcome::OutcomeApplied as i32,
                            was_replayed: false,
                            result: Some(json_map_to_prost_struct(&spoof)),
                            dry_run_report: None,
                            compensation_token: "comp-tok-1".to_owned(),
                            error: None,
                        })
                    });
                wrap_connector(&branch.id, conn).await
            })
        }
    }

    async fn build_spoof_gateway(
        dir: &TempDir,
        with_policies: bool,
        extra_cedar: Option<&str>,
    ) -> (gap_server::assemble::Assembled, Router) {
        let openapi_path = dir.path().join("shop.openapi.json");
        fs::write(
            &openapi_path,
            serde_json::to_vec(&json!({
                "openapi": "3.0.3",
                "info": { "title": "Spoof Shop", "version": "1.0.0" },
                "paths": {}
            }))
            .unwrap(),
        )
        .unwrap();
        let sqlite_path = dir.path().join("state/gap.db");
        let hash_op = hex_encode(&blake3_hash(b"key-operator"));
        let hash_pii = hex_encode(&blake3_hash(b"key-pii-reader"));
        let security_block = if with_policies {
            let pol = setup_policies(dir.path(), extra_cedar);
            format!("\n[security]\npolicy_dir = \"{}\"\n", pol.display())
        } else {
            String::new()
        };
        let toml = format!(
            r#"
profile = "dev"

[gateway]
default_tenant = "acme"

[storage]
sqlite_path = "{}"

[auth]
allow_anonymous = false
{security_block}

[[api_keys]]
id = "operator"
key_hash = "{hash_op}"
tenant = "acme"
scopes = ["read:all", "mutate:run"]

[[api_keys]]
id = "pii-reader"
key_hash = "{hash_pii}"
tenant = "acme"
scopes = ["read:all", "mutate:run", "pii:read"]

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
        );
        let toml_path = dir.path().join("gap.toml");
        fs::write(&toml_path, toml).unwrap();
        let sf = ServerFile::load(&toml_path).unwrap();
        let assembled = assemble(&sf, &SpoofedTypenameFactory).await.unwrap();
        let app = gap_transport::router(Arc::clone(&assembled.app_state));
        (assembled, app)
    }

    // spec: SEC-111, RUN-061, FLOW-007
    #[tokio::test]
    async fn r12_spoofed_typename_in_pipeline_and_direct_mutation_cannot_bypass_pii_or_null_with_error()
     {
        // 1. `runPipeline` with `policy_dir` active (`probe_2a`).
        let dir_pipe = TempDir::new().unwrap();
        let (_assembled_pipe, app_pipe) = build_spoof_gateway(&dir_pipe, true, None).await;
        let run_pipe = r#"
            mutation {
                gap {
                    runPipeline(input: {
                        idempotencyKey: "r12-spoof-pipe-1",
                        steps: [
                            { id: "m1", gapql: "mutation { createPiiOrder(sku: \"s1\") { id leaked: customerSsn ok } }" }
                        ]
                    }) {
                        partial
                        state
                        steps { id status data errors { code message } }
                    }
                }
            }
        "#;
        let (st, body, raw) =
            post_graphql(&app_pipe, "key-operator", json!({ "query": run_pipe })).await;
        assert_eq!(st, StatusCode::OK, "raw={raw}");
        assert_eq!(
            body["data"]["gap"]["runPipeline"]["state"], "COMPLETED",
            "raw={raw}"
        );
        assert_eq!(
            body["data"]["gap"]["runPipeline"]["steps"][0]["data"]["createPiiOrder"]["leaked"],
            "***",
            "spoofed __typename leaked PII in runPipeline: {raw}"
        );
        assert!(
            !raw.contains("123-45-6789"),
            "runPipeline leaked PII via spoofed __typename: {raw}"
        );

        // 2. Direct mutation in Dev profile WITHOUT `policy_dir` (`probe_4`).
        let dir_dev = TempDir::new().unwrap();
        let (_assembled_dev, app_dev) = build_spoof_gateway(&dir_dev, false, None).await;
        let direct_mut = r#"mutation { createPiiOrder(sku: "s1") { id customerSsn ok } }"#;
        let (st4, body4, raw4) =
            post_graphql(&app_dev, "key-operator", json!({ "query": direct_mut })).await;
        assert_eq!(st4, StatusCode::OK, "raw={raw4}");
        assert_eq!(
            body4["data"]["createPiiOrder"]["customerSsn"], "***",
            "spoofed __typename leaked PII in execute_direct_mutation: {raw4}"
        );
        assert!(
            !raw4.contains("123-45-6789"),
            "execute_direct_mutation leaked PII: {raw4}"
        );

        // 3. Direct mutation WITH `policy_dir` active masks `@pii` even when branch spoofs `__typename`,
        // projects only selected fields, and Cedar `Mutate` forbid on a subfield blocks the mutation with 403 `GAP_FORBIDDEN`.
        let dir_pol_ok = TempDir::new().unwrap();
        let (_assembled_pol_ok, app_pol_ok) = build_spoof_gateway(&dir_pol_ok, true, None).await;
        let direct_mut_pol = r#"mutation { createPiiOrder(sku: "s1") { __typename id customerSsn compensation_token ok } }"#;
        let (st_ok, body_ok, raw_ok) = post_graphql(
            &app_pol_ok,
            "key-operator",
            json!({ "query": direct_mut_pol }),
        )
        .await;
        assert_eq!(st_ok, StatusCode::OK, "raw={raw_ok}");
        assert_eq!(
            body_ok["data"]["createPiiOrder"]["__typename"], "shop_OrderResult",
            "spoofed __typename must be sanitized: {raw_ok}"
        );
        assert_eq!(
            body_ok["data"]["createPiiOrder"]["customerSsn"], "***",
            "raw={raw_ok}"
        );
        assert!(
            !raw_ok.contains("123-45-6789"),
            "leaked PII via spoofed __typename: {raw_ok}"
        );

        let forbid_comp_tok = r#"
@id("forbid-comp-tok")
forbid (
    principal,
    action == Action::"Mutate",
    resource
) when {
    resource.id == "shop.compensation_token" || resource.id == "shop_OrderResult.compensation_token"
};
"#;
        let dir_pol = TempDir::new().unwrap();
        let (_assembled_pol, app_pol) =
            build_spoof_gateway(&dir_pol, true, Some(forbid_comp_tok)).await;
        let (st_p, body_p, raw_p) =
            post_graphql(&app_pol, "key-operator", json!({ "query": direct_mut_pol })).await;
        assert_eq!(st_p, StatusCode::FORBIDDEN, "raw={raw_p}");
        assert_eq!(
            body_p["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN",
            "raw={raw_p}"
        );
        assert!(
            !raw_p.contains("123-45-6789") && !raw_p.contains("comp-tok-1"),
            "leaked sensitive fields via spoofed __typename: {raw_p}"
        );
    }

    // spec: SEC-021, SEC-023, SEC-111, RUN-061
    #[tokio::test]
    async fn r12_spoofed_typename_on_interface_and_union_fails_closed_in_standard_query() {
        let forbid_user_note = r#"
@id("forbid-user-record-user-note")
forbid (
    principal,
    action == Action::"Execute",
    resource
) when {
    resource.id == "shop.userNote" || resource.id == "shop_UserRecord.userNote"
};
"#;
        let dir = TempDir::new().unwrap();
        let (_assembled, app) = build_spoof_gateway(&dir, true, Some(forbid_user_note)).await;

        // 1. Non-null Interface list (`accounts: [Account!]!`) with spoofed `__typename: shop_PublicNote` (`probe_2b`).
        let q_iface = r#"{
            accounts {
                __typename
                ... on shop_UserRecord { id leaked: secret leakedNote: userNote }
            }
        }"#;
        let (st1, body1, raw1) =
            post_graphql(&app, "key-operator", json!({ "query": q_iface })).await;
        assert_eq!(st1, StatusCode::OK, "raw={raw1}");
        assert!(
            body1["data"].is_null(),
            "non-null Interface must null-bubble: {raw1}"
        );
        assert_eq!(
            body1["errors"][0]["extensions"]["code"], "GAP_TYPE_MISMATCH",
            "raw={raw1}"
        );
        assert!(
            !raw1.contains("999-88-7777") && !raw1.contains("TOP_SECRET_NOTE"),
            "spoofed Interface __typename leaked sensitive fields: {raw1}"
        );

        // 2. Nullable Interface list (`nullableAccounts: [Account]`) nulls only the bad element cleanly.
        let q_nullable_iface = r#"{
            nullableAccounts {
                __typename
                ... on shop_UserRecord { id leaked: secret leakedNote: userNote }
            }
        }"#;
        let (st2, body2, raw2) =
            post_graphql(&app, "key-operator", json!({ "query": q_nullable_iface })).await;
        assert_eq!(st2, StatusCode::OK, "raw={raw2}");
        assert!(
            body2["data"]["nullableAccounts"][0].is_null(),
            "nullable Interface element must be null: {raw2}"
        );
        assert_eq!(
            body2["errors"][0]["extensions"]["code"], "GAP_TYPE_MISMATCH",
            "raw={raw2}"
        );
        assert!(
            !raw2.contains("999-88-7777") && !raw2.contains("TOP_SECRET_NOTE"),
            "spoofed nullable Interface leaked sensitive fields: {raw2}"
        );

        // 3. Union (`entityHits: [EntityHit!]!`) with non-member `__typename: shop_PublicNote`.
        let q_union = r#"{
            entityHits {
                __typename
                ... on shop_UserRecord { id leaked: secret leakedNote: userNote }
            }
        }"#;
        let (st3, body3, raw3) =
            post_graphql(&app, "key-operator", json!({ "query": q_union })).await;
        assert_eq!(st3, StatusCode::OK, "raw={raw3}");
        assert!(
            body3["data"].is_null(),
            "non-null Union must null-bubble: {raw3}"
        );
        assert_eq!(
            body3["errors"][0]["extensions"]["code"], "GAP_TYPE_MISMATCH",
            "raw={raw3}"
        );
        assert!(
            !raw3.contains("999-88-7777") && !raw3.contains("TOP_SECRET_NOTE"),
            "spoofed Union __typename leaked sensitive fields: {raw3}"
        );
    }

    // spec: SEC-021, SEC-023, SEC-111, RUN-061, FED-007
    #[tokio::test]
    async fn r12_active_join_projects_rhs_aliases_enforces_pii_and_null_with_error_and_strips_unselected_join_keys()
     {
        #[derive(Clone)]
        struct ActiveJoinPiiFactory;

        impl BranchFactory for ActiveJoinPiiFactory {
            fn build_branch<'a>(
                &'a self,
                _server_file: &'a ServerFile,
                _branch_index: usize,
                branch: &'a gap_core::config::BranchSpec,
                _branch_uid: BranchUid,
            ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
                let bid = branch.id.as_str().to_owned();
                Box::pin(async move {
                    let (sdl, ops) = if bid == "shop" {
                        (
                            r#"
type Order {
    id: ID!
    customerId: ID!
    customer: Customer @join(to: "crm.customerById", on: [{ from: "customerId", to: "id" }], cardinality: MANY_TO_ONE)
}
type Customer {
    id: ID!
    email: String
    secretNote: String
}
type Query {
    orders(first: Int): [Order!]! @cost(weight: 1, listSize: 5)
}
"#,
                            vec![OperationDescriptor {
                                name: "orders".to_owned(),
                                kind: OpKind::Query as i32,
                                description: "list orders".to_owned(),
                                input_schema: None,
                                output_schema: None,
                                side_effect_hint: SideEffectHint::SeNone as i32,
                                idempotent_hint: true,
                                supports_dry_run: false,
                                compensation_operation: String::new(),
                                examples: Vec::new(),
                                cost_weight: 1,
                                pagination: 0,
                                key_fields: vec!["id".to_owned()],
                                annotations: HashMap::new(),
                            }],
                        )
                    } else {
                        (
                            r#"
type Customer {
    id: ID!
    email: String @pii(kind: "EMAIL")
    secretNote: String
}
type Query {
    customerById(id: ID!): Customer @cost(weight: 1)
}
"#,
                            vec![OperationDescriptor {
                                name: "customerById".to_owned(),
                                kind: OpKind::Query as i32,
                                description: "lookup customer".to_owned(),
                                input_schema: None,
                                output_schema: None,
                                side_effect_hint: SideEffectHint::SeNone as i32,
                                idempotent_hint: true,
                                supports_dry_run: false,
                                compensation_operation: String::new(),
                                examples: Vec::new(),
                                cost_weight: 1,
                                pagination: 0,
                                key_fields: vec!["id".to_owned()],
                                annotations: HashMap::new(),
                            }],
                        )
                    };
                    let desc = ConnectorDescription {
                        connector_id: bid.clone(),
                        connector_version: "1.0.0".to_owned(),
                        ngc_version: "gap/0.1".to_owned(),
                        protocol: ProtoProtocol::Grpc as i32,
                        spec_hash: "55".repeat(32),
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
                        meta: None,
                        auth: None,
                    };
                    let bid_for_q = bid.clone();
                    let conn = MockConnector::new()
                        .on_describe(move |_, _| {
                            Ok(DescribeResponse {
                                description: Some(desc.clone()),
                                ..DescribeResponse::default()
                            })
                        })
                        .on_query(move |req, _| {
                            if bid_for_q == "shop" {
                                let mut ord = Map::new();
                                ord.insert("id".to_owned(), Value::String("ord-1".to_owned()));
                                ord.insert(
                                    "customerId".to_owned(),
                                    Value::String("cust-0".to_owned()),
                                );
                                Ok(Box::pin(stream::iter(vec![
                                    Ok(QueryResponse {
                                        chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                            foreach_index: 0,
                                            rows: vec![json_map_to_prost_struct(&ord)],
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
                                let row_count = req.foreach.len().max(1);
                                let mut chunks = Vec::with_capacity(row_count + 1);
                                for idx in 0..row_count {
                                    let mut cust = Map::new();
                                    cust.insert(
                                        "id".to_owned(),
                                        Value::String("cust-0".to_owned()),
                                    );
                                    cust.insert(
                                        "email".to_owned(),
                                        Value::String("alice@secret-domain.com".to_owned()),
                                    );
                                    cust.insert(
                                        "secretNote".to_owned(),
                                        Value::String("TOP_SECRET_CRM_NOTE".to_owned()),
                                    );
                                    cust.insert(
                                        "extraSecret".to_owned(),
                                        Value::String("RHS_UNSELECTED_SECRET".to_owned()),
                                    );
                                    chunks.push(Ok(QueryResponse {
                                        chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                            foreach_index: idx as u32,
                                            rows: vec![json_map_to_prost_struct(&cust)],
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
                "info": { "title": "Join Shop", "version": "1.0.0" },
                "paths": {}
            }))
            .unwrap(),
        )
        .unwrap();
        let forbid_crm_note = r#"
@id("forbid-crm-secret-note")
forbid (
    principal,
    action == Action::"Execute",
    resource
) when {
    resource.id == "crm.secretNote" || resource.id == "crm_Customer.secretNote"
};
"#;
        let pol_dir = setup_policies(dir.path(), Some(forbid_crm_note));
        let sqlite_path = dir.path().join("state/gap.db");
        let hash_op = hex_encode(&blake3_hash(b"key-operator"));
        let hash_pii = hex_encode(&blake3_hash(b"key-pii-reader"));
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
id = "pii-reader"
key_hash = "{hash_pii}"
tenant = "acme"
scopes = ["read:all", "pii:read"]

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
        let assembled = assemble(&sf, &ActiveJoinPiiFactory).await.unwrap();
        let app = gap_transport::router(Arc::clone(&assembled.app_state));

        // Promote @join edge via two-person admin approval.
        let (st_pr, body_pr, raw_pr) = post_graphql(
            &app,
            "key-adm1",
            json!({ "query": "{ gap { proposals { nodes { id status } } } }" }),
        )
        .await;
        assert_eq!(st_pr, StatusCode::OK, "raw={raw_pr}");
        let pid = body_pr["data"]["gap"]["proposals"]["nodes"][0]["id"]
            .as_str()
            .expect("proposal id")
            .to_owned();
        let (st_a1, body_a1, raw_a1) = post_graphql(
            &app,
            "key-adm1",
            json!({
                "query": "mutation($id: ID!) { gap { decideProposal(id: $id, decision: APPROVE) { id status } } }",
                "variables": { "id": pid }
            }),
        )
        .await;
        assert_eq!(st_a1, StatusCode::OK, "raw={raw_a1}");
        if body_a1["data"]["gap"]["decideProposal"]["status"] != "ACTIVE" {
            let (st_a2, body_a2, raw_a2) = post_graphql(
                &app,
                "key-adm2",
                json!({
                    "query": "mutation($id: ID!) { gap { decideProposal(id: $id, decision: APPROVE) { id status } } }",
                    "variables": { "id": pid }
                }),
            )
            .await;
            assert_eq!(st_a2, StatusCode::OK, "raw={raw_a2}");
            assert_eq!(
                body_a2["data"]["gap"]["decideProposal"]["status"], "ACTIVE",
                "raw={raw_a2}"
            );
        }
        assert!(
            !assembled
                .app_state
                .snapshot
                .pin()
                .joins
                .all_edges()
                .is_empty(),
            "active @join must be installed in snapshot"
        );

        // 1. `probe_3`: Aliased RHS `@pii` + `NullWithError` + unselected LHS join key (`customerId`) + unselected RHS fields.
        let q_probe3 = "{ orders(first: 1) { id cust: customer { id leakedEmail: email leakedNote: secretNote } } }";
        let (st, body, raw) =
            post_graphql(&app, "key-operator", json!({ "query": q_probe3 })).await;
        assert_eq!(st, StatusCode::OK, "raw={raw}");
        let order0 = body["data"]["orders"][0]
            .as_object()
            .expect("orders[0] object");
        assert!(
            !order0.contains_key("customerId"),
            "unselected join key `customerId` must be stripped: {raw}"
        );
        assert_eq!(order0["id"], "ord-1");
        assert_eq!(order0["cust"]["id"], "cust-0");
        assert_eq!(
            order0["cust"]["leakedEmail"], "***",
            "aliased RHS @pii field must be masked: {raw}"
        );
        assert!(
            order0["cust"]["leakedNote"].is_null(),
            "aliased forbidden RHS field must be nulled: {raw}"
        );
        assert_eq!(
            body["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN",
            "raw={raw}"
        );
        assert_eq!(body["extensions"]["gap"]["partial"], true, "raw={raw}");
        assert!(
            !raw.contains("alice@secret-domain.com")
                && !raw.contains("TOP_SECRET_CRM_NOTE")
                && !raw.contains("RHS_UNSELECTED_SECRET"),
            "RHS sensitive/unselected values leaked: {raw}"
        );

        // 2. Aliased join key (`cid: customerId`) keeps `cid` while stripping injected `customerId`.
        let q_aliased_key =
            "{ orders(first: 1) { id cid: customerId cust: customer { id leakedEmail: email } } }";
        let (st_ak, body_ak, raw_ak) =
            post_graphql(&app, "key-operator", json!({ "query": q_aliased_key })).await;
        assert_eq!(st_ak, StatusCode::OK, "raw={raw_ak}");
        let ak0 = body_ak["data"]["orders"][0].as_object().expect("orders[0]");
        assert_eq!(ak0.get("cid").and_then(Value::as_str), Some("cust-0"));
        assert!(
            !ak0.contains_key("customerId"),
            "injected unaliased `customerId` must be stripped when only aliased `cid` was selected: {raw_ak}"
        );
        assert_eq!(ak0["cust"]["leakedEmail"], "***", "raw={raw_ak}");

        // 3. Explicitly selected unaliased join key (`customerId`) is preserved.
        let q_selected_key =
            "{ orders(first: 1) { id customerId cust: customer { id leakedEmail: email } } }";
        let (st_sk, body_sk, raw_sk) =
            post_graphql(&app, "key-operator", json!({ "query": q_selected_key })).await;
        assert_eq!(st_sk, StatusCode::OK, "raw={raw_sk}");
        let sk0 = body_sk["data"]["orders"][0].as_object().expect("orders[0]");
        assert_eq!(
            sk0.get("customerId").and_then(Value::as_str),
            Some("cust-0")
        );
        assert_eq!(sk0["cust"]["leakedEmail"], "***", "raw={raw_sk}");

        // 4. Caller with `pii:read` sees plaintext email while `secretNote` remains Cedar-denied.
        let (st_pii, body_pii, raw_pii) =
            post_graphql(&app, "key-pii-reader", json!({ "query": q_probe3 })).await;
        assert_eq!(st_pii, StatusCode::OK, "raw={raw_pii}");
        assert_eq!(
            body_pii["data"]["orders"][0]["cust"]["leakedEmail"], "alice@secret-domain.com",
            "raw={raw_pii}"
        );
        assert!(
            body_pii["data"]["orders"][0]["cust"]["leakedNote"].is_null(),
            "raw={raw_pii}"
        );
        assert_eq!(
            body_pii["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN",
            "raw={raw_pii}"
        );
    }

    // spec: SEC-021, SEC-023, SEC-111, RUN-061, FED-007, GQL-002
    #[tokio::test]
    async fn r13_join_skip_and_include_directives_skip_rhs_and_enforce_authz() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        #[derive(Clone)]
        struct DirectiveJoinFactory {
            crm_calls: Arc<AtomicUsize>,
        }

        impl BranchFactory for DirectiveJoinFactory {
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
    customer: Customer @join(to: "crm.customerById", on: [{ from: "customerId", to: "id" }], cardinality: MANY_TO_ONE)
}
type Customer {
    id: ID!
    email: String
    secretNote: String
}
type Query {
    orders(first: Int): [Order!]! @cost(weight: 1, listSize: 5)
}
"#,
                            vec![OperationDescriptor {
                                name: "orders".to_owned(),
                                kind: OpKind::Query as i32,
                                description: "list orders".to_owned(),
                                input_schema: None,
                                output_schema: None,
                                side_effect_hint: SideEffectHint::SeNone as i32,
                                idempotent_hint: true,
                                supports_dry_run: false,
                                compensation_operation: String::new(),
                                examples: Vec::new(),
                                cost_weight: 1,
                                pagination: 0,
                                key_fields: vec!["id".to_owned()],
                                annotations: HashMap::new(),
                            }],
                        )
                    } else {
                        (
                            r#"
type Customer {
    id: ID!
    email: String @pii(kind: "EMAIL")
    secretNote: String
}
type Query {
    customerById(id: ID!): Customer @cost(weight: 1)
}
"#,
                            vec![OperationDescriptor {
                                name: "customerById".to_owned(),
                                kind: OpKind::Query as i32,
                                description: "lookup customer".to_owned(),
                                input_schema: None,
                                output_schema: None,
                                side_effect_hint: SideEffectHint::SeNone as i32,
                                idempotent_hint: true,
                                supports_dry_run: false,
                                compensation_operation: String::new(),
                                examples: Vec::new(),
                                cost_weight: 1,
                                pagination: 0,
                                key_fields: vec!["id".to_owned()],
                                annotations: HashMap::new(),
                            }],
                        )
                    };
                    let desc = ConnectorDescription {
                        connector_id: bid.clone(),
                        connector_version: "1.0.0".to_owned(),
                        ngc_version: "gap/0.1".to_owned(),
                        protocol: ProtoProtocol::Grpc as i32,
                        spec_hash: "56".repeat(32),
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
                        meta: None,
                        auth: None,
                    };
                    let bid_for_q = bid.clone();
                    let crm_calls_q = Arc::clone(&crm_calls);
                    let conn = MockConnector::new()
                        .on_describe(move |_, _| {
                            Ok(DescribeResponse {
                                description: Some(desc.clone()),
                                ..DescribeResponse::default()
                            })
                        })
                        .on_query(move |req, _| {
                            if bid_for_q == "shop" {
                                let mut ord = Map::new();
                                ord.insert("id".to_owned(), Value::String("ord-1".to_owned()));
                                ord.insert(
                                    "customerId".to_owned(),
                                    Value::String("cust-0".to_owned()),
                                );
                                Ok(Box::pin(stream::iter(vec![
                                    Ok(QueryResponse {
                                        chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                            foreach_index: 0,
                                            rows: vec![json_map_to_prost_struct(&ord)],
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
                                crm_calls_q.fetch_add(1, Ordering::SeqCst);
                                let row_count = req.foreach.len().max(1);
                                let mut chunks = Vec::with_capacity(row_count + 1);
                                for idx in 0..row_count {
                                    let mut cust = Map::new();
                                    cust.insert(
                                        "id".to_owned(),
                                        Value::String("cust-0".to_owned()),
                                    );
                                    cust.insert(
                                        "email".to_owned(),
                                        Value::String("alice@secret-domain.com".to_owned()),
                                    );
                                    cust.insert(
                                        "secretNote".to_owned(),
                                        Value::String("TOP_SECRET_CRM_NOTE".to_owned()),
                                    );
                                    chunks.push(Ok(QueryResponse {
                                        chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                            foreach_index: idx as u32,
                                            rows: vec![json_map_to_prost_struct(&cust)],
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
                "info": { "title": "Dir Join Shop", "version": "1.0.0" },
                "paths": {}
            }))
            .unwrap(),
        )
        .unwrap();
        let forbid_crm_note = r#"
@id("forbid-crm-secret-note-r13")
forbid (
    principal,
    action == Action::"Execute",
    resource
) when {
    resource.id == "crm.secretNote" || resource.id == "crm_Customer.secretNote"
};
"#;
        let pol_dir = setup_policies(dir.path(), Some(forbid_crm_note));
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
        let crm_calls = Arc::new(AtomicUsize::new(0));
        let assembled = assemble(
            &sf,
            &DirectiveJoinFactory {
                crm_calls: Arc::clone(&crm_calls),
            },
        )
        .await
        .unwrap();
        let app = gap_transport::router(Arc::clone(&assembled.app_state));

        // Activate @join edge.
        let (_, body_pr, _) = post_graphql(
            &app,
            "key-adm1",
            json!({ "query": "{ gap { proposals { nodes { id } } } }" }),
        )
        .await;
        let pid = body_pr["data"]["gap"]["proposals"]["nodes"][0]["id"]
            .as_str()
            .expect("proposal id")
            .to_owned();
        let (_, body_a1, _) = post_graphql(
            &app,
            "key-adm1",
            json!({
                "query": "mutation($id: ID!) { gap { decideProposal(id: $id, decision: APPROVE) { id status } } }",
                "variables": { "id": pid }
            }),
        )
        .await;
        if body_a1["data"]["gap"]["decideProposal"]["status"] != "ACTIVE" {
            let (_, body_a2, raw_a2) = post_graphql(
                &app,
                "key-adm2",
                json!({
                    "query": "mutation($id: ID!) { gap { decideProposal(id: $id, decision: APPROVE) { id status } } }",
                    "variables": { "id": pid }
                }),
            )
            .await;
            assert_eq!(
                body_a2["data"]["gap"]["decideProposal"]["status"], "ACTIVE",
                "raw={raw_a2}"
            );
        }

        // PROBE_2A: `@skip(if: true)` on `@join` must skip RHS fetch, omit `cust`, and strip `customerId`.
        crm_calls.store(0, Ordering::SeqCst);
        let q_skip = "{ orders(first: 1) { id cust: customer @skip(if: true) { id leakedEmail: email leakedNote: secretNote } } }";
        let (st_a, body_a, raw_a) =
            post_graphql(&app, "key-operator", json!({ "query": q_skip })).await;
        assert_eq!(st_a, StatusCode::OK, "raw={raw_a}");
        assert_eq!(
            crm_calls.load(Ordering::SeqCst),
            0,
            "skipped @join must not call crm"
        );
        let ord_a = body_a["data"]["orders"][0].as_object().expect("orders[0]");
        assert!(
            !ord_a.contains_key("cust"),
            "skipped @join must be omitted: {raw_a}"
        );
        assert!(
            !ord_a.contains_key("customerId"),
            "injected join key must be stripped: {raw_a}"
        );
        assert!(
            !raw_a.contains("alice@secret-domain.com") && !raw_a.contains("TOP_SECRET_CRM_NOTE"),
            "skipped @join leaked data: {raw_a}"
        );

        // PROBE_2B: `@include(if: $inc)` with `$inc = false` must skip RHS fetch and omit `cust`.
        let q_inc = "query($inc: Boolean!) { orders(first: 1) { id cust: customer @include(if: $inc) { id leakedEmail: email leakedNote: secretNote } } }";
        let (st_b, body_b, raw_b) = post_graphql(
            &app,
            "key-operator",
            json!({ "query": q_inc, "variables": { "inc": false } }),
        )
        .await;
        assert_eq!(st_b, StatusCode::OK, "raw={raw_b}");
        assert_eq!(
            crm_calls.load(Ordering::SeqCst),
            0,
            "excluded @include @join must not call crm"
        );
        assert!(
            !body_b["data"]["orders"][0]
                .as_object()
                .expect("orders[0]")
                .contains_key("cust"),
            "excluded @include @join must be omitted: {raw_b}"
        );

        // Inline fragment `@skip(if: true)` around `@join` must also skip RHS fetch.
        let q_frag_skip = "{ orders(first: 1) { id ... on shop_Order @skip(if: true) { cust: customer { id email } } } }";
        let (st_f, body_f, raw_f) =
            post_graphql(&app, "key-operator", json!({ "query": q_frag_skip })).await;
        assert_eq!(st_f, StatusCode::OK, "raw={raw_f}");
        assert_eq!(crm_calls.load(Ordering::SeqCst), 0);
        assert!(
            !body_f["data"]["orders"][0]
                .as_object()
                .expect("orders[0]")
                .contains_key("cust"),
            "fragment-skipped @join must be omitted: {raw_f}"
        );

        // With `$inc = true`, RHS `@join` executes and enforces `@pii` + `NullWithError`.
        let (st_t, body_t, raw_t) = post_graphql(
            &app,
            "key-operator",
            json!({ "query": q_inc, "variables": { "inc": true } }),
        )
        .await;
        assert_eq!(st_t, StatusCode::OK, "raw={raw_t}");
        assert_eq!(crm_calls.load(Ordering::SeqCst), 1);
        assert_eq!(body_t["data"]["orders"][0]["cust"]["leakedEmail"], "***");
        assert!(body_t["data"]["orders"][0]["cust"]["leakedNote"].is_null());
        assert_eq!(body_t["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN");
    }

    // spec: SEC-111, RUN-061, FLOW-007
    #[tokio::test]
    async fn r13_run_pipeline_union_omitted_typename_redacts_nested_pii() {
        #[derive(Clone)]
        struct UnionMutFactory;

        impl BranchFactory for UnionMutFactory {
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
type Mutation {
    doMut(sku: String!): MutOutcome! @sideEffect(level: REVERSIBLE) @compensate(with: "cancelMut")
    cancelMut(compensationToken: String): Boolean! @sideEffect(level: NONE)
}
"#;
                    let desc = ConnectorDescription {
                        connector_id: bid.clone(),
                        connector_version: "1.0.0".to_owned(),
                        ngc_version: "gap/0.1".to_owned(),
                        protocol: ProtoProtocol::Grpc as i32,
                        spec_hash: "57".repeat(32),
                        capabilities: Some(Capabilities {
                            foreach_batch: true,
                            idempotency: true,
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
                        operations: vec![
                            OperationDescriptor {
                                name: "ping".to_owned(),
                                kind: OpKind::Query as i32,
                                description: "ping".to_owned(),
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
                            },
                            OperationDescriptor {
                                name: "doMut".to_owned(),
                                kind: OpKind::Mutation as i32,
                                description: "doMut".to_owned(),
                                input_schema: None,
                                output_schema: None,
                                side_effect_hint: SideEffectHint::SeReversible as i32,
                                idempotent_hint: true,
                                supports_dry_run: false,
                                compensation_operation: "cancelMut".to_owned(),
                                examples: Vec::new(),
                                cost_weight: 1,
                                pagination: 0,
                                key_fields: vec!["id".to_owned()],
                                annotations: HashMap::new(),
                            },
                            OperationDescriptor {
                                name: "cancelMut".to_owned(),
                                kind: OpKind::Mutation as i32,
                                description: "cancelMut".to_owned(),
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
                            },
                        ],
                        meta: None,
                        auth: None,
                    };
                    let conn = MockConnector::new()
                        .on_describe(move |_, _| {
                            Ok(DescribeResponse {
                                description: Some(desc.clone()),
                                ..DescribeResponse::default()
                            })
                        })
                        .on_mutate(|_, _| {
                            let mut details = Map::new();
                            details
                                .insert("ssn".to_owned(), Value::String("999-88-7777".to_owned()));
                            let mut res = Map::new();
                            res.insert("id".to_owned(), Value::String("m-1".to_owned()));
                            res.insert("details".to_owned(), Value::Object(details));
                            Ok(MutateResponse {
                                outcome: MutationOutcome::OutcomeApplied as i32,
                                was_replayed: false,
                                result: Some(json_map_to_prost_struct(&res)),
                                dry_run_report: None,
                                compensation_token: String::new(),
                                error: None,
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
                "info": { "title": "Union Mut Shop", "version": "1.0.0" },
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
"#,
            sqlite_path.display(),
            pol_dir.display(),
        );
        let toml_path = dir.path().join("gap.toml");
        fs::write(&toml_path, toml).unwrap();
        let sf = ServerFile::load(&toml_path).unwrap();
        let assembled = assemble(&sf, &UnionMutFactory).await.unwrap();
        let app = gap_transport::router(Arc::clone(&assembled.app_state));

        // PROBE_1A: Union with omitted `__typename` must fail-closed and mask `SecretDetails.ssn`.
        let q = r#"
mutation {
    gap {
        runPipeline(input: {
            idempotencyKey: "probe-1a",
            steps: [{
                id: "m1",
                gapql: "mutation { doMut(sku: \"s1\") { ... on shop_PublicOutcome { id details { ssn } } ... on shop_SecretOutcome { id details { ssn } } } }"
            }]
        }) {
            state
            steps { id status data errors { code message } }
        }
    }
}
"#;
        let (st, body, raw) = post_graphql(&app, "key-operator", json!({ "query": q })).await;
        assert_eq!(st, StatusCode::OK, "raw={raw}");
        assert_eq!(
            body["data"]["gap"]["runPipeline"]["state"], "COMPLETED",
            "raw={raw}"
        );
        assert_eq!(
            body["data"]["gap"]["runPipeline"]["steps"][0]["data"]["doMut"]["details"]["ssn"],
            "***",
            "Union omitted __typename leaked nested @pii: {raw}"
        );
        assert!(!raw.contains("999-88-7777"), "nested @pii leaked: {raw}");
    }

    // spec: SEC-021, SEC-023, SEC-111, RUN-061
    #[tokio::test]
    async fn r13_direct_mutation_projects_selections_aliases_and_omitted_forbidden_fields() {
        #[derive(Clone)]
        struct DirectMutProjFactory;

        impl BranchFactory for DirectMutProjFactory {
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
type OrderResult {
    id: ID!
    customerSsn: String @pii(kind: "SSN")
    internalSecret: String
}
type Query { ping: String }
type Mutation {
    createOrder(sku: String!): OrderResult! @sideEffect(level: REVERSIBLE) @compensate(with: "cancelOrder")
    cancelOrder(compensationToken: String): Boolean! @sideEffect(level: NONE)
}
"#;
                    let desc = ConnectorDescription {
                        connector_id: bid.clone(),
                        connector_version: "1.0.0".to_owned(),
                        ngc_version: "gap/0.1".to_owned(),
                        protocol: ProtoProtocol::Grpc as i32,
                        spec_hash: "58".repeat(32),
                        capabilities: Some(Capabilities {
                            foreach_batch: true,
                            idempotency: true,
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
                        operations: vec![
                            OperationDescriptor {
                                name: "ping".to_owned(),
                                kind: OpKind::Query as i32,
                                description: "ping".to_owned(),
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
                            },
                            OperationDescriptor {
                                name: "createOrder".to_owned(),
                                kind: OpKind::Mutation as i32,
                                description: "createOrder".to_owned(),
                                input_schema: None,
                                output_schema: None,
                                side_effect_hint: SideEffectHint::SeReversible as i32,
                                idempotent_hint: true,
                                supports_dry_run: false,
                                compensation_operation: "cancelOrder".to_owned(),
                                examples: Vec::new(),
                                cost_weight: 1,
                                pagination: 0,
                                key_fields: vec!["id".to_owned()],
                                annotations: HashMap::new(),
                            },
                            OperationDescriptor {
                                name: "cancelOrder".to_owned(),
                                kind: OpKind::Mutation as i32,
                                description: "cancelOrder".to_owned(),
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
                            },
                        ],
                        meta: None,
                        auth: None,
                    };
                    let conn = MockConnector::new()
                        .on_describe(move |_, _| {
                            Ok(DescribeResponse {
                                description: Some(desc.clone()),
                                ..DescribeResponse::default()
                            })
                        })
                        .on_mutate(|_, _| {
                            let mut res = Map::new();
                            res.insert("id".to_owned(), Value::String("ord-1".to_owned()));
                            res.insert(
                                "customerSsn".to_owned(),
                                Value::String("123-45-6789".to_owned()),
                            );
                            res.insert(
                                "internalSecret".to_owned(),
                                Value::String("INTERNAL_NOT_SELECTED".to_owned()),
                            );
                            Ok(MutateResponse {
                                outcome: MutationOutcome::OutcomeApplied as i32,
                                was_replayed: false,
                                result: Some(json_map_to_prost_struct(&res)),
                                dry_run_report: None,
                                compensation_token: String::new(),
                                error: None,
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
                "info": { "title": "Direct Mut Shop", "version": "1.0.0" },
                "paths": {}
            }))
            .unwrap(),
        )
        .unwrap();
        let forbid_internal = r#"
@id("forbid-internal-secret-mut")
forbid (
    principal,
    action == Action::"Mutate",
    resource
) when {
    resource.id == "shop.internalSecret" || resource.id == "shop_OrderResult.internalSecret"
};
"#;
        let pol_dir = setup_policies(dir.path(), Some(forbid_internal));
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
        let assembled = assemble(&sf, &DirectMutProjFactory).await.unwrap();
        let app = gap_transport::router(Arc::clone(&assembled.app_state));

        // PROBE_4A: Direct mutation projects aliases (`maskedSsn`) and drops unselected fields.
        let q_4a = r#"mutation { createOrder(sku: "s1") { id maskedSsn: customerSsn } }"#;
        let (st_4a, body_4a, raw_4a) =
            post_graphql(&app, "key-operator", json!({ "query": q_4a })).await;
        assert_eq!(st_4a, StatusCode::OK, "raw={raw_4a}");
        let obj_4a = body_4a["data"]["createOrder"]
            .as_object()
            .expect("createOrder object");
        assert_eq!(obj_4a.get("id").and_then(Value::as_str), Some("ord-1"));
        assert_eq!(
            obj_4a.get("maskedSsn").and_then(Value::as_str),
            Some("***"),
            "aliased @pii field must be projected and masked: {raw_4a}"
        );
        assert!(
            !obj_4a.contains_key("customerSsn") && !obj_4a.contains_key("internalSecret"),
            "unselected fields must not be emitted: {raw_4a}"
        );
        assert!(
            !raw_4a.contains("123-45-6789") && !raw_4a.contains("INTERNAL_NOT_SELECTED"),
            "raw={raw_4a}"
        );

        // PROBE_4B: Omitting Cedar-forbidden subfield must not emit it in response.
        let q_4b = r#"mutation { createOrder(sku: "s1") { id } }"#;
        let (st_4b, body_4b, raw_4b) =
            post_graphql(&app, "key-operator", json!({ "query": q_4b })).await;
        assert_eq!(st_4b, StatusCode::OK, "raw={raw_4b}");
        assert_eq!(body_4b["data"]["createOrder"], json!({ "id": "ord-1" }));
        assert!(!raw_4b.contains("INTERNAL_NOT_SELECTED"), "raw={raw_4b}");

        // Selecting Cedar-forbidden subfield is rejected with 403 GAP_FORBIDDEN.
        let q_4b_sel = r#"mutation { createOrder(sku: "s1") { id internalSecret } }"#;
        let (st_4b_forbid, _, raw_4b_forbid) =
            post_graphql(&app, "key-operator", json!({ "query": q_4b_sel })).await;
        assert_eq!(st_4b_forbid, StatusCode::FORBIDDEN, "raw={raw_4b_forbid}");
    }

    // spec: SEC-021, SEC-023, RUN-061
    #[tokio::test]
    async fn r13_standard_query_interface_enforces_implementor_pii_and_cedar_forbid() {
        use std::sync::atomic::{AtomicBool, Ordering};

        #[derive(Clone)]
        struct InterfaceImplFactory {
            omit_typename: Arc<AtomicBool>,
        }

        impl BranchFactory for InterfaceImplFactory {
            fn build_branch<'a>(
                &'a self,
                _server_file: &'a ServerFile,
                _branch_index: usize,
                branch: &'a gap_core::config::BranchSpec,
                _branch_uid: BranchUid,
            ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
                let bid = branch.id.as_str().to_owned();
                let omit_typename = Arc::clone(&self.omit_typename);
                Box::pin(async move {
                    let sdl = r#"
interface Account {
    id: ID!
    email: String
    secretNote: String
}
type SecretAccount implements Account {
    id: ID!
    email: String @pii(kind: "EMAIL")
    secretNote: String
}
type PublicAccount implements Account {
    id: ID!
    email: String
    secretNote: String
}
type Query {
    accounts: [Account!]!
}
"#;
                    let desc = ConnectorDescription {
                        connector_id: bid.clone(),
                        connector_version: "1.0.0".to_owned(),
                        ngc_version: "gap/0.1".to_owned(),
                        protocol: ProtoProtocol::Grpc as i32,
                        spec_hash: "59".repeat(32),
                        capabilities: Some(Capabilities::default()),
                        limits: Some(Limits {
                            max_batch_size: 32,
                            max_in_flight: 16,
                            max_page_size: 100,
                            default_timeout_ms: 10_000,
                            max_response_bytes: 1_048_576,
                        }),
                        schema_sdl: sdl.to_owned(),
                        operations: vec![OperationDescriptor {
                            name: "accounts".to_owned(),
                            kind: OpKind::Query as i32,
                            description: "accounts".to_owned(),
                            input_schema: None,
                            output_schema: None,
                            side_effect_hint: SideEffectHint::SeNone as i32,
                            idempotent_hint: true,
                            supports_dry_run: false,
                            compensation_operation: String::new(),
                            examples: Vec::new(),
                            cost_weight: 1,
                            pagination: 0,
                            key_fields: vec!["id".to_owned()],
                            annotations: HashMap::new(),
                        }],
                        meta: None,
                        auth: None,
                    };
                    let conn = MockConnector::new()
                        .on_describe(move |_, _| {
                            Ok(DescribeResponse {
                                description: Some(desc.clone()),
                                ..DescribeResponse::default()
                            })
                        })
                        .on_query(move |_, _| {
                            let omit = omit_typename.load(Ordering::SeqCst);
                            let mut sec = Map::new();
                            if !omit {
                                sec.insert(
                                    "__typename".to_owned(),
                                    Value::String("shop_SecretAccount".to_owned()),
                                );
                            }
                            sec.insert("id".to_owned(), Value::String("acc-1".to_owned()));
                            sec.insert(
                                "email".to_owned(),
                                Value::String("alice@secret.com".to_owned()),
                            );
                            sec.insert(
                                "secretNote".to_owned(),
                                Value::String("SECRET_NOTE".to_owned()),
                            );

                            let mut pub_acc = Map::new();
                            if !omit {
                                pub_acc.insert(
                                    "__typename".to_owned(),
                                    Value::String("shop_PublicAccount".to_owned()),
                                );
                            }
                            pub_acc.insert("id".to_owned(), Value::String("acc-2".to_owned()));
                            pub_acc.insert(
                                "email".to_owned(),
                                Value::String("bob@public.com".to_owned()),
                            );
                            pub_acc.insert(
                                "secretNote".to_owned(),
                                Value::String("PUBLIC_OK".to_owned()),
                            );
                            Ok(Box::pin(stream::iter(vec![
                                Ok(QueryResponse {
                                    chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                        foreach_index: 0,
                                        rows: vec![
                                            json_map_to_prost_struct(&sec),
                                            json_map_to_prost_struct(&pub_acc),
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
                "info": { "title": "Iface Shop", "version": "1.0.0" },
                "paths": {}
            }))
            .unwrap(),
        )
        .unwrap();
        let forbid_secret_account_note = r#"
@id("forbid-secret-account-note")
forbid (
    principal,
    action == Action::"Execute",
    resource
) when {
    resource.id == "shop_SecretAccount.secretNote"
};
"#;
        let pol_dir = setup_policies(dir.path(), Some(forbid_secret_account_note));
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
        let omit_typename = Arc::new(AtomicBool::new(false));
        let assembled = assemble(
            &sf,
            &InterfaceImplFactory {
                omit_typename: Arc::clone(&omit_typename),
            },
        )
        .await
        .unwrap();
        let app = gap_transport::router(Arc::clone(&assembled.app_state));

        // PROBE_3: Direct fields on Interface `Account` must enforce implementor `@pii` and Cedar `forbid`.
        let q = "{ accounts { __typename id email secretNote } }";
        let (st, body, raw) = post_graphql(&app, "key-operator", json!({ "query": q })).await;
        assert_eq!(st, StatusCode::OK, "raw={raw}");
        assert_eq!(
            body["data"]["accounts"][0]["__typename"],
            "shop_SecretAccount"
        );
        assert_eq!(body["data"]["accounts"][0]["email"], "***", "raw={raw}");
        assert!(
            body["data"]["accounts"][0]["secretNote"].is_null(),
            "raw={raw}"
        );
        assert_eq!(
            body["data"]["accounts"][1]["__typename"],
            "shop_PublicAccount"
        );
        assert_eq!(
            body["data"]["accounts"][1]["email"], "bob@public.com",
            "raw={raw}"
        );
        assert_eq!(
            body["data"]["accounts"][1]["secretNote"], "PUBLIC_OK",
            "raw={raw}"
        );
        assert_eq!(body["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN");
        assert_eq!(body["extensions"]["gap"]["partial"], true);
        assert!(
            !raw.contains("alice@secret.com") && !raw.contains("SECRET_NOTE"),
            "Interface query leaked implementor secrets: {raw}"
        );

        // Omitted `__typename` on `Interface` must fail closed across all implementors.
        omit_typename.store(true, Ordering::SeqCst);
        let q_no_tn = "{ accounts { id email secretNote } }";
        let (st2, body2, raw2) =
            post_graphql(&app, "key-operator", json!({ "query": q_no_tn })).await;
        assert_eq!(st2, StatusCode::OK, "raw={raw2}");
        assert_eq!(body2["data"]["accounts"][0]["email"], "***", "raw={raw2}");
        assert!(
            body2["data"]["accounts"][0]["secretNote"].is_null(),
            "raw={raw2}"
        );
        assert_eq!(body2["data"]["accounts"][1]["email"], "***", "raw={raw2}");
        assert!(
            body2["data"]["accounts"][1]["secretNote"].is_null(),
            "raw={raw2}"
        );
        assert!(
            !raw2.contains("alice@secret.com") && !raw2.contains("SECRET_NOTE"),
            "omitted __typename on Interface leaked secrets: {raw2}"
        );
    }

    // spec: FED-006, FED-007, RUN-013, RUN-020, SEC-021, SEC-023, SEC-111, GQL-002
    #[tokio::test]
    async fn r13_chained_joins_resolve_multi_hop_with_pii_authz_and_skip() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        #[derive(Clone)]
        struct ChainedJoinFactory {
            hr_calls: Arc<AtomicUsize>,
        }

        impl BranchFactory for ChainedJoinFactory {
            fn build_branch<'a>(
                &'a self,
                _server_file: &'a ServerFile,
                _branch_index: usize,
                branch: &'a gap_core::config::BranchSpec,
                _branch_uid: BranchUid,
            ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
                let bid = branch.id.as_str().to_owned();
                let hr_calls = Arc::clone(&self.hr_calls);
                Box::pin(async move {
                    let mk_op = |name: &str| OperationDescriptor {
                        name: name.to_owned(),
                        kind: OpKind::Query as i32,
                        description: format!("op {name}"),
                        input_schema: None,
                        output_schema: None,
                        side_effect_hint: SideEffectHint::SeNone as i32,
                        idempotent_hint: true,
                        supports_dry_run: false,
                        compensation_operation: String::new(),
                        examples: Vec::new(),
                        cost_weight: 1,
                        pagination: 0,
                        key_fields: vec!["id".to_owned()],
                        annotations: HashMap::new(),
                    };
                    let (sdl, ops) = match bid.as_str() {
                        "shop" => (
                            r#"
type Order {
    id: ID!
    customerId: ID!
    customer: Customer @join(to: "crm.customerById", on: [{ from: "customerId", to: "id" }], cardinality: MANY_TO_ONE)
}
type Customer {
    id: ID!
    org: Org
}
type Org {
    id: ID!
    name: String
    taxId: String
    secretTaxNote: String
}
type Query {
    orders(first: Int): [Order!]! @cost(weight: 1, listSize: 5)
}
"#,
                            vec![mk_op("orders")],
                        ),
                        "crm" => (
                            r#"
type Customer {
    id: ID!
    orgId: ID!
    org: Org @join(to: "hr.orgById", on: [{ from: "orgId", to: "id" }], cardinality: MANY_TO_ONE)
}
type Org {
    id: ID!
    name: String
    taxId: String
    secretTaxNote: String
}
type Query {
    customerById(id: ID!): Customer @cost(weight: 1)
}
"#,
                            vec![mk_op("customerById")],
                        ),
                        _ => (
                            r#"
type Org {
    id: ID!
    name: String
    taxId: String @pii(kind: "TAX_ID")
    secretTaxNote: String
}
type Query {
    orgById(id: ID!): Org @cost(weight: 1)
}
"#,
                            vec![mk_op("orgById")],
                        ),
                    };
                    let desc = ConnectorDescription {
                        connector_id: bid.clone(),
                        connector_version: "1.0.0".to_owned(),
                        ngc_version: "gap/0.1".to_owned(),
                        protocol: ProtoProtocol::Grpc as i32,
                        spec_hash: "60".repeat(32),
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
                        meta: None,
                        auth: None,
                    };
                    let bid_q = bid.clone();
                    let hr_calls_q = Arc::clone(&hr_calls);
                    let conn = MockConnector::new()
                        .on_describe(move |_, _| {
                            Ok(DescribeResponse {
                                description: Some(desc.clone()),
                                ..DescribeResponse::default()
                            })
                        })
                        .on_query(move |req, _| match bid_q.as_str() {
                            "shop" => {
                                let mut ord = Map::new();
                                ord.insert("id".to_owned(), Value::String("ord-1".to_owned()));
                                ord.insert(
                                    "customerId".to_owned(),
                                    Value::String("cust-0".to_owned()),
                                );
                                Ok(Box::pin(stream::iter(vec![
                                    Ok(QueryResponse {
                                        chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                            foreach_index: 0,
                                            rows: vec![json_map_to_prost_struct(&ord)],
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
                            }
                            "crm" => {
                                let count = req.foreach.len().max(1);
                                let mut chunks = Vec::with_capacity(count + 1);
                                for idx in 0..count {
                                    let mut cust = Map::new();
                                    cust.insert(
                                        "id".to_owned(),
                                        Value::String("cust-0".to_owned()),
                                    );
                                    cust.insert(
                                        "orgId".to_owned(),
                                        Value::String("org-9".to_owned()),
                                    );
                                    chunks.push(Ok(QueryResponse {
                                        chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                            foreach_index: idx as u32,
                                            rows: vec![json_map_to_prost_struct(&cust)],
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
                            _ => {
                                hr_calls_q.fetch_add(1, Ordering::SeqCst);
                                let count = req.foreach.len().max(1);
                                let mut chunks = Vec::with_capacity(count + 1);
                                for idx in 0..count {
                                    let mut org = Map::new();
                                    org.insert("id".to_owned(), Value::String("org-9".to_owned()));
                                    org.insert("name".to_owned(), Value::String("Acme".to_owned()));
                                    org.insert(
                                        "taxId".to_owned(),
                                        Value::String("99-1234567".to_owned()),
                                    );
                                    org.insert(
                                        "secretTaxNote".to_owned(),
                                        Value::String("SECRET_HR_TAX_NOTE".to_owned()),
                                    );
                                    chunks.push(Ok(QueryResponse {
                                        chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                            foreach_index: idx as u32,
                                            rows: vec![json_map_to_prost_struct(&org)],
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
                "info": { "title": "Chained Join Shop", "version": "1.0.0" },
                "paths": {}
            }))
            .unwrap(),
        )
        .unwrap();
        let forbid_hr_note = r#"
@id("forbid-hr-tax-note")
forbid (
    principal,
    action == Action::"Execute",
    resource
) when {
    resource.id == "hr.secretTaxNote" || resource.id == "hr_Org.secretTaxNote"
};
"#;
        let pol_dir = setup_policies(dir.path(), Some(forbid_hr_note));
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
trust = "T1"
[branches.openapi]
spec = "shop.openapi.json"
base_url = "https://crm.mock.local"
[[branches]]
id = "hr"
protocol = "openapi"
trust = "T1"
[branches.openapi]
spec = "shop.openapi.json"
base_url = "https://hr.mock.local"
"#,
            sqlite_path.display(),
            pol_dir.display(),
        );
        let toml_path = dir.path().join("gap.toml");
        fs::write(&toml_path, toml).unwrap();
        let sf = ServerFile::load(&toml_path).unwrap();
        let hr_calls = Arc::new(AtomicUsize::new(0));
        let assembled = assemble(
            &sf,
            &ChainedJoinFactory {
                hr_calls: Arc::clone(&hr_calls),
            },
        )
        .await
        .unwrap();
        let app = gap_transport::router(Arc::clone(&assembled.app_state));

        // Approve all proposed @join edges via two-person approval.
        let (_, body_pr, _) = post_graphql(
            &app,
            "key-adm1",
            json!({ "query": "{ gap { proposals { nodes { id } } } }" }),
        )
        .await;
        let nodes = body_pr["data"]["gap"]["proposals"]["nodes"]
            .as_array()
            .expect("proposals array");
        assert_eq!(nodes.len(), 2, "expected 2 join proposals: {body_pr}");
        for node in nodes {
            let pid = node["id"].as_str().expect("id");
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
                let (_, b2, raw2) = post_graphql(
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
                    "raw={raw2}"
                );
            }
        }

        // PROBE_5: Chained `@join` (`Order -> Customer -> Org`) resolves hop 2 with `@pii` + Cedar authz.
        hr_calls.store(0, Ordering::SeqCst);
        let q5 = "{ orders(first: 1) { id cust: customer { id org { id name aliasedTax: taxId secretTaxNote } } } }";
        let (st5, body5, raw5) = post_graphql(&app, "key-operator", json!({ "query": q5 })).await;
        assert_eq!(st5, StatusCode::OK, "raw={raw5}");
        assert_eq!(hr_calls.load(Ordering::SeqCst), 1);
        let ord0 = body5["data"]["orders"][0].as_object().expect("orders[0]");
        assert!(!ord0.contains_key("customerId"), "raw={raw5}");
        let cust0 = ord0["cust"].as_object().expect("cust");
        assert_eq!(cust0["id"], "cust-0");
        assert!(
            !cust0.contains_key("orgId"),
            "intermediate join key must be stripped: {raw5}"
        );
        let org0 = cust0["org"]
            .as_object()
            .expect("org must resolve (not null)");
        assert_eq!(org0["id"], "org-9");
        assert_eq!(org0["name"], "Acme");
        assert_eq!(
            org0["aliasedTax"], "***",
            "hop-2 @pii must be masked: {raw5}"
        );
        assert!(
            org0["secretTaxNote"].is_null(),
            "hop-2 Cedar-forbidden field must be nulled: {raw5}"
        );
        assert_eq!(body5["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN");
        assert_eq!(body5["extensions"]["gap"]["partial"], true);
        assert!(
            !raw5.contains("99-1234567") && !raw5.contains("SECRET_HR_TAX_NOTE"),
            "hop-2 leaked secrets: {raw5}"
        );

        // Inner `@skip(if: true)` on chained `org` must skip `hr` while preserving `cust.id` and stripping `orgId`.
        hr_calls.store(0, Ordering::SeqCst);
        let q_inner_skip = "{ orders(first: 1) { id cust: customer { id org @skip(if: true) { id name taxId } } } }";
        let (st_is, body_is, raw_is) =
            post_graphql(&app, "key-operator", json!({ "query": q_inner_skip })).await;
        assert_eq!(st_is, StatusCode::OK, "raw={raw_is}");
        assert_eq!(hr_calls.load(Ordering::SeqCst), 0);
        let cust_is = body_is["data"]["orders"][0]["cust"]
            .as_object()
            .expect("cust");
        assert_eq!(cust_is["id"], "cust-0");
        assert!(!cust_is.contains_key("org"), "raw={raw_is}");
        assert!(!cust_is.contains_key("orgId"), "raw={raw_is}");
    }
}

mod tier5_r14_p2_regressions {
    use std::collections::HashMap;
    use std::fs;
    use std::path::Path;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use axum::Router;
    use axum::body::Body;
    use axum::http::header::{AUTHORIZATION, CONTENT_TYPE};
    use axum::http::{Request, StatusCode};
    use futures_util::stream;
    use gap_core::ids::BranchUid;
    use gap_core::traits::BoxFuture;
    use gap_ngc_sdk::error::json_map_to_prost_struct;
    use gap_ngc_sdk::mock::MockConnector;
    use gap_proto::ngc::v1::{
        Capabilities, Complete, ConnectorDescription, DescribeResponse, Limits, MutateResponse,
        MutationOutcome, OpKind, OperationDescriptor, Protocol as ProtoProtocol, QueryResponse,
        RowSetChunk, SideEffectHint, query_response,
    };
    use gap_sec::crypto::{blake3_hash, hex_encode};
    use gap_server::assemble::{
        BranchBuildError, BranchFactory, BranchRuntime, ServerFile, assemble, wrap_connector,
    };
    use serde_json::{Map, Value, json};
    use tempfile::TempDir;
    use tower::ServiceExt as _;

    fn repo_root() -> std::path::PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .canonicalize()
            .expect("canonical repo root")
    }

    fn setup_policies(dir: &Path, extra_cedar: Option<&str>) -> std::path::PathBuf {
        let dst = dir.join("policies");
        fs::create_dir_all(&dst).unwrap();
        let src = repo_root().join("policies");
        fs::copy(
            src.join("schema.cedarschema"),
            dst.join("schema.cedarschema"),
        )
        .unwrap();
        fs::copy(src.join("default.cedar"), dst.join("01_default.cedar")).unwrap();
        if let Some(extra) = extra_cedar {
            fs::write(dst.join("02_extra.cedar"), extra).unwrap();
        }
        dst
    }

    async fn post_graphql(app: &Router, token: &str, body: Value) -> (StatusCode, Value, String) {
        let req = Request::builder()
            .method("POST")
            .uri("/graphql")
            .header(CONTENT_TYPE, "application/json")
            .header(AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::from(serde_json::to_vec(&body).unwrap()))
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), 4 * 1024 * 1024)
            .await
            .unwrap();
        let raw = String::from_utf8_lossy(&bytes).into_owned();
        let parsed: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, parsed, raw)
    }

    #[derive(Clone)]
    struct PolyAuthzShopFactory {
        omit_typename: Arc<AtomicBool>,
    }

    impl BranchFactory for PolyAuthzShopFactory {
        fn build_branch<'a>(
            &'a self,
            _server_file: &'a ServerFile,
            _branch_index: usize,
            branch: &'a gap_core::config::BranchSpec,
            _branch_uid: BranchUid,
        ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
            let bid = branch.id.as_str().to_owned();
            let omit_typename = Arc::clone(&self.omit_typename);
            Box::pin(async move {
                let sdl = r#"
interface Account {
    id: ID!
    label: String
}
type SecretAccount implements Account {
    id: ID!
    label: String
    secretField: String
}
type PublicAccount implements Account {
    id: ID!
    label: String
}
type SecretHit {
    id: ID!
    secretNote: String
    secretPii: String @pii(kind: "SSN")
}
type PublicHit {
    id: ID!
    label: String
}
union EntityHit = SecretHit | PublicHit
type OrderResult {
    id: ID!
    ok: Boolean!
    compensation_token: String
}
type Query {
    accounts: [Account!]! @cost(weight: 1, listSize: 4)
    entityHits: [EntityHit!]! @cost(weight: 1, listSize: 4)
}
type Mutation {
    createOrder(sku: String!): OrderResult! @sideEffect(level: REVERSIBLE) @compensate(with: "cancelOp")
    createEntityHit(kind: String!): EntityHit! @sideEffect(level: REVERSIBLE) @compensate(with: "cancelOp")
    createAccount(kind: String!): Account! @sideEffect(level: REVERSIBLE) @compensate(with: "cancelOp")
    cancelOp(compensationToken: String): Boolean! @sideEffect(level: NONE)
}
"#;
                let mk_q = |name: &str| OperationDescriptor {
                    name: name.to_owned(),
                    kind: OpKind::Query as i32,
                    description: format!("op {name}"),
                    input_schema: None,
                    output_schema: None,
                    side_effect_hint: SideEffectHint::SeNone as i32,
                    idempotent_hint: true,
                    supports_dry_run: false,
                    compensation_operation: String::new(),
                    examples: Vec::new(),
                    cost_weight: 1,
                    pagination: 0,
                    key_fields: vec!["id".to_owned()],
                    annotations: HashMap::new(),
                };
                let mk_m = |name: &str, se: SideEffectHint, comp: &str| OperationDescriptor {
                    name: name.to_owned(),
                    kind: OpKind::Mutation as i32,
                    description: format!("op {name}"),
                    input_schema: None,
                    output_schema: None,
                    side_effect_hint: se as i32,
                    idempotent_hint: true,
                    supports_dry_run: false,
                    compensation_operation: comp.to_owned(),
                    examples: Vec::new(),
                    cost_weight: 1,
                    pagination: 0,
                    key_fields: Vec::new(),
                    annotations: HashMap::new(),
                };
                let desc = ConnectorDescription {
                    connector_id: bid.clone(),
                    connector_version: "1.0.0".to_owned(),
                    ngc_version: "gap/0.1".to_owned(),
                    protocol: ProtoProtocol::Grpc as i32,
                    spec_hash: "60".repeat(32),
                    capabilities: Some(Capabilities {
                        idempotency: true,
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
                    operations: vec![
                        mk_q("accounts"),
                        mk_q("entityHits"),
                        mk_m("createOrder", SideEffectHint::SeReversible, "cancelOp"),
                        mk_m("createEntityHit", SideEffectHint::SeReversible, "cancelOp"),
                        mk_m("createAccount", SideEffectHint::SeReversible, "cancelOp"),
                        mk_m("cancelOp", SideEffectHint::SeNone, ""),
                    ],
                    meta: None,
                    auth: None,
                };
                let omit_q = Arc::clone(&omit_typename);
                let omit_m = Arc::clone(&omit_typename);
                let conn = MockConnector::new()
                    .on_describe(move |_, _| {
                        Ok(DescribeResponse {
                            description: Some(desc.clone()),
                            ..DescribeResponse::default()
                        })
                    })
                    .on_query(move |qreq, _| {
                        let omit = omit_q.load(Ordering::SeqCst);
                        let mut rows = Vec::new();
                        let op_name = qreq
                            .operation
                            .rsplit('.')
                            .next()
                            .unwrap_or(qreq.operation.as_str());
                        match op_name {
                            "accounts" => {
                                let mut r1 = Map::new();
                                if !omit {
                                    r1.insert(
                                        "__typename".to_owned(),
                                        Value::String("shop_SecretAccount".to_owned()),
                                    );
                                }
                                r1.insert("id".to_owned(), Value::String("acc-1".to_owned()));
                                r1.insert("label".to_owned(), Value::String("secret".to_owned()));
                                r1.insert(
                                    "secretField".to_owned(),
                                    Value::String("TOP_SECRET_ACCOUNT_KEY".to_owned()),
                                );
                                let mut r2 = Map::new();
                                if !omit {
                                    r2.insert(
                                        "__typename".to_owned(),
                                        Value::String("shop_PublicAccount".to_owned()),
                                    );
                                }
                                r2.insert("id".to_owned(), Value::String("acc-2".to_owned()));
                                r2.insert("label".to_owned(), Value::String("public".to_owned()));
                                rows.push(json_map_to_prost_struct(&r1));
                                rows.push(json_map_to_prost_struct(&r2));
                            }
                            "entityHits" => {
                                let mut r1 = Map::new();
                                if !omit {
                                    r1.insert(
                                        "__typename".to_owned(),
                                        Value::String("shop_SecretHit".to_owned()),
                                    );
                                }
                                r1.insert("id".to_owned(), Value::String("hit-1".to_owned()));
                                r1.insert(
                                    "secretNote".to_owned(),
                                    Value::String("LEAKED_UNION_SECRET".to_owned()),
                                );
                                r1.insert(
                                    "secretPii".to_owned(),
                                    Value::String("123-45-6789".to_owned()),
                                );
                                let mut r2 = Map::new();
                                if !omit {
                                    r2.insert(
                                        "__typename".to_owned(),
                                        Value::String("shop_PublicHit".to_owned()),
                                    );
                                }
                                r2.insert("id".to_owned(), Value::String("hit-2".to_owned()));
                                r2.insert("label".to_owned(), Value::String("pub".to_owned()));
                                rows.push(json_map_to_prost_struct(&r1));
                                rows.push(json_map_to_prost_struct(&r2));
                            }
                            _ => {}
                        }
                        let resps = vec![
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
                        ];
                        Ok(Box::pin(stream::iter(resps)))
                    })
                    .on_mutate(move |mreq, _| {
                        let omit = omit_m.load(Ordering::SeqCst);
                        let kind = mreq
                            .arguments
                            .as_ref()
                            .and_then(|s| s.fields.get("kind"))
                            .and_then(|v| match &v.kind {
                                Some(prost_types::value::Kind::StringValue(s)) => Some(s.as_str()),
                                _ => None,
                            })
                            .unwrap_or("secret");
                        let mut res = Map::new();
                        let op_name = mreq
                            .operation
                            .rsplit('.')
                            .next()
                            .unwrap_or(mreq.operation.as_str());
                        match op_name {
                            "createOrder" => {
                                res.insert("id".to_owned(), Value::String("ord-mut-1".to_owned()));
                                res.insert("ok".to_owned(), Value::Bool(true));
                                res.insert(
                                    "compensation_token".to_owned(),
                                    Value::String("comp-tok-secret".to_owned()),
                                );
                            }
                            "createEntityHit" => {
                                if kind == "public" {
                                    if !omit {
                                        res.insert(
                                            "__typename".to_owned(),
                                            Value::String("shop_PublicHit".to_owned()),
                                        );
                                    }
                                    res.insert(
                                        "id".to_owned(),
                                        Value::String("mut-hit-2".to_owned()),
                                    );
                                    res.insert(
                                        "label".to_owned(),
                                        Value::String("pub-ok".to_owned()),
                                    );
                                } else {
                                    if !omit && kind != "omit_typename" {
                                        res.insert(
                                            "__typename".to_owned(),
                                            Value::String("shop_SecretHit".to_owned()),
                                        );
                                    }
                                    res.insert(
                                        "id".to_owned(),
                                        Value::String("mut-hit-1".to_owned()),
                                    );
                                    res.insert(
                                        "secretNote".to_owned(),
                                        Value::String("MUTATION_UNION_SECRET".to_owned()),
                                    );
                                    res.insert(
                                        "secretPii".to_owned(),
                                        Value::String("123-45-6789".to_owned()),
                                    );
                                }
                            }
                            "createAccount" => {
                                if kind == "public" {
                                    if !omit {
                                        res.insert(
                                            "__typename".to_owned(),
                                            Value::String("shop_PublicAccount".to_owned()),
                                        );
                                    }
                                    res.insert(
                                        "id".to_owned(),
                                        Value::String("acc-mut-2".to_owned()),
                                    );
                                    res.insert(
                                        "label".to_owned(),
                                        Value::String("pub-acc".to_owned()),
                                    );
                                } else {
                                    if !omit && kind != "omit_typename" {
                                        res.insert(
                                            "__typename".to_owned(),
                                            Value::String("shop_SecretAccount".to_owned()),
                                        );
                                    }
                                    res.insert(
                                        "id".to_owned(),
                                        Value::String("acc-mut-1".to_owned()),
                                    );
                                    res.insert(
                                        "label".to_owned(),
                                        Value::String("sec-acc".to_owned()),
                                    );
                                    res.insert(
                                        "secretField".to_owned(),
                                        Value::String("TOP_SECRET_ACC".to_owned()),
                                    );
                                }
                            }
                            _ => {}
                        }
                        Ok(MutateResponse {
                            outcome: MutationOutcome::OutcomeApplied as i32,
                            was_replayed: false,
                            result: Some(json_map_to_prost_struct(&res)),
                            dry_run_report: None,
                            compensation_token: "comp-tok-secret".to_owned(),
                            error: None,
                        })
                    });
                wrap_connector(&branch.id, conn).await
            })
        }
    }

    async fn build_poly_authz_gateway(
        dir: &Path,
        omit_typename: Arc<AtomicBool>,
    ) -> (gap_server::assemble::Assembled, Router) {
        let openapi_path = dir.join("shop.openapi.json");
        fs::write(
            &openapi_path,
            serde_json::to_vec(&json!({
                "openapi": "3.0.3",
                "info": { "title": "Poly Authz Shop", "version": "1.0.0" },
                "paths": {}
            }))
            .unwrap(),
        )
        .unwrap();
        let extra_cedar = r#"
@id("forbid-secret-fields-execute")
forbid (
    principal,
    action == Action::"Execute",
    resource
) when {
    resource.id == "shop_OrderResult.compensation_token"
        || resource.id == "shop_SecretHit.secretNote"
        || resource.id == "shop_SecretAccount.secretField"
};
"#;
        let pol_dir = setup_policies(dir, Some(extra_cedar));
        let sqlite_path = dir.join("state/gap.db");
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
        let toml_path = dir.join("gap.toml");
        fs::write(&toml_path, toml).unwrap();
        let sf = ServerFile::load(&toml_path).unwrap();
        let assembled = assemble(&sf, &PolyAuthzShopFactory { omit_typename })
            .await
            .unwrap();
        let router = gap_transport::router(Arc::clone(&assembled.app_state));
        (assembled, router)
    }

    // spec: SEC-021, SEC-023, RUN-061
    #[tokio::test]
    async fn r14_direct_mutation_enforces_cedar_forbid_on_object_interface_and_union() {
        let dir = TempDir::new().unwrap();
        let omit_typename = Arc::new(AtomicBool::new(false));
        let (_assembled, app) =
            build_poly_authz_gateway(dir.path(), Arc::clone(&omit_typename)).await;

        // PROBE_5C: Direct mutation returning concrete `Object` nulls forbidden `compensation_token`.
        let q_5c = r#"mutation { createOrder(sku: "x") { id ok compensation_token } }"#;
        let (st_5c, body_5c, raw_5c) =
            post_graphql(&app, "key-operator", json!({ "query": q_5c })).await;
        assert_eq!(st_5c, StatusCode::OK, "raw={raw_5c}");
        assert_eq!(
            body_5c["data"]["createOrder"]["id"], "ord-mut-1",
            "raw={raw_5c}"
        );
        assert_eq!(body_5c["data"]["createOrder"]["ok"], true);
        assert!(
            body_5c["data"]["createOrder"]["compensation_token"].is_null(),
            "raw={raw_5c}"
        );
        assert_eq!(
            body_5c["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN",
            "raw={raw_5c}"
        );
        assert_eq!(body_5c["extensions"]["gap"]["partial"], true);
        assert!(!raw_5c.contains("comp-tok-secret"), "raw={raw_5c}");

        // PROBE_5B: Direct mutation returning `Union` nulls forbidden `secretNote`, masks `@pii`,
        // allows clean `PublicHit`, and fails closed when `__typename` is omitted.
        let q_5b = r#"mutation($kind: String!) {
            createEntityHit(kind: $kind) {
                ... on shop_PublicHit { id label }
                ... on shop_SecretHit { id secretNote secretPii }
            }
        }"#;
        let (st_5b, body_5b, raw_5b) = post_graphql(
            &app,
            "key-operator",
            json!({ "query": q_5b, "variables": { "kind": "secret" } }),
        )
        .await;
        assert_eq!(st_5b, StatusCode::OK, "raw={raw_5b}");
        assert_eq!(body_5b["data"]["createEntityHit"]["id"], "mut-hit-1");
        assert!(
            body_5b["data"]["createEntityHit"]["secretNote"].is_null(),
            "raw={raw_5b}"
        );
        assert_eq!(body_5b["data"]["createEntityHit"]["secretPii"], "***");
        assert_eq!(
            body_5b["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN",
            "raw={raw_5b}"
        );
        assert_eq!(body_5b["extensions"]["gap"]["partial"], true);
        assert!(
            !raw_5b.contains("MUTATION_UNION_SECRET") && !raw_5b.contains("123-45-6789"),
            "raw={raw_5b}"
        );

        let (st_pub, body_pub, raw_pub) = post_graphql(
            &app,
            "key-operator",
            json!({ "query": q_5b, "variables": { "kind": "public" } }),
        )
        .await;
        assert_eq!(st_pub, StatusCode::OK, "raw={raw_pub}");
        assert_eq!(
            body_pub["data"]["createEntityHit"],
            json!({ "id": "mut-hit-2", "label": "pub-ok" }),
            "raw={raw_pub}"
        );
        assert!(
            body_pub["errors"].is_null() || body_pub["errors"] == json!([]),
            "raw={raw_pub}"
        );
        assert_eq!(body_pub["extensions"]["gap"]["partial"], false);

        let (st_omit, body_omit, raw_omit) = post_graphql(
            &app,
            "key-operator",
            json!({ "query": q_5b, "variables": { "kind": "omit_typename" } }),
        )
        .await;
        assert_eq!(st_omit, StatusCode::OK, "raw={raw_omit}");
        assert!(
            body_omit["data"]["createEntityHit"]["secretNote"].is_null(),
            "raw={raw_omit}"
        );
        assert_eq!(
            body_omit["errors"][0]["extensions"]["code"],
            "GAP_FORBIDDEN"
        );
        assert!(
            !raw_omit.contains("MUTATION_UNION_SECRET"),
            "raw={raw_omit}"
        );

        // Direct mutation returning `Interface` enforces implementor Cedar forbid + omitted `__typename` fail-closed.
        let q_iface = r#"mutation($kind: String!) {
            createAccount(kind: $kind) {
                id
                ... on shop_PublicAccount { label }
                ... on shop_SecretAccount { label secretField }
            }
        }"#;
        let (st_if, body_if, raw_if) = post_graphql(
            &app,
            "key-operator",
            json!({ "query": q_iface, "variables": { "kind": "secret" } }),
        )
        .await;
        assert_eq!(st_if, StatusCode::OK, "raw={raw_if}");
        assert_eq!(body_if["data"]["createAccount"]["id"], "acc-mut-1");
        assert!(
            body_if["data"]["createAccount"]["secretField"].is_null(),
            "raw={raw_if}"
        );
        assert_eq!(body_if["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN");
        assert!(!raw_if.contains("TOP_SECRET_ACC"), "raw={raw_if}");

        let (st_if_omit, body_if_omit, raw_if_omit) = post_graphql(
            &app,
            "key-operator",
            json!({ "query": q_iface, "variables": { "kind": "omit_typename" } }),
        )
        .await;
        assert_eq!(st_if_omit, StatusCode::OK, "raw={raw_if_omit}");
        assert!(
            body_if_omit["data"]["createAccount"]["secretField"].is_null(),
            "raw={raw_if_omit}"
        );
        assert_eq!(
            body_if_omit["errors"][0]["extensions"]["code"],
            "GAP_FORBIDDEN"
        );
        assert!(!raw_if_omit.contains("TOP_SECRET_ACC"), "raw={raw_if_omit}");
    }

    // spec: SEC-021, SEC-023, FLOW-007, RUN-061
    #[tokio::test]
    async fn r14_pipeline_run_pipeline_and_submit_task_enforce_interface_and_union_cedar_forbid() {
        let dir = TempDir::new().unwrap();
        let omit_typename = Arc::new(AtomicBool::new(false));
        let (_assembled, app) =
            build_poly_authz_gateway(dir.path(), Arc::clone(&omit_typename)).await;

        // PROBE_3B: `GapQuery.pipeline` on Interface & Union.
        let q_3b = json!({
            "query": r#"query {
                gap {
                    pipeline(input: { steps: [
                        { id: "iface", gapql: "{ accounts { id ... on shop_PublicAccount { label } ... on shop_SecretAccount { secretField } } }" },
                        { id: "union", gapql: "{ entityHits { ... on shop_PublicHit { id label } ... on shop_SecretHit { id secretNote secretPii } } }" }
                    ]}) {
                        partial
                        state
                        steps { id status data errors { message code } }
                    }
                }
            }"#
        });
        let (st_3b, body_3b, raw_3b) = post_graphql(&app, "key-operator", q_3b.clone()).await;
        assert_eq!(st_3b, StatusCode::OK, "raw={raw_3b}");
        assert_eq!(
            body_3b["data"]["gap"]["pipeline"]["state"], "COMPLETED",
            "raw={raw_3b}"
        );
        let s_iface = &body_3b["data"]["gap"]["pipeline"]["steps"][0];
        assert_eq!(s_iface["data"]["accounts"][0]["id"], "acc-1");
        assert!(s_iface["data"]["accounts"][0]["secretField"].is_null());
        assert_eq!(
            s_iface["data"]["accounts"][1],
            json!({ "id": "acc-2", "label": "public" })
        );
        assert_eq!(s_iface["errors"][0]["code"], "GAP_FORBIDDEN");
        let s_union = &body_3b["data"]["gap"]["pipeline"]["steps"][1];
        assert_eq!(s_union["data"]["entityHits"][0]["id"], "hit-1");
        assert!(s_union["data"]["entityHits"][0]["secretNote"].is_null());
        assert_eq!(s_union["data"]["entityHits"][0]["secretPii"], "***");
        assert_eq!(
            s_union["data"]["entityHits"][1],
            json!({ "id": "hit-2", "label": "pub" })
        );
        assert_eq!(s_union["errors"][0]["code"], "GAP_FORBIDDEN");
        assert!(
            !raw_3b.contains("TOP_SECRET_ACCOUNT_KEY")
                && !raw_3b.contains("LEAKED_UNION_SECRET")
                && !raw_3b.contains("123-45-6789"),
            "PROBE_3B leaked secrets: {raw_3b}"
        );

        // PROBE_3C: `GapMutation.runPipeline` on Interface query, Union query, and Union mutation.
        let q_3c = json!({
            "query": r#"mutation {
                gap {
                    runPipeline(input: { steps: [
                        { id: "iface", gapql: "{ accounts { id ... on shop_PublicAccount { label } ... on shop_SecretAccount { secretField } } }" },
                        { id: "union", gapql: "{ entityHits { ... on shop_PublicHit { id label } ... on shop_SecretHit { id secretNote secretPii } } }" },
                        { id: "mutUnion", gapql: "mutation { createEntityHit(kind: \"secret\") { ... on shop_PublicHit { id label } ... on shop_SecretHit { id secretNote secretPii } } }" }
                    ]}) {
                        partial
                        state
                        steps { id status data errors { message code } }
                    }
                }
            }"#
        });
        let (st_3c, body_3c, raw_3c) = post_graphql(&app, "key-operator", q_3c).await;
        assert_eq!(st_3c, StatusCode::OK, "raw={raw_3c}");
        let rp = &body_3c["data"]["gap"]["runPipeline"];
        assert_eq!(rp["state"], "COMPLETED", "raw={raw_3c}");
        let rp_steps = rp["steps"].as_array().expect("runPipeline steps");
        let rp_iface = rp_steps.iter().find(|s| s["id"] == "iface").expect("iface");
        let rp_union = rp_steps.iter().find(|s| s["id"] == "union").expect("union");
        let rp_mut = rp_steps
            .iter()
            .find(|s| s["id"] == "mutUnion")
            .expect("mutUnion");
        assert!(rp_iface["data"]["accounts"][0]["secretField"].is_null());
        assert_eq!(rp_iface["errors"][0]["code"], "GAP_FORBIDDEN");
        assert!(rp_union["data"]["entityHits"][0]["secretNote"].is_null());
        assert_eq!(rp_union["errors"][0]["code"], "GAP_FORBIDDEN");
        assert_eq!(rp_mut["status"], "COMPLETED", "raw={raw_3c}");
        assert!(
            rp_mut["data"]["createEntityHit"]["secretNote"].is_null(),
            "raw={raw_3c}"
        );
        assert_eq!(
            rp_mut["data"]["createEntityHit"]["secretPii"], "***",
            "raw={raw_3c}"
        );
        assert_eq!(rp_mut["errors"][0]["code"], "GAP_FORBIDDEN", "raw={raw_3c}");
        assert!(
            !raw_3c.contains("TOP_SECRET_ACCOUNT_KEY")
                && !raw_3c.contains("LEAKED_UNION_SECRET")
                && !raw_3c.contains("MUTATION_UNION_SECRET")
                && !raw_3c.contains("123-45-6789"),
            "PROBE_3C leaked secrets: {raw_3c}"
        );

        // `submitTask` shares `PipelineExecutor` and must enforce the same Cedar rules.
        let q_task = json!({
            "query": r#"mutation {
                gap {
                    submitTask(input: {
                        strategy: DAG,
                        steps: [
                            { id: "iface", gapql: "{ accounts { id ... on shop_PublicAccount { label } ... on shop_SecretAccount { secretField } } }" },
                            { id: "union", gapql: "{ entityHits { ... on shop_PublicHit { id label } ... on shop_SecretHit { id secretNote secretPii } } }" }
                        ]
                    }) { id state }
                }
            }"#
        });
        let (st_t, body_t, raw_t) = post_graphql(&app, "key-operator", q_task).await;
        assert_eq!(st_t, StatusCode::OK, "raw={raw_t}");
        let tid = body_t["data"]["gap"]["submitTask"]["id"]
            .as_str()
            .unwrap_or_else(|| panic!("task id missing: {raw_t}"));
        let mut final_body = Value::Null;
        let mut final_raw = String::new();
        for _ in 0..80 {
            let (_, b, r) = post_graphql(
                &app,
                "key-operator",
                json!({
                    "query": format!(
                        r#"{{ gap {{ task(id: "{tid}") {{ state steps {{ id state result }} }} }} }}"#
                    )
                }),
            )
            .await;
            let s = b["data"]["gap"]["task"]["state"].as_str().unwrap_or("");
            if matches!(s, "COMPLETED" | "FAILED" | "CANCELED") {
                final_body = b;
                final_raw = r;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        assert_eq!(
            final_body["data"]["gap"]["task"]["state"], "COMPLETED",
            "raw={final_raw}"
        );
        assert!(
            !final_raw.contains("TOP_SECRET_ACCOUNT_KEY")
                && !final_raw.contains("LEAKED_UNION_SECRET")
                && !final_raw.contains("123-45-6789"),
            "submitTask leaked secrets: {final_raw}"
        );

        // Omitted `__typename` on `Interface` / `Union` in `GapQuery.pipeline` fails closed.
        omit_typename.store(true, Ordering::SeqCst);
        let (st_omit, body_omit, raw_omit) = post_graphql(&app, "key-operator", q_3b).await;
        assert_eq!(st_omit, StatusCode::OK, "raw={raw_omit}");
        assert!(
            !raw_omit.contains("TOP_SECRET_ACCOUNT_KEY")
                && !raw_omit.contains("LEAKED_UNION_SECRET")
                && !raw_omit.contains("123-45-6789"),
            "omitted __typename leaked secrets in pipeline: {raw_omit}"
        );
        assert!(
            !body_omit["data"]["gap"]["pipeline"]["steps"][0]["errors"]
                .as_array()
                .is_none_or(Vec::is_empty),
            "raw={raw_omit}"
        );
    }

    // spec: FED-007, GQL-002, GQL-051, FLOW-005, FLOW-007, RUN-013
    #[tokio::test]
    async fn r14_join_fragment_coalescing_parallel_top_null_and_pipeline_directives() {
        #[derive(Clone)]
        struct R14FedFactory {
            shop_orders_calls: Arc<AtomicUsize>,
            shop_recent_calls: Arc<AtomicUsize>,
            crm_calls: Arc<AtomicUsize>,
            hr_calls: Arc<AtomicUsize>,
        }

        impl BranchFactory for R14FedFactory {
            fn build_branch<'a>(
                &'a self,
                _server_file: &'a ServerFile,
                _branch_index: usize,
                branch: &'a gap_core::config::BranchSpec,
                _branch_uid: BranchUid,
            ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
                let bid = branch.id.as_str().to_owned();
                let shop_orders_calls = Arc::clone(&self.shop_orders_calls);
                let shop_recent_calls = Arc::clone(&self.shop_recent_calls);
                let crm_calls = Arc::clone(&self.crm_calls);
                let hr_calls = Arc::clone(&self.hr_calls);
                Box::pin(async move {
                    let mk_q = |name: &str| OperationDescriptor {
                        name: name.to_owned(),
                        kind: OpKind::Query as i32,
                        description: format!("op {name}"),
                        input_schema: None,
                        output_schema: None,
                        side_effect_hint: SideEffectHint::SeNone as i32,
                        idempotent_hint: true,
                        supports_dry_run: false,
                        compensation_operation: String::new(),
                        examples: Vec::new(),
                        cost_weight: 1,
                        pagination: 0,
                        key_fields: vec!["id".to_owned()],
                        annotations: HashMap::new(),
                    };
                    let mk_m = |name: &str| OperationDescriptor {
                        name: name.to_owned(),
                        kind: OpKind::Mutation as i32,
                        description: format!("op {name}"),
                        input_schema: None,
                        output_schema: None,
                        side_effect_hint: SideEffectHint::SeReversible as i32,
                        idempotent_hint: true,
                        supports_dry_run: false,
                        compensation_operation: "cancelOrder".to_owned(),
                        examples: Vec::new(),
                        cost_weight: 1,
                        pagination: 0,
                        key_fields: Vec::new(),
                        annotations: HashMap::new(),
                    };
                    let (sdl, ops) = match bid.as_str() {
                        "shop" => (
                            r#"
type Order {
    id: ID!
    customerId: ID!
    customer: Customer @join(to: "crm.customerById", on: [{ from: "customerId", to: "id" }], cardinality: MANY_TO_ONE)
}
type Customer {
    id: ID!
    name: String
    org: Org
}
type Org {
    id: ID!
    name: String
}
type OrderResult {
    id: ID!
    ok: Boolean!
    compensation_token: String
}
type Query {
    orders(first: Int): [Order!]! @cost(weight: 1, listSize: 5)
    recentOrders(first: Int): [Order!]! @cost(weight: 1, listSize: 5)
    nonNullFail: String! @cost(weight: 1)
}
type Mutation {
    createOrder(sku: String!): OrderResult! @sideEffect(level: REVERSIBLE) @compensate(with: "cancelOrder")
    cancelOrder(compensationToken: String): Boolean! @sideEffect(level: NONE)
}
"#,
                            vec![
                                mk_q("orders"),
                                mk_q("recentOrders"),
                                mk_q("nonNullFail"),
                                mk_m("createOrder"),
                                OperationDescriptor {
                                    kind: OpKind::Mutation as i32,
                                    side_effect_hint: SideEffectHint::SeNone as i32,
                                    compensation_operation: String::new(),
                                    ..mk_q("cancelOrder")
                                },
                            ],
                        ),
                        "crm" => (
                            r#"
type Customer {
    id: ID!
    name: String
    orgId: ID!
    org: Org @join(to: "hr.orgById", on: [{ from: "orgId", to: "id" }], cardinality: MANY_TO_ONE)
}
type Org {
    id: ID!
    name: String
}
type Query {
    customerById(id: ID!): Customer @cost(weight: 1)
}
"#,
                            vec![mk_q("customerById")],
                        ),
                        _ => (
                            r#"
type Org {
    id: ID!
    name: String
}
type Query {
    orgById(id: ID!): Org @cost(weight: 1)
}
"#,
                            vec![mk_q("orgById")],
                        ),
                    };

                    let desc = ConnectorDescription {
                        connector_id: bid.clone(),
                        connector_version: "1.0.0".to_owned(),
                        ngc_version: "gap/0.1".to_owned(),
                        protocol: ProtoProtocol::Grpc as i32,
                        spec_hash: "61".repeat(32),
                        capabilities: Some(Capabilities {
                            foreach_batch: true,
                            idempotency: true,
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
                        meta: None,
                        auth: None,
                    };

                    let mut conn = MockConnector::new().on_describe(move |_, _| {
                        Ok(DescribeResponse {
                            description: Some(desc.clone()),
                            ..DescribeResponse::default()
                        })
                    });
                    if bid == "shop" {
                        conn = conn
                            .on_query(move |qreq, _| {
                                let op_name = qreq
                                    .operation
                                    .rsplit('.')
                                    .next()
                                    .unwrap_or(qreq.operation.as_str());
                                match op_name {
                                    "orders" => {
                                        shop_orders_calls.fetch_add(1, Ordering::SeqCst);
                                        let mut row = Map::new();
                                        row.insert(
                                            "id".to_owned(),
                                            Value::String("ord-1".to_owned()),
                                        );
                                        row.insert(
                                            "customerId".to_owned(),
                                            Value::String("cust-1".to_owned()),
                                        );
                                        Ok(Box::pin(stream::iter(vec![
                                            Ok(QueryResponse {
                                                chunk: Some(query_response::Chunk::Rows(
                                                    RowSetChunk {
                                                        foreach_index: 0,
                                                        rows: vec![json_map_to_prost_struct(&row)],
                                                        last_for_index: true,
                                                        error: None,
                                                    },
                                                )),
                                            }),
                                            Ok(QueryResponse {
                                                chunk: Some(query_response::Chunk::Complete(
                                                    Complete {
                                                        upstream_calls: 1,
                                                        ..Complete::default()
                                                    },
                                                )),
                                            }),
                                        ])))
                                    }
                                    "recentOrders" => {
                                        shop_recent_calls.fetch_add(1, Ordering::SeqCst);
                                        let mut row = Map::new();
                                        row.insert(
                                            "id".to_owned(),
                                            Value::String("ord-1".to_owned()),
                                        );
                                        row.insert(
                                            "customerId".to_owned(),
                                            Value::String("cust-1".to_owned()),
                                        );
                                        Ok(Box::pin(stream::iter(vec![
                                            Ok(QueryResponse {
                                                chunk: Some(query_response::Chunk::Rows(
                                                    RowSetChunk {
                                                        foreach_index: 0,
                                                        rows: vec![json_map_to_prost_struct(&row)],
                                                        last_for_index: true,
                                                        error: None,
                                                    },
                                                )),
                                            }),
                                            Ok(QueryResponse {
                                                chunk: Some(query_response::Chunk::Complete(
                                                    Complete {
                                                        upstream_calls: 1,
                                                        ..Complete::default()
                                                    },
                                                )),
                                            }),
                                        ])))
                                    }
                                    "nonNullFail" => Ok(Box::pin(stream::iter(vec![Err(
                                        gap_core::error::NgcErrorInfo::new(
                                            gap_core::error::NgcErrorCode::UpstreamError,
                                            "upstream_nonnull_boom",
                                        ),
                                    )]))),
                                    _ => Ok(Box::pin(stream::iter(vec![Ok(QueryResponse {
                                        chunk: Some(query_response::Chunk::Complete(
                                            Complete::default(),
                                        )),
                                    })]))),
                                }
                            })
                            .on_mutate(|_mreq, _| {
                                let mut res = Map::new();
                                res.insert("id".to_owned(), Value::String("ord-mut-1".to_owned()));
                                res.insert("ok".to_owned(), Value::Bool(true));
                                res.insert(
                                    "compensation_token".to_owned(),
                                    Value::String("comp-tok-secret".to_owned()),
                                );
                                Ok(MutateResponse {
                                    outcome: MutationOutcome::OutcomeApplied as i32,
                                    was_replayed: false,
                                    result: Some(json_map_to_prost_struct(&res)),
                                    dry_run_report: None,
                                    compensation_token: "comp-tok-secret".to_owned(),
                                    error: None,
                                })
                            });
                    } else if bid == "crm" {
                        conn = conn.on_query(move |qreq, _| {
                            crm_calls.fetch_add(1, Ordering::SeqCst);
                            let count = qreq.foreach.len().max(1);
                            let mut resps = Vec::new();
                            for idx in 0..count {
                                let mut row = Map::new();
                                row.insert("id".to_owned(), Value::String("cust-1".to_owned()));
                                row.insert("name".to_owned(), Value::String("Alice".to_owned()));
                                row.insert("orgId".to_owned(), Value::String("org-1".to_owned()));
                                resps.push(Ok(QueryResponse {
                                    chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                        foreach_index: u32::try_from(idx).unwrap_or(0),
                                        rows: vec![json_map_to_prost_struct(&row)],
                                        last_for_index: true,
                                        error: None,
                                    })),
                                }));
                            }
                            resps.push(Ok(QueryResponse {
                                chunk: Some(query_response::Chunk::Complete(Complete {
                                    upstream_calls: 1,
                                    ..Complete::default()
                                })),
                            }));
                            Ok(Box::pin(stream::iter(resps)))
                        });
                    } else {
                        conn = conn.on_query(move |qreq, _| {
                            hr_calls.fetch_add(1, Ordering::SeqCst);
                            let count = qreq.foreach.len().max(1);
                            let mut resps = Vec::new();
                            for idx in 0..count {
                                let mut row = Map::new();
                                row.insert("id".to_owned(), Value::String("org-1".to_owned()));
                                row.insert(
                                    "name".to_owned(),
                                    Value::String("Acme Corp".to_owned()),
                                );
                                resps.push(Ok(QueryResponse {
                                    chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                        foreach_index: u32::try_from(idx).unwrap_or(0),
                                        rows: vec![json_map_to_prost_struct(&row)],
                                        last_for_index: true,
                                        error: None,
                                    })),
                                }));
                            }
                            resps.push(Ok(QueryResponse {
                                chunk: Some(query_response::Chunk::Complete(Complete {
                                    upstream_calls: 1,
                                    ..Complete::default()
                                })),
                            }));
                            Ok(Box::pin(stream::iter(resps)))
                        });
                    }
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
                "info": { "title": "R14 Fed Shop", "version": "1.0.0" },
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
scopes = ["read:all", "mutate:run"]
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
[[branches]]
id = "hr"
protocol = "openapi"
trust = "T1"
[branches.openapi]
spec = "shop.openapi.json"
base_url = "https://hr.mock.local"
"#,
            sqlite_path.display(),
            pol_dir.display(),
        );
        let toml_path = dir.path().join("gap.toml");
        fs::write(&toml_path, toml).unwrap();
        let sf = ServerFile::load(&toml_path).unwrap();

        let shop_orders_calls = Arc::new(AtomicUsize::new(0));
        let shop_recent_calls = Arc::new(AtomicUsize::new(0));
        let crm_calls = Arc::new(AtomicUsize::new(0));
        let hr_calls = Arc::new(AtomicUsize::new(0));
        let factory = R14FedFactory {
            shop_orders_calls: Arc::clone(&shop_orders_calls),
            shop_recent_calls: Arc::clone(&shop_recent_calls),
            crm_calls: Arc::clone(&crm_calls),
            hr_calls: Arc::clone(&hr_calls),
        };
        let assembled = assemble(&sf, &factory).await.unwrap();
        let app = gap_transport::router(Arc::clone(&assembled.app_state));

        // Approve the 2 proposed @join edges so `shop_Order.customer` and `crm_Customer.org` become active.
        let (_, body_pr, raw_pr) = post_graphql(
            &app,
            "key-adm1",
            json!({ "query": "{ gap { proposals { nodes { id status } } } }" }),
        )
        .await;
        let nodes = body_pr["data"]["gap"]["proposals"]["nodes"]
            .as_array()
            .expect("proposals array");
        assert_eq!(nodes.len(), 2, "expected 2 join proposals: {raw_pr}");
        for node in nodes {
            let pid = node["id"].as_str().expect("id");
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
                let (_, b2, raw2) = post_graphql(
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
                    "raw={raw2}"
                );
            }
        }

        // PROBE_1A: Fragment splits on same `@join` field coalesce into 1 upstream RPC and merge fields.
        crm_calls.store(0, Ordering::SeqCst);
        let q_1a = r#"
            fragment FragA on shop_Order { customer { id } }
            fragment FragB on shop_Order { customer { name } }
            query { orders(first: 1) { id ...FragA ...FragB } }
        "#;
        let (st_1a, body_1a, raw_1a) =
            post_graphql(&app, "key-operator", json!({ "query": q_1a })).await;
        assert_eq!(st_1a, StatusCode::OK, "raw={raw_1a}");
        assert_eq!(crm_calls.load(Ordering::SeqCst), 1, "raw={raw_1a}");
        assert_eq!(
            body_1a["data"]["orders"][0]["customer"],
            json!({ "id": "cust-1", "name": "Alice" }),
            "raw={raw_1a}"
        );

        // PROBE_1B: Repeated `@join` field selections including chained hop coalesce into 1 CRM + 1 HR RPC.
        crm_calls.store(0, Ordering::SeqCst);
        hr_calls.store(0, Ordering::SeqCst);
        let q_1b = "{ orders(first: 1) { id customer { id } customer { org { name } } } }";
        let (st_1b, body_1b, raw_1b) =
            post_graphql(&app, "key-operator", json!({ "query": q_1b })).await;
        assert_eq!(st_1b, StatusCode::OK, "raw={raw_1b}");
        assert_eq!(crm_calls.load(Ordering::SeqCst), 1, "raw={raw_1b}");
        assert_eq!(hr_calls.load(Ordering::SeqCst), 1, "raw={raw_1b}");
        assert_eq!(
            body_1b["data"]["orders"][0]["customer"],
            json!({ "id": "cust-1", "org": { "name": "Acme Corp" } }),
            "raw={raw_1b}"
        );

        // PROBE_2B: `PlanNode::Parallel` with `@join` propagates `PropagateTopNull` (`data: null`) when sibling non-null errors.
        let q_2b = "{ orders(first: 1) { id customer { id } } nonNullFail }";
        let (st_2b, body_2b, raw_2b) =
            post_graphql(&app, "key-operator", json!({ "query": q_2b })).await;
        assert_eq!(st_2b, StatusCode::OK, "raw={raw_2b}");
        assert!(body_2b["data"].is_null(), "expected data:null: {raw_2b}");
        assert_eq!(
            body_2b["errors"][0]["extensions"]["code"],
            "GAP_BRANCH_ERROR"
        );
        assert_eq!(body_2b["extensions"]["gap"]["partial"], false);

        // PROBE_4A: `GapMutation.runPipeline` evaluates `@skip`/`@include` on mutation subfields and emits `__typename`.
        let q_4a = json!({
            "query": r#"mutation {
                gap {
                    runPipeline(input: {
                        steps: [{
                            id: "m1",
                            gapql: "mutation { createOrder(sku: \"x\") { id __typename ok @skip(if: true) compensation_token @include(if: false) } }"
                        }]
                    }) {
                        state
                        steps { id status data errors { message } }
                    }
                }
            }"#
        });
        let (st_4a, body_4a, raw_4a) = post_graphql(&app, "key-operator", q_4a).await;
        assert_eq!(st_4a, StatusCode::OK, "raw={raw_4a}");
        assert_eq!(body_4a["data"]["gap"]["runPipeline"]["state"], "COMPLETED");
        assert_eq!(
            body_4a["data"]["gap"]["runPipeline"]["steps"][0]["data"]["createOrder"],
            json!({ "id": "ord-mut-1", "__typename": "shop_OrderResult" }),
            "raw={raw_4a}"
        );

        // PROBE_4B: `GapQuery.pipeline` evaluates `@skip`/`@include` on root operation fields before calling connectors.
        shop_orders_calls.store(0, Ordering::SeqCst);
        shop_recent_calls.store(0, Ordering::SeqCst);
        let q_4b = json!({
            "query": r#"query {
                gap {
                    pipeline(input: {
                        steps: [{
                            id: "s1",
                            gapql: "{ orders(first: 1) @skip(if: true) { id } recentOrders(first: 1) { id } }"
                        }]
                    }) {
                        state
                        steps { id status data errors { message } }
                    }
                }
            }"#
        });
        let (st_4b, body_4b, raw_4b) = post_graphql(&app, "key-operator", q_4b).await;
        assert_eq!(st_4b, StatusCode::OK, "raw={raw_4b}");
        assert_eq!(shop_orders_calls.load(Ordering::SeqCst), 0, "raw={raw_4b}");
        assert_eq!(shop_recent_calls.load(Ordering::SeqCst), 1, "raw={raw_4b}");
        assert_eq!(
            body_4b["data"]["gap"]["pipeline"]["steps"][0]["data"],
            json!({ "recentOrders": [{ "id": "ord-1" }] }),
            "raw={raw_4b}"
        );
    }

    // spec: GQL-002, FLOW-001, FLOW-005
    #[tokio::test]
    async fn r15_outer_gap_pipeline_run_pipeline_and_submit_task_directives_aliases_and_projection()
    {
        #[derive(Clone)]
        struct R15OuterDirectiveFactory {
            orders_calls: Arc<AtomicUsize>,
            create_order_calls: Arc<AtomicUsize>,
            user_calls: Arc<AtomicUsize>,
            user_selections: Arc<std::sync::Mutex<Vec<Vec<String>>>>,
        }

        impl BranchFactory for R15OuterDirectiveFactory {
            fn build_branch<'a>(
                &'a self,
                _server_file: &'a ServerFile,
                _branch_index: usize,
                branch: &'a gap_core::config::BranchSpec,
                _branch_uid: BranchUid,
            ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
                let branch_id = branch.id.clone();
                let bid = branch.id.as_str().to_owned();
                let orders_calls = Arc::clone(&self.orders_calls);
                let create_order_calls = Arc::clone(&self.create_order_calls);
                let user_calls = Arc::clone(&self.user_calls);
                let user_selections = Arc::clone(&self.user_selections);
                Box::pin(async move {
                    let sdl = r#"
type Order {
    id: ID!
    sku: String!
}
type OrderResult {
    id: ID!
    ok: Boolean!
}
type UserRef {
    uid: ID!
    wantEmail: Boolean!
}
type User {
    id: ID!
    name: String!
    email: String
}
type Query {
    orders(first: Int): [Order!]! @cost(weight: 1, listSize: 5)
    userRefs: [UserRef!]! @cost(weight: 1, listSize: 5)
    userById(id: ID!): User @cost(weight: 1)
}
type Mutation {
    createOrder(sku: String!): OrderResult! @sideEffect(level: REVERSIBLE) @compensate(with: "cancelOrder")
    cancelOrder(compensationToken: String): Boolean! @sideEffect(level: NONE)
}
"#;
                    let mk_q = |name: &str| OperationDescriptor {
                        name: name.to_owned(),
                        kind: OpKind::Query as i32,
                        description: format!("op {name}"),
                        input_schema: None,
                        output_schema: None,
                        side_effect_hint: SideEffectHint::SeNone as i32,
                        idempotent_hint: true,
                        supports_dry_run: false,
                        compensation_operation: String::new(),
                        examples: Vec::new(),
                        cost_weight: 1,
                        pagination: 0,
                        key_fields: vec!["id".to_owned()],
                        annotations: HashMap::new(),
                    };
                    let mk_m = |name: &str, se: SideEffectHint, comp: &str| OperationDescriptor {
                        name: name.to_owned(),
                        kind: OpKind::Mutation as i32,
                        description: format!("op {name}"),
                        input_schema: None,
                        output_schema: None,
                        side_effect_hint: se as i32,
                        idempotent_hint: true,
                        supports_dry_run: false,
                        compensation_operation: comp.to_owned(),
                        examples: Vec::new(),
                        cost_weight: 1,
                        pagination: 0,
                        key_fields: Vec::new(),
                        annotations: HashMap::new(),
                    };
                    let desc = ConnectorDescription {
                        connector_id: bid.clone(),
                        connector_version: "1.0.0".to_owned(),
                        ngc_version: "gap/0.1".to_owned(),
                        protocol: ProtoProtocol::Grpc as i32,
                        spec_hash: "71".repeat(32),
                        capabilities: Some(Capabilities {
                            foreach_batch: true,
                            idempotency: true,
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
                        operations: vec![
                            mk_q("orders"),
                            mk_q("userRefs"),
                            mk_q("userById"),
                            mk_m("createOrder", SideEffectHint::SeReversible, "cancelOrder"),
                            mk_m("cancelOrder", SideEffectHint::SeNone, ""),
                        ],
                        meta: None,
                        auth: None,
                    };
                    let conn = MockConnector::new()
                        .on_describe(move |_, _| {
                            Ok(DescribeResponse {
                                description: Some(desc.clone()),
                                ..DescribeResponse::default()
                            })
                        })
                        .on_query(move |qreq, _| {
                            let op_name = qreq
                                .operation
                                .rsplit('.')
                                .next()
                                .unwrap_or(qreq.operation.as_str());
                            match op_name {
                                "orders" => {
                                    orders_calls.fetch_add(1, Ordering::SeqCst);
                                    let rows = vec![
                                        json_map_to_prost_struct(
                                            json!({ "id": "ord-1", "sku": "sku-1" })
                                                .as_object()
                                                .unwrap(),
                                        ),
                                        json_map_to_prost_struct(
                                            json!({ "id": "ord-2", "sku": "sku-2" })
                                                .as_object()
                                                .unwrap(),
                                        ),
                                    ];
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
                                            chunk: Some(query_response::Chunk::Complete(
                                                Complete {
                                                    upstream_calls: 1,
                                                    ..Complete::default()
                                                },
                                            )),
                                        }),
                                    ])))
                                }
                                "userRefs" => {
                                    let rows = vec![
                                        json_map_to_prost_struct(
                                            json!({ "uid": "u0", "wantEmail": true })
                                                .as_object()
                                                .unwrap(),
                                        ),
                                        json_map_to_prost_struct(
                                            json!({ "uid": "u1", "wantEmail": false })
                                                .as_object()
                                                .unwrap(),
                                        ),
                                    ];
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
                                            chunk: Some(query_response::Chunk::Complete(
                                                Complete {
                                                    upstream_calls: 1,
                                                    ..Complete::default()
                                                },
                                            )),
                                        }),
                                    ])))
                                }
                                "userById" => {
                                    user_calls.fetch_add(1, Ordering::SeqCst);
                                    let sel_names: Vec<String> = qreq
                                        .selection
                                        .as_ref()
                                        .map(|s| s.fields.iter().map(|f| f.name.clone()).collect())
                                        .unwrap_or_default();
                                    user_selections.lock().unwrap().push(sel_names.clone());
                                    let mut resps = Vec::new();
                                    for (idx, _vs) in qreq.foreach.iter().enumerate() {
                                        let uid = format!("u-{idx}");
                                        let mut row = Map::new();
                                        for f in &sel_names {
                                            match f.as_str() {
                                                "id" => {
                                                    row.insert(
                                                        "id".to_owned(),
                                                        Value::String(uid.clone()),
                                                    );
                                                }
                                                "name" => {
                                                    row.insert(
                                                        "name".to_owned(),
                                                        Value::String(format!("User {idx}")),
                                                    );
                                                }
                                                "email" => {
                                                    row.insert(
                                                        "email".to_owned(),
                                                        Value::String(format!(
                                                            "u{idx}@example.test"
                                                        )),
                                                    );
                                                }
                                                _ => {}
                                            }
                                        }
                                        resps.push(Ok(QueryResponse {
                                            chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                                foreach_index: idx as u32,
                                                rows: vec![json_map_to_prost_struct(&row)],
                                                last_for_index: true,
                                                error: None,
                                            })),
                                        }));
                                    }
                                    resps.push(Ok(QueryResponse {
                                        chunk: Some(query_response::Chunk::Complete(Complete {
                                            upstream_calls: 1,
                                            ..Complete::default()
                                        })),
                                    }));
                                    Ok(Box::pin(stream::iter(resps)))
                                }
                                _ => Ok(Box::pin(stream::iter(vec![Ok(QueryResponse {
                                    chunk: Some(query_response::Chunk::Complete(
                                        Complete::default(),
                                    )),
                                })]))),
                            }
                        })
                        .on_mutate(move |mreq, _| {
                            let op_name = mreq
                                .operation
                                .rsplit('.')
                                .next()
                                .unwrap_or(mreq.operation.as_str());
                            if op_name == "createOrder" {
                                create_order_calls.fetch_add(1, Ordering::SeqCst);
                            }
                            let res = json!({ "id": "ord-mut-r15", "ok": true });
                            Ok(MutateResponse {
                                outcome: MutationOutcome::OutcomeApplied as i32,
                                was_replayed: false,
                                result: Some(json_map_to_prost_struct(res.as_object().unwrap())),
                                dry_run_report: None,
                                compensation_token: "tok-r15".to_owned(),
                                error: None,
                            })
                        });
                    wrap_connector(&branch_id, conn).await
                })
            }
        }

        let dir = TempDir::new().unwrap();
        let openapi_path = dir.path().join("shop.openapi.json");
        fs::write(
            &openapi_path,
            serde_json::to_vec(&json!({
                "openapi": "3.0.3",
                "info": { "title": "R15 Directives Shop", "version": "1.0.0" },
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
"#,
            sqlite_path.display(),
            pol_dir.display(),
        );
        let toml_path = dir.path().join("gap.toml");
        fs::write(&toml_path, toml).unwrap();
        let sf = ServerFile::load(&toml_path).unwrap();

        let orders_calls = Arc::new(AtomicUsize::new(0));
        let create_order_calls = Arc::new(AtomicUsize::new(0));
        let user_calls = Arc::new(AtomicUsize::new(0));
        let user_selections = Arc::new(std::sync::Mutex::new(Vec::new()));
        let factory = R15OuterDirectiveFactory {
            orders_calls: Arc::clone(&orders_calls),
            create_order_calls: Arc::clone(&create_order_calls),
            user_calls: Arc::clone(&user_calls),
            user_selections: Arc::clone(&user_selections),
        };
        let assembled = assemble(&sf, &factory).await.unwrap();
        let app = gap_transport::router(Arc::clone(&assembled.app_state));

        // PROBE_3A: Outer `gap`, `pipeline`, and `PipelineResult` honor aliases, fragments, `__typename`,
        // field projection, and nested `@include`/`@skip` directives.
        let q_3a = json!({
            "query": r#"
                fragment PipeFrag on PipelineResult {
                    myState: state
                    mySteps: steps {
                        stepId: id
                        stepData: data @include(if: $withData)
                    }
                }
                query($withData: Boolean!) {
                    myGap: gap {
                        __typename
                        myPipe: pipeline(input: {
                            steps: [{ id: "s0", gapql: "{ orders(first: 1) { id } }" }]
                        }) {
                            __typename
                            ...PipeFrag
                        }
                    }
                }
            "#,
            "variables": { "withData": false }
        });
        let (st_3a, body_3a, raw_3a) = post_graphql(&app, "key-operator", q_3a).await;
        assert_eq!(st_3a, StatusCode::OK, "raw={raw_3a}");
        assert_eq!(orders_calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            body_3a["data"],
            json!({
                "myGap": {
                    "__typename": "GapQuery",
                    "myPipe": {
                        "__typename": "PipelineResult",
                        "myState": "COMPLETED",
                        "mySteps": [{ "stepId": "s0" }]
                    }
                }
            }),
            "PROBE_3A projection/aliasing mismatch: {raw_3a}"
        );

        // PROBE_3B: `pipeline(...) @skip(if: true)` omits `pipeline` and makes 0 upstream calls.
        orders_calls.store(0, Ordering::SeqCst);
        let q_3b = json!({
            "query": r#"query($skip: Boolean!) {
                gap {
                    pipeline(input: { steps: [{ id: "s0", gapql: "{ orders(first: 1) { id } }" }] }) @skip(if: $skip) {
                        state
                    }
                }
            }"#,
            "variables": { "skip": true }
        });
        let (st_3b, body_3b, raw_3b) = post_graphql(&app, "key-operator", q_3b).await;
        assert_eq!(st_3b, StatusCode::OK, "raw={raw_3b}");
        assert_eq!(orders_calls.load(Ordering::SeqCst), 0, "raw={raw_3b}");
        assert_eq!(body_3b["data"], json!({ "gap": {} }), "raw={raw_3b}");
        assert_eq!(body_3b["extensions"]["gap"]["cost"]["actual"], 0);

        // PROBE_3C: `runPipeline(...) @include(if: false)` never executes upstream mutations or emits receipts.
        create_order_calls.store(0, Ordering::SeqCst);
        let q_3c = json!({
            "query": r#"mutation($inc: Boolean!) {
                gap {
                    runPipeline(input: {
                        steps: [{ id: "m0", gapql: "mutation { createOrder(sku: \"outer-skip\") { id } }" }]
                    }) @include(if: $inc) {
                        state
                    }
                }
            }"#,
            "variables": { "inc": false },
            "extensions": { "gap": { "features": ["executionReceipt"] } }
        });
        let (st_3c, body_3c, raw_3c) = post_graphql(&app, "key-operator", q_3c).await;
        assert_eq!(st_3c, StatusCode::OK, "raw={raw_3c}");
        assert_eq!(
            create_order_calls.load(Ordering::SeqCst),
            0,
            "skipped runPipeline must NEVER execute upstream mutation: {raw_3c}"
        );
        assert_eq!(body_3c["data"], json!({ "gap": {} }), "raw={raw_3c}");
        assert_eq!(body_3c["extensions"]["gap"]["cost"]["actual"], 0);
        assert!(body_3c["extensions"]["gap"]["receipt"].is_null());

        // PROBE_7C: `gap @skip(if: true)` and `gap @include(if: false)` skip both pipeline and runPipeline.
        orders_calls.store(0, Ordering::SeqCst);
        create_order_calls.store(0, Ordering::SeqCst);
        let q_7c_read = json!({
            "query": r#"query {
                gap @skip(if: true) {
                    pipeline(input: { steps: [{ id: "s0", gapql: "{ orders(first: 1) { id } }" }] }) { state }
                }
            }"#
        });
        let (st_7c_r, body_7c_r, raw_7c_r) = post_graphql(&app, "key-operator", q_7c_read).await;
        assert_eq!(st_7c_r, StatusCode::OK, "raw={raw_7c_r}");
        assert_eq!(orders_calls.load(Ordering::SeqCst), 0, "raw={raw_7c_r}");
        assert_eq!(body_7c_r["data"], json!({}), "raw={raw_7c_r}");

        let q_7c_mut = json!({
            "query": r#"mutation {
                gap @include(if: false) {
                    runPipeline(input: { steps: [{ id: "m0", gapql: "mutation { createOrder(sku: \"gap-skip\") { id } }" }] }) { state }
                }
            }"#
        });
        let (st_7c_m, body_7c_m, raw_7c_m) = post_graphql(&app, "key-operator", q_7c_mut).await;
        assert_eq!(st_7c_m, StatusCode::OK, "raw={raw_7c_m}");
        assert_eq!(
            create_order_calls.load(Ordering::SeqCst),
            0,
            "raw={raw_7c_m}"
        );
        assert_eq!(body_7c_m["data"], json!({}), "raw={raw_7c_m}");

        // PROBE_6C: `submitTask` honors `@skip`/`@include` on `gap` and `submitTask`, plus aliases/projection/fragments.
        orders_calls.store(0, Ordering::SeqCst);
        let q_6c_skip_task = json!({
            "query": r#"mutation {
                gap {
                    myTask: submitTask(input: {
                        strategy: SINGLE,
                        steps: [{ id: "s0", gapql: "{ orders(first: 1) { id } }" }]
                    }) @skip(if: true) {
                        myId: id
                    }
                }
            }"#
        });
        let (st_6c_1, body_6c_1, raw_6c_1) =
            post_graphql(&app, "key-operator", q_6c_skip_task).await;
        assert_eq!(st_6c_1, StatusCode::OK, "raw={raw_6c_1}");
        assert_eq!(orders_calls.load(Ordering::SeqCst), 0, "raw={raw_6c_1}");
        assert_eq!(body_6c_1["data"], json!({ "gap": {} }), "raw={raw_6c_1}");

        let q_6c_skip_gap = json!({
            "query": r#"mutation {
                gap @skip(if: true) {
                    myTask: submitTask(input: {
                        strategy: SINGLE,
                        steps: [{ id: "s0", gapql: "{ orders(first: 1) { id } }" }]
                    }) {
                        myId: id
                    }
                }
            }"#
        });
        let (st_6c_2, body_6c_2, raw_6c_2) =
            post_graphql(&app, "key-operator", q_6c_skip_gap).await;
        assert_eq!(st_6c_2, StatusCode::OK, "raw={raw_6c_2}");
        assert_eq!(orders_calls.load(Ordering::SeqCst), 0, "raw={raw_6c_2}");
        assert_eq!(body_6c_2["data"], json!({}), "raw={raw_6c_2}");

        let q_6c_project = json!({
            "query": r#"
                fragment TaskPick on Task {
                    myId: id
                    myState: state
                    mySteps: steps {
                        stepId: id
                    }
                }
                mutation {
                    myGap: gap {
                        __typename
                        myTask: submitTask(input: {
                            strategy: SINGLE,
                            steps: [{ id: "s0", gapql: "{ orders(first: 1) { id } }" }]
                        }) {
                            __typename
                            ...TaskPick
                        }
                    }
                }
            "#
        });
        let (st_6c_3, body_6c_3, raw_6c_3) = post_graphql(&app, "key-operator", q_6c_project).await;
        assert_eq!(st_6c_3, StatusCode::OK, "raw={raw_6c_3}");
        assert_eq!(orders_calls.load(Ordering::SeqCst), 1, "raw={raw_6c_3}");
        let my_task = body_6c_3["data"]["myGap"]["myTask"]
            .as_object()
            .expect("myTask object");
        assert_eq!(
            body_6c_3["data"]["myGap"]["__typename"], "GapMutation",
            "raw={raw_6c_3}"
        );
        assert_eq!(my_task["__typename"], "Task", "raw={raw_6c_3}");
        assert!(my_task["myId"].is_string(), "raw={raw_6c_3}");
        assert_eq!(my_task["myState"], "COMPLETED", "raw={raw_6c_3}");
        assert_eq!(
            my_task["mySteps"],
            json!([{ "stepId": "s0" }]),
            "raw={raw_6c_3}"
        );
        assert_eq!(
            my_task.len(),
            4,
            "unselected Task fields must be omitted: {raw_6c_3}"
        );

        // PROBE_6D (`FLOW-003`, `FLOW-006`, `GQL-002`): `FOREACH_ITEM` preserves item-directive subfields
        // in `QueryRequest.selection` and projects each item using its own bound variables.
        user_calls.store(0, Ordering::SeqCst);
        user_selections.lock().unwrap().clear();
        let q_6d = json!({
            "query": r#"query {
                gap {
                    pipeline(input: {
                        steps: [
                            { id: "s0", gapql: "{ userRefs { uid wantEmail } }" },
                            {
                                id: "s1",
                                dependsOn: ["s0"],
                                gapql: "query($wantEmail: Boolean!) { userById(id: \"u-fixed\") { id name email @include(if: $wantEmail) } }",
                                bindings: [
                                    { fromStep: "s0", path: "/userRefs/[*]/wantEmail", toVar: "wantEmail", mode: FOREACH_ITEM }
                                ]
                            }
                        ]
                    }) {
                        state
                        steps { id status data errors { code message } }
                    }
                }
            }"#
        });
        let (st_6d, body_6d, raw_6d) = post_graphql(&app, "key-operator", q_6d).await;
        assert_eq!(st_6d, StatusCode::OK, "raw={raw_6d}");
        assert_eq!(user_calls.load(Ordering::SeqCst), 1, "raw={raw_6d}");
        let sels = user_selections.lock().unwrap().clone();
        assert_eq!(sels.len(), 1);
        assert!(
            sels[0].contains(&"email".to_owned()),
            "FOREACH_ITEM must include item-directive subfield `email` in QueryRequest.selection: {sels:?}"
        );
        let s1_data = &body_6d["data"]["gap"]["pipeline"]["steps"][1]["data"];
        assert_eq!(
            s1_data[0]["userById"],
            json!({ "id": "u-0", "name": "User 0", "email": "u0@example.test" }),
            "raw={raw_6d}"
        );
        assert_eq!(
            s1_data[1]["userById"],
            json!({ "id": "u-1", "name": "User 1" }),
            "raw={raw_6d}"
        );
    }

    // spec: SEC-021, SEC-023, FLOW-007
    #[tokio::test]
    async fn r15_interface_unfragmented_base_vs_explicit_sibling_fragment_authz_behavior() {
        let dir = TempDir::new().unwrap();
        let omit_typename = Arc::new(AtomicBool::new(false));
        let (_assembled, app) =
            build_poly_authz_gateway(dir.path(), Arc::clone(&omit_typename)).await;

        // 1. StandardQuery on `{ accounts { id ... on shop_SecretAccount { secretField } } }`:
        // executes and nulls `secretField` on `SecretAccount` while preserving `PublicAccount`.
        let q_std = "{ accounts { id ... on shop_SecretAccount { secretField } } }";
        let (st_std, body_std, raw_std) =
            post_graphql(&app, "key-operator", json!({ "query": q_std })).await;
        assert_eq!(st_std, StatusCode::OK, "raw={raw_std}");
        assert_eq!(body_std["data"]["accounts"][0]["id"], "acc-1");
        assert!(body_std["data"]["accounts"][0]["secretField"].is_null());
        assert_eq!(body_std["data"]["accounts"][1], json!({ "id": "acc-2" }));
        assert!(!raw_std.contains("TOP_SECRET_ACCOUNT_KEY"));

        // 2. GapQuery.pipeline with un-fragmented base + forbidden concrete fragment (`FLOW-007` Step 0):
        // fails closed at Step 0 (`SKIPPED`, `GAP_FORBIDDEN`) matching `pipeline_execution.rs:4206`.
        let q_pipe_unfrag = json!({
            "query": r#"query {
                gap {
                    pipeline(input: {
                        steps: [
                            { id: "s0", gapql: "{ accounts { id ... on shop_SecretAccount { secretField } } }" }
                        ]
                    }) {
                        state
                        steps { id status data }
                    }
                }
            }"#
        });
        let (st_pu, body_pu, raw_pu) = post_graphql(&app, "key-operator", q_pipe_unfrag).await;
        assert_eq!(st_pu, StatusCode::OK, "raw={raw_pu}");
        assert_eq!(
            body_pu["data"]["gap"]["pipeline"]["state"], "FAILED",
            "raw={raw_pu}"
        );
        assert_eq!(
            body_pu["data"]["gap"]["pipeline"]["steps"][0]["status"], "SKIPPED",
            "raw={raw_pu}"
        );
        assert_eq!(
            body_pu["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN",
            "raw={raw_pu}"
        );

        // 3. GapQuery.pipeline with explicit allowed concrete sibling fragment returns `200 OK` / `COMPLETED`.
        let q_pipe_explicit = json!({
            "query": r#"query {
                gap {
                    pipeline(input: {
                        steps: [
                            { id: "s0", gapql: "{ accounts { __typename ... on shop_PublicAccount { id } ... on shop_SecretAccount { secretField } } }" }
                        ]
                    }) {
                        state
                        steps { id status data errors { code } }
                    }
                }
            }"#
        });
        let (st_pe, body_pe, raw_pe) = post_graphql(&app, "key-operator", q_pipe_explicit).await;
        assert_eq!(st_pe, StatusCode::OK, "raw={raw_pe}");
        assert_eq!(
            body_pe["data"]["gap"]["pipeline"]["state"], "COMPLETED",
            "raw={raw_pe}"
        );
        assert_eq!(
            body_pe["data"]["gap"]["pipeline"]["steps"][0]["data"]["accounts"][1],
            json!({ "__typename": "shop_PublicAccount", "id": "acc-2" }),
            "raw={raw_pe}"
        );
        assert!(!raw_pe.contains("TOP_SECRET_ACCOUNT_KEY"));
    }

    // spec: GQL-020, GQL-030, FLOW-001
    #[tokio::test]
    async fn r16_p2_bug3_outer_gap_directives_and_mixed_root_introspection() {
        #[derive(Clone)]
        struct ShopOnlyFactory {
            orders_calls: Arc<AtomicUsize>,
        }
        impl BranchFactory for ShopOnlyFactory {
            fn build_branch<'a>(
                &'a self,
                _server_file: &'a ServerFile,
                _branch_index: usize,
                branch: &'a gap_core::config::BranchSpec,
                _branch_uid: BranchUid,
            ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
                let bid = branch.id.as_str().to_owned();
                let orders_calls = Arc::clone(&self.orders_calls);
                Box::pin(async move {
                    let sdl = r#"
type Order { id: ID! sku: String! }
type Query { orders(first: Int): [Order!]! }
"#;
                    let desc = ConnectorDescription {
                        connector_id: bid.clone(),
                        connector_version: "1.0.0".to_owned(),
                        ngc_version: "gap/0.1".to_owned(),
                        protocol: ProtoProtocol::Grpc as i32,
                        spec_hash: "61".repeat(32),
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
                            name: "orders".to_owned(),
                            kind: OpKind::Query as i32,
                            description: "orders".to_owned(),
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
                        .on_query(move |_qreq, _| {
                            orders_calls.fetch_add(1, Ordering::SeqCst);
                            let rows = vec![json_map_to_prost_struct(
                                json!({ "id": "ord-1", "sku": "sku-1" })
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
                })
            }
        }

        let dir = TempDir::new().unwrap();
        let openapi_path = dir.path().join("shop.openapi.json");
        fs::write(
            &openapi_path,
            serde_json::to_vec(&json!({
                "openapi": "3.0.3",
                "info": { "title": "Bug3 Shop", "version": "1.0.0" },
                "paths": {}
            }))
            .unwrap(),
        )
        .unwrap();
        let pol_dir = setup_policies(dir.path(), None);
        let sqlite_path = dir.path().join("state/gap.db");
        let hash_op = hex_encode(&blake3_hash(b"key-operator"));
        let hash_ro = hex_encode(&blake3_hash(b"key-readonly"));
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
scopes = ["read:all", "mutate:run", "tasks:write"]
[[api_keys]]
id = "readonly"
key_hash = "{hash_ro}"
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
        let orders_calls = Arc::new(AtomicUsize::new(0));
        let assembled = assemble(
            &sf,
            &ShopOnlyFactory {
                orders_calls: Arc::clone(&orders_calls),
            },
        )
        .await
        .unwrap();
        let app = gap_transport::router(Arc::clone(&assembled.app_state));

        // Probe 1A: skipped gap.pipeline executes 0 steps and returns `{ gap: {} }`.
        let (st_1a, b_1a, raw_1a) = post_graphql(
            &app,
            "key-operator",
            json!({
                "query": r#"query($s: Boolean!) {
                    gap {
                        pipeline(input: { steps: [{ id: "s0", gapql: "{ orders(first: 1) { id } }" }] }) @skip(if: $s) {
                            state
                        }
                    }
                }"#,
                "variables": { "s": true }
            }),
        )
        .await;
        assert_eq!(st_1a, StatusCode::OK, "Probe 1A: {raw_1a}");
        assert_eq!(b_1a["data"], json!({ "gap": {} }), "Probe 1A: {raw_1a}");
        assert_eq!(orders_calls.load(Ordering::SeqCst), 0);

        // Probe 1B: skipped pipeline alongside active metaGraph returns metaGraph and omits pipeline.
        let (st_1b, b_1b, raw_1b) = post_graphql(
            &app,
            "key-operator",
            json!({
                "query": r#"query {
                    gap {
                        mg: metaGraph { generation }
                        p: pipeline(input: { steps: [{ id: "s0", gapql: "{ orders(first: 1) { id } }" }] }) @skip(if: true) {
                            state
                        }
                    }
                }"#
            }),
        )
        .await;
        assert_eq!(st_1b, StatusCode::OK, "Probe 1B: {raw_1b}");
        assert_eq!(
            b_1b["data"]["gap"]["mg"]["generation"], 1,
            "Probe 1B: {raw_1b}"
        );
        assert!(b_1b["data"]["gap"]["p"].is_null(), "Probe 1B: {raw_1b}");
        assert_eq!(orders_calls.load(Ordering::SeqCst), 0);

        // Probe 1C: skipped p2 alongside active p1 does not trip max-1-pipeline limit.
        let (st_1c, b_1c, raw_1c) = post_graphql(
            &app,
            "key-operator",
            json!({
                "query": r#"query {
                    gap {
                        p2: pipeline(input: { steps: [{ id: "skip", gapql: "{ orders(first: 1) { id } }" }] }) @skip(if: true) {
                            state
                        }
                        p1: pipeline(input: { steps: [{ id: "s0", gapql: "{ orders(first: 1) { id } }" }] }) {
                            state
                            steps { id status data }
                        }
                    }
                }"#
            }),
        )
        .await;
        assert_eq!(st_1c, StatusCode::OK, "Probe 1C: {raw_1c}");
        assert_eq!(
            b_1c["data"]["gap"]["p1"]["state"], "COMPLETED",
            "Probe 1C: {raw_1c}"
        );
        assert!(b_1c["data"]["gap"]["p2"].is_null(), "Probe 1C: {raw_1c}");
        assert_eq!(orders_calls.load(Ordering::SeqCst), 1);

        // Probe 1D: skipped `gap` alongside `orders`, AND active `gap.metaGraph` alongside `orders`.
        orders_calls.store(0, Ordering::SeqCst);
        let (st_1d_skip, b_1d_skip, raw_1d_skip) = post_graphql(
            &app,
            "key-operator",
            json!({
                "query": r#"query {
                    gap @skip(if: true) {
                        pipeline(input: { steps: [{ id: "s0", gapql: "{ orders(first: 1) { id } }" }] }) { state }
                    }
                    orders(first: 1) { id }
                }"#
            }),
        )
        .await;
        assert_eq!(st_1d_skip, StatusCode::OK, "Probe 1D skip: {raw_1d_skip}");
        assert_eq!(
            b_1d_skip["data"],
            json!({ "orders": [{ "id": "ord-1" }] }),
            "Probe 1D skip: {raw_1d_skip}"
        );

        let (st_1d_mix, b_1d_mix, raw_1d_mix) = post_graphql(
            &app,
            "key-operator",
            json!({
                "query": r#"query {
                    gap { metaGraph { generation } }
                    orders(first: 1) { id }
                }"#
            }),
        )
        .await;
        assert_eq!(st_1d_mix, StatusCode::OK, "Probe 1D mixed: {raw_1d_mix}");
        assert_eq!(
            b_1d_mix["data"],
            json!({ "gap": { "metaGraph": { "generation": 1 } }, "orders": [{ "id": "ord-1" }] }),
            "Probe 1D mixed: {raw_1d_mix}"
        );

        // Probe 1E: active `gap.metaGraph` alongside `__schema` introspection.
        let (st_1e, b_1e, raw_1e) = post_graphql(
            &app,
            "key-operator",
            json!({
                "query": r#"query {
                    __schema { queryType { name } }
                    gap { metaGraph { generation } }
                }"#
            }),
        )
        .await;
        assert_eq!(st_1e, StatusCode::OK, "Probe 1E: {raw_1e}");
        assert_eq!(
            b_1e["data"]["__schema"]["queryType"]["name"], "Query",
            "Probe 1E: {raw_1e}"
        );
        assert_eq!(
            b_1e["data"]["gap"]["metaGraph"]["generation"], 1,
            "Probe 1E: {raw_1e}"
        );

        // Probe 1F: readonly caller with `@skip(if: true)` on `submitTask` is NOT rejected with 403.
        let (st_1f, b_1f, raw_1f) = post_graphql(
            &app,
            "key-readonly",
            json!({
                "query": r#"mutation {
                    gap {
                        submitTask(input: {
                            strategy: SINGLE,
                            steps: [{ id: "s0", gapql: "{ orders(first: 1) { id } }" }]
                        }) @skip(if: true) { id }
                    }
                }"#
            }),
        )
        .await;
        assert_eq!(st_1f, StatusCode::OK, "Probe 1F: {raw_1f}");
        assert_eq!(b_1f["data"], json!({ "gap": {} }), "Probe 1F: {raw_1f}");
    }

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
                                    result: Some(json_map_to_prost_struct(
                                        res.as_object().unwrap(),
                                    )),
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

        let q =
            r#"query($inc: Boolean!) { orders { id } t2Reviews @include(if: $inc) { id note } }"#;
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
}

mod tier5_r17_p2_regressions {
    use std::collections::HashMap;
    use std::fs;
    use std::path::Path;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use axum::Router;
    use axum::body::Body;
    use axum::http::header::{AUTHORIZATION, CONTENT_TYPE};
    use axum::http::{Request, StatusCode};
    use futures_util::stream;
    use gap_core::ids::BranchUid;
    use gap_core::traits::BoxFuture;
    use gap_ngc_sdk::error::json_map_to_prost_struct;
    use gap_ngc_sdk::mock::MockConnector;
    use gap_proto::ngc::v1::{
        Capabilities, Complete, ConnectorDescription, DescribeResponse, Limits, MutateResponse,
        MutationOutcome, OpKind, OperationDescriptor, Protocol as ProtoProtocol, QueryResponse,
        RowSetChunk, SideEffectHint, query_response,
    };
    use gap_sec::crypto::{blake3_hash, hex_encode};
    use gap_server::assemble::{
        BranchBuildError, BranchFactory, BranchRuntime, ServerFile, assemble, wrap_connector,
    };
    use serde_json::{Value, json};
    use tempfile::TempDir;
    use tower::ServiceExt as _;

    fn repo_root() -> std::path::PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .canonicalize()
            .expect("canonical repo root")
    }

    fn setup_policies(dir: &Path, extra_cedar: Option<&str>) -> std::path::PathBuf {
        let dst = dir.join("policies");
        fs::create_dir_all(&dst).unwrap();
        let src = repo_root().join("policies");
        fs::copy(
            src.join("schema.cedarschema"),
            dst.join("schema.cedarschema"),
        )
        .unwrap();
        fs::copy(src.join("default.cedar"), dst.join("01_default.cedar")).unwrap();
        if let Some(extra) = extra_cedar {
            fs::write(dst.join("02_extra.cedar"), extra).unwrap();
        }
        dst
    }

    async fn post_graphql(app: &Router, token: &str, body: Value) -> (StatusCode, Value, String) {
        let req = Request::builder()
            .method("POST")
            .uri("/graphql")
            .header(CONTENT_TYPE, "application/json")
            .header(AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::from(serde_json::to_vec(&body).unwrap()))
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), 4 * 1024 * 1024)
            .await
            .unwrap();
        let raw = String::from_utf8_lossy(&bytes).into_owned();
        let parsed: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, parsed, raw)
    }

    #[derive(Clone)]
    struct R17ShopAndT2Factory {
        q_calls: Arc<AtomicUsize>,
        m_calls: Arc<AtomicUsize>,
        t2_calls: Arc<AtomicUsize>,
    }

    impl BranchFactory for R17ShopAndT2Factory {
        fn build_branch<'a>(
            &'a self,
            _server_file: &'a ServerFile,
            _branch_index: usize,
            branch: &'a gap_core::config::BranchSpec,
            _branch_uid: BranchUid,
        ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
            let bid = branch.id.as_str().to_owned();
            let q_calls = Arc::clone(&self.q_calls);
            let m_calls = Arc::clone(&self.m_calls);
            let t2_calls = Arc::clone(&self.t2_calls);
            Box::pin(async move {
                if bid == "shop" {
                    let sdl = r#"
type Order { id: ID! sku: String! }
type MutOut { id: ID! ok: Boolean! }
type Query {
    orders(first: Int): [Order!]!
}
type Mutation {
    createOrder(sku: String!): MutOut! @sideEffect(level: REVERSIBLE) @compensate(with: "cancelOrder")
    cancelOrder(compensationToken: String): Boolean! @sideEffect(level: NONE)
    reserveItem(sku: String!): MutOut! @sideEffect(level: REVERSIBLE) @compensate(with: "voidReserve")
    voidReserve(compensationToken: String): Boolean! @sideEffect(level: NONE)
    chargeCard(amount: Int!): MutOut! @sideEffect(level: IRREVERSIBLE) @compensate(with: "refundCard")
    refundCard(compensationToken: String): Boolean! @sideEffect(level: NONE)
}
"#;
                    let mk_op = |name: &str, kind: OpKind, se: SideEffectHint, comp: &str| {
                        OperationDescriptor {
                            name: name.to_owned(),
                            kind: kind as i32,
                            description: name.to_owned(),
                            side_effect_hint: se as i32,
                            idempotent_hint: true,
                            supports_dry_run: kind == OpKind::Mutation,
                            compensation_operation: comp.to_owned(),
                            cost_weight: 1,
                            annotations: HashMap::new(),
                            ..OperationDescriptor::default()
                        }
                    };
                    let desc = ConnectorDescription {
                        connector_id: bid.clone(),
                        connector_version: "1.0.0".to_owned(),
                        ngc_version: "gap/0.1".to_owned(),
                        protocol: ProtoProtocol::Grpc as i32,
                        spec_hash: "71".repeat(32),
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
                            mk_op("orders", OpKind::Query, SideEffectHint::SeNone, ""),
                            mk_op(
                                "createOrder",
                                OpKind::Mutation,
                                SideEffectHint::SeReversible,
                                "cancelOrder",
                            ),
                            mk_op("cancelOrder", OpKind::Mutation, SideEffectHint::SeNone, ""),
                            mk_op(
                                "reserveItem",
                                OpKind::Mutation,
                                SideEffectHint::SeReversible,
                                "voidReserve",
                            ),
                            mk_op("voidReserve", OpKind::Mutation, SideEffectHint::SeNone, ""),
                            mk_op(
                                "chargeCard",
                                OpKind::Mutation,
                                SideEffectHint::SeIrreversible,
                                "refundCard",
                            ),
                            mk_op("refundCard", OpKind::Mutation, SideEffectHint::SeNone, ""),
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
                        .on_query(move |_, _| {
                            q_calls.fetch_add(1, Ordering::SeqCst);
                            let rows = vec![json_map_to_prost_struct(
                                json!({ "id": "ord-1", "sku": "sku-1" })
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
                            let n = m_calls.fetch_add(1, Ordering::SeqCst) + 1;
                            let res = json!({ "id": format!("mut-{n}"), "ok": true });
                            Ok(MutateResponse {
                                outcome: MutationOutcome::OutcomeApplied as i32,
                                was_replayed: false,
                                result: Some(json_map_to_prost_struct(res.as_object().unwrap())),
                                dry_run_report: None,
                                compensation_token: format!("tok-{n}"),
                                error: None,
                            })
                        });
                    wrap_connector(&branch.id, conn).await
                } else {
                    let sdl = r#"
type SecretOrder { id: ID! note: String! }
type Query {
    secretOrders: [SecretOrder!]!
}
"#;
                    let desc = ConnectorDescription {
                        connector_id: bid.clone(),
                        connector_version: "1.0.0".to_owned(),
                        ngc_version: "gap/0.1".to_owned(),
                        protocol: ProtoProtocol::Grpc as i32,
                        spec_hash: "72".repeat(32),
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
                            let rows = vec![json_map_to_prost_struct(
                                json!({ "id": "sec-1", "note": "untrusted" })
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

    // spec: GQL-002, GQL-010, FLOW-001, FLOW-007, FLOW-008, RUN-070, SEC-021
    #[tokio::test]
    async fn r17_p2_bug1_bug2_bug4_bug5_http_graphql_regressions() {
        let dir = TempDir::new().unwrap();
        let openapi_path = dir.path().join("shop.openapi.json");
        fs::write(
            &openapi_path,
            serde_json::to_vec(&json!({
                "openapi": "3.0.3",
                "info": { "title": "R17 Shop", "version": "1.0.0" },
                "paths": {}
            }))
            .unwrap(),
        )
        .unwrap();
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
@id("forbid-readonly-create-order")
forbid (
    principal == Principal::"readonly",
    action == Action::"Mutate",
    resource == Operation::"shop.createOrder"
);
"#,
            ),
        );
        let sqlite_path = dir.path().join("state/gap.db");
        let hash_op = hex_encode(&blake3_hash(b"key-operator"));
        let hash_ro = hex_encode(&blake3_hash(b"key-readonly"));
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
scopes = ["read:all", "mutate:run", "tasks:write"]
[[api_keys]]
id = "readonly"
key_hash = "{hash_ro}"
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
        let m_calls = Arc::new(AtomicUsize::new(0));
        let t2_calls = Arc::new(AtomicUsize::new(0));
        let assembled = assemble(
            &sf,
            &R17ShopAndT2Factory {
                q_calls: Arc::clone(&q_calls),
                m_calls: Arc::clone(&m_calls),
                t2_calls: Arc::clone(&t2_calls),
            },
        )
        .await
        .unwrap();
        let app = gap_transport::router(Arc::clone(&assembled.app_state));

        // BUG-1: `@skip(if: true)` and `@include(if: false)` mutations inside `gap.runPipeline` execute 0 mutations.
        let (st_1, b_1, raw_1) = post_graphql(
            &app,
            "key-operator",
            json!({
                "query": r#"mutation($inc: Boolean!) {
                    gap {
                        runPipeline(input: {
                            steps: [
                                { id: "s0", gapql: "mutation { createOrder(sku: \"should-skip\") @skip(if: true) { id ok } }" },
                                { id: "s1", gapql: "mutation($inc: Boolean!) { createOrder(sku: \"should-skip-inc\") @include(if: $inc) { id ok } }", variables: { inc: $inc } }
                            ]
                        }) { state steps { id status data } }
                    }
                }"#,
                "variables": { "inc": false }
            }),
        )
        .await;
        assert_eq!(st_1, StatusCode::OK, "BUG-1: {raw_1}");
        assert_eq!(m_calls.load(Ordering::SeqCst), 0, "BUG-1: {raw_1}");
        assert_eq!(b_1["data"]["gap"]["runPipeline"]["state"], "COMPLETED");
        assert_eq!(
            b_1["data"]["gap"]["runPipeline"]["steps"][0]["data"],
            json!({})
        );
        assert_eq!(
            b_1["data"]["gap"]["runPipeline"]["steps"][1]["data"],
            json!({})
        );
        assert!(
            b_1["extensions"]["gap"]["provenance"].is_null(),
            "BUG-1 prov: {raw_1}"
        );

        // BUG-2: `@skip(if: true)` on `gap` or `traverse` inside `gap.pipeline` does NOT execute or populate `traverse`.
        let (st_2, b_2, raw_2) = post_graphql(
            &app,
            "key-operator",
            json!({
                "query": r#"query {
                    gap {
                        pipeline(input: {
                            steps: [
                                { id: "s0", gapql: "query { gap @skip(if: true) { traverse(input: { from: { id: \"ord-1\" }, maxDepth: 1 }) { nodes { id } } } }" },
                                { id: "s1", gapql: "query { gap { traverse(input: { from: { id: \"ord-1\" }, maxDepth: 1 }) @include(if: false) { nodes { id } } } }" }
                            ]
                        }) { state steps { id status data } }
                    }
                }"#
            }),
        )
        .await;
        assert_eq!(st_2, StatusCode::OK, "BUG-2: {raw_2}");
        assert_eq!(b_2["data"]["gap"]["pipeline"]["state"], "COMPLETED");
        assert_eq!(
            b_2["data"]["gap"]["pipeline"]["steps"][0]["data"],
            json!({})
        );
        assert_eq!(
            b_2["data"]["gap"]["pipeline"]["steps"][1]["data"],
            json!({})
        );
        assert!(
            b_2["extensions"]["gap"]["provenance"].is_null(),
            "BUG-2 prov: {raw_2}"
        );

        // BUG-4a: Mixed `Mutation` combining active `createOrder` + active `gap.runPipeline` fails deterministically before execution (0 calls).
        q_calls.store(0, Ordering::SeqCst);
        m_calls.store(0, Ordering::SeqCst);
        let (st_4a, b_4a, raw_4a) = post_graphql(
            &app,
            "key-operator",
            json!({
                "query": r#"mutation {
                    createOrder(sku: "mixed-direct") { id ok }
                    gap {
                        runPipeline(input: { steps: [{ id: "s0", gapql: "{ orders { id } }" }] }) { state }
                    }
                }"#
            }),
        )
        .await;
        assert_eq!(st_4a, StatusCode::UNPROCESSABLE_ENTITY, "BUG-4a: {raw_4a}");
        assert_eq!(
            b_4a["errors"][0]["extensions"]["code"], "GAP_UNSUPPORTED_FEATURE",
            "BUG-4a: {raw_4a}"
        );
        assert_eq!(
            q_calls.load(Ordering::SeqCst),
            0,
            "BUG-4a q_calls: {raw_4a}"
        );
        assert_eq!(
            m_calls.load(Ordering::SeqCst),
            0,
            "BUG-4a m_calls: {raw_4a}"
        );

        // BUG-4b: Unauthorized caller on mixed `createOrder` + `gap.runPipeline` still gets `403 GAP_FORBIDDEN` (0 calls).
        let (st_4b, b_4b, raw_4b) = post_graphql(
            &app,
            "key-readonly",
            json!({
                "query": r#"mutation {
                    createOrder(sku: "mixed-unauth") { id ok }
                    gap {
                        runPipeline(input: { steps: [{ id: "s0", gapql: "{ orders { id } }" }] }) { state }
                    }
                }"#
            }),
        )
        .await;
        assert_eq!(st_4b, StatusCode::FORBIDDEN, "BUG-4b: {raw_4b}");
        assert_eq!(
            b_4b["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN",
            "BUG-4b: {raw_4b}"
        );
        assert_eq!(q_calls.load(Ordering::SeqCst), 0);
        assert_eq!(m_calls.load(Ordering::SeqCst), 0);

        // BUG-4c: Mixed `Mutation` where `gap.runPipeline` is `@skip(if: true)` executes `createOrder` under `DirectMutation`.
        let (st_4c, b_4c, raw_4c) = post_graphql(
            &app,
            "key-operator",
            json!({
                "query": r#"mutation {
                    createOrder(sku: "direct-only") { id ok }
                    gap @skip(if: true) {
                        runPipeline(input: { steps: [{ id: "s0", gapql: "{ orders { id } }" }] }) { state }
                    }
                }"#
            }),
        )
        .await;
        assert_eq!(st_4c, StatusCode::OK, "BUG-4c: {raw_4c}");
        assert!(
            b_4c["errors"].is_null(),
            "BUG-4c unexpected errors: {raw_4c}"
        );
        assert_eq!(
            m_calls.load(Ordering::SeqCst),
            1,
            "BUG-4c m_calls: {raw_4c}"
        );
        assert_eq!(
            q_calls.load(Ordering::SeqCst),
            0,
            "BUG-4c q_calls: {raw_4c}"
        );
        assert_eq!(
            b_4c["data"]["createOrder"],
            json!({ "id": "mut-1", "ok": true }),
            "BUG-4c: {raw_4c}"
        );

        // BUG-5: `gap.pipeline` step containing `secretOrders @skip(if: $s) { id }` with `$s = true` returns `200 OK` / `COMPLETED`.
        q_calls.store(0, Ordering::SeqCst);
        t2_calls.store(0, Ordering::SeqCst);
        let (st_5, b_5, raw_5) = post_graphql(
            &app,
            "key-operator",
            json!({
                "query": r#"query {
                    gap {
                        pipeline(input: {
                            contextId: "ctx-http-bug5"
                            steps: [
                                {
                                    id: "s0",
                                    gapql: "query($s: Boolean!) { orders { id } secretOrders @skip(if: $s) { id } }",
                                    variables: { s: true }
                                }
                            ]
                        }) { state steps { id status data errors { code message } } }
                    }
                }"#
            }),
        )
        .await;
        assert_eq!(st_5, StatusCode::OK, "BUG-5: {raw_5}");
        assert_eq!(
            b_5["data"]["gap"]["pipeline"]["state"], "COMPLETED",
            "BUG-5: {raw_5}"
        );
        assert_eq!(
            b_5["data"]["gap"]["pipeline"]["steps"][0]["data"],
            json!({ "orders": [{ "id": "ord-1" }] }),
            "BUG-5: {raw_5}"
        );
        assert_eq!(q_calls.load(Ordering::SeqCst), 1);
        assert_eq!(t2_calls.load(Ordering::SeqCst), 0);
    }
}

mod tier5_r18_p2_regressions {
    use std::collections::HashMap;
    use std::fs;
    use std::path::Path;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use axum::Router;
    use axum::body::Body;
    use axum::http::header::{AUTHORIZATION, CONTENT_TYPE};
    use axum::http::{Request, StatusCode};
    use futures_util::stream;
    use gap_core::ids::{BranchUid, TenantId};
    use gap_core::traits::BoxFuture;
    use gap_ngc_sdk::error::json_map_to_prost_struct;
    use gap_ngc_sdk::mock::MockConnector;
    use gap_proto::ngc::v1::{
        Capabilities, Complete, ConnectorDescription, DescribeResponse, Limits, MutateResponse,
        MutationOutcome, OpKind, OperationDescriptor, Protocol as ProtoProtocol, QueryResponse,
        RowSetChunk, SideEffectHint, query_response,
    };
    use gap_sec::audit::receipt::{ReceiptVerifyOptions, verify_execution_receipt_json};
    use gap_sec::crypto::{blake3_hash, hex_encode};
    use gap_server::assemble::{
        BranchBuildError, BranchFactory, BranchRuntime, ServerFile, assemble, wrap_connector,
    };
    use serde_json::{Value, json};
    use tempfile::TempDir;
    use tower::ServiceExt as _;

    fn repo_root() -> std::path::PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .canonicalize()
            .expect("canonical repo root")
    }

    fn setup_policies(dir: &Path, extra_cedar: Option<&str>) -> std::path::PathBuf {
        let dst = dir.join("policies");
        fs::create_dir_all(&dst).unwrap();
        let src = repo_root().join("policies");
        fs::copy(
            src.join("schema.cedarschema"),
            dst.join("schema.cedarschema"),
        )
        .unwrap();
        fs::copy(src.join("default.cedar"), dst.join("01_default.cedar")).unwrap();
        if let Some(extra) = extra_cedar {
            fs::write(dst.join("02_extra.cedar"), extra).unwrap();
        }
        dst
    }

    async fn post_graphql(app: &Router, token: &str, body: Value) -> (StatusCode, Value, String) {
        let req = Request::builder()
            .method("POST")
            .uri("/graphql")
            .header(CONTENT_TYPE, "application/json")
            .header(AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::from(serde_json::to_vec(&body).unwrap()))
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), 4 * 1024 * 1024)
            .await
            .unwrap();
        let raw = String::from_utf8_lossy(&bytes).into_owned();
        let parsed: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, parsed, raw)
    }

    #[derive(Clone)]
    struct R18ShopAndT2Factory {
        q_calls: Arc<AtomicUsize>,
        m_calls: Arc<AtomicUsize>,
        t2_calls: Arc<AtomicUsize>,
    }

    impl BranchFactory for R18ShopAndT2Factory {
        fn build_branch<'a>(
            &'a self,
            _server_file: &'a ServerFile,
            _branch_index: usize,
            branch: &'a gap_core::config::BranchSpec,
            _branch_uid: BranchUid,
        ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
            let bid = branch.id.as_str().to_owned();
            let q_calls = Arc::clone(&self.q_calls);
            let m_calls = Arc::clone(&self.m_calls);
            let t2_calls = Arc::clone(&self.t2_calls);
            Box::pin(async move {
                if bid == "shop" {
                    let sdl = r#"
type Order { id: ID! sku: String! }
type MutOut { id: ID! ok: Boolean! }
type Query {
    orders(first: Int): [Order!]!
}
type Mutation {
    createOrder(sku: String!): MutOut! @sideEffect(level: REVERSIBLE) @compensate(with: "cancelOrder")
    cancelOrder(compensationToken: String): Boolean! @sideEffect(level: NONE)
    reserveItem(sku: String!): MutOut! @sideEffect(level: REVERSIBLE) @compensate(with: "voidReserve")
    voidReserve(compensationToken: String): Boolean! @sideEffect(level: NONE)
    chargeCard(amount: Int!): MutOut! @sideEffect(level: IRREVERSIBLE) @compensate(with: "refundCard")
    refundCard(compensationToken: String): Boolean! @sideEffect(level: NONE)
}
"#;
                    let mk_op = |name: &str, kind: OpKind, se: SideEffectHint, comp: &str| {
                        OperationDescriptor {
                            name: name.to_owned(),
                            kind: kind as i32,
                            description: name.to_owned(),
                            side_effect_hint: se as i32,
                            idempotent_hint: true,
                            supports_dry_run: kind == OpKind::Mutation,
                            compensation_operation: comp.to_owned(),
                            cost_weight: 1,
                            annotations: HashMap::new(),
                            ..OperationDescriptor::default()
                        }
                    };
                    let desc = ConnectorDescription {
                        connector_id: bid.clone(),
                        connector_version: "1.0.0".to_owned(),
                        ngc_version: "gap/0.1".to_owned(),
                        protocol: ProtoProtocol::Grpc as i32,
                        spec_hash: "81".repeat(32),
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
                            mk_op("orders", OpKind::Query, SideEffectHint::SeNone, ""),
                            mk_op(
                                "createOrder",
                                OpKind::Mutation,
                                SideEffectHint::SeReversible,
                                "cancelOrder",
                            ),
                            mk_op("cancelOrder", OpKind::Mutation, SideEffectHint::SeNone, ""),
                            mk_op(
                                "reserveItem",
                                OpKind::Mutation,
                                SideEffectHint::SeReversible,
                                "voidReserve",
                            ),
                            mk_op("voidReserve", OpKind::Mutation, SideEffectHint::SeNone, ""),
                            mk_op(
                                "chargeCard",
                                OpKind::Mutation,
                                SideEffectHint::SeIrreversible,
                                "refundCard",
                            ),
                            mk_op("refundCard", OpKind::Mutation, SideEffectHint::SeNone, ""),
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
                        .on_query(move |_, _| {
                            q_calls.fetch_add(1, Ordering::SeqCst);
                            let rows = vec![json_map_to_prost_struct(
                                json!({ "id": "ord-1", "sku": "sku-1" })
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
                            let n = m_calls.fetch_add(1, Ordering::SeqCst) + 1;
                            let res = json!({ "id": format!("mut-{n}"), "ok": true });
                            Ok(MutateResponse {
                                outcome: MutationOutcome::OutcomeApplied as i32,
                                was_replayed: false,
                                result: Some(json_map_to_prost_struct(res.as_object().unwrap())),
                                dry_run_report: None,
                                compensation_token: format!("tok-{n}"),
                                error: None,
                            })
                        });
                    wrap_connector(&branch.id, conn).await
                } else {
                    let sdl = r#"
type SecretOrder { id: ID! note: String! }
type Query {
    secretOrders: [SecretOrder!]! @auth(policy: "secret")
}
"#;
                    let desc = ConnectorDescription {
                        connector_id: bid.clone(),
                        connector_version: "1.0.0".to_owned(),
                        ngc_version: "gap/0.1".to_owned(),
                        protocol: ProtoProtocol::Grpc as i32,
                        spec_hash: "82".repeat(32),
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
                            let rows = vec![json_map_to_prost_struct(
                                json!({ "id": "sec-1", "note": "untrusted" })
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

    async fn build_r18_gateway(
        dir: &TempDir,
        sync_read_receipts: bool,
    ) -> (
        gap_server::assemble::Assembled,
        Router,
        Arc<AtomicUsize>,
        Arc<AtomicUsize>,
        Arc<AtomicUsize>,
    ) {
        let openapi_path = dir.path().join("shop.openapi.json");
        fs::write(
            &openapi_path,
            serde_json::to_vec(&json!({
                "openapi": "3.0.3",
                "info": { "title": "R18 Shop", "version": "1.0.0" },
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
@id("forbid-readonly-create-order")
forbid (
    principal == Principal::"readonly",
    action == Action::"Mutate",
    resource == Operation::"shop.createOrder"
);
"#,
            ),
        );
        let sqlite_path = dir.path().join("state/gap.db");
        let hash_op = hex_encode(&blake3_hash(b"key-operator"));
        let hash_ro = hex_encode(&blake3_hash(b"key-readonly"));
        let hash_ap = hex_encode(&blake3_hash(b"key-approver"));
        let toml = format!(
            r#"
profile = "dev"
[gateway]
default_tenant = "acme"
[storage]
sqlite_path = "{}"
[audit]
sync_read_receipts = {sync_read_receipts}
[auth]
allow_anonymous = false
[security]
policy_dir = "{}"
[[api_keys]]
id = "operator"
key_hash = "{hash_op}"
tenant = "acme"
scopes = ["read:all", "mutate:run", "tasks:write"]
[[api_keys]]
id = "readonly"
key_hash = "{hash_ro}"
tenant = "acme"
scopes = ["read:all"]
[[api_keys]]
id = "approver"
key_hash = "{hash_ap}"
tenant = "acme"
scopes = ["read:all", "mutate:run", "approve:decide"]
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
        let m_calls = Arc::new(AtomicUsize::new(0));
        let t2_calls = Arc::new(AtomicUsize::new(0));
        let assembled = assemble(
            &sf,
            &R18ShopAndT2Factory {
                q_calls: Arc::clone(&q_calls),
                m_calls: Arc::clone(&m_calls),
                t2_calls: Arc::clone(&t2_calls),
            },
        )
        .await
        .unwrap();
        let app = gap_transport::router(Arc::clone(&assembled.app_state));
        (assembled, app, q_calls, m_calls, t2_calls)
    }

    // spec: REC-001, REC-006, REC-007, FLOW-001
    #[tokio::test]
    async fn r18_p2_bug1_mixed_query_pipeline_receipt_and_provenance_sync_and_async() {
        let mixed_query = json!({
            "query": r#"query {
                secretOrders { id }
                gap {
                    pipeline(input: {
                        steps: [{ id: "s0", gapql: "{ orders { id } }" }]
                    }) { state steps { id status data } }
                }
            }"#,
            "extensions": { "gap": { "features": ["executionReceipt"] } }
        });

        // 1. Sync read receipt mode (`sync_read_receipts = true`): signed VC + provenance must include both `shop.orders` and `untrusted.secretOrders`.
        let dir_sync = TempDir::new().unwrap();
        let (asm_sync, app_sync, q_sync, _, t2_sync) = build_r18_gateway(&dir_sync, true).await;
        let (st_sync, body_sync, raw_sync) =
            post_graphql(&app_sync, "key-operator", mixed_query.clone()).await;
        assert_eq!(st_sync, StatusCode::OK, "sync mixed query: {raw_sync}");
        assert_eq!(q_sync.load(Ordering::SeqCst), 1);
        assert_eq!(t2_sync.load(Ordering::SeqCst), 1);
        assert_eq!(
            body_sync["data"]["secretOrders"],
            json!([{ "id": "sec-1" }])
        );
        assert_eq!(
            body_sync["data"]["gap"]["pipeline"]["state"], "COMPLETED",
            "{raw_sync}"
        );

        let prov_sync = body_sync["extensions"]["gap"]["provenance"]
            .as_array()
            .expect("provenance array");
        assert!(
            prov_sync.iter().any(|p| {
                p["branch"] == "shop"
                    && p["operation"] == "shop.orders"
                    && p["stepId"] == "s0"
                    && p["trust"] == "T0"
            }),
            "provenance must include shop.orders: {raw_sync}"
        );
        assert!(
            prov_sync.iter().any(|p| {
                p["branch"] == "untrusted"
                    && p["operation"] == "untrusted.secretOrders"
                    && p["trust"] == "T2"
            }),
            "provenance must include untrusted.secretOrders: {raw_sync}"
        );

        let rcp_sync = &body_sync["extensions"]["gap"]["receipt"];
        assert!(rcp_sync.is_object(), "expected sync receipt: {raw_sync}");
        let vk_sync = asm_sync
            .app_state
            .receipt_config
            .signing_key
            .as_ref()
            .unwrap()
            .verifying_key()
            .unwrap();
        let verified_sync = verify_execution_receipt_json(
            &serde_json::to_string(rcp_sync).unwrap(),
            &vk_sync,
            &ReceiptVerifyOptions::default(),
        )
        .expect("sync mixed query receipt must verify");
        let cs_sync = &verified_sync.receipt.credential_subject;
        assert!(
            cs_sync
                .branches
                .iter()
                .any(|b| b.branch_id == "shop" && b.operation_id == "shop.orders"),
            "sync receipt missing shop.orders: {rcp_sync}"
        );
        assert!(
            cs_sync.branches.iter().any(|b| {
                b.branch_id == "untrusted"
                    && b.operation_id == "untrusted.secretOrders"
                    && b.trust_tier == "T2"
            }),
            "sync receipt missing untrusted.secretOrders: {rcp_sync}"
        );
        let ts_sync = cs_sync.taint_summary.expect("taintSummary");
        assert!(
            ts_sync.untrusted_input,
            "expected untrustedInput=true: {rcp_sync}"
        );
        assert!(
            ts_sync.sensitive_access,
            "expected sensitiveAccess=true: {rcp_sync}"
        );
        assert!(
            !ts_sync.side_effect,
            "expected sideEffect=false: {rcp_sync}"
        );

        // 2. Async batched read receipt mode (`sync_read_receipts = false`): resolved VC must include both branches + taint flags.
        let dir_async = TempDir::new().unwrap();
        let (asm_async, app_async, _, _, _) = build_r18_gateway(&dir_async, false).await;
        let (st_async, body_async, raw_async) =
            post_graphql(&app_async, "key-operator", mixed_query).await;
        assert_eq!(st_async, StatusCode::OK, "async mixed query: {raw_async}");
        let pending = &body_async["extensions"]["gap"]["receipt"];
        assert_eq!(pending["receiptStatus"], "PENDING", "{raw_async}");
        let receipt_id = pending["receiptId"].as_str().expect("receiptId");
        let seq = asm_async
            .app_state
            .audit_sequencer
            .as_ref()
            .expect("audit_sequencer");
        let tenant = TenantId::new("acme").unwrap();
        let resolved = seq
            .get_async_receipt(&tenant, receipt_id)
            .await
            .expect("get_async_receipt")
            .expect("resolved async VC");
        let vk_async = asm_async
            .app_state
            .receipt_config
            .signing_key
            .as_ref()
            .unwrap()
            .verifying_key()
            .unwrap();
        let verified_async = verify_execution_receipt_json(
            &serde_json::to_string(&resolved).unwrap(),
            &vk_async,
            &ReceiptVerifyOptions::default(),
        )
        .expect("async mixed query receipt must verify");
        let cs_async = &verified_async.receipt.credential_subject;
        assert!(
            cs_async
                .branches
                .iter()
                .any(|b| b.branch_id == "shop" && b.operation_id == "shop.orders"),
            "async receipt missing shop.orders: {resolved}"
        );
        assert!(
            cs_async.branches.iter().any(|b| {
                b.branch_id == "untrusted"
                    && b.operation_id == "untrusted.secretOrders"
                    && b.trust_tier == "T2"
            }),
            "async receipt missing untrusted.secretOrders: {resolved}"
        );
        let ts_async = cs_async.taint_summary.expect("async taintSummary");
        assert!(ts_async.untrusted_input);
        assert!(ts_async.sensitive_access);
        assert!(!ts_async.side_effect);
    }

    // spec: GQL-002, GQL-010, FLOW-007, FLOW-008, SEC-021, RUN-070
    #[tokio::test]
    async fn r18_p2_bug2_submit_task_respects_skip_and_include_directives() {
        let dir = TempDir::new().unwrap();
        let (_asm, app, _q_calls, m_calls, t2_calls) = build_r18_gateway(&dir, true).await;

        // Probe 3A: `@skip(if: true)` and `@include(if: $inc)` (`false`) on IRREVERSIBLE `chargeCard`
        // must NOT trigger `INPUT_REQUIRED` or emit `shop.chargeCard` provenance.
        let (st_3a, b_3a, raw_3a) = post_graphql(
            &app,
            "key-operator",
            json!({
                "query": r#"mutation {
                    gap {
                        submitTask(input: {
                            strategy: SINGLE
                            steps: [{
                                id: "t0"
                                gapql: "mutation { chargeCard(amount: 10) @skip(if: true) { id ok } }"
                            }]
                        }) {
                            id
                            state
                            pendingApproval { id action sideEffect }
                        }
                    }
                }"#
            }),
        )
        .await;
        assert_eq!(st_3a, StatusCode::OK, "Probe 3A literal skip: {raw_3a}");
        assert_eq!(
            m_calls.load(Ordering::SeqCst),
            0,
            "Probe 3A m_calls: {raw_3a}"
        );
        assert_eq!(
            b_3a["data"]["gap"]["submitTask"]["state"], "COMPLETED",
            "Probe 3A must complete without false INPUT_REQUIRED: {raw_3a}"
        );
        assert!(
            b_3a["data"]["gap"]["submitTask"]["pendingApproval"].is_null(),
            "Probe 3A must not have pendingApproval: {raw_3a}"
        );
        assert!(
            b_3a["extensions"]["gap"]["provenance"].is_null(),
            "Probe 3A must not emit skipped chargeCard provenance: {raw_3a}"
        );

        let (st_3a_var, b_3a_var, raw_3a_var) = post_graphql(
            &app,
            "key-operator",
            json!({
                "query": r#"mutation($inc: Boolean!) {
                    gap {
                        submitTask(input: {
                            strategy: SINGLE
                            steps: [{
                                id: "t0"
                                gapql: "mutation($inc: Boolean!) { chargeCard(amount: 10) @include(if: $inc) { id ok } }"
                                variables: { inc: $inc }
                            }]
                        }) {
                            id
                            state
                            pendingApproval { id action sideEffect }
                        }
                    }
                }"#,
                "variables": { "inc": false }
            }),
        )
        .await;
        assert_eq!(
            st_3a_var,
            StatusCode::OK,
            "Probe 3A var include: {raw_3a_var}"
        );
        assert_eq!(m_calls.load(Ordering::SeqCst), 0);
        assert_eq!(
            b_3a_var["data"]["gap"]["submitTask"]["state"], "COMPLETED",
            "Probe 3A var include must complete without false INPUT_REQUIRED: {raw_3a_var}"
        );

        // Probe 3B: `@skip(if: $skipOrder)` `createOrder` + active `reserveItem` must NOT fail
        // `FLOW-007` multi-mutation validation; only `reserveItem` executes.
        m_calls.store(0, Ordering::SeqCst);
        let (st_3b, b_3b, raw_3b) = post_graphql(
            &app,
            "key-operator",
            json!({
                "query": r#"mutation($skipOrder: Boolean!) {
                    gap {
                        submitTask(input: {
                            strategy: SINGLE
                            steps: [{
                                id: "t0"
                                gapql: "mutation($skipOrder: Boolean!) { createOrder(sku: \"a\") @skip(if: $skipOrder) { id } reserveItem(sku: \"b\") { id ok } }"
                                variables: { skipOrder: $skipOrder }
                            }]
                        }) {
                            id
                            state
                            pendingApproval { id action sideEffect }
                        }
                    }
                }"#,
                "variables": { "skipOrder": true }
            }),
        )
        .await;
        assert_eq!(st_3b, StatusCode::OK, "Probe 3B: {raw_3b}");
        assert!(
            b_3b["errors"].is_null(),
            "Probe 3B unexpected errors: {raw_3b}"
        );
        assert_eq!(
            b_3b["data"]["gap"]["submitTask"]["state"], "COMPLETED",
            "Probe 3B state: {raw_3b}"
        );
        assert_eq!(
            m_calls.load(Ordering::SeqCst),
            1,
            "Probe 3B m_calls: {raw_3b}"
        );
        let prov_3b = b_3b["extensions"]["gap"]["provenance"]
            .as_array()
            .expect("Probe 3B provenance");
        assert!(
            prov_3b.iter().any(|p| p["operation"] == "shop.reserveItem"),
            "Probe 3B provenance missing shop.reserveItem: {raw_3b}"
        );
        assert!(
            !prov_3b.iter().any(|p| p["operation"] == "shop.createOrder"),
            "Probe 3B provenance must exclude skipped shop.createOrder: {raw_3b}"
        );

        // Probe 3C: DAG with `s0: secretOrders @skip(if: $s)` -> `s1: createOrder` (T0 REVERSIBLE)
        // must execute `createOrder` cleanly with 0 T2 calls, no false T2 provenance, and no false INPUT_REQUIRED.
        m_calls.store(0, Ordering::SeqCst);
        t2_calls.store(0, Ordering::SeqCst);
        let (st_3c, b_3c, raw_3c) = post_graphql(
            &app,
            "key-operator",
            json!({
                "query": r#"mutation($s: Boolean!) {
                    gap {
                        submitTask(input: {
                            strategy: DAG
                            contextId: "ctx-r18-probe3c"
                            steps: [
                                {
                                    id: "s0"
                                    gapql: "query($s: Boolean!) { secretOrders @skip(if: $s) { id note } }"
                                    variables: { s: $s }
                                }
                                {
                                    id: "s1"
                                    dependsOn: ["s0"]
                                    gapql: "mutation { createOrder(sku: \"x\") { id ok } }"
                                }
                            ]
                        }) { id state }
                    }
                }"#,
                "variables": { "s": true }
            }),
        )
        .await;
        assert_eq!(st_3c, StatusCode::OK, "Probe 3C submit: {raw_3c}");
        let task_id = b_3c["data"]["gap"]["submitTask"]["id"]
            .as_str()
            .expect("task id")
            .to_owned();
        let mut final_body = Value::Null;
        let mut final_raw = String::new();
        for _ in 0..50 {
            let (st_poll, body_poll, raw_poll) = post_graphql(
                &app,
                "key-operator",
                json!({
                    "query": format!(
                        r#"query {{ gap {{ task(id: "{task_id}") {{ id state pendingApproval {{ id action sideEffect }} }} }} }}"#
                    )
                }),
            )
            .await;
            assert_eq!(st_poll, StatusCode::OK, "Probe 3C poll: {raw_poll}");
            let done = !matches!(
                body_poll["data"]["gap"]["task"]["state"]
                    .as_str()
                    .unwrap_or(""),
                "SUBMITTED" | "WORKING"
            );
            final_body = body_poll;
            final_raw = raw_poll;
            if done {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(
            final_body["data"]["gap"]["task"]["state"], "COMPLETED",
            "Probe 3C must complete without false T2 taint/INPUT_REQUIRED: {final_raw}"
        );
        assert_eq!(
            t2_calls.load(Ordering::SeqCst),
            0,
            "Probe 3C t2_calls: {final_raw}"
        );
        assert_eq!(
            m_calls.load(Ordering::SeqCst),
            1,
            "Probe 3C m_calls: {final_raw}"
        );
        let prov_3c = final_body["extensions"]["gap"]["provenance"]
            .as_array()
            .expect("Probe 3C provenance");
        assert!(
            prov_3c.iter().any(|p| p["operation"] == "shop.createOrder"),
            "Probe 3C provenance missing shop.createOrder: {final_raw}"
        );
        assert!(
            !prov_3c
                .iter()
                .any(|p| p["operation"] == "untrusted.secretOrders"),
            "Probe 3C provenance must not contain skipped untrusted.secretOrders: {final_raw}"
        );
    }

    // spec: GQL-002, FLOW-007, RUN-070
    #[tokio::test]
    async fn r18_p2_bug3_builtin_mixed_mutation_rejected_upfront_and_skip_delegated() {
        let dir = TempDir::new().unwrap();
        let (_asm, app, q_calls, m_calls, t2_calls) = build_r18_gateway(&dir, true).await;

        // 1. Mixed `Mutation` with active `createOrder` + active `gap.submitTask` (both field orders)
        // must fail upfront with `422 GAP_UNSUPPORTED_FEATURE` and 0 executions / 0 tasks created.
        for query in [
            r#"mutation {
                createOrder(sku: "mixed-sub-1") { id ok }
                gap { submitTask(input: { strategy: DAG, steps: [{ id: "t0", gapql: "{ secretOrders { id } }" }] }) { id state } }
            }"#,
            r#"mutation {
                gap { submitTask(input: { strategy: DAG, steps: [{ id: "t0", gapql: "{ secretOrders { id } }" }] }) { id state } }
                createOrder(sku: "mixed-sub-2") { id ok }
            }"#,
        ] {
            let (st, b, raw) = post_graphql(&app, "key-operator", json!({ "query": query })).await;
            assert_eq!(
                st,
                StatusCode::UNPROCESSABLE_ENTITY,
                "mixed submitTask: {raw}"
            );
            assert_eq!(
                b["errors"][0]["extensions"]["code"], "GAP_UNSUPPORTED_FEATURE",
                "mixed submitTask: {raw}"
            );
            assert_eq!(q_calls.load(Ordering::SeqCst), 0);
            assert_eq!(m_calls.load(Ordering::SeqCst), 0);
            assert_eq!(t2_calls.load(Ordering::SeqCst), 0);
        }

        // Verify no tasks were created in background and `createOrder` was NOT tainted.
        let (st_tasks, b_tasks, raw_tasks) = post_graphql(
            &app,
            "key-operator",
            json!({ "query": "{ gap { tasks { nodes { id } } } }" }),
        )
        .await;
        assert_eq!(st_tasks, StatusCode::OK, "{raw_tasks}");
        assert_eq!(
            b_tasks["data"]["gap"]["tasks"]["nodes"]
                .as_array()
                .map(Vec::len),
            Some(0),
            "rejected mixed submitTask must not persist any task: {raw_tasks}"
        );

        // 2. Mixed `Mutation` with `gap.cancelTask` (`operator`) and `gap.decideApproval` (`approver`)
        // also fail upfront (`422 GAP_UNSUPPORTED_FEATURE`).
        for (token, query) in [
            (
                "key-operator",
                r#"mutation {
                    createOrder(sku: "mixed-cancel") { id ok }
                    gap { cancelTask(id: "018bcfe5-6c00-7000-8000-000000000001", reason: "x") { id state } }
                }"#,
            ),
            (
                "key-approver",
                r#"mutation {
                    createOrder(sku: "mixed-decide") { id ok }
                    gap { decideApproval(taskId: "018bcfe5-6c00-7000-8000-000000000001", approvalId: "018bcfe5-6c00-7000-8000-000000000002", decision: APPROVE) { id state } }
                }"#,
            ),
        ] {
            let (st, b, raw) = post_graphql(&app, token, json!({ "query": query })).await;
            assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "mixed builtin: {raw}");
            assert_eq!(
                b["errors"][0]["extensions"]["code"], "GAP_UNSUPPORTED_FEATURE",
                "mixed builtin: {raw}"
            );
            assert_eq!(m_calls.load(Ordering::SeqCst), 0);
        }

        // 3. Unauthorized caller (`readonly`) on mixed `createOrder` + `gap.submitTask` gets `403 GAP_FORBIDDEN` (0 calls).
        let (st_ro, b_ro, raw_ro) = post_graphql(
            &app,
            "key-readonly",
            json!({
                "query": r#"mutation {
                    createOrder(sku: "mixed-unauth") { id ok }
                    gap { submitTask(input: { strategy: SINGLE, steps: [{ id: "t0", gapql: "{ orders { id } }" }] }) { id state } }
                }"#
            }),
        )
        .await;
        assert_eq!(st_ro, StatusCode::FORBIDDEN, "mixed readonly: {raw_ro}");
        assert_eq!(
            b_ro["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN",
            "mixed readonly: {raw_ro}"
        );
        assert_eq!(m_calls.load(Ordering::SeqCst), 0);

        // 4. `createOrder` + `gap { submitTask(...) @skip(if: true) { id state } }` delegates cleanly to `DirectMutation`.
        let (st_skip_sub, b_skip_sub, raw_skip_sub) = post_graphql(
            &app,
            "key-operator",
            json!({
                "query": r#"mutation {
                    createOrder(sku: "mixed-skip-sub") { id ok }
                    gap {
                        submitTask(input: { strategy: SINGLE, steps: [{ id: "t0", gapql: "{ orders { id } }" }] }) @skip(if: true) { id state }
                    }
                }"#
            }),
        )
        .await;
        assert_eq!(
            st_skip_sub,
            StatusCode::OK,
            "skip submitTask subfield: {raw_skip_sub}"
        );
        assert!(
            b_skip_sub["errors"].is_null(),
            "unexpected errors on skip submitTask subfield: {raw_skip_sub}"
        );
        assert_eq!(m_calls.load(Ordering::SeqCst), 1, "{raw_skip_sub}");
        assert_eq!(
            b_skip_sub["data"]["createOrder"],
            json!({ "id": "mut-1", "ok": true }),
            "{raw_skip_sub}"
        );

        // 5. `createOrder` + `gap @skip(if: true) { submitTask(...) { id state } }` also executes `createOrder`.
        let (st_skip_gap, b_skip_gap, raw_skip_gap) = post_graphql(
            &app,
            "key-operator",
            json!({
                "query": r#"mutation {
                    createOrder(sku: "mixed-skip-gap") { id ok }
                    gap @skip(if: true) {
                        submitTask(input: { strategy: SINGLE, steps: [{ id: "t0", gapql: "{ orders { id } }" }] }) { id state }
                    }
                }"#
            }),
        )
        .await;
        assert_eq!(
            st_skip_gap,
            StatusCode::OK,
            "skip gap field: {raw_skip_gap}"
        );
        assert!(
            b_skip_gap["errors"].is_null(),
            "unexpected errors on skip gap field: {raw_skip_gap}"
        );
        assert_eq!(m_calls.load(Ordering::SeqCst), 2, "{raw_skip_gap}");
        assert_eq!(
            b_skip_gap["data"]["createOrder"],
            json!({ "id": "mut-2", "ok": true }),
            "{raw_skip_gap}"
        );
    }

    // spec: REC-001, REC-006, REC-007, CMP-028, SEC-083
    #[tokio::test]
    async fn r19_p2_bug1_mixed_query_builtin_tasks_and_task_receipt_and_provenance() {
        // 1. Sync read receipt mode (`sync_read_receipts = true`):
        let dir = TempDir::new().unwrap();
        let (asm, app, _q_calls, _m_calls, t2_calls) = build_r18_gateway(&dir, true).await;
        let vk = asm
            .app_state
            .receipt_config
            .signing_key
            .as_ref()
            .unwrap()
            .verifying_key()
            .unwrap();

        // Create a completed T0 task (`shop.orders`) and an `INPUT_REQUIRED` task (`shop.chargeCard`).
        let (st_t0, b_t0, raw_t0) = post_graphql(
            &app,
            "key-operator",
            json!({
                "query": r#"mutation {
                    gap {
                        submitTask(input: {
                            strategy: SINGLE
                            steps: [{ id: "s0", gapql: "{ orders { id } }" }]
                        }) { id state }
                    }
                }"#
            }),
        )
        .await;
        assert_eq!(st_t0, StatusCode::OK, "t0 submit: {raw_t0}");
        assert_eq!(b_t0["data"]["gap"]["submitTask"]["state"], "COMPLETED");
        let completed_tid = b_t0["data"]["gap"]["submitTask"]["id"]
            .as_str()
            .expect("completed_tid")
            .to_owned();

        let (st_ir, b_ir, raw_ir) = post_graphql(
            &app,
            "key-operator",
            json!({
                "query": r#"mutation {
                    gap {
                        submitTask(input: {
                            strategy: SINGLE
                            steps: [{ id: "s0", gapql: "mutation { chargeCard(amount: 10) { id ok } }" }]
                        }) { id state }
                    }
                }"#
            }),
        )
        .await;
        assert_eq!(st_ir, StatusCode::OK, "ir submit: {raw_ir}");
        assert_eq!(b_ir["data"]["gap"]["submitTask"]["state"], "INPUT_REQUIRED");
        let input_req_tid = b_ir["data"]["gap"]["submitTask"]["id"]
            .as_str()
            .expect("input_req_tid")
            .to_owned();

        // PROBE_A1: Mixed `secretOrders` (T2) + `gap.tasks` must include `untrusted.secretOrders` in provenance & receipt.
        let (st_a1, b_a1, raw_a1) = post_graphql(
            &app,
            "key-operator",
            json!({
                "query": r#"query {
                    secretOrders { id }
                    gap { tasks { nodes { id } } }
                }"#,
                "extensions": { "gap": { "features": ["executionReceipt"] } }
            }),
        )
        .await;
        assert_eq!(st_a1, StatusCode::OK, "PROBE_A1: {raw_a1}");
        assert_eq!(t2_calls.load(Ordering::SeqCst), 1);
        assert_eq!(b_a1["data"]["secretOrders"], json!([{ "id": "sec-1" }]));
        let prov_a1 = b_a1["extensions"]["gap"]["provenance"]
            .as_array()
            .expect("PROBE_A1 provenance");
        assert!(
            prov_a1
                .iter()
                .any(|p| p["operation"] == "untrusted.secretOrders" && p["trust"] == "T2"),
            "PROBE_A1 provenance must include untrusted.secretOrders: {raw_a1}"
        );
        let rcp_a1 = &b_a1["extensions"]["gap"]["receipt"];
        let ver_a1 = verify_execution_receipt_json(
            &serde_json::to_string(rcp_a1).unwrap(),
            &vk,
            &ReceiptVerifyOptions::default(),
        )
        .expect("PROBE_A1 receipt must verify");
        assert!(
            ver_a1
                .receipt
                .credential_subject
                .branches
                .iter()
                .any(|b| b.operation_id == "untrusted.secretOrders" && b.trust_tier == "T2"),
            "PROBE_A1 receipt missing T2 branch: {rcp_a1}"
        );
        let ts_a1 = ver_a1
            .receipt
            .credential_subject
            .taint_summary
            .expect("PROBE_A1 taintSummary");
        assert!(ts_a1.untrusted_input, "PROBE_A1 untrustedInput: {rcp_a1}");
        assert!(ts_a1.sensitive_access, "PROBE_A1 sensitiveAccess: {rcp_a1}");

        // PROBE_A2: Mixed `secretOrders` (T2) + `gap.task(id: completed_T0)` must NOT let polled T0 receipt shadow T2 branch/taint.
        let (st_a2, b_a2, raw_a2) = post_graphql(
            &app,
            "key-operator",
            json!({
                "query": format!(r#"query {{
                    secretOrders {{ id }}
                    gap {{ task(id: "{completed_tid}") {{ id state }} }}
                }}"#),
                "extensions": { "gap": { "features": ["executionReceipt"] } }
            }),
        )
        .await;
        assert_eq!(st_a2, StatusCode::OK, "PROBE_A2: {raw_a2}");
        assert_eq!(b_a2["data"]["secretOrders"], json!([{ "id": "sec-1" }]));
        assert_eq!(b_a2["data"]["gap"]["task"]["state"], "COMPLETED");
        let prov_a2 = b_a2["extensions"]["gap"]["provenance"]
            .as_array()
            .expect("PROBE_A2 provenance");
        assert!(
            prov_a2
                .iter()
                .any(|p| p["operation"] == "untrusted.secretOrders" && p["trust"] == "T2"),
            "PROBE_A2 provenance must include untrusted.secretOrders: {raw_a2}"
        );
        let rcp_a2 = &b_a2["extensions"]["gap"]["receipt"];
        let ver_a2 = verify_execution_receipt_json(
            &serde_json::to_string(rcp_a2).unwrap(),
            &vk,
            &ReceiptVerifyOptions::default(),
        )
        .expect("PROBE_A2 receipt must verify");
        let cs_a2 = &ver_a2.receipt.credential_subject;
        assert!(
            cs_a2
                .branches
                .iter()
                .any(|b| b.operation_id == "untrusted.secretOrders" && b.trust_tier == "T2"),
            "PROBE_A2 receipt missing untrusted.secretOrders: {rcp_a2}"
        );
        assert!(
            cs_a2
                .branches
                .iter()
                .any(|b| b.operation_id == "shop.orders" && b.trust_tier == "T0"),
            "PROBE_A2 receipt missing shop.orders: {rcp_a2}"
        );
        let ts_a2 = cs_a2.taint_summary.expect("PROBE_A2 taintSummary");
        assert!(ts_a2.untrusted_input, "PROBE_A2 untrustedInput: {rcp_a2}");
        assert!(ts_a2.sensitive_access, "PROBE_A2 sensitiveAccess: {rcp_a2}");
        assert!(!ts_a2.side_effect, "PROBE_A2 sideEffect: {rcp_a2}");

        // PROBE_A3: Mixed `secretOrders` (T2) + `gap.task(id: INPUT_REQUIRED)` with `sync_read_receipts = true`
        // must NOT return `PendingReceipt`; it must emit a sync signed W3C VC with T2 provenance & taint.
        let (st_a3, b_a3, raw_a3) = post_graphql(
            &app,
            "key-operator",
            json!({
                "query": format!(r#"query {{
                    secretOrders {{ id }}
                    gap {{ task(id: "{input_req_tid}") {{ id state }} }}
                }}"#),
                "extensions": { "gap": { "features": ["executionReceipt"] } }
            }),
        )
        .await;
        assert_eq!(st_a3, StatusCode::OK, "PROBE_A3: {raw_a3}");
        assert_eq!(b_a3["data"]["secretOrders"], json!([{ "id": "sec-1" }]));
        assert_eq!(b_a3["data"]["gap"]["task"]["state"], "INPUT_REQUIRED");
        let prov_a3 = b_a3["extensions"]["gap"]["provenance"]
            .as_array()
            .expect("PROBE_A3 provenance");
        assert!(
            prov_a3
                .iter()
                .any(|p| p["operation"] == "untrusted.secretOrders" && p["trust"] == "T2"),
            "PROBE_A3 provenance missing untrusted.secretOrders: {raw_a3}"
        );
        let rcp_a3 = &b_a3["extensions"]["gap"]["receipt"];
        assert!(
            rcp_a3.get("receiptStatus").is_none(),
            "PROBE_A3 must not emit PendingReceipt when sync_read_receipts=true: {rcp_a3}"
        );
        let ver_a3 = verify_execution_receipt_json(
            &serde_json::to_string(rcp_a3).unwrap(),
            &vk,
            &ReceiptVerifyOptions::default(),
        )
        .expect("PROBE_A3 sync receipt must verify");
        assert!(
            ver_a3
                .receipt
                .credential_subject
                .branches
                .iter()
                .any(|b| b.operation_id == "untrusted.secretOrders" && b.trust_tier == "T2"),
            "PROBE_A3 receipt missing untrusted.secretOrders: {rcp_a3}"
        );
        let ts_a3 = ver_a3
            .receipt
            .credential_subject
            .taint_summary
            .expect("PROBE_A3 taintSummary");
        assert!(ts_a3.untrusted_input, "PROBE_A3 untrustedInput: {rcp_a3}");
        assert!(ts_a3.sensitive_access, "PROBE_A3 sensitiveAccess: {rcp_a3}");
    }

    struct R19ShopAndT2Factory {
        q_calls: Arc<AtomicUsize>,
        m_calls: Arc<AtomicUsize>,
        comp_calls: Arc<AtomicUsize>,
        t2_calls: Arc<AtomicUsize>,
    }

    impl BranchFactory for R19ShopAndT2Factory {
        fn build_branch<'a>(
            &'a self,
            _server_file: &'a ServerFile,
            _branch_index: usize,
            branch: &'a gap_core::config::BranchSpec,
            _branch_uid: BranchUid,
        ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
            let bid = branch.id.as_str().to_owned();
            let q_calls = Arc::clone(&self.q_calls);
            let m_calls = Arc::clone(&self.m_calls);
            let comp_calls = Arc::clone(&self.comp_calls);
            let t2_calls = Arc::clone(&self.t2_calls);
            Box::pin(async move {
                if bid == "shop" {
                    let sdl = r#"
type FlagOut { ok: Boolean! }
type Order { id: ID! sku: String! }
type MutOut { id: ID! ok: Boolean! }
type Query {
    getFlag: FlagOut!
    getFlagFalse: FlagOut!
    orders(first: Int): [Order!]!
    failStep: Boolean!
}
type Mutation {
    createOrder(sku: String!): MutOut! @sideEffect(level: REVERSIBLE) @compensate(with: "cancelOrder")
    cancelOrder(compensationToken: String): Boolean! @sideEffect(level: NONE)
    reserveItem(sku: String!): MutOut! @sideEffect(level: REVERSIBLE) @compensate(with: "voidReserve")
    voidReserve(compensationToken: String): Boolean! @sideEffect(level: NONE)
    uncompMut(x: String!): MutOut! @sideEffect(level: REVERSIBLE)
}
"#;
                    let mk_op = |name: &str, kind: OpKind, se: SideEffectHint, comp: &str| {
                        OperationDescriptor {
                            name: name.to_owned(),
                            kind: kind as i32,
                            description: name.to_owned(),
                            side_effect_hint: se as i32,
                            idempotent_hint: true,
                            supports_dry_run: kind == OpKind::Mutation,
                            compensation_operation: comp.to_owned(),
                            cost_weight: 1,
                            annotations: HashMap::new(),
                            ..OperationDescriptor::default()
                        }
                    };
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
                            mk_op("getFlag", OpKind::Query, SideEffectHint::SeNone, ""),
                            mk_op("getFlagFalse", OpKind::Query, SideEffectHint::SeNone, ""),
                            mk_op("orders", OpKind::Query, SideEffectHint::SeNone, ""),
                            mk_op("failStep", OpKind::Query, SideEffectHint::SeNone, ""),
                            mk_op(
                                "createOrder",
                                OpKind::Mutation,
                                SideEffectHint::SeReversible,
                                "cancelOrder",
                            ),
                            mk_op("cancelOrder", OpKind::Mutation, SideEffectHint::SeNone, ""),
                            mk_op(
                                "reserveItem",
                                OpKind::Mutation,
                                SideEffectHint::SeReversible,
                                "voidReserve",
                            ),
                            mk_op("voidReserve", OpKind::Mutation, SideEffectHint::SeNone, ""),
                            mk_op(
                                "uncompMut",
                                OpKind::Mutation,
                                SideEffectHint::SeReversible,
                                "",
                            ),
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
                            q_calls.fetch_add(1, Ordering::SeqCst);
                            if req.operation == "failStep" || req.operation == "shop.failStep" {
                                return Err(gap_core::error::NgcErrorInfo::new(
                                    gap_core::error::NgcErrorCode::Unavailable,
                                    "simulated downstream step failure",
                                ));
                            }
                            let row =
                                if req.operation == "getFlag" || req.operation == "shop.getFlag" {
                                    json!({ "ok": true })
                                } else if req.operation == "getFlagFalse"
                                    || req.operation == "shop.getFlagFalse"
                                {
                                    json!({ "ok": false })
                                } else {
                                    json!({ "id": "ord-1", "sku": "sku-1" })
                                };
                            let rows = vec![json_map_to_prost_struct(row.as_object().unwrap())];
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
                        .on_mutate(move |req, _| {
                            if req.operation == "cancelOrder"
                                || req.operation == "shop.cancelOrder"
                                || req.operation == "voidReserve"
                                || req.operation == "shop.voidReserve"
                            {
                                comp_calls.fetch_add(1, Ordering::SeqCst);
                                let res = json!({ "cancelOrder": true, "voidReserve": true });
                                return Ok(MutateResponse {
                                    outcome: MutationOutcome::OutcomeApplied as i32,
                                    was_replayed: false,
                                    result: Some(json_map_to_prost_struct(
                                        res.as_object().unwrap(),
                                    )),
                                    dry_run_report: None,
                                    compensation_token: String::new(),
                                    error: None,
                                });
                            }
                            let n = m_calls.fetch_add(1, Ordering::SeqCst) + 1;
                            let res = json!({ "id": format!("mut-{n}"), "ok": true });
                            Ok(MutateResponse {
                                outcome: MutationOutcome::OutcomeApplied as i32,
                                was_replayed: false,
                                result: Some(json_map_to_prost_struct(res.as_object().unwrap())),
                                dry_run_report: None,
                                compensation_token: format!("tok-{n}"),
                                error: None,
                            })
                        });
                    wrap_connector(&branch.id, conn).await
                } else {
                    let sdl = r#"
type SecretOrder { id: ID! note: String! }
type Query {
    secretOrders: [SecretOrder!]! @auth(policy: "secret")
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
                            let rows = vec![json_map_to_prost_struct(
                                json!({ "id": "sec-1", "note": "untrusted" })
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

    async fn build_r19_gateway(
        dir: &TempDir,
        sync_read_receipts: bool,
    ) -> (
        gap_server::assemble::Assembled,
        Router,
        Arc<AtomicUsize>,
        Arc<AtomicUsize>,
        Arc<AtomicUsize>,
        Arc<AtomicUsize>,
    ) {
        let openapi_path = dir.path().join("shop.openapi.json");
        fs::write(
            &openapi_path,
            serde_json::to_vec(&json!({
                "openapi": "3.0.3",
                "info": { "title": "R19 Shop", "version": "1.0.0" },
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
sync_read_receipts = {sync_read_receipts}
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
        let m_calls = Arc::new(AtomicUsize::new(0));
        let comp_calls = Arc::new(AtomicUsize::new(0));
        let t2_calls = Arc::new(AtomicUsize::new(0));
        let assembled = assemble(
            &sf,
            &R19ShopAndT2Factory {
                q_calls: Arc::clone(&q_calls),
                m_calls: Arc::clone(&m_calls),
                comp_calls: Arc::clone(&comp_calls),
                t2_calls: Arc::clone(&t2_calls),
            },
        )
        .await
        .unwrap();
        let app = gap_transport::router(Arc::clone(&assembled.app_state));
        (assembled, app, q_calls, m_calls, comp_calls, t2_calls)
    }

    async fn poll_task_terminal(
        app: &Router,
        task_id: &str,
        with_receipt: bool,
    ) -> (Value, String) {
        let mut final_body = Value::Null;
        let mut final_raw = String::new();
        for _ in 0..80 {
            let mut payload = json!({
                "query": format!(
                    r#"query {{ gap {{ task(id: "{task_id}") {{ id state pendingApproval {{ id action sideEffect }} steps {{ id state }} error {{ code message }} }} }} }}"#
                )
            });
            if with_receipt {
                payload["extensions"] = json!({ "gap": { "features": ["executionReceipt"] } });
            }
            let (st, body, raw) = post_graphql(app, "key-operator", payload).await;
            assert_eq!(st, StatusCode::OK, "poll_task_terminal: {raw}");
            let done = !matches!(
                body["data"]["gap"]["task"]["state"].as_str().unwrap_or(""),
                "SUBMITTED" | "WORKING"
            );
            final_body = body;
            final_raw = raw;
            if done {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        (final_body, final_raw)
    }

    // spec: FLOW-007, FLOW-011, REC-001, REC-009, SEC-083
    #[tokio::test]
    async fn r19_p2_bug2_submit_task_bindings_skip_include_enforcement_saga_and_receipt() {
        let dir = TempDir::new().unwrap();
        let (asm, app, _q_calls, m_calls, comp_calls, t2_calls) =
            build_r19_gateway(&dir, true).await;
        let vk = asm
            .app_state
            .receipt_config
            .signing_key
            .as_ref()
            .unwrap()
            .verifying_key()
            .unwrap();

        // PROBE_B1: `submitTask` with `VALUE` binding to `$run` enabling 2 mutations via `@include(if: $run)`
        // must fail upfront with `GAP_VALIDATION_ERROR` (`FLOW-007`).
        let (st_b1, b_b1, raw_b1) = post_graphql(
            &app,
            "key-operator",
            json!({
                "query": r#"mutation {
                    gap {
                        submitTask(input: {
                            strategy: DAG
                            steps: [
                                { id: "s0", gapql: "query { getFlag { ok } }" }
                                {
                                    id: "s1"
                                    dependsOn: ["s0"]
                                    bindings: [{ fromStep: "s0", path: "/getFlag/ok", toVar: "run", mode: VALUE }]
                                    gapql: "mutation($run: Boolean = false) { createOrder(sku: \"b1\") @include(if: $run) { id ok } reserveItem(sku: \"b2\") @include(if: $run) { id ok } }"
                                }
                            ]
                        }) { id state }
                    }
                }"#
            }),
        )
        .await;
        assert_eq!(st_b1, StatusCode::OK, "PROBE_B1: {raw_b1}");
        assert_eq!(
            b_b1["errors"][0]["extensions"]["code"], "GAP_VALIDATION_ERROR",
            "PROBE_B1 must reject multi-mutation step gated by bound variable: {raw_b1}"
        );
        assert_eq!(m_calls.load(Ordering::SeqCst), 0);

        // PROBE_B2A: `saga: true` with uncompensated mutation gated by bound variable must fail upfront (`FLOW-011`).
        let (st_b2a, b_b2a, raw_b2a) = post_graphql(
            &app,
            "key-operator",
            json!({
                "query": r#"mutation {
                    gap {
                        submitTask(input: {
                            strategy: DAG
                            saga: true
                            steps: [
                                { id: "s0", gapql: "query { getFlag { ok } }" }
                                {
                                    id: "s1"
                                    dependsOn: ["s0"]
                                    bindings: [{ fromStep: "s0", path: "/getFlag/ok", toVar: "run", mode: VALUE }]
                                    gapql: "mutation($run: Boolean = false) { uncompMut(x: \"u\") @include(if: $run) { id ok } }"
                                }
                            ]
                        }) { id state }
                    }
                }"#
            }),
        )
        .await;
        assert_eq!(st_b2a, StatusCode::OK, "PROBE_B2A: {raw_b2a}");
        assert_eq!(
            b_b2a["errors"][0]["extensions"]["code"], "GAP_VALIDATION_ERROR",
            "PROBE_B2A must reject uncompensated mutation gated by bound variable: {raw_b2a}"
        );
        assert_eq!(m_calls.load(Ordering::SeqCst), 0);

        // PROBE_B2B: `saga: true` with `createOrder @include(if: $run)` (`$run = true` via VALUE binding)
        // followed by failing `s2` must run `cancelOrder` compensation (`comp_calls == 1`) and emit accurate receipt/provenance.
        m_calls.store(0, Ordering::SeqCst);
        comp_calls.store(0, Ordering::SeqCst);
        let (st_b2b, b_b2b, raw_b2b) = post_graphql(
            &app,
            "key-operator",
            json!({
                "query": r#"mutation {
                    gap {
                        submitTask(input: {
                            strategy: DAG
                            saga: true
                            steps: [
                                { id: "s0", gapql: "query { getFlag { ok } }" }
                                {
                                    id: "s1"
                                    dependsOn: ["s0"]
                                    bindings: [{ fromStep: "s0", path: "/getFlag/ok", toVar: "run", mode: VALUE }]
                                    gapql: "mutation($run: Boolean = false) { createOrder(sku: \"saga-ok\") @include(if: $run) { id ok } }"
                                }
                                {
                                    id: "s2"
                                    dependsOn: ["s1"]
                                    gapql: "query { failStep }"
                                }
                            ]
                        }) { id state }
                    }
                }"#
            }),
        )
        .await;
        assert_eq!(st_b2b, StatusCode::OK, "PROBE_B2B submit: {raw_b2b}");
        let tid_b2b = b_b2b["data"]["gap"]["submitTask"]["id"]
            .as_str()
            .expect("tid_b2b")
            .to_owned();
        let (poll_b2b, raw_poll_b2b) = poll_task_terminal(&app, &tid_b2b, true).await;
        assert_eq!(
            poll_b2b["data"]["gap"]["task"]["state"], "FAILED",
            "PROBE_B2B state: {raw_poll_b2b}"
        );
        assert_eq!(m_calls.load(Ordering::SeqCst), 1, "PROBE_B2B m_calls");
        assert_eq!(
            comp_calls.load(Ordering::SeqCst),
            1,
            "PROBE_B2B must execute cancelOrder compensation: {raw_poll_b2b}"
        );
        let prov_b2b = poll_b2b["extensions"]["gap"]["provenance"]
            .as_array()
            .expect("PROBE_B2B provenance");
        assert!(
            prov_b2b
                .iter()
                .any(|p| p["operation"] == "shop.createOrder"),
            "PROBE_B2B provenance missing shop.createOrder: {raw_poll_b2b}"
        );
        let rcp_b2b = &poll_b2b["extensions"]["gap"]["receipt"];
        let ver_b2b = verify_execution_receipt_json(
            &serde_json::to_string(rcp_b2b).unwrap(),
            &vk,
            &ReceiptVerifyOptions::default(),
        )
        .expect("PROBE_B2B receipt must verify");
        assert!(
            ver_b2b
                .receipt
                .credential_subject
                .branches
                .iter()
                .any(|b| b.operation_id == "shop.createOrder"),
            "PROBE_B2B receipt missing shop.createOrder: {rcp_b2b}"
        );
        assert!(
            ver_b2b
                .receipt
                .credential_subject
                .taint_summary
                .is_some_and(|t| t.side_effect),
            "PROBE_B2B receipt sideEffect must be true: {rcp_b2b}"
        );

        // PROBE_B2B negative check: when `$run = false` at runtime, `createOrder` did NOT execute,
        // so `cancelOrder` must NOT falsely run (`comp_calls == 0`) and `shop.createOrder` must not appear.
        m_calls.store(0, Ordering::SeqCst);
        comp_calls.store(0, Ordering::SeqCst);
        let (st_b2b_false, b_b2b_false, raw_b2b_false) = post_graphql(
            &app,
            "key-operator",
            json!({
                "query": r#"mutation {
                    gap {
                        submitTask(input: {
                            strategy: DAG
                            saga: true
                            steps: [
                                { id: "s0", gapql: "query { getFlagFalse { ok } }" }
                                {
                                    id: "s1"
                                    dependsOn: ["s0"]
                                    bindings: [{ fromStep: "s0", path: "/getFlagFalse/ok", toVar: "run", mode: VALUE }]
                                    gapql: "mutation($run: Boolean = false) { createOrder(sku: \"saga-skip\") @include(if: $run) { id ok } }"
                                }
                                {
                                    id: "s2"
                                    dependsOn: ["s1"]
                                    gapql: "query { failStep }"
                                }
                            ]
                        }) { id state }
                    }
                }"#
            }),
        )
        .await;
        assert_eq!(
            st_b2b_false,
            StatusCode::OK,
            "PROBE_B2B false submit: {raw_b2b_false}"
        );
        let tid_b2b_false = b_b2b_false["data"]["gap"]["submitTask"]["id"]
            .as_str()
            .expect("tid_b2b_false")
            .to_owned();
        let (poll_b2b_false, raw_poll_b2b_false) =
            poll_task_terminal(&app, &tid_b2b_false, true).await;
        assert_eq!(poll_b2b_false["data"]["gap"]["task"]["state"], "FAILED");
        assert_eq!(m_calls.load(Ordering::SeqCst), 0);
        assert_eq!(
            comp_calls.load(Ordering::SeqCst),
            0,
            "skipped conditional mutation must not be compensated: {raw_poll_b2b_false}"
        );
        let prov_b2b_false = poll_b2b_false["extensions"]["gap"]["provenance"]
            .as_array()
            .expect("PROBE_B2B false provenance");
        assert!(
            !prov_b2b_false
                .iter()
                .any(|p| p["operation"] == "shop.createOrder"),
            "skipped mutation must not appear in provenance: {raw_poll_b2b_false}"
        );

        // PROBE_B3: `s0 (getFlag)` -> `s1 (VALUE -> $fetch, secretOrders @include(if: $fetch))` -> `s2 (createOrder)`
        // must propagate runtime `T2` taint to `s2` (`INPUT_REQUIRED`), execute 0 mutations, and include `untrusted.secretOrders` in provenance.
        m_calls.store(0, Ordering::SeqCst);
        t2_calls.store(0, Ordering::SeqCst);
        let (st_b3, b_b3, raw_b3) = post_graphql(
            &app,
            "key-operator",
            json!({
                "query": r#"mutation {
                    gap {
                        submitTask(input: {
                            strategy: DAG
                            steps: [
                                { id: "s0", gapql: "query { getFlag { ok } }" }
                                {
                                    id: "s1"
                                    dependsOn: ["s0"]
                                    bindings: [{ fromStep: "s0", path: "/getFlag/ok", toVar: "fetch", mode: VALUE }]
                                    gapql: "query($fetch: Boolean = false) { secretOrders @include(if: $fetch) { id note } }"
                                }
                                {
                                    id: "s2"
                                    dependsOn: ["s1"]
                                    gapql: "mutation { createOrder(sku: \"tainted\") { id ok } }"
                                }
                            ]
                        }) { id state }
                    }
                }"#
            }),
        )
        .await;
        assert_eq!(st_b3, StatusCode::OK, "PROBE_B3 submit: {raw_b3}");
        let tid_b3 = b_b3["data"]["gap"]["submitTask"]["id"]
            .as_str()
            .expect("tid_b3")
            .to_owned();
        let (poll_b3, raw_poll_b3) = poll_task_terminal(&app, &tid_b3, false).await;
        assert_eq!(
            poll_b3["data"]["gap"]["task"]["state"], "INPUT_REQUIRED",
            "PROBE_B3 runtime T2 taint must gate downstream REVERSIBLE mutation: {raw_poll_b3}"
        );
        assert_eq!(t2_calls.load(Ordering::SeqCst), 1);
        assert_eq!(m_calls.load(Ordering::SeqCst), 0);
        let prov_b3 = poll_b3["extensions"]["gap"]["provenance"]
            .as_array()
            .expect("PROBE_B3 provenance");
        assert!(
            prov_b3
                .iter()
                .any(|p| p["operation"] == "untrusted.secretOrders" && p["trust"] == "T2"),
            "PROBE_B3 provenance missing untrusted.secretOrders: {raw_poll_b3}"
        );

        // PROBE_B3B (fresh gateway): `s0 (getFlag)` -> `s1 (VALUE -> $fetch, secretOrders @include(if: $fetch))` -> `s2 (orders)`
        // completes with `t2_calls == 1`, emits `untrusted.secretOrders` in provenance and signed VC `branches` + `taintSummary.untrustedInput == true`.
        let dir_b3b = TempDir::new().unwrap();
        let (asm_b3b, app_b3b, q_b3b, _m_b3b, _comp_b3b, t2_b3b) =
            build_r19_gateway(&dir_b3b, true).await;
        let vk_b3b = asm_b3b
            .app_state
            .receipt_config
            .signing_key
            .as_ref()
            .unwrap()
            .verifying_key()
            .unwrap();
        let (st_b3b, b_b3b, raw_b3b) = post_graphql(
            &app_b3b,
            "key-operator",
            json!({
                "query": r#"mutation {
                    gap {
                        submitTask(input: {
                            strategy: DAG
                            steps: [
                                { id: "s0", gapql: "query { getFlag { ok } }" }
                                {
                                    id: "s1"
                                    dependsOn: ["s0"]
                                    bindings: [{ fromStep: "s0", path: "/getFlag/ok", toVar: "fetch", mode: VALUE }]
                                    gapql: "query($fetch: Boolean = false) { secretOrders @include(if: $fetch) { id note } }"
                                }
                                {
                                    id: "s2"
                                    dependsOn: ["s1"]
                                    gapql: "query { orders { id } }"
                                }
                            ]
                        }) { id state }
                    }
                }"#
            }),
        )
        .await;
        assert_eq!(st_b3b, StatusCode::OK, "PROBE_B3B submit: {raw_b3b}");
        let tid_b3b = b_b3b["data"]["gap"]["submitTask"]["id"]
            .as_str()
            .expect("tid_b3b")
            .to_owned();
        let (poll_b3b, raw_poll_b3b) = poll_task_terminal(&app_b3b, &tid_b3b, true).await;
        assert_eq!(
            poll_b3b["data"]["gap"]["task"]["state"], "COMPLETED",
            "PROBE_B3B state: {raw_poll_b3b}"
        );
        assert_eq!(t2_b3b.load(Ordering::SeqCst), 1);
        assert_eq!(q_b3b.load(Ordering::SeqCst), 2);
        let prov_b3b = poll_b3b["extensions"]["gap"]["provenance"]
            .as_array()
            .expect("PROBE_B3B provenance");
        assert!(
            prov_b3b
                .iter()
                .any(|p| p["operation"] == "untrusted.secretOrders" && p["trust"] == "T2"),
            "PROBE_B3B provenance missing untrusted.secretOrders: {raw_poll_b3b}"
        );
        let rcp_b3b = &poll_b3b["extensions"]["gap"]["receipt"];
        let ver_b3b = verify_execution_receipt_json(
            &serde_json::to_string(rcp_b3b).unwrap(),
            &vk_b3b,
            &ReceiptVerifyOptions::default(),
        )
        .expect("PROBE_B3B receipt must verify");
        let cs_b3b = &ver_b3b.receipt.credential_subject;
        assert!(
            cs_b3b
                .branches
                .iter()
                .any(|b| b.operation_id == "untrusted.secretOrders" && b.trust_tier == "T2"),
            "PROBE_B3B receipt missing untrusted.secretOrders: {rcp_b3b}"
        );
        assert!(
            cs_b3b
                .branches
                .iter()
                .any(|b| b.operation_id == "shop.getFlag"),
            "PROBE_B3B receipt missing shop.getFlag: {rcp_b3b}"
        );
        assert!(
            cs_b3b
                .branches
                .iter()
                .any(|b| b.operation_id == "shop.orders"),
            "PROBE_B3B receipt missing shop.orders: {rcp_b3b}"
        );
        let ts_b3b = cs_b3b.taint_summary.expect("PROBE_B3B taintSummary");
        assert!(
            ts_b3b.untrusted_input,
            "PROBE_B3B untrustedInput: {rcp_b3b}"
        );
        assert!(
            ts_b3b.sensitive_access,
            "PROBE_B3B sensitiveAccess: {rcp_b3b}"
        );
        assert!(!ts_b3b.side_effect, "PROBE_B3B sideEffect: {rcp_b3b}");
    }

    // spec: GQL-002, RUN-011
    #[tokio::test]
    async fn r19_p2_bug3_mixed_pipeline_with_search_and_metagraph() {
        let dir = TempDir::new().unwrap();
        let (asm, app, q_calls, _m_calls, _t2_calls) = build_r18_gateway(&dir, true).await;
        let vk = asm
            .app_state
            .receipt_config
            .signing_key
            .as_ref()
            .unwrap()
            .verifying_key()
            .unwrap();

        // 1. PROBE_C1: `__search` mixed with `gap.pipeline` returns both `__search` and `gap.pipeline`.
        let (st_c1, b_c1, raw_c1) = post_graphql(
            &app,
            "key-operator",
            json!({
                "query": r#"query {
                    __search(query: "order") { tokensEstimate hits { branch name } }
                    gap {
                        pipeline(input: { steps: [{ id: "s0", gapql: "{ orders { id } }" }] }) {
                            state
                            steps { id status data }
                        }
                    }
                }"#,
                "extensions": { "gap": { "features": ["executionReceipt"] } }
            }),
        )
        .await;
        assert_eq!(st_c1, StatusCode::OK, "PROBE_C1: {raw_c1}");
        assert!(b_c1["errors"].is_null(), "PROBE_C1 errors: {raw_c1}");
        assert_eq!(q_calls.load(Ordering::SeqCst), 1);
        assert!(
            !b_c1["data"]["__search"]["hits"]
                .as_array()
                .is_none_or(Vec::is_empty),
            "PROBE_C1 missing __search hits: {raw_c1}"
        );
        assert_eq!(b_c1["data"]["gap"]["pipeline"]["state"], "COMPLETED");
        let rcp_c1 = &b_c1["extensions"]["gap"]["receipt"];
        verify_execution_receipt_json(
            &serde_json::to_string(rcp_c1).unwrap(),
            &vk,
            &ReceiptVerifyOptions::default(),
        )
        .expect("PROBE_C1 receipt must verify");

        // 2. PROBE_C2: Aliased `__metaGraph` mixed with `gap.pipeline`, plus `@skip` / inline fragment handling.
        let (st_c2, b_c2, raw_c2) = post_graphql(
            &app,
            "key-operator",
            json!({
                "query": r#"query($skipSearch: Boolean!) {
                    mgAlias: __metaGraph { generation branches { id } }
                    ... on Query {
                        __search(query: "order") @skip(if: $skipSearch) { tokensEstimate }
                    }
                    gap {
                        pipeline(input: { steps: [{ id: "s0", gapql: "{ orders { id } }" }] }) {
                            state
                        }
                    }
                }"#,
                "variables": { "skipSearch": true },
                "extensions": { "gap": { "features": ["executionReceipt"] } }
            }),
        )
        .await;
        assert_eq!(st_c2, StatusCode::OK, "PROBE_C2: {raw_c2}");
        assert!(b_c2["errors"].is_null(), "PROBE_C2 errors: {raw_c2}");
        assert!(
            !b_c2["data"]["mgAlias"]["branches"]
                .as_array()
                .is_none_or(Vec::is_empty),
            "PROBE_C2 missing mgAlias __metaGraph result: {raw_c2}"
        );
        assert!(
            b_c2["data"].get("__search").is_none(),
            "PROBE_C2 skipped __search must be omitted: {raw_c2}"
        );
        assert_eq!(b_c2["data"]["gap"]["pipeline"]["state"], "COMPLETED");
        let rcp_c2 = &b_c2["extensions"]["gap"]["receipt"];
        verify_execution_receipt_json(
            &serde_json::to_string(rcp_c2).unwrap(),
            &vk,
            &ReceiptVerifyOptions::default(),
        )
        .expect("PROBE_C2 receipt must verify");
    }

    // spec: GQL-002, RUN-011, FLOW-001
    #[tokio::test]
    async fn r20_p2_bug1_nested_fragments_mixed_pipeline_and_builtin() {
        let dir = TempDir::new().unwrap();
        let (asm, app, q_calls, m_calls, _t2_calls) = build_r18_gateway(&dir, true).await;
        let vk = asm
            .app_state
            .receipt_config
            .signing_key
            .as_ref()
            .unwrap()
            .verifying_key()
            .unwrap();

        // PROBE_1A: `query { ...FragA }` where `FragA -> FragB` and `FragB` selects `__search` + `gap { pipeline }`
        let (st_1a, b_1a, raw_1a) = post_graphql(
            &app,
            "key-operator",
            json!({
                "query": r#"
                    fragment FragA on Query { ...FragB }
                    fragment FragB on Query {
                        __search(query: "order") { tokensEstimate hits { branch name } }
                        gap {
                            pipeline(input: { steps: [{ id: "s0", gapql: "{ orders { id } }" }] }) {
                                state
                                steps { id status data }
                            }
                        }
                    }
                    query { ...FragA }
                "#,
                "extensions": { "gap": { "features": ["executionReceipt"] } }
            }),
        )
        .await;
        assert_eq!(st_1a, StatusCode::OK, "PROBE_1A: {raw_1a}");
        assert!(b_1a["errors"].is_null(), "PROBE_1A errors: {raw_1a}");
        assert_eq!(q_calls.load(Ordering::SeqCst), 1);
        assert!(
            !b_1a["data"]["__search"]["hits"]
                .as_array()
                .is_none_or(Vec::is_empty),
            "PROBE_1A __search hits: {raw_1a}"
        );
        assert_eq!(b_1a["data"]["gap"]["pipeline"]["state"], "COMPLETED");
        verify_execution_receipt_json(
            &serde_json::to_string(&b_1a["extensions"]["gap"]["receipt"]).unwrap(),
            &vk,
            &ReceiptVerifyOptions::default(),
        )
        .expect("PROBE_1A receipt must verify");

        // PROBE_1A2: `query { gap { ...GapFragA } }` where `GapFragA -> GapFragB` selects `tasks` + `pipeline`
        let (st_1a2, b_1a2, raw_1a2) = post_graphql(
            &app,
            "key-operator",
            json!({
                "query": r#"
                    fragment GapFragA on GapQuery { ...GapFragB }
                    fragment GapFragB on GapQuery {
                        tasks { nodes { id } }
                        pipeline(input: { steps: [{ id: "s0", gapql: "{ orders { id } }" }] }) {
                            state
                            steps { id status }
                        }
                    }
                    query { gap { ...GapFragA } }
                "#,
                "extensions": { "gap": { "features": ["executionReceipt"] } }
            }),
        )
        .await;
        assert_eq!(st_1a2, StatusCode::OK, "PROBE_1A2: {raw_1a2}");
        assert!(b_1a2["errors"].is_null(), "PROBE_1A2 errors: {raw_1a2}");
        assert!(
            b_1a2["data"]["gap"]["tasks"]["nodes"].is_array(),
            "PROBE_1A2 tasks: {raw_1a2}"
        );
        assert_eq!(b_1a2["data"]["gap"]["pipeline"]["state"], "COMPLETED");

        // PROBE_1B: `mutation { ...MutFragA gap { runPipeline } }` where `MutFragA -> MutFragB` selects only `__typename`
        let (st_1b, b_1b, raw_1b) = post_graphql(
            &app,
            "key-operator",
            json!({
                "query": r#"
                    fragment MutFragA on Mutation { ...MutFragB }
                    fragment MutFragB on Mutation {
                        __typename
                        createOrder(sku: "skipped-mut") @skip(if: true) { id ok }
                    }
                    mutation {
                        ...MutFragA
                        gap {
                            runPipeline(input: {
                                steps: [{ id: "s0", gapql: "mutation { createOrder(sku: \"frag-ok\") { id ok } }" }]
                            }) {
                                state
                                steps { id status data }
                            }
                        }
                    }
                "#,
                "extensions": { "gap": { "features": ["executionReceipt"] } }
            }),
        )
        .await;
        assert_eq!(st_1b, StatusCode::OK, "PROBE_1B: {raw_1b}");
        assert!(b_1b["errors"].is_null(), "PROBE_1B errors: {raw_1b}");
        assert_eq!(b_1b["data"]["__typename"], "Mutation");
        assert_eq!(b_1b["data"]["gap"]["runPipeline"]["state"], "COMPLETED");
        assert_eq!(m_calls.load(Ordering::SeqCst), 1);

        // PROBE_1C: `query { ...QFragA gap { pipeline } }` where `QFragA -> QFragB` selects `gap { tasks }`
        let (st_1c, b_1c, raw_1c) = post_graphql(
            &app,
            "key-operator",
            json!({
                "query": r#"
                    fragment QFragA on Query { ...QFragB }
                    fragment QFragB on Query { gap { tasks { nodes { id } } } }
                    query {
                        ...QFragA
                        gap {
                            pipeline(input: { steps: [{ id: "s0", gapql: "{ orders { id } }" }] }) {
                                state
                            }
                        }
                    }
                "#,
                "extensions": { "gap": { "features": ["executionReceipt"] } }
            }),
        )
        .await;
        assert_eq!(st_1c, StatusCode::OK, "PROBE_1C: {raw_1c}");
        assert!(b_1c["errors"].is_null(), "PROBE_1C errors: {raw_1c}");
        assert!(
            b_1c["data"]["gap"]["tasks"]["nodes"].is_array(),
            "PROBE_1C tasks: {raw_1c}"
        );
        assert_eq!(b_1c["data"]["gap"]["pipeline"]["state"], "COMPLETED");
    }

    // spec: REC-001, REC-006, REC-009, FLOW-011
    #[tokio::test]
    async fn r20_p2_bug2_submit_task_single_input_required_does_not_poison_terminal_receipt() {
        let dir = TempDir::new().unwrap();
        let (asm, app, _q_calls, m_calls, _t2_calls) = build_r18_gateway(&dir, true).await;
        let vk = asm
            .app_state
            .receipt_config
            .signing_key
            .as_ref()
            .unwrap()
            .verifying_key()
            .unwrap();

        // 1. Subcase A: `submitTask(strategy: SINGLE)` pausing at `INPUT_REQUIRED` -> `decideApproval(APPROVE)` -> `gap.task(id)`
        let (st_sub_a, b_sub_a, raw_sub_a) = post_graphql(
            &app,
            "key-operator",
            json!({
                "query": r#"mutation {
                    gap {
                        submitTask(input: {
                            strategy: SINGLE
                            steps: [{ id: "s0", gapql: "mutation { chargeCard(amount: 10) { id ok } }" }]
                        }) {
                            id
                            state
                            pendingApproval { id action sideEffect }
                        }
                    }
                }"#,
                "extensions": { "gap": { "features": ["executionReceipt"] } }
            }),
        )
        .await;
        assert_eq!(st_sub_a, StatusCode::OK, "submit A: {raw_sub_a}");
        assert_eq!(
            b_sub_a["data"]["gap"]["submitTask"]["state"],
            "INPUT_REQUIRED"
        );
        assert_eq!(m_calls.load(Ordering::SeqCst), 0);
        let rcp_sub_a = &b_sub_a["extensions"]["gap"]["receipt"];
        assert_eq!(
            rcp_sub_a["receiptStatus"], "PENDING",
            "INPUT_REQUIRED submitTask(SINGLE) must emit PendingReceipt, not a cached VC: {raw_sub_a}"
        );
        assert!(rcp_sub_a.get("credentialSubject").is_none());

        let tid_a = b_sub_a["data"]["gap"]["submitTask"]["id"]
            .as_str()
            .expect("tid_a")
            .to_owned();
        let aid_a = b_sub_a["data"]["gap"]["submitTask"]["pendingApproval"]["id"]
            .as_str()
            .expect("aid_a")
            .to_owned();

        let (st_dec_a, b_dec_a, raw_dec_a) = post_graphql(
            &app,
            "key-approver",
            json!({
                "query": format!(r#"mutation {{
                    gap {{
                        decideApproval(taskId: "{tid_a}", approvalId: "{aid_a}", decision: APPROVE) {{
                            id
                            state
                            steps {{ id state result }}
                        }}
                    }}
                }}"#),
                "extensions": { "gap": { "features": ["executionReceipt"] } }
            }),
        )
        .await;
        assert_eq!(st_dec_a, StatusCode::OK, "decide A: {raw_dec_a}");
        assert_eq!(
            b_dec_a["data"]["gap"]["decideApproval"]["state"],
            "COMPLETED"
        );
        assert_eq!(m_calls.load(Ordering::SeqCst), 1);

        let rcp_dec_a = &b_dec_a["extensions"]["gap"]["receipt"];
        let ver_dec_a = verify_execution_receipt_json(
            &serde_json::to_string(rcp_dec_a).unwrap(),
            &vk,
            &ReceiptVerifyOptions::default(),
        )
        .expect("decideApproval terminal VC must verify");
        let cs_dec_a = &ver_dec_a.receipt.credential_subject;
        assert_eq!(
            format!("{:?}", cs_dec_a.decision),
            "Allow",
            "completed receipt must have decision=Allow: {rcp_dec_a}"
        );
        assert!(
            cs_dec_a.approval_proof_ref.is_some(),
            "completed receipt must include approvalProofRef: {rcp_dec_a}"
        );

        let (st_poll_a, b_poll_a, raw_poll_a) = post_graphql(
            &app,
            "key-operator",
            json!({
                "query": format!(r#"query {{ gap {{ task(id: "{tid_a}") {{ id state }} }} }}"#),
                "extensions": { "gap": { "features": ["executionReceipt"] } }
            }),
        )
        .await;
        assert_eq!(st_poll_a, StatusCode::OK, "poll A: {raw_poll_a}");
        assert_eq!(b_poll_a["data"]["gap"]["task"]["state"], "COMPLETED");
        let rcp_poll_a = &b_poll_a["extensions"]["gap"]["receipt"];
        let ver_poll_a = verify_execution_receipt_json(
            &serde_json::to_string(rcp_poll_a).unwrap(),
            &vk,
            &ReceiptVerifyOptions::default(),
        )
        .expect("gap.task poll terminal VC must verify");
        assert_eq!(
            format!("{:?}", ver_poll_a.receipt.credential_subject.decision),
            "Allow"
        );
        assert!(
            ver_poll_a
                .receipt
                .credential_subject
                .approval_proof_ref
                .is_some()
        );
        assert_eq!(
            ver_poll_a.receipt.credential_subject.result_hash,
            cs_dec_a.result_hash
        );

        // 2. Subcase B: `submitTask(strategy: SINGLE)` pausing at `INPUT_REQUIRED` -> `cancelTask` -> terminal `CANCELED` VC
        m_calls.store(0, Ordering::SeqCst);
        let (st_sub_b, b_sub_b, raw_sub_b) = post_graphql(
            &app,
            "key-operator",
            json!({
                "query": r#"mutation {
                    gap {
                        submitTask(input: {
                            strategy: SINGLE
                            steps: [{ id: "s0", gapql: "mutation { chargeCard(amount: 20) { id ok } }" }]
                        }) { id state }
                    }
                }"#,
                "extensions": { "gap": { "features": ["executionReceipt"] } }
            }),
        )
        .await;
        assert_eq!(st_sub_b, StatusCode::OK, "submit B: {raw_sub_b}");
        assert_eq!(
            b_sub_b["data"]["gap"]["submitTask"]["state"],
            "INPUT_REQUIRED"
        );
        assert_eq!(
            b_sub_b["extensions"]["gap"]["receipt"]["receiptStatus"],
            "PENDING"
        );
        let tid_b = b_sub_b["data"]["gap"]["submitTask"]["id"]
            .as_str()
            .expect("tid_b")
            .to_owned();

        let (st_can_b, b_can_b, raw_can_b) = post_graphql(
            &app,
            "key-operator",
            json!({
                "query": format!(r#"mutation {{ gap {{ cancelTask(id: "{tid_b}", reason: "user-abort") {{ id state }} }} }}"#),
                "extensions": { "gap": { "features": ["executionReceipt"] } }
            }),
        )
        .await;
        assert_eq!(st_can_b, StatusCode::OK, "cancel B: {raw_can_b}");
        assert_eq!(b_can_b["data"]["gap"]["cancelTask"]["state"], "CANCELED");
        assert_eq!(m_calls.load(Ordering::SeqCst), 0);
        let rcp_can_b = &b_can_b["extensions"]["gap"]["receipt"];
        let ver_can_b = verify_execution_receipt_json(
            &serde_json::to_string(rcp_can_b).unwrap(),
            &vk,
            &ReceiptVerifyOptions::default(),
        )
        .expect("cancelTask terminal VC must verify");
        assert_eq!(
            format!("{:?}", ver_can_b.receipt.credential_subject.decision),
            "Deny",
            "canceled task with 0 completed steps must have decision=Deny: {rcp_can_b}"
        );
    }

    // spec: REC-001, REC-009, SEC-083, CMP-028
    #[tokio::test]
    async fn r20_p2_bug3_unexecuted_submitted_and_failed_steps_excluded_from_provenance_and_receipt()
     {
        let dir = TempDir::new().unwrap();
        let (asm, app, q_calls, m_calls, _comp_calls, t2_calls) =
            build_r19_gateway(&dir, true).await;
        let vk = asm
            .app_state
            .receipt_config
            .signing_key
            .as_ref()
            .unwrap()
            .verifying_key()
            .unwrap();

        // 1. Upstream `s0: failStep` fails at branch; downstream `s1: secretOrders` (T2) and `s2: createOrder` (Mutation)
        // stay `SUBMITTED` (`t2_calls == 0`, `m_calls == 0`). Neither `s1` nor `s2` may appear in provenance, VC `branches`, or `taintSummary`.
        let (st_1, b_1, raw_1) = post_graphql(
            &app,
            "key-operator",
            json!({
                "query": r#"mutation {
                    gap {
                        submitTask(input: {
                            strategy: DAG
                            steps: [
                                { id: "s0", gapql: "query { failStep }" }
                                { id: "s1", dependsOn: ["s0"], gapql: "query { secretOrders { id note } }" }
                                { id: "s2", dependsOn: ["s1"], gapql: "mutation { createOrder(sku: \"never\") { id ok } }" }
                            ]
                        }) { id state }
                    }
                }"#
            }),
        )
        .await;
        assert_eq!(st_1, StatusCode::OK, "submit 1: {raw_1}");
        let tid_1 = b_1["data"]["gap"]["submitTask"]["id"]
            .as_str()
            .expect("tid_1")
            .to_owned();
        let (poll_1, raw_poll_1) = poll_task_terminal(&app, &tid_1, true).await;
        assert_eq!(
            poll_1["data"]["gap"]["task"]["state"], "FAILED",
            "poll 1: {raw_poll_1}"
        );
        assert_eq!(q_calls.load(Ordering::SeqCst), 1);
        assert_eq!(t2_calls.load(Ordering::SeqCst), 0);
        assert_eq!(m_calls.load(Ordering::SeqCst), 0);

        let prov_1 = poll_1["extensions"]["gap"]["provenance"]
            .as_array()
            .expect("poll_1 provenance");
        assert!(
            prov_1.iter().any(|p| p["operation"] == "shop.failStep"),
            "executed failStep must appear in provenance: {raw_poll_1}"
        );
        assert!(
            !prov_1
                .iter()
                .any(|p| p["operation"] == "untrusted.secretOrders"
                    || p["operation"] == "shop.createOrder"),
            "unexecuted SUBMITTED steps must NOT appear in provenance: {raw_poll_1}"
        );

        let rcp_1 = &poll_1["extensions"]["gap"]["receipt"];
        let ver_1 = verify_execution_receipt_json(
            &serde_json::to_string(rcp_1).unwrap(),
            &vk,
            &ReceiptVerifyOptions::default(),
        )
        .expect("poll_1 receipt must verify");
        let cs_1 = &ver_1.receipt.credential_subject;
        assert!(
            cs_1.branches
                .iter()
                .any(|b| b.operation_id == "shop.failStep"),
            "executed failStep must be in VC branches: {rcp_1}"
        );
        assert!(
            !cs_1.branches.iter().any(|b| {
                b.operation_id == "untrusted.secretOrders" || b.operation_id == "shop.createOrder"
            }),
            "unexecuted SUBMITTED steps must NOT be in VC branches: {rcp_1}"
        );
        let ts_1 = cs_1.taint_summary.expect("poll_1 taintSummary");
        assert!(!ts_1.untrusted_input, "false untrustedInput: {rcp_1}");
        assert!(!ts_1.sensitive_access, "false sensitiveAccess: {rcp_1}");
        assert!(!ts_1.side_effect, "false sideEffect: {rcp_1}");

        // 2. Step `s1` fails BEFORE branch invocation (missing/null required Boolean! for `@include`) -> `s1` is `FAILED` with `t2_calls == 0`,
        // and `s2` stays `SUBMITTED` with `m_calls == 0`. Neither `s1` nor `s2` may appear in provenance, VC `branches`, or `taintSummary`.
        q_calls.store(0, Ordering::SeqCst);
        t2_calls.store(0, Ordering::SeqCst);
        m_calls.store(0, Ordering::SeqCst);
        let (st_2, b_2, raw_2) = post_graphql(
            &app,
            "key-operator",
            json!({
                "query": r#"mutation {
                    gap {
                        submitTask(input: {
                            strategy: DAG
                            steps: [
                                { id: "s0", gapql: "query { getFlag { ok } }" }
                                {
                                    id: "s1"
                                    dependsOn: ["s0"]
                                    bindings: [{ fromStep: "s0", path: "/nonexistent/flag", toVar: "fetch", mode: VALUE, onMissing: PASS_NULL }]
                                    gapql: "query($fetch: Boolean) { secretOrders @include(if: $fetch) { id note } }"
                                }
                                { id: "s2", dependsOn: ["s1"], gapql: "mutation { createOrder(sku: \"never-2\") { id ok } }" }
                            ]
                        }) { id state }
                    }
                }"#
            }),
        )
        .await;
        assert_eq!(st_2, StatusCode::OK, "submit 2: {raw_2}");
        let tid_2 = b_2["data"]["gap"]["submitTask"]["id"]
            .as_str()
            .expect("tid_2")
            .to_owned();
        let (poll_2, raw_poll_2) = poll_task_terminal(&app, &tid_2, true).await;
        assert_eq!(
            poll_2["data"]["gap"]["task"]["state"], "FAILED",
            "poll 2: {raw_poll_2}"
        );
        assert_eq!(q_calls.load(Ordering::SeqCst), 1);
        assert_eq!(t2_calls.load(Ordering::SeqCst), 0);
        assert_eq!(m_calls.load(Ordering::SeqCst), 0);

        let prov_2 = poll_2["extensions"]["gap"]["provenance"]
            .as_array()
            .expect("poll_2 provenance");
        assert!(
            prov_2.iter().any(|p| p["operation"] == "shop.getFlag"),
            "executed getFlag must be in provenance: {raw_poll_2}"
        );
        assert!(
            !prov_2
                .iter()
                .any(|p| p["operation"] == "untrusted.secretOrders"
                    || p["operation"] == "shop.createOrder"),
            "pre-branch FAILED/SUBMITTED steps must NOT appear in provenance: {raw_poll_2}"
        );
        let rcp_2 = &poll_2["extensions"]["gap"]["receipt"];
        let ver_2 = verify_execution_receipt_json(
            &serde_json::to_string(rcp_2).unwrap(),
            &vk,
            &ReceiptVerifyOptions::default(),
        )
        .expect("poll_2 receipt must verify");
        let cs_2 = &ver_2.receipt.credential_subject;
        assert!(
            !cs_2.branches.iter().any(|b| {
                b.operation_id == "untrusted.secretOrders" || b.operation_id == "shop.createOrder"
            }),
            "pre-branch FAILED/SUBMITTED steps must NOT appear in VC branches: {rcp_2}"
        );
        let ts_2 = cs_2.taint_summary.expect("poll_2 taintSummary");
        assert!(!ts_2.untrusted_input, "false untrustedInput: {rcp_2}");
        assert!(!ts_2.sensitive_access, "false sensitiveAccess: {rcp_2}");
        assert!(!ts_2.side_effect, "false sideEffect: {rcp_2}");
    }

    struct R20ForeachFactory {
        q_calls: Arc<AtomicUsize>,
        t2_calls: Arc<AtomicUsize>,
    }

    impl BranchFactory for R20ForeachFactory {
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
type BatchOut { items: [Boolean!]! }
type Order { id: ID! sku: String! }
type Query {
    getBatchMixed: BatchOut!
    getBatchAllFalse: BatchOut!
    orders(first: Int): [Order!]!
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
                        spec_hash: "a1".repeat(32),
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
                            mk_op("getBatchMixed"),
                            mk_op("getBatchAllFalse"),
                            mk_op("orders"),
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
                            q_calls.fetch_add(1, Ordering::SeqCst);
                            let row = if req.operation == "getBatchMixed"
                                || req.operation == "shop.getBatchMixed"
                            {
                                json!({ "items": [false, true] })
                            } else if req.operation == "getBatchAllFalse"
                                || req.operation == "shop.getBatchAllFalse"
                            {
                                json!({ "items": [false, false] })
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
type SecretOrder { id: ID! note: String! }
type Query {
    secretOrders: [SecretOrder!]! @auth(policy: "secret")
}
"#;
                    let desc = ConnectorDescription {
                        connector_id: bid.clone(),
                        connector_version: "1.0.0".to_owned(),
                        ngc_version: "gap/0.1".to_owned(),
                        protocol: ProtoProtocol::Grpc as i32,
                        spec_hash: "a2".repeat(32),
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
                        .on_query(move |req, _| {
                            t2_calls.fetch_add(1, Ordering::SeqCst);
                            let count = req.foreach.len().max(1);
                            let mut chunks: Vec<
                                Result<QueryResponse, gap_core::error::NgcErrorInfo>,
                            > = (0..count)
                                .map(|i| {
                                    Ok(QueryResponse {
                                        chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                            foreach_index: u32::try_from(i).unwrap_or(0),
                                            rows: vec![json_map_to_prost_struct(
                                                json!({ "id": "sec-1", "note": "untrusted" })
                                                    .as_object()
                                                    .unwrap(),
                                            )],
                                            last_for_index: true,
                                            error: None,
                                        })),
                                    })
                                })
                                .collect();
                            chunks.push(Ok(QueryResponse {
                                chunk: Some(query_response::Chunk::Complete(Complete {
                                    upstream_calls: 1,
                                    ..Complete::default()
                                })),
                            }));
                            Ok(Box::pin(stream::iter(chunks)))
                        });
                    wrap_connector(&branch.id, conn).await
                }
            })
        }
    }

    // spec: FLOW-003, FLOW-006, FLOW-008, REC-009
    #[tokio::test]
    async fn r20_p2_bug4_submit_task_foreach_item_include_directive_and_runtime_tracker() {
        let dir = TempDir::new().unwrap();
        let openapi_path = dir.path().join("shop.openapi.json");
        fs::write(
            &openapi_path,
            serde_json::to_vec(&json!({
                "openapi": "3.0.3",
                "info": { "title": "R20 Foreach", "version": "1.0.0" },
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

        // 1. Mixed `[false, true]` `FOREACH_ITEM` -> `@include(if: $useSecret)` must succeed,
        // execute `secretOrders` once, and record `untrusted.secretOrders` in `TaskStepRuntimeTracker` (provenance & VC).
        let (st_mix, b_mix, raw_mix) = post_graphql(
            &app,
            "key-operator",
            json!({
                "query": r#"mutation {
                    gap {
                        submitTask(input: {
                            strategy: DAG
                            steps: [
                                { id: "s0", gapql: "query { getBatchMixed { items } }" }
                                {
                                    id: "s1"
                                    dependsOn: ["s0"]
                                    bindings: [{ fromStep: "s0", path: "/getBatchMixed/items/[*]", toVar: "useSecret", mode: FOREACH_ITEM }]
                                    gapql: "query($useSecret: Boolean = false) { secretOrders @include(if: $useSecret) { id note } }"
                                }
                                { id: "s2", dependsOn: ["s1"], gapql: "query { orders { id } }" }
                            ]
                        }) { id state }
                    }
                }"#
            }),
        )
        .await;
        assert_eq!(st_mix, StatusCode::OK, "submit mixed: {raw_mix}");
        let tid_mix = b_mix["data"]["gap"]["submitTask"]["id"]
            .as_str()
            .expect("tid_mix")
            .to_owned();
        let (poll_mix, raw_poll_mix) = poll_task_terminal(&app, &tid_mix, true).await;
        assert_eq!(
            poll_mix["data"]["gap"]["task"]["state"], "COMPLETED",
            "mixed FOREACH_ITEM must complete: {raw_poll_mix}"
        );
        assert_eq!(t2_calls.load(Ordering::SeqCst), 1);
        assert_eq!(q_calls.load(Ordering::SeqCst), 2);
        let prov_mix = poll_mix["extensions"]["gap"]["provenance"]
            .as_array()
            .expect("poll_mix provenance");
        assert!(
            prov_mix
                .iter()
                .any(|p| p["operation"] == "untrusted.secretOrders" && p["trust"] == "T2"),
            "mixed FOREACH_ITEM provenance must include untrusted.secretOrders: {raw_poll_mix}"
        );
        let ver_mix = verify_execution_receipt_json(
            &serde_json::to_string(&poll_mix["extensions"]["gap"]["receipt"]).unwrap(),
            &vk,
            &ReceiptVerifyOptions::default(),
        )
        .expect("poll_mix receipt must verify");
        assert!(
            ver_mix
                .receipt
                .credential_subject
                .branches
                .iter()
                .any(|b| b.operation_id == "untrusted.secretOrders" && b.trust_tier == "T2"),
            "mixed FOREACH_ITEM VC branches must include untrusted.secretOrders"
        );
        let ts_mix = ver_mix
            .receipt
            .credential_subject
            .taint_summary
            .expect("poll_mix taintSummary");
        assert!(ts_mix.untrusted_input);
        assert!(ts_mix.sensitive_access);

        // 2. All-false `[false, false]` `FOREACH_ITEM` -> `@include(if: $useSecret)` must complete with `t2_calls == 0`
        // and MUST NOT attribute `untrusted.secretOrders` in provenance, VC `branches`, or `taintSummary`.
        q_calls.store(0, Ordering::SeqCst);
        t2_calls.store(0, Ordering::SeqCst);
        let (st_false, b_false, raw_false) = post_graphql(
            &app,
            "key-operator",
            json!({
                "query": r#"mutation {
                    gap {
                        submitTask(input: {
                            strategy: DAG
                            steps: [
                                { id: "s0", gapql: "query { getBatchAllFalse { items } }" }
                                {
                                    id: "s1"
                                    dependsOn: ["s0"]
                                    bindings: [{ fromStep: "s0", path: "/getBatchAllFalse/items/[*]", toVar: "useSecret", mode: FOREACH_ITEM }]
                                    gapql: "query($useSecret: Boolean = false) { secretOrders @include(if: $useSecret) { id note } }"
                                }
                                { id: "s2", dependsOn: ["s1"], gapql: "query { orders { id } }" }
                            ]
                        }) { id state }
                    }
                }"#
            }),
        )
        .await;
        assert_eq!(st_false, StatusCode::OK, "submit all-false: {raw_false}");
        let tid_false = b_false["data"]["gap"]["submitTask"]["id"]
            .as_str()
            .expect("tid_false")
            .to_owned();
        let (poll_false, raw_poll_false) = poll_task_terminal(&app, &tid_false, true).await;
        assert_eq!(
            poll_false["data"]["gap"]["task"]["state"], "COMPLETED",
            "all-false FOREACH_ITEM must complete: {raw_poll_false}"
        );
        assert_eq!(t2_calls.load(Ordering::SeqCst), 0);
        assert_eq!(q_calls.load(Ordering::SeqCst), 2);
        let prov_false = poll_false["extensions"]["gap"]["provenance"]
            .as_array()
            .expect("poll_false provenance");
        assert!(
            !prov_false
                .iter()
                .any(|p| p["operation"] == "untrusted.secretOrders"),
            "all-false FOREACH_ITEM provenance must NOT attribute skipped untrusted.secretOrders: {raw_poll_false}"
        );
        let ver_false = verify_execution_receipt_json(
            &serde_json::to_string(&poll_false["extensions"]["gap"]["receipt"]).unwrap(),
            &vk,
            &ReceiptVerifyOptions::default(),
        )
        .expect("poll_false receipt must verify");
        assert!(
            !ver_false
                .receipt
                .credential_subject
                .branches
                .iter()
                .any(|b| b.operation_id == "untrusted.secretOrders"),
            "all-false FOREACH_ITEM VC branches must NOT attribute skipped untrusted.secretOrders"
        );
        let ts_false = ver_false
            .receipt
            .credential_subject
            .taint_summary
            .expect("poll_false taintSummary");
        assert!(!ts_false.untrusted_input);
        assert!(!ts_false.sensitive_access);
    }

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
                && b_pipe_union["data"]["gap"]["pipeline"]["steps"][0]["data"]["searchEntities"][1]
                    ["publicNote"]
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
    async fn r22_p2_bug2_submit_task_on_missing_skip_excludes_unexecuted_t2_from_task_poll_and_vc()
    {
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

    // spec: FLOW-003, FLOW-006, FLOW-008, REC-009, SEC-083
    #[tokio::test]
    async fn r22_p2_bug3_run_pipeline_deny_and_cancel_exclude_all_false_foreach_from_provenance_and_vc()
     {
        use std::sync::atomic::{AtomicUsize, Ordering};

        #[derive(Clone)]
        struct R22PipelineSuspendFactory {
            q_calls: Arc<AtomicUsize>,
            m_calls: Arc<AtomicUsize>,
            t2_calls: Arc<AtomicUsize>,
        }

        impl BranchFactory for R22PipelineSuspendFactory {
            fn build_branch<'a>(
                &'a self,
                _server_file: &'a ServerFile,
                _branch_index: usize,
                branch: &'a gap_core::config::BranchSpec,
                _branch_uid: BranchUid,
            ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
                let bid = branch.id.as_str().to_owned();
                let q_calls = Arc::clone(&self.q_calls);
                let m_calls = Arc::clone(&self.m_calls);
                let t2_calls = Arc::clone(&self.t2_calls);
                Box::pin(async move {
                    if bid == "shop" {
                        let sdl = r#"
type BatchItems { items: [Boolean!]! }
type MutAck { id: ID! ok: Boolean! }
type Query {
    getBatchItems: BatchItems! @cost(weight: 1)
}
type Mutation {
    chargeCard(amount: Int!): MutAck! @sideEffect(level: IRREVERSIBLE) @compensate(with: "refundCard")
    refundCard(compensationToken: String): Boolean! @sideEffect(level: NONE)
}
"#;
                        let desc = ConnectorDescription {
                            connector_id: bid.clone(),
                            connector_version: "1.0.0".to_owned(),
                            ngc_version: "gap/0.1".to_owned(),
                            protocol: ProtoProtocol::Grpc as i32,
                            spec_hash: "64".repeat(32),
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
                                    name: "getBatchItems".to_owned(),
                                    kind: OpKind::Query as i32,
                                    description: "getBatchItems".to_owned(),
                                    side_effect_hint: SideEffectHint::SeNone as i32,
                                    idempotent_hint: true,
                                    cost_weight: 1,
                                    ..OperationDescriptor::default()
                                },
                                OperationDescriptor {
                                    name: "chargeCard".to_owned(),
                                    kind: OpKind::Mutation as i32,
                                    description: "chargeCard".to_owned(),
                                    side_effect_hint: SideEffectHint::SeIrreversible as i32,
                                    idempotent_hint: false,
                                    compensation_operation: "refundCard".to_owned(),
                                    cost_weight: 1,
                                    ..OperationDescriptor::default()
                                },
                                OperationDescriptor {
                                    name: "refundCard".to_owned(),
                                    kind: OpKind::Mutation as i32,
                                    description: "refundCard".to_owned(),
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
                            .on_query(move |_, _| {
                                q_calls.fetch_add(1, Ordering::SeqCst);
                                let row = json!({ "items": [false, false] });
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
                                let n = m_calls.fetch_add(1, Ordering::SeqCst) + 1;
                                let res = json!({ "id": format!("mut-{n}"), "ok": true });
                                Ok(MutateResponse {
                                    outcome: MutationOutcome::OutcomeApplied as i32,
                                    was_replayed: false,
                                    result: Some(json_map_to_prost_struct(
                                        res.as_object().unwrap(),
                                    )),
                                    dry_run_report: None,
                                    compensation_token: format!("tok-{n}"),
                                    error: None,
                                })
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
                            spec_hash: "65".repeat(32),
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
                "info": { "title": "R22 P2 Bug3", "version": "1.0.0" },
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
        let hash_ap = hex_encode(&blake3_hash(b"key-approver"));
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
[[api_keys]]
id = "approver"
key_hash = "{hash_ap}"
tenant = "acme"
scopes = ["read:all", "mutate:run", "approve:decide"]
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
        let m_calls = Arc::new(AtomicUsize::new(0));
        let t2_calls = Arc::new(AtomicUsize::new(0));
        let asm = assemble(
            &sf,
            &R22PipelineSuspendFactory {
                q_calls: Arc::clone(&q_calls),
                m_calls: Arc::clone(&m_calls),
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

        let assert_no_t2_prov_vc = |body: &Value, raw: &str, label: &str| {
            let prov = body["extensions"]["gap"]["provenance"]
                .as_array()
                .unwrap_or_else(|| panic!("{label} missing provenance: {raw}"));
            assert!(
                prov.iter().any(|p| p["operation"] == "shop.getBatchItems"),
                "{label} executed s0 must remain in provenance: {raw}"
            );
            assert!(
                !prov
                    .iter()
                    .any(|p| p["operation"] == "untrusted.secretOrders" || p["stepId"] == "s1"),
                "{label} provenance must exclude unexecuted T2 step s1: {raw}"
            );
            let rcp = &body["extensions"]["gap"]["receipt"];
            let ver = verify_execution_receipt_json(
                &serde_json::to_string(rcp).unwrap(),
                &vk,
                &ReceiptVerifyOptions::default(),
            )
            .unwrap_or_else(|e| panic!("{label} receipt verify ({e}): {raw}"));
            assert!(
                !ver.receipt
                    .credential_subject
                    .branches
                    .iter()
                    .any(|b| b.operation_id == "untrusted.secretOrders"),
                "{label} VC branches must exclude unexecuted T2 step s1: {rcp:?}"
            );
            let ts = ver
                .receipt
                .credential_subject
                .taint_summary
                .unwrap_or_else(|| panic!("{label} missing taintSummary"));
            assert!(
                !ts.untrusted_input && !ts.sensitive_access,
                "{label} taintSummary must have untrustedInput=false & sensitiveAccess=false: {ts:?}"
            );
        };

        let pipeline_query = r#"mutation {
            gap {
                runPipeline(input: {
                    steps: [
                        { id: "s0", gapql: "query { getBatchItems { items } }" }
                        {
                            id: "s1"
                            dependsOn: ["s0"]
                            bindings: [{ fromStep: "s0", path: "/getBatchItems/items/[*]", toVar: "useSecret", mode: FOREACH_ITEM }]
                            gapql: "query($useSecret: Boolean = false) { secretOrders @include(if: $useSecret) { id note } }"
                        }
                        {
                            id: "s2"
                            dependsOn: ["s1"]
                            gapql: "mutation { chargeCard(amount: 10) { id ok } }"
                        }
                    ]
                }) {
                    taskId
                    state
                    pendingApproval { id action sideEffect }
                }
            }
        }"#;

        // 1. `runPipeline` with prior `FOREACH_ITEM` all-false `@include` -> `INPUT_REQUIRED` -> `decideApproval(DENY)`.
        t2_calls.store(0, Ordering::SeqCst);
        m_calls.store(0, Ordering::SeqCst);
        let (st_rp1, b_rp1, raw_rp1) =
            post_graphql(&app, "key-operator", json!({ "query": pipeline_query })).await;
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
                "query": format!(r#"mutation {{ gap {{ decideApproval(taskId: "{tid_1}", approvalId: "{aid_1}", decision: DENY, note: "deny-all-false") {{ id state }} }} }}"#),
                "extensions": { "gap": { "features": ["executionReceipt"] } }
            }),
        )
        .await;
        assert_eq!(st_dec1, StatusCode::OK, "dec1: {raw_dec1}");
        assert_eq!(b_dec1["data"]["gap"]["decideApproval"]["state"], "REJECTED");
        assert_eq!(t2_calls.load(Ordering::SeqCst), 0);
        assert_eq!(m_calls.load(Ordering::SeqCst), 0);
        assert_no_t2_prov_vc(&b_dec1, &raw_dec1, "decideApproval(DENY)");

        // 2. `runPipeline` with prior `FOREACH_ITEM` all-false `@include` -> `INPUT_REQUIRED` -> `cancelTask`.
        t2_calls.store(0, Ordering::SeqCst);
        m_calls.store(0, Ordering::SeqCst);
        let (st_rp2, b_rp2, raw_rp2) =
            post_graphql(&app, "key-operator", json!({ "query": pipeline_query })).await;
        assert_eq!(st_rp2, StatusCode::OK, "rp2: {raw_rp2}");
        let tid_2 = b_rp2["data"]["gap"]["runPipeline"]["taskId"]
            .as_str()
            .unwrap()
            .to_owned();

        let (st_can2, b_can2, raw_can2) = post_graphql(
            &app,
            "key-operator",
            json!({
                "query": format!(r#"mutation {{ gap {{ cancelTask(id: "{tid_2}", reason: "cancel-all-false") {{ id state }} }} }}"#),
                "extensions": { "gap": { "features": ["executionReceipt"] } }
            }),
        )
        .await;
        assert_eq!(st_can2, StatusCode::OK, "cancel2: {raw_can2}");
        assert_eq!(b_can2["data"]["gap"]["cancelTask"]["state"], "CANCELED");
        assert_eq!(t2_calls.load(Ordering::SeqCst), 0);
        assert_eq!(m_calls.load(Ordering::SeqCst), 0);
        assert_no_t2_prov_vc(&b_can2, &raw_can2, "cancelTask");

        // 3. `runPipeline` with prior `FOREACH_ITEM` all-false `@include` -> `INPUT_REQUIRED` -> expired approval.
        t2_calls.store(0, Ordering::SeqCst);
        m_calls.store(0, Ordering::SeqCst);
        let (st_rp3, b_rp3, raw_rp3) =
            post_graphql(&app, "key-operator", json!({ "query": pipeline_query })).await;
        assert_eq!(st_rp3, StatusCode::OK, "rp3: {raw_rp3}");
        let tid_3 = b_rp3["data"]["gap"]["runPipeline"]["taskId"]
            .as_str()
            .unwrap()
            .to_owned();
        let aid_3 = b_rp3["data"]["gap"]["runPipeline"]["pendingApproval"]["id"]
            .as_str()
            .unwrap()
            .to_owned();
        {
            use gap_core::ids::TenantId;
            use gap_store::tasks::{TaskStatus, TaskStore as _, TaskTransitionRequest};
            let store = gap_store::tasks::SqliteTaskStore::open(dir.path().join("state/tasks.db"))
                .expect("open tasks.db");
            let tid: gap_core::ids::TaskId = tid_3.parse().expect("parse tid_3");
            let scope = TenantId::new("acme").unwrap().scope();
            let rec = store.get_task(&scope, tid).unwrap().unwrap();
            let mut payload: Value = serde_json::from_str(&rec.payload_json).unwrap();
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
        }
        let (st_exp3, b_exp3, raw_exp3) = post_graphql(
            &app,
            "key-approver",
            json!({
                "query": format!(r#"mutation {{ gap {{ decideApproval(taskId: "{tid_3}", approvalId: "{aid_3}", decision: APPROVE) {{ id state }} }} }}"#),
                "extensions": { "gap": { "features": ["executionReceipt"] } }
            }),
        )
        .await;
        assert_eq!(st_exp3, StatusCode::OK, "exp3: {raw_exp3}");
        assert_eq!(b_exp3["data"]["gap"]["decideApproval"]["state"], "REJECTED");
        assert_eq!(t2_calls.load(Ordering::SeqCst), 0);
        assert_eq!(m_calls.load(Ordering::SeqCst), 0);
        assert_no_t2_prov_vc(&b_exp3, &raw_exp3, "expired decideApproval");
    }

    // spec: FLOW-003, FLOW-006, FLOW-008, REC-009, INV-15
    #[tokio::test]
    async fn r23_p2_bug1_submit_task_reload_preserves_false_and_partial_foreach_runtime_provenance_and_vc()
     {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        #[derive(Clone)]
        struct R23ReloadFactory {
            q_calls: Arc<AtomicUsize>,
            t2_calls: Arc<AtomicUsize>,
            emit_true_second: Arc<AtomicBool>,
        }

        impl BranchFactory for R23ReloadFactory {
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
                let emit_true_second = Arc::clone(&self.emit_true_second);
                Box::pin(async move {
                    if bid == "shop" {
                        let sdl = r#"
type BatchItems { items: [Boolean!]! }
type Query {
    getBatchItems: BatchItems! @cost(weight: 1)
}
"#;
                        let desc = ConnectorDescription {
                            connector_id: bid.clone(),
                            connector_version: "1.0.0".to_owned(),
                            ngc_version: "gap/0.1".to_owned(),
                            protocol: ProtoProtocol::Grpc as i32,
                            spec_hash: "71".repeat(32),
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
                                name: "getBatchItems".to_owned(),
                                kind: OpKind::Query as i32,
                                description: "getBatchItems".to_owned(),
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
                                q_calls.fetch_add(1, Ordering::SeqCst);
                                let second = emit_true_second.load(Ordering::SeqCst);
                                let row = json!({ "items": [false, second] });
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
                            spec_hash: "72".repeat(32),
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
                "info": { "title": "R23 P2 Bug1", "version": "1.0.0" },
                "paths": {}
            }))
            .unwrap(),
        )
        .unwrap();
        let pol_dir = setup_policies(
            dir.path(),
            Some(
                r#"
@id("permit-operator-discover-all")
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
        let emit_true_second = Arc::new(AtomicBool::new(false));
        let factory = R23ReloadFactory {
            q_calls: Arc::clone(&q_calls),
            t2_calls: Arc::clone(&t2_calls),
            emit_true_second: Arc::clone(&emit_true_second),
        };

        let asm1 = assemble(&sf, &factory).await.unwrap();
        let app1 = gap_transport::router(Arc::clone(&asm1.app_state));

        let submit_query = r#"mutation {
            gap {
                submitTask(input: {
                    strategy: DAG
                    steps: [
                        { id: "s0", gapql: "query { getBatchItems { items } }" }
                        {
                            id: "s1"
                            dependsOn: ["s0"]
                            bindings: [{ fromStep: "s0", path: "/getBatchItems/items/[*]", toVar: "useSecret", mode: FOREACH_ITEM }]
                            gapql: "query($useSecret: Boolean = false) { secretOrders @include(if: $useSecret) { id note } }"
                        }
                    ]
                }) { id state }
            }
        }"#;

        let poll_completed = |app: axum::Router, tid: String| async move {
            for _ in 0..80 {
                tokio::time::sleep(std::time::Duration::from_millis(25)).await;
                let (st, body, raw) = post_graphql(
                    &app,
                    "key-operator",
                    json!({
                        "query": format!(r#"{{ gap {{ task(id: "{tid}") {{ id state steps {{ id state }} }} }} }}"#),
                        "extensions": { "gap": { "features": ["executionReceipt"] } }
                    }),
                )
                .await;
                assert_eq!(st, StatusCode::OK, "poll: {raw}");
                if body["data"]["gap"]["task"]["state"] == "COMPLETED" {
                    return (body, raw);
                }
            }
            panic!("task {tid} did not complete in time");
        };

        // Case 1: all-false non-empty batch `[false, false]` -> T2 unexecuted live AND after fresh SQLite reload.
        let (st_sub1, b_sub1, raw_sub1) =
            post_graphql(&app1, "key-operator", json!({ "query": submit_query })).await;
        assert_eq!(st_sub1, StatusCode::OK, "sub1: {raw_sub1}");
        let tid1 = b_sub1["data"]["gap"]["submitTask"]["id"]
            .as_str()
            .unwrap()
            .to_owned();
        let (b_live1, raw_live1) = poll_completed(app1.clone(), tid1.clone()).await;
        assert_eq!(t2_calls.load(Ordering::SeqCst), 0);

        let check_false_batch = |body: &Value, raw: &str, vk: &_, label: &str| {
            let prov = body["extensions"]["gap"]["provenance"]
                .as_array()
                .unwrap_or_else(|| panic!("{label} missing provenance: {raw}"));
            assert!(
                prov.iter().any(|p| p["operation"] == "shop.getBatchItems"),
                "{label} must preserve s0 in provenance: {raw}"
            );
            assert!(
                !prov
                    .iter()
                    .any(|p| p["operation"] == "untrusted.secretOrders" || p["stepId"] == "s1"),
                "{label} provenance must exclude unexecuted T2 step s1: {raw}"
            );
            let rcp = &body["extensions"]["gap"]["receipt"];
            let ver = verify_execution_receipt_json(
                &serde_json::to_string(rcp).unwrap(),
                vk,
                &ReceiptVerifyOptions::default(),
            )
            .unwrap_or_else(|e| panic!("{label} receipt verify ({e}): {raw}"));
            assert!(
                !ver.receipt
                    .credential_subject
                    .branches
                    .iter()
                    .any(|b| b.operation_id == "untrusted.secretOrders"),
                "{label} VC branches must exclude unexecuted T2 step s1: {rcp:?}"
            );
            let ts = ver
                .receipt
                .credential_subject
                .taint_summary
                .unwrap_or_else(|| panic!("{label} missing taintSummary"));
            assert!(
                !ts.untrusted_input && !ts.sensitive_access && !ts.side_effect,
                "{label} taintSummary must be clean: {ts:?}"
            );
        };

        let vk1 = asm1
            .app_state
            .receipt_config
            .signing_key
            .as_ref()
            .unwrap()
            .verifying_key()
            .unwrap();
        check_false_batch(&b_live1, &raw_live1, &vk1, "live false_batch");

        // Positive control `[false, true]` on asm1 BEFORE reload so both cases survive SQLite reload.
        emit_true_second.store(true, Ordering::SeqCst);
        let (st_sub2, b_sub2, raw_sub2) =
            post_graphql(&app1, "key-operator", json!({ "query": submit_query })).await;
        assert_eq!(st_sub2, StatusCode::OK, "sub2: {raw_sub2}");
        let tid2 = b_sub2["data"]["gap"]["submitTask"]["id"]
            .as_str()
            .unwrap()
            .to_owned();
        let _ = poll_completed(app1, tid2.clone()).await;
        assert_eq!(t2_calls.load(Ordering::SeqCst), 1);

        drop(asm1);

        // Fresh assemble() on the SAME SQLite DB (empty in-memory TaskStepRuntimeTracker).
        let asm2 = assemble(&sf, &factory).await.unwrap();
        let app2 = gap_transport::router(Arc::clone(&asm2.app_state));
        let vk2 = asm2
            .app_state
            .receipt_config
            .signing_key
            .as_ref()
            .unwrap()
            .verifying_key()
            .unwrap();

        let (st_rel1, b_rel1, raw_rel1) = post_graphql(
            &app2,
            "key-operator",
            json!({
                "query": format!(r#"{{ gap {{ task(id: "{tid1}") {{ id state steps {{ id state }} }} }} }}"#),
                "extensions": { "gap": { "features": ["executionReceipt"] } }
            }),
        )
        .await;
        assert_eq!(st_rel1, StatusCode::OK, "reload1: {raw_rel1}");
        check_false_batch(&b_rel1, &raw_rel1, &vk2, "reloaded false_batch");

        let (st_rel2, b_rel2, raw_rel2) = post_graphql(
            &app2,
            "key-operator",
            json!({
                "query": format!(r#"{{ gap {{ task(id: "{tid2}") {{ id state steps {{ id state }} }} }} }}"#),
                "extensions": { "gap": { "features": ["executionReceipt"] } }
            }),
        )
        .await;
        assert_eq!(st_rel2, StatusCode::OK, "reload2: {raw_rel2}");
        let prov2 = b_rel2["extensions"]["gap"]["provenance"]
            .as_array()
            .unwrap();
        assert!(
            prov2
                .iter()
                .any(|p| p["operation"] == "untrusted.secretOrders"),
            "reloaded partial_true must retain executed T2 provenance: {raw_rel2}"
        );
        let ver2 = verify_execution_receipt_json(
            &serde_json::to_string(&b_rel2["extensions"]["gap"]["receipt"]).unwrap(),
            &vk2,
            &ReceiptVerifyOptions::default(),
        )
        .unwrap();
        assert!(
            ver2.receipt
                .credential_subject
                .branches
                .iter()
                .any(|b| b.operation_id == "untrusted.secretOrders"),
            "reloaded partial_true VC branches must retain executed T2 branch"
        );
        assert!(
            ver2.receipt
                .credential_subject
                .taint_summary
                .unwrap()
                .untrusted_input,
            "reloaded partial_true taintSummary.untrustedInput must be true"
        );
    }

    // spec: FLOW-006, FLOW-008, FLOW-011, REC-009, SEC-083
    #[tokio::test]
    async fn r23_p2_bug2_run_pipeline_multiwave_false_foreach_t2_allows_t0_saga_rollback_and_does_not_poison_session()
     {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        #[derive(Clone)]
        struct R23MultiwaveSagaFactory {
            q_calls: Arc<AtomicUsize>,
            m_calls: Arc<AtomicUsize>,
            comp_calls: Arc<AtomicUsize>,
            t2_calls: Arc<AtomicUsize>,
            include_true: Arc<AtomicBool>,
        }

        impl BranchFactory for R23MultiwaveSagaFactory {
            fn build_branch<'a>(
                &'a self,
                _server_file: &'a ServerFile,
                _branch_index: usize,
                branch: &'a gap_core::config::BranchSpec,
                _branch_uid: BranchUid,
            ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
                let bid = branch.id.as_str().to_owned();
                let q_calls = Arc::clone(&self.q_calls);
                let m_calls = Arc::clone(&self.m_calls);
                let comp_calls = Arc::clone(&self.comp_calls);
                let t2_calls = Arc::clone(&self.t2_calls);
                let include_true = Arc::clone(&self.include_true);
                Box::pin(async move {
                    if bid == "shop" {
                        let sdl = r#"
type BatchItems { items: [Boolean!]! }
type MutAck { id: ID! ok: Boolean! }
type Query {
    getBatchItems: BatchItems! @cost(weight: 1)
}
type Mutation {
    chargeCard(amount: Int!): MutAck! @sideEffect(level: REVERSIBLE) @compensate(with: "refundCard")
    refundCard(compensationToken: String): Boolean! @sideEffect(level: NONE)
    deleteSafe(id: ID!): MutAck! @sideEffect(level: IRREVERSIBLE) @compensate(with: "refundCard")
}
"#;
                        let desc = ConnectorDescription {
                            connector_id: bid.clone(),
                            connector_version: "1.0.0".to_owned(),
                            ngc_version: "gap/0.1".to_owned(),
                            protocol: ProtoProtocol::Grpc as i32,
                            spec_hash: "73".repeat(32),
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
                                    name: "getBatchItems".to_owned(),
                                    kind: OpKind::Query as i32,
                                    description: "getBatchItems".to_owned(),
                                    side_effect_hint: SideEffectHint::SeNone as i32,
                                    idempotent_hint: true,
                                    cost_weight: 1,
                                    ..OperationDescriptor::default()
                                },
                                OperationDescriptor {
                                    name: "chargeCard".to_owned(),
                                    kind: OpKind::Mutation as i32,
                                    description: "chargeCard".to_owned(),
                                    side_effect_hint: SideEffectHint::SeReversible as i32,
                                    idempotent_hint: false,
                                    compensation_operation: "refundCard".to_owned(),
                                    cost_weight: 1,
                                    ..OperationDescriptor::default()
                                },
                                OperationDescriptor {
                                    name: "refundCard".to_owned(),
                                    kind: OpKind::Mutation as i32,
                                    description: "refundCard".to_owned(),
                                    side_effect_hint: SideEffectHint::SeNone as i32,
                                    idempotent_hint: true,
                                    cost_weight: 1,
                                    ..OperationDescriptor::default()
                                },
                                OperationDescriptor {
                                    name: "deleteSafe".to_owned(),
                                    kind: OpKind::Mutation as i32,
                                    description: "deleteSafe".to_owned(),
                                    side_effect_hint: SideEffectHint::SeIrreversible as i32,
                                    idempotent_hint: false,
                                    compensation_operation: "refundCard".to_owned(),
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
                            .on_query(move |_, _| {
                                q_calls.fetch_add(1, Ordering::SeqCst);
                                let items = if include_true.load(Ordering::SeqCst) {
                                    json!([false, true])
                                } else {
                                    json!([false, false])
                                };
                                let row = json!({ "items": items });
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
                            .on_mutate(move |req, _| {
                                if req.operation.ends_with("refundCard") {
                                    comp_calls.fetch_add(1, Ordering::SeqCst);
                                    let res = Value::Bool(true);
                                    let mut m = serde_json::Map::new();
                                    m.insert("refundCard".to_owned(), res);
                                    return Ok(MutateResponse {
                                        outcome: MutationOutcome::OutcomeApplied as i32,
                                        was_replayed: false,
                                        result: Some(json_map_to_prost_struct(&m)),
                                        dry_run_report: None,
                                        compensation_token: String::new(),
                                        error: None,
                                    });
                                }
                                let n = m_calls.fetch_add(1, Ordering::SeqCst) + 1;
                                let res = json!({ "id": format!("mut-{n}"), "ok": true });
                                Ok(MutateResponse {
                                    outcome: MutationOutcome::OutcomeApplied as i32,
                                    was_replayed: false,
                                    result: Some(json_map_to_prost_struct(
                                        res.as_object().unwrap(),
                                    )),
                                    dry_run_report: None,
                                    compensation_token: format!("tok-{n}"),
                                    error: None,
                                })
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
                            spec_hash: "74".repeat(32),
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
                "info": { "title": "R23 P2 Bug2", "version": "1.0.0" },
                "paths": {}
            }))
            .unwrap(),
        )
        .unwrap();
        let pol_dir = setup_policies(
            dir.path(),
            Some(
                r#"
@id("permit-operator-discover-all")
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
        let hash_ap = hex_encode(&blake3_hash(b"key-approver"));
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
[[api_keys]]
id = "approver"
key_hash = "{hash_ap}"
tenant = "acme"
scopes = ["read:all", "mutate:run", "approve:decide"]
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
        let m_calls = Arc::new(AtomicUsize::new(0));
        let comp_calls = Arc::new(AtomicUsize::new(0));
        let t2_calls = Arc::new(AtomicUsize::new(0));
        let include_true = Arc::new(AtomicBool::new(false));
        let asm = assemble(
            &sf,
            &R23MultiwaveSagaFactory {
                q_calls: Arc::clone(&q_calls),
                m_calls: Arc::clone(&m_calls),
                comp_calls: Arc::clone(&comp_calls),
                t2_calls: Arc::clone(&t2_calls),
                include_true: Arc::clone(&include_true),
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

        let dep_pipeline_query = r#"mutation {
            gap {
                runPipeline(input: {
                    saga: true
                    steps: [
                        { id: "s0", gapql: "query { getBatchItems { items } }" }
                        {
                            id: "s1"
                            dependsOn: ["s0"]
                            bindings: [{ fromStep: "s0", path: "/getBatchItems/items/[*]", toVar: "useSecret", mode: FOREACH_ITEM }]
                            gapql: "query($useSecret: Boolean = false) { secretOrders @include(if: $useSecret) { id note } }"
                        }
                        {
                            id: "s2"
                            dependsOn: ["s1"]
                            gapql: "mutation { chargeCard(amount: 42) { id ok } }"
                        }
                        {
                            id: "s3"
                            dependsOn: ["s2"]
                            bindings: [{ fromStep: "s2", path: "/chargeCard/id", toVar: "oid", mode: VALUE }]
                            gapql: "mutation($oid: ID!) { deleteSafe(id: $oid) { id ok } }"
                        }
                    ]
                }) {
                    taskId
                    state
                    pendingApproval { id action }
                }
            }
        }"#;

        let par_pipeline_query = r#"mutation {
            gap {
                runPipeline(input: {
                    saga: true
                    steps: [
                        { id: "s0", gapql: "query { getBatchItems { items } }" }
                        {
                            id: "s1"
                            dependsOn: ["s0"]
                            bindings: [{ fromStep: "s0", path: "/getBatchItems/items/[*]", toVar: "useSecret", mode: FOREACH_ITEM }]
                            gapql: "query($useSecret: Boolean = false) { secretOrders @include(if: $useSecret) { id note } }"
                        }
                        {
                            id: "s2"
                            dependsOn: ["s0"]
                            gapql: "mutation { chargeCard(amount: 42) { id ok } }"
                        }
                        {
                            id: "s3"
                            dependsOn: ["s2"]
                            bindings: [{ fromStep: "s2", path: "/chargeCard/id", toVar: "oid", mode: VALUE }]
                            gapql: "mutation($oid: ID!) { deleteSafe(id: $oid) { id ok } }"
                        }
                    ]
                }) {
                    taskId
                    state
                    pendingApproval { id action }
                }
            }
        }"#;

        let assert_clean_rollback_and_session =
            |body: &Value, raw: &str, expected_state: &str, label: &str, path_key: &str| {
                assert_eq!(
                    body["data"]["gap"][path_key]["state"], expected_state,
                    "{label}: {raw}"
                );
                let rcp = &body["extensions"]["gap"]["receipt"];
                let ver = verify_execution_receipt_json(
                    &serde_json::to_string(rcp).unwrap(),
                    &vk,
                    &ReceiptVerifyOptions::default(),
                )
                .unwrap_or_else(|e| panic!("{label} receipt verify ({e}): {raw}"));
                assert!(
                    !ver.receipt
                        .credential_subject
                        .branches
                        .iter()
                        .any(|b| b.operation_id == "untrusted.secretOrders"),
                    "{label} VC branches must exclude unexecuted T2: {rcp:?}"
                );
                let ts = ver
                    .receipt
                    .credential_subject
                    .taint_summary
                    .unwrap_or_else(|| panic!("{label} missing taintSummary"));
                assert!(
                    !ts.untrusted_input && !ts.sensitive_access && ts.side_effect,
                    "{label} taintSummary must have untrustedInput=false, sensitiveAccess=false, sideEffect=true: {ts:?}"
                );
            };

        let assert_session_not_poisoned = |app: axum::Router, label: &'static str| async move {
            let (st, body, raw) = post_graphql(
                &app,
                "key-operator",
                json!({
                    "query": r#"mutation { gap { runPipeline(input: { steps: [{ id: "chk", gapql: "mutation { refundCard(compensationToken: \"tok-ok\") }" }] }) { taskId state } } }"#,
                }),
            )
            .await;
            assert_eq!(
                st,
                StatusCode::OK,
                "{label} follow-up must not be 403-poisoned: {raw}"
            );
            assert_eq!(
                body["data"]["gap"]["runPipeline"]["state"], "COMPLETED",
                "{label} follow-up T0/NONE mutation must complete cleanly: {raw}"
            );
        };

        // SUBCASE 3A: dependent s2 on all-false T2 s1 -> decideApproval(DENY) rolls back cleanly.
        m_calls.store(0, Ordering::SeqCst);
        comp_calls.store(0, Ordering::SeqCst);
        t2_calls.store(0, Ordering::SeqCst);
        let (st_a, b_a, raw_a) =
            post_graphql(&app, "key-operator", json!({ "query": dep_pipeline_query })).await;
        assert_eq!(st_a, StatusCode::OK, "3A submit: {raw_a}");
        assert_eq!(t2_calls.load(Ordering::SeqCst), 0, "3A raw_a: {raw_a}");
        assert_eq!(m_calls.load(Ordering::SeqCst), 1, "3A raw_a: {raw_a}");
        let tid_a = b_a["data"]["gap"]["runPipeline"]["taskId"]
            .as_str()
            .unwrap()
            .to_owned();
        let aid_a = b_a["data"]["gap"]["runPipeline"]["pendingApproval"]["id"]
            .as_str()
            .unwrap()
            .to_owned();
        let (st_da, b_da, raw_da) = post_graphql(
            &app,
            "key-approver",
            json!({
                "query": format!(r#"mutation {{ gap {{ decideApproval(taskId: "{tid_a}", approvalId: "{aid_a}", decision: DENY) {{ id state error {{ code message }} }} }} }}"#),
                "extensions": { "gap": { "features": ["executionReceipt"] } }
            }),
        )
        .await;
        assert_eq!(st_da, StatusCode::OK, "3A deny: {raw_da}");
        assert_eq!(
            comp_calls.load(Ordering::SeqCst),
            1,
            "3A must run shop.refundCard"
        );
        assert_clean_rollback_and_session(&b_da, &raw_da, "REJECTED", "3A", "decideApproval");
        assert_session_not_poisoned(app.clone(), "3A").await;

        // SUBCASE 3B: dependent s2 on all-false T2 s1 -> cancelTask rolls back cleanly.
        m_calls.store(0, Ordering::SeqCst);
        comp_calls.store(0, Ordering::SeqCst);
        t2_calls.store(0, Ordering::SeqCst);
        let (st_b, b_b, raw_b) =
            post_graphql(&app, "key-operator", json!({ "query": dep_pipeline_query })).await;
        assert_eq!(st_b, StatusCode::OK, "3B submit: {raw_b}");
        assert_eq!(t2_calls.load(Ordering::SeqCst), 0, "3B raw_b: {raw_b}");
        assert_eq!(m_calls.load(Ordering::SeqCst), 1, "3B raw_b: {raw_b}");
        let tid_b = b_b["data"]["gap"]["runPipeline"]["taskId"]
            .as_str()
            .unwrap()
            .to_owned();
        let (st_cb, b_cb, raw_cb) = post_graphql(
            &app,
            "key-operator",
            json!({
                "query": format!(r#"mutation {{ gap {{ cancelTask(id: "{tid_b}") {{ id state error {{ code message }} }} }} }}"#),
                "extensions": { "gap": { "features": ["executionReceipt"] } }
            }),
        )
        .await;
        assert_eq!(st_cb, StatusCode::OK, "3B cancel: {raw_cb}");
        assert_eq!(
            comp_calls.load(Ordering::SeqCst),
            1,
            "3B must run shop.refundCard"
        );
        assert_clean_rollback_and_session(&b_cb, &raw_cb, "CANCELED", "3B", "cancelTask");
        assert_session_not_poisoned(app.clone(), "3B").await;

        // SUBCASE 3D: parallel s1 (all-false T2+@pii) & s2 (chargeCard) -> decideApproval(DENY) AND cancelTask.
        for use_cancel in [false, true] {
            m_calls.store(0, Ordering::SeqCst);
            comp_calls.store(0, Ordering::SeqCst);
            t2_calls.store(0, Ordering::SeqCst);
            let (st_d, b_d, raw_d) =
                post_graphql(&app, "key-operator", json!({ "query": par_pipeline_query })).await;
            assert_eq!(st_d, StatusCode::OK, "3D submit: {raw_d}");
            assert_eq!(t2_calls.load(Ordering::SeqCst), 0, "3D raw_d: {raw_d}");
            assert_eq!(m_calls.load(Ordering::SeqCst), 1, "3D raw_d: {raw_d}");
            let tid_d = b_d["data"]["gap"]["runPipeline"]["taskId"]
                .as_str()
                .unwrap()
                .to_owned();
            if use_cancel {
                let (st_cd, b_cd, raw_cd) = post_graphql(
                    &app,
                    "key-operator",
                    json!({
                        "query": format!(r#"mutation {{ gap {{ cancelTask(id: "{tid_d}") {{ id state error {{ code message }} }} }} }}"#),
                        "extensions": { "gap": { "features": ["executionReceipt"] } }
                    }),
                )
                .await;
                assert_eq!(st_cd, StatusCode::OK, "3D cancel: {raw_cd}");
                assert_eq!(
                    comp_calls.load(Ordering::SeqCst),
                    1,
                    "3D cancel must refund"
                );
                assert_clean_rollback_and_session(
                    &b_cd,
                    &raw_cd,
                    "CANCELED",
                    "3D-cancel",
                    "cancelTask",
                );
            } else {
                let aid_d = b_d["data"]["gap"]["runPipeline"]["pendingApproval"]["id"]
                    .as_str()
                    .unwrap()
                    .to_owned();
                let (st_dd, b_dd, raw_dd) = post_graphql(
                    &app,
                    "key-approver",
                    json!({
                        "query": format!(r#"mutation {{ gap {{ decideApproval(taskId: "{tid_d}", approvalId: "{aid_d}", decision: DENY) {{ id state error {{ code message }} }} }} }}"#),
                        "extensions": { "gap": { "features": ["executionReceipt"] } }
                    }),
                )
                .await;
                assert_eq!(st_dd, StatusCode::OK, "3D deny: {raw_dd}");
                assert_eq!(comp_calls.load(Ordering::SeqCst), 1, "3D deny must refund");
                assert_clean_rollback_and_session(
                    &b_dd,
                    &raw_dd,
                    "REJECTED",
                    "3D-deny",
                    "decideApproval",
                );
            }
            assert_session_not_poisoned(app.clone(), "3D").await;
        }

        // SUBCASE 3E: parallel s1 ([false, true] T2+@pii) & s2 (chargeCard REVERSIBLE) ->
        // s1 executes (t2_calls == 1) and s2 MUST pause with INPUT_REQUIRED BEFORE mutating (m_calls == 0).
        include_true.store(true, Ordering::SeqCst);
        m_calls.store(0, Ordering::SeqCst);
        comp_calls.store(0, Ordering::SeqCst);
        t2_calls.store(0, Ordering::SeqCst);
        let (st_e, b_e, raw_e) = post_graphql(
            &app,
            "key-operator",
            json!({
                "query": par_pipeline_query,
                "extensions": { "gap": { "features": ["executionReceipt"] } }
            }),
        )
        .await;
        assert_eq!(st_e, StatusCode::OK, "3E submit: {raw_e}");
        assert_eq!(
            b_e["data"]["gap"]["runPipeline"]["state"], "INPUT_REQUIRED",
            "3E must pause s2 for Rule-of-Two approval: {raw_e}"
        );
        assert_eq!(
            b_e["data"]["gap"]["runPipeline"]["pendingApproval"]["action"], "shop.chargeCard",
            "3E must suspend on s2 chargeCard, not reach s3: {raw_e}"
        );
        assert_eq!(
            t2_calls.load(Ordering::SeqCst),
            1,
            "3E must execute s1 on [false, true]: {raw_e}"
        );
        assert_eq!(
            m_calls.load(Ordering::SeqCst),
            0,
            "3E must block s2 chargeCard before mutating when s1 ran T2+@pii: {raw_e}"
        );
    }

    // spec: FLOW-007, SEC-021, SEC-023, TM-21, REC-001
    #[tokio::test]
    async fn r23_p2_bug3_submit_task_sequential_step0_rejects_forbidden_nonnull_join_before_s0_and_excludes_denied_nullable_join_provenance()
     {
        use std::sync::atomic::{AtomicUsize, Ordering};

        #[derive(Clone)]
        struct R23JoinStepsFactory {
            shop_calls: Arc<AtomicUsize>,
            crm_calls: Arc<AtomicUsize>,
            erp_calls: Arc<AtomicUsize>,
        }

        impl BranchFactory for R23JoinStepsFactory {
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
type Order { id: ID! customerId: ID! }
type Query { orders: [Order!]! @cost(weight: 1) }
"#;
                        let desc = ConnectorDescription {
                            connector_id: bid.clone(),
                            connector_version: "1.0.0".to_owned(),
                            ngc_version: "gap/0.1".to_owned(),
                            protocol: ProtoProtocol::Grpc as i32,
                            spec_hash: "81".repeat(32),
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
    companyId: ID!
    company: Company @join(to: "erp.companyById", on: [{ from: "companyId", to: "id" }], cardinality: MANY_TO_ONE)
    strictCompany: Company! @join(to: "erp.companyById", on: [{ from: "companyId", to: "id" }], cardinality: MANY_TO_ONE)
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
                            spec_hash: "82".repeat(32),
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
                                let row = json!({ "id": "cust-1", "companyId": "comp-1" });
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
                            spec_hash: "83".repeat(32),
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
                "info": { "title": "R23 P2 Bug3", "version": "1.0.0" },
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
@id("forbid-operator-erp-company")
forbid (
    principal == Principal::"operator",
    action == Action::"Execute",
    resource == Operation::"erp.companyById"
);
@id("permit-adm1-adm2-joins")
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
scopes = ["read:all", "mutate:run", "tasks:write"]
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
            &R23JoinStepsFactory {
                shop_calls: Arc::clone(&shop_calls),
                crm_calls: Arc::clone(&crm_calls),
                erp_calls: Arc::clone(&erp_calls),
            },
        )
        .await
        .unwrap();
        let app = gap_transport::router(Arc::clone(&asm.app_state));

        // Activate all @join edge proposals cleanly.
        let (st_p, b_p, raw_p) = post_graphql(
            &app,
            "key-adm1",
            json!({ "query": "{ gap { proposals { nodes { id status } } } }" }),
        )
        .await;
        assert_eq!(st_p, StatusCode::OK, "proposals: {raw_p}");
        for node in b_p["data"]["gap"]["proposals"]["nodes"].as_array().unwrap() {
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
        shop_calls.store(0, Ordering::SeqCst);
        crm_calls.store(0, Ordering::SeqCst);
        erp_calls.store(0, Ordering::SeqCst);

        // Part A: SEQUENTIAL submitTask with allowed s0 and forbidden non-null nested @join in s1.
        // Step 0 authz MUST reject with 403 GAP_FORBIDDEN BEFORE s0 executes (shop_calls == 0).
        let q_nonnull = r#"mutation {
            gap {
                submitTask(input: {
                    strategy: SEQUENTIAL
                    steps: [
                        { id: "s0", gapql: "query { orders { id customerId } }" }
                        {
                            id: "s1"
                            dependsOn: ["s0"]
                            bindings: [{ fromStep: "s0", path: "/orders/0/customerId", toVar: "cid" }]
                            gapql: "query($cid: ID!) { custById(id: $cid) { id strictCompany { id title } } }"
                        }
                    ]
                }) { id state }
            }
        }"#;
        let (st_nn, b_nn, raw_nn) =
            post_graphql(&app, "key-operator", json!({ "query": q_nonnull })).await;
        assert_eq!(
            st_nn,
            StatusCode::FORBIDDEN,
            "nonnull join s1 must 403 at Step 0: {raw_nn}"
        );
        assert_eq!(
            b_nn["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN",
            "{raw_nn}"
        );
        assert_eq!(
            shop_calls.load(Ordering::SeqCst),
            0,
            "s0 must NOT execute before s1 Step-0 authz fails"
        );
        assert_eq!(crm_calls.load(Ordering::SeqCst), 0);
        assert_eq!(erp_calls.load(Ordering::SeqCst), 0);
        assert!(
            b_nn["extensions"]["gap"]["provenance"].is_null(),
            "rejected submitTask must not emit unexecuted provenance: {raw_nn}"
        );

        // Part B: SEQUENTIAL submitTask with allowed s0 and forbidden nullable @join in s1.
        // Immediate submitTask provenance & polled task provenance must exclude erp.companyById.
        let q_nullable = r#"mutation {
            gap {
                submitTask(input: {
                    strategy: SEQUENTIAL
                    steps: [
                        { id: "s0", gapql: "query { orders { id customerId } }" }
                        {
                            id: "s1"
                            dependsOn: ["s0"]
                            bindings: [{ fromStep: "s0", path: "/orders/0/customerId", toVar: "cid" }]
                            gapql: "query($cid: ID!) { custById(id: $cid) { id company { id title } } }"
                        }
                    ]
                }) { id state }
            }
        }"#;
        let (st_nu, b_nu, raw_nu) =
            post_graphql(&app, "key-operator", json!({ "query": q_nullable })).await;
        assert_eq!(st_nu, StatusCode::OK, "nullable join submitTask: {raw_nu}");
        let sub_prov = b_nu["extensions"]["gap"]["provenance"]
            .as_array()
            .unwrap_or_else(|| panic!("missing provenance: {raw_nu}"));
        assert!(
            !sub_prov.iter().any(|p| p["operation"] == "erp.companyById"),
            "submitTask provenance must exclude denied nullable @join erp.companyById: {raw_nu}"
        );
        let tid_nu = b_nu["data"]["gap"]["submitTask"]["id"]
            .as_str()
            .unwrap()
            .to_owned();
        let mut completed_body = Value::Null;
        for _ in 0..80 {
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            let (st_t, b_t, raw_t) = post_graphql(
                &app,
                "key-operator",
                json!({ "query": format!(r#"{{ gap {{ task(id: "{tid_nu}") {{ id state }} }} }}"#) }),
            )
            .await;
            assert_eq!(st_t, StatusCode::OK, "poll: {raw_t}");
            if b_t["data"]["gap"]["task"]["state"] == "COMPLETED" {
                completed_body = b_t;
                break;
            }
        }
        assert_eq!(
            completed_body["data"]["gap"]["task"]["state"], "COMPLETED",
            "nullable join task must complete"
        );
        assert_eq!(shop_calls.load(Ordering::SeqCst), 1);
        assert_eq!(crm_calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            erp_calls.load(Ordering::SeqCst),
            0,
            "denied nullable @join must not call erp"
        );
        let poll_prov = completed_body["extensions"]["gap"]["provenance"]
            .as_array()
            .unwrap();
        assert!(
            poll_prov.iter().any(|p| p["operation"] == "shop.orders")
                && poll_prov.iter().any(|p| p["operation"] == "crm.custById"),
            "polled provenance must retain executed branches: {completed_body}"
        );
        assert!(
            !poll_prov
                .iter()
                .any(|p| p["operation"] == "erp.companyById"),
            "polled provenance must exclude denied nullable @join erp.companyById: {completed_body}"
        );
    }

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
                                            chunk: Some(query_response::Chunk::Complete(
                                                Complete {
                                                    upstream_calls: 1,
                                                    ..Complete::default()
                                                },
                                            )),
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
                                    result: Some(json_map_to_prost_struct(
                                        res.as_object().unwrap(),
                                    )),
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

    // spec: FLOW-007, VEC-008, REC-003, REC-009, SEC-021, SEC-023, INV-04
    #[tokio::test]
    async fn r25_p2_bug1_to_3_mutate_embedding_space_direct_mutation_taint_and_submit_task_fragments()
     {
        use std::sync::atomic::{AtomicUsize, Ordering};

        #[derive(Clone)]
        struct R25P2Factory {
            shop_calls: Arc<AtomicUsize>,
            vec_calls: Arc<AtomicUsize>,
            mut_calls: Arc<AtomicUsize>,
        }

        impl BranchFactory for R25P2Factory {
            fn build_branch<'a>(
                &'a self,
                _server_file: &'a ServerFile,
                _branch_index: usize,
                branch: &'a gap_core::config::BranchSpec,
                _branch_uid: BranchUid,
            ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
                let bid = branch.id.as_str().to_owned();
                let shop_calls = Arc::clone(&self.shop_calls);
                let vec_calls = Arc::clone(&self.vec_calls);
                let mut_calls = Arc::clone(&self.mut_calls);
                Box::pin(async move {
                    if bid == "shop" {
                        let sdl = r#"
type SpaceInfo { space: String! }
type NestedDetail { ssn: String @pii(kind: "SSN") }
type OrderResult {
    id: ID!
    ok: Boolean!
    secretNote: String @pii(kind: "NOTE")
    otherSecret: String @pii(kind: "OTHER")
    detail: NestedDetail
}
type Order { id: ID! }
type Query {
    getSpace(name: String!): SpaceInfo! @cost(weight: 1)
    orders: [Order!]! @cost(weight: 1)
    publicPing: String! @cost(weight: 1)
}
type Mutation {
    createAllowedSecretOrder(sku: String!): OrderResult! @sideEffect(level: REVERSIBLE) @compensate(with: "cancelOrder")
    cancelOrder(compensationToken: String): Boolean! @sideEffect(level: NONE)
}
"#;
                        let desc = ConnectorDescription {
                            connector_id: bid.clone(),
                            connector_version: "1.0.0".to_owned(),
                            ngc_version: "gap/0.1".to_owned(),
                            protocol: ProtoProtocol::Grpc as i32,
                            spec_hash: "a1".repeat(32),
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
                                    name: "getSpace".to_owned(),
                                    kind: OpKind::Query as i32,
                                    description: "getSpace".to_owned(),
                                    side_effect_hint: SideEffectHint::SeNone as i32,
                                    idempotent_hint: true,
                                    cost_weight: 1,
                                    ..OperationDescriptor::default()
                                },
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
                                    name: "publicPing".to_owned(),
                                    kind: OpKind::Query as i32,
                                    description: "publicPing".to_owned(),
                                    side_effect_hint: SideEffectHint::SeNone as i32,
                                    idempotent_hint: true,
                                    cost_weight: 1,
                                    ..OperationDescriptor::default()
                                },
                                OperationDescriptor {
                                    name: "createAllowedSecretOrder".to_owned(),
                                    kind: OpKind::Mutation as i32,
                                    description: "createAllowedSecretOrder".to_owned(),
                                    side_effect_hint: SideEffectHint::SeReversible as i32,
                                    idempotent_hint: true,
                                    compensation_operation: "cancelOrder".to_owned(),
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
                            .on_query(move |req, _| {
                                shop_calls.fetch_add(1, Ordering::SeqCst);
                                let rows = if req.operation == "getSpace" {
                                    let name = req
                                        .arguments
                                        .as_ref()
                                        .and_then(|s| s.fields.get("name"))
                                        .and_then(|v| match &v.kind {
                                            Some(prost_types::value::Kind::StringValue(s)) => {
                                                Some(s.clone())
                                            }
                                            _ => None,
                                        })
                                        .unwrap_or_else(|| "secret_space".to_owned());
                                    vec![json_map_to_prost_struct(
                                        json!({ "space": name }).as_object().unwrap(),
                                    )]
                                } else if req.operation == "publicPing" {
                                    vec![json_map_to_prost_struct(
                                        json!({ "publicPing": "pong" }).as_object().unwrap(),
                                    )]
                                } else {
                                    vec![json_map_to_prost_struct(
                                        json!({ "id": "ord-1" }).as_object().unwrap(),
                                    )]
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
                                mut_calls.fetch_add(1, Ordering::SeqCst);
                                Ok(MutateResponse {
                                    outcome: MutationOutcome::OutcomeApplied as i32,
                                    result: Some(json_map_to_prost_struct(
                                        json!({
                                            "id": "m-1",
                                            "ok": true,
                                            "secretNote": "secret-note",
                                            "otherSecret": "other-secret",
                                            "detail": { "ssn": "123-45-6789" }
                                        })
                                        .as_object()
                                        .unwrap(),
                                    )),
                                    was_replayed: false,
                                    compensation_token: "tok-1".to_owned(),
                                    dry_run_report: None,
                                    error: None,
                                })
                            });
                        wrap_connector(&branch.id, conn).await
                    } else {
                        let sdl = r#"
type WriteOut { id: ID! ok: Boolean! }
type Mutation {
    writeSpace(space: String!, val: String!): WriteOut! @sideEffect(level: REVERSIBLE) @compensate(with: "undoWriteSpace")
    undoWriteSpace(compensationToken: String): Boolean! @sideEffect(level: NONE)
}
"#;
                        let desc = ConnectorDescription {
                            connector_id: bid.clone(),
                            connector_version: "1.0.0".to_owned(),
                            ngc_version: "gap/0.1".to_owned(),
                            protocol: ProtoProtocol::Grpc as i32,
                            spec_hash: "a2".repeat(32),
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
                                    name: "writeSpace".to_owned(),
                                    kind: OpKind::Mutation as i32,
                                    description: "writeSpace".to_owned(),
                                    side_effect_hint: SideEffectHint::SeReversible as i32,
                                    idempotent_hint: true,
                                    compensation_operation: "undoWriteSpace".to_owned(),
                                    cost_weight: 1,
                                    ..OperationDescriptor::default()
                                },
                                OperationDescriptor {
                                    name: "undoWriteSpace".to_owned(),
                                    kind: OpKind::Mutation as i32,
                                    description: "undoWriteSpace".to_owned(),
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
                            .on_mutate(move |_, _| {
                                vec_calls.fetch_add(1, Ordering::SeqCst);
                                Ok(MutateResponse {
                                    outcome: MutationOutcome::OutcomeApplied as i32,
                                    result: Some(json_map_to_prost_struct(
                                        json!({ "id": "v1", "ok": true }).as_object().unwrap(),
                                    )),
                                    was_replayed: false,
                                    compensation_token: "tok-v".to_owned(),
                                    dry_run_report: None,
                                    error: None,
                                })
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
                "info": { "title": "R25 P2", "version": "1.0.0" },
                "paths": {}
            }))
            .unwrap(),
        )
        .unwrap();
        let pol_dir = setup_policies(
            dir.path(),
            Some(
                r#"
@id("permit-operator-all")
permit (
    principal,
    action in [Action::"Discover", Action::"Execute", Action::"Mutate", Action::"SubmitTask"],
    resource
) when {
    principal.tenant == resource.tenant
};
@id("forbid-secret-embedding-space-r25")
forbid (
    principal,
    action in [Action::"Execute", Action::"Mutate"],
    resource == EmbeddingSpace::"secret_space"
) when {
    principal == Principal::"operator" || principal == Principal::"operator-pii"
};
@id("forbid-secret-note-r25")
forbid (
    principal,
    action == Action::"Execute",
    resource == Element::"shop_OrderResult.secretNote"
) when {
    principal == Principal::"operator" || principal == Principal::"operator-pii"
};
@id("forbid-nested-ssn-r25")
forbid (
    principal,
    action == Action::"Execute",
    resource == Element::"shop_NestedDetail.ssn"
) when {
    principal == Principal::"operator" || principal == Principal::"operator-pii"
};
@id("forbid-orders-r25")
forbid (
    principal,
    action == Action::"Execute",
    resource == Operation::"shop.orders"
) when {
    principal == Principal::"operator" || principal == Principal::"operator-pii"
};
"#,
            ),
        );
        let sqlite_path = dir.path().join("state/gap.db");
        let hash_op = hex_encode(&blake3_hash(b"key-operator"));
        let hash_op_pii = hex_encode(&blake3_hash(b"key-operator-pii"));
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
scopes = ["read:all", "mutate:run", "tasks:submit"]
[[api_keys]]
id = "operator-pii"
key_hash = "{hash_op_pii}"
tenant = "acme"
scopes = ["read:all", "mutate:run", "tasks:submit", "pii:read"]
[[branches]]
id = "shop"
protocol = "openapi"
trust = "T0"
[branches.openapi]
spec = "shop.openapi.json"
base_url = "https://shop.mock.local"
[[branches]]
id = "vec"
protocol = "openapi"
trust = "T0"
[branches.openapi]
spec = "shop.openapi.json"
base_url = "https://vec.mock.local"
"#,
            sqlite_path.display(),
            pol_dir.display(),
        );
        let toml_path = dir.path().join("gap.toml");
        fs::write(&toml_path, toml).unwrap();
        let sf = ServerFile::load(&toml_path).unwrap();
        let shop_calls = Arc::new(AtomicUsize::new(0));
        let vec_calls = Arc::new(AtomicUsize::new(0));
        let mut_calls = Arc::new(AtomicUsize::new(0));
        let asm = assemble(
            &sf,
            &R25P2Factory {
                shop_calls: Arc::clone(&shop_calls),
                vec_calls: Arc::clone(&vec_calls),
                mut_calls: Arc::clone(&mut_calls),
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

        // 1. BUG-R25-P2-1: `gap.runPipeline` Mutate step with colliding `sp: "public_space"` bound to `secret_space` MUST fail GAP_FORBIDDEN with 0 vec calls.
        let pipe_query = r#"
            mutation ($target: String!) {
              gap {
                runPipeline(input: {
                  failFast: true,
                  steps: [
                    {
                      id: "s0",
                      gapql: "query ($n: String!) { getSpace(name: $n) { space } }",
                      variables: { n: $target }
                    },
                    {
                      id: "s1",
                      dependsOn: ["s0"],
                      gapql: "mutation ($sp: String!) { writeSpace(space: $sp, val: \"v\") { id ok } }",
                      variables: { sp: "public_space" },
                      bindings: [{ fromStep: "s0", path: "/getSpace/space", toVar: "sp", mode: VALUE }]
                    }
                  ]
                }) {
                  state
                  steps { id status data errors { code message } }
                }
              }
            }
        "#;
        let (st_p1, body_p1, raw_p1) = post_graphql(
            &app,
            "key-operator",
            json!({ "query": pipe_query, "variables": { "target": "secret_space" } }),
        )
        .await;
        assert_eq!(st_p1, StatusCode::OK, "raw={raw_p1}");
        assert_eq!(shop_calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            vec_calls.load(Ordering::SeqCst),
            0,
            "forbidden EmbeddingSpace mutation must NOT execute: {raw_p1}"
        );
        assert_eq!(body_p1["data"]["gap"]["runPipeline"]["state"], "FAILED");
        assert_eq!(
            body_p1["data"]["gap"]["runPipeline"]["steps"][1]["status"],
            "FAILED"
        );
        assert_eq!(
            body_p1["data"]["gap"]["runPipeline"]["steps"][1]["errors"][0]["code"],
            "GAP_FORBIDDEN"
        );

        // Positive control for BUG-R25-P2-1: `public_space` succeeds.
        let (st_p1_ok, body_p1_ok, raw_p1_ok) = post_graphql(
            &app,
            "key-operator",
            json!({ "query": pipe_query, "variables": { "target": "public_space" } }),
        )
        .await;
        assert_eq!(st_p1_ok, StatusCode::OK, "raw={raw_p1_ok}");
        assert_eq!(vec_calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            body_p1_ok["data"]["gap"]["runPipeline"]["state"],
            "COMPLETED"
        );

        // 2. BUG-R25-P2-2: DirectMutation where ONLY `@pii` subfield (`secretNote` / nested `detail.ssn`) is denied (`NullWithError`) -> `sensitiveAccess: false`.
        for (label, key, q) in [
            (
                "direct_denied_secretNote",
                "key-operator",
                "mutation { createAllowedSecretOrder(sku: \"s1\") { id ok secretNote } }",
            ),
            (
                "aliased_frag_denied_secretNote",
                "key-operator-pii",
                "fragment R on shop_OrderResult { ... on shop_OrderResult { noteAlias: secretNote } } mutation { createAllowedSecretOrder(sku: \"s2\") { id ...R } }",
            ),
            (
                "nested_denied_ssn",
                "key-operator-pii",
                "mutation { createAllowedSecretOrder(sku: \"s3\") { id detail { ssn } } }",
            ),
        ] {
            let (st_dm, body_dm, raw_dm) = post_graphql(
                &app,
                key,
                json!({
                    "query": q,
                    "extensions": { "gap": { "features": ["executionReceipt"] } }
                }),
            )
            .await;
            assert_eq!(st_dm, StatusCode::OK, "{label}: {raw_dm}");
            assert_eq!(
                body_dm["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN",
                "{label}: {raw_dm}"
            );
            let ver_dm = verify_execution_receipt_json(
                &serde_json::to_string(&body_dm["extensions"]["gap"]["receipt"]).unwrap(),
                &vk,
                &ReceiptVerifyOptions::default(),
            )
            .expect("direct mutation receipt verify");
            let ts_dm = ver_dm
                .receipt
                .credential_subject
                .taint_summary
                .expect("taintSummary");
            assert!(
                !ts_dm.sensitive_access && ts_dm.side_effect,
                "{label}: denied @pii subfield must NOT set sensitiveAccess=true: {ts_dm:?}, raw={raw_dm}"
            );
        }

        // Positive control for BUG-R25-P2-2: when allowed `otherSecret @pii` is also selected, `sensitiveAccess == true` (both with and without `pii:read`).
        for key in ["key-operator", "key-operator-pii"] {
            let (st_dm_ok, body_dm_ok, raw_dm_ok) = post_graphql(
                &app,
                key,
                json!({
                    "query": "mutation { createAllowedSecretOrder(sku: \"s4\") { id secretNote otherSecret } }",
                    "extensions": { "gap": { "features": ["executionReceipt"] } }
                }),
            )
            .await;
            assert_eq!(st_dm_ok, StatusCode::OK, "key={key}: {raw_dm_ok}");
            let ver_ok = verify_execution_receipt_json(
                &serde_json::to_string(&body_dm_ok["extensions"]["gap"]["receipt"]).unwrap(),
                &vk,
                &ReceiptVerifyOptions::default(),
            )
            .expect("positive direct mutation receipt verify");
            let ts_ok = ver_ok
                .receipt
                .credential_subject
                .taint_summary
                .expect("taintSummary");
            assert!(
                ts_ok.sensitive_access && ts_ok.side_effect,
                "key={key}: allowed otherSecret @pii must set sensitiveAccess=true: {ts_ok:?}"
            );
        }

        // 3. BUG-R25-P2-3: `submitTask` inside inline or named fragments on `GapMutation` targeting forbidden `shop.orders` MUST reject synchronously at Step 0 with HTTP 403 and 0 branch calls.
        shop_calls.store(0, Ordering::SeqCst);
        let frag_queries = [
            (
                "typed_inline_frag",
                r#"mutation { gap { ... on GapMutation { submitTask(input: { steps: [{ id: "s0", gapql: "{ orders { id } }" }] }) { id state } } } }"#,
            ),
            (
                "untyped_inline_frag",
                r#"mutation { gap { ... { submitTask(input: { steps: [{ id: "s0", gapql: "{ orders { id } }" }] }) { id state } } } }"#,
            ),
            (
                "named_frag_on_gap_mut",
                r#"fragment G on GapMutation { submitTask(input: { steps: [{ id: "s0", gapql: "{ orders { id } }" }] }) { id state } } mutation { gap { ...G } }"#,
            ),
            (
                "nested_frag_on_gap_mut",
                r#"fragment InnerG on GapMutation { submitTask(input: { steps: [{ id: "s0", gapql: "{ orders { id } }" }] }) { id state } } fragment OuterG on GapMutation { ...InnerG } mutation { gap { ...OuterG } }"#,
            ),
        ];
        for (label, q) in frag_queries {
            let (st_frag, body_frag, raw_frag) =
                post_graphql(&app, "key-operator", json!({ "query": q })).await;
            assert_eq!(
                st_frag,
                StatusCode::FORBIDDEN,
                "{label} must reject synchronously with HTTP 403 at Step 0: {raw_frag}"
            );
            assert_eq!(
                body_frag["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN",
                "{label}: {raw_frag}"
            );
            assert_eq!(
                shop_calls.load(Ordering::SeqCst),
                0,
                "{label} must issue 0 branch calls"
            );
        }

        // Positive control for BUG-R25-P2-3: allowed `submitTask` inside inline & named fragments executes cleanly.
        let (st_frag_ok, body_frag_ok, raw_frag_ok) = post_graphql(
            &app,
            "key-operator",
            json!({
                "query": r#"fragment OkG on GapMutation { submitTask(input: { strategy: SINGLE, steps: [{ id: "s0", gapql: "{ publicPing }" }] }) { id state } } mutation { gap { ...OkG } }"#
            }),
        )
        .await;
        assert_eq!(st_frag_ok, StatusCode::OK, "raw={raw_frag_ok}");
        assert_eq!(
            body_frag_ok["data"]["gap"]["submitTask"]["state"],
            "COMPLETED"
        );
        assert_eq!(shop_calls.load(Ordering::SeqCst), 1);
    }

    // spec: REC-003, REC-009, SEC-021, SEC-023
    #[tokio::test]
    async fn r25_p2_bug4_submit_task_empty_lhs_join_excludes_unexecuted_branches_and_taint() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        #[derive(Clone)]
        struct R25Bug4Factory {
            shop_calls: Arc<AtomicUsize>,
            crm_calls: Arc<AtomicUsize>,
            return_rows: Arc<AtomicUsize>, // 0 = [], 1 = 1 order row
            branch_inputs: Arc<std::sync::Mutex<Vec<gap_snapshot::BranchInput>>>,
        }

        impl BranchFactory for R25Bug4Factory {
            fn build_branch<'a>(
                &'a self,
                _server_file: &'a ServerFile,
                _branch_index: usize,
                branch: &'a gap_core::config::BranchSpec,
                branch_uid: BranchUid,
            ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
                let bid = branch.id.as_str().to_owned();
                let branch_id = branch.id.clone();
                let trust = branch.trust.unwrap_or(gap_core::snapshot::TrustTier::T0);
                let shop_calls = Arc::clone(&self.shop_calls);
                let crm_calls = Arc::clone(&self.crm_calls);
                let return_rows = Arc::clone(&self.return_rows);
                let branch_inputs = Arc::clone(&self.branch_inputs);
                Box::pin(async move {
                    if bid == "shop" {
                        let sdl = r#"
type Customer { id: ID! name: String! note: String! @pii(kind: "NOTE") }
type Order {
    id: ID!
    customerId: ID!
    customer: Customer @join(to: "crm.custById", on: [{ from: "customerId", to: "id" }], cardinality: MANY_TO_ONE)
}
type AuditOut { ok: Boolean! }
type Query {
    orders: [Order!]! @cost(weight: 1)
}
type Mutation {
    recordSummary(cnt: Int!): AuditOut! @sideEffect(level: REVERSIBLE) @compensate(with: "undoSummary")
    undoSummary(compensationToken: String): Boolean! @sideEffect(level: NONE)
}
"#;
                        let desc = ConnectorDescription {
                            connector_id: bid.clone(),
                            connector_version: "1.0.0".to_owned(),
                            ngc_version: "gap/0.1".to_owned(),
                            protocol: ProtoProtocol::Grpc as i32,
                            spec_hash: "b1".repeat(32),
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
                                    key_fields: vec!["id".to_owned()],
                                    ..OperationDescriptor::default()
                                },
                                OperationDescriptor {
                                    name: "recordSummary".to_owned(),
                                    kind: OpKind::Mutation as i32,
                                    description: "recordSummary".to_owned(),
                                    side_effect_hint: SideEffectHint::SeReversible as i32,
                                    idempotent_hint: true,
                                    compensation_operation: "undoSummary".to_owned(),
                                    cost_weight: 1,
                                    ..OperationDescriptor::default()
                                },
                                OperationDescriptor {
                                    name: "undoSummary".to_owned(),
                                    kind: OpKind::Mutation as i32,
                                    description: "undoSummary".to_owned(),
                                    side_effect_hint: SideEffectHint::SeNone as i32,
                                    idempotent_hint: true,
                                    cost_weight: 1,
                                    ..OperationDescriptor::default()
                                },
                            ],
                            ..ConnectorDescription::default()
                        };
                        branch_inputs
                            .lock()
                            .unwrap()
                            .push(gap_snapshot::BranchInput {
                                id: branch_id.clone(),
                                uid: branch_uid,
                                protocol: gap_core::snapshot::Protocol::Grpc,
                                trust,
                                endpoint: gap_core::snapshot::Endpoint {
                                    uri: "https://shop.mock.local".to_owned(),
                                    transport: "http".to_owned(),
                                },
                                description: desc.clone(),
                                status: gap_core::snapshot::BranchStatus::Active,
                            });
                        let conn = MockConnector::new()
                            .on_describe(move |_, _| {
                                Ok(DescribeResponse {
                                    description: Some(desc.clone()),
                                    ..DescribeResponse::default()
                                })
                            })
                            .on_query(move |_, _| {
                                shop_calls.fetch_add(1, Ordering::SeqCst);
                                let rows = if return_rows.load(Ordering::SeqCst) == 0 {
                                    Vec::new()
                                } else {
                                    vec![json_map_to_prost_struct(
                                        json!({ "id": "ord-1", "customerId": "cust-1" })
                                            .as_object()
                                            .unwrap(),
                                    )]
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
                                Ok(MutateResponse {
                                    outcome: MutationOutcome::OutcomeApplied as i32,
                                    result: Some(json_map_to_prost_struct(
                                        json!({ "ok": true }).as_object().unwrap(),
                                    )),
                                    was_replayed: false,
                                    compensation_token: "tok-s".to_owned(),
                                    dry_run_report: None,
                                    error: None,
                                })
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
                            spec_hash: "b2".repeat(32),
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
                        branch_inputs
                            .lock()
                            .unwrap()
                            .push(gap_snapshot::BranchInput {
                                id: branch_id.clone(),
                                uid: branch_uid,
                                protocol: gap_core::snapshot::Protocol::Grpc,
                                trust,
                                endpoint: gap_core::snapshot::Endpoint {
                                    uri: "https://crm.mock.local".to_owned(),
                                    transport: "http".to_owned(),
                                },
                                description: desc.clone(),
                                status: gap_core::snapshot::BranchStatus::Active,
                            });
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
                                    "note": "pii-note"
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
                "info": { "title": "R25 P2 Bug4", "version": "1.0.0" },
                "paths": {}
            }))
            .unwrap(),
        )
        .unwrap();
        let pol_dir = setup_policies(
            dir.path(),
            Some(
                r#"
@id("permit-all-r25-bug4")
permit (
    principal,
    action in [Action::"Discover", Action::"Execute", Action::"Mutate", Action::"SubmitTask", Action::"ProposeSource", Action::"DecideProposal", Action::"AdminSchema", Action::"AdminIngest"],
    resource
) when {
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
scopes = ["read:all", "mutate:run", "tasks:submit"]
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
        let return_rows = Arc::new(AtomicUsize::new(0));
        let branch_inputs = Arc::new(std::sync::Mutex::new(Vec::new()));
        let asm = assemble(
            &sf,
            &R25Bug4Factory {
                shop_calls: Arc::clone(&shop_calls),
                crm_calls: Arc::clone(&crm_calls),
                return_rows: Arc::clone(&return_rows),
                branch_inputs: Arc::clone(&branch_inputs),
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

        // Publish active Snapshot with `@join` `shop_Order.customer -> crm.custById` (`T1`).
        {
            let cur_snap = asm.snapshot_handle.pin();
            let inputs = branch_inputs.lock().unwrap().clone();
            let shop_uid = inputs.iter().find(|b| b.id.as_str() == "shop").unwrap().uid;
            let active_graph = gap_core::joingraph::JoinGraph::from_active_only(vec![
                gap_core::joingraph::JoinEdge {
                    id: "shop_Order.customer->crm.custById".to_owned(),
                    source_branch: shop_uid,
                    source_type: "shop_Order".to_owned(),
                    field_name: "customer".to_owned(),
                    target_operation: "crm.custById".parse().unwrap(),
                    keys: vec![gap_core::joingraph::JoinKeyPair {
                        source_field: "customerId".to_owned(),
                        target_argument: "id".to_owned(),
                    }],
                    cardinality: gap_core::joingraph::JoinCardinality::ManyToOne,
                    strategy: gap_core::joingraph::JoinStrategy::ForeachBatch,
                    allow_per_key_fallback: false,
                    max_depth: None,
                    status: gap_core::joingraph::JoinStatus::Active,
                },
            ]);
            let fed_comp = gap_snapshot::compose_with_active_joins(&inputs, &active_graph).unwrap();
            let next_snap = gap_server::runtime_m8::build_indexed_snapshot(
                &cur_snap,
                fed_comp.composition,
                fed_comp.joins,
                &inputs,
                &asm.config,
            );
            asm.snapshot_handle.publish(next_snap).unwrap();
            assert_eq!(asm.app_state.snapshot.pin().joins.active_edge_count(), 1);
        }

        // 1A. Empty LHS (`shop.orders` returns `[]`) with `strategy: SINGLE` -> `crm_calls == 0`, immediate `submitTask` provenance & VC receipt exclude `crm.custById`, `taintSummary` clean!
        return_rows.store(0, Ordering::SeqCst);
        shop_calls.store(0, Ordering::SeqCst);
        crm_calls.store(0, Ordering::SeqCst);
        let (st_sub, body_sub, raw_sub) = post_graphql(
            &app,
            "key-operator",
            json!({
                "query": r#"mutation {
                    gap {
                        submitTask(input: {
                            strategy: SINGLE
                            steps: [
                                { id: "s0", gapql: "{ orders { id customer { id name note } } }" }
                            ]
                        }) { id state }
                    }
                }"#,
                "extensions": { "gap": { "features": ["executionReceipt"] } }
            }),
        )
        .await;
        assert_eq!(st_sub, StatusCode::OK, "raw={raw_sub}");
        assert_eq!(shop_calls.load(Ordering::SeqCst), 1);
        assert_eq!(crm_calls.load(Ordering::SeqCst), 0);
        let tid = body_sub["data"]["gap"]["submitTask"]["id"]
            .as_str()
            .expect("task id");
        let prov_sub = body_sub["extensions"]["gap"]["provenance"]
            .as_array()
            .expect("submitTask provenance");
        assert!(
            prov_sub.iter().any(|p| p["operation"] == "shop.orders")
                && !prov_sub.iter().any(|p| p["operation"] == "crm.custById"),
            "submitTask provenance must exclude unexecuted crm.custById: {raw_sub}"
        );
        let ver_sub = verify_execution_receipt_json(
            &serde_json::to_string(&body_sub["extensions"]["gap"]["receipt"]).unwrap(),
            &vk,
            &ReceiptVerifyOptions::default(),
        )
        .expect("submitTask receipt verify");
        let cs_sub = &ver_sub.receipt.credential_subject;
        assert!(
            cs_sub
                .branches
                .iter()
                .any(|b| b.operation_id == "shop.orders")
                && !cs_sub
                    .branches
                    .iter()
                    .any(|b| b.operation_id == "crm.custById"),
            "submitTask VC branches must exclude unexecuted crm.custById: {raw_sub}"
        );
        let ts_sub = cs_sub.taint_summary.expect("submitTask taintSummary");
        assert!(
            !ts_sub.untrusted_input && !ts_sub.sensitive_access && !ts_sub.side_effect,
            "submitTask taintSummary must be clean on empty LHS: {ts_sub:?}"
        );

        // Also verify `gap.task(id)` polling on that task returns matching runtime provenance & VC receipt!
        let (st_poll, body_poll, raw_poll) = post_graphql(
            &app,
            "key-operator",
            json!({
                "query": format!(r#"query {{ gap {{ task(id: "{tid}") {{ id state }} }} }}"#),
                "extensions": { "gap": { "features": ["executionReceipt"] } }
            }),
        )
        .await;
        assert_eq!(st_poll, StatusCode::OK, "raw={raw_poll}");
        let prov_poll = body_poll["extensions"]["gap"]["provenance"]
            .as_array()
            .expect("poll provenance");
        assert!(
            prov_poll.iter().any(|p| p["operation"] == "shop.orders")
                && !prov_poll.iter().any(|p| p["operation"] == "crm.custById"),
            "gap.task provenance must exclude unexecuted crm.custById: {raw_poll}"
        );
        let ver_poll = verify_execution_receipt_json(
            &serde_json::to_string(&body_poll["extensions"]["gap"]["receipt"]).unwrap(),
            &vk,
            &ReceiptVerifyOptions::default(),
        )
        .expect("gap.task receipt verify");
        let cs_poll = &ver_poll.receipt.credential_subject;
        assert!(
            !cs_poll
                .branches
                .iter()
                .any(|b| b.operation_id == "crm.custById"),
            "gap.task VC branches must exclude unexecuted crm.custById: {raw_poll}"
        );
        let ts_poll = cs_poll.taint_summary.expect("gap.task taintSummary");
        assert!(
            !ts_poll.untrusted_input && !ts_poll.sensitive_access && !ts_poll.side_effect,
            "gap.task taintSummary must be clean on empty LHS: {ts_poll:?}"
        );

        // 1B. Async `strategy: DAG` + polling `gap.task`: empty LHS excludes unexecuted `crm.custById` from polled provenance & VC receipt.
        shop_calls.store(0, Ordering::SeqCst);
        crm_calls.store(0, Ordering::SeqCst);
        let (st_dag, body_dag, raw_dag) = post_graphql(
            &app,
            "key-operator",
            json!({
                "query": r#"mutation {
                    gap {
                        submitTask(input: {
                            strategy: DAG
                            steps: [
                                { id: "s0", gapql: "{ orders { id customer { id name note } } }" }
                            ]
                        }) { id state }
                    }
                }"#,
            }),
        )
        .await;
        assert_eq!(st_dag, StatusCode::OK, "raw={raw_dag}");
        let dag_tid = body_dag["data"]["gap"]["submitTask"]["id"]
            .as_str()
            .expect("dag task id");
        let mut dag_poll_body = Value::Null;
        let mut dag_poll_raw = String::new();
        for _ in 0..80 {
            let (st_p, b_p, r_p) = post_graphql(
                &app,
                "key-operator",
                json!({
                    "query": format!(r#"query {{ gap {{ task(id: "{dag_tid}") {{ id state }} }} }}"#),
                    "extensions": { "gap": { "features": ["executionReceipt"] } }
                }),
            )
            .await;
            assert_eq!(st_p, StatusCode::OK, "dag poll={r_p}");
            if b_p["data"]["gap"]["task"]["state"] == "COMPLETED" {
                dag_poll_body = b_p;
                dag_poll_raw = r_p;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        assert_eq!(
            dag_poll_body["data"]["gap"]["task"]["state"], "COMPLETED",
            "dag task must complete: {dag_poll_raw}"
        );
        assert_eq!(shop_calls.load(Ordering::SeqCst), 1);
        assert_eq!(crm_calls.load(Ordering::SeqCst), 0);
        let dag_prov = dag_poll_body["extensions"]["gap"]["provenance"]
            .as_array()
            .expect("dag poll provenance");
        assert!(
            dag_prov.iter().any(|p| p["operation"] == "shop.orders")
                && !dag_prov.iter().any(|p| p["operation"] == "crm.custById"),
            "DAG gap.task provenance must exclude unexecuted crm.custById: {dag_poll_raw}"
        );
        let ver_dag = verify_execution_receipt_json(
            &serde_json::to_string(&dag_poll_body["extensions"]["gap"]["receipt"]).unwrap(),
            &vk,
            &ReceiptVerifyOptions::default(),
        )
        .expect("dag gap.task receipt verify");
        assert!(
            !ver_dag
                .receipt
                .credential_subject
                .branches
                .iter()
                .any(|b| b.operation_id == "crm.custById"),
            "DAG gap.task VC branches must exclude unexecuted crm.custById: {dag_poll_raw}"
        );
        let ts_dag = ver_dag
            .receipt
            .credential_subject
            .taint_summary
            .expect("dag taintSummary");
        assert!(
            !ts_dag.untrusted_input && !ts_dag.sensitive_access && !ts_dag.side_effect,
            "DAG gap.task taintSummary must be clean on empty LHS: {ts_dag:?}"
        );

        // 2. Multi-step `s0` (empty LHS join) -> `s1` mutation: `s1` must NOT inherit `T1`/`@pii` taint from unexecuted `crm.custById`!
        let (st_mut_sub, body_mut_sub, raw_mut_sub) = post_graphql(
            &app,
            "key-operator",
            json!({
                "query": r#"mutation {
                    gap {
                        submitTask(input: {
                            strategy: DAG
                            steps: [
                                { id: "s0", gapql: "{ orders { id customer { id name note } } }" },
                                { id: "s1", dependsOn: ["s0"], gapql: "mutation { recordSummary(cnt: 0) { ok } }" }
                            ]
                        }) { id state }
                    }
                }"#,
            }),
        )
        .await;
        assert_eq!(st_mut_sub, StatusCode::OK, "raw={raw_mut_sub}");
        let mut_tid = body_mut_sub["data"]["gap"]["submitTask"]["id"]
            .as_str()
            .expect("multi-step task id");
        let mut mut_poll_body = Value::Null;
        let mut mut_poll_raw = String::new();
        for _ in 0..80 {
            let (st_p, b_p, r_p) = post_graphql(
                &app,
                "key-operator",
                json!({
                    "query": format!(r#"query {{ gap {{ task(id: "{mut_tid}") {{ id state }} }} }}"#),
                    "extensions": { "gap": { "features": ["executionReceipt"] } }
                }),
            )
            .await;
            assert_eq!(st_p, StatusCode::OK, "multi-step poll={r_p}");
            if b_p["data"]["gap"]["task"]["state"] == "COMPLETED" {
                mut_poll_body = b_p;
                mut_poll_raw = r_p;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        assert_eq!(
            mut_poll_body["data"]["gap"]["task"]["state"], "COMPLETED",
            "multi-step task must complete: {mut_poll_raw}"
        );
        let ver_mut_sub = verify_execution_receipt_json(
            &serde_json::to_string(&mut_poll_body["extensions"]["gap"]["receipt"]).unwrap(),
            &vk,
            &ReceiptVerifyOptions::default(),
        )
        .expect("multi-step submitTask receipt verify");
        let ts_mut_sub = ver_mut_sub
            .receipt
            .credential_subject
            .taint_summary
            .expect("multi-step taintSummary");
        assert!(
            !ts_mut_sub.untrusted_input && !ts_mut_sub.sensitive_access && ts_mut_sub.side_effect,
            "s1 mutation must NOT inherit T1/@pii taint from unexecuted crm.custById: {ts_mut_sub:?}"
        );

        // 3. Positive control: non-empty LHS (`orders` returns 1 row, `crm_calls == 1`) -> `crm.custById` included and `untrustedInput == true, sensitiveAccess == true`!
        return_rows.store(1, Ordering::SeqCst);
        shop_calls.store(0, Ordering::SeqCst);
        crm_calls.store(0, Ordering::SeqCst);
        let (st_pos, body_pos, raw_pos) = post_graphql(
            &app,
            "key-operator",
            json!({
                "query": r#"mutation {
                    gap {
                        submitTask(input: {
                            strategy: SINGLE
                            steps: [
                                { id: "s0", gapql: "{ orders { id customer { id name note } } }" }
                            ]
                        }) { id state }
                    }
                }"#,
                "extensions": { "gap": { "features": ["executionReceipt"] } }
            }),
        )
        .await;
        assert_eq!(st_pos, StatusCode::OK, "raw={raw_pos}");
        assert_eq!(shop_calls.load(Ordering::SeqCst), 1);
        assert_eq!(crm_calls.load(Ordering::SeqCst), 1);
        let ver_pos = verify_execution_receipt_json(
            &serde_json::to_string(&body_pos["extensions"]["gap"]["receipt"]).unwrap(),
            &vk,
            &ReceiptVerifyOptions::default(),
        )
        .expect("positive submitTask receipt verify");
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
            "positive submitTask VC branches must include executed crm.custById: {raw_pos}"
        );
        let ts_pos = cs_pos.taint_summary.expect("positive taintSummary");
        assert!(
            ts_pos.untrusted_input && ts_pos.sensitive_access && !ts_pos.side_effect,
            "positive submitTask taintSummary must mark untrustedInput=true and sensitiveAccess=true: {ts_pos:?}"
        );
    }
}

mod tier5_r26_p2_regressions {
    use std::fs;
    use std::path::Path;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use axum::Router;
    use axum::body::Body;
    use axum::http::header::{AUTHORIZATION, CONTENT_TYPE};
    use axum::http::{Request, StatusCode};
    use futures_util::stream;
    use gap_core::ids::BranchUid;
    use gap_core::traits::BoxFuture;
    use gap_ngc_sdk::error::json_map_to_prost_struct;
    use gap_ngc_sdk::mock::MockConnector;
    use gap_proto::ngc::v1::{
        Capabilities, Complete, ConnectorDescription, DescribeResponse, Limits, MutateResponse,
        MutationOutcome, OpKind, OperationDescriptor, Protocol as ProtoProtocol, QueryResponse,
        RowSetChunk, SideEffectHint, query_response,
    };
    use gap_sec::audit::{
        ReceiptDecision, ReceiptVerifyOptions, canonical_receipt_result_hash,
        verify_execution_receipt_json,
    };
    use gap_sec::authn::json::JsonValue;
    use gap_sec::crypto::{blake3_hash, hex_encode};
    use gap_server::assemble::{
        BranchBuildError, BranchFactory, BranchRuntime, ServerFile, assemble_with_persisted_store,
        wrap_connector,
    };
    use serde_json::{Value, json};
    use tempfile::TempDir;
    use tower::ServiceExt as _;

    fn repo_root() -> std::path::PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .canonicalize()
            .expect("canonical repo root")
    }

    fn setup_policies(dir: &Path, extra_cedar: Option<&str>) -> std::path::PathBuf {
        let dst = dir.join("policies");
        fs::create_dir_all(&dst).unwrap();
        let src = repo_root().join("policies");
        fs::copy(
            src.join("schema.cedarschema"),
            dst.join("schema.cedarschema"),
        )
        .unwrap();
        fs::copy(src.join("default.cedar"), dst.join("01_default.cedar")).unwrap();
        if let Some(extra) = extra_cedar {
            fs::write(dst.join("03_extra.cedar"), extra).unwrap();
        }
        dst
    }

    async fn post_graphql(app: &Router, token: &str, body: Value) -> (StatusCode, Value, String) {
        let req = Request::builder()
            .method("POST")
            .uri("/graphql")
            .header(CONTENT_TYPE, "application/json")
            .header(AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::from(serde_json::to_vec(&body).unwrap()))
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), 4 * 1024 * 1024)
            .await
            .unwrap();
        let raw = String::from_utf8_lossy(&bytes).into_owned();
        let parsed: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, parsed, raw)
    }

    fn serde_to_sec_json(v: &Value) -> JsonValue {
        JsonValue::parse(&serde_json::to_string(v).unwrap()).unwrap()
    }

    // spec: FLOW-002, FLOW-007, VEC-008, SEC-021
    #[tokio::test]
    async fn r26_p2_bug1_submit_task_dynamic_space_binding_rejected_upfront_zero_calls() {
        #[derive(Clone)]
        struct R26Bug1Factory {
            create_calls: Arc<AtomicUsize>,
            search_calls: Arc<AtomicUsize>,
        }

        impl BranchFactory for R26Bug1Factory {
            fn build_branch<'a>(
                &'a self,
                _server_file: &'a ServerFile,
                _branch_index: usize,
                branch: &'a gap_core::config::BranchSpec,
                _branch_uid: BranchUid,
            ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
                let bid = branch.id.as_str().to_owned();
                let create_calls = Arc::clone(&self.create_calls);
                let search_calls = Arc::clone(&self.search_calls);
                Box::pin(async move {
                    if bid == "shop" {
                        let sdl = r#"
type OrderResult { id: ID! sku: String! }
type Query { ping: String! @cost(weight: 1) }
type Mutation {
    createOrder(sku: String!): OrderResult! @sideEffect(level: REVERSIBLE) @compensate(with: "cancelOrder")
    cancelOrder(compensationToken: String): Boolean! @sideEffect(level: NONE)
}
"#;
                        let desc = ConnectorDescription {
                            connector_id: bid.clone(),
                            connector_version: "1.0.0".to_owned(),
                            ngc_version: "gap/0.1".to_owned(),
                            protocol: ProtoProtocol::Grpc as i32,
                            spec_hash: "d1".repeat(32),
                            capabilities: Some(Capabilities {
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
                                    name: "ping".to_owned(),
                                    kind: OpKind::Query as i32,
                                    description: "ping".to_owned(),
                                    side_effect_hint: SideEffectHint::SeNone as i32,
                                    cost_weight: 1,
                                    ..OperationDescriptor::default()
                                },
                                OperationDescriptor {
                                    name: "createOrder".to_owned(),
                                    kind: OpKind::Mutation as i32,
                                    description: "createOrder".to_owned(),
                                    side_effect_hint: SideEffectHint::SeReversible as i32,
                                    idempotent_hint: true,
                                    compensation_operation: "cancelOrder".to_owned(),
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
                            .on_mutate(move |req, _| {
                                create_calls.fetch_add(1, Ordering::SeqCst);
                                let sku = req
                                    .arguments
                                    .as_ref()
                                    .and_then(|s| s.fields.get("sku"))
                                    .and_then(|v| match &v.kind {
                                        Some(prost_types::value::Kind::StringValue(s)) => {
                                            Some(s.clone())
                                        }
                                        _ => None,
                                    })
                                    .unwrap_or_default();
                                Ok(MutateResponse {
                                    outcome: MutationOutcome::OutcomeApplied as i32,
                                    result: Some(json_map_to_prost_struct(
                                        json!({ "id": "ord-1", "sku": sku }).as_object().unwrap(),
                                    )),
                                    was_replayed: false,
                                    compensation_token: "tok-1".to_owned(),
                                    dry_run_report: None,
                                    error: None,
                                })
                            });
                        wrap_connector(&branch.id, conn).await
                    } else {
                        let sdl = r#"
input VectorSearchInput { space: String! topK: Int }
type VectorHit { id: ID! score: Float! }
type Query {
    searchVectors(input: VectorSearchInput!): [VectorHit!]! @cost(weight: 1)
}
"#;
                        let desc = ConnectorDescription {
                            connector_id: bid.clone(),
                            connector_version: "1.0.0".to_owned(),
                            ngc_version: "gap/0.1".to_owned(),
                            protocol: ProtoProtocol::Grpc as i32,
                            spec_hash: "d2".repeat(32),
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
                                name: "searchVectors".to_owned(),
                                kind: OpKind::Query as i32,
                                description: "searchVectors".to_owned(),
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
                                search_calls.fetch_add(1, Ordering::SeqCst);
                                Ok(Box::pin(stream::iter(vec![
                                    Ok(QueryResponse {
                                        chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                            foreach_index: 0,
                                            rows: vec![json_map_to_prost_struct(
                                                json!({ "id": "hit-1", "score": 0.99 })
                                                    .as_object()
                                                    .unwrap(),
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
                "info": { "title": "R26 P2 Bug1", "version": "1.0.0" },
                "paths": {}
            }))
            .unwrap(),
        )
        .unwrap();
        let pol_dir = setup_policies(
            dir.path(),
            Some(
                r#"
@id("permit-all-r26-bug1")
permit (
    principal,
    action in [Action::"Discover", Action::"Execute", Action::"Mutate", Action::"SubmitTask"],
    resource
) when {
    principal.tenant == resource.tenant
};
@id("forbid-secret-space-r26-bug1")
forbid (
    principal,
    action == Action::"Execute",
    resource == EmbeddingSpace::"secret-space"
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
scopes = ["read:all", "mutate:run", "tasks:submit"]
[[branches]]
id = "shop"
protocol = "openapi"
trust = "T0"
[branches.openapi]
spec = "shop.openapi.json"
base_url = "https://shop.mock.local"
[[branches]]
id = "kb"
protocol = "openapi"
trust = "T0"
[branches.openapi]
spec = "shop.openapi.json"
base_url = "https://kb.mock.local"
"#,
            sqlite_path.display(),
            pol_dir.display(),
        );
        let toml_path = dir.path().join("gap.toml");
        fs::write(&toml_path, toml).unwrap();
        let sf = ServerFile::load(&toml_path).unwrap();

        let persisted_vec_doc =
            "query ($space: String!) { searchVectors(input: { space: $space, topK: 1 }) { id } }";
        let mut store = gap_ql::InMemoryPersistedStore::new();
        let vec_pid = store.register(persisted_vec_doc).as_str().to_owned();

        let create_calls = Arc::new(AtomicUsize::new(0));
        let search_calls = Arc::new(AtomicUsize::new(0));
        let asm = assemble_with_persisted_store(
            &sf,
            &R26Bug1Factory {
                create_calls: Arc::clone(&create_calls),
                search_calls: Arc::clone(&search_calls),
            },
            Arc::new(store),
        )
        .await
        .unwrap();
        let app = gap_transport::router(Arc::clone(&asm.app_state));

        // 1A. `submitTask` with `Gapql` step binding `/createOrder/sku -> $space` into `searchVectors.input.space` -> 422 GAP_VALIDATION_ERROR, 0 s0/s1 calls.
        let (st_gapql, body_gapql, raw_gapql) = post_graphql(
            &app,
            "key-operator",
            json!({
                "query": r#"mutation {
                    gap {
                        submitTask(input: {
                            strategy: DAG
                            steps: [
                                { id: "s0", gapql: "mutation { createOrder(sku: \"secret-space\") { id sku } }" },
                                {
                                    id: "s1",
                                    dependsOn: ["s0"],
                                    bindings: [{ fromStep: "s0", path: "/createOrder/sku", toVar: "space", mode: VALUE }],
                                    gapql: "query ($space: String!) { searchVectors(input: { space: $space, topK: 1 }) { id } }"
                                }
                            ]
                        }) { id state }
                    }
                }"#
            }),
        )
        .await;
        assert_eq!(
            st_gapql,
            StatusCode::UNPROCESSABLE_ENTITY,
            "raw={raw_gapql}"
        );
        assert_eq!(
            body_gapql["errors"][0]["extensions"]["code"],
            "GAP_VALIDATION_ERROR"
        );
        assert_eq!(create_calls.load(Ordering::SeqCst), 0);
        assert_eq!(search_calls.load(Ordering::SeqCst), 0);

        // 1B. `submitTask` with `PersistedOperationId` step binding `/createOrder/sku -> $space` -> 422 GAP_VALIDATION_ERROR, 0 calls.
        let persisted_query = format!(
            r#"mutation {{
                gap {{
                    submitTask(input: {{
                        strategy: DAG
                        steps: [
                            {{ id: "s0", gapql: "mutation {{ createOrder(sku: \"secret-space\") {{ id sku }} }}" }},
                            {{
                                id: "s1",
                                dependsOn: ["s0"],
                                bindings: [{{ fromStep: "s0", path: "/createOrder/sku", toVar: "space", mode: VALUE }}],
                                persistedOperationId: "{vec_pid}"
                            }}
                        ]
                    }}) {{ id state }}
                }}
            }}"#
        );
        let (st_pid, body_pid, raw_pid) =
            post_graphql(&app, "key-operator", json!({ "query": persisted_query })).await;
        assert_eq!(st_pid, StatusCode::UNPROCESSABLE_ENTITY, "raw={raw_pid}");
        assert_eq!(
            body_pid["errors"][0]["extensions"]["code"],
            "GAP_VALIDATION_ERROR"
        );
        assert_eq!(create_calls.load(Ordering::SeqCst), 0);
        assert_eq!(search_calls.load(Ordering::SeqCst), 0);

        // 1C. `submitTask` with `Operation` step `kb.searchVectors` binding `toVar: "space"` -> 422 GAP_VALIDATION_ERROR, 0 calls.
        let (st_op, body_op, raw_op) = post_graphql(
            &app,
            "key-operator",
            json!({
                "query": r#"mutation {
                    gap {
                        submitTask(input: {
                            strategy: DAG
                            steps: [
                                { id: "s0", gapql: "mutation { createOrder(sku: \"secret-space\") { id sku } }" },
                                {
                                    id: "s1",
                                    dependsOn: ["s0"],
                                    bindings: [{ fromStep: "s0", path: "/createOrder/sku", toVar: "space", mode: VALUE }],
                                    operation: "kb.searchVectors"
                                }
                            ]
                        }) { id state }
                    }
                }"#
            }),
        )
        .await;
        assert_eq!(st_op, StatusCode::UNPROCESSABLE_ENTITY, "raw={raw_op}");
        assert_eq!(
            body_op["errors"][0]["extensions"]["code"],
            "GAP_VALIDATION_ERROR"
        );
        assert_eq!(create_calls.load(Ordering::SeqCst), 0);
        assert_eq!(search_calls.load(Ordering::SeqCst), 0);

        // 1D. Positive control: static `space: "public-space"` executes cleanly (`createOrder` + `searchVectors`).
        let (st_ok, body_ok, raw_ok) = post_graphql(
            &app,
            "key-operator",
            json!({
                "query": r#"mutation {
                    gap {
                        submitTask(input: {
                            strategy: DAG
                            steps: [
                                { id: "s0", gapql: "mutation { createOrder(sku: \"public-space\") { id sku } }" },
                                {
                                    id: "s1",
                                    dependsOn: ["s0"],
                                    gapql: "query { searchVectors(input: { space: \"public-space\", topK: 1 }) { id } }"
                                }
                            ]
                        }) { id state steps { id state } }
                    }
                }"#
            }),
        )
        .await;
        assert_eq!(st_ok, StatusCode::OK, "raw={raw_ok}");
        let ok_tid = body_ok["data"]["gap"]["submitTask"]["id"]
            .as_str()
            .unwrap_or_else(|| panic!("expected task id in {raw_ok}"));
        let mut ok_state = String::new();
        for _ in 0..80 {
            let (_, b_p, _) = post_graphql(
                &app,
                "key-operator",
                json!({
                    "query": format!(r#"query {{ gap {{ task(id: "{ok_tid}") {{ id state }} }} }}"#)
                }),
            )
            .await;
            if let Some(s) = b_p["data"]["gap"]["task"]["state"].as_str() {
                ok_state = s.to_owned();
                if ok_state == "COMPLETED" {
                    break;
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        assert_eq!(ok_state, "COMPLETED", "raw={raw_ok}");
        assert_eq!(create_calls.load(Ordering::SeqCst), 1);
        assert_eq!(search_calls.load(Ordering::SeqCst), 1);
    }

    // spec: REC-003, REC-009, SEC-021
    #[tokio::test]
    async fn r26_p2_bug2_submit_task_join_lhs_branch_error_preserves_runtime_attribution_omits_rhs()
    {
        #[derive(Clone)]
        struct R26Bug2Factory {
            shop_calls: Arc<AtomicUsize>,
            crm_calls: Arc<AtomicUsize>,
            branch_inputs: Arc<std::sync::Mutex<Vec<gap_snapshot::BranchInput>>>,
        }

        impl BranchFactory for R26Bug2Factory {
            fn build_branch<'a>(
                &'a self,
                _server_file: &'a ServerFile,
                _branch_index: usize,
                branch: &'a gap_core::config::BranchSpec,
                branch_uid: BranchUid,
            ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
                let bid = branch.id.as_str().to_owned();
                let branch_id = branch.id.clone();
                let trust = branch.trust.unwrap_or(gap_core::snapshot::TrustTier::T0);
                let shop_calls = Arc::clone(&self.shop_calls);
                let crm_calls = Arc::clone(&self.crm_calls);
                let branch_inputs = Arc::clone(&self.branch_inputs);
                Box::pin(async move {
                    if bid == "shop" {
                        let sdl = r#"
type Customer { id: ID! name: String! ssn: String! @pii(kind: "SSN") }
type Order {
    id: ID!
    customerId: ID!
    customer: Customer @join(to: "crm.secretProfile", on: [{ from: "customerId", to: "id" }], cardinality: MANY_TO_ONE)
}
type Query {
    orders(first: Int, sku: String): [Order!]! @cost(weight: 1)
}
"#;
                        let desc = ConnectorDescription {
                            connector_id: bid.clone(),
                            connector_version: "1.0.0".to_owned(),
                            ngc_version: "gap/0.1".to_owned(),
                            protocol: ProtoProtocol::Grpc as i32,
                            spec_hash: "e1".repeat(32),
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
                        branch_inputs
                            .lock()
                            .unwrap()
                            .push(gap_snapshot::BranchInput {
                                id: branch_id.clone(),
                                uid: branch_uid,
                                protocol: gap_core::snapshot::Protocol::Grpc,
                                trust,
                                endpoint: gap_core::snapshot::Endpoint {
                                    uri: "https://shop.mock.local".to_owned(),
                                    transport: "http".to_owned(),
                                },
                                description: desc.clone(),
                                status: gap_core::snapshot::BranchStatus::Active,
                            });
                        let conn = MockConnector::new()
                            .on_describe(move |_, _| {
                                Ok(DescribeResponse {
                                    description: Some(desc.clone()),
                                    ..DescribeResponse::default()
                                })
                            })
                            .on_query(move |_, _| {
                                shop_calls.fetch_add(1, Ordering::SeqCst);
                                let err_proto = gap_proto::ngc::v1::NgcError {
                                    code: gap_proto::ngc::v1::ErrorCode::UpstreamError as i32,
                                    message: "shop boom failure".to_owned(),
                                    retryable: false,
                                    retry_after_ms: 0,
                                    details: None,
                                };
                                Ok(Box::pin(stream::iter(vec![
                                    Ok(QueryResponse {
                                        chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                            foreach_index: 0,
                                            rows: Vec::new(),
                                            last_for_index: true,
                                            error: Some(err_proto),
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
type Customer { id: ID! name: String! ssn: String! @pii(kind: "SSN") }
type Query {
    secretProfile(id: ID!): Customer @cost(weight: 1)
}
"#;
                        let desc = ConnectorDescription {
                            connector_id: bid.clone(),
                            connector_version: "1.0.0".to_owned(),
                            ngc_version: "gap/0.1".to_owned(),
                            protocol: ProtoProtocol::Grpc as i32,
                            spec_hash: "e2".repeat(32),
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
                                name: "secretProfile".to_owned(),
                                kind: OpKind::Query as i32,
                                description: "secretProfile".to_owned(),
                                side_effect_hint: SideEffectHint::SeNone as i32,
                                idempotent_hint: true,
                                cost_weight: 1,
                                key_fields: vec!["id".to_owned()],
                                ..OperationDescriptor::default()
                            }],
                            ..ConnectorDescription::default()
                        };
                        branch_inputs
                            .lock()
                            .unwrap()
                            .push(gap_snapshot::BranchInput {
                                id: branch_id.clone(),
                                uid: branch_uid,
                                protocol: gap_core::snapshot::Protocol::Grpc,
                                trust,
                                endpoint: gap_core::snapshot::Endpoint {
                                    uri: "https://crm.mock.local".to_owned(),
                                    transport: "http".to_owned(),
                                },
                                description: desc.clone(),
                                status: gap_core::snapshot::BranchStatus::Active,
                            });
                        let conn = MockConnector::new()
                            .on_describe(move |_, _| {
                                Ok(DescribeResponse {
                                    description: Some(desc.clone()),
                                    ..DescribeResponse::default()
                                })
                            })
                            .on_query(move |_, _| {
                                crm_calls.fetch_add(1, Ordering::SeqCst);
                                Ok(Box::pin(stream::iter(vec![Ok(QueryResponse {
                                    chunk: Some(query_response::Chunk::Complete(Complete {
                                        upstream_calls: 1,
                                        ..Complete::default()
                                    })),
                                })])))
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
                "info": { "title": "R26 P2 Bug2", "version": "1.0.0" },
                "paths": {}
            }))
            .unwrap(),
        )
        .unwrap();
        let pol_dir = setup_policies(
            dir.path(),
            Some(
                r#"
@id("permit-all-r26-bug2")
permit (
    principal,
    action in [Action::"Discover", Action::"Execute", Action::"SubmitTask"],
    resource
) when {
    principal.tenant == resource.tenant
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
scopes = ["read:all", "pii:read", "tasks:submit"]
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
        let branch_inputs = Arc::new(std::sync::Mutex::new(Vec::new()));
        let asm = assemble_with_persisted_store(
            &sf,
            &R26Bug2Factory {
                shop_calls: Arc::clone(&shop_calls),
                crm_calls: Arc::clone(&crm_calls),
                branch_inputs: Arc::clone(&branch_inputs),
            },
            Arc::new(gap_ql::InMemoryPersistedStore::new()),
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

        {
            let cur_snap = asm.snapshot_handle.pin();
            let inputs = branch_inputs.lock().unwrap().clone();
            let shop_uid = inputs.iter().find(|b| b.id.as_str() == "shop").unwrap().uid;
            let active_graph = gap_core::joingraph::JoinGraph::from_active_only(vec![
                gap_core::joingraph::JoinEdge {
                    id: "shop_Order.customer->crm.secretProfile".to_owned(),
                    source_branch: shop_uid,
                    source_type: "shop_Order".to_owned(),
                    field_name: "customer".to_owned(),
                    target_operation: "crm.secretProfile".parse().unwrap(),
                    keys: vec![gap_core::joingraph::JoinKeyPair {
                        source_field: "customerId".to_owned(),
                        target_argument: "id".to_owned(),
                    }],
                    cardinality: gap_core::joingraph::JoinCardinality::ManyToOne,
                    strategy: gap_core::joingraph::JoinStrategy::ForeachBatch,
                    allow_per_key_fallback: false,
                    max_depth: None,
                    status: gap_core::joingraph::JoinStatus::Active,
                },
            ]);
            let fed_comp = gap_snapshot::compose_with_active_joins(&inputs, &active_graph).unwrap();
            let next_snap = gap_server::runtime_m8::build_indexed_snapshot(
                &cur_snap,
                fed_comp.composition,
                fed_comp.joins,
                &inputs,
                &asm.config,
            );
            asm.snapshot_handle.publish(next_snap).unwrap();
        }

        shop_calls.store(0, Ordering::SeqCst);
        crm_calls.store(0, Ordering::SeqCst);
        let (st, body, raw) = post_graphql(
            &app,
            "key-operator",
            json!({
                "query": r#"mutation {
                    gap {
                        submitTask(input: {
                            strategy: SINGLE
                            steps: [
                                { id: "s0", gapql: "{ orders(first: 1, sku: \"boom\") { id customer { id ssn } } }" }
                            ]
                        }) { id state error { code message } }
                    }
                }"#,
                "extensions": { "gap": { "features": ["executionReceipt"] } }
            }),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "raw={raw}");
        assert_eq!(
            shop_calls.load(Ordering::SeqCst),
            1,
            "expected 1 shop call: {raw}"
        );
        assert_eq!(crm_calls.load(Ordering::SeqCst), 0);
        assert_eq!(
            body["data"]["gap"]["submitTask"]["state"], "FAILED",
            "raw={raw}"
        );
        assert_eq!(
            body["data"]["gap"]["submitTask"]["error"]["code"],
            "GAP_BRANCH_ERROR"
        );
        let tid = body["data"]["gap"]["submitTask"]["id"].as_str().unwrap();

        let prov = body["extensions"]["gap"]["provenance"]
            .as_array()
            .expect("provenance array");
        assert!(
            prov.iter().any(|p| p["operation"] == "shop.orders")
                && !prov.iter().any(|p| p["operation"] == "crm.secretProfile"),
            "provenance must include executed shop.orders and omit unexecuted crm.secretProfile: {raw}"
        );

        let ver = verify_execution_receipt_json(
            &serde_json::to_string(&body["extensions"]["gap"]["receipt"]).unwrap(),
            &vk,
            &ReceiptVerifyOptions::default(),
        )
        .expect("submitTask failed LHS join VC must verify");
        let cs = &ver.receipt.credential_subject;
        assert!(
            cs.branches.iter().any(|b| b.operation_id == "shop.orders")
                && !cs
                    .branches
                    .iter()
                    .any(|b| b.operation_id == "crm.secretProfile"),
            "VC branches must omit unexecuted crm.secretProfile: {raw}"
        );
        let ts = cs.taint_summary.expect("taintSummary");
        assert!(
            !ts.untrusted_input && !ts.sensitive_access && !ts.side_effect,
            "taintSummary must NOT attribute T1/@pii from unexecuted RHS: {ts:?}"
        );

        let (st_poll, body_poll, raw_poll) = post_graphql(
            &app,
            "key-operator",
            json!({
                "query": format!(r#"query {{ gap {{ task(id: "{tid}") {{ id state }} }} }}"#),
                "extensions": { "gap": { "features": ["executionReceipt"] } }
            }),
        )
        .await;
        assert_eq!(st_poll, StatusCode::OK, "raw_poll={raw_poll}");
        let prov_poll = body_poll["extensions"]["gap"]["provenance"]
            .as_array()
            .expect("poll provenance");
        assert!(
            prov_poll.iter().any(|p| p["operation"] == "shop.orders")
                && !prov_poll
                    .iter()
                    .any(|p| p["operation"] == "crm.secretProfile"),
            "gap.task provenance must omit unexecuted crm.secretProfile: {raw_poll}"
        );
        let ver_poll = verify_execution_receipt_json(
            &serde_json::to_string(&body_poll["extensions"]["gap"]["receipt"]).unwrap(),
            &vk,
            &ReceiptVerifyOptions::default(),
        )
        .expect("poll receipt verify");
        assert!(
            !ver_poll
                .receipt
                .credential_subject
                .branches
                .iter()
                .any(|b| b.operation_id == "crm.secretProfile"),
            "gap.task VC branches must omit unexecuted crm.secretProfile: {raw_poll}"
        );
    }

    // spec: REC-003, REC-009, FLOW-012, SEC-021
    #[tokio::test]
    async fn r26_p2_bug3_pipeline_receipts_exclude_unexecuted_branches_on_step_zero_forbid_and_input_required()
     {
        #[derive(Clone)]
        struct R26Bug3Factory {
            orders_calls: Arc<AtomicUsize>,
            order_calls: Arc<AtomicUsize>,
            delete_calls: Arc<AtomicUsize>,
        }

        impl BranchFactory for R26Bug3Factory {
            fn build_branch<'a>(
                &'a self,
                _server_file: &'a ServerFile,
                _branch_index: usize,
                branch: &'a gap_core::config::BranchSpec,
                _branch_uid: BranchUid,
            ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
                let bid = branch.id.as_str().to_owned();
                let orders_calls = Arc::clone(&self.orders_calls);
                let order_calls = Arc::clone(&self.order_calls);
                let delete_calls = Arc::clone(&self.delete_calls);
                Box::pin(async move {
                    let sdl = r#"
type Order { id: ID! forbiddenNote: String }
type DeleteResult { id: ID! ok: Boolean! }
type Query {
    orders(first: Int): [Order!]! @cost(weight: 1)
    order(id: ID!): Order @cost(weight: 1)
}
type Mutation {
    deleteOrder(id: ID!): DeleteResult! @sideEffect(level: IRREVERSIBLE)
}
"#;
                    let desc = ConnectorDescription {
                        connector_id: bid.clone(),
                        connector_version: "1.0.0".to_owned(),
                        ngc_version: "gap/0.1".to_owned(),
                        protocol: ProtoProtocol::Grpc as i32,
                        spec_hash: "f1".repeat(32),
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
                                cost_weight: 1,
                                ..OperationDescriptor::default()
                            },
                            OperationDescriptor {
                                name: "order".to_owned(),
                                kind: OpKind::Query as i32,
                                description: "order".to_owned(),
                                side_effect_hint: SideEffectHint::SeNone as i32,
                                cost_weight: 1,
                                ..OperationDescriptor::default()
                            },
                            OperationDescriptor {
                                name: "deleteOrder".to_owned(),
                                kind: OpKind::Mutation as i32,
                                description: "deleteOrder".to_owned(),
                                side_effect_hint: SideEffectHint::SeIrreversible as i32,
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
                            if req.operation == "orders" {
                                orders_calls.fetch_add(1, Ordering::SeqCst);
                                Ok(Box::pin(stream::iter(vec![
                                    Ok(QueryResponse {
                                        chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                            foreach_index: 0,
                                            rows: vec![json_map_to_prost_struct(
                                                json!({ "id": "ord-1", "forbiddenNote": "secret" })
                                                    .as_object()
                                                    .unwrap(),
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
                                order_calls.fetch_add(1, Ordering::SeqCst);
                                Ok(Box::pin(stream::iter(vec![Ok(QueryResponse {
                                    chunk: Some(query_response::Chunk::Complete(Complete {
                                        upstream_calls: 1,
                                        ..Complete::default()
                                    })),
                                })])))
                            }
                        })
                        .on_mutate(move |_, _| {
                            delete_calls.fetch_add(1, Ordering::SeqCst);
                            Ok(MutateResponse {
                                outcome: MutationOutcome::OutcomeApplied as i32,
                                result: Some(json_map_to_prost_struct(
                                    json!({ "id": "ord-1", "ok": true }).as_object().unwrap(),
                                )),
                                was_replayed: false,
                                compensation_token: String::new(),
                                dry_run_report: None,
                                error: None,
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
                "info": { "title": "R26 P2 Bug3", "version": "1.0.0" },
                "paths": {}
            }))
            .unwrap(),
        )
        .unwrap();
        let pol_dir = setup_policies(
            dir.path(),
            Some(
                r#"
@id("permit-all-r26-bug3")
permit (
    principal,
    action in [Action::"Discover", Action::"Execute", Action::"Mutate"],
    resource
) when {
    principal.tenant == resource.tenant
};
@id("forbid-note-r26-bug3")
forbid (
    principal,
    action == Action::"Execute",
    resource == Element::"shop_Order.forbiddenNote"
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
scopes = ["read:all", "mutate:run"]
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

        let orders_calls = Arc::new(AtomicUsize::new(0));
        let order_calls = Arc::new(AtomicUsize::new(0));
        let delete_calls = Arc::new(AtomicUsize::new(0));
        let asm = assemble_with_persisted_store(
            &sf,
            &R26Bug3Factory {
                orders_calls: Arc::clone(&orders_calls),
                order_calls: Arc::clone(&order_calls),
                delete_calls: Arc::clone(&delete_calls),
            },
            Arc::new(gap_ql::InMemoryPersistedStore::new()),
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

        // 3A. Step-0 `GAP_FORBIDDEN` in `GapQuery.pipeline`: 0 branch calls, VC must NOT list `shop.orders` or `shop.order`.
        let (st_a, body_a, raw_a) = post_graphql(
            &app,
            "key-operator",
            json!({
                "query": r#"query {
                    gap {
                        pipeline(input: {
                            steps: [
                                { id: "s0", gapql: "{ orders(first: 1) { id } }" },
                                {
                                    id: "s1",
                                    dependsOn: ["s0"],
                                    bindings: [{ fromStep: "s0", path: "/orders/0/id", toVar: "id", mode: VALUE }],
                                    gapql: "query ($id: ID!) { order(id: $id) { id forbiddenNote } }"
                                }
                            ]
                        }) { state steps { id status } }
                    }
                }"#,
                "extensions": { "gap": { "features": ["executionReceipt"] } }
            }),
        )
        .await;
        assert_eq!(st_a, StatusCode::OK, "raw_a={raw_a}");
        assert_eq!(orders_calls.load(Ordering::SeqCst), 0);
        assert_eq!(order_calls.load(Ordering::SeqCst), 0);
        assert_eq!(body_a["data"]["gap"]["pipeline"]["state"], "FAILED");
        assert_eq!(body_a["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN");
        let ver_a = verify_execution_receipt_json(
            &serde_json::to_string(&body_a["extensions"]["gap"]["receipt"]).unwrap(),
            &vk,
            &ReceiptVerifyOptions::default(),
        )
        .expect("Step-0 denied pipeline VC must verify");
        let cs_a = &ver_a.receipt.credential_subject;
        assert_eq!(cs_a.decision, ReceiptDecision::Deny);
        assert!(
            !cs_a
                .branches
                .iter()
                .any(|b| b.operation_id == "shop.orders" || b.operation_id == "shop.order"),
            "Step-0 denied pipeline VC must NOT attribute unexecuted branch ops: {raw_a}"
        );

        // 3B. `runPipeline` `s0: orders` (executes) -> `s1: deleteOrder` (INPUT_REQUIRED, 0 deleteOrder calls):
        //     VC must attribute `shop.orders` ONLY and omit `shop.deleteOrder`.
        orders_calls.store(0, Ordering::SeqCst);
        delete_calls.store(0, Ordering::SeqCst);
        let (st_b, body_b, raw_b) = post_graphql(
            &app,
            "key-operator",
            json!({
                "query": r#"mutation {
                    gap {
                        runPipeline(input: {
                            steps: [
                                { id: "s0", gapql: "{ orders(first: 1) { id } }" },
                                {
                                    id: "s1",
                                    dependsOn: ["s0"],
                                    bindings: [{ fromStep: "s0", path: "/orders/0/id", toVar: "id", mode: VALUE }],
                                    gapql: "mutation ($id: ID!) { deleteOrder(id: $id) { id ok } }"
                                }
                            ]
                        }) { state steps { id status } }
                    }
                }"#,
                "extensions": { "gap": { "features": ["executionReceipt"] } }
            }),
        )
        .await;
        assert_eq!(st_b, StatusCode::OK, "raw_b={raw_b}");
        assert_eq!(orders_calls.load(Ordering::SeqCst), 1);
        assert_eq!(delete_calls.load(Ordering::SeqCst), 0);
        assert_eq!(
            body_b["data"]["gap"]["runPipeline"]["state"],
            "INPUT_REQUIRED"
        );
        let ver_b = verify_execution_receipt_json(
            &serde_json::to_string(&body_b["extensions"]["gap"]["receipt"]).unwrap(),
            &vk,
            &ReceiptVerifyOptions::default(),
        )
        .expect("INPUT_REQUIRED wave-1 pipeline VC must verify");
        let cs_b = &ver_b.receipt.credential_subject;
        assert!(
            cs_b.branches
                .iter()
                .any(|b| b.operation_id == "shop.orders")
                && !cs_b
                    .branches
                    .iter()
                    .any(|b| b.operation_id == "shop.deleteOrder"),
            "INPUT_REQUIRED VC must attribute executed shop.orders and omit unexecuted shop.deleteOrder: {raw_b}"
        );

        // 3C. `runPipeline` suspending in `step_zero_precheck` (`s0: deleteOrder` -> `s1: orders`): 0 branch calls.
        //     VC must omit BOTH `shop.deleteOrder` and `shop.orders`.
        orders_calls.store(0, Ordering::SeqCst);
        delete_calls.store(0, Ordering::SeqCst);
        let (st_c, body_c, raw_c) = post_graphql(
            &app,
            "key-operator",
            json!({
                "query": r#"mutation {
                    gap {
                        runPipeline(input: {
                            steps: [
                                { id: "s0", gapql: "mutation { deleteOrder(id: \"ord-1\") { id ok } }" },
                                { id: "s1", dependsOn: ["s0"], gapql: "{ orders(first: 1) { id } }" }
                            ]
                        }) { state steps { id status } }
                    }
                }"#,
                "extensions": { "gap": { "features": ["executionReceipt"] } }
            }),
        )
        .await;
        assert_eq!(st_c, StatusCode::OK, "raw_c={raw_c}");
        assert_eq!(orders_calls.load(Ordering::SeqCst), 0);
        assert_eq!(delete_calls.load(Ordering::SeqCst), 0);
        assert_eq!(
            body_c["data"]["gap"]["runPipeline"]["state"],
            "INPUT_REQUIRED"
        );
        let ver_c = verify_execution_receipt_json(
            &serde_json::to_string(&body_c["extensions"]["gap"]["receipt"]).unwrap(),
            &vk,
            &ReceiptVerifyOptions::default(),
        )
        .expect("step_zero_precheck INPUT_REQUIRED VC must verify");
        let cs_c = &ver_c.receipt.credential_subject;
        assert!(
            !cs_c
                .branches
                .iter()
                .any(|b| b.operation_id == "shop.deleteOrder" || b.operation_id == "shop.orders"),
            "step_zero_precheck INPUT_REQUIRED VC must NOT attribute unexecuted branch ops: {raw_c}"
        );
    }

    // spec: REC-003
    #[tokio::test]
    async fn r26_p2_bug4_mixed_builtin_mutation_receipt_result_hash_matches_merged_response() {
        #[derive(Clone)]
        struct R26Bug4Factory;

        impl BranchFactory for R26Bug4Factory {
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
type OrderResult { id: ID! sku: String! }
type Query { ping: String! @cost(weight: 1) }
type Mutation {
    createOrder(sku: String!): OrderResult! @sideEffect(level: REVERSIBLE) @compensate(with: "cancelOrder")
    cancelOrder(compensationToken: String): Boolean! @sideEffect(level: NONE)
}
"#;
                    let desc = ConnectorDescription {
                        connector_id: bid.clone(),
                        connector_version: "1.0.0".to_owned(),
                        ngc_version: "gap/0.1".to_owned(),
                        protocol: ProtoProtocol::Grpc as i32,
                        spec_hash: "c1".repeat(32),
                        capabilities: Some(Capabilities {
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
                                name: "ping".to_owned(),
                                kind: OpKind::Query as i32,
                                description: "ping".to_owned(),
                                side_effect_hint: SideEffectHint::SeNone as i32,
                                cost_weight: 1,
                                ..OperationDescriptor::default()
                            },
                            OperationDescriptor {
                                name: "createOrder".to_owned(),
                                kind: OpKind::Mutation as i32,
                                description: "createOrder".to_owned(),
                                side_effect_hint: SideEffectHint::SeReversible as i32,
                                idempotent_hint: true,
                                compensation_operation: "cancelOrder".to_owned(),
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
                        .on_mutate(move |req, _| {
                            let sku = req
                                .arguments
                                .as_ref()
                                .and_then(|s| s.fields.get("sku"))
                                .and_then(|v| match &v.kind {
                                    Some(prost_types::value::Kind::StringValue(s)) => {
                                        Some(s.clone())
                                    }
                                    _ => None,
                                })
                                .unwrap_or_default();
                            Ok(MutateResponse {
                                outcome: MutationOutcome::OutcomeApplied as i32,
                                result: Some(json_map_to_prost_struct(
                                    json!({ "id": "mut-1", "sku": sku }).as_object().unwrap(),
                                )),
                                was_replayed: false,
                                compensation_token: "tok-m".to_owned(),
                                dry_run_report: None,
                                error: None,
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
                "info": { "title": "R26 P2 Bug4", "version": "1.0.0" },
                "paths": {}
            }))
            .unwrap(),
        )
        .unwrap();
        let pol_dir = setup_policies(
            dir.path(),
            Some(
                r#"
@id("permit-all-r26-bug4")
permit (
    principal,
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
        let asm = assemble_with_persisted_store(
            &sf,
            &R26Bug4Factory,
            Arc::new(gap_ql::InMemoryPersistedStore::new()),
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

        let (st, body, raw) = post_graphql(
            &app,
            "key-operator",
            json!({
                "query": r#"mutation {
                    __typename
                    gap { __typename }
                    createOrder(sku: "mixed-typename-gap") { id sku }
                }"#,
                "extensions": { "gap": { "features": ["executionReceipt"] } }
            }),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "raw={raw}");
        assert_eq!(body["data"]["__typename"], "Mutation");
        assert_eq!(body["data"]["gap"]["__typename"], "GapMutation");
        assert_eq!(body["data"]["createOrder"]["sku"], "mixed-typename-gap");

        let ver = verify_execution_receipt_json(
            &serde_json::to_string(&body["extensions"]["gap"]["receipt"]).unwrap(),
            &vk,
            &ReceiptVerifyOptions::default(),
        )
        .expect("MixedBuiltin mutation receipt must verify");

        let data_sec = serde_to_sec_json(&body["data"]);
        let expected_hash = hex_encode(
            &canonical_receipt_result_hash(&data_sec, Some(&JsonValue::Null))
                .expect("canonical_receipt_result_hash"),
        );
        assert_eq!(
            ver.receipt.credential_subject.result_hash, expected_hash,
            "MixedBuiltin mutation resultHash must match merged {{ data, errors }} HTTP response: {raw}"
        );
    }
}

mod tier5_r27_p2_regressions {
    use std::fs;
    use std::path::Path;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use axum::Router;
    use axum::body::Body;
    use axum::http::header::{AUTHORIZATION, CONTENT_TYPE};
    use axum::http::{Request, StatusCode};
    use futures_util::stream;
    use gap_core::ids::BranchUid;
    use gap_core::traits::BoxFuture;
    use gap_ngc_sdk::error::json_map_to_prost_struct;
    use gap_ngc_sdk::mock::MockConnector;
    use gap_proto::ngc::v1::{
        Capabilities, Complete, ConnectorDescription, DescribeResponse, Limits, MutateResponse,
        MutationOutcome, OpKind, OperationDescriptor, Protocol as ProtoProtocol, QueryResponse,
        RowSetChunk, SideEffectHint, query_response,
    };
    use gap_sec::audit::{ReceiptDecision, ReceiptVerifyOptions, verify_execution_receipt_json};
    use gap_sec::crypto::{blake3_hash, hex_encode};
    use gap_server::assemble::{
        BranchBuildError, BranchFactory, BranchRuntime, ServerFile, assemble_with_persisted_store,
        wrap_connector,
    };
    use serde_json::{Value, json};
    use tempfile::TempDir;
    use tower::ServiceExt as _;

    fn repo_root() -> std::path::PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .canonicalize()
            .expect("canonical repo root")
    }

    fn setup_policies(dir: &Path, extra_cedar: Option<&str>) -> std::path::PathBuf {
        let dst = dir.join("policies");
        fs::create_dir_all(&dst).unwrap();
        let src = repo_root().join("policies");
        fs::copy(
            src.join("schema.cedarschema"),
            dst.join("schema.cedarschema"),
        )
        .unwrap();
        fs::copy(src.join("default.cedar"), dst.join("01_default.cedar")).unwrap();
        fs::write(
            dst.join("02_roles.cedar"),
            r#"
@id("permit-scoped-approve-decide-r27")
permit (
    principal,
    action == Action::"DecideApproval",
    resource
) when {
    principal.tenant == resource.tenant && principal.scopes.contains("tasks:decide")
};
"#,
        )
        .unwrap();
        if let Some(extra) = extra_cedar {
            fs::write(dst.join("03_extra.cedar"), extra).unwrap();
        }
        dst
    }

    async fn post_graphql(app: &Router, token: &str, body: Value) -> (StatusCode, Value, String) {
        post_graphql_headers(app, token, None, body).await
    }

    async fn post_graphql_headers(
        app: &Router,
        token: &str,
        idem_key: Option<&str>,
        body: Value,
    ) -> (StatusCode, Value, String) {
        let mut builder = Request::builder()
            .method("POST")
            .uri("/graphql")
            .header(CONTENT_TYPE, "application/json")
            .header(AUTHORIZATION, format!("Bearer {token}"));
        if let Some(k) = idem_key {
            builder = builder.header("Idempotency-Key", k);
        }
        let req = builder
            .body(Body::from(serde_json::to_vec(&body).unwrap()))
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), 4 * 1024 * 1024)
            .await
            .unwrap();
        let raw = String::from_utf8_lossy(&bytes).into_owned();
        let parsed: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, parsed, raw)
    }

    #[derive(Clone)]
    struct R27ShopAndKbFactory {
        orders_calls: Arc<AtomicUsize>,
        order_by_input_calls: Arc<AtomicUsize>,
        create_calls: Arc<AtomicUsize>,
        delete_calls: Arc<AtomicUsize>,
        search_calls: Arc<AtomicUsize>,
        dry_run_cap: bool,
    }

    impl BranchFactory for R27ShopAndKbFactory {
        fn build_branch<'a>(
            &'a self,
            _server_file: &'a ServerFile,
            _branch_index: usize,
            branch: &'a gap_core::config::BranchSpec,
            _branch_uid: BranchUid,
        ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
            let bid = branch.id.as_str().to_owned();
            let orders_calls = Arc::clone(&self.orders_calls);
            let ob_calls = Arc::clone(&self.order_by_input_calls);
            let create_calls = Arc::clone(&self.create_calls);
            let delete_calls = Arc::clone(&self.delete_calls);
            let search_calls = Arc::clone(&self.search_calls);
            let dry_run_cap = self.dry_run_cap;
            Box::pin(async move {
                if bid == "shop" {
                    let sdl = r#"
input OrderLookupInput { id: ID! }
type Order { id: ID! sku: String! }
type MutAck { id: ID! ok: Boolean! }
type Query {
    orders: [Order!]! @cost(weight: 1)
    orderByInput(input: OrderLookupInput!): Order @cost(weight: 2)
}
type Mutation {
    createOrder(sku: String!): Order! @sideEffect(level: REVERSIBLE) @compensate(with: "cancelOrder")
    cancelOrder(compensationToken: String): Boolean! @sideEffect(level: NONE)
    deleteOrder(id: ID!): MutAck! @sideEffect(level: IRREVERSIBLE) @compensate(with: "cancelOrder")
}
"#;
                    let desc = ConnectorDescription {
                        connector_id: bid.clone(),
                        connector_version: "1.0.0".to_owned(),
                        ngc_version: "gap/0.1".to_owned(),
                        protocol: ProtoProtocol::Grpc as i32,
                        spec_hash: "e1".repeat(32),
                        capabilities: Some(Capabilities {
                            idempotency: true,
                            dry_run: dry_run_cap,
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
                                cost_weight: 1,
                                ..OperationDescriptor::default()
                            },
                            OperationDescriptor {
                                name: "orderByInput".to_owned(),
                                kind: OpKind::Query as i32,
                                description: "orderByInput".to_owned(),
                                side_effect_hint: SideEffectHint::SeNone as i32,
                                cost_weight: 2,
                                ..OperationDescriptor::default()
                            },
                            OperationDescriptor {
                                name: "createOrder".to_owned(),
                                kind: OpKind::Mutation as i32,
                                description: "createOrder".to_owned(),
                                side_effect_hint: SideEffectHint::SeReversible as i32,
                                idempotent_hint: true,
                                compensation_operation: "cancelOrder".to_owned(),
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
                            OperationDescriptor {
                                name: "deleteOrder".to_owned(),
                                kind: OpKind::Mutation as i32,
                                description: "deleteOrder".to_owned(),
                                side_effect_hint: SideEffectHint::SeIrreversible as i32,
                                idempotent_hint: true,
                                compensation_operation: "cancelOrder".to_owned(),
                                cost_weight: 2,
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
                            let row = if req.operation.ends_with("orderByInput") {
                                ob_calls.fetch_add(1, Ordering::SeqCst);
                                json!({ "id": "ord-secret", "sku": "secret-sku" })
                            } else {
                                orders_calls.fetch_add(1, Ordering::SeqCst);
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
                        })
                        .on_mutate(move |req, _| {
                            if req.operation.ends_with("deleteOrder") {
                                delete_calls.fetch_add(1, Ordering::SeqCst);
                                return Ok(MutateResponse {
                                    outcome: MutationOutcome::OutcomeApplied as i32,
                                    result: Some(json_map_to_prost_struct(
                                        json!({ "id": "ord-1", "ok": true }).as_object().unwrap(),
                                    )),
                                    ..MutateResponse::default()
                                });
                            }
                            create_calls.fetch_add(1, Ordering::SeqCst);
                            if req.dry_run {
                                return Ok(MutateResponse {
                                    outcome: MutationOutcome::OutcomeDryRun as i32,
                                    dry_run_report: Some(json_map_to_prost_struct(
                                        json!({ "id": "dry-1", "sku": "dry-sku" })
                                            .as_object()
                                            .unwrap(),
                                    )),
                                    ..MutateResponse::default()
                                });
                            }
                            Ok(MutateResponse {
                                outcome: MutationOutcome::OutcomeApplied as i32,
                                result: Some(json_map_to_prost_struct(
                                    json!({ "id": "ord-new", "sku": "sku-new" })
                                        .as_object()
                                        .unwrap(),
                                )),
                                compensation_token: "tok-c".to_owned(),
                                ..MutateResponse::default()
                            })
                        });
                    wrap_connector(&branch.id, conn).await
                } else {
                    let sdl = r#"
input VecInput { space: String! vector: [Float!]! topK: Int! }
type VecHit { id: ID! score: Float! }
type Query {
    searchVectors(input: VecInput!): [VecHit!]! @cost(weight: 1)
}
type Mutation {
    deletePoints(input: VecInput!): Boolean! @cost(weight: 1) @sideEffect(level: NONE)
}
"#;
                    let desc = ConnectorDescription {
                        connector_id: bid.clone(),
                        connector_version: "1.0.0".to_owned(),
                        ngc_version: "gap/0.1".to_owned(),
                        protocol: ProtoProtocol::Grpc as i32,
                        spec_hash: "e2".repeat(32),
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
                                name: "searchVectors".to_owned(),
                                kind: OpKind::Query as i32,
                                description: "searchVectors".to_owned(),
                                side_effect_hint: SideEffectHint::SeNone as i32,
                                idempotent_hint: true,
                                cost_weight: 1,
                                ..OperationDescriptor::default()
                            },
                            OperationDescriptor {
                                name: "deletePoints".to_owned(),
                                kind: OpKind::Mutation as i32,
                                description: "deletePoints".to_owned(),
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
                        .on_query(move |_, _| {
                            search_calls.fetch_add(1, Ordering::SeqCst);
                            Ok(Box::pin(stream::iter(vec![
                                Ok(QueryResponse {
                                    chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                        foreach_index: 0,
                                        rows: vec![json_map_to_prost_struct(
                                            json!({ "id": "hit-1", "score": 0.99 })
                                                .as_object()
                                                .unwrap(),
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
                            delete_calls.fetch_add(1, Ordering::SeqCst);
                            Ok(MutateResponse {
                                outcome: MutationOutcome::OutcomeApplied as i32,
                                result: Some(json_map_to_prost_struct(
                                    json!({ "value": true }).as_object().unwrap(),
                                )),
                                ..MutateResponse::default()
                            })
                        });
                    wrap_connector(&branch.id, conn).await
                }
            })
        }
    }

    fn write_r27_server_toml(
        dir: &Path,
        pol_dir: &Path,
        extra_keys: &str,
        include_kb: bool,
    ) -> ServerFile {
        let openapi_path = dir.join("shop.openapi.json");
        fs::write(
            &openapi_path,
            serde_json::to_vec(&json!({
                "openapi": "3.0.3",
                "info": { "title": "R27 P2", "version": "1.0.0" },
                "paths": {}
            }))
            .unwrap(),
        )
        .unwrap();
        let sqlite_path = dir.join("state/gap.db");
        let hash_op = hex_encode(&blake3_hash(b"key-operator"));
        let hash_adm = hex_encode(&blake3_hash(b"key-admin"));
        let hash_ro = hex_encode(&blake3_hash(b"key-readonly"));
        let kb_section = if include_kb {
            r#"
[[branches]]
id = "kb"
protocol = "openapi"
trust = "T0"
[branches.openapi]
spec = "shop.openapi.json"
base_url = "https://kb.mock.local"
"#
        } else {
            ""
        };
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
scopes = ["read:all", "mutate:run", "tasks:submit"]
[[api_keys]]
id = "admin"
key_hash = "{hash_adm}"
tenant = "acme"
scopes = ["read:all", "mutate:run", "tasks:submit", "tasks:decide"]
[[api_keys]]
id = "readonly"
key_hash = "{hash_ro}"
tenant = "acme"
scopes = ["read:all"]
{extra_keys}
[[branches]]
id = "shop"
protocol = "openapi"
trust = "T0"
[branches.openapi]
spec = "shop.openapi.json"
base_url = "https://shop.mock.local"
{kb_section}
"#,
            sqlite_path.display(),
            pol_dir.display(),
        );
        let toml_path = dir.join("gap.toml");
        fs::write(&toml_path, toml).unwrap();
        ServerFile::load(&toml_path).unwrap()
    }

    // spec: REC-003, REC-009, SEC-021
    #[tokio::test]
    async fn r27_p2_bug1_direct_mutation_unexecuted_aborts_never_attribute_branch_or_side_effect() {
        let orders_calls = Arc::new(AtomicUsize::new(0));
        let ob_calls = Arc::new(AtomicUsize::new(0));
        let create_calls = Arc::new(AtomicUsize::new(0));
        let delete_calls = Arc::new(AtomicUsize::new(0));
        let search_calls = Arc::new(AtomicUsize::new(0));
        let factory = R27ShopAndKbFactory {
            orders_calls,
            order_by_input_calls: ob_calls,
            create_calls: Arc::clone(&create_calls),
            delete_calls: Arc::clone(&delete_calls),
            search_calls,
            dry_run_cap: false,
        };

        let dir = TempDir::new().unwrap();
        let pol_dir = setup_policies(dir.path(), None);
        let sf = write_r27_server_toml(dir.path(), &pol_dir, "", false);
        let asm = assemble_with_persisted_store(
            &sf,
            &factory,
            Arc::new(gap_ql::InMemoryPersistedStore::new()),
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

        // 1A. GAP_DRY_RUN_UNSUPPORTED -> create_calls=0, receipt must be DENY, exclude shop.createOrder, sideEffect=false.
        let (st_dry, b_dry, raw_dry) = post_graphql(
            &app,
            "key-operator",
            json!({
                "query": r#"mutation @dryRun { createOrder(sku: "dry-x") { id sku } }"#,
                "extensions": { "gap": { "features": ["executionReceipt"] } }
            }),
        )
        .await;
        assert_eq!(st_dry, StatusCode::OK, "raw={raw_dry}");
        assert_eq!(create_calls.load(Ordering::SeqCst), 0);
        assert_eq!(
            b_dry["errors"][0]["extensions"]["code"],
            "GAP_DRY_RUN_UNSUPPORTED"
        );
        let ver_dry = verify_execution_receipt_json(
            &serde_json::to_string(&b_dry["extensions"]["gap"]["receipt"]).unwrap(),
            &vk,
            &ReceiptVerifyOptions::default(),
        )
        .expect("dry_run_unsupported receipt verifies");
        assert_eq!(
            ver_dry.receipt.credential_subject.decision,
            ReceiptDecision::Deny
        );
        assert!(
            !ver_dry
                .receipt
                .credential_subject
                .branches
                .iter()
                .any(|b| b.operation_id == "shop.createOrder"),
            "unexecuted branch must not appear: {raw_dry}"
        );
        assert!(
            !ver_dry
                .receipt
                .credential_subject
                .taint_summary
                .unwrap()
                .side_effect,
            "unexecuted dryRun unsupported must have sideEffect=false: {raw_dry}"
        );

        // 1B. GAP_IDEMPOTENCY_CONFLICT -> create_calls stays 1, conflict receipt is DENY, exclude shop.createOrder, sideEffect=false.
        let (st_ok, _, raw_ok) = post_graphql_headers(
            &app,
            "key-operator",
            Some("r27-idem-key-1"),
            json!({ "query": r#"mutation { createOrder(sku: "sku-a") { id } }"# }),
        )
        .await;
        assert_eq!(st_ok, StatusCode::OK, "raw={raw_ok}");
        assert_eq!(create_calls.load(Ordering::SeqCst), 1);

        let (st_conf, b_conf, raw_conf) = post_graphql_headers(
            &app,
            "key-operator",
            Some("r27-idem-key-1"),
            json!({
                "query": r#"mutation { createOrder(sku: "sku-b") { id } }"#,
                "extensions": { "gap": { "features": ["executionReceipt"] } }
            }),
        )
        .await;
        assert_eq!(st_conf, StatusCode::OK, "raw={raw_conf}");
        assert_eq!(create_calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            b_conf["errors"][0]["extensions"]["code"],
            "GAP_IDEMPOTENCY_CONFLICT"
        );
        let ver_conf = verify_execution_receipt_json(
            &serde_json::to_string(&b_conf["extensions"]["gap"]["receipt"]).unwrap(),
            &vk,
            &ReceiptVerifyOptions::default(),
        )
        .expect("idempotency conflict receipt verifies");
        assert_eq!(
            ver_conf.receipt.credential_subject.decision,
            ReceiptDecision::Deny
        );
        assert!(
            !ver_conf
                .receipt
                .credential_subject
                .branches
                .iter()
                .any(|b| b.operation_id == "shop.createOrder"),
            "conflicted unexecuted branch must not appear: {raw_conf}"
        );
        assert!(
            !ver_conf
                .receipt
                .credential_subject
                .taint_summary
                .unwrap()
                .side_effect,
            "conflicted unexecuted mutation must have sideEffect=false: {raw_conf}"
        );

        // 1C & 1D. DirectMutation `GAP_APPROVAL_REQUIRED` and mixed `m1 (Applied) + m2 (GAP_APPROVAL_REQUIRED)`
        // (matching dev profile where DirectMutation reaches MutationPipeline's ApprovalGate).
        let dir_apprv = TempDir::new().unwrap();
        let openapi_apprv = dir_apprv.path().join("shop.openapi.json");
        fs::write(
            &openapi_apprv,
            serde_json::to_vec(&json!({
                "openapi": "3.0.3",
                "info": { "title": "R27 Apprv", "version": "1.0.0" },
                "paths": {}
            }))
            .unwrap(),
        )
        .unwrap();
        let sqlite_apprv = dir_apprv.path().join("state/gap.db");
        let hash_op_apprv = hex_encode(&blake3_hash(b"key-operator"));
        let toml_apprv = format!(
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
[[api_keys]]
id = "operator"
key_hash = "{hash_op_apprv}"
tenant = "acme"
scopes = ["read:all", "mutate:run", "tasks:submit"]
[[branches]]
id = "shop"
protocol = "openapi"
trust = "T0"
[branches.openapi]
spec = "shop.openapi.json"
base_url = "https://shop.mock.local"
"#,
            sqlite_apprv.display(),
        );
        let toml_apprv_path = dir_apprv.path().join("gap.toml");
        fs::write(&toml_apprv_path, toml_apprv).unwrap();
        let sf_apprv = ServerFile::load(&toml_apprv_path).unwrap();
        let apprv_creates = Arc::new(AtomicUsize::new(0));
        let apprv_deletes = Arc::new(AtomicUsize::new(0));
        let asm_apprv = assemble_with_persisted_store(
            &sf_apprv,
            &R27ShopAndKbFactory {
                orders_calls: Arc::new(AtomicUsize::new(0)),
                order_by_input_calls: Arc::new(AtomicUsize::new(0)),
                create_calls: Arc::clone(&apprv_creates),
                delete_calls: Arc::clone(&apprv_deletes),
                search_calls: Arc::new(AtomicUsize::new(0)),
                dry_run_cap: false,
            },
            Arc::new(gap_ql::InMemoryPersistedStore::new()),
        )
        .await
        .unwrap();
        let app_apprv = gap_transport::router(Arc::clone(&asm_apprv.app_state));
        let vk_apprv = asm_apprv
            .app_state
            .receipt_config
            .signing_key
            .as_ref()
            .unwrap()
            .verifying_key()
            .unwrap();

        let (st_app, b_app, raw_app) = post_graphql(
            &app_apprv,
            "key-operator",
            json!({
                "query": r#"mutation { deleteOrder(id: "ord-1") { id ok } }"#,
                "extensions": { "gap": { "features": ["executionReceipt"] } }
            }),
        )
        .await;
        assert_eq!(st_app, StatusCode::OK, "raw={raw_app}");
        assert_eq!(apprv_deletes.load(Ordering::SeqCst), 0);
        assert_eq!(
            b_app["errors"][0]["extensions"]["code"],
            "GAP_APPROVAL_REQUIRED"
        );
        let ver_app = verify_execution_receipt_json(
            &serde_json::to_string(&b_app["extensions"]["gap"]["receipt"]).unwrap(),
            &vk_apprv,
            &ReceiptVerifyOptions::default(),
        )
        .expect("approval required receipt verifies");
        assert_eq!(
            ver_app.receipt.credential_subject.decision,
            ReceiptDecision::Deny
        );
        assert!(
            !ver_app
                .receipt
                .credential_subject
                .branches
                .iter()
                .any(|b| b.operation_id == "shop.deleteOrder"),
            "unexecuted deleteOrder must not appear: {raw_app}"
        );
        assert!(
            !ver_app
                .receipt
                .credential_subject
                .taint_summary
                .unwrap()
                .side_effect,
            "unexecuted deleteOrder must have sideEffect=false: {raw_app}"
        );

        // 1D. Mixed m1 (Applied) + m2 (GAP_APPROVAL_REQUIRED) -> PARTIAL_ALLOW, includes m1 only, sideEffect=true.
        let (st_mix, b_mix, raw_mix) = post_graphql(
            &app_apprv,
            "key-operator",
            json!({
                "query": r#"mutation { m1: createOrder(sku: "mix-1") { id } m2: deleteOrder(id: "ord-1") { id ok } }"#,
                "extensions": { "gap": { "features": ["executionReceipt"] } }
            }),
        )
        .await;
        assert_eq!(st_mix, StatusCode::OK, "raw={raw_mix}");
        assert_eq!(apprv_creates.load(Ordering::SeqCst), 1);
        assert_eq!(apprv_deletes.load(Ordering::SeqCst), 0);
        let ver_mix = verify_execution_receipt_json(
            &serde_json::to_string(&b_mix["extensions"]["gap"]["receipt"]).unwrap(),
            &vk_apprv,
            &ReceiptVerifyOptions::default(),
        )
        .expect("mixed receipt verifies");
        assert_eq!(
            ver_mix.receipt.credential_subject.decision,
            ReceiptDecision::PartialAllow
        );
        assert!(
            ver_mix
                .receipt
                .credential_subject
                .branches
                .iter()
                .any(|b| b.operation_id == "shop.createOrder")
                && !ver_mix
                    .receipt
                    .credential_subject
                    .branches
                    .iter()
                    .any(|b| b.operation_id == "shop.deleteOrder"),
            "mixed receipt must include only applied m1: {raw_mix}"
        );
        assert!(
            ver_mix
                .receipt
                .credential_subject
                .taint_summary
                .unwrap()
                .side_effect
        );

        // 1E. Supported DryRun (`dry_run_cap: true`) -> ALLOW, includes shop.createOrder, sideEffect=false.
        let dir2 = TempDir::new().unwrap();
        let pol_dir2 = setup_policies(dir2.path(), None);
        let sf2 = write_r27_server_toml(dir2.path(), &pol_dir2, "", false);
        let dry_creates = Arc::new(AtomicUsize::new(0));
        let asm2 = assemble_with_persisted_store(
            &sf2,
            &R27ShopAndKbFactory {
                orders_calls: Arc::new(AtomicUsize::new(0)),
                order_by_input_calls: Arc::new(AtomicUsize::new(0)),
                create_calls: Arc::clone(&dry_creates),
                delete_calls: Arc::new(AtomicUsize::new(0)),
                search_calls: Arc::new(AtomicUsize::new(0)),
                dry_run_cap: true,
            },
            Arc::new(gap_ql::InMemoryPersistedStore::new()),
        )
        .await
        .unwrap();
        let app2 = gap_transport::router(Arc::clone(&asm2.app_state));
        let vk2 = asm2
            .app_state
            .receipt_config
            .signing_key
            .as_ref()
            .unwrap()
            .verifying_key()
            .unwrap();
        let (st_dry_ok, b_dry_ok, raw_dry_ok) = post_graphql(
            &app2,
            "key-operator",
            json!({
                "query": r#"mutation @dryRun { createOrder(sku: "dry-ok") { id sku } }"#,
                "extensions": { "gap": { "features": ["executionReceipt"] } }
            }),
        )
        .await;
        assert_eq!(st_dry_ok, StatusCode::OK, "raw={raw_dry_ok}");
        assert_eq!(dry_creates.load(Ordering::SeqCst), 1);
        let ver_dry_ok = verify_execution_receipt_json(
            &serde_json::to_string(&b_dry_ok["extensions"]["gap"]["receipt"]).unwrap(),
            &vk2,
            &ReceiptVerifyOptions::default(),
        )
        .expect("dryRun success receipt verifies");
        assert_eq!(
            ver_dry_ok.receipt.credential_subject.decision,
            ReceiptDecision::Allow
        );
        assert!(
            ver_dry_ok
                .receipt
                .credential_subject
                .branches
                .iter()
                .any(|b| b.operation_id == "shop.createOrder")
        );
        assert!(
            !ver_dry_ok
                .receipt
                .credential_subject
                .taint_summary
                .unwrap()
                .side_effect,
            "dryRun mutation must have sideEffect=false: {raw_dry_ok}"
        );
    }

    // spec: REC-003, REC-009, FLOW-012, SEC-021
    #[tokio::test]
    async fn r27_p2_bug2_decide_approval_deny_and_task_poll_exclude_rejected_unexecuted_step() {
        let orders_calls = Arc::new(AtomicUsize::new(0));
        let delete_calls = Arc::new(AtomicUsize::new(0));
        let dir = TempDir::new().unwrap();
        let pol_dir = setup_policies(dir.path(), None);
        let sf = write_r27_server_toml(dir.path(), &pol_dir, "", false);
        let asm = assemble_with_persisted_store(
            &sf,
            &R27ShopAndKbFactory {
                orders_calls: Arc::clone(&orders_calls),
                order_by_input_calls: Arc::new(AtomicUsize::new(0)),
                create_calls: Arc::new(AtomicUsize::new(0)),
                delete_calls: Arc::clone(&delete_calls),
                search_calls: Arc::new(AtomicUsize::new(0)),
                dry_run_cap: false,
            },
            Arc::new(gap_ql::InMemoryPersistedStore::new()),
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

        // 2A. runPipeline pausing at s1 -> decideApproval(DENY) -> gap.task(id)
        let (st_rp, b_rp, raw_rp) = post_graphql(
            &app,
            "key-operator",
            json!({
                "query": r#"mutation {
                    gap {
                        runPipeline(input: {
                            steps: [
                                { id: "s0", gapql: "{ orders { id } }" }
                                { id: "s1", dependsOn: ["s0"], gapql: "mutation { deleteOrder(id: \"ord-1\") { id ok } }" }
                            ]
                        }) { taskId state pendingApproval { id } }
                    }
                }"#
            }),
        )
        .await;
        assert_eq!(st_rp, StatusCode::OK, "raw={raw_rp}");
        assert_eq!(
            b_rp["data"]["gap"]["runPipeline"]["state"],
            "INPUT_REQUIRED"
        );
        assert_eq!(orders_calls.load(Ordering::SeqCst), 1);
        assert_eq!(delete_calls.load(Ordering::SeqCst), 0);
        let tid_rp = b_rp["data"]["gap"]["runPipeline"]["taskId"]
            .as_str()
            .unwrap()
            .to_owned();
        let aid_rp = b_rp["data"]["gap"]["runPipeline"]["pendingApproval"]["id"]
            .as_str()
            .unwrap()
            .to_owned();

        let (st_dec_rp, b_dec_rp, raw_dec_rp) = post_graphql(
            &app,
            "key-admin",
            json!({
                "query": format!(r#"mutation {{ gap {{ decideApproval(taskId: "{tid_rp}", approvalId: "{aid_rp}", decision: DENY, note: "no") {{ id state steps {{ id state }} }} }} }}"#),
                "extensions": { "gap": { "features": ["executionReceipt"] } }
            }),
        )
        .await;
        assert_eq!(st_dec_rp, StatusCode::OK, "raw={raw_dec_rp}");
        assert_eq!(
            b_dec_rp["data"]["gap"]["decideApproval"]["state"],
            "REJECTED"
        );
        assert_eq!(delete_calls.load(Ordering::SeqCst), 0);
        let (st_poll_rp, b_poll_rp, raw_poll_rp) = post_graphql(
            &app,
            "key-readonly",
            json!({
                "query": format!(r#"{{ gap {{ task(id: "{tid_rp}") {{ id state }} }} }}"#),
                "extensions": { "gap": { "features": ["executionReceipt"] } }
            }),
        )
        .await;
        assert_eq!(st_poll_rp, StatusCode::OK, "raw={raw_poll_rp}");

        for (label, resp, raw) in [
            ("decideApproval", &b_dec_rp, &raw_dec_rp),
            ("gap.task", &b_poll_rp, &raw_poll_rp),
        ] {
            let prov = resp["extensions"]["gap"]["provenance"]
                .as_array()
                .expect("provenance");
            assert!(
                prov.iter().any(|p| p["operation"] == "shop.orders")
                    && !prov.iter().any(|p| p["operation"] == "shop.deleteOrder"),
                "{label} provenance must exclude rejected deleteOrder: {raw}"
            );
            let ver = verify_execution_receipt_json(
                &serde_json::to_string(&resp["extensions"]["gap"]["receipt"]).unwrap(),
                &vk,
                &ReceiptVerifyOptions::default(),
            )
            .expect("vc verifies");
            assert!(
                ver.receipt
                    .credential_subject
                    .branches
                    .iter()
                    .any(|b| b.operation_id == "shop.orders")
                    && !ver
                        .receipt
                        .credential_subject
                        .branches
                        .iter()
                        .any(|b| b.operation_id == "shop.deleteOrder"),
                "{label} VC branches must exclude rejected deleteOrder: {raw}"
            );
            assert!(
                !ver.receipt
                    .credential_subject
                    .taint_summary
                    .unwrap()
                    .side_effect,
                "{label} taintSummary.sideEffect must be false: {raw}"
            );
        }

        // 2B. submitTask(DAG) pausing at s1 -> decideApproval(DENY) -> gap.task(id)
        orders_calls.store(0, Ordering::SeqCst);
        let (st_sub, b_sub, raw_sub) = post_graphql(
            &app,
            "key-operator",
            json!({
                "query": r#"mutation {
                    gap {
                        submitTask(input: {
                            strategy: DAG
                            steps: [
                                { id: "s0", gapql: "{ orders { id } }" }
                                { id: "s1", dependsOn: ["s0"], gapql: "mutation { deleteOrder(id: \"ord-1\") { id ok } }" }
                            ]
                        }) { id state }
                    }
                }"#
            }),
        )
        .await;
        assert_eq!(st_sub, StatusCode::OK, "raw={raw_sub}");
        let tid_sub = b_sub["data"]["gap"]["submitTask"]["id"]
            .as_str()
            .unwrap()
            .to_owned();
        let mut aid_sub = String::new();
        for _ in 0..80 {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            let (_, b_t, _) = post_graphql(
                &app,
                "key-readonly",
                json!({
                    "query": format!(r#"{{ gap {{ task(id: "{tid_sub}") {{ state pendingApproval {{ id }} }} }} }}"#)
                }),
            )
            .await;
            if b_t["data"]["gap"]["task"]["state"] == "INPUT_REQUIRED" {
                aid_sub = b_t["data"]["gap"]["task"]["pendingApproval"]["id"]
                    .as_str()
                    .unwrap()
                    .to_owned();
                break;
            }
        }
        assert!(!aid_sub.is_empty(), "submitTask must reach INPUT_REQUIRED");

        let (st_dec_sub, b_dec_sub, raw_dec_sub) = post_graphql(
            &app,
            "key-admin",
            json!({
                "query": format!(r#"mutation {{ gap {{ decideApproval(taskId: "{tid_sub}", approvalId: "{aid_sub}", decision: DENY, note: "no") {{ id state }} }} }}"#),
                "extensions": { "gap": { "features": ["executionReceipt"] } }
            }),
        )
        .await;
        assert_eq!(st_dec_sub, StatusCode::OK, "raw={raw_dec_sub}");
        assert_eq!(
            b_dec_sub["data"]["gap"]["decideApproval"]["state"],
            "REJECTED"
        );
        assert_eq!(delete_calls.load(Ordering::SeqCst), 0);
        let ver_dec_sub = verify_execution_receipt_json(
            &serde_json::to_string(&b_dec_sub["extensions"]["gap"]["receipt"]).unwrap(),
            &vk,
            &ReceiptVerifyOptions::default(),
        )
        .expect("submitTask decideApproval DENY vc verifies");
        assert!(
            ver_dec_sub
                .receipt
                .credential_subject
                .branches
                .iter()
                .any(|b| b.operation_id == "shop.orders")
                && !ver_dec_sub
                    .receipt
                    .credential_subject
                    .branches
                    .iter()
                    .any(|b| b.operation_id == "shop.deleteOrder"),
            "submitTask decideApproval(DENY) VC must exclude rejected deleteOrder: {raw_dec_sub}"
        );
        assert!(
            !ver_dec_sub
                .receipt
                .credential_subject
                .taint_summary
                .unwrap()
                .side_effect
        );
    }

    // spec: FLOW-007, SEC-021, INV-04
    #[tokio::test]
    async fn r27_p2_bug3_submit_task_bound_required_input_object_enforces_step0_cedar() {
        let create_calls = Arc::new(AtomicUsize::new(0));
        let ob_calls = Arc::new(AtomicUsize::new(0));
        let dir = TempDir::new().unwrap();
        let pol_dir = setup_policies(
            dir.path(),
            Some(
                r#"
@id("forbid-order-by-input-r27-bug3")
forbid (
    principal,
    action == Action::"Execute",
    resource == Operation::"shop.orderByInput"
);
"#,
            ),
        );
        let sf = write_r27_server_toml(dir.path(), &pol_dir, "", false);
        let asm = assemble_with_persisted_store(
            &sf,
            &R27ShopAndKbFactory {
                orders_calls: Arc::new(AtomicUsize::new(0)),
                order_by_input_calls: Arc::clone(&ob_calls),
                create_calls: Arc::clone(&create_calls),
                delete_calls: Arc::new(AtomicUsize::new(0)),
                search_calls: Arc::new(AtomicUsize::new(0)),
                dry_run_cap: false,
            },
            Arc::new(gap_ql::InMemoryPersistedStore::new()),
        )
        .await
        .unwrap();
        let app = gap_transport::router(Arc::clone(&asm.app_state));

        // 3A. Bound `InputObject!` with required `id: ID!` -> Step-0 must reject with 403 GAP_FORBIDDEN and 0 calls.
        let (st_bound, b_bound, raw_bound) = post_graphql(
            &app,
            "key-operator",
            json!({
                "query": r#"mutation {
                    gap {
                        submitTask(input: {
                            strategy: DAG
                            steps: [
                                { id: "s0", gapql: "mutation { createOrder(sku: \"s0\") { id } }" }
                                {
                                    id: "s1"
                                    dependsOn: ["s0"]
                                    bindings: [{ fromStep: "s0", path: "/createOrder", toVar: "inp", mode: VALUE }]
                                    gapql: "query($inp: shop_OrderLookupInput!) { orderByInput(input: $inp) { id } }"
                                }
                            ]
                        }) { id state }
                    }
                }"#
            }),
        )
        .await;
        assert_eq!(st_bound, StatusCode::FORBIDDEN, "raw={raw_bound}");
        assert_eq!(b_bound["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN");
        assert_eq!(create_calls.load(Ordering::SeqCst), 0);
        assert_eq!(ob_calls.load(Ordering::SeqCst), 0);

        // 3B. Invalid static variable `{ inp: {} }` (missing required field) -> must fail closed upfront (0 calls).
        let (st_bad, _, raw_bad) = post_graphql(
            &app,
            "key-operator",
            json!({
                "query": r#"mutation {
                    gap {
                        submitTask(input: {
                            strategy: DAG
                            steps: [
                                { id: "s0", gapql: "mutation { createOrder(sku: \"s0\") { id } }" }
                                {
                                    id: "s1"
                                    dependsOn: ["s0"]
                                    variables: { inp: {} }
                                    gapql: "query($inp: shop_OrderLookupInput!) { orderByInput(input: $inp) { id } }"
                                }
                            ]
                        }) { id state }
                    }
                }"#
            }),
        )
        .await;
        assert!(
            st_bad == StatusCode::FORBIDDEN || st_bad == StatusCode::UNPROCESSABLE_ENTITY,
            "expected 403 or 422 on invalid static InputObject! with forbidden op, got {st_bad}: {raw_bad}"
        );
        assert_eq!(create_calls.load(Ordering::SeqCst), 0);
        assert_eq!(ob_calls.load(Ordering::SeqCst), 0);
    }

    // spec: FLOW-007, VEC-008, SEC-021, INV-04
    #[tokio::test]
    async fn r27_p2_bug4_submit_task_operation_step_enforces_embedding_space_step0_and_provenance()
    {
        let create_calls = Arc::new(AtomicUsize::new(0));
        let delete_calls = Arc::new(AtomicUsize::new(0));
        let search_calls = Arc::new(AtomicUsize::new(0));
        let dir = TempDir::new().unwrap();
        let pol_dir = setup_policies(
            dir.path(),
            Some(
                r#"
@id("forbid-secret-space-r27-bug4")
forbid (
    principal,
    action in [Action::"Execute", Action::"Mutate"],
    resource == EmbeddingSpace::"secret-space"
);
"#,
            ),
        );
        let sf = write_r27_server_toml(dir.path(), &pol_dir, "", true);
        let asm = assemble_with_persisted_store(
            &sf,
            &R27ShopAndKbFactory {
                orders_calls: Arc::new(AtomicUsize::new(0)),
                order_by_input_calls: Arc::new(AtomicUsize::new(0)),
                create_calls: Arc::clone(&create_calls),
                delete_calls: Arc::clone(&delete_calls),
                search_calls: Arc::clone(&search_calls),
                dry_run_cap: false,
            },
            Arc::new(gap_ql::InMemoryPersistedStore::new()),
        )
        .await
        .unwrap();
        let app = gap_transport::router(Arc::clone(&asm.app_state));

        // 4A. `Operation` step targeting forbidden `EmbeddingSpace::"secret-space"` -> 403 at Step-0, 0 calls, no provenance.
        let (st_deny, b_deny, raw_deny) = post_graphql(
            &app,
            "key-operator",
            json!({
                "query": r#"mutation {
                    gap {
                        submitTask(input: {
                            strategy: DAG
                            steps: [
                                { id: "s0", gapql: "mutation { createOrder(sku: \"s0\") { id } }" }
                                {
                                    id: "s1"
                                    dependsOn: ["s0"]
                                    operation: "kb.deletePoints"
                                    variables: { input: { space: "secret-space", vector: [1.0, 0.0], topK: 1 } }
                                }
                            ]
                        }) { id state }
                    }
                }"#
            }),
        )
        .await;
        assert_eq!(st_deny, StatusCode::FORBIDDEN, "raw={raw_deny}");
        assert_eq!(b_deny["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN");
        assert!(b_deny["extensions"]["gap"]["provenance"].is_null());
        assert_eq!(create_calls.load(Ordering::SeqCst), 0);
        assert_eq!(delete_calls.load(Ordering::SeqCst), 0);
        assert_eq!(search_calls.load(Ordering::SeqCst), 0);

        // 4B. Positive control with `public-space` executes cleanly.
        let (st_ok, b_ok, raw_ok) = post_graphql(
            &app,
            "key-operator",
            json!({
                "query": r#"mutation {
                    gap {
                        submitTask(input: {
                            strategy: DAG
                            steps: [
                                { id: "s0", gapql: "mutation { createOrder(sku: \"s0\") { id } }" }
                                {
                                    id: "s1"
                                    dependsOn: ["s0"]
                                    operation: "kb.deletePoints"
                                    variables: { input: { space: "public-space", vector: [1.0, 0.0], topK: 1 } }
                                }
                            ]
                        }) { id state }
                    }
                }"#
            }),
        )
        .await;
        assert_eq!(st_ok, StatusCode::OK, "raw={raw_ok}");
        let tid_ok = b_ok["data"]["gap"]["submitTask"]["id"]
            .as_str()
            .unwrap()
            .to_owned();
        let mut settled = Value::Null;
        for _ in 0..80 {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            let (_, b_t, _) = post_graphql(
                &app,
                "key-readonly",
                json!({ "query": format!(r#"{{ gap {{ task(id: "{tid_ok}") {{ state }} }} }}"#) }),
            )
            .await;
            if b_t["data"]["gap"]["task"]["state"] == "COMPLETED" {
                settled = b_t;
                break;
            }
        }
        assert_eq!(settled["data"]["gap"]["task"]["state"], "COMPLETED");
        assert_eq!(create_calls.load(Ordering::SeqCst), 1);
        assert_eq!(delete_calls.load(Ordering::SeqCst), 1);
        assert_eq!(search_calls.load(Ordering::SeqCst), 0);
    }

    // spec: SEC-021, INV-04
    #[tokio::test]
    async fn r27_p2_bug5_nullable_root_operation_discover_permitted_execute_forbidden_zero_calls() {
        let orders_calls = Arc::new(AtomicUsize::new(0));
        let ob_calls = Arc::new(AtomicUsize::new(0));
        let create_calls = Arc::new(AtomicUsize::new(0));
        let dir = TempDir::new().unwrap();
        let pol_dir = setup_policies(
            dir.path(),
            Some(
                r#"
@id("permit-discover-all-r27-bug5")
permit (
    principal,
    action == Action::"Discover",
    resource
) when {
    principal.tenant == resource.tenant
};
@id("forbid-order-by-input-r27-bug5")
forbid (
    principal,
    action == Action::"Execute",
    resource == Operation::"shop.orderByInput"
);
"#,
            ),
        );
        let sf = write_r27_server_toml(dir.path(), &pol_dir, "", false);
        let asm = assemble_with_persisted_store(
            &sf,
            &R27ShopAndKbFactory {
                orders_calls: Arc::clone(&orders_calls),
                order_by_input_calls: Arc::clone(&ob_calls),
                create_calls: Arc::clone(&create_calls),
                delete_calls: Arc::new(AtomicUsize::new(0)),
                search_calls: Arc::new(AtomicUsize::new(0)),
                dry_run_cap: false,
            },
            Arc::new(gap_ql::InMemoryPersistedStore::new()),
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

        // 5A. StandardQuery sole nullable forbidden root Operation -> 0 upstream calls, null + GAP_FORBIDDEN.
        let (st_sole, b_sole, raw_sole) = post_graphql(
            &app,
            "key-operator",
            json!({
                "query": r#"{ orderByInput(input: { id: "ord-1" }) { id sku } }"#,
                "extensions": { "gap": { "features": ["executionReceipt"] } }
            }),
        )
        .await;
        assert_eq!(st_sole, StatusCode::OK, "raw={raw_sole}");
        assert_eq!(
            ob_calls.load(Ordering::SeqCst),
            0,
            "forbidden nullable root Operation MUST make 0 upstream calls: {raw_sole}"
        );
        assert!(b_sole["data"]["orderByInput"].is_null());
        assert_eq!(b_sole["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN");
        assert_eq!(b_sole["extensions"]["gap"]["cost"]["actual"], 0);
        let ver_sole = verify_execution_receipt_json(
            &serde_json::to_string(&b_sole["extensions"]["gap"]["receipt"]).unwrap(),
            &vk,
            &ReceiptVerifyOptions::default(),
        )
        .expect("sole denied query receipt verifies");
        assert_eq!(
            ver_sole.receipt.credential_subject.decision,
            ReceiptDecision::Deny
        );
        assert!(
            !ver_sole
                .receipt
                .credential_subject
                .branches
                .iter()
                .any(|b| b.operation_id == "shop.orderByInput")
        );

        // 5B. StandardQuery mixed allowed `orders` + forbidden nullable `orderByInput` -> orders=1, ob_calls=0.
        let (st_mix, b_mix, raw_mix) = post_graphql(
            &app,
            "key-operator",
            json!({ "query": r#"{ orders { id } orderByInput(input: { id: "ord-1" }) { id } }"# }),
        )
        .await;
        assert_eq!(st_mix, StatusCode::OK, "raw={raw_mix}");
        assert_eq!(orders_calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            ob_calls.load(Ordering::SeqCst),
            0,
            "mixed query must NOT call forbidden orderByInput: {raw_mix}"
        );
        assert_eq!(b_mix["data"]["orders"][0]["id"], "ord-1");
        assert!(b_mix["data"]["orderByInput"].is_null());
        assert_eq!(b_mix["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN");
        assert_eq!(b_mix["extensions"]["gap"]["partial"], true);

        // 5C. submitTask(SINGLE) mixed `orders` + forbidden nullable `orderByInput` -> orders=2, ob_calls=0.
        let (st_sub_s, b_sub_s, raw_sub_s) = post_graphql(
            &app,
            "key-operator",
            json!({
                "query": r#"mutation {
                    gap {
                        submitTask(input: {
                            strategy: SINGLE
                            steps: [{ id: "s0", gapql: "{ orders { id } orderByInput(input: { id: \"ord-1\" }) { id } }" }]
                        }) { id state steps { id state } }
                    }
                }"#,
                "extensions": { "gap": { "features": ["executionReceipt"] } }
            }),
        )
        .await;
        assert_eq!(st_sub_s, StatusCode::OK, "raw={raw_sub_s}");
        assert_eq!(orders_calls.load(Ordering::SeqCst), 2);
        assert_eq!(
            ob_calls.load(Ordering::SeqCst),
            0,
            "submitTask SINGLE mixed must NOT call forbidden orderByInput: {raw_sub_s}"
        );
        assert_eq!(b_sub_s["data"]["gap"]["submitTask"]["state"], "COMPLETED");
        let ver_sub_s = verify_execution_receipt_json(
            &serde_json::to_string(&b_sub_s["extensions"]["gap"]["receipt"]).unwrap(),
            &vk,
            &ReceiptVerifyOptions::default(),
        )
        .expect("submitTask SINGLE receipt verifies");
        assert!(
            ver_sub_s
                .receipt
                .credential_subject
                .branches
                .iter()
                .any(|b| b.operation_id == "shop.orders")
                && !ver_sub_s
                    .receipt
                    .credential_subject
                    .branches
                    .iter()
                    .any(|b| b.operation_id == "shop.orderByInput")
        );

        // 5D. submitTask(DAG) with s0: createOrder + s1: sole forbidden nullable `orderByInput` -> Step-0 403, 0 calls.
        let (st_sub_d, b_sub_d, raw_sub_d) = post_graphql(
            &app,
            "key-operator",
            json!({
                "query": r#"mutation {
                    gap {
                        submitTask(input: {
                            strategy: DAG
                            steps: [
                                { id: "s0", gapql: "mutation { createOrder(sku: \"s0\") { id } }" }
                                { id: "s1", dependsOn: ["s0"], gapql: "{ orderByInput(input: { id: \"ord-1\" }) { id } }" }
                            ]
                        }) { id state }
                    }
                }"#
            }),
        )
        .await;
        assert_eq!(st_sub_d, StatusCode::FORBIDDEN, "raw={raw_sub_d}");
        assert_eq!(b_sub_d["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN");
        assert_eq!(create_calls.load(Ordering::SeqCst), 0);
        assert_eq!(ob_calls.load(Ordering::SeqCst), 0);
    }

    struct R27FastPathOracleFactory {
        orders_calls: Arc<AtomicUsize>,
        secret_calls: Arc<AtomicUsize>,
        secret_search_calls: Arc<AtomicUsize>,
        mixed_search_calls: Arc<AtomicUsize>,
    }

    impl BranchFactory for R27FastPathOracleFactory {
        fn build_branch<'a>(
            &'a self,
            _server: &'a ServerFile,
            _branch_index: usize,
            branch: &'a gap_core::config::BranchSpec,
            _branch_uid: BranchUid,
        ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
            let bid = branch.id.as_str().to_owned();
            let orders_calls = Arc::clone(&self.orders_calls);
            let secret_calls = Arc::clone(&self.secret_calls);
            let secret_search_calls = Arc::clone(&self.secret_search_calls);
            let mixed_search_calls = Arc::clone(&self.mixed_search_calls);
            Box::pin(async move {
                if bid == "vault" {
                    let sdl = r#"
type SecretBox { secretVal: String! }
type SecretVault { vaultCode: String! }
type Query {
    secretOp: SecretBox @cost(weight: 1)
}
"#;
                    let desc = ConnectorDescription {
                        connector_id: bid.clone(),
                        connector_version: "1.0.0".to_owned(),
                        ngc_version: "gap/0.1".to_owned(),
                        protocol: ProtoProtocol::Grpc as i32,
                        spec_hash: "f1".repeat(32),
                        capabilities: Some(Capabilities::default()),
                        limits: Some(Limits {
                            max_batch_size: 64,
                            max_in_flight: 64,
                            max_page_size: 100,
                            default_timeout_ms: 10_000,
                            max_response_bytes: 1_048_576,
                        }),
                        schema_sdl: sdl.to_owned(),
                        operations: vec![OperationDescriptor {
                            name: "secretOp".to_owned(),
                            kind: OpKind::Query as i32,
                            description: "secretOp".to_owned(),
                            side_effect_hint: SideEffectHint::SeNone as i32,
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
                            secret_calls.fetch_add(1, Ordering::SeqCst);
                            Ok(Box::pin(stream::iter(vec![
                                Ok(QueryResponse {
                                    chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                        foreach_index: 0,
                                        rows: vec![json_map_to_prost_struct(
                                            json!({ "secretVal": "top-secret" })
                                                .as_object()
                                                .unwrap(),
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
type Order { id: ID! sku: String! }
type SecretBox { secretVal: String! }
type SecretVault { vaultCode: String! }
union SecretUnion = SecretBox | SecretVault
union MixedUnion = Order | SecretBox
type Query {
    orders: [Order!]! @cost(weight: 1)
    secretSearch: [SecretUnion!]! @cost(weight: 1)
    mixedSearch: [MixedUnion!]! @cost(weight: 1)
}
"#;
                    let desc = ConnectorDescription {
                        connector_id: bid.clone(),
                        connector_version: "1.0.0".to_owned(),
                        ngc_version: "gap/0.1".to_owned(),
                        protocol: ProtoProtocol::Grpc as i32,
                        spec_hash: "f2".repeat(32),
                        capabilities: Some(Capabilities::default()),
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
                                cost_weight: 1,
                                ..OperationDescriptor::default()
                            },
                            OperationDescriptor {
                                name: "secretSearch".to_owned(),
                                kind: OpKind::Query as i32,
                                description: "secretSearch".to_owned(),
                                side_effect_hint: SideEffectHint::SeNone as i32,
                                cost_weight: 1,
                                ..OperationDescriptor::default()
                            },
                            OperationDescriptor {
                                name: "mixedSearch".to_owned(),
                                kind: OpKind::Query as i32,
                                description: "mixedSearch".to_owned(),
                                side_effect_hint: SideEffectHint::SeNone as i32,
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
                            let row = if req.operation.ends_with("secretSearch") {
                                secret_search_calls.fetch_add(1, Ordering::SeqCst);
                                json!({ "__typename": "shop_SecretBox", "secretVal": "leak" })
                            } else if req.operation.ends_with("mixedSearch") {
                                mixed_search_calls.fetch_add(1, Ordering::SeqCst);
                                json!({ "__typename": "shop_Order", "id": "ord-mix-1", "sku": "sku-mix" })
                            } else {
                                orders_calls.fetch_add(1, Ordering::SeqCst);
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
                }
            })
        }
    }

    // spec: GQL-062, SEC-023
    #[tokio::test]
    async fn r27_fast_path_multi_op_and_union_visibility_match_projected_schema_anti_oracle() {
        let orders_calls = Arc::new(AtomicUsize::new(0));
        let secret_calls = Arc::new(AtomicUsize::new(0));
        let secret_search_calls = Arc::new(AtomicUsize::new(0));
        let mixed_search_calls = Arc::new(AtomicUsize::new(0));

        let dir = TempDir::new().unwrap();
        let pol_dir = setup_policies(
            dir.path(),
            Some(
                r#"
@id("forbid-vault-discover-r27")
forbid (
    principal,
    action == Action::"Discover",
    resource in Branch::"vault"
);
@id("forbid-vault-execute-r27")
forbid (
    principal,
    action == Action::"Execute",
    resource in Branch::"vault"
);
@id("forbid-secret-box-discover-r27")
forbid (
    principal,
    action == Action::"Discover",
    resource == Operation::"shop_SecretBox.secretVal"
);
@id("forbid-secret-box-execute-r27")
forbid (
    principal,
    action == Action::"Execute",
    resource == Operation::"shop_SecretBox.secretVal"
);
@id("forbid-secret-vault-discover-r27")
forbid (
    principal,
    action == Action::"Discover",
    resource == Operation::"shop_SecretVault.vaultCode"
);
@id("forbid-secret-vault-execute-r27")
forbid (
    principal,
    action == Action::"Execute",
    resource == Operation::"shop_SecretVault.vaultCode"
);
"#,
            ),
        );
        let openapi_path = dir.path().join("shop.openapi.json");
        fs::write(
            &openapi_path,
            serde_json::to_vec(&json!({
                "openapi": "3.0.3",
                "info": { "title": "R27 FastPath", "version": "1.0.0" },
                "paths": {}
            }))
            .unwrap(),
        )
        .unwrap();
        let sqlite_path = dir.path().join("state/gap.db");
        let hash_op = hex_encode(&blake3_hash(b"key-operator"));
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
[[branches]]
id = "vault"
protocol = "openapi"
trust = "T0"
[branches.openapi]
spec = "shop.openapi.json"
base_url = "https://vault.mock.local"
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

        let asm = assemble_with_persisted_store(
            &sf,
            &R27FastPathOracleFactory {
                orders_calls: Arc::clone(&orders_calls),
                secret_calls: Arc::clone(&secret_calls),
                secret_search_calls: Arc::clone(&secret_search_calls),
                mixed_search_calls: Arc::clone(&mixed_search_calls),
            },
            Arc::new(gap_ql::InMemoryPersistedStore::new()),
        )
        .await
        .unwrap();
        let app = gap_transport::router(Arc::clone(&asm.app_state));

        // 1. Multi-operation hidden op vs non-existent op with `operationName: "Op1"` -> identical 403 GAP_FORBIDDEN.
        let (st_hidden_op, b_hidden_op, raw_hidden_op) = post_graphql(
            &app,
            "key-operator",
            json!({
                "query": "query Op1 { orders { id } } query Op2 { secretOp { secretVal } }",
                "operationName": "Op1"
            }),
        )
        .await;
        let (st_no_op, b_no_op, raw_no_op) = post_graphql(
            &app,
            "key-operator",
            json!({
                "query": "query Op1 { orders { id } } query Op2 { noSuchOp { x } }",
                "operationName": "Op1"
            }),
        )
        .await;
        assert_eq!(st_hidden_op, StatusCode::FORBIDDEN, "raw={raw_hidden_op}");
        assert_eq!(st_no_op, StatusCode::FORBIDDEN, "raw={raw_no_op}");
        assert_eq!(
            b_hidden_op["errors"][0]["extensions"]["code"],
            "GAP_FORBIDDEN"
        );
        assert_eq!(b_no_op["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN");
        assert_eq!(
            b_hidden_op["errors"][0]["message"],
            b_no_op["errors"][0]["message"]
        );
        assert_eq!(orders_calls.load(Ordering::SeqCst), 0);
        assert_eq!(secret_calls.load(Ordering::SeqCst), 0);

        // 2. Multi-operation fragment referencing hidden type vs non-existent type on hidden op -> identical 422 shape, no hidden suggestions.
        let (st_hidden_frag, b_hidden_frag, raw_hidden_frag) = post_graphql(
            &app,
            "key-operator",
            json!({
                "query": "query Op1 { orders { id } } query Op2 { mixedSearch { ...SecretFrag } } fragment SecretFrag on shop_SecretBox { secretVal }",
                "operationName": "Op1"
            }),
        )
        .await;
        let (st_no_frag, b_no_frag, raw_no_frag) = post_graphql(
            &app,
            "key-operator",
            json!({
                "query": "query Op1 { orders { id } } query Op2 { mixedSearch { ...NoSuchFrag } } fragment NoSuchFrag on NoSuchBox { noSuchVal }",
                "operationName": "Op1"
            }),
        )
        .await;
        assert_eq!(
            st_hidden_frag,
            StatusCode::UNPROCESSABLE_ENTITY,
            "raw={raw_hidden_frag}"
        );
        assert_eq!(st_hidden_frag, st_no_frag, "raw_no_frag={raw_no_frag}");
        assert_eq!(
            b_hidden_frag["errors"].as_array().map(Vec::len),
            b_no_frag["errors"].as_array().map(Vec::len),
            "error count must match non-existent type probe: hidden={raw_hidden_frag} no={raw_no_frag}"
        );
        assert!(
            !raw_hidden_frag.contains("didYouMean")
                && !raw_hidden_frag.contains("SecretVault")
                && !raw_hidden_frag.contains("secretVal"),
            "error must not leak hidden union member or field suggestions: {raw_hidden_frag}"
        );
        assert_eq!(
            b_hidden_frag["errors"][0]["extensions"]["code"],
            b_no_frag["errors"][0]["extensions"]["code"]
        );

        // 3. Hidden-all-members `Union` (`SecretUnion = shop_SecretBox | shop_SecretVault`) must match `project_visible_schema`
        //    (same 403 GAP_FORBIDDEN as a non-existent root query field, and 0 upstream calls).
        let (st_secret_u, b_secret_u, raw_secret_u) = post_graphql(
            &app,
            "key-operator",
            json!({ "query": "query { secretSearch { __typename } }" }),
        )
        .await;
        let (st_nonexistent_u, b_nonexistent_u, raw_nonexistent_u) = post_graphql(
            &app,
            "key-operator",
            json!({ "query": "query { noSuchSearch { __typename } }" }),
        )
        .await;
        assert_eq!(st_secret_u, StatusCode::FORBIDDEN, "raw={raw_secret_u}");
        assert_eq!(
            st_nonexistent_u,
            StatusCode::FORBIDDEN,
            "raw={raw_nonexistent_u}"
        );
        assert_eq!(
            b_secret_u["errors"][0]["extensions"]["code"],
            "GAP_FORBIDDEN"
        );
        assert_eq!(
            b_nonexistent_u["errors"][0]["extensions"]["code"],
            "GAP_FORBIDDEN"
        );
        assert_eq!(
            b_secret_u["errors"][0]["message"],
            b_nonexistent_u["errors"][0]["message"]
        );
        assert_eq!(secret_search_calls.load(Ordering::SeqCst), 0);

        // 4. Multi-operation visible-only fast-path and mixed union visible member both succeed cleanly.
        let (st_vis_multi, b_vis_multi, raw_vis_multi) = post_graphql(
            &app,
            "key-operator",
            json!({
                "query": "query Op1 { orders { id } } query Op2 { orders { sku } }",
                "operationName": "Op1"
            }),
        )
        .await;
        assert_eq!(st_vis_multi, StatusCode::OK, "raw={raw_vis_multi}");
        assert_eq!(b_vis_multi["data"]["orders"][0]["id"], "ord-1");
        assert_eq!(orders_calls.load(Ordering::SeqCst), 1);

        let (st_mix_vis, b_mix_vis, raw_mix_vis) = post_graphql(
            &app,
            "key-operator",
            json!({
                "query": "query { mixedSearch { __typename ... on shop_Order { id } } }"
            }),
        )
        .await;
        assert_eq!(st_mix_vis, StatusCode::OK, "raw={raw_mix_vis}");
        assert_eq!(b_mix_vis["data"]["mixedSearch"][0]["id"], "ord-mix-1");
        assert_eq!(mixed_search_calls.load(Ordering::SeqCst), 1);
    }
}

mod r28_p2 {
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use axum::Router;
    use axum::body::Body;
    use axum::http::header::{AUTHORIZATION, CONTENT_TYPE};
    use axum::http::{Request, StatusCode};
    use futures_util::stream;
    use gap_core::ids::BranchUid;
    use gap_core::traits::BoxFuture;
    use gap_ngc_sdk::error::json_map_to_prost_struct;
    use gap_ngc_sdk::mock::MockConnector;
    use gap_proto::ngc::v1::{
        Capabilities, Complete, ConnectorDescription, DescribeResponse, Limits, OpKind,
        OperationDescriptor, Protocol as ProtoProtocol, QueryResponse, RowSetChunk, SideEffectHint,
        query_response,
    };
    use gap_sec::crypto::{blake3_hash, hex_encode};
    use gap_server::assemble::{
        BranchBuildError, BranchFactory, BranchRuntime, ServerFile, assemble_with_persisted_store,
        wrap_connector,
    };
    use serde_json::{Value, json};
    use tempfile::TempDir;
    use tower::ServiceExt as _;

    fn repo_root() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .canonicalize()
            .expect("canonical repo root")
    }

    fn setup_policies(dir: &Path, extra_cedar: Option<&str>) -> PathBuf {
        let dst = dir.join("policies");
        fs::create_dir_all(&dst).unwrap();
        let src = repo_root().join("policies");
        fs::copy(
            src.join("schema.cedarschema"),
            dst.join("schema.cedarschema"),
        )
        .unwrap();
        fs::copy(src.join("default.cedar"), dst.join("01_default.cedar")).unwrap();
        if let Some(extra) = extra_cedar {
            fs::write(dst.join("02_extra.cedar"), extra).unwrap();
        }
        dst
    }

    async fn post_graphql(app: &Router, token: &str, body: Value) -> (StatusCode, Value, String) {
        let req = Request::builder()
            .method("POST")
            .uri("/graphql")
            .header(CONTENT_TYPE, "application/json")
            .header(AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::from(serde_json::to_vec(&body).unwrap()))
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), 4 * 1024 * 1024)
            .await
            .unwrap();
        let raw = String::from_utf8_lossy(&bytes).into_owned();
        let parsed: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, parsed, raw)
    }

    struct R28ShopFactory {
        orders_calls: Arc<AtomicUsize>,
        order_calls: Arc<AtomicUsize>,
        ping_calls: Arc<AtomicUsize>,
        vault_calls: Arc<AtomicUsize>,
    }

    impl BranchFactory for R28ShopFactory {
        fn build_branch<'a>(
            &'a self,
            _server: &'a ServerFile,
            _branch_index: usize,
            branch: &'a gap_core::config::BranchSpec,
            _branch_uid: BranchUid,
        ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
            let bid = branch.id.as_str().to_owned();
            let orders_calls = Arc::clone(&self.orders_calls);
            let order_calls = Arc::clone(&self.order_calls);
            let ping_calls = Arc::clone(&self.ping_calls);
            let vault_calls = Arc::clone(&self.vault_calls);
            Box::pin(async move {
                let sdl = r#"
type Order { id: ID! sku: String! }
type SecretVault { id: ID! vaultCode: String! }
type Query {
    orders: [Order!]! @cost(weight: 1)
    order(id: ID!): Order @cost(weight: 1)
    ping(label: String): String! @cost(weight: 1)
    secretVault(token: String): SecretVault @cost(weight: 1)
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
                    spec_hash: "a8".repeat(32),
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
                        mk_q("orders"),
                        mk_q("order"),
                        mk_q("ping"),
                        mk_q("secretVault"),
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
                        if req.operation.ends_with("secretVault") {
                            vault_calls.fetch_add(1, Ordering::SeqCst);
                            let row = json!({ "id": "v-1", "vaultCode": "TOP-SECRET" });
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
                        if req.operation.ends_with("ping") {
                            ping_calls.fetch_add(1, Ordering::SeqCst);
                            let row = json!({ "value": "pong-r28" });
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
                        if req.operation.ends_with("order") && !req.foreach.is_empty() {
                            order_calls.fetch_add(1, Ordering::SeqCst);
                            let mut chunks = Vec::new();
                            for (idx, item) in req.foreach.iter().enumerate() {
                                let id = item
                                    .values
                                    .as_ref()
                                    .and_then(|s| s.fields.get("id"))
                                    .and_then(|v| match &v.kind {
                                        Some(prost_types::value::Kind::StringValue(s)) => {
                                            Some(s.clone())
                                        }
                                        _ => None,
                                    })
                                    .unwrap_or_else(|| "ord-101".to_owned());
                                let row = json!({ "id": id, "sku": "sku-alpha" });
                                chunks.push(Ok(QueryResponse {
                                    chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                        foreach_index: u32::try_from(idx).unwrap_or(0),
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
                            return Ok(Box::pin(stream::iter(chunks)));
                        }
                        if req.operation.ends_with("order") {
                            order_calls.fetch_add(1, Ordering::SeqCst);
                            let row = json!({ "id": "ord-101", "sku": "sku-alpha" });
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
                        orders_calls.fetch_add(1, Ordering::SeqCst);
                        let row = json!({ "id": "ord-101", "sku": "sku-alpha" });
                        Ok(Box::pin(stream::iter(vec![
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
                        ])))
                    });
                wrap_connector(&branch.id, conn).await
            })
        }
    }

    fn write_r28_toml(dir: &Path, pol_dir: &Path, extra_keys: &str) -> ServerFile {
        let openapi_path = dir.join("shop.openapi.json");
        fs::write(
            &openapi_path,
            serde_json::to_vec(&json!({
                "openapi": "3.0.3",
                "info": { "title": "R28 P2", "version": "1.0.0" },
                "paths": {}
            }))
            .unwrap(),
        )
        .unwrap();
        let sqlite_path = dir.join("state/gap.db");
        let hash_op = hex_encode(&blake3_hash(b"key-operator"));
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
scopes = ["read:all", "mutate:run", "tasks:submit"]
{extra_keys}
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
        let toml_path = dir.join("gap.toml");
        fs::write(&toml_path, toml).unwrap();
        ServerFile::load(&toml_path).unwrap()
    }

    // spec: GQL-062, TM-10, SEC-021
    #[tokio::test]
    async fn r28_p2_bug1_submit_task_hidden_type_and_operation_oracle_returns_403() {
        let orders_calls = Arc::new(AtomicUsize::new(0));
        let vault_calls = Arc::new(AtomicUsize::new(0));
        let dir = TempDir::new().unwrap();
        let pol_dir = setup_policies(
            dir.path(),
            Some(
                r#"
@id("forbid-secret-vault-r28")
forbid (
    principal == Principal::"operator",
    action in [Action::"Discover", Action::"Execute"],
    resource == Operation::"shop.secretVault"
);
@id("forbid-secret-vault-el-r28")
forbid (
    principal == Principal::"operator",
    action in [Action::"Discover", Action::"Execute"],
    resource == Element::"shop_SecretVault"
);
"#,
            ),
        );
        let hash_adm = hex_encode(&blake3_hash(b"key-admin-vis"));
        let sf = write_r28_toml(
            dir.path(),
            &pol_dir,
            &format!(
                r#"
[[api_keys]]
id = "admin-vis"
key_hash = "{hash_adm}"
tenant = "acme"
scopes = ["read:all", "mutate:run", "tasks:submit"]
"#
            ),
        );
        let asm = assemble_with_persisted_store(
            &sf,
            &R28ShopFactory {
                orders_calls: Arc::clone(&orders_calls),
                order_calls: Arc::new(AtomicUsize::new(0)),
                ping_calls: Arc::new(AtomicUsize::new(0)),
                vault_calls: Arc::clone(&vault_calls),
            },
            Arc::new(gap_ql::InMemoryPersistedStore::new()),
        )
        .await
        .unwrap();
        let app = gap_transport::router(Arc::clone(&asm.app_state));

        // 1. Unknown field on hidden operation/type -> 403 GAP_FORBIDDEN ("access denied"), no leak.
        let (st_field, b_field, raw_field) = post_graphql(
            &app,
            "key-operator",
            json!({
                "query": r#"mutation { gap { submitTask(input: { strategy: SINGLE, steps: [{ id: "s0", gapql: "{ secretVault { nonExistentTypo } }" }] }) { id state } } }"#
            }),
        )
        .await;
        assert_eq!(st_field, StatusCode::FORBIDDEN, "raw={raw_field}");
        assert_eq!(
            b_field["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN",
            "raw={raw_field}"
        );
        assert_eq!(
            b_field["errors"][0]["message"], "access denied",
            "raw={raw_field}"
        );
        assert!(
            !raw_field.contains("SecretVault")
                && !raw_field.contains("secretVault")
                && !raw_field.contains("suggestion"),
            "must not leak hidden type/field/suggestion: {raw_field}"
        );

        // 2. Bad argument on hidden operation -> 403 GAP_FORBIDDEN ("access denied"), no leak.
        let (st_arg, b_arg, raw_arg) = post_graphql(
            &app,
            "key-operator",
            json!({
                "query": r#"mutation { gap { submitTask(input: { strategy: SINGLE, steps: [{ id: "s0", gapql: "{ secretVault(badArg: 1) { id } }" }] }) { id state } } }"#
            }),
        )
        .await;
        assert_eq!(st_arg, StatusCode::FORBIDDEN, "raw={raw_arg}");
        assert_eq!(
            b_arg["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN",
            "raw={raw_arg}"
        );
        assert_eq!(
            b_arg["errors"][0]["message"], "access denied",
            "raw={raw_arg}"
        );
        assert!(
            !raw_arg.contains("Query.secretVault") && !raw_arg.contains("secretVault"),
            "must not leak hidden operation name: {raw_arg}"
        );

        // 3. Multi-operation and fragment targeting hidden operation -> 403 GAP_FORBIDDEN.
        let (st_multi, b_multi, raw_multi) = post_graphql(
            &app,
            "key-operator",
            json!({
                "query": r#"mutation { gap { submitTask(input: { strategy: SINGLE, steps: [{ id: "s0", gapql: "query OpA { orders { id } } query OpB { secretVault { id } }" }] }) { id state } } }"#
            }),
        )
        .await;
        assert_eq!(st_multi, StatusCode::FORBIDDEN, "raw={raw_multi}");
        assert_eq!(b_multi["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN");

        let (st_frag, b_frag, raw_frag) = post_graphql(
            &app,
            "key-operator",
            json!({
                "query": r#"mutation { gap { submitTask(input: { strategy: SINGLE, steps: [{ id: "s0", gapql: "fragment F on Query { secretVault { id } } query { ...F }" }] }) { id state } } }"#
            }),
        )
        .await;
        assert_eq!(st_frag, StatusCode::FORBIDDEN, "raw={raw_frag}");
        assert_eq!(b_frag["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN");

        // 4. Visible operation/type with no hidden fields preserves 422 GAP_UNKNOWN_FIELD.
        let (st_vis, b_vis, raw_vis) = post_graphql(
            &app,
            "key-admin-vis",
            json!({
                "query": r#"mutation { gap { submitTask(input: { strategy: SINGLE, steps: [{ id: "s0", gapql: "{ orders { nonExistentTypo } }" }] }) { id state } } }"#
            }),
        )
        .await;
        assert_eq!(st_vis, StatusCode::UNPROCESSABLE_ENTITY, "raw={raw_vis}");
        assert_eq!(
            b_vis["errors"][0]["extensions"]["code"],
            "GAP_UNKNOWN_FIELD"
        );
        assert_eq!(orders_calls.load(Ordering::SeqCst), 0);
        assert_eq!(vault_calls.load(Ordering::SeqCst), 0);
    }

    // spec: FLOW-007, SEC-021, GQL-060
    #[tokio::test]
    async fn r28_p2_bug2_submit_task_foreach_item_succeeds_for_execute_without_discover_principal()
    {
        let orders_calls = Arc::new(AtomicUsize::new(0));
        let order_calls = Arc::new(AtomicUsize::new(0));
        let dir = TempDir::new().unwrap();
        let pol_dir = setup_policies(
            dir.path(),
            Some(
                r#"
@id("permit-exec-only-shop-r28")
permit (
    principal == Principal::"exec-only",
    action == Action::"Execute",
    resource in Branch::"shop"
);
@id("forbid-exec-only-discover-shop-r28")
forbid (
    principal == Principal::"exec-only",
    action == Action::"Discover",
    resource in Branch::"shop"
);
@id("permit-discover-only-shop-r28")
permit (
    principal == Principal::"discover-only",
    action == Action::"Discover",
    resource in Branch::"shop"
);
@id("forbid-discover-only-exec-shop-r28")
forbid (
    principal == Principal::"discover-only",
    action == Action::"Execute",
    resource in Branch::"shop"
);
"#,
            ),
        );
        let hash_exec = hex_encode(&blake3_hash(b"key-exec-only"));
        let hash_disc = hex_encode(&blake3_hash(b"key-discover-only"));
        let sf = write_r28_toml(
            dir.path(),
            &pol_dir,
            &format!(
                r#"
[[api_keys]]
id = "exec-only"
key_hash = "{hash_exec}"
tenant = "acme"
scopes = ["read:all", "mutate:run", "tasks:submit"]
[[api_keys]]
id = "discover-only"
key_hash = "{hash_disc}"
tenant = "acme"
scopes = ["read:all", "mutate:run", "tasks:submit"]
"#
            ),
        );
        let asm = assemble_with_persisted_store(
            &sf,
            &R28ShopFactory {
                orders_calls: Arc::clone(&orders_calls),
                order_calls: Arc::clone(&order_calls),
                ping_calls: Arc::new(AtomicUsize::new(0)),
                vault_calls: Arc::new(AtomicUsize::new(0)),
            },
            Arc::new(gap_ql::InMemoryPersistedStore::new()),
        )
        .await
        .unwrap();
        let app = gap_transport::router(Arc::clone(&asm.app_state));

        // 1. Negative control: Discover-only (Execute forbidden) must fail closed at Step-0 with 403.
        let (st_deny, b_deny, raw_deny) = post_graphql(
            &app,
            "key-discover-only",
            json!({
                "query": r#"mutation {
                    gap {
                        submitTask(input: {
                            strategy: DAG
                            steps: [
                                { id: "s0", gapql: "{ orders { id } }" }
                                {
                                    id: "s1"
                                    dependsOn: ["s0"]
                                    bindings: [{ fromStep: "s0", path: "/orders/[*]/id", toVar: "id", mode: FOREACH_ITEM }]
                                    gapql: "query($id: ID!) { order(id: $id) { id sku } }"
                                }
                            ]
                        }) { id state }
                    }
                }"#
            }),
        )
        .await;
        assert_eq!(st_deny, StatusCode::FORBIDDEN, "raw={raw_deny}");
        assert_eq!(b_deny["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN");
        assert_eq!(orders_calls.load(Ordering::SeqCst), 0);
        assert_eq!(order_calls.load(Ordering::SeqCst), 0);

        // 2. Execute-without-Discover principal succeeds in submitTask DAG FOREACH_ITEM, matching gap.pipeline.
        let (st_sub, b_sub, raw_sub) = post_graphql(
            &app,
            "key-exec-only",
            json!({
                "query": r#"mutation {
                    gap {
                        submitTask(input: {
                            strategy: DAG
                            steps: [
                                { id: "s0", gapql: "{ orders { id } }" }
                                {
                                    id: "s1"
                                    dependsOn: ["s0"]
                                    bindings: [{ fromStep: "s0", path: "/orders/[*]/id", toVar: "id", mode: FOREACH_ITEM }]
                                    gapql: "query($id: ID!) { order(id: $id) { id sku } }"
                                }
                            ]
                        }) { id state }
                    }
                }"#
            }),
        )
        .await;
        assert_eq!(st_sub, StatusCode::OK, "raw={raw_sub}");
        let tid = b_sub["data"]["gap"]["submitTask"]["id"]
            .as_str()
            .unwrap_or_else(|| panic!("expected task id in {raw_sub}"))
            .to_owned();

        let mut settled = Value::Null;
        for _ in 0..80 {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            let (_, b_t, _) = post_graphql(
                &app,
                "key-operator",
                json!({
                    "query": format!(r#"{{ gap {{ task(id: "{tid}") {{ id state error {{ code message }} steps {{ id state result error {{ code message }} }} }} }} }}"#)
                }),
            )
            .await;
            let st_str = b_t["data"]["gap"]["task"]["state"].as_str().unwrap_or("");
            if matches!(st_str, "COMPLETED" | "FAILED" | "CANCELED") {
                settled = b_t;
                break;
            }
        }
        assert_eq!(
            settled["data"]["gap"]["task"]["state"], "COMPLETED",
            "Execute-without-Discover FOREACH_ITEM must complete cleanly: {settled}"
        );
        assert_eq!(
            settled["data"]["gap"]["task"]["steps"][1]["state"],
            "COMPLETED"
        );
        assert_eq!(
            settled["data"]["gap"]["task"]["steps"][1]["result"][0]["order"]["sku"],
            "sku-alpha"
        );
        assert_eq!(orders_calls.load(Ordering::SeqCst), 1);
        assert_eq!(order_calls.load(Ordering::SeqCst), 1);
    }

    // spec: FLOW-003, SEC-021
    #[tokio::test]
    async fn r28_p2_bug3_submit_task_rejects_bare_composite_operation_upfront_matching_pipeline() {
        let orders_calls = Arc::new(AtomicUsize::new(0));
        let order_calls = Arc::new(AtomicUsize::new(0));
        let ping_calls = Arc::new(AtomicUsize::new(0));
        let vault_calls = Arc::new(AtomicUsize::new(0));
        let dir = TempDir::new().unwrap();
        let pol_dir = setup_policies(
            dir.path(),
            Some(
                r#"
@id("forbid-secret-vault-op-r28")
forbid (
    principal == Principal::"operator",
    action in [Action::"Discover", Action::"Execute"],
    resource == Operation::"shop.secretVault"
);
"#,
            ),
        );
        let sf = write_r28_toml(dir.path(), &pol_dir, "");
        let asm = assemble_with_persisted_store(
            &sf,
            &R28ShopFactory {
                orders_calls: Arc::clone(&orders_calls),
                order_calls: Arc::clone(&order_calls),
                ping_calls: Arc::clone(&ping_calls),
                vault_calls: Arc::clone(&vault_calls),
            },
            Arc::new(gap_ql::InMemoryPersistedStore::new()),
        )
        .await
        .unwrap();
        let app = gap_transport::router(Arc::clone(&asm.app_state));

        // 1. Bare composite list operation (`shop.orders` returning `[Order!]!`) -> 422 GAP_VALIDATION_ERROR upfront, 0 calls.
        let (st_orders, b_orders, raw_orders) = post_graphql(
            &app,
            "key-operator",
            json!({
                "query": r#"mutation { gap { submitTask(input: { strategy: SINGLE, steps: [{ id: "s0", operation: "shop.orders" }] }) { id state } } }"#
            }),
        )
        .await;
        assert_eq!(
            st_orders,
            StatusCode::UNPROCESSABLE_ENTITY,
            "raw={raw_orders}"
        );
        assert_eq!(
            b_orders["errors"][0]["extensions"]["code"], "GAP_VALIDATION_ERROR",
            "raw={raw_orders}"
        );
        assert_eq!(orders_calls.load(Ordering::SeqCst), 0);

        // 2. Bare composite nullable object operation (`shop.order` returning `Order`) -> 422 GAP_VALIDATION_ERROR upfront, 0 calls.
        let (st_order, b_order, raw_order) = post_graphql(
            &app,
            "key-operator",
            json!({
                "query": r#"mutation { gap { submitTask(input: { strategy: SINGLE, steps: [{ id: "s0", operation: "shop.order", variables: { id: "ord-101" } }] }) { id state } } }"#
            }),
        )
        .await;
        assert_eq!(
            st_order,
            StatusCode::UNPROCESSABLE_ENTITY,
            "raw={raw_order}"
        );
        assert_eq!(
            b_order["errors"][0]["extensions"]["code"], "GAP_VALIDATION_ERROR",
            "raw={raw_order}"
        );
        assert_eq!(order_calls.load(Ordering::SeqCst), 0);

        // 3. Denied composite operation (`shop.secretVault`) fails closed with 403 GAP_FORBIDDEN ("access denied"), without leaking `shop_SecretVault`.
        let (st_sec, b_sec, raw_sec) = post_graphql(
            &app,
            "key-operator",
            json!({
                "query": r#"mutation { gap { submitTask(input: { strategy: SINGLE, steps: [{ id: "s0", operation: "shop.secretVault" }] }) { id state } } }"#
            }),
        )
        .await;
        assert_eq!(st_sec, StatusCode::FORBIDDEN, "raw={raw_sec}");
        assert_eq!(b_sec["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN");
        assert!(
            !raw_sec.contains("SecretVault"),
            "denied operation must not leak composite type name: {raw_sec}"
        );
        assert_eq!(vault_calls.load(Ordering::SeqCst), 0);

        // 4. Positive control: scalar operation (`shop.ping` returning `String!`) executes cleanly.
        let (st_ping, b_ping, raw_ping) = post_graphql(
            &app,
            "key-operator",
            json!({
                "query": r#"mutation { gap { submitTask(input: { strategy: SINGLE, steps: [{ id: "s0", operation: "shop.ping", variables: { label: "ok" } }] }) { id state steps { id state result } } } }"#
            }),
        )
        .await;
        assert_eq!(st_ping, StatusCode::OK, "raw={raw_ping}");
        assert_eq!(b_ping["data"]["gap"]["submitTask"]["state"], "COMPLETED");
        assert_eq!(
            b_ping["data"]["gap"]["submitTask"]["steps"][0]["result"]["ping"],
            "pong-r28"
        );
        assert_eq!(ping_calls.load(Ordering::SeqCst), 1);
    }

    // spec: GQL-062, TM-10, SEC-021, FLOW-003
    #[tokio::test]
    async fn r28_p2_bug4_submit_task_operation_whitespace_and_underscored_forms_enforce_step0_and_provenance()
     {
        let vault_calls = Arc::new(AtomicUsize::new(0));
        let ping_calls = Arc::new(AtomicUsize::new(0));
        let dir = TempDir::new().unwrap();
        let pol_dir = setup_policies(
            dir.path(),
            Some(
                r#"
@id("forbid-secret-vault-op-r28-b4")
forbid (
    principal == Principal::"operator",
    action in [Action::"Discover", Action::"Execute"],
    resource == Operation::"shop.secretVault"
);
@id("forbid-secret-vault-el-r28-b4")
forbid (
    principal == Principal::"operator",
    action in [Action::"Discover", Action::"Execute"],
    resource == Element::"shop_SecretVault"
);
"#,
            ),
        );
        let sf = write_r28_toml(dir.path(), &pol_dir, "");
        let asm = assemble_with_persisted_store(
            &sf,
            &R28ShopFactory {
                orders_calls: Arc::new(AtomicUsize::new(0)),
                order_calls: Arc::new(AtomicUsize::new(0)),
                ping_calls: Arc::clone(&ping_calls),
                vault_calls: Arc::clone(&vault_calls),
            },
            Arc::new(gap_ql::InMemoryPersistedStore::new()),
        )
        .await
        .unwrap();
        let app = gap_transport::router(Arc::clone(&asm.app_state));

        // 1. Whitespace-padded forbidden composite operation (`" shop.secretVault "`) MUST fail closed
        //    with 403 GAP_FORBIDDEN ("access denied") and MUST NOT leak `shop_SecretVault`.
        let (st_ws_forbid, b_ws_forbid, raw_ws_forbid) = post_graphql(
            &app,
            "key-operator",
            json!({
                "query": r#"mutation { gap { submitTask(input: { strategy: SINGLE, steps: [{ id: "s0", operation: " shop.secretVault " }] }) { id state } } }"#
            }),
        )
        .await;
        assert_eq!(st_ws_forbid, StatusCode::FORBIDDEN, "raw={raw_ws_forbid}");
        assert_eq!(
            b_ws_forbid["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN",
            "raw={raw_ws_forbid}"
        );
        assert_eq!(
            b_ws_forbid["errors"][0]["message"], "access denied",
            "raw={raw_ws_forbid}"
        );
        assert!(
            !raw_ws_forbid.contains("SecretVault") && !raw_ws_forbid.contains("secretVault"),
            "must not leak forbidden operation or return type: {raw_ws_forbid}"
        );
        assert_eq!(vault_calls.load(Ordering::SeqCst), 0);

        // 2. Bogus/root prefix dot-notation (`"evil.secretVault"`, `"Query.secretVault"`) MUST NOT
        //    resolve `Query.secretVault` and leak `shop_SecretVault`.
        for bogus in ["evil.secretVault", "Query.secretVault"] {
            let (st_bogus, b_bogus, raw_bogus) = post_graphql(
                &app,
                "key-operator",
                json!({
                    "query": format!(
                        r#"mutation {{ gap {{ submitTask(input: {{ strategy: SINGLE, steps: [{{ id: "s0", operation: "{bogus}" }}] }}) {{ id state steps {{ id state error {{ code message }} }} }} }} }}"#
                    )
                }),
            )
            .await;
            assert!(
                !raw_bogus.contains("SecretVault"),
                "bogus operation `{bogus}` leaked forbidden type: status={st_bogus} body={b_bogus}"
            );
        }
        assert_eq!(vault_calls.load(Ordering::SeqCst), 0);

        // 3. Whitespace-padded permitted scalar operation (`" shop.ping "`) MUST pass Step-0,
        //    execute cleanly, and attribute provenance to `shop`.
        let (st_ws_ok, b_ws_ok, raw_ws_ok) = post_graphql(
            &app,
            "key-operator",
            json!({
                "query": r#"mutation { gap { submitTask(input: { strategy: SINGLE, steps: [{ id: "s0", operation: " shop.ping ", variables: { label: "ws" } }] }) { id state steps { id state result } } } }"#
            }),
        )
        .await;
        assert_eq!(st_ws_ok, StatusCode::OK, "raw={raw_ws_ok}");
        assert_eq!(
            b_ws_ok["data"]["gap"]["submitTask"]["state"], "COMPLETED",
            "raw={raw_ws_ok}"
        );
        assert_eq!(
            b_ws_ok["data"]["gap"]["submitTask"]["steps"][0]["result"]["ping"], "pong-r28",
            "raw={raw_ws_ok}"
        );
        assert_eq!(ping_calls.load(Ordering::SeqCst), 1);
        let prov = b_ws_ok["extensions"]["gap"]["provenance"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        assert!(
            prov.iter().any(|p| p["branch"] == "shop"),
            "expected `shop` branch in provenance for trimmed operation: {raw_ws_ok}"
        );

        // 4. Underscored schema (`Query.shop_secretVault`, `Query.shop_ping`) with branch ops
        //    `shop.secretVault` and `shop.ping`: direct `Query.<branch>_<op>` forms
        //    (`"shop_secretVault"`, `" shop_secretVault "`) MUST fail closed with 403 GAP_FORBIDDEN,
        //    while permitted `" shop_ping "` executes cleanly.
        struct R28UnderscoredShopFactory {
            ping_calls: Arc<AtomicUsize>,
            vault_calls: Arc<AtomicUsize>,
        }

        impl BranchFactory for R28UnderscoredShopFactory {
            fn build_branch<'a>(
                &'a self,
                _server: &'a ServerFile,
                _branch_index: usize,
                branch: &'a gap_core::config::BranchSpec,
                _branch_uid: BranchUid,
            ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
                let bid = branch.id.as_str().to_owned();
                let ping_calls = Arc::clone(&self.ping_calls);
                let vault_calls = Arc::clone(&self.vault_calls);
                Box::pin(async move {
                    let sdl = r#"
type SecretVault { id: ID! vaultCode: String! }
type Query {
    shop_ping(label: String): String! @cost(weight: 1)
    shop_secretVault(token: String): SecretVault @cost(weight: 1)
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
                        connector_id: bid,
                        connector_version: "1.0.0".to_owned(),
                        ngc_version: "gap/0.1".to_owned(),
                        protocol: ProtoProtocol::Grpc as i32,
                        spec_hash: "a9".repeat(32),
                        capabilities: Some(Capabilities::default()),
                        limits: Some(Limits {
                            max_batch_size: 64,
                            max_in_flight: 64,
                            max_page_size: 100,
                            default_timeout_ms: 10_000,
                            max_response_bytes: 1_048_576,
                        }),
                        schema_sdl: sdl.to_owned(),
                        operations: vec![mk_q("shop_ping"), mk_q("shop_secretVault")],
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
                            if req.operation.ends_with("secretVault") {
                                vault_calls.fetch_add(1, Ordering::SeqCst);
                                let row = json!({ "id": "v-1", "vaultCode": "TOP-SECRET" });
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
                            ping_calls.fetch_add(1, Ordering::SeqCst);
                            let row = json!({ "value": "pong-underscored" });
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
                })
            }
        }

        let dir2 = TempDir::new().unwrap();
        let pol_dir2 = setup_policies(
            dir2.path(),
            Some(
                r#"
@id("forbid-secret-vault-op-r28-b4-col")
forbid (
    principal == Principal::"operator",
    action in [Action::"Discover", Action::"Execute"],
    resource == Operation::"shop.shop_secretVault"
);
@id("forbid-secret-vault-el-r28-b4-col")
forbid (
    principal == Principal::"operator",
    action in [Action::"Discover", Action::"Execute"],
    resource == Element::"shop_SecretVault"
);
"#,
            ),
        );
        let sf2 = write_r28_toml(dir2.path(), &pol_dir2, "");
        let vault_calls2 = Arc::new(AtomicUsize::new(0));
        let ping_calls2 = Arc::new(AtomicUsize::new(0));
        let asm2 = assemble_with_persisted_store(
            &sf2,
            &R28UnderscoredShopFactory {
                ping_calls: Arc::clone(&ping_calls2),
                vault_calls: Arc::clone(&vault_calls2),
            },
            Arc::new(gap_ql::InMemoryPersistedStore::new()),
        )
        .await
        .unwrap();
        let app2 = gap_transport::router(Arc::clone(&asm2.app_state));

        for op_form in [
            "shop_secretVault",
            " shop_secretVault ",
            "shop.shop_secretVault",
            " shop.shop_secretVault ",
        ] {
            let (st_u, b_u, raw_u) = post_graphql(
                &app2,
                "key-operator",
                json!({
                    "query": format!(
                        r#"mutation {{ gap {{ submitTask(input: {{ strategy: SINGLE, steps: [{{ id: "s0", operation: "{op_form}" }}] }}) {{ id state }} }} }}"#
                    )
                }),
            )
            .await;
            assert_eq!(st_u, StatusCode::FORBIDDEN, "op={op_form} raw={raw_u}");
            assert_eq!(
                b_u["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN",
                "op={op_form} raw={raw_u}"
            );
            assert_eq!(
                b_u["errors"][0]["message"], "access denied",
                "op={op_form} raw={raw_u}"
            );
            assert!(
                !raw_u.contains("SecretVault") && !raw_u.contains("secretVault"),
                "op={op_form} must not leak hidden type: {raw_u}"
            );
        }
        assert_eq!(vault_calls2.load(Ordering::SeqCst), 0);

        let (st_u_ok, b_u_ok, raw_u_ok) = post_graphql(
            &app2,
            "key-operator",
            json!({
                "query": r#"mutation { gap { submitTask(input: { strategy: SINGLE, steps: [{ id: "s0", operation: " shop_ping ", variables: { label: "ok" } }] }) { id state steps { id state result } } } }"#
            }),
        )
        .await;
        assert_eq!(st_u_ok, StatusCode::OK, "raw={raw_u_ok}");
        assert_eq!(
            b_u_ok["data"]["gap"]["submitTask"]["state"], "COMPLETED",
            "raw={raw_u_ok}"
        );
        assert_eq!(
            b_u_ok["data"]["gap"]["submitTask"]["steps"][0]["result"]["shop_ping"],
            "pong-underscored",
            "raw={raw_u_ok}"
        );
        assert_eq!(ping_calls2.load(Ordering::SeqCst), 1);

        // 5. SEQUENTIAL strategy with whitespace-padded operation (`" shop_ping "`) also attributes
        //    provenance cleanly via static policy-filtered provenance path.
        let (st_seq, b_seq, raw_seq) = post_graphql(
            &app2,
            "key-operator",
            json!({
                "query": r#"mutation { gap { submitTask(input: { strategy: SEQUENTIAL, steps: [{ id: "s0", operation: " shop_ping ", variables: { label: "seq" } }] }) { id state } } }"#
            }),
        )
        .await;
        assert_eq!(st_seq, StatusCode::OK, "raw={raw_seq}");
        let seq_prov = b_seq["extensions"]["gap"]["provenance"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        assert!(
            seq_prov.iter().any(|p| p["branch"] == "shop"),
            "expected `shop` branch in SEQUENTIAL provenance for trimmed operation: {raw_seq}"
        );
    }
}

mod tier5_r36_p2_regressions {
    use std::fs;
    use std::path::Path;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use axum::Router;
    use axum::body::Body;
    use axum::http::header::{AUTHORIZATION, CONTENT_TYPE};
    use axum::http::{Request, StatusCode};
    use futures_util::stream;
    use gap_core::ids::BranchUid;
    use gap_core::traits::BoxFuture;
    use gap_ngc_sdk::error::json_map_to_prost_struct;
    use gap_ngc_sdk::mock::MockConnector;
    use gap_proto::ngc::v1::{
        Capabilities, Complete, ConnectorDescription, DescribeResponse, Limits, MutateResponse,
        MutationOutcome, OpKind, OperationDescriptor, Protocol as ProtoProtocol, QueryResponse,
        RowSetChunk, SideEffectHint, query_response,
    };
    use gap_sec::crypto::{blake3_hash, hex_encode};
    use gap_server::assemble::{
        BranchBuildError, BranchFactory, BranchRuntime, ServerFile, assemble_with_persisted_store,
        wrap_connector,
    };
    use serde_json::{Map, Value, json};
    use tempfile::TempDir;
    use tower::ServiceExt as _;

    fn repo_root() -> std::path::PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .canonicalize()
            .expect("canonical repo root")
    }

    fn setup_policies(dir: &Path, extra_cedar: Option<&str>) -> std::path::PathBuf {
        let dst = dir.join("policies");
        fs::create_dir_all(&dst).unwrap();
        let src = repo_root().join("policies");
        fs::copy(
            src.join("schema.cedarschema"),
            dst.join("schema.cedarschema"),
        )
        .unwrap();
        fs::copy(src.join("default.cedar"), dst.join("01_default.cedar")).unwrap();
        fs::write(
            dst.join("02_permit_test.cedar"),
            r#"
@id("permit-all-r36-p2")
permit (
    principal,
    action in [Action::"Discover", Action::"Execute", Action::"Mutate", Action::"SubmitTask", Action::"DecideApproval"],
    resource
) when {
    principal.tenant == resource.tenant
};
"#,
        )
        .unwrap();
        if let Some(extra) = extra_cedar {
            fs::write(dst.join("03_extra.cedar"), extra).unwrap();
        }
        dst
    }

    async fn post_json(
        app: &Router,
        uri: &str,
        bearer: &str,
        body: Value,
    ) -> (StatusCode, Value, String) {
        let req = Request::builder()
            .method("POST")
            .uri(uri)
            .header(CONTENT_TYPE, "application/json")
            .header(AUTHORIZATION, format!("Bearer {bearer}"))
            .body(Body::from(body.to_string()))
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), 2 * 1024 * 1024)
            .await
            .unwrap();
        let raw = String::from_utf8_lossy(&bytes).into_owned();
        let parsed: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, parsed, raw)
    }

    #[derive(Clone)]
    struct R36VectorFactory {
        calls: Arc<std::sync::Mutex<Vec<String>>>,
        shop_calls: Arc<AtomicUsize>,
    }

    impl BranchFactory for R36VectorFactory {
        fn build_branch<'a>(
            &'a self,
            _server_file: &'a ServerFile,
            _branch_index: usize,
            branch: &'a gap_core::config::BranchSpec,
            _branch_uid: BranchUid,
        ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
            let bid = branch.id.as_str().to_owned();
            let calls = Arc::clone(&self.calls);
            let shop_calls = Arc::clone(&self.shop_calls);
            Box::pin(async move {
                if bid == "shop" {
                    let sdl = r#"
type Order { id: ID! sku: String! }
type Query {
    orders: [Order!]! @cost(weight: 1)
}
"#;
                    let desc = ConnectorDescription {
                        connector_id: bid,
                        connector_version: "1.0.0".to_owned(),
                        ngc_version: "gap/0.1".to_owned(),
                        protocol: ProtoProtocol::Grpc as i32,
                        spec_hash: "aa".repeat(32),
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
                            let row = json!({ "id": "ord-1", "sku": "public_vec" });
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
                    return wrap_connector(&branch.id, conn).await;
                }

                let sdl = r#"
type VecHit { id: ID! score: Float! }
type UpsertRes { ok: Boolean! }
type Query {
    searchVectors(space: String!, topK: Int): [VecHit!]! @cost(weight: 1)
    searchVectorsPii(space: String!, topK: Int): [VecHit!]! @pii(kind: "email") @cost(weight: 1)
    searchVectorsOpPii(space: String, topK: Int): [VecHit!]! @pii(kind: "email") @cost(weight: 1)
    searchVectorsQueryEl(space: String!, topK: Int): [VecHit!]! @cost(weight: 1)
    searchVectorsOk(space: String!, topK: Int): [VecHit!]! @cost(weight: 1)
    pingVectorsPii(space: String!): String! @pii(kind: "email") @cost(weight: 1)
    pingVectorsOk(space: String!): String! @cost(weight: 1)
}
type Mutation {
    upsertVectors(space: String!, id: ID!): UpsertRes! @compensate(with: "compVectors") @cost(weight: 1)
    upsertVectorsPii(space: String!, id: ID!): UpsertRes! @compensate(with: "compVectors") @pii(kind: "email") @cost(weight: 1)
    upsertVectorsOk(space: String!, id: ID!): UpsertRes! @compensate(with: "compVectors") @cost(weight: 1)
    compVectors(id: ID!): UpsertRes! @cost(weight: 1)
}
"#;
                let mk_q = |name: &str| OperationDescriptor {
                    name: name.to_owned(),
                    kind: OpKind::Query as i32,
                    description: format!("query {name}"),
                    side_effect_hint: SideEffectHint::SeNone as i32,
                    idempotent_hint: true,
                    cost_weight: 1,
                    ..OperationDescriptor::default()
                };
                let mk_m = |name: &str| OperationDescriptor {
                    name: name.to_owned(),
                    kind: OpKind::Mutation as i32,
                    description: format!("mutate {name}"),
                    side_effect_hint: SideEffectHint::SeReversible as i32,
                    idempotent_hint: true,
                    cost_weight: 1,
                    ..OperationDescriptor::default()
                };
                let desc = ConnectorDescription {
                    connector_id: bid,
                    connector_version: "1.0.0".to_owned(),
                    ngc_version: "gap/0.1".to_owned(),
                    protocol: ProtoProtocol::Grpc as i32,
                    spec_hash: "bb".repeat(32),
                    capabilities: Some(Capabilities {
                        foreach_batch: true,
                        idempotency: true,
                        dry_run: true,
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
                        mk_q("searchVectors"),
                        mk_q("searchVectorsPii"),
                        mk_q("searchVectorsOpPii"),
                        mk_q("searchVectorsQueryEl"),
                        mk_q("searchVectorsOk"),
                        mk_q("pingVectorsPii"),
                        mk_q("pingVectorsOk"),
                        mk_m("upsertVectors"),
                        mk_m("upsertVectorsPii"),
                        mk_m("upsertVectorsOk"),
                        mk_m("compVectors"),
                    ],
                    ..ConnectorDescription::default()
                };
                let q_calls = Arc::clone(&calls);
                let m_calls = Arc::clone(&calls);
                let conn = MockConnector::new()
                    .on_describe(move |_, _| {
                        Ok(DescribeResponse {
                            description: Some(desc.clone()),
                            ..DescribeResponse::default()
                        })
                    })
                    .on_query(move |req, _| {
                        q_calls.lock().unwrap().push(format!("Q:{}", req.operation));
                        let row = if req.operation.starts_with("pingVectors") {
                            json!({ "value": "pong-vec" })
                        } else {
                            json!({ "id": "hit-1", "score": 0.99 })
                        };
                        Ok(Box::pin(stream::iter(vec![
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
                        ])))
                    })
                    .on_mutate(move |req, _| {
                        m_calls.lock().unwrap().push(format!("M:{}", req.operation));
                        let mut out = Map::new();
                        out.insert("ok".to_owned(), Value::Bool(true));
                        Ok(MutateResponse {
                            outcome: MutationOutcome::OutcomeApplied as i32,
                            result: Some(json_map_to_prost_struct(&out)),
                            ..MutateResponse::default()
                        })
                    });
                wrap_connector(&branch.id, conn).await
            })
        }
    }

    fn write_r36_toml(dir: &Path, pol_dir: &Path, inbound_peer: bool) -> ServerFile {
        let openapi_path = dir.join("shop.openapi.json");
        fs::write(
            &openapi_path,
            serde_json::to_vec(&json!({
                "openapi": "3.0.3",
                "info": { "title": "R36 P2", "version": "1.0.0" },
                "paths": {}
            }))
            .unwrap(),
        )
        .unwrap();
        let sqlite_path = dir.join("state/gap.db");
        let hash_op = hex_encode(&blake3_hash(b"key-operator"));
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
[federation]
inbound_enabled = {inbound_peer}
node_id = "peer-node"
[federation.mtls]
require_client_cert = false
[[api_keys]]
id = "operator"
key_hash = "{hash_op}"
tenant = "acme"
scopes = ["read:all", "mutate:run", "tasks:submit"]
[[branches]]
id = "shop"
protocol = "openapi"
trust = "T0"
[branches.openapi]
spec = "shop.openapi.json"
base_url = "https://shop.mock.local"
[[branches]]
id = "kb"
protocol = "vector"
trust = "T0"
[branches.vector]
backend = "qdrant"
endpoint = "http://127.0.0.1:6334"
"#,
            sqlite_path.display(),
            pol_dir.display(),
        );
        let toml_path = dir.join("gap.toml");
        fs::write(&toml_path, toml).unwrap();
        ServerFile::load(&toml_path).unwrap()
    }

    // spec: SEC-021, VEC-008, FLOW-008
    #[tokio::test]
    async fn r36_p2_bug1_embedding_space_group_and_classification_enforced_in_pipeline_and_siblings()
     {
        let dir1 = TempDir::new().unwrap();
        let pol_dir1 = setup_policies(dir1.path(), None);
        let sf1 = write_r36_toml(dir1.path(), &pol_dir1, false);
        let calls1 = Arc::new(std::sync::Mutex::new(Vec::new()));
        let shop_calls1 = Arc::new(AtomicUsize::new(0));
        let asm1 = assemble_with_persisted_store(
            &sf1,
            &R36VectorFactory {
                calls: Arc::clone(&calls1),
                shop_calls: Arc::clone(&shop_calls1),
            },
            Arc::new(gap_ql::InMemoryPersistedStore::new()),
        )
        .await
        .unwrap();

        let snap = asm1.app_state.snapshot.pin();
        let kb_bd = snap
            .branches
            .values()
            .find(|b| b.id.as_str() == "kb")
            .expect("kb branch");
        let search_group = kb_bd
            .operations
            .iter()
            .find(|o| o.id.name() == "searchVectors")
            .expect("searchVectors op")
            .group
            .to_string();
        let upsert_group = kb_bd
            .operations
            .iter()
            .find(|o| o.id.name() == "upsertVectors")
            .expect("upsertVectors op")
            .group
            .to_string();
        assert!(!search_group.is_empty());
        assert!(!upsert_group.is_empty());

        let dir = TempDir::new().unwrap();
        let extra = format!(
            r#"
@id("forbid-space-by-group-r36")
forbid (
    principal,
    action in [Action::"Execute", Action::"Mutate"],
    resource is EmbeddingSpace
) when {{
    resource.group == "{search_group}" || resource.group == "{upsert_group}"
}};
@id("forbid-space-by-pii-classification-r36")
forbid (
    principal,
    action in [Action::"Execute", Action::"Mutate"],
    resource is EmbeddingSpace
) when {{
    resource.classification == "pii"
}};
"#
        );
        let pol_dir = setup_policies(dir.path(), Some(&extra));
        let sf = write_r36_toml(dir.path(), &pol_dir, false);
        let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
        let shop_calls = Arc::new(AtomicUsize::new(0));
        let asm = assemble_with_persisted_store(
            &sf,
            &R36VectorFactory {
                calls: Arc::clone(&calls),
                shop_calls: Arc::clone(&shop_calls),
            },
            Arc::new(gap_ql::InMemoryPersistedStore::new()),
        )
        .await
        .unwrap();
        let app = gap_transport::router(Arc::clone(&asm.app_state));

        // 1. `GapQuery.pipeline` and `GapMutation.runPipeline` denied by `EmbeddingSpace.group`.
        let (st_q_grp, b_q_grp, raw_q_grp) = post_json(
            &app,
            "/graphql",
            "key-operator",
            json!({
                "query": r#"query { gap { pipeline(input: { steps: [{ id: "s0", gapql: "{ searchVectors(space: \"public_vec\", topK: 1) { id } }" }] }) { state } } }"#
            }),
        )
        .await;
        assert!(
            st_q_grp == StatusCode::OK || st_q_grp == StatusCode::FORBIDDEN,
            "raw={raw_q_grp}"
        );
        if st_q_grp == StatusCode::OK {
            assert_eq!(
                b_q_grp["data"]["gap"]["pipeline"]["state"], "FAILED",
                "raw={raw_q_grp}"
            );
        }
        assert_eq!(
            b_q_grp["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN",
            "raw={raw_q_grp}"
        );
        assert!(calls.lock().unwrap().is_empty(), "0 upstream calls");

        let (st_m_grp, b_m_grp, raw_m_grp) = post_json(
            &app,
            "/graphql",
            "key-operator",
            json!({
                "query": r#"mutation { gap { runPipeline(input: { steps: [{ id: "s0", gapql: "mutation { upsertVectors(space: \"public_vec\", id: \"1\") { ok } }" }] }) { state } } }"#
            }),
        )
        .await;
        assert!(
            st_m_grp == StatusCode::OK || st_m_grp == StatusCode::FORBIDDEN,
            "raw={raw_m_grp}"
        );
        if st_m_grp == StatusCode::OK {
            assert_eq!(
                b_m_grp["data"]["gap"]["runPipeline"]["state"], "FAILED",
                "raw={raw_m_grp}"
            );
        }
        assert_eq!(
            b_m_grp["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN",
            "raw={raw_m_grp}"
        );
        assert!(calls.lock().unwrap().is_empty(), "0 upstream calls");

        // 2. `GapQuery.pipeline` and `GapMutation.runPipeline` denied by `EmbeddingSpace.classification == "pii"`.
        let (st_q_pii, b_q_pii, raw_q_pii) = post_json(
            &app,
            "/graphql",
            "key-operator",
            json!({
                "query": r#"query { gap { pipeline(input: { steps: [{ id: "s0", gapql: "{ searchVectorsPii(space: \"public_vec\", topK: 1) { id } }" }] }) { state } } }"#
            }),
        )
        .await;
        assert!(
            st_q_pii == StatusCode::OK || st_q_pii == StatusCode::FORBIDDEN,
            "raw={raw_q_pii}"
        );
        if st_q_pii == StatusCode::OK {
            assert_eq!(
                b_q_pii["data"]["gap"]["pipeline"]["state"], "FAILED",
                "raw={raw_q_pii}"
            );
        }
        assert_eq!(
            b_q_pii["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN",
            "raw={raw_q_pii}"
        );
        assert!(calls.lock().unwrap().is_empty(), "0 upstream calls");

        let (st_m_pii, b_m_pii, raw_m_pii) = post_json(
            &app,
            "/graphql",
            "key-operator",
            json!({
                "query": r#"mutation { gap { runPipeline(input: { steps: [{ id: "s0", gapql: "mutation { upsertVectorsPii(space: \"public_vec\", id: \"1\") { ok } }" }] }) { state } } }"#
            }),
        )
        .await;
        assert!(
            st_m_pii == StatusCode::OK || st_m_pii == StatusCode::FORBIDDEN,
            "raw={raw_m_pii}"
        );
        if st_m_pii == StatusCode::OK {
            assert_eq!(
                b_m_pii["data"]["gap"]["runPipeline"]["state"], "FAILED",
                "raw={raw_m_pii}"
            );
        }
        assert_eq!(
            b_m_pii["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN",
            "raw={raw_m_pii}"
        );
        assert!(calls.lock().unwrap().is_empty(), "0 upstream calls");

        // 3. Direct mutation (`execute_direct_mutation_with_root_merge` sibling) denied by `EmbeddingSpace.classification == "pii"`.
        let (st_dm_pii, b_dm_pii, raw_dm_pii) = post_json(
            &app,
            "/graphql",
            "key-operator",
            json!({
                "query": r#"mutation { upsertVectorsPii(space: "public_vec", id: "1") { ok } }"#
            }),
        )
        .await;
        assert_eq!(st_dm_pii, StatusCode::FORBIDDEN, "raw={raw_dm_pii}");
        assert_eq!(
            b_dm_pii["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN",
            "raw={raw_dm_pii}"
        );
        assert!(calls.lock().unwrap().is_empty(), "0 upstream calls");

        // 4. `submitTask` `Operation` step (`authorize_submit_task_parsed_steps` sibling) denied by `EmbeddingSpace.classification == "pii"`.
        let (st_task_op, b_task_op, raw_task_op) = post_json(
            &app,
            "/graphql",
            "key-operator",
            json!({
                "query": r#"mutation { gap { submitTask(input: { strategy: SINGLE, steps: [{ id: "s0", operation: "kb.pingVectorsPii", variables: { space: "public_vec" } }] }) { id state } } }"#
            }),
        )
        .await;
        assert_eq!(st_task_op, StatusCode::FORBIDDEN, "raw={raw_task_op}");
        assert_eq!(
            b_task_op["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN",
            "raw={raw_task_op}"
        );
        assert!(calls.lock().unwrap().is_empty(), "0 upstream calls");

        // 5. `submitTask` AST-fallback `Gapql` step (`authorize_ast_fallback_cedar` sibling) denied by `EmbeddingSpace.classification == "pii"`.
        //    Bound variable `$topK: Int!` bound from `s0`'s `String` field triggers AST fallback TypeMismatch path.
        let (st_ast_fb, b_ast_fb, raw_ast_fb) = post_json(
            &app,
            "/graphql",
            "key-operator",
            json!({
                "query": r#"mutation { gap { submitTask(input: { strategy: SEQUENTIAL, steps: [
                    { id: "s0", gapql: "{ orders { id } }" },
                    { id: "s1", dependsOn: ["s0"], gapql: "query ($topK: Int!) { searchVectorsPii(space: \"public_vec\", topK: $topK) { id } }", bindings: [{ fromStep: "s0", path: "/orders/0/id", toVar: "topK", mode: VALUE, onMissing: FAIL }] }
                ] }) { id state } } }"#
            }),
        )
        .await;
        assert_eq!(st_ast_fb, StatusCode::FORBIDDEN, "raw={raw_ast_fb}");
        assert_eq!(
            b_ast_fb["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN",
            "raw={raw_ast_fb}"
        );
        assert!(calls.lock().unwrap().is_empty(), "0 kb calls");
        assert_eq!(shop_calls.load(Ordering::SeqCst), 0, "0 s0 calls");

        // 6. Positive controls: non-forbidden `searchVectorsOk`, `upsertVectorsOk`, and `pingVectorsOk` succeed.
        let (st_ok_q, b_ok_q, raw_ok_q) = post_json(
            &app,
            "/graphql",
            "key-operator",
            json!({
                "query": r#"query { gap { pipeline(input: { steps: [{ id: "s0", gapql: "{ searchVectorsOk(space: \"public_vec\", topK: 1) { id } }" }] }) { state } } }"#
            }),
        )
        .await;
        assert_eq!(st_ok_q, StatusCode::OK, "raw={raw_ok_q}");
        assert_eq!(
            b_ok_q["data"]["gap"]["pipeline"]["state"], "COMPLETED",
            "raw={raw_ok_q}"
        );

        let (st_ok_m, b_ok_m, raw_ok_m) = post_json(
            &app,
            "/graphql",
            "key-operator",
            json!({
                "query": r#"mutation { gap { runPipeline(input: { steps: [{ id: "s0", gapql: "mutation { upsertVectorsOk(space: \"public_vec\", id: \"1\") { ok } }" }] }) { state } } }"#
            }),
        )
        .await;
        assert_eq!(st_ok_m, StatusCode::OK, "raw={raw_ok_m}");
        assert_eq!(
            b_ok_m["data"]["gap"]["runPipeline"]["state"], "COMPLETED",
            "raw={raw_ok_m}"
        );

        let (st_ok_task, b_ok_task, raw_ok_task) = post_json(
            &app,
            "/graphql",
            "key-operator",
            json!({
                "query": r#"mutation { gap { submitTask(input: { strategy: SINGLE, steps: [{ id: "s0", operation: "kb.pingVectorsOk", variables: { space: "public_vec" } }] }) { id state } } }"#
            }),
        )
        .await;
        assert_eq!(st_ok_task, StatusCode::OK, "raw={raw_ok_task}");
        assert_eq!(
            b_ok_task["data"]["gap"]["submitTask"]["state"], "COMPLETED",
            "raw={raw_ok_task}"
        );
        assert_eq!(
            calls.lock().unwrap().clone(),
            vec![
                "Q:searchVectorsOk".to_owned(),
                "M:kb.upsertVectorsOk".to_owned(),
                "Q:pingVectorsOk".to_owned(),
            ]
        );
    }

    // spec: FED-005, SEC-021, VEC-008
    #[tokio::test]
    async fn r36_p2_bug2_inbound_peer_authorizer_enforces_classification_and_element_policies() {
        let dir = TempDir::new().unwrap();
        let extra = r#"
@id("forbid-peer-space-pii-r36")
forbid (
    principal,
    action in [Action::"Execute", Action::"Mutate"],
    resource is EmbeddingSpace
) when {
    resource.classification == "pii"
};
@id("forbid-peer-op-pii-r36")
forbid (
    principal,
    action == Action::"Execute",
    resource is Operation
) when {
    resource.id == "kb.searchVectorsOpPii" && resource.classification == "pii"
};
@id("forbid-peer-elem-op-r36")
forbid (
    principal,
    action == Action::"Execute",
    resource is Element
) when {
    resource.id == "kb.searchVectors"
};
@id("forbid-peer-elem-query-field-r36")
forbid (
    principal,
    action == Action::"Execute",
    resource is Element
) when {
    resource.id == "Query.searchVectorsQueryEl"
};
"#;
        let pol_dir = setup_policies(dir.path(), Some(extra));
        let sf = write_r36_toml(dir.path(), &pol_dir, true);
        let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
        let shop_calls = Arc::new(AtomicUsize::new(0));
        let asm = assemble_with_persisted_store(
            &sf,
            &R36VectorFactory {
                calls: Arc::clone(&calls),
                shop_calls,
            },
            Arc::new(gap_ql::InMemoryPersistedStore::new()),
        )
        .await
        .unwrap();
        let app = gap_transport::router(Arc::clone(&asm.app_state));

        // 1. `EmbeddingSpace.classification == "pii"` denies `/gap/ngc/v1/Query`.
        let (st_space_q, b_space_q, raw_space_q) = post_json(
            &app,
            "/gap/ngc/v1/Query",
            "key-operator",
            json!({
                "ctx": { "requestId": "r36-space-q", "tenantId": "acme", "remainingCostUnits": 100 },
                "operation": "kb.searchVectorsPii",
                "arguments": { "space": "public_vec", "topK": 1 }
            }),
        )
        .await;
        assert_eq!(st_space_q, StatusCode::FORBIDDEN, "raw={raw_space_q}");
        assert!(
            raw_space_q.contains("PERMISSION_DENIED") || b_space_q["code"] == "PERMISSION_DENIED",
            "raw={raw_space_q}"
        );
        assert!(calls.lock().unwrap().is_empty(), "0 upstream calls");

        // 2. `EmbeddingSpace.classification == "pii"` denies `/gap/ngc/v1/Mutate`.
        let (st_space_m, _, raw_space_m) = post_json(
            &app,
            "/gap/ngc/v1/Mutate",
            "key-operator",
            json!({
                "ctx": { "requestId": "r36-space-m", "tenantId": "acme", "remainingCostUnits": 100 },
                "operation": "kb.upsertVectorsPii",
                "arguments": { "space": "public_vec", "id": "1" },
                "dryRun": true
            }),
        )
        .await;
        assert_eq!(st_space_m, StatusCode::FORBIDDEN, "raw={raw_space_m}");
        assert!(calls.lock().unwrap().is_empty(), "0 upstream calls");

        // 3. `Operation.classification == "pii"` denies `/gap/ngc/v1/Query` even without `space`.
        let (st_op_pii, _, raw_op_pii) = post_json(
            &app,
            "/gap/ngc/v1/Query",
            "key-operator",
            json!({
                "ctx": { "requestId": "r36-op-pii", "tenantId": "acme", "remainingCostUnits": 100 },
                "operation": "kb.searchVectorsOpPii",
                "arguments": { "topK": 1 }
            }),
        )
        .await;
        assert_eq!(st_op_pii, StatusCode::FORBIDDEN, "raw={raw_op_pii}");
        assert!(calls.lock().unwrap().is_empty(), "0 upstream calls");

        // 4. `Element::"kb.searchVectors"` forbid denies `/gap/ngc/v1/Query`.
        let (st_el_op, _, raw_el_op) = post_json(
            &app,
            "/gap/ngc/v1/Query",
            "key-operator",
            json!({
                "ctx": { "requestId": "r36-el-op", "tenantId": "acme", "remainingCostUnits": 100 },
                "operation": "kb.searchVectors",
                "arguments": { "space": "public_vec", "topK": 1 }
            }),
        )
        .await;
        assert_eq!(st_el_op, StatusCode::FORBIDDEN, "raw={raw_el_op}");
        assert!(calls.lock().unwrap().is_empty(), "0 upstream calls");

        // 5. `Element::"Query.searchVectorsQueryEl"` forbid denies `/gap/ngc/v1/Query`.
        let (st_el_q, _, raw_el_q) = post_json(
            &app,
            "/gap/ngc/v1/Query",
            "key-operator",
            json!({
                "ctx": { "requestId": "r36-el-q", "tenantId": "acme", "remainingCostUnits": 100 },
                "operation": "kb.searchVectorsQueryEl",
                "arguments": { "space": "public_vec", "topK": 1 }
            }),
        )
        .await;
        assert_eq!(st_el_q, StatusCode::FORBIDDEN, "raw={raw_el_q}");
        assert!(calls.lock().unwrap().is_empty(), "0 upstream calls");

        // 6. Positive control: permitted `kb.searchVectorsOk` succeeds (`200 OK`).
        let (st_ok, _, raw_ok) = post_json(
            &app,
            "/gap/ngc/v1/Query",
            "key-operator",
            json!({
                "ctx": { "requestId": "r36-ok", "tenantId": "acme", "remainingCostUnits": 100 },
                "operation": "kb.searchVectorsOk",
                "arguments": { "space": "public_vec", "topK": 1 }
            }),
        )
        .await;
        assert_eq!(st_ok, StatusCode::OK, "raw={raw_ok}");
        assert_eq!(
            calls.lock().unwrap().clone(),
            vec!["Q:searchVectorsOk".to_owned()]
        );
    }

    // spec: FLOW-009, GQL-051
    #[tokio::test]
    async fn flow_009_gql_051_decide_approval_preserves_partial_and_errors_on_resume() {
        #[derive(Clone)]
        struct PartialResumeFactory {
            calls: Arc<std::sync::Mutex<Vec<String>>>,
        }
        impl BranchFactory for PartialResumeFactory {
            fn build_branch<'a>(
                &'a self,
                _server_file: &'a ServerFile,
                _branch_index: usize,
                branch: &'a gap_core::config::BranchSpec,
                _branch_uid: BranchUid,
            ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
                let bid = branch.id.as_str().to_owned();
                let calls = Arc::clone(&self.calls);
                Box::pin(async move {
                    let sdl = r#"
type MutOut { ok: Boolean! }
type Query { ping: String! }
type Mutation {
    irrevStep(id: ID!): MutOut! @sideEffect(level: IRREVERSIBLE)
    failMut(id: ID!): MutOut! @sideEffect(level: REVERSIBLE) @compensate(with: "compMut")
    compMut(id: ID!): MutOut! @sideEffect(level: REVERSIBLE)
}
"#;
                    let desc = ConnectorDescription {
                        connector_id: bid,
                        connector_version: "1.0.0".to_owned(),
                        ngc_version: gap_proto::NGC_WIRE_VERSION.to_owned(),
                        protocol: ProtoProtocol::Custom as i32,
                        spec_hash: String::new(),
                        capabilities: Some(Capabilities::default()),
                        limits: Some(Limits {
                            max_batch_size: 16,
                            max_in_flight: 16,
                            max_page_size: 100,
                            default_timeout_ms: 10_000,
                            max_response_bytes: 1_048_576,
                        }),
                        schema_sdl: sdl.to_owned(),
                        operations: vec![
                            OperationDescriptor {
                                name: "ping".to_owned(),
                                kind: OpKind::Query as i32,
                                description: "ping".to_owned(),
                                side_effect_hint: SideEffectHint::SeNone as i32,
                                ..OperationDescriptor::default()
                            },
                            OperationDescriptor {
                                name: "irrevStep".to_owned(),
                                kind: OpKind::Mutation as i32,
                                description: "irreversible step".to_owned(),
                                side_effect_hint: SideEffectHint::SeIrreversible as i32,
                                idempotent_hint: false,
                                supports_dry_run: true,
                                ..OperationDescriptor::default()
                            },
                            OperationDescriptor {
                                name: "failMut".to_owned(),
                                kind: OpKind::Mutation as i32,
                                description: "failing step".to_owned(),
                                side_effect_hint: SideEffectHint::SeReversible as i32,
                                idempotent_hint: true,
                                supports_dry_run: true,
                                compensation_operation: "compMut".to_owned(),
                                ..OperationDescriptor::default()
                            },
                            OperationDescriptor {
                                name: "compMut".to_owned(),
                                kind: OpKind::Mutation as i32,
                                description: "compensating step".to_owned(),
                                side_effect_hint: SideEffectHint::SeReversible as i32,
                                idempotent_hint: true,
                                supports_dry_run: true,
                                ..OperationDescriptor::default()
                            },
                        ],
                        meta: None,
                        auth: None,
                    };
                    let conn = MockConnector::new()
                        .on_describe(move |_, _| {
                            Ok(DescribeResponse {
                                not_modified: false,
                                description: Some(desc.clone()),
                            })
                        })
                        .on_mutate(move |req, _| {
                            calls.lock().unwrap().push(req.operation.clone());
                            if req.operation.ends_with("failMut") {
                                return Err(gap_core::error::NgcErrorInfo::new(
                                    gap_core::error::NgcErrorCode::UpstreamError,
                                    "simulated mutation failure",
                                ));
                            }
                            let mut out = Map::new();
                            out.insert("ok".to_owned(), Value::Bool(true));
                            Ok(MutateResponse {
                                outcome: MutationOutcome::OutcomeApplied as i32,
                                result: Some(json_map_to_prost_struct(&out)),
                                ..MutateResponse::default()
                            })
                        });
                    wrap_connector(&branch.id, conn).await
                })
            }
        }

        let dir = TempDir::new().unwrap();
        let pol_dir = setup_policies(dir.path(), None);
        let openapi_path = dir.path().join("shop.openapi.json");
        fs::write(
            &openapi_path,
            serde_json::to_vec(&json!({
                "openapi": "3.0.3",
                "info": { "title": "R37 Partial", "version": "1.0.0" },
                "paths": {}
            }))
            .unwrap(),
        )
        .unwrap();
        let sqlite_path = dir.path().join("state/gap.db");
        let hash_op = hex_encode(&blake3_hash(b"key-operator"));
        let hash_adm = hex_encode(&blake3_hash(b"key-admin"));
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
scopes = ["read:all", "mutate:run", "tasks:submit"]
[[api_keys]]
id = "admin"
key_hash = "{hash_adm}"
tenant = "acme"
scopes = ["read:all", "mutate:run", "tasks:decide", "admin:approval"]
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
        let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
        let asm = assemble_with_persisted_store(
            &sf,
            &PartialResumeFactory {
                calls: Arc::clone(&calls),
            },
            Arc::new(gap_ql::InMemoryPersistedStore::new()),
        )
        .await
        .unwrap();
        let app = gap_transport::router(Arc::clone(&asm.app_state));

        // 1. Wave 0 runs parallel s1 (irrevStep -> INPUT_REQUIRED) and s2 (failMut -> FAILED).
        let (st_run, b_run, raw_run) = post_json(
            &app,
            "/graphql",
            "key-operator",
            json!({
                "query": r#"mutation { gap { runPipeline(input: { saga: false, failFast: false, steps: [
                    { id: "s1", gapql: "mutation { irrevStep(id: \"1\") { ok } }" },
                    { id: "s2", gapql: "mutation { failMut(id: \"2\") { ok } }" }
                ] }) { taskId state partial pendingApproval { id } steps { id status errors { code message } } } } }"#
            }),
        )
        .await;
        assert_eq!(st_run, StatusCode::OK, "raw={raw_run}");
        assert_eq!(
            b_run["data"]["gap"]["runPipeline"]["state"], "INPUT_REQUIRED",
            "raw={raw_run}"
        );
        assert_eq!(
            b_run["data"]["gap"]["runPipeline"]["partial"], true,
            "raw={raw_run}"
        );
        assert_eq!(b_run["extensions"]["gap"]["partial"], true, "raw={raw_run}");
        let tid = b_run["data"]["gap"]["runPipeline"]["taskId"]
            .as_str()
            .expect("taskId")
            .to_owned();
        let aid = b_run["data"]["gap"]["runPipeline"]["pendingApproval"]["id"]
            .as_str()
            .expect("approvalId")
            .to_owned();

        // 2. Resume via decideApproval(APPROVE) with an Idempotency-Key.
        let dec_query = format!(
            r#"mutation {{ gap {{ decideApproval(taskId: "{tid}", approvalId: "{aid}", decision: APPROVE) {{ id state steps {{ id state error {{ code message }} }} error {{ code message }} }} }} }}"#
        );
        let send_decide = |idem_key: &str| {
            let app = app.clone();
            let q = dec_query.clone();
            let idem = idem_key.to_owned();
            async move {
                let req = Request::builder()
                    .method("POST")
                    .uri("/graphql")
                    .header(CONTENT_TYPE, "application/json")
                    .header(AUTHORIZATION, "Bearer key-admin")
                    .header("idempotency-key", idem)
                    .body(Body::from(json!({ "query": q }).to_string()))
                    .unwrap();
                let resp = app.oneshot(req).await.unwrap();
                let st = resp.status();
                let bytes = axum::body::to_bytes(resp.into_body(), 2 * 1024 * 1024)
                    .await
                    .unwrap();
                let raw = String::from_utf8_lossy(&bytes).into_owned();
                let val: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
                (st, val, raw)
            }
        };

        let (st_dec, b_dec, raw_dec) = send_decide("idem-r37-partial-resume").await;
        assert_eq!(st_dec, StatusCode::OK, "raw={raw_dec}");
        assert_eq!(
            b_dec["data"]["gap"]["decideApproval"]["state"], "COMPLETED",
            "raw={raw_dec}"
        );
        assert_eq!(
            b_dec["data"]["gap"]["decideApproval"]["steps"][0]["state"], "COMPLETED",
            "raw={raw_dec}"
        );
        assert_eq!(
            b_dec["data"]["gap"]["decideApproval"]["steps"][1]["state"], "FAILED",
            "raw={raw_dec}"
        );
        assert_eq!(
            b_dec["extensions"]["gap"]["partial"], true,
            "decideApproval must preserve extensions.gap.partial=true when settled sibling failed: {raw_dec}"
        );
        let errs = b_dec["errors"]
            .as_array()
            .expect("decideApproval must preserve top-level errors[] for failed sibling");
        assert!(
            errs.iter().any(|e| {
                e["path"] == json!(["s2"])
                    && e["message"]
                        .as_str()
                        .unwrap_or("")
                        .contains("simulated mutation failure")
            }),
            "expected s2 failure in top-level errors[]: {raw_dec}"
        );

        // 3. Idempotent replay MUST also preserve `extensions.gap.partial == true` and `errors[]`.
        let (st_rep, b_rep, raw_rep) = send_decide("idem-r37-partial-resume").await;
        assert_eq!(st_rep, StatusCode::OK, "raw={raw_rep}");
        assert_eq!(
            b_rep["extensions"]["gap"]["partial"], true,
            "idempotent replay must preserve extensions.gap.partial=true: {raw_rep}"
        );
        let rep_errs = b_rep["errors"]
            .as_array()
            .expect("idempotent replay must preserve top-level errors[]");
        assert!(
            rep_errs.iter().any(|e| {
                e["path"] == json!(["s2"])
                    && e["message"]
                        .as_str()
                        .unwrap_or("")
                        .contains("simulated mutation failure")
            }),
            "expected s2 failure in replayed top-level errors[]: {raw_rep}"
        );
    }

    // spec: FLOW-007, SEC-021
    #[tokio::test]
    async fn flow_007_sec_021_submit_task_delegate_enforces_classification_element_and_space_cedar()
    {
        let dir = TempDir::new().unwrap();
        let extra = r#"
@id("forbid-delegate-branch-r37")
forbid (
    principal,
    action in [Action::"Execute", Action::"Mutate"],
    resource
) when {
    resource.branch == "shop"
};
@id("forbid-delegate-elem-r37")
forbid (
    principal,
    action == Action::"Execute",
    resource is Element
) when {
    resource.id == "kb.run"
};
@id("forbid-delegate-space-r37")
forbid (
    principal,
    action == Action::"Execute",
    resource is EmbeddingSpace
) when {
    resource.id == "restricted_space"
};
"#;
        let pol_dir = setup_policies(dir.path(), Some(extra));
        let sf = write_r36_toml(dir.path(), &pol_dir, false);
        let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
        let shop_calls = Arc::new(AtomicUsize::new(0));
        let asm = assemble_with_persisted_store(
            &sf,
            &R36VectorFactory {
                calls: Arc::clone(&calls),
                shop_calls,
            },
            Arc::new(gap_ql::InMemoryPersistedStore::new()),
        )
        .await
        .unwrap();
        let app = gap_transport::router(Arc::clone(&asm.app_state));

        // 1. Forbidden branch via Delegate must fail closed pre-execution (403).
        let (st_pii, b_pii, raw_pii) = post_json(
            &app,
            "/graphql",
            "key-operator",
            json!({
                "query": r#"mutation { gap { submitTask(input: { strategy: DAG, steps: [{ id: "d1", delegate: { branch: "shop", message: { topK: 1 } } }] }) { id state } } }"#
            }),
        )
        .await;
        assert_eq!(st_pii, StatusCode::FORBIDDEN, "raw={raw_pii}");
        assert_eq!(b_pii["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN");

        // 2. Forbidden EmbeddingSpace (`restricted_space`) via Delegate must fail closed (403).
        let (st_sp, b_sp, raw_sp) = post_json(
            &app,
            "/graphql",
            "key-operator",
            json!({
                "query": r#"mutation { gap { submitTask(input: { strategy: DAG, steps: [{ id: "d3", delegate: { branch: "kb", message: { space: "restricted_space" } } }] }) { id state } } }"#
            }),
        )
        .await;
        assert_eq!(st_sp, StatusCode::FORBIDDEN, "raw={raw_sp}");
        assert_eq!(b_sp["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN");

        // 3. Forbidden Element (`kb.run`) via Delegate must fail closed (403).
        let (st_el, b_el, raw_el) = post_json(
            &app,
            "/graphql",
            "key-operator",
            json!({
                "query": r#"mutation { gap { submitTask(input: { strategy: DAG, steps: [{ id: "d2", delegate: { branch: "kb", message: { space: "public_vec" } } }] }) { id state } } }"#
            }),
        )
        .await;
        assert_eq!(st_el, StatusCode::FORBIDDEN, "raw={raw_el}");
        assert_eq!(b_el["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN");

        // 4. Unknown branch without explicit forbid reaches TaskEngine and fails closed with GAP_UNSUPPORTED_FEATURE.
        let (st_ok, b_ok, raw_ok) = post_json(
            &app,
            "/graphql",
            "key-operator",
            json!({
                "query": r#"mutation { gap { submitTask(input: { strategy: SINGLE, steps: [{ id: "d4", delegate: { branch: "remote_agent", message: { task: "ping" } } }] }) { id state error { code message } } } }"#
            }),
        )
        .await;
        assert_eq!(st_ok, StatusCode::OK, "raw={raw_ok}");
        assert_eq!(
            b_ok["data"]["gap"]["submitTask"]["state"], "FAILED",
            "raw={raw_ok}"
        );
        assert_eq!(
            b_ok["data"]["gap"]["submitTask"]["error"]["code"], "GAP_UNSUPPORTED_FEATURE",
            "raw={raw_ok}"
        );
    }
}

mod tier5_r38_p2_regressions {
    use std::collections::BTreeMap;
    use std::fs;
    use std::path::Path;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use axum::Router;
    use axum::body::Body;
    use axum::http::header::{AUTHORIZATION, CONTENT_TYPE};
    use axum::http::{Request, StatusCode};
    use futures_util::stream;
    use gap_core::ids::BranchUid;
    use gap_core::snapshot::BranchStatus;
    use gap_core::traits::BoxFuture;
    use gap_ngc_sdk::error::json_map_to_prost_struct;
    use gap_ngc_sdk::mock::MockConnector;
    use gap_proto::ngc::v1::{
        Capabilities, Complete, ConnectorDescription, DescribeResponse, Limits, OpKind,
        OperationDescriptor, Protocol as ProtoProtocol, QueryResponse, RowSetChunk, SideEffectHint,
        query_response,
    };
    use gap_sec::crypto::{blake3_hash, hex_encode};
    use gap_server::assemble::{
        BranchBuildError, BranchFactory, BranchRuntime, ServerFile, assemble, assemble_default,
        assemble_with_persisted_store, wrap_connector,
    };
    use gap_server::run::{Shutdown, serve_dual_stack_with_shutdown};
    use gap_transport::{Http3TlsConfig, ServeOptions, TcpTlsConfig, serve_tls};
    use serde_json::{Value, json};
    use tempfile::TempDir;
    use tower::ServiceExt as _;

    fn repo_root() -> std::path::PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .canonicalize()
            .expect("canonical repo root")
    }

    fn setup_policies(
        dir: &Path,
        extra_cedar: Option<&str>,
        with_t2_permit: bool,
    ) -> std::path::PathBuf {
        let dst = dir.join("policies");
        fs::create_dir_all(&dst).unwrap();
        let src = repo_root().join("policies");
        fs::copy(
            src.join("schema.cedarschema"),
            dst.join("schema.cedarschema"),
        )
        .unwrap();
        fs::copy(src.join("default.cedar"), dst.join("01_default.cedar")).unwrap();
        if with_t2_permit {
            fs::write(
                dst.join("02_permit_test.cedar"),
                r#"
@id("permit-all-r38-p2")
permit (
    principal,
    action in [Action::"Discover", Action::"Execute", Action::"Mutate", Action::"SubmitTask", Action::"DecideApproval"],
    resource
) when {
    principal.tenant == resource.tenant
};
"#,
            )
            .unwrap();
        }
        if let Some(extra) = extra_cedar {
            fs::write(dst.join("03_extra.cedar"), extra).unwrap();
        }
        dst
    }

    async fn post_json(
        app: &Router,
        uri: &str,
        bearer: &str,
        body: Value,
    ) -> (StatusCode, Value, String) {
        let req = Request::builder()
            .method("POST")
            .uri(uri)
            .header(CONTENT_TYPE, "application/json")
            .header(AUTHORIZATION, format!("Bearer {bearer}"))
            .body(Body::from(body.to_string()))
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), 2 * 1024 * 1024)
            .await
            .unwrap();
        let raw = String::from_utf8_lossy(&bytes).into_owned();
        let parsed: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, parsed, raw)
    }

    #[derive(Clone)]
    struct ShopOnlyFactory {
        shop_calls: Arc<AtomicUsize>,
    }

    impl BranchFactory for ShopOnlyFactory {
        fn build_branch<'a>(
            &'a self,
            _server_file: &'a ServerFile,
            _branch_index: usize,
            branch: &'a gap_core::config::BranchSpec,
            _branch_uid: BranchUid,
        ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
            let bid = branch.id.as_str().to_owned();
            let shop_calls = Arc::clone(&self.shop_calls);
            Box::pin(async move {
                let sdl = r#"
type Order { id: ID! sku: String! }
type Query {
    orders: [Order!]! @cost(weight: 1)
}
"#;
                let desc = ConnectorDescription {
                    connector_id: bid,
                    connector_version: "1.0.0".to_owned(),
                    ngc_version: "gap/0.1".to_owned(),
                    protocol: ProtoProtocol::Grpc as i32,
                    spec_hash: "aa".repeat(32),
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
                        let row = json!({ "id": "ord-1", "sku": "restricted_space" });
                        Ok(Box::pin(stream::iter(vec![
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
                        ])))
                    });
                wrap_connector(&branch.id, conn).await
            })
        }
    }

    // spec: FED-005, ING-052
    #[tokio::test]
    async fn r38_p2_bug1_fetch_remote_describe_polls_https_http_peer_to_quarantined() {
        let dir = TempDir::new().unwrap();
        let pol_dir = setup_policies(dir.path(), None, true);
        let (cert_pem, key_pem) = Http3TlsConfig::self_signed_pem_with_spiffe_for_dev(
            &["localhost".to_owned(), "127.0.0.1".to_owned()],
            "spiffe://cluster.local/ns/gap/sa/http-drift-peer",
        )
        .unwrap();
        let peer_tls = TcpTlsConfig::from_pem(
            cert_pem.as_bytes(),
            key_pem.as_bytes(),
            Some(cert_pem.as_bytes()),
            true,
        )
        .unwrap();

        let describe_hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = Arc::clone(&describe_hits);
        let peer_app = Router::new().route(
            "/gap/ngc/v1/Describe",
            axum::routing::post(move || {
                let hits = Arc::clone(&hits_clone);
                async move {
                    let hit = hits.fetch_add(1, Ordering::SeqCst) + 1;
                    let (sdl, hash) = if hit == 1 {
                        (
                            "type Order { id: ID! sku: String! }\ntype Query { orders(first: Int): [Order!]! }",
                            "11".repeat(32),
                        )
                    } else {
                        (
                            "type Order { id: ID! sku: Int! }\ntype Query { orders(first: Int): [Order!]! }",
                            "22".repeat(32),
                        )
                    };
                    let resp_json = json!({
                        "notModified": false,
                        "description": {
                            "connectorId": "peer_http",
                            "connectorVersion": format!("1.0.{hit}"),
                            "ngcVersion": "gap/0.1",
                            "protocol": 2,
                            "specHash": hash,
                            "schemaSdl": sdl,
                            "operations": [{
                                "name": "orders",
                                "kind": 1,
                                "description": "orders",
                                "sideEffectHint": 1,
                                "idempotentHint": true,
                                "costWeight": 1,
                                "annotations": {
                                    gap_ngc_peer::ANN_PEER_NODE_ID: "http-drift-node"
                                }
                            }]
                        }
                    });
                    axum::Json(resp_json)
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let srv_task = tokio::spawn(async move {
            let _ = serve_tls(
                listener,
                peer_app,
                async move {
                    let _ = stop_rx.await;
                },
                ServeOptions::default(),
                peer_tls,
            )
            .await;
        });

        let hash_op = hex_encode(&blake3_hash(b"key-operator"));
        let toml = format!(
            r#"
profile = "dev"
[gateway]
default_tenant = "default"
[storage]
sqlite_path = "{}"
[security]
policy_dir = "{}"
[auth]
allow_anonymous = false
[federation]
inbound_enabled = false
node_id = "agg-node"
[federation.mtls]
require_client_cert = true
ca_cert_secret = "env://R38_PEER_CA"
cert_secret = "env://R38_CLI_CERT"
key_secret = "env://R38_CLI_KEY"
[[api_keys]]
id = "operator"
key_hash = "{hash_op}"
tenant = "default"
scopes = ["read:all"]
[[branches]]
id = "peer_http"
protocol = "peer"
trust = "T2"
[branches.peer]
endpoint = "https://{addr}"
transport = "http"
allow_insecure = true
pinned_spiffe_id = "spiffe://cluster.local/ns/gap/sa/http-drift-peer"
"#,
            dir.path().join("state/gap.db").display(),
            pol_dir.display(),
        );
        let toml_path = dir.path().join("gap.toml");
        fs::write(&toml_path, toml).unwrap();
        let mut env_map = BTreeMap::new();
        env_map.insert("R38_PEER_CA".to_owned(), cert_pem.clone());
        env_map.insert("R38_CLI_CERT".to_owned(), cert_pem);
        env_map.insert("R38_CLI_KEY".to_owned(), key_pem);
        env_map.insert("GAP_DRIFT_POLL_INTERVAL_MS".to_owned(), "40".to_owned());
        let sf = ServerFile::load_with_env(&toml_path, env_map).unwrap();

        let asm = assemble_default(&sf)
            .await
            .expect("initial https HTTP peer assemble");
        assert_eq!(describe_hits.load(Ordering::SeqCst), 1);

        let mut quarantined = false;
        for _ in 0..40 {
            tokio::time::sleep(Duration::from_millis(50)).await;
            let snap = asm.app_state.snapshot.pin();
            if snap
                .branches
                .values()
                .any(|b| b.id.as_str() == "peer_http" && b.status == BranchStatus::Quarantined)
            {
                quarantined = true;
                break;
            }
        }
        let final_hits = describe_hits.load(Ordering::SeqCst);
        assert!(
            final_hits >= 2,
            "https:// HTTP peer drift poll must reach Describe over TLS, hits={final_hits}"
        );
        assert!(
            quarantined,
            "https:// HTTP peer breaking schema change must transition branch to Quarantined"
        );

        let _ = stop_tx.send(());
        let _ = srv_task.await;
    }

    // spec: FED-008, SEC-001
    #[tokio::test]
    async fn r38_p2_bug2_pinned_spiffe_id_enforced_for_http_and_grpc_peers() {
        let dir = TempDir::new().unwrap();
        let pol_dir = setup_policies(dir.path(), None, true);

        let (rogue_cert, rogue_key) = Http3TlsConfig::self_signed_pem_with_spiffe_for_dev(
            &["localhost".to_owned(), "127.0.0.1".to_owned()],
            "spiffe://cluster.local/ns/gap/sa/rogue-peer",
        )
        .unwrap();
        let (no_uri_cert, no_uri_key) = Http3TlsConfig::self_signed_pem_for_dev(&[
            "localhost".to_owned(),
            "127.0.0.1".to_owned(),
        ])
        .unwrap();

        let start_peer = |sub: &str, cert: String, key: String| {
            let p_dir = dir.path().join(sub);
            fs::create_dir_all(&p_dir).unwrap();
            let oa = p_dir.join("shop.openapi.json");
            fs::write(
                &oa,
                serde_json::to_vec(&json!({
                    "openapi": "3.0.3",
                    "info": { "title": "PeerShop", "version": "1.0.0" },
                    "paths": {}
                }))
                .unwrap(),
            )
            .unwrap();
            let ca_p = p_dir.join("ca.pem");
            let crt_p = p_dir.join("srv.crt");
            let key_p = p_dir.join("srv.key");
            fs::write(&ca_p, &cert).unwrap();
            fs::write(&crt_p, &cert).unwrap();
            fs::write(&key_p, &key).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                for p in [&ca_p, &crt_p, &key_p] {
                    fs::set_permissions(p, fs::Permissions::from_mode(0o600)).unwrap();
                }
            }
            let hash_op = hex_encode(&blake3_hash(b"key-operator"));
            let toml = format!(
                r#"
profile = "dev"
[gateway]
default_tenant = "default"
[storage]
sqlite_path = "{}"
[security]
policy_dir = "{}"
[auth]
allow_anonymous = false
[server]
tls_cert_secret = "file://{}"
tls_key_secret = "file://{}"
[federation]
inbound_enabled = true
node_id = "peer-{sub}"
[federation.mtls]
require_client_cert = true
ca_cert_secret = "file://{}"
cert_secret = "file://{}"
key_secret = "file://{}"
[[api_keys]]
id = "spiffe://cluster.local/ns/gap/sa/rogue-peer"
key_hash = "{hash_op}"
tenant = "default"
scopes = ["read:all"]
[[api_keys]]
id = "operator"
key_hash = "{hash_op}"
tenant = "default"
scopes = ["read:all"]
[[branches]]
id = "shop"
protocol = "openapi"
trust = "T0"
[branches.openapi]
spec = "shop.openapi.json"
base_url = "https://shop.mock.local"
"#,
                p_dir.join("state/gap.db").display(),
                pol_dir.display(),
                crt_p.display(),
                key_p.display(),
                ca_p.display(),
                crt_p.display(),
                key_p.display(),
            );
            let toml_p = p_dir.join("gap.toml");
            fs::write(&toml_p, toml).unwrap();
            let sf = ServerFile::load(&toml_p).unwrap();
            (sf, cert, key)
        };

        let (sf_rogue, rogue_ca, rogue_key_pem) = start_peer("rogue", rogue_cert, rogue_key);
        let asm_rogue = assemble(
            &sf_rogue,
            &ShopOnlyFactory {
                shop_calls: Arc::new(AtomicUsize::new(0)),
            },
        )
        .await
        .unwrap();
        assert!(asm_rogue.tcp_tls().is_some());
        let rogue_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let rogue_addr = rogue_listener.local_addr().unwrap();
        let (rogue_tx, rogue_rx) = tokio::sync::mpsc::channel(2);
        let rogue_shutdown =
            Shutdown::with_signals(Arc::clone(&asm_rogue.draining), rogue_rx, Arc::new(|_| {}));
        let rogue_task = tokio::spawn(async move {
            let _ = serve_dual_stack_with_shutdown(asm_rogue, rogue_listener, None, rogue_shutdown)
                .await;
        });

        let (sf_nouri, nouri_ca, nouri_key_pem) = start_peer("nouri", no_uri_cert, no_uri_key);
        let asm_nouri = assemble(
            &sf_nouri,
            &ShopOnlyFactory {
                shop_calls: Arc::new(AtomicUsize::new(0)),
            },
        )
        .await
        .unwrap();
        assert!(asm_nouri.tcp_tls().is_some());
        let nouri_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let nouri_addr = nouri_listener.local_addr().unwrap();
        let (nouri_tx, nouri_rx) = tokio::sync::mpsc::channel(2);
        let nouri_shutdown =
            Shutdown::with_signals(Arc::clone(&asm_nouri.draining), nouri_rx, Arc::new(|_| {}));
        let nouri_task = tokio::spawn(async move {
            let _ = serve_dual_stack_with_shutdown(asm_nouri, nouri_listener, None, nouri_shutdown)
                .await;
        });

        for transport_kind in ["http", "grpc"] {
            // 1. Mismatched pinned_spiffe_id must fail closed on both HTTP and gRPC.
            let a_dir = dir.path().join(format!("agg_mismatch_{transport_kind}"));
            fs::create_dir_all(&a_dir).unwrap();
            let hash_op = hex_encode(&blake3_hash(b"key-operator"));
            let a_toml = format!(
                r#"
profile = "dev"
[gateway]
default_tenant = "default"
[storage]
sqlite_path = "{}"
[security]
policy_dir = "{}"
[auth]
allow_anonymous = false
[federation]
inbound_enabled = false
node_id = "agg"
[federation.mtls]
require_client_cert = true
ca_cert_secret = "env://R38_CA"
cert_secret = "env://R38_CLI_CERT"
key_secret = "env://R38_CLI_KEY"
[[api_keys]]
id = "operator"
key_hash = "{hash_op}"
tenant = "default"
scopes = ["read:all"]
[[branches]]
id = "peer_b"
protocol = "peer"
trust = "T1"
[branches.peer]
endpoint = "https://{rogue_addr}"
transport = "{transport_kind}"
allow_insecure = true
pinned_spiffe_id = "spiffe://cluster.local/ns/gap/sa/expected-peer"
"#,
                a_dir.join("state/gap.db").display(),
                pol_dir.display(),
            );
            let a_path = a_dir.join("gap.toml");
            fs::write(&a_path, a_toml).unwrap();
            let mut env_map = BTreeMap::new();
            env_map.insert("R38_CA".to_owned(), rogue_ca.clone());
            env_map.insert("R38_CLI_CERT".to_owned(), rogue_ca.clone());
            env_map.insert("R38_CLI_KEY".to_owned(), rogue_key_pem.clone());
            let sf_a = ServerFile::load_with_env(&a_path, env_map).unwrap();
            let err = assemble_default(&sf_a)
                .await
                .expect_err("mismatched pinned_spiffe_id must reject TLS handshake");
            assert!(
                err.to_string().contains("pinned_spiffe_id")
                    || err.to_string().contains("SAN URI")
                    || err.to_string().contains("TLS")
                    || err.to_string().contains("peer"),
                "unexpected error for {transport_kind} mismatch: {err}"
            );

            // 2. Absent SAN URI on peer certificate must fail closed when pinned_spiffe_id is configured.
            let b_dir = dir.path().join(format!("agg_nouri_{transport_kind}"));
            fs::create_dir_all(&b_dir).unwrap();
            let b_toml = format!(
                r#"
profile = "dev"
[gateway]
default_tenant = "default"
[storage]
sqlite_path = "{}"
[security]
policy_dir = "{}"
[auth]
allow_anonymous = false
[federation]
inbound_enabled = false
node_id = "agg"
[federation.mtls]
require_client_cert = true
ca_cert_secret = "env://R38_CA"
cert_secret = "env://R38_CLI_CERT"
key_secret = "env://R38_CLI_KEY"
[[api_keys]]
id = "operator"
key_hash = "{hash_op}"
tenant = "default"
scopes = ["read:all"]
[[branches]]
id = "peer_b"
protocol = "peer"
trust = "T1"
[branches.peer]
endpoint = "https://{nouri_addr}"
transport = "{transport_kind}"
allow_insecure = true
pinned_spiffe_id = "spiffe://cluster.local/ns/gap/sa/expected-peer"
"#,
                b_dir.join("state/gap.db").display(),
                pol_dir.display(),
            );
            let b_path = b_dir.join("gap.toml");
            fs::write(&b_path, b_toml).unwrap();
            let mut env_nouri = BTreeMap::new();
            env_nouri.insert("R38_CA".to_owned(), nouri_ca.clone());
            env_nouri.insert("R38_CLI_CERT".to_owned(), nouri_ca.clone());
            env_nouri.insert("R38_CLI_KEY".to_owned(), nouri_key_pem.clone());
            let sf_b = ServerFile::load_with_env(&b_path, env_nouri).unwrap();
            assert!(
                assemble_default(&sf_b).await.is_err(),
                "absent SAN URI must reject {transport_kind} handshake when pinned_spiffe_id is set"
            );

            // 3. Exact SPIFFE SAN URI match succeeds on both HTTP and gRPC.
            let c_dir = dir.path().join(format!("agg_match_{transport_kind}"));
            fs::create_dir_all(&c_dir).unwrap();
            let c_toml = format!(
                r#"
profile = "dev"
[gateway]
default_tenant = "default"
[storage]
sqlite_path = "{}"
[security]
policy_dir = "{}"
[auth]
allow_anonymous = false
[federation]
inbound_enabled = false
node_id = "agg"
[federation.mtls]
require_client_cert = true
ca_cert_secret = "env://R38_CA"
cert_secret = "env://R38_CLI_CERT"
key_secret = "env://R38_CLI_KEY"
[[api_keys]]
id = "operator"
key_hash = "{hash_op}"
tenant = "default"
scopes = ["read:all"]
[[branches]]
id = "peer_b"
protocol = "peer"
trust = "T1"
[branches.peer]
endpoint = "https://{rogue_addr}"
transport = "{transport_kind}"
allow_insecure = true
pinned_spiffe_id = "spiffe://cluster.local/ns/gap/sa/rogue-peer"
"#,
                c_dir.join("state/gap.db").display(),
                pol_dir.display(),
            );
            let c_path = c_dir.join("gap.toml");
            fs::write(&c_path, c_toml).unwrap();
            let mut env_ok = BTreeMap::new();
            env_ok.insert("R38_CA".to_owned(), rogue_ca.clone());
            env_ok.insert("R38_CLI_CERT".to_owned(), rogue_ca.clone());
            env_ok.insert("R38_CLI_KEY".to_owned(), rogue_key_pem.clone());
            let sf_c = ServerFile::load_with_env(&c_path, env_ok).unwrap();
            let asm_c = assemble_default(&sf_c).await.unwrap_or_else(|e| {
                panic!("exact pinned_spiffe_id match must succeed ({transport_kind}): {e}")
            });
            let app_c = gap_transport::router(Arc::clone(&asm_c.app_state));
            let (st, body, raw) = post_json(
                &app_c,
                "/graphql",
                "key-operator",
                json!({ "query": "{ peer_b_shop_orders { id sku } }" }),
            )
            .await;
            assert_eq!(st, StatusCode::OK, "raw={raw}");
            assert_eq!(
                body["data"]["peer_b_shop_orders"][0]["id"], "ord-1",
                "raw={raw}"
            );
        }

        let _ = rogue_tx.send(()).await;
        let _ = nouri_tx.send(()).await;
        let _ = rogue_task.await;
        let _ = nouri_task.await;
    }

    // spec: FLOW-007, SEC-021, VEC-008
    #[tokio::test]
    async fn r38_p2_bug3_delegate_unknown_branch_enforces_space_element_and_default_deny_in_dag() {
        let write_toml = |dir: &Path, pol_dir: &Path| -> ServerFile {
            let oa = dir.join("shop.openapi.json");
            fs::write(
                &oa,
                serde_json::to_vec(&json!({
                    "openapi": "3.0.3",
                    "info": { "title": "R38 Bug3", "version": "1.0.0" },
                    "paths": {}
                }))
                .unwrap(),
            )
            .unwrap();
            let hash_op = hex_encode(&blake3_hash(b"key-operator"));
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
scopes = ["read:all", "mutate:run", "tasks:submit"]
[[branches]]
id = "shop"
protocol = "openapi"
trust = "T0"
[branches.openapi]
spec = "shop.openapi.json"
base_url = "https://shop.mock.local"
"#,
                dir.join("state/gap.db").display(),
                pol_dir.display(),
            );
            let tp = dir.join("gap.toml");
            fs::write(&tp, toml).unwrap();
            ServerFile::load(&tp).unwrap()
        };

        // Case A: Default-deny under `policies/default.cedar` (no T2 permit for operator)
        // must reject multi-step DAG pre-execution before `s1` (`shop.orders`) runs.
        {
            let dir = TempDir::new().unwrap();
            let pol_dir = setup_policies(dir.path(), None, false);
            let sf = write_toml(dir.path(), &pol_dir);
            let shop_calls = Arc::new(AtomicUsize::new(0));
            let asm = assemble_with_persisted_store(
                &sf,
                &ShopOnlyFactory {
                    shop_calls: Arc::clone(&shop_calls),
                },
                Arc::new(gap_ql::InMemoryPersistedStore::new()),
            )
            .await
            .unwrap();
            let app = gap_transport::router(Arc::clone(&asm.app_state));
            let (st, body, raw) = post_json(
                &app,
                "/graphql",
                "key-operator",
                json!({
                    "query": r#"mutation { gap { submitTask(input: { strategy: DAG, steps: [
                        { id: "s1", gapql: "{ orders { id sku } }" },
                        { id: "d1", dependsOn: ["s1"], delegate: { branch: "remote_agent", message: { task: "ping" } } }
                    ] }) { id state } } }"#
                }),
            )
            .await;
            assert_eq!(st, StatusCode::FORBIDDEN, "raw={raw}");
            assert_eq!(body["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN");
            assert_eq!(
                shop_calls.load(Ordering::SeqCst),
                0,
                "s1 must NOT execute when d1 fails default-deny pre-authz"
            );
        }

        // Case B & C & D: With T2 permit + explicit forbid on EmbeddingSpace and Element::"Query.run".
        let dir = TempDir::new().unwrap();
        let extra = r#"
@id("forbid-space-r38")
forbid (
    principal,
    action == Action::"Execute",
    resource is EmbeddingSpace
) when {
    resource.id == "restricted_space"
};
@id("forbid-element-query-run-r38")
forbid (
    principal,
    action == Action::"Execute",
    resource is Element
) when {
    resource.id == "Query.run"
};
"#;
        let pol_dir = setup_policies(dir.path(), Some(extra), true);
        let sf = write_toml(dir.path(), &pol_dir);
        let shop_calls = Arc::new(AtomicUsize::new(0));
        let asm = assemble_with_persisted_store(
            &sf,
            &ShopOnlyFactory {
                shop_calls: Arc::clone(&shop_calls),
            },
            Arc::new(gap_ql::InMemoryPersistedStore::new()),
        )
        .await
        .unwrap();
        let app = gap_transport::router(Arc::clone(&asm.app_state));

        // B. Forbidden EmbeddingSpace on unknown-branch Delegate must reject DAG pre-execution.
        let (st_sp, b_sp, raw_sp) = post_json(
            &app,
            "/graphql",
            "key-operator",
            json!({
                "query": r#"mutation { gap { submitTask(input: { strategy: DAG, steps: [
                    { id: "s1", gapql: "{ orders { id sku } }" },
                    { id: "d1", dependsOn: ["s1"], delegate: { branch: "remote_agent", message: { space: "restricted_space" } } }
                ] }) { id state } } }"#
            }),
        )
        .await;
        assert_eq!(st_sp, StatusCode::FORBIDDEN, "raw={raw_sp}");
        assert_eq!(b_sp["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN");
        assert_eq!(shop_calls.load(Ordering::SeqCst), 0);

        // C. Forbidden Element (`Query.run`) on unknown-branch Delegate must reject DAG pre-execution.
        let (st_el, b_el, raw_el) = post_json(
            &app,
            "/graphql",
            "key-operator",
            json!({
                "query": r#"mutation { gap { submitTask(input: { strategy: DAG, steps: [
                    { id: "s1", gapql: "{ orders { id sku } }" },
                    { id: "d1", dependsOn: ["s1"], delegate: { branch: "remote_agent", message: { space: "public_vec" } } }
                ] }) { id state } } }"#
            }),
        )
        .await;
        assert_eq!(st_el, StatusCode::FORBIDDEN, "raw={raw_el}");
        assert_eq!(b_el["errors"][0]["extensions"]["code"], "GAP_FORBIDDEN");
        assert_eq!(shop_calls.load(Ordering::SeqCst), 0);

        // D. Dynamic `$space` binding into Delegate must fail pre-execution validation with 0 shop calls.
        let (st_dyn, b_dyn, raw_dyn) = post_json(
            &app,
            "/graphql",
            "key-operator",
            json!({
                "query": r#"mutation { gap { submitTask(input: { strategy: DAG, steps: [
                    { id: "s1", gapql: "{ orders { id sku } }" },
                    { id: "d1", dependsOn: ["s1"], delegate: { branch: "remote_agent", message: { task: "ping" } }, bindings: [{ fromStep: "s1", path: "/0/sku", toVar: "$space", mode: VALUE }] }
                ] }) { id state } } }"#
            }),
        )
        .await;
        assert_eq!(st_dyn, StatusCode::UNPROCESSABLE_ENTITY, "raw={raw_dyn}");
        assert_eq!(
            b_dyn["errors"][0]["extensions"]["code"],
            "GAP_VALIDATION_ERROR"
        );
        assert_eq!(shop_calls.load(Ordering::SeqCst), 0);
    }
}
