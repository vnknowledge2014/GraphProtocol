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
            let op =
                |name: &str, kind: OpKind, se: SideEffectHint, comp: &str| OperationDescriptor {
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
        body["data"]["gap"]["runPipeline"]["steps"][0]["data"]["createPiiOrder"]["leaked"], "***",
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
    let (st1, body1, raw1) = post_graphql(&app, "key-operator", json!({ "query": q_iface })).await;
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
    let (st3, body3, raw3) = post_graphql(&app, "key-operator", json!({ "query": q_union })).await;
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
                            ord.insert("customerId".to_owned(), Value::String("cust-0".to_owned()));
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
                                cust.insert("id".to_owned(), Value::String("cust-0".to_owned()));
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
    let (st, body, raw) = post_graphql(&app, "key-operator", json!({ "query": q_probe3 })).await;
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
                            ord.insert("customerId".to_owned(), Value::String("cust-0".to_owned()));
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
                                cust.insert("id".to_owned(), Value::String("cust-0".to_owned()));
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
                        details.insert("ssn".to_owned(), Value::String("999-88-7777".to_owned()));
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
        body["data"]["gap"]["runPipeline"]["steps"][0]["data"]["doMut"]["details"]["ssn"], "***",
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

    // Omitted `__typename` on `Interface` must fail closed (`data: null` + `GAP_TYPE_MISMATCH` / `GAP_FORBIDDEN`).
    omit_typename.store(true, Ordering::SeqCst);
    let q_no_tn = "{ accounts { id email secretNote } }";
    let (st2, body2, raw2) = post_graphql(&app, "key-operator", json!({ "query": q_no_tn })).await;
    assert_eq!(st2, StatusCode::OK, "raw={raw2}");
    assert!(
        body2["data"].is_null(),
        "omitted __typename on Interface must fail closed with data: null: {raw2}"
    );
    let err_codes: Vec<&str> = body2["errors"]
        .as_array()
        .expect("errors array")
        .iter()
        .filter_map(|e| e["extensions"]["code"].as_str())
        .collect();
    assert!(
        err_codes.contains(&"GAP_TYPE_MISMATCH"),
        "expected GAP_TYPE_MISMATCH on omitted __typename: {raw2}"
    );
    assert!(
        err_codes.contains(&"GAP_FORBIDDEN"),
        "expected GAP_FORBIDDEN on omitted __typename: {raw2}"
    );
    assert!(
        !raw2.contains("alice@secret.com")
            && !raw2.contains("SECRET_NOTE")
            && !raw2.contains("bob@public.com")
            && !raw2.contains("PUBLIC_OK"),
        "omitted __typename on Interface leaked implementor fields: {raw2}"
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
                            ord.insert("customerId".to_owned(), Value::String("cust-0".to_owned()));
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
                                cust.insert("id".to_owned(), Value::String("cust-0".to_owned()));
                                cust.insert("orgId".to_owned(), Value::String("org-9".to_owned()));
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
    let q_inner_skip =
        "{ orders(first: 1) { id cust: customer { id org @skip(if: true) { id name taxId } } } }";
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
