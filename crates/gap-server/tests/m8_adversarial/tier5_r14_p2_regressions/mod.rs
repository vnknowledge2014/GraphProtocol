//! Shared fixtures and helpers for `tier5_r14_p2_regressions` adversarial regression tests.
#![allow(dead_code, unused_imports)]

pub(super) use std::collections::HashMap;
pub(super) use std::fs;
pub(super) use std::path::Path;
pub(super) use std::sync::Arc;
pub(super) use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

pub(super) use axum::Router;
pub(super) use axum::body::Body;
pub(super) use axum::http::header::{AUTHORIZATION, CONTENT_TYPE};
pub(super) use axum::http::{Request, StatusCode};
pub(super) use futures_util::stream;
pub(super) use gap_core::ids::BranchUid;
pub(super) use gap_core::traits::BoxFuture;
pub(super) use gap_ngc_sdk::error::json_map_to_prost_struct;
pub(super) use gap_ngc_sdk::mock::MockConnector;
pub(super) use gap_proto::ngc::v1::{
    Capabilities, Complete, ConnectorDescription, DescribeResponse, Limits, MutateResponse,
    MutationOutcome, OpKind, OperationDescriptor, Protocol as ProtoProtocol, QueryResponse,
    RowSetChunk, SideEffectHint, query_response,
};
pub(super) use gap_sec::crypto::{blake3_hash, hex_encode};
pub(super) use gap_server::assemble::{
    BranchBuildError, BranchFactory, BranchRuntime, ServerFile, assemble, wrap_connector,
};
pub(super) use serde_json::{Map, Value, json};
pub(super) use tempfile::TempDir;
pub(super) use tower::ServiceExt;

mod r14_r15;
mod r16;

pub(super) fn repo_root() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("canonical repo root")
}

pub(super) fn setup_policies(dir: &Path, extra_cedar: Option<&str>) -> std::path::PathBuf {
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

pub(super) async fn post_graphql(
    app: &Router,
    token: &str,
    body: Value,
) -> (StatusCode, Value, String) {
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
pub(super) struct PolyAuthzShopFactory {
    pub(super) omit_typename: Arc<AtomicBool>,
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
                                res.insert("id".to_owned(), Value::String("mut-hit-2".to_owned()));
                                res.insert("label".to_owned(), Value::String("pub-ok".to_owned()));
                            } else {
                                if !omit && kind != "omit_typename" {
                                    res.insert(
                                        "__typename".to_owned(),
                                        Value::String("shop_SecretHit".to_owned()),
                                    );
                                }
                                res.insert("id".to_owned(), Value::String("mut-hit-1".to_owned()));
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
                                res.insert("id".to_owned(), Value::String("acc-mut-2".to_owned()));
                                res.insert("label".to_owned(), Value::String("pub-acc".to_owned()));
                            } else {
                                if !omit && kind != "omit_typename" {
                                    res.insert(
                                        "__typename".to_owned(),
                                        Value::String("shop_SecretAccount".to_owned()),
                                    );
                                }
                                res.insert("id".to_owned(), Value::String("acc-mut-1".to_owned()));
                                res.insert("label".to_owned(), Value::String("sec-acc".to_owned()));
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

pub(super) async fn build_poly_authz_gateway(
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
