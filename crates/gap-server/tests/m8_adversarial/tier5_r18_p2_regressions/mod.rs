//! Shared fixtures and helpers for `tier5_r18_p2_regressions` adversarial regression tests.
#![allow(dead_code, unused_imports)]

pub(super) use std::collections::HashMap;
pub(super) use std::fs;
pub(super) use std::path::Path;
pub(super) use std::sync::Arc;
pub(super) use std::sync::atomic::{AtomicUsize, Ordering};
pub(super) use std::time::Duration;

pub(super) use axum::Router;
pub(super) use axum::body::Body;
pub(super) use axum::http::header::{AUTHORIZATION, CONTENT_TYPE};
pub(super) use axum::http::{Request, StatusCode};
pub(super) use futures_util::stream;
pub(super) use gap_core::ids::{BranchUid, TenantId};
pub(super) use gap_core::traits::BoxFuture;
pub(super) use gap_ngc_sdk::error::json_map_to_prost_struct;
pub(super) use gap_ngc_sdk::mock::MockConnector;
pub(super) use gap_proto::ngc::v1::{
    Capabilities, Complete, ConnectorDescription, DescribeResponse, Limits, MutateResponse,
    MutationOutcome, OpKind, OperationDescriptor, Protocol as ProtoProtocol, QueryResponse,
    RowSetChunk, SideEffectHint, query_response,
};
pub(super) use gap_sec::audit::receipt::{ReceiptVerifyOptions, verify_execution_receipt_json};
pub(super) use gap_sec::crypto::{blake3_hash, hex_encode};
pub(super) use gap_server::assemble::{
    BranchBuildError, BranchFactory, BranchRuntime, ServerFile, assemble, wrap_connector,
};
pub(super) use serde_json::{Value, json};
pub(super) use tempfile::TempDir;
pub(super) use tower::ServiceExt;

mod r18_to_r20;
mod r21_r22;
mod r22_r23;
mod r23_r24;
mod r25;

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
pub(super) struct R18ShopAndT2Factory {
    pub(super) q_calls: Arc<AtomicUsize>,
    pub(super) m_calls: Arc<AtomicUsize>,
    pub(super) t2_calls: Arc<AtomicUsize>,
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

pub(super) async fn build_r18_gateway(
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

pub(super) struct R19ShopAndT2Factory {
    pub(super) q_calls: Arc<AtomicUsize>,
    pub(super) m_calls: Arc<AtomicUsize>,
    pub(super) comp_calls: Arc<AtomicUsize>,
    pub(super) t2_calls: Arc<AtomicUsize>,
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
                        let row = if req.operation == "getFlag" || req.operation == "shop.getFlag" {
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
                                result: Some(json_map_to_prost_struct(res.as_object().unwrap())),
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

pub(super) async fn build_r19_gateway(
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

pub(super) async fn poll_task_terminal(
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

pub(super) struct R20ForeachFactory {
    pub(super) q_calls: Arc<AtomicUsize>,
    pub(super) t2_calls: Arc<AtomicUsize>,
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
                        let mut chunks: Vec<Result<QueryResponse, gap_core::error::NgcErrorInfo>> =
                            (0..count)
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
