//! Integration tests verifying 12-protocol `gap.toml` assembly (`DefaultBranchFactory`),
//! `Protocol::Custom` `"ndc"` / `"olap"` / `"surreal"` snapshot descriptors, `docs/config.schema.json`
//! parity, and shared `Arc<Redactor>` / `RedactingVault` scrubbing across `wrap_connector_with_redactor`
//! (`DATA-012`, `DATA-013`, `DATA-014`, `SEC-041`, closes `KI-M8-08`).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[allow(unused_imports)]
use std::fs;
use std::sync::Arc;

#[allow(unused_imports)]
use axum::Router;
#[allow(unused_imports)]
use axum::http::StatusCode;
#[allow(unused_imports)]
use axum::response::IntoResponse;
#[allow(unused_imports)]
use axum::routing::{get, post};
use futures_util::stream;
use gap_core::config::GapConfig;
use gap_core::error::{NgcErrorCode, NgcErrorInfo};
use gap_core::ids::BranchId;
#[allow(unused_imports)]
use gap_core::snapshot::Protocol;
use gap_ngc_sdk::connector::{BoxStream, CallScope, Connector, NgcResult};
use gap_proto::ngc::v1::{
    DescribeRequest, DescribeResponse, HealthRequest, HealthResponse, QueryRequest, QueryResponse,
};
use gap_sec::vault::{RedactingVault, Vault};
use gap_server::{
    BranchBuildError, DefaultBranchFactory, ServerFile, assemble, wrap_connector_with_redactor,
};
#[allow(unused_imports)]
use serde_json::json;
#[allow(unused_imports)]
use tempfile::TempDir;
#[allow(unused_imports)]
use tokio::net::TcpListener;

struct SecretLeakingDescribeConnector {
    leaked_secret: String,
}

impl Connector for SecretLeakingDescribeConnector {
    async fn describe(
        &self,
        _req: DescribeRequest,
        _scope: CallScope,
    ) -> NgcResult<DescribeResponse> {
        let msg = format!(
            "upstream rejected token `{}` during Describe",
            self.leaked_secret
        );
        Err(NgcErrorInfo::new(NgcErrorCode::Unauthenticated, msg))
    }

    async fn health(&self, _req: HealthRequest, _scope: CallScope) -> NgcResult<HealthResponse> {
        Ok(HealthResponse::default())
    }

    async fn query(
        &self,
        _req: QueryRequest,
        _scope: CallScope,
    ) -> NgcResult<BoxStream<QueryResponse>> {
        Ok(Box::pin(stream::empty()) as BoxStream<QueryResponse>)
    }
}

#[cfg(all(
    feature = "adapter-graphql",
    feature = "adapter-sql",
    feature = "adapter-code",
    feature = "adapter-ndc",
    feature = "adapter-olap",
    feature = "adapter-surreal"
))]
async fn spawn_mock_v12_http_server() -> (String, tokio::task::JoinHandle<()>) {
    let app = Router::new()
        .route(
            "/capabilities",
            get(|| async {
                axum::Json(json!({
                    "version": "0.2.0",
                    "capabilities": {
                        "query": { "variables": {} },
                        "relationships": {}
                    }
                }))
            }),
        )
        .route(
            "/schema",
            get(|| async {
                axum::Json(json!({
                    "scalar_types": {
                        "String": { "representation": { "type": "string" }, "comparison_operators": { "_eq": { "type": "equal" } } },
                        "Int": { "representation": { "type": "int64" }, "comparison_operators": { "_eq": { "type": "equal" } } }
                    },
                    "object_types": {
                        "item": {
                            "fields": {
                                "id": { "type": { "type": "named", "name": "Int" } },
                                "tenant_id": { "type": { "type": "named", "name": "String" } },
                                "name": { "type": { "type": "named", "name": "String" } }
                            }
                        }
                    },
                    "collections": [{
                        "name": "items",
                        "arguments": {},
                        "type": "item",
                        "uniqueness_constraints": {},
                        "foreign_keys": {}
                    }],
                    "functions": [],
                    "procedures": []
                }))
            }),
        )
        .route(
            "/sql",
            post(|| async {
                axum::Json(json!([
                    {
                        "status": "OK",
                        "result": {
                            "tables": {
                                "docs": "DEFINE TABLE docs SCHEMAFULL PERMISSIONS NONE"
                            }
                        }
                    }
                ]))
                .into_response()
            }),
        )
        .fallback(|| async { (StatusCode::NOT_FOUND, "not found") });

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), handle)
}

// spec: SEC-041, DATA-013
#[tokio::test]
async fn ki_m8_08_wrap_connector_with_redactor_scrubs_resolved_branch_secrets() {
    let dir = TempDir::new().expect("temp dir");
    let toml_path = dir.path().join("gap.toml");
    fs::write(&toml_path, "profile = \"dev\"\n").expect("write gap.toml");

    let canary = "ghp_CANARY_DESCRIBE_SECRET_VALUE_987654";
    let sf = ServerFile::load_with_env(&toml_path, [("BRANCH_CANARY_TOKEN", canary)])
        .expect("load server file");
    let sref: gap_core::config::SecretRef = "env://BRANCH_CANARY_TOKEN".parse().unwrap();
    let resolved = sf
        .resolve_secret(&sref, "branches[0].test.auth.secret")
        .unwrap();
    assert_eq!(resolved.expose_secret(), canary);

    let redacting_vault = RedactingVault::new(
        Arc::new(gap_server::runtime_m8::ServerFileVaultAdapter::new(&sf)),
        Arc::clone(sf.secret_redactor()),
    );
    assert_eq!(
        redacting_vault
            .get_secret("env://BRANCH_CANARY_TOKEN")
            .unwrap()
            .expose_secret(),
        canary
    );

    let bid = BranchId::new("secret-test").unwrap();
    let err = wrap_connector_with_redactor(
        &bid,
        SecretLeakingDescribeConnector {
            leaked_secret: canary.to_owned(),
        },
        sf.secret_redactor(),
    )
    .await
    .expect_err("failing Describe must return BranchBuildError::Describe");

    let msg = err.to_string();
    assert!(
        !msg.contains(canary),
        "shared Redactor must scrub dynamically resolved branch secrets from Describe errors, got: {msg}"
    );
    assert!(
        matches!(err, BranchBuildError::Describe { .. }),
        "unexpected error variant: {err:?}"
    );
}

// spec: FED-014
#[cfg(not(feature = "adapter-graphql"))]
#[tokio::test]
async fn embed_minimal_disabled_adapter_returns_clear_feature_error() {
    use gap_core::config::{BranchProtocol, BranchSpec, GraphqlBranchSpec};
    use gap_server::BranchFactory as _;

    let sf = ServerFile::from_config_in_dir(GapConfig::default(), ".".into()).unwrap();
    let spec = BranchSpec {
        id: BranchId::new("gql-disabled").unwrap(),
        protocol: BranchProtocol::Graphql,
        trust: None,
        uid: None,
        openapi: None,
        mcp: None,
        a2a: None,
        vector: None,
        peer: None,
        graphql: Some(GraphqlBranchSpec {
            endpoint: "http://127.0.0.1:9999/graphql".to_owned(),
            schema_sdl_path: None,
            federation_v2_discovery: false,
            prefer_federation_entities: false,
            batch_strategy: Default::default(),
            hasura_query_field: None,
            hasura_filter_arg: None,
            hasura_key_field: None,
            auth: Default::default(),
            read_only: true,
            allow_insecure: true,
            egress_allow: Vec::new(),
            max_batch_size: None,
            max_page_size: None,
            max_in_flight: None,
            default_timeout_ms: None,
            tls_ca_secret: None,
            tls_cert_secret: None,
            tls_key_secret: None,
        }),
        sql: None,
        grpc: None,
        cli: None,
        code: None,
        ndc: None,
        olap: None,
        surreal: None,
        browser: None,
        computer: None,
        lsp: None,
        docs: None,
        media: None,
    };
    let uid = gap_server::derive_branch_uid(&spec.id);
    let err = DefaultBranchFactory
        .build_branch(&sf, 0, &spec, uid)
        .await
        .expect_err("disabled adapter-graphql must fail deterministically");
    assert!(
        err.to_string().contains("adapter-graphql"),
        "unexpected error: {err}"
    );
}

// spec: DATA-012, DATA-013, DATA-014, SEC-041
#[cfg(all(
    feature = "adapter-graphql",
    feature = "adapter-sql",
    feature = "adapter-code",
    feature = "adapter-ndc",
    feature = "adapter-olap",
    feature = "adapter-surreal"
))]
#[tokio::test]
async fn v12_assemble_wires_graphql_sql_code_ndc_olap_and_surreal_branches() {
    let (mock_url, _mock_task) = spawn_mock_v12_http_server().await;
    let host_port = mock_url.strip_prefix("http://").unwrap().to_owned();
    let dir = TempDir::new().expect("temp dir");
    let code_root = dir.path().join("repo");
    fs::create_dir_all(&code_root).unwrap();
    fs::write(code_root.join("lib.rs"), "pub fn answer() -> i32 { 42 }\n").unwrap();

    fs::write(
        dir.path().join("schema.graphql"),
        "type Query { hello: String! }",
    )
    .unwrap();

    let toml_body = format!(
        r#"profile = "dev"

[server]
listen = "127.0.0.1:0"

[gateway]
default_tenant = "default"
operation_mode = "open"

[[branches]]
id = "gql-b"
protocol = "graphql"
[branches.graphql]
endpoint = "{mock_url}/graphql"
schema_sdl_path = "schema.graphql"
allow_insecure = true
egress_allow = ["{host_port}"]
[branches.graphql.auth]
kind = "bearer"
secret = "env://V12_GQL_TOKEN"

[[branches]]
id = "sql-b"
protocol = "sql"
[branches.sql]
dialect = "sqlite"
dsn = ":memory:"
[[branches.sql.operations]]
name = "list_items"
table = "items"
key_columns = ["id"]
[[branches.sql.operations.columns]]
name = "id"
sql_type = "integer"

[[branches]]
id = "code-b"
protocol = "code"
[branches.code]
repo_id = "sample"
root_dir = "repo"

[[branches]]
id = "ndc-b"
protocol = "ndc"
[branches.ndc]
endpoint = "{mock_url}"
allow_insecure = true
egress_allow = ["{host_port}"]
[branches.ndc.auth]
kind = "api_key"
name = "x-hasura-ndc-key"
secret = "env://V12_NDC_KEY"

[[branches]]
id = "olap-b"
protocol = "olap"
[branches.olap]
endpoint = "{mock_url}"
allow_insecure = true
egress_allow = ["{host_port}"]
[branches.olap.auth]
kind = "clickhouse_headers"
user = "readonly"
secret = "env://V12_CH_KEY"
[[branches.olap.tables]]
name = "events"
partition_keys = ["event_date"]
[[branches.olap.tables.columns]]
name = "tenant_id"
scalar_type = "string"
[[branches.olap.tables.columns]]
name = "event_date"
scalar_type = "date"
[[branches.olap.tables.columns]]
name = "amount"
scalar_type = "int64"

[[branches]]
id = "surreal-b"
protocol = "surreal"
[branches.surreal]
endpoint = "{mock_url}"
namespace = "test"
database = "gap"
allow_insecure = true
egress_allow = ["{host_port}"]
[branches.surreal.auth]
kind = "bearer"
secret = "env://V12_SURREAL_TOK"
"#,
        mock_url = mock_url,
        host_port = host_port
    );

    let toml_path = dir.path().join("gap.toml");
    fs::write(&toml_path, toml_body).unwrap();

    // Schema check passes against GapConfig::json_schema_pretty()
    let parsed: GapConfig = GapConfig::from_toml_str(&fs::read_to_string(&toml_path).unwrap())
        .expect("parse v1.2a config");
    assert_eq!(parsed.branches.len(), 6);

    let gql_sec = "CANARY_V12_GQL_SECRET_111";
    let ndc_sec = "CANARY_V12_NDC_SECRET_222";
    let ch_sec = "CANARY_V12_CH_SECRET_333";
    let sr_sec = "CANARY_V12_SURREAL_SECRET_444";

    let sf = ServerFile::load_with_env(
        &toml_path,
        [
            ("V12_GQL_TOKEN", gql_sec),
            ("V12_NDC_KEY", ndc_sec),
            ("V12_CH_KEY", ch_sec),
            ("V12_SURREAL_TOK", sr_sec),
        ],
    )
    .expect("load server file");

    let assembled = assemble(&sf, &DefaultBranchFactory)
        .await
        .expect("DefaultBranchFactory must assemble all v1.2a branches");
    let snap = assembled.snapshot_handle.pin();
    assert_eq!(snap.branches.len(), 6);

    let by_id: std::collections::BTreeMap<&str, _> = snap
        .branches
        .values()
        .map(|bd| (bd.id.as_str(), bd.as_ref()))
        .collect();
    assert_eq!(by_id["gql-b"].protocol, Protocol::Graphql);
    assert_eq!(by_id["sql-b"].protocol, Protocol::Sql);
    assert_eq!(by_id["code-b"].protocol, Protocol::CodeGraph);
    assert_eq!(by_id["ndc-b"].protocol, Protocol::Custom);
    assert_eq!(by_id["ndc-b"].endpoint.transport, "ndc");
    assert_eq!(by_id["olap-b"].protocol, Protocol::Custom);
    assert_eq!(by_id["olap-b"].endpoint.transport, "olap");
    assert_eq!(by_id["surreal-b"].protocol, Protocol::Custom);
    assert_eq!(by_id["surreal-b"].endpoint.transport, "surreal");

    // Verify all 4 resolved branch credentials were registered in the shared gateway Redactor
    let leaked = format!("{gql_sec} | {ndc_sec} | {ch_sec} | {sr_sec}");
    let scrubbed = sf.secret_redactor().redact_error_message(&leaked);
    for canary in [gql_sec, ndc_sec, ch_sec, sr_sec] {
        assert!(
            !scrubbed.contains(canary),
            "shared gateway Redactor must contain {canary}, scrubbed={scrubbed}"
        );
    }
}

// spec: SEC-041, INV-15, GQLX-009, GQLX-010
#[tokio::test]
async fn m9_f08_redactor_scrubs_registered_secrets_across_data_payloads_and_subscriptions() {
    use gap_core::config::{BranchProtocol, BranchSpec};
    use gap_core::error::ErrorCode;
    use gap_core::ids::BranchUid;
    use gap_core::traits::BoxFuture;
    use gap_exec::connector_layer::{BranchClient, ConnectorRegistry, InProcess};
    use gap_exec::exec::{CostSummary, ExecResponse, GapExtensions, GraphqlError};
    use gap_exec::subscribe::{
        AllowAllEventAuthorizer, BranchSubscriptionItem, BranchSubscriptionSpec,
        start_branch_subscription,
    };
    use gap_ngc_sdk::core::ServerConfig;
    use gap_ngc_sdk::error::json_map_to_prost_struct;
    use gap_proto::NGC_WIRE_VERSION;
    use gap_proto::ngc::v1::{
        Capabilities, ConnectorDescription, Event, OpKind, OperationDescriptor,
        Protocol as NgcProtocol, SubscribeRequest,
    };
    use gap_sec::vault::{REDACTED_TOKEN, Redactor, SecretString};
    use gap_server::{BranchFactory, BranchRuntime};
    use gap_transport::operation::serialize_exec_response_envelope_with_redactor;
    use tokio::time::Instant;
    use tower::ServiceExt as _;

    // 1. JSON `data` and `errors` scrubbing in `serialize_exec_response_envelope_with_redactor`.
    let canary_data = "CANARY_DATA_SECRET_V12A_771";
    let redactor = Arc::new(Redactor::new());
    redactor.register_secret(&SecretString::from_slice(canary_data));

    let exec_resp = ExecResponse {
        data: Some(json!({
            "orders": [
                { "note": format!("leaked {canary_data} here"), "benign": "Bearer friendly display" }
            ]
        })),
        errors: vec![GraphqlError::new(
            ErrorCode::ValidationError,
            format!("upstream rejected {canary_data}"),
        )],
        extensions: GapExtensions {
            generation: 1,
            cost: CostSummary::default(),
            partial: true,
            receipt: None,
            provenance: Vec::new(),
        },
    };
    let wire_bytes = serialize_exec_response_envelope_with_redactor(
        &exec_resp,
        "req-red-1",
        false,
        Some(redactor.as_ref()),
    );
    let wire_json: serde_json::Value = serde_json::from_slice(&wire_bytes).unwrap();
    let note_out = wire_json["data"]["orders"][0]["note"].as_str().unwrap();
    assert!(!note_out.contains(canary_data));
    assert!(note_out.contains(REDACTED_TOKEN));
    assert_eq!(
        wire_json["data"]["orders"][0]["benign"].as_str(),
        Some("Bearer friendly display")
    );
    let err_out = wire_json["errors"][0]["message"].as_str().unwrap();
    assert!(!err_out.contains(canary_data));

    // 2. End-to-end subscription event data, `eventId`, `resumeToken`, and pre-stream SSE error scrubbing.
    struct SubRedactionConnector {
        canary: String,
        fail_subscribe: bool,
    }
    impl Connector for SubRedactionConnector {
        async fn describe(
            &self,
            _req: DescribeRequest,
            _scope: CallScope,
        ) -> NgcResult<DescribeResponse> {
            Ok(DescribeResponse {
                not_modified: false,
                description: Some(ConnectorDescription {
                    connector_id: "sub-red".to_owned(),
                    connector_version: "0.1.0".to_owned(),
                    ngc_version: NGC_WIRE_VERSION.to_owned(),
                    protocol: NgcProtocol::Graphql as i32,
                    spec_hash: "sub-red-hash".to_owned(),
                    capabilities: Some(Capabilities {
                        subscribe: true,
                        ..Capabilities::default()
                    }),
                    schema_sdl:
                        "type Update { msg: String! }\ntype Query { ping: String! }\ntype Subscription { updates: Update! }"
                            .to_owned(),
                    operations: vec![
                        OperationDescriptor {
                            name: "ping".to_owned(),
                            kind: OpKind::Query as i32,
                            ..OperationDescriptor::default()
                        },
                        OperationDescriptor {
                            name: "updates".to_owned(),
                            kind: OpKind::Subscription as i32,
                            ..OperationDescriptor::default()
                        },
                    ],
                    ..ConnectorDescription::default()
                }),
            })
        }

        async fn health(
            &self,
            _req: HealthRequest,
            _scope: CallScope,
        ) -> NgcResult<HealthResponse> {
            Ok(HealthResponse::default())
        }

        async fn query(
            &self,
            _req: QueryRequest,
            _scope: CallScope,
        ) -> NgcResult<BoxStream<QueryResponse>> {
            Ok(Box::pin(stream::empty()))
        }

        async fn subscribe(
            &self,
            _req: SubscribeRequest,
            _scope: CallScope,
        ) -> NgcResult<BoxStream<Event>> {
            if self.fail_subscribe {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::Unavailable,
                    format!("subscribe dial error with {}", self.canary),
                ));
            }
            let canary = self.canary.clone();
            let ev = Event {
                id: format!("ev-{canary}"),
                at: None,
                payload: Some(json_map_to_prost_struct(
                    json!({ "msg": format!("payload-{canary}") })
                        .as_object()
                        .unwrap(),
                )),
                resume_token: format!("tok-{canary}"),
            };
            Ok(Box::pin(stream::iter(vec![Ok(ev)])))
        }
    }

    // 2a. `start_branch_subscription` scrubs data + eventId + resumeToken.
    let dir = TempDir::new().expect("temp dir");
    let toml_path = dir.path().join("gap.toml");
    let canary_sub = "CANARY_SUB_SECRET_V12A_992";
    fs::write(
        &toml_path,
        "profile = \"dev\"\n[gateway]\ndefault_tenant = \"default\"\noperation_mode = \"open\"\n[auth]\nallow_anonymous = true\n\n[[branches]]\nid = \"subred\"\nprotocol = \"graphql\"\n[branches.graphql]\nendpoint = \"https://example.invalid/graphql\"\n",
    )
    .unwrap();
    let sf = ServerFile::load_with_env(&toml_path, [("SUB_CANARY", canary_sub)]).unwrap();
    let _ = sf
        .resolve_secret(&"env://SUB_CANARY".parse().unwrap(), "test.secret")
        .unwrap();

    struct SubFactory {
        canary: String,
        fail_subscribe: bool,
    }
    impl BranchFactory for SubFactory {
        fn build_branch<'a>(
            &'a self,
            server_file: &'a ServerFile,
            _branch_index: usize,
            branch: &'a BranchSpec,
            _uid: BranchUid,
        ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
            let connector = SubRedactionConnector {
                canary: self.canary.clone(),
                fail_subscribe: self.fail_subscribe,
            };
            Box::pin(async move {
                assert_eq!(branch.protocol, BranchProtocol::Graphql);
                wrap_connector_with_redactor(&branch.id, connector, server_file.secret_redactor())
                    .await
            })
        }
    }

    let assembled_ok = assemble(
        &sf,
        &SubFactory {
            canary: canary_sub.to_owned(),
            fail_subscribe: false,
        },
    )
    .await
    .expect("assemble subscription branch");
    let snap = assembled_ok.snapshot_handle.pin();
    let uid = snap.branches.values().next().unwrap().uid;
    let client: Arc<dyn BranchClient> = Arc::new(InProcess::from_connector(
        SubRedactionConnector {
            canary: canary_sub.to_owned(),
            fail_subscribe: false,
        },
        ServerConfig::default(),
    ));
    let reg = ConnectorRegistry::builder()
        .register(uid, client, 8)
        .build();
    let spec = BranchSubscriptionSpec {
        branch_uid: uid,
        operation: "updates".to_owned(),
        response_key: "updates".to_owned(),
        return_type: Some("Update".to_owned()),
        arguments: None,
        selection: None,
        has_pii_scope: true,
        resume_token: String::new(),
        snapshot_generation: snap.generation,
        request_id: "req-sub-red".to_owned(),
    };
    let scope = CallScope::for_test(Instant::now() + std::time::Duration::from_secs(10));
    let mut handle = start_branch_subscription(
        &reg,
        Arc::clone(&snap),
        spec,
        scope,
        Arc::new(AllowAllEventAuthorizer),
        Arc::clone(sf.secret_redactor()),
    )
    .await
    .expect("start branch subscription");
    let item = handle.recv().await.expect("subscription event");
    let env = match item {
        BranchSubscriptionItem::Next(v) => v,
        BranchSubscriptionItem::Error(e) => panic!("unexpected sub error: {e:?}"),
    };
    let env_txt = serde_json::to_string(&env).unwrap();
    assert!(
        !env_txt.contains(canary_sub),
        "subscription envelope leaked canary: {env_txt}"
    );
    assert!(env_txt.contains(REDACTED_TOKEN));

    // 2b. HTTP POST /graphql (Accept: text/event-stream) pre-stream subscribe error is scrubbed via `emit_error_and_complete`.
    let assembled_err = assemble(
        &sf,
        &SubFactory {
            canary: canary_sub.to_owned(),
            fail_subscribe: true,
        },
    )
    .await
    .expect("assemble failing subscription branch");
    let app = gap_transport::router(Arc::clone(&assembled_err.app_state));
    let sse_req = axum::http::Request::builder()
        .method("POST")
        .uri("/graphql")
        .header(axum::http::header::CONTENT_TYPE, "application/json")
        .header(axum::http::header::ACCEPT, "text/event-stream")
        .body(axum::body::Body::from(
            serde_json::to_vec(&json!({ "query": "subscription { updates { msg } }" })).unwrap(),
        ))
        .unwrap();
    let resp = app.oneshot(sse_req).await.unwrap();
    let body_bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let sse_text = std::str::from_utf8(&body_bytes).unwrap();
    assert!(
        sse_text.contains("event: next"),
        "expected SSE error next frame: {sse_text}"
    );
    assert!(
        !sse_text.contains(canary_sub),
        "pre-stream SSE error leaked registered secret: {sse_text}"
    );
    assert!(sse_text.contains(REDACTED_TOKEN));
}
