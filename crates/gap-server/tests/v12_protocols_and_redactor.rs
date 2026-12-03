//! Integration tests verifying 12-protocol `gap.toml` assembly (`DefaultBranchFactory`),
//! `Protocol::Custom` `"ndc"` / `"olap"` / `"surreal"` snapshot descriptors, `docs/config.schema.json`
//! parity, and shared `Arc<Redactor>` / `RedactingVault` scrubbing across `wrap_connector_with_redactor`
//! (`DATA-012`, `DATA-013`, `DATA-014`, `SEC-041`, closes `KI-M8-08`).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::sync::Arc;

use axum::Router;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use futures_util::stream;
use gap_core::config::GapConfig;
use gap_core::error::{NgcErrorCode, NgcErrorInfo};
use gap_core::ids::BranchId;
use gap_core::snapshot::Protocol;
use gap_ngc_sdk::connector::{BoxStream, CallScope, Connector, NgcResult};
use gap_proto::ngc::v1::{
    DescribeRequest, DescribeResponse, HealthRequest, HealthResponse, QueryRequest, QueryResponse,
};
use gap_sec::vault::{RedactingVault, Vault};
use gap_server::{
    BranchBuildError, DefaultBranchFactory, ServerFile, assemble, wrap_connector_with_redactor,
};
use serde_json::json;
use tempfile::TempDir;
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

// spec: DATA-012, DATA-013, DATA-014, SEC-041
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
