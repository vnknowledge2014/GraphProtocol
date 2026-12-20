//! Integration and security tests for the BSL-free SurrealDB 3.x HTTP `/sql` L4 adapter
//! (`DATA-007`..`DATA-011`, `GQL-040`, `INV-09`, `INV-18`, `NGC-020`, `NGC-027`, `ADR-033`,
//! `ADR-035`, `ADR-040`).

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use futures_util::StreamExt;
use gap_core::error::NgcErrorCode;
use gap_ngc_sdk::connector::{CallScope, Connector};
use gap_ngc_sdk::error::{json_map_to_prost_struct, json_to_prost_value, prost_struct_to_json_map};
use gap_ngc_sdk::foreach::ForeachCollector;
use gap_ngc_surreal::query::{canonical_args_hash, encode_cursor_with_ttl, query_hash};
use gap_ngc_surreal::{
    GapNetSurrealTransport, HARD_MAX_DEPTH, MAX_READ_ONLY_STALENESS_MS, MAX_ROWS_CAP,
    MockSurrealTransport, ResolvedSurrealAuth, SurrealAuthConfig, SurrealConfig, SurrealConnector,
    SurrealFieldType, SurrealQuery, SurrealSchema, SurrealSqlEndpointMode, SurrealStatementResult,
    SurrealTable, SurrealTransport, SurrealWireEncoding, TraverseDirection,
    resolve_endpoint_sql_url, surreal_adapter_protocol_name, validate_surreal_ident,
    validate_surreal_path_ident,
};
use gap_proto::NGC_WIRE_VERSION;
use gap_proto::ngc::v1::{
    ApprovalProof, CallContext, Cmp, DescribeRequest, Expr, ExprList, HealthRequest, MutateRequest,
    MutationOutcome, OrderBy, Page, PredicateOp, Protocol, QueryRequest, Selection, SelectionField,
    ServingStatus, SketchRequest, VariableSet, expr, query_response,
};
use gap_sec::crypto::{Ed25519SigningKey, base64url_encode, hex_encode};
use gap_sec::egress::SequenceResolver;
use gap_sec::vault::{Redactor, SecretString, Vault, VaultError};
use proptest::prelude::*;
use prost_types::Timestamp;
use serde_json::{Map, Value, json};
use tokio::time::Instant;

#[derive(Default)]
struct InMemoryVault {
    secrets: Mutex<BTreeMap<String, String>>,
}

impl InMemoryVault {
    fn with_secret(self, key: impl Into<String>, value: impl Into<String>) -> Self {
        if let Ok(mut guard) = self.secrets.lock() {
            guard.insert(key.into(), value.into());
        }
        self
    }
}

impl Vault for InMemoryVault {
    fn get_secret(&self, key: &str) -> Result<SecretString, VaultError> {
        let guard = self
            .secrets
            .lock()
            .map_err(|_| VaultError::ProviderUnavailable {
                reason: "test vault mutex poisoned",
            })?;
        guard
            .get(key)
            .map(|s| SecretString::from_slice(s))
            .ok_or_else(|| VaultError::NotFound {
                key: key.to_owned(),
            })
    }
}

fn scope_for(tenant_id: &str) -> CallScope {
    let mut scope = CallScope::for_test(Instant::now() + Duration::from_secs(10));
    scope.tenant_id = tenant_id.to_owned();
    scope.request_id = "req-test-1".to_owned();
    scope
}

fn test_schema() -> SurrealSchema {
    let mut schema = SurrealSchema::new();
    schema.insert_table(
        SurrealTable::document("person")
            .with_schemafull(true)
            .with_field("name", SurrealFieldType::String, false)
            .with_field("age", SurrealFieldType::Int, true)
            .with_field("email", SurrealFieldType::String, true),
    );
    schema.insert_table(
        SurrealTable::relation("knows")
            .with_schemafull(true)
            .with_in_tables(["person"])
            .with_out_tables(["person"])
            .with_field("since", SurrealFieldType::Int, true)
            .with_field("weight", SurrealFieldType::Float, true),
    );
    schema
}

fn make_args(val: Value) -> Option<prost_types::Struct> {
    let Value::Object(map) = val else {
        return None;
    };
    Some(json_map_to_prost_struct(&map))
}

fn sign_test_approval(
    signing_key: &Ed25519SigningKey,
    approval_id: &str,
    decided_by: &str,
    operation: &str,
    args: &Value,
    idempotency_key: &str,
) -> ApprovalProof {
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0_i64, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
    let ts = Timestamp {
        seconds: now_secs,
        nanos: 0,
    };
    let args_hash = canonical_args_hash(operation, args);
    let args_hex = hex_encode(&args_hash);
    let mut msg = Vec::new();
    msg.extend_from_slice(b"gap-approval-v1");
    msg.push(0);
    msg.extend_from_slice(approval_id.as_bytes());
    msg.push(0);
    msg.extend_from_slice(decided_by.as_bytes());
    msg.push(0);
    msg.extend_from_slice(&ts.seconds.to_le_bytes());
    msg.extend_from_slice(&ts.nanos.to_le_bytes());
    msg.push(0);
    msg.extend_from_slice(operation.as_bytes());
    msg.push(0);
    msg.extend_from_slice(args_hex.as_bytes());
    msg.push(0);
    msg.extend_from_slice(idempotency_key.as_bytes());
    let sig = signing_key.sign(&msg).expect("sign proof");
    ApprovalProof {
        approval_id: approval_id.to_owned(),
        decided_by: decided_by.to_owned(),
        decided_at: Some(ts),
        signature: base64url_encode(&sig),
    }
}

fn read_http_request(sock: &mut std::net::TcpStream) -> String {
    let mut buf = [0_u8; 4096];
    let mut collected = Vec::new();
    loop {
        let n = sock.read(&mut buf).unwrap_or(0);
        if n == 0 {
            break;
        }
        collected.extend_from_slice(&buf[..n]);
        let req_text = String::from_utf8_lossy(&collected);
        if let Some((head, body)) = req_text.split_once("\r\n\r\n") {
            let content_len = head
                .lines()
                .find_map(|line| {
                    let (k, v) = line.split_once(':')?;
                    k.eq_ignore_ascii_case("content-length")
                        .then(|| v.trim().parse::<usize>().ok())
                        .flatten()
                })
                .unwrap_or(0);
            if body.len() >= content_len {
                break;
            }
        }
    }
    String::from_utf8(collected).expect("utf8 http request")
}

// spec: DATA-007 (ADR-040)
#[test]
fn surreal_zero_bsl_crate_dependency_and_protocol_id() {
    assert_eq!(surreal_adapter_protocol_name(), "surreal");
    let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let cargo_toml =
        std::fs::read_to_string(crate_dir.join("Cargo.toml")).expect("read Cargo.toml");
    assert!(
        !cargo_toml.contains("surrealdb"),
        "gap-ngc-surreal Cargo.toml must have zero dependency on BSL-licensed surrealdb crate"
    );

    let root_lock = std::fs::read_to_string(
        crate_dir
            .parent()
            .expect("adapters")
            .parent()
            .expect("repo root")
            .join("Cargo.lock"),
    )
    .expect("read Cargo.lock");

    // Extract the `[[package]] name = "gap-ngc-surreal"` block from Cargo.lock.
    let block = root_lock
        .split("[[package]]")
        .find(|pkg| pkg.contains("name = \"gap-ngc-surreal\""))
        .expect("gap-ngc-surreal package entry in Cargo.lock");
    assert!(
        !block.contains("surrealdb"),
        "gap-ngc-surreal in Cargo.lock must not depend on surrealdb: {block}"
    );
}

// spec: DATA-007, DATA-008, SEC-041, SEC-075 (ADR-033)
#[tokio::test]
async fn surreal_http_transport_loopback_headers_envelope_and_redaction() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");
    let secret_pass = "surreal-PASS-CANARY-987654";

    let server = thread::spawn(move || {
        // Request 1: TextPlainLet parameterized query
        {
            let (mut sock, _) = listener.accept().expect("accept 1");
            let req = read_http_request(&mut sock);
            let lower = req.to_ascii_lowercase();
            assert!(req.starts_with("POST /sql HTTP/1.1\r\n"), "{req}");
            assert!(lower.contains("surreal-ns: prod_ns\r\n"), "{req}");
            assert!(lower.contains("surreal-db: graph_db\r\n"), "{req}");
            assert!(lower.contains("accept: application/json\r\n"), "{req}");
            assert!(lower.contains("content-type: text/plain\r\n"), "{req}");
            assert!(lower.contains("authorization: basic "), "{req}");
            assert!(
                !lower.contains("client-bearer-should-not-leak"),
                "client bearer token must never be forwarded (SEC-011): {req}"
            );
            assert!(req.contains("LET $tenant_id = \"t-alpha\";"), "{req}");
            assert!(req.contains("LET $p0 = \"person:1\";"), "{req}");
            assert!(
                req.contains(
                    "SELECT * FROM person WHERE tenant_id = $tenant_id AND id = $p0 LIMIT $p1;"
                ),
                "{req}"
            );

            let body = r#"[
                {"status":"OK","time":"5µs","result":null},
                {"status":"OK","time":"5µs","result":null},
                {"status":"OK","time":"5µs","result":null},
                {"status":"OK","time":"42µs","result":[{"id":"person:1","tenant_id":"t-alpha","name":"Ada"}]}
            ]"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            sock.write_all(resp.as_bytes()).expect("write 1");
        }

        // Request 2: Upstream statement error containing canary secret + URL + IPv4
        {
            let (mut sock, _) = listener.accept().expect("accept 2");
            let _ = read_http_request(&mut sock);
            let body = format!(
                "[{{\"status\":\"ERR\",\"result\":\"upstream fail for Basic secret {secret_pass} at http://{addr}/sql\"}}]"
            );
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            sock.write_all(resp.as_bytes()).expect("write 2");
        }
    });

    let vault = InMemoryVault::default().with_secret("secret://kv/surreal_pass", secret_pass);
    let redactor = Arc::new(Redactor::new());
    let cfg = SurrealConfig::new(
        "surreal-main",
        format!("http://{addr}"),
        "prod_ns",
        "graph_db",
    )
    .with_auth(SurrealAuthConfig::basic(
        "svc_user",
        "secret://kv/surreal_pass",
    ))
    .with_allow_insecure_http(true)
    .with_allowed_tables(["person"]);

    let transport = GapNetSurrealTransport::from_config(&cfg, &vault, Arc::clone(&redactor))
        .expect("transport");
    let connector = SurrealConnector::with_redactor(cfg, transport, Arc::clone(&redactor))
        .expect("connector")
        .with_schema(test_schema());

    let mut scope = scope_for("t-alpha");
    scope.metadata.insert(
        "authorization".to_owned(),
        "Bearer client-bearer-should-not-leak".to_owned(),
    );

    let mut stream = connector
        .query(
            QueryRequest {
                operation: "get_person".to_owned(),
                arguments: make_args(json!({ "id": "person:1" })),
                ..QueryRequest::default()
            },
            scope.clone(),
        )
        .await
        .expect("query stream");

    let mut rows = Vec::new();
    while let Some(item) = stream.next().await {
        if let Some(query_response::Chunk::Rows(chunk)) = item.expect("chunk ok").chunk {
            rows.extend(chunk.rows);
        }
    }
    assert_eq!(rows.len(), 1);
    let map = prost_struct_to_json_map(&rows[0]);
    assert_eq!(map.get("name"), Some(&json!("Ada")));

    // Second request triggers upstream ERR envelope -> must scrub secret & endpoint & IPv4
    let err = match connector
        .query(
            QueryRequest {
                operation: "get_person".to_owned(),
                arguments: make_args(json!({ "id": "person:2" })),
                ..QueryRequest::default()
            },
            scope,
        )
        .await
    {
        Ok(_) => panic!("expected upstream error"),
        Err(e) => e,
    };
    assert_eq!(err.code, NgcErrorCode::UpstreamError);
    assert!(!err.message().contains(secret_pass), "{}", err.message());
    assert!(
        !err.message().contains(&addr.to_string()),
        "{}",
        err.message()
    );
    assert!(!err.message().contains("http://"), "{}", err.message());
    assert!(err.message().chars().count() <= 300);

    server.join().expect("server thread");
}

// spec: DATA-007, SEC-075 (ADR-033)
#[tokio::test]
async fn surreal_http_transport_json_encoding_and_egress_ssrf_blocking() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");
    let jwt_canary = "eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJzdmMifQ.SIG_CANARY_XYZ";

    let server = thread::spawn(move || {
        let (mut sock, _) = listener.accept().expect("accept");
        let req = read_http_request(&mut sock);
        let lower = req.to_ascii_lowercase();
        assert!(
            lower.contains("content-type: application/json\r\n"),
            "{req}"
        );
        assert!(
            lower.contains(&format!(
                "authorization: bearer {}",
                jwt_canary.to_ascii_lowercase()
            )),
            "{req}"
        );
        let (_, body_part) = req.split_once("\r\n\r\n").expect("http body");
        let parsed: Value = serde_json::from_str(body_part).expect("json body");
        assert_eq!(parsed["query"], json!("RETURN true;"));
        let resp_body = r#"[{"status":"OK","result":true}]"#;
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            resp_body.len(),
            resp_body
        );
        sock.write_all(resp.as_bytes()).expect("write");
    });

    let vault = InMemoryVault::default().with_secret("env://SURREAL_JWT", jwt_canary);
    let redactor = Arc::new(Redactor::new());
    let cfg = SurrealConfig::new("surreal-jwt", format!("http://{addr}"), "ns", "db")
        .with_auth(SurrealAuthConfig::jwt("env://SURREAL_JWT"))
        .with_allow_insecure_http(true);
    let transport = GapNetSurrealTransport::from_config(&cfg, &vault, Arc::clone(&redactor))
        .expect("transport")
        .with_wire_encoding(SurrealWireEncoding::JsonBody);
    let connector =
        SurrealConnector::with_redactor(cfg, transport, Arc::clone(&redactor)).expect("connector");

    let health = connector
        .health(HealthRequest::default(), scope_for("t1"))
        .await
        .expect("health");
    assert_eq!(health.status, ServingStatus::Serving as i32);
    server.join().expect("server");

    // 1. Cleartext http:// without allow_insecure_http must fail closed.
    let insecure_cfg = SurrealConfig::new("bad", "http://127.0.0.1:8000", "ns", "db");
    assert!(insecure_cfg.validate().is_err());

    // 2. Embedded userinfo must fail closed (INV-15).
    let userinfo_cfg =
        SurrealConfig::new("bad", "https://root:secret@db.internal:8000", "ns", "db");
    assert!(userinfo_cfg.validate().is_err());

    // 3. Cloud metadata / private IP SSRF denied by EgressGuard even when allow_insecure_http = true.
    let meta_cfg = SurrealConfig::new("ssrf", "http://169.254.169.254:8000", "ns", "db")
        .with_allow_insecure_http(true);
    let meta_transport =
        GapNetSurrealTransport::from_config(&meta_cfg, &vault, Arc::clone(&redactor))
            .expect("construct transport");
    let meta_err = meta_transport
        .execute_sql("RETURN true;", &BTreeMap::new(), &scope_for("t1"))
        .await
        .expect_err("metadata IP must be denied");
    assert_eq!(meta_err.code, NgcErrorCode::PermissionDenied);

    // 4. `localhost` resolving to a non-loopback IP must fail closed.
    let non_loopback_resolver = SequenceResolver::new(vec![vec![SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)),
        8000,
    )]]);
    let lh_cfg = SurrealConfig::new("lh", "http://localhost:8000", "ns", "db")
        .with_allow_insecure_http(true);
    let lh_transport = GapNetSurrealTransport::from_config_with_resolver(
        &lh_cfg,
        non_loopback_resolver,
        &vault,
        redactor,
    )
    .expect("construct lh transport");
    let lh_err = lh_transport
        .execute_sql("RETURN true;", &BTreeMap::new(), &scope_for("t1"))
        .await
        .expect_err("localhost -> 10.0.0.5 must be blocked");
    assert_eq!(lh_err.code, NgcErrorCode::PermissionDenied);
}

// spec: DATA-008, NGC-010
#[tokio::test]
async fn surreal_describe_discovers_document_and_type_relation_tables_deterministically() {
    let mock = MockSurrealTransport::new()
        .with_info_db(json!({
            "tables": {
                "person": "DEFINE TABLE person TYPE NORMAL SCHEMAFULL PERMISSIONS NONE",
                "knows": "DEFINE TABLE knows TYPE RELATION IN person OUT person ENFORCED SCHEMAFULL PERMISSIONS NONE",
                "internal_secret": "DEFINE TABLE internal_secret TYPE NORMAL SCHEMAFULL",
                "bad; DROP TABLE x": "DEFINE TABLE bad TYPE NORMAL"
            }
        }))
        .with_info_table(
            "person",
            json!({
                "fields": {
                    "tenant_id": "DEFINE FIELD tenant_id ON TABLE person TYPE string",
                    "name": "DEFINE FIELD name ON TABLE person TYPE string",
                    "age": "DEFINE FIELD age ON TABLE person TYPE option<int>"
                }
            }),
        )
        .with_info_table(
            "knows",
            json!({
                "fields": {
                    "tenant_id": "DEFINE FIELD tenant_id ON TABLE knows TYPE string",
                    "in": "DEFINE FIELD in ON TABLE knows TYPE record<person>",
                    "out": "DEFINE FIELD out ON TABLE knows TYPE record<person>",
                    "weight": "DEFINE FIELD weight ON TABLE knows TYPE option<float>"
                }
            }),
        );

    let cfg = SurrealConfig::new(
        "surreal-graph",
        "https://surreal.internal:8000",
        "app",
        "main",
    )
    .with_allowed_tables(["person"])
    .with_allowed_relations(["knows"]);

    let connector = SurrealConnector::new(cfg, mock.clone()).expect("connector");
    let desc_resp = connector
        .describe(DescribeRequest::default(), scope_for("t1"))
        .await
        .expect("describe ok");

    assert!(!desc_resp.not_modified);
    let desc = desc_resp.description.expect("description");
    assert_eq!(desc.ngc_version, NGC_WIRE_VERSION);
    assert_eq!(desc.protocol, Protocol::Custom as i32);
    assert_eq!(desc.spec_hash.len(), 64);

    let caps = desc.capabilities.expect("capabilities");
    assert!(caps.foreach_batch);
    assert!(caps.native_traverse);
    assert!(caps.sketch);
    assert!(caps.explain);
    assert!(!caps.dry_run);

    let meta = desc.meta.expect("meta");
    assert_eq!(meta.node_categories, vec!["surreal", "person"]);
    assert_eq!(meta.edge_predicates, vec!["knows"]);

    assert!(desc.schema_sdl.contains("type PersonRecord {"));
    assert!(desc.schema_sdl.contains("type KnowsEdge {"));
    assert!(desc.schema_sdl.contains("traverse_knows("));
    assert!(desc.schema_sdl.contains("traverse("));
    assert!(!desc.schema_sdl.contains("internal_secret"));
    assert!(!desc.schema_sdl.contains("type Mutation"));

    let op_names: BTreeSet<&str> = desc.operations.iter().map(|o| o.name.as_str()).collect();
    assert!(op_names.contains("get_person"));
    assert!(op_names.contains("list_person"));
    assert!(op_names.contains("get_knows"));
    assert!(op_names.contains("list_knows"));
    assert!(op_names.contains("traverse_knows"));
    assert!(op_names.contains("traverse"));
    assert!(!op_names.contains("get_internal_secret"));

    // Verify only read-only INFO FOR DB / INFO FOR TABLE <allowed> statements were issued.
    let calls = mock.recorded_calls();
    let sqls: Vec<&str> = calls.iter().map(|c| c.sql.as_str()).collect();
    assert_eq!(
        sqls,
        vec![
            "INFO FOR DB;",
            "INFO FOR TABLE knows;",
            "INFO FOR TABLE person;",
        ]
    );

    // known_spec_hash matches -> not_modified = true
    let cached_resp = connector
        .describe(
            DescribeRequest {
                known_spec_hash: desc.spec_hash,
            },
            scope_for("t1"),
        )
        .await
        .expect("cached describe");
    assert!(cached_resp.not_modified);
    assert!(cached_resp.description.is_none());
}

// spec: DATA-009, INV-09, TM-02
#[tokio::test]
async fn surreal_parameterized_queries_tenant_isolation_and_spoof_rejection() {
    let mock = MockSurrealTransport::new().with_handler(|_sql, params, _scope| {
        let tenant = params
            .get("tenant_id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        Ok(vec![SurrealStatementResult {
            status: "OK".to_owned(),
            result: json!([
                { "id": "person:1", "tenant_id": tenant, "name": "Alice", "age": 31 },
                { "id": "person:2", "tenant_id": "t-acme", "name": "Bob", "age": 29 }
            ]),
            time: Some("10µs".to_owned()),
            detail: None,
        }])
    });

    let test_cursor_key = [0x4B_u8; 32];
    let cfg = SurrealConfig::new("surreal-q", "https://db.internal:8000", "ns", "db")
        .with_max_rows(25)
        .with_cursor_key(test_cursor_key)
        .with_allowed_tables(["person"]);
    let connector = SurrealConnector::new(cfg, mock.clone())
        .expect("connector")
        .with_schema(test_schema());

    // 1. Missing tenant_id must fail closed before touching transport (INV-09).
    let mut empty_scope = scope_for("");
    empty_scope.tenant_id = "   ".to_owned();
    let missing_tenant_err = match connector
        .query(
            QueryRequest {
                operation: "list_person".to_owned(),
                ..QueryRequest::default()
            },
            empty_scope,
        )
        .await
    {
        Ok(_) => panic!("empty tenant_id must fail"),
        Err(e) => e,
    };
    assert_eq!(missing_tenant_err.code, NgcErrorCode::InvalidArgument);
    assert!(mock.recorded_calls().is_empty());

    // 2. Tenant spoofing in query arguments must be rejected (INV-09).
    let spoof_err = match connector
        .query(
            QueryRequest {
                operation: "list_person".to_owned(),
                arguments: make_args(json!({ "tenant_id": "victim-tenant" })),
                ..QueryRequest::default()
            },
            scope_for("attacker-tenant"),
        )
        .await
    {
        Ok(_) => panic!("tenant spoofing must fail"),
        Err(e) => e,
    };
    assert_eq!(spoof_err.code, NgcErrorCode::PermissionDenied);
    assert!(mock.recorded_calls().is_empty());

    // 3. Injection payload in predicate must be strictly parameterized via $p0, never interpolated!
    let injection_payload = "'; DELETE person; --";
    let predicate = Expr {
        node: Some(expr::Node::And(ExprList {
            exprs: vec![
                Expr {
                    node: Some(expr::Node::Cmp(Cmp {
                        path: "name".to_owned(),
                        op: PredicateOp::PEq as i32,
                        value: Some(json_to_prost_value(&json!(injection_payload))),
                    })),
                },
                Expr {
                    node: Some(expr::Node::Cmp(Cmp {
                        path: "age".to_owned(),
                        op: PredicateOp::PGte as i32,
                        value: Some(json_to_prost_value(&json!(21))),
                    })),
                },
            ],
        })),
    };

    let list_req = QueryRequest {
        operation: "list_person".to_owned(),
        predicate: Some(predicate),
        order_by: vec![OrderBy {
            path: "age".to_owned(),
            descending: true,
        }],
        page: Some(Page {
            limit: 2,
            cursor: String::new(),
            offset: 0,
        }),
        selection: Some(Selection {
            fields: vec![
                SelectionField {
                    name: "id".to_owned(),
                    ..SelectionField::default()
                },
                SelectionField {
                    name: "name".to_owned(),
                    ..SelectionField::default()
                },
            ],
        }),
        ..QueryRequest::default()
    };

    let mut stream = connector
        .query(list_req.clone(), scope_for("t-acme"))
        .await
        .expect("list stream");

    let mut collected_rows = Vec::new();
    let mut complete = None;
    while let Some(item) = stream.next().await {
        match item.expect("chunk").chunk.expect("chunk kind") {
            query_response::Chunk::Rows(r) => collected_rows.extend(r.rows),
            query_response::Chunk::Complete(c) => complete = Some(c),
        }
    }
    assert_eq!(collected_rows.len(), 2);
    // Selection projection excludes unselected `age` / `tenant_id`.
    let row0 = prost_struct_to_json_map(&collected_rows[0]);
    assert!(row0.contains_key("id"));
    assert!(row0.contains_key("name"));
    assert!(!row0.contains_key("age"));

    let complete = complete.expect("complete");
    assert!(!complete.next_cursor.is_empty());

    let calls = mock.recorded_calls();
    assert_eq!(calls.len(), 1);
    let call = &calls[0];
    assert!(call.sql.contains("tenant_id = $tenant_id"));
    assert!(call.sql.contains("name = $p0"));
    assert!(call.sql.contains("age >= $p1"));
    assert!(call.sql.contains("ORDER BY age DESC, id ASC"));
    assert!(call.sql.contains("LIMIT $p2"));
    assert!(!call.sql.contains(injection_payload));
    assert_eq!(call.params.get("tenant_id"), Some(&json!("t-acme")));
    assert_eq!(call.params.get("p0"), Some(&json!(injection_payload)));
    assert_eq!(call.params.get("p1"), Some(&json!(21)));
    assert_eq!(call.params.get("p2"), Some(&json!(2)));

    // 4. Cursor issued for t-acme cannot be replayed by t-other (INV-09).
    let mut replay_req = list_req.clone();
    replay_req.page = Some(Page {
        limit: 2,
        cursor: complete.next_cursor.clone(),
        offset: 0,
    });
    let cross_tenant_cursor_err = match connector.query(replay_req, scope_for("t-other")).await {
        Ok(_) => panic!("cross-tenant cursor replay must fail"),
        Err(e) => e,
    };
    assert_eq!(cross_tenant_cursor_err.code, NgcErrorCode::PermissionDenied);

    // 5. Expired cursor and tampered/unsigned/wrong-key cursors fail cleanly (NGC-022).
    let tampered = format!(
        "v1.{}.{}",
        "00".repeat(32),
        gap_sec::crypto::hex_encode(
            br#"{"v":1,"op":"list_person","args_hash":"any","tenant":"t-acme","offset":9999,"expires_at_unix_ms":9999999999999}"#
        )
    );
    let tampered_req = QueryRequest {
        page: Some(Page {
            limit: 2,
            cursor: tampered,
            offset: 0,
        }),
        ..list_req.clone()
    };
    let tampered_err = match connector.query(tampered_req, scope_for("t-acme")).await {
        Ok(_) => panic!("tampered cursor MAC must fail"),
        Err(e) => e,
    };
    assert_eq!(tampered_err.code, NgcErrorCode::InvalidArgument);

    let expired = encode_cursor_with_ttl(
        "list_person",
        &query_hash(&list_req),
        "t-acme",
        2,
        &test_cursor_key,
        Duration::ZERO,
    )
    .expect("cursor");
    let mut expired_req = list_req.clone();
    expired_req.page = Some(Page {
        limit: 2,
        cursor: expired,
        offset: 0,
    });
    let expired_err = match connector.query(expired_req, scope_for("t-acme")).await {
        Ok(_) => panic!("expired cursor must fail"),
        Err(e) => e,
    };
    assert_eq!(expired_err.code, NgcErrorCode::InvalidArgument);

    // 5b. Unkeyed legacy hex-only JSON cursor or wrong key must fail closed.
    let unsigned_legacy = gap_sec::crypto::hex_encode(
        br#"{"v":1,"op":"list_person","args_hash":"x","tenant":"t-acme","offset":5,"expires_at_unix_ms":9999999999999}"#,
    );
    assert_eq!(
        gap_ngc_surreal::decode_cursor(
            "list_person",
            &query_hash(&list_req),
            "t-acme",
            &unsigned_legacy,
            &test_cursor_key,
        )
        .expect_err("unsigned legacy cursor must be rejected")
        .code,
        NgcErrorCode::InvalidArgument
    );

    // 6. Response-side defense blocks both leaked cross-tenant AND missing tenant records from upstream (INV-09).
    let missing_tenant_mock = MockSurrealTransport::new();
    missing_tenant_mock.push_result(json!([
        { "id": "person:8", "name": "MissingTenantField" }
    ]));
    let missing_tenant_conn = SurrealConnector::new(
        SurrealConfig::new("surreal-missing-t", "https://db.internal:8000", "ns", "db")
            .with_allowed_tables(["person"]),
        missing_tenant_mock,
    )
    .expect("conn")
    .with_schema(test_schema());
    let missing_t_err = match missing_tenant_conn
        .query(
            QueryRequest {
                operation: "get_person".to_owned(),
                arguments: make_args(json!({ "id": "person:8" })),
                ..QueryRequest::default()
            },
            scope_for("t-acme"),
        )
        .await
    {
        Ok(_) => panic!("missing tenant_field row leak must fail closed"),
        Err(e) => e,
    };
    assert_eq!(missing_t_err.code, NgcErrorCode::PermissionDenied);

    let leak_mock = MockSurrealTransport::new();
    leak_mock.push_result(json!([
        { "id": "person:9", "tenant_id": "t-evil", "name": "Leaked" }
    ]));
    let leak_conn = SurrealConnector::new(
        SurrealConfig::new("surreal-leak", "https://db.internal:8000", "ns", "db")
            .with_allowed_tables(["person"]),
        leak_mock,
    )
    .expect("conn")
    .with_schema(test_schema());
    let leak_err = match leak_conn
        .query(
            QueryRequest {
                operation: "get_person".to_owned(),
                arguments: make_args(json!({ "id": "person:9" })),
                ..QueryRequest::default()
            },
            scope_for("t-acme"),
        )
        .await
    {
        Ok(_) => panic!("cross-tenant row leak must fail closed"),
        Err(e) => e,
    };
    assert_eq!(leak_err.code, NgcErrorCode::PermissionDenied);
}

// spec: DATA-010, NGC-020, NGC-027, INV-18 (ADR-035)
#[tokio::test]
async fn surreal_foreach_batches_inside_ids_deduplicates_isolates_errors_and_bounds_bytes() {
    let mock = MockSurrealTransport::new().with_handler(|sql, params, _scope| {
        assert!(sql.contains("SELECT * FROM person WHERE tenant_id = $tenant_id AND id INSIDE $ids LIMIT $p_limit;"), "{sql}");
        let tenant = params
            .get("tenant_id")
            .and_then(Value::as_str)
            .unwrap_or("");
        let ids = params
            .get("ids")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let mut rows = Vec::new();
        for id_val in ids {
            if let Some(id_str) = id_val.as_str()
                && id_str != "person:missing"
            {
                rows.push(json!({
                    "id": id_str,
                    "tenant_id": tenant,
                    "name": format!("User-{id_str}"),
                }));
            }
        }
        Ok(vec![SurrealStatementResult {
            status: "OK".to_owned(),
            result: Value::Array(rows),
            time: Some("10µs".to_owned()),
            detail: None,
        }])
    });

    let cfg = SurrealConfig::new("surreal-fe", "https://db.internal:8000", "ns", "db")
        .with_max_batch_size(2)
        .with_max_in_flight(2)
        .with_max_rows(50)
        .with_allowed_tables(["person"]);
    let connector = SurrealConnector::new(cfg, mock.clone())
        .expect("connector")
        .with_schema(test_schema());

    // 5 indices: indices 0 & 2 share `person:1`, index 3 has missing key (per-index error),
    // index 4 is empty `person:missing`. Distinct valid keys = 3 (`person:1`, `person:2`, `person:missing`)
    // -> with max_batch_size = 2 => exactly 2 upstream calls (INV-18)!
    let req = QueryRequest {
        operation: "get_person".to_owned(),
        foreach: vec![
            VariableSet {
                index: 0,
                values: make_args(json!({ "id": "person:1" })),
            },
            VariableSet {
                index: 1,
                values: make_args(json!({ "id": "person:2" })),
            },
            VariableSet {
                index: 2,
                values: make_args(json!({ "id": "person:1" })),
            },
            VariableSet {
                index: 3,
                values: make_args(json!({ "id": null })),
            },
            VariableSet {
                index: 4,
                values: make_args(json!({ "id": "person:missing" })),
            },
        ],
        ..QueryRequest::default()
    };

    let stream = connector
        .query(req, scope_for("t-batch"))
        .await
        .expect("foreach stream");
    let collected = ForeachCollector::new(5)
        .collect_stream(stream)
        .await
        .expect("collect foreach");

    assert!(collected.saw_complete);
    assert_eq!(collected.complete.upstream_calls, 2);
    assert!(!collected.complete.truncated);
    assert_eq!(mock.recorded_calls().len(), 2);

    assert_eq!(collected.slots[0].as_ref().map(Vec::len), Ok(1));
    assert_eq!(collected.slots[1].as_ref().map(Vec::len), Ok(1));
    assert_eq!(collected.slots[2].as_ref().map(Vec::len), Ok(1));
    assert!(collected.slots[3].is_err());
    assert_eq!(collected.slots[4].as_ref().map(Vec::len), Ok(0));

    // Verify NGC-027 `max_response_bytes` truncation still closes every index cleanly.
    let tight_cfg = SurrealConfig::new("surreal-tight", "https://db.internal:8000", "ns", "db")
        .with_max_batch_size(10)
        .with_max_response_bytes(40)
        .with_allowed_tables(["person"]);
    let tight_conn = SurrealConnector::new(tight_cfg, mock)
        .expect("tight connector")
        .with_schema(test_schema());
    let tight_stream = tight_conn
        .query(
            QueryRequest {
                operation: "get_person".to_owned(),
                foreach: vec![
                    VariableSet {
                        index: 0,
                        values: make_args(json!({ "id": "person:1" })),
                    },
                    VariableSet {
                        index: 1,
                        values: make_args(json!({ "id": "person:2" })),
                    },
                ],
                ..QueryRequest::default()
            },
            scope_for("t-batch"),
        )
        .await
        .expect("tight foreach stream");

    let mut items = Vec::new();
    let mut s = tight_stream;
    while let Some(item) = s.next().await {
        items.push(item.expect("item"));
    }
    let mut saw_complete_truncated = false;
    let mut closed = BTreeSet::new();
    for item in items {
        match item.chunk.expect("chunk") {
            query_response::Chunk::Rows(r) => {
                if r.last_for_index {
                    closed.insert(r.foreach_index);
                }
            }
            query_response::Chunk::Complete(c) => {
                assert!(c.truncated, "byte cap must set Complete.truncated = true");
                saw_complete_truncated = true;
            }
        }
    }
    assert!(saw_complete_truncated);
    assert_eq!(closed, BTreeSet::from([0, 1]));
}

// spec: DATA-011, GQL-040, INV-09
#[tokio::test]
async fn surreal_relate_traversal_enforces_depth_direction_allowlist_and_raw_query_ban() {
    let mock = MockSurrealTransport::new();
    mock.push_result(json!([
        {
            "id": "person:alice",
            "tenant_id": "t-graph",
            "hop_1": ["person:bob"],
            "hop_2": ["person:carol"]
        }
    ]));

    let cfg = SurrealConfig::new("surreal-rel", "https://db.internal:8000", "ns", "db")
        .with_max_depth(4)
        .with_max_rows(20)
        .with_allowed_tables(["person"])
        .with_allowed_relations(["knows"]);
    let connector = SurrealConnector::new(cfg, mock.clone())
        .expect("connector")
        .with_schema(test_schema());

    // 1. Valid 2-hop outbound traversal (`->`).
    let mut stream = connector
        .query(
            QueryRequest {
                operation: "traverse_knows".to_owned(),
                arguments: make_args(json!({
                    "startId": "person:alice",
                    "direction": "->",
                    "maxDepth": 2,
                    "limit": 10
                })),
                ..QueryRequest::default()
            },
            scope_for("t-graph"),
        )
        .await
        .expect("traverse ok");
    let mut rows = Vec::new();
    while let Some(item) = stream.next().await {
        if let Some(query_response::Chunk::Rows(r)) = item.expect("chunk").chunk {
            rows.extend(r.rows);
        }
    }
    assert_eq!(rows.len(), 1);
    let calls = mock.recorded_calls();
    assert_eq!(calls.len(), 1);
    let sql = &calls[0].sql;
    assert!(
        sql.contains(
            "->knows[WHERE tenant_id = $tenant_id]->(?)[WHERE tenant_id = $tenant_id] AS hop_1"
        ),
        "{sql}"
    );
    assert!(sql.contains("AS hop_2"), "{sql}");
    assert!(
        sql.contains("FROM person WHERE tenant_id = $tenant_id AND id = $p0 LIMIT $p_limit;"),
        "{sql}"
    );
    assert_eq!(calls[0].params.get("p0"), Some(&json!("person:alice")));
    assert_eq!(calls[0].params.get("p_limit"), Some(&json!(10)));

    // 2. Inbound (`<-`) and Bidirectional (`<->`) directions compile cleanly.
    let inbound_q = SurrealQuery::compile_relate_traversal(
        connector.config(),
        &test_schema(),
        &gap_ngc_surreal::RelateTraversalRequest {
            relation: "knows".to_owned(),
            start_id: "person:bob".to_owned(),
            start_table: Some("person".to_owned()),
            direction: TraverseDirection::In,
            depth: 1,
            limit: Some(5),
        },
        &scope_for("t-graph"),
    )
    .expect("inbound traverse");
    assert!(
        inbound_q
            .sql
            .contains("<-knows[WHERE tenant_id = $tenant_id]<-(?)[WHERE tenant_id = $tenant_id]")
    );

    let both_q = SurrealQuery::compile_relate_traversal(
        connector.config(),
        &test_schema(),
        &gap_ngc_surreal::RelateTraversalRequest {
            relation: "knows".to_owned(),
            start_id: "person:bob".to_owned(),
            start_table: None,
            direction: TraverseDirection::Both,
            depth: 1,
            limit: None,
        },
        &scope_for("t-graph"),
    )
    .expect("both traverse");
    assert!(
        both_q
            .sql
            .contains("<->knows[WHERE tenant_id = $tenant_id]<->(?)[WHERE tenant_id = $tenant_id]")
    );

    // 3. Reject depth > max_depth and depth > 16 (GQL-040).
    mock.clear_calls();
    for bad_depth in [0_i64, 5, 17, 100] {
        let err = match connector
            .query(
                QueryRequest {
                    operation: "traverse_knows".to_owned(),
                    arguments: make_args(json!({
                        "startId": "person:alice",
                        "direction": "OUT",
                        "maxDepth": bad_depth
                    })),
                    ..QueryRequest::default()
                },
                scope_for("t-graph"),
            )
            .await
        {
            Ok(_) => panic!("depth {bad_depth} must be rejected"),
            Err(e) => e,
        };
        assert_eq!(err.code, NgcErrorCode::InvalidArgument);
        if bad_depth > 4 {
            assert_eq!(
                err.details
                    .as_ref()
                    .and_then(|d| d.get("gap_code"))
                    .and_then(Value::as_str),
                Some("GAP_DEPTH_EXCEEDED")
            );
        }
    }
    assert!(mock.recorded_calls().is_empty());

    // 4. Reject max_depth > 16 in SurrealConfig itself (GQL-040 hard cap).
    let over_cap_cfg = SurrealConfig::new("cap", "https://db.internal:8000", "ns", "db")
        .with_max_depth(HARD_MAX_DEPTH + 1);
    assert!(over_cap_cfg.validate().is_err());

    // 5. Reject un-allowlisted edge table & document table used as relation.
    for bad_rel in ["secret_edge", "person", "knows; DROP TABLE person"] {
        let err = match connector
            .query(
                QueryRequest {
                    operation: "traverse".to_owned(),
                    arguments: make_args(json!({
                        "relation": bad_rel,
                        "startId": "person:alice",
                        "direction": "->",
                        "maxDepth": 1
                    })),
                    ..QueryRequest::default()
                },
                scope_for("t-graph"),
            )
            .await
        {
            Ok(_) => panic!("relation `{bad_rel}` must be rejected"),
            Err(e) => e,
        };
        assert!(matches!(
            err.code,
            NgcErrorCode::PermissionDenied | NgcErrorCode::InvalidArgument
        ));
    }

    // 6. Reject raw query string injection attempts & bad direction.
    let raw_err = match connector
        .query(
            QueryRequest {
                operation: "traverse_knows".to_owned(),
                arguments: make_args(json!({
                    "startId": "person:alice",
                    "rawQuery": "SELECT * FROM admin_secrets",
                    "maxDepth": 1
                })),
                ..QueryRequest::default()
            },
            scope_for("t-graph"),
        )
        .await
    {
        Ok(_) => panic!("raw query argument must be rejected"),
        Err(e) => e,
    };
    assert_eq!(raw_err.code, NgcErrorCode::InvalidArgument);

    let dir_err = match connector
        .query(
            QueryRequest {
                operation: "traverse_knows".to_owned(),
                arguments: make_args(json!({
                    "startId": "person:alice",
                    "direction": "-->evil",
                    "maxDepth": 1
                })),
                ..QueryRequest::default()
            },
            scope_for("t-graph"),
        )
        .await
    {
        Ok(_) => panic!("bad direction must be rejected"),
        Err(e) => e,
    };
    assert_eq!(dir_err.code, NgcErrorCode::InvalidArgument);
    assert!(mock.recorded_calls().is_empty());
}

// spec: DATA-009, NGC-032, INV-09
#[tokio::test]
async fn surreal_mutations_enforce_read_only_approval_proof_replay_and_idempotency() {
    let mock = MockSurrealTransport::new();
    // 1. read_only = true rejects mutations before transport.
    let ro_cfg = SurrealConfig::new("ro", "https://db.internal:8000", "ns", "db")
        .with_allowed_tables(["person"]);
    let ro_conn = SurrealConnector::new(ro_cfg, mock.clone())
        .expect("ro conn")
        .with_schema(test_schema());
    let ro_err = ro_conn
        .mutate(
            MutateRequest {
                operation: "create_person".to_owned(),
                arguments: make_args(json!({ "data": { "name": "Eve" } })),
                ..MutateRequest::default()
            },
            scope_for("t-mut"),
        )
        .await
        .expect_err("read_only must reject mutation");
    assert_eq!(ro_err.code, NgcErrorCode::PermissionDenied);
    assert!(mock.recorded_calls().is_empty());

    // 2. read_only = false with Ed25519 verifying key enforces dry_run, ApprovalProof, replay, and idempotency.
    let sk = Ed25519SigningKey::from_seed([7_u8; 32]).expect("signing key");
    let vk = sk.verifying_key().expect("verifying key");

    let rw_cfg = SurrealConfig::new("rw", "https://db.internal:8000", "ns", "db")
        .with_read_only(false)
        .with_allowed_tables(["person"])
        .with_allowed_relations(["knows"])
        .with_approval_verifying_key(vk);

    let rw_mock = MockSurrealTransport::new().with_handler(|_sql, params, _scope| {
        let tenant = params.get("tenant_id").cloned().unwrap_or(Value::Null);
        Ok(vec![SurrealStatementResult {
            status: "OK".to_owned(),
            result: json!([{ "id": "person:new1", "tenant_id": tenant, "name": "Eve" }]),
            time: Some("10µs".to_owned()),
            detail: None,
        }])
    });
    let rw_conn = SurrealConnector::new(rw_cfg, rw_mock.clone())
        .expect("rw conn")
        .with_schema(test_schema());

    // Dry run returns OutcomeDryRun without calling transport.
    let dry = rw_conn
        .mutate(
            MutateRequest {
                operation: "create_person".to_owned(),
                arguments: make_args(json!({ "data": { "name": "Eve" } })),
                dry_run: true,
                ..MutateRequest::default()
            },
            scope_for("t-mut"),
        )
        .await
        .expect("dry_run ok");
    assert_eq!(dry.outcome, MutationOutcome::OutcomeDryRun as i32);
    assert!(rw_mock.recorded_calls().is_empty());

    // Empty idempotency_key fails closed before signature check (M9-F-03).
    let empty_idem_err = rw_conn
        .mutate(
            MutateRequest {
                operation: "create_person".to_owned(),
                arguments: make_args(json!({ "data": { "name": "Eve" } })),
                dry_run: false,
                approval: None,
                ..MutateRequest::default()
            },
            scope_for("t-mut"),
        )
        .await
        .expect_err("empty idempotency_key must fail closed");
    assert_eq!(empty_idem_err.code, NgcErrorCode::InvalidArgument);

    // Missing approval_verifying_key fails closed (M9-F-03 / NGC-032).
    let nokey_cfg = SurrealConfig::new("nokey", "https://db.internal:8000", "ns", "db")
        .with_read_only(false)
        .with_allowed_tables(["person"]);
    let nokey_conn = SurrealConnector::new(nokey_cfg, rw_mock.clone())
        .expect("nokey conn")
        .with_schema(test_schema());
    let nokey_args = json!({ "data": { "name": "Eve" } });
    let nokey_proof = sign_test_approval(
        &sk,
        "appr-nokey",
        "alice",
        "create_person",
        &nokey_args,
        "idem-nokey",
    );
    let nokey_err = nokey_conn
        .mutate(
            MutateRequest {
                ctx: Some(CallContext {
                    idempotency_key: "idem-nokey".to_owned(),
                    ..CallContext::default()
                }),
                operation: "create_person".to_owned(),
                arguments: make_args(nokey_args),
                approval: Some(nokey_proof),
                ..MutateRequest::default()
            },
            scope_for("t-mut"),
        )
        .await
        .expect_err("missing approval_verifying_key must fail closed");
    assert_eq!(nokey_err.code, NgcErrorCode::FailedPrecondition);

    // Missing ApprovalProof fails closed with GAP_APPROVAL_REQUIRED.
    let missing_appr = rw_conn
        .mutate(
            MutateRequest {
                ctx: Some(CallContext {
                    idempotency_key: "idem-missing-proof".to_owned(),
                    ..CallContext::default()
                }),
                operation: "create_person".to_owned(),
                arguments: make_args(json!({ "data": { "name": "Eve" } })),
                dry_run: false,
                approval: None,
                ..MutateRequest::default()
            },
            scope_for("t-mut"),
        )
        .await
        .expect_err("missing approval proof must fail");
    assert_eq!(missing_appr.code, NgcErrorCode::PermissionDenied);

    // Forged ApprovalProof (wrong operation/args) fails.
    let create_args = json!({ "data": { "name": "Eve" } });
    let wrong_proof = sign_test_approval(
        &sk,
        "appr-bad",
        "alice",
        "delete_person",
        &create_args,
        "idem-1",
    );
    let forged_err = rw_conn
        .mutate(
            MutateRequest {
                ctx: Some(CallContext {
                    idempotency_key: "idem-1".to_owned(),
                    ..CallContext::default()
                }),
                operation: "create_person".to_owned(),
                arguments: make_args(create_args.clone()),
                approval: Some(wrong_proof),
                ..MutateRequest::default()
            },
            scope_for("t-mut"),
        )
        .await
        .expect_err("forged proof must fail");
    assert_eq!(forged_err.code, NgcErrorCode::PermissionDenied);

    // Valid ApprovalProof succeeds, executes parameterized SQL with $tenant_id.
    let valid_proof = sign_test_approval(
        &sk,
        "appr-1",
        "alice",
        "create_person",
        &create_args,
        "idem-1",
    );
    let applied = rw_conn
        .mutate(
            MutateRequest {
                ctx: Some(CallContext {
                    idempotency_key: "idem-1".to_owned(),
                    ..CallContext::default()
                }),
                operation: "create_person".to_owned(),
                arguments: make_args(create_args.clone()),
                approval: Some(valid_proof),
                ..MutateRequest::default()
            },
            scope_for("t-mut"),
        )
        .await
        .expect("valid mutate ok");
    assert_eq!(applied.outcome, MutationOutcome::OutcomeApplied as i32);
    assert!(!applied.was_replayed);
    assert_eq!(rw_mock.recorded_calls().len(), 1);
    assert!(
        rw_mock.recorded_calls()[0]
            .sql
            .contains("tenant_id = $tenant_id")
    );
    assert!(rw_mock.recorded_calls()[0].sql.contains("name = $p0"));

    // Idempotent replay returns cached result without calling transport again.
    let replayed = rw_conn
        .mutate(
            MutateRequest {
                ctx: Some(CallContext {
                    idempotency_key: "idem-1".to_owned(),
                    ..CallContext::default()
                }),
                operation: "create_person".to_owned(),
                arguments: make_args(create_args),
                approval: None,
                ..MutateRequest::default()
            },
            scope_for("t-mut"),
        )
        .await
        .expect("idempotent replay ok");
    assert!(replayed.was_replayed);
    assert_eq!(rw_mock.recorded_calls().len(), 1);

    // Reusing same idempotency_key with different args fails with Conflict.
    let different_args = json!({ "data": { "name": "Mallory" } });
    let conflict_proof = sign_test_approval(
        &sk,
        "appr-2",
        "alice",
        "create_person",
        &different_args,
        "idem-1",
    );
    let conflict_err = rw_conn
        .mutate(
            MutateRequest {
                ctx: Some(CallContext {
                    idempotency_key: "idem-1".to_owned(),
                    ..CallContext::default()
                }),
                operation: "create_person".to_owned(),
                arguments: make_args(different_args),
                approval: Some(conflict_proof),
                ..MutateRequest::default()
            },
            scope_for("t-mut"),
        )
        .await
        .expect_err("idempotency conflict must fail");
    assert_eq!(conflict_err.code, NgcErrorCode::Conflict);

    // Replaying same approval_id (`appr-1`) under a different idempotency_key (`idem-2`) is rejected.
    let replay_args = json!({ "data": { "name": "Bob" } });
    let replayed_proof = sign_test_approval(
        &sk,
        "appr-1",
        "alice",
        "create_person",
        &replay_args,
        "idem-2",
    );
    let replay_err = rw_conn
        .mutate(
            MutateRequest {
                ctx: Some(CallContext {
                    idempotency_key: "idem-2".to_owned(),
                    ..CallContext::default()
                }),
                operation: "create_person".to_owned(),
                arguments: make_args(replay_args),
                approval: Some(replayed_proof),
                ..MutateRequest::default()
            },
            scope_for("t-mut"),
        )
        .await
        .expect_err("approval replay must fail");
    assert_eq!(replay_err.code, NgcErrorCode::PermissionDenied);

    // Valid RELATE mutation binds endpoints with tenant_id isolation.
    let rel_args = json!({ "inId": "person:1", "outId": "person:2", "data": { "weight": 0.9 } });
    let rel_proof = sign_test_approval(
        &sk,
        "appr-rel-1",
        "alice",
        "relate_knows",
        &rel_args,
        "idem-rel-1",
    );
    let rel_applied = rw_conn
        .mutate(
            MutateRequest {
                ctx: Some(CallContext {
                    idempotency_key: "idem-rel-1".to_owned(),
                    ..CallContext::default()
                }),
                operation: "relate_knows".to_owned(),
                arguments: make_args(rel_args),
                approval: Some(rel_proof),
                ..MutateRequest::default()
            },
            scope_for("t-mut"),
        )
        .await
        .expect("relate ok");
    assert_eq!(rel_applied.outcome, MutationOutcome::OutcomeApplied as i32);
    let last_call = rw_mock.recorded_calls().pop().expect("relate call");
    assert!(last_call.sql.contains("RELATE (SELECT VALUE id FROM person WHERE tenant_id = $tenant_id AND id = $p0)->knows->(SELECT VALUE id FROM person WHERE tenant_id = $tenant_id AND id = $p1)"));
}

// spec: DATA-009, INV-09
#[tokio::test]
async fn surreal_sketch_and_explain_return_privacy_preserving_and_parameterized_outputs() {
    let mock = MockSurrealTransport::new();
    mock.push_result(json!([
        { "email": "a@example.com", "tenant_id": "t-sk" },
        { "email": "b@example.com", "tenant_id": "t-sk" },
        { "email": "b@example.com", "tenant_id": "t-sk" },
        { "email": null, "tenant_id": "t-sk" }
    ]));

    let cfg = SurrealConfig::new("surreal-sk", "https://db.internal:8000", "ns", "db")
        .with_allowed_tables(["person"]);
    let connector = SurrealConnector::new(cfg, mock.clone())
        .expect("conn")
        .with_schema(test_schema());

    let sketch = connector
        .sketch(
            SketchRequest {
                operation: "list_person".to_owned(),
                field_path: "email".to_owned(),
                sample_size: 10,
                salt: b"tenant-salt".to_vec(),
                bottom_k: 4,
                ..SketchRequest::default()
            },
            scope_for("t-sk"),
        )
        .await
        .expect("sketch ok");
    assert!(sketch.exact);
    assert_eq!(sketch.sample_count, 4);
    assert_eq!(sketch.distinct_estimate, 2);
    assert!((sketch.null_ratio - 0.25).abs() < 1e-9);
    assert_eq!(sketch.bottom_k_hashes.len(), 2);
    assert!(sketch.bottom_k_hashes[0] < sketch.bottom_k_hashes[1]);
    assert_eq!(sketch.value_kind, "string");

    // Explain builds native query without hitting transport.
    mock.clear_calls();
    let explain = connector
        .explain(
            QueryRequest {
                operation: "get_person".to_owned(),
                arguments: make_args(json!({ "id": "person:secret-value" })),
                ..QueryRequest::default()
            },
            scope_for("t-sk"),
        )
        .await
        .expect("explain ok");
    assert!(mock.recorded_calls().is_empty());
    assert!(
        explain
            .native_query
            .contains("tenant_id = $tenant_id AND id = $p0")
    );
    assert!(!explain.native_query.contains("secret-value"));
    let details = prost_struct_to_json_map(&explain.details.expect("details"));
    assert_eq!(details.get("tenantIsolated"), Some(&json!(true)));
}

// spec: DATA-009, TM-02
proptest! {
    #[test]
    fn surreal_arbitrary_values_never_interpolate_into_sql_and_invalid_idents_reject(
        user_val in ".*['\";$\\\\`-].*",
        bad_ident in ".*[^A-Za-z0-9_].*"
    ) {
        prop_assert!(validate_surreal_ident(&bad_ident, "test").is_err());

        let cfg = SurrealConfig::new("prop", "https://db.internal:8000", "ns", "db")
            .with_allowed_tables(["person"]);
        let schema = test_schema();
        let scope = scope_for("tenant-prop");

        let mut base_args = Map::new();
        base_args.insert("name".to_owned(), Value::String("alice".to_owned()));
        let baseline = SurrealQuery::compile_list(
            &cfg,
            &schema,
            "list_person",
            "person",
            Some(&base_args),
            None,
            &[],
            &[],
            Some(10),
            0,
            &scope,
        )
        .expect("baseline compile must succeed");

        let mut args = Map::new();
        args.insert("name".to_owned(), Value::String(user_val.clone()));
        let bound = SurrealQuery::compile_list(
            &cfg,
            &schema,
            "list_person",
            "person",
            Some(&args),
            None,
            &[],
            &[],
            Some(10),
            0,
            &scope,
        )
        .expect("parameterized compile must succeed");
        // Parameterization invariance: adversarial input never changes generated SQL text.
        prop_assert_eq!(&bound.sql, &baseline.sql);
        prop_assert!(bound.sql.contains("tenant_id = $tenant_id"));
        prop_assert_eq!(bound.params.get("p0"), Some(&Value::String(user_val)));
    }
}

// spec: DATA-007, DATA-008, DATA-009, INV-09, NGC-032
#[tokio::test]
async fn surreal_custom_tenant_field_update_delete_saturation_and_config_guards() {
    // 1. Config hard caps on max_rows (<= 1_000) and max_depth (<= 16).
    let too_many_rows = SurrealConfig::new("cap-rows", "https://db.internal:8000", "ns", "db")
        .with_max_rows(MAX_ROWS_CAP + 1);
    assert!(too_many_rows.validate().is_err());

    let too_deep = SurrealConfig::new("cap-depth", "https://db.internal:8000", "ns", "db")
        .with_max_depth(HARD_MAX_DEPTH + 1);
    assert!(too_deep.validate().is_err());

    // 2. Bearer vault resolution + redaction + FROM/TO relation introspection + custom tenant_field.
    let signing_key = Ed25519SigningKey::from_seed([9_u8; 32]).expect("signing key");
    let verifying_key = signing_key.verifying_key().expect("verifying key");
    let vault = InMemoryVault::default().with_secret("surreal/bearer", "bearer-top-secret-xyz");
    let redactor = Arc::new(Redactor::new());

    let cfg = SurrealConfig::new("surreal-custom", "https://db.internal:8000", "ns", "db")
        .with_auth(SurrealAuthConfig::Bearer {
            token_secret: "secret://surreal/bearer".to_owned(),
        })
        .with_tenant_field("org_id")
        .with_read_only(false)
        .with_max_in_flight(1)
        .with_supports_explain(false)
        .with_approval_verifying_key(verifying_key);
    let resolved =
        ResolvedSurrealAuth::resolve(&cfg.auth, &vault, &redactor).expect("bearer auth resolves");
    assert_eq!(
        resolved
            .authorization_header()
            .expect("header")
            .expose_secret(),
        "Bearer bearer-top-secret-xyz"
    );
    assert!(
        !redactor
            .redact_text("failed bearer-top-secret-xyz")
            .contains("bearer-top-secret-xyz")
    );

    // Introspect TYPE RELATION with `FROM ... TO ...` syntax.
    let mock = MockSurrealTransport::new();
    mock.push_result(json!({
        "tables": {
            "person": "DEFINE TABLE person SCHEMAFULL",
            "works_at": "DEFINE TABLE works_at TYPE RELATION FROM person TO company SCHEMAFULL"
        }
    }));
    mock.push_result(json!({
        "fields": {
            "name": "DEFINE FIELD name ON person TYPE string",
            "org_id": "DEFINE FIELD org_id ON person TYPE string"
        }
    }));
    mock.push_result(json!({
        "fields": {
            "in": "DEFINE FIELD in ON works_at TYPE record<person>",
            "out": "DEFINE FIELD out ON works_at TYPE record<company>",
            "role": "DEFINE FIELD role ON works_at TYPE string"
        }
    }));
    let introspected = SurrealSchema::introspect(&mock, &cfg, &scope_for("t-org"), &redactor)
        .await
        .expect("introspect");
    let rel = introspected
        .relation("works_at")
        .expect("relation works_at");
    assert_eq!(rel.in_tables, vec!["person".to_owned()]);
    assert_eq!(rel.out_tables, vec!["company".to_owned()]);
    mock.clear_calls();

    let connector = SurrealConnector::new(cfg, mock.clone())
        .expect("connector")
        .with_schema(introspected);

    // 3. `supports_explain = false` returns Unimplemented.
    let explain_err = connector
        .explain(
            QueryRequest {
                operation: "get_person".to_owned(),
                arguments: make_args(json!({ "id": "person:1" })),
                ..QueryRequest::default()
            },
            scope_for("t-org"),
        )
        .await
        .expect_err("explain disabled");
    assert_eq!(explain_err.code, NgcErrorCode::Unimplemented);

    // 4. Update & Delete mutations enforce custom `org_id = $tenant_id`.
    let update_args = json!({
        "id": "person:1",
        "data": { "name": "Grace Updated" }
    });
    let update_proof = sign_test_approval(
        &signing_key,
        "apr-upd-1",
        "ops@example.com",
        "update_person",
        &update_args,
        "idem-upd-1",
    );
    mock.push_result(json!([
        { "id": "person:1", "org_id": "t-org", "name": "Grace Updated" }
    ]));
    let upd_resp = connector
        .mutate(
            MutateRequest {
                operation: "update_person".to_owned(),
                arguments: make_args(update_args),
                approval: Some(update_proof),
                dry_run: false,
                ctx: Some(CallContext {
                    idempotency_key: "idem-upd-1".to_owned(),
                    ..CallContext::default()
                }),
                ..MutateRequest::default()
            },
            scope_for("t-org"),
        )
        .await
        .expect("update applied");
    assert_eq!(upd_resp.outcome, MutationOutcome::OutcomeApplied as i32);
    let upd_result = prost_struct_to_json_map(&upd_resp.result.expect("result"));
    assert_eq!(upd_result.get("name"), Some(&json!("Grace Updated")));

    let del_args = json!({ "id": "person:1" });
    let del_proof = sign_test_approval(
        &signing_key,
        "apr-del-1",
        "ops@example.com",
        "delete_person",
        &del_args,
        "idem-del-1",
    );
    mock.push_result(json!([
        { "id": "person:1", "org_id": "t-org", "name": "Grace Updated" }
    ]));
    let del_resp = connector
        .mutate(
            MutateRequest {
                operation: "delete_person".to_owned(),
                arguments: make_args(del_args),
                approval: Some(del_proof),
                dry_run: false,
                ctx: Some(CallContext {
                    idempotency_key: "idem-del-1".to_owned(),
                    ..CallContext::default()
                }),
                ..MutateRequest::default()
            },
            scope_for("t-org"),
        )
        .await
        .expect("delete applied");
    let del_result = prost_struct_to_json_map(&del_resp.result.expect("result"));
    assert_eq!(del_result.get("deleted").and_then(Value::as_f64), Some(1.0));

    let calls = mock.recorded_calls();
    assert_eq!(calls.len(), 2);
    assert!(
        calls[0]
            .sql
            .contains("UPDATE person SET name = $p0 WHERE org_id = $tenant_id AND id = $p1;")
    );
    assert_eq!(calls[0].params.get("tenant_id"), Some(&json!("t-org")));
    assert!(
        calls[1]
            .sql
            .contains("DELETE person WHERE org_id = $tenant_id AND id = $p0 RETURN BEFORE;")
    );
    assert_eq!(calls[1].params.get("tenant_id"), Some(&json!("t-org")));

    // 5. In-flight saturation (`max_in_flight = 1`) returns ResourceExhausted + retry_after_ms.
    mock.clear_calls();
    mock.push_result(json!([
        { "id": "person:2", "org_id": "t-org", "name": "HoldingPermit" }
    ]));
    let held_stream = connector
        .query(
            QueryRequest {
                operation: "get_person".to_owned(),
                arguments: make_args(json!({ "id": "person:2" })),
                ..QueryRequest::default()
            },
            scope_for("t-org"),
        )
        .await
        .expect("first stream acquires single permit");

    let sat_err = match connector
        .query(
            QueryRequest {
                operation: "get_person".to_owned(),
                arguments: make_args(json!({ "id": "person:3" })),
                ..QueryRequest::default()
            },
            scope_for("t-org"),
        )
        .await
    {
        Ok(_) => panic!("saturated connector must reject second concurrent call"),
        Err(e) => e,
    };
    assert_eq!(sat_err.code, NgcErrorCode::ResourceExhausted);
    assert!(sat_err.retry_after_ms > 0);

    drop(held_stream);
    mock.push_result(json!([
        { "id": "person:3", "org_id": "t-org", "name": "AfterDrop" }
    ]));
    let mut recovered = connector
        .query(
            QueryRequest {
                operation: "get_person".to_owned(),
                arguments: make_args(json!({ "id": "person:3" })),
                ..QueryRequest::default()
            },
            scope_for("t-org"),
        )
        .await
        .expect("permit released after stream drop");
    assert!(recovered.next().await.is_some());
}

// spec: DATA-007, DATA-009, INV-09, INV-15
#[test]
fn offline_fuzz_surreal_query_corpus_replay_parameterizes_and_rejects_injection() {
    let corpus_dir =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/corpus/fuzz_surreal_query");
    let entries: Vec<_> = std::fs::read_dir(&corpus_dir)
        .expect("fuzz_surreal_query corpus exists")
        .collect::<Result<Vec<_>, _>>()
        .expect("read corpus entries");
    assert!(entries.len() >= 3);

    let schema = test_schema();
    let mut cfg = SurrealConfig::new(
        "surreal-replay",
        "https://surreal.internal:8000",
        "ns",
        "db",
    );
    cfg.read_only = false;
    cfg.allowed_tables.insert("person".to_owned());
    let scope = scope_for("tenant-replay");

    for entry in entries {
        let raw = std::fs::read_to_string(entry.path()).expect("utf8 seed");
        let _ = validate_surreal_ident(&raw, "table");
        let _ = gap_ngc_surreal::decode_cursor(
            "list_person",
            "args_hash",
            "tenant-replay",
            &raw,
            &[0x5A_u8; 32],
        );
        let _ = SurrealQuery::compile_get_by_id(
            &cfg,
            &schema,
            "person",
            Value::String(raw.clone()),
            &[],
            &scope,
        );
        if let Ok(Value::Object(map)) = serde_json::from_str::<Value>(&raw) {
            let _ = SurrealQuery::compile_mutation(&cfg, &schema, "create_person", &map, &scope);
        }
    }

    let inj = std::fs::read_to_string(corpus_dir.join("injection_attempt.txt")).expect("inj seed");
    assert!(
        validate_surreal_ident(&inj, "table").is_err(),
        "injection seed must fail identifier validation"
    );
    let adv_payload =
        std::fs::read_to_string(corpus_dir.join("adversarial_payload.json")).expect("adv payload");
    let adv_map: Map<String, Value> =
        serde_json::from_str(&adv_payload).expect("adversarial payload JSON");
    assert!(
        SurrealQuery::compile_mutation(&cfg, &schema, "create_person", &adv_map, &scope).is_err(),
        "raw SQL keys in payload must fail closed"
    );
}

// spec: DATA-009, DATA-010, INV-09, INV-18
#[tokio::test]
async fn surreal_selection_projects_tenant_internally_and_foreach_rejects_multikey_sets() {
    let mock = MockSurrealTransport::new().with_handler(|sql, _params, _scope| {
        assert!(
            sql.contains("tenant_id"),
            "SurrealQL SELECT must internally fetch tenant_id for verify_rows_tenant: {sql}"
        );
        Ok(vec![SurrealStatementResult {
            status: "OK".to_owned(),
            result: json!([
                { "id": "person:1", "name": "Alice", "tenant_id": "t-proj" }
            ]),
            time: Some("5µs".to_owned()),
            detail: None,
        }])
    });

    let cfg = SurrealConfig::new("surreal-proj", "https://db.internal:8000", "ns", "db")
        .with_allowed_tables(["person"]);
    let conn = SurrealConnector::new(cfg, mock.clone())
        .expect("conn")
        .with_schema(test_schema());

    // Selection requests ONLY `name` (omits `tenant_id`). Query projects `tenant_id` internally,
    // verifies it via `verify_rows_tenant`, and strips `tenant_id` from output.
    let mut stream = conn
        .query(
            QueryRequest {
                operation: "get_person".to_owned(),
                arguments: make_args(json!({ "id": "person:1" })),
                selection: Some(Selection {
                    fields: vec![SelectionField {
                        name: "name".to_owned(),
                        ..SelectionField::default()
                    }],
                }),
                ..QueryRequest::default()
            },
            scope_for("t-proj"),
        )
        .await
        .expect("get_person succeeds when upstream returns verified tenant_id");
    let mut rows = Vec::new();
    while let Some(item) = stream.next().await {
        if let Some(query_response::Chunk::Rows(r)) = item.expect("chunk").chunk {
            rows.extend(r.rows);
        }
    }
    assert_eq!(rows.len(), 1);
    let projected = prost_struct_to_json_map(&rows[0]);
    assert_eq!(projected.get("name"), Some(&json!("Alice")));
    assert!(!projected.contains_key("tenant_id"));

    // Multi-key VariableSet containing `"id"` plus an extra key must fail in foreach slot (M9-F-09).
    let fe_stream = conn
        .query(
            QueryRequest {
                operation: "get_person".to_owned(),
                foreach: vec![
                    VariableSet {
                        index: 0,
                        values: make_args(json!({ "id": "person:1" })),
                    },
                    VariableSet {
                        index: 1,
                        values: make_args(json!({ "id": "person:2", "name": "ExtraIgnored" })),
                    },
                ],
                ..QueryRequest::default()
            },
            scope_for("t-proj"),
        )
        .await
        .expect("foreach stream opens");
    let collected = ForeachCollector::new(2)
        .collect_stream(fe_stream)
        .await
        .expect("collect");
    assert_eq!(collected.slots[0].as_ref().map(Vec::len), Ok(1));
    let slot1_err = collected.slots[1]
        .as_ref()
        .expect_err("multi-key VariableSet must error");
    assert_eq!(slot1_err.code, NgcErrorCode::InvalidArgument);
}

// spec: SEC-075, DATA-007
#[tokio::test]
async fn surreal_https_loopback_tls_enforces_tls_config_and_succeeds_with_ca() {
    use axum::Router;
    use axum::routing::post;
    use gap_net::{TlsClientConfig, TlsServerAcceptor};
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use hyper_util::server::conn::auto::Builder;
    use hyper_util::service::TowerToHyperService;
    use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair};

    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_key = KeyPair::generate().unwrap();
    let ca = CertifiedIssuer::self_signed(ca_params, ca_key).unwrap();
    let ca_pem = ca.pem();

    let srv_params =
        CertificateParams::new(vec!["localhost".to_owned(), "127.0.0.1".to_owned()]).unwrap();
    let srv_key = KeyPair::generate().unwrap();
    let srv_cert = srv_params.signed_by(&srv_key, &ca).unwrap();
    let acceptor = TlsServerAcceptor::from_pem(
        srv_cert.pem().as_bytes(),
        srv_key.serialize_pem().as_bytes(),
        None,
        false,
        vec![b"http/1.1".to_vec()],
    )
    .unwrap();

    let app = Router::new().route(
        "/sql",
        post(|| async {
            axum::Json(json!([{
                "status": "OK",
                "result": [{ "id": "person:1", "tenant_id": "t-tls", "name": "Ada" }]
            }]))
        }),
    );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop_tx, mut stop_rx) = tokio::sync::oneshot::channel::<()>();
    let srv = tokio::spawn(async move {
        let builder = Builder::new(TokioExecutor::new());
        loop {
            tokio::select! {
                _ = &mut stop_rx => break,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { break; };
                    let acc = acceptor.clone();
                    let app_clone = app.clone();
                    let b = builder.clone();
                    tokio::spawn(async move {
                        if let Ok(tls_stream) = acc.accept(stream).await {
                            let _ = b
                                .serve_connection(TokioIo::new(tls_stream), TowerToHyperService::new(app_clone))
                                .await;
                        }
                    });
                }
            }
        }
    });

    let vault = InMemoryVault::default();
    let redactor = Arc::new(Redactor::new());
    let host_port = format!("127.0.0.1:{}", addr.port());
    let endpoint = format!("https://{host_port}");

    let cfg_no_tls = SurrealConfig::new("sr-tls", &endpoint, "ns", "db")
        .with_allowed_tables(["person"])
        .with_egress_allow(vec!["127.0.0.1/32".to_owned()]);
    let transport_no_tls =
        GapNetSurrealTransport::from_config(&cfg_no_tls, &vault, Arc::clone(&redactor))
            .expect("transport without tls builds");
    let conn_no_tls = SurrealConnector::with_redactor(
        cfg_no_tls.clone(),
        transport_no_tls,
        Arc::clone(&redactor),
    )
    .expect("connector")
    .with_schema(test_schema());
    let no_tls_err = match conn_no_tls
        .query(
            QueryRequest {
                operation: "get_person".to_owned(),
                arguments: make_args(json!({ "id": "person:1" })),
                ..QueryRequest::default()
            },
            scope_for("t-tls"),
        )
        .await
    {
        Ok(_) => panic!("https without TLS config must fail closed"),
        Err(e) => e,
    };
    assert_eq!(no_tls_err.code, NgcErrorCode::FailedPrecondition);

    let tls = TlsClientConfig::from_pem(ca_pem.as_bytes(), None, None).unwrap();
    let cfg_tls = cfg_no_tls.with_tls(tls);
    let transport_tls =
        GapNetSurrealTransport::from_config(&cfg_tls, &vault, Arc::clone(&redactor))
            .expect("transport with tls builds");
    let conn_tls = SurrealConnector::with_redactor(cfg_tls, transport_tls, redactor)
        .expect("connector")
        .with_schema(test_schema());
    let mut stream = conn_tls
        .query(
            QueryRequest {
                operation: "get_person".to_owned(),
                arguments: make_args(json!({ "id": "person:1" })),
                ..QueryRequest::default()
            },
            scope_for("t-tls"),
        )
        .await
        .expect("https surreal query succeeds with CA");
    let mut rows = Vec::new();
    while let Some(item) = stream.next().await {
        if let Some(query_response::Chunk::Rows(rc)) = item.expect("chunk").chunk {
            rows.extend(rc.rows);
        }
    }
    assert_eq!(rows.len(), 1);

    let _ = stop_tx.send(());
    srv.abort();
}

// spec: DATA-015
// ADR-040
#[tokio::test]
async fn surreal_v4_path_scoped_and_v3_header_scoped_endpoints_work_end_to_end() {
    use axum::Router;
    use axum::http::HeaderMap;
    use axum::routing::post;
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use hyper_util::server::conn::auto::Builder;
    use hyper_util::service::TowerToHyperService;

    #[derive(Debug, Default, PartialEq, Eq)]
    struct V4Headers {
        ns: Option<String>,
        db: Option<String>,
        read_only: Option<String>,
        max_staleness_ms: Option<String>,
    }

    #[derive(Default)]
    struct Seen {
        v4_calls: Vec<V4Headers>,
        v3_calls: usize,
    }

    let seen = Arc::new(Mutex::new(Seen::default()));
    let seen_v4 = Arc::clone(&seen);
    let seen_v3 = Arc::clone(&seen);

    let app = Router::new()
        .route(
            "/ns/app_ns/db/main_db/sql",
            post(move |headers: HeaderMap| {
                let state = Arc::clone(&seen_v4);
                async move {
                    let hdr = |k: &str| {
                        headers
                            .get(k)
                            .and_then(|v| v.to_str().ok())
                            .map(ToOwned::to_owned)
                    };
                    if let Ok(mut guard) = state.lock() {
                        guard.v4_calls.push(V4Headers {
                            ns: hdr("surreal-ns"),
                            db: hdr("surreal-db"),
                            read_only: hdr("x-surreal-read-only"),
                            max_staleness_ms: hdr("x-surreal-max-staleness-ms"),
                        });
                    }
                    axum::Json(json!([{
                        "status": "OK",
                        "result": [{ "id": "person:v4", "tenant_id": "t-v4", "name": "V4" }]
                    }]))
                }
            }),
        )
        .route(
            "/sql",
            post(move || {
                let state = Arc::clone(&seen_v3);
                async move {
                    if let Ok(mut guard) = state.lock() {
                        guard.v3_calls += 1;
                    }
                    axum::Json(json!([{
                        "status": "OK",
                        "result": [{ "id": "person:v3", "tenant_id": "t-v3", "name": "V3" }]
                    }]))
                }
            }),
        );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop_tx, mut stop_rx) = tokio::sync::oneshot::channel::<()>();
    let srv = tokio::spawn(async move {
        let builder = Builder::new(TokioExecutor::new());
        loop {
            tokio::select! {
                _ = &mut stop_rx => break,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { break; };
                    let app_clone = app.clone();
                    let b = builder.clone();
                    tokio::spawn(async move {
                        let _ = b
                            .serve_connection(TokioIo::new(stream), TowerToHyperService::new(app_clone))
                            .await;
                    });
                }
            }
        }
    });

    let vault = InMemoryVault::default();
    let redactor = Arc::new(Redactor::new());
    let base_url = format!("http://127.0.0.1:{}", addr.port());

    let cfg_v4 = SurrealConfig::new("sr-v4", &base_url, "app_ns", "main_db")
        .with_allow_insecure_http(true)
        .with_allowed_tables(["person"])
        .with_egress_allow(vec!["127.0.0.1/32".to_owned()])
        .with_sql_endpoint_mode(SurrealSqlEndpointMode::PathScopedV4)
        .with_compatibility_version("v4")
        .with_read_only_strict(true)
        .with_read_only_max_staleness_ms(5_000);
    let tr_v4 = GapNetSurrealTransport::from_config(&cfg_v4, &vault, Arc::clone(&redactor))
        .expect("v4 transport builds");
    assert_eq!(
        tr_v4.sql_url(),
        format!("{base_url}/ns/app_ns/db/main_db/sql")
    );
    let conn_v4 = SurrealConnector::with_redactor(cfg_v4, tr_v4, Arc::clone(&redactor))
        .expect("v4 connector")
        .with_schema(test_schema());
    let mut s4 = conn_v4
        .query(
            QueryRequest {
                operation: "get_person".to_owned(),
                arguments: make_args(json!({ "id": "person:v4" })),
                ..QueryRequest::default()
            },
            scope_for("t-v4"),
        )
        .await
        .expect("v4 query succeeds");
    let mut v4_rows = 0usize;
    while let Some(item) = s4.next().await {
        if let Some(query_response::Chunk::Rows(rc)) = item.expect("v4 chunk").chunk {
            v4_rows += rc.rows.len();
        }
    }
    assert_eq!(v4_rows, 1);

    let cfg_v3 = SurrealConfig::new("sr-v3", &base_url, "app_ns", "main_db")
        .with_allow_insecure_http(true)
        .with_allowed_tables(["person"])
        .with_egress_allow(vec!["127.0.0.1/32".to_owned()])
        .with_sql_endpoint_mode(SurrealSqlEndpointMode::HeaderScoped)
        .with_compatibility_version("v3");
    let tr_v3 = GapNetSurrealTransport::from_config(&cfg_v3, &vault, Arc::clone(&redactor))
        .expect("v3 transport builds");
    assert_eq!(tr_v3.sql_url(), format!("{base_url}/sql"));
    let conn_v3 = SurrealConnector::with_redactor(cfg_v3, tr_v3, redactor)
        .expect("v3 connector")
        .with_schema(test_schema());
    let mut s3 = conn_v3
        .query(
            QueryRequest {
                operation: "get_person".to_owned(),
                arguments: make_args(json!({ "id": "person:v3" })),
                ..QueryRequest::default()
            },
            scope_for("t-v3"),
        )
        .await
        .expect("v3 query succeeds");
    let mut v3_rows = 0usize;
    while let Some(item) = s3.next().await {
        if let Some(query_response::Chunk::Rows(rc)) = item.expect("v3 chunk").chunk {
            v3_rows += rc.rows.len();
        }
    }
    assert_eq!(v3_rows, 1);

    {
        let guard = seen.lock().unwrap();
        assert_eq!(guard.v4_calls.len(), 1);
        assert_eq!(
            guard.v4_calls[0],
            V4Headers {
                ns: Some("app_ns".to_owned()),
                db: Some("main_db".to_owned()),
                read_only: Some("true".to_owned()),
                max_staleness_ms: Some("5000".to_owned()),
            }
        );
        assert_eq!(guard.v3_calls, 1);
    }

    let _ = stop_tx.send(());
    srv.abort();
}

// spec: DATA-015
// ADR-040
#[test]
fn surreal_v4_config_rejects_unsafe_path_idents_and_invalid_staleness() {
    assert_eq!(MAX_READ_ONLY_STALENESS_MS, 60_000);
    for bad in ["", "../admin", "ns/sub", "db?x=1", "db#frag", "a b", "café"] {
        assert!(
            validate_surreal_path_ident(bad, "namespace").is_err(),
            "unsafe ident `{bad}` must fail"
        );
        assert!(
            SurrealConfig::new("sr", "https://db.example.com", bad, "main")
                .with_sql_endpoint_mode(SurrealSqlEndpointMode::PathScopedV4)
                .validate()
                .is_err()
        );
    }
    let long = "a".repeat(129);
    assert!(validate_surreal_path_ident(&long, "database").is_err());

    let (_, resolved_trimmed) = resolve_endpoint_sql_url(
        "https://db.example.com/surreal/sql",
        SurrealSqlEndpointMode::PathScopedV4,
        "org_1",
        "prod-db",
    )
    .expect("valid v4 path url");
    assert_eq!(
        resolved_trimmed,
        "https://db.example.com/surreal/ns/org_1/db/prod-db/sql"
    );

    assert!(
        SurrealConfig::new("sr", "https://db.example.com", "ns", "db")
            .with_compatibility_version("v5")
            .validate()
            .is_err()
    );
    assert!(
        SurrealConfig::new("sr", "https://db.example.com", "ns", "db")
            .with_sql_endpoint_mode(SurrealSqlEndpointMode::PathScopedV4)
            .with_compatibility_version("v3")
            .validate()
            .is_err()
    );
    assert!(
        SurrealConfig::new("sr", "https://db.example.com", "ns", "db")
            .with_read_only_max_staleness_ms(0)
            .validate()
            .is_err()
    );
    assert!(
        SurrealConfig::new("sr", "https://db.example.com", "ns", "db")
            .with_read_only_max_staleness_ms(MAX_READ_ONLY_STALENESS_MS + 1)
            .validate()
            .is_err()
    );
    assert!(
        SurrealConfig::new("sr", "https://db.example.com", "ns", "db")
            .with_read_only(false)
            .with_read_only_strict(true)
            .validate()
            .is_err()
    );
    assert!(
        SurrealConfig::new("sr", "https://db.example.com", "ns", "db")
            .with_read_only(false)
            .with_read_only_max_staleness_ms(100)
            .validate()
            .is_err()
    );
}
