//! Unit and HTTP loopback integration tests for `gap-ngc-olap` (`DATA-001`..`DATA-006`, `ADR-039`).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::extract::State;
use axum::http::Uri;
use axum::routing::post;
use futures_util::StreamExt;
use gap_core::error::{ErrorCode, GapError, NgcErrorCode};
use gap_ngc_olap::connector::OlapConnector;
use gap_ngc_olap::error::partition_key_required_error;
use gap_ngc_olap::guard::{
    compile_append_insert, compile_read_query, enforce_unconditional_sql_ban,
};
use gap_ngc_olap::transport::{GapNetOlapTransport, MockOlapTransport};
use gap_ngc_olap::{
    OlapAuthConfig, OlapColumnSpec, OlapConfig, OlapScalarType, OlapTableSpec,
    olap_adapter_protocol_name,
};
use gap_ngc_sdk::connector::{BoxStream, CallScope, Connector, NgcResult};
use gap_ngc_sdk::error::{json_map_to_prost_struct, prost_struct_to_json_map};
use gap_proto::ngc::v1::{
    ApprovalProof, CallContext, Complete, DescribeRequest, MutateRequest, Protocol, QueryRequest,
    QueryResponse, VariableSet, query_response,
};
use gap_sec::crypto::{Ed25519SigningKey, base64url_encode, blake3_hash, hex_encode};
use gap_sec::egress::EgressPolicy;
use gap_sec::vault::{EnvVault, Redactor, SecretString};
use serde_json::{Map, Value, json};
use tokio::net::TcpListener;
use tokio::time::Instant;

fn scope_for(tenant: &str) -> CallScope {
    let mut scope = CallScope::for_test(Instant::now() + Duration::from_secs(30));
    scope.tenant_id = tenant.to_owned();
    scope
}

fn json_obj_struct(val: &Value) -> prost_types::Struct {
    json_map_to_prost_struct(val.as_object().expect("JSON object"))
}

async fn collect_query_stream(
    mut stream: BoxStream<QueryResponse>,
) -> NgcResult<(Vec<prost_types::Struct>, Option<Complete>)> {
    let mut rows = Vec::new();
    let mut complete = None;
    while let Some(item) = stream.next().await {
        match item?.chunk {
            Some(query_response::Chunk::Rows(rc)) => rows.extend(rc.rows),
            Some(query_response::Chunk::Complete(c)) => complete = Some(c),
            None => {}
        }
    }
    Ok((rows, complete))
}

fn sample_events_table() -> OlapTableSpec {
    OlapTableSpec {
        name: "events".to_owned(),
        database: None,
        tenant_column: "tenant_id".to_owned(),
        global_small_lookup: false,
        partition_keys: vec!["event_date".to_owned()],
        columns: vec![
            OlapColumnSpec::new("tenant_id", OlapScalarType::String),
            OlapColumnSpec::new("event_date", OlapScalarType::Date),
            OlapColumnSpec::new("event_id", OlapScalarType::String),
            OlapColumnSpec::new("latency_ms", OlapScalarType::Int64),
        ],
        description: Some("Partitioned HTTP latency telemetry".to_owned()),
    }
}

fn sign_approval(
    sk: &Ed25519SigningKey,
    approval_id: &str,
    decided_by: &str,
    operation: &str,
    args: &Value,
    idem_key: &str,
) -> ApprovalProof {
    let args_hash = blake3_hash(&serde_json::to_vec(args).unwrap());
    let args_hex = hex_encode(&args_hash);
    let secs = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
    )
    .unwrap_or(0);
    let nanos = 0_i32;
    let mut msg = Vec::new();
    msg.extend_from_slice(b"gap-approval-v1");
    msg.push(0);
    msg.extend_from_slice(approval_id.as_bytes());
    msg.push(0);
    msg.extend_from_slice(decided_by.as_bytes());
    msg.push(0);
    msg.extend_from_slice(&secs.to_le_bytes());
    msg.extend_from_slice(&nanos.to_le_bytes());
    msg.push(0);
    msg.extend_from_slice(operation.as_bytes());
    msg.push(0);
    msg.extend_from_slice(args_hex.as_bytes());
    msg.push(0);
    msg.extend_from_slice(idem_key.as_bytes());
    let sig = sk.sign(&msg).unwrap();
    ApprovalProof {
        approval_id: approval_id.to_owned(),
        decided_by: decided_by.to_owned(),
        decided_at: Some(prost_types::Timestamp {
            seconds: secs,
            nanos,
        }),
        signature: base64url_encode(&sig),
    }
}

// spec: DATA-002, DATA-003, GQL-070, GQL-072
#[tokio::test]
async fn olap_defaults_read_only_and_enforces_partition_key_guard_with_suggestion() {
    let cfg = OlapConfig::new(
        "olap-analytics",
        "https://clickhouse.internal:8443",
        vec![sample_events_table()],
    );
    assert!(cfg.read_only);
    assert!(!cfg.allow_append_insert);
    assert_eq!(olap_adapter_protocol_name(), "olap");

    let redactor = Arc::new(Redactor::new());
    let transport = MockOlapTransport::new(Vec::new(), Arc::clone(&redactor));
    let conn = OlapConnector::new(cfg, transport).unwrap();
    let scope = scope_for("acme");

    let desc = conn
        .describe(DescribeRequest::default(), scope.clone())
        .await
        .unwrap();
    let d = desc.description.unwrap();
    assert_eq!(d.protocol, Protocol::Custom as i32);
    assert!(!d.capabilities.unwrap().idempotency);

    // Query omitting partition key `event_date` MUST fail BEFORE upstream execution.
    let err = match conn
        .query(
            QueryRequest {
                operation: "olap-analytics.query_events".to_owned(),
                arguments: Some(json_obj_struct(&json!({ "where": { "event_id": "e-1" } }))),
                ..QueryRequest::default()
            },
            scope.clone(),
        )
        .await
    {
        Ok(_) => panic!("expected partition key error when event_date filter omitted"),
        Err(err) => err,
    };
    assert_eq!(err.code, NgcErrorCode::InvalidArgument);
    let gap_err = GapError::from(err);
    assert_eq!(gap_err.code(), ErrorCode::PartitionKeyRequired);
    assert_eq!(
        gap_err
            .suggestion()
            .and_then(|s| s.missing_arguments.clone()),
        Some(vec!["event_date".to_owned()])
    );

    // Query with partition filter succeeds and binds parameterized tenant_id + partition key.
    let mut row = Map::new();
    row.insert("tenant_id".to_owned(), json!("acme"));
    row.insert("event_date".to_owned(), json!("2026-12-01"));
    row.insert("event_id".to_owned(), json!("e-1"));
    row.insert("latency_ms".to_owned(), json!(42));

    let transport_ok = MockOlapTransport::new(vec![row], redactor);
    let conn_ok = OlapConnector::new(
        OlapConfig::new(
            "olap-analytics",
            "https://clickhouse.internal:8443",
            vec![sample_events_table()],
        ),
        transport_ok,
    )
    .unwrap();
    let stream = conn_ok
        .query(
            QueryRequest {
                operation: "olap-analytics.query_events".to_owned(),
                arguments: Some(json_obj_struct(&json!({
                    "where": {
                        "event_date": { "between": ["2026-12-01", "2026-12-02"] }
                    }
                }))),
                ..QueryRequest::default()
            },
            scope.clone(),
        )
        .await
        .unwrap();
    let (rows, complete) = collect_query_stream(stream).await.unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(
        prost_struct_to_json_map(&rows[0])["latency_ms"].as_f64(),
        Some(42.0)
    );
    assert_eq!(complete.unwrap().rows_total, 1);

    // Mutations must be rejected while `read_only = true`.
    let mut_err = conn_ok
        .mutate(
            MutateRequest {
                ctx: Some(CallContext {
                    idempotency_key: "k1".to_owned(),
                    ..CallContext::default()
                }),
                operation: "olap-analytics.insert_events".to_owned(),
                ..MutateRequest::default()
            },
            scope,
        )
        .await
        .unwrap_err();
    assert_eq!(mut_err.code, NgcErrorCode::PermissionDenied);

    let pk_err = partition_key_required_error("events", &["event_date".to_owned()]);
    assert_eq!(
        GapError::from(pk_err).code(),
        ErrorCode::PartitionKeyRequired
    );

    // Health and read-only EXPLAIN work with secret scrubbing.
    let health = conn_ok
        .health(
            gap_proto::ngc::v1::HealthRequest::default(),
            scope_for("acme"),
        )
        .await
        .unwrap();
    assert_eq!(health.version, "olap");

    let explained = conn_ok
        .explain(
            QueryRequest {
                operation: "olap-analytics.query_events".to_owned(),
                arguments: Some(json_obj_struct(&json!({
                    "where": { "event_date": "2026-12-01" }
                }))),
                ..QueryRequest::default()
            },
            scope_for("acme"),
        )
        .await
        .unwrap();
    assert!(explained.native_query.contains("SELECT"));
}

// spec: DATA-004, DATA-006, INV-09, INV-11, NGC-032, RUN-071
#[tokio::test]
async fn olap_unconditional_ddl_ban_parameterization_and_opt_in_append_insert() {
    for dangerous in [
        "SELECT 1; DROP TABLE events",
        "ALTER TABLE events UPDATE latency_ms = 0 WHERE 1=1",
        "ALTER TABLE events DELETE WHERE tenant_id = 'acme'",
        "TRUNCATE TABLE events",
        "OPTIMIZE TABLE events FINAL",
        "SYSTEM FLUSH LOGS",
        "CREATE TABLE x (id Int64) ENGINE=Memory",
        "DELETE FROM events WHERE 1=1",
        "SELECT /**/ DROP FROM events",
    ] {
        assert!(
            enforce_unconditional_sql_ban(dangerous, true).is_err(),
            "must unconditionally ban: {dangerous}"
        );
    }

    let sk = Ed25519SigningKey::from_seed([7_u8; 32]).unwrap();
    let vk = sk.verifying_key().unwrap();

    let mut cfg = OlapConfig::new(
        "olap-analytics",
        "https://clickhouse.internal:8443",
        vec![sample_events_table()],
    );
    cfg.read_only = false;
    cfg.allow_append_insert = true;
    cfg.writable_tables = BTreeSet::from(["events".to_owned()]);
    cfg.max_insert_batch_rows = 2;
    cfg.approval_verifying_key = Some(vk);

    // SQL parameterization check: untrusted string value is NEVER interpolated into SQL body.
    let compiled = compile_read_query(
        &cfg,
        "events",
        Some(&json!({
            "event_date": "2026-12-01",
            "event_id": "x'; DROP TABLE events; --"
        })),
        None,
        Some(10),
        &scope_for("tenant_a"),
    )
    .unwrap();
    assert!(!compiled.sql.contains("DROP TABLE"));
    assert!(compiled.sql.contains("{tenant_id:String}"));
    assert_eq!(
        compiled.params.get("tenant_id").map(String::as_str),
        Some("tenant_a")
    );

    // Cross-tenant spoofing inside append INSERT row must be rejected before dispatch.
    let spoof_err = compile_append_insert(
        &cfg,
        "events",
        &[json!({"tenant_id": "other", "event_date": "2026-12-01", "event_id": "e1", "latency_ms": 5})],
        &scope_for("tenant_a"),
    )
    .unwrap_err();
    assert_eq!(spoof_err.code, NgcErrorCode::PermissionDenied);

    // Over-batch append INSERT (> max_insert_batch_rows) rejected.
    let batch_err = compile_append_insert(
        &cfg,
        "events",
        &[
            json!({"event_date": "2026-12-01", "event_id": "1", "latency_ms": 1}),
            json!({"event_date": "2026-12-01", "event_id": "2", "latency_ms": 2}),
            json!({"event_date": "2026-12-01", "event_id": "3", "latency_ms": 3}),
        ],
        &scope_for("tenant_a"),
    )
    .unwrap_err();
    assert_eq!(batch_err.code, NgcErrorCode::InvalidArgument);

    let redactor = Arc::new(Redactor::new());
    let conn = OlapConnector::new(cfg, MockOlapTransport::new(Vec::new(), redactor)).unwrap();

    let args = json!({
        "rows": [
            {"event_date": "2026-12-01", "event_id": "evt-1", "latency_ms": 12},
            {"event_date": "2026-12-01", "event_id": "evt-2", "latency_ms": 19}
        ]
    });
    let op_id = "olap-analytics.insert_events";
    let proof = sign_approval(&sk, "apr-1", "alice@acme.io", op_id, &args, "idem-100");
    let ctx = Some(CallContext {
        idempotency_key: "idem-100".to_owned(),
        ..CallContext::default()
    });

    // Missing ApprovalProof rejected.
    let no_proof = conn
        .mutate(
            MutateRequest {
                ctx: ctx.clone(),
                operation: op_id.to_owned(),
                arguments: Some(json_obj_struct(&args)),
                approval: None,
                ..MutateRequest::default()
            },
            scope_for("tenant_a"),
        )
        .await
        .unwrap_err();
    assert_eq!(no_proof.code, NgcErrorCode::PermissionDenied);

    let ok = conn
        .mutate(
            MutateRequest {
                ctx: ctx.clone(),
                operation: op_id.to_owned(),
                arguments: Some(json_obj_struct(&args)),
                approval: Some(proof.clone()),
                ..MutateRequest::default()
            },
            scope_for("tenant_a"),
        )
        .await
        .unwrap();
    let res_map = prost_struct_to_json_map(ok.result.as_ref().unwrap());
    assert_eq!(res_map["insertedRows"].as_f64(), Some(2.0));
    assert!(!ok.was_replayed);

    let replay = conn
        .mutate(
            MutateRequest {
                ctx,
                operation: op_id.to_owned(),
                arguments: Some(json_obj_struct(&args)),
                approval: Some(proof),
                ..MutateRequest::default()
            },
            scope_for("tenant_a"),
        )
        .await
        .unwrap();
    assert!(replay.was_replayed);
}

/// `ADR-033` egress pinning + `foreach` batching.
// spec: DATA-001, DATA-002, DATA-005, INV-18, NGC-020, NGC-027
#[tokio::test]
async fn olap_http_transport_sends_readonly_caps_blocks_ssrf_and_batches_foreach() {
    #[derive(Clone)]
    struct ServerState {
        captured_queries: Arc<Mutex<Vec<(String, String)>>>,
    }

    let captured = Arc::new(Mutex::new(Vec::new()));
    let state = ServerState {
        captured_queries: Arc::clone(&captured),
    };
    let app = Router::new()
        .route(
            "/",
            post(
                |State(st): State<ServerState>, uri: Uri, body: String| async move {
                    if let Ok(mut g) = st.captured_queries.lock() {
                        g.push((uri.query().unwrap_or("").to_owned(), body));
                    }
                    axum::Json(json!({
                        "data": [
                            { "tenant_id": "t1", "event_date": "2026-12-01", "event_id": "e1", "latency_ms": 11 },
                            { "tenant_id": "t1", "event_date": "2026-12-01", "event_id": "e2", "latency_ms": 22 }
                        ]
                    }))
                },
            ),
        )
        .with_state(state);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let secret_val = "ch_super_secret_key_8899";
    let vault = EnvVault::from_map(
        "GAP_SECRET_",
        BTreeMap::from([("GAP_SECRET_CH_KEY".to_owned(), secret_val.to_owned())]),
    );
    let redactor = Arc::new(Redactor::new());
    redactor.register_secret(&SecretString::from_slice(secret_val));

    let endpoint = format!("http://127.0.0.1:{}", addr.port());
    let mut cfg = OlapConfig::new("olap-ch", &endpoint, vec![sample_events_table()]);
    cfg.allow_insecure_http = true;
    cfg.pinned_addr = Some(addr);
    cfg.egress_policy = EgressPolicy::for_branch(&endpoint, true, Vec::<&str>::new()).unwrap();
    cfg.auth = OlapAuthConfig::ClickHouseHeadersSecretRef {
        user: "gap_reader".to_owned(),
        key_secret: "env://CH_KEY".to_owned(),
    };

    let transport = GapNetOlapTransport::from_config(&cfg, &vault, Arc::clone(&redactor)).unwrap();
    let conn = OlapConnector::new(cfg, transport).unwrap();
    let scope = scope_for("t1");

    // Batched `foreach` over `event_id` executes ONE ClickHouse HTTP POST with `readonly=1`.
    let stream = conn
        .query(
            QueryRequest {
                operation: "olap-ch.query_events".to_owned(),
                arguments: Some(json_obj_struct(&json!({
                    "batchKey": "event_id",
                    "where": { "event_date": "2026-12-01" }
                }))),
                foreach: vec![
                    VariableSet {
                        index: 0,
                        values: Some(json_obj_struct(&json!({ "event_id": "e1" }))),
                    },
                    VariableSet {
                        index: 1,
                        values: Some(json_obj_struct(&json!({ "event_id": "e2" }))),
                    },
                ],
                ..QueryRequest::default()
            },
            scope.clone(),
        )
        .await
        .unwrap();
    let (rows, complete) = collect_query_stream(stream).await.unwrap();
    assert_eq!(rows.len(), 2);
    let c = complete.unwrap();
    assert_eq!(c.rows_total, 2);
    assert_eq!(c.upstream_calls, 1);

    let calls = captured.lock().unwrap().clone();
    assert_eq!(calls.len(), 1);
    assert!(calls[0].0.contains("readonly=1"));
    assert!(calls[0].0.contains("max_rows_to_read=100000"));
    assert!(calls[0].0.contains("max_bytes_to_read=104857600"));
    assert!(calls[0].1.contains("IN {ids:Array(String)}"));

    // Verify metadata IP blocking under strict default policy (`SEC-075`, `ADR-033`).
    let mut ssrf_cfg = OlapConfig::new(
        "olap-ssrf",
        "https://169.254.169.254:8443",
        vec![sample_events_table()],
    );
    ssrf_cfg.egress_policy = EgressPolicy::default();
    let ssrf_transport =
        GapNetOlapTransport::from_config(&ssrf_cfg, &vault, Arc::clone(&redactor)).unwrap();
    let ssrf_conn = OlapConnector::new(ssrf_cfg, ssrf_transport).unwrap();
    let ssrf_err = match ssrf_conn
        .query(
            QueryRequest {
                operation: "olap-ssrf.query_events".to_owned(),
                arguments: Some(json_obj_struct(&json!({
                    "where": { "event_date": "2026-12-01" }
                }))),
                ..QueryRequest::default()
            },
            scope,
        )
        .await
    {
        Ok(_) => panic!("expected SSRF block for metadata IP"),
        Err(err) => err,
    };
    assert_eq!(ssrf_err.code, NgcErrorCode::PermissionDenied);

    handle.abort();
}

// spec: DATA-001, DATA-002, DATA-003, DATA-006, INV-15
#[test]
fn offline_fuzz_olap_guard_corpus_replay_blocks_ddl_dml_and_injection() {
    let corpus_dir =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/corpus/fuzz_olap_guard");
    let entries: Vec<_> = std::fs::read_dir(&corpus_dir)
        .expect("fuzz_olap_guard corpus exists")
        .collect::<Result<Vec<_>, _>>()
        .expect("read corpus entries");
    assert!(entries.len() >= 3);

    let cfg = OlapConfig::new(
        "olap-replay",
        "https://clickhouse.internal:8443",
        vec![sample_events_table()],
    );
    let scope = scope_for("tenant-replay");

    for entry in entries {
        let raw = std::fs::read_to_string(entry.path()).expect("utf8 seed");
        let _ = enforce_unconditional_sql_ban(&raw, false);
        let _ = enforce_unconditional_sql_ban(&raw, true);
        let _ = gap_ngc_olap::validate_olap_ident(&raw, "table");
        if let Ok(val) = serde_json::from_str::<Value>(&raw) {
            let _ = compile_read_query(&cfg, "events", Some(&val), None, Some(10), &scope);
            let _ = compile_append_insert(&cfg, "events", std::slice::from_ref(&val), &scope);
        }
    }

    for adv in ["ddl_injection.sql", "comment_smuggle.sql"] {
        let sql = std::fs::read_to_string(corpus_dir.join(adv)).expect("adv sql seed");
        assert!(
            enforce_unconditional_sql_ban(&sql, true).is_err(),
            "{adv} must be rejected unconditionally"
        );
    }
}

// spec: DATA-003, DATA-006, INV-09
#[test]
fn olap_append_insert_enforces_partition_keys_and_scalar_types() {
    let mut cfg = OlapConfig::new(
        "olap-write",
        "https://clickhouse.internal:8443",
        vec![sample_events_table()],
    );
    cfg.read_only = false;
    cfg.allow_append_insert = true;
    cfg.writable_tables = BTreeSet::from(["events".to_owned()]);
    let scope = scope_for("tenant-part");

    // 1. Missing required non-null partition key `event_date` must fail closed.
    let err_missing_pk = compile_append_insert(
        &cfg,
        "events",
        &[json!({ "event_id": "e1", "latency_ms": 12 })],
        &scope,
    )
    .expect_err("missing partition key must fail");
    assert_eq!(err_missing_pk.code, NgcErrorCode::InvalidArgument);

    // 2. Null partition key `event_date` must fail closed even if present.
    let err_null_pk = compile_append_insert(
        &cfg,
        "events",
        &[json!({ "event_date": null, "event_id": "e1", "latency_ms": 12 })],
        &scope,
    )
    .expect_err("null partition key must fail");
    assert_eq!(err_null_pk.code, NgcErrorCode::InvalidArgument);

    // 3. Mismatched column scalar types (string passed for Int64 / bad date format) must fail.
    let err_bad_int = compile_append_insert(
        &cfg,
        "events",
        &[json!({ "event_date": "2026-12-01", "event_id": "e1", "latency_ms": "not-an-int" })],
        &scope,
    )
    .expect_err("string passed for Int64 column must fail");
    assert_eq!(err_bad_int.code, NgcErrorCode::InvalidArgument);

    let err_bad_date = compile_append_insert(
        &cfg,
        "events",
        &[json!({ "event_date": "not-a-date", "event_id": "e1", "latency_ms": 10 })],
        &scope,
    )
    .expect_err("invalid Date value must fail");
    assert_eq!(err_bad_date.code, NgcErrorCode::InvalidArgument);

    // 4. Valid row with non-null partition key & matching scalar types succeeds cleanly.
    let ok = compile_append_insert(
        &cfg,
        "events",
        &[json!({ "event_date": "2026-12-01", "event_id": "e1", "latency_ms": 10 })],
        &scope,
    )
    .expect("valid append insert compiles");
    assert_eq!(ok.row_count, 1);
    assert!(ok.body.contains("\"event_date\":\"2026-12-01\""));
}

// spec: SEC-075, DATA-001
#[tokio::test]
async fn olap_https_loopback_tls_enforces_tls_config_and_succeeds_with_ca() {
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
        "/",
        post(|| async {
            axum::Json(json!({
                "data": [{ "tenant_id": "t1", "event_date": "2026-12-01", "event_id": "tls-1", "latency_ms": 7 }]
            }))
        }),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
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

    let vault = EnvVault::from_map("", BTreeMap::new());
    let redactor = Arc::new(Redactor::new());
    let endpoint = format!("https://127.0.0.1:{}/", addr.port());

    let mut cfg_no_tls = OlapConfig::new("olap-tls", &endpoint, vec![sample_events_table()]);
    cfg_no_tls.egress_policy =
        EgressPolicy::for_branch(&endpoint, true, Vec::<&str>::new()).unwrap();
    let transport_no_tls =
        GapNetOlapTransport::from_config(&cfg_no_tls, &vault, Arc::clone(&redactor)).unwrap();
    let conn_no_tls = OlapConnector::new(cfg_no_tls.clone(), transport_no_tls).unwrap();
    let no_tls_err = match conn_no_tls
        .query(
            QueryRequest {
                operation: "olap-tls.query_events".to_owned(),
                arguments: Some(json_obj_struct(&json!({
                    "where": { "event_date": "2026-12-01" }
                }))),
                ..QueryRequest::default()
            },
            scope_for("t1"),
        )
        .await
    {
        Ok(_) => panic!("https without TLS config must fail closed"),
        Err(e) => e,
    };
    assert_eq!(no_tls_err.code, NgcErrorCode::FailedPrecondition);

    let tls = TlsClientConfig::from_pem(ca_pem.as_bytes(), None, None).unwrap();
    let cfg_tls = cfg_no_tls.with_tls(tls);
    let transport_tls = GapNetOlapTransport::from_config(&cfg_tls, &vault, redactor).unwrap();
    let conn_tls = OlapConnector::new(cfg_tls, transport_tls).unwrap();
    let stream = conn_tls
        .query(
            QueryRequest {
                operation: "olap-tls.query_events".to_owned(),
                arguments: Some(json_obj_struct(&json!({
                    "where": { "event_date": "2026-12-01" }
                }))),
                ..QueryRequest::default()
            },
            scope_for("t1"),
        )
        .await
        .expect("https query with configured CA succeeds");
    let (rows, _) = collect_query_stream(stream).await.unwrap();
    assert_eq!(rows.len(), 1);

    let _ = stop_tx.send(());
    srv.abort();
}

#[tokio::test]
async fn m20_olap_hardening_guards() {
    use gap_proto::ngc::v1::{Cmp, Expr, Page, PredicateOp, expr};

    // 1. Int64 maps to GraphQL String (matching ClickHouse FORMAT JSON).
    assert_eq!(OlapScalarType::Int64.graphql_type(), "String");

    // 2. Non-ASCII datetime never panics during UTF-8 prefix slicing.
    let mut dt_table = sample_events_table();
    dt_table.columns.push(OlapColumnSpec {
        name: "created_at".to_owned(),
        scalar_type: OlapScalarType::DateTime,
        nullable: false,
        pii: false,
    });
    let mut cfg = OlapConfig::new("olap-m20", "http://127.0.0.1:1/", vec![dt_table]);
    cfg.allow_insecure_http = true;
    cfg.read_only = false;
    cfg.allow_append_insert = true;
    cfg.writable_tables = BTreeSet::from(["events".to_owned()]);
    let scope = scope_for("t1");
    let non_ascii_dt = compile_append_insert(
        &cfg,
        "events",
        &[json!({
            "event_date": "2026-12-01",
            "event_id": "e1",
            "latency_ms": 1,
            "created_at": "éééééééééé"
        })],
        &scope,
    )
    .expect_err("non-ASCII datetime must return InvalidArgument without panicking");
    assert_eq!(non_ascii_dt.code, NgcErrorCode::InvalidArgument);

    // 3. Unsupported predicate, page, and non-integer float limit are rejected cleanly.
    let conn = OlapConnector::new(
        cfg,
        MockOlapTransport::new(Vec::new(), Arc::new(Redactor::new())),
    )
    .unwrap();
    let pred_err = conn
        .query(
            QueryRequest {
                operation: "olap-m20.query_events".to_owned(),
                arguments: Some(json_obj_struct(
                    &json!({ "where": { "event_date": "2026-12-01" } }),
                )),
                predicate: Some(Expr {
                    node: Some(expr::Node::Cmp(Cmp {
                        path: "event_id".to_owned(),
                        op: PredicateOp::PEq as i32,
                        value: Some(gap_ngc_sdk::error::json_to_prost_value(&json!("e1"))),
                    })),
                }),
                ..QueryRequest::default()
            },
            scope.clone(),
        )
        .await
        .err()
        .expect("unsupported predicate must fail");
    assert_eq!(pred_err.code, NgcErrorCode::InvalidArgument);

    let page_err = conn
        .query(
            QueryRequest {
                operation: "olap-m20.query_events".to_owned(),
                arguments: Some(json_obj_struct(
                    &json!({ "where": { "event_date": "2026-12-01" } }),
                )),
                page: Some(Page {
                    limit: 5,
                    cursor: String::new(),
                    offset: 0,
                }),
                ..QueryRequest::default()
            },
            scope.clone(),
        )
        .await
        .err()
        .expect("unsupported page must fail");
    assert_eq!(page_err.code, NgcErrorCode::InvalidArgument);

    let limit_err = conn
        .query(
            QueryRequest {
                operation: "olap-m20.query_events".to_owned(),
                arguments: Some(json_obj_struct(&json!({
                    "where": { "event_date": "2026-12-01" },
                    "limit": 1.5
                }))),
                ..QueryRequest::default()
            },
            scope,
        )
        .await
        .err()
        .expect("non-integer limit must fail");
    assert_eq!(limit_err.code, NgcErrorCode::InvalidArgument);
}
