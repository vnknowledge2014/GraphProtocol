//! Unit and conformance tests for the optional SurrealDB 3.x backend (`ADR-020`, `ADR-002`).

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::Arc;
use std::thread;

use gap_core::clock::{Clock, ManualClock, Timestamp};
use gap_core::ids::{TaskId, TenantId};

use crate::audit::{AuditChain, AuditEntry, AuditLog, AuditVerifyReport};
use crate::conformance::run_context_store_suite;
use crate::error::StoreError;
use crate::idempotency::{
    DEFAULT_IDEMPOTENCY_TTL_MS, IdempotencyOutcome, IdempotencyStatus, IdempotencyStore,
    request_fingerprint,
};
use crate::store::ContextStore;
use crate::surreal::{
    HttpSurrealTransport, SURREAL_SCHEMA_SURREALQL, SurrealAuditLog, SurrealConfig,
    SurrealContextStore, SurrealIdempotencyStore, SurrealTaskStore, SurrealTransport,
    tenant_record_key, tokenize_alphanumeric,
};
use crate::tasks::{
    TaskEventRecord, TaskQueryFilter, TaskRecord, TaskStatus, TaskStore, TaskTransitionRequest,
};
use crate::types::{Caller, NewEdge, NewNode, NodeId, NodeType, Provenance, ScopeSpec};

// spec: INV-09, ING-065, ING-066, ING-067
#[test]
fn surreal_passes_reusable_context_store_conformance_suite() {
    let report = run_context_store_suite(|clock: Arc<ManualClock>| {
        let clock_dyn: Arc<dyn Clock> = clock;
        SurrealContextStore::open(SurrealConfig::in_memory(), clock_dyn)
    });
    assert!(
        report.failed.is_empty(),
        "surreal conformance failures: {:?}",
        report.failed
    );
    assert_eq!(report.passed, 6);
}

// spec: RUN-080, RUN-081
#[test]
fn surreal_task_store_covers_full_lifecycle_leases_and_pruning() {
    let tenant_a = TenantId::new("acme").expect("tenant").scope();
    let tenant_b = TenantId::new("globex").expect("tenant").scope();
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let clock_dyn: Arc<dyn Clock> = Arc::clone(&clock) as Arc<dyn Clock>;
    let ctx_store = SurrealContextStore::open(SurrealConfig::in_memory(), clock_dyn).unwrap();
    let task_store = SurrealTaskStore::from_context_store(&ctx_store);

    let tid1 = TaskId::from_unix_ms(1_700_000_000_000, [0x11; 10]);
    let tid2 = TaskId::from_unix_ms(1_700_000_000_010, [0x22; 10]);
    let t0 = clock.now_timestamp();

    task_store
        .put_task(
            &tenant_a,
            &TaskRecord {
                task_id: tid1,
                status: TaskStatus::Working,
                payload_json: r#"{"step":0}"#.to_owned(),
                lease_owner: Some("worker-1".to_owned()),
                lease_expires_at: Some(Timestamp::from_unix_millis(1_700_000_030_000).unwrap()),
                updated_at: t0,
            },
            &TaskEventRecord {
                task_id: tid1,
                seq: 1,
                status: TaskStatus::Working,
                payload_json: r#"{"init":true}"#.to_owned(),
                emitted_at: t0,
            },
        )
        .expect("put working task");

    // Cross-tenant isolation (`INV-09`)
    assert!(task_store.get_task(&tenant_b, tid1).unwrap().is_none());
    assert!(
        task_store
            .list_recoverable_tasks(&tenant_b)
            .unwrap()
            .is_empty()
    );

    // Worker 2 cannot hijack active lease before expiry; worker 1 can checkpoint progress
    let before_exp = Timestamp::from_unix_millis(1_700_000_010_000).unwrap();
    assert!(
        !task_store
            .claim_lease(
                &tenant_a,
                tid1,
                "worker-2",
                before_exp,
                Timestamp::from_unix_millis(1_700_000_040_000).unwrap(),
            )
            .unwrap()
    );
    let (cp_rec, cp_ev) = task_store
        .checkpoint_progress(
            &tenant_a,
            tid1,
            "worker-1",
            r#"{"step":1}"#,
            r#"{"pct":50}"#,
            before_exp,
        )
        .unwrap();
    assert_eq!(cp_ev.seq, 2);
    assert_eq!(cp_rec.payload_json, r#"{"step":1}"#);
    assert!(
        task_store
            .checkpoint_progress(&tenant_a, tid1, "worker-2", "{}", "{}", before_exp,)
            .is_err()
    );

    // Recoverable task list includes tid1 while Working
    assert_eq!(
        task_store.list_recoverable_tasks(&tenant_a).unwrap().len(),
        1
    );

    // Complete tid1 and insert stale InputRequired tid2 for expiry + prune verification
    let done_ts = Timestamp::from_unix_millis(1_700_000_020_000).unwrap();
    let (done_rec, done_ev) = task_store
        .transition_task(
            &tenant_a,
            &TaskTransitionRequest {
                task_id: tid1,
                to_status: TaskStatus::Completed,
                payload_json: Some(r#"{"done":true}"#.to_owned()),
                lease_owner: None,
                lease_expires_at: None,
                event_payload_json: r#"{"done":true}"#.to_owned(),
                now: done_ts,
            },
        )
        .unwrap();
    assert_eq!(done_rec.status, TaskStatus::Completed);
    assert_eq!(done_ev.seq, 3);
    assert_eq!(task_store.events_from(&tenant_a, tid1, 2).unwrap().len(), 2);

    task_store
        .put_task(
            &tenant_a,
            &TaskRecord {
                task_id: tid2,
                status: TaskStatus::InputRequired,
                payload_json: "{}".to_owned(),
                lease_owner: None,
                lease_expires_at: None,
                updated_at: t0,
            },
            &TaskEventRecord {
                task_id: tid2,
                seq: 1,
                status: TaskStatus::InputRequired,
                payload_json: "{}".to_owned(),
                emitted_at: t0,
            },
        )
        .unwrap();

    let later = Timestamp::from_unix_millis(1_700_000_100_000).unwrap();
    let expired = task_store
        .expire_stale_approvals(&tenant_a, later, 10_000)
        .unwrap();
    assert_eq!(expired.len(), 1);
    assert_eq!(expired[0].0.status, TaskStatus::Rejected);

    let all_tasks = task_store
        .list_tasks(&tenant_a, &TaskQueryFilter::default())
        .unwrap();
    assert_eq!(all_tasks.len(), 2);

    let pruned = task_store
        .prune_terminal_tasks(&tenant_a, later, 5_000)
        .unwrap();
    assert_eq!(pruned, 1);
    assert!(task_store.get_task(&tenant_a, tid1).unwrap().is_none());
}

// spec: INV-09, OPS-042
#[test]
fn surreal_schema_quotas_and_http_wire_transport_work_cleanly() {
    // 1. Every index in SURREAL_SCHEMA_SURREALQL leads with `tenant` (`INV-09`).
    for line in SURREAL_SCHEMA_SURREALQL.lines() {
        if let Some(after_fields) = line.split("FIELDS ").nth(1) {
            let first_field = after_fields.split(',').next().unwrap_or("").trim();
            assert!(
                first_field.starts_with("tenant"),
                "Surreal index must lead with `tenant`: {line}"
            );
        }
    }

    // 2. Hostile tenant / ID key escaping is deterministic and collision-resistant.
    let k1 = tenant_record_key("nodes", "acme", "svc:'; DROP TABLE nodes;--");
    let k2 = tenant_record_key("nodes", "globex", "svc:'; DROP TABLE nodes;--");
    assert_ne!(k1, k2);
    assert!(k1.starts_with("nodes:t"));
    assert_eq!(
        tokenize_alphanumeric("zephyr OR * NEAR(foo:bar)"),
        vec!["zephyr", "or", "near", "foo", "bar"]
    );

    // 3. Quota enforcement cleanly rejects writes over `max_nodes_per_tenant` / `max_edges_per_tenant`.
    let clock: Arc<dyn Clock> = Arc::new(ManualClock::new(1_700_000_000_000));
    let mut cfg = SurrealConfig::in_memory();
    cfg.max_nodes_per_tenant = 1;
    let store = SurrealContextStore::open(cfg, clock).unwrap();
    let tenant = TenantId::new("acme").unwrap().scope();
    let caller = Caller::new("alice");
    let mk_node = |id: &str| NewNode {
        id: Some(NodeId::new(id).unwrap()),
        node_type: NodeType::new("Item").unwrap(),
        label: id.to_owned(),
        summary: None,
        props: Default::default(),
        scope: ScopeSpec::Global,
        provenance: Provenance::new("test"),
    };
    let res = store.put_batch(
        &tenant,
        &caller,
        &[mk_node("n:1"), mk_node("n:2")],
        &[] as &[NewEdge],
    );
    assert_eq!(res, Err(StoreError::QuotaExceeded));
    assert!(
        store
            .get_node(&tenant, &caller, &NodeId::new("n:1").unwrap(), None)
            .unwrap()
            .is_none()
    );

    // 4. HttpSurrealTransport routes SurrealDB 3.x HTTP/1.1 `/sql` over injected gap-net OutboundHttpTransport.
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");
    let server = thread::spawn(move || {
        let (mut sock, _) = listener.accept().expect("accept");
        let mut buf = [0u8; 4096];
        let mut collected = Vec::new();
        loop {
            let n = sock.read(&mut buf).unwrap_or(0);
            if n == 0 {
                break;
            }
            collected.extend_from_slice(&buf[..n]);
            let req_text = String::from_utf8_lossy(&collected);
            if let Some((head, body)) = req_text.split_once("\r\n\r\n") {
                let expected_len = head
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse::<usize>().ok())
                            .flatten()
                    })
                    .unwrap_or(0);
                if body.len() >= expected_len {
                    break;
                }
            }
        }
        let req_str = String::from_utf8(collected).expect("utf8");
        let req_lower = req_str.to_ascii_lowercase();
        assert!(req_str.starts_with("POST /sql HTTP/1.1\r\n"));
        assert!(req_lower.contains("ns: gap\r\n"));
        assert!(req_lower.contains("db: context\r\n"));
        assert!(req_lower.contains("authorization: basic "));
        assert!(req_str.contains("DEFINE TABLE OVERWRITE nodes SCHEMAFULL;"));

        let resp_body = r#"[{"status":"OK","time":"1ms","result":null}]"#;
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            resp_body.len(),
            resp_body
        );
        sock.write_all(resp.as_bytes()).expect("write resp");
    });

    let mut remote_cfg =
        SurrealConfig::remote(format!("http://{addr}")).with_allow_insecure_http_host("127.0.0.1");
    remote_cfg.username = Some("root".to_owned());
    remote_cfg.password = Some("secret".to_owned());
    let http_transport: Arc<dyn gap_core::net::OutboundHttpTransport> = Arc::new(
        gap_net::GapNetHttpTransport::from_policy(gap_sec::egress::EgressPolicy::loopback_dev()),
    );
    let transport = HttpSurrealTransport::with_transport(&remote_cfg, Arc::clone(&http_transport))
        .expect("transport");
    let reply = transport
        .execute_surrealql("DEFINE TABLE OVERWRITE nodes SCHEMAFULL;")
        .expect("execute_surrealql");
    assert_eq!(reply.len(), 1);
    assert_eq!(reply[0]["status"], "OK");
    server.join().expect("server thread");
}

// spec: SEC-075, OPS-042, ARC-007
#[test]
fn http_surreal_transport_rejects_crlf_and_control_char_header_injection() {
    let http_transport: Arc<dyn gap_core::net::OutboundHttpTransport> = Arc::new(
        gap_net::GapNetHttpTransport::from_policy(gap_sec::egress::EgressPolicy::loopback_dev()),
    );

    for bad_ns in [
        "gap\r\nX-Injected-Header: pwned",
        "gap\nAuthorization: Basic YWRtaW46YWRtaW4=",
        "gap\rX-Evil: 1",
        "gap\0evil",
        "gap\x0bevil",
        "gap\x7fevil",
        "gap evil",
        "",
        "   ",
    ] {
        let mut cfg = SurrealConfig::remote("http://127.0.0.1:8000");
        cfg.namespace = bad_ns.to_owned();
        let err = HttpSurrealTransport::with_transport(&cfg, Arc::clone(&http_transport))
            .expect_err(&format!("namespace `{bad_ns:?}` must be rejected"));
        assert_eq!(
            err,
            StoreError::Invalid {
                field: "namespace",
                reason: if bad_ns.trim().is_empty() {
                    "surreal header value must not be empty"
                } else if bad_ns.bytes().any(|b| b < 0x20 || b == 0x7f)
                    || bad_ns.chars().any(char::is_control)
                {
                    "surreal header value must not contain control characters or CR/LF"
                } else {
                    "surreal header value must not contain whitespace"
                },
            }
        );
    }

    for bad_db in [
        "context\r\nX-Smuggled-Header: evil",
        "context\nX-Evil: 1",
        "context\0db",
        "context db",
        "",
    ] {
        let mut cfg = SurrealConfig::remote("http://127.0.0.1:8000");
        cfg.database = bad_db.to_owned();
        let err = HttpSurrealTransport::with_transport(&cfg, Arc::clone(&http_transport))
            .expect_err(&format!("database `{bad_db:?}` must be rejected"));
        assert!(matches!(
            err,
            StoreError::Invalid {
                field: "database",
                ..
            }
        ));
    }

    for bad_ep in [
        "http://127.0.0.1:8000/sql HTTP/1.1",
        "http://127.0.0.1:8000?x=1",
        "http://127.0.0.1:8000#frag",
        "http://127.0.0.1:8000\\evil",
        "http://user:pass@127.0.0.1:8000",
        "ftp://127.0.0.1:8000",
    ] {
        let cfg = SurrealConfig::remote(bad_ep);
        assert!(
            HttpSurrealTransport::with_transport(&cfg, Arc::clone(&http_transport)).is_err(),
            "endpoint `{bad_ep}` must be rejected"
        );
    }

    let mut ok_cfg = SurrealConfig::remote("http://127.0.0.1:8000");
    ok_cfg.namespace = "tenant_ns-1".to_owned();
    ok_cfg.database = "tenant_db-1".to_owned();
    let ok_transport = HttpSurrealTransport::with_transport(&ok_cfg, Arc::clone(&http_transport))
        .expect("valid config");
    let req = ok_transport.build_outbound_request("INFO FOR DB;");
    assert_eq!(req.url, "http://127.0.0.1:8000/sql");
    assert!(
        req.headers
            .iter()
            .any(|(k, v)| k == "NS" && v == "tenant_ns-1")
    );
    assert!(
        req.headers
            .iter()
            .any(|(k, v)| k == "DB" && v == "tenant_db-1")
    );
}

// spec: SEC-075, SEC-076, INV-15, ARC-007
#[test]
fn surreal_http_transport_enforces_egress_guard_fail_closed_open_and_blocks_cleartext_basic_auth() {
    let clock: Arc<dyn Clock> = Arc::new(ManualClock::new(1_700_000_000_000));
    let strict_http: Arc<dyn gap_core::net::OutboundHttpTransport> = Arc::new(
        gap_net::GapNetHttpTransport::from_policy(gap_sec::egress::EgressPolicy::default()),
    );

    // 1. `SurrealContextStore::open` with a remote endpoint MUST fail closed without an injected
    //    `OutboundHttpTransport` (`ADR-033 §3`, `ARC-007`).
    let open_err = SurrealContextStore::open(
        SurrealConfig::remote("https://db.example.com"),
        Arc::clone(&clock),
    )
    .expect_err("remote SurrealContextStore::open without OutboundHttpTransport must fail closed");
    assert!(matches!(
        open_err,
        StoreError::Invalid {
            field: "transport",
            ..
        }
    ));

    // 2. Basic Auth credentials over cleartext `http://` MUST be rejected unless host is
    //    explicitly allow-listed for local development (`SEC-075`, `INV-15`).
    let mut cleartext_auth = SurrealConfig::remote("http://127.0.0.1:8000");
    cleartext_auth.username = Some("root".to_owned());
    cleartext_auth.password = Some("super-secret-password".to_owned());
    let auth_err = HttpSurrealTransport::with_transport(&cleartext_auth, Arc::clone(&strict_http))
        .expect_err("cleartext http:// Basic Auth without explicit allow-list must fail");
    assert!(matches!(
        auth_err,
        StoreError::Invalid {
            field: "endpoint",
            ..
        }
    ));
    assert!(
        !auth_err.to_string().contains("super-secret-password"),
        "error message must never leak credentials"
    );

    // Non-loopback cleartext Basic Auth is also rejected; HTTPS Basic Auth is accepted at config time.
    let mut remote_clear_auth = SurrealConfig::remote("http://surreal.internal:8000");
    remote_clear_auth.username = Some("root".to_owned());
    remote_clear_auth.password = Some("s3cr3t".to_owned());
    assert!(
        HttpSurrealTransport::with_transport(&remote_clear_auth, Arc::clone(&strict_http)).is_err()
    );

    let mut https_auth = SurrealConfig::remote("https://db.example.com");
    https_auth.username = Some("root".to_owned());
    https_auth.password = Some("canary-pass-999".to_owned());
    let https_transport =
        HttpSurrealTransport::with_transport(&https_auth, Arc::clone(&strict_http))
            .expect("https Basic Auth config allowed");
    assert!(
        !format!("{https_transport:?}").contains("canary-pass-999"),
        "Debug must redact Basic Auth credentials"
    );

    // 3. EgressGuard rejects metadata, RFC1918 private IPs, and unallowed loopback with 0 connects.
    for blocked_url in [
        "http://169.254.169.254:80",
        "http://10.0.0.5:8000",
        "http://127.0.0.1:8000",
        "https://169.254.169.254",
        "https://[fd00:ec2::254]",
        "https://metadata.google.internal",
    ] {
        let cfg = SurrealConfig::remote(blocked_url);
        let store = SurrealContextStore::open_with_http_transport(
            cfg,
            Arc::clone(&clock),
            Arc::clone(&strict_http),
        )
        .expect("store initializes with injected transport");
        let err = store
            .ensure_schema()
            .expect_err(&format!("egress guard must reject `{blocked_url}`"));
        assert!(
            matches!(
                err,
                StoreError::Invalid {
                    field: "endpoint",
                    ..
                }
            ),
            "expected egress denial for `{blocked_url}`, got {err:?}"
        );
    }
}

// spec: INV-09, RUN-072
#[test]
fn surreal_context_store_implements_all_4_traits_including_idempotency_and_audit() {
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let clock_dyn: Arc<dyn Clock> = Arc::clone(&clock) as Arc<dyn Clock>;
    let ctx = SurrealContextStore::open(SurrealConfig::in_memory(), clock_dyn).expect("open");
    let idem_handle = SurrealIdempotencyStore::from_context_store(&ctx);
    let audit_handle = SurrealAuditLog::from_context_store(&ctx);

    let tenant_a = TenantId::new("acme").expect("tenant").scope();
    let tenant_b = TenantId::new("beta").expect("tenant").scope();
    let h1 = request_fingerprint(br#"{"mutation":"a"}"#);
    let h2 = request_fingerprint(br#"{"mutation":"b"}"#);
    let exp = Timestamp::from_unix_millis(
        clock.now_timestamp().unix_millis() + DEFAULT_IDEMPOTENCY_TTL_MS,
    )
    .expect("exp");

    // Writes through SurrealContextStore IdempotencyStore trait are immediately visible via SurrealIdempotencyStore.
    assert_eq!(
        ctx.check_or_reserve(&tenant_a, "op-1", h1, exp)
            .expect("reserve"),
        IdempotencyOutcome::Reserved
    );
    assert_eq!(
        idem_handle
            .check_or_reserve(&tenant_a, "op-1", h1, exp)
            .expect("peer sees in progress"),
        IdempotencyOutcome::InProgress
    );
    assert_eq!(
        idem_handle
            .check_or_reserve(&tenant_a, "op-1", h2, exp)
            .expect("payload mismatch conflict"),
        IdempotencyOutcome::Conflict
    );
    assert_eq!(
        ctx.check_or_reserve(&tenant_b, "op-1", h2, exp)
            .expect("cross tenant isolated"),
        IdempotencyOutcome::Reserved
    );

    // 3-state CAS: mark_failed -> retry re-reserves -> complete -> replay.
    idem_handle
        .mark_failed(&tenant_a, "op-1", h1, Some("err://retry"))
        .expect("mark_failed");
    assert_eq!(
        ctx.get(&tenant_a, "op-1")
            .expect("get")
            .expect("row")
            .status,
        IdempotencyStatus::Failed
    );
    assert_eq!(
        ctx.check_or_reserve(&tenant_a, "op-1", h1, exp)
            .expect("retry after fail"),
        IdempotencyOutcome::Reserved
    );
    ctx.complete(&tenant_a, "op-1", h1, Some("res://done"))
        .expect("complete");
    assert_eq!(
        idem_handle
            .check_or_reserve(&tenant_a, "op-1", h1, exp)
            .expect("replay"),
        IdempotencyOutcome::Replay {
            result_ref: Some("res://done".to_owned()),
        }
    );

    // Shared AuditLog trait works cleanly across SurrealContextStore and SurrealAuditLog.
    let e1 = AuditEntry {
        ts: clock.now_timestamp(),
        actor_chain: vec!["alice".to_owned()],
        action: "create".to_owned(),
        resource: "branch:main".to_owned(),
        decision: "ALLOW".to_owned(),
        details_json: "{}".to_owned(),
    };
    let e2 = AuditEntry {
        ts: clock.now_timestamp(),
        actor_chain: vec!["bob".to_owned()],
        action: "merge".to_owned(),
        resource: "branch:main".to_owned(),
        decision: "ALLOW".to_owned(),
        details_json: r#"{"ok":true}"#.to_owned(),
    };
    let r1 = ctx.append(&tenant_a, &e1).expect("append e1");
    let r2 = audit_handle.append(&tenant_a, &e2).expect("append e2");
    assert_eq!(r1.seq, 1);
    assert_eq!(r2.seq, 2);
    assert_eq!(r2.prev_hash, r1.hash);
    assert_eq!(ctx.head(&tenant_a).expect("head"), Some((2, r2.hash)));
    assert_eq!(
        audit_handle.verify(&tenant_a, None).expect("verify"),
        AuditVerifyReport::Intact {
            head_seq: 2,
            head_hash: r2.hash,
        }
    );
}

// spec: INV-09, RUN-072, INV-14
#[test]
fn surreal_transport_mode_executes_idempotency_and_audit_surrealql_wire_protocol() {
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    #[derive(Default)]
    struct MockSurrealSqlState {
        idem: BTreeMap<String, serde_json::Value>,
        audit: BTreeMap<String, serde_json::Value>,
    }

    struct MockSurrealSqlTransport {
        state: Mutex<MockSurrealSqlState>,
    }

    impl MockSurrealSqlTransport {
        fn new() -> Self {
            Self {
                state: Mutex::new(MockSurrealSqlState::default()),
            }
        }
    }

    impl SurrealTransport for MockSurrealSqlTransport {
        fn execute_surrealql(&self, surrealql: &str) -> Result<Vec<serde_json::Value>, StoreError> {
            let mut st = self.state.lock().map_err(|_| StoreError::Backend)?;
            if let Some(rest) = surrealql.strip_prefix("SELECT * FROM idempotency_keys:") {
                let id = format!("idempotency_keys:{}", rest.trim_end_matches(';'));
                let rows = st.idem.get(&id).cloned().into_iter().collect::<Vec<_>>();
                return Ok(vec![serde_json::json!({ "status": "OK", "result": rows })]);
            }
            if let Some(rest) = surrealql.strip_prefix("CREATE idempotency_keys:") {
                let (key_suffix, content_part) = rest.split_once(" CONTENT ").expect("content");
                let id = format!("idempotency_keys:{key_suffix}");
                if st.idem.contains_key(&id) {
                    return Ok(vec![serde_json::json!({
                        "status": "ERR",
                        "detail": "Database index already contains record"
                    })]);
                }
                let json_str = content_part.trim_end_matches(';').replace("NONE", "null");
                let obj: serde_json::Value = serde_json::from_str(&json_str).expect("json obj");
                st.idem.insert(id, obj.clone());
                return Ok(vec![serde_json::json!({ "status": "OK", "result": [obj] })]);
            }
            if let Some(rest) = surrealql.strip_prefix("UPDATE idempotency_keys:") {
                let (key_suffix, set_part) = rest.split_once(" SET ").expect("set");
                let id = format!("idempotency_keys:{key_suffix}");
                let (assignments, where_part) = set_part.split_once(" WHERE ").expect("where");
                let cond_ver = where_part
                    .split("cas_version = ")
                    .nth(1)
                    .and_then(|s| s.split(|c: char| !c.is_ascii_digit()).next())
                    .and_then(|s| s.parse::<u64>().ok())
                    .expect("cas_version cond");
                let Some(row) = st.idem.get_mut(&id) else {
                    return Ok(vec![serde_json::json!({ "status": "OK", "result": [] })]);
                };
                if row["cas_version"].as_u64() != Some(cond_ver) {
                    return Ok(vec![serde_json::json!({ "status": "OK", "result": [] })]);
                }
                if where_part.contains("status = \"IN_PROGRESS\"")
                    && row["status"].as_str() != Some("IN_PROGRESS")
                {
                    return Ok(vec![serde_json::json!({ "status": "OK", "result": [] })]);
                }
                if where_part.contains("status = \"FAILED\"")
                    && row["status"].as_str() != Some("FAILED")
                {
                    return Ok(vec![serde_json::json!({ "status": "OK", "result": [] })]);
                }
                for kv in assignments.split(", ") {
                    if let Some((k, v)) = kv.split_once(" = ") {
                        let parsed: serde_json::Value = if v == "NONE" {
                            serde_json::Value::Null
                        } else {
                            serde_json::from_str(v).expect("val")
                        };
                        row.as_object_mut()
                            .expect("obj")
                            .insert(k.to_owned(), parsed);
                    }
                }
                let updated = row.clone();
                return Ok(vec![
                    serde_json::json!({ "status": "OK", "result": [updated] }),
                ]);
            }
            if let Some(rest) =
                surrealql.strip_prefix("SELECT seq, hash FROM audit WHERE tenant_chain_key = ")
            {
                let chain_json = rest.split(" ORDER BY").next().expect("chain");
                let chain_key: String = serde_json::from_str(chain_json).expect("str");
                let latest = st
                    .audit
                    .values()
                    .filter(|r| r["tenant_chain_key"].as_str() == Some(chain_key.as_str()))
                    .max_by_key(|r| r["seq"].as_u64().unwrap_or(0))
                    .cloned()
                    .into_iter()
                    .collect::<Vec<_>>();
                return Ok(vec![
                    serde_json::json!({ "status": "OK", "result": latest }),
                ]);
            }
            if let Some(rest) = surrealql.strip_prefix("CREATE audit:") {
                let (key_suffix, content_part) = rest.split_once(" CONTENT ").expect("content");
                let id = format!("audit:{key_suffix}");
                if st.audit.contains_key(&id) {
                    return Ok(vec![serde_json::json!({
                        "status": "ERR",
                        "detail": "Database index already contains record"
                    })]);
                }
                let json_str = content_part.trim_end_matches(';');
                let obj: serde_json::Value = serde_json::from_str(json_str).expect("audit json");
                st.audit.insert(id, obj.clone());
                return Ok(vec![serde_json::json!({ "status": "OK", "result": [obj] })]);
            }
            if let Some(rest) =
                surrealql.strip_prefix("SELECT * FROM audit WHERE tenant_chain_key = ")
            {
                let (chain_json, after_seq) = rest.split_once(" AND seq >= ").expect("and seq");
                let chain_key: String = serde_json::from_str(chain_json).expect("str");
                let min_seq = after_seq
                    .split(" ORDER BY")
                    .next()
                    .expect("min seq")
                    .parse::<u64>()
                    .expect("u64");
                let mut rows: Vec<_> = st
                    .audit
                    .values()
                    .filter(|r| {
                        r["tenant_chain_key"].as_str() == Some(chain_key.as_str())
                            && r["seq"].as_u64().unwrap_or(0) >= min_seq
                    })
                    .cloned()
                    .collect();
                rows.sort_by_key(|r| r["seq"].as_u64().unwrap_or(0));
                return Ok(vec![serde_json::json!({ "status": "OK", "result": rows })]);
            }
            panic!("unexpected SurrealQL statement in mock: {surrealql}");
        }
    }

    let transport: Arc<dyn SurrealTransport> = Arc::new(MockSurrealSqlTransport::new());
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let clock_dyn: Arc<dyn Clock> = Arc::clone(&clock) as Arc<dyn Clock>;
    let rep_a =
        SurrealIdempotencyStore::with_transport(Arc::clone(&transport), Arc::clone(&clock_dyn))
            .with_replica_lease("surreal-rep-a", std::time::Duration::from_secs(10))
            .expect("rep a");
    let rep_b =
        SurrealIdempotencyStore::with_transport(Arc::clone(&transport), Arc::clone(&clock_dyn))
            .with_replica_lease("surreal-rep-b", std::time::Duration::from_secs(10))
            .expect("rep b");

    let tenant = TenantId::new("acme").expect("tenant").scope();
    let hash = request_fingerprint(br#"{"tx":"transfer"}"#);
    let other_hash = request_fingerprint(br#"{"tx":"other"}"#);
    let exp = Timestamp::from_unix_millis(
        clock.now_timestamp().unix_millis() + DEFAULT_IDEMPOTENCY_TTL_MS,
    )
    .expect("exp");

    assert_eq!(
        rep_a
            .check_or_reserve(&tenant, "sql-k1", hash, exp)
            .expect("reserve"),
        IdempotencyOutcome::Reserved
    );
    assert_eq!(
        rep_b
            .check_or_reserve(&tenant, "sql-k1", hash, exp)
            .expect("in progress"),
        IdempotencyOutcome::InProgress
    );
    assert_eq!(
        rep_b
            .check_or_reserve(&tenant, "sql-k1", other_hash, exp)
            .expect("mismatch"),
        IdempotencyOutcome::Conflict
    );

    // Advance past 10s lease TTL so rep_b can take over, then fence stale rep_a.
    clock.advance(std::time::Duration::from_secs(11));
    assert_eq!(
        rep_b
            .check_or_reserve(&tenant, "sql-k1", hash, exp)
            .expect("takeover"),
        IdempotencyOutcome::Reserved
    );
    assert_eq!(
        rep_a.complete(&tenant, "sql-k1", hash, Some("stale")),
        Err(StoreError::Conflict)
    );
    rep_b
        .mark_failed(&tenant, "sql-k1", hash, Some("err://timeout"))
        .expect("mark_failed");
    assert_eq!(
        rep_a
            .check_or_reserve(&tenant, "sql-k1", hash, exp)
            .expect("retry after fail"),
        IdempotencyOutcome::Reserved
    );
    rep_a
        .complete(&tenant, "sql-k1", hash, Some("ok://sql-done"))
        .expect("complete");
    assert_eq!(
        rep_b
            .check_or_reserve(&tenant, "sql-k1", hash, exp)
            .expect("replay"),
        IdempotencyOutcome::Replay {
            result_ref: Some("ok://sql-done".to_owned()),
        }
    );

    // AuditLog over SurrealTransport round-trips timestamps, actor chains, and BLAKE3 digests.
    let audit = SurrealAuditLog::with_transport(Arc::clone(&transport));
    for i in 1..=3u64 {
        let rec = audit
            .append(
                &tenant,
                &AuditEntry {
                    ts: clock.now_timestamp(),
                    actor_chain: vec!["svc-gw".to_owned(), format!("op-{i}")],
                    action: format!("verb_{i}"),
                    resource: "branch:main".to_owned(),
                    decision: "ALLOW".to_owned(),
                    details_json: format!(r#"{{"i":{i}}}"#),
                },
            )
            .expect("append");
        assert_eq!(rec.seq, i);
    }
    let head = audit.head(&tenant).expect("head").expect("some head");
    assert_eq!(head.0, 3);
    assert_eq!(
        audit.verify(&tenant, Some(2)).expect("verify last 2"),
        AuditVerifyReport::Intact {
            head_seq: 3,
            head_hash: head.1,
        }
    );
    let _ = AuditChain::System;
}

// spec: INV-15, SEC-075, ADR-020
#[test]
fn surreal_config_redacts_password_maps_conflicts_and_persists_remote_writes() {
    use std::sync::Mutex;

    // 1. SurrealConfig Debug redacts password.
    let mut cfg = SurrealConfig::remote("https://db.example.com");
    cfg.username = Some("root".to_owned());
    cfg.password = Some("top-secret-pw-12345".to_owned());
    let dbg = format!("{cfg:?}");
    assert!(!dbg.contains("top-secret-pw-12345"));
    assert!(dbg.contains("[REDACTED]"));

    // 2. HttpSurrealTransport translates duplicate/already-exists/conflict ERR to StoreError::Conflict.
    for (detail, expected) in [
        ("Database index already exists", StoreError::Conflict),
        (
            "Database record duplicate key violation",
            StoreError::Conflict,
        ),
        ("Transaction conflict detected", StoreError::Conflict),
        ("Syntax error near SELECT", StoreError::Backend),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        let body = serde_json::json!([{ "status": "ERR", "detail": detail }]).to_string();
        let server = thread::spawn(move || {
            let (mut sock, _) = listener.accept().expect("accept");
            let mut buf = [0u8; 2048];
            let _ = sock.read(&mut buf);
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            sock.write_all(resp.as_bytes()).expect("write resp");
        });
        let http_transport: Arc<dyn gap_core::net::OutboundHttpTransport> = Arc::new(
            gap_net::GapNetHttpTransport::from_policy(gap_sec::egress::EgressPolicy::loopback_dev()),
        );
        let t_cfg = SurrealConfig::remote(format!("http://{addr}"))
            .with_allow_insecure_http_host("127.0.0.1");
        let transport = HttpSurrealTransport::with_transport(&t_cfg, http_transport).expect("t");
        let err = transport
            .execute_surrealql("CREATE audit:1 CONTENT {};")
            .expect_err("ERR statement must return Err");
        assert_eq!(err, expected, "detail=`{detail}`");
        server.join().expect("join server");
    }

    // 3. SurrealContextStore mirrors writes via self.remote and fails closed on remote error.
    struct RecordingTransport {
        stmts: Mutex<Vec<String>>,
        fail_next: Mutex<bool>,
    }
    impl SurrealTransport for RecordingTransport {
        fn execute_surrealql(&self, surrealql: &str) -> Result<Vec<serde_json::Value>, StoreError> {
            if *self.fail_next.lock().map_err(|_| StoreError::Backend)? {
                return Err(StoreError::Backend);
            }
            self.stmts
                .lock()
                .map_err(|_| StoreError::Backend)?
                .push(surrealql.to_owned());
            Ok(vec![serde_json::json!({ "status": "OK", "result": null })])
        }
    }
    let rec = Arc::new(RecordingTransport {
        stmts: Mutex::new(Vec::new()),
        fail_next: Mutex::new(false),
    });
    let rec_dyn: Arc<dyn SurrealTransport> = Arc::clone(&rec) as Arc<dyn SurrealTransport>;
    let clock: Arc<dyn Clock> = Arc::new(ManualClock::new(1_700_000_000_000));
    let store =
        SurrealContextStore::open_with_transport(SurrealConfig::in_memory(), clock, rec_dyn)
            .expect("open with transport");
    let tenant = TenantId::new("acme").expect("tenant").scope();
    let caller = Caller::new("alice");
    let node_id = NodeId::new("n:persisted").expect("id");
    store
        .put_batch(
            &tenant,
            &caller,
            &[NewNode {
                id: Some(node_id.clone()),
                node_type: NodeType::new("Item").expect("type"),
                label: "Persisted".to_owned(),
                summary: None,
                props: Default::default(),
                scope: ScopeSpec::Global,
                provenance: Provenance::new("test"),
            }],
            &[],
        )
        .expect("remote put_batch succeeds");
    {
        let recorded = rec.stmts.lock().expect("lock");
        assert_eq!(recorded.len(), 1);
        assert!(recorded[0].contains("BEGIN TRANSACTION;"));
        assert!(recorded[0].contains("CREATE nodes:"));
        assert!(recorded[0].contains("UPSERT tenant_stats:"));
        assert!(recorded[0].contains("COMMIT TRANSACTION;"));
    }

    // Remote failure must NOT mutate local engine state.
    *rec.fail_next.lock().expect("lock") = true;
    let missing_id = NodeId::new("n:failed").expect("id");
    let err = store.put_batch(
        &tenant,
        &caller,
        &[NewNode {
            id: Some(missing_id.clone()),
            node_type: NodeType::new("Item").expect("type"),
            label: "ShouldNotCommit".to_owned(),
            summary: None,
            props: Default::default(),
            scope: ScopeSpec::Global,
            provenance: Provenance::new("test"),
        }],
        &[],
    );
    assert_eq!(err, Err(StoreError::Backend));
    assert!(
        store
            .get_node(&tenant, &caller, &missing_id, None)
            .expect("get")
            .is_none()
    );
    // Delete on failing transport keeps existing node intact.
    assert_eq!(
        store.delete_node(&tenant, &caller, &node_id),
        Err(StoreError::Backend)
    );
    assert!(
        store
            .get_node(&tenant, &caller, &node_id, None)
            .expect("get")
            .is_some()
    );
}
