//! End-to-end loopback HTTP integration tests over `gap_net::HttpClient`, `Vault`, `Redactor`,
//! `SlotRows`, `ApprovalProof`, `Sketch`, `Explain`, and `proptest` invariants (`NDC-001`..`NDC-008`).

use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::StreamExt;
use gap_core::error::NgcErrorCode;
use gap_ngc_ndc::{
    NdcAuthConfig, NdcConfig, NdcConnector, compute_approval_args_hash_canonical, sanitize_message,
};
use gap_ngc_sdk::connector::{CallScope, Connector};
use gap_ngc_sdk::error::json_map_to_prost_struct;
use gap_ngc_sdk::foreach::ForeachCollector;
use gap_proto::ngc::v1::{
    ApprovalProof, CallContext, DescribeRequest, HealthRequest, MutateRequest, MutationOutcome,
    Page, QueryRequest, Selection, SelectionField, ServingStatus, SketchRequest, VariableSet,
    query_response,
};
use gap_sec::crypto::{Ed25519SigningKey, base64url_encode, hex_encode};
use gap_sec::vault::{EnvVault, REDACTED_TOKEN, Redactor};
use proptest::prelude::*;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::time::Instant;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

#[derive(Debug, Clone)]
struct CapturedHttpReq {
    method: String,
    path: String,
    headers: HashMap<String, String>,
    body: Value,
}

#[derive(Clone)]
struct LoopbackNdcServer {
    addr: SocketAddr,
    requests: Arc<Mutex<Vec<CapturedHttpReq>>>,
    force_redirect_query: Arc<Mutex<bool>>,
    force_secret_error: Arc<Mutex<bool>>,
}

impl LoopbackNdcServer {
    async fn start() -> TestResult<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let requests = Arc::new(Mutex::new(Vec::new()));
        let force_redirect_query = Arc::new(Mutex::new(false));
        let force_secret_error = Arc::new(Mutex::new(false));

        let reqs_bg = Arc::clone(&requests);
        let redirect_bg = Arc::clone(&force_redirect_query);
        let secret_err_bg = Arc::clone(&force_secret_error);

        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let reqs_c = Arc::clone(&reqs_bg);
                let redirect_c = Arc::clone(&redirect_bg);
                let secret_err_c = Arc::clone(&secret_err_bg);
                tokio::spawn(async move {
                    let _ =
                        handle_http_conn(&mut stream, &reqs_c, &redirect_c, &secret_err_c).await;
                });
            }
        });

        Ok(Self {
            addr,
            requests,
            force_redirect_query,
            force_secret_error,
        })
    }

    fn base_url(&self) -> String {
        format!("http://127.0.0.1:{}/ndc", self.addr.port())
    }

    fn captured(&self) -> Vec<CapturedHttpReq> {
        self.requests.lock().map(|g| g.clone()).unwrap_or_default()
    }
}

async fn handle_http_conn(
    stream: &mut tokio::net::TcpStream,
    reqs: &Arc<Mutex<Vec<CapturedHttpReq>>>,
    force_redirect_query: &Arc<Mutex<bool>>,
    force_secret_error: &Arc<Mutex<bool>>,
) -> Result<(), std::io::Error> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0_u8; 2048];
    let header_end = loop {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > 1024 * 1024 {
            return Ok(());
        }
    };

    let head_str = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let mut lines = head_str.lines();
    let req_line = lines.next().unwrap_or("");
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_owned();
    let path = parts.next().unwrap_or("").to_owned();

    let mut headers = HashMap::new();
    let mut content_len = 0_usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_owned();
            if key == "content-length" {
                content_len = val.parse::<usize>().unwrap_or(0);
            }
            headers.insert(key, val);
        }
    }

    while buf.len() < header_end + content_len {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }

    let body_slice = &buf[header_end..buf.len().min(header_end + content_len)];
    let body_json: Value = if body_slice.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(body_slice).unwrap_or(Value::Null)
    };

    if let Ok(mut guard) = reqs.lock() {
        guard.push(CapturedHttpReq {
            method: method.clone(),
            path: path.clone(),
            headers,
            body: body_json.clone(),
        });
    }

    let (status_line, extra_hdrs, resp_body) = match (method.as_str(), path.as_str()) {
        ("GET", "/ndc/capabilities") => (
            "HTTP/1.1 200 OK",
            String::new(),
            json!({
                "version": "0.2.0",
                "capabilities": {
                    "query": {
                        "variables": {},
                        "explain": {},
                        "nested_fields": {}
                    },
                    "mutation": {
                        "transactional": {}
                    },
                    "relationships": {}
                }
            })
            .to_string(),
        ),
        ("GET", "/ndc/schema") => (
            "HTTP/1.1 200 OK",
            String::new(),
            json!({
                "scalar_types": {
                    "String": {
                        "representation": { "type": "string" },
                        "comparison_operators": {
                            "_eq": { "type": "equal" }
                        }
                    },
                    "Int": {
                        "representation": { "type": "int64" },
                        "comparison_operators": {
                            "_eq": { "type": "equal" }
                        }
                    }
                },
                "object_types": {
                    "Item": {
                        "fields": {
                            "id": { "type": { "type": "named", "name": "Int" } },
                            "tenant_id": { "type": { "type": "named", "name": "String" } },
                            "sku": { "type": { "type": "named", "name": "String" } },
                            "secret_cost": { "type": { "type": "named", "name": "Int" } }
                        }
                    }
                },
                "collections": [
                    {
                        "name": "items",
                        "type": "Item",
                        "uniqueness_constraints": {
                            "items_pkey": { "unique_columns": ["id"] }
                        }
                    }
                ],
                "functions": [],
                "procedures": [
                    {
                        "name": "purge_item",
                        "arguments": {
                            "tenant_id": { "type": { "type": "named", "name": "String" } },
                            "id": { "type": { "type": "named", "name": "Int" } }
                        },
                        "result_type": { "type": "named", "name": "Item" }
                    }
                ]
            })
            .to_string(),
        ),
        ("GET", "/ndc/health") => ("HTTP/1.1 200 OK", String::new(), "{}".to_owned()),
        ("POST", "/ndc/query") => {
            if *force_redirect_query.lock().unwrap_or_else(|e| e.into_inner()) {
                (
                    "HTTP/1.1 302 Found",
                    "Location: http://169.254.169.254/latest/meta-data\r\n".to_owned(),
                    String::new(),
                )
            } else if *force_secret_error.lock().unwrap_or_else(|e| e.into_inner()) {
                (
                    "HTTP/1.1 500 Internal Server Error",
                    String::new(),
                    json!({
                        "message": "db error using token ndc_vault_secret_abc123 from https://admin:pw@10.20.30.40/db"
                    })
                    .to_string(),
                )
            } else if let Some(vars) = body_json.get("variables").and_then(Value::as_array) {
                let sets: Vec<Value> = vars
                    .iter()
                    .map(|v| {
                        let id_val = v.get("id").cloned().unwrap_or(json!(0));
                        json!({
                            "rows": [{
                                "id": id_val,
                                "tenant_id": "tenant-e2e",
                                "sku": format!("SKU-{}", v.get("id").and_then(Value::as_i64).unwrap_or(0)),
                                "secret_cost": 999
                            }]
                        })
                    })
                    .collect();
                ("HTTP/1.1 200 OK", String::new(), Value::Array(sets).to_string())
            } else {
                (
                    "HTTP/1.1 200 OK",
                    String::new(),
                    json!([{
                        "rows": [
                            { "id": 1, "tenant_id": "tenant-e2e", "sku": "SKU-1", "secret_cost": 50 },
                            { "id": 2, "tenant_id": "tenant-e2e", "sku": "SKU-2", "secret_cost": 60 }
                        ]
                    }])
                    .to_string(),
                )
            }
        }
        ("POST", "/ndc/mutation") => {
            let op_args = body_json
                .pointer("/operations/0/arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            (
                "HTTP/1.1 200 OK",
                String::new(),
                json!({
                    "operation_results": [{
                        "type": "procedure",
                        "result": {
                            "id": op_args.get("id").cloned().unwrap_or(json!(1)),
                            "tenant_id": op_args.get("tenant_id").cloned().unwrap_or(json!("")),
                            "sku": "PURGED"
                        }
                    }]
                })
                .to_string(),
            )
        }
        ("POST", "/ndc/explain") => (
            "HTTP/1.1 200 OK",
            String::new(),
            json!({
                "details": {
                    "SQL": "SELECT id, sku FROM items WHERE tenant_id = $1 /* leaked ndc_vault_secret_abc123 */"
                }
            })
            .to_string(),
        ),
        _ => (
            "HTTP/1.1 404 Not Found",
            String::new(),
            r#"{"message":"not found"}"#.to_owned(),
        ),
    };

    let wire = format!(
        "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n{extra_hdrs}\r\n{resp_body}",
        resp_body.len()
    );
    stream.write_all(wire.as_bytes()).await?;
    stream.shutdown().await?;
    Ok(())
}

fn scope_with_caller_bearer(tenant: &str) -> CallScope {
    let mut scope = CallScope::for_test(Instant::now() + Duration::from_secs(10));
    scope.tenant_id = tenant.to_owned();
    scope.request_id = "req-e2e-1".to_owned();
    scope.metadata.insert(
        "authorization".to_owned(),
        "Bearer caller_end_user_jwt_must_never_forward".to_owned(),
    );
    scope
}

fn sign_approval(
    sk: &Ed25519SigningKey,
    approval_id: &str,
    operation: &str,
    args: &Value,
    idempotency_key: &str,
) -> TestResult<ApprovalProof> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::SystemTime::UNIX_EPOCH)
        .map_err(|e| format!("{e}"))?;
    let ts = prost_types::Timestamp {
        seconds: i64::try_from(now.as_secs()).unwrap_or(0),
        nanos: 0,
    };
    let args_hash = compute_approval_args_hash_canonical(operation, args);
    let args_hex = hex_encode(&args_hash);
    let mut msg = Vec::new();
    msg.extend_from_slice(b"gap-approval-v1");
    msg.push(0);
    msg.extend_from_slice(approval_id.as_bytes());
    msg.push(0);
    msg.extend_from_slice(b"approver-alice");
    msg.push(0);
    msg.extend_from_slice(&ts.seconds.to_le_bytes());
    msg.extend_from_slice(&ts.nanos.to_le_bytes());
    msg.push(0);
    msg.extend_from_slice(operation.as_bytes());
    msg.push(0);
    msg.extend_from_slice(args_hex.as_bytes());
    msg.push(0);
    msg.extend_from_slice(idempotency_key.as_bytes());
    let sig = sk.sign(&msg).map_err(|e| format!("{e:?}"))?;
    Ok(ApprovalProof {
        approval_id: approval_id.to_owned(),
        decided_by: "approver-alice".to_owned(),
        decided_at: Some(ts),
        signature: base64url_encode(&sig),
    })
}

fn json_struct(val: Value) -> prost_types::Struct {
    match val {
        Value::Object(map) => json_map_to_prost_struct(&map),
        _ => prost_types::Struct::default(),
    }
}

/// Full `ADR-033` + `ADR-035` bridge flow over `gap-net`.
// spec: NDC-001, NDC-002, NDC-003, NDC-004, NDC-005, NDC-006, NDC-007, NDC-008, INV-09, INV-18
#[tokio::test]
async fn ndc_http_e2e_full_bridge_flow_over_gap_net() -> TestResult {
    let server = LoopbackNdcServer::start().await?;
    let sk = Ed25519SigningKey::from_seed([11_u8; 32]).map_err(|e| format!("{e:?}"))?;
    let vk = sk.verifying_key().map_err(|e| format!("{e:?}"))?;

    let mut env_vars = BTreeMap::new();
    env_vars.insert(
        "GAP_SECRET_NDC_KEY".to_owned(),
        "ndc_vault_secret_abc123".to_owned(),
    );
    let vault = EnvVault::from_map("GAP_SECRET_", env_vars);
    let redactor = Arc::new(Redactor::new());

    let cfg = NdcConfig::new("ndc_e2e", server.base_url())
        .with_allow_insecure_http(true)
        .with_pinned_addr(server.addr)
        .with_read_only(false)
        .with_max_rows(100)
        .with_max_batch_size(16)
        .with_approval_verifying_key(vk)
        .with_pii_field("Item.sku", "SKU")
        .with_auth(NdcAuthConfig::HeaderSecretRef {
            header_name: "x-hasura-ndc-key".to_owned(),
            secret_ref: "env://NDC_KEY".to_owned(),
        });

    let connector = NdcConnector::from_config(cfg, &vault, Arc::clone(&redactor))
        .map_err(|e| format!("{e:?}"))?;
    let scope = scope_with_caller_bearer("tenant-e2e");

    // 1. Describe over real HTTP (`GET /capabilities`, `GET /schema`).
    let desc = connector
        .describe(DescribeRequest::default(), scope.clone())
        .await
        .map_err(|e| format!("{e:?}"))?;
    let body = desc.description.ok_or("missing description")?;
    assert!(body.schema_sdl.contains("items("));
    assert!(body.schema_sdl.contains("@pii(kind: \"SKU\")"));

    // 2. Health check (`GET /health`).
    let health = connector
        .health(HealthRequest::default(), scope.clone())
        .await
        .map_err(|e| format!("{e:?}"))?;
    assert_eq!(health.status, ServingStatus::Serving as i32);

    // 3. Single bounded query (`POST /query`) with field projection and limit clamping.
    let mut solo_stream = connector
        .query(
            QueryRequest {
                operation: "items".to_owned(),
                selection: Some(Selection {
                    fields: vec![SelectionField {
                        name: "sku".to_owned(),
                        alias: String::new(),
                        args: None,
                        children: None,
                    }],
                }),
                page: Some(Page {
                    limit: 5000,
                    cursor: String::new(),
                    offset: 0,
                }),
                ..QueryRequest::default()
            },
            scope.clone(),
        )
        .await
        .map_err(|e| format!("{e:?}"))?;
    let mut solo_rows = Vec::new();
    while let Some(item) = solo_stream.next().await {
        let resp = item.map_err(|e| format!("{e:?}"))?;
        if let Some(query_response::Chunk::Rows(rc)) = resp.chunk {
            for r in &rc.rows {
                solo_rows.push(gap_ngc_sdk::error::prost_struct_to_json_map(r));
            }
        }
    }
    assert_eq!(solo_rows.len(), 2);
    assert!(!solo_rows[0].contains_key("secret_cost"));

    // 4. Native `variables[]` `foreach` batching over HTTP (`POST /query` once for 2 distinct keys).
    let query_count_before = server
        .captured()
        .iter()
        .filter(|r| r.path == "/ndc/query")
        .count();
    let fe_stream = connector
        .query(
            QueryRequest {
                operation: "items".to_owned(),
                foreach: vec![
                    VariableSet {
                        index: 0,
                        values: Some(json_struct(json!({ "id": 10 }))),
                    },
                    VariableSet {
                        index: 1,
                        values: Some(json_struct(json!({ "id": 20 }))),
                    },
                    VariableSet {
                        index: 2,
                        values: Some(json_struct(json!({ "id": 10 }))),
                    },
                ],
                ..QueryRequest::default()
            },
            scope.clone(),
        )
        .await
        .map_err(|e| format!("{e:?}"))?;
    let collected = ForeachCollector::new(3)
        .collect_stream(fe_stream)
        .await
        .map_err(|e| format!("{e:?}"))?;
    let captured_now = server.captured();
    let query_reqs: Vec<&CapturedHttpReq> = captured_now
        .iter()
        .filter(|r| r.path == "/ndc/query")
        .collect();
    let query_count_after = query_reqs.len();
    assert_eq!(query_count_after - query_count_before, 1);
    let last_fe_req = query_reqs.last().ok_or("expected captured /ndc/query")?;
    assert_eq!(last_fe_req.method, "POST");
    assert_eq!(
        last_fe_req.body["variables"].as_array().map(Vec::len),
        Some(2)
    );
    let pred_exprs = last_fe_req.body["query"]["predicate"]["expressions"]
        .as_array()
        .ok_or("expected combined `and` predicate expressions on foreach POST /query")?;
    assert!(
        pred_exprs.iter().any(|e| {
            e["type"].as_str() == Some("binary_comparison_operator")
                && e["column"]["name"].as_str() == Some("tenant_id")
                && e["value"]["type"].as_str() == Some("scalar")
                && e["value"]["value"].as_str() == Some("tenant-e2e")
        }),
        "missing injected tenant_id predicate in {:?}",
        last_fe_req.body["query"]["predicate"]
    );
    assert!(
        pred_exprs.iter().any(|e| {
            e["type"].as_str() == Some("binary_comparison_operator")
                && e["column"]["name"].as_str() == Some("id")
                && e["value"]["type"].as_str() == Some("variable")
                && e["value"]["name"].as_str() == Some("id")
        }),
        "missing variable predicate in {:?}",
        last_fe_req.body["query"]["predicate"]
    );
    assert_eq!(collected.complete.upstream_calls, 1);
    assert_eq!(
        collected.slots[0]
            .as_ref()
            .map_err(|e| format!("{e:?}"))?
            .len(),
        1
    );
    assert_eq!(
        collected.slots[1]
            .as_ref()
            .map_err(|e| format!("{e:?}"))?
            .len(),
        1
    );
    assert_eq!(
        collected.slots[2]
            .as_ref()
            .map_err(|e| format!("{e:?}"))?
            .len(),
        1
    );

    // 5. Mutation with verified ApprovalProof (`POST /mutation`).
    let mut_args = json!({ "id": 10 });
    let proof = sign_approval(&sk, "appr-e2e-1", "purge_item", &mut_args, "idem-e2e-1")?;
    let mut_resp = connector
        .mutate(
            MutateRequest {
                ctx: Some(CallContext {
                    idempotency_key: "idem-e2e-1".to_owned(),
                    ..CallContext::default()
                }),
                operation: "purge_item".to_owned(),
                arguments: Some(json_struct(mut_args)),
                approval: Some(proof),
                ..MutateRequest::default()
            },
            scope.clone(),
        )
        .await
        .map_err(|e| format!("{e:?}"))?;
    assert_eq!(mut_resp.outcome, MutationOutcome::OutcomeApplied as i32);

    // 6. Explain (`POST /explain`) scrubs Vault secret from upstream SQL.
    let explain = connector
        .explain(
            QueryRequest {
                operation: "items".to_owned(),
                ..QueryRequest::default()
            },
            scope.clone(),
        )
        .await
        .map_err(|e| format!("{e:?}"))?;
    assert!(!explain.native_query.contains("ndc_vault_secret_abc123"));
    assert!(explain.native_query.contains(REDACTED_TOKEN));

    // 7. Sketch (`NGC-050`) over real HTTP.
    let sk_resp = connector
        .sketch(
            SketchRequest {
                operation: "items".to_owned(),
                field_path: "sku".to_owned(),
                sample_size: 50,
                salt: b"e2e-salt".to_vec(),
                bottom_k: 8,
                ..SketchRequest::default()
            },
            scope.clone(),
        )
        .await
        .map_err(|e| format!("{e:?}"))?;
    assert_eq!(sk_resp.distinct_estimate, 2);
    assert!(sk_resp.exact);

    // 8. Verify every outbound HTTP request used Vault auth header and NEVER leaked caller bearer (`SEC-011`).
    for req in server.captured() {
        assert_eq!(
            req.headers.get("x-hasura-ndc-key").map(String::as_str),
            Some("ndc_vault_secret_abc123")
        );
        assert!(
            !req.headers.contains_key("authorization"),
            "caller bearer must never be forwarded"
        );
    }

    // 9. Upstream error carrying Vault secret + internal IP is scrubbed (`SEC-041`, `GQL-072`).
    *server
        .force_secret_error
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = true;
    let err = match connector
        .query(
            QueryRequest {
                operation: "items".to_owned(),
                ..QueryRequest::default()
            },
            scope.clone(),
        )
        .await
    {
        Ok(_) => return Err("expected 500 error".into()),
        Err(e) => e,
    };
    assert_eq!(err.code, NgcErrorCode::UpstreamError);
    assert!(!err.message().contains("ndc_vault_secret_abc123"));
    assert!(!err.message().contains("10.20.30.40"));
    *server
        .force_secret_error
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = false;

    // 10. Upstream HTTP 302 redirect to metadata endpoint is blocked by `EgressGuard` (`SEC-075`).
    *server
        .force_redirect_query
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = true;
    let redir_err = match connector
        .query(
            QueryRequest {
                operation: "items".to_owned(),
                ..QueryRequest::default()
            },
            scope,
        )
        .await
    {
        Ok(_) => return Err("redirect must be denied".into()),
        Err(e) => e,
    };
    assert_eq!(redir_err.code, NgcErrorCode::PermissionDenied);

    Ok(())
}

proptest! {
    // spec: NDC-005, GQL-040
    #[test]
    fn prop_max_rows_bounded_to_1000(limit in 1_u32..50_000) {
        let cfg = NdcConfig::new("ndc_prop", "https://ndc.example.com").with_max_rows(limit);
        let valid = cfg.validate();
        if limit <= 1_000 {
            prop_assert!(valid.is_ok());
        } else {
            prop_assert!(valid.is_err());
        }
    }

    // spec: NDC-008, SEC-041, GQL-072
    #[test]
    fn prop_sanitize_message_always_scrubs_secret_and_clamps_300(
        secret in "[A-Za-z0-9]{12,28}",
        prefix in ".{0,100}",
        suffix in ".{0,400}"
    ) {
        let redactor = Redactor::new();
        let s = gap_sec::vault::SecretString::from_slice(&secret);
        redactor.register_secret(&s);
        let raw = format!("{prefix} {secret} {suffix}");
        let scrubbed = sanitize_message(&raw, &redactor, Some("https://ndc.example.com"));
        prop_assert!(!scrubbed.contains(&secret));
        prop_assert!(scrubbed.chars().count() <= 300);
    }
}

// spec: NDC-001, NDC-002, SEC-041, INV-09, INV-15
#[test]
fn offline_fuzz_ndc_json_corpus_replay_scrubs_secrets_and_rejects_adversarial() {
    let corpus_dir =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/corpus/fuzz_ndc_json");
    let entries: Vec<_> = std::fs::read_dir(&corpus_dir)
        .expect("fuzz_ndc_json corpus exists")
        .collect::<Result<Vec<_>, _>>()
        .expect("read corpus entries");
    assert!(entries.len() >= 3);

    let redactor = Redactor::new();
    let cfg = NdcConfig::new("ndc-replay", "https://ndc.internal");
    let caps_json =
        std::fs::read_to_string(corpus_dir.join("valid_caps.json")).expect("valid_caps seed");
    let caps: gap_ngc_ndc::NdcCapabilitiesResponse =
        serde_json::from_str(&caps_json).expect("valid_caps parses");
    assert!(gap_ngc_ndc::validate_ndc_capabilities(&caps).is_ok());

    for entry in entries {
        let raw = std::fs::read_to_string(entry.path()).expect("utf8 seed");
        let scrubbed = sanitize_message(&raw, &redactor, Some("https://ndc.internal"));
        assert!(!scrubbed.contains("ghp_0123456789abcdefghijklmnopqrstuvwxyz"));
        if let Ok(c) = serde_json::from_str::<gap_ngc_ndc::NdcCapabilitiesResponse>(&raw) {
            let _ = gap_ngc_ndc::validate_ndc_capabilities(&c);
        }
        if let Ok(s) = serde_json::from_str::<gap_ngc_ndc::NdcSchemaResponse>(&raw)
            && let Ok(schema) = gap_ngc_ndc::build_ndc_schema(&cfg, caps.clone(), s)
        {
            let mut scope = CallScope::for_test(Instant::now() + Duration::from_secs(5));
            scope.tenant_id = "tenant-replay".to_owned();
            let req = QueryRequest {
                operation: "ndc-replay.orders".to_owned(),
                ..QueryRequest::default()
            };
            let _ = gap_ngc_ndc::compile_single_query(
                &schema,
                &cfg,
                &req,
                &serde_json::Map::new(),
                &scope,
            );
        }
    }

    let adv = std::fs::read_to_string(corpus_dir.join("adversarial_schema.json")).expect("adv");
    let parsed_adv: gap_ngc_ndc::NdcSchemaResponse =
        serde_json::from_str(&adv).expect("adv JSON shape parses");
    assert!(
        gap_ngc_ndc::build_ndc_schema(&cfg, caps.clone(), parsed_adv).is_err(),
        "adversarial schema with SQL injection identifier must be rejected"
    );
    let valid_s =
        std::fs::read_to_string(corpus_dir.join("valid_schema.json")).expect("valid schema");
    let parsed_valid: gap_ngc_ndc::NdcSchemaResponse =
        serde_json::from_str(&valid_s).expect("valid_schema.json parses cleanly");
    assert!(gap_ngc_ndc::build_ndc_schema(&cfg, caps, parsed_valid).is_ok());
}

// spec: NDC-002, NDC-003, NDC-005, INV-09
#[tokio::test]
async fn ndc_blocks_omitted_array_procedure_tenant_alias_shadowing_and_row_tenant_bypass()
-> TestResult<()> {
    let srv = LoopbackNdcServer::start().await?;
    let mut env_vars = BTreeMap::new();
    env_vars.insert(
        "GAP_SECRET_NDC_KEY".to_owned(),
        "ndc_vault_secret_abc123".to_owned(),
    );
    let vault = EnvVault::from_map("GAP_SECRET_", env_vars);
    let redactor = Arc::new(Redactor::new());

    let cfg = NdcConfig::new("ndc_e2e", srv.base_url())
        .with_allow_insecure_http(true)
        .with_pinned_addr(srv.addr)
        .with_auth(NdcAuthConfig::HeaderSecretRef {
            header_name: "x-hasura-ndc-key".to_owned(),
            secret_ref: "env://NDC_KEY".to_owned(),
        });

    let caps: gap_ngc_ndc::NdcCapabilitiesResponse = serde_json::from_value(json!({
        "version": "0.2.0",
        "capabilities": {
            "query": { "variables": {} },
            "mutation": {}
        }
    }))?;
    let raw_schema: gap_ngc_ndc::NdcSchemaResponse = serde_json::from_value(json!({
        "scalar_types": {
            "String": {
                "representation": { "type": "string" },
                "comparison_operators": { "_eq": { "type": "equal" } }
            },
            "Int": {
                "representation": { "type": "int64" },
                "comparison_operators": { "_eq": { "type": "equal" } }
            }
        },
        "object_types": {
            "Item": {
                "fields": {
                    "id": { "type": { "type": "named", "name": "Int" } },
                    "tenant_id": { "type": { "type": "named", "name": "String" } },
                    "sku": { "type": { "type": "named", "name": "String" } }
                }
            },
            "ItemInput": {
                "fields": {
                    "tenant_id": { "type": { "type": "named", "name": "String" } },
                    "sku": { "type": { "type": "named", "name": "String" } }
                }
            }
        },
        "collections": [{
            "name": "items",
            "type": "Item",
            "uniqueness_constraints": { "items_pkey": { "unique_columns": ["id"] } }
        }],
        "functions": [],
        "procedures": [
            {
                "name": "upsert_nullable_item",
                "arguments": {
                    "input": { "type": { "type": "nullable", "underlying_type": { "type": "named", "name": "ItemInput" } } }
                },
                "result_type": { "type": "named", "name": "Item" }
            },
            {
                "name": "bulk_upsert_items",
                "arguments": {
                    "entries": { "type": { "type": "array", "element_type": { "type": "named", "name": "ItemInput" } } }
                },
                "result_type": { "type": "named", "name": "Item" }
            }
        ]
    }))?;
    let schema =
        gap_ngc_ndc::build_ndc_schema(&cfg, caps, raw_schema).map_err(|e| format!("{e:?}"))?;

    // 1. Procedure omitting nullable tenant-carrying object arg must fail closed.
    let proc_nullable = schema
        .procedures
        .get("upsert_nullable_item")
        .expect("nullable proc");
    let empty_args = serde_json::Map::new();
    let err_omitted =
        gap_ngc_ndc::compile_procedure_mutation(&cfg, proc_nullable, &empty_args, None, "tenant-a")
            .expect_err("omitted nullable tenant-carrying object arg must fail closed");
    assert_eq!(err_omitted.code, NgcErrorCode::PermissionDenied);

    // 2. Procedure with array-of-objects arg injects tenant into every element & rejects empty/conflicting.
    let proc_bulk = schema
        .procedures
        .get("bulk_upsert_items")
        .expect("bulk proc");
    let mut bulk_args = serde_json::Map::new();
    bulk_args.insert(
        "entries".to_owned(),
        json!([{ "sku": "A" }, { "sku": "B", "tenant_id": "tenant-a" }]),
    );
    let compiled_bulk =
        gap_ngc_ndc::compile_procedure_mutation(&cfg, proc_bulk, &bulk_args, None, "tenant-a")
            .map_err(|e| format!("{e:?}"))?;
    let gap_ngc_ndc::NdcMutationOperation::Procedure { arguments, .. } =
        &compiled_bulk.operations[0];
    let injected_items = arguments
        .get("entries")
        .and_then(Value::as_array)
        .expect("entries array");
    assert_eq!(injected_items.len(), 2);
    assert_eq!(injected_items[0].get("tenant_id"), Some(&json!("tenant-a")));
    assert_eq!(injected_items[1].get("tenant_id"), Some(&json!("tenant-a")));

    let mut bad_bulk = serde_json::Map::new();
    bad_bulk.insert(
        "entries".to_owned(),
        json!([{ "sku": "A" }, { "sku": "B", "tenant_id": "tenant-evil" }]),
    );
    let err_bulk_conflict =
        gap_ngc_ndc::compile_procedure_mutation(&cfg, proc_bulk, &bad_bulk, None, "tenant-a")
            .expect_err("conflicting tenant inside array element must fail");
    assert_eq!(err_bulk_conflict.code, NgcErrorCode::PermissionDenied);

    let mut empty_bulk = serde_json::Map::new();
    empty_bulk.insert("entries".to_owned(), json!([]));
    let err_empty_bulk =
        gap_ngc_ndc::compile_procedure_mutation(&cfg, proc_bulk, &empty_bulk, None, "tenant-a")
            .expect_err("empty array without top-level tenant arg must fail closed");
    assert_eq!(err_empty_bulk.code, NgcErrorCode::PermissionDenied);

    // 3. Projection alias shadowing `tenant_column` or mandatory `key_columns` must fail.
    let mut scope_e2e = scope_with_caller_bearer("tenant-e2e");
    let shadow_req = QueryRequest {
        operation: "items".to_owned(),
        selection: Some(Selection {
            fields: vec![SelectionField {
                name: "sku".to_owned(),
                alias: "tenant_id".to_owned(),
                ..SelectionField::default()
            }],
        }),
        ..QueryRequest::default()
    };
    let err_shadow = gap_ngc_ndc::compile_single_query(
        &schema,
        &cfg,
        &shadow_req,
        &serde_json::Map::new(),
        &scope_e2e,
    )
    .expect_err("aliasing another column onto tenant_id must fail");
    assert_eq!(err_shadow.code, NgcErrorCode::InvalidArgument);

    let key_shadow_req = QueryRequest {
        operation: "items".to_owned(),
        selection: Some(Selection {
            fields: vec![SelectionField {
                name: "sku".to_owned(),
                alias: "id".to_owned(),
                ..SelectionField::default()
            }],
        }),
        ..QueryRequest::default()
    };
    let err_key_shadow = gap_ngc_ndc::compile_single_query(
        &schema,
        &cfg,
        &key_shadow_req,
        &serde_json::Map::new(),
        &scope_e2e,
    )
    .expect_err("aliasing another column onto mandatory key column must fail");
    assert_eq!(err_key_shadow.code, NgcErrorCode::InvalidArgument);

    // 4. End-to-end query & foreach must fail closed if upstream returns mismatched tenant_id.
    let connector = NdcConnector::from_config(cfg.clone(), &vault, Arc::clone(&redactor))
        .map_err(|e| format!("{e:?}"))?;
    scope_e2e.tenant_id = "different-tenant".to_owned();
    let first_err = match connector
        .query(
            QueryRequest {
                operation: "items".to_owned(),
                ..QueryRequest::default()
            },
            scope_e2e.clone(),
        )
        .await
    {
        Err(err) => err,
        Ok(_) => panic!("mismatched upstream row tenant must fail closed"),
    };
    assert_eq!(first_err.code, NgcErrorCode::PermissionDenied);

    let var = json_map_to_prost_struct(&serde_json::Map::from_iter([("id".to_owned(), json!(1))]));
    let fe_stream = connector
        .query(
            QueryRequest {
                operation: "items".to_owned(),
                foreach: vec![VariableSet {
                    index: 0,
                    values: Some(var),
                }],
                ..QueryRequest::default()
            },
            scope_e2e,
        )
        .await
        .map_err(|e| format!("{e:?}"))?;
    let collected = ForeachCollector::new(1)
        .collect_stream(fe_stream)
        .await
        .map_err(|e| format!("{e:?}"))?;
    let slot_err = collected.slots[0]
        .as_ref()
        .expect_err("foreach slot must fail closed on mismatched upstream row tenant");
    assert_eq!(slot_err.code, NgcErrorCode::PermissionDenied);

    // 5. Upstream query returning rows with missing `tenant_id` field must fail closed.
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let missing_addr = listener.local_addr()?;
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let _ = stream.read(&mut buf).await;
                let req_txt = String::from_utf8_lossy(&buf);
                let body = if req_txt.starts_with("GET /ndc/capabilities") {
                    json!({ "version": "0.2.0", "capabilities": { "query": { "variables": {} }, "mutation": {} } }).to_string()
                } else if req_txt.starts_with("GET /ndc/schema") {
                    json!({
                        "scalar_types": {
                            "String": { "representation": { "type": "string" }, "comparison_operators": { "_eq": { "type": "equal" } } },
                            "Int": { "representation": { "type": "int64" }, "comparison_operators": { "_eq": { "type": "equal" } } }
                        },
                        "object_types": {
                            "Item": { "fields": { "id": { "type": { "type": "named", "name": "Int" } }, "tenant_id": { "type": { "type": "named", "name": "String" } }, "sku": { "type": { "type": "named", "name": "String" } } } }
                        },
                        "collections": [{ "name": "items", "type": "Item", "uniqueness_constraints": { "items_pkey": { "unique_columns": ["id"] } } }],
                        "functions": [],
                        "procedures": []
                    }).to_string()
                } else {
                    json!([{ "rows": [{ "id": 1, "sku": "MISSING-TENANT" }] }]).to_string()
                };
                let wire = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(wire.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });

    let missing_cfg = NdcConfig::new(
        "ndc_missing",
        format!("http://127.0.0.1:{}/ndc", missing_addr.port()),
    )
    .with_allow_insecure_http(true)
    .with_pinned_addr(missing_addr);
    let missing_conn =
        NdcConnector::from_config(missing_cfg, &vault, redactor).map_err(|e| format!("{e:?}"))?;
    let err_missing = match missing_conn
        .query(
            QueryRequest {
                operation: "items".to_owned(),
                ..QueryRequest::default()
            },
            scope_with_caller_bearer("tenant-e2e"),
        )
        .await
    {
        Err(err) => err,
        Ok(_) => panic!("row omitting tenant_id must fail closed"),
    };
    assert_eq!(err_missing.code, NgcErrorCode::PermissionDenied);

    Ok(())
}
