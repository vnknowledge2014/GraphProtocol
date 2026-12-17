//! End-to-end M18 integration tests for System-1 Decision Models v2 (`gemini_decisions` /
//! `gemini-decision-2`, `jev` / `jev-1.16.0`), native `gap-net` PQC HTTPS TLS, `NOUL` criteria
//! validation, fail-closed `INV-17` degradation, and `RTE-067` calibration invalidation.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::Request as AxumRequest;
use axum::http::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE};
use axum::http::{HeaderMap, HeaderValue, Method, Request, StatusCode};
use axum::routing::post;
use gap_core::config::{BranchProtocol, BranchSpec};
use gap_core::context::{Budget, Principal, PrincipalKind, RequestContext, TraceCtx};
use gap_core::decision::{DecideBatchRequest, DecisionStatus};
use gap_core::ids::{BranchId, BranchUid, GroupId, OperationId, TenantId};
use gap_core::snapshot::{
    BranchDescriptor, BranchLimits, BranchStatus, Capabilities, CapabilityGroup, CostHint,
    Endpoint, Example, OpKind, OperationDescriptor, Protocol, SideEffect, SideEffectLevel,
    Snapshot, TrustTier,
};
use gap_core::traits::{BoxFuture, ElementKind};
use gap_index::{ElementDoc, HybridElementIndex, HybridIndexConfig};
use gap_net::{PqcTlsMode, TlsServerAcceptor};
use gap_ngc_openapi::{
    AuthConfig, OpenApiConfig, OpenApiConnector, StaticCredentialSource, Upstream, UpstreamError,
    UpstreamRequest, UpstreamResponse,
};
use gap_ql::with_gap_builtins;
use gap_route::ResolveConstraints;
use gap_route::calibration_job::{
    CalibrationVersionKey, OptionsBucket, VersionedCalibrationRecord, is_snapshot_calibration_valid,
};
use gap_route::s1_adapter::{DecisionBackend, OPTION_FORMAT_VERSION};
use gap_s1::{
    GeminiDecisionBackend, GeminiDecisionConfig, JevBackend, JevConfig, LayaServeBackend,
    LayaServeConfig,
};
use gap_server::assemble::{
    BranchBuildError, BranchFactory, BranchRuntime, ServerFile, assemble, wrap_connector,
};
use gap_server::wiring_s1::{S1BackendMode, S1WiringConfig, wire_s1_discovery};
use gap_transport::Http3TlsConfig;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder;
use hyper_util::service::TowerToHyperService;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tower::ServiceExt as _;

const DEV_KEY: &str = "gap_dev_skeleton_key_01";
const DEV_KEY_HASH: &str = "8a7d1134387be2f4aeb799122161c9868d94bdbec857230c917947a746ac8ba3";

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("canonical repo root")
}

#[derive(Debug, Clone)]
struct CapturedHttpCall {
    path_and_query: String,
    headers: BTreeMap<String, String>,
    body: String,
}

fn capture_call(req: &AxumRequest, body: &Bytes) -> CapturedHttpCall {
    let mut headers = BTreeMap::new();
    for (k, v) in req.headers() {
        if let Ok(val) = v.to_str() {
            headers.insert(k.as_str().to_ascii_lowercase(), val.to_owned());
        }
    }
    let path_and_query = req
        .uri()
        .path_and_query()
        .map_or_else(|| req.uri().path().to_owned(), |pq| pq.as_str().to_owned());
    CapturedHttpCall {
        path_and_query,
        headers,
        body: String::from_utf8_lossy(body).into_owned(),
    }
}

async fn spawn_tls_server(
    app: Router,
    acceptor: TlsServerAcceptor,
    negotiated_kx: Arc<Mutex<Vec<String>>>,
    negotiated_proto: Arc<Mutex<Vec<String>>>,
) -> (SocketAddr, oneshot::Sender<()>, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let handle = tokio::spawn(async move {
        let builder = Builder::new(TokioExecutor::new());
        loop {
            tokio::select! {
                _ = &mut stop_rx => break,
                accepted = listener.accept() => {
                    let Ok((tcp, _)) = accepted else {
                        break;
                    };
                    let acc = acceptor.clone();
                    let router = app.clone();
                    let b = builder.clone();
                    let kx_log = Arc::clone(&negotiated_kx);
                    let proto_log = Arc::clone(&negotiated_proto);
                    tokio::spawn(async move {
                        if let Ok(tls_stream) = acc.accept(tcp).await {
                            let (_, conn) = tls_stream.get_ref();
                            if let Some(kx) = conn.negotiated_key_exchange_group() {
                                kx_log.lock().unwrap().push(format!("{kx:?}"));
                            }
                            if let Some(ver) = conn.protocol_version() {
                                proto_log.lock().unwrap().push(format!("{ver:?}"));
                            }
                            let _ = b
                                .serve_connection(
                                    TokioIo::new(tls_stream),
                                    TowerToHyperService::new(router),
                                )
                                .await;
                        }
                    });
                }
            }
        }
    });
    (addr, stop_tx, handle)
}

#[derive(Debug, Clone, Default)]
struct FakeShopUpstream;

impl Upstream for FakeShopUpstream {
    async fn send(&self, request: UpstreamRequest) -> Result<UpstreamResponse, UpstreamError> {
        let pq = request.path_and_query.as_str();
        let (path, _query) = pq.split_once('?').unwrap_or((pq, ""));
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));

        let body_val = match path {
            "/customers/1" => json!({"id": 1, "name": "Ada Lovelace", "tier": "vip"}),
            "/orders" => json!([
                {"id": 101, "customer_id": 1, "total_cents": 4200, "status": "paid"}
            ]),
            _ => {
                return Ok(UpstreamResponse {
                    status: StatusCode::NOT_FOUND,
                    headers,
                    body: br#"{"error":"not_found"}"#.to_vec(),
                });
            }
        };
        Ok(UpstreamResponse {
            status: StatusCode::OK,
            headers,
            body: serde_json::to_vec(&body_val).unwrap(),
        })
    }
}

#[derive(Debug, Default)]
struct FakeBranchFactory;

impl BranchFactory for FakeBranchFactory {
    fn build_branch<'a>(
        &'a self,
        server_file: &'a ServerFile,
        _branch_index: usize,
        branch: &'a BranchSpec,
        _uid: BranchUid,
    ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
        Box::pin(async move {
            match branch.protocol {
                BranchProtocol::Openapi => {
                    let doc_bytes = server_file.openapi_document(&branch.id).ok_or_else(|| {
                        BranchBuildError::ConnectorInit {
                            branch_id: branch.id.clone(),
                            reason: "missing preloaded OpenAPI bytes".to_owned(),
                        }
                    })?;
                    let spec = branch.openapi.as_ref().unwrap();
                    let cfg = OpenApiConfig {
                        connector_id: branch.id.to_string(),
                        base_url: spec.base_url.clone(),
                        allow_insecure_upstream: spec.allow_insecure_upstream,
                        auth: AuthConfig::None,
                        ..OpenApiConfig::default()
                    };
                    let creds = StaticCredentialSource::new();
                    let connector = OpenApiConnector::from_document_bytes(
                        doc_bytes,
                        cfg,
                        &creds,
                        FakeShopUpstream,
                    )
                    .map_err(|err| BranchBuildError::ConnectorInit {
                        branch_id: branch.id.clone(),
                        reason: err.to_string(),
                    })?;
                    wrap_connector(&branch.id, connector).await
                }
                _ => Err(BranchBuildError::ConnectorInit {
                    branch_id: branch.id.clone(),
                    reason: "only OpenAPI branches are supported in m18_s1_decision_v2".to_owned(),
                }),
            }
        })
    }
}

fn load_isolated_with_router(router_toml: &str, env: Vec<(&str, &str)>) -> (TempDir, ServerFile) {
    let tmp = TempDir::new().unwrap();
    let skeleton = repo_root().join("examples/walking-skeleton");
    fs::copy(
        skeleton.join("shop.openapi.json"),
        tmp.path().join("shop.openapi.json"),
    )
    .unwrap();
    let cfg_body = format!(
        r#"profile = "dev"

[server]
listen = "127.0.0.1:8080"

[gateway]
default_tenant = "default"

[auth]
allow_anonymous = false

{router_toml}

[[branches]]
id = "shop"
protocol = "openapi"
trust = "T1"

[branches.openapi]
spec = "shop.openapi.json"
base_url = "http://127.0.0.1:9101"

[[api_keys]]
id = "dev-agent"
key_hash = "{DEV_KEY_HASH}"
tenant = "default"
scopes = ["read"]
"#
    );
    let cfg_path = tmp.path().join("gap.toml");
    fs::write(&cfg_path, cfg_body).unwrap();
    let sf = ServerFile::load_with_env(&cfg_path, env).unwrap();
    (tmp, sf)
}

async fn post_graphql(app: &Router, query: &str) -> (StatusCode, Value) {
    let req = Request::builder()
        .method(Method::POST)
        .uri("/graphql")
        .header(CONTENT_TYPE, "application/json")
        .header(AUTHORIZATION, format!("Bearer {DEV_KEY}"))
        .header(ACCEPT, "application/graphql-response+json")
        .body(Body::from(
            serde_json::to_vec(&json!({ "query": query })).unwrap(),
        ))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .unwrap();
    let body: Value = serde_json::from_slice(&bytes).unwrap();
    (status, body)
}

// spec: RTE-048, RTE-049, RTE-050, GQL-025
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gemini_decisions_v2_loopback_https_e2e_verifies_headers_tokens_noul_and_confidence() {
    let (cert_pem, key_pem) =
        Http3TlsConfig::self_signed_pem_for_dev(&["localhost".to_owned(), "127.0.0.1".to_owned()])
            .unwrap();
    let acceptor = TlsServerAcceptor::from_pem_with_pqc(
        cert_pem.as_bytes(),
        key_pem.as_bytes(),
        None,
        false,
        vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        PqcTlsMode::StrictPqcOnly,
    )
    .unwrap();

    let captured: Arc<Mutex<Vec<CapturedHttpCall>>> = Arc::new(Mutex::new(Vec::new()));
    let cap_clone = Arc::clone(&captured);
    let kx_log = Arc::new(Mutex::new(Vec::new()));
    let proto_log = Arc::new(Mutex::new(Vec::new()));

    let app = Router::new().route(
        "/v1beta/decisions",
        post(move |req: AxumRequest| {
            let cap = Arc::clone(&cap_clone);
            async move {
                let (parts, body) = req.into_parts();
                let bytes = axum::body::to_bytes(body, 1024 * 1024).await.unwrap();
                let synthetic = AxumRequest::from_parts(parts, axum::body::Body::empty());
                cap.lock().unwrap().push(capture_call(&synthetic, &bytes));

                let resp = json!({
                    "model": "gemini-decision-2",
                    "answers": {
                        "n_zero": { "type": "noul", "noul": 0.0 },
                        "n_one": { "type": "noul", "noul": 1.0 },
                        "frustration": {
                            "type": "score",
                            "score": 2.5,
                            "probabilities": { "0": 0.0, "1": 0.50, "2": 0.50 },
                            "confidence": 0.73
                        },
                        "route": {
                            "type": "choice",
                            "choice": "billing",
                            "probabilities": { "billing": 0.91, "shipping": 0.09 },
                            "confidence": 0.91
                        }
                    },
                    "usage": { "total_input_tokens": 312, "total_output_tokens": 0 }
                });
                (StatusCode::OK, axum::Json(resp))
            }
        }),
    );

    let (addr, stop_tx, srv_task) =
        spawn_tls_server(app, acceptor, Arc::clone(&kx_log), Arc::clone(&proto_log)).await;

    let api_canary = "gem-v2-canary-secret-112233";
    let router_toml = format!(
        r#"
[router]
provider = "gemini_decisions"
endpoint = "https://127.0.0.1:{}"
api_key_secret = "env://M18_GEMINI_KEY"
tls_ca_secret = "env://M18_GEMINI_CA"
use_system_ca_bundle = false
pqc_tls_mode = "hybrid_strict"
timeout_ms = 2000
"#,
        addr.port()
    );
    let (_tmp, sf) = load_isolated_with_router(
        &router_toml,
        vec![
            ("M18_GEMINI_KEY", api_canary),
            ("M18_GEMINI_CA", cert_pem.as_str()),
        ],
    );

    let assembled = assemble(&sf, &FakeBranchFactory).await.unwrap();
    assert!(assembled.discovery.using_s1);
    assert_eq!(
        assembled.discovery.router_id(),
        "s1:gemini:gemini-decision-2"
    );
    assert!(assembled.discovery.degraded_startup_warning.is_none());

    let gateway = gap_transport::router(Arc::clone(&assembled.app_state));
    let query = r#"
        query {
          gap {
            decide(input: {
              state: { text: "Customer repeated billing escalation request" },
              questions: [
                {
                  key: "route",
                  kind: CHOICE,
                  instructions: "Pick target domain",
                  criteria: [
                    { key: "billing", description: "Invoices and refunds" },
                    { key: "shipping", description: "Parcels and tracking" }
                  ]
                },
                {
                  key: "frustration",
                  kind: SCORE,
                  instructions: "Rate user frustration",
                  criteria: [
                    { key: "calm", description: "Calm" },
                    { key: "annoyed", description: "Mildly annoyed" },
                    { key: "furious", description: "Highly frustrated" }
                  ]
                },
                {
                  key: "n_zero",
                  kind: NOUL,
                  instructions: "Is this spam?"
                },
                {
                  key: "n_one",
                  kind: NOUL,
                  instructions: "Is billing involved?"
                }
              ]
            }) {
              status
              model
              router
              inputTokens
              outputTokens
              warning
              answers {
                key
                kind
                choice
                score
                noul
                yes
                confidence
                probabilities { key probability }
              }
            }
          }
        }
    "#;
    let (status, body) = post_graphql(&gateway, query).await;
    assert_eq!(status, StatusCode::OK, "body={body}");
    let body_text = body.to_string();
    assert!(
        !body_text.contains(api_canary),
        "secret leaked in GraphQL response"
    );

    let decide = &body["data"]["gap"]["decide"];
    assert_eq!(decide["status"], json!("COMPLETED"), "body={body}");
    assert_eq!(decide["model"], json!("gemini-decision-2"));
    assert_eq!(decide["router"], json!("s1:gemini:gemini-decision-2"));
    assert_eq!(decide["inputTokens"], json!(312));
    assert_eq!(decide["outputTokens"], json!(0));
    assert!(decide["warning"].is_null());

    let answers = decide["answers"].as_array().expect("answers array");
    assert_eq!(answers.len(), 4);
    assert_eq!(answers[0]["choice"], json!("billing"));
    assert!((answers[1]["score"].as_f64().unwrap() - 2.5).abs() < 1e-4);
    assert!(
        (answers[1]["confidence"].as_f64().unwrap() - 0.73).abs() < 1e-4,
        "expected spread-aware score.confidence 0.73, got {}",
        answers[1]["confidence"]
    );
    assert!((answers[2]["noul"].as_f64().unwrap() - 0.0).abs() < 1e-6);
    assert_eq!(answers[2]["yes"], json!(false));
    assert!((answers[3]["noul"].as_f64().unwrap() - 1.0).abs() < 1e-6);
    assert_eq!(answers[3]["yes"], json!(true));

    {
        let kx_seen = kx_log.lock().unwrap();
        assert!(
            kx_seen.iter().any(|k| k.contains("X25519MlKem768")),
            "expected X25519MLKEM768 key exchange, got {kx_seen:?}"
        );
        let proto_seen = proto_log.lock().unwrap();
        assert!(
            proto_seen.iter().any(|p| p.contains("TLSv1_3")),
            "expected TLS 1.3 negotiation, got {proto_seen:?}"
        );

        let calls = captured.lock().unwrap();
        assert_eq!(calls.len(), 1);
        let call = &calls[0];
        assert_eq!(call.path_and_query, "/v1beta/decisions");
        assert_eq!(
            call.headers.get("x-goog-api-key").map(String::as_str),
            Some(api_canary)
        );
        let wire_json: Value = serde_json::from_str(&call.body).unwrap();
        assert_eq!(wire_json["model"], json!("gemini-decision-2"));
    }

    let _ = stop_tx.send(());
    let _ = srv_task.await;
}

// spec: RTE-047, RTE-049, RTE-050, GQL-025
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn jev_lts_loopback_https_e2e_verifies_noul_criteria_string_legend_and_rejects_invalid_noul()
{
    let (cert_pem, key_pem) =
        Http3TlsConfig::self_signed_pem_for_dev(&["localhost".to_owned(), "127.0.0.1".to_owned()])
            .unwrap();
    let acceptor = TlsServerAcceptor::from_pem_with_pqc(
        cert_pem.as_bytes(),
        key_pem.as_bytes(),
        None,
        false,
        vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        PqcTlsMode::HybridPreferred,
    )
    .unwrap();

    let captured: Arc<Mutex<Vec<CapturedHttpCall>>> = Arc::new(Mutex::new(Vec::new()));
    let cap_clone = Arc::clone(&captured);
    let kx_log = Arc::new(Mutex::new(Vec::new()));
    let proto_log = Arc::new(Mutex::new(Vec::new()));

    let app = Router::new().route(
        "/v1/systemone",
        post(move |req: AxumRequest| {
            let cap = Arc::clone(&cap_clone);
            async move {
                let (parts, body) = req.into_parts();
                let bytes = axum::body::to_bytes(body, 1024 * 1024).await.unwrap();
                let synthetic = AxumRequest::from_parts(parts, axum::body::Body::empty());
                cap.lock().unwrap().push(capture_call(&synthetic, &bytes));

                let resp = json!({
                    "model": "jev-1.16.0",
                    "answers": {
                        "escalate": { "type": "noul", "noul": 0.94, "confidence": 0.94 },
                        "severity": {
                            "type": "score",
                            "score": 2.0,
                            "legend": "2 = Production outage, immediate escalation",
                            "probabilities": { "0": 0.05, "1": 0.15, "2": 0.80 },
                            "confidence": 0.80
                        }
                    },
                    "usage": { "totalInputTokens": 204, "totalOutputTokens": 0 }
                });
                (StatusCode::OK, axum::Json(resp))
            }
        }),
    );

    let (addr, stop_tx, srv_task) = spawn_tls_server(app, acceptor, kx_log, proto_log).await;

    let api_canary = "jev-lts-bearer-canary-445566";
    let router_toml = format!(
        r#"
[router]
provider = "jev"
endpoint = "https://127.0.0.1:{}"
model = "jev-1.16.0"
api_key_secret = "env://M18_JEV_KEY"
tls_ca_secret = "env://M18_JEV_CA"
use_system_ca_bundle = false
pqc_tls_mode = "hybrid_preferred"
timeout_ms = 2000
"#,
        addr.port()
    );
    let (_tmp, sf) = load_isolated_with_router(
        &router_toml,
        vec![
            ("M18_JEV_KEY", api_canary),
            ("M18_JEV_CA", cert_pem.as_str()),
        ],
    );

    let assembled = assemble(&sf, &FakeBranchFactory).await.unwrap();
    assert!(assembled.discovery.using_s1);
    assert_eq!(assembled.discovery.router_id(), "s1:jev:jev-1.16.0");

    let gateway = gap_transport::router(Arc::clone(&assembled.app_state));
    // Deliberately pass NOUL criteria in `[false, true]` order to verify order-insensitive extraction.
    let valid_query = r#"
        query {
          gap {
            decide(input: {
              state: { ticket: "Production API returning 503 for all tenants" },
              questions: [
                {
                  key: "escalate",
                  kind: NOUL,
                  instructions: "Should this ticket escalate immediately?",
                  criteria: [
                    { key: "false", description: "Routine informational inquiry" },
                    { key: "true", description: "Customer reports production outage or requests escalation" }
                  ]
                },
                {
                  key: "severity",
                  kind: SCORE,
                  instructions: "Rate severity",
                  criteria: [
                    { key: "low", description: "Routine" },
                    { key: "med", description: "Degraded" },
                    { key: "high", description: "Outage" }
                  ]
                }
              ]
            }) {
              status
              model
              router
              inputTokens
              outputTokens
              answers {
                key
                kind
                score
                noul
                yes
                confidence
              }
            }
          }
        }
    "#;
    let (status, body) = post_graphql(&gateway, valid_query).await;
    assert_eq!(status, StatusCode::OK, "body={body}");
    let body_text = body.to_string();
    assert!(
        !body_text.contains(api_canary),
        "secret leaked in GraphQL response"
    );

    let decide = &body["data"]["gap"]["decide"];
    assert_eq!(decide["status"], json!("COMPLETED"), "body={body}");
    assert_eq!(decide["model"], json!("jev-1.16.0"));
    assert_eq!(decide["router"], json!("s1:jev:jev-1.16.0"));
    assert_eq!(decide["inputTokens"], json!(204));
    assert_eq!(decide["outputTokens"], json!(0));

    let answers = decide["answers"].as_array().unwrap();
    assert_eq!(answers.len(), 2);
    assert!((answers[0]["noul"].as_f64().unwrap() - 0.94).abs() < 1e-4);
    assert_eq!(answers[0]["yes"], json!(true));
    assert!((answers[1]["score"].as_f64().unwrap() - 2.0).abs() < 1e-4);

    {
        let calls = captured.lock().unwrap();
        assert_eq!(calls.len(), 1);
        let call = &calls[0];
        assert_eq!(call.path_and_query, "/v1/systemone");
        assert_eq!(
            call.headers.get("authorization").map(String::as_str),
            Some("Bearer jev-lts-bearer-canary-445566")
        );
        let wire: Value = serde_json::from_str(&call.body).unwrap();
        assert_eq!(wire["model"], json!("jev-1.16.0"));
        assert_eq!(
            wire["questions"]["escalate"]["criteria"],
            json!({
                "true": "Customer reports production outage or requests escalation",
                "false": "Routine informational inquiry"
            })
        );
    }

    // Verify invalid NOUL criteria (single entry, wrong keys, 3 entries) fail with GAP_VALIDATION_ERROR.
    for invalid_criteria in [
        r#"[{ key: "true", description: "only one" }]"#,
        r#"[{ key: "yes", description: "affirmative" }, { key: "no", description: "negative" }]"#,
        r#"[{ key: "true", description: "y" }, { key: "false", description: "n" }, { key: "maybe", description: "m" }]"#,
    ] {
        let bad_query = format!(
            r#"{{ gap {{ decide(input: {{ state: {{}}, questions: [{{ key: "q", kind: NOUL, instructions: "Escalate?", criteria: {invalid_criteria} }}] }}) {{ status }} }} }}"#
        );
        let (_st, bad_body) = post_graphql(&gateway, &bad_query).await;
        assert!(
            bad_body.to_string().contains("GAP_VALIDATION_ERROR"),
            "invalid NOUL criteria `{invalid_criteria}` must return GAP_VALIDATION_ERROR, got {bad_body}"
        );
    }
    assert_eq!(
        captured.lock().unwrap().len(),
        1,
        "invalid NOUL criteria must fail before contacting upstream S1 provider"
    );

    let _ = stop_tx.send(());
    let _ = srv_task.await;
}

// spec: RTE-049, INV-17, GQL-025
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn https_router_without_ca_trust_roots_degrades_cleanly_to_baseline_and_degraded_decide() {
    let router_toml = r#"
[router]
provider = "gemini_decisions"
endpoint = "https://127.0.0.1:19443"
use_system_ca_bundle = false
timeout_ms = 500
"#;
    let (_tmp, sf) = load_isolated_with_router(router_toml, Vec::new());

    let assembled = assemble(&sf, &FakeBranchFactory)
        .await
        .expect("missing HTTPS CA roots must not abort gateway startup (INV-17)");
    assert!(!assembled.discovery.using_s1);
    assert_eq!(assembled.discovery.router_id(), "baseline");
    let startup_warn = assembled
        .discovery
        .degraded_startup_warning
        .as_deref()
        .expect("missing HTTPS CA roots must record degraded startup warning");
    assert!(
        startup_warn.contains("GAP_DISCOVERY_DEGRADED"),
        "expected GAP_DISCOVERY_DEGRADED in startup warning, got: {startup_warn}"
    );

    // Gateway /healthz stays healthy and Query.gap.decide returns DEGRADED with outputTokens == 0.
    let gateway = gap_transport::router(Arc::clone(&assembled.app_state));
    let health = gateway
        .clone()
        .oneshot(
            Request::builder()
                .uri("/healthz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(health.status(), StatusCode::OK);

    let decide_query = r#"
        {
          gap {
            decide(input: {
              state: { query: "check status" },
              questions: [{ key: "safe", kind: NOUL, instructions: "Is this safe?" }]
            }) {
              status
              model
              router
              inputTokens
              outputTokens
              warning
            }
          }
        }
    "#;
    let (status, body) = post_graphql(&gateway, decide_query).await;
    assert_eq!(status, StatusCode::OK, "body={body}");
    let decide = &body["data"]["gap"]["decide"];
    assert_eq!(decide["status"], json!("DEGRADED"), "body={body}");
    assert_eq!(decide["router"], json!("baseline"));
    assert_eq!(decide["outputTokens"], json!(0));
    assert!(
        decide["warning"]
            .as_str()
            .is_some_and(|w| w.contains("GAP_DISCOVERY_DEGRADED")),
        "expected GAP_DISCOVERY_DEGRADED warning in decide response: {decide}"
    );

    // Direct DecisionEvaluationService check also yields DecisionStatus::Degraded.
    let snap = assembled.snapshot_handle.pin();
    let tenant = TenantId::default_tenant();
    let ctx = RequestContext::try_new(
        BranchUid::new_v7().as_uuid(),
        tenant.clone(),
        Principal::new("agent-m18-test", PrincipalKind::Agent, tenant),
        Instant::now() + Duration::from_secs(10),
        Budget::new(1000),
        TraceCtx::generate_root(false),
        0,
        None,
        snap,
    )
    .unwrap();
    let direct = assembled
        .discovery
        .decision_service
        .evaluate_decisions(
            &ctx,
            DecideBatchRequest {
                state_jcs: "{}".to_owned(),
                questions: Vec::new(),
            },
        )
        .await
        .unwrap();
    assert_eq!(direct.status, DecisionStatus::Degraded);
    assert_eq!(direct.output_tokens, 0);
}

fn build_calibration_test_snapshot(
    pinned_cal: gap_core::snapshot::CalibrationTable,
) -> Arc<Snapshot> {
    let sdl = r#"
        type Invoice @key(fields: "id") { id: ID! status: String! }
        type Shipment @key(fields: "id") { id: ID! carrier: String! }
        type Query {
            billingInvoiceStatus(invoiceId: ID!): Invoice
            shippingParcelTrack(parcelId: ID!): Shipment
        }
    "#;
    let schema = with_gap_builtins(sdl).unwrap().into_inner();
    let tenant = TenantId::default_tenant();

    let make_op = |branch: &BranchId, name: &str, grp: &str, sdl_sig: &str, intent: &str| {
        let mut bytes = [0u8; 16];
        for (i, b) in grp.bytes().take(16).enumerate() {
            bytes[i] = b;
        }
        Arc::new(OperationDescriptor {
            id: OperationId::from_parts(branch, name).unwrap(),
            group: GroupId::from_bytes(bytes),
            kind: OpKind::Query,
            side_effect: SideEffect {
                level: SideEffectLevel::None,
                verified: true,
                requires_approval: false,
            },
            idempotent: true,
            cost: CostHint::default(),
            desc_hash: [1u8; 32],
            sdl: Arc::from(sdl_sig),
            examples: vec![Example {
                intent: intent.to_owned(),
                positive: true,
                query_snippet: None,
            }],
        })
    };

    let b_bill = BranchId::new("billing").unwrap();
    let b_ship = BranchId::new("shipping").unwrap();
    let op_bill = make_op(
        &b_bill,
        "billingInvoiceStatus",
        "grp-bill",
        "billingInvoiceStatus(invoiceId: ID!): Invoice",
        "find billing invoice status",
    );
    let op_ship = make_op(
        &b_ship,
        "shippingParcelTrack",
        "grp-ship",
        "shippingParcelTrack(parcelId: ID!): Shipment",
        "track shipping parcel",
    );
    let br_bill = BranchDescriptor {
        uid: BranchUid::new_v7(),
        id: b_bill,
        protocol: Protocol::Rest,
        trust: TrustTier::T0,
        endpoint: Endpoint {
            uri: "https://billing.internal".to_owned(),
            transport: "http".to_owned(),
        },
        spec_hash: [3u8; 32],
        pinned_desc_hash: [3u8; 32],
        capabilities: Capabilities::default(),
        limits: BranchLimits::default(),
        synopsis: "Billing invoices".to_owned(),
        operations: vec![Arc::clone(&op_bill)],
        status: BranchStatus::Active,
        node_categories: Vec::new(),
        edge_predicates: Vec::new(),
        subgraph_query: false,
    };
    let br_ship = BranchDescriptor {
        uid: BranchUid::new_v7(),
        id: b_ship,
        protocol: Protocol::Rest,
        trust: TrustTier::T0,
        endpoint: Endpoint {
            uri: "https://shipping.internal".to_owned(),
            transport: "http".to_owned(),
        },
        spec_hash: [4u8; 32],
        pinned_desc_hash: [4u8; 32],
        capabilities: Capabilities::default(),
        limits: BranchLimits::default(),
        synopsis: "Shipping parcels".to_owned(),
        operations: vec![Arc::clone(&op_ship)],
        status: BranchStatus::Active,
        node_categories: Vec::new(),
        edge_predicates: Vec::new(),
        subgraph_query: false,
    };

    let docs = vec![
        ElementDoc::new(
            op_bill.id.as_str(),
            ElementKind::Operation,
            "billingInvoiceStatus",
        )
        .with_tenant(tenant.clone())
        .with_branch_uid(br_bill.uid)
        .with_operation_id(op_bill.id.clone())
        .with_path("Query.billingInvoiceStatus")
        .with_text("billing invoice status and ledger payment")
        .with_examples(vec!["find billing invoice status".to_owned()]),
        ElementDoc::new(
            op_ship.id.as_str(),
            ElementKind::Operation,
            "shippingParcelTrack",
        )
        .with_tenant(tenant)
        .with_branch_uid(br_ship.uid)
        .with_operation_id(op_ship.id.clone())
        .with_path("Query.shippingParcelTrack")
        .with_text("shipping parcel delivery tracking")
        .with_examples(vec!["track shipping parcel".to_owned()]),
    ];
    let index = HybridElementIndex::build(docs, HybridIndexConfig::default()).unwrap();

    let mut snap = Snapshot::empty(11);
    snap.schema = Arc::new(schema);
    snap.index = Arc::new(index);
    snap.calibration = Some(Arc::new(pinned_cal));
    snap.groups.insert(
        op_bill.group.clone(),
        Arc::new(CapabilityGroup {
            id: op_bill.group.clone(),
            signature_sdl: Arc::from("Query.billingInvoiceStatus(invoiceId: ID!): Invoice"),
            members: vec![(br_bill.uid, op_bill.id.clone())],
        }),
    );
    snap.groups.insert(
        op_ship.group.clone(),
        Arc::new(CapabilityGroup {
            id: op_ship.group.clone(),
            signature_sdl: Arc::from("Query.shippingParcelTrack(parcelId: ID!): Shipment"),
            members: vec![(br_ship.uid, op_ship.id.clone())],
        }),
    );
    snap.branches.insert(br_bill.uid, Arc::new(br_bill));
    snap.branches.insert(br_ship.uid, Arc::new(br_ship));
    Arc::new(snap)
}

fn make_calibration_table_for_router(
    router_model_id: &str,
) -> gap_core::snapshot::CalibrationTable {
    let mut temps = BTreeMap::new();
    let mut qs = BTreeMap::new();
    for bucket in OptionsBucket::ALL {
        temps.insert(bucket, 1.0_f32);
        qs.insert((bucket, 50), 0.25_f32);
        qs.insert((bucket, 100), 0.30_f32);
    }
    let key = CalibrationVersionKey {
        router_model_id: router_model_id.to_owned(),
        embedding_model_id: None,
        option_format_version: OPTION_FORMAT_VERSION,
    };
    VersionedCalibrationRecord::new(key, temps, qs, 600).to_snapshot_calibration()
}

// spec: RTE-051, RTE-067
#[tokio::test]
async fn calibration_table_invalidates_across_gemini_v1_v2_and_jev_versions() {
    // 1. Direct CalibrationTable validation across Gemini Decision 1 -> Gemini Decision 2.
    let gem_v1_table = make_calibration_table_for_router("gemini:gemini-decision-1");
    let gem_v1_key = CalibrationVersionKey {
        router_model_id: "gemini:gemini-decision-1".to_owned(),
        embedding_model_id: None,
        option_format_version: OPTION_FORMAT_VERSION,
    };
    let gem_v2_key = CalibrationVersionKey {
        router_model_id: "gemini:gemini-decision-2".to_owned(),
        embedding_model_id: None,
        option_format_version: OPTION_FORMAT_VERSION,
    };
    assert!(is_snapshot_calibration_valid(&gem_v1_table, &gem_v1_key));
    assert!(!is_snapshot_calibration_valid(&gem_v1_table, &gem_v2_key));

    // 2. Direct CalibrationTable validation across Jev 1.14.0 -> Jev 1.16.0.
    let jev_14_table = make_calibration_table_for_router("jev:jev-1.14.0");
    let jev_14_key = CalibrationVersionKey {
        router_model_id: "jev:jev-1.14.0".to_owned(),
        embedding_model_id: None,
        option_format_version: OPTION_FORMAT_VERSION,
    };
    let jev_16_key = CalibrationVersionKey {
        router_model_id: "jev:jev-1.16.0".to_owned(),
        embedding_model_id: None,
        option_format_version: OPTION_FORMAT_VERSION,
    };
    assert!(is_snapshot_calibration_valid(&jev_14_table, &jev_14_key));
    assert!(!is_snapshot_calibration_valid(&jev_14_table, &jev_16_key));

    // 3. Snapshot-level RouteDiscoveryService enforcement: `s1:gemini:gemini-decision-1` table
    //    must invalidate when `GeminiDecisions` (`gemini-decision-2`) is active, and
    //    `s1:jev:jev-1.14.0` table must invalidate when `Jev` (`jev-1.16.0`) is active.
    let gem_v1_snap = build_calibration_test_snapshot(make_calibration_table_for_router(
        "s1:gemini:gemini-decision-1",
    ));
    let mut gem_v2_cfg = S1WiringConfig::default();
    gem_v2_cfg.discovery.enforce_calibration_for_s1 = true;
    gem_v2_cfg.mode = S1BackendMode::GeminiDecisions {
        endpoint: "http://127.0.0.1:19999".to_owned(),
        model: None,
        api_key: None,
        allow_loopback: true,
    };
    let wired_gem_v2 = wire_s1_discovery(&gem_v2_cfg);
    assert_eq!(wired_gem_v2.router_id(), "s1:gemini:gemini-decision-2");

    let tenant = TenantId::default_tenant();
    let ctx_gem = RequestContext::try_new(
        BranchUid::new_v7().as_uuid(),
        tenant.clone(),
        Principal::new("agent-cal-gem", PrincipalKind::Agent, tenant.clone()),
        Instant::now() + Duration::from_secs(10),
        Budget::new(1000),
        TraceCtx::generate_root(false),
        0,
        None,
        gem_v1_snap,
    )
    .unwrap();
    let gem_res = wired_gem_v2
        .discovery
        .resolve_detailed(
            &ctx_gem,
            ResolveConstraints::default(),
            "find billing invoice status",
        )
        .await
        .unwrap();
    assert_eq!(gem_res.router, "baseline");
    assert!(
        gem_res
            .warnings
            .iter()
            .any(|w| w == "GAP_CALIBRATION_INVALID"),
        "expected GAP_CALIBRATION_INVALID for gemini-decision-1 table on gemini-decision-2, got {:?}",
        gem_res.warnings
    );

    let jev_14_snap =
        build_calibration_test_snapshot(make_calibration_table_for_router("s1:jev:jev-1.14.0"));
    let mut jev_16_cfg = S1WiringConfig::default();
    jev_16_cfg.discovery.enforce_calibration_for_s1 = true;
    jev_16_cfg.mode = S1BackendMode::Jev {
        endpoint: "http://127.0.0.1:19999".to_owned(),
        model: Some("jev-1.16.0".to_owned()),
        api_key: None,
        allow_loopback: true,
    };
    let wired_jev_16 = wire_s1_discovery(&jev_16_cfg);
    assert_eq!(wired_jev_16.router_id(), "s1:jev:jev-1.16.0");

    let ctx_jev = RequestContext::try_new(
        BranchUid::new_v7().as_uuid(),
        tenant.clone(),
        Principal::new("agent-cal-jev", PrincipalKind::Agent, tenant),
        Instant::now() + Duration::from_secs(10),
        Budget::new(1000),
        TraceCtx::generate_root(false),
        0,
        None,
        jev_14_snap,
    )
    .unwrap();
    let jev_res = wired_jev_16
        .discovery
        .resolve_detailed(
            &ctx_jev,
            ResolveConstraints::default(),
            "find billing invoice status",
        )
        .await
        .unwrap();
    assert_eq!(jev_res.router, "baseline");
    assert!(
        jev_res
            .warnings
            .iter()
            .any(|w| w == "GAP_CALIBRATION_INVALID"),
        "expected GAP_CALIBRATION_INVALID for jev-1.14.0 table on jev-1.16.0, got {:?}",
        jev_res.warnings
    );
    let gem_b = GeminiDecisionBackend::new(GeminiDecisionConfig::strict_v2(
        "https://generativelanguage.googleapis.com",
        None,
    ));
    let jev_b = JevBackend::new(JevConfig::strict_lts("https://api.typesafe.ai", None));
    assert_eq!(
        DecisionBackend::model_id(&gem_b),
        "gemini:gemini-decision-2"
    );
    assert_eq!(DecisionBackend::model_id(&jev_b), "jev:jev-1.16.0");
}

// spec: RTE-047, RTE-049, RTE-050, GQL-025, INV-17
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn laya_serve_https_e2e_vega_u_conformal_and_unbound_safety() {
    let (cert_pem, key_pem) =
        Http3TlsConfig::self_signed_pem_for_dev(&["localhost".to_owned(), "127.0.0.1".to_owned()])
            .unwrap();
    let acceptor = TlsServerAcceptor::from_pem_with_pqc(
        cert_pem.as_bytes(),
        key_pem.as_bytes(),
        None,
        false,
        vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        PqcTlsMode::HybridPreferred,
    )
    .unwrap();

    let captured: Arc<Mutex<Vec<CapturedHttpCall>>> = Arc::new(Mutex::new(Vec::new()));
    let cap_clone = Arc::clone(&captured);
    let kx_log = Arc::new(Mutex::new(Vec::new()));
    let proto_log = Arc::new(Mutex::new(Vec::new()));

    let app = Router::new().route(
        "/v1/systemone",
        post(move |req: AxumRequest| {
            let cap = Arc::clone(&cap_clone);
            async move {
                let (parts, body) = req.into_parts();
                let bytes = axum::body::to_bytes(body, 1024 * 1024).await.unwrap();
                let synthetic = AxumRequest::from_parts(parts, axum::body::Body::empty());
                let call_index = {
                    let mut guard = cap.lock().unwrap();
                    guard.push(capture_call(&synthetic, &bytes));
                    guard.len()
                };

                let resp = if call_index == 1 {
                    // First call: informational `unbound: true` with `abstain: false`, `route: "auto"`
                    // must NOT trigger a conformal warning on `DecisionBatchView`.
                    json!({
                        "model": "nandakishorm/vega-U",
                        "routing": { "model": "vega", "repo": "nandakishorm/vega-U", "reason": "pinned" },
                        "answers": {
                            "safe": {
                                "type": "noul",
                                "noul": 0.91,
                                "answer_confidence": 0.91,
                                "prediction_set": ["true"],
                                "abstain": false,
                                "unbound": true,
                                "route": "auto",
                                "abstention": "passed"
                            }
                        },
                        "usage": { "input_tokens": 96, "output_tokens": 0, "truncated": false }
                    })
                } else {
                    // Second call: `abstain: true`, `route: "review"`, and `truncated: true`
                    // must emit non-fatal GAP_DECISION_* warnings while staying COMPLETED.
                    json!({
                        "model": "nandakishorm/vega-U",
                        "routing": { "model": "vega", "repo": "nandakishorm/vega-U", "reason": "pinned" },
                        "answers": {
                            "safe": {
                                "type": "noul",
                                "noul": 0.52,
                                "answer_confidence": 0.52,
                                "prediction_set": ["true", "false"],
                                "abstain": true,
                                "unbound": false,
                                "route": "review",
                                "route_reason": "below min_confidence",
                                "low_confidence": true,
                                "abstention": "abstained",
                                "abstention_threshold": 0.7
                            }
                        },
                        "usage": {
                            "input_tokens": 110,
                            "output_tokens": 0,
                            "truncated": true,
                            "state_tokens_dropped": 24
                        }
                    })
                };
                (StatusCode::OK, axum::Json(resp))
            }
        }),
    );

    let (addr, stop_tx, srv_task) = spawn_tls_server(app, acceptor, kx_log, proto_log).await;

    let api_canary = "laya-serve-canary-7788";
    let router_toml = format!(
        r#"
[router]
provider = "laya_serve"
endpoint = "https://127.0.0.1:{}"
model = "vega"
min_confidence = 0.7
max_len = 73728
api_key_secret = "env://M18_LAYA_KEY"
tls_ca_secret = "env://M18_LAYA_CA"
use_system_ca_bundle = false
pqc_tls_mode = "hybrid_preferred"
timeout_ms = 2000
"#,
        addr.port()
    );
    let (_tmp, sf) = load_isolated_with_router(
        &router_toml,
        vec![
            ("M18_LAYA_KEY", api_canary),
            ("M18_LAYA_CA", cert_pem.as_str()),
        ],
    );

    let assembled = assemble(&sf, &FakeBranchFactory).await.unwrap();
    assert!(assembled.discovery.using_s1);
    assert_eq!(assembled.discovery.router_id(), "s1:laya-serve:vega");

    let gateway = gap_transport::router(Arc::clone(&assembled.app_state));
    let query = r#"
        {
          gap {
            decide(input: {
              state: { query: "list invoice totals" },
              questions: [{ key: "safe", kind: NOUL, instructions: "Safe read-only query?" }]
            }) {
              status
              model
              router
              inputTokens
              outputTokens
              warning
              answers {
                key
                kind
                noul
                yes
                confidence
              }
            }
          }
        }
    "#;

    let (st1, b1) = post_graphql(&gateway, query).await;
    assert_eq!(st1, StatusCode::OK, "b1={b1}");
    assert!(!b1.to_string().contains(api_canary));
    let d1 = &b1["data"]["gap"]["decide"];
    assert_eq!(d1["status"], json!("COMPLETED"), "b1={b1}");
    assert_eq!(d1["model"], json!("nandakishorm/vega-U"));
    assert_eq!(d1["router"], json!("s1:laya-serve:vega"));
    assert_eq!(d1["outputTokens"], json!(0));
    assert!(
        d1["warning"].is_null(),
        "unbound alone must never emit warning: {d1}"
    );

    let (st2, b2) = post_graphql(&gateway, query).await;
    assert_eq!(st2, StatusCode::OK, "b2={b2}");
    let d2 = &b2["data"]["gap"]["decide"];
    assert_eq!(d2["status"], json!("COMPLETED"), "b2={b2}");
    let warn2 = d2["warning"].as_str().unwrap_or("");
    assert!(
        warn2.contains("GAP_DECISION_ABSTAIN(safe)")
            && warn2.contains("GAP_DECISION_TRUNCATED(dropped=24)"),
        "expected abstain + truncated warning, got {d2}"
    );

    {
        let calls = captured.lock().unwrap();
        assert_eq!(calls.len(), 2);
        for call in calls.iter() {
            assert_eq!(call.path_and_query, "/v1/systemone");
            assert_eq!(
                call.headers.get("authorization").map(String::as_str),
                Some("Bearer laya-serve-canary-7788")
            );
            let wire: Value = serde_json::from_str(&call.body).unwrap();
            assert_eq!(wire["model"], json!("vega"));
            assert_eq!(wire["min_confidence"], json!(0.7));
            assert_eq!(wire["max_len"], json!(73_728));
        }
    }

    let _ = stop_tx.send(());
    let _ = srv_task.await;

    // Also verify fail-closed degradation when `laya_serve` https:// lacks trusted CA roots.
    let no_ca_toml = r#"
[router]
provider = "laya_serve"
endpoint = "https://127.0.0.1:19444"
use_system_ca_bundle = false
timeout_ms = 500
"#;
    let (_tmp_nc, sf_nc) = load_isolated_with_router(no_ca_toml, Vec::new());
    let assembled_nc = assemble(&sf_nc, &FakeBranchFactory).await.unwrap();
    assert!(!assembled_nc.discovery.using_s1);
    assert_eq!(assembled_nc.discovery.router_id(), "baseline");
    let gw_nc = gap_transport::router(Arc::clone(&assembled_nc.app_state));
    let (st_nc, b_nc) = post_graphql(&gw_nc, query).await;
    assert_eq!(st_nc, StatusCode::OK, "b_nc={b_nc}");
    assert_eq!(b_nc["data"]["gap"]["decide"]["status"], json!("DEGRADED"));
}

// spec: RTE-051, RTE-067
#[tokio::test]
async fn calibration_table_invalidates_across_jev_lts_and_laya_generations() {
    let jev_lts_cfg = S1WiringConfig {
        mode: S1BackendMode::JevLts {
            endpoint: "http://127.0.0.1:19999".to_owned(),
            model: None,
            api_key: None,
            allow_loopback: true,
        },
        ..S1WiringConfig::default()
    };
    let wired_jev_lts = wire_s1_discovery(&jev_lts_cfg);
    assert_eq!(wired_jev_lts.router_id(), "s1:jev:jev-1.16.0");

    let jev_legacy_cfg = S1WiringConfig {
        mode: S1BackendMode::Jev {
            endpoint: "http://127.0.0.1:19999".to_owned(),
            model: None,
            api_key: None,
            allow_loopback: true,
        },
        ..S1WiringConfig::default()
    };
    let wired_jev_legacy = wire_s1_discovery(&jev_legacy_cfg);
    assert_eq!(wired_jev_legacy.router_id(), "s1:jev:jev-latest");

    let legacy_laya_snap = build_calibration_test_snapshot(make_calibration_table_for_router(
        "s1:receptron-laya:convaiinnovations/laya",
    ));
    let mut laya_serve_cfg = S1WiringConfig::default();
    laya_serve_cfg.discovery.enforce_calibration_for_s1 = true;
    laya_serve_cfg.mode = S1BackendMode::LayaServe {
        endpoint: "http://127.0.0.1:19999".to_owned(),
        model: None,
        api_key: None,
        allow_loopback: true,
        min_confidence: None,
        max_len: None,
    };
    let wired_laya_serve = wire_s1_discovery(&laya_serve_cfg);
    assert_eq!(
        wired_laya_serve.router_id(),
        "s1:laya-serve:convaiinnovations/laya"
    );

    let tenant = TenantId::default_tenant();
    let ctx_laya = RequestContext::try_new(
        BranchUid::new_v7().as_uuid(),
        tenant.clone(),
        Principal::new("agent-cal-laya", PrincipalKind::Agent, tenant.clone()),
        Instant::now() + Duration::from_secs(10),
        Budget::new(1000),
        TraceCtx::generate_root(false),
        0,
        None,
        legacy_laya_snap,
    )
    .unwrap();
    let res_laya = wired_laya_serve
        .discovery
        .resolve_detailed(
            &ctx_laya,
            ResolveConstraints::default(),
            "find billing invoice status",
        )
        .await
        .unwrap();
    assert_eq!(res_laya.router, "baseline");
    assert!(
        res_laya
            .warnings
            .iter()
            .any(|w| w == "GAP_CALIBRATION_INVALID"),
        "expected GAP_CALIBRATION_INVALID across receptron-laya -> laya-serve, got {:?}",
        res_laya.warnings
    );

    let laya_default_snap = build_calibration_test_snapshot(make_calibration_table_for_router(
        "s1:laya-serve:convaiinnovations/laya",
    ));
    let mut vega_cfg = S1WiringConfig::default();
    vega_cfg.discovery.enforce_calibration_for_s1 = true;
    vega_cfg.mode = S1BackendMode::LayaServe {
        endpoint: "http://127.0.0.1:19999".to_owned(),
        model: Some("vega".to_owned()),
        api_key: None,
        allow_loopback: true,
        min_confidence: None,
        max_len: None,
    };
    let wired_vega = wire_s1_discovery(&vega_cfg);
    assert_eq!(wired_vega.router_id(), "s1:laya-serve:vega");

    let ctx_vega = RequestContext::try_new(
        BranchUid::new_v7().as_uuid(),
        tenant.clone(),
        Principal::new("agent-cal-vega", PrincipalKind::Agent, tenant),
        Instant::now() + Duration::from_secs(10),
        Budget::new(1000),
        TraceCtx::generate_root(false),
        0,
        None,
        laya_default_snap,
    )
    .unwrap();
    let res_vega = wired_vega
        .discovery
        .resolve_detailed(
            &ctx_vega,
            ResolveConstraints::default(),
            "find billing invoice status",
        )
        .await
        .unwrap();
    assert_eq!(res_vega.router, "baseline");
    assert!(
        res_vega
            .warnings
            .iter()
            .any(|w| w == "GAP_CALIBRATION_INVALID"),
        "expected GAP_CALIBRATION_INVALID across laya-serve -> vega, got {:?}",
        res_vega.warnings
    );

    let vega_cfg = LayaServeConfig::strict_vega("https://laya.example.com", None);
    let laya_vega_backend = LayaServeBackend::new(vega_cfg);
    assert_eq!(
        DecisionBackend::model_id(&laya_vega_backend),
        "laya-serve:vega"
    );
}
