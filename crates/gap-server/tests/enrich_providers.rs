//! End-to-end integration tests for control-plane `[ingest.enricher]` wiring over `gap-net`
//! (`WP-M11-03`, `ING-030`, `ING-032`, `ING-033`, `ING-035`, `ING-036`, `ING-037`, `ING-038`,
//! `SEC-041`, `SEC-042`, `SEC-075`, `SEC-112`).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::Bytes;
use axum::extract::Request as AxumRequest;
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::post;
use gap_core::config::EnricherProviderKind;
use gap_core::snapshot::{OpKind, Protocol, SideEffectLevel};
use gap_ingest::cisg::{
    ArgDef, Cisg, CisgValue, DocBlob, Example, ExtractorInfo, FieldDef, KeyDef, OperationDef,
    Pagination, SourceRef, TypeDef, TypeRef, UntrustedText,
};
use gap_ingest::enrich::{
    EndpointLocality, EnrichError, EnricherHttpRequest, EnricherHttpTransport,
    EnricherTransportError, EnrichmentCache, EnrichmentStatus,
};
use gap_net::{PqcTlsMode, TlsServerAcceptor};
use gap_sec::egress::{CidrBlock, PinnedEndpoint, Scheme, SequenceResolver};
use gap_sec::vault::SecretString as VaultSecretString;
use gap_server::ServerFile;
use gap_server::enrich_wiring::{
    GapNetEnricherTransport, build_configured_enricher, build_configured_enricher_with_resolver,
    build_enricher_egress_policy, classify_pinned_locality, parse_pqc_tls_mode,
    resolve_system_ca_bundle_pem,
};
use gap_transport::Http3TlsConfig;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder;
use hyper_util::service::TowerToHyperService;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::oneshot;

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

fn sample_cisg(canary_secret: Option<&str>) -> Cisg {
    let secret_note = canary_secret.unwrap_or("public docs");
    let mut cisg = Cisg {
        source: SourceRef {
            kind: Protocol::Rest,
            location_canonical: "https://api.example.com/openapi.json".to_owned(),
            source_hash: "a".repeat(64),
        },
        extractor: ExtractorInfo {
            id: "gap-ingest-openapi".to_owned(),
            version: "0.1.0".to_owned(),
        },
        types: vec![
            TypeDef {
                name: "Customer".to_owned(),
                kind: "OBJECT".to_owned(),
                fields: vec![FieldDef {
                    name: "id".to_owned(),
                    field_type: TypeRef::NonNull(Box::new(TypeRef::Named("ID".to_owned()))),
                    is_pii: false,
                    description: UntrustedText::from_raw(format!(
                        "Customer identifier {secret_note}"
                    )),
                }],
                enum_values: Vec::new(),
                json_schema: None,
                description: UntrustedText::from_raw("Customer entity"),
            },
            TypeDef {
                name: "Order".to_owned(),
                kind: "OBJECT".to_owned(),
                fields: vec![
                    FieldDef {
                        name: "id".to_owned(),
                        field_type: TypeRef::NonNull(Box::new(TypeRef::Named("ID".to_owned()))),
                        is_pii: false,
                        description: UntrustedText::from_raw("Order identifier"),
                    },
                    FieldDef {
                        name: "customer_id".to_owned(),
                        field_type: TypeRef::NonNull(Box::new(TypeRef::Named("ID".to_owned()))),
                        is_pii: false,
                        description: UntrustedText::from_raw("Owning customer ID"),
                    },
                ],
                enum_values: Vec::new(),
                json_schema: None,
                description: UntrustedText::from_raw("Order entity"),
            },
        ],
        operations: vec![OperationDef {
            name: "chargeCard".to_owned(),
            kind: OpKind::Mutation,
            args: vec![ArgDef {
                name: "order_id".to_owned(),
                arg_type: TypeRef::NonNull(Box::new(TypeRef::Named("ID".to_owned()))),
                default_value: Some(CisgValue::String(format!("default-{secret_note}"))),
                description: UntrustedText::from_raw(format!(
                    "Charges card using {secret_note} on internal.corp"
                )),
            }],
            result: TypeRef::Named("Order".to_owned()),
            description: UntrustedText::from_raw(format!("Charge customer order ({secret_note})")),
            side_effect: SideEffectLevel::Irreversible,
            idempotent: Some(false),
            pagination: Pagination::None,
            key_fields: vec!["id".to_owned()],
            examples: vec![Example {
                summary: UntrustedText::from_raw("Sensitive example"),
                input: CisgValue::String(format!("ex-{secret_note}")),
                output: None,
            }],
            native_ref: CisgValue::String("POST /v1/charges".to_owned()),
        }],
        node_categories: Vec::new(),
        edge_predicates: Vec::new(),
        keys: vec![
            KeyDef {
                type_name: "Customer".to_owned(),
                fields: vec!["id".to_owned()],
                primary: true,
            },
            KeyDef {
                type_name: "Order".to_owned(),
                fields: vec!["id".to_owned()],
                primary: true,
            },
        ],
        candidate_joins: Vec::new(),
        docs: vec![DocBlob {
            id: "readme#1".to_owned(),
            source: "README.md".to_owned(),
            content: UntrustedText::from_raw(format!("Internal secret: {secret_note}")),
        }],
    };
    cisg.canonicalize();
    cisg
}

fn load_server_file_with_env(toml_body: &str, env: Vec<(&str, &str)>) -> (TempDir, ServerFile) {
    let tmp = TempDir::new().unwrap();
    let cfg_path = tmp.path().join("gap.toml");
    fs::write(&cfg_path, toml_body).unwrap();
    let sf = ServerFile::load_with_env(&cfg_path, env).unwrap();
    (tmp, sf)
}

async fn spawn_http_server(
    app: Router,
) -> (SocketAddr, oneshot::Sender<()>, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                let _ = stop_rx.await;
            })
            .await;
    });
    (addr, stop_tx, handle)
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

// spec: ING-030, ING-032, ING-036, SEC-042
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn openai_compatible_loopback_http_enriches_and_scrubs_registered_secrets() {
    let captured: Arc<Mutex<Vec<CapturedHttpCall>>> = Arc::new(Mutex::new(Vec::new()));
    let cap_clone = Arc::clone(&captured);
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&hits);

    let app = Router::new().route(
        "/v1/chat/completions",
        post(move |req: AxumRequest| {
            let cap = Arc::clone(&cap_clone);
            let h = Arc::clone(&hits_clone);
            async move {
                let (parts, body) = req.into_parts();
                let bytes = axum::body::to_bytes(body, 1024 * 1024).await.unwrap();
                let synthetic = AxumRequest::from_parts(parts, axum::body::Body::empty());
                cap.lock().unwrap().push(capture_call(&synthetic, &bytes));
                h.fetch_add(1, Ordering::SeqCst);

                let resp = json!({
                    "choices": [{
                        "message": {
                            "content": json!({
                                "synopses": { "chargeCard": "Charges customer order card safely." },
                                "candidate_joins": [{
                                    "from_type": "Order",
                                    "from_field": "customer_id",
                                    "to_type": "Customer",
                                    "to_field": "id",
                                    "cardinality": "MANY_TO_ONE",
                                    "confidence": 0.94,
                                    "rationale": "Order references Customer id."
                                }]
                            }).to_string()
                        }
                    }]
                });
                (StatusCode::OK, axum::Json(resp))
            }
        }),
    );

    let (addr, stop_tx, srv_task) = spawn_http_server(app).await;
    let toml = format!(
        r#"
profile = "dev"

[ingest.enricher]
provider = "openai_compatible"
endpoint = "http://127.0.0.1:{}/v1"
model = "qwen2.5-coder:14b"
api_key_secret = "env://LOCAL_OLLAMA_KEY"
allow_cloud_enrichment = false
allow_insecure_http = true
max_retries = 1
"#,
        addr.port()
    );
    let api_canary = "opaque-local-bearer-canary-112233";
    let branch_canary = "opaque-branch-secret-canary-445566";
    let (_tmp, sf) = load_server_file_with_env(&toml, vec![("LOCAL_OLLAMA_KEY", api_canary)]);
    sf.secret_redactor()
        .register_secret(&VaultSecretString::from_slice(branch_canary));

    let cache = Arc::new(EnrichmentCache::new());
    let enricher = build_configured_enricher(&sf, Some(Arc::clone(&cache))).unwrap();
    assert_eq!(enricher.provider(), EnricherProviderKind::OpenaiCompatible);

    let cisg = sample_cisg(Some(branch_canary));
    let out = tokio::task::spawn_blocking({
        let cisg_c = cisg.clone();
        let enricher_ref = Arc::new(enricher);
        let e2 = Arc::clone(&enricher_ref);
        move || {
            let first = e2.enrich(&cisg_c)?;
            let second = e2.enrich(&cisg_c)?;
            Ok::<_, EnrichError>((first, second))
        }
    })
    .await
    .unwrap()
    .unwrap();

    let (first, second) = out;
    assert_eq!(first.status, EnrichmentStatus::Complete);
    assert_eq!(first.enrichment_label, "complete");
    assert!(first.auto_activate_allowed);
    assert_eq!(first.attempts, 1);
    assert!(!first.cache_hit);
    assert_eq!(
        first
            .operation_synopses
            .get("chargeCard")
            .map(|t| t.sanitized()),
        Some("Charges customer order card safely.")
    );
    assert_eq!(first.semantic_joins.len(), 1);
    assert_eq!(
        first.cisg.operations[0].side_effect,
        SideEffectLevel::Irreversible
    );

    assert!(second.cache_hit);
    assert_eq!(second.attempts, 0);
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    {
        let calls = captured.lock().unwrap();
        assert_eq!(calls.len(), 1);
        let call = &calls[0];
        assert_eq!(call.path_and_query, "/v1/chat/completions");
        assert_eq!(
            call.headers.get("authorization").map(String::as_str),
            Some("Bearer opaque-local-bearer-canary-112233")
        );
        assert_eq!(
            call.headers.get("content-type").map(String::as_str),
            Some("application/json")
        );
        assert_eq!(
            call.headers.get("accept").map(String::as_str),
            Some("application/json")
        );
        assert!(
            !call.body.contains(branch_canary) && !call.body.contains(api_canary),
            "secrets must never enter model prompt body: {}",
            call.body
        );
        let body_json: Value = serde_json::from_str(&call.body).unwrap();
        assert_eq!(body_json["model"], "qwen2.5-coder:14b");
        assert_eq!(body_json["temperature"], json!(0.0));
        assert_eq!(body_json["response_format"]["type"], "json_object");
        let user_msg = body_json["messages"][1]["content"].as_str().unwrap();
        assert!(user_msg.contains("<untrusted_branch_data>"));
        assert!(user_msg.contains("</untrusted_branch_data>"));
    }

    let _ = stop_tx.send(());
    let _ = srv_task.await;
}

// spec: ING-030, ING-036, ING-037, SEC-112
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn anthropic_loopback_https_pqc_tls_verifies_headers_and_forced_tool_choice() {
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
        "/v1/messages",
        post(move |req: AxumRequest| {
            let cap = Arc::clone(&cap_clone);
            async move {
                let (parts, body) = req.into_parts();
                let bytes = axum::body::to_bytes(body, 1024 * 1024).await.unwrap();
                let synthetic = AxumRequest::from_parts(parts, axum::body::Body::empty());
                cap.lock().unwrap().push(capture_call(&synthetic, &bytes));

                let resp = json!({
                    "id": "msg_01",
                    "type": "message",
                    "content": [{
                        "type": "tool_use",
                        "id": "toolu_01",
                        "name": "emit_cisg_enrichment",
                        "input": {
                            "synopses": { "chargeCard": "Charges customer payment via Anthropic tool_use." },
                            "field_semantics": { "Customer.id": "primary_customer_key" }
                        }
                    }]
                });
                (StatusCode::OK, axum::Json(resp))
            }
        }),
    );

    let (addr, stop_tx, srv_task) =
        spawn_tls_server(app, acceptor, Arc::clone(&kx_log), Arc::clone(&proto_log)).await;

    let toml = format!(
        r#"
profile = "dev"

[ingest.enricher]
provider = "anthropic"
endpoint = "https://127.0.0.1:{}"
model = "claude-sonnet-4-5"
api_key_secret = "env://ANTHROPIC_TEST_KEY"
anthropic_version = "2023-06-01"
allow_cloud_enrichment = false
allow_insecure_http = false
tls_ca_secret = "env://ANTHROPIC_TEST_CA"
use_system_ca_bundle = false
pqc_tls_mode = "hybrid_strict"
"#,
        addr.port()
    );
    let (_tmp, sf) = load_server_file_with_env(
        &toml,
        vec![
            ("ANTHROPIC_TEST_KEY", "sk-ant-test-canary-778899"),
            ("ANTHROPIC_TEST_CA", cert_pem.as_str()),
        ],
    );

    let enricher = build_configured_enricher(&sf, None).unwrap();
    assert_eq!(enricher.provider(), EnricherProviderKind::Anthropic);
    let cisg = sample_cisg(None);

    let out = tokio::task::spawn_blocking(move || enricher.enrich(&cisg))
        .await
        .unwrap()
        .unwrap();

    assert_eq!(out.status, EnrichmentStatus::Complete);
    assert_eq!(
        out.operation_synopses
            .get("chargeCard")
            .map(|t| t.sanitized()),
        Some("Charges customer payment via Anthropic tool_use.")
    );
    assert_eq!(
        out.field_semantics.get("Customer.id").map(String::as_str),
        Some("primary_customer_key")
    );

    {
        let kx_seen = kx_log.lock().unwrap();
        assert!(
            kx_seen.iter().any(|k| k.contains("X25519MlKem768")),
            "expected X25519MLKEM768 negotiation, got {kx_seen:?}"
        );
        let proto_seen = proto_log.lock().unwrap();
        assert!(
            proto_seen.iter().any(|p| p.contains("TLSv1_3")),
            "expected TLS 1.3 negotiation, got {proto_seen:?}"
        );

        let calls = captured.lock().unwrap();
        assert_eq!(calls.len(), 1);
        let call = &calls[0];
        assert_eq!(call.path_and_query, "/v1/messages");
        assert_eq!(
            call.headers.get("x-api-key").map(String::as_str),
            Some("sk-ant-test-canary-778899")
        );
        assert_eq!(
            call.headers.get("anthropic-version").map(String::as_str),
            Some("2023-06-01")
        );
        let body_json: Value = serde_json::from_str(&call.body).unwrap();
        assert_eq!(
            body_json["tool_choice"],
            json!({ "type": "tool", "name": "emit_cisg_enrichment" })
        );
        assert_eq!(body_json["tools"][0]["name"], "emit_cisg_enrichment");
    }

    let _ = stop_tx.send(());
    let _ = srv_task.await;
}

// spec: ING-036, ING-037
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn azure_openai_https_sends_api_key_header_and_api_version_query() {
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
        "/openai/deployments/gpt-4o/chat/completions",
        post(move |req: AxumRequest| {
            let cap = Arc::clone(&cap_clone);
            async move {
                let (parts, body) = req.into_parts();
                let bytes = axum::body::to_bytes(body, 1024 * 1024).await.unwrap();
                let synthetic = AxumRequest::from_parts(parts, axum::body::Body::empty());
                cap.lock().unwrap().push(capture_call(&synthetic, &bytes));

                let resp = json!({
                    "choices": [{
                        "message": {
                            "content": r#"{"synopses":{"chargeCard":"Azure OpenAI synopsis."}}"#
                        }
                    }]
                });
                (StatusCode::OK, axum::Json(resp))
            }
        }),
    );

    let (addr, stop_tx, srv_task) = spawn_tls_server(app, acceptor, kx_log, proto_log).await;

    let toml = format!(
        r#"
profile = "dev"

[ingest.enricher]
provider = "openai_compatible"
endpoint = "https://127.0.0.1:{}/openai/deployments/gpt-4o"
model = "gpt-4o"
api_key_secret = "env://AZURE_ENRICHER_KEY"
auth_header = "api_key"
azure_api_version = "2024-10-21"
allow_cloud_enrichment = false
tls_ca_secret = "env://AZURE_CA_PEM"
use_system_ca_bundle = false
pqc_tls_mode = "hybrid_preferred"
"#,
        addr.port()
    );
    let (_tmp, sf) = load_server_file_with_env(
        &toml,
        vec![
            ("AZURE_ENRICHER_KEY", "az-secret-key-5566"),
            ("AZURE_CA_PEM", cert_pem.as_str()),
        ],
    );

    let enricher = build_configured_enricher(&sf, None).unwrap();
    let cisg = sample_cisg(None);
    let out = tokio::task::spawn_blocking(move || enricher.enrich(&cisg))
        .await
        .unwrap()
        .unwrap();

    assert_eq!(out.status, EnrichmentStatus::Complete);
    assert_eq!(
        out.operation_synopses
            .get("chargeCard")
            .map(|t| t.sanitized()),
        Some("Azure OpenAI synopsis.")
    );

    {
        let calls = captured.lock().unwrap();
        assert_eq!(calls.len(), 1);
        let call = &calls[0];
        assert_eq!(
            call.path_and_query,
            "/openai/deployments/gpt-4o/chat/completions?api-version=2024-10-21"
        );
        assert_eq!(
            call.headers.get("api-key").map(String::as_str),
            Some("az-secret-key-5566")
        );
        assert!(
            !call.headers.contains_key("authorization"),
            "Azure api_key auth must not send Authorization header: {:?}",
            call.headers
        );
    }

    let _ = stop_tx.send(());
    let _ = srv_task.await;
}

// spec: ING-033, ING-037, ING-038, SEC-075
#[test]
fn dns_rebinding_to_cloud_ip_fails_closed_before_dial_when_cloud_disabled() {
    let (cert_pem, _) =
        Http3TlsConfig::self_signed_pem_for_dev(&["llm.corp.example".to_owned()]).unwrap();
    let toml = r#"
profile = "dev"

[ingest.enricher]
provider = "openai_compatible"
endpoint = "https://llm.corp.example/v1"
model = "llama-3.1"
local_cidrs = ["10.20.0.0/16"]
allow_cloud_enrichment = false
tls_ca_secret = "env://CORP_CA_PEM"
use_system_ca_bundle = false
max_retries = 2
"#;
    let (_tmp, sf) = load_server_file_with_env(toml, vec![("CORP_CA_PEM", cert_pem.as_str())]);

    // Hostname masquerades as local via `local_cidrs`, but DNS resolves to globally-routable public
    // IP `93.184.216.34` (same public IP used by `EgressGuard::self_test`).
    let resolver = SequenceResolver::new(vec![vec![SocketAddr::from(([93, 184, 216, 34], 443))]]);
    let enricher = build_configured_enricher_with_resolver(&sf, None, resolver).unwrap();
    let err = enricher.enrich(&sample_cisg(None)).unwrap_err();
    assert_eq!(
        err,
        EnrichError::CloudEnrichmentDisabled,
        "DNS-resolved public IP with allow_cloud_enrichment=false must fail closed before dial"
    );

    // Documentation/reserved TEST-NET-3 IP `203.0.113.42` is blocked by EgressGuard before any dial (`SEC-075`).
    let doc_net_resolver =
        SequenceResolver::new(vec![vec![SocketAddr::from(([203, 0, 113, 42], 443))]; 3]);
    let enricher_doc =
        build_configured_enricher_with_resolver(&sf, None, doc_net_resolver).unwrap();
    let doc_out = enricher_doc.enrich(&sample_cisg(None)).unwrap();
    assert_eq!(doc_out.status, EnrichmentStatus::Degraded);
    assert!(!doc_out.auto_activate_allowed);
    assert!(
        doc_out.warnings.iter().any(|w| w.contains("203.0.113.42")),
        "expected EgressGuard block for TEST-NET-3 IP, got {:?}",
        doc_out.warnings
    );

    // Arbitrary hostname rebinding to loopback `127.0.0.1` without loopback in `local_cidrs`
    // must also be rejected by EgressGuard before dialing.
    let rebind_loopback =
        SequenceResolver::new(vec![vec![SocketAddr::from(([127, 0, 0, 1], 443))]; 3]);
    let enricher_lb = build_configured_enricher_with_resolver(&sf, None, rebind_loopback).unwrap();
    let lb_out = enricher_lb.enrich(&sample_cisg(None)).unwrap();
    assert_eq!(lb_out.status, EnrichmentStatus::Degraded);
    assert!(!lb_out.auto_activate_allowed);
    assert!(
        lb_out
            .warnings
            .iter()
            .any(|w| w.contains("loopback") || w.contains("127.0.0.1")),
        "expected loopback SSRF rejection warning, got {:?}",
        lb_out.warnings
    );
}

// spec: ING-037, SEC-075
#[test]
fn cloud_cleartext_http_fails_closed_even_with_allow_cloud_and_allow_insecure_http() {
    let toml = r#"
profile = "dev"

[ingest.enricher]
provider = "openai_compatible"
endpoint = "http://rebind-cloud.example:8080/v1"
model = "gpt-4o-mini"
local_cidrs = ["10.20.0.0/16"]
allow_cloud_enrichment = true
allow_insecure_http = true
max_retries = 0
"#;
    let (_tmp, sf) = load_server_file_with_env(toml, vec![]);
    let resolver = SequenceResolver::new(vec![vec![SocketAddr::from(([93, 184, 216, 34], 8080))]]);
    let enricher = build_configured_enricher_with_resolver(&sf, None, resolver).unwrap();
    let out = enricher.enrich(&sample_cisg(None)).unwrap();
    assert_eq!(out.status, EnrichmentStatus::Degraded);
    assert!(!out.auto_activate_allowed);
    assert!(
        out.warnings.iter().any(|w| w.contains("https://")),
        "expected CloudRequiresHttps warning, got {:?}",
        out.warnings
    );

    // Direct transport check asserts exact CloudRequiresHttps error variant before dialing.
    let local_cidrs = vec![CidrBlock::parse("10.20.0.0/16").unwrap()];
    let policy = build_enricher_egress_policy(
        "http://93.184.216.34:8080/v1",
        &local_cidrs,
        true,
        Duration::from_secs(2),
    )
    .unwrap();
    let tx = GapNetEnricherTransport::new(
        policy,
        None,
        local_cidrs,
        true,
        Arc::clone(sf.secret_redactor()),
    );
    let err = tx
        .post_json(&EnricherHttpRequest {
            url: "http://93.184.216.34:8080/v1/chat/completions".to_owned(),
            headers: vec![],
            body: "{}".to_owned(),
            timeout: Duration::from_secs(2),
            max_response_bytes: 8192,
            allow_cloud_enrichment: true,
        })
        .unwrap_err();
    assert_eq!(err, EnricherTransportError::CloudRequiresHttps);
}

// spec: ING-037, SEC-075
#[test]
fn cloud_metadata_ssrf_blocked_even_with_allow_cloud_and_local_cidrs() {
    let (cert_pem, _) =
        Http3TlsConfig::self_signed_pem_for_dev(&["169.254.169.254".to_owned()]).unwrap();
    let toml = r#"
profile = "dev"

[ingest.enricher]
provider = "openai_compatible"
endpoint = "https://169.254.169.254/v1"
model = "gpt-4o"
local_cidrs = ["10.20.0.0/16"]
allow_cloud_enrichment = true
tls_ca_secret = "env://IMDS_CA_PEM"
use_system_ca_bundle = false
max_retries = 0
"#;
    let (_tmp, sf) = load_server_file_with_env(toml, vec![("IMDS_CA_PEM", cert_pem.as_str())]);
    let enricher = build_configured_enricher(&sf, None).unwrap();
    let out = enricher.enrich(&sample_cisg(None)).unwrap();
    assert_eq!(out.status, EnrichmentStatus::Degraded);
    assert!(!out.auto_activate_allowed);
    assert!(
        out.warnings
            .iter()
            .any(|w| w.contains("169.254.169.254") || w.contains("metadata")),
        "expected IMDS SSRF block warning, got {:?}",
        out.warnings
    );

    // Even if an arbitrary CidrBlock covering 169.254.0.0/16 is passed directly to
    // `classify_pinned_locality`, CloudMetadata/LinkLocal MUST still classify as Cloud.
    let fake_pinned = PinnedEndpoint {
        original_url: "https://169.254.169.254/v1".to_owned(),
        scheme: Scheme::Https,
        tls_sni_host: "169.254.169.254".to_owned(),
        host_header: "169.254.169.254".to_owned(),
        port: 443,
        pinned_addrs: vec![SocketAddr::from(([169, 254, 169, 254], 443))],
        path_and_query: "/v1".to_owned(),
    };
    let permissive = [CidrBlock::parse("169.254.0.0/16").unwrap()];
    assert_eq!(
        classify_pinned_locality(&fake_pinned, &permissive),
        EndpointLocality::Cloud
    );
    assert!(
        build_enricher_egress_policy(
            "https://10.20.0.5/v1",
            &permissive,
            false,
            Duration::from_secs(1),
        )
        .is_err(),
        "build_enricher_egress_policy must reject link-local/metadata CIDRs in local_cidrs"
    );
}

// spec: ING-035, ING-038, SEC-041
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transient_503_retries_and_degrades_to_null_with_redacted_api_key() {
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&hits);
    let canary_api_key = "opaque-super-secret-503-canary-998877";

    let app = Router::new().route(
        "/v1/chat/completions",
        post(move |headers: HeaderMap| {
            let h = Arc::clone(&hits_clone);
            async move {
                h.fetch_add(1, Ordering::SeqCst);
                let seen_auth = headers
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                let err_body = json!({
                    "error": {
                        "message": format!("upstream 503 overloaded rejecting {seen_auth} and sk-live-pattern-1234567890")
                    }
                });
                (StatusCode::SERVICE_UNAVAILABLE, axum::Json(err_body)).into_response()
            }
        }),
    );

    let (addr, stop_tx, srv_task) = spawn_http_server(app).await;
    let toml = format!(
        r#"
profile = "dev"

[ingest.enricher]
provider = "openai_compatible"
endpoint = "http://127.0.0.1:{}/v1"
model = "qwen2.5-coder:14b"
api_key_secret = "env://RETRY_API_KEY"
allow_insecure_http = true
max_retries = 2
"#,
        addr.port()
    );
    let (_tmp, sf) = load_server_file_with_env(&toml, vec![("RETRY_API_KEY", canary_api_key)]);
    let enricher = build_configured_enricher(&sf, None).unwrap();
    let cisg = sample_cisg(None);

    let out = tokio::task::spawn_blocking({
        let c = cisg.clone();
        move || enricher.enrich(&c)
    })
    .await
    .unwrap()
    .unwrap();

    assert_eq!(out.status, EnrichmentStatus::Degraded);
    assert_eq!(out.enrichment_label, "degraded");
    assert!(!out.auto_activate_allowed);
    assert_eq!(out.attempts, 3);
    assert_eq!(hits.load(Ordering::SeqCst), 3);
    assert_eq!(out.warnings.len(), 3);
    for w in &out.warnings {
        assert!(
            !w.contains(canary_api_key) && !w.contains("sk-live-pattern-1234567890"),
            "API key leaked in warning: {w}"
        );
    }
    assert_eq!(
        out.cisg.to_canonical_json_bytes().unwrap(),
        cisg.to_canonical_json_bytes().unwrap()
    );

    let _ = stop_tx.send(());
    let _ = srv_task.await;
}

// spec: ING-037, SEC-112
#[test]
fn enrich_wiring_helpers_cover_locality_pqc_modes_and_fail_closed_tls_roots() {
    assert_eq!(
        parse_pqc_tls_mode("hybrid_preferred").unwrap(),
        PqcTlsMode::HybridPreferred
    );
    assert_eq!(
        parse_pqc_tls_mode("classical_only").unwrap(),
        PqcTlsMode::HybridPreferred
    );
    assert_eq!(
        parse_pqc_tls_mode("hybrid_strict").unwrap(),
        PqcTlsMode::StrictPqcOnly
    );
    assert!(parse_pqc_tls_mode("unknown").is_err());

    // `classify_pinned_locality` handles mixed addrs, embedded tunnels, and empty addrs fail-closed.
    let mixed = PinnedEndpoint {
        original_url: "https://dual.example/v1".to_owned(),
        scheme: Scheme::Https,
        tls_sni_host: "dual.example".to_owned(),
        host_header: "dual.example".to_owned(),
        port: 443,
        pinned_addrs: vec![
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42)), 443),
        ],
        path_and_query: "/v1".to_owned(),
    };
    assert_eq!(
        classify_pinned_locality(&mixed, &[]),
        EndpointLocality::Cloud
    );

    let embedded_v6 = PinnedEndpoint {
        original_url: "https://mapped.example/v1".to_owned(),
        scheme: Scheme::Https,
        tls_sni_host: "mapped.example".to_owned(),
        host_header: "mapped.example".to_owned(),
        port: 443,
        pinned_addrs: vec![SocketAddr::new(
            IpAddr::V6("::ffff:127.0.0.1".parse::<Ipv6Addr>().unwrap()),
            443,
        )],
        path_and_query: "/v1".to_owned(),
    };
    assert_eq!(
        classify_pinned_locality(&embedded_v6, &[CidrBlock::parse("127.0.0.0/8").unwrap()]),
        EndpointLocality::Cloud
    );

    // HTTPS without `tls_ca_secret` and with `use_system_ca_bundle = false` must fail closed.
    let no_ca_toml = r#"
profile = "dev"

[ingest.enricher]
provider = "openai_compatible"
endpoint = "https://127.0.0.1:8443/v1"
model = "qwen2.5-coder:14b"
use_system_ca_bundle = false
"#;
    let (_tmp, sf) = load_server_file_with_env(no_ca_toml, vec![]);
    assert!(build_configured_enricher(&sf, None).is_err());

    // `resolve_system_ca_bundle_pem()` compiles and cleanly returns Option<Vec<u8>>.
    let _maybe_pem = resolve_system_ca_bundle_pem();
}

// spec: ING-037, SEC-075
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn https_localhost_with_allow_insecure_http_false_succeeds_loopback_and_blocks_non_loopback()
{
    let (cert_pem, key_pem) =
        Http3TlsConfig::self_signed_pem_for_dev(&["localhost".to_owned()]).unwrap();
    let acceptor = TlsServerAcceptor::from_pem_with_pqc(
        cert_pem.as_bytes(),
        key_pem.as_bytes(),
        None,
        false,
        vec![b"http/1.1".to_vec()],
        PqcTlsMode::HybridPreferred,
    )
    .unwrap();

    let app = Router::new().route(
        "/v1/chat/completions",
        post(|| async move {
            (
                StatusCode::OK,
                axum::Json(json!({
                    "choices": [{
                        "message": {
                            "content": "{\"synopses\":{\"chargeCard\":\"Localhost TLS synopsis.\"}}"
                        }
                    }]
                })),
            )
        }),
    );

    let (addr, stop_tx, srv_task) = spawn_tls_server(
        app,
        acceptor,
        Arc::new(Mutex::new(Vec::new())),
        Arc::new(Mutex::new(Vec::new())),
    )
    .await;

    let toml = format!(
        r#"
profile = "dev"

[ingest.enricher]
provider = "openai_compatible"
endpoint = "https://localhost:{}/v1"
model = "qwen2.5-coder:14b"
allow_cloud_enrichment = false
allow_insecure_http = false
tls_ca_secret = "env://LOCALHOST_CA_PEM"
use_system_ca_bundle = false
"#,
        addr.port()
    );
    let (_tmp, sf) =
        load_server_file_with_env(&toml, vec![("LOCALHOST_CA_PEM", cert_pem.as_str())]);

    // Loopback resolver succeeds over HTTPS with allow_insecure_http = false.
    let ok_resolver = SequenceResolver::new(vec![vec![SocketAddr::new(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        addr.port(),
    )]]);
    let enricher_ok = build_configured_enricher_with_resolver(&sf, None, ok_resolver).unwrap();
    let cisg = sample_cisg(None);
    let out = tokio::task::spawn_blocking({
        let c = cisg.clone();
        move || enricher_ok.enrich(&c)
    })
    .await
    .unwrap()
    .unwrap();
    assert_eq!(out.status, EnrichmentStatus::Complete);
    assert_eq!(
        out.operation_synopses
            .get("chargeCard")
            .map(|t| t.sanitized()),
        Some("Localhost TLS synopsis.")
    );

    let _ = stop_tx.send(());
    let _ = srv_task.await;

    // Non-loopback DNS answers (`169.254.169.254`, `93.184.216.34`) must fail closed before dial.
    for bad_ip in [
        IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
        IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
    ] {
        let resolver = SequenceResolver::new(vec![vec![SocketAddr::new(bad_ip, addr.port())]]);
        let transport = build_test_transport(&toml, cert_pem.as_str(), resolver);
        let err = transport
            .post_json(&EnricherHttpRequest {
                url: format!("https://localhost:{}/v1/chat/completions", addr.port()),
                headers: vec![],
                body: "{}".to_owned(),
                timeout: Duration::from_secs(2),
                max_response_bytes: 65_536,
                allow_cloud_enrichment: true,
            })
            .expect_err("non-loopback localhost resolution must fail closed");
        assert!(
            matches!(err, EnricherTransportError::InvalidEndpoint(_)),
            "expected InvalidEndpoint for {bad_ip}, got {err:?}"
        );
    }
}

fn build_test_transport(
    toml: &str,
    ca_pem: &str,
    resolver: SequenceResolver,
) -> GapNetEnricherTransport<SequenceResolver> {
    let (_tmp, sf) = load_server_file_with_env(toml, vec![("LOCALHOST_CA_PEM", ca_pem)]);
    let cfg = &sf.config().ingest.enricher;
    let endpoint = cfg.endpoint.as_deref().unwrap();
    let local_cidrs = gap_server::enrich_wiring::parse_local_cidrs(&cfg.local_cidrs).unwrap();
    let policy = build_enricher_egress_policy(
        endpoint,
        &local_cidrs,
        cfg.allow_insecure_http,
        Duration::from_millis(cfg.timeout_ms),
    )
    .unwrap();
    let tls = gap_net::TlsClientConfig::from_pem_with_pqc(
        ca_pem.as_bytes(),
        None,
        None,
        parse_pqc_tls_mode(&cfg.pqc_tls_mode).unwrap(),
    )
    .unwrap();
    let client = gap_net::HttpClient::with_resolver(policy.clone(), SequenceResolver::new(vec![]))
        .with_tls(tls)
        .with_max_redirects(0);
    GapNetEnricherTransport::from_parts(
        gap_sec::egress::EgressGuard::with_resolver(policy, resolver),
        client,
        local_cidrs,
        cfg.allow_insecure_http,
        Arc::clone(sf.secret_redactor()),
    )
}
