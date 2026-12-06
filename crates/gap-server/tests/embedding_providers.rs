//! End-to-end integration tests for universal `[embeddings]` providers over `gap-net` +
//! `EgressGuard` (`WP-M13-04`, `RTE-007`, `RTE-008`, `RTE-009`, `ING-039`, `SEC-041`, `SEC-075`,
//! `SEC-112`, `INV-15`, `INV-17`).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::Bytes;
use axum::extract::Request as AxumRequest;
use axum::http::header::CONTENT_TYPE;
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::IntoResponse;
use axum::routing::post;
use gap_core::config::{BranchProtocol, BranchSpec};
use gap_core::context::{Budget, Principal, PrincipalKind, RequestContext, TraceCtx};
use gap_core::ids::{BranchUid, TenantId};
use gap_core::snapshot::Snapshot;
use gap_core::traits::BoxFuture;
use gap_models::{
    EmbeddingHttpRequest, EmbeddingHttpTransport, EmbeddingTransportError, EndpointLocality,
    SafeTensorDtype, build_synthetic_bert_safetensors,
};
use gap_net::{PqcTlsMode, TlsClientConfig, TlsServerAcceptor};
use gap_ngc_openapi::{
    AuthConfig, OpenApiConfig, OpenApiConnector, StaticCredentialSource, Upstream, UpstreamError,
    UpstreamRequest, UpstreamResponse,
};
use gap_ql::EmptyPersistedStore;
use gap_route::{
    BaselineRouter, DISCOVERY_DEGRADED_WARNING, DiscoveryConfig, RouteDiscoveryService,
    SearchRequest,
};
use gap_sec::egress::{CidrBlock, EgressGuard, PinnedEndpoint, Scheme, SequenceResolver};
use gap_sec::vault::Redactor;
use gap_server::assemble::{
    AssembleError, BranchBuildError, BranchFactory, BranchRuntime, ServerFile, assemble,
    assemble_with_embedders_and_persisted_store, wrap_connector,
};
use gap_server::embed_wiring::{
    EmbedWiringError, GapNetEmbeddingTransport, build_configured_embedders,
    build_configured_embedders_with_resolver, build_embedding_egress_policy,
    classify_pinned_locality, precompute_snapshot_embeddings,
};
use gap_transport::Http3TlsConfig;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder;
use hyper_util::service::TowerToHyperService;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::oneshot;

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

/// Deterministic normalized vector seeded by input text so cosine similarities are well-defined.
fn deterministic_vec(text: &str, dim: usize) -> Vec<f32> {
    let mut v = Vec::with_capacity(dim);
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in text.as_bytes() {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    for i in 0..dim {
        let mix = hash.wrapping_add((i as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15));
        let norm = ((mix % 2001) as f32 / 1000.0) - 1.0;
        v.push(if norm.abs() < 0.01 { 0.25 } else { norm });
    }
    let l2 = v.iter().map(|x| x * x).sum::<f32>().sqrt();
    if l2 > 0.0 {
        for x in &mut v {
            *x /= l2;
        }
    }
    v
}

#[derive(Debug, Clone, Default)]
struct FakeShopUpstream;

impl Upstream for FakeShopUpstream {
    async fn send(&self, _request: UpstreamRequest) -> Result<UpstreamResponse, UpstreamError> {
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        Ok(UpstreamResponse {
            status: StatusCode::OK,
            headers,
            body: br#"[]"#.to_vec(),
        })
    }
}

#[derive(Debug, Default)]
struct FakeOpenApiBranchFactory;

impl BranchFactory for FakeOpenApiBranchFactory {
    fn build_branch<'a>(
        &'a self,
        server_file: &'a ServerFile,
        _branch_index: usize,
        branch: &'a BranchSpec,
        _uid: BranchUid,
    ) -> BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
        Box::pin(async move {
            if branch.protocol != BranchProtocol::Openapi {
                return Err(BranchBuildError::ConnectorInit {
                    branch_id: branch.id.clone(),
                    reason: "only openapi supported by FakeOpenApiBranchFactory".to_owned(),
                });
            }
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
            let connector =
                OpenApiConnector::from_document_bytes(doc_bytes, cfg, &creds, FakeShopUpstream)
                    .map_err(|err| BranchBuildError::ConnectorInit {
                        branch_id: branch.id.clone(),
                        reason: err.to_string(),
                    })?;
            wrap_connector(&branch.id, connector).await
        })
    }
}

fn prepare_shop_workspace(
    embeddings_toml: &str,
    profile: &str,
    env: Vec<(&str, &str)>,
) -> (TempDir, ServerFile) {
    let tmp = TempDir::new().unwrap();
    let skeleton = repo_root().join("examples/walking-skeleton");
    fs::copy(
        skeleton.join("shop.openapi.json"),
        tmp.path().join("shop.openapi.json"),
    )
    .unwrap();
    let toml_body = format!(
        r#"
profile = "{profile}"

[[branches]]
id = "shop"
protocol = "openapi"
[branches.openapi]
spec = "shop.openapi.json"
base_url = "http://127.0.0.1:9101"
allow_insecure_upstream = true

{embeddings_toml}
"#
    );
    let cfg_path = tmp.path().join("gap.toml");
    fs::write(&cfg_path, toml_body).unwrap();
    let sf = ServerFile::load_with_env(&cfg_path, env).unwrap();
    (tmp, sf)
}

fn make_ctx(snapshot: Arc<Snapshot>) -> RequestContext {
    let tenant = TenantId::default_tenant();
    RequestContext::try_new(
        BranchUid::new_v7().as_uuid(),
        tenant.clone(),
        Principal::new("agent-embed-test", PrincipalKind::Agent, tenant),
        Instant::now() + Duration::from_secs(30),
        Budget::new(10_000),
        TraceCtx::generate_root(false),
        0,
        None,
        snapshot,
    )
    .expect("valid RequestContext")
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
                    let Ok((tcp, _)) = accepted else { break; };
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

// spec: RTE-007, RTE-008, ING-039
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn in_process_synthetic_bert_safetensors_and_builtin_bge_end_to_end_discovery() {
    // 1. Synthetic SafeTensors BERT model + WordPiece tokenizer.json end-to-end assemble & discovery.
    let fixture = build_synthetic_bert_safetensors(16, 1, 2, SafeTensorDtype::F32).unwrap();
    let tmp = TempDir::new().unwrap();
    let skeleton = repo_root().join("examples/walking-skeleton");
    fs::copy(
        skeleton.join("shop.openapi.json"),
        tmp.path().join("shop.openapi.json"),
    )
    .unwrap();
    fs::write(tmp.path().join("model.safetensors"), &fixture.weights_bytes).unwrap();
    fs::write(tmp.path().join("tokenizer.json"), &fixture.tokenizer_json).unwrap();
    let cfg_path = tmp.path().join("gap.toml");
    fs::write(
        &cfg_path,
        r#"
profile = "dev"

[[branches]]
id = "shop"
protocol = "openapi"
[branches.openapi]
spec = "shop.openapi.json"
base_url = "http://127.0.0.1:9101"
allow_insecure_upstream = true

[embeddings]
provider = "in_process"
model = "custom-tiny-bert"
dimension = 16
weights_path = "model.safetensors"
tokenizer_path = "tokenizer.json"
"#,
    )
    .unwrap();

    let sf = ServerFile::load(&cfg_path).unwrap();
    let assembled = assemble(&sf, &FakeOpenApiBranchFactory).await.unwrap();
    let pinned = assembled.snapshot_handle.pin();
    assert_eq!(
        pinned.index.embedding_model_id(),
        Some("custom-tiny-bert@16"),
        "SafeTensors BERT embedder must pin canonical `<model>@<dim>` into snapshot index"
    );

    let ctx = make_ctx(Arc::clone(&pinned));
    let search_resp = assembled
        .discovery
        .discovery
        .search(
            &ctx,
            SearchRequest {
                query: "list customer orders".to_owned(),
                first: 5,
                ..SearchRequest::default()
            },
        )
        .await
        .unwrap();
    assert!(!search_resp.hits.is_empty());
    assert!(
        search_resp.warnings.is_empty(),
        "healthy in-process SafeTensors discovery must emit no warnings, got {:?}",
        search_resp.warnings
    );

    // 2. Built-in zero-file deterministic `bge-small-en-v1.5` mode + `RTE-020` sanitization.
    let (_tmp_bge, sf_bge) = prepare_shop_workspace(
        r#"
[embeddings]
provider = "in_process"
model = "bge-small-en-v1.5"
"#,
        "dev",
        vec![],
    );
    let assembled_bge = assemble(&sf_bge, &FakeOpenApiBranchFactory).await.unwrap();
    let pinned_bge = assembled_bge.snapshot_handle.pin();
    assert_eq!(
        pinned_bge.index.embedding_model_id(),
        Some("bge-small-en-v1.5@384")
    );
    let ctx_bge = make_ctx(Arc::clone(&pinned_bge));
    let resp_bge = assembled_bge
        .discovery
        .discovery
        .search(
            &ctx_bge,
            SearchRequest {
                query: "get customer by id".to_owned(),
                first: 5,
                ..SearchRequest::default()
            },
        )
        .await
        .unwrap();
    assert!(!resp_bge.hits.is_empty());
    assert!(resp_bge.warnings.is_empty());

    // Verify `SanitizingEmbedder` strips special control/tokenizer injection markers (`RTE-020`).
    let embedders = build_configured_embedders(&sf_bge).unwrap();
    let batch = embedders.batch.unwrap();
    let clean_vec = batch.embed(&["list customer orders"]).await.unwrap();
    let dirty_vec = batch
        .embed(&["[MASK] list <|im_start|> customer\u{200B} orders <|endoftext|>"])
        .await
        .unwrap();
    assert_eq!(clean_vec[0].len(), 384);
    assert_eq!(
        clean_vec, dirty_vec,
        "RTE-020 sanitization must neutralize special token & zero-width markers before encoding"
    );
}

// spec: RTE-007, RTE-008, ING-039, SEC-112
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn openai_compatible_loopback_http_and_strict_pqc_tls_with_matryoshka_truncation() {
    // Part A: Loopback HTTP + Bearer auth + Matryoshka truncation + discovery query cache.
    let captured: Arc<Mutex<Vec<CapturedHttpCall>>> = Arc::new(Mutex::new(Vec::new()));
    let cap_c = Arc::clone(&captured);
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_c = Arc::clone(&hits);

    let app = Router::new().route(
        "/v1/embeddings",
        post(move |req: AxumRequest| {
            let cap = Arc::clone(&cap_c);
            let h = Arc::clone(&hits_c);
            async move {
                let (parts, body) = req.into_parts();
                let bytes = axum::body::to_bytes(body, 1024 * 1024).await.unwrap();
                let synthetic = AxumRequest::from_parts(parts, axum::body::Body::empty());
                cap.lock().unwrap().push(capture_call(&synthetic, &bytes));
                h.fetch_add(1, Ordering::SeqCst);

                let body_json: Value = serde_json::from_slice(&bytes).unwrap();
                let inputs = body_json["input"].as_array().unwrap();
                let dim = body_json["dimensions"].as_u64().unwrap_or(1536) as usize;
                let data: Vec<Value> = inputs
                    .iter()
                    .enumerate()
                    .map(|(idx, val)| {
                        let s = val.as_str().unwrap_or("");
                        // Return full unnormalized 1536-dim vectors to verify local Matryoshka slice+L2!
                        let mut raw = deterministic_vec(s, dim.max(1536));
                        for x in &mut raw {
                            *x *= 3.0;
                        }
                        json!({ "index": idx, "embedding": raw })
                    })
                    .collect();
                (StatusCode::OK, axum::Json(json!({ "data": data })))
            }
        }),
    );

    let (addr, stop_tx, srv_task) = spawn_http_server(app).await;
    let canary_key = "sk-openai-local-canary-445566";
    let (_tmp, sf) = prepare_shop_workspace(
        &format!(
            r#"
[embeddings]
provider = "openai_compatible"
endpoint = "http://127.0.0.1:{}/v1"
model = "text-embedding-3-small"
truncate_dimensions = 256
api_key_secret = "env://OPENAI_EMBED_KEY"
batch_size = 2
"#,
            addr.port()
        ),
        "dev",
        vec![("OPENAI_EMBED_KEY", canary_key)],
    );

    let assembled = assemble(&sf, &FakeOpenApiBranchFactory).await.unwrap();
    let pinned = assembled.snapshot_handle.pin();
    assert_eq!(
        pinned.index.embedding_model_id(),
        Some("text-embedding-3-small@256")
    );
    let hits_after_assemble = hits.load(Ordering::SeqCst);
    assert!(hits_after_assemble >= 1);

    let ctx = make_ctx(Arc::clone(&pinned));
    let q = SearchRequest {
        query: "find customer order total".to_owned(),
        first: 5,
        ..SearchRequest::default()
    };
    let r1 = assembled
        .discovery
        .discovery
        .search(&ctx, q.clone())
        .await
        .unwrap();
    assert!(!r1.hits.is_empty());
    assert!(r1.warnings.is_empty());
    let hits_after_first_query = hits.load(Ordering::SeqCst);
    assert_eq!(hits_after_first_query, hits_after_assemble + 1);

    // Repeating the identical query hits `CachedResilientEmbedder` with zero extra network calls.
    let r2 = assembled.discovery.discovery.search(&ctx, q).await.unwrap();
    assert_eq!(r2.hits.len(), r1.hits.len());
    assert_eq!(hits.load(Ordering::SeqCst), hits_after_first_query);

    {
        let calls = captured.lock().unwrap();
        assert!(calls.len() >= 2);
        for call in calls.iter() {
            assert_eq!(call.path_and_query, "/v1/embeddings");
            assert_eq!(
                call.headers.get("authorization").map(String::as_str),
                Some("Bearer sk-openai-local-canary-445566")
            );
            let parsed: Value = serde_json::from_str(&call.body).unwrap();
            assert_eq!(parsed["model"], "text-embedding-3-small");
            assert_eq!(parsed["dimensions"], 256);
        }
    }

    let _ = stop_tx.send(());
    let _ = srv_task.await;

    // Part B: Strict PQC TLS 1.3 (`X25519MLKEM768`) + Azure `api-key` + `?api-version=` + truncation.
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

    let tls_captured: Arc<Mutex<Vec<CapturedHttpCall>>> = Arc::new(Mutex::new(Vec::new()));
    let tls_cap_c = Arc::clone(&tls_captured);
    let kx_log = Arc::new(Mutex::new(Vec::new()));
    let proto_log = Arc::new(Mutex::new(Vec::new()));

    let tls_app = Router::new().route(
        "/openai/deployments/emb-3/embeddings",
        post(move |req: AxumRequest| {
            let cap = Arc::clone(&tls_cap_c);
            async move {
                let (parts, body) = req.into_parts();
                let bytes = axum::body::to_bytes(body, 1024 * 1024).await.unwrap();
                let synthetic = AxumRequest::from_parts(parts, axum::body::Body::empty());
                cap.lock().unwrap().push(capture_call(&synthetic, &bytes));
                let body_json: Value = serde_json::from_slice(&bytes).unwrap();
                let inputs = body_json["input"].as_array().unwrap();
                let data: Vec<Value> = inputs
                    .iter()
                    .enumerate()
                    .map(|(idx, val)| {
                        let s = val.as_str().unwrap_or("");
                        json!({ "index": idx, "embedding": deterministic_vec(s, 1536) })
                    })
                    .collect();
                (StatusCode::OK, axum::Json(json!({ "data": data })))
            }
        }),
    );

    let (tls_addr, tls_stop, tls_task) = spawn_tls_server(
        tls_app,
        acceptor,
        Arc::clone(&kx_log),
        Arc::clone(&proto_log),
    )
    .await;

    let tmp_tls = TempDir::new().unwrap();
    let ca_path = tmp_tls.path().join("ca.pem");
    fs::write(&ca_path, cert_pem.as_bytes()).unwrap();
    let cfg_path = tmp_tls.path().join("gap.toml");
    fs::write(
        &cfg_path,
        format!(
            r#"
profile = "dev"

[embeddings]
provider = "openai_compatible"
endpoint = "https://127.0.0.1:{}/openai/deployments/emb-3"
model = "text-embedding-3-small"
truncate_dimensions = 128
api_key_secret = "env://AZURE_EMBED_KEY"
auth_header = "api_key"
api_version = "2024-06-01"
ca_cert_path = "ca.pem"
pqc_tls_mode = "strict_pqc_only"
"#,
            tls_addr.port()
        ),
    )
    .unwrap();
    let sf_tls =
        ServerFile::load_with_env(&cfg_path, vec![("AZURE_EMBED_KEY", "az-embed-canary-7788")])
            .unwrap();
    let configured = build_configured_embedders(&sf_tls).unwrap();
    let batch = configured.batch.unwrap();
    assert_eq!(batch.model_id(), "text-embedding-3-small@128");
    assert_eq!(batch.dimension(), 128);

    let vecs = batch.embed(&["hello pqc matryoshka"]).await.unwrap();
    assert_eq!(vecs.len(), 1);
    assert_eq!(vecs[0].len(), 128);
    let norm = vecs[0].iter().map(|x| x * x).sum::<f32>().sqrt();
    assert!(
        (norm - 1.0).abs() < 1e-4,
        "Matryoshka truncated vector must be L2-normalized, got norm={norm}"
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
        let calls = tls_captured.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(
            calls[0].path_and_query,
            "/openai/deployments/emb-3/embeddings?api-version=2024-06-01"
        );
        assert_eq!(
            calls[0].headers.get("api-key").map(String::as_str),
            Some("az-embed-canary-7788")
        );
        assert!(!calls[0].headers.contains_key("authorization"));
    }

    let _ = tls_stop.send(());
    let _ = tls_task.await;
}

// spec: RTE-007, RTE-008, ING-039
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ollama_gemini_and_cohere_loopback_dialects_send_asymmetric_payloads() {
    let ollama_calls: Arc<Mutex<Vec<CapturedHttpCall>>> = Arc::new(Mutex::new(Vec::new()));
    let gemini_calls: Arc<Mutex<Vec<CapturedHttpCall>>> = Arc::new(Mutex::new(Vec::new()));
    let cohere_calls: Arc<Mutex<Vec<CapturedHttpCall>>> = Arc::new(Mutex::new(Vec::new()));

    let oc = Arc::clone(&ollama_calls);
    let gc = Arc::clone(&gemini_calls);
    let cc = Arc::clone(&cohere_calls);

    let app = Router::new()
        .route(
            "/api/embed",
            post(move |req: AxumRequest| {
                let cap = Arc::clone(&oc);
                async move {
                    let (parts, body) = req.into_parts();
                    let bytes = axum::body::to_bytes(body, 1024 * 1024).await.unwrap();
                    let synthetic = AxumRequest::from_parts(parts, axum::body::Body::empty());
                    cap.lock().unwrap().push(capture_call(&synthetic, &bytes));
                    let v: Value = serde_json::from_slice(&bytes).unwrap();
                    let inputs = v["input"].as_array().unwrap();
                    let embeddings: Vec<Vec<f32>> = inputs
                        .iter()
                        .map(|x| deterministic_vec(x.as_str().unwrap_or(""), 768))
                        .collect();
                    (
                        StatusCode::OK,
                        axum::Json(
                            json!({ "model": "nomic-embed-text", "embeddings": embeddings }),
                        ),
                    )
                }
            }),
        )
        .route(
            "/v1beta/models/text-embedding-004:batchEmbedContents",
            post(move |req: AxumRequest| {
                let cap = Arc::clone(&gc);
                async move {
                    let (parts, body) = req.into_parts();
                    let bytes = axum::body::to_bytes(body, 1024 * 1024).await.unwrap();
                    let synthetic = AxumRequest::from_parts(parts, axum::body::Body::empty());
                    cap.lock().unwrap().push(capture_call(&synthetic, &bytes));
                    let v: Value = serde_json::from_slice(&bytes).unwrap();
                    let reqs = v["requests"].as_array().unwrap();
                    let embeddings: Vec<Value> = reqs
                        .iter()
                        .map(|r| {
                            let text = r["content"]["parts"][0]["text"].as_str().unwrap_or("");
                            json!({ "values": deterministic_vec(text, 768) })
                        })
                        .collect();
                    (
                        StatusCode::OK,
                        axum::Json(json!({ "embeddings": embeddings })),
                    )
                }
            }),
        )
        .route(
            "/v2/embed",
            post(move |req: AxumRequest| {
                let cap = Arc::clone(&cc);
                async move {
                    let (parts, body) = req.into_parts();
                    let bytes = axum::body::to_bytes(body, 1024 * 1024).await.unwrap();
                    let synthetic = AxumRequest::from_parts(parts, axum::body::Body::empty());
                    cap.lock().unwrap().push(capture_call(&synthetic, &bytes));
                    let v: Value = serde_json::from_slice(&bytes).unwrap();
                    let texts = v["texts"].as_array().unwrap();
                    let floats: Vec<Vec<f32>> = texts
                        .iter()
                        .map(|x| deterministic_vec(x.as_str().unwrap_or(""), 1024))
                        .collect();
                    (
                        StatusCode::OK,
                        axum::Json(json!({ "embeddings": { "float": floats } })),
                    )
                }
            }),
        );

    let (addr, stop_tx, srv_task) = spawn_http_server(app).await;

    // 1. Ollama `/api/embed` with `nomic-embed-text` asymmetric prefixes.
    let (_t1, sf_ollama) = prepare_shop_workspace(
        &format!(
            r#"
[embeddings]
provider = "ollama"
endpoint = "http://127.0.0.1:{}/api/embed"
model = "nomic-embed-text"
"#,
            addr.port()
        ),
        "dev",
        vec![],
    );
    let asm_ollama = assemble(&sf_ollama, &FakeOpenApiBranchFactory)
        .await
        .unwrap();
    let pin_ollama = asm_ollama.snapshot_handle.pin();
    assert_eq!(
        pin_ollama.index.embedding_model_id(),
        Some("nomic-embed-text@768")
    );
    let r_ollama = asm_ollama
        .discovery
        .discovery
        .search(
            &make_ctx(Arc::clone(&pin_ollama)),
            SearchRequest {
                query: "customer orders".to_owned(),
                first: 5,
                ..SearchRequest::default()
            },
        )
        .await
        .unwrap();
    assert!(!r_ollama.hits.is_empty());
    assert!(r_ollama.warnings.is_empty());
    {
        let calls = ollama_calls.lock().unwrap();
        assert_eq!(calls.len(), 2);
        let doc_json: Value = serde_json::from_str(&calls[0].body).unwrap();
        let qry_json: Value = serde_json::from_str(&calls[1].body).unwrap();
        assert!(
            doc_json["input"][0]
                .as_str()
                .unwrap()
                .starts_with("search_document: "),
            "Ollama doc batch must apply nomic passage prefix: {}",
            calls[0].body
        );
        assert!(
            qry_json["input"][0]
                .as_str()
                .unwrap()
                .starts_with("search_query: "),
            "Ollama discovery query must apply nomic query prefix: {}",
            calls[1].body
        );
    }

    // 2. Gemini `:batchEmbedContents` with `x-goog-api-key` and `RETRIEVAL_DOCUMENT` vs `RETRIEVAL_QUERY`.
    let (_t2, sf_gemini) = prepare_shop_workspace(
        &format!(
            r#"
[embeddings]
provider = "gemini"
endpoint = "http://127.0.0.1:{}/v1beta"
model = "text-embedding-004"
api_key_secret = "env://GEMINI_EMBED_KEY"
"#,
            addr.port()
        ),
        "dev",
        vec![("GEMINI_EMBED_KEY", "AIza-gemini-canary-332211")],
    );
    let asm_gemini = assemble(&sf_gemini, &FakeOpenApiBranchFactory)
        .await
        .unwrap();
    let pin_gemini = asm_gemini.snapshot_handle.pin();
    assert_eq!(
        pin_gemini.index.embedding_model_id(),
        Some("text-embedding-004@768")
    );
    let r_gemini = asm_gemini
        .discovery
        .discovery
        .search(
            &make_ctx(Arc::clone(&pin_gemini)),
            SearchRequest {
                query: "customer orders".to_owned(),
                first: 5,
                ..SearchRequest::default()
            },
        )
        .await
        .unwrap();
    assert!(!r_gemini.hits.is_empty());
    assert!(r_gemini.warnings.is_empty());
    {
        let calls = gemini_calls.lock().unwrap();
        assert_eq!(calls.len(), 2);
        for c in calls.iter() {
            assert_eq!(
                c.path_and_query,
                "/v1beta/models/text-embedding-004:batchEmbedContents"
            );
            assert!(
                !c.path_and_query.contains("key="),
                "Gemini API key must never be sent in URL query string"
            );
            assert_eq!(
                c.headers.get("x-goog-api-key").map(String::as_str),
                Some("AIza-gemini-canary-332211")
            );
        }
        let doc_json: Value = serde_json::from_str(&calls[0].body).unwrap();
        let qry_json: Value = serde_json::from_str(&calls[1].body).unwrap();
        assert_eq!(doc_json["requests"][0]["taskType"], "RETRIEVAL_DOCUMENT");
        assert_eq!(qry_json["requests"][0]["taskType"], "RETRIEVAL_QUERY");
    }

    // 3. Cohere `/v2/embed` with `Bearer` auth and `search_document` vs `search_query`.
    let (_t3, sf_cohere) = prepare_shop_workspace(
        &format!(
            r#"
[embeddings]
provider = "cohere"
endpoint = "http://127.0.0.1:{}/v2"
model = "embed-english-v3.0"
api_key_secret = "env://COHERE_EMBED_KEY"
"#,
            addr.port()
        ),
        "dev",
        vec![("COHERE_EMBED_KEY", "cohere-canary-998877")],
    );
    let asm_cohere = assemble(&sf_cohere, &FakeOpenApiBranchFactory)
        .await
        .unwrap();
    let pin_cohere = asm_cohere.snapshot_handle.pin();
    assert_eq!(
        pin_cohere.index.embedding_model_id(),
        Some("embed-english-v3.0@1024")
    );
    let r_cohere = asm_cohere
        .discovery
        .discovery
        .search(
            &make_ctx(Arc::clone(&pin_cohere)),
            SearchRequest {
                query: "customer orders".to_owned(),
                first: 5,
                ..SearchRequest::default()
            },
        )
        .await
        .unwrap();
    assert!(!r_cohere.hits.is_empty());
    assert!(r_cohere.warnings.is_empty());
    {
        let calls = cohere_calls.lock().unwrap();
        assert_eq!(calls.len(), 2);
        for c in calls.iter() {
            assert_eq!(c.path_and_query, "/v2/embed");
            assert_eq!(
                c.headers.get("authorization").map(String::as_str),
                Some("Bearer cohere-canary-998877")
            );
        }
        let doc_json: Value = serde_json::from_str(&calls[0].body).unwrap();
        let qry_json: Value = serde_json::from_str(&calls[1].body).unwrap();
        assert_eq!(doc_json["input_type"], "search_document");
        assert_eq!(qry_json["input_type"], "search_query");
        assert_eq!(doc_json["embedding_types"], json!(["float"]));
    }

    let _ = stop_tx.send(());
    let _ = srv_task.await;
}

// spec: ING-039, SEC-041, SEC-075, INV-15
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cloud_opt_in_ssrf_and_secret_redaction_fail_closed() {
    // 1. Static cloud endpoint fails closed when `allow_cloud_embeddings = false`.
    let (_t1, sf_static_cloud) = prepare_shop_workspace(
        r#"
[embeddings]
provider = "openai_compatible"
endpoint = "https://api.openai.com/v1"
model = "text-embedding-3-small"
allow_cloud_embeddings = false
"#,
        "dev",
        vec![],
    );
    assert!(matches!(
        build_configured_embedders(&sf_static_cloud).unwrap_err(),
        EmbedWiringError::PolicyBlocked(_)
    ));
    assert!(matches!(
        assemble(&sf_static_cloud, &FakeOpenApiBranchFactory)
            .await
            .unwrap_err(),
        AssembleError::Config(_)
    ));

    // 2. DNS rebinding to public IP (`93.184.216.34`) with `local_cidrs` + `allow_cloud_embeddings = false`
    //    must fail closed BEFORE dial AND abort `assemble_with_embedders_and_persisted_store`.
    let (cert_pem, _) =
        Http3TlsConfig::self_signed_pem_for_dev(&["embed.corp.example".to_owned()]).unwrap();
    let tmp_rebind = TempDir::new().unwrap();
    let skeleton = repo_root().join("examples/walking-skeleton");
    fs::copy(
        skeleton.join("shop.openapi.json"),
        tmp_rebind.path().join("shop.openapi.json"),
    )
    .unwrap();
    fs::write(tmp_rebind.path().join("corp-ca.pem"), cert_pem.as_bytes()).unwrap();
    let rebind_cfg = tmp_rebind.path().join("gap.toml");
    fs::write(
        &rebind_cfg,
        r#"
profile = "dev"

[[branches]]
id = "shop"
protocol = "openapi"
[branches.openapi]
spec = "shop.openapi.json"
base_url = "http://127.0.0.1:9101"
allow_insecure_upstream = true

[embeddings]
provider = "openai_compatible"
endpoint = "https://embed.corp.example/v1"
model = "text-embedding-3-small"
local_cidrs = ["10.20.0.0/16"]
allow_cloud_embeddings = false
ca_cert_path = "corp-ca.pem"
"#,
    )
    .unwrap();
    let sf_rebind = ServerFile::load(&rebind_cfg).unwrap();
    let pub_resolver =
        SequenceResolver::new(vec![vec![SocketAddr::from(([93, 184, 216, 34], 443))]; 4]);
    let embedders_rebind =
        build_configured_embedders_with_resolver(&sf_rebind, pub_resolver).unwrap();
    let asm_err = assemble_with_embedders_and_persisted_store(
        &sf_rebind,
        &FakeOpenApiBranchFactory,
        Arc::new(EmptyPersistedStore),
        embedders_rebind,
    )
    .await
    .unwrap_err();
    assert!(
        matches!(asm_err, AssembleError::Config(_)),
        "DNS-rebound public IP with allow_cloud_embeddings=false must fail closed in assemble, got {asm_err:?}"
    );

    // 3. Direct transport checks: CloudRequiresHttps, localhost non-loopback block, IMDS & embedded IPv6.
    let local_cidrs = vec![CidrBlock::parse("10.20.0.0/16").unwrap()];
    let http_cloud_policy = build_embedding_egress_policy(
        "http://93.184.216.34:8080/v1",
        &local_cidrs,
        true,
        Duration::from_secs(2),
    )
    .unwrap();
    let tx_cloud_http = GapNetEmbeddingTransport::new(
        http_cloud_policy,
        None,
        local_cidrs.clone(),
        true,
        Arc::new(Redactor::new()),
    );
    let err_https = tx_cloud_http
        .post_json(EmbeddingHttpRequest {
            url: "http://93.184.216.34:8080/v1/embeddings".to_owned(),
            headers: vec![],
            body: "{}".to_owned(),
            timeout: Duration::from_secs(2),
            max_response_bytes: 8192,
            allow_cloud_embeddings: true,
        })
        .await
        .unwrap_err();
    assert_eq!(err_https, EmbeddingTransportError::CloudRequiresHttps);

    // `localhost` resolving to `169.254.169.254` or `93.184.216.34` fails closed before dial.
    let (lh_cert, _) = Http3TlsConfig::self_signed_pem_for_dev(&["localhost".to_owned()]).unwrap();
    let lh_tls = TlsClientConfig::from_pem_with_pqc(
        lh_cert.as_bytes(),
        None,
        None,
        PqcTlsMode::HybridPreferred,
    )
    .unwrap();
    let lh_policy = build_embedding_egress_policy(
        "https://localhost:8443/v1",
        &[],
        false,
        Duration::from_secs(2),
    )
    .unwrap();
    for bad_ip in [
        IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
        IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
    ] {
        let resolver = SequenceResolver::new(vec![vec![SocketAddr::new(bad_ip, 8443)]]);
        let client =
            gap_net::HttpClient::with_resolver(lh_policy.clone(), SequenceResolver::new(vec![]))
                .with_tls(lh_tls.clone())
                .with_max_redirects(0);
        let tx = GapNetEmbeddingTransport::from_parts(
            EgressGuard::with_resolver(lh_policy.clone(), resolver),
            client,
            vec![],
            false,
            Arc::new(Redactor::new()),
        );
        let err = tx
            .post_json(EmbeddingHttpRequest {
                url: "https://localhost:8443/v1/embeddings".to_owned(),
                headers: vec![],
                body: "{}".to_owned(),
                timeout: Duration::from_secs(2),
                max_response_bytes: 8192,
                allow_cloud_embeddings: true,
            })
            .await
            .unwrap_err();
        assert!(
            matches!(err, EmbeddingTransportError::BlockedEgress(_)),
            "localhost resolving to {bad_ip} must be blocked, got {err:?}"
        );
    }

    // Embedded IPv6 (`::ffff:127.0.0.1`) and IMDS (`169.254.169.254`) always classify as Cloud.
    for (ip, cidr) in [
        (
            IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
            "169.254.0.0/16",
        ),
        (
            IpAddr::V6("::ffff:127.0.0.1".parse::<Ipv6Addr>().unwrap()),
            "127.0.0.0/8",
        ),
    ] {
        let pinned = PinnedEndpoint {
            original_url: "https://target.example/v1".to_owned(),
            scheme: Scheme::Https,
            tls_sni_host: "target.example".to_owned(),
            host_header: "target.example".to_owned(),
            port: 443,
            pinned_addrs: vec![SocketAddr::new(ip, 443)],
            path_and_query: "/v1".to_owned(),
        };
        assert_eq!(
            classify_pinned_locality(&pinned, &[CidrBlock::parse(cidr).unwrap()]),
            EndpointLocality::Cloud
        );
    }

    // 4. `profile = "prod"` cloud HTTP config without `api_key_secret` fails closed at startup.
    let key_hash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let tmp_prod = TempDir::new().unwrap();
    let prod_cfg = tmp_prod.path().join("gap.toml");
    fs::write(
        &prod_cfg,
        format!(
            r#"
profile = "prod"
[server]
listen = "127.0.0.1:8080"
[[api_keys]]
id = "prod-key"
key_hash = "{key_hash}"
scopes = ["read"]

[embeddings]
provider = "openai_compatible"
endpoint = "https://api.openai.com/v1"
model = "text-embedding-3-small"
allow_cloud_embeddings = true
"#
        ),
    )
    .unwrap();
    let sf_prod = ServerFile::load(&prod_cfg).unwrap();
    let prod_err = build_configured_embedders(&sf_prod).unwrap_err();
    assert!(
        matches!(
            prod_err,
            EmbedWiringError::InvalidConfig {
                field: "embeddings.api_key_secret",
                ..
            }
        ),
        "prod cloud embedder without api_key_secret must fail closed, got {prod_err:?}"
    );

    // 5. Secret redaction on HTTP 401 and 500 error bodies (`SEC-041`).
    let status_toggle = Arc::new(AtomicBool::new(false));
    let toggle_c = Arc::clone(&status_toggle);
    let canary = "opaque-embed-api-canary-918273";
    let err_app = Router::new().route(
        "/v1/embeddings",
        post(move |headers: HeaderMap| {
            let t = Arc::clone(&toggle_c);
            async move {
                let auth_seen = headers
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                let status = if t.swap(true, Ordering::SeqCst) {
                    StatusCode::INTERNAL_SERVER_ERROR
                } else {
                    StatusCode::UNAUTHORIZED
                };
                let body = json!({
                    "error": {
                        "message": format!("upstream failed for {auth_seen} and sk-live-pattern-0099887766")
                    }
                });
                (status, axum::Json(body)).into_response()
            }
        }),
    );
    let (err_addr, err_stop, err_task) = spawn_http_server(err_app).await;
    let (_t_err, sf_err) = prepare_shop_workspace(
        &format!(
            r#"
[embeddings]
provider = "openai_compatible"
endpoint = "http://127.0.0.1:{}/v1"
model = "text-embedding-3-small"
api_key_secret = "env://REDACT_EMBED_KEY"
"#,
            err_addr.port()
        ),
        "dev",
        vec![("REDACT_EMBED_KEY", canary)],
    );
    let configured_err = build_configured_embedders(&sf_err).unwrap();
    let batch_err = configured_err.batch.unwrap();
    for label in ["401", "500"] {
        let e = batch_err
            .embed(&["secret redaction test"])
            .await
            .unwrap_err();
        assert!(
            !e.message().contains(canary) && !e.message().contains("sk-live-pattern-0099887766"),
            "HTTP {label} error leaked secret: {}",
            e.message()
        );
    }

    let _ = err_stop.send(());
    let _ = err_task.await;
}

// spec: RTE-008, RTE-009, INV-17, SEC-041
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn startup_and_runtime_embedder_outage_degrades_to_bm25_with_warning() {
    // 1. Startup 503 outage degrades cleanly to BM25-only snapshot (`INV-17`) with redacted warning.
    let startup_canary = "opaque-startup-503-canary-554433";
    let app_503 = Router::new().route(
        "/v1/embeddings",
        post(move |headers: HeaderMap| async move {
            let auth = headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            (
                StatusCode::SERVICE_UNAVAILABLE,
                axum::Json(json!({ "error": format!("overloaded rejecting {auth}") })),
            )
                .into_response()
        }),
    );
    let (addr_503, stop_503, task_503) = spawn_http_server(app_503).await;
    let (_t_503, sf_503) = prepare_shop_workspace(
        &format!(
            r#"
[embeddings]
provider = "openai_compatible"
endpoint = "http://127.0.0.1:{}/v1"
model = "text-embedding-3-small"
api_key_secret = "env://STARTUP_503_KEY"
"#,
            addr_503.port()
        ),
        "dev",
        vec![("STARTUP_503_KEY", startup_canary)],
    );
    let assembled_503 = assemble(&sf_503, &FakeOpenApiBranchFactory).await.unwrap();
    let pin_503 = assembled_503.snapshot_handle.pin();
    assert_eq!(
        pin_503.index.embedding_model_id(),
        None,
        "transient startup 503 must degrade cleanly to BM25-only snapshot (`INV-17`)"
    );
    let bm25_resp = assembled_503
        .discovery
        .discovery
        .search(
            &make_ctx(Arc::clone(&pin_503)),
            SearchRequest {
                query: "list customers".to_owned(),
                first: 5,
                ..SearchRequest::default()
            },
        )
        .await
        .unwrap();
    assert!(!bm25_resp.hits.is_empty());

    // Direct `precompute_snapshot_embeddings` verifies warning redaction.
    let emb_503 = build_configured_embedders(&sf_503).unwrap();
    let branches: Vec<_> = pin_503.branches.values().cloned().collect();
    let pre = precompute_snapshot_embeddings(
        &branches,
        emb_503.batch.unwrap().as_ref(),
        8,
        sf_503.secret_redactor(),
    )
    .await
    .unwrap();
    assert_eq!(pre.embedding_model_id, None);
    let warn = pre.degraded_warning.expect("expected degraded warning");
    assert!(
        !warn.contains(startup_canary),
        "warning leaked secret: {warn}"
    );

    let _ = stop_503.send(());
    let _ = task_503.await;

    // 2. Runtime outage after healthy startup trips fallback to BM25 + `GAP_DISCOVERY_DEGRADED` + breaker.
    let fail_now = Arc::new(AtomicBool::new(false));
    let fail_c = Arc::clone(&fail_now);
    let req_count = Arc::new(AtomicUsize::new(0));
    let cnt_c = Arc::clone(&req_count);

    let app_flaky = Router::new().route(
        "/v1/embeddings",
        post(move |req: AxumRequest| {
            let f = Arc::clone(&fail_c);
            let c = Arc::clone(&cnt_c);
            async move {
                c.fetch_add(1, Ordering::SeqCst);
                if f.load(Ordering::SeqCst) {
                    return (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        axum::Json(json!({ "error": "embedder outage" })),
                    )
                        .into_response();
                }
                let (_parts, body) = req.into_parts();
                let bytes = axum::body::to_bytes(body, 1024 * 1024).await.unwrap();
                let v: Value = serde_json::from_slice(&bytes).unwrap();
                let inputs = v["input"].as_array().unwrap();
                let data: Vec<Value> = inputs
                    .iter()
                    .enumerate()
                    .map(|(idx, val)| {
                        json!({
                            "index": idx,
                            "embedding": deterministic_vec(val.as_str().unwrap_or(""), 256)
                        })
                    })
                    .collect();
                (StatusCode::OK, axum::Json(json!({ "data": data }))).into_response()
            }
        }),
    );

    let (addr_flaky, stop_flaky, task_flaky) = spawn_http_server(app_flaky).await;
    let (_t_flaky, sf_flaky) = prepare_shop_workspace(
        &format!(
            r#"
[embeddings]
provider = "openai_compatible"
endpoint = "http://127.0.0.1:{}/v1"
model = "text-embedding-3-small"
truncate_dimensions = 256
"#,
            addr_flaky.port()
        ),
        "dev",
        vec![],
    );
    let asm_flaky = assemble(&sf_flaky, &FakeOpenApiBranchFactory)
        .await
        .unwrap();
    let pin_flaky = asm_flaky.snapshot_handle.pin();
    assert_eq!(
        pin_flaky.index.embedding_model_id(),
        Some("text-embedding-3-small@256")
    );
    let ctx_flaky = make_ctx(Arc::clone(&pin_flaky));

    // Flip server to 500 outage and run 7 distinct queries (5 trip breaker, 6th+ short-circuits).
    fail_now.store(true, Ordering::SeqCst);
    let before_outage_hits = req_count.load(Ordering::SeqCst);
    for i in 0..7 {
        let resp = asm_flaky
            .discovery
            .discovery
            .search(
                &ctx_flaky,
                SearchRequest {
                    query: format!("list customer orders query {i}"),
                    first: 5,
                    ..SearchRequest::default()
                },
            )
            .await
            .unwrap();
        assert!(
            !resp.hits.is_empty(),
            "BM25 fallback must still return lexical hits on outage attempt {i}"
        );
        assert!(
            resp.warnings
                .iter()
                .any(|w| w == DISCOVERY_DEGRADED_WARNING),
            "expected {DISCOVERY_DEGRADED_WARNING} on outage attempt {i}, got {:?}",
            resp.warnings
        );
    }
    let outage_hits = req_count.load(Ordering::SeqCst) - before_outage_hits;
    assert!(
        outage_hits <= 5,
        "circuit breaker must short-circuit after 5 failures instead of hitting server 7 times (got {outage_hits})"
    );

    let _ = stop_flaky.send(());
    let _ = task_flaky.await;

    // 3. Model-ID mismatch between snapshot (`text-embedding-3-small@256`) and discovery embedder
    //    (`bge-small-en-v1.5@384`) skips dense search and emits `GAP_DISCOVERY_DEGRADED` (`RTE-008`).
    let (_t_mismatch, sf_bge) = prepare_shop_workspace(
        r#"
[embeddings]
provider = "in_process"
model = "bge-small-en-v1.5"
"#,
        "dev",
        vec![],
    );
    let bge_embedder = build_configured_embedders(&sf_bge).unwrap().discovery;
    let mismatched_svc = RouteDiscoveryService::new(
        BaselineRouter::default(),
        bge_embedder,
        DiscoveryConfig::default(),
    );
    let mismatch_resp = mismatched_svc
        .search(
            &ctx_flaky,
            SearchRequest {
                query: "list customers".to_owned(),
                first: 5,
                ..SearchRequest::default()
            },
        )
        .await
        .unwrap();
    assert!(!mismatch_resp.hits.is_empty());
    assert!(
        mismatch_resp
            .warnings
            .iter()
            .any(|w| w == DISCOVERY_DEGRADED_WARNING),
        "model-ID mismatch must emit {DISCOVERY_DEGRADED_WARNING}, got {:?}",
        mismatch_resp.warnings
    );
}
