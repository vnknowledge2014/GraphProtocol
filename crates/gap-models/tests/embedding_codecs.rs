//! Integration tests for `gap-models` presets, Matryoshka postprocessing, SafeTensors BERT
//! encoder, 4 HTTP wire codecs, and `CachedResilientEmbedder` (`RTE-007`, `RTE-008`, `RTE-009`,
//! `SEC-102`, `INV-17`).
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

use std::collections::VecDeque;
use std::future::Future;
use std::pin::pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Wake, Waker};
use std::thread::{self, Thread};
use std::time::Duration;

use gap_core::clock::ManualClock;
use gap_core::error::{ErrorCode, GapError, GapResult};
use gap_core::traits::{BoxFuture, Embedder};
use gap_models::{
    BGE_SMALL_EN_V15_ID, BertEmbedderConfig, BertSafetensorsEmbedder, BgeSmallEnV15Model,
    CachedResilientEmbedder, CohereEmbedder, DEFAULT_LAYER_NORM_EPS, EmbeddingAuth,
    EmbeddingHttpRequest, EmbeddingHttpResponse, EmbeddingHttpTransport, EmbeddingTransportError,
    EndpointLocality, GeminiEmbedder, HttpEmbedderConfig, MODEL_PRESETS, OllamaNativeEmbedder,
    OpenAiCompatEmbedder, PresetPooling, ResilientEmbedderConfig, SafeTensorDtype,
    build_synthetic_bert_safetensors, canonical_model_pin, lookup_preset, postprocess_vector,
    resolve_model_profile,
};
use serde_json::{Value, json};

struct ThreadWaker(Thread);

impl Wake for ThreadWaker {
    fn wake(self: Arc<Self>) {
        self.0.unpark();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.unpark();
    }
}

fn block_on<F: Future>(fut: F) -> F::Output {
    let waker = Waker::from(Arc::new(ThreadWaker(thread::current())));
    let mut cx = Context::from_waker(&waker);
    let mut pinned = pin!(fut);
    loop {
        match pinned.as_mut().poll(&mut cx) {
            Poll::Ready(out) => return out,
            Poll::Pending => thread::park(),
        }
    }
}

#[derive(Debug)]
struct RecordingTransport {
    requests: Mutex<Vec<EmbeddingHttpRequest>>,
    responses: Mutex<VecDeque<Result<EmbeddingHttpResponse, EmbeddingTransportError>>>,
}

impl RecordingTransport {
    fn new(responses: Vec<Result<EmbeddingHttpResponse, EmbeddingTransportError>>) -> Arc<Self> {
        Arc::new(Self {
            requests: Mutex::new(Vec::new()),
            responses: Mutex::new(responses.into()),
        })
    }

    fn taken_requests(&self) -> Vec<EmbeddingHttpRequest> {
        self.requests.lock().expect("lock").clone()
    }
}

impl EmbeddingHttpTransport for RecordingTransport {
    fn post_json<'a>(
        &'a self,
        req: EmbeddingHttpRequest,
    ) -> BoxFuture<'a, Result<EmbeddingHttpResponse, EmbeddingTransportError>> {
        Box::pin(async move {
            self.requests.lock().expect("lock").push(req);
            self.responses
                .lock()
                .expect("lock")
                .pop_front()
                .unwrap_or_else(|| {
                    Err(EmbeddingTransportError::Network(
                        "no scripted response remaining".to_owned(),
                    ))
                })
        })
    }
}

// spec: RTE-007, RTE-008
#[test]
fn rte_007_all_required_presets_and_custom_models_resolve_cleanly() {
    let required = [
        ("bge-small-en-v1.5", 384),
        ("bge-base-en-v1.5", 768),
        ("bge-large-en-v1.5", 1024),
        ("bge-m3", 1024),
        ("multilingual-e5-small", 384),
        ("multilingual-e5-base", 768),
        ("multilingual-e5-large", 1024),
        ("nomic-embed-text-v1.5", 768),
        ("mxbai-embed-large-v1", 1024),
        ("all-MiniLM-L6-v2", 384),
        ("snowflake-arctic-embed-s", 384),
        ("snowflake-arctic-embed-m-v2.0", 768),
        ("qwen3-embedding-0.6b", 1024),
        ("qwen3-embedding-4b", 2560),
        ("qwen3-embedding-8b", 4096),
        ("text-embedding-3-small", 1536),
        ("text-embedding-3-large", 3072),
        ("gemini-embedding-001", 3072),
        ("text-embedding-004", 768),
        ("embed-english-v3.0", 1024),
        ("embed-multilingual-v3.0", 1024),
        ("embed-v4.0", 1536),
        ("voyage-3", 1024),
        ("voyage-3-lite", 512),
        ("voyage-code-3", 1024),
        ("jina-embeddings-v3", 1024),
    ];
    assert!(MODEL_PRESETS.len() >= required.len());
    for (id, dim) in required {
        let preset = lookup_preset(id).unwrap_or_else(|| panic!("missing preset {id}"));
        assert_eq!(preset.default_dimension, dim, "preset {id}");
    }

    assert_eq!(canonical_model_pin("BAAI/bge-m3", 512), "BAAI/bge-m3@512");
    let custom = resolve_model_profile(
        "internal/fin-embed-v2",
        Some(512),
        Some(256),
        None,
        None,
        true,
    )
    .expect("custom model");
    assert_eq!(custom.effective_dimension, 256);
    assert_eq!(custom.canonical_pin(), "internal/fin-embed-v2@256");
}

// spec: RTE-007, RTE-008
#[test]
fn rte_007_openai_compat_batches_sorts_by_index_applies_azure_and_redacts_secrets() {
    let canary_key = "sk-canary-openai-secret-99999";
    let profile = resolve_model_profile(
        "text-embedding-3-small",
        Some(4),
        Some(2),
        Some("Q: "),
        Some("P: "),
        true,
    )
    .expect("profile");

    // Batch size 2 over 3 texts -> 2 HTTP calls. First response returns indices out of order!
    let transport = RecordingTransport::new(vec![
        Ok(EmbeddingHttpResponse {
            status_code: 200,
            body: json!({
                "data": [
                    { "index": 1, "embedding": [0.0, 5.0] },
                    { "index": 0, "embedding": [3.0, 4.0] }
                ]
            })
            .to_string(),
            locality: EndpointLocality::Cloud,
        }),
        // Second response ignores native `dimensions` and returns full 4-d raw vector -> client Matryoshka slices!
        Ok(EmbeddingHttpResponse {
            status_code: 200,
            body: json!({
                "data": [
                    { "index": 0, "embedding": [6.0, 8.0, 99.0, 100.0] }
                ]
            })
            .to_string(),
            locality: EndpointLocality::Cloud,
        }),
    ]);

    let cfg = HttpEmbedderConfig::new(
        "https://my-res.openai.azure.com/openai/deployments/emb-3",
        profile,
    )
    .with_auth(EmbeddingAuth::api_key(canary_key))
    .with_api_version(Some("2024-06-01".to_owned()))
    .with_allow_cloud_embeddings(true)
    .with_batch_size(2);

    let embedder = OpenAiCompatEmbedder::new(cfg, Arc::clone(&transport)).expect("openai");
    assert_eq!(
        embedder.endpoint_url(),
        "https://my-res.openai.azure.com/openai/deployments/emb-3/embeddings?api-version=2024-06-01"
    );
    assert_eq!(embedder.model_id(), "text-embedding-3-small@2");
    assert_eq!(embedder.dimension(), 2);

    let vecs = block_on(embedder.embed_queries(&["alpha", "beta", "gamma"])).expect("embed");
    assert_eq!(vecs.len(), 3);
    // Index 0 was [3, 4] -> [0.6, 0.8]
    assert!((vecs[0][0] - 0.6).abs() < 1e-6);
    assert!((vecs[0][1] - 0.8).abs() < 1e-6);
    // Index 1 was [0, 5] -> [0.0, 1.0]
    assert!((vecs[1][0] - 0.0).abs() < 1e-6);
    assert!((vecs[1][1] - 1.0).abs() < 1e-6);
    // Chunk 2 raw [6, 8, 99, 100] -> truncated to [6, 8] -> [0.6, 0.8]
    assert!((vecs[2][0] - 0.6).abs() < 1e-6);
    assert!((vecs[2][1] - 0.8).abs() < 1e-6);

    let reqs = transport.taken_requests();
    assert_eq!(reqs.len(), 2);
    // Debug formatting MUST redact sensitive header values and omit raw request payload.
    let dbg = format!("{:?}", reqs[0]);
    assert!(!dbg.contains(canary_key), "Debug leaked secret: {dbg}");
    assert!(dbg.contains("***"));
    assert!(
        reqs[0]
            .headers
            .iter()
            .any(|(k, v)| k == "api-key" && v == canary_key)
    );

    let body0: Value = serde_json::from_str(&reqs[0].body).expect("json");
    assert_eq!(body0["input"], json!(["Q: alpha", "Q: beta"]));
    assert_eq!(body0["dimensions"], json!(2));
}

// spec: RTE-007, RTE-008
#[test]
fn rte_007_ollama_native_codec_encodes_asymmetric_nomic_prefixes() {
    let profile = resolve_model_profile(
        "nomic-embed-text:latest",
        Some(4),
        Some(2),
        None,
        None,
        true,
    )
    .expect("nomic");
    assert_eq!(profile.query_prefix, "search_query: ");
    assert_eq!(profile.passage_prefix, "search_document: ");

    let transport = RecordingTransport::new(vec![
        Ok(EmbeddingHttpResponse {
            status_code: 200,
            body: json!({ "embeddings": [[3.0, 4.0]] }).to_string(),
            locality: EndpointLocality::Local,
        }),
        Ok(EmbeddingHttpResponse {
            status_code: 200,
            body: json!({ "embeddings": [[0.0, 2.0]] }).to_string(),
            locality: EndpointLocality::Local,
        }),
    ]);

    let cfg = HttpEmbedderConfig::new("http://127.0.0.1:11434", profile);
    let embedder = OllamaNativeEmbedder::new(cfg, Arc::clone(&transport)).expect("ollama");
    assert_eq!(embedder.endpoint_url(), "http://127.0.0.1:11434/api/embed");

    let p = block_on(embedder.embed(&["customer billing"])).expect("passage");
    let q = block_on(embedder.embed_queries(&["customer billing"])).expect("query");
    assert_eq!(p[0].len(), 2);
    assert_eq!(q[0].len(), 2);

    let reqs = transport.taken_requests();
    let p_body: Value = serde_json::from_str(&reqs[0].body).expect("p json");
    let q_body: Value = serde_json::from_str(&reqs[1].body).expect("q json");
    assert_eq!(
        p_body["input"],
        json!(["search_document: customer billing"])
    );
    assert_eq!(p_body["truncate"], json!(true));
    assert_eq!(p_body["dimensions"], json!(2));
    assert_eq!(q_body["input"], json!(["search_query: customer billing"]));
}

// spec: RTE-007, RTE-008
#[test]
fn rte_007_gemini_codec_uses_x_goog_api_key_header_and_retrieval_task_types() {
    let canary = "AIza-canary-gemini-key-12345";
    let profile = resolve_model_profile("gemini-embedding-001", Some(4), Some(2), None, None, true)
        .expect("gemini");

    let transport = RecordingTransport::new(vec![
        Ok(EmbeddingHttpResponse {
            status_code: 200,
            body: json!({ "embeddings": [{ "values": [3.0, 4.0] }] }).to_string(),
            locality: EndpointLocality::Cloud,
        }),
        Ok(EmbeddingHttpResponse {
            status_code: 200,
            body: json!({ "embeddings": [{ "values": [4.0, 3.0] }] }).to_string(),
            locality: EndpointLocality::Cloud,
        }),
    ]);

    let cfg = HttpEmbedderConfig::new("https://generativelanguage.googleapis.com/v1beta", profile)
        .with_auth(EmbeddingAuth::x_goog_api_key(canary))
        .with_allow_cloud_embeddings(true);
    let embedder = GeminiEmbedder::new(cfg, Arc::clone(&transport)).expect("gemini");
    assert_eq!(
        embedder.endpoint_url(),
        "https://generativelanguage.googleapis.com/v1beta/models/gemini-embedding-001:batchEmbedContents"
    );
    assert!(!embedder.endpoint_url().contains(canary));

    let _ = block_on(embedder.embed(&["invoice lookup"])).expect("doc");
    let _ = block_on(embedder.embed_queries(&["invoice lookup"])).expect("query");

    let reqs = transport.taken_requests();
    assert!(
        reqs[0]
            .headers
            .iter()
            .any(|(k, v)| k == "x-goog-api-key" && v == canary)
    );
    let dbg = format!("{:?}", reqs[0]);
    assert!(!dbg.contains(canary));

    let doc_body: Value = serde_json::from_str(&reqs[0].body).expect("doc json");
    let qry_body: Value = serde_json::from_str(&reqs[1].body).expect("qry json");
    assert_eq!(
        doc_body["requests"][0]["model"],
        json!("models/gemini-embedding-001")
    );
    assert_eq!(
        doc_body["requests"][0]["taskType"],
        json!("RETRIEVAL_DOCUMENT")
    );
    assert_eq!(doc_body["requests"][0]["outputDimensionality"], json!(2));
    assert_eq!(
        qry_body["requests"][0]["taskType"],
        json!("RETRIEVAL_QUERY")
    );
}

// spec: RTE-007, RTE-008
#[test]
fn rte_007_cohere_codec_uses_v2_embed_float_and_input_type() {
    let canary = "cohere-canary-secret-token";
    let profile =
        resolve_model_profile("embed-v4.0", Some(4), Some(2), None, None, true).expect("cohere");

    let transport = RecordingTransport::new(vec![
        Ok(EmbeddingHttpResponse {
            status_code: 200,
            body: json!({ "embeddings": { "float": [[3.0, 4.0]] } }).to_string(),
            locality: EndpointLocality::Cloud,
        }),
        Ok(EmbeddingHttpResponse {
            status_code: 200,
            body: json!({ "embeddings": { "float": [[4.0, 3.0]] } }).to_string(),
            locality: EndpointLocality::Cloud,
        }),
    ]);

    let cfg = HttpEmbedderConfig::new("https://api.cohere.com", profile)
        .with_auth(EmbeddingAuth::bearer(canary))
        .with_allow_cloud_embeddings(true);
    let embedder = CohereEmbedder::new(cfg, Arc::clone(&transport)).expect("cohere");
    assert_eq!(embedder.endpoint_url(), "https://api.cohere.com/v2/embed");

    let _ = block_on(embedder.embed(&["shipping order"])).expect("passage");
    let _ = block_on(embedder.embed_queries(&["shipping order"])).expect("query");

    let reqs = transport.taken_requests();
    let doc_body: Value = serde_json::from_str(&reqs[0].body).expect("doc json");
    let qry_body: Value = serde_json::from_str(&reqs[1].body).expect("qry json");
    assert_eq!(doc_body["input_type"], json!("search_document"));
    assert_eq!(doc_body["embedding_types"], json!(["float"]));
    assert_eq!(doc_body["output_dimension"], json!(2));
    assert_eq!(qry_body["input_type"], json!("search_query"));
}

// spec: RTE-007, RTE-008
#[test]
fn rte_007_transport_errors_and_bge_asymmetric_embed_queries() {
    let err = EmbeddingTransportError::CloudEmbeddingsDisabled;
    assert!(err.is_policy_error());
    assert_eq!(err.into_gap_error().code(), ErrorCode::Forbidden);

    let https_err = EmbeddingTransportError::CloudRequiresHttps;
    assert!(https_err.is_policy_error());
    assert_eq!(https_err.into_gap_error().code(), ErrorCode::Forbidden);

    let net_err = EmbeddingTransportError::Timeout;
    assert!(!net_err.is_policy_error());
    assert_eq!(net_err.into_gap_error().code(), ErrorCode::BranchTimeout);

    // BgeSmallEnV15Model::embed_queries uses query prefix distinct from passage `embed`.
    let bge =
        BgeSmallEnV15Model::new("3c9f31665447c8911517620762200d2245a2518d6e7208acc78cd9db317e21ad")
            .expect("bge");
    assert_eq!(Embedder::model_id(&bge), BGE_SMALL_EN_V15_ID);
    let q = block_on(bge.embed_queries(&["get customer invoices"])).expect("q");
    let p = block_on(bge.embed(&["get customer invoices"])).expect("p");
    assert_ne!(q[0], p[0]);

    // Profile-configured BGE applies canonical pin + Matryoshka truncation.
    let profile = resolve_model_profile("bge-small-en-v1.5", None, Some(128), None, None, true)
        .expect("bge profile");
    let bge_trunc = BgeSmallEnV15Model::from_profile(
        &profile,
        "3c9f31665447c8911517620762200d2245a2518d6e7208acc78cd9db317e21ad",
    )
    .expect("bge trunc");
    assert_eq!(Embedder::model_id(&bge_trunc), "bge-small-en-v1.5@128");
    assert_eq!(Embedder::dimension(&bge_trunc), 128);
    let v = block_on(bge_trunc.embed_queries(&["get customer invoices"])).expect("trunc q");
    assert_eq!(v[0].len(), 128);
}

// spec: RTE-007, RTE-008, SEC-102
#[test]
fn rte_007_safetensors_bert_supports_all_pooling_modes_and_embed_queries() {
    let fixture = build_synthetic_bert_safetensors(16, 2, 4, SafeTensorDtype::Bf16).expect("bf16");
    for pooling in [
        PresetPooling::Mean,
        PresetPooling::Cls,
        PresetPooling::LastToken,
    ] {
        let cfg = BertEmbedderConfig {
            model_id: "tiny-bert-bf16".to_owned(),
            query_prefix: "query: ".to_owned(),
            passage_prefix: "passage: ".to_owned(),
            pooling,
            truncate_dim: Some(8),
            normalize_l2: true,
            max_seq_len: 32,
            num_heads: Some(4),
            layer_norm_eps: DEFAULT_LAYER_NORM_EPS,
        };
        let model = BertSafetensorsEmbedder::from_bytes(
            &fixture.weights_bytes,
            &fixture.tokenizer_json,
            cfg,
        )
        .expect("bert");
        let q = block_on(model.embed_queries(&["customer invoice"])).expect("q");
        let p = block_on(model.embed(&["customer invoice"])).expect("p");
        assert_eq!(q[0].len(), 8);
        assert_eq!(p[0].len(), 8);
        assert!(q[0].iter().all(|v| v.is_finite()));
        assert_ne!(q[0], p[0]);
    }
}

#[derive(Debug)]
struct ScriptedEmbedder {
    dim: usize,
    query_calls: AtomicUsize,
    passage_calls: AtomicUsize,
    mode: Mutex<ScriptMode>,
}

#[derive(Debug, Clone)]
enum ScriptMode {
    Ok,
    Fail,
    HangForever,
    ReturnNan,
}

impl ScriptedEmbedder {
    fn new(dim: usize, mode: ScriptMode) -> Arc<Self> {
        Arc::new(Self {
            dim,
            query_calls: AtomicUsize::new(0),
            passage_calls: AtomicUsize::new(0),
            mode: Mutex::new(mode),
        })
    }

    fn set_mode(&self, mode: ScriptMode) {
        *self.mode.lock().expect("lock") = mode;
    }
}

impl Embedder for ScriptedEmbedder {
    fn model_id(&self) -> &str {
        "scripted-embed@4"
    }

    fn dimension(&self) -> usize {
        self.dim
    }

    fn embed<'a>(&'a self, texts: &'a [&'a str]) -> BoxFuture<'a, GapResult<Vec<Vec<f32>>>> {
        Box::pin(async move {
            self.passage_calls.fetch_add(1, Ordering::SeqCst);
            Ok(texts.iter().map(|_| vec![0.5; self.dim]).collect())
        })
    }

    fn embed_queries<'a>(
        &'a self,
        queries: &'a [&'a str],
    ) -> BoxFuture<'a, GapResult<Vec<Vec<f32>>>> {
        Box::pin(async move {
            self.query_calls.fetch_add(1, Ordering::SeqCst);
            let mode = self.mode.lock().expect("lock").clone();
            match mode {
                ScriptMode::Ok => {
                    let mut out = Vec::with_capacity(queries.len());
                    for q in queries {
                        let seed = (q.len() as f32) + 1.0;
                        let vec = postprocess_vector(
                            vec![seed, 1.0, 2.0, 3.0],
                            Some(self.dim),
                            None,
                            true,
                        )?;
                        out.push(vec);
                    }
                    Ok(out)
                }
                ScriptMode::Fail => Err(GapError::new(
                    ErrorCode::BranchUnavailable,
                    "simulated upstream embedding outage",
                )),
                ScriptMode::HangForever => std::future::pending().await,
                ScriptMode::ReturnNan => Ok(vec![vec![f32::NAN; self.dim]; queries.len()]),
            }
        })
    }
}

// spec: RTE-009, INV-17
#[test]
fn rte_009_cached_resilient_embedder_caches_lru_ttl_and_invokes_embed_queries() {
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let inner = ScriptedEmbedder::new(4, ScriptMode::Ok);
    let cfg = ResilientEmbedderConfig {
        cache_entries: 2,
        cache_ttl: Duration::from_secs(60),
        max_concurrency: 2,
        discovery_timeout: Duration::from_millis(200),
        ..ResilientEmbedderConfig::default()
    };
    let resilient = CachedResilientEmbedder::with_clock(
        Arc::clone(&inner) as Arc<dyn Embedder>,
        cfg,
        Arc::clone(&clock) as Arc<dyn gap_core::clock::Clock>,
    );

    let a = block_on(resilient.embed_queries(&["  Get   Invoices "])).expect("first");
    let b = block_on(resilient.embed_queries(&["get invoices"])).expect("hit");
    assert_eq!(a, b);
    assert_eq!(inner.query_calls.load(Ordering::SeqCst), 1);
    assert_eq!(inner.passage_calls.load(Ordering::SeqCst), 0);

    // LRU capacity is 2: insert q2 and q3 -> q1 gets evicted.
    let _ = block_on(resilient.embed_queries(&["list users"])).expect("q2");
    let _ = block_on(resilient.embed_queries(&["track parcel"])).expect("q3");
    assert_eq!(inner.query_calls.load(Ordering::SeqCst), 3);

    // Accessing q1 again must miss (evicted).
    let _ = block_on(resilient.embed_queries(&["get invoices"])).expect("q1 evicted");
    assert_eq!(inner.query_calls.load(Ordering::SeqCst), 4);

    // Advancing clock beyond TTL expires remaining entries.
    clock.advance(Duration::from_secs(61));
    let _ = block_on(resilient.embed_queries(&["get invoices"])).expect("ttl expired");
    assert_eq!(inner.query_calls.load(Ordering::SeqCst), 5);
    assert_eq!(resilient.stats().cache_hits, 1);
}

// spec: RTE-009, INV-17
#[test]
fn rte_009_cached_resilient_embedder_preempts_hung_future_and_trips_rolling_breaker() {
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let inner = ScriptedEmbedder::new(4, ScriptMode::HangForever);
    let cfg = ResilientEmbedderConfig {
        cache_entries: 16,
        cache_ttl: Duration::from_secs(600),
        max_concurrency: 2,
        discovery_timeout: Duration::from_millis(25),
        breaker_window: Duration::from_secs(60),
        breaker_min_attempts: 5,
        breaker_failure_rate: 0.20,
        breaker_cooldown: Duration::from_secs(60),
        max_queue_depth: None,
    };
    let resilient = CachedResilientEmbedder::with_clock(
        Arc::clone(&inner) as Arc<dyn Embedder>,
        cfg,
        Arc::clone(&clock) as Arc<dyn gap_core::clock::Clock>,
    );

    // 1. Hung backend is preempted by discovery_timeout!
    let t0 = std::time::Instant::now();
    let timeout_err =
        block_on(resilient.embed_queries(&["hung query"])).expect_err("hung future must time out");
    assert_eq!(timeout_err.code(), ErrorCode::DiscoveryDegraded);
    assert!(
        t0.elapsed() < Duration::from_secs(1),
        "timeout should preempt quickly"
    );
    assert_eq!(resilient.stats().timeout_failures, 1);

    // 2. Drive 4 more failures (including NaN rejection) -> 5/5 failures (> 20%) trips breaker open!
    inner.set_mode(ScriptMode::ReturnNan);
    assert!(block_on(resilient.embed_queries(&["nan query"])).is_err());

    inner.set_mode(ScriptMode::Fail);
    for i in 0..3 {
        let q = format!("fail query {i}");
        assert!(block_on(resilient.embed_queries(&[q.as_str()])).is_err());
    }
    assert!(resilient.is_circuit_open());

    // 3. While breaker is open, subsequent calls fail in O(1) WITHOUT calling inner backend.
    let calls_before = inner.query_calls.load(Ordering::SeqCst);
    let fast_err = block_on(resilient.embed_queries(&["should fast fail"]))
        .expect_err("open circuit rejects immediately");
    assert_eq!(fast_err.code(), ErrorCode::DiscoveryDegraded);
    assert_eq!(inner.query_calls.load(Ordering::SeqCst), calls_before);
    assert_eq!(resilient.stats().breaker_rejects, 1);

    // 4. After 60s cooldown expires and backend recovers, requests succeed again.
    clock.advance(Duration::from_secs(61));
    assert!(!resilient.is_circuit_open());
    inner.set_mode(ScriptMode::Ok);
    let recovered = block_on(resilient.embed_queries(&["recovered query"])).expect("recovered");
    assert_eq!(recovered.len(), 1);
    assert_eq!(recovered[0].len(), 4);
}

// spec: INV-15, SEC-041, RTE-007
#[test]
fn http_providers_reject_query_fragment_bad_api_version_and_scrub_error_keys() {
    let profile = resolve_model_profile("text-embedding-3-small", Some(2), None, None, None, true)
        .expect("profile");
    let transport = RecordingTransport::new(vec![Ok(EmbeddingHttpResponse {
        status_code: 401,
        body: "invalid key canary_gemini_emb_key_42 Bearer bearer_emb_tok_99".to_owned(),
        locality: EndpointLocality::Cloud,
    })]);

    // 1. Reject ?query and #fragment in endpoint URLs.
    for bad_ep in [
        "https://api.example.com/v1?key=secret",
        "https://api.example.com/v1#frag",
    ] {
        let cfg = HttpEmbedderConfig::new(bad_ep, profile.clone());
        assert!(
            OpenAiCompatEmbedder::new(cfg, Arc::clone(&transport)).is_err(),
            "endpoint `{bad_ep}` must be rejected"
        );
    }

    // 2. Reject invalid api_version characters.
    let bad_ver_cfg = HttpEmbedderConfig::new("https://api.example.com/v1", profile.clone())
        .with_api_version(Some("2024-06-01&evil=1".to_owned()));
    assert!(OpenAiCompatEmbedder::new(bad_ver_cfg, Arc::clone(&transport)).is_err());

    // 3. Scrub active API key + Bearer token from HTTP error responses.
    let secret = "canary_gemini_emb_key_42";
    let cfg = HttpEmbedderConfig::new("https://generativelanguage.googleapis.com", profile)
        .with_auth(EmbeddingAuth::x_goog_api_key(secret))
        .with_allow_cloud_embeddings(true);
    let gemini = GeminiEmbedder::new(cfg, transport).expect("gemini");
    let err =
        block_on(gemini.embed_queries(&["hello world"])).expect_err("HTTP 401 must return error");
    let msg = err.to_string();
    assert!(!msg.contains(secret), "error leaked x-goog-api-key: {msg}");
    assert!(
        !msg.contains("bearer_emb_tok_99"),
        "error leaked Bearer token: {msg}"
    );
    let req_dbg = format!(
        "{:?}",
        EmbeddingHttpRequest {
            url: "https://example.com/v1?key=hidden_param".to_owned(),
            headers: vec![("x-goog-api-key".to_owned(), secret.to_owned())],
            body: "{}".to_owned(),
            timeout: Duration::from_secs(1),
            max_response_bytes: 1024,
            allow_cloud_embeddings: false,
        }
    );
    assert!(
        !req_dbg.contains("hidden_param") && !req_dbg.contains(secret),
        "Debug leaked query or header secret: {req_dbg}"
    );
}
