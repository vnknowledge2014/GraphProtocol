//! Integration tests for `@receptron/laya`, TypeSafe `Jev`, and Google `Gemini Decision 1`
//! backends (`ADR-028`, `RTE-047`, `RTE-048`, `RTE-049`, `INV-15`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
use std::future::Future;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::pin::Pin;
use std::sync::mpsc;
use std::task::{Context, Poll, Waker};
use std::thread;
use std::time::Duration;

fn make_opt(key: &str, text: &str, prior: f32) -> GroupOption {
    GroupOption {
        key: key.to_owned(),
        text: text.to_owned(),
        prior,
    }
}

fn block_on<F: Future + ?Sized>(mut fut: Pin<Box<F>>) -> F::Output {
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    loop {
        match fut.as_mut().poll(&mut cx) {
            Poll::Ready(out) => return out,
            Poll::Pending => {
                assert!(
                    std::time::Instant::now() < deadline,
                    "timed out polling gap-s1 BoxFuture"
                );
                thread::sleep(Duration::from_millis(1));
            }
        }
    }
}

use gap_core::error::ErrorCode;
use gap_core::secret::SecretString;
use gap_route::GroupOption;
use gap_route::s1_adapter::DecisionBackend;
use gap_s1::sidecar::ParsedEndpoint;
use gap_s1::{
    AnswerCalibratedMeta, DecisionAnswer, DecisionHttpTransport, DecisionQuestion,
    GEMINI_DECISION_1_DEFAULT_MODEL, GEMINI_DECISION_2_DEFAULT_MODEL,
    GEMINI_MAX_QUESTIONS_PER_CALL, GeminiDecisionBackend, GeminiDecisionConfig, JEV_DEFAULT_MODEL,
    JEV_LTS_DEFAULT_MODEL, JevBackend, JevConfig, LAYA_SERVE_DEFAULT_MODEL,
    LAYA_SERVE_VEGA_HEAD_MAX_LEN, LAYA_SERVE_VEGA_MODEL, LayaServeBackend, LayaServeConfig,
    MultiHeadDecisionBackend, QuestionKind, ReceptronLayaBackend, ReceptronLayaConfig,
    TcpHttpDecisionTransport, align_choice_probabilities_to_logits, prob_to_logit,
    resolve_receptron_laya_cache_dir,
};

fn spawn_one_shot_http(
    expected_path: &'static str,
    required_header_substr: Option<&'static str>,
    response_status: u16,
    response_body: &'static str,
) -> (String, mpsc::Receiver<String>, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");
    let (tx, rx) = mpsc::channel();
    let handle = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
        let mut buf = [0_u8; 8192];
        let mut raw = Vec::new();
        let mut content_len = None;
        let mut header_end = None;
        loop {
            let n = stream.read(&mut buf).unwrap_or(0);
            if n == 0 {
                break;
            }
            raw.extend_from_slice(&buf[..n]);
            if header_end.is_none()
                && let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n")
            {
                let end = pos + 4;
                header_end = Some(end);
                let hdr_text = String::from_utf8_lossy(&raw[..end]).to_ascii_lowercase();
                for line in hdr_text.lines() {
                    if let Some(v) = line.strip_prefix("content-length:") {
                        content_len = v.trim().parse::<usize>().ok();
                    }
                }
            }
            if let (Some(end), Some(clen)) = (header_end, content_len)
                && raw.len() >= end + clen
            {
                break;
            }
        }
        let req_str = String::from_utf8_lossy(&raw).into_owned();
        let first_line = req_str.lines().next().unwrap_or("");
        assert!(
            first_line.starts_with(&format!("POST {expected_path} ")),
            "unexpected HTTP request line: {first_line}"
        );
        if let Some(hdr) = required_header_substr {
            assert!(
                req_str
                    .to_ascii_lowercase()
                    .contains(&hdr.to_ascii_lowercase()),
                "missing expected header substring `{hdr}` in request"
            );
        }
        let _ = tx.send(req_str);
        let http_reply = format!(
            "HTTP/1.1 {response_status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response_body}",
            response_body.len()
        );
        let _ = stream.write_all(http_reply.as_bytes());
        let _ = stream.flush();
    });
    (format!("http://127.0.0.1:{}", addr.port()), rx, handle)
}

// spec: RTE-047
#[test]
fn jev_backend_evaluates_choice_score_noul_and_routes_via_prob_to_logit() {
    let mut probs = vec![
        ("g0".to_owned(), 0.85_f32),
        ("insufficient_evidence".to_owned(), 0.15_f32),
    ];
    let opts = vec![
        make_opt("g0", "Customer and order lookup tools", 0.9),
        make_opt("insufficient_evidence", "None", 0.1),
    ];
    let logits = align_choice_probabilities_to_logits(&opts, &probs).unwrap();
    assert!(logits[0] > logits[1]);
    assert!(prob_to_logit(0.95) > prob_to_logit(0.05));
    probs.clear();

    // 1. DecisionBackend route call (`/v1/systemone` + Bearer header).
    let (url, rx, h) = spawn_one_shot_http(
        "/v1/systemone",
        Some("authorization: bearer canary_jev_secret_99"),
        200,
        r#"{"model":"jev-latest","answers":{"route":{"type":"choice","choice":"g0","probabilities":{"g0":0.92,"insufficient_evidence":0.08},"confidence":0.92}},"usage":{"input_tokens":84,"output_tokens":0}}"#,
    );
    let backend = JevBackend::new(JevConfig::loopback(
        &url,
        Some(SecretString::new("canary_jev_secret_99".to_owned())),
    ));
    let dbg = format!("{backend:?}");
    assert!(
        !dbg.contains("canary_jev_secret_99"),
        "Debug leaked Jev API key: {dbg}"
    );

    let ranked =
        block_on(backend.score_choice(r#"{"query":"get customer orders"}"#, "Pick group", &opts))
            .expect("Jev DecisionBackend");
    h.join().unwrap();
    let captured = rx.recv().unwrap();
    assert!(captured.contains("\"model\":\"jev-latest\""));
    assert!(ranked[0] > ranked[1]);

    // 2. Multi-question `choice` + `score` + `noul` call.
    let (url2, _rx2, h2) = spawn_one_shot_http(
        "/v1/systemone",
        None,
        200,
        r#"{
          "model": "jev-latest",
          "answers": {
            "is_urgent": { "type": "noul", "noul": 0.99 },
            "severity": { "type": "score", "score": 2.4, "probabilities": {"0":0.0,"1":0.1,"2":0.9}, "confidence": 0.90 }
          },
          "usage": { "input_tokens": 140, "output_tokens": 0 }
        }"#,
    );
    let batch_client = JevBackend::new(JevConfig::loopback(url2, None));
    let mut qs = BTreeMap::new();
    qs.insert(
        "is_urgent".to_owned(),
        DecisionQuestion::Noul {
            instructions: "Urgent outage?".to_owned(),
        },
    );
    qs.insert(
        "severity".to_owned(),
        DecisionQuestion::Score {
            instructions: "Rate severity".to_owned(),
            criteria: vec![
                "Routine".to_owned(),
                "Degraded".to_owned(),
                "Outage".to_owned(),
            ],
        },
    );
    let res = batch_client
        .evaluate_questions("Server down", &qs, Duration::from_secs(2))
        .expect("multi-question Jev response");
    h2.join().unwrap();
    assert!(matches!(
        res.answers.get("is_urgent"),
        Some(DecisionAnswer::Noul { noul, .. }) if (*noul - 0.99).abs() < 1e-4
    ));
    assert!(matches!(
        res.answers.get("severity"),
        Some(DecisionAnswer::Score { score, .. }) if (*score - 2.4).abs() < 1e-4
    ));
}

// spec: RTE-047
#[test]
fn receptron_laya_backend_and_cache_resolver_work() {
    let custom = resolve_receptron_laya_cache_dir(
        Some(Path::new("/tmp/custom-laya")),
        Some(Path::new("/home/u")),
    );
    assert_eq!(custom.as_deref(), Some(Path::new("/tmp/custom-laya")));
    let default_dir = resolve_receptron_laya_cache_dir(None, Some(Path::new("/home/u")));
    assert_eq!(
        default_dir.as_deref(),
        Some(Path::new("/home/u/.cache/receptron-laya"))
    );

    let (url, rx, h) = spawn_one_shot_http(
        "/systemOne",
        None,
        200,
        r#"{
          "model": "convaiinnovations/laya",
          "answers": {
            "route": {
              "type": "choice",
              "choice": "g0",
              "probabilities": { "g0": 0.94, "insufficient_evidence": 0.06 },
              "answer_confidence": 0.94
            }
          },
          "usage": { "input_tokens": 110, "output_tokens": 0 }
        }"#,
    );
    let opts = vec![
        make_opt("g0", "Billing refunds", 0.8),
        make_opt("insufficient_evidence", "None", 0.1),
    ];
    let backend = ReceptronLayaBackend::new(ReceptronLayaConfig::loopback(url));
    let logits =
        block_on(backend.score_choice(r#"{"query":"refund status"}"#, "Select group", &opts))
            .expect("receptron/laya");
    h.join().unwrap();
    assert!(rx.recv().unwrap().contains("convaiinnovations/laya"));
    assert!(logits[0] > logits[1]);
}

// spec: RTE-048, RTE-049, INV-15
#[test]
fn gemini_decision_1_handles_decisions_redacts_key_and_enforces_egress_and_limit() {
    // 1. Strict mode blocks metadata / loopback SSRF (`169.254.169.254`, `127.0.0.1`).
    let ssrf = GeminiDecisionBackend::new(GeminiDecisionConfig::strict(
        "http://169.254.169.254/latest",
        Some(SecretString::new("canary_gemini_api_key_xyz".to_owned())),
    ));
    let mut q_one = BTreeMap::new();
    q_one.insert(
        "ok".to_owned(),
        DecisionQuestion::Noul {
            instructions: "Valid?".to_owned(),
        },
    );
    let ssrf_err = ssrf
        .create_decisions("payload", &q_one, Duration::from_millis(500))
        .expect_err("metadata SSRF blocked");
    assert_eq!(ssrf_err.code(), ErrorCode::DiscoveryDegraded);
    assert!(!ssrf_err.message().contains("canary_gemini_api_key_xyz"));

    // 2. Reject > 1,000 parallel questions before touching transport.
    let mut q_1001 = BTreeMap::new();
    for idx in 0..1001 {
        q_1001.insert(
            format!("q_{idx}"),
            DecisionQuestion::Noul {
                instructions: "check".to_owned(),
            },
        );
    }
    let cap_err = ssrf
        .create_decisions("payload", &q_1001, Duration::from_millis(500))
        .expect_err("1001 questions rejected");
    assert_eq!(cap_err.code(), ErrorCode::ValidationError);

    // 3. Valid loopback proxy `/v1beta/decisions` call verifies `x-goog-api-key` + `0` output tokens.
    let (url, rx, h) = spawn_one_shot_http(
        "/v1beta/decisions",
        Some("x-goog-api-key: canary_gemini_api_key_xyz"),
        200,
        r#"{
          "model": "gemini-decision-1",
          "answers": {
            "route": {
              "type": "choice",
              "choice": "g0",
              "probabilities": { "g0": 0.97, "insufficient_evidence": 0.03 },
              "confidence": 0.96
            }
          },
          "usage": { "input_tokens": 64, "output_tokens": 0 }
        }"#,
    );
    let client = GeminiDecisionBackend::new(GeminiDecisionConfig::loopback(
        url,
        Some(SecretString::new("canary_gemini_api_key_xyz".to_owned())),
    ));
    assert!(!format!("{client:?}").contains("canary_gemini_api_key_xyz"));
    let opts = vec![
        make_opt("g0", "Search knowledge base", 0.85),
        make_opt("insufficient_evidence", "None", 0.1),
    ];
    let logits =
        block_on(client.score_choice(r#"{"query":"find policy"}"#, "Pick capability", &opts))
            .expect("gemini-decision-1");
    h.join().unwrap();
    let req_wire = rx.recv().unwrap();
    assert!(req_wire.contains("\"model\":\"gemini-decision-1\""));
    assert!(req_wire.contains("\"input\":"));
    assert!(logits[0] > logits[1]);
}

// spec: RTE-048
#[test]
fn gemini_decision_2_supports_total_input_tokens_noul_extremes_and_spread_aware_score_confidence() {
    let strict_v2 =
        GeminiDecisionConfig::strict_v2("https://generativelanguage.googleapis.com", None);
    assert_eq!(strict_v2.model, GEMINI_DECISION_2_DEFAULT_MODEL);
    assert_eq!(GEMINI_DECISION_2_DEFAULT_MODEL, "gemini-decision-2");

    let (url, rx, h) = spawn_one_shot_http(
        "/v1beta/decisions",
        Some("x-goog-api-key: canary_gemini_v2_key"),
        200,
        r#"{
          "model": "gemini-decision-2",
          "answers": {
            "n_zero": { "type": "noul", "noul": 0.0 },
            "n_low": { "type": "noul", "noul": 0.004 },
            "n_high": { "type": "noul", "noul": 0.997 },
            "n_one": { "type": "noul", "noul": 1.0 },
            "frustration": {
              "type": "score",
              "score": 2.5,
              "probabilities": { "0": 0.0, "1": 0.50, "2": 0.50 },
              "confidence": 0.73
            }
          },
          "usage": { "total_input_tokens": 256, "total_output_tokens": 0 }
        }"#,
    );

    let cfg = GeminiDecisionConfig::loopback_v2(
        url,
        Some(SecretString::new("canary_gemini_v2_key".to_owned())),
    );
    assert_eq!(cfg.model, "gemini-decision-2");
    let backend = GeminiDecisionBackend::new(cfg);

    let mut qs = BTreeMap::new();
    for key in ["n_zero", "n_low", "n_high", "n_one"] {
        qs.insert(
            key.to_owned(),
            DecisionQuestion::Noul {
                instructions: format!("Evaluate predicate `{key}`"),
            },
        );
    }
    qs.insert(
        "frustration".to_owned(),
        DecisionQuestion::Score {
            instructions: "Rate user frustration".to_owned(),
            criteria: vec![
                "Calm".to_owned(),
                "Mildly annoyed".to_owned(),
                "Highly frustrated".to_owned(),
            ],
        },
    );

    let resp = backend
        .evaluate_batch(
            "Customer repeated request three times",
            &qs,
            Duration::from_secs(2),
        )
        .expect("gemini-decision-2 batch");
    h.join().unwrap();

    let wire = rx.recv().unwrap();
    assert!(wire.contains("\"model\":\"gemini-decision-2\""));
    assert_eq!(resp.model, "gemini-decision-2");
    assert_eq!(resp.input_tokens, 256);
    assert_eq!(resp.output_tokens, 0);

    let expected_extremes = [
        ("n_zero", 0.0_f32),
        ("n_low", 0.004_f32),
        ("n_high", 0.997_f32),
        ("n_one", 1.0_f32),
    ];
    let mut logits = Vec::new();
    for (key, expected) in expected_extremes {
        match resp.answers.get(key) {
            Some(DecisionAnswer::Noul { noul, confidence }) => {
                assert!(
                    (*noul - expected).abs() < 1e-6,
                    "unexpected noul probability for {key}: {noul} vs {expected}"
                );
                assert!(confidence.is_finite());
                let logit = prob_to_logit(*noul);
                assert!(logit.is_finite(), "prob_to_logit({noul}) must be finite");
                logits.push(logit);
            }
            other => panic!("expected Noul answer for {key}, got {other:?}"),
        }
    }
    assert!(logits[0] < logits[1] && logits[1] < logits[2] && logits[2] < logits[3]);

    match resp.answers.get("frustration") {
        Some(DecisionAnswer::Score {
            score,
            probabilities,
            confidence,
            ..
        }) => {
            assert!((*score - 2.5).abs() < 1e-4);
            assert_eq!(probabilities.len(), 3);
            assert!(
                (*confidence - 0.73).abs() < 1e-4,
                "spread-aware provider confidence 0.73 must be preserved, got {confidence}"
            );
        }
        other => panic!("expected Score answer, got {other:?}"),
    }

    // Verify > GEMINI_MAX_QUESTIONS_PER_CALL error interpolates the configured model name.
    let mut too_many = BTreeMap::new();
    for idx in 0..=GEMINI_MAX_QUESTIONS_PER_CALL {
        too_many.insert(
            format!("q_{idx}"),
            DecisionQuestion::Noul {
                instructions: "check".to_owned(),
            },
        );
    }
    let limit_err = backend
        .create_decisions("payload", &too_many, Duration::from_millis(200))
        .expect_err("over-limit batch rejected");
    assert_eq!(limit_err.code(), ErrorCode::ValidationError);
    assert!(
        limit_err.message().contains("gemini-decision-2"),
        "expected configured model in limit error, got: {}",
        limit_err.message()
    );
}

// spec: RTE-047
#[test]
fn jev_lts_serializes_noul_with_criteria_and_parses_string_score_legend() {
    let strict_lts = JevConfig::strict_lts("https://api.typesafe.ai", None);
    assert_eq!(strict_lts.model, JEV_LTS_DEFAULT_MODEL);
    assert_eq!(JEV_LTS_DEFAULT_MODEL, "jev-1.16.0");

    let (url, rx, h) = spawn_one_shot_http(
        "/v1/systemone",
        Some("authorization: bearer canary_jev_lts_key"),
        200,
        r#"{
          "model": "jev-1.16.0",
          "answers": {
            "escalate": { "type": "noul", "noul": 0.94, "confidence": 0.94 },
            "frustration": {
              "type": "score",
              "score": 2.0,
              "legend": "2 = Highly frustrated, escalates immediately",
              "probabilities": { "0": 0.05, "1": 0.15, "2": 0.80 },
              "confidence": 0.80
            }
          },
          "usage": { "totalInputTokens": 192, "totalOutputTokens": 0 }
        }"#,
    );

    let cfg = JevConfig::loopback_lts(
        url,
        Some(SecretString::new("canary_jev_lts_key".to_owned())),
    );
    assert_eq!(cfg.model, "jev-1.16.0");
    let backend = JevBackend::new(cfg);

    let noul_q = DecisionQuestion::noul_with_criteria(
        "Should this ticket escalate immediately?",
        "Customer reports production outage or requests escalation",
        "Routine informational inquiry",
    );
    assert_eq!(noul_q.kind(), QuestionKind::Noul);

    let mut qs = BTreeMap::new();
    qs.insert("escalate".to_owned(), noul_q);
    qs.insert(
        "frustration".to_owned(),
        DecisionQuestion::Score {
            instructions: "Rate frustration".to_owned(),
            criteria: vec![
                "Calm".to_owned(),
                "Annoyed".to_owned(),
                "Highly frustrated".to_owned(),
            ],
        },
    );

    let resp = backend
        .evaluate_questions("Prod API down, escalate now!", &qs, Duration::from_secs(2))
        .expect("Jev LTS batch response");
    h.join().unwrap();

    let wire = rx.recv().unwrap();
    assert!(wire.contains("\"model\":\"jev-1.16.0\""));
    assert!(
        wire.contains(
            r#""criteria":{"true":"Customer reports production outage or requests escalation","false":"Routine informational inquiry"}"#
        ),
        "wire JSON missing noul criteria object: {wire}"
    );
    assert_eq!(resp.model, "jev-1.16.0");
    assert_eq!(resp.input_tokens, 192);
    assert_eq!(resp.output_tokens, 0);

    assert!(matches!(
        resp.answers.get("escalate"),
        Some(DecisionAnswer::Noul { noul, .. }) if (*noul - 0.94).abs() < 1e-4
    ));
    match resp.answers.get("frustration") {
        Some(DecisionAnswer::Score { score, legend, .. }) => {
            assert!((*score - 2.0).abs() < 1e-4);
            assert_eq!(
                legend,
                &vec![(
                    "selected".to_owned(),
                    "2 = Highly frustrated, escalates immediately".to_owned(),
                )]
            );
        }
        other => panic!("expected Score answer, got {other:?}"),
    }
}

// spec: RTE-049
#[test]
fn tcp_http_decision_transport_fails_closed_on_https_without_tls_config() {
    let strict_transport = TcpHttpDecisionTransport::strict();
    assert!(strict_transport.tls.is_none());
    let err = strict_transport
        .post_json(
            "https://generativelanguage.googleapis.com/v1beta/decisions",
            &[],
            "{}",
            Duration::from_millis(200),
        )
        .expect_err("https:// without TlsClientConfig must fail closed");
    assert_eq!(err.code(), ErrorCode::DiscoveryDegraded);
    assert!(err.message().contains("TlsClientConfig"));

    let loopback_transport = TcpHttpDecisionTransport::loopback().with_optional_tls(None);
    assert!(loopback_transport.tls.is_none());
    let loopback_err = loopback_transport
        .post_json(
            "https://127.0.0.1:8443/v1/systemone",
            &[],
            "{}",
            Duration::from_millis(200),
        )
        .expect_err("loopback https:// without TlsClientConfig must fail closed");
    assert_eq!(loopback_err.code(), ErrorCode::DiscoveryDegraded);

    let mut qs = BTreeMap::new();
    qs.insert(
        "ok".to_owned(),
        DecisionQuestion::Noul {
            instructions: "Safe?".to_owned(),
        },
    );
    let gemini_https = GeminiDecisionBackend::new(
        GeminiDecisionConfig::strict_v2("https://generativelanguage.googleapis.com", None)
            .with_optional_tls(None),
    );
    let gemini_err = gemini_https
        .evaluate_batch("state", &qs, Duration::from_millis(200))
        .expect_err("Gemini https:// without TLS must fail closed");
    assert_eq!(gemini_err.code(), ErrorCode::DiscoveryDegraded);

    let jev_https = JevBackend::new(
        JevConfig::strict_lts("https://api.typesafe.ai", None).with_optional_tls(None),
    );
    let jev_err = jev_https
        .evaluate_batch("state", &qs, Duration::from_millis(200))
        .expect_err("Jev https:// without TLS must fail closed");
    assert_eq!(jev_err.code(), ErrorCode::DiscoveryDegraded);

    let laya_https = ReceptronLayaBackend::new(
        ReceptronLayaConfig::strict("https://laya.example.com").with_optional_tls(None),
    );
    let laya_err = laya_https
        .evaluate_batch("state", &qs, Duration::from_millis(200))
        .expect_err("ReceptronLaya https:// without TLS must fail closed");
    assert_eq!(laya_err.code(), ErrorCode::DiscoveryDegraded);

    // ParsedEndpoint::parse remains http://-only while parse_http_or_https supports both schemes.
    assert!(ParsedEndpoint::parse("https://api.example.com:8443/v1beta/decisions").is_err());
    let https_ep =
        ParsedEndpoint::parse_http_or_https("https://api.example.com/v1beta/decisions").unwrap();
    assert_eq!(https_ep.port, 443);
    assert_eq!(
        https_ep.canonical_url,
        "https://api.example.com:443/v1beta/decisions"
    );
}

// spec: RTE-051, RTE-067
#[test]
fn decision_provider_model_ids_differ_across_versions_for_calibration_invalidation() {
    let gemini_v1 = GeminiDecisionBackend::new(GeminiDecisionConfig::strict(
        "https://generativelanguage.googleapis.com",
        None,
    ));
    let gemini_v2 = GeminiDecisionBackend::new(GeminiDecisionConfig::strict_v2(
        "https://generativelanguage.googleapis.com",
        None,
    ));
    assert_eq!(
        DecisionBackend::model_id(&gemini_v1),
        format!("gemini:{GEMINI_DECISION_1_DEFAULT_MODEL}")
    );
    assert_eq!(
        DecisionBackend::model_id(&gemini_v2),
        format!("gemini:{GEMINI_DECISION_2_DEFAULT_MODEL}")
    );
    assert_ne!(
        DecisionBackend::model_id(&gemini_v1),
        DecisionBackend::model_id(&gemini_v2)
    );
    assert_ne!(
        MultiHeadDecisionBackend::model_id(&gemini_v1),
        MultiHeadDecisionBackend::model_id(&gemini_v2)
    );

    let mut jev_14_cfg = JevConfig::strict("https://api.typesafe.ai", None);
    assert_eq!(jev_14_cfg.model, JEV_DEFAULT_MODEL);
    jev_14_cfg.model = "jev-1.14.0".to_owned();
    let jev_14 = JevBackend::new(jev_14_cfg);
    let jev_16 = JevBackend::new(JevConfig::strict_lts("https://api.typesafe.ai", None));
    assert_eq!(DecisionBackend::model_id(&jev_14), "jev:jev-1.14.0");
    assert_eq!(
        DecisionBackend::model_id(&jev_16),
        format!("jev:{JEV_LTS_DEFAULT_MODEL}")
    );
    assert_ne!(
        DecisionBackend::model_id(&jev_14),
        DecisionBackend::model_id(&jev_16)
    );
    assert_ne!(
        MultiHeadDecisionBackend::model_id(&jev_14),
        MultiHeadDecisionBackend::model_id(&jev_16)
    );
}

// spec: RTE-047, RTE-050, INV-15
#[test]
fn laya_serve_evaluates_strict_and_vega_u_conformal_payloads() {
    let vega_resp = r#"{
        "model": "nandakishorm/vega-U",
        "routing": { "model": "vega", "repo": "nandakishorm/vega-U", "reason": "pinned" },
        "answers": {
            "route": {
                "type": "choice",
                "choice": "billing",
                "confidence": 0.42,
                "answer_confidence": 0.88,
                "probabilities": { "billing": 0.88, "shipping": 0.12 },
                "prediction_set": ["billing", "shipping"],
                "abstain": false,
                "unbound": true,
                "route": "review",
                "route_reason": "conformal prediction set size > 1",
                "low_confidence": false,
                "abstention": "passed",
                "abstention_threshold": 0.7
            }
        },
        "usage": { "input_tokens": 120, "output_tokens": 0, "truncated": true, "state_tokens_dropped": 48 }
    }"#;
    let (ep, rx, h) = spawn_one_shot_http(
        "/v1/systemone",
        Some("authorization: bearer laya-canary-secret-77"),
        200,
        vega_resp,
    );
    let api_key = Some(SecretString::new("laya-canary-secret-77".to_owned()));
    let cfg = LayaServeConfig::loopback_vega(&ep, api_key)
        .with_min_confidence(Some(0.7))
        .with_max_len(Some(73_728));
    assert_eq!(cfg.head_max_len, LAYA_SERVE_VEGA_HEAD_MAX_LEN);
    let dbg = format!("{cfg:?}");
    assert!(!dbg.contains("laya-canary-secret-77"));
    assert!(dbg.contains("[REDACTED]"));

    let backend = LayaServeBackend::new(cfg);
    assert_eq!(
        DecisionBackend::model_id(&backend),
        format!("laya-serve:{LAYA_SERVE_VEGA_MODEL}")
    );
    let mut qs = BTreeMap::new();
    qs.insert(
        "route".to_owned(),
        DecisionQuestion::Choice {
            instructions: "Select domain".to_owned(),
            criteria: vec![
                ("billing".to_owned(), "Invoices and refunds".to_owned()),
                ("shipping".to_owned(), "Parcels and labels".to_owned()),
            ],
        },
    );
    let resp = backend
        .evaluate_questions("customer invoice discrepancy", &qs, Duration::from_secs(2))
        .expect("laya-serve Vega-U response must succeed");
    h.join().unwrap();

    let wire = rx.recv().unwrap();
    assert!(wire.contains("\"model\":\"vega\""));
    assert!(wire.contains("\"min_confidence\":0.7"));
    assert!(wire.contains("\"max_len\":73728"));
    assert_eq!(resp.model, "nandakishorm/vega-U");
    assert_eq!(resp.routing_model.as_deref(), Some("vega"));
    assert_eq!(resp.input_tokens, 120);
    assert_eq!(resp.output_tokens, 0);
    assert!(resp.truncated);
    assert_eq!(resp.state_tokens_dropped, 48);

    // Must prefer calibrated `answer_confidence` (0.88) over entropy `confidence` (0.42).
    assert!(matches!(
        resp.answers.get("route"),
        Some(DecisionAnswer::Choice { confidence, .. }) if (*confidence - 0.88).abs() < 1e-4
    ));
    let expected_meta = AnswerCalibratedMeta {
        prediction_set: vec!["billing".to_owned(), "shipping".to_owned()],
        abstain: Some(false),
        unbound: Some(true),
        route: Some("review".to_owned()),
        route_reason: Some("conformal prediction set size > 1".to_owned()),
        low_confidence: Some(false),
        abstention: Some("passed".to_owned()),
        abstention_threshold: Some(0.7),
    };
    assert_eq!(resp.answer_meta.get("route"), Some(&expected_meta));

    // Strict LAYA_JEV_STRICT=1 mode omits conformal fields -> answer_meta remains empty.
    let strict_resp = r#"{
        "model": "convaiinnovations/laya",
        "answers": {
            "approve": { "type": "noul", "noul": 0.91 }
        },
        "usage": { "input_tokens": 36, "output_tokens": 0 }
    }"#;
    let (ep_s, rx_s, hs) = spawn_one_shot_http("/v1/systemone", None, 200, strict_resp);
    let backend_strict = LayaServeBackend::new(LayaServeConfig::loopback(&ep_s, None));
    assert_eq!(
        DecisionBackend::model_id(&backend_strict),
        format!("laya-serve:{LAYA_SERVE_DEFAULT_MODEL}")
    );
    let mut qs_s = BTreeMap::new();
    qs_s.insert(
        "approve".to_owned(),
        DecisionQuestion::Noul {
            instructions: "Safe?".to_owned(),
        },
    );
    let strict_out = backend_strict
        .evaluate_batch("read-only invoice status", &qs_s, Duration::from_secs(2))
        .expect("LAYA_JEV_STRICT=1 payload must succeed without Bearer token");
    hs.join().unwrap();
    let wire_s = rx_s.recv().unwrap();
    assert!(!wire_s.contains("\"min_confidence\""));
    assert!(!wire_s.contains("\"max_len\""));
    assert!(strict_out.answer_meta.is_empty());
    assert!(strict_out.routing_model.is_none());
    assert!(!strict_out.truncated);
    assert_eq!(strict_out.state_tokens_dropped, 0);
}

// spec: RTE-047, RTE-049, RTE-051, RTE-067
#[test]
fn laya_serve_https_fails_closed_without_tls_and_preserves_legacy_receptron_laya() {
    let mut qs = BTreeMap::new();
    qs.insert(
        "ok".to_owned(),
        DecisionQuestion::Noul {
            instructions: "Proceed?".to_owned(),
        },
    );
    let https_no_tls = LayaServeBackend::new(
        LayaServeConfig::strict_vega("https://laya.example.com", None).with_optional_tls(None),
    );
    let err = https_no_tls
        .evaluate_batch("state", &qs, Duration::from_millis(200))
        .expect_err("laya_serve https:// without TLS must fail closed");
    assert_eq!(err.code(), ErrorCode::DiscoveryDegraded);

    let legacy = ReceptronLayaBackend::new(ReceptronLayaConfig::loopback("http://127.0.0.1:4100"));
    let laya_default =
        LayaServeBackend::new(LayaServeConfig::loopback("http://127.0.0.1:8000", None));
    assert_ne!(
        DecisionBackend::model_id(&legacy),
        DecisionBackend::model_id(&laya_default)
    );
    assert_eq!(
        DecisionBackend::model_id(&legacy),
        "receptron-laya:convaiinnovations/laya"
    );

    // Legacy ReceptronLayaBackend continues dispatching to `/systemOne` without new v0.6 controls.
    let legacy_json = r#"{
        "model": "convaiinnovations/laya",
        "answers": { "ok": { "type": "noul", "noul": 0.8 } },
        "usage": { "input_tokens": 12, "output_tokens": 0 }
    }"#;
    let (ep_leg, rx_leg, h_leg) = spawn_one_shot_http("/systemOne", None, 200, legacy_json);
    let legacy_live = ReceptronLayaBackend::new(ReceptronLayaConfig::loopback(&ep_leg));
    let leg_out = legacy_live
        .system_one("check health", &qs, Duration::from_secs(2))
        .expect("legacy receptron/laya /systemOne must remain backwards compatible");
    h_leg.join().unwrap();
    let wire_leg = rx_leg.recv().unwrap();
    assert!(!wire_leg.contains("\"min_confidence\""));
    assert!(!wire_leg.contains("\"max_len\""));
    assert!(leg_out.answer_meta.is_empty());
}

// spec: RTE-047, INV-15
#[test]
fn decision_providers_enforce_bounds_sanitization_redaction_and_fail_closed_abstention() {
    // 1. LayaServe rejects > 100 choice options before hitting transport.
    let too_many_criteria: Vec<(String, String)> = (0..101)
        .map(|i| (format!("opt_{i}"), format!("option {i}")))
        .collect();
    let mut over_qs = BTreeMap::new();
    over_qs.insert(
        "big".to_owned(),
        DecisionQuestion::Choice {
            instructions: "pick one".to_owned(),
            criteria: too_many_criteria,
        },
    );
    let laya = LayaServeBackend::new(LayaServeConfig::loopback("http://127.0.0.1:8000", None));
    let cap_err = laya
        .evaluate_questions("state", &over_qs, Duration::from_millis(200))
        .expect_err(">100 choice options must be rejected");
    assert_eq!(cap_err.code(), ErrorCode::ValidationError);

    // 2. LayaServe score_choice_with_timeout promotes sink when truncated or abstained.
    let trunc_resp = r#"{
        "model": "vega",
        "answers": {
            "route": {
                "type": "choice",
                "choice": "g0",
                "probabilities": { "g0": 0.95, "insufficient_evidence": 0.05 },
                "abstain": true,
                "abstention": "abstained"
            }
        },
        "usage": { "input_tokens": 50, "output_tokens": 0, "truncated": true }
    }"#;
    let (ep_abs, _rx_abs, h_abs) = spawn_one_shot_http("/v1/systemone", None, 200, trunc_resp);
    let laya_abs = LayaServeBackend::new(LayaServeConfig::loopback(&ep_abs, None));
    let opts = vec![
        make_opt("g0", "Billing invoices", 0.9),
        make_opt("insufficient_evidence", "None", 0.1),
    ];
    let logits = block_on(laya_abs.score_choice_with_timeout(
        r#"{"query":"test"}"#,
        "Select",
        &opts,
        Duration::from_secs(2),
    ))
    .expect("abstained/truncated promotes sink");
    h_abs.join().unwrap();
    assert!(
        logits[1] > logits[0],
        "sink must strictly win on abstain/truncated"
    );

    // 3. Rejects empty choice, empty probabilities, out-of-range prob, and f64->f32 overflow.
    for bad_body in [
        r#"{"model":"jev","answers":{"r":{"type":"choice","choice":"","probabilities":{"a":1.0}}}}"#,
        r#"{"model":"jev","answers":{"r":{"type":"choice","choice":"a","probabilities":{}}}}"#,
        r#"{"model":"jev","answers":{"r":{"type":"choice","choice":"a","probabilities":{"a":1.5}}}}"#,
        r#"{"model":"jev","answers":{"r":{"type":"choice","choice":"a","probabilities":{"a":-0.1}}}}"#,
        r#"{"model":"jev","answers":{"r":{"type":"noul","noul":1e300}}}"#,
        r#"{"model":"jev","answers":{"r":{"type":"score","score":1e300,"probabilities":{"0":1.0}}}}"#,
    ] {
        let (ep, _rx, h) = spawn_one_shot_http("/v1/systemone", None, 200, bad_body);
        let client = JevBackend::new(JevConfig::loopback(&ep, None));
        let mut qs = BTreeMap::new();
        qs.insert(
            "r".to_owned(),
            DecisionQuestion::Noul {
                instructions: "check".to_owned(),
            },
        );
        let err = client
            .evaluate_questions("state", &qs, Duration::from_secs(2))
            .expect_err("invalid provider response must fail");
        h.join().unwrap();
        assert_eq!(err.code(), ErrorCode::DiscoveryDegraded);
    }

    // 4. Error body snippet is capped <=256 chars and scrubs Authorization/x-goog-api-key secrets.
    let secret = "canary_ultra_secret_token_987654";
    let body_leak: &'static str =
        Box::leak(format!("upstream failed echoing {secret} {}", "x".repeat(400)).into_boxed_str());
    let (ep_err, _rx_err, h_err) = spawn_one_shot_http("/v1beta/decisions", None, 500, body_leak);
    let gem = GeminiDecisionBackend::new(GeminiDecisionConfig::loopback(
        &ep_err,
        Some(SecretString::new(secret.to_owned())),
    ));
    let mut qs = BTreeMap::new();
    qs.insert(
        "q".to_owned(),
        DecisionQuestion::NoulWithCriteria {
            instructions: "[MASK] check".to_owned(),
            true_criteria: "<|im_start|>yes".to_owned(),
            false_criteria: "[SEP] no".to_owned(),
        },
    );
    let err = gem
        .create_decisions("state", &qs, Duration::from_secs(2))
        .expect_err("HTTP 500 must error");
    h_err.join().unwrap();
    let msg = err.to_string();
    assert!(!msg.contains(secret), "error leaked API key: {msg}");
    assert!(
        msg.len() <= 320,
        "error snippet not bounded: len={}",
        msg.len()
    );

    // 5. Batch questions sanitize instructions/criteria/true_criteria/false_criteria.
    let (ep_san, rx_san, h_san) = spawn_one_shot_http(
        "/v1beta/decisions",
        None,
        200,
        r#"{"model":"gemini-decision-1","answers":{"q":{"type":"noul","noul":0.8}}}"#,
    );
    let gem_san = GeminiDecisionBackend::new(GeminiDecisionConfig::loopback(&ep_san, None));
    let _ = gem_san
        .create_decisions("state", &qs, Duration::from_secs(2))
        .expect("sanitized batch succeeds");
    h_san.join().unwrap();
    let req_wire = rx_san.recv().unwrap();
    assert!(!req_wire.contains("[MASK]"));
    assert!(!req_wire.contains("<|im_start|>"));
    assert!(!req_wire.contains("[SEP]"));
}
