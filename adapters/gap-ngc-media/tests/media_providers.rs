//! Integration tests for AI video/film provider connectors (`MED-009`..`MED-014`, `ADR-066`).

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use futures_util::StreamExt;
use gap_core::config::{BranchAuthSpec, MediaBranchSpec, MediaProviderKind, MediaProviderSpec};
use gap_core::error::NgcErrorCode;
use gap_ngc_media::{
    MediaConnector, MediaConnectorConfig, OP_MEDIA_GENERATE_CLIP, OP_MEDIA_JOB_STATUS,
    OP_MEDIA_LIST_PROVIDERS, ProviderAuth, ProviderRuntimeConfig,
};
use gap_ngc_sdk::connector::{CallScope, Connector};
use gap_ngc_sdk::json::from_json_str;
use gap_proto::ngc::v1::{
    CallContext, MutateRequest, MutationOutcome, QueryRequest, query_response,
};
use gap_sec::vault::Redactor;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::time::Instant;

// Minimal valid ftyp MP4 header recognized by `detect_mime_from_bytes` (`video/mp4`).
const TINY_MP4: &[u8] = b"\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00mp42isom\x00\x00\x00\x08free";

async fn spawn_mock_provider(
    kind: MediaProviderKind,
    expected_bearer: Option<&'static str>,
    fail_reason: Option<&'static str>,
    bad_bytes: bool,
) -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let base_url = format!("http://{addr}");
    let base_clone = base_url.clone();
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_bg = Arc::clone(&calls);

    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let base = base_clone.clone();
            let calls_req = Arc::clone(&calls_bg);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 64 * 1024];
                let Ok(n) = sock.read(&mut buf).await else {
                    return;
                };
                if n == 0 {
                    return;
                }
                calls_req.fetch_add(1, Ordering::SeqCst);
                let req = String::from_utf8_lossy(&buf[..n]);
                let mut lines = req.lines();
                let first = lines.next().unwrap_or("");
                let mut parts = first.split_whitespace();
                let method = parts.next().unwrap_or("");
                let path = parts.next().unwrap_or("");

                if let Some(tok) = expected_bearer {
                    let ok = req.lines().any(|l| {
                        l.split_once(':').is_some_and(|(k, v)| {
                            k.eq_ignore_ascii_case("authorization")
                                && v.trim() == format!("Bearer {tok}")
                        })
                    });
                    if !ok {
                        let body = format!(r#"{{"error":"missing bearer {tok}"}}"#);
                        let resp = format!(
                            "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                        return;
                    }
                }

                if path.starts_with("/artifact")
                    || path.starts_with("/view?")
                    || path.ends_with("/artifact")
                {
                    let payload: &[u8] = if bad_bytes {
                        b"NOT_A_VALID_MEDIA_FILE"
                    } else {
                        TINY_MP4
                    };
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: video/mp4\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        payload.len()
                    );
                    let _ = sock.write_all(hdr.as_bytes()).await;
                    let _ = sock.write_all(payload).await;
                    return;
                }

                let body_val = match (kind, method, path) {
                    (MediaProviderKind::Comfyui, "POST", "/prompt") => {
                        json!({"prompt_id": "cfy-1"})
                    }
                    (MediaProviderKind::Comfyui, "GET", p) if p.starts_with("/history/") => {
                        if let Some(err) = fail_reason {
                            json!({"cfy-1": {"status": {"status_str": "error", "msg": err}}})
                        } else {
                            json!({"cfy-1": {"outputs": {"9": {"videos": [{"filename": "clip.mp4", "subfolder": "", "type": "output", "mime_type": "video/mp4"}]}}}})
                        }
                    }
                    (MediaProviderKind::Veo, "POST", p) if p.contains("predictLongRunning") => {
                        json!({"name": "ops/veo-1"})
                    }
                    (MediaProviderKind::Veo, "GET", p) if p.starts_with("/v1beta/ops/") => {
                        json!({
                            "done": true,
                            "response": {"videoUri": format!("{base}/artifact/veo.mp4")},
                            "metadata": {"costSpentMicros": 50_000}
                        })
                    }
                    (MediaProviderKind::Kling, "POST", "/v1/videos/text2video") => {
                        json!({"data": {"task_id": "kl-1"}})
                    }
                    (MediaProviderKind::Kling, "GET", p)
                        if p.starts_with("/v1/videos/text2video/") =>
                    {
                        json!({"data": {"task_status": "succeed", "video_url": format!("{base}/artifact/kling.mp4")}})
                    }
                    (MediaProviderKind::Omnistudio, "POST", "/v1/jobs/render") => {
                        json!({"job_id": "omni-1"})
                    }
                    (MediaProviderKind::Omnistudio, "GET", p) if p.starts_with("/v1/jobs/") => {
                        json!({"status": "succeeded", "artifact_url": format!("{base}/v1/jobs/omni-1/artifact"), "mime_type": "video/mp4"})
                    }
                    (_, "POST", p) if p.contains("cancel") || p == "/interrupt" => {
                        json!({"ok": true})
                    }
                    _ => json!({"error": "unhandled mock route"}),
                };
                let bs = body_val.to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{bs}",
                    bs.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });
    (base_url, calls)
}

fn provider_cfg(
    id: &str,
    kind: MediaProviderKind,
    endpoint: String,
    cost_per_sec: u64,
    auth: ProviderAuth,
    redactor: Arc<Redactor>,
) -> ProviderRuntimeConfig {
    ProviderRuntimeConfig {
        spec: MediaProviderSpec {
            id: id.to_owned(),
            kind,
            endpoint,
            auth: BranchAuthSpec::default(),
            allow_loopback: true,
            egress_allow: Vec::new(),
            timeout_ms: Some(5_000),
            poll_interval_ms: Some(10),
            max_poll_attempts: Some(4),
            cost_per_second_micros: cost_per_sec,
            tls_ca_secret: None,
            tls_cert_secret: None,
            tls_key_secret: None,
        },
        auth,
        tls: None,
        redactor,
        max_artifact_bytes: 1024 * 1024,
    }
}

fn test_scope(tenant: &str) -> CallScope {
    let mut s = CallScope::for_test(Instant::now() + std::time::Duration::from_secs(15));
    s.tenant_id = tenant.to_owned();
    s
}

fn args_struct(val: Value) -> prost_types::Struct {
    from_json_str(&val.to_string()).expect("struct")
}

// spec: MED-009, MED-010, MED-011, MED-012, MED-013, MED-014
// (ADR-066)
#[tokio::test]
async fn all_four_providers_generate_verified_artifact_refs() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let redactor = Arc::new(Redactor::new());
    let (u_cfy, _) = spawn_mock_provider(MediaProviderKind::Comfyui, None, None, false).await;
    let (u_veo, _) =
        spawn_mock_provider(MediaProviderKind::Veo, Some("veo-sec-999"), None, false).await;
    let (u_klg, _) = spawn_mock_provider(MediaProviderKind::Kling, None, None, false).await;
    let (u_omn, _) = spawn_mock_provider(MediaProviderKind::Omnistudio, None, None, false).await;

    let mut cfg = MediaConnectorConfig::from_branch_spec(
        "media-ai",
        tmp.path().to_path_buf(),
        MediaBranchSpec {
            workspace_dir: ".".to_owned(),
            ffmpeg_bin: None,
            ffprobe_bin: None,
            remotion_bin: None,
            max_cost_micros: 200_000,
            require_approval_above_micros: 150_000,
            providers: Vec::new(),
        },
    );
    cfg.redactor = Arc::clone(&redactor);
    cfg.providers = vec![
        provider_cfg(
            "cfy",
            MediaProviderKind::Comfyui,
            u_cfy,
            1_000,
            ProviderAuth::None,
            Arc::clone(&redactor),
        ),
        provider_cfg(
            "veo",
            MediaProviderKind::Veo,
            u_veo,
            5_000,
            ProviderAuth::Bearer("veo-sec-999".to_owned()),
            Arc::clone(&redactor),
        ),
        provider_cfg(
            "klg",
            MediaProviderKind::Kling,
            u_klg,
            2_000,
            ProviderAuth::None,
            Arc::clone(&redactor),
        ),
        provider_cfg(
            "omn",
            MediaProviderKind::Omnistudio,
            u_omn,
            3_000,
            ProviderAuth::None,
            Arc::clone(&redactor),
        ),
    ];
    let conn = MediaConnector::new(cfg).expect("connector");

    // List providers.
    let mut ls = conn
        .query(
            QueryRequest {
                operation: OP_MEDIA_LIST_PROVIDERS.to_owned(),
                ..QueryRequest::default()
            },
            test_scope("tenant-a"),
        )
        .await
        .expect("list");
    let first = ls.next().await.expect("chunk").expect("ok");
    let Some(query_response::Chunk::Rows(rs)) = first.chunk else {
        panic!("expected rows");
    };
    assert_eq!(rs.rows.len(), 4);

    // Run clip generation across all 4 providers & confirm tenant-isolated verified ArtifactRef.
    for pid in ["cfy", "veo", "klg", "omn"] {
        let mut_res = conn
            .mutate(
                MutateRequest {
                    ctx: Some(CallContext {
                        tenant_id: "tenant-a".to_owned(),
                        idempotency_key: format!("idem-{pid}"),
                        ..CallContext::default()
                    }),
                    operation: OP_MEDIA_GENERATE_CLIP.to_owned(),
                    arguments: Some(args_struct(json!({
                        "providerId": pid,
                        "prompt": "A serene sunrise over mountains",
                        "durationSecs": 4
                    }))),
                    ..MutateRequest::default()
                },
                test_scope("tenant-a"),
            )
            .await
            .unwrap_or_else(|e| panic!("provider {pid} failed: {}", e.message()));
        assert_eq!(mut_res.outcome, MutationOutcome::OutcomeApplied as i32);
        let debug_str = format!("{mut_res:?}");
        assert!(debug_str.contains("video/mp4"), "{pid} missing mp4 mime");
        assert!(
            debug_str.contains("renders/t-"),
            "{pid} missing tenant render path"
        );
        assert!(
            !debug_str.contains("data:"),
            "{pid} must not inline base64 data URIs"
        );
    }

    // Cross-tenant job lookup must fail (`INV-09`).
    let req_hash = gap_sec::authn::crypto::hex_encode(&gap_sec::authn::crypto::blake3_hash(
        b"cfy\x00A serene sunrise over mountains\x004\x00\x00\x00",
    ));
    let jid = format!("gen-cfy-{}", &req_hash[..12]);
    let cross_err = match conn
        .query(
            QueryRequest {
                operation: OP_MEDIA_JOB_STATUS.to_owned(),
                arguments: Some(args_struct(json!({"jobId": jid}))),
                ..QueryRequest::default()
            },
            test_scope("tenant-b"),
        )
        .await
    {
        Err(e) => e,
        Ok(_) => panic!("cross-tenant lookup must fail"),
    };
    assert_eq!(cross_err.code, NgcErrorCode::NotFound);
}

// spec: MED-011, MED-013, MED-014
#[tokio::test]
async fn pre_dispatch_cost_cap_bad_magic_and_error_redaction() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let redactor = Arc::new(Redactor::new());
    let (u_bad, bad_calls) =
        spawn_mock_provider(MediaProviderKind::Comfyui, None, None, true).await;
    let (u_fail, _) = spawn_mock_provider(
        MediaProviderKind::Comfyui,
        None,
        Some("boom </gap:untrusted> secret-tok-xyz"),
        false,
    )
    .await;
    let (u_auth, auth_calls) =
        spawn_mock_provider(MediaProviderKind::Veo, Some("secret-tok-xyz"), None, false).await;

    let mut cfg = MediaConnectorConfig::from_branch_spec(
        "media-guard",
        tmp.path().to_path_buf(),
        MediaBranchSpec {
            workspace_dir: ".".to_owned(),
            ffmpeg_bin: None,
            ffprobe_bin: None,
            remotion_bin: None,
            max_cost_micros: 10_000,
            require_approval_above_micros: 5_000,
            providers: Vec::new(),
        },
    );
    cfg.redactor = Arc::clone(&redactor);
    cfg.providers = vec![
        provider_cfg(
            "expensive",
            MediaProviderKind::Veo,
            u_auth.clone(),
            10_000,
            ProviderAuth::Bearer("secret-tok-xyz".to_owned()),
            Arc::clone(&redactor),
        ),
        provider_cfg(
            "badmagic",
            MediaProviderKind::Comfyui,
            u_bad,
            100,
            ProviderAuth::None,
            Arc::clone(&redactor),
        ),
        provider_cfg(
            "failprov",
            MediaProviderKind::Comfyui,
            u_fail,
            100,
            ProviderAuth::None,
            Arc::clone(&redactor),
        ),
        provider_cfg(
            "badauth",
            MediaProviderKind::Veo,
            u_auth,
            100,
            ProviderAuth::Bearer("wrong".to_owned()),
            Arc::clone(&redactor),
        ),
    ];
    let conn = MediaConnector::new(cfg).expect("connector");

    // 1. Over-budget clip fails closed BEFORE any HTTP call (0 calls!).
    let budget_err = conn
        .mutate(
            MutateRequest {
                operation: OP_MEDIA_GENERATE_CLIP.to_owned(),
                arguments: Some(args_struct(json!({
                    "providerId": "expensive",
                    "prompt": "expensive shot",
                    "durationSecs": 5
                }))),
                ..MutateRequest::default()
            },
            test_scope("tenant-a"),
        )
        .await
        .expect_err("must reject over budget");
    assert!(budget_err.message().contains("budget") || budget_err.message().contains("max_cost"));
    assert_eq!(auth_calls.load(Ordering::SeqCst), 0);

    // 2. Bad magic bytes rejected (`MED-013`).
    let magic_err = conn
        .mutate(
            MutateRequest {
                operation: OP_MEDIA_GENERATE_CLIP.to_owned(),
                arguments: Some(args_struct(json!({
                    "providerId": "badmagic",
                    "prompt": "bad bytes",
                    "durationSecs": 1
                }))),
                ..MutateRequest::default()
            },
            test_scope("tenant-a"),
        )
        .await
        .expect_err("bad magic bytes must fail");
    assert!(magic_err.message().contains("magic-byte"));
    assert!(bad_calls.load(Ordering::SeqCst) > 0);

    // 3. Provider failure reason is spotlighted & redacted (`MED-014`).
    let fail_err = conn
        .mutate(
            MutateRequest {
                operation: OP_MEDIA_GENERATE_CLIP.to_owned(),
                arguments: Some(args_struct(json!({
                    "providerId": "failprov",
                    "prompt": "fail",
                    "durationSecs": 1
                }))),
                ..MutateRequest::default()
            },
            test_scope("tenant-a"),
        )
        .await
        .expect_err("provider failure");
    assert!(fail_err.message().contains("gap:untrusted"));
    assert!(!fail_err.message().contains("secret-tok-xyz"));

    // 4. Auth error redacts configured provider secret (`INV-15`).
    let auth_err = conn
        .mutate(
            MutateRequest {
                operation: OP_MEDIA_GENERATE_CLIP.to_owned(),
                arguments: Some(args_struct(json!({
                    "providerId": "badauth",
                    "prompt": "auth",
                    "durationSecs": 1
                }))),
                ..MutateRequest::default()
            },
            test_scope("tenant-a"),
        )
        .await
        .expect_err("401");
    assert!(!auth_err.message().contains("secret-tok-xyz"));

    let _ = BTreeMap::<String, String>::new();
}
