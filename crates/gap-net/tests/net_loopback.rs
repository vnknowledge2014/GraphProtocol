//! Loopback HTTPS/mTLS, in-handshake SPIFFE pin, `http_body_util::Limited`, HTTP/1.1 & HTTP/2,
//! redirect hardening, and blocking bridge tests for `gap-net` (`ADR-033`, `SEC-075`, `SEC-076`,
//! `FED-008`).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::Router;
use axum::extract::Request as AxumRequest;
use axum::http::header::{AUTHORIZATION, COOKIE, LOCATION};
use axum::http::{HeaderValue, StatusCode, Version};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use bytes::Bytes;
use gap_net::{
    GapNetError, HttpClient, HttpRequest, TlsClientConfig, TlsServerAcceptor,
    extract_cert_identity_from_der, extract_san_uris_from_der, extract_spiffe_ids_from_der,
};
use gap_sec::egress::{EgressError, EgressPolicy};
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder;
use hyper_util::service::TowerToHyperService;
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, DnType, IsCa, KeyPair, SanType};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

struct TestPki {
    ca_pem: String,
    srv_cert_pem: String,
    srv_key_pem: String,
    srv_cert_der: Vec<u8>,
    cli_cert_pem: String,
    cli_key_pem: String,
}

fn build_test_pki(server_spiffe: Option<&str>) -> TestPki {
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_key = KeyPair::generate().unwrap();
    let ca = CertifiedIssuer::self_signed(ca_params, ca_key).unwrap();
    let ca_pem = ca.pem();

    let mut srv_params =
        CertificateParams::new(vec!["localhost".to_owned(), "127.0.0.1".to_owned()]).unwrap();
    srv_params
        .distinguished_name
        .push(DnType::CommonName, "gap-test-peer");
    srv_params
        .distinguished_name
        .push(DnType::OrganizationName, "GAP");
    if let Some(uri) = server_spiffe {
        srv_params
            .subject_alt_names
            .push(SanType::URI(uri.try_into().unwrap()));
    }
    srv_params.subject_alt_names.push(SanType::URI(
        "https://example.invalid/meta".try_into().unwrap(),
    ));
    let srv_key = KeyPair::generate().unwrap();
    let srv_cert = srv_params.signed_by(&srv_key, &ca).unwrap();

    let mut cli_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    cli_params.subject_alt_names = vec![SanType::URI(
        "spiffe://cluster.local/ns/gap/sa/agg".try_into().unwrap(),
    )];
    let cli_key = KeyPair::generate().unwrap();
    let cli_cert = cli_params.signed_by(&cli_key, &ca).unwrap();

    TestPki {
        ca_pem,
        srv_cert_pem: srv_cert.pem(),
        srv_key_pem: srv_key.serialize_pem(),
        srv_cert_der: srv_cert.der().to_vec(),
        cli_cert_pem: cli_cert.pem(),
        cli_key_pem: cli_key.serialize_pem(),
    }
}

async fn spawn_tls_axum_server(
    app: Router,
    acceptor: TlsServerAcceptor,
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
                    let Ok((stream, _)) = accepted else {
                        break;
                    };
                    let acc = acceptor.clone();
                    let app_clone = app.clone();
                    let b = builder.clone();
                    tokio::spawn(async move {
                        if let Ok(tls_stream) = acc.accept(stream).await {
                            let _ = b
                                .serve_connection(
                                    TokioIo::new(tls_stream),
                                    TowerToHyperService::new(app_clone),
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

async fn spawn_plain_axum_server(
    app: Router,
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
                    let Ok((stream, _)) = accepted else {
                        break;
                    };
                    let app_clone = app.clone();
                    let b = builder.clone();
                    tokio::spawn(async move {
                        let _ = b
                            .serve_connection(
                                TokioIo::new(stream),
                                TowerToHyperService::new(app_clone),
                            )
                            .await;
                    });
                }
            }
        }
    });
    (addr, stop_tx, handle)
}

// spec: FED-008
#[test]
fn x509_parser_extracts_spiffe_ids_san_uris_and_subject_dn_and_rejects_malformed_der() {
    let pki = build_test_pki(Some("spiffe://cluster.local/ns/gap/sa/peer-alpha"));

    let spiffe_ids = extract_spiffe_ids_from_der(&pki.srv_cert_der).unwrap();
    assert_eq!(
        spiffe_ids,
        vec!["spiffe://cluster.local/ns/gap/sa/peer-alpha".to_owned()]
    );

    let all_uris = extract_san_uris_from_der(&pki.srv_cert_der).unwrap();
    assert_eq!(all_uris.len(), 2);
    assert!(all_uris.contains(&"spiffe://cluster.local/ns/gap/sa/peer-alpha".to_owned()));
    assert!(all_uris.contains(&"https://example.invalid/meta".to_owned()));

    let identity = extract_cert_identity_from_der(&pki.srv_cert_der).unwrap();
    assert_eq!(identity.san_uris, all_uris);
    assert_eq!(
        identity.subject_dn.as_deref(),
        Some("CN=gap-test-peer,O=GAP")
    );

    // Malformed DER and trailing bytes must fail cleanly without panicking.
    assert!(matches!(
        extract_spiffe_ids_from_der(b"\x30\x02\x05"),
        Err(GapNetError::CertificateParse(_))
    ));
    let mut with_trailing = pki.srv_cert_der.clone();
    with_trailing.extend_from_slice(&[0x00, 0x01]);
    assert!(matches!(
        extract_spiffe_ids_from_der(&with_trailing),
        Err(GapNetError::CertificateParse(_))
    ));
}

// spec: SEC-075, FED-008
#[tokio::test]
async fn https_mtls_http2_and_http1_round_trip_and_untrusted_ca_rejection() {
    let pki = build_test_pki(Some("spiffe://cluster.local/ns/gap/sa/peer-alpha"));
    let acceptor = TlsServerAcceptor::from_pem(
        pki.srv_cert_pem.as_bytes(),
        pki.srv_key_pem.as_bytes(),
        Some(pki.ca_pem.as_bytes()),
        true,
        vec![b"h2".to_vec(), b"http/1.1".to_vec()],
    )
    .unwrap();

    let app = Router::new().route(
        "/echo",
        post(|body: Bytes| async move { (StatusCode::OK, [("x-gap-echo", "yes")], body) }),
    );
    let (addr, stop_tx, srv_handle) = spawn_tls_axum_server(app, acceptor).await;
    let url = format!("https://localhost:{}/echo", addr.port());
    let policy = EgressPolicy::loopback_dev();

    // 1. Missing TLS config on https:// fails closed.
    let no_tls_client = HttpClient::new(policy.clone());
    let err = no_tls_client
        .send(HttpRequest::post(&url, Bytes::from_static(b"hello")))
        .await
        .unwrap_err();
    assert_eq!(err, GapNetError::MissingTlsConfig);

    // 2. Default ALPN (`["h2", "http/1.1"]`) negotiates HTTP/2 over mTLS.
    let tls_h2 = TlsClientConfig::from_pem(
        pki.ca_pem.as_bytes(),
        Some(pki.cli_cert_pem.as_bytes()),
        Some(pki.cli_key_pem.as_bytes()),
    )
    .unwrap();
    let client_h2 = HttpClient::new(policy.clone()).with_tls(tls_h2.clone());
    let resp_h2 = client_h2
        .send(HttpRequest::post(&url, Bytes::from_static(b"hello-h2")))
        .await
        .unwrap();
    assert_eq!(resp_h2.status, StatusCode::OK);
    assert_eq!(resp_h2.version, Version::HTTP_2);
    assert_eq!(resp_h2.body.as_ref(), b"hello-h2");
    assert_eq!(
        resp_h2.headers.get("x-gap-echo").unwrap().to_str().unwrap(),
        "yes"
    );

    // 3. Explicit HTTP/1.1 ALPN negotiates HTTP/1.1 over mTLS.
    let tls_h1 = tls_h2.with_alpn(vec![b"http/1.1".to_vec()]);
    let client_h1 = HttpClient::new(policy.clone()).with_tls(tls_h1);
    let resp_h1 = client_h1
        .send(HttpRequest::post(&url, Bytes::from_static(b"hello-h1")))
        .await
        .unwrap();
    assert_eq!(resp_h1.status, StatusCode::OK);
    assert_eq!(resp_h1.version, Version::HTTP_11);
    assert_eq!(resp_h1.body.as_ref(), b"hello-h1");

    // 4. Blocking bridge works both inside `tokio::task::spawn_blocking` AND on a non-Tokio thread.
    let client_for_blocking = client_h2.clone();
    let url_for_blocking = url.clone();
    let blocking_resp = tokio::task::spawn_blocking(move || {
        client_for_blocking.send_blocking(HttpRequest::post(
            &url_for_blocking,
            Bytes::from_static(b"hello-sync-tokio"),
        ))
    })
    .await
    .unwrap()
    .unwrap();
    assert_eq!(blocking_resp.status, StatusCode::OK);
    assert_eq!(blocking_resp.body.as_ref(), b"hello-sync-tokio");

    let client_for_std = client_h2.clone();
    let url_for_std = url.clone();
    let (std_tx, std_rx) = oneshot::channel();
    std::thread::spawn(move || {
        let res = client_for_std.send_blocking(HttpRequest::post(
            &url_for_std,
            Bytes::from_static(b"hello-sync-std"),
        ));
        let _ = std_tx.send(res);
    });
    let std_resp = std_rx.await.unwrap().unwrap();
    assert_eq!(std_resp.status, StatusCode::OK);
    assert_eq!(std_resp.body.as_ref(), b"hello-sync-std");

    // 5. Untrusted CA fails TLS handshake cleanly.
    let other_pki = build_test_pki(None);
    let wrong_tls = TlsClientConfig::from_pem(
        other_pki.ca_pem.as_bytes(),
        Some(pki.cli_cert_pem.as_bytes()),
        Some(pki.cli_key_pem.as_bytes()),
    )
    .unwrap();
    let wrong_client = HttpClient::new(policy).with_tls(wrong_tls);
    let err = wrong_client
        .send(HttpRequest::post(&url, Bytes::from_static(b"nope")))
        .await
        .unwrap_err();
    assert!(
        matches!(err, GapNetError::TlsHandshake(_)),
        "expected TlsHandshake for untrusted CA, got: {err:?}"
    );

    let _ = stop_tx.send(());
    let _ = srv_handle.await;
}

// spec: FED-008, SEC-075
#[tokio::test]
async fn in_handshake_spiffe_pin_matches_and_aborts_mismatch_before_application_data() {
    let expected_spiffe = "spiffe://cluster.local/ns/gap/sa/expected-peer";
    let pki_expected = build_test_pki(Some(expected_spiffe));
    let pki_no_spiffe = build_test_pki(None);

    let hits = Arc::new(AtomicUsize::new(0));
    let hits_ok = Arc::clone(&hits);
    let app_ok = Router::new().route(
        "/secret",
        get(move || {
            let h = Arc::clone(&hits_ok);
            async move {
                h.fetch_add(1, Ordering::SeqCst);
                "ok"
            }
        }),
    );
    let acc_expected = TlsServerAcceptor::from_pem(
        pki_expected.srv_cert_pem.as_bytes(),
        pki_expected.srv_key_pem.as_bytes(),
        None,
        false,
        vec![b"h2".to_vec(), b"http/1.1".to_vec()],
    )
    .unwrap();
    let (addr_ok, stop_ok, h_ok) = spawn_tls_axum_server(app_ok, acc_expected).await;

    let base_tls = TlsClientConfig::from_pem(pki_expected.ca_pem.as_bytes(), None, None).unwrap();
    let policy = EgressPolicy::loopback_dev();

    // 1. Exact SPIFFE pin match succeeds.
    let matching_tls = base_tls
        .with_pinned_spiffe_id(Some(expected_spiffe.to_owned()))
        .unwrap();
    let matching_client = HttpClient::new(policy.clone()).with_tls(matching_tls);
    let resp = matching_client
        .send(HttpRequest::get(format!(
            "https://localhost:{}/secret",
            addr_ok.port()
        )))
        .await
        .unwrap();
    assert_eq!(resp.status, StatusCode::OK);
    assert_eq!(resp.body.as_ref(), b"ok");
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // 2. Mismatched SPIFFE pin aborts inside the TLS handshake — handler NEVER runs!
    let mismatch_tls = base_tls
        .with_pinned_spiffe_id(Some(
            "spiffe://cluster.local/ns/gap/sa/other-peer".to_owned(),
        ))
        .unwrap();
    let mismatch_client = HttpClient::new(policy.clone()).with_tls(mismatch_tls);
    let err = mismatch_client
        .send(
            HttpRequest::get(format!("https://localhost:{}/secret", addr_ok.port()))
                .with_bearer_token("must-never-leave-client")
                .unwrap(),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            GapNetError::SpiffePinMismatch { ref expected }
                if expected == "spiffe://cluster.local/ns/gap/sa/other-peer"
        ),
        "expected SpiffePinMismatch, got: {err:?}"
    );
    // Give server task a brief tick; handler count must remain 1 (no HTTP bytes reached server).
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(
        hits.load(Ordering::SeqCst),
        1,
        "in-handshake SPIFFE pin failure must prevent any HTTP request from reaching the server"
    );

    // 3. Server certificate lacking any SPIFFE URI SAN also aborts inside handshake.
    let no_spiffe_hits = Arc::new(AtomicUsize::new(0));
    let no_spiffe_hits_c = Arc::clone(&no_spiffe_hits);
    let app_no_spiffe = Router::new().route(
        "/secret",
        get(move || {
            let h = Arc::clone(&no_spiffe_hits_c);
            async move {
                h.fetch_add(1, Ordering::SeqCst);
                "nope"
            }
        }),
    );
    let acc_no_spiffe = TlsServerAcceptor::from_pem(
        pki_no_spiffe.srv_cert_pem.as_bytes(),
        pki_no_spiffe.srv_key_pem.as_bytes(),
        None,
        false,
        vec![b"http/1.1".to_vec()],
    )
    .unwrap();
    let (addr_none, stop_none, h_none) = spawn_tls_axum_server(app_no_spiffe, acc_no_spiffe).await;
    let tls_for_none = TlsClientConfig::from_pem(pki_no_spiffe.ca_pem.as_bytes(), None, None)
        .unwrap()
        .with_pinned_spiffe_id(Some(expected_spiffe.to_owned()))
        .unwrap();
    let client_none = HttpClient::new(policy).with_tls(tls_for_none);
    let err_none = client_none
        .send(HttpRequest::get(format!(
            "https://localhost:{}/secret",
            addr_none.port()
        )))
        .await
        .unwrap_err();
    assert!(
        matches!(err_none, GapNetError::SpiffePinMismatch { .. }),
        "absent SPIFFE SAN must fail handshake with SpiffePinMismatch, got: {err_none:?}"
    );
    assert_eq!(no_spiffe_hits.load(Ordering::SeqCst), 0);

    let _ = stop_ok.send(());
    let _ = stop_none.send(());
    let _ = h_ok.await;
    let _ = h_none.await;
}

// spec: SEC-075, SEC-076
#[tokio::test]
async fn limited_body_cap_and_redirect_ssrf_and_downgrade_protection() {
    let pki = build_test_pki(None);

    // Plain loopback server for body-cap, metadata-redirect, and cross-origin header stripping tests.
    let plain_app = Router::new()
        .route("/big", get(|| async { "x".repeat(512) }))
        .route(
            "/redirect-metadata",
            get(|| async {
                (
                    StatusCode::FOUND,
                    [(
                        LOCATION,
                        HeaderValue::from_static("http://169.254.169.254/latest"),
                    )],
                    "",
                )
            }),
        )
        .route(
            "/redirect-loop",
            get(|| async {
                (
                    StatusCode::FOUND,
                    [(LOCATION, HeaderValue::from_static("/redirect-loop"))],
                    "",
                )
            }),
        )
        .route(
            "/check-headers",
            get(|req: AxumRequest| async move {
                let has_auth = req.headers().contains_key(AUTHORIZATION);
                let has_cookie = req.headers().contains_key(COOKIE);
                format!("auth={has_auth};cookie={has_cookie}")
            }),
        );
    let (plain_addr, plain_stop, plain_handle) = spawn_plain_axum_server(plain_app).await;

    // Second plain loopback server on a distinct port (distinct origin!) to test cross-origin redirect.
    let target_url = format!("http://127.0.0.1:{}/check-headers", plain_addr.port());
    let redirector_app = Router::new().route(
        "/bounce",
        get(move || {
            let loc = target_url.clone();
            async move {
                (
                    StatusCode::FOUND,
                    [(LOCATION, HeaderValue::from_str(&loc).unwrap())],
                    "",
                )
                    .into_response()
            }
        }),
    );
    let (redir_addr, redir_stop, redir_handle) = spawn_plain_axum_server(redirector_app).await;

    let policy = EgressPolicy::loopback_dev();
    let client = HttpClient::new(policy.clone()).with_max_response_bytes(128);

    // 1. Oversized response rejected via `http_body_util::Limited` (`BodyTooLarge`).
    let err = client
        .send(HttpRequest::get(format!(
            "http://127.0.0.1:{}/big",
            plain_addr.port()
        )))
        .await
        .unwrap_err();
    assert_eq!(err, GapNetError::BodyTooLarge { max_bytes: 128 });

    // 2. Streaming response also enforces `Limited` cap.
    let mut streaming = client
        .send_streaming(HttpRequest::get(format!(
            "http://127.0.0.1:{}/big",
            plain_addr.port()
        )))
        .await
        .unwrap();
    let stream_err = streaming.next_chunk().await.unwrap().unwrap_err();
    assert_eq!(stream_err, GapNetError::BodyTooLarge { max_bytes: 128 });

    // 3. Redirect to cloud metadata IP 169.254.169.254 is blocked by EgressGuard on hop 1.
    let meta_err = client
        .send(HttpRequest::get(format!(
            "http://127.0.0.1:{}/redirect-metadata",
            plain_addr.port()
        )))
        .await
        .unwrap_err();
    assert!(
        matches!(meta_err, GapNetError::Egress(_)),
        "redirect to metadata IP must fail with Egress error, got: {meta_err:?}"
    );

    // 4. Redirect loop exceeding `max_redirects` (default 3) fails with TooManyRedirects.
    let loop_err = client
        .send(HttpRequest::get(format!(
            "http://127.0.0.1:{}/redirect-loop",
            plain_addr.port()
        )))
        .await
        .unwrap_err();
    assert_eq!(
        loop_err,
        GapNetError::Egress(EgressError::TooManyRedirects { limit: 3 })
    );

    // 5. `max_redirects = 0` rejects any 3xx with RedirectDenied.
    let deny_redir = client
        .send(
            HttpRequest::get(format!("http://127.0.0.1:{}/bounce", redir_addr.port()))
                .with_max_redirects(0),
        )
        .await
        .unwrap_err();
    assert_eq!(deny_redir, GapNetError::RedirectDenied { status: 302 });

    // 6. Cross-origin redirect strips Authorization and Cookie headers.
    let redir_resp = client
        .send(
            HttpRequest::get(format!("http://127.0.0.1:{}/bounce", redir_addr.port()))
                .with_bearer_token("top-secret-token")
                .unwrap()
                .with_header(COOKIE, HeaderValue::from_static("sid=secret")),
        )
        .await
        .unwrap();
    assert_eq!(redir_resp.status, StatusCode::OK);
    assert_eq!(redir_resp.body.as_ref(), b"auth=false;cookie=false");

    // 7. HTTPS -> HTTP redirect downgrade is rejected.
    let downgrade_loc = format!("http://127.0.0.1:{}/check-headers", plain_addr.port());
    let https_app = Router::new().route(
        "/downgrade",
        get(move || {
            let loc = downgrade_loc.clone();
            async move {
                (
                    StatusCode::FOUND,
                    [(LOCATION, HeaderValue::from_str(&loc).unwrap())],
                    "",
                )
            }
        }),
    );
    let acceptor = TlsServerAcceptor::from_pem(
        pki.srv_cert_pem.as_bytes(),
        pki.srv_key_pem.as_bytes(),
        None,
        false,
        vec![b"http/1.1".to_vec()],
    )
    .unwrap();
    let (tls_addr, tls_stop, tls_handle) = spawn_tls_axum_server(https_app, acceptor).await;
    let tls_cfg = TlsClientConfig::from_pem(pki.ca_pem.as_bytes(), None, None).unwrap();
    let tls_client = HttpClient::new(policy).with_tls(tls_cfg);
    let down_err = tls_client
        .send(HttpRequest::get(format!(
            "https://localhost:{}/downgrade",
            tls_addr.port()
        )))
        .await
        .unwrap_err();
    assert!(
        matches!(
            down_err,
            GapNetError::Egress(EgressError::SchemeDowngradeDenied { .. })
        ),
        "expected SchemeDowngradeDenied, got: {down_err:?}"
    );

    let _ = plain_stop.send(());
    let _ = redir_stop.send(());
    let _ = tls_stop.send(());
    let _ = plain_handle.await;
    let _ = redir_handle.await;
    let _ = tls_handle.await;
}

// spec: SEC-075, FED-008
#[tokio::test]
async fn limited_enforces_cap_on_chunked_without_content_length_and_strips_framing_headers() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    // Raw TCP server returning chunked body (no Content-Length) exceeding 64-byte limit.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let captured = Arc::new(tokio::sync::Mutex::new(String::new()));
    let cap_clone = Arc::clone(&captured);
    let srv = tokio::spawn(async move {
        if let Ok((mut sock, _)) = listener.accept().await {
            let mut req_buf = vec![0_u8; 4096];
            let n = sock.read(&mut req_buf).await.unwrap_or(0);
            *cap_clone.lock().await = String::from_utf8_lossy(&req_buf[..n]).into_owned();
            let chunk_data = "z".repeat(200);
            let resp = format!(
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\n",
                chunk_data.len(),
                chunk_data
            );
            let _ = sock.write_all(resp.as_bytes()).await;
            let _ = sock.shutdown().await;
        }
    });

    let client = HttpClient::new(EgressPolicy::loopback_dev()).with_max_response_bytes(64);
    let req = HttpRequest::put(
        format!("http://127.0.0.1:{}/chunked", addr.port()),
        Bytes::from_static(b"payload"),
    )
    .with_basic_auth("alice", "s3cr3t")
    .unwrap()
    .with_header_str("host", "spoofed.invalid")
    .unwrap()
    .with_header_str("x-custom", "ok-val")
    .unwrap();

    let err = client.send(req).await.unwrap_err();
    assert_eq!(err, GapNetError::BodyTooLarge { max_bytes: 64 });
    let _ = srv.await;

    let raw_req = captured.lock().await.clone();
    assert!(
        !raw_req.contains("spoofed.invalid"),
        "caller-supplied Host header must be stripped: {raw_req}"
    );
    assert!(
        raw_req
            .to_ascii_lowercase()
            .contains("authorization: basic "),
        "Basic auth header must be forwarded: {raw_req}"
    );
    assert!(
        raw_req.to_ascii_lowercase().contains("x-custom: ok-val"),
        "custom header must be forwarded: {raw_req}"
    );
}

// spec: ARC-007, SEC-075, SEC-076
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gap_net_http_transport_enforces_egress_and_bridges_blocking_l1_callers() {
    use gap_core::net::{OutboundHttpError, OutboundHttpRequest, OutboundHttpTransport};
    use gap_net::GapNetHttpTransport;

    let app = Router::new()
        .route("/sql", post(|| async { r#"[{"status":"OK"}]"# }))
        .route(
            "/redir",
            get(|| async {
                (
                    axum::http::StatusCode::FOUND,
                    [(axum::http::header::LOCATION, "/sql")],
                    "",
                )
            }),
        );
    let (addr, stop_tx, handle) = spawn_plain_axum_server(app).await;

    // 1. Strict transport rejects metadata, RFC1918, and unallowed loopback.
    let strict = GapNetHttpTransport::from_policy(EgressPolicy::default());
    for blocked in [
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.5/sql",
        &format!("http://{addr}/sql"),
    ] {
        let err = strict
            .send_blocking(OutboundHttpRequest::post(blocked, b"INFO FOR DB;".to_vec()))
            .expect_err("strict policy must block");
        assert!(
            matches!(err, OutboundHttpError::EgressDenied(_)),
            "expected EgressDenied for {blocked}, got {err:?}"
        );
    }

    // 2. Allow-listed loopback succeeds through the L0 OutboundHttpTransport trait (even inside Tokio runtime).
    let dev = GapNetHttpTransport::from_policy(EgressPolicy::loopback_dev());
    let resp = dev
        .send_blocking(
            OutboundHttpRequest::post(format!("http://{addr}/sql"), b"INFO FOR DB;".to_vec())
                .with_header("NS", "gap")
                .with_header("DB", "context")
                .with_max_redirects(0),
        )
        .expect("loopback POST /sql succeeds");
    assert_eq!(resp.status, 200);
    assert_eq!(resp.body, br#"[{"status":"OK"}]"#);

    // 3. `with_return_redirects(true)` with `max_redirects = 0` returns 302 without following.
    let ret_client = HttpClient::new(EgressPolicy::loopback_dev())
        .with_max_redirects(0)
        .with_return_redirects(true);
    let redir_resp = ret_client
        .send(HttpRequest::get(format!("http://{addr}/redir")))
        .await
        .expect("returns 302 directly");
    assert_eq!(redir_resp.status, axum::http::StatusCode::FOUND);

    let _ = stop_tx.send(());
    let _ = handle.await;
}

// spec: SEC-075, SEC-076
#[tokio::test]
async fn pinned_grpc_channel_blocks_ssrf_and_missing_tls_and_allows_allowlisted_loopback() {
    use gap_net::{DEFAULT_GRPC_CONNECT_TIMEOUT, connect_pinned_grpc_for_branch};

    for blocked in [
        "http://169.254.169.254:50051",
        "http://[fd00:ec2::254]:50051",
        "http://metadata.google.internal:50051",
        "http://10.0.0.5:50051",
        "http://127.0.0.1:50051",
    ] {
        let err =
            connect_pinned_grpc_for_branch(blocked, false, &[], None, DEFAULT_GRPC_CONNECT_TIMEOUT)
                .expect_err("strict gRPC egress must block");
        assert!(
            matches!(err, GapNetError::Egress(_)),
            "expected GapNetError::Egress for {blocked}, got {err:?}"
        );
    }

    // `allow_insecure = true` NEVER implicitly allow-lists cloud metadata or RFC1918.
    for still_blocked in ["http://169.254.169.254:50051", "http://10.0.0.5:50051"] {
        let err = connect_pinned_grpc_for_branch(
            still_blocked,
            true,
            &[],
            None,
            DEFAULT_GRPC_CONNECT_TIMEOUT,
        )
        .expect_err("metadata/private must remain blocked even with allow_insecure");
        assert!(matches!(err, GapNetError::Egress(_)));
    }

    // `https://` without TlsClientConfig fails closed with MissingTlsConfig.
    let mut tls_policy = EgressPolicy::default();
    tls_policy
        .add_allow_entry("127.0.0.1/32")
        .expect("allow loopback");
    let guard = gap_sec::egress::EgressGuard::new(tls_policy);
    let tls_err = gap_net::connect_pinned_grpc_channel_lazy(
        "https://127.0.0.1:50051",
        &guard,
        None,
        DEFAULT_GRPC_CONNECT_TIMEOUT,
    )
    .expect_err("https without tls config must fail closed");
    assert_eq!(tls_err, GapNetError::MissingTlsConfig);

    // Allow-listed loopback `http://127.0.0.1:<port>` constructs a pinned lazy channel cleanly.
    let _chan = connect_pinned_grpc_for_branch(
        "http://127.0.0.1:50051",
        true,
        &[],
        None,
        DEFAULT_GRPC_CONNECT_TIMEOUT,
    )
    .expect("allow-listed loopback gRPC channel builds");
}

// spec: SEC-075, FED-026
#[tokio::test]
async fn http_client_clamps_offline_lan_redirects_refuses_cross_origin_body_and_handles_duration_max()
 {
    use axum::Router;
    use axum::http::header::LOCATION;
    use axum::routing::{get, post};

    let target_app =
        Router::new().route("/dest", post(|| async { "ok" }).get(|| async { "ok-get" }));
    let target_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind target");
    let target_port = target_listener.local_addr().expect("target addr").port();
    let (target_stop, target_rx) = tokio::sync::oneshot::channel::<()>();
    let target_handle = tokio::spawn(async move {
        let _ = axum::serve(target_listener, target_app)
            .with_graceful_shutdown(async {
                let _ = target_rx.await;
            })
            .await;
    });

    let origin_app = Router::new()
        .route(
            "/redir-307",
            post(move || async move {
                (
                    axum::http::StatusCode::TEMPORARY_REDIRECT,
                    [(LOCATION, format!("http://127.0.0.1:{target_port}/dest"))],
                    "",
                )
            }),
        )
        .route(
            "/redir-303",
            post(move || async move {
                (
                    axum::http::StatusCode::SEE_OTHER,
                    [(LOCATION, format!("http://127.0.0.1:{target_port}/dest"))],
                    "",
                )
            }),
        )
        .route(
            "/redir-302-get",
            get(move || async move {
                (
                    axum::http::StatusCode::FOUND,
                    [(LOCATION, format!("http://127.0.0.1:{target_port}/dest"))],
                    "",
                )
            }),
        );
    let origin_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind origin");
    let origin_port = origin_listener.local_addr().expect("origin addr").port();
    let (origin_stop, origin_rx) = tokio::sync::oneshot::channel::<()>();
    let origin_handle = tokio::spawn(async move {
        let _ = axum::serve(origin_listener, origin_app)
            .with_graceful_shutdown(async {
                let _ = origin_rx.await;
            })
            .await;
    });

    // 1. Cross-origin 307 with non-empty body is refused; 303 POST-to-GET still succeeds.
    let mut policy = EgressPolicy::default();
    policy.add_allow_entry("127.0.0.1/32").expect("allow");
    policy
        .allow_insecure_http_hosts
        .push("127.0.0.1".to_owned());
    let client = HttpClient::new(policy).with_max_redirects(3);

    let err_307 = client
        .send(HttpRequest::post(
            format!("http://127.0.0.1:{origin_port}/redir-307"),
            "sensitive-payload",
        ))
        .await
        .expect_err("cross-origin 307 preserving non-empty body must be refused");
    assert_eq!(err_307, GapNetError::RedirectDenied { status: 307 });

    let ok_303 = client
        .send(HttpRequest::post(
            format!("http://127.0.0.1:{origin_port}/redir-303"),
            "payload",
        ))
        .await
        .expect("cross-origin 303 rewrites POST to GET without body");
    assert_eq!(ok_303.status, axum::http::StatusCode::OK);
    assert_eq!(ok_303.body.as_ref(), b"ok-get");

    // 2. Duration::MAX returns InvalidConfig instead of panicking.
    let overflow_err = client
        .send(
            HttpRequest::get(format!("http://127.0.0.1:{origin_port}/redir-302-get"))
                .with_timeout(Duration::MAX),
        )
        .await
        .expect_err("Duration::MAX must return InvalidConfig error");
    assert!(matches!(overflow_err, GapNetError::InvalidConfig(_)));

    // 3. Offline LAN clamps max_redirects to 0 even when caller sets max_redirects(3).
    let lan_policy = EgressPolicy::for_offline_lan(
        true,
        ["127.0.0.0/8"],
        [std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)],
    )
    .expect("offline lan policy");
    let mut lan_policy_http = lan_policy;
    lan_policy_http
        .allow_insecure_http_hosts
        .push("127.0.0.1".to_owned());
    let lan_client = HttpClient::new(lan_policy_http).with_max_redirects(3);
    let lan_err = lan_client
        .send(
            HttpRequest::get(format!("http://127.0.0.1:{origin_port}/redir-302-get"))
                .with_max_redirects(3),
        )
        .await
        .expect_err("offline LAN must forbid redirects even when caller asks for 3");
    assert_eq!(lan_err, GapNetError::RedirectDenied { status: 302 });

    let _ = origin_stop.send(());
    let _ = target_stop.send(());
    let _ = origin_handle.await;
    let _ = target_handle.await;
}
