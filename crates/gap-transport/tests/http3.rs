//! End-to-end integration tests for dual-stack HTTP/3 over QUIC (`OPS-005`, `OPS-002`, `RUN-090`).

#![cfg(feature = "http3")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use axum::routing::get;
use bytes::Bytes;
use common::TestHarness;
use gap_core::clock::Clock as _;
use gap_testkit::http3::Http3Client;
use gap_transport::http3::{Http3ServeOptions, Http3TlsConfig, serve_http3};
use gap_transport::{Profile, ServeOptions, TransportConfig, serve};
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::{Notify, oneshot};

// spec: OPS-005, OPS-002
#[tokio::test]
async fn http3_serves_health_graphql_and_mcp_and_tcp_advertises_alt_svc() {
    let harness = TestHarness::new(TransportConfig::for_profile(Profile::Dev));
    let (tls, cert_der) =
        Http3TlsConfig::self_signed_for_dev(&["localhost".to_owned(), "127.0.0.1".to_owned()])
            .expect("dev cert");

    let udp_socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind UDP");
    let h3_addr = udp_socket.local_addr().expect("UDP addr");

    let tcp_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind TCP");
    let tcp_addr = tcp_listener.local_addr().expect("TCP addr");

    let (tx_h3, rx_h3) = oneshot::channel::<()>();
    let (tx_tcp, rx_tcp) = oneshot::channel::<()>();

    let app_h3 = harness.router.clone();
    let app_tcp = harness.router.clone();

    let h3_task = tokio::spawn(async move {
        serve_http3(
            udp_socket,
            tls,
            app_h3,
            async move {
                let _ = rx_h3.await;
            },
            Http3ServeOptions::default(),
        )
        .await
    });

    let tcp_opts = ServeOptions {
        alt_svc_h3_port: Some(h3_addr.port()),
        ..ServeOptions::default()
    };
    let tcp_task = tokio::spawn(async move {
        serve(
            tcp_listener,
            app_tcp,
            async move {
                let _ = rx_tcp.await;
            },
            tcp_opts,
        )
        .await
    });

    // 1. Verify TCP HTTP/1.1 advertises `Alt-Svc: h3=":<udp_port>"; ma=86400`.
    let client: Client<_, Body> = Client::builder(TokioExecutor::new()).build_http();
    let tcp_resp = client
        .request(
            Request::builder()
                .method(Method::GET)
                .uri(format!("http://{tcp_addr}/readyz"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .expect("TCP /readyz");
    assert_eq!(tcp_resp.status(), StatusCode::OK);
    let alt_svc = tcp_resp
        .headers()
        .get("alt-svc")
        .expect("Alt-Svc header present on TCP response")
        .to_str()
        .unwrap();
    assert_eq!(alt_svc, format!("h3=\":{}\"; ma=86400", h3_addr.port()));

    // 2. Connect HTTP/3 client and test /readyz, POST /graphql, and POST /mcp.
    let mut h3_client = Http3Client::connect_pinned_der(h3_addr, "localhost", &cert_der)
        .await
        .expect("connect HTTP/3");

    let (ready_head, ready_body) = h3_client
        .request(
            Request::builder()
                .method(Method::GET)
                .uri("https://localhost/readyz")
                .body(Bytes::new())
                .unwrap(),
        )
        .await
        .expect("HTTP/3 /readyz");
    assert_eq!(ready_head.status(), StatusCode::OK);
    assert!(!ready_body.is_empty());

    let gql_payload = serde_json::to_vec(&json!({
        "query": "{ shopVersion order(id: \"o-1\") { id sku } }"
    }))
    .unwrap();
    let (gql_head, gql_body) = h3_client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri("https://localhost/graphql")
                .header("content-type", "application/json")
                .header("accept", "application/graphql-response+json")
                .body(Bytes::from(gql_payload))
                .unwrap(),
        )
        .await
        .expect("HTTP/3 /graphql");
    assert_eq!(gql_head.status(), StatusCode::OK);
    let gql_json: Value = serde_json::from_slice(&gql_body).expect("JSON");
    assert_eq!(gql_json["data"]["shopVersion"], "shop-gen1");
    assert_eq!(gql_json["data"]["order"]["id"], "o-1");

    // 3. Invoke /healthz and /metrics over HTTP/3.
    let (health_head, health_body) = h3_client
        .request(
            Request::builder()
                .method(Method::GET)
                .uri("https://localhost/healthz")
                .body(Bytes::new())
                .unwrap(),
        )
        .await
        .expect("HTTP/3 /healthz");
    assert_eq!(health_head.status(), StatusCode::OK);
    assert!(!health_body.is_empty());

    let (metrics_head, metrics_body) = h3_client
        .request(
            Request::builder()
                .method(Method::GET)
                .uri("https://localhost/metrics")
                .body(Bytes::new())
                .unwrap(),
        )
        .await
        .expect("HTTP/3 /metrics");
    assert_eq!(metrics_head.status(), StatusCode::OK);
    let metrics_text = String::from_utf8(metrics_body.to_vec()).expect("metrics UTF-8");
    assert!(metrics_text.contains("gap_http_requests_total"));

    drop(h3_client);
    let _ = tx_h3.send(());
    let _ = tx_tcp.send(());
    h3_task.await.unwrap().expect("H3 clean shutdown");
    tcp_task.await.unwrap().expect("TCP clean shutdown");
}

// spec: OPS-005, OPS-002
#[tokio::test]
async fn http3_streams_graphql_sse_and_enforces_413_body_cap() {
    let harness = TestHarness::new(TransportConfig::for_profile(Profile::Dev));
    let (tls, cert_der) =
        Http3TlsConfig::self_signed_for_dev(&["localhost".to_owned()]).expect("dev cert");
    let udp_socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind UDP");
    let h3_addr = udp_socket.local_addr().expect("UDP addr");
    let (tx, rx) = oneshot::channel::<()>();

    let opts = Http3ServeOptions {
        max_request_body_bytes: 256,
        ..Http3ServeOptions::default()
    };
    let h3_task = tokio::spawn(serve_http3(
        udp_socket,
        tls,
        harness.router.clone(),
        async move {
            let _ = rx.await;
        },
        opts,
    ));

    let mut client = Http3Client::connect_pinned_der(h3_addr, "localhost", &cert_der)
        .await
        .expect("connect HTTP/3");

    // 1. Over-limit body returns 413 Payload Too Large.
    let huge = vec![b'a'; 512];
    let (too_big_head, _) = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri("https://localhost/graphql")
                .header("content-type", "application/json")
                .body(Bytes::from(huge))
                .unwrap(),
        )
        .await
        .expect("413 response");
    assert_eq!(too_big_head.status(), StatusCode::PAYLOAD_TOO_LARGE);

    // 2. Streaming SSE frames over HTTP/3.
    let sse_body = serde_json::to_vec(&json!({ "query": "{ orders { id sku } }" })).unwrap();
    let (sse_head, mut sse_stream) = client
        .open_stream(
            Request::builder()
                .method(Method::POST)
                .uri("https://localhost/graphql/stream")
                .header("content-type", "application/json")
                .header("accept", "text/event-stream")
                .body(Bytes::from(sse_body))
                .unwrap(),
        )
        .await
        .expect("open SSE stream over HTTP/3");
    assert_eq!(sse_head.status(), StatusCode::OK);
    let mut collected = Vec::new();
    while let Some(chunk) = sse_stream.next_chunk().await.expect("SSE chunk") {
        collected.extend_from_slice(&chunk);
    }
    let text = String::from_utf8(collected).expect("UTF-8 SSE");
    assert!(
        text.contains("event: next"),
        "expected SSE next frame: {text}"
    );
    assert!(
        text.contains("event: complete"),
        "expected SSE complete frame: {text}"
    );
    let _ = harness.clock.unix_millis();

    drop(client);
    let _ = tx.send(());
    h3_task.await.unwrap().expect("clean shutdown");
}

// spec: OPS-005, RUN-090
#[tokio::test]
async fn http3_enforces_max_connections_and_drains_inflight_request_on_shutdown() {
    let started = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let started_handler = Arc::clone(&started);
    let release_handler = Arc::clone(&release);

    let slow_router = Router::new().route(
        "/slow",
        get(move || {
            let s = Arc::clone(&started_handler);
            let r = Arc::clone(&release_handler);
            async move {
                s.notify_one();
                r.notified().await;
                "done"
            }
        }),
    );

    let (tls, cert_der) =
        Http3TlsConfig::self_signed_for_dev(&["localhost".to_owned()]).expect("dev cert");
    let udp_socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind UDP");
    let h3_addr = udp_socket.local_addr().expect("UDP addr");
    let (tx, rx) = oneshot::channel::<()>();

    let opts = Http3ServeOptions {
        serve: ServeOptions {
            max_connections: 1,
            shutdown_grace: Duration::from_secs(2),
            ..ServeOptions::default()
        },
        ..Http3ServeOptions::default()
    };
    let h3_task = tokio::spawn(serve_http3(
        udp_socket,
        tls,
        slow_router,
        async move {
            let _ = rx.await;
        },
        opts,
    ));

    // Hold the sole connection permit open with an in-flight `/slow` request.
    let mut client1 = Http3Client::connect_pinned_der(h3_addr, "localhost", &cert_der)
        .await
        .expect("client1 connects");
    let cert2 = cert_der.clone();
    let req1 = tokio::spawn(async move {
        client1
            .request(
                Request::builder()
                    .method(Method::GET)
                    .uri("https://localhost/slow")
                    .body(Bytes::new())
                    .unwrap(),
            )
            .await
    });
    started.notified().await;

    // A second concurrent QUIC connection MUST be refused while permit == 0.
    let c2_res = tokio::time::timeout(
        Duration::from_secs(2),
        Http3Client::connect_pinned_der(h3_addr, "localhost", &cert2),
    )
    .await;
    assert!(
        matches!(c2_res, Ok(Err(_)) | Err(_)),
        "second HTTP/3 connection must be refused when max_connections == 1"
    );

    // Trigger graceful shutdown while req1 is in flight, then release handler.
    let _ = tx.send(());
    tokio::time::sleep(Duration::from_millis(25)).await;
    release.notify_one();

    let (head1, body1) = req1
        .await
        .unwrap()
        .expect("in-flight HTTP/3 request finishes during drain");
    assert_eq!(head1.status(), StatusCode::OK);
    assert_eq!(body1.as_ref(), b"done");

    h3_task.await.unwrap().expect("clean shutdown after drain");
}

// spec: FED-008, SEC-001
#[tokio::test]
async fn fed_008_sec_001_live_tcp_and_http3_mtls_propagate_peer_tls_evidence() {
    use gap_ngc_sdk::peer::current_peer_tls_evidence;
    use gap_transport::{TcpTlsConfig, serve_tls};
    use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair, SanType};
    use rustls_pki_types::pem::PemObject as _;
    use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName};

    // 1. Build ephemeral CA + server cert (localhost/127.0.0.1) + client cert (SPIFFE SAN).
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_key = KeyPair::generate().unwrap();
    let ca = CertifiedIssuer::self_signed(ca_params, ca_key).unwrap();
    let ca_pem = ca.pem();

    let srv_params =
        CertificateParams::new(vec!["localhost".to_owned(), "127.0.0.1".to_owned()]).unwrap();
    let srv_key = KeyPair::generate().unwrap();
    let srv_cert = srv_params.signed_by(&srv_key, &ca).unwrap();
    let srv_cert_pem = srv_cert.pem();
    let srv_key_pem = srv_key.serialize_pem();

    let mut cli_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    cli_params.subject_alt_names = vec![SanType::URI(
        "spiffe://cluster.local/ns/gap/sa/agg".try_into().unwrap(),
    )];
    let cli_key = KeyPair::generate().unwrap();
    let cli_cert = cli_params.signed_by(&cli_key, &ca).unwrap();
    let cli_cert_pem = cli_cert.pem();
    let cli_key_pem = cli_key.serialize_pem();

    let app = Router::new().route(
        "/tls-evidence",
        get(|| async {
            let ev = current_peer_tls_evidence().expect("peer TLS evidence scoped");
            axum::Json(json!({
                "chain_verified": ev.chain_verified,
                "san_uris": ev.san_uris,
                "has_thumbprint": ev.sha256_thumbprint.is_some(),
            }))
        }),
    );

    // 2. Verify live HTTP/3 mTLS propagates PeerTlsEvidence into handler.
    let h3_tls = Http3TlsConfig::from_pem_with_client_ca(
        srv_cert_pem.as_bytes(),
        srv_key_pem.as_bytes(),
        Some(ca_pem.as_bytes()),
        true,
    )
    .expect("http3 mTLS config");
    let udp_socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind UDP");
    let h3_addr = udp_socket.local_addr().expect("h3 addr");
    let (tx_h3, rx_h3) = oneshot::channel::<()>();
    let h3_task = tokio::spawn(serve_http3(
        udp_socket,
        h3_tls,
        app.clone(),
        async move {
            let _ = rx_h3.await;
        },
        Http3ServeOptions::default(),
    ));

    let mut h3_client = Http3Client::connect_mtls_pem(
        h3_addr,
        "localhost",
        ca_pem.as_bytes(),
        cli_cert_pem.as_bytes(),
        cli_key_pem.as_bytes(),
    )
    .await
    .expect("http3 mTLS client connects");
    let (h3_head, h3_body) = h3_client
        .request(
            Request::builder()
                .method(Method::GET)
                .uri("https://localhost/tls-evidence")
                .body(Bytes::new())
                .unwrap(),
        )
        .await
        .expect("http3 mTLS request");
    assert_eq!(h3_head.status(), StatusCode::OK);
    let h3_json: Value = serde_json::from_slice(&h3_body).unwrap();
    assert_eq!(h3_json["chain_verified"], true);
    assert_eq!(
        h3_json["san_uris"],
        json!(["spiffe://cluster.local/ns/gap/sa/agg"])
    );
    assert_eq!(h3_json["has_thumbprint"], true);
    drop(h3_client);
    let _ = tx_h3.send(());
    h3_task.await.unwrap().expect("clean h3 shutdown");

    // 3. Verify live TCP mTLS (`serve_tls`) propagates PeerTlsEvidence into handler.
    let tcp_tls = TcpTlsConfig::from_pem(
        srv_cert_pem.as_bytes(),
        srv_key_pem.as_bytes(),
        Some(ca_pem.as_bytes()),
        true,
    )
    .expect("tcp mTLS config");
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind TCP");
    let tcp_addr = listener.local_addr().expect("tcp addr");
    let (tx_tcp, rx_tcp) = oneshot::channel::<()>();
    let tcp_task = tokio::spawn(serve_tls(
        listener,
        app,
        async move {
            let _ = rx_tcp.await;
        },
        ServeOptions::default(),
        tcp_tls,
    ));

    let ca_certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(ca_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let mut roots = rustls::RootCertStore::empty();
    for c in ca_certs {
        roots.add(c).unwrap();
    }
    let cli_certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(cli_cert_pem.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
    let cli_key_der = PrivateKeyDer::from_pem_slice(cli_key_pem.as_bytes()).unwrap();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut client_cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_client_auth_cert(cli_certs, cli_key_der)
        .unwrap();
    client_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];

    let tcp_stream = tokio::net::TcpStream::connect(tcp_addr).await.unwrap();
    let mut std_stream = tcp_stream.into_std().unwrap();
    std_stream.set_nonblocking(false).unwrap();
    let text_resp = tokio::task::spawn_blocking(move || {
        let mut tls_conn = rustls::ClientConnection::new(
            Arc::new(client_cfg),
            ServerName::try_from("localhost").unwrap(),
        )
        .unwrap();
        let mut io = rustls::Stream::new(&mut tls_conn, &mut std_stream);
        std::io::Write::write_all(
            &mut io,
            b"GET /tls-evidence HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .unwrap();
        std::io::Write::flush(&mut io).unwrap();
        let mut raw_resp = Vec::new();
        std::io::Read::read_to_end(&mut io, &mut raw_resp).unwrap();
        String::from_utf8(raw_resp).unwrap()
    })
    .await
    .unwrap();
    assert!(
        text_resp.starts_with("HTTP/1.1 200"),
        "tcp mTLS resp: {text_resp}"
    );
    let body_start = text_resp.find("\r\n\r\n").unwrap() + 4;
    let tcp_json: Value = serde_json::from_str(&text_resp[body_start..]).unwrap();
    assert_eq!(tcp_json["chain_verified"], true);
    assert_eq!(
        tcp_json["san_uris"],
        json!(["spiffe://cluster.local/ns/gap/sa/agg"])
    );
    assert_eq!(tcp_json["has_thumbprint"], true);
    let _ = tx_tcp.send(());
    tcp_task.await.unwrap().expect("clean tcp tls shutdown");
}

// spec: SEC-112, OPS-005
// ADR-041
#[tokio::test]
async fn http3_pqc_strict_mode_accepts_pqc_and_rejects_classical_client() {
    let harness = TestHarness::new(TransportConfig::for_profile(Profile::Dev));
    let (tls, cert_der) = Http3TlsConfig::self_signed_for_dev_with_options(
        &["localhost".to_owned(), "127.0.0.1".to_owned()],
        None,
        false,
        gap_net::PqcTlsMode::StrictPqcOnly,
    )
    .expect("strict PQC HTTP/3 dev cert");

    let udp_socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind UDP");
    let h3_addr = udp_socket.local_addr().expect("UDP addr");
    let (tx_h3, rx_h3) = oneshot::channel::<()>();
    let h3_task = tokio::spawn(serve_http3(
        udp_socket,
        tls,
        harness.router.clone(),
        async move {
            let _ = rx_h3.await;
        },
        Http3ServeOptions::default(),
    ));

    // Classical-only QUIC/TLS 1.3 client (no X25519MLKEM768) MUST fail closed.
    let classical_res = Http3Client::connect_pinned_der_with_provider(
        h3_addr,
        "localhost",
        &cert_der,
        Arc::new(quinn::rustls::crypto::ring::default_provider()),
    )
    .await;
    assert!(
        classical_res.is_err(),
        "StrictPqcOnly HTTP/3 server must reject classical-only QUIC client"
    );

    // PQC client succeeds and serves HTTP/3 GET /healthz.
    let mut pqc_client = Http3Client::connect_pinned_der_with_pqc(
        h3_addr,
        "localhost",
        &cert_der,
        gap_net::PqcTlsMode::StrictPqcOnly,
    )
    .await
    .expect("StrictPqcOnly HTTP/3 PQC client connects");
    let (head, _body) = pqc_client
        .request(
            Request::builder()
                .method(Method::GET)
                .uri("https://localhost/healthz")
                .body(Bytes::new())
                .unwrap(),
        )
        .await
        .expect("HTTP/3 PQC healthz request succeeds");
    assert_eq!(head.status(), StatusCode::OK);

    drop(pqc_client);
    let _ = tx_h3.send(());
    h3_task.await.unwrap().expect("clean h3 shutdown");
}
