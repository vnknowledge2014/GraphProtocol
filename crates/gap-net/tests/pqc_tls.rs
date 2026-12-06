//! Pure-Rust Post-Quantum TLS 1.3 (`X25519MLKEM768`, `0x11EC`) and 256-bit AEAD integration
//! tests (`SEC-112`, `ADR-041`).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::http::StatusCode;
use axum::routing::get;
use gap_net::{
    HttpClient, HttpRequest, PqcTlsMode, TlsClientConfig, TlsServerAcceptor,
    gap_pqc_crypto_provider,
};
use gap_sec::egress::EgressPolicy;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder;
use hyper_util::service::TowerToHyperService;
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair};
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{CipherSuite, NamedGroup};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

struct LoopbackPki {
    ca_pem: String,
    srv_cert_pem: String,
    srv_key_pem: String,
}

fn build_loopback_pki() -> LoopbackPki {
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_key = KeyPair::generate().unwrap();
    let ca = CertifiedIssuer::self_signed(ca_params, ca_key).unwrap();

    let srv_params =
        CertificateParams::new(vec!["localhost".to_owned(), "127.0.0.1".to_owned()]).unwrap();
    let srv_key = KeyPair::generate().unwrap();
    let srv_cert = srv_params.signed_by(&srv_key, &ca).unwrap();

    LoopbackPki {
        ca_pem: ca.pem(),
        srv_cert_pem: srv_cert.pem(),
        srv_key_pem: srv_key.serialize_pem(),
    }
}

fn classical_only_client_config(ca_pem: &[u8]) -> Arc<rustls::ClientConfig> {
    let ca_certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(ca_pem)
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let mut roots = rustls::RootCertStore::empty();
    for cert in ca_certs {
        roots.add(cert).unwrap();
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(cfg)
}

async fn spawn_raw_tls_echo_server(
    acceptor: TlsServerAcceptor,
) -> (
    std::net::SocketAddr,
    oneshot::Receiver<Result<(), String>>,
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = oneshot::channel();
    let handle = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        match acceptor.accept(stream).await {
            Ok(mut tls_stream) => {
                let mut buf = [0_u8; 4];
                let _ = tls_stream.read_exact(&mut buf).await;
                let _ = tls_stream.write_all(b"PONG").await;
                let _ = tls_stream.shutdown().await;
                let _ = tx.send(Ok(()));
            }
            Err(err) => {
                let _ = tx.send(Err(err.to_string()));
            }
        }
    });
    (addr, rx, handle)
}

// spec: SEC-112
// ADR-041
#[tokio::test]
async fn pqc_tls_provider_strips_128bit_suites_and_negotiates_x25519mlkem768() {
    // 1. Validate provider suites & kx groups in both modes.
    let hybrid_provider = gap_pqc_crypto_provider(PqcTlsMode::HybridPreferred);
    assert_eq!(
        hybrid_provider.kx_groups[0].name(),
        NamedGroup::X25519MLKEM768
    );
    assert!(
        hybrid_provider
            .kx_groups
            .iter()
            .any(|g| g.name() == NamedGroup::X25519),
        "HybridPreferred keeps classical X25519 fallback"
    );
    assert!(
        !hybrid_provider
            .cipher_suites
            .iter()
            .any(|cs| cs.suite() == CipherSuite::TLS13_AES_128_GCM_SHA256),
        "AES-128-GCM must be disabled in PQC policy"
    );

    let strict_provider = gap_pqc_crypto_provider(PqcTlsMode::StrictPqcOnly);
    assert_eq!(strict_provider.kx_groups.len(), 1);
    assert_eq!(
        strict_provider.kx_groups[0].name(),
        NamedGroup::X25519MLKEM768
    );
    assert!(strict_provider.cipher_suites.iter().all(|cs| matches!(
        cs.suite(),
        CipherSuite::TLS13_AES_256_GCM_SHA384 | CipherSuite::TLS13_CHACHA20_POLY1305_SHA256
    )));

    // 2. Live TLS 1.3 handshake must negotiate X25519MLKEM768 and 256-bit AEAD.
    let pki = build_loopback_pki();
    let acceptor = TlsServerAcceptor::from_pem_with_pqc(
        pki.srv_cert_pem.as_bytes(),
        pki.srv_key_pem.as_bytes(),
        None,
        false,
        vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        PqcTlsMode::StrictPqcOnly,
    )
    .unwrap();
    let (addr, srv_rx, srv_task) = spawn_raw_tls_echo_server(acceptor).await;

    let client_tls = TlsClientConfig::from_pem(pki.ca_pem.as_bytes(), None, None)
        .unwrap()
        .with_pqc_mode(PqcTlsMode::StrictPqcOnly)
        .unwrap();
    assert_eq!(client_tls.pqc_mode(), PqcTlsMode::StrictPqcOnly);
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut stream = client_tls
        .connector()
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .expect("StrictPqcOnly TLS handshake succeeds between PQC peers");

    let (_, conn) = stream.get_ref();
    let negotiated_kx = conn
        .negotiated_key_exchange_group()
        .expect("negotiated kx group");
    assert_eq!(negotiated_kx.name(), NamedGroup::X25519MLKEM768);
    let negotiated_suite = conn
        .negotiated_cipher_suite()
        .expect("cipher suite")
        .suite();
    assert!(
        matches!(
            negotiated_suite,
            CipherSuite::TLS13_AES_256_GCM_SHA384 | CipherSuite::TLS13_CHACHA20_POLY1305_SHA256
        ),
        "unexpected suite: {negotiated_suite:?}"
    );

    stream.write_all(b"PING").await.unwrap();
    stream.flush().await.unwrap();
    let mut pong = [0_u8; 4];
    stream.read_exact(&mut pong).await.unwrap();
    assert_eq!(&pong, b"PONG");
    srv_rx.await.unwrap().expect("server handshake ok");
    srv_task.await.unwrap();

    // 3. Full gap-net HttpClient HTTPS request under StrictPqcOnly over loopback.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_addr = listener.local_addr().unwrap();
    let http_acceptor = TlsServerAcceptor::from_pem_with_pqc(
        pki.srv_cert_pem.as_bytes(),
        pki.srv_key_pem.as_bytes(),
        None,
        false,
        vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        PqcTlsMode::StrictPqcOnly,
    )
    .unwrap();
    let app = Router::new().route("/pqc-ok", get(|| async { (StatusCode::OK, "mlkem768-ok") }));
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let http_srv = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut stop_rx => break,
                accepted = listener.accept() => {
                    let Ok((tcp, _)) = accepted else { break; };
                    let acc = http_acceptor.clone();
                    let router = app.clone();
                    tokio::spawn(async move {
                        if let Ok(tls) = acc.accept(tcp).await {
                            let _ = Builder::new(TokioExecutor::new())
                                .serve_connection(TokioIo::new(tls), TowerToHyperService::new(router))
                                .await;
                        }
                    });
                }
            }
        }
    });

    let policy = EgressPolicy::loopback_dev();
    let client = HttpClient::new(policy).with_tls(client_tls);
    let url = format!("https://localhost:{}/pqc-ok", http_addr.port());
    let resp = client
        .send(HttpRequest::get(url).with_timeout(Duration::from_secs(5)))
        .await
        .expect("HTTPS request over X25519MLKEM768 succeeds");
    assert_eq!(resp.status, StatusCode::OK);
    assert_eq!(resp.body.as_ref(), b"mlkem768-ok");
    let _ = stop_tx.send(());
    http_srv.abort();
}

// spec: SEC-112
// ADR-041
#[tokio::test]
async fn pqc_tls_strict_mode_rejects_classical_only_client_while_hybrid_allows_fallback() {
    let pki = build_loopback_pki();
    let classical_cfg = classical_only_client_config(pki.ca_pem.as_bytes());
    let classical_connector = tokio_rustls::TlsConnector::from(Arc::clone(&classical_cfg));

    // 1. StrictPqcOnly server MUST reject classical-only (X25519/P-256/P-384) client.
    let strict_acceptor = TlsServerAcceptor::from_pem_with_pqc(
        pki.srv_cert_pem.as_bytes(),
        pki.srv_key_pem.as_bytes(),
        None,
        false,
        vec![b"http/1.1".to_vec()],
        PqcTlsMode::StrictPqcOnly,
    )
    .unwrap();
    let (strict_addr, strict_rx, strict_task) = spawn_raw_tls_echo_server(strict_acceptor).await;
    let tcp_strict = tokio::net::TcpStream::connect(strict_addr).await.unwrap();
    let client_res = classical_connector
        .connect(ServerName::try_from("localhost").unwrap(), tcp_strict)
        .await;
    assert!(
        client_res.is_err(),
        "classical-only client must fail closed against StrictPqcOnly server"
    );
    assert!(strict_rx.await.unwrap().is_err());
    strict_task.await.unwrap();

    // 2. HybridPreferred server accepts classical-only client via X25519 fallback, and accepts
    // HybridPreferred client cleanly (with X25519MLKEM768 preferred).
    let hybrid_acceptor = TlsServerAcceptor::from_pem_with_pqc(
        pki.srv_cert_pem.as_bytes(),
        pki.srv_key_pem.as_bytes(),
        None,
        false,
        vec![b"http/1.1".to_vec()],
        PqcTlsMode::HybridPreferred,
    )
    .unwrap();
    let (hyb_addr, hyb_rx, hyb_task) = spawn_raw_tls_echo_server(hybrid_acceptor).await;
    let tcp_hyb = tokio::net::TcpStream::connect(hyb_addr).await.unwrap();
    let mut hyb_stream = classical_connector
        .connect(ServerName::try_from("localhost").unwrap(), tcp_hyb)
        .await
        .expect("HybridPreferred server falls back to X25519 for classical client");
    assert_eq!(
        hyb_stream
            .get_ref()
            .1
            .negotiated_key_exchange_group()
            .unwrap()
            .name(),
        NamedGroup::X25519
    );
    hyb_stream.write_all(b"PING").await.unwrap();
    hyb_stream.flush().await.unwrap();
    let mut pong = [0_u8; 4];
    hyb_stream.read_exact(&mut pong).await.unwrap();
    assert_eq!(&pong, b"PONG");
    hyb_rx.await.unwrap().expect("hybrid fallback handshake ok");
    hyb_task.await.unwrap();
}
