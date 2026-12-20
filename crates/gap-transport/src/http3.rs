//! Dual-stack HTTP/3 over QUIC (`RFC 9114`, TLS 1.3 ALPN `h3`) transport listener
//! (`OPS-005`, `OPS-002`, `RUN-090`, `INV-02`, `INV-15`, `ADR-026`).
//!
//! Enforces TLS 1.3 with `0-RTT` early data disabled (`max_early_data_size = 0`) so non-idempotent
//! operations cannot be replayed, caps active QUIC connections via an atomic semaphore, enforces
//! per-stream request body limits (`413 Payload Too Large`), streams HTTP/3 response bodies without
//! buffering (`graphql-sse`), and drains active connections within `shutdown_grace`.

use std::fmt;
use std::future::Future;
use std::io;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use bytes::{Buf, Bytes, BytesMut};
use http::header::{CONNECTION, HeaderName, TRANSFER_ENCODING, UPGRADE};
use http::{Request, Response, StatusCode};
use http_body_util::BodyExt as _;
use quinn::crypto::rustls::QuicServerConfig;
use rustls_pki_types::pem::PemObject as _;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use tower::ServiceExt as _;

use crate::serve::ServeOptions;

/// Default maximum request body size buffered from an HTTP/3 request stream (`1 MiB`).
pub const DEFAULT_HTTP3_MAX_BODY_BYTES: usize = 1_048_576;

/// Validated TLS 1.3 QUIC server configuration (`ALPN = h3`, `0-RTT` disabled, `OPS-005`).
#[derive(Clone)]
pub struct Http3TlsConfig {
    quic: Arc<QuicServerConfig>,
}

impl fmt::Debug for Http3TlsConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Http3TlsConfig")
            .field("alpn", &"h3")
            .field("zero_rtt", &false)
            .finish()
    }
}

impl Http3TlsConfig {
    /// Parses PEM-encoded certificate chain and private key bytes and builds a TLS 1.3 QUIC config
    /// with `ALPN = ["h3"]` and `max_early_data_size = 0` (`OPS-005`, `INV-15`).
    ///
    /// # Errors
    ///
    /// Returns [`io::ErrorKind::InvalidInput`] if PEM decoding fails, no certificates are present,
    /// or the keypair cannot configure TLS 1.3.
    pub fn from_pem(cert_pem: &[u8], key_pem: &[u8]) -> io::Result<Self> {
        Self::from_pem_with_client_ca(cert_pem, key_pem, None, false)
    }

    /// Parses PEM-encoded certificate chain, private key, and optional client-CA PEM to enforce
    /// mTLS client certificate verification over HTTP/3 (`FED-008`, `SEC-001`, `OPS-005`).
    ///
    /// # Errors
    ///
    /// Returns [`io::ErrorKind::InvalidInput`] if PEM decoding fails, no certificates are present,
    /// or the CA / keypair cannot configure TLS 1.3.
    pub fn from_pem_with_client_ca(
        cert_pem: &[u8],
        key_pem: &[u8],
        client_ca_pem: Option<&[u8]>,
        require_client_cert: bool,
    ) -> io::Result<Self> {
        Self::from_pem_with_options(
            cert_pem,
            key_pem,
            client_ca_pem,
            require_client_cert,
            gap_net::PqcTlsMode::HybridPreferred,
        )
    }

    /// Parses PEM-encoded certificate chain, private key, optional client-CA PEM, and explicit
    /// post-quantum TLS key-exchange policy [`gap_net::PqcTlsMode`] (`SEC-112`, `OPS-005`).
    ///
    /// # Errors
    ///
    /// Returns [`io::ErrorKind::InvalidInput`] if PEM decoding fails, no certificates are present,
    /// or the CA / keypair cannot configure TLS 1.3.
    pub fn from_pem_with_options(
        cert_pem: &[u8],
        key_pem: &[u8],
        client_ca_pem: Option<&[u8]>,
        require_client_cert: bool,
        pqc_mode: gap_net::PqcTlsMode,
    ) -> io::Result<Self> {
        let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|err| invalid(&format!("invalid HTTP/3 TLS certificate PEM: {err}")))?;
        if certs.is_empty() {
            return Err(invalid(
                "HTTP/3 TLS certificate PEM contained no certificates",
            ));
        }

        let key = PrivateKeyDer::from_pem_slice(key_pem)
            .map_err(|err| invalid(&format!("invalid HTTP/3 TLS private key PEM: {err}")))?;

        let provider = Arc::new(gap_net::gap_pqc_crypto_provider(pqc_mode));
        let builder = quinn::rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&quinn::rustls::version::TLS13])
            .map_err(|err| invalid(&format!("failed to configure TLS 1.3 for HTTP/3: {err}")))?;

        let mut tls_config = if let Some(ca_pem) = client_ca_pem {
            let verifier = crate::tls_evidence::build_client_cert_verifier_with_pqc(
                ca_pem,
                require_client_cert,
                pqc_mode,
            )?;
            builder
                .with_client_cert_verifier(verifier)
                .with_single_cert(certs, key)
                .map_err(|err| invalid(&format!("invalid HTTP/3 TLS keypair: {err}")))?
        } else {
            builder
                .with_no_client_auth()
                .with_single_cert(certs, key)
                .map_err(|err| invalid(&format!("invalid HTTP/3 TLS keypair: {err}")))?
        };

        // `OPS-005`: Disable TLS 1.3 0-RTT early data so mutations and MCP tool calls cannot replay.
        tls_config.max_early_data_size = 0;
        tls_config.alpn_protocols = vec![b"h3".to_vec()];

        let initial_suite = quinn::rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256
            .tls13()
            .and_then(|suite| suite.quic_suite())
            .ok_or_else(|| {
                invalid("missing RFC 9001 QUIC initial cipher suite TLS13_AES_128_GCM_SHA256")
            })?;
        // RFC 9001 mandates `TLS_AES_128_GCM_SHA256` strictly for Initial packet protection while
        // `gap_pqc_crypto_provider` keeps handshake/1-RTT traffic restricted to 256-bit AEADs (`SEC-112`).
        let quic =
            QuicServerConfig::with_initial(Arc::new(tls_config), initial_suite).map_err(|err| {
                invalid(&format!(
                    "failed to construct QUIC server TLS config: {err}"
                ))
            })?;
        Ok(Self {
            quic: Arc::new(quic),
        })
    }

    /// Generates an ephemeral self-signed PEM `(cert_pem, key_pem)` pair strictly for development
    /// or test fixtures (`OPS-005`).
    ///
    /// # Errors
    ///
    /// Returns [`io::ErrorKind::InvalidInput`] if `alt_names` is empty or certificate generation fails.
    pub fn self_signed_pem_for_dev(alt_names: &[String]) -> io::Result<(String, String)> {
        if alt_names.is_empty() {
            return Err(invalid(
                "self_signed_pem_for_dev requires at least one SAN entry",
            ));
        }
        let certified = rcgen::generate_simple_self_signed(alt_names.to_vec())
            .map_err(|err| invalid(&format!("failed to generate dev HTTP/3 TLS cert: {err}")))?;
        Ok((certified.cert.pem(), certified.signing_key.serialize_pem()))
    }

    /// Generates an ephemeral self-signed PEM `(cert_pem, key_pem)` pair with an additional
    /// SAN URI (e.g. `spiffe://cluster.local/ns/gap/sa/peer`) strictly for development or test
    /// fixtures (`FED-008`, `OPS-005`).
    ///
    /// # Errors
    ///
    /// Returns [`io::ErrorKind::InvalidInput`] if `alt_names` is empty, `spiffe_uri` is invalid,
    /// or certificate generation fails.
    pub fn self_signed_pem_with_spiffe_for_dev(
        alt_names: &[String],
        spiffe_uri: &str,
    ) -> io::Result<(String, String)> {
        if alt_names.is_empty() {
            return Err(invalid(
                "self_signed_pem_with_spiffe_for_dev requires at least one SAN entry",
            ));
        }
        let mut params = rcgen::CertificateParams::new(alt_names.to_vec())
            .map_err(|err| invalid(&format!("invalid SAN alt_names: {err}")))?;
        let uri: rcgen::string::Ia5String = spiffe_uri
            .try_into()
            .map_err(|err| invalid(&format!("invalid SPIFFE URI `{spiffe_uri}`: {err}")))?;
        params.subject_alt_names.push(rcgen::SanType::URI(uri));
        let key = rcgen::KeyPair::generate()
            .map_err(|err| invalid(&format!("failed to generate dev TLS keypair: {err}")))?;
        let cert = params
            .self_signed(&key)
            .map_err(|err| invalid(&format!("failed to sign dev TLS cert: {err}")))?;
        Ok((cert.pem(), key.serialize_pem()))
    }

    /// Generates an ephemeral self-signed certificate for `alt_names` strictly for `profile = "dev"`
    /// (`OPS-005`) and returns `(Http3TlsConfig, cert_der_bytes)`.
    ///
    /// # Errors
    ///
    /// Returns [`io::ErrorKind::InvalidInput`] if `alt_names` is empty or certificate generation fails.
    pub fn self_signed_for_dev(alt_names: &[String]) -> io::Result<(Self, Vec<u8>)> {
        Self::self_signed_for_dev_with_client_ca(alt_names, None, false)
    }

    /// Generates an ephemeral self-signed dev certificate with optional mTLS client-CA verification
    /// (`OPS-005`, `FED-008`) and returns `(Http3TlsConfig, cert_der_bytes)`.
    ///
    /// # Errors
    ///
    /// Returns [`io::ErrorKind::InvalidInput`] if `alt_names` is empty or certificate generation fails.
    pub fn self_signed_for_dev_with_client_ca(
        alt_names: &[String],
        client_ca_pem: Option<&[u8]>,
        require_client_cert: bool,
    ) -> io::Result<(Self, Vec<u8>)> {
        Self::self_signed_for_dev_with_options(
            alt_names,
            client_ca_pem,
            require_client_cert,
            gap_net::PqcTlsMode::HybridPreferred,
        )
    }

    /// Generates an ephemeral self-signed dev certificate with optional mTLS client-CA verification
    /// and explicit [`gap_net::PqcTlsMode`] (`SEC-112`, `OPS-005`).
    ///
    /// # Errors
    ///
    /// Returns [`io::ErrorKind::InvalidInput`] if `alt_names` is empty or certificate generation fails.
    pub fn self_signed_for_dev_with_options(
        alt_names: &[String],
        client_ca_pem: Option<&[u8]>,
        require_client_cert: bool,
        pqc_mode: gap_net::PqcTlsMode,
    ) -> io::Result<(Self, Vec<u8>)> {
        if alt_names.is_empty() {
            return Err(invalid(
                "self_signed_for_dev requires at least one SAN entry",
            ));
        }
        let certified = rcgen::generate_simple_self_signed(alt_names.to_vec())
            .map_err(|err| invalid(&format!("failed to generate dev HTTP/3 TLS cert: {err}")))?;
        let cert_der = certified.cert.der().as_ref().to_vec();
        let cert_pem = certified.cert.pem();
        let key_pem = certified.signing_key.serialize_pem();
        let tls = Self::from_pem_with_options(
            cert_pem.as_bytes(),
            key_pem.as_bytes(),
            client_ca_pem,
            require_client_cert,
            pqc_mode,
        )?;
        Ok((tls, cert_der))
    }
}

/// Hardening knobs for [`serve_http3`] (`OPS-005`, `RUN-090`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Http3ServeOptions {
    /// Connection cap, handshake timeout, and shutdown grace period shared with TCP transport.
    pub serve: ServeOptions,
    /// Maximum incoming HTTP/3 request body size per stream in bytes.
    pub max_request_body_bytes: usize,
}

impl Default for Http3ServeOptions {
    fn default() -> Self {
        Self {
            serve: ServeOptions::default(),
            max_request_body_bytes: DEFAULT_HTTP3_MAX_BODY_BYTES,
        }
    }
}

impl Http3ServeOptions {
    /// Validates all HTTP/3 listener options.
    ///
    /// # Errors
    ///
    /// Returns [`io::ErrorKind::InvalidInput`] for invalid nested [`ServeOptions`] or zero
    /// `max_request_body_bytes`.
    pub fn validate(&self) -> io::Result<()> {
        self.serve.validate()?;
        if self.max_request_body_bytes == 0 {
            return Err(invalid("max_request_body_bytes must be greater than zero"));
        }
        Ok(())
    }
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.to_owned())
}

fn strip_rfc9114_connection_headers(headers: &mut http::HeaderMap) {
    let keep_alive = HeaderName::from_static("keep-alive");
    let proxy_connection = HeaderName::from_static("proxy-connection");
    headers.remove(CONNECTION);
    headers.remove(&keep_alive);
    headers.remove(&proxy_connection);
    headers.remove(TRANSFER_ENCODING);
    headers.remove(UPGRADE);
}

async fn read_bounded_request_body<S, B>(
    stream: &mut h3::server::RequestStream<S, B>,
    max_bytes: usize,
) -> Result<Result<Bytes, StatusCode>, h3::error::StreamError>
where
    S: h3::quic::RecvStream,
    B: Buf,
{
    let mut out = BytesMut::new();
    while let Some(mut chunk) = stream.recv_data().await? {
        let chunk_len = chunk.remaining();
        if out.len().saturating_add(chunk_len) > max_bytes {
            return Ok(Err(StatusCode::PAYLOAD_TOO_LARGE));
        }
        while chunk.has_remaining() {
            let slice = chunk.chunk();
            out.extend_from_slice(slice);
            let consumed = slice.len();
            chunk.advance(consumed);
        }
    }
    Ok(Ok(out.freeze()))
}

async fn handle_http3_stream<S>(
    resolver: h3::server::RequestResolver<S, Bytes>,
    app: Router,
    max_body_bytes: usize,
    stream_timeout: Duration,
) where
    S: h3::quic::Connection<Bytes>,
    S::BidiStream: h3::quic::SendStream<Bytes> + h3::quic::RecvStream,
{
    let (parts, mut stream) = match tokio::time::timeout(stream_timeout, resolver.resolve_request())
        .await
    {
        Ok(Ok((req, stream))) => (req.into_parts().0, stream),
        Ok(Err(err)) => {
            tracing::debug!(%err, "failed resolving HTTP/3 request headers");
            return;
        }
        Err(_) => {
            tracing::debug!(timeout = ?stream_timeout, "timed out resolving HTTP/3 request headers");
            return;
        }
    };

    let body_bytes = match tokio::time::timeout(
        stream_timeout,
        read_bounded_request_body(&mut stream, max_body_bytes),
    )
    .await
    {
        Ok(Ok(Ok(bytes))) => bytes,
        Ok(Ok(Err(status))) => {
            if let Ok(resp) = Response::builder().status(status).body(()) {
                let _ = stream.send_response(resp).await;
                let _ = stream.finish().await;
            }
            return;
        }
        Ok(Err(err)) => {
            tracing::debug!(%err, "failed reading HTTP/3 request body");
            return;
        }
        Err(_) => {
            tracing::debug!(timeout = ?stream_timeout, "timed out reading HTTP/3 request body");
            if let Ok(resp) = Response::builder()
                .status(StatusCode::REQUEST_TIMEOUT)
                .body(())
            {
                let _ = stream.send_response(resp).await;
                let _ = stream.finish().await;
            }
            return;
        }
    };

    let request = Request::from_parts(parts, Body::from(body_bytes));
    let response = match app.oneshot(request).await {
        Ok(resp) => resp,
        Err(infallible) => match infallible {},
    };

    let (mut resp_parts, mut resp_body) = response.into_parts();
    strip_rfc9114_connection_headers(&mut resp_parts.headers);

    let head = Response::from_parts(resp_parts, ());
    if let Err(err) = stream.send_response(head).await {
        tracing::debug!(%err, "failed sending HTTP/3 response headers");
        return;
    }

    while let Some(frame_res) = resp_body.frame().await {
        match frame_res {
            Ok(frame) => {
                if let Ok(data) = frame.into_data()
                    && !data.is_empty()
                    && let Err(err) = stream.send_data(data).await
                {
                    tracing::debug!(%err, "failed streaming HTTP/3 response body frame");
                    return;
                }
            }
            Err(err) => {
                tracing::debug!(%err, "error polling axum response body over HTTP/3");
                return;
            }
        }
    }

    if let Err(err) = stream.finish().await {
        tracing::debug!(%err, "failed finishing HTTP/3 response stream");
    }
}

async fn handle_http3_connection(
    connecting: quinn::Incoming,
    app: Router,
    header_read_timeout: Duration,
    max_body_bytes: usize,
    shutdown: CancellationToken,
    permit: tokio::sync::OwnedSemaphorePermit,
) {
    let _permit = permit;
    let Ok(accept_res) = connecting.accept() else {
        return;
    };
    let quinn_conn = match tokio::time::timeout(header_read_timeout, accept_res).await {
        Ok(Ok(conn)) => conn,
        Ok(Err(err)) => {
            tracing::debug!(%err, "QUIC TLS handshake failed");
            return;
        }
        Err(_) => {
            tracing::debug!(timeout = ?header_read_timeout, "QUIC TLS handshake timed out");
            return;
        }
    };

    let peer_tls_evidence = quinn_conn
        .peer_identity()
        .and_then(|any| any.downcast::<Vec<CertificateDer<'static>>>().ok())
        .and_then(|certs| crate::tls_evidence::extract_peer_tls_evidence(Some(&certs)));

    let mut h3_conn: h3::server::Connection<h3_quinn::Connection, Bytes> =
        match h3::server::Connection::new(h3_quinn::Connection::new(quinn_conn)).await {
            Ok(conn) => conn,
            Err(err) => {
                tracing::debug!(%err, "HTTP/3 server connection initialization failed");
                return;
            }
        };

    let mut streams = JoinSet::new();
    loop {
        tokio::select! {
            () = shutdown.cancelled() => {
                let _ = h3_conn.shutdown(0).await;
                break;
            }
            _ = streams.join_next(), if !streams.is_empty() => {}
            accepted = h3_conn.accept() => {
                match accepted {
                    Ok(Some(resolver)) => {
                        let app_clone = app.clone();
                        let evidence = peer_tls_evidence.clone();
                        streams.spawn(async move {
                            gap_ngc_sdk::peer::with_peer_tls_evidence(
                                evidence,
                                handle_http3_stream(
                                    resolver,
                                    app_clone,
                                    max_body_bytes,
                                    header_read_timeout,
                                ),
                            )
                            .await;
                        });
                    }
                    Ok(None) => break,
                    Err(err) => {
                        tracing::debug!(%err, "HTTP/3 connection accept closed");
                        break;
                    }
                }
            }
        }
    }

    while streams.join_next().await.is_some() {}
}

/// Serves `app` over QUIC + HTTP/3 (`RFC 9114`, `OPS-005`) on `udp_socket` until `shutdown`
/// resolves, then stops accepting new connections and drains in-flight streams for at most
/// `options.serve.shutdown_grace` (`RUN-090`).
///
/// # Errors
///
/// Returns an [`io::Error`] if `options` fail validation or `udp_socket` cannot be configured or
/// bound to the async runtime.
pub async fn serve_http3(
    udp_socket: std::net::UdpSocket,
    tls: Http3TlsConfig,
    app: Router,
    shutdown: impl Future<Output = ()> + Send,
    options: Http3ServeOptions,
) -> io::Result<()> {
    options.validate()?;
    udp_socket.set_nonblocking(true)?;

    let mut transport_cfg = quinn::TransportConfig::default();
    transport_cfg.max_concurrent_bidi_streams(256_u32.into());
    transport_cfg.max_concurrent_uni_streams(64_u32.into());

    let mut server_config = quinn::ServerConfig::with_crypto(tls.quic);
    server_config.transport_config(Arc::new(transport_cfg));

    let runtime = quinn::default_runtime()
        .ok_or_else(|| io::Error::other("no async UDP runtime available for HTTP/3"))?;
    let endpoint = quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        Some(server_config),
        udp_socket,
        runtime,
    )?;

    let permits = Arc::new(Semaphore::new(options.serve.max_connections));
    let shutdown_token = CancellationToken::new();
    let mut conn_tasks = JoinSet::new();

    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            () = &mut shutdown => {
                shutdown_token.cancel();
                break;
            }
            _ = conn_tasks.join_next(), if !conn_tasks.is_empty() => {}
            incoming_opt = endpoint.accept() => {
                let Some(incoming) = incoming_opt else {
                    break;
                };
                let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
                    tracing::warn!(max = options.serve.max_connections, "HTTP/3 connection cap reached: refusing QUIC handshake");
                    incoming.refuse();
                    continue;
                };
                let app_clone = app.clone();
                let timeout = options.serve.header_read_timeout;
                let max_body = options.max_request_body_bytes;
                let tok = shutdown_token.clone();
                conn_tasks.spawn(async move {
                    handle_http3_connection(incoming, app_clone, timeout, max_body, tok, permit).await;
                });
            }
        }
    }

    // Wait gracefully for in-flight HTTP/3 connections within `shutdown_grace`, then close endpoint.
    let drain = async { while conn_tasks.join_next().await.is_some() {} };
    if tokio::time::timeout(options.serve.shutdown_grace, drain)
        .await
        .is_err()
    {
        tracing::warn!(
            grace = ?options.serve.shutdown_grace,
            "HTTP/3 shutdown grace elapsed with connections still open"
        );
    }
    endpoint.close(0_u32.into(), b"draining");
    endpoint.wait_idle().await;
    Ok(())
}
