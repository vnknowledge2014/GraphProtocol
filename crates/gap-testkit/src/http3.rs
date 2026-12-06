//! Asynchronous HTTP/3 over QUIC client used exclusively in integration tests and release
//! benchmarks (`OPS-005`, `KI-M8-03`).

use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use bytes::{Buf, Bytes, BytesMut};
use futures_util::future;
use http::{Request, Response};
use quinn::crypto::rustls::QuicClientConfig;
use rustls_pki_types::pem::PemObject as _;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use tokio::task::JoinHandle;

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.to_owned())
}

/// Active HTTP/3 response body stream returned by [`Http3Client::open_stream`].
pub struct Http3ResponseStream {
    inner: h3::client::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
}

impl fmt::Debug for Http3ResponseStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Http3ResponseStream")
            .field("stream_id", &self.inner.id())
            .finish()
    }
}

impl Http3ResponseStream {
    /// Reads the next chunk from the HTTP/3 response body, returning `Ok(None)` on EOF.
    ///
    /// # Errors
    ///
    /// Returns [`io::Error`] if the HTTP/3 stream fails or resets.
    pub async fn next_chunk(&mut self) -> io::Result<Option<Bytes>> {
        let chunk_opt = self
            .inner
            .recv_data()
            .await
            .map_err(|err| io::Error::other(format!("HTTP/3 recv_data failed: {err}")))?;
        let Some(mut buf) = chunk_opt else {
            return Ok(None);
        };
        let mut out = BytesMut::with_capacity(buf.remaining());
        while buf.has_remaining() {
            let slice = buf.chunk();
            out.extend_from_slice(slice);
            let n = slice.len();
            buf.advance(n);
        }
        Ok(Some(out.freeze()))
    }
}

/// Asynchronous HTTP/3 over QUIC client used for end-to-end verification and test drills (`OPS-005`).
pub struct Http3Client {
    send_request: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    endpoint: quinn::Endpoint,
    driver_task: JoinHandle<()>,
}

impl fmt::Debug for Http3Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Http3Client").finish_non_exhaustive()
    }
}

impl Drop for Http3Client {
    fn drop(&mut self) {
        self.driver_task.abort();
        self.endpoint.close(0_u32.into(), b"client_drop");
    }
}

impl Http3Client {
    /// Connects to an mTLS HTTP/3 server at `server_addr`, verifying the server against `ca_pem`
    /// and presenting `(client_cert_pem, client_key_pem)` (`FED-008`, `SEC-001`).
    ///
    /// # Errors
    ///
    /// Returns [`io::Error`] if PEM parsing, TLS verification, UDP socket binding, or QUIC/HTTP/3
    /// handshake fails.
    pub async fn connect_mtls_pem(
        server_addr: SocketAddr,
        server_name: &str,
        ca_pem: &[u8],
        client_cert_pem: &[u8],
        client_key_pem: &[u8],
    ) -> io::Result<Self> {
        Self::connect_mtls_pem_with_pqc(
            server_addr,
            server_name,
            ca_pem,
            client_cert_pem,
            client_key_pem,
            gap_net::PqcTlsMode::HybridPreferred,
        )
        .await
    }

    /// Connects to an mTLS HTTP/3 server honoring `pqc_mode` (`SEC-112`, `FED-008`, `SEC-001`).
    ///
    /// # Errors
    ///
    /// Returns [`io::Error`] if PEM parsing, TLS verification, UDP socket binding, or QUIC/HTTP/3
    /// handshake fails.
    pub async fn connect_mtls_pem_with_pqc(
        server_addr: SocketAddr,
        server_name: &str,
        ca_pem: &[u8],
        client_cert_pem: &[u8],
        client_key_pem: &[u8],
        pqc_mode: gap_net::PqcTlsMode,
    ) -> io::Result<Self> {
        let ca_certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(ca_pem)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|err| invalid(&format!("invalid CA PEM: {err}")))?;
        let mut roots = quinn::rustls::RootCertStore::empty();
        for cert in ca_certs {
            roots
                .add(cert)
                .map_err(|err| invalid(&format!("invalid CA certificate: {err}")))?;
        }
        let client_certs: Vec<CertificateDer<'static>> =
            CertificateDer::pem_slice_iter(client_cert_pem)
                .collect::<Result<Vec<_>, _>>()
                .map_err(|err| invalid(&format!("invalid client cert PEM: {err}")))?;
        let client_key = PrivateKeyDer::from_pem_slice(client_key_pem)
            .map_err(|err| invalid(&format!("invalid client key PEM: {err}")))?;

        let provider = Arc::new(gap_net::gap_pqc_crypto_provider(pqc_mode));
        let mut tls_client = quinn::rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&quinn::rustls::version::TLS13])
            .map_err(|err| invalid(&format!("TLS 1.3 client setup failed: {err}")))?
            .with_root_certificates(roots)
            .with_client_auth_cert(client_certs, client_key)
            .map_err(|err| invalid(&format!("invalid mTLS client identity: {err}")))?;
        tls_client.alpn_protocols = vec![b"h3".to_vec()];
        tls_client.enable_early_data = false;

        Self::connect_with_tls(server_addr, server_name, tls_client).await
    }

    /// Connects to a development HTTP/3 server at `server_addr` trusting `trusted_cert_der`.
    ///
    /// # Errors
    ///
    /// Returns [`io::Error`] if TLS verification, UDP socket binding, or QUIC/HTTP/3 handshake fails.
    pub async fn connect_pinned_der(
        server_addr: SocketAddr,
        server_name: &str,
        trusted_cert_der: &[u8],
    ) -> io::Result<Self> {
        Self::connect_pinned_der_with_pqc(
            server_addr,
            server_name,
            trusted_cert_der,
            gap_net::PqcTlsMode::HybridPreferred,
        )
        .await
    }

    /// Connects to a development HTTP/3 server at `server_addr` trusting `trusted_cert_der`
    /// with explicit [`gap_net::PqcTlsMode`] (`SEC-112`, `OPS-005`).
    ///
    /// # Errors
    ///
    /// Returns [`io::Error`] if TLS verification, UDP socket binding, or QUIC/HTTP/3 handshake fails.
    pub async fn connect_pinned_der_with_pqc(
        server_addr: SocketAddr,
        server_name: &str,
        trusted_cert_der: &[u8],
        pqc_mode: gap_net::PqcTlsMode,
    ) -> io::Result<Self> {
        let mut roots = quinn::rustls::RootCertStore::empty();
        roots
            .add(CertificateDer::from(trusted_cert_der.to_vec()))
            .map_err(|err| invalid(&format!("invalid pinned DER certificate: {err}")))?;

        let provider = Arc::new(gap_net::gap_pqc_crypto_provider(pqc_mode));
        let mut tls_client = quinn::rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&quinn::rustls::version::TLS13])
            .map_err(|err| invalid(&format!("TLS 1.3 client setup failed: {err}")))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        tls_client.alpn_protocols = vec![b"h3".to_vec()];
        tls_client.enable_early_data = false;

        Self::connect_with_tls(server_addr, server_name, tls_client).await
    }

    /// Connects to an HTTP/3 server using an explicit caller-supplied `quinn::rustls::CryptoProvider`
    /// (intended for negative tests verifying classical-only peers are rejected by `StrictPqcOnly`).
    ///
    /// # Errors
    ///
    /// Returns [`io::Error`] if TLS verification, UDP socket binding, or QUIC/HTTP/3 handshake fails.
    pub async fn connect_pinned_der_with_provider(
        server_addr: SocketAddr,
        server_name: &str,
        trusted_cert_der: &[u8],
        provider: Arc<quinn::rustls::crypto::CryptoProvider>,
    ) -> io::Result<Self> {
        let mut roots = quinn::rustls::RootCertStore::empty();
        roots
            .add(CertificateDer::from(trusted_cert_der.to_vec()))
            .map_err(|err| invalid(&format!("invalid pinned DER certificate: {err}")))?;

        let mut tls_client = quinn::rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&quinn::rustls::version::TLS13])
            .map_err(|err| invalid(&format!("TLS 1.3 client setup failed: {err}")))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        tls_client.alpn_protocols = vec![b"h3".to_vec()];
        tls_client.enable_early_data = false;

        Self::connect_with_tls(server_addr, server_name, tls_client).await
    }

    async fn connect_with_tls(
        server_addr: SocketAddr,
        server_name: &str,
        tls_client: quinn::rustls::ClientConfig,
    ) -> io::Result<Self> {
        let initial_suite = quinn::rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256
            .tls13()
            .and_then(|suite| suite.quic_suite())
            .ok_or_else(|| {
                invalid("missing RFC 9001 QUIC initial cipher suite TLS13_AES_128_GCM_SHA256")
            })?;
        let quic_client = QuicClientConfig::with_initial(Arc::new(tls_client), initial_suite)
            .map_err(|err| invalid(&format!("QUIC client TLS config failed: {err}")))?;

        let bind_addr: SocketAddr = if server_addr.is_ipv4() {
            SocketAddr::from(([127, 0, 0, 1], 0))
        } else {
            SocketAddr::from(([0_u16; 8], 0))
        };
        let mut endpoint = quinn::Endpoint::client(bind_addr)?;
        endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic_client)));

        let connecting = endpoint
            .connect(server_addr, server_name)
            .map_err(|err| io::Error::other(format!("QUIC connect error: {err}")))?;
        let conn = connecting
            .await
            .map_err(|err| io::Error::other(format!("QUIC handshake failed: {err}")))?;

        let (mut driver, send_request) = h3::client::new(h3_quinn::Connection::new(conn))
            .await
            .map_err(|err| io::Error::other(format!("HTTP/3 client setup failed: {err}")))?;

        let driver_task = tokio::spawn(async move {
            let _ = future::poll_fn(|cx| driver.poll_close(cx)).await;
        });

        Ok(Self {
            send_request,
            endpoint,
            driver_task,
        })
    }

    /// Sends an HTTP/3 request and opens the response stream for incremental consumption (`graphql-sse`).
    ///
    /// # Errors
    ///
    /// Returns [`io::Error`] if sending headers/body or awaiting initial response headers fails.
    pub async fn open_stream(
        &mut self,
        request: Request<Bytes>,
    ) -> io::Result<(Response<()>, Http3ResponseStream)> {
        let (parts, body) = request.into_parts();
        let head = Request::from_parts(parts, ());
        let mut req_stream = self
            .send_request
            .send_request(head)
            .await
            .map_err(|err| io::Error::other(format!("HTTP/3 send_request failed: {err}")))?;
        if !body.is_empty() {
            req_stream
                .send_data(body)
                .await
                .map_err(|err| io::Error::other(format!("HTTP/3 send_data failed: {err}")))?;
        }
        req_stream
            .finish()
            .await
            .map_err(|err| io::Error::other(format!("HTTP/3 finish request failed: {err}")))?;
        let response = req_stream
            .recv_response()
            .await
            .map_err(|err| io::Error::other(format!("HTTP/3 recv_response failed: {err}")))?;
        Ok((response, Http3ResponseStream { inner: req_stream }))
    }

    /// Sends a unary HTTP/3 request and collects its full response body.
    ///
    /// # Errors
    ///
    /// Returns [`io::Error`] on stream or protocol error.
    pub async fn request(&mut self, request: Request<Bytes>) -> io::Result<(Response<()>, Bytes)> {
        let (response, mut stream) = self.open_stream(request).await?;
        let mut buf = BytesMut::new();
        while let Some(chunk) = stream.next_chunk().await? {
            buf.extend_from_slice(&chunk);
        }
        Ok((response, buf.freeze()))
    }
}
