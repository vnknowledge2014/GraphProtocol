//! Pure-`rustls` IP-pinned TCP / TLS / mTLS stream connector for `EgressGuard`-validated gRPC
//! endpoints (`FED-005`, `FED-008`, `SEC-075`, `NGC-001`).

use std::fmt;
use std::io::{self, Cursor, Read as _, Write as _};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use gap_sec::egress::{PinnedEndpoint, Scheme};
use rustls::RootCertStore;
use rustls_pki_types::pem::PemObject as _;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, ReadBuf};
use tokio::net::TcpStream;
use tokio::time::Instant;

fn invalid(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg.to_owned())
}

/// Validated TLS/mTLS client configuration for outbound IP-pinned `https://` gRPC peer channels
/// (`FED-008`, `SEC-075`, `NGC-001`).
#[derive(Clone)]
pub struct PinnedTlsClientConfig {
    client_config: Arc<rustls::ClientConfig>,
    pinned_spiffe_id: Option<String>,
}

impl fmt::Debug for PinnedTlsClientConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PinnedTlsClientConfig")
            .field("alpn", &self.client_config.alpn_protocols)
            .field("pinned_spiffe_id", &self.pinned_spiffe_id)
            .finish()
    }
}

impl PinnedTlsClientConfig {
    /// Builds a [`PinnedTlsClientConfig`] from PEM-encoded root CA certificates and optional
    /// client mTLS certificate chain + private key (`FED-008`, `SEC-001`).
    ///
    /// # Errors
    ///
    /// Returns [`io::ErrorKind::InvalidInput`] if CA PEM parsing fails, no roots are provided,
    /// client cert/key are unpaired or invalid, or `rustls::ClientConfig` construction fails.
    pub fn from_pem(
        ca_pem: &[u8],
        client_cert_pem: Option<&[u8]>,
        client_key_pem: Option<&[u8]>,
    ) -> io::Result<Self> {
        Self::from_pem_with_alpn(
            ca_pem,
            client_cert_pem,
            client_key_pem,
            vec![b"h2".to_vec()],
        )
    }

    /// Builds a [`PinnedTlsClientConfig`] with explicit ALPN protocol preferences (e.g., `["h2"]`
    /// for gRPC or `["http/1.1"]` for HTTP/1.1 peer/STS transports) (`FED-002`, `FED-008`, `SEC-001`).
    ///
    /// # Errors
    ///
    /// Returns [`io::ErrorKind::InvalidInput`] if CA PEM parsing fails, no roots are provided,
    /// client cert/key are unpaired or invalid, or `rustls::ClientConfig` construction fails.
    pub fn from_pem_with_alpn(
        ca_pem: &[u8],
        client_cert_pem: Option<&[u8]>,
        client_key_pem: Option<&[u8]>,
        alpn_protocols: Vec<Vec<u8>>,
    ) -> io::Result<Self> {
        let ca_certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(ca_pem)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|err| invalid(&format!("invalid peer TLS CA PEM: {err}")))?;
        if ca_certs.is_empty() {
            return Err(invalid("peer TLS CA PEM contained no certificates"));
        }
        let mut roots = RootCertStore::empty();
        for cert in ca_certs {
            roots
                .add(cert)
                .map_err(|err| invalid(&format!("invalid peer TLS CA certificate: {err}")))?;
        }

        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let builder = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|err| invalid(&format!("failed to configure peer TLS versions: {err}")))?
            .with_root_certificates(roots);

        let mut client_config = match (client_cert_pem, client_key_pem) {
            (Some(cert_pem), Some(key_pem)) => {
                let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem)
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|err| {
                        invalid(&format!("invalid peer mTLS client certificate PEM: {err}"))
                    })?;
                if certs.is_empty() {
                    return Err(invalid(
                        "peer mTLS client certificate PEM contained no certificates",
                    ));
                }
                let key = PrivateKeyDer::from_pem_slice(key_pem).map_err(|err| {
                    invalid(&format!("invalid peer mTLS client private key PEM: {err}"))
                })?;
                builder
                    .with_client_auth_cert(certs, key)
                    .map_err(|err| invalid(&format!("invalid peer mTLS client keypair: {err}")))?
            }
            (None, None) => builder.with_no_client_auth(),
            _ => {
                return Err(invalid(
                    "peer mTLS client certificate and private key must both be provided",
                ));
            }
        };
        client_config.alpn_protocols = alpn_protocols;
        Ok(Self {
            client_config: Arc::new(client_config),
            pinned_spiffe_id: None,
        })
    }

    /// Returns a cloned [`PinnedTlsClientConfig`] overriding `alpn_protocols` (e.g., `http/1.1`).
    #[must_use]
    pub fn with_alpn(&self, alpn_protocols: Vec<Vec<u8>>) -> Self {
        let mut cfg = (*self.client_config).clone();
        cfg.alpn_protocols = alpn_protocols;
        Self {
            client_config: Arc::new(cfg),
            pinned_spiffe_id: self.pinned_spiffe_id.clone(),
        }
    }

    /// Returns a cloned [`PinnedTlsClientConfig`] enforcing an exact peer certificate SAN URI
    /// match against `pinned_spiffe_id` during TLS handshakes (`FED-008`, `SEC-001`).
    #[must_use]
    pub fn with_pinned_spiffe_id(&self, pinned_spiffe_id: Option<String>) -> Self {
        Self {
            client_config: Arc::clone(&self.client_config),
            pinned_spiffe_id,
        }
    }

    /// Returns the configured pinned SPIFFE SAN URI, if any.
    #[must_use]
    pub fn pinned_spiffe_id(&self) -> Option<&str> {
        self.pinned_spiffe_id.as_deref()
    }
}

fn verify_pinned_spiffe_id(
    conn: &rustls::ClientConnection,
    pinned_spiffe_id: Option<&str>,
) -> io::Result<()> {
    let Some(expected) = pinned_spiffe_id else {
        return Ok(());
    };
    let leaf = conn
        .peer_certificates()
        .and_then(|certs| certs.first())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "peer TLS handshake presented no leaf certificate for pinned_spiffe_id verification",
            )
        })?;
    let (san_uris, _) =
        crate::tls_evidence::parse_x509_san_and_subject(leaf.as_ref()).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "failed to parse peer leaf certificate SAN URIs for pinned_spiffe_id verification",
            )
        })?;
    if !san_uris.iter().any(|uri| uri == expected) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("peer certificate SAN URI does not match pinned_spiffe_id `{expected}`"),
        ));
    }
    Ok(())
}

/// Asynchronous byte stream wrapping either a plain `TcpStream` or a `rustls` TLS/mTLS stream.
pub enum PinnedIoStream {
    /// Cleartext `TcpStream` (only permitted when `EgressGuard` approved `Scheme::Http`).
    Plain(TcpStream),
    /// Authenticated `rustls::ClientConnection` over an IP-pinned `TcpStream`.
    Tls(Box<RustlsClientStream>),
}

/// Async `rustls` client stream over `TcpStream` without `tokio-rustls`.
pub struct RustlsClientStream {
    io: TcpStream,
    conn: rustls::ClientConnection,
    out_buf: Vec<u8>,
    out_pos: usize,
    close_notify_sent: bool,
}

impl RustlsClientStream {
    fn drain_tls_writes(&mut self) -> io::Result<()> {
        if self.out_pos >= self.out_buf.len() {
            self.out_buf.clear();
            self.out_pos = 0;
        }
        while self.conn.wants_write() {
            let written = self.conn.write_tls(&mut self.out_buf)?;
            if written == 0 {
                break;
            }
        }
        Ok(())
    }

    fn poll_flush_out(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Err(err) = self.drain_tls_writes() {
            return Poll::Ready(Err(err));
        }
        while self.out_pos < self.out_buf.len() {
            match Pin::new(&mut self.io).poll_write(cx, &self.out_buf[self.out_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "TCP write returned 0 bytes during client TLS flush",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    self.out_pos += n;
                }
            }
        }
        self.out_buf.clear();
        self.out_pos = 0;
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for RustlsClientStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        loop {
            if buf.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }
            let unfilled = buf.initialize_unfilled();
            match this.conn.reader().read(unfilled) {
                Ok(0) => return Poll::Ready(Ok(())),
                Ok(n) => {
                    buf.advance(n);
                    return Poll::Ready(Ok(()));
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
                Err(err) => return Poll::Ready(Err(err)),
            }

            let _ = this.poll_flush_out(cx);

            let mut tmp = [0_u8; 16_384];
            let mut rbuf = ReadBuf::new(&mut tmp);
            match Pin::new(&mut this.io).poll_read(cx, &mut rbuf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Ready(Ok(())) => {
                    let filled = rbuf.filled();
                    if filled.is_empty() {
                        return Poll::Ready(Ok(()));
                    }
                    let mut cursor = Cursor::new(filled);
                    if let Err(err) = this.conn.read_tls(&mut cursor) {
                        return Poll::Ready(Err(err));
                    }
                    if let Err(err) = this.conn.process_new_packets() {
                        let _ = this.drain_tls_writes();
                        return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, err)));
                    }
                }
            }
        }
    }
}

impl AsyncWrite for RustlsClientStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if this.out_buf.len().saturating_sub(this.out_pos) > 65_536 {
            match this.poll_flush_out(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Ready(Ok(())) => {}
            }
        }
        let n = this.conn.writer().write(data)?;
        match this.poll_flush_out(cx) {
            Poll::Pending | Poll::Ready(Ok(())) => Poll::Ready(Ok(n)),
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        this.conn.writer().flush()?;
        match this.poll_flush_out(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Ready(Ok(())) => Pin::new(&mut this.io).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if !this.close_notify_sent {
            this.conn.send_close_notify();
            this.close_notify_sent = true;
        }
        match this.poll_flush_out(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Ready(Ok(())) => Pin::new(&mut this.io).poll_shutdown(cx),
        }
    }
}

impl AsyncRead for PinnedIoStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => Pin::new(&mut **s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for PinnedIoStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut *self {
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tls(s) => Pin::new(&mut **s).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::Tls(s) => Pin::new(&mut **s).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tls(s) => Pin::new(&mut **s).poll_shutdown(cx),
        }
    }
}

async fn connect_tcp_pinned(pinned: &PinnedEndpoint, deadline: Instant) -> io::Result<TcpStream> {
    let mut last_err = invalid("no pinned socket addresses");
    for addr in &pinned.pinned_addrs {
        let now = Instant::now();
        if now >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "pinned TCP connect timed out",
            ));
        }
        let rem = deadline.saturating_duration_since(now);
        match tokio::time::timeout(rem, TcpStream::connect(*addr)).await {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(err)) => last_err = err,
            Err(_) => {
                last_err = io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("pinned TCP connect to {addr} timed out"),
                );
            }
        }
    }
    Err(last_err)
}

async fn handshake_tls(
    mut io: TcpStream,
    config: Arc<rustls::ClientConfig>,
    sni_host: &str,
    pinned_spiffe_id: Option<&str>,
    deadline: Instant,
) -> io::Result<RustlsClientStream> {
    let server_name = ServerName::try_from(sni_host.to_owned())
        .map_err(|err| invalid(&format!("invalid TLS SNI host `{sni_host}`: {err}")))?;
    let mut conn = rustls::ClientConnection::new(config, server_name)
        .map_err(|err| invalid(&format!("failed to create rustls client connection: {err}")))?;
    let mut out_buf = Vec::new();
    let mut read_buf = [0_u8; 16_384];

    while conn.is_handshaking() {
        while conn.wants_write() {
            let n = conn.write_tls(&mut out_buf)?;
            if n == 0 {
                break;
            }
        }
        if !out_buf.is_empty() {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "client TLS handshake write timed out",
                ));
            }
            tokio::time::timeout(rem, io.write_all(&out_buf))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TLS write timed out"))??;
            out_buf.clear();
        }
        if !conn.is_handshaking() {
            break;
        }
        if conn.wants_read() {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "client TLS handshake read timed out",
                ));
            }
            let n = tokio::time::timeout(rem, io.read(&mut read_buf))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TLS read timed out"))??;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "EOF during client TLS handshake",
                ));
            }
            let mut cursor = Cursor::new(&read_buf[..n]);
            conn.read_tls(&mut cursor)?;
            if let Err(err) = conn.process_new_packets() {
                while conn.wants_write() {
                    if conn.write_tls(&mut out_buf).unwrap_or(0) == 0 {
                        break;
                    }
                }
                if !out_buf.is_empty() {
                    let _ = io.write_all(&out_buf).await;
                }
                return Err(io::Error::new(io::ErrorKind::InvalidData, err));
            }
        }
    }

    while conn.wants_write() {
        let n = conn.write_tls(&mut out_buf)?;
        if n == 0 {
            break;
        }
    }
    if !out_buf.is_empty() {
        let rem = deadline.saturating_duration_since(Instant::now());
        if !rem.is_zero() {
            let _ = tokio::time::timeout(rem, io.write_all(&out_buf)).await;
        }
        out_buf.clear();
    }

    if let Err(err) = verify_pinned_spiffe_id(&conn, pinned_spiffe_id) {
        conn.send_close_notify();
        while conn.wants_write() {
            if conn.write_tls(&mut out_buf).unwrap_or(0) == 0 {
                break;
            }
        }
        if !out_buf.is_empty() {
            let rem = deadline.saturating_duration_since(Instant::now());
            if !rem.is_zero() {
                let _ = tokio::time::timeout(rem, io.write_all(&out_buf)).await;
            }
        }
        return Err(err);
    }

    Ok(RustlsClientStream {
        io,
        conn,
        out_buf: Vec::new(),
        out_pos: 0,
        close_notify_sent: false,
    })
}

/// Dials an [`gap_sec::egress::EgressGuard`]-pinned endpoint directly (zero DNS re-resolution) and performs a
/// `rustls` TLS/mTLS handshake whenever `pinned.scheme == Scheme::Https` (`FED-005`, `FED-008`, `SEC-075`).
///
/// Fails closed if `pinned.scheme == Scheme::Https` and `tls` is `None`.
///
/// # Errors
///
/// Returns [`io::Error`] if `https://` lacks [`PinnedTlsClientConfig`], TCP dialing fails, or the
/// TLS/mTLS handshake fails.
pub async fn connect_pinned_stream(
    pinned: &PinnedEndpoint,
    tls: Option<&PinnedTlsClientConfig>,
    timeout: Duration,
) -> io::Result<PinnedIoStream> {
    if pinned.scheme == Scheme::Https && tls.is_none() {
        return Err(invalid(
            "https:// gRPC peer requires configured CA certificate (`tls_ca_secret` or `federation.mtls.ca_cert_secret`)",
        ));
    }
    let deadline = Instant::now() + timeout;
    let tcp = connect_tcp_pinned(pinned, deadline).await?;
    let _ = tcp.set_nodelay(true);
    match pinned.scheme {
        Scheme::Http => Ok(PinnedIoStream::Plain(tcp)),
        Scheme::Https => {
            let Some(cfg) = tls else {
                return Err(invalid("https:// gRPC peer requires TLS client config"));
            };
            let tls_stream = handshake_tls(
                tcp,
                Arc::clone(&cfg.client_config),
                &pinned.tls_sni_host,
                cfg.pinned_spiffe_id.as_deref(),
                deadline,
            )
            .await?;
            Ok(PinnedIoStream::Tls(Box::new(tls_stream)))
        }
    }
}

/// Synchronous `rustls` TLS/mTLS stream over a pinned [`std::net::TcpStream`] (`FED-008`, `SEC-075`).
pub type SyncTlsClientStream = rustls::StreamOwned<rustls::ClientConnection, std::net::TcpStream>;

/// Dials an [`gap_sec::egress::EgressGuard`]-pinned endpoint synchronously (zero DNS re-resolution) and completes
/// a `rustls` TLS/mTLS handshake for blocking HTTP/1.1 callers (e.g., RFC 8693 STS) (`FED-008`, `SEC-075`).
///
/// # Errors
///
/// Returns [`io::Error`] if TCP dialing fails, socket timeouts fail, or the TLS/mTLS handshake fails.
pub fn connect_pinned_sync_tls_stream(
    pinned: &PinnedEndpoint,
    tls: &PinnedTlsClientConfig,
    timeout: Duration,
) -> io::Result<SyncTlsClientStream> {
    let stream = pinned
        .connect_tcp(timeout)
        .map_err(|err| io::Error::other(err.to_string()))?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    let _ = stream.set_nodelay(true);
    let server_name = ServerName::try_from(pinned.tls_sni_host.clone()).map_err(|err| {
        invalid(&format!(
            "invalid TLS SNI host `{}`: {err}",
            pinned.tls_sni_host
        ))
    })?;
    let conn = rustls::ClientConnection::new(Arc::clone(&tls.client_config), server_name)
        .map_err(|err| invalid(&format!("failed to create rustls client connection: {err}")))?;
    let mut tls_stream = rustls::StreamOwned::new(conn, stream);
    while tls_stream.conn.is_handshaking() {
        tls_stream.conn.complete_io(&mut tls_stream.sock)?;
    }
    if let Err(err) = verify_pinned_spiffe_id(&tls_stream.conn, tls.pinned_spiffe_id.as_deref()) {
        tls_stream.conn.send_close_notify();
        while tls_stream.conn.wants_write() {
            if tls_stream.conn.write_tls(&mut tls_stream.sock).unwrap_or(0) == 0 {
                break;
            }
        }
        return Err(err);
    }
    Ok(tls_stream)
}

/// Dials an [`gap_sec::egress::EgressGuard`]-pinned endpoint directly and returns a `hyper_util::rt::TokioIo`
/// stream ready for `tonic::transport::Endpoint::connect_with_connector` (`FED-005`, `FED-008`, `SEC-075`).
///
/// # Errors
///
/// Returns [`io::Error`] if `https://` lacks [`PinnedTlsClientConfig`], TCP dialing fails, or the
/// TLS/mTLS handshake fails.
pub async fn connect_pinned_hyper_io(
    pinned: &PinnedEndpoint,
    tls: Option<&PinnedTlsClientConfig>,
    timeout: Duration,
) -> io::Result<hyper_util::rt::TokioIo<PinnedIoStream>> {
    let stream = connect_pinned_stream(pinned, tls, timeout).await?;
    Ok(hyper_util::rt::TokioIo::new(stream))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair, SanType};
    use std::net::TcpListener as StdTcpListener;

    // spec: FED-008
    #[tokio::test]
    async fn pinned_tls_connects_loopback_mtls_and_rejects_missing_or_untrusted_ca() {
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

        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let srv_certs: Vec<CertificateDer<'static>> =
            CertificateDer::pem_slice_iter(srv_cert_pem.as_bytes())
                .collect::<Result<Vec<_>, _>>()
                .unwrap();
        let srv_key_der = PrivateKeyDer::from_pem_slice(srv_key_pem.as_bytes()).unwrap();
        let verifier = crate::tls_evidence::build_client_cert_verifier(
            Arc::clone(&provider),
            ca_pem.as_bytes(),
            true,
        )
        .unwrap();
        let mut srv_cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_single_cert(srv_certs, srv_key_der)
            .unwrap();
        srv_cfg.alpn_protocols = vec![b"h2".to_vec()];
        let srv_cfg = Arc::new(srv_cfg);

        let listener = StdTcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let srv_handle = tokio::task::spawn_blocking(move || {
            // Connection 1: valid mTLS handshake + bidirectional echo.
            let (mut sock, _) = listener.accept().unwrap();
            let mut conn = rustls::ServerConnection::new(Arc::clone(&srv_cfg)).unwrap();
            {
                let mut stream = rustls::Stream::new(&mut conn, &mut sock);
                let mut buf = [0_u8; 16];
                stream.read_exact(&mut buf).unwrap();
                assert_eq!(&buf, b"ping-pinned-mtls");
                stream.write_all(b"pong-pinned-mtls").unwrap();
                stream.flush().unwrap();
            }
            assert_eq!(conn.alpn_protocol(), Some(b"h2".as_slice()));
            assert!(
                conn.peer_certificates().is_some_and(|c| !c.is_empty()),
                "server must observe mTLS client certificate"
            );

            // Connection 2: untrusted CA client should fail TLS handshake cleanly.
            if let Ok((mut sock2, _)) = listener.accept() {
                let mut conn2 = rustls::ServerConnection::new(srv_cfg).unwrap();
                let mut stream2 = rustls::Stream::new(&mut conn2, &mut sock2);
                let mut tmp = [0_u8; 16];
                let _ = stream2.read(&mut tmp);
            }
        });

        let pinned = PinnedEndpoint {
            original_url: format!("https://localhost:{}", addr.port()),
            scheme: Scheme::Https,
            port: addr.port(),
            pinned_addrs: vec![addr],
            host_header: format!("localhost:{}", addr.port()),
            tls_sni_host: "localhost".to_owned(),
            path_and_query: "/".to_owned(),
        };

        // Fail closed when TLS config is omitted for https://.
        let missing_tls = connect_pinned_stream(&pinned, None, Duration::from_secs(5)).await;
        assert!(missing_tls.is_err());

        // Positive mTLS loopback connection.
        let tls_cfg = PinnedTlsClientConfig::from_pem(
            ca_pem.as_bytes(),
            Some(cli_cert_pem.as_bytes()),
            Some(cli_key_pem.as_bytes()),
        )
        .unwrap();
        let mut io = connect_pinned_stream(&pinned, Some(&tls_cfg), Duration::from_secs(5))
            .await
            .expect("pinned mTLS loopback connects");
        assert!(matches!(io, PinnedIoStream::Tls(_)));
        io.write_all(b"ping-pinned-mtls").await.unwrap();
        io.flush().await.unwrap();
        let mut reply = [0_u8; 16];
        io.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"pong-pinned-mtls");
        let _ = io.shutdown().await;

        // Untrusted CA must fail verification.
        let mut other_ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        other_ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let other_ca_key = KeyPair::generate().unwrap();
        let other_ca = CertifiedIssuer::self_signed(other_ca_params, other_ca_key).unwrap();
        let wrong_tls_cfg = PinnedTlsClientConfig::from_pem(
            other_ca.pem().as_bytes(),
            Some(cli_cert_pem.as_bytes()),
            Some(cli_key_pem.as_bytes()),
        )
        .unwrap();
        let untrusted =
            connect_pinned_stream(&pinned, Some(&wrong_tls_cfg), Duration::from_secs(5)).await;
        assert!(untrusted.is_err(), "untrusted CA must fail handshake");

        srv_handle.await.unwrap();
    }

    // spec: FED-008, SEC-001
    #[tokio::test]
    async fn pinned_tls_enforces_exact_pinned_spiffe_id_async_and_sync() {
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_key = KeyPair::generate().unwrap();
        let ca = CertifiedIssuer::self_signed(ca_params, ca_key).unwrap();
        let ca_pem = ca.pem();

        let make_srv = |spiffe_uri: Option<&str>| {
            let mut params =
                CertificateParams::new(vec!["localhost".to_owned(), "127.0.0.1".to_owned()])
                    .unwrap();
            if let Some(uri) = spiffe_uri {
                params
                    .subject_alt_names
                    .push(SanType::URI(uri.try_into().unwrap()));
            }
            let key = KeyPair::generate().unwrap();
            let cert = params.signed_by(&key, &ca).unwrap();
            let certs: Vec<CertificateDer<'static>> =
                CertificateDer::pem_slice_iter(cert.pem().as_bytes())
                    .collect::<Result<Vec<_>, _>>()
                    .unwrap();
            let key_der = PrivateKeyDer::from_pem_slice(key.serialize_pem().as_bytes()).unwrap();
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(certs, key_der)
                .unwrap();
            cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
            Arc::new(cfg)
        };

        let expected_spiffe = "spiffe://cluster.local/ns/gap/sa/expected-peer";
        let srv_expected = make_srv(Some(expected_spiffe));
        let srv_rogue = make_srv(Some("spiffe://cluster.local/ns/gap/sa/rogue-peer"));
        let srv_no_uri = make_srv(None);

        let spawn_one_shot = |srv_cfg: Arc<rustls::ServerConfig>, expect_echo: bool| {
            let listener = StdTcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let handle = tokio::task::spawn_blocking(move || {
                let (mut sock, _) = listener.accept().unwrap();
                let mut conn = rustls::ServerConnection::new(srv_cfg).unwrap();
                let mut stream = rustls::Stream::new(&mut conn, &mut sock);
                if expect_echo {
                    let mut buf = [0_u8; 4];
                    stream.read_exact(&mut buf).unwrap();
                    assert_eq!(&buf, b"ping");
                    stream.write_all(b"pong").unwrap();
                    stream.flush().unwrap();
                } else {
                    let mut buf = [0_u8; 4];
                    let _ = stream.read(&mut buf);
                }
            });
            (addr, handle)
        };

        let base_tls = PinnedTlsClientConfig::from_pem(ca_pem.as_bytes(), None, None)
            .unwrap()
            .with_pinned_spiffe_id(Some(expected_spiffe.to_owned()))
            .with_alpn(vec![b"http/1.1".to_vec()]);
        assert_eq!(base_tls.pinned_spiffe_id(), Some(expected_spiffe));

        let mk_pinned = |addr: std::net::SocketAddr| PinnedEndpoint {
            original_url: format!("https://localhost:{}", addr.port()),
            scheme: Scheme::Https,
            port: addr.port(),
            pinned_addrs: vec![addr],
            host_header: format!("localhost:{}", addr.port()),
            tls_sni_host: "localhost".to_owned(),
            path_and_query: "/".to_owned(),
        };

        // 1. Async exact match succeeds.
        let (addr1, h1) = spawn_one_shot(Arc::clone(&srv_expected), true);
        let mut io1 =
            connect_pinned_stream(&mk_pinned(addr1), Some(&base_tls), Duration::from_secs(5))
                .await
                .expect("exact SPIFFE SAN URI must succeed over async pinned TLS");
        io1.write_all(b"ping").await.unwrap();
        io1.flush().await.unwrap();
        let mut rep1 = [0_u8; 4];
        io1.read_exact(&mut rep1).await.unwrap();
        assert_eq!(&rep1, b"pong");
        let _ = io1.shutdown().await;
        h1.await.unwrap();

        // 2. Async rogue SPIFFE SAN URI fails with PermissionDenied.
        let (addr2, h2) = spawn_one_shot(Arc::clone(&srv_rogue), false);
        let err2 =
            match connect_pinned_stream(&mk_pinned(addr2), Some(&base_tls), Duration::from_secs(5))
                .await
            {
                Ok(_) => panic!("mismatched SPIFFE SAN URI must fail async handshake"),
                Err(e) => e,
            };
        assert_eq!(err2.kind(), io::ErrorKind::PermissionDenied, "err={err2}");
        h2.await.unwrap();

        // 3. Async missing SAN URI fails with PermissionDenied.
        let (addr3, h3) = spawn_one_shot(Arc::clone(&srv_no_uri), false);
        let err3 =
            match connect_pinned_stream(&mk_pinned(addr3), Some(&base_tls), Duration::from_secs(5))
                .await
            {
                Ok(_) => panic!("missing SPIFFE SAN URI must fail async handshake"),
                Err(e) => e,
            };
        assert_eq!(err3.kind(), io::ErrorKind::PermissionDenied, "err={err3}");
        h3.await.unwrap();

        // 4. Sync (STS) exact match succeeds, rogue and missing SAN URI fail with PermissionDenied.
        let (addr4, h4) = spawn_one_shot(srv_expected, true);
        let tls4 = base_tls.clone();
        tokio::task::spawn_blocking(move || {
            let mut s =
                connect_pinned_sync_tls_stream(&mk_pinned(addr4), &tls4, Duration::from_secs(5))
                    .expect("exact SPIFFE SAN URI must succeed over sync pinned TLS");
            s.write_all(b"ping").unwrap();
            s.flush().unwrap();
            let mut rep = [0_u8; 4];
            s.read_exact(&mut rep).unwrap();
            assert_eq!(&rep, b"pong");
        })
        .await
        .unwrap();
        h4.await.unwrap();

        let (addr5, h5) = spawn_one_shot(srv_rogue, false);
        let tls5 = base_tls.clone();
        let err5 = tokio::task::spawn_blocking(move || {
            connect_pinned_sync_tls_stream(&mk_pinned(addr5), &tls5, Duration::from_secs(5))
                .unwrap_err()
        })
        .await
        .unwrap();
        assert_eq!(err5.kind(), io::ErrorKind::PermissionDenied, "err={err5}");
        h5.await.unwrap();

        let (addr6, h6) = spawn_one_shot(srv_no_uri, false);
        let tls6 = base_tls;
        let err6 = tokio::task::spawn_blocking(move || {
            connect_pinned_sync_tls_stream(&mk_pinned(addr6), &tls6, Duration::from_secs(5))
                .unwrap_err()
        })
        .await
        .unwrap();
        assert_eq!(err6.kind(), io::ErrorKind::PermissionDenied, "err={err6}");
        h6.await.unwrap();
    }
}
