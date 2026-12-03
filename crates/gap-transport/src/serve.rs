//! Production listener for the transport router (`OPS-001`, `RUN-090`, `INV-02`).
//!
//! `axum::serve` has no header-read timeout, no connection cap and no bounded drain: a connection that
//! sends half a request line is held open forever (found by the `WP-M1-08` review). [`serve`] fixes that:
//! `hyper` is configured with a header-read timeout, new connections beyond `max_connections` are closed at
//! once (never queued), and shutdown stops accepting, lets in-flight requests finish for `shutdown_grace`
//! and then returns.

use std::fmt;
use std::future::Future;
use std::io::{self, Cursor, Read as _, Write as _};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use axum::Router;
use axum::extract::Request as AxumRequest;
use axum::middleware::{self, Next};
use axum::response::Response as AxumResponse;
use http::header::{HeaderName, HeaderValue};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto::Builder;
use hyper_util::server::graceful::GracefulShutdown;
use hyper_util::service::TowerToHyperService;
use rustls_pki_types::pem::PemObject as _;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

/// Default time a client may take to send a complete request head.
pub const DEFAULT_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);
/// Default cap on simultaneously open connections.
pub const DEFAULT_MAX_CONNECTIONS: usize = 10_000;
/// Default drain period after a shutdown signal (`RUN-090` `shutdown.grace`).
pub const DEFAULT_SHUTDOWN_GRACE: Duration = Duration::from_secs(30);

/// Listener hardening knobs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServeOptions {
    /// A connection that has not delivered a complete request head within this time is closed.
    pub header_read_timeout: Duration,
    /// Connections beyond this number are closed immediately after `accept`.
    pub max_connections: usize,
    /// How long in-flight requests may keep running after the shutdown signal.
    pub shutdown_grace: Duration,
    /// When set, TCP HTTP/1.1 & HTTP/2 responses advertise `Alt-Svc: h3=":<port>"; ma=86400` (`OPS-005`).
    pub alt_svc_h3_port: Option<u16>,
}

impl Default for ServeOptions {
    fn default() -> Self {
        Self {
            header_read_timeout: DEFAULT_HEADER_READ_TIMEOUT,
            max_connections: DEFAULT_MAX_CONNECTIONS,
            shutdown_grace: DEFAULT_SHUTDOWN_GRACE,
            alt_svc_h3_port: None,
        }
    }
}

impl ServeOptions {
    /// Checks the knobs are usable.
    ///
    /// # Errors
    ///
    /// Returns [`io::ErrorKind::InvalidInput`] for a zero timeout or a zero connection cap.
    pub fn validate(&self) -> io::Result<()> {
        if self.header_read_timeout.is_zero() {
            return Err(invalid("header_read_timeout must be greater than zero"));
        }
        if self.max_connections == 0 {
            return Err(invalid("max_connections must be at least 1"));
        }
        Ok(())
    }
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.to_owned())
}

/// Validated TLS/mTLS server configuration for TCP HTTP/1.1 & HTTP/2 (`FED-008`, `SEC-001`, `INV-02`).
#[derive(Clone)]
pub struct TcpTlsConfig {
    server_config: Arc<rustls::ServerConfig>,
}

impl fmt::Debug for TcpTlsConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TcpTlsConfig")
            .field("alpn", &["h2", "http/1.1"])
            .finish()
    }
}

impl TcpTlsConfig {
    /// Builds a [`TcpTlsConfig`] from PEM-encoded server cert/key and optional client CA PEM (`FED-008`, `SEC-001`).
    ///
    /// # Errors
    ///
    /// Returns [`io::ErrorKind::InvalidInput`] if PEM decoding or `rustls::ServerConfig` setup fails.
    pub fn from_pem(
        cert_pem: &[u8],
        key_pem: &[u8],
        client_ca_pem: Option<&[u8]>,
        require_client_cert: bool,
    ) -> io::Result<Self> {
        let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|err| invalid(&format!("invalid TCP TLS certificate PEM: {err}")))?;
        if certs.is_empty() {
            return Err(invalid("TCP TLS certificate PEM contained no certificates"));
        }
        let key = PrivateKeyDer::from_pem_slice(key_pem)
            .map_err(|err| invalid(&format!("invalid TCP TLS private key PEM: {err}")))?;

        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let builder = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
            .with_safe_default_protocol_versions()
            .map_err(|err| invalid(&format!("failed to configure TCP TLS versions: {err}")))?;

        let mut server_config = if let Some(ca_pem) = client_ca_pem {
            let verifier = crate::tls_evidence::build_client_cert_verifier(
                provider,
                ca_pem,
                require_client_cert,
            )?;
            builder
                .with_client_cert_verifier(verifier)
                .with_single_cert(certs, key)
                .map_err(|err| invalid(&format!("invalid TCP TLS keypair: {err}")))?
        } else {
            builder
                .with_no_client_auth()
                .with_single_cert(certs, key)
                .map_err(|err| invalid(&format!("invalid TCP TLS keypair: {err}")))?
        };
        server_config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        Ok(Self {
            server_config: Arc::new(server_config),
        })
    }
}

struct RustlsServerStream {
    io: TcpStream,
    conn: rustls::ServerConnection,
    out_buf: Vec<u8>,
    out_pos: usize,
    close_notify_sent: bool,
}

impl RustlsServerStream {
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
                        "TCP write returned 0 bytes during TLS flush",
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

impl AsyncRead for RustlsServerStream {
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

impl AsyncWrite for RustlsServerStream {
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

async fn accept_tls(
    mut io: TcpStream,
    config: Arc<rustls::ServerConfig>,
) -> io::Result<RustlsServerStream> {
    let mut conn = rustls::ServerConnection::new(config)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))?;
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
            io.write_all(&out_buf).await?;
            out_buf.clear();
        }
        if !conn.is_handshaking() {
            break;
        }
        if conn.wants_read() {
            let n = io.read(&mut read_buf).await?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "EOF during TCP TLS handshake",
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
        io.write_all(&out_buf).await?;
        out_buf.clear();
    }

    Ok(RustlsServerStream {
        io,
        conn,
        out_buf: Vec::new(),
        out_pos: 0,
        close_notify_sent: false,
    })
}

/// Serves `app` on `listener` until `shutdown` completes, then drains for at most
/// `options.shutdown_grace`.
///
/// # Errors
///
/// Returns an error only for invalid `options`; per-connection failures are logged and never stop the server.
pub async fn serve(
    listener: TcpListener,
    app: Router,
    shutdown: impl Future<Output = ()> + Send,
    options: ServeOptions,
) -> io::Result<()> {
    options.validate()?;
    let app = if let Some(port) = options.alt_svc_h3_port {
        let header_val = HeaderValue::from_str(&format!("h3=\":{port}\"; ma=86400"))
            .map_err(|err| invalid(&format!("invalid Alt-Svc header value: {err}")))?;
        let alt_svc_name = HeaderName::from_static("alt-svc");
        app.layer(middleware::from_fn(move |req: AxumRequest, next: Next| {
            let val = header_val.clone();
            let name = alt_svc_name.clone();
            async move {
                let mut resp: AxumResponse = next.run(req).await;
                if !resp.headers().contains_key(&name) {
                    resp.headers_mut().insert(name, val);
                }
                resp
            }
        }))
    } else {
        app
    };
    let permits = Arc::new(Semaphore::new(options.max_connections));
    let graceful = GracefulShutdown::new();

    let mut builder = Builder::new(TokioExecutor::new());
    builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(options.header_read_timeout)
        .keep_alive(true);
    builder.http2().timer(TokioTimer::new());

    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            () = &mut shutdown => break,
            accepted = listener.accept() => {
                let stream = match accepted {
                    Ok((stream, _peer)) => stream,
                    Err(error) => {
                        // `EMFILE` and friends are transient: back off instead of spinning.
                        tracing::warn!(%error, "accept failed");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                };
                let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
                    tracing::warn!(max = options.max_connections, "connection cap reached: closing a new connection");
                    drop(stream);
                    continue;
                };
                let connection = builder
                    .serve_connection_with_upgrades(
                        TokioIo::new(stream),
                        TowerToHyperService::new(app.clone()),
                    )
                    .into_owned();
                let connection = graceful.watch(connection);
                tokio::spawn(async move {
                    let _permit = permit;
                    if let Err(error) = connection.await {
                        tracing::debug!(%error, "connection closed with an error");
                    }
                });
            }
        }
    }

    drop(listener);
    tokio::select! {
        () = graceful.shutdown() => {}
        () = tokio::time::sleep(options.shutdown_grace) => {
            tracing::warn!(grace = ?options.shutdown_grace, "shutdown grace elapsed with requests still in flight");
        }
    }
    Ok(())
}

/// Serves `app` over TLS/mTLS on `listener` until `shutdown` completes, binding verified client
/// certificate evidence via `gap_ngc_sdk::peer::with_peer_tls_evidence` (`FED-008`, `SEC-001`).
///
/// # Errors
///
/// Returns an error only for invalid `options`; per-connection TLS/HTTP failures are logged and
/// never stop the server.
pub async fn serve_tls(
    listener: TcpListener,
    app: Router,
    shutdown: impl Future<Output = ()> + Send,
    options: ServeOptions,
    tls: TcpTlsConfig,
) -> io::Result<()> {
    options.validate()?;
    let app = if let Some(port) = options.alt_svc_h3_port {
        let header_val = HeaderValue::from_str(&format!("h3=\":{port}\"; ma=86400"))
            .map_err(|err| invalid(&format!("invalid Alt-Svc header value: {err}")))?;
        let alt_svc_name = HeaderName::from_static("alt-svc");
        app.layer(middleware::from_fn(move |req: AxumRequest, next: Next| {
            let val = header_val.clone();
            let name = alt_svc_name.clone();
            async move {
                let mut resp: AxumResponse = next.run(req).await;
                if !resp.headers().contains_key(&name) {
                    resp.headers_mut().insert(name, val);
                }
                resp
            }
        }))
    } else {
        app
    };
    let permits = Arc::new(Semaphore::new(options.max_connections));
    let graceful = GracefulShutdown::new();
    let mut tls_handshakes: JoinSet<
        Result<(RustlsServerStream, tokio::sync::OwnedSemaphorePermit), ()>,
    > = JoinSet::new();

    let mut builder = Builder::new(TokioExecutor::new());
    builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(options.header_read_timeout)
        .keep_alive(true);
    builder.http2().timer(TokioTimer::new());

    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            () = &mut shutdown => break,
            Some(joined) = tls_handshakes.join_next(), if !tls_handshakes.is_empty() => {
                if let Ok(Ok((tls_stream, permit))) = joined {
                    let evidence = crate::tls_evidence::extract_peer_tls_evidence(
                        tls_stream.conn.peer_certificates(),
                    );
                    let conn_app = app.clone().layer(middleware::from_fn(
                        move |req: AxumRequest, next: Next| {
                            let ev = evidence.clone();
                            async move {
                                gap_ngc_sdk::peer::with_peer_tls_evidence(ev, next.run(req)).await
                            }
                        },
                    ));
                    let connection = builder
                        .serve_connection_with_upgrades(
                            TokioIo::new(tls_stream),
                            TowerToHyperService::new(conn_app),
                        )
                        .into_owned();
                    let connection = graceful.watch(connection);
                    tokio::spawn(async move {
                        let _permit = permit;
                        if let Err(error) = connection.await {
                            tracing::debug!(%error, "TLS connection closed with an error");
                        }
                    });
                }
            }
            accepted = listener.accept() => {
                let stream = match accepted {
                    Ok((stream, _peer)) => stream,
                    Err(error) => {
                        tracing::warn!(%error, "accept failed");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                };
                let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
                    tracing::warn!(max = options.max_connections, "connection cap reached: closing a new connection");
                    drop(stream);
                    continue;
                };
                let cfg = Arc::clone(&tls.server_config);
                let timeout_dur = options.header_read_timeout;
                tls_handshakes.spawn(async move {
                    match tokio::time::timeout(timeout_dur, accept_tls(stream, cfg)).await {
                        Ok(Ok(tls_stream)) => Ok((tls_stream, permit)),
                        Ok(Err(error)) => {
                            tracing::debug!(%error, "TCP TLS handshake failed");
                            Err(())
                        }
                        Err(_) => {
                            tracing::debug!(timeout = ?timeout_dur, "TCP TLS handshake timed out");
                            Err(())
                        }
                    }
                });
            }
        }
    }

    drop(listener);
    tls_handshakes.abort_all();
    tokio::select! {
        () = graceful.shutdown() => {}
        () = tokio::time::sleep(options.shutdown_grace) => {
            tracing::warn!(grace = ?options.shutdown_grace, "shutdown grace elapsed with requests still in flight");
        }
    }
    Ok(())
}
