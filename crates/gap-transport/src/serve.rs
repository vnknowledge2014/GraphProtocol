//! Production listener for the transport router (`OPS-001`, `RUN-090`, `INV-02`).
//!
//! `axum::serve` has no header-read timeout, no connection cap and no bounded drain: a connection that
//! sends half a request line is held open forever (found by the `WP-M1-08` review). [`serve`] fixes that:
//! `hyper` is configured with a header-read timeout, new connections beyond `max_connections` are closed at
//! once (never queued), and shutdown stops accepting, lets in-flight requests finish for `shutdown_grace`
//! and then returns.

use std::fmt;
use std::future::Future;
use std::io;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::Request as AxumRequest;
use axum::middleware::{self, Next};
use axum::response::Response as AxumResponse;
use gap_net::{ServerTlsStream, TlsServerAcceptor, listener as net_listener};
use http::header::{HeaderName, HeaderValue};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto::Builder;
use hyper_util::server::graceful::GracefulShutdown;
use hyper_util::service::TowerToHyperService;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

/// Default time a client may take to send a complete request head.
pub const DEFAULT_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);
/// Default cap on simultaneously open connections.
pub const DEFAULT_MAX_CONNECTIONS: usize = 10_000;
/// Default drain period after a shutdown signal (`RUN-090` `shutdown.grace`).
pub const DEFAULT_SHUTDOWN_GRACE: Duration = Duration::from_secs(30);

/// Default kernel listen backlog (`OPS-059`).
pub const DEFAULT_LISTEN_BACKLOG: i32 = 1024;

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
    /// Enable `TCP_NODELAY` on accepted sockets (`OPS-060`, default `true`).
    pub tcp_nodelay: bool,
    /// Kernel socket listen backlog for `SO_REUSEPORT` listeners (`OPS-059`, default `1024`).
    pub listen_backlog: i32,
}

impl Default for ServeOptions {
    fn default() -> Self {
        Self {
            header_read_timeout: DEFAULT_HEADER_READ_TIMEOUT,
            max_connections: DEFAULT_MAX_CONNECTIONS,
            shutdown_grace: DEFAULT_SHUTDOWN_GRACE,
            alt_svc_h3_port: None,
            tcp_nodelay: true,
            listen_backlog: DEFAULT_LISTEN_BACKLOG,
        }
    }
}

impl ServeOptions {
    /// Checks the knobs are usable.
    ///
    /// # Errors
    ///
    /// Returns [`io::ErrorKind::InvalidInput`] for a zero timeout, zero connection cap, or non-positive backlog.
    pub fn validate(&self) -> io::Result<()> {
        if self.header_read_timeout.is_zero() {
            return Err(invalid("header_read_timeout must be greater than zero"));
        }
        if self.max_connections == 0 {
            return Err(invalid("max_connections must be at least 1"));
        }
        if self.listen_backlog <= 0 {
            return Err(invalid("listen_backlog must be at least 1"));
        }
        Ok(())
    }
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.to_owned())
}

/// Validated TLS/mTLS server configuration for TCP HTTP/1.1 & HTTP/2 backed by `tokio-rustls`
/// (`ADR-033`, `FED-008`, `SEC-001`, `INV-02`).
#[derive(Clone)]
pub struct TcpTlsConfig {
    acceptor: TlsServerAcceptor,
}

impl fmt::Debug for TcpTlsConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TcpTlsConfig")
            .field("alpn", &["h2", "http/1.1"])
            .finish()
    }
}

impl TcpTlsConfig {
    /// Builds a [`TcpTlsConfig`] from PEM-encoded server cert/key and optional client CA PEM
    /// (`ADR-033`, `FED-008`, `SEC-001`).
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
        Self::from_pem_with_pqc(
            cert_pem,
            key_pem,
            client_ca_pem,
            require_client_cert,
            gap_net::PqcTlsMode::HybridPreferred,
        )
    }

    /// Builds a [`TcpTlsConfig`] from PEM-encoded server cert/key, optional client CA PEM,
    /// and explicit post-quantum TLS key-exchange policy [`gap_net::PqcTlsMode`] (`SEC-112`).
    ///
    /// # Errors
    ///
    /// Returns [`io::ErrorKind::InvalidInput`] if PEM decoding or `rustls::ServerConfig` setup fails.
    pub fn from_pem_with_pqc(
        cert_pem: &[u8],
        key_pem: &[u8],
        client_ca_pem: Option<&[u8]>,
        require_client_cert: bool,
        pqc_mode: gap_net::PqcTlsMode,
    ) -> io::Result<Self> {
        let acceptor = TlsServerAcceptor::from_pem_with_pqc(
            cert_pem,
            key_pem,
            client_ca_pem,
            require_client_cert,
            vec![b"h2".to_vec(), b"http/1.1".to_vec()],
            pqc_mode,
        )
        .map_err(|err| invalid(&err.to_string()))?;
        Ok(Self { acceptor })
    }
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
                if let Err(err) =
                    net_listener::configure_accepted_tcp_stream(&stream, options.tcp_nodelay)
                {
                    tracing::debug!(error = %err, "failed applying TCP_NODELAY on accepted socket");
                }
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
/// certificate evidence via `gap_ngc_sdk::peer::with_peer_tls_evidence` (`ADR-033`, `FED-008`, `SEC-001`).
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
        Result<(ServerTlsStream, tokio::sync::OwnedSemaphorePermit), ()>,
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
                        tls_stream.get_ref().1.peer_certificates(),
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
                if let Err(err) =
                    net_listener::configure_accepted_tcp_stream(&stream, options.tcp_nodelay)
                {
                    tracing::debug!(error = %err, "failed applying TCP_NODELAY on accepted TLS socket");
                }
                let acceptor = tls.acceptor.clone();
                let timeout_dur = options.header_read_timeout;
                tls_handshakes.spawn(async move {
                    match tokio::time::timeout(timeout_dur, acceptor.accept(stream)).await {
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

/// Join handle for a running Thread-per-Core `SO_REUSEPORT` listener group (`OPS-060`).
#[derive(Debug)]
pub struct ThreadPerCoreHandle {
    workers: Vec<std::thread::JoinHandle<io::Result<()>>>,
}

impl ThreadPerCoreHandle {
    /// Blocks until every shard OS worker thread finishes draining and returns the first error, if any.
    ///
    /// # Errors
    ///
    /// Returns [`io::Error`] if a shard worker panicked or returned a serve/runtime error.
    pub fn join(self) -> io::Result<()> {
        let mut first_err: Option<io::Error> = None;
        for worker in self.workers {
            match worker.join() {
                Ok(Ok(())) => {}
                Ok(Err(err)) if first_err.is_none() => first_err = Some(err),
                Ok(Err(_)) => {}
                Err(_) if first_err.is_none() => {
                    first_err = Some(io::Error::other("thread-per-core worker panicked"));
                }
                Err(_) => {}
            }
        }
        match first_err {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    /// Asynchronously awaits [`Self::join`] on Tokio's blocking pool so async callers can drain all
    /// shards during graceful shutdown without blocking the caller executor (`OPS-060`, `RUN-090`).
    ///
    /// # Errors
    ///
    /// Returns [`io::Error`] if blocking wait or any shard worker fails.
    pub async fn join_async(self) -> io::Result<()> {
        tokio::task::spawn_blocking(move || self.join())
            .await
            .map_err(|err| io::Error::other(format!("thread-per-core join task failed: {err}")))?
    }
}

/// Spawns `shards` dedicated OS threads each running a single-threaded (`current_thread`) Tokio
/// runtime over its own `SO_REUSEPORT` [`TcpListener`] shard (`OPS-060`, `ADR-033`, `RUN-090`).
///
/// Pre-binds `std::net::TcpListener` shards upfront via [`net_listener::bind_reuseport_std_shards`]
/// and converts each listener inside its target shard runtime via `tokio::net::TcpListener::from_std`.
///
/// # Errors
///
/// Returns [`io::Error`] if options fail validation, `shards == 0`, socket binding fails, or a
/// worker OS thread cannot be spawned.
pub fn serve_thread_per_core<F>(
    addr: std::net::SocketAddr,
    shards: usize,
    app_factory: F,
    shutdown: CancellationToken,
    options: ServeOptions,
    tls: Option<TcpTlsConfig>,
) -> io::Result<(std::net::SocketAddr, ThreadPerCoreHandle)>
where
    F: Fn() -> Router + Send + Sync + 'static,
{
    options.validate()?;
    let listener_opts = net_listener::TcpListenerOptions {
        reuse_port: true,
        tcp_nodelay: options.tcp_nodelay,
        backlog: options.listen_backlog.max(1),
    };
    let (resolved_addr, std_listeners) =
        net_listener::bind_reuseport_std_shards(addr, shards, listener_opts)?;
    let factory = Arc::new(app_factory);
    let mut per_shard_opts = options;
    per_shard_opts.max_connections = options.max_connections.div_ceil(shards.max(1)).max(1);

    let mut workers = Vec::with_capacity(std_listeners.len());
    for (idx, std_listener) in std_listeners.into_iter().enumerate() {
        let shard_factory = Arc::clone(&factory);
        let shard_shutdown = shutdown.child_token();
        let shard_tls = tls.clone();
        let worker = std::thread::Builder::new()
            .name(format!("gap-shard-{idx}"))
            .spawn(move || -> io::Result<()> {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()?;
                rt.block_on(async move {
                    let listener = TcpListener::from_std(std_listener)?;
                    let router = shard_factory();
                    match shard_tls {
                        Some(tls_cfg) => {
                            serve_tls(
                                listener,
                                router,
                                shard_shutdown.cancelled(),
                                per_shard_opts,
                                tls_cfg,
                            )
                            .await
                        }
                        None => {
                            serve(listener, router, shard_shutdown.cancelled(), per_shard_opts)
                                .await
                        }
                    }
                })
            })?;
        workers.push(worker);
    }

    Ok((resolved_addr, ThreadPerCoreHandle { workers }))
}

#[cfg(feature = "embed-ipc")]
pub use crate::local_ipc::{LocalIpcServeOptions, serve_ndjson_stream as serve_local_ipc_ndjson};
#[cfg(all(feature = "embed-ipc", unix))]
pub use crate::local_ipc::{
    serve_unix as serve_local_ipc_unix, serve_unix_listener as serve_local_ipc_unix_listener,
};
