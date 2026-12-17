//! HTTP listener, `stdio` MCP server, structured `stderr` logging, and two-stage graceful
//! [`Shutdown`] (`RUN-090`, `OPS-001`, `OPS-002`, `OPS-011`, `SEC-004`, `INV-01`).

use std::collections::BTreeSet;
use std::fmt;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use gap_core::config::{Profile, TelemetryConfig};
use gap_core::context::{Budget, Principal, PrincipalKind, RequestContext, TraceCtx};
use gap_core::error::GapError;
use gap_core::runtime_profile::RuntimeTopology;
use gap_core::transport_mode::TransportModesConfig;
use gap_mcp::inbound::{ContextFactory, StdioServer};
use gap_transport::ServeOptions;
use gap_transport::config::HARD_MAX_DEADLINE;
#[cfg(feature = "http3")]
use gap_transport::{DEFAULT_HTTP3_MAX_BODY_BYTES, Http3ServeOptions, Http3TlsConfig};
use thiserror::Error;
use tokio::io::{AsyncBufRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::CancellationToken;
use tracing::instrument::WithSubscriber as _;
use tracing_subscriber::EnvFilter;
use tracing_subscriber::fmt::MakeWriter;
use uuid::Uuid;

use crate::assemble::{AssembleError, Assembled, BranchBuildError, ServerFile, assemble_default};
use crate::transport_controller::{TransportControllerError, TransportModeController};

/// Exit code for clean server shutdown (`OPS-044`, `Brief §3.4`).
pub const EXIT_OK: i32 = 0;

/// Exit code for runtime failure (connector `Describe`, bind, I/O, or `stdio` transport error).
pub const EXIT_RUNTIME_ERROR: i32 = 1;

/// Exit code for CLI usage or configuration validation failure (`OPS-044`, `Brief §3.4`).
pub const EXIT_CONFIG_ERROR: i32 = 2;

/// Exit code emitted when a second `SIGTERM`/`SIGINT` forces immediate termination (`RUN-090`).
pub const FORCE_SHUTDOWN_EXIT_CODE: i32 = 130;

/// Bounded capacity for internal OS signal forwarding (`Rule 6`: bounded channels only).
const SIGNAL_CHANNEL_CAPACITY: usize = 8;

/// Runtime error returned by [`serve_http`] or [`serve_stdio`].
#[derive(Debug, Error)]
pub enum RunError {
    /// Listener or signal setup I/O failure.
    #[error("server I/O error: {0}")]
    Io(#[from] io::Error),
    /// Inbound `stdio` MCP failure.
    #[error("stdio MCP server error: {0}")]
    Stdio(#[from] GapError),
    /// Multi-mode transport controller configuration or listener failure (`OPS-050`).
    #[error(transparent)]
    TransportController(#[from] TransportControllerError),
    /// Second shutdown signal received during drain (`RUN-090`).
    #[error("forced immediate shutdown on second signal (exit code {exit_code})")]
    ForcedShutdown {
        /// Non-zero exit code requested (`130`).
        exit_code: i32,
    },
}

/// Future resolved when the first shutdown signal initiates graceful draining (`RUN-090`).
#[derive(Debug)]
pub struct ShutdownTrigger {
    rx: oneshot::Receiver<()>,
}

impl Future for ShutdownTrigger {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        match Pin::new(&mut self.rx).poll(cx) {
            Poll::Ready(_) => Poll::Ready(()),
            Poll::Pending => Poll::Pending,
        }
    }
}

/// Callback invoked on a second shutdown signal (`std::process::exit(130)` in production).
pub type ForceExitFn = Arc<dyn Fn(i32) + Send + Sync>;

/// Two-stage `SIGTERM`/`SIGINT` shutdown controller (`RUN-090`, `Brief §3.3`).
pub struct Shutdown {
    draining: Arc<AtomicBool>,
    signals: mpsc::Receiver<()>,
    on_force_exit: ForceExitFn,
}

impl fmt::Debug for Shutdown {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Shutdown")
            .field("draining", &self.draining)
            .finish_non_exhaustive()
    }
}

impl Shutdown {
    /// Constructs a [`Shutdown`] controller driven by an explicit bounded `signals` channel and
    /// `on_force_exit` hook (used by deterministic socket-free tests).
    #[must_use]
    pub fn with_signals(
        draining: Arc<AtomicBool>,
        signals: mpsc::Receiver<()>,
        on_force_exit: ForceExitFn,
    ) -> Self {
        Self {
            draining,
            signals,
            on_force_exit,
        }
    }

    /// Subscribes to OS `SIGTERM` and `SIGINT` signals (`RUN-090`).
    ///
    /// # Errors
    ///
    /// Returns [`io::Error`] if OS signal registration fails.
    pub fn os(draining: Arc<AtomicBool>) -> io::Result<Self> {
        let (tx, rx) = mpsc::channel(SIGNAL_CHANNEL_CAPACITY);
        spawn_os_signal_forwarder(tx)?;
        Ok(Self {
            draining,
            signals: rx,
            on_force_exit: Arc::new(|code| std::process::exit(code)),
        })
    }

    /// Runs `serve_fn` with two-stage shutdown supervision:
    /// - First signal sets `draining = true` immediately (flipping `/readyz` to `503`) and resolves
    ///   [`ShutdownTrigger`].
    /// - Second signal during drain invokes `on_force_exit(130)` and returns
    ///   [`RunError::ForcedShutdown`].
    ///
    /// # Errors
    ///
    /// Returns [`RunError`] if `serve_fn` fails or a second signal forces immediate exit.
    pub async fn drive<F, Fut>(mut self, serve_fn: F) -> Result<(), RunError>
    where
        F: FnOnce(ShutdownTrigger) -> Fut,
        Fut: Future<Output = io::Result<()>>,
    {
        let (trigger_tx, trigger_rx) = oneshot::channel();
        let serve_fut = serve_fn(ShutdownTrigger { rx: trigger_rx });
        tokio::pin!(serve_fut);

        tokio::select! {
            res = &mut serve_fut => {
                return res.map_err(RunError::Io);
            }
            sig = self.signals.recv() => {
                if sig.is_none() {
                    return serve_fut.await.map_err(RunError::Io);
                }
                self.draining.store(true, Ordering::SeqCst);
                tracing::info!("received first shutdown signal; gateway draining (/readyz -> 503)");
                let _ = trigger_tx.send(());
            }
        }

        tokio::select! {
            res = &mut serve_fut => {
                tracing::info!("graceful HTTP drain completed");
                res.map_err(RunError::Io)
            }
            sig = self.signals.recv() => {
                if sig.is_some() {
                    tracing::warn!(
                        exit_code = FORCE_SHUTDOWN_EXIT_CODE,
                        "received second shutdown signal during drain; forcing immediate exit"
                    );
                    (self.on_force_exit)(FORCE_SHUTDOWN_EXIT_CODE);
                    Err(RunError::ForcedShutdown {
                        exit_code: FORCE_SHUTDOWN_EXIT_CODE,
                    })
                } else {
                    serve_fut.await.map_err(RunError::Io)
                }
            }
        }
    }
}

#[cfg(unix)]
fn spawn_os_signal_forwarder(tx: mpsc::Sender<()>) -> io::Result<()> {
    use tokio::signal::unix::{SignalKind, signal};

    let mut sigterm = signal(SignalKind::terminate())?;
    let mut sigint = signal(SignalKind::interrupt())?;
    tokio::spawn(async move {
        loop {
            let received = tokio::select! {
                r = sigterm.recv() => r.is_some(),
                r = sigint.recv() => r.is_some(),
            };
            if !received || tx.send(()).await.is_err() {
                break;
            }
        }
    });
    Ok(())
}

#[cfg(not(unix))]
fn spawn_os_signal_forwarder(tx: mpsc::Sender<()>) -> io::Result<()> {
    tokio::spawn(async move {
        while tokio::signal::ctrl_c().await.is_ok() {
            if tx.send(()).await.is_err() {
                break;
            }
        }
    });
    Ok(())
}

/// Builds a `tracing::Dispatch` writing structured logs to `make_writer` through a
/// [`gap_core::telemetry::RedactingMakeWriter`] backed by `redactor` (`OPS-011`, `SEC-041`, `ADR-034`, `INV-15`).
///
/// Logs never include secrets or raw queries (`INV-15`, `OPS-011`).
#[must_use]
pub fn make_tracing_dispatch_with_redactor<W>(
    telemetry: &TelemetryConfig,
    make_writer: W,
    redactor: Arc<dyn gap_core::telemetry::TextRedactor>,
) -> tracing::Dispatch
where
    W: for<'a> MakeWriter<'a> + Send + Sync + 'static,
{
    let redacting_writer = gap_core::telemetry::RedactingMakeWriter::new(make_writer, redactor);
    let filter =
        EnvFilter::try_new(&telemetry.log_level).unwrap_or_else(|_| EnvFilter::new("info"));
    if telemetry.log_json {
        let sub = tracing_subscriber::fmt()
            .json()
            .with_env_filter(filter)
            .with_writer(redacting_writer)
            .with_ansi(false)
            .finish();
        tracing::Dispatch::new(sub)
    } else {
        let sub = tracing_subscriber::fmt()
            .compact()
            .with_env_filter(filter)
            .with_writer(redacting_writer)
            .with_ansi(false)
            .finish();
        tracing::Dispatch::new(sub)
    }
}

/// Builds a `tracing::Dispatch` writing structured logs to `make_writer` wrapped in a default
/// [`gap_sec::vault::Redactor`] (`OPS-011`, `SEC-041`, `INV-15`).
///
/// Logs never include secrets or raw queries (`INV-15`, `OPS-011`).
#[must_use]
pub fn make_tracing_dispatch<W>(telemetry: &TelemetryConfig, make_writer: W) -> tracing::Dispatch
where
    W: for<'a> MakeWriter<'a> + Send + Sync + 'static,
{
    make_tracing_dispatch_with_redactor(
        telemetry,
        make_writer,
        Arc::new(gap_sec::vault::Redactor::new()),
    )
}

/// Initialises process-wide `tracing-subscriber` formatting to `stderr` with the shared gateway
/// [`gap_sec::vault::Redactor`] (`OPS-011`, `SEC-041`, `ADR-034`, `Brief §3.3`).
///
/// Safe to call more than once: if a global subscriber is already installed, subsequent calls are
/// no-ops.
pub fn init_tracing_with_redactor(
    telemetry: &TelemetryConfig,
    redactor: Arc<gap_sec::vault::Redactor>,
) {
    let dispatch = make_tracing_dispatch_with_redactor(telemetry, io::stderr, redactor);
    let _ = tracing::dispatcher::set_global_default(dispatch);
}

/// Initialises process-wide `tracing-subscriber` formatting to `stderr` wrapped in a default
/// [`gap_sec::vault::Redactor`] (`OPS-011`, `SEC-041`, `Brief §3.3`).
///
/// Safe to call more than once: if a global subscriber is already installed, subsequent calls are
/// no-ops.
pub fn init_tracing(telemetry: &TelemetryConfig) {
    init_tracing_with_redactor(telemetry, Arc::new(gap_sec::vault::Redactor::new()));
}

fn os_service_principal_id() -> String {
    let raw = std::env::var("USER")
        .or_else(|_| std::env::var("USERNAME"))
        .unwrap_or_default();
    let cleaned: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        .take(64)
        .collect();
    if cleaned.is_empty() {
        "stdio-service".to_owned()
    } else {
        format!("stdio:{cleaned}")
    }
}

fn resolve_stdio_scopes(assembled: &Assembled) -> BTreeSet<String> {
    stdio_scopes(&assembled.config)
}

/// Scopes of the `Service` principal a stdio session runs as (`SEC-004`): the union of the scopes of the API keys bound to
/// the default tenant; if none is, those of the first key; in `dev` with no key at all, `read`.
fn stdio_scopes(config: &gap_core::config::GapConfig) -> BTreeSet<String> {
    let default_tenant = &config.gateway.default_tenant;
    let mut scopes = BTreeSet::new();
    for key in &config.api_keys {
        if &key.tenant == default_tenant {
            scopes.extend(key.scopes.iter().cloned());
        }
    }
    if scopes.is_empty()
        && let Some(first) = config.api_keys.first()
    {
        scopes.extend(first.scopes.iter().cloned());
    }
    if scopes.is_empty() && config.profile == Profile::Dev {
        scopes.insert("read".to_owned());
    }
    scopes
}

/// Builds the per-request [`ContextFactory`] for `gap serve --stdio` (`SEC-004`, `INV-01`).
///
/// Each invocation pins a fresh [`Snapshot`](gap_core::snapshot::Snapshot) from
/// [`Assembled::snapshot_handle`], applies `[limits]` (`max_cost_units` and `request_deadline_ms`),
/// and authenticates the local OS caller as a [`PrincipalKind::Service`] principal (`SEC-004`).
#[must_use]
pub fn build_stdio_context_factory(assembled: &Assembled) -> ContextFactory {
    let snapshot_handle = Arc::clone(&assembled.snapshot_handle);
    let tenant = assembled.config.gateway.default_tenant.clone();
    let max_cost_units = assembled.config.limits.max_cost_units;
    let deadline_dur =
        Duration::from_millis(assembled.config.limits.request_deadline_ms).min(HARD_MAX_DEADLINE);

    let mut base_principal = Principal::new(
        os_service_principal_id(),
        PrincipalKind::Service,
        tenant.clone(),
    );
    base_principal.scopes = resolve_stdio_scopes(assembled);

    Arc::new(move || {
        let snapshot = snapshot_handle.pin();
        RequestContext::try_new(
            Uuid::now_v7(),
            tenant.clone(),
            base_principal.clone(),
            Instant::now() + deadline_dur,
            Budget::new(max_cost_units),
            TraceCtx::generate_root(true),
            0,
            None,
            snapshot,
        )
    })
}

/// Listener hardening of `gap serve`: the drain window is `[server].shutdown_grace_ms` (`RUN-090`); the header-read timeout and
/// the connection cap keep their `gap_transport` defaults.
fn serve_options(config: &gap_core::config::GapConfig) -> ServeOptions {
    ServeOptions {
        shutdown_grace: Duration::from_millis(config.server.shutdown_grace_ms),
        tcp_nodelay: config.server.runtime.tcp_nodelay,
        listen_backlog: i32::try_from(config.server.runtime.listen_backlog)
            .unwrap_or(1024)
            .max(1),
        ..ServeOptions::default()
    }
}

/// Serves `assembled` over `listener` with OS `SIGTERM`/`SIGINT` graceful shutdown (`RUN-090`).
///
/// # Errors
///
/// Returns [`RunError`] if signal setup, listener options, or forced shutdown fails.
#[cfg(feature = "http3")]
pub async fn serve_http(assembled: Assembled, listener: TcpListener) -> Result<(), RunError> {
    serve_dual_stack(assembled, listener, None).await
}

/// Serves an `Arc<Assembled>` gateway over TCP HTTP/1.1+HTTP/2 (`listener`) with OS
/// `SIGTERM`/`SIGINT` graceful shutdown (`OPS-002`, `RUN-090`).
///
/// # Errors
///
/// Returns [`RunError`] if signal setup, transport setup, or forced shutdown fails.
#[cfg(feature = "http3")]
pub async fn serve_http_arc(
    assembled: Arc<Assembled>,
    listener: TcpListener,
) -> Result<(), RunError> {
    let shutdown = Shutdown::os(Arc::clone(&assembled.draining))?;
    serve_dual_stack_arc_with_shutdown(assembled, listener, None, shutdown).await
}

/// Serves `assembled` over TCP HTTP/1.1+HTTP/2 (`listener`) with OS `SIGTERM`/`SIGINT`
/// graceful shutdown (`OPS-002`, `RUN-090`).
///
/// # Errors
///
/// Returns [`RunError`] if signal setup, transport setup, or forced shutdown fails.
#[cfg(not(feature = "http3"))]
pub async fn serve_http(assembled: Assembled, listener: TcpListener) -> Result<(), RunError> {
    serve_http_arc(Arc::new(assembled), listener).await
}

/// Serves an `Arc<Assembled>` gateway over TCP HTTP/1.1+HTTP/2 (`listener`) with OS
/// `SIGTERM`/`SIGINT` graceful shutdown (`OPS-002`, `RUN-090`).
///
/// # Errors
///
/// Returns [`RunError`] if signal setup, transport setup, or forced shutdown fails.
#[cfg(not(feature = "http3"))]
pub async fn serve_http_arc(
    assembled: Arc<Assembled>,
    listener: TcpListener,
) -> Result<(), RunError> {
    let shutdown = Shutdown::os(Arc::clone(&assembled.draining))?;
    let app = gap_transport::router(Arc::clone(&assembled.app_state));
    let tcp_options = serve_options(&assembled.config);
    let generation = assembled.snapshot_handle.generation();
    let shutdown_grace_ms = assembled.config.server.shutdown_grace_ms;
    tracing::info!(
        generation,
        shutdown_grace_ms,
        http3_port = Option::<u16>::None,
        "starting GAP gateway listener"
    );
    let tcp_tls = assembled.tcp_tls().cloned();
    let _keep_alive = assembled;
    shutdown
        .drive(|trigger| async move {
            match tcp_tls {
                Some(t) => gap_transport::serve_tls(listener, app, trigger, tcp_options, t).await,
                None => gap_transport::serve(listener, app, trigger, tcp_options).await,
            }
        })
        .await
}

#[cfg(not(feature = "http3"))]
async fn serve_http_thread_per_core(
    assembled: Arc<Assembled>,
    addr: SocketAddr,
) -> Result<(), RunError> {
    let shutdown = Shutdown::os(Arc::clone(&assembled.draining))?;
    let tcp_options = serve_options(&assembled.config);
    let shards = assembled.config.server.runtime.effective_shards();
    let generation = assembled.snapshot_handle.generation();
    let shutdown_grace_ms = assembled.config.server.shutdown_grace_ms;
    let cancel = CancellationToken::new();
    let factory_state = Arc::clone(&assembled.app_state);
    let tcp_tls = assembled.tcp_tls().cloned();
    let (bound_addr, tpc_handle) = gap_transport::serve_thread_per_core(
        addr,
        shards,
        move || gap_transport::router(Arc::clone(&factory_state)),
        cancel.clone(),
        tcp_options,
        tcp_tls,
    )?;
    tracing::info!(
        generation,
        shutdown_grace_ms,
        shards,
        listen = %bound_addr,
        topology = "thread_per_core",
        http3_port = Option::<u16>::None,
        "starting GAP Thread-per-Core SO_REUSEPORT gateway listener"
    );
    let _keep_alive = assembled;
    shutdown
        .drive(|trigger| async move {
            let signal_relay = {
                let stop = cancel.clone();
                async move {
                    trigger.await;
                    stop.cancel();
                    Ok::<(), io::Error>(())
                }
            };
            tokio::try_join!(signal_relay, tpc_handle.join_async())?;
            Ok(())
        })
        .await
}

/// Serves `assembled` across `0/3`, `1/3`, `2/3`, or `3/3` active `[transport_modes]` using OS
/// `SIGTERM`/`SIGINT` graceful shutdown (`OPS-050`, `RUN-090`).
///
/// # Errors
///
/// Returns [`RunError`] if mode validation, listener binding, signal setup, or forced shutdown fails.
pub async fn serve_transport_modes(
    assembled: Arc<Assembled>,
    modes: TransportModesConfig,
) -> Result<(), RunError> {
    let shutdown = Shutdown::os(Arc::clone(&assembled.draining))?;
    serve_transport_modes_with_shutdown(assembled, modes, shutdown).await
}

/// Serves `assembled` across `0/3`, `1/3`, `2/3`, or `3/3` active `[transport_modes]` driven by an
/// explicit [`Shutdown`] controller (`OPS-050`, `RUN-090`).
///
/// # Errors
///
/// Returns [`RunError`] if mode validation, listener binding, or forced shutdown fails.
pub async fn serve_transport_modes_with_shutdown(
    assembled: Arc<Assembled>,
    modes: TransportModesConfig,
    shutdown: Shutdown,
) -> Result<(), RunError> {
    let controller = Arc::new(TransportModeController::try_new(Arc::clone(&assembled))?);
    let snapshot = controller.set_transport_modes(modes).await?;
    tracing::info!(
        active_mode_count = snapshot.active_mode_count,
        local_ipc = ?snapshot.local_ipc.bound_endpoint,
        offline_lan = ?snapshot.offline_lan.bound_endpoint,
        http_server = ?snapshot.http_server.bound_endpoint,
        "starting GAP multi-mode transport controller"
    );
    let ctrl_for_drive = Arc::clone(&controller);
    let result = shutdown
        .drive(|trigger| async move {
            trigger.await;
            ctrl_for_drive.shutdown().await;
            Ok(())
        })
        .await;
    if result.is_err() {
        controller.shutdown().await;
    }
    result
}

/// Serves `assembled` concurrently on TCP HTTP/1.1+HTTP/2 (`listener`) and optional QUIC HTTP/3
/// (`http3_udp`) with OS `SIGTERM`/`SIGINT` graceful shutdown (`OPS-005`, `OPS-002`, `RUN-090`).
///
/// When `http3_udp` is `Some((udp_socket, tls))`, all TCP responses advertise
/// `Alt-Svc: h3=":<udp_port>"; ma=86400`.
///
/// # Errors
///
/// Returns [`RunError`] if signal setup, socket inspection, listener options, or forced shutdown
/// fails.
#[cfg(feature = "http3")]
pub async fn serve_dual_stack(
    assembled: Assembled,
    listener: TcpListener,
    http3_udp: Option<(std::net::UdpSocket, Http3TlsConfig)>,
) -> Result<(), RunError> {
    let shutdown = Shutdown::os(Arc::clone(&assembled.draining))?;
    serve_dual_stack_with_shutdown(assembled, listener, http3_udp, shutdown).await
}

/// Serves `assembled` concurrently on TCP HTTP/1.1+HTTP/2 and optional QUIC HTTP/3 using an
/// explicit [`Shutdown`] controller (useful for deterministic socket tests without OS signals).
///
/// # Errors
///
/// Returns [`RunError`] if socket inspection, transport setup, or forced shutdown fails.
#[cfg(feature = "http3")]
pub async fn serve_dual_stack_with_shutdown(
    assembled: Assembled,
    listener: TcpListener,
    http3_udp: Option<(std::net::UdpSocket, Http3TlsConfig)>,
    shutdown: Shutdown,
) -> Result<(), RunError> {
    serve_dual_stack_arc_with_shutdown(Arc::new(assembled), listener, http3_udp, shutdown).await
}

#[cfg(feature = "http3")]
async fn serve_dual_stack_arc_with_shutdown(
    assembled: Arc<Assembled>,
    listener: TcpListener,
    http3_udp: Option<(std::net::UdpSocket, Http3TlsConfig)>,
    shutdown: Shutdown,
) -> Result<(), RunError> {
    let app = gap_transport::router(Arc::clone(&assembled.app_state));
    let mut tcp_options = serve_options(&assembled.config);
    let generation = assembled.snapshot_handle.generation();
    let shutdown_grace_ms = assembled.config.server.shutdown_grace_ms;
    let max_body = usize::try_from(assembled.config.limits.max_request_body_bytes)
        .unwrap_or(DEFAULT_HTTP3_MAX_BODY_BYTES);

    let h3_pair = match http3_udp {
        Some((udp_socket, tls)) => {
            let h3_port = udp_socket.local_addr()?.port();
            tcp_options.alt_svc_h3_port = Some(h3_port);
            let h3_options = Http3ServeOptions {
                serve: tcp_options,
                max_request_body_bytes: max_body,
            };
            Some((udp_socket, tls, h3_port, h3_options))
        }
        None => None,
    };

    tracing::info!(
        generation,
        shutdown_grace_ms,
        http3_port = h3_pair.as_ref().map(|p| p.2),
        "starting GAP gateway listener"
    );
    let tcp_tls = assembled.tcp_tls().cloned();
    let _keep_alive = assembled;
    shutdown
        .drive(|trigger| async move {
            let Some((udp_socket, tls, _port, h3_options)) = h3_pair else {
                return match tcp_tls {
                    Some(t) => {
                        gap_transport::serve_tls(listener, app, trigger, tcp_options, t).await
                    }
                    None => gap_transport::serve(listener, app, trigger, tcp_options).await,
                };
            };
            let h3_app = app.clone();
            let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
            let mut tcp_rx = stop_rx.clone();
            let mut h3_rx = stop_rx;
            let tcp_stop = async move {
                let _ = tcp_rx.wait_for(|&stopped| stopped).await;
            };
            let h3_stop = async move {
                let _ = h3_rx.wait_for(|&stopped| stopped).await;
            };
            let signal_relay = async move {
                trigger.await;
                let _ = stop_tx.send(true);
                Ok::<(), io::Error>(())
            };
            match tcp_tls {
                Some(t) => {
                    tokio::try_join!(
                        signal_relay,
                        gap_transport::serve_tls(listener, app, tcp_stop, tcp_options, t),
                        gap_transport::serve_http3(udp_socket, tls, h3_app, h3_stop, h3_options),
                    )?;
                }
                None => {
                    tokio::try_join!(
                        signal_relay,
                        gap_transport::serve(listener, app, tcp_stop, tcp_options),
                        gap_transport::serve_http3(udp_socket, tls, h3_app, h3_stop, h3_options),
                    )?;
                }
            }
            Ok(())
        })
        .await
}

#[cfg(feature = "http3")]
async fn serve_dual_stack_thread_per_core(
    assembled: Arc<Assembled>,
    addr: SocketAddr,
    http3_udp: Option<(std::net::UdpSocket, Http3TlsConfig)>,
) -> Result<(), RunError> {
    let shutdown = Shutdown::os(Arc::clone(&assembled.draining))?;
    let mut tcp_options = serve_options(&assembled.config);
    let shards = assembled.config.server.runtime.effective_shards();
    let generation = assembled.snapshot_handle.generation();
    let shutdown_grace_ms = assembled.config.server.shutdown_grace_ms;
    let max_body = usize::try_from(assembled.config.limits.max_request_body_bytes)
        .unwrap_or(DEFAULT_HTTP3_MAX_BODY_BYTES);

    let h3_pair = match http3_udp {
        Some((udp_socket, tls)) => {
            let h3_port = udp_socket.local_addr()?.port();
            tcp_options.alt_svc_h3_port = Some(h3_port);
            let h3_options = Http3ServeOptions {
                serve: tcp_options,
                max_request_body_bytes: max_body,
            };
            Some((udp_socket, tls, h3_port, h3_options))
        }
        None => None,
    };

    let cancel = CancellationToken::new();
    let factory_state = Arc::clone(&assembled.app_state);
    let tcp_tls = assembled.tcp_tls().cloned();
    let (bound_addr, tpc_handle) = gap_transport::serve_thread_per_core(
        addr,
        shards,
        move || gap_transport::router(Arc::clone(&factory_state)),
        cancel.clone(),
        tcp_options,
        tcp_tls,
    )?;

    tracing::info!(
        generation,
        shutdown_grace_ms,
        shards,
        listen = %bound_addr,
        topology = "thread_per_core",
        http3_port = h3_pair.as_ref().map(|p| p.2),
        "starting GAP Thread-per-Core SO_REUSEPORT gateway listener"
    );
    let h3_state = Arc::clone(&assembled.app_state);
    let _keep_alive = assembled;
    shutdown
        .drive(|trigger| async move {
            let signal_relay = {
                let stop = cancel.clone();
                async move {
                    trigger.await;
                    stop.cancel();
                    Ok::<(), io::Error>(())
                }
            };
            match h3_pair {
                Some((udp_socket, tls, _port, h3_options)) => {
                    let h3_app = gap_transport::router(h3_state);
                    let h3_cancel = cancel.child_token();
                    tokio::try_join!(
                        signal_relay,
                        tpc_handle.join_async(),
                        gap_transport::serve_http3(
                            udp_socket,
                            tls,
                            h3_app,
                            async move { h3_cancel.cancelled().await },
                            h3_options,
                        ),
                    )?;
                }
                None => {
                    tokio::try_join!(signal_relay, tpc_handle.join_async())?;
                }
            }
            Ok(())
        })
        .await
}

/// Serves `assembled`'s [`gap_mcp::inbound::McpFacade`] over custom `reader`, `writer`, and `log_writer`
/// streams (`SEC-004`, `INV-01`, `OPS-011`).
///
/// All structured `tracing` events emitted while serving are routed exclusively to `log_writer`,
/// keeping `writer` (`stdout`) reserved strictly for JSON-RPC protocol frames.
///
/// # Errors
///
/// Returns [`RunError`] on unrecoverable `stdio` read/write failure.
pub async fn serve_stdio_with_streams<R, W, L>(
    assembled: &Assembled,
    reader: R,
    writer: W,
    log_writer: L,
) -> Result<(), RunError>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
    L: for<'a> MakeWriter<'a> + Send + Sync + 'static,
{
    let dispatch = make_tracing_dispatch_with_redactor(
        &assembled.config.telemetry,
        log_writer,
        Arc::clone(&assembled.app_state.secret_redactor)
            as Arc<dyn gap_core::telemetry::TextRedactor>,
    );
    let server = StdioServer::new(
        assembled.facade.clone(),
        build_stdio_context_factory(assembled),
    );
    let generation = assembled.snapshot_handle.generation();
    let branch_count = assembled.config.branches.len();

    async move {
        tracing::info!(
            mode = "stdio",
            generation,
            branches = branch_count,
            "starting GAP MCP stdio server"
        );
        server.serve(reader, writer).await.map_err(RunError::Stdio)
    }
    .with_subscriber(dispatch)
    .await
}

/// Serves `assembled`'s [`gap_mcp::inbound::McpFacade`] over custom `reader` and `writer` with logs on
/// `stderr` (`SEC-004`, `INV-01`, `OPS-011`).
///
/// # Errors
///
/// Returns [`RunError`] on unrecoverable `stdio` read/write failure.
pub async fn serve_stdio_with_io<R, W>(
    assembled: &Assembled,
    reader: R,
    writer: W,
) -> Result<(), RunError>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    serve_stdio_with_streams(assembled, reader, writer, io::stderr).await
}

/// Serves `assembled`'s [`gap_mcp::inbound::McpFacade`] over `stdin`/`stdout` (`SEC-004`, `INV-01`).
///
/// # Errors
///
/// Returns [`RunError`] on unrecoverable `stdio` read/write failure.
pub async fn serve_stdio(assembled: &Assembled) -> Result<(), RunError> {
    serve_stdio_with_io(
        assembled,
        tokio::io::BufReader::new(tokio::io::stdin()),
        tokio::io::stdout(),
    )
    .await
}

const fn classify_assemble_exit_code(err: &AssembleError) -> i32 {
    match err {
        AssembleError::Config(_)
        | AssembleError::Transport(_)
        | AssembleError::Facade(_)
        | AssembleError::Http3Tls(_)
        | AssembleError::Composition { .. }
        | AssembleError::Branch(BranchBuildError::SecretResolution { .. }) => EXIT_CONFIG_ERROR,
        AssembleError::Branch(BranchBuildError::Describe { .. })
        | AssembleError::Branch(BranchBuildError::ConnectorInit { .. })
        | AssembleError::SnapshotPublish(_)
        | AssembleError::TransportMode(_)
        | AssembleError::Publisher(_) => EXIT_RUNTIME_ERROR,
    }
}

/// Loads `config_path`, initialises `stderr` logging, assembles the gateway, and serves either
/// `stdio` MCP (`stdio == true`) or dual-stack TCP HTTP/1.1+HTTP/2 + optional HTTP/3 QUIC
/// (`stdio == false`), returning the standardized process exit code (`0` clean shutdown, `1`
/// runtime failure, `2` config/usage error).
pub async fn run_server_from_path(config_path: &Path, stdio: bool) -> i32 {
    let server_file = match ServerFile::load(config_path) {
        Ok(sf) => sf,
        Err(err) => {
            let scrubbed = gap_sec::vault::Redactor::new().redact_error_message(&err.to_string());
            let _ = io::Write::write_fmt(&mut io::stderr(), format_args!("error: {scrubbed}\n"));
            return EXIT_CONFIG_ERROR;
        }
    };
    let redactor = Arc::clone(server_file.secret_redactor());

    let (listen_addr, h3_listen_addr): (Option<SocketAddr>, Option<SocketAddr>) = if stdio {
        (None, None)
    } else {
        let tcp = match server_file.config().server.listen.parse::<SocketAddr>() {
            Ok(addr) => addr,
            Err(err) => {
                let msg = redactor.redact_error_message(&format!(
                    "invalid `server.listen` socket address `{}`: {err}",
                    server_file.config().server.listen
                ));
                let _ = io::Write::write_fmt(&mut io::stderr(), format_args!("error: {msg}\n"));
                return EXIT_CONFIG_ERROR;
            }
        };
        let udp = match &server_file.config().server.http3_listen {
            Some(raw) => match raw.parse::<SocketAddr>() {
                Ok(addr) => Some(addr),
                Err(err) => {
                    let msg = redactor.redact_error_message(&format!(
                        "invalid `server.http3_listen` socket address `{raw}`: {err}"
                    ));
                    let _ = io::Write::write_fmt(&mut io::stderr(), format_args!("error: {msg}\n"));
                    return EXIT_CONFIG_ERROR;
                }
            },
            None => None,
        };
        (Some(tcp), udp)
    };

    init_tracing_with_redactor(&server_file.config().telemetry, Arc::clone(&redactor));

    let assembled = match assemble_default(&server_file).await {
        Ok(asm) => asm,
        Err(err) => {
            let code = classify_assemble_exit_code(&err);
            let scrubbed = redactor.redact_error_message(&err.to_string());
            tracing::error!(error = %scrubbed, "failed to assemble GAP gateway");
            let _ = io::Write::write_fmt(&mut io::stderr(), format_args!("error: {scrubbed}\n"));
            return code;
        }
    };

    for warning in &assembled.warnings {
        tracing::warn!(warning = ?warning, "snapshot composition warning");
    }

    if let Some(addr) = listen_addr {
        let modes = assembled.config.transport_modes.clone();
        if modes != TransportModesConfig::default() {
            return match serve_transport_modes(Arc::new(assembled), modes).await {
                Ok(()) => EXIT_OK,
                Err(RunError::ForcedShutdown { exit_code }) => exit_code,
                Err(RunError::TransportController(
                    TransportControllerError::Config(_)
                    | TransportControllerError::Validation(_)
                    | TransportControllerError::UnsupportedMode(_),
                )) => {
                    tracing::error!("invalid multi-mode transport configuration");
                    EXIT_CONFIG_ERROR
                }
                Err(err) => {
                    let scrubbed = redactor.redact_error_message(&err.to_string());
                    let _ = io::Write::write_fmt(
                        &mut io::stderr(),
                        format_args!("error: {scrubbed}\n"),
                    );
                    EXIT_RUNTIME_ERROR
                }
            };
        }
        let topology = assembled.config.server.runtime.topology;
        #[cfg(feature = "http3")]
        let http3_udp = if let Some(h3_addr) = h3_listen_addr {
            let Some(tls) = assembled.http3_tls().cloned() else {
                tracing::error!("missing resolved HTTP/3 TLS configuration");
                return EXIT_CONFIG_ERROR;
            };
            match std::net::UdpSocket::bind(h3_addr) {
                Ok(udp_socket) => Some((udp_socket, tls)),
                Err(err) => {
                    let scrubbed = redactor.redact_error_message(&err.to_string());
                    tracing::error!(%h3_addr, error = %scrubbed, "failed to bind HTTP/3 UDP listener");
                    let _ = io::Write::write_fmt(
                        &mut io::stderr(),
                        format_args!("error: failed to bind HTTP/3 `{h3_addr}`: {scrubbed}\n"),
                    );
                    return EXIT_RUNTIME_ERROR;
                }
            }
        } else {
            None
        };
        #[cfg(not(feature = "http3"))]
        if h3_listen_addr.is_some() {
            tracing::error!(
                "`server.http3_listen` requires `gap-server` feature `http3` (`FED-014`)"
            );
            return EXIT_CONFIG_ERROR;
        }

        if topology == RuntimeTopology::ThreadPerCore {
            #[cfg(feature = "http3")]
            let res = serve_dual_stack_thread_per_core(Arc::new(assembled), addr, http3_udp).await;
            #[cfg(not(feature = "http3"))]
            let res = serve_http_thread_per_core(Arc::new(assembled), addr).await;
            return match res {
                Ok(()) => EXIT_OK,
                Err(RunError::ForcedShutdown { exit_code }) => exit_code,
                Err(err) => {
                    let scrubbed = redactor.redact_error_message(&err.to_string());
                    let _ = io::Write::write_fmt(
                        &mut io::stderr(),
                        format_args!("error: {scrubbed}\n"),
                    );
                    EXIT_RUNTIME_ERROR
                }
            };
        }

        let listener = match TcpListener::bind(addr).await {
            Ok(l) => l,
            Err(err) => {
                let scrubbed = redactor.redact_error_message(&err.to_string());
                tracing::error!(%addr, error = %scrubbed, "failed to bind HTTP listener");
                let _ = io::Write::write_fmt(
                    &mut io::stderr(),
                    format_args!("error: failed to bind `{addr}`: {scrubbed}\n"),
                );
                return EXIT_RUNTIME_ERROR;
            }
        };
        #[cfg(feature = "http3")]
        {
            match serve_dual_stack(assembled, listener, http3_udp).await {
                Ok(()) => EXIT_OK,
                Err(RunError::ForcedShutdown { exit_code }) => exit_code,
                Err(err) => {
                    let scrubbed = redactor.redact_error_message(&err.to_string());
                    let _ = io::Write::write_fmt(
                        &mut io::stderr(),
                        format_args!("error: {scrubbed}\n"),
                    );
                    EXIT_RUNTIME_ERROR
                }
            }
        }
        #[cfg(not(feature = "http3"))]
        {
            match serve_http(assembled, listener).await {
                Ok(()) => EXIT_OK,
                Err(RunError::ForcedShutdown { exit_code }) => exit_code,
                Err(err) => {
                    let scrubbed = redactor.redact_error_message(&err.to_string());
                    let _ = io::Write::write_fmt(
                        &mut io::stderr(),
                        format_args!("error: {scrubbed}\n"),
                    );
                    EXIT_RUNTIME_ERROR
                }
            }
        }
    } else {
        match serve_stdio(&assembled).await {
            Ok(()) => EXIT_OK,
            Err(err) => {
                let scrubbed = redactor.redact_error_message(&err.to_string());
                let _ =
                    io::Write::write_fmt(&mut io::stderr(), format_args!("error: {scrubbed}\n"));
                EXIT_RUNTIME_ERROR
            }
        }
    }
}

#[cfg(test)]
mod option_tests {
    use super::*;
    use gap_core::config::GapConfig;

    const HASH: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn config(toml: &str) -> GapConfig {
        GapConfig::from_toml_str(toml).expect("valid config")
    }

    // spec: RUN-090
    #[test]
    fn the_drain_window_is_the_configured_shutdown_grace() {
        let cfg = config("[server]\nshutdown_grace_ms = 1234\n");
        assert_eq!(
            serve_options(&cfg).shutdown_grace,
            Duration::from_millis(1234)
        );
        assert_eq!(
            serve_options(&config("")).shutdown_grace,
            Duration::from_millis(30_000),
            "default 30 s"
        );
    }

    // spec: SEC-004, SEC-010
    #[test]
    fn stdio_scopes_are_the_union_of_the_default_tenant_keys_with_documented_fallbacks() {
        let key = |id: &str, tenant: &str, scopes: &str| {
            format!(
                "[[api_keys]]\nid = \"{id}\"\nkey_hash = \"{HASH}\"\ntenant = \"{tenant}\"\nscopes = [{scopes}]\n"
            )
        };
        let set = |v: &[&str]| v.iter().map(|s| (*s).to_owned()).collect::<BTreeSet<_>>();

        let two = config(&format!(
            "{}{}",
            key("a", "default", "\"read\""),
            key("b", "default", "\"write\", \"read\"")
        ));
        assert_eq!(
            stdio_scopes(&two),
            set(&["read", "write"]),
            "union of the default tenant's keys"
        );

        let mixed = config(&format!(
            "{}{}",
            key("a", "default", "\"read\""),
            key("b", "other", "\"admin\"")
        ));
        assert_eq!(
            stdio_scopes(&mixed),
            set(&["read"]),
            "another tenant's key never widens the session"
        );

        let only_other = config(&key("b", "other", "\"admin\""));
        assert_eq!(
            stdio_scopes(&only_other),
            set(&["admin"]),
            "no key of the default tenant: the first key"
        );

        assert_eq!(
            stdio_scopes(&config("profile = \"dev\"\n")),
            set(&["read"]),
            "dev without keys: read"
        );
        assert!(
            stdio_scopes(&config("profile = \"prod\"\n")).is_empty(),
            "prod without keys: nothing"
        );
    }
}
