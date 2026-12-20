//! Local `stdio://`/`exec://`, fixed-argv `ssh://`, and `unix://` peer transports implementing
//! [`crate::PeerTransport`] over multiplexed NDJSON-RPC 2.0 (`FED-020`, `FED-021`, `FED-022`, `FED-027`,
//! `INV-08`, `INV-20`, `TM-08`).
//!
//! Security properties:
//! - `StdioPeerTransport`: launches ONLY allow-listed binaries verified with live on-disk SHA-256
//!   re-hashing and scrubbed environments via [`gap_sec::sandbox::SandboxLauncher`], fails closed
//!   for `T2` when no OS sandbox is available, bounds frame bytes, and reaps idle workers after
//!   `stdio_idle_ttl_ms` cleanly without zombies.
//! - `SshPeerTransport`: spawns `ssh` strictly with fixed `argv` (`-T`, `-o BatchMode=yes`,
//!   `-o StrictHostKeyChecking=yes`, `-p <port>`, `--`, `<[user@]host>`, `<remote_args...>`) without
//!   ever invoking a shell, validating endpoints with [`EndpointUri::parse`] (`TM-08`) and clearing
//!   host environment secrets.
//! - `UdsPeerTransport`: connects to `~/.gap/run/<app>.sock` (or `unix://` URI) via
//!   [`gap_ngc_sdk::uds::UdsConnectorClient`], refusing symlinks.

use std::collections::BTreeMap;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use gap_core::error::{NgcErrorCode, NgcErrorInfo};
use gap_core::snapshot::TrustTier;
use gap_core::transport_mode::{DEFAULT_STDIO_IDLE_TTL_MS, EndpointScheme, EndpointUri};
use gap_ngc_sdk::connector::{BoxStream, CallScope, NgcResult, is_sensitive_metadata_key};
use gap_ngc_sdk::stdio::{StdioClientConfig, StdioRpcClient};
use gap_ngc_sdk::uds::UdsConnectorClient;
use gap_proto::ngc::v1::{
    CancelTaskRequest, DescribeRequest, DescribeResponse, Event, ExplainResponse, GetTaskRequest,
    HealthRequest, HealthResponse, MutateRequest, MutateResponse, QueryRequest, QueryResponse,
    SketchRequest, SketchResponse, StartTaskRequest, SubscribeRequest, TaskStatus,
    WatchTaskRequest,
};
use gap_sec::sandbox::{SandboxError, SandboxLauncher, SandboxProfile};
use gap_sec::vault::Redactor;
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tokio::time::Instant;

use crate::config::PeerConfigError;
use crate::error::sanitize_ngc_error;
use crate::transport::{PeerTransport, run_grpc_scoped, wrap_scoped_stream};

const SHELL_METACHARS: &[char] = &[
    ';', '|', '&', '$', '`', '<', '>', '(', ')', '\\', '\'', '"', '\n', '\r', '\0', '*', '?', '[',
    ']', '{', '}', '~', '!',
];

const SENSITIVE_CHILD_ENV_KEYS: &[&str] = &[
    "AUTHORIZATION",
    "GAP_BEARER_TOKEN",
    "X_API_KEY",
    "X_GAP_BEARER",
    "COOKIE",
    "PROXY_AUTHORIZATION",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
];

tokio::task_local! {
    static EXCHANGED_AUTH_HEADER: String;
}

/// Runs `fut` with `header` marked as this connector's freshly exchanged RFC 8693
/// `Authorization: Bearer ...` value so `stdio`/`ssh`/`uds` transports do not misclassify it as
/// an inbound caller bearer token (`FED-008`, `FED-027`).
pub(crate) async fn with_exchanged_auth_header<F: Future>(
    header: Option<String>,
    fut: F,
) -> F::Output {
    match header {
        Some(val) => EXCHANGED_AUTH_HEADER.scope(val, fut).await,
        None => fut.await,
    }
}

fn is_allowed_exchanged_auth(key: &str, value: &str) -> bool {
    key.eq_ignore_ascii_case("authorization")
        && EXCHANGED_AUTH_HEADER
            .try_with(|expected| gap_sec::crypto::ct_eq(value.as_bytes(), expected.as_bytes()))
            .unwrap_or(false)
}

fn enforce_zero_bearer_passthrough(metadata: &BTreeMap<String, String>) -> NgcResult<()> {
    for (key, value) in metadata {
        if is_sensitive_metadata_key(key) && !is_allowed_exchanged_auth(key, value) {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::PermissionDenied,
                format!("inbound credential header `{key}` must never be forwarded to peer"),
            ));
        }
    }
    Ok(())
}

fn build_safe_scope(scope: &CallScope, metadata: &BTreeMap<String, String>) -> CallScope {
    let mut safe_scope = scope.clone();
    safe_scope.metadata = metadata
        .iter()
        .filter(|(k, _)| !is_sensitive_metadata_key(k))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    safe_scope
}

fn sanitize_env_source(env_source: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    env_source
        .iter()
        .filter(|(k, _)| {
            let upper = k.to_ascii_uppercase().replace('-', "_");
            !SENSITIVE_CHILD_ENV_KEYS.contains(&upper.as_str())
        })
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect()
}

fn map_sandbox_error(err: SandboxError, redactor: &Redactor, hint: Option<&str>) -> NgcErrorInfo {
    let ngc_code = match &err {
        SandboxError::AllowList(_) | SandboxError::UnavailableFailClosed { .. } => {
            NgcErrorCode::PermissionDenied
        }
        SandboxError::TimedOut { .. } => NgcErrorCode::DeadlineExceeded,
        SandboxError::OutputLimitExceeded { .. } => NgcErrorCode::ResourceExhausted,
        SandboxError::WorkDirInvalid(_) => NgcErrorCode::InvalidArgument,
        SandboxError::SpawnFailed(_) | SandboxError::NonZeroExit { .. } => {
            NgcErrorCode::Unavailable
        }
    };
    let raw = NgcErrorInfo::new(ngc_code, err.to_string());
    sanitize_ngc_error(raw, redactor, hint)
}

struct ManagedChildSession {
    rpc: StdioRpcClient,
    child: Child,
    last_used: Instant,
}

impl ManagedChildSession {
    fn terminate_and_wait(&mut self) {
        self.rpc.close();
        match self.child.try_wait() {
            Ok(Some(_)) => {}
            Ok(None) | Err(_) => {
                let _ = self.child.kill();
                let _ = self.child.wait();
            }
        }
    }
}

impl Drop for ManagedChildSession {
    fn drop(&mut self) {
        self.terminate_and_wait();
    }
}

struct RawSpawnedChild {
    child: Child,
    stdout: std::process::ChildStdout,
    stdin: std::process::ChildStdin,
    client_config: StdioClientConfig,
}

trait ChildSpawner: Send + Sync + 'static {
    fn spawn_child(&self) -> NgcResult<RawSpawnedChild>;
}

struct ProcessSessionPool<S: ChildSpawner> {
    spawner: Arc<S>,
    idle_ttl: Duration,
    redactor: Arc<Redactor>,
    endpoint_hint: Option<String>,
    session: Mutex<Option<ManagedChildSession>>,
    spawn_lock: tokio::sync::Mutex<()>,
    spawn_count: AtomicU64,
    closed: AtomicBool,
    reaper_notify: Arc<Notify>,
    reaper_handle: Mutex<Option<JoinHandle<()>>>,
}

impl<S: ChildSpawner> Drop for ProcessSessionPool<S> {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::Release);
        self.reaper_notify.notify_waiters();
        if let Ok(mut h) = self.reaper_handle.lock()
            && let Some(handle) = h.take()
        {
            handle.abort();
        }
        let stale = self
            .session
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(mut sess) = stale {
            sess.terminate_and_wait();
        }
    }
}

impl<S: ChildSpawner> ProcessSessionPool<S> {
    fn new(
        spawner: S,
        idle_ttl: Duration,
        redactor: Arc<Redactor>,
        endpoint_hint: Option<String>,
    ) -> Arc<Self> {
        let ttl = if idle_ttl.is_zero() {
            Duration::from_millis(DEFAULT_STDIO_IDLE_TTL_MS)
        } else {
            idle_ttl
        };
        let pool = Arc::new(Self {
            spawner: Arc::new(spawner),
            idle_ttl: ttl,
            redactor,
            endpoint_hint,
            session: Mutex::new(None),
            spawn_lock: tokio::sync::Mutex::new(()),
            spawn_count: AtomicU64::new(0),
            closed: AtomicBool::new(false),
            reaper_notify: Arc::new(Notify::new()),
            reaper_handle: Mutex::new(None),
        });
        Self::start_reaper_if_runtime(&pool);
        pool
    }

    fn start_reaper_if_runtime(pool: &Arc<Self>) {
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let weak = Arc::downgrade(pool);
            let notify = Arc::clone(&pool.reaper_notify);
            let tick = (pool.idle_ttl / 4).clamp(Duration::from_millis(10), Duration::from_secs(5));
            let join = handle.spawn(async move {
                loop {
                    tokio::select! {
                        biased;
                        () = notify.notified() => break,
                        () = tokio::time::sleep(tick) => {
                            let Some(strong) = weak.upgrade() else {
                                break;
                            };
                            if strong.closed.load(Ordering::Acquire) {
                                break;
                            }
                            if let Some(mut stale) = strong.take_idle_session() {
                                let _ = tokio::task::spawn_blocking(move || {
                                    stale.terminate_and_wait();
                                })
                                .await;
                            }
                        }
                    }
                }
            });
            let mut h = pool
                .reaper_handle
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            *h = Some(join);
        }
    }

    fn take_idle_session(&self) -> Option<ManagedChildSession> {
        let mut guard = self.session.lock().unwrap_or_else(PoisonError::into_inner);
        let should_reap = guard.as_ref().is_some_and(|sess| {
            sess.rpc.is_closed()
                || (sess.rpc.in_flight_count() == 0 && sess.last_used.elapsed() >= self.idle_ttl)
        });
        if should_reap { guard.take() } else { None }
    }

    fn reap_if_idle(&self) {
        if let Some(mut sess) = self.take_idle_session() {
            sess.terminate_and_wait();
        }
    }

    fn touch_last_used(&self) {
        let mut guard = self.session.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(sess) = guard.as_mut() {
            sess.last_used = Instant::now();
        }
    }

    async fn acquire_rpc_async(&self) -> NgcResult<StdioRpcClient> {
        if self.closed.load(Ordering::Acquire) {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::Unavailable,
                "peer process pool is shut down",
            ));
        }

        // Fast path: reuse healthy active session without holding spawn_lock.
        if let Some(rpc) = self.try_reuse_live_session() {
            return Ok(rpc);
        }

        let _spawn_guard = self.spawn_lock.lock().await;
        if self.closed.load(Ordering::Acquire) {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::Unavailable,
                "peer process pool is shut down",
            ));
        }
        if let Some(rpc) = self.try_reuse_live_session() {
            return Ok(rpc);
        }

        let stale = self
            .session
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        let spawner = Arc::clone(&self.spawner);
        let mut raw = tokio::task::spawn_blocking(move || {
            if let Some(mut old) = stale {
                old.terminate_and_wait();
            }
            spawner.spawn_child()
        })
        .await
        .map_err(|e| {
            NgcErrorInfo::new(
                NgcErrorCode::Internal,
                format!("peer process spawn task failed: {e}"),
            )
        })??;

        let rpc = StdioRpcClient::from_std_pipes(raw.stdout, raw.stdin, raw.client_config)
            .map_err(|err| {
                let _ = raw.child.kill();
                let _ = raw.child.wait();
                NgcErrorInfo::new(
                    NgcErrorCode::Unavailable,
                    format!("failed attaching NDJSON-RPC client to peer pipe: {err}"),
                )
            })?;
        let spawned = ManagedChildSession {
            rpc: rpc.clone(),
            child: raw.child,
            last_used: Instant::now(),
        };
        let rejected = {
            let mut guard = self.session.lock().unwrap_or_else(PoisonError::into_inner);
            if self.closed.load(Ordering::Acquire) {
                Some(spawned)
            } else {
                self.spawn_count.fetch_add(1, Ordering::AcqRel);
                *guard = Some(spawned);
                None
            }
        };
        if let Some(mut unwanted) = rejected {
            let _ = tokio::task::spawn_blocking(move || {
                unwanted.terminate_and_wait();
            })
            .await;
            return Err(NgcErrorInfo::new(
                NgcErrorCode::Unavailable,
                "peer process pool was shut down during spawn",
            ));
        }
        Ok(rpc)
    }

    fn try_reuse_live_session(&self) -> Option<StdioRpcClient> {
        let mut guard = self.session.lock().unwrap_or_else(PoisonError::into_inner);
        let sess = guard.as_mut()?;
        let stale = sess.rpc.is_closed()
            || (sess.rpc.in_flight_count() == 0 && sess.last_used.elapsed() >= self.idle_ttl)
            || matches!(sess.child.try_wait(), Ok(Some(_)));
        if stale {
            return None;
        }
        sess.last_used = Instant::now();
        Some(sess.rpc.clone())
    }

    fn shutdown(&self) {
        self.closed.store(true, Ordering::Release);
        self.reaper_notify.notify_waiters();
        let stale = self
            .session
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(mut sess) = stale {
            sess.terminate_and_wait();
        }
    }

    fn has_live_child(&self) -> bool {
        let mut guard = self.session.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(sess) = guard.as_mut() else {
            return false;
        };
        matches!(sess.child.try_wait(), Ok(None)) && !sess.rpc.is_closed()
    }

    fn child_pid(&self) -> Option<u32> {
        let guard = self.session.lock().unwrap_or_else(PoisonError::into_inner);
        guard.as_ref().map(|s| s.child.id())
    }

    fn spawn_count(&self) -> u64 {
        self.spawn_count.load(Ordering::Acquire)
    }
}

async fn run_rpc_unary<T, Fut, F>(
    rpc: NgcResult<StdioRpcClient>,
    metadata: &BTreeMap<String, String>,
    scope: &CallScope,
    redactor: &Redactor,
    hint: Option<&str>,
    f: F,
) -> NgcResult<T>
where
    F: FnOnce(StdioRpcClient) -> Fut,
    Fut: std::future::Future<Output = NgcResult<T>>,
{
    enforce_zero_bearer_passthrough(metadata)?;
    let client = rpc.map_err(|e| sanitize_ngc_error(e, redactor, hint))?;
    run_grpc_scoped(scope, redactor, hint, f(client)).await
}

async fn run_rpc_stream<T, Fut, F>(
    rpc: NgcResult<StdioRpcClient>,
    metadata: &BTreeMap<String, String>,
    scope: &CallScope,
    redactor: &Arc<Redactor>,
    hint: &Option<String>,
    f: F,
) -> NgcResult<BoxStream<T>>
where
    T: Send + 'static,
    F: FnOnce(StdioRpcClient) -> Fut,
    Fut: std::future::Future<Output = NgcResult<BoxStream<T>>>,
{
    enforce_zero_bearer_passthrough(metadata)?;
    let client = rpc.map_err(|e| sanitize_ngc_error(e, redactor, hint.as_deref()))?;
    let stream = run_grpc_scoped(scope, redactor, hint.as_deref(), f(client)).await?;
    Ok(wrap_scoped_stream(
        stream,
        scope.clone(),
        Arc::clone(redactor),
        hint.clone(),
    ))
}

macro_rules! impl_rpc_peer_transport {
    ($ty:ty, $get_rpc:ident) => {
        impl PeerTransport for $ty {
            async fn describe(
                &self,
                request: DescribeRequest,
                metadata: BTreeMap<String, String>,
                scope: &CallScope,
            ) -> NgcResult<DescribeResponse> {
                enforce_zero_bearer_passthrough(&metadata)?;
                let safe_scope = build_safe_scope(scope, &metadata);
                let rpc = self.$get_rpc().await;
                let res = run_rpc_unary(
                    rpc,
                    &metadata,
                    &safe_scope,
                    &self.redactor(),
                    self.endpoint_hint(),
                    |c| {
                        let s = safe_scope.clone();
                        async move { c.describe(request, &s).await }
                    },
                )
                .await;
                self.touch_active();
                res
            }

            async fn health(
                &self,
                request: HealthRequest,
                metadata: BTreeMap<String, String>,
                scope: &CallScope,
            ) -> NgcResult<HealthResponse> {
                enforce_zero_bearer_passthrough(&metadata)?;
                let safe_scope = build_safe_scope(scope, &metadata);
                let rpc = self.$get_rpc().await;
                let res = run_rpc_unary(
                    rpc,
                    &metadata,
                    &safe_scope,
                    &self.redactor(),
                    self.endpoint_hint(),
                    |c| {
                        let s = safe_scope.clone();
                        async move { c.health(request, &s).await }
                    },
                )
                .await;
                self.touch_active();
                res
            }

            async fn query(
                &self,
                request: QueryRequest,
                metadata: BTreeMap<String, String>,
                scope: &CallScope,
            ) -> NgcResult<BoxStream<QueryResponse>> {
                enforce_zero_bearer_passthrough(&metadata)?;
                let safe_scope = build_safe_scope(scope, &metadata);
                let rpc = self.$get_rpc().await;
                let res = run_rpc_stream(
                    rpc,
                    &metadata,
                    &safe_scope,
                    self.redactor_arc(),
                    self.endpoint_hint_opt(),
                    |c| {
                        let s = safe_scope.clone();
                        async move { c.query(request, &s).await }
                    },
                )
                .await;
                self.touch_active();
                res
            }

            async fn mutate(
                &self,
                request: MutateRequest,
                metadata: BTreeMap<String, String>,
                scope: &CallScope,
            ) -> NgcResult<MutateResponse> {
                enforce_zero_bearer_passthrough(&metadata)?;
                let safe_scope = build_safe_scope(scope, &metadata);
                let rpc = self.$get_rpc().await;
                let res = run_rpc_unary(
                    rpc,
                    &metadata,
                    &safe_scope,
                    &self.redactor(),
                    self.endpoint_hint(),
                    |c| {
                        let s = safe_scope.clone();
                        async move { c.mutate(request, &s).await }
                    },
                )
                .await;
                self.touch_active();
                res
            }

            async fn sketch(
                &self,
                request: SketchRequest,
                metadata: BTreeMap<String, String>,
                scope: &CallScope,
            ) -> NgcResult<SketchResponse> {
                enforce_zero_bearer_passthrough(&metadata)?;
                let safe_scope = build_safe_scope(scope, &metadata);
                let rpc = self.$get_rpc().await;
                let res = run_rpc_unary(
                    rpc,
                    &metadata,
                    &safe_scope,
                    &self.redactor(),
                    self.endpoint_hint(),
                    |c| {
                        let s = safe_scope.clone();
                        async move { c.sketch(request, &s).await }
                    },
                )
                .await;
                self.touch_active();
                res
            }

            async fn explain(
                &self,
                request: QueryRequest,
                metadata: BTreeMap<String, String>,
                scope: &CallScope,
            ) -> NgcResult<ExplainResponse> {
                enforce_zero_bearer_passthrough(&metadata)?;
                let safe_scope = build_safe_scope(scope, &metadata);
                let rpc = self.$get_rpc().await;
                let res = run_rpc_unary(
                    rpc,
                    &metadata,
                    &safe_scope,
                    &self.redactor(),
                    self.endpoint_hint(),
                    |c| {
                        let s = safe_scope.clone();
                        async move { c.explain(request, &s).await }
                    },
                )
                .await;
                self.touch_active();
                res
            }

            async fn subscribe(
                &self,
                request: SubscribeRequest,
                metadata: BTreeMap<String, String>,
                scope: &CallScope,
            ) -> NgcResult<BoxStream<Event>> {
                enforce_zero_bearer_passthrough(&metadata)?;
                let safe_scope = build_safe_scope(scope, &metadata);
                let rpc = self.$get_rpc().await;
                let res = run_rpc_stream(
                    rpc,
                    &metadata,
                    &safe_scope,
                    self.redactor_arc(),
                    self.endpoint_hint_opt(),
                    |c| {
                        let s = safe_scope.clone();
                        async move { c.subscribe(request, &s).await }
                    },
                )
                .await;
                self.touch_active();
                res
            }

            async fn start_task(
                &self,
                request: StartTaskRequest,
                metadata: BTreeMap<String, String>,
                scope: &CallScope,
            ) -> NgcResult<TaskStatus> {
                enforce_zero_bearer_passthrough(&metadata)?;
                let safe_scope = build_safe_scope(scope, &metadata);
                let rpc = self.$get_rpc().await;
                let res = run_rpc_unary(
                    rpc,
                    &metadata,
                    &safe_scope,
                    &self.redactor(),
                    self.endpoint_hint(),
                    |c| {
                        let s = safe_scope.clone();
                        async move { c.start_task(request, &s).await }
                    },
                )
                .await;
                self.touch_active();
                res
            }

            async fn get_task(
                &self,
                request: GetTaskRequest,
                metadata: BTreeMap<String, String>,
                scope: &CallScope,
            ) -> NgcResult<TaskStatus> {
                enforce_zero_bearer_passthrough(&metadata)?;
                let safe_scope = build_safe_scope(scope, &metadata);
                let rpc = self.$get_rpc().await;
                let res = run_rpc_unary(
                    rpc,
                    &metadata,
                    &safe_scope,
                    &self.redactor(),
                    self.endpoint_hint(),
                    |c| {
                        let s = safe_scope.clone();
                        async move { c.get_task(request, &s).await }
                    },
                )
                .await;
                self.touch_active();
                res
            }

            async fn cancel_task(
                &self,
                request: CancelTaskRequest,
                metadata: BTreeMap<String, String>,
                scope: &CallScope,
            ) -> NgcResult<TaskStatus> {
                enforce_zero_bearer_passthrough(&metadata)?;
                let safe_scope = build_safe_scope(scope, &metadata);
                let rpc = self.$get_rpc().await;
                let res = run_rpc_unary(
                    rpc,
                    &metadata,
                    &safe_scope,
                    &self.redactor(),
                    self.endpoint_hint(),
                    |c| {
                        let s = safe_scope.clone();
                        async move { c.cancel_task(request, &s).await }
                    },
                )
                .await;
                self.touch_active();
                res
            }

            async fn watch_task(
                &self,
                request: WatchTaskRequest,
                metadata: BTreeMap<String, String>,
                scope: &CallScope,
            ) -> NgcResult<BoxStream<TaskStatus>> {
                enforce_zero_bearer_passthrough(&metadata)?;
                let safe_scope = build_safe_scope(scope, &metadata);
                let rpc = self.$get_rpc().await;
                let res = run_rpc_stream(
                    rpc,
                    &metadata,
                    &safe_scope,
                    self.redactor_arc(),
                    self.endpoint_hint_opt(),
                    |c| {
                        let s = safe_scope.clone();
                        async move { c.watch_task(request, &s).await }
                    },
                )
                .await;
                self.touch_active();
                res
            }
        }
    };
}

/// Configuration for [`StdioPeerTransport`] (`FED-021`).
#[derive(Debug, Clone)]
pub struct StdioPeerConfig {
    /// Absolute path to allow-listed connector/node binary.
    pub binary_path: PathBuf,
    /// Fixed command-line arguments passed directly without shell interpretation.
    pub args: Vec<String>,
    /// Allow-list + live SHA-256 + OS sandbox launcher (`SEC-061`, `SEC-070`, `SEC-071`).
    pub launcher: SandboxLauncher,
    /// Sandbox profile governing work_dir, scrubbed env, and trust tier fail-closed rules.
    pub sandbox_profile: SandboxProfile,
    /// Optional explicit environment candidates filtered through `sandbox_profile.env_allowlist`.
    pub env_source: BTreeMap<String, String>,
    /// Idle reap timeout for child workers (`FED-021` `stdio_idle_ttl_ms`).
    pub idle_ttl: Duration,
    /// NDJSON-RPC 2.0 frame and deadline bounds.
    pub client_config: StdioClientConfig,
    /// Secret redactor for sanitized error strings (`INV-15`).
    pub redactor: Arc<Redactor>,
    /// Optional endpoint label redacted in error logs.
    pub endpoint_hint: Option<String>,
}

impl StdioPeerConfig {
    /// Builds a strict [`StdioPeerConfig`] with [`SandboxProfile::restricted`] and `300s` idle TTL.
    #[must_use]
    pub fn new(
        binary_path: PathBuf,
        trust_tier: TrustTier,
        work_dir: PathBuf,
        launcher: SandboxLauncher,
    ) -> Self {
        Self {
            binary_path,
            args: Vec::new(),
            launcher,
            sandbox_profile: SandboxProfile::restricted(trust_tier, work_dir),
            env_source: BTreeMap::new(),
            idle_ttl: Duration::from_millis(DEFAULT_STDIO_IDLE_TTL_MS),
            client_config: StdioClientConfig::default(),
            redactor: Arc::new(Redactor::new()),
            endpoint_hint: None,
        }
    }

    /// Sets fixed command-line arguments passed to the child binary.
    #[must_use]
    pub fn with_args(mut self, args: Vec<String>) -> Self {
        self.args = args;
        self
    }

    /// Sets the idle reap timeout (`FED-021` `stdio_idle_ttl_ms`).
    #[must_use]
    pub const fn with_idle_ttl(mut self, idle_ttl: Duration) -> Self {
        self.idle_ttl = idle_ttl;
        self
    }

    /// Sets bounded NDJSON-RPC client limits.
    #[must_use]
    pub const fn with_client_config(mut self, client_config: StdioClientConfig) -> Self {
        self.client_config = client_config;
        self
    }
}

struct StdioSpawner {
    cfg: StdioPeerConfig,
}

impl ChildSpawner for StdioSpawner {
    fn spawn_child(&self) -> NgcResult<RawSpawnedChild> {
        let hint = self.cfg.endpoint_hint.as_deref();
        let scrubbed_source = sanitize_env_source(&self.cfg.env_source);
        let (mut child, _prepared) = self
            .cfg
            .launcher
            .spawn_mcp_stdio(
                &self.cfg.binary_path,
                &self.cfg.args,
                &self.cfg.sandbox_profile,
                &scrubbed_source,
            )
            .map_err(|err| map_sandbox_error(err, &self.cfg.redactor, hint))?;

        let stdout = child.stdout.take().ok_or_else(|| {
            let _ = child.kill();
            let _ = child.wait();
            NgcErrorInfo::new(
                NgcErrorCode::Internal,
                "missing piped stdout from stdio peer",
            )
        })?;
        let stdin = child.stdin.take().ok_or_else(|| {
            let _ = child.kill();
            let _ = child.wait();
            NgcErrorInfo::new(NgcErrorCode::Internal, "missing piped stdin to stdio peer")
        })?;

        Ok(RawSpawnedChild {
            child,
            stdout,
            stdin,
            client_config: self.cfg.client_config,
        })
    }
}

/// Outbound allow-listed, SHA-256 verified, sandboxed `stdio` peer transport (`FED-021`, `FED-027`).
#[derive(Clone)]
pub struct StdioPeerTransport {
    pool: Arc<ProcessSessionPool<StdioSpawner>>,
}

impl std::fmt::Debug for StdioPeerTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StdioPeerTransport")
            .field("idle_ttl", &self.pool.idle_ttl)
            .field("has_live_child", &self.pool.has_live_child())
            .field("spawn_count", &self.pool.spawn_count())
            .finish_non_exhaustive()
    }
}

impl StdioPeerTransport {
    /// Creates a [`StdioPeerTransport`] backed by `config`.
    ///
    /// # Errors
    /// Returns [`PeerConfigError`] if `config.binary_path` is relative or `idle_ttl` is zero.
    pub fn new(config: StdioPeerConfig) -> Result<Self, PeerConfigError> {
        if !config.binary_path.is_absolute() {
            return Err(PeerConfigError::InvalidField {
                field: "binary_path",
                reason: "stdio peer binary_path must be absolute".to_owned(),
            });
        }
        if config.idle_ttl.is_zero() {
            return Err(PeerConfigError::InvalidField {
                field: "idle_ttl",
                reason: "stdio_idle_ttl must be > 0".to_owned(),
            });
        }
        let idle_ttl = config.idle_ttl;
        let redactor = Arc::clone(&config.redactor);
        let hint = config.endpoint_hint.clone();
        let pool = ProcessSessionPool::new(StdioSpawner { cfg: config }, idle_ttl, redactor, hint);
        Ok(Self { pool })
    }

    /// Manually runs an idle TTL reap check cleanly (useful for deterministic testing).
    pub fn reap_if_idle(&self) {
        self.pool.reap_if_idle();
    }

    /// Gracefully closes the child pipe and reaps the worker process without leaving zombies.
    pub fn shutdown(&self) {
        self.pool.shutdown();
    }

    /// Returns `true` if a live worker process is currently attached.
    #[must_use]
    pub fn has_live_child(&self) -> bool {
        self.pool.has_live_child()
    }

    /// Returns the OS PID of the active child process if running.
    #[must_use]
    pub fn child_pid(&self) -> Option<u32> {
        self.pool.child_pid()
    }

    /// Returns total worker spawn count across initial start and idle re-spawns.
    #[must_use]
    pub fn spawn_count(&self) -> u64 {
        self.pool.spawn_count()
    }

    fn touch_active(&self) {
        self.pool.touch_last_used();
    }

    async fn get_rpc(&self) -> NgcResult<StdioRpcClient> {
        self.pool.acquire_rpc_async().await
    }

    fn redactor(&self) -> &Redactor {
        &self.pool.redactor
    }

    fn redactor_arc(&self) -> &Arc<Redactor> {
        &self.pool.redactor
    }

    fn endpoint_hint(&self) -> Option<&str> {
        self.pool.endpoint_hint.as_deref()
    }

    fn endpoint_hint_opt(&self) -> &Option<String> {
        &self.pool.endpoint_hint
    }
}

impl_rpc_peer_transport!(StdioPeerTransport, get_rpc);

/// Fixed-argv `ssh://` peer configuration (`FED-022`, `TM-08`).
#[derive(Debug, Clone)]
pub struct SshPeerConfig {
    /// Validated `ssh://[user@]host[:port][/path]` endpoint URI.
    pub endpoint: EndpointUri,
    /// Fixed remote command/arguments executed over the SSH tunnel (never invoked via shell).
    pub remote_command: Vec<String>,
    /// Optional explicit SSH identity key file (`-i <path>`).
    pub identity_file: Option<PathBuf>,
    /// Optional explicit `known_hosts` file (`-o UserKnownHostsFile=<path>`).
    pub known_hosts_file: Option<PathBuf>,
    /// Optional explicit `ssh` executable path (defaults to `"ssh"`).
    pub ssh_program: PathBuf,
    /// Idle reap TTL for the spawned SSH session (`FED-021`).
    pub idle_ttl: Duration,
    /// Bounded NDJSON-RPC 2.0 frame caps and deadlines.
    pub client_config: StdioClientConfig,
    /// Secret redactor for sanitized errors (`INV-15`).
    pub redactor: Arc<Redactor>,
    /// Optional endpoint hint for error redaction.
    pub endpoint_hint: Option<String>,
}

fn validate_safe_ssh_segment(
    field: &'static str,
    value: &str,
    allow_leading_dash: bool,
) -> Result<(), PeerConfigError> {
    if value.is_empty()
        || value.bytes().any(|b| b < 0x20 || b == 0x7f)
        || value.contains("..")
        || value.chars().any(|c| SHELL_METACHARS.contains(&c))
    {
        return Err(PeerConfigError::InvalidField {
            field,
            reason: "contains forbidden whitespace, traversal, control, or shell metacharacters"
                .to_owned(),
        });
    }
    if !allow_leading_dash && value.starts_with('-') {
        return Err(PeerConfigError::InvalidField {
            field,
            reason: "leading '-' option injection is forbidden (TM-08)".to_owned(),
        });
    }
    Ok(())
}

impl SshPeerConfig {
    /// Parses and validates `endpoint` (`ssh://[user@]host[:port][/remote_bin]`) with strict
    /// shell/option-injection checks (`FED-022`, `TM-08`).
    ///
    /// # Errors
    /// Returns [`PeerConfigError`] if the URI is not `ssh://`, contains `..`/shell characters,
    /// has a leading `-` in user/host/remote command, or lacks a remote executable.
    pub fn from_endpoint(
        endpoint: &str,
        remote_command: Vec<String>,
    ) -> Result<Self, PeerConfigError> {
        let parsed = EndpointUri::parse(endpoint).map_err(|err| PeerConfigError::InvalidField {
            field: "endpoint",
            reason: err.reason.to_owned(),
        })?;
        if parsed.scheme() != EndpointScheme::Ssh {
            return Err(PeerConfigError::InvalidField {
                field: "endpoint",
                reason: "SshPeerTransport requires an ssh:// endpoint".to_owned(),
            });
        }
        let Some(host) = parsed.host() else {
            return Err(PeerConfigError::InvalidField {
                field: "endpoint",
                reason: "ssh:// endpoint requires a host".to_owned(),
            });
        };
        validate_safe_ssh_segment("endpoint.host", host, false)?;
        if host.chars().any(char::is_whitespace) {
            return Err(PeerConfigError::InvalidField {
                field: "endpoint.host",
                reason: "ssh host must not contain whitespace".to_owned(),
            });
        }
        if let Some(user) = parsed.user() {
            validate_safe_ssh_segment("endpoint.user", user, false)?;
            if user.contains('@') || user.chars().any(char::is_whitespace) {
                return Err(PeerConfigError::InvalidField {
                    field: "endpoint.user",
                    reason: "ssh user must not contain '@' or whitespace".to_owned(),
                });
            }
        }

        let effective_cmd = if remote_command.is_empty() {
            match parsed.path() {
                Some(p) if !p.is_empty() => vec![p.to_owned()],
                _ => {
                    return Err(PeerConfigError::InvalidField {
                        field: "remote_command",
                        reason: "ssh:// peer requires remote_command or URI path executable"
                            .to_owned(),
                    });
                }
            }
        } else {
            remote_command
        };

        for (idx, arg) in effective_cmd.iter().enumerate() {
            validate_safe_ssh_segment("remote_command", arg, idx > 0)?;
            if arg.chars().any(char::is_whitespace) {
                return Err(PeerConfigError::InvalidField {
                    field: "remote_command",
                    reason: "remote_command args must be tokenized without whitespace".to_owned(),
                });
            }
        }

        Ok(Self {
            endpoint: parsed,
            remote_command: effective_cmd,
            identity_file: None,
            known_hosts_file: None,
            ssh_program: PathBuf::from("ssh"),
            idle_ttl: Duration::from_millis(DEFAULT_STDIO_IDLE_TTL_MS),
            client_config: StdioClientConfig::default(),
            redactor: Arc::new(Redactor::new()),
            endpoint_hint: Some(endpoint.to_owned()),
        })
    }

    /// Overrides the `ssh` binary path (for example in unit tests with a mock `ssh` script).
    #[must_use]
    pub fn with_ssh_program(mut self, path: PathBuf) -> Self {
        self.ssh_program = path;
        self
    }

    /// Sets an explicit SSH identity key file (`-i <path>`).
    #[must_use]
    pub fn with_identity_file(mut self, path: PathBuf) -> Self {
        self.identity_file = Some(path);
        self
    }

    /// Sets an explicit `UserKnownHostsFile` path.
    #[must_use]
    pub fn with_known_hosts_file(mut self, path: PathBuf) -> Self {
        self.known_hosts_file = Some(path);
        self
    }

    /// Sets the idle reap TTL for the SSH worker process.
    #[must_use]
    pub const fn with_idle_ttl(mut self, idle_ttl: Duration) -> Self {
        self.idle_ttl = idle_ttl;
        self
    }

    /// Builds the strict fixed `argv` list passed directly to `Command::new(ssh_program)` without
    /// any shell (`FED-022`, `TM-08`).
    ///
    /// # Errors
    /// Returns [`NgcErrorInfo`] if target validation or path checking fails.
    pub fn build_ssh_argv(&self) -> NgcResult<Vec<String>> {
        let host = self.endpoint.host().ok_or_else(|| {
            NgcErrorInfo::new(NgcErrorCode::InvalidArgument, "missing ssh target host")
        })?;
        let target = match self.endpoint.user() {
            Some(user) => format!("{user}@{host}"),
            None => host.to_owned(),
        };
        if target.starts_with('-') {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "SSH target must not begin with '-' (option injection rejected)",
            ));
        }
        let port = self.endpoint.port().unwrap_or(22);

        let mut argv = vec![
            "-T".to_owned(),
            "-o".to_owned(),
            "BatchMode=yes".to_owned(),
            "-o".to_owned(),
            "StrictHostKeyChecking=yes".to_owned(),
            "-o".to_owned(),
            "ClearAllForwardings=yes".to_owned(),
            "-p".to_owned(),
            port.to_string(),
        ];

        if let Some(id_path) = &self.identity_file {
            let s = id_path.to_string_lossy();
            if s.starts_with('-') || s.contains('\0') || s.contains('\n') {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    "invalid ssh identity_file path",
                ));
            }
            argv.push("-i".to_owned());
            argv.push(s.into_owned());
        }

        if let Some(kh_path) = &self.known_hosts_file {
            let s = kh_path.to_string_lossy();
            if s.starts_with('-') || s.contains('\0') || s.contains('\n') || s.contains(',') {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    "invalid ssh known_hosts_file path",
                ));
            }
            argv.push("-o".to_owned());
            argv.push(format!("UserKnownHostsFile={s}"));
        }

        argv.push("--".to_owned());
        argv.push(target);
        argv.extend(self.remote_command.iter().cloned());
        Ok(argv)
    }
}

struct SshSpawner {
    cfg: SshPeerConfig,
}

impl ChildSpawner for SshSpawner {
    fn spawn_child(&self) -> NgcResult<RawSpawnedChild> {
        let argv = self.cfg.build_ssh_argv()?;
        let mut cmd = Command::new(&self.cfg.ssh_program);
        cmd.args(&argv)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .env_clear();

        // Preserve minimal non-secret OS execution environment (`PATH`/`HOME`) for `ssh` CLI only.
        for key in ["PATH", "HOME", "TERM", "LANG"] {
            if let Ok(val) = std::env::var(key) {
                cmd.env(key, val);
            }
        }

        let mut child = cmd.spawn().map_err(|err| {
            sanitize_ngc_error(
                NgcErrorInfo::new(
                    NgcErrorCode::Unavailable,
                    format!("failed spawning fixed-argv ssh transport: {err}"),
                ),
                &self.cfg.redactor,
                self.cfg.endpoint_hint.as_deref(),
            )
        })?;

        let stdout = child.stdout.take().ok_or_else(|| {
            let _ = child.kill();
            let _ = child.wait();
            NgcErrorInfo::new(NgcErrorCode::Internal, "missing piped stdout from ssh")
        })?;
        let stdin = child.stdin.take().ok_or_else(|| {
            let _ = child.kill();
            let _ = child.wait();
            NgcErrorInfo::new(NgcErrorCode::Internal, "missing piped stdin to ssh")
        })?;

        Ok(RawSpawnedChild {
            child,
            stdout,
            stdin,
            client_config: self.cfg.client_config,
        })
    }
}

/// Outbound fixed-argv `ssh://` peer transport reusing NDJSON-RPC 2.0 `stdio` framing (`FED-022`, `FED-027`).
#[derive(Clone)]
pub struct SshPeerTransport {
    config: SshPeerConfig,
    pool: Arc<ProcessSessionPool<SshSpawner>>,
}

impl std::fmt::Debug for SshPeerTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SshPeerTransport")
            .field("endpoint", &self.config.endpoint.as_str())
            .field("idle_ttl", &self.pool.idle_ttl)
            .field("has_live_child", &self.pool.has_live_child())
            .finish_non_exhaustive()
    }
}

impl SshPeerTransport {
    /// Creates a fixed-argv [`SshPeerTransport`] from validated [`SshPeerConfig`].
    ///
    /// # Errors
    /// Returns [`PeerConfigError`] if `idle_ttl` is zero or `build_ssh_argv()` rejects options.
    pub fn new(config: SshPeerConfig) -> Result<Self, PeerConfigError> {
        if config.idle_ttl.is_zero() {
            return Err(PeerConfigError::InvalidField {
                field: "idle_ttl",
                reason: "ssh idle_ttl must be > 0".to_owned(),
            });
        }
        config
            .build_ssh_argv()
            .map_err(|err| PeerConfigError::InvalidField {
                field: "endpoint",
                reason: err.message().to_owned(),
            })?;
        let idle_ttl = config.idle_ttl;
        let redactor = Arc::clone(&config.redactor);
        let hint = config.endpoint_hint.clone();
        let pool = ProcessSessionPool::new(
            SshSpawner {
                cfg: config.clone(),
            },
            idle_ttl,
            redactor,
            hint,
        );
        Ok(Self { config, pool })
    }

    /// Returns the exact fixed `argv` slice passed to `Command::new(ssh)` (`FED-022`).
    ///
    /// # Errors
    /// Returns [`NgcErrorInfo`] if endpoint validation fails.
    pub fn fixed_argv(&self) -> NgcResult<Vec<String>> {
        self.config.build_ssh_argv()
    }

    /// Triggers an immediate idle reap pass cleanly without leaving zombies.
    pub fn reap_if_idle(&self) {
        self.pool.reap_if_idle();
    }

    /// Closes the SSH transport and kills/waits any live worker child without zombies.
    pub fn shutdown(&self) {
        self.pool.shutdown();
    }

    /// Returns `true` if the SSH worker process is currently alive.
    #[must_use]
    pub fn has_live_child(&self) -> bool {
        self.pool.has_live_child()
    }

    /// Returns the current SSH worker PID if alive.
    #[must_use]
    pub fn child_pid(&self) -> Option<u32> {
        self.pool.child_pid()
    }

    fn touch_active(&self) {
        self.pool.touch_last_used();
    }

    async fn get_rpc(&self) -> NgcResult<StdioRpcClient> {
        self.pool.acquire_rpc_async().await
    }

    fn redactor(&self) -> &Redactor {
        &self.pool.redactor
    }

    fn redactor_arc(&self) -> &Arc<Redactor> {
        &self.pool.redactor
    }

    fn endpoint_hint(&self) -> Option<&str> {
        self.pool.endpoint_hint.as_deref()
    }

    fn endpoint_hint_opt(&self) -> &Option<String> {
        &self.pool.endpoint_hint
    }
}

impl_rpc_peer_transport!(SshPeerTransport, get_rpc);

/// Resolves `<home>/.gap/run/<app>.sock` inside an explicit `home` directory after validating
/// `app` is a safe single identifier (`FED-020`).
///
/// # Errors
/// Returns [`PeerConfigError`] if `app` contains path separators, `..`, or unsafe characters.
pub fn app_socket_path_in_home(home: &Path, app: &str) -> Result<PathBuf, PeerConfigError> {
    if app.is_empty()
        || app == "."
        || app == ".."
        || !app
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(PeerConfigError::InvalidField {
            field: "app",
            reason: "app socket name must be non-empty [A-Za-z0-9._-] without path traversal"
                .to_owned(),
        });
    }
    Ok(home.join(".gap").join("run").join(format!("{app}.sock")))
}

/// Resolves `~/.gap/run/<app>.sock` using the current process `HOME` (or `USERPROFILE` on Windows).
///
/// # Errors
/// Returns [`PeerConfigError`] if `app` is invalid or `HOME` is unset/empty.
pub fn default_app_socket_path(app: &str) -> Result<PathBuf, PeerConfigError> {
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .filter(|v| !v.is_empty())
        .ok_or_else(|| PeerConfigError::InvalidField {
            field: "HOME",
            reason: "HOME environment variable is required to resolve ~/.gap/run/<app>.sock"
                .to_owned(),
        })?;
    app_socket_path_in_home(Path::new(&home), app)
}

/// Configuration for [`UdsPeerTransport`] (`FED-020`).
#[derive(Debug, Clone)]
pub struct UdsPeerConfig {
    /// Target Unix domain socket path.
    pub socket_path: PathBuf,
    /// NDJSON-RPC 2.0 client limits and line timeouts.
    pub client_config: StdioClientConfig,
    /// Secret redactor for sanitized error messages (`INV-15`).
    pub redactor: Arc<Redactor>,
    /// Optional redacted endpoint hint.
    pub endpoint_hint: Option<String>,
}

impl UdsPeerConfig {
    /// Targets an arbitrary validated UDS socket path.
    #[must_use]
    pub fn new(socket_path: PathBuf) -> Self {
        let hint = Some(format!("unix://{}", socket_path.display()));
        Self {
            socket_path,
            client_config: StdioClientConfig::default(),
            redactor: Arc::new(Redactor::new()),
            endpoint_hint: hint,
        }
    }

    /// Targets `~/.gap/run/<app>.sock` (`FED-020`).
    ///
    /// # Errors
    /// Returns [`PeerConfigError`] if `app` is unsafe or `HOME` is unset.
    pub fn for_app(app: &str) -> Result<Self, PeerConfigError> {
        Ok(Self::new(default_app_socket_path(app)?))
    }

    /// Parses a `unix:///path/to/socket` endpoint URI via [`EndpointUri::parse`].
    ///
    /// # Errors
    /// Returns [`PeerConfigError`] if `endpoint` is not a valid `unix://` URI.
    pub fn from_endpoint(endpoint: &str) -> Result<Self, PeerConfigError> {
        let parsed = EndpointUri::parse(endpoint).map_err(|err| PeerConfigError::InvalidField {
            field: "endpoint",
            reason: err.reason.to_owned(),
        })?;
        if parsed.scheme() != EndpointScheme::Unix {
            return Err(PeerConfigError::InvalidField {
                field: "endpoint",
                reason: "UdsPeerTransport requires a unix:// endpoint".to_owned(),
            });
        }
        let path = parsed.path().ok_or_else(|| PeerConfigError::InvalidField {
            field: "endpoint",
            reason: "unix:// endpoint requires a socket path".to_owned(),
        })?;
        Ok(Self::new(PathBuf::from(path)))
    }
}

/// Outbound `unix://` peer transport connecting to `~/.gap/run/<app>.sock` via
/// [`UdsConnectorClient`] (`FED-020`, `FED-027`).
#[derive(Clone)]
pub struct UdsPeerTransport {
    config: UdsPeerConfig,
    client: Arc<Mutex<Option<UdsConnectorClient>>>,
    closed: Arc<AtomicBool>,
}

impl std::fmt::Debug for UdsPeerTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UdsPeerTransport")
            .field("socket_path", &self.config.socket_path)
            .field("closed", &self.closed.load(Ordering::Acquire))
            .finish_non_exhaustive()
    }
}

impl UdsPeerTransport {
    /// Creates a [`UdsPeerTransport`] targeting `config.socket_path`.
    #[must_use]
    pub fn new(config: UdsPeerConfig) -> Self {
        Self {
            config,
            client: Arc::new(Mutex::new(None)),
            closed: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Closes the cached UDS client session if open.
    pub fn close(&self) {
        self.closed.store(true, Ordering::Release);
        if let Some(c) = self
            .client
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
        {
            c.close();
        }
    }

    fn touch_active(&self) {}

    #[cfg(unix)]
    async fn get_rpc(&self) -> NgcResult<StdioRpcClient> {
        if self.closed.load(Ordering::Acquire) {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::Unavailable,
                "UdsPeerTransport is closed",
            ));
        }

        // Snapshot/check cached client strictly without holding Mutex across `.await` (`INV-02`).
        {
            let mut guard = self.client.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(existing) = guard.as_ref() {
                if !existing.is_closed() {
                    return Ok(existing.rpc_client().clone());
                }
                let _ = guard.take();
            }
        }

        let fresh = UdsConnectorClient::connect_with_config(
            &self.config.socket_path,
            self.config.client_config,
        )
        .await?;

        let chosen = {
            let mut guard = self.client.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(winner) = guard.as_ref()
                && !winner.is_closed()
            {
                fresh.close();
                winner.rpc_client().clone()
            } else {
                let rpc = fresh.rpc_client().clone();
                *guard = Some(fresh);
                rpc
            }
        };
        Ok(chosen)
    }

    #[cfg(not(unix))]
    #[allow(clippy::unused_async)]
    async fn get_rpc(&self) -> NgcResult<StdioRpcClient> {
        Err(NgcErrorInfo::new(
            NgcErrorCode::Unimplemented,
            "Unix domain sockets (unix://) are unavailable on non-Unix hosts",
        ))
    }

    fn redactor(&self) -> &Redactor {
        &self.config.redactor
    }

    fn redactor_arc(&self) -> &Arc<Redactor> {
        &self.config.redactor
    }

    fn endpoint_hint(&self) -> Option<&str> {
        self.config.endpoint_hint.as_deref()
    }

    fn endpoint_hint_opt(&self) -> &Option<String> {
        &self.config.endpoint_hint
    }
}

impl_rpc_peer_transport!(UdsPeerTransport, get_rpc);

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::fs::{self, Permissions};
    use std::os::unix::fs::PermissionsExt as _;

    use futures_util::StreamExt as _;
    use futures_util::stream;
    use gap_ngc_sdk::core::{ServerConfig, ServerCore};
    use gap_ngc_sdk::mock::MockConnector;
    use gap_proto::NGC_WIRE_VERSION;
    use gap_proto::ngc::v1::{
        CallContext, Capabilities, Complete, ConnectorDescription, DescribeResponse, MetaSummary,
        Protocol, QueryResponse, query_response,
    };
    use gap_sec::manifest::ExecAllowList;
    use gap_sec::sandbox::{SandboxBackendOverride, SandboxLauncher};

    use super::*;
    use crate::config::PeerConnectorConfig;
    use crate::connector::PeerConnector;

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

    static PEER_TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

    struct ShortTempDir {
        path: PathBuf,
    }

    impl ShortTempDir {
        fn new(prefix: &str) -> std::io::Result<Self> {
            let seq = PEER_TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!("{prefix}-{}-{seq}", std::process::id()));
            fs::create_dir_all(&path)?;
            Ok(Self { path })
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for ShortTempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn peer_describe_response(node_id: &str, version_label: &str) -> DescribeResponse {
        DescribeResponse {
            not_modified: false,
            description: Some(ConnectorDescription {
                connector_id: node_id.to_owned(),
                connector_version: version_label.to_owned(),
                ngc_version: NGC_WIRE_VERSION.to_owned(),
                protocol: Protocol::Grpc as i32,
                spec_hash: "ab".repeat(32),
                capabilities: Some(Capabilities::default()),
                limits: None,
                schema_sdl: "type Query { ping: String! }".to_owned(),
                operations: vec![gap_proto::ngc::v1::OperationDescriptor {
                    name: "ping".to_owned(),
                    kind: gap_proto::ngc::v1::OpKind::Query as i32,
                    description: "ping".to_owned(),
                    input_schema: None,
                    output_schema: None,
                    side_effect_hint: gap_proto::ngc::v1::SideEffectHint::SeNone as i32,
                    idempotent_hint: true,
                    supports_dry_run: false,
                    compensation_operation: String::new(),
                    examples: Vec::new(),
                    cost_weight: 1,
                    pagination: 0,
                    key_fields: Vec::new(),
                    annotations: HashMap::new(),
                }],
                meta: Some(MetaSummary::default()),
                auth: None,
            }),
        }
    }

    fn sample_call_scope() -> CallScope {
        CallScope::for_test(Instant::now() + Duration::from_secs(5))
    }

    #[cfg(unix)]
    fn write_executable_script(path: &Path, body: &str) -> std::io::Result<()> {
        fs::write(path, body)?;
        fs::set_permissions(path, Permissions::from_mode(0o700))?;
        Ok(())
    }

    #[cfg(unix)]
    fn build_ndjson_worker_script(mode_env_log: Option<&Path>) -> String {
        let log_line = match mode_env_log {
            Some(p) => format!("/usr/bin/env > '{}'\n", p.display()),
            None => String::new(),
        };
        let spec_hash = "ab".repeat(32);
        format!(
            "#!/bin/sh\n\
{log_line}\
while IFS= read -r line; do\n\
  [ -z \"$line\" ] && continue\n\
  case \"$line\" in\n\
    *'\"gap.ngc.cancel\"'*)\n\
      continue\n\
      ;;\n\
  esac\n\
  rid=$(printf '%s\\n' \"$line\" | /usr/bin/sed -n 's/.*\"id\":\\([0-9]*\\).*/\\1/p')\n\
  [ -z \"$rid\" ] && continue\n\
  case \"$line\" in\n\
    *'\"gap.ngc.Describe\"'*)\n\
      printf '{{\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{{\"description\":{{\"connectorId\":\"stdio-peer\",\"connectorVersion\":\"1.0.0\",\"ngcVersion\":\"{NGC_WIRE_VERSION}\",\"protocol\":\"GRPC\",\"specHash\":\"{spec_hash}\",\"schemaSdl\":\"type Query {{ ping: String! }}\",\"operations\":[{{\"name\":\"ping\",\"kind\":\"QUERY\",\"description\":\"ping\",\"sideEffectHint\":\"SE_NONE\",\"idempotentHint\":true,\"costWeight\":1}}]}}}}}}\\n' \"$rid\"\n\
      ;;\n\
    *'\"gap.ngc.Health\"'*)\n\
      printf '{{\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{{\"status\":\"SERVING\",\"version\":\"1.0.0\"}}}}\\n' \"$rid\"\n\
      ;;\n\
    *'\"gap.ngc.Query\"'*)\n\
      printf '{{\"jsonrpc\":\"2.0\",\"method\":\"gap.ngc.item\",\"params\":{{\"id\":%s,\"item\":{{\"complete\":{{\"upstreamCalls\":1}}}}}}}}\\n' \"$rid\"\n\
      printf '{{\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{{\"streamComplete\":true}}}}\\n' \"$rid\"\n\
      ;;\n\
    *)\n\
      printf '{{\"jsonrpc\":\"2.0\",\"id\":%s,\"error\":{{\"code\":-32601,\"message\":\"method not found\"}}}}\\n' \"$rid\"\n\
      ;;\n\
  esac\n\
done\n"
        )
    }

    #[cfg(unix)]
    fn process_exists(pid: u32) -> bool {
        let out = Command::new("ps")
            .args(["-p", &pid.to_string(), "-o", "stat="])
            .output();
        match out {
            Ok(o) if o.status.success() => {
                let st = String::from_utf8_lossy(&o.stdout);
                !st.trim().is_empty()
            }
            _ => false,
        }
    }

    // spec: FED-021, FED-027
    #[cfg(unix)]
    #[tokio::test]
    async fn stdio_peer_transport_enforces_allowlist_sha256_env_scrub_frames_and_idle_reap()
    -> TestResult {
        let tmp = ShortTempDir::new("sp0")?;
        let work_dir = tmp.path().join("work");
        fs::create_dir_all(&work_dir)?;
        let bin_path = work_dir.join("worker.py");
        let env_log = work_dir.join("env.txt");
        write_executable_script(&bin_path, &build_ndjson_worker_script(Some(&env_log)))?;

        // 1. Unlisted binary is rejected fail-closed.
        let unlisted = StdioPeerTransport::new(StdioPeerConfig::new(
            bin_path.clone(),
            TrustTier::T1,
            work_dir.clone(),
            SandboxLauncher::new(ExecAllowList::new()),
        ))?;
        let unlisted_err = match unlisted
            .health(
                HealthRequest::default(),
                BTreeMap::new(),
                &sample_call_scope(),
            )
            .await
        {
            Ok(_) => return Err("unlisted binary must fail closed".into()),
            Err(e) => e,
        };
        assert_eq!(unlisted_err.code, NgcErrorCode::PermissionDenied);

        // 2. Tampered SHA-256 on disk is rejected before spawn.
        let mut list = ExecAllowList::new();
        let _hash = list.register(&bin_path, None)?;
        let mut tampered_cfg = StdioPeerConfig::new(
            bin_path.clone(),
            TrustTier::T1,
            work_dir.clone(),
            SandboxLauncher::new(list.clone()),
        );
        tampered_cfg.sandbox_profile.allow_unsandboxed_t1 = true;
        let tampered_transport = StdioPeerTransport::new(tampered_cfg)?;
        fs::write(&bin_path, "#!/bin/sh\necho pwned\n")?;
        let tamper_err = match tampered_transport
            .health(
                HealthRequest::default(),
                BTreeMap::new(),
                &sample_call_scope(),
            )
            .await
        {
            Ok(_) => return Err("tampered binary hash must fail closed".into()),
            Err(e) => e,
        };
        assert_eq!(tamper_err.code, NgcErrorCode::PermissionDenied);

        // 3. T2 fails closed when OS sandbox backend is unavailable (`SEC-071` / `FED-021`).
        write_executable_script(&bin_path, &build_ndjson_worker_script(Some(&env_log)))?;
        let mut valid_list = ExecAllowList::new();
        let _ = valid_list.register(&bin_path, None)?;
        let launcher_no_sandbox = SandboxLauncher::new(valid_list.clone()).with_backend_override(
            SandboxBackendOverride::ForceUnavailable("sandbox disabled in test".to_owned()),
        );
        let t2_fail_transport = StdioPeerTransport::new(StdioPeerConfig::new(
            bin_path.clone(),
            TrustTier::T2,
            work_dir.clone(),
            launcher_no_sandbox,
        ))?;
        let t2_err = match t2_fail_transport
            .health(
                HealthRequest::default(),
                BTreeMap::new(),
                &sample_call_scope(),
            )
            .await
        {
            Ok(_) => return Err("T2 without sandbox must fail closed".into()),
            Err(e) => e,
        };
        assert_eq!(t2_err.code, NgcErrorCode::PermissionDenied);

        // 4. Valid allow-listed worker executes NDJSON-RPC 2.0, scrubs forbidden env, enforces frame bounds,
        // and reaps cleanly after idle TTL without leaving zombies.
        let mut cfg = StdioPeerConfig::new(
            bin_path.clone(),
            TrustTier::T1,
            work_dir.clone(),
            SandboxLauncher::new(valid_list),
        )
        .with_idle_ttl(Duration::from_millis(500))
        .with_client_config(StdioClientConfig {
            max_request_bytes: 2048,
            max_response_bytes: 64 * 1024,
            ..StdioClientConfig::default()
        });
        cfg.sandbox_profile.allow_unsandboxed_t1 = true;
        cfg.env_source
            .insert("LD_PRELOAD".to_owned(), "/tmp/evil.so".to_owned());
        cfg.env_source
            .insert("AUTHORIZATION".to_owned(), "Bearer top-secret".to_owned());
        cfg.env_source
            .insert("GAP_BEARER_TOKEN".to_owned(), "secret-tok".to_owned());

        let transport = StdioPeerTransport::new(cfg)?;

        // Reject bearer/authorization metadata directly on PeerTransport (`FED-027`).
        let mut bad_meta = BTreeMap::new();
        bad_meta.insert("authorization".to_owned(), "Bearer leak".to_owned());
        let leak_err = match transport
            .health(HealthRequest::default(), bad_meta, &sample_call_scope())
            .await
        {
            Ok(_) => return Err("sensitive metadata must fail closed".into()),
            Err(e) => e,
        };
        assert_eq!(leak_err.code, NgcErrorCode::PermissionDenied);

        let desc = transport
            .describe(
                DescribeRequest::default(),
                BTreeMap::new(),
                &sample_call_scope(),
            )
            .await
            .map_err(|e| format!("{e:?}"))?;
        assert_eq!(
            desc.description.as_ref().map(|d| d.connector_id.as_str()),
            Some("stdio-peer")
        );
        let pid1 = transport.child_pid().ok_or("expected spawned child PID")?;
        assert!(transport.has_live_child());
        assert_eq!(transport.spawn_count(), 1);

        let env_dump = fs::read_to_string(&env_log)?;
        assert!(!env_dump.contains("LD_PRELOAD"));
        assert!(!env_dump.contains("AUTHORIZATION"));
        assert!(!env_dump.contains("GAP_BEARER_TOKEN"));

        // Enforce max_request_bytes cap on oversized request.
        let big_req = QueryRequest {
            operation: "x".repeat(4096),
            ..QueryRequest::default()
        };
        let big_err = match transport
            .query(big_req, BTreeMap::new(), &sample_call_scope())
            .await
        {
            Ok(_) => return Err("oversized request must fail cap check".into()),
            Err(e) => e,
        };
        assert_eq!(big_err.code, NgcErrorCode::InvalidArgument);
        assert_eq!(
            transport.spawn_count(),
            1,
            "unexpected respawn before idle TTL; has_live_child={}",
            transport.has_live_child()
        );

        // Wait past idle_ttl and confirm reaper killed & reaped child without leaving a zombie.
        tokio::time::sleep(Duration::from_millis(650)).await;
        transport.reap_if_idle();
        assert!(!transport.has_live_child());
        assert!(
            !process_exists(pid1),
            "reaped child must not remain as zombie"
        );

        // Subsequent RPC transparently respawns a fresh worker (`spawn_count == 2`).
        let mut q_stream = transport
            .query(
                QueryRequest::default(),
                BTreeMap::new(),
                &sample_call_scope(),
            )
            .await
            .map_err(|e| format!("{e:?}"))?;
        let first_item = q_stream.next().await;
        assert!(matches!(first_item, Some(Ok(_))));
        assert_eq!(transport.spawn_count(), 2);

        transport.shutdown();
        assert!(!transport.has_live_child());
        Ok(())
    }

    // spec: FED-022
    #[test]
    fn ssh_peer_config_enforces_fixed_argv_and_rejects_shell_and_option_injection() -> TestResult {
        // Reject shell injection, option injection, traversal, and user:pass@ secrets.
        for bad_uri in [
            "ssh://host.example;rm -rf /",
            "ssh://-oProxyCommand=evil/bin/gap",
            "ssh://-baduser@host.example/bin/gap",
            "ssh://user:pass@host.example/bin/gap",
            "ssh://host.example/../etc/passwd",
            "https://host.example/bin/gap",
        ] {
            assert!(
                SshPeerConfig::from_endpoint(bad_uri, vec!["gap-ngc".to_owned()]).is_err(),
                "URI `{bad_uri}` must be rejected"
            );
        }

        // Reject shell metacharacters or leading `-` on remote binary.
        assert!(
            SshPeerConfig::from_endpoint("ssh://ops@peer.internal:2222", vec!["gap;id".to_owned()])
                .is_err()
        );
        assert!(
            SshPeerConfig::from_endpoint(
                "ssh://ops@peer.internal:2222",
                vec!["-oProxyCommand=id".to_owned()]
            )
            .is_err()
        );

        let cfg = SshPeerConfig::from_endpoint(
            "ssh://ops@peer.internal:2222/usr/local/bin/gap-connector",
            Vec::new(),
        )?;
        let argv = cfg.build_ssh_argv().map_err(|e| format!("{e:?}"))?;
        assert_eq!(
            argv,
            vec![
                "-T",
                "-o",
                "BatchMode=yes",
                "-o",
                "StrictHostKeyChecking=yes",
                "-o",
                "ClearAllForwardings=yes",
                "-p",
                "2222",
                "--",
                "ops@peer.internal",
                "/usr/local/bin/gap-connector",
            ]
        );
        Ok(())
    }

    // spec: FED-022, FED-027
    #[cfg(unix)]
    #[tokio::test]
    async fn ssh_peer_transport_spawns_fixed_argv_and_serves_ndjson_without_shell() -> TestResult {
        let tmp = ShortTempDir::new("ss0")?;
        let mock_ssh = tmp.path().join("mock-ssh");
        let argv_log = tmp.path().join("argv.txt");
        let worker_sh = tmp.path().join("remote-worker.sh");
        write_executable_script(&worker_sh, &build_ndjson_worker_script(None))?;

        let wrapper = format!(
            "#!/bin/sh\n\
for a in \"$@\"; do\n\
  printf '%s\\n' \"$a\"\n\
done > '{}'\n\
exec '{}'\n",
            argv_log.display(),
            worker_sh.display()
        );
        write_executable_script(&mock_ssh, &wrapper)?;

        let cfg = SshPeerConfig::from_endpoint(
            "ssh://alice@10.20.30.40:2202",
            vec!["/opt/gap/bin/connector".to_owned()],
        )?
        .with_ssh_program(mock_ssh)
        .with_idle_ttl(Duration::from_millis(120));

        let transport = SshPeerTransport::new(cfg)?;
        let h = transport
            .health(
                HealthRequest::default(),
                BTreeMap::new(),
                &sample_call_scope(),
            )
            .await
            .map_err(|e| format!("{e:?}"))?;
        assert_ne!(h.status, 0);

        let recorded_argv: Vec<String> = fs::read_to_string(&argv_log)?
            .lines()
            .map(str::to_owned)
            .collect();
        assert_eq!(
            recorded_argv,
            vec![
                "-T",
                "-o",
                "BatchMode=yes",
                "-o",
                "StrictHostKeyChecking=yes",
                "-o",
                "ClearAllForwardings=yes",
                "-p",
                "2202",
                "--",
                "alice@10.20.30.40",
                "/opt/gap/bin/connector",
            ]
        );

        let mut q = transport
            .query(
                QueryRequest::default(),
                BTreeMap::new(),
                &sample_call_scope(),
            )
            .await
            .map_err(|e| format!("{e:?}"))?;
        assert!(matches!(q.next().await, Some(Ok(_))));

        transport.shutdown();
        assert!(!transport.has_live_child());
        Ok(())
    }

    // spec: FED-020, FED-027, INV-08, INV-20
    #[cfg(unix)]
    #[tokio::test]
    async fn uds_peer_transport_connects_home_run_sock_and_enforces_hops_and_zero_bearer_passthrough()
    -> TestResult {
        use gap_ngc_sdk::connector::Connector as _;
        use gap_ngc_sdk::uds::{
            CancellationToken, UdsServeOptions, bind_secure_uds, serve_uds_with_listener,
            socket_owner_uid,
        };

        let tmp = ShortTempDir::new("up0")?;
        let sock_path = app_socket_path_in_home(tmp.path(), "peer-a")?;
        assert!(sock_path.ends_with(".gap/run/peer-a.sock"));
        assert!(app_socket_path_in_home(tmp.path(), "../evil").is_err());

        // Start a real UDS NGC server backing PeerConnector<UdsPeerTransport>.
        let expected_desc = peer_describe_response("peer-a", "1.0.0");
        let mock = MockConnector::new()
            .on_describe(move |_req, scope| {
                // Zero bearer passthrough (`FED-027`): authorization metadata never arrives on UDS peer.
                assert!(!scope.metadata.contains_key("authorization"));
                assert!(!scope.metadata.contains_key("x-api-key"));
                Ok(expected_desc.clone())
            })
            .on_query(|_req, scope| {
                assert!(!scope.metadata.contains_key("authorization"));
                assert!(!scope.metadata.contains_key("x-api-key"));
                Ok(Box::pin(stream::iter([Ok(QueryResponse {
                    chunk: Some(query_response::Chunk::Complete(Complete {
                        upstream_calls: 1,
                        ..Complete::default()
                    })),
                })])))
            });
        let core = Arc::new(ServerCore::new(mock, ServerConfig::default()));
        let listener = bind_secure_uds(&sock_path)?;
        let owner_uid = socket_owner_uid(&sock_path)?;
        let shutdown = CancellationToken::new();
        let srv = tokio::spawn({
            let shutdown = shutdown.clone();
            let core = Arc::clone(&core);
            async move {
                serve_uds_with_listener(
                    listener,
                    owner_uid,
                    core,
                    UdsServeOptions::default(),
                    shutdown,
                )
                .await
            }
        });

        let uds_cfg = UdsPeerConfig::from_endpoint(&format!("unix://{}", sock_path.display()))?;
        let transport = UdsPeerTransport::new(uds_cfg);

        // Configure PeerConnector wrapping UdsPeerTransport: verify default T2 trust, hop limit (`INV-20`),
        // loop rejection (`INV-20`), and zero bearer passthrough (`FED-027`).
        let mut peer_cfg = PeerConnectorConfig::new(
            "peer-a",
            "local-node",
            format!("unix://{}", sock_path.display()),
        );
        peer_cfg.max_hops = 3;
        peer_cfg.validate()?;
        assert_eq!(peer_cfg.trust_tier, TrustTier::T2);

        let connector = PeerConnector::new(peer_cfg, transport)?;

        let mut scope = sample_call_scope();
        scope.tenant_id = "default".to_owned();
        scope
            .metadata
            .insert("authorization".to_owned(), "Bearer host-secret".to_owned());
        scope
            .metadata
            .insert("x-api-key".to_owned(), "api-secret".to_owned());

        let desc = connector
            .describe(DescribeRequest::default(), scope.clone())
            .await
            .map_err(|e| format!("{e:?}"))?;
        assert_eq!(
            desc.description.as_ref().map(|d| d.connector_id.as_str()),
            Some("peer-a")
        );

        let mut q_stream = connector
            .query(
                QueryRequest {
                    operation: "ping".to_owned(),
                    ctx: Some(CallContext {
                        hop_count: 1,
                        trace_path: vec!["upstream-gw".to_owned()],
                        ..CallContext::default()
                    }),
                    ..QueryRequest::default()
                },
                scope.clone(),
            )
            .await
            .map_err(|e| format!("{e:?}"))?;
        assert!(matches!(q_stream.next().await, Some(Ok(_))));

        // `INV-20`: Hop count >= max_hops fails closed with GAP_HOP_LIMIT.
        let hop_err = match connector
            .query(
                QueryRequest {
                    operation: "ping".to_owned(),
                    ctx: Some(CallContext {
                        hop_count: 3,
                        trace_path: vec!["a".to_owned(), "b".to_owned(), "c".to_owned()],
                        ..CallContext::default()
                    }),
                    ..QueryRequest::default()
                },
                scope.clone(),
            )
            .await
        {
            Ok(_) => return Err("expected hop limit exceeded to fail".into()),
            Err(e) => e,
        };
        assert_eq!(hop_err.code, NgcErrorCode::FailedPrecondition);
        assert_eq!(
            hop_err
                .details
                .as_ref()
                .and_then(|d| d.get("gap_code"))
                .and_then(serde_json::Value::as_str),
            Some("GAP_HOP_LIMIT")
        );

        // `INV-20`: Trace path containing local-node fails closed with GAP_LOOP_DETECTED.
        let loop_err = match connector
            .query(
                QueryRequest {
                    operation: "ping".to_owned(),
                    ctx: Some(CallContext {
                        hop_count: 1,
                        trace_path: vec!["local-node".to_owned()],
                        ..CallContext::default()
                    }),
                    ..QueryRequest::default()
                },
                scope,
            )
            .await
        {
            Ok(_) => return Err("expected loop detection to fail".into()),
            Err(e) => e,
        };
        assert_eq!(loop_err.code, NgcErrorCode::FailedPrecondition);
        assert_eq!(
            loop_err
                .details
                .as_ref()
                .and_then(|d| d.get("gap_code"))
                .and_then(serde_json::Value::as_str),
            Some("GAP_LOOP_DETECTED")
        );

        shutdown.cancel();
        srv.await??;
        Ok(())
    }

    // spec: FED-008, FED-022, FED-027
    #[cfg(unix)]
    #[tokio::test]
    async fn m20_exchanged_auth_header_distinguished_and_ssh_stderr_does_not_deadlock() -> TestResult
    {
        // 1. Matching exchanged auth header is allowed; mismatched or unmarked header is rejected.
        let mut meta = BTreeMap::new();
        meta.insert(
            "authorization".to_owned(),
            "Bearer exchanged-123".to_owned(),
        );
        assert!(enforce_zero_bearer_passthrough(&meta).is_err());

        with_exchanged_auth_header(Some("Bearer exchanged-123".to_owned()), async {
            assert!(enforce_zero_bearer_passthrough(&meta).is_ok());
            let mut wrong = BTreeMap::new();
            wrong.insert("authorization".to_owned(), "Bearer caller-456".to_owned());
            assert!(enforce_zero_bearer_passthrough(&wrong).is_err());
        })
        .await;

        let mut safe_meta = meta.clone();
        safe_meta.insert("x-trace-tag".to_owned(), "ok".to_owned());
        let scoped = build_safe_scope(&sample_call_scope(), &safe_meta);
        assert!(!scoped.metadata.contains_key("authorization"));
        assert_eq!(
            scoped.metadata.get("x-trace-tag").map(String::as_str),
            Some("ok")
        );

        // 2. Mock SSH writing >128 KiB to stderr must not deadlock because stderr is suppressed.
        let tmp = ShortTempDir::new("ss1")?;
        let mock_ssh = tmp.path().join("noisy-ssh");
        let worker_sh = tmp.path().join("worker.sh");
        write_executable_script(&worker_sh, &build_ndjson_worker_script(None))?;
        let noisy_script = format!(
            "#!/bin/sh\n\
i=0\n\
while [ \"$i\" -lt 2048 ]; do\n\
  printf '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789\\n' >&2\n\
  i=$((i + 1))\n\
done\n\
exec '{}'\n",
            worker_sh.display()
        );
        write_executable_script(&mock_ssh, &noisy_script)?;
        let cfg = SshPeerConfig::from_endpoint(
            "ssh://alice@10.20.30.40:22",
            vec!["/opt/gap/bin/connector".to_owned()],
        )?
        .with_ssh_program(mock_ssh)
        .with_idle_ttl(Duration::from_secs(2));
        let transport = SshPeerTransport::new(cfg)?;
        let health = transport
            .health(
                HealthRequest::default(),
                BTreeMap::new(),
                &sample_call_scope(),
            )
            .await
            .map_err(|e| format!("{e:?}"))?;
        assert_ne!(health.status, 0);
        transport.shutdown();
        Ok(())
    }
}
