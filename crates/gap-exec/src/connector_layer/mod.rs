//! ConnectorLayer v1 (`NGC-020`, `NGC-025`, `NGC-071`, `RTE-073`..`RTE-093`, `INV-02`, `INV-12`, `INV-15`):
//! object-safe [`BranchClient`], [`InProcess`] adapter, and lock-free [`ConnectorRegistry`] with
//! P2C replica choice, circuit-breaker admission, retries with jittered backoff, health polling,
//! per-branch metrics, and non-queueing per-replica bulkheads.
//!
//! # Call accounting rule
//!
//! Every completed call is recorded **exactly once** against its telemetry slot.
//! A call is *complete* when its stream returns `Poll::Ready(None)` (success) or a stream `Err`
//! item (failure). A call *dropped* by the caller — via cancel token, deadline expiry, or future
//! drop — is **not** an outcome and produces **no** record; probe permits released this way do not
//! count as either success or failure, so a cancel storm cannot stall a half-open episode.
//!
//! # Why retries never replay delivered rows
//!
//! A retry wraps the entire `BranchClient::query` call: it is started from scratch against
//! a **different** replica (the failed one is excluded). Rows already delivered to the caller by
//! a previous attempt's stream are already in the caller's buffer; the retry opens a fresh stream
//! and the caller reads new rows from that. Mutations are **never** retried — only `Query` is
//! idempotent.

use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::task::{Context, Poll};
use std::time::Instant;

use futures_util::Stream;
use gap_balance::breaker::Admission;
use gap_balance::slot::{Outcome, TelemetrySlot};
use gap_balance::time::Now;
use gap_balance::{Candidate, InFlightGuard, ProbePermit, XorShift64, select_excluding};
use gap_core::clock::{Clock, SystemClock};
use gap_core::error::{ErrorCode, GapError, GapResult, NgcErrorCode, NgcErrorInfo};
use gap_core::ids::BranchUid;
use gap_core::snapshot::{BranchDescriptor, BranchLimits, Snapshot};
use gap_ngc_sdk::connector::{BoxStream, CallScope, Connector, NgcResult};
use gap_ngc_sdk::core::{ServerConfig, ServerCore};
use gap_ngc_sdk::grpc::GrpcClient;
use gap_proto::ngc::v1::{
    Event, HealthRequest, HealthResponse, MutateRequest, MutateResponse, QueryRequest,
    QueryResponse, ServingStatus, SubscribeRequest,
};
use tokio::sync::OwnedSemaphorePermit;
use tokio::time::{Instant as TokioInstant, Sleep, sleep, sleep_until};
use tokio_util::sync::{CancellationToken, WaitForCancellationFutureOwned};

pub mod health;
pub mod replica;
pub mod resilience;
pub mod stats;

pub use health::HealthPollers;
pub use replica::{Replica, ReplicaSpec};
pub use resilience::ResilienceConfig;
pub use stats::{AtomicCounters, BranchStats, ReplicaStats};

use resilience::{classify_error_code, is_retryable, jittered_backoff};

// ─── Streams ─────────────────────────────────────────────────────────────────

/// Stream wrapper enforcing `CallScope::cancel` and `CallScope::deadline` on a streamed RPC.
struct ScopedStream<T> {
    inner: Option<BoxStream<T>>,
    cancel_fut: Pin<Box<WaitForCancellationFutureOwned>>,
    sleep: Pin<Box<Sleep>>,
}

impl<T> ScopedStream<T> {
    fn new(inner: BoxStream<T>, cancel: CancellationToken, deadline: TokioInstant) -> Self {
        Self {
            inner: Some(inner),
            cancel_fut: Box::pin(cancel.cancelled_owned()),
            sleep: Box::pin(sleep_until(deadline)),
        }
    }

    fn terminate(&mut self) {
        self.inner = None;
    }
}

impl<T: 'static> Stream for ScopedStream<T> {
    type Item = NgcResult<T>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        if this.inner.is_none() {
            return Poll::Ready(None);
        }
        if this.cancel_fut.as_mut().poll(cx).is_ready() {
            this.terminate();
            return Poll::Ready(Some(Err(NgcErrorInfo::new(
                NgcErrorCode::Cancelled,
                "call cancelled",
            ))));
        }
        if this.sleep.as_mut().poll(cx).is_ready() {
            this.terminate();
            return Poll::Ready(Some(Err(NgcErrorInfo::new(
                NgcErrorCode::DeadlineExceeded,
                "call deadline exceeded",
            ))));
        }
        let Some(ref mut stream) = this.inner else {
            return Poll::Ready(None);
        };
        match stream.as_mut().poll_next(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => {
                this.inner = None;
                Poll::Ready(None)
            }
            Poll::Ready(Some(Err(err))) => {
                this.inner = None;
                Poll::Ready(Some(Err(err)))
            }
            Poll::Ready(Some(Ok(item))) => Poll::Ready(Some(Ok(item))),
        }
    }
}

/// Stream wrapper that records a telemetry outcome exactly once at the first terminal event.
/// Dropped-without-completion = no record + probe permit released without outcome.
struct AccountedStream<T> {
    inner: Option<BoxStream<T>>,
    slot: Arc<TelemetrySlot>,
    counters: Arc<AtomicCounters>,
    probe_permit: Option<ProbePermit>,
    _in_flight: Option<InFlightGuard>,
    start: Instant,
    epoch: Instant,
    clock: Arc<dyn Clock>,
    recorded: bool,
}

impl<T> AccountedStream<T> {
    fn elapsed_now(&self) -> Now {
        let wall = self.clock.now_instant();
        let elapsed = wall.saturating_duration_since(self.epoch);
        let ms = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX);
        Now::from_ms(ms)
    }

    fn record(&mut self, outcome: Outcome) {
        if self.recorded {
            return;
        }
        self.recorded = true;
        let latency = self
            .clock
            .now_instant()
            .saturating_duration_since(self.start);
        let now = self.elapsed_now();
        if let Some(permit) = self.probe_permit.take() {
            permit.record(outcome, latency, now);
        } else {
            self.slot.record(outcome, latency, now);
        }
        match outcome {
            Outcome::Ok => {
                self.counters.calls_ok.fetch_add(1, Ordering::Relaxed);
            }
            Outcome::Failure => {
                self.counters.calls_failed.fetch_add(1, Ordering::Relaxed);
            }
            Outcome::ClientError => {
                self.counters
                    .calls_client_error
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

impl<T: 'static> Stream for AccountedStream<T> {
    type Item = NgcResult<T>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        let Some(ref mut stream) = this.inner else {
            return Poll::Ready(None);
        };
        match stream.as_mut().poll_next(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => {
                this.inner = None;
                this._in_flight = None;
                this.record(Outcome::Ok);
                Poll::Ready(None)
            }
            Poll::Ready(Some(Err(err))) => {
                let outcome = classify_error_code(err.code);
                this.inner = None;
                this._in_flight = None;
                this.record(outcome);
                Poll::Ready(Some(Err(err)))
            }
            Poll::Ready(Some(Ok(item))) => Poll::Ready(Some(Ok(item))),
        }
    }
}

// ─── BranchClient ────────────────────────────────────────────────────────────

/// Object-safe NGC branch client trait (`NGC-020`, `NGC-025`).
pub trait BranchClient: Send + Sync + 'static {
    /// Opens a streaming `Query` RPC against this branch under `scope`.
    fn query(
        &self,
        request: QueryRequest,
        scope: CallScope,
    ) -> Pin<Box<dyn Future<Output = NgcResult<BoxStream<QueryResponse>>> + Send + '_>>;

    /// Executes a unary `Mutate` RPC against this branch under `scope` (`NGC-030`).
    ///
    /// Default returns `UNIMPLEMENTED` so existing `Query`-only mocks remain compatible.
    fn mutate(
        &self,
        _request: MutateRequest,
        _scope: CallScope,
    ) -> Pin<Box<dyn Future<Output = NgcResult<MutateResponse>> + Send + '_>> {
        Box::pin(async {
            Err(NgcErrorInfo::new(
                NgcErrorCode::Unimplemented,
                "branch client does not implement Mutate",
            ))
        })
    }

    /// Opens a streaming `Subscribe` RPC against this branch under `scope` (`GQLX-009`).
    ///
    /// Default returns `UNIMPLEMENTED` so `Query`-only mocks remain compatible.
    fn subscribe(
        &self,
        _request: SubscribeRequest,
        _scope: CallScope,
    ) -> Pin<Box<dyn Future<Output = NgcResult<BoxStream<Event>>> + Send + '_>> {
        Box::pin(async {
            Err(NgcErrorInfo::new(
                NgcErrorCode::Unimplemented,
                "branch client does not implement Subscribe",
            ))
        })
    }

    /// Reports the branch's health status.
    /// Default returns `Serving` so existing clients keep working without change.
    fn health(
        &self,
        _request: HealthRequest,
    ) -> Pin<Box<dyn Future<Output = NgcResult<HealthResponse>> + Send + '_>> {
        Box::pin(async {
            Ok(HealthResponse {
                status: ServingStatus::Serving as i32,
                version: String::new(),
                details: None,
            })
        })
    }
}

impl BranchClient for GrpcClient {
    fn query(
        &self,
        request: QueryRequest,
        scope: CallScope,
    ) -> Pin<Box<dyn Future<Output = NgcResult<BoxStream<QueryResponse>>> + Send + '_>> {
        Box::pin(async move {
            if scope.cancel.is_cancelled() {
                return Err(NgcErrorInfo::new(NgcErrorCode::Cancelled, "call cancelled"));
            }
            if TokioInstant::now() >= scope.deadline {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::DeadlineExceeded,
                    "call deadline exceeded",
                ));
            }
            let cancel = scope.cancel.clone();
            let deadline = scope.deadline;
            let metadata = scope.metadata;
            let (stream, resp_meta) = tokio::select! {
                biased;
                () = cancel.cancelled() => {
                    return Err(NgcErrorInfo::new(NgcErrorCode::Cancelled, "call cancelled"));
                }
                () = sleep_until(deadline) => {
                    return Err(NgcErrorInfo::new(NgcErrorCode::DeadlineExceeded, "call deadline exceeded"));
                }
                res = self.query_with_metadata_and_response_metadata(request, &metadata) => res?,
            };
            if let Some(raw) = resp_meta.get(gap_ngc_sdk::peer::HDR_PEER_RECEIPT) {
                gap_ngc_sdk::peer::record_collected_peer_receipt_json(raw);
            }
            Ok(Box::pin(ScopedStream::new(stream, cancel, deadline)) as BoxStream<_>)
        })
    }

    fn subscribe(
        &self,
        request: SubscribeRequest,
        scope: CallScope,
    ) -> Pin<Box<dyn Future<Output = NgcResult<BoxStream<Event>>> + Send + '_>> {
        Box::pin(async move {
            if scope.cancel.is_cancelled() {
                return Err(NgcErrorInfo::new(NgcErrorCode::Cancelled, "call cancelled"));
            }
            if TokioInstant::now() >= scope.deadline {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::DeadlineExceeded,
                    "call deadline exceeded",
                ));
            }
            let cancel = scope.cancel.clone();
            let deadline = scope.deadline;
            let metadata = scope.metadata;
            let stream = tokio::select! {
                biased;
                () = cancel.cancelled() => {
                    return Err(NgcErrorInfo::new(NgcErrorCode::Cancelled, "call cancelled"));
                }
                () = sleep_until(deadline) => {
                    return Err(NgcErrorInfo::new(NgcErrorCode::DeadlineExceeded, "call deadline exceeded"));
                }
                res = self.subscribe_with_metadata(request, &metadata) => res?,
            };
            Ok(Box::pin(ScopedStream::new(stream, cancel, deadline)) as BoxStream<_>)
        })
    }

    fn health(
        &self,
        request: HealthRequest,
    ) -> Pin<Box<dyn Future<Output = NgcResult<HealthResponse>> + Send + '_>> {
        Box::pin(async move { self.health(request).await })
    }

    fn mutate(
        &self,
        request: MutateRequest,
        scope: CallScope,
    ) -> Pin<Box<dyn Future<Output = NgcResult<MutateResponse>> + Send + '_>> {
        Box::pin(async move {
            if scope.cancel.is_cancelled() {
                return Err(NgcErrorInfo::new(NgcErrorCode::Cancelled, "call cancelled"));
            }
            if TokioInstant::now() >= scope.deadline {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::DeadlineExceeded,
                    "call deadline exceeded",
                ));
            }
            let cancel = scope.cancel.clone();
            let deadline = scope.deadline;
            let metadata = scope.metadata;
            let (resp, resp_meta) = tokio::select! {
                biased;
                () = cancel.cancelled() => {
                    return Err(NgcErrorInfo::new(NgcErrorCode::Cancelled, "call cancelled"));
                }
                () = sleep_until(deadline) => {
                    return Err(NgcErrorInfo::new(NgcErrorCode::DeadlineExceeded, "call deadline exceeded"));
                }
                res = self.mutate_with_metadata_and_response_metadata(request, &metadata) => res?,
            };
            if let Some(raw) = resp_meta.get(gap_ngc_sdk::peer::HDR_PEER_RECEIPT) {
                gap_ngc_sdk::peer::record_collected_peer_receipt_json(raw);
            }
            Ok(resp)
        })
    }
}

/// In-process [`BranchClient`] adapter for socket-free unit and integration tests.
pub struct InProcess<C> {
    core: Arc<ServerCore<C>>,
}

impl<C> Clone for InProcess<C> {
    fn clone(&self) -> Self {
        Self {
            core: Arc::clone(&self.core),
        }
    }
}

impl<C> fmt::Debug for InProcess<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InProcess").finish_non_exhaustive()
    }
}

impl<C: Connector> InProcess<C> {
    /// Wraps an existing [`Arc<ServerCore<C>>`].
    #[must_use]
    pub const fn new(core: Arc<ServerCore<C>>) -> Self {
        Self { core }
    }

    /// Wraps `connector` in a fresh [`ServerCore`] with `config`.
    #[must_use]
    pub fn from_connector(connector: C, config: ServerConfig) -> Self {
        Self {
            core: Arc::new(ServerCore::new(connector, config)),
        }
    }

    /// Borrows the underlying [`ServerCore`].
    #[must_use]
    pub const fn core(&self) -> &Arc<ServerCore<C>> {
        &self.core
    }
}

impl<C: Connector> BranchClient for InProcess<C> {
    fn query(
        &self,
        request: QueryRequest,
        scope: CallScope,
    ) -> Pin<Box<dyn Future<Output = NgcResult<BoxStream<QueryResponse>>> + Send + '_>> {
        Box::pin(async move {
            if scope.cancel.is_cancelled() {
                return Err(NgcErrorInfo::new(NgcErrorCode::Cancelled, "call cancelled"));
            }
            if TokioInstant::now() >= scope.deadline {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::DeadlineExceeded,
                    "call deadline exceeded",
                ));
            }
            let cancel = scope.cancel.clone();
            let deadline = scope.deadline;
            let metadata = scope.metadata;
            let core_stream = tokio::select! {
                biased;
                () = cancel.cancelled() => {
                    return Err(NgcErrorInfo::new(NgcErrorCode::Cancelled, "call cancelled"));
                }
                () = sleep_until(deadline) => {
                    return Err(NgcErrorInfo::new(NgcErrorCode::DeadlineExceeded, "call deadline exceeded"));
                }
                res = self.core.query(request, metadata, cancel.clone()) => res?,
            };
            let boxed: BoxStream<QueryResponse> = Box::pin(core_stream);
            Ok(Box::pin(ScopedStream::new(boxed, cancel, deadline)) as BoxStream<_>)
        })
    }

    fn subscribe(
        &self,
        request: SubscribeRequest,
        scope: CallScope,
    ) -> Pin<Box<dyn Future<Output = NgcResult<BoxStream<Event>>> + Send + '_>> {
        Box::pin(async move {
            if scope.cancel.is_cancelled() {
                return Err(NgcErrorInfo::new(NgcErrorCode::Cancelled, "call cancelled"));
            }
            if TokioInstant::now() >= scope.deadline {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::DeadlineExceeded,
                    "call deadline exceeded",
                ));
            }
            let cancel = scope.cancel.clone();
            let deadline = scope.deadline;
            let metadata = scope.metadata;
            let core_stream = tokio::select! {
                biased;
                () = cancel.cancelled() => {
                    return Err(NgcErrorInfo::new(NgcErrorCode::Cancelled, "call cancelled"));
                }
                () = sleep_until(deadline) => {
                    return Err(NgcErrorInfo::new(NgcErrorCode::DeadlineExceeded, "call deadline exceeded"));
                }
                res = self.core.subscribe(request, metadata, cancel.clone()) => res?,
            };
            let boxed: BoxStream<Event> = Box::pin(core_stream);
            Ok(Box::pin(ScopedStream::new(boxed, cancel, deadline)) as BoxStream<_>)
        })
    }

    fn health(
        &self,
        request: HealthRequest,
    ) -> Pin<Box<dyn Future<Output = NgcResult<HealthResponse>> + Send + '_>> {
        Box::pin(async move {
            self.core
                .health(request, BTreeMap::new(), CancellationToken::new())
                .await
        })
    }

    fn mutate(
        &self,
        request: MutateRequest,
        scope: CallScope,
    ) -> Pin<Box<dyn Future<Output = NgcResult<MutateResponse>> + Send + '_>> {
        Box::pin(async move {
            if scope.cancel.is_cancelled() {
                return Err(NgcErrorInfo::new(NgcErrorCode::Cancelled, "call cancelled"));
            }
            if TokioInstant::now() >= scope.deadline {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::DeadlineExceeded,
                    "call deadline exceeded",
                ));
            }
            let cancel = scope.cancel.clone();
            let deadline = scope.deadline;
            let metadata = scope.metadata;
            tokio::select! {
                biased;
                () = cancel.cancelled() => {
                    Err(NgcErrorInfo::new(NgcErrorCode::Cancelled, "call cancelled"))
                }
                () = sleep_until(deadline) => {
                    Err(NgcErrorInfo::new(NgcErrorCode::DeadlineExceeded, "call deadline exceeded"))
                }
                res = self.core.mutate(request, metadata, cancel.clone()) => res,
            }
        })
    }
}

// ─── RegisteredBranch ────────────────────────────────────────────────────────

struct ReplicaEntry {
    replica: Replica,
    counters: Arc<AtomicCounters>,
}

/// Immutable per-branch client entry inside [`ConnectorRegistry`] (`INV-02`, `NGC-071`).
#[derive(Clone)]
pub struct RegisteredBranch {
    replicas: Vec<Arc<ReplicaEntry>>,
}

impl fmt::Debug for RegisteredBranch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegisteredBranch")
            .field("replica_count", &self.replicas.len())
            .field("max_in_flight", &self.replicas[0].replica.max_in_flight)
            .field(
                "available_permits",
                &self.replicas[0].replica.bulkhead.available_permits(),
            )
            .finish()
    }
}

impl RegisteredBranch {
    fn new_single(replica: Replica) -> Self {
        Self {
            replicas: vec![Arc::new(ReplicaEntry {
                replica,
                counters: Arc::new(AtomicCounters::default()),
            })],
        }
    }

    fn new_multi(replicas: Vec<Replica>) -> Self {
        Self {
            replicas: replicas
                .into_iter()
                .map(|r| {
                    Arc::new(ReplicaEntry {
                        replica: r,
                        counters: Arc::new(AtomicCounters::default()),
                    })
                })
                .collect(),
        }
    }

    /// V0-compatible: client for the first replica.
    #[must_use]
    pub fn client(&self) -> &Arc<dyn BranchClient> {
        &self.replicas[0].replica.client
    }

    /// V0-compatible: `max_in_flight` for the first replica.
    #[must_use]
    pub fn max_in_flight(&self) -> u32 {
        self.replicas[0].replica.max_in_flight
    }

    /// V0-compatible: available permits for the first replica.
    #[must_use]
    pub fn available_permits(&self) -> usize {
        self.replicas[0].replica.bulkhead.available_permits()
    }

    /// Sensitive values across all replicas.
    pub fn sensitive_values(&self) -> Vec<&str> {
        let mut out = Vec::new();
        for entry in &self.replicas {
            out.extend(entry.replica.sensitive_values());
        }
        out
    }
}

// ─── BranchQueryError ────────────────────────────────────────────────────────

/// Failure when opening a branch query through [`ConnectorRegistry::open_query`].
#[derive(Debug)]
pub enum BranchQueryError {
    /// Registry lookup, breaker rejection, or bulkhead saturation.
    Registry(GapError),
    /// Connector-returned `NgcErrorInfo`.
    Connector(NgcErrorInfo),
}

// ─── ConnectorRegistryBuilder ────────────────────────────────────────────────

/// Builder for an immutable [`ConnectorRegistry`].
pub struct ConnectorRegistryBuilder {
    entries: BTreeMap<BranchUid, RegisteredBranch>,
    clock: Arc<dyn Clock>,
    rng_seed: Option<u64>,
    resilience: ResilienceConfig,
    secret_redactor: Arc<gap_sec::vault::Redactor>,
}

impl Default for ConnectorRegistryBuilder {
    fn default() -> Self {
        Self {
            entries: BTreeMap::new(),
            clock: Arc::new(SystemClock),
            rng_seed: None,
            resilience: ResilienceConfig::default(),
            secret_redactor: Arc::new(gap_sec::vault::Redactor::new()),
        }
    }
}

impl fmt::Debug for ConnectorRegistryBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectorRegistryBuilder")
            .field("entries", &self.entries.len())
            .finish()
    }
}

fn sanitize_uid_label(
    secret_redactor: &gap_sec::vault::Redactor,
    uid: &BranchUid,
    label: Option<&str>,
) -> Arc<str> {
    if let Some(l) = label {
        let scrubbed = secret_redactor.redact_text(l);
        if !scrubbed.is_empty() && scrubbed.len() <= 64 && !scrubbed.chars().any(char::is_control) {
            return Arc::from(scrubbed.as_str());
        }
    }
    let raw = uid.to_string();
    let s: String = raw
        .chars()
        .map(|c| if c.is_control() { '_' } else { c })
        .collect();
    Arc::from(s.as_str())
}

impl ConnectorRegistryBuilder {
    /// Injects a custom [`Clock`] for `Now` computation (default: `SystemClock`).
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// Injects a deterministic RNG seed for P2C candidate sampling.
    #[must_use]
    pub fn with_rng_seed(mut self, seed: u64) -> Self {
        self.rng_seed = Some(seed);
        self
    }

    /// Sets the resilience configuration (breaker/retry/health params).
    #[must_use]
    pub fn with_resilience(mut self, cfg: ResilienceConfig) -> Self {
        self.resilience = cfg;
        self
    }

    /// Injects a shared gateway [`gap_sec::vault::Redactor`] used to scrub branch metric labels
    /// (`SEC-041`, `ADR-034`, `INV-15`).
    #[must_use]
    pub fn with_secret_redactor(mut self, redactor: Arc<gap_sec::vault::Redactor>) -> Self {
        self.secret_redactor = redactor;
        self
    }

    fn sanitize_label(&self, uid: &BranchUid, label: Option<&str>) -> Arc<str> {
        sanitize_uid_label(&self.secret_redactor, uid, label)
    }

    /// Registers `client` for `uid` (single replica, v0 compat).
    #[must_use]
    pub fn register(
        self,
        uid: BranchUid,
        client: Arc<dyn BranchClient>,
        max_in_flight: u32,
    ) -> Self {
        self.register_with_metadata(uid, client, max_in_flight, BTreeMap::new())
    }

    /// Registers `client` for `uid` with static call `metadata` (single replica, v0 compat).
    #[must_use]
    pub fn register_with_metadata(
        mut self,
        uid: BranchUid,
        client: Arc<dyn BranchClient>,
        max_in_flight: u32,
        metadata: BTreeMap<String, String>,
    ) -> Self {
        let label = self.sanitize_label(&uid, None);
        let params = gap_balance::slot::SlotParams {
            max_in_flight,
            default_timeout_ms: 5_000,
            label,
        };
        let replica = Replica::new(uid, params, ReplicaSpec { client, metadata });
        self.entries
            .insert(uid, RegisteredBranch::new_single(replica));
        self
    }

    /// Registers `client` for `branch` (single replica, v0 compat).
    #[must_use]
    pub fn register_branch(self, branch: &BranchDescriptor, client: Arc<dyn BranchClient>) -> Self {
        self.register(branch.uid, client, branch.limits.max_in_flight)
    }

    /// Registers multiple replicas for `uid` with P2C load balancing (`RTE-073`, `RTE-074`).
    ///
    /// Empty `specs` are ignored with a warning to avoid inserting an unusable empty entry.
    /// Prefer [`Self::try_register_replicas`] to fail explicitly on empty replica lists.
    #[must_use]
    pub fn register_replicas(
        self,
        uid: BranchUid,
        label: &str,
        default_timeout_ms: u32,
        max_in_flight: u32,
        specs: Vec<ReplicaSpec>,
    ) -> Self {
        if specs.is_empty() {
            tracing::warn!(%uid, "ignoring register_replicas call with empty replica specs");
            return self;
        }
        match self.try_register_replicas(uid, label, default_timeout_ms, max_in_flight, specs) {
            Ok(next) => next,
            Err(_) => unreachable!("empty specs already handled"),
        }
    }

    /// Fallible version of [`Self::register_replicas`] that rejects empty `specs`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::ValidationError`] when `specs` is empty.
    pub fn try_register_replicas(
        mut self,
        uid: BranchUid,
        label: &str,
        default_timeout_ms: u32,
        max_in_flight: u32,
        specs: Vec<ReplicaSpec>,
    ) -> GapResult<Self> {
        if specs.is_empty() {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                format!("branch `{uid}` register_replicas requires at least one replica spec"),
            ));
        }
        let label_arc = self.sanitize_label(&uid, Some(label));
        let replicas: Vec<Replica> = specs
            .into_iter()
            .enumerate()
            .map(|(i, spec)| {
                // Derive a stable tiebreak uid: encode (uid_bytes XOR index) into random_bytes.
                let uid_bytes = *uid.as_uuid().as_bytes();
                let idx_u32 = i as u32;
                let mut rand_bytes = [0u8; 10];
                rand_bytes[..8].copy_from_slice(&uid_bytes[8..]);
                rand_bytes[6] ^= (idx_u32 >> 8) as u8;
                rand_bytes[7] ^= idx_u32 as u8;
                // Extract unix_ms from UUIDv7 (top 48 bits of the 128-bit layout).
                let unix_ms_hi = u64::from(uid_bytes[0]) << 40
                    | u64::from(uid_bytes[1]) << 32
                    | u64::from(uid_bytes[2]) << 24
                    | u64::from(uid_bytes[3]) << 16
                    | u64::from(uid_bytes[4]) << 8
                    | u64::from(uid_bytes[5]);
                let tiebreak = BranchUid::from_unix_ms(unix_ms_hi, rand_bytes);
                let params = gap_balance::slot::SlotParams {
                    max_in_flight,
                    default_timeout_ms,
                    label: Arc::clone(&label_arc),
                };
                Replica::new(tiebreak, params, spec)
            })
            .collect();
        self.entries
            .insert(uid, RegisteredBranch::new_multi(replicas));
        Ok(self)
    }

    /// Finalizes the immutable [`ConnectorRegistry`].
    #[must_use]
    pub fn build(self) -> ConnectorRegistry {
        let epoch = TokioInstant::now();
        ConnectorRegistry {
            entries: self.entries,
            clock: self.clock,
            epoch,
            rng_seed: self.rng_seed,
            resilience: self.resilience,
            secret_redactor: self.secret_redactor,
        }
    }
}

// ─── ConnectorRegistry ───────────────────────────────────────────────────────

/// Immutable per-branch client registry with P2C, circuit-breaker, retries, and health polling
/// (`INV-02`: `BTreeMap<BranchUid, RegisteredBranch>`, zero locks on read path).
pub struct ConnectorRegistry {
    entries: BTreeMap<BranchUid, RegisteredBranch>,
    clock: Arc<dyn Clock>,
    epoch: TokioInstant,
    rng_seed: Option<u64>,
    resilience: ResilienceConfig,
    secret_redactor: Arc<gap_sec::vault::Redactor>,
}

/// Wait-free hot-swappable handle to the active [`ConnectorRegistry`] (`FED-014`, `INV-02`).
///
/// Request handlers call [`Self::current`] (`ArcSwap::load_full`) without locking, while the
/// control plane atomically installs rebuilt registries via [`Self::swap`].
#[derive(Debug)]
pub struct ConnectorRegistryHandle {
    inner: arc_swap::ArcSwap<ConnectorRegistry>,
}

impl ConnectorRegistryHandle {
    /// Wraps `initial` in a wait-free [`ConnectorRegistryHandle`].
    #[must_use]
    pub fn new(initial: Arc<ConnectorRegistry>) -> Self {
        Self {
            inner: arc_swap::ArcSwap::new(initial),
        }
    }

    /// Loads a pinned handle to the active [`ConnectorRegistry`] without locking (`INV-02`).
    #[inline]
    #[must_use]
    pub fn current(&self) -> Arc<ConnectorRegistry> {
        self.inner.load_full()
    }

    /// Atomically swaps in `next` and returns the previously active [`ConnectorRegistry`].
    pub fn swap(&self, next: Arc<ConnectorRegistry>) -> Arc<ConnectorRegistry> {
        self.inner.swap(next)
    }
}

impl Default for ConnectorRegistry {
    fn default() -> Self {
        ConnectorRegistryBuilder::default().build()
    }
}

impl Clone for ConnectorRegistry {
    fn clone(&self) -> Self {
        Self {
            entries: self.entries.clone(),
            clock: Arc::clone(&self.clock),
            epoch: self.epoch,
            rng_seed: self.rng_seed,
            resilience: self.resilience.clone(),
            secret_redactor: Arc::clone(&self.secret_redactor),
        }
    }
}

impl fmt::Debug for ConnectorRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectorRegistry")
            .field("entries", &self.entries.len())
            .finish()
    }
}

impl ConnectorRegistry {
    /// Returns an empty [`ConnectorRegistry`].
    #[must_use]
    pub fn empty() -> Self {
        Self::default()
    }

    /// Returns a [`ConnectorRegistryBuilder`].
    #[must_use]
    pub fn builder() -> ConnectorRegistryBuilder {
        ConnectorRegistryBuilder::default()
    }

    /// Builds a [`ConnectorRegistry`] from a snapshot + client map (single replica per uid).
    #[must_use]
    pub fn from_snapshot(
        snapshot: &Snapshot,
        clients: BTreeMap<BranchUid, Arc<dyn BranchClient>>,
    ) -> Self {
        let mut builder = ConnectorRegistryBuilder::default();
        for (uid, client) in clients {
            let max_in_flight = snapshot.branches.get(&uid).map_or_else(
                || BranchLimits::default().max_in_flight,
                |b| b.limits.max_in_flight,
            );
            builder = builder.register(uid, client, max_in_flight);
        }
        builder.build()
    }

    fn now(&self) -> Now {
        let elapsed = self.epoch.elapsed();
        let ms = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX);
        Now::from_ms(ms)
    }

    /// Looks up a [`RegisteredBranch`] by uid (lock-free, `INV-02`).
    #[must_use]
    pub fn get(&self, uid: &BranchUid) -> Option<&RegisteredBranch> {
        self.entries.get(uid)
    }

    /// V0-compat: returns the first replica's client for `uid`.
    #[must_use]
    pub fn client(&self, uid: &BranchUid) -> Option<&Arc<dyn BranchClient>> {
        self.entries.get(uid).map(RegisteredBranch::client)
    }

    /// V0-compat: available permits for the first replica.
    #[must_use]
    pub fn available_permits(&self, uid: &BranchUid) -> Option<usize> {
        self.entries
            .get(uid)
            .map(RegisteredBranch::available_permits)
    }

    /// V0-compat: `max_in_flight` for the first replica.
    #[must_use]
    pub fn max_in_flight(&self, uid: &BranchUid) -> Option<u32> {
        self.entries.get(uid).map(RegisteredBranch::max_in_flight)
    }

    /// Number of registered branches.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` when no branches are registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns a new immutable [`ConnectorRegistry`] with `uid` inserted or replaced,
    /// preserving live [`RegisteredBranch`] handles for all other branches (`FED-014`, `INV-02`).
    #[must_use]
    pub fn with_branch_upserted(
        &self,
        uid: BranchUid,
        client: Arc<dyn BranchClient>,
        max_in_flight: u32,
    ) -> Self {
        self.with_branch_upserted_with_metadata(uid, client, max_in_flight, BTreeMap::new())
    }

    /// Returns a new immutable [`ConnectorRegistry`] with `uid` inserted or replaced with static
    /// call `metadata`, preserving live [`RegisteredBranch`] handles for all other branches
    /// (`FED-014`, `INV-02`).
    #[must_use]
    pub fn with_branch_upserted_with_metadata(
        &self,
        uid: BranchUid,
        client: Arc<dyn BranchClient>,
        max_in_flight: u32,
        metadata: BTreeMap<String, String>,
    ) -> Self {
        let mut next = self.clone();
        let label = sanitize_uid_label(&next.secret_redactor, &uid, None);
        let params = gap_balance::slot::SlotParams {
            max_in_flight: max_in_flight.max(1),
            default_timeout_ms: 5_000,
            label,
        };
        let replica = Replica::new(uid, params, ReplicaSpec { client, metadata });
        next.entries
            .insert(uid, RegisteredBranch::new_single(replica));
        next
    }

    /// Returns a new immutable [`ConnectorRegistry`] with `uid` removed, preserving live
    /// [`RegisteredBranch`] handles for all remaining branches (`FED-014`, `INV-02`).
    #[must_use]
    pub fn without_branch(&self, uid: &BranchUid) -> Self {
        let mut next = self.clone();
        next.entries.remove(uid);
        next
    }

    /// V0-compat: acquires a bulkhead permit for the first replica without queueing.
    pub fn try_acquire_branch(
        &self,
        uid: &BranchUid,
    ) -> GapResult<(&RegisteredBranch, OwnedSemaphorePermit)> {
        let Some(entry) = self.entries.get(uid) else {
            return Err(GapError::new(
                ErrorCode::BranchUnavailable,
                format!("no client registered for branch `{uid}`"),
            ));
        };
        let permit = Arc::clone(&entry.replicas[0].replica.bulkhead)
            .try_acquire_owned()
            .map_err(|_| {
                GapError::new(
                    ErrorCode::Overloaded,
                    format!(
                        "branch `{uid}` bulkhead saturated (max_in_flight={})",
                        entry.replicas[0].replica.max_in_flight
                    ),
                )
                .with_retry(true, None)
            })?;
        Ok((entry, permit))
    }

    /// Returns a statistics snapshot for all registered branches (`OPS-020`, `INV-15`).
    #[must_use]
    pub fn branch_stats(&self) -> Vec<BranchStats> {
        let now = self.now();
        let mut result: Vec<BranchStats> = self
            .entries
            .values()
            .map(|branch| {
                let label = branch.replicas[0].replica.label.to_string();
                let replicas: Vec<ReplicaStats> = branch
                    .replicas
                    .iter()
                    .map(|entry| {
                        let view = entry.replica.slot.view(now);
                        ReplicaStats {
                            breaker_state: view.state,
                            in_flight: view.in_flight,
                            capacity: view.capacity,
                            latency_us: view.latency_us,
                            error_rate: view.error_rate,
                            retry_budget_millis: entry.replica.slot.retry_budget().balance_millis(),
                            counters: entry.counters.snapshot(),
                        }
                    })
                    .collect();
                BranchStats { label, replicas }
            })
            .collect();
        result.sort_by(|a, b| a.label.cmp(&b.label));
        result
    }

    /// Spawns one health-poller task per replica.
    /// Dropping the returned [`HealthPollers`] cancels all pollers.
    pub fn spawn_health_pollers(&self, cancel: CancellationToken) -> HealthPollers {
        health::spawn_health_pollers(self, cancel)
    }

    /// Opens a streaming query for `uid` using P2C, circuit-breaker admission, and
    /// jittered-backoff retries for idempotent reads (`RTE-073`..`RTE-093`, `INV-02`, `INV-12`).
    pub async fn open_query(
        &self,
        uid: &BranchUid,
        request: QueryRequest,
        scope: CallScope,
    ) -> Result<BoxStream<QueryResponse>, BranchQueryError> {
        let Some(branch) = self.entries.get(uid) else {
            return Err(BranchQueryError::Registry(GapError::new(
                ErrorCode::BranchUnavailable,
                format!("no client registered for branch `{uid}`"),
            )));
        };

        if scope.cancel.is_cancelled() {
            return Err(BranchQueryError::Connector(NgcErrorInfo::new(
                NgcErrorCode::Cancelled,
                "call cancelled before dispatch",
            )));
        }
        if TokioInstant::now() >= scope.deadline {
            return Err(BranchQueryError::Connector(NgcErrorInfo::new(
                NgcErrorCode::DeadlineExceeded,
                "call deadline exceeded before dispatch",
            )));
        }

        let mut rng = match self.rng_seed {
            Some(seed) => XorShift64::new(seed),
            None => XorShift64::with_thread_local(|r| *r),
        };

        let mut excluded: Vec<usize> = Vec::new();
        let mut last_error: Option<NgcErrorInfo> = None;
        let mut credited_first_attempt = false;

        for attempt in 0..=self.resilience.max_retries {
            let now = self.now();

            // Build P2C candidate list from ALL replicas; indices align with branch.replicas.
            let candidates: Vec<Candidate<'_>> = branch
                .replicas
                .iter()
                .map(|entry| Candidate {
                    uid: entry.replica.tiebreak,
                    slot: &entry.replica.slot,
                })
                .collect();

            // All excluded?
            if excluded.len() >= candidates.len() {
                let min_after_ms = branch
                    .replicas
                    .iter()
                    .filter_map(|entry| {
                        entry
                            .replica
                            .slot
                            .breaker()
                            .retry_after_readonly(now)
                            .map(|d| d.as_millis() as u64)
                    })
                    .min()
                    .unwrap_or(5_000);
                return Err(BranchQueryError::Registry(
                    GapError::new(
                        ErrorCode::BranchUnavailable,
                        format!("branch `{uid}` all replicas exhausted (attempt={attempt})"),
                    )
                    .with_retry(true, Some(u32::try_from(min_after_ms).unwrap_or(u32::MAX))),
                ));
            }

            // P2C selection — `excluded` indices are into `candidates` (= branch.replicas) (`RTE-074`, `RTE-079`).
            let Some(branch_idx) = select_excluding(&candidates, &excluded, now, &mut rng) else {
                // All non-excluded candidates have Open breakers.
                let min_after_ms = branch
                    .replicas
                    .iter()
                    .enumerate()
                    .filter(|(idx, _)| !excluded.contains(idx))
                    .filter_map(|(_, entry)| {
                        entry
                            .replica
                            .slot
                            .breaker()
                            .retry_after_readonly(now)
                            .map(|d| d.as_millis() as u64)
                    })
                    .min()
                    .unwrap_or(5_000);
                for entry in branch.replicas.iter() {
                    entry
                        .counters
                        .breaker_rejections
                        .fetch_add(1, Ordering::Relaxed);
                }
                return Err(BranchQueryError::Registry(
                    GapError::new(
                        ErrorCode::BranchUnavailable,
                        format!("branch `{uid}` all replicas open (retry_after={min_after_ms}ms)"),
                    )
                    .with_retry(true, Some(u32::try_from(min_after_ms).unwrap_or(u32::MAX))),
                ));
            };

            let entry = &branch.replicas[branch_idx];

            // Breaker admission (`RTE-081`, `RTE-085`).
            let probe_permit = match entry.replica.slot.breaker().admit(now) {
                Admission::Allowed => None,
                Admission::Probe(permit) => Some(permit),
                Admission::Rejected { retry_after } => {
                    entry
                        .counters
                        .breaker_rejections
                        .fetch_add(1, Ordering::Relaxed);
                    excluded.push(branch_idx);
                    if excluded.len() >= branch.replicas.len() {
                        return Err(BranchQueryError::Registry(
                            GapError::new(
                                ErrorCode::BranchUnavailable,
                                format!(
                                    "branch `{uid}` breaker Open (retry_after={}ms)",
                                    retry_after.as_millis()
                                ),
                            )
                            .with_retry(
                                true,
                                Some(u32::try_from(retry_after.as_millis()).unwrap_or(u32::MAX)),
                            ),
                        ));
                    }
                    continue;
                }
            };

            // Non-queueing bulkhead (`INV-02`, `NGC-071`).
            let _bulkhead_permit = match Arc::clone(&entry.replica.bulkhead).try_acquire_owned() {
                Ok(p) => p,
                Err(_) => {
                    entry
                        .counters
                        .bulkhead_rejections
                        .fetch_add(1, Ordering::Relaxed);
                    excluded.push(branch_idx);
                    if excluded.len() >= branch.replicas.len() {
                        return Err(BranchQueryError::Registry(
                            GapError::new(
                                ErrorCode::Overloaded,
                                format!("branch `{uid}` all replicas saturated"),
                            )
                            .with_retry(true, None),
                        ));
                    }
                    continue;
                }
            };

            // Deposit first-attempt token to the selected replica (`RTE-091`).
            if !credited_first_attempt {
                entry.replica.slot.on_first_attempt();
                credited_first_attempt = true;
            }

            // In-flight guard (`RTE-071`).
            let in_flight_guard = InFlightGuard::acquire(&entry.replica.slot);

            // Merge branch metadata without overriding caller-supplied keys (`INV-15`).
            let mut merged_scope = scope.clone();
            for (k, v) in &entry.replica.metadata {
                merged_scope
                    .metadata
                    .entry(k.clone())
                    .or_insert_with(|| v.clone());
            }

            let attempt_start = self.clock.now_instant();
            let stream_result = entry
                .replica
                .client
                .query(request.clone(), merged_scope)
                .await;

            // Bulkhead permit released here — no longer needed once stream is open.
            drop(_bulkhead_permit);

            match stream_result {
                Ok(stream) => {
                    let clock_now = self.clock.now_instant();
                    let accounted = AccountedStream {
                        inner: Some(stream),
                        slot: Arc::clone(&entry.replica.slot),
                        counters: Arc::clone(&entry.counters),
                        probe_permit,
                        _in_flight: Some(in_flight_guard),
                        start: attempt_start,
                        epoch: clock_now
                            .checked_sub(self.epoch.elapsed())
                            .unwrap_or(clock_now),
                        clock: Arc::clone(&self.clock),
                        recorded: false,
                    };
                    return Ok(Box::pin(accounted) as BoxStream<_>);
                }
                Err(err) => {
                    let outcome = classify_error_code(err.code);
                    let latency = self
                        .clock
                        .now_instant()
                        .saturating_duration_since(attempt_start);
                    let now_rec = self.now();
                    if let Some(permit) = probe_permit {
                        permit.record(outcome, latency, now_rec);
                    } else {
                        entry.replica.slot.record(outcome, latency, now_rec);
                    }
                    drop(in_flight_guard);
                    match outcome {
                        Outcome::Ok => {}
                        Outcome::Failure => {
                            entry.counters.calls_failed.fetch_add(1, Ordering::Relaxed);
                        }
                        Outcome::ClientError => {
                            entry
                                .counters
                                .calls_client_error
                                .fetch_add(1, Ordering::Relaxed);
                        }
                    }

                    // Retry only if retryable, budget available, and not last attempt.
                    let retryable = is_retryable(&err)
                        && attempt < self.resilience.max_retries
                        && entry.replica.slot.retry_budget().try_withdraw();

                    if !retryable {
                        last_error = Some(err);
                        break;
                    }

                    let backoff = jittered_backoff(attempt, &self.resilience, &mut rng);
                    let deadline_minus_margin = scope
                        .deadline
                        .checked_sub(self.resilience.deadline_margin)
                        .unwrap_or(scope.deadline);
                    if TokioInstant::now() + backoff >= deadline_minus_margin {
                        last_error = Some(err);
                        break;
                    }

                    entry.counters.retries.fetch_add(1, Ordering::Relaxed);
                    excluded.push(branch_idx);

                    tokio::select! {
                        biased;
                        () = scope.cancel.cancelled() => {
                            return Err(BranchQueryError::Connector(NgcErrorInfo::new(
                                NgcErrorCode::Cancelled,
                                "call cancelled during retry backoff",
                            )));
                        }
                        () = sleep_until(deadline_minus_margin) => {
                            last_error = Some(err);
                            break;
                        }
                        () = sleep(backoff) => {}
                    }

                    last_error = Some(err);
                }
            }
        }

        Err(BranchQueryError::Connector(last_error.unwrap_or_else(
            || NgcErrorInfo::new(NgcErrorCode::Internal, "open_query exhausted retries"),
        )))
    }

    /// Executes a unary `Mutate` RPC on branch `uid` with circuit-breaker admission, non-queueing
    /// bulkhead, and RAII `InFlightGuard` (never retried; `NGC-030`, `INV-02`, `INV-12`).
    ///
    /// # Errors
    ///
    /// Returns [`BranchQueryError::Registry`] on unknown/unhealthy/saturated branch or
    /// [`BranchQueryError::Connector`] on upstream RPC error.
    pub async fn call_mutate(
        &self,
        uid: &BranchUid,
        request: MutateRequest,
        scope: CallScope,
    ) -> Result<MutateResponse, BranchQueryError> {
        let Some(branch) = self.entries.get(uid) else {
            return Err(BranchQueryError::Registry(GapError::new(
                ErrorCode::BranchUnavailable,
                format!("no client registered for branch `{uid}`"),
            )));
        };

        if scope.cancel.is_cancelled() {
            return Err(BranchQueryError::Connector(NgcErrorInfo::new(
                NgcErrorCode::Cancelled,
                "call cancelled before dispatch",
            )));
        }
        if TokioInstant::now() >= scope.deadline {
            return Err(BranchQueryError::Connector(NgcErrorInfo::new(
                NgcErrorCode::DeadlineExceeded,
                "call deadline exceeded before dispatch",
            )));
        }

        let now = self.now();
        let mut rng = match self.rng_seed {
            Some(seed) => XorShift64::new(seed),
            None => XorShift64::with_thread_local(|r| *r),
        };
        let candidates: Vec<Candidate<'_>> = branch
            .replicas
            .iter()
            .map(|entry| Candidate {
                uid: entry.replica.tiebreak,
                slot: &entry.replica.slot,
            })
            .collect();

        let mut excluded: Vec<usize> = Vec::new();
        let mut saw_bulkhead_rejection = false;
        let (entry, probe_permit, _bulkhead_permit) = loop {
            let Some(branch_idx) = select_excluding(&candidates, &excluded, now, &mut rng) else {
                if saw_bulkhead_rejection {
                    return Err(BranchQueryError::Registry(
                        GapError::new(
                            ErrorCode::Overloaded,
                            format!("branch `{uid}` all replicas saturated"),
                        )
                        .with_retry(true, None),
                    ));
                }
                let min_after_ms = branch
                    .replicas
                    .iter()
                    .filter_map(|entry| {
                        entry
                            .replica
                            .slot
                            .breaker()
                            .retry_after_readonly(now)
                            .map(|d| d.as_millis() as u64)
                    })
                    .min()
                    .unwrap_or(5_000);
                return Err(BranchQueryError::Registry(
                    GapError::new(
                        ErrorCode::BranchUnavailable,
                        format!("branch `{uid}` all replicas open (retry_after={min_after_ms}ms)"),
                    )
                    .with_retry(true, Some(u32::try_from(min_after_ms).unwrap_or(u32::MAX))),
                ));
            };
            let entry = &branch.replicas[branch_idx];

            let probe_permit = match entry.replica.slot.breaker().admit(now) {
                Admission::Allowed => None,
                Admission::Probe(permit) => Some(permit),
                Admission::Rejected { retry_after } => {
                    entry
                        .counters
                        .breaker_rejections
                        .fetch_add(1, Ordering::Relaxed);
                    excluded.push(branch_idx);
                    if excluded.len() >= branch.replicas.len() {
                        return Err(BranchQueryError::Registry(
                            GapError::new(
                                ErrorCode::BranchUnavailable,
                                format!(
                                    "branch `{uid}` breaker Open (retry_after={}ms)",
                                    retry_after.as_millis()
                                ),
                            )
                            .with_retry(
                                true,
                                Some(u32::try_from(retry_after.as_millis()).unwrap_or(u32::MAX)),
                            ),
                        ));
                    }
                    continue;
                }
            };

            let bulkhead_permit = match Arc::clone(&entry.replica.bulkhead).try_acquire_owned() {
                Ok(p) => p,
                Err(_) => {
                    saw_bulkhead_rejection = true;
                    entry
                        .counters
                        .bulkhead_rejections
                        .fetch_add(1, Ordering::Relaxed);
                    excluded.push(branch_idx);
                    if excluded.len() >= branch.replicas.len() {
                        return Err(BranchQueryError::Registry(
                            GapError::new(
                                ErrorCode::Overloaded,
                                format!("branch `{uid}` all replicas saturated"),
                            )
                            .with_retry(true, None),
                        ));
                    }
                    continue;
                }
            };

            break (entry, probe_permit, bulkhead_permit);
        };

        let _in_flight_guard = InFlightGuard::acquire(&entry.replica.slot);
        let mut merged_scope = scope;
        for (k, v) in &entry.replica.metadata {
            merged_scope
                .metadata
                .entry(k.clone())
                .or_insert_with(|| v.clone());
        }

        let call_start = self.clock.now_instant();
        let res = entry.replica.client.mutate(request, merged_scope).await;
        let latency = self
            .clock
            .now_instant()
            .saturating_duration_since(call_start);
        let now_rec = self.now();
        match &res {
            Ok(_) => {
                if let Some(permit) = probe_permit {
                    permit.record(Outcome::Ok, latency, now_rec);
                } else {
                    entry.replica.slot.record(Outcome::Ok, latency, now_rec);
                }
                entry.counters.calls_ok.fetch_add(1, Ordering::Relaxed);
            }
            Err(err) => {
                let outcome = classify_error_code(err.code);
                if let Some(permit) = probe_permit {
                    permit.record(outcome, latency, now_rec);
                } else {
                    entry.replica.slot.record(outcome, latency, now_rec);
                }
                match outcome {
                    Outcome::Ok => {}
                    Outcome::Failure => {
                        entry.counters.calls_failed.fetch_add(1, Ordering::Relaxed);
                    }
                    Outcome::ClientError => {
                        entry
                            .counters
                            .calls_client_error
                            .fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        }
        res.map_err(BranchQueryError::Connector)
    }

    /// Opens a streaming `Subscribe` RPC on branch `uid` with circuit-breaker admission,
    /// non-queueing bulkhead during dial, and RAII `InFlightGuard` (`GQLX-009`, `INV-02`, `INV-12`).
    ///
    /// # Errors
    ///
    /// Returns [`BranchQueryError::Registry`] on unknown/unhealthy/saturated branch or
    /// [`BranchQueryError::Connector`] on upstream RPC error.
    pub async fn open_subscribe(
        &self,
        uid: &BranchUid,
        request: SubscribeRequest,
        scope: CallScope,
    ) -> Result<BoxStream<Event>, BranchQueryError> {
        let Some(branch) = self.entries.get(uid) else {
            return Err(BranchQueryError::Registry(GapError::new(
                ErrorCode::BranchUnavailable,
                format!("no client registered for branch `{uid}`"),
            )));
        };
        if scope.cancel.is_cancelled() {
            return Err(BranchQueryError::Connector(NgcErrorInfo::new(
                NgcErrorCode::Cancelled,
                "call cancelled before dispatch",
            )));
        }
        if TokioInstant::now() >= scope.deadline {
            return Err(BranchQueryError::Connector(NgcErrorInfo::new(
                NgcErrorCode::DeadlineExceeded,
                "call deadline exceeded before dispatch",
            )));
        }

        let now = self.now();
        let mut rng = match self.rng_seed {
            Some(seed) => XorShift64::new(seed),
            None => XorShift64::with_thread_local(|r| *r),
        };
        let candidates: Vec<Candidate<'_>> = branch
            .replicas
            .iter()
            .map(|entry| Candidate {
                uid: entry.replica.tiebreak,
                slot: &entry.replica.slot,
            })
            .collect();

        let mut excluded: Vec<usize> = Vec::new();
        let mut saw_bulkhead_rejection = false;
        let (entry, probe_permit, _bulkhead_permit) = loop {
            let Some(branch_idx) = select_excluding(&candidates, &excluded, now, &mut rng) else {
                if saw_bulkhead_rejection {
                    return Err(BranchQueryError::Registry(
                        GapError::new(
                            ErrorCode::Overloaded,
                            format!("branch `{uid}` all replicas saturated"),
                        )
                        .with_retry(true, None),
                    ));
                }
                let min_after_ms = branch
                    .replicas
                    .iter()
                    .filter_map(|entry| {
                        entry
                            .replica
                            .slot
                            .breaker()
                            .retry_after_readonly(now)
                            .map(|d| d.as_millis() as u64)
                    })
                    .min()
                    .unwrap_or(5_000);
                return Err(BranchQueryError::Registry(
                    GapError::new(
                        ErrorCode::BranchUnavailable,
                        format!("branch `{uid}` all replicas open (retry_after={min_after_ms}ms)"),
                    )
                    .with_retry(true, Some(u32::try_from(min_after_ms).unwrap_or(u32::MAX))),
                ));
            };
            let entry = &branch.replicas[branch_idx];

            let probe_permit = match entry.replica.slot.breaker().admit(now) {
                Admission::Allowed => None,
                Admission::Probe(permit) => Some(permit),
                Admission::Rejected { retry_after } => {
                    entry
                        .counters
                        .breaker_rejections
                        .fetch_add(1, Ordering::Relaxed);
                    excluded.push(branch_idx);
                    if excluded.len() >= branch.replicas.len() {
                        return Err(BranchQueryError::Registry(
                            GapError::new(
                                ErrorCode::BranchUnavailable,
                                format!(
                                    "branch `{uid}` breaker Open (retry_after={}ms)",
                                    retry_after.as_millis()
                                ),
                            )
                            .with_retry(
                                true,
                                Some(u32::try_from(retry_after.as_millis()).unwrap_or(u32::MAX)),
                            ),
                        ));
                    }
                    continue;
                }
            };

            let bulkhead_permit = match Arc::clone(&entry.replica.bulkhead).try_acquire_owned() {
                Ok(p) => p,
                Err(_) => {
                    saw_bulkhead_rejection = true;
                    entry
                        .counters
                        .bulkhead_rejections
                        .fetch_add(1, Ordering::Relaxed);
                    excluded.push(branch_idx);
                    if excluded.len() >= branch.replicas.len() {
                        return Err(BranchQueryError::Registry(
                            GapError::new(
                                ErrorCode::Overloaded,
                                format!("branch `{uid}` all replicas saturated"),
                            )
                            .with_retry(true, None),
                        ));
                    }
                    continue;
                }
            };

            break (entry, probe_permit, bulkhead_permit);
        };

        let in_flight_guard = InFlightGuard::acquire(&entry.replica.slot);
        let mut merged_scope = scope;
        for (k, v) in &entry.replica.metadata {
            merged_scope
                .metadata
                .entry(k.clone())
                .or_insert_with(|| v.clone());
        }

        let call_start = self.clock.now_instant();
        let stream_result = entry.replica.client.subscribe(request, merged_scope).await;
        drop(_bulkhead_permit);

        match stream_result {
            Ok(stream) => {
                let clock_now = self.clock.now_instant();
                let accounted = AccountedStream {
                    inner: Some(stream),
                    slot: Arc::clone(&entry.replica.slot),
                    counters: Arc::clone(&entry.counters),
                    probe_permit,
                    _in_flight: Some(in_flight_guard),
                    start: call_start,
                    epoch: clock_now
                        .checked_sub(self.epoch.elapsed())
                        .unwrap_or(clock_now),
                    clock: Arc::clone(&self.clock),
                    recorded: false,
                };
                Ok(Box::pin(accounted) as BoxStream<Event>)
            }
            Err(err) => {
                let outcome = classify_error_code(err.code);
                let latency = self
                    .clock
                    .now_instant()
                    .saturating_duration_since(call_start);
                let now_rec = self.now();
                if let Some(permit) = probe_permit {
                    permit.record(outcome, latency, now_rec);
                } else {
                    entry.replica.slot.record(outcome, latency, now_rec);
                }
                match outcome {
                    Outcome::Ok => {}
                    Outcome::Failure => {
                        entry.counters.calls_failed.fetch_add(1, Ordering::Relaxed);
                    }
                    Outcome::ClientError => {
                        entry
                            .counters
                            .calls_client_error
                            .fetch_add(1, Ordering::Relaxed);
                    }
                }
                Err(BranchQueryError::Connector(err))
            }
        }
    }
}

// ─── Tests (v0 compat) ───────────────────────────────────────────────────────

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use std::time::Duration;

    use gap_ngc_sdk::mock::MockConnector;

    use super::*;

    // spec: INV-02, NGC-071
    #[tokio::test(start_paused = true)]
    async fn bulkhead_released_after_stream_opened() {
        let uid = BranchUid::parse("018bcfe5-6c01-7010-8101-010101010101").expect("uid");
        let mock = MockConnector::new()
            .on_query(|_req, _scope| Ok(Box::pin(futures_util::stream::pending())));
        let client: Arc<dyn BranchClient> =
            Arc::new(InProcess::from_connector(mock, ServerConfig::default()));
        let reg = ConnectorRegistry::builder()
            .register(uid, client, 1)
            .build();

        let _s1 = reg
            .open_query(
                &uid,
                QueryRequest::default(),
                CallScope::for_test(TokioInstant::now() + Duration::from_secs(5)),
            )
            .await
            .expect("s1 opens");
        // Bulkhead permit is released when open_query returns, not held by stream.
        assert_eq!(reg.available_permits(&uid), Some(1));
    }

    // spec: RTE-073, INV-02
    #[test]
    fn m20_batch2a_try_register_replicas_rejects_empty() {
        let uid = BranchUid::parse("018bcfe5-6c01-7010-8101-010101010102").expect("uid");
        let err = ConnectorRegistry::builder()
            .try_register_replicas(uid, "empty", 5_000, 4, Vec::new())
            .expect_err("empty replica specs must fail validation");
        assert_eq!(err.code(), ErrorCode::ValidationError);
        let reg = ConnectorRegistry::builder()
            .register_replicas(uid, "empty", 5_000, 4, Vec::new())
            .build();
        assert!(reg.get(&uid).is_none());
    }
}
