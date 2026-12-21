//! `axum` application state, outer telemetry/correlation layer, and HTTP router assembly
//! (`Brief §3.2`, `OPS-002`, `OPS-010`, `OPS-020`, `INV-02`, `INV-15`).

use std::collections::BTreeSet;
use std::convert::Infallible;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use axum::Router;
use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderValue, Method, Request, Response, StatusCode};
use axum::routing::any;
use gap_core::clock::{Clock, SystemClock};
use gap_core::config::AdaptiveEngineConfig;
use gap_core::context::{Principal, TraceCtx};
use gap_core::error::{ErrorCode, GapError};
use gap_core::hw_profile::HardwareProfile;
use gap_core::ids::TenantId;
use gap_core::snapshot::Snapshot;
use gap_core::traits::{BoxFuture, HttpModule};
use gap_exec::pipeline::{PipelineExecContext, PipelineRuntimeDeps};
use gap_exec::{
    ConnectorRegistry, ConnectorRegistryHandle, ExecLimits, ExecResponse, NoopResponseRedactor,
    ResponseRedactor,
};
use gap_plan::PlanCache;
use gap_proto::ngc::v1::ApprovalProof;
use gap_ql::{EmptyPersistedStore, PersistedOperationStore, ValidatedOperation};
use gap_sec::audit::anchor::AnchorProof;
use gap_sec::audit::receipt::{PendingReceipt, ReceiptCredentialSubject};
use gap_sec::authz::{DecisionLogger, PolicyStore};
use gap_sec::crypto::Ed25519SigningKey;
use gap_sec::session_risk::{SessionRiskConfig, SessionRiskTracker};
use gap_snapshot::SnapshotHandle;
use serde_json::{Map, Value};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tower::{Layer, Service};

use crate::config::{
    ApiKeyVerifier, Blake3ApiKeyVerifier, ConfigValidationError, ReceiptRuntimeConfig,
    TransportConfig,
};
use crate::gateway::{
    AdmissionPolicy, AllowAllAdmission, resolve_request_id, resolve_trace_context,
};
use crate::health::{healthz_handler, metrics_handler, readyz_handler};
use crate::metrics::{RouteLabel, TransportMetrics};
use crate::operation::OperationCache;
use crate::pipeline::{
    TransportMuxRequest, build_graphql_pipeline, build_transport_error_response,
};
use crate::response_cache::ResponseCache;

/// Per-request correlation metadata injected by the outer router telemetry layer into
/// `Request::extensions`.
#[derive(Debug, Clone)]
pub struct RequestCorrelation {
    /// Validated or minted UUIDv7 correlation ID (`X-Request-Id`).
    pub request_id: String,
    /// W3C trace context (`OPS-010`).
    pub trace: TraceCtx,
}

/// Metadata returned after appending a synchronous audit record (`REC-007`, `SEC-090`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditRecordMeta {
    /// 1-based monotonic audit sequence number within the tenant chain.
    pub seq: u64,
    /// Lowercase 64-hex BLAKE3 digest of previous record.
    pub prev_hash_hex: String,
    /// Lowercase 64-hex BLAKE3 digest of this record.
    pub record_hash_hex: String,
    /// Lowercase 64-hex keyed `auditChainCommitment` (`REC-008`).
    pub chain_commitment_hex: String,
}

/// Material required to sign a finalized `GapExecutionReceipt` once a `BATCHED_ASYNC` read record
/// commits on `gap_store::audit::sequencer::NonBlockingAuditSequencer` (`REC-007`).
#[derive(Clone)]
pub struct AsyncReceiptSpec {
    /// VC issuer identifier.
    pub issuer: String,
    /// Verification method URI.
    pub verification_method: String,
    /// Signing key identifier for `AuditAnchor` v2.
    pub key_id: String,
    /// Whether `AuditAnchor` v2 omits plaintext `chain_id`.
    pub pseudonymous_chain_id: bool,
    /// Whether `AuditAnchor` v2 inclusion proofs are attached.
    pub anchor_v2_enabled: bool,
    /// Ed25519 signing key.
    pub signing_key: Ed25519SigningKey,
    /// Pre-populated credential subject (`audit_seq`, `audit_prev_hash`, `audit_record_hash`,
    /// `audit_chain_commitment`, and `anchor_proof` are filled upon commit).
    pub subject_template: ReceiptCredentialSubject,
}

impl fmt::Debug for AsyncReceiptSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AsyncReceiptSpec")
            .field("issuer", &self.issuer)
            .field("key_id", &self.key_id)
            .field("anchor_v2_enabled", &self.anchor_v2_enabled)
            .finish_non_exhaustive()
    }
}

/// Lock-free bridge to `NonBlockingAuditSequencer` + `AnchorScheduler` (`REC-004`, `REC-007`, `INV-02`).
pub trait AuditSequencerHook: Send + Sync + fmt::Debug {
    /// Returns the 64-hex `auditChainCommitment` for `tenant`.
    fn ensure_chain_commitment(&self, tenant: &TenantId) -> Result<String, GapError>;

    /// Enqueues a `BATCHED_ASYNC` read record and returns a provisional [`PendingReceipt`].
    #[allow(clippy::too_many_arguments)]
    fn append_standard_async(
        &self,
        tenant: &TenantId,
        actor_chain: Vec<String>,
        action: &str,
        resource: &str,
        decision: &str,
        details_json: &str,
        request_id: &str,
        plan_hash: &str,
        pending_anchor_uri: &str,
        task_id: Option<String>,
    ) -> Result<PendingReceipt, GapError>;

    /// Associates an [`AsyncReceiptSpec`] with a pending `receipt_id` so the finalized VC is
    /// signed once the async audit batch commits (`REC-007`).
    fn register_async_receipt_spec(
        &self,
        _tenant: &TenantId,
        _receipt_id: &str,
        _spec: AsyncReceiptSpec,
    ) {
    }

    /// Resolves a finalized (or awaits pending batch commit for) `GapExecutionReceipt` VC JSON by
    /// `receipt_id`, scoped strictly to `tenant` (`REC-006`, `REC-007`, `INV-09`).
    fn get_async_receipt<'a>(
        &'a self,
        _tenant: &'a TenantId,
        _receipt_id: &'a str,
    ) -> BoxFuture<'a, Result<Option<serde_json::Value>, GapError>> {
        Box::pin(async { Ok(None) })
    }

    /// Enqueues onto the isolated `sync_read_receipts` lane and waits for commit.
    fn append_sync_read_receipt(
        &self,
        tenant: &TenantId,
        actor_chain: Vec<String>,
        action: &str,
        resource: &str,
        decision: &str,
        details_json: &str,
    ) -> Result<AuditRecordMeta, GapError>;

    /// Appends a synchronous `Privileged` audit record (mutations/approvals/admin).
    fn append_privileged(
        &self,
        tenant: &TenantId,
        actor_chain: Vec<String>,
        action: &str,
        resource: &str,
        decision: &str,
        details_json: &str,
    ) -> Result<AuditRecordMeta, GapError>;

    /// Anchors an `AuditAnchorV2` epoch if due and returns the inclusion proof for `seq`.
    fn maybe_anchor_and_inclusion_proof(
        &self,
        tenant: &TenantId,
        seq: u64,
        signing_key: &Ed25519SigningKey,
        key_id: &str,
        pseudonymous_chain_id: bool,
    ) -> Result<Option<AnchorProof>, GapError>;
}

/// Request handed to [`BuiltinDispatcherHook`] for `Query.__search`, `Query.__metaGraph`,
/// `Query.gap.*`, and `Mutation.gap.*` built-in operations.
pub struct BuiltinExecRequest<'a> {
    /// Request correlation identifier.
    pub request_id: &'a str,
    /// Authenticated caller principal (`SEC-010`).
    pub principal: &'a Principal,
    /// Pinned supergraph snapshot (`INV-01`).
    pub snapshot: &'a Arc<Snapshot>,
    /// Validated executable GAP-QL operation.
    pub validated: &'a ValidatedOperation,
    /// Caller variables JSON map.
    pub raw_variables: &'a Map<String, Value>,
    /// Persisted operation store for resolving `persistedOperationId` task steps (`REC-009`).
    pub persisted_store: &'a dyn PersistedOperationStore,
    /// Whether `extensions.gap.{features,requires}` requested `executionReceipt` (`REC-006`).
    pub request_receipt: bool,
    /// Whether `sync_read_receipts` is enabled (`REC-007`).
    pub sync_read_receipts: bool,
    /// Request deadline (`RUN-030`).
    pub deadline: Instant,
    /// Cooperative cancellation token (`INV-12`).
    pub cancel: CancellationToken,
    /// Execution limits.
    pub limits: ExecLimits,
    /// Optional `ApprovalProof`s carried on request extensions.
    pub approval_proofs: std::collections::BTreeMap<String, ApprovalProof>,
    /// Optional client `Idempotency-Key` header (`RUN-072`).
    pub idempotency_key: Option<&'a str>,
    /// Optional `extensions.gap.contextId` for session risk correlation (`FLOW-008`).
    pub context_id: Option<&'a str>,
}

/// Lock-free hook dispatching built-in GraphQL control-plane operations and suspended `INPUT_REQUIRED`
/// pipelines (`gap.submitTask`, `gap.decideApproval`, `gap.proposeSource`, `gap.metaGraph`, `__search`, etc.).
pub trait BuiltinDispatcherHook: Send + Sync + fmt::Debug {
    /// Executes a built-in `Query`/`Mutation` operation, returning `None` if not a built-in.
    fn execute_builtin<'a>(
        &'a self,
        req: BuiltinExecRequest<'a>,
    ) -> BoxFuture<'a, Option<ExecResponse>>;

    /// Stores a suspended `INPUT_REQUIRED` pipeline context for later resumption via `gap.decideApproval`.
    fn register_suspended_pipeline(
        &self,
        tenant: &TenantId,
        task_id: &str,
        step_id: &str,
        approval_id: &str,
        pctx: PipelineExecContext,
    );

    /// Stores a suspended `INPUT_REQUIRED` pipeline context along with the exact leaf
    /// `approval_proofs` key (`{step_id}:{response_key}`) so multi-mutation steps bind proofs
    /// per mutation leaf (`FLOW-008`, `RUN-071`, `FLOW-011`).
    fn register_suspended_pipeline_with_proof_key(
        &self,
        tenant: &TenantId,
        task_id: &str,
        step_id: &str,
        _proof_key: Option<&str>,
        approval_id: &str,
        pctx: PipelineExecContext,
    ) {
        self.register_suspended_pipeline(tenant, task_id, step_id, approval_id, pctx);
    }
}

/// Handler for inbound NGC Peer HTTP RPCs mounted at `/gap/ngc/v1/*` (`FED-002`).
pub trait PeerInboundHandler: Send + Sync + fmt::Debug {
    /// Serves an inbound `/gap/ngc/v1/*` HTTP request.
    fn handle<'a>(&'a self, req: Request<Body>) -> BoxFuture<'a, Response<Body>>;
}

/// Shared immutable/lock-free transport state passed to [`router`] (`Brief §3.2`, `INV-02`).
pub struct AppState {
    /// Wait-free `ArcSwap` supergraph snapshot handle (`INV-01`, `INV-02`).
    pub snapshot: Arc<SnapshotHandle>,
    /// Initial immutable branch client and bulkhead registry snapshot (`INV-02`).
    pub registry: Arc<ConnectorRegistry>,
    /// Wait-free `ArcSwap` hot-swappable branch client registry handle (`FED-014`, `INV-02`).
    pub registry_handle: Arc<ConnectorRegistryHandle>,
    /// Lock-free `moka` execution plan cache (`RUN-014`, `INV-02`).
    pub plan_cache: Arc<PlanCache>,
    /// Transport profile, limits, deadlines, API keys, and drain flag.
    pub config: TransportConfig,
    /// Lock-free Prometheus metrics registry (`OPS-020`).
    pub metrics: Arc<TransportMetrics>,
    /// Monotonic/wall clock source (`RUN-030`).
    pub clock: Arc<dyn Clock>,
    /// Registered persisted-operation store (`GQL-061`).
    pub persisted_store: Arc<dyn PersistedOperationStore>,
    /// Pluggable API-key verifier (`SEC-001`).
    pub api_key_verifier: Arc<dyn ApiKeyVerifier>,
    /// Pluggable transport admission policy (`429`/`503` seam for `WP-M3-07`).
    pub admission: Arc<dyn AdmissionPolicy>,
    /// Protocol facades mounted by path prefix (`ARC-007`: `gap-mcp`, `gap-a2a`).
    pub modules: Vec<Arc<dyn HttpModule>>,
    /// Lock-free hot-swappable Cedar policy store (`SEC-020`, `INV-04`, `INV-02`).
    pub policy_store: Option<Arc<PolicyStore>>,
    /// Monotonic Rule-of-Two session risk tracker (`SEC-084`, `FLOW-008`).
    pub session_risk: Arc<SessionRiskTracker>,
    /// Optional Cedar decision logger (`SEC-024`).
    pub decision_logger: Option<Arc<dyn DecisionLogger>>,
    /// Field-level PII/policy response redactor (`RUN-061`).
    pub redactor: Arc<dyn ResponseRedactor>,
    /// Shared gateway secret redactor for wire errors, receipts, and connector messages
    /// (`SEC-041`, `ADR-034`, `INV-15`).
    pub secret_redactor: Arc<gap_sec::vault::Redactor>,
    /// Shared execution dependencies for `DataflowPipeline` and `MutationPipeline`.
    pub pipeline_deps: Option<PipelineRuntimeDeps>,
    /// Receipt signing, anchoring, and sequencing configuration (`REC-001`..`REC-008`).
    pub receipt_config: ReceiptRuntimeConfig,
    /// Lock-free bridge to `NonBlockingAuditSequencer` + `AnchorScheduler` (`REC-007`).
    pub audit_sequencer: Option<Arc<dyn AuditSequencerHook>>,
    /// Built-in GraphQL control-plane dispatcher (`TaskEngine`, `ProposalService`, `Discovery`).
    pub builtin_dispatcher: Option<Arc<dyn BuiltinDispatcherHook>>,
    /// Optional inbound `/gap/ngc/v1/*` handler (`FED-002`; fails closed when `None`).
    pub peer_inbound: Option<Arc<dyn PeerInboundHandler>>,
    /// Opt-in authorization-safe GraphQL read response cache (disabled by default).
    pub response_cache: Arc<ResponseCache>,
    /// Bounded, Cedar-isolated validated operation template cache (`RUN-107`).
    pub operation_cache: Arc<OperationCache>,
    /// Extra allowed `Host` header hostnames for localhost dev DNS-rebinding defense (lowercase).
    pub allowed_hosts: BTreeSet<String>,
    /// Detected host hardware capability profile captured once at startup (`OPT-006`, `ADR-058`).
    pub hardware_profile: Arc<HardwareProfile>,
    /// Validated `[engine]` adaptive-engine flags and filter budgets (`OPT-007`).
    pub engine_config: AdaptiveEngineConfig,
}

impl fmt::Debug for AppState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppState")
            .field("snapshot_generation", &self.snapshot.generation())
            .field("registered_branches", &self.current_registry().len())
            .field("plan_cache_entries", &self.plan_cache.entry_count())
            .field("response_cache_enabled", &self.response_cache.is_enabled())
            .field(
                "operation_cache_entries",
                &self.operation_cache.entry_count(),
            )
            .field("config", &self.config)
            .field("metrics", &self.metrics)
            .field("api_key_verifier", &self.api_key_verifier)
            .field("admission", &self.admission)
            .field("has_policy_store", &self.policy_store.is_some())
            .field("receipt_config", &self.receipt_config)
            .field("has_peer_inbound", &self.peer_inbound.is_some())
            .field("hardware_profile", &self.hardware_profile)
            .field("engine_config", &self.engine_config)
            .field(
                "modules",
                &self
                    .modules
                    .iter()
                    .map(|m| m.module_name())
                    .collect::<Vec<_>>(),
            )
            .finish()
    }
}

impl AppState {
    /// Creates an [`AppState`] with default [`SystemClock`], [`EmptyPersistedStore`],
    /// [`Blake3ApiKeyVerifier`], and [`AllowAllAdmission`].
    #[must_use]
    pub fn new(
        snapshot: Arc<SnapshotHandle>,
        registry: Arc<ConnectorRegistry>,
        plan_cache: Arc<PlanCache>,
        config: TransportConfig,
        metrics: Arc<TransportMetrics>,
    ) -> Self {
        let clock: Arc<dyn Clock> = Arc::new(SystemClock);
        let session_risk = Arc::new(SessionRiskTracker::with_clock(
            SessionRiskConfig::default(),
            Arc::clone(&clock),
        ));
        let registry_handle = Arc::new(ConnectorRegistryHandle::new(Arc::clone(&registry)));
        let operation_cache = Arc::new(OperationCache::new(&config.fast_path));
        Self {
            snapshot,
            registry,
            registry_handle,
            plan_cache,
            config,
            metrics,
            clock,
            persisted_store: Arc::new(EmptyPersistedStore),
            api_key_verifier: Arc::new(Blake3ApiKeyVerifier),
            admission: Arc::new(AllowAllAdmission),
            modules: Vec::new(),
            policy_store: None,
            session_risk,
            decision_logger: None,
            redactor: Arc::new(NoopResponseRedactor),
            secret_redactor: Arc::new(gap_sec::vault::Redactor::new()),
            pipeline_deps: None,
            receipt_config: ReceiptRuntimeConfig::default(),
            audit_sequencer: None,
            builtin_dispatcher: None,
            peer_inbound: None,
            response_cache: Arc::new(ResponseCache::default()),
            operation_cache,
            allowed_hosts: BTreeSet::new(),
            hardware_profile: Arc::new(HardwareProfile::detect()),
            engine_config: AdaptiveEngineConfig::default(),
        }
    }

    /// Attaches a startup-detected or test-supplied [`HardwareProfile`] (`OPT-006`, `ADR-058`).
    #[must_use]
    pub fn with_hardware_profile(mut self, profile: Arc<HardwareProfile>) -> Self {
        self.hardware_profile = profile;
        self
    }

    /// Attaches validated `[engine]` adaptive-engine configuration (`OPT-007`).
    #[must_use]
    pub fn with_engine_config(mut self, engine_config: AdaptiveEngineConfig) -> Self {
        self.engine_config = engine_config;
        self
    }

    /// Configures additional allowed `Host` header hostnames for DNS-rebinding defense on dev servers.
    #[must_use]
    pub fn with_allowed_hosts(mut self, hosts: impl IntoIterator<Item = String>) -> Self {
        self.allowed_hosts = hosts
            .into_iter()
            .map(|h| h.trim().to_ascii_lowercase())
            .filter(|h| !h.is_empty())
            .collect();
        self
    }

    /// Attaches a custom Cedar-isolated [`OperationCache`] builder-style (`RUN-107`).
    #[must_use]
    pub fn with_operation_cache(mut self, operation_cache: Arc<OperationCache>) -> Self {
        self.operation_cache = operation_cache;
        self
    }

    /// Attaches an opt-in [`ResponseCache`] builder-style without changing existing constructors.
    #[must_use]
    pub fn with_response_cache(mut self, response_cache: Arc<ResponseCache>) -> Self {
        self.response_cache = response_cache;
        self
    }

    /// Creates an [`AppState`] after validating `config` (`Brief §3.1`).
    ///
    /// # Errors
    ///
    /// Returns [`ConfigValidationError`] if `config.validate()` fails.
    pub fn try_new(
        snapshot: Arc<SnapshotHandle>,
        registry: Arc<ConnectorRegistry>,
        plan_cache: Arc<PlanCache>,
        config: TransportConfig,
        metrics: Arc<TransportMetrics>,
    ) -> Result<Self, ConfigValidationError> {
        let validated_cfg = config.validated()?;
        Ok(Self::new(
            snapshot,
            registry,
            plan_cache,
            validated_cfg,
            metrics,
        ))
    }

    /// Injects a custom [`Clock`] (e.g. `ManualClock` in deterministic paused-time tests).
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// Injects a [`PersistedOperationStore`] for `GET /graphql` and `hybrid`/`safelist` modes.
    #[must_use]
    pub fn with_persisted_store(mut self, store: Arc<dyn PersistedOperationStore>) -> Self {
        self.persisted_store = store;
        self
    }

    /// Injects a custom [`ApiKeyVerifier`].
    #[must_use]
    pub fn with_api_key_verifier(mut self, verifier: Arc<dyn ApiKeyVerifier>) -> Self {
        self.api_key_verifier = verifier;
        self
    }

    /// Injects a custom [`AdmissionPolicy`] (`429` / `503` transport refusal seam).
    #[must_use]
    pub fn with_admission_policy(mut self, admission: Arc<dyn AdmissionPolicy>) -> Self {
        self.admission = admission;
        self
    }

    /// Mounts a protocol facade under the path prefixes it declares (`ARC-007`); the facade runs behind the
    /// same authentication, admission control and snapshot pinning as `/graphql`.
    #[must_use]
    pub fn with_http_module(mut self, module: Arc<dyn HttpModule>) -> Self {
        self.modules.push(module);
        self
    }

    /// Injects a lock-free Cedar [`PolicyStore`] (`SEC-020`, `INV-04`).
    #[must_use]
    pub fn with_policy_store(mut self, store: Arc<PolicyStore>) -> Self {
        self.policy_store = Some(store);
        self
    }

    /// Injects a shared [`SessionRiskTracker`] (`SEC-084`, `FLOW-008`).
    #[must_use]
    pub fn with_session_risk(mut self, tracker: Arc<SessionRiskTracker>) -> Self {
        self.session_risk = tracker;
        self
    }

    /// Injects a Cedar [`DecisionLogger`] (`SEC-024`).
    #[must_use]
    pub fn with_decision_logger(mut self, logger: Arc<dyn DecisionLogger>) -> Self {
        self.decision_logger = Some(logger);
        self
    }

    /// Injects a [`ResponseRedactor`] (`RUN-061`).
    #[must_use]
    pub fn with_redactor(mut self, redactor: Arc<dyn ResponseRedactor>) -> Self {
        self.redactor = redactor;
        self
    }

    /// Injects the shared gateway [`gap_sec::vault::Redactor`] (`SEC-041`, `ADR-034`, `INV-15`).
    #[must_use]
    pub fn with_secret_redactor(mut self, secret_redactor: Arc<gap_sec::vault::Redactor>) -> Self {
        self.secret_redactor = secret_redactor;
        self
    }

    /// Injects shared [`PipelineRuntimeDeps`] for `DataflowPipeline` and `MutationPipeline`.
    #[must_use]
    pub fn with_pipeline_deps(mut self, deps: PipelineRuntimeDeps) -> Self {
        self.pipeline_deps = Some(deps);
        self
    }

    /// Injects [`ReceiptRuntimeConfig`].
    #[must_use]
    pub fn with_receipt_config(mut self, cfg: ReceiptRuntimeConfig) -> Self {
        self.receipt_config = cfg;
        self
    }

    /// Injects an [`AuditSequencerHook`] (`REC-007`).
    #[must_use]
    pub fn with_audit_sequencer(mut self, hook: Arc<dyn AuditSequencerHook>) -> Self {
        self.audit_sequencer = Some(hook);
        self
    }

    /// Injects a [`BuiltinDispatcherHook`] (`gap.*` / `__search` / `__metaGraph`).
    #[must_use]
    pub fn with_builtin_dispatcher(mut self, hook: Arc<dyn BuiltinDispatcherHook>) -> Self {
        self.builtin_dispatcher = Some(hook);
        self
    }

    /// Mounts the inbound `/gap/ngc/v1/*` peer handler (`FED-002`).
    #[must_use]
    pub fn with_peer_inbound(mut self, handler: Arc<dyn PeerInboundHandler>) -> Self {
        self.peer_inbound = Some(handler);
        self
    }

    /// Installs a shared wait-free [`ConnectorRegistryHandle`] for dynamic branch hot-swap
    /// (`FED-014`, `INV-02`).
    #[must_use]
    pub fn with_registry_handle(mut self, handle: Arc<ConnectorRegistryHandle>) -> Self {
        self.registry = handle.current();
        self.registry_handle = handle;
        self
    }

    /// Loads a pinned reference to the currently active [`ConnectorRegistry`] (`INV-02`).
    #[inline]
    #[must_use]
    pub fn current_registry(&self) -> Arc<ConnectorRegistry> {
        self.registry_handle.current()
    }

    /// Returns a handle to the shared wait-free [`ConnectorRegistryHandle`] (`FED-014`).
    #[must_use]
    pub fn registry_handle(&self) -> Arc<ConnectorRegistryHandle> {
        Arc::clone(&self.registry_handle)
    }
}

#[derive(Clone, Debug)]
struct RouterTelemetryLayer {
    state: Arc<AppState>,
}

#[derive(Clone, Debug)]
struct RouterTelemetryService<S> {
    state: Arc<AppState>,
    inner: S,
}

impl<S> Layer<S> for RouterTelemetryLayer {
    type Service = RouterTelemetryService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        RouterTelemetryService {
            state: Arc::clone(&self.state),
            inner,
        }
    }
}

impl<S> Service<Request<Body>> for RouterTelemetryService<S>
where
    S: Service<Request<Body>, Response = Response<Body>, Error = Infallible>
        + Clone
        + Send
        + 'static,
    S::Future: Send + 'static,
{
    type Response = Response<Body>;
    type Error = Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, mut req: Request<Body>) -> Self::Future {
        let state = Arc::clone(&self.state);
        let mut inner = self.inner.clone();

        Box::pin(async move {
            let route = RouteLabel::from_path(req.uri().path());
            let in_flight_guard = state.metrics.track_in_flight();
            let request_id = resolve_request_id(req.headers());
            let trace = resolve_trace_context(req.headers());
            let traceparent_hdr = trace.traceparent();

            if state.config.profile == crate::config::Profile::Dev
                && state.config.allow_anonymous
                && !host_header_allowed(req.headers(), &state.allowed_hosts)
            {
                let resp = build_transport_error_response(
                    StatusCode::MISDIRECTED_REQUEST,
                    None,
                    GapError::new(
                        ErrorCode::Forbidden,
                        "request Host header is not permitted on localhost dev server",
                    ),
                    &request_id,
                );
                state.metrics.observe_request(
                    route,
                    resp.status().as_u16(),
                    std::time::Duration::ZERO,
                );
                drop(in_flight_guard);
                return Ok(resp);
            }

            req.extensions_mut().insert(RequestCorrelation {
                request_id: request_id.clone(),
                trace,
            });

            let started = Instant::now();
            let mut resp = match inner.call(req).await {
                Ok(r) => r,
                Err(never) => match never {},
            };
            let route = if resp
                .extensions()
                .get::<crate::modules::ModuleRoute>()
                .is_some()
            {
                RouteLabel::Module
            } else {
                route
            };

            let headers = resp.headers_mut();
            if let Ok(hv) = HeaderValue::from_str(&request_id) {
                headers.insert("x-request-id", hv);
            }
            if let Ok(tp) = HeaderValue::from_str(&traceparent_hdr) {
                headers.insert("traceparent", tp);
            }

            state
                .metrics
                .observe_request(route, resp.status().as_u16(), started.elapsed());
            drop(in_flight_guard);

            Ok(resp)
        })
    }
}

fn host_header_allowed(headers: &axum::http::HeaderMap, extra_hosts: &BTreeSet<String>) -> bool {
    let mut vals = headers.get_all(axum::http::header::HOST).iter();
    let Some(first) = vals.next() else {
        // In-process router oneshot calls and HTTP/2 requests using `:authority` may omit `Host`.
        return true;
    };
    if vals.next().is_some() {
        return false;
    }
    let Ok(raw) = first.to_str() else {
        return false;
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains(['/', '\\', '@', ' ', '\t']) {
        return false;
    }
    let host = if let Some(rest) = trimmed.strip_prefix('[') {
        let Some((ipv6, tail)) = rest.split_once(']') else {
            return false;
        };
        if !tail.is_empty()
            && !tail
                .strip_prefix(':')
                .is_some_and(|p| p.parse::<u16>().is_ok())
        {
            return false;
        }
        format!("[{}]", ipv6.to_ascii_lowercase())
    } else if let Some((h, port)) = trimmed.rsplit_once(':') {
        if port.parse::<u16>().is_err() {
            return false;
        }
        h.to_ascii_lowercase()
    } else {
        trimmed.to_ascii_lowercase()
    };
    matches!(host.as_str(), "localhost" | "127.0.0.1" | "[::1]") || extra_hosts.contains(&host)
}

fn correlation_id_from_req(req: &Request<Body>) -> String {
    req.extensions().get::<RequestCorrelation>().map_or_else(
        || resolve_request_id(req.headers()),
        |c| c.request_id.clone(),
    )
}

fn method_not_allowed_get_only(req: &Request<Body>) -> Response<Body> {
    let request_id = correlation_id_from_req(req);
    build_transport_error_response(
        StatusCode::METHOD_NOT_ALLOWED,
        Some("GET"),
        GapError::new(
            ErrorCode::OperationNotAllowed,
            format!("HTTP method `{}` is not allowed; use GET", req.method()),
        ),
        &request_id,
    )
}

async fn graphql_endpoint(
    State(state): State<Arc<AppState>>,
    req: Request<Body>,
) -> Response<Body> {
    let mut svc = build_graphql_pipeline(state);
    match svc
        .call(TransportMuxRequest {
            route: RouteLabel::Graphql,
            request: req,
        })
        .await
    {
        Ok(resp) => resp,
        Err(never) => match never {},
    }
}

async fn graphql_stream_endpoint(
    State(state): State<Arc<AppState>>,
    req: Request<Body>,
) -> Response<Body> {
    let mut svc = build_graphql_pipeline(state);
    match svc
        .call(TransportMuxRequest {
            route: RouteLabel::GraphqlStream,
            request: req,
        })
        .await
    {
        Ok(resp) => resp,
        Err(never) => match never {},
    }
}

async fn guarded_healthz(state: State<Arc<AppState>>, req: Request<Body>) -> Response<Body> {
    if req.method() != Method::GET {
        return method_not_allowed_get_only(&req);
    }
    healthz_handler(state).await
}

async fn guarded_readyz(state: State<Arc<AppState>>, req: Request<Body>) -> Response<Body> {
    if req.method() != Method::GET {
        return method_not_allowed_get_only(&req);
    }
    readyz_handler(state).await
}

async fn guarded_metrics(state: State<Arc<AppState>>, req: Request<Body>) -> Response<Body> {
    if req.method() != Method::GET {
        return method_not_allowed_get_only(&req);
    }
    metrics_handler(state).await
}

pub(crate) async fn not_found_handler(req: Request<Body>) -> Response<Body> {
    let request_id = correlation_id_from_req(&req);
    build_transport_error_response(
        StatusCode::NOT_FOUND,
        None,
        GapError::new(ErrorCode::ValidationError, "route not found"),
        &request_id,
    )
}

async fn peer_ngc_endpoint(
    State(state): State<Arc<AppState>>,
    req: Request<Body>,
) -> Response<Body> {
    let Some(handler) = state.peer_inbound.as_ref() else {
        let request_id = correlation_id_from_req(&req);
        return build_transport_error_response(
            StatusCode::FORBIDDEN,
            None,
            GapError::new(ErrorCode::Forbidden, "inbound NGC peer service is disabled"),
            &request_id,
        );
    };
    handler.handle(req).await
}

fn build_router_routes(state: &AppState) -> Router<Arc<AppState>> {
    let mut r = Router::new()
        .route("/graphql", any(graphql_endpoint))
        .route("/graphql/stream", any(graphql_stream_endpoint))
        .route("/healthz", any(guarded_healthz))
        .route("/readyz", any(guarded_readyz))
        .route("/metrics", any(guarded_metrics))
        .route("/gap/ngc/v1/{*rpc}", any(peer_ngc_endpoint))
        .route("/gap.ngc.v1.Connector/{*rpc}", any(peer_ngc_endpoint));

    let mut prefixes = BTreeSet::new();
    for module in &state.modules {
        for raw in module.mount_prefixes() {
            let norm = raw.trim_end_matches('/');
            if !norm.is_empty() {
                prefixes.insert(norm.to_owned());
            }
        }
    }
    for prefix in prefixes {
        r = r.route(&prefix, any(crate::modules::module_or_not_found));
        if !prefix.contains(':') && !prefix.ends_with(".json") {
            let wildcard = format!("{prefix}/{{*rest}}");
            r = r.route(&wildcard, any(crate::modules::module_or_not_found));
        }
    }
    r
}

/// Builds the `axum::Router` serving `/graphql`, `/graphql/stream`, `/healthz`, `/readyz`,
/// `/metrics`, and fail-closed `/gap/ngc/v1/*` + `/gap.ngc.v1.Connector/*` (`Brief §3.2`, `OPS-002`, `FED-002`).
pub fn router(state: Arc<AppState>) -> Router {
    build_router_routes(&state)
        .fallback(crate::modules::module_or_not_found)
        .with_state(Arc::clone(&state))
        .layer(RouterTelemetryLayer { state })
}

/// Builds the `axum::Router` with explicit core and mounted protocol-facade routes and **no**
/// router-level `.fallback(...)` (`FED-014`).
///
/// Safe to merge into a host application router alongside a SPA/UI fallback handler without
/// shadowing host routes or causing fall-through conflicts.
pub fn router_without_fallback(state: Arc<AppState>) -> Router {
    build_router_routes(&state)
        .with_state(Arc::clone(&state))
        .layer(RouterTelemetryLayer { state })
}
