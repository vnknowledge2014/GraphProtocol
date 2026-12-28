//! Outbound `A2A v1.0` peer-agent `NGC` connector (`CMP-022`, `INV-15`, `INV-20`, `Q-15`).
//!
//! Exposes a peer A2A agent as a GAP branch (`Protocol::A2a`) with `OpKind::Task` operations (one
//! per `AgentCard.skills[]` entry), translates `StartTask`/`GetTask`/`CancelTask`/`WatchTask`,
//! echoes `AgentInterface.tenant` routing metadata (`Q-15`), propagates `https://gap-protocol.org/ext/trace/v1`
//! for loop detection (`INV-20`), strips client bearer credentials (`INV-15`), and supports
//! `1 s -> 10 s` exponential backoff `GetTask` polling.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use gap_core::error::{ErrorCode, GapError, NgcErrorCode, NgcErrorInfo};
use gap_core::traits::BoxFuture;
use gap_ngc_sdk::connector::{
    BoxStream, CallScope, Connector, NgcResult, is_sensitive_metadata_key,
};
use gap_ngc_sdk::json::{from_json_slice, to_json_string};
use gap_proto::NGC_WIRE_VERSION;
use gap_proto::ngc::v1::{
    Artifact as ProtoArtifact, CancelTaskRequest, Capabilities as ProtoCapabilities,
    ConnectorDescription, DescribeRequest, DescribeResponse, GetTaskRequest, Limits as ProtoLimits,
    OpKind as ProtoOpKind, OperationDescriptor as ProtoOperation, Protocol as ProtoProtocol,
    QueryRequest, QueryResponse, SideEffectHint, StartTaskRequest, TaskStatus as ProtoTaskStatus,
    WatchTaskRequest,
};
use gap_sec::crypto::{blake3_hash, hex_encode};
use gap_sec::egress::{DnsResolver, EgressGuard, EgressPolicy};
use gap_sec::json::JsonValue;

use crate::card::{AgentCard, AgentProtocolBinding};
use crate::inbound::FleetRuntimeDescriptor;
use crate::wire::{
    A2A_CONTENT_TYPE, A2A_EXTENSIONS_HEADER, A2A_PROTOCOL_VERSION, A2A_VERSION_HEADER, A2aArtifact,
    A2aMessage, A2aPart, A2aRole, A2aStreamEvent, A2aTask, A2aTaskState, DEFAULT_A2A_MAX_HOPS,
    GAP_FLEET_INTROSPECTION_EXT_URI, GAP_TRACE_EXT_URI, TraceExtension, artifact_ref_to_json_value,
    media_stage_as_wire_str, validate_a2a_artifact_ref,
};

/// Metadata key carrying outbound hop count from `CallScope::metadata` (non-secret internal signal).
pub const SCOPE_HOP_HEADER: &str = "x-gap-hop";

/// Metadata key carrying comma-separated visited peer nodes from `CallScope::metadata`.
pub const SCOPE_TRACE_PATH_HEADER: &str = "x-gap-trace-path";

/// Default initial `GetTask` polling backoff (`1 s`, `CMP-022`).
pub const DEFAULT_POLL_INITIAL_MS: u64 = 1_000;

/// Default maximum `GetTask` polling backoff (`10 s`, `CMP-022`).
pub const DEFAULT_POLL_MAX_MS: u64 = 10_000;

/// Sanitized outbound wire request sent to [`A2aPeerTransport`] (never carries caller bearer tokens, `INV-15`).
#[derive(Debug, Clone, PartialEq)]
pub struct A2aOutboundEnvelope {
    /// Target URL from the peer `AgentCard.supportedInterfaces[]`.
    pub target_url: String,
    /// Binding selected (`HTTP+JSON`, `JSONRPC`, or `GRPC`).
    pub binding: AgentProtocolBinding,
    /// Optional `AgentInterface.tenant` routing hint echoed verbatim per `v1.0.1` (`Q-15`).
    pub interface_tenant: Option<String>,
    /// Safe outgoing headers (`A2A-Version: 1.0`, `A2A-Extensions`, `Content-Type`).
    pub headers: BTreeMap<String, String>,
    /// A2A JSON payload (`SendMessage`, `CancelTask`, etc.).
    pub body: JsonValue,
}

/// Async transport abstraction backing [`A2aPeerConnector`] (`CMP-022`).
pub trait A2aPeerTransport: Send + Sync + std::fmt::Debug {
    /// Fetches the peer's live `AgentCard` (`/.well-known/agent-card.json`).
    fn fetch_agent_card<'a>(&'a self, url: &'a str) -> BoxFuture<'a, NgcResult<AgentCard>>;

    /// Dispatches `SendMessage` (`StartTask`) over the wire.
    fn send_message<'a>(
        &'a self,
        envelope: &'a A2aOutboundEnvelope,
    ) -> BoxFuture<'a, NgcResult<A2aTask>>;

    /// Polls `GetTask` by task identifier.
    fn get_task<'a>(
        &'a self,
        target_url: &'a str,
        interface_tenant: Option<&'a str>,
        headers: &'a BTreeMap<String, String>,
        task_id: &'a str,
    ) -> BoxFuture<'a, NgcResult<A2aTask>>;

    /// Dispatches `CancelTask` by task identifier.
    fn cancel_task<'a>(
        &'a self,
        target_url: &'a str,
        interface_tenant: Option<&'a str>,
        headers: &'a BTreeMap<String, String>,
        task_id: &'a str,
    ) -> BoxFuture<'a, NgcResult<A2aTask>>;

    /// Optional live `SubscribeToTask` / `WatchTask` stream (`WatchTask` defaults to `Unimplemented`).
    fn watch_task<'a>(
        &'a self,
        _target_url: &'a str,
        _interface_tenant: Option<&'a str>,
        _headers: &'a BTreeMap<String, String>,
        _task_id: &'a str,
    ) -> BoxFuture<'a, NgcResult<BoxStream<ProtoTaskStatus>>> {
        Box::pin(std::future::ready(Err(NgcErrorInfo::new(
            NgcErrorCode::Unimplemented,
            "streaming WatchTask is not provided by this A2A transport; use GetTask polling",
        ))))
    }

    /// Optional opt-in Tier-2 `GET /a2a/v1/fleet/runtime` query (`PROF-005`..`PROF-008`).
    fn fetch_fleet_runtime<'a>(
        &'a self,
        _target_url: &'a str,
        _headers: &'a BTreeMap<String, String>,
    ) -> BoxFuture<'a, NgcResult<Vec<FleetRuntimeDescriptor>>> {
        Box::pin(std::future::ready(Err(NgcErrorInfo::new(
            NgcErrorCode::Unimplemented,
            "fleet runtime introspection is not supported by this peer transport",
        ))))
    }
}

/// Configuration for [`A2aPeerConnector`] (`CMP-022`).
#[derive(Debug, Clone, PartialEq)]
pub struct A2aPeerConfig {
    /// Logical GAP branch/connector identifier.
    pub connector_id: String,
    /// This GAP node's ID stamped into `trace.path` for cycle detection (`INV-20`).
    pub node_id: String,
    /// Pinned peer `AgentCard` describing skills and interfaces.
    pub card: AgentCard,
    /// Maximum allowed hop count (`DEFAULT_A2A_MAX_HOPS = 4`).
    pub max_hops: u8,
    /// Initial `GetTask` poll delay in milliseconds (`1_000 ms`, `CMP-022`).
    pub poll_initial_ms: u64,
    /// Maximum `GetTask` poll delay in milliseconds (`10_000 ms`, `CMP-022`).
    pub poll_max_ms: u64,
    /// Per-call timeout advertised in `Limits`.
    pub default_timeout_ms: u32,
}

impl A2aPeerConfig {
    /// Constructs a peer config anchored on `card` using `1 s -> 10 s` backoff defaults (`CMP-022`).
    #[must_use]
    pub fn new(
        connector_id: impl Into<String>,
        node_id: impl Into<String>,
        card: AgentCard,
    ) -> Self {
        Self {
            connector_id: connector_id.into(),
            node_id: node_id.into(),
            card,
            max_hops: DEFAULT_A2A_MAX_HOPS,
            poll_initial_ms: DEFAULT_POLL_INITIAL_MS,
            poll_max_ms: DEFAULT_POLL_MAX_MS,
            default_timeout_ms: 30_000,
        }
    }
}

/// Default maximum concurrent in-flight outbound A2A RPCs per connector (`INV-12`).
pub const DEFAULT_A2A_MAX_IN_FLIGHT: usize = 32;

type EgressCheckFn = Arc<dyn Fn(&str) -> NgcResult<()> + Send + Sync>;

struct InFlightGuard {
    counter: Arc<AtomicUsize>,
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

fn try_acquire_in_flight(counter: &Arc<AtomicUsize>, limit: usize) -> NgcResult<InFlightGuard> {
    let cap = limit.max(1);
    let mut cur = counter.load(Ordering::Acquire);
    loop {
        if cur >= cap {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::ResourceExhausted,
                "A2A outbound max_in_flight capacity exhausted",
            )
            .with_retry(true, 100));
        }
        match counter.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => {
                return Ok(InFlightGuard {
                    counter: Arc::clone(counter),
                });
            }
            Err(observed) => cur = observed,
        }
    }
}

fn check_scope_ready(scope: &CallScope) -> NgcResult<()> {
    if scope.cancel.is_cancelled() {
        return Err(NgcErrorInfo::new(NgcErrorCode::Cancelled, "call cancelled"));
    }
    if Instant::now() >= scope.deadline.into_std() {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::DeadlineExceeded,
            "call deadline exceeded",
        ));
    }
    Ok(())
}

struct ScopedCancelFuture<F> {
    inner: Pin<Box<F>>,
    scope: CallScope,
}

impl<F> Future for ScopedCancelFuture<F>
where
    F: Future,
{
    type Output = NgcResult<F::Output>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if self.scope.cancel.is_cancelled() {
            return Poll::Ready(Err(NgcErrorInfo::new(
                NgcErrorCode::Cancelled,
                "call cancelled",
            )));
        }
        if Instant::now() >= self.scope.deadline.into_std() {
            return Poll::Ready(Err(NgcErrorInfo::new(
                NgcErrorCode::DeadlineExceeded,
                "call deadline exceeded",
            )));
        }
        match self.inner.as_mut().poll(cx) {
            Poll::Ready(val) => Poll::Ready(Ok(val)),
            Poll::Pending => Poll::Pending,
        }
    }
}

async fn run_scoped<T, F>(scope: &CallScope, fut: F) -> NgcResult<T>
where
    F: Future<Output = NgcResult<T>>,
{
    check_scope_ready(scope)?;
    ScopedCancelFuture {
        inner: Box::pin(fut),
        scope: scope.clone(),
    }
    .await?
}

fn strip_header_crlf(raw: &str) -> String {
    raw.chars().filter(|&c| c != '\r' && c != '\n').collect()
}

/// Outbound `A2A v1.0` peer-agent connector implementing [`Connector`] (`CMP-022`).
pub struct A2aPeerConnector<T> {
    config: A2aPeerConfig,
    transport: Arc<T>,
    msg_seq: AtomicU64,
    in_flight: Arc<AtomicUsize>,
    egress_check: EgressCheckFn,
}

impl<T: std::fmt::Debug> std::fmt::Debug for A2aPeerConnector<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("A2aPeerConnector")
            .field("config", &self.config)
            .field("transport", &self.transport)
            .field("in_flight", &self.in_flight.load(Ordering::Acquire))
            .finish_non_exhaustive()
    }
}

impl<T> A2aPeerConnector<T>
where
    T: A2aPeerTransport + 'static,
{
    /// Creates an [`A2aPeerConnector`] using `config` and `transport`, enforcing default
    /// `EgressGuard` SSRF checks on selected peer interface URLs (`SEC-075`).
    #[must_use]
    pub fn new(config: A2aPeerConfig, transport: Arc<T>) -> Self {
        let guard = Arc::new(EgressGuard::new(EgressPolicy::default()));
        Self {
            config,
            transport,
            msg_seq: AtomicU64::new(1),
            in_flight: Arc::new(AtomicUsize::new(0)),
            egress_check: Arc::new(move |url| {
                guard.check_and_pin(url).map(|_| ()).map_err(|err| {
                    NgcErrorInfo::new(
                        NgcErrorCode::PermissionDenied,
                        format!("A2A egress target blocked by EgressGuard: {err}"),
                    )
                })
            }),
        }
    }

    /// Overrides the [`EgressGuard`] used to validate `AgentInterface.url` (`SEC-075`).
    #[must_use]
    pub fn with_egress_guard<R: DnsResolver + Send + Sync + 'static>(
        mut self,
        guard: Arc<EgressGuard<R>>,
    ) -> Self {
        self.egress_check = Arc::new(move |url| {
            guard.check_and_pin(url).map(|_| ()).map_err(|err| {
                NgcErrorInfo::new(
                    NgcErrorCode::PermissionDenied,
                    format!("A2A egress target blocked by EgressGuard: {err}"),
                )
            })
        });
        self
    }

    /// Exposes the configured peer `AgentCard`.
    #[must_use]
    pub fn agent_card(&self) -> &AgentCard {
        &self.config.card
    }

    /// Selects the preferred HTTP+JSON / JSONRPC interface, validates its URL through
    /// [`EgressGuard`], and returns optional `tenant` hint (`Q-15`, `SEC-075`).
    ///
    /// # Errors
    ///
    /// Returns `FailedPrecondition` if the `AgentCard` defines no supported interface, or
    /// `PermissionDenied` if `EgressGuard` blocks the interface URL.
    pub fn select_interface(&self) -> NgcResult<(String, AgentProtocolBinding, Option<String>)> {
        let iface = self
            .config
            .card
            .supported_interfaces
            .iter()
            .find(|i| i.protocol_binding == AgentProtocolBinding::HttpJson)
            .or_else(|| {
                self.config
                    .card
                    .supported_interfaces
                    .iter()
                    .find(|i| i.protocol_binding == AgentProtocolBinding::JsonRpc)
            })
            .or_else(|| self.config.card.supported_interfaces.first())
            .ok_or_else(|| {
                NgcErrorInfo::new(
                    NgcErrorCode::FailedPrecondition,
                    "peer AgentCard declares no supportedInterfaces",
                )
            })?;
        (self.egress_check)(&iface.url)?;
        Ok((
            iface.url.clone(),
            iface.protocol_binding,
            iface.tenant.clone(),
        ))
    }

    fn resolve_skill_operation(&self, requested: &str) -> NgcResult<String> {
        let mut seen = BTreeSet::new();
        for skill in &self.config.card.skills {
            let ident = unique_graphql_ident(&skill.id, &mut seen);
            if requested == skill.id || requested == ident {
                return Ok(skill.id.clone());
            }
        }
        if requested == "run" {
            return Ok("run".to_owned());
        }
        Err(NgcErrorInfo::new(
            NgcErrorCode::NotFound,
            format!("A2A skill operation `{requested}` not declared in AgentCard"),
        ))
    }

    /// Builds sanitized outbound HTTP headers, strictly excluding caller bearer tokens and
    /// stripping CRLF control characters (`INV-15`).
    #[must_use]
    pub fn sanitized_headers(scope: &CallScope) -> BTreeMap<String, String> {
        let mut headers = BTreeMap::new();
        headers.insert(
            A2A_VERSION_HEADER.to_owned(),
            A2A_PROTOCOL_VERSION.to_owned(),
        );
        headers.insert(
            A2A_EXTENSIONS_HEADER.to_owned(),
            GAP_TRACE_EXT_URI.to_owned(),
        );
        headers.insert("content-type".to_owned(), A2A_CONTENT_TYPE.to_owned());
        if !scope.request_id.is_empty() {
            let clean = strip_header_crlf(&scope.request_id);
            if !clean.is_empty() {
                headers.insert("x-request-id".to_owned(), clean);
            }
        }
        if !scope.traceparent.is_empty() {
            let clean = strip_header_crlf(&scope.traceparent);
            if !clean.is_empty() {
                headers.insert("traceparent".to_owned(), clean);
            }
        }
        // Only non-sensitive explicit non-auth propagation headers are ever inspected elsewhere;
        // sensitive headers (`authorization`, `cookie`, `*-bin`, `*token*`, `*secret*`, `*key*`)
        // are NEVER forwarded (`SEC-011`, `INV-15`).
        for (k, v) in &scope.metadata {
            if !is_sensitive_metadata_key(k) && k.eq_ignore_ascii_case("x-correlation-id") {
                let clean = strip_header_crlf(v);
                if !clean.is_empty() {
                    headers.insert(k.to_ascii_lowercase(), clean);
                }
            }
        }
        headers
    }

    /// Computes exponential polling backoff schedule starting at `poll_initial_ms` (`1 s`) capped
    /// at `poll_max_ms` (`10 s`, `CMP-022`).
    #[must_use]
    pub fn backoff_delay(&self, attempt: u32) -> Duration {
        let shift = attempt.min(10);
        let mult = 1_u64 << shift;
        let ms = self
            .config
            .poll_initial_ms
            .saturating_mul(mult)
            .min(self.config.poll_max_ms.max(self.config.poll_initial_ms));
        Duration::from_millis(ms)
    }

    /// Polls `GetTask` until reaching a terminal or interrupted A2A state (`CMP-022`).
    ///
    /// Invokes `sleep_fn(delay)` between non-terminal attempts (`1 s -> 10 s` backoff).
    ///
    /// # Errors
    ///
    /// Returns [`NgcErrorInfo`] if polling fails or `max_attempts` is exceeded.
    pub async fn poll_task_until_settled<F, Fut>(
        &self,
        scope: &CallScope,
        task_id: &str,
        max_attempts: usize,
        mut sleep_fn: F,
    ) -> NgcResult<Vec<ProtoTaskStatus>>
    where
        F: FnMut(Duration) -> Fut,
        Fut: Future<Output = ()>,
    {
        let _permit = try_acquire_in_flight(&self.in_flight, DEFAULT_A2A_MAX_IN_FLIGHT)?;
        let (target_url, _, iface_tenant) = self.select_interface()?;
        let headers = Self::sanitized_headers(scope);
        let mut updates = Vec::new();
        for attempt in 0..max_attempts {
            let task = run_scoped(
                scope,
                self.transport
                    .get_task(&target_url, iface_tenant.as_deref(), &headers, task_id),
            )
            .await?;
            let state = task.status.state;
            let seq = u64::try_from(attempt + 1).unwrap_or(u64::MAX);
            updates.push(a2a_task_to_proto_status(&task, seq)?);
            if state.is_terminal() || state.is_interrupted() {
                return Ok(updates);
            }
            let delay = self.backoff_delay(u32::try_from(attempt).unwrap_or(u32::MAX));
            sleep_fn(delay).await;
        }
        Err(NgcErrorInfo::new(
            NgcErrorCode::DeadlineExceeded,
            format!("A2A task `{task_id}` did not settle within {max_attempts} poll attempts"),
        ))
    }

    fn advance_scope_trace(
        &self,
        scope: &CallScope,
        call_ctx: Option<&gap_proto::ngc::v1::CallContext>,
    ) -> NgcResult<TraceExtension> {
        let meta_hop = scope
            .metadata
            .get(SCOPE_HOP_HEADER)
            .and_then(|s| s.parse::<u8>().ok())
            .unwrap_or(0);
        let mut path: Vec<String> = scope
            .metadata
            .get(SCOPE_TRACE_PATH_HEADER)
            .map(|raw| {
                raw.split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        let mut hop = meta_hop;
        if let Some(ctx) = call_ctx {
            let ctx_hop = u8::try_from(ctx.hop_count).unwrap_or(u8::MAX);
            hop = hop.max(ctx_hop);
            for node in &ctx.trace_path {
                if !path.iter().any(|existing| existing == node) {
                    path.push(node.clone());
                }
            }
        }
        let current = TraceExtension { hop, path };
        current
            .advance(&self.config.node_id, self.config.max_hops)
            .map_err(gap_error_to_ngc)
    }

    /// Fetches opt-in `T0/T1` fleet runtime descriptors from a peer advertising
    /// [`GAP_FLEET_INTROSPECTION_EXT_URI`] (`PROF-005`..`PROF-008`, `INV-15`, `INV-20`).
    ///
    /// Enforces `EgressGuard`, strips client bearer tokens, stamps `INV-20` hop/trace headers,
    /// drops `T2` entries, redacts secrets, spotlights `T1` descriptions, and bounds entries.
    ///
    /// # Errors
    ///
    /// Returns [`NgcErrorInfo`] if the peer does not advertise fleet introspection, egress is
    /// denied, `INV-20` hop/loop guard triggers, or transport fails.
    pub async fn inspect_fleet_runtime(
        &self,
        scope: &CallScope,
        call_ctx: Option<&gap_proto::ngc::v1::CallContext>,
        max_trust_tier: gap_core::snapshot::TrustTier,
        max_entries: usize,
    ) -> NgcResult<Vec<FleetRuntimeDescriptor>> {
        if max_trust_tier == gap_core::snapshot::TrustTier::T2 {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::PermissionDenied,
                "fleet introspection max_trust_tier must never be T2 (PROF-006)",
            ));
        }
        let advertises_fleet = self
            .config
            .card
            .capabilities
            .extensions
            .iter()
            .any(|e| e.uri == GAP_FLEET_INTROSPECTION_EXT_URI);
        if !advertises_fleet {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::Unimplemented,
                "peer AgentCard does not advertise opt-in fleet introspection",
            ));
        }
        let _permit = try_acquire_in_flight(&self.in_flight, DEFAULT_A2A_MAX_IN_FLIGHT)?;
        let trace = self.advance_scope_trace(scope, call_ctx)?;
        let (target_url, _, _) = self.select_interface()?;
        let mut headers = Self::sanitized_headers(scope);
        headers.insert(SCOPE_HOP_HEADER.to_owned(), trace.hop.to_string());
        if !trace.path.is_empty() {
            headers.insert(SCOPE_TRACE_PATH_HEADER.to_owned(), trace.path.join(","));
        }
        let raw = run_scoped(
            scope,
            self.transport.fetch_fleet_runtime(&target_url, &headers),
        )
        .await?;
        let mut out: Vec<FleetRuntimeDescriptor> = raw
            .into_iter()
            .filter(|d| {
                d.trust_tier != gap_core::snapshot::TrustTier::T2 && d.trust_tier <= max_trust_tier
            })
            .map(|d| d.sanitized())
            .collect();
        out.sort_by(|a, b| a.node_id.cmp(&b.node_id));
        out.truncate(max_entries);
        Ok(out)
    }

    /// Converts a list of [`A2aStreamEvent`]s into NGC [`ProtoTaskStatus`] updates (`CMP-022`).
    ///
    /// # Errors
    ///
    /// Returns [`NgcErrorInfo`] on invalid wire state (`TASK_STATE_UNSPECIFIED`).
    pub fn decode_stream_events(events: &[A2aStreamEvent]) -> NgcResult<Vec<ProtoTaskStatus>> {
        let mut out = Vec::with_capacity(events.len());
        for (idx, ev) in events.iter().enumerate() {
            let seq = u64::try_from(idx + 1).unwrap_or(u64::MAX);
            match ev {
                A2aStreamEvent::Task(task) => {
                    out.push(a2a_task_to_proto_status(task, seq)?);
                }
                A2aStreamEvent::StatusUpdate {
                    task_id, status, ..
                } => {
                    let message = status
                        .message
                        .as_ref()
                        .and_then(|m| extract_text_or_json(&m.parts))
                        .unwrap_or_default();
                    out.push(ProtoTaskStatus {
                        task_id: task_id.clone(),
                        state: status.state.to_proto() as i32,
                        message,
                        artifacts: Vec::new(),
                        input_request: if status.state.is_interrupted() {
                            "A2A peer requested continuation input".to_owned()
                        } else {
                            String::new()
                        },
                        updated_at: None,
                        seq,
                        error: None,
                    });
                }
                A2aStreamEvent::ArtifactUpdate {
                    task_id, artifact, ..
                } => {
                    out.push(ProtoTaskStatus {
                        task_id: task_id.clone(),
                        state: A2aTaskState::Working.to_proto() as i32,
                        message: String::new(),
                        artifacts: vec![a2a_artifact_to_proto(artifact)?],
                        input_request: String::new(),
                        updated_at: None,
                        seq,
                        error: None,
                    });
                }
                A2aStreamEvent::ProgressUpdate {
                    task_id,
                    stage,
                    percent,
                    eta_secs,
                    preview_artifact,
                    checkpoint_token,
                    ..
                } => {
                    ev.validate().map_err(gap_error_to_ngc)?;
                    let state = match stage {
                        gap_core::artifact::MediaStage::Completed => A2aTaskState::Completed,
                        gap_core::artifact::MediaStage::Failed => A2aTaskState::Failed,
                        gap_core::artifact::MediaStage::Cancelled => A2aTaskState::Canceled,
                        _ => A2aTaskState::Working,
                    };
                    let mut msg = format!(
                        "stage={} percent={percent:.1}",
                        media_stage_as_wire_str(*stage)
                    );
                    if let Some(eta) = eta_secs {
                        msg.push_str(&format!(" eta_secs={eta}"));
                    }
                    if let Some(tok) = checkpoint_token {
                        msg.push_str(&format!(" checkpoint={tok}"));
                    }
                    let artifacts = match preview_artifact {
                        Some(preview) => {
                            let art = A2aArtifact {
                                artifact_id: preview.artifact_id.clone(),
                                name: Some("preview".to_owned()),
                                description: None,
                                parts: vec![A2aPart::ArtifactRef {
                                    artifact_ref: preview.clone(),
                                    media_type: preview.mime_type.clone(),
                                    metadata: BTreeMap::new(),
                                }],
                                metadata: BTreeMap::new(),
                                extensions: Vec::new(),
                            };
                            vec![a2a_artifact_to_proto(&art)?]
                        }
                        None => Vec::new(),
                    };
                    out.push(ProtoTaskStatus {
                        task_id: task_id.clone(),
                        state: state.to_proto() as i32,
                        message: msg,
                        artifacts,
                        input_request: String::new(),
                        updated_at: None,
                        seq,
                        error: None,
                    });
                }
                A2aStreamEvent::Message(_) => {}
            }
        }
        Ok(out)
    }

    fn build_description(&self) -> ConnectorDescription {
        let spec_hash = hex_encode(&blake3_hash(
            self.config.card.canonical_unsigned_json().as_bytes(),
        ));
        let mut seen_names = BTreeSet::new();
        let mut operations = Vec::with_capacity(self.config.card.skills.len());
        for skill in &self.config.card.skills {
            let op_name = unique_graphql_ident(&skill.id, &mut seen_names);
            operations.push(ProtoOperation {
                name: op_name,
                kind: ProtoOpKind::Task as i32,
                description: skill.description.clone(),
                input_schema: None,
                output_schema: None,
                side_effect_hint: SideEffectHint::SideEffectUnspecified as i32,
                idempotent_hint: false,
                supports_dry_run: false,
                compensation_operation: String::new(),
                examples: Vec::new(),
                cost_weight: 2,
                pagination: 0,
                key_fields: Vec::new(),
                annotations: HashMap::from([("a2a.skill_id".to_owned(), skill.id.clone())]),
            });
        }
        let schema_sdl =
            "type A2aTaskOutput {\n  taskId: String!\n  state: String!\n}\n".to_owned();

        ConnectorDescription {
            connector_id: self.config.connector_id.clone(),
            connector_version: self.config.card.version.clone(),
            ngc_version: NGC_WIRE_VERSION.to_owned(),
            protocol: ProtoProtocol::A2a as i32,
            spec_hash,
            capabilities: Some(ProtoCapabilities {
                tasks: true,
                ..ProtoCapabilities::default()
            }),
            limits: Some(ProtoLimits {
                max_batch_size: 0,
                max_in_flight: 32,
                max_page_size: 50,
                default_timeout_ms: self.config.default_timeout_ms,
                max_response_bytes: 4 * 1024 * 1024,
            }),
            schema_sdl,
            operations,
            meta: None,
            auth: None,
        }
    }
}

impl<T> Connector for A2aPeerConnector<T>
where
    T: A2aPeerTransport + 'static,
{
    async fn describe(
        &self,
        request: DescribeRequest,
        _scope: CallScope,
    ) -> NgcResult<DescribeResponse> {
        let desc = self.build_description();
        if !request.known_spec_hash.is_empty() && request.known_spec_hash == desc.spec_hash {
            return Ok(DescribeResponse {
                not_modified: true,
                description: None,
            });
        }
        Ok(DescribeResponse {
            not_modified: false,
            description: Some(desc),
        })
    }

    async fn query(
        &self,
        _request: QueryRequest,
        _scope: CallScope,
    ) -> NgcResult<BoxStream<QueryResponse>> {
        Err(NgcErrorInfo::new(
            NgcErrorCode::Unimplemented,
            "A2A outbound connector exposes TASK operations via StartTask",
        ))
    }

    async fn start_task(
        &self,
        request: StartTaskRequest,
        scope: CallScope,
    ) -> NgcResult<ProtoTaskStatus> {
        check_scope_ready(&scope)?;
        let _permit = try_acquire_in_flight(&self.in_flight, DEFAULT_A2A_MAX_IN_FLIGHT)?;
        let _skill_id = self.resolve_skill_operation(&request.operation)?;
        let trace = self.advance_scope_trace(&scope, request.ctx.as_ref())?;
        let (target_url, binding, iface_tenant) = self.select_interface()?;
        let headers = Self::sanitized_headers(&scope);
        let msg_json = to_json_string(&request).map_err(|e| {
            NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                format!("failed to encode StartTaskRequest payload: {}", e.message()),
            )
        })?;
        let parsed_req = JsonValue::parse(&msg_json).map_err(gap_error_to_ngc)?;
        let data_payload = parsed_req.get("message").cloned().unwrap_or_else(|| {
            let mut m = BTreeMap::new();
            m.insert(
                "operation".to_owned(),
                JsonValue::String(request.operation.clone()),
            );
            JsonValue::Object(m)
        });

        let msg_seq = self.msg_seq.fetch_add(1, Ordering::AcqRel);
        let mut msg_meta = BTreeMap::new();
        trace.insert_into(&mut msg_meta);
        let message = A2aMessage {
            message_id: format!("msg-out-{msg_seq}"),
            context_id: if request.context_id.is_empty() {
                None
            } else {
                Some(request.context_id.clone())
            },
            task_id: None,
            role: A2aRole::User,
            parts: vec![A2aPart::Data {
                data: data_payload,
                media_type: "application/json".to_owned(),
                metadata: BTreeMap::new(),
            }],
            metadata: msg_meta,
            extensions: vec![GAP_TRACE_EXT_URI.to_owned()],
            reference_task_ids: Vec::new(),
        };

        let mut req_body = BTreeMap::new();
        req_body.insert("message".to_owned(), message.to_json_value());
        if let Some(ref t) = iface_tenant {
            req_body.insert("tenant".to_owned(), JsonValue::String(t.clone()));
        }
        let body = match binding {
            AgentProtocolBinding::JsonRpc => {
                let mut rpc = BTreeMap::new();
                rpc.insert("jsonrpc".to_owned(), JsonValue::String("2.0".to_owned()));
                rpc.insert(
                    "id".to_owned(),
                    JsonValue::Int(i64::try_from(msg_seq).unwrap_or(i64::MAX)),
                );
                rpc.insert(
                    "method".to_owned(),
                    JsonValue::String("SendMessage".to_owned()),
                );
                rpc.insert("params".to_owned(), JsonValue::Object(req_body));
                JsonValue::Object(rpc)
            }
            AgentProtocolBinding::HttpJson | AgentProtocolBinding::Grpc => {
                JsonValue::Object(req_body)
            }
        };
        let envelope = A2aOutboundEnvelope {
            target_url,
            binding,
            interface_tenant: iface_tenant,
            headers,
            body,
        };
        let task = run_scoped(&scope, self.transport.send_message(&envelope)).await?;
        a2a_task_to_proto_status(&task, 1)
    }

    async fn get_task(
        &self,
        request: GetTaskRequest,
        scope: CallScope,
    ) -> NgcResult<ProtoTaskStatus> {
        check_scope_ready(&scope)?;
        let _permit = try_acquire_in_flight(&self.in_flight, DEFAULT_A2A_MAX_IN_FLIGHT)?;
        let (target_url, _, iface_tenant) = self.select_interface()?;
        let headers = Self::sanitized_headers(&scope);
        let task = run_scoped(
            &scope,
            self.transport.get_task(
                &target_url,
                iface_tenant.as_deref(),
                &headers,
                &request.task_id,
            ),
        )
        .await?;
        a2a_task_to_proto_status(&task, 1)
    }

    async fn cancel_task(
        &self,
        request: CancelTaskRequest,
        scope: CallScope,
    ) -> NgcResult<ProtoTaskStatus> {
        check_scope_ready(&scope)?;
        let _permit = try_acquire_in_flight(&self.in_flight, DEFAULT_A2A_MAX_IN_FLIGHT)?;
        let (target_url, _, iface_tenant) = self.select_interface()?;
        let headers = Self::sanitized_headers(&scope);
        let task = run_scoped(
            &scope,
            self.transport.cancel_task(
                &target_url,
                iface_tenant.as_deref(),
                &headers,
                &request.task_id,
            ),
        )
        .await?;
        a2a_task_to_proto_status(&task, 1)
    }

    async fn watch_task(
        &self,
        request: WatchTaskRequest,
        scope: CallScope,
    ) -> NgcResult<BoxStream<ProtoTaskStatus>> {
        check_scope_ready(&scope)?;
        let _permit = try_acquire_in_flight(&self.in_flight, DEFAULT_A2A_MAX_IN_FLIGHT)?;
        let (target_url, _, iface_tenant) = self.select_interface()?;
        let headers = Self::sanitized_headers(&scope);
        run_scoped(
            &scope,
            self.transport.watch_task(
                &target_url,
                iface_tenant.as_deref(),
                &headers,
                &request.task_id,
            ),
        )
        .await
    }
}

fn a2a_task_to_proto_status(task: &A2aTask, seq: u64) -> NgcResult<ProtoTaskStatus> {
    let mut artifacts = Vec::with_capacity(task.artifacts.len());
    for artifact in &task.artifacts {
        artifacts.push(a2a_artifact_to_proto(artifact)?);
    }
    let message = task
        .status
        .message
        .as_ref()
        .and_then(|m| extract_text_or_json(&m.parts))
        .unwrap_or_default();
    let input_request = if task.status.state.is_interrupted() {
        if message.is_empty() {
            "A2A peer requested input".to_owned()
        } else {
            message.clone()
        }
    } else {
        String::new()
    };
    Ok(ProtoTaskStatus {
        task_id: task.id.clone(),
        state: task.status.state.to_proto() as i32,
        message,
        artifacts,
        input_request,
        updated_at: None,
        seq,
        error: None,
    })
}

fn a2a_artifact_to_proto(artifact: &A2aArtifact) -> NgcResult<ProtoArtifact> {
    for part in &artifact.parts {
        if let A2aPart::ArtifactRef { artifact_ref, .. } = part {
            validate_a2a_artifact_ref(artifact_ref).map_err(gap_error_to_ngc)?;
        }
    }
    let mut obj = BTreeMap::new();
    obj.insert(
        "id".to_owned(),
        JsonValue::String(artifact.artifact_id.clone()),
    );
    if let Some(ref name) = artifact.name {
        obj.insert("name".to_owned(), JsonValue::String(name.clone()));
    }
    let media_type = artifact
        .parts
        .iter()
        .find_map(|p| match p {
            A2aPart::Data { media_type, .. } | A2aPart::ArtifactRef { media_type, .. } => {
                Some(media_type.clone())
            }
            A2aPart::Text { .. } => None,
        })
        .unwrap_or_else(|| "application/json".to_owned());
    obj.insert("mediaType".to_owned(), JsonValue::String(media_type));
    if let Some(first) = artifact.parts.first() {
        let part_to_json = |p: &A2aPart| match p {
            A2aPart::Data { data, .. } => data.clone(),
            A2aPart::Text { text, .. } => {
                let mut m = BTreeMap::new();
                m.insert("text".to_owned(), JsonValue::String(text.clone()));
                JsonValue::Object(m)
            }
            A2aPart::ArtifactRef { artifact_ref, .. } => {
                let mut m = BTreeMap::new();
                m.insert(
                    "artifactRef".to_owned(),
                    artifact_ref_to_json_value(artifact_ref),
                );
                JsonValue::Object(m)
            }
        };
        let mut data_map = match part_to_json(first) {
            JsonValue::Object(m) => m,
            other => {
                let mut wrap = BTreeMap::new();
                wrap.insert("value".to_owned(), other);
                wrap
            }
        };
        if artifact.parts.len() > 1 {
            let extra: Vec<JsonValue> = artifact.parts[1..].iter().map(part_to_json).collect();
            data_map.insert("additionalParts".to_owned(), JsonValue::Array(extra));
        }
        obj.insert("data".to_owned(), JsonValue::Object(data_map));
    }
    let json = JsonValue::Object(obj).to_jcs_string();
    from_json_slice::<ProtoArtifact>(json.as_bytes()).map_err(|e| {
        NgcErrorInfo::new(
            NgcErrorCode::Internal,
            format!(
                "failed to convert A2A artifact to Protobuf Artifact: {}",
                e.message()
            ),
        )
    })
}

fn extract_text_or_json(parts: &[A2aPart]) -> Option<String> {
    if parts.is_empty() {
        return None;
    }
    let joined: Vec<String> = parts
        .iter()
        .map(|part| match part {
            A2aPart::Text { text, .. } => text.clone(),
            A2aPart::Data { data, .. } => data.to_jcs_string(),
            A2aPart::ArtifactRef { artifact_ref, .. } => {
                artifact_ref_to_json_value(artifact_ref).to_jcs_string()
            }
        })
        .collect();
    Some(joined.join("\n"))
}

fn gap_error_to_ngc(err: GapError) -> NgcErrorInfo {
    let code = match err.code() {
        ErrorCode::LoopDetected | ErrorCode::HopLimit => NgcErrorCode::FailedPrecondition,
        ErrorCode::ValidationError | ErrorCode::ParseError => NgcErrorCode::InvalidArgument,
        ErrorCode::Unauthenticated => NgcErrorCode::Unauthenticated,
        ErrorCode::Forbidden | ErrorCode::TenantMismatch => NgcErrorCode::PermissionDenied,
        ErrorCode::TaskNotFound => NgcErrorCode::NotFound,
        ErrorCode::RateLimited => NgcErrorCode::ResourceExhausted,
        ErrorCode::Overloaded => NgcErrorCode::Unavailable,
        ErrorCode::DeadlineExceeded => NgcErrorCode::DeadlineExceeded,
        _ => NgcErrorCode::Internal,
    };
    NgcErrorInfo::new(code, format!("{}: {}", err.code(), err.message()))
}

fn unique_graphql_ident(raw: &str, seen: &mut BTreeSet<String>) -> String {
    let mut base = String::with_capacity(raw.len() + 2);
    for (idx, ch) in raw.chars().enumerate() {
        let valid = ch.is_ascii_alphanumeric() || ch == '_';
        if idx == 0 && ch.is_ascii_digit() {
            base.push('s');
        }
        base.push(if valid { ch } else { '_' });
    }
    if base.is_empty() {
        base.push_str("a2a_skill");
    } else if base.starts_with("__") {
        base.insert(0, 's');
    }
    if seen.insert(base.clone()) {
        return base;
    }
    let mut n = 2_u32;
    loop {
        let candidate = format!("{base}_{n}");
        if seen.insert(candidate.clone()) {
            return candidate;
        }
        n += 1;
    }
}
