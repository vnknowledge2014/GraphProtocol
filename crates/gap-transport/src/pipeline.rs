//! Typed 6-layer `tower` request pipeline:
//! `TransportMux -> Gateway -> Operation -> Authz -> Plan -> Exec`
//! (`spec/01-architecture.md` §5.1, `RUN-001`, `RUN-002`, `OPS-010`, `OPS-011`, `INV-01`).

use std::convert::Infallible;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use axum::body::Body;
use axum::http::{HeaderValue, Method, Request, Response, StatusCode, header};
use bytes::Bytes;
use gap_core::context::{Principal, TraceCtx};
use gap_core::error::{ErrorCode, GapError};
use gap_core::snapshot::Snapshot;
use gap_core::telemetry::tenant_bucket;
use gap_exec::{ExecLayer, ExecResponse};
use gap_plan::ir::{Plan, PlanCost, PlanNode};
use gap_plan::{CachedPlan, PlanConfig, plan_hash};
use gap_ql::{
    AllowAllVisibility, CostModelConfig, ExecutableDirectives, PersistedOperationId,
    ValidatedOperation, enforce_operation_cost,
};
use gap_sec::authz::{AuthzContext, CompiledPolicySet};
use gap_sec::crypto::{blake3_hash, hex_encode};
use tokio::sync::mpsc;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tower::{Layer, Service};
use tracing::Instrument as _;

use crate::app::{AppState, BuiltinExecRequest, RequestCorrelation};
use crate::gateway::{
    AdmissionGuard, AdmissionOutcome, authenticate_headers, check_post_content_type,
    compute_request_deadline, read_body_bounded, resolve_request_id, resolve_trace_context,
};
use crate::m8_runtime::{
    AuthzOutcome, OperationDispatchKind, RuntimeExecAttribution, apply_authz_outcome_to_response,
    classify_operation, evaluate_authz, execute_direct_mutation_with_attribution,
    execute_direct_mutation_with_root_merge, execute_pipeline_stage,
    standard_query_runtime_attribution,
};
use crate::metrics::RouteLabel;
use crate::operation::{
    CONTENT_TYPE_APPLICATION_JSON, CONTENT_TYPE_GRAPHQL_RESPONSE_JSON, NegotiatedMedia,
    ParsedHttpGraphqlRequest, canonical_variables_hash, compute_pre_execution_visibility_hash,
    exec_response_to_graphql_response_with_redactor, extract_gap_request_extensions,
    graphql_request_error_status, negotiate_accept, parse_get_query_params, parse_post_json_body,
    persisted_id_bytes, prepare_http_operation_cached_with_pre_resolved, retry_after_seconds,
    serialize_errors_envelope_with_redactor, serialize_exec_response_envelope_with_redactor,
    transport_origin_label,
};
use crate::sse::{
    SseStreamHandle, build_sse_response, format_sse_next, send_next_and_complete,
    sse_request_error_response_with_redactor,
};

/// Error produced by a pipeline stage before GraphQL execution starts.
#[derive(Debug, Clone)]
pub enum PipelineError {
    /// Transport/HTTP/auth/admission failure (`401`, `403`, `405`, `406`, `413`, `415`, `429`, `503`).
    Transport {
        /// HTTP status code.
        status: StatusCode,
        /// Optional `Allow` header value for `405`.
        allow: Option<&'static str>,
        /// Structured GAP error (`extensions.code`, `retry`).
        error: GapError,
    },
    /// GraphQL request-level parse (`400`) or validation/resolution (`422`) failure (`ADR-023`).
    GraphqlRequest {
        /// `400` for JSON/GraphQL syntax failure; `422` for validation, coercion, limits, or persisted lookup.
        status: StatusCode,
        /// One or more structured GAP errors (`data` omitted).
        errors: Vec<GapError>,
    },
}

/// Output produced by [`TransportExecService`] (`Layer 6`).
#[derive(Debug)]
pub enum PipelineOutput {
    /// Assembled JSON response payload (`application/graphql-response+json` or `application/json`).
    Assembled(AssembledPayload),
    /// Open bounded `graphql-sse` event stream (`text/event-stream`).
    Sse(SseStreamHandle),
}

/// Typed input to `TransportMuxService` (`Layer 1`).
#[derive(Debug)]
pub struct TransportMuxRequest {
    /// Matched closed route label.
    pub route: RouteLabel,
    /// Raw incoming HTTP request.
    pub request: Request<Body>,
}

/// Typed input to `GatewayService` (`Layer 2`).
#[derive(Debug)]
pub struct GatewayRequest {
    /// Matched closed route label.
    pub route: RouteLabel,
    /// Validated or minted correlation request ID (`X-Request-Id`).
    pub request_id: String,
    /// W3C trace context (`OPS-010`).
    pub trace: TraceCtx,
    /// Negotiated response format (`Accept`).
    pub media: NegotiatedMedia,
    /// Root `gap.request` span handle for recording downstream attributes (`OPS-010`).
    pub request_span: tracing::Span,
    /// Request cancellation token cancelled on client disconnect / future drop (`RUN-031`).
    pub cancel: CancellationToken,
    /// Raw incoming HTTP request.
    pub request: Request<Body>,
}

/// Typed input to `OperationService` (`Layer 3`), carrying the single pinned [`Snapshot`] (`INV-01`).
#[derive(Debug, Clone)]
pub struct OperationRequest {
    /// Validated/minted request ID.
    pub request_id: String,
    /// W3C trace context.
    pub trace: TraceCtx,
    /// Negotiated response media type.
    pub media: NegotiatedMedia,
    /// Root `gap.request` span handle.
    pub request_span: tracing::Span,
    /// Authenticated caller principal (`SEC-010`).
    pub principal: Principal,
    /// Single pinned [`Snapshot`] for the lifetime of this request (`INV-01`).
    pub snapshot: Arc<Snapshot>,
    /// Is this an HTTP `GET` request?
    pub is_get: bool,
    /// Raw query string from URI (for `GET`).
    pub raw_uri_query: Option<String>,
    /// Bounded raw body bytes (for `POST`).
    pub body_bytes: Bytes,
    /// Cancellation token coupled to connection drop.
    pub cancel: CancellationToken,
    /// Optional `Idempotency-Key` HTTP header (`RUN-073`).
    pub idempotency_key: Option<String>,
    /// Derived cryptographic session identifier for risk tracking (`SEC-084`).
    pub auth_session_id: String,
    /// Internal task-step variable names whose resolved runtime values are non-null and may be
    /// promoted on the parsed AST (`FLOW-003`, `FLOW-004`).
    #[doc(hidden)]
    pub promote_non_null_vars: std::collections::BTreeSet<String>,
    /// Pre-parsed direct request bypassing wire JSON serialization (`RUN-106`).
    #[doc(hidden)]
    pub direct_request: Option<ParsedHttpGraphqlRequest>,
    /// When `true`, skips JSON wire byte serialization and populates `direct_response` (`RUN-106`).
    #[doc(hidden)]
    pub skip_wire_serialization: bool,
}

/// Typed input to `AuthzService` (`Layer 4`).
#[derive(Debug, Clone)]
pub struct AuthzRequest {
    /// Validated/minted request ID.
    pub request_id: String,
    /// W3C trace context.
    pub trace: TraceCtx,
    /// Negotiated response media type.
    pub media: NegotiatedMedia,
    /// Root `gap.request` span handle.
    pub request_span: tracing::Span,
    /// Authenticated caller principal (`SEC-010`).
    pub principal: Principal,
    /// Single pinned [`Snapshot`] (`INV-01`).
    pub snapshot: Arc<Snapshot>,
    /// Parsed HTTP GraphQL request parameters.
    pub http_req: ParsedHttpGraphqlRequest,
    /// Canonical SHA-256 operation identifier.
    pub operation_id: PersistedOperationId,
    /// Whether the operation came from the persisted store.
    pub is_registered: bool,
    /// Validated `apollo-compiler` executable operation and coerced variables.
    pub validated: ValidatedOperation,
    /// Extracted executable directives (`@budget`, `@dryRun`, `@format`).
    pub directives: ExecutableDirectives,
    /// Optional caller cost budget (`costUnits`).
    pub client_cost_budget: Option<u32>,
    /// Whether the caller set any budget or requested `tokensEstimate` (`GQL-050`).
    pub include_tokens_estimate: bool,
    /// Computed monotonic request deadline (`RUN-030`).
    pub deadline: Instant,
    /// Cancellation token coupled to connection drop.
    pub cancel: CancellationToken,
    /// Whether the operation selects `gap.pipeline` or `gap.runPipeline`.
    pub is_pipeline: bool,
    /// Whether the caller opted into `executionReceipt` (`REC-006`).
    pub request_receipt: bool,
    /// Whether `executionReceipt` appeared in `extensions.gap.requires` (`REC-006`).
    pub requires_receipt: bool,
    /// Optional `extensions.gap.dryRun`.
    pub dry_run: Option<bool>,
    /// Optional `extensions.gap.approval`.
    pub approval: Option<serde_json::Value>,
    /// Optional `extensions.gap.contextId`.
    pub context_id: Option<String>,
    /// Optional `Idempotency-Key`.
    pub idempotency_key: Option<String>,
    /// Derived cryptographic session identifier.
    pub auth_session_id: String,
    /// Optional pre-parse `ResponseCache` fast-path key carried through to caching on miss (`RUN-108`).
    #[doc(hidden)]
    pub pre_parse_fast_path_key: Option<crate::response_cache::PreParseFastPathKey>,
    /// Skip UTF-8 wire serialization on assembly (`RUN-106`).
    #[doc(hidden)]
    pub skip_wire_serialization: bool,
}

/// Typed input to `PlanService` (`Layer 5`).
#[derive(Debug, Clone)]
pub struct PlanStageRequest {
    /// Authorized request payload.
    pub inner: AuthzRequest,
    /// Cedar evaluation outcome and dispatch kind.
    pub authz_outcome: AuthzOutcome,
}

/// Typed input to `TransportExecService` (`Layer 6`).
#[derive(Debug, Clone)]
pub struct ExecStageRequest {
    /// Validated/minted request ID.
    pub request_id: String,
    /// Single pinned [`Snapshot`] (`INV-01`).
    pub snapshot: Arc<Snapshot>,
    /// Compiled/cached execution plan (`RUN-014`).
    pub cached_plan: CachedPlan,
    /// Caller-supplied raw JSON variables map.
    pub variables: serde_json::Map<String, serde_json::Value>,
    /// Whether to include `tokensEstimate` in `extensions.gap` (`GQL-050`).
    pub include_tokens_estimate: bool,
    /// Whether the caller negotiated `text/event-stream` (`graphql-sse`).
    pub sse_mode: bool,
    /// Monotonic request deadline (`RUN-030`).
    pub deadline: Instant,
    /// Cancellation token coupled to connection drop (`RUN-031`).
    pub cancel: CancellationToken,
    /// Authenticated caller principal.
    pub principal: Principal,
    /// Optional GraphQL operation name.
    pub operation_name: Option<String>,
    /// Dispatch category (`StandardQuery`, `Pipeline`, `DirectMutation`, `Builtin`).
    pub dispatch_kind: OperationDispatchKind,
    /// Cedar evaluation report & policy outcome.
    pub authz_outcome: AuthzOutcome,
    /// Evaluated Cedar `AuthzContext`.
    pub authz_context: AuthzContext,
    /// Validated executable operation.
    pub validated: ValidatedOperation,
    /// Extracted executable directives.
    pub directives: ExecutableDirectives,
    /// Pinned Cedar compiled policy set.
    pub policy: Option<Arc<CompiledPolicySet>>,
    /// Whether to attach `executionReceipt`.
    pub request_receipt: bool,
    /// Optional `extensions.gap.dryRun`.
    pub dry_run: Option<bool>,
    /// Optional `extensions.gap.approval`.
    pub approval: Option<serde_json::Value>,
    /// Optional `extensions.gap.contextId`.
    pub context_id: Option<String>,
    /// Optional `Idempotency-Key`.
    pub idempotency_key: Option<String>,
    /// Derived cryptographic session identifier.
    pub auth_session_id: String,
    /// Optional pre-parse `ResponseCache` fast-path key carried through to caching on miss (`RUN-108`).
    #[doc(hidden)]
    pub pre_parse_fast_path_key: Option<crate::response_cache::PreParseFastPathKey>,
    /// Skip UTF-8 wire serialization on assembly (`RUN-106`).
    #[doc(hidden)]
    pub skip_wire_serialization: bool,
}

/// Assembled wire payload produced by `TransportExecService` under `gap.assemble`.
#[derive(Debug, Clone)]
pub struct AssembledPayload {
    /// Raw execution response from `gap_exec::ExecLayer`.
    pub exec_response: ExecResponse,
    /// Serialized UTF-8 JSON wire body.
    pub body_bytes: Bytes,
    /// Zero-copy structured [`gap_core::traits::GraphqlResponse`] populated when `skip_wire_serialization = true` (`RUN-106`).
    #[doc(hidden)]
    pub direct_response: Option<Box<gap_core::traits::GraphqlResponse>>,
    /// Runtime execution attribution for task-step provenance and VC receipt construction.
    pub runtime_attribution: Option<RuntimeExecAttribution>,
}

/// Builds a transport/auth HTTP error response (`Content-Type: application/json; charset=utf-8`,
/// omitting `"data"` per `ADR-023`, scrubbed per `SEC-041`).
#[must_use]
pub fn build_transport_error_response(
    status: StatusCode,
    allow: Option<&'static str>,
    error: GapError,
    request_id: &str,
) -> Response<Body> {
    build_transport_error_response_with_redactor(status, allow, error, request_id, None)
}

/// Builds a transport/auth HTTP error response scrubbing error messages through `redactor`
/// (`ADR-023`, `ADR-034`, `SEC-041`, `INV-15`).
#[must_use]
pub fn build_transport_error_response_with_redactor(
    status: StatusCode,
    allow: Option<&'static str>,
    error: GapError,
    request_id: &str,
    redactor: Option<&gap_sec::vault::Redactor>,
) -> Response<Body> {
    let retry_after = matches!(
        status,
        StatusCode::TOO_MANY_REQUESTS | StatusCode::SERVICE_UNAVAILABLE
    )
    .then(|| retry_after_seconds(error.retry().after_ms));

    let body_bytes = serialize_errors_envelope_with_redactor(vec![error], request_id, redactor);
    let mut resp = Response::new(Body::from(body_bytes));
    *resp.status_mut() = status;

    let headers = resp.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(CONTENT_TYPE_APPLICATION_JSON),
    );
    if status == StatusCode::UNAUTHORIZED {
        headers.insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
    }
    if let Some(allow_methods) = allow {
        headers.insert(header::ALLOW, HeaderValue::from_static(allow_methods));
    }
    if let Some(secs) = retry_after
        && let Ok(hv) = HeaderValue::from_str(&secs.to_string())
    {
        headers.insert(header::RETRY_AFTER, hv);
    }
    resp
}

/// Builds a GraphQL request-level `400`/`422` error response (`Content-Type: application/graphql-response+json`,
/// omitting `"data"` per `ADR-023` and `GraphQLOverHTTP.md` L455–458).
#[must_use]
pub fn build_graphql_request_error_response(
    status: StatusCode,
    errors: Vec<GapError>,
    request_id: &str,
) -> Response<Body> {
    build_graphql_request_error_response_with_redactor(status, errors, request_id, None)
}

/// Builds a GraphQL request-level `400`/`422` error response scrubbing error messages through
/// `redactor` (`ADR-023`, `ADR-034`, `SEC-041`, `INV-15`).
#[must_use]
pub fn build_graphql_request_error_response_with_redactor(
    status: StatusCode,
    errors: Vec<GapError>,
    request_id: &str,
    redactor: Option<&gap_sec::vault::Redactor>,
) -> Response<Body> {
    let body_bytes = serialize_errors_envelope_with_redactor(errors, request_id, redactor);
    let mut resp = Response::new(Body::from(body_bytes));
    *resp.status_mut() = status;
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(CONTENT_TYPE_GRAPHQL_RESPONSE_JSON),
    );
    resp
}

/// `tower::Layer` wrapping an inner service with `TransportMuxService` (`Layer 1`).
#[derive(Clone, Debug)]
pub struct TransportMuxLayer {
    /// Shared application state.
    pub state: Arc<AppState>,
}

/// `tower::Service` implementing `TransportMux` (`Layer 1`).
#[derive(Clone, Debug)]
pub struct TransportMuxService<S> {
    /// Shared application state.
    pub state: Arc<AppState>,
    /// Inner `Gateway` service.
    pub inner: S,
}

impl<S> Layer<S> for TransportMuxLayer {
    type Service = TransportMuxService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        TransportMuxService {
            state: Arc::clone(&self.state),
            inner,
        }
    }
}

/// `tower::Layer` wrapping an inner service with `GatewayService` (`Layer 2`).
#[derive(Clone, Debug)]
pub struct GatewayLayer {
    /// Shared application state.
    pub state: Arc<AppState>,
}

/// `tower::Service` implementing `Gateway` (`Layer 2`).
#[derive(Clone, Debug)]
pub struct GatewayService<S> {
    /// Shared application state.
    pub state: Arc<AppState>,
    /// Inner `Operation` service.
    pub inner: S,
}

impl<S> Layer<S> for GatewayLayer {
    type Service = GatewayService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        GatewayService {
            state: Arc::clone(&self.state),
            inner,
        }
    }
}

/// `tower::Layer` wrapping an inner service with `OperationService` (`Layer 3`).
#[derive(Clone, Debug)]
pub struct OperationLayer {
    /// Shared application state.
    pub state: Arc<AppState>,
}

/// `tower::Service` implementing `Operation` (`Layer 3`).
#[derive(Clone, Debug)]
pub struct OperationService<S> {
    /// Shared application state.
    pub state: Arc<AppState>,
    /// Inner `Authz` service.
    pub inner: S,
}

impl<S> Layer<S> for OperationLayer {
    type Service = OperationService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        OperationService {
            state: Arc::clone(&self.state),
            inner,
        }
    }
}

/// `tower::Layer` wrapping an inner service with `AuthzService` (`Layer 4`).
#[derive(Clone, Debug)]
pub struct AuthzLayer {
    /// Shared application state.
    pub state: Arc<AppState>,
}

/// `tower::Service` implementing `Authz` (`Layer 4` stub: allow in `Dev`, deny in `Prod`).
#[derive(Clone, Debug)]
pub struct AuthzService<S> {
    /// Shared application state.
    pub state: Arc<AppState>,
    /// Inner `Plan` service.
    pub inner: S,
}

impl<S> Layer<S> for AuthzLayer {
    type Service = AuthzService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        AuthzService {
            state: Arc::clone(&self.state),
            inner,
        }
    }
}

/// `tower::Layer` wrapping an inner service with `PlanService` (`Layer 5`).
#[derive(Clone, Debug)]
pub struct PlanLayer {
    /// Shared application state.
    pub state: Arc<AppState>,
}

/// `tower::Service` implementing `Plan` (`Layer 5`).
#[derive(Clone, Debug)]
pub struct PlanService<S> {
    /// Shared application state.
    pub state: Arc<AppState>,
    /// Inner `Exec` service.
    pub inner: S,
}

impl<S> Layer<S> for PlanLayer {
    type Service = PlanService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        PlanService {
            state: Arc::clone(&self.state),
            inner,
        }
    }
}

/// `tower::Service` implementing `Exec` + `Assemble` (`Layer 6`).
#[derive(Clone, Debug)]
pub struct TransportExecService {
    /// Shared application state.
    pub state: Arc<AppState>,
}

fn field_classification_is_sensitive(
    schema: &apollo_compiler::Schema,
    type_name: &str,
    field_name: &str,
) -> bool {
    let type_sensitive = |ty: &str| -> bool {
        let dirs = match schema.types.get(ty) {
            Some(apollo_compiler::schema::ExtendedType::Object(o)) => &o.directives,
            Some(apollo_compiler::schema::ExtendedType::Interface(i)) => &i.directives,
            Some(apollo_compiler::schema::ExtendedType::Union(u)) => &u.directives,
            _ => return false,
        };
        dirs.iter()
            .any(|d| matches!(d.name.as_str(), "pii" | "auth"))
    };
    if type_sensitive(type_name) {
        return true;
    }
    let field_def = match schema.types.get(type_name) {
        Some(apollo_compiler::schema::ExtendedType::Object(o)) => {
            o.fields.get(field_name).map(|f| &f.node)
        }
        Some(apollo_compiler::schema::ExtendedType::Interface(i)) => {
            i.fields.get(field_name).map(|f| &f.node)
        }
        _ => None,
    };
    field_def.is_some_and(|fd| {
        fd.directives
            .iter()
            .any(|d| matches!(d.name.as_str(), "pii" | "auth"))
            || type_sensitive(fd.ty.inner_named_type().as_str())
    })
}

async fn execute_and_assemble(state: Arc<AppState>, req: ExecStageRequest) -> AssembledPayload {
    let exec_span = tracing::info_span!("gap.exec", gap.generation = req.snapshot.generation);
    let mut cached_pre_wire: Option<Bytes> = None;
    let mut cache_insert_info: Option<(
        crate::response_cache::ResponseCacheKey,
        crate::response_cache::ResponseCacheEntryMeta,
        Option<crate::response_cache::BranchEpochSnapshot>,
    )> = None;
    let mut pre_columnar_resp: Option<ExecResponse> = None;
    let (mut exec_response, runtime_attribution) = async {
        match req.dispatch_kind {
            OperationDispatchKind::Pipeline => (execute_pipeline_stage(&state, &req).await, None),
            OperationDispatchKind::DirectMutation => {
                let (resp, attr) = execute_direct_mutation_with_attribution(&state, &req).await;
                (resp, Some(attr))
            }
            OperationDispatchKind::Builtin => {
                let is_mutation = req
                    .validated
                    .operation()
                    .is_some_and(|op| op.operation_type.is_mutation());
                if is_mutation
                    && let Some(branch_val) =
                        crate::m8_runtime::strip_builtin_and_skipped_root_selections(
                            &req.validated,
                            &req.variables,
                            true,
                        )
                {
                    if crate::m8_runtime::has_active_builtin_operation(
                        &req.snapshot.schema,
                        &req.validated,
                        &req.variables,
                    ) {
                        return (
                            ExecResponse {
                                data: None,
                                errors: vec![gap_exec::exec::GraphqlError::new(
                                    ErrorCode::UnsupportedFeature,
                                    "mixing direct branch mutations with built-in GAP mutations in a single Mutation operation is unsupported",
                                )],
                                extensions: gap_exec::exec::GapExtensions {
                                    generation: req.snapshot.generation,
                                    cost: gap_exec::exec::CostSummary {
                                        planned: req.cached_plan.request_cost.planned_cost,
                                        actual: 0,
                                    },
                                    partial: false,
                                    receipt: None,
                                    provenance: Vec::new(),
                                },
                            },
                            None,
                        );
                    }
                    let active_roots = req
                        .validated
                        .operation()
                        .and_then(|op| {
                            let op_sels: Vec<&apollo_compiler::executable::Selection> =
                                op.selection_set.selections.iter().collect();
                            crate::m8_runtime::collect_active_graphql_fields(
                                &req.snapshot.schema,
                                &req.validated.document,
                                req.snapshot
                                    .schema
                                    .schema_definition
                                    .mutation
                                    .as_ref()
                                    .map_or("Mutation", |n| n.as_str()),
                                &op_sels,
                                &req.variables,
                            )
                            .ok()
                        })
                        .unwrap_or_default();
                    let mut branch_req = req.clone();
                    branch_req.validated = branch_val;
                    branch_req.dispatch_kind = OperationDispatchKind::DirectMutation;
                    let (mut_resp, attr) = execute_direct_mutation_with_root_merge(
                        &state,
                        &branch_req,
                        |mut_resp| {
                            let mut root = serde_json::Map::new();
                            let mut branch_map = match mut_resp.data.take() {
                                Some(serde_json::Value::Object(m)) => m,
                                _ => serde_json::Map::new(),
                            };
                            for rf in &active_roots {
                                if rf.name == "__typename" {
                                    root.insert(
                                        rf.response_key.clone(),
                                        serde_json::Value::String("Mutation".to_owned()),
                                    );
                                } else if rf.name == "gap" {
                                    let mut gap_wrapper = serde_json::Map::new();
                                    if let Ok(subs) = crate::m8_runtime::collect_active_graphql_fields(
                                        &req.snapshot.schema,
                                        &req.validated.document,
                                        "GapMutation",
                                        &rf.child_selections,
                                        &req.variables,
                                    ) {
                                        for sf in subs {
                                            if sf.name == "__typename" {
                                                gap_wrapper.insert(
                                                    sf.response_key,
                                                    serde_json::Value::String(
                                                        "GapMutation".to_owned(),
                                                    ),
                                                );
                                            }
                                        }
                                    }
                                    root.insert(
                                        rf.response_key.clone(),
                                        serde_json::Value::Object(gap_wrapper),
                                    );
                                } else if let Some(v) = branch_map.remove(&rf.response_key) {
                                    root.insert(rf.response_key.clone(), v);
                                }
                            }
                            if root.is_empty() && !branch_map.is_empty() {
                                root = branch_map;
                            }
                            mut_resp.data = if root.is_empty() && !mut_resp.errors.is_empty() {
                                None
                            } else {
                                Some(serde_json::Value::Object(root))
                            };
                        },
                    )
                    .await;
                    return (mut_resp, Some(attr));
                }
                let mut resp = if let Some(ref hook) = state.builtin_dispatcher {
                    let approval_proofs = req
                        .approval
                        .as_ref()
                        .map(crate::m8_runtime::extract_approval_proofs)
                        .unwrap_or_default();
                    hook.execute_builtin(BuiltinExecRequest {
                        request_id: &req.request_id,
                        principal: &req.principal,
                        snapshot: &req.snapshot,
                        validated: &req.validated,
                        raw_variables: &req.variables,
                        persisted_store: state.persisted_store.as_ref(),
                        request_receipt: req.request_receipt
                            && state.receipt_config.receipts_enabled,
                        sync_read_receipts: state.receipt_config.sync_read_receipts,
                        deadline: req.deadline,
                        cancel: req.cancel.clone(),
                        limits: state.config.exec,
                        approval_proofs,
                        idempotency_key: req.idempotency_key.as_deref(),
                        context_id: req.context_id.as_deref(),
                    })
                    .await
                    .unwrap_or_else(|| ExecResponse {
                        data: None,
                        errors: vec![gap_exec::exec::GraphqlError::new(
                            ErrorCode::UnsupportedFeature,
                            "requested built-in GAP operation is not supported",
                        )],
                        extensions: gap_exec::exec::GapExtensions {
                            generation: req.snapshot.generation,
                            cost: gap_exec::exec::CostSummary {
                                planned: req.cached_plan.request_cost.planned_cost,
                                actual: 0,
                            },
                            partial: false,
                            receipt: None,
                            provenance: Vec::new(),
                        },
                    })
                } else {
                    ExecResponse {
                        data: None,
                        errors: vec![gap_exec::exec::GraphqlError::new(
                            ErrorCode::UnsupportedFeature,
                            "built-in GAP dispatcher is not configured",
                        )],
                        extensions: gap_exec::exec::GapExtensions {
                            generation: req.snapshot.generation,
                            cost: gap_exec::exec::CostSummary {
                                planned: req.cached_plan.request_cost.planned_cost,
                                actual: 0,
                            },
                            partial: false,
                            receipt: None,
                            provenance: Vec::new(),
                        },
                    }
                };
                let has_branch_plan = !matches!(
                    req.cached_plan.plan.root,
                    PlanNode::Parallel { ref nodes } if nodes.is_empty()
                );
                let (
                    peer_receipts,
                    branch_bindings,
                    extra_branches,
                    extra_taint,
                    extra_sub_receipts,
                ) = if has_branch_plan {
                        let redactor = crate::m8_runtime::build_transport_redactor(&state, &req);
                        let exec_layer = ExecLayer::new(state.current_registry())
                            .with_clock(Arc::clone(&state.clock))
                            .with_redactor(redactor)
                            .with_secret_redactor(Arc::clone(&state.secret_redactor));
                        let coerced_vars =
                            crate::m8_runtime::coerced_vars_map(&*req.validated.coerced_variables);
                        let mut branch_req = req.clone();
                        if let Some(branch_val) =
                            crate::m8_runtime::strip_builtin_and_skipped_root_selections(
                                &req.validated,
                                &coerced_vars,
                                true,
                            )
                        {
                            branch_req.validated = branch_val;
                        }
                        let (mut branch_resp, prs, branch_bindings) =
                            if req.request_receipt && state.receipt_config.receipts_enabled {
                                let collector = gap_ngc_sdk::peer::PeerReceiptCollector::new();
                                let collector_inner = collector.clone();
                                let (bresp, bindings) =
                                    gap_ngc_sdk::peer::scope_peer_receipt_collection(
                                        collector,
                                        crate::m8_runtime::execute_standard_plan_with_executed_branches(
                                            &state,
                                            &exec_layer,
                                            &branch_req,
                                        ),
                                    )
                                    .await;
                                (bresp, collector_inner.drain(), bindings)
                            } else {
                                let (bresp, bindings) =
                                    crate::m8_runtime::execute_standard_plan_with_executed_branches(
                                        &state,
                                        &exec_layer,
                                        &branch_req,
                                    )
                                    .await;
                                (bresp, Vec::new(), bindings)
                            };
                        apply_authz_outcome_to_response(
                            &req.authz_outcome,
                            &req.snapshot.schema,
                            &mut branch_resp,
                        );
                        if let Some(serde_json::Value::Object(bmap)) = branch_resp.data {
                            let target = resp.data.get_or_insert_with(|| {
                                serde_json::Value::Object(serde_json::Map::new())
                            });
                            if let serde_json::Value::Object(rmap) = target {
                                for (k, v) in bmap {
                                    rmap.entry(k).or_insert(v);
                                }
                            }
                        }
                        resp.errors.extend(branch_resp.errors);
                        resp.extensions
                            .provenance
                            .extend(branch_resp.extensions.provenance);
                        for b in &branch_bindings {
                            if !resp.extensions.provenance.iter().any(|p| {
                                p.step_id.is_none()
                                    && p.branch == b.branch_id
                                    && p.operation.as_deref() == Some(b.operation_id.as_str())
                            }) {
                                resp.extensions.provenance.push(
                                    gap_exec::exec::ResponseProvenance {
                                        step_id: None,
                                        field: None,
                                        branch: b.branch_id.clone(),
                                        operation: Some(b.operation_id.clone()),
                                        trust: b.trust_tier.clone(),
                                    },
                                );
                            }
                        }
                        resp.extensions.cost.actual = resp
                            .extensions
                            .cost
                            .actual
                            .saturating_add(branch_resp.extensions.cost.actual);
                        let nested_partial = resp.extensions.partial;
                        gap_exec::response::refresh_response_partial(&mut resp, nested_partial);
                        let mut ex_branches = Vec::new();
                        let mut ex_taint = gap_sec::audit::receipt::TaintSummary::default();
                        let mut ex_subs = Vec::new();
                        if req.request_receipt
                            && state.receipt_config.receipts_enabled
                            && let Some(existing_rcp) = resp.extensions.receipt.take()
                            && existing_rcp.get("credentialSubject").is_some()
                            && let Some(ref sk) = state.receipt_config.signing_key
                            && let Ok(vk) = sk.verifying_key()
                            && let Ok(raw_json) = serde_json::to_string(&existing_rcp)
                            && let Ok(verified) = gap_sec::audit::receipt::verify_execution_receipt_json(
                                &raw_json,
                                &vk,
                                &gap_sec::audit::receipt::ReceiptVerifyOptions::default(),
                            )
                        {
                            ex_branches.extend(verified.receipt.credential_subject.branches);
                            if let Some(ts) = verified.receipt.credential_subject.taint_summary {
                                ex_taint.untrusted_input |= ts.untrusted_input;
                                ex_taint.sensitive_access |= ts.sensitive_access;
                            }
                            if let Some(subs) = verified.receipt.credential_subject.sub_receipts {
                                ex_subs.extend(subs);
                            }
                        }
                        (prs, branch_bindings, ex_branches, ex_taint, ex_subs)
                    } else {
                        (
                            Vec::new(),
                            Vec::new(),
                            Vec::new(),
                            gap_sec::audit::receipt::TaintSummary::default(),
                            Vec::new(),
                        )
                    };
                let attr = if has_branch_plan {
                    let mut a = standard_query_runtime_attribution(&req, &resp, &branch_bindings);
                    a.branches.extend(extra_branches.clone());
                    a.taint.untrusted_input |= extra_taint.untrusted_input;
                    a.taint.sensitive_access |= extra_taint.sensitive_access;
                    a.taint.side_effect |= extra_taint.side_effect;
                    Some(a)
                } else {
                    None
                };
                if resp.extensions.cost.actual > 0 || has_branch_plan {
                    crate::m8_runtime::attach_standard_receipt_with_extra(
                        &state,
                        &req,
                        &mut resp,
                        is_mutation,
                        &peer_receipts,
                        has_branch_plan.then_some(branch_bindings.as_slice()),
                        &extra_branches,
                        extra_taint,
                        &extra_sub_receipts,
                    );
                }
                (resp, attr)
            }
            OperationDispatchKind::BranchSubscription => (
                ExecResponse {
                    data: None,
                    errors: vec![gap_exec::exec::GraphqlError::new(
                        ErrorCode::UnsupportedFeature,
                        "GraphQL subscriptions require Accept: text/event-stream (graphql-sse)",
                    )],
                    extensions: gap_exec::GapExtensions {
                        generation: req.snapshot.generation,
                        cost: gap_exec::CostSummary {
                            planned: req.cached_plan.request_cost.planned_cost,
                            actual: 0,
                        },
                        partial: false,
                        receipt: None,
                        provenance: Vec::new(),
                    },
                },
                None,
            ),
            OperationDispatchKind::StandardQuery => {
                let is_query_op = req
                    .validated
                    .operation()
                    .is_some_and(|op| op.operation_type.is_query());
                let planned_branches = crate::m8_runtime::collect_executed_branches_from_plan(
                    &req.snapshot,
                    &req.cached_plan.plan.root,
                    &req.variables,
                    &req.authz_outcome,
                );
                let planned_has_t2 = planned_branches.iter().any(|b| b.trust_tier == "T2");
                let planned_has_cua = planned_branches.iter().any(|b| {
                    req.snapshot.branches.values().any(|desc| {
                        desc.id.as_str() == b.branch_id
                            && desc.protocol == gap_core::snapshot::Protocol::Custom
                            && matches!(desc.endpoint.transport.as_str(), "browser" | "computer")
                    })
                });
                let cache_eligible_pre = state.response_cache.is_enabled()
                    && is_query_op
                    && !req.request_receipt
                    && !req.authz_context.tainted_dataflow
                    && req.dry_run != Some(true)
                    && !planned_has_t2
                    && !planned_has_cua;
                let planned_branch_ids: std::collections::BTreeSet<gap_core::ids::BranchId> =
                    planned_branches
                        .iter()
                        .filter_map(|b| gap_core::ids::BranchId::new(&b.branch_id).ok())
                        .collect();
                let cache_key =
                    cache_eligible_pre.then(|| crate::operation::build_response_cache_key(&req));
                let pre_exec_epochs = cache_key.as_ref().map(|_| {
                    state
                        .response_cache
                        .capture_branch_epochs(&req.principal.tenant, &planned_branch_ids)
                });

                if let Some(ref key) = cache_key
                    && let Some((cached_resp_arc, wire_opt)) =
                        state.response_cache.get_with_wire(key)
                {
                    state
                        .metrics
                        .record_response_cache(crate::response_cache::ResponseCacheStatus::Hit);
                    let mut cached_resp = (*cached_resp_arc).clone();
                    cached_resp.extensions.generation = req.snapshot.generation;
                    cached_pre_wire = wire_opt;
                    let attr =
                        standard_query_runtime_attribution(&req, &cached_resp, &planned_branches);
                    (cached_resp, Some(attr))
                } else {
                    if cache_key.is_some() {
                        state
                            .metrics
                            .record_response_cache(crate::response_cache::ResponseCacheStatus::Miss);
                    }
                    let redactor = crate::m8_runtime::build_transport_redactor(&state, &req);
                    let mut exec_layer = ExecLayer::new(state.current_registry())
                        .with_clock(Arc::clone(&state.clock))
                        .with_redactor(redactor)
                        .with_secret_redactor(Arc::clone(&state.secret_redactor));
                    let (mut resp, peer_receipts, executed_branches) =
                        if req.request_receipt && state.receipt_config.receipts_enabled {
                            let collector = gap_ngc_sdk::peer::PeerReceiptCollector::new();
                            let collector_inner = collector.clone();
                            let (resp, branches) = gap_ngc_sdk::peer::scope_peer_receipt_collection(
                                collector,
                                crate::m8_runtime::execute_standard_plan_with_executed_branches(
                                    &state,
                                    &exec_layer,
                                    &req,
                                ),
                            )
                            .await;
                            (resp, collector_inner.drain(), branches)
                        } else {
                            let (resp, branches) =
                                crate::m8_runtime::execute_standard_plan_with_executed_branches(
                                    &state,
                                    &exec_layer,
                                    &req,
                                )
                                .await;
                            (resp, Vec::new(), branches)
                        };
                    apply_authz_outcome_to_response(
                        &req.authz_outcome,
                        &req.snapshot.schema,
                        &mut resp,
                    );
                    if let Some(key) = cache_key {
                        let mut executed_ids = planned_branch_ids;
                        let mut trust_tiers: Vec<gap_core::snapshot::TrustTier> = Vec::new();
                        for b in &executed_branches {
                            if let Ok(bid) = gap_core::ids::BranchId::new(&b.branch_id) {
                                executed_ids.insert(bid);
                            }
                            let tier = match b.trust_tier.as_str() {
                                "T2" => gap_core::snapshot::TrustTier::T2,
                                "T1" => gap_core::snapshot::TrustTier::T1,
                                _ => gap_core::snapshot::TrustTier::T0,
                            };
                            trust_tiers.push(tier);
                        }
                        let meta = crate::response_cache::ResponseCacheEntryMeta {
                            op_kind: gap_core::snapshot::OpKind::Query,
                            branches: executed_ids,
                            branch_trust_tiers: trust_tiers,
                            tainted: req.authz_context.tainted_dataflow,
                            request_receipt: req.request_receipt,
                            byte_len: None,
                        };
                        if req.directives.uses_columnar_format
                            && resp.errors.is_empty()
                            && !resp.extensions.partial
                            && resp.data.is_some()
                        {
                            pre_columnar_resp = Some(resp.clone());
                        }
                        cache_insert_info = Some((key, meta, pre_exec_epochs));
                    }
                    let attr = standard_query_runtime_attribution(&req, &resp, &executed_branches);
                    crate::m8_runtime::attach_standard_receipt_with_extra(
                        &state,
                        &req,
                        &mut resp,
                        false,
                        &peer_receipts,
                        Some(&executed_branches),
                        &[],
                        gap_sec::audit::receipt::TaintSummary::default(),
                        &[],
                    );
                    let _ = &mut exec_layer;
                    (resp, Some(attr))
                }
            }
        }
    }
    .instrument(exec_span)
    .await;

    if req.directives.uses_columnar_format && cached_pre_wire.is_none() {
        let columnar_paths: std::collections::BTreeSet<Vec<String>> = req
            .directives
            .field_format_paths
            .iter()
            .filter(|&(_, fmt)| *fmt == gap_ql::OutputFormat::Columnar)
            .map(|(p, _)| p.clone())
            .collect();
        gap_exec::columnar::apply_columnar_to_json_paths(&mut exec_response.data, &columnar_paths);
    }

    let accesses_sensitive = req.pre_parse_fast_path_key.is_some()
        && req.authz_outcome.surface_fields.iter().any(|sf| {
            sf.included
                && field_classification_is_sensitive(
                    &req.snapshot.schema,
                    &sf.type_name,
                    &sf.field_name,
                )
        });

    let direct_response = if req.skip_wire_serialization {
        Some(Box::new(exec_response_to_graphql_response_with_redactor(
            &exec_response,
            &req.request_id,
            req.include_tokens_estimate,
            Some(state.secret_redactor.as_ref()),
        )))
    } else {
        None
    };

    let body_bytes = if let Some(wire) = cached_pre_wire {
        if req.skip_wire_serialization {
            Bytes::new()
        } else {
            wire
        }
    } else if !req.skip_wire_serialization
        || (cache_insert_info.is_some()
            && req.pre_parse_fast_path_key.is_some()
            && exec_response.errors.is_empty()
            && !exec_response.extensions.partial
            && exec_response.data.is_some())
    {
        let assemble_span = tracing::info_span!(
            "gap.assemble",
            gap.bytes = tracing::field::Empty,
            gap.partial = tracing::field::Empty,
        );
        let bytes = assemble_span.in_scope(|| {
            let bytes = serialize_exec_response_envelope_with_redactor(
                &exec_response,
                &req.request_id,
                req.include_tokens_estimate,
                Some(state.secret_redactor.as_ref()),
            );
            assemble_span.record("gap.bytes", bytes.len() as u64);
            assemble_span.record("gap.partial", exec_response.extensions.partial);
            bytes
        });
        if let Some((key, meta, pre_epochs)) = cache_insert_info {
            let pre_col = pre_columnar_resp.as_ref().unwrap_or(&exec_response);
            let _ = state.response_cache.insert_if_cacheable_with_wire(
                key,
                pre_col,
                Some(bytes.clone()),
                &meta,
                pre_epochs.as_ref(),
            );
            if let Some(fp_key) = req.pre_parse_fast_path_key {
                let _ = state.response_cache.insert_fast_path_if_cacheable(
                    fp_key,
                    &exec_response,
                    bytes.clone(),
                    req.include_tokens_estimate,
                    req.cached_plan.request_cost.planned_cost,
                    accesses_sensitive,
                    runtime_attribution.clone(),
                    &meta,
                    pre_epochs.as_ref(),
                );
            }
        }
        if req.skip_wire_serialization {
            Bytes::new()
        } else {
            bytes
        }
    } else {
        if let Some((key, meta, pre_epochs)) = cache_insert_info {
            let pre_col = pre_columnar_resp.as_ref().unwrap_or(&exec_response);
            let _ =
                state
                    .response_cache
                    .insert_if_cacheable(key, pre_col, &meta, pre_epochs.as_ref());
        }
        Bytes::new()
    };

    AssembledPayload {
        exec_response,
        body_bytes,
        direct_response,
        runtime_attribution,
    }
}

impl Service<ExecStageRequest> for TransportExecService {
    type Response = PipelineOutput;
    type Error = PipelineError;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: ExecStageRequest) -> Self::Future {
        let state = Arc::clone(&self.state);
        if req.dispatch_kind == OperationDispatchKind::BranchSubscription {
            return Box::pin(async move {
                let handle = crate::m8_runtime::spawn_branch_subscription_sse(state, req);
                Ok(PipelineOutput::Sse(handle))
            });
        }
        if !req.sse_mode {
            return Box::pin(async move {
                let assembled = execute_and_assemble(state, req).await;
                Ok(PipelineOutput::Assembled(assembled))
            });
        }

        Box::pin(async move {
            let cap = state.config.sse_channel_capacity.max(1);
            let (tx, rx) = mpsc::channel::<Bytes>(cap);
            let producer_guard = state.metrics.track_sse_producer();
            let stream_cancel = req.cancel.clone();
            let producer_cancel = req.cancel.clone();
            let parent_span = tracing::Span::current();

            tokio::spawn(
                async move {
                    let _guard = producer_guard;
                    let assembled = execute_and_assemble(state, req).await;
                    if producer_cancel.is_cancelled() {
                        return;
                    }
                    let next_frame = format_sse_next(&assembled.body_bytes);
                    send_next_and_complete(tx, next_frame, producer_cancel).await;
                }
                .instrument(parent_span),
            );

            Ok(PipelineOutput::Sse(SseStreamHandle {
                rx,
                cancel: stream_cancel,
                admission: AdmissionGuard::none(),
            }))
        })
    }
}

impl<S> Service<PlanStageRequest> for PlanService<S>
where
    S: Service<ExecStageRequest, Error = PipelineError> + Clone + Send + 'static,
    S::Response: Send + 'static,
    S::Future: Send + 'static,
{
    type Response = S::Response;
    type Error = PipelineError;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: PlanStageRequest) -> Self::Future {
        let state = Arc::clone(&self.state);
        let mut inner = self.inner.clone();

        Box::pin(async move {
            let authz = req.inner;
            let authz_outcome = req.authz_outcome;
            let plan_span = tracing::info_span!(
                "gap.plan",
                gap.plan_cache = tracing::field::Empty,
                gap.plan_hash = tracing::field::Empty,
            );

            let cached_plan = plan_span.in_scope(|| {
                let coerced_vars =
                    crate::m8_runtime::coerced_vars_map(&*authz.validated.coerced_variables);
                let doc_hash = crate::m8_runtime::mix_active_root_directive_hash(
                    &authz.snapshot.schema,
                    &authz.validated,
                    &coerced_vars,
                    persisted_id_bytes(&authz.operation_id),
                );
                let plan_cfg = PlanConfig {
                    limits: state.config.limits.clone(),
                    cost_model: CostModelConfig::default(),
                    request_budget_cost_units: authz.client_cost_budget,
                };
                let res = match authz_outcome.dispatch_kind {
                    OperationDispatchKind::Pipeline => {
                        let allow_all = AllowAllVisibility::default();
                        let policy_vis = authz_outcome.policy.as_deref().map(|policy| {
                            crate::m8_runtime::RequestPolicyVisibility::new(
                                &authz.snapshot,
                                policy,
                                &authz.principal,
                                &authz_outcome.authz_context,
                            )
                            .with_execution(true)
                        });
                        let vis: &dyn gap_ql::Visibility = match policy_vis.as_ref() {
                            Some(pv) => pv,
                            None => &allow_all,
                        };
                        state.plan_cache.get_or_plan_pipeline(
                            &authz.snapshot,
                            doc_hash,
                            &authz.validated,
                            &plan_cfg,
                            state.config.effective_operation_mode(),
                            authz.is_registered,
                            state.persisted_store.as_ref(),
                            vis,
                        )
                    }
                    OperationDispatchKind::StandardQuery => {
                        let clean_op_opt =
                            crate::m8_runtime::strip_builtin_and_skipped_root_selections(
                                &authz.validated,
                                &coerced_vars,
                                false,
                            );
                        let Some(clean_op) = clean_op_opt else {
                            let cost = gap_ql::CostEstimate {
                                planned_cost: 0,
                                effective_budget: plan_cfg.request_budget_cost_units.map(u64::from),
                                warnings: Vec::new(),
                            };
                            let plan = Plan {
                                root: PlanNode::Parallel { nodes: Vec::new() },
                                operation_name: authz.validated.operation_name.clone(),
                                cost: PlanCost::from(cost.clone()),
                                branches: Vec::new(),
                                policy_version: authz.snapshot.policy_version,
                            };
                            return Ok(CachedPlan {
                                plan: Arc::new(plan),
                                status: gap_plan::PlanCacheStatus::Hit,
                                request_cost: cost,
                            });
                        };
                        match gap_ql::split_introspection_from_operation(&clean_op) {
                            Err(err) => Err(err),
                            Ok((branch_op_opt, false)) => {
                                let target_op = branch_op_opt.as_ref().unwrap_or(&clean_op);
                                if authz.snapshot.joins.active_edge_count() > 0 {
                                    state.plan_cache.get_or_plan_federated_for_operation(
                                        &authz.snapshot,
                                        doc_hash,
                                        target_op,
                                        &plan_cfg,
                                        || {
                                            let mut plan = gap_plan::planner::plan(
                                                &authz.snapshot,
                                                target_op,
                                                &plan_cfg,
                                            )?;
                                            plan.root = crate::m8_runtime::fold_active_joins_in_plan(
                                                plan.root,
                                                &authz.snapshot,
                                            )?;
                                            let cost = gap_ql::CostEstimate {
                                                planned_cost: plan.cost.planned_cost,
                                                effective_budget: plan.cost.effective_budget,
                                                warnings: plan.cost.warnings.clone(),
                                            };
                                            Ok((plan, cost))
                                        },
                                    )
                                } else {
                                    let policy_vis = authz_outcome.policy.as_deref().map(|policy| {
                                        crate::m8_runtime::RequestPolicyVisibility::new(
                                            &authz.snapshot,
                                            policy,
                                            &authz.principal,
                                            &authz_outcome.authz_context,
                                        )
                                        .with_execution(true)
                                    });
                                    let allow_all = AllowAllVisibility::default();
                                    let vis: &dyn gap_ql::Visibility = match policy_vis.as_ref() {
                                        Some(pv) => pv,
                                        None => &allow_all,
                                    };
                                    state.plan_cache.get_or_plan_with_context(
                                        &authz.snapshot,
                                        doc_hash,
                                        target_op,
                                        &plan_cfg,
                                        state.config.effective_operation_mode(),
                                        authz.is_registered,
                                        state.persisted_store.as_ref(),
                                        vis,
                                    )
                                }
                            }
                            Ok((Some(branch_op), true)) => {
                                match enforce_operation_cost(
                                    &clean_op,
                                    &plan_cfg.limits,
                                    plan_cfg.request_budget_cost_units,
                                    plan_cfg.cost_model,
                                ) {
                                    Err(err) => Err(err),
                                    Ok(full_cost) => {
                                        let mut res = if authz.snapshot.joins.active_edge_count() > 0
                                        {
                                            state.plan_cache.get_or_plan_federated_for_operation(
                                                &authz.snapshot,
                                                doc_hash,
                                                &branch_op,
                                                &plan_cfg,
                                                || {
                                                    let mut plan = gap_plan::planner::plan(
                                                        &authz.snapshot,
                                                        &branch_op,
                                                        &plan_cfg,
                                                    )?;
                                                    plan.root =
                                                        crate::m8_runtime::fold_active_joins_in_plan(
                                                            plan.root,
                                                            &authz.snapshot,
                                                        )?;
                                                    let cost = gap_ql::CostEstimate {
                                                        planned_cost: plan.cost.planned_cost,
                                                        effective_budget: plan.cost.effective_budget,
                                                        warnings: plan.cost.warnings.clone(),
                                                    };
                                                    Ok((plan, cost))
                                                },
                                            )
                                        } else {
                                            let policy_vis =
                                                authz_outcome.policy.as_deref().map(|policy| {
                                                    crate::m8_runtime::RequestPolicyVisibility::new(
                                                        &authz.snapshot,
                                                        policy,
                                                        &authz.principal,
                                                        &authz_outcome.authz_context,
                                                    )
                                                    .with_execution(true)
                                                });
                                            let allow_all = AllowAllVisibility::default();
                                            let vis: &dyn gap_ql::Visibility =
                                                match policy_vis.as_ref() {
                                                    Some(pv) => pv,
                                                    None => &allow_all,
                                                };
                                            state.plan_cache.get_or_plan_with_context(
                                                &authz.snapshot,
                                                doc_hash,
                                                &branch_op,
                                                &plan_cfg,
                                                state.config.effective_operation_mode(),
                                                authz.is_registered,
                                                state.persisted_store.as_ref(),
                                                vis,
                                            )
                                        };
                                        if let Ok(ref mut cp) = res {
                                            cp.request_cost = full_cost;
                                        }
                                        res
                                    }
                                }
                            }
                            Ok((None, true)) => state.plan_cache.get_or_plan_federated_for_operation(
                                &authz.snapshot,
                                doc_hash,
                                &clean_op,
                                &plan_cfg,
                                || {
                                    let cost = enforce_operation_cost(
                                        &clean_op,
                                        &plan_cfg.limits,
                                        plan_cfg.request_budget_cost_units,
                                        plan_cfg.cost_model,
                                    )?;
                                    let plan = Plan {
                                        root: PlanNode::Parallel { nodes: Vec::new() },
                                        operation_name: authz.validated.operation_name.clone(),
                                        cost: PlanCost::from(cost.clone()),
                                        branches: Vec::new(),
                                        policy_version: authz.snapshot.policy_version,
                                    };
                                    Ok((plan, cost))
                                },
                            ),
                        }
                    }
                    OperationDispatchKind::Builtin => {
                        let mixed_branch_op =
                            crate::m8_runtime::strip_builtin_and_skipped_root_selections(
                                &authz.validated,
                                &coerced_vars,
                                true,
                            );
                        if let Some(branch_op) = mixed_branch_op.as_ref().filter(|op| {
                            op.operation().is_some_and(|inner| {
                                inner.operation_type
                                    == apollo_compiler::executable::OperationType::Query
                            })
                        }) {
                            let full_cost = enforce_operation_cost(
                                &authz.validated,
                                &plan_cfg.limits,
                                plan_cfg.request_budget_cost_units,
                                plan_cfg.cost_model,
                            );
                            match full_cost {
                                Err(err) => Err(err),
                                Ok(fc) => {
                                    let mut res = state.plan_cache.get_or_plan_federated_for_operation(
                                        &authz.snapshot,
                                        doc_hash,
                                        branch_op,
                                        &plan_cfg,
                                        || {
                                            let mut plan = gap_plan::planner::plan(
                                                &authz.snapshot,
                                                branch_op,
                                                &plan_cfg,
                                            )?;
                                            if authz.snapshot.joins.active_edge_count() > 0 {
                                                plan.root =
                                                    crate::m8_runtime::fold_active_joins_in_plan(
                                                        plan.root,
                                                        &authz.snapshot,
                                                    )?;
                                            }
                                            let cost = gap_ql::CostEstimate {
                                                planned_cost: plan.cost.planned_cost,
                                                effective_budget: plan.cost.effective_budget,
                                                warnings: plan.cost.warnings.clone(),
                                            };
                                            Ok((plan, cost))
                                        },
                                    );
                                    if let Ok(ref mut cp) = res {
                                        cp.request_cost = fc;
                                    }
                                    res
                                }
                            }
                        } else if mixed_branch_op.as_ref().is_some_and(|op| {
                            op.operation().is_some_and(|inner| {
                                inner.operation_type
                                    == apollo_compiler::executable::OperationType::Mutation
                            })
                        }) && crate::m8_runtime::has_active_builtin_operation(
                            &authz.snapshot.schema,
                            &authz.validated,
                            &coerced_vars,
                        ) {
                            Err(GapError::new(
                                ErrorCode::UnsupportedFeature,
                                "mixing direct branch mutations with built-in GAP mutations in a single Mutation operation is unsupported",
                            ))
                        } else {
                            state.plan_cache.get_or_plan_federated_for_operation(
                                &authz.snapshot,
                                doc_hash,
                                &authz.validated,
                                &plan_cfg,
                                || {
                                    let cost = enforce_operation_cost(
                                        &authz.validated,
                                        &plan_cfg.limits,
                                        plan_cfg.request_budget_cost_units,
                                        plan_cfg.cost_model,
                                    )?;
                                    let plan = Plan {
                                        root: PlanNode::Parallel { nodes: Vec::new() },
                                        operation_name: authz.validated.operation_name.clone(),
                                        cost: PlanCost::from(cost.clone()),
                                        branches: Vec::new(),
                                        policy_version: authz.snapshot.policy_version,
                                    };
                                    Ok((plan, cost))
                                },
                            )
                        }
                    }
                    OperationDispatchKind::DirectMutation
                    | OperationDispatchKind::BranchSubscription => {
                        state.plan_cache.get_or_plan_federated_for_operation(
                            &authz.snapshot,
                            doc_hash,
                            &authz.validated,
                            &plan_cfg,
                            || {
                                let cost = enforce_operation_cost(
                                    &authz.validated,
                                    &plan_cfg.limits,
                                    plan_cfg.request_budget_cost_units,
                                    plan_cfg.cost_model,
                                )?;
                                let plan = Plan {
                                    root: PlanNode::Parallel { nodes: Vec::new() },
                                    operation_name: authz.validated.operation_name.clone(),
                                    cost: PlanCost::from(cost.clone()),
                                    branches: Vec::new(),
                                    policy_version: authz.snapshot.policy_version,
                                };
                                Ok((plan, cost))
                            },
                        )
                    }
                };
                let res = match res {
                    Ok(cp)
                        if matches!(
                            authz_outcome.dispatch_kind,
                            OperationDispatchKind::StandardQuery
                                | OperationDispatchKind::DirectMutation
                                | OperationDispatchKind::BranchSubscription
                                | OperationDispatchKind::Pipeline
                        ) =>
                    {
                        crate::m8_runtime::check_plan_branches_usable(&authz.snapshot, &cp.plan)
                            .and_then(|()| {
                                crate::m8_runtime::check_operation_branches_usable(
                                    &authz.snapshot,
                                    &authz.validated,
                                )
                            })
                            .map(|()| cp)
                    }
                    other => other,
                };
                if let Ok(ref cp) = res {
                    state.metrics.record_plan_cache(cp.status);
                    let ph = plan_hash(&cp.plan);
                    plan_span.record("gap.plan_cache", cp.status.as_str());
                    plan_span.record("gap.plan_hash", ph.as_str());
                    authz
                        .request_span
                        .record("gap.cost.planned", cp.request_cost.planned_cost);
                }
                res.map_err(|err| PipelineError::GraphqlRequest {
                    status: graphql_request_error_status(&err),
                    errors: vec![err],
                })
            })?;

            // RUN-050: the planned cost is charged to the principal's per-minute budget before any branch is called.
            state
                .admission
                .charge_cost(&authz.principal, cached_plan.request_cost.planned_cost)
                .map_err(|error| PipelineError::Transport {
                    status: StatusCode::TOO_MANY_REQUESTS,
                    allow: None,
                    error,
                })?;

            // Execute with the variables coerced against the operation's definitions (GraphQL spec
            // "CoerceVariableValues"): declared defaults applied, undeclared variables dropped, input
            // coercion (`Int` for `ID`, ...) done once. The raw map would silently ignore `$x: T = default`.
            let variables = coerced_variables_to_json_map(&*authz.validated.coerced_variables);
            let operation_name = authz.validated.operation_name.clone();
            let authz_context = authz_outcome.authz_context.clone();
            let policy = authz_outcome.policy.clone();
            let dispatch_kind = authz_outcome.dispatch_kind;
            let exec_req = ExecStageRequest {
                request_id: authz.request_id,
                snapshot: authz.snapshot,
                cached_plan,
                variables,
                include_tokens_estimate: authz.include_tokens_estimate,
                sse_mode: authz.media == NegotiatedMedia::EventStream,
                deadline: authz.deadline,
                cancel: authz.cancel,
                principal: authz.principal,
                operation_name,
                dispatch_kind,
                authz_outcome,
                authz_context,
                validated: authz.validated,
                directives: authz.directives,
                policy,
                request_receipt: authz.request_receipt,
                dry_run: authz.dry_run,
                approval: authz.approval,
                context_id: authz.context_id,
                idempotency_key: authz.idempotency_key,
                auth_session_id: authz.auth_session_id,
                pre_parse_fast_path_key: authz.pre_parse_fast_path_key,
                skip_wire_serialization: authz.skip_wire_serialization,
            };

            inner.call(exec_req).await
        })
    }
}

impl<S> Service<AuthzRequest> for AuthzService<S>
where
    S: Service<PlanStageRequest, Error = PipelineError> + Clone + Send + 'static,
    S::Response: Send + 'static,
    S::Future: Send + 'static,
{
    type Response = S::Response;
    type Error = PipelineError;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: AuthzRequest) -> Self::Future {
        let state = Arc::clone(&self.state);
        let mut inner = self.inner.clone();

        Box::pin(async move {
            let authz_span = tracing::info_span!(
                "gap.authz",
                gap.policy_version = req.snapshot.policy_version,
                gap.decision_count = 1_u64,
                gap.denied_count = tracing::field::Empty,
            );

            let dispatch_kind = classify_operation(&req.validated, req.is_pipeline);
            let authz_outcome = authz_span.in_scope(|| {
                let res = evaluate_authz(&state, &req, dispatch_kind);
                match &res {
                    Ok(outcome) => {
                        let denied = outcome.report.as_ref().map_or(0_u64, |r| {
                            r.field_decisions
                                .iter()
                                .filter(|d| {
                                    !matches!(
                                        d.outcome,
                                        gap_sec::authz::FieldDecisionOutcome::Allowed
                                    )
                                })
                                .count() as u64
                        });
                        authz_span.record("gap.denied_count", denied);
                    }
                    Err(_) => {
                        authz_span.record("gap.denied_count", 1_u64);
                    }
                }
                res
            })?;

            inner
                .call(PlanStageRequest {
                    inner: req,
                    authz_outcome,
                })
                .await
        })
    }
}

impl<S> Service<OperationRequest> for OperationService<S>
where
    S: Service<AuthzRequest, Response = PipelineOutput, Error = PipelineError>
        + Clone
        + Send
        + 'static,
    S::Future: Send + 'static,
{
    type Response = PipelineOutput;
    type Error = PipelineError;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: OperationRequest) -> Self::Future {
        let state = Arc::clone(&self.state);
        let mut inner = self.inner.clone();

        Box::pin(async move {
            let validate_span = tracing::info_span!(
                "gap.operation.validate",
                gap.persisted = tracing::field::Empty,
                gap.depth = tracing::field::Empty,
                gap.query_hash = tracing::field::Empty,
            );

            let parsed_http = match req.direct_request {
                Some(direct) => direct,
                None => validate_span.in_scope(|| {
                    if req.is_get {
                        parse_get_query_params(
                            req.raw_uri_query.as_deref(),
                            state.config.limits.max_request_body_bytes,
                            state.config.max_json_depth,
                        )
                    } else {
                        parse_post_json_body(&req.body_bytes, state.config.max_json_depth)
                    }
                })?,
            };

            let pinned_policy = state.policy_store.as_ref().map(|ps| ps.pin());
            let fallback_ctx = gap_sec::session_risk::derive_fallback_context_id(
                &req.principal.tenant,
                &req.principal.id,
                &req.auth_session_id,
            );
            let req_context_id = parsed_http
                .extensions
                .as_ref()
                .and_then(|ext| ext.get("gap"))
                .and_then(serde_json::Value::as_object)
                .and_then(|gap| gap.get("contextId"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or(&fallback_ctx)
                .to_owned();
            let (peek_authz_ctx, _) = state.session_risk.authz_context_for_principal(
                &req.principal,
                &req_context_id,
                gap_sec::session_risk::ActionRiskContribution::default(),
                false,
            );

            // Compute optional PreParseFastPathKey BEFORE AST parsing (`RUN-108`).
            let empty_vars = serde_json::Map::new();
            let req_vars = parsed_http.variables.as_ref().unwrap_or(&empty_vars);
            let mut pre_parse_fast_path_key: Option<crate::response_cache::PreParseFastPathKey> =
                None;
            let mut pre_resolved_doc: Option<gap_ql::ResolvedDocument> = None;
            if state.config.fast_path.pre_parse_response_cache
                && state.response_cache.is_enabled()
                && req.media != NegotiatedMedia::EventStream
                && req.promote_non_null_vars.is_empty()
                && !peek_authz_ctx.tainted_dataflow
                && req.idempotency_key.is_none()
                && !(state.config.profile == crate::config::Profile::Prod
                    && pinned_policy.is_none())
                && gap_ql::check_variable_map_size(req_vars.len(), &state.config.limits).is_ok()
                && let Ok(ext) = extract_gap_request_extensions(parsed_http.extensions.as_ref())
                && !ext.requires_receipt
                && !ext.request_receipt
                && ext.dry_run != Some(true)
                && ext.idempotency_key.is_none()
                && ext.client_cost_budget.is_none()
            {
                let has_pq = parsed_http
                    .extensions
                    .as_ref()
                    .and_then(|m| m.get("persistedQuery"))
                    .is_some_and(|v| !v.is_null());
                if !(parsed_http.is_get && !has_pq)
                    && let Ok(resolved) = gap_ql::resolve_persisted_operation(
                        parsed_http.query.as_deref(),
                        parsed_http.extensions.as_ref(),
                        state.persisted_store.as_ref(),
                    )
                {
                    if !(parsed_http.is_get && !resolved.is_registered)
                        && (parsed_http.raw_bytes.max(resolved.query.len()) as u64)
                            <= state.config.limits.max_request_body_bytes
                    {
                        let fp_key = crate::response_cache::PreParseFastPathKey {
                            tenant: req.principal.tenant.clone(),
                            snapshot_gen: req.snapshot.generation,
                            policy_version: pinned_policy
                                .as_ref()
                                .map_or(req.snapshot.policy_version, |p| p.policy_version_u64()),
                            caller_pre_vis_hash: compute_pre_execution_visibility_hash(
                                &req.principal,
                                &peek_authz_ctx,
                                pinned_policy.is_some(),
                                state.config.effective_field_suggestions(),
                            ),
                            doc_blake3: *blake3::hash(resolved.query.as_bytes()).as_bytes(),
                            operation_name: parsed_http.operation_name.clone(),
                            canonical_variables_hash: canonical_variables_hash(req_vars),
                            ext_tokens_estimate: ext.include_tokens_estimate,
                            transport_origin: transport_origin_label(
                                &req.principal,
                                false,
                                ext.include_tokens_estimate,
                            ),
                            operation_mode: state.config.effective_operation_mode(),
                            is_registered: resolved.is_registered,
                        };
                        if let Some(entry) = state.response_cache.get_fast_path(&fp_key) {
                            state
                                .admission
                                .charge_cost(&req.principal, entry.planned_cost)
                                .map_err(|error| PipelineError::Transport {
                                    status: StatusCode::TOO_MANY_REQUESTS,
                                    allow: None,
                                    error,
                                })?;
                            if entry.accesses_sensitive {
                                let _ = state.session_risk.authz_context_for_principal(
                                    &req.principal,
                                    &req_context_id,
                                    gap_sec::session_risk::ActionRiskContribution {
                                        accesses_sensitive: true,
                                        ..Default::default()
                                    },
                                    true,
                                );
                            }
                            state.metrics.record_response_cache(
                                crate::response_cache::ResponseCacheStatus::Hit,
                            );
                            validate_span.record("gap.persisted", fp_key.is_registered);
                            if let Some(ref op_name) = fp_key.operation_name {
                                req.request_span
                                    .record("gap.operation_name", op_name.as_str());
                            }
                            req.request_span
                                .record("gap.cost.planned", entry.planned_cost);
                            let mut exec_response = (*entry.response).clone();
                            exec_response.extensions.generation = req.snapshot.generation;
                            let direct_response = if req.skip_wire_serialization {
                                Some(Box::new(exec_response_to_graphql_response_with_redactor(
                                    &exec_response,
                                    &req.request_id,
                                    entry.include_tokens_estimate,
                                    Some(state.secret_redactor.as_ref()),
                                )))
                            } else {
                                None
                            };
                            let body_bytes = if req.skip_wire_serialization {
                                Bytes::new()
                            } else {
                                entry.wire_bytes.clone()
                            };
                            return Ok(PipelineOutput::Assembled(AssembledPayload {
                                exec_response,
                                body_bytes,
                                direct_response,
                                runtime_attribution: entry.runtime_attribution,
                            }));
                        }
                        pre_parse_fast_path_key = Some(fp_key);
                    }
                    pre_resolved_doc = Some(resolved);
                }
            }

            let (http_req, prepared) = validate_span.in_scope(|| {
                let op_cache_ref = state
                    .config
                    .fast_path
                    .operation_cache_enabled
                    .then_some(state.operation_cache.as_ref());
                let prep = prepare_http_operation_cached_with_pre_resolved(
                    &req.snapshot,
                    &parsed_http,
                    &state.config,
                    state.persisted_store.as_ref(),
                    Some((&req.principal, pinned_policy.as_deref(), &peek_authz_ctx)),
                    &req.promote_non_null_vars,
                    req.media == NegotiatedMedia::EventStream,
                    op_cache_ref,
                    pre_resolved_doc,
                )?;

                validate_span.record("gap.persisted", prep.is_registered);
                validate_span.record("gap.depth", prep.metrics.selection_depth);
                validate_span.record("gap.query_hash", prep.query_blake3_hex.as_str());

                let op_label = prep
                    .validated
                    .operation_name
                    .as_deref()
                    .unwrap_or("<anonymous>");
                req.request_span.record("gap.operation_name", op_label);

                Ok::<_, PipelineError>((parsed_http, prep))
            })?;

            if prepared.gap_ext.requires_receipt
                && (!state.receipt_config.receipts_enabled
                    || state.receipt_config.signing_key.is_none()
                    || state.audit_sequencer.is_none())
            {
                return Err(PipelineError::GraphqlRequest {
                    status: StatusCode::UNPROCESSABLE_ENTITY,
                    errors: vec![GapError::new(
                        ErrorCode::UnsupportedFeature,
                        "required GAP extension feature `executionReceipt` is unavailable",
                    )],
                });
            }

            let deadline = compute_request_deadline(
                Instant::now(),
                prepared.gap_ext.client_deadline_ms,
                state.config.default_deadline,
                state.config.max_deadline,
            );

            let effective_idempotency_key = match (
                req.idempotency_key,
                prepared.gap_ext.idempotency_key,
            ) {
                (Some(hdr), Some(ext)) if hdr != ext => {
                    return Err(PipelineError::GraphqlRequest {
                        status: StatusCode::UNPROCESSABLE_ENTITY,
                        errors: vec![GapError::new(
                            ErrorCode::IdempotencyConflict,
                            "HTTP Idempotency-Key header conflicts with extensions.gap.idempotencyKey",
                        )],
                    });
                }
                (Some(hdr), _) => Some(hdr),
                (None, Some(ext)) => Some(ext),
                (None, None) => None,
            };

            let authz_req = AuthzRequest {
                request_id: req.request_id,
                trace: req.trace,
                media: req.media,
                request_span: req.request_span,
                principal: req.principal,
                snapshot: req.snapshot,
                http_req,
                operation_id: prepared.operation_id,
                is_registered: prepared.is_registered,
                validated: prepared.validated,
                directives: prepared.directives,
                client_cost_budget: prepared.gap_ext.client_cost_budget,
                include_tokens_estimate: prepared.gap_ext.include_tokens_estimate,
                deadline,
                cancel: req.cancel,
                is_pipeline: prepared.is_pipeline,
                request_receipt: prepared.gap_ext.request_receipt,
                requires_receipt: prepared.gap_ext.requires_receipt,
                dry_run: prepared.gap_ext.dry_run,
                approval: prepared.gap_ext.approval,
                context_id: prepared.gap_ext.context_id,
                idempotency_key: effective_idempotency_key,
                auth_session_id: req.auth_session_id,
                pre_parse_fast_path_key,
                skip_wire_serialization: req.skip_wire_serialization,
            };

            inner.call(authz_req).await
        })
    }
}

impl<S> Service<GatewayRequest> for GatewayService<S>
where
    S: Service<OperationRequest, Response = PipelineOutput, Error = PipelineError>
        + Clone
        + Send
        + 'static,
    S::Future: Send + 'static,
{
    type Response = PipelineOutput;
    type Error = PipelineError;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: GatewayRequest) -> Self::Future {
        let state = Arc::clone(&self.state);
        let mut inner = self.inner.clone();

        Box::pin(async move {
            let authn_span = tracing::info_span!(
                "gap.gateway.authn",
                gap.principal_kind = tracing::field::Empty,
            );
            let principal = authn_span.in_scope(|| {
                let p = authenticate_headers(
                    req.request.headers(),
                    &state.config,
                    state.api_key_verifier.as_ref(),
                )
                .map_err(|error| PipelineError::Transport {
                    status: StatusCode::UNAUTHORIZED,
                    allow: None,
                    error,
                })?;
                authn_span.record("gap.principal_kind", p.kind.as_str());
                Ok::<_, PipelineError>(p)
            })?;

            // The ticket is held until the response is complete (or, for a stream, until the body is dropped).
            let admission = state
                .admission
                .admit(&principal, req.request.headers())
                .map_err(|error| {
                    let status = match error.code() {
                        ErrorCode::RateLimited => StatusCode::TOO_MANY_REQUESTS,
                        ErrorCode::Overloaded => StatusCode::SERVICE_UNAVAILABLE,
                        _ => StatusCode::FORBIDDEN,
                    };
                    PipelineError::Transport {
                        status,
                        allow: None,
                        error,
                    }
                })?;

            // INV-01, INV-09: Pin the supergraph snapshot ONCE per request right after authentication.
            let snapshot =
                crate::engine::scope_snapshot_to_tenant(state.snapshot.pin(), &principal.tenant);
            req.request_span
                .record("gap.generation", snapshot.generation);
            req.request_span
                .record("gap.tenant", u64::from(tenant_bucket(&principal.tenant)));
            req.request_span
                .record("gap.principal_kind", principal.kind.as_str());

            let idempotency_key = req
                .request
                .headers()
                .get("idempotency-key")
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            let auth_session_id = req
                .request
                .headers()
                .get(header::AUTHORIZATION)
                .or_else(|| req.request.headers().get("x-api-key"))
                .and_then(|v| v.to_str().ok())
                .map_or_else(
                    || format!("anon:{}", principal.id),
                    |raw| format!("sess:{}", hex_encode(&blake3_hash(raw.as_bytes()))),
                );

            let method = req.request.method().clone();
            let (is_get, raw_uri_query, body_bytes) = if method == Method::GET {
                let qs = req.request.uri().query().map(str::to_owned);
                (true, qs, Bytes::new())
            } else {
                check_post_content_type(req.request.headers()).map_err(|error| {
                    PipelineError::Transport {
                        status: StatusCode::UNSUPPORTED_MEDIA_TYPE,
                        allow: None,
                        error,
                    }
                })?;
                // A declared `Content-Length` above the cap is refused before a single body byte is read, so an
                // `Expect: 100-continue` client is never invited to upload a body that would be rejected anyway.
                let max_body = state.config.limits.max_request_body_bytes;
                let declared_len = req
                    .request
                    .headers()
                    .get(header::CONTENT_LENGTH)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|v| v.trim().parse::<u64>().ok());
                if declared_len.is_some_and(|len| len > max_body) {
                    return Err(PipelineError::Transport {
                        status: StatusCode::PAYLOAD_TOO_LARGE,
                        allow: None,
                        error: GapError::new(
                            ErrorCode::ComplexityExceeded,
                            format!(
                                "request body exceeds maximum allowed size of {max_body} bytes"
                            ),
                        ),
                    });
                }
                let (_parts, body) = req.request.into_parts();
                let body_timeout = state.config.default_deadline.min(state.config.max_deadline);
                let bytes = tokio::time::timeout(
                    body_timeout,
                    read_body_bounded(body, state.config.limits.max_request_body_bytes),
                )
                .await
                .map_err(|_| PipelineError::Transport {
                    status: StatusCode::REQUEST_TIMEOUT,
                    allow: None,
                    error: GapError::new(
                        ErrorCode::DeadlineExceeded,
                        "timed out reading HTTP request body",
                    ),
                })?
                .map_err(|(code, error)| {
                    if code == 413 {
                        PipelineError::Transport {
                            status: StatusCode::PAYLOAD_TOO_LARGE,
                            allow: None,
                            error,
                        }
                    } else {
                        PipelineError::GraphqlRequest {
                            status: StatusCode::BAD_REQUEST,
                            errors: vec![error],
                        }
                    }
                })?;
                (false, None, bytes)
            };

            let op_req = OperationRequest {
                request_id: req.request_id,
                trace: req.trace,
                media: req.media,
                request_span: req.request_span,
                principal,
                snapshot,
                is_get,
                raw_uri_query,
                body_bytes,
                cancel: req.cancel,
                idempotency_key,
                auth_session_id,
                promote_non_null_vars: std::collections::BTreeSet::new(),
                direct_request: None,
                skip_wire_serialization: false,
            };

            let result = inner.call(op_req).await;
            match &result {
                Ok(PipelineOutput::Assembled(payload)) => {
                    // An execution that ran out of time is the overload signal the limiter backs off on.
                    let timed_out = payload.exec_response.errors.iter().any(|e| {
                        matches!(
                            e.extensions.code,
                            ErrorCode::DeadlineExceeded | ErrorCode::BranchTimeout
                        )
                    });
                    admission.set_outcome(if timed_out {
                        AdmissionOutcome::Dropped
                    } else {
                        AdmissionOutcome::Success
                    });
                }
                Ok(PipelineOutput::Sse(_)) | Err(_) => {
                    admission.set_outcome(AdmissionOutcome::Ignore)
                }
            }
            match result {
                Ok(PipelineOutput::Sse(mut handle)) => {
                    // A stream outlives the pipeline: its body keeps the ticket, and a watchdog frees it after the
                    // longest request a client may ask for even if the consumer never drains the body (`RUN-051`).
                    handle.admission = admission.share();
                    let (watchdog, cancel) = (admission, handle.cancel.clone());
                    let max_hold = state.config.max_deadline;
                    tokio::spawn(async move {
                        tokio::select! {
                            () = tokio::time::sleep(max_hold) => watchdog.release(),
                            () = cancel.cancelled() => {}
                        }
                    });
                    Ok(PipelineOutput::Sse(handle))
                }
                other => other,
            }
        })
    }
}

impl<S> Service<TransportMuxRequest> for TransportMuxService<S>
where
    S: Service<GatewayRequest, Response = PipelineOutput, Error = PipelineError>
        + Clone
        + Send
        + 'static,
    S::Future: Send + 'static,
{
    type Response = Response<Body>;
    type Error = Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: TransportMuxRequest) -> Self::Future {
        let state = Arc::clone(&self.state);
        let mut inner = self.inner.clone();

        Box::pin(async move {
            let (request_id, trace) = req
                .request
                .extensions()
                .get::<RequestCorrelation>()
                .cloned()
                .map_or_else(
                    || {
                        (
                            resolve_request_id(req.request.headers()),
                            resolve_trace_context(req.request.headers()),
                        )
                    },
                    |c| (c.request_id, c.trace),
                );

            let request_span = tracing::info_span!(
                "gap.request",
                gap.generation = tracing::field::Empty,
                gap.operation_name = tracing::field::Empty,
                gap.tenant = tracing::field::Empty,
                gap.principal_kind = tracing::field::Empty,
                gap.cost.planned = tracing::field::Empty,
                request_id = %request_id,
                trace_id = %trace.trace_id_hex(),
            );

            let inner_span = request_span.clone();
            let resp = async move {
                let method = req.request.method();
                match req.route {
                    RouteLabel::GraphqlStream if method != Method::POST => {
                        return build_transport_error_response_with_redactor(
                            StatusCode::METHOD_NOT_ALLOWED,
                            Some("POST"),
                            GapError::new(
                                ErrorCode::OperationNotAllowed,
                                format!("HTTP method `{method}` is not allowed; use POST"),
                            ),
                            &request_id,
                            Some(state.secret_redactor.as_ref()),
                        );
                    }
                    _ if method != Method::GET && method != Method::POST => {
                        return build_transport_error_response_with_redactor(
                            StatusCode::METHOD_NOT_ALLOWED,
                            Some("GET, POST"),
                            GapError::new(
                                ErrorCode::OperationNotAllowed,
                                format!("HTTP method `{method}` is not allowed; use GET or POST"),
                            ),
                            &request_id,
                            Some(state.secret_redactor.as_ref()),
                        );
                    }
                    _ => {}
                }

                let media = match negotiate_accept(req.request.headers(), req.route) {
                    Ok(m) => m,
                    Err(error) => {
                        return build_transport_error_response_with_redactor(
                            StatusCode::NOT_ACCEPTABLE,
                            None,
                            error,
                            &request_id,
                            Some(state.secret_redactor.as_ref()),
                        );
                    }
                };

                let cancel = CancellationToken::new();
                // Cancel downstream connector calls automatically if the caller drops the HTTP
                // response future before headers are returned (`RUN-031`).
                let outer_drop_guard = cancel.clone().drop_guard();

                let gw_req = GatewayRequest {
                    route: req.route,
                    request_id: request_id.clone(),
                    trace,
                    media,
                    request_span: inner_span.clone(),
                    cancel: cancel.clone(),
                    request: req.request,
                };

                match inner.call(gw_req).await {
                    Ok(PipelineOutput::Assembled(assembled)) => {
                        let _ = outer_drop_guard.disarm();
                        let all_validation_errors = !assembled.exec_response.errors.is_empty()
                            && assembled
                                .exec_response
                                .errors
                                .iter()
                                .all(|e| e.extensions.code == ErrorCode::ValidationError)
                            && assembled.exec_response.data.as_ref().is_none_or(|v| {
                                v.is_null()
                                    || v.as_object()
                                        .is_some_and(|m| m.values().all(serde_json::Value::is_null))
                            });
                        if all_validation_errors {
                            let body = serialize_errors_envelope_with_redactor(
                                assembled
                                    .exec_response
                                    .errors
                                    .into_iter()
                                    .map(|e| GapError::new(e.extensions.code, e.message))
                                    .collect(),
                                &request_id,
                                Some(state.secret_redactor.as_ref()),
                            );
                            let mut http_resp = Response::new(Body::from(body));
                            *http_resp.status_mut() = StatusCode::UNPROCESSABLE_ENTITY;
                            http_resp.headers_mut().insert(
                                header::CONTENT_TYPE,
                                HeaderValue::from_static(media.success_content_type()),
                            );
                            http_resp
                        } else {
                            let mut http_resp = Response::new(Body::from(assembled.body_bytes));
                            *http_resp.status_mut() = StatusCode::OK;
                            http_resp.headers_mut().insert(
                                header::CONTENT_TYPE,
                                HeaderValue::from_static(media.success_content_type()),
                            );
                            http_resp
                        }
                    }
                    Ok(PipelineOutput::Sse(sse_handle)) => {
                        let http_resp = build_sse_response(sse_handle);
                        let _ = outer_drop_guard.disarm();
                        http_resp
                    }
                    Err(PipelineError::Transport {
                        status,
                        allow,
                        error,
                    }) => {
                        let _ = outer_drop_guard.disarm();
                        build_transport_error_response_with_redactor(
                            status,
                            allow,
                            error,
                            &request_id,
                            Some(state.secret_redactor.as_ref()),
                        )
                    }
                    Err(PipelineError::GraphqlRequest { status, errors }) => {
                        if media == NegotiatedMedia::EventStream {
                            let http_resp = sse_request_error_response_with_redactor(
                                errors,
                                &request_id,
                                state.config.sse_channel_capacity,
                                &state.metrics,
                                cancel,
                                Some(state.secret_redactor.as_ref()),
                            );
                            let _ = outer_drop_guard.disarm();
                            http_resp
                        } else {
                            let _ = outer_drop_guard.disarm();
                            build_graphql_request_error_response_with_redactor(
                                status,
                                errors,
                                &request_id,
                                Some(state.secret_redactor.as_ref()),
                            )
                        }
                    }
                }
            }
            .instrument(request_span)
            .await;

            Ok(resp)
        })
    }
}

/// Assembles the full 6-layer `tower` GraphQL service stack:
/// `TransportMux -> Gateway -> Operation -> Authz -> Plan -> Exec` (`RUN-001`, `Brief §3.3`).
pub type GraphqlPipelineService = TransportMuxService<
    GatewayService<OperationService<AuthzService<PlanService<TransportExecService>>>>,
>;

/// Builds [`GraphqlPipelineService`] using [`tower::Layer`] composition.
#[must_use]
pub fn build_graphql_pipeline(state: Arc<AppState>) -> GraphqlPipelineService {
    let exec_svc = TransportExecService {
        state: Arc::clone(&state),
    };
    let plan_svc = PlanLayer {
        state: Arc::clone(&state),
    }
    .layer(exec_svc);
    let authz_svc = AuthzLayer {
        state: Arc::clone(&state),
    }
    .layer(plan_svc);
    let op_svc = OperationLayer {
        state: Arc::clone(&state),
    }
    .layer(authz_svc);
    let gw_svc = GatewayLayer {
        state: Arc::clone(&state),
    }
    .layer(op_svc);
    TransportMuxLayer { state }.layer(gw_svc)
}

/// Converts the validator's coerced variable map into the `serde_json` map the executor binds from.
fn coerced_variables_to_json_map<T: serde::Serialize + ?Sized>(
    coerced: &T,
) -> serde_json::Map<String, serde_json::Value> {
    match serde_json::to_value(coerced) {
        Ok(serde_json::Value::Object(map)) => map,
        _ => serde_json::Map::new(),
    }
}

#[cfg(test)]
mod tests {
    use gap_core::telemetry::{
        SPAN_ASSEMBLE, SPAN_AUTHZ, SPAN_EXEC, SPAN_GATEWAY_AUTHN, SPAN_OPERATION_VALIDATE,
        SPAN_PLAN, SPAN_REQUEST,
    };

    // spec: OPS-010
    #[test]
    fn pipeline_span_literals_match_normative_ops_010_constants() {
        assert_eq!("gap.request", SPAN_REQUEST);
        assert_eq!("gap.gateway.authn", SPAN_GATEWAY_AUTHN);
        assert_eq!("gap.operation.validate", SPAN_OPERATION_VALIDATE);
        assert_eq!("gap.authz", SPAN_AUTHZ);
        assert_eq!("gap.plan", SPAN_PLAN);
        assert_eq!("gap.exec", SPAN_EXEC);
        assert_eq!("gap.assemble", SPAN_ASSEMBLE);
    }
}
