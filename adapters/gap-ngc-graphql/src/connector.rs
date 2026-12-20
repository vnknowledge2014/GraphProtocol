//! `GraphqlConnector<T>` implementing the NGC `Connector` trait (`spec/09-compat.md` §5.4,
//! `GQLX-001`..`GQLX-005`, `NGC-020`, `NGC-025`, `NGC-026`, `ADR-023`, `ADR-033`, `ADR-035`,
//! `SEC-011`, `INV-12`, `INV-15`, `INV-18`).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use futures_util::stream::{self, Stream, StreamExt};
use gap_core::error::{NgcErrorCode, NgcErrorInfo, clamp_error_message};
use gap_ngc_sdk::connector::{BoxStream, CallScope, Connector, NgcResult};
use gap_ngc_sdk::error::{json_map_to_prost_struct, ngc_error_to_proto};
use gap_ngc_sdk::foreach::{
    CanonicalKey, ForeachConfig, PartitionOptions, SlotRows, foreach, partition_by_key,
    truncate_rows_to_byte_cap,
};
use gap_proto::NGC_WIRE_VERSION;
use gap_proto::ngc::v1::{
    ApprovalProof, Capabilities, Complete, ConnectorDescription, DescribeRequest, DescribeResponse,
    Event, HealthRequest, HealthResponse, Limits, MutateRequest, MutateResponse, MutationOutcome,
    OpKind, PaginationKind, Protocol, QueryRequest, QueryResponse, RowSetChunk, ServingStatus,
    SideEffectHint, SubscribeRequest, query_response,
};
use gap_sec::crypto::{Ed25519VerifyingKey, base64url_decode, blake3_hash, hex_encode};
use gap_sec::vault::{EnvVault, Redactor, Vault};
use http::{HeaderName, HeaderValue, StatusCode};
use serde_json::{Map, Value, json};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::{Instant, sleep_until};

use crate::auth::GraphqlAuthRuntime;
use crate::config::{
    BatchStrategy, GraphqlConfig, UpstreamSchemaSource, validate_auth_strategy,
    validate_batch_strategy, validate_endpoint,
};
use crate::rewrite::{
    build_aliased_batch_call, build_entities_batch_call, build_hasura_in_batch_call,
    build_single_call, extract_aliased_batch_results, extract_entities_batch_results,
    extract_hasura_in_batch_rows_with_truncation, extract_single_result, merge_operation_args,
};
use crate::schema::{
    ExtractedGraphqlOp, FEDERATION_SERVICE_SDL_QUERY, GraphqlSchemaBundle, INTROSPECTION_QUERY,
    build_bundle_from_sdl, extract_graphql_schema,
};
use crate::transport::{
    GraphqlHttpRequest, GraphqlSseFrame, GraphqlTransport, ReqwestGraphqlTransport,
    build_default_transport, build_outbound_headers, map_graphql_errors_with_redactor,
};

const SATURATED_RETRY_AFTER_MS: u32 = 100;
const APPROVAL_PROOF_DOMAIN_V2: &[u8] = b"gap-approval-v2";
const APPROVAL_CLOCK_SKEW_TOLERANCE_MS: i64 = 60_000;
const MAX_APPROVAL_REPLAY_PER_TENANT: usize = 4_096;

#[derive(Default)]
struct TenantApprovalReplayCache {
    per_tenant: BTreeMap<String, TenantReplayBucket>,
}

#[derive(Default)]
struct TenantReplayBucket {
    entries: BTreeMap<String, i64>,
    order: VecDeque<(String, i64)>,
}

impl TenantApprovalReplayCache {
    fn consume_once(
        &mut self,
        tenant_id: &str,
        approval_id: &str,
        now_ms: i64,
        ttl_ms: i64,
    ) -> bool {
        let bucket = self.per_tenant.entry(tenant_id.to_owned()).or_default();
        while let Some((front_id, front_exp)) = bucket.order.front() {
            if *front_exp <= now_ms {
                let expired_id = front_id.clone();
                let expired_exp = *front_exp;
                bucket.order.pop_front();
                if bucket.entries.get(&expired_id) == Some(&expired_exp) {
                    bucket.entries.remove(&expired_id);
                }
            } else {
                break;
            }
        }
        if bucket
            .entries
            .get(approval_id)
            .is_some_and(|exp| *exp > now_ms)
        {
            return false;
        }
        while bucket.entries.len() >= MAX_APPROVAL_REPLAY_PER_TENANT {
            if let Some((old_id, old_exp)) = bucket.order.pop_front() {
                if bucket.entries.get(&old_id) == Some(&old_exp) {
                    bucket.entries.remove(&old_id);
                }
            } else {
                break;
            }
        }
        let exp = now_ms.saturating_add(ttl_ms.max(1));
        bucket.entries.insert(approval_id.to_owned(), exp);
        bucket.order.push_back((approval_id.to_owned(), exp));
        true
    }
}

struct Shared<T> {
    config: GraphqlConfig,
    transport: T,
    auth: GraphqlAuthRuntime,
    redactor: Arc<Redactor>,
    bundle: GraphqlSchemaBundle,
    description: ConnectorDescription,
    in_flight_gate: Arc<Semaphore>,
    approval_replay: Mutex<TenantApprovalReplayCache>,
}

struct GuardedStream<T> {
    inner: BoxStream<T>,
    _permit: OwnedSemaphorePermit,
}

impl<T> Stream for GuardedStream<T> {
    type Item = NgcResult<T>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.inner.as_mut().poll_next(cx)
    }
}

/// Outbound upstream GraphQL [`Connector`] adapter (`L4`, `spec/09-compat.md` §5.4).
pub struct GraphqlConnector<T = ReqwestGraphqlTransport> {
    shared: Arc<Shared<T>>,
}

impl<T> Clone for GraphqlConnector<T> {
    fn clone(&self) -> Self {
        Self {
            shared: Arc::clone(&self.shared),
        }
    }
}

impl<T> std::fmt::Debug for GraphqlConnector<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GraphqlConnector")
            .field("connector_id", &self.shared.config.connector_id)
            .field("endpoint", &self.shared.config.endpoint)
            .field("branch_namespace", &self.shared.config.branch_namespace)
            .field(
                "operations",
                &self
                    .shared
                    .bundle
                    .descriptors
                    .iter()
                    .map(|d| &d.name)
                    .collect::<Vec<_>>(),
            )
            .finish_non_exhaustive()
    }
}

impl GraphqlConnector<ReqwestGraphqlTransport> {
    /// Initializes a `gap-net`-backed [`GraphqlConnector`], probing `__schema` introspection or
    /// Apollo Federation v2 `{ _service { sdl } }` when configured (`GQLX-003`).
    ///
    /// # Errors
    ///
    /// Returns `INVALID_ARGUMENT` / `FAILED_PRECONDITION` / `UPSTREAM_ERROR` on invalid configuration,
    /// unsafe credentials, or introspection/SDL failure.
    pub async fn connect(config: GraphqlConfig) -> NgcResult<Self> {
        Self::connect_with_security(
            config,
            Arc::new(EnvVault::with_prefix("")),
            Arc::new(Redactor::new()),
        )
        .await
    }

    /// Initializes a `gap-net`-backed [`GraphqlConnector`] with explicit [`Vault`] and [`Redactor`]
    /// instances for `HasuraClaims`, `TokenExchange`, and `Static` secret refs (`GQLX-001`,
    /// `GQLX-002`, `SEC-041`).
    ///
    /// # Errors
    ///
    /// Returns `INVALID_ARGUMENT` / `UNAUTHENTICATED` / `FAILED_PRECONDITION` / `UPSTREAM_ERROR` on
    /// config, Vault, token exchange, or schema discovery failure.
    pub async fn connect_with_security(
        config: GraphqlConfig,
        vault: Arc<dyn Vault>,
        redactor: Arc<Redactor>,
    ) -> NgcResult<Self> {
        let transport = build_default_transport(&config, Arc::clone(&redactor))?;
        Self::with_transport_and_security(config, transport, vault, redactor).await
    }
}

impl<T: GraphqlTransport> GraphqlConnector<T> {
    /// Creates a [`GraphqlConnector`] over a custom [`GraphqlTransport`], resolving credentials and schema.
    ///
    /// # Errors
    ///
    /// Returns `INVALID_ARGUMENT` / `FAILED_PRECONDITION` / `UPSTREAM_ERROR` on config, credential,
    /// or schema normalization failures.
    pub async fn with_transport(config: GraphqlConfig, transport: T) -> NgcResult<Self> {
        Self::with_transport_and_security(
            config,
            transport,
            Arc::new(EnvVault::with_prefix("")),
            Arc::new(Redactor::new()),
        )
        .await
    }

    /// Creates a [`GraphqlConnector`] over a custom [`GraphqlTransport`] with explicit [`Vault`] and
    /// [`Redactor`] instances (`GQLX-001`..`GQLX-003`).
    ///
    /// # Errors
    ///
    /// Returns `INVALID_ARGUMENT` / `UNAUTHENTICATED` / `FAILED_PRECONDITION` / `UPSTREAM_ERROR` on
    /// config, credential, Vault, or schema normalization failures.
    pub async fn with_transport_and_security(
        config: GraphqlConfig,
        transport: T,
        vault: Arc<dyn Vault>,
        redactor: Arc<Redactor>,
    ) -> NgcResult<Self> {
        validate_config(&config)?;
        let auth = GraphqlAuthRuntime::from_config(&config, &*vault, Arc::clone(&redactor))?;
        let bundle = discover_schema_bundle(&config, &transport, &auth, &redactor).await?;
        Ok(Self::from_bundle(config, transport, auth, redactor, bundle))
    }

    /// Synchronous constructor when caller supplies upstream SDL directly (`UpstreamSchemaSource::Sdl`).
    ///
    /// # Errors
    ///
    /// Returns `INVALID_ARGUMENT` / `FAILED_PRECONDITION` on invalid SDL or config.
    pub fn from_sdl(config: GraphqlConfig, transport: T, sdl: &str) -> NgcResult<Self> {
        Self::from_sdl_with_security(
            config,
            transport,
            sdl,
            Arc::new(EnvVault::with_prefix("")),
            Arc::new(Redactor::new()),
        )
    }

    /// Synchronous constructor from explicit SDL with custom [`Vault`] and [`Redactor`] (`GQLX-001`).
    ///
    /// # Errors
    ///
    /// Returns `INVALID_ARGUMENT` / `UNAUTHENTICATED` / `FAILED_PRECONDITION` on invalid SDL, Vault
    /// lookup, or configuration.
    pub fn from_sdl_with_security(
        config: GraphqlConfig,
        transport: T,
        sdl: &str,
        vault: Arc<dyn Vault>,
        redactor: Arc<Redactor>,
    ) -> NgcResult<Self> {
        validate_config(&config)?;
        let auth = GraphqlAuthRuntime::from_config(&config, &*vault, Arc::clone(&redactor))?;
        let bundle = build_bundle_from_sdl(sdl, &config)?;
        Ok(Self::from_bundle(config, transport, auth, redactor, bundle))
    }

    fn from_bundle(
        config: GraphqlConfig,
        transport: T,
        auth: GraphqlAuthRuntime,
        redactor: Arc<Redactor>,
        bundle: GraphqlSchemaBundle,
    ) -> Self {
        let description = build_description(&config, &bundle);
        let cap = usize::try_from(config.max_in_flight.max(1)).unwrap_or(1);
        Self {
            shared: Arc::new(Shared {
                config,
                transport,
                auth,
                redactor,
                bundle,
                description,
                in_flight_gate: Arc::new(Semaphore::new(cap)),
                approval_replay: Mutex::new(TenantApprovalReplayCache::default()),
            }),
        }
    }

    /// Borrows the normalized [`GraphqlSchemaBundle`] (namespaced SDL, Relay flags, Federation entities).
    #[must_use]
    pub fn schema_bundle(&self) -> &GraphqlSchemaBundle {
        &self.shared.bundle
    }

    /// Borrows the connector [`Redactor`] holding registered outbound credentials (`SEC-011`, `ADR-034`).
    #[must_use]
    pub fn redactor(&self) -> &Arc<Redactor> {
        &self.shared.redactor
    }
}

async fn discover_schema_bundle<T: GraphqlTransport>(
    config: &GraphqlConfig,
    transport: &T,
    auth: &GraphqlAuthRuntime,
    redactor: &Redactor,
) -> NgcResult<GraphqlSchemaBundle> {
    let timeout = Duration::from_millis(u64::from(config.default_timeout_ms.max(1)));
    match &config.schema_source {
        UpstreamSchemaSource::FederationServiceSdl => {
            let headers = auth.resolve_startup_headers(timeout).await?;
            probe_federation_service_sdl(transport, headers, config, redactor).await
        }
        UpstreamSchemaSource::LiveIntrospection => {
            let headers = auth.resolve_startup_headers(timeout).await?;
            if config.federation_v2_discovery {
                match probe_federation_service_sdl(transport, headers.clone(), config, redactor)
                    .await
                {
                    Ok(bundle) => Ok(bundle),
                    Err(fed_err) if should_fallback_discovery(&fed_err) => {
                        match probe_live_introspection(transport, headers, config, redactor).await {
                            Ok(bundle) => Ok(bundle),
                            Err(_) => Err(fed_err),
                        }
                    }
                    Err(fed_err) => Err(fed_err),
                }
            } else {
                match probe_live_introspection(transport, headers.clone(), config, redactor).await {
                    Ok(bundle) => Ok(bundle),
                    Err(intro_err) if should_fallback_discovery(&intro_err) => {
                        match probe_federation_service_sdl(transport, headers, config, redactor)
                            .await
                        {
                            Ok(bundle) => Ok(bundle),
                            Err(_) => Err(intro_err),
                        }
                    }
                    Err(intro_err) => Err(intro_err),
                }
            }
        }
        src => extract_graphql_schema(src, config),
    }
}

fn should_fallback_discovery(err: &NgcErrorInfo) -> bool {
    !matches!(
        err.code,
        NgcErrorCode::Cancelled
            | NgcErrorCode::DeadlineExceeded
            | NgcErrorCode::Unavailable
            | NgcErrorCode::Unauthenticated
    )
}

async fn probe_live_introspection<T: GraphqlTransport>(
    transport: &T,
    headers: Vec<(HeaderName, HeaderValue)>,
    config: &GraphqlConfig,
    redactor: &Redactor,
) -> NgcResult<GraphqlSchemaBundle> {
    let timeout = Duration::from_millis(u64::from(config.default_timeout_ms.max(1)));
    let req = GraphqlHttpRequest {
        query: INTROSPECTION_QUERY.to_owned(),
        variables: Map::new(),
        operation_name: Some("GapIntrospectionQuery".to_owned()),
        headers,
        timeout,
    };
    let wire = transport
        .post(req)
        .await
        .map_err(|e| scrub_error(redactor, e))?;
    let data = wire.data.ok_or_else(|| {
        NgcErrorInfo::new(
            NgcErrorCode::UpstreamError,
            "upstream GraphQL introspection returned no `data`",
        )
    })?;
    extract_graphql_schema(&UpstreamSchemaSource::IntrospectionJson(data), config)
}

async fn probe_federation_service_sdl<T: GraphqlTransport>(
    transport: &T,
    headers: Vec<(HeaderName, HeaderValue)>,
    config: &GraphqlConfig,
    redactor: &Redactor,
) -> NgcResult<GraphqlSchemaBundle> {
    let timeout = Duration::from_millis(u64::from(config.default_timeout_ms.max(1)));
    let req = GraphqlHttpRequest {
        query: FEDERATION_SERVICE_SDL_QUERY.to_owned(),
        variables: Map::new(),
        operation_name: Some("GapFederationServiceSdl".to_owned()),
        headers,
        timeout,
    };
    let wire = transport
        .post(req)
        .await
        .map_err(|e| scrub_error(redactor, e))?;
    let sdl = wire
        .data
        .as_ref()
        .and_then(Value::as_object)
        .and_then(|d| d.get("_service"))
        .and_then(Value::as_object)
        .and_then(|s| s.get("sdl"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            NgcErrorInfo::new(
                NgcErrorCode::UpstreamError,
                "upstream GraphQL `_service { sdl }` response missing non-empty SDL string",
            )
        })?;
    build_bundle_from_sdl(sdl, config)
}

fn validate_config(config: &GraphqlConfig) -> NgcResult<()> {
    if config.connector_id.trim().is_empty() {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            "GraphqlConfig.connector_id must not be empty",
        ));
    }
    if config.max_in_flight == 0 {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            "GraphqlConfig.max_in_flight must be >= 1",
        ));
    }
    if config.default_timeout_ms == 0 {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            "GraphqlConfig.default_timeout_ms must be >= 1",
        ));
    }
    if config.max_sse_frame_bytes == 0 {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            "GraphqlConfig.max_sse_frame_bytes must be >= 1",
        ));
    }
    validate_auth_strategy(
        &config.auth_strategy,
        &config.endpoint,
        config.allow_insecure_non_loopback,
    )?;
    validate_batch_strategy(&config.batch_strategy)?;
    validate_endpoint(
        &config.endpoint,
        !config.credentials.is_empty() || config.auth_strategy.sends_credentials(),
        config.allow_insecure_non_loopback,
    )?;
    Ok(())
}

fn effective_max_batch_size(config: &GraphqlConfig) -> u32 {
    match &config.batch_strategy {
        BatchStrategy::Entities => config.max_batch_size,
        BatchStrategy::HasuraInFilter { max_batch_size, .. } => *max_batch_size,
    }
}

fn build_description(config: &GraphqlConfig, bundle: &GraphqlSchemaBundle) -> ConnectorDescription {
    let any_relay = bundle.operations.values().any(|op| op.relay.is_some());
    let any_subscription = bundle
        .operations
        .values()
        .any(|op| op.kind == OpKind::Subscription);
    let max_batch_size = effective_max_batch_size(config);

    ConnectorDescription {
        connector_id: config.connector_id.clone(),
        connector_version: config.connector_version.clone(),
        ngc_version: NGC_WIRE_VERSION.to_owned(),
        protocol: Protocol::Graphql as i32,
        spec_hash: bundle.spec_hash.clone(),
        capabilities: Some(Capabilities {
            foreach_batch: max_batch_size > 0,
            predicate_ops: Vec::new(),
            order_by: false,
            pagination: if any_relay {
                PaginationKind::PaginationCursor as i32
            } else {
                PaginationKind::PaginationNone as i32
            },
            native_traverse: false,
            subscribe: any_subscription,
            tasks: false,
            dry_run: config.supports_dry_run,
            idempotency: false,
            sketch: false,
            explain: false,
            as_of: false,
        }),
        limits: Some(Limits {
            max_batch_size,
            max_in_flight: config.max_in_flight,
            max_page_size: config.max_page_size,
            default_timeout_ms: config.default_timeout_ms,
            max_response_bytes: config.max_response_bytes,
        }),
        schema_sdl: bundle.schema_sdl.clone(),
        operations: bundle.descriptors.clone(),
        meta: None,
        auth: None,
    }
}

fn check_scope(scope: &CallScope) -> NgcResult<()> {
    if scope.cancel.is_cancelled() {
        return Err(NgcErrorInfo::new(NgcErrorCode::Cancelled, "call cancelled"));
    }
    if Instant::now() >= scope.deadline {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::DeadlineExceeded,
            "call deadline exceeded",
        ));
    }
    Ok(())
}

fn remaining_timeout(config: &GraphqlConfig, scope: &CallScope) -> NgcResult<Duration> {
    check_scope(scope)?;
    let rem = scope.deadline.saturating_duration_since(Instant::now());
    if rem.is_zero() {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::DeadlineExceeded,
            "call deadline exceeded",
        ));
    }
    let default_d = Duration::from_millis(u64::from(config.default_timeout_ms.max(1)));
    Ok(rem.min(default_d))
}

fn subscription_timeout(scope: &CallScope) -> NgcResult<Duration> {
    check_scope(scope)?;
    let rem = scope.deadline.saturating_duration_since(Instant::now());
    if rem.is_zero() {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::DeadlineExceeded,
            "subscription deadline exceeded",
        ));
    }
    Ok(rem)
}

fn lookup_op<'a>(bundle: &'a GraphqlSchemaBundle, name: &str) -> NgcResult<&'a ExtractedGraphqlOp> {
    bundle.operations.get(name).ok_or_else(|| {
        NgcErrorInfo::new(
            NgcErrorCode::NotFound,
            format!("unknown GraphQL operation `{name}`"),
        )
    })
}

fn prost_struct_to_value_map(st: &prost_types::Struct) -> Map<String, Value> {
    gap_ngc_sdk::error::prost_struct_to_json_map(st)
}

fn merge_args_with_value_map(
    op: &ExtractedGraphqlOp,
    base: Option<&prost_types::Struct>,
    overlay_map: &Map<String, Value>,
    page: Option<&gap_proto::ngc::v1::Page>,
) -> Map<String, Value> {
    let mut merged = merge_operation_args(op, base, None, page);
    for (k, v) in overlay_map {
        merged.insert(k.clone(), v.clone());
    }
    merged
}

fn current_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

fn push_len_prefixed(msg: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    msg.extend_from_slice(&len.to_le_bytes());
    msg.extend_from_slice(bytes);
}

fn sort_json_keys(val: &Value, normalize_ints: bool) -> Value {
    match val {
        Value::Object(map) => {
            let sorted: BTreeMap<String, Value> = map
                .iter()
                .map(|(k, v)| (k.clone(), sort_json_keys(v, normalize_ints)))
                .collect();
            let mut out = Map::with_capacity(sorted.len());
            for (k, v) in sorted {
                out.insert(k, v);
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(
            arr.iter()
                .map(|v| sort_json_keys(v, normalize_ints))
                .collect(),
        ),
        Value::Number(num) if normalize_ints => {
            if let Some(i) = num.as_i64() {
                json!(i)
            } else if let Some(u) = num.as_u64() {
                json!(u)
            } else if let Some(f) = num.as_f64() {
                if f.is_finite()
                    && f.fract() == 0.0
                    && (-9_007_199_254_740_992.0..=9_007_199_254_740_992.0).contains(&f)
                {
                    #[allow(clippy::cast_possible_truncation)]
                    let int_val = f as i64;
                    json!(int_val)
                } else {
                    let norm = if f == 0.0 { 0.0 } else { f };
                    serde_json::Number::from_f64(norm).map_or(Value::Null, Value::Number)
                }
            } else {
                val.clone()
            }
        }
        other => other.clone(),
    }
}

fn approval_args_hash(operation: &str, canonical_args: &Value) -> [u8; 32] {
    let serialized = canonical_args.to_string();
    let mut payload = Vec::with_capacity(operation.len() + 1 + serialized.len());
    payload.extend_from_slice(operation.as_bytes());
    payload.push(0);
    payload.extend_from_slice(serialized.as_bytes());
    blake3_hash(&payload)
}

#[allow(clippy::too_many_arguments)]
fn approval_proof_signing_bytes_v2(
    tenant_id: &str,
    target_branch: &str,
    approval_id: &str,
    decided_by: &str,
    decided_at: &prost_types::Timestamp,
    operation: &str,
    args_hash: [u8; 32],
    idempotency_key: &str,
) -> Vec<u8> {
    let args_hex = hex_encode(&args_hash);
    let mut msg = Vec::with_capacity(
        APPROVAL_PROOF_DOMAIN_V2.len()
            + tenant_id.len()
            + target_branch.len()
            + approval_id.len()
            + decided_by.len()
            + operation.len()
            + args_hex.len()
            + idempotency_key.len()
            + 64,
    );
    push_len_prefixed(&mut msg, APPROVAL_PROOF_DOMAIN_V2);
    push_len_prefixed(&mut msg, tenant_id.as_bytes());
    push_len_prefixed(&mut msg, target_branch.as_bytes());
    push_len_prefixed(&mut msg, approval_id.as_bytes());
    push_len_prefixed(&mut msg, decided_by.as_bytes());
    msg.extend_from_slice(&decided_at.seconds.to_le_bytes());
    msg.extend_from_slice(&decided_at.nanos.to_le_bytes());
    push_len_prefixed(&mut msg, operation.as_bytes());
    push_len_prefixed(&mut msg, args_hex.as_bytes());
    push_len_prefixed(&mut msg, idempotency_key.as_bytes());
    msg
}

#[allow(clippy::too_many_arguments)]
fn verify_approval_proof_v2(
    verifying_key: &Ed25519VerifyingKey,
    proof: &ApprovalProof,
    expected_tenant_id: &str,
    expected_target_branch: &str,
    expected_operation: &str,
    args_value: &Value,
    expected_idempotency_key: &str,
    now_ms: i64,
    max_approval_ttl_ms: i64,
) -> NgcResult<()> {
    for (name, val) in [
        ("tenant_id", expected_tenant_id),
        ("target_branch", expected_target_branch),
        ("approval_id", proof.approval_id.as_str()),
        ("decided_by", proof.decided_by.as_str()),
        ("operation", expected_operation),
        ("idempotency_key", expected_idempotency_key),
    ] {
        if val.is_empty() || val.contains('\0') {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::PermissionDenied,
                format!("approval proof field `{name}` must be non-empty and contain no NUL bytes"),
            ));
        }
    }
    if max_approval_ttl_ms <= 0 {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::PermissionDenied,
            "approval proof TTL must be positive",
        ));
    }
    let Some(decided_ts) = proof.decided_at.as_ref() else {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::PermissionDenied,
            "incomplete approval proof metadata",
        ));
    };
    if !(0..1_000_000_000).contains(&decided_ts.nanos) {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::PermissionDenied,
            "invalid approval proof timestamp nanoseconds",
        ));
    }
    let decided_ms = decided_ts
        .seconds
        .checked_mul(1_000)
        .and_then(|s| s.checked_add(i64::from(decided_ts.nanos / 1_000_000)))
        .ok_or_else(|| {
            NgcErrorInfo::new(
                NgcErrorCode::PermissionDenied,
                "approval proof timestamp overflow",
            )
        })?;
    if decided_ms > now_ms.saturating_add(APPROVAL_CLOCK_SKEW_TOLERANCE_MS) {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::PermissionDenied,
            "approval proof decided_at is in the future",
        ));
    }
    if now_ms.saturating_sub(decided_ms) > max_approval_ttl_ms {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::PermissionDenied,
            "approval proof expired",
        ));
    }
    let raw_sig = base64url_decode(&proof.signature).map_err(|_| {
        NgcErrorInfo::new(
            NgcErrorCode::PermissionDenied,
            "malformed approval proof signature",
        )
    })?;
    let canon_hash = approval_args_hash(expected_operation, &sort_json_keys(args_value, true));
    let msg_canon = approval_proof_signing_bytes_v2(
        expected_tenant_id,
        expected_target_branch,
        &proof.approval_id,
        &proof.decided_by,
        decided_ts,
        expected_operation,
        canon_hash,
        expected_idempotency_key,
    );
    if verifying_key.verify(&msg_canon, &raw_sig).is_ok() {
        return Ok(());
    }
    let raw_hash = approval_args_hash(expected_operation, &sort_json_keys(args_value, false));
    if raw_hash != canon_hash {
        let msg_raw = approval_proof_signing_bytes_v2(
            expected_tenant_id,
            expected_target_branch,
            &proof.approval_id,
            &proof.decided_by,
            decided_ts,
            expected_operation,
            raw_hash,
            expected_idempotency_key,
        );
        if verifying_key.verify(&msg_raw, &raw_sig).is_ok() {
            return Ok(());
        }
    }
    Err(NgcErrorInfo::new(
        NgcErrorCode::PermissionDenied,
        "invalid approval proof signature or argument binding",
    ))
}

/// Extracts an ephemeral bearer token from resolved outbound headers for request-local
/// scrubbing without polluting the shared global [`Redactor`] (`SEC-041`).
fn extract_ephemeral_bearer(
    auth: &GraphqlAuthRuntime,
    headers: &[(HeaderName, HeaderValue)],
) -> Option<String> {
    if matches!(auth, GraphqlAuthRuntime::Static { .. }) {
        return None;
    }
    headers.iter().find_map(|(k, v)| {
        if *k == http::header::AUTHORIZATION {
            v.to_str()
                .ok()
                .and_then(|s| s.strip_prefix("Bearer "))
                .map(str::trim)
                .filter(|t| !t.is_empty())
                .map(ToOwned::to_owned)
        } else {
            None
        }
    })
}

fn scrub_text_scoped(redactor: &Redactor, ephemeral: Option<&str>, text: &str) -> String {
    let mut out = redactor.redact_text(text);
    if let Some(tok) = ephemeral
        && !tok.is_empty()
        && out.contains(tok)
    {
        out = out.replace(tok, gap_sec::vault::REDACTED_TOKEN);
    }
    out
}

fn scrub_error_scoped(
    redactor: &Redactor,
    ephemeral: Option<&str>,
    err: NgcErrorInfo,
) -> NgcErrorInfo {
    let scrubbed = scrub_text_scoped(redactor, ephemeral, err.message());
    let msg = clamp_error_message(&scrubbed);
    let mut out = NgcErrorInfo::new(err.code, msg);
    if err.retryable {
        out = out.with_retry(true, err.retry_after_ms);
    }
    out
}

fn scrub_json_value_scoped(redactor: &Redactor, ephemeral: Option<&str>, val: &mut Value) {
    match val {
        Value::String(s) => {
            let cleaned = scrub_text_scoped(redactor, ephemeral, s);
            if cleaned != *s {
                *s = cleaned;
            }
        }
        Value::Array(items) => {
            for item in items {
                scrub_json_value_scoped(redactor, ephemeral, item);
            }
        }
        Value::Object(map) => scrub_json_map_scoped(redactor, ephemeral, map),
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

fn scrub_json_map_scoped(
    redactor: &Redactor,
    ephemeral: Option<&str>,
    map: &mut Map<String, Value>,
) {
    for val in map.values_mut() {
        scrub_json_value_scoped(redactor, ephemeral, val);
    }
}

fn scrub_prost_value_scoped(
    redactor: &Redactor,
    ephemeral: Option<&str>,
    val: &mut prost_types::Value,
) {
    match &mut val.kind {
        Some(prost_types::value::Kind::StringValue(s)) => {
            let cleaned = scrub_text_scoped(redactor, ephemeral, s);
            if cleaned != *s {
                *s = cleaned;
            }
        }
        Some(prost_types::value::Kind::ListValue(list)) => {
            for item in &mut list.values {
                scrub_prost_value_scoped(redactor, ephemeral, item);
            }
        }
        Some(prost_types::value::Kind::StructValue(st)) => {
            scrub_prost_struct_scoped(redactor, ephemeral, st);
        }
        None
        | Some(
            prost_types::value::Kind::NullValue(_)
            | prost_types::value::Kind::NumberValue(_)
            | prost_types::value::Kind::BoolValue(_),
        ) => {}
    }
}

fn scrub_prost_struct_scoped(
    redactor: &Redactor,
    ephemeral: Option<&str>,
    st: &mut prost_types::Struct,
) {
    for v in st.fields.values_mut() {
        scrub_prost_value_scoped(redactor, ephemeral, v);
    }
}

fn scrub_error(redactor: &Redactor, err: NgcErrorInfo) -> NgcErrorInfo {
    scrub_error_scoped(redactor, None, err)
}

fn current_prost_timestamp() -> prost_types::Timestamp {
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let seconds = i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX);
    let nanos = i32::try_from(elapsed.subsec_nanos()).unwrap_or(0);
    prost_types::Timestamp { seconds, nanos }
}

impl<T: GraphqlTransport> Connector for GraphqlConnector<T> {
    async fn describe(
        &self,
        request: DescribeRequest,
        scope: CallScope,
    ) -> NgcResult<DescribeResponse> {
        check_scope(&scope)?;
        if !request.known_spec_hash.is_empty()
            && request.known_spec_hash == self.shared.bundle.spec_hash
        {
            return Ok(DescribeResponse {
                not_modified: true,
                description: None,
            });
        }
        Ok(DescribeResponse {
            not_modified: false,
            description: Some(self.shared.description.clone()),
        })
    }

    async fn query(
        &self,
        request: QueryRequest,
        scope: CallScope,
    ) -> NgcResult<BoxStream<QueryResponse>> {
        check_scope(&scope)?;
        let permit = Arc::clone(&self.shared.in_flight_gate)
            .try_acquire_owned()
            .map_err(|_| {
                NgcErrorInfo::new(
                    NgcErrorCode::ResourceExhausted,
                    "GraphQL connector max_in_flight saturated",
                )
                .with_retry(true, SATURATED_RETRY_AFTER_MS)
            })?;

        let op = lookup_op(&self.shared.bundle, &request.operation)?.clone();
        if op.kind != OpKind::Query {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                format!(
                    "GraphQL operation `{}` is {:?} and cannot execute via Query",
                    request.operation, op.kind
                ),
            ));
        }

        let auth_headers = self
            .shared
            .auth
            .resolve_headers(&scope, request.ctx.as_ref())
            .await
            .map_err(|e| scrub_error(&self.shared.redactor, e))?;
        let ephemeral_tok = extract_ephemeral_bearer(&self.shared.auth, &auth_headers);
        let headers = build_outbound_headers(&auth_headers, &scope);

        if request.foreach.is_empty() {
            let started = Instant::now();
            let timeout = remaining_timeout(&self.shared.config, &scope)?;
            let args_map =
                merge_operation_args(&op, request.arguments.as_ref(), None, request.page.as_ref());
            let prepared = build_single_call(
                &op,
                &args_map,
                request.selection.as_ref(),
                &self.shared.bundle.upstream_schema,
                &self.shared.bundle.branch_to_upstream_type,
            )?;
            let wire = self
                .shared
                .transport
                .post(GraphqlHttpRequest {
                    query: prepared.query,
                    variables: prepared.variables,
                    operation_name: Some(prepared.operation_name),
                    headers,
                    timeout,
                })
                .await
                .map_err(|e| {
                    scrub_error_scoped(&self.shared.redactor, ephemeral_tok.as_deref(), e)
                })?;
            let mut decoded =
                extract_single_result(&op, wire.data.as_ref(), &wire.errors, prepared.relay_unwrap)
                    .map_err(|e| {
                        scrub_error_scoped(&self.shared.redactor, ephemeral_tok.as_deref(), e)
                    })?;
            for row in &mut decoded.rows {
                scrub_prost_struct_scoped(&self.shared.redactor, ephemeral_tok.as_deref(), row);
            }
            let partial_err_proto = decoded.partial_error.map(|msg| {
                let scrubbed = scrub_error_scoped(
                    &self.shared.redactor,
                    ephemeral_tok.as_deref(),
                    NgcErrorInfo::new(NgcErrorCode::UpstreamError, msg),
                );
                ngc_error_to_proto(&scrubbed)
            });
            let truncated =
                truncate_rows_to_byte_cap(&mut decoded.rows, self.shared.config.max_response_bytes);
            let rows_total = u64::try_from(decoded.rows.len()).unwrap_or(u64::MAX);
            let next_cursor = if truncated {
                String::new()
            } else {
                decoded.next_cursor
            };
            let latency_us = u32::try_from(started.elapsed().as_micros()).unwrap_or(u32::MAX);

            let chunks = vec![
                Ok(QueryResponse {
                    chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                        foreach_index: 0,
                        rows: decoded.rows,
                        last_for_index: true,
                        error: partial_err_proto,
                    })),
                }),
                Ok(QueryResponse {
                    chunk: Some(query_response::Chunk::Complete(Complete {
                        next_cursor,
                        truncated,
                        rows_total,
                        upstream_calls: 1,
                        latency_us,
                    })),
                }),
            ];
            return Ok(Box::pin(GuardedStream {
                inner: Box::pin(stream::iter(chunks)),
                _permit: permit,
            }));
        }

        let hasura_cfg = match &self.shared.config.batch_strategy {
            BatchStrategy::HasuraInFilter {
                query_field,
                filter_arg,
                key_field,
                max_batch_size,
            } if query_field.trim().is_empty() || query_field.trim() == op.name => Some((
                filter_arg.clone(),
                key_field.clone(),
                usize::try_from((*max_batch_size).max(1)).unwrap_or(1),
            )),
            _ => None,
        };

        let max_batch = hasura_cfg.as_ref().map_or_else(
            || usize::try_from(self.shared.config.max_batch_size).unwrap_or(0),
            |(_, _, b)| *b,
        );
        if max_batch == 0 {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "foreach is unsupported when GraphqlConfig.max_batch_size == 0",
            ));
        }

        // Batch up to `max_batch_size` distinct variable sets into ONE upstream HTTP call
        // (Hasura `_in` filter batch, Federation `_entities`, or aliased root fields `_b0.._bN`)
        // so `N` distinct keys execute in `ceil(N / max_batch_size)` calls (`GQLX-004`, `NGC-020`,
        // `NGC-026`, `INV-18`).
        let max_in_flight = usize::try_from(self.shared.config.max_in_flight.max(1)).unwrap_or(1);
        let foreach_cfg = ForeachConfig::new(max_batch, max_in_flight);

        let shared = Arc::clone(&self.shared);
        let base_args = request.arguments.clone();
        let page = request.page.clone();
        let selection = request.selection.clone();
        let scope_for_batch = scope.clone();

        let run = foreach(request.foreach, foreach_cfg, &scope, move |inputs| {
            let shared = Arc::clone(&shared);
            let op = op.clone();
            let base_args = base_args.clone();
            let page = page.clone();
            let selection = selection.clone();
            let headers = headers.clone();
            let ephemeral_tok = ephemeral_tok.clone();
            let scope_call = scope_for_batch.clone();
            let hasura_cfg = hasura_cfg.clone();

            async move {
                let timeout = remaining_timeout(&shared.config, &scope_call)?;

                if let Some((filter_arg, key_field, _)) = hasura_cfg {
                    let mut elem_outcomes: Vec<Option<NgcResult<SlotRows>>> =
                        vec![None; inputs.len()];
                    let mut valid_positions = Vec::with_capacity(inputs.len());
                    let mut keys_canonical = Vec::with_capacity(inputs.len());
                    let mut unique_json_keys = Vec::with_capacity(inputs.len());
                    let mut seen_keys = BTreeSet::new();
                    for (idx, item) in inputs.iter().enumerate() {
                        let item_map = prost_struct_to_value_map(item);
                        let Some(key_val) = item_map.get(&key_field).filter(|v| !v.is_null())
                        else {
                            elem_outcomes[idx] = Some(Err(NgcErrorInfo::new(
                                NgcErrorCode::InvalidArgument,
                                format!(
                                    "missing HasuraInFilter key `{key_field}` in batch item {idx} for `{}`",
                                    op.name
                                ),
                            )));
                            continue;
                        };
                        let canon = CanonicalKey::from_json_value(key_val);
                        if seen_keys.insert(canon.clone()) {
                            unique_json_keys.push(key_val.clone());
                        }
                        valid_positions.push(idx);
                        keys_canonical.push(canon);
                    }

                    if !valid_positions.is_empty() {
                        let base_args_map =
                            merge_operation_args(&op, base_args.as_ref(), None, page.as_ref());
                        let call = build_hasura_in_batch_call(
                            &op,
                            &base_args_map,
                            &filter_arg,
                            &key_field,
                            &unique_json_keys,
                            selection.as_ref(),
                            &shared.bundle.upstream_schema,
                            &shared.bundle.branch_to_upstream_type,
                        )?;
                        let wire = shared
                            .transport
                            .post(GraphqlHttpRequest {
                                query: call.prepared.query,
                                variables: call.prepared.variables,
                                operation_name: Some(call.prepared.operation_name),
                                headers,
                                timeout,
                            })
                            .await
                            .map_err(|e| {
                                scrub_error_scoped(&shared.redactor, ephemeral_tok.as_deref(), e)
                            })?;
                        let (rows, relay_truncated) = extract_hasura_in_batch_rows_with_truncation(
                            &op,
                            wire.data.as_ref(),
                            &wire.errors,
                            call.prepared.relay_unwrap,
                        )
                        .map_err(|e| {
                            scrub_error_scoped(&shared.redactor, ephemeral_tok.as_deref(), e)
                        })?;
                        let limit_hit = base_args_map
                            .get("limit")
                            .and_then(Value::as_u64)
                            .and_then(|l| usize::try_from(l).ok())
                            .is_some_and(|l| l > 0 && rows.len() >= l);
                        let upstream_truncated = relay_truncated || limit_hit;

                        let injected = call.injected_key_field;
                        let key_name = key_field.as_str();
                        let partitioned = partition_by_key(
                            &keys_canonical,
                            rows,
                            |row| row.get(key_name).map(CanonicalKey::from_json_value),
                            |mut row| {
                                if injected {
                                    row.remove(key_name);
                                }
                                scrub_json_map_scoped(
                                    &shared.redactor,
                                    ephemeral_tok.as_deref(),
                                    &mut row,
                                );
                                json_map_to_prost_struct(&row)
                            },
                            PartitionOptions {
                                per_slot_cap: None,
                                upstream_truncated,
                                fail_unverified_trailing_slots: false,
                            },
                        );
                        for (pos, slot_res) in valid_positions.into_iter().zip(partitioned) {
                            elem_outcomes[pos] = Some(slot_res);
                        }
                    }

                    return Ok(elem_outcomes
                        .into_iter()
                        .map(|opt| {
                            opt.unwrap_or_else(|| {
                                Err(NgcErrorInfo::new(
                                    NgcErrorCode::Internal,
                                    "unpopulated HasuraInFilter batch slot",
                                ))
                            })
                        })
                        .collect());
                }

                let mut elem_outcomes: Vec<Option<NgcResult<SlotRows>>> = vec![None; inputs.len()];
                let mut valid_positions = Vec::with_capacity(inputs.len());
                let mut merged_batch = Vec::with_capacity(inputs.len());
                for (idx, item) in inputs.iter().enumerate() {
                    let item_map = prost_struct_to_value_map(item);
                    let merged = merge_args_with_value_map(
                        &op,
                        base_args.as_ref(),
                        &item_map,
                        page.as_ref(),
                    );
                    if let Some(missing) = op
                        .args
                        .iter()
                        .find(|a| a.required && !merged.contains_key(&a.name))
                    {
                        elem_outcomes[idx] = Some(Err(NgcErrorInfo::new(
                            NgcErrorCode::InvalidArgument,
                            format!(
                                "missing required GraphQL argument `{}` for batch item {idx} on `{}`",
                                missing.name, op.name
                            ),
                        )));
                        continue;
                    }
                    valid_positions.push(idx);
                    merged_batch.push(merged);
                }

                if valid_positions.is_empty() {
                    return Ok(elem_outcomes
                        .into_iter()
                        .map(|opt| {
                            opt.unwrap_or_else(|| {
                                Err(NgcErrorInfo::new(
                                    NgcErrorCode::Internal,
                                    "unpopulated GraphQL batch slot",
                                ))
                            })
                        })
                        .collect());
                }

                // Prefer `_entities(representations: $reps)` when enabled & all required keys exist.
                let use_entities = op.entity_batch.as_ref().filter(|eb| {
                    merged_batch
                        .iter()
                        .all(|m| eb.key_fields.iter().all(|k| m.contains_key(k)))
                });

                let batch = if let Some(entity_map) = use_entities {
                    let prepared = build_entities_batch_call(
                        &op,
                        entity_map,
                        &merged_batch,
                        selection.as_ref(),
                        &shared.bundle.upstream_schema,
                        &shared.bundle.branch_to_upstream_type,
                    )?;
                    let wire = shared
                        .transport
                        .post(GraphqlHttpRequest {
                            query: prepared.query,
                            variables: prepared.variables,
                            operation_name: Some(prepared.operation_name),
                            headers,
                            timeout,
                        })
                        .await
                        .map_err(|e| {
                            scrub_error_scoped(&shared.redactor, ephemeral_tok.as_deref(), e)
                        })?;
                    extract_entities_batch_results(
                        merged_batch.len(),
                        wire.data.as_ref(),
                        &wire.errors,
                    )
                    .map_err(|e| {
                        scrub_error_scoped(&shared.redactor, ephemeral_tok.as_deref(), e)
                    })?
                } else {
                    let (prepared, aliases) = build_aliased_batch_call(
                        &op,
                        &merged_batch,
                        selection.as_ref(),
                        &shared.bundle.upstream_schema,
                        &shared.bundle.branch_to_upstream_type,
                    )?;
                    let wire = shared
                        .transport
                        .post(GraphqlHttpRequest {
                            query: prepared.query,
                            variables: prepared.variables,
                            operation_name: Some(prepared.operation_name),
                            headers,
                            timeout,
                        })
                        .await
                        .map_err(|e| {
                            scrub_error_scoped(&shared.redactor, ephemeral_tok.as_deref(), e)
                        })?;
                    extract_aliased_batch_results(
                        &op,
                        &aliases,
                        wire.data.as_ref(),
                        &wire.errors,
                        prepared.relay_unwrap,
                    )
                    .map_err(|e| {
                        scrub_error_scoped(&shared.redactor, ephemeral_tok.as_deref(), e)
                    })?
                };

                for (pos, res) in valid_positions.into_iter().zip(batch) {
                    elem_outcomes[pos] = Some(
                        res.map(|mut rows| {
                            for row in &mut rows {
                                scrub_prost_struct_scoped(
                                    &shared.redactor,
                                    ephemeral_tok.as_deref(),
                                    row,
                                );
                            }
                            SlotRows::new(rows)
                        })
                        .map_err(|e| {
                            scrub_error_scoped(&shared.redactor, ephemeral_tok.as_deref(), e)
                        }),
                    );
                }

                Ok(elem_outcomes
                    .into_iter()
                    .map(|opt| {
                        opt.unwrap_or_else(|| {
                            Err(NgcErrorInfo::new(
                                NgcErrorCode::Internal,
                                "unpopulated GraphQL batch slot",
                            ))
                        })
                    })
                    .collect::<Vec<_>>())
            }
        })?;

        Ok(Box::pin(GuardedStream {
            inner: run.into_bounded_query_stream(self.shared.config.max_response_bytes),
            _permit: permit,
        }))
    }

    async fn mutate(&self, request: MutateRequest, scope: CallScope) -> NgcResult<MutateResponse> {
        check_scope(&scope)?;
        let _permit = Arc::clone(&self.shared.in_flight_gate)
            .try_acquire_owned()
            .map_err(|_| {
                NgcErrorInfo::new(
                    NgcErrorCode::ResourceExhausted,
                    "GraphQL connector max_in_flight saturated",
                )
                .with_retry(true, SATURATED_RETRY_AFTER_MS)
            })?;

        if self.shared.config.read_only {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::PermissionDenied,
                "GraphQL connector is configured read_only",
            ));
        }

        let op = lookup_op(&self.shared.bundle, &request.operation)?.clone();
        if op.kind != OpKind::Mutation {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                format!(
                    "GraphQL operation `{}` is {:?}, not a Mutation",
                    request.operation, op.kind
                ),
            ));
        }

        let args_map = merge_operation_args(&op, request.arguments.as_ref(), None, None);
        let prepared = build_single_call(
            &op,
            &args_map,
            request.selection.as_ref(),
            &self.shared.bundle.upstream_schema,
            &self.shared.bundle.branch_to_upstream_type,
        )?;

        let idem_key = request
            .ctx
            .as_ref()
            .map(|c| c.idempotency_key.trim().to_owned())
            .filter(|s| !s.is_empty());
        let raw_args_val = Value::Object(args_map.clone());

        if request.dry_run {
            if !self.shared.config.supports_dry_run {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::Unimplemented,
                    "dry_run is disabled on this GraphQL connector",
                ));
            }
            if let Some(ref proof) = request.approval {
                let vk = self
                    .shared
                    .config
                    .approval_verifying_key
                    .as_ref()
                    .ok_or_else(|| {
                        NgcErrorInfo::new(
                            NgcErrorCode::FailedPrecondition,
                            "approval_verifying_key must be configured to verify ApprovalProof",
                        )
                    })?;
                verify_approval_proof_v2(
                    vk,
                    proof,
                    &scope.tenant_id,
                    &self.shared.config.connector_id,
                    &request.operation,
                    &raw_args_val,
                    idem_key.as_deref().unwrap_or(""),
                    current_unix_ms(),
                    self.shared.config.max_approval_ttl_ms,
                )?;
            }
            let mut report = Map::new();
            report.insert("dryRun".to_owned(), json!(true));
            report.insert("operation".to_owned(), json!(op.name));
            report.insert("query".to_owned(), Value::String(prepared.query));
            return Ok(MutateResponse {
                result: None,
                outcome: MutationOutcome::OutcomeDryRun as i32,
                was_replayed: false,
                compensation_token: String::new(),
                error: None,
                dry_run_report: Some(json_map_to_prost_struct(&report)),
            });
        }

        let is_irreversible =
            op.descriptor.side_effect_hint == SideEffectHint::SeIrreversible as i32;
        if is_irreversible {
            let proof = request.approval.as_ref().ok_or_else(|| {
                NgcErrorInfo::new(
                    NgcErrorCode::PermissionDenied,
                    format!(
                        "ApprovalProof is required before executing irreversible GraphQL mutation `{}`",
                        op.name
                    ),
                )
            })?;
            let key = idem_key.as_deref().ok_or_else(|| {
                NgcErrorInfo::new(
                    NgcErrorCode::PermissionDenied,
                    "irreversible GraphQL mutation requires a non-empty idempotency_key bound in ApprovalProof",
                )
            })?;
            let vk = self
                .shared
                .config
                .approval_verifying_key
                .as_ref()
                .ok_or_else(|| {
                    NgcErrorInfo::new(
                        NgcErrorCode::FailedPrecondition,
                        "approval_verifying_key must be configured to execute irreversible GraphQL mutations",
                    )
                })?;
            let now_ms = current_unix_ms();
            verify_approval_proof_v2(
                vk,
                proof,
                &scope.tenant_id,
                &self.shared.config.connector_id,
                &request.operation,
                &raw_args_val,
                key,
                now_ms,
                self.shared.config.max_approval_ttl_ms,
            )?;
            let mut replay = self.shared.approval_replay.lock().map_err(|_| {
                NgcErrorInfo::new(NgcErrorCode::Internal, "approval replay mutex poisoned")
            })?;
            if !replay.consume_once(
                &scope.tenant_id,
                &proof.approval_id,
                now_ms,
                self.shared.config.max_approval_ttl_ms,
            ) {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::PermissionDenied,
                    "approval proof replay rejected",
                ));
            }
        } else if let Some(ref proof) = request.approval {
            let vk = self
                .shared
                .config
                .approval_verifying_key
                .as_ref()
                .ok_or_else(|| {
                    NgcErrorInfo::new(
                        NgcErrorCode::FailedPrecondition,
                        "approval_verifying_key must be configured to verify ApprovalProof",
                    )
                })?;
            let now_ms = current_unix_ms();
            verify_approval_proof_v2(
                vk,
                proof,
                &scope.tenant_id,
                &self.shared.config.connector_id,
                &request.operation,
                &raw_args_val,
                idem_key.as_deref().unwrap_or(""),
                now_ms,
                self.shared.config.max_approval_ttl_ms,
            )?;
            let mut replay = self.shared.approval_replay.lock().map_err(|_| {
                NgcErrorInfo::new(NgcErrorCode::Internal, "approval replay mutex poisoned")
            })?;
            if !replay.consume_once(
                &scope.tenant_id,
                &proof.approval_id,
                now_ms,
                self.shared.config.max_approval_ttl_ms,
            ) {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::PermissionDenied,
                    "approval proof replay rejected",
                ));
            }
        }

        let timeout = remaining_timeout(&self.shared.config, &scope)?;
        let auth_headers = self
            .shared
            .auth
            .resolve_headers(&scope, request.ctx.as_ref())
            .await
            .map_err(|e| scrub_error(&self.shared.redactor, e))?;
        let ephemeral_tok = extract_ephemeral_bearer(&self.shared.auth, &auth_headers);
        let headers = build_outbound_headers(&auth_headers, &scope);
        let wire = self
            .shared
            .transport
            .post(GraphqlHttpRequest {
                query: prepared.query,
                variables: prepared.variables,
                operation_name: Some(prepared.operation_name),
                headers,
                timeout,
            })
            .await
            .map_err(|e| scrub_error_scoped(&self.shared.redactor, ephemeral_tok.as_deref(), e))?;

        let decoded = extract_single_result(&op, wire.data.as_ref(), &wire.errors, false)
            .map_err(|e| scrub_error_scoped(&self.shared.redactor, ephemeral_tok.as_deref(), e))?;
        let mut result = decoded.rows.into_iter().next();
        if let Some(ref mut st) = result {
            scrub_prost_struct_scoped(&self.shared.redactor, ephemeral_tok.as_deref(), st);
        }

        Ok(MutateResponse {
            result,
            outcome: MutationOutcome::OutcomeApplied as i32,
            was_replayed: false,
            compensation_token: String::new(),
            error: None,
            dry_run_report: None,
        })
    }

    async fn subscribe(
        &self,
        request: SubscribeRequest,
        scope: CallScope,
    ) -> NgcResult<BoxStream<Event>> {
        check_scope(&scope)?;
        let permit = Arc::clone(&self.shared.in_flight_gate)
            .try_acquire_owned()
            .map_err(|_| {
                NgcErrorInfo::new(
                    NgcErrorCode::ResourceExhausted,
                    "GraphQL connector max_in_flight saturated",
                )
                .with_retry(true, SATURATED_RETRY_AFTER_MS)
            })?;

        let op = lookup_op(&self.shared.bundle, &request.operation)?.clone();
        if op.kind != OpKind::Subscription {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                format!(
                    "GraphQL operation `{}` is {:?}, not a Subscription",
                    request.operation, op.kind
                ),
            ));
        }

        let args_map = merge_operation_args(&op, request.arguments.as_ref(), None, None);
        let prepared = build_single_call(
            &op,
            &args_map,
            request.selection.as_ref(),
            &self.shared.bundle.upstream_schema,
            &self.shared.bundle.branch_to_upstream_type,
        )?;

        let auth_headers = self
            .shared
            .auth
            .resolve_headers(&scope, request.ctx.as_ref())
            .await
            .map_err(|e| scrub_error(&self.shared.redactor, e))?;
        let ephemeral_tok = extract_ephemeral_bearer(&self.shared.auth, &auth_headers);
        let mut headers = build_outbound_headers(&auth_headers, &scope);
        let resume = request.resume_token.trim();
        if !resume.is_empty() {
            let resume_val = HeaderValue::from_str(resume).map_err(|_| {
                NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    "SubscribeRequest.resume_token contains invalid HTTP header bytes",
                )
            })?;
            headers.push((HeaderName::from_static("last-event-id"), resume_val));
        }

        let timeout = subscription_timeout(&scope)?;
        let sse_fut = self.shared.transport.subscribe_sse(GraphqlHttpRequest {
            query: prepared.query,
            variables: prepared.variables,
            operation_name: Some(prepared.operation_name),
            headers,
            timeout,
        });

        let sse_stream = tokio::select! {
            biased;
            () = scope.cancel.cancelled() => {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::Cancelled,
                    "GraphQL subscription cancelled",
                ));
            }
            () = sleep_until(scope.deadline) => {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::DeadlineExceeded,
                    "GraphQL subscription deadline exceeded",
                ));
            }
            res = sse_fut => res.map_err(|e| scrub_error_scoped(&self.shared.redactor, ephemeral_tok.as_deref(), e))?,
        };

        struct SubscribeState {
            sse_stream: BoxStream<GraphqlSseFrame>,
            op_name: String,
            request_id: String,
            scope: CallScope,
            redactor: Arc<Redactor>,
            ephemeral_tok: Option<String>,
            seq: u64,
        }

        let initial_state = SubscribeState {
            sse_stream,
            op_name: op.name,
            request_id: scope.request_id.clone(),
            scope,
            redactor: Arc::clone(&self.shared.redactor),
            ephemeral_tok,
            seq: 0,
        };

        let event_stream = stream::unfold(Some(initial_state), |state_opt| async move {
            let mut st = state_opt?;
            let next_res = tokio::select! {
                biased;
                () = st.scope.cancel.cancelled() => {
                    drop(st);
                    return Some((
                        Err(NgcErrorInfo::new(
                            NgcErrorCode::Cancelled,
                            "GraphQL subscription cancelled",
                        )),
                        None,
                    ));
                }
                () = sleep_until(st.scope.deadline) => {
                    drop(st);
                    return Some((
                        Err(NgcErrorInfo::new(
                            NgcErrorCode::DeadlineExceeded,
                            "GraphQL subscription deadline exceeded",
                        )),
                        None,
                    ));
                }
                maybe_frame = st.sse_stream.next() => maybe_frame,
            };

            match next_res {
                None => {
                    drop(st);
                    None
                }
                Some(Err(err)) => {
                    let scrubbed =
                        scrub_error_scoped(&st.redactor, st.ephemeral_tok.as_deref(), err);
                    drop(st);
                    Some((Err(scrubbed), None))
                }
                Some(Ok(GraphqlSseFrame::Complete)) => {
                    drop(st);
                    None
                }
                Some(Ok(GraphqlSseFrame::Error(err))) => {
                    let scrubbed =
                        scrub_error_scoped(&st.redactor, st.ephemeral_tok.as_deref(), err);
                    drop(st);
                    Some((Err(scrubbed), None))
                }
                Some(Ok(GraphqlSseFrame::Next { id, data, errors })) => {
                    let field_val = data
                        .as_ref()
                        .and_then(Value::as_object)
                        .and_then(|obj| obj.get(&st.op_name))
                        .or(data.as_ref());

                    if !errors.is_empty() && field_val.is_none_or(Value::is_null) {
                        let mapped = map_graphql_errors_with_redactor(
                            StatusCode::OK,
                            &errors,
                            Some(&st.redactor),
                        );
                        let scrubbed =
                            scrub_error_scoped(&st.redactor, st.ephemeral_tok.as_deref(), mapped);
                        drop(st);
                        return Some((Err(scrubbed), None));
                    }

                    let mut payload_map = match field_val {
                        Some(Value::Object(obj)) => obj.clone(),
                        Some(other) => {
                            let mut m = Map::new();
                            m.insert("value".to_owned(), other.clone());
                            m
                        }
                        None => Map::new(),
                    };
                    scrub_json_map_scoped(
                        &st.redactor,
                        st.ephemeral_tok.as_deref(),
                        &mut payload_map,
                    );

                    st.seq = st.seq.saturating_add(1);
                    let explicit_id = id
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToOwned::to_owned);
                    let event_id = match &explicit_id {
                        Some(s) => s.clone(),
                        None if !st.request_id.is_empty() => {
                            format!("{}:{}", st.request_id, st.seq)
                        }
                        None => format!("evt-{}", st.seq),
                    };

                    let event = Event {
                        id: event_id,
                        at: Some(current_prost_timestamp()),
                        payload: Some(json_map_to_prost_struct(&payload_map)),
                        resume_token: explicit_id.unwrap_or_default(),
                    };
                    Some((Ok(event), Some(st)))
                }
            }
        });

        Ok(Box::pin(GuardedStream {
            inner: Box::pin(event_stream),
            _permit: permit,
        }))
    }

    async fn health(&self, _request: HealthRequest, scope: CallScope) -> NgcResult<HealthResponse> {
        check_scope(&scope)?;
        Ok(HealthResponse {
            status: ServingStatus::Serving as i32,
            version: self.shared.config.connector_version.clone(),
            details: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::GraphqlWireResponse;
    use gap_ngc_sdk::foreach::ForeachCollector;
    use gap_proto::ngc::v1::VariableSet;
    use http::StatusCode;

    struct StaticBatchTransport;

    impl GraphqlTransport for StaticBatchTransport {
        async fn post(&self, _req: GraphqlHttpRequest) -> NgcResult<GraphqlWireResponse> {
            Ok(GraphqlWireResponse {
                status: StatusCode::OK,
                is_graphql_body: true,
                data: Some(json!({
                    "_b0": { "id": "1", "bio": "x".repeat(80) },
                    "_b1": { "id": "2", "bio": "y".repeat(80) }
                })),
                errors: Vec::new(),
            })
        }
    }

    // spec: NGC-020, NGC-027, NGC-096
    #[tokio::test]
    async fn graphql_foreach_enforces_max_response_bytes_and_closes_every_index() {
        let sdl = r#"
            type User { id: ID! bio: String! }
            type Query { user(id: ID!): User }
        "#;
        let cfg = GraphqlConfig {
            endpoint: "http://127.0.0.1:4000/graphql".to_owned(),
            branch_namespace: "gql".to_owned(),
            max_batch_size: 4,
            max_response_bytes: 120,
            ..GraphqlConfig::default()
        };
        let conn =
            GraphqlConnector::from_sdl(cfg, StaticBatchTransport, sdl).expect("build graphql");
        let scope = CallScope::for_test(Instant::now() + Duration::from_secs(5));
        let make_var = |id: &str| {
            let mut m = Map::new();
            m.insert("id".to_owned(), Value::String(id.to_owned()));
            json_map_to_prost_struct(&m)
        };
        let stream = conn
            .query(
                QueryRequest {
                    operation: "user".to_owned(),
                    foreach: vec![
                        VariableSet {
                            index: 0,
                            values: Some(make_var("1")),
                        },
                        VariableSet {
                            index: 1,
                            values: Some(make_var("2")),
                        },
                    ],
                    ..QueryRequest::default()
                },
                scope,
            )
            .await
            .expect("foreach stream opens");
        let collected = ForeachCollector::new(2)
            .collect_stream(stream)
            .await
            .expect("foreach stream satisfies NGC-020");
        assert!(collected.saw_complete);
        assert!(
            collected.complete.truncated,
            "graphql foreach exceeding max_response_bytes must set Complete.truncated = true"
        );
        assert!(collected.complete.rows_total < 2);
    }

    // spec: GQLX-004, NGC-020, NGC-027
    #[tokio::test]
    async fn hasura_in_filter_isolates_missing_key_and_propagates_truncation() {
        struct HasuraRelayTransport;

        impl GraphqlTransport for HasuraRelayTransport {
            async fn post(&self, _req: GraphqlHttpRequest) -> NgcResult<GraphqlWireResponse> {
                Ok(GraphqlWireResponse {
                    status: StatusCode::OK,
                    is_graphql_body: true,
                    data: Some(json!({
                        "users": [
                            { "id": "1", "name": "Alice" },
                            { "id": "2", "name": "Bob" }
                        ]
                    })),
                    errors: Vec::new(),
                })
            }
        }

        let sdl = r#"
            input UserFilter { id: IdFilter }
            input IdFilter { _in: [ID!] }
            type User { id: ID! name: String! }
            type Query { users(where: UserFilter, limit: Int): [User!]! }
        "#;
        let cfg = GraphqlConfig {
            endpoint: "http://127.0.0.1:4000/graphql".to_owned(),
            branch_namespace: "gql".to_owned(),
            batch_strategy: BatchStrategy::HasuraInFilter {
                query_field: "users".to_owned(),
                filter_arg: "where".to_owned(),
                key_field: "id".to_owned(),
                max_batch_size: 8,
            },
            ..GraphqlConfig::default()
        };
        let conn =
            GraphqlConnector::from_sdl(cfg, HasuraRelayTransport, sdl).expect("build connector");
        let make_var = |id: Option<&str>| {
            let mut m = Map::new();
            if let Some(v) = id {
                m.insert("id".to_owned(), Value::String(v.to_owned()));
            }
            json_map_to_prost_struct(&m)
        };
        let scope = CallScope::for_test(Instant::now() + Duration::from_secs(5));
        let stream = conn
            .query(
                QueryRequest {
                    operation: "users".to_owned(),
                    arguments: Some(json_map_to_prost_struct(
                        &json!({ "limit": 2 }).as_object().cloned().expect("obj"),
                    )),
                    foreach: vec![
                        VariableSet {
                            index: 0,
                            values: Some(make_var(None)),
                        },
                        VariableSet {
                            index: 1,
                            values: Some(make_var(Some("1"))),
                        },
                    ],
                    ..QueryRequest::default()
                },
                scope,
            )
            .await
            .expect("hasura foreach opens");
        let collected = ForeachCollector::new(2)
            .collect_stream(stream)
            .await
            .expect("hasura foreach completes");
        assert!(
            collected.slots[0].is_err(),
            "slot 0 missing key must be isolated"
        );
        assert_eq!(collected.slots[1].as_ref().expect("slot 1 ok").len(), 1);
        assert!(
            collected.complete.truncated,
            "limit-saturated HasuraInFilter must propagate truncation"
        );
    }

    // spec: GQLX-003, NGC-032, INV-09
    #[tokio::test]
    async fn partial_error_propagated_null_mutation_preserved_and_irreversible_requires_approval() {
        use gap_sec::crypto::{Ed25519SigningKey, base64url_encode};

        struct PartialAndNullTransport;

        impl GraphqlTransport for PartialAndNullTransport {
            async fn post(&self, req: GraphqlHttpRequest) -> NgcResult<GraphqlWireResponse> {
                if req.query.contains("nuke") {
                    Ok(GraphqlWireResponse {
                        status: StatusCode::OK,
                        is_graphql_body: true,
                        data: Some(json!({ "nuke": null })),
                        errors: Vec::new(),
                    })
                } else {
                    Ok(GraphqlWireResponse {
                        status: StatusCode::OK,
                        is_graphql_body: true,
                        data: Some(json!({ "item": { "id": "1" } })),
                        errors: vec![json!({ "message": "partial field failed" })],
                    })
                }
            }
        }

        let sdl = r#"
            directive @sideEffect(level: String!) on FIELD_DEFINITION
            type Item { id: ID! }
            type Query { item(id: ID!): Item }
            type Mutation { nuke(id: ID!): Item @sideEffect(level: "IRREVERSIBLE") }
        "#;

        let sk = Ed25519SigningKey::from_seed([9_u8; 32]).expect("sk");
        let vk = sk.verifying_key().expect("vk");
        let cfg = GraphqlConfig {
            endpoint: "http://127.0.0.1:4000/graphql".to_owned(),
            branch_namespace: "gql".to_owned(),
            approval_verifying_key: Some(vk),
            ..GraphqlConfig::default()
        };
        let conn = GraphqlConnector::from_sdl(cfg, PartialAndNullTransport, sdl).expect("build");

        // 1. partial_error propagated on RowSetChunk.error
        let mut scope = CallScope::for_test(Instant::now() + Duration::from_secs(5));
        scope.tenant_id = "tenant-a".to_owned();
        let mut stream = conn
            .query(
                QueryRequest {
                    operation: "item".to_owned(),
                    arguments: Some(json_map_to_prost_struct(
                        &json!({ "id": "1" }).as_object().cloned().expect("obj"),
                    )),
                    ..QueryRequest::default()
                },
                scope.clone(),
            )
            .await
            .expect("query starts");
        let first = stream.next().await.expect("chunk").expect("ok");
        match first.chunk.expect("chunk") {
            query_response::Chunk::Rows(chunk) => {
                assert_eq!(chunk.rows.len(), 1);
                assert!(chunk.error.is_some(), "partial_error must be propagated");
            }
            _ => panic!("expected rows chunk"),
        }

        // 2. Irreversible mutation without approval fails PermissionDenied
        let err = conn
            .mutate(
                MutateRequest {
                    operation: "nuke".to_owned(),
                    arguments: Some(json_map_to_prost_struct(
                        &json!({ "id": "1" }).as_object().cloned().expect("obj"),
                    )),
                    ctx: Some(gap_proto::ngc::v1::CallContext {
                        idempotency_key: "k-1".to_owned(),
                        ..gap_proto::ngc::v1::CallContext::default()
                    }),
                    ..MutateRequest::default()
                },
                scope.clone(),
            )
            .await
            .expect_err("missing approval must fail closed");
        assert_eq!(err.code, NgcErrorCode::PermissionDenied);

        // 3. Valid v2 approval succeeds and preserves null mutation result (`result: None`)
        let now_ms = current_unix_ms();
        let ts = prost_types::Timestamp {
            seconds: now_ms.div_euclid(1_000),
            nanos: i32::try_from(now_ms.rem_euclid(1_000) * 1_000_000).unwrap_or(0),
        };
        let args = json!({ "id": "1" });
        let args_hash = approval_args_hash("nuke", &sort_json_keys(&args, true));
        let msg = approval_proof_signing_bytes_v2(
            "tenant-a",
            "gap-ngc-graphql",
            "apr-gql-1",
            "human-1",
            &ts,
            "nuke",
            args_hash,
            "k-1",
        );
        let sig = sk.sign(&msg).expect("sign");
        let resp = conn
            .mutate(
                MutateRequest {
                    operation: "nuke".to_owned(),
                    arguments: Some(json_map_to_prost_struct(args.as_object().expect("obj"))),
                    ctx: Some(gap_proto::ngc::v1::CallContext {
                        idempotency_key: "k-1".to_owned(),
                        ..gap_proto::ngc::v1::CallContext::default()
                    }),
                    approval: Some(ApprovalProof {
                        approval_id: "apr-gql-1".to_owned(),
                        decided_by: "human-1".to_owned(),
                        decided_at: Some(ts),
                        signature: base64url_encode(&sig),
                    }),
                    ..MutateRequest::default()
                },
                scope,
            )
            .await
            .expect("valid approval succeeds");
        assert!(
            resp.result.is_none(),
            "null upstream mutation must stay None"
        );

        // 4. Deeply nested selection (> 64) fails InvalidArgument
        let mut deep = gap_proto::ngc::v1::Selection {
            fields: vec![gap_proto::ngc::v1::SelectionField {
                name: "id".to_owned(),
                alias: String::new(),
                args: None,
                children: None,
            }],
        };
        for _ in 0..70 {
            deep = gap_proto::ngc::v1::Selection {
                fields: vec![gap_proto::ngc::v1::SelectionField {
                    name: "child".to_owned(),
                    alias: String::new(),
                    args: None,
                    children: Some(deep),
                }],
            };
        }
        let depth_err = conn
            .query(
                QueryRequest {
                    operation: "item".to_owned(),
                    arguments: Some(json_map_to_prost_struct(args.as_object().expect("obj"))),
                    selection: Some(deep),
                    ..QueryRequest::default()
                },
                CallScope::for_test(Instant::now() + Duration::from_secs(5)),
            )
            .await
            .err()
            .expect("excessive nesting must fail");
        assert_eq!(depth_err.code, NgcErrorCode::InvalidArgument);
    }
}
