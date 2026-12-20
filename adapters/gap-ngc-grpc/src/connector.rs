//! `GrpcConnector<T>` implementing the NGC `Connector` trait (`spec/09-compat.md` §5.3, `NGC-020`, `NGC-025`, `NGC-026`, `SEC-011`, `INV-15`).

use std::collections::{BTreeMap, VecDeque};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use futures_util::stream::{self, Stream, StreamExt as _};
use gap_core::error::{NgcErrorCode, NgcErrorInfo};
use gap_ngc_sdk::connector::{BoxStream, CallScope, Connector, NgcResult};
use gap_ngc_sdk::error::{json_map_to_prost_struct, prost_struct_to_json_map};
use gap_ngc_sdk::foreach::{ForeachConfig, SlotRows, foreach, truncate_rows_to_byte_cap};
use gap_proto::NGC_WIRE_VERSION;
use gap_proto::ngc::v1::{
    ApprovalProof, Capabilities, Complete, ConnectorDescription, DescribeRequest, DescribeResponse,
    Event, HealthRequest, HealthResponse, Limits, MutateRequest, MutateResponse, MutationOutcome,
    OpKind, PaginationKind, Protocol, QueryRequest, QueryResponse, RowSetChunk, ServingStatus,
    SideEffectHint, SubscribeRequest, query_response,
};
use gap_sec::crypto::{Ed25519VerifyingKey, base64url_decode, blake3_hash, hex_encode};
use prost_reflect::MessageDescriptor;
use serde_json::{Map, Value, json};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::{Instant, sleep_until};
use tonic::metadata::{Ascii, MetadataKey, MetadataMap, MetadataValue};

use crate::codec::{decode_response_row, encode_request_bytes};
use crate::config::{GrpcConfig, attach_credentials};
use crate::reflect::{GrpcTransport, TonicChannelTransport, load_descriptors};
use crate::schema::{ExtractedGrpcMethod, GrpcSchemaBundle, extract_grpc_schema};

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
    config: GrpcConfig,
    transport: T,
    bundle: GrpcSchemaBundle,
    description: ConnectorDescription,
    in_flight_gate: Arc<Semaphore>,
    approval_replay: Mutex<TenantApprovalReplayCache>,
}

struct GuardedQueryStream {
    inner: BoxStream<QueryResponse>,
    _permit: OwnedSemaphorePermit,
}

impl Stream for GuardedQueryStream {
    type Item = NgcResult<QueryResponse>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.inner.as_mut().poll_next(cx)
    }
}

struct GuardedEventStream {
    inner: BoxStream<Event>,
    _permit: OwnedSemaphorePermit,
}

impl Stream for GuardedEventStream {
    type Item = NgcResult<Event>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.inner.as_mut().poll_next(cx)
    }
}

/// Dynamic gRPC / Protobuf [`Connector`] adapter (`L4`, `spec/09-compat.md` §5.3).
pub struct GrpcConnector<T = TonicChannelTransport> {
    shared: Arc<Shared<T>>,
}

impl<T> Clone for GrpcConnector<T> {
    fn clone(&self) -> Self {
        Self {
            shared: Arc::clone(&self.shared),
        }
    }
}

impl<T> std::fmt::Debug for GrpcConnector<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GrpcConnector")
            .field("connector_id", &self.shared.config.connector_id)
            .field("endpoint", &self.shared.config.endpoint)
            .field("trust_tier", &self.shared.config.trust_tier)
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

impl GrpcConnector<TonicChannelTransport> {
    /// Connects to the configured gRPC endpoint via `gap-net` (`EgressGuard` + DNS pinning) and
    /// loads descriptors from [`GrpcConfig::source`] (`ADR-033`, `SEC-075`).
    ///
    /// # Errors
    ///
    /// Returns `PERMISSION_DENIED` / `INVALID_ARGUMENT` / `FAILED_PRECONDITION` / `UNAVAILABLE` if
    /// egress policy, endpoint, credentials, or descriptor loading fails.
    pub async fn connect(config: GrpcConfig) -> NgcResult<Self> {
        let max_dec = usize::try_from(config.max_response_bytes)
            .unwrap_or(usize::MAX)
            .max(64 * 1024);
        let connect_timeout = Duration::from_millis(u64::from(config.default_timeout_ms.max(1)));
        let transport = TonicChannelTransport::connect_with_egress(
            &config.endpoint,
            max_dec,
            config.allow_insecure,
            &config.egress_allow,
            config.tls.clone(),
            connect_timeout,
        )?;
        Self::with_transport(config, transport).await
    }
}

impl<T: GrpcTransport> GrpcConnector<T> {
    /// Creates a [`GrpcConnector`] over an explicit [`GrpcTransport`], loading descriptors from [`GrpcConfig::source`].
    ///
    /// # Errors
    ///
    /// Returns `INVALID_ARGUMENT` / `FAILED_PRECONDITION` / `UPSTREAM_ERROR` if credentials or descriptor loading fails.
    pub async fn with_transport(config: GrpcConfig, transport: T) -> NgcResult<Self> {
        validate_config(&config)?;
        let mut init_meta = MetadataMap::new();
        attach_credentials(
            &config.credentials,
            &config.endpoint,
            config.allow_insecure_non_loopback,
            &mut init_meta,
        )?;
        let timeout_dur = Duration::from_millis(u64::from(config.default_timeout_ms.max(1)));
        let loaded =
            load_descriptors(&config.source, Some(&transport), &init_meta, timeout_dur).await?;
        let bundle = extract_grpc_schema(&loaded.pool, loaded.spec_hash, &config)?;
        Ok(Self::from_bundle(config, transport, bundle))
    }

    /// Constructs a [`GrpcConnector`] from an already-extracted [`GrpcSchemaBundle`].
    #[must_use]
    pub fn from_bundle(config: GrpcConfig, transport: T, bundle: GrpcSchemaBundle) -> Self {
        let description = build_description(&config, &bundle);
        let in_flight_cap = usize::try_from(config.max_in_flight.max(1)).unwrap_or(1);
        Self {
            shared: Arc::new(Shared {
                config,
                transport,
                bundle,
                description,
                in_flight_gate: Arc::new(Semaphore::new(in_flight_cap)),
                approval_replay: Mutex::new(TenantApprovalReplayCache::default()),
            }),
        }
    }

    /// Returns the extracted [`GrpcSchemaBundle`] (descriptors, operation map, GAP-QL SDL).
    #[must_use]
    pub fn schema_bundle(&self) -> &GrpcSchemaBundle {
        &self.shared.bundle
    }
}

fn validate_config(config: &GrpcConfig) -> NgcResult<()> {
    if config.connector_id.trim().is_empty() {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            "GrpcConfig.connector_id must not be empty",
        ));
    }
    if config.max_in_flight == 0 {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            "GrpcConfig.max_in_flight must be >= 1",
        ));
    }
    if config.default_timeout_ms == 0 {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            "GrpcConfig.default_timeout_ms must be >= 1",
        ));
    }
    crate::config::ensure_credential_transport_safe(
        &config.endpoint,
        config.allow_insecure_non_loopback,
    )?;
    Ok(())
}

fn build_description(config: &GrpcConfig, bundle: &GrpcSchemaBundle) -> ConnectorDescription {
    let has_subscribe = bundle
        .descriptors
        .iter()
        .any(|d| d.kind == OpKind::Subscription as i32);
    ConnectorDescription {
        connector_id: config.connector_id.clone(),
        connector_version: config.connector_version.clone(),
        ngc_version: NGC_WIRE_VERSION.to_owned(),
        protocol: Protocol::Grpc as i32,
        spec_hash: bundle.spec_hash.clone(),
        capabilities: Some(Capabilities {
            foreach_batch: config.max_batch_size > 0,
            predicate_ops: Vec::new(),
            order_by: false,
            pagination: PaginationKind::PaginationNone as i32,
            native_traverse: false,
            subscribe: has_subscribe,
            tasks: false,
            dry_run: config.supports_dry_run,
            idempotency: false,
            sketch: false,
            explain: false,
            as_of: false,
        }),
        limits: Some(Limits {
            max_batch_size: config.max_batch_size,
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

fn effective_timeout(
    config: &GrpcConfig,
    method: &ExtractedGrpcMethod,
    scope: &CallScope,
) -> NgcResult<Duration> {
    check_scope(scope)?;
    let remaining = scope.deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::DeadlineExceeded,
            "call deadline exceeded",
        ));
    }
    let method_limit = config
        .method_deadlines
        .get(&method.operation_name)
        .or_else(|| config.method_deadlines.get(&method.full_grpc_name))
        .copied()
        .unwrap_or_else(|| Duration::from_millis(u64::from(config.default_timeout_ms.max(1))));
    Ok(remaining.min(method_limit))
}

fn build_outbound_metadata(config: &GrpcConfig, scope: &CallScope) -> NgcResult<MetadataMap> {
    let mut meta = MetadataMap::new();
    // Attach ONLY connector-configured credentials; never pass through caller bearer tokens (SEC-011).
    attach_credentials(
        &config.credentials,
        &config.endpoint,
        config.allow_insecure_non_loopback,
        &mut meta,
    )?;

    if !scope.traceparent.trim().is_empty()
        && let Ok(val) = MetadataValue::<Ascii>::try_from(scope.traceparent.as_str())
    {
        meta.insert("traceparent", val);
    }
    if !scope.request_id.trim().is_empty()
        && let Ok(val) = MetadataValue::<Ascii>::try_from(scope.request_id.as_str())
    {
        let key = MetadataKey::<Ascii>::from_static("x-request-id");
        meta.insert(key, val);
    }
    Ok(meta)
}

fn merge_struct_args(
    base: Option<&prost_types::Struct>,
    overlay: Option<&prost_types::Struct>,
) -> prost_types::Struct {
    let mut fields = BTreeMap::new();
    if let Some(b) = base {
        for (k, v) in &b.fields {
            fields.insert(k.clone(), v.clone());
        }
    }
    if let Some(o) = overlay {
        for (k, v) in &o.fields {
            fields.insert(k.clone(), v.clone());
        }
    }
    prost_types::Struct { fields }
}

fn lookup_method<'a>(
    bundle: &'a GrpcSchemaBundle,
    op_name: &str,
) -> NgcResult<&'a ExtractedGrpcMethod> {
    bundle.methods.get(op_name).ok_or_else(|| {
        NgcErrorInfo::new(
            NgcErrorCode::NotFound,
            format!("unknown gRPC operation `{op_name}`"),
        )
    })
}

fn now_timestamp() -> prost_types::Timestamp {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => prost_types::Timestamp {
            seconds: i64::try_from(d.as_secs()).unwrap_or(i64::MAX),
            nanos: i32::try_from(d.subsec_nanos()).unwrap_or(0),
        },
        Err(_) => prost_types::Timestamp::default(),
    }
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

async fn run_unary_with_scope<F, R>(scope: &CallScope, fut: F) -> NgcResult<R>
where
    F: std::future::Future<Output = NgcResult<R>>,
{
    tokio::select! {
        biased;
        () = scope.cancel.cancelled() => {
            Err(NgcErrorInfo::new(NgcErrorCode::Cancelled, "call cancelled"))
        }
        () = sleep_until(scope.deadline) => {
            Err(NgcErrorInfo::new(NgcErrorCode::DeadlineExceeded, "call deadline exceeded"))
        }
        res = fut => res,
    }
}

fn decode_to_value(
    desc: &MessageDescriptor,
    raw: &[u8],
    selection: Option<&gap_proto::ngc::v1::Selection>,
) -> NgcResult<prost_types::Struct> {
    decode_response_row(desc, raw, selection)
}

impl<T: GrpcTransport> Connector for GrpcConnector<T> {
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
                    "gRPC connector max_in_flight saturated",
                )
                .with_retry(true, SATURATED_RETRY_AFTER_MS)
            })?;

        let method = lookup_method(&self.shared.bundle, &request.operation)?.clone();
        if method.kind != OpKind::Query {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                format!(
                    "gRPC operation `{}` has kind {:?} and cannot execute via Query",
                    request.operation, method.kind
                ),
            ));
        }

        if let Some(ref sel) = request.selection {
            crate::codec::validate_selection_depth(sel, 0)?;
        }
        let outbound_meta = build_outbound_metadata(&self.shared.config, &scope)?;
        let call_timeout = effective_timeout(&self.shared.config, &method, &scope)?;

        if request.foreach.is_empty() {
            let started = Instant::now();
            let req_bytes = encode_request_bytes(&method.input_desc, request.arguments.as_ref())?;
            let resp_bytes = run_unary_with_scope(
                &scope,
                self.shared.transport.unary(
                    method.grpc_path.clone(),
                    outbound_meta,
                    req_bytes,
                    call_timeout,
                ),
            )
            .await?;
            let row =
                decode_to_value(&method.output_desc, &resp_bytes, request.selection.as_ref())?;
            let mut rows = vec![row];
            let truncated =
                truncate_rows_to_byte_cap(&mut rows, self.shared.config.max_response_bytes);
            let rows_total = u64::try_from(rows.len()).unwrap_or(u64::MAX);
            let latency_us = u32::try_from(started.elapsed().as_micros()).unwrap_or(u32::MAX);

            let items = vec![
                Ok(QueryResponse {
                    chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                        foreach_index: 0,
                        rows,
                        last_for_index: true,
                        error: None,
                    })),
                }),
                Ok(QueryResponse {
                    chunk: Some(query_response::Chunk::Complete(Complete {
                        next_cursor: String::new(),
                        truncated,
                        rows_total,
                        upstream_calls: 1,
                        latency_us,
                    })),
                }),
            ];
            return Ok(Box::pin(GuardedQueryStream {
                inner: Box::pin(stream::iter(items)),
                _permit: permit,
            }));
        }

        let max_batch = usize::try_from(self.shared.config.max_batch_size).unwrap_or(usize::MAX);
        if max_batch == 0 {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "foreach is unsupported when GrpcConfig.max_batch_size == 0",
            ));
        }

        // Emulated foreach (`batch=emulated`, CMP-015): pass `max_batch_size = 1` to `foreach`
        // so deduplication + bounded concurrency run across distinct keys and `Complete.upstream_calls`
        // accurately reflects 1 upstream unary gRPC RPC per distinct variable set (`NGC-026`).
        let max_in_flight = usize::try_from(self.shared.config.max_in_flight.max(1)).unwrap_or(1);
        let foreach_cfg = ForeachConfig::new(1, max_in_flight);

        let shared = Arc::clone(&self.shared);
        let base_args = request.arguments.clone();
        let selection = request.selection.clone();
        let scope_for_closure = scope.clone();

        let run = foreach(request.foreach, foreach_cfg, &scope, move |inputs| {
            let shared = Arc::clone(&shared);
            let method = method.clone();
            let base_args = base_args.clone();
            let selection = selection.clone();
            let outbound_meta = outbound_meta.clone();
            let scope_for_call = scope_for_closure.clone();

            async move {
                let mut results = Vec::with_capacity(inputs.len());
                for var_struct in inputs {
                    let merged = merge_struct_args(base_args.as_ref(), Some(&var_struct));
                    let item_res = match effective_timeout(&shared.config, &method, &scope_for_call)
                    {
                        Err(e) => Err(e),
                        Ok(t) => match encode_request_bytes(&method.input_desc, Some(&merged)) {
                            Err(e) => Err(e),
                            Ok(payload) => match run_unary_with_scope(
                                &scope_for_call,
                                shared.transport.unary(
                                    method.grpc_path.clone(),
                                    outbound_meta.clone(),
                                    payload,
                                    t,
                                ),
                            )
                            .await
                            {
                                Err(e) => Err(e),
                                Ok(raw) => {
                                    decode_to_value(&method.output_desc, &raw, selection.as_ref())
                                        .map(|row| SlotRows::new(vec![row]))
                                }
                            },
                        },
                    };
                    results.push(item_res);
                }
                Ok(results)
            }
        })?;

        Ok(Box::pin(GuardedQueryStream {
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
                    "gRPC connector max_in_flight saturated",
                )
                .with_retry(true, SATURATED_RETRY_AFTER_MS)
            })?;

        let method = lookup_method(&self.shared.bundle, &request.operation)?.clone();
        if method.kind == OpKind::Subscription {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                format!(
                    "server-streaming gRPC operation `{}` must use Subscribe",
                    request.operation
                ),
            ));
        }
        if method.kind == OpKind::Query {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                format!(
                    "read-only gRPC operation `{}` must use Query, not Mutate",
                    request.operation
                ),
            ));
        }

        // Validate arguments before dry-run or upstream transmission.
        let req_bytes = encode_request_bytes(&method.input_desc, request.arguments.as_ref())?;
        let idem_key = request
            .ctx
            .as_ref()
            .map(|c| c.idempotency_key.trim().to_owned())
            .filter(|s| !s.is_empty());
        let raw_args_val = Value::Object(
            request
                .arguments
                .as_ref()
                .map(prost_struct_to_json_map)
                .unwrap_or_default(),
        );

        if request.dry_run {
            if !self.shared.config.supports_dry_run {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::Unimplemented,
                    "dry_run is disabled on this gRPC connector",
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
            report.insert("grpcMethod".to_owned(), json!(method.full_grpc_name));
            report.insert("encodedBytes".to_owned(), json!(req_bytes.len()));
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
            method.descriptor.side_effect_hint == SideEffectHint::SeIrreversible as i32;
        if is_irreversible {
            let proof = request.approval.as_ref().ok_or_else(|| {
                NgcErrorInfo::new(
                    NgcErrorCode::PermissionDenied,
                    format!(
                        "ApprovalProof is required before executing irreversible gRPC mutation `{}`",
                        method.operation_name
                    ),
                )
            })?;
            let key = idem_key.as_deref().ok_or_else(|| {
                NgcErrorInfo::new(
                    NgcErrorCode::PermissionDenied,
                    "irreversible gRPC mutation requires a non-empty idempotency_key bound in ApprovalProof",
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
                        "approval_verifying_key must be configured to execute irreversible gRPC mutations",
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

        if let Some(ref sel) = request.selection {
            crate::codec::validate_selection_depth(sel, 0)?;
        }
        let outbound_meta = build_outbound_metadata(&self.shared.config, &scope)?;
        let call_timeout = effective_timeout(&self.shared.config, &method, &scope)?;
        let resp_bytes = run_unary_with_scope(
            &scope,
            self.shared.transport.unary(
                method.grpc_path.clone(),
                outbound_meta,
                req_bytes,
                call_timeout,
            ),
        )
        .await?;
        let row = decode_to_value(&method.output_desc, &resp_bytes, request.selection.as_ref())?;

        Ok(MutateResponse {
            result: Some(row),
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
                    "gRPC connector max_in_flight saturated",
                )
                .with_retry(true, SATURATED_RETRY_AFTER_MS)
            })?;

        let method = lookup_method(&self.shared.bundle, &request.operation)?.clone();
        if method.kind != OpKind::Subscription {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                format!(
                    "gRPC operation `{}` is {:?}, not a server-streaming SUBSCRIPTION",
                    request.operation, method.kind
                ),
            ));
        }

        if let Some(ref sel) = request.selection {
            crate::codec::validate_selection_depth(sel, 0)?;
        }
        let outbound_meta = build_outbound_metadata(&self.shared.config, &scope)?;
        let call_timeout = effective_timeout(&self.shared.config, &method, &scope)?;
        let req_bytes = encode_request_bytes(&method.input_desc, request.arguments.as_ref())?;

        let upstream = self
            .shared
            .transport
            .server_streaming(
                method.grpc_path.clone(),
                outbound_meta,
                req_bytes,
                call_timeout,
            )
            .await?;

        let output_desc = method.output_desc.clone();
        let selection = request.selection.clone();
        let cancel = scope.cancel;
        let deadline = scope.deadline;

        struct SubState {
            upstream: BoxStream<bytes::Bytes>,
            output_desc: MessageDescriptor,
            selection: Option<gap_proto::ngc::v1::Selection>,
            cancel: tokio_util::sync::CancellationToken,
            deadline: Instant,
            seq: u64,
            done: bool,
        }

        let init = SubState {
            upstream,
            output_desc,
            selection,
            cancel,
            deadline,
            seq: 0,
            done: false,
        };

        let event_stream: BoxStream<Event> = Box::pin(stream::unfold(init, |mut st| async move {
            if st.done {
                return None;
            }
            if st.cancel.is_cancelled() {
                st.done = true;
                return Some((
                    Err(NgcErrorInfo::new(
                        NgcErrorCode::Cancelled,
                        "subscription cancelled",
                    )),
                    st,
                ));
            }
            let remaining = st.deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                st.done = true;
                return Some((
                    Err(NgcErrorInfo::new(
                        NgcErrorCode::DeadlineExceeded,
                        "subscription deadline exceeded",
                    )),
                    st,
                ));
            }

            let next_item = tokio::select! {
                biased;
                () = st.cancel.cancelled() => {
                    st.done = true;
                    return Some((
                        Err(NgcErrorInfo::new(NgcErrorCode::Cancelled, "subscription cancelled")),
                        st,
                    ));
                }
                () = tokio::time::sleep(remaining) => {
                    st.done = true;
                    return Some((
                        Err(NgcErrorInfo::new(NgcErrorCode::DeadlineExceeded, "subscription deadline exceeded")),
                        st,
                    ));
                }
                item = st.upstream.next() => item,
            };

            match next_item {
                None => None,
                Some(Err(err)) => {
                    st.done = true;
                    Some((Err(err), st))
                }
                Some(Ok(raw_bytes)) => {
                    match decode_to_value(&st.output_desc, &raw_bytes, st.selection.as_ref()) {
                        Err(err) => {
                            st.done = true;
                            Some((Err(err), st))
                        }
                        Ok(payload) => {
                            st.seq = st.seq.saturating_add(1);
                            let ev = Event {
                                id: st.seq.to_string(),
                                at: Some(now_timestamp()),
                                payload: Some(payload),
                                resume_token: st.seq.to_string(),
                            };
                            Some((Ok(ev), st))
                        }
                    }
                }
            }
        }));

        Ok(Box::pin(GuardedEventStream {
            inner: event_stream,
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
    use crate::config::{AdminClassificationPolicy, DescriptorSource, TrustTier};
    use bytes::Bytes;
    use gap_ngc_sdk::foreach::ForeachCollector;
    use gap_proto::ngc::v1::VariableSet;
    use http::uri::PathAndQuery;
    use prost::Message as _;
    use prost_reflect::{DescriptorPool, DeserializeOptions, DynamicMessage};
    use serde_json::Value;
    use std::path::PathBuf;

    struct StaticUnaryTransport {
        reply_bytes: Bytes,
    }

    impl GrpcTransport for StaticUnaryTransport {
        async fn unary(
            &self,
            _path: PathAndQuery,
            _metadata: MetadataMap,
            _request_bytes: Bytes,
            _timeout_dur: Duration,
        ) -> NgcResult<Bytes> {
            Ok(self.reply_bytes.clone())
        }

        async fn server_streaming(
            &self,
            _path: PathAndQuery,
            _metadata: MetadataMap,
            _request_bytes: Bytes,
            _timeout_dur: Duration,
        ) -> NgcResult<BoxStream<Bytes>> {
            Err(NgcErrorInfo::new(
                NgcErrorCode::Unimplemented,
                "not used in test",
            ))
        }

        async fn bidi_streaming(
            &self,
            _path: PathAndQuery,
            _metadata: MetadataMap,
            _requests: Vec<Bytes>,
            _timeout_dur: Duration,
        ) -> NgcResult<Vec<Bytes>> {
            Err(NgcErrorInfo::new(
                NgcErrorCode::Unimplemented,
                "not used in test",
            ))
        }
    }

    // spec: NGC-020, NGC-027, NGC-096
    #[tokio::test]
    async fn grpc_foreach_enforces_max_response_bytes_and_closes_every_index() {
        let proto_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures/grpc/inventory.proto");
        let proto_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/grpc");
        let fds = protox::compile([&proto_path], [&proto_dir]).expect("compile fixture proto");
        let pool = DescriptorPool::from_file_descriptor_set(fds.clone()).expect("pool");
        let cfg = GrpcConfig {
            endpoint: "http://127.0.0.1:50051".to_owned(),
            source: DescriptorSource::FileDescriptorSet(fds.encode_to_vec()),
            trust_tier: TrustTier::T1,
            admin_policy: AdminClassificationPolicy {
                accept_idempotency_options: true,
                ..AdminClassificationPolicy::default()
            },
            max_batch_size: 4,
            max_response_bytes: 90,
            ..GrpcConfig::default()
        };
        let bundle = extract_grpc_schema(&pool, "test-hash".to_owned(), &cfg).expect("schema");
        let query_method = bundle
            .methods
            .get("InventoryService_GetItem")
            .expect("fixture exposes InventoryService_GetItem");
        let op_name = query_method.operation_name.clone();
        let json_reply = json!({
            "sku": "SKU-001",
            "name": "x".repeat(70),
            "stock": 42
        });
        let encoded_json = json_reply.to_string();
        let mut de = serde_json::Deserializer::from_str(&encoded_json);
        let opts = DeserializeOptions::new().deny_unknown_fields(false);
        let msg = DynamicMessage::deserialize_with_options(
            query_method.output_desc.clone(),
            &mut de,
            &opts,
        )
        .expect("encode dynamic reply");
        let reply_bytes = Bytes::from(msg.encode_to_vec());

        let conn = GrpcConnector::from_bundle(cfg, StaticUnaryTransport { reply_bytes }, bundle);
        let scope = CallScope::for_test(Instant::now() + Duration::from_secs(5));
        let make_var = |sku: &str| {
            let mut m = Map::new();
            m.insert("sku".to_owned(), Value::String(sku.to_owned()));
            json_map_to_prost_struct(&m)
        };
        let stream = conn
            .query(
                QueryRequest {
                    operation: op_name,
                    foreach: vec![
                        VariableSet {
                            index: 0,
                            values: Some(make_var("SKU-1")),
                        },
                        VariableSet {
                            index: 1,
                            values: Some(make_var("SKU-2")),
                        },
                    ],
                    ..QueryRequest::default()
                },
                scope,
            )
            .await
            .expect("grpc foreach stream opens");
        let collected = ForeachCollector::new(2)
            .collect_stream(stream)
            .await
            .expect("grpc foreach stream satisfies NGC-020");
        assert!(collected.saw_complete);
        assert!(
            collected.complete.truncated,
            "grpc foreach exceeding max_response_bytes must set Complete.truncated = true"
        );
        assert!(collected.complete.rows_total < 2);
    }

    // spec: NGC-012, NGC-032, NGC-024, INV-09
    #[tokio::test]
    async fn grpc_hardening_uint32_query_mutate_reject_approval_and_selection_depth() {
        use gap_sec::crypto::{Ed25519SigningKey, base64url_encode};

        let proto_src = r#"
            syntax = "proto3";
            package test.sec;
            message Req { uint32 count = 1; fixed32 tag = 2; }
            message Resp { uint32 count = 1; }
            service Svc {
                rpc ReadOnly(Req) returns (Resp);
                rpc Wipe(Req) returns (Resp);
            }
        "#;
        let sk = Ed25519SigningKey::from_seed([5_u8; 32]).expect("sk");
        let vk = sk.verifying_key().expect("vk");
        let mut policy = crate::config::AdminClassificationPolicy::default();
        policy
            .approved_query_methods
            .insert("test.sec.Svc/ReadOnly".to_owned());
        policy.approved_side_effects.insert(
            "test.sec.Svc/Wipe".to_owned(),
            crate::config::DeclaredSideEffect::Irreversible,
        );
        let cfg = GrpcConfig {
            endpoint: "http://127.0.0.1:50051".to_owned(),
            source: DescriptorSource::InlineProtos(vec![(
                "sec.proto".to_owned(),
                proto_src.to_owned(),
            )]),
            trust_tier: TrustTier::T1,
            admin_policy: policy,
            approval_verifying_key: Some(vk),
            ..GrpcConfig::default()
        };
        let loaded = crate::reflect::load_descriptors::<StaticUnaryTransport>(
            &cfg.source,
            None,
            &MetadataMap::new(),
            Duration::from_secs(5),
        )
        .await
        .expect("compile inline proto");
        let bundle = crate::schema::extract_grpc_schema(&loaded.pool, loaded.spec_hash, &cfg)
            .expect("schema");
        // uint32 / fixed32 map to Float so > i32::MAX never fails signed 32-bit Int projection.
        assert!(bundle.schema_sdl.contains("count: Float"));
        assert!(bundle.schema_sdl.contains("tag: Float"));

        let resp_desc = bundle.methods["Svc_ReadOnly"].output_desc.clone();
        let mut msg = DynamicMessage::new(resp_desc);
        msg.try_set_field_by_name("count", prost_reflect::Value::U32(u32::MAX))
            .expect("set u32::MAX");
        let conn = GrpcConnector::from_bundle(
            cfg,
            StaticUnaryTransport {
                reply_bytes: Bytes::from(msg.encode_to_vec()),
            },
            bundle,
        );

        let mut scope = CallScope::for_test(Instant::now() + Duration::from_secs(5));
        scope.tenant_id = "tenant-a".to_owned();

        // 1. mutate() rejects OpKind::Query.
        let q_err = conn
            .mutate(
                MutateRequest {
                    operation: "Svc_ReadOnly".to_owned(),
                    arguments: Some(json_map_to_prost_struct(
                        &json!({ "count": 1 }).as_object().cloned().expect("obj"),
                    )),
                    ..MutateRequest::default()
                },
                scope.clone(),
            )
            .await
            .expect_err("mutate on Query must fail");
        assert_eq!(q_err.code, NgcErrorCode::InvalidArgument);

        // 2. mutate() enforces ApprovalProof on SeIrreversible.
        let missing = conn
            .mutate(
                MutateRequest {
                    operation: "Svc_Wipe".to_owned(),
                    arguments: Some(json_map_to_prost_struct(
                        &json!({ "count": 1 }).as_object().cloned().expect("obj"),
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
            .expect_err("missing ApprovalProof must fail");
        assert_eq!(missing.code, NgcErrorCode::PermissionDenied);

        let now_ms = current_unix_ms();
        let ts = prost_types::Timestamp {
            seconds: now_ms.div_euclid(1_000),
            nanos: i32::try_from(now_ms.rem_euclid(1_000) * 1_000_000).unwrap_or(0),
        };
        let args = json!({ "count": 1 });
        let args_hash = approval_args_hash("Svc_Wipe", &sort_json_keys(&args, true));
        let signing_msg = approval_proof_signing_bytes_v2(
            "tenant-a",
            "gap-ngc-grpc",
            "apr-grpc-1",
            "human-1",
            &ts,
            "Svc_Wipe",
            args_hash,
            "k-1",
        );
        let sig = sk.sign(&signing_msg).expect("sign");
        let ok = conn
            .mutate(
                MutateRequest {
                    operation: "Svc_Wipe".to_owned(),
                    arguments: Some(json_map_to_prost_struct(args.as_object().expect("obj"))),
                    ctx: Some(gap_proto::ngc::v1::CallContext {
                        idempotency_key: "k-1".to_owned(),
                        ..gap_proto::ngc::v1::CallContext::default()
                    }),
                    approval: Some(ApprovalProof {
                        approval_id: "apr-grpc-1".to_owned(),
                        decided_by: "human-1".to_owned(),
                        decided_at: Some(ts),
                        signature: base64url_encode(&sig),
                    }),
                    ..MutateRequest::default()
                },
                scope.clone(),
            )
            .await
            .expect("valid v2 proof must succeed");
        assert!(ok.result.is_some());

        // 3. Excessive selection depth (> 64) rejected with InvalidArgument.
        let mut deep = gap_proto::ngc::v1::Selection {
            fields: vec![gap_proto::ngc::v1::SelectionField {
                name: "count".to_owned(),
                alias: String::new(),
                args: None,
                children: None,
            }],
        };
        for _ in 0..70 {
            deep = gap_proto::ngc::v1::Selection {
                fields: vec![gap_proto::ngc::v1::SelectionField {
                    name: "nested".to_owned(),
                    alias: String::new(),
                    args: None,
                    children: Some(deep),
                }],
            };
        }
        let depth_err = conn
            .query(
                QueryRequest {
                    operation: "Svc_ReadOnly".to_owned(),
                    selection: Some(deep),
                    ..QueryRequest::default()
                },
                scope,
            )
            .await
            .err()
            .expect("excessive nesting must fail");
        assert_eq!(depth_err.code, NgcErrorCode::InvalidArgument);
    }
}
