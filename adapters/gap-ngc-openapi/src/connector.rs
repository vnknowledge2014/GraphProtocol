//! `OpenApiConnector<U>` implementing `gap_ngc_sdk::Connector` (`CMP-030..033`, `NGC-010..027`, `NGC-060..072`, `NGC-091`).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::pin::Pin;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime};

use axum::http::header::{HeaderName, HeaderValue, RETRY_AFTER};
use axum::http::{HeaderMap, StatusCode};
use futures_util::Stream;
use futures_util::stream;
use gap_core::error::{NgcErrorCode, NgcErrorInfo};
use gap_ngc_sdk::connector::{BoxStream, CallScope, Connector, NgcResult};
use gap_ngc_sdk::error::{json_map_to_prost_struct, prost_struct_to_json_map_strict};
use gap_ngc_sdk::foreach::{
    CanonicalKey, ForeachConfig, PartitionOptions, SlotRows, foreach, partition_by_key,
    truncate_rows_to_byte_cap,
};
use gap_proto::NGC_WIRE_VERSION;
use gap_proto::ngc::v1::{
    Capabilities, Complete, ConnectorDescription, DescribeRequest, DescribeResponse, HealthRequest,
    HealthResponse, Limits, MutateRequest, MutateResponse, MutationOutcome, OrderBy,
    PaginationKind, Protocol, QueryRequest, QueryResponse, RowSetChunk, ServingStatus,
    query_response,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use thiserror::Error;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::{Instant, sleep_until};

use crate::auth::{
    ApiKeyLocation, AuthConfig, AuthError, CredentialSource, ResolvedAuth, ValidatedBaseUrl,
};
use crate::document::{ExtractError, ExtractLimits, OpenApiDocument};
use crate::extract::{
    ExtractedOperation, ExtractionReport, HttpMethod, NativeBatchSpec, ParamLocation,
    extract_operations_with_options,
};
use crate::request::{
    BuiltRequest, build_mutation_request, build_request, json_number_as_exact_i64,
    validate_arguments,
};
use crate::schema::{GeneratedOperationSchema, build_schema_bundle};
use crate::upstream::{
    DEFAULT_MAX_UPSTREAM_BODY_BYTES, HttpUpstream, Upstream, UpstreamError, UpstreamRequest,
    decode_2xx_payload,
};

/// Default connector identifier reported in `Describe` (`NGC-010`).
pub const DEFAULT_CONNECTOR_ID: &str = "gap-ngc-openapi";

/// Default per-attempt HTTP timeout (`30 s`, `CMP-033`).
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Default cap on a single `Retry-After` sleep (`5 s`, `CMP-033`).
pub const DEFAULT_MAX_RETRY_DELAY: Duration = Duration::from_secs(5);

/// Default connector-enforced concurrent in-flight limit (`64`, `NGC-071`).
pub const DEFAULT_MAX_IN_FLIGHT: u32 = 64;

/// Default maximum `Page.limit` advertised in `Limits` (`200`, `NGC-021`).
pub const DEFAULT_MAX_PAGE_SIZE: u32 = 200;

/// Default maximum serialized response row bytes per `Query` call (`4 MiB`, `NGC-027`).
pub const DEFAULT_MAX_RESPONSE_BYTES: u64 = 4 * 1024 * 1024;

/// Default bounded concurrency for emulated `foreach` fan-out (`8`, `CMP-032`).
pub const DEFAULT_FANOUT_CONCURRENCY: usize = 8;

/// Default `Limits.max_batch_size` advertised when all operations use emulated `foreach` (`100`, `CMP-032`).
pub const DEFAULT_EMULATED_BATCH_LIMIT: u32 = 100;

/// Maximum automatic retries on `GET` (`<= 2` retries = at most `3` attempts, `CMP-033`).
const MAX_GET_RETRIES: usize = 2;

/// Default retry delay when `Retry-After` is absent on `429`/`503` or on connect error (`CMP-033`).
const DEFAULT_BACKOFF_DELAY: Duration = Duration::from_millis(50);

/// Fallback `Retry-After` delay when an HTTP-date string is returned instead of delta-seconds (`CMP-033`).
const HTTP_DATE_RETRY_DELAY: Duration = Duration::from_secs(1);

/// Minimum positive floor when clamping `X-RateLimit-Remaining / X-RateLimit-Limit` into `(0, 1]` (`NGC-072`).
const MIN_CAPACITY_WEIGHT: f64 = 0.01;

/// `retry_after_ms` returned with `RESOURCE_EXHAUSTED` when `max_in_flight` is full (`NGC-071`).
const SATURATED_RETRY_AFTER_MS: u32 = 100;

/// Current wire version tag inside opaque pagination cursors (`NGC-022`).
const CURSOR_VERSION: u8 = 1;

/// Configuration for building an [`OpenApiConnector`] (`CMP-030..033`).
#[derive(Debug, Clone)]
pub struct OpenApiConfig {
    /// Stable connector identifier advertised in `Describe` (`NGC-010`).
    pub connector_id: String,
    /// Connector semantic version advertised in `Describe`.
    pub connector_version: String,
    /// Locked upstream HTTP origin and optional base path prefix (`CMP-030`, `CMP-031`).
    pub base_url: String,
    /// Declarative authentication configuration resolved via [`CredentialSource`] (`CMP-031`).
    pub auth: AuthConfig,
    /// Explicit override permitting cleartext `http://` credentials to non-loopback hosts (`CMP-031`).
    pub allow_insecure_upstream: bool,
    /// Wrap non-JSON `2xx` bodies as `{"raw": "<base64>"}` instead of failing `UPSTREAM_ERROR` (`CMP-033`).
    pub allow_binary: bool,
    /// Structural limits enforced while parsing and resolving the OpenAPI document (`ING-012`).
    pub extract_limits: ExtractLimits,
    /// Per-attempt HTTP request timeout (`CMP-033`).
    pub request_timeout: Duration,
    /// Maximum sleep duration for a single `Retry-After` backoff (`CMP-033`).
    pub max_retry_delay: Duration,
    /// Connector-enforced concurrent in-flight RPC cap (`>= 1`, `NGC-071`).
    pub max_in_flight: u32,
    /// Maximum `Page.limit` advertised in `Describe.limits` (`>= 1`, `NGC-021`).
    pub max_page_size: u32,
    /// Maximum prost-encoded row bytes emitted before truncating (`NGC-027`).
    pub max_response_bytes: u64,
    /// Hard raw HTTP body byte cap enforced before JSON decoding (`CMP-033`).
    pub max_upstream_body_bytes: usize,
    /// Maximum concurrent upstream requests during `foreach` fan-out (`>= 1`, `CMP-032`).
    pub fanout_concurrency: usize,
    /// `Describe.limits.max_batch_size` when no operation declares `x-gap-in-param` (`>= 1`, `CMP-032`).
    pub emulated_batch_limit: u32,
    /// Enable non-`GET` (`POST`/`PUT`/`PATCH`/`DELETE`) mutation extraction & execution (`false` in v0).
    pub enable_mutations: bool,
    /// Optional explicit `egress.allow[]` host/CIDR overrides (`SEC-075`).
    pub egress_allow: Vec<String>,
}

impl Default for OpenApiConfig {
    fn default() -> Self {
        Self {
            connector_id: DEFAULT_CONNECTOR_ID.to_owned(),
            connector_version: env!("CARGO_PKG_VERSION").to_owned(),
            base_url: "http://127.0.0.1:8080".to_owned(),
            auth: AuthConfig::None,
            allow_insecure_upstream: false,
            allow_binary: false,
            extract_limits: ExtractLimits::default(),
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            max_retry_delay: DEFAULT_MAX_RETRY_DELAY,
            max_in_flight: DEFAULT_MAX_IN_FLIGHT,
            max_page_size: DEFAULT_MAX_PAGE_SIZE,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            max_upstream_body_bytes: DEFAULT_MAX_UPSTREAM_BODY_BYTES,
            fanout_concurrency: DEFAULT_FANOUT_CONCURRENCY,
            emulated_batch_limit: DEFAULT_EMULATED_BATCH_LIMIT,
            enable_mutations: false,
            egress_allow: Vec::new(),
        }
    }
}

/// Startup failure returned when constructing an [`OpenApiConnector`].
#[derive(Debug, Error)]
pub enum ConnectorBuildError {
    /// `OpenApiConfig::connector_id` was empty or whitespace-only.
    #[error("connector_id must not be empty")]
    EmptyConnectorId,
    /// A positive capacity/concurrency limit in [`OpenApiConfig`] was set to `0`.
    #[error("invalid connector configuration: `{0}` must be >= 1")]
    InvalidLimit(&'static str),
    /// OpenAPI 3.x document parsing, `$ref` resolution, or schema generation failed.
    #[error(transparent)]
    Extract(#[from] ExtractError),
    /// `base_url` validation or credential resolution failed.
    #[error(transparent)]
    Auth(#[from] AuthError),
    /// Building the underlying HTTP client failed.
    #[error(transparent)]
    Transport(#[from] UpstreamError),
}

#[derive(Clone)]
struct RegisteredOperation {
    extracted: ExtractedOperation,
    schema: GeneratedOperationSchema,
}

const IDEMPOTENCY_MAX_ENTRIES: usize = 4096;
const IDEMPOTENCY_TTL: Duration = Duration::from_secs(24 * 60 * 60);

type IdempotencyCacheKey = (String, String, String);

#[derive(Clone)]
struct IdempotencyCacheEntry {
    args_canon: String,
    response: MutateResponse,
    recorded_at: SystemTime,
}

struct IdempotencyCache {
    entries: BTreeMap<IdempotencyCacheKey, IdempotencyCacheEntry>,
    order: VecDeque<IdempotencyCacheKey>,
    max_entries: usize,
    ttl: Duration,
}

impl Default for IdempotencyCache {
    fn default() -> Self {
        Self {
            entries: BTreeMap::new(),
            order: VecDeque::new(),
            max_entries: IDEMPOTENCY_MAX_ENTRIES,
            ttl: IDEMPOTENCY_TTL,
        }
    }
}

impl IdempotencyCache {
    #[cfg(test)]
    fn with_limits(max_entries: usize, ttl: Duration) -> Self {
        Self {
            entries: BTreeMap::new(),
            order: VecDeque::new(),
            max_entries: max_entries.max(1),
            ttl,
        }
    }

    fn lookup(
        &mut self,
        key: &IdempotencyCacheKey,
        args_canon: &str,
        now: SystemTime,
    ) -> NgcResult<Option<MutateResponse>> {
        self.evict_expired(now);
        let Some(cached) = self.entries.get(key) else {
            return Ok(None);
        };
        if cached.args_canon != args_canon {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::Conflict,
                "idempotency_key reused with different mutation arguments",
            ));
        }
        let mut replayed = cached.response.clone();
        replayed.was_replayed = true;
        Ok(Some(replayed))
    }

    fn insert(
        &mut self,
        key: IdempotencyCacheKey,
        args_canon: String,
        response: MutateResponse,
        now: SystemTime,
    ) {
        self.evict_expired(now);
        if self.entries.contains_key(&key) {
            self.order.retain(|existing| existing != &key);
        }
        while self.entries.len() >= self.max_entries {
            if let Some(oldest) = self.order.pop_front() {
                self.entries.remove(&oldest);
            } else {
                break;
            }
        }
        self.order.push_back(key.clone());
        self.entries.insert(
            key,
            IdempotencyCacheEntry {
                args_canon,
                response,
                recorded_at: now,
            },
        );
    }

    fn evict_expired(&mut self, now: SystemTime) {
        while let Some(front) = self.order.front() {
            match self.entries.get(front) {
                None => {
                    self.order.pop_front();
                }
                Some(entry)
                    if now.duration_since(entry.recorded_at).unwrap_or_default() >= self.ttl =>
                {
                    if let Some(k) = self.order.pop_front() {
                        self.entries.remove(&k);
                    }
                }
                Some(_) => break,
            }
        }
    }
}

struct ConnectorShared<U> {
    config: OpenApiConfig,
    base_url: ValidatedBaseUrl,
    auth: ResolvedAuth,
    report: ExtractionReport,
    description: ConnectorDescription,
    operations: BTreeMap<String, RegisteredOperation>,
    by_path: BTreeMap<String, String>,
    in_flight_gate: Arc<Semaphore>,
    capacity_weight_bits: AtomicU64,
    mutate_idempotency: Mutex<IdempotencyCache>,
    upstream: U,
}

/// RAII stream wrapper holding a connector `max_in_flight` semaphore permit until completion or drop (`NGC-071`, `NGC-090`).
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

#[derive(Debug, Serialize, Deserialize)]
struct CursorToken {
    v: u8,
    op: String,
    args_hash: String,
    tenant: String,
    offset: u64,
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    out
}

fn decode_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn decode_hex(hex: &str) -> Option<Vec<u8>> {
    if !hex.len().is_multiple_of(2) || hex.is_empty() {
        return None;
    }
    let bytes = hex.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut idx = 0;
    while idx < bytes.len() {
        let hi = decode_hex_nibble(bytes[idx])?;
        let lo = decode_hex_nibble(bytes[idx + 1])?;
        out.push((hi << 4) | lo);
        idx += 2;
    }
    Some(out)
}

fn canonicalize_json_for_hash(val: &Value) -> Value {
    match val {
        Value::Null | Value::Bool(_) | Value::String(_) => val.clone(),
        Value::Number(num) => {
            if let Some(i) = json_number_as_exact_i64(val) {
                json!(i)
            } else if let Some(f) = num.as_f64() {
                let norm = if f == 0.0 { 0.0 } else { f };
                serde_json::Number::from_f64(norm).map_or(Value::Null, Value::Number)
            } else {
                val.clone()
            }
        }
        Value::Array(arr) => Value::Array(arr.iter().map(canonicalize_json_for_hash).collect()),
        Value::Object(map) => {
            let sorted: BTreeMap<String, Value> = map
                .iter()
                .map(|(k, v)| (k.clone(), canonicalize_json_for_hash(v)))
                .collect();
            let mut out = Map::with_capacity(sorted.len());
            for (k, v) in sorted {
                out.insert(k, v);
            }
            Value::Object(out)
        }
    }
}

fn canonical_args_and_order_hash(args: &Map<String, Value>, order_by: &[OrderBy]) -> String {
    let canon_args = canonicalize_json_for_hash(&Value::Object(args.clone()));
    let canon_order: Vec<Value> = order_by
        .iter()
        .map(|o| json!({ "path": o.path, "descending": o.descending }))
        .collect();
    let payload = json!({
        "args": canon_args,
        "order_by": canon_order,
    });
    let bytes = serde_json::to_vec(&payload).unwrap_or_default();
    blake3::hash(&bytes).to_hex().to_string()
}

fn encode_cursor(op: &str, args_hash: &str, tenant: &str, offset: u64) -> String {
    let token = CursorToken {
        v: CURSOR_VERSION,
        op: op.to_owned(),
        args_hash: args_hash.to_owned(),
        tenant: tenant.to_owned(),
        offset,
    };
    let json_bytes = serde_json::to_vec(&token).unwrap_or_default();
    encode_hex(&json_bytes)
}

fn decode_and_verify_cursor(
    raw_cursor: &str,
    expected_op: &str,
    expected_args_hash: &str,
    expected_tenant: &str,
) -> NgcResult<u64> {
    let bytes = decode_hex(raw_cursor).ok_or_else(|| {
        NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            "invalid pagination cursor encoding",
        )
    })?;
    let token: CursorToken = serde_json::from_slice(&bytes).map_err(|_| {
        NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            "malformed pagination cursor payload",
        )
    })?;
    if token.v != CURSOR_VERSION
        || token.op != expected_op
        || token.args_hash != expected_args_hash
        || token.tenant != expected_tenant
    {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            "pagination cursor does not match operation, arguments, or tenant",
        ));
    }
    Ok(token.offset)
}

fn json_payload_to_rows(payload: Value) -> Vec<prost_types::Struct> {
    match payload {
        Value::Null => Vec::new(),
        Value::Object(map) => vec![json_map_to_prost_struct(&map)],
        Value::Array(items) => items
            .into_iter()
            .map(|item| match item {
                Value::Object(map) => json_map_to_prost_struct(&map),
                other => {
                    let mut wrapper = Map::with_capacity(1);
                    wrapper.insert("value".to_owned(), other);
                    json_map_to_prost_struct(&wrapper)
                }
            })
            .collect(),
        other => {
            let mut wrapper = Map::with_capacity(1);
            wrapper.insert("value".to_owned(), other);
            vec![json_map_to_prost_struct(&wrapper)]
        }
    }
}

fn is_strict_object_schema(schema: &Value) -> bool {
    let Some(obj) = schema.as_object() else {
        return false;
    };
    if obj.contains_key("oneOf") || obj.contains_key("anyOf") {
        return false;
    }
    match obj.get("type") {
        Some(Value::String(ty)) => ty == "object",
        Some(Value::Array(arr)) => {
            !arr.is_empty()
                && arr
                    .iter()
                    .all(|v| matches!(v.as_str(), Some("object" | "null")))
                && arr.iter().any(|v| v.as_str() == Some("object"))
        }
        _ => false,
    }
}

fn parse_retry_after_delay(headers: &HeaderMap, max_retry_delay: Duration) -> (Duration, u32) {
    let raw_delay = match headers
        .get(RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        None => DEFAULT_BACKOFF_DELAY,
        Some(raw) => match raw.parse::<u64>() {
            Ok(secs) => Duration::from_secs(secs),
            Err(_) => HTTP_DATE_RETRY_DELAY,
        },
    };
    let capped = raw_delay.min(max_retry_delay);
    let ms = u32::try_from(capped.as_millis()).unwrap_or(u32::MAX);
    (capped, ms)
}

impl<U: Upstream> ConnectorShared<U> {
    fn check_scope_alive(scope: &CallScope) -> NgcResult<Instant> {
        if scope.cancel.is_cancelled() {
            return Err(NgcErrorInfo::new(NgcErrorCode::Cancelled, "call cancelled"));
        }
        let now = Instant::now();
        if now >= scope.deadline {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::DeadlineExceeded,
                "call deadline exceeded",
            ));
        }
        Ok(now)
    }

    fn update_capacity_weight(&self, headers: &HeaderMap, request_id: &str) {
        let limit_opt = headers
            .get("x-ratelimit-limit")
            .and_then(|v| v.to_str().ok())
            .map(str::trim);
        let rem_opt = headers
            .get("x-ratelimit-remaining")
            .and_then(|v| v.to_str().ok())
            .map(str::trim);

        let weight = match (limit_opt, rem_opt) {
            (Some(lim_str), Some(rem_str)) => {
                match (lim_str.parse::<f64>(), rem_str.parse::<f64>()) {
                    (Ok(lim), Ok(rem))
                        if lim.is_finite() && rem.is_finite() && lim > 0.0 && rem >= 0.0 =>
                    {
                        (rem / lim).clamp(MIN_CAPACITY_WEIGHT, 1.0)
                    }
                    _ => {
                        tracing::warn!(
                            request_id = request_id,
                            "ignoring invalid or out-of-range upstream rate-limit headers; defaulting capacity_weight to 1.0"
                        );
                        1.0
                    }
                }
            }
            (None, None) => 1.0,
            _ => {
                tracing::warn!(
                    request_id = request_id,
                    "ignoring incomplete upstream rate-limit header pair; defaulting capacity_weight to 1.0"
                );
                1.0
            }
        };
        self.capacity_weight_bits
            .store(weight.to_bits(), Ordering::Release);
    }

    fn current_capacity_weight(&self) -> f64 {
        let w = f64::from_bits(self.capacity_weight_bits.load(Ordering::Acquire));
        if w.is_finite() && w > 0.0 && w <= 1.0 {
            w
        } else {
            1.0
        }
    }

    fn attach_auth(&self, mut built: BuiltRequest) -> NgcResult<BuiltRequest> {
        self.auth.apply(&mut built).map_err(|_| {
            NgcErrorInfo::new(
                NgcErrorCode::Internal,
                "failed to attach connector credentials",
            )
        })?;
        // Verify that joining onto the locked `base_url` leaves scheme, host, and port untouched.
        let _ = self
            .base_url
            .join_relative(&built.path_and_query)
            .map_err(|_| {
                NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    "built request path violated upstream origin boundary",
                )
            })?;
        Ok(built)
    }

    async fn send_with_retry(
        &self,
        built: BuiltRequest,
        is_keyed_read: bool,
        scope: &CallScope,
        attempts: &AtomicU32,
    ) -> NgcResult<Option<Value>> {
        let authed = self.attach_auth(built)?;

        for attempt in 0..=MAX_GET_RETRIES {
            let now = Self::check_scope_alive(scope)?;
            let remaining = scope.deadline.duration_since(now);
            let timeout = self.config.request_timeout.min(remaining);

            attempts.fetch_add(1, Ordering::AcqRel);
            let up_req = UpstreamRequest {
                path_and_query: authed.path_and_query.clone(),
                headers: authed.headers.clone(),
                timeout,
            };

            let send_outcome = tokio::select! {
                biased;
                () = scope.cancel.cancelled() => {
                    return Err(NgcErrorInfo::new(NgcErrorCode::Cancelled, "call cancelled"));
                }
                () = sleep_until(scope.deadline) => {
                    return Err(NgcErrorInfo::new(NgcErrorCode::DeadlineExceeded, "call deadline exceeded"));
                }
                res = self.upstream.send(up_req) => res,
            };

            match send_outcome {
                Err(UpstreamError::Timeout) => {
                    return Err(NgcErrorInfo::new(
                        NgcErrorCode::DeadlineExceeded,
                        "upstream request timed out",
                    ));
                }
                Err(UpstreamError::Connect) => {
                    let delay = DEFAULT_BACKOFF_DELAY.min(self.config.max_retry_delay);
                    let retry_ms = u32::try_from(delay.as_millis()).unwrap_or(u32::MAX);
                    if attempt < MAX_GET_RETRIES {
                        if Instant::now() + delay >= scope.deadline {
                            return Err(NgcErrorInfo::new(
                                NgcErrorCode::Unavailable,
                                "upstream connection failed",
                            )
                            .with_retry(true, retry_ms));
                        }
                        tokio::select! {
                            biased;
                            () = scope.cancel.cancelled() => {
                                return Err(NgcErrorInfo::new(NgcErrorCode::Cancelled, "call cancelled"));
                            }
                            () = sleep_until(scope.deadline) => {
                                return Err(NgcErrorInfo::new(NgcErrorCode::DeadlineExceeded, "call deadline exceeded"));
                            }
                            () = tokio::time::sleep(delay) => {}
                        }
                        continue;
                    }
                    return Err(NgcErrorInfo::new(
                        NgcErrorCode::Unavailable,
                        "upstream connection failed",
                    )
                    .with_retry(true, retry_ms));
                }
                Err(UpstreamError::BodyTooLarge { max_bytes }) => {
                    return Err(NgcErrorInfo::new(
                        NgcErrorCode::UpstreamError,
                        format!("upstream response body exceeds cap of {max_bytes} bytes"),
                    ));
                }
                Err(UpstreamError::Transport) => {
                    return Err(NgcErrorInfo::new(
                        NgcErrorCode::UpstreamError,
                        "upstream HTTP transport error",
                    ));
                }
                Err(UpstreamError::EgressDenied) => {
                    return Err(NgcErrorInfo::new(
                        NgcErrorCode::PermissionDenied,
                        "outbound HTTP request denied by egress policy",
                    ));
                }
                Ok(resp) => {
                    self.update_capacity_weight(&resp.headers, &scope.request_id);
                    let status = resp.status;

                    if status.is_success() {
                        let json_val = decode_2xx_payload(
                            &resp.headers,
                            &resp.body,
                            self.config.max_upstream_body_bytes,
                            self.config.allow_binary,
                        )
                        .map_err(|e| {
                            NgcErrorInfo::new(NgcErrorCode::UpstreamError, e.to_string())
                        })?;
                        return Ok(Some(json_val));
                    }

                    if status == StatusCode::NOT_FOUND {
                        if is_keyed_read {
                            return Ok(None);
                        }
                        return Err(NgcErrorInfo::new(
                            NgcErrorCode::UpstreamError,
                            "upstream endpoint returned 404",
                        ));
                    }

                    if status == StatusCode::BAD_REQUEST
                        || status == StatusCode::UNPROCESSABLE_ENTITY
                    {
                        return Err(NgcErrorInfo::new(
                            NgcErrorCode::InvalidArgument,
                            "upstream rejected request arguments",
                        ));
                    }

                    if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
                        return Err(NgcErrorInfo::new(
                            NgcErrorCode::UpstreamError,
                            "upstream rejected connector credentials",
                        ));
                    }

                    if status == StatusCode::TOO_MANY_REQUESTS
                        || status == StatusCode::SERVICE_UNAVAILABLE
                    {
                        let (delay, retry_ms) =
                            parse_retry_after_delay(&resp.headers, self.config.max_retry_delay);
                        if attempt < MAX_GET_RETRIES {
                            if Instant::now() + delay >= scope.deadline {
                                return Err(NgcErrorInfo::new(
                                    NgcErrorCode::Unavailable,
                                    "upstream service unavailable or rate limited",
                                )
                                .with_retry(true, retry_ms));
                            }
                            tokio::select! {
                                biased;
                                () = scope.cancel.cancelled() => {
                                    return Err(NgcErrorInfo::new(NgcErrorCode::Cancelled, "call cancelled"));
                                }
                                () = sleep_until(scope.deadline) => {
                                    return Err(NgcErrorInfo::new(NgcErrorCode::DeadlineExceeded, "call deadline exceeded"));
                                }
                                () = tokio::time::sleep(delay) => {}
                            }
                            continue;
                        }
                        return Err(NgcErrorInfo::new(
                            NgcErrorCode::Unavailable,
                            "upstream service unavailable or rate limited",
                        )
                        .with_retry(true, retry_ms));
                    }

                    if status.is_redirection() {
                        return Err(NgcErrorInfo::new(
                            NgcErrorCode::UpstreamError,
                            "upstream returned redirect response (redirects are disabled)",
                        ));
                    }

                    if status.is_server_error() {
                        return Err(NgcErrorInfo::new(
                            NgcErrorCode::UpstreamError,
                            "upstream returned server error",
                        )
                        .with_retry(true, 0));
                    }

                    return Err(NgcErrorInfo::new(
                        NgcErrorCode::UpstreamError,
                        "upstream request failed",
                    ));
                }
            }
        }

        Err(
            NgcErrorInfo::new(NgcErrorCode::Unavailable, "upstream retries exhausted")
                .with_retry(true, 0),
        )
    }
}

/// Zero-ETL OpenAPI 3.x Native Graph Connector generic over `U: Upstream` (`CMP-030..033`, `NGC-090`).
pub struct OpenApiConnector<U> {
    shared: Arc<ConnectorShared<U>>,
}

impl<U> Clone for OpenApiConnector<U> {
    fn clone(&self) -> Self {
        Self {
            shared: Arc::clone(&self.shared),
        }
    }
}

impl<U> fmt::Debug for OpenApiConnector<U> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenApiConnector")
            .field("connector_id", &self.shared.config.connector_id)
            .field("base_url", &self.shared.base_url)
            .field("auth", &self.shared.auth)
            .field("spec_hash", &self.shared.description.spec_hash)
            .field("operations", &self.shared.operations.len())
            .finish_non_exhaustive()
    }
}

impl<U: Upstream> OpenApiConnector<U> {
    /// Parses `doc_bytes`, validates `config` and `credentials`, and builds an [`OpenApiConnector`] over `upstream`.
    pub fn from_document_bytes(
        doc_bytes: &[u8],
        config: OpenApiConfig,
        credentials: &dyn CredentialSource,
        upstream: U,
    ) -> Result<Self, ConnectorBuildError> {
        if config.connector_id.trim().is_empty() {
            return Err(ConnectorBuildError::EmptyConnectorId);
        }
        if config.max_in_flight == 0 {
            return Err(ConnectorBuildError::InvalidLimit("max_in_flight"));
        }
        if config.max_page_size == 0 {
            return Err(ConnectorBuildError::InvalidLimit("max_page_size"));
        }
        if config.fanout_concurrency == 0 {
            return Err(ConnectorBuildError::InvalidLimit("fanout_concurrency"));
        }
        if config.emulated_batch_limit == 0 {
            return Err(ConnectorBuildError::InvalidLimit("emulated_batch_limit"));
        }

        // Scheme, host, and port come ONLY from `config.base_url` — `servers[]` in the OpenAPI document is never followed.
        let base_url = ValidatedBaseUrl::parse(
            &config.base_url,
            config.auth.has_credentials(),
            config.allow_insecure_upstream,
        )?;
        let auth = ResolvedAuth::resolve(&config.auth, credentials)?;

        let doc = OpenApiDocument::parse_with_limits(doc_bytes, config.extract_limits)?;
        let reserved_query_param = match &config.auth {
            AuthConfig::ApiKey {
                location: ApiKeyLocation::Query,
                name,
                ..
            } => Some(name.as_str()),
            _ => None,
        };
        let extraction =
            extract_operations_with_options(&doc, reserved_query_param, config.enable_mutations)?;
        let bundle = build_schema_bundle(&doc, &extraction)?;

        let mut operations = BTreeMap::new();
        let mut by_path = BTreeMap::new();
        let mut native_batch_min: Option<u32> = None;
        let mut effective_max_page_size = config.max_page_size;
        let mut any_sort = false;
        let mut any_pagination = false;

        for op in extraction.operations {
            if let Some(ref nb) = op.native_batch {
                native_batch_min = Some(match native_batch_min {
                    Some(cur) => cur.min(nb.max_batch_size),
                    None => nb.max_batch_size,
                });
            }
            if op.has_sort {
                any_sort = true;
            }
            if op.has_offset_pagination {
                any_pagination = true;
                if let Some(lim_max) = op.limit_maximum {
                    effective_max_page_size =
                        effective_max_page_size.min(lim_max.saturating_sub(1));
                }
            }
            let Some(gen_schema) = bundle.operations.get(&op.name).cloned() else {
                return Err(ConnectorBuildError::Extract(
                    ExtractError::InvalidStructure(format!(
                        "missing generated schema for operation `{}`",
                        op.name
                    )),
                ));
            };
            by_path.insert(op.path_template.clone(), op.name.clone());
            operations.insert(
                op.name.clone(),
                RegisteredOperation {
                    extracted: op,
                    schema: gen_schema,
                },
            );
        }

        let has_native_batch = native_batch_min.is_some();
        let max_batch_size = if operations.is_empty() {
            0
        } else {
            native_batch_min.unwrap_or(config.emulated_batch_limit)
        };

        let description = ConnectorDescription {
            connector_id: config.connector_id.clone(),
            connector_version: config.connector_version.clone(),
            ngc_version: NGC_WIRE_VERSION.to_owned(),
            protocol: Protocol::Rest as i32,
            spec_hash: bundle.spec_hash,
            capabilities: Some(Capabilities {
                foreach_batch: has_native_batch,
                predicate_ops: Vec::new(),
                order_by: any_sort,
                pagination: if any_pagination {
                    PaginationKind::PaginationCursor as i32
                } else {
                    PaginationKind::PaginationNone as i32
                },
                native_traverse: false,
                subscribe: false,
                tasks: false,
                dry_run: config.enable_mutations,
                idempotency: config.enable_mutations,
                sketch: false,
                explain: false,
                as_of: false,
            }),
            limits: Some(Limits {
                max_batch_size,
                max_in_flight: config.max_in_flight,
                max_page_size: effective_max_page_size,
                default_timeout_ms: u32::try_from(config.request_timeout.as_millis())
                    .unwrap_or(u32::MAX),
                max_response_bytes: config.max_response_bytes,
            }),
            schema_sdl: bundle.schema_sdl,
            operations: bundle.descriptors,
            meta: None,
            auth: None,
        };

        let in_flight_permits = usize::try_from(config.max_in_flight).unwrap_or(usize::MAX);
        Ok(Self {
            shared: Arc::new(ConnectorShared {
                config,
                base_url,
                auth,
                report: extraction.report,
                description,
                operations,
                by_path,
                in_flight_gate: Arc::new(Semaphore::new(in_flight_permits)),
                capacity_weight_bits: AtomicU64::new(1.0_f64.to_bits()),
                mutate_idempotency: Mutex::new(IdempotencyCache::default()),
                upstream,
            }),
        })
    }

    /// Borrows the validated, locked upstream base URL (`CMP-030`).
    #[must_use]
    pub fn base_url(&self) -> &ValidatedBaseUrl {
        &self.shared.base_url
    }

    /// Borrows the deterministic extraction report (`servers[]` and `skipped` operations).
    #[must_use]
    pub fn extraction_report(&self) -> &ExtractionReport {
        &self.shared.report
    }

    /// Borrows the precomputed [`ConnectorDescription`].
    #[must_use]
    pub fn description(&self) -> &ConnectorDescription {
        &self.shared.description
    }

    fn acquire_permit(&self) -> NgcResult<OwnedSemaphorePermit> {
        Arc::clone(&self.shared.in_flight_gate)
            .try_acquire_owned()
            .map_err(|_| {
                NgcErrorInfo::new(
                    NgcErrorCode::ResourceExhausted,
                    "connector max_in_flight capacity exhausted",
                )
                .with_retry(true, SATURATED_RETRY_AFTER_MS)
            })
    }

    fn execute_foreach(
        &self,
        reg: &RegisteredOperation,
        base_args: Map<String, Value>,
        request: QueryRequest,
        scope: &CallScope,
        permit: OwnedSemaphorePermit,
    ) -> NgcResult<BoxStream<QueryResponse>> {
        if request.page.is_some() {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "pagination cannot be combined with foreach",
            ));
        }
        if !request.order_by.is_empty() {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "order_by cannot be combined with foreach",
            ));
        }

        let attempts = Arc::new(AtomicU32::new(0));
        let attempts_for_complete = Arc::clone(&attempts);
        let shared = Arc::clone(&self.shared);
        let scope_owned = scope.clone();

        let foreach_run = if let Some(nb) = reg.extracted.native_batch.clone() {
            self.start_native_foreach(
                reg,
                nb,
                base_args,
                request.foreach,
                scope,
                scope_owned,
                shared,
                attempts,
            )?
        } else {
            self.start_emulated_foreach(
                reg,
                base_args,
                request.foreach,
                scope,
                scope_owned,
                shared,
                attempts,
            )?
        };

        let inner = foreach_run
            .with_upstream_calls(attempts_for_complete)
            .into_bounded_query_stream(self.shared.config.max_response_bytes);

        Ok(Box::pin(GuardedQueryStream {
            inner,
            _permit: permit,
        }))
    }

    #[allow(clippy::too_many_arguments)]
    fn start_native_foreach(
        &self,
        reg: &RegisteredOperation,
        nb: NativeBatchSpec,
        base_args: Map<String, Value>,
        sets: Vec<gap_proto::ngc::v1::VariableSet>,
        scope: &CallScope,
        scope_owned: CallScope,
        shared: Arc<ConnectorShared<U>>,
        attempts: Arc<AtomicU32>,
    ) -> NgcResult<gap_ngc_sdk::foreach::ForeachRun> {
        let Some(target_name) = self.shared.by_path.get(&nb.path) else {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::Internal,
                "native batch target operation missing from connector registry",
            ));
        };
        let Some(target_reg) = self.shared.operations.get(target_name).cloned() else {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::Internal,
                "native batch target schema missing from connector registry",
            ));
        };
        let Some(key_param) = reg.extracted.key_fields.first().cloned() else {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::Internal,
                "native batch operation lacks key parameter",
            ));
        };

        let batch_cap = usize::try_from(nb.max_batch_size).unwrap_or(1).max(1);
        let cfg = ForeachConfig::new(batch_cap, self.shared.config.fanout_concurrency.max(1));
        let item_extracted = reg.extracted.clone();
        let item_input_schema = reg.schema.input_json_schema.clone();

        foreach(sets, cfg, scope, move |batch_structs| {
            let shared = Arc::clone(&shared);
            let target_reg = target_reg.clone();
            let base_args = base_args.clone();
            let item_extracted = item_extracted.clone();
            let item_input_schema = item_input_schema.clone();
            let key_param = key_param.clone();
            let nb = nb.clone();
            let scope_owned = scope_owned.clone();
            let attempts = Arc::clone(&attempts);

            async move {
                struct NativeBatchGroup {
                    shared_vars: Map<String, Value>,
                    entries: Vec<(usize, Value)>,
                }

                let mut elem_outcomes: Vec<Option<NgcResult<SlotRows>>> =
                    vec![None; batch_structs.len()];
                let mut groups: BTreeMap<String, NativeBatchGroup> = BTreeMap::new();

                for (pos, st) in batch_structs.iter().enumerate() {
                    let mut merged = base_args.clone();
                    match prost_struct_to_json_map_strict(st) {
                        Ok(vars) => merged.extend(vars),
                        Err(err) => {
                            elem_outcomes[pos] = Some(Err(err));
                            continue;
                        }
                    }
                    if let Err(err) = build_request(&item_extracted, &item_input_schema, &merged) {
                        elem_outcomes[pos] = Some(Err(err.into_ngc_error()));
                        continue;
                    }
                    let Some(key_val) = merged.get(&key_param).cloned() else {
                        elem_outcomes[pos] = Some(Err(NgcErrorInfo::new(
                            NgcErrorCode::InvalidArgument,
                            "missing required key parameter",
                        )));
                        continue;
                    };

                    let mut shared_vars = Map::new();
                    let mut unsupported_err: Option<NgcErrorInfo> = None;
                    for (var_name, var_val) in &merged {
                        if var_name == &key_param || var_val.is_null() {
                            continue;
                        }
                        let item_param_opt = item_extracted
                            .parameters
                            .iter()
                            .find(|p| p.name == *var_name);
                        let target_param_opt = item_param_opt.and_then(|ip| {
                            target_reg.extracted.parameters.iter().find(|tp| {
                                if tp.name == nb.param {
                                    return false;
                                }
                                if nb.target_has_limit && tp.name == "limit" {
                                    return false;
                                }
                                if target_reg.extracted.has_offset_pagination
                                    && matches!(tp.name.as_str(), "limit" | "offset")
                                {
                                    return false;
                                }
                                if tp.location != ip.location || tp.shape != ip.shape {
                                    return false;
                                }
                                match ip.location {
                                    ParamLocation::Header => tp.name.eq_ignore_ascii_case(var_name),
                                    ParamLocation::Query => tp.name == *var_name,
                                    ParamLocation::Path => false,
                                }
                            })
                        });
                        match target_param_opt {
                            Some(tp) => {
                                shared_vars.insert(tp.name.clone(), var_val.clone());
                            }
                            None => {
                                unsupported_err = Some(NgcErrorInfo::new(
                                    NgcErrorCode::InvalidArgument,
                                    format!(
                                        "variable `{var_name}` is not supported by the batch endpoint of `{}`",
                                        item_extracted.name
                                    ),
                                ));
                                break;
                            }
                        }
                    }

                    if let Some(err) = unsupported_err {
                        elem_outcomes[pos] = Some(Err(err));
                        continue;
                    }

                    let group_key = serde_json::to_string(&canonicalize_json_for_hash(
                        &Value::Object(shared_vars.clone()),
                    ))
                    .unwrap_or_default();
                    groups
                        .entry(group_key)
                        .or_insert_with(|| NativeBatchGroup {
                            shared_vars,
                            entries: Vec::new(),
                        })
                        .entries
                        .push((pos, key_val));
                }

                for group in groups.into_values() {
                    let mut batch_args = group.shared_vars;
                    let mut seen_keys = BTreeSet::new();
                    let mut keys_array = Vec::with_capacity(group.entries.len());
                    for (_, kv) in &group.entries {
                        let k_canon = serde_json::to_string(&canonicalize_json_for_hash(kv))
                            .unwrap_or_default();
                        if seen_keys.insert(k_canon) {
                            keys_array.push(kv.clone());
                        }
                    }
                    let key_count = keys_array.len();
                    batch_args.insert(nb.param.clone(), Value::Array(keys_array.clone()));
                    let sent_limit: Option<u32> = if nb.target_has_limit {
                        let limit_schema = target_reg
                            .extracted
                            .parameters
                            .iter()
                            .find(|p| p.location == ParamLocation::Query && p.name == "limit")
                            .map(|p| &p.schema);
                        let min_lim = limit_schema
                            .and_then(|s| s.get("minimum"))
                            .and_then(Value::as_f64)
                            .filter(|f| f.is_finite())
                            .map_or(1, |f| {
                                let c = f.ceil();
                                if c <= 1.0 {
                                    1
                                } else if c >= f64::from(u32::MAX) {
                                    u32::MAX
                                } else {
                                    #[allow(
                                        clippy::cast_possible_truncation,
                                        clippy::cast_sign_loss
                                    )]
                                    {
                                        c as u32
                                    }
                                }
                            })
                            .max(1);
                        let max_lim_opt = limit_schema
                            .and_then(|s| s.get("maximum"))
                            .and_then(Value::as_f64)
                            .filter(|f| f.is_finite() && *f >= 1.0)
                            .map(|f| {
                                let fl = f.floor();
                                if fl >= f64::from(u32::MAX) {
                                    u32::MAX
                                } else {
                                    #[allow(
                                        clippy::cast_possible_truncation,
                                        clippy::cast_sign_loss
                                    )]
                                    {
                                        fl as u32
                                    }
                                }
                            });
                        let kc_u32 = u32::try_from(key_count).unwrap_or(u32::MAX);
                        let desired = match max_lim_opt {
                            Some(max_lim) => {
                                if min_lim <= max_lim {
                                    max_lim.max(min_lim)
                                } else {
                                    max_lim
                                }
                            }
                            None => shared.config.max_page_size.max(kc_u32).max(min_lim),
                        };
                        batch_args.insert("limit".to_owned(), json!(desired));
                        Some(desired)
                    } else {
                        None
                    };

                    let built = match build_request(
                        &target_reg.extracted,
                        &target_reg.schema.input_json_schema,
                        &batch_args,
                    ) {
                        Ok(b) => b,
                        Err(err) => {
                            let ngc_err = err.into_ngc_error();
                            for (pos, _) in group.entries {
                                elem_outcomes[pos] = Some(Err(ngc_err.clone()));
                            }
                            continue;
                        }
                    };

                    // Native batch targets are collection endpoints: HTTP 404 is an upstream error,
                    // never silently swallowed as empty rows (`ADR-035`, `NGC-020`).
                    let payload_opt = match shared
                        .send_with_retry(built, false, &scope_owned, &attempts)
                        .await
                    {
                        Ok(p) => p,
                        Err(err) => {
                            if matches!(
                                err.code,
                                NgcErrorCode::Cancelled | NgcErrorCode::DeadlineExceeded
                            ) {
                                return Err(err);
                            }
                            for (pos, _) in group.entries {
                                elem_outcomes[pos] = Some(Err(err.clone()));
                            }
                            continue;
                        }
                    };

                    let decode_objects =
                        |payload: Option<Value>| -> NgcResult<Vec<Map<String, Value>>> {
                            match payload {
                                None | Some(Value::Null) => Ok(Vec::new()),
                                Some(Value::Array(items)) => items
                                    .into_iter()
                                    .map(|v| match v {
                                        Value::Object(m) => Ok(m),
                                        _ => Err(NgcErrorInfo::new(
                                            NgcErrorCode::UpstreamError,
                                            "native batch endpoint returned non-object element in array",
                                        )),
                                    })
                                    .collect(),
                                Some(Value::Object(m)) => Ok(vec![m]),
                                Some(_) => Err(NgcErrorInfo::new(
                                    NgcErrorCode::UpstreamError,
                                    "native batch endpoint returned non-object/non-array JSON payload",
                                )),
                            }
                        };

                    let mut raw_objects = match decode_objects(payload_opt) {
                        Ok(objs) => objs,
                        Err(err) => {
                            for (pos, _) in group.entries {
                                elem_outcomes[pos] = Some(Err(err.clone()));
                            }
                            continue;
                        }
                    };

                    let mut group_truncated = false;
                    let mut page_error: Option<NgcErrorInfo> = None;
                    if let Some(lim) = sent_limit {
                        let lim_usize = usize::try_from(lim).unwrap_or(usize::MAX);
                        if raw_objects.len() >= lim_usize {
                            // Single-object keyed item ops (`response_schema` strictly `object`) yield at most
                            // 1 row per key, so matching all `key_count` keys once proves nothing more exists (`INV-18`).
                            // Multi-row (`array`) or untyped item ops can hold extra rows on later pages even when
                            // page 1 happens to return 1 row per key, so saturation requires offset pagination/truncation.
                            let is_single_object_item = item_extracted
                                .response_schema
                                .as_ref()
                                .is_some_and(is_strict_object_schema);
                            let needs_more = if is_single_object_item {
                                let canonical_req_keys: Vec<CanonicalKey> = keys_array
                                    .iter()
                                    .map(CanonicalKey::from_json_value)
                                    .collect();
                                raw_objects.len() > key_count
                                    || canonical_req_keys.iter().any(|ck| {
                                        let count = raw_objects
                                            .iter()
                                            .filter(|row| {
                                                row.get(&nb.key_field).is_some_and(|field_val| {
                                                    CanonicalKey::from_json_value(field_val) == *ck
                                                })
                                            })
                                            .count();
                                        count != 1
                                    })
                            } else {
                                true
                            };
                            if target_reg.extracted.has_offset_pagination && needs_more {
                                const MAX_NATIVE_BATCH_PAGES: usize = 32;
                                let mut last_page_len = raw_objects.len();
                                let mut pages = 1_usize;
                                while last_page_len >= lim_usize && pages < MAX_NATIVE_BATCH_PAGES {
                                    let mut page_args = batch_args.clone();
                                    page_args.insert("offset".to_owned(), json!(raw_objects.len()));
                                    let Ok(next_built) = build_request(
                                        &target_reg.extracted,
                                        &target_reg.schema.input_json_schema,
                                        &page_args,
                                    ) else {
                                        break;
                                    };
                                    match shared
                                        .send_with_retry(next_built, false, &scope_owned, &attempts)
                                        .await
                                    {
                                        Ok(next_payload) => match decode_objects(next_payload) {
                                            Ok(page_objs) => {
                                                last_page_len = page_objs.len();
                                                if page_objs.is_empty() {
                                                    break;
                                                }
                                                raw_objects.extend(page_objs);
                                                pages += 1;
                                            }
                                            Err(err) => {
                                                page_error = Some(err);
                                                break;
                                            }
                                        },
                                        Err(err) => {
                                            if matches!(
                                                err.code,
                                                NgcErrorCode::Cancelled
                                                    | NgcErrorCode::DeadlineExceeded
                                            ) {
                                                return Err(err);
                                            }
                                            page_error = Some(err);
                                            break;
                                        }
                                    }
                                }
                                if page_error.is_none() && last_page_len >= lim_usize {
                                    group_truncated = true;
                                }
                            } else if !target_reg.extracted.has_offset_pagination && needs_more {
                                group_truncated = true;
                            }
                        }
                    }

                    if let Some(err) = page_error {
                        for (pos, _) in group.entries {
                            elem_outcomes[pos] = Some(Err(err.clone()));
                        }
                        continue;
                    }

                    let slot_keys: Vec<CanonicalKey> = group
                        .entries
                        .iter()
                        .map(|(_, kv)| CanonicalKey::from_json_value(kv))
                        .collect();
                    let partitioned = partition_by_key(
                        &slot_keys,
                        raw_objects,
                        |row| row.get(&nb.key_field).map(CanonicalKey::from_json_value),
                        |row| json_map_to_prost_struct(&row),
                        PartitionOptions {
                            per_slot_cap: None,
                            upstream_truncated: group_truncated,
                            fail_unverified_trailing_slots: false,
                        },
                    );
                    for ((pos, _), slot_res) in group.entries.into_iter().zip(partitioned) {
                        elem_outcomes[pos] = Some(slot_res);
                    }
                }

                let finalized: Vec<NgcResult<SlotRows>> = elem_outcomes
                    .into_iter()
                    .map(|opt| {
                        opt.unwrap_or_else(|| {
                            Err(NgcErrorInfo::new(
                                NgcErrorCode::Internal,
                                "unpopulated foreach batch slot",
                            ))
                        })
                    })
                    .collect();
                Ok(finalized)
            }
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn start_emulated_foreach(
        &self,
        reg: &RegisteredOperation,
        base_args: Map<String, Value>,
        sets: Vec<gap_proto::ngc::v1::VariableSet>,
        scope: &CallScope,
        scope_owned: CallScope,
        shared: Arc<ConnectorShared<U>>,
        attempts: Arc<AtomicU32>,
    ) -> NgcResult<gap_ngc_sdk::foreach::ForeachRun> {
        let cfg = ForeachConfig::new(1, self.shared.config.fanout_concurrency.max(1));
        let op_clone = reg.clone();
        let is_keyed = !op_clone.extracted.key_fields.is_empty();

        foreach(sets, cfg, scope, move |batch_structs| {
            let shared = Arc::clone(&shared);
            let op_clone = op_clone.clone();
            let base_args = base_args.clone();
            let scope_owned = scope_owned.clone();
            let attempts = Arc::clone(&attempts);

            async move {
                let mut results: Vec<NgcResult<SlotRows>> = Vec::with_capacity(batch_structs.len());
                for st in &batch_structs {
                    let mut merged = base_args.clone();
                    match prost_struct_to_json_map_strict(st) {
                        Ok(vars) => merged.extend(vars),
                        Err(err) => {
                            results.push(Err(err));
                            continue;
                        }
                    }
                    let built = match build_request(
                        &op_clone.extracted,
                        &op_clone.schema.input_json_schema,
                        &merged,
                    ) {
                        Ok(b) => b,
                        Err(err) => {
                            results.push(Err(err.into_ngc_error()));
                            continue;
                        }
                    };
                    match shared
                        .send_with_retry(built, is_keyed, &scope_owned, &attempts)
                        .await
                    {
                        Ok(None) => results.push(Ok(SlotRows::empty())),
                        Ok(Some(payload)) => {
                            results.push(Ok(SlotRows::new(json_payload_to_rows(payload))));
                        }
                        Err(err) => {
                            if matches!(
                                err.code,
                                NgcErrorCode::Cancelled | NgcErrorCode::DeadlineExceeded
                            ) {
                                return Err(err);
                            }
                            results.push(Err(err));
                        }
                    }
                }
                Ok(results)
            }
        })
    }
}

impl OpenApiConnector<HttpUpstream> {
    /// Builds an [`OpenApiConnector`] backed by [`HttpUpstream`] (`reqwest`, redirects off, no TLS).
    pub fn new_http(
        doc_bytes: &[u8],
        config: OpenApiConfig,
        credentials: &dyn CredentialSource,
    ) -> Result<Self, ConnectorBuildError> {
        let base_url = ValidatedBaseUrl::parse(
            &config.base_url,
            config.auth.has_credentials(),
            config.allow_insecure_upstream,
        )?;
        let upstream = HttpUpstream::new_with_egress(
            base_url,
            config.max_upstream_body_bytes,
            config.allow_binary,
            config.allow_insecure_upstream,
            &config.egress_allow,
        )?;
        Self::from_document_bytes(doc_bytes, config, credentials, upstream)
    }
}

impl<U: Upstream> Connector for OpenApiConnector<U> {
    async fn describe(
        &self,
        request: DescribeRequest,
        scope: CallScope,
    ) -> NgcResult<DescribeResponse> {
        let _ = ConnectorShared::<U>::check_scope_alive(&scope)?;
        if !request.known_spec_hash.is_empty()
            && request.known_spec_hash == self.shared.description.spec_hash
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
        let _ = ConnectorShared::<U>::check_scope_alive(&scope)?;

        let Some(reg) = self
            .shared
            .operations
            .get(&request.operation)
            .or_else(|| {
                request
                    .operation
                    .split_once('.')
                    .and_then(|(_, op)| self.shared.operations.get(op))
            })
            .cloned()
        else {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::NotFound,
                "unknown query operation",
            ));
        };

        if request.predicate.is_some() {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "predicate pushdown is not supported by this connector",
            ));
        }

        if !request.as_of.is_empty() {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "as_of time travel is not supported by this connector",
            ));
        }

        let user_args = match request.arguments.as_ref() {
            Some(st) => prost_struct_to_json_map_strict(st)?,
            None => Map::new(),
        };

        let permit = self.acquire_permit()?;

        if !request.foreach.is_empty() {
            return self.execute_foreach(&reg, user_args, request, &scope, permit);
        }

        // Validate base user arguments first before injecting pagination/sort query parameters.
        validate_arguments(&reg.schema.input_json_schema, &user_args)
            .map_err(crate::request::RequestBuildError::into_ngc_error)?;

        let mut effective_args = user_args.clone();

        if !request.order_by.is_empty() {
            if !reg.extracted.has_sort {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    "operation does not support order_by",
                ));
            }
            if request.order_by.len() > 1 {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    "only single-column order_by is supported",
                ));
            }
            let ob = &request.order_by[0];
            if ob.path.trim().is_empty() {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    "order_by path must not be empty",
                ));
            }
            let sort_expr = if ob.descending {
                format!("-{}", ob.path)
            } else {
                ob.path.clone()
            };
            effective_args.insert("sort".to_owned(), Value::String(sort_expr));
        }

        let args_hash = canonical_args_and_order_hash(&user_args, &request.order_by);
        let mut start_offset = 0_u64;
        let mut requested_page_limit: Option<u32> = None;

        if let Some(ref page) = request.page {
            let has_paging_fields = !page.cursor.is_empty() || page.limit > 0 || page.offset > 0;
            if has_paging_fields && !reg.extracted.has_offset_pagination {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    "operation does not support pagination",
                ));
            }
            if !page.cursor.is_empty() {
                start_offset = decode_and_verify_cursor(
                    &page.cursor,
                    &reg.extracted.name,
                    &args_hash,
                    &scope.tenant_id,
                )?;
            } else if page.offset > 0 {
                start_offset = u64::from(page.offset);
            }
            if page.limit > 0 {
                let op_page_cap = match reg.extracted.limit_maximum {
                    Some(lim_max) => self
                        .shared
                        .config
                        .max_page_size
                        .min(lim_max.saturating_sub(1)),
                    None => self.shared.config.max_page_size,
                };
                requested_page_limit = Some(page.limit.min(op_page_cap));
            }
        }

        if reg.extracted.has_offset_pagination {
            if let Some(lim) = requested_page_limit {
                // Effective page size `P = min(page.limit, config.max_page_size, limit_maximum - 1)`.
                // Send `max(P + 1, limit_minimum) <= limit_maximum` so exact last pages emit
                // `next_cursor = ""` without violating upstream schema bounds; truncate locally to `P`.
                let min_limit = u64::from(reg.extracted.limit_minimum.unwrap_or(1));
                let upstream_limit = u64::from(lim).saturating_add(1).max(min_limit);
                effective_args.insert("limit".to_owned(), json!(upstream_limit));
                effective_args.insert("offset".to_owned(), json!(start_offset));
            } else if start_offset > 0 {
                effective_args.insert("offset".to_owned(), json!(start_offset));
            }
        }

        let built = build_request(
            &reg.extracted,
            &reg.schema.input_json_schema,
            &effective_args,
        )
        .map_err(crate::request::RequestBuildError::into_ngc_error)?;

        let shared = Arc::clone(&self.shared);
        let is_keyed = !reg.extracted.key_fields.is_empty();
        let is_paginated = reg.extracted.has_offset_pagination;
        let op_name = reg.extracted.name.clone();
        let max_response_bytes = self.shared.config.max_response_bytes;

        struct SoloState<U> {
            shared: Arc<ConnectorShared<U>>,
            built: Option<BuiltRequest>,
            pending_complete: Option<Complete>,
            scope: CallScope,
            is_keyed: bool,
            is_paginated: bool,
            op_name: String,
            args_hash: String,
            start_offset: u64,
            requested_page_limit: Option<u32>,
            max_response_bytes: u64,
            done: bool,
        }

        let init = SoloState {
            shared,
            built: Some(built),
            pending_complete: None,
            scope,
            is_keyed,
            is_paginated,
            op_name,
            args_hash,
            start_offset,
            requested_page_limit,
            max_response_bytes,
            done: false,
        };

        let inner: BoxStream<QueryResponse> = Box::pin(stream::unfold(init, |mut st| async move {
            if st.done {
                return None;
            }
            if let Some(complete) = st.pending_complete.take() {
                st.done = true;
                return Some((
                    Ok(QueryResponse {
                        chunk: Some(query_response::Chunk::Complete(complete)),
                    }),
                    st,
                ));
            }

            let built_req = st.built.take()?;

            let attempts = AtomicU32::new(0);
            let started = Instant::now();
            match st
                .shared
                .send_with_retry(built_req, st.is_keyed, &st.scope, &attempts)
                .await
            {
                Err(err) => {
                    st.done = true;
                    Some((Err(err), st))
                }
                Ok(payload_opt) => {
                    let mut rows = match payload_opt {
                        None => Vec::new(),
                        Some(payload) => json_payload_to_rows(payload),
                    };

                    let mut has_more_page = false;
                    if let Some(lim) = st.requested_page_limit {
                        let lim_usize = usize::try_from(lim).unwrap_or(usize::MAX);
                        if rows.len() > lim_usize {
                            rows.truncate(lim_usize);
                            has_more_page = true;
                        }
                    }

                    let truncated = truncate_rows_to_byte_cap(&mut rows, st.max_response_bytes);

                    let emitted_u64 = u64::try_from(rows.len()).unwrap_or(u64::MAX);
                    let next_cursor =
                        if st.is_paginated && (has_more_page || (truncated && emitted_u64 > 0)) {
                            encode_cursor(
                                &st.op_name,
                                &st.args_hash,
                                &st.scope.tenant_id,
                                st.start_offset.saturating_add(emitted_u64),
                            )
                        } else {
                            String::new()
                        };

                    let latency_us =
                        u32::try_from(started.elapsed().as_micros()).unwrap_or(u32::MAX);
                    st.pending_complete = Some(Complete {
                        next_cursor,
                        truncated,
                        rows_total: emitted_u64,
                        upstream_calls: attempts.load(Ordering::Acquire),
                        latency_us,
                    });

                    Some((
                        Ok(QueryResponse {
                            chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                foreach_index: 0,
                                rows,
                                last_for_index: true,
                                error: None,
                            })),
                        }),
                        st,
                    ))
                }
            }
        }));

        Ok(Box::pin(GuardedQueryStream {
            inner,
            _permit: permit,
        }))
    }

    async fn health(&self, _request: HealthRequest, scope: CallScope) -> NgcResult<HealthResponse> {
        let _ = ConnectorShared::<U>::check_scope_alive(&scope)?;
        let weight = self.shared.current_capacity_weight();
        let mut details = Map::with_capacity(1);
        details.insert("capacity_weight".to_owned(), json!(weight));
        Ok(HealthResponse {
            status: ServingStatus::Serving as i32,
            version: NGC_WIRE_VERSION.to_owned(),
            details: Some(json_map_to_prost_struct(&details)),
        })
    }

    async fn mutate(&self, request: MutateRequest, scope: CallScope) -> NgcResult<MutateResponse> {
        if !self.shared.config.enable_mutations {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::Unimplemented,
                "OpenAPI connector is read-only when enable_mutations=false",
            ));
        }
        let _ = ConnectorShared::<U>::check_scope_alive(&scope)?;
        let _permit = self.acquire_permit()?;

        let reg = self
            .shared
            .operations
            .get(&request.operation)
            .or_else(|| {
                request
                    .operation
                    .split_once('.')
                    .and_then(|(_, op)| self.shared.operations.get(op))
            })
            .ok_or_else(|| {
                NgcErrorInfo::new(
                    NgcErrorCode::NotFound,
                    format!("unknown OpenAPI operation `{}`", request.operation),
                )
            })?;
        if reg.extracted.method == HttpMethod::Get {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                format!("operation `{}` is a read-only query", request.operation),
            ));
        }

        let args_map = match request.arguments.as_ref() {
            Some(st) => prost_struct_to_json_map_strict(st)?,
            None => Map::new(),
        };
        let (mut built, body_bytes) =
            build_mutation_request(&reg.extracted, &reg.schema.input_json_schema, &args_map)
                .map_err(crate::request::RequestBuildError::into_ngc_error)?;

        let idem_key = request
            .ctx
            .as_ref()
            .map(|c| c.idempotency_key.trim().to_owned())
            .filter(|s| !s.is_empty());

        let canon_args_val = canonicalize_json_for_hash(&Value::Object(args_map.clone()));
        let args_canon = serde_json::to_string(&canon_args_val).unwrap_or_else(|_| "{}".to_owned());

        if request.dry_run {
            let mut report = Map::new();
            report.insert("dryRun".to_owned(), Value::Bool(true));
            report.insert("valid".to_owned(), Value::Bool(true));
            report.insert(
                "operation".to_owned(),
                Value::String(reg.extracted.name.clone()),
            );
            return Ok(MutateResponse {
                result: None,
                outcome: MutationOutcome::OutcomeDryRun as i32,
                was_replayed: false,
                compensation_token: String::new(),
                error: None,
                dry_run_report: Some(json_map_to_prost_struct(&report)),
            });
        }

        if let Some(ref key) = idem_key {
            let cache_key = (
                scope.tenant_id.clone(),
                reg.extracted.name.clone(),
                key.clone(),
            );
            let mut guard = self.shared.mutate_idempotency.lock().map_err(|_| {
                NgcErrorInfo::new(NgcErrorCode::Internal, "idempotency cache lock poisoned")
            })?;
            if let Some(replayed) = guard.lookup(&cache_key, &args_canon, SystemTime::now())? {
                return Ok(replayed);
            }
        }

        if let Some(ref key) = idem_key
            && let (Ok(hname), Ok(hval)) = (
                HeaderName::from_bytes(b"idempotency-key"),
                HeaderValue::from_str(key),
            )
        {
            built.headers.push((hname, hval));
        }

        let authed = self.shared.attach_auth(built)?;
        let now = ConnectorShared::<U>::check_scope_alive(&scope)?;
        let remaining = scope.deadline.duration_since(now);
        let timeout = self.shared.config.request_timeout.min(remaining);
        let up_req = UpstreamRequest {
            path_and_query: authed.path_and_query,
            headers: authed.headers,
            timeout,
        };
        let method = reg.extracted.method.as_str();
        let send_outcome = tokio::select! {
            biased;
            () = scope.cancel.cancelled() => {
                return Err(NgcErrorInfo::new(NgcErrorCode::Cancelled, "call cancelled"));
            }
            () = sleep_until(scope.deadline) => {
                return Err(NgcErrorInfo::new(NgcErrorCode::DeadlineExceeded, "call deadline exceeded"));
            }
            res = self.shared.upstream.send_with_method(method, up_req, body_bytes) => res,
        };

        let resp = match send_outcome {
            Ok(r) => r,
            Err(UpstreamError::Timeout) => {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::DeadlineExceeded,
                    "upstream mutation timed out",
                ));
            }
            Err(UpstreamError::Connect) => {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::Unavailable,
                    "upstream connection failed",
                ));
            }
            Err(UpstreamError::BodyTooLarge { max_bytes }) => {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::UpstreamError,
                    format!("upstream response body exceeds cap of {max_bytes} bytes"),
                ));
            }
            Err(UpstreamError::Transport) => {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::UpstreamError,
                    "upstream HTTP transport error",
                ));
            }
            Err(UpstreamError::EgressDenied) => {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::PermissionDenied,
                    "outbound HTTP request denied by egress policy",
                ));
            }
        };

        self.shared
            .update_capacity_weight(&resp.headers, &scope.request_id);
        let status = resp.status;
        if !status.is_success() {
            if status == StatusCode::BAD_REQUEST || status == StatusCode::UNPROCESSABLE_ENTITY {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    "upstream rejected mutation arguments",
                ));
            }
            if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::UpstreamError,
                    "upstream rejected connector credentials",
                ));
            }
            if status == StatusCode::NOT_FOUND {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::NotFound,
                    "upstream mutation endpoint returned 404",
                ));
            }
            return Err(NgcErrorInfo::new(
                NgcErrorCode::UpstreamError,
                format!("upstream mutation failed with status {}", status.as_u16()),
            ));
        }

        let json_val = decode_2xx_payload(
            &resp.headers,
            &resp.body,
            self.shared.config.max_upstream_body_bytes,
            self.shared.config.allow_binary,
        )
        .map_err(|e| NgcErrorInfo::new(NgcErrorCode::UpstreamError, e.to_string()))?;

        let result_map = match json_val {
            Value::Object(map) => map,
            other => {
                let mut m = Map::new();
                m.insert("value".to_owned(), other);
                m
            }
        };
        let compensation_token = result_map
            .get("compensation_token")
            .or_else(|| result_map.get("compensationToken"))
            .or_else(|| result_map.get("id"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();

        let mutate_resp = MutateResponse {
            result: Some(json_map_to_prost_struct(&result_map)),
            outcome: MutationOutcome::OutcomeApplied as i32,
            was_replayed: false,
            compensation_token,
            error: None,
            dry_run_report: None,
        };

        if let Some(ref key) = idem_key
            && let Ok(mut guard) = self.shared.mutate_idempotency.lock()
        {
            guard.insert(
                (
                    scope.tenant_id.clone(),
                    reg.extracted.name.clone(),
                    key.clone(),
                ),
                args_canon,
                mutate_resp.clone(),
                SystemTime::now(),
            );
        }

        Ok(mutate_resp)
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicU64, Ordering};

    use axum::http::header::{CONTENT_TYPE, LOCATION};
    use axum::http::{HeaderMap, HeaderValue, StatusCode};
    use futures_util::StreamExt;
    use gap_ngc_sdk::error::{json_map_to_prost_struct, prost_struct_to_json_map};
    use gap_proto::ngc::v1::{
        Cmp, Expr, MutateRequest, OrderBy, Page, VariableSet, expr, query_response,
    };
    use serde_json::{Value, json};
    use tokio::time::Instant;

    use super::*;
    use crate::auth::StaticCredentialSource;
    use crate::extract::extract_operations;
    use crate::fixture::{FIXTURE_BLOB_COUNT, FIXTURE_CUSTOMER_COUNT, FixtureService};
    use crate::upstream::UpstreamResponse;

    fn shop_bytes() -> Vec<u8> {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures/openapi/shop.openapi.json");
        std::fs::read(path).expect("read shop.openapi.json")
    }

    fn scope_in(dur: Duration) -> CallScope {
        let mut s = CallScope::for_test(Instant::now() + dur);
        s.tenant_id = "tenant-alpha".to_owned();
        s.request_id = "req-test-1".to_owned();
        s
    }

    fn json_struct(val: &Value) -> prost_types::Struct {
        json_map_to_prost_struct(val.as_object().expect("json object"))
    }

    async fn collect_stream(
        mut stream: BoxStream<QueryResponse>,
    ) -> Result<(Vec<RowSetChunk>, Complete), NgcErrorInfo> {
        let mut chunks = Vec::new();
        let mut complete = None;
        while let Some(item) = stream.next().await {
            let resp = item?;
            match resp.chunk {
                Some(query_response::Chunk::Rows(r)) => chunks.push(r),
                Some(query_response::Chunk::Complete(c)) => complete = Some(c),
                None => panic!("QueryResponse missing chunk"),
            }
        }
        Ok((chunks, complete.expect("stream must end with Complete")))
    }

    struct LogCollector {
        next_id: AtomicU64,
        events: Arc<Mutex<Vec<String>>>,
    }

    struct FieldVisitor(String);

    impl tracing::field::Visit for FieldVisitor {
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn fmt::Debug) {
            self.0.push_str(&format!(" {}={value:?}", field.name()));
        }
    }

    impl tracing::Subscriber for LogCollector {
        fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
            true
        }

        fn new_span(&self, span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            let mut v = FieldVisitor(String::new());
            span.values().record(&mut v);
            self.events
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(v.0);
            tracing::span::Id::from_u64(self.next_id.fetch_add(1, Ordering::Relaxed))
        }

        fn record(&self, _span: &tracing::span::Id, values: &tracing::span::Record<'_>) {
            let mut v = FieldVisitor(String::new());
            values.record(&mut v);
            self.events
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(v.0);
        }

        fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}

        fn event(&self, event: &tracing::Event<'_>) {
            let mut v = FieldVisitor(String::new());
            event.record(&mut v);
            self.events
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(v.0);
        }

        fn enter(&self, _span: &tracing::span::Id) {}
        fn exit(&self, _span: &tracing::span::Id) {}
    }

    // spec: NGC-010, NGC-012, NGC-013, CMP-030, CMP-031
    #[tokio::test]
    async fn describe_is_stable_honors_known_spec_hash_and_never_uses_document_servers() {
        let doc_with_hijack_server = serde_json::to_vec(&json!({
            "openapi": "3.1.0",
            "info": { "title": "ServerHijackCheck", "version": "1.0.0" },
            "servers": [{ "url": "http://10.99.99.99:9999/hijack" }],
            "paths": {
                "/items/{id}": {
                    "get": {
                        "operationId": "getItem",
                        "parameters": [
                            { "name": "id", "in": "path", "required": true, "schema": { "type": "integer" } }
                        ],
                        "responses": {
                            "200": {
                                "description": "ok",
                                "content": { "application/json": { "schema": { "type": "object", "properties": { "id": { "type": "integer" } } } } }
                            }
                        }
                    }
                }
            }
        }))
        .expect("serialize doc");

        let creds = StaticCredentialSource::new().with_secret("api_tok", "s3cr3t-loopback-only");
        let cfg = OpenApiConfig {
            base_url: "http://127.0.0.1:18080/v2".to_owned(),
            auth: AuthConfig::Bearer {
                credential: "api_tok".to_owned(),
            },
            allow_insecure_upstream: false,
            ..OpenApiConfig::default()
        };
        let fixture = Arc::new(FixtureService::new());
        let conn = OpenApiConnector::from_document_bytes(
            &doc_with_hijack_server,
            cfg,
            &creds,
            Arc::clone(&fixture),
        )
        .expect("build connector");

        // `servers[]` is recorded in the extraction report and NEVER replaces `config.base_url`.
        assert_eq!(
            conn.base_url().as_url().as_str(),
            "http://127.0.0.1:18080/v2"
        );
        assert_eq!(
            conn.extraction_report().servers,
            vec!["http://10.99.99.99:9999/hijack".to_owned()]
        );

        // `https://` base_url is refused fail-closed even on `from_document_bytes`.
        let https_err = OpenApiConnector::from_document_bytes(
            &shop_bytes(),
            OpenApiConfig {
                base_url: "https://127.0.0.1:8443".to_owned(),
                ..OpenApiConfig::default()
            },
            &StaticCredentialSource::new(),
            Arc::new(FixtureService::new()),
        )
        .expect_err("https must be refused");
        assert!(matches!(
            https_err,
            ConnectorBuildError::Auth(AuthError::TlsUnsupported)
        ));

        let shop_conn = OpenApiConnector::from_document_bytes(
            &shop_bytes(),
            OpenApiConfig::default(),
            &StaticCredentialSource::new(),
            Arc::new(FixtureService::new()),
        )
        .expect("build shop connector");

        let d1 = shop_conn
            .describe(
                DescribeRequest {
                    known_spec_hash: String::new(),
                },
                scope_in(Duration::from_secs(5)),
            )
            .await
            .expect("describe 1");
        let d2 = shop_conn
            .describe(
                DescribeRequest {
                    known_spec_hash: String::new(),
                },
                scope_in(Duration::from_secs(5)),
            )
            .await
            .expect("describe 2");
        assert!(!d1.not_modified);
        assert_eq!(d1, d2);

        let desc = d1.description.expect("description present");
        gap_ql::schema::with_gap_builtins(&desc.schema_sdl).expect("valid branch SDL");
        assert!(desc.capabilities.as_ref().expect("caps").foreach_batch);
        assert_eq!(desc.limits.as_ref().expect("limits").max_batch_size, 50);

        let not_mod = shop_conn
            .describe(
                DescribeRequest {
                    known_spec_hash: desc.spec_hash.clone(),
                },
                scope_in(Duration::from_secs(5)),
            )
            .await
            .expect("describe known hash");
        assert!(not_mod.not_modified);
        assert!(not_mod.description.is_none());

        let stale = shop_conn
            .describe(
                DescribeRequest {
                    known_spec_hash: "stale-hash".to_owned(),
                },
                scope_in(Duration::from_secs(5)),
            )
            .await
            .expect("describe stale hash");
        assert!(!stale.not_modified);
        assert!(stale.description.is_some());

        // Unadvertised Mutate defaults to UNIMPLEMENTED (even for dry_run).
        let mut_err = shop_conn
            .mutate(
                MutateRequest {
                    operation: "create_order".to_owned(),
                    dry_run: true,
                    ..MutateRequest::default()
                },
                scope_in(Duration::from_secs(5)),
            )
            .await
            .expect_err("mutate unimplemented");
        assert_eq!(mut_err.code, NgcErrorCode::Unimplemented);
    }

    // spec: CMP-030, CMP-031, INV-15, NGC-061
    #[tokio::test]
    async fn auth_modes_reach_upstream_once_and_never_leak_to_debug_logs_or_errors() {
        let canary = "CANARY_ULTRA_SECRET_TOKEN_987654";
        let creds = StaticCredentialSource::new().with_secret("vault_key", canary);

        let modes = [
            (
                AuthConfig::Bearer {
                    credential: "vault_key".to_owned(),
                },
                Some(("authorization", format!("Bearer {canary}"))),
                None,
            ),
            (
                AuthConfig::ApiKey {
                    location: ApiKeyLocation::Header,
                    name: "X-Shop-Key".to_owned(),
                    credential: "vault_key".to_owned(),
                },
                Some(("x-shop-key", canary.to_owned())),
                None,
            ),
            (
                AuthConfig::ApiKey {
                    location: ApiKeyLocation::Query,
                    name: "api_key".to_owned(),
                    credential: "vault_key".to_owned(),
                },
                None,
                Some(format!("api_key={canary}")),
            ),
            (
                AuthConfig::Basic {
                    user: "svc".to_owned(),
                    credential: "vault_key".to_owned(),
                },
                Some((
                    "authorization",
                    format!(
                        "Basic {}",
                        crate::auth::encode_base64(format!("svc:{canary}").as_bytes())
                    ),
                )),
                None,
            ),
        ];

        let captured_logs = Arc::new(Mutex::new(Vec::new()));
        let subscriber = LogCollector {
            next_id: AtomicU64::new(1),
            events: Arc::clone(&captured_logs),
        };
        let _guard = tracing::subscriber::set_default(subscriber);

        for (auth_cfg, expected_header, expected_query) in modes {
            let fixture = Arc::new(FixtureService::new());
            let conn = OpenApiConnector::from_document_bytes(
                &shop_bytes(),
                OpenApiConfig {
                    base_url: "http://127.0.0.1:8080".to_owned(),
                    auth: auth_cfg,
                    ..OpenApiConfig::default()
                },
                &creds,
                Arc::clone(&fixture),
            )
            .expect("build connector");

            assert!(!format!("{conn:?}").contains(canary));

            // 1. Successful call: secret reaches upstream once (and OpenAPI `Authorization` param is ignored!).
            let req = QueryRequest {
                operation: "customer".to_owned(),
                arguments: Some(json_struct(&json!({
                    "id": 1,
                    "X-Request-Tag": "trace-42"
                }))),
                ..QueryRequest::default()
            };
            let stream = conn
                .query(req, scope_in(Duration::from_secs(5)))
                .await
                .expect("query ok");
            let (chunks, complete) = collect_stream(stream).await.expect("collect ok");
            assert_eq!(chunks.len(), 1);
            assert_eq!(chunks[0].rows.len(), 1);
            assert!(!format!("{complete:?}").contains(canary));

            let recorded = fixture.recorded_requests();
            assert_eq!(recorded.len(), 1);
            if let Some((hdr_name, hdr_val)) = &expected_header {
                let matching: Vec<_> = recorded[0]
                    .headers
                    .iter()
                    .filter(|(k, _)| k == hdr_name)
                    .collect();
                assert_eq!(matching.len(), 1, "auth header must appear exactly once");
                assert_eq!(matching[0].1, *hdr_val);
            }
            if let Some(q_sub) = &expected_query {
                assert!(
                    recorded[0].path_and_query.contains(q_sub),
                    "expected query auth in {}",
                    recorded[0].path_and_query
                );
            }

            // 2. Hostile 401/403/500 responses echoing the canary in body MUST NOT leak canary in NgcErrorInfo.
            for status in [
                StatusCode::UNAUTHORIZED,
                StatusCode::FORBIDDEN,
                StatusCode::INTERNAL_SERVER_ERROR,
            ] {
                let mut headers = HeaderMap::new();
                headers.insert(CONTENT_TYPE, HeaderValue::from_static("text/plain"));
                fixture.push_scripted_response(UpstreamResponse {
                    status,
                    headers,
                    body: format!("rejected token {canary} at http://internal.secret/v1")
                        .into_bytes(),
                });
                let mut scope = scope_in(Duration::from_secs(5));
                scope
                    .metadata
                    .insert("authorization".to_owned(), format!("Bearer {canary}"));
                let stream = conn
                    .query(
                        QueryRequest {
                            operation: "customer".to_owned(),
                            arguments: Some(json_struct(&json!({ "id": 1 }))),
                            ..QueryRequest::default()
                        },
                        scope,
                    )
                    .await
                    .expect("stream starts");
                let err = collect_stream(stream)
                    .await
                    .expect_err("upstream error expected");
                assert!(
                    !err.message().contains(canary),
                    "leaked canary: {}",
                    err.message()
                );
                assert!(
                    !err.message().contains("internal.secret"),
                    "leaked upstream URL/body: {}",
                    err.message()
                );
            }
        }

        let logs = captured_logs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .join("\n");
        assert!(!logs.contains(canary), "logs leaked canary: {logs}");
    }

    // spec: CMP-030
    #[tokio::test]
    async fn recorded_requests_preserve_segments_encode_hostile_sku_and_reject_crlf_headers() {
        let fixture = Arc::new(FixtureService::new());
        let conn = OpenApiConnector::from_document_bytes(
            &shop_bytes(),
            OpenApiConfig::default(),
            &StaticCredentialSource::new(),
            Arc::clone(&fixture),
        )
        .expect("build");

        for dot in ["..", "."] {
            fixture.clear_recorded();
            let err = conn
                .query(
                    QueryRequest {
                        operation: "product".to_owned(),
                        arguments: Some(json_struct(&json!({ "sku": dot }))),
                        ..QueryRequest::default()
                    },
                    scope_in(Duration::from_secs(5)),
                )
                .await
                .err()
                .expect("dot segment must fail before sending");
            assert_eq!(err.code, NgcErrorCode::InvalidArgument);
            assert!(err.message().contains("sku"));
            assert!(!err.message().contains(".."));
            assert_eq!(fixture.request_count(), 0);
        }

        // In `foreach`, `.` and `..` fail only their own index (`INVALID_ARGUMENT`).
        fixture.clear_recorded();
        let (fe_chunks, fe_complete) = collect_stream(
            conn.query(
                QueryRequest {
                    operation: "product".to_owned(),
                    foreach: vec![
                        VariableSet {
                            index: 0,
                            values: Some(json_struct(&json!({ "sku": ".." }))),
                        },
                        VariableSet {
                            index: 1,
                            values: Some(json_struct(&json!({ "sku": "." }))),
                        },
                        VariableSet {
                            index: 2,
                            values: Some(json_struct(&json!({ "sku": "widget-1" }))),
                        },
                    ],
                    ..QueryRequest::default()
                },
                scope_in(Duration::from_secs(5)),
            )
            .await
            .expect("foreach starts"),
        )
        .await
        .expect("foreach completes");
        assert_eq!(fe_complete.upstream_calls, 1);
        assert_eq!(fixture.request_count(), 1);
        let by_idx: BTreeMap<u32, _> = fe_chunks.iter().map(|c| (c.foreach_index, c)).collect();
        for bad_idx in [0_u32, 1_u32] {
            let err_proto = by_idx[&bad_idx].error.as_ref().expect("per-index error");
            assert_eq!(
                err_proto.code,
                gap_proto::ngc::v1::ErrorCode::InvalidArgument as i32
            );
            assert!(by_idx[&bad_idx].rows.is_empty() && by_idx[&bad_idx].last_for_index);
        }
        assert_eq!(by_idx[&2].rows.len(), 1);
        assert!(by_idx[&2].error.is_none());

        for sku in ["a/b?admin=1#frag", "%2e%2e/secret"] {
            fixture.clear_recorded();
            let stream = conn
                .query(
                    QueryRequest {
                        operation: "product".to_owned(),
                        arguments: Some(json_struct(&json!({ "sku": sku }))),
                        ..QueryRequest::default()
                    },
                    scope_in(Duration::from_secs(5)),
                )
                .await
                .expect("query product");
            let (chunks, _) = collect_stream(stream).await.expect("collect product");
            assert_eq!(chunks[0].rows.len(), 1);
            let rec = &fixture.recorded_requests()[0];
            assert!(!rec.path_and_query.contains('?'));
            assert!(!rec.path_and_query.contains('#'));
            let segs: Vec<&str> = rec.path_and_query.split('/').skip(1).collect();
            assert_eq!(
                segs.len(),
                2,
                "must have exactly 2 segments: {}",
                rec.path_and_query
            );
            assert_eq!(segs[0], "products");
            assert_ne!(segs[1], ".");
            assert_ne!(segs[1], "..");
        }

        // CR/LF in header parameter is rejected BEFORE calling upstream.
        fixture.clear_recorded();
        let bad_hdr_err = conn
            .query(
                QueryRequest {
                    operation: "customer".to_owned(),
                    arguments: Some(json_struct(&json!({
                        "id": 1,
                        "X-Request-Tag": "good\r\nX-Injected: evil"
                    }))),
                    ..QueryRequest::default()
                },
                scope_in(Duration::from_secs(5)),
            )
            .await
            .err()
            .expect("CRLF header must fail synchronously");
        assert_eq!(bad_hdr_err.code, NgcErrorCode::InvalidArgument);
        assert_eq!(fixture.request_count(), 0);
    }

    // spec: NGC-060, NGC-061, NGC-023, CMP-033
    #[tokio::test]
    async fn error_mapping_table_covers_every_status_content_type_cap_redirect_and_keyed_404() {
        let fixture = Arc::new(FixtureService::new());
        let conn = OpenApiConnector::from_document_bytes(
            &shop_bytes(),
            OpenApiConfig {
                max_upstream_body_bytes: 512,
                ..OpenApiConfig::default()
            },
            &StaticCredentialSource::new(),
            Arc::clone(&fixture),
        )
        .expect("build");

        // Unknown operation -> NOT_FOUND.
        let unknown = conn
            .query(
                QueryRequest {
                    operation: "no_such_op".to_owned(),
                    ..QueryRequest::default()
                },
                scope_in(Duration::from_secs(5)),
            )
            .await
            .err()
            .expect("unknown op");
        assert_eq!(unknown.code, NgcErrorCode::NotFound);

        // Unadvertised predicate -> INVALID_ARGUMENT (NGC-023).
        let pred_err = conn
            .query(
                QueryRequest {
                    operation: "customers".to_owned(),
                    predicate: Some(Expr {
                        node: Some(expr::Node::Cmp(Cmp {
                            path: "id".to_owned(),
                            op: 1,
                            value: None,
                        })),
                    }),
                    ..QueryRequest::default()
                },
                scope_in(Duration::from_secs(5)),
            )
            .await
            .err()
            .expect("predicate rejected");
        assert_eq!(pred_err.code, NgcErrorCode::InvalidArgument);

        // Keyed 404 (`GET /customers/999`) -> 0 rows, NOT an error.
        let keyed_404 = conn
            .query(
                QueryRequest {
                    operation: "customer".to_owned(),
                    arguments: Some(json_struct(&json!({ "id": 999 }))),
                    ..QueryRequest::default()
                },
                scope_in(Duration::from_secs(5)),
            )
            .await
            .expect("keyed 404 starts");
        let (chunks, complete) = collect_stream(keyed_404).await.expect("keyed 404 empty ok");
        assert_eq!(chunks.len(), 1);
        assert!(chunks[0].rows.is_empty());
        assert!(chunks[0].last_for_index);
        assert_eq!(complete.rows_total, 0);

        // Unkeyed 404 (`GET /customers`) -> UPSTREAM_ERROR (non-retryable).
        fixture.fail_next_with_status(StatusCode::NOT_FOUND, None, 1);
        let unkeyed_404 = collect_stream(
            conn.query(
                QueryRequest {
                    operation: "customers".to_owned(),
                    ..QueryRequest::default()
                },
                scope_in(Duration::from_secs(5)),
            )
            .await
            .expect("starts"),
        )
        .await
        .expect_err("unkeyed 404 must fail");
        assert_eq!(unkeyed_404.code, NgcErrorCode::UpstreamError);
        assert!(!unkeyed_404.retryable);

        // Status table: 400, 422, 401, 403, 500, 502, 302 (redirect not followed).
        let cases = [
            (
                StatusCode::BAD_REQUEST,
                NgcErrorCode::InvalidArgument,
                false,
            ),
            (
                StatusCode::UNPROCESSABLE_ENTITY,
                NgcErrorCode::InvalidArgument,
                false,
            ),
            (StatusCode::UNAUTHORIZED, NgcErrorCode::UpstreamError, false),
            (StatusCode::FORBIDDEN, NgcErrorCode::UpstreamError, false),
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                NgcErrorCode::UpstreamError,
                true,
            ),
            (StatusCode::BAD_GATEWAY, NgcErrorCode::UpstreamError, true),
            (StatusCode::FOUND, NgcErrorCode::UpstreamError, false),
        ];
        for (status, expected_code, expected_retryable) in cases {
            fixture.clear_recorded();
            let mut headers = HeaderMap::new();
            headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
            if status.is_redirection() {
                headers.insert(
                    LOCATION,
                    HeaderValue::from_static("http://169.254.169.254/latest/meta-data"),
                );
            }
            fixture.push_scripted_response(UpstreamResponse {
                status,
                headers,
                body: br#"[{"id":1}]"#.to_vec(),
            });
            let err = collect_stream(
                conn.query(
                    QueryRequest {
                        operation: "customers".to_owned(),
                        ..QueryRequest::default()
                    },
                    scope_in(Duration::from_secs(5)),
                )
                .await
                .expect("starts"),
            )
            .await
            .expect_err("status must fail");
            assert_eq!(err.code, expected_code, "status {status}");
            assert_eq!(err.retryable, expected_retryable, "status {status}");
            assert_eq!(
                fixture.request_count(),
                1,
                "status {status} must not retry or follow redirect"
            );
        }

        // Over-cap upstream body -> UPSTREAM_ERROR.
        let mut hdrs = HeaderMap::new();
        hdrs.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        fixture.push_scripted_response(UpstreamResponse {
            status: StatusCode::OK,
            headers: hdrs,
            body: vec![b' '; 600],
        });
        let over_cap = collect_stream(
            conn.query(
                QueryRequest {
                    operation: "customers".to_owned(),
                    ..QueryRequest::default()
                },
                scope_in(Duration::from_secs(5)),
            )
            .await
            .expect("starts"),
        )
        .await
        .expect_err("over-cap body must fail");
        assert_eq!(over_cap.code, NgcErrorCode::UpstreamError);

        // Non-JSON content-type -> UPSTREAM_ERROR when allow_binary == false, {"raw": base64} when true.
        let mut bin_hdrs = HeaderMap::new();
        bin_hdrs.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/octet-stream"),
        );
        fixture.push_scripted_response(UpstreamResponse {
            status: StatusCode::OK,
            headers: bin_hdrs.clone(),
            body: b"\x00\x01\x02gap".to_vec(),
        });
        let bad_ct = collect_stream(
            conn.query(
                QueryRequest {
                    operation: "customers".to_owned(),
                    ..QueryRequest::default()
                },
                scope_in(Duration::from_secs(5)),
            )
            .await
            .expect("starts"),
        )
        .await
        .expect_err("binary rejected by default");
        assert_eq!(bad_ct.code, NgcErrorCode::UpstreamError);

        let bin_conn = OpenApiConnector::from_document_bytes(
            &shop_bytes(),
            OpenApiConfig {
                allow_binary: true,
                ..OpenApiConfig::default()
            },
            &StaticCredentialSource::new(),
            Arc::clone(&fixture),
        )
        .expect("build allow_binary");
        fixture.push_scripted_response(UpstreamResponse {
            status: StatusCode::OK,
            headers: bin_hdrs,
            body: b"\x00\x01\x02gap".to_vec(),
        });
        let (bin_chunks, _) = collect_stream(
            bin_conn
                .query(
                    QueryRequest {
                        operation: "customers".to_owned(),
                        ..QueryRequest::default()
                    },
                    scope_in(Duration::from_secs(5)),
                )
                .await
                .expect("starts"),
        )
        .await
        .expect("allow_binary succeeds");
        let row_json = Value::Object(prost_struct_to_json_map(&bin_chunks[0].rows[0]));
        assert_eq!(row_json, json!({ "raw": "AAECZ2Fw" }));
    }

    // spec: CMP-033, NGC-025, NGC-026
    #[tokio::test(start_paused = true)]
    async fn retry_table_honors_cap_retry_after_and_deadline_budget() {
        let fixture = Arc::new(FixtureService::new());
        let conn = OpenApiConnector::from_document_bytes(
            &shop_bytes(),
            OpenApiConfig {
                max_retry_delay: Duration::from_secs(5),
                ..OpenApiConfig::default()
            },
            &StaticCredentialSource::new(),
            Arc::clone(&fixture),
        )
        .expect("build");

        // 1. 429 with `Retry-After: 3` + 503 with HTTP-date (`1 s`) -> succeeds on 3rd attempt (`upstream_calls == 3`, elapsed == 4s).
        fixture.clear_recorded();
        fixture.fail_next_with_status(StatusCode::TOO_MANY_REQUESTS, Some("3"), 1);
        fixture.fail_next_with_status(
            StatusCode::SERVICE_UNAVAILABLE,
            Some("Wed, 21 Oct 2026 07:28:00 GMT"),
            1,
        );
        let t0 = Instant::now();
        let (chunks, complete) = collect_stream(
            conn.query(
                QueryRequest {
                    operation: "customer".to_owned(),
                    arguments: Some(json_struct(&json!({ "id": 1 }))),
                    ..QueryRequest::default()
                },
                scope_in(Duration::from_secs(20)),
            )
            .await
            .expect("starts"),
        )
        .await
        .expect("retries succeed");
        assert_eq!(chunks[0].rows.len(), 1);
        assert_eq!(complete.upstream_calls, 3);
        assert_eq!(Instant::now().duration_since(t0), Duration::from_secs(4));

        // 2. Connect error is retried (up to 2 times) and counted in `upstream_calls`.
        fixture.clear_recorded();
        fixture.push_scripted_error(UpstreamError::Connect);
        let (_, complete_conn) = collect_stream(
            conn.query(
                QueryRequest {
                    operation: "customer".to_owned(),
                    arguments: Some(json_struct(&json!({ "id": 2 }))),
                    ..QueryRequest::default()
                },
                scope_in(Duration::from_secs(20)),
            )
            .await
            .expect("starts"),
        )
        .await
        .expect("connect retry succeeds");
        assert_eq!(complete_conn.upstream_calls, 2);

        // 3. Retry cap is strictly 2 (3 total attempts): 3 consecutive 503s fail UNAVAILABLE even if 4th would succeed.
        fixture.clear_recorded();
        fixture.fail_next_with_status(StatusCode::SERVICE_UNAVAILABLE, Some("1"), 3);
        let cap_err = collect_stream(
            conn.query(
                QueryRequest {
                    operation: "customer".to_owned(),
                    arguments: Some(json_struct(&json!({ "id": 1 }))),
                    ..QueryRequest::default()
                },
                scope_in(Duration::from_secs(20)),
            )
            .await
            .expect("starts"),
        )
        .await
        .expect_err("must stop after 2 retries");
        assert_eq!(cap_err.code, NgcErrorCode::Unavailable);
        assert!(cap_err.retryable);
        assert_eq!(fixture.request_count(), 3);

        // 4. `Retry-After` exceeding remaining deadline fails IMMEDIATELY without sleeping!
        fixture.clear_recorded();
        fixture.fail_next_with_status(StatusCode::TOO_MANY_REQUESTS, Some("4"), 1);
        let t_before = Instant::now();
        let budget_err = collect_stream(
            conn.query(
                QueryRequest {
                    operation: "customer".to_owned(),
                    arguments: Some(json_struct(&json!({ "id": 1 }))),
                    ..QueryRequest::default()
                },
                scope_in(Duration::from_secs(2)),
            )
            .await
            .expect("starts"),
        )
        .await
        .expect_err("must fail immediately when Retry-After >= deadline");
        assert_eq!(budget_err.code, NgcErrorCode::Unavailable);
        assert!(budget_err.retryable);
        assert_eq!(budget_err.retry_after_ms, 4_000);
        assert_eq!(
            Instant::now(),
            t_before,
            "must not sleep when Retry-After exceeds deadline"
        );
        assert_eq!(fixture.request_count(), 1);
    }

    // spec: NGC-021, NGC-022, NGC-027
    #[tokio::test]
    async fn pagination_cursor_round_trip_tamper_rejections_and_size_truncation_drain() {
        let fixture = Arc::new(FixtureService::new());
        let conn = OpenApiConnector::from_document_bytes(
            &shop_bytes(),
            OpenApiConfig {
                max_response_bytes: 8_192,
                ..OpenApiConfig::default()
            },
            &StaticCredentialSource::new(),
            Arc::clone(&fixture),
        )
        .expect("build");

        // Walk `customers` sorted descending by `credit_cents` in pages of 5 (`12` total -> `5 + 5 + 2`).
        let mut cursor = String::new();
        let mut collected_credits = Vec::new();
        let mut first_cursor = String::new();
        for page_idx in 0..3 {
            let (chunks, complete) = collect_stream(
                conn.query(
                    QueryRequest {
                        operation: "customers".to_owned(),
                        order_by: vec![OrderBy {
                            path: "credit_cents".to_owned(),
                            descending: true,
                        }],
                        page: Some(Page {
                            limit: 5,
                            cursor: cursor.clone(),
                            offset: 0,
                        }),
                        ..QueryRequest::default()
                    },
                    scope_in(Duration::from_secs(5)),
                )
                .await
                .expect("page starts"),
            )
            .await
            .expect("page ok");
            for row in &chunks[0].rows {
                let m = prost_struct_to_json_map(row);
                collected_credits.push(m["credit_cents"].as_f64().expect("num"));
            }
            if page_idx == 0 {
                first_cursor = complete.next_cursor.clone();
            }
            cursor = complete.next_cursor;
        }
        assert!(
            cursor.is_empty(),
            "3rd page of 12 must finish without trailing empty page"
        );
        assert_eq!(collected_credits.len(), FIXTURE_CUSTOMER_COUNT);
        for w in collected_credits.windows(2) {
            assert!(w[0] >= w[1], "not sorted descending: {collected_credits:?}");
        }

        // Cursor rejections: other arguments, other operation, other tenant, garbage.
        let wrong_args = conn
            .query(
                QueryRequest {
                    operation: "customers".to_owned(),
                    arguments: Some(json_struct(&json!({ "region": "eu" }))),
                    order_by: vec![OrderBy {
                        path: "credit_cents".to_owned(),
                        descending: true,
                    }],
                    page: Some(Page {
                        limit: 5,
                        cursor: first_cursor.clone(),
                        offset: 0,
                    }),
                    ..QueryRequest::default()
                },
                scope_in(Duration::from_secs(5)),
            )
            .await
            .err()
            .expect("cursor bound to arguments");
        assert_eq!(wrong_args.code, NgcErrorCode::InvalidArgument);

        let wrong_op = conn
            .query(
                QueryRequest {
                    operation: "orders".to_owned(),
                    page: Some(Page {
                        limit: 5,
                        cursor: first_cursor.clone(),
                        offset: 0,
                    }),
                    ..QueryRequest::default()
                },
                scope_in(Duration::from_secs(5)),
            )
            .await
            .err()
            .expect("cursor bound to operation");
        assert_eq!(wrong_op.code, NgcErrorCode::InvalidArgument);

        let mut other_tenant_scope = scope_in(Duration::from_secs(5));
        other_tenant_scope.tenant_id = "tenant-beta".to_owned();
        let wrong_tenant = conn
            .query(
                QueryRequest {
                    operation: "customers".to_owned(),
                    order_by: vec![OrderBy {
                        path: "credit_cents".to_owned(),
                        descending: true,
                    }],
                    page: Some(Page {
                        limit: 5,
                        cursor: first_cursor,
                        offset: 0,
                    }),
                    ..QueryRequest::default()
                },
                other_tenant_scope,
            )
            .await
            .err()
            .expect("cursor bound to tenant");
        assert_eq!(wrong_tenant.code, NgcErrorCode::InvalidArgument);

        let garbage = conn
            .query(
                QueryRequest {
                    operation: "customers".to_owned(),
                    page: Some(Page {
                        limit: 5,
                        cursor: "not-a-valid-cursor".to_owned(),
                        offset: 0,
                    }),
                    ..QueryRequest::default()
                },
                scope_in(Duration::from_secs(5)),
            )
            .await
            .err()
            .expect("garbage cursor");
        assert_eq!(garbage.code, NgcErrorCode::InvalidArgument);

        // Size truncation (`NGC-027`): drain `blobs` (40 x ~1 KiB) across 8 KiB caps; every row arrives once!
        let mut blob_ids = Vec::new();
        let mut blob_cursor = String::new();
        let mut saw_truncated = false;
        let mut drain_iters = 0_usize;
        loop {
            drain_iters += 1;
            assert!(
                drain_iters <= 50,
                "blob cursor drain must make forward progress"
            );
            let page = if blob_cursor.is_empty() {
                None
            } else {
                Some(Page {
                    limit: 0,
                    cursor: blob_cursor.clone(),
                    offset: 0,
                })
            };
            let (chunks, complete) = collect_stream(
                conn.query(
                    QueryRequest {
                        operation: "blobs".to_owned(),
                        page,
                        ..QueryRequest::default()
                    },
                    scope_in(Duration::from_secs(5)),
                )
                .await
                .expect("blobs query"),
            )
            .await
            .expect("blobs stream");
            if complete.truncated {
                saw_truncated = true;
            }
            for row in &chunks[0].rows {
                let m = prost_struct_to_json_map(row);
                #[allow(clippy::cast_possible_truncation)]
                blob_ids.push(m["id"].as_f64().expect("id") as i64);
            }
            if complete.next_cursor.is_empty() {
                break;
            }
            blob_cursor = complete.next_cursor;
        }
        assert!(
            saw_truncated,
            "40 KiB of blobs must truncate under 8 KiB cap"
        );
        let expected_ids: Vec<i64> =
            (1..=i64::try_from(FIXTURE_BLOB_COUNT).expect("i64")).collect();
        assert_eq!(blob_ids, expected_ids);
    }

    // spec: CMP-032, NGC-020, NGC-026, INV-18
    #[tokio::test(start_paused = true)]
    async fn native_and_emulated_foreach_batching_dedup_isolation_and_concurrency() {
        // 1. Native foreach with `max_batch_size = 3` (customized from shop doc) to verify `ceil(distinct / max_batch_size)`!
        let mut shop_val: Value = serde_json::from_slice(&shop_bytes()).expect("shop json");
        shop_val["paths"]["/customers/{id}"]["get"]["x-gap-in-param"]["max_batch_size"] = json!(3);
        let custom_doc = serde_json::to_vec(&shop_val).expect("serialize custom shop");

        let fixture = Arc::new(FixtureService::new());
        let conn = OpenApiConnector::from_document_bytes(
            &custom_doc,
            OpenApiConfig {
                fanout_concurrency: 3,
                ..OpenApiConfig::default()
            },
            &StaticCredentialSource::new(),
            Arc::clone(&fixture),
        )
        .expect("build");

        // 7 distinct valid keys (1..=6 plus absent 999) + 1 duplicate (key 1 again) + 1 failing key ("bad") = 9 sets.
        // Note: `foreach` chunks ALL 8 distinct groups (`7` valid + `1` invalid `"bad"`) into batches of 3:
        // Batch 1: `[1, 2, 999]` (3 valid -> 1 upstream call),
        // Batch 2: `["bad", 3, 4]` (2 valid -> 1 upstream call),
        // Batch 3: `[5, 6]` (2 valid -> 1 upstream call) -> 3 upstream calls total, each with <= 3 ids!
        let sets = vec![
            VariableSet {
                index: 10,
                values: Some(json_struct(&json!({ "id": 1 }))),
            },
            VariableSet {
                index: 20,
                values: Some(json_struct(&json!({ "id": 2 }))),
            },
            VariableSet {
                index: 30,
                values: Some(json_struct(&json!({ "id": 999 }))),
            },
            VariableSet {
                index: 40,
                values: Some(json_struct(&json!({ "id": 1 }))),
            },
            VariableSet {
                index: 50,
                values: Some(json_struct(&json!({ "id": "bad" }))),
            },
            VariableSet {
                index: 60,
                values: Some(json_struct(&json!({ "id": 3 }))),
            },
            VariableSet {
                index: 70,
                values: Some(json_struct(&json!({ "id": 4 }))),
            },
            VariableSet {
                index: 80,
                values: Some(json_struct(&json!({ "id": 5 }))),
            },
            VariableSet {
                index: 90,
                values: Some(json_struct(&json!({ "id": 6 }))),
            },
        ];

        fixture.clear_recorded();
        let (chunks, complete) = collect_stream(
            conn.query(
                QueryRequest {
                    operation: "customer".to_owned(),
                    foreach: sets,
                    ..QueryRequest::default()
                },
                scope_in(Duration::from_secs(10)),
            )
            .await
            .expect("native foreach starts"),
        )
        .await
        .expect("native foreach completes");

        assert_eq!(
            complete.upstream_calls, 3,
            "expected 3 batched upstream calls"
        );
        assert_eq!(fixture.request_count(), 3);
        for rec in fixture.recorded_requests() {
            let ids_part = rec
                .path_and_query
                .split("ids=")
                .nth(1)
                .expect("ids query param");
            let ids_val = ids_part.split('&').next().expect("ids val");
            let count = ids_val.split(',').count();
            assert!(
                count <= 3,
                "batch exceeded max_batch_size=3: {}",
                rec.path_and_query
            );
        }

        // Absent key (index 30) closed empty without error; duplicate (10 and 40) both received id=1; failing (50) isolated.
        let by_idx: BTreeMap<u32, _> = chunks.iter().map(|c| (c.foreach_index, c)).collect();
        assert_eq!(by_idx.len(), 9);
        assert!(
            by_idx[&30].rows.is_empty()
                && by_idx[&30].last_for_index
                && by_idx[&30].error.is_none()
        );
        assert_eq!(by_idx[&10].rows, by_idx[&40].rows);
        assert_eq!(by_idx[&10].rows.len(), 1);
        assert!(by_idx[&50].error.is_some() && by_idx[&50].last_for_index);

        // 2. Emulated foreach (`order`, no `x-gap-in-param`): 6 distinct keys + 1 duplicate -> 6 upstream calls,
        //    and max concurrent requests never exceeds `fanout_concurrency = 3`.
        let emu_fixture = Arc::new(FixtureService::new());
        emu_fixture.set_handler_delay(Duration::from_millis(50));
        let emu_conn = OpenApiConnector::from_document_bytes(
            &custom_doc,
            OpenApiConfig {
                fanout_concurrency: 3,
                ..OpenApiConfig::default()
            },
            &StaticCredentialSource::new(),
            Arc::clone(&emu_fixture),
        )
        .expect("build emu");

        let order_sets = vec![
            VariableSet {
                index: 1,
                values: Some(json_struct(&json!({ "id": 1 }))),
            },
            VariableSet {
                index: 2,
                values: Some(json_struct(&json!({ "id": 2 }))),
            },
            VariableSet {
                index: 3,
                values: Some(json_struct(&json!({ "id": 3 }))),
            },
            VariableSet {
                index: 4,
                values: Some(json_struct(&json!({ "id": 4 }))),
            },
            VariableSet {
                index: 5,
                values: Some(json_struct(&json!({ "id": 5 }))),
            },
            VariableSet {
                index: 6,
                values: Some(json_struct(&json!({ "id": 999 }))),
            },
            VariableSet {
                index: 7,
                values: Some(json_struct(&json!({ "id": 1 }))),
            },
        ];
        let (emu_chunks, emu_complete) = collect_stream(
            emu_conn
                .query(
                    QueryRequest {
                        operation: "order".to_owned(),
                        foreach: order_sets,
                        ..QueryRequest::default()
                    },
                    scope_in(Duration::from_secs(10)),
                )
                .await
                .expect("emulated foreach starts"),
        )
        .await
        .expect("emulated foreach completes");

        assert_eq!(emu_complete.upstream_calls, 6);
        assert!(
            emu_fixture.max_concurrent_seen() <= 3,
            "concurrency {} exceeded fanout_concurrency=3",
            emu_fixture.max_concurrent_seen()
        );
        assert_eq!(emu_chunks.len(), 7);
    }

    // spec: NGC-025, NGC-071, NGC-072, NGC-090
    #[tokio::test(start_paused = true)]
    async fn deadlines_cancellation_and_health_capacity_weight_behave_deterministically() {
        let fixture = Arc::new(FixtureService::new());
        let conn = OpenApiConnector::from_document_bytes(
            &shop_bytes(),
            OpenApiConfig {
                max_in_flight: 2,
                ..OpenApiConfig::default()
            },
            &StaticCredentialSource::new(),
            Arc::clone(&fixture),
        )
        .expect("build");

        // 1. Deadline already past -> upstream is NEVER called.
        let past_scope = CallScope::for_test(Instant::now() - Duration::from_millis(1));
        let past_err = conn
            .query(
                QueryRequest {
                    operation: "slow".to_owned(),
                    ..QueryRequest::default()
                },
                past_scope,
            )
            .await
            .err()
            .expect("past deadline fails immediately");
        assert_eq!(past_err.code, NgcErrorCode::DeadlineExceeded);
        assert_eq!(fixture.request_count(), 0);

        // 2. Mid-call deadline on `slow` -> drops upstream future (`active_in_flight() == 0`) and returns DEADLINE_EXCEEDED.
        let mut slow_stream = conn
            .query(
                QueryRequest {
                    operation: "slow".to_owned(),
                    ..QueryRequest::default()
                },
                scope_in(Duration::from_millis(200)),
            )
            .await
            .expect("slow starts");
        let mid_err = slow_stream
            .next()
            .await
            .expect("item")
            .expect_err("deadline must fire");
        assert_eq!(mid_err.code, NgcErrorCode::DeadlineExceeded);
        drop(slow_stream);
        assert_eq!(fixture.active_in_flight(), 0);

        // 3. Cancellation & `max_in_flight` saturation (`max_in_flight = 2`):
        let cancel_scope_1 = scope_in(Duration::from_secs(30));
        let cancel_tok_1 = cancel_scope_1.cancel.clone();
        let mut s1 = conn
            .query(
                QueryRequest {
                    operation: "slow".to_owned(),
                    ..QueryRequest::default()
                },
                cancel_scope_1,
            )
            .await
            .expect("slot 1");

        // Drive `s1` once so `FixtureService::handle("/slow")` is actively running (`active_in_flight == 1`).
        tokio::select! {
            biased;
            _ = s1.next() => panic!("slow must not finish on its own"),
            () = tokio::time::sleep(Duration::from_millis(10)) => {}
        }
        assert_eq!(fixture.active_in_flight(), 1);

        let s2 = conn
            .query(
                QueryRequest {
                    operation: "slow".to_owned(),
                    ..QueryRequest::default()
                },
                scope_in(Duration::from_secs(30)),
            )
            .await
            .expect("slot 2");
        let saturated = conn
            .query(
                QueryRequest {
                    operation: "slow".to_owned(),
                    ..QueryRequest::default()
                },
                scope_in(Duration::from_secs(30)),
            )
            .await
            .err()
            .expect("slot 3 refused");
        assert_eq!(saturated.code, NgcErrorCode::ResourceExhausted);
        assert!(saturated.retryable);

        cancel_tok_1.cancel();
        let cancel_err = s1.next().await.expect("item").expect_err("cancelled");
        assert_eq!(cancel_err.code, NgcErrorCode::Cancelled);
        assert_eq!(
            fixture.active_in_flight(),
            0,
            "cancelling must drop the upstream request future immediately"
        );
        drop(s1);
        drop(s2);
        assert_eq!(fixture.active_in_flight(), 0);

        // 4. `Health` capacity_weight table: absent/garbage/out-of-range -> 1.0; valid ratio clamped to (0, 1].
        let weight_of = |resp: &HealthResponse| -> f64 {
            let details = resp.details.as_ref().expect("details present");
            let m = prost_struct_to_json_map(details);
            m["capacity_weight"].as_f64().expect("capacity_weight f64")
        };

        // Initial weight before any upstream response is 1.0.
        let h0 = conn
            .health(HealthRequest {}, scope_in(Duration::from_secs(1)))
            .await
            .expect("health 0");
        assert_eq!(h0.status, ServingStatus::Serving as i32);
        assert!((weight_of(&h0) - 1.0).abs() < 1e-9);

        let rate_cases: &[(Option<&str>, Option<&str>, f64, bool)] = &[
            (Some("100"), Some("25"), 0.25, true),
            (Some("100"), Some("0"), 0.0, false), // strictly > 0.0 and <= 0.05
            (Some("100"), Some("250"), 1.0, true), // clamped to <= 1.0
            (Some("100"), Some("garbage"), 1.0, true),
            (Some("0"), Some("10"), 1.0, true), // limit <= 0 invalid -> 1.0
            (Some("100"), Some("-5"), 1.0, true), // negative remaining invalid -> 1.0
            (None, None, 1.0, true),
        ];
        for &(lim, rem, expected, exact) in rate_cases {
            fixture.set_rate_limit_headers(lim, rem);
            let _ = collect_stream(
                conn.query(
                    QueryRequest {
                        operation: "customer".to_owned(),
                        arguments: Some(json_struct(&json!({ "id": 1 }))),
                        ..QueryRequest::default()
                    },
                    scope_in(Duration::from_secs(5)),
                )
                .await
                .expect("query"),
            )
            .await
            .expect("collect");
            let h = conn
                .health(HealthRequest {}, scope_in(Duration::from_secs(1)))
                .await
                .expect("health");
            let w = weight_of(&h);
            assert!(w > 0.0 && w <= 1.0, "capacity_weight {w} out of (0, 1]");
            if exact {
                assert!(
                    (w - expected).abs() < 1e-9,
                    "for ({lim:?}, {rem:?}) expected {expected}, got {w}"
                );
            } else {
                assert!(
                    w > 0.0 && w <= 0.05,
                    "zero remaining should clamp to small positive floor, got {w}"
                );
            }
        }
    }

    // spec: CMP-030, NGC-091
    #[tokio::test]
    #[ignore = "needs loopback sockets"]
    async fn t2_loopback_socket_14_value_path_parameter_table() {
        let svc = Arc::new(FixtureService::new());
        let app = crate::fixture::router(Arc::clone(&svc));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("local_addr");
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let bytes = shop_bytes();
        let doc = OpenApiDocument::parse(&bytes).expect("parse");
        let ext = extract_operations(&doc).expect("extract");
        let bundle = build_schema_bundle(&doc, &ext).expect("bundle");
        let product = ext
            .operations
            .iter()
            .find(|o| o.name == "product")
            .expect("product");
        let schema = &bundle.operations["product"].input_json_schema;

        let conn = OpenApiConnector::new_http(
            &bytes,
            OpenApiConfig {
                base_url: format!("http://{addr}"),
                allow_insecure_upstream: true,
                ..OpenApiConfig::default()
            },
            &StaticCredentialSource::new(),
        )
        .expect("build http connector");

        let probes_14 = [
            "widget-1", "..", ".", "a/b", "%2e%2e", "..%2f", "?x=1", "#frag", "\\", "a b", "é",
            "../admin", "%2E", "a\\..\\b",
        ];
        assert_eq!(probes_14.len(), 14);

        for sku in probes_14 {
            svc.clear_recorded();
            let args_map = json!({ "sku": sku }).as_object().cloned().expect("obj");
            if sku == "." || sku == ".." {
                assert!(build_request(product, schema, &args_map).is_err());
                let err = conn
                    .query(
                        QueryRequest {
                            operation: "product".to_owned(),
                            arguments: Some(json_struct(&json!({ "sku": sku }))),
                            ..QueryRequest::default()
                        },
                        scope_in(Duration::from_secs(5)),
                    )
                    .await
                    .err()
                    .expect("dot segment refused before sending");
                assert_eq!(err.code, NgcErrorCode::InvalidArgument);
                assert_eq!(
                    svc.request_count(),
                    0,
                    "no request must be sent for {sku:?}"
                );
            } else {
                let built = build_request(product, schema, &args_map).expect("builder accepts");
                let stream = conn
                    .query(
                        QueryRequest {
                            operation: "product".to_owned(),
                            arguments: Some(json_struct(&json!({ "sku": sku }))),
                            ..QueryRequest::default()
                        },
                        scope_in(Duration::from_secs(5)),
                    )
                    .await
                    .expect("query starts");
                let (chunks, _) = collect_stream(stream).await.expect("query succeeds");
                assert_eq!(chunks[0].rows.len(), 1, "sku={sku:?}");
                assert_eq!(svc.request_count(), 1, "sku={sku:?}");
                let rec = &svc.recorded_requests()[0];
                assert_eq!(
                    rec.path_and_query, built.path_and_query,
                    "server-received path must match built path for sku={sku:?}"
                );
            }
        }

        server.abort();
    }

    // spec: NGC-020, CMP-032
    #[tokio::test]
    async fn t4_native_foreach_rejects_unsupported_per_index_variable_and_never_sends_failed_key() {
        let fixture = Arc::new(FixtureService::new());
        let conn = OpenApiConnector::from_document_bytes(
            &shop_bytes(),
            OpenApiConfig::default(),
            &StaticCredentialSource::new(),
            Arc::clone(&fixture),
        )
        .expect("build");

        let canary_tag = "tag_secret_value_01";
        let sets = vec![
            VariableSet {
                index: 0,
                values: Some(json_struct(&json!({
                    "id": 1,
                    "X-Request-Tag": canary_tag
                }))),
            },
            VariableSet {
                index: 1,
                values: Some(json_struct(&json!({ "id": 2 }))),
            },
        ];

        let (chunks, complete) = collect_stream(
            conn.query(
                QueryRequest {
                    operation: "customer".to_owned(),
                    foreach: sets,
                    ..QueryRequest::default()
                },
                scope_in(Duration::from_secs(5)),
            )
            .await
            .expect("foreach starts"),
        )
        .await
        .expect("foreach completes");

        assert_eq!(complete.upstream_calls, 1);
        assert_eq!(fixture.request_count(), 1);

        let recorded = fixture.recorded_requests();
        assert_eq!(recorded.len(), 1);
        assert!(
            !recorded[0].path_and_query.contains("ids=1"),
            "failed index key must not be sent upstream: {}",
            recorded[0].path_and_query
        );
        assert!(
            recorded[0].path_and_query.contains("ids=2"),
            "valid index key must be sent: {}",
            recorded[0].path_and_query
        );

        let by_idx: BTreeMap<u32, _> = chunks.iter().map(|c| (c.foreach_index, c)).collect();
        assert_eq!(by_idx.len(), 2);

        let err0 = by_idx[&0].error.as_ref().expect("index 0 must fail");
        assert_eq!(
            err0.code,
            gap_proto::ngc::v1::ErrorCode::InvalidArgument as i32
        );
        assert_eq!(
            err0.message,
            "variable `X-Request-Tag` is not supported by the batch endpoint of `customer`"
        );
        assert!(!err0.message.contains(canary_tag));
        assert!(by_idx[&0].rows.is_empty() && by_idx[&0].last_for_index);

        assert!(by_idx[&1].error.is_none());
        assert_eq!(by_idx[&1].rows.len(), 1);
        let row1 = prost_struct_to_json_map(&by_idx[&1].rows[0]);
        assert_eq!(json_number_as_exact_i64(&row1["id"]), Some(2));
    }

    // spec: NGC-020, CMP-032
    #[tokio::test]
    async fn t5_native_foreach_groups_shared_variables_deterministically_and_matches_solo_reads() {
        #[derive(Default)]
        struct BatchVarsUpstream {
            recorded: std::sync::Mutex<Vec<String>>,
        }

        impl BatchVarsUpstream {
            fn project_item(id: i64, fields: Option<&str>) -> Option<Value> {
                if !(1..=4).contains(&id) {
                    return None;
                }
                match fields {
                    Some("detail") => Some(json!({
                        "id": id,
                        "name": format!("Item {id}"),
                        "sku": format!("SKU-{id:02}"),
                        "stock": id * 10
                    })),
                    _ => Some(json!({
                        "id": id,
                        "name": format!("Item {id}")
                    })),
                }
            }
        }

        impl Upstream for Arc<BatchVarsUpstream> {
            async fn send(&self, req: UpstreamRequest) -> Result<UpstreamResponse, UpstreamError> {
                self.recorded
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push(req.path_and_query.clone());

                let (path, query_opt) = match req.path_and_query.split_once('?') {
                    Some((p, q)) => (p, Some(q)),
                    None => (req.path_and_query.as_str(), None),
                };
                let mut fields: Option<String> = None;
                let mut ids: Vec<i64> = Vec::new();
                if let Some(q) = query_opt {
                    for pair in q.split('&').filter(|s| !s.is_empty()) {
                        if let Some((k, v)) = pair.split_once('=') {
                            if k == "fields" {
                                fields = Some(v.to_owned());
                            } else if k == "ids" {
                                for raw_id in v.split(',').filter(|s| !s.is_empty()) {
                                    if let Ok(parsed) = raw_id.parse::<i64>() {
                                        ids.push(parsed);
                                    }
                                }
                            }
                        }
                    }
                }

                let mut headers = HeaderMap::new();
                headers.insert(
                    axum::http::header::CONTENT_TYPE,
                    axum::http::HeaderValue::from_static("application/json"),
                );

                if path == "/items" {
                    let rows: Vec<Value> = ids
                        .into_iter()
                        .filter_map(|id| BatchVarsUpstream::project_item(id, fields.as_deref()))
                        .collect();
                    return Ok(UpstreamResponse {
                        status: StatusCode::OK,
                        headers,
                        body: serde_json::to_vec(&rows).expect("json"),
                    });
                }
                if let Some(id_str) = path.strip_prefix("/items/")
                    && let Ok(id) = id_str.parse::<i64>()
                {
                    if let Some(obj) = BatchVarsUpstream::project_item(id, fields.as_deref()) {
                        return Ok(UpstreamResponse {
                            status: StatusCode::OK,
                            headers,
                            body: serde_json::to_vec(&obj).expect("json"),
                        });
                    }
                    return Ok(UpstreamResponse {
                        status: StatusCode::NOT_FOUND,
                        headers,
                        body: b"{\"error\":\"not found\"}".to_vec(),
                    });
                }
                Ok(UpstreamResponse {
                    status: StatusCode::NOT_FOUND,
                    headers,
                    body: b"{}".to_vec(),
                })
            }
        }

        let fixture_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures/openapi/batch_vars.openapi.json");
        let doc_bytes = std::fs::read(fixture_path).expect("read batch_vars.openapi.json");
        let upstream = Arc::new(BatchVarsUpstream::default());
        let conn = OpenApiConnector::from_document_bytes(
            &doc_bytes,
            OpenApiConfig::default(),
            &StaticCredentialSource::new(),
            Arc::clone(&upstream),
        )
        .expect("build connector");

        let cases = [
            (0_u32, 1_i64, "summary"),
            (1_u32, 2_i64, "detail"),
            (2_u32, 3_i64, "summary"),
            (3_u32, 4_i64, "detail"),
        ];
        let sets: Vec<VariableSet> = cases
            .iter()
            .map(|(idx, id, fields)| VariableSet {
                index: *idx,
                values: Some(json_struct(&json!({ "id": *id, "fields": *fields }))),
            })
            .collect();

        let (chunks, complete) = collect_stream(
            conn.query(
                QueryRequest {
                    operation: "item".to_owned(),
                    foreach: sets,
                    ..QueryRequest::default()
                },
                scope_in(Duration::from_secs(5)),
            )
            .await
            .expect("foreach starts"),
        )
        .await
        .expect("foreach completes");

        assert_eq!(complete.upstream_calls, 2);
        let batch_recorded = upstream
            .recorded
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        assert_eq!(
            batch_recorded,
            vec![
                "/items?fields=detail&ids=2,4".to_owned(),
                "/items?fields=summary&ids=1,3".to_owned(),
            ]
        );

        let by_idx: BTreeMap<u32, _> = chunks.iter().map(|c| (c.foreach_index, c)).collect();
        assert_eq!(by_idx.len(), 4);

        for (idx, id, fields) in cases {
            let (solo_chunks, _) = collect_stream(
                conn.query(
                    QueryRequest {
                        operation: "item".to_owned(),
                        arguments: Some(json_struct(&json!({ "id": id, "fields": fields }))),
                        ..QueryRequest::default()
                    },
                    scope_in(Duration::from_secs(5)),
                )
                .await
                .expect("solo starts"),
            )
            .await
            .expect("solo completes");
            assert_eq!(
                by_idx[&idx].rows, solo_chunks[0].rows,
                "foreach index {idx} must equal solo read for id={id} fields={fields}"
            );
        }
    }

    // spec: CMP-032, NGC-015, NGC-020, NGC-026
    #[tokio::test]
    async fn t6_native_batch_with_server_paging_caps_max_batch_size_and_sends_explicit_limit() {
        #[derive(Default)]
        struct DefaultPageSizeOneUpstream {
            recorded: std::sync::Mutex<Vec<String>>,
        }

        impl Upstream for Arc<DefaultPageSizeOneUpstream> {
            async fn send(&self, req: UpstreamRequest) -> Result<UpstreamResponse, UpstreamError> {
                self.recorded
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push(req.path_and_query.clone());

                let query_opt = req.path_and_query.split_once('?').map(|(_, q)| q);
                let mut wanted_ids: Vec<i64> = Vec::new();
                // Simulate a server that applies a tiny default page size (`1`) whenever `limit` is omitted.
                let mut effective_limit: usize = 1;
                if let Some(q) = query_opt {
                    for pair in q.split('&').filter(|s| !s.is_empty()) {
                        if let Some((k, v)) = pair.split_once('=') {
                            if k == "ids" {
                                for part in v.split(',').filter(|s| !s.is_empty()) {
                                    if let Ok(parsed) = part.parse::<i64>() {
                                        wanted_ids.push(parsed);
                                    }
                                }
                            } else if k == "limit"
                                && let Ok(lim) = v.parse::<usize>()
                            {
                                effective_limit = lim;
                            }
                        }
                    }
                }

                let rows: Vec<Value> = wanted_ids
                    .into_iter()
                    .take(effective_limit)
                    .map(|id| {
                        json!({
                            "id": id,
                            "name": format!("Customer {id}"),
                            "region": "eu",
                            "credit_cents": id * 100
                        })
                    })
                    .collect();

                let mut headers = HeaderMap::new();
                headers.insert(
                    axum::http::header::CONTENT_TYPE,
                    axum::http::HeaderValue::from_static("application/json"),
                );
                Ok(UpstreamResponse {
                    status: StatusCode::OK,
                    headers,
                    body: serde_json::to_vec(&rows).expect("json"),
                })
            }
        }

        let mut shop_json: Value = serde_json::from_slice(&shop_bytes()).expect("parse shop");
        // Set `/customers` `limit.maximum = 5` while `/customers/{id}` keeps `x-gap-in-param.max_batch_size = 50`.
        let params = shop_json["paths"]["/customers"]["get"]["parameters"]
            .as_array_mut()
            .expect("customers parameters");
        let limit_param = params
            .iter_mut()
            .find(|p| p["name"] == "limit")
            .expect("limit param");
        limit_param["schema"]["maximum"] = json!(5);
        assert_eq!(
            shop_json["paths"]["/customers/{id}"]["get"]["x-gap-in-param"]["max_batch_size"],
            json!(50)
        );
        let doc_bytes = serde_json::to_vec(&shop_json).expect("serialize");

        let upstream = Arc::new(DefaultPageSizeOneUpstream::default());
        let conn = OpenApiConnector::from_document_bytes(
            &doc_bytes,
            OpenApiConfig::default(),
            &StaticCredentialSource::new(),
            Arc::clone(&upstream),
        )
        .expect("build connector");

        let desc = conn
            .describe(DescribeRequest::default(), scope_in(Duration::from_secs(5)))
            .await
            .expect("describe")
            .description
            .expect("description");
        assert_eq!(
            desc.limits.expect("limits").max_batch_size,
            5,
            "Describe.limits.max_batch_size must reflect target limit.maximum cap"
        );

        let sets: Vec<VariableSet> = (1_i64..=12_i64)
            .enumerate()
            .map(|(idx, id)| VariableSet {
                index: u32::try_from(idx).expect("u32"),
                values: Some(json_struct(&json!({ "id": id }))),
            })
            .collect();

        let (chunks, complete) = collect_stream(
            conn.query(
                QueryRequest {
                    operation: "customer".to_owned(),
                    foreach: sets,
                    ..QueryRequest::default()
                },
                scope_in(Duration::from_secs(5)),
            )
            .await
            .expect("foreach starts"),
        )
        .await
        .expect("foreach completes");

        assert_eq!(complete.upstream_calls, 3);
        let recorded = upstream
            .recorded
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        assert_eq!(recorded.len(), 3);

        for rec in &recorded {
            let query = rec.split_once('?').map(|(_, q)| q).expect("query string");
            let mut key_count: Option<usize> = None;
            let mut sent_limit: Option<usize> = None;
            for pair in query.split('&') {
                if let Some((k, v)) = pair.split_once('=') {
                    if k == "ids" {
                        key_count = Some(v.split(',').filter(|s| !s.is_empty()).count());
                    } else if k == "limit" {
                        sent_limit = Some(v.parse::<usize>().expect("limit usize"));
                    }
                }
            }
            let kc = key_count.expect("ids present");
            assert!(kc <= 5, "chunk exceeded cap 5: {rec}");
            let sl = sent_limit.expect("limit present");
            assert!(
                sl <= 5,
                "native batch limit must never exceed declared limit.maximum=5: {rec}"
            );
            assert!(
                sl >= kc,
                "every batch call must send limit >= its key count: {rec}"
            );
        }

        // All 12 distinct keys received their row despite server's default page size of 1.
        let by_idx: BTreeMap<u32, _> = chunks.iter().map(|c| (c.foreach_index, c)).collect();
        assert_eq!(by_idx.len(), 12);
        for idx in 0_u32..12_u32 {
            assert!(by_idx[&idx].error.is_none());
            assert_eq!(
                by_idx[&idx].rows.len(),
                1,
                "index {idx} was silently dropped"
            );
            let row = prost_struct_to_json_map(&by_idx[&idx].rows[0]);
            assert_eq!(
                json_number_as_exact_i64(&row["id"]),
                Some(i64::from(idx) + 1)
            );
        }
    }

    // spec: CMP-031, INV-15
    #[tokio::test]
    async fn t11_auth_parameter_collision_retains_only_connector_header_and_skips_query_operation()
    {
        // 1. Header collision (`A05`): operation declares `X-Api-Key`, caller passes spoofed value,
        //    upstream receives ONLY the connector's credential header (count == 1).
        let hdr_doc = json!({
            "openapi": "3.1.0",
            "info": { "title": "HdrCollision", "version": "1.0.0" },
            "paths": {
                "/customers/{id}": {
                    "get": {
                        "operationId": "customer",
                        "parameters": [
                            { "name": "id", "in": "path", "required": true, "schema": { "type": "integer", "minimum": 1 } },
                            { "name": "X-Api-Key", "in": "header", "required": false, "schema": { "type": "string" } }
                        ],
                        "responses": {
                            "200": {
                                "description": "ok",
                                "content": {
                                    "application/json": {
                                        "schema": { "type": "object", "properties": { "id": { "type": "integer" } } }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        });
        let hdr_fixture = Arc::new(FixtureService::new());
        let mut creds = StaticCredentialSource::new();
        creds.insert("hdr_secret", "CONNECTOR_REAL_HEADER_CRED");
        creds.insert("qry_secret", "CONNECTOR_REAL_QUERY_CRED");

        let hdr_conn = OpenApiConnector::from_document_bytes(
            &serde_json::to_vec(&hdr_doc).expect("json"),
            OpenApiConfig {
                auth: AuthConfig::ApiKey {
                    location: ApiKeyLocation::Header,
                    name: "x-api-key".to_owned(),
                    credential: "hdr_secret".to_owned(),
                },
                ..OpenApiConfig::default()
            },
            &creds,
            Arc::clone(&hdr_fixture),
        )
        .expect("build hdr_conn");

        let _ = collect_stream(
            hdr_conn
                .query(
                    QueryRequest {
                        operation: "customer".to_owned(),
                        arguments: Some(json_struct(&json!({
                            "id": 1,
                            "X-Api-Key": "CALLER_SPOOFED_HEADER_CRED"
                        }))),
                        ..QueryRequest::default()
                    },
                    scope_in(Duration::from_secs(5)),
                )
                .await
                .expect("query starts"),
        )
        .await
        .expect("query completes");

        let hdr_recorded = hdr_fixture.recorded_requests();
        assert_eq!(hdr_recorded.len(), 1);
        let matching_headers: Vec<&(String, String)> = hdr_recorded[0]
            .headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("x-api-key"))
            .collect();
        assert_eq!(
            matching_headers.len(),
            1,
            "exactly one x-api-key header must reach upstream: {:?}",
            hdr_recorded[0].headers
        );
        assert_eq!(matching_headers[0].1, "CONNECTOR_REAL_HEADER_CRED");

        // 2. Query collision (`R-4`): operation declaring query param colliding case-insensitively
        //    with configured ApiKey query name is skipped with `auth_parameter_collision`.
        let qry_doc = json!({
            "openapi": "3.1.0",
            "info": { "title": "QryCollision", "version": "1.0.0" },
            "paths": {
                "/colliding": {
                    "get": {
                        "operationId": "colliding",
                        "parameters": [
                            { "name": "API_KEY", "in": "query", "required": false, "schema": { "type": "string" } }
                        ],
                        "responses": { "200": { "description": "ok" } }
                    }
                },
                "/customers/{id}": {
                    "get": {
                        "operationId": "customer",
                        "parameters": [
                            { "name": "id", "in": "path", "required": true, "schema": { "type": "integer", "minimum": 1 } }
                        ],
                        "responses": { "200": { "description": "ok" } }
                    }
                }
            }
        });
        let qry_fixture = Arc::new(FixtureService::new());
        let qry_conn = OpenApiConnector::from_document_bytes(
            &serde_json::to_vec(&qry_doc).expect("json"),
            OpenApiConfig {
                auth: AuthConfig::ApiKey {
                    location: ApiKeyLocation::Query,
                    name: "api_key".to_owned(),
                    credential: "qry_secret".to_owned(),
                },
                ..OpenApiConfig::default()
            },
            &creds,
            Arc::clone(&qry_fixture),
        )
        .expect("build qry_conn");

        let report = qry_conn.extraction_report();
        assert_eq!(report.skipped.len(), 1);
        assert_eq!(report.skipped[0].path, "/colliding");
        assert_eq!(report.skipped[0].operation_id.as_deref(), Some("colliding"));
        assert_eq!(report.skipped[0].reason, "auth_parameter_collision");

        let op_names: Vec<&str> = qry_conn
            .description()
            .operations
            .iter()
            .map(|o| o.name.as_str())
            .collect();
        assert_eq!(op_names, vec!["customer"]);

        let skipped_call = qry_conn
            .query(
                QueryRequest {
                    operation: "colliding".to_owned(),
                    ..QueryRequest::default()
                },
                scope_in(Duration::from_secs(5)),
            )
            .await
            .err()
            .expect("colliding op must not be callable");
        assert_eq!(skipped_call.code, NgcErrorCode::NotFound);
        assert_eq!(qry_fixture.request_count(), 0);

        let _ = collect_stream(
            qry_conn
                .query(
                    QueryRequest {
                        operation: "customer".to_owned(),
                        arguments: Some(json_struct(&json!({ "id": 1 }))),
                        ..QueryRequest::default()
                    },
                    scope_in(Duration::from_secs(5)),
                )
                .await
                .expect("customer starts"),
        )
        .await
        .expect("customer completes");
        assert_eq!(
            qry_fixture.recorded_requests()[0].path_and_query,
            "/customers/1?api_key=CONNECTOR_REAL_QUERY_CRED"
        );
    }

    // spec: CMP-031, INV-15
    #[test]
    fn t12_basic_auth_invalid_user_rejected_at_connector_build_without_leaking_secret() {
        let canary = "TOP_SECRET_BASIC_PASSWORD_777";
        let mut creds = StaticCredentialSource::new();
        creds.insert("basic_pw", canary);
        let bytes = shop_bytes();

        for bad_user in [
            "",
            "alice:admin",
            "alice\n",
            "alice\r",
            "alice\t",
            "alice\0",
            "alice\x1f",
            "alice\x7f",
        ] {
            let err = OpenApiConnector::from_document_bytes(
                &bytes,
                OpenApiConfig {
                    auth: AuthConfig::Basic {
                        user: bad_user.to_owned(),
                        credential: "basic_pw".to_owned(),
                    },
                    ..OpenApiConfig::default()
                },
                &creds,
                Arc::new(FixtureService::new()),
            )
            .expect_err("invalid Basic user must be refused at connector build");

            assert!(
                matches!(
                    err,
                    ConnectorBuildError::Auth(AuthError::InvalidAuthParameter(_))
                ),
                "unexpected error for {bad_user:?}: {err:?}"
            );
            let display = err.to_string();
            let debug = format!("{err:?}");
            assert!(
                !display.contains(canary),
                "display leaked secret: {display}"
            );
            assert!(!debug.contains(canary), "debug leaked secret: {debug}");
        }

        // Exact `< 0x20` boundary: `0x20` (ASCII space) is not a control character and is accepted.
        assert!(
            OpenApiConnector::from_document_bytes(
                &bytes,
                OpenApiConfig {
                    auth: AuthConfig::Basic {
                        user: "alice ".to_owned(),
                        credential: "basic_pw".to_owned(),
                    },
                    ..OpenApiConfig::default()
                },
                &creds,
                Arc::new(FixtureService::new()),
            )
            .is_ok()
        );
    }

    // spec: NGC-021, CMP-032
    #[tokio::test]
    async fn t13_cursor_bound_to_version_and_operation_under_identical_args_hash() {
        let fixture = Arc::new(FixtureService::new());
        let conn = OpenApiConnector::from_document_bytes(
            &shop_bytes(),
            OpenApiConfig::default(),
            &StaticCredentialSource::new(),
            Arc::clone(&fixture),
        )
        .expect("build");

        // Issue a cursor from `customers` with empty arguments `{}` and empty `order_by` `[]`.
        let (_, complete) = collect_stream(
            conn.query(
                QueryRequest {
                    operation: "customers".to_owned(),
                    page: Some(Page {
                        cursor: String::new(),
                        limit: 2,
                        offset: 0,
                    }),
                    ..QueryRequest::default()
                },
                scope_in(Duration::from_secs(5)),
            )
            .await
            .expect("page 1 starts"),
        )
        .await
        .expect("page 1 completes");
        assert!(!complete.next_cursor.is_empty());

        // 1. Replay the `customers` cursor on `orders` with identical `{}` args and `[]` `order_by`
        //    (so `args_hash` and `tenant_id` are identical — ONLY `token.op` differs, `C03`).
        fixture.clear_recorded();
        let cross_op_err = conn
            .query(
                QueryRequest {
                    operation: "orders".to_owned(),
                    page: Some(Page {
                        cursor: complete.next_cursor.clone(),
                        limit: 2,
                        offset: 0,
                    }),
                    ..QueryRequest::default()
                },
                scope_in(Duration::from_secs(5)),
            )
            .await
            .err()
            .expect("cursor replayed on another operation must fail");
        assert_eq!(cross_op_err.code, NgcErrorCode::InvalidArgument);
        assert_eq!(fixture.request_count(), 0);

        // 2. Cursor whose `v != 1` (`v = 0` and `v = 2`) with matching `op`, `args_hash`, and `tenant`
        //    is rejected (`C01`), while `v = 1` succeeds.
        let empty_args_hash = canonical_args_and_order_hash(&Map::new(), &[]);
        for bad_v in [0_u8, 2_u8] {
            let forged = encode_hex(
                &serde_json::to_vec(&CursorToken {
                    v: bad_v,
                    op: "customers".to_owned(),
                    args_hash: empty_args_hash.clone(),
                    tenant: "tenant-alpha".to_owned(),
                    offset: 2,
                })
                .expect("json"),
            );
            fixture.clear_recorded();
            let v_err = conn
                .query(
                    QueryRequest {
                        operation: "customers".to_owned(),
                        page: Some(Page {
                            cursor: forged,
                            limit: 2,
                            offset: 0,
                        }),
                        ..QueryRequest::default()
                    },
                    scope_in(Duration::from_secs(5)),
                )
                .await
                .err()
                .expect("wrong cursor version must fail");
            assert_eq!(v_err.code, NgcErrorCode::InvalidArgument, "v={bad_v}");
            assert_eq!(fixture.request_count(), 0);
        }
    }

    // spec: NGC-060, NGC-061, CMP-033, INV-15
    #[tokio::test]
    async fn t14_upstream_401_and_403_return_fixed_upstream_error_message_without_leak() {
        let cred_canary = "SUPER_SECRET_BEARER_401_403";
        let body_canary = "UPSTREAM_AUTH_BODY_CANARY_999";
        let mut creds = StaticCredentialSource::new();
        creds.insert("tok", cred_canary);

        let fixture = Arc::new(FixtureService::new());
        let conn = OpenApiConnector::from_document_bytes(
            &shop_bytes(),
            OpenApiConfig {
                auth: AuthConfig::Bearer {
                    credential: "tok".to_owned(),
                },
                ..OpenApiConfig::default()
            },
            &creds,
            Arc::clone(&fixture),
        )
        .expect("build");

        for status in [StatusCode::UNAUTHORIZED, StatusCode::FORBIDDEN] {
            fixture.clear_recorded();
            let mut headers = HeaderMap::new();
            headers.insert(
                axum::http::header::CONTENT_TYPE,
                axum::http::HeaderValue::from_static("application/json"),
            );
            fixture.push_scripted_response(UpstreamResponse {
                status,
                headers,
                body: format!(r#"{{"detail":"{body_canary} token={cred_canary}"}}"#).into_bytes(),
            });

            let stream = conn
                .query(
                    QueryRequest {
                        operation: "customer".to_owned(),
                        arguments: Some(json_struct(&json!({ "id": 1 }))),
                        ..QueryRequest::default()
                    },
                    scope_in(Duration::from_secs(5)),
                )
                .await
                .expect("stream starts");
            let err = collect_stream(stream)
                .await
                .expect_err("401/403 must fail UPSTREAM_ERROR");

            assert_eq!(err.code, NgcErrorCode::UpstreamError, "status={status}");
            assert!(!err.retryable, "status={status}");
            assert_eq!(
                err.message(),
                "upstream rejected connector credentials",
                "status={status}"
            );
            assert!(!err.message().contains(cred_canary));
            assert!(!err.message().contains(body_canary));
            assert_eq!(fixture.request_count(), 1, "401/403 must not retry");
        }
    }

    // spec: NGC-060, NGC-061, NGC-025, CMP-033
    #[tokio::test(start_paused = true)]
    async fn t15_retry_boundaries_no_extra_sleep_after_last_retry_and_exact_deadline_cutoff() {
        let fixture = Arc::new(FixtureService::new());
        let conn = OpenApiConnector::from_document_bytes(
            &shop_bytes(),
            OpenApiConfig {
                max_retry_delay: Duration::from_secs(2),
                ..OpenApiConfig::default()
            },
            &StaticCredentialSource::new(),
            Arc::clone(&fixture),
        )
        .expect("build");

        // 1. `C07` (429 / 503): after the 2nd retry (attempt 2, 3rd total request) fails,
        //    return UNAVAILABLE with capped `retry_after_ms` and NO extra sleep (`2 * 2000ms = 4000ms`).
        for status in [
            StatusCode::TOO_MANY_REQUESTS,
            StatusCode::SERVICE_UNAVAILABLE,
        ] {
            fixture.clear_recorded();
            fixture.fail_next_with_status(status, Some("10"), 3);
            let t0 = Instant::now();
            let stream = conn
                .query(
                    QueryRequest {
                        operation: "customer".to_owned(),
                        arguments: Some(json_struct(&json!({ "id": 1 }))),
                        ..QueryRequest::default()
                    },
                    scope_in(Duration::from_secs(30)),
                )
                .await
                .expect("stream starts");
            let err = collect_stream(stream)
                .await
                .expect_err("exhausted retries must fail");
            assert_eq!(err.code, NgcErrorCode::Unavailable, "status={status}");
            assert!(err.retryable);
            assert_eq!(err.retry_after_ms, 2000, "status={status}");
            assert_eq!(fixture.request_count(), 3, "status={status}");
            assert_eq!(
                t0.elapsed(),
                Duration::from_millis(4000),
                "must sleep only between attempts 0->1 and 1->2, never after attempt 2 ({status})"
            );
        }

        // Same `C07` check on `UpstreamError::Connect` (`DEFAULT_BACKOFF_DELAY = 50ms` -> `2 * 50ms = 100ms`).
        fixture.clear_recorded();
        for _ in 0..3 {
            fixture.push_scripted_error(UpstreamError::Connect);
        }
        let t_conn = Instant::now();
        let conn_err = collect_stream(
            conn.query(
                QueryRequest {
                    operation: "customer".to_owned(),
                    arguments: Some(json_struct(&json!({ "id": 1 }))),
                    ..QueryRequest::default()
                },
                scope_in(Duration::from_secs(30)),
            )
            .await
            .expect("stream starts"),
        )
        .await
        .expect_err("connect retries exhausted");
        assert_eq!(conn_err.code, NgcErrorCode::Unavailable);
        assert_eq!(conn_err.retry_after_ms, 50);
        assert_eq!(fixture.request_count(), 3);
        assert_eq!(t_conn.elapsed(), Duration::from_millis(100));

        // 2. `C08` (429/503): delay ending EXACTLY at deadline (`1000ms == 1000ms`) fails immediately
        //    without sleeping (`elapsed == 0`), whereas 1 ms more budget (`1001ms`) sleeps `1000ms` and retries.
        fixture.clear_recorded();
        fixture.fail_next_with_status(StatusCode::SERVICE_UNAVAILABLE, Some("1"), 1);
        let t_exact = Instant::now();
        let exact_err = collect_stream(
            conn.query(
                QueryRequest {
                    operation: "customer".to_owned(),
                    arguments: Some(json_struct(&json!({ "id": 1 }))),
                    ..QueryRequest::default()
                },
                scope_in(Duration::from_millis(1000)),
            )
            .await
            .expect("stream starts"),
        )
        .await
        .expect_err("delay == remaining deadline must fail at once");
        assert_eq!(exact_err.code, NgcErrorCode::Unavailable);
        assert_eq!(exact_err.retry_after_ms, 1000);
        assert_eq!(fixture.request_count(), 1);
        assert_eq!(t_exact.elapsed(), Duration::ZERO);

        fixture.clear_recorded();
        fixture.fail_next_with_status(StatusCode::SERVICE_UNAVAILABLE, Some("1"), 1);
        let t_minus_1ms = Instant::now();
        let (ok_chunks, _) = collect_stream(
            conn.query(
                QueryRequest {
                    operation: "customer".to_owned(),
                    arguments: Some(json_struct(&json!({ "id": 1 }))),
                    ..QueryRequest::default()
                },
                scope_in(Duration::from_millis(1001)),
            )
            .await
            .expect("stream starts"),
        )
        .await
        .expect("1ms before deadline must sleep and succeed on retry");
        assert_eq!(ok_chunks[0].rows.len(), 1);
        assert_eq!(fixture.request_count(), 2);
        assert_eq!(t_minus_1ms.elapsed(), Duration::from_millis(1000));

        // Same `C08` exact boundary on `UpstreamError::Connect` (`delay = 50ms` vs `50ms` / `51ms`).
        fixture.clear_recorded();
        fixture.push_scripted_error(UpstreamError::Connect);
        let t_c_exact = Instant::now();
        let c_exact_err = collect_stream(
            conn.query(
                QueryRequest {
                    operation: "customer".to_owned(),
                    arguments: Some(json_struct(&json!({ "id": 1 }))),
                    ..QueryRequest::default()
                },
                scope_in(Duration::from_millis(50)),
            )
            .await
            .expect("stream starts"),
        )
        .await
        .expect_err("connect delay == deadline must fail at once");
        assert_eq!(c_exact_err.code, NgcErrorCode::Unavailable);
        assert_eq!(c_exact_err.retry_after_ms, 50);
        assert_eq!(fixture.request_count(), 1);
        assert_eq!(t_c_exact.elapsed(), Duration::ZERO);

        fixture.clear_recorded();
        fixture.push_scripted_error(UpstreamError::Connect);
        let t_c_ok = Instant::now();
        let (c_ok_chunks, _) = collect_stream(
            conn.query(
                QueryRequest {
                    operation: "customer".to_owned(),
                    arguments: Some(json_struct(&json!({ "id": 1 }))),
                    ..QueryRequest::default()
                },
                scope_in(Duration::from_millis(51)),
            )
            .await
            .expect("stream starts"),
        )
        .await
        .expect("connect 1ms before deadline must retry and succeed");
        assert_eq!(c_ok_chunks[0].rows.len(), 1);
        assert_eq!(fixture.request_count(), 2);
        assert_eq!(t_c_ok.elapsed(), Duration::from_millis(50));
    }

    // spec: NGC-021, NGC-027, CMP-032
    #[tokio::test]
    async fn t16_exact_max_response_bytes_and_last_page_lookahead_boundaries() {
        let bytes = shop_bytes();
        let probe_fixture = Arc::new(FixtureService::new());
        let probe_conn = OpenApiConnector::from_document_bytes(
            &bytes,
            OpenApiConfig::default(),
            &StaticCredentialSource::new(),
            Arc::clone(&probe_fixture),
        )
        .expect("build probe");

        // Measure the exact encoded wire byte size of the last 2 blob rows (`offset = 38`, `limit = 2`).
        let last_two_offset = u32::try_from(FIXTURE_BLOB_COUNT - 2).expect("u32");
        let (probe_chunks, probe_complete) = collect_stream(
            probe_conn
                .query(
                    QueryRequest {
                        operation: "blobs".to_owned(),
                        page: Some(Page {
                            cursor: String::new(),
                            limit: 2,
                            offset: last_two_offset,
                        }),
                        ..QueryRequest::default()
                    },
                    scope_in(Duration::from_secs(5)),
                )
                .await
                .expect("probe starts"),
        )
        .await
        .expect("probe completes");
        assert_eq!(probe_chunks[0].rows.len(), 2);
        assert!(!probe_complete.truncated);
        assert!(probe_complete.next_cursor.is_empty());

        let exact_cap: u64 = probe_chunks[0]
            .rows
            .iter()
            .map(gap_ngc_sdk::foreach::encoded_row_bytes)
            .sum();

        // 1. `C10`: rows whose encoded byte total equals `max_response_bytes` are NOT truncated.
        let exact_conn = OpenApiConnector::from_document_bytes(
            &bytes,
            OpenApiConfig {
                max_response_bytes: exact_cap,
                ..OpenApiConfig::default()
            },
            &StaticCredentialSource::new(),
            Arc::new(FixtureService::new()),
        )
        .expect("build exact_conn");
        let (exact_chunks, exact_complete) = collect_stream(
            exact_conn
                .query(
                    QueryRequest {
                        operation: "blobs".to_owned(),
                        page: Some(Page {
                            cursor: String::new(),
                            limit: 2,
                            offset: last_two_offset,
                        }),
                        ..QueryRequest::default()
                    },
                    scope_in(Duration::from_secs(5)),
                )
                .await
                .expect("exact starts"),
        )
        .await
        .expect("exact completes");
        assert_eq!(exact_chunks[0].rows.len(), 2);
        assert!(!exact_complete.truncated);
        assert!(exact_complete.next_cursor.is_empty());

        // One byte less (`exact_cap - 1`) cuts the second row, sets `truncated = true`, and emits `next_cursor`.
        let minus_one_conn = OpenApiConnector::from_document_bytes(
            &bytes,
            OpenApiConfig {
                max_response_bytes: exact_cap - 1,
                ..OpenApiConfig::default()
            },
            &StaticCredentialSource::new(),
            Arc::new(FixtureService::new()),
        )
        .expect("build minus_one_conn");
        let (cut_chunks, cut_complete) = collect_stream(
            minus_one_conn
                .query(
                    QueryRequest {
                        operation: "blobs".to_owned(),
                        page: Some(Page {
                            cursor: String::new(),
                            limit: 2,
                            offset: last_two_offset,
                        }),
                        ..QueryRequest::default()
                    },
                    scope_in(Duration::from_secs(5)),
                )
                .await
                .expect("cut starts"),
        )
        .await
        .expect("cut completes");
        assert_eq!(cut_chunks[0].rows.len(), 1);
        assert!(cut_complete.truncated);
        assert!(!cut_complete.next_cursor.is_empty());

        // 2. `C11`: a last page holding EXACTLY `limit` rows (`limit = 4`, `offset = 8` on 12 customers:
        //    upstream is asked for `limit + 1 = 5` and returns `4`) emits 4 rows and `next_cursor = ""`.
        probe_fixture.clear_recorded();
        let exact_last_offset = u32::try_from(FIXTURE_CUSTOMER_COUNT - 4).expect("u32");
        let (last_chunks, last_complete) = collect_stream(
            probe_conn
                .query(
                    QueryRequest {
                        operation: "customers".to_owned(),
                        page: Some(Page {
                            cursor: String::new(),
                            limit: 4,
                            offset: exact_last_offset,
                        }),
                        ..QueryRequest::default()
                    },
                    scope_in(Duration::from_secs(5)),
                )
                .await
                .expect("last page starts"),
        )
        .await
        .expect("last page completes");
        assert_eq!(
            probe_fixture.recorded_requests()[0].path_and_query,
            format!("/customers?limit=5&offset={exact_last_offset}")
        );
        assert_eq!(last_chunks[0].rows.len(), 4);
        assert!(!last_complete.truncated);
        assert!(
            last_complete.next_cursor.is_empty(),
            "exact last page must have empty next_cursor"
        );

        // One row earlier (`offset = 7`, `limit = 4`: upstream gets `limit=5` and returns 5 rows)
        // emits 4 rows and a non-empty `next_cursor`.
        probe_fixture.clear_recorded();
        let more_offset = exact_last_offset - 1;
        let (more_chunks, more_complete) = collect_stream(
            probe_conn
                .query(
                    QueryRequest {
                        operation: "customers".to_owned(),
                        page: Some(Page {
                            cursor: String::new(),
                            limit: 4,
                            offset: more_offset,
                        }),
                        ..QueryRequest::default()
                    },
                    scope_in(Duration::from_secs(5)),
                )
                .await
                .expect("more page starts"),
        )
        .await
        .expect("more page completes");
        assert_eq!(
            probe_fixture.recorded_requests()[0].path_and_query,
            format!("/customers?limit=5&offset={more_offset}")
        );
        assert_eq!(more_chunks[0].rows.len(), 4);
        assert!(!more_complete.next_cursor.is_empty());

        // 3. `page.limit = 0` sends no `limit=` query parameter, and `page.limit` above a tighter
        //    configured `max_page_size = 50` is clamped (`500` -> `limit=51&offset=0`).
        probe_fixture.clear_recorded();
        let _ = collect_stream(
            probe_conn
                .query(
                    QueryRequest {
                        operation: "customers".to_owned(),
                        page: Some(Page {
                            cursor: String::new(),
                            limit: 0,
                            offset: 0,
                        }),
                        ..QueryRequest::default()
                    },
                    scope_in(Duration::from_secs(5)),
                )
                .await
                .expect("zero limit starts"),
        )
        .await
        .expect("zero limit completes");
        assert_eq!(
            probe_fixture.recorded_requests()[0].path_and_query,
            "/customers"
        );

        let clamp_fixture = Arc::new(FixtureService::new());
        let clamp_conn = OpenApiConnector::from_document_bytes(
            &bytes,
            OpenApiConfig {
                max_page_size: 50,
                ..OpenApiConfig::default()
            },
            &StaticCredentialSource::new(),
            Arc::clone(&clamp_fixture),
        )
        .expect("build clamp_conn");
        let _ = collect_stream(
            clamp_conn
                .query(
                    QueryRequest {
                        operation: "customers".to_owned(),
                        page: Some(Page {
                            cursor: String::new(),
                            limit: 500,
                            offset: 0,
                        }),
                        ..QueryRequest::default()
                    },
                    scope_in(Duration::from_secs(5)),
                )
                .await
                .expect("clamped limit starts"),
        )
        .await
        .expect("clamped limit completes");
        assert_eq!(
            clamp_fixture.recorded_requests()[0].path_and_query,
            "/customers?limit=51&offset=0"
        );
    }

    // spec: NGC-020, NGC-021, NGC-022, NGC-023, NGC-060
    #[tokio::test]
    async fn t17_as_of_and_foreach_with_page_or_order_by_fail_invalid_argument_before_upstream() {
        let fixture = Arc::new(FixtureService::new());
        let conn = OpenApiConnector::from_document_bytes(
            &shop_bytes(),
            OpenApiConfig::default(),
            &StaticCredentialSource::new(),
            Arc::clone(&fixture),
        )
        .expect("build");

        // 1. `as_of` set (`C16`) -> INVALID_ARGUMENT, upstream not called.
        let as_of_err = conn
            .query(
                QueryRequest {
                    operation: "customers".to_owned(),
                    as_of: "2026-01-01T00:00:00Z".to_owned(),
                    ..QueryRequest::default()
                },
                scope_in(Duration::from_secs(5)),
            )
            .await
            .err()
            .expect("as_of must be rejected");
        assert_eq!(as_of_err.code, NgcErrorCode::InvalidArgument);
        assert_eq!(fixture.request_count(), 0);

        let sample_foreach = vec![VariableSet {
            index: 0,
            values: Some(json_struct(&json!({ "id": 1 }))),
        }];

        // 2. `foreach` + `page` (`C18`) -> INVALID_ARGUMENT, upstream not called.
        let fe_page_err = conn
            .query(
                QueryRequest {
                    operation: "customer".to_owned(),
                    foreach: sample_foreach.clone(),
                    page: Some(Page {
                        cursor: String::new(),
                        limit: 5,
                        offset: 0,
                    }),
                    ..QueryRequest::default()
                },
                scope_in(Duration::from_secs(5)),
            )
            .await
            .err()
            .expect("foreach + page must be rejected");
        assert_eq!(fe_page_err.code, NgcErrorCode::InvalidArgument);
        assert_eq!(fixture.request_count(), 0);

        // 3. `foreach` + `order_by` (`C18`) -> INVALID_ARGUMENT, upstream not called.
        let fe_order_err = conn
            .query(
                QueryRequest {
                    operation: "customer".to_owned(),
                    foreach: sample_foreach,
                    order_by: vec![OrderBy {
                        path: "id".to_owned(),
                        descending: false,
                    }],
                    ..QueryRequest::default()
                },
                scope_in(Duration::from_secs(5)),
            )
            .await
            .err()
            .expect("foreach + order_by must be rejected");
        assert_eq!(fe_order_err.code, NgcErrorCode::InvalidArgument);
        assert_eq!(fixture.request_count(), 0);
    }

    // spec: NGC-020, NGC-026, CMP-032
    #[tokio::test(start_paused = true)]
    async fn t18_emulated_foreach_reaches_exact_fanout_concurrency_and_single_key_requests() {
        let fixture = Arc::new(FixtureService::new());
        fixture.set_handler_delay(Duration::from_millis(50));
        let conn = OpenApiConnector::from_document_bytes(
            &shop_bytes(),
            OpenApiConfig {
                fanout_concurrency: 4,
                ..OpenApiConfig::default()
            },
            &StaticCredentialSource::new(),
            Arc::clone(&fixture),
        )
        .expect("build");

        let sets: Vec<VariableSet> = (1_i64..=8_i64)
            .enumerate()
            .map(|(idx, id)| VariableSet {
                index: u32::try_from(idx).expect("u32"),
                values: Some(json_struct(&json!({ "id": id }))),
            })
            .collect();

        let (chunks, complete) = collect_stream(
            conn.query(
                QueryRequest {
                    operation: "order".to_owned(),
                    foreach: sets,
                    ..QueryRequest::default()
                },
                scope_in(Duration::from_secs(10)),
            )
            .await
            .expect("emulated foreach starts"),
        )
        .await
        .expect("emulated foreach completes");

        assert_eq!(chunks.len(), 8);
        assert_eq!(complete.upstream_calls, 8);
        assert_eq!(
            fixture.max_concurrent_seen(),
            4,
            "emulated foreach must reach exact fanout_concurrency=4"
        );

        let recorded = fixture.recorded_requests();
        assert_eq!(recorded.len(), 8);
        for rec in &recorded {
            assert!(
                !rec.path_and_query.contains('?'),
                "emulated foreach must not send query batching: {}",
                rec.path_and_query
            );
            let id_seg = rec
                .path_and_query
                .strip_prefix("/orders/")
                .expect("must target /orders/{id}");
            assert!(
                !id_seg.contains(',') && !id_seg.contains('/'),
                "each emulated request must carry exactly 1 key: {}",
                rec.path_and_query
            );
            let parsed_id: i64 = id_seg.parse().expect("single integer order id");
            assert!((1..=8).contains(&parsed_id));
        }
    }

    // spec: NGC-022, NGC-060, CMP-032
    #[tokio::test]
    async fn t20_order_by_rejects_empty_path_multi_column_and_unsortable_op_and_formats_descending()
    {
        let fixture = Arc::new(FixtureService::new());
        let conn = OpenApiConnector::from_document_bytes(
            &shop_bytes(),
            OpenApiConfig::default(),
            &StaticCredentialSource::new(),
            Arc::clone(&fixture),
        )
        .expect("build");

        // 1. Empty / whitespace `order_by` path (`C24`) -> INVALID_ARGUMENT, upstream not called
        //    (verified both on `customers` and on an unconstrained `sort: string` parameter without `enum`).
        let free_sort_doc = json!({
            "openapi": "3.1.0",
            "info": { "title": "FreeSort", "version": "1.0.0" },
            "paths": {
                "/customers": {
                    "get": {
                        "operationId": "free_customers",
                        "parameters": [
                            { "name": "sort", "in": "query", "required": false, "schema": { "type": "string" } }
                        ],
                        "responses": { "200": { "description": "ok" } }
                    }
                }
            }
        });
        let free_fixture = Arc::new(FixtureService::new());
        let free_conn = OpenApiConnector::from_document_bytes(
            &serde_json::to_vec(&free_sort_doc).expect("json"),
            OpenApiConfig::default(),
            &StaticCredentialSource::new(),
            Arc::clone(&free_fixture),
        )
        .expect("build free_conn");

        for empty_path in ["", "   "] {
            let err = conn
                .query(
                    QueryRequest {
                        operation: "customers".to_owned(),
                        order_by: vec![OrderBy {
                            path: empty_path.to_owned(),
                            descending: false,
                        }],
                        ..QueryRequest::default()
                    },
                    scope_in(Duration::from_secs(5)),
                )
                .await
                .err()
                .expect("empty order_by path must fail");
            assert_eq!(err.code, NgcErrorCode::InvalidArgument);
            assert_eq!(err.message(), "order_by path must not be empty");
            assert_eq!(fixture.request_count(), 0);

            let free_err = free_conn
                .query(
                    QueryRequest {
                        operation: "free_customers".to_owned(),
                        order_by: vec![OrderBy {
                            path: empty_path.to_owned(),
                            descending: false,
                        }],
                        ..QueryRequest::default()
                    },
                    scope_in(Duration::from_secs(5)),
                )
                .await
                .err()
                .expect("empty order_by path on unconstrained sort must fail");
            assert_eq!(free_err.code, NgcErrorCode::InvalidArgument);
            assert_eq!(free_fixture.request_count(), 0);
        }

        // 2. Two `order_by` columns (`C24`) -> INVALID_ARGUMENT, upstream not called.
        let two_cols_err = conn
            .query(
                QueryRequest {
                    operation: "customers".to_owned(),
                    order_by: vec![
                        OrderBy {
                            path: "id".to_owned(),
                            descending: false,
                        },
                        OrderBy {
                            path: "name".to_owned(),
                            descending: false,
                        },
                    ],
                    ..QueryRequest::default()
                },
                scope_in(Duration::from_secs(5)),
            )
            .await
            .err()
            .expect("multi-column order_by must fail");
        assert_eq!(two_cols_err.code, NgcErrorCode::InvalidArgument);
        assert_eq!(
            two_cols_err.message(),
            "only single-column order_by is supported"
        );
        assert_eq!(fixture.request_count(), 0);

        // 3. Operation without `sort` (`orders`) rejects any `order_by` (`C24`).
        let no_sort_err = conn
            .query(
                QueryRequest {
                    operation: "orders".to_owned(),
                    order_by: vec![OrderBy {
                        path: "id".to_owned(),
                        descending: false,
                    }],
                    ..QueryRequest::default()
                },
                scope_in(Duration::from_secs(5)),
            )
            .await
            .err()
            .expect("operation without sort must reject order_by");
        assert_eq!(no_sort_err.code, NgcErrorCode::InvalidArgument);
        assert_eq!(no_sort_err.message(), "operation does not support order_by");
        assert_eq!(fixture.request_count(), 0);

        // 4. Descending `order_by` sends `sort=-<path>` (`C25`), ascending sends `sort=<path>`.
        fixture.clear_recorded();
        let (desc_chunks, _) = collect_stream(
            conn.query(
                QueryRequest {
                    operation: "customers".to_owned(),
                    order_by: vec![OrderBy {
                        path: "credit_cents".to_owned(),
                        descending: true,
                    }],
                    ..QueryRequest::default()
                },
                scope_in(Duration::from_secs(5)),
            )
            .await
            .expect("descending starts"),
        )
        .await
        .expect("descending completes");
        assert_eq!(
            fixture.recorded_requests()[0].path_and_query,
            "/customers?sort=-credit_cents"
        );
        let first_credit = json_number_as_exact_i64(
            &prost_struct_to_json_map(&desc_chunks[0].rows[0])["credit_cents"],
        )
        .expect("i64");
        let last_credit = json_number_as_exact_i64(
            &prost_struct_to_json_map(desc_chunks[0].rows.last().expect("last"))["credit_cents"],
        )
        .expect("i64");
        assert!(first_credit > last_credit);

        fixture.clear_recorded();
        let _ = collect_stream(
            conn.query(
                QueryRequest {
                    operation: "customers".to_owned(),
                    order_by: vec![OrderBy {
                        path: "credit_cents".to_owned(),
                        descending: false,
                    }],
                    ..QueryRequest::default()
                },
                scope_in(Duration::from_secs(5)),
            )
            .await
            .expect("ascending starts"),
        )
        .await
        .expect("ascending completes");
        assert_eq!(
            fixture.recorded_requests()[0].path_and_query,
            "/customers?sort=credit_cents"
        );
    }

    // spec: NGC-021, NGC-022, CMP-030, CMP-032
    #[tokio::test]
    async fn t19_page_limit_clamping_and_zero_limit() {
        let fixture = Arc::new(FixtureService::new());
        let conn = OpenApiConnector::from_document_bytes(
            &shop_bytes(),
            OpenApiConfig {
                max_page_size: 200,
                ..OpenApiConfig::default()
            },
            &StaticCredentialSource::new(),
            Arc::clone(&fixture),
        )
        .expect("build");

        let two_hundred_rows: Vec<Value> = (1_i64..=200_i64)
            .map(|id| {
                json!({
                    "id": id,
                    "name": format!("Customer {id}"),
                    "region": "eu",
                    "credit_cents": id * 10,
                    "active": true
                })
            })
            .collect();
        let scripted_body = serde_json::to_vec(&two_hundred_rows).expect("serialize 200 rows");
        let mut json_hdrs = HeaderMap::new();
        json_hdrs.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));

        // 1 & 2. `page.limit = 500` and `page.limit = 200` on `shop.openapi.json` (`limit.maximum = 200`)
        //        both clamp effective page size `P` to `199`, send `limit=200&offset=0`, return at most
        //        `199` rows, and issue a cursor at `offset = 199`.
        for req_limit in [500_u32, 200_u32] {
            fixture.clear_recorded();
            fixture.push_scripted_response(UpstreamResponse {
                status: StatusCode::OK,
                headers: json_hdrs.clone(),
                body: scripted_body.clone(),
            });
            let (chunks, complete) = collect_stream(
                conn.query(
                    QueryRequest {
                        operation: "customers".to_owned(),
                        page: Some(Page {
                            cursor: String::new(),
                            limit: req_limit,
                            offset: 0,
                        }),
                        ..QueryRequest::default()
                    },
                    scope_in(Duration::from_secs(5)),
                )
                .await
                .expect("clamped query starts"),
            )
            .await
            .expect("clamped query completes");
            assert_eq!(
                fixture.recorded_requests()[0].path_and_query,
                "/customers?limit=200&offset=0",
                "req_limit={req_limit}"
            );
            assert_eq!(chunks[0].rows.len(), 199, "req_limit={req_limit}");
            assert_eq!(complete.rows_total, 199, "req_limit={req_limit}");
            assert!(!complete.truncated, "req_limit={req_limit}");
            assert!(!complete.next_cursor.is_empty(), "req_limit={req_limit}");

            let expected_hash = canonical_args_and_order_hash(&Map::new(), &[]);
            let decoded_offset = decode_and_verify_cursor(
                &complete.next_cursor,
                "customers",
                &expected_hash,
                "tenant-alpha",
            )
            .expect("valid cursor");
            assert_eq!(decoded_offset, 199, "req_limit={req_limit}");
        }

        // 3. `page.limit = 3` sends `limit=4&offset=0`.
        fixture.clear_recorded();
        let (three_chunks, three_complete) = collect_stream(
            conn.query(
                QueryRequest {
                    operation: "customers".to_owned(),
                    page: Some(Page {
                        cursor: String::new(),
                        limit: 3,
                        offset: 0,
                    }),
                    ..QueryRequest::default()
                },
                scope_in(Duration::from_secs(5)),
            )
            .await
            .expect("limit=3 query starts"),
        )
        .await
        .expect("limit=3 query completes");
        assert_eq!(
            fixture.recorded_requests()[0].path_and_query,
            "/customers?limit=4&offset=0"
        );
        assert_eq!(three_chunks[0].rows.len(), 3);
        assert!(!three_complete.next_cursor.is_empty());

        // 4. `page.limit = 0` sends no `limit=` query parameter at all.
        fixture.clear_recorded();
        let _ = collect_stream(
            conn.query(
                QueryRequest {
                    operation: "customers".to_owned(),
                    page: Some(Page {
                        cursor: String::new(),
                        limit: 0,
                        offset: 0,
                    }),
                    ..QueryRequest::default()
                },
                scope_in(Duration::from_secs(5)),
            )
            .await
            .expect("limit=0 query starts"),
        )
        .await
        .expect("limit=0 query completes");
        assert_eq!(fixture.recorded_requests()[0].path_and_query, "/customers");
    }

    // spec: NGC-021, NGC-022, CMP-030, CMP-032, ING-010
    #[tokio::test]
    async fn t21_pagination_without_maximum_below_two_and_above_one_minimum() {
        #[derive(Default)]
        struct PaginationBoundsUpstream {
            recorded: Mutex<Vec<String>>,
        }

        impl PaginationBoundsUpstream {
            fn take_recorded(&self) -> Vec<String> {
                std::mem::take(
                    &mut *self
                        .recorded
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner),
                )
            }

            fn slice_rows(total: usize, offset: usize, limit: usize) -> Vec<Value> {
                (1..=total)
                    .skip(offset)
                    .take(limit)
                    .map(|id| json!({ "id": id as i64, "label": format!("Item {id}") }))
                    .collect()
            }
        }

        impl Upstream for Arc<PaginationBoundsUpstream> {
            async fn send(&self, req: UpstreamRequest) -> Result<UpstreamResponse, UpstreamError> {
                self.recorded
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push(req.path_and_query.clone());

                let (path, query_opt) = match req.path_and_query.split_once('?') {
                    Some((p, q)) => (p, Some(q)),
                    None => (req.path_and_query.as_str(), None),
                };
                let mut offset: usize = 0;
                let mut limit_opt: Option<usize> = None;
                if let Some(q) = query_opt {
                    for pair in q.split('&').filter(|s| !s.is_empty()) {
                        if let Some((k, v)) = pair.split_once('=') {
                            if k == "offset" {
                                offset = v.parse::<usize>().unwrap_or(0);
                            } else if k == "limit" {
                                limit_opt = v.parse::<usize>().ok();
                            }
                        }
                    }
                }

                let mut headers = HeaderMap::new();
                headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));

                let rows = match path {
                    "/unbounded" => {
                        PaginationBoundsUpstream::slice_rows(250, offset, limit_opt.unwrap_or(250))
                    }
                    "/max-one" => {
                        PaginationBoundsUpstream::slice_rows(3, offset, limit_opt.unwrap_or(1))
                    }
                    "/min-ten" => {
                        PaginationBoundsUpstream::slice_rows(12, offset, limit_opt.unwrap_or(12))
                    }
                    "/tight-cap" => {
                        PaginationBoundsUpstream::slice_rows(50, offset, limit_opt.unwrap_or(35))
                    }
                    _ => {
                        return Ok(UpstreamResponse {
                            status: StatusCode::NOT_FOUND,
                            headers,
                            body: b"{}".to_vec(),
                        });
                    }
                };

                Ok(UpstreamResponse {
                    status: StatusCode::OK,
                    headers,
                    body: serde_json::to_vec(&rows).expect("serialize rows"),
                })
            }
        }

        let fixture_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures/openapi/pagination_bounds.openapi.json");
        let doc_bytes = std::fs::read(fixture_path).expect("read pagination_bounds.openapi.json");

        // Verify extraction report records `pagination_unavailable_limit_maximum` while keeping `/max-one` exposed.
        let parsed_doc = OpenApiDocument::parse(&doc_bytes).expect("parse doc");
        let extracted = extract_operations(&parsed_doc).expect("extract ops");
        assert_eq!(
            extracted.report.notes,
            vec![crate::extract::ExtractionNote {
                path: "/max-one".to_owned(),
                method: "GET".to_owned(),
                operation_id: Some("singleton_items".to_owned()),
                reason: "pagination_unavailable_limit_maximum".to_owned(),
            }]
        );
        let unbounded_op = extracted
            .operations
            .iter()
            .find(|o| o.name == "unbounded_items")
            .expect("unbounded_items");
        assert!(unbounded_op.has_offset_pagination);
        assert_eq!(unbounded_op.limit_maximum, None);
        assert_eq!(unbounded_op.limit_minimum, Some(1));

        let singleton_op = extracted
            .operations
            .iter()
            .find(|o| o.name == "singleton_items")
            .expect("singleton_items remains exposed");
        assert!(!singleton_op.has_offset_pagination);
        assert_eq!(singleton_op.limit_maximum, None);
        assert_eq!(singleton_op.limit_minimum, None);

        let min_ten_op = extracted
            .operations
            .iter()
            .find(|o| o.name == "min_ten_items")
            .expect("min_ten_items");
        assert!(min_ten_op.has_offset_pagination);
        assert_eq!(min_ten_op.limit_maximum, Some(80));
        assert_eq!(min_ten_op.limit_minimum, Some(10));

        let upstream = Arc::new(PaginationBoundsUpstream::default());
        let conn = OpenApiConnector::from_document_bytes(
            &doc_bytes,
            OpenApiConfig {
                max_page_size: 200,
                ..OpenApiConfig::default()
            },
            &StaticCredentialSource::new(),
            Arc::clone(&upstream),
        )
        .expect("build connector");

        // 1. Operation without `maximum`: `P` bounded only by `config.max_page_size` (200),
        //    so `page.limit = 500` sends `limit=201&offset=0` and returns 200 rows with cursor at 200.
        let (unbounded_chunks, unbounded_complete) = collect_stream(
            conn.query(
                QueryRequest {
                    operation: "unbounded_items".to_owned(),
                    page: Some(Page {
                        cursor: String::new(),
                        limit: 500,
                        offset: 0,
                    }),
                    ..QueryRequest::default()
                },
                scope_in(Duration::from_secs(5)),
            )
            .await
            .expect("unbounded starts"),
        )
        .await
        .expect("unbounded completes");
        assert_eq!(
            upstream.take_recorded(),
            vec!["/unbounded?limit=201&offset=0"]
        );
        assert_eq!(unbounded_chunks[0].rows.len(), 200);
        assert_eq!(unbounded_complete.rows_total, 200);
        let expected_hash = canonical_args_and_order_hash(&Map::new(), &[]);
        assert_eq!(
            decode_and_verify_cursor(
                &unbounded_complete.next_cursor,
                "unbounded_items",
                &expected_hash,
                "tenant-alpha",
            )
            .expect("valid cursor"),
            200
        );

        // 2. Operation with `maximum: 1`: not paginated (`page.limit` -> `INVALID_ARGUMENT`),
        //    while a request without `page` succeeds normally.
        let page_err = conn
            .query(
                QueryRequest {
                    operation: "singleton_items".to_owned(),
                    page: Some(Page {
                        cursor: String::new(),
                        limit: 1,
                        offset: 0,
                    }),
                    ..QueryRequest::default()
                },
                scope_in(Duration::from_secs(5)),
            )
            .await
            .err()
            .expect("maximum: 1 must reject pagination");
        assert_eq!(page_err.code, NgcErrorCode::InvalidArgument);
        assert!(page_err.message().contains("does not support pagination"));
        assert!(upstream.take_recorded().is_empty());

        let (singleton_chunks, singleton_complete) = collect_stream(
            conn.query(
                QueryRequest {
                    operation: "singleton_items".to_owned(),
                    ..QueryRequest::default()
                },
                scope_in(Duration::from_secs(5)),
            )
            .await
            .expect("unpaged singleton_items starts"),
        )
        .await
        .expect("unpaged singleton_items completes");
        assert_eq!(upstream.take_recorded(), vec!["/max-one"]);
        assert_eq!(singleton_chunks[0].rows.len(), 1);
        assert_eq!(singleton_complete.rows_total, 1);
        assert!(singleton_complete.next_cursor.is_empty());

        // 3. Operation with `minimum: 10` and `page.limit = 3`:
        //    upstream is asked for `limit=10`, response is cut to 3 rows, `next_cursor` points at offset 3,
        //    following it returns the next 3 rows (`[4, 5, 6]`), and draining to the end yields all 12 rows.
        let (p1_chunks, p1_complete) = collect_stream(
            conn.query(
                QueryRequest {
                    operation: "min_ten_items".to_owned(),
                    page: Some(Page {
                        cursor: String::new(),
                        limit: 3,
                        offset: 0,
                    }),
                    ..QueryRequest::default()
                },
                scope_in(Duration::from_secs(5)),
            )
            .await
            .expect("min_ten page 1 starts"),
        )
        .await
        .expect("min_ten page 1 completes");
        assert_eq!(upstream.take_recorded(), vec!["/min-ten?limit=10&offset=0"]);
        let p1_ids: Vec<i64> = p1_chunks[0]
            .rows
            .iter()
            .map(|r| json_number_as_exact_i64(&prost_struct_to_json_map(r)["id"]).expect("i64"))
            .collect();
        assert_eq!(p1_ids, vec![1, 2, 3]);
        assert_eq!(
            decode_and_verify_cursor(
                &p1_complete.next_cursor,
                "min_ten_items",
                &expected_hash,
                "tenant-alpha",
            )
            .expect("page 1 cursor"),
            3
        );

        let (p2_chunks, p2_complete) = collect_stream(
            conn.query(
                QueryRequest {
                    operation: "min_ten_items".to_owned(),
                    page: Some(Page {
                        cursor: p1_complete.next_cursor.clone(),
                        limit: 3,
                        offset: 0,
                    }),
                    ..QueryRequest::default()
                },
                scope_in(Duration::from_secs(5)),
            )
            .await
            .expect("min_ten page 2 starts"),
        )
        .await
        .expect("min_ten page 2 completes");
        assert_eq!(upstream.take_recorded(), vec!["/min-ten?limit=10&offset=3"]);
        let p2_ids: Vec<i64> = p2_chunks[0]
            .rows
            .iter()
            .map(|r| json_number_as_exact_i64(&prost_struct_to_json_map(r)["id"]).expect("i64"))
            .collect();
        assert_eq!(p2_ids, vec![4, 5, 6]);
        assert_eq!(
            decode_and_verify_cursor(
                &p2_complete.next_cursor,
                "min_ten_items",
                &expected_hash,
                "tenant-alpha",
            )
            .expect("page 2 cursor"),
            6
        );

        let (p3_chunks, p3_complete) = collect_stream(
            conn.query(
                QueryRequest {
                    operation: "min_ten_items".to_owned(),
                    page: Some(Page {
                        cursor: p2_complete.next_cursor.clone(),
                        limit: 3,
                        offset: 0,
                    }),
                    ..QueryRequest::default()
                },
                scope_in(Duration::from_secs(5)),
            )
            .await
            .expect("min_ten page 3 starts"),
        )
        .await
        .expect("min_ten page 3 completes");
        assert_eq!(upstream.take_recorded(), vec!["/min-ten?limit=10&offset=6"]);
        let p3_ids: Vec<i64> = p3_chunks[0]
            .rows
            .iter()
            .map(|r| json_number_as_exact_i64(&prost_struct_to_json_map(r)["id"]).expect("i64"))
            .collect();
        assert_eq!(p3_ids, vec![7, 8, 9]);

        let (p4_chunks, p4_complete) = collect_stream(
            conn.query(
                QueryRequest {
                    operation: "min_ten_items".to_owned(),
                    page: Some(Page {
                        cursor: p3_complete.next_cursor.clone(),
                        limit: 3,
                        offset: 0,
                    }),
                    ..QueryRequest::default()
                },
                scope_in(Duration::from_secs(5)),
            )
            .await
            .expect("min_ten page 4 starts"),
        )
        .await
        .expect("min_ten page 4 completes");
        assert_eq!(upstream.take_recorded(), vec!["/min-ten?limit=10&offset=9"]);
        let p4_ids: Vec<i64> = p4_chunks[0]
            .rows
            .iter()
            .map(|r| json_number_as_exact_i64(&prost_struct_to_json_map(r)["id"]).expect("i64"))
            .collect();
        assert_eq!(p4_ids, vec![10, 11, 12]);
        assert!(p4_complete.next_cursor.is_empty());
    }

    // spec: NGC-010, NGC-021, CMP-030, CMP-032
    #[tokio::test]
    async fn t22_describe_max_page_size_reflects_min_across_paginated_operations() {
        let fixture = Arc::new(FixtureService::new());

        // 1. Shop document (`customers` maximum=200, `blobs` maximum=200) with default `max_page_size = 200` -> 199.
        let shop_conn = OpenApiConnector::from_document_bytes(
            &shop_bytes(),
            OpenApiConfig::default(),
            &StaticCredentialSource::new(),
            Arc::clone(&fixture),
        )
        .expect("build shop default");
        let shop_desc = shop_conn
            .describe(DescribeRequest::default(), scope_in(Duration::from_secs(5)))
            .await
            .expect("describe shop default");
        assert_eq!(
            shop_desc
                .description
                .expect("description")
                .limits
                .expect("limits")
                .max_page_size,
            199,
            "shop.openapi.json must advertise 199"
        );

        // 2. Purpose-built document (`unbounded`: None, `min-ten`: 80 -> 79, `tight-cap`: 35 -> 34, `max-one`: unpaginated) -> 34.
        let bounds_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures/openapi/pagination_bounds.openapi.json");
        let bounds_bytes = std::fs::read(bounds_path).expect("read pagination_bounds.openapi.json");
        let bounds_conn = OpenApiConnector::from_document_bytes(
            &bounds_bytes,
            OpenApiConfig::default(),
            &StaticCredentialSource::new(),
            Arc::clone(&fixture),
        )
        .expect("build bounds default");
        let bounds_desc = bounds_conn
            .describe(DescribeRequest::default(), scope_in(Duration::from_secs(5)))
            .await
            .expect("describe bounds");
        assert_eq!(
            bounds_desc
                .description
                .expect("description")
                .limits
                .expect("limits")
                .max_page_size,
            34,
            "min across paginated operations (200, 79, 34) must be 34"
        );

        // 3. Connector with `config.max_page_size = 50` advertises 50 when tighter than `limit_maximum - 1`.
        let capped_conn = OpenApiConnector::from_document_bytes(
            &shop_bytes(),
            OpenApiConfig {
                max_page_size: 50,
                ..OpenApiConfig::default()
            },
            &StaticCredentialSource::new(),
            Arc::clone(&fixture),
        )
        .expect("build shop max_page_size=50");
        let capped_desc = capped_conn
            .describe(DescribeRequest::default(), scope_in(Duration::from_secs(5)))
            .await
            .expect("describe shop max_page_size=50");
        assert_eq!(
            capped_desc
                .description
                .expect("description")
                .limits
                .expect("limits")
                .max_page_size,
            50
        );
    }

    // spec: NGC-021, NGC-022, CMP-030, CMP-032
    #[tokio::test]
    async fn t23_end_to_end_paging_at_advertised_max_page_size_and_small_pages() {
        let fixture = Arc::new(FixtureService::new());
        let conn = OpenApiConnector::from_document_bytes(
            &shop_bytes(),
            OpenApiConfig::default(),
            &StaticCredentialSource::new(),
            Arc::clone(&fixture),
        )
        .expect("build");

        let advertised_max = conn
            .describe(DescribeRequest::default(), scope_in(Duration::from_secs(5)))
            .await
            .expect("describe")
            .description
            .expect("description")
            .limits
            .expect("limits")
            .max_page_size;
        assert_eq!(advertised_max, 199);

        let cases = [
            ("customers", FIXTURE_CUSTOMER_COUNT, advertised_max, 1_u32),
            ("customers", FIXTURE_CUSTOMER_COUNT, 5, 3_u32),
            ("blobs", FIXTURE_BLOB_COUNT, advertised_max, 1_u32),
            ("blobs", FIXTURE_BLOB_COUNT, 5, 8_u32),
        ];

        for (op_name, expected_total, page_limit, expected_pages) in cases {
            fixture.clear_recorded();
            let mut cursor = String::new();
            let mut pages = 0_u32;
            let mut seen_ids = Vec::new();

            loop {
                pages += 1;
                assert!(
                    pages <= 32,
                    "pagination drain did not terminate for {op_name} limit={page_limit}"
                );
                let (chunks, complete) = collect_stream(
                    conn.query(
                        QueryRequest {
                            operation: op_name.to_owned(),
                            page: Some(Page {
                                cursor: cursor.clone(),
                                limit: page_limit,
                                offset: 0,
                            }),
                            ..QueryRequest::default()
                        },
                        scope_in(Duration::from_secs(5)),
                    )
                    .await
                    .unwrap_or_else(|e| panic!("{op_name} limit={page_limit} page {pages}: {e:?}")),
                )
                .await
                .unwrap_or_else(|e| {
                    panic!("{op_name} limit={page_limit} stream page {pages}: {e:?}")
                });

                assert_eq!(complete.upstream_calls, 1);
                assert!(!complete.truncated);
                let mut page_row_count = 0_usize;
                for c in &chunks {
                    for r in &c.rows {
                        let m = prost_struct_to_json_map(r);
                        seen_ids.push(json_number_as_exact_i64(&m["id"]).expect("i64 id"));
                        page_row_count += 1;
                    }
                }
                assert!(
                    page_row_count <= page_limit as usize,
                    "{op_name} limit={page_limit} returned {page_row_count} rows"
                );

                if complete.next_cursor.is_empty() {
                    break;
                }
                assert_eq!(
                    page_row_count, page_limit as usize,
                    "non-final page {pages} for {op_name} must be full"
                );
                cursor = complete.next_cursor;
            }

            let expected_ids: Vec<i64> = (1..=expected_total as i64).collect();
            assert_eq!(
                seen_ids, expected_ids,
                "every row must be returned once for {op_name} limit={page_limit}"
            );
            assert_eq!(
                pages, expected_pages,
                "page count mismatch for {op_name} limit={page_limit}"
            );
            assert_eq!(
                fixture.request_count(),
                expected_pages,
                "upstream call count must equal page count for {op_name} limit={page_limit}"
            );
        }
    }

    // spec: NGC-027
    #[tokio::test]
    async fn foreach_exceeding_max_response_bytes_sets_complete_truncated() {
        let fixture = Arc::new(FixtureService::new());
        let conn = OpenApiConnector::from_document_bytes(
            &shop_bytes(),
            OpenApiConfig {
                max_response_bytes: 120,
                ..OpenApiConfig::default()
            },
            &StaticCredentialSource::new(),
            Arc::clone(&fixture),
        )
        .expect("build");

        let sets = vec![
            VariableSet {
                index: 0,
                values: Some(json_struct(&json!({ "id": 1 }))),
            },
            VariableSet {
                index: 1,
                values: Some(json_struct(&json!({ "id": 2 }))),
            },
            VariableSet {
                index: 2,
                values: Some(json_struct(&json!({ "id": 3 }))),
            },
        ];
        let (chunks, complete) = collect_stream(
            conn.query(
                QueryRequest {
                    operation: "customer".to_owned(),
                    foreach: sets,
                    ..QueryRequest::default()
                },
                scope_in(Duration::from_secs(5)),
            )
            .await
            .expect("foreach starts"),
        )
        .await
        .expect("foreach completes");
        assert!(
            complete.truncated,
            "foreach exceeding max_response_bytes must emit Complete.truncated = true"
        );
        let kept_rows: usize = chunks.iter().map(|c| c.rows.len()).sum();
        assert!(kept_rows < 3, "expected fewer than 3 rows, got {kept_rows}");
    }

    // spec: INV-09
    #[tokio::test]
    async fn mutate_idempotency_cache_is_isolated_per_tenant() {
        #[derive(Default)]
        struct MutateUpstream {
            calls: AtomicU64,
        }

        impl Upstream for Arc<MutateUpstream> {
            async fn send(&self, _req: UpstreamRequest) -> Result<UpstreamResponse, UpstreamError> {
                Err(UpstreamError::Transport)
            }

            async fn send_with_method(
                &self,
                _method: &str,
                _req: UpstreamRequest,
                body: Option<Vec<u8>>,
            ) -> Result<UpstreamResponse, UpstreamError> {
                let seq = self.calls.fetch_add(1, Ordering::AcqRel) + 1;
                let req_json: Value = body
                    .as_deref()
                    .and_then(|b| serde_json::from_slice(b).ok())
                    .unwrap_or_else(|| json!({}));
                let sku = req_json.get("sku").and_then(Value::as_str).unwrap_or("");
                let mut headers = HeaderMap::new();
                headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
                let resp_bytes = serde_json::to_vec(&json!({
                    "id": format!("order-{seq}"),
                    "sku": sku,
                }))
                .expect("serialize response");
                Ok(UpstreamResponse {
                    status: StatusCode::OK,
                    headers,
                    body: resp_bytes,
                })
            }
        }

        let doc = serde_json::to_vec(&json!({
            "openapi": "3.1.0",
            "info": { "title": "OrdersApi", "version": "1.0.0" },
            "paths": {
                "/orders": {
                    "post": {
                        "operationId": "createOrder",
                        "requestBody": {
                            "required": true,
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "required": ["sku"],
                                        "properties": {
                                            "sku": { "type": "string" }
                                        }
                                    }
                                }
                            }
                        },
                        "responses": {
                            "200": {
                                "description": "created",
                                "content": {
                                    "application/json": {
                                        "schema": {
                                            "type": "object",
                                            "properties": {
                                                "id": { "type": "string" },
                                                "sku": { "type": "string" }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }))
        .expect("serialize openapi doc");

        let upstream = Arc::new(MutateUpstream::default());
        let conn = OpenApiConnector::from_document_bytes(
            &doc,
            OpenApiConfig {
                enable_mutations: true,
                ..OpenApiConfig::default()
            },
            &StaticCredentialSource::new(),
            Arc::clone(&upstream),
        )
        .expect("build connector");

        let scope_for = |tenant: &str| {
            let mut s = CallScope::for_test(Instant::now() + Duration::from_secs(5));
            s.tenant_id = tenant.to_owned();
            s.request_id = format!("req-{tenant}");
            s
        };
        let mutate_req = |sku: &str, idem_key: &str| MutateRequest {
            operation: "createOrder".to_owned(),
            arguments: Some(json_struct(&json!({ "input": { "sku": sku } }))),
            ctx: Some(gap_proto::ngc::v1::CallContext {
                idempotency_key: idem_key.to_owned(),
                ..gap_proto::ngc::v1::CallContext::default()
            }),
            dry_run: false,
            ..MutateRequest::default()
        };

        // 1. tenant-a executes createOrder with idempotency_key="shared-idem-key".
        let resp_a1 = conn
            .mutate(
                mutate_req("SKU-1", "shared-idem-key"),
                scope_for("tenant-a"),
            )
            .await
            .expect("tenant-a first call");
        assert!(!resp_a1.was_replayed);
        assert_eq!(resp_a1.compensation_token, "order-1");
        assert_eq!(upstream.calls.load(Ordering::Acquire), 1);

        // 2. Same tenant-a replay with matching args must hit cache and not call upstream.
        let resp_a2 = conn
            .mutate(
                mutate_req("SKU-1", "shared-idem-key"),
                scope_for("tenant-a"),
            )
            .await
            .expect("tenant-a replay");
        assert!(resp_a2.was_replayed);
        assert_eq!(resp_a2.compensation_token, "order-1");
        assert_eq!(upstream.calls.load(Ordering::Acquire), 1);

        // 3. tenant-b with identical idempotency_key and matching args must execute upstream independently.
        let resp_b = conn
            .mutate(
                mutate_req("SKU-1", "shared-idem-key"),
                scope_for("tenant-b"),
            )
            .await
            .expect("tenant-b matching args must execute independently");
        assert!(!resp_b.was_replayed);
        assert_eq!(resp_b.compensation_token, "order-2");
        assert_eq!(upstream.calls.load(Ordering::Acquire), 2);

        // 4. tenant-c with identical idempotency_key and differing args must execute upstream independently (no cross-tenant Conflict).
        let resp_c = conn
            .mutate(
                mutate_req("SKU-2", "shared-idem-key"),
                scope_for("tenant-c"),
            )
            .await
            .expect("tenant-c differing args must not collide with tenant-a");
        assert!(!resp_c.was_replayed);
        assert_eq!(resp_c.compensation_token, "order-3");
        assert_eq!(upstream.calls.load(Ordering::Acquire), 3);

        // 5. Same-tenant argument mismatch still rejects with Conflict.
        let err_a_diff = conn
            .mutate(
                mutate_req("SKU-DIFF", "shared-idem-key"),
                scope_for("tenant-a"),
            )
            .await
            .expect_err("same-tenant different args must fail");
        assert_eq!(err_a_diff.code, NgcErrorCode::Conflict);
        assert_eq!(upstream.calls.load(Ordering::Acquire), 3);
    }

    // spec: INV-10, NGC-030
    #[tokio::test]
    async fn mutate_idempotency_cache_evicts_oldest_entries_above_capacity() {
        #[derive(Default)]
        struct CountingMutateUpstream {
            calls: AtomicU64,
        }

        impl Upstream for Arc<CountingMutateUpstream> {
            async fn send(&self, _req: UpstreamRequest) -> Result<UpstreamResponse, UpstreamError> {
                Err(UpstreamError::Transport)
            }

            async fn send_with_method(
                &self,
                _method: &str,
                _req: UpstreamRequest,
                _body: Option<Vec<u8>>,
            ) -> Result<UpstreamResponse, UpstreamError> {
                let seq = self.calls.fetch_add(1, Ordering::AcqRel) + 1;
                let mut headers = HeaderMap::new();
                headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
                let resp_bytes =
                    serde_json::to_vec(&json!({ "id": format!("item-{seq}") })).expect("json");
                Ok(UpstreamResponse {
                    status: StatusCode::OK,
                    headers,
                    body: resp_bytes,
                })
            }
        }

        let doc = serde_json::to_vec(&json!({
            "openapi": "3.1.0",
            "info": { "title": "OrdersApi", "version": "1.0.0" },
            "paths": {
                "/orders": {
                    "post": {
                        "operationId": "createOrder",
                        "requestBody": {
                            "required": true,
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "required": ["sku"],
                                        "properties": { "sku": { "type": "string" } }
                                    }
                                }
                            }
                        },
                        "responses": {
                            "200": {
                                "description": "ok",
                                "content": {
                                    "application/json": {
                                        "schema": {
                                            "type": "object",
                                            "properties": { "id": { "type": "string" } }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }))
        .expect("serialize openapi doc");

        let upstream = Arc::new(CountingMutateUpstream::default());
        let conn = OpenApiConnector::from_document_bytes(
            &doc,
            OpenApiConfig {
                enable_mutations: true,
                ..OpenApiConfig::default()
            },
            &StaticCredentialSource::new(),
            Arc::clone(&upstream),
        )
        .expect("build connector");

        let deadline = Instant::now() + Duration::from_secs(30);
        let total = 4_100_usize;
        for i in 0..total {
            let mut scope = CallScope::for_test(deadline);
            scope.tenant_id = "tenant-a".to_owned();
            let req = MutateRequest {
                operation: "createOrder".to_owned(),
                arguments: Some(json_struct(
                    &json!({ "input": { "sku": format!("sku-{i}") } }),
                )),
                ctx: Some(gap_proto::ngc::v1::CallContext {
                    idempotency_key: format!("k-{i}"),
                    ..gap_proto::ngc::v1::CallContext::default()
                }),
                dry_run: false,
                ..MutateRequest::default()
            };
            let resp = conn.mutate(req, scope).await.expect("mutate");
            assert!(!resp.was_replayed);
        }
        assert_eq!(upstream.calls.load(Ordering::Acquire), total as u64);

        // Most recent key `k-4099` must still be cached and replay without an upstream call.
        let mut replay_scope = CallScope::for_test(deadline);
        replay_scope.tenant_id = "tenant-a".to_owned();
        let replay_recent = conn
            .mutate(
                MutateRequest {
                    operation: "createOrder".to_owned(),
                    arguments: Some(json_struct(&json!({ "input": { "sku": "sku-4099" } }))),
                    ctx: Some(gap_proto::ngc::v1::CallContext {
                        idempotency_key: "k-4099".to_owned(),
                        ..gap_proto::ngc::v1::CallContext::default()
                    }),
                    dry_run: false,
                    ..MutateRequest::default()
                },
                replay_scope,
            )
            .await
            .expect("recent replay");
        assert!(replay_recent.was_replayed);
        assert_eq!(upstream.calls.load(Ordering::Acquire), total as u64);

        // Oldest key `k-0` MUST have been evicted above capacity (`4096`), so re-issuing executes upstream.
        let mut evicted_scope = CallScope::for_test(deadline);
        evicted_scope.tenant_id = "tenant-a".to_owned();
        let re_exec_oldest = conn
            .mutate(
                MutateRequest {
                    operation: "createOrder".to_owned(),
                    arguments: Some(json_struct(&json!({ "input": { "sku": "sku-0" } }))),
                    ctx: Some(gap_proto::ngc::v1::CallContext {
                        idempotency_key: "k-0".to_owned(),
                        ..gap_proto::ngc::v1::CallContext::default()
                    }),
                    dry_run: false,
                    ..MutateRequest::default()
                },
                evicted_scope,
            )
            .await
            .expect("evicted oldest re-executes");
        assert!(
            !re_exec_oldest.was_replayed,
            "k-0 must have been evicted above 4096 capacity"
        );
        assert_eq!(upstream.calls.load(Ordering::Acquire), (total + 1) as u64);
    }

    // spec: INV-10, NGC-030
    #[test]
    fn idempotency_cache_evicts_expired_ttl_entries_and_respects_capacity() {
        let mut cache = IdempotencyCache::with_limits(2, Duration::from_secs(60));
        let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000);
        let mk_resp = |tok: &str| MutateResponse {
            result: None,
            outcome: MutationOutcome::OutcomeApplied as i32,
            was_replayed: false,
            compensation_token: tok.to_owned(),
            error: None,
            dry_run_report: None,
        };

        let k1 = ("t1".to_owned(), "op".to_owned(), "k1".to_owned());
        let k2 = ("t1".to_owned(), "op".to_owned(), "k2".to_owned());
        let k3 = ("t1".to_owned(), "op".to_owned(), "k3".to_owned());

        cache.insert(k1.clone(), "{\"a\":1}".to_owned(), mk_resp("r1"), t0);
        cache.insert(
            k2.clone(),
            "{\"a\":2}".to_owned(),
            mk_resp("r2"),
            t0 + Duration::from_secs(30),
        );
        // Before TTL expiry, k1 hits and mismatched args fail.
        let hit = cache
            .lookup(&k1, "{\"a\":1}", t0 + Duration::from_secs(59))
            .expect("lookup")
            .expect("k1 cached");
        assert!(hit.was_replayed);
        assert_eq!(hit.compensation_token, "r1");
        let conflict = cache
            .lookup(&k1, "{\"a\":999}", t0 + Duration::from_secs(59))
            .expect_err("arg mismatch must reject");
        assert_eq!(conflict.code, NgcErrorCode::Conflict);

        // At TTL expiry (t0 + 60s), k1 is evicted while k2 (inserted at t0+30s) remains valid.
        assert!(
            cache
                .lookup(&k1, "{\"a\":1}", t0 + Duration::from_secs(60))
                .expect("lookup")
                .is_none()
        );
        let hit_k2 = cache
            .lookup(&k2, "{\"a\":2}", t0 + Duration::from_secs(60))
            .expect("lookup")
            .expect("k2 still valid");
        assert!(hit_k2.was_replayed);

        // Inserting k3 + k1 beyond max_entries=2 evicts oldest k2.
        cache.insert(
            k3.clone(),
            "{\"a\":3}".to_owned(),
            mk_resp("r3"),
            t0 + Duration::from_secs(61),
        );
        cache.insert(
            k1.clone(),
            "{\"a\":1}".to_owned(),
            mk_resp("r1b"),
            t0 + Duration::from_secs(62),
        );
        assert!(
            cache
                .lookup(&k2, "{\"a\":2}", t0 + Duration::from_secs(62))
                .expect("lookup")
                .is_none()
        );
        assert!(
            cache
                .lookup(&k3, "{\"a\":3}", t0 + Duration::from_secs(62))
                .expect("lookup")
                .is_some()
        );
        assert!(
            cache
                .lookup(&k1, "{\"a\":1}", t0 + Duration::from_secs(62))
                .expect("lookup")
                .is_some()
        );
    }

    // spec: NGC-063, NGC-030, CMP-033
    #[tokio::test]
    async fn mutate_idempotency_conflict_returns_conflict_and_canonicalizes_signed_zero() {
        #[derive(Default)]
        struct CountingMutateUpstream {
            calls: AtomicU64,
        }

        impl Upstream for Arc<CountingMutateUpstream> {
            async fn send(&self, _req: UpstreamRequest) -> Result<UpstreamResponse, UpstreamError> {
                Err(UpstreamError::Transport)
            }

            async fn send_with_method(
                &self,
                _method: &str,
                _req: UpstreamRequest,
                _body: Option<Vec<u8>>,
            ) -> Result<UpstreamResponse, UpstreamError> {
                let seq = self.calls.fetch_add(1, Ordering::AcqRel) + 1;
                let mut headers = HeaderMap::new();
                headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
                let resp_bytes =
                    serde_json::to_vec(&json!({ "id": format!("item-{seq}"), "ok": true }))
                        .expect("json");
                Ok(UpstreamResponse {
                    status: StatusCode::OK,
                    headers,
                    body: resp_bytes,
                })
            }
        }

        let doc = serde_json::to_vec(&json!({
            "openapi": "3.1.0",
            "info": { "title": "ItemsApi", "version": "1.0.0" },
            "paths": {
                "/items": {
                    "post": {
                        "operationId": "createItem",
                        "requestBody": {
                            "required": true,
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "required": ["name"],
                                        "properties": {
                                            "name": { "type": "string" },
                                            "price": { "type": ["number", "null"] }
                                        }
                                    }
                                }
                            }
                        },
                        "responses": {
                            "200": {
                                "description": "ok",
                                "content": {
                                    "application/json": {
                                        "schema": {
                                            "type": "object",
                                            "properties": {
                                                "id": { "type": "string" },
                                                "ok": { "type": "boolean" }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }))
        .expect("serialize openapi doc");

        let upstream = Arc::new(CountingMutateUpstream::default());
        let conn = OpenApiConnector::from_document_bytes(
            &doc,
            OpenApiConfig {
                enable_mutations: true,
                ..OpenApiConfig::default()
            },
            &StaticCredentialSource::new(),
            Arc::clone(&upstream),
        )
        .expect("build connector");

        let mk_item_struct = |name: &str, price: f64| {
            let mut input_fields = BTreeMap::new();
            input_fields.insert(
                "name".to_owned(),
                prost_types::Value {
                    kind: Some(prost_types::value::Kind::StringValue(name.to_owned())),
                },
            );
            input_fields.insert(
                "price".to_owned(),
                prost_types::Value {
                    kind: Some(prost_types::value::Kind::NumberValue(price)),
                },
            );
            let mut root = BTreeMap::new();
            root.insert(
                "input".to_owned(),
                prost_types::Value {
                    kind: Some(prost_types::value::Kind::StructValue(prost_types::Struct {
                        fields: input_fields,
                    })),
                },
            );
            prost_types::Struct { fields: root }
        };

        let mut scope = CallScope::for_test(Instant::now() + Duration::from_secs(10));
        scope.tenant_id = "tenant-a".to_owned();

        // 1. Initial call with +0.0
        let r1 = conn
            .mutate(
                MutateRequest {
                    operation: "createItem".to_owned(),
                    arguments: Some(mk_item_struct("alpha", 0.0)),
                    ctx: Some(gap_proto::ngc::v1::CallContext {
                        idempotency_key: "k-oa-1".to_owned(),
                        ..gap_proto::ngc::v1::CallContext::default()
                    }),
                    ..MutateRequest::default()
                },
                scope.clone(),
            )
            .await
            .expect("initial mutate");
        assert!(!r1.was_replayed);
        assert_eq!(upstream.calls.load(Ordering::Acquire), 1);

        // 2. Replay with -0.0 must canonicalize identically to +0.0 and replay without upstream call.
        let r2 = conn
            .mutate(
                MutateRequest {
                    operation: "createItem".to_owned(),
                    arguments: Some(mk_item_struct("alpha", -0.0)),
                    ctx: Some(gap_proto::ngc::v1::CallContext {
                        idempotency_key: "k-oa-1".to_owned(),
                        ..gap_proto::ngc::v1::CallContext::default()
                    }),
                    ..MutateRequest::default()
                },
                scope.clone(),
            )
            .await
            .expect("-0.0 must canonicalize to +0.0 and replay");
        assert!(r2.was_replayed);
        assert_eq!(r2.compensation_token, "item-1");
        assert_eq!(upstream.calls.load(Ordering::Acquire), 1);

        // 3. Reusing the same idempotency_key with different args must fail with Conflict (GAP_IDEMPOTENCY_CONFLICT).
        let err = conn
            .mutate(
                MutateRequest {
                    operation: "createItem".to_owned(),
                    arguments: Some(mk_item_struct("beta", 0.0)),
                    ctx: Some(gap_proto::ngc::v1::CallContext {
                        idempotency_key: "k-oa-1".to_owned(),
                        ..gap_proto::ngc::v1::CallContext::default()
                    }),
                    ..MutateRequest::default()
                },
                scope,
            )
            .await
            .expect_err("different args must return Conflict");
        assert_eq!(err.code, NgcErrorCode::Conflict);
        assert_eq!(upstream.calls.load(Ordering::Acquire), 1);
    }

    // spec: NGC-060
    #[tokio::test]
    async fn openapi_rejects_non_finite_floats_with_invalid_argument_without_upstream_call() {
        #[derive(Default)]
        struct ZeroCallUpstream {
            calls: AtomicU64,
        }

        impl Upstream for Arc<ZeroCallUpstream> {
            async fn send(&self, _req: UpstreamRequest) -> Result<UpstreamResponse, UpstreamError> {
                self.calls.fetch_add(1, Ordering::AcqRel);
                let mut headers = HeaderMap::new();
                headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
                Ok(UpstreamResponse {
                    status: StatusCode::OK,
                    headers,
                    body: serde_json::to_vec(&json!([{"id": "1"}])).expect("json"),
                })
            }

            async fn send_with_method(
                &self,
                _method: &str,
                _req: UpstreamRequest,
                _body: Option<Vec<u8>>,
            ) -> Result<UpstreamResponse, UpstreamError> {
                self.calls.fetch_add(1, Ordering::AcqRel);
                let mut headers = HeaderMap::new();
                headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
                Ok(UpstreamResponse {
                    status: StatusCode::OK,
                    headers,
                    body: serde_json::to_vec(&json!({"id": "1"})).expect("json"),
                })
            }
        }

        let doc = serde_json::to_vec(&json!({
            "openapi": "3.1.0",
            "info": { "title": "FloatGuardApi", "version": "1.0.0" },
            "paths": {
                "/search": {
                    "get": {
                        "operationId": "searchItems",
                        "parameters": [
                            { "name": "q", "in": "query", "required": true, "schema": { "type": "string" } },
                            { "name": "minPrice", "in": "query", "required": false, "schema": { "type": ["number", "null"] } }
                        ],
                        "responses": {
                            "200": {
                                "description": "ok",
                                "content": { "application/json": { "schema": { "type": "array", "items": { "type": "object" } } } }
                            }
                        }
                    }
                },
                "/items": {
                    "post": {
                        "operationId": "createItem",
                        "requestBody": {
                            "required": true,
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "required": ["name"],
                                        "properties": {
                                            "name": { "type": "string" },
                                            "price": { "type": ["number", "null"] }
                                        }
                                    }
                                }
                            }
                        },
                        "responses": {
                            "200": {
                                "description": "ok",
                                "content": { "application/json": { "schema": { "type": "object" } } }
                            }
                        }
                    }
                }
            }
        }))
        .expect("serialize doc");

        let upstream = Arc::new(ZeroCallUpstream::default());
        let conn = OpenApiConnector::from_document_bytes(
            &doc,
            OpenApiConfig {
                enable_mutations: true,
                ..OpenApiConfig::default()
            },
            &StaticCredentialSource::new(),
            Arc::clone(&upstream),
        )
        .expect("build connector");

        let scope = CallScope::for_test(Instant::now() + Duration::from_secs(10));

        // 1. Mutate with NaN in nullable price must reject InvalidArgument with 0 upstream calls.
        let mut input_fields = BTreeMap::new();
        input_fields.insert(
            "name".to_owned(),
            prost_types::Value {
                kind: Some(prost_types::value::Kind::StringValue("nan-item".to_owned())),
            },
        );
        input_fields.insert(
            "price".to_owned(),
            prost_types::Value {
                kind: Some(prost_types::value::Kind::NumberValue(f64::NAN)),
            },
        );
        let mut root_fields = BTreeMap::new();
        root_fields.insert(
            "input".to_owned(),
            prost_types::Value {
                kind: Some(prost_types::value::Kind::StructValue(prost_types::Struct {
                    fields: input_fields,
                })),
            },
        );
        let mut_err = conn
            .mutate(
                MutateRequest {
                    operation: "createItem".to_owned(),
                    arguments: Some(prost_types::Struct {
                        fields: root_fields,
                    }),
                    ..MutateRequest::default()
                },
                scope.clone(),
            )
            .await
            .expect_err("NaN in mutate must fail InvalidArgument");
        assert_eq!(mut_err.code, NgcErrorCode::InvalidArgument);

        // 2. Solo query with +Infinity in nullable minPrice must reject InvalidArgument.
        let mut q_fields = BTreeMap::new();
        q_fields.insert(
            "q".to_owned(),
            prost_types::Value {
                kind: Some(prost_types::value::Kind::StringValue("book".to_owned())),
            },
        );
        q_fields.insert(
            "minPrice".to_owned(),
            prost_types::Value {
                kind: Some(prost_types::value::Kind::NumberValue(f64::INFINITY)),
            },
        );
        let q_err = conn
            .query(
                QueryRequest {
                    operation: "searchItems".to_owned(),
                    arguments: Some(prost_types::Struct { fields: q_fields }),
                    ..QueryRequest::default()
                },
                scope.clone(),
            )
            .await
            .err()
            .expect("+Infinity in solo query must fail InvalidArgument");
        assert_eq!(q_err.code, NgcErrorCode::InvalidArgument);

        // 3. Foreach query with -Infinity in VariableSet must emit InvalidArgument chunk error without calling upstream.
        let mut fv_fields = BTreeMap::new();
        fv_fields.insert(
            "q".to_owned(),
            prost_types::Value {
                kind: Some(prost_types::value::Kind::StringValue("book".to_owned())),
            },
        );
        fv_fields.insert(
            "minPrice".to_owned(),
            prost_types::Value {
                kind: Some(prost_types::value::Kind::NumberValue(f64::NEG_INFINITY)),
            },
        );
        let mut stream = conn
            .query(
                QueryRequest {
                    operation: "searchItems".to_owned(),
                    foreach: vec![gap_proto::ngc::v1::VariableSet {
                        index: 0,
                        values: Some(prost_types::Struct { fields: fv_fields }),
                    }],
                    ..QueryRequest::default()
                },
                scope,
            )
            .await
            .expect("foreach stream opens");
        let mut saw_invalid_arg = false;
        while let Some(item) = stream.next().await {
            if let Ok(QueryResponse {
                chunk: Some(gap_proto::ngc::v1::query_response::Chunk::Rows(chunk)),
            }) = item
                && let Some(err) = chunk.error
            {
                assert_eq!(err.code, i32::from(NgcErrorCode::InvalidArgument));
                saw_invalid_arg = true;
            }
        }
        assert!(
            saw_invalid_arg,
            "foreach index 0 must fail with InvalidArgument"
        );
        assert_eq!(upstream.calls.load(Ordering::Acquire), 0);
    }

    // spec: NGC-020, NGC-027, CMP-032
    #[tokio::test]
    async fn native_foreach_multi_row_per_key_avoids_limit_key_count_truncation_and_flags_cap() {
        struct MultiRowOrdersUpstream;

        impl Upstream for MultiRowOrdersUpstream {
            async fn send(&self, req: UpstreamRequest) -> Result<UpstreamResponse, UpstreamError> {
                let query_opt = req.path_and_query.split_once('?').map(|(_, q)| q);
                let mut wanted_customers: Vec<String> = Vec::new();
                let mut limit_val: usize = 100;
                let mut offset_val: usize = 0;
                if let Some(q) = query_opt {
                    for pair in q.split('&').filter(|s| !s.is_empty()) {
                        if let Some((k, v)) = pair.split_once('=') {
                            if k == "customer_ids" {
                                for part in v.split(',').filter(|s| !s.is_empty()) {
                                    wanted_customers.push(part.to_owned());
                                }
                            } else if k == "limit"
                                && let Ok(lim) = v.parse::<usize>()
                            {
                                limit_val = lim;
                            } else if k == "offset"
                                && let Ok(off) = v.parse::<usize>()
                            {
                                offset_val = off;
                            }
                        }
                    }
                }

                let mut all_rows = Vec::new();
                for cid in wanted_customers {
                    all_rows.push(json!({ "order_id": format!("{cid}-1"), "customer_id": cid }));
                    all_rows.push(json!({ "order_id": format!("{cid}-2"), "customer_id": cid }));
                }
                let sliced: Vec<Value> = all_rows
                    .into_iter()
                    .skip(offset_val)
                    .take(limit_val)
                    .collect();

                let mut headers = HeaderMap::new();
                headers.insert(
                    axum::http::header::CONTENT_TYPE,
                    axum::http::HeaderValue::from_static("application/json"),
                );
                Ok(UpstreamResponse {
                    status: StatusCode::OK,
                    headers,
                    body: serde_json::to_vec(&sliced).expect("json"),
                })
            }
        }

        let make_doc = |limit_max: Option<u32>, with_offset: bool| {
            let mut limit_schema = json!({ "type": "integer", "minimum": 1 });
            if let Some(max) = limit_max {
                limit_schema["maximum"] = json!(max);
            }
            let mut params = vec![
                json!({
                    "name": "customer_ids",
                    "in": "query",
                    "required": false,
                    "style": "form",
                    "explode": false,
                    "schema": { "type": "array", "items": { "type": "string" } }
                }),
                json!({
                    "name": "limit",
                    "in": "query",
                    "required": false,
                    "schema": limit_schema
                }),
            ];
            if with_offset {
                params.push(json!({
                    "name": "offset",
                    "in": "query",
                    "required": false,
                    "schema": { "type": "integer", "minimum": 0 }
                }));
            }
            serde_json::to_vec(&json!({
                "openapi": "3.1.0",
                "info": { "title": "MultiRowOrders", "version": "1.0.0" },
                "paths": {
                    "/orders": {
                        "get": {
                            "operationId": "orders",
                            "parameters": params,
                            "responses": {
                                "200": {
                                    "description": "ok",
                                    "content": {
                                        "application/json": {
                                            "schema": { "type": "array", "items": { "type": "object" } }
                                        }
                                    }
                                }
                            }
                        }
                    },
                    "/orders_by_customer/{customer_id}": {
                        "get": {
                            "operationId": "ordersByCustomer",
                            "x-gap-in-param": {
                                "path": "/orders",
                                "param": "customer_ids",
                                "key_field": "customer_id",
                                "max_batch_size": 10
                            },
                            "parameters": [
                                {
                                    "name": "customer_id",
                                    "in": "path",
                                    "required": true,
                                    "schema": { "type": "string" }
                                }
                            ],
                            "responses": {
                                "200": {
                                    "description": "ok",
                                    "content": {
                                        "application/json": {
                                            "schema": { "type": "array", "items": { "type": "object" } }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }))
            .expect("serialize doc")
        };

        let make_sets = || {
            vec![
                VariableSet {
                    index: 0,
                    values: Some(json_struct(&json!({ "customer_id": "c1" }))),
                },
                VariableSet {
                    index: 1,
                    values: Some(json_struct(&json!({ "customer_id": "c2" }))),
                },
            ]
        };

        // 1. No `limit.maximum`, no `offset`: must NOT inject `limit=key_count` (2), so all 4 rows arrive.
        let conn_unbounded = OpenApiConnector::from_document_bytes(
            &make_doc(None, false),
            OpenApiConfig::default(),
            &StaticCredentialSource::new(),
            MultiRowOrdersUpstream,
        )
        .expect("build unbounded");
        let (chunks1, complete1) = collect_stream(
            conn_unbounded
                .query(
                    QueryRequest {
                        operation: "ordersByCustomer".to_owned(),
                        foreach: make_sets(),
                        ..QueryRequest::default()
                    },
                    scope_in(Duration::from_secs(5)),
                )
                .await
                .expect("start unbounded"),
        )
        .await
        .expect("finish unbounded");
        let by_idx1: BTreeMap<u32, _> = chunks1.iter().map(|c| (c.foreach_index, c)).collect();
        assert_eq!(by_idx1[&0].rows.len(), 2);
        assert_eq!(by_idx1[&1].rows.len(), 2);
        assert_eq!(complete1.rows_total, 4);
        assert!(!complete1.truncated);

        // 2. Tight `limit.maximum = 2` and NO `offset`: upstream truncates at 2 rows; must flag `truncated = true`.
        let conn_capped_no_offset = OpenApiConnector::from_document_bytes(
            &make_doc(Some(2), false),
            OpenApiConfig::default(),
            &StaticCredentialSource::new(),
            MultiRowOrdersUpstream,
        )
        .expect("build capped no-offset");
        let (_chunks2, complete2) = collect_stream(
            conn_capped_no_offset
                .query(
                    QueryRequest {
                        operation: "ordersByCustomer".to_owned(),
                        foreach: make_sets(),
                        ..QueryRequest::default()
                    },
                    scope_in(Duration::from_secs(5)),
                )
                .await
                .expect("start capped no-offset"),
        )
        .await
        .expect("finish capped no-offset");
        assert!(
            complete2.truncated,
            "hit upstream limit cap without offset pagination must set Complete.truncated = true"
        );

        // 3. Tight `limit.maximum = 2` WITH `offset`: paginates across pages and returns all 4 rows untruncated.
        let conn_capped_with_offset = OpenApiConnector::from_document_bytes(
            &make_doc(Some(2), true),
            OpenApiConfig::default(),
            &StaticCredentialSource::new(),
            MultiRowOrdersUpstream,
        )
        .expect("build capped with-offset");
        let (chunks3, complete3) = collect_stream(
            conn_capped_with_offset
                .query(
                    QueryRequest {
                        operation: "ordersByCustomer".to_owned(),
                        foreach: make_sets(),
                        ..QueryRequest::default()
                    },
                    scope_in(Duration::from_secs(5)),
                )
                .await
                .expect("start capped with-offset"),
        )
        .await
        .expect("finish capped with-offset");
        let by_idx3: BTreeMap<u32, _> = chunks3.iter().map(|c| (c.foreach_index, c)).collect();
        assert_eq!(by_idx3[&0].rows.len(), 2);
        assert_eq!(by_idx3[&1].rows.len(), 2);
        assert_eq!(complete3.rows_total, 4);
        assert!(!complete3.truncated);
    }

    // spec: NGC-020, NGC-027, CMP-032
    #[tokio::test]
    async fn native_foreach_asymmetric_multi_row_with_limit_eq_key_count_paginates_offset_and_flags_truncation()
     {
        struct AsymmetricMultiRowUpstream {
            c2_rows: usize,
        }

        impl Upstream for AsymmetricMultiRowUpstream {
            async fn send(&self, req: UpstreamRequest) -> Result<UpstreamResponse, UpstreamError> {
                let query_opt = req.path_and_query.split_once('?').map(|(_, q)| q);
                let mut wanted_customers: Vec<String> = Vec::new();
                let mut limit_val: usize = 100;
                let mut offset_val: usize = 0;
                if let Some(q) = query_opt {
                    for pair in q.split('&').filter(|s| !s.is_empty()) {
                        if let Some((k, v)) = pair.split_once('=') {
                            if k == "customer_ids" {
                                for part in v.split(',').filter(|s| !s.is_empty()) {
                                    wanted_customers.push(part.to_owned());
                                }
                            } else if k == "limit"
                                && let Ok(lim) = v.parse::<usize>()
                            {
                                limit_val = lim;
                            } else if k == "offset"
                                && let Ok(off) = v.parse::<usize>()
                            {
                                offset_val = off;
                            }
                        }
                    }
                }

                // Build asymmetric rows: `c1` has 1 row, `c2` has `self.c2_rows` rows.
                // Page 1 (`offset=0, limit=2`) returns `[c1-1, c2-1]` (1 row per key!).
                let mut all_rows = Vec::new();
                for cid in &wanted_customers {
                    if cid == "c1" {
                        all_rows.push(json!({ "order_id": "c1-1", "customer_id": "c1" }));
                    }
                }
                for cid in &wanted_customers {
                    if cid == "c2" && self.c2_rows >= 1 {
                        all_rows.push(json!({ "order_id": "c2-1", "customer_id": "c2" }));
                    }
                }
                for cid in &wanted_customers {
                    if cid == "c2" {
                        for idx in 2..=self.c2_rows {
                            all_rows.push(
                                json!({ "order_id": format!("c2-{idx}"), "customer_id": "c2" }),
                            );
                        }
                    }
                }

                let sliced: Vec<Value> = all_rows
                    .into_iter()
                    .skip(offset_val)
                    .take(limit_val)
                    .collect();

                let mut headers = HeaderMap::new();
                headers.insert(
                    axum::http::header::CONTENT_TYPE,
                    axum::http::HeaderValue::from_static("application/json"),
                );
                Ok(UpstreamResponse {
                    status: StatusCode::OK,
                    headers,
                    body: serde_json::to_vec(&sliced).expect("json"),
                })
            }
        }

        let make_doc = |with_offset: bool| {
            let mut params = vec![
                json!({
                    "name": "customer_ids",
                    "in": "query",
                    "required": false,
                    "style": "form",
                    "explode": false,
                    "schema": { "type": "array", "items": { "type": "string" } }
                }),
                json!({
                    "name": "limit",
                    "in": "query",
                    "required": false,
                    "schema": { "type": "integer", "minimum": 1, "maximum": 2 }
                }),
            ];
            if with_offset {
                params.push(json!({
                    "name": "offset",
                    "in": "query",
                    "required": false,
                    "schema": { "type": "integer", "minimum": 0 }
                }));
            }
            serde_json::to_vec(&json!({
                "openapi": "3.1.0",
                "info": { "title": "AsymmetricMultiRowOrders", "version": "1.0.0" },
                "paths": {
                    "/orders": {
                        "get": {
                            "operationId": "orders",
                            "parameters": params,
                            "responses": {
                                "200": {
                                    "description": "ok",
                                    "content": {
                                        "application/json": {
                                            "schema": { "type": "array", "items": { "type": "object" } }
                                        }
                                    }
                                }
                            }
                        }
                    },
                    "/orders_by_customer/{customer_id}": {
                        "get": {
                            "operationId": "ordersByCustomer",
                            "x-gap-in-param": {
                                "path": "/orders",
                                "param": "customer_ids",
                                "key_field": "customer_id",
                                "max_batch_size": 10
                            },
                            "parameters": [
                                {
                                    "name": "customer_id",
                                    "in": "path",
                                    "required": true,
                                    "schema": { "type": "string" }
                                }
                            ],
                            "responses": {
                                "200": {
                                    "description": "ok",
                                    "content": {
                                        "application/json": {
                                            "schema": { "type": "array", "items": { "type": "object" } }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }))
            .expect("serialize doc")
        };

        let make_sets = || {
            vec![
                VariableSet {
                    index: 0,
                    values: Some(json_struct(&json!({ "customer_id": "c1" }))),
                },
                VariableSet {
                    index: 1,
                    values: Some(json_struct(&json!({ "customer_id": "c2" }))),
                },
            ]
        };

        // 1. With `offset` and asymmetric keys (`c1`=1 row, `c2`=2 rows) at `limit.maximum == key_count == 2`:
        //    must paginate to page 2 and return all 3 rows untruncated across 2 upstream calls.
        let conn_with_offset = OpenApiConnector::from_document_bytes(
            &make_doc(true),
            OpenApiConfig::default(),
            &StaticCredentialSource::new(),
            AsymmetricMultiRowUpstream { c2_rows: 2 },
        )
        .expect("build conn_with_offset");
        let (chunks1, complete1) = collect_stream(
            conn_with_offset
                .query(
                    QueryRequest {
                        operation: "ordersByCustomer".to_owned(),
                        foreach: make_sets(),
                        ..QueryRequest::default()
                    },
                    scope_in(Duration::from_secs(5)),
                )
                .await
                .expect("start conn_with_offset"),
        )
        .await
        .expect("finish conn_with_offset");
        let by_idx1: BTreeMap<u32, _> = chunks1.iter().map(|c| (c.foreach_index, c)).collect();
        assert_eq!(by_idx1[&0].rows.len(), 1);
        assert_eq!(by_idx1[&1].rows.len(), 2);
        assert_eq!(complete1.rows_total, 3);
        assert!(!complete1.truncated);
        assert_eq!(complete1.upstream_calls, 2);

        // 2. Without `offset` and asymmetric keys (`c1`=1 row, `c2`=2 rows) at `limit.maximum == key_count == 2`:
        //    cannot paginate further and must report `truncated == true` with 2 rows.
        let conn_no_offset = OpenApiConnector::from_document_bytes(
            &make_doc(false),
            OpenApiConfig::default(),
            &StaticCredentialSource::new(),
            AsymmetricMultiRowUpstream { c2_rows: 2 },
        )
        .expect("build conn_no_offset");
        let (chunks2, complete2) = collect_stream(
            conn_no_offset
                .query(
                    QueryRequest {
                        operation: "ordersByCustomer".to_owned(),
                        foreach: make_sets(),
                        ..QueryRequest::default()
                    },
                    scope_in(Duration::from_secs(5)),
                )
                .await
                .expect("start conn_no_offset"),
        )
        .await
        .expect("finish conn_no_offset");
        let by_idx2: BTreeMap<u32, _> = chunks2.iter().map(|c| (c.foreach_index, c)).collect();
        assert_eq!(by_idx2[&0].rows.len(), 1);
        assert_eq!(by_idx2[&1].rows.len(), 1);
        assert_eq!(complete2.rows_total, 2);
        assert!(complete2.truncated);
        assert_eq!(complete2.upstream_calls, 1);

        // 3. With `offset` and >32 full pages (`c1`=1 row, `c2`=65 rows at `limit.maximum == 2`):
        //    caps at MAX_NATIVE_BATCH_PAGES (32 calls, 64 rows) and marks `truncated == true`.
        let conn_cap = OpenApiConnector::from_document_bytes(
            &make_doc(true),
            OpenApiConfig::default(),
            &StaticCredentialSource::new(),
            AsymmetricMultiRowUpstream { c2_rows: 65 },
        )
        .expect("build conn_cap");
        let (_chunks3, complete3) = collect_stream(
            conn_cap
                .query(
                    QueryRequest {
                        operation: "ordersByCustomer".to_owned(),
                        foreach: make_sets(),
                        ..QueryRequest::default()
                    },
                    scope_in(Duration::from_secs(5)),
                )
                .await
                .expect("start conn_cap"),
        )
        .await
        .expect("finish conn_cap");
        assert_eq!(complete3.rows_total, 64);
        assert!(complete3.truncated);
        assert_eq!(complete3.upstream_calls, 32);
    }

    // spec: NGC-020, NGC-027, NGC-096
    #[tokio::test]
    async fn native_foreach_404_reports_upstream_error_instead_of_empty_rows() {
        let make_doc = || {
            serde_json::to_vec(&json!({
                "openapi": "3.1.0",
                "info": { "title": "Batch404", "version": "1.0.0" },
                "paths": {
                    "/items": {
                        "get": {
                            "operationId": "listItems",
                            "parameters": [
                                {
                                    "name": "ids",
                                    "in": "query",
                                    "schema": { "type": "array", "items": { "type": "integer" } }
                                },
                                {
                                    "name": "limit",
                                    "in": "query",
                                    "schema": { "type": "integer", "minimum": 1, "maximum": 2 }
                                },
                                {
                                    "name": "offset",
                                    "in": "query",
                                    "schema": { "type": "integer", "minimum": 0 }
                                }
                            ],
                            "responses": {
                                "200": {
                                    "description": "ok",
                                    "content": {
                                        "application/json": {
                                            "schema": {
                                                "type": "array",
                                                "items": {
                                                    "type": "object",
                                                    "properties": {
                                                        "id": { "type": "integer" },
                                                        "name": { "type": "string" }
                                                    },
                                                    "required": ["id"]
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    },
                    "/items/{id}": {
                        "get": {
                            "operationId": "getItem",
                            "parameters": [
                                {
                                    "name": "id",
                                    "in": "path",
                                    "required": true,
                                    "schema": { "type": "integer" }
                                }
                            ],
                            "x-gap-in-param": {
                                "path": "/items",
                                "param": "ids",
                                "key_field": "id",
                                "max_batch_size": 2
                            },
                            "responses": {
                                "200": {
                                    "description": "ok",
                                    "content": {
                                        "application/json": {
                                            "schema": {
                                                "type": "array",
                                                "items": {
                                                    "type": "object",
                                                    "properties": {
                                                        "id": { "type": "integer" },
                                                        "name": { "type": "string" }
                                                    },
                                                    "required": ["id"]
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }))
            .expect("serialize doc")
        };

        // 1. Initial native batch HTTP 404 -> UPSTREAM_ERROR on both slots in that batch,
        //    while sibling batch succeeds cleanly.
        struct Batch404Upstream {
            fail_on_offset_page: bool,
        }

        impl Upstream for Batch404Upstream {
            async fn send(&self, req: UpstreamRequest) -> Result<UpstreamResponse, UpstreamError> {
                let mut headers = HeaderMap::new();
                headers.insert(
                    axum::http::header::CONTENT_TYPE,
                    HeaderValue::from_static("application/json"),
                );
                if self.fail_on_offset_page {
                    if req.path_and_query.contains("offset=2") {
                        return Ok(UpstreamResponse {
                            status: StatusCode::NOT_FOUND,
                            headers,
                            body: b"{\"error\":\"page missing\"}".to_vec(),
                        });
                    }
                    return Ok(UpstreamResponse {
                        status: StatusCode::OK,
                        headers,
                        body: serde_json::to_vec(&json!([
                            { "id": 1, "name": "a1" },
                            { "id": 2, "name": "b1" }
                        ]))
                        .expect("json"),
                    });
                }
                if req.path_and_query.contains("ids=1") {
                    return Ok(UpstreamResponse {
                        status: StatusCode::NOT_FOUND,
                        headers,
                        body: b"{\"error\":\"batch route missing\"}".to_vec(),
                    });
                }
                Ok(UpstreamResponse {
                    status: StatusCode::OK,
                    headers,
                    body: serde_json::to_vec(&json!([{ "id": 3, "name": "ok3" }])).expect("json"),
                })
            }
        }

        let conn_initial = OpenApiConnector::from_document_bytes(
            &make_doc(),
            OpenApiConfig::default(),
            &StaticCredentialSource::new(),
            Batch404Upstream {
                fail_on_offset_page: false,
            },
        )
        .expect("build conn_initial");
        let (chunks1, _complete1) = collect_stream(
            conn_initial
                .query(
                    QueryRequest {
                        operation: "getItem".to_owned(),
                        foreach: vec![
                            VariableSet {
                                index: 0,
                                values: Some(json_struct(&json!({ "id": 1 }))),
                            },
                            VariableSet {
                                index: 1,
                                values: Some(json_struct(&json!({ "id": 2 }))),
                            },
                            VariableSet {
                                index: 2,
                                values: Some(json_struct(&json!({ "id": 3 }))),
                            },
                        ],
                        ..QueryRequest::default()
                    },
                    scope_in(Duration::from_secs(5)),
                )
                .await
                .expect("foreach starts"),
        )
        .await
        .expect("foreach completes");

        let by_idx1: BTreeMap<u32, _> = chunks1.iter().map(|c| (c.foreach_index, c)).collect();
        for failed_idx in [0_u32, 1] {
            let err = by_idx1[&failed_idx]
                .error
                .as_ref()
                .expect("native batch 404 must emit per-index error, never silent empty rows");
            assert_eq!(
                err.code,
                gap_proto::ngc::v1::ErrorCode::UpstreamError as i32
            );
            assert!(by_idx1[&failed_idx].last_for_index);
        }
        assert!(by_idx1[&2].error.is_none());
        assert_eq!(by_idx1[&2].rows.len(), 1);

        // 2. Offset page 2 returning HTTP 404 -> UPSTREAM_ERROR on every slot in that group.
        let conn_page2 = OpenApiConnector::from_document_bytes(
            &make_doc(),
            OpenApiConfig::default(),
            &StaticCredentialSource::new(),
            Batch404Upstream {
                fail_on_offset_page: true,
            },
        )
        .expect("build conn_page2");
        let (chunks2, _complete2) = collect_stream(
            conn_page2
                .query(
                    QueryRequest {
                        operation: "getItem".to_owned(),
                        foreach: vec![
                            VariableSet {
                                index: 0,
                                values: Some(json_struct(&json!({ "id": 1 }))),
                            },
                            VariableSet {
                                index: 1,
                                values: Some(json_struct(&json!({ "id": 2 }))),
                            },
                        ],
                        ..QueryRequest::default()
                    },
                    scope_in(Duration::from_secs(5)),
                )
                .await
                .expect("page2 foreach starts"),
        )
        .await
        .expect("page2 foreach completes");

        let by_idx2: BTreeMap<u32, _> = chunks2.iter().map(|c| (c.foreach_index, c)).collect();
        for failed_idx in [0_u32, 1] {
            let err = by_idx2[&failed_idx]
                .error
                .as_ref()
                .expect("native batch page 2 HTTP 404 must fail group slots with UpstreamError");
            assert_eq!(
                err.code,
                gap_proto::ngc::v1::ErrorCode::UpstreamError as i32
            );
        }
    }
}
