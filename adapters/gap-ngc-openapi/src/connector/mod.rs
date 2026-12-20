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
    ApprovalProof, Capabilities, Complete, ConnectorDescription, DescribeRequest, DescribeResponse,
    HealthRequest, HealthResponse, Limits, MutateRequest, MutateResponse, MutationOutcome, OrderBy,
    PaginationKind, Protocol, QueryRequest, QueryResponse, RowSetChunk, ServingStatus,
    query_response,
};
use gap_sec::authn::crypto::{Ed25519VerifyingKey, base64url_decode, blake3_hash, ct_eq};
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

mod foreach;
#[cfg(test)]
mod tests;
mod trait_impl;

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

/// Domain-separation prefix for keyed BLAKE3 pagination cursor MACs (`NGC-022`, `INV-09`).
const CURSOR_MAC_DOMAIN: &[u8] = b"gap-openapi-cursor-v1\0";

/// Domain-separation tag for length-prefixed v2 `ApprovalProof` signatures (`NGC-032`, `INV-09`).
const APPROVAL_PROOF_DOMAIN_V2: &[u8] = b"gap-approval-v2";

/// Default maximum accepted age for a signed [`ApprovalProof`] (`24 h`, `NGC-032`).
pub const DEFAULT_MAX_APPROVAL_TTL_MS: i64 = 24 * 60 * 60 * 1_000;

/// Maximum clock skew tolerance for `ApprovalProof.decided_at` (`60 s`, `NGC-032`).
const APPROVAL_CLOCK_SKEW_TOLERANCE_MS: i64 = 60_000;

/// Maximum retained approval replay IDs per tenant (`INV-09`, `NGC-032`).
const MAX_APPROVAL_REPLAY_PER_TENANT: usize = 4_096;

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
    /// Optional 32-byte key authenticating pagination cursors; defaults to a per-instance CSPRNG key (`NGC-022`).
    pub cursor_key: Option<[u8; 32]>,
    /// Optional gateway Ed25519 verifying key required to execute `Irreversible` mutations (`NGC-032`).
    pub approval_verifying_key: Option<Ed25519VerifyingKey>,
    /// Maximum accepted age (ms) for signed `ApprovalProof.decided_at` timestamps (`NGC-032`).
    pub max_approval_ttl_ms: i64,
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
            cursor_key: None,
            approval_verifying_key: None,
            max_approval_ttl_ms: DEFAULT_MAX_APPROVAL_TTL_MS,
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
    cursor_key: [u8; 32],
    mutate_idempotency: Mutex<IdempotencyCache>,
    approval_replay: Mutex<TenantApprovalReplayCache>,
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

fn push_len_prefixed(msg: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    msg.extend_from_slice(&len.to_le_bytes());
    msg.extend_from_slice(bytes);
}

fn sort_json_keys_only(val: &Value) -> Value {
    match val {
        Value::Object(map) => {
            let sorted: BTreeMap<String, Value> = map
                .iter()
                .map(|(k, v)| (k.clone(), sort_json_keys_only(v)))
                .collect();
            let mut out = Map::with_capacity(sorted.len());
            for (k, v) in sorted {
                out.insert(k, v);
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(sort_json_keys_only).collect()),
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
    let args_hex = encode_hex(&args_hash);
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

fn current_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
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

    let canon_hash =
        approval_args_hash(expected_operation, &canonicalize_json_for_hash(args_value));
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

    let raw_hash = approval_args_hash(expected_operation, &sort_json_keys_only(args_value));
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

fn compute_cursor_mac(key: &[u8; 32], payload: &[u8]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(CURSOR_MAC_DOMAIN.len() + payload.len());
    buf.extend_from_slice(CURSOR_MAC_DOMAIN);
    buf.extend_from_slice(payload);
    *blake3::keyed_hash(key, &buf).as_bytes()
}

fn encode_cursor(
    cursor_key: &[u8; 32],
    op: &str,
    args_hash: &str,
    tenant: &str,
    offset: u64,
) -> String {
    let token = CursorToken {
        v: CURSOR_VERSION,
        op: op.to_owned(),
        args_hash: args_hash.to_owned(),
        tenant: tenant.to_owned(),
        offset,
    };
    let json_bytes = serde_json::to_vec(&token).unwrap_or_default();
    let mac = compute_cursor_mac(cursor_key, &json_bytes);
    format!("{}.{}", encode_hex(&json_bytes), encode_hex(&mac))
}

fn decode_and_verify_cursor(
    cursor_key: &[u8; 32],
    raw_cursor: &str,
    expected_op: &str,
    expected_args_hash: &str,
    expected_tenant: &str,
) -> NgcResult<u64> {
    let Some((payload_hex, mac_hex)) = raw_cursor.split_once('.') else {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            "invalid pagination cursor format",
        ));
    };
    let bytes = decode_hex(payload_hex).ok_or_else(|| {
        NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            "invalid pagination cursor encoding",
        )
    })?;
    let provided_mac = decode_hex(mac_hex).ok_or_else(|| {
        NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            "invalid pagination cursor MAC encoding",
        )
    })?;
    let expected_mac = compute_cursor_mac(cursor_key, &bytes);
    if !ct_eq(&expected_mac, &provided_mac) {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            "pagination cursor MAC verification failed",
        ));
    }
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

        let cursor_key = config.cursor_key.unwrap_or_else(gap_core::csprng_bytes_32);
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
                cursor_key,
                mutate_idempotency: Mutex::new(IdempotencyCache::default()),
                approval_replay: Mutex::new(TenantApprovalReplayCache::default()),
                upstream,
            }),
        })
    }

    #[cfg(test)]
    pub(crate) fn cursor_key(&self) -> &[u8; 32] {
        &self.shared.cursor_key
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
