//! The outbound MCP connector: an MCP server as an NGC branch (`CMP-010..015`, `NGC-010`, `NGC-020`, `NGC-026`, `INV-12`, `INV-15`, `INV-18`).

use std::collections::{BTreeMap, VecDeque};
use std::pin::Pin;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use futures_util::Stream;
use futures_util::stream::{self, StreamExt};
use gap_core::error::{NgcErrorCode, NgcErrorInfo};
use gap_ngc_sdk::connector::{BoxStream, CallScope, Connector, NgcResult};
use gap_ngc_sdk::error::{json_map_to_prost_struct, prost_struct_to_json_map_strict};
use gap_ngc_sdk::foreach::{ForeachConfig, SlotRows, foreach, truncate_rows_to_byte_cap};
use gap_proto::NGC_WIRE_VERSION;
use gap_proto::ngc::v1::{
    ApprovalProof, Capabilities, Complete, ConnectorDescription, DescribeRequest, DescribeResponse,
    HealthRequest, HealthResponse, Limits, MetaSummary, MutateRequest, MutateResponse,
    MutationOutcome, OpKind, PaginationKind, Protocol, QueryRequest, QueryResponse, RowSetChunk,
    ServingStatus, query_response,
};
use gap_sec::crypto::{Ed25519VerifyingKey, base64url_decode, hex_encode};
use serde_json::{Map, Value, json};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use super::config::{ConfigError, McpConfig};
use super::error::{McpError, Redactor};
use super::map::{self, Mapped, MappedOp, Resource, Target, Tool};
use super::session::{ClientInfo, Era, Session};
use super::transport::{CallOptions, McpTransport};

/// Retry hint of a saturated connector (`NGC-071`).
const SATURATED_RETRY_AFTER_MS: u32 = 100;
const APPROVAL_CLOCK_SKEW_MS: i64 = 60_000;
const DEFAULT_MAX_APPROVAL_TTL_MS: i64 = 24 * 60 * 60 * 1_000;
const REPLAY_PER_TENANT_MAX: usize = 4_096;
const IDEMPOTENCY_PER_TENANT_MAX: usize = 4_096;

#[derive(Default)]
struct ReplayBucket {
    used: BTreeMap<String, i64>,
    order: VecDeque<(String, i64)>,
}

#[derive(Default)]
struct TenantApprovalReplayCache {
    per_tenant: BTreeMap<String, ReplayBucket>,
}

impl TenantApprovalReplayCache {
    fn consume_once(
        &mut self,
        tenant: &str,
        approval_id: &str,
        idem_key: &str,
        now_ms: i64,
    ) -> bool {
        let bucket = self.per_tenant.entry(tenant.to_owned()).or_default();
        while let Some((k, exp)) = bucket.order.front() {
            if *exp <= now_ms {
                let dk = k.clone();
                let de = *exp;
                bucket.order.pop_front();
                if bucket.used.get(&dk) == Some(&de) {
                    bucket.used.remove(&dk);
                }
            } else {
                break;
            }
        }
        let token = format!("{approval_id}\0{idem_key}");
        if bucket.used.contains_key(&token) {
            return false;
        }
        while bucket.used.len() >= REPLAY_PER_TENANT_MAX {
            if let Some((dk, de)) = bucket.order.pop_front() {
                if bucket.used.get(&dk) == Some(&de) {
                    bucket.used.remove(&dk);
                }
            } else {
                break;
            }
        }
        let exp = now_ms.saturating_add(DEFAULT_MAX_APPROVAL_TTL_MS);
        bucket.used.insert(token.clone(), exp);
        bucket.order.push_back((token, exp));
        true
    }
}

#[derive(Clone)]
struct CachedMutate {
    args_hash: [u8; 32],
    response: MutateResponse,
    expires_at_ms: i64,
}

#[derive(Default)]
struct IdempotencyBucket {
    entries: BTreeMap<(String, String), CachedMutate>,
    order: VecDeque<((String, String), i64)>,
}

#[derive(Default)]
struct TenantIdempotencyCache {
    per_tenant: BTreeMap<String, IdempotencyBucket>,
}

impl TenantIdempotencyCache {
    fn lookup(
        &mut self,
        tenant: &str,
        op: &str,
        idem_key: &str,
        args_hash: [u8; 32],
        now_ms: i64,
    ) -> NgcResult<Option<MutateResponse>> {
        let Some(bucket) = self.per_tenant.get_mut(tenant) else {
            return Ok(None);
        };
        while let Some((k, exp)) = bucket.order.front() {
            if *exp <= now_ms {
                let dk = k.clone();
                let de = *exp;
                bucket.order.pop_front();
                if bucket
                    .entries
                    .get(&dk)
                    .is_some_and(|v| v.expires_at_ms == de)
                {
                    bucket.entries.remove(&dk);
                }
            } else {
                break;
            }
        }
        let key = (op.to_owned(), idem_key.to_owned());
        let Some(cached) = bucket.entries.get(&key) else {
            return Ok(None);
        };
        if cached.args_hash != args_hash {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::Conflict,
                "idempotency_key reused with different mutation arguments",
            ));
        }
        let mut resp = cached.response.clone();
        resp.was_replayed = true;
        Ok(Some(resp))
    }

    fn insert(
        &mut self,
        tenant: &str,
        op: &str,
        idem_key: &str,
        args_hash: [u8; 32],
        response: MutateResponse,
        now_ms: i64,
    ) {
        let bucket = self.per_tenant.entry(tenant.to_owned()).or_default();
        while bucket.entries.len() >= IDEMPOTENCY_PER_TENANT_MAX {
            if let Some((dk, de)) = bucket.order.pop_front() {
                if bucket
                    .entries
                    .get(&dk)
                    .is_some_and(|v| v.expires_at_ms == de)
                {
                    bucket.entries.remove(&dk);
                }
            } else {
                break;
            }
        }
        let key = (op.to_owned(), idem_key.to_owned());
        let exp = now_ms.saturating_add(DEFAULT_MAX_APPROVAL_TTL_MS);
        bucket.order.push_back((key.clone(), exp));
        bucket.entries.insert(
            key,
            CachedMutate {
                args_hash,
                response,
                expires_at_ms: exp,
            },
        );
    }
}

fn current_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

fn push_len_prefixed(buf: &mut Vec<u8>, field: &[u8]) {
    let len = u32::try_from(field.len()).unwrap_or(u32::MAX);
    buf.extend_from_slice(&len.to_le_bytes());
    buf.extend_from_slice(field);
}

#[allow(clippy::too_many_arguments)]
fn verify_mcp_approval_v2(
    key: &Ed25519VerifyingKey,
    proof: &ApprovalProof,
    tenant_id: &str,
    connector_id: &str,
    operation: &str,
    args_hash: [u8; 32],
    idempotency_key: &str,
    now_ms: i64,
) -> NgcResult<()> {
    if proof.approval_id.trim().is_empty() || proof.decided_by.trim().is_empty() {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::PermissionDenied,
            "approval proof missing approval_id or decided_by",
        ));
    }
    let Some(ts) = proof.decided_at.as_ref() else {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::PermissionDenied,
            "approval proof missing decided_at timestamp",
        ));
    };
    if !(0..1_000_000_000).contains(&ts.nanos) {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::PermissionDenied,
            "approval proof timestamp nanos out of range",
        ));
    }
    let decided_ms = ts
        .seconds
        .saturating_mul(1_000)
        .saturating_add(i64::from(ts.nanos / 1_000_000));
    if decided_ms > now_ms.saturating_add(APPROVAL_CLOCK_SKEW_MS)
        || now_ms.saturating_sub(decided_ms) > DEFAULT_MAX_APPROVAL_TTL_MS
    {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::PermissionDenied,
            "approval proof expired or skewed beyond allowed window",
        ));
    }
    let sig_bytes = base64url_decode(&proof.signature).map_err(|_| {
        NgcErrorInfo::new(
            NgcErrorCode::PermissionDenied,
            "invalid approval proof signature encoding",
        )
    })?;
    let mut msg = Vec::new();
    push_len_prefixed(&mut msg, b"gap-approval-v2");
    push_len_prefixed(&mut msg, tenant_id.as_bytes());
    push_len_prefixed(&mut msg, connector_id.as_bytes());
    push_len_prefixed(&mut msg, proof.approval_id.as_bytes());
    push_len_prefixed(&mut msg, proof.decided_by.as_bytes());
    msg.extend_from_slice(&ts.seconds.to_le_bytes());
    msg.extend_from_slice(&ts.nanos.to_le_bytes());
    push_len_prefixed(&mut msg, operation.as_bytes());
    push_len_prefixed(&mut msg, hex_encode(&args_hash).as_bytes());
    push_len_prefixed(&mut msg, idempotency_key.as_bytes());
    key.verify(&msg, &sig_bytes).map_err(|_| {
        NgcErrorInfo::new(
            NgcErrorCode::PermissionDenied,
            "invalid approval proof signature",
        )
    })
}

fn canonicalize_json_for_hash(val: &Value) -> Value {
    match val {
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
        Value::Array(items) => Value::Array(items.iter().map(canonicalize_json_for_hash).collect()),
        other => other.clone(),
    }
}

/// Result of one discovery round.
#[derive(Debug, Clone)]
pub struct Discovery {
    /// Tools listed by the server.
    pub tools: Vec<Tool>,
    /// Resources listed by the server.
    pub resources: Vec<Resource>,
    /// Operations and SDL.
    pub mapped: Mapped,
    /// Change detector (`NGC-010`).
    pub spec_hash: String,
    /// `ttlMs` of the `tools/list` result (modern era), if present.
    pub ttl_ms: Option<u64>,
    /// `cacheScope` of the `tools/list` result (modern era), if present.
    pub cache_scope: Option<String>,
}

struct Inner<T> {
    session: Session<T>,
    cfg: McpConfig,
    redactor: Redactor,
    discovery: Mutex<Option<Arc<Discovery>>>,
    discover_lock: tokio::sync::Mutex<()>,
    gate: Arc<Semaphore>,
    last_discovery_failed: std::sync::atomic::AtomicBool,
    approval_verifying_key: Option<Ed25519VerifyingKey>,
    approval_replay: Mutex<TenantApprovalReplayCache>,
    idempotency: Mutex<TenantIdempotencyCache>,
}

/// An MCP server exposed as an NGC [`Connector`].
pub struct McpConnector<T> {
    inner: Arc<Inner<T>>,
}

impl<T> Clone for McpConnector<T> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl<T> std::fmt::Debug for McpConnector<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("McpConnector")
            .field("connector_id", &self.inner.cfg.connector_id)
            .finish_non_exhaustive()
    }
}

struct GuardedStream {
    inner: BoxStream<QueryResponse>,
    _permit: OwnedSemaphorePermit,
}

impl Stream for GuardedStream {
    type Item = NgcResult<QueryResponse>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.inner.as_mut().poll_next(cx)
    }
}

fn invalid(message: &str) -> NgcErrorInfo {
    NgcErrorInfo::new(NgcErrorCode::InvalidArgument, message)
}

fn check_scope(scope: &CallScope) -> NgcResult<Duration> {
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
    Ok(scope.deadline.duration_since(now))
}

impl<T: McpTransport> McpConnector<T> {
    /// Builds a connector over `transport`; nothing is sent until the first `describe` or `query`.
    pub fn new(transport: Arc<T>, cfg: McpConfig) -> Result<Self, ConfigError> {
        cfg.validate()?;
        let redactor = Redactor::new(cfg.redact.clone());
        let client = ClientInfo {
            name: cfg.client_name.clone(),
            version: cfg.client_version.clone(),
        };
        let permits = usize::try_from(cfg.max_in_flight).unwrap_or(usize::MAX);
        Ok(Self {
            inner: Arc::new(Inner {
                session: Session::new(transport, client),
                cfg,
                redactor,
                discovery: Mutex::new(None),
                discover_lock: tokio::sync::Mutex::new(()),
                gate: Arc::new(Semaphore::new(permits)),
                last_discovery_failed: std::sync::atomic::AtomicBool::new(false),
                approval_verifying_key: None,
                approval_replay: Mutex::new(TenantApprovalReplayCache::default()),
                idempotency: Mutex::new(TenantIdempotencyCache::default()),
            }),
        })
    }

    /// Configures the Ed25519 verifying key required for `ApprovalProof` v2 checks on MCP
    /// mutations (`INV-04`, `SEC-022`).
    #[must_use]
    pub fn with_approval_verifying_key(self, key: Ed25519VerifyingKey) -> Self {
        let inner = &self.inner;
        Self {
            inner: Arc::new(Inner {
                session: Session::new(
                    inner.session.transport_arc(),
                    inner.session.client_info().clone(),
                ),
                cfg: inner.cfg.clone(),
                redactor: Redactor::new(inner.cfg.redact.clone()),
                discovery: Mutex::new(self.discovery()),
                discover_lock: tokio::sync::Mutex::new(()),
                gate: Arc::clone(&inner.gate),
                last_discovery_failed: std::sync::atomic::AtomicBool::new(
                    inner.last_discovery_failed.load(Ordering::Acquire),
                ),
                approval_verifying_key: Some(key),
                approval_replay: Mutex::new(TenantApprovalReplayCache::default()),
                idempotency: Mutex::new(TenantIdempotencyCache::default()),
            }),
        }
    }

    /// The session (era, capabilities, teardown).
    #[must_use]
    pub fn session(&self) -> &Session<T> {
        &self.inner.session
    }

    /// The last discovery result, if any.
    #[must_use]
    pub fn discovery(&self) -> Option<Arc<Discovery>> {
        self.inner
            .discovery
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn opts(&self, timeout: Duration, cancel: &CancellationToken) -> CallOptions {
        CallOptions {
            timeout,
            cancel: cancel.clone(),
        }
    }

    async fn call_with_one_retry(
        &self,
        method: &str,
        params: Value,
        opts: CallOptions,
    ) -> Result<Value, McpError> {
        // Discovery calls are side-effect free: one retry on a connection failure (`CMP-010`).
        match self
            .inner
            .session
            .call(method, params.clone(), None, opts.clone())
            .await
        {
            Err(McpError::Connect) => self.inner.session.call(method, params, None, opts).await,
            other => other,
        }
    }

    /// Drains a paginated list (`tools/list`, `resources/list`) under the page and item caps.
    async fn drain(
        &self,
        method: &str,
        key: &str,
        opts: &CallOptions,
    ) -> Result<(Vec<Value>, Option<u64>, Option<String>), McpError> {
        let cfg = &self.inner.cfg;
        let modern = self.inner.session.era() == Some(Era::Modern);
        let mut items: Vec<Value> = Vec::new();
        let mut cursor: Option<String> = None;
        let mut seen: Vec<String> = Vec::new();
        let (mut ttl, mut scope) = (None, None);
        for page_no in 0..cfg.max_pages {
            let params = cursor
                .as_ref()
                .map_or_else(|| json!({}), |c| json!({"cursor": c}));
            let result = self
                .call_with_one_retry(method, params, opts.clone())
                .await?;
            let modern_now = modern || self.inner.session.era() == Some(Era::Modern);
            if modern_now && page_no == 0 {
                // Caching hints: an absent or negative `ttlMs` means "immediately stale", an unknown `cacheScope` means `private`.
                ttl = Some(
                    result
                        .get("ttlMs")
                        .and_then(Value::as_i64)
                        .map_or(0, |t| u64::try_from(t).unwrap_or(0)),
                );
                scope = Some(
                    if result.get("cacheScope").and_then(Value::as_str) == Some("public") {
                        "public"
                    } else {
                        "private"
                    }
                    .to_owned(),
                );
            }
            let page = result
                .get(key)
                .and_then(Value::as_array)
                .ok_or(McpError::Protocol("list result lacks its items array"))?;
            if items.len().saturating_add(page.len()) > cfg.max_items {
                return Err(McpError::Protocol("list exceeds the item cap"));
            }
            items.extend(page.iter().cloned());
            match result
                .get("nextCursor")
                .and_then(Value::as_str)
                .filter(|c| !c.is_empty())
            {
                None => return Ok((items, ttl, scope)),
                Some(next) => {
                    if seen.iter().any(|s| s == next) {
                        return Err(McpError::Protocol("server repeats a pagination cursor"));
                    }
                    seen.push(next.to_owned());
                    cursor = Some(next.to_owned());
                }
            }
        }
        Err(McpError::Protocol("list exceeds the page cap"))
    }

    async fn run_discovery(
        &self,
        cancel: &CancellationToken,
        timeout: Duration,
    ) -> Result<Arc<Discovery>, McpError> {
        let opts = self.opts(timeout.min(self.inner.cfg.discovery_timeout), cancel);
        let (tool_items, ttl_ms, cache_scope) = self.drain("tools/list", "tools", &opts).await?;
        let wants_resources = self
            .inner
            .session
            .server_capabilities()
            .get("resources")
            .is_some_and(Value::is_object);
        let resource_items = if wants_resources {
            self.drain("resources/list", "resources", &opts).await?.0
        } else {
            Vec::new()
        };
        let tools = map::parse_tools(&tool_items);
        let resources = map::parse_resources(&resource_items);
        let mapped = map::map_discovery(&tools, &resources, &self.inner.cfg.classification);
        let spec_hash = map::spec_hash(&tools, &resources);
        Ok(Arc::new(Discovery {
            tools,
            resources,
            mapped,
            spec_hash,
            ttl_ms,
            cache_scope,
        }))
    }

    /// Returns the cached discovery or performs it (once, even under concurrent callers).
    async fn ensure_discovery(&self, scope: &CallScope) -> Result<Arc<Discovery>, McpError> {
        if let Some(found) = self.discovery() {
            return Ok(found);
        }
        let _guard = tokio::select! {
            biased;
            () = scope.cancel.cancelled() => return Err(McpError::Cancelled),
            () = tokio::time::sleep_until(scope.deadline) => return Err(McpError::Timeout),
            g = self.inner.discover_lock.lock() => g,
        };
        if let Some(found) = self.discovery() {
            return Ok(found);
        }
        let remaining = scope.deadline.saturating_duration_since(Instant::now());
        match self.run_discovery(&scope.cancel, remaining).await {
            Ok(found) => {
                *self
                    .inner
                    .discovery
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner) = Some(Arc::clone(&found));
                self.inner
                    .last_discovery_failed
                    .store(false, Ordering::Release);
                Ok(found)
            }
            Err(err) => {
                self.inner
                    .last_discovery_failed
                    .store(true, Ordering::Release);
                Err(err)
            }
        }
    }

    /// Re-reads the tool and resource lists (drift polling is `WP-M6-10`'s scheduler); `true` when the change detector moved.
    pub async fn refresh(&self, cancel: &CancellationToken) -> Result<bool, NgcErrorInfo> {
        let _guard = self.inner.discover_lock.lock().await;
        let fresh = self
            .run_discovery(cancel, self.inner.cfg.discovery_timeout)
            .await
            .map_err(|e| {
                self.inner
                    .last_discovery_failed
                    .store(true, Ordering::Release);
                e.into_ngc(&self.inner.redactor)
            })?;
        self.inner
            .last_discovery_failed
            .store(false, Ordering::Release);
        let changed = self
            .discovery()
            .is_none_or(|old| old.spec_hash != fresh.spec_hash);
        *self
            .inner
            .discovery
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(fresh);
        Ok(changed)
    }

    fn description(&self, disc: &Discovery) -> ConnectorDescription {
        let cfg = &self.inner.cfg;
        ConnectorDescription {
            connector_id: cfg.connector_id.clone(),
            connector_version: cfg.connector_version.clone(),
            ngc_version: NGC_WIRE_VERSION.to_owned(),
            protocol: Protocol::Mcp as i32,
            spec_hash: disc.spec_hash.clone(),
            capabilities: Some(Capabilities {
                foreach_batch: false,
                predicate_ops: Vec::new(),
                order_by: false,
                pagination: PaginationKind::PaginationNone as i32,
                native_traverse: false,
                subscribe: false,
                tasks: false,
                dry_run: false,
                idempotency: false,
                sketch: false,
                explain: false,
                as_of: false,
            }),
            limits: Some(Limits {
                max_batch_size: cfg.max_batch_size,
                max_in_flight: cfg.max_in_flight,
                max_page_size: 0,
                default_timeout_ms: u32::try_from(cfg.call_timeout.as_millis()).unwrap_or(u32::MAX),
                max_response_bytes: cfg.max_response_bytes,
            }),
            schema_sdl: disc.mapped.sdl.clone(),
            operations: disc
                .mapped
                .ops
                .values()
                .map(|op| op.descriptor.clone())
                .collect(),
            meta: Some(MetaSummary {
                node_categories: disc.mapped.node_categories.clone(),
                edge_predicates: Vec::new(),
                synopsis_hint: String::new(),
            }),
            auth: None,
        }
    }

    fn acquire(&self) -> NgcResult<OwnedSemaphorePermit> {
        Arc::clone(&self.inner.gate)
            .try_acquire_owned()
            .map_err(|_| {
                NgcErrorInfo::new(
                    NgcErrorCode::ResourceExhausted,
                    "connector max_in_flight capacity exhausted",
                )
                .with_retry(true, SATURATED_RETRY_AFTER_MS)
            })
    }

    /// One upstream call; counts the request in `attempts` before it is sent.
    async fn call_op(
        &self,
        op: &MappedOp,
        args: &Map<String, Value>,
        scope: &CallScope,
        attempts: &AtomicU32,
    ) -> NgcResult<Vec<Value>> {
        let remaining = check_scope(scope)?;
        let timeout = self.inner.cfg.call_timeout.min(remaining);
        let arguments = map::call_arguments(op, args)?;
        if matches!(op.target, Target::Tool(_)) {
            map::validate_arguments(&op.input_schema, &arguments)?;
        }
        let (method, params, name) = match &op.target {
            Target::Tool(tool) => (
                "tools/call",
                json!({"name": tool, "arguments": arguments}),
                tool.clone(),
            ),
            Target::ReadResource => {
                let uri = args
                    .get("uri")
                    .and_then(Value::as_str)
                    .filter(|u| !u.is_empty())
                    .ok_or_else(|| invalid("argument `uri` must be a non-empty string"))?;
                ("resources/read", json!({"uri": uri}), uri.to_owned())
            }
        };
        attempts.fetch_add(1, Ordering::AcqRel);
        let redactor = &self.inner.redactor;
        let result = self
            .inner
            .session
            .call(
                method,
                params,
                Some(&name),
                self.opts(timeout, &scope.cancel),
            )
            .await
            .map_err(|e| e.into_ngc(redactor))?;
        map::map_call_result(&result, redactor)
    }

    fn prepare(&self, disc: &Discovery, request: &QueryRequest) -> NgcResult<MappedOp> {
        let Some(op) = disc.mapped.ops.get(&request.operation) else {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::NotFound,
                "unknown query operation",
            ));
        };
        if request.predicate.is_some() {
            return Err(invalid(
                "predicate pushdown is not supported by this connector",
            ));
        }
        if !request.as_of.is_empty() {
            return Err(invalid("as_of is not supported by this connector"));
        }
        if !request.order_by.is_empty() {
            return Err(invalid("order_by is not supported by this connector"));
        }
        if request
            .page
            .as_ref()
            .is_some_and(|p| p.limit > 0 || !p.cursor.is_empty() || p.offset > 0)
        {
            return Err(invalid("pagination is not supported by this connector"));
        }
        if op.kind != OpKind::Query {
            return Err(invalid(
                "mutations are not supported by this connector in v0",
            ));
        }
        Ok(op.clone())
    }
}

fn rows_response(rows: Vec<Value>, op_name: &str, max_bytes: u64) -> SlotRows {
    let mut out: Vec<prost_types::Struct> = if rows.len() > 1 {
        // Wrap JSON arrays / multi-block resources/read into a single row keyed by op_name
        // so scalar `JSON` fields in gap-exec never drop rows[1..].
        let mut wrap = Map::new();
        wrap.insert(op_name.to_owned(), Value::Array(rows));
        vec![json_map_to_prost_struct(&wrap)]
    } else {
        rows.into_iter()
            .filter_map(|row| match row {
                Value::Object(map) => Some(json_map_to_prost_struct(&map)),
                _ => None,
            })
            .collect()
    };
    let truncated = truncate_rows_to_byte_cap(&mut out, max_bytes);
    SlotRows::with_truncated(out, truncated)
}

impl<T: McpTransport> Connector for McpConnector<T> {
    async fn describe(
        &self,
        request: DescribeRequest,
        scope: CallScope,
    ) -> NgcResult<DescribeResponse> {
        check_scope(&scope)?;
        let disc = self
            .ensure_discovery(&scope)
            .await
            .map_err(|e| e.into_ngc(&self.inner.redactor))?;
        if !request.known_spec_hash.is_empty() && request.known_spec_hash == disc.spec_hash {
            return Ok(DescribeResponse {
                not_modified: true,
                description: None,
            });
        }
        Ok(DescribeResponse {
            not_modified: false,
            description: Some(self.description(&disc)),
        })
    }

    async fn query(
        &self,
        request: QueryRequest,
        scope: CallScope,
    ) -> NgcResult<BoxStream<QueryResponse>> {
        check_scope(&scope)?;
        let disc = self
            .ensure_discovery(&scope)
            .await
            .map_err(|e| e.into_ngc(&self.inner.redactor))?;
        let op = self.prepare(&disc, &request)?;
        let max_batch = usize::try_from(self.inner.cfg.max_batch_size).unwrap_or(usize::MAX);
        if request.foreach.len() > max_batch {
            return Err(invalid(&format!(
                "foreach batch size {} exceeds max_batch_size {max_batch}",
                request.foreach.len()
            )));
        }
        let permit = self.acquire()?;
        let base_args = match request.arguments.as_ref() {
            Some(st) => prost_struct_to_json_map_strict(st)?,
            None => Map::new(),
        };
        let attempts = Arc::new(AtomicU32::new(0));
        let max_bytes = self.inner.cfg.max_response_bytes;

        if request.foreach.is_empty() {
            let this = self.clone();
            let attempts_c = Arc::clone(&attempts);
            let started = Instant::now();
            let inner: BoxStream<QueryResponse> = Box::pin(
                stream::once(async move {
                    let rows = this.call_op(&op, &base_args, &scope, &attempts_c).await?;
                    let slot = rows_response(rows, &op.name, max_bytes);
                    let total = u64::try_from(slot.rows.len()).unwrap_or(u64::MAX);
                    let latency_us =
                        u32::try_from(started.elapsed().as_micros()).unwrap_or(u32::MAX);
                    Ok::<_, NgcErrorInfo>(vec![
                        QueryResponse {
                            chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                                foreach_index: 0,
                                rows: slot.rows,
                                last_for_index: true,
                                error: None,
                            })),
                        },
                        QueryResponse {
                            chunk: Some(query_response::Chunk::Complete(Complete {
                                next_cursor: String::new(),
                                truncated: slot.truncated,
                                rows_total: total,
                                upstream_calls: attempts_c.load(Ordering::Acquire),
                                latency_us,
                            })),
                        },
                    ])
                })
                .flat_map(|res| match res {
                    Ok(items) => stream::iter(items.into_iter().map(Ok)).boxed(),
                    Err(err) => stream::iter(vec![Err(err)]).boxed(),
                }),
            );
            return Ok(Box::pin(GuardedStream {
                inner,
                _permit: permit,
            }));
        }

        // `foreach` (CMP-015): bounded fan-out, one upstream request per distinct key, honest `upstream_calls`.
        let cfg = ForeachConfig::new(1, self.inner.cfg.fanout_concurrency.max(1));
        let this = self.clone();
        let attempts_c = Arc::clone(&attempts);
        let scope_c = scope.clone();
        let run = foreach(
            request.foreach,
            cfg,
            &scope,
            move |batch: Vec<prost_types::Struct>| {
                let this = this.clone();
                let op = op.clone();
                let base_args = base_args.clone();
                let scope = scope_c.clone();
                let attempts = Arc::clone(&attempts_c);
                async move {
                    let mut results: Vec<NgcResult<SlotRows>> = Vec::with_capacity(batch.len());
                    for set in &batch {
                        let mut merged = base_args.clone();
                        match prost_struct_to_json_map_strict(set) {
                            Ok(vars) => merged.extend(vars),
                            Err(err) => {
                                results.push(Err(err));
                                continue;
                            }
                        }
                        match this.call_op(&op, &merged, &scope, &attempts).await {
                            Ok(rows) => {
                                results.push(Ok(rows_response(rows, &op.name, max_bytes)));
                            }
                            Err(err)
                                if matches!(
                                    err.code,
                                    NgcErrorCode::Cancelled | NgcErrorCode::DeadlineExceeded
                                ) =>
                            {
                                return Err(err);
                            }
                            Err(err) => results.push(Err(err)),
                        }
                    }
                    Ok(results)
                }
            },
        )?;
        let inner = run
            .with_upstream_calls(attempts)
            .into_bounded_query_stream(max_bytes);
        Ok(Box::pin(GuardedStream {
            inner,
            _permit: permit,
        }))
    }

    async fn mutate(&self, request: MutateRequest, scope: CallScope) -> NgcResult<MutateResponse> {
        check_scope(&scope)?;
        let disc = self
            .ensure_discovery(&scope)
            .await
            .map_err(|e| e.into_ngc(&self.inner.redactor))?;
        let Some(op) = disc.mapped.ops.get(&request.operation).cloned() else {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::NotFound,
                "unknown mutation operation",
            ));
        };
        if op.kind != OpKind::Mutation {
            return Err(invalid("operation is not classified as a mutation"));
        }
        let args = match request.arguments.as_ref() {
            Some(st) => prost_struct_to_json_map_strict(st)?,
            None => Map::new(),
        };
        let call_args = map::call_arguments(&op, &args)?;
        map::validate_arguments(&op.input_schema, &call_args)?;

        let tenant_id = request
            .ctx
            .as_ref()
            .map(|c| c.tenant_id.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or(scope.tenant_id.as_str())
            .to_owned();
        let idempotency_key = request
            .ctx
            .as_ref()
            .map(|c| c.idempotency_key.clone())
            .unwrap_or_default();
        let canon = canonicalize_json_for_hash(&call_args);
        let args_bytes = serde_json::to_vec(&canon).map_err(|_| invalid("invalid arguments"))?;
        let args_hash = *blake3::hash(&args_bytes).as_bytes();
        let now_ms = current_unix_ms();

        if request.dry_run {
            if let Some(ref proof) = request.approval {
                let Some(ref key) = self.inner.approval_verifying_key else {
                    return Err(NgcErrorInfo::new(
                        NgcErrorCode::FailedPrecondition,
                        "approval_verifying_key is required to verify approval proof",
                    ));
                };
                verify_mcp_approval_v2(
                    key,
                    proof,
                    &tenant_id,
                    &self.inner.cfg.connector_id,
                    &op.name,
                    args_hash,
                    &idempotency_key,
                    now_ms,
                )?;
            }
            let mut report = Map::new();
            report.insert("operation".to_owned(), Value::String(op.name));
            report.insert("dryRun".to_owned(), Value::Bool(true));
            return Ok(MutateResponse {
                result: None,
                outcome: MutationOutcome::OutcomeDryRun as i32,
                was_replayed: false,
                compensation_token: String::new(),
                error: None,
                dry_run_report: Some(json_map_to_prost_struct(&report)),
            });
        }

        if idempotency_key.is_empty() {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::FailedPrecondition,
                "idempotency_key is required for MCP mutations",
            ));
        }
        let Some(ref key) = self.inner.approval_verifying_key else {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::FailedPrecondition,
                "approval_verifying_key is required for MCP mutations",
            ));
        };
        let Some(ref proof) = request.approval else {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::PermissionDenied,
                "MCP mutation requires a valid ApprovalProof",
            ));
        };
        verify_mcp_approval_v2(
            key,
            proof,
            &tenant_id,
            &self.inner.cfg.connector_id,
            &op.name,
            args_hash,
            &idempotency_key,
            now_ms,
        )?;
        {
            let mut cache = self
                .inner
                .idempotency
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(replayed) =
                cache.lookup(&tenant_id, &op.name, &idempotency_key, args_hash, now_ms)?
            {
                return Ok(replayed);
            }
        }
        {
            let mut replay = self
                .inner
                .approval_replay
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if !replay.consume_once(&tenant_id, &proof.approval_id, &idempotency_key, now_ms) {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::PermissionDenied,
                    "approval proof replay rejected",
                ));
            }
        }

        let _permit = self.acquire()?;
        let attempts = AtomicU32::new(0);
        let rows = self.call_op(&op, &args, &scope, &attempts).await?;
        let slot = rows_response(rows, &op.name, self.inner.cfg.max_response_bytes);
        let resp = MutateResponse {
            result: slot.rows.into_iter().next(),
            outcome: MutationOutcome::OutcomeApplied as i32,
            was_replayed: false,
            compensation_token: String::new(),
            error: None,
            dry_run_report: None,
        };
        {
            let mut cache = self
                .inner
                .idempotency
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            cache.insert(
                &tenant_id,
                &op.name,
                &idempotency_key,
                args_hash,
                resp.clone(),
                now_ms,
            );
        }
        Ok(resp)
    }

    async fn health(&self, _request: HealthRequest, scope: CallScope) -> NgcResult<HealthResponse> {
        check_scope(&scope)?;
        let failed = self.inner.last_discovery_failed.load(Ordering::Acquire);
        let era = match self.inner.session.era() {
            Some(Era::Modern) => "2026-07-28",
            Some(Era::Legacy) => "2025-11-25",
            None => "unknown",
        };
        let mut details = Map::new();
        details.insert("protocol_version".to_owned(), json!(era));
        details.insert(
            "tools".to_owned(),
            json!(self.discovery().map_or(0, |d| d.tools.len())),
        );
        Ok(HealthResponse {
            status: if failed {
                ServingStatus::NotServing as i32
            } else {
                ServingStatus::Serving as i32
            },
            version: NGC_WIRE_VERSION.to_owned(),
            details: Some(json_map_to_prost_struct(&details)),
        })
    }
}
