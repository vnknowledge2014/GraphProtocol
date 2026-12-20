//! `SurrealConnector<T>` implementing `gap_ngc_sdk::Connector` over `SurrealTransport`
//! (`DATA-007`..`DATA-011`, `NGC-010`, `NGC-020`, `NGC-027`, `NGC-032`, `NGC-050`, `ADR-035`).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::pin::Pin;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime};

use futures_util::stream::{self, Stream};
use gap_core::error::{NgcErrorCode, NgcErrorInfo};
use gap_ngc_sdk::connector::{BoxStream, CallScope, Connector, NgcResult};
use gap_ngc_sdk::error::json_map_to_prost_struct;
use gap_ngc_sdk::foreach::{
    CanonicalKey, ForeachConfig, PartitionOptions, SlotRows, foreach, partition_by_key,
    truncate_rows_to_byte_cap,
};
use gap_proto::NGC_WIRE_VERSION;
use gap_proto::ngc::v1::{
    ApprovalProof, Capabilities, Complete, ConnectorDescription, DescribeRequest, DescribeResponse,
    ExplainResponse, HealthRequest, HealthResponse, Limits, MetaSummary, MutateRequest,
    MutateResponse, MutationOutcome, PaginationKind, PredicateOp, Protocol, QueryRequest,
    QueryResponse, RowSetChunk, Selection, ServingStatus, SketchRequest, SketchResponse,
    query_response,
};
use gap_sec::crypto::{Ed25519VerifyingKey, base64url_decode, blake3_hash, hex_encode};
use gap_sec::vault::{Redactor, Vault};
use serde_json::{Map, Value, json};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::{Instant, sleep_until};

use crate::config::{SurrealConfig, SurrealConfigError};
use crate::error::{approval_required_error, sanitize_message};
use crate::query::{
    BoundSurrealQuery, SurrealQuery, canonical_args_hash, decode_cursor, encode_cursor,
    parse_positive_u32, parse_strict_args, query_hash, reject_raw_query_keys,
    resolve_table_for_read,
};
use crate::schema::{SurrealSchema, SurrealTableKind};
use crate::transport::{
    GapNetSurrealTransport, SurrealStatementResult, SurrealTransport, extract_final_result,
    result_as_rows,
};

const SATURATED_RETRY_AFTER_MS: u32 = 100;
const IDEMPOTENCY_TTL: Duration = Duration::from_secs(24 * 60 * 60);
const IDEMPOTENCY_MAX_ENTRIES: usize = 4096;
const APPROVAL_REPLAY_MAX_ENTRIES: usize = 4096;
const MAX_SKETCH_SAMPLE: u32 = 100_000;
const DEFAULT_SKETCH_K: u32 = 1024;
const APPROVAL_PROOF_DOMAIN: &[u8] = b"gap-approval-v1";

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

/// RAII stream wrapper holding an in-flight semaphore permit until dropped (`NGC-071`, `INV-12`).
struct ForeachTarget {
    table_name: String,
    is_get_op: bool,
    selected_cols: Vec<String>,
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

#[derive(Clone)]
struct CachedMutation {
    args_hash: [u8; 32],
    response: MutateResponse,
    recorded_at: SystemTime,
}

#[derive(Default)]
struct IdempotencyCache {
    entries: BTreeMap<(String, String, String), CachedMutation>,
    order: VecDeque<(String, String, String)>,
}

impl IdempotencyCache {
    fn lookup(
        &mut self,
        key: &(String, String, String),
        args_hash: [u8; 32],
        now: SystemTime,
    ) -> NgcResult<Option<MutateResponse>> {
        self.evict_expired(now);
        let Some(cached) = self.entries.get(key) else {
            return Ok(None);
        };
        if cached.args_hash != args_hash {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::Conflict,
                "idempotency_key reused with different mutation arguments (NGC-030)",
            ));
        }
        let mut resp = cached.response.clone();
        resp.was_replayed = true;
        Ok(Some(resp))
    }

    fn insert(
        &mut self,
        key: (String, String, String),
        args_hash: [u8; 32],
        response: MutateResponse,
        now: SystemTime,
    ) {
        self.evict_expired(now);
        while self.entries.len() >= IDEMPOTENCY_MAX_ENTRIES {
            if let Some(oldest) = self.order.pop_front() {
                self.entries.remove(&oldest);
            } else {
                break;
            }
        }
        if !self.entries.contains_key(&key) {
            self.order.push_back(key.clone());
        }
        self.entries.insert(
            key,
            CachedMutation {
                args_hash,
                response,
                recorded_at: now,
            },
        );
    }

    fn evict_expired(&mut self, now: SystemTime) {
        while let Some(front) = self.order.front() {
            let expired = self.entries.get(front).is_some_and(|e| {
                now.duration_since(e.recorded_at).unwrap_or_default() >= IDEMPOTENCY_TTL
            });
            if expired {
                if let Some(k) = self.order.pop_front() {
                    self.entries.remove(&k);
                }
            } else {
                break;
            }
        }
    }
}

#[derive(Default)]
struct TenantApprovalBucket {
    seen: BTreeMap<String, (String, SystemTime)>,
    order: VecDeque<String>,
}

#[derive(Default)]
struct ApprovalReplayCache {
    tenants: BTreeMap<String, TenantApprovalBucket>,
}

impl ApprovalReplayCache {
    fn check_and_record(
        &mut self,
        tenant_id: &str,
        approval_id: &str,
        idempotency_key: &str,
        now: SystemTime,
    ) -> NgcResult<()> {
        let bucket = self.tenants.entry(tenant_id.to_owned()).or_default();
        while let Some(front) = bucket.order.front() {
            let expired = bucket.seen.get(front).is_some_and(|(_, ts)| {
                now.duration_since(*ts).unwrap_or_default() >= IDEMPOTENCY_TTL
            });
            if expired {
                if let Some(k) = bucket.order.pop_front() {
                    bucket.seen.remove(&k);
                }
            } else {
                break;
            }
        }
        if let Some((prior_key, _)) = bucket.seen.get(approval_id) {
            if prior_key != idempotency_key || idempotency_key.is_empty() {
                return Err(approval_required_error(
                    "ApprovalProof replay rejected across distinct operations (NGC-032)",
                ));
            }
            return Ok(());
        }
        while bucket.seen.len() >= APPROVAL_REPLAY_MAX_ENTRIES {
            if let Some(oldest) = bucket.order.pop_front() {
                bucket.seen.remove(&oldest);
            } else {
                break;
            }
        }
        bucket.order.push_back(approval_id.to_owned());
        bucket
            .seen
            .insert(approval_id.to_owned(), (idempotency_key.to_owned(), now));
        Ok(())
    }
}

fn generate_ephemeral_cursor_key() -> [u8; 32] {
    let a = *uuid::Uuid::new_v4().as_bytes();
    let b = *uuid::Uuid::new_v4().as_bytes();
    let mut key = [0_u8; 32];
    key[..16].copy_from_slice(&a);
    key[16..].copy_from_slice(&b);
    key
}

struct SurrealShared<T> {
    config: SurrealConfig,
    transport: T,
    redactor: Arc<Redactor>,
    cursor_key: [u8; 32],
    schema: Mutex<SurrealSchema>,
    description: Mutex<ConnectorDescription>,
    in_flight_gate: Arc<Semaphore>,
    idempotency: Mutex<IdempotencyCache>,
    approval_replay: Mutex<ApprovalReplayCache>,
}

impl<T: SurrealTransport> SurrealShared<T> {
    async fn execute_bound(
        &self,
        bound: &BoundSurrealQuery,
        scope: &CallScope,
    ) -> NgcResult<Vec<Map<String, Value>>> {
        let results = self.execute_raw(&bound.sql, &bound.params, scope).await?;
        let val = extract_final_result(results, &self.redactor, Some(&self.config.endpoint))?;
        result_as_rows(val, &self.redactor, Some(&self.config.endpoint))
    }

    async fn execute_raw(
        &self,
        sql: &str,
        params: &BTreeMap<String, Value>,
        scope: &CallScope,
    ) -> NgcResult<Vec<SurrealStatementResult>> {
        check_scope(scope)?;
        let op_deadline = Instant::now() + self.config.request_timeout;
        let effective_deadline = scope.deadline.min(op_deadline);
        let mut call_scope = scope.clone();
        call_scope.deadline = effective_deadline;

        tokio::select! {
            biased;
            () = scope.cancel.cancelled() => {
                Err(NgcErrorInfo::new(NgcErrorCode::Cancelled, "call cancelled"))
            }
            () = sleep_until(effective_deadline) => {
                Err(NgcErrorInfo::new(NgcErrorCode::DeadlineExceeded, "SurrealDB call deadline exceeded"))
            }
            res = self.transport.execute_sql(sql, params, &call_scope) => {
                res.map_err(|err| sanitize_ngc_error(err, &self.redactor, Some(&self.config.endpoint)))
            }
        }
    }
}

/// BSL-free SurrealDB 3.x HTTP `/sql` Native Graph Connector (`L4`, `DATA-007`..`DATA-011`).
pub struct SurrealConnector<T: SurrealTransport = GapNetSurrealTransport> {
    shared: Arc<SurrealShared<T>>,
}

impl<T: SurrealTransport> Clone for SurrealConnector<T> {
    fn clone(&self) -> Self {
        Self {
            shared: Arc::clone(&self.shared),
        }
    }
}

impl<T: SurrealTransport> fmt::Debug for SurrealConnector<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SurrealConnector")
            .field("branch_id", &self.shared.config.branch_id)
            .field("namespace", &self.shared.config.namespace)
            .field("database", &self.shared.config.database)
            .field("read_only", &self.shared.config.read_only)
            .finish_non_exhaustive()
    }
}

impl SurrealConnector<GapNetSurrealTransport> {
    /// Connects a [`SurrealConnector`] over [`GapNetSurrealTransport`] (`gap_net::HttpClient`),
    /// resolving credentials from `vault` and registering secrets in `redactor` (`DATA-007`, `ADR-033`, `SEC-041`).
    pub fn connect(
        config: SurrealConfig,
        vault: &dyn Vault,
        redactor: Arc<Redactor>,
    ) -> NgcResult<Self> {
        let transport = GapNetSurrealTransport::from_config(&config, vault, Arc::clone(&redactor))?;
        Self::with_redactor(config, transport, Arc::clone(&redactor)).map_err(|err| {
            NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                sanitize_message(&err.to_string(), &redactor, None),
            )
        })
    }
}

impl<T: SurrealTransport + 'static> SurrealConnector<T> {
    /// Validates `config` and constructs a [`SurrealConnector`] over `transport`.
    ///
    /// # Errors
    ///
    /// Returns [`SurrealConfigError`] when `config` fails validation.
    pub fn new(config: SurrealConfig, transport: T) -> Result<Self, SurrealConfigError> {
        Self::with_redactor(config, transport, Arc::new(Redactor::new()))
    }

    /// Validates `config` and constructs a [`SurrealConnector`] with a shared [`Redactor`].
    ///
    /// # Errors
    ///
    /// Returns [`SurrealConfigError`] when `config` fails validation.
    pub fn with_redactor(
        config: SurrealConfig,
        transport: T,
        redactor: Arc<Redactor>,
    ) -> Result<Self, SurrealConfigError> {
        config.validate()?;
        let schema = SurrealSchema::from_config(&config);
        let description = build_description(&config, &schema);
        let permits = usize::try_from(config.max_in_flight.max(1)).unwrap_or(usize::MAX);
        let cursor_key = config
            .cursor_key
            .unwrap_or_else(generate_ephemeral_cursor_key);
        Ok(Self {
            shared: Arc::new(SurrealShared {
                config,
                transport,
                redactor,
                cursor_key,
                schema: Mutex::new(schema),
                description: Mutex::new(description),
                in_flight_gate: Arc::new(Semaphore::new(permits)),
                idempotency: Mutex::new(IdempotencyCache::default()),
                approval_replay: Mutex::new(ApprovalReplayCache::default()),
            }),
        })
    }

    /// Replaces the initial schema catalog and recomputes the cached [`ConnectorDescription`].
    #[must_use]
    pub fn with_schema(self, schema: SurrealSchema) -> Self {
        let desc = build_description(&self.shared.config, &schema);
        if let Ok(mut s_guard) = self.shared.schema.lock() {
            *s_guard = schema;
        }
        if let Ok(mut d_guard) = self.shared.description.lock() {
            *d_guard = desc;
        }
        self
    }

    /// Returns the configured branch/connector identifier.
    #[must_use]
    pub fn branch_id(&self) -> &str {
        &self.shared.config.branch_id
    }

    /// Returns the connector configuration.
    #[must_use]
    pub fn config(&self) -> &SurrealConfig {
        &self.shared.config
    }

    /// Borrows the underlying [`SurrealTransport`].
    #[must_use]
    pub fn transport(&self) -> &T {
        &self.shared.transport
    }

    /// Returns a snapshot of the current [`SurrealSchema`].
    pub fn schema_snapshot(&self) -> NgcResult<SurrealSchema> {
        self.shared
            .schema
            .lock()
            .map(|g| g.clone())
            .map_err(|_| NgcErrorInfo::new(NgcErrorCode::Internal, "schema mutex poisoned"))
    }

    /// Returns a snapshot of the current [`ConnectorDescription`].
    pub fn description_snapshot(&self) -> NgcResult<ConnectorDescription> {
        self.shared
            .description
            .lock()
            .map(|g| g.clone())
            .map_err(|_| NgcErrorInfo::new(NgcErrorCode::Internal, "description mutex poisoned"))
    }

    fn acquire_permit(&self) -> NgcResult<OwnedSemaphorePermit> {
        Arc::clone(&self.shared.in_flight_gate)
            .try_acquire_owned()
            .map_err(|_| {
                NgcErrorInfo::new(
                    NgcErrorCode::ResourceExhausted,
                    "SurrealDB connector max_in_flight capacity exhausted",
                )
                .with_retry(true, SATURATED_RETRY_AFTER_MS)
            })
    }

    fn start_foreach(
        &self,
        target: ForeachTarget,
        request: QueryRequest,
        schema: &SurrealSchema,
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
        if request.predicate.is_some() {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "predicate cannot be combined with foreach",
            ));
        }

        let tenant_id = SurrealQuery::require_tenant_id(scope)?;
        let tbl = resolve_table_for_read(&self.shared.config, schema, &target.table_name)?.clone();
        let is_get_op = target.is_get_op;
        let selected_cols = target.selected_cols;
        let static_args = parse_strict_args(request.arguments.as_ref())?;
        reject_raw_query_keys(&static_args)?;

        let batch_cap = usize::try_from(self.shared.config.max_batch_size)
            .unwrap_or(1)
            .max(1);
        let in_flight_cap = usize::try_from(self.shared.config.max_in_flight)
            .unwrap_or(1)
            .max(1);
        let foreach_cfg = ForeachConfig::new(batch_cap, in_flight_cap);

        let shared = Arc::clone(&self.shared);
        let schema_owned = schema.clone();
        let scope_owned = scope.clone();
        let upstream_calls = Arc::new(AtomicU32::new(0));
        let calls_for_complete = Arc::clone(&upstream_calls);

        let run = foreach(request.foreach, foreach_cfg, scope, move |var_structs| {
            let shared = Arc::clone(&shared);
            let tbl = tbl.clone();
            let schema_owned = schema_owned.clone();
            let static_args = static_args.clone();
            let scope_owned = scope_owned.clone();
            let selected_cols = selected_cols.clone();
            let tenant_id = tenant_id.clone();
            let upstream_calls = Arc::clone(&upstream_calls);

            async move {
                let mut outcomes: Vec<Option<NgcResult<SlotRows>>> = vec![None; var_structs.len()];
                let mut valid_slots: Vec<(usize, String, Value)> =
                    Vec::with_capacity(var_structs.len());

                for (pos, vars) in var_structs.iter().enumerate() {
                    let parsed = (|| -> NgcResult<(String, Value)> {
                        let var_map = parse_strict_args(Some(vars))?;
                        reject_raw_query_keys(&var_map)?;
                        let mut merged = static_args.clone();
                        for (k, v) in var_map {
                            merged.insert(k, v);
                        }
                        if let Some(t_val) = merged.remove(&shared.config.tenant_field)
                            && t_val.as_str() != Some(tenant_id.as_str())
                        {
                            return Err(NgcErrorInfo::new(
                                NgcErrorCode::PermissionDenied,
                                "caller cannot override tenant isolation field (INV-09)",
                            ));
                        }
                        let (key_field, key_val) =
                            extract_foreach_key(&tbl, &shared.config.tenant_field, &merged)?;
                        Ok((key_field, key_val))
                    })();
                    match parsed {
                        Ok((kf, kv)) => valid_slots.push((pos, kf, kv)),
                        Err(err) => outcomes[pos] = Some(Err(err)),
                    }
                }

                // Group valid slots by join key column so each distinct key batch executes a single
                // `WHERE tenant_id = $tenant_id AND <key> INSIDE $ids LIMIT $p_limit;` call.
                let mut by_key_field: BTreeMap<String, Vec<(usize, Value)>> = BTreeMap::new();
                for (pos, kf, kv) in valid_slots {
                    by_key_field.entry(kf).or_default().push((pos, kv));
                }

                for (key_field, entries) in by_key_field {
                    let per_slot_cap = if is_get_op {
                        1_usize
                    } else {
                        usize::try_from(shared.config.max_rows)
                            .unwrap_or(1_000)
                            .max(1)
                    };
                    let max_rows_usize = usize::try_from(shared.config.max_rows)
                        .unwrap_or(1_000)
                        .max(1);
                    let batch_row_cap = entries.len().saturating_mul(per_slot_cap);
                    let batch_limit = if batch_row_cap < max_rows_usize {
                        batch_row_cap.saturating_add(1).min(max_rows_usize)
                    } else {
                        max_rows_usize
                    };
                    let key_values: Vec<Value> = entries.iter().map(|(_, v)| v.clone()).collect();

                    let bound = match SurrealQuery::compile_foreach_batch(
                        &shared.config,
                        &schema_owned,
                        &tbl.name,
                        &key_field,
                        key_values.clone(),
                        &selected_cols,
                        batch_limit,
                        &scope_owned,
                    ) {
                        Ok(b) => b,
                        Err(err) => {
                            for (pos, _) in entries {
                                outcomes[pos] = Some(Err(err.clone()));
                            }
                            continue;
                        }
                    };

                    upstream_calls.fetch_add(1, Ordering::AcqRel);
                    let rows = match shared.execute_bound(&bound, &scope_owned).await {
                        Ok(r) => r,
                        Err(err) => {
                            if matches!(
                                err.code,
                                NgcErrorCode::Cancelled | NgcErrorCode::DeadlineExceeded
                            ) {
                                return Err(err);
                            }
                            for (pos, _) in entries {
                                outcomes[pos] = Some(Err(err.clone()));
                            }
                            continue;
                        }
                    };

                    if let Err(err) =
                        verify_rows_tenant(&rows, &shared.config.tenant_field, &tenant_id)
                    {
                        for (pos, _) in entries {
                            outcomes[pos] = Some(Err(err.clone()));
                        }
                        continue;
                    }

                    let upstream_truncated = if batch_row_cap < max_rows_usize {
                        rows.len() > batch_row_cap
                    } else {
                        rows.len() >= max_rows_usize
                    };
                    let keys: Vec<CanonicalKey> = key_values
                        .iter()
                        .map(CanonicalKey::from_json_value)
                        .collect();
                    let partitioned = partition_by_key(
                        &keys,
                        rows,
                        |row| row.get(&key_field).map(CanonicalKey::from_json_value),
                        |row| project_row_to_struct(row, &selected_cols),
                        PartitionOptions {
                            per_slot_cap: Some(per_slot_cap),
                            upstream_truncated,
                            fail_unverified_trailing_slots: !is_get_op,
                        },
                    );
                    for ((pos, _), slot_res) in entries.into_iter().zip(partitioned) {
                        outcomes[pos] = Some(slot_res);
                    }
                }

                let finalized = outcomes
                    .into_iter()
                    .map(|opt| {
                        opt.unwrap_or_else(|| {
                            Err(NgcErrorInfo::new(
                                NgcErrorCode::Internal,
                                "unpopulated foreach slot",
                            ))
                        })
                    })
                    .collect();
                Ok(finalized)
            }
        })?;

        let inner = run
            .with_upstream_calls(calls_for_complete)
            .into_bounded_query_stream(self.shared.config.max_response_bytes);

        Ok(Box::pin(GuardedQueryStream {
            inner,
            _permit: permit,
        }))
    }

    fn compile_query_plan(
        &self,
        request: &QueryRequest,
        schema: &SurrealSchema,
        scope: &CallScope,
    ) -> NgcResult<(BoundSurrealQuery, Vec<String>, bool, usize, String)> {
        let tenant_id = SurrealQuery::require_tenant_id(scope)?;
        let args = parse_strict_args(request.arguments.as_ref())?;
        reject_raw_query_keys(&args)?;

        if request.operation == "traverse" || request.operation.starts_with("traverse_") {
            if request.predicate.is_some() {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    "predicate is not supported on traverse operations",
                ));
            }
            if !request.order_by.is_empty() {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    "order_by is not supported on traverse operations",
                ));
            }
            if let Some(ref page) = request.page
                && (!page.cursor.is_empty() || page.offset > 0)
            {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    "cursor/offset pagination is not supported on traverse operations",
                ));
            }
            let mut trav_req = SurrealQuery::parse_traversal_request(&request.operation, &args)?;
            if trav_req.limit.is_none()
                && let Some(ref page) = request.page
                && page.limit > 0
            {
                trav_req.limit = Some(page.limit);
            }
            let bound = SurrealQuery::compile_relate_traversal(
                &self.shared.config,
                schema,
                &trav_req,
                scope,
            )?;
            return Ok((bound, Vec::new(), false, 0, String::new()));
        }

        if let Some(table_name) = request.operation.strip_prefix("get_") {
            if request.predicate.is_some() {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    "predicate is not supported on get operations",
                ));
            }
            if !request.order_by.is_empty() {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    "order_by is not supported on get operations",
                ));
            }
            if let Some(ref page) = request.page
                && (!page.cursor.is_empty() || page.limit > 0 || page.offset > 0)
            {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    "pagination is not supported on get operations",
                ));
            }
            let tbl = resolve_table_for_read(&self.shared.config, schema, table_name)?;
            let selected_cols = extract_selection(
                tbl,
                request.selection.as_ref(),
                &self.shared.config.tenant_field,
            )?;
            for k in args.keys() {
                if k != "id" && k != &self.shared.config.tenant_field {
                    return Err(NgcErrorInfo::new(
                        NgcErrorCode::InvalidArgument,
                        format!("unknown get argument `{k}`"),
                    ));
                }
            }
            if let Some(t_val) = args.get(&self.shared.config.tenant_field)
                && t_val.as_str() != Some(tenant_id.as_str())
            {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::PermissionDenied,
                    "caller cannot override tenant isolation field (INV-09)",
                ));
            }
            let id_val = args.get("id").cloned().ok_or_else(|| {
                NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    "missing required `id` argument",
                )
            })?;
            let bound = SurrealQuery::compile_get_by_id(
                &self.shared.config,
                schema,
                table_name,
                id_val,
                &selected_cols,
                scope,
            )?;
            return Ok((bound, selected_cols, false, 0, String::new()));
        }

        if let Some(table_name) = request.operation.strip_prefix("list_") {
            let tbl = resolve_table_for_read(&self.shared.config, schema, table_name)?;
            let selected_cols = extract_selection(
                tbl,
                request.selection.as_ref(),
                &self.shared.config.tenant_field,
            )?;
            let q_hash = query_hash(request);

            let mut offset = 0_usize;
            let mut requested_limit: Option<u32> = None;

            if let Some(limit_val) = args.get("limit")
                && !limit_val.is_null()
            {
                requested_limit = Some(parse_positive_u32(limit_val, "limit")?);
            }
            if let Some(cursor_val) = args.get("cursor").and_then(Value::as_str)
                && !cursor_val.is_empty()
            {
                offset = decode_cursor(
                    &request.operation,
                    &q_hash,
                    &tenant_id,
                    cursor_val,
                    &self.shared.cursor_key,
                )?;
            }

            if let Some(ref page) = request.page {
                if !page.cursor.is_empty() {
                    offset = decode_cursor(
                        &request.operation,
                        &q_hash,
                        &tenant_id,
                        &page.cursor,
                        &self.shared.cursor_key,
                    )?;
                } else if page.offset > 0 {
                    offset = usize::try_from(page.offset).unwrap_or(usize::MAX);
                }
                if page.limit > 0 {
                    requested_limit = Some(page.limit);
                }
            }

            let order: Vec<(String, bool)> = request
                .order_by
                .iter()
                .map(|o| (o.path.clone(), o.descending))
                .collect();

            let bound = SurrealQuery::compile_list(
                &self.shared.config,
                schema,
                &request.operation,
                table_name,
                Some(&args),
                request.predicate.as_ref(),
                &order,
                &selected_cols,
                requested_limit,
                offset,
                scope,
            )?;
            return Ok((bound, selected_cols, true, offset, q_hash));
        }

        if is_mutation_op(&request.operation) {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                format!(
                    "operation `{}` is a mutation and must be invoked via Mutate",
                    request.operation
                ),
            ));
        }

        Err(NgcErrorInfo::new(
            NgcErrorCode::NotFound,
            format!("unknown SurrealDB query operation `{}`", request.operation),
        ))
    }
}

impl<T: SurrealTransport + 'static> Connector for SurrealConnector<T> {
    async fn describe(
        &self,
        request: DescribeRequest,
        scope: CallScope,
    ) -> NgcResult<DescribeResponse> {
        check_scope(&scope)?;
        let _permit = self.acquire_permit()?;

        let introspected = SurrealSchema::introspect(
            &self.shared.transport,
            &self.shared.config,
            &scope,
            &self.shared.redactor,
        )
        .await?;
        let new_desc = build_description(&self.shared.config, &introspected);

        {
            let mut s_guard =
                self.shared.schema.lock().map_err(|_| {
                    NgcErrorInfo::new(NgcErrorCode::Internal, "schema mutex poisoned")
                })?;
            *s_guard = introspected;
        }
        {
            let mut d_guard = self.shared.description.lock().map_err(|_| {
                NgcErrorInfo::new(NgcErrorCode::Internal, "description mutex poisoned")
            })?;
            *d_guard = new_desc.clone();
        }

        if !request.known_spec_hash.is_empty() && request.known_spec_hash == new_desc.spec_hash {
            return Ok(DescribeResponse {
                not_modified: true,
                description: None,
            });
        }
        Ok(DescribeResponse {
            not_modified: false,
            description: Some(new_desc),
        })
    }

    async fn query(
        &self,
        request: QueryRequest,
        scope: CallScope,
    ) -> NgcResult<BoxStream<QueryResponse>> {
        check_scope(&scope)?;
        let tenant_id = SurrealQuery::require_tenant_id(&scope)?;

        if !request.as_of.is_empty() {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "as_of time travel is not supported by SurrealDB connector",
            ));
        }

        let permit = self.acquire_permit()?;
        if request.operation == "surreal_ping" && request.foreach.is_empty() {
            let started = Instant::now();
            let health = self.health(HealthRequest::default(), scope).await?;
            let ok = health.status == ServingStatus::Serving as i32;
            let mut row = Map::new();
            row.insert("surreal_ping".to_owned(), Value::Bool(ok));
            let latency_us = u32::try_from(started.elapsed().as_micros()).unwrap_or(u32::MAX);
            let stream_out: BoxStream<QueryResponse> = Box::pin(stream::iter(vec![
                Ok(QueryResponse {
                    chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                        foreach_index: 0,
                        rows: vec![json_map_to_prost_struct(&row)],
                        last_for_index: true,
                        error: None,
                    })),
                }),
                Ok(QueryResponse {
                    chunk: Some(query_response::Chunk::Complete(Complete {
                        next_cursor: String::new(),
                        truncated: false,
                        rows_total: 1,
                        upstream_calls: 1,
                        latency_us,
                    })),
                }),
            ]));
            return Ok(Box::pin(GuardedQueryStream {
                inner: stream_out,
                _permit: permit,
            }));
        }
        let schema = self.schema_snapshot()?;

        if !request.foreach.is_empty() {
            let (table_name, is_get_op) = if let Some(t) = request.operation.strip_prefix("get_") {
                (t.to_owned(), true)
            } else if let Some(t) = request.operation.strip_prefix("list_") {
                (t.to_owned(), false)
            } else if is_mutation_op(&request.operation) {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    format!(
                        "operation `{}` is a mutation and must be invoked via Mutate",
                        request.operation
                    ),
                ));
            } else if request.operation == "traverse" || request.operation.starts_with("traverse_")
            {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    "foreach batching is only supported on table get/list operations",
                ));
            } else {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::NotFound,
                    format!("unknown SurrealDB query operation `{}`", request.operation),
                ));
            };

            let tbl = resolve_table_for_read(&self.shared.config, &schema, &table_name)?;
            let selected_cols = extract_selection(
                tbl,
                request.selection.as_ref(),
                &self.shared.config.tenant_field,
            )?;
            return self.start_foreach(
                ForeachTarget {
                    table_name,
                    is_get_op,
                    selected_cols,
                },
                request,
                &schema,
                &scope,
                permit,
            );
        }

        let (bound, selected_cols, is_list, start_offset, q_hash) =
            self.compile_query_plan(&request, &schema, &scope)?;
        let shared = Arc::clone(&self.shared);
        let op_name = request.operation;
        let max_response_bytes = self.shared.config.max_response_bytes;

        let started = Instant::now();
        let rows = shared.execute_bound(&bound, &scope).await?;
        verify_rows_tenant(&rows, &shared.config.tenant_field, &tenant_id)?;

        let effective_limit = usize::try_from(bound.effective_limit).unwrap_or(usize::MAX);
        let mut structs: Vec<prost_types::Struct> = rows
            .into_iter()
            .take(effective_limit)
            .map(|r| project_row_to_struct(r, &selected_cols))
            .collect();

        let hit_limit = is_list && structs.len() >= effective_limit;
        let truncated_by_bytes = truncate_rows_to_byte_cap(&mut structs, max_response_bytes);
        let emitted = structs.len();
        let rows_total = u64::try_from(emitted).unwrap_or(u64::MAX);

        let next_cursor = if is_list && (hit_limit || (truncated_by_bytes && emitted > 0)) {
            encode_cursor(
                &op_name,
                &q_hash,
                &tenant_id,
                start_offset.saturating_add(emitted),
                &shared.cursor_key,
            )?
        } else {
            String::new()
        };

        let latency_us = u32::try_from(started.elapsed().as_micros()).unwrap_or(u32::MAX);
        let items = vec![
            Ok(QueryResponse {
                chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                    foreach_index: 0,
                    rows: structs,
                    last_for_index: true,
                    error: None,
                })),
            }),
            Ok(QueryResponse {
                chunk: Some(query_response::Chunk::Complete(Complete {
                    next_cursor,
                    truncated: bound.truncated_by_cap || truncated_by_bytes,
                    rows_total,
                    upstream_calls: 1,
                    latency_us,
                })),
            }),
        ];

        let inner: BoxStream<QueryResponse> = Box::pin(stream::iter(items));
        Ok(Box::pin(GuardedQueryStream {
            inner,
            _permit: permit,
        }))
    }

    async fn mutate(&self, request: MutateRequest, scope: CallScope) -> NgcResult<MutateResponse> {
        check_scope(&scope)?;
        let tenant_id = SurrealQuery::require_tenant_id(&scope)?;

        if self.shared.config.read_only {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::PermissionDenied,
                "SurrealDB connector is configured read_only = true",
            ));
        }

        let _permit = self.acquire_permit()?;
        if !is_mutation_op(&request.operation) {
            if request.operation.starts_with("get_")
                || request.operation.starts_with("list_")
                || request.operation == "traverse"
                || request.operation.starts_with("traverse_")
            {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    format!(
                        "operation `{}` is a read-only query and must be invoked via Query",
                        request.operation
                    ),
                ));
            }
            return Err(NgcErrorInfo::new(
                NgcErrorCode::NotFound,
                format!(
                    "unknown SurrealDB mutation operation `{}`",
                    request.operation
                ),
            ));
        }

        let schema = self.schema_snapshot()?;
        let args = parse_strict_args(request.arguments.as_ref())?;
        let bound = SurrealQuery::compile_mutation(
            &self.shared.config,
            &schema,
            &request.operation,
            &args,
            &scope,
        )?;

        if request.dry_run {
            let mut report = Map::new();
            report.insert("dryRun".to_owned(), Value::Bool(true));
            report.insert(
                "operation".to_owned(),
                Value::String(request.operation.clone()),
            );
            report.insert("table".to_owned(), Value::String(bound.table));
            report.insert("sql".to_owned(), Value::String(bound.sql));
            report.insert(
                "parameterNames".to_owned(),
                Value::Array(bound.params.keys().cloned().map(Value::String).collect()),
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

        let idempotency_key = request
            .ctx
            .as_ref()
            .map(|c| c.idempotency_key.trim().to_owned())
            .unwrap_or_default();
        if idempotency_key.is_empty() {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "SurrealDB mutation requires a non-empty idempotency_key (NGC-030, DATA-011)",
            ));
        }
        let args_hash = canonical_args_hash(&request.operation, &Value::Object(args));

        let cache_key = (
            tenant_id.clone(),
            request.operation.clone(),
            idempotency_key.clone(),
        );
        {
            let mut guard = self.shared.idempotency.lock().map_err(|_| {
                NgcErrorInfo::new(NgcErrorCode::Internal, "idempotency mutex poisoned")
            })?;
            if let Some(replayed) = guard.lookup(&cache_key, args_hash, SystemTime::now())? {
                return Ok(replayed);
            }
        }

        let Some(ref verifying_key) = self.shared.config.approval_verifying_key else {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::FailedPrecondition,
                "approval_verifying_key must be configured to verify SurrealDB ApprovalProof (NGC-032, DATA-011)",
            ));
        };

        let proof = request.approval.as_ref().ok_or_else(|| {
            approval_required_error(format!(
                "SurrealDB mutation `{}` requires an ApprovalProof (NGC-032)",
                request.operation
            ))
        })?;
        validate_approval_proof(
            verifying_key,
            proof,
            &tenant_id,
            &request.operation,
            args_hash,
            &idempotency_key,
            &self.shared.approval_replay,
        )?;

        let rows = self.shared.execute_bound(&bound, &scope).await?;
        verify_rows_tenant(&rows, &self.shared.config.tenant_field, &tenant_id)?;

        let mut result_map = Map::new();
        if request.operation.starts_with("delete_") {
            result_map.insert("deleted".to_owned(), json!(rows.len()));
        } else if let Some(first) = rows.into_iter().next() {
            result_map = first;
        } else if request.operation.starts_with("update_") {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::NotFound,
                format!("SurrealDB mutation `{}` matched 0 rows", request.operation),
            ));
        }

        let resp = MutateResponse {
            result: Some(json_map_to_prost_struct(&result_map)),
            outcome: MutationOutcome::OutcomeApplied as i32,
            was_replayed: false,
            compensation_token: String::new(),
            error: None,
            dry_run_report: None,
        };

        {
            let mut guard = self.shared.idempotency.lock().map_err(|_| {
                NgcErrorInfo::new(NgcErrorCode::Internal, "idempotency mutex poisoned")
            })?;
            guard.insert(cache_key, args_hash, resp.clone(), SystemTime::now());
        }

        Ok(resp)
    }

    async fn sketch(&self, request: SketchRequest, scope: CallScope) -> NgcResult<SketchResponse> {
        check_scope(&scope)?;
        let tenant_id = SurrealQuery::require_tenant_id(&scope)?;
        let table_name = request
            .operation
            .strip_prefix("get_")
            .or_else(|| request.operation.strip_prefix("list_"))
            .ok_or_else(|| {
                NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    format!(
                        "sketch requires a read get/list operation, got `{}`",
                        request.operation
                    ),
                )
            })?;
        if request.field_path.trim().is_empty() {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "sketch `field_path` must not be empty",
            ));
        }
        let sample = if request.sample_size == 0 {
            MAX_SKETCH_SAMPLE
        } else {
            request.sample_size.min(MAX_SKETCH_SAMPLE)
        };
        let bottom_k = if request.bottom_k == 0 {
            DEFAULT_SKETCH_K
        } else {
            request.bottom_k
        };

        let _permit = self.acquire_permit()?;
        let schema = self.schema_snapshot()?;
        let args = parse_strict_args(request.arguments.as_ref())?;
        let fetch_cap = sample.saturating_add(1);
        let bound = SurrealQuery::compile_sketch_sample(
            &self.shared.config,
            &schema,
            table_name,
            &request.field_path,
            Some(&args),
            fetch_cap,
            &scope,
        )?;
        let rows = self.shared.execute_bound(&bound, &scope).await?;
        verify_rows_tenant(&rows, &self.shared.config.tenant_field, &tenant_id)?;
        compute_sketch(&rows, &request.field_path, &request.salt, bottom_k, sample)
    }

    async fn health(&self, _request: HealthRequest, scope: CallScope) -> NgcResult<HealthResponse> {
        check_scope(&scope)?;
        let _permit = self.acquire_permit()?;
        let empty = BTreeMap::new();
        let res = self
            .shared
            .execute_raw("RETURN true;", &empty, &scope)
            .await?;
        let _ = extract_final_result(
            res,
            &self.shared.redactor,
            Some(&self.shared.config.endpoint),
        )?;
        Ok(HealthResponse {
            status: ServingStatus::Serving as i32,
            version: NGC_WIRE_VERSION.to_owned(),
            details: None,
        })
    }

    async fn explain(&self, request: QueryRequest, scope: CallScope) -> NgcResult<ExplainResponse> {
        check_scope(&scope)?;
        if !self.shared.config.supports_explain {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::Unimplemented,
                "Explain is disabled on this SurrealDB connector",
            ));
        }
        let schema = self.schema_snapshot()?;
        let (bound, _, _, _, _) = self.compile_query_plan(&request, &schema, &scope)?;
        let mut details = Map::new();
        details.insert("table".to_owned(), Value::String(bound.table));
        details.insert("tenantIsolated".to_owned(), Value::Bool(true));
        details.insert(
            "parameterNames".to_owned(),
            Value::Array(bound.params.keys().cloned().map(Value::String).collect()),
        );
        details.insert("effectiveLimit".to_owned(), json!(bound.effective_limit));
        Ok(ExplainResponse {
            native_query: bound.sql,
            details: Some(json_map_to_prost_struct(&details)),
        })
    }
}

fn is_mutation_op(op: &str) -> bool {
    op.starts_with("create_")
        || op.starts_with("update_")
        || op.starts_with("delete_")
        || op.starts_with("relate_")
}

fn sanitize_ngc_error(
    err: NgcErrorInfo,
    redactor: &Redactor,
    endpoint_hint: Option<&str>,
) -> NgcErrorInfo {
    let msg = sanitize_message(err.message(), redactor, endpoint_hint);
    let mut out = NgcErrorInfo::new(err.code, msg).with_retry(err.retryable, err.retry_after_ms);
    if let Some(details) = err.details {
        out = out.with_details(details);
    }
    out
}

fn extract_selection(
    tbl: &crate::schema::SurrealTable,
    selection: Option<&Selection>,
    tenant_field: &str,
) -> NgcResult<Vec<String>> {
    let Some(sel) = selection else {
        return Ok(Vec::new());
    };
    if sel.fields.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::with_capacity(sel.fields.len());
    let mut seen = BTreeSet::new();
    for field in &sel.fields {
        if !tbl.is_field_allowed(&field.name, tenant_field) {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                format!("unknown or disallowed selected field `{}`", field.name),
            ));
        }
        if !seen.insert(field.name.clone()) {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                format!("duplicate selected field `{}`", field.name),
            ));
        }
        out.push(field.name.clone());
    }
    Ok(out)
}

fn extract_foreach_key(
    tbl: &crate::schema::SurrealTable,
    tenant_field: &str,
    merged: &Map<String, Value>,
) -> NgcResult<(String, Value)> {
    if merged.is_empty() {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            "foreach VariableSet requires key argument",
        ));
    }
    if merged.len() > 1 {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            "foreach VariableSet must specify a single join key",
        ));
    }
    let Some((key, val)) = merged.iter().next() else {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            "foreach VariableSet requires key argument",
        ));
    };
    if !tbl.is_field_allowed(key, tenant_field) {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            format!("unknown or disallowed foreach key `{key}`"),
        ));
    }
    if val.is_null() || val.is_object() || val.is_array() {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            format!("foreach key `{key}` must be a non-null scalar"),
        ));
    }
    Ok((key.clone(), val.clone()))
}

fn verify_rows_tenant(
    rows: &[Map<String, Value>],
    tenant_field: &str,
    expected_tenant: &str,
) -> NgcResult<()> {
    for row in rows {
        let Some(t_val) = row.get(tenant_field) else {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::PermissionDenied,
                "SurrealDB record missing mandatory tenant field (INV-09)",
            ));
        };
        let matches = t_val.as_str().is_some_and(|s| s == expected_tenant);
        if !matches {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::PermissionDenied,
                "cross-tenant SurrealDB record blocked by tenant guard (INV-09)",
            ));
        }
    }
    Ok(())
}

fn project_row_to_struct(row: Map<String, Value>, selected: &[String]) -> prost_types::Struct {
    if selected.is_empty() {
        return json_map_to_prost_struct(&row);
    }
    let mut filtered = Map::with_capacity(selected.len());
    for col in selected {
        if let Some(v) = row.get(col) {
            filtered.insert(col.clone(), v.clone());
        }
    }
    json_map_to_prost_struct(&filtered)
}

fn validate_approval_proof(
    verifying_key: &Ed25519VerifyingKey,
    proof: &ApprovalProof,
    tenant_id: &str,
    expected_operation: &str,
    expected_args_hash: [u8; 32],
    expected_idempotency_key: &str,
    replay_cache: &Mutex<ApprovalReplayCache>,
) -> NgcResult<()> {
    let Some(decided_at) = proof.decided_at.as_ref() else {
        return Err(approval_required_error(
            "incomplete ApprovalProof metadata for SurrealDB mutation (NGC-032)",
        ));
    };
    if proof.approval_id.trim().is_empty()
        || proof.decided_by.trim().is_empty()
        || proof.signature.trim().is_empty()
    {
        return Err(approval_required_error(
            "incomplete ApprovalProof metadata for SurrealDB mutation (NGC-032)",
        ));
    }
    let now = SystemTime::now();
    let now_secs = now
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0_i64, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
    if now_secs.abs_diff(decided_at.seconds) > IDEMPOTENCY_TTL.as_secs() {
        return Err(approval_required_error(
            "ApprovalProof decided_at timestamp is stale or outside TTL (NGC-032)",
        ));
    }

    let raw_sig = base64url_decode(&proof.signature).map_err(|_| {
        approval_required_error("malformed ApprovalProof Ed25519 signature (NGC-032)")
    })?;
    let msg = approval_proof_signing_bytes(
        &proof.approval_id,
        &proof.decided_by,
        proof.decided_at.as_ref(),
        expected_operation,
        expected_args_hash,
        expected_idempotency_key,
    );
    verifying_key.verify(&msg, &raw_sig).map_err(|_| {
        approval_required_error(
            "invalid ApprovalProof signature or operation/arguments binding (NGC-032)",
        )
    })?;

    let mut guard = replay_cache
        .lock()
        .map_err(|_| NgcErrorInfo::new(NgcErrorCode::Internal, "approval replay mutex poisoned"))?;
    guard.check_and_record(tenant_id, &proof.approval_id, expected_idempotency_key, now)
}

fn approval_proof_signing_bytes(
    approval_id: &str,
    decided_by: &str,
    decided_at: Option<&prost_types::Timestamp>,
    operation: &str,
    args_hash: [u8; 32],
    idempotency_key: &str,
) -> Vec<u8> {
    let args_hex = hex_encode(&args_hash);
    let (secs, nanos) = decided_at.map_or((0_i64, 0_i32), |t| (t.seconds, t.nanos));
    let mut msg = Vec::with_capacity(
        APPROVAL_PROOF_DOMAIN.len()
            + approval_id.len()
            + decided_by.len()
            + operation.len()
            + args_hex.len()
            + idempotency_key.len()
            + 32,
    );
    msg.extend_from_slice(APPROVAL_PROOF_DOMAIN);
    msg.push(0);
    msg.extend_from_slice(approval_id.as_bytes());
    msg.push(0);
    msg.extend_from_slice(decided_by.as_bytes());
    msg.push(0);
    msg.extend_from_slice(&secs.to_le_bytes());
    msg.extend_from_slice(&nanos.to_le_bytes());
    msg.push(0);
    msg.extend_from_slice(operation.as_bytes());
    msg.push(0);
    msg.extend_from_slice(args_hex.as_bytes());
    msg.push(0);
    msg.extend_from_slice(idempotency_key.as_bytes());
    msg
}

fn compute_sketch(
    rows: &[Map<String, Value>],
    field_path: &str,
    salt: &[u8],
    bottom_k: u32,
    sample_size: u32,
) -> NgcResult<SketchResponse> {
    if bottom_k == 0 {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            "bottom_k must be >= 1",
        ));
    }
    let k = bottom_k as usize;
    let cap = sample_size.clamp(1, MAX_SKETCH_SAMPLE) as usize;
    let exact = rows.len() <= cap;

    let mut sample_count: u32 = 0;
    let mut null_count: u32 = 0;
    let mut hashes: BTreeSet<u64> = BTreeSet::new();
    let mut value_kind = "other".to_owned();

    for row in rows.iter().take(cap) {
        sample_count = sample_count.saturating_add(1);
        let Some(val) = row.get(field_path) else {
            null_count = null_count.saturating_add(1);
            continue;
        };
        let canonical = match val {
            Value::Null => {
                null_count = null_count.saturating_add(1);
                continue;
            }
            Value::Bool(b) => {
                value_kind = "other".to_owned();
                b.to_string()
            }
            Value::Number(num) => {
                if let Some(i) = num.as_i64() {
                    value_kind = "integer".to_owned();
                    i.to_string()
                } else if let Some(u) = num.as_u64() {
                    value_kind = "integer".to_owned();
                    u.to_string()
                } else if let Some(f) = num.as_f64() {
                    let norm = if f == 0.0 { 0.0 } else { f };
                    if norm.is_finite()
                        && norm.fract() == 0.0
                        && (-9_007_199_254_740_992.0..=9_007_199_254_740_992.0).contains(&norm)
                    {
                        value_kind = "integer".to_owned();
                        #[allow(clippy::cast_possible_truncation)]
                        let int_val = norm as i64;
                        int_val.to_string()
                    } else {
                        value_kind = "float".to_owned();
                        format!("{norm}")
                    }
                } else {
                    value_kind = "other".to_owned();
                    num.to_string()
                }
            }
            Value::String(s) => {
                value_kind = if looks_like_uuid(s) {
                    "uuid".to_owned()
                } else {
                    "string".to_owned()
                };
                s.clone()
            }
            Value::Array(_) | Value::Object(_) => {
                value_kind = "other".to_owned();
                val.to_string()
            }
        };

        let mut digest_input = Vec::with_capacity(salt.len() + canonical.len());
        digest_input.extend_from_slice(salt);
        digest_input.extend_from_slice(canonical.as_bytes());
        let hash = blake3_hash(&digest_input);
        let truncated = u64::from_le_bytes([
            hash[0], hash[1], hash[2], hash[3], hash[4], hash[5], hash[6], hash[7],
        ]);
        hashes.insert(truncated);
    }

    let distinct_estimate = u64::try_from(hashes.len()).unwrap_or(u64::MAX);
    let non_null = sample_count.saturating_sub(null_count);
    let null_ratio = if sample_count == 0 {
        0.0
    } else {
        f64::from(null_count) / f64::from(sample_count)
    };
    let uniqueness_ratio = if non_null == 0 {
        0.0
    } else {
        distinct_estimate as f64 / f64::from(non_null)
    };
    let bottom_k_hashes: Vec<u64> = hashes.into_iter().take(k).collect();

    Ok(SketchResponse {
        distinct_estimate,
        null_ratio,
        uniqueness_ratio,
        bottom_k_hashes,
        sample_count,
        value_kind,
        exact,
    })
}

fn looks_like_uuid(s: &str) -> bool {
    s.len() == 36
        && s.chars().enumerate().all(|(i, c)| {
            if i == 8 || i == 13 || i == 18 || i == 23 {
                c == '-'
            } else {
                c.is_ascii_hexdigit()
            }
        })
}

fn build_description(config: &SurrealConfig, schema: &SurrealSchema) -> ConnectorDescription {
    let schema_sdl = schema.build_sdl(config);
    let spec_hash = schema.compute_spec_hash(config, &schema_sdl);
    let operations = schema.build_operation_descriptors(config);
    let default_timeout_ms = u32::try_from(config.request_timeout.as_millis()).unwrap_or(30_000);

    let mut node_categories = vec!["surreal".to_owned()];
    let mut edge_predicates = Vec::new();
    for tbl in schema.tables.values() {
        match tbl.kind {
            SurrealTableKind::Document => node_categories.push(tbl.name.clone()),
            SurrealTableKind::Relation => edge_predicates.push(tbl.name.clone()),
        }
    }

    ConnectorDescription {
        connector_id: config.branch_id.clone(),
        connector_version: config.connector_version.clone(),
        ngc_version: NGC_WIRE_VERSION.to_owned(),
        protocol: Protocol::Custom as i32,
        spec_hash,
        capabilities: Some(Capabilities {
            foreach_batch: true,
            predicate_ops: vec![
                PredicateOp::PEq as i32,
                PredicateOp::PNe as i32,
                PredicateOp::PGt as i32,
                PredicateOp::PGte as i32,
                PredicateOp::PLt as i32,
                PredicateOp::PLte as i32,
                PredicateOp::PIn as i32,
                PredicateOp::PContains as i32,
                PredicateOp::PStartsWith as i32,
                PredicateOp::PExists as i32,
            ],
            order_by: true,
            pagination: PaginationKind::PaginationCursor as i32,
            native_traverse: true,
            subscribe: false,
            tasks: false,
            dry_run: !config.read_only,
            idempotency: !config.read_only,
            sketch: true,
            explain: config.supports_explain,
            as_of: false,
        }),
        limits: Some(Limits {
            max_batch_size: config.max_batch_size,
            max_in_flight: config.max_in_flight,
            max_page_size: config.max_rows,
            default_timeout_ms,
            max_response_bytes: config.max_response_bytes,
        }),
        schema_sdl,
        operations,
        meta: Some(MetaSummary {
            node_categories,
            edge_predicates,
            synopsis_hint: "SurrealDB 3.x HTTP/SQL multi-model document and graph connector"
                .to_owned(),
        }),
        auth: None,
    }
}
