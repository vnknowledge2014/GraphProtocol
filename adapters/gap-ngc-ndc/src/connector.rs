//! `NdcConnector<T>` implementing `gap_ngc_sdk::Connector` for Hasura v3 OpenDD / NDC v0.2
//! (`NDC-001`..`NDC-008`, `INV-09`, `INV-18`, `NGC-020`, `NGC-027`, `NGC-032`, `NGC-050`).

use std::collections::{BTreeMap, VecDeque};
use std::pin::Pin;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime};

use futures_util::stream::{self, Stream};
use gap_core::error::{NgcErrorCode, NgcErrorInfo};
use gap_ngc_sdk::connector::{BoxStream, CallScope, Connector, NgcResult};
use gap_ngc_sdk::error::{json_map_to_prost_struct, prost_struct_to_json_map_strict};
use gap_ngc_sdk::foreach::{ForeachConfig, SlotRows, foreach, truncate_rows_to_byte_cap};
use gap_proto::NGC_WIRE_VERSION;
use gap_proto::ngc::v1::{
    ApprovalProof, Capabilities, Complete, ConnectorDescription, DescribeRequest, DescribeResponse,
    ExplainResponse, HealthRequest, HealthResponse, Limits, MutateRequest, MutateResponse,
    MutationOutcome, PaginationKind, Protocol, QueryRequest, QueryResponse, RowSetChunk,
    ServingStatus, SketchRequest, SketchResponse, query_response,
};
use gap_sec::crypto::{Ed25519VerifyingKey, base64url_decode, blake3_hash, hex_encode};
use gap_sec::vault::{Redactor, Vault};
use serde_json::{Map, Value};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::{Instant, sleep_until};

use crate::config::{NdcConfig, NdcConfigError, NdcSideEffectLevel};
use crate::error::{
    scrub_untrusted_diagnostic, scrub_untrusted_json, scrub_untrusted_json_entries,
};
use crate::query::{
    ADVERTISED_NDC_PREDICATE_OPS, NdcMutationOperationResult, compile_foreach_batch,
    compile_procedure_mutation, compile_single_query, normalize_operation_name,
    project_row_to_retained, resolve_read_target, validate_tenant_scope,
};
use crate::schema::{
    DEFAULT_SKETCH_K, MAX_SKETCH_K, MAX_SKETCH_SAMPLE, NdcCapabilitiesResponse, NdcSchema,
    NdcSchemaResponse, build_ndc_schema, canonicalize_json, compute_json_column_sketch,
};
use crate::transport::{GapNetNdcTransport, NdcDnsResolver, NdcTransport};

const SATURATED_RETRY_AFTER_MS: u32 = 100;
const IDEMPOTENCY_TTL: Duration = Duration::from_secs(24 * 60 * 60);
const IDEMPOTENCY_MAX_ENTRIES: usize = 4096;
const APPROVAL_REPLAY_PER_TENANT_MAX: usize = 4096;
const APPROVAL_TTL_MS: i64 = 24 * 60 * 60 * 1_000;
const APPROVAL_CLOCK_SKEW_TOLERANCE_MS: i64 = 60_000;
const APPROVAL_PROOF_DOMAIN: &[u8] = b"gap-approval-v1";
const APPROVAL_PROOF_DOMAIN_V2: &[u8] = b"gap-approval-v2";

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
struct TenantApprovalReplayBucket {
    used_tokens: BTreeMap<String, i64>,
    order: VecDeque<(String, i64)>,
}

#[derive(Default)]
pub(crate) struct ApprovalReplayTracker {
    per_tenant: BTreeMap<String, TenantApprovalReplayBucket>,
}

impl ApprovalReplayTracker {
    pub(crate) fn consume_once(
        &mut self,
        tenant_id: &str,
        approval_id: &str,
        idempotency_key: &str,
        now_ms: i64,
    ) -> bool {
        let bucket = self.per_tenant.entry(tenant_id.to_owned()).or_default();
        while let Some((front_key, front_exp)) = bucket.order.front() {
            if *front_exp <= now_ms {
                let expired_key = front_key.clone();
                let expired_exp = *front_exp;
                bucket.order.pop_front();
                if bucket.used_tokens.get(&expired_key) == Some(&expired_exp) {
                    bucket.used_tokens.remove(&expired_key);
                }
            } else {
                break;
            }
        }
        let token = format!("{approval_id}|{idempotency_key}");
        if bucket
            .used_tokens
            .get(approval_id)
            .is_some_and(|exp| *exp > now_ms)
            || (!idempotency_key.is_empty()
                && bucket
                    .used_tokens
                    .get(&token)
                    .is_some_and(|exp| *exp > now_ms))
        {
            return false;
        }
        let needed = if idempotency_key.is_empty() { 1 } else { 2 };
        while bucket.used_tokens.len().saturating_add(needed) > APPROVAL_REPLAY_PER_TENANT_MAX {
            if let Some((oldest_key, oldest_exp)) = bucket.order.pop_front() {
                if bucket.used_tokens.get(&oldest_key) == Some(&oldest_exp) {
                    bucket.used_tokens.remove(&oldest_key);
                }
            } else {
                break;
            }
        }
        let exp = now_ms.saturating_add(APPROVAL_TTL_MS);
        bucket.used_tokens.insert(approval_id.to_owned(), exp);
        bucket.order.push_back((approval_id.to_owned(), exp));
        if !idempotency_key.is_empty() {
            bucket.used_tokens.insert(token.clone(), exp);
            bucket.order.push_back((token, exp));
        }
        true
    }
}

pub(crate) fn current_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

struct NdcShared<T> {
    config: NdcConfig,
    transport: T,
    in_flight_gate: Arc<Semaphore>,
    schema_cache: RwLock<Option<Arc<NdcSchema>>>,
    idempotency: Mutex<IdempotencyCache>,
    approval_replay: Mutex<ApprovalReplayTracker>,
}

/// Hasura v3 OpenDD / NDC v0.2 Native Graph Connector (`L4`, `NDC-001`..`NDC-008`).
pub struct NdcConnector<T: NdcTransport> {
    shared: Arc<NdcShared<T>>,
}

impl<T: NdcTransport> Clone for NdcConnector<T> {
    fn clone(&self) -> Self {
        Self {
            shared: Arc::clone(&self.shared),
        }
    }
}

impl<T: NdcTransport> std::fmt::Debug for NdcConnector<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NdcConnector")
            .field("branch_id", &self.shared.config.branch_id)
            .field("read_only", &self.shared.config.read_only)
            .field("max_rows", &self.shared.config.max_rows)
            .finish_non_exhaustive()
    }
}

impl NdcConnector<GapNetNdcTransport<NdcDnsResolver>> {
    /// Builds a production [`NdcConnector`] backed by [`GapNetNdcTransport`] (`gap-net` +
    /// `EgressGuard` + `Vault` + `Arc<Redactor>`) (`NDC-008`, `ADR-033`).
    ///
    /// # Errors
    ///
    /// Returns [`NgcErrorInfo`] if config validation, `EgressPolicy`, or `Vault` secret resolution
    /// fails.
    pub fn from_config(
        config: NdcConfig,
        vault: &dyn Vault,
        redactor: Arc<Redactor>,
    ) -> NgcResult<Self> {
        let transport = GapNetNdcTransport::from_config(&config, vault, redactor)?;
        Self::new(config, transport)
    }
}

impl<T: NdcTransport> NdcConnector<T> {
    /// Validates `config` and constructs an [`NdcConnector`] over `transport`.
    ///
    /// # Errors
    ///
    /// Returns [`NdcConfigError`] if `config` fails validation.
    pub fn try_new(config: NdcConfig, transport: T) -> Result<Self, NdcConfigError> {
        config.validate()?;
        let permits = usize::try_from(config.max_in_flight.max(1)).unwrap_or(usize::MAX);
        Ok(Self {
            shared: Arc::new(NdcShared {
                config,
                transport,
                in_flight_gate: Arc::new(Semaphore::new(permits)),
                schema_cache: RwLock::new(None),
                idempotency: Mutex::new(IdempotencyCache::default()),
                approval_replay: Mutex::new(ApprovalReplayTracker::default()),
            }),
        })
    }

    /// Validates `config` and constructs an [`NdcConnector`], returning [`NgcErrorInfo`] on error.
    pub fn new(config: NdcConfig, transport: T) -> NgcResult<Self> {
        Self::try_new(config, transport)
            .map_err(|e| NgcErrorInfo::new(NgcErrorCode::InvalidArgument, e.to_string()))
    }

    /// Constructs an [`NdcConnector`] with preloaded `/capabilities` and `/schema` metadata.
    pub fn with_preloaded_schema(
        config: NdcConfig,
        transport: T,
        capabilities: NdcCapabilitiesResponse,
        schema: NdcSchemaResponse,
    ) -> NgcResult<Self> {
        config
            .validate()
            .map_err(|e| NgcErrorInfo::new(NgcErrorCode::InvalidArgument, e.to_string()))?;
        let compiled = Arc::new(build_ndc_schema(&config, capabilities, schema)?);
        let permits = usize::try_from(config.max_in_flight.max(1)).unwrap_or(usize::MAX);
        Ok(Self {
            shared: Arc::new(NdcShared {
                config,
                transport,
                in_flight_gate: Arc::new(Semaphore::new(permits)),
                schema_cache: RwLock::new(Some(compiled)),
                idempotency: Mutex::new(IdempotencyCache::default()),
                approval_replay: Mutex::new(ApprovalReplayTracker::default()),
            }),
        })
    }

    /// Returns the configured branch/connector identifier.
    #[must_use]
    pub fn branch_id(&self) -> &str {
        &self.shared.config.branch_id
    }

    /// Returns a reference to the connector configuration.
    #[must_use]
    pub fn config(&self) -> &NdcConfig {
        &self.shared.config
    }

    /// Returns a reference to the underlying transport.
    #[must_use]
    pub fn transport(&self) -> &T {
        &self.shared.transport
    }

    /// Returns the currently cached [`NdcSchema`], if discovery has already succeeded.
    #[must_use]
    pub fn cached_schema(&self) -> Option<Arc<NdcSchema>> {
        self.shared.schema_cache.read().ok().and_then(|g| g.clone())
    }

    /// Discovers upstream `/capabilities` and `/schema` via `transport`, validates compatibility,
    /// compiles [`NdcSchema`], and updates the local schema cache (`NDC-001`, `NDC-006`).
    pub async fn refresh_schema(&self, scope: &CallScope) -> NgcResult<Arc<NdcSchema>> {
        let caps = run_with_scope(scope, self.shared.transport.get_capabilities(scope)).await?;
        let schema_resp = run_with_scope(scope, self.shared.transport.get_schema(scope)).await?;
        let compiled = Arc::new(build_ndc_schema(&self.shared.config, caps, schema_resp)?);
        let mut guard = self.shared.schema_cache.write().map_err(|_| {
            NgcErrorInfo::new(NgcErrorCode::Internal, "NDC schema cache lock poisoned")
        })?;
        *guard = Some(Arc::clone(&compiled));
        Ok(compiled)
    }

    async fn get_or_discover_schema(&self, scope: &CallScope) -> NgcResult<Arc<NdcSchema>> {
        if let Some(cached) = self.cached_schema() {
            return Ok(cached);
        }
        self.refresh_schema(scope).await
    }

    fn acquire_permit(&self) -> NgcResult<OwnedSemaphorePermit> {
        Arc::clone(&self.shared.in_flight_gate)
            .try_acquire_owned()
            .map_err(|_| {
                NgcErrorInfo::new(
                    NgcErrorCode::ResourceExhausted,
                    "NDC connector max_in_flight capacity exhausted",
                )
                .with_retry(true, SATURATED_RETRY_AFTER_MS)
            })
    }

    fn build_connector_description(&self, schema: &NdcSchema) -> ConnectorDescription {
        let cfg = &self.shared.config;
        let default_timeout_ms = u32::try_from(cfg.timeout.as_millis()).unwrap_or(30_000);
        ConnectorDescription {
            connector_id: cfg.branch_id.clone(),
            connector_version: cfg.connector_version.clone(),
            ngc_version: NGC_WIRE_VERSION.to_owned(),
            protocol: Protocol::Custom as i32,
            spec_hash: schema.spec_hash.clone(),
            capabilities: Some(Capabilities {
                foreach_batch: schema.capabilities.supports_variables,
                predicate_ops: ADVERTISED_NDC_PREDICATE_OPS.to_vec(),
                order_by: true,
                pagination: PaginationKind::PaginationOffset as i32,
                native_traverse: false,
                subscribe: false,
                tasks: false,
                dry_run: !cfg.read_only,
                idempotency: !cfg.read_only,
                sketch: true,
                explain: schema.capabilities.supports_explain,
                as_of: false,
            }),
            limits: Some(Limits {
                max_batch_size: if schema.capabilities.supports_variables {
                    cfg.max_batch_size
                } else {
                    0
                },
                max_in_flight: cfg.max_in_flight,
                max_page_size: cfg.max_rows,
                default_timeout_ms,
                max_response_bytes: cfg.max_response_bytes,
            }),
            schema_sdl: schema.schema_sdl.clone(),
            operations: schema.operations.clone(),
            meta: Some(schema.meta.clone()),
            auth: None,
        }
    }

    fn start_foreach_query(
        &self,
        schema: Arc<NdcSchema>,
        request: QueryRequest,
        static_args: Map<String, Value>,
        scope: &CallScope,
        permit: OwnedSemaphorePermit,
    ) -> NgcResult<BoxStream<QueryResponse>> {
        if !schema.capabilities.supports_variables {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::FailedPrecondition,
                "upstream NDC connector does not advertise query.variables for foreach batching (NDC-003)",
            ));
        }

        // Pre-validate operation, tenant isolation (`NDC-002`), projection (`NDC-005`), and
        // static predicate BEFORE launching any upstream batch.
        let mut precheck_req = request.clone();
        precheck_req.foreach.clear();
        let _ = compile_single_query(
            &schema,
            &self.shared.config,
            &precheck_req,
            &static_args,
            scope,
        )?;

        let batch_cap = usize::try_from(self.shared.config.max_batch_size)
            .unwrap_or(1)
            .max(1);
        let in_flight_cap = usize::try_from(self.shared.config.max_in_flight)
            .unwrap_or(1)
            .max(1);
        let foreach_cfg = ForeachConfig::new(batch_cap, in_flight_cap);
        let max_response_bytes = self.shared.config.max_response_bytes;

        let shared = Arc::clone(&self.shared);
        let scope_owned = scope.clone();
        let actual_upstream_calls = Arc::new(AtomicU32::new(0));
        let calls_for_complete = Arc::clone(&actual_upstream_calls);

        let op_name = request.operation;
        let selection = request.selection;
        let predicate = request.predicate;
        let order_by = request.order_by;
        let page = request.page;

        let run = foreach(request.foreach, foreach_cfg, scope, move |var_structs| {
            let shared = Arc::clone(&shared);
            let schema = Arc::clone(&schema);
            let op_name = op_name.clone();
            let static_args = static_args.clone();
            let selection = selection.clone();
            let predicate = predicate.clone();
            let order_by = order_by.clone();
            let page = page.clone();
            let scope_owned = scope_owned.clone();
            let actual_upstream_calls = Arc::clone(&actual_upstream_calls);

            async move {
                let var_results: Vec<NgcResult<Map<String, Value>>> = var_structs
                    .iter()
                    .map(prost_struct_to_json_map_strict)
                    .collect();

                let compiled = compile_foreach_batch(
                    &schema,
                    &shared.config,
                    &op_name,
                    &static_args,
                    selection.as_ref(),
                    predicate.as_ref(),
                    &order_by,
                    page.as_ref(),
                    &var_results,
                    &scope_owned,
                )?;

                let valid_vars_count = compiled.payload.variables.as_ref().map_or(0, Vec::len);
                if valid_vars_count == 0 {
                    // All slots failed pre-egress validation; do not dial upstream.
                    return Ok(compiled
                        .slot_plan
                        .into_iter()
                        .map(|res| match res {
                            Ok(_) => Err(NgcErrorInfo::new(
                                NgcErrorCode::Internal,
                                "unexpected valid slot in empty batch",
                            )),
                            Err(e) => Err(e),
                        })
                        .collect());
                }

                actual_upstream_calls.fetch_add(1, Ordering::AcqRel);
                let row_sets = run_with_scope(
                    &scope_owned,
                    shared.transport.post_query(&compiled.payload, &scope_owned),
                )
                .await?;

                if row_sets.len() != valid_vars_count {
                    return Err(NgcErrorInfo::new(
                        NgcErrorCode::UpstreamError,
                        format!(
                            "upstream NDC POST /query returned {} RowSets for {} variables",
                            row_sets.len(),
                            valid_vars_count
                        ),
                    ));
                }

                let limit_cap = compiled.effective_limit as usize;
                let expected_tenant = validate_tenant_scope(&scope_owned)?;
                let mut slot_rows_vec = Vec::with_capacity(row_sets.len());
                for row_set in row_sets {
                    let mut raw_rows = row_set.rows.unwrap_or_default();
                    if compiled.enforce_row_tenant {
                        verify_rows_tenant(
                            &raw_rows,
                            &shared.config.tenant_column,
                            &expected_tenant,
                        )?;
                    }
                    let mut truncated = false;
                    if raw_rows.len() > limit_cap {
                        raw_rows.truncate(limit_cap);
                        truncated = true;
                    }
                    let structs: Vec<prost_types::Struct> = raw_rows
                        .into_iter()
                        .map(|r| {
                            project_row_to_retained(
                                r,
                                &compiled.retained_fields,
                                compiled.is_scalar_function,
                            )
                        })
                        .collect();
                    slot_rows_vec.push(SlotRows::with_truncated(structs, truncated));
                }

                let mut out = Vec::with_capacity(compiled.slot_plan.len());
                for slot_entry in compiled.slot_plan {
                    match slot_entry {
                        Ok(pos) => {
                            let sr = slot_rows_vec.get(pos).cloned().ok_or_else(|| {
                                NgcErrorInfo::new(
                                    NgcErrorCode::Internal,
                                    "missing NDC RowSet slot index",
                                )
                            })?;
                            out.push(Ok(sr));
                        }
                        Err(e) => out.push(Err(e)),
                    }
                }
                Ok(out)
            }
        })?;

        let inner = run
            .with_upstream_calls(calls_for_complete)
            .into_bounded_query_stream(max_response_bytes);

        Ok(Box::pin(GuardedQueryStream {
            inner,
            _permit: permit,
        }))
    }
}

impl<T: NdcTransport> Connector for NdcConnector<T> {
    async fn describe(
        &self,
        request: DescribeRequest,
        scope: CallScope,
    ) -> NgcResult<DescribeResponse> {
        check_scope(&scope)?;
        let _permit = self.acquire_permit()?;
        let schema = self.refresh_schema(&scope).await?;
        let description = self.build_connector_description(&schema);
        if !request.known_spec_hash.is_empty() && request.known_spec_hash == description.spec_hash {
            return Ok(DescribeResponse {
                not_modified: true,
                description: None,
            });
        }
        Ok(DescribeResponse {
            not_modified: false,
            description: Some(description),
        })
    }

    async fn query(
        &self,
        request: QueryRequest,
        scope: CallScope,
    ) -> NgcResult<BoxStream<QueryResponse>> {
        check_scope(&scope)?;
        let _tenant_id = validate_tenant_scope(&scope)?;
        if !request.as_of.is_empty() {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "as_of time travel is not supported by gap-ngc-ndc",
            ));
        }

        let permit = self.acquire_permit()?;
        let schema = self.get_or_discover_schema(&scope).await?;

        let norm_op = normalize_operation_name(&self.shared.config.branch_id, &request.operation);
        if norm_op == "_ndcPing" && schema.collections.is_empty() && schema.functions.is_empty() {
            let mut row = Map::new();
            row.insert("_ndcPing".to_owned(), Value::Bool(true));
            let items = vec![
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
                        upstream_calls: 0,
                        latency_us: 0,
                    })),
                }),
            ];
            return Ok(Box::pin(GuardedQueryStream {
                inner: Box::pin(futures_util::stream::iter(items)),
                _permit: permit,
            }));
        }

        let static_args = request
            .arguments
            .as_ref()
            .map(prost_struct_to_json_map_strict)
            .transpose()?
            .unwrap_or_default();

        if !request.foreach.is_empty() {
            return self.start_foreach_query(schema, request, static_args, &scope, permit);
        }

        let compiled =
            compile_single_query(&schema, &self.shared.config, &request, &static_args, &scope)?;
        let started = Instant::now();
        let row_sets = run_with_scope(
            &scope,
            self.shared.transport.post_query(&compiled.payload, &scope),
        )
        .await?;

        if row_sets.len() > 1 {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::UpstreamError,
                format!(
                    "expected 1 RowSet for solo NDC query, received {}",
                    row_sets.len()
                ),
            ));
        }

        let mut raw_rows = row_sets
            .into_iter()
            .next()
            .and_then(|rs| rs.rows)
            .unwrap_or_default();
        if compiled.enforce_row_tenant {
            verify_rows_tenant(&raw_rows, &self.shared.config.tenant_column, &_tenant_id)?;
        }
        let limit_cap = compiled.effective_limit as usize;
        let mut row_truncated = false;
        if raw_rows.len() > limit_cap {
            raw_rows.truncate(limit_cap);
            row_truncated = true;
        }

        let mut structs: Vec<prost_types::Struct> = raw_rows
            .into_iter()
            .map(|r| {
                project_row_to_retained(r, &compiled.retained_fields, compiled.is_scalar_function)
            })
            .collect();
        let byte_truncated =
            truncate_rows_to_byte_cap(&mut structs, self.shared.config.max_response_bytes);
        let truncated = row_truncated || byte_truncated;

        let rows_total = u64::try_from(structs.len()).unwrap_or(u64::MAX);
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
                    next_cursor: String::new(),
                    truncated,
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
        if self.shared.config.read_only {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::PermissionDenied,
                "NDC connector is configured read_only (NDC-004)",
            ));
        }
        let tenant_id = validate_tenant_scope(&scope)?;
        let _permit = self.acquire_permit()?;
        let schema = self.get_or_discover_schema(&scope).await?;

        if !schema.capabilities.supports_mutations {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::Unimplemented,
                "upstream NDC connector does not advertise mutation capability",
            ));
        }

        let op_slug = normalize_operation_name(&self.shared.config.branch_id, &request.operation);
        let proc_desc = schema
            .find_procedure(op_slug)
            .ok_or_else(|| {
                if schema.find_collection(op_slug).is_some()
                    || schema.find_function(op_slug).is_some()
                {
                    NgcErrorInfo::new(
                        NgcErrorCode::InvalidArgument,
                        format!(
                            "operation `{op_slug}` is a read-only query, not a mutation procedure"
                        ),
                    )
                } else {
                    NgcErrorInfo::new(
                        NgcErrorCode::NotFound,
                        format!("unknown NDC mutation procedure `{op_slug}`"),
                    )
                }
            })?
            .clone();

        let raw_args = request
            .arguments
            .as_ref()
            .map(prost_struct_to_json_map_strict)
            .transpose()?
            .unwrap_or_default();

        let ndc_mutation = compile_procedure_mutation(
            &self.shared.config,
            &proc_desc,
            &raw_args,
            request.selection.as_ref(),
            &tenant_id,
        )?;

        let idempotency_key = request
            .ctx
            .as_ref()
            .map(|c| c.idempotency_key.trim().to_owned())
            .unwrap_or_default();

        let raw_args_val = Value::Object(raw_args);
        let raw_args_hash = compute_approval_args_hash_raw(&request.operation, &raw_args_val);
        let canon_args_hash =
            compute_approval_args_hash_canonical(&request.operation, &raw_args_val);

        if request.dry_run {
            let mut report = Map::new();
            report.insert("dryRun".to_owned(), Value::Bool(true));
            report.insert("operation".to_owned(), Value::String(proc_desc.ndc_name));
            report.insert(
                "sideEffect".to_owned(),
                Value::String(proc_desc.side_effect.as_sdl_level().to_owned()),
            );
            report.insert("tenantIsolated".to_owned(), Value::Bool(true));
            let serialized_mut = serde_json::to_value(&ndc_mutation).unwrap_or(Value::Null);
            let scrubbed_mut = scrub_untrusted_json(
                &serialized_mut,
                self.shared.transport.redactor(),
                Some(self.shared.transport.endpoint_hint()),
            );
            report.insert("ndcPayload".to_owned(), scrubbed_mut);
            return Ok(MutateResponse {
                result: None,
                outcome: MutationOutcome::OutcomeDryRun as i32,
                was_replayed: false,
                compensation_token: String::new(),
                error: None,
                dry_run_report: Some(json_map_to_prost_struct(&report)),
            });
        }

        let cache_key = if !idempotency_key.is_empty() {
            let key = (
                tenant_id.clone(),
                proc_desc.operation_name.clone(),
                idempotency_key.clone(),
            );
            let mut guard = self.shared.idempotency.lock().map_err(|_| {
                NgcErrorInfo::new(NgcErrorCode::Internal, "idempotency mutex poisoned")
            })?;
            if let Some(replayed) = guard.lookup(&key, canon_args_hash, SystemTime::now())? {
                return Ok(replayed);
            }
            Some(key)
        } else {
            None
        };

        // Enforce ApprovalProof verification (`NDC-004`, `NGC-032`, `RUN-071`).
        let now_ms = current_unix_ms();
        match proc_desc.side_effect {
            NdcSideEffectLevel::Irreversible => {
                let proof = request.approval.as_ref().ok_or_else(|| {
                    NgcErrorInfo::new(
                        NgcErrorCode::PermissionDenied,
                        format!(
                            "ApprovalProof is required before dispatching non-reversible NDC procedure `{}` (NDC-004, NGC-032)",
                            proc_desc.ndc_name
                        ),
                    )
                })?;
                if idempotency_key.is_empty() {
                    return Err(NgcErrorInfo::new(
                        NgcErrorCode::PermissionDenied,
                        "non-reversible NDC mutation requires a non-empty idempotency_key bound in ApprovalProof (NGC-032)",
                    ));
                }
                let vk = self
                    .shared
                    .config
                    .approval_verifying_key
                    .as_ref()
                    .ok_or_else(|| {
                        NgcErrorInfo::new(
                            NgcErrorCode::FailedPrecondition,
                            "approval_verifying_key must be configured to verify ApprovalProof on non-reversible NDC mutations (NDC-004)",
                        )
                    })?;
                verify_ndc_approval_proof(
                    vk,
                    proof,
                    &tenant_id,
                    &self.shared.config.branch_id,
                    &request.operation,
                    raw_args_hash,
                    canon_args_hash,
                    &idempotency_key,
                    now_ms,
                )?;
                let mut replay_guard = self.shared.approval_replay.lock().map_err(|_| {
                    NgcErrorInfo::new(NgcErrorCode::Internal, "approval replay mutex poisoned")
                })?;
                if !replay_guard.consume_once(
                    &tenant_id,
                    &proof.approval_id,
                    &idempotency_key,
                    now_ms,
                ) {
                    return Err(NgcErrorInfo::new(
                        NgcErrorCode::PermissionDenied,
                        "ApprovalProof replay rejected (NGC-032)",
                    ));
                }
            }
            NdcSideEffectLevel::Reversible => {
                if let Some(ref proof) = request.approval {
                    let vk = self
                        .shared
                        .config
                        .approval_verifying_key
                        .as_ref()
                        .ok_or_else(|| {
                            NgcErrorInfo::new(
                                NgcErrorCode::FailedPrecondition,
                                "approval_verifying_key must be configured when verifying ApprovalProof",
                            )
                        })?;
                    verify_ndc_approval_proof(
                        vk,
                        proof,
                        &tenant_id,
                        &self.shared.config.branch_id,
                        &request.operation,
                        raw_args_hash,
                        canon_args_hash,
                        &idempotency_key,
                        now_ms,
                    )?;
                    let mut replay_guard = self.shared.approval_replay.lock().map_err(|_| {
                        NgcErrorInfo::new(NgcErrorCode::Internal, "approval replay mutex poisoned")
                    })?;
                    if !replay_guard.consume_once(
                        &tenant_id,
                        &proof.approval_id,
                        &idempotency_key,
                        now_ms,
                    ) {
                        return Err(NgcErrorInfo::new(
                            NgcErrorCode::PermissionDenied,
                            "ApprovalProof replay rejected (NGC-032)",
                        ));
                    }
                }
            }
        }

        let wire_resp = run_with_scope(
            &scope,
            self.shared.transport.post_mutation(&ndc_mutation, &scope),
        )
        .await?;

        let result_val = match wire_resp.operation_results.into_iter().next() {
            Some(NdcMutationOperationResult::Procedure { result }) => result,
            None => {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::UpstreamError,
                    "upstream NDC POST /mutation returned empty operation_results",
                ));
            }
        };

        let result_struct = match result_val {
            Value::Object(map) => json_map_to_prost_struct(&map),
            other => {
                let mut map = Map::new();
                map.insert("result".to_owned(), other);
                json_map_to_prost_struct(&map)
            }
        };

        let response = MutateResponse {
            result: Some(result_struct),
            outcome: MutationOutcome::OutcomeApplied as i32,
            was_replayed: false,
            compensation_token: String::new(),
            error: None,
            dry_run_report: None,
        };

        if let Some(key) = cache_key {
            let mut guard = self.shared.idempotency.lock().map_err(|_| {
                NgcErrorInfo::new(NgcErrorCode::Internal, "idempotency mutex poisoned")
            })?;
            guard.insert(key, canon_args_hash, response.clone(), SystemTime::now());
        }

        Ok(response)
    }

    async fn sketch(&self, request: SketchRequest, scope: CallScope) -> NgcResult<SketchResponse> {
        check_scope(&scope)?;
        let tenant_id = validate_tenant_scope(&scope)?;
        if request.field_path.trim().is_empty() {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "SketchRequest.field_path must not be empty (NGC-050)",
            ));
        }
        if request.salt.is_empty() {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "SketchRequest.salt must not be empty (NGC-050)",
            ));
        }

        let permit = self.acquire_permit()?;
        let schema = self.get_or_discover_schema(&scope).await?;
        let target =
            resolve_read_target(&schema, &self.shared.config.branch_id, &request.operation)?;

        let object_fields = match target {
            crate::query::ResolvedReadTarget::Collection(c) => &c.fields,
            crate::query::ResolvedReadTarget::Function(f) => &f.result_fields,
        };
        if !object_fields.contains_key(&request.field_path) {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                format!(
                    "field_path `{}` does not exist on NDC operation `{}`",
                    request.field_path, request.operation
                ),
            ));
        }

        let max_rows = self.shared.config.max_rows;
        let sample_cap = if request.sample_size == 0 {
            max_rows
        } else {
            request.sample_size.min(MAX_SKETCH_SAMPLE).min(max_rows)
        }
        .max(1);
        let fetch_limit = if sample_cap < max_rows {
            sample_cap.saturating_add(1)
        } else {
            sample_cap
        };
        let bottom_k = if request.bottom_k == 0 {
            DEFAULT_SKETCH_K
        } else {
            request.bottom_k.min(MAX_SKETCH_K)
        };

        let static_args = request
            .arguments
            .as_ref()
            .map(prost_struct_to_json_map_strict)
            .transpose()?
            .unwrap_or_default();

        let query_req = QueryRequest {
            ctx: request.ctx,
            operation: request.operation,
            arguments: None,
            selection: Some(gap_proto::ngc::v1::Selection {
                fields: vec![gap_proto::ngc::v1::SelectionField {
                    name: request.field_path.clone(),
                    alias: String::new(),
                    args: None,
                    children: None,
                }],
            }),
            predicate: None,
            order_by: Vec::new(),
            page: Some(gap_proto::ngc::v1::Page {
                limit: fetch_limit,
                cursor: String::new(),
                offset: 0,
            }),
            foreach: Vec::new(),
            as_of: String::new(),
        };

        let compiled = compile_single_query(
            &schema,
            &self.shared.config,
            &query_req,
            &static_args,
            &scope,
        )?;
        let row_sets = run_with_scope(
            &scope,
            self.shared.transport.post_query(&compiled.payload, &scope),
        )
        .await?;
        drop(permit);

        let rows = row_sets
            .into_iter()
            .next()
            .and_then(|rs| rs.rows)
            .unwrap_or_default();
        if compiled.enforce_row_tenant {
            verify_rows_tenant(&rows, &self.shared.config.tenant_column, &tenant_id)?;
        }
        let sample_usize = sample_cap as usize;
        let exact = if sample_cap < max_rows {
            rows.len() <= sample_usize
        } else {
            rows.len() < sample_usize
        };
        compute_json_column_sketch(
            &rows,
            &request.field_path,
            &request.salt,
            bottom_k,
            sample_usize,
            exact,
        )
    }

    async fn health(&self, _request: HealthRequest, scope: CallScope) -> NgcResult<HealthResponse> {
        check_scope(&scope)?;
        let _permit = self.acquire_permit()?;
        run_with_scope(&scope, self.shared.transport.health_check(&scope)).await?;
        Ok(HealthResponse {
            status: ServingStatus::Serving as i32,
            version: NGC_WIRE_VERSION.to_owned(),
            details: None,
        })
    }

    async fn explain(&self, request: QueryRequest, scope: CallScope) -> NgcResult<ExplainResponse> {
        check_scope(&scope)?;
        let _tenant_id = validate_tenant_scope(&scope)?;
        let _permit = self.acquire_permit()?;
        let schema = self.get_or_discover_schema(&scope).await?;

        if !schema.capabilities.supports_explain {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::Unimplemented,
                "upstream NDC connector does not advertise explain capability (NDC-007)",
            ));
        }

        let static_args = request
            .arguments
            .as_ref()
            .map(prost_struct_to_json_map_strict)
            .transpose()?
            .unwrap_or_default();

        // Compiles strictly as a read query (procedures rejected prior to egress, `NDC-007`).
        let compiled =
            compile_single_query(&schema, &self.shared.config, &request, &static_args, &scope)?;
        let explain_resp = run_with_scope(
            &scope,
            self.shared
                .transport
                .post_explain(&compiled.payload, &scope),
        )
        .await?;

        let redactor = self.shared.transport.redactor();
        let hint = Some(self.shared.transport.endpoint_hint());

        let scrubbed_map = scrub_untrusted_json_entries(&explain_resp.details, redactor, hint);
        let mut native_parts = Vec::new();
        for (k, scrubbed_v) in &scrubbed_map {
            if matches!(k.to_ascii_lowercase().as_str(), "sql" | "query" | "plan") {
                match scrubbed_v {
                    Value::String(s) if !s.trim().is_empty() => native_parts.push(s.clone()),
                    other => native_parts.push(other.to_string()),
                }
            }
        }

        let raw_native = if native_parts.is_empty() {
            if scrubbed_map.is_empty() {
                format!("ndc:explain:{}", compiled.payload.collection)
            } else {
                Value::Object(scrubbed_map.clone()).to_string()
            }
        } else {
            native_parts.join("\n")
        };
        let native_query = scrub_untrusted_diagnostic(&raw_native, redactor, hint, 4096);

        Ok(ExplainResponse {
            native_query,
            details: Some(json_map_to_prost_struct(&scrubbed_map)),
        })
    }
}

// ---------------------------------------------------------------------------
// ApprovalProof verification (`NDC-004`, `NGC-032`, `RUN-071`)
// ---------------------------------------------------------------------------

fn sort_json_keys_only(val: &Value) -> Value {
    match val {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let mut out = Map::with_capacity(map.len());
            for k in keys {
                if let Some(v) = map.get(k) {
                    out.insert(k.clone(), sort_json_keys_only(v));
                }
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(sort_json_keys_only).collect()),
        other => other.clone(),
    }
}

/// Computes the deterministic BLAKE3 digest binding `(operation, arguments)` (`NGC-032`).
#[must_use]
pub fn compute_approval_args_hash_raw(operation: &str, args: &Value) -> [u8; 32] {
    let canonical = sort_json_keys_only(args);
    let serialized = canonical.to_string();
    let mut payload = Vec::with_capacity(operation.len() + 1 + serialized.len());
    payload.extend_from_slice(operation.as_bytes());
    payload.push(0);
    payload.extend_from_slice(serialized.as_bytes());
    blake3_hash(&payload)
}

/// Computes the deterministic BLAKE3 digest with numeric canonicalization (`1.0 == 1`, `-0.0 == 0`).
#[must_use]
pub fn compute_approval_args_hash_canonical(operation: &str, args: &Value) -> [u8; 32] {
    let canonical = canonicalize_json(args);
    let serialized = canonical.to_string();
    let mut payload = Vec::with_capacity(operation.len() + 1 + serialized.len());
    payload.extend_from_slice(operation.as_bytes());
    payload.push(0);
    payload.extend_from_slice(serialized.as_bytes());
    blake3_hash(&payload)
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

fn verify_rows_tenant(
    rows: &[serde_json::Map<String, serde_json::Value>],
    tenant_column: &str,
    expected_tenant: &str,
) -> NgcResult<()> {
    for row in rows {
        match row.get(tenant_column) {
            Some(serde_json::Value::String(actual)) if actual == expected_tenant => {}
            Some(_) => {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::PermissionDenied,
                    format!(
                        "upstream NDC row `{tenant_column}` does not match CallScope.tenant_id (NDC-002, INV-09)"
                    ),
                ));
            }
            None => {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::PermissionDenied,
                    format!(
                        "upstream NDC row missing required `{tenant_column}` field for tenant verification (NDC-002, INV-09)"
                    ),
                ));
            }
        }
    }
    Ok(())
}

fn push_len_prefixed(msg: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    msg.extend_from_slice(&len.to_le_bytes());
    msg.extend_from_slice(bytes);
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
pub(crate) fn verify_ndc_approval_proof(
    verifying_key: &Ed25519VerifyingKey,
    proof: &ApprovalProof,
    expected_tenant_id: &str,
    expected_target_branch: &str,
    expected_operation: &str,
    raw_args_hash: [u8; 32],
    canon_args_hash: [u8; 32],
    expected_idempotency_key: &str,
    now_ms: i64,
) -> NgcResult<()> {
    if proof.approval_id.trim().is_empty()
        || proof.decided_by.trim().is_empty()
        || proof.decided_at.is_none()
        || expected_idempotency_key.trim().is_empty()
    {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::PermissionDenied,
            "incomplete ApprovalProof metadata or idempotency_key (NDC-004, NGC-032)",
        ));
    }
    let Some(decided_ts) = proof.decided_at.as_ref() else {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::PermissionDenied,
            "incomplete ApprovalProof metadata (NDC-004, NGC-032)",
        ));
    };
    if !(0..1_000_000_000).contains(&decided_ts.nanos) {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::PermissionDenied,
            "invalid ApprovalProof timestamp nanoseconds (NDC-004, NGC-032)",
        ));
    }
    let decided_ms = decided_ts
        .seconds
        .checked_mul(1_000)
        .and_then(|s| s.checked_add(i64::from(decided_ts.nanos / 1_000_000)))
        .ok_or_else(|| {
            NgcErrorInfo::new(
                NgcErrorCode::PermissionDenied,
                "ApprovalProof timestamp overflow (NDC-004, NGC-032)",
            )
        })?;
    if decided_ms > now_ms.saturating_add(APPROVAL_CLOCK_SKEW_TOLERANCE_MS) {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::PermissionDenied,
            "ApprovalProof decided_at is in the future (NDC-004, NGC-032)",
        ));
    }
    if now_ms.saturating_sub(decided_ms) > APPROVAL_TTL_MS {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::PermissionDenied,
            "ApprovalProof expired (NDC-004, NGC-032)",
        ));
    }
    let raw_sig = base64url_decode(&proof.signature).map_err(|_| {
        NgcErrorInfo::new(
            NgcErrorCode::PermissionDenied,
            "malformed ApprovalProof signature (NDC-004, NGC-032)",
        )
    })?;

    // Accept domain-separated v2 proofs first.
    let v2_canon = approval_proof_signing_bytes_v2(
        expected_tenant_id,
        expected_target_branch,
        &proof.approval_id,
        &proof.decided_by,
        decided_ts,
        expected_operation,
        canon_args_hash,
        expected_idempotency_key,
    );
    if verifying_key.verify(&v2_canon, &raw_sig).is_ok() {
        return Ok(());
    }
    if raw_args_hash != canon_args_hash {
        let v2_raw = approval_proof_signing_bytes_v2(
            expected_tenant_id,
            expected_target_branch,
            &proof.approval_id,
            &proof.decided_by,
            decided_ts,
            expected_operation,
            raw_args_hash,
            expected_idempotency_key,
        );
        if verifying_key.verify(&v2_raw, &raw_sig).is_ok() {
            return Ok(());
        }
    }

    // Legacy v1 compatibility for `conformance_m9.rs` (still TTL-checked + tenant-replay-checked).
    let msg_canon = approval_proof_signing_bytes(
        &proof.approval_id,
        &proof.decided_by,
        Some(decided_ts),
        expected_operation,
        canon_args_hash,
        expected_idempotency_key,
    );
    if verifying_key.verify(&msg_canon, &raw_sig).is_ok() {
        return Ok(());
    }

    if raw_args_hash != canon_args_hash {
        let msg_raw = approval_proof_signing_bytes(
            &proof.approval_id,
            &proof.decided_by,
            Some(decided_ts),
            expected_operation,
            raw_args_hash,
            expected_idempotency_key,
        );
        if verifying_key.verify(&msg_raw, &raw_sig).is_ok() {
            return Ok(());
        }
    }

    Err(NgcErrorInfo::new(
        NgcErrorCode::PermissionDenied,
        "invalid ApprovalProof signature or argument/operation binding (NDC-004, NGC-032)",
    ))
}

async fn run_with_scope<F, T>(scope: &CallScope, fut: F) -> NgcResult<T>
where
    F: std::future::Future<Output = NgcResult<T>>,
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
