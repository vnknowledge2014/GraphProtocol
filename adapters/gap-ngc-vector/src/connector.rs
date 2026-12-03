//! `VectorConnector<B>` implementing `gap_ngc_sdk::Connector` (`VEC-001`..`VEC-012`).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::pin::Pin;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime};

use futures_util::stream::{self, Stream, StreamExt};
use gap_core::error::{NgcErrorCode, NgcErrorInfo};
use gap_ngc_sdk::connector::{BoxStream, CallScope, Connector, NgcResult};
use gap_ngc_sdk::error::{json_map_to_prost_struct, prost_struct_to_json_map};
use gap_ngc_sdk::foreach::{ForeachConfig, foreach};
use gap_proto::NGC_WIRE_VERSION;
use gap_proto::ngc::v1::{
    Capabilities, Complete, ConnectorDescription, DescribeRequest, DescribeResponse,
    ExplainResponse, HealthRequest, HealthResponse, Limits, MetaSummary, MutateRequest,
    MutateResponse, MutationOutcome, PaginationKind, Protocol, QueryRequest, QueryResponse,
    RowSetChunk, ServingStatus, query_response,
};
use gap_sec::crypto::blake3_hash;
use serde_json::{Map, Value, json};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::{Instant, sleep_until};

use crate::backend::{
    BackendPoint, BatchSearchReq, DeletePointsReq, GetPointsReq, SearchQuery, SpaceIntrospection,
    TextSearchReq, UpsertPoint, UpsertPointsReq, VectorBackend,
};
use crate::config::{BackendKind, SpaceConfig, VectorConfig, VectorConfigError};
use crate::filter::{advertised_predicate_ops, compile_combined_filter};
use crate::provenance::build_provenance;
use crate::sdl::{build_operation_descriptors, build_vector_sdl, compute_spec_hash};
use crate::validate::{
    prost_struct_to_json_map_strict, resolve_space_or_forbidden, validate_bool_arg,
    validate_f32_vector, validate_ids_list, validate_min_score, validate_required_string,
    validate_space_segment, validate_tenant_id, validate_top_k,
};

const SATURATED_RETRY_AFTER_MS: u32 = 100;
const IDEMPOTENCY_TTL: Duration = Duration::from_secs(24 * 60 * 60);
const IDEMPOTENCY_MAX_ENTRIES: usize = 4096;
const MAX_EXACT_F64_INT: f64 = 9_007_199_254_740_992.0;

fn canonicalize_json_for_hash(val: &Value) -> Value {
    match val {
        Value::Null | Value::Bool(_) | Value::String(_) => val.clone(),
        Value::Number(num) => {
            if let Some(i) = num.as_i64() {
                Value::Number(i.into())
            } else if let Some(u) = num.as_u64() {
                Value::Number(u.into())
            } else if let Some(f) = num.as_f64() {
                let norm = if f == 0.0 { 0.0 } else { f };
                if norm.is_finite()
                    && norm.fract() == 0.0
                    && (-MAX_EXACT_F64_INT..=MAX_EXACT_F64_INT).contains(&norm)
                {
                    #[allow(clippy::cast_possible_truncation)]
                    return Value::Number((norm as i64).into());
                }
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

fn merge_introspected_space(
    guard: &mut BTreeMap<String, SpaceConfig>,
    item: SpaceIntrospection,
) -> SpaceConfig {
    let entry = guard.entry(item.name.clone()).or_insert_with(|| {
        let dim = item.dimension.unwrap_or(4);
        SpaceConfig::new(item.name.clone(), dim, item.metric)
            .with_collection(item.collection.clone())
            .with_text_search(item.supports_text_search)
            .with_metadata_schema(item.metadata_schema.clone())
    });
    if !item.collection.is_empty() {
        entry.collection = item.collection;
    }
    if let Some(dim) = item.dimension {
        entry.dimension = dim;
    }
    entry.metric = item.metric;
    entry.supports_text_search = item.supports_text_search;
    if !item.metadata_schema.is_empty() && entry.metadata_schema.is_empty() {
        entry.metadata_schema = item.metadata_schema;
    }
    entry.clone()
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

struct VectorShared<B> {
    config: VectorConfig,
    description: ConnectorDescription,
    spaces: Mutex<BTreeMap<String, SpaceConfig>>,
    in_flight_gate: Arc<Semaphore>,
    idempotency: Mutex<IdempotencyCache>,
    backend: B,
}

/// Typed Vector Store Native Graph Connector (`L4`, `VEC-001`..`VEC-012`).
pub struct VectorConnector<B: VectorBackend> {
    shared: Arc<VectorShared<B>>,
}

impl<B: VectorBackend> Clone for VectorConnector<B> {
    fn clone(&self) -> Self {
        Self {
            shared: Arc::clone(&self.shared),
        }
    }
}

impl<B: VectorBackend> std::fmt::Debug for VectorConnector<B> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VectorConnector")
            .field("connector_id", &self.shared.config.connector_id)
            .field("backend", &self.shared.config.backend.as_str())
            .field("spec_hash", &self.shared.description.spec_hash)
            .finish_non_exhaustive()
    }
}

impl<B: VectorBackend> VectorConnector<B> {
    /// Constructs a [`VectorConnector`] from `config` and `backend`.
    #[must_use]
    pub fn new(config: VectorConfig, backend: B) -> Self {
        let description = build_description(&config);
        let permits = usize::try_from(config.max_in_flight.max(1)).unwrap_or(usize::MAX);
        let spaces = config.spaces.clone();
        Self {
            shared: Arc::new(VectorShared {
                config,
                description,
                spaces: Mutex::new(spaces),
                in_flight_gate: Arc::new(Semaphore::new(permits)),
                idempotency: Mutex::new(IdempotencyCache::default()),
                backend,
            }),
        }
    }

    /// Validates `config` and constructs a [`VectorConnector`].
    ///
    /// # Errors
    ///
    /// Returns [`VectorConfigError`] when `config` fails validation.
    pub fn try_new(config: VectorConfig, backend: B) -> Result<Self, VectorConfigError> {
        config.validate()?;
        Ok(Self::new(config, backend))
    }

    /// Returns the configured connector identifier.
    #[must_use]
    pub fn connector_id(&self) -> &str {
        &self.shared.config.connector_id
    }

    /// Returns the connector configuration.
    #[must_use]
    pub fn config(&self) -> &VectorConfig {
        &self.shared.config
    }

    /// Returns the precomputed [`ConnectorDescription`].
    #[must_use]
    pub fn description(&self) -> &ConnectorDescription {
        &self.shared.description
    }

    /// Introspects upstream spaces via `backend.list_spaces` and refreshes/merges discovered
    /// spaces into the connector's local catalog (`VEC-005`).
    pub async fn introspect_spaces(&self, scope: &CallScope) -> NgcResult<Vec<SpaceConfig>> {
        check_scope(scope)?;
        let _permit = self.acquire_permit()?;
        let discovered = self.shared.backend.list_spaces(scope).await?;
        for item in &discovered {
            validate_space_segment(&item.name, "space")?;
            if !item.collection.is_empty() {
                validate_space_segment(&item.collection, "collection")?;
            }
        }
        let mut out = Vec::with_capacity(discovered.len());
        let mut guard = self.shared.spaces.lock().map_err(|_| {
            NgcErrorInfo::new(NgcErrorCode::Internal, "space catalog mutex poisoned")
        })?;
        for item in discovered {
            out.push(merge_introspected_space(&mut guard, item));
        }
        Ok(out)
    }

    /// Introspects a single upstream space via `backend.introspect_space` and refreshes/merges it
    /// into the connector's local catalog (`VEC-005`).
    pub async fn introspect_space(&self, space: &str, scope: &CallScope) -> NgcResult<SpaceConfig> {
        check_scope(scope)?;
        validate_space_segment(space, "space")?;
        let _permit = self.acquire_permit()?;
        let item = self.shared.backend.introspect_space(space, scope).await?;
        validate_space_segment(&item.name, "space")?;
        if !item.collection.is_empty() {
            validate_space_segment(&item.collection, "collection")?;
        }
        let mut guard = self.shared.spaces.lock().map_err(|_| {
            NgcErrorInfo::new(NgcErrorCode::Internal, "space catalog mutex poisoned")
        })?;
        Ok(merge_introspected_space(&mut guard, item))
    }

    fn snapshot_spaces(&self) -> NgcResult<BTreeMap<String, SpaceConfig>> {
        self.shared
            .spaces
            .lock()
            .map(|g| g.clone())
            .map_err(|_| NgcErrorInfo::new(NgcErrorCode::Internal, "space catalog mutex poisoned"))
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

    async fn run_search_vectors(
        &self,
        args: &Map<String, Value>,
        predicate: Option<&gap_proto::ngc::v1::Expr>,
        scope: &CallScope,
    ) -> NgcResult<(Vec<Map<String, Value>>, u32)> {
        let spaces = self.snapshot_spaces()?;
        let q = parse_and_validate_search(&spaces, &self.shared.config, args, predicate, scope)?;
        let req = BatchSearchReq {
            space: q.space.clone(),
            tenant_id: q.tenant_id.clone(),
            queries: vec![q],
        };
        let outcome =
            run_with_scope_plain(scope, self.shared.backend.search_batch_outcome(req, scope))
                .await?;
        let mut results = outcome.result?;
        let calls = outcome.upstream_calls;
        let hits = results.pop().unwrap_or_else(|| Ok(Vec::new()))?;
        let rows = hits
            .into_iter()
            .map(|h| {
                hit_to_json_map(
                    &self.shared.config,
                    &self.shared.description.spec_hash,
                    "searchVectors",
                    &args_space_name(args),
                    h,
                    None,
                )
            })
            .collect::<NgcResult<Vec<_>>>()?;
        Ok((rows, calls))
    }

    async fn run_get_points(
        &self,
        args: &Map<String, Value>,
        predicate: Option<&gap_proto::ngc::v1::Expr>,
        scope: &CallScope,
    ) -> NgcResult<(Vec<Map<String, Value>>, u32)> {
        let spaces = self.snapshot_spaces()?;
        let tenant_id = validate_tenant_id(scope, self.shared.config.require_tenant_id)?;
        let _ = check_consistent_static_space(args)?;
        let space_name = validate_required_string(args.get("space"), "space")?;
        let space = resolve_space_or_forbidden(&spaces, &space_name)?.clone();
        let filter = compile_combined_filter(&space, &tenant_id, predicate, None)?;
        let ids = validate_ids_list(args.get("ids"), true)?.unwrap_or_default();
        let include_payload =
            validate_bool_arg(args.get("includePayload"), true, "includePayload")?;
        let include_vector = validate_bool_arg(args.get("includeVector"), false, "includeVector")?;

        let req = GetPointsReq {
            space,
            tenant_id,
            ids,
            filter,
            include_payload,
            include_vector,
        };
        let outcome =
            run_with_scope_plain(scope, self.shared.backend.get_points_outcome(req, scope)).await?;
        let points = outcome.result?;
        let calls = outcome.upstream_calls;
        let rows = points
            .into_iter()
            .map(|pt| {
                point_to_json_map(
                    &self.shared.config,
                    &self.shared.description.spec_hash,
                    "getPoints",
                    &space_name,
                    pt,
                )
            })
            .collect();
        Ok((rows, calls))
    }

    async fn run_search_by_text(
        &self,
        args: &Map<String, Value>,
        predicate: Option<&gap_proto::ngc::v1::Expr>,
        scope: &CallScope,
    ) -> NgcResult<(Vec<Map<String, Value>>, u32)> {
        if !self.shared.config.expose_search_by_text {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::Unimplemented,
                "searchByText is not enabled for this vector connector",
            ));
        }
        let spaces = self.snapshot_spaces()?;
        let tenant_id = validate_tenant_id(scope, self.shared.config.require_tenant_id)?;
        let _ = check_consistent_static_space(args)?;
        let space_name = validate_required_string(args.get("space"), "space")?;
        let space = resolve_space_or_forbidden(&spaces, &space_name)?.clone();
        let query_text = validate_required_string(args.get("queryText"), "queryText")?;
        let top_k = validate_top_k(args.get("topK"), 10, self.shared.config.max_page_size)?;
        let min_score = validate_min_score(args.get("minScore"))?;
        let include_payload =
            validate_bool_arg(args.get("includePayload"), true, "includePayload")?;
        let include_vector = validate_bool_arg(args.get("includeVector"), false, "includeVector")?;
        let filter = compile_combined_filter(&space, &tenant_id, predicate, args.get("filter"))?;

        let req = TextSearchReq {
            space,
            tenant_id,
            query_text,
            top_k,
            filter,
            min_score,
            include_payload,
            include_vector,
        };
        let outcome = run_with_scope_plain(
            scope,
            self.shared.backend.search_by_text_outcome(req, scope),
        )
        .await?;
        let hits = outcome.result?;
        let calls = outcome.upstream_calls;
        let rows = hits
            .into_iter()
            .map(|h| {
                hit_to_json_map(
                    &self.shared.config,
                    &self.shared.description.spec_hash,
                    "searchByText",
                    &space_name,
                    h,
                    Some("upstream_backend"),
                )
            })
            .collect::<NgcResult<Vec<_>>>()?;
        Ok((rows, calls))
    }

    fn start_foreach_query(
        &self,
        request: QueryRequest,
        scope: &CallScope,
        permit: OwnedSemaphorePermit,
    ) -> NgcResult<BoxStream<QueryResponse>> {
        let op_name = request.operation.clone();
        if !matches!(
            op_name.as_str(),
            "searchVectors" | "getPoints" | "searchByText"
        ) {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::NotFound,
                format!("unknown query operation `{op_name}`"),
            ));
        }
        if op_name == "searchByText" && !self.shared.config.expose_search_by_text {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::Unimplemented,
                "searchByText is not enabled for this vector connector",
            ));
        }

        let static_args = request
            .arguments
            .as_ref()
            .map(prost_struct_to_json_map_strict)
            .transpose()?
            .unwrap_or_default();
        let _ = check_consistent_static_space(&static_args)?;
        let predicate = request.predicate.clone();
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
        let spaces_snapshot = self.snapshot_spaces()?;

        let run = foreach(request.foreach, foreach_cfg, scope, move |var_structs| {
            let shared = Arc::clone(&shared);
            let op_name = op_name.clone();
            let static_args = static_args.clone();
            let predicate = predicate.clone();
            let scope_owned = scope_owned.clone();
            let actual_upstream_calls = Arc::clone(&actual_upstream_calls);
            let spaces_snapshot = spaces_snapshot.clone();

            async move {
                let var_results: Vec<NgcResult<Map<String, Value>>> = var_structs
                    .iter()
                    .map(prost_struct_to_json_map_strict)
                    .collect();
                if op_name == "searchVectors" {
                    let res = execute_foreach_search_batch(
                        &shared,
                        &spaces_snapshot,
                        &static_args,
                        &var_results,
                        predicate.as_ref(),
                        &scope_owned,
                        &actual_upstream_calls,
                    )
                    .await?;
                    return Ok(res
                        .into_iter()
                        .map(|r| r.map(|rows| rows.iter().map(json_map_to_prost_struct).collect()))
                        .collect());
                }
                if op_name == "getPoints" {
                    let res = execute_foreach_get_points_batch(
                        &shared,
                        &spaces_snapshot,
                        &static_args,
                        &var_results,
                        predicate.as_ref(),
                        &scope_owned,
                        &actual_upstream_calls,
                    )
                    .await?;
                    return Ok(res
                        .into_iter()
                        .map(|r| r.map(|rows| rows.iter().map(json_map_to_prost_struct).collect()))
                        .collect());
                }

                let res = execute_foreach_search_by_text_batch(
                    &shared,
                    &spaces_snapshot,
                    &static_args,
                    &var_results,
                    predicate.as_ref(),
                    &scope_owned,
                    &actual_upstream_calls,
                )
                .await?;
                Ok(res
                    .into_iter()
                    .map(|r| r.map(|rows| rows.iter().map(json_map_to_prost_struct).collect()))
                    .collect())
            }
        })?;

        let (chunk_stream, _) = run.into_parts();
        let started = Instant::now();

        struct ForeachStreamState {
            chunk_stream: BoxStream<RowSetChunk>,
            calls_handle: Arc<AtomicU32>,
            max_response_bytes: u64,
            acc_bytes: u64,
            rows_total: u64,
            truncated: bool,
            started: Instant,
            finished: bool,
        }

        let init = ForeachStreamState {
            chunk_stream,
            calls_handle: calls_for_complete,
            max_response_bytes,
            acc_bytes: 0,
            rows_total: 0,
            truncated: false,
            started,
            finished: false,
        };

        let inner: BoxStream<QueryResponse> = Box::pin(stream::unfold(init, |mut st| async move {
            if st.finished {
                return None;
            }
            match st.chunk_stream.next().await {
                Some(Ok(mut chunk)) => {
                    if st.truncated {
                        chunk.rows.clear();
                    } else if st.max_response_bytes > 0 && !chunk.rows.is_empty() {
                        let mut kept = Vec::with_capacity(chunk.rows.len());
                        for row in chunk.rows {
                            let row_map = prost_struct_to_json_map(&row);
                            let row_bytes = u64::try_from(encoded_json_struct_len(&row_map))
                                .unwrap_or(u64::MAX);
                            if st.acc_bytes.saturating_add(row_bytes) > st.max_response_bytes {
                                st.truncated = true;
                                break;
                            }
                            st.acc_bytes = st.acc_bytes.saturating_add(row_bytes);
                            kept.push(row);
                        }
                        chunk.rows = kept;
                    }
                    st.rows_total = st.rows_total.saturating_add(chunk.rows.len() as u64);
                    Some((
                        Ok(QueryResponse {
                            chunk: Some(query_response::Chunk::Rows(chunk)),
                        }),
                        st,
                    ))
                }
                Some(Err(err)) => {
                    st.finished = true;
                    Some((Err(err), st))
                }
                None => {
                    st.finished = true;
                    let latency_us =
                        u32::try_from(st.started.elapsed().as_micros()).unwrap_or(u32::MAX);
                    let complete = Complete {
                        next_cursor: String::new(),
                        truncated: st.truncated,
                        rows_total: st.rows_total,
                        upstream_calls: st.calls_handle.load(Ordering::Acquire),
                        latency_us,
                    };
                    Some((
                        Ok(QueryResponse {
                            chunk: Some(query_response::Chunk::Complete(complete)),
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
}

type BatchRowOutcome = NgcResult<Vec<Map<String, Value>>>;

async fn execute_foreach_search_batch<B: VectorBackend>(
    shared: &Arc<VectorShared<B>>,
    spaces: &BTreeMap<String, SpaceConfig>,
    static_args: &Map<String, Value>,
    var_results: &[NgcResult<Map<String, Value>>],
    predicate: Option<&gap_proto::ngc::v1::Expr>,
    scope: &CallScope,
    upstream_calls: &Arc<AtomicU32>,
) -> NgcResult<Vec<BatchRowOutcome>> {
    let mut outcomes: Vec<Option<BatchRowOutcome>> = vec![None; var_results.len()];
    // Preserve space grouping while executing batched backend search per space.
    let mut by_space: BTreeMap<String, Vec<(usize, SearchQuery)>> = BTreeMap::new();

    for (pos, var_res) in var_results.iter().enumerate() {
        let vars_map = match var_res {
            Ok(m) => m,
            Err(err) => {
                outcomes[pos] = Some(Err(err.clone()));
                continue;
            }
        };
        let merged = match merge_operation_args("searchVectors", static_args, vars_map) {
            Ok(m) => m,
            Err(err) => {
                outcomes[pos] = Some(Err(err));
                continue;
            }
        };
        match parse_and_validate_search(spaces, &shared.config, &merged, predicate, scope) {
            Ok(q) => {
                by_space
                    .entry(q.space.name.clone())
                    .or_default()
                    .push((pos, q));
            }
            Err(err) => {
                outcomes[pos] = Some(Err(err));
            }
        }
    }

    for (space_name, entries) in by_space {
        let Some(first_q) = entries.first().map(|(_, q)| q.clone()) else {
            continue;
        };
        let positions: Vec<usize> = entries.iter().map(|(p, _)| *p).collect();
        let queries: Vec<SearchQuery> = entries.into_iter().map(|(_, q)| q).collect();
        let req = BatchSearchReq {
            space: first_q.space,
            tenant_id: first_q.tenant_id,
            queries,
        };
        let batch_outcome = match run_with_scope_plain(
            scope,
            shared.backend.search_batch_outcome(req, scope),
        )
        .await
        {
            Ok(outcome) => {
                upstream_calls.fetch_add(outcome.upstream_calls, Ordering::AcqRel);
                outcome.result
            }
            Err(scope_err) => Err(scope_err),
        };
        match batch_outcome {
            Ok(batch_res) => {
                if batch_res.len() != positions.len() {
                    let mismatch_err = NgcErrorInfo::new(
                        NgcErrorCode::UpstreamError,
                        format!(
                            "vector backend search_batch returned {} results for {} queries in space `{space_name}`",
                            batch_res.len(),
                            positions.len()
                        ),
                    );
                    for pos in positions {
                        outcomes[pos] = Some(Err(mismatch_err.clone()));
                    }
                    continue;
                }
                for (pos, item_res) in positions.into_iter().zip(batch_res) {
                    let mapped = item_res.and_then(|hits| {
                        hits.into_iter()
                            .map(|h| {
                                hit_to_json_map(
                                    &shared.config,
                                    &shared.description.spec_hash,
                                    "searchVectors",
                                    &space_name,
                                    h,
                                    None,
                                )
                            })
                            .collect::<NgcResult<Vec<_>>>()
                    });
                    outcomes[pos] = Some(mapped);
                }
            }
            Err(batch_err) => {
                for pos in positions {
                    outcomes[pos] = Some(Err(batch_err.clone()));
                }
            }
        }
    }

    Ok(outcomes
        .into_iter()
        .map(|opt| {
            opt.unwrap_or_else(|| {
                Err(NgcErrorInfo::new(
                    NgcErrorCode::Internal,
                    "missing foreach batch outcome",
                ))
            })
        })
        .collect())
}

struct ParsedGetPointsItem {
    space: SpaceConfig,
    tenant_id: String,
    ids: Vec<String>,
    filter: crate::filter::FilterAst,
    include_payload: bool,
    include_vector: bool,
}

fn parse_and_validate_get_points(
    spaces: &BTreeMap<String, SpaceConfig>,
    config: &VectorConfig,
    args: &Map<String, Value>,
    predicate: Option<&gap_proto::ngc::v1::Expr>,
    scope: &CallScope,
) -> NgcResult<ParsedGetPointsItem> {
    let tenant_id = validate_tenant_id(scope, config.require_tenant_id)?;
    let _ = check_consistent_static_space(args)?;
    let space_name = validate_required_string(args.get("space"), "space")?;
    let space = resolve_space_or_forbidden(spaces, &space_name)?.clone();
    let filter = compile_combined_filter(&space, &tenant_id, predicate, None)?;
    let ids = validate_ids_list(args.get("ids"), true)?.unwrap_or_default();
    let include_payload = validate_bool_arg(args.get("includePayload"), true, "includePayload")?;
    let include_vector = validate_bool_arg(args.get("includeVector"), false, "includeVector")?;
    Ok(ParsedGetPointsItem {
        space,
        tenant_id,
        ids,
        filter,
        include_payload,
        include_vector,
    })
}

async fn execute_foreach_get_points_batch<B: VectorBackend>(
    shared: &Arc<VectorShared<B>>,
    spaces: &BTreeMap<String, SpaceConfig>,
    static_args: &Map<String, Value>,
    var_results: &[NgcResult<Map<String, Value>>],
    predicate: Option<&gap_proto::ngc::v1::Expr>,
    scope: &CallScope,
    upstream_calls: &Arc<AtomicU32>,
) -> NgcResult<Vec<BatchRowOutcome>> {
    let mut outcomes: Vec<Option<BatchRowOutcome>> = vec![None; var_results.len()];
    let mut by_space: BTreeMap<String, Vec<(usize, ParsedGetPointsItem)>> = BTreeMap::new();

    for (pos, var_res) in var_results.iter().enumerate() {
        let vars_map = match var_res {
            Ok(m) => m,
            Err(err) => {
                outcomes[pos] = Some(Err(err.clone()));
                continue;
            }
        };
        let merged = match merge_operation_args("getPoints", static_args, vars_map) {
            Ok(m) => m,
            Err(err) => {
                outcomes[pos] = Some(Err(err));
                continue;
            }
        };
        match parse_and_validate_get_points(spaces, &shared.config, &merged, predicate, scope) {
            Ok(item) => {
                by_space
                    .entry(item.space.name.clone())
                    .or_default()
                    .push((pos, item));
            }
            Err(err) => {
                outcomes[pos] = Some(Err(err));
            }
        }
    }

    for (space_name, entries) in by_space {
        let Some((_, first)) = entries.first() else {
            continue;
        };
        let mut seen_ids = BTreeSet::new();
        let mut coalesced_ids = Vec::new();
        let mut any_payload = false;
        let mut any_vector = false;
        for (_, item) in &entries {
            any_payload |= item.include_payload;
            any_vector |= item.include_vector;
            for id in &item.ids {
                if seen_ids.insert(id.clone()) {
                    coalesced_ids.push(id.clone());
                }
            }
        }
        let req = GetPointsReq {
            space: first.space.clone(),
            tenant_id: first.tenant_id.clone(),
            ids: coalesced_ids,
            filter: first.filter.clone(),
            include_payload: any_payload,
            include_vector: any_vector,
        };
        let gp_outcome = match run_with_scope_plain(
            scope,
            shared.backend.get_points_outcome(req, scope),
        )
        .await
        {
            Ok(outcome) => {
                upstream_calls.fetch_add(outcome.upstream_calls, Ordering::AcqRel);
                outcome.result
            }
            Err(scope_err) => Err(scope_err),
        };
        match gp_outcome {
            Ok(points) => {
                let mut by_id: BTreeMap<String, BackendPoint> = BTreeMap::new();
                for pt in points {
                    by_id.entry(pt.id.clone()).or_insert(pt);
                }
                for (pos, item) in entries {
                    let mut rows = Vec::new();
                    let mut item_seen = BTreeSet::new();
                    for id in &item.ids {
                        if item_seen.insert(id.as_str())
                            && let Some(pt) = by_id.get(id)
                        {
                            let mut projected = pt.clone();
                            if !item.include_payload {
                                projected.payload = None;
                            }
                            if !item.include_vector {
                                projected.vector = None;
                            }
                            rows.push(point_to_json_map(
                                &shared.config,
                                &shared.description.spec_hash,
                                "getPoints",
                                &space_name,
                                projected,
                            ));
                        }
                    }
                    outcomes[pos] = Some(Ok(rows));
                }
            }
            Err(err) => {
                for (pos, _) in entries {
                    outcomes[pos] = Some(Err(err.clone()));
                }
            }
        }
    }

    Ok(outcomes
        .into_iter()
        .map(|opt| {
            opt.unwrap_or_else(|| {
                Err(NgcErrorInfo::new(
                    NgcErrorCode::Internal,
                    "missing foreach getPoints batch outcome",
                ))
            })
        })
        .collect())
}

async fn execute_foreach_search_by_text_batch<B: VectorBackend>(
    shared: &Arc<VectorShared<B>>,
    spaces: &BTreeMap<String, SpaceConfig>,
    static_args: &Map<String, Value>,
    var_results: &[NgcResult<Map<String, Value>>],
    predicate: Option<&gap_proto::ngc::v1::Expr>,
    scope: &CallScope,
    upstream_calls: &Arc<AtomicU32>,
) -> NgcResult<Vec<BatchRowOutcome>> {
    type TextBatchKey = (String, String, u32, Option<u32>, String);
    let mut outcomes: Vec<Option<BatchRowOutcome>> = vec![None; var_results.len()];
    let mut grouped: BTreeMap<TextBatchKey, Vec<(usize, TextSearchReq)>> = BTreeMap::new();

    for (pos, var_res) in var_results.iter().enumerate() {
        if !shared.config.expose_search_by_text {
            outcomes[pos] = Some(Err(NgcErrorInfo::new(
                NgcErrorCode::Unimplemented,
                "searchByText is not enabled for this vector connector",
            )));
            continue;
        }
        let vars_map = match var_res {
            Ok(m) => m,
            Err(err) => {
                outcomes[pos] = Some(Err(err.clone()));
                continue;
            }
        };
        let merged = match merge_operation_args("searchByText", static_args, vars_map) {
            Ok(m) => m,
            Err(err) => {
                outcomes[pos] = Some(Err(err));
                continue;
            }
        };
        let parsed = (|| -> NgcResult<TextSearchReq> {
            let tenant_id = validate_tenant_id(scope, shared.config.require_tenant_id)?;
            let _ = check_consistent_static_space(&merged)?;
            let space_name = validate_required_string(merged.get("space"), "space")?;
            let space = resolve_space_or_forbidden(spaces, &space_name)?.clone();
            let query_text = validate_required_string(merged.get("queryText"), "queryText")?;
            let top_k = validate_top_k(merged.get("topK"), 10, shared.config.max_page_size)?;
            let min_score = validate_min_score(merged.get("minScore"))?;
            let include_payload =
                validate_bool_arg(merged.get("includePayload"), true, "includePayload")?;
            let include_vector =
                validate_bool_arg(merged.get("includeVector"), false, "includeVector")?;
            let filter =
                compile_combined_filter(&space, &tenant_id, predicate, merged.get("filter"))?;
            Ok(TextSearchReq {
                space,
                tenant_id,
                query_text,
                top_k,
                filter,
                min_score,
                include_payload,
                include_vector,
            })
        })();
        match parsed {
            Ok(req) => {
                let key = (
                    req.space.name.clone(),
                    req.query_text.clone(),
                    req.top_k,
                    req.min_score.map(f32::to_bits),
                    format!("{:?}", req.filter),
                );
                grouped.entry(key).or_default().push((pos, req));
            }
            Err(err) => {
                outcomes[pos] = Some(Err(err));
            }
        }
    }

    for (_, entries) in grouped {
        let Some((_, first)) = entries.first() else {
            continue;
        };
        let any_payload = entries.iter().any(|(_, r)| r.include_payload);
        let any_vector = entries.iter().any(|(_, r)| r.include_vector);
        let space_name = first.space.name.clone();
        let req = TextSearchReq {
            space: first.space.clone(),
            tenant_id: first.tenant_id.clone(),
            query_text: first.query_text.clone(),
            top_k: first.top_k,
            filter: first.filter.clone(),
            min_score: first.min_score,
            include_payload: any_payload,
            include_vector: any_vector,
        };
        let text_outcome =
            match run_with_scope_plain(scope, shared.backend.search_by_text_outcome(req, scope))
                .await
            {
                Ok(outcome) => {
                    upstream_calls.fetch_add(outcome.upstream_calls, Ordering::AcqRel);
                    outcome.result
                }
                Err(scope_err) => Err(scope_err),
            };
        match text_outcome {
            Ok(hits) => {
                for (pos, item) in entries {
                    let mapped = hits
                        .iter()
                        .cloned()
                        .map(|mut h| {
                            if !item.include_payload {
                                h.payload = None;
                            }
                            if !item.include_vector {
                                h.vector = None;
                            }
                            hit_to_json_map(
                                &shared.config,
                                &shared.description.spec_hash,
                                "searchByText",
                                &space_name,
                                h,
                                Some("upstream_backend"),
                            )
                        })
                        .collect::<NgcResult<Vec<_>>>();
                    outcomes[pos] = Some(mapped);
                }
            }
            Err(err) => {
                for (pos, _) in entries {
                    outcomes[pos] = Some(Err(err.clone()));
                }
            }
        }
    }

    Ok(outcomes
        .into_iter()
        .map(|opt| {
            opt.unwrap_or_else(|| {
                Err(NgcErrorInfo::new(
                    NgcErrorCode::Internal,
                    "missing foreach searchByText batch outcome",
                ))
            })
        })
        .collect())
}

impl<B: VectorBackend> Connector for VectorConnector<B> {
    async fn describe(
        &self,
        request: DescribeRequest,
        _scope: CallScope,
    ) -> NgcResult<DescribeResponse> {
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
        check_scope(&scope)?;
        let permit = self.acquire_permit()?;

        if !request.foreach.is_empty() {
            return self.start_foreach_query(request, &scope, permit);
        }

        let op_name = request.operation.clone();
        if matches!(op_name.as_str(), "upsertPoints" | "deletePoints") {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                format!("operation `{op_name}` is a mutation and must be invoked via Mutate"),
            ));
        }
        if !matches!(
            op_name.as_str(),
            "searchVectors" | "getPoints" | "searchByText"
        ) {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::NotFound,
                format!("unknown query operation `{op_name}`"),
            ));
        }

        let args = request
            .arguments
            .as_ref()
            .map(prost_struct_to_json_map_strict)
            .transpose()?
            .unwrap_or_default();
        let predicate = request.predicate.as_ref();
        let started = Instant::now();

        let (mut rows, calls) = match op_name.as_str() {
            "searchVectors" => self.run_search_vectors(&args, predicate, &scope).await?,
            "getPoints" => self.run_get_points(&args, predicate, &scope).await?,
            "searchByText" => self.run_search_by_text(&args, predicate, &scope).await?,
            _ => unreachable!(),
        };

        let max_response_bytes = self.shared.config.max_response_bytes;
        let mut truncated = false;
        if max_response_bytes > 0 {
            let mut acc_bytes = 0_u64;
            let mut keep = 0_usize;
            for row in &rows {
                let row_bytes = u64::try_from(encoded_json_struct_len(row)).unwrap_or(u64::MAX);
                if acc_bytes.saturating_add(row_bytes) > max_response_bytes {
                    truncated = true;
                    break;
                }
                acc_bytes = acc_bytes.saturating_add(row_bytes);
                keep += 1;
            }
            if truncated {
                rows.truncate(keep);
            }
        }

        let structs: Vec<_> = rows.iter().map(json_map_to_prost_struct).collect();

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
                    upstream_calls: calls,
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
        let _permit = self.acquire_permit()?;

        let op_name = request.operation.as_str();
        if !matches!(op_name, "upsertPoints" | "deletePoints") {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::NotFound,
                format!("unknown mutation operation `{op_name}`"),
            ));
        }

        let tenant_id = validate_tenant_id(&scope, self.shared.config.require_tenant_id)?;
        let args = request
            .arguments
            .as_ref()
            .map(prost_struct_to_json_map_strict)
            .transpose()?
            .unwrap_or_default();

        let idempotency_key = request
            .ctx
            .as_ref()
            .map(|c| c.idempotency_key.trim().to_owned())
            .unwrap_or_default();
        let canon_val = canonicalize_json_for_hash(&Value::Object(args.clone()));
        let canonical_args = serde_json::to_vec(&canon_val).map_err(|e| {
            NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                format!("failed to canonicalize mutation arguments: {e}"),
            )
        })?;
        let args_hash = blake3_hash(&canonical_args);

        let cache_key = if !request.dry_run && !idempotency_key.is_empty() {
            let key = (tenant_id.clone(), op_name.to_owned(), idempotency_key);
            let mut guard = self.shared.idempotency.lock().map_err(|_| {
                NgcErrorInfo::new(NgcErrorCode::Internal, "idempotency mutex poisoned")
            })?;
            if let Some(replayed) = guard.lookup(&key, args_hash, SystemTime::now())? {
                return Ok(replayed);
            }
            Some(key)
        } else {
            None
        };

        let spaces = self.snapshot_spaces()?;
        let response = match op_name {
            "upsertPoints" => {
                let _ = check_consistent_static_space(&args)?;
                let input = unwrap_input_map(&args);
                let space_name = validate_required_string(input.get("space"), "space")?;
                let space = resolve_space_or_forbidden(&spaces, &space_name)?.clone();
                if !space.prefilter_supported {
                    return Err(NgcErrorInfo::new(
                        NgcErrorCode::FailedPrecondition,
                        format!(
                            "space `{}` does not support mandatory native pre-filtering (VEC-008)",
                            space.name
                        ),
                    ));
                }
                let raw_points =
                    input
                        .get("points")
                        .and_then(Value::as_array)
                        .ok_or_else(|| {
                            NgcErrorInfo::new(
                                NgcErrorCode::InvalidArgument,
                                "points must be a non-empty array",
                            )
                        })?;
                if raw_points.is_empty() {
                    return Err(NgcErrorInfo::new(
                        NgcErrorCode::InvalidArgument,
                        "points array must not be empty",
                    ));
                }
                let mut points = Vec::with_capacity(raw_points.len());
                let mut seen_ids = BTreeSet::new();
                for (idx, item) in raw_points.iter().enumerate() {
                    let Some(obj) = item.as_object() else {
                        return Err(NgcErrorInfo::new(
                            NgcErrorCode::InvalidArgument,
                            format!("points[{idx}] must be an object"),
                        ));
                    };
                    let id = validate_required_string(obj.get("id"), "id")?;
                    if !seen_ids.insert(id.clone()) {
                        return Err(NgcErrorInfo::new(
                            NgcErrorCode::InvalidArgument,
                            format!("duplicate point id `{id}` in upsertPoints batch"),
                        ));
                    }
                    let raw_vec = obj.get("vector").and_then(Value::as_array).ok_or_else(|| {
                        NgcErrorInfo::new(
                            NgcErrorCode::InvalidArgument,
                            format!("points[{idx}].vector must be an array"),
                        )
                    })?;
                    let vector = validate_f32_vector(raw_vec, space.dimension)?;
                    let payload = match obj.get("payload") {
                        None | Some(Value::Null) => None,
                        Some(v @ Value::Object(_)) => Some(v.clone()),
                        Some(_) => {
                            return Err(NgcErrorInfo::new(
                                NgcErrorCode::InvalidArgument,
                                format!("points[{idx}].payload must be a JSON object"),
                            ));
                        }
                    };
                    points.push(UpsertPoint {
                        id,
                        vector,
                        payload,
                    });
                }

                let req = UpsertPointsReq {
                    space,
                    tenant_id: tenant_id.clone(),
                    points,
                };
                let outcome = run_with_scope(
                    &scope,
                    self.shared
                        .backend
                        .upsert_points(req, request.dry_run, &scope),
                )
                .await?;

                if request.dry_run {
                    let mut report = Map::new();
                    report.insert("space".to_owned(), Value::String(space_name));
                    report.insert("wouldUpsert".to_owned(), json!(outcome.upserted));
                    report.insert("ids".to_owned(), json!(outcome.ids));
                    MutateResponse {
                        result: None,
                        outcome: MutationOutcome::OutcomeDryRun as i32,
                        was_replayed: false,
                        compensation_token: String::new(),
                        error: None,
                        dry_run_report: Some(json_map_to_prost_struct(&report)),
                    }
                } else {
                    let comp_token = json!({
                        "space": space_name,
                        "ids": outcome.ids,
                    })
                    .to_string();
                    let mut result = Map::new();
                    result.insert("upserted".to_owned(), json!(outcome.upserted));
                    result.insert("ids".to_owned(), json!(outcome.ids));
                    MutateResponse {
                        result: Some(json_map_to_prost_struct(&result)),
                        outcome: MutationOutcome::OutcomeApplied as i32,
                        was_replayed: false,
                        compensation_token: comp_token,
                        error: None,
                        dry_run_report: None,
                    }
                }
            }
            "deletePoints" => {
                let (space_name, ids, raw_filter) = parse_delete_args(&args)?;
                let space = resolve_space_or_forbidden(&spaces, &space_name)?.clone();
                if matches!(ids.as_deref(), Some([])) {
                    return Err(NgcErrorInfo::new(
                        NgcErrorCode::InvalidArgument,
                        "deletePoints `ids` must not be empty",
                    ));
                }
                if ids.is_none() && raw_filter.is_none() {
                    return Err(NgcErrorInfo::new(
                        NgcErrorCode::InvalidArgument,
                        "deletePoints requires non-empty `ids` or a `filter`",
                    ));
                }
                let filter =
                    compile_combined_filter(&space, &tenant_id, None, raw_filter.as_ref())?;
                let req = DeletePointsReq {
                    space,
                    tenant_id: tenant_id.clone(),
                    ids,
                    filter,
                };
                let outcome = run_with_scope(
                    &scope,
                    self.shared
                        .backend
                        .delete_points(req, request.dry_run, &scope),
                )
                .await?;

                if request.dry_run {
                    let mut report = Map::new();
                    report.insert("space".to_owned(), Value::String(space_name));
                    report.insert("wouldDelete".to_owned(), json!(outcome.deleted));
                    MutateResponse {
                        result: None,
                        outcome: MutationOutcome::OutcomeDryRun as i32,
                        was_replayed: false,
                        compensation_token: String::new(),
                        error: None,
                        dry_run_report: Some(json_map_to_prost_struct(&report)),
                    }
                } else {
                    let mut result = Map::new();
                    result.insert("deleted".to_owned(), json!(outcome.deleted));
                    MutateResponse {
                        result: Some(json_map_to_prost_struct(&result)),
                        outcome: MutationOutcome::OutcomeApplied as i32,
                        was_replayed: false,
                        compensation_token: String::new(),
                        error: None,
                        dry_run_report: None,
                    }
                }
            }
            _ => unreachable!(),
        };

        if let Some(key) = cache_key {
            let mut guard = self.shared.idempotency.lock().map_err(|_| {
                NgcErrorInfo::new(NgcErrorCode::Internal, "idempotency mutex poisoned")
            })?;
            guard.insert(key, args_hash, response.clone(), SystemTime::now());
        }

        Ok(response)
    }

    async fn health(&self, _request: HealthRequest, scope: CallScope) -> NgcResult<HealthResponse> {
        check_scope(&scope)?;
        let _permit = self.acquire_permit()?;
        run_with_scope(&scope, self.shared.backend.health_check(&scope)).await?;
        Ok(HealthResponse {
            status: ServingStatus::Serving as i32,
            version: NGC_WIRE_VERSION.to_owned(),
            details: None,
        })
    }

    async fn explain(&self, request: QueryRequest, scope: CallScope) -> NgcResult<ExplainResponse> {
        check_scope(&scope)?;
        let spaces = self.snapshot_spaces()?;
        let args = request
            .arguments
            .as_ref()
            .map(prost_struct_to_json_map_strict)
            .transpose()?
            .unwrap_or_default();
        let tenant_id = validate_tenant_id(&scope, self.shared.config.require_tenant_id)?;
        let _ = check_consistent_static_space(&args)?;
        let unwrapped = unwrap_input_map(&args);
        let space_name = validate_required_string(unwrapped.get("space"), "space")?;
        let space = resolve_space_or_forbidden(&spaces, &space_name)?;
        let filter = compile_combined_filter(
            space,
            &tenant_id,
            request.predicate.as_ref(),
            unwrapped.get("filter"),
        )?;
        if self.shared.config.backend == BackendKind::Chroma {
            let _ = crate::filter::to_chroma_filter(&filter)?;
        }
        let mut details = Map::new();
        details.insert(
            "backend".to_owned(),
            Value::String(self.shared.config.backend.as_str().to_owned()),
        );
        details.insert("space".to_owned(), Value::String(space.name.clone()));
        details.insert("prefilter".to_owned(), Value::String(format!("{filter:?}")));
        Ok(ExplainResponse {
            native_query: format!(
                "{}:{}:{}",
                self.shared.config.backend.as_str(),
                request.operation,
                space.effective_collection(
                    self.shared.config.backend,
                    &self.shared.config.pg_table_prefix
                )
            ),
            details: Some(json_map_to_prost_struct(&details)),
        })
    }
}

fn build_description(config: &VectorConfig) -> ConnectorDescription {
    let schema_sdl = build_vector_sdl(config.expose_search_by_text);
    let spec_hash = compute_spec_hash(config, &schema_sdl);
    let operations = build_operation_descriptors(config);
    let default_timeout_ms = u32::try_from(config.request_timeout.as_millis()).unwrap_or(30_000);

    ConnectorDescription {
        connector_id: config.connector_id.clone(),
        connector_version: config.connector_version.clone(),
        ngc_version: NGC_WIRE_VERSION.to_owned(),
        protocol: Protocol::Custom as i32,
        spec_hash,
        capabilities: Some(Capabilities {
            foreach_batch: true,
            predicate_ops: advertised_predicate_ops(config.backend).to_vec(),
            order_by: false,
            pagination: PaginationKind::PaginationNone as i32,
            native_traverse: false,
            subscribe: false,
            tasks: false,
            dry_run: true,
            idempotency: true,
            sketch: false,
            explain: true,
            as_of: false,
        }),
        limits: Some(Limits {
            max_batch_size: config.max_batch_size,
            max_in_flight: config.max_in_flight,
            max_page_size: config.max_page_size,
            default_timeout_ms,
            max_response_bytes: config.max_response_bytes,
        }),
        schema_sdl,
        operations,
        meta: Some(MetaSummary {
            node_categories: vec![
                crate::VECTOR_BACKEND_CATEGORY.to_owned(),
                format!(
                    "{}:{}",
                    crate::VECTOR_BACKEND_CATEGORY,
                    config.backend.as_str()
                ),
            ],
            edge_predicates: Vec::new(),
            synopsis_hint: format!("{} vector store connector", config.backend.as_str()),
        }),
        auth: None,
    }
}

async fn run_with_scope_plain<F, T>(scope: &CallScope, fut: F) -> NgcResult<T>
where
    F: std::future::Future<Output = T>,
{
    tokio::select! {
        biased;
        () = scope.cancel.cancelled() => {
            Err(NgcErrorInfo::new(NgcErrorCode::Cancelled, "call cancelled"))
        }
        () = sleep_until(scope.deadline) => {
            Err(NgcErrorInfo::new(NgcErrorCode::DeadlineExceeded, "call deadline exceeded"))
        }
        res = fut => Ok(res),
    }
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

fn unwrap_input_map(args: &Map<String, Value>) -> Map<String, Value> {
    if let Some(Value::Object(inner)) = args.get("input") {
        inner.clone()
    } else {
        args.clone()
    }
}

fn args_space_name(args: &Map<String, Value>) -> String {
    unwrap_input_map(args)
        .get("space")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned()
}

fn parse_and_validate_search(
    spaces: &BTreeMap<String, SpaceConfig>,
    config: &VectorConfig,
    args: &Map<String, Value>,
    predicate: Option<&gap_proto::ngc::v1::Expr>,
    scope: &CallScope,
) -> NgcResult<SearchQuery> {
    let tenant_id = validate_tenant_id(scope, config.require_tenant_id)?;
    let _ = check_consistent_static_space(args)?;
    let input = unwrap_input_map(args);
    let space_name = validate_required_string(input.get("space"), "space")?;
    let space = resolve_space_or_forbidden(spaces, &space_name)?.clone();

    let raw_vec = input
        .get("vector")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "vector must be a number array",
            )
        })?;
    let vector = validate_f32_vector(raw_vec, space.dimension)?;
    let min_score = validate_min_score(input.get("minScore"))?;
    let top_k = validate_top_k(input.get("topK"), 10, config.max_page_size)?;
    let include_payload = validate_bool_arg(input.get("includePayload"), true, "includePayload")?;
    let include_vector = validate_bool_arg(input.get("includeVector"), false, "includeVector")?;
    let filter = compile_combined_filter(&space, &tenant_id, predicate, input.get("filter"))?;

    Ok(SearchQuery {
        space,
        tenant_id,
        vector,
        top_k,
        filter,
        min_score,
        include_payload,
        include_vector,
    })
}

fn extract_optional_space(map: &Map<String, Value>) -> NgcResult<Option<String>> {
    let input = unwrap_input_map(map);
    match input.get("space") {
        None | Some(Value::Null) => Ok(None),
        Some(val) => validate_required_string(Some(val), "space").map(Some),
    }
}

fn parse_delete_args(
    args: &Map<String, Value>,
) -> NgcResult<(String, Option<Vec<String>>, Option<Value>)> {
    let _ = check_consistent_static_space(args)?;
    let mut tok_parsed: Option<(String, Option<Vec<String>>)> = None;
    if let Some(tok_raw) = args.get("compensationToken") {
        match tok_raw {
            Value::Null => {}
            Value::String(tok) if tok.trim().is_empty() => {}
            Value::String(tok) => {
                let Value::Object(tok_map) = serde_json::from_str::<Value>(tok).map_err(|_| {
                    NgcErrorInfo::new(
                        NgcErrorCode::InvalidArgument,
                        "compensationToken must be a JSON object",
                    )
                })?
                else {
                    return Err(NgcErrorInfo::new(
                        NgcErrorCode::InvalidArgument,
                        "compensationToken must be a JSON object",
                    ));
                };
                let space = validate_required_string(tok_map.get("space"), "space")?;
                let ids = validate_ids_list(tok_map.get("ids"), true)?;
                tok_parsed = Some((space, ids));
            }
            _ => {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    "compensationToken must be a JSON string",
                ));
            }
        }
    }

    let mut orig_parsed: Option<(String, Option<Vec<String>>)> = None;
    if let Some(Value::Object(orig)) = args.get("originalArguments") {
        let orig_input = unwrap_input_map(orig);
        if let Some(space_val) = orig_input.get("space") {
            let space = validate_required_string(Some(space_val), "space")?;
            let ids = orig_input
                .get("points")
                .and_then(Value::as_array)
                .map(|pts| {
                    pts.iter()
                        .filter_map(|p| p.get("id").and_then(Value::as_str).map(ToOwned::to_owned))
                        .collect::<Vec<_>>()
                })
                .filter(|ids| !ids.is_empty());
            orig_parsed = Some((space, ids));
        }
    }

    let explicit_space = extract_optional_space(args)?;
    let mut seen_spaces: Vec<&str> = Vec::new();
    if let Some((ref s, _)) = tok_parsed {
        seen_spaces.push(s.trim());
    }
    if let Some((ref s, _)) = orig_parsed {
        seen_spaces.push(s.trim());
    }
    if let Some(ref s) = explicit_space {
        seen_spaces.push(s.trim());
    }
    if let Some(&first) = seen_spaces.first()
        && seen_spaces.iter().any(|&other| other != first)
    {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            "conflicting space values across deletePoints arguments",
        ));
    }

    // Support SagaRunner compensation payloads (`{ compensationToken, originalArguments, ... }`).
    if let Some((space, ids)) = tok_parsed {
        return Ok((space, ids, None));
    }
    if let Some((space, Some(ids))) = orig_parsed {
        return Ok((space, Some(ids), None));
    }

    let input = unwrap_input_map(args);
    let space = validate_required_string(input.get("space"), "space")?;
    let ids = validate_ids_list(input.get("ids"), false)?;
    let filter = input.get("filter").filter(|v| !v.is_null()).cloned();
    Ok((space, ids, filter))
}

fn substitute_placeholders(val: &Value, vars: &Map<String, Value>) -> Value {
    match val {
        Value::String(s) if s.starts_with('$') => {
            let var_name = &s[1..];
            vars.get(var_name).cloned().unwrap_or_else(|| val.clone())
        }
        Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|i| substitute_placeholders(i, vars))
                .collect(),
        ),
        Value::Object(map) => {
            let mut out = Map::with_capacity(map.len());
            for (k, v) in map {
                out.insert(k.clone(), substitute_placeholders(v, vars));
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

fn has_any_space_key(args: &Map<String, Value>) -> bool {
    args.get("space").is_some_and(|v| !v.is_null())
        || args
            .get("input")
            .and_then(Value::as_object)
            .and_then(|m| m.get("space"))
            .is_some_and(|v| !v.is_null())
}

fn check_consistent_static_space(args: &Map<String, Value>) -> NgcResult<Option<&str>> {
    let direct = args
        .get("space")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.starts_with('$'));
    let nested = args
        .get("input")
        .and_then(Value::as_object)
        .and_then(|m| m.get("space"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.starts_with('$'));
    if let (Some(d), Some(n)) = (direct, nested)
        && d != n
    {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            "conflicting `space` and `input.space` arguments (VEC-008)",
        ));
    }
    Ok(direct.or(nested))
}

fn check_no_foreach_space_override(
    static_args: &Map<String, Value>,
    vars: &Map<String, Value>,
) -> NgcResult<()> {
    let _ = check_consistent_static_space(vars)?;
    let Some(base_space) = check_consistent_static_space(static_args)? else {
        return Ok(());
    };
    let mut candidate_vals: Vec<&Value> = Vec::new();
    if let Some(v) = vars.get("space") {
        candidate_vals.push(v);
    }
    if let Some(v) = vars
        .get("input")
        .and_then(Value::as_object)
        .and_then(|m| m.get("space"))
    {
        candidate_vals.push(v);
    }
    for val in candidate_vals {
        let matches_base = val.as_str().map(str::trim) == Some(base_space);
        if !matches_base {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "foreach entry cannot override statically bound `space` (VEC-008)",
            ));
        }
    }
    Ok(())
}

fn merge_operation_args(
    op_name: &str,
    static_args: &Map<String, Value>,
    vars: &Map<String, Value>,
) -> NgcResult<Map<String, Value>> {
    check_no_foreach_space_override(static_args, vars)?;

    let substituted = match substitute_placeholders(&Value::Object(static_args.clone()), vars) {
        Value::Object(m) => m,
        _ => static_args.clone(),
    };
    let substituted_space = check_consistent_static_space(&substituted)?;
    check_no_foreach_space_override(&substituted, vars)?;
    if substituted_space.is_none() && has_any_space_key(static_args) && has_any_space_key(vars) {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            "foreach entry cannot override statically bound `space` (VEC-008)",
        ));
    }

    if op_name == "searchVectors" {
        let mut base_input = match substituted.get("input") {
            Some(Value::Object(m)) => m.clone(),
            _ => substituted.clone(),
        };
        if !base_input.contains_key("space")
            && let Some(top_space) = substituted.get("space").filter(|v| !v.is_null())
        {
            base_input.insert("space".to_owned(), top_space.clone());
        }
        if let Some(Value::Object(var_input)) = vars.get("input") {
            for (k, v) in var_input {
                base_input.insert(k.clone(), v.clone());
            }
        }
        for key in [
            "space",
            "vector",
            "topK",
            "filter",
            "minScore",
            "includePayload",
            "includeVector",
        ] {
            if let Some(v) = vars.get(key) {
                base_input.insert(key.to_owned(), v.clone());
            }
        }
        // Handle FOREACH_ITEM pipeline bindings such as `toVar: "v"` when `vector` was bound to `$v`.
        if !base_input.contains_key("vector")
            && vars.len() == 1
            && let Some(only_val) = vars.values().next()
            && only_val.is_array()
        {
            base_input.insert("vector".to_owned(), only_val.clone());
        }
        let mut wrapper = Map::new();
        wrapper.insert("input".to_owned(), Value::Object(base_input));
        let _ = check_consistent_static_space(&wrapper)?;
        return Ok(wrapper);
    }

    let mut merged = substituted;
    for (k, v) in vars {
        merged.insert(k.clone(), v.clone());
    }
    if op_name == "getPoints"
        && !merged.contains_key("ids")
        && vars.len() == 1
        && let Some(only_val) = vars.values().next()
    {
        if only_val.is_array() {
            merged.insert("ids".to_owned(), only_val.clone());
        } else if only_val.is_string() {
            merged.insert("ids".to_owned(), Value::Array(vec![only_val.clone()]));
        }
    }
    if op_name == "searchByText"
        && !merged.contains_key("queryText")
        && vars.len() == 1
        && let Some(only_val) = vars.values().next()
        && only_val.is_string()
    {
        merged.insert("queryText".to_owned(), only_val.clone());
    }
    let _ = check_consistent_static_space(&merged)?;
    Ok(merged)
}

fn hit_to_json_map(
    config: &VectorConfig,
    desc_hash: &str,
    operation: &str,
    space: &str,
    hit: crate::backend::BackendHit,
    embedding_owner: Option<&str>,
) -> NgcResult<Map<String, Value>> {
    if !hit.score.is_finite() {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::UpstreamError,
            "vector backend returned non-finite score",
        ));
    }
    let mut map = Map::new();
    map.insert("id".to_owned(), Value::String(hit.id));
    map.insert("score".to_owned(), json!(hit.score));
    if let Some(payload) = hit.payload {
        map.insert("payload".to_owned(), payload);
    }
    if let Some(vector) = hit.vector {
        map.insert("vector".to_owned(), json!(vector));
    }
    map.insert(
        "provenance".to_owned(),
        build_provenance(
            &config.connector_id,
            operation,
            space,
            desc_hash,
            config.trust_tier,
            embedding_owner,
        ),
    );
    Ok(map)
}

fn point_to_json_map(
    config: &VectorConfig,
    desc_hash: &str,
    operation: &str,
    space: &str,
    pt: crate::backend::BackendPoint,
) -> Map<String, Value> {
    let mut map = Map::new();
    map.insert("id".to_owned(), Value::String(pt.id));
    if let Some(payload) = pt.payload {
        map.insert("payload".to_owned(), payload);
    }
    if let Some(vector) = pt.vector {
        map.insert("vector".to_owned(), json!(vector));
    }
    map.insert(
        "provenance".to_owned(),
        build_provenance(
            &config.connector_id,
            operation,
            space,
            desc_hash,
            config.trust_tier,
            None,
        ),
    );
    map
}

const fn varint_len_u64(mut v: u64) -> usize {
    let mut len = 1;
    while v >= 0x80 {
        v >>= 7;
        len += 1;
    }
    len
}

fn varint_len_usize(v: usize) -> usize {
    varint_len_u64(u64::try_from(v).unwrap_or(u64::MAX))
}

fn encoded_json_value_len(val: &Value) -> usize {
    match val {
        Value::Null => 1 + 1,
        Value::Bool(_) => 1 + 1,
        Value::Number(_) => 1 + 8,
        Value::String(s) => 1 + varint_len_usize(s.len()) + s.len(),
        Value::Array(items) => {
            let inner: usize = items
                .iter()
                .map(|elem| {
                    let elem_len = encoded_json_value_len(elem);
                    1 + varint_len_usize(elem_len) + elem_len
                })
                .sum();
            1 + varint_len_usize(inner) + inner
        }
        Value::Object(map) => {
            let inner = encoded_json_struct_len(map);
            1 + varint_len_usize(inner) + inner
        }
    }
}

fn encoded_json_struct_len(map: &Map<String, Value>) -> usize {
    map.iter()
        .map(|(k, v)| {
            let key_len = if k.is_empty() {
                0
            } else {
                1 + varint_len_usize(k.len()) + k.len()
            };
            let v_inner = encoded_json_value_len(v);
            let val_len = 1 + varint_len_usize(v_inner) + v_inner;
            let entry_len = key_len + val_len;
            1 + varint_len_usize(entry_len) + entry_len
        })
        .sum()
}
