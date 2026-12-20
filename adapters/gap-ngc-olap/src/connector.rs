//! `Connector` trait implementation for `gap-ngc-olap` (`DATA-001`..`DATA-006`, `ADR-039`).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use futures_util::stream;
use gap_core::error::{NgcErrorCode, NgcErrorInfo};
use gap_ngc_sdk::connector::{BoxStream, CallScope, Connector, NgcResult};
use gap_ngc_sdk::error::{
    json_map_to_prost_struct, prost_struct_to_json_map_strict, prost_value_to_json,
};
use gap_ngc_sdk::foreach::{
    CanonicalKey, ForeachConfig, PartitionOptions, foreach, partition_by_key,
    truncate_rows_to_byte_cap,
};
use gap_proto::NGC_WIRE_VERSION;
use gap_proto::ngc::v1::{
    ApprovalProof, Capabilities, Complete, ConnectorDescription, DescribeRequest, DescribeResponse,
    ExplainResponse, HealthRequest, HealthResponse, Limits, MetaSummary, MutateRequest,
    MutateResponse, MutationOutcome, PaginationKind, Protocol, QueryRequest, QueryResponse,
    RowSetChunk, ServingStatus, SketchRequest, SketchResponse, query_response,
};
use gap_sec::crypto::{Ed25519VerifyingKey, base64url_decode, blake3_hash, hex_encode};
use serde_json::{Map, Value};
use tokio::sync::Semaphore;

use crate::config::OlapConfig;
use crate::error::sanitize_message;
use crate::guard::{
    compile_append_insert, compile_foreach_read, compile_read_query, enforce_unconditional_sql_ban,
    find_table, parse_exact_json_i64,
};
use crate::schema::{
    build_olap_sdl, build_operation_descriptors, compute_spec_hash, insert_op_name, read_op_name,
};
use crate::transport::OlapTransport;

const APPROVAL_PROOF_DOMAIN: &[u8] = b"gap-approval-v1";
const MAX_REPLAY_CACHE_ENTRIES: usize = 4_096;
const MAX_APPROVAL_REPLAY_PER_TENANT: usize = 1_024;
const REPLAY_CACHE_TTL: Duration = Duration::from_secs(15 * 60);
const OLAP_MAX_IN_FLIGHT: usize = 16;

#[derive(Debug, Clone)]
struct CachedMutateEntry {
    args_hash: [u8; 32],
    response: MutateResponse,
    recorded_at: SystemTime,
}

#[derive(Debug, Default)]
struct BoundedReplayCache {
    entries: BTreeMap<String, CachedMutateEntry>,
    order: VecDeque<String>,
}

impl BoundedReplayCache {
    fn evict_expired(&mut self, now: SystemTime) {
        while let Some(front) = self.order.front() {
            let expired = self.entries.get(front).is_some_and(|entry| {
                now.duration_since(entry.recorded_at).unwrap_or_default() >= REPLAY_CACHE_TTL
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

    fn get_for_replay(
        &mut self,
        key: &str,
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
        let mut replayed = cached.response.clone();
        replayed.was_replayed = true;
        Ok(Some(replayed))
    }

    fn insert(
        &mut self,
        key: String,
        args_hash: [u8; 32],
        response: MutateResponse,
        now: SystemTime,
    ) {
        self.evict_expired(now);
        while self.entries.len() >= MAX_REPLAY_CACHE_ENTRIES {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            self.entries.remove(&oldest);
        }
        if !self.entries.contains_key(&key) {
            self.order.push_back(key.clone());
        }
        self.entries.insert(
            key,
            CachedMutateEntry {
                args_hash,
                response,
                recorded_at: now,
            },
        );
    }
}

#[derive(Debug, Default)]
struct TenantApprovalReplayCache {
    buckets: BTreeMap<String, BTreeMap<String, SystemTime>>,
}

impl TenantApprovalReplayCache {
    fn check_and_record(
        &mut self,
        tenant: &str,
        approval_id: &str,
        now: SystemTime,
    ) -> NgcResult<()> {
        let bucket = self.buckets.entry(tenant.to_owned()).or_default();
        bucket.retain(|_, ts| now.duration_since(*ts).unwrap_or_default() < REPLAY_CACHE_TTL);
        if bucket.contains_key(approval_id) {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::PermissionDenied,
                "ApprovalProof approval_id has already been consumed (DATA-006, NGC-032)",
            ));
        }
        while bucket.len() >= MAX_APPROVAL_REPLAY_PER_TENANT {
            let Some(oldest) = bucket
                .iter()
                .min_by_key(|(_, ts)| *ts)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            bucket.remove(&oldest);
        }
        bucket.insert(approval_id.to_owned(), now);
        Ok(())
    }
}

/// Hardened OLAP `NativeGraphConnector` (`DATA-001`..`DATA-006`, `ADR-039`).
#[derive(Debug)]
pub struct OlapConnector<T: OlapTransport> {
    config: OlapConfig,
    transport: Arc<T>,
    replay_cache: Mutex<BoundedReplayCache>,
    approval_replay: Mutex<TenantApprovalReplayCache>,
    in_flight: Arc<Semaphore>,
}

impl<T: OlapTransport> OlapConnector<T> {
    /// Constructs a validated [`OlapConnector`] with shared `transport`.
    ///
    /// # Errors
    ///
    /// Returns [`NgcErrorInfo`] if configuration validation fails.
    pub fn new(config: OlapConfig, transport: T) -> NgcResult<Self> {
        config.validate().map_err(|e| {
            NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                sanitize_message(&e.to_string(), transport.redactor(), Some(&config.endpoint)),
            )
        })?;
        config.register_secrets(transport.redactor());
        Ok(Self {
            config,
            transport: Arc::new(transport),
            replay_cache: Mutex::new(BoundedReplayCache::default()),
            approval_replay: Mutex::new(TenantApprovalReplayCache::default()),
            in_flight: Arc::new(Semaphore::new(OLAP_MAX_IN_FLIGHT)),
        })
    }

    /// Returns the underlying config.
    #[must_use]
    pub const fn config(&self) -> &OlapConfig {
        &self.config
    }

    fn resolve_read_table_for_op<'a>(&'a self, operation: &str) -> NgcResult<&'a str> {
        let local = operation.rsplit('.').next().unwrap_or(operation);
        for table in &self.config.tables {
            if local == read_op_name(table) || local == table.name {
                return Ok(table.name.as_str());
            }
        }
        Err(NgcErrorInfo::new(
            NgcErrorCode::NotFound,
            format!("unknown OLAP read operation `{operation}`"),
        ))
    }

    fn resolve_insert_table_for_op<'a>(&'a self, operation: &str) -> NgcResult<&'a str> {
        let local = operation.rsplit('.').next().unwrap_or(operation);
        for table in &self.config.tables {
            if local == insert_op_name(table) {
                return Ok(table.name.as_str());
            }
        }
        Err(NgcErrorInfo::new(
            NgcErrorCode::PermissionDenied,
            format!(
                "operation `{operation}` is not an allow-listed append-only OLAP INSERT operation (DATA-006)"
            ),
        ))
    }
}

impl<T: OlapTransport> Connector for OlapConnector<T> {
    async fn describe(
        &self,
        request: DescribeRequest,
        scope: CallScope,
    ) -> NgcResult<DescribeResponse> {
        if scope.cancel.is_cancelled() {
            return Err(NgcErrorInfo::new(NgcErrorCode::Cancelled, "call cancelled"));
        }
        let sdl = build_olap_sdl(&self.config);
        let ops = build_operation_descriptors(&self.config);
        let spec_hash = compute_spec_hash(&self.config, &sdl);
        if !request.known_spec_hash.is_empty() && request.known_spec_hash == spec_hash {
            return Ok(DescribeResponse {
                not_modified: true,
                description: None,
            });
        }
        let default_timeout_ms = u32::try_from(self.config.timeout.as_millis()).unwrap_or(30_000);
        let max_response_bytes =
            u64::try_from(self.config.max_response_bytes).unwrap_or(4 * 1024 * 1024);
        let allow_mutate = !self.config.read_only && self.config.allow_append_insert;
        Ok(DescribeResponse {
            not_modified: false,
            description: Some(ConnectorDescription {
                connector_id: self.config.branch_id.clone(),
                connector_version: env!("CARGO_PKG_VERSION").to_owned(),
                ngc_version: NGC_WIRE_VERSION.to_owned(),
                protocol: Protocol::Custom as i32,
                spec_hash,
                capabilities: Some(Capabilities {
                    foreach_batch: true,
                    predicate_ops: Vec::new(),
                    order_by: false,
                    pagination: PaginationKind::PaginationNone as i32,
                    native_traverse: false,
                    subscribe: false,
                    tasks: false,
                    dry_run: false,
                    idempotency: allow_mutate,
                    sketch: true,
                    explain: true,
                    as_of: false,
                }),
                limits: Some(Limits {
                    max_batch_size: u32::try_from(self.config.max_batch_keys).unwrap_or(256),
                    max_in_flight: u32::try_from(OLAP_MAX_IN_FLIGHT).unwrap_or(16),
                    max_page_size: u32::try_from(self.config.max_result_rows).unwrap_or(1_000),
                    default_timeout_ms,
                    max_response_bytes,
                }),
                schema_sdl: sdl,
                operations: ops,
                meta: Some(MetaSummary {
                    node_categories: self.config.tables.iter().map(|t| t.name.clone()).collect(),
                    edge_predicates: Vec::new(),
                    synopsis_hint: "Guarded ClickHouse HTTP analytical OLAP connector".to_owned(),
                }),
                auth: None,
            }),
        })
    }

    async fn query(
        &self,
        request: QueryRequest,
        scope: CallScope,
    ) -> NgcResult<BoxStream<QueryResponse>> {
        if scope.cancel.is_cancelled() {
            return Err(NgcErrorInfo::new(NgcErrorCode::Cancelled, "call cancelled"));
        }
        if request.predicate.is_some() {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "request.predicate pushdown is not supported on OLAP queries; use arguments.where",
            ));
        }
        if request.page.is_some() {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "cursor/offset request.page is not supported on OLAP queries; use arguments.limit",
            ));
        }
        let table_name = self.resolve_read_table_for_op(&request.operation)?;
        let table_spec = find_table(&self.config, table_name)?;
        let base_map = request
            .arguments
            .as_ref()
            .map(prost_struct_to_json_map_strict)
            .transpose()?
            .unwrap_or_default();

        if let Some(raw_sql) = base_map.get("rawSql").or_else(|| base_map.get("sql"))
            && let Some(sql_str) = raw_sql.as_str()
        {
            enforce_unconditional_sql_ban(sql_str, false)?;
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "arbitrary raw SQL is rejected on OLAP queries; use typed table/where arguments (DATA-004)",
            ));
        }

        let requested_cols: Option<Vec<String>> = base_map
            .get("columns")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(str::to_owned))
                    .collect()
            });
        let limit: Option<usize> = match base_map.get("limit") {
            None | Some(Value::Null) => None,
            Some(v) => {
                let parsed = parse_exact_json_i64(v).ok_or_else(|| {
                    NgcErrorInfo::new(
                        NgcErrorCode::InvalidArgument,
                        "`arguments.limit` must be an exact integer",
                    )
                })?;
                if parsed < 0 {
                    return Err(NgcErrorInfo::new(
                        NgcErrorCode::InvalidArgument,
                        "`arguments.limit` must be non-negative",
                    ));
                }
                Some(usize::try_from(parsed).map_err(|_| {
                    NgcErrorInfo::new(
                        NgcErrorCode::InvalidArgument,
                        "`arguments.limit` exceeds platform range",
                    )
                })?)
            }
        };
        let where_val = base_map.get("where");

        if !request.foreach.is_empty() {
            let key_col = base_map
                .get("batchKey")
                .and_then(Value::as_str)
                .map(str::to_owned)
                .or_else(|| {
                    request
                        .foreach
                        .first()
                        .and_then(|vs| vs.values.as_ref())
                        .and_then(|st| st.fields.keys().next().cloned())
                })
                .ok_or_else(|| {
                    NgcErrorInfo::new(
                        NgcErrorCode::InvalidArgument,
                        "foreach batch requires a join key column name",
                    )
                })?;

            let max_keys = self.config.max_batch_keys.max(1);
            let cfg = ForeachConfig::new(max_keys, 4);
            let max_response_bytes =
                u64::try_from(self.config.max_response_bytes).unwrap_or(4 * 1024 * 1024);
            let transport = Arc::clone(&self.transport);
            let config_clone = self.config.clone();
            let scope_clone = scope.clone();
            let table_owned = table_spec.name.clone();
            let where_owned = where_val.cloned();
            let req_cols_owned = requested_cols.clone();
            let actual_upstream_calls = Arc::new(AtomicU32::new(0));
            let calls_for_complete = Arc::clone(&actual_upstream_calls);
            let in_flight = Arc::clone(&self.in_flight);

            let run = foreach(request.foreach, cfg, &scope, move |batch| {
                let transport = Arc::clone(&transport);
                let config = config_clone.clone();
                let scope = scope_clone.clone();
                let table_name = table_owned.clone();
                let key_col = key_col.clone();
                let where_val = where_owned.clone();
                let req_cols = req_cols_owned.clone();
                let actual_upstream_calls = Arc::clone(&actual_upstream_calls);
                let in_flight = Arc::clone(&in_flight);
                async move {
                    let _permit = acquire_in_flight(&in_flight, &scope).await?;
                    let batch_keys: Vec<CanonicalKey> = batch
                        .iter()
                        .map(|st| {
                            st.fields
                                .get(&key_col)
                                .map_or(CanonicalKey::Null, CanonicalKey::from_prost_value)
                        })
                        .collect();
                    let key_vals: Vec<Value> = batch
                        .iter()
                        .map(|st| {
                            st.fields
                                .get(&key_col)
                                .map_or(Value::Null, prost_value_to_json)
                        })
                        .collect();
                    if key_vals.iter().any(Value::is_null) {
                        return Err(NgcErrorInfo::new(
                            NgcErrorCode::InvalidArgument,
                            format!("every foreach VariableSet must bind non-null `{key_col}`"),
                        ));
                    }
                    let compiled = compile_foreach_read(
                        &config,
                        &table_name,
                        &key_col,
                        &key_vals,
                        where_val.as_ref(),
                        req_cols.as_deref(),
                        limit,
                        &scope,
                    )?;
                    actual_upstream_calls.fetch_add(1, Ordering::AcqRel);
                    let rows = transport
                        .execute_read(&compiled.sql, &compiled.params, &scope)
                        .await?;
                    let effective_limit = limit.unwrap_or(config.max_result_rows);
                    let upstream_truncated = rows.len() >= effective_limit;
                    let partitioned = partition_by_key(
                        &batch_keys,
                        rows,
                        |row| row.get(&key_col).map(CanonicalKey::from_json_value),
                        |row| json_map_to_prost_struct(&row),
                        PartitionOptions {
                            per_slot_cap: limit,
                            upstream_truncated,
                            fail_unverified_trailing_slots: true,
                        },
                    );
                    Ok(partitioned)
                }
            })?;
            return Ok(run
                .with_upstream_calls(calls_for_complete)
                .into_bounded_query_stream(max_response_bytes));
        }

        let _permit = acquire_in_flight(&self.in_flight, &scope).await?;
        let started = Instant::now();
        let compiled = compile_read_query(
            &self.config,
            table_spec.name.as_str(),
            where_val,
            requested_cols.as_deref(),
            limit,
            &scope,
        )?;
        let rows = self
            .transport
            .execute_read(&compiled.sql, &compiled.params, &scope)
            .await?;

        let mut struct_rows: Vec<prost_types::Struct> =
            rows.iter().map(json_map_to_prost_struct).collect();
        let truncated = truncate_rows_to_byte_cap(
            &mut struct_rows,
            u64::try_from(self.config.max_response_bytes).unwrap_or(4 * 1024 * 1024),
        );
        let row_count = u64::try_from(struct_rows.len()).unwrap_or(u64::MAX);
        let latency_us = u32::try_from(started.elapsed().as_micros()).unwrap_or(u32::MAX);
        let chunk = QueryResponse {
            chunk: Some(query_response::Chunk::Rows(RowSetChunk {
                foreach_index: 0,
                rows: struct_rows,
                last_for_index: true,
                error: None,
            })),
        };
        let done = QueryResponse {
            chunk: Some(query_response::Chunk::Complete(Complete {
                next_cursor: String::new(),
                truncated,
                rows_total: row_count,
                upstream_calls: 1,
                latency_us,
            })),
        };
        Ok(Box::pin(stream::iter(vec![Ok(chunk), Ok(done)])))
    }

    async fn mutate(&self, request: MutateRequest, scope: CallScope) -> NgcResult<MutateResponse> {
        if scope.cancel.is_cancelled() {
            return Err(NgcErrorInfo::new(NgcErrorCode::Cancelled, "call cancelled"));
        }
        // `DATA-002` / `DATA-006`: reject all mutations when `read_only = true` or opt-in is false.
        if self.config.read_only || !self.config.allow_append_insert {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::PermissionDenied,
                "OLAP branch is read-only; mutations require read_only = false and allow_append_insert = true (DATA-002, DATA-006)",
            ));
        }

        let args_map = request
            .arguments
            .as_ref()
            .map(prost_struct_to_json_map_strict)
            .transpose()?
            .unwrap_or_default();
        if let Some(raw_sql) = args_map.get("rawSql").or_else(|| args_map.get("sql"))
            && let Some(sql_str) = raw_sql.as_str()
        {
            enforce_unconditional_sql_ban(sql_str, false)?;
            return Err(NgcErrorInfo::new(
                NgcErrorCode::PermissionDenied,
                "raw SQL mutations are unconditionally banned on OLAP branches (DATA-006)",
            ));
        }

        let table_name = self.resolve_insert_table_for_op(&request.operation)?;

        // Idempotency & replay guard (`NGC-030`, `NGC-032`).
        let idem_key = request
            .ctx
            .as_ref()
            .map_or("", |c| c.idempotency_key.trim());
        if idem_key.is_empty() {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "OLAP append-only mutation requires a non-empty idempotency_key (NGC-030, DATA-006)",
            ));
        }
        let args_val = canonicalize_json_for_hash(&Value::Object(args_map.clone()));
        let args_canon = serde_json::to_vec(&args_val).unwrap_or_default();
        let args_hash = blake3_hash(&args_canon);
        let replay_scope_key = format!("{}:{}:{}", scope.tenant_id, request.operation, idem_key);
        if let Ok(mut cache) = self.replay_cache.lock()
            && let Some(replayed) =
                cache.get_for_replay(&replay_scope_key, args_hash, SystemTime::now())?
        {
            return Ok(replayed);
        }

        let Some(ref proof) = request.approval else {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::PermissionDenied,
                "ApprovalProof is required for @sideEffect(IRREVERSIBLE) OLAP INSERT (DATA-006, NGC-032)",
            ));
        };
        let Some(ref vk) = self.config.approval_verifying_key else {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::FailedPrecondition,
                "approval_verifying_key must be configured to verify OLAP ApprovalProof (DATA-006)",
            ));
        };
        let raw_args_hash =
            blake3_hash(&serde_json::to_vec(&Value::Object(args_map.clone())).unwrap_or_default());
        verify_approval_proof(
            vk,
            proof,
            &request.operation,
            args_hash,
            raw_args_hash,
            idem_key,
        )?;
        {
            let mut approval_cache = self.approval_replay.lock().map_err(|_| {
                NgcErrorInfo::new(NgcErrorCode::Internal, "approval replay lock poisoned")
            })?;
            approval_cache.check_and_record(
                &scope.tenant_id,
                &proof.approval_id,
                SystemTime::now(),
            )?;
        }
        let _permit = acquire_in_flight(&self.in_flight, &scope).await?;

        let rows = args_map
            .get("rows")
            .and_then(Value::as_array)
            .ok_or_else(|| {
                NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    "OLAP append INSERT requires `arguments.rows` JSON array (DATA-006)",
                )
            })?;

        let compiled = compile_append_insert(&self.config, table_name, rows, &scope)?;
        self.transport
            .execute_append_insert(&compiled.body, &scope)
            .await?;

        let mut res_map = Map::new();
        res_map.insert("table".to_owned(), Value::String(compiled.table));
        res_map.insert(
            "insertedRows".to_owned(),
            Value::Number(serde_json::Number::from(compiled.row_count)),
        );
        let response = MutateResponse {
            result: Some(json_map_to_prost_struct(&res_map)),
            outcome: MutationOutcome::OutcomeApplied as i32,
            was_replayed: false,
            compensation_token: format!("olap:{idem_key}"),
            error: None,
            dry_run_report: None,
        };
        if let Ok(mut cache) = self.replay_cache.lock() {
            cache.insert(
                replay_scope_key,
                args_hash,
                response.clone(),
                SystemTime::now(),
            );
        }
        Ok(response)
    }

    async fn sketch(&self, request: SketchRequest, scope: CallScope) -> NgcResult<SketchResponse> {
        let table_name = self.resolve_read_table_for_op(&request.operation)?;
        let sample = usize::try_from(request.sample_size.clamp(1, 1_000)).unwrap_or(100);
        let field_name = if request.field_path.is_empty() {
            None
        } else {
            Some(vec![request.field_path.clone()])
        };
        let args_map = request
            .arguments
            .as_ref()
            .map(prost_struct_to_json_map_strict)
            .transpose()?;
        let where_val = args_map.as_ref().and_then(|m| m.get("where"));
        let compiled = compile_read_query(
            &self.config,
            table_name,
            where_val,
            field_name.as_deref(),
            Some(sample),
            &scope,
        )?;
        let rows = self
            .transport
            .execute_read(&compiled.sql, &compiled.params, &scope)
            .await?;

        let mut distinct = BTreeSet::new();
        let mut null_count = 0_u32;
        let mut value_kind = "other".to_owned();
        for row in &rows {
            match row.get(&request.field_path) {
                Some(val) if !val.is_null() => {
                    value_kind = match val {
                        Value::String(_) => "string".to_owned(),
                        Value::Number(n) if n.is_i64() || n.is_u64() => "integer".to_owned(),
                        Value::Number(_) => "float".to_owned(),
                        _ => "other".to_owned(),
                    };
                    let mut h = blake3::Hasher::new();
                    h.update(&request.salt);
                    h.update(val.to_string().as_bytes());
                    let digest = h.finalize();
                    let bytes = digest.as_bytes();
                    let hash_u64 = u64::from_le_bytes([
                        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6],
                        bytes[7],
                    ]);
                    distinct.insert(hash_u64);
                }
                _ => {
                    null_count = null_count.saturating_add(1);
                }
            }
        }
        let sample_count = u32::try_from(rows.len()).unwrap_or(u32::MAX);
        let distinct_u32 = u32::try_from(distinct.len()).unwrap_or(u32::MAX);
        let non_null = sample_count.saturating_sub(null_count);
        let null_ratio = if sample_count == 0 {
            0.0
        } else {
            f64::from(null_count) / f64::from(sample_count)
        };
        let uniqueness_ratio = if non_null == 0 {
            0.0
        } else {
            f64::from(distinct_u32) / f64::from(non_null)
        };
        let k = usize::try_from(request.bottom_k.clamp(1, 512)).unwrap_or(64);
        let bottom_k_hashes: Vec<u64> = distinct.into_iter().take(k).collect();
        Ok(SketchResponse {
            distinct_estimate: u64::from(distinct_u32),
            null_ratio,
            uniqueness_ratio,
            bottom_k_hashes,
            sample_count,
            value_kind,
            exact: rows.len() < sample,
        })
    }

    async fn health(&self, _request: HealthRequest, scope: CallScope) -> NgcResult<HealthResponse> {
        self.transport.health_check(&scope).await?;
        Ok(HealthResponse {
            status: ServingStatus::Serving as i32,
            version: crate::OLAP_CUSTOM_PROTOCOL_NAME.to_owned(),
            details: None,
        })
    }

    async fn explain(&self, request: QueryRequest, scope: CallScope) -> NgcResult<ExplainResponse> {
        let table_name = self.resolve_read_table_for_op(&request.operation)?;
        let base_map = request
            .arguments
            .as_ref()
            .map(prost_struct_to_json_map_strict)
            .transpose()?
            .unwrap_or_default();
        let where_val = base_map.get("where");
        let compiled =
            compile_read_query(&self.config, table_name, where_val, None, Some(10), &scope)?;
        let explain_sql = format!(
            "EXPLAIN SYNTAX {}",
            compiled.sql.trim_end_matches(" FORMAT JSON")
        );
        enforce_unconditional_sql_ban(&explain_sql, false)?;
        let rows = self
            .transport
            .execute_read(&explain_sql, &compiled.params, &scope)
            .await?;
        let raw_plan = rows
            .into_iter()
            .filter_map(|m| {
                m.get("plan")
                    .or_else(|| m.get("explain"))
                    .and_then(Value::as_str)
                    .map(str::to_owned)
            })
            .collect::<Vec<_>>()
            .join("\n");
        let native_query = self.transport.redactor().redact_text(&compiled.sql);
        let redacted_plan = if raw_plan.is_empty() {
            native_query.clone()
        } else {
            self.transport.redactor().redact_text(&raw_plan)
        };
        let mut details = Map::new();
        details.insert("plan".to_owned(), Value::String(redacted_plan));
        details.insert("estimatedCost".to_owned(), Value::from(10.0));
        Ok(ExplainResponse {
            native_query,
            details: Some(json_map_to_prost_struct(&details)),
        })
    }
}

const MAX_EXACT_F64_INT: f64 = 9_007_199_254_740_992.0;

fn canonicalize_json_for_hash(val: &Value) -> Value {
    match val {
        Value::Number(num) => {
            if let Some(i) = num.as_i64() {
                Value::Number(serde_json::Number::from(i))
            } else if let Some(u) = num.as_u64() {
                Value::Number(serde_json::Number::from(u))
            } else if let Some(f) = num.as_f64() {
                let norm = if f == 0.0 { 0.0 } else { f };
                if norm.is_finite()
                    && norm.fract() == 0.0
                    && (-MAX_EXACT_F64_INT..=MAX_EXACT_F64_INT).contains(&norm)
                {
                    #[allow(clippy::cast_possible_truncation)]
                    let i = norm as i64;
                    Value::Number(serde_json::Number::from(i))
                } else {
                    Value::Number(num.clone())
                }
            } else {
                Value::Number(num.clone())
            }
        }
        Value::Array(items) => Value::Array(items.iter().map(canonicalize_json_for_hash).collect()),
        Value::Object(map) => {
            let mut sorted = Map::with_capacity(map.len());
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            for k in keys {
                if let Some(v) = map.get(k) {
                    sorted.insert(k.clone(), canonicalize_json_for_hash(v));
                }
            }
            Value::Object(sorted)
        }
        other => other.clone(),
    }
}

fn approval_signing_bytes(
    proof: &ApprovalProof,
    expected_operation: &str,
    args_hash: [u8; 32],
    expected_idempotency_key: &str,
) -> Vec<u8> {
    let args_hex = hex_encode(&args_hash);
    let (secs, nanos) = proof
        .decided_at
        .as_ref()
        .map_or((0_i64, 0_i32), |t| (t.seconds, t.nanos));
    let mut msg = Vec::with_capacity(128);
    msg.extend_from_slice(APPROVAL_PROOF_DOMAIN);
    msg.push(0);
    msg.extend_from_slice(proof.approval_id.as_bytes());
    msg.push(0);
    msg.extend_from_slice(proof.decided_by.as_bytes());
    msg.push(0);
    msg.extend_from_slice(&secs.to_le_bytes());
    msg.extend_from_slice(&nanos.to_le_bytes());
    msg.push(0);
    msg.extend_from_slice(expected_operation.as_bytes());
    msg.push(0);
    msg.extend_from_slice(args_hex.as_bytes());
    msg.push(0);
    msg.extend_from_slice(expected_idempotency_key.as_bytes());
    msg
}

async fn acquire_in_flight(
    sem: &Arc<Semaphore>,
    scope: &CallScope,
) -> NgcResult<tokio::sync::OwnedSemaphorePermit> {
    tokio::select! {
        () = scope.cancel.cancelled() => Err(NgcErrorInfo::new(NgcErrorCode::Cancelled, "call cancelled")),
        () = tokio::time::sleep_until(scope.deadline) => Err(NgcErrorInfo::new(NgcErrorCode::DeadlineExceeded, "call deadline exceeded")),
        res = Arc::clone(sem).acquire_owned() => res.map_err(|_| NgcErrorInfo::new(NgcErrorCode::Unavailable, "OLAP concurrency limiter closed")),
    }
}

fn verify_approval_proof(
    verifying_key: &Ed25519VerifyingKey,
    proof: &ApprovalProof,
    expected_operation: &str,
    canon_args_hash: [u8; 32],
    raw_args_hash: [u8; 32],
    expected_idempotency_key: &str,
) -> NgcResult<()> {
    let Some(decided_at) = proof.decided_at.as_ref() else {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::PermissionDenied,
            "incomplete ApprovalProof metadata or idempotency_key (DATA-006, NGC-032)",
        ));
    };
    if proof.approval_id.trim().is_empty()
        || proof.decided_by.trim().is_empty()
        || expected_idempotency_key.trim().is_empty()
    {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::PermissionDenied,
            "incomplete ApprovalProof metadata or idempotency_key (DATA-006, NGC-032)",
        ));
    }
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0_i64, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
    let max_age_secs = i64::try_from(REPLAY_CACHE_TTL.as_secs()).unwrap_or(900);
    if now_secs.abs_diff(decided_at.seconds) > max_age_secs.unsigned_abs() {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::PermissionDenied,
            "ApprovalProof decided_at timestamp is stale or outside replay_ttl (DATA-006, NGC-032)",
        ));
    }
    let raw_sig = base64url_decode(&proof.signature).map_err(|_| {
        NgcErrorInfo::new(
            NgcErrorCode::PermissionDenied,
            "malformed ApprovalProof signature (DATA-006, NGC-032)",
        )
    })?;
    let canon_msg = approval_signing_bytes(
        proof,
        expected_operation,
        canon_args_hash,
        expected_idempotency_key,
    );
    if verifying_key.verify(&canon_msg, &raw_sig).is_ok() {
        return Ok(());
    }
    if raw_args_hash != canon_args_hash {
        let raw_msg = approval_signing_bytes(
            proof,
            expected_operation,
            raw_args_hash,
            expected_idempotency_key,
        );
        if verifying_key.verify(&raw_msg, &raw_sig).is_ok() {
            return Ok(());
        }
    }
    Err(NgcErrorInfo::new(
        NgcErrorCode::PermissionDenied,
        "invalid ApprovalProof signature or argument binding (DATA-006, NGC-032)",
    ))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::time::SystemTime;

    use gap_proto::ngc::v1::{MutateResponse, MutationOutcome};

    use super::{BoundedReplayCache, MAX_REPLAY_CACHE_ENTRIES};

    // spec: DATA-006, INV-12
    #[test]
    fn olap_replay_cache_is_bounded_and_evicts_expired_entries() {
        let mut cache = BoundedReplayCache::default();
        let now = SystemTime::now();
        let template = MutateResponse {
            result: None,
            outcome: MutationOutcome::OutcomeApplied as i32,
            was_replayed: false,
            compensation_token: "olap:k".to_owned(),
            error: None,
            dry_run_report: None,
        };
        for i in 0..(MAX_REPLAY_CACHE_ENTRIES + 64) {
            cache.insert(format!("t1:op:k-{i}"), [1_u8; 32], template.clone(), now);
        }
        assert!(cache.entries.len() <= MAX_REPLAY_CACHE_ENTRIES);
        assert!(!cache.entries.contains_key("t1:op:k-0"));
        assert!(
            cache
                .entries
                .contains_key(&format!("t1:op:k-{}", MAX_REPLAY_CACHE_ENTRIES + 63))
        );
    }
}
