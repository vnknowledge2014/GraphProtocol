//! Pure-Rust PostgreSQL v3 (`pgvector`) TCP wire driver over `EgressGuard` + `Vault` (`VEC-002`, `VEC-008`, `VEC-009`, `VEC-010`).

use std::sync::Arc;
use std::time::Duration;

use gap_core::config::BranchAuthKind;
use gap_core::error::{NgcErrorCode, NgcErrorInfo};
use gap_ngc_sdk::connector::{CallScope, NgcResult};
use gap_sec::egress::{DnsResolver, StdDnsResolver};
use gap_sec::vault::{EnvVault, Redactor, Vault};
use serde_json::{Map, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{Instant, sleep_until};

use crate::backend::{
    BackendHit, BackendPoint, BatchSearchReq, DeleteOutcome, DeletePointsReq, GetPointsOutcome,
    GetPointsReq, SearchBatchOutcome, SearchByTextOutcome, SpaceIntrospection, TextSearchReq,
    UpsertOutcome, UpsertPointsReq, VectorBackend, looks_like_prefilter_unsupported, parse_f32_vec,
};
use crate::config::{BackendKind, DistanceMetric, VectorAuthConfig, VectorConfig};
use crate::error::sanitize_upstream_error;
use crate::filter::{PgBindParam, to_pg_where, validate_identifier};
use crate::transport::{
    EgressTcpTransport, ParsedPgDsn, build_egress_policy, egress_allows_localhost, parse_pg_dsn,
    resolve_vault_secret,
};

const PG_PROTOCOL_V3: u32 = 196_608;
const MAX_PG_FRAME_BYTES: usize = 32 * 1024 * 1024;

/// Pure-Rust PostgreSQL v3 (`pgvector`) backend driver (`VEC-002`).
pub struct PgVectorBackend<R: DnsResolver = StdDnsResolver> {
    dsn: ParsedPgDsn,
    pg_table_prefix: String,
    auth: VectorAuthConfig,
    vault: Arc<dyn Vault>,
    request_timeout: Duration,
    transport: EgressTcpTransport<R>,
}

impl PgVectorBackend<StdDnsResolver> {
    /// Constructs a [`PgVectorBackend`] using [`StdDnsResolver`] and [`EnvVault`].
    ///
    /// # Errors
    ///
    /// Returns [`NgcErrorInfo`] if PostgreSQL DSN parsing or egress policy validation fails.
    pub fn from_config(config: &VectorConfig) -> NgcResult<Self> {
        Self::with_vault(config, Arc::new(EnvVault::with_prefix("")))
    }

    /// Constructs a [`PgVectorBackend`] with an explicit [`Vault`].
    ///
    /// # Errors
    ///
    /// Returns [`NgcErrorInfo`] if PostgreSQL DSN parsing or egress policy validation fails.
    pub fn with_vault(config: &VectorConfig, vault: Arc<dyn Vault>) -> NgcResult<Self> {
        Self::with_vault_and_resolver(config, vault, StdDnsResolver)
    }

    /// Constructs a [`PgVectorBackend`] with an explicit [`Vault`] and shared [`Redactor`] (`SEC-041`, `ADR-034`).
    ///
    /// # Errors
    ///
    /// Returns [`NgcErrorInfo`] if PostgreSQL DSN parsing or egress policy validation fails.
    pub fn with_vault_and_redactor(
        config: &VectorConfig,
        vault: Arc<dyn Vault>,
        redactor: Arc<Redactor>,
    ) -> NgcResult<Self> {
        Self::with_vault_resolver_and_redactor(config, vault, StdDnsResolver, redactor)
    }
}

impl<R: DnsResolver> PgVectorBackend<R> {
    /// Constructs a [`PgVectorBackend`] with explicit [`Vault`] and [`DnsResolver`].
    ///
    /// # Errors
    ///
    /// Returns [`NgcErrorInfo`] if PostgreSQL DSN parsing or egress policy validation fails.
    pub fn with_vault_and_resolver(
        config: &VectorConfig,
        vault: Arc<dyn Vault>,
        resolver: R,
    ) -> NgcResult<Self> {
        Self::with_vault_resolver_and_redactor(config, vault, resolver, Arc::new(Redactor::new()))
    }

    /// Constructs a [`PgVectorBackend`] with explicit [`Vault`], [`DnsResolver`], and shared [`Redactor`] (`SEC-041`, `ADR-034`).
    ///
    /// # Errors
    ///
    /// Returns [`NgcErrorInfo`] if PostgreSQL DSN parsing or egress policy validation fails.
    pub fn with_vault_resolver_and_redactor(
        config: &VectorConfig,
        vault: Arc<dyn Vault>,
        resolver: R,
        redactor: Arc<Redactor>,
    ) -> NgcResult<Self> {
        let dsn = parse_pg_dsn(&config.endpoint)?;
        let policy =
            build_egress_policy(&dsn.egress_url, config.allow_insecure, &config.egress_allow)?;
        let transport = EgressTcpTransport::with_resolver(
            policy,
            resolver,
            redactor,
            config.endpoint.clone(),
            config.request_timeout,
            config.max_upstream_body_bytes,
        )
        .with_explicit_localhost_override(egress_allows_localhost(&config.egress_allow));
        Ok(Self {
            dsn,
            pg_table_prefix: config.pg_table_prefix.clone(),
            auth: config.auth.clone(),
            vault,
            request_timeout: config.request_timeout,
            transport,
        })
    }

    fn resolve_pg_password(&self) -> NgcResult<Option<gap_sec::vault::SecretString>> {
        if self.auth.kind == BranchAuthKind::None {
            return Ok(None);
        }
        let Some(ref key) = self.auth.secret_key else {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::Unauthenticated,
                "missing Vault secret reference for PostgreSQL auth",
            ));
        };
        let secret = resolve_vault_secret(key, self.vault.as_ref(), self.transport.redactor())?;
        Ok(Some(secret))
    }

    async fn connect_and_startup(&self, scope: &CallScope) -> NgcResult<TcpStream> {
        let pinned = self.transport.pin_url(&self.dsn.egress_url)?;
        if self.dsn.require_tls {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::FailedPrecondition,
                "PostgreSQL sslmode=require needs workspace tokio-rustls",
            ));
        }

        let mut stream = self.transport.connect_pinned(&pinned, scope).await?;
        let deadline = scope.deadline.min(Instant::now() + self.request_timeout);

        let mut startup_payload = Vec::with_capacity(64);
        startup_payload.extend_from_slice(&PG_PROTOCOL_V3.to_be_bytes());
        startup_payload.extend_from_slice(b"user\0");
        startup_payload.extend_from_slice(self.dsn.user.as_bytes());
        startup_payload.push(0);
        startup_payload.extend_from_slice(b"database\0");
        startup_payload.extend_from_slice(self.dsn.database.as_bytes());
        startup_payload.push(0);
        startup_payload.extend_from_slice(b"client_encoding\0UTF8\0\0");

        let total_len = u32::try_from(4 + startup_payload.len()).unwrap_or(u32::MAX);
        let mut frame = Vec::with_capacity(4 + startup_payload.len());
        frame.extend_from_slice(&total_len.to_be_bytes());
        frame.extend_from_slice(&startup_payload);
        pg_write_all(
            &mut stream,
            &frame,
            scope,
            deadline,
            self.transport.redactor(),
            self.transport.endpoint_hint(),
        )
        .await?;

        loop {
            let (tag, payload) = pg_read_msg(
                &mut stream,
                scope,
                deadline,
                self.transport.redactor(),
                self.transport.endpoint_hint(),
            )
            .await?;
            match tag {
                b'R' => {
                    if payload.len() < 4 {
                        return Err(NgcErrorInfo::new(
                            NgcErrorCode::UpstreamError,
                            "malformed PG authentication message",
                        ));
                    }
                    let auth_code =
                        i32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
                    match auth_code {
                        0 => {}
                        3 => {
                            let secret = self.resolve_pg_password()?.ok_or_else(|| {
                                NgcErrorInfo::new(
                                    NgcErrorCode::Unauthenticated,
                                    "PostgreSQL server requested password but no Vault credential configured",
                                )
                            })?;
                            let pw_bytes = secret.expose_secret().as_bytes();
                            let plen = u32::try_from(4 + pw_bytes.len() + 1).unwrap_or(u32::MAX);
                            let mut pmsg = Vec::with_capacity(5 + pw_bytes.len() + 1);
                            pmsg.push(b'p');
                            pmsg.extend_from_slice(&plen.to_be_bytes());
                            pmsg.extend_from_slice(pw_bytes);
                            pmsg.push(0);
                            pg_write_all(
                                &mut stream,
                                &pmsg,
                                scope,
                                deadline,
                                self.transport.redactor(),
                                self.transport.endpoint_hint(),
                            )
                            .await?;
                        }
                        other => {
                            return Err(NgcErrorInfo::new(
                                NgcErrorCode::Unauthenticated,
                                format!("unsupported PostgreSQL auth mechanism {other}"),
                            ));
                        }
                    }
                }
                b'S' | b'K' | b'N' => {}
                b'E' => return Err(self.map_pg_error(&payload)),
                b'Z' => return Ok(stream),
                _ => {}
            }
        }
    }

    async fn exec_extended_counted(
        &self,
        sql: &str,
        params: &[String],
        scope: &CallScope,
    ) -> (NgcResult<PgQueryOutcome>, u32) {
        let mut stream = match self.connect_and_startup(scope).await {
            Ok(s) => s,
            Err(e) => return (Err(e), 0),
        };
        let deadline = scope.deadline.min(Instant::now() + self.request_timeout);
        let outcome = self
            .exec_extended_on_stream(&mut stream, sql, params, scope, deadline)
            .await;
        // Best-effort clean PG Terminate ('X')
        let _ = stream.write_all(&[b'X', 0, 0, 0, 4]).await;
        (outcome, 1)
    }

    async fn exec_extended(
        &self,
        sql: &str,
        params: &[String],
        scope: &CallScope,
    ) -> NgcResult<PgQueryOutcome> {
        self.exec_extended_counted(sql, params, scope).await.0
    }

    async fn exec_extended_on_stream(
        &self,
        stream: &mut TcpStream,
        sql: &str,
        params: &[String],
        scope: &CallScope,
        deadline: Instant,
    ) -> NgcResult<PgQueryOutcome> {
        let mut wire = Vec::with_capacity(sql.len() + 128);
        // Parse ('P')
        let parse_len = u32::try_from(4 + 1 + sql.len() + 1 + 2).map_err(|_| {
            NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "PostgreSQL Parse frame length exceeds u32::MAX",
            )
        })?;
        wire.push(b'P');
        wire.extend_from_slice(&parse_len.to_be_bytes());
        wire.push(0); // unnamed statement
        wire.extend_from_slice(sql.as_bytes());
        wire.push(0);
        wire.extend_from_slice(&0_u16.to_be_bytes());

        // Bind ('B')
        let mut bind_body = Vec::with_capacity(64);
        bind_body.push(0); // unnamed portal
        bind_body.push(0); // unnamed statement
        bind_body.extend_from_slice(&0_u16.to_be_bytes()); // all param formats text
        let param_count = u16::try_from(params.len()).map_err(|_| {
            NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "PostgreSQL bind parameter count exceeds u16::MAX",
            )
        })?;
        bind_body.extend_from_slice(&param_count.to_be_bytes());
        for p in params {
            let pb = p.as_bytes();
            let param_len = i32::try_from(pb.len()).map_err(|_| {
                NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    "PostgreSQL bind parameter length exceeds i32::MAX",
                )
            })?;
            bind_body.extend_from_slice(&param_len.to_be_bytes());
            bind_body.extend_from_slice(pb);
        }
        bind_body.extend_from_slice(&0_u16.to_be_bytes()); // all result formats text
        wire.push(b'B');
        let bind_len = u32::try_from(4 + bind_body.len()).map_err(|_| {
            NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "PostgreSQL Bind frame length exceeds u32::MAX",
            )
        })?;
        wire.extend_from_slice(&bind_len.to_be_bytes());
        wire.extend_from_slice(&bind_body);

        // Describe ('D') portal ""
        wire.push(b'D');
        wire.extend_from_slice(&6_u32.to_be_bytes());
        wire.push(b'P');
        wire.push(0);

        // Execute ('E') portal "" unlimited
        wire.push(b'E');
        wire.extend_from_slice(&9_u32.to_be_bytes());
        wire.push(0);
        wire.extend_from_slice(&0_u32.to_be_bytes());

        // Sync ('S')
        wire.push(b'S');
        wire.extend_from_slice(&4_u32.to_be_bytes());

        pg_write_all(
            stream,
            &wire,
            scope,
            deadline,
            self.transport.redactor(),
            self.transport.endpoint_hint(),
        )
        .await?;

        let mut columns: Vec<String> = Vec::new();
        let mut rows: Vec<Vec<Option<String>>> = Vec::new();
        let mut command_tag = String::new();
        let mut pending_err: Option<NgcErrorInfo> = None;

        loop {
            let (tag, payload) = match pg_read_msg(
                stream,
                scope,
                deadline,
                self.transport.redactor(),
                self.transport.endpoint_hint(),
            )
            .await
            {
                Ok(msg) => msg,
                Err(read_err) => {
                    if !matches!(
                        read_err.code,
                        NgcErrorCode::Cancelled | NgcErrorCode::DeadlineExceeded
                    ) && let Some(err) = pending_err
                    {
                        return Err(err);
                    }
                    return Err(read_err);
                }
            };
            match tag {
                b'1' | b'2' | b'3' | b'n' | b't' | b'N' | b'S' => {}
                b'T' => columns = parse_row_description(&payload),
                b'D' => rows.push(parse_data_row(&payload)),
                b'C' => {
                    let end = payload
                        .iter()
                        .position(|&b| b == 0)
                        .unwrap_or(payload.len());
                    command_tag = String::from_utf8_lossy(&payload[..end]).into_owned();
                }
                b'E' => pending_err = Some(self.map_pg_error(&payload)),
                b'Z' => break,
                _ => {}
            }
        }

        if let Some(err) = pending_err {
            return Err(err);
        }
        Ok(PgQueryOutcome {
            columns,
            rows,
            command_tag,
        })
    }

    fn map_pg_error(&self, payload: &[u8]) -> NgcErrorInfo {
        let (sqlstate, raw_msg) = parse_pg_error_fields(payload);
        let code = if looks_like_prefilter_unsupported(&raw_msg) {
            NgcErrorCode::FailedPrecondition
        } else if sqlstate.starts_with("28") {
            NgcErrorCode::Unauthenticated
        } else if sqlstate.starts_with("42")
            && raw_msg.to_ascii_lowercase().contains("does not exist")
        {
            NgcErrorCode::NotFound
        } else if sqlstate.starts_with("22")
            || sqlstate.starts_with("23")
            || raw_msg.to_ascii_lowercase().contains("unsupported")
            || raw_msg
                .to_ascii_lowercase()
                .contains("rejected by security policy")
        {
            NgcErrorCode::InvalidArgument
        } else {
            NgcErrorCode::UpstreamError
        };
        sanitize_upstream_error(
            code,
            &raw_msg,
            self.transport.redactor(),
            Some(self.transport.endpoint_hint()),
        )
    }

    async fn run_single_search_counted(
        &self,
        q: &crate::backend::SearchQuery,
        scope: &CallScope,
    ) -> (NgcResult<Vec<BackendHit>>, u32) {
        let table = q
            .space
            .effective_collection(BackendKind::Pgvector, &self.pg_table_prefix);
        if let Err(e) = validate_identifier(&table) {
            return (Err(e), 0);
        }
        let op = q.space.metric.pg_operator();
        let score_expr = match q.space.metric {
            DistanceMetric::Cosine => format!("(1.0 - (embedding {op} $1::vector)) AS score"),
            DistanceMetric::Dot => format!("(-(embedding {op} $1::vector)) AS score"),
            DistanceMetric::Euclidean => {
                format!("(1.0 / (1.0 + (embedding {op} $1::vector))) AS score")
            }
        };

        let (where_sql, bind_params) = match to_pg_where(&q.filter, 2) {
            Ok(v) => v,
            Err(e) => return (Err(e), 0),
        };
        let limit_idx = 2 + bind_params.len();
        let embed_col = if q.include_vector { ", embedding" } else { "" };
        let where_clause = if where_sql.trim().is_empty() {
            String::new()
        } else {
            format!(" WHERE {where_sql}")
        };
        let sql = format!(
            "SELECT id, {score_expr}, payload{embed_col} FROM {table}{where_clause} ORDER BY embedding {op} $1::vector LIMIT ${limit_idx}"
        );

        let mut raw_params = Vec::with_capacity(2 + bind_params.len());
        raw_params.push(format_pg_vector(&q.vector));
        for p in bind_params {
            raw_params.push(format_pg_bind_param(p));
        }
        raw_params.push(q.top_k.to_string());

        let (outcome_res, calls) = self.exec_extended_counted(&sql, &raw_params, scope).await;
        let outcome = match outcome_res {
            Ok(o) => o,
            Err(e) => return (Err(e), calls),
        };
        let mut hits = Vec::with_capacity(outcome.rows.len());
        for row in &outcome.rows {
            let id = col_str(&outcome.columns, row, "id").unwrap_or_default();
            let Some(raw_score) = col_str(&outcome.columns, row, "score") else {
                return (
                    Err(NgcErrorInfo::new(
                        NgcErrorCode::UpstreamError,
                        "pgvector response row missing required score",
                    )),
                    calls,
                );
            };
            let Ok(score) = raw_score.parse::<f64>() else {
                return (
                    Err(NgcErrorInfo::new(
                        NgcErrorCode::UpstreamError,
                        "pgvector returned malformed non-numeric score",
                    )),
                    calls,
                );
            };
            if !score.is_finite() {
                return (
                    Err(NgcErrorInfo::new(
                        NgcErrorCode::UpstreamError,
                        "pgvector returned non-finite score",
                    )),
                    calls,
                );
            }
            if let Some(min_score) = q.min_score
                && score < f64::from(min_score)
            {
                continue;
            }
            let payload = if q.include_payload {
                col_str(&outcome.columns, row, "payload")
                    .and_then(|s| serde_json::from_str::<Value>(&s).ok())
            } else {
                None
            };
            let vector = if q.include_vector {
                col_str(&outcome.columns, row, "embedding")
                    .or_else(|| col_str(&outcome.columns, row, "vector"))
                    .and_then(|s| parse_pg_vector_str(&s))
            } else {
                None
            };
            hits.push(BackendHit {
                id,
                score,
                payload,
                vector,
            });
        }
        (Ok(hits), calls)
    }
}

impl<R: DnsResolver + 'static> VectorBackend for PgVectorBackend<R> {
    fn kind(&self) -> BackendKind {
        BackendKind::Pgvector
    }

    async fn health_check(&self, scope: &CallScope) -> NgcResult<()> {
        let _ = self.exec_extended("SELECT 1", &[], scope).await?;
        Ok(())
    }

    async fn list_spaces(&self, scope: &CallScope) -> NgcResult<Vec<SpaceIntrospection>> {
        let outcome = self
            .exec_extended(
                "SELECT table_name FROM information_schema.tables WHERE table_schema NOT IN ('pg_catalog', 'information_schema')",
                &[],
                scope,
            )
            .await?;
        let mut out = Vec::new();
        for row in &outcome.rows {
            if let Some(table_name) = row.first().and_then(|c| c.as_ref()) {
                let logical = table_name
                    .strip_prefix(&self.pg_table_prefix)
                    .unwrap_or(table_name)
                    .to_owned();
                out.push(SpaceIntrospection {
                    name: logical,
                    collection: table_name.clone(),
                    dimension: None,
                    metric: DistanceMetric::Cosine,
                    supports_text_search: false,
                    metadata_schema: std::collections::BTreeMap::new(),
                });
            }
        }
        Ok(out)
    }

    async fn introspect_space(
        &self,
        space: &str,
        scope: &CallScope,
    ) -> NgcResult<SpaceIntrospection> {
        let listed = self.list_spaces(scope).await?;
        listed
            .into_iter()
            .find(|s| s.name == space || s.collection == space)
            .ok_or_else(|| {
                NgcErrorInfo::new(
                    NgcErrorCode::NotFound,
                    format!("vector table for space `{space}` not found"),
                )
            })
    }

    async fn search_batch(
        &self,
        req: BatchSearchReq,
        scope: &CallScope,
    ) -> NgcResult<(Vec<NgcResult<Vec<BackendHit>>>, u32)> {
        let outcome = self.search_batch_outcome(req, scope).await;
        outcome.result.map(|res| (res, outcome.upstream_calls))
    }

    async fn search_batch_outcome(
        &self,
        req: BatchSearchReq,
        scope: &CallScope,
    ) -> SearchBatchOutcome {
        let mut results = Vec::with_capacity(req.queries.len());
        let mut calls = 0_u32;
        for q in &req.queries {
            let (res, one_calls) = self.run_single_search_counted(q, scope).await;
            calls = calls.saturating_add(one_calls);
            results.push(res);
        }
        SearchBatchOutcome {
            result: Ok(results),
            upstream_calls: calls,
        }
    }

    async fn search_by_text(
        &self,
        _req: TextSearchReq,
        _scope: &CallScope,
    ) -> NgcResult<Vec<BackendHit>> {
        Err(NgcErrorInfo::new(
            NgcErrorCode::Unimplemented,
            "PgVectorBackend does not support upstream text inference (VEC-006)",
        ))
    }

    async fn search_by_text_outcome(
        &self,
        _req: TextSearchReq,
        _scope: &CallScope,
    ) -> SearchByTextOutcome {
        SearchByTextOutcome {
            result: Err(NgcErrorInfo::new(
                NgcErrorCode::Unimplemented,
                "PgVectorBackend does not support upstream text inference (VEC-006)",
            )),
            upstream_calls: 0,
        }
    }

    async fn get_points(
        &self,
        req: GetPointsReq,
        scope: &CallScope,
    ) -> NgcResult<(Vec<BackendPoint>, u32)> {
        let outcome = self.get_points_outcome(req, scope).await;
        outcome.result.map(|pts| (pts, outcome.upstream_calls))
    }

    async fn get_points_outcome(&self, req: GetPointsReq, scope: &CallScope) -> GetPointsOutcome {
        if !req.space.prefilter_supported {
            return GetPointsOutcome {
                result: Err(NgcErrorInfo::new(
                    NgcErrorCode::FailedPrecondition,
                    format!(
                        "space `{}` does not support mandatory tenant pre-filtering",
                        req.space.name
                    ),
                )),
                upstream_calls: 0,
            };
        }
        let table = req
            .space
            .effective_collection(BackendKind::Pgvector, &self.pg_table_prefix);
        if let Err(e) = validate_identifier(&table) {
            return GetPointsOutcome {
                result: Err(e),
                upstream_calls: 0,
            };
        }
        if req.ids.is_empty() {
            return GetPointsOutcome {
                result: Ok(Vec::new()),
                upstream_calls: 0,
            };
        }
        let embed_col = if req.include_vector {
            ", embedding"
        } else {
            ""
        };
        let id_filter = crate::filter::FilterAst::Cmp {
            field: "id".to_owned(),
            op: crate::filter::FilterOp::In,
            value: crate::filter::FilterValue::List(
                req.ids
                    .iter()
                    .cloned()
                    .map(crate::filter::FilterValue::String)
                    .collect(),
            ),
        };
        let combined = match &req.filter {
            crate::filter::FilterAst::And(items) if items.is_empty() => id_filter,
            _ => crate::filter::FilterAst::And(vec![req.filter, id_filter]),
        };
        let (where_sql, bind_params) = match to_pg_where(&combined, 1) {
            Ok(v) => v,
            Err(e) => {
                return GetPointsOutcome {
                    result: Err(e),
                    upstream_calls: 0,
                };
            }
        };
        let params: Vec<String> = bind_params.into_iter().map(format_pg_bind_param).collect();
        let sql = format!("SELECT id, payload{embed_col} FROM {table} WHERE {where_sql}");

        let (outcome_res, calls) = self.exec_extended_counted(&sql, &params, scope).await;
        let outcome = match outcome_res {
            Ok(o) => o,
            Err(e) => {
                return GetPointsOutcome {
                    result: Err(e),
                    upstream_calls: calls,
                };
            }
        };
        let mut out = Vec::with_capacity(outcome.rows.len());
        for row in &outcome.rows {
            let id = col_str(&outcome.columns, row, "id").unwrap_or_default();
            let payload = if req.include_payload {
                col_str(&outcome.columns, row, "payload")
                    .and_then(|s| serde_json::from_str::<Value>(&s).ok())
            } else {
                None
            };
            let vector = if req.include_vector {
                col_str(&outcome.columns, row, "embedding")
                    .or_else(|| col_str(&outcome.columns, row, "vector"))
                    .and_then(|s| parse_pg_vector_str(&s))
            } else {
                None
            };
            out.push(BackendPoint {
                id,
                payload,
                vector,
            });
        }
        GetPointsOutcome {
            result: Ok(out),
            upstream_calls: calls,
        }
    }

    async fn upsert_points(
        &self,
        req: UpsertPointsReq,
        dry_run: bool,
        scope: &CallScope,
    ) -> NgcResult<UpsertOutcome> {
        let table = req
            .space
            .effective_collection(BackendKind::Pgvector, &self.pg_table_prefix);
        validate_identifier(&table)?;
        let mut ids = Vec::with_capacity(req.points.len());
        let mut seen_ids = std::collections::BTreeSet::new();

        // Pre-validate and serialize every point in memory before dry_run or issuing any SQL (`VEC-005`, `VEC-008`, `INV-09`).
        let mut prepared: Vec<(String, String, String)> = Vec::with_capacity(req.points.len());
        for pt in req.points {
            if pt.id.trim().is_empty() {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    "point id must be non-empty",
                ));
            }
            if !seen_ids.insert(pt.id.clone()) {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    format!("duplicate point id `{}` in upsertPoints batch", pt.id),
                ));
            }
            ids.push(pt.id.clone());
            if req.space.dimension > 0 && pt.vector.len() != req.space.dimension {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    format!(
                        "point `{}` vector dimension {} does not match space dimension {}",
                        pt.id,
                        pt.vector.len(),
                        req.space.dimension
                    ),
                ));
            }
            if pt.vector.iter().any(|v| !v.is_finite()) {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    format!("point `{}` vector contains non-finite f32", pt.id),
                ));
            }
            let mut payload_map = match pt.payload {
                Some(Value::Object(m)) => m,
                Some(Value::Null) | None => Map::new(),
                Some(_) => {
                    return Err(NgcErrorInfo::new(
                        NgcErrorCode::InvalidArgument,
                        "point payload must be a JSON object",
                    ));
                }
            };
            if !req.tenant_id.is_empty() {
                if let Some(existing) = payload_map.get("tenant_id").and_then(Value::as_str)
                    && existing != req.tenant_id
                {
                    return Err(NgcErrorInfo::new(
                        NgcErrorCode::PermissionDenied,
                        "point payload tenant_id does not match caller tenant",
                    ));
                }
                payload_map.insert("tenant_id".to_owned(), Value::String(req.tenant_id.clone()));
            }
            let payload_json = serde_json::to_string(&Value::Object(payload_map)).map_err(|e| {
                NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    format!("invalid point payload JSON: {e}"),
                )
            })?;
            let vec_lit = format_pg_vector(&pt.vector);
            prepared.push((pt.id, vec_lit, payload_json));
        }

        if dry_run {
            if ids.is_empty() {
                return Ok(UpsertOutcome {
                    upserted: 0,
                    ids,
                    upstream_calls: 0,
                });
            }
            // Read-only cross-tenant conflict pre-check (`INV-09`, `VEC-008`, `VEC-004`).
            // Matches `ON CONFLICT (id) DO UPDATE ... WHERE {table}.tenant_id = EXCLUDED.tenant_id`:
            // any existing row with matching `id` whose `tenant_id` is distinct from `req.tenant_id`
            // would fail live upsert with `PermissionDenied`.
            let sql = format!(
                "SELECT id FROM {table} WHERE id = ANY($2::text[]) AND tenant_id IS DISTINCT FROM $1"
            );
            let params = vec![req.tenant_id.clone(), format_pg_text_array(&ids)];
            let outcome = self.exec_extended(&sql, &params, scope).await?;
            if !outcome.rows.is_empty() {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::PermissionDenied,
                    "point upsert rejected due to cross-tenant id conflict",
                ));
            }
            return Ok(UpsertOutcome {
                upserted: u64::try_from(ids.len()).unwrap_or(u64::MAX),
                ids,
                upstream_calls: 1,
            });
        }

        if prepared.is_empty() {
            return Ok(UpsertOutcome {
                upserted: 0,
                ids,
                upstream_calls: 0,
            });
        }

        let sql = format!(
            "INSERT INTO {table} (id, embedding, payload, tenant_id) VALUES ($1, $2::vector, $3::jsonb, $4) ON CONFLICT (id) DO UPDATE SET embedding = EXCLUDED.embedding, payload = EXCLUDED.payload WHERE {table}.tenant_id = EXCLUDED.tenant_id"
        );
        let mut calls = 0_u32;
        if prepared.len() == 1 {
            let (pid, vec_lit, payload_json) = prepared.remove(0);
            let params = vec![pid, vec_lit, payload_json, req.tenant_id.clone()];
            calls = calls.saturating_add(1);
            let outcome = self.exec_extended(&sql, &params, scope).await?;
            if outcome.command_tag.trim() == "INSERT 0 0" {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::PermissionDenied,
                    "point upsert rejected due to cross-tenant id conflict",
                ));
            }
        } else {
            let mut stream = self.connect_and_startup(scope).await?;
            let deadline = scope.deadline.min(Instant::now() + self.request_timeout);
            calls = calls.saturating_add(1);
            self.exec_extended_on_stream(&mut stream, "BEGIN", &[], scope, deadline)
                .await?;
            for (pid, vec_lit, payload_json) in prepared {
                let params = vec![pid, vec_lit, payload_json, req.tenant_id.clone()];
                calls = calls.saturating_add(1);
                let res = self
                    .exec_extended_on_stream(&mut stream, &sql, &params, scope, deadline)
                    .await;
                let conflict_err = match res {
                    Ok(outcome) if outcome.command_tag.trim() == "INSERT 0 0" => {
                        Some(NgcErrorInfo::new(
                            NgcErrorCode::PermissionDenied,
                            "point upsert rejected due to cross-tenant id conflict",
                        ))
                    }
                    Ok(_) => None,
                    Err(err) => Some(err),
                };
                if let Some(err) = conflict_err {
                    let _ = self
                        .exec_extended_on_stream(&mut stream, "ROLLBACK", &[], scope, deadline)
                        .await;
                    let _ = stream.write_all(&[b'X', 0, 0, 0, 4]).await;
                    return Err(err);
                }
            }
            calls = calls.saturating_add(1);
            if let Err(err) = self
                .exec_extended_on_stream(&mut stream, "COMMIT", &[], scope, deadline)
                .await
            {
                let _ = self
                    .exec_extended_on_stream(&mut stream, "ROLLBACK", &[], scope, deadline)
                    .await;
                let _ = stream.write_all(&[b'X', 0, 0, 0, 4]).await;
                return Err(err);
            }
            let _ = stream.write_all(&[b'X', 0, 0, 0, 4]).await;
        }

        Ok(UpsertOutcome {
            upserted: u64::try_from(ids.len()).unwrap_or(u64::MAX),
            ids,
            upstream_calls: calls,
        })
    }

    async fn delete_points(
        &self,
        req: DeletePointsReq,
        dry_run: bool,
        scope: &CallScope,
    ) -> NgcResult<DeleteOutcome> {
        let table = req
            .space
            .effective_collection(BackendKind::Pgvector, &self.pg_table_prefix);
        validate_identifier(&table)?;

        let combined = if let Some(ref ids) = req.ids {
            let id_filter = crate::filter::FilterAst::Cmp {
                field: "id".to_owned(),
                op: crate::filter::FilterOp::In,
                value: crate::filter::FilterValue::List(
                    ids.iter()
                        .cloned()
                        .map(crate::filter::FilterValue::String)
                        .collect(),
                ),
            };
            match &req.filter {
                crate::filter::FilterAst::And(items) if items.is_empty() => id_filter,
                _ => crate::filter::FilterAst::And(vec![req.filter.clone(), id_filter]),
            }
        } else {
            req.filter.clone()
        };

        let (where_sql, bind_params) = to_pg_where(&combined, 1)?;
        let raw_params: Vec<String> = bind_params.into_iter().map(format_pg_bind_param).collect();
        let where_clause = if where_sql.trim().is_empty() {
            String::new()
        } else {
            format!(" WHERE {where_sql}")
        };

        if dry_run {
            const MAX_DRY_RUN_DELETE_ROWS: usize = 10_000;
            let sql =
                format!("SELECT id FROM {table}{where_clause} LIMIT {MAX_DRY_RUN_DELETE_ROWS}");
            let outcome = self.exec_extended(&sql, &raw_params, scope).await?;
            return Ok(DeleteOutcome {
                deleted: u64::try_from(outcome.rows.len()).unwrap_or(u64::MAX),
                upstream_calls: 1,
            });
        }

        let sql = format!("DELETE FROM {table}{where_clause}");
        let outcome = self.exec_extended(&sql, &raw_params, scope).await?;
        let deleted = outcome
            .command_tag
            .split_whitespace()
            .last()
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        Ok(DeleteOutcome {
            deleted,
            upstream_calls: 1,
        })
    }
}

struct PgQueryOutcome {
    columns: Vec<String>,
    rows: Vec<Vec<Option<String>>>,
    command_tag: String,
}

fn format_pg_vector(vec: &[f32]) -> String {
    let mut out = String::from("[");
    for (idx, v) in vec.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(&v.to_string());
    }
    out.push(']');
    out
}

fn format_pg_text_array(items: &[String]) -> String {
    let mut out = String::from("{");
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push('"');
        for ch in item.chars() {
            if ch == '\\' || ch == '"' {
                out.push('\\');
            }
            out.push(ch);
        }
        out.push('"');
    }
    out.push('}');
    out
}

fn format_pg_bind_param(param: PgBindParam) -> String {
    match param {
        PgBindParam::Text(s) => s,
        PgBindParam::TextArray(items) => format_pg_text_array(&items),
        PgBindParam::Float(f) => f.to_string(),
    }
}

fn col_str(columns: &[String], row: &[Option<String>], target: &str) -> Option<String> {
    columns
        .iter()
        .position(|c| c.eq_ignore_ascii_case(target))
        .and_then(|idx| row.get(idx))
        .and_then(|v| v.clone())
}

fn parse_pg_vector_str(raw: &str) -> Option<Vec<f32>> {
    let trimmed = raw.trim();
    if let Ok(vals) = serde_json::from_str::<Vec<Value>>(trimmed) {
        return parse_f32_vec(Some(&Value::Array(vals)));
    }
    let inner = trimmed.strip_prefix('[')?.strip_suffix(']')?;
    let mut out = Vec::new();
    for part in inner.split(',').filter(|p| !p.trim().is_empty()) {
        let f = part.trim().parse::<f32>().ok()?;
        if !f.is_finite() {
            return None;
        }
        out.push(f);
    }
    Some(out)
}

async fn pg_write_all(
    stream: &mut TcpStream,
    bytes: &[u8],
    scope: &CallScope,
    deadline: Instant,
    redactor: &Redactor,
    endpoint_hint: &str,
) -> NgcResult<()> {
    let mut offset = 0_usize;
    while offset < bytes.len() {
        tokio::select! {
            biased;
            () = scope.cancel.cancelled() => {
                return Err(NgcErrorInfo::new(NgcErrorCode::Cancelled, "call cancelled"));
            }
            () = sleep_until(deadline) => {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::DeadlineExceeded,
                    "PostgreSQL write timed out",
                ));
            }
            res = stream.write(&bytes[offset..]) => {
                match res {
                    Ok(0) => {
                        return Err(sanitize_upstream_error(
                            NgcErrorCode::UpstreamError,
                            "PostgreSQL closed connection during write",
                            redactor,
                            Some(endpoint_hint),
                        ));
                    }
                    Ok(n) => offset += n,
                    Err(err) => {
                        return Err(sanitize_upstream_error(
                            NgcErrorCode::UpstreamError,
                            &format!("PostgreSQL write error: {err}"),
                            redactor,
                            Some(endpoint_hint),
                        ));
                    }
                }
            }
        }
    }
    Ok(())
}

async fn pg_read_exact(
    stream: &mut TcpStream,
    buf: &mut [u8],
    scope: &CallScope,
    deadline: Instant,
    redactor: &Redactor,
    endpoint_hint: &str,
) -> NgcResult<()> {
    let mut offset = 0_usize;
    while offset < buf.len() {
        tokio::select! {
            biased;
            () = scope.cancel.cancelled() => {
                return Err(NgcErrorInfo::new(NgcErrorCode::Cancelled, "call cancelled"));
            }
            () = sleep_until(deadline) => {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::DeadlineExceeded,
                    "PostgreSQL response timed out",
                ));
            }
            res = stream.read(&mut buf[offset..]) => {
                match res {
                    Ok(0) => {
                        return Err(sanitize_upstream_error(
                            NgcErrorCode::UpstreamError,
                            "PostgreSQL closed connection unexpectedly",
                            redactor,
                            Some(endpoint_hint),
                        ));
                    }
                    Ok(n) => offset += n,
                    Err(err) => {
                        return Err(sanitize_upstream_error(
                            NgcErrorCode::UpstreamError,
                            &format!("PostgreSQL read error: {err}"),
                            redactor,
                            Some(endpoint_hint),
                        ));
                    }
                }
            }
        }
    }
    Ok(())
}

async fn pg_read_msg(
    stream: &mut TcpStream,
    scope: &CallScope,
    deadline: Instant,
    redactor: &Redactor,
    endpoint_hint: &str,
) -> NgcResult<(u8, Vec<u8>)> {
    let mut header = [0_u8; 5];
    pg_read_exact(
        stream,
        &mut header,
        scope,
        deadline,
        redactor,
        endpoint_hint,
    )
    .await?;
    let tag = header[0];
    let len = i32::from_be_bytes([header[1], header[2], header[3], header[4]]);
    let payload_len = usize::try_from(len.saturating_sub(4)).map_err(|_| {
        NgcErrorInfo::new(
            NgcErrorCode::UpstreamError,
            "invalid PostgreSQL wire message length",
        )
    })?;
    if payload_len > MAX_PG_FRAME_BYTES {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::ResourceExhausted,
            "PostgreSQL wire message exceeded frame cap",
        ));
    }
    const INITIAL_PG_BUF_CAP: usize = 8192;
    let mut payload = Vec::with_capacity(payload_len.min(INITIAL_PG_BUF_CAP));
    let mut remaining = payload_len;
    let mut chunk = [0_u8; INITIAL_PG_BUF_CAP];
    while remaining > 0 {
        let take = remaining.min(chunk.len());
        pg_read_exact(
            stream,
            &mut chunk[..take],
            scope,
            deadline,
            redactor,
            endpoint_hint,
        )
        .await?;
        payload.extend_from_slice(&chunk[..take]);
        remaining -= take;
    }
    Ok((tag, payload))
}

fn parse_row_description(payload: &[u8]) -> Vec<String> {
    if payload.len() < 2 {
        return Vec::new();
    }
    let count = usize::from(u16::from_be_bytes([payload[0], payload[1]]));
    let mut cols = Vec::with_capacity(count);
    let mut pos = 2_usize;
    for _ in 0..count {
        let Some(rel_nul) = payload[pos..].iter().position(|&b| b == 0) else {
            break;
        };
        let name = String::from_utf8_lossy(&payload[pos..pos + rel_nul]).into_owned();
        pos += rel_nul + 1 + 18;
        if pos > payload.len() {
            break;
        }
        cols.push(name);
    }
    cols
}

fn parse_data_row(payload: &[u8]) -> Vec<Option<String>> {
    if payload.len() < 2 {
        return Vec::new();
    }
    let count = usize::from(u16::from_be_bytes([payload[0], payload[1]]));
    let mut vals = Vec::with_capacity(count);
    let mut pos = 2_usize;
    for _ in 0..count {
        if pos + 4 > payload.len() {
            break;
        }
        let len = i32::from_be_bytes([
            payload[pos],
            payload[pos + 1],
            payload[pos + 2],
            payload[pos + 3],
        ]);
        pos += 4;
        if len < 0 {
            vals.push(None);
        } else {
            let n = usize::try_from(len).unwrap_or(0);
            if pos + n > payload.len() {
                break;
            }
            let val = String::from_utf8_lossy(&payload[pos..pos + n]).into_owned();
            pos += n;
            vals.push(Some(val));
        }
    }
    vals
}

fn parse_pg_error_fields(payload: &[u8]) -> (String, String) {
    let mut pos = 0_usize;
    let mut sqlstate = String::new();
    let mut message = String::new();
    while pos < payload.len() {
        let field = payload[pos];
        pos += 1;
        if field == 0 {
            break;
        }
        let rel_nul = payload[pos..]
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(payload.len() - pos);
        let val = String::from_utf8_lossy(&payload[pos..pos + rel_nul]).into_owned();
        pos = (pos + rel_nul + 1).min(payload.len());
        match field {
            b'C' => sqlstate = val,
            b'M' => message = val,
            _ => {}
        }
    }
    if message.is_empty() {
        message = format!("PostgreSQL error (SQLSTATE {sqlstate})");
    }
    (sqlstate, message)
}
