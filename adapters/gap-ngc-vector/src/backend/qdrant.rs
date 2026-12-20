//! Qdrant REST/HTTP vector store driver over `EgressGuard` + `Vault` (`VEC-002`, `VEC-007`, `VEC-008`, `VEC-010`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use gap_core::config::BranchAuthKind;
use gap_core::error::{NgcErrorCode, NgcErrorInfo};
use gap_ngc_sdk::connector::{CallScope, NgcResult};
use gap_sec::egress::{DnsResolver, StdDnsResolver};
use gap_sec::vault::{EnvVault, Redactor, Vault};
use serde_json::{Map, Value, json};

use crate::backend::{
    BackendHit, BackendPoint, BatchSearchReq, DeleteOutcome, DeletePointsReq, GetPointsOutcome,
    GetPointsReq, SearchBatchOutcome, SearchByTextOutcome, SpaceIntrospection, TextSearchReq,
    UpsertOutcome, UpsertPointsReq, VectorBackend, looks_like_prefilter_unsupported,
    namespace_point_id, parse_f32_vec, strip_tenant_prefix, value_to_id_string,
};
use crate::config::{
    BackendKind, DistanceMetric, MetadataFieldType, VectorAuthConfig, VectorConfig,
};
use crate::error::sanitize_message;
use crate::filter::{FilterAst, FilterOp, FilterValue, to_qdrant_filter};
use crate::transport::{
    EgressTcpTransport, HttpMethod, build_egress_policy, egress_allows_localhost,
    resolve_vault_secret,
};
use crate::validate::validate_space_segment;

/// Qdrant REST backend driver (`VEC-002`).
pub struct QdrantBackend<R: DnsResolver = StdDnsResolver> {
    base_url: String,
    auth: VectorAuthConfig,
    vault: Arc<dyn Vault>,
    transport: EgressTcpTransport<R>,
}

impl QdrantBackend<StdDnsResolver> {
    /// Constructs a [`QdrantBackend`] using [`StdDnsResolver`] and [`EnvVault`].
    ///
    /// # Errors
    ///
    /// Returns [`NgcErrorInfo`] if egress policy validation fails.
    pub fn from_config(config: &VectorConfig) -> NgcResult<Self> {
        Self::with_vault(config, Arc::new(EnvVault::with_prefix("")))
    }

    /// Constructs a [`QdrantBackend`] with an explicit [`Vault`].
    ///
    /// # Errors
    ///
    /// Returns [`NgcErrorInfo`] if egress policy validation fails.
    pub fn with_vault(config: &VectorConfig, vault: Arc<dyn Vault>) -> NgcResult<Self> {
        Self::with_vault_and_resolver(config, vault, StdDnsResolver)
    }

    /// Constructs a [`QdrantBackend`] with an explicit [`Vault`] and shared [`Redactor`] (`SEC-041`, `ADR-034`).
    ///
    /// # Errors
    ///
    /// Returns [`NgcErrorInfo`] if egress policy validation fails.
    pub fn with_vault_and_redactor(
        config: &VectorConfig,
        vault: Arc<dyn Vault>,
        redactor: Arc<Redactor>,
    ) -> NgcResult<Self> {
        Self::with_vault_resolver_and_redactor(config, vault, StdDnsResolver, redactor)
    }
}

impl<R: DnsResolver> QdrantBackend<R> {
    /// Constructs a [`QdrantBackend`] with explicit [`Vault`] and [`DnsResolver`] (e.g. for DNS rebinding tests).
    ///
    /// # Errors
    ///
    /// Returns [`NgcErrorInfo`] if egress policy validation fails.
    pub fn with_vault_and_resolver(
        config: &VectorConfig,
        vault: Arc<dyn Vault>,
        resolver: R,
    ) -> NgcResult<Self> {
        Self::with_vault_resolver_and_redactor(config, vault, resolver, Arc::new(Redactor::new()))
    }

    /// Constructs a [`QdrantBackend`] with explicit [`Vault`], [`DnsResolver`], and shared [`Redactor`] (`SEC-041`, `ADR-034`).
    ///
    /// # Errors
    ///
    /// Returns [`NgcErrorInfo`] if egress policy validation fails.
    pub fn with_vault_resolver_and_redactor(
        config: &VectorConfig,
        vault: Arc<dyn Vault>,
        resolver: R,
        redactor: Arc<Redactor>,
    ) -> NgcResult<Self> {
        let policy = build_egress_policy(
            &config.endpoint,
            config.allow_insecure,
            &config.egress_allow,
        )?;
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
            base_url: config.endpoint.trim_end_matches('/').to_owned(),
            auth: config.auth.clone(),
            vault,
            transport,
        })
    }

    fn auth_headers(&self) -> NgcResult<Vec<(String, String)>> {
        match self.auth.kind {
            BranchAuthKind::None => Ok(Vec::new()),
            BranchAuthKind::Bearer => {
                let Some(ref key) = self.auth.secret_key else {
                    return Err(NgcErrorInfo::new(
                        NgcErrorCode::Unauthenticated,
                        "missing Vault secret reference for Qdrant bearer auth",
                    ));
                };
                let secret =
                    resolve_vault_secret(key, self.vault.as_ref(), self.transport.redactor())?;
                Ok(vec![(
                    "Authorization".to_owned(),
                    format!("Bearer {}", secret.expose_secret()),
                )])
            }
            BranchAuthKind::ApiKey => {
                let Some(ref key) = self.auth.secret_key else {
                    return Err(NgcErrorInfo::new(
                        NgcErrorCode::Unauthenticated,
                        "missing Vault secret reference for Qdrant api-key auth",
                    ));
                };
                let secret =
                    resolve_vault_secret(key, self.vault.as_ref(), self.transport.redactor())?;
                let header = self
                    .auth
                    .header_name
                    .clone()
                    .unwrap_or_else(|| "api-key".to_owned());
                Ok(vec![(header, secret.expose_secret().to_owned())])
            }
        }
    }

    fn map_qdrant_error(&self, err: NgcErrorInfo) -> NgcErrorInfo {
        if err.code == NgcErrorCode::InvalidArgument
            && looks_like_prefilter_unsupported(err.message())
        {
            return NgcErrorInfo::new(
                NgcErrorCode::FailedPrecondition,
                sanitize_message(
                    err.message(),
                    self.transport.redactor(),
                    Some(self.transport.endpoint_hint()),
                ),
            );
        }
        err
    }

    async fn get_collection_info(
        &self,
        collection: &str,
        scope: &CallScope,
    ) -> NgcResult<SpaceIntrospection> {
        validate_space_segment(collection, "collection")?;
        let headers = self.auth_headers()?;
        let url = format!("{}/collections/{collection}", self.base_url);
        let json = self
            .transport
            .send_json_expect_2xx(HttpMethod::Get, &url, &headers, None, scope)
            .await
            .map_err(|e| self.map_qdrant_error(e))?;

        let vectors = json
            .pointer("/result/config/params/vectors")
            .and_then(Value::as_object);
        let dimension = vectors
            .and_then(|v| v.get("size"))
            .and_then(Value::as_u64)
            .and_then(|n| usize::try_from(n).ok());
        let metric = vectors
            .and_then(|v| v.get("distance"))
            .and_then(Value::as_str)
            .and_then(DistanceMetric::from_backend_str)
            .unwrap_or(DistanceMetric::Cosine);

        let mut metadata_schema = BTreeMap::new();
        if let Some(schema_obj) = json
            .pointer("/result/payload_schema")
            .and_then(Value::as_object)
        {
            for (field, spec) in schema_obj {
                let raw_ty = spec
                    .get("data_type")
                    .and_then(Value::as_str)
                    .or_else(|| spec.as_str())
                    .unwrap_or("json");
                let ty = match raw_ty.to_ascii_lowercase().as_str() {
                    "keyword" | "text" | "uuid" | "string" => MetadataFieldType::String,
                    "integer" => MetadataFieldType::Integer,
                    "float" => MetadataFieldType::Float,
                    "bool" | "boolean" => MetadataFieldType::Boolean,
                    _ => MetadataFieldType::Json,
                };
                metadata_schema.insert(field.clone(), ty);
            }
        }

        Ok(SpaceIntrospection {
            name: collection.to_owned(),
            collection: collection.to_owned(),
            dimension,
            metric,
            supports_text_search: true,
            metadata_schema,
        })
    }

    fn parse_hit_array(
        arr: &[Value],
        include_payload: bool,
        include_vector: bool,
    ) -> NgcResult<Vec<BackendHit>> {
        let mut hits = Vec::with_capacity(arr.len());
        for item in arr {
            let Some(obj) = item.as_object() else {
                continue;
            };
            let id = obj.get("id").map(value_to_id_string).unwrap_or_default();
            let score = match obj.get("score") {
                None => 0.0,
                Some(val) => {
                    let parsed = val.as_f64().ok_or_else(|| {
                        NgcErrorInfo::new(
                            NgcErrorCode::UpstreamError,
                            "Qdrant returned invalid non-numeric score",
                        )
                    })?;
                    if !parsed.is_finite() {
                        return Err(NgcErrorInfo::new(
                            NgcErrorCode::UpstreamError,
                            "Qdrant returned non-finite score",
                        ));
                    }
                    parsed
                }
            };
            let payload = if include_payload {
                obj.get("payload").cloned().filter(|v| !v.is_null())
            } else {
                None
            };
            let vector = if include_vector {
                parse_f32_vec(obj.get("vector"))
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
        Ok(hits)
    }

    async fn scroll_points_page_counted(
        &self,
        collection: &str,
        filter: &Value,
        limit: usize,
        offset: Option<&Value>,
        flags: (bool, bool),
        scope: &CallScope,
    ) -> (NgcResult<(Vec<BackendPoint>, Option<Value>)>, u32) {
        let (include_payload, include_vector) = flags;
        if let Err(e) = validate_space_segment(collection, "collection") {
            return (Err(e), 0);
        }
        let headers = match self.auth_headers() {
            Ok(h) => h,
            Err(e) => return (Err(e), 0),
        };
        let url = format!("{}/collections/{collection}/points/scroll", self.base_url);
        let mut body = Map::new();
        body.insert("filter".to_owned(), filter.clone());
        body.insert("limit".to_owned(), json!(limit.max(1)));
        body.insert("with_payload".to_owned(), Value::Bool(include_payload));
        body.insert("with_vector".to_owned(), Value::Bool(include_vector));
        if let Some(off) = offset {
            body.insert("offset".to_owned(), off.clone());
        }
        let body = Value::Object(body);
        let (resp_res, calls) = self
            .transport
            .send_json_expect_2xx_counted(HttpMethod::Post, &url, &headers, Some(&body), scope)
            .await;
        let resp = match resp_res {
            Ok(r) => r,
            Err(e) => return (Err(self.map_qdrant_error(e)), calls),
        };

        let next_page_offset = resp
            .pointer("/result/next_page_offset")
            .filter(|v| !v.is_null())
            .cloned();
        let points_arr = resp
            .pointer("/result/points")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let mut out = Vec::with_capacity(points_arr.len());
        for item in points_arr {
            let Some(obj) = item.as_object() else {
                continue;
            };
            let id = obj.get("id").map(value_to_id_string).unwrap_or_default();
            let payload = if include_payload {
                obj.get("payload").cloned().filter(|v| !v.is_null())
            } else {
                None
            };
            let vector = if include_vector {
                parse_f32_vec(obj.get("vector"))
            } else {
                None
            };
            out.push(BackendPoint {
                id,
                payload,
                vector,
            });
        }
        (Ok((out, next_page_offset)), calls)
    }

    async fn scroll_points_page(
        &self,
        collection: &str,
        filter: &Value,
        limit: usize,
        offset: Option<&Value>,
        flags: (bool, bool),
        scope: &CallScope,
    ) -> NgcResult<(Vec<BackendPoint>, Option<Value>)> {
        self.scroll_points_page_counted(collection, filter, limit, offset, flags, scope)
            .await
            .0
    }

    async fn scroll_all_points_outcome(
        &self,
        collection: &str,
        filter: &Value,
        page_limit: usize,
        flags: (bool, bool),
        scope: &CallScope,
    ) -> GetPointsOutcome {
        const MAX_SCROLL_PAGES: u32 = 10_000;
        let limit = page_limit.clamp(1, 1000);
        let mut all_points = Vec::new();
        let mut scroll_calls: u32 = 0;
        let mut offset: Option<Value> = None;

        loop {
            if scroll_calls >= MAX_SCROLL_PAGES {
                return GetPointsOutcome {
                    result: Err(NgcErrorInfo::new(
                        NgcErrorCode::UpstreamError,
                        "Qdrant scroll pagination exceeded maximum page bound",
                    )),
                    upstream_calls: scroll_calls,
                };
            }
            let (page_res, page_calls) = self
                .scroll_points_page_counted(
                    collection,
                    filter,
                    limit,
                    offset.as_ref(),
                    flags,
                    scope,
                )
                .await;
            scroll_calls = scroll_calls.saturating_add(page_calls);
            let (page, next_offset) = match page_res {
                Ok(v) => v,
                Err(err) => {
                    return GetPointsOutcome {
                        result: Err(err),
                        upstream_calls: scroll_calls,
                    };
                }
            };
            all_points.extend(page);
            match next_offset {
                Some(next) => {
                    if offset.as_ref() == Some(&next) {
                        return GetPointsOutcome {
                            result: Err(NgcErrorInfo::new(
                                NgcErrorCode::UpstreamError,
                                "Qdrant scroll pagination stalled on repeated next_page_offset",
                            )),
                            upstream_calls: scroll_calls,
                        };
                    }
                    offset = Some(next);
                }
                None => break,
            }
        }
        GetPointsOutcome {
            result: Ok(all_points),
            upstream_calls: scroll_calls,
        }
    }

    async fn scroll_all_points(
        &self,
        collection: &str,
        filter: &Value,
        page_limit: usize,
        flags: (bool, bool),
        scope: &CallScope,
    ) -> NgcResult<(Vec<BackendPoint>, u32)> {
        let outcome = self
            .scroll_all_points_outcome(collection, filter, page_limit, flags, scope)
            .await;
        outcome.result.map(|pts| (pts, outcome.upstream_calls))
    }
}

impl<R: DnsResolver + 'static> VectorBackend for QdrantBackend<R> {
    fn kind(&self) -> BackendKind {
        BackendKind::Qdrant
    }

    async fn health_check(&self, scope: &CallScope) -> NgcResult<()> {
        let headers = self.auth_headers()?;
        let url = format!("{}/collections", self.base_url);
        let _ = self
            .transport
            .send_json_expect_2xx(HttpMethod::Get, &url, &headers, None, scope)
            .await
            .map_err(|e| self.map_qdrant_error(e))?;
        Ok(())
    }

    async fn list_spaces(&self, scope: &CallScope) -> NgcResult<Vec<SpaceIntrospection>> {
        let headers = self.auth_headers()?;
        let url = format!("{}/collections", self.base_url);
        let resp = self
            .transport
            .send_json_expect_2xx(HttpMethod::Get, &url, &headers, None, scope)
            .await
            .map_err(|e| self.map_qdrant_error(e))?;
        let cols = resp
            .pointer("/result/collections")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let mut out = Vec::with_capacity(cols.len());
        for col in cols {
            if let Some(name) = col.get("name").and_then(Value::as_str) {
                out.push(self.get_collection_info(name, scope).await?);
            }
        }
        Ok(out)
    }

    async fn introspect_space(
        &self,
        space: &str,
        scope: &CallScope,
    ) -> NgcResult<SpaceIntrospection> {
        validate_space_segment(space, "space")?;
        self.get_collection_info(space, scope).await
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
        if req.queries.is_empty() {
            return SearchBatchOutcome {
                result: Ok(Vec::new()),
                upstream_calls: 0,
            };
        }
        let col = req.space.effective_collection(BackendKind::Qdrant, "");
        if let Err(e) = validate_space_segment(&col, "collection") {
            return SearchBatchOutcome {
                result: Err(e),
                upstream_calls: 0,
            };
        }
        let headers = match self.auth_headers() {
            Ok(h) => h,
            Err(e) => {
                return SearchBatchOutcome {
                    result: Err(e),
                    upstream_calls: 0,
                };
            }
        };

        if req.queries.len() == 1 {
            let q = &req.queries[0];
            let url = format!("{}/collections/{col}/points/search", self.base_url);
            let mut body = Map::new();
            body.insert("vector".to_owned(), json!(q.vector));
            body.insert("limit".to_owned(), json!(q.top_k));
            body.insert("filter".to_owned(), to_qdrant_filter(&q.filter));
            body.insert("with_payload".to_owned(), Value::Bool(q.include_payload));
            body.insert("with_vector".to_owned(), Value::Bool(q.include_vector));
            if let Some(min_score) = q.min_score {
                body.insert("score_threshold".to_owned(), json!(min_score));
            }
            let (resp_res, calls) = self
                .transport
                .send_json_expect_2xx_counted(
                    HttpMethod::Post,
                    &url,
                    &headers,
                    Some(&Value::Object(body)),
                    scope,
                )
                .await;
            let resp = match resp_res {
                Ok(r) => r,
                Err(e) => {
                    return SearchBatchOutcome {
                        result: Err(self.map_qdrant_error(e)),
                        upstream_calls: calls,
                    };
                }
            };
            let arr = resp
                .get("result")
                .and_then(Value::as_array)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            let mut hits = Self::parse_hit_array(arr, q.include_payload, q.include_vector);
            if let Ok(ref mut list) = hits {
                for hit in list {
                    hit.id = strip_tenant_prefix(&q.tenant_id, &hit.id);
                }
            }
            return SearchBatchOutcome {
                result: Ok(vec![hits]),
                upstream_calls: calls,
            };
        }

        let url = format!("{}/collections/{col}/points/search/batch", self.base_url);
        let searches: Vec<Value> = req
            .queries
            .iter()
            .map(|q| {
                let mut entry = Map::new();
                entry.insert("vector".to_owned(), json!(q.vector));
                entry.insert("limit".to_owned(), json!(q.top_k));
                entry.insert(
                    "filter".to_owned(),
                    to_qdrant_filter(&namespace_id_filter(&q.tenant_id, &q.filter)),
                );
                entry.insert("with_payload".to_owned(), Value::Bool(q.include_payload));
                entry.insert("with_vector".to_owned(), Value::Bool(q.include_vector));
                if let Some(min_score) = q.min_score {
                    entry.insert("score_threshold".to_owned(), json!(min_score));
                }
                Value::Object(entry)
            })
            .collect();
        let body = json!({ "searches": searches });
        let (resp_res, calls) = self
            .transport
            .send_json_expect_2xx_counted(HttpMethod::Post, &url, &headers, Some(&body), scope)
            .await;
        let resp = match resp_res {
            Ok(r) => r,
            Err(e) => {
                return SearchBatchOutcome {
                    result: Err(self.map_qdrant_error(e)),
                    upstream_calls: calls,
                };
            }
        };
        let Some(batch_results) = resp.get("result").and_then(Value::as_array) else {
            return SearchBatchOutcome {
                result: Err(NgcErrorInfo::new(
                    NgcErrorCode::UpstreamError,
                    "Qdrant batch search response missing `result` array",
                )),
                upstream_calls: calls,
            };
        };
        if batch_results.len() != req.queries.len() {
            return SearchBatchOutcome {
                result: Err(NgcErrorInfo::new(
                    NgcErrorCode::UpstreamError,
                    format!(
                        "Qdrant batch search returned {} results for {} queries",
                        batch_results.len(),
                        req.queries.len()
                    ),
                )),
                upstream_calls: calls,
            };
        }
        let mut out = Vec::with_capacity(req.queries.len());
        for (idx, (q, item)) in req.queries.iter().zip(batch_results.iter()).enumerate() {
            let Some(arr) = item.as_array() else {
                return SearchBatchOutcome {
                    result: Err(NgcErrorInfo::new(
                        NgcErrorCode::UpstreamError,
                        format!("Qdrant batch search result[{idx}] is not an array"),
                    )),
                    upstream_calls: calls,
                };
            };
            let mut hits =
                Self::parse_hit_array(arr.as_slice(), q.include_payload, q.include_vector);
            if let Ok(ref mut list) = hits {
                for hit in list {
                    hit.id = strip_tenant_prefix(&q.tenant_id, &hit.id);
                }
            }
            out.push(hits);
        }
        SearchBatchOutcome {
            result: Ok(out),
            upstream_calls: calls,
        }
    }

    async fn search_by_text(
        &self,
        req: TextSearchReq,
        scope: &CallScope,
    ) -> NgcResult<Vec<BackendHit>> {
        self.search_by_text_outcome(req, scope).await.result
    }

    async fn search_by_text_outcome(
        &self,
        req: TextSearchReq,
        scope: &CallScope,
    ) -> SearchByTextOutcome {
        let col = req.space.effective_collection(BackendKind::Qdrant, "");
        if let Err(e) = validate_space_segment(&col, "collection") {
            return SearchByTextOutcome {
                result: Err(e),
                upstream_calls: 0,
            };
        }
        let headers = match self.auth_headers() {
            Ok(h) => h,
            Err(e) => {
                return SearchByTextOutcome {
                    result: Err(e),
                    upstream_calls: 0,
                };
            }
        };
        let url = format!("{}/collections/{col}/points/query", self.base_url);
        let mut body = Map::new();
        body.insert("query".to_owned(), json!({ "text": req.query_text }));
        body.insert("limit".to_owned(), json!(req.top_k));
        body.insert(
            "filter".to_owned(),
            to_qdrant_filter(&namespace_id_filter(&req.tenant_id, &req.filter)),
        );
        body.insert("with_payload".to_owned(), Value::Bool(req.include_payload));
        body.insert("with_vector".to_owned(), Value::Bool(req.include_vector));
        if let Some(min_score) = req.min_score {
            body.insert("score_threshold".to_owned(), json!(min_score));
        }
        let (resp_res, calls) = self
            .transport
            .send_json_expect_2xx_counted(
                HttpMethod::Post,
                &url,
                &headers,
                Some(&Value::Object(body)),
                scope,
            )
            .await;
        let resp = match resp_res {
            Ok(r) => r,
            Err(e) => {
                return SearchByTextOutcome {
                    result: Err(self.map_qdrant_error(e)),
                    upstream_calls: calls,
                };
            }
        };
        let arr = resp
            .pointer("/result/points")
            .and_then(Value::as_array)
            .or_else(|| resp.get("result").and_then(Value::as_array))
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let mut result = Self::parse_hit_array(arr, req.include_payload, req.include_vector);
        if let Ok(ref mut list) = result {
            for hit in list {
                hit.id = strip_tenant_prefix(&req.tenant_id, &hit.id);
            }
        }
        SearchByTextOutcome {
            result,
            upstream_calls: calls,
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
        let col = req.space.effective_collection(BackendKind::Qdrant, "");
        if req.ids.is_empty() {
            return match validate_space_segment(&col, "collection") {
                Ok(()) => GetPointsOutcome {
                    result: Ok(Vec::new()),
                    upstream_calls: 0,
                },
                Err(e) => GetPointsOutcome {
                    result: Err(e),
                    upstream_calls: 0,
                },
            };
        }
        let id_filter = FilterAst::Cmp {
            field: "id".to_owned(),
            op: FilterOp::In,
            value: FilterValue::List(
                req.ids
                    .iter()
                    .map(|id| FilterValue::String(namespace_point_id(&req.tenant_id, id)))
                    .collect(),
            ),
        };
        let combined = match namespace_id_filter(&req.tenant_id, &req.filter) {
            FilterAst::And(items) if items.is_empty() => id_filter,
            other => FilterAst::And(vec![other, id_filter]),
        };
        let mut outcome = self
            .scroll_all_points_outcome(
                &col,
                &to_qdrant_filter(&combined),
                req.ids.len().clamp(1, 1000),
                (req.include_payload, req.include_vector),
                scope,
            )
            .await;
        if let Ok(ref mut pts) = outcome.result {
            for pt in pts {
                pt.id = strip_tenant_prefix(&req.tenant_id, &pt.id);
            }
        }
        outcome
    }

    async fn upsert_points(
        &self,
        req: UpsertPointsReq,
        dry_run: bool,
        scope: &CallScope,
    ) -> NgcResult<UpsertOutcome> {
        let col = req.space.effective_collection(BackendKind::Qdrant, "");
        validate_space_segment(&col, "collection")?;
        let mut ids = Vec::with_capacity(req.points.len());
        let mut seen_ids = BTreeSet::new();
        let mut encoded_points = Vec::with_capacity(req.points.len());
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
            let wire_id = namespace_point_id(&req.tenant_id, &pt.id);
            ids.push(wire_id.clone());
            encoded_points.push(json!({
                "id": wire_id,
                "vector": pt.vector,
                "payload": payload_map,
            }));
        }

        let check_ownership = async || -> NgcResult<u32> {
            if req.tenant_id.is_empty() || ids.is_empty() {
                return Ok(0);
            }
            let id_filter = FilterAst::Cmp {
                field: "id".to_owned(),
                op: FilterOp::In,
                value: FilterValue::List(ids.iter().cloned().map(FilterValue::String).collect()),
            };
            let (existing, scroll_calls) = self
                .scroll_all_points(
                    &col,
                    &to_qdrant_filter(&id_filter),
                    ids.len().clamp(1, 1000),
                    (true, false),
                    scope,
                )
                .await?;
            for existing_pt in existing {
                let owner = existing_pt
                    .payload
                    .as_ref()
                    .and_then(Value::as_object)
                    .and_then(|m| m.get("tenant_id"))
                    .and_then(Value::as_str);
                if owner != Some(req.tenant_id.as_str()) {
                    return Err(NgcErrorInfo::new(
                        NgcErrorCode::PermissionDenied,
                        "point upsert rejected due to cross-tenant id conflict",
                    ));
                }
            }
            Ok(scroll_calls)
        };

        if dry_run {
            let _ = self.get_collection_info(&col, scope).await?;
            let ownership_calls = check_ownership().await?;
            return Ok(UpsertOutcome {
                upserted: u64::try_from(ids.len()).unwrap_or(u64::MAX),
                ids,
                upstream_calls: 1_u32.saturating_add(ownership_calls),
            });
        }

        if encoded_points.is_empty() {
            return Ok(UpsertOutcome {
                upserted: 0,
                ids,
                upstream_calls: 0,
            });
        }

        let ownership_calls = check_ownership().await?;
        let headers = self.auth_headers()?;
        let url = format!("{}/collections/{col}/points", self.base_url);
        let body = json!({ "points": encoded_points });
        let _ = self
            .transport
            .send_json_expect_2xx(HttpMethod::Put, &url, &headers, Some(&body), scope)
            .await
            .map_err(|e| self.map_qdrant_error(e))?;
        Ok(UpsertOutcome {
            upserted: u64::try_from(ids.len()).unwrap_or(u64::MAX),
            ids,
            upstream_calls: 1_u32.saturating_add(ownership_calls),
        })
    }

    async fn delete_points(
        &self,
        req: DeletePointsReq,
        dry_run: bool,
        scope: &CallScope,
    ) -> NgcResult<DeleteOutcome> {
        if matches!(req.ids.as_deref(), Some([])) {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "deletePoints `ids` must not be empty",
            ));
        }
        let col = req.space.effective_collection(BackendKind::Qdrant, "");
        validate_space_segment(&col, "collection")?;
        let combined = if let Some(ids) = req.ids.as_ref() {
            let id_filter = FilterAst::Cmp {
                field: "id".to_owned(),
                op: FilterOp::In,
                value: FilterValue::List(
                    ids.iter()
                        .map(|id| FilterValue::String(namespace_point_id(&req.tenant_id, id)))
                        .collect(),
                ),
            };
            match namespace_id_filter(&req.tenant_id, &req.filter) {
                FilterAst::And(items) if items.is_empty() => id_filter,
                other => FilterAst::And(vec![other, id_filter]),
            }
        } else {
            namespace_id_filter(&req.tenant_id, &req.filter)
        };
        let qdrant_filter = to_qdrant_filter(&combined);

        const MAX_SCROLL_PAGES: u32 = 10_000;
        let page_limit = req
            .ids
            .as_ref()
            .map_or(1000, |ids| ids.len().clamp(1, 1000));
        let mut total_matched: u64 = 0;
        let mut scroll_calls: u32 = 0;
        let mut offset: Option<Value> = None;

        loop {
            if scroll_calls >= MAX_SCROLL_PAGES {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::UpstreamError,
                    "Qdrant scroll pagination exceeded maximum page bound",
                ));
            }
            let (page, next_offset) = self
                .scroll_points_page(
                    &col,
                    &qdrant_filter,
                    page_limit,
                    offset.as_ref(),
                    (false, false),
                    scope,
                )
                .await?;
            scroll_calls = scroll_calls.saturating_add(1);
            total_matched =
                total_matched.saturating_add(u64::try_from(page.len()).unwrap_or(u64::MAX));
            match next_offset {
                Some(next) => {
                    if offset.as_ref() == Some(&next) {
                        return Err(NgcErrorInfo::new(
                            NgcErrorCode::UpstreamError,
                            "Qdrant scroll pagination stalled on repeated next_page_offset",
                        ));
                    }
                    offset = Some(next);
                }
                None => break,
            }
        }

        if dry_run {
            return Ok(DeleteOutcome {
                deleted: total_matched,
                upstream_calls: scroll_calls,
            });
        }

        let headers = self.auth_headers()?;
        let url = format!("{}/collections/{col}/points/delete", self.base_url);
        let body = json!({ "filter": qdrant_filter });
        let _ = self
            .transport
            .send_json_expect_2xx(HttpMethod::Post, &url, &headers, Some(&body), scope)
            .await
            .map_err(|e| self.map_qdrant_error(e))?;
        Ok(DeleteOutcome {
            deleted: total_matched,
            upstream_calls: scroll_calls.saturating_add(1),
        })
    }
}

fn namespace_id_filter(tenant_id: &str, filter: &FilterAst) -> FilterAst {
    if tenant_id.is_empty() {
        return filter.clone();
    }
    match filter {
        FilterAst::And(items) => FilterAst::And(
            items
                .iter()
                .map(|c| namespace_id_filter(tenant_id, c))
                .collect(),
        ),
        FilterAst::Or(items) => FilterAst::Or(
            items
                .iter()
                .map(|c| namespace_id_filter(tenant_id, c))
                .collect(),
        ),
        FilterAst::Not(child) => FilterAst::Not(Box::new(namespace_id_filter(tenant_id, child))),
        FilterAst::Cmp { field, op, value } if field == "id" => {
            let new_val = match value {
                FilterValue::String(s) => FilterValue::String(namespace_point_id(tenant_id, s)),
                FilterValue::List(items) => FilterValue::List(
                    items
                        .iter()
                        .map(|item| match item {
                            FilterValue::String(s) => {
                                FilterValue::String(namespace_point_id(tenant_id, s))
                            }
                            other => other.clone(),
                        })
                        .collect(),
                ),
                other => other.clone(),
            };
            FilterAst::Cmp {
                field: field.clone(),
                op: *op,
                value: new_val,
            }
        }
        other => other.clone(),
    }
}
