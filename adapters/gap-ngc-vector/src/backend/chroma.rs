//! Chroma v2 HTTP vector store driver over `EgressGuard` + `Vault` (`VEC-002`, `VEC-007`, `VEC-008`, `VEC-010`).

use std::collections::BTreeSet;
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
use crate::config::{BackendKind, DistanceMetric, VectorAuthConfig, VectorConfig};
use crate::error::sanitize_message;
use crate::filter::{ChromaCompiledFilter, to_chroma_filter};
use crate::transport::{
    EgressTcpTransport, HttpMethod, build_egress_policy, egress_allows_localhost,
    resolve_vault_secret,
};
use crate::validate::validate_space_segment;

/// Chroma v2 HTTP backend driver (`VEC-002`).
pub struct ChromaBackend<R: DnsResolver = StdDnsResolver> {
    base_url: String,
    chroma_tenant: String,
    chroma_database: String,
    auth: VectorAuthConfig,
    vault: Arc<dyn Vault>,
    transport: EgressTcpTransport<R>,
}

impl ChromaBackend<StdDnsResolver> {
    /// Constructs a [`ChromaBackend`] using [`StdDnsResolver`] and [`EnvVault`].
    ///
    /// # Errors
    ///
    /// Returns [`NgcErrorInfo`] if tenant/database identifiers or egress policy validation fails.
    pub fn from_config(config: &VectorConfig) -> NgcResult<Self> {
        Self::with_vault(config, Arc::new(EnvVault::with_prefix("")))
    }

    /// Constructs a [`ChromaBackend`] with an explicit [`Vault`].
    ///
    /// # Errors
    ///
    /// Returns [`NgcErrorInfo`] if tenant/database identifiers or egress policy validation fails.
    pub fn with_vault(config: &VectorConfig, vault: Arc<dyn Vault>) -> NgcResult<Self> {
        Self::with_vault_and_resolver(config, vault, StdDnsResolver)
    }

    /// Constructs a [`ChromaBackend`] with an explicit [`Vault`] and shared [`Redactor`] (`SEC-041`, `ADR-034`).
    ///
    /// # Errors
    ///
    /// Returns [`NgcErrorInfo`] if tenant/database identifiers or egress policy validation fails.
    pub fn with_vault_and_redactor(
        config: &VectorConfig,
        vault: Arc<dyn Vault>,
        redactor: Arc<Redactor>,
    ) -> NgcResult<Self> {
        Self::with_vault_resolver_and_redactor(config, vault, StdDnsResolver, redactor)
    }
}

impl<R: DnsResolver> ChromaBackend<R> {
    /// Constructs a [`ChromaBackend`] with explicit [`Vault`] and [`DnsResolver`].
    ///
    /// # Errors
    ///
    /// Returns [`NgcErrorInfo`] if tenant/database identifiers or egress policy validation fails.
    pub fn with_vault_and_resolver(
        config: &VectorConfig,
        vault: Arc<dyn Vault>,
        resolver: R,
    ) -> NgcResult<Self> {
        Self::with_vault_resolver_and_redactor(config, vault, resolver, Arc::new(Redactor::new()))
    }

    /// Constructs a [`ChromaBackend`] with explicit [`Vault`], [`DnsResolver`], and shared [`Redactor`] (`SEC-041`, `ADR-034`).
    ///
    /// # Errors
    ///
    /// Returns [`NgcErrorInfo`] if tenant/database identifiers or egress policy validation fails.
    pub fn with_vault_resolver_and_redactor(
        config: &VectorConfig,
        vault: Arc<dyn Vault>,
        resolver: R,
        redactor: Arc<Redactor>,
    ) -> NgcResult<Self> {
        validate_space_segment(&config.chroma_tenant, "chroma_tenant")?;
        validate_space_segment(&config.chroma_database, "chroma_database")?;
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
            chroma_tenant: config.chroma_tenant.clone(),
            chroma_database: config.chroma_database.clone(),
            auth: config.auth.clone(),
            vault,
            transport,
        })
    }

    fn tenant_db_prefix(&self) -> String {
        format!(
            "{}/api/v2/tenants/{}/databases/{}",
            self.base_url, self.chroma_tenant, self.chroma_database
        )
    }

    fn auth_headers(&self) -> NgcResult<Vec<(String, String)>> {
        match self.auth.kind {
            BranchAuthKind::None => Ok(Vec::new()),
            BranchAuthKind::Bearer => {
                let Some(ref key) = self.auth.secret_key else {
                    return Err(NgcErrorInfo::new(
                        NgcErrorCode::Unauthenticated,
                        "missing Vault secret reference for Chroma bearer auth",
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
                        "missing Vault secret reference for Chroma token auth",
                    ));
                };
                let secret =
                    resolve_vault_secret(key, self.vault.as_ref(), self.transport.redactor())?;
                let header = self
                    .auth
                    .header_name
                    .clone()
                    .unwrap_or_else(|| "x-chroma-token".to_owned());
                Ok(vec![(header, secret.expose_secret().to_owned())])
            }
        }
    }

    fn map_chroma_error(&self, err: NgcErrorInfo) -> NgcErrorInfo {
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

    fn distance_to_score(metric: DistanceMetric, dist: f64) -> f64 {
        match metric {
            DistanceMetric::Cosine => 1.0 - dist,
            DistanceMetric::Dot => -dist,
            DistanceMetric::Euclidean => 1.0 / (1.0 + dist.max(0.0)),
        }
    }

    fn parse_collection_obj(val: &Value) -> Option<SpaceIntrospection> {
        let obj = val.as_object()?;
        let name = obj.get("name")?.as_str()?.to_owned();
        if validate_space_segment(&name, "collection").is_err() {
            return None;
        }
        let metric = val
            .pointer("/metadata/hnsw:space")
            .and_then(Value::as_str)
            .and_then(DistanceMetric::from_backend_str)
            .unwrap_or(DistanceMetric::Cosine);
        Some(SpaceIntrospection {
            name: name.clone(),
            collection: name,
            dimension: None,
            metric,
            supports_text_search: true,
            metadata_schema: std::collections::BTreeMap::new(),
        })
    }
}

impl<R: DnsResolver + 'static> VectorBackend for ChromaBackend<R> {
    fn kind(&self) -> BackendKind {
        BackendKind::Chroma
    }

    async fn health_check(&self, scope: &CallScope) -> NgcResult<()> {
        let headers = self.auth_headers()?;
        let url = format!("{}/collections", self.tenant_db_prefix());
        let _ = self
            .transport
            .send_json_expect_2xx(HttpMethod::Get, &url, &headers, None, scope)
            .await
            .map_err(|e| self.map_chroma_error(e))?;
        Ok(())
    }

    async fn list_spaces(&self, scope: &CallScope) -> NgcResult<Vec<SpaceIntrospection>> {
        let headers = self.auth_headers()?;
        let url = format!("{}/collections", self.tenant_db_prefix());
        let resp = self
            .transport
            .send_json_expect_2xx(HttpMethod::Get, &url, &headers, None, scope)
            .await
            .map_err(|e| self.map_chroma_error(e))?;
        let arr = resp.as_array().cloned().unwrap_or_default();
        let mut out = Vec::with_capacity(arr.len());
        for item in &arr {
            let parsed = Self::parse_collection_obj(item).ok_or_else(|| {
                NgcErrorInfo::new(
                    NgcErrorCode::UpstreamError,
                    "invalid Chroma collection metadata response",
                )
            })?;
            out.push(parsed);
        }
        Ok(out)
    }

    async fn introspect_space(
        &self,
        space: &str,
        scope: &CallScope,
    ) -> NgcResult<SpaceIntrospection> {
        validate_space_segment(space, "space")?;
        let headers = self.auth_headers()?;
        let url = format!("{}/collections/{space}", self.tenant_db_prefix());
        let resp = self
            .transport
            .send_json_expect_2xx(HttpMethod::Get, &url, &headers, None, scope)
            .await
            .map_err(|e| self.map_chroma_error(e))?;
        Self::parse_collection_obj(&resp).ok_or_else(|| {
            NgcErrorInfo::new(
                NgcErrorCode::UpstreamError,
                "invalid Chroma collection metadata response",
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
        if req.queries.is_empty() {
            return SearchBatchOutcome {
                result: Ok(Vec::new()),
                upstream_calls: 0,
            };
        }
        let col = req.space.effective_collection(BackendKind::Chroma, "");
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
        let url = format!("{}/collections/{col}/query", self.tenant_db_prefix());

        let any_vector = req.queries.iter().any(|q| q.include_vector);
        let max_top_k = req.queries.iter().map(|q| q.top_k).max().unwrap_or(10);
        let compiled_filters: Vec<NgcResult<ChromaCompiledFilter>> = req
            .queries
            .iter()
            .map(|q| to_chroma_filter(&q.filter))
            .collect();
        let all_same_filter = match compiled_filters.first() {
            Some(Ok(first_filter)) => compiled_filters
                .iter()
                .all(|res| matches!(res, Ok(f) if f == first_filter)),
            _ => false,
        };

        let mut include = vec!["metadatas", "documents", "distances"];
        if any_vector {
            include.push("embeddings");
        }

        if all_same_filter && let Some(Ok(first_filter)) = compiled_filters.first() {
            if first_filter.ids.as_ref().is_some_and(Vec::is_empty) {
                return SearchBatchOutcome {
                    result: Ok(vec![Ok(Vec::new()); req.queries.len()]),
                    upstream_calls: 0,
                };
            }
            let embeddings: Vec<Vec<f32>> = req.queries.iter().map(|q| q.vector.clone()).collect();
            let mut body_map = Map::new();
            body_map.insert("query_embeddings".to_owned(), json!(embeddings));
            body_map.insert("n_results".to_owned(), json!(max_top_k));
            if let Some(ref where_val) = first_filter.where_clause {
                body_map.insert("where".to_owned(), where_val.clone());
            }
            if let Some(ref ids_val) = first_filter.ids {
                let ns_ids: Vec<String> = ids_val
                    .iter()
                    .map(|id| namespace_point_id(&req.tenant_id, id))
                    .collect();
                body_map.insert("ids".to_owned(), json!(ns_ids));
            }
            body_map.insert("include".to_owned(), json!(include));
            let body = Value::Object(body_map);
            let (resp_res, calls) = self
                .transport
                .send_json_expect_2xx_counted(HttpMethod::Post, &url, &headers, Some(&body), scope)
                .await;
            let resp = match resp_res {
                Ok(r) => r,
                Err(e) => {
                    return SearchBatchOutcome {
                        result: Err(self.map_chroma_error(e)),
                        upstream_calls: calls,
                    };
                }
            };
            let results = unpack_chroma_query_results(&resp, &req.queries, req.space.metric);
            return SearchBatchOutcome {
                result: results,
                upstream_calls: calls,
            };
        }

        // Different or per-query invalid filters: isolate errors per query index (`VEC-007`, `NGC-020`).
        let mut out = Vec::with_capacity(req.queries.len());
        let mut calls = 0_u32;
        for (q, filter_res) in req.queries.iter().zip(compiled_filters) {
            let compiled = match filter_res {
                Ok(c) => c,
                Err(e) => {
                    out.push(Err(e));
                    continue;
                }
            };
            if compiled.ids.as_ref().is_some_and(Vec::is_empty) {
                out.push(Ok(Vec::new()));
                continue;
            }
            let mut inc = vec!["metadatas", "documents", "distances"];
            if q.include_vector {
                inc.push("embeddings");
            }
            let mut body_map = Map::new();
            body_map.insert("query_embeddings".to_owned(), json!([q.vector]));
            body_map.insert("n_results".to_owned(), json!(q.top_k));
            if let Some(w) = compiled.where_clause {
                body_map.insert("where".to_owned(), w);
            }
            if let Some(ids_val) = compiled.ids {
                let ns_ids: Vec<String> = ids_val
                    .iter()
                    .map(|id| namespace_point_id(&q.tenant_id, id))
                    .collect();
                body_map.insert("ids".to_owned(), json!(ns_ids));
            }
            body_map.insert("include".to_owned(), json!(inc));
            let body = Value::Object(body_map);
            let (resp_res, one_calls) = self
                .transport
                .send_json_expect_2xx_counted(HttpMethod::Post, &url, &headers, Some(&body), scope)
                .await;
            calls = calls.saturating_add(one_calls);
            match resp_res.map_err(|e| self.map_chroma_error(e)) {
                Ok(resp) => {
                    match unpack_chroma_query_results(
                        &resp,
                        std::slice::from_ref(q),
                        req.space.metric,
                    ) {
                        Ok(mut one) => out.push(one.pop().unwrap_or_else(|| Ok(Vec::new()))),
                        Err(e) => out.push(Err(e)),
                    }
                }
                Err(e) => out.push(Err(e)),
            }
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
        let col = req.space.effective_collection(BackendKind::Chroma, "");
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
        let url = format!("{}/collections/{col}/query", self.tenant_db_prefix());
        let compiled = match to_chroma_filter(&req.filter) {
            Ok(c) => c,
            Err(e) => {
                return SearchByTextOutcome {
                    result: Err(e),
                    upstream_calls: 0,
                };
            }
        };
        if compiled.ids.as_ref().is_some_and(Vec::is_empty) {
            return SearchByTextOutcome {
                result: Ok(Vec::new()),
                upstream_calls: 0,
            };
        }
        let mut include = vec!["metadatas", "documents", "distances"];
        if req.include_vector {
            include.push("embeddings");
        }
        let mut body_map = Map::new();
        body_map.insert("query_texts".to_owned(), json!([req.query_text]));
        body_map.insert("n_results".to_owned(), json!(req.top_k));
        if let Some(w) = compiled.where_clause {
            body_map.insert("where".to_owned(), w);
        }
        if let Some(ids_val) = compiled.ids {
            let ns_ids: Vec<String> = ids_val
                .iter()
                .map(|id| namespace_point_id(&req.tenant_id, id))
                .collect();
            body_map.insert("ids".to_owned(), json!(ns_ids));
        }
        body_map.insert("include".to_owned(), json!(include));
        let body = Value::Object(body_map);
        let (resp_res, calls) = self
            .transport
            .send_json_expect_2xx_counted(HttpMethod::Post, &url, &headers, Some(&body), scope)
            .await;
        let resp = match resp_res {
            Ok(r) => r,
            Err(e) => {
                return SearchByTextOutcome {
                    result: Err(self.map_chroma_error(e)),
                    upstream_calls: calls,
                };
            }
        };
        let synthetic = crate::backend::SearchQuery {
            space: req.space.clone(),
            tenant_id: req.tenant_id,
            vector: Vec::new(),
            top_k: req.top_k,
            filter: req.filter,
            min_score: req.min_score,
            include_payload: req.include_payload,
            include_vector: req.include_vector,
        };
        let res = unpack_chroma_query_results(&resp, &[synthetic], req.space.metric)
            .and_then(|mut unpacked| unpacked.pop().unwrap_or_else(|| Ok(Vec::new())));
        SearchByTextOutcome {
            result: res,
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
        let col = req.space.effective_collection(BackendKind::Chroma, "");
        if let Err(e) = validate_space_segment(&col, "collection") {
            return GetPointsOutcome {
                result: Err(e),
                upstream_calls: 0,
            };
        }
        let compiled = match to_chroma_filter(&req.filter) {
            Ok(c) => c,
            Err(e) => {
                return GetPointsOutcome {
                    result: Err(e),
                    upstream_calls: 0,
                };
            }
        };
        let effective_ids: Vec<String> = match compiled.ids {
            Some(filter_ids) => {
                let allowed: BTreeSet<&str> = filter_ids.iter().map(String::as_str).collect();
                req.ids
                    .into_iter()
                    .filter(|id| allowed.contains(id.as_str()))
                    .map(|id| namespace_point_id(&req.tenant_id, &id))
                    .collect()
            }
            None => req
                .ids
                .into_iter()
                .map(|id| namespace_point_id(&req.tenant_id, &id))
                .collect(),
        };
        if effective_ids.is_empty() {
            return GetPointsOutcome {
                result: Ok(Vec::new()),
                upstream_calls: 0,
            };
        }
        let headers = match self.auth_headers() {
            Ok(h) => h,
            Err(e) => {
                return GetPointsOutcome {
                    result: Err(e),
                    upstream_calls: 0,
                };
            }
        };
        let url = format!("{}/collections/{col}/get", self.tenant_db_prefix());
        let mut include = vec!["metadatas", "documents"];
        if req.include_vector {
            include.push("embeddings");
        }
        let mut body = Map::new();
        body.insert("ids".to_owned(), json!(effective_ids));
        body.insert("include".to_owned(), json!(include));
        if let Some(where_val) = compiled.where_clause {
            body.insert("where".to_owned(), where_val);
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
                return GetPointsOutcome {
                    result: Err(self.map_chroma_error(e)),
                    upstream_calls: calls,
                };
            }
        };

        let ids = resp
            .get("ids")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let metas = resp
            .get("metadatas")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let docs = resp
            .get("documents")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let embeds = resp
            .get("embeddings")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[]);

        let mut out = Vec::with_capacity(ids.len());
        for (i, id_val) in ids.iter().enumerate() {
            let id = strip_tenant_prefix(&req.tenant_id, &value_to_id_string(id_val));
            let payload = if req.include_payload {
                merge_chroma_payload(metas.get(i), docs.get(i))
            } else {
                None
            };
            let vector = if req.include_vector {
                parse_f32_vec(embeds.get(i))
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
        let col = req.space.effective_collection(BackendKind::Chroma, "");
        validate_space_segment(&col, "collection")?;
        let mut ids = Vec::with_capacity(req.points.len());
        let mut seen_ids = BTreeSet::new();
        let mut embeddings = Vec::with_capacity(req.points.len());
        let mut metadatas = Vec::with_capacity(req.points.len());
        let mut documents = Vec::with_capacity(req.points.len());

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
            let mut meta = match pt.payload {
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
                if let Some(existing) = meta.get("tenant_id").and_then(Value::as_str)
                    && existing != req.tenant_id
                {
                    return Err(NgcErrorInfo::new(
                        NgcErrorCode::PermissionDenied,
                        "point payload tenant_id does not match caller tenant",
                    ));
                }
                meta.insert("tenant_id".to_owned(), Value::String(req.tenant_id.clone()));
            }
            let doc = meta
                .get("document")
                .or_else(|| meta.get("text"))
                .and_then(Value::as_str)
                .map_or(Value::Null, |s| Value::String(s.to_owned()));
            ids.push(namespace_point_id(&req.tenant_id, &pt.id));
            embeddings.push(pt.vector);
            metadatas.push(Value::Object(meta));
            documents.push(doc);
        }

        let headers = self.auth_headers()?;
        let check_ownership = async || -> NgcResult<u32> {
            if req.tenant_id.is_empty() || ids.is_empty() {
                return Ok(0);
            }
            let get_url = format!("{}/collections/{col}/get", self.tenant_db_prefix());
            let get_body = json!({
                "ids": ids,
                "include": ["metadatas"],
            });
            let resp = self
                .transport
                .send_json_expect_2xx(HttpMethod::Post, &get_url, &headers, Some(&get_body), scope)
                .await
                .map_err(|e| self.map_chroma_error(e))?;
            let returned_ids = resp.get("ids").and_then(Value::as_array).ok_or_else(|| {
                NgcErrorInfo::new(
                    NgcErrorCode::UpstreamError,
                    "Chroma get response missing `ids` array during ownership check",
                )
            })?;
            if !returned_ids.is_empty() {
                let metas = resp
                    .get("metadatas")
                    .and_then(Value::as_array)
                    .ok_or_else(|| {
                        NgcErrorInfo::new(
                            NgcErrorCode::UpstreamError,
                            "Chroma get response missing `metadatas` array during ownership check",
                        )
                    })?;
                for (idx, _id_val) in returned_ids.iter().enumerate() {
                    let owner = metas
                        .get(idx)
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
            }
            Ok(1)
        };

        if dry_run {
            let _ = self.introspect_space(&col, scope).await?;
            let ownership_calls = check_ownership().await?;
            return Ok(UpsertOutcome {
                upserted: u64::try_from(ids.len()).unwrap_or(u64::MAX),
                ids,
                upstream_calls: 1_u32.saturating_add(ownership_calls),
            });
        }

        if ids.is_empty() {
            return Ok(UpsertOutcome {
                upserted: 0,
                ids,
                upstream_calls: 0,
            });
        }

        let ownership_calls = check_ownership().await?;
        let url = format!("{}/collections/{col}/upsert", self.tenant_db_prefix());
        let body = json!({
            "ids": ids,
            "embeddings": embeddings,
            "metadatas": metadatas,
            "documents": documents,
        });
        let _ = self
            .transport
            .send_json_expect_2xx(HttpMethod::Post, &url, &headers, Some(&body), scope)
            .await
            .map_err(|e| self.map_chroma_error(e))?;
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
        let col = req.space.effective_collection(BackendKind::Chroma, "");
        validate_space_segment(&col, "collection")?;
        let compiled = to_chroma_filter(&req.filter)?;
        let effective_ids: Option<Vec<String>> = match (req.ids, compiled.ids) {
            (Some(req_ids), Some(filter_ids)) => {
                let allowed: BTreeSet<&str> = filter_ids.iter().map(String::as_str).collect();
                Some(
                    req_ids
                        .into_iter()
                        .filter(|id| allowed.contains(id.as_str()))
                        .map(|id| namespace_point_id(&req.tenant_id, &id))
                        .collect(),
                )
            }
            (Some(req_ids), None) => Some(
                req_ids
                    .into_iter()
                    .map(|id| namespace_point_id(&req.tenant_id, &id))
                    .collect(),
            ),
            (None, Some(filter_ids)) => Some(
                filter_ids
                    .into_iter()
                    .map(|id| namespace_point_id(&req.tenant_id, &id))
                    .collect(),
            ),
            (None, None) => None,
        };
        if effective_ids.as_ref().is_some_and(Vec::is_empty) {
            return Ok(DeleteOutcome {
                deleted: 0,
                upstream_calls: 0,
            });
        }
        let headers = self.auth_headers()?;
        let where_val = compiled.where_clause;

        if dry_run {
            let url = format!("{}/collections/{col}/get", self.tenant_db_prefix());
            let mut body = Map::new();
            if let Some(where_val) = where_val {
                body.insert("where".to_owned(), where_val);
            }
            body.insert("include".to_owned(), json!([]));
            if let Some(ref ids) = effective_ids {
                body.insert("ids".to_owned(), json!(ids));
            }
            let resp = self
                .transport
                .send_json_expect_2xx(
                    HttpMethod::Post,
                    &url,
                    &headers,
                    Some(&Value::Object(body)),
                    scope,
                )
                .await
                .map_err(|e| self.map_chroma_error(e))?;
            let count = resp
                .get("ids")
                .and_then(Value::as_array)
                .map_or(0, Vec::len);
            return Ok(DeleteOutcome {
                deleted: u64::try_from(count).unwrap_or(u64::MAX),
                upstream_calls: 1,
            });
        }

        let url = format!("{}/collections/{col}/delete", self.tenant_db_prefix());
        let mut body = Map::new();
        if let Some(where_val) = where_val {
            body.insert("where".to_owned(), where_val);
        }
        if let Some(ref ids) = effective_ids {
            body.insert("ids".to_owned(), json!(ids));
        }
        let resp = self
            .transport
            .send_json_expect_2xx(
                HttpMethod::Post,
                &url,
                &headers,
                Some(&Value::Object(body)),
                scope,
            )
            .await
            .map_err(|e| self.map_chroma_error(e))?;
        let deleted = resp.as_array().map_or(0, Vec::len);
        Ok(DeleteOutcome {
            deleted: u64::try_from(deleted).unwrap_or(u64::MAX),
            upstream_calls: 1,
        })
    }
}

fn merge_chroma_payload(meta: Option<&Value>, doc: Option<&Value>) -> Option<Value> {
    let mut map = match meta {
        Some(Value::Object(m)) => m.clone(),
        _ => Map::new(),
    };
    if let Some(Value::String(text)) = doc
        && !map.contains_key("document")
    {
        map.insert("document".to_owned(), Value::String(text.clone()));
    }
    if map.is_empty() {
        None
    } else {
        Some(Value::Object(map))
    }
}

fn unpack_chroma_query_results(
    resp: &Value,
    queries: &[crate::backend::SearchQuery],
    metric: DistanceMetric,
) -> NgcResult<Vec<NgcResult<Vec<BackendHit>>>> {
    let ids_outer = resp.get("ids").and_then(Value::as_array).ok_or_else(|| {
        NgcErrorInfo::new(
            NgcErrorCode::UpstreamError,
            "Chroma query response missing `ids` matrix",
        )
    })?;
    if ids_outer.len() != queries.len() {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::UpstreamError,
            format!(
                "Chroma batch query returned {} results for {} queries",
                ids_outer.len(),
                queries.len()
            ),
        ));
    }
    let dists_outer = resp.get("distances").and_then(Value::as_array);
    if let Some(o) = dists_outer
        && o.len() != queries.len()
    {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::UpstreamError,
            format!(
                "Chroma batch query returned {} distance rows for {} queries",
                o.len(),
                queries.len()
            ),
        ));
    }
    let metas_outer = resp.get("metadatas").and_then(Value::as_array);
    if let Some(o) = metas_outer
        && o.len() != queries.len()
    {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::UpstreamError,
            format!(
                "Chroma batch query returned {} metadata rows for {} queries",
                o.len(),
                queries.len()
            ),
        ));
    }
    let docs_outer = resp.get("documents").and_then(Value::as_array);
    if let Some(o) = docs_outer
        && o.len() != queries.len()
    {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::UpstreamError,
            format!(
                "Chroma batch query returned {} document rows for {} queries",
                o.len(),
                queries.len()
            ),
        ));
    }
    let embeds_outer = resp.get("embeddings").and_then(Value::as_array);
    if let Some(o) = embeds_outer
        && o.len() != queries.len()
    {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::UpstreamError,
            format!(
                "Chroma batch query returned {} embedding rows for {} queries",
                o.len(),
                queries.len()
            ),
        ));
    }

    let mut out = Vec::with_capacity(queries.len());
    for (qi, q) in queries.iter().enumerate() {
        let ids_row = ids_outer
            .get(qi)
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .ok_or_else(|| {
                NgcErrorInfo::new(
                    NgcErrorCode::UpstreamError,
                    format!("Chroma query response ids[{qi}] is not an array"),
                )
            })?;
        let dists_row = match dists_outer.and_then(|o| o.get(qi)) {
            None | Some(Value::Null) => &[][..],
            Some(Value::Array(a)) => a.as_slice(),
            Some(_) => {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::UpstreamError,
                    format!("Chroma query response distances[{qi}] is not an array"),
                ));
            }
        };
        let metas_row = match metas_outer.and_then(|o| o.get(qi)) {
            None | Some(Value::Null) => &[][..],
            Some(Value::Array(a)) => a.as_slice(),
            Some(_) => {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::UpstreamError,
                    format!("Chroma query response metadatas[{qi}] is not an array"),
                ));
            }
        };
        let docs_row = match docs_outer.and_then(|o| o.get(qi)) {
            None | Some(Value::Null) => &[][..],
            Some(Value::Array(a)) => a.as_slice(),
            Some(_) => {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::UpstreamError,
                    format!("Chroma query response documents[{qi}] is not an array"),
                ));
            }
        };
        let embeds_row = match embeds_outer.and_then(|o| o.get(qi)) {
            None | Some(Value::Null) => &[][..],
            Some(Value::Array(a)) => a.as_slice(),
            Some(_) => {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::UpstreamError,
                    format!("Chroma query response embeddings[{qi}] is not an array"),
                ));
            }
        };

        let mut hits = Vec::new();
        for (ri, id_val) in ids_row.iter().enumerate() {
            let dist = match dists_row.get(ri) {
                None => 0.0,
                Some(val) => {
                    let parsed = val.as_f64().ok_or_else(|| {
                        NgcErrorInfo::new(
                            NgcErrorCode::UpstreamError,
                            "Chroma returned invalid non-numeric distance",
                        )
                    })?;
                    if !parsed.is_finite() {
                        return Err(NgcErrorInfo::new(
                            NgcErrorCode::UpstreamError,
                            "Chroma returned non-finite distance",
                        ));
                    }
                    parsed
                }
            };
            let score = ChromaBackend::<StdDnsResolver>::distance_to_score(metric, dist);
            if !score.is_finite() {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::UpstreamError,
                    "Chroma distance yielded non-finite score",
                ));
            }
            if let Some(min_score) = q.min_score
                && score < f64::from(min_score)
            {
                continue;
            }
            let payload = if q.include_payload {
                merge_chroma_payload(metas_row.get(ri), docs_row.get(ri))
            } else {
                None
            };
            let vector = if q.include_vector {
                parse_f32_vec(embeds_row.get(ri))
            } else {
                None
            };
            hits.push(BackendHit {
                id: strip_tenant_prefix(&q.tenant_id, &value_to_id_string(id_val)),
                score,
                payload,
                vector,
            });
            if hits.len() >= q.top_k as usize {
                break;
            }
        }
        out.push(Ok(hits));
    }
    Ok(out)
}
