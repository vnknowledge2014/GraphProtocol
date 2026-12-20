//! Pluggable async, cancellation-safe [`VectorBackend`] trait and driver implementations (`VEC-002`).

pub mod chroma;
pub mod pgvector;
pub mod qdrant;

use std::collections::BTreeMap;
use std::future::Future;

use gap_ngc_sdk::connector::{CallScope, NgcResult};
use serde_json::Value;

use crate::config::{BackendKind, DistanceMetric, MetadataFieldType, SpaceConfig};
use crate::filter::FilterAst;

pub use chroma::ChromaBackend;
pub use pgvector::PgVectorBackend;
pub use qdrant::QdrantBackend;

/// Deterministically namespaces a logical point ID by `tenant_id` (`INV-09`) so distinct tenants
/// cannot collide or overwrite each other's points in shared Qdrant/Chroma collections.
#[must_use]
pub(crate) fn namespace_point_id(tenant_id: &str, logical_id: &str) -> String {
    if tenant_id.is_empty() {
        return logical_id.to_owned();
    }
    let prefix = format!("{tenant_id}:");
    if logical_id.starts_with(&prefix) {
        logical_id.to_owned()
    } else {
        format!("{prefix}{logical_id}")
    }
}

/// Strips the tenant namespace prefix added by [`namespace_point_id`] when returning point IDs.
#[must_use]
pub(crate) fn strip_tenant_prefix(tenant_id: &str, wire_id: &str) -> String {
    if tenant_id.is_empty() {
        return wire_id.to_owned();
    }
    let prefix = format!("{tenant_id}:");
    wire_id.strip_prefix(&prefix).unwrap_or(wire_id).to_owned()
}

/// Single vector search request after pre-backend validation and pre-filter compilation.
#[derive(Debug, Clone)]
pub struct SearchQuery {
    /// Resolved embedding space configuration.
    pub space: SpaceConfig,
    /// Authenticated caller `tenant_id`.
    pub tenant_id: String,
    /// Validated finite `f32` query vector.
    pub vector: Vec<f32>,
    /// Bounded `topK` (`1 <= top_k <= max_page_size`).
    pub top_k: u32,
    /// Compiled pre-filter AST (unconditionally includes `tenant_id == caller`).
    pub filter: FilterAst,
    /// Optional finite minimum score threshold.
    pub min_score: Option<f32>,
    /// Whether to return `payload` JSON.
    pub include_payload: bool,
    /// Whether to return `vector` floats (defaults `false`, `VEC-012`).
    pub include_vector: bool,
}

/// Batched vector search request (`VEC-007`).
#[derive(Debug, Clone)]
pub struct BatchSearchReq {
    /// Resolved embedding space configuration.
    pub space: SpaceConfig,
    /// Authenticated caller `tenant_id`.
    pub tenant_id: String,
    /// Distinct validated queries to execute in one backend batch when supported.
    pub queries: Vec<SearchQuery>,
}

/// Upstream server-side text embedding search request (`VEC-006`).
#[derive(Debug, Clone)]
pub struct TextSearchReq {
    /// Resolved embedding space configuration.
    pub space: SpaceConfig,
    /// Authenticated caller `tenant_id`.
    pub tenant_id: String,
    /// Raw query text forwarded to upstream backend embedding inference.
    pub query_text: String,
    /// Bounded `topK`.
    pub top_k: u32,
    /// Compiled pre-filter AST (unconditionally includes `tenant_id == caller`).
    pub filter: FilterAst,
    /// Optional finite minimum score threshold.
    pub min_score: Option<f32>,
    /// Whether to return `payload` JSON.
    pub include_payload: bool,
    /// Whether to return `vector` floats.
    pub include_vector: bool,
}

/// Fetch-by-ID request (`getPoints`, `VEC-004`).
#[derive(Debug, Clone)]
pub struct GetPointsReq {
    /// Resolved embedding space configuration.
    pub space: SpaceConfig,
    /// Authenticated caller `tenant_id`.
    pub tenant_id: String,
    /// Non-empty list of point IDs to fetch.
    pub ids: Vec<String>,
    /// Compiled pre-filter AST (unconditionally includes `tenant_id == caller` and any Cedar predicate).
    pub filter: FilterAst,
    /// Whether to return `payload` JSON.
    pub include_payload: bool,
    /// Whether to return `vector` floats (defaults `false`, `VEC-012`).
    pub include_vector: bool,
}

/// Single point prepared for upsert (`upsertPoints`).
#[derive(Debug, Clone)]
pub struct UpsertPoint {
    /// Point identifier.
    pub id: String,
    /// Validated finite `f32` vector.
    pub vector: Vec<f32>,
    /// Optional JSON payload (with `tenant_id` stamped by backend).
    pub payload: Option<Value>,
}

/// Upsert mutation request (`upsertPoints`, `VEC-004`).
#[derive(Debug, Clone)]
pub struct UpsertPointsReq {
    /// Resolved embedding space configuration.
    pub space: SpaceConfig,
    /// Authenticated caller `tenant_id`.
    pub tenant_id: String,
    /// Points to upsert.
    pub points: Vec<UpsertPoint>,
}

/// Delete mutation request (`deletePoints`, `VEC-004`).
#[derive(Debug, Clone)]
pub struct DeletePointsReq {
    /// Resolved embedding space configuration.
    pub space: SpaceConfig,
    /// Authenticated caller `tenant_id`.
    pub tenant_id: String,
    /// Optional point IDs to delete.
    pub ids: Option<Vec<String>>,
    /// Compiled pre-filter AST (unconditionally includes `tenant_id == caller`).
    pub filter: FilterAst,
}

/// Normalized vector search hit returned by any [`VectorBackend`].
#[derive(Debug, Clone)]
pub struct BackendHit {
    /// Point identifier.
    pub id: String,
    /// Similarity score (higher is more similar).
    pub score: f64,
    /// Optional payload object (omitted when `include_payload == false`).
    pub payload: Option<Value>,
    /// Optional vector elements (omitted when `include_vector == false`).
    pub vector: Option<Vec<f32>>,
}

/// Normalized vector point returned by `get_points`.
#[derive(Debug, Clone)]
pub struct BackendPoint {
    /// Point identifier.
    pub id: String,
    /// Optional payload object.
    pub payload: Option<Value>,
    /// Optional vector elements (omitted when `include_vector == false`).
    pub vector: Option<Vec<f32>>,
}

/// Introspected space metadata discovered from a backend store.
#[derive(Debug, Clone)]
pub struct SpaceIntrospection {
    /// Logical space name.
    pub name: String,
    /// Physical collection or table name.
    pub collection: String,
    /// Discovered vector dimensionality if reported by backend.
    pub dimension: Option<usize>,
    /// Discovered distance metric.
    pub metric: DistanceMetric,
    /// Whether upstream text inference is supported.
    pub supports_text_search: bool,
    /// Introspected payload/metadata schema fields (`VEC-009`).
    pub metadata_schema: BTreeMap<String, MetadataFieldType>,
}

/// Outcome of `upsert_points`.
#[derive(Debug, Clone)]
pub struct UpsertOutcome {
    /// Number of points upserted (or validated in `dry_run`).
    pub upserted: u64,
    /// Identifiers of upserted points.
    pub ids: Vec<String>,
    /// Actual upstream calls issued.
    pub upstream_calls: u32,
}

/// Outcome of `delete_points`.
#[derive(Debug, Clone)]
pub struct DeleteOutcome {
    /// Number of points deleted (or matched in `dry_run`).
    pub deleted: u64,
    /// Actual upstream calls issued.
    pub upstream_calls: u32,
}

/// Outcome of `get_points` preserving the exact upstream call count on both `Ok` and `Err` (`NGC-026`, `NGC-096`).
#[derive(Debug, Clone)]
pub struct GetPointsOutcome {
    /// Retrieved points or backend error.
    pub result: NgcResult<Vec<BackendPoint>>,
    /// Actual upstream calls issued before returning `result`.
    pub upstream_calls: u32,
}

/// Outcome of `search_batch` preserving the exact upstream call count on both `Ok` and `Err` (`NGC-026`, `NGC-096`).
#[derive(Debug, Clone)]
pub struct SearchBatchOutcome {
    /// Per-query search results or batch-level backend error.
    pub result: NgcResult<Vec<NgcResult<Vec<BackendHit>>>>,
    /// Actual upstream calls issued before returning `result`.
    pub upstream_calls: u32,
}

/// Outcome of `search_by_text` preserving the exact upstream call count on both `Ok` and `Err` (`NGC-026`, `NGC-096`).
#[derive(Debug, Clone)]
pub struct SearchByTextOutcome {
    /// Search hits or backend error.
    pub result: NgcResult<Vec<BackendHit>>,
    /// Actual upstream calls issued before returning `result`.
    pub upstream_calls: u32,
}

/// Pluggable async, cancellation-safe backend driver trait (`VEC-002`).
pub trait VectorBackend: Send + Sync + 'static {
    /// Returns the backend kind (`qdrant`, `pgvector`, or `chroma`).
    fn kind(&self) -> BackendKind;

    /// Verifies upstream connectivity and credentials (`NGC-070`).
    fn health_check(&self, scope: &CallScope) -> impl Future<Output = NgcResult<()>> + Send;

    /// Lists available spaces/collections on the upstream store.
    fn list_spaces(
        &self,
        scope: &CallScope,
    ) -> impl Future<Output = NgcResult<Vec<SpaceIntrospection>>> + Send;

    /// Introspects a single space/collection on the upstream store.
    fn introspect_space(
        &self,
        space: &str,
        scope: &CallScope,
    ) -> impl Future<Output = NgcResult<SpaceIntrospection>> + Send;

    /// Executes one or more validated vector searches (batched natively where supported, `VEC-007`).
    fn search_batch(
        &self,
        req: BatchSearchReq,
        scope: &CallScope,
    ) -> impl Future<Output = NgcResult<(Vec<NgcResult<Vec<BackendHit>>>, u32)>> + Send;

    /// Executes one or more validated vector searches, preserving `upstream_calls` on both `Ok` and `Err` (`NGC-026`, `NGC-096`).
    fn search_batch_outcome(
        &self,
        req: BatchSearchReq,
        scope: &CallScope,
    ) -> impl Future<Output = SearchBatchOutcome> + Send {
        async move {
            match self.search_batch(req, scope).await {
                Ok((results, calls)) => SearchBatchOutcome {
                    result: Ok(results),
                    upstream_calls: calls,
                },
                Err(err) => SearchBatchOutcome {
                    result: Err(err),
                    upstream_calls: 0,
                },
            }
        }
    }

    /// Executes an upstream text-embedding search (`searchByText`, `VEC-006`).
    fn search_by_text(
        &self,
        req: TextSearchReq,
        scope: &CallScope,
    ) -> impl Future<Output = NgcResult<Vec<BackendHit>>> + Send;

    /// Executes an upstream text-embedding search, preserving `upstream_calls` on both `Ok` and `Err` (`NGC-026`, `NGC-096`).
    fn search_by_text_outcome(
        &self,
        req: TextSearchReq,
        scope: &CallScope,
    ) -> impl Future<Output = SearchByTextOutcome> + Send {
        async move {
            match self.search_by_text(req, scope).await {
                Ok(hits) => SearchByTextOutcome {
                    result: Ok(hits),
                    upstream_calls: 1,
                },
                Err(err) => SearchByTextOutcome {
                    result: Err(err),
                    upstream_calls: 0,
                },
            }
        }
    }

    /// Fetches points by ID within `tenant_id` (`getPoints`, `VEC-004`).
    fn get_points(
        &self,
        req: GetPointsReq,
        scope: &CallScope,
    ) -> impl Future<Output = NgcResult<(Vec<BackendPoint>, u32)>> + Send;

    /// Fetches points by ID within `tenant_id`, preserving `upstream_calls` on both `Ok` and `Err` (`NGC-026`, `NGC-096`).
    fn get_points_outcome(
        &self,
        req: GetPointsReq,
        scope: &CallScope,
    ) -> impl Future<Output = GetPointsOutcome> + Send {
        async move {
            match self.get_points(req, scope).await {
                Ok((points, calls)) => GetPointsOutcome {
                    result: Ok(points),
                    upstream_calls: calls,
                },
                Err(err) => GetPointsOutcome {
                    result: Err(err),
                    upstream_calls: 0,
                },
            }
        }
    }

    /// Upserts points (or validates without mutating when `dry_run == true`, `VEC-004`).
    fn upsert_points(
        &self,
        req: UpsertPointsReq,
        dry_run: bool,
        scope: &CallScope,
    ) -> impl Future<Output = NgcResult<UpsertOutcome>> + Send;

    /// Deletes points matching `ids` and `filter` (or counts without mutating when `dry_run == true`, `VEC-004`).
    fn delete_points(
        &self,
        req: DeletePointsReq,
        dry_run: bool,
        scope: &CallScope,
    ) -> impl Future<Output = NgcResult<DeleteOutcome>> + Send;
}

pub(crate) fn value_to_id_string(val: &Value) -> String {
    match val {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        other => other.to_string(),
    }
}

pub(crate) fn parse_f32_vec(val: Option<&Value>) -> Option<Vec<f32>> {
    let arr = val?.as_array()?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let f = item.as_f64()?;
        #[allow(clippy::cast_possible_truncation)]
        let v = f as f32;
        if !v.is_finite() {
            return None;
        }
        out.push(v);
    }
    Some(out)
}

pub(crate) fn looks_like_prefilter_unsupported(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    lower.contains("pre-filter unsupported")
        || lower.contains("prefilter unsupported")
        || lower.contains("filter unsupported")
        || lower.contains("filters are not supported")
        || lower.contains("reject_filters")
}
