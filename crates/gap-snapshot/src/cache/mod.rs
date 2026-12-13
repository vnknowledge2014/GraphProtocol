//! Atomic, BLAKE3-verified disk persistence for compiled snapshot metadata and precomputed index
//! catalogs (`OPS-054`, `ADR-024`, `ADR-045`, `ADR-048`, `INV-09`).
//!
//! Control-plane callers MAY persist [`CachedSnapshotMetadata`] keyed strictly by
//! `(tenant_id, format_version, branch_set_hash, embedding_model_id)` under `0700` symlink-free
//! directories and `0600` regular files via atomic `temp + sync_all + rename`. On load, missing
//! entries, symlinked paths, insecure permissions, corrupt payloads, BLAKE3 mismatches, signature
//! verification failures, `format_version` mismatches, or `embedding_model_id` mismatches fail
//! closed with a typed [`SnapshotCacheMiss`] / [`SnapshotCacheError`] so control-plane assembly
//! falls back cleanly to live composition without corrupting runtime state.

mod codec;
#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use gap_core::clock::Timestamp;
use gap_core::config::Profile;
use gap_core::ids::{BranchId, BranchUid, GroupId, OperationId, TenantId};
use gap_core::snapshot::{
    BranchDescriptor, BranchLimits, BranchStatus, BuildProvenance, CalibrationTable, Capabilities,
    CostHint, Endpoint, Example, OpKind, OperationDescriptor, Protocol, SNAPSHOT_FORMAT_VERSION,
    SideEffect, Snapshot, TrustTier,
};
use gap_core::traits::ElementKind;
use serde_json::{Map as JsonMap, Value as JsonValue};
use thiserror::Error;

use crate::canonical::{CanonicalError, canonical_json};
use crate::index::{
    BoundedElementIndex, MAX_META_SUMMARY_BYTES, MAX_META_SUMMARY_TOKENS, PeerOriginMetadata,
    truncate_meta_summary,
};

pub use codec::{SNAPSHOT_CACHE_DOMAIN_SEPARATOR, SNAPSHOT_CACHE_ENVELOPE_VERSION};
use codec::{
    decode_and_verify_envelope, element_summary_to_json, encode_envelope, encode_lower_hex,
};

/// Default maximum serialized cache entry size read or written on disk (`64 MiB`, `OPS-054`).
pub const DEFAULT_MAX_CACHE_ENTRY_BYTES: usize = 64 * 1024 * 1024;

const CACHE_ENTRY_SUFFIX: &str = ".snapcache.json";

static TEMP_FILE_SEQ: AtomicU64 = AtomicU64::new(1);

/// Canonical tenant-, format-, branch-set-, and model-scoped lookup key for [`SnapshotCache`]
/// (`OPS-054`, `INV-09`, `ADR-024`, `ADR-045`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SnapshotCacheKey {
    /// Owning tenant identifier (`INV-09`).
    pub tenant_id: TenantId,
    /// Snapshot metadata/layout format version (`ADR-024`, [`SNAPSHOT_FORMAT_VERSION`]).
    pub format_version: u32,
    /// `blake3-256` digest of the active branch set (`Snapshot::branch_set_hash`).
    pub branch_set_hash: [u8; 32],
    /// Pinned dense embedding model identifier (`<model_id>@<effective_dim>`), or `None` for
    /// BM25-only indexes (`ADR-045`, `RTE-002`).
    pub embedding_model_id: Option<String>,
}

impl SnapshotCacheKey {
    /// Constructs a [`SnapshotCacheKey`] explicitly from its four isolation dimensions (`OPS-054`,
    /// `INV-09`).
    #[must_use]
    pub const fn new(
        tenant_id: TenantId,
        format_version: u32,
        branch_set_hash: [u8; 32],
        embedding_model_id: Option<String>,
    ) -> Self {
        Self {
            tenant_id,
            format_version,
            branch_set_hash,
            embedding_model_id,
        }
    }

    /// Derives a [`SnapshotCacheKey`] directly from a compiled [`Snapshot`] (`OPS-054`, `INV-09`).
    #[must_use]
    pub fn from_snapshot(snapshot: &Snapshot) -> Self {
        Self {
            tenant_id: snapshot.tenant_id.clone(),
            format_version: snapshot.format_version,
            branch_set_hash: snapshot.branch_set_hash,
            embedding_model_id: snapshot.index.embedding_model_id().map(str::to_owned),
        }
    }

    /// Computes a collision-free, domain-separated `blake3-256` digest over all four key fields.
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"gap.snapshot.cache.key.v1\0");

        let tenant_bytes = self.tenant_id.as_str().as_bytes();
        hasher.update(&(tenant_bytes.len() as u64).to_le_bytes());
        hasher.update(tenant_bytes);

        hasher.update(&self.format_version.to_le_bytes());
        hasher.update(&self.branch_set_hash);

        match &self.embedding_model_id {
            Some(model_id) => {
                hasher.update(&[1_u8]);
                let model_bytes = model_id.as_bytes();
                hasher.update(&(model_bytes.len() as u64).to_le_bytes());
                hasher.update(model_bytes);
            }
            None => {
                hasher.update(&[0_u8]);
            }
        }
        *hasher.finalize().as_bytes()
    }

    /// Returns the 64-character lowercase hexadecimal representation of [`Self::digest`].
    #[must_use]
    pub fn digest_hex(&self) -> String {
        encode_lower_hex(&self.digest())
    }
}

/// Compact serializable summary of a compiled [`Snapshot`] (`OPS-054`, `ADR-024`, `ADR-045`).
#[derive(Debug, Clone, PartialEq)]
pub struct SnapshotSummary {
    /// Owning tenant (`INV-09`).
    pub tenant_id: TenantId,
    /// Snapshot generation captured into cache.
    pub generation: u64,
    /// Snapshot format version (`ADR-024`, [`SNAPSHOT_FORMAT_VERSION`]).
    pub format_version: u32,
    /// `blake3-256` digest of the active branch set.
    pub branch_set_hash: [u8; 32],
    /// Pinned embedding model identifier (`<model_id>@<effective_dim>`), or `None` for BM25-only.
    pub embedding_model_id: Option<String>,
    /// Monotonic/digest Cedar policy version (`TM-22`).
    pub policy_version: u64,
    /// Number of registered branches.
    pub branch_count: usize,
    /// Total number of operations across all branches.
    pub operation_count: usize,
    /// Number of capability groups.
    pub group_count: usize,
    /// Number of owned `(Type, field)` coordinates.
    pub owned_field_count: usize,
    /// Number of active cross-branch join edges.
    pub active_join_count: usize,
    /// Number of indexed discovery elements.
    pub indexed_element_count: usize,
    /// `blake3-256` digest of the composed supergraph schema SDL.
    pub schema_digest: [u8; 32],
    /// `blake3-256` digest of the sorted field ownership table.
    pub ownership_digest: [u8; 32],
    /// `blake3-256` digest of the active join graph.
    pub joins_digest: [u8; 32],
    /// UTC build timestamp.
    pub built_at: Timestamp,
    /// Build provenance metadata.
    pub built_by: BuildProvenance,
    /// Optional conformal calibration parameters (`ADR-008`).
    pub calibration: Option<CalibrationTable>,
}

/// Serializable operation descriptor metadata and `desc_hash` stored in [`CachedSnapshotMetadata`]
/// (`OPS-054`, `INV-08`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedOperationDescriptor {
    /// Qualified `<branch>.<name>` identifier.
    pub id: OperationId,
    /// Interchangeable capability group (`ADR-006`).
    pub group: GroupId,
    /// Operation category.
    pub kind: OpKind,
    /// Verified side-effect classification (`ADR-015`).
    pub side_effect: SideEffect,
    /// Whether repeated execution with identical inputs is idempotent (`NGC-030`).
    pub idempotent: bool,
    /// Static cost parameters (`GQL-041`).
    pub cost: CostHint,
    /// `blake3-256` digest over canonical JCS operation metadata (`NGC-011`, `INV-08`).
    pub desc_hash: [u8; 32],
    /// Rendered GraphQL SDL signature.
    pub sdl: String,
    /// Sanitized intent examples (`NGC-016`).
    pub examples: Vec<Example>,
}

impl CachedOperationDescriptor {
    /// Captures a serializable [`CachedOperationDescriptor`] from an [`OperationDescriptor`].
    #[must_use]
    pub fn from_operation(op: &OperationDescriptor) -> Self {
        Self {
            id: op.id.clone(),
            group: op.group.clone(),
            kind: op.kind,
            side_effect: op.side_effect,
            idempotent: op.idempotent,
            cost: op.cost,
            desc_hash: op.desc_hash,
            sdl: op.sdl.as_ref().to_owned(),
            examples: op.examples.clone(),
        }
    }

    /// Reconstructs an immutable [`OperationDescriptor`] from this cached record.
    #[must_use]
    pub fn to_operation_descriptor(&self) -> OperationDescriptor {
        OperationDescriptor {
            id: self.id.clone(),
            group: self.group.clone(),
            kind: self.kind,
            side_effect: self.side_effect,
            idempotent: self.idempotent,
            cost: self.cost,
            desc_hash: self.desc_hash,
            sdl: Arc::from(self.sdl.as_str()),
            examples: self.examples.clone(),
        }
    }
}

impl From<&OperationDescriptor> for CachedOperationDescriptor {
    fn from(op: &OperationDescriptor) -> Self {
        Self::from_operation(op)
    }
}

/// Serializable branch descriptor metadata stored in [`CachedSnapshotMetadata`] (`OPS-054`, `INV-08`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedBranchDescriptor {
    /// Stable UUIDv7 across generations.
    pub uid: BranchUid,
    /// Human-readable branch slug.
    pub id: BranchId,
    /// Upstream protocol.
    pub protocol: Protocol,
    /// Trust tier (`T0`/`T1`/`T2`).
    pub trust: TrustTier,
    /// Sanitized connector endpoint (`INV-15`).
    pub endpoint: Endpoint,
    /// `blake3-256` digest of upstream raw specification.
    pub spec_hash: [u8; 32],
    /// Approved `blake3-256` digest over all operation `desc_hash` values (`INV-08`).
    pub pinned_desc_hash: [u8; 32],
    /// Connector capability flags.
    pub capabilities: Capabilities,
    /// Batch, concurrency, timeout, and size limits.
    pub limits: BranchLimits,
    /// Short progressive-disclosure synopsis.
    pub synopsis: String,
    /// Operations exposed by this branch (deterministically sorted by `id`).
    pub operations: Vec<CachedOperationDescriptor>,
    /// Administrative/drift lifecycle state.
    pub status: BranchStatus,
    /// Advertised connector node categories.
    pub node_categories: Vec<String>,
    /// Advertised connector edge predicates.
    pub edge_predicates: Vec<String>,
    /// Whether the peer branch supports `gap.peer.subgraph_query`.
    pub subgraph_query: bool,
}

impl CachedBranchDescriptor {
    /// Captures a serializable [`CachedBranchDescriptor`] from a [`BranchDescriptor`].
    #[must_use]
    pub fn from_branch(branch: &BranchDescriptor) -> Self {
        let mut operations: Vec<CachedOperationDescriptor> = branch
            .operations
            .iter()
            .map(|op| CachedOperationDescriptor::from_operation(op.as_ref()))
            .collect();
        operations.sort_by(|a, b| a.id.cmp(&b.id));

        Self {
            uid: branch.uid,
            id: branch.id.clone(),
            protocol: branch.protocol,
            trust: branch.trust,
            endpoint: branch.endpoint.clone(),
            spec_hash: branch.spec_hash,
            pinned_desc_hash: branch.pinned_desc_hash,
            capabilities: branch.capabilities.clone(),
            limits: branch.limits,
            synopsis: branch.synopsis.clone(),
            operations,
            status: branch.status,
            node_categories: branch.node_categories.clone(),
            edge_predicates: branch.edge_predicates.clone(),
            subgraph_query: branch.subgraph_query,
        }
    }

    /// Reconstructs an immutable [`BranchDescriptor`] from this cached record.
    #[must_use]
    pub fn to_branch_descriptor(&self) -> BranchDescriptor {
        BranchDescriptor {
            uid: self.uid,
            id: self.id.clone(),
            protocol: self.protocol,
            trust: self.trust,
            endpoint: self.endpoint.clone(),
            spec_hash: self.spec_hash,
            pinned_desc_hash: self.pinned_desc_hash,
            capabilities: self.capabilities.clone(),
            limits: self.limits,
            synopsis: self.synopsis.clone(),
            operations: self
                .operations
                .iter()
                .map(|op| Arc::new(op.to_operation_descriptor()))
                .collect(),
            status: self.status,
            node_categories: self.node_categories.clone(),
            edge_predicates: self.edge_predicates.clone(),
            subgraph_query: self.subgraph_query,
        }
    }
}

impl From<&BranchDescriptor> for CachedBranchDescriptor {
    fn from(branch: &BranchDescriptor) -> Self {
        Self::from_branch(branch)
    }
}

/// Serializable federated peer origin metadata preserved inside [`CachedIndexElementSummary`]
/// (`FED-003`, `OPS-054`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedPeerOrigin {
    /// Origin peer `node_id`.
    pub node_id: String,
    /// Origin peer branch slug.
    pub branch_id: String,
    /// Peer-advertised `spec_hash`.
    pub spec_hash: String,
    /// GAP-computed BLAKE3 `desc_hash`.
    pub desc_hash: String,
    /// Remote operation name on the peer.
    pub remote_operation: String,
    /// Optional vector embedding owner (`"upstream_backend"`, `VEC-006`).
    pub embedding_owner: Option<String>,
}

impl From<&PeerOriginMetadata> for CachedPeerOrigin {
    fn from(origin: &PeerOriginMetadata) -> Self {
        Self {
            node_id: origin.node_id.clone(),
            branch_id: origin.branch_id.clone(),
            spec_hash: origin.spec_hash.clone(),
            desc_hash: origin.desc_hash.clone(),
            remote_operation: origin.remote_operation.clone(),
            embedding_owner: origin.embedding_owner.clone(),
        }
    }
}

impl CachedPeerOrigin {
    /// Converts back into [`PeerOriginMetadata`].
    #[must_use]
    pub fn to_peer_origin_metadata(&self) -> PeerOriginMetadata {
        PeerOriginMetadata {
            node_id: self.node_id.clone(),
            branch_id: self.branch_id.clone(),
            spec_hash: self.spec_hash.clone(),
            desc_hash: self.desc_hash.clone(),
            remote_operation: self.remote_operation.clone(),
            embedding_owner: self.embedding_owner.clone(),
        }
    }
}

/// Serializable summary of an indexed discovery element (`OPS-054`, `FED-004`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedIndexElementSummary {
    /// Canonical element identifier (e.g. `"op:<branch>.<op>"`).
    pub element_id: String,
    /// Owning tenant (`INV-09`).
    pub tenant_id: TenantId,
    /// Indexed element kind.
    pub kind: ElementKind,
    /// Owning branch UID.
    pub branch_uid: BranchUid,
    /// Associated operation ID, if `kind == ElementKind::Operation`.
    pub operation_id: Option<OperationId>,
    /// Root GraphQL type (`"Query"`, `"Mutation"`, `"Subscription"`, `"Task"`).
    pub root_type: String,
    /// Operation/field name used in visibility checks.
    pub field_name: String,
    /// Trust tier of the originating branch.
    pub trust: TrustTier,
    /// Truncated progressive-disclosure synopsis (`<= 24` tokens, `<= 90` bytes).
    pub summary: String,
    /// Optional federated peer origin metadata.
    pub peer_origin: Option<CachedPeerOrigin>,
}

/// Precompiled discovery index catalog digest and element summaries (`OPS-054`, `ADR-045`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedIndexCatalog {
    /// Pinned embedding model identifier (`<model_id>@<effective_dim>`), or `None` for BM25-only.
    pub embedding_model_id: Option<String>,
    /// Total indexed element count.
    pub element_count: usize,
    /// Number of elements carrying precomputed dense vectors.
    pub dense_vector_count: usize,
    /// Canonical `blake3-256` digest over the catalog fields and sorted `elements`.
    pub catalog_digest: [u8; 32],
    /// Deterministically sorted indexed element summaries.
    pub elements: Vec<CachedIndexElementSummary>,
}

impl CachedIndexCatalog {
    /// Builds a [`CachedIndexCatalog`] from its components and computes [`Self::catalog_digest`].
    ///
    /// # Errors
    ///
    /// Returns [`SnapshotCacheError`] if canonical JSON serialization fails.
    pub fn build(
        embedding_model_id: Option<String>,
        element_count: usize,
        dense_vector_count: usize,
        mut elements: Vec<CachedIndexElementSummary>,
    ) -> Result<Self, SnapshotCacheError> {
        elements.sort_by(|a, b| {
            a.tenant_id
                .as_str()
                .cmp(b.tenant_id.as_str())
                .then_with(|| a.element_id.cmp(&b.element_id))
        });
        let catalog_digest = compute_catalog_digest_inner(
            embedding_model_id.as_deref(),
            element_count,
            dense_vector_count,
            &elements,
        )?;
        Ok(Self {
            embedding_model_id,
            element_count,
            dense_vector_count,
            catalog_digest,
            elements,
        })
    }

    /// Recomputes the canonical `blake3-256` catalog digest over this catalog's contents.
    ///
    /// # Errors
    ///
    /// Returns [`SnapshotCacheError`] if canonical JSON serialization fails.
    pub fn recompute_digest(&self) -> Result<[u8; 32], SnapshotCacheError> {
        compute_catalog_digest_inner(
            self.embedding_model_id.as_deref(),
            self.element_count,
            self.dense_vector_count,
            &self.elements,
        )
    }
}

fn compute_catalog_digest_inner(
    embedding_model_id: Option<&str>,
    element_count: usize,
    dense_vector_count: usize,
    elements: &[CachedIndexElementSummary],
) -> Result<[u8; 32], SnapshotCacheError> {
    let mut elem_vals = Vec::with_capacity(elements.len());
    for elem in elements {
        elem_vals.push(element_summary_to_json(elem)?);
    }

    let mut doc = JsonMap::new();
    doc.insert(
        "domain".to_owned(),
        JsonValue::String("gap.snapshot.cache.catalog.v1".to_owned()),
    );
    doc.insert(
        "embedding_model_id".to_owned(),
        match embedding_model_id {
            Some(model_id) => JsonValue::String(model_id.to_owned()),
            None => JsonValue::Null,
        },
    );
    doc.insert(
        "element_count".to_owned(),
        JsonValue::Number((element_count as u64).into()),
    );
    doc.insert(
        "dense_vector_count".to_owned(),
        JsonValue::Number((dense_vector_count as u64).into()),
    );
    doc.insert("elements".to_owned(), JsonValue::Array(elem_vals));

    let canonical = canonical_json(&JsonValue::Object(doc))?;
    Ok(*blake3::hash(canonical.as_bytes()).as_bytes())
}

/// Complete precompiled serializable snapshot metadata and index catalog stored in [`SnapshotCache`]
/// (`OPS-054`, `INV-09`).
#[derive(Debug, Clone, PartialEq)]
pub struct CachedSnapshotMetadata {
    /// High-level compiled snapshot summary and provenance.
    pub summary: SnapshotSummary,
    /// Compiled immutable branch descriptors (including `pinned_desc_hash` and per-op `desc_hash`es).
    pub branches: Vec<CachedBranchDescriptor>,
    /// Precompiled discovery index catalog digest and element summaries.
    pub index_catalog: CachedIndexCatalog,
}

impl CachedSnapshotMetadata {
    /// Extracts serializable [`CachedSnapshotMetadata`] from an immutable [`Snapshot`].
    ///
    /// When `snapshot.index.element_count() > 0`, element summaries are deterministically derived
    /// from `snapshot.branches` using the canonical `BoundedElementIndex` summary rules. To retain
    /// full [`PeerOriginMetadata`] and `dense_vector_count`, prefer
    /// [`Self::from_snapshot_with_index`].
    #[must_use]
    pub fn from_snapshot(snapshot: &Snapshot) -> Self {
        let branches = collect_sorted_branches(snapshot);
        let operation_count: usize = branches.iter().map(|b| b.operations.len()).sum();
        let indexed_element_count = snapshot.index.element_count();
        let embedding_model_id = snapshot.index.embedding_model_id().map(str::to_owned);

        let elements = if indexed_element_count == 0 {
            Vec::new()
        } else {
            let mut derived =
                derive_element_summaries_from_branches(&snapshot.tenant_id, &branches, None);
            derived.truncate(indexed_element_count);
            derived
        };

        let index_catalog = build_catalog_best_effort(
            embedding_model_id.clone(),
            indexed_element_count,
            0,
            elements,
        );

        let summary = build_summary_from_snapshot(
            snapshot,
            branches.len(),
            operation_count,
            embedding_model_id,
            indexed_element_count,
        );

        Self {
            summary,
            branches,
            index_catalog,
        }
    }

    /// Extracts serializable [`CachedSnapshotMetadata`] from an immutable [`Snapshot`] paired with
    /// its [`BoundedElementIndex`], preserving exact element summaries, `dense_vector_count`, and
    /// federated [`PeerOriginMetadata`] (`OPS-054`, `ADR-045`, `FED-003`).
    #[must_use]
    pub fn from_snapshot_with_index(snapshot: &Snapshot, index: &BoundedElementIndex) -> Self {
        let branches = collect_sorted_branches(snapshot);
        let operation_count: usize = branches.iter().map(|b| b.operations.len()).sum();
        let indexed_element_count = index.elements().len();
        let embedding_model_id = index
            .config()
            .index_config
            .embedding_model_id
            .clone()
            .or_else(|| snapshot.index.embedding_model_id().map(str::to_owned));

        let mut summary_by_op: BTreeMap<OperationId, String> = BTreeMap::new();
        for branch in &branches {
            let branch_syn = truncate_meta_summary(
                &branch.synopsis,
                index
                    .config()
                    .max_synopsis_tokens
                    .min(MAX_META_SUMMARY_TOKENS),
                index
                    .config()
                    .max_synopsis_bytes
                    .min(MAX_META_SUMMARY_BYTES),
            );
            for op in &branch.operations {
                let raw = if branch_syn.is_empty() {
                    op.sdl.as_str()
                } else {
                    branch_syn.as_str()
                };
                let summary_text = truncate_meta_summary(
                    raw,
                    index.config().max_synopsis_tokens,
                    index.config().max_synopsis_bytes,
                );
                summary_by_op.insert(op.id.clone(), summary_text);
            }
        }

        let mut elements = Vec::with_capacity(index.elements().len());
        for meta in index.elements() {
            let summary_text = meta
                .operation_id
                .as_ref()
                .and_then(|op_id| summary_by_op.get(op_id))
                .cloned()
                .unwrap_or_else(|| meta.field_name.clone());
            elements.push(CachedIndexElementSummary {
                element_id: meta.element_id.clone(),
                tenant_id: meta.tenant.clone(),
                kind: meta.kind,
                branch_uid: meta.branch_uid,
                operation_id: meta.operation_id.clone(),
                root_type: meta.root_type.to_owned(),
                field_name: meta.field_name.clone(),
                trust: meta.trust,
                summary: summary_text,
                peer_origin: meta.peer_origin.as_ref().map(CachedPeerOrigin::from),
            });
        }

        let index_catalog = build_catalog_best_effort(
            embedding_model_id.clone(),
            indexed_element_count,
            index.dense_vector_count(),
            elements,
        );

        let summary = build_summary_from_snapshot(
            snapshot,
            branches.len(),
            operation_count,
            embedding_model_id,
            indexed_element_count,
        );

        Self {
            summary,
            branches,
            index_catalog,
        }
    }

    /// Returns the canonical [`SnapshotCacheKey`] identifying this metadata entry (`OPS-054`, `INV-09`).
    #[must_use]
    pub fn cache_key(&self) -> SnapshotCacheKey {
        SnapshotCacheKey {
            tenant_id: self.summary.tenant_id.clone(),
            format_version: self.summary.format_version,
            branch_set_hash: self.summary.branch_set_hash,
            embedding_model_id: self.summary.embedding_model_id.clone(),
        }
    }

    /// Validates internal structural, tenant, model-pin, and digest consistency.
    ///
    /// # Errors
    ///
    /// Returns [`SnapshotCacheError`] if any field is internally inconsistent or contains non-finite
    /// floating-point calibration parameters.
    pub fn validate(&self) -> Result<(), SnapshotCacheError> {
        if let Some(cal) = &self.summary.calibration
            && (!cal.temperature.is_finite()
                || !cal.abstention_threshold.is_finite()
                || cal.quantile_scores.iter().any(|q| !q.is_finite()))
        {
            return Err(SnapshotCacheError::Canonical(
                CanonicalError::NonFiniteNumber,
            ));
        }
        self.validate_for_miss().map_err(SnapshotCacheError::Miss)
    }

    pub(crate) fn validate_for_miss(&self) -> Result<(), SnapshotCacheMiss> {
        if self.summary.format_version == 0 {
            return Err(SnapshotCacheMiss::FormatVersionMismatch {
                expected: SNAPSHOT_FORMAT_VERSION,
                found: 0,
            });
        }
        if self.summary.embedding_model_id != self.index_catalog.embedding_model_id {
            return Err(SnapshotCacheMiss::EmbeddingModelMismatch {
                expected: self.summary.embedding_model_id.clone(),
                found: self.index_catalog.embedding_model_id.clone(),
            });
        }
        if self.summary.branch_count != self.branches.len() {
            return Err(SnapshotCacheMiss::InconsistentMetadata {
                reason: format!(
                    "summary.branch_count ({}) does not match branches.len() ({})",
                    self.summary.branch_count,
                    self.branches.len()
                ),
            });
        }
        let actual_op_count: usize = self.branches.iter().map(|b| b.operations.len()).sum();
        if self.summary.operation_count != actual_op_count {
            return Err(SnapshotCacheMiss::InconsistentMetadata {
                reason: format!(
                    "summary.operation_count ({}) does not match total branch operations ({actual_op_count})",
                    self.summary.operation_count
                ),
            });
        }
        if self.summary.indexed_element_count != self.index_catalog.element_count {
            return Err(SnapshotCacheMiss::InconsistentMetadata {
                reason: format!(
                    "summary.indexed_element_count ({}) does not match index_catalog.element_count ({})",
                    self.summary.indexed_element_count, self.index_catalog.element_count
                ),
            });
        }
        for elem in &self.index_catalog.elements {
            if elem.tenant_id != self.summary.tenant_id {
                return Err(SnapshotCacheMiss::InconsistentMetadata {
                    reason: format!(
                        "element `{}` tenant `{}` violates tenant isolation for `{}`",
                        elem.element_id, elem.tenant_id, self.summary.tenant_id
                    ),
                });
            }
        }
        let recomputed = self.index_catalog.recompute_digest().map_err(|err| {
            SnapshotCacheMiss::InconsistentMetadata {
                reason: format!("failed to recompute catalog_digest: {err}"),
            }
        })?;
        if blake3::Hash::from_bytes(recomputed)
            != blake3::Hash::from_bytes(self.index_catalog.catalog_digest)
        {
            return Err(SnapshotCacheMiss::InconsistentMetadata {
                reason: "index_catalog.catalog_digest mismatch".to_owned(),
            });
        }
        Ok(())
    }
}

fn collect_sorted_branches(snapshot: &Snapshot) -> Vec<CachedBranchDescriptor> {
    let mut branches: Vec<CachedBranchDescriptor> = snapshot
        .branches
        .values()
        .map(|b| CachedBranchDescriptor::from_branch(b.as_ref()))
        .collect();
    branches.sort_by(|a, b| a.id.cmp(&b.id).then_with(|| a.uid.cmp(&b.uid)));
    branches
}

fn derive_element_summaries_from_branches(
    tenant_id: &TenantId,
    branches: &[CachedBranchDescriptor],
    peer_origins: Option<&BTreeMap<OperationId, PeerOriginMetadata>>,
) -> Vec<CachedIndexElementSummary> {
    let mut out = Vec::new();
    for branch in branches {
        let branch_syn = truncate_meta_summary(
            &branch.synopsis,
            MAX_META_SUMMARY_TOKENS,
            MAX_META_SUMMARY_BYTES,
        );
        for op in &branch.operations {
            let root_type = match op.kind {
                OpKind::Query => "Query",
                OpKind::Mutation => "Mutation",
                OpKind::Subscription => "Subscription",
                OpKind::Task => "Task",
            };
            let raw_summary = if branch_syn.is_empty() {
                op.sdl.as_str()
            } else {
                branch_syn.as_str()
            };
            let summary =
                truncate_meta_summary(raw_summary, MAX_META_SUMMARY_TOKENS, MAX_META_SUMMARY_BYTES);
            out.push(CachedIndexElementSummary {
                element_id: format!("op:{}", op.id.as_str()),
                tenant_id: tenant_id.clone(),
                kind: ElementKind::Operation,
                branch_uid: branch.uid,
                operation_id: Some(op.id.clone()),
                root_type: root_type.to_owned(),
                field_name: op.id.name().to_owned(),
                trust: branch.trust,
                summary,
                peer_origin: peer_origins
                    .and_then(|map| map.get(&op.id))
                    .map(CachedPeerOrigin::from),
            });
        }
    }
    out.sort_by(|a, b| {
        a.tenant_id
            .as_str()
            .cmp(b.tenant_id.as_str())
            .then_with(|| a.element_id.cmp(&b.element_id))
    });
    out
}

fn build_catalog_best_effort(
    embedding_model_id: Option<String>,
    element_count: usize,
    dense_vector_count: usize,
    elements: Vec<CachedIndexElementSummary>,
) -> CachedIndexCatalog {
    match CachedIndexCatalog::build(
        embedding_model_id.clone(),
        element_count,
        dense_vector_count,
        elements.clone(),
    ) {
        Ok(catalog) => catalog,
        Err(_) => {
            let mut hasher = blake3::Hasher::new();
            hasher.update(b"gap.snapshot.cache.catalog.fallback.v1\0");
            hasher.update(&(element_count as u64).to_le_bytes());
            CachedIndexCatalog {
                embedding_model_id,
                element_count,
                dense_vector_count,
                catalog_digest: *hasher.finalize().as_bytes(),
                elements,
            }
        }
    }
}

fn build_summary_from_snapshot(
    snapshot: &Snapshot,
    branch_count: usize,
    operation_count: usize,
    embedding_model_id: Option<String>,
    indexed_element_count: usize,
) -> SnapshotSummary {
    let schema_digest = *blake3::hash(snapshot.schema.to_string().as_bytes()).as_bytes();
    let ownership_digest = hash_ownership(snapshot);
    let joins_digest = hash_joins(snapshot);

    SnapshotSummary {
        tenant_id: snapshot.tenant_id.clone(),
        generation: snapshot.generation,
        format_version: snapshot.format_version,
        branch_set_hash: snapshot.branch_set_hash,
        embedding_model_id,
        policy_version: snapshot.policy_version,
        branch_count,
        operation_count,
        group_count: snapshot.groups.len(),
        owned_field_count: snapshot.ownership.len(),
        active_join_count: snapshot.joins.active_edge_count(),
        indexed_element_count,
        schema_digest,
        ownership_digest,
        joins_digest,
        built_at: snapshot.built_at,
        built_by: snapshot.built_by.clone(),
        calibration: snapshot
            .calibration
            .as_ref()
            .map(|cal| cal.as_ref().clone()),
    }
}

fn hash_ownership(snapshot: &Snapshot) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"gap.snapshot.cache.ownership.v1\0");
    hasher.update(&(snapshot.ownership.len() as u64).to_le_bytes());
    for (coord, branch_uid) in snapshot.ownership.iter() {
        let t = coord.type_name.as_bytes();
        let f = coord.field.as_bytes();
        hasher.update(&(t.len() as u64).to_le_bytes());
        hasher.update(t);
        hasher.update(&(f.len() as u64).to_le_bytes());
        hasher.update(f);
        hasher.update(branch_uid.as_uuid().as_bytes());
    }
    *hasher.finalize().as_bytes()
}

fn hash_joins(snapshot: &Snapshot) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"gap.snapshot.cache.joins.v1\0");
    let edges = snapshot.joins.all_edges();
    hasher.update(&(edges.len() as u64).to_le_bytes());
    for edge in edges {
        if let Ok(val) = serde_json::to_value(edge)
            && let Ok(canon) = canonical_json(&val)
        {
            let bytes = canon.as_bytes();
            hasher.update(&(bytes.len() as u64).to_le_bytes());
            hasher.update(bytes);
        }
    }
    *hasher.finalize().as_bytes()
}

/// Cryptographic signature attached to a cached snapshot envelope (`OPS-054`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotCacheSignature {
    /// Signature algorithm label (for example `"ed25519"` or `"ed25519-mldsa65"`).
    pub algorithm: String,
    /// Optional key identifier for key-rotation diagnostics.
    pub key_id: Option<String>,
    /// Raw signature bytes.
    pub bytes: Vec<u8>,
}

/// Caller-provided signing hook used when persisting cache entries in `prod` (`OPS-054`).
pub trait SnapshotCacheSigner: Send + Sync + std::fmt::Debug {
    /// Signs canonical RFC 8785 JCS envelope payload bytes, returning a [`SnapshotCacheSignature`].
    ///
    /// # Errors
    ///
    /// Returns [`SnapshotCacheError`] if signing fails.
    fn sign(&self, payload: &[u8]) -> Result<SnapshotCacheSignature, SnapshotCacheError>;
}

/// Caller-provided verification hook used when loading cache entries in `prod` (`OPS-054`).
pub trait SnapshotCacheVerifier: Send + Sync + std::fmt::Debug {
    /// Verifies `signature` over canonical RFC 8785 JCS envelope payload bytes.
    ///
    /// # Errors
    ///
    /// Returns [`SnapshotCacheError`] if signature verification fails.
    fn verify(
        &self,
        payload: &[u8],
        signature: &SnapshotCacheSignature,
    ) -> Result<(), SnapshotCacheError>;
}

/// Typed fail-closed cache miss reason returned when [`SnapshotCache::load`] declines to serve a
/// cached entry (`OPS-054`).
///
/// Control-plane callers MUST treat any [`SnapshotCacheMiss`] cleanly as a cache miss and fall
/// back to live supergraph composition without mutating or corrupting active runtime state.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SnapshotCacheMiss {
    /// Cache directory or target entry file does not exist on disk.
    #[error("snapshot cache entry not found")]
    NotFound,
    /// Cache root, tenant subdirectory, or entry path is a symlink or unexpected file type.
    #[error("snapshot cache path rejected (symlink or non-regular entry): `{path}`")]
    UnsafePath {
        /// Offending filesystem path.
        path: String,
    },
    /// Directory or file permissions were wider than `0700` / `0600` on Unix.
    #[error("snapshot cache insecure permissions {mode:04o} on `{path}`")]
    InsecurePermissions {
        /// Offending filesystem path.
        path: String,
        /// Observed Unix permission bits (`mode & 0o777`).
        mode: u32,
    },
    /// File read or size-check failure while loading the cache entry.
    #[error("snapshot cache I/O failure: {reason}")]
    CorruptIo {
        /// Sanitized I/O failure detail.
        reason: String,
    },
    /// Cached file was empty, oversized, malformed UTF-8/JSON, or violated envelope schema rules.
    #[error("corrupt snapshot cache payload: {reason}")]
    CorruptPayload {
        /// Failure detail.
        reason: String,
    },
    /// Full-payload BLAKE3 integrity digest did not match the recomputed canonical digest.
    #[error("snapshot cache BLAKE3 integrity digest mismatch")]
    IntegrityMismatch,
    /// Required gateway signature was missing or failed verification.
    #[error("snapshot cache signature verification failed: {reason}")]
    InvalidSignature {
        /// Failure detail.
        reason: String,
    },
    /// Cached `tenant_id` did not match the requested [`SnapshotCacheKey::tenant_id`] (`INV-09`).
    #[error("snapshot cache tenant mismatch: expected `{expected}`, found `{found}`")]
    TenantMismatch {
        /// Expected tenant slug.
        expected: String,
        /// Found tenant slug.
        found: String,
    },
    /// Cached `format_version` did not match the requested [`SnapshotCacheKey::format_version`] (`ADR-024`).
    #[error("snapshot cache format_version mismatch: expected {expected}, found {found}")]
    FormatVersionMismatch {
        /// Expected snapshot format version.
        expected: u32,
        /// Found snapshot format version.
        found: u32,
    },
    /// Cached `branch_set_hash` did not match the requested [`SnapshotCacheKey::branch_set_hash`].
    #[error("snapshot cache branch_set_hash mismatch")]
    BranchSetMismatch,
    /// Cached `embedding_model_id` did not match the requested pinned model (`ADR-045`, `RTE-002`).
    #[error("snapshot cache embedding_model_id mismatch: expected {expected:?}, found {found:?}")]
    EmbeddingModelMismatch {
        /// Expected pinned embedding model ID.
        expected: Option<String>,
        /// Found embedding model ID.
        found: Option<String>,
    },
    /// Internal catalog digest or cross-field consistency check failed.
    #[error("snapshot cache metadata consistency failure: {reason}")]
    InconsistentMetadata {
        /// Consistency violation detail.
        reason: String,
    },
}

/// Typed error returned by [`SnapshotCache`] persistence, validation, and strict loading
/// operations (`OPS-054`).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SnapshotCacheError {
    /// Cache entry was missing or failed fail-closed validation; caller should fall back to live
    /// composition cleanly.
    #[error(transparent)]
    Miss(#[from] SnapshotCacheMiss),
    /// Filesystem I/O failure during store or invalidation.
    #[error("snapshot cache I/O failure at `{path}`: {reason}")]
    Io {
        /// Target filesystem path.
        path: String,
        /// Sanitized error detail.
        reason: String,
    },
    /// Symlink or unexpected file/directory type encountered on write or invalidation.
    #[error("snapshot cache unsafe path `{path}`: {reason}")]
    UnsafePath {
        /// Offending filesystem path.
        path: String,
        /// Security violation detail.
        reason: String,
    },
    /// Unix permissions wider than allowed `0700` / `0600`.
    #[error("snapshot cache insecure permissions {mode:04o} on `{path}`: {reason}")]
    InsecurePermissions {
        /// Offending filesystem path.
        path: String,
        /// Observed Unix mode bits (`mode & 0o777`).
        mode: u32,
        /// Policy detail.
        reason: String,
    },
    /// Canonical RFC 8785 JSON serialization error.
    #[error("snapshot cache canonicalization failed: {0}")]
    Canonical(#[from] CanonicalError),
    /// Envelope serialization or structural encoding error.
    #[error("snapshot cache codec error: {0}")]
    Codec(String),
    /// Signing or signature verification error.
    #[error("snapshot cache signature error: {0}")]
    Signature(String),
}

impl SnapshotCacheError {
    /// Returns the underlying [`SnapshotCacheMiss`] if this error represents a fail-closed cache miss.
    #[must_use]
    pub const fn as_miss(&self) -> Option<&SnapshotCacheMiss> {
        match self {
            Self::Miss(miss) => Some(miss),
            _ => None,
        }
    }

    /// Returns `true` if this error represents a fail-closed cache miss.
    #[must_use]
    pub const fn is_miss(&self) -> bool {
        matches!(self, Self::Miss(_))
    }
}

/// Non-error outcome returned by [`SnapshotCache::load_or_miss`] (`OPS-054`).
#[derive(Debug, Clone, PartialEq)]
pub enum SnapshotCacheLoadOutcome {
    /// Cache hit that passed all integrity, signature, key, and consistency checks.
    Hit(Box<CachedSnapshotMetadata>),
    /// Cache miss or fail-closed rejection; caller falls back to live composition.
    Miss(SnapshotCacheMiss),
}

/// Result returned by [`SnapshotCache::load_or_compose`] and [`SnapshotCache::load_or_populate`]
/// (`OPS-054`).
#[derive(Debug, Clone, PartialEq)]
pub struct SnapshotCacheResolution {
    /// Resolved snapshot metadata (either verified cache hit or freshly composed live metadata).
    pub metadata: CachedSnapshotMetadata,
    /// `true` if served from verified disk cache, `false` if composed live after a miss.
    pub from_cache: bool,
    /// Typed miss reason recorded when `from_cache == false`.
    pub miss_reason: Option<SnapshotCacheMiss>,
}

/// Configuration for [`SnapshotCache`] (`OPS-054`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotCacheConfig {
    /// Root cache directory (created and enforced at Unix mode `0700`).
    pub root_dir: PathBuf,
    /// Require valid gateway signature on load (recommended `true` in `prod` when signed).
    pub require_signature: bool,
    /// Maximum allowed cache entry size in bytes (default `64 MiB`).
    pub max_entry_bytes: usize,
}

impl SnapshotCacheConfig {
    /// Creates a [`SnapshotCacheConfig`] rooted at `root_dir` with `require_signature = false`
    /// and [`DEFAULT_MAX_CACHE_ENTRY_BYTES`].
    #[must_use]
    pub fn new(root_dir: impl Into<PathBuf>) -> Self {
        Self {
            root_dir: root_dir.into(),
            require_signature: false,
            max_entry_bytes: DEFAULT_MAX_CACHE_ENTRY_BYTES,
        }
    }

    /// Creates a [`SnapshotCacheConfig`] tailored to `profile`, requiring a verified signature
    /// automatically when `profile == Profile::Prod`.
    #[must_use]
    pub fn for_profile(root_dir: impl Into<PathBuf>, profile: Profile) -> Self {
        Self {
            root_dir: root_dir.into(),
            require_signature: matches!(profile, Profile::Prod),
            max_entry_bytes: DEFAULT_MAX_CACHE_ENTRY_BYTES,
        }
    }
}

/// Atomic, BLAKE3-verified on-disk [`SnapshotCache`] (`OPS-054`, `INV-09`).
#[derive(Debug, Clone)]
pub struct SnapshotCache {
    config: SnapshotCacheConfig,
    signer: Option<Arc<dyn SnapshotCacheSigner>>,
    verifier: Option<Arc<dyn SnapshotCacheVerifier>>,
}

impl SnapshotCache {
    /// Creates a [`SnapshotCache`] rooted at `root_dir` with default configuration.
    #[must_use]
    pub fn new(root_dir: impl Into<PathBuf>) -> Self {
        Self::with_config(SnapshotCacheConfig::new(root_dir))
    }

    /// Creates a [`SnapshotCache`] from an explicit [`SnapshotCacheConfig`].
    #[must_use]
    pub fn with_config(config: SnapshotCacheConfig) -> Self {
        Self {
            config,
            signer: None,
            verifier: None,
        }
    }

    /// Attaches a caller-provided [`SnapshotCacheSigner`] hook for signing stored envelopes (`OPS-054`).
    #[must_use]
    pub fn with_signer(mut self, signer: Arc<dyn SnapshotCacheSigner>) -> Self {
        self.signer = Some(signer);
        self
    }

    /// Attaches a caller-provided [`SnapshotCacheVerifier`] hook for verifying loaded envelopes (`OPS-054`).
    #[must_use]
    pub fn with_verifier(mut self, verifier: Arc<dyn SnapshotCacheVerifier>) -> Self {
        self.verifier = Some(verifier);
        self
    }

    /// Configures whether loaded entries MUST carry a valid verified gateway signature (`OPS-054`).
    #[must_use]
    pub const fn with_require_signature(mut self, require_signature: bool) -> Self {
        self.config.require_signature = require_signature;
        self
    }

    /// Configures the maximum serialized entry size in bytes (`OPS-054`).
    #[must_use]
    pub const fn with_max_entry_bytes(mut self, max_entry_bytes: usize) -> Self {
        self.config.max_entry_bytes = max_entry_bytes;
        self
    }

    /// Returns the configured root cache directory.
    #[must_use]
    pub fn root_dir(&self) -> &Path {
        &self.config.root_dir
    }

    /// Returns the active [`SnapshotCacheConfig`].
    #[must_use]
    pub const fn config(&self) -> &SnapshotCacheConfig {
        &self.config
    }

    /// Computes the tenant-partitioned filesystem path for `key` (`INV-09`, `OPS-054`).
    #[must_use]
    pub fn entry_path(&self, key: &SnapshotCacheKey) -> PathBuf {
        self.config
            .root_dir
            .join(key.tenant_id.as_str())
            .join(format!("{}{CACHE_ENTRY_SUFFIX}", key.digest_hex()))
    }

    /// Encodes `metadata` into canonical RFC 8785 JCS envelope bytes with a full-payload BLAKE3
    /// digest and optional signature (`OPS-054`).
    ///
    /// # Errors
    ///
    /// Returns [`SnapshotCacheError`] if validation, canonicalization, signing, or size-cap checks fail.
    pub fn encode_envelope(
        &self,
        metadata: &CachedSnapshotMetadata,
    ) -> Result<Vec<u8>, SnapshotCacheError> {
        metadata.validate()?;
        let encoded = encode_envelope(metadata, self.signer.as_deref())?;
        if encoded.len() > self.config.max_entry_bytes {
            return Err(SnapshotCacheError::Codec(format!(
                "encoded snapshot cache entry ({} bytes) exceeds max_entry_bytes ({})",
                encoded.len(),
                self.config.max_entry_bytes
            )));
        }
        Ok(encoded)
    }

    /// Verifies raw envelope bytes against `expected_key`, full-payload BLAKE3 digest, configured
    /// signature policy, and metadata consistency (`OPS-054`).
    ///
    /// # Errors
    ///
    /// Returns a typed [`SnapshotCacheMiss`] on any corruption, integrity, signature, or key
    /// mismatch without panicking or mutating state.
    pub fn verify_envelope_bytes(
        &self,
        expected_key: &SnapshotCacheKey,
        raw_bytes: &[u8],
    ) -> Result<CachedSnapshotMetadata, SnapshotCacheMiss> {
        if raw_bytes.is_empty() || raw_bytes.len() > self.config.max_entry_bytes {
            return Err(SnapshotCacheMiss::CorruptPayload {
                reason: format!(
                    "snapshot cache payload length {} outside valid range 1..={}",
                    raw_bytes.len(),
                    self.config.max_entry_bytes
                ),
            });
        }
        decode_and_verify_envelope(
            expected_key,
            raw_bytes,
            self.verifier.as_deref(),
            self.config.require_signature,
        )
    }

    /// Atomically persists `metadata` under `0700` symlink-free directories and `0600` regular file
    /// permissions using `temp` + `sync_all()` + `rename()` (`OPS-054`, `INV-09`).
    ///
    /// # Errors
    ///
    /// Returns [`SnapshotCacheError`] if validation, encoding, symlink/permission checks, or I/O fails.
    pub fn store(&self, metadata: &CachedSnapshotMetadata) -> Result<PathBuf, SnapshotCacheError> {
        let key = metadata.cache_key();
        let encoded = self.encode_envelope(metadata)?;

        ensure_secure_dir(&self.config.root_dir)?;
        let tenant_dir = self.config.root_dir.join(key.tenant_id.as_str());
        ensure_secure_dir(&tenant_dir)?;

        let final_path = tenant_dir.join(format!("{}{CACHE_ENTRY_SUFFIX}", key.digest_hex()));
        reject_if_existing_symlink_for_write(&final_path)?;

        let seq = TEMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_name = format!(
            ".tmp.{}.{}.{seq}.snapcache",
            key.digest_hex(),
            std::process::id()
        );
        let tmp_path = tenant_dir.join(tmp_name);

        let mut open_opts = OpenOptions::new();
        open_opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            open_opts.mode(0o600);
        }

        let mut tmp_file = open_opts
            .open(&tmp_path)
            .map_err(|err| SnapshotCacheError::Io {
                path: tmp_path.display().to_string(),
                reason: err.kind().to_string(),
            })?;

        if let Err(err) = write_sync_and_chmod(&mut tmp_file, &tmp_path, &encoded) {
            drop(tmp_file);
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }
        drop(tmp_file);

        reject_if_existing_symlink_for_write(&final_path).inspect_err(|_| {
            let _ = fs::remove_file(&tmp_path);
        })?;

        if let Err(err) = fs::rename(&tmp_path, &final_path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(SnapshotCacheError::Io {
                path: final_path.display().to_string(),
                reason: err.kind().to_string(),
            });
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&final_path, fs::Permissions::from_mode(0o600)).map_err(|err| {
                SnapshotCacheError::Io {
                    path: final_path.display().to_string(),
                    reason: err.kind().to_string(),
                }
            })?;
            let _ = fs::File::open(&tenant_dir).and_then(|dir| dir.sync_all());
        }

        Ok(final_path)
    }

    /// Extracts and atomically stores [`CachedSnapshotMetadata`] for `snapshot` (`OPS-054`).
    ///
    /// # Errors
    ///
    /// Propagates any validation, encoding, or filesystem error from [`Self::store`].
    pub fn store_snapshot(&self, snapshot: &Snapshot) -> Result<PathBuf, SnapshotCacheError> {
        let meta = CachedSnapshotMetadata::from_snapshot(snapshot);
        self.store(&meta)
    }

    /// Extracts and atomically stores [`CachedSnapshotMetadata`] for `(snapshot, index)` (`OPS-054`).
    ///
    /// # Errors
    ///
    /// Propagates any validation, encoding, or filesystem error from [`Self::store`].
    pub fn store_snapshot_with_index(
        &self,
        snapshot: &Snapshot,
        index: &BoundedElementIndex,
    ) -> Result<PathBuf, SnapshotCacheError> {
        let meta = CachedSnapshotMetadata::from_snapshot_with_index(snapshot, index);
        self.store(&meta)
    }

    /// Loads and fail-closed verifies a cached snapshot metadata entry for `key` (`OPS-054`).
    ///
    /// Missing files, symlinked paths, insecure permissions, corrupt bytes, BLAKE3 mismatches,
    /// invalid signatures, `format_version` mismatches, `branch_set_hash` mismatches, and
    /// `embedding_model_id` mismatches all return `Err(SnapshotCacheError::Miss(SnapshotCacheMiss::...))`
    /// so control-plane callers can fall back cleanly to live composition.
    ///
    /// # Errors
    ///
    /// Returns [`SnapshotCacheError::Miss`] on any absence or verification failure.
    pub fn load(
        &self,
        key: &SnapshotCacheKey,
    ) -> Result<CachedSnapshotMetadata, SnapshotCacheError> {
        verify_secure_existing_dir(&self.config.root_dir)?;
        let tenant_dir = self.config.root_dir.join(key.tenant_id.as_str());
        verify_secure_existing_dir(&tenant_dir)?;

        let entry_path = tenant_dir.join(format!("{}{CACHE_ENTRY_SUFFIX}", key.digest_hex()));
        let bytes = read_secure_regular_file(&entry_path, self.config.max_entry_bytes)?;
        let verified = self.verify_envelope_bytes(key, &bytes)?;
        Ok(verified)
    }

    /// Loads a cached entry for `key`, returning [`SnapshotCacheLoadOutcome::Miss`] instead of `Err`
    /// on any fail-closed miss (`OPS-054`).
    #[must_use]
    pub fn load_or_miss(&self, key: &SnapshotCacheKey) -> SnapshotCacheLoadOutcome {
        match self.load(key) {
            Ok(meta) => SnapshotCacheLoadOutcome::Hit(Box::new(meta)),
            Err(SnapshotCacheError::Miss(miss)) => SnapshotCacheLoadOutcome::Miss(miss),
            Err(other) => SnapshotCacheLoadOutcome::Miss(SnapshotCacheMiss::CorruptIo {
                reason: other.to_string(),
            }),
        }
    }

    /// Attempts to load a verified entry for `key`, cleanly invoking `compose_live` upon any
    /// [`SnapshotCacheMiss`] without writing to disk or corrupting state (`OPS-054`).
    ///
    /// # Errors
    ///
    /// Propagates any error returned by `compose_live`.
    pub fn load_or_compose<F, E>(
        &self,
        key: &SnapshotCacheKey,
        compose_live: F,
    ) -> Result<SnapshotCacheResolution, E>
    where
        F: FnOnce(&SnapshotCacheMiss) -> Result<CachedSnapshotMetadata, E>,
    {
        match self.load_or_miss(key) {
            SnapshotCacheLoadOutcome::Hit(metadata) => Ok(SnapshotCacheResolution {
                metadata: *metadata,
                from_cache: true,
                miss_reason: None,
            }),
            SnapshotCacheLoadOutcome::Miss(miss) => {
                tracing::debug!(
                    tenant = %key.tenant_id,
                    format_version = key.format_version,
                    reason = %miss,
                    "snapshot cache miss; falling back cleanly to live composition"
                );
                let metadata = compose_live(&miss)?;
                Ok(SnapshotCacheResolution {
                    metadata,
                    from_cache: false,
                    miss_reason: Some(miss),
                })
            }
        }
    }

    /// Attempts to load a verified entry for `key`, falling back cleanly to `compose_live` on miss
    /// and best-effort atomically persisting the freshly composed metadata back to disk (`OPS-054`).
    ///
    /// Persistence failures during best-effort repopulation are logged and never fail live startup.
    ///
    /// # Errors
    ///
    /// Propagates any error returned by `compose_live`.
    pub fn load_or_populate<F, E>(
        &self,
        key: &SnapshotCacheKey,
        compose_live: F,
    ) -> Result<SnapshotCacheResolution, E>
    where
        F: FnOnce(&SnapshotCacheMiss) -> Result<CachedSnapshotMetadata, E>,
    {
        let res = self.load_or_compose(key, compose_live)?;
        if !res.from_cache
            && let Err(err) = self.store(&res.metadata)
        {
            tracing::warn!(
                tenant = %key.tenant_id,
                error = %err,
                "failed to populate snapshot cache after live composition fallback"
            );
        }
        Ok(res)
    }

    /// Safely removes a single cached entry for `key` if present and not a symlink (`OPS-054`).
    ///
    /// # Errors
    ///
    /// Returns [`SnapshotCacheError::UnsafePath`] if the path is a symlink or non-regular file, or
    /// [`SnapshotCacheError::Io`] on filesystem errors.
    pub fn invalidate(&self, key: &SnapshotCacheKey) -> Result<bool, SnapshotCacheError> {
        let entry_path = self.entry_path(key);
        let meta = match fs::symlink_metadata(&entry_path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(err) => {
                return Err(SnapshotCacheError::Io {
                    path: entry_path.display().to_string(),
                    reason: err.kind().to_string(),
                });
            }
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(SnapshotCacheError::UnsafePath {
                path: entry_path.display().to_string(),
                reason: "refusing to remove symlink or non-regular cache entry".to_owned(),
            });
        }
        fs::remove_file(&entry_path).map_err(|err| SnapshotCacheError::Io {
            path: entry_path.display().to_string(),
            reason: err.kind().to_string(),
        })?;
        Ok(true)
    }

    /// Safely removes all cached entries belonging to `tenant_id` (`INV-09`, `OPS-054`).
    ///
    /// # Errors
    ///
    /// Returns [`SnapshotCacheError`] if `tenant_dir` is a symlink or removal fails.
    pub fn invalidate_tenant(&self, tenant_id: &TenantId) -> Result<usize, SnapshotCacheError> {
        let tenant_dir = self.config.root_dir.join(tenant_id.as_str());
        let dir_meta = match fs::symlink_metadata(&tenant_dir) {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(0),
            Err(err) => {
                return Err(SnapshotCacheError::Io {
                    path: tenant_dir.display().to_string(),
                    reason: err.kind().to_string(),
                });
            }
        };
        if dir_meta.file_type().is_symlink() || !dir_meta.file_type().is_dir() {
            return Err(SnapshotCacheError::UnsafePath {
                path: tenant_dir.display().to_string(),
                reason: "refusing symlink or non-directory tenant cache path".to_owned(),
            });
        }

        let mut removed = 0usize;
        let entries = fs::read_dir(&tenant_dir).map_err(|err| SnapshotCacheError::Io {
            path: tenant_dir.display().to_string(),
            reason: err.kind().to_string(),
        })?;
        for entry_res in entries {
            let entry = entry_res.map_err(|err| SnapshotCacheError::Io {
                path: tenant_dir.display().to_string(),
                reason: err.kind().to_string(),
            })?;
            let path = entry.path();
            let file_meta = fs::symlink_metadata(&path).map_err(|err| SnapshotCacheError::Io {
                path: path.display().to_string(),
                reason: err.kind().to_string(),
            })?;
            if file_meta.file_type().is_symlink() || !file_meta.file_type().is_file() {
                continue;
            }
            if path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|name| name.ends_with(CACHE_ENTRY_SUFFIX))
            {
                fs::remove_file(&path).map_err(|err| SnapshotCacheError::Io {
                    path: path.display().to_string(),
                    reason: err.kind().to_string(),
                })?;
                removed = removed.saturating_add(1);
            }
        }
        Ok(removed)
    }
}

fn write_sync_and_chmod(
    file: &mut File,
    path: &Path,
    bytes: &[u8],
) -> Result<(), SnapshotCacheError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|err| SnapshotCacheError::Io {
                path: path.display().to_string(),
                reason: err.kind().to_string(),
            })?;
    }
    file.write_all(bytes)
        .map_err(|err| SnapshotCacheError::Io {
            path: path.display().to_string(),
            reason: err.kind().to_string(),
        })?;
    file.sync_all().map_err(|err| SnapshotCacheError::Io {
        path: path.display().to_string(),
        reason: err.kind().to_string(),
    })?;
    Ok(())
}

fn reject_if_existing_symlink_for_write(path: &Path) -> Result<(), SnapshotCacheError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(SnapshotCacheError::UnsafePath {
                    path: path.display().to_string(),
                    reason: "target cache entry path is a symlink or non-regular file".to_owned(),
                });
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(SnapshotCacheError::Io {
            path: path.display().to_string(),
            reason: err.kind().to_string(),
        }),
    }
}

fn ensure_secure_dir(path: &Path) -> Result<(), SnapshotCacheError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(SnapshotCacheError::UnsafePath {
                    path: path.display().to_string(),
                    reason: "cache directory path is a symlink or non-directory".to_owned(),
                });
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            let mut builder = fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt as _;
                builder.mode(0o700);
            }
            builder.create(path).map_err(|err| SnapshotCacheError::Io {
                path: path.display().to_string(),
                reason: err.kind().to_string(),
            })?;
        }
        Err(err) => {
            return Err(SnapshotCacheError::Io {
                path: path.display().to_string(),
                reason: err.kind().to_string(),
            });
        }
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).map_err(|err| {
            SnapshotCacheError::Io {
                path: path.display().to_string(),
                reason: err.kind().to_string(),
            }
        })?;
        let verified = fs::symlink_metadata(path).map_err(|err| SnapshotCacheError::Io {
            path: path.display().to_string(),
            reason: err.kind().to_string(),
        })?;
        if verified.file_type().is_symlink() || !verified.file_type().is_dir() {
            return Err(SnapshotCacheError::UnsafePath {
                path: path.display().to_string(),
                reason: "cache directory path became a symlink or non-directory".to_owned(),
            });
        }
        let mode = verified.permissions().mode() & 0o777;
        if (mode & 0o077) != 0 {
            return Err(SnapshotCacheError::InsecurePermissions {
                path: path.display().to_string(),
                mode,
                reason: "cache directory must not grant group/other permissions (expected 0700)"
                    .to_owned(),
            });
        }
    }

    Ok(())
}

fn verify_secure_existing_dir(path: &Path) -> Result<(), SnapshotCacheMiss> {
    let meta = fs::symlink_metadata(path).map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            SnapshotCacheMiss::NotFound
        } else {
            SnapshotCacheMiss::CorruptIo {
                reason: format!(
                    "failed to stat directory `{}`: {}",
                    path.display(),
                    err.kind()
                ),
            }
        }
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(SnapshotCacheMiss::UnsafePath {
            path: path.display().to_string(),
        });
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = meta.permissions().mode() & 0o777;
        if (mode & 0o077) != 0 {
            return Err(SnapshotCacheMiss::InsecurePermissions {
                path: path.display().to_string(),
                mode,
            });
        }
    }
    Ok(())
}

fn read_secure_regular_file(path: &Path, max_bytes: usize) -> Result<Vec<u8>, SnapshotCacheMiss> {
    let sym_meta = fs::symlink_metadata(path).map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            SnapshotCacheMiss::NotFound
        } else {
            SnapshotCacheMiss::CorruptIo {
                reason: format!(
                    "failed to stat cache file `{}`: {}",
                    path.display(),
                    err.kind()
                ),
            }
        }
    })?;
    if sym_meta.file_type().is_symlink() || !sym_meta.file_type().is_file() {
        return Err(SnapshotCacheMiss::UnsafePath {
            path: path.display().to_string(),
        });
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = sym_meta.permissions().mode() & 0o777;
        if (mode & 0o077) != 0 {
            return Err(SnapshotCacheMiss::InsecurePermissions {
                path: path.display().to_string(),
                mode,
            });
        }
    }
    if sym_meta.len() > max_bytes as u64 {
        return Err(SnapshotCacheMiss::CorruptPayload {
            reason: format!(
                "cache file length {} exceeds max_entry_bytes ({max_bytes})",
                sym_meta.len()
            ),
        });
    }

    let file = File::open(path).map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            SnapshotCacheMiss::NotFound
        } else {
            SnapshotCacheMiss::CorruptIo {
                reason: format!(
                    "failed to open cache file `{}`: {}",
                    path.display(),
                    err.kind()
                ),
            }
        }
    })?;

    let opened_meta = file
        .metadata()
        .map_err(|err| SnapshotCacheMiss::CorruptIo {
            reason: format!("failed to read opened file metadata: {}", err.kind()),
        })?;
    if opened_meta.file_type().is_symlink() || !opened_meta.file_type().is_file() {
        return Err(SnapshotCacheMiss::UnsafePath {
            path: path.display().to_string(),
        });
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        if opened_meta.dev() != sym_meta.dev() || opened_meta.ino() != sym_meta.ino() {
            return Err(SnapshotCacheMiss::UnsafePath {
                path: path.display().to_string(),
            });
        }
        let mode = opened_meta.permissions().mode() & 0o777;
        if (mode & 0o077) != 0 {
            return Err(SnapshotCacheMiss::InsecurePermissions {
                path: path.display().to_string(),
                mode,
            });
        }
    }

    let cap = usize::try_from(opened_meta.len())
        .unwrap_or(max_bytes)
        .min(max_bytes);
    let mut buf = Vec::with_capacity(cap);
    let limit = (max_bytes as u64).saturating_add(1);
    file.take(limit)
        .read_to_end(&mut buf)
        .map_err(|err| SnapshotCacheMiss::CorruptIo {
            reason: format!(
                "failed to read cache file `{}`: {}",
                path.display(),
                err.kind()
            ),
        })?;
    if buf.len() > max_bytes {
        return Err(SnapshotCacheMiss::CorruptPayload {
            reason: format!("cache file exceeded max_entry_bytes ({max_bytes}) while reading"),
        });
    }
    Ok(buf)
}
