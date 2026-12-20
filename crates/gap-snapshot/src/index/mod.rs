//! Bounded ML-free `ElementIndex` construction across federated peer catalogs, `<= 24`-token
//! `MetaSummary` truncation, and Cedar `VisibilityBitset` pre-rank masking (`FED-004`, `GQL-022`,
//! `INV-03`, `INV-05`, `ARC-002`).

use std::collections::BTreeMap;
use std::sync::Arc;

use gap_core::error::GapResult;
use gap_core::ids::{BranchUid, OperationId, TenantId, TenantScope};
use gap_core::snapshot::{BranchDescriptor, BranchStatus, OpKind, Snapshot, TrustTier};
use gap_core::traits::{ElementKind, ElementSearch, ElementVisibilityPredicate, SearchHit};
use gap_index::{ElementDoc, HybridElementIndex, HybridIndexConfig, VisibilityBitset};
use gap_ql::visibility::Visibility;

/// Maximum whitespace-delimited tokens permitted in a progressive-disclosure `MetaSummary` (`FED-004`, `GQL-022`).
pub const MAX_META_SUMMARY_TOKENS: usize = 24;

/// Maximum UTF-8 byte length permitted in a progressive-disclosure `MetaSummary` (`FED-004`).
pub const MAX_META_SUMMARY_BYTES: usize = 90;

/// Default upper bound on indexed catalog elements across mounted peers (`FED-004`).
pub const DEFAULT_MAX_INDEX_ELEMENTS: usize = 100_000;

/// Federated peer origin metadata preserved alongside indexed elements without altering
/// `gap_store::types::Provenance` (`FED-003`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PeerOriginMetadata {
    /// Origin peer `node_id`.
    pub node_id: String,
    /// Origin peer branch slug.
    pub branch_id: String,
    /// Peer-advertised `spec_hash`.
    pub spec_hash: String,
    /// GAP-computed BLAKE3 `desc_hash` (`SEC-082`).
    pub desc_hash: String,
    /// Remote operation name on the peer.
    pub remote_operation: String,
    /// Optional vector embedding owner (`"upstream_backend"`, `VEC-006`).
    pub embedding_owner: Option<String>,
}

/// Configuration for building a [`BoundedElementIndex`] (`FED-004`, `GQL-022`).
#[derive(Debug, Clone, PartialEq)]
pub struct ElementIndexBuildConfig {
    /// Tenant owning the index (`INV-09`).
    pub tenant: TenantId,
    /// Underlying hybrid index configuration (`embedding_model_id: None` when no precomputed dense
    /// vectors are supplied).
    pub index_config: HybridIndexConfig,
    /// Hard element capacity cap (`DEFAULT_MAX_INDEX_ELEMENTS = 100_000`).
    pub max_elements: usize,
    /// Maximum tokens per operation synopsis (`24`).
    pub max_synopsis_tokens: usize,
    /// Maximum UTF-8 bytes per operation synopsis (`90`).
    pub max_synopsis_bytes: usize,
}

impl Default for ElementIndexBuildConfig {
    fn default() -> Self {
        Self {
            tenant: TenantId::default_tenant(),
            index_config: HybridIndexConfig::default(),
            max_elements: DEFAULT_MAX_INDEX_ELEMENTS,
            max_synopsis_tokens: MAX_META_SUMMARY_TOKENS,
            max_synopsis_bytes: MAX_META_SUMMARY_BYTES,
        }
    }
}

/// Per-element metadata retained alongside [`HybridElementIndex`] so [`BoundedElementIndex`]
/// can construct per-caller [`VisibilityBitset`] masks in `O(N)` without locking (`INV-02`, `INV-05`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexedElementMeta {
    /// Canonical element identifier matching [`ElementDoc::element_id`].
    pub element_id: String,
    /// Owning tenant (`INV-09`).
    pub tenant: TenantId,
    /// Indexed element kind.
    pub kind: ElementKind,
    /// Owning branch UID.
    pub branch_uid: BranchUid,
    /// Associated operation ID, if `kind == ElementKind::Operation`.
    pub operation_id: Option<OperationId>,
    /// Root GraphQL type (`Query`, `Mutation`, `Subscription`).
    pub root_type: &'static str,
    /// Operation name used in `Visibility::can_see_field(root_type, op_name)`.
    pub field_name: String,
    /// Trust tier of the originating branch (`T2` default for peers).
    pub trust: TrustTier,
    /// Optional federated peer origin metadata.
    pub peer_origin: Option<PeerOriginMetadata>,
}

/// Deterministically truncates `raw` to at most `max_tokens` whitespace-separated tokens and
/// `max_bytes` UTF-8 bytes (`FED-004`, `GQL-022`).
#[must_use]
pub fn truncate_meta_summary(raw: &str, max_tokens: usize, max_bytes: usize) -> String {
    if max_tokens == 0 || max_bytes == 0 {
        return String::new();
    }
    let mut out = String::new();
    for (idx, tok) in raw.split_whitespace().take(max_tokens).enumerate() {
        let needed = if idx == 0 { tok.len() } else { tok.len() + 1 };
        if out.len().saturating_add(needed) > max_bytes {
            if idx == 0 {
                let mut end = max_bytes.min(tok.len());
                while end > 0 && !tok.is_char_boundary(end) {
                    end -= 1;
                }
                out.push_str(&tok[..end]);
            }
            break;
        }
        if idx > 0 {
            out.push(' ');
        }
        out.push_str(tok);
    }
    out
}

const fn root_name_for_kind(kind: OpKind) -> &'static str {
    match kind {
        OpKind::Query => "Query",
        OpKind::Mutation => "Mutation",
        OpKind::Subscription => "Subscription",
        OpKind::Task => "Task",
    }
}

/// Bounded ML-free discovery index wrapping [`HybridElementIndex`] with Cedar pre-rank
/// [`VisibilityBitset`] masking (`FED-004`, `INV-05`, `ARC-002`).
#[derive(Debug, Clone)]
pub struct BoundedElementIndex {
    inner: HybridElementIndex,
    meta: Vec<IndexedElementMeta>,
    doc_positions: Vec<Option<usize>>,
    dense_vector_count: usize,
    config: ElementIndexBuildConfig,
}

impl BoundedElementIndex {
    /// Builds a bounded discovery index over `branches` (supporting `10,000+` peer operations)
    /// without invoking any ML model (`FED-004`, `ARC-002`).
    ///
    /// # Errors
    ///
    /// Propagates any error returned by [`HybridElementIndex::build`].
    pub fn build_from_branches(
        branches: &[Arc<BranchDescriptor>],
        config: ElementIndexBuildConfig,
        peer_origins: &BTreeMap<OperationId, PeerOriginMetadata>,
    ) -> GapResult<Self> {
        Self::build_from_branches_with_embeddings(branches, config, peer_origins, None)
    }

    /// Builds a bounded discovery index over `branches` (supporting `10,000+` peer operations),
    /// optionally attaching precomputed dense embeddings keyed by canonical `element_id`
    /// (`"op:<op_id>"`) without invoking any ML runtime in `gap-snapshot` (`FED-004`, `ARC-002`,
    /// `RTE-002`, `RTE-008`).
    ///
    /// When no retained element receives a precomputed dense vector, `embedding_model_id` is
    /// cleared to `None` so callers never observe a model pin without a dense backend.
    ///
    /// # Errors
    ///
    /// Propagates any error returned by [`HybridElementIndex::build`] (such as empty vectors,
    /// non-finite values, or mismatched dimensions across precomputed embeddings).
    pub fn build_from_branches_with_embeddings(
        branches: &[Arc<BranchDescriptor>],
        mut config: ElementIndexBuildConfig,
        peer_origins: &BTreeMap<OperationId, PeerOriginMetadata>,
        precomputed_embeddings: Option<&BTreeMap<String, Vec<f32>>>,
    ) -> GapResult<Self> {
        let mut entries: Vec<(ElementDoc, IndexedElementMeta)> = Vec::new();
        for branch in branches {
            let branch_synopsis = truncate_meta_summary(
                &branch.synopsis,
                config.max_synopsis_tokens,
                config.max_synopsis_bytes,
            );
            for op in &branch.operations {
                let root_type = root_name_for_kind(op.kind);
                let element_id = format!("op:{}", op.id.as_str());
                let path = format!("{root_type}.{}", op.id.name());
                let raw_summary = if branch_synopsis.is_empty() {
                    op.sdl.as_ref()
                } else {
                    branch_synopsis.as_str()
                };
                let summary = truncate_meta_summary(
                    raw_summary,
                    config.max_synopsis_tokens,
                    config.max_synopsis_bytes,
                );
                let examples: Vec<String> = op
                    .examples
                    .iter()
                    .filter(|ex| ex.positive)
                    .map(|ex| {
                        truncate_meta_summary(
                            &ex.intent,
                            config.max_synopsis_tokens,
                            config.max_synopsis_bytes,
                        )
                    })
                    .filter(|s| !s.is_empty())
                    .collect();

                let mut doc = ElementDoc::new(&element_id, ElementKind::Operation, op.id.name())
                    .with_tenant(config.tenant.clone())
                    .with_branch_uid(branch.uid)
                    .with_operation_id(op.id.clone())
                    .with_path(&path)
                    .with_text(summary)
                    .with_examples(examples);
                if let Some(vec) = precomputed_embeddings.and_then(|map| map.get(&element_id)) {
                    doc = doc.with_embedding(vec.clone());
                }

                let meta = IndexedElementMeta {
                    element_id,
                    tenant: config.tenant.clone(),
                    kind: ElementKind::Operation,
                    branch_uid: branch.uid,
                    operation_id: Some(op.id.clone()),
                    root_type,
                    field_name: op.id.name().to_owned(),
                    trust: branch.trust,
                    peer_origin: peer_origins.get(&op.id).cloned(),
                };
                entries.push((doc, meta));
            }
        }

        entries.sort_by(|a, b| {
            a.0.tenant
                .as_str()
                .cmp(b.0.tenant.as_str())
                .then_with(|| a.0.element_id.cmp(&b.0.element_id))
        });
        entries.truncate(config.max_elements);

        let mut docs = Vec::with_capacity(entries.len());
        let mut meta = Vec::with_capacity(entries.len());
        let mut dense_vector_count = 0usize;
        for (doc, m) in entries {
            if doc.embedding.is_some() {
                dense_vector_count = dense_vector_count.saturating_add(1);
            }
            docs.push(doc);
            meta.push(m);
        }

        if dense_vector_count == 0 {
            config.index_config.embedding_model_id = None;
        }

        let inner = HybridElementIndex::build(docs, config.index_config.clone())?;
        let doc_positions: Vec<Option<usize>> = meta
            .iter()
            .map(|m| inner.doc_index_of(&m.tenant, &m.element_id))
            .collect();
        debug_assert_eq!(meta.len(), doc_positions.len());

        Ok(Self {
            inner,
            meta,
            doc_positions,
            dense_vector_count,
            config,
        })
    }

    /// Returns the number of indexed elements carrying precomputed dense vectors (`RTE-002`, `RTE-008`).
    #[must_use]
    pub const fn dense_vector_count(&self) -> usize {
        self.dense_vector_count
    }

    /// Borrows the underlying [`HybridElementIndex`].
    #[must_use]
    pub const fn inner(&self) -> &HybridElementIndex {
        &self.inner
    }

    /// Borrows the indexed element metadata aligned with [`Self::build_visibility_bitset`].
    #[must_use]
    pub fn elements(&self) -> &[IndexedElementMeta] {
        &self.meta
    }

    /// Returns the build configuration used for this index.
    #[must_use]
    pub const fn config(&self) -> &ElementIndexBuildConfig {
        &self.config
    }

    /// Computes a [`VisibilityBitset`] from the active branches in `snapshot` and the caller's
    /// Cedar [`Visibility`] **before** hybrid ranking (`FED-004`, `INV-05`).
    #[must_use]
    pub fn build_visibility_bitset(
        &self,
        snapshot: &Snapshot,
        visibility: &dyn Visibility,
    ) -> VisibilityBitset {
        let mut bitset = VisibilityBitset::new_all_hidden(self.inner.element_count());
        for (meta, &doc_pos_opt) in self.meta.iter().zip(self.doc_positions.iter()) {
            let Some(doc_pos) = doc_pos_opt else {
                continue;
            };
            let Some(branch) = snapshot.branches.get(&meta.branch_uid) else {
                continue;
            };
            if branch.status != BranchStatus::Active {
                continue;
            }
            if visibility.can_see_field(meta.root_type, &meta.field_name) {
                bitset.set(doc_pos, true);
            }
        }
        bitset
    }

    /// Searches the index applying `visibility` bitmask **before** BM25/RRF ranking (`INV-05`).
    ///
    /// # Errors
    ///
    /// Propagates any validation/dimension error from [`HybridElementIndex::search_with_visibility`].
    pub fn search_masked(
        &self,
        tenant: &TenantScope,
        query: &str,
        query_embedding: Option<&[f32]>,
        visibility: &VisibilityBitset,
        limit: usize,
    ) -> GapResult<Vec<SearchHit>> {
        self.inner
            .search_with_visibility(tenant, query, query_embedding, visibility, limit)
    }
}

impl ElementSearch for BoundedElementIndex {
    fn embedding_model_id(&self) -> Option<&str> {
        self.inner.embedding_model_id()
    }

    fn element_count(&self) -> usize {
        self.inner.element_count()
    }

    fn search(
        &self,
        tenant: &TenantScope,
        query: &str,
        query_embedding: Option<&[f32]>,
        limit: usize,
    ) -> GapResult<Vec<SearchHit>> {
        self.inner.search(tenant, query, query_embedding, limit)
    }

    fn search_visible(
        &self,
        tenant: &TenantScope,
        query: &str,
        query_embedding: Option<&[f32]>,
        limit: usize,
        is_visible: &ElementVisibilityPredicate<'_>,
    ) -> GapResult<Vec<SearchHit>> {
        let mut bitset = VisibilityBitset::new_all_hidden(self.inner.element_count());
        for (meta, &doc_pos_opt) in self.meta.iter().zip(self.doc_positions.iter()) {
            let Some(doc_pos) = doc_pos_opt else {
                continue;
            };
            if is_visible(
                Some(meta.branch_uid),
                meta.operation_id.as_ref(),
                meta.root_type,
                &meta.field_name,
            ) {
                bitset.set(doc_pos, true);
            }
        }
        self.inner
            .search_with_visibility(tenant, query, query_embedding, &bitset, limit)
    }
}
