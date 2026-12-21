//! Bounded ML-free `ElementIndex` construction across federated peer catalogs, `<= 24`-token
//! `MetaSummary` truncation, and Cedar `VisibilityBitset` pre-rank masking (`FED-004`, `GQL-022`,
//! `INV-03`, `INV-05`, `ARC-002`).

use std::collections::BTreeMap;
use std::sync::Arc;

use gap_core::error::GapResult;
use gap_core::filters::BinaryFuse8Filter;
use gap_core::ids::{BranchUid, OperationId, TenantId, TenantScope};
use gap_core::snapshot::{BranchDescriptor, BranchStatus, OpKind, Snapshot, TrustTier};
use gap_core::traits::{ElementKind, ElementSearch, ElementVisibilityPredicate, SearchHit};
use gap_index::{
    ElementDoc, HybridElementIndex, HybridIndexConfig, VisibilityBitset, tokenize_identifier_aware,
};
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

/// Equivalence class key grouping indexed elements with identical `(branch_uid, root_type, trust)`
/// for fast bitwise `u64` visibility bitset construction (`OPT-009`, `INV-01`, `INV-04`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ElementVisibilityClass {
    /// Owning branch UID.
    pub branch_uid: BranchUid,
    /// Root GraphQL type (`Query`, `Mutation`, `Subscription`, `Task`).
    pub root_type: &'static str,
    /// Trust tier captured for the branch at index build time.
    pub trust: TrustTier,
}

#[derive(Debug, Clone)]
struct ClassBitmask {
    class: ElementVisibilityClass,
    first_word: usize,
    words: Vec<u64>,
}

/// Bounded ML-free discovery index wrapping [`HybridElementIndex`] with Cedar pre-rank
/// [`VisibilityBitset`] masking, per-class `u64` bitmasks (`OPT-009`), and per-branch
/// [`BinaryFuse8Filter`] negative-only term filters (`OPT-003`, `OPT-012`, `FED-004`, `INV-05`,
/// `ARC-002`).
#[derive(Debug, Clone)]
pub struct BoundedElementIndex {
    inner: HybridElementIndex,
    meta: Vec<IndexedElementMeta>,
    doc_positions: Vec<Option<usize>>,
    class_masks: Vec<ClassBitmask>,
    branch_term_filters: BTreeMap<BranchUid, BinaryFuse8Filter>,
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
        let mut branch_tokens: BTreeMap<BranchUid, Vec<String>> = BTreeMap::new();
        let mut dense_vector_count = 0usize;
        for (doc, m) in entries {
            if doc.embedding.is_some() {
                dense_vector_count = dense_vector_count.saturating_add(1);
            }
            let tok_buf = branch_tokens.entry(m.branch_uid).or_default();
            tok_buf.extend(tokenize_identifier_aware(&doc.name));
            tok_buf.extend(tokenize_identifier_aware(&doc.path));
            tok_buf.extend(tokenize_identifier_aware(&doc.text));
            for ex in &doc.examples {
                tok_buf.extend(tokenize_identifier_aware(ex));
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

        // Precompute compact per-`(branch_uid, root_type, trust)` bitmask slices (`OPT-009`).
        let mut class_positions: BTreeMap<ElementVisibilityClass, Vec<usize>> = BTreeMap::new();
        for (m, &doc_pos_opt) in meta.iter().zip(doc_positions.iter()) {
            if let Some(doc_pos) = doc_pos_opt {
                let class = ElementVisibilityClass {
                    branch_uid: m.branch_uid,
                    root_type: m.root_type,
                    trust: m.trust,
                };
                class_positions.entry(class).or_default().push(doc_pos);
            }
        }
        let class_masks: Vec<ClassBitmask> = class_positions
            .into_iter()
            .filter_map(|(class, positions)| {
                let first_pos = *positions.iter().min()?;
                let last_pos = *positions.iter().max()?;
                let first_word = first_pos / 64;
                let last_word = last_pos / 64;
                let mut words = vec![0_u64; last_word - first_word + 1];
                for pos in positions {
                    let word_idx = (pos / 64) - first_word;
                    if let Some(slot) = words.get_mut(word_idx) {
                        *slot |= 1_u64 << (pos % 64);
                    }
                }
                Some(ClassBitmask {
                    class,
                    first_word,
                    words,
                })
            })
            .collect();

        // Precompute per-branch immutable `BinaryFuse8Filter` term filters (`OPT-003`, `OPT-012`).
        let branch_term_filters: BTreeMap<BranchUid, BinaryFuse8Filter> = branch_tokens
            .into_iter()
            .map(|(uid, mut toks)| {
                toks.sort();
                toks.dedup();
                let slices: Vec<&[u8]> = toks.iter().map(|s| s.as_bytes()).collect();
                (uid, BinaryFuse8Filter::from_bytes_slice(&slices))
            })
            .collect();

        Ok(Self {
            inner,
            meta,
            doc_positions,
            class_masks,
            branch_term_filters,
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

    /// Computes a [`VisibilityBitset`] from the active branches in `snapshot` using precomputed
    /// per-`(branch_uid, root_type, trust)` `u64` bitmask words (`OPT-009`, `INV-01`, `INV-04`).
    ///
    /// Callers with arbitrary per-field Cedar predicates MUST continue using
    /// [`Self::build_visibility_bitset`].
    #[must_use]
    pub fn build_visibility_bitset_by_class<F>(
        &self,
        snapshot: &Snapshot,
        mut is_class_visible: F,
    ) -> VisibilityBitset
    where
        F: FnMut(BranchUid, &'static str, TrustTier) -> bool,
    {
        let total = self.inner.element_count();
        let mut words = vec![0_u64; total.div_ceil(64)];
        for mask in &self.class_masks {
            let Some(branch) = snapshot.branches.get(&mask.class.branch_uid) else {
                continue;
            };
            if branch.status != BranchStatus::Active {
                continue;
            }
            if !is_class_visible(
                mask.class.branch_uid,
                mask.class.root_type,
                mask.class.trust,
            ) {
                continue;
            }
            for (offset, &w) in mask.words.iter().enumerate() {
                if let Some(dst) = words.get_mut(mask.first_word + offset) {
                    *dst |= w;
                }
            }
        }
        VisibilityBitset::from_words(words, total)
    }

    /// Negative-only check reporting whether `branch_uid` might match **any** token in
    /// `query_tokens` (`OPT-001`, `OPT-003`, `OPT-012`).
    ///
    /// Guarantees 0% false negatives:
    /// - Returns `true` when `branch_uid` is unknown (no filter built for it).
    /// - Returns `true` when `query_tokens` yields no searchable sub-tokens.
    /// - Returns `true` if ANY tokenized query term hits the branch's [`BinaryFuse8Filter`],
    ///   matching partial-match BM25 semantics.
    /// - Returns `false` only when every query token is definitely absent from the branch.
    #[must_use]
    pub fn might_branch_match_terms(&self, branch_uid: BranchUid, query_tokens: &[&str]) -> bool {
        let Some(filter) = self.branch_term_filters.get(&branch_uid) else {
            return true;
        };
        if query_tokens.is_empty() {
            return true;
        }
        let mut saw_token = false;
        for &raw in query_tokens {
            if !raw.is_empty()
                && raw
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
            {
                saw_token = true;
                if filter.contains_bytes(raw.as_bytes()) {
                    return true;
                }
            } else {
                for tok in tokenize_identifier_aware(raw) {
                    saw_token = true;
                    if filter.contains_bytes(tok.as_bytes()) {
                        return true;
                    }
                }
            }
        }
        !saw_token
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

#[cfg(test)]
#[allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]
mod tests {
    use super::*;
    use gap_core::ids::{BranchId, GroupId};
    use gap_core::snapshot::{
        BranchLimits, Capabilities, CostHint, Endpoint, Example, OperationDescriptor, Protocol,
        SideEffect, SideEffectLevel,
    };

    fn make_branch(
        slug: &str,
        status: BranchStatus,
        trust: TrustTier,
        synopsis: &str,
        ops: Vec<(&str, OpKind, Vec<&str>)>,
    ) -> Arc<BranchDescriptor> {
        let uid = BranchUid::new_v7();
        let branch_id = BranchId::new(slug).expect("branch id");
        let operations = ops
            .into_iter()
            .map(|(name, kind, intents)| {
                Arc::new(OperationDescriptor {
                    id: OperationId::from_parts(&branch_id, name).expect("op id"),
                    group: GroupId::from_bytes([0_u8; 16]),
                    kind,
                    side_effect: SideEffect {
                        level: SideEffectLevel::None,
                        verified: true,
                        requires_approval: false,
                    },
                    idempotent: true,
                    cost: CostHint::default(),
                    desc_hash: [0xBB_u8; 32],
                    sdl: Arc::from(format!("{name}: String")),
                    examples: intents
                        .into_iter()
                        .map(|i| Example {
                            intent: i.to_owned(),
                            positive: true,
                            query_snippet: None,
                        })
                        .collect(),
                })
            })
            .collect();
        Arc::new(BranchDescriptor {
            id: branch_id,
            uid,
            protocol: Protocol::Custom,
            status,
            trust,
            endpoint: Endpoint {
                uri: format!("http://127.0.0.1:9200/{slug}"),
                transport: "http".to_owned(),
            },
            spec_hash: [0xAA_u8; 32],
            pinned_desc_hash: [0xBB_u8; 32],
            capabilities: Capabilities::default(),
            limits: BranchLimits::default(),
            synopsis: synopsis.to_owned(),
            operations,
            node_categories: Vec::new(),
            edge_predicates: Vec::new(),
            subgraph_query: false,
        })
    }

    fn make_snapshot(branches: &[Arc<BranchDescriptor>]) -> Snapshot {
        let mut snap = Snapshot::empty(1);
        for b in branches {
            snap.branches.insert(b.uid, Arc::clone(b));
        }
        snap
    }

    struct RootOnlyVisibility {
        allow_query: bool,
        allow_mutation: bool,
    }

    impl Visibility for RootOnlyVisibility {
        fn can_see_type(&self, _type_name: &str) -> bool {
            true
        }

        fn can_see_field(&self, parent_type: &str, _field_name: &str) -> bool {
            match parent_type {
                "Query" => self.allow_query,
                "Mutation" => self.allow_mutation,
                _ => false,
            }
        }
    }

    // spec: OPT-009
    #[test]
    fn opt_009_class_bitmask_visibility_matches_per_field_bit_for_bit() {
        let b1 = make_branch(
            "billing",
            BranchStatus::Active,
            TrustTier::T0,
            "Billing ledger operations",
            vec![
                ("getInvoice", OpKind::Query, vec!["fetch invoice"]),
                ("listInvoices", OpKind::Query, vec!["list invoices"]),
                ("refundInvoice", OpKind::Mutation, vec!["issue refund"]),
            ],
        );
        let b2 = make_branch(
            "warehouse",
            BranchStatus::Quarantined,
            TrustTier::T2,
            "Warehouse stock",
            vec![("getStock", OpKind::Query, vec!["fetch stock"])],
        );
        let b3 = make_branch(
            "shipping",
            BranchStatus::Active,
            TrustTier::T1,
            "Shipping labels",
            vec![
                ("createLabel", OpKind::Mutation, vec!["create label"]),
                ("trackParcel", OpKind::Query, vec!["track parcel"]),
            ],
        );
        let branches = vec![b1, b2, b3];
        let snap = make_snapshot(&branches);
        let index = BoundedElementIndex::build_from_branches(
            &branches,
            ElementIndexBuildConfig::default(),
            &BTreeMap::new(),
        )
        .expect("build index");

        for (allow_query, allow_mutation) in
            [(true, true), (true, false), (false, true), (false, false)]
        {
            let vis = RootOnlyVisibility {
                allow_query,
                allow_mutation,
            };
            let exact = index.build_visibility_bitset(&snap, &vis);
            let by_class =
                index.build_visibility_bitset_by_class(&snap, |_uid, root, _trust| match root {
                    "Query" => allow_query,
                    "Mutation" => allow_mutation,
                    _ => false,
                });
            assert_eq!(by_class, exact);
        }

        // Verify trust-tier filtering uses precomputed per-`(branch, root, trust)` masks.
        let t0_only = index
            .build_visibility_bitset_by_class(&snap, |_uid, _root, trust| trust == TrustTier::T0);
        assert_eq!(t0_only.visible_count(), 3);
    }

    // spec: OPT-003, OPT-012
    #[test]
    fn opt_003_opt_012_branch_binary_fuse_term_filter_zero_false_negatives() {
        let billing = make_branch(
            "billing",
            BranchStatus::Active,
            TrustTier::T1,
            "Customer billing ledger",
            vec![
                (
                    "getInvoice",
                    OpKind::Query,
                    vec!["lookup overdue statement"],
                ),
                ("refundCharge", OpKind::Mutation, vec!["reverse payment"]),
            ],
        );
        let inventory = make_branch(
            "inventory",
            BranchStatus::Active,
            TrustTier::T1,
            "Warehouse fulfillment",
            vec![("countPallets", OpKind::Query, vec!["scan barcode location"])],
        );
        let branches = vec![Arc::clone(&billing), Arc::clone(&inventory)];
        let index = BoundedElementIndex::build_from_branches(
            &branches,
            ElementIndexBuildConfig::default(),
            &BTreeMap::new(),
        )
        .expect("build index");

        // Every indexed token from name, path, summary, and positive examples must hit (0% FN).
        for token in [
            "get",
            "invoice",
            "query",
            "customer",
            "billing",
            "ledger",
            "lookup",
            "overdue",
            "statement",
            "refund",
            "charge",
            "mutation",
            "reverse",
            "payment",
        ] {
            assert!(
                index.might_branch_match_terms(billing.uid, &[token]),
                "false negative for billing token `{token}`"
            );
        }

        // Conservative OR: if ANY token matches, return true for partial-match BM25 safety.
        assert!(index.might_branch_match_terms(billing.uid, &["nonexistent_xyz", "invoice"]));
        // Mixed-case identifier token is normalized identically to the index.
        assert!(index.might_branch_match_terms(billing.uid, &["getInvoice"]));
        // Unknown branch always returns true (fail-safe 0% FN).
        assert!(index.might_branch_match_terms(BranchUid::new_v7(), &["anything"]));
        // Empty query returns true (conservative).
        assert!(index.might_branch_match_terms(billing.uid, &[]));

        // Absent disjoint terms should be rejected with overwhelming probability across samples.
        let mut rejected = 0_usize;
        for i in 0..100 {
            let probe = format!("absentprobe{i}");
            if !index.might_branch_match_terms(inventory.uid, &[probe.as_str()]) {
                rejected += 1;
            }
        }
        assert!(
            rejected >= 95,
            "expected BinaryFuse8Filter to reject >= 95/100 absent tokens, got {rejected}"
        );
    }
}
