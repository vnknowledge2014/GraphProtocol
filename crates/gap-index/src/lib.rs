//! ML-free hybrid element index (BM25, flat SIMD, HNSW, and reciprocal rank fusion) (`L1`).
#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]

pub mod quantize;
pub mod tree;

use std::cmp::Ordering;
use std::collections::{BinaryHeap, HashMap};

pub use gap_core::config::RetrievalMode;
use gap_core::error::{ErrorCode, GapError, GapResult};
pub use gap_core::hw_profile::VectorQuantMode;
use gap_core::hw_profile::{AdaptiveSelector, HardwareProfile, VectorStrategy};
use gap_core::ids::{BranchUid, OperationId, TenantId, TenantScope};
use gap_core::traits::{ElementKind, ElementSearch, ElementVisibilityPredicate, SearchHit};
pub use quantize::{BinaryVectorIndex, Sq8VectorIndex, dot_i8_16x};
pub use tree::{
    HierarchicalTreeIndex, MAX_TREE_DEPTH, MAX_TREE_SUMMARY_BYTES, OutlineEntry,
    StructuralQueryHooks, StructuralSearchHit, TextSpan, TreeEdge, TreeNode,
    truncate_summary_bytes,
};

/// Default threshold above which dense search switches from flat SIMD scan to HNSW (`RTE-001`, `RTE-006`).
pub const DEFAULT_HNSW_THRESHOLD: usize = 20_000;

/// Reciprocal rank fusion smoothing constant (`RTE-001`).
pub const RRF_K: f32 = 60.0;

/// Normalization denominator `(2 / (RRF_K + 1))` when fusing lexical + dense channels (`RTE-001`).
pub const RRF_TWO_CHANNEL_NORM: f32 = 2.0 / (RRF_K + 1.0);

/// Single-channel RRF normalization denominator (`1 / (RRF_K + 1)`).
pub const RRF_ONE_CHANNEL_NORM: f32 = 1.0 / (RRF_K + 1.0);

/// Default BM25 tuning and field weights (`RTE-004`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Bm25Config {
    /// Term-frequency saturation parameter (`1.2`).
    pub k1: f32,
    /// Document length normalization parameter (`0.75`).
    pub b: f32,
    /// Weight assigned to element name tokens (`3.0`).
    pub weight_name: f32,
    /// Weight assigned to path/type tokens (`2.0`).
    pub weight_path: f32,
    /// Weight assigned to description/text tokens (`1.0`).
    pub weight_text: f32,
    /// Weight assigned to example snippets (`1.5`).
    pub weight_examples: f32,
}

impl Default for Bm25Config {
    fn default() -> Self {
        Self {
            k1: 1.2,
            b: 0.75,
            weight_name: 3.0,
            weight_path: 2.0,
            weight_text: 1.0,
            weight_examples: 1.5,
        }
    }
}

/// HNSW graph construction and query parameters (`RTE-001`, `RTE-006`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HnswConfig {
    /// Maximum out-degree for upper layers (`M = 16`).
    pub m: usize,
    /// Maximum out-degree for base layer `0` (`M_max0 = 32`).
    pub m_max0: usize,
    /// Beam width during index construction (`200`).
    pub ef_construction: usize,
    /// Beam width during query search (`64`).
    pub ef_search: usize,
}

impl Default for HnswConfig {
    fn default() -> Self {
        Self {
            m: 16,
            m_max0: 32,
            ef_construction: 200,
            ef_search: 64,
        }
    }
}

/// Configuration for building a [`HybridElementIndex`].
#[derive(Debug, Clone, PartialEq)]
pub struct HybridIndexConfig {
    /// Pinned embedding model identifier associated with dense vectors (`RTE-002`).
    pub embedding_model_id: Option<String>,
    /// Vector count above which dense search switches from [`FlatVectorIndex`] to [`HnswIndex`].
    pub hnsw_threshold: usize,
    /// BM25 scoring configuration.
    pub bm25: Bm25Config,
    /// HNSW configuration used when `vector_count > hnsw_threshold`.
    pub hnsw: HnswConfig,
    /// Multiplier for per-channel candidate count before RRF fusion.
    pub rrf_candidate_multiplier: usize,
    /// Minimum per-channel candidate pool before RRF fusion.
    pub rrf_min_candidates: usize,
    /// Vector quantization strategy selection mode (`OPT-010`).
    pub quantization: VectorQuantMode,
}

impl Default for HybridIndexConfig {
    fn default() -> Self {
        Self {
            embedding_model_id: None,
            hnsw_threshold: DEFAULT_HNSW_THRESHOLD,
            bm25: Bm25Config::default(),
            hnsw: HnswConfig::default(),
            rrf_candidate_multiplier: 4,
            rrf_min_candidates: 64,
            quantization: VectorQuantMode::Auto,
        }
    }
}

/// Schema/catalog element document indexed by [`HybridElementIndex`].
#[derive(Debug, Clone, PartialEq)]
pub struct ElementDoc {
    /// Tenant owning this element (`INV-09`).
    pub tenant: TenantId,
    /// Globally unique element identifier within `(tenant)` used as canonical sort key (`RTE-010`).
    pub element_id: String,
    /// Element classification (`Operation`, `Type`, `Field`, `NodeCategory`, `Example`).
    pub kind: ElementKind,
    /// Owning branch UID, when scoped to a branch.
    pub branch_uid: Option<BranchUid>,
    /// Associated operation ID, when `kind == ElementKind::Operation`.
    pub operation_id: Option<OperationId>,
    /// Primary identifier name (`weight = 3.0`).
    pub name: String,
    /// Structural path / parent type chain (`weight = 2.0`).
    pub path: String,
    /// Natural-language summary/description (`weight = 1.0`).
    pub text: String,
    /// Usage/query examples (`weight = 1.5`).
    pub examples: Vec<String>,
    /// Optional dense vector embedding (normalized on index build if non-zero).
    pub embedding: Option<Vec<f32>>,
}

impl ElementDoc {
    /// Constructs a new [`ElementDoc`] under [`TenantId::default_tenant`].
    #[must_use]
    pub fn new(element_id: impl Into<String>, kind: ElementKind, name: impl Into<String>) -> Self {
        Self {
            tenant: TenantId::default_tenant(),
            element_id: element_id.into(),
            kind,
            branch_uid: None,
            operation_id: None,
            name: name.into(),
            path: String::new(),
            text: String::new(),
            examples: Vec::new(),
            embedding: None,
        }
    }

    /// Sets the owning tenant (`INV-09`).
    #[must_use]
    pub fn with_tenant(mut self, tenant: TenantId) -> Self {
        self.tenant = tenant;
        self
    }

    /// Sets the owning branch UID.
    #[must_use]
    pub fn with_branch_uid(mut self, branch_uid: BranchUid) -> Self {
        self.branch_uid = Some(branch_uid);
        self
    }

    /// Sets the operation identifier.
    #[must_use]
    pub fn with_operation_id(mut self, operation_id: OperationId) -> Self {
        self.operation_id = Some(operation_id);
        self
    }

    /// Sets the structural path (`weight = 2.0`).
    #[must_use]
    pub fn with_path(mut self, path: impl Into<String>) -> Self {
        self.path = path.into();
        self
    }

    /// Sets the description text (`weight = 1.0`).
    #[must_use]
    pub fn with_text(mut self, text: impl Into<String>) -> Self {
        self.text = text.into();
        self
    }

    /// Sets example strings (`weight = 1.5`).
    #[must_use]
    pub fn with_examples(mut self, examples: Vec<String>) -> Self {
        self.examples = examples;
        self
    }

    /// Sets the dense embedding vector.
    #[must_use]
    pub fn with_embedding(mut self, embedding: Vec<f32>) -> Self {
        self.embedding = Some(embedding);
        self
    }
}

/// Bit-packed per-element visibility mask checked *during* search (`RTE-005`, `INV-05`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VisibilityBitset {
    words: Vec<u64>,
    len: usize,
    visible_count: usize,
}

impl VisibilityBitset {
    /// Creates a bitset of `len` elements with all bits set visible (`true`).
    #[must_use]
    pub fn new_all_visible(len: usize) -> Self {
        let word_count = len.div_ceil(64);
        let mut words = vec![u64::MAX; word_count];
        let rem = len % 64;
        if rem != 0
            && let Some(last) = words.last_mut()
        {
            *last = (1_u64 << rem) - 1;
        }
        Self {
            words,
            len,
            visible_count: len,
        }
    }

    /// Creates a bitset of `len` elements with all bits hidden (`false`).
    #[must_use]
    pub fn new_all_hidden(len: usize) -> Self {
        let word_count = len.div_ceil(64);
        Self {
            words: vec![0_u64; word_count],
            len,
            visible_count: 0,
        }
    }

    /// Builds a [`VisibilityBitset`] from explicit boolean flags.
    #[must_use]
    pub fn from_bools(flags: &[bool]) -> Self {
        let mut set = Self::new_all_hidden(flags.len());
        for (idx, &flag) in flags.iter().enumerate() {
            if flag {
                set.set(idx, true);
            }
        }
        set
    }

    /// Builds a [`VisibilityBitset`] directly from packed `u64` words (`OPT-009`).
    ///
    /// Trailing bits past `len` are masked off and `visible_count` is recomputed via `count_ones`.
    #[must_use]
    pub fn from_words(mut words: Vec<u64>, len: usize) -> Self {
        let word_count = len.div_ceil(64);
        words.resize(word_count, 0_u64);
        let rem = len % 64;
        if rem != 0
            && let Some(last) = words.last_mut()
        {
            *last &= (1_u64 << rem) - 1;
        }
        let visible_count: usize = words.iter().map(|w| w.count_ones() as usize).sum();
        Self {
            words,
            len,
            visible_count,
        }
    }

    /// Sets visibility for `index`; out-of-bounds indices are safely ignored.
    pub fn set(&mut self, index: usize, visible: bool) {
        if index >= self.len {
            return;
        }
        let word_idx = index / 64;
        let mask = 1_u64 << (index % 64);
        if let Some(word) = self.words.get_mut(word_idx) {
            let currently_visible = (*word & mask) != 0;
            if visible && !currently_visible {
                *word |= mask;
                self.visible_count = self.visible_count.saturating_add(1);
            } else if !visible && currently_visible {
                *word &= !mask;
                self.visible_count = self.visible_count.saturating_sub(1);
            }
        }
    }

    /// Returns `true` iff element `index` is within bounds and visible.
    #[must_use]
    #[inline]
    pub fn is_visible(&self, index: usize) -> bool {
        if index >= self.len {
            return false;
        }
        let word_idx = index / 64;
        let mask = 1_u64 << (index % 64);
        self.words
            .get(word_idx)
            .is_some_and(|word| (*word & mask) != 0)
    }

    /// Number of elements tracked by this bitset.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if `len == 0`.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Count of elements currently marked visible.
    #[must_use]
    pub const fn visible_count(&self) -> usize {
        self.visible_count
    }
}

/// Identifier-aware tokenizer splitting `snake_case`, `camelCase`, `PascalCase`, `kebab-case`,
/// dot paths, and acronym runs into lowercased tokens (`RTE-003`).
#[must_use]
pub fn tokenize_identifier_aware(input: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    for segment in input.split(|c: char| !c.is_alphanumeric()) {
        if segment.is_empty() {
            continue;
        }
        split_camel_into(segment, &mut tokens);
    }
    tokens
}

fn split_camel_into(segment: &str, out: &mut Vec<String>) {
    let chars: Vec<char> = segment.chars().collect();
    if chars.is_empty() {
        return;
    }

    let mut current = String::new();
    for (idx, &ch) in chars.iter().enumerate() {
        if idx > 0 {
            let prev = chars[idx - 1];
            let next = chars.get(idx + 1).copied();
            let boundary = (ch.is_uppercase() && (prev.is_lowercase() || prev.is_numeric()))
                || (ch.is_uppercase()
                    && prev.is_uppercase()
                    && next.is_some_and(char::is_lowercase));
            if boundary && !current.is_empty() {
                out.push(std::mem::take(&mut current));
            }
        }
        for lower in ch.to_lowercase() {
            current.push(lower);
        }
    }
    if !current.is_empty() {
        out.push(current);
    }
}

/// Computes an 8-lane unrolled SIMD-friendly dot product between equal-length `f32` slices (`RTE-006`).
///
/// Missing lanes beyond the shorter slice length contribute `0.0`.
#[must_use]
#[inline]
pub fn dot_product_8x(a: &[f32], b: &[f32]) -> f32 {
    let len = a.len().min(b.len());
    let a = &a[..len];
    let b = &b[..len];

    let mut acc = [0.0_f32; 8];
    let (chunks_a, rem_a) = a.as_chunks::<8>();
    let (chunks_b, rem_b) = b.as_chunks::<8>();

    for (ca, cb) in chunks_a.iter().zip(chunks_b.iter()) {
        acc[0] += ca[0] * cb[0];
        acc[1] += ca[1] * cb[1];
        acc[2] += ca[2] * cb[2];
        acc[3] += ca[3] * cb[3];
        acc[4] += ca[4] * cb[4];
        acc[5] += ca[5] * cb[5];
        acc[6] += ca[6] * cb[6];
        acc[7] += ca[7] * cb[7];
    }

    let mut tail = 0.0_f32;
    for (x, y) in rem_a.iter().zip(rem_b.iter()) {
        tail += x * y;
    }

    acc[0] + acc[1] + acc[2] + acc[3] + acc[4] + acc[5] + acc[6] + acc[7] + tail
}

/// Normalizes a vector in-place to unit L2 norm if its norm is strictly positive.
///
/// Accumulates squared norm in `f64` to avoid `f32` overflow/underflow on large finite entries.
/// Returns `Err` if any entry is non-finite.
pub fn normalize_l2(vec: &mut [f32]) -> GapResult<()> {
    if vec.iter().any(|v| !v.is_finite()) {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            "vector contains non-finite value",
        ));
    }
    let norm_sq: f64 = vec.iter().map(|&v| f64::from(v) * f64::from(v)).sum();
    if norm_sq > 0.0 && norm_sq.is_finite() {
        let inv_norm = 1.0_f64 / norm_sq.sqrt();
        for x in vec.iter_mut() {
            let scaled = (f64::from(*x) * inv_norm) as f32;
            *x = if scaled == 0.0 { 0.0 } else { scaled };
        }
    }
    Ok(())
}

fn validate_bm25_config(cfg: &Bm25Config) -> GapResult<()> {
    if !cfg.k1.is_finite() || cfg.k1 < 0.0 {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            "Bm25Config.k1 must be finite and >= 0.0",
        ));
    }
    if !cfg.b.is_finite() || !(0.0..=1.0).contains(&cfg.b) {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            "Bm25Config.b must be finite and within [0.0, 1.0]",
        ));
    }
    for (name, w) in [
        ("weight_name", cfg.weight_name),
        ("weight_path", cfg.weight_path),
        ("weight_text", cfg.weight_text),
        ("weight_examples", cfg.weight_examples),
    ] {
        if !w.is_finite() || w < 0.0 {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                format!("Bm25Config.{name} must be finite and >= 0.0"),
            ));
        }
    }
    Ok(())
}

fn cmp_f32_desc_nan_last(a: f32, b: f32) -> Ordering {
    match (a.is_nan(), b.is_nan()) {
        (true, true) => Ordering::Equal,
        (true, false) => Ordering::Greater,
        (false, true) => Ordering::Less,
        (false, false) => b.total_cmp(&a),
    }
}

fn cmp_f32_asc_nan_first(a: f32, b: f32) -> Ordering {
    match (a.is_nan(), b.is_nan()) {
        (true, true) => Ordering::Equal,
        (true, false) => Ordering::Less,
        (false, true) => Ordering::Greater,
        (false, false) => a.total_cmp(&b),
    }
}

/// Number of postings grouped into each Block-Max WAND upper-bound block (`OPT-010`).
pub const BMW_BLOCK_SIZE: usize = 128;

#[derive(Debug, Clone, PartialEq)]
struct Posting {
    doc_id: usize,
    weighted_tf: f32,
}

#[derive(Debug, Clone, Copy, PartialEq)]
struct PostingBlock {
    start: usize,
    end: usize,
    max_doc_id: usize,
    max_score: f32,
}

#[derive(Debug, Clone)]
struct PostingList {
    postings: Vec<Posting>,
    blocks: Vec<PostingBlock>,
    idf: f32,
    max_score: f32,
}

#[derive(Debug, Clone, PartialEq)]
struct RankedDoc {
    doc_id: usize,
    score: f32,
    tie_key: String,
}

impl RankedDoc {
    fn better_than(&self, other: &Self) -> bool {
        match cmp_f32_desc_nan_last(self.score, other.score) {
            Ordering::Less => true,
            Ordering::Greater => false,
            Ordering::Equal => self.tie_key < other.tie_key,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct WorstRankedDoc<'a> {
    doc_id: usize,
    score: f32,
    tie_key: &'a str,
}

impl WorstRankedDoc<'_> {
    #[inline]
    fn better_than(&self, other: &Self) -> bool {
        match cmp_f32_desc_nan_last(self.score, other.score) {
            Ordering::Less => true,
            Ordering::Greater => false,
            Ordering::Equal => self.tie_key < other.tie_key,
        }
    }
}

impl PartialEq for WorstRankedDoc<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.doc_id == other.doc_id && self.score.to_bits() == other.score.to_bits()
    }
}
impl Eq for WorstRankedDoc<'_> {}

impl Ord for WorstRankedDoc<'_> {
    fn cmp(&self, other: &Self) -> Ordering {
        if self.better_than(other) {
            Ordering::Less
        } else if other.better_than(self) {
            Ordering::Greater
        } else {
            Ordering::Equal
        }
    }
}
impl PartialOrd for WorstRankedDoc<'_> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[inline]
fn offer_top_k_doc<'a>(
    heap: &mut BinaryHeap<WorstRankedDoc<'a>>,
    limit: usize,
    cand: WorstRankedDoc<'a>,
) {
    if limit == 0 {
        return;
    }
    if heap.len() < limit {
        heap.push(cand);
    } else if let Some(worst) = heap.peek()
        && cand.better_than(worst)
    {
        let _ = heap.pop();
        heap.push(cand);
    }
}

#[inline]
fn ub_with_eps(upper_bound: f32) -> f32 {
    if !upper_bound.is_finite() {
        return f32::INFINITY;
    }
    upper_bound * (1.0 + 1e-5) + 1e-5
}

struct BmwCursor<'a> {
    term_idx: usize,
    list: &'a PostingList,
    q_mult: f32,
    term_ub: f32,
    pos: usize,
    block_idx: usize,
}

impl<'a> BmwCursor<'a> {
    fn new(term_idx: usize, list: &'a PostingList, q_mult: f32) -> Self {
        Self {
            term_idx,
            list,
            q_mult,
            term_ub: list.max_score * q_mult,
            pos: 0,
            block_idx: 0,
        }
    }

    #[inline]
    fn cur_doc(&self) -> Option<usize> {
        self.list.postings.get(self.pos).map(|p| p.doc_id)
    }

    #[inline]
    fn cur_posting(&self) -> Option<&'a Posting> {
        self.list.postings.get(self.pos)
    }

    #[inline]
    fn cur_block_ub(&self) -> f32 {
        self.list
            .blocks
            .get(self.block_idx)
            .map_or(0.0, |b| b.max_score * self.q_mult)
    }

    fn covering_block_info(&self, target_doc: usize) -> Option<(usize, f32)> {
        let mut bi = self.block_idx;
        while let Some(block) = self.list.blocks.get(bi) {
            if block.max_doc_id >= target_doc {
                return Some((block.max_doc_id, block.max_score * self.q_mult));
            }
            bi += 1;
        }
        None
    }

    fn advance_to(&mut self, target_doc: usize) {
        if self.pos >= self.list.postings.len() {
            return;
        }
        if self.list.postings[self.pos].doc_id >= target_doc {
            return;
        }
        while self.block_idx < self.list.blocks.len()
            && self.list.blocks[self.block_idx].max_doc_id < target_doc
        {
            self.block_idx += 1;
        }
        let Some(block) = self.list.blocks.get(self.block_idx) else {
            self.pos = self.list.postings.len();
            return;
        };
        if self.pos < block.start {
            self.pos = block.start;
        }
        let slice = &self.list.postings[self.pos..block.end];
        let rel = slice.partition_point(|p| p.doc_id < target_doc);
        self.pos += rel;
    }
}

/// Borrowed input tuple `(tenant, element_id, name, path, text, examples)` for [`Bm25Index::build`].
pub type Bm25InputRow<'a> = (
    &'a TenantId,
    &'a str,
    &'a str,
    &'a str,
    &'a str,
    &'a [String],
);

#[derive(Debug, Clone)]
struct TenantBm25Stats {
    doc_count: usize,
    avg_dl: f32,
    postings: HashMap<String, PostingList>,
}

/// Tenant-partitioned inverted BM25 index over identifier-tokenized weighted element fields with
/// Block-Max WAND (`128`-doc blocks) upper-bound pruning (`RTE-004`, `OPT-010`, `INV-09`).
#[derive(Debug, Clone)]
pub struct Bm25Index {
    config: Bm25Config,
    doc_lengths: Vec<f32>,
    doc_ids_canonical: Vec<String>,
    by_tenant: HashMap<TenantId, TenantBm25Stats>,
}

impl Bm25Index {
    /// Builds a tenant-partitioned [`Bm25Index`] over canonically ordered docs so tenant corpus
    /// statistics (`doc_count`, `df`, `avg_dl`) never leak across tenants (`INV-09`).
    #[must_use]
    pub fn build(docs: &[Bm25InputRow<'_>], config: Bm25Config) -> Self {
        let safe_cfg = if validate_bm25_config(&config).is_ok() {
            config
        } else {
            Bm25Config {
                k1: if config.k1.is_finite() && config.k1 >= 0.0 {
                    config.k1
                } else {
                    Bm25Config::default().k1
                },
                b: if config.b.is_finite() && (0.0..=1.0).contains(&config.b) {
                    config.b
                } else {
                    Bm25Config::default().b
                },
                weight_name: if config.weight_name.is_finite() && config.weight_name >= 0.0 {
                    config.weight_name
                } else {
                    0.0
                },
                weight_path: if config.weight_path.is_finite() && config.weight_path >= 0.0 {
                    config.weight_path
                } else {
                    0.0
                },
                weight_text: if config.weight_text.is_finite() && config.weight_text >= 0.0 {
                    config.weight_text
                } else {
                    0.0
                },
                weight_examples: if config.weight_examples.is_finite()
                    && config.weight_examples >= 0.0
                {
                    config.weight_examples
                } else {
                    0.0
                },
            }
        };
        let doc_count = docs.len();
        let mut doc_lengths = Vec::with_capacity(doc_count);
        let mut doc_ids_canonical = Vec::with_capacity(doc_count);
        #[derive(Default)]
        struct TenantBm25Acc {
            doc_count: usize,
            total_dl: f32,
            postings: HashMap<String, Vec<Posting>>,
        }
        let mut tenant_postings: HashMap<TenantId, TenantBm25Acc> = HashMap::new();

        for (doc_id, &(tenant, element_id, name, path, text, examples)) in docs.iter().enumerate() {
            let mut tf_map: HashMap<String, f32> = HashMap::new();
            Self::accumulate_field(&mut tf_map, name, safe_cfg.weight_name);
            Self::accumulate_field(&mut tf_map, path, safe_cfg.weight_path);
            Self::accumulate_field(&mut tf_map, text, safe_cfg.weight_text);
            for ex in examples {
                Self::accumulate_field(&mut tf_map, ex, safe_cfg.weight_examples);
            }

            let mut dl = 0.0_f32;
            // Sort terms so postings build sequence is canonical.
            let mut terms: Vec<(String, f32)> = tf_map.into_iter().collect();
            terms.sort_by(|a, b| a.0.cmp(&b.0));

            let entry = tenant_postings.entry(tenant.clone()).or_default();
            for (term, weighted_tf) in terms {
                dl += weighted_tf;
                entry.postings.entry(term).or_default().push(Posting {
                    doc_id,
                    weighted_tf,
                });
            }
            entry.doc_count += 1;
            entry.total_dl += dl;

            doc_lengths.push(dl);
            doc_ids_canonical.push(element_id.to_owned());
        }

        let by_tenant = tenant_postings
            .into_iter()
            .map(|(tenant, acc)| {
                let avg_dl = if acc.doc_count == 0 {
                    1.0
                } else {
                    (acc.total_dl / acc.doc_count as f32).max(1e-6)
                };
                let n = acc.doc_count as f32;
                let postings = acc
                    .postings
                    .into_iter()
                    .map(|(term, list)| {
                        let df = list.len() as f32;
                        let idf = (((n - df + 0.5) / (df + 0.5)) + 1.0).ln();
                        let mut blocks = Vec::with_capacity(list.len().div_ceil(BMW_BLOCK_SIZE));
                        let mut term_max = 0.0_f32;
                        let mut start = 0_usize;
                        while start < list.len() {
                            let end = (start + BMW_BLOCK_SIZE).min(list.len());
                            let mut block_max = 0.0_f32;
                            for p in &list[start..end] {
                                let dl = doc_lengths.get(p.doc_id).copied().unwrap_or(avg_dl);
                                let norm = 1.0 - safe_cfg.b + safe_cfg.b * (dl / avg_dl);
                                let denom = p.weighted_tf + safe_cfg.k1 * norm.max(1e-6);
                                let score = idf * ((p.weighted_tf * (safe_cfg.k1 + 1.0)) / denom);
                                if score > block_max {
                                    block_max = score;
                                }
                            }
                            if block_max > term_max {
                                term_max = block_max;
                            }
                            blocks.push(PostingBlock {
                                start,
                                end,
                                max_doc_id: list[end - 1].doc_id,
                                max_score: block_max,
                            });
                            start = end;
                        }
                        (
                            term,
                            PostingList {
                                postings: list,
                                blocks,
                                idf,
                                max_score: term_max,
                            },
                        )
                    })
                    .collect();
                (
                    tenant,
                    TenantBm25Stats {
                        doc_count: acc.doc_count,
                        avg_dl,
                        postings,
                    },
                )
            })
            .collect();

        Self {
            config: safe_cfg,
            doc_lengths,
            doc_ids_canonical,
            by_tenant,
        }
    }

    fn accumulate_field(tf_map: &mut HashMap<String, f32>, input: &str, weight: f32) {
        if !weight.is_finite() || weight <= 0.0 || input.is_empty() {
            return;
        }
        for tok in tokenize_identifier_aware(input) {
            *tf_map.entry(tok).or_insert(0.0) += weight;
        }
    }

    /// Returns the total number of Block-Max WAND posting blocks across all tenants (`OPT-010`).
    #[must_use]
    pub fn total_blocks(&self) -> usize {
        self.by_tenant
            .values()
            .flat_map(|t| t.postings.values())
            .map(|pl| pl.blocks.len())
            .sum()
    }

    fn prepare_query_terms(query: &str) -> Vec<(String, usize)> {
        let query_tokens = tokenize_identifier_aware(query);
        if query_tokens.is_empty() {
            return Vec::new();
        }
        let mut q_tf: HashMap<String, usize> = HashMap::new();
        for tok in query_tokens {
            *q_tf.entry(tok).or_insert(0) += 1;
        }
        let mut unique_q: Vec<(String, usize)> = q_tf.into_iter().collect();
        unique_q.sort_by(|a, b| a.0.cmp(&b.0));
        unique_q
    }

    #[inline]
    fn term_score(
        &self,
        list: &PostingList,
        avg_dl: f32,
        doc_id: usize,
        tf: f32,
        q_mult: f32,
    ) -> f32 {
        let dl = self.doc_lengths.get(doc_id).copied().unwrap_or(avg_dl);
        let norm = 1.0 - self.config.b + self.config.b * (dl / avg_dl);
        let denom = tf + self.config.k1 * norm.max(1e-6);
        list.idf * ((tf * (self.config.k1 + 1.0)) / denom) * q_mult
    }

    /// Searches BM25 postings using Block-Max WAND threshold-pruned Top-`k` traversal (`OPT-010`),
    /// strictly tenant-scoped (`INV-09`) with `visibility` masking *during* traversal (`RTE-005`,
    /// `INV-05`).
    #[must_use]
    pub fn search(
        &self,
        tenant: &TenantId,
        query: &str,
        visibility: &VisibilityBitset,
        limit: usize,
    ) -> Vec<(usize, f32)> {
        self.search_bmw(tenant, query, visibility, limit)
    }

    /// Block-Max WAND BM25 search returning exact same top-`k` scores and deterministic tie order
    /// as [`Self::search_exhaustive`] (`OPT-010`).
    #[must_use]
    pub fn search_bmw(
        &self,
        tenant: &TenantId,
        query: &str,
        visibility: &VisibilityBitset,
        limit: usize,
    ) -> Vec<(usize, f32)> {
        if limit == 0 || visibility.visible_count() == 0 {
            return Vec::new();
        }
        let Some(t_stats) = self.by_tenant.get(tenant) else {
            return Vec::new();
        };
        if t_stats.doc_count == 0 {
            return Vec::new();
        }
        let unique_q = Self::prepare_query_terms(query);
        if unique_q.is_empty() {
            return Vec::new();
        }

        let avg_dl = t_stats.avg_dl;
        let mut cursors: Vec<BmwCursor<'_>> = Vec::with_capacity(unique_q.len());
        for (term_idx, (term, q_count)) in unique_q.iter().enumerate() {
            if let Some(list) = t_stats.postings.get(term)
                && !list.postings.is_empty()
            {
                cursors.push(BmwCursor::new(term_idx, list, *q_count as f32));
            }
        }
        if cursors.is_empty() {
            return Vec::new();
        }

        let mut top_k: BinaryHeap<WorstRankedDoc<'_>> = BinaryHeap::with_capacity(limit.min(256));
        let mut matched_indices: Vec<usize> = Vec::with_capacity(cursors.len());

        loop {
            cursors.retain(|c| c.cur_doc().is_some());
            if cursors.is_empty() {
                break;
            }
            cursors.sort_by_key(|c| c.cur_doc().unwrap_or(usize::MAX));

            let has_full_heap = top_k.len() >= limit;
            let threshold = top_k.peek().map_or(f32::NEG_INFINITY, |w| w.score);

            let pivot = if !has_full_heap {
                0_usize
            } else {
                let mut acc_ub = 0.0_f32;
                let mut found = None;
                for (i, c) in cursors.iter().enumerate() {
                    acc_ub += c.term_ub;
                    if ub_with_eps(acc_ub) >= threshold {
                        found = Some(i);
                        break;
                    }
                }
                let Some(p) = found else {
                    break;
                };
                p
            };

            let Some(pivot_doc) = cursors[pivot].cur_doc() else {
                break;
            };
            // Extend pivot across all cursors currently positioned at `pivot_doc` so `cursors[pivot+1..]`
            // strictly exceed `pivot_doc`.
            let mut end_pivot = pivot;
            while end_pivot + 1 < cursors.len()
                && cursors[end_pivot + 1].cur_doc() == Some(pivot_doc)
            {
                end_pivot += 1;
            }

            if cursors[0].cur_doc() == Some(pivot_doc) {
                let block_ub: f32 = cursors[..=end_pivot]
                    .iter()
                    .map(BmwCursor::cur_block_ub)
                    .sum();
                if visibility.is_visible(pivot_doc)
                    && (!has_full_heap || ub_with_eps(block_ub) >= threshold)
                    && let Some(tie_key) = self.doc_ids_canonical.get(pivot_doc)
                {
                    // Sum matching term scores in ascending `term_idx` order for bit-exact parity
                    // with `search_exhaustive`.
                    matched_indices.clear();
                    for idx in 0..=end_pivot {
                        matched_indices.push(idx);
                    }
                    matched_indices.sort_by_key(|&idx| cursors[idx].term_idx);
                    let mut score = 0.0_f32;
                    for &idx in &matched_indices {
                        let c = &cursors[idx];
                        if let Some(p) = c.cur_posting() {
                            score +=
                                self.term_score(c.list, avg_dl, pivot_doc, p.weighted_tf, c.q_mult);
                        }
                    }
                    offer_top_k_doc(
                        &mut top_k,
                        limit,
                        WorstRankedDoc {
                            doc_id: pivot_doc,
                            score,
                            tie_key: tie_key.as_str(),
                        },
                    );
                }
                let next_doc = pivot_doc.saturating_add(1);
                for c in &mut cursors[..=end_pivot] {
                    c.advance_to(next_doc);
                }
            } else {
                // Evaluate Block-Max upper bound at `pivot_doc` across cursors `0..=end_pivot`.
                let mut bm_sum = 0.0_f32;
                let mut block_limit = usize::MAX;
                for c in &cursors[..=end_pivot] {
                    if let Some((b_max_doc, b_ub)) = c.covering_block_info(pivot_doc) {
                        bm_sum += b_ub;
                        if b_max_doc < block_limit {
                            block_limit = b_max_doc;
                        }
                    }
                }
                if has_full_heap && ub_with_eps(bm_sum) < threshold {
                    let next_list_doc = cursors
                        .get(end_pivot + 1)
                        .and_then(BmwCursor::cur_doc)
                        .unwrap_or(usize::MAX);
                    let skip_target = block_limit.saturating_add(1).min(next_list_doc);
                    for c in &mut cursors[..=end_pivot] {
                        c.advance_to(skip_target);
                    }
                } else {
                    // Advance the longest posting list strictly before `pivot_doc` to `pivot_doc`.
                    let mut advance_idx = 0_usize;
                    let mut longest_len = 0_usize;
                    for (i, c) in cursors[..pivot].iter().enumerate() {
                        if c.cur_doc().is_some_and(|d| d < pivot_doc)
                            && c.list.postings.len() >= longest_len
                        {
                            longest_len = c.list.postings.len();
                            advance_idx = i;
                        }
                    }
                    cursors[advance_idx].advance_to(pivot_doc);
                }
            }
        }

        let mut ranked = top_k.into_vec();
        ranked.sort_by(|a, b| {
            if a.better_than(b) {
                Ordering::Less
            } else if b.better_than(a) {
                Ordering::Greater
            } else {
                Ordering::Equal
            }
        });
        ranked.into_iter().map(|r| (r.doc_id, r.score)).collect()
    }

    /// Exhaustive BM25 posting scan retained for exact parity tests and benchmarking (`OPT-010`).
    #[must_use]
    pub fn search_exhaustive(
        &self,
        tenant: &TenantId,
        query: &str,
        visibility: &VisibilityBitset,
        limit: usize,
    ) -> Vec<(usize, f32)> {
        if limit == 0 || visibility.visible_count() == 0 {
            return Vec::new();
        }
        let Some(t_stats) = self.by_tenant.get(tenant) else {
            return Vec::new();
        };
        if t_stats.doc_count == 0 {
            return Vec::new();
        }
        let unique_q = Self::prepare_query_terms(query);
        if unique_q.is_empty() {
            return Vec::new();
        }

        let avg_dl = t_stats.avg_dl;
        let mut scores: HashMap<usize, f32> = HashMap::new();

        for (term, q_count) in unique_q {
            let Some(list) = t_stats.postings.get(&term) else {
                continue;
            };
            let q_mult = q_count as f32;

            for posting in &list.postings {
                let doc_id = posting.doc_id;
                if !visibility.is_visible(doc_id) {
                    continue;
                }
                let term_score = self.term_score(list, avg_dl, doc_id, posting.weighted_tf, q_mult);
                *scores.entry(doc_id).or_insert(0.0) += term_score;
            }
        }

        let mut ranked: Vec<RankedDoc> = scores
            .into_iter()
            .filter_map(|(doc_id, score)| {
                let tie_key = self.doc_ids_canonical.get(doc_id)?.clone();
                Some(RankedDoc {
                    doc_id,
                    score,
                    tie_key,
                })
            })
            .collect();

        ranked.sort_by(|a, b| {
            if a.better_than(b) {
                Ordering::Less
            } else if b.better_than(a) {
                Ordering::Greater
            } else {
                Ordering::Equal
            }
        });
        ranked.truncate(limit);
        ranked.into_iter().map(|r| (r.doc_id, r.score)).collect()
    }
}

/// Flat exact cosine-similarity vector index (`<= 20_000` vectors, `RTE-006`).
#[derive(Debug, Clone)]
pub struct FlatVectorIndex {
    dim: usize,
    vectors: Vec<f32>,
    doc_ids: Vec<usize>,
    tie_keys: Vec<String>,
    tenants: Vec<TenantId>,
}

impl FlatVectorIndex {
    /// Constructs a [`FlatVectorIndex`] from normalized dense vectors mapped to canonical `doc_id`s.
    pub fn build(dim: usize, entries: Vec<(usize, TenantId, String, Vec<f32>)>) -> GapResult<Self> {
        if dim == 0 && !entries.is_empty() {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                "dense index dimension must be > 0",
            ));
        }
        let total_floats = entries.len().checked_mul(dim).ok_or_else(|| {
            GapError::new(
                ErrorCode::ValidationError,
                "flat vector index buffer size overflow",
            )
        })?;
        let mut vectors = Vec::with_capacity(total_floats);
        let mut doc_ids = Vec::with_capacity(entries.len());
        let mut tie_keys = Vec::with_capacity(entries.len());
        let mut tenants = Vec::with_capacity(entries.len());

        for (doc_id, tenant, tie_key, mut vec) in entries {
            if vec.len() != dim {
                return Err(GapError::new(
                    ErrorCode::ValidationError,
                    format!(
                        "embedding dimension mismatch for `{tie_key}`: expected {dim}, got {}",
                        vec.len()
                    ),
                ));
            }
            normalize_l2(&mut vec)?;
            vectors.extend_from_slice(&vec);
            doc_ids.push(doc_id);
            tie_keys.push(tie_key);
            tenants.push(tenant);
        }

        Ok(Self {
            dim,
            vectors,
            doc_ids,
            tie_keys,
            tenants,
        })
    }

    /// Dimensionality of stored vectors.
    #[must_use]
    pub const fn dimension(&self) -> usize {
        self.dim
    }

    /// Number of indexed vectors.
    #[must_use]
    pub fn len(&self) -> usize {
        self.doc_ids.len()
    }

    /// Returns `true` when zero vectors are indexed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.doc_ids.is_empty()
    }

    /// Searches exact cosine similarity while checking `tenant` + `visibility` *before* scoring (`RTE-005`).
    pub fn search(
        &self,
        tenant: &TenantId,
        query: &[f32],
        visibility: &VisibilityBitset,
        limit: usize,
    ) -> GapResult<Vec<(usize, f32)>> {
        if limit == 0 || self.is_empty() || visibility.visible_count() == 0 {
            return Ok(Vec::new());
        }
        if query.len() != self.dim {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                format!(
                    "query embedding dimension mismatch: expected {}, got {}",
                    self.dim,
                    query.len()
                ),
            ));
        }
        let mut norm_query = query.to_vec();
        normalize_l2(&mut norm_query)?;

        let mut ranked: Vec<RankedDoc> = Vec::new();
        for (slot, (&doc_id, row_tenant)) in
            self.doc_ids.iter().zip(self.tenants.iter()).enumerate()
        {
            if row_tenant != tenant || !visibility.is_visible(doc_id) {
                continue;
            }
            let start = slot * self.dim;
            let vec_slice = &self.vectors[start..start + self.dim];
            let sim = dot_product_8x(&norm_query, vec_slice);
            ranked.push(RankedDoc {
                doc_id,
                score: sim,
                tie_key: self.tie_keys[slot].clone(),
            });
        }

        ranked.sort_by(|a, b| {
            if a.better_than(b) {
                Ordering::Less
            } else if b.better_than(a) {
                Ordering::Greater
            } else {
                Ordering::Equal
            }
        });
        ranked.truncate(limit);
        Ok(ranked.into_iter().map(|r| (r.doc_id, r.score)).collect())
    }
}

#[derive(Debug, Clone, Copy)]
struct HeapCandidate {
    slot: usize,
    sim: f32,
}

impl PartialEq for HeapCandidate {
    fn eq(&self, other: &Self) -> bool {
        self.slot == other.slot && self.sim.to_bits() == other.sim.to_bits()
    }
}
impl Eq for HeapCandidate {}

/// Max-heap wrapper (highest similarity pops first; lower `slot` wins ties).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct MaxSimCandidate(HeapCandidate);

impl Ord for MaxSimCandidate {
    fn cmp(&self, other: &Self) -> Ordering {
        match cmp_f32_asc_nan_first(self.0.sim, other.0.sim) {
            Ordering::Equal => other.0.slot.cmp(&self.0.slot),
            ord => ord,
        }
    }
}
impl PartialOrd for MaxSimCandidate {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Min-heap wrapper (lowest similarity pops first; `NaN` evicted first; higher `slot` evicted first on tie).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct MinSimCandidate(HeapCandidate);

impl Ord for MinSimCandidate {
    fn cmp(&self, other: &Self) -> Ordering {
        match cmp_f32_desc_nan_last(self.0.sim, other.0.sim) {
            Ordering::Equal => self.0.slot.cmp(&other.0.slot),
            ord => ord,
        }
    }
}
impl PartialOrd for MinSimCandidate {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Dense bit-packed visited tracker replacing `HashSet<usize>` inside HNSW traversal (`OPT-010`).
struct DenseVisitedBitset {
    words: Vec<u64>,
    visited_count: usize,
}

impl DenseVisitedBitset {
    fn new(node_count: usize) -> Self {
        Self {
            words: vec![0_u64; node_count.div_ceil(64)],
            visited_count: 0,
        }
    }

    #[inline]
    fn insert(&mut self, slot: usize) -> bool {
        let word_idx = slot / 64;
        let mask = 1_u64 << (slot % 64);
        let Some(word) = self.words.get_mut(word_idx) else {
            return false;
        };
        if (*word & mask) != 0 {
            return false;
        }
        *word |= mask;
        self.visited_count += 1;
        true
    }

    #[inline]
    fn contains(&self, slot: usize) -> bool {
        let word_idx = slot / 64;
        let mask = 1_u64 << (slot % 64);
        self.words
            .get(word_idx)
            .is_some_and(|word| (*word & mask) != 0)
    }

    #[inline]
    const fn len(&self) -> usize {
        self.visited_count
    }
}

/// Per-tenant HNSW graph partition stored in flat cache-friendly CSR arrays preventing
/// cross-tenant linear fallback scans (`INV-09`, `OPT-010`).
#[derive(Debug, Clone)]
struct TenantHnswGraph {
    dim: usize,
    config: HnswConfig,
    vectors: Vec<f32>,
    doc_ids: Vec<usize>,
    tie_keys: Vec<String>,
    /// Flat CSR offsets for base layer `0` (`len == n + 1`).
    layer0_offsets: Vec<u32>,
    /// Flat CSR neighbor slot IDs for base layer `0`.
    layer0_neighbors: Vec<u32>,
    /// Per-node offset into `upper_edge_offsets` for layers `1..=node_max_level` (`len == n + 1`).
    upper_node_layer_offsets: Vec<u32>,
    /// Per-(node, upper_layer) offset into `upper_neighbors` (`len == total_upper_layers + 1`).
    upper_edge_offsets: Vec<u32>,
    /// Flat CSR neighbor slot IDs across layers `>= 1`.
    upper_neighbors: Vec<u32>,
    entry_slot: Option<usize>,
    max_level: usize,
}

/// Temporary mutable adjacency builder converted once into flat CSR arrays inside
/// [`TenantHnswGraph`].
struct HnswBuilder<'a> {
    dim: usize,
    config: HnswConfig,
    vectors: &'a [f32],
    tie_keys: &'a [String],
    layers: Vec<Vec<Vec<u32>>>,
    entry_slot: Option<usize>,
    max_level: usize,
}

/// Pure-Rust deterministic tenant-partitioned HNSW approximate nearest neighbor index
/// (`> 20_000` vectors, `RTE-001`, `RTE-006`, `OPT-010`, `INV-09`).
#[derive(Debug, Clone)]
pub struct HnswIndex {
    dim: usize,
    total_len: usize,
    by_tenant: HashMap<TenantId, TenantHnswGraph>,
}

impl HnswIndex {
    /// Builds a deterministic tenant-partitioned [`HnswIndex`] with heuristic neighbor pruning
    /// (`M = 16`, `ef_construction = 200`) frozen into flat CSR storage.
    pub fn build(
        dim: usize,
        config: HnswConfig,
        entries: Vec<(usize, TenantId, String, Vec<f32>)>,
    ) -> GapResult<Self> {
        if dim == 0 && !entries.is_empty() {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                "HNSW vector dimension must be > 0",
            ));
        }
        if config.m < 2 || config.ef_construction == 0 || config.ef_search == 0 {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                "invalid HNSW parameters: require m >= 2, ef_construction > 0, ef_search > 0",
            ));
        }

        let _ = entries.len().checked_mul(dim).ok_or_else(|| {
            GapError::new(
                ErrorCode::ValidationError,
                "HNSW vector buffer size overflow",
            )
        })?;
        let total_len = entries.len();
        let mut grouped: HashMap<TenantId, Vec<(usize, String, Vec<f32>)>> = HashMap::new();
        for (doc_id, tenant, tie_key, mut vec) in entries {
            if vec.len() != dim {
                return Err(GapError::new(
                    ErrorCode::ValidationError,
                    format!(
                        "HNSW dimension mismatch for `{tie_key}`: expected {dim}, got {}",
                        vec.len()
                    ),
                ));
            }
            normalize_l2(&mut vec)?;
            grouped
                .entry(tenant)
                .or_default()
                .push((doc_id, tie_key, vec));
        }

        let mut by_tenant = HashMap::with_capacity(grouped.len());
        for (tenant, t_entries) in grouped {
            let graph = TenantHnswGraph::build(dim, config, t_entries)?;
            by_tenant.insert(tenant, graph);
        }

        Ok(Self {
            dim,
            total_len,
            by_tenant,
        })
    }

    /// Dimensionality of vectors in this HNSW graph.
    #[must_use]
    pub const fn dimension(&self) -> usize {
        self.dim
    }

    /// Number of indexed vectors across all tenants.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.total_len
    }

    /// Returns `true` if empty.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.total_len == 0
    }

    /// Approximate top-k cosine search scoped strictly to `tenant`'s isolated HNSW partition
    /// (`RTE-005`, `INV-05`, `INV-09`).
    pub fn search(
        &self,
        tenant: &TenantId,
        query: &[f32],
        visibility: &VisibilityBitset,
        limit: usize,
    ) -> GapResult<Vec<(usize, f32)>> {
        if limit == 0 || self.is_empty() || visibility.visible_count() == 0 {
            return Ok(Vec::new());
        }
        if query.len() != self.dim {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                format!(
                    "query embedding dimension mismatch: expected {}, got {}",
                    self.dim,
                    query.len()
                ),
            ));
        }
        let Some(graph) = self.by_tenant.get(tenant) else {
            return Ok(Vec::new());
        };
        let mut norm_query = query.to_vec();
        normalize_l2(&mut norm_query)?;
        Ok(graph.search(&norm_query, visibility, limit))
    }
}

impl HnswBuilder<'_> {
    #[inline]
    fn slice(&self, slot: usize) -> &[f32] {
        let start = slot * self.dim;
        &self.vectors[start..start + self.dim]
    }

    #[inline]
    fn sim(&self, query: &[f32], slot: usize) -> f32 {
        dot_product_8x(query, self.slice(slot))
    }

    fn deterministic_level(&self, slot: usize) -> usize {
        // SplitMix64 mixing on canonical slot + tie_key hash for deterministic exponential levels (`RTE-010`).
        let mut h = (slot as u64).wrapping_add(0x9E37_79B9_7F4A_7C15);
        for &b in self.tie_keys[slot].as_bytes() {
            h = h.wrapping_mul(0xBF58_476D_1CE4_E5B9) ^ u64::from(b);
        }
        h = (h ^ (h >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        h = (h ^ (h >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        h ^= h >> 31;
        let u = ((h >> 11) as f64 + 1.0) / ((1_u64 << 53) as f64 + 1.0);
        let ml = 1.0 / (self.config.m as f64).ln();
        let lvl = (-u.ln() * ml).floor();
        (lvl as usize).min(16)
    }

    fn insert_slot(&mut self, slot: usize) -> GapResult<()> {
        let slot_u32 = u32::try_from(slot).map_err(|_| {
            GapError::new(
                ErrorCode::ValidationError,
                "HNSW partition exceeds u32 slot capacity",
            )
        })?;
        let level = self.deterministic_level(slot);
        self.layers[slot] = vec![Vec::new(); level + 1];

        let Some(mut curr_entry) = self.entry_slot else {
            self.entry_slot = Some(slot);
            self.max_level = level;
            return Ok(());
        };

        let query_vec = self.slice(slot).to_vec();
        let mut curr_sim = self.sim(&query_vec, curr_entry);

        if self.max_level > level {
            for lc in ((level + 1)..=self.max_level).rev() {
                let (next_entry, next_sim) =
                    self.greedy_step_layer(&query_vec, curr_entry, curr_sim, lc);
                curr_entry = next_entry;
                curr_sim = next_sim;
            }
        }

        let top_connect = level.min(self.max_level);
        for lc in (0..=top_connect).rev() {
            let candidates =
                self.search_layer_raw(&query_vec, curr_entry, self.config.ef_construction, lc);
            if let Some(best) = candidates.first() {
                curr_entry = best.slot;
            }
            let max_links = if lc == 0 {
                self.config.m_max0
            } else {
                self.config.m
            };
            let selected = self.select_neighbors_heuristic(&candidates, max_links);
            self.layers[slot][lc] = selected.clone();

            for &nb_u32 in &selected {
                let nb = nb_u32 as usize;
                self.layers[nb][lc].push(slot_u32);
                if self.layers[nb][lc].len() > max_links {
                    let nb_vec = self.slice(nb).to_vec();
                    let mut nb_cands: Vec<HeapCandidate> = self.layers[nb][lc]
                        .iter()
                        .map(|&other_u32| {
                            let other = other_u32 as usize;
                            HeapCandidate {
                                slot: other,
                                sim: dot_product_8x(&nb_vec, self.slice(other)),
                            }
                        })
                        .collect();
                    TenantHnswGraph::sort_desc(&mut nb_cands);
                    nb_cands.dedup_by_key(|c| c.slot);
                    self.layers[nb][lc] = self.select_neighbors_heuristic(&nb_cands, max_links);
                }
            }
        }

        if level > self.max_level {
            self.entry_slot = Some(slot);
            self.max_level = level;
        }
        Ok(())
    }

    fn greedy_step_layer(
        &self,
        query: &[f32],
        mut curr: usize,
        mut curr_sim: f32,
        layer: usize,
    ) -> (usize, f32) {
        loop {
            let mut improved = false;
            for &nb_u32 in &self.layers[curr][layer] {
                let nb = nb_u32 as usize;
                let nb_sim = self.sim(query, nb);
                if nb_sim > curr_sim || (nb_sim.to_bits() == curr_sim.to_bits() && nb < curr) {
                    curr = nb;
                    curr_sim = nb_sim;
                    improved = true;
                }
            }
            if !improved {
                break;
            }
        }
        (curr, curr_sim)
    }

    fn select_neighbors_heuristic(
        &self,
        candidates_desc: &[HeapCandidate],
        max_links: usize,
    ) -> Vec<u32> {
        let mut selected: Vec<u32> = Vec::with_capacity(max_links);
        let mut discarded: Vec<u32> = Vec::new();

        for &cand in candidates_desc {
            if selected.len() >= max_links {
                break;
            }
            let cand_vec = self.slice(cand.slot);
            let closer_to_existing = selected
                .iter()
                .any(|&sel| dot_product_8x(cand_vec, self.slice(sel as usize)) > cand.sim);
            let Ok(cand_u32) = u32::try_from(cand.slot) else {
                continue;
            };
            if !closer_to_existing {
                selected.push(cand_u32);
            } else {
                discarded.push(cand_u32);
            }
        }

        // keepPrunedConnections = true for strong manifold connectivity and >= 0.99 recall.
        for d in discarded {
            if selected.len() >= max_links {
                break;
            }
            selected.push(d);
        }
        selected
    }

    fn search_layer_raw(
        &self,
        query: &[f32],
        entry: usize,
        ef: usize,
        layer: usize,
    ) -> Vec<HeapCandidate> {
        let n = self.tie_keys.len();
        let ef = ef.min(n).max(1);
        let entry_sim = self.sim(query, entry);
        let entry_cand = HeapCandidate {
            slot: entry,
            sim: entry_sim,
        };

        let mut visited = DenseVisitedBitset::new(n);
        let _ = visited.insert(entry);

        let mut candidates = BinaryHeap::new();
        candidates.push(MaxSimCandidate(entry_cand));

        let mut results = BinaryHeap::new();
        results.push(MinSimCandidate(entry_cand));

        while let Some(MaxSimCandidate(curr)) = candidates.pop() {
            let worst_res = results.peek().map_or(f32::NEG_INFINITY, |m| m.0.sim);
            if curr.sim < worst_res && results.len() >= ef {
                break;
            }

            if let Some(neighbors) = self.layers[curr.slot].get(layer) {
                for &nb_u32 in neighbors {
                    let nb = nb_u32 as usize;
                    if !visited.insert(nb) {
                        continue;
                    }
                    let nb_sim = self.sim(query, nb);
                    let nb_cand = HeapCandidate {
                        slot: nb,
                        sim: nb_sim,
                    };
                    let worst_now = results.peek().map_or(f32::NEG_INFINITY, |m| m.0.sim);
                    if results.len() < ef || nb_sim > worst_now {
                        candidates.push(MaxSimCandidate(nb_cand));
                        results.push(MinSimCandidate(nb_cand));
                        if results.len() > ef {
                            let _ = results.pop();
                        }
                    }
                }
            }
        }

        let mut out: Vec<HeapCandidate> = results.into_iter().map(|m| m.0).collect();
        TenantHnswGraph::sort_desc(&mut out);
        out
    }
}

impl TenantHnswGraph {
    fn build(
        dim: usize,
        config: HnswConfig,
        entries: Vec<(usize, String, Vec<f32>)>,
    ) -> GapResult<Self> {
        let n = entries.len();
        let total_floats = n.checked_mul(dim).ok_or_else(|| {
            GapError::new(
                ErrorCode::ValidationError,
                "HNSW tenant vector buffer overflow",
            )
        })?;
        let mut vectors = Vec::with_capacity(total_floats);
        let mut doc_ids = Vec::with_capacity(n);
        let mut tie_keys = Vec::with_capacity(n);
        for (doc_id, tie_key, vec) in entries {
            vectors.extend_from_slice(&vec);
            doc_ids.push(doc_id);
            tie_keys.push(tie_key);
        }

        let mut builder = HnswBuilder {
            dim,
            config,
            vectors: &vectors,
            tie_keys: &tie_keys,
            layers: vec![Vec::new(); n],
            entry_slot: None,
            max_level: 0,
        };
        for slot in 0..n {
            builder.insert_slot(slot)?;
        }

        let entry_slot = builder.entry_slot;
        let max_level = builder.max_level;
        // Freeze mutable adjacency lists into flat CSR arrays (`OPT-010`).
        let mut layer0_offsets = Vec::with_capacity(n + 1);
        let mut layer0_neighbors = Vec::new();
        let mut upper_node_layer_offsets = Vec::with_capacity(n + 1);
        let mut upper_edge_offsets = Vec::new();
        let mut upper_neighbors = Vec::new();

        for node_layers in builder.layers {
            let l0_off = u32::try_from(layer0_neighbors.len()).map_err(|_| {
                GapError::new(
                    ErrorCode::ValidationError,
                    "HNSW layer-0 CSR edge table overflow",
                )
            })?;
            layer0_offsets.push(l0_off);
            if let Some(l0) = node_layers.first() {
                layer0_neighbors.extend_from_slice(l0);
            }

            let ul_off = u32::try_from(upper_edge_offsets.len()).map_err(|_| {
                GapError::new(
                    ErrorCode::ValidationError,
                    "HNSW upper-layer CSR table overflow",
                )
            })?;
            upper_node_layer_offsets.push(ul_off);
            for upper in node_layers.iter().skip(1) {
                let edge_off = u32::try_from(upper_neighbors.len()).map_err(|_| {
                    GapError::new(
                        ErrorCode::ValidationError,
                        "HNSW upper-layer CSR edge table overflow",
                    )
                })?;
                upper_edge_offsets.push(edge_off);
                upper_neighbors.extend_from_slice(upper);
            }
        }

        layer0_offsets.push(u32::try_from(layer0_neighbors.len()).map_err(|_| {
            GapError::new(
                ErrorCode::ValidationError,
                "HNSW layer-0 CSR edge table overflow",
            )
        })?);
        upper_node_layer_offsets.push(u32::try_from(upper_edge_offsets.len()).map_err(|_| {
            GapError::new(
                ErrorCode::ValidationError,
                "HNSW upper-layer CSR table overflow",
            )
        })?);
        upper_edge_offsets.push(u32::try_from(upper_neighbors.len()).map_err(|_| {
            GapError::new(
                ErrorCode::ValidationError,
                "HNSW upper-layer CSR edge table overflow",
            )
        })?);

        layer0_offsets.shrink_to_fit();
        layer0_neighbors.shrink_to_fit();
        upper_node_layer_offsets.shrink_to_fit();
        upper_edge_offsets.shrink_to_fit();
        upper_neighbors.shrink_to_fit();

        Ok(Self {
            dim,
            config,
            vectors,
            doc_ids,
            tie_keys,
            layer0_offsets,
            layer0_neighbors,
            upper_node_layer_offsets,
            upper_edge_offsets,
            upper_neighbors,
            entry_slot,
            max_level,
        })
    }

    #[inline]
    fn slice(&self, slot: usize) -> &[f32] {
        let start = slot * self.dim;
        &self.vectors[start..start + self.dim]
    }

    #[inline]
    fn sim(&self, query: &[f32], slot: usize) -> f32 {
        dot_product_8x(query, self.slice(slot))
    }

    #[inline]
    fn neighbors_at(&self, slot: usize, layer: usize) -> &[u32] {
        if layer == 0 {
            let (Some(&start), Some(&end)) = (
                self.layer0_offsets.get(slot),
                self.layer0_offsets.get(slot + 1),
            ) else {
                return &[];
            };
            self.layer0_neighbors
                .get(start as usize..end as usize)
                .unwrap_or(&[])
        } else {
            let (Some(&base), Some(&next_base)) = (
                self.upper_node_layer_offsets.get(slot),
                self.upper_node_layer_offsets.get(slot + 1),
            ) else {
                return &[];
            };
            let upper_idx = layer - 1;
            let num_upper = (next_base - base) as usize;
            if upper_idx >= num_upper {
                return &[];
            }
            let edge_pos = base as usize + upper_idx;
            let (Some(&start), Some(&end)) = (
                self.upper_edge_offsets.get(edge_pos),
                self.upper_edge_offsets.get(edge_pos + 1),
            ) else {
                return &[];
            };
            self.upper_neighbors
                .get(start as usize..end as usize)
                .unwrap_or(&[])
        }
    }

    fn greedy_step_layer(
        &self,
        query: &[f32],
        mut curr: usize,
        mut curr_sim: f32,
        layer: usize,
    ) -> (usize, f32) {
        loop {
            let mut improved = false;
            for &nb_u32 in self.neighbors_at(curr, layer) {
                let nb = nb_u32 as usize;
                let nb_sim = self.sim(query, nb);
                if nb_sim > curr_sim || (nb_sim.to_bits() == curr_sim.to_bits() && nb < curr) {
                    curr = nb;
                    curr_sim = nb_sim;
                    improved = true;
                }
            }
            if !improved {
                break;
            }
        }
        (curr, curr_sim)
    }

    fn sort_desc(cands: &mut [HeapCandidate]) {
        cands.sort_by(|a, b| match cmp_f32_desc_nan_last(a.sim, b.sim) {
            Ordering::Equal => a.slot.cmp(&b.slot),
            ord => ord,
        });
    }

    fn search(
        &self,
        norm_query: &[f32],
        visibility: &VisibilityBitset,
        limit: usize,
    ) -> Vec<(usize, f32)> {
        let Some(mut curr_entry) = self.entry_slot else {
            return Vec::new();
        };
        let mut curr_sim = self.sim(norm_query, curr_entry);

        for lc in (1..=self.max_level).rev() {
            let (next_entry, next_sim) =
                self.greedy_step_layer(norm_query, curr_entry, curr_sim, lc);
            curr_entry = next_entry;
            curr_sim = next_sim;
        }

        let n = self.doc_ids.len();
        let ef = self
            .config
            .ef_search
            .max(limit.saturating_mul(2))
            .min(n)
            .max(1);
        let mut visited = DenseVisitedBitset::new(n);
        let _ = visited.insert(curr_entry);

        let entry_cand = HeapCandidate {
            slot: curr_entry,
            sim: curr_sim,
        };
        let mut explore_cands = BinaryHeap::new();
        explore_cands.push(MaxSimCandidate(entry_cand));

        let mut explore_beam = BinaryHeap::new();
        explore_beam.push(MinSimCandidate(entry_cand));

        // Bounded top-k min-heap updated strictly when visibility passes during traversal.
        let heap_limit = limit.min(n);
        let mut top_k: BinaryHeap<WorstRankedDoc<'_>> =
            BinaryHeap::with_capacity(heap_limit.min(256));
        if visibility.is_visible(self.doc_ids[curr_entry]) {
            offer_top_k_doc(
                &mut top_k,
                heap_limit,
                WorstRankedDoc {
                    doc_id: self.doc_ids[curr_entry],
                    score: curr_sim,
                    tie_key: self.tie_keys[curr_entry].as_str(),
                },
            );
        }

        while let Some(MaxSimCandidate(curr)) = explore_cands.pop() {
            let beam_floor = explore_beam.peek().map_or(f32::NEG_INFINITY, |m| m.0.sim);
            if curr.sim < beam_floor && explore_beam.len() >= ef {
                break;
            }

            for &nb_u32 in self.neighbors_at(curr.slot, 0) {
                let nb = nb_u32 as usize;
                if !visited.insert(nb) {
                    continue;
                }
                let nb_sim = self.sim(norm_query, nb);
                let nb_cand = HeapCandidate {
                    slot: nb,
                    sim: nb_sim,
                };
                if visibility.is_visible(self.doc_ids[nb]) {
                    offer_top_k_doc(
                        &mut top_k,
                        heap_limit,
                        WorstRankedDoc {
                            doc_id: self.doc_ids[nb],
                            score: nb_sim,
                            tie_key: self.tie_keys[nb].as_str(),
                        },
                    );
                }
                let beam_floor_now = explore_beam.peek().map_or(f32::NEG_INFINITY, |m| m.0.sim);
                if explore_beam.len() < ef || nb_sim > beam_floor_now {
                    explore_cands.push(MaxSimCandidate(nb_cand));
                    explore_beam.push(MinSimCandidate(nb_cand));
                    if explore_beam.len() > ef {
                        let _ = explore_beam.pop();
                    }
                }
            }
        }

        // Only scan unvisited slots inside THIS tenant's graph partition if visibility masking
        // starved `limit`.
        if top_k.len() < heap_limit && n > visited.len() {
            for slot in 0..n {
                if !visited.contains(slot) && visibility.is_visible(self.doc_ids[slot]) {
                    offer_top_k_doc(
                        &mut top_k,
                        heap_limit,
                        WorstRankedDoc {
                            doc_id: self.doc_ids[slot],
                            score: self.sim(norm_query, slot),
                            tie_key: self.tie_keys[slot].as_str(),
                        },
                    );
                }
            }
        }

        let mut ranked = top_k.into_vec();
        ranked.sort_by(|a, b| {
            if a.better_than(b) {
                Ordering::Less
            } else if b.better_than(a) {
                Ordering::Greater
            } else {
                Ordering::Equal
            }
        });
        ranked.into_iter().map(|r| (r.doc_id, r.score)).collect()
    }
}

#[derive(Debug, Clone)]
enum DenseBackend {
    None,
    Flat(FlatVectorIndex),
    Sq8(Sq8VectorIndex),
    Binary(BinaryVectorIndex),
    Hnsw(HnswIndex),
}

/// Complete ML-free hybrid retrieval index combining [`Bm25Index`] and [`FlatVectorIndex`] / [`HnswIndex`]
/// with Reciprocal Rank Fusion (`RTE-001`..`RTE-010`, `INV-05`, `INV-09`).
#[derive(Debug, Clone)]
pub struct HybridElementIndex {
    config: HybridIndexConfig,
    docs: Vec<ElementDoc>,
    bm25: Bm25Index,
    dense: DenseBackend,
    default_visibility: VisibilityBitset,
    index_hash: [u8; 32],
}

impl HybridElementIndex {
    /// Builds a deterministic [`HybridElementIndex`], canonically sorting elements by `(tenant, element_id)`
    /// so equal document sets yield identical [`Self::index_hash`] and query ordering regardless of input order (`RTE-010`).
    pub fn build(mut docs: Vec<ElementDoc>, config: HybridIndexConfig) -> GapResult<Self> {
        validate_bm25_config(&config.bm25)?;
        // Canonical sort (`RTE-010`)
        docs.sort_by(|a, b| {
            a.tenant
                .as_str()
                .cmp(b.tenant.as_str())
                .then_with(|| a.element_id.cmp(&b.element_id))
        });

        // Reject duplicate `(tenant, element_id)`
        for pair in docs.windows(2) {
            if pair[0].tenant == pair[1].tenant && pair[0].element_id == pair[1].element_id {
                return Err(GapError::new(
                    ErrorCode::ValidationError,
                    format!(
                        "duplicate element_id `{}` for tenant `{}`",
                        pair[0].element_id, pair[0].tenant
                    ),
                ));
            }
        }

        // Validate uniform dense embedding dimensionality if any embeddings are present.
        let mut inferred_dim: Option<usize> = None;
        let mut dense_entries: Vec<(usize, TenantId, String, Vec<f32>)> = Vec::new();
        for (doc_id, doc) in docs.iter_mut().enumerate() {
            if let Some(ref mut emb) = doc.embedding {
                match inferred_dim {
                    None => {
                        if emb.is_empty() {
                            return Err(GapError::new(
                                ErrorCode::ValidationError,
                                format!("empty embedding vector on element `{}`", doc.element_id),
                            ));
                        }
                        inferred_dim = Some(emb.len());
                    }
                    Some(dim) if emb.len() != dim => {
                        return Err(GapError::new(
                            ErrorCode::ValidationError,
                            format!(
                                "embedding dimension mismatch on `{}`: expected {dim}, got {}",
                                doc.element_id,
                                emb.len()
                            ),
                        ));
                    }
                    Some(_) => {}
                }
                normalize_l2(emb)?;
                dense_entries.push((
                    doc_id,
                    doc.tenant.clone(),
                    doc.element_id.clone(),
                    emb.clone(),
                ));
            }
        }

        let bm25_inputs: Vec<Bm25InputRow<'_>> = docs
            .iter()
            .map(|d| {
                (
                    &d.tenant,
                    d.element_id.as_str(),
                    d.name.as_str(),
                    d.path.as_str(),
                    d.text.as_str(),
                    d.examples.as_slice(),
                )
            })
            .collect();
        let bm25 = Bm25Index::build(&bm25_inputs, config.bm25);

        let dense = match inferred_dim {
            None => DenseBackend::None,
            Some(dim)
                if dense_entries.len() > config.hnsw_threshold
                    && matches!(
                        config.quantization,
                        VectorQuantMode::Auto | VectorQuantMode::Float32
                    ) =>
            {
                DenseBackend::Hnsw(HnswIndex::build(dim, config.hnsw, dense_entries)?)
            }
            Some(dim) => {
                let profile = HardwareProfile::detect();
                match AdaptiveSelector::select_vector_strategy(
                    dense_entries.len(),
                    dim,
                    config.quantization,
                    &profile,
                ) {
                    VectorStrategy::ExactFloat32 => {
                        DenseBackend::Flat(FlatVectorIndex::build(dim, dense_entries)?)
                    }
                    VectorStrategy::Sq8Simd => {
                        DenseBackend::Sq8(Sq8VectorIndex::build(dim, dense_entries)?)
                    }
                    VectorStrategy::BinaryHamming => {
                        DenseBackend::Binary(BinaryVectorIndex::build(dim, dense_entries)?)
                    }
                }
            }
        };

        let default_visibility = VisibilityBitset::new_all_visible(docs.len());
        let index_hash = compute_index_hash(&docs, &config);

        Ok(Self {
            config,
            docs,
            bm25,
            dense,
            default_visibility,
            index_hash,
        })
    }

    /// Returns `true` when the dense backend uses HNSW (`> hnsw_threshold`).
    #[must_use]
    pub const fn uses_hnsw(&self) -> bool {
        matches!(self.dense, DenseBackend::Hnsw(_))
    }

    /// Deterministic SHA-256 hash over canonical sorted index contents (`RTE-010`).
    #[must_use]
    pub const fn index_hash(&self) -> &[u8; 32] {
        &self.index_hash
    }

    /// Lowercase hex encoding of [`Self::index_hash`].
    #[must_use]
    pub fn index_hash_hex(&self) -> String {
        encode_hex(&self.index_hash)
    }

    /// Returns a fresh all-visible [`VisibilityBitset`] matching this index length.
    #[must_use]
    pub fn all_visible_bitset(&self) -> VisibilityBitset {
        VisibilityBitset::new_all_visible(self.docs.len())
    }

    /// Looks up the canonical internal index position (`doc_id`) for `(tenant, element_id)`.
    #[must_use]
    pub fn doc_index_of(&self, tenant: &TenantId, element_id: &str) -> Option<usize> {
        self.docs
            .binary_search_by(|d| {
                d.tenant
                    .as_str()
                    .cmp(tenant.as_str())
                    .then_with(|| d.element_id.as_str().cmp(element_id))
            })
            .ok()
    }

    /// Performs hybrid BM25 + dense vector + RRF search enforcing tenant isolation (`INV-09`)
    /// and [`VisibilityBitset`] filtering *during* search (`RTE-005`, `INV-05`).
    pub fn search_with_visibility(
        &self,
        tenant: &TenantScope,
        query: &str,
        query_embedding: Option<&[f32]>,
        visibility: &VisibilityBitset,
        limit: usize,
    ) -> GapResult<Vec<SearchHit>> {
        if limit == 0 || self.docs.is_empty() || visibility.visible_count() == 0 {
            return Ok(Vec::new());
        }

        let candidate_k = limit
            .saturating_mul(self.config.rrf_candidate_multiplier)
            .max(self.config.rrf_min_candidates);

        let bm25_hits = self
            .bm25
            .search(tenant.tenant(), query, visibility, candidate_k);

        let dense_hits = match (query_embedding, &self.dense) {
            (Some(q_vec), DenseBackend::Flat(flat)) => {
                flat.search(tenant.tenant(), q_vec, visibility, candidate_k)?
            }
            (Some(q_vec), DenseBackend::Sq8(sq8)) => {
                sq8.search(tenant.tenant(), q_vec, visibility, candidate_k)?
            }
            (Some(q_vec), DenseBackend::Binary(bin)) => {
                bin.search(tenant.tenant(), q_vec, visibility, candidate_k)?
            }
            (Some(q_vec), DenseBackend::Hnsw(hnsw)) => {
                hnsw.search(tenant.tenant(), q_vec, visibility, candidate_k)?
            }
            (Some(_), DenseBackend::None) => {
                return Err(GapError::new(
                    ErrorCode::ValidationError,
                    "query embedding provided for index without dense vectors",
                ));
            }
            (None, _) => Vec::new(),
        };

        let fused = fuse_rrf(
            &self.docs,
            &bm25_hits,
            &dense_hits,
            query_embedding.is_some() && !matches!(self.dense, DenseBackend::None),
            limit,
        );
        Ok(fused)
    }

    /// Wraps this index with an explicit [`VisibilityBitset`] to expose [`ElementSearch`] per principal.
    #[must_use]
    pub fn scoped<'a>(&'a self, visibility: VisibilityBitset) -> ScopedElementSearch<'a> {
        ScopedElementSearch {
            index: self,
            visibility,
        }
    }
}

impl ElementSearch for HybridElementIndex {
    fn embedding_model_id(&self) -> Option<&str> {
        self.config.embedding_model_id.as_deref()
    }

    fn element_count(&self) -> usize {
        self.docs.len()
    }

    fn search(
        &self,
        tenant: &TenantScope,
        query: &str,
        query_embedding: Option<&[f32]>,
        limit: usize,
    ) -> GapResult<Vec<SearchHit>> {
        self.search_with_visibility(
            tenant,
            query,
            query_embedding,
            &self.default_visibility,
            limit,
        )
    }

    fn search_visible(
        &self,
        tenant: &TenantScope,
        query: &str,
        query_embedding: Option<&[f32]>,
        limit: usize,
        is_visible: &ElementVisibilityPredicate<'_>,
    ) -> GapResult<Vec<SearchHit>> {
        self.search_visible_masked(
            tenant,
            query,
            query_embedding,
            &self.default_visibility,
            limit,
            is_visible,
        )
    }
}

impl HybridElementIndex {
    fn search_visible_masked(
        &self,
        tenant: &TenantScope,
        query: &str,
        query_embedding: Option<&[f32]>,
        base_visibility: &VisibilityBitset,
        limit: usize,
        is_visible: &ElementVisibilityPredicate<'_>,
    ) -> GapResult<Vec<SearchHit>> {
        let tenant_id = tenant.tenant();
        let mut bitset = VisibilityBitset::new_all_hidden(self.docs.len());
        for (doc_pos, doc) in self.docs.iter().enumerate() {
            if !base_visibility.is_visible(doc_pos) || &doc.tenant != tenant_id {
                continue;
            }
            let (root_type, field_name) = element_root_and_name(doc);
            if is_visible(
                doc.branch_uid,
                doc.operation_id.as_ref(),
                root_type,
                field_name,
            ) {
                bitset.set(doc_pos, true);
            }
        }
        self.search_with_visibility(tenant, query, query_embedding, &bitset, limit)
    }
}

fn element_root_and_name(doc: &ElementDoc) -> (&str, &str) {
    match doc.kind {
        ElementKind::Type | ElementKind::NodeCategory => {
            let ty = doc.path.split_once('.').map_or_else(
                || {
                    let raw = if doc.path.is_empty() {
                        doc.name.as_str()
                    } else {
                        doc.path.as_str()
                    };
                    raw.strip_prefix("type:").unwrap_or(raw)
                },
                |(root, _)| root,
            );
            (ty, doc.name.as_str())
        }
        _ => {
            let root = doc.path.split_once('.').map_or("Query", |(root, _)| root);
            (root, doc.name.as_str())
        }
    }
}

/// Borrowed view combining a [`HybridElementIndex`] with an authorized [`VisibilityBitset`].
#[derive(Debug, Clone)]
pub struct ScopedElementSearch<'a> {
    index: &'a HybridElementIndex,
    visibility: VisibilityBitset,
}

impl ElementSearch for ScopedElementSearch<'_> {
    fn embedding_model_id(&self) -> Option<&str> {
        self.index.embedding_model_id()
    }

    fn element_count(&self) -> usize {
        self.visibility.visible_count()
    }

    fn search(
        &self,
        tenant: &TenantScope,
        query: &str,
        query_embedding: Option<&[f32]>,
        limit: usize,
    ) -> GapResult<Vec<SearchHit>> {
        self.index
            .search_with_visibility(tenant, query, query_embedding, &self.visibility, limit)
    }

    fn search_visible(
        &self,
        tenant: &TenantScope,
        query: &str,
        query_embedding: Option<&[f32]>,
        limit: usize,
        is_visible: &ElementVisibilityPredicate<'_>,
    ) -> GapResult<Vec<SearchHit>> {
        self.index.search_visible_masked(
            tenant,
            query,
            query_embedding,
            &self.visibility,
            limit,
            is_visible,
        )
    }
}

/// Applies Reciprocal Rank Fusion `sum 1 / (60 + rank)` normalized by `2 / 61` (two channels)
/// or `1 / 61` (single lexical channel), returning deterministic top-`limit` hits (`RTE-001`, `RTE-010`).
#[must_use]
pub fn fuse_rrf(
    docs: &[ElementDoc],
    bm25_hits: &[(usize, f32)],
    dense_hits: &[(usize, f32)],
    has_dense_channel: bool,
    limit: usize,
) -> Vec<SearchHit> {
    #[derive(Default)]
    struct Accum {
        lexical_score: f32,
        dense_score: Option<f32>,
        rrf_raw: f32,
    }

    let mut by_doc: HashMap<usize, Accum> = HashMap::new();
    for (rank_zero, &(doc_id, score)) in bm25_hits.iter().enumerate() {
        let rank = (rank_zero + 1) as f32;
        let entry = by_doc.entry(doc_id).or_default();
        entry.lexical_score = score;
        entry.rrf_raw += 1.0 / (RRF_K + rank);
    }

    for (rank_zero, &(doc_id, score)) in dense_hits.iter().enumerate() {
        let rank = (rank_zero + 1) as f32;
        let entry = by_doc.entry(doc_id).or_default();
        entry.dense_score = Some(score);
        entry.rrf_raw += 1.0 / (RRF_K + rank);
    }

    let norm = if has_dense_channel {
        RRF_TWO_CHANNEL_NORM
    } else {
        RRF_ONE_CHANNEL_NORM
    };

    let mut fused: Vec<(usize, SearchHit)> = by_doc
        .into_iter()
        .filter_map(|(doc_id, accum)| {
            let doc = docs.get(doc_id)?;
            Some((
                doc_id,
                SearchHit {
                    element_id: doc.element_id.clone(),
                    kind: doc.kind,
                    branch_uid: doc.branch_uid,
                    operation_id: doc.operation_id.clone(),
                    lexical_score: accum.lexical_score,
                    dense_score: accum.dense_score,
                    fused_score: accum.rrf_raw / norm,
                },
            ))
        })
        .collect();

    fused.sort_by(
        |a, b| match cmp_f32_desc_nan_last(a.1.fused_score, b.1.fused_score) {
            Ordering::Equal => a.1.element_id.cmp(&b.1.element_id),
            ord => ord,
        },
    );
    fused.truncate(limit);
    fused.into_iter().map(|(_, hit)| hit).collect()
}

fn compute_index_hash(docs: &[ElementDoc], config: &HybridIndexConfig) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"gap-index-v1");
    if let Some(ref model_id) = config.embedding_model_id {
        hash_len_prefixed(&mut hasher, model_id.as_bytes());
    } else {
        hasher.update(&[0]);
    }
    hasher.update(&(config.hnsw_threshold as u64).to_le_bytes());
    let quant_tag: u8 = match config.quantization {
        VectorQuantMode::Auto => 0,
        VectorQuantMode::Float32 => 1,
        VectorQuantMode::Sq8 => 2,
        VectorQuantMode::Binary1Bit => 3,
    };
    hasher.update(&[quant_tag]);
    hasher.update(&config.bm25.k1.to_bits().to_le_bytes());
    hasher.update(&config.bm25.b.to_bits().to_le_bytes());
    hasher.update(&config.bm25.weight_name.to_bits().to_le_bytes());
    hasher.update(&config.bm25.weight_path.to_bits().to_le_bytes());
    hasher.update(&config.bm25.weight_text.to_bits().to_le_bytes());
    hasher.update(&config.bm25.weight_examples.to_bits().to_le_bytes());

    hasher.update(&(docs.len() as u64).to_le_bytes());
    for doc in docs {
        hash_len_prefixed(&mut hasher, doc.tenant.as_str().as_bytes());
        hash_len_prefixed(&mut hasher, doc.element_id.as_bytes());
        hasher.update(&[kind_tag(doc.kind)]);
        match doc.branch_uid {
            Some(uid) => {
                hasher.update(&[1]);
                hasher.update(uid.as_uuid().as_bytes());
            }
            None => hasher.update(&[0]),
        }
        match &doc.operation_id {
            Some(op) => {
                hasher.update(&[1]);
                hash_len_prefixed(&mut hasher, op.as_str().as_bytes());
            }
            None => hasher.update(&[0]),
        }
        hash_len_prefixed(&mut hasher, doc.name.as_bytes());
        hash_len_prefixed(&mut hasher, doc.path.as_bytes());
        hash_len_prefixed(&mut hasher, doc.text.as_bytes());
        hasher.update(&(doc.examples.len() as u64).to_le_bytes());
        for ex in &doc.examples {
            hash_len_prefixed(&mut hasher, ex.as_bytes());
        }
        match &doc.embedding {
            Some(vec) => {
                hasher.update(&[1]);
                hasher.update(&(vec.len() as u64).to_le_bytes());
                for &v in vec {
                    let canonical = if v == 0.0 { 0.0_f32 } else { v };
                    hasher.update(&canonical.to_bits().to_le_bytes());
                }
            }
            None => hasher.update(&[0]),
        }
    }

    hasher.finalize()
}

fn hash_len_prefixed(hasher: &mut Sha256, bytes: &[u8]) {
    hasher.update(&(bytes.len() as u64).to_le_bytes());
    hasher.update(bytes);
}

const fn kind_tag(kind: ElementKind) -> u8 {
    match kind {
        ElementKind::Operation => 1,
        ElementKind::Type => 2,
        ElementKind::Field => 3,
        ElementKind::NodeCategory => 4,
        ElementKind::Example => 5,
    }
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    out
}

/// Minimal pure-Rust FIPS 180-4 SHA-256 used for deterministic `index_hash` computation (`L1`, `#![forbid(unsafe_code)]`).
struct Sha256 {
    state: [u32; 8],
    bit_len: u64,
    buffer: [u8; 64],
    buffer_len: usize,
}

impl Sha256 {
    const K: [u32; 64] = [
        0x428a_2f98,
        0x7137_4491,
        0xb5c0_fbcf,
        0xe9b5_dba5,
        0x3956_c25b,
        0x59f1_11f1,
        0x923f_82a4,
        0xab1c_5ed5,
        0xd807_aa98,
        0x1283_5b01,
        0x2431_85be,
        0x550c_7dc3,
        0x72be_5d74,
        0x80de_b1fe,
        0x9bdc_06a7,
        0xc19b_f174,
        0xe49b_69c1,
        0xefbe_4786,
        0x0fc1_9dc6,
        0x240c_a1cc,
        0x2de9_2c6f,
        0x4a74_84aa,
        0x5cb0_a9dc,
        0x76f9_88da,
        0x983e_5152,
        0xa831_c66d,
        0xb003_27c8,
        0xbf59_7fc7,
        0xc6e0_0bf3,
        0xd5a7_9147,
        0x06ca_6351,
        0x1429_2967,
        0x27b7_0a85,
        0x2e1b_2138,
        0x4d2c_6dfc,
        0x5338_0d13,
        0x650a_7354,
        0x766a_0abb,
        0x81c2_c92e,
        0x9272_2c85,
        0xa2bf_e8a1,
        0xa81a_664b,
        0xc24b_8b70,
        0xc76c_51a3,
        0xd192_e819,
        0xd699_0624,
        0xf40e_3585,
        0x106a_a070,
        0x19a4_c116,
        0x1e37_6c08,
        0x2748_774c,
        0x34b0_bcb5,
        0x391c_0cb3,
        0x4ed8_aa4a,
        0x5b9c_ca4f,
        0x682e_6ff3,
        0x748f_82ee,
        0x78a5_636f,
        0x84c8_7814,
        0x8cc7_0208,
        0x90be_fffa,
        0xa450_6ceb,
        0xbef9_a3f7,
        0xc671_78f2,
    ];

    const fn new() -> Self {
        Self {
            state: [
                0x6a09_e667,
                0xbb67_ae85,
                0x3c6e_f372,
                0xa54f_f53a,
                0x510e_527f,
                0x9b05_688c,
                0x1f83_d9ab,
                0x5be0_cd19,
            ],
            bit_len: 0,
            buffer: [0; 64],
            buffer_len: 0,
        }
    }

    fn update(&mut self, mut input: &[u8]) {
        self.bit_len = self.bit_len.wrapping_add((input.len() as u64) * 8);
        if self.buffer_len > 0 {
            let take = (64 - self.buffer_len).min(input.len());
            self.buffer[self.buffer_len..self.buffer_len + take].copy_from_slice(&input[..take]);
            self.buffer_len += take;
            input = &input[take..];
            if self.buffer_len == 64 {
                let block = self.buffer;
                self.compress(&block);
                self.buffer_len = 0;
            }
        }
        while input.len() >= 64 {
            let mut block = [0_u8; 64];
            block.copy_from_slice(&input[..64]);
            self.compress(&block);
            input = &input[64..];
        }
        if !input.is_empty() {
            self.buffer[..input.len()].copy_from_slice(input);
            self.buffer_len = input.len();
        }
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0_u32; 64];
        for (i, slot) in w.iter_mut().enumerate().take(16) {
            let off = i * 4;
            *slot =
                u32::from_be_bytes([block[off], block[off + 1], block[off + 2], block[off + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for (i, &wi) in w.iter().enumerate() {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(Self::K[i])
                .wrapping_add(wi);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
        self.state[5] = self.state[5].wrapping_add(f);
        self.state[6] = self.state[6].wrapping_add(g);
        self.state[7] = self.state[7].wrapping_add(h);
    }

    fn finalize(mut self) -> [u8; 32] {
        self.buffer[self.buffer_len] = 0x80;
        self.buffer_len += 1;
        if self.buffer_len > 56 {
            for slot in &mut self.buffer[self.buffer_len..] {
                *slot = 0;
            }
            let block = self.buffer;
            self.compress(&block);
            self.buffer = [0; 64];
            self.buffer_len = 0;
        }
        for slot in &mut self.buffer[self.buffer_len..56] {
            *slot = 0;
        }
        self.buffer[56..64].copy_from_slice(&self.bit_len.to_be_bytes());
        let block = self.buffer;
        self.compress(&block);

        let mut out = [0_u8; 32];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    fn unit_vec(dim: usize, seed: u64) -> Vec<f32> {
        let mut s = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut v = Vec::with_capacity(dim);
        for _ in 0..dim {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            let val = ((s & 0xFFFF) as f32 / 32_768.0) - 1.0;
            v.push(val);
        }
        normalize_l2(&mut v).expect("finite unit_vec");
        v
    }

    fn default_scope() -> TenantScope {
        TenantId::default_tenant().scope()
    }

    // spec: RTE-003
    #[test]
    fn rte_003_identifier_aware_tokenization_splits_cases_and_paths() {
        assert_eq!(
            tokenize_identifier_aware("billing.getUserID_v2-token"),
            vec!["billing", "get", "user", "id", "v2", "token"]
        );
        assert_eq!(
            tokenize_identifier_aware("HTTPSServerPort"),
            vec!["https", "server", "port"]
        );
        assert_eq!(
            tokenize_identifier_aware("oauth2RefreshToken"),
            vec!["oauth2", "refresh", "token"]
        );
    }

    // spec: RTE-004
    #[test]
    fn rte_004_bm25_weights_name_above_path_above_examples_above_text() {
        let docs = vec![
            ElementDoc::new("op.name", ElementKind::Operation, "refundInvoice")
                .with_text("handles ledger record"),
            ElementDoc::new("op.path", ElementKind::Operation, "execute")
                .with_path("billing.refund.invoice")
                .with_text("handles ledger record"),
            ElementDoc::new("op.example", ElementKind::Operation, "execute")
                .with_text("handles ledger record")
                .with_examples(vec!["refund invoice now".to_owned()]),
            ElementDoc::new("op.text", ElementKind::Operation, "execute")
                .with_text("refund invoice entry in ledger"),
        ];
        let index = HybridElementIndex::build(docs, HybridIndexConfig::default())
            .expect("build bm25 index");
        let hits = index
            .search(&default_scope(), "refund invoice", None, 10)
            .expect("bm25 search");

        let ordered_ids: Vec<&str> = hits.iter().map(|h| h.element_id.as_str()).collect();
        assert_eq!(
            ordered_ids,
            vec!["op.name", "op.path", "op.example", "op.text"]
        );
        assert!(hits[0].fused_score > 0.99);
    }

    // spec: RTE-005, INV-05
    #[test]
    fn rte_005_inv_05_hidden_elements_never_returned_or_displace_visible_topk() {
        let mut docs = Vec::new();
        for i in 0..8 {
            let mut emb = vec![0.0_f32; 8];
            emb[0] = 1.0 - (i as f32) * 0.05;
            emb[1] = (i as f32) * 0.05;
            docs.push(
                ElementDoc::new(format!("op.{i:02}"), ElementKind::Operation, "listInvoices")
                    .with_text("list customer invoices")
                    .with_embedding(emb),
            );
        }
        let index =
            HybridElementIndex::build(docs, HybridIndexConfig::default()).expect("build index");

        // Hide the top 4 exact matches (`op.00..op.03`). Asking for limit = 3 must return
        // `op.04, op.05, op.06` rather than post-filtering an empty top-3.
        let mut vis = index.all_visible_bitset();
        for i in 0..4 {
            let id = format!("op.{i:02}");
            let idx = index
                .doc_index_of(&TenantId::default_tenant(), &id)
                .expect("doc exists");
            vis.set(idx, false);
        }

        let q = vec![1.0_f32, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0];
        let hits = index
            .search_with_visibility(&default_scope(), "list invoices", Some(&q), &vis, 3)
            .expect("visibility search");

        assert_eq!(hits.len(), 3);
        let ids: Vec<&str> = hits.iter().map(|h| h.element_id.as_str()).collect();
        assert_eq!(ids, vec!["op.04", "op.05", "op.06"]);
        for hidden in ["op.00", "op.01", "op.02", "op.03"] {
            assert!(!ids.contains(&hidden));
        }

        // Cross-tenant isolation (`INV-09`)
        let other = TenantId::new("acme").expect("tenant").scope();
        let other_hits = index
            .search_with_visibility(&other, "list invoices", Some(&q), &vis, 10)
            .expect("other tenant");
        assert!(other_hits.is_empty());
    }

    // spec: RTE-006
    #[test]
    fn rte_006_flat_simd_vector_search_matches_exact_dot_and_switches_over_20k() {
        // Under threshold -> uses flat SIMD index
        let docs = vec![
            ElementDoc::new("vec.a", ElementKind::Operation, "alpha")
                .with_embedding(vec![1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0]),
            ElementDoc::new("vec.b", ElementKind::Operation, "beta")
                .with_embedding(vec![0.8, 0.6, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0]),
        ];
        let idx =
            HybridElementIndex::build(docs, HybridIndexConfig::default()).expect("flat build");
        assert!(!idx.uses_hnsw());
        let q = vec![1.0_f32, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0];
        let hits = idx
            .search(&default_scope(), "", Some(&q), 2)
            .expect("search");
        assert_eq!(hits[0].element_id, "vec.a");
        assert!((hits[0].dense_score.expect("dense") - 1.0).abs() < 1e-5);
        assert_eq!(hits[1].element_id, "vec.b");
        assert!((hits[1].dense_score.expect("dense") - 0.8).abs() < 1e-5);
    }

    // spec: RTE-001, RTE-006
    #[test]
    fn rte_001_hnsw_threshold_above_20k_and_recall_at_10_above_99_percent() {
        // 1. Verify default HNSW activation threshold strictly > 20_000 in HybridElementIndex
        let mut docs = Vec::with_capacity(20_005);
        for i in 0..20_005 {
            docs.push(
                ElementDoc::new(format!("el.{i:05}"), ElementKind::Operation, "op")
                    .with_embedding(unit_vec(8, i as u64 + 1)),
            );
        }
        let cfg = HybridIndexConfig {
            hnsw: HnswConfig {
                m: 4,
                m_max0: 8,
                ef_construction: 8,
                ef_search: 16,
            },
            ..HybridIndexConfig::default()
        };
        let hybrid = HybridElementIndex::build(docs, cfg).expect("hnsw above 20k");
        assert!(hybrid.uses_hnsw());

        // 2. Measure recall@10 >= 0.99 against exact FlatVectorIndex on 1,200 16-d vectors
        let dim = 16;
        let count = 1_200;
        let mut flat_entries = Vec::with_capacity(count);
        for i in 0..count {
            let v = unit_vec(dim, (i as u64 + 100) * 17);
            flat_entries.push((i, TenantId::default_tenant(), format!("n.{i:04}"), v));
        }
        let flat = FlatVectorIndex::build(dim, flat_entries.clone()).expect("flat exact");
        let hnsw = HnswIndex::build(
            dim,
            HnswConfig {
                m: 16,
                m_max0: 32,
                ef_construction: 200,
                ef_search: 64,
            },
            flat_entries,
        )
        .expect("hnsw");
        let vis = VisibilityBitset::new_all_visible(count);
        let tenant = TenantId::default_tenant();

        let num_queries = 40_usize;
        let k = 10_usize;
        let mut total_overlap = 0_usize;
        for q_idx in 0..num_queries {
            // Query near an existing manifold point + perturbation
            let mut q = unit_vec(dim, ((q_idx * 29 + 5) as u64 + 100) * 17);
            q[0] += 0.05;
            normalize_l2(&mut q).expect("norm q");

            let exact = flat.search(&tenant, &q, &vis, k).expect("exact");
            let approx = hnsw.search(&tenant, &q, &vis, k).expect("approx");
            let exact_set: HashSet<usize> = exact.into_iter().map(|(id, _)| id).collect();
            let hits = approx
                .iter()
                .filter(|(id, _)| exact_set.contains(id))
                .count();
            total_overlap += hits;
        }
        let recall = total_overlap as f64 / (num_queries * k) as f64;
        assert!(
            recall >= 0.99,
            "expected HNSW recall@10 >= 0.99 against exact flat scan, got {recall:.4}"
        );
    }

    // spec: RTE-001, RTE-005
    #[test]
    fn rte_001_rrf_normalization_and_hnsw_visibility_masking() {
        let dim = 8;
        let count = 64;
        let entries: Vec<_> = (0..count)
            .map(|i| {
                (
                    i,
                    TenantId::default_tenant(),
                    format!("h.{i:02}"),
                    unit_vec(dim, (i + 1) as u64),
                )
            })
            .collect();
        let hnsw = HnswIndex::build(dim, HnswConfig::default(), entries).expect("hnsw");
        let mut vis = VisibilityBitset::new_all_visible(count);
        for i in 0..60 {
            vis.set(i, false);
        }
        let tenant = TenantId::default_tenant();
        let q = unit_vec(dim, 1);
        let res = hnsw.search(&tenant, &q, &vis, 4).expect("masked hnsw");
        assert_eq!(res.len(), 4);
        assert!(res.iter().all(|(doc_id, _)| *doc_id >= 60));

        // Verify RRF formula 1 / (60 + rank) normalized by 2 / 61
        let docs = vec![
            ElementDoc::new("a", ElementKind::Operation, "a"),
            ElementDoc::new("b", ElementKind::Operation, "b"),
        ];
        let fused = fuse_rrf(&docs, &[(0, 5.0), (1, 2.0)], &[(0, 0.99)], true, 2);
        assert_eq!(fused[0].element_id, "a");
        assert!((fused[0].fused_score - 1.0).abs() < 1e-6);
        // `b` appears only in BM25 at rank 2: (1 / 62) / (2 / 61) = 61 / 124
        let expected_b = (1.0_f32 / 62.0) / RRF_TWO_CHANNEL_NORM;
        assert!((fused[1].fused_score - expected_b).abs() < 1e-6);
    }

    // spec: RTE-010, INV-05
    #[test]
    fn rte_010_inv_05_deterministic_build_hash_and_tie_breaking() {
        let doc_a = ElementDoc::new("alpha.createOrder", ElementKind::Operation, "order")
            .with_text("create order")
            .with_embedding(vec![0.5, 0.5, 0.5, 0.5]);
        let doc_b = ElementDoc::new("beta.createOrder", ElementKind::Operation, "order")
            .with_text("create order")
            .with_embedding(vec![0.5, 0.5, 0.5, 0.5]);

        let idx1 = HybridElementIndex::build(
            vec![doc_a.clone(), doc_b.clone()],
            HybridIndexConfig::default(),
        )
        .expect("idx1");
        let idx2 = HybridElementIndex::build(vec![doc_b, doc_a], HybridIndexConfig::default())
            .expect("idx2");

        assert_eq!(idx1.index_hash(), idx2.index_hash());
        assert_eq!(idx1.index_hash_hex(), idx2.index_hash_hex());

        let q = vec![0.5_f32, 0.5, 0.5, 0.5];
        let hits1 = idx1
            .search(&default_scope(), "order", Some(&q), 10)
            .expect("hits1");
        let hits2 = idx2
            .search(&default_scope(), "order", Some(&q), 10)
            .expect("hits2");
        assert_eq!(hits1, hits2);
        assert_eq!(hits1[0].element_id, "alpha.createOrder");
        assert_eq!(hits1[1].element_id, "beta.createOrder");
    }

    // spec: INV-09, INV-05, RTE-004
    #[test]
    fn bm25_hnsw_tenant_partitioning_scoped_search_visible_and_numeric_safety() {
        let ta = TenantId::new("tenant-a").expect("ta");
        let tb = TenantId::new("tenant-b").expect("tb");

        // 1. Tenant B docs containing "invoice" must NOT alter Tenant A's BM25 score (`INV-09`).
        let base_a = vec![
            ElementDoc::new("a1", ElementKind::Operation, "getInvoice")
                .with_tenant(ta.clone())
                .with_text("billing invoice"),
            ElementDoc::new("a2", ElementKind::Operation, "listUsers")
                .with_tenant(ta.clone())
                .with_text("accounts users"),
        ];
        let mut with_b = base_a.clone();
        for i in 0..20 {
            with_b.push(
                ElementDoc::new(format!("b{i}"), ElementKind::Operation, "getInvoice")
                    .with_tenant(tb.clone())
                    .with_text("billing invoice"),
            );
        }
        let idx_only_a =
            HybridElementIndex::build(base_a, HybridIndexConfig::default()).expect("idx_only_a");
        let idx_with_b =
            HybridElementIndex::build(with_b, HybridIndexConfig::default()).expect("idx_with_b");
        let hits_only =
            idx_only_a
                .bm25
                .search(&ta, "invoice", &idx_only_a.all_visible_bitset(), 10);
        let hits_both =
            idx_with_b
                .bm25
                .search(&ta, "invoice", &idx_with_b.all_visible_bitset(), 10);
        assert_eq!(hits_only.len(), 1);
        assert_eq!(hits_both.len(), 1);
        assert!(
            (hits_only[0].1 - hits_both[0].1).abs() < 1e-6,
            "Tenant B corpus leaked into Tenant A BM25 score: {} vs {}",
            hits_only[0].1,
            hits_both[0].1
        );

        // 2. ScopedElementSearch::search_visible intersects bitset and predicate, and dot-less
        // Type docs are passed with their own type name rather than `"Query"`.
        let type_doc = ElementDoc::new("type:Order", ElementKind::Type, "Order")
            .with_tenant(ta.clone())
            .with_text("customer order type");
        let op_doc = ElementDoc::new("op.order", ElementKind::Operation, "getOrder")
            .with_tenant(ta.clone())
            .with_path("Query.getOrder")
            .with_text("customer order op");
        let idx = HybridElementIndex::build(vec![type_doc, op_doc], HybridIndexConfig::default())
            .expect("idx");
        let mut mask = idx.all_visible_bitset();
        let op_pos = idx.doc_index_of(&ta, "op.order").expect("op_pos");
        mask.set(op_pos, false);
        let scoped = idx.scoped(mask);
        let seen_roots = std::sync::Mutex::new(Vec::new());
        let hits = scoped
            .search_visible(&ta.scope(), "order", None, 10, &|_, _, root, _| {
                seen_roots.lock().expect("lock").push(root.to_owned());
                root == "Order"
            })
            .expect("scoped search_visible");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].element_id, "type:Order");
        assert!(
            !seen_roots
                .lock()
                .expect("lock")
                .iter()
                .any(|r| r == "Query"),
            "masked-out Query op must not pass ScopedElementSearch bitset"
        );

        // 3. normalize_l2 accumulates in f64 (no overflow on large finite values).
        let mut huge = [1e25_f32, 0.0];
        normalize_l2(&mut huge).expect("huge finite vector");
        assert!((huge[0] - 1.0).abs() < 1e-6 && huge[1] == 0.0);

        // 4. Invalid Bm25Config rejected cleanly.
        let bad_cfg = HybridIndexConfig {
            bm25: Bm25Config {
                b: 1.5,
                ..Bm25Config::default()
            },
            ..HybridIndexConfig::default()
        };
        assert_eq!(
            HybridElementIndex::build(vec![], bad_cfg)
                .expect_err("b > 1 rejected")
                .code(),
            ErrorCode::ValidationError
        );

        // 5. HNSW partitions per tenant and tolerates huge `limit` without overflow.
        let hnsw = HnswIndex::build(
            4,
            HnswConfig::default(),
            vec![
                (0, ta.clone(), "a0".to_owned(), vec![1.0, 0.0, 0.0, 0.0]),
                (1, tb.clone(), "b0".to_owned(), vec![0.0, 1.0, 0.0, 0.0]),
            ],
        )
        .expect("partitioned hnsw");
        let vis = VisibilityBitset::new_all_visible(2);
        let h = hnsw
            .search(&ta, &[1.0, 0.0, 0.0, 0.0], &vis, usize::MAX)
            .expect("huge limit safe");
        assert_eq!(h.len(), 1);
        assert_eq!(h[0].0, 0);
    }

    // spec: OPT-010
    #[test]
    fn opt_010_sq8_and_binary_memory_ratios_and_recall_at_10() {
        let dim = 384_usize;
        let clusters = 50_usize;
        let per_cluster = 20_usize;
        let count = clusters * per_cluster;
        let tenant = TenantId::default_tenant();
        let mut raw_vecs = Vec::with_capacity(count);
        let mut entries = Vec::with_capacity(count);
        for c in 0..clusters {
            let centroid = unit_vec(dim, (c as u64 + 1) * 101);
            for m in 0..per_cluster {
                let i = c * per_cluster + m;
                let jitter = unit_vec(dim, (i as u64 + 1) * 31);
                let mut v: Vec<f32> = centroid
                    .iter()
                    .zip(jitter.iter())
                    .map(|(&a, &b)| a + 0.35 * b)
                    .collect();
                normalize_l2(&mut v).expect("norm clustered vec");
                entries.push((i, tenant.clone(), format!("e.{i:04}"), v.clone()));
                raw_vecs.push(v);
            }
        }

        let flat = FlatVectorIndex::build(dim, entries.clone()).expect("flat");
        let sq8 = Sq8VectorIndex::from_f32_vectors(dim, &raw_vecs).expect("sq8");
        let bin = BinaryVectorIndex::build(dim, entries).expect("bin");

        let f32_bytes = sq8.f32_equivalent_bytes();
        assert_eq!(f32_bytes, count * dim * 4);
        assert_eq!(bin.f32_equivalent_bytes(), f32_bytes);
        let sq8_ratio = sq8.memory_bytes() as f64 / f32_bytes as f64;
        let bin_ratio = bin.memory_bytes() as f64 / f32_bytes as f64;
        assert!(
            sq8_ratio < 0.28,
            "expected SQ8 quantized bytes < 28% of f32, got {sq8_ratio:.4}"
        );
        assert!(
            bin_ratio < 0.04,
            "expected Binary1Bit quantized bytes < 4% of f32, got {bin_ratio:.4}"
        );

        let vis = VisibilityBitset::new_all_visible(count);
        let k = 10_usize;
        let num_queries = 30_usize;
        let mut sq8_overlap = 0_usize;
        let mut bin_overlap = 0_usize;
        for q_idx in 0..num_queries {
            // Realistic query near a semantic cluster centroid with perturbation.
            let c = (q_idx * 3) % clusters;
            let centroid = unit_vec(dim, (c as u64 + 1) * 101);
            let noise = unit_vec(dim, (q_idx as u64 + 9001) * 19);
            let mut q: Vec<f32> = centroid
                .iter()
                .zip(noise.iter())
                .map(|(&a, &b)| a + 0.25 * b)
                .collect();
            normalize_l2(&mut q).expect("norm q");

            let exact = flat.search(&tenant, &q, &vis, k).expect("exact");
            let approx_sq8 = sq8.search(&tenant, &q, &vis, k).expect("sq8 search");
            let approx_sq8_raw = sq8
                .search_no_rescore(&tenant, &q, &vis, k)
                .expect("sq8 raw search");
            let approx_bin = bin.search(&tenant, &q, &vis, k).expect("bin search");
            assert_eq!(approx_sq8.len(), k);
            assert_eq!(approx_sq8_raw.len(), k);
            assert_eq!(approx_bin.len(), k);

            let exact_set: HashSet<usize> = exact.iter().map(|(id, _)| *id).collect();
            sq8_overlap += approx_sq8
                .iter()
                .filter(|(id, _)| exact_set.contains(id))
                .count();
            bin_overlap += approx_bin
                .iter()
                .filter(|(id, _)| exact_set.contains(id))
                .count();
        }
        let sq8_recall = sq8_overlap as f64 / (num_queries * k) as f64;
        let bin_recall = bin_overlap as f64 / (num_queries * k) as f64;
        assert!(
            sq8_recall >= 0.98,
            "expected SQ8 recall@10 >= 0.98, got {sq8_recall:.4}"
        );
        assert!(
            bin_recall >= 0.98,
            "expected Binary1Bit recall@10 >= 0.98, got {bin_recall:.4}"
        );

        // Visibility masking & tenant isolation enforced pre-scoring.
        let mut masked = vis;
        for i in 0..50 {
            masked.set(i, false);
        }
        let q = raw_vecs[0].clone();
        let other = TenantId::new("other").expect("other");
        assert!(
            sq8.search(&other, &q, &masked, 5)
                .expect("other sq8")
                .is_empty()
        );
        assert!(
            bin.search(&other, &q, &masked, 5)
                .expect("other bin")
                .is_empty()
        );
        assert!(
            sq8.search(&tenant, &q, &masked, 5)
                .expect("masked sq8")
                .iter()
                .all(|(id, _)| *id >= 50)
        );
        assert!(
            bin.search(&tenant, &q, &masked, 5)
                .expect("masked bin")
                .iter()
                .all(|(id, _)| *id >= 50)
        );

        // Explicit `dot_i8_16x` check against scalar reference including non-multiple-of-16 tail.
        let a: Vec<i8> = (0..37).map(|i| ((i * 7) % 255) as i8).collect();
        let b: Vec<i8> = (0..37).map(|i| ((i * 11) % 255) as i8).collect();
        let expected_dot: i64 = a
            .iter()
            .zip(b.iter())
            .map(|(&x, &y)| i64::from(x) * i64::from(y))
            .sum();
        assert_eq!(dot_i8_16x(&a, &b), expected_dot);

        // Explicit quantization modes wire cleanly into HybridElementIndex.
        let docs: Vec<ElementDoc> = (0..8)
            .map(|i| {
                ElementDoc::new(format!("q.{i:02}"), ElementKind::Operation, "searchOp")
                    .with_embedding(unit_vec(16, (i + 1) as u64))
            })
            .collect();
        for mode in [
            VectorQuantMode::Float32,
            VectorQuantMode::Sq8,
            VectorQuantMode::Binary1Bit,
        ] {
            let cfg = HybridIndexConfig {
                quantization: mode,
                ..HybridIndexConfig::default()
            };
            let hyb = HybridElementIndex::build(docs.clone(), cfg).expect("hybrid quant build");
            let qv = unit_vec(16, 1);
            let hits = hyb
                .search(&default_scope(), "", Some(&qv), 3)
                .expect("hybrid quant search");
            assert_eq!(hits[0].element_id, "q.00");
        }
    }

    // spec: OPT-010
    #[test]
    fn opt_010_bm25_block_max_wand_matches_exhaustive_exact() {
        let tenant = TenantId::default_tenant();
        let vocab = [
            "invoice",
            "ledger",
            "customer",
            "order",
            "refund",
            "payment",
            "shipment",
            "warehouse",
            "inventory",
            "tax",
            "discount",
            "account",
        ];
        // Build 600 docs so common terms span >= 4 BMW 128-doc blocks.
        let mut docs = Vec::with_capacity(600);
        for i in 0..600 {
            let name = format!("{}Action_{i:04}", vocab[i % vocab.len()]);
            let mut text_parts = vec![vocab[0]]; // skewed common term across every doc
            if i % 3 == 0 {
                text_parts.push(vocab[(i / 3) % vocab.len()]);
            }
            if i % 7 == 0 {
                text_parts.push("refund");
            }
            if i % 29 == 0 {
                text_parts.push("warehouse");
            }
            if i % 53 == 0 {
                text_parts.push("tax");
            }
            // Deliberate ties: repeat identical text for pairs.
            let text = text_parts.join(" ");
            docs.push(
                ElementDoc::new(format!("op.{i:04}"), ElementKind::Operation, name)
                    .with_path(format!("svc.{}", vocab[(i * 5) % vocab.len()]))
                    .with_text(text),
            );
        }

        let rows: Vec<Bm25InputRow<'_>> = docs
            .iter()
            .map(|d| {
                (
                    &d.tenant,
                    d.element_id.as_str(),
                    d.name.as_str(),
                    d.path.as_str(),
                    d.text.as_str(),
                    d.examples.as_slice(),
                )
            })
            .collect();
        let bm25 = Bm25Index::build(&rows, Bm25Config::default());
        assert!(
            bm25.total_blocks() > 10,
            "expected multi-block posting lists"
        );

        let all_vis = VisibilityBitset::new_all_visible(docs.len());
        let mut partial_vis = VisibilityBitset::new_all_visible(docs.len());
        for i in (0..docs.len()).step_by(2) {
            partial_vis.set(i, false);
        }

        let queries = [
            "invoice",
            "invoice refund",
            "invoice refund warehouse tax",
            "customer order payment discount",
            "invoice invoice ledger",
            "nonexistent token",
            "tax warehouse",
        ];
        for vis in [&all_vis, &partial_vis] {
            for limit in [1_usize, 5, 10, 25, 100] {
                for q in queries {
                    let bmw = bm25.search_bmw(&tenant, q, vis, limit);
                    let exh = bm25.search_exhaustive(&tenant, q, vis, limit);
                    assert_eq!(
                        bmw.len(),
                        exh.len(),
                        "length mismatch for q={q:?} limit={limit}"
                    );
                    for (pos, ((bid, bs), (eid, es))) in bmw.iter().zip(exh.iter()).enumerate() {
                        assert_eq!(
                            bid, eid,
                            "doc_id mismatch at rank {pos} for q={q:?} limit={limit}"
                        );
                        assert_eq!(
                            bs.to_bits(),
                            es.to_bits(),
                            "score mismatch at rank {pos} for q={q:?} limit={limit}: bmw={bs} exh={es}"
                        );
                    }
                }
            }
        }
    }

    // spec: OPT-010
    #[test]
    fn opt_010_csr_hnsw_parity_isolation_starvation_and_determinism() {
        let ta = TenantId::new("tenant-alpha").expect("ta");
        let tb = TenantId::new("tenant-beta").expect("tb");
        let dim = 16_usize;
        let per_tenant = 200_usize;

        let mut entries = Vec::with_capacity(per_tenant * 2);
        for i in 0..per_tenant {
            entries.push((
                i,
                ta.clone(),
                format!("a.{i:04}"),
                unit_vec(dim, (i as u64 + 10) * 13),
            ));
            entries.push((
                per_tenant + i,
                tb.clone(),
                format!("b.{i:04}"),
                unit_vec(dim, (i as u64 + 10) * 13),
            ));
        }

        let flat = FlatVectorIndex::build(dim, entries.clone()).expect("flat");
        let hnsw1 = HnswIndex::build(dim, HnswConfig::default(), entries.clone()).expect("hnsw1");
        let hnsw2 = HnswIndex::build(dim, HnswConfig::default(), entries).expect("hnsw2");

        // Verify flat CSR structure directly (no `Vec<Vec<Vec<usize>>>` layers).
        let graph_a = hnsw1.by_tenant.get(&ta).expect("graph_a");
        assert_eq!(graph_a.layer0_offsets.len(), per_tenant + 1);
        assert_eq!(graph_a.upper_node_layer_offsets.len(), per_tenant + 1);
        assert_eq!(
            *graph_a.layer0_offsets.last().expect("sentinel") as usize,
            graph_a.layer0_neighbors.len()
        );
        assert_eq!(
            *graph_a.upper_edge_offsets.last().expect("sentinel") as usize,
            graph_a.upper_neighbors.len()
        );

        let all_vis = VisibilityBitset::new_all_visible(per_tenant * 2);
        let q = unit_vec(dim, 15 * 13);
        let exact_a = flat.search(&ta, &q, &all_vis, 10).expect("exact_a");
        let r1 = hnsw1.search(&ta, &q, &all_vis, 10).expect("r1");
        let r2 = hnsw2.search(&ta, &q, &all_vis, 10).expect("r2");
        assert_eq!(r1, r2, "CSR-HNSW must be deterministic");
        assert_eq!(r1.len(), 10);
        assert!(
            r1.iter().all(|(id, _)| *id < per_tenant),
            "tenant isolation"
        );
        let exact_set: HashSet<usize> = exact_a.iter().map(|(id, _)| *id).collect();
        let overlap = r1.iter().filter(|(id, _)| exact_set.contains(id)).count();
        assert!(
            overlap >= 9,
            "expected >= 9/10 overlap with exact flat, got {overlap}"
        );

        // Visibility starvation fallback inside tenant partition only.
        let mut sparse_vis = VisibilityBitset::new_all_hidden(per_tenant * 2);
        for id in [3, 47, 111, 189, per_tenant + 5, per_tenant + 9] {
            sparse_vis.set(id, true);
        }
        let starved_a = hnsw1.search(&ta, &q, &sparse_vis, 4).expect("starved_a");
        let exact_starved_a = flat
            .search(&ta, &q, &sparse_vis, 4)
            .expect("exact_starved_a");
        assert_eq!(starved_a, exact_starved_a);
    }
}
