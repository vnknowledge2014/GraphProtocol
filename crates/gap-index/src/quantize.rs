//! Quantized dense vector indexes (`SQ8` Int8 scalar quantization and `1-bit` packed binary
//! Hamming scan) with pre-scoring tenant/visibility filtering and exact `f32` rescoring
//! (`spec/20-adaptive-engine.md`, `OPT-010`, `VEC-001`, `VEC-002`, `INV-05`, `INV-09`, `ARC-002`).

use std::cmp::Ordering;
use std::collections::BinaryHeap;
use std::mem::size_of;

use gap_core::error::{ErrorCode, GapError, GapResult};
use gap_core::ids::TenantId;

use crate::{VisibilityBitset, cmp_f32_desc_nan_last, dot_product_8x, normalize_l2};

/// Minimum candidate pool size rescored in exact `f32` for [`Sq8VectorIndex::search`].
const SQ8_MIN_RESCORE_POOL: usize = 64;

/// Rescore pool multiplier (`4 * limit`) for [`Sq8VectorIndex::search`].
const SQ8_RESCORE_MULTIPLIER: usize = 4;

/// Dimension threshold below which [`BinaryVectorIndex::search`] uses higher rescore oversampling
/// to compensate for higher relative Hamming-distance variance at low bit widths.
const BINARY_LOW_DIM_THRESHOLD: usize = 256;

/// Minimum candidate pool size rescored in exact `f32` for low-dim (`<= 256`) [`BinaryVectorIndex::search`].
const BINARY_LOW_DIM_MIN_RESCORE_POOL: usize = 768;

/// Rescore pool multiplier (`64 * limit`) for low-dim (`<= 256`) [`BinaryVectorIndex::search`].
const BINARY_LOW_DIM_RESCORE_MULTIPLIER: usize = 64;

/// Minimum candidate pool size rescored in exact `f32` for higher-dim (`> 256`) [`BinaryVectorIndex::search`].
const BINARY_HIGH_DIM_MIN_RESCORE_POOL: usize = 256;

/// Rescore pool multiplier (`16 * limit`) for higher-dim (`> 256`) [`BinaryVectorIndex::search`].
const BINARY_HIGH_DIM_RESCORE_MULTIPLIER: usize = 16;

/// Chunk size (in 16-lane blocks) ensuring `i32` accumulators in [`dot_i8_16x`] never overflow
/// even for arbitrarily high vector dimensions (`8192 * 16 * 128 * 128 = 2.15e9` -> use `4096`).
const DOT_I8_SAFE_BLOCK_CHUNKS: usize = 4_096;

/// 16-wide unrolled `i8` dot product structured to auto-vectorize cleanly to NEON/AVX2
/// (`OPT-010`, `#![forbid(unsafe_code)]`).
///
/// Missing lanes beyond the shorter slice contribute `0`. Accumulates lanes in `i32` bounded
/// blocks before widening to `i64` so arbitrary vector lengths cannot overflow.
#[must_use]
#[inline]
pub fn dot_i8_16x(a: &[i8], b: &[i8]) -> i64 {
    let len = a.len().min(b.len());
    let (chunks_a, rem_a) = a[..len].as_chunks::<16>();
    let (chunks_b, rem_b) = b[..len].as_chunks::<16>();

    let mut total = 0_i64;
    let mut off = 0_usize;
    while off < chunks_a.len() {
        let end = (off + DOT_I8_SAFE_BLOCK_CHUNKS).min(chunks_a.len());
        let mut acc = [0_i32; 16];
        for (ca, cb) in chunks_a[off..end].iter().zip(chunks_b[off..end].iter()) {
            acc[0] += i32::from(ca[0]) * i32::from(cb[0]);
            acc[1] += i32::from(ca[1]) * i32::from(cb[1]);
            acc[2] += i32::from(ca[2]) * i32::from(cb[2]);
            acc[3] += i32::from(ca[3]) * i32::from(cb[3]);
            acc[4] += i32::from(ca[4]) * i32::from(cb[4]);
            acc[5] += i32::from(ca[5]) * i32::from(cb[5]);
            acc[6] += i32::from(ca[6]) * i32::from(cb[6]);
            acc[7] += i32::from(ca[7]) * i32::from(cb[7]);
            acc[8] += i32::from(ca[8]) * i32::from(cb[8]);
            acc[9] += i32::from(ca[9]) * i32::from(cb[9]);
            acc[10] += i32::from(ca[10]) * i32::from(cb[10]);
            acc[11] += i32::from(ca[11]) * i32::from(cb[11]);
            acc[12] += i32::from(ca[12]) * i32::from(cb[12]);
            acc[13] += i32::from(ca[13]) * i32::from(cb[13]);
            acc[14] += i32::from(ca[14]) * i32::from(cb[14]);
            acc[15] += i32::from(ca[15]) * i32::from(cb[15]);
        }
        for lane in acc {
            total += i64::from(lane);
        }
        off = end;
    }

    for (&x, &y) in rem_a.iter().zip(rem_b.iter()) {
        total += i64::from(i32::from(x) * i32::from(y));
    }
    total
}

#[derive(Debug, Clone, Copy)]
struct QuantizedParams {
    scale: f32,
    zero_point: f32,
    code_sum: i64,
}

/// Quantizes a normalized `f32` vector into asymmetric signed Int8 codes (`[-127, 127]`) using
/// per-vector midpoint `zero_point` and `scale`, preserving full dynamic range even for skewed or
/// strictly positive/negative vectors without `i8` offset overflow.
fn quantize_sq8(vec: &[f32], dst: &mut Vec<i8>) -> QuantizedParams {
    if vec.is_empty() {
        return QuantizedParams {
            scale: 0.0,
            zero_point: 0.0,
            code_sum: 0,
        };
    }
    let mut min_v = vec[0];
    let mut max_v = vec[0];
    for &v in &vec[1..] {
        if v < min_v {
            min_v = v;
        }
        if v > max_v {
            max_v = v;
        }
    }
    let zero_point = 0.5 * (min_v + max_v);
    let half_range = 0.5 * (max_v - min_v);
    if !half_range.is_finite() || half_range <= 0.0 {
        dst.resize(dst.len() + vec.len(), 0);
        return QuantizedParams {
            scale: 0.0,
            zero_point,
            code_sum: 0,
        };
    }
    let scale = half_range / 127.0;
    let inv_scale = 1.0 / scale;
    let mut code_sum = 0_i64;
    for &v in vec {
        let q = ((v - zero_point) * inv_scale).round().clamp(-127.0, 127.0) as i8;
        dst.push(q);
        code_sum += i64::from(q);
    }
    QuantizedParams {
        scale,
        zero_point,
        code_sum,
    }
}

#[inline]
fn approx_sq8_dot(
    dim: usize,
    q_codes: &[i8],
    q_params: QuantizedParams,
    v_codes: &[i8],
    v_params: QuantizedParams,
) -> f32 {
    let raw_dot = dot_i8_16x(q_codes, v_codes) as f32;
    let d = dim as f32;
    q_params.scale * v_params.scale * raw_dot
        + q_params.scale * v_params.zero_point * (q_params.code_sum as f32)
        + v_params.scale * q_params.zero_point * (v_params.code_sum as f32)
        + d * q_params.zero_point * v_params.zero_point
}

/// Min-heap wrapper popping the *worst* candidate (lowest score; on tie, lexicographically largest
/// `tie_key`).
#[derive(Debug, Clone, Copy)]
struct WorstSlot<'a> {
    slot: usize,
    score: f32,
    tie_key: &'a str,
}

impl WorstSlot<'_> {
    #[inline]
    fn better_than(&self, other: &Self) -> bool {
        match cmp_f32_desc_nan_last(self.score, other.score) {
            Ordering::Less => true,
            Ordering::Greater => false,
            Ordering::Equal => self.tie_key < other.tie_key,
        }
    }
}

impl PartialEq for WorstSlot<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.slot == other.slot && self.score.to_bits() == other.score.to_bits()
    }
}
impl Eq for WorstSlot<'_> {}

impl Ord for WorstSlot<'_> {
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
impl PartialOrd for WorstSlot<'_> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Debug, Clone, Copy)]
struct WorstHamming<'a> {
    slot: usize,
    dist: u32,
    tie_key: &'a str,
}

impl WorstHamming<'_> {
    #[inline]
    fn better_than(&self, other: &Self) -> bool {
        match self.dist.cmp(&other.dist) {
            Ordering::Less => true,
            Ordering::Greater => false,
            Ordering::Equal => self.tie_key < other.tie_key,
        }
    }
}

impl PartialEq for WorstHamming<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.slot == other.slot && self.dist == other.dist
    }
}
impl Eq for WorstHamming<'_> {}

impl Ord for WorstHamming<'_> {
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
impl PartialOrd for WorstHamming<'_> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

fn push_top_k_slot<'a>(heap: &mut BinaryHeap<WorstSlot<'a>>, limit: usize, cand: WorstSlot<'a>) {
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

fn push_top_k_hamming<'a>(
    heap: &mut BinaryHeap<WorstHamming<'a>>,
    limit: usize,
    cand: WorstHamming<'a>,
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

/// Asymmetric per-vector Int8 scalar-quantized (`SQ8`) vector index with 16-wide unrolled integer
/// dot product, pre-scoring tenant/visibility filtering, and exact `f32` rescoring (`OPT-010`,
/// `INV-05`, `INV-09`).
#[derive(Debug, Clone)]
pub struct Sq8VectorIndex {
    dim: usize,
    codes: Vec<i8>,
    scales: Vec<f32>,
    zero_points: Vec<f32>,
    code_sums: Vec<i64>,
    raw_vectors: Vec<f32>,
    doc_ids: Vec<usize>,
    tie_keys: Vec<String>,
    tenants: Vec<TenantId>,
}

impl Sq8VectorIndex {
    /// Builds an [`Sq8VectorIndex`] from `(doc_id, tenant, tie_key, vector)` entries.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::ValidationError`] on zero dimension with non-empty input, dimension
    /// mismatches, non-finite values, or buffer size overflow.
    pub fn build(dim: usize, entries: Vec<(usize, TenantId, String, Vec<f32>)>) -> GapResult<Self> {
        if dim == 0 && !entries.is_empty() {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                "SQ8 index dimension must be > 0",
            ));
        }
        let total_elems = entries.len().checked_mul(dim).ok_or_else(|| {
            GapError::new(
                ErrorCode::ValidationError,
                "SQ8 vector index buffer size overflow",
            )
        })?;
        let n = entries.len();
        let mut codes = Vec::with_capacity(total_elems);
        let mut scales = Vec::with_capacity(n);
        let mut zero_points = Vec::with_capacity(n);
        let mut code_sums = Vec::with_capacity(n);
        let mut raw_vectors = Vec::with_capacity(total_elems);
        let mut doc_ids = Vec::with_capacity(n);
        let mut tie_keys = Vec::with_capacity(n);
        let mut tenants = Vec::with_capacity(n);

        for (doc_id, tenant, tie_key, mut vec) in entries {
            if vec.len() != dim {
                return Err(GapError::new(
                    ErrorCode::ValidationError,
                    format!(
                        "SQ8 embedding dimension mismatch for `{tie_key}`: expected {dim}, got {}",
                        vec.len()
                    ),
                ));
            }
            normalize_l2(&mut vec)?;
            let params = quantize_sq8(&vec, &mut codes);
            scales.push(params.scale);
            zero_points.push(params.zero_point);
            code_sums.push(params.code_sum);
            raw_vectors.extend_from_slice(&vec);
            doc_ids.push(doc_id);
            tie_keys.push(tie_key);
            tenants.push(tenant);
        }

        Ok(Self {
            dim,
            codes,
            scales,
            zero_points,
            code_sums,
            raw_vectors,
            doc_ids,
            tie_keys,
            tenants,
        })
    }

    /// Convenience constructor for benchmarking and standalone single-tenant use assigning
    /// `doc_id = 0..vectors.len()` under [`TenantId::default_tenant`].
    ///
    /// # Errors
    ///
    /// Propagates validation errors from [`Self::build`].
    pub fn from_f32_vectors(dim: usize, vectors: &[Vec<f32>]) -> GapResult<Self> {
        let tenant = TenantId::default_tenant();
        let entries = vectors
            .iter()
            .enumerate()
            .map(|(i, v)| (i, tenant.clone(), format!("v.{i:08}"), v.clone()))
            .collect();
        Self::build(dim, entries)
    }

    /// Dimensionality of indexed vectors.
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

    /// Heap bytes occupied by the quantized SQ8 representation (`codes`, `scales`,
    /// `zero_points`, and precomputed `code_sums`), excluding the exact `f32` rescore buffer.
    #[must_use]
    pub fn memory_bytes(&self) -> usize {
        self.codes
            .len()
            .saturating_mul(size_of::<i8>())
            .saturating_add(self.scales.len().saturating_mul(size_of::<f32>()))
            .saturating_add(self.zero_points.len().saturating_mul(size_of::<f32>()))
            .saturating_add(self.code_sums.len().saturating_mul(size_of::<i64>()))
    }

    /// Equivalent raw `f32` vector storage bytes (`len * dim * 4`).
    #[must_use]
    pub fn f32_equivalent_bytes(&self) -> usize {
        self.doc_ids
            .len()
            .saturating_mul(self.dim)
            .saturating_mul(size_of::<f32>())
    }

    /// Total vector storage bytes including the exact `f32` rescore buffer (`ADR-021`).
    #[must_use]
    pub fn total_allocated_bytes(&self) -> usize {
        self.memory_bytes()
            .saturating_add(self.raw_vectors.len().saturating_mul(size_of::<f32>()))
    }

    fn scan_quantized(
        &self,
        tenant: &TenantId,
        norm_query: &[f32],
        visibility: &VisibilityBitset,
        candidate_k: usize,
    ) -> Vec<WorstSlot<'_>> {
        let mut q_codes = Vec::with_capacity(self.dim);
        let q_params = quantize_sq8(norm_query, &mut q_codes);

        let mut top_k: BinaryHeap<WorstSlot<'_>> = BinaryHeap::with_capacity(candidate_k.min(256));
        for (slot, (&doc_id, row_tenant)) in
            self.doc_ids.iter().zip(self.tenants.iter()).enumerate()
        {
            if row_tenant != tenant || !visibility.is_visible(doc_id) {
                continue;
            }
            let start = slot * self.dim;
            let v_codes = &self.codes[start..start + self.dim];
            let v_params = QuantizedParams {
                scale: self.scales[slot],
                zero_point: self.zero_points[slot],
                code_sum: self.code_sums[slot],
            };
            let score = approx_sq8_dot(self.dim, &q_codes, q_params, v_codes, v_params);
            push_top_k_slot(
                &mut top_k,
                candidate_k,
                WorstSlot {
                    slot,
                    score,
                    tie_key: self.tie_keys[slot].as_str(),
                },
            );
        }
        top_k.into_vec()
    }

    /// Searches using only the quantized `i8` representation without `f32` rescoring.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::ValidationError`] on query dimension mismatch or non-finite entries.
    pub fn search_no_rescore(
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

        let mut cands = self.scan_quantized(tenant, &norm_query, visibility, limit);
        cands.sort_by(|a, b| {
            if a.better_than(b) {
                Ordering::Less
            } else if b.better_than(a) {
                Ordering::Greater
            } else {
                Ordering::Equal
            }
        });
        Ok(cands
            .into_iter()
            .map(|c| (self.doc_ids[c.slot], c.score))
            .collect())
    }

    /// Searches quantized SQ8 vectors with pre-scoring `tenant` + `visibility` filtering, then
    /// rescores the top `max(4 * limit, 64)` candidates in exact `f32` (`OPT-010`, `INV-05`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::ValidationError`] on query dimension mismatch or non-finite entries.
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

        let rescore_k = limit
            .saturating_mul(SQ8_RESCORE_MULTIPLIER)
            .max(SQ8_MIN_RESCORE_POOL)
            .min(self.doc_ids.len());
        let candidates = self.scan_quantized(tenant, &norm_query, visibility, rescore_k);

        let mut rescored: Vec<WorstSlot<'_>> = candidates
            .into_iter()
            .map(|cand| {
                let start = cand.slot * self.dim;
                let exact = dot_product_8x(&norm_query, &self.raw_vectors[start..start + self.dim]);
                WorstSlot {
                    slot: cand.slot,
                    score: exact,
                    tie_key: cand.tie_key,
                }
            })
            .collect();
        rescored.sort_by(|a, b| {
            if a.better_than(b) {
                Ordering::Less
            } else if b.better_than(a) {
                Ordering::Greater
            } else {
                Ordering::Equal
            }
        });
        rescored.truncate(limit);
        Ok(rescored
            .into_iter()
            .map(|c| (self.doc_ids[c.slot], c.score))
            .collect())
    }
}

fn pack_sign_bits_centered(vec: &[f32], dim_means: &[f32], dst: &mut Vec<u64>) {
    let words = vec.len().div_ceil(64);
    let base = dst.len();
    dst.resize(base + words, 0_u64);
    for (idx, (&val, &mean)) in vec.iter().zip(dim_means.iter()).enumerate() {
        if val - mean >= 0.0 {
            dst[base + idx / 64] |= 1_u64 << (idx % 64);
        }
    }
}

#[inline]
fn hamming_distance_u64(a: &[u64], b: &[u64]) -> u32 {
    let mut dist = 0_u32;
    for (&wa, &wb) in a.iter().zip(b.iter()) {
        dist = dist.saturating_add((wa ^ wb).count_ones());
    }
    dist
}

/// 1-bit mean-centered sign-quantized packed `u64` binary vector index using hardware
/// `u64::count_ones()` Hamming distance pre-filtering and exact `f32` rescoring (`OPT-010`,
/// `INV-05`, `INV-09`).
#[derive(Debug, Clone)]
pub struct BinaryVectorIndex {
    dim: usize,
    words_per_vec: usize,
    dim_means: Vec<f32>,
    codes: Vec<u64>,
    raw_vectors: Vec<f32>,
    doc_ids: Vec<usize>,
    tie_keys: Vec<String>,
    tenants: Vec<TenantId>,
}

impl BinaryVectorIndex {
    /// Builds a [`BinaryVectorIndex`] from `(doc_id, tenant, tie_key, vector)` entries.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::ValidationError`] on zero dimension with non-empty input, dimension
    /// mismatches, non-finite values, or buffer size overflow.
    pub fn build(dim: usize, entries: Vec<(usize, TenantId, String, Vec<f32>)>) -> GapResult<Self> {
        if dim == 0 && !entries.is_empty() {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                "binary vector index dimension must be > 0",
            ));
        }
        let words_per_vec = dim.div_ceil(64);
        let total_words = entries.len().checked_mul(words_per_vec).ok_or_else(|| {
            GapError::new(
                ErrorCode::ValidationError,
                "binary vector index code buffer overflow",
            )
        })?;
        let total_floats = entries.len().checked_mul(dim).ok_or_else(|| {
            GapError::new(
                ErrorCode::ValidationError,
                "binary vector index raw buffer overflow",
            )
        })?;

        let n = entries.len();
        let mut codes = Vec::with_capacity(total_words);
        let mut mean_sums = if n == 0 {
            Vec::new()
        } else {
            vec![0.0_f64; dim]
        };
        let mut raw_vectors = Vec::with_capacity(total_floats);
        let mut doc_ids = Vec::with_capacity(n);
        let mut tie_keys = Vec::with_capacity(n);
        let mut tenants = Vec::with_capacity(n);

        for (doc_id, tenant, tie_key, mut vec) in entries {
            if vec.len() != dim {
                return Err(GapError::new(
                    ErrorCode::ValidationError,
                    format!(
                        "binary embedding dimension mismatch for `{tie_key}`: expected {dim}, got {}",
                        vec.len()
                    ),
                ));
            }
            normalize_l2(&mut vec)?;
            for (sum, &val) in mean_sums.iter_mut().zip(vec.iter()) {
                *sum += f64::from(val);
            }
            raw_vectors.extend_from_slice(&vec);
            doc_ids.push(doc_id);
            tie_keys.push(tie_key);
            tenants.push(tenant);
        }

        let dim_means: Vec<f32> = if n == 0 {
            Vec::new()
        } else {
            let count = n as f64;
            mean_sums
                .into_iter()
                .map(|sum| (sum / count) as f32)
                .collect()
        };
        for slot in 0..n {
            let start = slot * dim;
            pack_sign_bits_centered(&raw_vectors[start..start + dim], &dim_means, &mut codes);
        }

        Ok(Self {
            dim,
            words_per_vec,
            dim_means,
            codes,
            raw_vectors,
            doc_ids,
            tie_keys,
            tenants,
        })
    }

    /// Convenience constructor for benchmarking and standalone single-tenant use assigning
    /// `doc_id = 0..vectors.len()` under [`TenantId::default_tenant`].
    ///
    /// # Errors
    ///
    /// Propagates validation errors from [`Self::build`].
    pub fn from_f32_vectors(dim: usize, vectors: &[Vec<f32>]) -> GapResult<Self> {
        let tenant = TenantId::default_tenant();
        let entries = vectors
            .iter()
            .enumerate()
            .map(|(i, v)| (i, tenant.clone(), format!("b.{i:08}"), v.clone()))
            .collect();
        Self::build(dim, entries)
    }

    /// Dimensionality of indexed vectors.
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

    /// Heap bytes occupied by the packed 1-bit sign vectors and per-dimension centering means
    /// (excluding the exact `f32` rescore buffer).
    #[must_use]
    pub fn memory_bytes(&self) -> usize {
        self.codes
            .len()
            .saturating_mul(size_of::<u64>())
            .saturating_add(self.dim_means.len().saturating_mul(size_of::<f32>()))
    }

    /// Equivalent raw `f32` vector storage bytes (`len * dim * 4`).
    #[must_use]
    pub fn f32_equivalent_bytes(&self) -> usize {
        self.doc_ids
            .len()
            .saturating_mul(self.dim)
            .saturating_mul(size_of::<f32>())
    }

    /// Total vector storage bytes including the exact `f32` rescore buffer (`ADR-021`).
    #[must_use]
    pub fn total_allocated_bytes(&self) -> usize {
        self.memory_bytes()
            .saturating_add(self.raw_vectors.len().saturating_mul(size_of::<f32>()))
    }

    /// Searches packed 1-bit mean-centered sign vectors using hardware `count_ones()` Hamming
    /// distance with pre-scoring `tenant` + `visibility` filtering, then rescores a
    /// dimension-adaptive candidate pool in exact `f32` (`max(64 * limit, 768)` for `dim <= 256`,
    /// `max(16 * limit, 256)` for `dim > 256`) (`OPT-010`, `INV-05`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::ValidationError`] on query dimension mismatch or non-finite entries.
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

        let mut q_bits = Vec::with_capacity(self.words_per_vec);
        pack_sign_bits_centered(&norm_query, &self.dim_means, &mut q_bits);

        let (multiplier, min_pool) = if self.dim <= BINARY_LOW_DIM_THRESHOLD {
            (
                BINARY_LOW_DIM_RESCORE_MULTIPLIER,
                BINARY_LOW_DIM_MIN_RESCORE_POOL,
            )
        } else {
            (
                BINARY_HIGH_DIM_RESCORE_MULTIPLIER,
                BINARY_HIGH_DIM_MIN_RESCORE_POOL,
            )
        };
        let rescore_k = limit
            .saturating_mul(multiplier)
            .max(min_pool)
            .min(self.doc_ids.len());
        let mut top_k: BinaryHeap<WorstHamming<'_>> =
            BinaryHeap::with_capacity(rescore_k.min(1024));

        for (slot, (&doc_id, row_tenant)) in
            self.doc_ids.iter().zip(self.tenants.iter()).enumerate()
        {
            if row_tenant != tenant || !visibility.is_visible(doc_id) {
                continue;
            }
            let start = slot * self.words_per_vec;
            let dist =
                hamming_distance_u64(&q_bits, &self.codes[start..start + self.words_per_vec]);
            push_top_k_hamming(
                &mut top_k,
                rescore_k,
                WorstHamming {
                    slot,
                    dist,
                    tie_key: self.tie_keys[slot].as_str(),
                },
            );
        }

        let mut rescored: Vec<WorstSlot<'_>> = top_k
            .into_iter()
            .map(|cand| {
                let start = cand.slot * self.dim;
                let exact = dot_product_8x(&norm_query, &self.raw_vectors[start..start + self.dim]);
                WorstSlot {
                    slot: cand.slot,
                    score: exact,
                    tie_key: cand.tie_key,
                }
            })
            .collect();
        rescored.sort_by(|a, b| {
            if a.better_than(b) {
                Ordering::Less
            } else if b.better_than(a) {
                Ordering::Greater
            } else {
                Ordering::Equal
            }
        });
        rescored.truncate(limit);
        Ok(rescored
            .into_iter()
            .map(|c| (self.doc_ids[c.slot], c.score))
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;
    use crate::FlatVectorIndex;

    struct SplitMix64(u64);

    impl SplitMix64 {
        const fn new(seed: u64) -> Self {
            Self(seed)
        }

        fn next_u64(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }

        fn next_f32(&mut self) -> f32 {
            ((self.next_u64() >> 40) as f32) / ((1_u64 << 24) as f32)
        }

        fn next_approx_normal(&mut self) -> f32 {
            let mut sum = 0.0_f32;
            for _ in 0..6 {
                sum += self.next_f32();
            }
            (sum - 3.0) * 2.0_f32.sqrt()
        }

        fn next_usize(&mut self, bound: usize) -> usize {
            (self.next_u64() as usize) % bound
        }
    }

    // spec: OPT-010
    #[test]
    fn binary_dim_means_centering_and_empty_index() {
        let empty = BinaryVectorIndex::from_f32_vectors(128, &[]).expect("empty build");
        assert!(empty.is_empty());
        assert!(empty.dim_means.is_empty());
        assert_eq!(empty.memory_bytes(), 0);

        // Vectors clustered strictly in the positive orthant with strong shared bias:
        // uncentered sign bits collapse nearly every code to all-1s, while `dim_means`
        // centering separates dimensions relative to the corpus mean.
        let dim = 64_usize;
        let count = 200_usize;
        let mut rng = SplitMix64::new(0xB1A5_CE17);
        let mut vectors = Vec::with_capacity(count);
        for _ in 0..count {
            let v: Vec<f32> = (0..dim)
                .map(|d| {
                    2.0 + if d % 2 == 0 { 0.35 } else { -0.35 } + rng.next_approx_normal() * 0.25
                })
                .collect();
            vectors.push(v);
        }

        let bin = BinaryVectorIndex::from_f32_vectors(dim, &vectors).expect("binary build");
        assert_eq!(bin.dim_means.len(), dim);
        assert_eq!(
            bin.memory_bytes(),
            bin.codes.len() * size_of::<u64>() + dim * size_of::<f32>()
        );
        // Verify stored mean matches f64 mean of normalized vectors.
        for d in 0..dim {
            let expected = (0..count)
                .map(|i| f64::from(bin.raw_vectors[i * dim + d]))
                .sum::<f64>()
                / (count as f64);
            assert!(
                (f64::from(bin.dim_means[d]) - expected).abs() < 1e-6,
                "dim {d}: got {}, expected {expected}",
                bin.dim_means[d]
            );
        }
        // Centered codes must contain a healthy mix of 0 and 1 bits instead of collapsing to all-1s.
        let ones: u32 = bin.codes.iter().map(|w| w.count_ones()).sum();
        let total_bits = (count * dim) as u32;
        assert!(
            ones > total_bits / 4 && ones < (total_bits * 3) / 4,
            "expected balanced centered sign bits, got {ones}/{total_bits}"
        );

        let tenant = TenantId::default_tenant();
        let entries: Vec<_> = vectors
            .iter()
            .enumerate()
            .map(|(i, v)| (i, tenant.clone(), format!("b.{i:08}"), v.clone()))
            .collect();
        let flat = FlatVectorIndex::build(dim, entries).expect("flat build");
        let vis = VisibilityBitset::new_all_visible(count);

        let mut recall_sum = 0.0_f64;
        let queries = 20_usize;
        for _ in 0..queries {
            let base = &vectors[rng.next_usize(count)];
            let q: Vec<f32> = base
                .iter()
                .map(|&x| x + rng.next_approx_normal() * 0.02)
                .collect();
            let exact = flat.search(&tenant, &q, &vis, 10).expect("flat search");
            let approx = bin.search(&tenant, &q, &vis, 10).expect("bin search");
            let exact_ids: HashSet<usize> = exact.into_iter().map(|(id, _)| id).collect();
            let hits = approx
                .into_iter()
                .filter(|(id, _)| exact_ids.contains(id))
                .count();
            recall_sum += hits as f64 / exact_ids.len() as f64;
        }
        let recall = recall_sum / queries as f64;
        assert!(
            recall >= 0.99,
            "expected centered Recall@10 >= 0.99 on positive-orthant data, got {recall:.4}"
        );
    }

    // spec: OPT-010
    #[test]
    fn binary_128d_clustered_recall_at_10_and_memory_ratio() {
        let dim = 128_usize;
        let clusters = 64_usize;
        let per_cluster = 64_usize;
        let count = clusters * per_cluster;
        let cluster_sigma = 0.08_f32;
        let query_jitter = 0.03_f32;
        let num_queries = 50_usize;
        let top_k = 10_usize;

        let mut rng = SplitMix64::new(0x4741_505F_4D32_3100 ^ 0x2002);
        let mut centroids = Vec::with_capacity(clusters);
        for _ in 0..clusters {
            let mut c: Vec<f32> = (0..dim).map(|_| rng.next_approx_normal()).collect();
            normalize_l2(&mut c).expect("norm centroid");
            centroids.push(c);
        }

        let mut vectors = Vec::with_capacity(count);
        for i in 0..count {
            let centroid = &centroids[i % clusters];
            let mut v: Vec<f32> = centroid
                .iter()
                .map(|&cv| cv + rng.next_approx_normal() * cluster_sigma)
                .collect();
            normalize_l2(&mut v).expect("norm vec");
            vectors.push(v);
        }

        let tenant = TenantId::default_tenant();
        let entries: Vec<_> = vectors
            .iter()
            .enumerate()
            .map(|(i, v)| (i, tenant.clone(), format!("vec.{i:06}"), v.clone()))
            .collect();
        let flat = FlatVectorIndex::build(dim, entries).expect("flat build");
        let bin = BinaryVectorIndex::from_f32_vectors(dim, &vectors).expect("binary build");

        let ratio = bin.memory_bytes() as f64 / bin.f32_equivalent_bytes() as f64;
        assert!(
            ratio <= 0.05,
            "expected BinaryVectorIndex memory_bytes <= 5% of f32, got {ratio:.4}"
        );

        let vis = VisibilityBitset::new_all_visible(count);
        let mut recall_sum = 0.0_f64;
        for _ in 0..num_queries {
            let base = &vectors[rng.next_usize(count)];
            let mut q: Vec<f32> = base
                .iter()
                .map(|&bv| bv + rng.next_approx_normal() * query_jitter)
                .collect();
            normalize_l2(&mut q).expect("norm query");

            let exact = flat.search(&tenant, &q, &vis, top_k).expect("flat search");
            let approx = bin.search(&tenant, &q, &vis, top_k).expect("bin search");
            assert_eq!(approx.len(), top_k);

            let exact_ids: HashSet<usize> = exact.into_iter().map(|(id, _)| id).collect();
            let hits = approx
                .into_iter()
                .filter(|(id, _)| exact_ids.contains(id))
                .count();
            recall_sum += hits as f64 / exact_ids.len() as f64;
        }
        let recall = recall_sum / num_queries as f64;
        assert!(
            recall >= 0.95,
            "expected 128-dim clustered Recall@10 >= 0.95, got {recall:.4}"
        );
    }
}
