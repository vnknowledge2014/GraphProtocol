//! Zero-trust negative-only probabilistic filters and sketches (`spec/20-adaptive-engine.md`,
//! `ADR-057`, `OPT-001`..`OPT-005`, `OPT-012`).
//!
//! # Security Invariant (`OPT-001`, `INV-04`, `INV-09`)
//!
//! Every membership structure in this module operates strictly under a **negative-only zero-trust
//! discipline**:
//! - `false` means **definitely absent** (0% false negatives guaranteed).
//! - `true` means **maybe present** and must always be verified authoritatively.
//! - Filters MUST never emit `Allow` authorization decisions or skip Cedar evaluation.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{PoisonError, RwLock};

use thiserror::Error;

use crate::csprng::csprng_bytes_32;

/// Hard upper bound on serialized probabilistic filter payloads (`4 MiB`, `OPT-002`).
pub const MAX_FILTER_BYTES: usize = 4 * 1024 * 1024;

/// Default deterministic seed used by [`SplitBlockBloomFilter::new`] so independently constructed
/// filters with identical shape can be unioned with [`SplitBlockBloomFilter::merge_or`].
const DEFAULT_SBBF_SEED: u64 = 0x9e37_79b9_7f4a_7c15;

/// Fixed domain seed used by [`BinaryFuse8Filter::from_bytes_slice`] and `contains_bytes`.
const DEFAULT_FUSE_BYTES_SEED: u64 = 0xd6e8_feb8_6659_fd93;

/// Fixed domain seed used by [`HyperLogLog::insert_bytes`].
const DEFAULT_HLL_BYTES_SEED: u64 = 0xa24b_aed4_963e_e407;

/// Serialization magic header for [`SplitBlockBloomFilter`].
const SBBF_MAGIC: &[u8; 4] = b"GSBF";

/// Serialization format version for [`SplitBlockBloomFilter`].
const SBBF_VERSION: u8 = 1;

/// Fixed binary header size: `magic[4] + version[1] + reserved[3] + seed[8] + block_count[4]`.
const SBBF_HEADER_LEN: usize = 20;

/// Bytes per 256-bit Split-Block Bloom block (`[u32; 8]`).
const SBBF_BLOCK_BYTES: usize = 32;

/// Maximum blocks allowed within [`MAX_FILTER_BYTES`].
const MAX_SBBF_BLOCKS: usize = (MAX_FILTER_BYTES - SBBF_HEADER_LEN) / SBBF_BLOCK_BYTES;

/// Standard Parquet/Arrow Split-Block Bloom odd multiplicative salts.
const SBBF_SALT: [u32; 8] = [
    0x47b6_137b,
    0x4497_4d91,
    0x8824_ad5b,
    0xa2b7_289d,
    0x7054_95c7,
    0x2df1_424b,
    0x9efc_4947,
    0x5c6b_fb31,
];

/// Maximum deterministic seeds attempted during [`BinaryFuse8Filter`] peeling before fallback.
const FUSE_MAX_SEEDS: u64 = 32;

/// Minimum fallback FPR matching an 8-bit fingerprint (`~1/256`).
const FUSE_FALLBACK_FPR: f64 = 0.004;

/// Fixed row count for [`CountMinSketch`] (`OPT-004`).
const CMS_ROWS: usize = 4;

/// Minimum and maximum power-of-two widths for [`CountMinSketch`] (max `4 MiB` total).
const CMS_MIN_WIDTH: usize = 16;
const CMS_MAX_WIDTH: usize = MAX_FILTER_BYTES / (CMS_ROWS * std::mem::size_of::<u32>());

/// Precision bits for [`HyperLogLog`] (`2^10 = 1024` byte registers, `OPT-005`).
const HLL_PRECISION: u32 = 10;
const HLL_REGISTERS: usize = 1 << HLL_PRECISION;
/// Bias-correction constant `alpha_m = 0.7213 / (1 + 1.079 / m)` for `m = 1024`.
const HLL_ALPHA_1024: f64 = 0.7213 / (1.0 + 1.079 / (HLL_REGISTERS as f64));

/// Errors returned by bounded filter serialization and union operations (`OPT-002`).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum FilterError {
    /// Serialized payload exceeded [`MAX_FILTER_BYTES`].
    #[error("filter payload size {bytes} exceeds maximum {max_bytes} bytes")]
    Oversized {
        /// Observed byte length.
        bytes: usize,
        /// Configured hard ceiling.
        max_bytes: usize,
    },
    /// Header, magic, version, or payload layout was invalid.
    #[error("malformed filter encoding: {0}")]
    Malformed(&'static str),
    /// Attempted to merge two filters with incompatible block counts or hash seeds.
    #[error("cannot merge filters: lhs has {lhs} blocks, rhs has {rhs} blocks")]
    BlockCountMismatch {
        /// Block count of the destination filter.
        lhs: usize,
        /// Block count of the source filter.
        rhs: usize,
    },
    /// Attempted to merge two filters with different hash seeds.
    #[error("cannot merge filters with different hash seeds")]
    SeedMismatch,
}

/// Bijective 64-bit SplitMix finalizer.
#[inline]
#[must_use]
const fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

/// Folded 128-bit multiply mixer for high-avalanche salted hashing without `unsafe`.
#[inline]
#[must_use]
const fn folded_mul(a: u64, b: u64) -> u64 {
    let prod = (a as u128).wrapping_mul(b as u128);
    (prod as u64) ^ ((prod >> 64) as u64)
}

/// Deterministic salted 64-bit hash for arbitrary byte slices.
#[inline]
#[must_use]
pub fn hash_bytes_salted(bytes: &[u8], seed: u64) -> u64 {
    let mut state = splitmix64(seed ^ (bytes.len() as u64));
    let (chunks, tail) = bytes.as_chunks::<8>();
    for chunk in chunks {
        let word = u64::from_le_bytes(*chunk);
        state = folded_mul(
            state ^ word.wrapping_add(0x9e37_79b9_7f4a_7c15),
            0xa076_1d64_78bd_642f,
        );
    }
    if !tail.is_empty() {
        let mut buf = [0_u8; 8];
        buf[..tail.len()].copy_from_slice(tail);
        let word = u64::from_le_bytes(buf);
        state = folded_mul(state ^ word, 0xe703_7ed1_a0b4_28db);
    }
    splitmix64(state ^ ((bytes.len() as u64).rotate_left(17)))
}

#[inline]
const fn sbbf_block_index(hash: u64, block_count: usize) -> usize {
    let hi = hash >> 32;
    ((hi.wrapping_mul(block_count as u64)) >> 32) as usize
}

#[inline]
fn sbbf_mask(hash: u64) -> [u32; 8] {
    let x = hash as u32;
    let mut mask = [0_u32; 8];
    for (dst, &salt) in mask.iter_mut().zip(&SBBF_SALT) {
        *dst = 1_u32 << (x.wrapping_mul(salt) >> 27);
    }
    mask
}

/// Register-blocked 256-bit Split-Block Bloom Filter (`OPT-002`, `ADR-057`).
///
/// Each insertion and lookup touches exactly one 32-byte logical block (`[u32; 8]`), setting or
/// testing one bit per 32-bit lane. Guarantees 0% false negatives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SplitBlockBloomFilter {
    blocks: Vec<[u32; 8]>,
    seed: u64,
}

impl SplitBlockBloomFilter {
    /// Constructs a new [`SplitBlockBloomFilter`] sized for `expected_items` at target `fpr`.
    ///
    /// Non-finite `fpr` defaults to `0.01`; finite values are clamped to `[1e-6, 0.5]`. Block
    /// allocation is capped so serialized bytes never exceed [`MAX_FILTER_BYTES`].
    #[must_use]
    pub fn new(expected_items: usize, fpr: f64) -> Self {
        Self::new_with_seed(expected_items, fpr, DEFAULT_SBBF_SEED)
    }

    /// Constructs a new [`SplitBlockBloomFilter`] with an explicit deterministic seed.
    #[must_use]
    pub fn new_with_seed(expected_items: usize, fpr: f64, seed: u64) -> Self {
        let clamped_fpr = if fpr.is_finite() {
            fpr.clamp(1e-6, 0.5)
        } else {
            0.01
        };
        let num_blocks = if expected_items == 0 {
            1
        } else {
            let ln2 = std::f64::consts::LN_2;
            // ~1.15x classic Bloom bits/key compensates for per-256-bit-block load variance.
            let bits_per_key = ((-clamped_fpr.ln()) / (ln2 * ln2) * 1.15).max(8.0);
            let total_bits = (expected_items as f64) * bits_per_key;
            let raw_blocks = (total_bits / 256.0).ceil();
            if raw_blocks.is_finite() && raw_blocks >= 1.0 {
                let bounded = raw_blocks.min(MAX_SBBF_BLOCKS as f64);
                (bounded as usize).clamp(1, MAX_SBBF_BLOCKS)
            } else {
                MAX_SBBF_BLOCKS
            }
        };
        Self {
            blocks: vec![[0_u32; 8]; num_blocks],
            seed,
        }
    }

    /// Inserts a pre-hashed 64-bit key digest.
    pub fn insert_hash(&mut self, hash: u64) {
        let mixed = splitmix64(hash ^ self.seed);
        let idx = sbbf_block_index(mixed, self.blocks.len());
        let mask = sbbf_mask(mixed);
        if let Some(block) = self.blocks.get_mut(idx) {
            for (word, m) in block.iter_mut().zip(mask) {
                *word |= m;
            }
        }
    }

    /// Returns `false` if `hash` is definitely absent; `true` if it may be present (`OPT-001`).
    #[must_use]
    pub fn contains_hash(&self, hash: u64) -> bool {
        let mixed = splitmix64(hash ^ self.seed);
        let idx = sbbf_block_index(mixed, self.blocks.len());
        let mask = sbbf_mask(mixed);
        let Some(block) = self.blocks.get(idx) else {
            return false;
        };
        block.iter().zip(mask).all(|(&word, m)| (word & m) != 0)
    }

    /// Inserts an arbitrary byte key.
    pub fn insert_bytes(&mut self, key: &[u8]) {
        self.insert_hash(hash_bytes_salted(key, self.seed));
    }

    /// Returns `false` if `key` is definitely absent; `true` if it may be present (`OPT-001`).
    #[must_use]
    pub fn contains_bytes(&self, key: &[u8]) -> bool {
        self.contains_hash(hash_bytes_salted(key, self.seed))
    }

    /// Computes the bitwise OR union of `other` into `self`.
    ///
    /// # Errors
    ///
    /// Returns [`FilterError::BlockCountMismatch`] or [`FilterError::SeedMismatch`] if shapes or
    /// seeds differ.
    pub fn merge_or(&mut self, other: &Self) -> Result<(), FilterError> {
        if self.seed != other.seed {
            return Err(FilterError::SeedMismatch);
        }
        if self.blocks.len() != other.blocks.len() {
            return Err(FilterError::BlockCountMismatch {
                lhs: self.blocks.len(),
                rhs: other.blocks.len(),
            });
        }
        for (dst, src) in self.blocks.iter_mut().zip(&other.blocks) {
            for (dw, &sw) in dst.iter_mut().zip(src) {
                *dw |= sw;
            }
        }
        Ok(())
    }

    /// Serializes the filter into a bounded little-endian binary frame (`<= MAX_FILTER_BYTES`).
    ///
    /// # Errors
    ///
    /// Returns [`FilterError::Oversized`] if the encoded frame would exceed [`MAX_FILTER_BYTES`].
    pub fn to_bytes(&self) -> Result<Vec<u8>, FilterError> {
        let payload_bytes = self
            .blocks
            .len()
            .checked_mul(SBBF_BLOCK_BYTES)
            .and_then(|n| n.checked_add(SBBF_HEADER_LEN))
            .ok_or(FilterError::Oversized {
                bytes: usize::MAX,
                max_bytes: MAX_FILTER_BYTES,
            })?;
        if payload_bytes > MAX_FILTER_BYTES {
            return Err(FilterError::Oversized {
                bytes: payload_bytes,
                max_bytes: MAX_FILTER_BYTES,
            });
        }
        let block_count = u32::try_from(self.blocks.len()).map_err(|_| FilterError::Oversized {
            bytes: payload_bytes,
            max_bytes: MAX_FILTER_BYTES,
        })?;
        let mut out = Vec::with_capacity(payload_bytes);
        out.extend_from_slice(SBBF_MAGIC);
        out.push(SBBF_VERSION);
        out.extend_from_slice(&[0_u8; 3]);
        out.extend_from_slice(&self.seed.to_le_bytes());
        out.extend_from_slice(&block_count.to_le_bytes());
        for block in &self.blocks {
            for &word in block {
                out.extend_from_slice(&word.to_le_bytes());
            }
        }
        Ok(out)
    }

    /// Deserializes a bounded [`SplitBlockBloomFilter`] frame, rejecting oversized or malformed
    /// inputs (`OPT-002`).
    ///
    /// # Errors
    ///
    /// Returns [`FilterError::Oversized`] or [`FilterError::Malformed`] on invalid frames.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, FilterError> {
        if bytes.len() > MAX_FILTER_BYTES {
            return Err(FilterError::Oversized {
                bytes: bytes.len(),
                max_bytes: MAX_FILTER_BYTES,
            });
        }
        if bytes.len() < SBBF_HEADER_LEN {
            return Err(FilterError::Malformed("truncated header"));
        }
        if &bytes[..4] != SBBF_MAGIC {
            return Err(FilterError::Malformed("invalid magic header"));
        }
        if bytes[4] != SBBF_VERSION {
            return Err(FilterError::Malformed("unsupported format version"));
        }
        if bytes[5..8] != [0_u8; 3] {
            return Err(FilterError::Malformed("non-zero reserved header bytes"));
        }
        let seed_bytes: [u8; 8] = bytes[8..16]
            .try_into()
            .map_err(|_| FilterError::Malformed("invalid seed field"))?;
        let count_bytes: [u8; 4] = bytes[16..20]
            .try_into()
            .map_err(|_| FilterError::Malformed("invalid block count field"))?;
        let seed = u64::from_le_bytes(seed_bytes);
        let block_count = u32::from_le_bytes(count_bytes) as usize;
        if block_count == 0 || block_count > MAX_SBBF_BLOCKS {
            return Err(FilterError::Malformed("block count out of valid range"));
        }
        let expected_len = SBBF_HEADER_LEN
            .checked_add(
                block_count
                    .checked_mul(SBBF_BLOCK_BYTES)
                    .ok_or(FilterError::Malformed("block byte length overflow"))?,
            )
            .ok_or(FilterError::Malformed("frame byte length overflow"))?;
        if bytes.len() != expected_len {
            return Err(FilterError::Malformed(
                "payload length does not match header",
            ));
        }

        let mut blocks = Vec::with_capacity(block_count);
        let (block_slices, _) = bytes[SBBF_HEADER_LEN..].as_chunks::<SBBF_BLOCK_BYTES>();
        for slice in block_slices {
            let mut block = [0_u32; 8];
            let (word_slices, _) = slice.as_chunks::<4>();
            for (dst, &wb) in block.iter_mut().zip(word_slices) {
                *dst = u32::from_le_bytes(wb);
            }
            blocks.push(block);
        }
        Ok(Self { blocks, seed })
    }

    /// Estimates the current false-positive probability from the observed bit fill ratio.
    ///
    /// For a 256-bit block testing one bit in each of 8 words, the collision probability scales
    /// approximately as `fill_ratio^8`.
    #[must_use]
    pub fn estimated_fpr(&self) -> f64 {
        let total_bits = self.blocks.len().saturating_mul(256);
        if total_bits == 0 {
            return 0.0;
        }
        let set_bits: u64 = self
            .blocks
            .iter()
            .flat_map(|b| b.iter())
            .map(|w| u64::from(w.count_ones()))
            .sum();
        let fill = (set_bits as f64) / (total_bits as f64);
        fill.powi(8).clamp(0.0, 1.0)
    }

    /// Returns the heap byte size occupied by the bit blocks.
    #[must_use]
    pub fn memory_bytes(&self) -> usize {
        self.blocks.len().saturating_mul(SBBF_BLOCK_BYTES)
    }

    /// Returns the number of 256-bit blocks.
    #[must_use]
    pub fn block_count(&self) -> usize {
        self.blocks.len()
    }

    /// Clears all set bits in-place while retaining allocated blocks.
    pub fn clear(&mut self) {
        self.blocks.fill([0_u32; 8]);
    }
}

#[derive(Debug, Clone)]
enum FuseBacking {
    Empty,
    Fuse {
        seed: u64,
        segment_length: usize,
        segment_length_mask: usize,
        segment_count_length: usize,
        fingerprints: Box<[u8]>,
    },
    BloomFallback(SplitBlockBloomFilter),
}

/// Immutable 8-bit 3-wise Binary Fuse Filter with automatic [`SplitBlockBloomFilter`] fallback
/// (`OPT-003`, `ADR-057`).
///
/// Guarantees 0% false negatives for every possible keyset including duplicates, singletons, empty
/// slices, and adversarial inputs where peeling stalls.
#[derive(Debug, Clone)]
pub struct BinaryFuse8Filter {
    backing: FuseBacking,
    key_count: usize,
}

impl BinaryFuse8Filter {
    /// Builds an immutable [`BinaryFuse8Filter`] from pre-hashed 64-bit keys.
    ///
    /// Duplicate hashes are deduplicated prior to peeling. If peeling fails across all
    /// deterministic seeds, construction falls back transparently to a
    /// [`SplitBlockBloomFilter`] sized for `~1/256` FPR.
    #[must_use]
    pub fn from_hashes(hashes: &[u64]) -> Self {
        if hashes.is_empty() {
            return Self {
                backing: FuseBacking::Empty,
                key_count: 0,
            };
        }
        let mut unique = hashes.to_vec();
        unique.sort_unstable();
        unique.dedup();
        let key_count = unique.len();

        let (seg_len, seg_count_len, array_len) = fuse_geometry(key_count);
        let seg_len_mask = seg_len - 1;
        for attempt in 0..FUSE_MAX_SEEDS {
            let seed = splitmix64(0x243f_6a88_85a3_08d3_u64.wrapping_add(attempt));
            if let Some(fingerprints) = try_build_fuse8(
                &unique,
                seed,
                seg_len,
                seg_len_mask,
                seg_count_len,
                array_len,
            ) {
                return Self {
                    backing: FuseBacking::Fuse {
                        seed,
                        segment_length: seg_len,
                        segment_length_mask: seg_len_mask,
                        segment_count_length: seg_count_len,
                        fingerprints,
                    },
                    key_count,
                };
            }
        }

        let mut fallback = SplitBlockBloomFilter::new(key_count, FUSE_FALLBACK_FPR);
        for &h in &unique {
            fallback.insert_hash(h);
        }
        Self {
            backing: FuseBacking::BloomFallback(fallback),
            key_count,
        }
    }

    /// Builds an immutable [`BinaryFuse8Filter`] from raw byte slices.
    #[must_use]
    pub fn from_bytes_slice(keys: &[&[u8]]) -> Self {
        let hashes: Vec<u64> = keys
            .iter()
            .map(|k| hash_bytes_salted(k, DEFAULT_FUSE_BYTES_SEED))
            .collect();
        Self::from_hashes(&hashes)
    }

    /// Returns `false` if `hash` is definitely absent; `true` if it may be present (`OPT-001`).
    #[must_use]
    pub fn contains_hash(&self, hash: u64) -> bool {
        match &self.backing {
            FuseBacking::Empty => false,
            FuseBacking::Fuse {
                seed,
                segment_length,
                segment_length_mask,
                segment_count_length,
                fingerprints,
            } => {
                let h = splitmix64(hash ^ *seed);
                let (h0, h1, h2) = fuse_slots(
                    h,
                    *segment_length,
                    *segment_length_mask,
                    *segment_count_length,
                );
                let (Some(&f0), Some(&f1), Some(&f2)) = (
                    fingerprints.get(h0),
                    fingerprints.get(h1),
                    fingerprints.get(h2),
                ) else {
                    return true;
                };
                fuse_fingerprint8(h) == (f0 ^ f1 ^ f2)
            }
            FuseBacking::BloomFallback(bloom) => bloom.contains_hash(hash),
        }
    }

    /// Returns `false` if `key` is definitely absent; `true` if it may be present (`OPT-001`).
    #[must_use]
    pub fn contains_bytes(&self, key: &[u8]) -> bool {
        self.contains_hash(hash_bytes_salted(key, DEFAULT_FUSE_BYTES_SEED))
    }

    /// Returns the payload memory footprint in bytes.
    #[must_use]
    pub fn memory_bytes(&self) -> usize {
        match &self.backing {
            FuseBacking::Empty => 0,
            FuseBacking::Fuse { fingerprints, .. } => fingerprints.len(),
            FuseBacking::BloomFallback(bloom) => bloom.memory_bytes(),
        }
    }

    /// Returns the effective bits per unique inserted key (`0.0` when empty).
    #[must_use]
    pub fn bits_per_key(&self) -> f64 {
        if self.key_count == 0 {
            return 0.0;
        }
        (self.memory_bytes() as f64 * 8.0) / (self.key_count as f64)
    }

    /// Returns `true` when backed by the compact 3-wise Binary Fuse fingerprint table rather than
    /// the [`SplitBlockBloomFilter`] fallback.
    #[must_use]
    pub const fn is_fuse_backed(&self) -> bool {
        !matches!(self.backing, FuseBacking::BloomFallback(_))
    }
}

fn fuse_geometry(size: usize) -> (usize, usize, usize) {
    let ln_size = (size as f64).ln().max(1.0);
    let exp = (ln_size / 3.33_f64.ln() + 2.25).floor().clamp(2.0, 18.0) as u32;
    let seg_len = 1_usize << exp;
    let size_factor = if size <= 1 {
        4.0
    } else {
        let ratio = 1_000_000.0_f64.ln() / (size as f64).ln();
        (0.875 + 0.25 * ratio).clamp(1.125, 2.5)
    };
    let min_cap = ((size as f64) * size_factor).ceil().max(3.0) as usize;
    let seg_count = min_cap.div_ceil(seg_len).max(3);
    let array_len = seg_count.saturating_mul(seg_len);
    let seg_count_len = seg_count.saturating_sub(2).saturating_mul(seg_len);
    (seg_len, seg_count_len, array_len)
}

#[inline]
const fn fuse_slots(
    mixed_hash: u64,
    segment_length: usize,
    segment_length_mask: usize,
    segment_count_length: usize,
) -> (usize, usize, usize) {
    let h0 = (((mixed_hash as u128).wrapping_mul(segment_count_length as u128)) >> 64) as usize;
    let mut h1 = h0 + segment_length;
    let mut h2 = h1 + segment_length;
    h1 ^= ((mixed_hash >> 18) as usize) & segment_length_mask;
    h2 ^= (mixed_hash as usize) & segment_length_mask;
    (h0, h1, h2)
}

#[inline]
const fn fuse_fingerprint8(mixed_hash: u64) -> u8 {
    let folded = (mixed_hash ^ (mixed_hash >> 32)).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    (folded >> 56) as u8
}

fn try_build_fuse8(
    unique_hashes: &[u64],
    seed: u64,
    seg_len: usize,
    seg_len_mask: usize,
    seg_count_len: usize,
    array_len: usize,
) -> Option<Box<[u8]>> {
    if array_len == 0 || seg_count_len == 0 || array_len > MAX_FILTER_BYTES {
        return None;
    }
    let size = unique_hashes.len();
    let mut t2count = vec![0_u32; array_len];
    let mut t2hash = vec![0_u64; array_len];

    for &key_hash in unique_hashes {
        let h = splitmix64(key_hash ^ seed);
        let (h0, h1, h2) = fuse_slots(h, seg_len, seg_len_mask, seg_count_len);
        for idx in [h0, h1, h2] {
            let count = t2count.get_mut(idx)?;
            *count = count.checked_add(1)?;
            let xor = t2hash.get_mut(idx)?;
            *xor ^= h;
        }
    }

    let mut queue = Vec::with_capacity(size);
    for (idx, &count) in t2count.iter().enumerate() {
        if count == 1 {
            queue.push(idx);
        }
    }

    let mut stack = Vec::with_capacity(size);
    while let Some(alone_idx) = queue.pop() {
        if t2count.get(alone_idx).copied() != Some(1) {
            continue;
        }
        let h = t2hash.get(alone_idx).copied()?;
        stack.push((h, alone_idx));
        let (h0, h1, h2) = fuse_slots(h, seg_len, seg_len_mask, seg_count_len);
        for idx in [h0, h1, h2] {
            let count = t2count.get_mut(idx)?;
            *count = count.saturating_sub(1);
            let xor = t2hash.get_mut(idx)?;
            *xor ^= h;
            if *count == 1 {
                queue.push(idx);
            }
        }
    }

    if stack.len() != size {
        return None;
    }

    let mut fingerprints = vec![0_u8; array_len];
    for (h, alone_idx) in stack.into_iter().rev() {
        let (h0, h1, h2) = fuse_slots(h, seg_len, seg_len_mask, seg_count_len);
        let mut val = fuse_fingerprint8(h);
        for idx in [h0, h1, h2] {
            if idx != alone_idx {
                val ^= fingerprints.get(idx).copied()?;
            }
        }
        let slot = fingerprints.get_mut(alone_idx)?;
        *slot = val;
    }

    Some(fingerprints.into_boxed_slice())
}

/// 4-row CSPRNG-salted saturating `u32` Count-Min Sketch (`OPT-004`, `ADR-057`).
///
/// Guarantees `estimate_bytes(k) >= true_count(k)` (up to `u32::MAX` saturation). Per-instance
/// OS entropy from [`csprng_bytes_32`] thwarts adversarial hash-collision flooding.
#[derive(Debug, Clone)]
pub struct CountMinSketch {
    rows: Vec<u32>,
    width: usize,
    mask: usize,
    row_seeds: [u64; CMS_ROWS],
}

impl CountMinSketch {
    /// Constructs a new [`CountMinSketch`] salted with fresh OS entropy from [`csprng_bytes_32`].
    ///
    /// `width` is rounded up to a power of two within `[16, CMS_MAX_WIDTH]`.
    #[must_use]
    pub fn new(width: usize) -> Self {
        Self::with_seed(width, csprng_bytes_32())
    }

    /// Constructs a deterministic [`CountMinSketch`] from an explicit 32-byte seed (tests).
    #[must_use]
    pub fn with_seed(width: usize, seed: [u8; 32]) -> Self {
        let clamped = width.clamp(CMS_MIN_WIDTH, CMS_MAX_WIDTH);
        let pow2_width = clamped.next_power_of_two().min(CMS_MAX_WIDTH);
        let row_seeds = [
            read_u64_le(&seed, 0),
            read_u64_le(&seed, 8),
            read_u64_le(&seed, 16),
            read_u64_le(&seed, 24),
        ];
        Self {
            rows: vec![0_u32; CMS_ROWS.saturating_mul(pow2_width)],
            width: pow2_width,
            mask: pow2_width - 1,
            row_seeds,
        }
    }

    /// Increments the sketch frequency estimate for `key` by `1` using saturating arithmetic.
    pub fn increment_bytes(&mut self, key: &[u8]) {
        self.increment_by(key, 1);
    }

    /// Increments the sketch frequency estimate for `key` by `delta` using saturating arithmetic.
    pub fn increment_by(&mut self, key: &[u8], delta: u32) {
        for (row, &seed) in self.row_seeds.iter().enumerate() {
            let col = (hash_bytes_salted(key, seed) as usize) & self.mask;
            let idx = row * self.width + col;
            if let Some(cell) = self.rows.get_mut(idx) {
                *cell = cell.saturating_add(delta);
            }
        }
    }

    /// Returns the upper-bound frequency estimate for `key` (minimum across all 4 rows).
    #[must_use]
    pub fn estimate_bytes(&self, key: &[u8]) -> u32 {
        let mut min_val = u32::MAX;
        for (row, &seed) in self.row_seeds.iter().enumerate() {
            let col = (hash_bytes_salted(key, seed) as usize) & self.mask;
            let idx = row * self.width + col;
            let cell = self.rows.get(idx).copied().unwrap_or(0);
            if cell < min_val {
                min_val = cell;
            }
        }
        min_val
    }

    /// Resets all counters to zero while keeping allocated storage and row salts.
    pub fn reset(&mut self) {
        self.rows.fill(0);
    }

    /// Returns the heap byte size occupied by the counter matrix.
    #[must_use]
    pub fn memory_bytes(&self) -> usize {
        self.rows.len().saturating_mul(std::mem::size_of::<u32>())
    }
}

#[inline]
fn read_u64_le(src: &[u8; 32], offset: usize) -> u64 {
    let mut buf = [0_u8; 8];
    if let Some(slice) = src.get(offset..offset + 8) {
        buf.copy_from_slice(slice);
    }
    u64::from_le_bytes(buf)
}

/// 10-bit precision (`1024` byte registers) HyperLogLog cardinality estimator (`OPT-005`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HyperLogLog {
    registers: [u8; HLL_REGISTERS],
}

impl Default for HyperLogLog {
    fn default() -> Self {
        Self::new()
    }
}

impl HyperLogLog {
    /// Creates an empty [`HyperLogLog`] estimator (`1024` bytes of register state).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            registers: [0_u8; HLL_REGISTERS],
        }
    }

    /// Records a pre-hashed 64-bit element digest.
    pub fn insert_hash(&mut self, hash: u64) {
        let h = splitmix64(hash);
        let idx = (h >> (64 - HLL_PRECISION)) as usize;
        let shifted = h << HLL_PRECISION;
        let max_rank = (64 - HLL_PRECISION) + 1;
        let rho = (shifted.leading_zeros() + 1).min(max_rank) as u8;
        if let Some(reg) = self.registers.get_mut(idx)
            && rho > *reg
        {
            *reg = rho;
        }
    }

    /// Records an arbitrary byte element.
    pub fn insert_bytes(&mut self, key: &[u8]) {
        self.insert_hash(hash_bytes_salted(key, DEFAULT_HLL_BYTES_SEED));
    }

    /// Estimates distinct cardinality using harmonic mean with linear counting for low ranges.
    #[must_use]
    pub fn estimate_cardinality(&self) -> u64 {
        let m = HLL_REGISTERS as f64;
        let mut harmonic_sum = 0.0_f64;
        let mut zeros = 0_usize;
        for &reg in &self.registers {
            if reg == 0 {
                zeros += 1;
            }
            harmonic_sum += f64::from(1_u8).mul_add(0.0, (-f64::from(reg)).exp2());
        }
        if harmonic_sum <= 0.0 {
            return 0;
        }
        let raw = HLL_ALPHA_1024 * m * m / harmonic_sum;
        let est = if raw <= 2.5 * m && zeros > 0 {
            m * (m / (zeros as f64)).ln()
        } else {
            raw
        };
        if est.is_finite() && est > 0.0 {
            est.round() as u64
        } else {
            0
        }
    }

    /// Merges another [`HyperLogLog`] estimator into `self` via register-wise maximum.
    pub fn merge_from(&mut self, other: &Self) {
        for (dst, &src) in self.registers.iter_mut().zip(&other.registers) {
            if src > *dst {
                *dst = src;
            }
        }
    }

    /// Resets all 1024 registers to zero.
    pub fn reset(&mut self) {
        self.registers.fill(0);
    }

    /// Returns the fixed register storage size (`1024` bytes).
    #[must_use]
    pub const fn memory_bytes(&self) -> usize {
        HLL_REGISTERS
    }
}

/// Snapshot metrics returned by [`RotatingNegativeShield::stats`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShieldStats {
    /// Lookups proven definitely absent (`false`), bypassing authoritative storage reads.
    pub hit_bypass_count: u64,
    /// Lookups returning `true` ("maybe present"), forwarded for authoritative verification.
    pub maybe_hit_count: u64,
    /// Total insertions performed across all windows.
    pub insert_count: u64,
    /// Total bytes held by `current` + `previous` filter windows.
    pub memory_bytes: usize,
    /// Number of window rotations completed.
    pub rotation_count: u64,
}

#[derive(Debug)]
struct ShieldWindows {
    current: SplitBlockBloomFilter,
    previous: SplitBlockBloomFilter,
    expected_per_window: usize,
    fpr: f64,
    rotation_count: u64,
}

/// Dual-window (`current` + `previous`) negative-only shield (`OPT-001`, `OPT-012`, `ADR-057`).
///
/// Guarantees 0% false negatives for every key inserted in either the active or immediately
/// preceding window. Uses a minimal, poison-safe [`RwLock`] held only for single-block bit
/// checks/updates (never across `.await`).
#[derive(Debug)]
pub struct RotatingNegativeShield {
    windows: RwLock<ShieldWindows>,
    hit_bypass_count: AtomicU64,
    maybe_hit_count: AtomicU64,
    insert_count: AtomicU64,
}

impl RotatingNegativeShield {
    /// Creates a new [`RotatingNegativeShield`] sized for `expected_per_window` keys per window.
    #[must_use]
    pub fn new(expected_per_window: usize, fpr: f64) -> Self {
        let current = SplitBlockBloomFilter::new(expected_per_window, fpr);
        let previous = SplitBlockBloomFilter::new(expected_per_window, fpr);
        Self {
            windows: RwLock::new(ShieldWindows {
                current,
                previous,
                expected_per_window,
                fpr,
                rotation_count: 0,
            }),
            hit_bypass_count: AtomicU64::new(0),
            maybe_hit_count: AtomicU64::new(0),
            insert_count: AtomicU64::new(0),
        }
    }

    /// Inserts `key` into the active (`current`) window.
    pub fn insert_bytes(&self, key: &[u8]) {
        let mut guard = self.windows.write().unwrap_or_else(PoisonError::into_inner);
        guard.current.insert_bytes(key);
        drop(guard);
        self.insert_count.fetch_add(1, Ordering::Relaxed);
    }

    /// Returns `false` if `key` is definitely absent from both active and previous windows, or
    /// `true` if it may be present and requires authoritative verification (`OPT-001`).
    #[must_use]
    pub fn might_contain_bytes(&self, key: &[u8]) -> bool {
        let guard = self.windows.read().unwrap_or_else(PoisonError::into_inner);
        let hit = guard.current.contains_bytes(key) || guard.previous.contains_bytes(key);
        drop(guard);
        if hit {
            self.maybe_hit_count.fetch_add(1, Ordering::Relaxed);
        } else {
            self.hit_bypass_count.fetch_add(1, Ordering::Relaxed);
        }
        hit
    }

    /// Advances the active window to `previous` and replaces `current` with a fresh empty filter.
    pub fn rotate_window(&self) {
        let mut guard = self.windows.write().unwrap_or_else(PoisonError::into_inner);
        let fresh = SplitBlockBloomFilter::new(guard.expected_per_window, guard.fpr);
        let prev = std::mem::replace(&mut guard.current, fresh);
        guard.previous = prev;
        guard.rotation_count = guard.rotation_count.saturating_add(1);
    }

    /// Count of lookups proven definitely absent (authoritative lookup bypassed).
    #[must_use]
    pub fn hit_bypass_count(&self) -> u64 {
        self.hit_bypass_count.load(Ordering::Relaxed)
    }

    /// Count of lookups returning "maybe present" (authoritative lookup required).
    #[must_use]
    pub fn maybe_hit_count(&self) -> u64 {
        self.maybe_hit_count.load(Ordering::Relaxed)
    }

    /// Total number of keys inserted across all windows.
    #[must_use]
    pub fn insert_count(&self) -> u64 {
        self.insert_count.load(Ordering::Relaxed)
    }

    /// Returns a snapshot of shield counters and memory usage.
    #[must_use]
    pub fn stats(&self) -> ShieldStats {
        let guard = self.windows.read().unwrap_or_else(PoisonError::into_inner);
        let memory_bytes = guard
            .current
            .memory_bytes()
            .saturating_add(guard.previous.memory_bytes());
        let rotation_count = guard.rotation_count;
        drop(guard);
        ShieldStats {
            hit_bypass_count: self.hit_bypass_count(),
            maybe_hit_count: self.maybe_hit_count(),
            insert_count: self.insert_count(),
            memory_bytes,
            rotation_count,
        }
    }
}
