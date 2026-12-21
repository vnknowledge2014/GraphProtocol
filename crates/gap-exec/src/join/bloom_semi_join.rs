//! Bounded tenant-scoped Bloom / Binary-Fuse8 semi-join pushdown filter and adaptive join
//! strategy selection (`spec/20-adaptive-engine.md`, `OPT-001`, `OPT-002`, `OPT-003`, `OPT-012`,
//! `INV-09`, `INV-18`).
//!
//! Every filter strictly follows the **negative-only zero-trust discipline** (`OPT-001`):
//! - `false` proves definite absence (0% false negatives guaranteed).
//! - `true` means "maybe present" and candidate rows MUST always be verified by exact join
//!   equality on [`CanonicalJoinKey::as_encoded`].

use gap_core::config::AdaptiveEngineConfig;
use gap_core::error::{ErrorCode, GapError, GapResult};
use gap_core::filters::{BinaryFuse8Filter, FilterError, MAX_FILTER_BYTES, SplitBlockBloomFilter};
use gap_core::hw_profile::JoinStrategy;
use gap_core::ids::TenantId;
use serde_json::Value;

use super::{CanonicalJoinKey, canonical_key_hash128, write_canonical_value};

/// Wire envelope magic for serialized [`BloomSemiJoinFilter`] payloads.
const BSJ_MAGIC: &[u8; 4] = b"GBSJ";

/// Wire envelope format version.
const BSJ_VERSION: u8 = 1;

/// Kind tag for `SplitBlockBloomFilter`-backed wire payloads.
const BSJ_KIND_SBBF: u8 = 1;

/// Fixed envelope header size: `magic[4] + version[1] + kind[1] + tenant_scoped[1] + reserved[3] + tenant_tag[32]`.
const BSJ_HEADER_LEN: usize = 42;

/// Mirror of `gap_core::filters` fixed header size (`magic[4] + version[1] + reserved[3] + seed[8] + block_count[4]`).
const SBBF_HEADER_LEN: usize = 20;

/// Mirror of `gap_core::filters` 256-bit block size (`[u32; 8]`).
const SBBF_BLOCK_BYTES: usize = 32;

/// Domain-separation prefix for tenant tags (`INV-09`).
const TENANT_TAG_DOMAIN: &[u8] = b"gap-bsj-tenant-v1:";

/// Domain-separated 32-byte tenant binding digest (`INV-09`).
fn compute_tenant_tag(tenant: &TenantId) -> [u8; 32] {
    let t_bytes = tenant.as_str().as_bytes();
    let mut input = Vec::with_capacity(TENANT_TAG_DOMAIN.len() + t_bytes.len());
    input.extend_from_slice(TENANT_TAG_DOMAIN);
    input.extend_from_slice(t_bytes);
    gap_sec::crypto::blake3_hash(&input)
}

/// Mixes a precomputed 128-bit canonical key digest and optional tenant tag into a deterministic
/// 64-bit filter hash.
#[inline]
fn filter_hash64(hash128: u128, tenant_tag: Option<&[u8; 32]>) -> u64 {
    let lo = hash128 as u64;
    let hi = (hash128 >> 64) as u64;
    let mut mix = lo ^ hi.rotate_left(31);
    if let Some(tag) = tenant_tag {
        let t0 = u64::from_le_bytes([
            tag[0], tag[1], tag[2], tag[3], tag[4], tag[5], tag[6], tag[7],
        ]);
        let t1 = u64::from_le_bytes([
            tag[8], tag[9], tag[10], tag[11], tag[12], tag[13], tag[14], tag[15],
        ]);
        mix ^= t0 ^ t1.rotate_left(17);
    }
    let mut z = mix.wrapping_add(0x9e37_79b9_7f4a_7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// Estimates total serialized wire bytes for a `SplitBlockBloomFilter` with `key_count` keys at
/// `fpr`, returning `None` if it overflows or exceeds `effective_cap`.
fn estimate_sbbf_wire_bytes(key_count: usize, fpr: f64, effective_cap: usize) -> Option<usize> {
    let clamped_fpr = if fpr.is_finite() {
        fpr.clamp(1e-6, 0.5)
    } else {
        0.01
    };
    let blocks = if key_count == 0 {
        1_usize
    } else {
        let ln2 = std::f64::consts::LN_2;
        let bits_per_key = ((-clamped_fpr.ln()) / (ln2 * ln2) * 1.15).max(8.0);
        let total_bits = (key_count as f64) * bits_per_key;
        let raw_blocks = (total_bits / 256.0).ceil();
        if !raw_blocks.is_finite() || raw_blocks < 1.0 || raw_blocks > (usize::MAX as f64) {
            return None;
        }
        raw_blocks as usize
    };
    let total = BSJ_HEADER_LEN
        .checked_add(SBBF_HEADER_LEN)?
        .checked_add(blocks.checked_mul(SBBF_BLOCK_BYTES)?)?;
    (total <= effective_cap).then_some(total)
}

#[derive(Debug, Clone)]
enum SemiJoinFilterBacking {
    Bloom(SplitBlockBloomFilter),
    Fuse(BinaryFuse8Filter),
}

/// Bounded semi-join pushdown filter wrapping [`SplitBlockBloomFilter`] or immutable
/// [`BinaryFuse8Filter`] (`OPT-001`, `OPT-002`, `OPT-003`, `OPT-012`, `INV-09`).
#[derive(Debug, Clone)]
pub struct BloomSemiJoinFilter {
    backing: SemiJoinFilterBacking,
    tenant_tag: Option<[u8; 32]>,
}

impl BloomSemiJoinFilter {
    /// Builds a serializable `SplitBlockBloomFilter`-backed semi-join filter for `keys`.
    ///
    /// Returns `None` if the filter frame would exceed `min(max_bytes, MAX_FILTER_BYTES)`, letting
    /// the caller fail safe to standard batched hash join (`OPT-012`).
    #[must_use]
    pub fn from_lhs_keys(keys: &[CanonicalJoinKey], fpr: f64, max_bytes: usize) -> Option<Self> {
        Self::build_sbbf(keys, fpr, max_bytes, None)
    }

    /// Builds a tenant-scoped serializable `SplitBlockBloomFilter`-backed semi-join filter
    /// (`OPT-001`, `INV-09`).
    #[must_use]
    pub fn from_lhs_keys_for_tenant(
        tenant: &TenantId,
        keys: &[CanonicalJoinKey],
        fpr: f64,
        max_bytes: usize,
    ) -> Option<Self> {
        Self::build_sbbf(keys, fpr, max_bytes, Some(compute_tenant_tag(tenant)))
    }

    fn build_sbbf(
        keys: &[CanonicalJoinKey],
        fpr: f64,
        max_bytes: usize,
        tenant_tag: Option<[u8; 32]>,
    ) -> Option<Self> {
        let effective_cap = max_bytes.min(MAX_FILTER_BYTES);
        let _ = estimate_sbbf_wire_bytes(keys.len(), fpr, effective_cap)?;

        let mut filter = SplitBlockBloomFilter::new(keys.len(), fpr);
        let actual_wire = BSJ_HEADER_LEN
            .checked_add(SBBF_HEADER_LEN)
            .and_then(|n| n.checked_add(filter.memory_bytes()))?;
        if actual_wire > effective_cap {
            return None;
        }
        for key in keys {
            filter.insert_hash(filter_hash64(key.hash128(), tenant_tag.as_ref()));
        }
        Some(Self {
            backing: SemiJoinFilterBacking::Bloom(filter),
            tenant_tag,
        })
    }

    /// Builds an immutable `BinaryFuse8Filter`-backed semi-join filter for static/snapshot
    /// semi-joins (`OPT-003`).
    ///
    /// Returns `None` if the constructed filter payload exceeds `min(max_bytes, MAX_FILTER_BYTES)`.
    #[must_use]
    pub fn from_lhs_keys_fuse(keys: &[CanonicalJoinKey], max_bytes: usize) -> Option<Self> {
        Self::build_fuse(keys, max_bytes, None)
    }

    /// Builds a tenant-scoped immutable `BinaryFuse8Filter`-backed semi-join filter (`OPT-003`,
    /// `INV-09`).
    #[must_use]
    pub fn from_lhs_keys_fuse_for_tenant(
        tenant: &TenantId,
        keys: &[CanonicalJoinKey],
        max_bytes: usize,
    ) -> Option<Self> {
        Self::build_fuse(keys, max_bytes, Some(compute_tenant_tag(tenant)))
    }

    fn build_fuse(
        keys: &[CanonicalJoinKey],
        max_bytes: usize,
        tenant_tag: Option<[u8; 32]>,
    ) -> Option<Self> {
        let effective_cap = max_bytes.min(MAX_FILTER_BYTES);
        let mut hashes: Vec<u64> = keys
            .iter()
            .map(|k| filter_hash64(k.hash128(), tenant_tag.as_ref()))
            .collect();
        hashes.sort_unstable();
        hashes.dedup();
        // An 8-bit fuse filter requires at least ~1 byte per unique key.
        if hashes.len() > effective_cap {
            return None;
        }
        let filter = BinaryFuse8Filter::from_hashes(&hashes);
        if filter.memory_bytes() > effective_cap {
            return None;
        }
        Some(Self {
            backing: SemiJoinFilterBacking::Fuse(filter),
            tenant_tag,
        })
    }

    /// Returns `false` if `key` is definitely absent; `true` if it may match (`OPT-001`).
    #[must_use]
    pub fn might_match_key(&self, key: &CanonicalJoinKey) -> bool {
        self.might_match_hash128(key.hash128())
    }

    #[inline]
    fn might_match_hash128(&self, hash128: u128) -> bool {
        let h = filter_hash64(hash128, self.tenant_tag.as_ref());
        match &self.backing {
            SemiJoinFilterBacking::Bloom(f) => f.contains_hash(h),
            SemiJoinFilterBacking::Fuse(f) => f.contains_hash(h),
        }
    }

    /// Filters flat RHS rows against this semi-join filter while matching exact join semantics
    /// (`RUN-020`, `OPT-001`, `OPT-012`):
    /// - Non-object rows or rows with missing/`null` key fields are dropped (never matched in join).
    /// - Valid rows whose key tests `false` are definitely absent and dropped (0% false negatives).
    /// - Valid rows whose key tests `true` are retained for exact hash-join verification.
    #[must_use]
    pub fn filter_rhs_rows(&self, rows: Vec<Value>, rhs_key_fields: &[String]) -> Vec<Value> {
        if rhs_key_fields.is_empty() || rows.is_empty() {
            return Vec::new();
        }
        let mut encoded = String::with_capacity(64);
        let mut kept = Vec::new();
        for row in rows {
            let Some(obj) = row.as_object() else {
                continue;
            };
            encoded.clear();
            encoded.push_str("k:[");
            let mut missing = false;
            for (idx, field) in rhs_key_fields.iter().enumerate() {
                let Some(val) = obj.get(field) else {
                    missing = true;
                    break;
                };
                if val.is_null() {
                    missing = true;
                    break;
                }
                if idx > 0 {
                    encoded.push(',');
                }
                write_canonical_value(val, &mut encoded);
            }
            if missing {
                continue;
            }
            encoded.push(']');
            let hash128 = canonical_key_hash128(&encoded);
            if self.might_match_hash128(hash128) {
                kept.push(row);
            }
        }
        kept
    }

    /// Returns the filter's payload/wire byte footprint.
    #[must_use]
    pub fn wire_bytes(&self) -> usize {
        match &self.backing {
            SemiJoinFilterBacking::Bloom(f) => BSJ_HEADER_LEN
                .saturating_add(SBBF_HEADER_LEN)
                .saturating_add(f.memory_bytes()),
            SemiJoinFilterBacking::Fuse(f) => f.memory_bytes(),
        }
    }

    /// Returns `true` if backed by immutable `BinaryFuse8Filter`.
    #[must_use]
    pub const fn is_fuse(&self) -> bool {
        matches!(self.backing, SemiJoinFilterBacking::Fuse(_))
    }

    /// Returns `true` if this filter is bound to a specific [`TenantId`] (`INV-09`).
    #[must_use]
    pub const fn is_tenant_scoped(&self) -> bool {
        self.tenant_tag.is_some()
    }

    /// Serializes a `SplitBlockBloomFilter`-backed filter into a bounded binary envelope
    /// (`<= MAX_FILTER_BYTES`, `OPT-002`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::UnsupportedFeature`] for immutable in-memory `BinaryFuse8Filter`
    /// instances or [`ErrorCode::ValidationError`] if serialization exceeds [`MAX_FILTER_BYTES`].
    pub fn to_bytes(&self) -> GapResult<Vec<u8>> {
        let filter = match &self.backing {
            SemiJoinFilterBacking::Bloom(f) => f,
            SemiJoinFilterBacking::Fuse(_) => {
                return Err(GapError::new(
                    ErrorCode::UnsupportedFeature,
                    "BinaryFuse8Filter semi-join filters are immutable in-memory only and do not support wire serialization",
                ));
            }
        };
        let inner = filter.to_bytes().map_err(map_filter_error)?;
        let total_len = BSJ_HEADER_LEN
            .checked_add(inner.len())
            .filter(|&n| n <= MAX_FILTER_BYTES)
            .ok_or_else(|| {
                GapError::new(
                    ErrorCode::ValidationError,
                    format!("semi-join filter payload exceeds maximum {MAX_FILTER_BYTES} bytes"),
                )
            })?;
        let mut out = Vec::with_capacity(total_len);
        out.extend_from_slice(BSJ_MAGIC);
        out.push(BSJ_VERSION);
        out.push(BSJ_KIND_SBBF);
        match &self.tenant_tag {
            Some(tag) => {
                out.push(1);
                out.extend_from_slice(&[0_u8; 3]);
                out.extend_from_slice(tag);
            }
            None => {
                out.push(0);
                out.extend_from_slice(&[0_u8; 3]);
                out.extend_from_slice(&[0_u8; 32]);
            }
        }
        out.extend_from_slice(&inner);
        Ok(out)
    }

    /// Deserializes an **unscoped** [`BloomSemiJoinFilter`] wire envelope, rejecting oversized,
    /// malformed, or tenant-scoped frames (`OPT-002`, `INV-09`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::ValidationError`] on oversized, malformed, or tenant-scoped frames.
    pub fn from_bytes(bytes: &[u8]) -> GapResult<Self> {
        let (filter, tenant_tag) = decode_envelope(bytes)?;
        if tenant_tag.is_some() {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                "tenant-scoped semi-join filter must be decoded with from_bytes_for_tenant",
            ));
        }
        Ok(Self {
            backing: SemiJoinFilterBacking::Bloom(filter),
            tenant_tag: None,
        })
    }

    /// Deserializes a **tenant-scoped** [`BloomSemiJoinFilter`] wire envelope and verifies that
    /// its embedded tenant tag matches `expected_tenant` in constant time (`OPT-001`, `INV-09`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::ValidationError`] on oversized, malformed, unscoped, or wrong-tenant
    /// frames.
    pub fn from_bytes_for_tenant(bytes: &[u8], expected_tenant: &TenantId) -> GapResult<Self> {
        let (filter, tenant_tag) = decode_envelope(bytes)?;
        let Some(tag) = tenant_tag else {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                "semi-join filter payload is missing tenant binding",
            ));
        };
        let expected_tag = compute_tenant_tag(expected_tenant);
        if !gap_sec::crypto::ct_eq(&tag, &expected_tag) {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                "semi-join filter tenant tag mismatch",
            ));
        }
        Ok(Self {
            backing: SemiJoinFilterBacking::Bloom(filter),
            tenant_tag: Some(tag),
        })
    }
}

fn decode_envelope(bytes: &[u8]) -> GapResult<(SplitBlockBloomFilter, Option<[u8; 32]>)> {
    if bytes.len() > MAX_FILTER_BYTES {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            format!(
                "semi-join filter payload size {} exceeds maximum {MAX_FILTER_BYTES} bytes",
                bytes.len()
            ),
        ));
    }
    if bytes.len() < BSJ_HEADER_LEN {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            "truncated semi-join filter envelope header",
        ));
    }
    if &bytes[..4] != BSJ_MAGIC {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            "invalid semi-join filter magic header",
        ));
    }
    if bytes[4] != BSJ_VERSION {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            "unsupported semi-join filter envelope version",
        ));
    }
    if bytes[5] != BSJ_KIND_SBBF {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            "unsupported semi-join filter backing kind",
        ));
    }
    let scoped_flag = bytes[6];
    if bytes[7..10] != [0_u8; 3] {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            "non-zero reserved bytes in semi-join filter header",
        ));
    }
    let mut tag = [0_u8; 32];
    tag.copy_from_slice(&bytes[10..42]);
    let tenant_tag = match scoped_flag {
        0 => {
            if tag != [0_u8; 32] {
                return Err(GapError::new(
                    ErrorCode::ValidationError,
                    "unscoped semi-join filter carries non-zero tenant tag",
                ));
            }
            None
        }
        1 => Some(tag),
        _ => {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                "invalid tenant scope flag in semi-join filter header",
            ));
        }
    };
    let filter =
        SplitBlockBloomFilter::from_bytes(&bytes[BSJ_HEADER_LEN..]).map_err(map_filter_error)?;
    Ok((filter, tenant_tag))
}

fn map_filter_error(err: FilterError) -> GapError {
    GapError::new(ErrorCode::ValidationError, err.to_string())
}

/// Pure, deterministic join strategy selector accepting an explicit selectivity threshold
/// (`OPT-006`, `OPT-012`, `ARC-002`).
///
/// Mirrors `gap_core::hw_profile::AdaptiveSelector::select_join_strategy` while allowing
/// callers to pass `AdaptiveEngineConfig::semi_join_selectivity_threshold` explicitly.
#[must_use]
pub fn select_join_strategy_with_threshold(
    lhs_len: usize,
    selectivity_opt: Option<f64>,
    max_pushdown_keys: usize,
    bloom_enabled: bool,
    selectivity_threshold: f64,
) -> JoinStrategy {
    if lhs_len <= 16 {
        return JoinStrategy::DirectLookup;
    }
    if !bloom_enabled || max_pushdown_keys == 0 || lhs_len > max_pushdown_keys {
        return JoinStrategy::HashJoinFallback;
    }
    if !selectivity_threshold.is_finite() || !(0.0..=1.0).contains(&selectivity_threshold) {
        return JoinStrategy::HashJoinFallback;
    }
    match selectivity_opt {
        None => JoinStrategy::BloomSemiJoinPushdown,
        Some(sel) if sel.is_finite() && (0.0..=selectivity_threshold).contains(&sel) => {
            JoinStrategy::BloomSemiJoinPushdown
        }
        Some(_) => JoinStrategy::HashJoinFallback,
    }
}

/// Convenience wrapper forwarding [`AdaptiveEngineConfig`] fields into
/// [`select_join_strategy_with_threshold`] (`OPT-007`, `OPT-012`).
#[must_use]
pub fn select_join_strategy_for_config(
    lhs_len: usize,
    selectivity_opt: Option<f64>,
    max_pushdown_keys: usize,
    config: &AdaptiveEngineConfig,
) -> JoinStrategy {
    select_join_strategy_with_threshold(
        lhs_len,
        selectivity_opt,
        max_pushdown_keys,
        config.bloom_semi_join,
        config.semi_join_selectivity_threshold,
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::collections::BTreeSet;

    use gap_core::filters::MAX_FILTER_BYTES;
    use gap_core::hw_profile::{
        AdaptiveSelector, DEFAULT_SEMI_JOIN_SELECTIVITY_THRESHOLD, JoinStrategy,
    };
    use serde_json::json;

    use super::*;

    fn build_skewed_keys(count: usize) -> Vec<CanonicalJoinKey> {
        // Skewed mix: heavy hot-key duplicates, integer vs string distinction, and rare cold keys.
        let mut keys = Vec::with_capacity(count);
        for i in 0..count {
            let val = if i % 5 == 0 {
                json!(42)
            } else if i % 5 == 1 {
                json!("42")
            } else if i % 7 == 0 {
                json!(format!("hot-{}", i % 16))
            } else {
                json!(format!("cold-{i}"))
            };
            keys.push(CanonicalJoinKey::from_tuple(vec![val]));
        }
        keys
    }

    // spec: OPT-001, OPT-002, OPT-012, INV-18
    #[test]
    fn bloom_semi_join_zero_false_negatives_and_wire_savings_over_12k_skewed_keys() {
        let lhs_keys = build_skewed_keys(12_000);
        let exact_set: BTreeSet<&str> = lhs_keys.iter().map(CanonicalJoinKey::as_encoded).collect();

        let filter = BloomSemiJoinFilter::from_lhs_keys(&lhs_keys, 0.01, 262_144)
            .expect("12k keys at 1% FPR fit comfortably within 256 KiB");
        assert!(!filter.is_fuse());
        assert!(!filter.is_tenant_scoped());

        // Zero false negatives across all LHS keys.
        for key in &lhs_keys {
            assert!(
                filter.might_match_key(key),
                "false negative on key {}",
                key.as_encoded()
            );
        }

        // Construct RHS rows: matching, non-matching, null key, missing key, non-object row.
        let mut rhs_rows = Vec::with_capacity(20_003);
        let mut expected_match_ids = BTreeSet::new();
        for key in &lhs_keys {
            let v = key.values()[0].clone();
            if exact_set.contains(key.as_encoded()) {
                expected_match_ids.insert(key.as_encoded().to_owned());
            }
            rhs_rows.push(json!({ "id": v, "payload": "match" }));
        }
        for i in 0..8_000 {
            rhs_rows.push(json!({ "id": format!("miss-{i}"), "payload": "miss" }));
        }
        rhs_rows.push(json!({ "id": Value::Null, "payload": "null" }));
        rhs_rows.push(json!({ "payload": "missing-key" }));
        rhs_rows.push(json!("not-an-object"));

        let filtered = filter.filter_rhs_rows(rhs_rows, &["id".to_owned()]);
        let filtered_encoded: BTreeSet<String> = filtered
            .iter()
            .map(|r| {
                CanonicalJoinKey::from_tuple(vec![r["id"].clone()])
                    .as_encoded()
                    .to_owned()
            })
            .collect();

        // Exact superset: 0% false negatives against exact join.
        for expected in &expected_match_ids {
            assert!(
                filtered_encoded.contains(expected),
                "filter_rhs_rows dropped matching key {expected}"
            );
        }
        // Unextractable / null / non-object rows are never emitted as matches.
        assert!(filtered.iter().all(|r| r.is_object() && !r["id"].is_null()));

        // Wire bytes vs raw JSON key list.
        let raw_keys_json: Vec<&Value> = lhs_keys.iter().map(|k| &k.values()[0]).collect();
        let raw_json_bytes = serde_json::to_vec(&raw_keys_json).unwrap().len();
        let wire = filter.to_bytes().unwrap();
        assert_eq!(wire.len(), filter.wire_bytes());
        assert!(
            wire.len() * 2 < raw_json_bytes,
            "expected substantial wire savings: filter={} vs raw_json={}",
            wire.len(),
            raw_json_bytes
        );

        // False positive rate on 8,000 disjoint misses stays low (~1% target, generous bound 5%).
        let false_positives = filtered_encoded
            .iter()
            .filter(|enc| !exact_set.contains(enc.as_str()))
            .count();
        assert!(
            false_positives < 400,
            "unexpectedly high false positives: {false_positives}/8000"
        );
    }

    // spec: OPT-001, OPT-003, OPT-012, INV-09
    #[test]
    fn binary_fuse_semi_join_zero_fn_and_tenant_scoping() {
        let tenant_a = TenantId::new("tenant-a").unwrap();
        let tenant_b = TenantId::new("tenant-b").unwrap();
        let keys = build_skewed_keys(10_500);

        let fuse = BloomSemiJoinFilter::from_lhs_keys_fuse_for_tenant(&tenant_a, &keys, 262_144)
            .expect("fuse filter fits within 256 KiB");
        assert!(fuse.is_fuse());
        assert!(fuse.is_tenant_scoped());
        for key in &keys {
            assert!(fuse.might_match_key(key));
        }

        // Fuse filters are in-memory only -> explicit typed error on to_bytes().
        assert_eq!(
            fuse.to_bytes().unwrap_err().code(),
            ErrorCode::UnsupportedFeature
        );

        // Tenant-scoped Bloom serialization enforces exact tenant binding (`INV-09`).
        let bloom_a =
            BloomSemiJoinFilter::from_lhs_keys_for_tenant(&tenant_a, &keys, 0.01, 262_144).unwrap();
        let wire_a = bloom_a.to_bytes().unwrap();

        assert_eq!(
            BloomSemiJoinFilter::from_bytes(&wire_a).unwrap_err().code(),
            ErrorCode::ValidationError
        );
        assert_eq!(
            BloomSemiJoinFilter::from_bytes_for_tenant(&wire_a, &tenant_b)
                .unwrap_err()
                .code(),
            ErrorCode::ValidationError
        );
        let decoded_a = BloomSemiJoinFilter::from_bytes_for_tenant(&wire_a, &tenant_a).unwrap();
        for key in &keys {
            assert!(decoded_a.might_match_key(key));
        }
    }

    // spec: OPT-002, OPT-012
    #[test]
    fn bloom_semi_join_oversized_fallback_and_wire_validation() {
        let keys = build_skewed_keys(5_000);
        // Budget far too small -> None (fail safe to normal batched join).
        assert!(BloomSemiJoinFilter::from_lhs_keys(&keys, 0.001, 128).is_none());
        assert!(BloomSemiJoinFilter::from_lhs_keys_fuse(&keys, 128).is_none());

        // Roundtrip valid unscoped frame.
        let filter = BloomSemiJoinFilter::from_lhs_keys(&keys, 0.01, 262_144).unwrap();
        let wire = filter.to_bytes().unwrap();
        let roundtrip = BloomSemiJoinFilter::from_bytes(&wire).unwrap();
        for key in &keys {
            assert!(roundtrip.might_match_key(key));
        }

        // Reject truncated, bad magic, bad version, bad kind, bad flag, reserved bytes, oversized.
        assert!(BloomSemiJoinFilter::from_bytes(&wire[..10]).is_err());

        let mut bad_magic = wire.clone();
        bad_magic[0] = b'X';
        assert!(BloomSemiJoinFilter::from_bytes(&bad_magic).is_err());

        let mut bad_ver = wire.clone();
        bad_ver[4] = 99;
        assert!(BloomSemiJoinFilter::from_bytes(&bad_ver).is_err());

        let mut bad_kind = wire.clone();
        bad_kind[5] = 99;
        assert!(BloomSemiJoinFilter::from_bytes(&bad_kind).is_err());

        let mut bad_flag = wire.clone();
        bad_flag[6] = 2;
        assert!(BloomSemiJoinFilter::from_bytes(&bad_flag).is_err());

        let mut bad_reserved = wire.clone();
        bad_reserved[7] = 1;
        assert!(BloomSemiJoinFilter::from_bytes(&bad_reserved).is_err());

        let mut bad_unscoped_tag = wire.clone();
        bad_unscoped_tag[10] = 7;
        assert!(BloomSemiJoinFilter::from_bytes(&bad_unscoped_tag).is_err());

        let oversized = vec![0_u8; MAX_FILTER_BYTES + 1];
        assert!(BloomSemiJoinFilter::from_bytes(&oversized).is_err());
    }

    // spec: OPT-006, OPT-012
    #[test]
    fn select_join_strategy_respects_explicit_threshold_and_matches_default() {
        for lhs_len in [0, 8, 16, 17, 200, 10_000, 20_000] {
            for sel in [
                None,
                Some(0.0),
                Some(0.15),
                Some(0.20),
                Some(0.21),
                Some(0.5),
                Some(f64::NAN),
            ] {
                for enabled in [false, true] {
                    assert_eq!(
                        select_join_strategy_with_threshold(
                            lhs_len,
                            sel,
                            10_000,
                            enabled,
                            DEFAULT_SEMI_JOIN_SELECTIVITY_THRESHOLD,
                        ),
                        AdaptiveSelector::select_join_strategy(lhs_len, sel, 10_000, enabled)
                    );
                }
            }
        }

        // Custom threshold flows explicitly from AdaptiveEngineConfig.
        let cfg = AdaptiveEngineConfig {
            bloom_semi_join: true,
            semi_join_selectivity_threshold: 0.45,
            ..AdaptiveEngineConfig::default()
        };
        assert_eq!(
            select_join_strategy_for_config(200, Some(0.40), 10_000, &cfg),
            JoinStrategy::BloomSemiJoinPushdown
        );
        assert_eq!(
            select_join_strategy_for_config(200, Some(0.46), 10_000, &cfg),
            JoinStrategy::HashJoinFallback
        );
        // Invalid threshold fails safe to HashJoinFallback.
        assert_eq!(
            select_join_strategy_with_threshold(200, Some(0.05), 10_000, true, f64::NAN),
            JoinStrategy::HashJoinFallback
        );
        assert_eq!(
            select_join_strategy_with_threshold(200, Some(0.05), 10_000, true, 1.5),
            JoinStrategy::HashJoinFallback
        );
    }
}
