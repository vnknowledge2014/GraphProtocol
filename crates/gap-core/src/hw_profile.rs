//! Startup hardware capability detection and pure deterministic adaptive dispatch
//! (`spec/20-adaptive-engine.md`, `ADR-058`, `OPT-006`, `OPT-014`, `ARC-002`).
//!
//! Zero `unsafe` code, zero ML inference, zero locks on the selection path.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::ring::WaitStrategy;

/// Default maximum LHS selectivity ratio eligible for Bloom semi-join pushdown (`OPT-012`).
pub const DEFAULT_SEMI_JOIN_SELECTIVITY_THRESHOLD: f64 = 0.20;

/// Detected CPU SIMD capability tier ordered from least to most capable.
#[derive(
    Debug,
    Default,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum SimdTier {
    /// Portable scalar fallback.
    #[default]
    Scalar,
    /// ARMv8 NEON SIMD.
    Neon,
    /// ARMv8.2+ NEON with integer dot-product instructions.
    NeonDotProd,
    /// x86/x86_64 AVX2 256-bit SIMD.
    Avx2,
    /// x86/x86_64 AVX-512F + VNNI 512-bit SIMD.
    Avx512Vnni,
}

/// Configured vector quantization mode (`[engine].quantized_vector_mode`, `OPT-007`, `OPT-010`).
#[derive(
    Debug,
    Default,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum VectorQuantMode {
    /// Select quantization strategy deterministically from corpus shape and [`HardwareProfile`].
    #[default]
    Auto,
    /// Force full-precision `f32` vectors.
    Float32,
    /// Force 8-bit scalar quantization (`SQ8`).
    Sq8,
    /// Force 1-bit binary quantization with Hamming distance.
    #[serde(rename = "binary_1bit")]
    Binary1Bit,
}

/// Selected vector execution strategy (`OPT-006`, `OPT-010`).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum VectorStrategy {
    /// Exact `f32` distance evaluation.
    ExactFloat32,
    /// 8-bit scalar-quantized SIMD dot/L2 evaluation.
    Sq8Simd,
    /// 1-bit binary-quantized Hamming distance scan.
    BinaryHamming,
}

/// Selected cross-branch join execution strategy (`OPT-006`, `OPT-012`).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum JoinStrategy {
    /// Small point lookups (`lhs_len <= 16`).
    DirectLookup,
    /// Push a bounded tenant-scoped [`crate::filters::SplitBlockBloomFilter`] to the RHS branch.
    BloomSemiJoinPushdown,
    /// Standard bounded hash join without filter pushdown.
    HashJoinFallback,
}

/// Selected System-1 CPU accelerator execution class (`OPT-006`, `ARC-002`).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum S1AcceleratorKind {
    /// Scalar CPU evaluation (small batches or non-SIMD targets).
    ScalarCpu,
    /// SIMD-accelerated single/micro-batch CPU evaluation.
    SimdCpu,
    /// Vectorized multi-item batch evaluation.
    BatchVectorized,
}

/// Advisory wait-strategy hint mapping onto [`WaitStrategy`] (`OPT-006`, `OPT-014`, `RUN-101`).
#[derive(
    Debug,
    Default,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum WaitStrategyHint {
    /// Park immediately on condition signal (lowest CPU draw).
    Blocking,
    /// Spin briefly, yield briefly, then park.
    #[default]
    Adaptive,
    /// Spin briefly then yield the OS time slice.
    Yield,
    /// Busy-spin loop (high-load dedicated multi-core hosts only).
    BusySpin,
}

impl WaitStrategyHint {
    /// Converts this hint to the concrete ring [`WaitStrategy`].
    #[must_use]
    pub const fn to_wait_strategy(self) -> WaitStrategy {
        match self {
            Self::Blocking => WaitStrategy::Blocking,
            Self::Adaptive => WaitStrategy::Adaptive,
            Self::Yield => WaitStrategy::Yield,
            Self::BusySpin => WaitStrategy::BusySpin,
        }
    }
}

/// Snapshot of host hardware capabilities captured once at startup (`OPT-006`, `ADR-058`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct HardwareProfile {
    /// Highest detected CPU SIMD instruction tier.
    pub simd_tier: SimdTier,
    /// Available logical CPU parallelism (`>= 1`).
    pub logical_cores: usize,
    /// L1/coherency cache-line size (`128` on `aarch64` macOS, `64` elsewhere).
    pub cache_line_bytes: usize,
    /// Recommended shard count for hot-path request runtimes (`>= 1`).
    pub recommended_hot_shards: usize,
    /// Recommended thread count for background compaction/audit/indexing (`>= 1`).
    pub recommended_bg_threads: usize,
    /// `true` when compiled for Apple Silicon (`aarch64` + `macos`).
    pub is_aarch64_macos: bool,
}

impl HardwareProfile {
    /// Detects the host [`HardwareProfile`] in 100% safe Rust.
    #[must_use]
    pub fn detect() -> Self {
        let logical_cores = std::thread::available_parallelism()
            .map_or(1, std::num::NonZeroUsize::get)
            .max(1);
        let is_aarch64_macos = cfg!(all(target_arch = "aarch64", target_os = "macos"));
        let cache_line_bytes = if is_aarch64_macos { 128 } else { 64 };
        let simd_tier = detect_simd_tier();
        let recommended_hot_shards = recommend_hot_shards(logical_cores);
        let recommended_bg_threads = logical_cores.saturating_sub(recommended_hot_shards).max(1);

        Self {
            simd_tier,
            logical_cores,
            cache_line_bytes,
            recommended_hot_shards,
            recommended_bg_threads,
            is_aarch64_macos,
        }
    }
}

#[must_use]
const fn recommend_hot_shards(logical_cores: usize) -> usize {
    if logical_cores <= 2 {
        1
    } else if logical_cores <= 4 {
        logical_cores - 1
    } else {
        let scaled = (logical_cores * 3) / 4;
        if scaled == 0 { 1 } else { scaled }
    }
}

#[must_use]
fn detect_simd_tier() -> SimdTier {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        if std::arch::is_x86_feature_detected!("avx512f")
            && std::arch::is_x86_feature_detected!("avx512vnni")
        {
            return SimdTier::Avx512Vnni;
        }
        if std::arch::is_x86_feature_detected!("avx2") {
            return SimdTier::Avx2;
        }
        SimdTier::Scalar
    }
    #[cfg(target_arch = "aarch64")]
    {
        if std::arch::is_aarch64_feature_detected!("dotprod") {
            return SimdTier::NeonDotProd;
        }
        if std::arch::is_aarch64_feature_detected!("neon") {
            return SimdTier::Neon;
        }
        SimdTier::Scalar
    }
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")))]
    {
        SimdTier::Scalar
    }
}

/// Pure, deterministic, ML-free adaptive strategy selector (`OPT-006`, `ARC-002`).
#[derive(Debug, Clone, Copy, Default)]
pub struct AdaptiveSelector;

impl AdaptiveSelector {
    /// Selects the vector quantization/distance strategy from corpus geometry, configured mode,
    /// and host [`HardwareProfile`].
    #[must_use]
    pub const fn select_vector_strategy(
        num_vectors: usize,
        dim: usize,
        mode: VectorQuantMode,
        profile: &HardwareProfile,
    ) -> VectorStrategy {
        match mode {
            VectorQuantMode::Float32 => VectorStrategy::ExactFloat32,
            VectorQuantMode::Sq8 => VectorStrategy::Sq8Simd,
            VectorQuantMode::Binary1Bit => VectorStrategy::BinaryHamming,
            VectorQuantMode::Auto => {
                if num_vectors <= 512 || dim == 0 {
                    VectorStrategy::ExactFloat32
                } else if num_vectors >= 50_000 && dim >= 256 {
                    VectorStrategy::BinaryHamming
                } else if num_vectors >= 4_096
                    || (dim >= 128
                        && matches!(
                            profile.simd_tier,
                            SimdTier::Neon
                                | SimdTier::NeonDotProd
                                | SimdTier::Avx2
                                | SimdTier::Avx512Vnni
                        ))
                    || (dim >= 384 && num_vectors >= 1_024)
                {
                    VectorStrategy::Sq8Simd
                } else {
                    VectorStrategy::ExactFloat32
                }
            }
        }
    }

    /// Selects the join execution strategy for a given LHS batch size, optional estimated
    /// selectivity ratio (`[0.0, 1.0]`), bounded key cap, and Bloom enablement flag.
    #[must_use]
    pub fn select_join_strategy(
        lhs_len: usize,
        selectivity_opt: Option<f64>,
        max_pushdown_keys: usize,
        bloom_enabled: bool,
    ) -> JoinStrategy {
        if lhs_len <= 16 {
            return JoinStrategy::DirectLookup;
        }
        if !bloom_enabled || max_pushdown_keys == 0 || lhs_len > max_pushdown_keys {
            return JoinStrategy::HashJoinFallback;
        }
        match selectivity_opt {
            None => JoinStrategy::BloomSemiJoinPushdown,
            Some(sel)
                if sel.is_finite()
                    && (0.0..=DEFAULT_SEMI_JOIN_SELECTIVITY_THRESHOLD).contains(&sel) =>
            {
                JoinStrategy::BloomSemiJoinPushdown
            }
            Some(_) => JoinStrategy::HashJoinFallback,
        }
    }

    /// Selects a [`WaitStrategyHint`] from hot-path utilization percentage (`0..=100`) and host
    /// core count to balance tail latency against laptop/desktop CPU draw (`OPT-014`, `RUN-101`).
    #[must_use]
    pub const fn select_wait_strategy(
        hot_load_pct: u8,
        profile: &HardwareProfile,
    ) -> WaitStrategyHint {
        if profile.logical_cores <= 1 {
            WaitStrategyHint::Blocking
        } else if hot_load_pct >= 90 && profile.logical_cores >= 8 {
            WaitStrategyHint::BusySpin
        } else if hot_load_pct >= 60 && profile.logical_cores >= 4 {
            WaitStrategyHint::Yield
        } else if hot_load_pct <= 10 {
            WaitStrategyHint::Blocking
        } else {
            WaitStrategyHint::Adaptive
        }
    }

    /// Selects the System-1 CPU accelerator class for a batch of `(batch_size, seq_len)`.
    #[must_use]
    pub const fn select_s1_accelerator(
        batch_size: usize,
        seq_len: usize,
        profile: &HardwareProfile,
    ) -> S1AcceleratorKind {
        if batch_size == 0 || seq_len == 0 || matches!(profile.simd_tier, SimdTier::Scalar) {
            return S1AcceleratorKind::ScalarCpu;
        }
        if batch_size >= 8 && batch_size.saturating_mul(seq_len) >= 1_024 {
            S1AcceleratorKind::BatchVectorized
        } else {
            S1AcceleratorKind::SimdCpu
        }
    }
}
