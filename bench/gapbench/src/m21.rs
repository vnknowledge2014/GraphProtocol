//! Deterministic M21 Adaptive Engine, Probabilistic Filters & Hardware-Symbiotic Runtime
//! release benchmark suites for GAP v2.0 (`WP-M21-06`, `ADR-021`, `ADR-057`..`ADR-059`, `OPT-016`):
//! 1. `redactor_aho_corasick` (`OPT-008`, `SEC-042`):
//!    1,000 registered secrets across 16 KiB payloads (`redact_text_scalar_baseline` vs
//!    lock-free Aho-Corasick `redact_text`), verifying 100% output parity.
//! 2. `vector_quantized_and_csr_hnsw` (`OPT-010`, `VEC-001`, `VEC-002`):
//!    25,000 x 128-dim clustered unit vectors across `FlatVectorIndex`, `Sq8VectorIndex`,
//!    `BinaryVectorIndex`, and CSR `HnswIndex`, measuring memory bytes/ratios, p50/p99 latency,
//!    and Recall@10 against exact `FlatVectorIndex`.
//! 3. `bm25_block_max_wand` (`OPT-010`):
//!    50,000 synthetic docs with skewed Zipf-like multi-term top-10 queries (`search_exhaustive` vs
//!    `search_bmw`), verifying 100% exact top-k parity.
//! 4. `cedar_equivalence_bitset` (`OPT-009`, `INV-01`, `INV-02`, `INV-04`):
//!    50,000 resource evaluations across 32 equivalence classes (`evaluate_single(...).decision` vs
//!    snapshot-pinned `ResourceEquivalenceIndex` + `evaluate_indexed_bitset`), verifying 100%
//!    bit-for-bit parity.
//! 5. `bloom_semi_join_and_soa` (`OPT-012`, `OPT-013`, `INV-09`, `INV-18`):
//!    20,000 LHS keys x 5% selectivity RHS stream (`BloomSemiJoinFilter` wire bytes vs raw JSON key
//!    list, 0% FN + `to_bytes`/`from_bytes_for_tenant` roundtrip) and `ColumnarSoaTable` memory
//!    bytes vs row-oriented JSON (lossless roundtrip).
//! 6. `idempotency_shield_and_slot_pool` (`OPT-007`, `OPT-012`, `INV-02`, `INV-09`):
//!    10,000 fresh `SqliteIdempotencyStore::get()` lookups (DB bypass rate + 0% FN on inserted
//!    keys) and `SlotPoolRing` steady-state acquire/release throughput with `Arc::as_ptr` reuse
//!    stability verification.

use std::collections::HashSet;
use std::fmt::Write as _;
use std::fs;
use std::hint::black_box;
use std::mem::size_of;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use gap_core::clock::{Clock, ManualClock, Timestamp};
use gap_core::context::{Principal, PrincipalKind};
use gap_core::hw_profile::HardwareProfile;
use gap_core::ids::{TenantId, TenantScope};
use gap_core::ring::pool::SlotPoolRing;
use gap_core::snapshot::{BranchStatus, SideEffectLevel, TrustTier};
use gap_exec::columnar::ColumnarSoaTable;
use gap_exec::join::{BloomSemiJoinFilter, CanonicalJoinKey};
use gap_index::quantize::{BinaryVectorIndex, Sq8VectorIndex};
use gap_index::{
    Bm25Config, Bm25Index, Bm25InputRow, FlatVectorIndex, HnswConfig, HnswIndex, VisibilityBitset,
};
use gap_sec::authz::{
    AuthzAction, AuthzContext, CompiledPolicySet, DEFAULT_CEDAR_SCHEMA, DecisionKind,
    ResourceAttributes, ResourceEquivalenceIndex, ResourceEquivalenceKey,
};
use gap_sec::vault::{Redactor, SecretString};
use gap_store::idempotency::{
    IdempotencyOutcome, IdempotencyStore as _, SqliteIdempotencyStore, request_fingerprint,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tempfile::TempDir;

use crate::m16::{bench_err, capture_git_commit, throughput};
use crate::metrics::percentile;
use crate::synth::BenchError;

/// Fixed deterministic seed for all M21 GAP-Bench workloads (`ADR-021`).
pub const M21_SEED: u64 = 0x4741_504D_3231_0001;

/// Schema version embedded in `m21-results.json`.
pub const M21_SCHEMA_VERSION: &str = "gapbench-m21/v1";

// Suite 1 parameters (`redactor_aho_corasick`).
const S1_SECRET_COUNT: usize = 1_000;
const S1_PAYLOAD_BYTES: usize = 16 * 1024;
const S1_PAYLOAD_VARIANTS: usize = 8;
const S1_WARMUP_ITERS: usize = 4;
const S1_MEASURE_ITERS: usize = 24;

// Suite 2 parameters (`vector_quantized_and_csr_hnsw`).
const S2_VECTOR_COUNT: usize = 25_000;
const S2_DIM: usize = 128;
const S2_CLUSTER_COUNT: usize = 64;
const S2_CLUSTER_SIGMA: f32 = 0.08;
const S2_QUERY_JITTER_SIGMA: f32 = 0.03;
const S2_QUERY_COUNT: usize = 50;
const S2_WARMUP_QUERIES: usize = 5;
const S2_TOP_K: usize = 10;

// Suite 3 parameters (`bm25_block_max_wand`).
const S3_DOC_COUNT: usize = 50_000;
const S3_QUERY_COUNT: usize = 50;
const S3_WARMUP_QUERIES: usize = 5;
const S3_TOP_K: usize = 10;

// Suite 4 parameters (`cedar_equivalence_bitset`).
const S4_RESOURCE_COUNT: usize = 50_000;
const S4_EQ_CLASSES: usize = 32;
const S4_POLICY_COUNT: usize = 20;
const S4_WARMUP_RESOURCES: usize = 512;
const S4_ROUNDS: usize = 7;

// Suite 5 parameters (`bloom_semi_join_and_soa`).
const S5_LHS_KEYS: usize = 20_000;
const S5_RHS_ROWS: usize = 20_000;
const S5_SELECTIVITY_PCT: usize = 5;
const S5_BLOOM_FPR: f64 = 0.01;
const S5_MAX_BLOOM_BYTES: usize = 1024 * 1024;
const S5_SOA_ROWS: usize = 20_000;

// Suite 6 parameters (`idempotency_shield_and_slot_pool`).
const S6_SEEDED_ACTIVE_KEYS: usize = 500;
const S6_FRESH_LOOKUPS: usize = 10_000;
const S6_POOL_CAPACITY: usize = 64;
const S6_POOL_BUF_BYTES: usize = 1024;
const S6_POOL_WARMUP_OPS: usize = 1_000;
const S6_POOL_OPS: usize = 200_000;

// Gate thresholds (`OPT-016`, `ADR-021`).
const GATE_REDACTOR_MIN_SPEEDUP: f64 = 5.0;
const GATE_SQ8_MAX_MEM_RATIO: f64 = 0.30;
const GATE_BINARY_MAX_MEM_RATIO: f64 = 0.05;
const GATE_VECTOR_MIN_RECALL_AT_10: f64 = 0.95;
const GATE_BMW_MIN_SPEEDUP: f64 = 1.0;
const GATE_CEDAR_MIN_SPEEDUP: f64 = 20.0;
const GATE_BLOOM_MIN_WIRE_REDUCTION_PCT: f64 = 85.0;
const GATE_SOA_MIN_RAM_REDUCTION_PCT: f64 = 40.0;
const GATE_IDEM_MIN_BYPASS_PCT: f64 = 90.0;
const GATE_SLOT_POOL_STABILITY_PCT: f64 = 100.0;

#[derive(Debug, Clone)]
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

    fn next_usize(&mut self, upper: usize) -> usize {
        if upper == 0 {
            return 0;
        }
        (self.next_u64() as usize) % upper
    }

    /// Uniform in `[-1.0, 1.0)`.
    #[allow(clippy::cast_precision_loss)]
    fn next_signed_f32(&mut self) -> f32 {
        let u = ((self.next_u64() >> 40) as f32) / ((1_u64 << 24) as f32);
        u * 2.0 - 1.0
    }

    /// Approximate zero-mean unit-variance perturbation (sum of 3 uniforms in `[-1, 1)`).
    fn next_approx_normal(&mut self) -> f32 {
        self.next_signed_f32() + self.next_signed_f32() + self.next_signed_f32()
    }
}

/// Environment and detected hardware provenance recorded in `m21-results.json` (`OPT-016`, `ADR-021`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct M21Environment {
    /// Git commit SHA captured at execution time.
    pub git_commit: String,
    /// Target OS (`std::env::consts::OS`).
    pub os: String,
    /// Target CPU architecture (`std::env::consts::ARCH`).
    pub arch: String,
    /// Build profile (`release` vs `debug`).
    pub build_profile: String,
    /// Deterministic PRNG seed (`M21_SEED`).
    pub seed: u64,
    /// Detected SIMD tier from `HardwareProfile::detect()`.
    pub simd_tier: String,
    /// Logical core count detected at runtime.
    pub logical_cores: usize,
    /// Coherency cache-line size detected at runtime.
    pub cache_line_bytes: usize,
    /// Recommended hot-path shard count.
    pub recommended_hot_shards: usize,
    /// Recommended background worker thread count.
    pub recommended_bg_threads: usize,
}

/// Suite 1 results comparing scalar secret redaction baseline vs Aho-Corasick DFA (`OPT-008`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct M21RedactorSuite {
    /// Number of exact registered secrets.
    pub secret_count: usize,
    /// Payload length in bytes per iteration.
    pub payload_bytes: usize,
    /// Number of measured iterations.
    pub measured_iters: usize,
    /// Scalar baseline median latency in microseconds.
    pub baseline_p50_us: f64,
    /// Scalar baseline p99 latency in microseconds.
    pub baseline_p99_us: f64,
    /// Scalar baseline throughput in MiB/s.
    pub baseline_mib_per_sec: f64,
    /// Aho-Corasick automaton median latency in microseconds.
    pub automaton_p50_us: f64,
    /// Aho-Corasick automaton p99 latency in microseconds.
    pub automaton_p99_us: f64,
    /// Aho-Corasick automaton throughput in MiB/s.
    pub automaton_mib_per_sec: f64,
    /// Exact speedup ratio (`baseline_total_ns / automaton_total_ns`).
    pub speedup_x: f64,
    /// True when 100% of measured outputs match byte-for-byte.
    pub exact_parity: bool,
    /// Suite gate verdict.
    pub passed: bool,
}

/// Per-index row for Suite 2 (`vector_quantized_and_csr_hnsw`, `OPT-010`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct M21VectorRow {
    /// Index implementation label.
    pub index: String,
    /// Quantized or raw index storage bytes (`None` if private to `gap-index`, e.g. CSR adjacency).
    pub memory_bytes: Option<usize>,
    /// Total allocated vector storage bytes including exact `f32` rescore buffers (`None` if private).
    pub total_allocated_bytes: Option<usize>,
    /// Equivalent raw `f32` matrix bytes (`25_000 * 128 * 4`).
    pub f32_equivalent_bytes: usize,
    /// Ratio `memory_bytes / f32_equivalent_bytes` (`None` when `memory_bytes` is `None`).
    pub memory_ratio_vs_f32: Option<f64>,
    /// Index build wall time in milliseconds.
    pub build_ms: f64,
    /// Median query latency in microseconds.
    pub p50_us: f64,
    /// 99th-percentile query latency in microseconds.
    pub p99_us: f64,
    /// Measured queries per second.
    pub qps: f64,
    /// Mean Recall@10 against exact `FlatVectorIndex`.
    pub recall_at_10: f64,
    /// Row-level gate verdict.
    pub passed: bool,
}

/// Suite 2 results (`vector_quantized_and_csr_hnsw`, `OPT-010`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct M21VectorSuite {
    /// Indexed vector count.
    pub vector_count: usize,
    /// Vector dimension.
    pub dim: usize,
    /// Cluster count used for synthetic generator.
    pub cluster_count: usize,
    /// Measured query count.
    pub query_count: usize,
    /// `k` used for Recall@k (`10`).
    pub top_k: usize,
    /// Rows for `flat_f32`, `sq8_int8`, `binary_1bit`, and `hnsw_csr`.
    pub rows: Vec<M21VectorRow>,
    /// Suite gate verdict.
    pub passed: bool,
}

/// Suite 3 results comparing exhaustive BM25 vs Block-Max WAND (`OPT-010`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct M21Bm25Suite {
    /// Synthetic document count.
    pub doc_count: usize,
    /// Posting blocks built by Block-Max WAND (`128`-doc blocks).
    pub total_blocks: usize,
    /// Number of multi-term queries evaluated.
    pub query_count: usize,
    /// Top-`k` cutoff (`10`).
    pub top_k: usize,
    /// Exhaustive BM25 median latency in microseconds.
    pub exhaustive_p50_us: f64,
    /// Exhaustive BM25 p99 latency in microseconds.
    pub exhaustive_p99_us: f64,
    /// Block-Max WAND median latency in microseconds.
    pub bmw_p50_us: f64,
    /// Block-Max WAND p99 latency in microseconds.
    pub bmw_p99_us: f64,
    /// Speedup ratio (`exhaustive_total_ns / bmw_total_ns`).
    pub speedup_x: f64,
    /// Queries with mismatched `(doc_id, score.to_bits())` top-k output.
    pub parity_mismatches: usize,
    /// True when 100% of queries match exactly.
    pub exact_parity: bool,
    /// Suite gate verdict.
    pub passed: bool,
}

/// Suite 4 results comparing per-resource Cedar `evaluate_single(...).decision` vs snapshot-pinned
/// `ResourceEquivalenceIndex` + `evaluate_indexed_bitset` (`OPT-009`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct M21CedarSuite {
    /// Number of Cedar policies in the compiled bundle.
    pub policy_count: usize,
    /// Total resources evaluated per round.
    pub resource_count: usize,
    /// Distinct equivalence classes present.
    pub equivalence_classes: usize,
    /// Timed rounds executed.
    pub rounds: usize,
    /// Per-resource baseline mean round latency in microseconds.
    pub per_resource_round_us: f64,
    /// Per-resource baseline throughput in evaluations/sec.
    pub per_resource_evals_per_sec: f64,
    /// Equivalence-class batch mean round latency in microseconds.
    pub batch_by_class_round_us: f64,
    /// Equivalence-class batch throughput in evaluations/sec.
    pub batch_by_class_evals_per_sec: f64,
    /// Speedup ratio (`per_resource_total_ns / batch_total_ns`).
    pub speedup_x: f64,
    /// Count of mismatched decisions (`0` required).
    pub parity_mismatches: usize,
    /// True when `evaluate_equivalence_class` returned `Some` (no per-resource ID predicates).
    pub eq_class_fast_path_active: bool,
    /// True when 100% of decisions match bit-for-bit.
    pub exact_parity: bool,
    /// Suite gate verdict.
    pub passed: bool,
}

/// Suite 5 results measuring `BloomSemiJoinFilter` pushdown & `ColumnarSoaTable` density (`OPT-012`, `OPT-013`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct M21BloomSoaSuite {
    /// Number of LHS join keys inserted.
    pub lhs_key_count: usize,
    /// Number of RHS stream rows scanned.
    pub rhs_row_count: usize,
    /// Exact matching RHS rows (5% selectivity).
    pub rhs_true_matches: usize,
    /// Matching RHS rows retained by `BloomSemiJoinFilter` (`== rhs_true_matches` required).
    pub rhs_kept_true_matches: usize,
    /// False negatives (`0` required).
    pub bloom_false_negatives: usize,
    /// Empirical false-positive rate on non-matching RHS rows.
    pub bloom_empirical_fpr: f64,
    /// Raw JSON key-list wire bytes.
    pub raw_json_key_list_bytes: usize,
    /// `SplitBlockBloomFilter`-backed `BloomSemiJoinFilter` wire bytes.
    pub bloom_wire_bytes: usize,
    /// Percentage wire reduction versus raw JSON key list.
    pub bloom_wire_reduction_pct: f64,
    /// Optional immutable `BinaryFuse8Filter` variant wire bytes (informational).
    pub fuse8_wire_bytes: Option<usize>,
    /// True when `to_bytes` -> `from_bytes_for_tenant` round-trip matches identically.
    pub bloom_wire_roundtrip_ok: bool,
    /// RHS filter scan throughput in rows/sec.
    pub bloom_filter_rows_per_sec: f64,
    /// Number of rows encoded in `ColumnarSoaTable`.
    pub soa_row_count: usize,
    /// Row-oriented compact JSON byte size.
    pub row_json_bytes: usize,
    /// `ColumnarSoaTable::memory_bytes()`.
    pub soa_memory_bytes: usize,
    /// Percentage RAM reduction versus row-oriented JSON.
    pub soa_ram_reduction_pct: f64,
    /// True when `ColumnarSoaTable::to_objects()` matches input rows losslessly.
    pub soa_lossless_roundtrip: bool,
    /// Suite gate verdict.
    pub passed: bool,
}

/// Suite 6 results measuring `SqliteIdempotencyStore` negative shield & `SlotPoolRing` (`OPT-007`, `OPT-012`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct M21IdemPoolSuite {
    /// Active unexpired keys pre-seeded into SQLite.
    pub seeded_active_keys: usize,
    /// Fresh (never-inserted) `get()` lookups performed.
    pub fresh_lookup_count: usize,
    /// Fresh lookups bypassed by `RotatingNegativeShield` without touching SQLite.
    pub shield_bypass_count: u64,
    /// Fresh lookups forwarded to SQLite (`maybe_hit_count` delta).
    pub sqlite_reads_on_fresh: u64,
    /// Bypass percentage (`shield_bypass_count / fresh_lookup_count * 100`).
    pub shield_bypass_pct: f64,
    /// False negatives observed across all seeded active keys (`0` required).
    pub active_key_false_negatives: usize,
    /// Fresh-miss lookup median latency in nanoseconds.
    pub fresh_lookup_p50_ns: f64,
    /// Fresh-miss lookup p99 latency in nanoseconds.
    pub fresh_lookup_p99_ns: f64,
    /// Active-key SQLite point-lookup median latency in nanoseconds (reference comparison).
    pub sqlite_hit_p50_ns: f64,
    /// Active-key SQLite point-lookup p99 latency in nanoseconds.
    pub sqlite_hit_p99_ns: f64,
    /// Shield memory footprint (`current` + `previous` windows) in bytes.
    pub shield_memory_bytes: usize,
    /// Pre-allocated `SlotPoolRing` capacity.
    pub slot_pool_capacity: usize,
    /// Steady-state acquire/release iterations measured.
    pub slot_pool_ops: usize,
    /// Median acquire+release cycle latency in nanoseconds.
    pub slot_pool_p50_ns: f64,
    /// 99th-percentile acquire+release cycle latency in nanoseconds.
    pub slot_pool_p99_ns: f64,
    /// Steady-state acquire+release throughput in ops/sec.
    pub slot_pool_ops_per_sec: f64,
    /// Percentage of acquired `Arc<Vec<u8>>` pointers matching initial pre-allocated set (`100.0`).
    pub slot_pool_pointer_stability_pct: f64,
    /// Suite gate verdict.
    pub passed: bool,
}

/// Binary M21 gate summary (`OPT-016`, `ADR-021`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct M21GateSummary {
    /// Suite 1: Aho-Corasick speedup >= 5x with 100% exact parity.
    pub redactor_aho_corasick_pass: bool,
    /// Suite 2: SQ8 <= 30% f32, Binary <= 5% f32, Recall@10 >= 0.95 (SQ8, Binary, CSR-HNSW).
    pub vector_quantized_and_csr_hnsw_pass: bool,
    /// Suite 3: BMW 100% exact top-k parity and speedup >= 1.0x.
    pub bm25_block_max_wand_pass: bool,
    /// Suite 4: Cedar batch speedup >= 20x with 100% bit-for-bit parity.
    pub cedar_equivalence_bitset_pass: bool,
    /// Suite 5: Bloom wire reduction >= 85% & 0% FN, SoA RAM reduction >= 40% & lossless roundtrip.
    pub bloom_semi_join_and_soa_pass: bool,
    /// Suite 6: Idempotency DB bypass >= 90% & 0% FN, SlotPoolRing pointer stability == 100%.
    pub idempotency_shield_and_slot_pool_pass: bool,
    /// Conjunction of all six M21 gates.
    pub all_m21_gates_pass: bool,
}

/// Complete M21 benchmark bundle persisted to `bench/results/m21/m21-results.json` (`ADR-021`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct M21ResultsBundle {
    /// Schema version (`"gapbench-m21/v1"`).
    pub schema_version: String,
    /// Environment and hardware provenance.
    pub environment: M21Environment,
    /// Suite 1 results.
    pub redactor_aho_corasick: M21RedactorSuite,
    /// Suite 2 results.
    pub vector_quantized_and_csr_hnsw: M21VectorSuite,
    /// Suite 3 results.
    pub bm25_block_max_wand: M21Bm25Suite,
    /// Suite 4 results.
    pub cedar_equivalence_bitset: M21CedarSuite,
    /// Suite 5 results.
    pub bloom_semi_join_and_soa: M21BloomSoaSuite,
    /// Suite 6 results.
    pub idempotency_shield_and_slot_pool: M21IdemPoolSuite,
    /// Gate verdicts.
    pub m21_gates: M21GateSummary,
}

fn verdict(pass: bool) -> &'static str {
    if pass { "PASS" } else { "FAIL" }
}

#[allow(clippy::cast_precision_loss)]
fn elapsed_us(d: Duration) -> f64 {
    d.as_nanos() as f64 / 1_000.0
}

#[allow(clippy::cast_precision_loss)]
fn elapsed_ns(d: Duration) -> f64 {
    d.as_nanos() as f64
}

#[allow(clippy::cast_precision_loss)]
fn mib_per_sec(total_bytes: usize, elapsed: Duration) -> f64 {
    let secs = elapsed.as_secs_f64();
    if secs <= 0.0 {
        return 0.0;
    }
    (total_bytes as f64 / (1024.0 * 1024.0)) / secs
}

fn safe_ratio(num: f64, den: f64) -> f64 {
    if den > 0.0 && num.is_finite() && den.is_finite() {
        num / den
    } else {
        0.0
    }
}

fn normalize_l2_local(vec: &mut [f32]) {
    let norm_sq: f32 = vec.iter().map(|v| v * v).sum();
    let norm = norm_sq.sqrt();
    if norm > 0.0 && norm.is_finite() {
        let inv = 1.0 / norm;
        for v in vec {
            *v *= inv;
        }
    }
}

// ============================================================================
// Suite 1: Redactor Aho-Corasick vs scalar baseline (`OPT-008`)
// ============================================================================

fn run_redactor_suite() -> M21RedactorSuite {
    let mut rng = SplitMix64::new(M21_SEED ^ 0x1001);
    let redactor = Redactor::new();
    let mut secrets = Vec::with_capacity(S1_SECRET_COUNT);
    for i in 0..S1_SECRET_COUNT {
        // Strictly `[a-z0-9_]` so URL/JSON encoding produces no extra variant entries and no
        // built-in credential prefix (`sk-`, `AKIA`, `ghp_`, ...) accidentally masks them.
        let tok = format!("m21vault_{i:04}_{:012x}", rng.next_u64() & 0xFFFF_FFFF_FFFF);
        redactor.register_secret(&SecretString::from_slice(&tok));
        secrets.push(tok);
    }

    let filler_chunks: &[&str] = &[
        "service=gateway region=us-east-1 op=orders_list status=ok latency_ms=12 trace=a1b2c3d4 ",
        "event=catalog_lookup cache=hit shard=03 tenant=default payload_note=ordinary_log_line ",
        "metric=queue_depth value=42 unit=items window=60s route=/v1/graphql outcome=completed ",
        "audit=read_op actor=svc_worker resource=item_summary classification=normal code=200 ",
    ];

    let mut payloads = Vec::with_capacity(S1_PAYLOAD_VARIANTS);
    for variant in 0..S1_PAYLOAD_VARIANTS {
        let mut buf = String::with_capacity(S1_PAYLOAD_BYTES + 128);
        let inject_secrets = variant % 2 == 1;
        let mut step = 0usize;
        while buf.len() < S1_PAYLOAD_BYTES {
            if inject_secrets && step > 0 && step.is_multiple_of(40) {
                let sec = &secrets[(variant * 97 + step * 13) % secrets.len()];
                let _ = write!(buf, "ref={sec} ");
            } else {
                let chunk = filler_chunks[(variant + step) % filler_chunks.len()];
                buf.push_str(chunk);
            }
            step += 1;
        }
        buf.truncate(S1_PAYLOAD_BYTES);
        payloads.push(buf);
    }

    // Warmup both implementations.
    for i in 0..S1_WARMUP_ITERS {
        let p = &payloads[i % payloads.len()];
        black_box(redactor.redact_text_scalar_baseline(p));
        black_box(redactor.redact_text(p));
    }

    // Verify 100% output parity on every payload variant before timing.
    let mut exact_parity = true;
    for p in &payloads {
        if redactor.redact_text(p) != redactor.redact_text_scalar_baseline(p) {
            exact_parity = false;
            break;
        }
    }

    let mut base_lats_us = Vec::with_capacity(S1_MEASURE_ITERS);
    let mut base_total = Duration::ZERO;
    for i in 0..S1_MEASURE_ITERS {
        let p = &payloads[i % payloads.len()];
        let t0 = Instant::now();
        let out = redactor.redact_text_scalar_baseline(p);
        let dt = t0.elapsed();
        black_box(out);
        base_total += dt;
        base_lats_us.push(elapsed_us(dt));
    }

    let mut ac_lats_us = Vec::with_capacity(S1_MEASURE_ITERS);
    let mut ac_total = Duration::ZERO;
    for i in 0..S1_MEASURE_ITERS {
        let p = &payloads[i % payloads.len()];
        let t0 = Instant::now();
        let out = redactor.redact_text(p);
        let dt = t0.elapsed();
        black_box(out);
        ac_total += dt;
        ac_lats_us.push(elapsed_us(dt));
    }

    let total_bytes = S1_MEASURE_ITERS * S1_PAYLOAD_BYTES;
    let speedup_x = safe_ratio(elapsed_ns(base_total), elapsed_ns(ac_total));
    let passed = exact_parity && speedup_x >= GATE_REDACTOR_MIN_SPEEDUP;

    M21RedactorSuite {
        secret_count: S1_SECRET_COUNT,
        payload_bytes: S1_PAYLOAD_BYTES,
        measured_iters: S1_MEASURE_ITERS,
        baseline_p50_us: percentile(&base_lats_us, 0.50),
        baseline_p99_us: percentile(&base_lats_us, 0.99),
        baseline_mib_per_sec: mib_per_sec(total_bytes, base_total),
        automaton_p50_us: percentile(&ac_lats_us, 0.50),
        automaton_p99_us: percentile(&ac_lats_us, 0.99),
        automaton_mib_per_sec: mib_per_sec(total_bytes, ac_total),
        speedup_x,
        exact_parity,
        passed,
    }
}

// ============================================================================
// Suite 2: Vector quantized (SQ8 / Binary1Bit) & CSR HNSW (`OPT-010`)
// ============================================================================

#[allow(clippy::cast_precision_loss)]
fn recall_at_k(exact: &[(usize, f32)], approx: &[(usize, f32)], k: usize) -> f64 {
    if k == 0 || exact.is_empty() {
        return 1.0;
    }
    let exact_set: HashSet<usize> = exact.iter().take(k).map(|(id, _)| *id).collect();
    if exact_set.is_empty() {
        return 1.0;
    }
    let hits = approx
        .iter()
        .take(k)
        .filter(|(id, _)| exact_set.contains(id))
        .count();
    hits as f64 / exact_set.len() as f64
}

#[allow(clippy::cast_precision_loss)]
fn run_vector_suite() -> Result<M21VectorSuite, BenchError> {
    let mut rng = SplitMix64::new(M21_SEED ^ 0x2002);
    let tenant = TenantId::default_tenant();
    let f32_equiv_bytes = S2_VECTOR_COUNT * S2_DIM * size_of::<f32>();

    // Build 64 unit-normalized cluster centroids.
    let mut centroids = Vec::with_capacity(S2_CLUSTER_COUNT);
    for _ in 0..S2_CLUSTER_COUNT {
        let mut c = Vec::with_capacity(S2_DIM);
        for _ in 0..S2_DIM {
            c.push(rng.next_approx_normal());
        }
        normalize_l2_local(&mut c);
        centroids.push(c);
    }

    // Build 25,000 clustered unit-normalized vectors.
    let mut vectors = Vec::with_capacity(S2_VECTOR_COUNT);
    for i in 0..S2_VECTOR_COUNT {
        let centroid = &centroids[i % S2_CLUSTER_COUNT];
        let mut v = Vec::with_capacity(S2_DIM);
        for &cv in centroid {
            v.push(cv + rng.next_approx_normal() * S2_CLUSTER_SIGMA);
        }
        normalize_l2_local(&mut v);
        vectors.push(v);
    }

    // Deterministic queries perturbed slightly around sampled indexed vectors.
    let mut queries = Vec::with_capacity(S2_QUERY_COUNT);
    for _ in 0..S2_QUERY_COUNT {
        let base_idx = rng.next_usize(S2_VECTOR_COUNT);
        let mut q = Vec::with_capacity(S2_DIM);
        for &bv in &vectors[base_idx] {
            q.push(bv + rng.next_approx_normal() * S2_QUERY_JITTER_SIGMA);
        }
        normalize_l2_local(&mut q);
        queries.push(q);
    }

    let make_entries = || -> Vec<(usize, TenantId, String, Vec<f32>)> {
        vectors
            .iter()
            .enumerate()
            .map(|(i, v)| (i, tenant.clone(), format!("vec.{i:06}"), v.clone()))
            .collect()
    };

    let visibility = VisibilityBitset::new_all_visible(S2_VECTOR_COUNT);

    // 1. Exact FlatVectorIndex
    let t_build = Instant::now();
    let flat = FlatVectorIndex::build(S2_DIM, make_entries())?;
    let flat_build_ms = t_build.elapsed().as_secs_f64() * 1_000.0;

    for q in queries.iter().take(S2_WARMUP_QUERIES) {
        black_box(flat.search(&tenant, q, &visibility, S2_TOP_K)?);
    }
    let mut exact_results = Vec::with_capacity(S2_QUERY_COUNT);
    let mut flat_lats_us = Vec::with_capacity(S2_QUERY_COUNT);
    let mut flat_total = Duration::ZERO;
    for q in &queries {
        let t0 = Instant::now();
        let res = flat.search(&tenant, q, &visibility, S2_TOP_K)?;
        let dt = t0.elapsed();
        flat_total += dt;
        flat_lats_us.push(elapsed_us(dt));
        exact_results.push(res);
    }
    let flat_row = M21VectorRow {
        index: "flat_f32".to_owned(),
        memory_bytes: Some(f32_equiv_bytes),
        total_allocated_bytes: Some(f32_equiv_bytes),
        f32_equivalent_bytes: f32_equiv_bytes,
        memory_ratio_vs_f32: Some(1.0),
        build_ms: flat_build_ms,
        p50_us: percentile(&flat_lats_us, 0.50),
        p99_us: percentile(&flat_lats_us, 0.99),
        qps: throughput(S2_QUERY_COUNT, flat_total),
        recall_at_10: 1.0,
        passed: true,
    };

    // 2. Sq8VectorIndex
    let t_build = Instant::now();
    let sq8 = Sq8VectorIndex::from_f32_vectors(S2_DIM, &vectors)?;
    let sq8_build_ms = t_build.elapsed().as_secs_f64() * 1_000.0;
    for q in queries.iter().take(S2_WARMUP_QUERIES) {
        black_box(sq8.search(&tenant, q, &visibility, S2_TOP_K)?);
    }
    let mut sq8_lats_us = Vec::with_capacity(S2_QUERY_COUNT);
    let mut sq8_total = Duration::ZERO;
    let mut sq8_recall_sum = 0.0_f64;
    for (q, exact) in queries.iter().zip(exact_results.iter()) {
        let t0 = Instant::now();
        let res = sq8.search(&tenant, q, &visibility, S2_TOP_K)?;
        let dt = t0.elapsed();
        sq8_total += dt;
        sq8_lats_us.push(elapsed_us(dt));
        sq8_recall_sum += recall_at_k(exact, &res, S2_TOP_K);
    }
    let sq8_mem = sq8.memory_bytes();
    let sq8_ratio = sq8_mem as f64 / f32_equiv_bytes as f64;
    let sq8_recall = sq8_recall_sum / S2_QUERY_COUNT as f64;
    let sq8_pass =
        sq8_ratio <= GATE_SQ8_MAX_MEM_RATIO && sq8_recall >= GATE_VECTOR_MIN_RECALL_AT_10;
    let sq8_row = M21VectorRow {
        index: "sq8_int8".to_owned(),
        memory_bytes: Some(sq8_mem),
        total_allocated_bytes: Some(sq8.total_allocated_bytes()),
        f32_equivalent_bytes: f32_equiv_bytes,
        memory_ratio_vs_f32: Some(sq8_ratio),
        build_ms: sq8_build_ms,
        p50_us: percentile(&sq8_lats_us, 0.50),
        p99_us: percentile(&sq8_lats_us, 0.99),
        qps: throughput(S2_QUERY_COUNT, sq8_total),
        recall_at_10: sq8_recall,
        passed: sq8_pass,
    };

    // 3. BinaryVectorIndex
    let t_build = Instant::now();
    let bin = BinaryVectorIndex::from_f32_vectors(S2_DIM, &vectors)?;
    let bin_build_ms = t_build.elapsed().as_secs_f64() * 1_000.0;
    for q in queries.iter().take(S2_WARMUP_QUERIES) {
        black_box(bin.search(&tenant, q, &visibility, S2_TOP_K)?);
    }
    let mut bin_lats_us = Vec::with_capacity(S2_QUERY_COUNT);
    let mut bin_total = Duration::ZERO;
    let mut bin_recall_sum = 0.0_f64;
    for (q, exact) in queries.iter().zip(exact_results.iter()) {
        let t0 = Instant::now();
        let res = bin.search(&tenant, q, &visibility, S2_TOP_K)?;
        let dt = t0.elapsed();
        bin_total += dt;
        bin_lats_us.push(elapsed_us(dt));
        bin_recall_sum += recall_at_k(exact, &res, S2_TOP_K);
    }
    let bin_mem = bin.memory_bytes();
    let bin_ratio = bin_mem as f64 / f32_equiv_bytes as f64;
    let bin_recall = bin_recall_sum / S2_QUERY_COUNT as f64;
    let bin_pass =
        bin_ratio <= GATE_BINARY_MAX_MEM_RATIO && bin_recall >= GATE_VECTOR_MIN_RECALL_AT_10;
    let bin_row = M21VectorRow {
        index: "binary_1bit".to_owned(),
        memory_bytes: Some(bin_mem),
        total_allocated_bytes: Some(bin.total_allocated_bytes()),
        f32_equivalent_bytes: f32_equiv_bytes,
        memory_ratio_vs_f32: Some(bin_ratio),
        build_ms: bin_build_ms,
        p50_us: percentile(&bin_lats_us, 0.50),
        p99_us: percentile(&bin_lats_us, 0.99),
        qps: throughput(S2_QUERY_COUNT, bin_total),
        recall_at_10: bin_recall,
        passed: bin_pass,
    };

    // 4. CSR HnswIndex
    let hnsw_cfg = HnswConfig::default();
    let t_build = Instant::now();
    let hnsw = HnswIndex::build(S2_DIM, hnsw_cfg, make_entries())?;
    let hnsw_build_ms = t_build.elapsed().as_secs_f64() * 1_000.0;
    for q in queries.iter().take(S2_WARMUP_QUERIES) {
        black_box(hnsw.search(&tenant, q, &visibility, S2_TOP_K)?);
    }
    let mut hnsw_lats_us = Vec::with_capacity(S2_QUERY_COUNT);
    let mut hnsw_total = Duration::ZERO;
    let mut hnsw_recall_sum = 0.0_f64;
    for (q, exact) in queries.iter().zip(exact_results.iter()) {
        let t0 = Instant::now();
        let res = hnsw.search(&tenant, q, &visibility, S2_TOP_K)?;
        let dt = t0.elapsed();
        hnsw_total += dt;
        hnsw_lats_us.push(elapsed_us(dt));
        hnsw_recall_sum += recall_at_k(exact, &res, S2_TOP_K);
    }
    let hnsw_recall = hnsw_recall_sum / S2_QUERY_COUNT as f64;
    let hnsw_pass = hnsw_recall >= GATE_VECTOR_MIN_RECALL_AT_10;
    let hnsw_row = M21VectorRow {
        index: "hnsw_csr".to_owned(),
        memory_bytes: None,
        total_allocated_bytes: None,
        f32_equivalent_bytes: f32_equiv_bytes,
        memory_ratio_vs_f32: None,
        build_ms: hnsw_build_ms,
        p50_us: percentile(&hnsw_lats_us, 0.50),
        p99_us: percentile(&hnsw_lats_us, 0.99),
        qps: throughput(S2_QUERY_COUNT, hnsw_total),
        recall_at_10: hnsw_recall,
        passed: hnsw_pass,
    };

    let passed = sq8_pass && bin_pass && hnsw_pass;
    Ok(M21VectorSuite {
        vector_count: S2_VECTOR_COUNT,
        dim: S2_DIM,
        cluster_count: S2_CLUSTER_COUNT,
        query_count: S2_QUERY_COUNT,
        top_k: S2_TOP_K,
        rows: vec![flat_row, sq8_row, bin_row, hnsw_row],
        passed,
    })
}

// ============================================================================
// Suite 3: BM25 Block-Max WAND vs Exhaustive (`OPT-010`)
// ============================================================================

fn run_bm25_suite() -> M21Bm25Suite {
    let mut rng = SplitMix64::new(M21_SEED ^ 0x3003);
    let tenant = TenantId::default_tenant();

    const COMMON: &[&str] = &[
        "api", "get", "list", "user", "order", "item", "data", "service", "query", "record",
    ];
    const DOMAIN: &[&str] = &[
        "billing",
        "invoice",
        "ledger",
        "payment",
        "webhook",
        "shipment",
        "inventory",
        "customer",
        "account",
        "profile",
        "refund",
        "pricing",
        "catalog",
        "session",
        "balance",
        "currency",
        "checkout",
        "discount",
        "voucher",
        "freight",
        "warehouse",
        "partner",
        "contract",
        "approval",
        "workflow",
        "schedule",
        "telemetry",
        "incident",
        "policy",
        "audit",
        "archive",
        "export",
    ];
    let rare_vocab: Vec<String> = (0..1_000).map(|i| format!("ent{i:04}")).collect();
    let empty_examples: [String; 0] = [];

    let mut ids = Vec::with_capacity(S3_DOC_COUNT);
    let mut names = Vec::with_capacity(S3_DOC_COUNT);
    let mut paths = Vec::with_capacity(S3_DOC_COUNT);
    let mut texts = Vec::with_capacity(S3_DOC_COUNT);

    for i in 0..S3_DOC_COUNT {
        let c0 = COMMON[rng.next_usize(COMMON.len())];
        let c1 = COMMON[rng.next_usize(COMMON.len())];
        let c2 = COMMON[rng.next_usize(COMMON.len())];
        let c3 = COMMON[rng.next_usize(COMMON.len())];
        let d0 = DOMAIN[rng.next_usize(DOMAIN.len())];
        let d1 = DOMAIN[rng.next_usize(DOMAIN.len())];
        let r0 = &rare_vocab[rng.next_usize(rare_vocab.len())];
        // Boost a small subset so top-10 thresholds become high quickly and BMW prunes blocks.
        let repeat_rare = i % 997 == 0;
        ids.push(format!("doc.{i:06}"));
        if repeat_rare {
            names.push(format!("{c0} {d0} {r0} {r0}"));
        } else {
            names.push(format!("{c0} {d0} {r0}"));
        }
        paths.push(format!("/{c1}/{d1}/{c2}"));
        texts.push(format!(
            "{c0} {c1} {c2} {c3} {d0} {d1} {r0} endpoint for catalog operations"
        ));
    }

    let rows: Vec<Bm25InputRow<'_>> = (0..S3_DOC_COUNT)
        .map(|i| {
            (
                &tenant,
                ids[i].as_str(),
                names[i].as_str(),
                paths[i].as_str(),
                texts[i].as_str(),
                &empty_examples[..],
            )
        })
        .collect();

    let bm25 = Bm25Index::build(&rows, Bm25Config::default());
    let visibility = VisibilityBitset::new_all_visible(S3_DOC_COUNT);

    let mut queries = Vec::with_capacity(S3_QUERY_COUNT);
    for i in 0..S3_QUERY_COUNT {
        let c0 = COMMON[i % COMMON.len()];
        let c1 = COMMON[(i * 3 + 1) % COMMON.len()];
        let d0 = DOMAIN[(i * 7 + 2) % DOMAIN.len()];
        let r0 = &rare_vocab[(i * 19 + 5) % rare_vocab.len()];
        queries.push(format!("{c0} {c1} {d0} {r0}"));
    }

    for q in queries.iter().take(S3_WARMUP_QUERIES) {
        black_box(bm25.search_exhaustive(&tenant, q, &visibility, S3_TOP_K));
        black_box(bm25.search_bmw(&tenant, q, &visibility, S3_TOP_K));
    }

    let mut ex_lats_us = Vec::with_capacity(S3_QUERY_COUNT);
    let mut ex_total = Duration::ZERO;
    let mut ex_results = Vec::with_capacity(S3_QUERY_COUNT);
    for q in &queries {
        let t0 = Instant::now();
        let res = bm25.search_exhaustive(&tenant, q, &visibility, S3_TOP_K);
        let dt = t0.elapsed();
        ex_total += dt;
        ex_lats_us.push(elapsed_us(dt));
        ex_results.push(res);
    }

    let mut bmw_lats_us = Vec::with_capacity(S3_QUERY_COUNT);
    let mut bmw_total = Duration::ZERO;
    let mut parity_mismatches = 0usize;
    for (q, expected) in queries.iter().zip(ex_results.iter()) {
        let t0 = Instant::now();
        let got = bm25.search_bmw(&tenant, q, &visibility, S3_TOP_K);
        let dt = t0.elapsed();
        bmw_total += dt;
        bmw_lats_us.push(elapsed_us(dt));
        let same = got.len() == expected.len()
            && got
                .iter()
                .zip(expected.iter())
                .all(|(a, b)| a.0 == b.0 && a.1.to_bits() == b.1.to_bits());
        if !same {
            parity_mismatches += 1;
        }
    }

    let exact_parity = parity_mismatches == 0;
    let speedup_x = safe_ratio(elapsed_ns(ex_total), elapsed_ns(bmw_total));
    let passed = exact_parity && speedup_x >= GATE_BMW_MIN_SPEEDUP;

    M21Bm25Suite {
        doc_count: S3_DOC_COUNT,
        total_blocks: bm25.total_blocks(),
        query_count: S3_QUERY_COUNT,
        top_k: S3_TOP_K,
        exhaustive_p50_us: percentile(&ex_lats_us, 0.50),
        exhaustive_p99_us: percentile(&ex_lats_us, 0.99),
        bmw_p50_us: percentile(&bmw_lats_us, 0.50),
        bmw_p99_us: percentile(&bmw_lats_us, 0.99),
        speedup_x,
        parity_mismatches,
        exact_parity,
        passed,
    }
}

// ============================================================================
// Suite 4: Cedar equivalence-class batch evaluation (`OPT-009`)
// ============================================================================

#[allow(clippy::cast_precision_loss)]
fn run_cedar_suite() -> Result<M21CedarSuite, BenchError> {
    // Realistic 20-policy multi-branch/trust/classification/side-effect Cedar bundle with zero
    // per-resource identity predicates (`resource.id` / `resource.requester`) so equivalence-class
    // caching is mathematically exact (`INV-04`, `OPT-009`).
    let policy_src = r#"
        permit(
            principal,
            action == Action::"Discover",
            resource is Operation
        ) when {
            principal.tenant == resource.tenant &&
            (resource.trust == "T0" || resource.trust == "T1") &&
            resource.status == "ACTIVE"
        };
        permit(
            principal,
            action == Action::"Execute",
            resource is Operation
        ) when {
            principal.tenant == resource.tenant &&
            resource.branch == "branch_0" &&
            resource.trust == "T0" &&
            resource.sideEffect == "NONE" &&
            resource.status == "ACTIVE"
        };
        permit(
            principal,
            action == Action::"Execute",
            resource is Operation
        ) when {
            principal.tenant == resource.tenant &&
            resource.branch == "branch_1" &&
            resource.trust == "T0" &&
            resource.sideEffect == "NONE" &&
            resource.status == "ACTIVE"
        };
        permit(
            principal,
            action == Action::"Execute",
            resource is Operation
        ) when {
            principal.tenant == resource.tenant &&
            resource.branch == "branch_2" &&
            resource.trust == "T0" &&
            resource.sideEffect == "NONE" &&
            resource.status == "ACTIVE"
        };
        permit(
            principal,
            action == Action::"Execute",
            resource is Operation
        ) when {
            principal.tenant == resource.tenant &&
            resource.branch == "branch_3" &&
            resource.trust == "T0" &&
            resource.sideEffect == "NONE" &&
            resource.status == "ACTIVE"
        };
        permit(
            principal,
            action == Action::"Execute",
            resource is Operation
        ) when {
            principal.tenant == resource.tenant &&
            resource.trust == "T1" &&
            resource.sideEffect == "NONE" &&
            resource.status == "ACTIVE" &&
            context.riskScore <= 20
        };
        permit(
            principal,
            action == Action::"Traverse",
            resource is Operation
        ) when {
            principal.tenant == resource.tenant &&
            resource.trust == "T0" &&
            resource.status == "ACTIVE"
        };
        permit(
            principal,
            action == Action::"Mutate",
            resource is Operation
        ) when {
            principal.tenant == resource.tenant &&
            resource.trust == "T0" &&
            resource.sideEffect == "REVERSIBLE" &&
            resource.status == "ACTIVE" &&
            context.approved
        };
        permit(
            principal,
            action == Action::"SubmitTask",
            resource is Operation
        ) when {
            principal.tenant == resource.tenant &&
            resource.trust == "T0" &&
            resource.status == "ACTIVE" &&
            !context.taintedDataflow
        };
        permit(
            principal,
            action == Action::"AdminSchema",
            resource is Operation
        ) when {
            principal.tenant == resource.tenant &&
            resource.trust == "T0" &&
            principal.kind == "ADMIN"
        };
        forbid(
            principal,
            action,
            resource is Operation
        ) when {
            resource.classification == "restricted"
        };
        forbid(
            principal,
            action,
            resource is Operation
        ) when {
            resource.classification == "secret"
        };
        forbid(
            principal,
            action,
            resource is Operation
        ) when {
            resource.status == "QUARANTINED"
        };
        forbid(
            principal,
            action,
            resource is Operation
        ) when {
            resource.status == "DISABLED"
        };
        forbid(
            principal,
            action,
            resource is Operation
        ) when {
            resource.status == "DRIFT"
        };
        forbid(
            principal,
            action == Action::"Execute",
            resource is Operation
        ) when {
            resource.trust == "T2"
        };
        forbid(
            principal,
            action == Action::"Execute",
            resource is Operation
        ) when {
            resource.sideEffect == "IRREVERSIBLE" &&
            !context.approved
        };
        forbid(
            principal,
            action == Action::"Execute",
            resource is Operation
        ) when {
            context.taintedDataflow &&
            resource.classification == "pii"
        };
        forbid(
            principal,
            action == Action::"Execute",
            resource is Operation
        ) when {
            context.riskScore > 80
        };
        forbid(
            principal,
            action,
            resource is Operation
        ) when {
            principal.tenant != resource.tenant
        };
    "#;
    let policies = CompiledPolicySet::compile(DEFAULT_CEDAR_SCHEMA, &[policy_src])
        .map_err(|e| bench_err(format!("compile M21 cedar policy: {e:?}")))?;

    let tenant_a = TenantId::default_tenant();
    let tenant_b =
        TenantId::new("tenant-b").map_err(|e| bench_err(format!("tenant-b id: {e:?}")))?;
    let principal = Principal {
        id: "agent:m21-bench".to_owned(),
        kind: PrincipalKind::Agent,
        tenant: tenant_a.clone(),
        scopes: ["read", "discover"]
            .into_iter()
            .map(str::to_owned)
            .collect(),
        attrs: Default::default(),
        delegation: Vec::new(),
    };
    let ctx = AuthzContext::minimal(tenant_a.clone());

    let mut resources = Vec::with_capacity(S4_RESOURCE_COUNT);
    for i in 0..S4_RESOURCE_COUNT {
        let cls = i % S4_EQ_CLASSES;
        let tenant = if cls & 1 == 0 {
            tenant_a.clone()
        } else {
            tenant_b.clone()
        };
        let trust = if cls & 2 == 0 {
            TrustTier::T0
        } else {
            TrustTier::T1
        };
        let side_effect = if cls & 4 == 0 {
            SideEffectLevel::None
        } else {
            SideEffectLevel::Irreversible
        };
        let classification = if cls & 8 == 0 { "normal" } else { "restricted" };
        let status = if cls & 16 == 0 {
            BranchStatus::Active
        } else {
            BranchStatus::Disabled
        };
        let mut r = ResourceAttributes::operation(
            format!("op.{i:06}"),
            tenant,
            format!("branch_{}", cls % 4),
            trust,
            side_effect,
        );
        r.classification = classification.to_owned();
        r.status = status;
        r.requester = format!("req_{}", i % 997);
        resources.push(r);
    }

    let sample_key = ResourceEquivalenceKey::from_resource(&resources[0]);
    let eq_class_fast_path_active = policies
        .evaluate_equivalence_class(&principal, AuthzAction::Execute, &sample_key, &ctx)
        .is_some();

    // Snapshot-pinned equivalence-class bitset index built once per snapshot generation (`OPT-009`).
    let eq_index = ResourceEquivalenceIndex::build(&resources);

    // Warmup.
    let warmup_slice = &resources[..S4_WARMUP_RESOURCES.min(resources.len())];
    for r in warmup_slice {
        black_box(
            policies
                .evaluate_single(&principal, AuthzAction::Execute, r, &ctx)
                .decision,
        );
    }
    black_box(policies.evaluate_indexed_bitset(
        &eq_index,
        &resources,
        &principal,
        AuthzAction::Execute,
        &ctx,
    ));

    let mut per_res_rounds_us = Vec::with_capacity(S4_ROUNDS);
    let mut last_baseline = Vec::new();
    for round in 0..S4_ROUNDS {
        let t0 = Instant::now();
        let decisions: Vec<DecisionKind> = resources
            .iter()
            .map(|r| {
                policies
                    .evaluate_single(&principal, AuthzAction::Execute, r, &ctx)
                    .decision
            })
            .collect();
        per_res_rounds_us.push(elapsed_us(t0.elapsed()));
        if round + 1 == S4_ROUNDS {
            last_baseline = decisions;
        } else {
            black_box(decisions);
        }
    }

    let mut batch_rounds_us = Vec::with_capacity(S4_ROUNDS);
    let mut last_bitset = None;
    for round in 0..S4_ROUNDS {
        let t0 = Instant::now();
        let bitset = policies.evaluate_indexed_bitset(
            &eq_index,
            &resources,
            &principal,
            AuthzAction::Execute,
            &ctx,
        );
        batch_rounds_us.push(elapsed_us(t0.elapsed()));
        if round + 1 == S4_ROUNDS {
            last_bitset = Some(bitset);
        } else {
            black_box(bitset);
        }
    }
    let last_batch = last_bitset.map(|b| b.to_decisions()).unwrap_or_default();

    let mut parity_mismatches = 0usize;
    if last_baseline.len() != last_batch.len() {
        parity_mismatches = last_baseline.len().max(last_batch.len());
    } else {
        for (a, b) in last_baseline.iter().zip(last_batch.iter()) {
            if a != b {
                parity_mismatches += 1;
            }
        }
    }
    // Sanity-check that at least some resources are allowed and some denied.
    let allows = last_batch
        .iter()
        .filter(|d| **d == DecisionKind::Allow)
        .count();
    let exact_parity = parity_mismatches == 0
        && eq_index.class_count() == S4_EQ_CLASSES
        && allows > 0
        && allows < last_batch.len();

    let per_res_median_us = percentile(&per_res_rounds_us, 0.50);
    let batch_median_us = percentile(&batch_rounds_us, 0.50);
    let speedup_x = safe_ratio(per_res_median_us, batch_median_us);
    let passed = eq_class_fast_path_active && exact_parity && speedup_x >= GATE_CEDAR_MIN_SPEEDUP;

    Ok(M21CedarSuite {
        policy_count: S4_POLICY_COUNT,
        resource_count: S4_RESOURCE_COUNT,
        equivalence_classes: S4_EQ_CLASSES,
        rounds: S4_ROUNDS,
        per_resource_round_us: per_res_median_us,
        per_resource_evals_per_sec: safe_ratio(
            S4_RESOURCE_COUNT as f64 * 1_000_000.0,
            per_res_median_us,
        ),
        batch_by_class_round_us: batch_median_us,
        batch_by_class_evals_per_sec: safe_ratio(
            S4_RESOURCE_COUNT as f64 * 1_000_000.0,
            batch_median_us,
        ),
        speedup_x,
        parity_mismatches,
        eq_class_fast_path_active,
        exact_parity,
        passed,
    })
}

// ============================================================================
// Suite 5: Bloom Semi-Join Pushdown & Columnar SoA (`OPT-012`, `OPT-013`)
// ============================================================================

#[allow(clippy::cast_precision_loss)]
fn run_bloom_and_soa_suite() -> Result<M21BloomSoaSuite, BenchError> {
    let tenant = TenantId::default_tenant();

    // Part A: 20,000 LHS keys x 5% selectivity RHS stream (20,000 rows).
    let mut lhs_keys = Vec::with_capacity(S5_LHS_KEYS);
    let mut raw_key_values = Vec::with_capacity(S5_LHS_KEYS);
    let mut lhs_key_strings = Vec::with_capacity(S5_LHS_KEYS);
    for i in 0..S5_LHS_KEYS {
        let s = format!("ord_018bcfe5_{i:08}");
        raw_key_values.push(Value::String(s.clone()));
        lhs_keys.push(CanonicalJoinKey::from_tuple(vec![Value::String(s.clone())]));
        lhs_key_strings.push(s);
    }

    let raw_json_key_list_bytes = serde_json::to_vec(&raw_key_values)?.len();
    let filter = BloomSemiJoinFilter::from_lhs_keys_for_tenant(
        &tenant,
        &lhs_keys,
        S5_BLOOM_FPR,
        S5_MAX_BLOOM_BYTES,
    )
    .ok_or_else(|| bench_err("failed to construct BloomSemiJoinFilter within budget"))?;

    let bloom_wire_bytes = filter.wire_bytes();
    let serialized = filter
        .to_bytes()
        .map_err(|e| bench_err(format!("BloomSemiJoinFilter::to_bytes: {e}")))?;
    let decoded = BloomSemiJoinFilter::from_bytes_for_tenant(&serialized, &tenant)
        .map_err(|e| bench_err(format!("BloomSemiJoinFilter::from_bytes_for_tenant: {e}")))?;
    let bloom_wire_roundtrip_ok =
        serialized.len() == bloom_wire_bytes && lhs_keys.iter().all(|k| decoded.might_match_key(k));

    let fuse8_wire_bytes =
        BloomSemiJoinFilter::from_lhs_keys_fuse_for_tenant(&tenant, &lhs_keys, S5_MAX_BLOOM_BYTES)
            .map(|f| f.wire_bytes());

    let rhs_true_matches = (S5_RHS_ROWS * S5_SELECTIVITY_PCT) / 100;
    let mut rhs_rows = Vec::with_capacity(S5_RHS_ROWS);
    let match_stride = S5_RHS_ROWS
        .checked_div(rhs_true_matches)
        .unwrap_or(S5_RHS_ROWS + 1);
    let mut created_matches = 0usize;
    for i in 0..S5_RHS_ROWS {
        let is_match = created_matches < rhs_true_matches && i % match_stride == 0;
        let key_str = if is_match {
            let k = lhs_key_strings[(created_matches * 17) % lhs_key_strings.len()].clone();
            created_matches += 1;
            k
        } else {
            format!("ord_rhs_miss_{i:08}")
        };
        rhs_rows.push(json!({
            "order_id": key_str,
            "is_match": is_match,
            "total_cents": (i as i64) * 100 + 42,
        }));
    }

    let key_fields = vec!["order_id".to_owned()];
    let t0 = Instant::now();
    let kept = filter.filter_rhs_rows(rhs_rows, &key_fields);
    let bloom_elapsed = t0.elapsed();

    let rhs_kept_true_matches = kept
        .iter()
        .filter(|r| r.get("is_match").and_then(Value::as_bool) == Some(true))
        .count();
    let rhs_kept_false_positives = kept.len().saturating_sub(rhs_kept_true_matches);
    let rhs_non_matches = S5_RHS_ROWS.saturating_sub(created_matches);
    let bloom_false_negatives = created_matches.saturating_sub(rhs_kept_true_matches);
    let bloom_empirical_fpr = if rhs_non_matches > 0 {
        rhs_kept_false_positives as f64 / rhs_non_matches as f64
    } else {
        0.0
    };
    let bloom_wire_reduction_pct = if raw_json_key_list_bytes > 0 {
        (1.0 - (bloom_wire_bytes as f64 / raw_json_key_list_bytes as f64)) * 100.0
    } else {
        0.0
    };

    // Part B: ColumnarSoaTable memory density vs compact row-oriented JSON.
    let statuses = ["PENDING", "PAID", "SHIPPED", "COMPLETED"];
    let regions = ["us-east", "us-west", "eu-central", "ap-southeast"];
    let tenants = ["default", "acme-corp", "globex", "initech"];
    let mut soa_input = Vec::with_capacity(S5_SOA_ROWS);
    for i in 0..S5_SOA_ROWS {
        soa_input.push(json!({
            "id": i as i64,
            "tenant": tenants[i % tenants.len()],
            "status": statuses[i % statuses.len()],
            "region": regions[(i / 4) % regions.len()],
            "amount_cents": ((i * 37) % 100_000) as i64,
            "discount_ratio": ((i % 25) as f64) * 0.01,
            "active": i % 3 != 0,
        }));
    }
    let row_json_bytes = serde_json::to_vec(&soa_input)?.len();
    let soa = ColumnarSoaTable::from_homogeneous_objects(&soa_input)
        .map_err(|e| bench_err(format!("ColumnarSoaTable::from_homogeneous_objects: {e}")))?;
    let soa_memory_bytes = soa.memory_bytes();
    let roundtrip = soa
        .to_objects()
        .map_err(|e| bench_err(format!("ColumnarSoaTable::to_objects: {e}")))?;
    let soa_lossless_roundtrip = roundtrip == soa_input;
    let soa_ram_reduction_pct = if row_json_bytes > 0 {
        (1.0 - (soa_memory_bytes as f64 / row_json_bytes as f64)) * 100.0
    } else {
        0.0
    };

    let passed = bloom_wire_reduction_pct >= GATE_BLOOM_MIN_WIRE_REDUCTION_PCT
        && bloom_false_negatives == 0
        && bloom_wire_roundtrip_ok
        && soa_ram_reduction_pct >= GATE_SOA_MIN_RAM_REDUCTION_PCT
        && soa_lossless_roundtrip;

    Ok(M21BloomSoaSuite {
        lhs_key_count: S5_LHS_KEYS,
        rhs_row_count: S5_RHS_ROWS,
        rhs_true_matches: created_matches,
        rhs_kept_true_matches,
        bloom_false_negatives,
        bloom_empirical_fpr,
        raw_json_key_list_bytes,
        bloom_wire_bytes,
        bloom_wire_reduction_pct,
        fuse8_wire_bytes,
        bloom_wire_roundtrip_ok,
        bloom_filter_rows_per_sec: throughput(S5_RHS_ROWS, bloom_elapsed),
        soa_row_count: S5_SOA_ROWS,
        row_json_bytes,
        soa_memory_bytes,
        soa_ram_reduction_pct,
        soa_lossless_roundtrip,
        passed,
    })
}

// ============================================================================
// Suite 6: IdempotencyStore RotatingNegativeShield & SlotPoolRing (`OPT-007`, `OPT-012`)
// ============================================================================

#[allow(clippy::cast_precision_loss)]
fn run_idempotency_and_slot_pool_suite() -> Result<M21IdemPoolSuite, BenchError> {
    // Part A: SqliteIdempotencyStore RotatingNegativeShield.
    let tmp = TempDir::new()?;
    let db_path = tmp.path().join("m21-idempotency.sqlite");
    let clock = Arc::new(ManualClock::new(1_765_000_000_000));
    let clock_dyn: Arc<dyn Clock> = clock;
    let store = SqliteIdempotencyStore::open_with_clock(&db_path, Arc::clone(&clock_dyn))
        .map_err(|e| bench_err(format!("open SqliteIdempotencyStore: {e}")))?;

    let scope = TenantScope::new(TenantId::default_tenant());
    let expires_at = Timestamp::from_unix_millis(1_765_003_600_000)
        .map_err(|e| bench_err(format!("timestamp: {e:?}")))?;

    let mut active_keys = Vec::with_capacity(S6_SEEDED_ACTIVE_KEYS);
    for i in 0..S6_SEEDED_ACTIVE_KEYS {
        let key = format!("idem_active_{i:06}");
        let req_hash = request_fingerprint(key.as_bytes());
        let outcome = store
            .check_or_reserve(&scope, &key, req_hash, expires_at)
            .map_err(|e| bench_err(format!("reserve active key: {e}")))?;
        if outcome != IdempotencyOutcome::Reserved {
            return Err(bench_err(format!("expected Reserved for `{key}`")));
        }
        store
            .complete(&scope, &key, req_hash, Some("res_ok"))
            .map_err(|e| bench_err(format!("complete active key: {e}")))?;
        active_keys.push(key);
    }

    let fresh_keys: Vec<String> = (0..S6_FRESH_LOOKUPS)
        .map(|i| format!("idem_fresh_{i:06}"))
        .collect();

    let before = store.shield_stats();
    let mut fresh_lats_ns = Vec::with_capacity(S6_FRESH_LOOKUPS);
    for key in &fresh_keys {
        let t0 = Instant::now();
        let found = store
            .get(&scope, key)
            .map_err(|e| bench_err(format!("fresh get: {e}")))?;
        fresh_lats_ns.push(elapsed_ns(t0.elapsed()));
        black_box(found);
    }
    let after = store.shield_stats();

    let shield_bypass_count = after
        .hit_bypass_count
        .saturating_sub(before.hit_bypass_count);
    let sqlite_reads_on_fresh = after.maybe_hit_count.saturating_sub(before.maybe_hit_count);
    let shield_bypass_pct = (shield_bypass_count as f64 / S6_FRESH_LOOKUPS as f64) * 100.0;

    // Verify 0% false negatives on all inserted active keys and measure SQLite point-lookup latency.
    let mut active_key_false_negatives = 0usize;
    let mut hit_lats_ns = Vec::with_capacity(S6_SEEDED_ACTIVE_KEYS);
    for key in &active_keys {
        let t0 = Instant::now();
        let found = store
            .get(&scope, key)
            .map_err(|e| bench_err(format!("active get: {e}")))?;
        hit_lats_ns.push(elapsed_ns(t0.elapsed()));
        if found.is_none() {
            active_key_false_negatives += 1;
        }
    }

    // Part B: SlotPoolRing steady-state throughput & Arc::as_ptr pointer stability.
    let pool = SlotPoolRing::<Vec<u8>>::with_capacity(S6_POOL_CAPACITY, || {
        Vec::with_capacity(S6_POOL_BUF_BYTES)
    })
    .map_err(|e| bench_err(format!("SlotPoolRing::with_capacity: {e}")))?;

    let mut initial_ptrs = HashSet::with_capacity(S6_POOL_CAPACITY);
    let mut drained = Vec::with_capacity(S6_POOL_CAPACITY);
    while let Some(slot) = pool.try_acquire() {
        initial_ptrs.insert(Arc::as_ptr(&slot) as usize);
        drained.push(slot);
    }
    if initial_ptrs.len() != S6_POOL_CAPACITY {
        return Err(bench_err(format!(
            "expected {S6_POOL_CAPACITY} unique initial pool pointers, got {}",
            initial_ptrs.len()
        )));
    }
    for slot in drained {
        pool.release(slot)
            .map_err(|_| bench_err("failed to return initial slot to pool"))?;
    }

    for _ in 0..S6_POOL_WARMUP_OPS {
        let slot = pool
            .try_acquire()
            .ok_or_else(|| bench_err("pool exhausted during warmup"))?;
        black_box(Arc::as_ptr(&slot));
        pool.release(slot)
            .map_err(|_| bench_err("failed to release slot during warmup"))?;
    }

    let mut stable_hits = 0usize;
    let mut pool_lats_ns = Vec::with_capacity(S6_POOL_OPS);
    let pool_started = Instant::now();
    for _ in 0..S6_POOL_OPS {
        let t0 = Instant::now();
        let slot = pool
            .try_acquire()
            .ok_or_else(|| bench_err("pool exhausted during steady-state run"))?;
        if initial_ptrs.contains(&(Arc::as_ptr(&slot) as usize)) {
            stable_hits += 1;
        }
        if pool.release(slot).is_err() {
            return Err(bench_err("failed to release slot during steady-state run"));
        }
        pool_lats_ns.push(elapsed_ns(t0.elapsed()));
    }
    let pool_elapsed = pool_started.elapsed();
    let slot_pool_pointer_stability_pct = (stable_hits as f64 / S6_POOL_OPS as f64) * 100.0;

    let passed = shield_bypass_pct >= GATE_IDEM_MIN_BYPASS_PCT
        && active_key_false_negatives == 0
        && (slot_pool_pointer_stability_pct - GATE_SLOT_POOL_STABILITY_PCT).abs() < f64::EPSILON;

    Ok(M21IdemPoolSuite {
        seeded_active_keys: S6_SEEDED_ACTIVE_KEYS,
        fresh_lookup_count: S6_FRESH_LOOKUPS,
        shield_bypass_count,
        sqlite_reads_on_fresh,
        shield_bypass_pct,
        active_key_false_negatives,
        fresh_lookup_p50_ns: percentile(&fresh_lats_ns, 0.50),
        fresh_lookup_p99_ns: percentile(&fresh_lats_ns, 0.99),
        sqlite_hit_p50_ns: percentile(&hit_lats_ns, 0.50),
        sqlite_hit_p99_ns: percentile(&hit_lats_ns, 0.99),
        shield_memory_bytes: after.memory_bytes,
        slot_pool_capacity: S6_POOL_CAPACITY,
        slot_pool_ops: S6_POOL_OPS,
        slot_pool_p50_ns: percentile(&pool_lats_ns, 0.50),
        slot_pool_p99_ns: percentile(&pool_lats_ns, 0.99),
        slot_pool_ops_per_sec: throughput(S6_POOL_OPS, pool_elapsed),
        slot_pool_pointer_stability_pct,
        passed,
    })
}

/// Executes all 6 deterministic M21 Adaptive Engine & Probabilistic Filter suites (`OPT-016`, `ADR-021`).
///
/// # Errors
///
/// Returns [`BenchError`] if any benchmark fixture, index build, or SQLite setup fails.
pub fn run_m21_suites() -> Result<M21ResultsBundle, BenchError> {
    let hw = HardwareProfile::detect();
    let build_profile = if cfg!(debug_assertions) {
        "debug".to_owned()
    } else {
        "release".to_owned()
    };
    let environment = M21Environment {
        git_commit: capture_git_commit(),
        os: std::env::consts::OS.to_owned(),
        arch: std::env::consts::ARCH.to_owned(),
        build_profile,
        seed: M21_SEED,
        simd_tier: format!("{:?}", hw.simd_tier),
        logical_cores: hw.logical_cores,
        cache_line_bytes: hw.cache_line_bytes,
        recommended_hot_shards: hw.recommended_hot_shards,
        recommended_bg_threads: hw.recommended_bg_threads,
    };

    let redactor_aho_corasick = run_redactor_suite();
    let vector_quantized_and_csr_hnsw = run_vector_suite()?;
    let bm25_block_max_wand = run_bm25_suite();
    let cedar_equivalence_bitset = run_cedar_suite()?;
    let bloom_semi_join_and_soa = run_bloom_and_soa_suite()?;
    let idempotency_shield_and_slot_pool = run_idempotency_and_slot_pool_suite()?;

    let redactor_aho_corasick_pass = redactor_aho_corasick.passed;
    let vector_quantized_and_csr_hnsw_pass = vector_quantized_and_csr_hnsw.passed;
    let bm25_block_max_wand_pass = bm25_block_max_wand.passed;
    let cedar_equivalence_bitset_pass = cedar_equivalence_bitset.passed;
    let bloom_semi_join_and_soa_pass = bloom_semi_join_and_soa.passed;
    let idempotency_shield_and_slot_pool_pass = idempotency_shield_and_slot_pool.passed;
    let all_m21_gates_pass = redactor_aho_corasick_pass
        && vector_quantized_and_csr_hnsw_pass
        && bm25_block_max_wand_pass
        && cedar_equivalence_bitset_pass
        && bloom_semi_join_and_soa_pass
        && idempotency_shield_and_slot_pool_pass;

    Ok(M21ResultsBundle {
        schema_version: M21_SCHEMA_VERSION.to_owned(),
        environment,
        redactor_aho_corasick,
        vector_quantized_and_csr_hnsw,
        bm25_block_max_wand,
        cedar_equivalence_bitset,
        bloom_semi_join_and_soa,
        idempotency_shield_and_slot_pool,
        m21_gates: M21GateSummary {
            redactor_aho_corasick_pass,
            vector_quantized_and_csr_hnsw_pass,
            bm25_block_max_wand_pass,
            cedar_equivalence_bitset_pass,
            bloom_semi_join_and_soa_pass,
            idempotency_shield_and_slot_pool_pass,
            all_m21_gates_pass,
        },
    })
}

/// Renders a concise deterministic Markdown report for `bench/results/m21/README.md` (`ADR-021`).
#[must_use]
pub fn render_m21_readme(bundle: &M21ResultsBundle) -> String {
    let mut md = String::with_capacity(4096);
    let _ = writeln!(
        md,
        "# GAP-Bench M21 Adaptive Engine Release Suite (`GAP v2.0`)"
    );
    let _ = writeln!(md);
    let _ = writeln!(
        md,
        "Measured offline in `{}` mode (`{} {}`, SIMD `{}` / {} cores / {} B cache line, commit `{}`, seed `{}`).",
        bundle.environment.build_profile,
        bundle.environment.os,
        bundle.environment.arch,
        bundle.environment.simd_tier,
        bundle.environment.logical_cores,
        bundle.environment.cache_line_bytes,
        bundle.environment.git_commit,
        bundle.environment.seed,
    );
    let _ = writeln!(md);
    let _ = writeln!(md, "## M21 Binary Gate Summary (`OPT-016`, `ADR-021`)");
    let _ = writeln!(md);
    let _ = writeln!(md, "| Suite | Gate | Verdict |");
    let _ = writeln!(md, "|---|---|---|");
    let _ = writeln!(
        md,
        "| `redactor_aho_corasick` (`OPT-008`) | Speedup >= 5.0x & 100% parity | **{}** |",
        verdict(bundle.m21_gates.redactor_aho_corasick_pass)
    );
    let _ = writeln!(
        md,
        "| `vector_quantized_and_csr_hnsw` (`OPT-010`) | SQ8 <= 30% f32, Binary <= 5% f32, Recall@10 >= 0.95 | **{}** |",
        verdict(bundle.m21_gates.vector_quantized_and_csr_hnsw_pass)
    );
    let _ = writeln!(
        md,
        "| `bm25_block_max_wand` (`OPT-010`) | 100% exact top-k parity & speedup >= 1.0x | **{}** |",
        verdict(bundle.m21_gates.bm25_block_max_wand_pass)
    );
    let _ = writeln!(
        md,
        "| `cedar_equivalence_bitset` (`OPT-009`) | Speedup >= 20.0x & 100% bit-for-bit parity | **{}** |",
        verdict(bundle.m21_gates.cedar_equivalence_bitset_pass)
    );
    let _ = writeln!(
        md,
        "| `bloom_semi_join_and_soa` (`OPT-012`, `OPT-013`) | Bloom wire reduction >= 85% & 0% FN, SoA RAM reduction >= 40% | **{}** |",
        verdict(bundle.m21_gates.bloom_semi_join_and_soa_pass)
    );
    let _ = writeln!(
        md,
        "| `idempotency_shield_and_slot_pool` (`OPT-007`, `OPT-012`) | DB bypass >= 90% & 0% FN, SlotPoolRing pointer stability == 100% | **{}** |",
        verdict(bundle.m21_gates.idempotency_shield_and_slot_pool_pass)
    );

    let r = &bundle.redactor_aho_corasick;
    let _ = writeln!(md);
    let _ = writeln!(md, "## Suite 1 — `redactor_aho_corasick` (`OPT-008`)");
    let _ = writeln!(md);
    let _ = writeln!(
        md,
        "| Secrets | Payload | Baseline p50/p99 (us) | Automaton p50/p99 (us) | Automaton (MiB/s) | Speedup | Parity | Verdict |"
    );
    let _ = writeln!(md, "|---:|---:|---:|---:|---:|---:|---|---|");
    let _ = writeln!(
        md,
        "| {} | {} B | {:.1} / {:.1} | {:.1} / {:.1} | {:.1} | **{:.2}x** | {} | **{}** |",
        r.secret_count,
        r.payload_bytes,
        r.baseline_p50_us,
        r.baseline_p99_us,
        r.automaton_p50_us,
        r.automaton_p99_us,
        r.automaton_mib_per_sec,
        r.speedup_x,
        verdict(r.exact_parity),
        verdict(r.passed),
    );

    let v = &bundle.vector_quantized_and_csr_hnsw;
    let _ = writeln!(md);
    let _ = writeln!(
        md,
        "## Suite 2 — `vector_quantized_and_csr_hnsw` (`OPT-010`)"
    );
    let _ = writeln!(md);
    let _ = writeln!(
        md,
        "Dataset: {} x {}-dim vectors across {} clusters ({} queries, top-{}).",
        v.vector_count, v.dim, v.cluster_count, v.query_count, v.top_k
    );
    let _ = writeln!(md);
    let _ = writeln!(
        md,
        "| Index | Index Bytes | vs f32 | Build (ms) | p50 (us) | p99 (us) | QPS | Recall@10 | Verdict |"
    );
    let _ = writeln!(md, "|---|---:|---:|---:|---:|---:|---:|---:|---|");
    for row in &v.rows {
        let mem_cell = row
            .memory_bytes
            .map_or_else(|| "private".to_owned(), |b| b.to_string());
        let ratio_cell = row
            .memory_ratio_vs_f32
            .map_or_else(|| "n/a".to_owned(), |x| format!("{:.2}%", x * 100.0));
        let _ = writeln!(
            md,
            "| `{}` | {} | {} | {:.1} | {:.1} | {:.1} | {:.1} | {:.4} | **{}** |",
            row.index,
            mem_cell,
            ratio_cell,
            row.build_ms,
            row.p50_us,
            row.p99_us,
            row.qps,
            row.recall_at_10,
            verdict(row.passed),
        );
    }

    let b = &bundle.bm25_block_max_wand;
    let _ = writeln!(md);
    let _ = writeln!(md, "## Suite 3 — `bm25_block_max_wand` (`OPT-010`)");
    let _ = writeln!(md);
    let _ = writeln!(
        md,
        "| Docs | Blocks | Queries | Exhaustive p50/p99 (us) | BMW p50/p99 (us) | Speedup | Exact Parity | Verdict |"
    );
    let _ = writeln!(md, "|---:|---:|---:|---:|---:|---:|---|---|");
    let _ = writeln!(
        md,
        "| {} | {} | {} | {:.1} / {:.1} | {:.1} / {:.1} | **{:.2}x** | {} ({} mismatches) | **{}** |",
        b.doc_count,
        b.total_blocks,
        b.query_count,
        b.exhaustive_p50_us,
        b.exhaustive_p99_us,
        b.bmw_p50_us,
        b.bmw_p99_us,
        b.speedup_x,
        verdict(b.exact_parity),
        b.parity_mismatches,
        verdict(b.passed),
    );

    let c = &bundle.cedar_equivalence_bitset;
    let _ = writeln!(md);
    let _ = writeln!(md, "## Suite 4 — `cedar_equivalence_bitset` (`OPT-009`)");
    let _ = writeln!(md);
    let _ = writeln!(
        md,
        "| Policies | Resources | Eq Classes | Per-Resource (us/round) | Decisions-by-Class (us/round) | Speedup | Parity | Verdict |"
    );
    let _ = writeln!(md, "|---:|---:|---:|---:|---:|---:|---|---|");
    let _ = writeln!(
        md,
        "| {} | {} | {} | {:.1} | {:.1} | **{:.2}x** | {} ({} mismatches) | **{}** |",
        c.policy_count,
        c.resource_count,
        c.equivalence_classes,
        c.per_resource_round_us,
        c.batch_by_class_round_us,
        c.speedup_x,
        verdict(c.exact_parity),
        c.parity_mismatches,
        verdict(c.passed),
    );
    let _ = writeln!(md);
    let _ = writeln!(
        md,
        "_Note: On the minimal 3-policy fixture measured earlier at commit `b38feda`, `evaluate_decisions_by_class` measured `13.25x` (`2666.2 us` vs `35319.7 us` per round, `53.3 ns/res`, `0` mismatches); the 20-policy production-style bundle above reflects realistic multi-branch policy evaluation cost while keeping `evaluate_decisions_by_class` sub-100 ns/res._"
    );

    let s = &bundle.bloom_semi_join_and_soa;
    let _ = writeln!(md);
    let _ = writeln!(
        md,
        "## Suite 5 — `bloom_semi_join_and_soa` (`OPT-012`, `OPT-013`)"
    );
    let _ = writeln!(md);
    let _ = writeln!(
        md,
        "| Metric | Baseline | M21 Optimized | Reduction / Result | Verdict |"
    );
    let _ = writeln!(md, "|---|---:|---:|---:|---|");
    let _ = writeln!(
        md,
        "| Bloom semi-join wire ({} LHS keys, 5% sel.) | {} B JSON | {} B SBBF ({} B Fuse8) | **{:.2}%** reduction, {} FN, FPR {:.4} | **{}** |",
        s.lhs_key_count,
        s.raw_json_key_list_bytes,
        s.bloom_wire_bytes,
        s.fuse8_wire_bytes
            .map_or_else(|| "n/a".to_owned(), |n| n.to_string()),
        s.bloom_wire_reduction_pct,
        s.bloom_false_negatives,
        s.bloom_empirical_fpr,
        verdict(
            s.bloom_wire_reduction_pct >= GATE_BLOOM_MIN_WIRE_REDUCTION_PCT
                && s.bloom_false_negatives == 0
                && s.bloom_wire_roundtrip_ok
        ),
    );
    let _ = writeln!(
        md,
        "| `ColumnarSoaTable` RAM ({} rows) | {} B JSON | {} B SoA | **{:.2}%** reduction, lossless={} | **{}** |",
        s.soa_row_count,
        s.row_json_bytes,
        s.soa_memory_bytes,
        s.soa_ram_reduction_pct,
        s.soa_lossless_roundtrip,
        verdict(
            s.soa_ram_reduction_pct >= GATE_SOA_MIN_RAM_REDUCTION_PCT && s.soa_lossless_roundtrip
        ),
    );

    let p = &bundle.idempotency_shield_and_slot_pool;
    let _ = writeln!(md);
    let _ = writeln!(
        md,
        "## Suite 6 — `idempotency_shield_and_slot_pool` (`OPT-007`, `OPT-012`)"
    );
    let _ = writeln!(md);
    let _ = writeln!(md, "| Metric | Value | Verdict |");
    let _ = writeln!(md, "|---|---|---|");
    let _ = writeln!(
        md,
        "| Fresh lookup DB bypass ({} keys, {} active) | **{:.2}%** ({} bypassed / {} SQLite reads), {} FN, p50 {:.0} ns (vs {:.0} ns SQLite hit) | **{}** |",
        p.fresh_lookup_count,
        p.seeded_active_keys,
        p.shield_bypass_pct,
        p.shield_bypass_count,
        p.sqlite_reads_on_fresh,
        p.active_key_false_negatives,
        p.fresh_lookup_p50_ns,
        p.sqlite_hit_p50_ns,
        verdict(
            p.shield_bypass_pct >= GATE_IDEM_MIN_BYPASS_PCT && p.active_key_false_negatives == 0
        ),
    );
    let _ = writeln!(
        md,
        "| `SlotPoolRing` ({} slots, {} ops) | {:.1} M ops/s, p50 {:.0} ns / p99 {:.0} ns, pointer stability **{:.2}%** | **{}** |",
        p.slot_pool_capacity,
        p.slot_pool_ops,
        p.slot_pool_ops_per_sec / 1_000_000.0,
        p.slot_pool_p50_ns,
        p.slot_pool_p99_ns,
        p.slot_pool_pointer_stability_pct,
        verdict(
            (p.slot_pool_pointer_stability_pct - GATE_SLOT_POOL_STABILITY_PCT).abs() < f64::EPSILON
        ),
    );

    md
}

/// Writes `m21-results.json` and `README.md` into `out_dir` (`ADR-021`, `OPT-016`).
///
/// # Errors
///
/// Returns [`BenchError`] on directory creation, serialization, or write failure.
pub fn write_m21_bundle(out_dir: &Path, bundle: &M21ResultsBundle) -> Result<(), BenchError> {
    fs::create_dir_all(out_dir)?;
    let json_bytes = serde_json::to_vec_pretty(bundle)?;
    fs::write(out_dir.join("m21-results.json"), json_bytes)?;
    fs::write(out_dir.join("README.md"), render_m21_readme(bundle))?;
    Ok(())
}

/// Validates an existing M21 benchmark bundle (`m21-results.json` + `README.md`).
///
/// # Errors
///
/// Returns [`BenchError`] if files are missing, malformed, inconsistent, or fail any M21 gate.
pub fn verify_m21_bundle(dir: &Path) -> Result<M21ResultsBundle, BenchError> {
    let json_bytes = fs::read(dir.join("m21-results.json"))?;
    let md = fs::read_to_string(dir.join("README.md"))?;
    let bundle: M21ResultsBundle = serde_json::from_slice(&json_bytes)?;

    if bundle.schema_version != M21_SCHEMA_VERSION {
        return Err(bench_err(format!(
            "unexpected M21 schema_version `{}` (expected `{M21_SCHEMA_VERSION}`)",
            bundle.schema_version
        )));
    }
    if !bundle.redactor_aho_corasick.passed
        || !bundle.redactor_aho_corasick.exact_parity
        || bundle.redactor_aho_corasick.speedup_x < GATE_REDACTOR_MIN_SPEEDUP
    {
        return Err(bench_err(
            "M21 Suite 1 redactor_aho_corasick failed gate checks",
        ));
    }
    let vec_rows = &bundle.vector_quantized_and_csr_hnsw.rows;
    if !bundle.vector_quantized_and_csr_hnsw.passed || vec_rows.len() < 4 {
        return Err(bench_err(
            "M21 Suite 2 vector_quantized_and_csr_hnsw incomplete or failing",
        ));
    }
    for name in ["flat_f32", "sq8_int8", "binary_1bit", "hnsw_csr"] {
        let Some(row) = vec_rows.iter().find(|r| r.index == name) else {
            return Err(bench_err(format!(
                "M21 Suite 2 missing vector row `{name}`"
            )));
        };
        if !row.passed || row.recall_at_10 < GATE_VECTOR_MIN_RECALL_AT_10 {
            return Err(bench_err(format!(
                "M21 Suite 2 row `{name}` failed recall/gate check"
            )));
        }
        if name == "sq8_int8"
            && row
                .memory_ratio_vs_f32
                .is_none_or(|r| r > GATE_SQ8_MAX_MEM_RATIO)
        {
            return Err(bench_err("M21 Suite 2 sq8_int8 exceeded 30% f32 ratio"));
        }
        if name == "binary_1bit"
            && row
                .memory_ratio_vs_f32
                .is_none_or(|r| r > GATE_BINARY_MAX_MEM_RATIO)
        {
            return Err(bench_err("M21 Suite 2 binary_1bit exceeded 5% f32 ratio"));
        }
    }
    if !bundle.bm25_block_max_wand.passed
        || !bundle.bm25_block_max_wand.exact_parity
        || bundle.bm25_block_max_wand.parity_mismatches != 0
        || bundle.bm25_block_max_wand.speedup_x < GATE_BMW_MIN_SPEEDUP
    {
        return Err(bench_err(
            "M21 Suite 3 bm25_block_max_wand failed gate checks",
        ));
    }
    if !bundle.cedar_equivalence_bitset.passed
        || !bundle.cedar_equivalence_bitset.exact_parity
        || !bundle.cedar_equivalence_bitset.eq_class_fast_path_active
        || bundle.cedar_equivalence_bitset.speedup_x < GATE_CEDAR_MIN_SPEEDUP
    {
        return Err(bench_err(
            "M21 Suite 4 cedar_equivalence_bitset failed gate checks",
        ));
    }
    if !bundle.bloom_semi_join_and_soa.passed
        || bundle.bloom_semi_join_and_soa.bloom_false_negatives != 0
        || !bundle.bloom_semi_join_and_soa.bloom_wire_roundtrip_ok
        || bundle.bloom_semi_join_and_soa.bloom_wire_reduction_pct
            < GATE_BLOOM_MIN_WIRE_REDUCTION_PCT
        || !bundle.bloom_semi_join_and_soa.soa_lossless_roundtrip
        || bundle.bloom_semi_join_and_soa.soa_ram_reduction_pct < GATE_SOA_MIN_RAM_REDUCTION_PCT
    {
        return Err(bench_err(
            "M21 Suite 5 bloom_semi_join_and_soa failed gate checks",
        ));
    }
    if !bundle.idempotency_shield_and_slot_pool.passed
        || bundle.idempotency_shield_and_slot_pool.shield_bypass_pct < GATE_IDEM_MIN_BYPASS_PCT
        || bundle
            .idempotency_shield_and_slot_pool
            .active_key_false_negatives
            != 0
        || (bundle
            .idempotency_shield_and_slot_pool
            .slot_pool_pointer_stability_pct
            - GATE_SLOT_POOL_STABILITY_PCT)
            .abs()
            >= f64::EPSILON
    {
        return Err(bench_err(
            "M21 Suite 6 idempotency_shield_and_slot_pool failed gate checks",
        ));
    }
    let expected_all = bundle.m21_gates.redactor_aho_corasick_pass
        && bundle.m21_gates.vector_quantized_and_csr_hnsw_pass
        && bundle.m21_gates.bm25_block_max_wand_pass
        && bundle.m21_gates.cedar_equivalence_bitset_pass
        && bundle.m21_gates.bloom_semi_join_and_soa_pass
        && bundle.m21_gates.idempotency_shield_and_slot_pool_pass;
    if !bundle.m21_gates.all_m21_gates_pass || !expected_all {
        return Err(bench_err("M21 overall gate summary failed or inconsistent"));
    }
    for section in [
        "redactor_aho_corasick",
        "vector_quantized_and_csr_hnsw",
        "bm25_block_max_wand",
        "cedar_equivalence_bitset",
        "bloom_semi_join_and_soa",
        "idempotency_shield_and_slot_pool",
    ] {
        if !md.contains(section) {
            return Err(bench_err(format!("M21 README missing `{section}`")));
        }
    }
    Ok(bundle)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use std::path::Path;

    use super::{
        GATE_BLOOM_MIN_WIRE_REDUCTION_PCT, GATE_BMW_MIN_SPEEDUP, GATE_CEDAR_MIN_SPEEDUP,
        GATE_IDEM_MIN_BYPASS_PCT, GATE_REDACTOR_MIN_SPEEDUP, GATE_SLOT_POOL_STABILITY_PCT,
        GATE_SOA_MIN_RAM_REDUCTION_PCT, run_m21_suites, verify_m21_bundle, write_m21_bundle,
    };
    use tempfile::TempDir;

    // spec: OPT-016
    #[test]
    fn m21_suites_meet_all_v20_adaptive_gates_and_bundle_roundtrip_verifies() {
        let bundle = run_m21_suites().unwrap();
        assert!(
            bundle.redactor_aho_corasick.exact_parity,
            "redactor parity failed: {:?}",
            bundle.redactor_aho_corasick
        );
        assert!(
            bundle.redactor_aho_corasick.speedup_x >= GATE_REDACTOR_MIN_SPEEDUP,
            "redactor speedup {:.2}x < {:.2}x (base p50={:.1}us, ac p50={:.1}us)",
            bundle.redactor_aho_corasick.speedup_x,
            GATE_REDACTOR_MIN_SPEEDUP,
            bundle.redactor_aho_corasick.baseline_p50_us,
            bundle.redactor_aho_corasick.automaton_p50_us,
        );
        assert!(bundle.m21_gates.redactor_aho_corasick_pass);

        assert!(
            bundle.m21_gates.vector_quantized_and_csr_hnsw_pass,
            "vector suite failed: {:?}",
            bundle.vector_quantized_and_csr_hnsw.rows
        );
        assert!(bundle.bm25_block_max_wand.exact_parity);
        assert!(
            bundle.bm25_block_max_wand.speedup_x >= GATE_BMW_MIN_SPEEDUP,
            "bmw speedup {:.2}x < {:.2}x",
            bundle.bm25_block_max_wand.speedup_x,
            GATE_BMW_MIN_SPEEDUP,
        );
        assert!(bundle.m21_gates.bm25_block_max_wand_pass);

        assert!(bundle.cedar_equivalence_bitset.exact_parity);
        assert!(
            bundle.cedar_equivalence_bitset.speedup_x >= GATE_CEDAR_MIN_SPEEDUP,
            "cedar speedup {:.2}x < {:.2}x (per_res={:.1}us, batch={:.1}us, classes={}, policies={})",
            bundle.cedar_equivalence_bitset.speedup_x,
            GATE_CEDAR_MIN_SPEEDUP,
            bundle.cedar_equivalence_bitset.per_resource_round_us,
            bundle.cedar_equivalence_bitset.batch_by_class_round_us,
            bundle.cedar_equivalence_bitset.equivalence_classes,
            bundle.cedar_equivalence_bitset.policy_count,
        );
        assert!(bundle.m21_gates.cedar_equivalence_bitset_pass);

        assert_eq!(bundle.bloom_semi_join_and_soa.bloom_false_negatives, 0);
        assert!(
            bundle.bloom_semi_join_and_soa.bloom_wire_reduction_pct
                >= GATE_BLOOM_MIN_WIRE_REDUCTION_PCT
        );
        assert!(bundle.bloom_semi_join_and_soa.soa_lossless_roundtrip);
        assert!(
            bundle.bloom_semi_join_and_soa.soa_ram_reduction_pct >= GATE_SOA_MIN_RAM_REDUCTION_PCT
        );
        assert!(bundle.m21_gates.bloom_semi_join_and_soa_pass);

        assert_eq!(
            bundle
                .idempotency_shield_and_slot_pool
                .active_key_false_negatives,
            0
        );
        assert!(
            bundle.idempotency_shield_and_slot_pool.shield_bypass_pct >= GATE_IDEM_MIN_BYPASS_PCT
        );
        assert!(
            (bundle
                .idempotency_shield_and_slot_pool
                .slot_pool_pointer_stability_pct
                - GATE_SLOT_POOL_STABILITY_PCT)
                .abs()
                < f64::EPSILON
        );
        assert!(bundle.m21_gates.idempotency_shield_and_slot_pool_pass);
        assert!(bundle.m21_gates.all_m21_gates_pass);

        let tmp = TempDir::new().unwrap();
        write_m21_bundle(tmp.path(), &bundle).unwrap();
        let verified = verify_m21_bundle(tmp.path()).unwrap();
        assert_eq!(verified.schema_version, bundle.schema_version);
        assert_eq!(
            verified.vector_quantized_and_csr_hnsw.rows.len(),
            bundle.vector_quantized_and_csr_hnsw.rows.len()
        );

        let checked_in = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../bench/results/m21");
        if checked_in.join("m21-results.json").exists() {
            verify_m21_bundle(&checked_in).unwrap();
        }
    }
}
