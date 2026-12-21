//! M21 adaptive-engine foundation tests (`spec/20-adaptive-engine.md`, `ADR-057`..`ADR-059`,
//! `OPT-001`..`OPT-007`, `OPT-012`, `OPT-014`).

use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;
use std::thread;

use gap_core::config::{AdaptiveEngineConfig, ConfigError, GapConfig};
use gap_core::filters::{
    BinaryFuse8Filter, CountMinSketch, FilterError, HyperLogLog, MAX_FILTER_BYTES,
    RotatingNegativeShield, SplitBlockBloomFilter, hash_bytes_salted,
};
use gap_core::hw_profile::{
    AdaptiveSelector, HardwareProfile, JoinStrategy, S1AcceleratorKind, SimdTier, VectorQuantMode,
    VectorStrategy, WaitStrategyHint,
};
use gap_core::ring::{Resettable, SlotPoolRing};
use gap_core::{SlotLease, SlotPoolRing as RootSlotPoolRing};
use proptest::prelude::*;

// spec: OPT-001, OPT-002
#[test]
fn split_block_bloom_zero_fn_fpr_merge_and_bounded_codec() {
    let n = 10_000_usize;
    let mut lhs = SplitBlockBloomFilter::new(n, 0.01);
    let mut rhs = SplitBlockBloomFilter::new(n, 0.01);
    assert_eq!(lhs.block_count(), rhs.block_count());
    assert!(lhs.memory_bytes() >= n);
    assert_eq!(lhs.estimated_fpr(), 0.0);

    for i in 0..n {
        let key = format!("tenant-a:key:{i}");
        if i % 2 == 0 {
            lhs.insert_bytes(key.as_bytes());
        } else {
            rhs.insert_bytes(key.as_bytes());
        }
    }

    lhs.merge_or(&rhs).expect("matching filters merge");

    // 0% false negatives across all inserted keys.
    for i in 0..n {
        let key = format!("tenant-a:key:{i}");
        assert!(
            lhs.contains_bytes(key.as_bytes()),
            "false negative for {key}"
        );
    }

    // Empirical FPR remains well within 3x target (1%).
    let probe_count = 20_000_usize;
    let mut fps = 0_usize;
    for i in 0..probe_count {
        let key = format!("tenant-b:absent:{i}");
        if lhs.contains_bytes(key.as_bytes()) {
            fps += 1;
        }
    }
    let observed_fpr = (fps as f64) / (probe_count as f64);
    assert!(
        observed_fpr < 0.03,
        "unexpectedly high SBBF FPR: {observed_fpr:.5}"
    );
    assert!(lhs.estimated_fpr() > 0.0 && lhs.estimated_fpr() < 0.1);

    // Mismatched shape or seed rejected cleanly.
    let small = SplitBlockBloomFilter::new(16, 0.01);
    assert!(matches!(
        lhs.merge_or(&small),
        Err(FilterError::BlockCountMismatch { .. })
    ));
    let other_seed = SplitBlockBloomFilter::new_with_seed(n, 0.01, 0x1234_5678_9abc_def0);
    assert!(matches!(
        lhs.merge_or(&other_seed),
        Err(FilterError::SeedMismatch)
    ));

    // Bounded serialization round-trip preserves membership and FPR.
    let encoded = lhs.to_bytes().expect("serialize within 4 MiB");
    let decoded = SplitBlockBloomFilter::from_bytes(&encoded).expect("deserialize valid frame");
    assert_eq!(decoded, lhs);
    assert!((decoded.estimated_fpr() - lhs.estimated_fpr()).abs() < f64::EPSILON);

    // Reject oversized, truncated, bad-magic, bad-version, and mismatched-length frames.
    let oversized = vec![0_u8; MAX_FILTER_BYTES + 1];
    assert!(matches!(
        SplitBlockBloomFilter::from_bytes(&oversized),
        Err(FilterError::Oversized { .. })
    ));
    assert!(matches!(
        SplitBlockBloomFilter::from_bytes(&[0_u8; 8]),
        Err(FilterError::Malformed(_))
    ));
    let mut bad_magic = encoded.clone();
    bad_magic[0] ^= 0xFF;
    assert!(matches!(
        SplitBlockBloomFilter::from_bytes(&bad_magic),
        Err(FilterError::Malformed(_))
    ));
    let mut bad_ver = encoded.clone();
    bad_ver[4] = 99;
    assert!(matches!(
        SplitBlockBloomFilter::from_bytes(&bad_ver),
        Err(FilterError::Malformed(_))
    ));
    let mut truncated = encoded;
    truncated.pop();
    assert!(matches!(
        SplitBlockBloomFilter::from_bytes(&truncated),
        Err(FilterError::Malformed(_))
    ));
}

// spec: OPT-001, OPT-003
#[test]
fn binary_fuse8_zero_fn_on_unique_empty_singleton_duplicate_and_adversarial_keys() {
    // Empty keyset.
    let empty = BinaryFuse8Filter::from_hashes(&[]);
    assert!(!empty.contains_hash(42));
    assert_eq!(empty.memory_bytes(), 0);
    assert_eq!(empty.bits_per_key(), 0.0);
    assert!(empty.is_fuse_backed());

    // Singleton keyset.
    let single = BinaryFuse8Filter::from_hashes(&[0xdead_beef_cafe_babe]);
    assert!(single.contains_hash(0xdead_beef_cafe_babe));

    // All duplicates (must deduplicate before peeling and keep 0% FN).
    let dupes = vec![777_u64; 5_000];
    let dup_filter = BinaryFuse8Filter::from_hashes(&dupes);
    assert!(dup_filter.contains_hash(777));

    // Mixed duplicates + sequential/adversarial bit patterns.
    let mut adv = Vec::with_capacity(8_000);
    for i in 0_u64..4_000 {
        adv.push(i);
        adv.push(i);
        if i % 3 == 0 {
            adv.push(i.wrapping_mul(0x9e37_79b9_7f4a_7c15));
        }
    }
    let adv_filter = BinaryFuse8Filter::from_hashes(&adv);
    for &h in &adv {
        assert!(adv_filter.contains_hash(h), "false negative for {h:#x}");
    }

    // 10_000 unique keys: fuse-backed, compact, 0% FN, low FPR.
    let keys: Vec<String> = (0..10_000).map(|i| format!("sym:{i}")).collect();
    let slices: Vec<&[u8]> = keys.iter().map(|s| s.as_bytes()).collect();
    let fuse = BinaryFuse8Filter::from_bytes_slice(&slices);
    assert!(
        fuse.is_fuse_backed(),
        "expected fuse-backed filter for 10_000 unique keys"
    );
    assert!(
        fuse.bits_per_key() < 16.0,
        "bits_per_key too high: {}",
        fuse.bits_per_key()
    );
    for s in &slices {
        assert!(fuse.contains_bytes(s), "false negative on fuse filter");
    }
    let mut fps = 0_usize;
    let probes = 20_000_usize;
    for i in 0..probes {
        let probe = format!("absent:{i}");
        if fuse.contains_bytes(probe.as_bytes()) {
            fps += 1;
        }
    }
    let fpr = (fps as f64) / (probes as f64);
    assert!(fpr < 0.02, "unexpectedly high BinaryFuse8 FPR: {fpr:.5}");
}

proptest! {
    // spec: OPT-001, OPT-002, OPT-003
    #[test]
    fn prop_filters_never_produce_false_negatives(keys in proptest::collection::vec(any::<u64>(), 0..512)) {
        let mut bloom = SplitBlockBloomFilter::new(keys.len().max(1), 0.01);
        for &k in &keys {
            bloom.insert_hash(k);
        }
        let fuse = BinaryFuse8Filter::from_hashes(&keys);
        for &k in &keys {
            prop_assert!(bloom.contains_hash(k));
            prop_assert!(fuse.contains_hash(k));
        }
    }
}

// spec: OPT-004
#[test]
fn count_min_sketch_never_underestimates_and_supports_reset_and_saturation() {
    let seed = [0x5a_u8; 32];
    let mut cms = CountMinSketch::with_seed(512, seed);
    assert_eq!(cms.memory_bytes(), 4 * 512 * std::mem::size_of::<u32>());

    let mut truth = BTreeMap::<String, u32>::new();
    for i in 1..=200_u32 {
        let key = format!("hotkey-{i}");
        let count = if i <= 5 { 500 - i * 40 } else { (i % 7) + 1 };
        truth.insert(key.clone(), count);
        for _ in 0..count {
            cms.increment_bytes(key.as_bytes());
        }
    }
    for (key, exact) in &truth {
        let est = cms.estimate_bytes(key.as_bytes());
        assert!(
            est >= *exact,
            "CMS underestimated {key}: est={est} < true={exact}"
        );
    }

    // Saturation avoids wraparound.
    cms.increment_by(b"saturate", u32::MAX);
    cms.increment_bytes(b"saturate");
    assert_eq!(cms.estimate_bytes(b"saturate"), u32::MAX);

    // Reset clears estimates.
    cms.reset();
    for key in truth.keys() {
        assert_eq!(cms.estimate_bytes(key.as_bytes()), 0);
    }

    // CSPRNG-salted instances satisfy upper-bound guarantee too.
    let mut salted = CountMinSketch::new(256);
    for _ in 0..17 {
        salted.increment_bytes(b"tenant-x:op");
    }
    assert!(salted.estimate_bytes(b"tenant-x:op") >= 17);
}

// spec: OPT-005
#[test]
fn hyperloglog_cardinality_linear_counting_merge_and_reset() {
    let mut hll = HyperLogLog::new();
    assert_eq!(hll.memory_bytes(), 1024);
    assert_eq!(hll.estimate_cardinality(), 0);

    // Low cardinality (linear counting regime).
    for i in 0..50_u64 {
        hll.insert_bytes(format!("low:{i}").as_bytes());
        hll.insert_bytes(format!("low:{i}").as_bytes());
    }
    let est_low = hll.estimate_cardinality() as f64;
    let err_low = (est_low - 50.0).abs() / 50.0;
    assert!(err_low < 0.20, "HLL low err={err_low:.3}, est={est_low}");

    // Medium/high cardinality + disjoint merge.
    let mut a = HyperLogLog::new();
    let mut b = HyperLogLog::new();
    for i in 0..5_000_u64 {
        a.insert_hash(hash_bytes_salted(format!("id:{i}").as_bytes(), 1));
    }
    for i in 5_000..15_000_u64 {
        b.insert_hash(hash_bytes_salted(format!("id:{i}").as_bytes(), 1));
    }
    a.merge_from(&b);
    let est_total = a.estimate_cardinality() as f64;
    let err_total = (est_total - 15_000.0).abs() / 15_000.0;
    assert!(
        err_total < 0.15,
        "HLL merged err={err_total:.3}, est={est_total}"
    );

    a.reset();
    assert_eq!(a.estimate_cardinality(), 0);
}

// spec: OPT-001, OPT-012
#[test]
fn rotating_negative_shield_zero_fn_across_rotation_and_threads() {
    let shield = Arc::new(RotatingNegativeShield::new(2_048, 0.01));
    for i in 0..500 {
        shield.insert_bytes(format!("w0:{i}").as_bytes());
    }
    assert_eq!(shield.insert_count(), 500);

    // Absent probe increments bypass counter.
    let mut bypassed = 0_u64;
    for i in 0..200 {
        if !shield.might_contain_bytes(format!("never:{i}").as_bytes()) {
            bypassed += 1;
        }
    }
    assert!(
        bypassed > 180,
        "expected most absent keys bypassed: {bypassed}"
    );
    assert_eq!(shield.hit_bypass_count(), bypassed);
    assert_eq!(shield.maybe_hit_count(), 200 - bypassed);

    // After one rotation, window 0 keys stay retained in `previous` (0% FN).
    shield.rotate_window();
    for i in 0..500 {
        assert!(
            shield.might_contain_bytes(format!("w0:{i}").as_bytes()),
            "false negative after single rotation for w0:{i}"
        );
    }

    // Insert window 1 keys concurrently while readers probe window 0 & 1 keys.
    let mut handles = Vec::new();
    for t in 0..4_usize {
        let s = Arc::clone(&shield);
        handles.push(thread::spawn(move || {
            for i in 0..100 {
                let k = format!("w1:{t}:{i}");
                s.insert_bytes(k.as_bytes());
                assert!(s.might_contain_bytes(k.as_bytes()));
            }
            for i in 0..100 {
                assert!(s.might_contain_bytes(format!("w0:{i}").as_bytes()));
            }
        }));
    }
    for h in handles {
        h.join().expect("shield thread finished");
    }

    let stats = shield.stats();
    assert_eq!(stats.insert_count, 900);
    assert_eq!(stats.rotation_count, 1);
    assert!(stats.memory_bytes > 0);
}

// spec: OPT-006, OPT-014
#[test]
fn hardware_profile_and_adaptive_selector_cover_all_branches() {
    let detected = HardwareProfile::detect();
    assert!(detected.logical_cores >= 1);
    assert!(detected.recommended_hot_shards >= 1);
    assert!(detected.recommended_bg_threads >= 1);
    let expected_line = if cfg!(all(target_arch = "aarch64", target_os = "macos")) {
        128
    } else {
        64
    };
    assert_eq!(detected.cache_line_bytes, expected_line);

    let scalar = HardwareProfile {
        simd_tier: SimdTier::Scalar,
        logical_cores: 1,
        cache_line_bytes: 64,
        recommended_hot_shards: 1,
        recommended_bg_threads: 1,
        is_aarch64_macos: false,
    };
    let neon = HardwareProfile {
        simd_tier: SimdTier::NeonDotProd,
        logical_cores: 8,
        cache_line_bytes: 128,
        recommended_hot_shards: 6,
        recommended_bg_threads: 2,
        is_aarch64_macos: true,
    };
    let avx = HardwareProfile {
        simd_tier: SimdTier::Avx512Vnni,
        logical_cores: 16,
        cache_line_bytes: 64,
        recommended_hot_shards: 12,
        recommended_bg_threads: 4,
        is_aarch64_macos: false,
    };

    // Vector strategies (explicit overrides + Auto branches).
    assert_eq!(
        AdaptiveSelector::select_vector_strategy(10_000, 512, VectorQuantMode::Float32, &avx),
        VectorStrategy::ExactFloat32
    );
    assert_eq!(
        AdaptiveSelector::select_vector_strategy(10, 8, VectorQuantMode::Sq8, &scalar),
        VectorStrategy::Sq8Simd
    );
    assert_eq!(
        AdaptiveSelector::select_vector_strategy(10, 8, VectorQuantMode::Binary1Bit, &scalar),
        VectorStrategy::BinaryHamming
    );
    assert_eq!(
        AdaptiveSelector::select_vector_strategy(256, 128, VectorQuantMode::Auto, &avx),
        VectorStrategy::ExactFloat32
    );
    assert_eq!(
        AdaptiveSelector::select_vector_strategy(60_000, 384, VectorQuantMode::Auto, &avx),
        VectorStrategy::BinaryHamming
    );
    assert_eq!(
        AdaptiveSelector::select_vector_strategy(1_024, 128, VectorQuantMode::Auto, &neon),
        VectorStrategy::Sq8Simd
    );
    assert_eq!(
        AdaptiveSelector::select_vector_strategy(1_024, 128, VectorQuantMode::Auto, &scalar),
        VectorStrategy::ExactFloat32
    );

    // Join strategies.
    assert_eq!(
        AdaptiveSelector::select_join_strategy(8, Some(0.05), 10_000, true),
        JoinStrategy::DirectLookup
    );
    assert_eq!(
        AdaptiveSelector::select_join_strategy(200, Some(0.05), 10_000, true),
        JoinStrategy::BloomSemiJoinPushdown
    );
    assert_eq!(
        AdaptiveSelector::select_join_strategy(200, None, 10_000, true),
        JoinStrategy::BloomSemiJoinPushdown
    );
    assert_eq!(
        AdaptiveSelector::select_join_strategy(200, Some(0.50), 10_000, true),
        JoinStrategy::HashJoinFallback
    );
    assert_eq!(
        AdaptiveSelector::select_join_strategy(200, Some(f64::NAN), 10_000, true),
        JoinStrategy::HashJoinFallback
    );
    assert_eq!(
        AdaptiveSelector::select_join_strategy(200, Some(0.05), 10_000, false),
        JoinStrategy::HashJoinFallback
    );
    assert_eq!(
        AdaptiveSelector::select_join_strategy(20_000, Some(0.05), 10_000, true),
        JoinStrategy::HashJoinFallback
    );

    // Wait strategies.
    assert_eq!(
        AdaptiveSelector::select_wait_strategy(95, &scalar),
        WaitStrategyHint::Blocking
    );
    assert_eq!(
        AdaptiveSelector::select_wait_strategy(95, &neon),
        WaitStrategyHint::BusySpin
    );
    assert_eq!(
        AdaptiveSelector::select_wait_strategy(70, &neon),
        WaitStrategyHint::Yield
    );
    assert_eq!(
        AdaptiveSelector::select_wait_strategy(5, &neon),
        WaitStrategyHint::Blocking
    );
    assert_eq!(
        AdaptiveSelector::select_wait_strategy(35, &neon),
        WaitStrategyHint::Adaptive
    );

    // S1 accelerator kinds.
    assert_eq!(
        AdaptiveSelector::select_s1_accelerator(0, 64, &avx),
        S1AcceleratorKind::ScalarCpu
    );
    assert_eq!(
        AdaptiveSelector::select_s1_accelerator(16, 128, &scalar),
        S1AcceleratorKind::ScalarCpu
    );
    assert_eq!(
        AdaptiveSelector::select_s1_accelerator(16, 128, &avx),
        S1AcceleratorKind::BatchVectorized
    );
    assert_eq!(
        AdaptiveSelector::select_s1_accelerator(2, 64, &neon),
        S1AcceleratorKind::SimdCpu
    );
}

#[derive(Debug)]
struct ScratchBuf {
    data: Vec<u8>,
    reset_calls: u64,
}

impl Resettable for ScratchBuf {
    fn reset(&mut self) {
        self.data.clear();
        self.reset_calls += 1;
    }
}

// spec: OPT-007
#[test]
fn slot_pool_ring_reuses_fixed_allocations_without_realloc() {
    assert!(SlotPoolRing::<Vec<u8>>::with_capacity(0, Vec::new).is_err());
    assert!(SlotPoolRing::<Vec<u8>>::with_capacity(3, Vec::new).is_err());

    let pool: Arc<RootSlotPoolRing<ScratchBuf>> = Arc::new(
        SlotPoolRing::with_capacity(4, || ScratchBuf {
            data: Vec::with_capacity(64),
            reset_calls: 0,
        })
        .expect("power-of-two capacity"),
    );
    assert_eq!(pool.capacity(), 4);
    assert_eq!(pool.available(), 4);

    // Capture the exact backing addresses of all 4 pre-allocated slots.
    let mut initial_ptrs = HashSet::new();
    let mut held = Vec::new();
    for _ in 0..4 {
        let slot = pool.try_acquire().expect("slot available");
        initial_ptrs.insert(Arc::as_ptr(&slot) as usize);
        held.push(slot);
    }
    assert!(pool.try_acquire().is_none());
    assert_eq!(initial_ptrs.len(), 4);

    // Shared clone release must be rejected safely.
    let dup = Arc::clone(&held[0]);
    let returned = held.remove(0);
    let err_slot = pool.release(returned).expect_err("shared clone rejected");
    drop(dup);
    pool.release(err_slot).expect("unique slot accepted");
    for s in held {
        pool.release(s).expect("release initial slot");
    }

    // 10_000 acquire/reset/release cycles stay on the exact 4 initial heap addresses.
    for _ in 0..10_000 {
        let mut lease: SlotLease<'_, ScratchBuf> = pool.try_acquire_lease().expect("lease");
        let ptr = lease.as_ptr().expect("ptr") as usize;
        assert!(initial_ptrs.contains(&ptr), "unexpected allocation address");
        let buf = lease.get_mut().expect("unique mut access");
        assert!(buf.data.is_empty(), "slot must be reset on release");
        buf.data.extend_from_slice(b"hello");
        assert!(buf.reset_calls >= 1);
    }

    // Concurrent acquire/release preserves exact pool count and addresses.
    let mut workers = Vec::new();
    for _ in 0..4 {
        let p = Arc::clone(&pool);
        let expected_ptrs = initial_ptrs.clone();
        workers.push(thread::spawn(move || {
            for _ in 0..1_000 {
                if let Some(mut lease) = p.try_acquire_lease() {
                    let ptr = lease.as_ptr().expect("ptr") as usize;
                    assert!(expected_ptrs.contains(&ptr));
                    if let Some(buf) = lease.get_mut() {
                        buf.data.push(1);
                    }
                }
            }
        }));
    }
    for w in workers {
        w.join().expect("pool worker");
    }
    assert_eq!(pool.available(), 4);
}

// spec: OPT-007
#[test]
fn adaptive_engine_config_defaults_serde_and_validation() {
    let default_cfg = AdaptiveEngineConfig::default();
    assert!(default_cfg.bloom_semi_join);
    assert!(default_cfg.idempotency_shield);
    assert_eq!(default_cfg.quantized_vector_mode, VectorQuantMode::Auto);
    assert!(default_cfg.redactor_automaton);
    assert!(default_cfg.cedar_bitset_eval);
    assert!(default_cfg.slot_pool_ring);
    assert!((default_cfg.semi_join_selectivity_threshold - 0.20).abs() < f64::EPSILON);
    assert!((default_cfg.bloom_fpr - 0.01).abs() < f64::EPSILON);
    assert_eq!(default_cfg.max_bloom_bytes, 262_144);
    assert!(default_cfg.validate().is_ok());

    let parsed = GapConfig::from_toml_str(
        r#"
[engine]
bloom_semi_join = false
quantized_vector_mode = "sq8"
semi_join_selectivity_threshold = 0.35
bloom_fpr = 0.005
max_bloom_bytes = 131072
"#,
    )
    .expect("valid [engine] config");
    assert!(!parsed.engine.bloom_semi_join);
    assert_eq!(parsed.engine.quantized_vector_mode, VectorQuantMode::Sq8);
    assert!((parsed.engine.semi_join_selectivity_threshold - 0.35).abs() < f64::EPSILON);
    assert!((parsed.engine.bloom_fpr - 0.005).abs() < f64::EPSILON);
    assert_eq!(parsed.engine.max_bloom_bytes, 131_072);

    // Unknown key rejected.
    assert!(GapConfig::from_toml_str("[engine]\nunknown_flag = true\n").is_err());

    // Env overrides coerce bool, int, and float leaves cleanly.
    let from_env = GapConfig::from_toml_and_env(
        "",
        [
            ("GAP_ENGINE__BLOOM_SEMI_JOIN".to_owned(), "false".to_owned()),
            ("GAP_ENGINE__MAX_BLOOM_BYTES".to_owned(), "65536".to_owned()),
            ("GAP_ENGINE__BLOOM_FPR".to_owned(), "0.02".to_owned()),
            (
                "GAP_ENGINE__SEMI_JOIN_SELECTIVITY_THRESHOLD".to_owned(),
                "0.15".to_owned(),
            ),
        ],
    )
    .expect("env overrides");
    assert!(!from_env.engine.bloom_semi_join);
    assert_eq!(from_env.engine.max_bloom_bytes, 65_536);
    assert!((from_env.engine.bloom_fpr - 0.02).abs() < f64::EPSILON);
    assert!((from_env.engine.semi_join_selectivity_threshold - 0.15).abs() < f64::EPSILON);

    // Out-of-range validations fail closed.
    for bad_sel in [-0.1, 1.1, f64::NAN, f64::INFINITY] {
        let mut cfg = GapConfig::default();
        cfg.engine.semi_join_selectivity_threshold = bad_sel;
        assert!(matches!(
            cfg.validate(),
            Err(ConfigError::Validation {
                field: "engine.semi_join_selectivity_threshold",
                ..
            })
        ));
    }
    for bad_fpr in [0.0, -0.01, 0.51, f64::NAN, f64::INFINITY] {
        let mut cfg = GapConfig::default();
        cfg.engine.bloom_fpr = bad_fpr;
        assert!(matches!(
            cfg.validate(),
            Err(ConfigError::Validation {
                field: "engine.bloom_fpr",
                ..
            })
        ));
    }
    for bad_bytes in [0, 512, MAX_FILTER_BYTES + 1] {
        let mut cfg = GapConfig::default();
        cfg.engine.max_bloom_bytes = bad_bytes;
        assert!(matches!(
            cfg.validate(),
            Err(ConfigError::Validation {
                field: "engine.max_bloom_bytes",
                ..
            })
        ));
    }
}
