//! End-to-end integration tests for Milestone M21 (GAP v2.0 Adaptive Engine, Probabilistic
//! Filters & Hardware-Symbiotic Runtime) (`spec/20-adaptive-engine.md`, `OPT-001`..`OPT-016`).

use std::collections::BTreeMap;
use std::sync::Arc;

use gap_core::clock::{Clock, ManualClock, Timestamp};
use gap_core::config::{AdaptiveEngineConfig, GapConfig};
use gap_core::context::{AttrValue, Principal, PrincipalKind};
use gap_core::filters::{
    BinaryFuse8Filter, CountMinSketch, HyperLogLog, RotatingNegativeShield, SplitBlockBloomFilter,
};
use gap_core::hw_profile::{
    AdaptiveSelector, HardwareProfile, JoinStrategy, S1AcceleratorKind, SimdTier, VectorQuantMode,
    VectorStrategy, WaitStrategyHint,
};
use gap_core::ids::{BranchId, BranchUid, GroupId, OperationId, TenantId, TenantScope};
use gap_core::ring::pool::SlotPoolRing;
use gap_core::snapshot::{
    BranchDescriptor, BranchLimits, BranchStatus, Capabilities, CostHint, Endpoint, Example,
    OpKind, OperationDescriptor, Protocol, SideEffect, SideEffectLevel, Snapshot, TrustTier,
};
use gap_core::traits::ElementKind;
use gap_exec::columnar::ColumnarSoaTable;
use gap_exec::join::{BloomSemiJoinFilter, CanonicalJoinKey, select_join_strategy_for_config};
use gap_index::{
    BinaryVectorIndex, Bm25Config, Bm25Index, Bm25InputRow, ElementDoc, HnswConfig, HnswIndex,
    HybridElementIndex, HybridIndexConfig, Sq8VectorIndex, VisibilityBitset,
};
use gap_ql::visibility::Visibility;
use gap_sec::authz::{
    AuthzAction, AuthzContext, CompiledPolicySet, DEFAULT_CEDAR_POLICIES, DEFAULT_CEDAR_SCHEMA,
    DecisionKind, ResourceAttributes,
};
use gap_sec::vault::{Redactor, SecretString};
use gap_server::{BranchBuildError, BranchFactory, BranchRuntime, ServerFile, assemble};
use gap_snapshot::{BoundedElementIndex, ElementIndexBuildConfig, SnapshotSymbolTable};
use gap_store::idempotency::{IdempotencyOutcome, IdempotencyStore, SqliteIdempotencyStore};
use gap_transport::{AppState, TransportConfig, TransportMetrics};
use serde_json::{Value, json};
use tempfile::TempDir;

struct EmptyBranchFactory;

impl BranchFactory for EmptyBranchFactory {
    fn build_branch<'a>(
        &'a self,
        _server_file: &'a ServerFile,
        _branch_index: usize,
        _branch: &'a gap_core::config::BranchSpec,
        _uid: BranchUid,
    ) -> gap_core::traits::BoxFuture<'a, Result<BranchRuntime, BranchBuildError>> {
        Box::pin(async {
            Err(BranchBuildError::ConnectorInit {
                branch_id: BranchId::new("unused").expect("valid branch id"),
                reason: "unexpected branch in empty assembly test".to_owned(),
            })
        })
    }
}

fn make_branch(
    slug: &str,
    status: BranchStatus,
    trust: TrustTier,
    synopsis: &str,
    ops: Vec<(&str, OpKind, Vec<&str>)>,
) -> Arc<BranchDescriptor> {
    let branch_id = BranchId::new(slug).expect("branch id");
    let uid = gap_server::derive_branch_uid(&branch_id);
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
            uri: format!("http://127.0.0.1:9400/{slug}"),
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

fn deterministic_vec(seed: u64, dim: usize) -> Vec<f32> {
    let mut state = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
    (0..dim)
        .map(|_| {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            let unit = ((state >> 40) as f32) / ((1_u32 << 24) as f32);
            unit * 2.0 - 1.0
        })
        .collect()
}

// spec: OPT-001, OPT-002, OPT-003, OPT-004, OPT-005
#[test]
fn probabilistic_filters_satisfy_zero_trust_negative_only_discipline() {
    let mut bloom = SplitBlockBloomFilter::new(128, 0.01);
    let mut fuse_keys: Vec<Vec<u8>> = Vec::new();
    let mut hll = HyperLogLog::default();
    let mut cms = CountMinSketch::with_seed(64, [0x42_u8; 32]);

    for i in 0_u32..128 {
        let key = format!("tenant-a:op:{i}").into_bytes();
        bloom.insert_bytes(&key);
        hll.insert_bytes(&key);
        cms.increment_bytes(&key);
        fuse_keys.push(key);
    }
    let fuse_refs: Vec<&[u8]> = fuse_keys.iter().map(Vec::as_slice).collect();
    let fuse = BinaryFuse8Filter::from_bytes_slice(&fuse_refs);

    let encoded = bloom.to_bytes().expect("bounded bloom serialization");
    let decoded = SplitBlockBloomFilter::from_bytes(&encoded).expect("valid bloom roundtrip");
    for key in &fuse_keys {
        assert!(
            decoded.contains_bytes(key),
            "SplitBlockBloom false negative"
        );
        assert!(fuse.contains_bytes(key), "BinaryFuse8 false negative");
        assert!(cms.estimate_bytes(key) >= 1, "CMS underestimated count");
    }
    let est = hll.estimate_cardinality();
    assert!(
        (90..=170).contains(&est),
        "unexpected HLL estimate for 128 distinct keys: {est}"
    );

    let shield = RotatingNegativeShield::new(64, 0.01);
    shield.insert_bytes(b"tenant-a:key:1");
    assert!(shield.might_contain_bytes(b"tenant-a:key:1"));
    shield.rotate_window();
    assert!(
        shield.might_contain_bytes(b"tenant-a:key:1"),
        "previous window must preserve 0% FN after single rotation"
    );
}

// spec: OPT-006, OPT-007, OPT-014, OPT-015, OPT-016
#[tokio::test]
async fn hardware_profile_and_engine_config_wire_into_app_state_and_assemble() {
    let raw_toml = r#"
profile = "dev"

[engine]
bloom_semi_join = true
idempotency_shield = false
quantized_vector_mode = "binary_1bit"
redactor_automaton = true
cedar_bitset_eval = false
slot_pool_ring = true
semi_join_selectivity_threshold = 0.35
bloom_fpr = 0.005
max_bloom_bytes = 65536
"#;
    let parsed = GapConfig::from_toml_str(raw_toml).expect("valid [engine] TOML");
    assert_eq!(
        parsed.engine.quantized_vector_mode,
        VectorQuantMode::Binary1Bit
    );
    assert!(!parsed.engine.idempotency_shield);
    assert!(!parsed.engine.cedar_bitset_eval);
    assert!((parsed.engine.semi_join_selectivity_threshold - 0.35).abs() < 1e-12);
    assert_eq!(parsed.engine.max_bloom_bytes, 65_536);

    let roundtrip: GapConfig =
        toml::from_str(&toml::to_string(&parsed).expect("serialize GapConfig"))
            .expect("roundtrip GapConfig");
    assert_eq!(roundtrip.engine, parsed.engine);

    // Invalid [engine] bounds must be rejected.
    let bad_toml = r#"
profile = "dev"
[engine]
bloom_fpr = 0.9
"#;
    assert!(GapConfig::from_toml_str(bad_toml).is_err());

    // Assembled gateway attaches HardwareProfile::detect() and cfg.engine onto AppState.
    let dir = TempDir::new().expect("tempdir");
    let sf = ServerFile::from_config_in_dir(parsed.clone(), dir.path().to_path_buf())
        .expect("server file");
    let assembled = assemble(&sf, &EmptyBranchFactory)
        .await
        .expect("assemble empty dev gateway");
    let expected_hw = HardwareProfile::detect();
    assert_eq!(*assembled.app_state.hardware_profile, expected_hw);
    assert_eq!(assembled.app_state.engine_config, parsed.engine);

    // Builder overrides remain intact and source-compatible for direct AppState callers.
    let custom_hw = Arc::new(HardwareProfile {
        simd_tier: SimdTier::Avx2,
        logical_cores: 8,
        cache_line_bytes: 64,
        recommended_hot_shards: 6,
        recommended_bg_threads: 2,
        is_aarch64_macos: false,
    });
    assert_eq!(
        AdaptiveSelector::select_wait_strategy(95, &custom_hw),
        WaitStrategyHint::BusySpin
    );
    assert_eq!(
        AdaptiveSelector::select_s1_accelerator(16, 128, &custom_hw),
        S1AcceleratorKind::BatchVectorized
    );
    assert_eq!(
        AdaptiveSelector::select_vector_strategy(100_000, 384, VectorQuantMode::Auto, &custom_hw),
        VectorStrategy::BinaryHamming
    );

    let custom_cfg = AdaptiveEngineConfig {
        bloom_semi_join: false,
        ..AdaptiveEngineConfig::default()
    };
    let direct = AppState::new(
        Arc::clone(&assembled.snapshot_handle),
        assembled.app_state.current_registry(),
        Arc::clone(&assembled.app_state.plan_cache),
        TransportConfig::default(),
        Arc::new(TransportMetrics::new()),
    )
    .with_hardware_profile(Arc::clone(&custom_hw))
    .with_engine_config(custom_cfg.clone());
    assert_eq!(*direct.hardware_profile, *custom_hw);
    assert_eq!(direct.engine_config, custom_cfg);
}

// spec: OPT-008
#[test]
fn redactor_aho_corasick_matches_scalar_baseline_lock_free() {
    let redactor = Redactor::new();
    let secrets = [
        "alpha-secret-token-001",
        "alpha-secret-token-001-extended",
        "beta+slash/secret=99",
        "sk-1234567890abcdef1234567890abcdef",
    ];
    for s in secrets {
        redactor.register_secret(&SecretString::from_slice(s));
    }
    let payload = concat!(
        "prefix alpha-secret-token-001-extended middle alpha-secret-token-001 ",
        "encoded beta%2Bslash%2Fsecret%3D99 json sk-1234567890abcdef1234567890abcdef clean-tail"
    );
    let ac_out = redactor.redact_text(payload);
    let scalar_out = redactor.redact_text_scalar_baseline(payload);
    assert_eq!(ac_out, scalar_out);
    assert_eq!(
        redactor.redact_with_automaton_enabled(payload, true),
        ac_out
    );
    assert_eq!(
        redactor.redact_with_automaton_enabled(payload, false),
        scalar_out
    );
    for s in secrets {
        assert!(!ac_out.contains(s), "secret leaked in redacted output");
    }
    assert_eq!(
        redactor.redact_text(&ac_out),
        ac_out,
        "redaction must be idempotent"
    );
}

// spec: OPT-009
#[test]
fn cedar_equivalence_class_batch_matches_exact_and_falls_back_on_resource_id() {
    let tenant = TenantId::new("acme").expect("valid tenant");
    let ctx = AuthzContext::minimal(tenant.clone());
    let mut reader = Principal::new("agent-1", PrincipalKind::Agent, tenant.clone());
    reader.attrs.insert(
        "groups".to_owned(),
        AttrValue::List(vec!["agents-readonly".to_owned()]),
    );

    let default_set = CompiledPolicySet::compile(DEFAULT_CEDAR_SCHEMA, &[DEFAULT_CEDAR_POLICIES])
        .expect("compile default policies");
    assert!(!default_set.has_per_resource_id_predicate());

    let resources = vec![
        ResourceAttributes::operation(
            "orders.get.1",
            tenant.clone(),
            "commerce",
            TrustTier::T0,
            SideEffectLevel::None,
        ),
        ResourceAttributes::operation(
            "orders.get.2",
            tenant.clone(),
            "commerce",
            TrustTier::T0,
            SideEffectLevel::None,
        ),
        ResourceAttributes::operation(
            "ext.mutate.1",
            tenant.clone(),
            "ext",
            TrustTier::T2,
            SideEffectLevel::Reversible,
        ),
        ResourceAttributes::operation(
            "billing.read.1",
            TenantId::new("other").expect("valid tenant"),
            "billing",
            TrustTier::T0,
            SideEffectLevel::None,
        ),
    ];
    let exact: Vec<_> = resources
        .iter()
        .map(|r| default_set.evaluate_principal(&reader, AuthzAction::Execute, r, &ctx))
        .collect();
    let batched =
        default_set.evaluate_batch_by_class(&reader, AuthzAction::Execute, &resources, &ctx);
    assert_eq!(batched, exact);
    assert_eq!(batched[0].decision, DecisionKind::Allow);
    assert_eq!(batched[3].decision, DecisionKind::Deny);

    // Policy referencing `resource.id` must disable class caching and return `None`.
    let id_policy = r#"
@id("permit-only-special-id")
permit(principal, action == Action::"Execute", resource)
when { resource.id == "orders.get.2" };
"#;
    let id_set =
        CompiledPolicySet::compile(DEFAULT_CEDAR_SCHEMA, &[id_policy]).expect("compile id policy");
    assert!(id_set.has_per_resource_id_predicate());
    let key = gap_sec::authz::ResourceEquivalenceKey::from_resource(&resources[0]);
    assert!(
        id_set
            .evaluate_equivalence_class(&reader, AuthzAction::Execute, &key, &ctx)
            .is_none()
    );
    let fallback_batch =
        id_set.evaluate_batch_by_class(&reader, AuthzAction::Execute, &resources, &ctx);
    assert_eq!(fallback_batch[0].decision, DecisionKind::Deny);
    assert_eq!(fallback_batch[1].decision, DecisionKind::Allow);
}

// spec: OPT-010
#[test]
fn hybrid_index_sq8_binary_csr_hnsw_and_bmw_bm25_work_end_to_end() {
    let tenant = TenantId::default_tenant();
    let dim = 32_usize;
    let count = 64_usize;
    let vectors: Vec<Vec<f32>> = (0..count)
        .map(|i| deterministic_vec(i as u64, dim))
        .collect();
    let query = vectors[7].clone();

    let sq8 = Sq8VectorIndex::from_f32_vectors(dim, &vectors).expect("sq8 build");
    let bin = BinaryVectorIndex::from_f32_vectors(dim, &vectors).expect("binary build");
    assert!(sq8.memory_bytes() < sq8.f32_equivalent_bytes());
    assert!(bin.memory_bytes() < sq8.memory_bytes());

    let vis = VisibilityBitset::from_words(vec![u64::MAX], count);
    let sq8_hits = sq8.search(&tenant, &query, &vis, 5).expect("sq8 search");
    let bin_hits = bin.search(&tenant, &query, &vis, 5).expect("binary search");
    assert_eq!(sq8_hits[0].0, 7);
    assert_eq!(bin_hits[0].0, 7);

    let hnsw_entries: Vec<_> = vectors
        .iter()
        .enumerate()
        .map(|(i, v)| (i, tenant.clone(), format!("doc.{i:04}"), v.clone()))
        .collect();
    let hnsw = HnswIndex::build(dim, HnswConfig::default(), hnsw_entries).expect("csr hnsw build");
    let hnsw_hits = hnsw
        .search(&tenant, &query, &vis, 5)
        .expect("csr hnsw search");
    assert_eq!(hnsw_hits[0].0, 7);

    let docs: Vec<ElementDoc> = (0..count)
        .map(|i| {
            let mut d = ElementDoc::new(
                format!("op.{i:04}"),
                ElementKind::Operation,
                if i == 7 {
                    "getInvoiceLedger"
                } else {
                    "listOrders"
                },
            )
            .with_tenant(tenant.clone());
            d.text = format!("operation item {i} billing ledger");
            d.embedding = Some(vectors[i].clone());
            d
        })
        .collect();
    let hcfg = HybridIndexConfig {
        quantization: VectorQuantMode::Sq8,
        ..HybridIndexConfig::default()
    };
    let hybrid = HybridElementIndex::build(docs, hcfg).expect("hybrid sq8 build");
    let tenant_scope = TenantScope::new(tenant.clone());
    let hybrid_hits = hybrid
        .search_with_visibility(
            &tenant_scope,
            "invoice ledger",
            Some(&query),
            &hybrid.all_visible_bitset(),
            5,
        )
        .expect("hybrid search");
    assert!(!hybrid_hits.is_empty());

    let empty_examples: Vec<String> = Vec::new();
    let rows: Vec<Bm25InputRow<'_>> = (0..count)
        .map(|i| {
            (
                &tenant,
                if i == 7 { "id-07" } else { "id-other" },
                if i == 7 {
                    "getInvoiceLedger"
                } else {
                    "listOrders"
                },
                "Query",
                if i == 7 {
                    "overdue invoice statement ledger"
                } else {
                    "standard order catalog lookup"
                },
                empty_examples.as_slice(),
            )
        })
        .collect();
    let bm25 = Bm25Index::build(&rows, Bm25Config::default());
    let bmw = bm25.search_bmw(&tenant, "overdue invoice ledger", &vis, 5);
    let exhaustive = bm25.search_exhaustive(&tenant, "overdue invoice ledger", &vis, 5);
    assert_eq!(bmw, exhaustive);
    assert_eq!(bmw[0].0, 7);
}

// spec: OPT-009, OPT-011, OPT-012
#[test]
fn snapshot_symbol_table_class_bitmasks_and_branch_fuse_filter() {
    let symbols = vec![
        "billing.getInvoice",
        "billing.refund",
        "orders.list",
        "billing.getInvoice",
    ];
    let symtab = SnapshotSymbolTable::build(&symbols);
    assert_eq!(symtab.len(), 3);
    assert_eq!(symtab.fallback_count(), 0);
    for s in ["billing.getInvoice", "billing.refund", "orders.list"] {
        let id = symtab.lookup_id(s).expect("symbol present");
        assert_eq!(symtab.symbol_of(id), Some(s));
    }
    assert!(symtab.lookup_id("missing.symbol").is_none());

    let billing = make_branch(
        "billing",
        BranchStatus::Active,
        TrustTier::T0,
        "Customer billing invoices",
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
        "Warehouse inventory stock",
        vec![("countPallets", OpKind::Query, vec!["scan barcode"])],
    );
    let branches = vec![Arc::clone(&billing), Arc::clone(&inventory)];
    let mut snap = Snapshot::empty(1);
    for b in &branches {
        snap.branches.insert(b.uid, Arc::clone(b));
    }
    let index = BoundedElementIndex::build_from_branches(
        &branches,
        ElementIndexBuildConfig::default(),
        &BTreeMap::new(),
    )
    .expect("build bounded element index");
    let vis = RootOnlyVisibility {
        allow_query: true,
        allow_mutation: false,
    };
    assert_eq!(
        index.build_visibility_bitset_by_class(&snap, |_uid, root, _trust| root == "Query"),
        index.build_visibility_bitset(&snap, &vis)
    );
    assert!(index.might_branch_match_terms(billing.uid, &["invoice"]));
    assert!(index.might_branch_match_terms(billing.uid, &["unknown_xyz", "payment"]));
    assert!(index.might_branch_match_terms(BranchUid::new_v7(), &["anything"]));
}

// spec: OPT-012, OPT-013
#[test]
fn bloom_semi_join_and_columnar_soa_table_roundtrip_and_zero_fn() {
    let tenant = TenantId::new("acme").expect("valid tenant");
    let other_tenant = TenantId::new("beta").expect("valid tenant");
    let lhs_keys: Vec<CanonicalJoinKey> = (0_i64..200)
        .step_by(2)
        .map(|k| CanonicalJoinKey::from_tuple(vec![json!(k)]))
        .collect();
    let cfg = AdaptiveEngineConfig::default();
    assert_eq!(
        select_join_strategy_for_config(lhs_keys.len(), Some(0.10), 1_000, &cfg),
        JoinStrategy::BloomSemiJoinPushdown
    );
    let filter = BloomSemiJoinFilter::from_lhs_keys_for_tenant(
        &tenant,
        &lhs_keys,
        cfg.bloom_fpr,
        cfg.max_bloom_bytes,
    )
    .expect("bounded tenant-scoped bloom filter");
    let wire = filter.to_bytes().expect("serialize bloom semi-join");
    assert!(
        BloomSemiJoinFilter::from_bytes_for_tenant(&wire, &other_tenant).is_err(),
        "cross-tenant semi-join filter must be rejected"
    );
    let restored =
        BloomSemiJoinFilter::from_bytes_for_tenant(&wire, &tenant).expect("same-tenant roundtrip");
    let rhs_rows: Vec<Value> = (0_i64..200)
        .map(|k| json!({"id": k, "group": if k % 4 == 0 { "even4" } else { "other" }}))
        .collect();
    let filtered = restored.filter_rhs_rows(rhs_rows.clone(), &["id".to_owned()]);
    for k in (0_i64..200).step_by(2) {
        assert!(
            filtered.iter().any(|row| row["id"] == k),
            "false negative in BloomSemiJoinFilter for key {k}"
        );
    }

    let soa = ColumnarSoaTable::from_homogeneous_objects(&rhs_rows).expect("build SoA table");
    assert_eq!(soa.to_objects().expect("roundtrip objects"), rhs_rows);
    assert_eq!(soa.filter_eq_i64("id", 42), Some(vec![42]));
    assert_eq!(
        soa.filter_eq_str("group", "even4")
            .expect("str filter")
            .len(),
        50
    );
    assert!(soa.memory_bytes() > 0);
}

// spec: OPT-012, OPT-007
#[test]
fn sqlite_idempotency_shield_bypasses_misses_prewarms_on_restart_and_slot_pool_reuses() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("idem.db");
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let clock_dyn: Arc<dyn Clock> = clock.clone();
    let scope = TenantScope::new(TenantId::new("acme").expect("tenant"));
    let req_hash = [0x11_u8; 32];
    let expires_at = Timestamp::from_unix_millis(clock.now_timestamp().unix_millis() + 60_000)
        .expect("valid expiry timestamp");

    {
        let store = SqliteIdempotencyStore::open_with_clock(&db_path, Arc::clone(&clock_dyn))
            .expect("open sqlite idempotency store");
        for i in 0..50 {
            let key = format!("absent-{i}");
            assert!(store.get(&scope, &key).expect("miss lookup").is_none());
        }
        assert_eq!(store.shield_stats().hit_bypass_count, 50);

        let reserved = store
            .check_or_reserve(&scope, "idem-live-1", req_hash, expires_at)
            .expect("reserve");
        assert_eq!(reserved, IdempotencyOutcome::Reserved);
        store
            .complete(&scope, "idem-live-1", req_hash, Some("res:ok"))
            .expect("complete");
        assert_eq!(
            store
                .get(&scope, "idem-live-1")
                .expect("hit")
                .and_then(|r| r.result_ref),
            Some("res:ok".to_owned())
        );
    }

    // Reopen from disk and confirm shield pre-warming preserves 0% FN across restarts.
    let reopened = SqliteIdempotencyStore::open_with_clock(&db_path, clock_dyn)
        .expect("reopen idempotency store");
    assert_eq!(
        reopened
            .get(&scope, "idem-live-1")
            .expect("post-restart hit")
            .and_then(|r| r.result_ref),
        Some("res:ok".to_owned())
    );
    reopened.rotate_shield();
    assert!(
        reopened
            .get(&scope, "idem-live-1")
            .expect("post-rotation hit")
            .is_some(),
        "rotate_shield must re-seed active unexpired keys"
    );

    // SlotPoolRing recycles the exact same Arc backing allocations in steady state.
    let pool =
        SlotPoolRing::with_capacity(4, || Vec::<u8>::with_capacity(1024)).expect("slot pool ring");
    let first = pool.try_acquire().expect("first slot");
    let first_ptr = Arc::as_ptr(&first);
    pool.release(first).expect("release first slot");

    let mut saw_same_ptr = false;
    for _ in 0..8 {
        let slot = pool.try_acquire().expect("reuse slot");
        if Arc::as_ptr(&slot) == first_ptr {
            saw_same_ptr = true;
        }
        pool.release(slot).expect("release slot");
    }
    assert!(
        saw_same_ptr,
        "SlotPoolRing must recycle pre-allocated Arc slots"
    );
}
