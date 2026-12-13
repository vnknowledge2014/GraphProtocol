//! Unit and integration tests for [`SnapshotCache`] (`OPS-054`, `INV-09`, `ADR-024`, `ADR-045`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use gap_core::clock::Timestamp;
use gap_core::config::Profile;
use gap_core::ids::{BranchId, BranchUid, OperationId, ProposalId, TenantId};
use gap_core::snapshot::{
    BranchStatus, CalibrationTable, Endpoint, Protocol, SNAPSHOT_FORMAT_VERSION, Snapshot,
    TrustTier,
};
use gap_index::HybridIndexConfig;
use gap_proto::ngc::v1::{
    Capabilities as ProtoCapabilities, ConnectorDescription, Limits as ProtoLimits, MetaSummary,
    OpKind as ProtoOpKind, OperationDescriptor as ProtoOp, SideEffectHint,
};
use proptest::prelude::*;

use crate::compose::{BranchInput, compose};
use crate::handle::{SnapshotBuilder, SnapshotHandle};
use crate::index::{BoundedElementIndex, ElementIndexBuildConfig, PeerOriginMetadata};

use super::{
    CachedIndexCatalog, CachedSnapshotMetadata, SnapshotCache, SnapshotCacheConfig,
    SnapshotCacheError, SnapshotCacheKey, SnapshotCacheLoadOutcome, SnapshotCacheMiss,
    SnapshotCacheSignature, SnapshotCacheSigner, SnapshotCacheVerifier,
};

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempTestDir {
    path: PathBuf,
}

impl TempTestDir {
    fn new(label: &str) -> Self {
        let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "gap_snap_cache_test_{label}_{}_{seq}",
            std::process::id()
        ));
        if path.exists() {
            let _ = fs::remove_dir_all(&path);
        }
        fs::create_dir_all(&path).expect("create temp test dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

fn write_0600_file(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).expect("write test cache file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).expect("chmod 0600");
    }
}

impl Drop for TempTestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[derive(Debug)]
struct KeyedMacHook {
    key: [u8; 32],
    algorithm: &'static str,
    key_id: Option<String>,
}

impl KeyedMacHook {
    fn new(seed: u8, key_id: Option<&str>) -> Self {
        Self {
            key: [seed; 32],
            algorithm: "ed25519-mldsa65",
            key_id: key_id.map(str::to_owned),
        }
    }
}

impl SnapshotCacheSigner for KeyedMacHook {
    fn sign(&self, payload: &[u8]) -> Result<SnapshotCacheSignature, SnapshotCacheError> {
        let tag = blake3::keyed_hash(&self.key, payload);
        Ok(SnapshotCacheSignature {
            algorithm: self.algorithm.to_owned(),
            key_id: self.key_id.clone(),
            bytes: tag.as_bytes().to_vec(),
        })
    }
}

impl SnapshotCacheVerifier for KeyedMacHook {
    fn verify(
        &self,
        payload: &[u8],
        signature: &SnapshotCacheSignature,
    ) -> Result<(), SnapshotCacheError> {
        if signature.algorithm != self.algorithm {
            return Err(SnapshotCacheError::Signature(format!(
                "unexpected algorithm `{}`",
                signature.algorithm
            )));
        }
        let expected = blake3::keyed_hash(&self.key, payload);
        if signature.bytes.len() != 32 {
            return Err(SnapshotCacheError::Signature(
                "signature length mismatch".to_owned(),
            ));
        }
        let mut sig_arr = [0_u8; 32];
        sig_arr.copy_from_slice(&signature.bytes);
        if expected != blake3::Hash::from_bytes(sig_arr) {
            return Err(SnapshotCacheError::Signature(
                "cryptographic signature verification failed".to_owned(),
            ));
        }
        Ok(())
    }
}

fn make_branch_input(slug: &str, seed: u8, op_name: &str, synopsis: &str) -> BranchInput {
    let uid = BranchUid::from_unix_ms(1_762_000_000_000 + u64::from(seed), [seed; 10]);
    let sdl = format!("type Query {{ {op_name}(id: ID!): String }}\n");
    let op = ProtoOp {
        name: op_name.to_owned(),
        kind: ProtoOpKind::Query as i32,
        description: format!("Fetch {op_name} record"),
        input_schema: None,
        output_schema: None,
        side_effect_hint: SideEffectHint::SeNone as i32,
        idempotent_hint: true,
        supports_dry_run: false,
        compensation_operation: String::new(),
        examples: Vec::new(),
        cost_weight: 2,
        pagination: 0,
        key_fields: Vec::new(),
        annotations: HashMap::new(),
    };

    BranchInput {
        id: BranchId::new(slug).expect("valid branch slug"),
        uid,
        protocol: Protocol::Grpc,
        trust: TrustTier::T0,
        endpoint: Endpoint {
            uri: format!("https://{slug}.internal:8443"),
            transport: "grpc".to_owned(),
        },
        description: ConnectorDescription {
            connector_id: slug.to_owned(),
            connector_version: "1.0.0".to_owned(),
            ngc_version: "gap/0.1".to_owned(),
            protocol: gap_proto::ngc::v1::Protocol::Grpc as i32,
            spec_hash: format!("{seed:02x}").repeat(32),
            capabilities: Some(ProtoCapabilities {
                foreach_batch: true,
                ..ProtoCapabilities::default()
            }),
            limits: Some(ProtoLimits::default()),
            schema_sdl: sdl,
            operations: vec![op],
            meta: Some(MetaSummary {
                synopsis_hint: synopsis.to_owned(),
                node_categories: vec!["Account".to_owned()],
                edge_predicates: vec!["OWNS".to_owned()],
            }),
            auth: None,
        },
        status: BranchStatus::Active,
    }
}

fn build_snapshot_and_index(
    tenant: &str,
    embedding_model_id: Option<&str>,
    with_calibration: bool,
) -> (Snapshot, BoundedElementIndex) {
    let tenant_id = TenantId::new(tenant).expect("valid tenant");
    let billing = make_branch_input("billing", 1, "getInvoice", "Billing invoice queries");
    let crm = make_branch_input("crm", 2, "getCustomer", "Customer profile lookups");
    let composition = compose(&[billing, crm]).expect("compose branches");

    let mut peer_origins = BTreeMap::new();
    let op_id = OperationId::new("billing.getInvoice").expect("op id");
    peer_origins.insert(
        op_id,
        PeerOriginMetadata {
            node_id: "node-alpha".to_owned(),
            branch_id: "billing".to_owned(),
            spec_hash: "01".repeat(32),
            desc_hash: "ab".repeat(32),
            remote_operation: "getInvoice".to_owned(),
            embedding_owner: Some("gateway".to_owned()),
        },
    );

    let mut idx_cfg = ElementIndexBuildConfig {
        tenant: tenant_id.clone(),
        index_config: HybridIndexConfig {
            embedding_model_id: embedding_model_id.map(str::to_owned),
            ..HybridIndexConfig::default()
        },
        ..ElementIndexBuildConfig::default()
    };

    let mut embeddings = BTreeMap::new();
    if embedding_model_id.is_some() {
        embeddings.insert("op:billing.getInvoice".to_owned(), vec![0.6, 0.8, 0.0, 0.0]);
        embeddings.insert("op:crm.getCustomer".to_owned(), vec![0.0, 0.0, 0.8, 0.6]);
    } else {
        idx_cfg.index_config.embedding_model_id = None;
    }

    let branches_vec: Vec<Arc<_>> = composition.branches.clone();
    let built_index = BoundedElementIndex::build_from_branches_with_embeddings(
        &branches_vec,
        idx_cfg.clone(),
        &peer_origins,
        (!embeddings.is_empty()).then_some(&embeddings),
    )
    .expect("build BoundedElementIndex");

    let base = Snapshot::empty_for_tenant(0, tenant_id);
    let ts: Timestamp = "2026-12-13T15:30:00.123456Z".parse().expect("ts");
    let mut builder = SnapshotBuilder::new(&base, composition)
        .built_at(ts)
        .builder("gap-snapshot-test")
        .proposal_id(Some(ProposalId::from_unix_ms(1_762_000_001_000, [9; 10])));

    builder = if !embeddings.is_empty() {
        builder.with_auto_index_origins_and_embeddings(idx_cfg, peer_origins, embeddings)
    } else {
        builder.with_auto_index_and_origins(idx_cfg, peer_origins)
    };

    let mut snap = builder.build();
    snap.policy_version = 42;
    if with_calibration {
        snap.calibration = Some(Arc::new(CalibrationTable {
            model_id: "laya-v1".to_owned(),
            temperature: 0.75,
            abstention_threshold: 0.35,
            quantile_scores: vec![0.125, 0.25, 0.875],
            sample_count: 1024,
        }));
    }
    (snap, built_index)
}

// spec: OPS-054, INV-09
#[test]
fn inv_09_snapshot_cache_isolates_entries_across_tenants() {
    let dir = TempTestDir::new("tenant_isolation");
    let cache = SnapshotCache::new(dir.path().join("cache"));

    let (snap_acme, idx_acme) = build_snapshot_and_index("acme", Some("bge-small-en-v1.5@4"), true);
    let (snap_globex, idx_globex) =
        build_snapshot_and_index("globex", Some("bge-small-en-v1.5@4"), true);

    assert_eq!(snap_acme.branch_set_hash, snap_globex.branch_set_hash);

    let meta_acme = CachedSnapshotMetadata::from_snapshot_with_index(&snap_acme, &idx_acme);
    let meta_globex = CachedSnapshotMetadata::from_snapshot_with_index(&snap_globex, &idx_globex);
    let key_acme = meta_acme.cache_key();
    let key_globex = meta_globex.cache_key();

    assert_ne!(key_acme, key_globex);
    assert_ne!(key_acme.digest(), key_globex.digest());
    assert_ne!(cache.entry_path(&key_acme), cache.entry_path(&key_globex));

    cache.store(&meta_acme).expect("store acme");
    // Before globex is persisted, globex must cleanly miss rather than reading acme.
    assert!(matches!(
        cache.load(&key_globex),
        Err(SnapshotCacheError::Miss(SnapshotCacheMiss::NotFound))
    ));

    cache.store(&meta_globex).expect("store globex");

    let loaded_acme = cache.load(&key_acme).expect("load acme");
    let loaded_globex = cache.load(&key_globex).expect("load globex");
    assert_eq!(loaded_acme.summary.tenant_id.as_str(), "acme");
    assert_eq!(loaded_globex.summary.tenant_id.as_str(), "globex");
    assert!(
        loaded_acme
            .index_catalog
            .elements
            .iter()
            .all(|e| e.tenant_id.as_str() == "acme")
    );
    assert!(
        loaded_globex
            .index_catalog
            .elements
            .iter()
            .all(|e| e.tenant_id.as_str() == "globex")
    );

    // Even if globex's valid signed/hashed envelope bytes are placed at acme's path, fail closed!
    let globex_bytes = cache
        .encode_envelope(&meta_globex)
        .expect("encode globex envelope");
    fs::write(cache.entry_path(&key_acme), &globex_bytes).expect("overwrite with globex bytes");
    let cross_err = cache
        .load(&key_acme)
        .expect_err("cross-tenant envelope must fail closed");
    assert_eq!(
        cross_err,
        SnapshotCacheError::Miss(SnapshotCacheMiss::TenantMismatch {
            expected: "acme".to_owned(),
            found: "globex".to_owned(),
        })
    );
}

// spec: OPS-054
#[test]
fn ops_054_round_trips_full_snapshot_with_index_calibration_and_desc_hashes() {
    let dir = TempTestDir::new("roundtrip");
    let cache = SnapshotCache::new(dir.path().join("snap-cache"));

    let (snap, idx) = build_snapshot_and_index("acme", Some("bge-small-en-v1.5@4"), true);
    let expected = CachedSnapshotMetadata::from_snapshot_with_index(&snap, &idx);
    let key = expected.cache_key();

    cache
        .store_snapshot_with_index(&snap, &idx)
        .expect("store snapshot with index");
    let loaded = cache.load(&key).expect("load round-tripped metadata");
    assert_eq!(loaded, expected);
    assert_eq!(loaded.summary.generation, 1);
    assert_eq!(loaded.summary.format_version, SNAPSHOT_FORMAT_VERSION);
    assert_eq!(
        loaded.summary.embedding_model_id.as_deref(),
        Some("bge-small-en-v1.5@4")
    );
    assert_eq!(loaded.summary.branch_count, 2);
    assert_eq!(loaded.summary.operation_count, 2);
    assert_eq!(loaded.index_catalog.dense_vector_count, 2);
    assert_eq!(loaded.index_catalog.elements.len(), 2);

    // Reconstructed branch and operation descriptors preserve exact pinned_desc_hash & desc_hash.
    let reconstructed: Vec<_> = loaded
        .branches
        .iter()
        .map(super::CachedBranchDescriptor::to_branch_descriptor)
        .collect();
    let billing_cached = reconstructed
        .iter()
        .find(|b| b.id.as_str() == "billing")
        .expect("billing branch");
    let billing_live = snap
        .branches
        .get(&billing_cached.uid)
        .expect("billing in live snapshot");
    assert_eq!(billing_cached, billing_live.as_ref());
    assert_eq!(
        billing_cached.pinned_desc_hash,
        billing_live.pinned_desc_hash
    );
    assert_eq!(
        billing_cached.operations[0].desc_hash,
        billing_live.operations[0].desc_hash
    );

    // `from_snapshot` (without explicit BoundedElementIndex) also round-trips cleanly.
    let meta_from_snap = CachedSnapshotMetadata::from_snapshot(&snap);
    cache
        .store_snapshot(&snap)
        .expect("store via from_snapshot");
    let reloaded_snap_meta = cache.load(&key).expect("reload from_snapshot");
    assert_eq!(reloaded_snap_meta, meta_from_snap);
}

// spec: OPS-054
#[test]
fn ops_054_corrupt_bytes_and_blake3_mismatch_fail_closed() {
    let dir = TempTestDir::new("corrupt_blake3");
    let cache = SnapshotCache::new(dir.path().join("cache"));
    let (snap, idx) = build_snapshot_and_index("acme", Some("bge-small-en-v1.5@4"), false);
    let meta = CachedSnapshotMetadata::from_snapshot_with_index(&snap, &idx);
    let key = meta.cache_key();
    let entry_path = cache.store(&meta).expect("store initial entry");

    // 1. Corrupt non-JSON bytes -> CorruptPayload.
    fs::write(&entry_path, b"\xff\x00not-json{{{").expect("write corrupt bytes");
    assert!(matches!(
        cache.load(&key),
        Err(SnapshotCacheError::Miss(
            SnapshotCacheMiss::CorruptPayload { .. }
        ))
    ));

    // 2. Truncated JSON -> CorruptPayload.
    let valid_bytes = cache.encode_envelope(&meta).expect("encode valid");
    fs::write(&entry_path, &valid_bytes[..valid_bytes.len() / 2]).expect("write truncated");
    assert!(matches!(
        cache.load(&key),
        Err(SnapshotCacheError::Miss(
            SnapshotCacheMiss::CorruptPayload { .. }
        ))
    ));

    // 3. Unknown extra field injected into envelope -> CorruptPayload.
    let mut obj: serde_json::Value =
        serde_json::from_slice(&valid_bytes).expect("parse valid envelope");
    obj.as_object_mut()
        .expect("object")
        .insert("rogue_field".to_owned(), serde_json::json!(true));
    fs::write(
        &entry_path,
        serde_json::to_vec(&obj).expect("serialize rogue"),
    )
    .expect("write unknown field");
    assert!(matches!(
        cache.load(&key),
        Err(SnapshotCacheError::Miss(
            SnapshotCacheMiss::CorruptPayload { .. }
        ))
    ));

    // 4. Single semantic modification inside payload without updating BLAKE3 -> IntegrityMismatch.
    let mut tampered_payload: serde_json::Value =
        serde_json::from_slice(&valid_bytes).expect("parse valid envelope");
    tampered_payload["payload"]["branches"][0]["synopsis"] =
        serde_json::Value::String("tampered branch synopsis".to_owned());
    fs::write(
        &entry_path,
        serde_json::to_vec(&tampered_payload).expect("serialize tampered"),
    )
    .expect("write tampered payload");
    assert_eq!(
        cache.load(&key),
        Err(SnapshotCacheError::Miss(
            SnapshotCacheMiss::IntegrityMismatch
        ))
    );

    // 5. Flip one nibble in `payload_blake3` -> IntegrityMismatch.
    let mut tampered_digest: serde_json::Value =
        serde_json::from_slice(&valid_bytes).expect("parse valid envelope");
    let orig_hex = tampered_digest["payload_blake3"]
        .as_str()
        .expect("blake3 hex")
        .to_owned();
    let flipped = if let Some(rest) = orig_hex.strip_prefix('0') {
        format!("1{rest}")
    } else {
        format!("0{}", orig_hex.get(1..).unwrap_or(""))
    };
    tampered_digest["payload_blake3"] = serde_json::Value::String(flipped);
    fs::write(
        &entry_path,
        serde_json::to_vec(&tampered_digest).expect("serialize tampered digest"),
    )
    .expect("write tampered digest");
    assert_eq!(
        cache.load(&key),
        Err(SnapshotCacheError::Miss(
            SnapshotCacheMiss::IntegrityMismatch
        ))
    );

    // 6. Oversized payload exceeding `max_entry_bytes` -> CorruptPayload.
    fs::write(&entry_path, &valid_bytes).expect("restore valid bytes");
    let capped_cache = SnapshotCache::new(cache.root_dir()).with_max_entry_bytes(64);
    assert!(matches!(
        capped_cache.load(&key),
        Err(SnapshotCacheError::Miss(
            SnapshotCacheMiss::CorruptPayload { .. }
        ))
    ));
}

// spec: OPS-054, RTE-002, RTE-067
#[test]
fn ops_054_embedding_model_id_and_format_version_mismatch_rejected() {
    let dir = TempTestDir::new("model_version_mismatch");
    let cache = SnapshotCache::new(dir.path().join("cache"));

    let (snap, idx) = build_snapshot_and_index("acme", Some("bge-small-en-v1.5@4"), false);
    let meta = CachedSnapshotMetadata::from_snapshot_with_index(&snap, &idx);
    let key_bge = meta.cache_key();
    cache.store(&meta).expect("store bge-small entry");

    // Different embedding_model_id (or None) maps to isolated key -> clean NotFound miss.
    let key_nomic = SnapshotCacheKey::new(
        key_bge.tenant_id.clone(),
        key_bge.format_version,
        key_bge.branch_set_hash,
        Some("nomic-embed-text@768".to_owned()),
    );
    let key_bm25_only = SnapshotCacheKey::new(
        key_bge.tenant_id.clone(),
        key_bge.format_version,
        key_bge.branch_set_hash,
        None,
    );
    assert_eq!(
        cache.load(&key_nomic),
        Err(SnapshotCacheError::Miss(SnapshotCacheMiss::NotFound))
    );
    assert_eq!(
        cache.load(&key_bm25_only),
        Err(SnapshotCacheError::Miss(SnapshotCacheMiss::NotFound))
    );

    // Even if a valid BLAKE3-verified envelope for `bge-small` is written at `nomic`'s path or
    // verified against `key_nomic`, fail closed with EmbeddingModelMismatch.
    let bge_bytes = cache.encode_envelope(&meta).expect("encode bge envelope");
    write_0600_file(&cache.entry_path(&key_nomic), &bge_bytes);
    assert_eq!(
        cache.load(&key_nomic),
        Err(SnapshotCacheError::Miss(
            SnapshotCacheMiss::EmbeddingModelMismatch {
                expected: Some("nomic-embed-text@768".to_owned()),
                found: Some("bge-small-en-v1.5@4".to_owned()),
            }
        ))
    );
    assert_eq!(
        cache.verify_envelope_bytes(&key_bm25_only, &bge_bytes),
        Err(SnapshotCacheMiss::EmbeddingModelMismatch {
            expected: None,
            found: Some("bge-small-en-v1.5@4".to_owned()),
        })
    );

    // Format version mismatch -> FormatVersionMismatch.
    let key_v2 = SnapshotCacheKey::new(
        key_bge.tenant_id.clone(),
        SNAPSHOT_FORMAT_VERSION + 1,
        key_bge.branch_set_hash,
        key_bge.embedding_model_id.clone(),
    );
    write_0600_file(&cache.entry_path(&key_v2), &bge_bytes);
    assert_eq!(
        cache.load(&key_v2),
        Err(SnapshotCacheError::Miss(
            SnapshotCacheMiss::FormatVersionMismatch {
                expected: SNAPSHOT_FORMAT_VERSION + 1,
                found: SNAPSHOT_FORMAT_VERSION,
            }
        ))
    );

    // Branch set hash mismatch -> BranchSetMismatch.
    let mut other_hash = key_bge.branch_set_hash;
    other_hash[0] ^= 0xff;
    let key_other_hash = SnapshotCacheKey::new(
        key_bge.tenant_id.clone(),
        key_bge.format_version,
        other_hash,
        key_bge.embedding_model_id.clone(),
    );
    assert_eq!(
        cache.verify_envelope_bytes(&key_other_hash, &bge_bytes),
        Err(SnapshotCacheMiss::BranchSetMismatch)
    );
}

// spec: OPS-054
#[cfg(unix)]
#[test]
fn ops_054_atomic_write_enforces_0700_dirs_0600_files_and_rejects_symlinks() {
    use std::os::unix::fs::{PermissionsExt as _, symlink};

    let dir = TempTestDir::new("unix_perms_symlinks");
    let cache_root = dir.path().join("snap-cache");
    let cache = SnapshotCache::new(&cache_root);

    let (snap, idx) = build_snapshot_and_index("acme", None, false);
    let meta = CachedSnapshotMetadata::from_snapshot_with_index(&snap, &idx);
    let key = meta.cache_key();

    let written_path = cache.store(&meta).expect("atomic store");
    let tenant_dir = cache_root.join("acme");

    let root_mode = fs::symlink_metadata(&cache_root)
        .expect("root meta")
        .permissions()
        .mode()
        & 0o777;
    let tenant_mode = fs::symlink_metadata(&tenant_dir)
        .expect("tenant meta")
        .permissions()
        .mode()
        & 0o777;
    let file_mode = fs::symlink_metadata(&written_path)
        .expect("file meta")
        .permissions()
        .mode()
        & 0o777;

    assert_eq!(root_mode, 0o700, "cache root dir must have mode 0700");
    assert_eq!(tenant_mode, 0o700, "tenant dir must have mode 0700");
    assert_eq!(file_mode, 0o600, "cache entry file must have mode 0600");

    // Overwriting existing entry leaves zero temporary files and keeps 0600 mode.
    cache.store(&meta).expect("overwrite existing entry");
    let remaining: Vec<String> = fs::read_dir(&tenant_dir)
        .expect("read tenant dir")
        .map(|entry| {
            entry
                .expect("dir entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    assert_eq!(remaining.len(), 1);
    assert!(!remaining[0].starts_with(".tmp."));
    assert_eq!(
        fs::symlink_metadata(&written_path)
            .expect("file meta")
            .permissions()
            .mode()
            & 0o777,
        0o600
    );

    // Loose file permissions (0644) -> fail closed on load.
    fs::set_permissions(&written_path, fs::Permissions::from_mode(0o644)).expect("chmod 0644");
    assert!(matches!(
        cache.load(&key),
        Err(SnapshotCacheError::Miss(
            SnapshotCacheMiss::InsecurePermissions { mode: 0o644, .. }
        ))
    ));
    fs::set_permissions(&written_path, fs::Permissions::from_mode(0o600)).expect("restore 0600");

    // Loose tenant directory permissions (0755) -> fail closed on load.
    fs::set_permissions(&tenant_dir, fs::Permissions::from_mode(0o755)).expect("chmod 0755");
    assert!(matches!(
        cache.load(&key),
        Err(SnapshotCacheError::Miss(
            SnapshotCacheMiss::InsecurePermissions { mode: 0o755, .. }
        ))
    ));
    fs::set_permissions(&tenant_dir, fs::Permissions::from_mode(0o700)).expect("restore 0700");

    // Symlink at entry file -> fail closed on load and store.
    let target_copy = dir.path().join("outside_target.json");
    fs::copy(&written_path, &target_copy).expect("copy entry");
    fs::set_permissions(&target_copy, fs::Permissions::from_mode(0o600)).expect("chmod target");
    fs::remove_file(&written_path).expect("remove regular entry");
    symlink(&target_copy, &written_path).expect("create symlink entry");

    assert!(matches!(
        cache.load(&key),
        Err(SnapshotCacheError::Miss(
            SnapshotCacheMiss::UnsafePath { .. }
        ))
    ));
    assert!(matches!(
        cache.store(&meta),
        Err(SnapshotCacheError::UnsafePath { .. })
    ));

    // Symlink at tenant dir -> fail closed on load and store.
    fs::remove_file(&written_path).expect("remove symlink entry");
    let real_tenant_backup = dir.path().join("real_tenant_dir");
    fs::rename(&tenant_dir, &real_tenant_backup).expect("move tenant dir");
    symlink(&real_tenant_backup, &tenant_dir).expect("symlink tenant dir");
    assert!(matches!(
        cache.load(&key),
        Err(SnapshotCacheError::Miss(
            SnapshotCacheMiss::UnsafePath { .. }
        ))
    ));
    assert!(matches!(
        cache.store(&meta),
        Err(SnapshotCacheError::UnsafePath { .. })
    ));

    // Symlink at cache root -> fail closed on load and store.
    let symlink_root = dir.path().join("symlink-root");
    symlink(&cache_root, &symlink_root).expect("symlink cache root");
    let symlink_cache = SnapshotCache::new(&symlink_root);
    assert!(matches!(
        symlink_cache.load(&key),
        Err(SnapshotCacheError::Miss(
            SnapshotCacheMiss::UnsafePath { .. }
        ))
    ));
    assert!(matches!(
        symlink_cache.store(&meta),
        Err(SnapshotCacheError::UnsafePath { .. })
    ));
}

// spec: OPS-054
#[test]
fn ops_054_prod_signature_hook_enforces_cryptographic_authenticity() {
    let dir = TempTestDir::new("prod_signatures");
    let root = dir.path().join("cache");

    let (snap, idx) = build_snapshot_and_index("acme", Some("bge-small-en-v1.5@4"), true);
    let meta = CachedSnapshotMetadata::from_snapshot_with_index(&snap, &idx);
    let key = meta.cache_key();

    // 1. Unsigned entry stored in dev mode is rejected in `Profile::Prod` (signature required).
    let dev_cache =
        SnapshotCache::with_config(SnapshotCacheConfig::for_profile(&root, Profile::Dev));
    dev_cache.store(&meta).expect("store unsigned in dev");

    let verifier_good = Arc::new(KeyedMacHook::new(0x5A, Some("gw-k1")));
    let prod_cache =
        SnapshotCache::with_config(SnapshotCacheConfig::for_profile(&root, Profile::Prod))
            .with_verifier(verifier_good.clone());
    assert!(matches!(
        prod_cache.load(&key),
        Err(SnapshotCacheError::Miss(
            SnapshotCacheMiss::InvalidSignature { .. }
        ))
    ));

    // 2. Prod config without any verifier fails closed.
    let prod_no_verifier =
        SnapshotCache::with_config(SnapshotCacheConfig::for_profile(&root, Profile::Prod));
    assert!(matches!(
        prod_no_verifier.load(&key),
        Err(SnapshotCacheError::Miss(
            SnapshotCacheMiss::InvalidSignature { .. }
        ))
    ));

    // 3. Signed entry verifies cleanly with matching key in `Profile::Prod`.
    let signer_good = Arc::new(KeyedMacHook::new(0x5A, Some("gw-k1")));
    let prod_rw = prod_cache.clone().with_signer(signer_good);
    let signed_path = prod_rw.store(&meta).expect("store signed in prod");
    let loaded = prod_rw.load(&key).expect("verify signed in prod");
    assert_eq!(loaded, meta);

    // 4. Wrong verification key rejects signed entry fail-closed.
    let verifier_wrong = Arc::new(KeyedMacHook::new(0x99, Some("gw-k2")));
    let prod_wrong =
        SnapshotCache::with_config(SnapshotCacheConfig::for_profile(&root, Profile::Prod))
            .with_verifier(verifier_wrong);
    assert!(matches!(
        prod_wrong.load(&key),
        Err(SnapshotCacheError::Miss(
            SnapshotCacheMiss::InvalidSignature { .. }
        ))
    ));

    // 5. Even when `require_signature = false`, if a verifier IS configured and signature bytes are
    // tampered on disk, loading still fails closed with InvalidSignature.
    let raw_signed = fs::read(&signed_path).expect("read signed");
    let mut json_signed: serde_json::Value =
        serde_json::from_slice(&raw_signed).expect("parse signed");
    let orig_sig = json_signed["signature"]["bytes"]
        .as_str()
        .expect("sig hex")
        .to_owned();
    let tampered_sig = if let Some(rest) = orig_sig.strip_prefix('a') {
        format!("b{rest}")
    } else {
        format!("a{}", orig_sig.get(1..).unwrap_or(""))
    };
    json_signed["signature"]["bytes"] = serde_json::Value::String(tampered_sig);
    fs::write(
        &signed_path,
        serde_json::to_vec(&json_signed).expect("serialize tampered sig"),
    )
    .expect("write tampered sig");

    let dev_with_verifier = SnapshotCache::new(&root)
        .with_require_signature(false)
        .with_verifier(verifier_good);
    assert!(matches!(
        dev_with_verifier.load(&key),
        Err(SnapshotCacheError::Miss(
            SnapshotCacheMiss::InvalidSignature { .. }
        ))
    ));
}

// spec: OPS-054
#[test]
fn ops_054_clean_miss_fallback_to_live_composition_preserves_state() {
    let dir = TempTestDir::new("fallback");
    let cache = SnapshotCache::new(dir.path().join("cache"));

    let (live_snap, live_idx) = build_snapshot_and_index("acme", Some("bge-small-en-v1.5@4"), true);
    let live_meta = CachedSnapshotMetadata::from_snapshot_with_index(&live_snap, &live_idx);
    let key = live_meta.cache_key();

    // Runtime handle pinned before fallback remains untouched regardless of cache failures.
    let handle = SnapshotHandle::new(live_snap.clone());
    let before_gen = handle.generation();
    let before_hash = handle.pin().branch_set_hash;

    // 1. Missing cache -> load_or_miss returns Miss(NotFound); load_or_compose executes live fallback.
    assert!(matches!(
        cache.load_or_miss(&key),
        SnapshotCacheLoadOutcome::Miss(SnapshotCacheMiss::NotFound)
    ));
    let res1 = cache
        .load_or_compose(&key, |miss| -> Result<_, &'static str> {
            assert_eq!(*miss, SnapshotCacheMiss::NotFound);
            Ok(live_meta.clone())
        })
        .expect("clean live fallback");
    assert!(!res1.from_cache);
    assert_eq!(res1.miss_reason, Some(SnapshotCacheMiss::NotFound));
    assert_eq!(res1.metadata, live_meta);

    // 2. load_or_populate heals the miss and caches for subsequent cold starts.
    let res2 = cache
        .load_or_populate(&key, |miss| -> Result<_, &'static str> {
            assert_eq!(*miss, SnapshotCacheMiss::NotFound);
            Ok(live_meta.clone())
        })
        .expect("populate on miss");
    assert!(!res2.from_cache);

    let res3 = cache
        .load_or_compose(&key, |_miss| -> Result<_, &'static str> {
            panic!("should hit verified cache on subsequent cold start");
        })
        .expect("cache hit");
    assert!(res3.from_cache);
    assert_eq!(res3.miss_reason, None);
    assert_eq!(res3.metadata, live_meta);

    // 3. Corrupt cache on disk triggers clean fallback without poisoning live SnapshotHandle.
    let entry_path = cache.entry_path(&key);
    fs::write(&entry_path, b"{corrupt").expect("corrupt entry");
    let res4 = cache
        .load_or_populate(&key, |miss| -> Result<_, &'static str> {
            assert!(matches!(miss, SnapshotCacheMiss::CorruptPayload { .. }));
            Ok(live_meta.clone())
        })
        .expect("fallback heals corrupt entry");
    assert!(!res4.from_cache);
    assert!(matches!(
        res4.miss_reason,
        Some(SnapshotCacheMiss::CorruptPayload { .. })
    ));

    // Repaired entry hits on next load.
    assert!(matches!(
        cache.load_or_miss(&key),
        SnapshotCacheLoadOutcome::Hit(ref m) if **m == live_meta
    ));

    assert_eq!(handle.generation(), before_gen);
    assert_eq!(handle.pin().branch_set_hash, before_hash);
}

// spec: OPS-054, INV-09
#[test]
fn ops_054_rejects_inconsistent_metadata_cross_tenant_elements_and_supports_invalidation() {
    let dir = TempTestDir::new("inconsistent_and_invalidate");
    let cache = SnapshotCache::new(dir.path().join("cache"));

    let (snap, idx) = build_snapshot_and_index("acme", Some("bge-small-en-v1.5@4"), true);
    let base_meta = CachedSnapshotMetadata::from_snapshot_with_index(&snap, &idx);

    // 1. Store rejects non-finite calibration values.
    let mut bad_cal = base_meta.clone();
    if let Some(cal) = bad_cal.summary.calibration.as_mut() {
        cal.temperature = f32::NAN;
    }
    assert!(matches!(
        cache.store(&bad_cal),
        Err(SnapshotCacheError::Canonical(_))
    ));

    // 2. Store rejects cross-tenant element injection.
    let mut cross_tenant_elem = base_meta.clone();
    cross_tenant_elem.index_catalog.elements[0].tenant_id =
        TenantId::new("globex").expect("globex");
    cross_tenant_elem.index_catalog.catalog_digest = cross_tenant_elem
        .index_catalog
        .recompute_digest()
        .expect("digest");
    assert!(matches!(
        cache.store(&cross_tenant_elem),
        Err(SnapshotCacheError::Miss(
            SnapshotCacheMiss::InconsistentMetadata { .. }
        ))
    ));

    // 3. Tampered catalog_digest (even if envelope BLAKE3 is recomputed) fails closed on load.
    let mut bad_digest = base_meta.clone();
    bad_digest.index_catalog.catalog_digest[0] ^= 0xaa;
    let raw_bad_digest = {
        let key_val = super::codec::key_to_json(&bad_digest.cache_key()).expect("key json");
        let _ = key_val;
        // Bypass `store` validation by modifying a valid encoded envelope & re-computing envelope BLAKE3.
        let valid = cache.encode_envelope(&base_meta).expect("encode valid");
        let mut env: serde_json::Value = serde_json::from_slice(&valid).expect("parse");
        let mut bad_hex = env["payload"]["index_catalog"]["catalog_digest"]
            .as_str()
            .expect("catalog_digest hex")
            .to_owned();
        bad_hex.replace_range(0..1, if bad_hex.starts_with('0') { "1" } else { "0" });
        env["payload"]["index_catalog"]["catalog_digest"] = serde_json::Value::String(bad_hex);
        let mut signed_doc = serde_json::Map::new();
        signed_doc.insert(
            "domain".to_owned(),
            serde_json::Value::String(super::SNAPSHOT_CACHE_DOMAIN_SEPARATOR.to_owned()),
        );
        signed_doc.insert(
            "envelope_version".to_owned(),
            serde_json::Value::Number(super::SNAPSHOT_CACHE_ENVELOPE_VERSION.into()),
        );
        signed_doc.insert("key".to_owned(), env["key"].clone());
        signed_doc.insert("payload".to_owned(), env["payload"].clone());
        let canon = crate::canonical::canonical_json(&serde_json::Value::Object(signed_doc))
            .expect("canon");
        let digest = blake3::hash(canon.as_bytes());
        env["payload_blake3"] =
            serde_json::Value::String(super::codec::encode_lower_hex(digest.as_bytes()));
        serde_json::to_vec(&env).expect("serialize")
    };
    assert!(matches!(
        cache.verify_envelope_bytes(&base_meta.cache_key(), &raw_bad_digest),
        Err(SnapshotCacheMiss::InconsistentMetadata { .. })
    ));

    // 4. `CachedIndexCatalog::build` computes matching digest & sorts elements deterministically.
    let mut elems_rev = base_meta.index_catalog.elements.clone();
    elems_rev.reverse();
    let rebuilt_catalog = CachedIndexCatalog::build(
        base_meta.index_catalog.embedding_model_id.clone(),
        base_meta.index_catalog.element_count,
        base_meta.index_catalog.dense_vector_count,
        elems_rev,
    )
    .expect("rebuilt catalog");
    assert_eq!(rebuilt_catalog, base_meta.index_catalog);

    // 5. Invalidate single entry & tenant directory safely.
    let key = base_meta.cache_key();
    cache.store(&base_meta).expect("store valid");
    assert!(cache.invalidate(&key).expect("invalidate present"));
    assert!(!cache.invalidate(&key).expect("invalidate absent"));
    assert_eq!(
        cache.load(&key),
        Err(SnapshotCacheError::Miss(SnapshotCacheMiss::NotFound))
    );

    cache.store(&base_meta).expect("re-store valid");
    let removed = cache
        .invalidate_tenant(&key.tenant_id)
        .expect("invalidate tenant");
    assert_eq!(removed, 1);
    assert_eq!(
        cache
            .invalidate_tenant(&key.tenant_id)
            .expect("empty tenant"),
        0
    );
}

proptest! {
    // spec: OPS-054, INV-09
    #[test]
    fn prop_snapshot_cache_key_digest_is_collision_free_across_dimensions(
        t1 in "[a-z][a-z0-9_-]{1,12}",
        t2 in "[a-z][a-z0-9_-]{1,12}",
        v1 in 1_u32..16,
        v2 in 1_u32..16,
        h1 in any::<[u8; 32]>(),
        h2 in any::<[u8; 32]>(),
        m1 in prop::option::of("[a-z0-9@._-]{0,24}"),
        m2 in prop::option::of("[a-z0-9@._-]{0,24}"),
    ) {
        let k1 = SnapshotCacheKey::new(
            TenantId::new(&t1).expect("t1"),
            v1,
            h1,
            m1,
        );
        let k2 = SnapshotCacheKey::new(
            TenantId::new(&t2).expect("t2"),
            v2,
            h2,
            m2,
        );
        if k1 != k2 {
            prop_assert_ne!(k1.digest(), k2.digest());
        } else {
            prop_assert_eq!(k1.digest(), k2.digest());
        }
    }
}
