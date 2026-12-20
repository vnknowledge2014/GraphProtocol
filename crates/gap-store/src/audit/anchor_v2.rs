//! Store-side BLAKE3 epoch Merkle trees, persistent `tenant_salt`, `auditChainCommitment`,
//! and additive `.gap/audit.db` `AuditAnchorV2` persistence (`REC-004`, `REC-008`, `INV-09`, `SEC-090`).

use gap_core::clock::Timestamp;
use rusqlite::{Connection, OptionalExtension, params};
use uuid::Uuid;

use crate::audit::AuditChain;
use crate::audit::canonical::chain_storage_key;
use crate::error::StoreError;
use crate::sqlite::map_sqlite_err;

/// Compact BLAKE3 Merkle inclusion proof generated from an anchored audit epoch (`REC-004`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MerkleEpochProof {
    /// 0-based index of the leaf within `[epoch_start_seq ..= head_seq]`.
    pub leaf_index: u64,
    /// 32-byte BLAKE3 Merkle root.
    pub root: [u8; 32],
    /// Sibling 32-byte digests ordered from leaf level to root.
    pub sibling_hashes: Vec<[u8; 32]>,
}

/// Unsigned epoch checkpoint prepared from `.gap/audit.db` for Ed25519 signing in `gap-sec` (`REC-004`, `REC-008`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedEpochCheckpoint {
    /// Internal storage chain key (`"system"` or `"tenant:<id>"`).
    pub chain_key: String,
    /// Keyed 32-byte BLAKE3 commitment `blake3(tenant_salt || chain_key)`.
    pub chain_commitment: [u8; 32],
    /// Explicit chain identifier (`None` when `pseudonymous_chain_id = true`).
    pub chain_id: Option<String>,
    /// First sequence number in this epoch (`prev_anchor_seq + 1`).
    pub epoch_start_seq: u64,
    /// Last sequence number in this epoch.
    pub head_seq: u64,
    /// Audit record hash at `head_seq`.
    pub head_hash: [u8; 32],
    /// 32-byte BLAKE3 Merkle root over `[epoch_start_seq ..= head_seq]`.
    pub epoch_merkle_root: [u8; 32],
}

/// Signed `AuditAnchor` v2 row persisted in `.gap/audit.db` (`REC-004`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredAnchorV2 {
    /// Internal storage chain key.
    pub chain_key: String,
    /// Keyed 32-byte BLAKE3 chain commitment.
    pub chain_commitment: [u8; 32],
    /// Explicit chain identifier (`None` when `pseudonymous_chain_id = true`).
    pub chain_id: Option<String>,
    /// First sequence number in this epoch.
    pub epoch_start_seq: u64,
    /// Last sequence number in this epoch.
    pub head_seq: u64,
    /// Audit record hash at `head_seq`.
    pub head_hash: [u8; 32],
    /// 32-byte BLAKE3 Merkle root over `[epoch_start_seq ..= head_seq]`.
    pub epoch_merkle_root: [u8; 32],
    /// Anchor timestamp (`UTC`).
    pub anchored_at: Timestamp,
    /// Signing key identifier.
    pub key_id: String,
    /// Base64-encoded Ed25519 signature over `"gap.audit.anchor.v2:" || JCS(...)`.
    pub anchor_signature_b64: String,
}

/// Anchored checkpoint together with an `O(log W)` inclusion proof for a specific sequence number (`REC-004`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredAnchorInclusion {
    /// Covering signed anchor checkpoint.
    pub anchor: StoredAnchorV2,
    /// 0-based leaf index (`seq - anchor.epoch_start_seq`).
    pub leaf_index: u64,
    /// Sibling 32-byte digests ordered from leaf level to root.
    pub sibling_hashes: Vec<[u8; 32]>,
}

/// Maximum number of audit leaves loaded into memory for a single epoch checkpoint or inclusion proof.
pub const MAX_EPOCH_CHECKPOINT_LEAVES: usize = 65_536;

// Matches `gap_sec::audit::merkle::hash_pair` (plain BLAKE3 over `left || right`, odd node promoted)
// to preserve cross-crate Merkle root and proof parity (`REC-004`).
fn hash_pair(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(left);
    hasher.update(right);
    *hasher.finalize().as_bytes()
}

/// Computes `blake3(tenant_salt || chain_key)` (`REC-008`).
#[must_use]
pub fn compute_chain_commitment(tenant_salt: &[u8; 32], chain_key: &str) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(tenant_salt);
    hasher.update(chain_key.as_bytes());
    *hasher.finalize().as_bytes()
}

/// Computes the BLAKE3 binary Merkle root over `leaf_hashes` (odd trailing node promoted unchanged).
///
/// # Errors
///
/// Returns [`StoreError::Invalid`] if `leaf_hashes` is empty.
pub fn build_epoch_merkle_root(leaf_hashes: &[[u8; 32]]) -> Result<[u8; 32], StoreError> {
    if leaf_hashes.is_empty() {
        return Err(StoreError::Invalid {
            field: "leaf_hashes",
            reason: "merkle tree requires at least one leaf",
        });
    }
    let mut level = leaf_hashes.to_vec();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        let mut pos = 0;
        while pos < level.len() {
            if pos + 1 < level.len() {
                next.push(hash_pair(&level[pos], &level[pos + 1]));
            } else {
                next.push(level[pos]);
            }
            pos += 2;
        }
        level = next;
    }
    Ok(level[0])
}

/// Computes the BLAKE3 binary Merkle root and inclusion proof for `leaf_index`.
///
/// # Errors
///
/// Returns [`StoreError::Invalid`] if `leaf_hashes` is empty or `leaf_index` is out of bounds.
pub fn build_epoch_merkle_proof(
    leaf_hashes: &[[u8; 32]],
    leaf_index: usize,
) -> Result<MerkleEpochProof, StoreError> {
    if leaf_hashes.is_empty() {
        return Err(StoreError::Invalid {
            field: "leaf_hashes",
            reason: "merkle tree requires at least one leaf",
        });
    }
    if leaf_index >= leaf_hashes.len() {
        return Err(StoreError::Invalid {
            field: "leaf_index",
            reason: "out of bounds for merkle epoch",
        });
    }

    let mut level = leaf_hashes.to_vec();
    let mut idx = leaf_index;
    let mut sibling_hashes = Vec::new();

    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        let mut pos = 0;
        while pos < level.len() {
            if pos + 1 < level.len() {
                let left = level[pos];
                let right = level[pos + 1];
                next.push(hash_pair(&left, &right));
                if idx == pos {
                    sibling_hashes.push(right);
                    idx = next.len() - 1;
                } else if idx == pos + 1 {
                    sibling_hashes.push(left);
                    idx = next.len() - 1;
                }
            } else {
                next.push(level[pos]);
                if idx == pos {
                    idx = next.len() - 1;
                }
            }
            pos += 2;
        }
        level = next;
    }

    let leaf_index_u64 = u64::try_from(leaf_index).map_err(|_| StoreError::QuotaExceeded)?;
    Ok(MerkleEpochProof {
        leaf_index: leaf_index_u64,
        root: level[0],
        sibling_hashes,
    })
}

/// Initializes additive `audit_chain_meta` and `audit_anchors_v2` tables in `.gap/audit.db`.
///
/// # Errors
///
/// Returns [`StoreError`] if SQLite DDL execution fails.
pub fn init_anchor_v2_schema(conn: &Connection) -> Result<(), StoreError> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS audit_chain_meta (
             chain_key TEXT PRIMARY KEY,
             tenant_salt BLOB NOT NULL,
             last_anchored_seq INTEGER NOT NULL DEFAULT 0
         );
         CREATE TABLE IF NOT EXISTS audit_anchors_v2 (
             chain_key TEXT NOT NULL,
             epoch_start_seq INTEGER NOT NULL,
             head_seq INTEGER NOT NULL,
             head_hash BLOB NOT NULL,
             epoch_merkle_root BLOB NOT NULL,
             chain_commitment BLOB NOT NULL,
             chain_id TEXT,
             anchored_at TEXT NOT NULL,
             key_id TEXT NOT NULL,
             anchor_signature_b64 TEXT NOT NULL,
             PRIMARY KEY (chain_key, head_seq)
         );
         CREATE INDEX IF NOT EXISTS idx_audit_anchors_v2_range
             ON audit_anchors_v2 (chain_key, epoch_start_seq, head_seq);",
    )
    .map_err(map_sqlite_err)
}

fn generate_random_salt_32() -> [u8; 32] {
    let u0 = Uuid::new_v4();
    let u1 = Uuid::new_v4();
    let mut salt = [0_u8; 32];
    salt[..16].copy_from_slice(u0.as_bytes());
    salt[16..].copy_from_slice(u1.as_bytes());
    salt
}

fn load_or_create_chain_meta(
    conn: &Connection,
    chain_key: &str,
) -> Result<([u8; 32], u64), StoreError> {
    let existing: Option<(Vec<u8>, i64)> = conn
        .query_row(
            "SELECT tenant_salt, last_anchored_seq FROM audit_chain_meta WHERE chain_key = ?1",
            params![chain_key],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(map_sqlite_err)?;

    if let Some((salt_blob, last_seq_i64)) = existing {
        let salt: [u8; 32] = salt_blob.try_into().map_err(|_| StoreError::Corrupt)?;
        let last_seq = u64::try_from(last_seq_i64).map_err(|_| StoreError::Corrupt)?;
        return Ok((salt, last_seq));
    }

    let fresh_salt = generate_random_salt_32();
    conn.execute(
        "INSERT OR IGNORE INTO audit_chain_meta (chain_key, tenant_salt, last_anchored_seq)
         VALUES (?1, ?2, 0)",
        params![chain_key, fresh_salt.as_slice()],
    )
    .map_err(map_sqlite_err)?;

    let row: (Vec<u8>, i64) = conn
        .query_row(
            "SELECT tenant_salt, last_anchored_seq FROM audit_chain_meta WHERE chain_key = ?1",
            params![chain_key],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(map_sqlite_err)?;
    let salt: [u8; 32] = row.0.try_into().map_err(|_| StoreError::Corrupt)?;
    let last_seq = u64::try_from(row.1).map_err(|_| StoreError::Corrupt)?;
    Ok((salt, last_seq))
}

/// Ensures `chain` has a persisted 32-byte `tenant_salt` and returns its `auditChainCommitment` (`REC-008`).
///
/// # Errors
///
/// Returns [`StoreError`] if database lookup or salt persistence fails.
pub fn ensure_chain_commitment(
    conn: &Connection,
    chain: &AuditChain,
) -> Result<[u8; 32], StoreError> {
    let chain_key = chain_storage_key(chain);
    let (salt, _) = load_or_create_chain_meta(conn, &chain_key)?;
    Ok(compute_chain_commitment(&salt, &chain_key))
}

/// Prepares an unsigned epoch checkpoint for all unanchored records on `chain` (`REC-004`, `REC-008`).
///
/// # Errors
///
/// Returns [`StoreError`] if audit rows are missing/corrupt or database queries fail.
pub fn prepare_epoch_checkpoint(
    conn: &Connection,
    chain: &AuditChain,
    pseudonymous_chain_id: bool,
) -> Result<Option<PreparedEpochCheckpoint>, StoreError> {
    prepare_epoch_checkpoint_with_limit(
        conn,
        chain,
        pseudonymous_chain_id,
        MAX_EPOCH_CHECKPOINT_LEAVES,
    )
}

fn prepare_epoch_checkpoint_with_limit(
    conn: &Connection,
    chain: &AuditChain,
    pseudonymous_chain_id: bool,
    max_leaves: usize,
) -> Result<Option<PreparedEpochCheckpoint>, StoreError> {
    let chain_key = chain_storage_key(chain);
    let (salt, last_anchored_seq) = load_or_create_chain_meta(conn, &chain_key)?;
    let last_i64 = i64::try_from(last_anchored_seq).map_err(|_| StoreError::QuotaExceeded)?;
    let limit_i64 = i64::try_from(max_leaves.max(1)).unwrap_or(i64::MAX);

    let mut stmt = conn
        .prepare(
            "SELECT seq, hash FROM audit WHERE chain_key = ?1 AND seq > ?2 ORDER BY seq ASC LIMIT ?3",
        )
        .map_err(map_sqlite_err)?;
    let rows = stmt
        .query_map(params![chain_key, last_i64, limit_i64], |r| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?))
        })
        .map_err(map_sqlite_err)?;

    let expected_start = last_anchored_seq
        .checked_add(1)
        .ok_or(StoreError::QuotaExceeded)?;
    let mut expected_seq = expected_start;
    let mut leaves: Vec<[u8; 32]> = Vec::new();
    let mut head_seq = last_anchored_seq;
    let mut head_hash = [0_u8; 32];

    for row_res in rows {
        let (seq_i64, hash_blob) = row_res.map_err(map_sqlite_err)?;
        let seq = u64::try_from(seq_i64).map_err(|_| StoreError::Corrupt)?;
        if seq != expected_seq {
            return Err(StoreError::Corrupt);
        }
        let hash: [u8; 32] = hash_blob.try_into().map_err(|_| StoreError::Corrupt)?;
        leaves.push(hash);
        head_seq = seq;
        head_hash = hash;
        expected_seq = expected_seq
            .checked_add(1)
            .ok_or(StoreError::QuotaExceeded)?;
    }

    if leaves.is_empty() {
        return Ok(None);
    }

    let epoch_merkle_root = build_epoch_merkle_root(&leaves)?;
    let chain_commitment = compute_chain_commitment(&salt, &chain_key);
    let chain_id = if pseudonymous_chain_id {
        None
    } else {
        Some(chain_key.clone())
    };

    Ok(Some(PreparedEpochCheckpoint {
        chain_key,
        chain_commitment,
        chain_id,
        epoch_start_seq: expected_start,
        head_seq,
        head_hash,
        epoch_merkle_root,
    }))
}

/// Persists a signed [`StoredAnchorV2`] and advances `last_anchored_seq` atomically (`REC-004`).
///
/// # Errors
///
/// Returns [`StoreError::Invalid`], [`StoreError::Conflict`], or [`StoreError::Backend`] on failure.
pub fn commit_signed_anchor_v2(
    conn: &mut Connection,
    anchor: &StoredAnchorV2,
) -> Result<(), StoreError> {
    if anchor.epoch_start_seq == 0 || anchor.epoch_start_seq > anchor.head_seq {
        return Err(StoreError::Invalid {
            field: "epoch_start_seq",
            reason: "must be >= 1 and <= head_seq",
        });
    }
    if anchor.key_id.trim().is_empty() || anchor.anchor_signature_b64.trim().is_empty() {
        return Err(StoreError::Invalid {
            field: "anchor_signature_b64",
            reason: "key_id and anchor_signature_b64 must be non-empty",
        });
    }

    let start_i64 = i64::try_from(anchor.epoch_start_seq).map_err(|_| StoreError::QuotaExceeded)?;
    let head_i64 = i64::try_from(anchor.head_seq).map_err(|_| StoreError::QuotaExceeded)?;

    let tx = conn.transaction().map_err(map_sqlite_err)?;
    let (_, last_anchored_seq) = load_or_create_chain_meta(&tx, &anchor.chain_key)?;
    let expected_start = last_anchored_seq
        .checked_add(1)
        .ok_or(StoreError::QuotaExceeded)?;
    if anchor.epoch_start_seq != expected_start {
        return Err(StoreError::Conflict);
    }

    tx.execute(
        "INSERT INTO audit_anchors_v2 (
             chain_key, epoch_start_seq, head_seq, head_hash, epoch_merkle_root,
             chain_commitment, chain_id, anchored_at, key_id, anchor_signature_b64
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        params![
            anchor.chain_key,
            start_i64,
            head_i64,
            anchor.head_hash.as_slice(),
            anchor.epoch_merkle_root.as_slice(),
            anchor.chain_commitment.as_slice(),
            anchor.chain_id,
            anchor.anchored_at.to_string(),
            anchor.key_id,
            anchor.anchor_signature_b64,
        ],
    )
    .map_err(map_sqlite_err)?;

    tx.execute(
        "UPDATE audit_chain_meta SET last_anchored_seq = ?2 WHERE chain_key = ?1",
        params![anchor.chain_key, head_i64],
    )
    .map_err(map_sqlite_err)?;

    tx.commit().map_err(map_sqlite_err)?;
    Ok(())
}

/// Computes the covering [`StoredAnchorInclusion`] for `seq` on `chain` if already anchored (`REC-004`).
///
/// # Errors
///
/// Returns [`StoreError`] if `seq == 0`, persisted rows are corrupt, or SQLite queries fail.
pub fn inclusion_proof_for_seq(
    conn: &Connection,
    chain: &AuditChain,
    seq: u64,
) -> Result<Option<StoredAnchorInclusion>, StoreError> {
    if seq == 0 {
        return Err(StoreError::Invalid {
            field: "seq",
            reason: "audit sequence numbers are 1-based",
        });
    }
    let chain_key = chain_storage_key(chain);
    let seq_i64 = i64::try_from(seq).map_err(|_| StoreError::QuotaExceeded)?;

    struct RawAnchorV2Row {
        start_i64: i64,
        head_i64: i64,
        head_blob: Vec<u8>,
        root_blob: Vec<u8>,
        comm_blob: Vec<u8>,
        chain_id: Option<String>,
        anchored_raw: String,
        key_id: String,
        sig_b64: String,
    }

    let row: Option<RawAnchorV2Row> = conn
        .query_row(
            "SELECT epoch_start_seq, head_seq, head_hash, epoch_merkle_root,
                    chain_commitment, chain_id, anchored_at, key_id, anchor_signature_b64
             FROM audit_anchors_v2
             WHERE chain_key = ?1 AND epoch_start_seq <= ?2 AND head_seq >= ?2
             ORDER BY head_seq ASC
             LIMIT 1",
            params![chain_key, seq_i64],
            |r| {
                Ok(RawAnchorV2Row {
                    start_i64: r.get(0)?,
                    head_i64: r.get(1)?,
                    head_blob: r.get(2)?,
                    root_blob: r.get(3)?,
                    comm_blob: r.get(4)?,
                    chain_id: r.get(5)?,
                    anchored_raw: r.get(6)?,
                    key_id: r.get(7)?,
                    sig_b64: r.get(8)?,
                })
            },
        )
        .optional()
        .map_err(map_sqlite_err)?;

    let Some(RawAnchorV2Row {
        start_i64,
        head_i64,
        head_blob,
        root_blob,
        comm_blob,
        chain_id,
        anchored_raw,
        key_id,
        sig_b64,
    }) = row
    else {
        return Ok(None);
    };

    let epoch_start_seq = u64::try_from(start_i64).map_err(|_| StoreError::Corrupt)?;
    let head_seq = u64::try_from(head_i64).map_err(|_| StoreError::Corrupt)?;
    if seq < epoch_start_seq || seq > head_seq {
        return Err(StoreError::Corrupt);
    }
    let head_hash: [u8; 32] = head_blob.try_into().map_err(|_| StoreError::Corrupt)?;
    let epoch_merkle_root: [u8; 32] = root_blob.try_into().map_err(|_| StoreError::Corrupt)?;
    let chain_commitment: [u8; 32] = comm_blob.try_into().map_err(|_| StoreError::Corrupt)?;
    let anchored_at: Timestamp = anchored_raw.parse().map_err(|_| StoreError::Corrupt)?;

    let expected_len =
        usize::try_from(head_seq - epoch_start_seq + 1).map_err(|_| StoreError::QuotaExceeded)?;
    if expected_len > MAX_EPOCH_CHECKPOINT_LEAVES {
        return Err(StoreError::QuotaExceeded);
    }

    let mut stmt = conn
        .prepare(
            "SELECT seq, hash FROM audit
             WHERE chain_key = ?1 AND seq >= ?2 AND seq <= ?3
             ORDER BY seq ASC",
        )
        .map_err(map_sqlite_err)?;
    let leaf_rows = stmt
        .query_map(params![chain_key, start_i64, head_i64], |r| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?))
        })
        .map_err(map_sqlite_err)?;

    let mut leaves = Vec::with_capacity(expected_len);
    let mut expected = epoch_start_seq;
    for r in leaf_rows {
        let (s_i64, h_blob) = r.map_err(map_sqlite_err)?;
        let s = u64::try_from(s_i64).map_err(|_| StoreError::Corrupt)?;
        if s != expected {
            return Err(StoreError::Corrupt);
        }
        let h: [u8; 32] = h_blob.try_into().map_err(|_| StoreError::Corrupt)?;
        leaves.push(h);
        expected = expected.checked_add(1).ok_or(StoreError::Corrupt)?;
    }

    if leaves.len() != expected_len {
        return Err(StoreError::Corrupt);
    }
    let leaf_index =
        usize::try_from(seq - epoch_start_seq).map_err(|_| StoreError::QuotaExceeded)?;
    let proof = build_epoch_merkle_proof(&leaves, leaf_index)?;
    if proof.root != epoch_merkle_root {
        return Err(StoreError::Corrupt);
    }

    Ok(Some(StoredAnchorInclusion {
        anchor: StoredAnchorV2 {
            chain_key,
            chain_commitment,
            chain_id,
            epoch_start_seq,
            head_seq,
            head_hash,
            epoch_merkle_root,
            anchored_at,
            key_id,
            anchor_signature_b64: sig_b64,
        },
        leaf_index: proof.leaf_index,
        sibling_hashes: proof.sibling_hashes,
    }))
}

#[cfg(test)]
mod tests {
    use gap_core::clock::Timestamp;
    use gap_core::ids::TenantId;
    use rusqlite::Connection;
    use tempfile::tempdir;

    use crate::audit::{AuditChain, AuditEntry, AuditLog, SqliteAuditConfig, SqliteAuditLog};

    use super::*;

    fn entry(ts_ms: i64, op: &str) -> AuditEntry {
        AuditEntry {
            ts: Timestamp::from_unix_millis(ts_ms).expect("ts"),
            actor_chain: vec!["agent:planner".to_owned()],
            action: op.to_owned(),
            resource: "crm.Order/1".to_owned(),
            decision: "ALLOW".to_owned(),
            details_json: "{}".to_owned(),
        }
    }

    // spec: REC-004, REC-008, INV-09, SEC-090
    #[test]
    fn epoch_merkle_odd_promotion_tenant_salt_and_multi_epoch_persistence() {
        let dir = tempdir().expect("tempdir");
        let db_path = dir.path().join("audit.db");

        // Simulate a 1.0 `.gap/audit.db` with only the 11-column `audit` table first.
        {
            let conn = Connection::open(&db_path).expect("open raw");
            conn.execute_batch(
                "CREATE TABLE audit (
                    chain_key TEXT NOT NULL,
                    seq INTEGER NOT NULL,
                    ts_unix_nanos TEXT NOT NULL,
                    actor_chain_json TEXT NOT NULL,
                    action TEXT NOT NULL,
                    resource TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    details_json TEXT NOT NULL,
                    prev_hash BLOB NOT NULL,
                    hash BLOB NOT NULL,
                    event_class TEXT NOT NULL,
                    PRIMARY KEY (chain_key, seq)
                );",
            )
            .expect("create v1 table");
        }

        let log = SqliteAuditLog::open(SqliteAuditConfig::file(&db_path)).expect("open");
        let acme = TenantId::new("acme").expect("acme").scope();
        let beta = TenantId::new("beta").expect("beta").scope();
        let chain_a = AuditChain::Tenant(acme);
        let chain_b = AuditChain::Tenant(beta);

        for i in 1..=5_i64 {
            log.append_chain(&chain_a, &entry(i * 1000, "mutate.a"))
                .expect("append a");
        }
        for i in 1..=3_i64 {
            log.append_chain(&chain_b, &entry(i * 1000, "mutate.b"))
                .expect("append b");
        }

        let conn = Connection::open(&db_path).expect("reopen");
        init_anchor_v2_schema(&conn).expect("init v2 schema");
        let comm_a1 = ensure_chain_commitment(&conn, &chain_a).expect("comm a1");
        let comm_a2 = ensure_chain_commitment(&conn, &chain_a).expect("comm a2");
        let comm_b = ensure_chain_commitment(&conn, &chain_b).expect("comm b");
        assert_eq!(comm_a1, comm_a2);
        assert_ne!(comm_a1, comm_b);

        let cp1 = prepare_epoch_checkpoint(&conn, &chain_a, true)
            .expect("prep 1")
            .expect("some cp1");
        assert_eq!(cp1.epoch_start_seq, 1);
        assert_eq!(cp1.head_seq, 5);
        assert_eq!(cp1.chain_id, None);
        assert_eq!(cp1.chain_commitment, comm_a1);

        let mut rw = Connection::open(&db_path).expect("rw");
        commit_signed_anchor_v2(
            &mut rw,
            &StoredAnchorV2 {
                chain_key: cp1.chain_key.clone(),
                chain_commitment: cp1.chain_commitment,
                chain_id: cp1.chain_id.clone(),
                epoch_start_seq: cp1.epoch_start_seq,
                head_seq: cp1.head_seq,
                head_hash: cp1.head_hash,
                epoch_merkle_root: cp1.epoch_merkle_root,
                anchored_at: Timestamp::from_unix_millis(10_000).expect("ts"),
                key_id: "gw-k1".to_owned(),
                anchor_signature_b64: "c2ln".to_owned(),
            },
        )
        .expect("commit 1");

        let inc = inclusion_proof_for_seq(&conn, &chain_a, 3)
            .expect("inc query")
            .expect("some inc");
        assert_eq!(inc.leaf_index, 2);
        assert_eq!(inc.anchor.head_seq, 5);

        // Append 2 more records -> second epoch starts at seq 6..=7.
        for i in 6..=7_i64 {
            log.append_chain(&chain_a, &entry(i * 1000, "mutate.a"))
                .expect("append a2");
        }
        let cp2 = prepare_epoch_checkpoint(&conn, &chain_a, false)
            .expect("prep 2")
            .expect("some cp2");
        assert_eq!(cp2.epoch_start_seq, 6);
        assert_eq!(cp2.head_seq, 7);
        assert_eq!(cp2.chain_id.as_deref(), Some("tenant:acme"));
    }

    // spec: REC-004
    #[test]
    fn epoch_checkpoint_chunks_and_inclusion_proof_enforces_max_leaves() {
        let dir = tempdir().expect("tempdir");
        let db_path = dir.path().join("audit_chunk.db");
        let log = SqliteAuditLog::open(SqliteAuditConfig::file(&db_path)).expect("open");
        let chain = AuditChain::System;
        for i in 1..=5_i64 {
            log.append_chain(&chain, &entry(i * 1000, "evt"))
                .expect("append");
        }
        let mut conn = Connection::open(&db_path).expect("reopen");
        init_anchor_v2_schema(&conn).expect("schema");

        // Chunk size 2 anchors seq 1..=2 first, then seq 3..=4.
        let cp1 = prepare_epoch_checkpoint_with_limit(&conn, &chain, false, 2)
            .expect("prep 1")
            .expect("some cp1");
        assert_eq!((cp1.epoch_start_seq, cp1.head_seq), (1, 2));
        commit_signed_anchor_v2(
            &mut conn,
            &StoredAnchorV2 {
                chain_key: cp1.chain_key,
                chain_commitment: cp1.chain_commitment,
                chain_id: cp1.chain_id,
                epoch_start_seq: cp1.epoch_start_seq,
                head_seq: cp1.head_seq,
                head_hash: cp1.head_hash,
                epoch_merkle_root: cp1.epoch_merkle_root,
                anchored_at: Timestamp::from_unix_millis(10_000).expect("ts"),
                key_id: "gw-k1".to_owned(),
                anchor_signature_b64: "c2ln".to_owned(),
            },
        )
        .expect("commit 1");
        let cp2 = prepare_epoch_checkpoint_with_limit(&conn, &chain, false, 2)
            .expect("prep 2")
            .expect("some cp2");
        assert_eq!((cp2.epoch_start_seq, cp2.head_seq), (3, 4));

        // Synthetic oversized anchor row must be rejected by inclusion_proof_for_seq.
        let oversized_head = i64::try_from(MAX_EPOCH_CHECKPOINT_LEAVES + 100).expect("fit i64");
        let valid_ts = Timestamp::from_unix_millis(10_000).expect("ts").to_string();
        conn.execute(
            "INSERT INTO audit_anchors_v2 (
                chain_key, epoch_start_seq, head_seq, head_hash, epoch_merkle_root,
                chain_commitment, chain_id, anchored_at, key_id, anchor_signature_b64
             ) VALUES ('system', 100, ?1, ?2, ?2, ?2, 'system', ?3, 'k', 'sig')",
            params![oversized_head, [0_u8; 32].as_slice(), valid_ts],
        )
        .expect("insert oversized");
        let err = inclusion_proof_for_seq(&conn, &chain, 100)
            .expect_err("oversized epoch must be rejected");
        assert_eq!(err, StoreError::QuotaExceeded);
    }
}
