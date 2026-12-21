//! SQLite WAL-backed durable [`IdempotencyStore`] partitioned by `(tenant, key)` (`RUN-072`, `INV-09`).

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use gap_core::clock::{Clock, SystemClock, Timestamp};
use gap_core::filters::{RotatingNegativeShield, ShieldStats};
use gap_core::ids::TenantScope;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};

use crate::error::StoreError;
use crate::sqlite::{
    DEFAULT_BUSY_TIMEOUT_MS, ensure_private_parent_dir, lock_unpoisoned, map_sqlite_err,
    precreate_private_file_0600, secure_sqlite_file_permissions,
};

use super::{
    IdempotencyOutcome, IdempotencyRecord, IdempotencyStatus, IdempotencyStore,
    validate_idempotency_key,
};

const IDEMPOTENCY_SCHEMA_SQL: &str = "
CREATE TABLE IF NOT EXISTS idempotency_keys (
    tenant TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_hash BLOB NOT NULL,
    status TEXT NOT NULL,
    result_ref TEXT,
    expires_at_rfc3339 TEXT NOT NULL,
    expires_at_ms INTEGER NOT NULL,
    PRIMARY KEY (tenant, idempotency_key)
) WITHOUT ROWID;

CREATE INDEX IF NOT EXISTS idx_idempotency_tenant_expiry
    ON idempotency_keys (tenant, expires_at_ms);
";

/// Default per-window capacity for the embedded [`RotatingNegativeShield`] (`OPT-012`).
const DEFAULT_SHIELD_CAPACITY: usize = 65_536;

/// Default false-positive probability for the embedded [`RotatingNegativeShield`] (`OPT-012`).
const DEFAULT_SHIELD_FPR: f64 = 0.01;

/// SQLite WAL + `synchronous = FULL` durable [`IdempotencyStore`] fronted by a dual-window
/// [`RotatingNegativeShield`] (`RUN-072`, `OPT-001`, `OPT-012`, `INV-09`).
#[derive(Debug)]
pub struct SqliteIdempotencyStore {
    conn: Mutex<Connection>,
    clock: Arc<dyn Clock>,
    shield: RotatingNegativeShield,
}

/// Encodes `(tenant, idempotency_key)` using length-prefixed framing to eliminate cross-tenant
/// delimiter collisions (`INV-09`, `OPT-001`, `OPT-012`).
fn canonical_shield_key_strs(tenant: &str, key: &str) -> Vec<u8> {
    let t_bytes = tenant.as_bytes();
    let k_bytes = key.as_bytes();
    let mut out = Vec::with_capacity(16 + t_bytes.len() + k_bytes.len());
    out.extend_from_slice(&(t_bytes.len() as u64).to_le_bytes());
    out.extend_from_slice(t_bytes);
    out.extend_from_slice(&(k_bytes.len() as u64).to_le_bytes());
    out.extend_from_slice(k_bytes);
    out
}

fn load_active_shield_keys(conn: &Connection, now_ms: i64) -> Result<Vec<Vec<u8>>, StoreError> {
    let mut stmt = conn
        .prepare(
            "SELECT tenant, idempotency_key
             FROM idempotency_keys
             WHERE expires_at_ms > ?1",
        )
        .map_err(map_sqlite_err)?;
    let rows = stmt
        .query_map(params![now_ms], |row| {
            let tenant: String = row.get(0)?;
            let key: String = row.get(1)?;
            Ok(canonical_shield_key_strs(&tenant, &key))
        })
        .map_err(map_sqlite_err)?;
    let mut active = Vec::new();
    for row in rows {
        active.push(row.map_err(map_sqlite_err)?);
    }
    Ok(active)
}

fn build_prewarmed_shield(
    conn: &Connection,
    now_ms: i64,
) -> Result<RotatingNegativeShield, StoreError> {
    let active = load_active_shield_keys(conn, now_ms)?;
    let capacity = active.len().saturating_mul(2).max(DEFAULT_SHIELD_CAPACITY);
    let shield = RotatingNegativeShield::new(capacity, DEFAULT_SHIELD_FPR);
    for key in &active {
        shield.insert_bytes(key);
    }
    Ok(shield)
}

impl SqliteIdempotencyStore {
    /// Opens or initializes a WAL-mode SQLite idempotency database at `path` using [`SystemClock`].
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if opening or configuring SQLite fails.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        Self::open_with_clock(path, Arc::new(SystemClock))
    }

    /// Opens or initializes a WAL-mode SQLite idempotency database at `path` with custom `clock`,
    /// pre-warming the negative shield from all active unexpired rows (`OPT-012`).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if opening or configuring SQLite fails.
    pub fn open_with_clock(
        path: impl AsRef<Path>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, StoreError> {
        let path = path.as_ref();
        ensure_private_parent_dir(path)?;
        precreate_private_file_0600(path)?;
        let conn = Connection::open(path).map_err(map_sqlite_err)?;
        configure_file_connection(&conn)?;
        conn.execute_batch(IDEMPOTENCY_SCHEMA_SQL)
            .map_err(map_sqlite_err)?;
        secure_sqlite_file_permissions(path)?;
        let shield = build_prewarmed_shield(&conn, clock.now_timestamp().unix_millis())?;
        Ok(Self {
            conn: Mutex::new(conn),
            clock,
            shield,
        })
    }

    /// Creates an in-memory SQLite idempotency store for tests using [`SystemClock`].
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if initialization fails.
    pub fn open_in_memory() -> Result<Self, StoreError> {
        Self::open_in_memory_with_clock(Arc::new(SystemClock))
    }

    /// Creates an in-memory SQLite idempotency store with custom `clock` for deterministic TTL tests.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if initialization fails.
    pub fn open_in_memory_with_clock(clock: Arc<dyn Clock>) -> Result<Self, StoreError> {
        let conn = Connection::open_in_memory().map_err(map_sqlite_err)?;
        conn.busy_timeout(Duration::from_millis(u64::from(DEFAULT_BUSY_TIMEOUT_MS)))
            .map_err(map_sqlite_err)?;
        conn.execute_batch(
            "PRAGMA trusted_schema = OFF;
             PRAGMA cell_size_check = ON;
             PRAGMA foreign_keys = ON;
             PRAGMA synchronous = FULL;",
        )
        .map_err(map_sqlite_err)?;
        conn.execute_batch(IDEMPOTENCY_SCHEMA_SQL)
            .map_err(map_sqlite_err)?;
        let shield = build_prewarmed_shield(&conn, clock.now_timestamp().unix_millis())?;
        Ok(Self {
            conn: Mutex::new(conn),
            clock,
            shield,
        })
    }

    /// Returns a snapshot of [`RotatingNegativeShield`] bypass/hit counters and memory footprint.
    #[must_use]
    pub fn shield_stats(&self) -> ShieldStats {
        self.shield.stats()
    }

    /// Safely rotates the negative shield window without ever dropping unexpired keys (`OPT-001`,
    /// `OPT-012`).
    ///
    /// Holds the SQLite connection lock while rotating and re-seeding every currently unexpired
    /// row into the fresh `current` window so concurrent `get()` calls see 0% false negatives
    /// across `current || previous` at every instant. If reading SQLite fails, rotation is skipped
    /// to preserve 0% false negatives.
    pub fn rotate_shield(&self) {
        let conn = lock_unpoisoned(&self.conn);
        let now_ms = self.clock.now_timestamp().unix_millis();
        let active = match load_active_shield_keys(&conn, now_ms) {
            Ok(keys) => keys,
            Err(err) => {
                tracing::warn!(error = %err, "skipping idempotency shield rotation to preserve 0% FN");
                return;
            }
        };
        self.shield.rotate_window();
        for key in &active {
            self.shield.insert_bytes(key);
        }
    }
}

fn configure_file_connection(conn: &Connection) -> Result<(), StoreError> {
    conn.busy_timeout(Duration::from_millis(u64::from(DEFAULT_BUSY_TIMEOUT_MS)))
        .map_err(map_sqlite_err)?;
    conn.execute_batch(
        "PRAGMA trusted_schema = OFF;
         PRAGMA cell_size_check = ON;
         PRAGMA foreign_keys = ON;",
    )
    .map_err(map_sqlite_err)?;
    let mode: String = conn
        .query_row("PRAGMA journal_mode = WAL;", [], |row| row.get(0))
        .map_err(map_sqlite_err)?;
    if !mode.eq_ignore_ascii_case("wal") {
        return Err(StoreError::Backend);
    }
    conn.execute_batch("PRAGMA synchronous = FULL;")
        .map_err(map_sqlite_err)?;
    Ok(())
}

fn decode_hash(blob: Vec<u8>) -> Result<[u8; 32], StoreError> {
    blob.try_into().map_err(|_| StoreError::Corrupt)
}

fn decode_timestamp(rfc3339: &str) -> Result<Timestamp, StoreError> {
    rfc3339.parse().map_err(|_| StoreError::Corrupt)
}

impl IdempotencyStore for SqliteIdempotencyStore {
    fn check_or_reserve(
        &self,
        tenant: &TenantScope,
        key: &str,
        request_hash: [u8; 32],
        expires_at: Timestamp,
    ) -> Result<IdempotencyOutcome, StoreError> {
        validate_idempotency_key(key)?;
        let now = self.clock.now_timestamp();
        let now_ms = now.unix_millis();
        let tenant_str = tenant.tenant().as_str();
        let shield_key = canonical_shield_key_strs(tenant_str, key);
        let maybe_present = self.shield.might_contain_bytes(&shield_key);

        let mut conn = lock_unpoisoned(&self.conn);
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_sqlite_err)?;

        // Fast path (`OPT-012`): when the negative shield proves absence, skip the redundant
        // pre-insert SELECT probe and attempt atomic INSERT OR IGNORE. If `changes == 0` (e.g.
        // expired row still on disk or concurrent winner), fall through to exact SELECT.
        if !maybe_present && expires_at > now {
            let expires_rfc3339 = expires_at.to_string();
            let expires_ms = expires_at.unix_millis();
            let inserted = tx
                .execute(
                    "INSERT OR IGNORE INTO idempotency_keys (
                        tenant, idempotency_key, request_hash, status, result_ref,
                        expires_at_rfc3339, expires_at_ms
                     ) VALUES (?1, ?2, ?3, ?4, NULL, ?5, ?6)",
                    params![
                        tenant_str,
                        key,
                        request_hash.as_slice(),
                        IdempotencyStatus::InProgress.as_str(),
                        expires_rfc3339,
                        expires_ms,
                    ],
                )
                .map_err(map_sqlite_err)?;
            if inserted == 1 {
                // Insert into shield BEFORE commit so any reader seeing the committed row is
                // guaranteed to observe it in the shield (0% FN).
                self.shield.insert_bytes(&shield_key);
                tx.commit().map_err(map_sqlite_err)?;
                return Ok(IdempotencyOutcome::Reserved);
            }
        }

        let existing: Option<(Vec<u8>, String, Option<String>, i64)> = tx
            .query_row(
                "SELECT request_hash, status, result_ref, expires_at_ms
                 FROM idempotency_keys
                 WHERE tenant = ?1 AND idempotency_key = ?2",
                params![tenant_str, key],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .optional()
            .map_err(map_sqlite_err)?;

        if let Some((hash_blob, status_raw, result_ref, expires_at_ms)) = existing
            && expires_at_ms > now_ms
        {
            let existing_hash = decode_hash(hash_blob)?;
            if existing_hash != request_hash {
                tx.commit().map_err(map_sqlite_err)?;
                return Ok(IdempotencyOutcome::Conflict);
            }
            let status =
                IdempotencyStatus::from_storage_str(&status_raw).ok_or(StoreError::Corrupt)?;
            match status {
                IdempotencyStatus::InProgress => {
                    tx.commit().map_err(map_sqlite_err)?;
                    return Ok(IdempotencyOutcome::InProgress);
                }
                IdempotencyStatus::Completed => {
                    tx.commit().map_err(map_sqlite_err)?;
                    return Ok(IdempotencyOutcome::Replay { result_ref });
                }
                IdempotencyStatus::Failed => {
                    if expires_at <= now {
                        return Err(StoreError::Invalid {
                            field: "expires_at",
                            reason: "must be in the future",
                        });
                    }
                    let changed = tx
                        .execute(
                            "UPDATE idempotency_keys
                             SET status = ?1, result_ref = NULL, expires_at_rfc3339 = ?2, expires_at_ms = ?3
                             WHERE tenant = ?4 AND idempotency_key = ?5 AND status = ?6 AND request_hash = ?7",
                            params![
                                IdempotencyStatus::InProgress.as_str(),
                                expires_at.to_string(),
                                expires_at.unix_millis(),
                                tenant_str,
                                key,
                                IdempotencyStatus::Failed.as_str(),
                                request_hash.as_slice(),
                            ],
                        )
                        .map_err(map_sqlite_err)?;
                    if changed != 1 {
                        return Err(StoreError::Conflict);
                    }
                    self.shield.insert_bytes(&shield_key);
                    tx.commit().map_err(map_sqlite_err)?;
                    return Ok(IdempotencyOutcome::Reserved);
                }
            }
        }

        if expires_at <= now {
            return Err(StoreError::Invalid {
                field: "expires_at",
                reason: "must be in the future",
            });
        }

        let expires_rfc3339 = expires_at.to_string();
        let expires_ms = expires_at.unix_millis();
        tx.execute(
            "INSERT INTO idempotency_keys (
                tenant, idempotency_key, request_hash, status, result_ref,
                expires_at_rfc3339, expires_at_ms
             ) VALUES (?1, ?2, ?3, ?4, NULL, ?5, ?6)
             ON CONFLICT (tenant, idempotency_key) DO UPDATE SET
                request_hash = excluded.request_hash,
                status = excluded.status,
                result_ref = NULL,
                expires_at_rfc3339 = excluded.expires_at_rfc3339,
                expires_at_ms = excluded.expires_at_ms",
            params![
                tenant_str,
                key,
                request_hash.as_slice(),
                IdempotencyStatus::InProgress.as_str(),
                expires_rfc3339,
                expires_ms,
            ],
        )
        .map_err(map_sqlite_err)?;
        self.shield.insert_bytes(&shield_key);
        tx.commit().map_err(map_sqlite_err)?;
        Ok(IdempotencyOutcome::Reserved)
    }

    fn complete(
        &self,
        tenant: &TenantScope,
        key: &str,
        request_hash: [u8; 32],
        result_ref: Option<&str>,
    ) -> Result<(), StoreError> {
        validate_idempotency_key(key)?;
        let now_ms = self.clock.now_timestamp().unix_millis();
        let tenant_str = tenant.tenant().as_str();

        let mut conn = lock_unpoisoned(&self.conn);
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_sqlite_err)?;

        let existing: Option<(Vec<u8>, String, i64)> = tx
            .query_row(
                "SELECT request_hash, status, expires_at_ms
                 FROM idempotency_keys
                 WHERE tenant = ?1 AND idempotency_key = ?2",
                params![tenant_str, key],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()
            .map_err(map_sqlite_err)?;

        let Some((hash_blob, status_raw, expires_ms)) = existing else {
            return Err(StoreError::NotFound);
        };
        if expires_ms <= now_ms {
            tx.execute(
                "DELETE FROM idempotency_keys WHERE tenant = ?1 AND idempotency_key = ?2",
                params![tenant_str, key],
            )
            .map_err(map_sqlite_err)?;
            tx.commit().map_err(map_sqlite_err)?;
            return Err(StoreError::NotFound);
        }

        let stored_hash = decode_hash(hash_blob)?;
        if stored_hash != request_hash {
            return Err(StoreError::Conflict);
        }
        let status = IdempotencyStatus::from_storage_str(&status_raw).ok_or(StoreError::Corrupt)?;
        if status != IdempotencyStatus::InProgress {
            return Err(StoreError::Conflict);
        }

        let changed = tx
            .execute(
                "UPDATE idempotency_keys
                 SET status = ?1, result_ref = ?2
                 WHERE tenant = ?3 AND idempotency_key = ?4 AND status = ?5 AND request_hash = ?6",
                params![
                    IdempotencyStatus::Completed.as_str(),
                    result_ref,
                    tenant_str,
                    key,
                    IdempotencyStatus::InProgress.as_str(),
                    request_hash.as_slice(),
                ],
            )
            .map_err(map_sqlite_err)?;
        if changed != 1 {
            return Err(StoreError::Conflict);
        }
        self.shield
            .insert_bytes(&canonical_shield_key_strs(tenant_str, key));
        tx.commit().map_err(map_sqlite_err)?;
        Ok(())
    }

    fn mark_failed(
        &self,
        tenant: &TenantScope,
        key: &str,
        request_hash: [u8; 32],
        result_ref: Option<&str>,
    ) -> Result<(), StoreError> {
        validate_idempotency_key(key)?;
        let now_ms = self.clock.now_timestamp().unix_millis();
        let tenant_str = tenant.tenant().as_str();

        let mut conn = lock_unpoisoned(&self.conn);
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_sqlite_err)?;

        let existing: Option<(Vec<u8>, String, i64)> = tx
            .query_row(
                "SELECT request_hash, status, expires_at_ms
                 FROM idempotency_keys
                 WHERE tenant = ?1 AND idempotency_key = ?2",
                params![tenant_str, key],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()
            .map_err(map_sqlite_err)?;

        let Some((hash_blob, status_raw, expires_ms)) = existing else {
            return Err(StoreError::NotFound);
        };
        if expires_ms <= now_ms {
            tx.execute(
                "DELETE FROM idempotency_keys WHERE tenant = ?1 AND idempotency_key = ?2",
                params![tenant_str, key],
            )
            .map_err(map_sqlite_err)?;
            tx.commit().map_err(map_sqlite_err)?;
            return Err(StoreError::NotFound);
        }

        let stored_hash = decode_hash(hash_blob)?;
        if stored_hash != request_hash {
            return Err(StoreError::Conflict);
        }
        let status = IdempotencyStatus::from_storage_str(&status_raw).ok_or(StoreError::Corrupt)?;
        if status != IdempotencyStatus::InProgress {
            return Err(StoreError::Conflict);
        }

        let changed = tx
            .execute(
                "UPDATE idempotency_keys
                 SET status = ?1, result_ref = ?2
                 WHERE tenant = ?3 AND idempotency_key = ?4 AND status = ?5 AND request_hash = ?6",
                params![
                    IdempotencyStatus::Failed.as_str(),
                    result_ref,
                    tenant_str,
                    key,
                    IdempotencyStatus::InProgress.as_str(),
                    request_hash.as_slice(),
                ],
            )
            .map_err(map_sqlite_err)?;
        if changed != 1 {
            return Err(StoreError::Conflict);
        }
        self.shield
            .insert_bytes(&canonical_shield_key_strs(tenant_str, key));
        tx.commit().map_err(map_sqlite_err)?;
        Ok(())
    }

    fn get(
        &self,
        tenant: &TenantScope,
        key: &str,
    ) -> Result<Option<IdempotencyRecord>, StoreError> {
        validate_idempotency_key(key)?;
        let tenant_str = tenant.tenant().as_str();
        let shield_key = canonical_shield_key_strs(tenant_str, key);
        // Zero-lock negative bypass (`OPT-001`, `OPT-012`): a `false` answer proves definite
        // absence, so we return Ok(None) without acquiring the SQLite mutex or issuing SELECT.
        if !self.shield.might_contain_bytes(&shield_key) {
            return Ok(None);
        }
        let now_ms = self.clock.now_timestamp().unix_millis();

        let conn = lock_unpoisoned(&self.conn);
        type StoredIdempotencyRow = (Vec<u8>, String, Option<String>, String, i64);
        let row: Option<StoredIdempotencyRow> = conn
            .query_row(
                "SELECT request_hash, status, result_ref, expires_at_rfc3339, expires_at_ms
                 FROM idempotency_keys
                 WHERE tenant = ?1 AND idempotency_key = ?2",
                params![tenant_str, key],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()
            .map_err(map_sqlite_err)?;

        let Some((hash_blob, status_raw, result_ref, expires_rfc3339, expires_ms)) = row else {
            return Ok(None);
        };
        if expires_ms <= now_ms {
            conn.execute(
                "DELETE FROM idempotency_keys WHERE tenant = ?1 AND idempotency_key = ?2",
                params![tenant_str, key],
            )
            .map_err(map_sqlite_err)?;
            return Ok(None);
        }

        Ok(Some(IdempotencyRecord {
            key: key.to_owned(),
            request_hash: decode_hash(hash_blob)?,
            status: IdempotencyStatus::from_storage_str(&status_raw).ok_or(StoreError::Corrupt)?,
            result_ref,
            expires_at: decode_timestamp(&expires_rfc3339)?,
        }))
    }

    fn release_in_progress(
        &self,
        tenant: &TenantScope,
        key: &str,
        request_hash: [u8; 32],
    ) -> Result<(), StoreError> {
        validate_idempotency_key(key)?;
        let tenant_str = tenant.tenant().as_str();
        let mut conn = lock_unpoisoned(&self.conn);
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_sqlite_err)?;
        tx.execute(
            "DELETE FROM idempotency_keys
             WHERE tenant = ?1 AND idempotency_key = ?2
               AND status = ?3 AND request_hash = ?4",
            params![
                tenant_str,
                key,
                IdempotencyStatus::InProgress.as_str(),
                request_hash.as_slice(),
            ],
        )
        .map_err(map_sqlite_err)?;
        tx.commit().map_err(map_sqlite_err)?;
        Ok(())
    }

    fn purge_expired(&self, tenant: &TenantScope, now: Timestamp) -> Result<u64, StoreError> {
        let tenant_str = tenant.tenant().as_str();
        let conn = lock_unpoisoned(&self.conn);
        let deleted = conn
            .execute(
                "DELETE FROM idempotency_keys WHERE tenant = ?1 AND expires_at_ms <= ?2",
                params![tenant_str, now.unix_millis()],
            )
            .map_err(map_sqlite_err)?;
        Ok(u64::try_from(deleted).unwrap_or(u64::MAX))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod shield_tests {
    use std::sync::{Arc, Barrier};
    use std::thread;
    use std::time::Duration;

    use gap_core::clock::{Clock, ManualClock, Timestamp};
    use gap_core::ids::TenantId;
    use tempfile::tempdir;

    use super::super::{DEFAULT_IDEMPOTENCY_TTL_MS, IdempotencyOutcome, IdempotencyStore};
    use super::SqliteIdempotencyStore;

    fn hash_of(tag: &[u8]) -> [u8; 32] {
        *blake3::hash(tag).as_bytes()
    }

    fn ttl_after(clock: &ManualClock, delta_ms: i64) -> Timestamp {
        Timestamp::from_unix_millis(clock.now_timestamp().unix_millis() + delta_ms)
            .expect("valid future timestamp")
    }

    // spec: OPT-001, OPT-012, RUN-072, INV-09
    #[test]
    fn sqlite_shield_bypasses_mutex_and_achieves_ge_99pct_fresh_miss_bypass() {
        let clock = Arc::new(ManualClock::new(1_700_000_000_000));
        let store =
            SqliteIdempotencyStore::open_in_memory_with_clock(Arc::clone(&clock) as Arc<dyn Clock>)
                .unwrap();
        let tenant_a = TenantId::new("tenant-a").unwrap().scope();
        let tenant_b = TenantId::new("tenant-b").unwrap().scope();

        // Populate 200 active keys under tenant_a.
        let exp = ttl_after(&clock, DEFAULT_IDEMPOTENCY_TTL_MS);
        for i in 0..200 {
            let k = format!("active-{i}");
            let h = hash_of(k.as_bytes());
            assert_eq!(
                store.check_or_reserve(&tenant_a, &k, h, exp).unwrap(),
                IdempotencyOutcome::Reserved
            );
            store.complete(&tenant_a, &k, h, Some("ok")).unwrap();
        }

        // Hold SQLite mutex directly and prove negative get() returns Ok(None) without locking.
        let guard = store.conn.lock().unwrap();
        let before_single = store.shield_stats();
        assert!(
            store
                .get(&tenant_a, "definitely-absent-key")
                .unwrap()
                .is_none()
        );
        let after_single = store.shield_stats();
        assert_eq!(
            after_single.hit_bypass_count,
            before_single.hit_bypass_count + 1
        );
        drop(guard);

        // Fresh lookups for 1,000 unseen keys and cross-tenant keys (INV-09) bypass >= 99%.
        let before_batch = store.shield_stats().hit_bypass_count;
        let total = 1_000_usize;
        for i in 0..total {
            let k = if i < 200 {
                // Same key name as tenant_a's active keys, different tenant -> isolated (`INV-09`).
                format!("active-{i}")
            } else {
                format!("fresh-miss-{i}")
            };
            let t = if i < 200 { &tenant_b } else { &tenant_a };
            assert!(store.get(t, &k).unwrap().is_none());
        }
        let bypassed = store
            .shield_stats()
            .hit_bypass_count
            .saturating_sub(before_batch);
        assert!(
            bypassed >= 990,
            "expected >= 99% negative shield bypass, got {bypassed}/{total}"
        );

        // Zero false negatives on all 200 active keys even after multiple rotations.
        for _ in 0..3 {
            store.rotate_shield();
        }
        assert!(store.shield_stats().rotation_count >= 3);
        for i in 0..200 {
            let k = format!("active-{i}");
            assert!(store.get(&tenant_a, &k).unwrap().is_some());
        }
    }

    // spec: OPT-001, OPT-012, RUN-072, INV-09
    #[test]
    fn sqlite_shield_prewarms_active_keys_on_reopen_and_handles_ttl_expiry() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("shield_reopen.sqlite");
        let clock = Arc::new(ManualClock::new(1_700_000_000_000));
        let tenant = TenantId::new("acme").unwrap().scope();

        {
            let store = SqliteIdempotencyStore::open_with_clock(
                &db_path,
                Arc::clone(&clock) as Arc<dyn Clock>,
            )
            .unwrap();
            let short_exp = ttl_after(&clock, 1_000);
            let long_exp = ttl_after(&clock, DEFAULT_IDEMPOTENCY_TTL_MS);

            for i in 0..50 {
                let k = format!("short-{i}");
                let h = hash_of(k.as_bytes());
                assert_eq!(
                    store.check_or_reserve(&tenant, &k, h, short_exp).unwrap(),
                    IdempotencyOutcome::Reserved
                );
            }
            for i in 0..150 {
                let k = format!("long-{i}");
                let h = hash_of(k.as_bytes());
                assert_eq!(
                    store.check_or_reserve(&tenant, &k, h, long_exp).unwrap(),
                    IdempotencyOutcome::Reserved
                );
                store.complete(&tenant, &k, h, Some("done")).unwrap();
            }
        }

        // Expire short-TTL keys before reopen.
        clock.advance(Duration::from_millis(5_000));

        let reopened =
            SqliteIdempotencyStore::open_with_clock(&db_path, Arc::clone(&clock) as Arc<dyn Clock>)
                .unwrap();
        assert_eq!(reopened.shield_stats().insert_count, 150);

        // 0% false negatives for all 150 active rows.
        for i in 0..150 {
            let k = format!("long-{i}");
            let rec = reopened.get(&tenant, &k).unwrap();
            assert!(rec.is_some(), "missing active key {k} after reopen");
        }

        // Expired rows still on disk are NOT in shield; check_or_reserve falls back to exact SELECT
        // when INSERT OR IGNORE reports 0 changes and cleanly re-reserves them.
        let new_exp = ttl_after(&clock, DEFAULT_IDEMPOTENCY_TTL_MS);
        for i in 0..50 {
            let k = format!("short-{i}");
            assert!(reopened.get(&tenant, &k).unwrap().is_none());
            let new_h = hash_of(format!("new-{k}").as_bytes());
            assert_eq!(
                reopened
                    .check_or_reserve(&tenant, &k, new_h, new_exp)
                    .unwrap(),
                IdempotencyOutcome::Reserved
            );
        }
    }

    // spec: OPT-012, RUN-072, INV-09
    #[test]
    fn sqlite_shield_concurrent_fresh_reservation_is_linearizable() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("shield_race.sqlite");
        let store = Arc::new(SqliteIdempotencyStore::open(&db_path).unwrap());

        let workers = 8_usize;
        let barrier = Arc::new(Barrier::new(workers));
        let hash = hash_of(b"race-payload");
        let expires = Timestamp::from_unix_millis(
            gap_core::clock::SystemClock.now_timestamp().unix_millis() + DEFAULT_IDEMPOTENCY_TTL_MS,
        )
        .unwrap();

        let mut handles = Vec::with_capacity(workers);
        for _ in 0..workers {
            let s = Arc::clone(&store);
            let b = Arc::clone(&barrier);
            handles.push(thread::spawn(move || {
                let tenant = TenantId::new("acme").unwrap().scope();
                b.wait();
                s.check_or_reserve(&tenant, "race-key", hash, expires)
                    .unwrap()
            }));
        }

        let mut reserved = 0_usize;
        let mut in_progress = 0_usize;
        for h in handles {
            match h.join().unwrap() {
                IdempotencyOutcome::Reserved => reserved += 1,
                IdempotencyOutcome::InProgress => in_progress += 1,
                other => panic!("unexpected outcome: {other:?}"),
            }
        }
        assert_eq!(reserved, 1);
        assert_eq!(in_progress, workers - 1);

        let tenant = TenantId::new("acme").unwrap().scope();
        assert!(store.get(&tenant, "race-key").unwrap().is_some());
    }
}
