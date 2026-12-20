//! Non-blocking read audit sequencing (`REC-007`, `RUN-101`, `RUN-102`, `RUN-103`, `INV-02`, `INV-14`, `SEC-090`).
//!
//! Isolates `BATCHED_ASYNC` standard reads, opt-in `sync_read_receipts` (bounded to
//! `storage.blocking_queue_capacity`), and synchronous `Privileged` mutations onto disjoint
//! bounded lock-free [`MpscRing`] queues drained via LMAX Smart Batching by a dedicated SQLite WAL
//! writer thread, while non-blocking readers query separate read-only WAL connections without
//! contending on `fsync`.

use std::collections::BTreeMap;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::task::{Context, Poll, Waker};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use gap_core::clock::Clock;
use gap_core::ring::{MpscRing, ParkSignal, SequenceCursor, TryPushError, WaitStrategy, Waiter};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use uuid::Uuid;

use crate::audit::anchor_v2::{
    PreparedEpochCheckpoint, StoredAnchorInclusion, StoredAnchorV2, commit_signed_anchor_v2,
    ensure_chain_commitment as db_ensure_chain_commitment,
    inclusion_proof_for_seq as db_inclusion_proof_for_seq, init_anchor_v2_schema,
    prepare_epoch_checkpoint as db_prepare_epoch_checkpoint,
};
use crate::audit::canonical::{
    AuditEventClass, DEFAULT_BATCH_WINDOW_MS, GENESIS_HASH, chain_storage_key,
    classify_audit_action, compute_record_hash, validate_entry,
};
use crate::audit::sqlite::SqliteAuditLog;
use crate::audit::{AuditChain, AuditEntry, AuditLog, AuditRecord, AuditVerifyReport};
use crate::error::StoreError;
use crate::sqlite::{
    DEFAULT_BUSY_TIMEOUT_MS, Durability, ensure_private_parent_dir, lock_unpoisoned,
    map_sqlite_err, precreate_private_file_0600, secure_sqlite_file_permissions,
};

/// Configuration for [`NonBlockingAuditSequencer`] (`REC-007`, `SEC-090`).
#[derive(Debug, Clone)]
pub struct AuditSequencerConfig {
    /// Filesystem path of the SQLite database file, or `None` for private in-memory storage.
    pub path: Option<PathBuf>,
    /// WAL durability mode (default [`Durability::Full`]).
    pub durability: Durability,
    /// SQLite `busy_timeout` in milliseconds (default `5,000`).
    pub busy_timeout_ms: u32,
    /// Maximum buffering delay for `BATCHED_ASYNC` standard reads (`<= 100 ms`).
    pub batch_window_ms: u64,
    /// Maximum standard events per batch commit.
    pub max_batch_len: usize,
    /// Bounded capacity of the `BATCHED_ASYNC` standard queue.
    pub standard_queue_capacity: usize,
    /// Bounded capacity of the isolated `sync_read_receipts` queue (`storage.blocking_queue_capacity`).
    pub sync_receipt_queue_capacity: usize,
    /// Bounded capacity of the `Privileged` mutation queue.
    pub privileged_queue_capacity: usize,
    /// Whether standard reads requesting receipts default to synchronous sequencing (`REC-007`).
    pub sync_read_receipts: bool,
    /// Configurable wait strategy used by the writer thread (`RUN-101`, `RUN-103`).
    pub wait_strategy: WaitStrategy,
    /// Optional test hook simulating slow `fsync` on the writer thread.
    #[cfg(test)]
    pub artificial_fsync_delay: Option<Duration>,
}

impl Default for AuditSequencerConfig {
    fn default() -> Self {
        Self::in_memory()
    }
}

impl AuditSequencerConfig {
    /// Creates a file-backed [`AuditSequencerConfig`] with `<= 100 ms` standard batching.
    #[must_use]
    pub fn file(path: impl Into<PathBuf>) -> Self {
        Self {
            path: Some(path.into()),
            durability: Durability::Full,
            busy_timeout_ms: DEFAULT_BUSY_TIMEOUT_MS,
            batch_window_ms: DEFAULT_BATCH_WINDOW_MS,
            max_batch_len: 64,
            standard_queue_capacity: 512,
            sync_receipt_queue_capacity: 128,
            privileged_queue_capacity: 1024,
            sync_read_receipts: false,
            wait_strategy: WaitStrategy::Adaptive,
            #[cfg(test)]
            artificial_fsync_delay: None,
        }
    }

    /// Creates an in-memory [`AuditSequencerConfig`].
    #[must_use]
    pub fn in_memory() -> Self {
        Self {
            path: None,
            durability: Durability::Full,
            busy_timeout_ms: DEFAULT_BUSY_TIMEOUT_MS,
            batch_window_ms: DEFAULT_BATCH_WINDOW_MS,
            max_batch_len: 64,
            standard_queue_capacity: 512,
            sync_receipt_queue_capacity: 128,
            privileged_queue_capacity: 1024,
            sync_read_receipts: false,
            wait_strategy: WaitStrategy::Adaptive,
            #[cfg(test)]
            artificial_fsync_delay: None,
        }
    }

    /// Configures the [`WaitStrategy`] used by the audit writer thread (`RUN-101`, `RUN-103`).
    #[must_use]
    pub const fn with_wait_strategy(mut self, strategy: WaitStrategy) -> Self {
        self.wait_strategy = strategy;
        self
    }
}

/// Provisional receipt handle returned immediately under `BATCHED_ASYNC` (`REC-007`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingReadReceipt {
    /// Status string (`"PENDING"`).
    pub receipt_status: String,
    /// Receipt URN (`urn:uuid:<UUIDv7>`).
    pub receipt_id: String,
    /// Request correlation identifier.
    pub request_id: String,
    /// 64-char lowercase hex BLAKE3 digest of compiled `Plan`.
    pub plan_hash: String,
    /// Retrieval URI for the finalized receipt once committed.
    pub pending_anchor_uri: String,
    /// Optional task identifier.
    pub task_id: Option<String>,
}

#[derive(Debug)]
struct CompletionState<T> {
    result: Option<Result<T, StoreError>>,
    wakers: Vec<(u64, Waker)>,
}

impl<T> Default for CompletionState<T> {
    fn default() -> Self {
        Self {
            result: None,
            wakers: Vec::new(),
        }
    }
}

#[derive(Debug)]
struct CompletionInner<T> {
    state: Mutex<CompletionState<T>>,
    cv: Condvar,
    next_waiter_id: AtomicU64,
}

impl<T> Default for CompletionInner<T> {
    fn default() -> Self {
        Self {
            state: Mutex::new(CompletionState::default()),
            cv: Condvar::new(),
            next_waiter_id: AtomicU64::new(1),
        }
    }
}

impl<T> CompletionInner<T> {
    fn resolve(&self, res: Result<T, StoreError>) {
        let wakers = {
            let mut guard = lock_unpoisoned(&self.state);
            guard.result = Some(res);
            std::mem::take(&mut guard.wakers)
        };
        self.cv.notify_all();
        for (_, w) in wakers {
            w.wake();
        }
    }

    fn wait_result(&self) -> Result<T, StoreError> {
        let mut guard = lock_unpoisoned(&self.state);
        loop {
            if let Some(res) = guard.result.take() {
                return res;
            }
            guard = match self.cv.wait(guard) {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
        }
    }

    fn wait_cloned(&self) -> Result<T, StoreError>
    where
        T: Clone,
    {
        let mut guard = lock_unpoisoned(&self.state);
        loop {
            if let Some(ref res) = guard.result {
                return res.clone();
            }
            guard = match self.cv.wait(guard) {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
        }
    }
}

/// Pure-`std` multi-consumer `Condvar` + `Waker` completion handle for an asynchronously sequenced [`AuditRecord`] (`REC-007`).
#[derive(Debug)]
pub struct ReceiptCompletionHandle {
    inner: Arc<CompletionInner<AuditRecord>>,
    waiter_id: u64,
}

impl Clone for ReceiptCompletionHandle {
    fn clone(&self) -> Self {
        let waiter_id = self.inner.next_waiter_id.fetch_add(1, Ordering::Relaxed);
        Self {
            inner: Arc::clone(&self.inner),
            waiter_id,
        }
    }
}

impl Drop for ReceiptCompletionHandle {
    fn drop(&mut self) {
        let mut guard = lock_unpoisoned(&self.inner.state);
        guard.wakers.retain(|(id, _)| *id != self.waiter_id);
    }
}

impl ReceiptCompletionHandle {
    fn new() -> (Self, Arc<CompletionInner<AuditRecord>>) {
        let inner = Arc::new(CompletionInner::default());
        (
            Self {
                inner: Arc::clone(&inner),
                waiter_id: 0,
            },
            inner,
        )
    }

    /// Blocks the calling thread until the sequenced [`AuditRecord`] commits or fails.
    ///
    /// Broadcast-safe: preserves the resolved outcome for any cloned handles.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if persistence failed.
    pub fn wait(self) -> Result<AuditRecord, StoreError> {
        self.inner.wait_cloned()
    }

    /// Waits up to `timeout` for completion, returning `Ok(None)` if not yet committed.
    ///
    /// Broadcast-safe: preserves the resolved outcome for any cloned handles.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if persistence failed.
    pub fn wait_timeout(&self, timeout: Duration) -> Result<Option<AuditRecord>, StoreError> {
        let deadline = Instant::now() + timeout;
        let mut guard = lock_unpoisoned(&self.inner.state);
        loop {
            if let Some(ref res) = guard.result {
                return res.clone().map(Some);
            }
            let now = Instant::now();
            if now >= deadline {
                return Ok(None);
            }
            let rem = deadline.saturating_duration_since(now);
            let (next_guard, wait_res) = match self.inner.cv.wait_timeout(guard, rem) {
                Ok(pair) => pair,
                Err(poisoned) => poisoned.into_inner(),
            };
            guard = next_guard;
            if let Some(ref res) = guard.result {
                return res.clone().map(Some);
            }
            if wait_res.timed_out() {
                return Ok(None);
            }
        }
    }

    /// Non-blocking check for completion without consuming the result from other clones.
    #[must_use]
    pub fn try_take(&self) -> Option<Result<AuditRecord, StoreError>> {
        lock_unpoisoned(&self.inner.state).result.clone()
    }
}

impl Future for ReceiptCompletionHandle {
    type Output = Result<AuditRecord, StoreError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut guard = lock_unpoisoned(&self.inner.state);
        if let Some(ref res) = guard.result {
            return Poll::Ready(res.clone());
        }
        if let Some((_, waker)) = guard
            .wakers
            .iter_mut()
            .find(|(id, _)| *id == self.waiter_id)
        {
            if !waker.will_wake(cx.waker()) {
                *waker = cx.waker().clone();
            }
        } else {
            guard.wakers.push((self.waiter_id, cx.waker().clone()));
        }
        Poll::Pending
    }
}

/// Outcome returned immediately by [`NonBlockingAuditSequencer::append_standard_async`] (`REC-007`).
#[derive(Debug)]
pub struct PendingReadOutcome {
    /// Provisional `PendingReceipt` envelope safe to emit inline.
    pub pending: PendingReadReceipt,
    /// Handle resolving to the finalized [`AuditRecord`] after batch flush.
    pub completion: ReceiptCompletionHandle,
}

#[derive(Debug)]
struct QueuedAuditWrite {
    chain_key: String,
    entry: AuditEntry,
    class: AuditEventClass,
    completion: Arc<CompletionInner<AuditRecord>>,
}

#[derive(Debug)]
enum ControlMsg {
    Flush(Arc<CompletionInner<()>>),
    CommitAnchorV2 {
        anchor: StoredAnchorV2,
        completion: Arc<CompletionInner<()>>,
    },
    InMemoryRead(InMemoryQuery),
}

type ChainHead = Option<(u64, [u8; 32])>;

#[derive(Debug)]
enum InMemoryQuery {
    ChainHead {
        chain_key: String,
        completion: Arc<CompletionInner<ChainHead>>,
    },
    ListRecords {
        chain_key: String,
        from_seq: i64,
        limit: i64,
        completion: Arc<CompletionInner<Vec<AuditRecord>>>,
    },
    VerifyChain {
        chain_key: String,
        last_n: Option<u64>,
        completion: Arc<CompletionInner<AuditVerifyReport>>,
    },
    EnsureCommitment {
        chain: AuditChain,
        completion: Arc<CompletionInner<[u8; 32]>>,
    },
    PrepareEpoch {
        chain: AuditChain,
        pseudonymous_chain_id: bool,
        completion: Arc<CompletionInner<Option<PreparedEpochCheckpoint>>>,
    },
    InclusionProof {
        chain: AuditChain,
        seq: u64,
        completion: Arc<CompletionInner<Option<StoredAnchorInclusion>>>,
    },
}

struct ReadPool {
    conns: Vec<Mutex<Connection>>,
    next: AtomicUsize,
}

impl ReadPool {
    fn open(
        path: &std::path::Path,
        count: usize,
        busy_timeout_ms: u32,
    ) -> Result<Self, StoreError> {
        let mut conns = Vec::with_capacity(count.max(1));
        for _ in 0..count.max(1) {
            let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)
                .map_err(map_sqlite_err)?;
            conn.busy_timeout(Duration::from_millis(u64::from(busy_timeout_ms)))
                .map_err(map_sqlite_err)?;
            conn.execute_batch(
                "PRAGMA query_only = ON;
                 PRAGMA trusted_schema = OFF;
                 PRAGMA cell_size_check = ON;",
            )
            .map_err(map_sqlite_err)?;
            conns.push(Mutex::new(conn));
        }
        Ok(Self {
            conns,
            next: AtomicUsize::new(0),
        })
    }

    fn with_conn<T>(
        &self,
        f: impl FnOnce(&Connection) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        let idx = self.next.fetch_add(1, Ordering::Relaxed) % self.conns.len();
        let guard = lock_unpoisoned(&self.conns[idx]);
        f(&guard)
    }
}

/// Dedicated-writer / WAL-reader audit sequencer isolating `sync_read_receipts` from standard reads
/// over bounded lock-free [`MpscRing`] queues (`REC-007`, `RUN-103`, `INV-02`).
pub struct NonBlockingAuditSequencer {
    #[allow(dead_code)]
    clock: Option<Arc<dyn Clock>>,
    config: AuditSequencerConfig,
    standard_ring: Arc<MpscRing<QueuedAuditWrite>>,
    sync_receipt_ring: Arc<MpscRing<QueuedAuditWrite>>,
    privileged_ring: Arc<MpscRing<QueuedAuditWrite>>,
    control_ring: Arc<MpscRing<ControlMsg>>,
    wake_signal: Arc<ParkSignal>,
    committed_cursor: SequenceCursor,
    committed_batches: Arc<AtomicU64>,
    shutdown: Arc<AtomicBool>,
    read_pool: Option<ReadPool>,
    worker: Option<JoinHandle<()>>,
}

impl std::fmt::Debug for NonBlockingAuditSequencer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NonBlockingAuditSequencer")
            .field("is_file_backed", &self.config.path.is_some())
            .field("sync_read_receipts", &self.config.sync_read_receipts)
            .field("wait_strategy", &self.config.wait_strategy)
            .field("committed_cursor", &self.committed_cursor.get())
            .field(
                "committed_batches",
                &self.committed_batches.load(Ordering::Relaxed),
            )
            .finish_non_exhaustive()
    }
}

impl Drop for NonBlockingAuditSequencer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        self.standard_ring.close();
        self.sync_receipt_ring.close();
        self.privileged_ring.close();
        self.control_ring.close();
        self.wake_signal.notify_all();
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
    }
}

fn configure_writer_connection(config: &AuditSequencerConfig) -> Result<Connection, StoreError> {
    if let Some(ref path) = config.path {
        ensure_private_parent_dir(path)?;
        precreate_private_file_0600(path)?;
    }

    let conn = match config.path {
        Some(ref path) => Connection::open(path).map_err(map_sqlite_err)?,
        None => Connection::open_in_memory().map_err(map_sqlite_err)?,
    };

    conn.busy_timeout(Duration::from_millis(u64::from(config.busy_timeout_ms)))
        .map_err(map_sqlite_err)?;

    conn.execute_batch(
        "PRAGMA trusted_schema = OFF;
         PRAGMA cell_size_check = ON;
         PRAGMA foreign_keys = ON;",
    )
    .map_err(map_sqlite_err)?;
    let sync_sql = match config.durability {
        Durability::Full => "PRAGMA synchronous = FULL;",
        Durability::Normal => "PRAGMA synchronous = NORMAL;",
        Durability::Off => "PRAGMA synchronous = OFF;",
    };
    conn.execute_batch(sync_sql).map_err(map_sqlite_err)?;
    if config.path.is_some() {
        let mode: String = conn
            .query_row("PRAGMA journal_mode = WAL;", [], |row| row.get(0))
            .map_err(map_sqlite_err)?;
        if !mode.eq_ignore_ascii_case("wal") {
            return Err(StoreError::Backend);
        }
    }
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS audit (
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
         );
         CREATE INDEX IF NOT EXISTS idx_audit_chain_ts ON audit (chain_key, ts_unix_nanos);",
    )
    .map_err(map_sqlite_err)?;
    init_anchor_v2_schema(&conn)?;
    if let Some(ref path) = config.path {
        secure_sqlite_file_permissions(path)?;
    }
    Ok(conn)
}

struct WriterActor {
    conn: Connection,
    config: AuditSequencerConfig,
    heads: BTreeMap<String, (u64, [u8; 32])>,
    pending_standard: Vec<QueuedAuditWrite>,
    pending_since: Option<Instant>,
    deferred_controls: Vec<ControlMsg>,
    standard_ring: Arc<MpscRing<QueuedAuditWrite>>,
    sync_receipt_ring: Arc<MpscRing<QueuedAuditWrite>>,
    privileged_ring: Arc<MpscRing<QueuedAuditWrite>>,
    control_ring: Arc<MpscRing<ControlMsg>>,
    wake_signal: Arc<ParkSignal>,
    committed_cursor: SequenceCursor,
    committed_batches: Arc<AtomicU64>,
    committed_records: u64,
    shutdown: Arc<AtomicBool>,
}

impl WriterActor {
    fn logical_head(&mut self, chain_key: &str) -> Result<(u64, [u8; 32]), StoreError> {
        if let Some(&head) = self.heads.get(chain_key) {
            return Ok(head);
        }
        let row: Option<(i64, Vec<u8>)> = self
            .conn
            .query_row(
                "SELECT seq, hash FROM audit WHERE chain_key = ?1 ORDER BY rowid DESC LIMIT 1",
                params![chain_key],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(map_sqlite_err)?;

        let head = match row {
            Some((seq_i64, hash_blob)) => {
                let seq = u64::try_from(seq_i64).map_err(|_| StoreError::Corrupt)?;
                let hash: [u8; 32] = hash_blob.try_into().map_err(|_| StoreError::Corrupt)?;
                (seq, hash)
            }
            None => (0, GENESIS_HASH),
        };
        self.heads.insert(chain_key.to_owned(), head);
        Ok(head)
    }

    fn commit_batch(&mut self, items: Vec<QueuedAuditWrite>) {
        if items.is_empty() {
            return;
        }
        #[cfg(test)]
        if let Some(delay) = self.config.artificial_fsync_delay {
            let has_sync_or_priv = items.iter().any(|item| {
                item.class == AuditEventClass::Privileged
                    || !self.pending_standard.is_empty()
                    || items.len() > 1
            });
            let _ = has_sync_or_priv;
            std::thread::sleep(delay);
        }

        let mut prepared: Vec<(QueuedAuditWrite, AuditRecord)> = Vec::with_capacity(items.len());
        let mut staged_heads: BTreeMap<String, (u64, [u8; 32])> = BTreeMap::new();

        for item in items {
            let head_res = if let Some(&h) = staged_heads.get(&item.chain_key) {
                Ok(h)
            } else {
                self.logical_head(&item.chain_key)
            };
            let (prev_seq, prev_hash) = match head_res {
                Ok(h) => h,
                Err(err) => {
                    item.completion.resolve(Err(err));
                    continue;
                }
            };
            let Some(seq) = prev_seq.checked_add(1) else {
                item.completion.resolve(Err(StoreError::QuotaExceeded));
                continue;
            };
            let hash = match compute_record_hash(&item.chain_key, seq, &item.entry, &prev_hash) {
                Ok(h) => h,
                Err(err) => {
                    item.completion.resolve(Err(err));
                    continue;
                }
            };
            let record = AuditRecord {
                seq,
                entry: item.entry.clone(),
                prev_hash,
                hash,
            };
            staged_heads.insert(item.chain_key.clone(), (seq, hash));
            prepared.push((item, record));
        }

        if prepared.is_empty() {
            return;
        }

        let db_res: Result<(), StoreError> = (|| {
            let tx = self.conn.transaction().map_err(map_sqlite_err)?;
            {
                let mut stmt = tx
                    .prepare_cached(
                        "INSERT INTO audit (
                             chain_key, seq, ts_unix_nanos, actor_chain_json, action, resource,
                             decision, details_json, prev_hash, hash, event_class
                         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                    )
                    .map_err(map_sqlite_err)?;
                for (item, rec) in &prepared {
                    let seq_i64 = i64::try_from(rec.seq).map_err(|_| StoreError::QuotaExceeded)?;
                    let ts_str = rec.entry.ts.unix_nanos().to_string();
                    let actors_json =
                        serde_json::to_string(&rec.entry.actor_chain).map_err(|_| {
                            StoreError::Invalid {
                                field: "actor_chain",
                                reason: "JSON encoding failed",
                            }
                        })?;
                    stmt.execute(params![
                        item.chain_key,
                        seq_i64,
                        ts_str,
                        actors_json,
                        rec.entry.action,
                        rec.entry.resource,
                        rec.entry.decision,
                        rec.entry.details_json,
                        rec.prev_hash.as_slice(),
                        rec.hash.as_slice(),
                        item.class.as_str(),
                    ])
                    .map_err(map_sqlite_err)?;
                }
            }
            tx.commit().map_err(map_sqlite_err)?;
            Ok(())
        })();

        match db_res {
            Ok(()) => {
                let committed_count = u64::try_from(prepared.len()).unwrap_or(u64::MAX);
                self.committed_records = self.committed_records.saturating_add(committed_count);
                self.committed_cursor.advance_to(self.committed_records);
                self.committed_batches.fetch_add(1, Ordering::Release);
                for (k, v) in staged_heads {
                    self.heads.insert(k, v);
                }
                for (item, rec) in prepared {
                    item.completion.resolve(Ok(rec));
                }
            }
            Err(err) => {
                for (item, _) in prepared {
                    item.completion.resolve(Err(err.clone()));
                }
            }
        }
    }

    fn handle_in_memory_query(&self, query: InMemoryQuery) {
        match query {
            InMemoryQuery::ChainHead {
                chain_key,
                completion,
            } => {
                let res = (|| {
                    let row: Option<(i64, Vec<u8>)> = self
                        .conn
                        .query_row(
                            "SELECT seq, hash FROM audit WHERE chain_key = ?1 ORDER BY rowid DESC LIMIT 1",
                            params![chain_key],
                            |r| Ok((r.get(0)?, r.get(1)?)),
                        )
                        .optional()
                        .map_err(map_sqlite_err)?;
                    let Some((seq_i64, hash_blob)) = row else {
                        return Ok(None);
                    };
                    let seq = u64::try_from(seq_i64).map_err(|_| StoreError::Corrupt)?;
                    let hash: [u8; 32] = hash_blob.try_into().map_err(|_| StoreError::Corrupt)?;
                    Ok(Some((seq, hash)))
                })();
                completion.resolve(res);
            }
            InMemoryQuery::ListRecords {
                chain_key,
                from_seq,
                limit,
                completion,
            } => {
                let res =
                    SqliteAuditLog::load_records_since_seq(&self.conn, &chain_key, from_seq, limit);
                completion.resolve(res);
            }
            InMemoryQuery::VerifyChain {
                chain_key,
                last_n,
                completion,
            } => {
                let res = SqliteAuditLog::verify_chain_key_locked(&self.conn, &chain_key, last_n);
                completion.resolve(res);
            }
            InMemoryQuery::EnsureCommitment { chain, completion } => {
                completion.resolve(db_ensure_chain_commitment(&self.conn, &chain));
            }
            InMemoryQuery::PrepareEpoch {
                chain,
                pseudonymous_chain_id,
                completion,
            } => {
                completion.resolve(db_prepare_epoch_checkpoint(
                    &self.conn,
                    &chain,
                    pseudonymous_chain_id,
                ));
            }
            InMemoryQuery::InclusionProof {
                chain,
                seq,
                completion,
            } => {
                completion.resolve(db_inclusion_proof_for_seq(&self.conn, &chain, seq));
            }
        }
    }

    fn has_ready_write_input(&self) -> bool {
        self.standard_ring.has_ready_item_hint()
            || self.sync_receipt_ring.has_ready_item_hint()
            || self.privileged_ring.has_ready_item_hint()
    }

    fn has_ready_input(&self) -> bool {
        self.has_ready_write_input() || self.control_ring.has_ready_item_hint()
    }

    fn any_ring_in_flight(&self) -> bool {
        self.standard_ring.len_approx() > 0
            || self.sync_receipt_ring.len_approx() > 0
            || self.privileged_ring.len_approx() > 0
            || self.control_ring.len_approx() > 0
    }

    fn process_control(&mut self, msg: ControlMsg) {
        match msg {
            ControlMsg::Flush(done) => done.resolve(Ok(())),
            ControlMsg::CommitAnchorV2 { anchor, completion } => {
                let res = commit_signed_anchor_v2(&mut self.conn, &anchor);
                completion.resolve(res);
            }
            ControlMsg::InMemoryRead(query) => self.handle_in_memory_query(query),
        }
    }

    fn run(mut self) {
        let max_batch_len = self.config.max_batch_len.max(1);
        let batch_window = Duration::from_millis(self.config.batch_window_ms);
        let mut waiter = Waiter::new(self.config.wait_strategy);

        let mut drained_std = Vec::with_capacity(max_batch_len);
        let mut drained_sync = Vec::with_capacity(max_batch_len);
        let mut drained_priv = Vec::with_capacity(max_batch_len);
        let mut drained_ctrl = Vec::with_capacity(max_batch_len);
        let mut shutdown_yields = 0u32;

        loop {
            drained_std.clear();
            drained_sync.clear();
            drained_priv.clear();
            drained_ctrl.clear();

            let std_n = self
                .standard_ring
                .drain_batch(&mut drained_std, max_batch_len);
            let sync_n = self
                .sync_receipt_ring
                .drain_batch(&mut drained_sync, max_batch_len);
            let priv_n = self
                .privileged_ring
                .drain_batch(&mut drained_priv, max_batch_len);
            let ctrl_n = self
                .control_ring
                .drain_batch(&mut drained_ctrl, max_batch_len);

            if std_n > 0 || sync_n > 0 || priv_n > 0 || ctrl_n > 0 {
                waiter.reset();
                shutdown_yields = 0;
            }

            if !drained_std.is_empty() {
                if self.pending_since.is_none() {
                    self.pending_since = Some(Instant::now());
                }
                self.pending_standard.append(&mut drained_std);
            }
            if !drained_ctrl.is_empty() {
                self.deferred_controls.append(&mut drained_ctrl);
            }

            let window_expired = self
                .pending_since
                .is_some_and(|since| since.elapsed() >= batch_window);
            let shutting_down = self.shutdown.load(Ordering::SeqCst);
            let has_flush_or_anchor = self
                .deferred_controls
                .iter()
                .any(|c| matches!(c, ControlMsg::Flush(_) | ControlMsg::CommitAnchorV2 { .. }));

            let must_flush_now = !drained_sync.is_empty()
                || !drained_priv.is_empty()
                || has_flush_or_anchor
                || shutting_down
                || self.config.batch_window_ms == 0
                || self.pending_standard.len() >= max_batch_len
                || window_expired;

            if must_flush_now {
                let mut batch = std::mem::take(&mut self.pending_standard);
                self.pending_since = None;
                batch.append(&mut drained_sync);
                batch.append(&mut drained_priv);
                self.commit_batch(batch);
                waiter.reset();
            }

            // Defer control resolution (such as `Flush`, `CommitAnchorV2`, or in-memory reads)
            // until all already-enqueued write rings are drained and committed.
            if !self.has_ready_write_input() && !self.deferred_controls.is_empty() {
                let controls = std::mem::take(&mut self.deferred_controls);
                for msg in controls {
                    self.process_control(msg);
                }
                waiter.reset();
            }

            if self.has_ready_input() {
                continue;
            }

            if shutting_down
                && self.pending_standard.is_empty()
                && self.deferred_controls.is_empty()
            {
                if self.any_ring_in_flight() && shutdown_yields < 64 {
                    shutdown_yields += 1;
                    std::thread::yield_now();
                    continue;
                }
                break;
            }

            let pending_deadline = self.pending_since.map(|since| since + batch_window);
            if let Some(dl) = pending_deadline
                && Instant::now() >= dl
            {
                continue;
            }

            waiter.wait_step(&self.wake_signal, pending_deadline, || {
                self.has_ready_input()
                    || self.shutdown.load(Ordering::SeqCst)
                    || pending_deadline.is_some_and(|dl| Instant::now() >= dl)
            });
        }
    }
}

fn is_lower_hex_64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn normalize_ring_capacity(cap: usize) -> usize {
    cap.max(2)
        .checked_next_power_of_two()
        .unwrap_or(1_usize << (usize::BITS - 1))
}

impl NonBlockingAuditSequencer {
    /// Opens a [`NonBlockingAuditSequencer`] spawning its dedicated writer thread.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if SQLite initialization or thread spawn fails.
    pub fn open(config: AuditSequencerConfig) -> Result<Self, StoreError> {
        Self::open_internal(config, None)
    }

    /// Opens a [`NonBlockingAuditSequencer`] with an injected [`Clock`].
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if SQLite initialization or thread spawn fails.
    pub fn open_with_clock(
        config: AuditSequencerConfig,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, StoreError> {
        Self::open_internal(config, Some(clock))
    }

    fn open_internal(
        mut config: AuditSequencerConfig,
        clock: Option<Arc<dyn Clock>>,
    ) -> Result<Self, StoreError> {
        config.batch_window_ms = config.batch_window_ms.min(DEFAULT_BATCH_WINDOW_MS);
        config.max_batch_len = config.max_batch_len.max(1);
        config.standard_queue_capacity = normalize_ring_capacity(config.standard_queue_capacity);
        config.sync_receipt_queue_capacity =
            normalize_ring_capacity(config.sync_receipt_queue_capacity);
        config.privileged_queue_capacity =
            normalize_ring_capacity(config.privileged_queue_capacity);

        let conn = configure_writer_connection(&config)?;
        let read_pool = match config.path {
            Some(ref p) => {
                let pool = ReadPool::open(p, 4, config.busy_timeout_ms)?;
                secure_sqlite_file_permissions(p)?;
                Some(pool)
            }
            None => None,
        };

        let standard_ring = Arc::new(
            MpscRing::with_capacity(config.standard_queue_capacity).map_err(|_| {
                StoreError::Invalid {
                    field: "standard_queue_capacity",
                    reason: "must be a power of two >= 2",
                }
            })?,
        );
        let sync_receipt_ring = Arc::new(
            MpscRing::with_capacity(config.sync_receipt_queue_capacity).map_err(|_| {
                StoreError::Invalid {
                    field: "sync_receipt_queue_capacity",
                    reason: "must be a power of two >= 2",
                }
            })?,
        );
        let privileged_ring = Arc::new(
            MpscRing::with_capacity(config.privileged_queue_capacity).map_err(|_| {
                StoreError::Invalid {
                    field: "privileged_queue_capacity",
                    reason: "must be a power of two >= 2",
                }
            })?,
        );
        let control_ring =
            Arc::new(
                MpscRing::with_capacity(256).map_err(|_| StoreError::Invalid {
                    field: "control_queue_capacity",
                    reason: "must be a power of two >= 2",
                })?,
            );

        let wake_signal = Arc::new(ParkSignal::new());
        let committed_cursor = SequenceCursor::new(0);
        let committed_batches = Arc::new(AtomicU64::new(0));
        let shutdown = Arc::new(AtomicBool::new(false));

        let actor = WriterActor {
            conn,
            config: config.clone(),
            heads: BTreeMap::new(),
            pending_standard: Vec::new(),
            pending_since: None,
            deferred_controls: Vec::new(),
            standard_ring: Arc::clone(&standard_ring),
            sync_receipt_ring: Arc::clone(&sync_receipt_ring),
            privileged_ring: Arc::clone(&privileged_ring),
            control_ring: Arc::clone(&control_ring),
            wake_signal: Arc::clone(&wake_signal),
            committed_cursor: committed_cursor.clone(),
            committed_batches: Arc::clone(&committed_batches),
            committed_records: 0,
            shutdown: Arc::clone(&shutdown),
        };

        let worker = std::thread::Builder::new()
            .name("gap-audit-writer".to_owned())
            .spawn(move || actor.run())
            .map_err(|_| StoreError::Backend)?;

        Ok(Self {
            clock,
            config,
            standard_ring,
            sync_receipt_ring,
            privileged_ring,
            control_ring,
            wake_signal,
            committed_cursor,
            committed_batches,
            shutdown,
            read_pool,
            worker: Some(worker),
        })
    }

    /// Returns a [`SequenceCursor`] tracking total audit records committed by the writer (`RUN-103`).
    #[must_use]
    pub fn committed_cursor(&self) -> SequenceCursor {
        self.committed_cursor.clone()
    }

    /// Returns the total number of SQLite WAL batch transactions committed so far (`RUN-103`).
    #[must_use]
    pub fn committed_batches(&self) -> u64 {
        self.committed_batches.load(Ordering::Acquire)
    }

    fn enqueue_ring<T>(
        ring: &MpscRing<T>,
        wake_signal: &ParkSignal,
        msg: T,
    ) -> Result<(), StoreError> {
        match ring.try_push(msg) {
            Ok(()) => {
                wake_signal.notify_one();
                Ok(())
            }
            Err(TryPushError::Full(_)) => {
                wake_signal.notify_one();
                Err(StoreError::Busy)
            }
            Err(TryPushError::Closed(_)) => Err(StoreError::Backend),
        }
    }

    /// Enqueues a `BATCHED_ASYNC` standard read without waiting on SQLite `fsync` (`REC-007`).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Invalid`] if input validation fails or [`StoreError::Busy`] if the standard queue is full.
    pub fn append_standard_async(
        &self,
        chain: &AuditChain,
        entry: &AuditEntry,
        request_id: impl Into<String>,
        plan_hash: impl Into<String>,
        pending_anchor_uri: impl Into<String>,
        task_id: Option<String>,
    ) -> Result<PendingReadOutcome, StoreError> {
        validate_entry(entry)?;
        let request_id = request_id.into();
        let plan_hash = plan_hash.into();
        let pending_anchor_uri = pending_anchor_uri.into();
        if request_id.trim().is_empty() || pending_anchor_uri.trim().is_empty() {
            return Err(StoreError::Invalid {
                field: "request_id",
                reason: "must be non-empty",
            });
        }
        if !is_lower_hex_64(&plan_hash) {
            return Err(StoreError::Invalid {
                field: "plan_hash",
                reason: "must be 64-char lowercase hex",
            });
        }

        let (completion, inner) = ReceiptCompletionHandle::new();
        let msg = QueuedAuditWrite {
            chain_key: chain_storage_key(chain),
            entry: entry.clone(),
            class: AuditEventClass::Standard,
            completion: inner,
        };
        Self::enqueue_ring(&self.standard_ring, &self.wake_signal, msg)?;

        Ok(PendingReadOutcome {
            pending: PendingReadReceipt {
                receipt_status: "PENDING".to_owned(),
                receipt_id: format!("urn:uuid:{}", Uuid::now_v7()),
                request_id,
                plan_hash,
                pending_anchor_uri,
                task_id,
            },
            completion,
        })
    }

    /// Enqueues a read receipt onto the isolated bounded `sync_read_receipts` lane (`REC-007`, `INV-02`).
    ///
    /// Sheds with [`StoreError::Busy`] when the bounded queue (`sync_receipt_queue_capacity`) is full.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Invalid`] or [`StoreError::Busy`].
    pub fn append_sync_read_receipt(
        &self,
        chain: &AuditChain,
        entry: &AuditEntry,
    ) -> Result<ReceiptCompletionHandle, StoreError> {
        validate_entry(entry)?;
        let (completion, inner) = ReceiptCompletionHandle::new();
        let msg = QueuedAuditWrite {
            chain_key: chain_storage_key(chain),
            entry: entry.clone(),
            class: AuditEventClass::Standard,
            completion: inner,
        };
        Self::enqueue_ring(&self.sync_receipt_ring, &self.wake_signal, msg)?;
        Ok(completion)
    }

    /// Submits onto the isolated `sync_read_receipts` lane and blocks for commit (`REC-007`).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on validation, saturation (`StoreError::Busy`), or commit failure.
    pub fn append_sync_read_receipt_blocking(
        &self,
        chain: &AuditChain,
        entry: &AuditEntry,
    ) -> Result<AuditRecord, StoreError> {
        self.append_sync_read_receipt(chain, entry)?.wait()
    }

    /// Appends a `Privileged` event and waits for durable synchronous commit (`SEC-090`).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on validation, saturation, or SQLite commit failure.
    pub fn append_privileged(
        &self,
        chain: &AuditChain,
        entry: &AuditEntry,
    ) -> Result<AuditRecord, StoreError> {
        validate_entry(entry)?;
        let (completion, inner) = ReceiptCompletionHandle::new();
        let msg = QueuedAuditWrite {
            chain_key: chain_storage_key(chain),
            entry: entry.clone(),
            class: AuditEventClass::Privileged,
            completion: inner,
        };
        Self::enqueue_ring(&self.privileged_ring, &self.wake_signal, msg)?;
        completion.wait()
    }

    /// Flushes any buffered `BATCHED_ASYNC` standard records to SQLite synchronously.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the control channel is saturated/closed or SQLite flush fails.
    pub fn flush(&self) -> Result<(), StoreError> {
        let done = Arc::new(CompletionInner::default());
        Self::enqueue_ring(
            &self.control_ring,
            &self.wake_signal,
            ControlMsg::Flush(Arc::clone(&done)),
        )?;
        done.wait_result()
    }

    fn run_in_memory_query<T: Send + 'static>(
        &self,
        build: impl FnOnce(Arc<CompletionInner<T>>) -> InMemoryQuery,
    ) -> Result<T, StoreError> {
        let completion = Arc::new(CompletionInner::default());
        let query = build(Arc::clone(&completion));
        Self::enqueue_ring(
            &self.control_ring,
            &self.wake_signal,
            ControlMsg::InMemoryRead(query),
        )?;
        completion.wait_result()
    }

    /// Lists records from `chain` starting at `from_seq` via a non-blocking read connection.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if `from_seq == 0` or SQLite query fails.
    pub fn list_records(
        &self,
        chain: &AuditChain,
        from_seq: u64,
        limit: usize,
    ) -> Result<Vec<AuditRecord>, StoreError> {
        if from_seq == 0 {
            return Err(StoreError::Invalid {
                field: "from_seq",
                reason: "audit sequence numbers are 1-based",
            });
        }
        let chain_key = chain_storage_key(chain);
        let from_i64 = i64::try_from(from_seq).map_err(|_| StoreError::QuotaExceeded)?;
        let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);

        if let Some(ref pool) = self.read_pool {
            pool.with_conn(|conn| {
                SqliteAuditLog::load_records_since_seq(conn, &chain_key, from_i64, limit_i64)
            })
        } else {
            self.run_in_memory_query(|completion| InMemoryQuery::ListRecords {
                chain_key,
                from_seq: from_i64,
                limit: limit_i64,
                completion,
            })
        }
    }

    /// Ensures `chain` has a persisted `tenant_salt` and returns its `auditChainCommitment` (`REC-008`).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if SQLite operations fail.
    pub fn ensure_chain_commitment(&self, chain: &AuditChain) -> Result<[u8; 32], StoreError> {
        // Route through writer so row creation works even when read_pool is read-only.
        self.run_in_memory_query(|completion| InMemoryQuery::EnsureCommitment {
            chain: chain.clone(),
            completion,
        })
    }

    /// Prepares an unsigned `AuditAnchorV2` epoch checkpoint (`REC-004`).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if flushing or Merkle computation fails.
    pub fn prepare_epoch_checkpoint(
        &self,
        chain: &AuditChain,
        pseudonymous_chain_id: bool,
    ) -> Result<Option<PreparedEpochCheckpoint>, StoreError> {
        self.flush()?;
        self.run_in_memory_query(|completion| InMemoryQuery::PrepareEpoch {
            chain: chain.clone(),
            pseudonymous_chain_id,
            completion,
        })
    }

    /// Commits a signed [`StoredAnchorV2`] checkpoint via the dedicated writer thread (`REC-004`).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if validation or persistence fails.
    pub fn commit_signed_anchor_v2(&self, anchor: &StoredAnchorV2) -> Result<(), StoreError> {
        let done = Arc::new(CompletionInner::default());
        Self::enqueue_ring(
            &self.control_ring,
            &self.wake_signal,
            ControlMsg::CommitAnchorV2 {
                anchor: anchor.clone(),
                completion: Arc::clone(&done),
            },
        )?;
        done.wait_result()
    }

    /// Computes a [`StoredAnchorInclusion`] proof for `seq` on `chain` (`REC-004`).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on invalid `seq` or corrupt stored data.
    pub fn inclusion_proof_for_seq(
        &self,
        chain: &AuditChain,
        seq: u64,
    ) -> Result<Option<StoredAnchorInclusion>, StoreError> {
        if let Some(ref pool) = self.read_pool {
            pool.with_conn(|conn| db_inclusion_proof_for_seq(conn, chain, seq))
        } else {
            self.run_in_memory_query(|completion| InMemoryQuery::InclusionProof {
                chain: chain.clone(),
                seq,
                completion,
            })
        }
    }
}

impl AuditLog for NonBlockingAuditSequencer {
    fn append_chain(
        &self,
        chain: &AuditChain,
        entry: &AuditEntry,
    ) -> Result<AuditRecord, StoreError> {
        validate_entry(entry)?;
        let class = classify_audit_action(&entry.action);
        if class == AuditEventClass::Privileged {
            return self.append_privileged(chain, entry);
        }
        if self.config.sync_read_receipts {
            return self.append_sync_read_receipt_blocking(chain, entry);
        }
        let (completion, inner) = ReceiptCompletionHandle::new();
        let msg = QueuedAuditWrite {
            chain_key: chain_storage_key(chain),
            entry: entry.clone(),
            class: AuditEventClass::Standard,
            completion: inner,
        };
        Self::enqueue_ring(&self.standard_ring, &self.wake_signal, msg)?;
        completion.wait()
    }

    fn chain_head(&self, chain: &AuditChain) -> Result<Option<(u64, [u8; 32])>, StoreError> {
        let chain_key = chain_storage_key(chain);
        if let Some(ref pool) = self.read_pool {
            pool.with_conn(|conn| {
                let row: Option<(i64, Vec<u8>)> = conn
                    .query_row(
                        "SELECT seq, hash FROM audit WHERE chain_key = ?1 ORDER BY rowid DESC LIMIT 1",
                        params![chain_key],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .optional()
                    .map_err(map_sqlite_err)?;
                let Some((seq_i64, hash_blob)) = row else {
                    return Ok(None);
                };
                let seq = u64::try_from(seq_i64).map_err(|_| StoreError::Corrupt)?;
                let hash: [u8; 32] = hash_blob.try_into().map_err(|_| StoreError::Corrupt)?;
                Ok(Some((seq, hash)))
            })
        } else {
            self.run_in_memory_query(|completion| InMemoryQuery::ChainHead {
                chain_key,
                completion,
            })
        }
    }

    fn verify_chain(
        &self,
        chain: &AuditChain,
        last_n: Option<u64>,
    ) -> Result<AuditVerifyReport, StoreError> {
        self.flush()?;
        let chain_key = chain_storage_key(chain);
        if let Some(ref pool) = self.read_pool {
            pool.with_conn(|conn| SqliteAuditLog::verify_chain_key_locked(conn, &chain_key, last_n))
        } else {
            self.run_in_memory_query(|completion| InMemoryQuery::VerifyChain {
                chain_key,
                last_n,
                completion,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::task::Waker;
    use std::time::{Duration, Instant};

    use gap_core::clock::Timestamp;
    use gap_core::ids::TenantId;
    use tempfile::tempdir;

    use super::*;

    fn sample_entry(ts_ms: i64, action: &str) -> AuditEntry {
        AuditEntry {
            ts: Timestamp::from_unix_millis(ts_ms).expect("ts"),
            actor_chain: vec!["agent:planner".to_owned()],
            action: action.to_owned(),
            resource: "crm.Customer".to_owned(),
            decision: "ALLOW".to_owned(),
            details_json: "{}".to_owned(),
        }
    }

    fn noop_waker(flag: Arc<AtomicBool>) -> Waker {
        struct FlagWake(Arc<AtomicBool>);
        impl std::task::Wake for FlagWake {
            fn wake(self: Arc<Self>) {
                self.0.store(true, Ordering::SeqCst);
            }
        }
        Waker::from(Arc::new(FlagWake(flag)))
    }

    // spec: REC-007, INV-02
    #[test]
    fn inv_02_sync_read_receipts_shed_bounded_queue_without_blocking_standard_reads() {
        let dir = tempdir().expect("tempdir");
        let db_path = dir.path().join("audit-seq.db");
        let mut cfg = AuditSequencerConfig::file(&db_path);
        cfg.sync_receipt_queue_capacity = 2;
        cfg.batch_window_ms = 50;
        cfg.artificial_fsync_delay = Some(Duration::from_millis(80));

        let seq = NonBlockingAuditSequencer::open(cfg).expect("open sequencer");
        let tenant = TenantId::new("acme").expect("t").scope();
        let chain = AuditChain::Tenant(tenant);

        // Seed 1 committed record so chain_head/list_records have committed WAL data.
        let r1 = seq
            .append_privileged(&chain, &sample_entry(1_000, "mutate.seed"))
            .expect("seed");
        assert_eq!(r1.seq, 1);

        // Saturate sync_read_receipts queue while writer sleeps in simulated fsync.
        let h1 = seq
            .append_sync_read_receipt(&chain, &sample_entry(2_000, "execute.read1"))
            .expect("sync 1");
        let h2 = seq
            .append_sync_read_receipt(&chain, &sample_entry(2_001, "execute.read2"))
            .expect("sync 2");
        let mut shed_count = 0usize;
        let mut extra_handles = Vec::new();
        for i in 0..8 {
            match seq
                .append_sync_read_receipt(&chain, &sample_entry(2_010 + i, "execute.read_overflow"))
            {
                Ok(h) => extra_handles.push(h),
                Err(StoreError::Busy) => shed_count += 1,
                Err(other) => panic!("unexpected error: {other:?}"),
            }
        }
        assert!(
            shed_count >= 1,
            "bounded sync queue must shed excess with StoreError::Busy"
        );

        // Standard BATCHED_ASYNC read and read-only chain_head must return immediately (< 40ms << 80ms fsync).
        let t0 = Instant::now();
        let pending_out = seq
            .append_standard_async(
                &chain,
                &sample_entry(3_000, "execute.std"),
                "req-std-1",
                "a".repeat(64),
                "urn:gap:receipt:pending-1",
                None,
            )
            .expect("standard async non-blocking");
        let head = seq.chain_head(&chain).expect("non-blocking chain_head");
        assert!(head.is_some());
        assert!(
            t0.elapsed() < Duration::from_millis(40),
            "standard async + read-only query blocked on sync_read_receipts fsync: {:?}",
            t0.elapsed()
        );
        assert_eq!(pending_out.pending.receipt_status, "PENDING");

        let rec1 = h1.wait().expect("h1");
        let rec2 = h2.wait().expect("h2");
        assert!(rec1.seq >= 2);
        assert!(rec2.seq >= 2);
        for h in extra_handles {
            let _ = h.wait().expect("extra");
        }
        let std_rec = pending_out.completion.wait().expect("std finalized");
        assert!(std_rec.seq >= 2);

        let rep = seq.verify_chain(&chain, None).expect("verify");
        assert!(matches!(rep, AuditVerifyReport::Intact { .. }));
    }

    // spec: REC-007, INV-14, SEC-090
    #[test]
    fn concurrent_mixed_privileged_sync_receipt_and_batched_reads_preserve_contiguous_chain() {
        let dir = tempdir().expect("tempdir");
        let db_path = dir.path().join("audit-concurrent.db");
        let mut cfg = AuditSequencerConfig::file(&db_path);
        cfg.sync_receipt_queue_capacity = 32;
        cfg.batch_window_ms = 20;
        let seq = Arc::new(NonBlockingAuditSequencer::open(cfg).expect("open"));
        let tenant = TenantId::new("default").expect("t").scope();
        let chain = AuditChain::Tenant(tenant);

        let mut joins = Vec::new();
        for tid in 0..8_i64 {
            let s = Arc::clone(&seq);
            let ch = chain.clone();
            joins.push(std::thread::spawn(move || {
                for j in 0..5_i64 {
                    let ts = 10_000 + tid * 100 + j;
                    match j % 3 {
                        0 => {
                            s.append_privileged(&ch, &sample_entry(ts, "mutate.item"))
                                .expect("priv");
                        }
                        1 => {
                            s.append_sync_read_receipt_blocking(
                                &ch,
                                &sample_entry(ts, "execute.read"),
                            )
                            .expect("sync read");
                        }
                        _ => {
                            let out = s
                                .append_standard_async(
                                    &ch,
                                    &sample_entry(ts, "discover.search"),
                                    format!("req-{tid}-{j}"),
                                    "b".repeat(64),
                                    format!("urn:gap:receipt:{tid}-{j}"),
                                    None,
                                )
                                .expect("async read");
                            out.completion.wait().expect("async finalized");
                        }
                    }
                }
            }));
        }
        for j in joins {
            j.join().expect("thread join");
        }
        seq.flush().expect("flush");

        let rep = seq.verify_chain(&chain, None).expect("verify chain");
        assert!(
            matches!(rep, AuditVerifyReport::Intact { head_seq: 40, .. }),
            "expected contiguous 40 records, got {rep:?}"
        );
    }

    // spec: REC-007
    #[test]
    fn receipt_completion_handle_supports_pure_std_future_polling() {
        let dir = tempdir().expect("tempdir");
        let mut cfg = AuditSequencerConfig::file(dir.path().join("audit-fut.db"));
        cfg.batch_window_ms = 100;
        let seq = NonBlockingAuditSequencer::open(cfg).expect("open");
        let chain = AuditChain::System;

        let out = seq
            .append_standard_async(
                &chain,
                &sample_entry(5_000, "execute.read"),
                "req-fut",
                "c".repeat(64),
                "urn:gap:receipt:fut",
                None,
            )
            .expect("enqueue");

        let woken = Arc::new(AtomicBool::new(false));
        let waker = noop_waker(Arc::clone(&woken));
        let mut handle = out.completion;
        let mut cx = Context::from_waker(&waker);
        assert!(matches!(Pin::new(&mut handle).poll(&mut cx), Poll::Pending));

        seq.flush().expect("flush");
        match Pin::new(&mut handle).poll(&mut cx) {
            Poll::Ready(Ok(rec)) => assert_eq!(rec.seq, 1),
            other => panic!("expected Ready(Ok), got {other:?}"),
        }
        assert!(woken.load(Ordering::SeqCst));
    }

    // spec: REC-007, INV-14
    #[test]
    fn drop_flushes_pending_standard_async_reads_before_worker_exits() {
        let dir = tempdir().expect("tempdir");
        let db_path = dir.path().join("audit-drop.db");
        let mut cfg = AuditSequencerConfig::file(&db_path);
        cfg.batch_window_ms = 100;

        let handle = {
            let seq = NonBlockingAuditSequencer::open(cfg.clone()).expect("open");
            let chain = AuditChain::System;
            let out = seq
                .append_standard_async(
                    &chain,
                    &sample_entry(9_000, "execute.drop_flush"),
                    "req-drop",
                    "d".repeat(64),
                    "urn:gap:receipt:drop",
                    None,
                )
                .expect("enqueue");
            drop(seq);
            out.completion
        };

        let rec = handle.wait().expect("flushed on drop");
        assert_eq!(rec.seq, 1);

        let reopened = NonBlockingAuditSequencer::open(cfg).expect("reopen");
        let rep = reopened
            .verify_chain(&AuditChain::System, None)
            .expect("verify");
        assert!(matches!(rep, AuditVerifyReport::Intact { head_seq: 1, .. }));
    }

    // spec: REC-007
    #[test]
    fn receipt_completion_handle_broadcasts_ok_and_err_to_multiple_clones() {
        let dir = tempdir().expect("tempdir");
        let mut cfg = AuditSequencerConfig::file(dir.path().join("audit-broadcast.db"));
        cfg.batch_window_ms = 100;
        let seq = NonBlockingAuditSequencer::open(cfg).expect("open");
        let chain = AuditChain::System;

        let out = seq
            .append_standard_async(
                &chain,
                &sample_entry(6_000, "execute.read_broadcast"),
                "req-broadcast-ok",
                "e".repeat(64),
                "urn:gap:receipt:broadcast-ok",
                None,
            )
            .expect("enqueue");

        let mut h1 = out.completion;
        let mut h2 = h1.clone();
        let mut h3 = h1.clone();

        let woken1 = Arc::new(AtomicBool::new(false));
        let woken2 = Arc::new(AtomicBool::new(false));
        let woken3 = Arc::new(AtomicBool::new(false));
        let w1 = noop_waker(Arc::clone(&woken1));
        let w2 = noop_waker(Arc::clone(&woken2));
        let w3 = noop_waker(Arc::clone(&woken3));
        let mut cx1 = Context::from_waker(&w1);
        let mut cx2 = Context::from_waker(&w2);
        let mut cx3 = Context::from_waker(&w3);

        assert!(matches!(Pin::new(&mut h1).poll(&mut cx1), Poll::Pending));
        assert!(matches!(Pin::new(&mut h2).poll(&mut cx2), Poll::Pending));
        assert!(matches!(Pin::new(&mut h3).poll(&mut cx3), Poll::Pending));
        // Dropping one waiter must not remove the wakers of remaining clones.
        drop(h3);

        seq.flush().expect("flush");
        assert!(woken1.load(Ordering::SeqCst));
        assert!(woken2.load(Ordering::SeqCst));
        assert!(!woken3.load(Ordering::SeqCst));

        // try_take is non-destructive across repeated calls and clones.
        let peek1 = h1.try_take().expect("ready 1").expect("ok 1");
        let peek2 = h2.try_take().expect("ready 2").expect("ok 2");
        assert_eq!(peek1.seq, 1);
        assert_eq!(peek2, peek1);

        // Both Future clones resolve with Ok(AuditRecord).
        match Pin::new(&mut h1).poll(&mut cx1) {
            Poll::Ready(Ok(rec)) => assert_eq!(rec, peek1),
            other => panic!("expected h1 Ready(Ok), got {other:?}"),
        }
        match Pin::new(&mut h2).poll(&mut cx2) {
            Poll::Ready(Ok(rec)) => assert_eq!(rec, peek1),
            other => panic!("expected h2 Ready(Ok), got {other:?}"),
        }

        // Cloned handle created post-resolution also resolves via wait() and wait_timeout().
        let h_late = h1.clone();
        assert_eq!(
            h_late
                .wait_timeout(Duration::from_millis(10))
                .expect("wait_timeout"),
            Some(peek1.clone())
        );
        assert_eq!(h_late.wait().expect("wait"), peek1);

        // Error outcome is also broadcast to all clones and preserved across try_take().
        let (err_h1, err_inner) = ReceiptCompletionHandle::new();
        let mut err_h1 = err_h1;
        let mut err_h2 = err_h1.clone();
        let err_h3 = err_h1.clone();
        let err_woken1 = Arc::new(AtomicBool::new(false));
        let err_woken2 = Arc::new(AtomicBool::new(false));
        let ew1 = noop_waker(Arc::clone(&err_woken1));
        let ew2 = noop_waker(Arc::clone(&err_woken2));
        let mut ecx1 = Context::from_waker(&ew1);
        let mut ecx2 = Context::from_waker(&ew2);

        assert!(matches!(
            Pin::new(&mut err_h1).poll(&mut ecx1),
            Poll::Pending
        ));
        assert!(matches!(
            Pin::new(&mut err_h2).poll(&mut ecx2),
            Poll::Pending
        ));

        err_inner.resolve(Err(StoreError::Corrupt));
        assert!(err_woken1.load(Ordering::SeqCst));
        assert!(err_woken2.load(Ordering::SeqCst));
        assert_eq!(err_h3.try_take(), Some(Err(StoreError::Corrupt)));
        assert_eq!(err_h3.try_take(), Some(Err(StoreError::Corrupt)));
        assert_eq!(
            Pin::new(&mut err_h1).poll(&mut ecx1),
            Poll::Ready(Err(StoreError::Corrupt))
        );
        assert_eq!(
            Pin::new(&mut err_h2).poll(&mut ecx2),
            Poll::Ready(Err(StoreError::Corrupt))
        );
    }
}
