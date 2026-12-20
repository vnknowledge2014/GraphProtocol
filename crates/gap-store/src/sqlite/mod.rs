//! SQLite [`crate::ContextStore`] and [`crate::ContextMaintenance`] backend (`ADR-020`, `ADR-025`, `ING-064`..`ING-067`).

pub(crate) mod backup;
pub(crate) mod crud;
pub(crate) mod maintenance;
#[cfg(test)]
mod plan_tests;
pub mod schema;
pub(crate) mod search;
pub(crate) mod traverse;

use std::fs;
use std::io::{self, Read};
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::Duration;

use gap_core::clock::{Clock, Timestamp};
use gap_core::ids::TenantScope;
use rusqlite::limits::Limit;
use rusqlite::{Connection, ErrorCode as SqliteErrorCode, OpenFlags};
use uuid::{Builder as UuidBuilder, Uuid};

use crate::error::StoreError;
pub use crate::sqlite::schema::{FORMAT_VERSION, Migration};
use crate::store::ContextStore;
use crate::types::{
    BatchResult, Caller, DEFAULT_MAX_EDGES_PER_TENANT, DEFAULT_MAX_NODES_PER_TENANT, Edge, EdgeId,
    GraphCounts, NewEdge, NewNode, Node, NodeId, TraverseQuery, TraverseResult,
};

/// Default SQLite `busy_timeout` in milliseconds (`m2-01-design.md` §8).
pub const DEFAULT_BUSY_TIMEOUT_MS: u32 = 5_000;

/// Default read-only connection pool size (`m2-01-design.md` §8).
pub const DEFAULT_READER_POOL_SIZE: usize = 4;

/// Default `SQLITE_LIMIT_LENGTH` cap in bytes (`16 MiB`, `m2-01-design.md` §8).
pub const DEFAULT_MAX_LENGTH_BYTES: i32 = 16 * 1024 * 1024;

/// Default `SQLITE_LIMIT_SQL_LENGTH` cap in bytes (`1 MiB`, `m2-01-design.md` §8).
pub const DEFAULT_MAX_SQL_LENGTH_BYTES: i32 = 1_048_576;

/// Default `SQLITE_LIMIT_VARIABLE_NUMBER` cap (`m2-01-design.md` §8).
pub const DEFAULT_MAX_VARIABLE_NUMBER: i32 = 32_766;

const SQLITE_MAGIC_HEADER: &[u8; 16] = b"SQLite format 3\0";

/// WAL `PRAGMA synchronous` durability mode (`m2-01-design.md` §8).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Durability {
    /// `PRAGMA synchronous = FULL` (default).
    #[default]
    Full,
    /// `PRAGMA synchronous = NORMAL`.
    Normal,
    /// `PRAGMA synchronous = OFF` (test/ephemeral benches only).
    Off,
}

impl Durability {
    const fn pragma_sql(self) -> &'static str {
        match self {
            Self::Full => "PRAGMA synchronous = FULL;",
            Self::Normal => "PRAGMA synchronous = NORMAL;",
            Self::Off => "PRAGMA synchronous = OFF;",
        }
    }
}

/// Configuration for [`SqliteContextStore`] (`ING-064`, `m2-01-design.md` §8).
#[derive(Debug, Clone)]
pub struct SqliteConfig {
    /// Filesystem path of the SQLite database file.
    pub path: PathBuf,
    /// WAL `synchronous` setting (default [`Durability::Full`]).
    pub durability: Durability,
    /// Number of read-only connections in the reader pool (default `4`).
    pub reader_pool_size: NonZeroUsize,
    /// Per-connection `busy_timeout` in milliseconds (default `5,000`).
    pub busy_timeout_ms: u32,
    /// Per-tenant active node ceiling (default `5,000,000`, `ING-064`).
    pub max_nodes_per_tenant: u64,
    /// Per-tenant active edge ceiling (default `20,000,000`, `ING-064`).
    pub max_edges_per_tenant: u64,
    /// `SQLITE_LIMIT_LENGTH` cap in bytes.
    pub max_length_bytes: i32,
    /// `SQLITE_LIMIT_SQL_LENGTH` cap in bytes.
    pub max_sql_length_bytes: i32,
    /// `SQLITE_LIMIT_VARIABLE_NUMBER` cap.
    pub max_variable_number: i32,
}

impl SqliteConfig {
    /// Creates a [`SqliteConfig`] for `path` with spec defaults.
    #[must_use]
    pub fn new(path: impl Into<PathBuf>) -> Self {
        let pool_size = match NonZeroUsize::new(DEFAULT_READER_POOL_SIZE) {
            Some(nz) => nz,
            None => NonZeroUsize::MIN,
        };
        Self {
            path: path.into(),
            durability: Durability::Full,
            reader_pool_size: pool_size,
            busy_timeout_ms: DEFAULT_BUSY_TIMEOUT_MS,
            max_nodes_per_tenant: DEFAULT_MAX_NODES_PER_TENANT,
            max_edges_per_tenant: DEFAULT_MAX_EDGES_PER_TENANT,
            max_length_bytes: DEFAULT_MAX_LENGTH_BYTES,
            max_sql_length_bytes: DEFAULT_MAX_SQL_LENGTH_BYTES,
            max_variable_number: DEFAULT_MAX_VARIABLE_NUMBER,
        }
    }
}

pub(crate) fn ensure_private_dir(dir: &Path) -> Result<(), StoreError> {
    if dir.as_os_str().is_empty() || dir.exists() {
        return Ok(());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|_| StoreError::Backend)?;
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(dir).map_err(|_| StoreError::Backend)?;
    }
    Ok(())
}

pub(crate) fn ensure_private_parent_dir(path: &Path) -> Result<(), StoreError> {
    if let Some(parent) = path.parent() {
        ensure_private_dir(parent)?;
    }
    Ok(())
}

pub(crate) fn precreate_private_file_0600(path: &Path) -> Result<(), StoreError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
        {
            Ok(_) => Ok(()),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => secure_single_file_0600(path),
            Err(_) => Err(StoreError::Backend),
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(())
    }
}

pub(crate) fn secure_single_file_0600(path: &Path) -> Result<(), StoreError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = match fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(_) => return Err(StoreError::Backend),
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(StoreError::Backend);
        }
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .map_err(|_| StoreError::Backend)?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

pub(crate) fn secure_sqlite_file_permissions(path: &Path) -> Result<(), StoreError> {
    secure_single_file_0600(path)?;
    for suffix in ["-wal", "-shm"] {
        let mut os = path.as_os_str().to_os_string();
        os.push(suffix);
        secure_single_file_0600(Path::new(&os))?;
    }
    Ok(())
}

pub(crate) fn lock_unpoisoned<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    match mutex.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

/// Maps a [`rusqlite::Error`] into a wire-safe [`StoreError`] without leaking SQL text or paths (`INV-15`).
pub(crate) fn map_sqlite_err(err: rusqlite::Error) -> StoreError {
    if let Some(code) = err.sqlite_error_code() {
        match code {
            SqliteErrorCode::DatabaseBusy | SqliteErrorCode::DatabaseLocked => {
                return StoreError::Busy;
            }
            SqliteErrorCode::DatabaseCorrupt | SqliteErrorCode::NotADatabase => {
                return StoreError::Corrupt;
            }
            SqliteErrorCode::ConstraintViolation => {
                return StoreError::Conflict;
            }
            other => {
                tracing::warn!(sqlite_code = ?other, "sqlite engine error");
                return StoreError::Backend;
            }
        }
    }
    tracing::warn!("sqlite driver error without extended code");
    StoreError::Backend
}

pub(crate) fn apply_connection_limits(
    conn: &Connection,
    config: &SqliteConfig,
) -> Result<(), StoreError> {
    if config.max_length_bytes <= 0
        || config.max_sql_length_bytes <= 0
        || config.max_variable_number <= 0
    {
        return Err(StoreError::Invalid {
            field: "sqlite_limits",
            reason: "connection limits must be positive",
        });
    }
    conn.set_limit(Limit::SQLITE_LIMIT_LENGTH, config.max_length_bytes)
        .map_err(map_sqlite_err)?;
    conn.set_limit(Limit::SQLITE_LIMIT_SQL_LENGTH, config.max_sql_length_bytes)
        .map_err(map_sqlite_err)?;
    conn.set_limit(
        Limit::SQLITE_LIMIT_VARIABLE_NUMBER,
        config.max_variable_number,
    )
    .map_err(map_sqlite_err)?;
    Ok(())
}

fn configure_writer_connection(conn: &Connection, config: &SqliteConfig) -> Result<(), StoreError> {
    conn.busy_timeout(Duration::from_millis(u64::from(config.busy_timeout_ms)))
        .map_err(map_sqlite_err)?;
    apply_connection_limits(conn, config)?;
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
        tracing::warn!(journal_mode = %mode, "sqlite failed to enter WAL mode");
        return Err(StoreError::Backend);
    }
    conn.execute_batch(config.durability.pragma_sql())
        .map_err(map_sqlite_err)?;
    Ok(())
}

pub(crate) fn open_configured_reader(config: &SqliteConfig) -> Result<Connection, StoreError> {
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags(&config.path, flags).map_err(map_sqlite_err)?;
    conn.busy_timeout(Duration::from_millis(u64::from(config.busy_timeout_ms)))
        .map_err(map_sqlite_err)?;
    apply_connection_limits(&conn, config)?;
    conn.execute_batch(
        "PRAGMA trusted_schema = OFF;
         PRAGMA cell_size_check = ON;
         PRAGMA foreign_keys = ON;
         PRAGMA query_only = ON;",
    )
    .map_err(map_sqlite_err)?;
    Ok(conn)
}

/// Reads only the bounded SQLite 3 file-header prefix (`min_bytes`, at least 16 bytes) without
/// loading the entire file into memory.
///
/// Never call `fs::read(path)` on a database or backup file: default tenant ceilings are 5M nodes
/// and 20M edges (`ING-064`), so production database files are gigabytes in size and reading the
/// whole file just to inspect its 16/100-byte header would spike RAM by the full database size on
/// every `open` and `restore_from`.
pub(crate) fn read_sqlite_header_prefix(path: &Path, min_bytes: usize) -> Result<(), StoreError> {
    let required = min_bytes.max(SQLITE_MAGIC_HEADER.len());
    let file = fs::File::open(path).map_err(|err| match err.kind() {
        io::ErrorKind::NotFound => StoreError::NotFound,
        _ => StoreError::Backend,
    })?;
    let mut header = Vec::with_capacity(required);
    let take_len = u64::try_from(required).unwrap_or(100);
    file.take(take_len)
        .read_to_end(&mut header)
        .map_err(|_| StoreError::Backend)?;
    if header.len() < required || &header[..SQLITE_MAGIC_HEADER.len()] != SQLITE_MAGIC_HEADER {
        return Err(StoreError::Corrupt);
    }
    Ok(())
}

/// Probes an existing non-empty file read-only so `user_version > FORMAT_VERSION` or non-SQLite
/// files fail *before* any write handle or WAL header mutation occurs (`m2-01-design.md` §8).
fn probe_existing_file_readonly(path: &Path) -> Result<(), StoreError> {
    let meta = match fs::metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(_) => return Err(StoreError::Backend),
    };
    if meta.is_dir() {
        return Err(StoreError::Backend);
    }
    if meta.len() == 0 {
        return Ok(());
    }
    read_sqlite_header_prefix(path, SQLITE_MAGIC_HEADER.len())?;
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags(path, flags).map_err(map_sqlite_err)?;
    conn.execute_batch(
        "PRAGMA trusted_schema = OFF;
         PRAGMA cell_size_check = ON;",
    )
    .map_err(map_sqlite_err)?;
    let found = schema::read_user_version(&conn)?;
    if found > FORMAT_VERSION {
        return Err(StoreError::FormatTooNew {
            found,
            supported: FORMAT_VERSION,
        });
    }
    Ok(())
}

pub(crate) struct ReaderPool {
    conns: Mutex<Vec<Connection>>,
    available: Condvar,
}

impl ReaderPool {
    fn new(conns: Vec<Connection>) -> Self {
        Self {
            conns: Mutex::new(conns),
            available: Condvar::new(),
        }
    }

    pub(crate) fn checkout(&self) -> ReaderGuard<'_> {
        let mut guard = lock_unpoisoned(&self.conns);
        loop {
            if let Some(conn) = guard.pop() {
                return ReaderGuard {
                    pool: self,
                    conn: Some(conn),
                };
            }
            guard = match self.available.wait(guard) {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
        }
    }
}

/// RAII checkout guard returning a read-only [`Connection`] to [`ReaderPool`] on drop.
pub(crate) struct ReaderGuard<'a> {
    pool: &'a ReaderPool,
    conn: Option<Connection>,
}

impl ReaderGuard<'_> {
    pub(crate) fn conn(&self) -> Result<&Connection, StoreError> {
        self.conn.as_ref().ok_or(StoreError::Backend)
    }
}

impl Drop for ReaderGuard<'_> {
    fn drop(&mut self) {
        if let Some(conn) = self.conn.take() {
            let mut guard = lock_unpoisoned(&self.pool.conns);
            guard.push(conn);
            drop(guard);
            self.pool.available.notify_one();
        }
    }
}

/// SQLite-backed [`crate::ContextStore`] and [`crate::ContextMaintenance`] (`ADR-020`, `ADR-025`).
pub struct SqliteContextStore {
    pub(crate) config: SqliteConfig,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) writer: Mutex<Connection>,
    pub(crate) readers: ReaderPool,
    uuid_seq: AtomicU64,
}

impl std::fmt::Debug for SqliteContextStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SqliteContextStore")
            .field("durability", &self.config.durability)
            .field("reader_pool_size", &self.config.reader_pool_size)
            .field("max_nodes_per_tenant", &self.config.max_nodes_per_tenant)
            .field("max_edges_per_tenant", &self.config.max_edges_per_tenant)
            .finish_non_exhaustive()
    }
}

impl SqliteContextStore {
    /// Opens or creates a WAL-enabled SQLite context store at `config.path`, applying migrations
    /// up to [`FORMAT_VERSION`].
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::FormatTooNew`] without modifying the database file if its
    /// `PRAGMA user_version` exceeds [`FORMAT_VERSION`].
    pub fn open(config: SqliteConfig, clock: Arc<dyn Clock>) -> Result<Self, StoreError> {
        ensure_private_parent_dir(&config.path)?;

        probe_existing_file_readonly(&config.path)?;
        precreate_private_file_0600(&config.path)?;

        let writer_flags = OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let mut writer =
            Connection::open_with_flags(&config.path, writer_flags).map_err(map_sqlite_err)?;
        configure_writer_connection(&writer, &config)?;
        secure_sqlite_file_permissions(&config.path)?;
        schema::apply_migrations(&mut writer)?;
        schema::verify_required_tables(&writer)?;

        let mut reader_conns = Vec::with_capacity(config.reader_pool_size.get());
        for _ in 0..config.reader_pool_size.get() {
            reader_conns.push(open_configured_reader(&config)?);
        }
        secure_sqlite_file_permissions(&config.path)?;

        Ok(Self {
            config,
            clock,
            writer: Mutex::new(writer),
            readers: ReaderPool::new(reader_conns),
            uuid_seq: AtomicU64::new(0),
        })
    }

    /// Returns a reference to the injected [`Clock`].
    #[must_use]
    pub fn clock(&self) -> &Arc<dyn Clock> {
        &self.clock
    }

    /// Reads the active on-disk `PRAGMA user_version` through the read-only pool.
    pub fn format_version(&self) -> Result<u32, StoreError> {
        let guard = self.readers.checkout();
        schema::read_user_version(guard.conn()?)
    }

    /// Runs a non-blocking `PRAGMA wal_checkpoint(PASSIVE)` on the writer connection.
    pub fn wal_checkpoint_passive(&self) -> Result<(), StoreError> {
        let writer = lock_unpoisoned(&self.writer);
        writer
            .execute_batch("PRAGMA wal_checkpoint(PASSIVE);")
            .map_err(map_sqlite_err)
    }

    /// Mints an RFC 9562 UUIDv7 using the injected [`Clock`] (`INV-02`, never `SystemTime::now`)
    /// plus a monotonic counter and CSPRNG entropy.
    pub(crate) fn mint_uuid_v7(&self) -> Uuid {
        let unix_ms = u64::try_from(self.clock.unix_millis().max(0)).unwrap_or(0);
        let seq = self.uuid_seq.fetch_add(1, Ordering::Relaxed);
        let entropy = *Uuid::new_v4().as_bytes();
        let mut rand_bytes = [0u8; 10];
        let seq_hi = ((seq >> 8) as u8) & 0x0f;
        let seq_lo = (seq & 0xff) as u8;
        rand_bytes[0] = (entropy[0] & 0xf0) | seq_hi;
        rand_bytes[1] = seq_lo;
        rand_bytes[2..10].copy_from_slice(&entropy[2..10]);
        UuidBuilder::from_unix_timestamp_millis(unix_ms, &rand_bytes).into_uuid()
    }
}

impl ContextStore for SqliteContextStore {
    fn put_batch(
        &self,
        tenant: &TenantScope,
        writer: &Caller,
        nodes: &[NewNode],
        edges: &[NewEdge],
    ) -> Result<BatchResult, StoreError> {
        self.exec_put_batch(tenant, writer, nodes, edges)
    }

    fn get_node(
        &self,
        tenant: &TenantScope,
        caller: &Caller,
        id: &NodeId,
        as_of: Option<Timestamp>,
    ) -> Result<Option<Node>, StoreError> {
        self.exec_get_node(tenant, caller, id, as_of)
    }

    fn get_edge(
        &self,
        tenant: &TenantScope,
        caller: &Caller,
        id: &EdgeId,
        as_of: Option<Timestamp>,
    ) -> Result<Option<Edge>, StoreError> {
        self.exec_get_edge(tenant, caller, id, as_of)
    }

    fn tombstone_node(
        &self,
        tenant: &TenantScope,
        writer: &Caller,
        id: &NodeId,
    ) -> Result<(), StoreError> {
        self.exec_tombstone_node(tenant, writer, id)
    }

    fn delete_node(
        &self,
        tenant: &TenantScope,
        writer: &Caller,
        id: &NodeId,
    ) -> Result<(), StoreError> {
        self.exec_delete_node(tenant, writer, id)
    }

    fn counts(
        &self,
        tenant: &TenantScope,
        caller: &Caller,
        as_of: Option<Timestamp>,
    ) -> Result<GraphCounts, StoreError> {
        self.exec_counts(tenant, caller, as_of)
    }

    fn traverse(
        &self,
        tenant: &TenantScope,
        caller: &Caller,
        query: &TraverseQuery,
    ) -> Result<TraverseResult, StoreError> {
        self.exec_traverse(tenant, caller, query)
    }

    fn search_nodes(
        &self,
        tenant: &TenantScope,
        caller: &Caller,
        query: &str,
        limit: u32,
        as_of: Option<Timestamp>,
    ) -> Result<Vec<Node>, StoreError> {
        self.exec_search_nodes(tenant, caller, query, limit, as_of)
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::num::NonZeroUsize;
    use std::sync::{Arc, Barrier};
    use std::thread;

    use gap_core::clock::ManualClock;
    use rusqlite::limits::Limit;
    use rusqlite::{Connection, TransactionBehavior, params};
    use tempfile::TempDir;

    use super::*;

    // spec: ING-064, INV-02, ING-087 (ADR-020)
    #[test]
    fn fresh_and_version_0_databases_migrate_to_format_version() {
        let dir = TempDir::new().expect("tempdir");
        let clock: Arc<dyn Clock> = Arc::new(ManualClock::new(1_700_000_000_000));

        // 1. Fresh non-existent file.
        let fresh_path = dir.path().join("fresh.db");
        let store = SqliteContextStore::open(SqliteConfig::new(&fresh_path), Arc::clone(&clock))
            .expect("open fresh");
        {
            let reader = store.readers.checkout();
            assert_eq!(
                schema::read_user_version(reader.conn().expect("conn")).expect("ver"),
                FORMAT_VERSION
            );
        }
        drop(store);

        // 2. Existing version-0 SQLite database created via raw SQL.
        let v0_path = dir.path().join("v0.db");
        {
            let raw = Connection::open(&v0_path).expect("raw v0");
            raw.execute_batch(
                "PRAGMA journal_mode = DELETE;
                 PRAGMA user_version = 0;
                 CREATE TABLE bootstrap_marker (k TEXT PRIMARY KEY);
                 DROP TABLE bootstrap_marker;",
            )
            .expect("init v0");
        }
        let store_v0 = SqliteContextStore::open(SqliteConfig::new(&v0_path), clock)
            .expect("upgrade v0 -> FORMAT_VERSION");
        let reader = store_v0.readers.checkout();
        assert_eq!(
            schema::read_user_version(reader.conn().expect("conn")).expect("ver"),
            FORMAT_VERSION
        );
    }

    // spec: ING-064, ING-062 (ADR-020)
    #[test]
    fn previous_version_v1_raw_sql_database_upgrades_and_preserves_existing_rows() {
        let dir = TempDir::new().expect("tempdir");
        let v1_path = dir.path().join("v1.db");
        {
            let raw = Connection::open(&v1_path).expect("open raw v1");
            raw.execute_batch(
                "CREATE TABLE tenant_stats (
                    tenant TEXT NOT NULL,
                    node_count INTEGER NOT NULL DEFAULT 0,
                    edge_count INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (tenant)
                ) WITHOUT ROWID;
                CREATE TABLE nodes (
                    fts_rowid INTEGER PRIMARY KEY,
                    tenant TEXT NOT NULL,
                    id TEXT NOT NULL,
                    node_type TEXT NOT NULL,
                    label TEXT NOT NULL,
                    summary TEXT,
                    props_json TEXT NOT NULL,
                    scope TEXT NOT NULL,
                    base_scope TEXT NOT NULL,
                    owner_principal TEXT NOT NULL,
                    task_id TEXT,
                    group_name TEXT,
                    expires_at INTEGER,
                    prov_source TEXT NOT NULL,
                    prov_desc_hash TEXT,
                    prov_confidence REAL,
                    prov_extracted_at INTEGER,
                    prov_agent TEXT,
                    valid_from INTEGER NOT NULL,
                    valid_to INTEGER,
                    content_hash BLOB NOT NULL
                );
                CREATE UNIQUE INDEX idx_nodes_current ON nodes (tenant, id) WHERE valid_to IS NULL;
                CREATE INDEX idx_nodes_temporal ON nodes (tenant, id, valid_from, valid_to);
                CREATE TABLE edges (
                    edge_rowid INTEGER PRIMARY KEY,
                    tenant TEXT NOT NULL,
                    id TEXT NOT NULL,
                    edge_type TEXT NOT NULL,
                    from_id TEXT NOT NULL,
                    to_id TEXT NOT NULL,
                    props_json TEXT NOT NULL,
                    confidence REAL,
                    resolution TEXT NOT NULL,
                    prov_source TEXT NOT NULL,
                    prov_desc_hash TEXT,
                    prov_confidence REAL,
                    prov_extracted_at INTEGER,
                    prov_agent TEXT,
                    valid_from INTEGER NOT NULL,
                    valid_to INTEGER,
                    content_hash BLOB NOT NULL
                );
                CREATE UNIQUE INDEX idx_edges_current_quad ON edges (tenant, edge_type, from_id, to_id) WHERE valid_to IS NULL;
                CREATE UNIQUE INDEX idx_edges_current_id ON edges (tenant, id) WHERE valid_to IS NULL;
                CREATE INDEX idx_edges_from ON edges (tenant, from_id, valid_from, valid_to);
                CREATE INDEX idx_edges_to ON edges (tenant, to_id, valid_from, valid_to);
                CREATE INDEX idx_edges_id_temporal ON edges (tenant, id, valid_from, valid_to);
                CREATE VIRTUAL TABLE nodes_fts USING fts5(tenant UNINDEXED, label, summary);
                PRAGMA user_version = 1;",
            )
            .expect("apply raw v1 ddl");
            raw.execute(
                "INSERT INTO tenant_stats (tenant, node_count, edge_count) VALUES (?1, 1, 0)",
                params!["acme"],
            )
            .expect("insert stats");
            raw.execute(
                "INSERT INTO nodes (
                    fts_rowid, tenant, id, node_type, label, summary, props_json,
                    scope, base_scope, owner_principal, task_id, group_name, expires_at,
                    prov_source, prov_desc_hash, prov_confidence, prov_extracted_at, prov_agent,
                    valid_from, valid_to, content_hash
                ) VALUES (
                    1, 'acme', 'file:README.md', 'Doc', 'README', 'overview', '{}',
                    'GLOBAL', 'GLOBAL', 'ingester', NULL, NULL, NULL,
                    'git', NULL, NULL, NULL, NULL,
                    1700000000000000, NULL, X'01020304'
                )",
                [],
            )
            .expect("insert v1 node");
            raw.execute(
                "INSERT INTO nodes_fts (rowid, tenant, label, summary) VALUES (1, 'acme', 'README', 'overview')",
                [],
            )
            .expect("insert v1 fts");
        }

        let clock: Arc<dyn Clock> = Arc::new(ManualClock::new(1_700_000_000_000));
        let store = SqliteContextStore::open(SqliteConfig::new(&v1_path), clock)
            .expect("migrate v1 -> FORMAT_VERSION");
        let reader_guard = store.readers.checkout();
        let reader = reader_guard.conn().expect("conn");
        assert_eq!(
            schema::read_user_version(reader).expect("ver"),
            FORMAT_VERSION
        );

        let preserved_label: String = reader
            .query_row(
                "SELECT label FROM nodes WHERE tenant = 'acme' AND id = 'file:README.md'",
                [],
                |row| row.get(0),
            )
            .expect("preserved row");
        assert_eq!(preserved_label, "README");

        assert!(
            !schema::fts_table_exists(reader, "nodes_fts").expect("legacy fts check"),
            "v3 migration must drop shared `nodes_fts`"
        );
        let acme_fts = schema::tenant_fts_table_name("acme");
        assert!(schema::fts_table_exists(reader, &acme_fts).expect("acme fts exists"));

        let v2_idx_count: i64 = reader
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name IN ('idx_nodes_task', 'idx_nodes_base_task', 'idx_nodes_ephemeral')",
                [],
                |row| row.get(0),
            )
            .expect("v2 indexes");
        assert_eq!(v2_idx_count, 3);
    }

    // spec: INV-09, INV-19, ING-064, ING-086, ING-087 (ADR-020)
    #[test]
    fn previous_version_v2_raw_sql_database_migrates_to_v3_per_tenant_fts_and_preserves_search() {
        let dir = TempDir::new().expect("tempdir");
        let v2_path = dir.path().join("v2.db");
        {
            let raw = Connection::open(&v2_path).expect("open raw v2");
            raw.execute_batch(
                "CREATE TABLE tenant_stats (
                    tenant TEXT NOT NULL,
                    node_count INTEGER NOT NULL DEFAULT 0,
                    edge_count INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (tenant)
                ) WITHOUT ROWID;
                CREATE TABLE nodes (
                    fts_rowid INTEGER PRIMARY KEY,
                    tenant TEXT NOT NULL,
                    id TEXT NOT NULL,
                    node_type TEXT NOT NULL,
                    label TEXT NOT NULL,
                    summary TEXT,
                    props_json TEXT NOT NULL,
                    scope TEXT NOT NULL,
                    base_scope TEXT NOT NULL,
                    owner_principal TEXT NOT NULL,
                    task_id TEXT,
                    group_name TEXT,
                    expires_at INTEGER,
                    prov_source TEXT NOT NULL,
                    prov_desc_hash TEXT,
                    prov_confidence REAL,
                    prov_extracted_at INTEGER,
                    prov_agent TEXT,
                    valid_from INTEGER NOT NULL,
                    valid_to INTEGER,
                    content_hash BLOB NOT NULL
                );
                CREATE UNIQUE INDEX idx_nodes_current ON nodes (tenant, id) WHERE valid_to IS NULL;
                CREATE INDEX idx_nodes_temporal ON nodes (tenant, id, valid_from, valid_to);
                CREATE INDEX idx_nodes_task ON nodes (tenant, scope, task_id, valid_to);
                CREATE INDEX idx_nodes_base_task ON nodes (tenant, base_scope, task_id, valid_to);
                CREATE INDEX idx_nodes_ephemeral ON nodes (tenant, scope, expires_at);
                CREATE TABLE edges (
                    edge_rowid INTEGER PRIMARY KEY,
                    tenant TEXT NOT NULL,
                    id TEXT NOT NULL,
                    edge_type TEXT NOT NULL,
                    from_id TEXT NOT NULL,
                    to_id TEXT NOT NULL,
                    props_json TEXT NOT NULL,
                    confidence REAL,
                    resolution TEXT NOT NULL,
                    prov_source TEXT NOT NULL,
                    prov_desc_hash TEXT,
                    prov_confidence REAL,
                    prov_extracted_at INTEGER,
                    prov_agent TEXT,
                    valid_from INTEGER NOT NULL,
                    valid_to INTEGER,
                    content_hash BLOB NOT NULL
                );
                CREATE UNIQUE INDEX idx_edges_current_quad ON edges (tenant, edge_type, from_id, to_id) WHERE valid_to IS NULL;
                CREATE UNIQUE INDEX idx_edges_current_id ON edges (tenant, id) WHERE valid_to IS NULL;
                CREATE INDEX idx_edges_from ON edges (tenant, from_id, valid_from, valid_to);
                CREATE INDEX idx_edges_to ON edges (tenant, to_id, valid_from, valid_to);
                CREATE INDEX idx_edges_id_temporal ON edges (tenant, id, valid_from, valid_to);
                CREATE VIRTUAL TABLE nodes_fts USING fts5(tenant UNINDEXED, label, summary);
                PRAGMA user_version = 2;",
            )
            .expect("apply raw v2 ddl");

            raw.execute(
                "INSERT INTO tenant_stats (tenant, node_count, edge_count) VALUES ('ta', 1, 0), ('a-b_c', 1, 0)",
                [],
            )
            .expect("insert v2 stats");
            raw.execute(
                "INSERT INTO nodes VALUES (
                    1, 'ta', 'doc:ta', 'Doc', 'migratedalpha', 'summaryta', '{}',
                    'GLOBAL', 'GLOBAL', 'alice', NULL, NULL, NULL,
                    'v2', NULL, NULL, NULL, NULL, 1700000000000000, NULL, X'01'
                )",
                [],
            )
            .expect("insert ta node");
            raw.execute(
                "INSERT INTO nodes VALUES (
                    2, 'a-b_c', 'doc:punct', 'Doc', 'migratedpunct', 'summarypunct', '{}',
                    'GLOBAL', 'GLOBAL', 'alice', NULL, NULL, NULL,
                    'v2', NULL, NULL, NULL, NULL, 1700000000000000, NULL, X'02'
                )",
                [],
            )
            .expect("insert a-b_c node");
            raw.execute(
                "INSERT INTO nodes_fts (rowid, tenant, label, summary)
                 VALUES (1, 'ta', 'migratedalpha', 'summaryta'),
                        (2, 'a-b_c', 'migratedpunct', 'summarypunct')",
                [],
            )
            .expect("insert v2 shared fts");
        }

        let clock: Arc<dyn Clock> = Arc::new(ManualClock::new(1_700_000_000_000));
        let store = SqliteContextStore::open(SqliteConfig::new(&v2_path), clock)
            .expect("migrate v2 -> FORMAT_VERSION");
        assert_eq!(store.format_version().expect("ver"), FORMAT_VERSION);

        let shard_ta = schema::tenant_fts_table_name("ta");
        let shard_punct = schema::tenant_fts_table_name("a-b_c");
        assert_ne!(shard_ta, shard_punct);

        {
            let reader_guard = store.readers.checkout();
            let reader = reader_guard.conn().expect("conn");
            assert!(!schema::fts_table_exists(reader, "nodes_fts").expect("old fts dropped"));
            assert!(schema::fts_table_exists(reader, &shard_ta).expect("ta shard exists"));
            assert!(schema::fts_table_exists(reader, &shard_punct).expect("punct shard exists"));
        }

        let ta_scope = gap_core::ids::TenantId::new("ta").expect("ta").scope();
        let punct_scope = gap_core::ids::TenantId::new("a-b_c")
            .expect("a-b_c")
            .scope();
        let empty_scope = gap_core::ids::TenantId::new("empty-tenant")
            .expect("empty")
            .scope();
        let caller = Caller::new("alice");

        let ta_hits = store
            .search_nodes(&ta_scope, &caller, "migratedalpha", 10, None)
            .expect("search ta");
        assert_eq!(ta_hits.len(), 1);
        assert_eq!(ta_hits[0].id.as_str(), "doc:ta");
        assert!(
            store
                .search_nodes(&ta_scope, &caller, "migratedpunct", 10, None)
                .expect("cross search")
                .is_empty()
        );

        let punct_hits = store
            .search_nodes(&punct_scope, &caller, "migratedpunct", 10, None)
            .expect("search punct");
        assert_eq!(punct_hits.len(), 1);
        assert_eq!(punct_hits[0].id.as_str(), "doc:punct");

        // A tenant with no FTS shard table returns Ok(vec![]), not an error.
        assert!(
            store
                .search_nodes(&empty_scope, &caller, "migratedalpha", 10, None)
                .expect("empty tenant search")
                .is_empty()
        );
    }

    // spec: ING-064, ING-087 (ADR-020)
    #[test]
    fn higher_user_version_fails_with_format_too_new_and_stays_byte_identical() {
        let dir = TempDir::new().expect("tempdir");
        let future_path = dir.path().join("future.db");
        {
            let raw = Connection::open(&future_path).expect("create future db");
            raw.execute_batch(
                "PRAGMA journal_mode = DELETE;
                 CREATE TABLE future_tbl (x INTEGER PRIMARY KEY);
                 INSERT INTO future_tbl (x) VALUES (42);
                 PRAGMA user_version = 99;",
            )
            .expect("setup future db");
        }
        let bytes_before = fs::read(&future_path).expect("read before");
        assert!(!bytes_before.is_empty());

        let clock: Arc<dyn Clock> = Arc::new(ManualClock::new(1_700_000_000_000));
        let err = SqliteContextStore::open(SqliteConfig::new(&future_path), clock)
            .expect_err("must reject newer format");
        assert_eq!(
            err,
            StoreError::FormatTooNew {
                found: 99,
                supported: FORMAT_VERSION,
            }
        );

        let bytes_after = fs::read(&future_path).expect("read after");
        assert_eq!(
            bytes_before, bytes_after,
            "database file must remain byte-identical"
        );
        assert!(!dir.path().join("future.db-wal").exists());
        assert!(!dir.path().join("future.db-shm").exists());
    }

    // spec: INV-09, INV-19
    #[test]
    fn inv_09_every_table_has_tenant_and_every_index_leads_with_tenant() {
        let dir = TempDir::new().expect("tempdir");
        let db_path = dir.path().join("layout.db");
        let clock: Arc<dyn Clock> = Arc::new(ManualClock::new(1_700_000_000_000));
        let store =
            SqliteContextStore::open(SqliteConfig::new(&db_path), clock).expect("open store");
        let reader_guard = store.readers.checkout();
        let reader = reader_guard.conn().expect("conn");

        assert!(
            !schema::fts_table_exists(reader, "nodes_fts").expect("shared fts must not exist"),
            "v3 stores must use per-tenant `nodes_fts_<shard>` tables instead of a shared `nodes_fts`"
        );
        for table in ["tenant_stats", "nodes", "edges"] {
            let mut stmt = reader
                .prepare(&format!("PRAGMA table_info({table});"))
                .expect("table_info");
            let cols: Vec<String> = stmt
                .query_map([], |row| row.get::<_, String>(1))
                .expect("cols")
                .collect::<Result<Vec<_>, _>>()
                .expect("collect cols");
            assert!(
                cols.iter().any(|c| c == "tenant"),
                "table `{table}` must carry a `tenant` column, found {cols:?}"
            );
        }

        let mut idx_stmt = reader
            .prepare(
                "SELECT name, tbl_name FROM sqlite_master
                 WHERE type = 'index' AND tbl_name IN ('tenant_stats', 'nodes', 'edges')",
            )
            .expect("list indexes");
        let indexes: Vec<(String, String)> = idx_stmt
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .expect("query indexes")
            .collect::<Result<Vec<_>, _>>()
            .expect("collect indexes");
        assert!(!indexes.is_empty());

        for (idx_name, tbl_name) in indexes {
            let mut info_stmt = reader
                .prepare(&format!("PRAGMA index_info(\"{idx_name}\");"))
                .expect("index_info");
            let first_col: String = info_stmt
                .query_row([], |row| row.get::<_, String>(2))
                .expect("leading col");
            assert_eq!(
                first_col, "tenant",
                "index `{idx_name}` on `{tbl_name}` must lead with `tenant`"
            );
        }
    }

    // spec: ING-064, INV-02
    #[test]
    fn pragmas_durability_and_rusqlite_limits_are_enforced_on_writer_and_readers() {
        let dir = TempDir::new().expect("tempdir");
        let db_path = dir.path().join("pragmas.db");
        let mut cfg = SqliteConfig::new(&db_path);
        cfg.durability = Durability::Normal;
        cfg.max_length_bytes = 2_097_152;
        cfg.max_sql_length_bytes = 262_144;
        cfg.max_variable_number = 999;

        let clock: Arc<dyn Clock> = Arc::new(ManualClock::new(1_700_000_000_000));
        let store = SqliteContextStore::open(cfg, clock).expect("open store");

        let writer = lock_unpoisoned(&store.writer);
        let jmode: String = writer
            .query_row("PRAGMA journal_mode;", [], |r| r.get(0))
            .expect("journal_mode");
        assert_eq!(jmode.to_ascii_lowercase(), "wal");
        let fk: i64 = writer
            .query_row("PRAGMA foreign_keys;", [], |r| r.get(0))
            .expect("fk");
        assert_eq!(fk, 1);
        let trusted: i64 = writer
            .query_row("PRAGMA trusted_schema;", [], |r| r.get(0))
            .expect("trusted_schema");
        assert_eq!(trusted, 0);
        let cell_check: i64 = writer
            .query_row("PRAGMA cell_size_check;", [], |r| r.get(0))
            .expect("cell_size_check");
        assert_eq!(cell_check, 1);
        // synchronous = NORMAL == 1 (FULL == 2).
        let sync_val: i64 = writer
            .query_row("PRAGMA synchronous;", [], |r| r.get(0))
            .expect("synchronous");
        assert_eq!(sync_val, 1);
        assert_eq!(
            writer.limit(Limit::SQLITE_LIMIT_LENGTH).expect("lim"),
            2_097_152
        );
        assert_eq!(
            writer.limit(Limit::SQLITE_LIMIT_SQL_LENGTH).expect("lim"),
            262_144
        );
        assert_eq!(
            writer
                .limit(Limit::SQLITE_LIMIT_VARIABLE_NUMBER)
                .expect("lim"),
            999
        );
        drop(writer);

        let reader_guard = store.readers.checkout();
        let reader = reader_guard.conn().expect("conn");
        let query_only: i64 = reader
            .query_row("PRAGMA query_only;", [], |r| r.get(0))
            .expect("query_only");
        assert_eq!(query_only, 1);
        assert_eq!(
            reader.limit(Limit::SQLITE_LIMIT_LENGTH).expect("lim"),
            2_097_152
        );
        assert_eq!(
            reader.limit(Limit::SQLITE_LIMIT_SQL_LENGTH).expect("lim"),
            262_144
        );
        assert_eq!(
            reader
                .limit(Limit::SQLITE_LIMIT_VARIABLE_NUMBER)
                .expect("lim"),
            999
        );
    }

    // spec: INV-02, ING-064
    #[test]
    fn wal_concurrent_readers_never_see_busy_while_writer_holds_transaction() {
        let dir = TempDir::new().expect("tempdir");
        let db_path = dir.path().join("concurrent_wal.db");
        let mut cfg = SqliteConfig::new(&db_path);
        cfg.reader_pool_size = NonZeroUsize::new(4).expect("nonzero");

        let clock: Arc<dyn Clock> = Arc::new(ManualClock::new(1_700_000_000_000));
        let store = Arc::new(SqliteContextStore::open(cfg, clock).expect("open store"));

        {
            let writer = lock_unpoisoned(&store.writer);
            writer
                .execute(
                    "INSERT INTO tenant_stats (tenant, node_count, edge_count) VALUES ('t1', 10, 20)",
                    [],
                )
                .expect("seed stats");
        }

        let reader_threads = 4usize;
        let writer_locked_barrier = Arc::new(Barrier::new(reader_threads + 1));
        let readers_done_barrier = Arc::new(Barrier::new(reader_threads + 1));

        let store_for_writer = Arc::clone(&store);
        let b1_w = Arc::clone(&writer_locked_barrier);
        let b2_w = Arc::clone(&readers_done_barrier);
        let writer_handle = thread::spawn(move || {
            let mut writer = lock_unpoisoned(&store_for_writer.writer);
            let tx = writer
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .expect("begin immediate write tx");
            tx.execute(
                "UPDATE tenant_stats SET node_count = 99 WHERE tenant = 't1'",
                [],
            )
            .expect("uncommitted update");

            // Release all reader threads while this IMMEDIATE write transaction is open!
            b1_w.wait();
            // Wait until every reader has queried its snapshot before committing.
            b2_w.wait();

            tx.commit().expect("commit write tx");
        });

        let mut handles = Vec::with_capacity(reader_threads);
        for _ in 0..reader_threads {
            let store_r = Arc::clone(&store);
            let b1_r = Arc::clone(&writer_locked_barrier);
            let b2_r = Arc::clone(&readers_done_barrier);
            handles.push(thread::spawn(move || {
                b1_r.wait();
                for _ in 0..25 {
                    let reader_guard = store_r.readers.checkout();
                    let reader = reader_guard.conn().expect("conn");
                    let snapshot_count: i64 = reader
                        .query_row(
                            "SELECT node_count FROM tenant_stats WHERE tenant = 't1'",
                            [],
                            |r| r.get(0),
                        )
                        .expect("WAL snapshot read must never fail with Busy");
                    assert_eq!(snapshot_count, 10);
                }
                b2_r.wait();
            }));
        }

        writer_handle.join().expect("join writer");
        for h in handles {
            h.join().expect("join reader");
        }

        let reader_guard = store.readers.checkout();
        let reader = reader_guard.conn().expect("conn");
        let committed_count: i64 = reader
            .query_row(
                "SELECT node_count FROM tenant_stats WHERE tenant = 't1'",
                [],
                |r| r.get(0),
            )
            .expect("post-commit read");
        assert_eq!(committed_count, 99);

        let u1 = store.mint_uuid_v7();
        let u2 = store.mint_uuid_v7();
        assert_eq!(u1.get_version_num(), 7);
        assert_eq!(u2.get_version_num(), 7);
        assert!(u1 < u2, "monotonic UUIDv7 sequence under fixed ManualClock");
    }

    // spec: ING-064, INV-15, ING-087
    #[test]
    fn header_prefix_check_maps_corrupt_not_found_and_backend_on_literal_entries() {
        let dir = TempDir::new().expect("tempdir");
        let clock: Arc<dyn Clock> = Arc::new(ManualClock::new(1_700_000_000_000));

        // 1a. Short file (< 16 bytes) -> `Corrupt`.
        let short_path = dir.path().join("short.db");
        fs::write(&short_path, b"SQLite").expect("write short");
        assert_eq!(
            read_sqlite_header_prefix(&short_path, 16),
            Err(StoreError::Corrupt)
        );
        assert_eq!(
            SqliteContextStore::open(SqliteConfig::new(&short_path), Arc::clone(&clock))
                .expect_err("short file must fail"),
            StoreError::Corrupt
        );

        // 1b. Wrong header (>= 16 bytes) -> `Corrupt`.
        let wrong_path = dir.path().join("wrong_magic.db");
        fs::write(&wrong_path, b"not-sqlite-header-with-extra-payload").expect("write wrong");
        assert_eq!(
            read_sqlite_header_prefix(&wrong_path, 16),
            Err(StoreError::Corrupt)
        );
        assert_eq!(
            SqliteContextStore::open(SqliteConfig::new(&wrong_path), Arc::clone(&clock))
                .expect_err("wrong header must fail"),
            StoreError::Corrupt
        );

        // 2. Missing path -> `NotFound` in header reader (`open` creates a new store).
        let missing_path = dir.path().join("missing.db");
        assert_eq!(
            read_sqlite_header_prefix(&missing_path, 16),
            Err(StoreError::NotFound)
        );

        // 3. Directory path (non-NotFound I/O error: `EISDIR` on read) -> `Backend`.
        let dir_path = dir.path().join("as_directory");
        fs::create_dir(&dir_path).expect("mkdir");
        assert_eq!(
            read_sqlite_header_prefix(&dir_path, 16),
            Err(StoreError::Backend)
        );
        assert_eq!(
            SqliteContextStore::open(SqliteConfig::new(&dir_path), clock)
                .expect_err("directory must fail with Backend"),
            StoreError::Backend
        );
    }

    // spec: ING-064, INV-02, ING-087 (ADR-020)
    #[test]
    fn ing_064_default_sqlite_config_enforces_full_synchronous_writer_and_hardened_reader_pool_pragmas()
     {
        let dir = TempDir::new().expect("tempdir");
        let db_path = dir.path().join("default_pragmas.db");
        let clock: Arc<dyn Clock> = Arc::new(ManualClock::new(1_700_000_000_000));
        let store = SqliteContextStore::open(SqliteConfig::new(&db_path), clock)
            .expect("open default store");

        assert_eq!(store.config.durability, Durability::Full);
        assert_eq!(
            store.config.reader_pool_size.get(),
            DEFAULT_READER_POOL_SIZE
        );

        {
            let writer = lock_unpoisoned(&store.writer);
            let sync_mode: i64 = writer
                .query_row("PRAGMA synchronous;", [], |r| r.get(0))
                .expect("writer PRAGMA synchronous");
            assert_eq!(sync_mode, 2, "default writer must enforce FULL (2)");
            let writer_cell_check: i64 = writer
                .query_row("PRAGMA cell_size_check;", [], |r| r.get(0))
                .expect("writer PRAGMA cell_size_check");
            assert_eq!(writer_cell_check, 1);
            let writer_trusted: i64 = writer
                .query_row("PRAGMA trusted_schema;", [], |r| r.get(0))
                .expect("writer PRAGMA trusted_schema");
            assert_eq!(writer_trusted, 0);
        }

        // Hold all pooled reader guards simultaneously so every connection in the pool is checked.
        let mut guards = Vec::with_capacity(DEFAULT_READER_POOL_SIZE);
        for _ in 0..DEFAULT_READER_POOL_SIZE {
            guards.push(store.readers.checkout());
        }
        assert_eq!(guards.len(), 4);

        for (idx, guard) in guards.iter().enumerate() {
            let conn = guard.conn().expect("pooled reader conn");
            let cell_size_check: i64 = conn
                .query_row("PRAGMA cell_size_check;", [], |r| r.get(0))
                .expect("reader PRAGMA cell_size_check");
            let trusted_schema: i64 = conn
                .query_row("PRAGMA trusted_schema;", [], |r| r.get(0))
                .expect("reader PRAGMA trusted_schema");
            let query_only: i64 = conn
                .query_row("PRAGMA query_only;", [], |r| r.get(0))
                .expect("reader PRAGMA query_only");
            assert_eq!(
                cell_size_check, 1,
                "pooled reader {idx} must enforce cell_size_check = 1"
            );
            assert_eq!(
                trusted_schema, 0,
                "pooled reader {idx} must enforce trusted_schema = 0"
            );
            assert_eq!(
                query_only, 1,
                "pooled reader {idx} must enforce query_only = 1"
            );
        }
    }

    // spec: ING-064, ING-087, ING-088, INV-09 (ADR-020)
    #[test]
    fn ing_088_previous_version_v3_database_migrates_to_v4_task_purge_index_and_restores() {
        use crate::store::ContextMaintenance;
        use crate::types::PurgePolicy;

        let dir = TempDir::new().expect("tempdir");
        let v3_path = dir.path().join("v3.db");
        let v3_backup_path = dir.path().join("v3_backup.db");
        let restored_path = dir.path().join("restored_from_v3.db");

        let shard_ta = schema::tenant_fts_table_name("ta");
        let shard_tb = schema::tenant_fts_table_name("tb");
        let task_uuid = "018f0000-0000-7000-8000-000000000001";

        {
            let raw = Connection::open(&v3_path).expect("open raw v3");
            raw.execute_batch(&format!(
                "PRAGMA journal_mode = DELETE;
                 CREATE TABLE tenant_stats (
                     tenant TEXT NOT NULL,
                     node_count INTEGER NOT NULL DEFAULT 0,
                     edge_count INTEGER NOT NULL DEFAULT 0,
                     PRIMARY KEY (tenant)
                 ) WITHOUT ROWID;
                 CREATE TABLE nodes (
                     fts_rowid INTEGER PRIMARY KEY,
                     tenant TEXT NOT NULL,
                     id TEXT NOT NULL,
                     node_type TEXT NOT NULL,
                     label TEXT NOT NULL,
                     summary TEXT,
                     props_json TEXT NOT NULL,
                     scope TEXT NOT NULL,
                     base_scope TEXT NOT NULL,
                     owner_principal TEXT NOT NULL,
                     task_id TEXT,
                     group_name TEXT,
                     expires_at INTEGER,
                     prov_source TEXT NOT NULL,
                     prov_desc_hash TEXT,
                     prov_confidence REAL,
                     prov_extracted_at INTEGER,
                     prov_agent TEXT,
                     valid_from INTEGER NOT NULL,
                     valid_to INTEGER,
                     content_hash BLOB NOT NULL
                 );
                 CREATE UNIQUE INDEX idx_nodes_current ON nodes (tenant, id) WHERE valid_to IS NULL;
                 CREATE INDEX idx_nodes_temporal ON nodes (tenant, id, valid_from, valid_to);
                 CREATE INDEX idx_nodes_task ON nodes (tenant, scope, task_id, valid_to);
                 CREATE INDEX idx_nodes_base_task ON nodes (tenant, base_scope, task_id, valid_to);
                 CREATE INDEX idx_nodes_ephemeral ON nodes (tenant, scope, expires_at);
                 CREATE TABLE edges (
                     edge_rowid INTEGER PRIMARY KEY,
                     tenant TEXT NOT NULL,
                     id TEXT NOT NULL,
                     edge_type TEXT NOT NULL,
                     from_id TEXT NOT NULL,
                     to_id TEXT NOT NULL,
                     props_json TEXT NOT NULL,
                     confidence REAL,
                     resolution TEXT NOT NULL,
                     prov_source TEXT NOT NULL,
                     prov_desc_hash TEXT,
                     prov_confidence REAL,
                     prov_extracted_at INTEGER,
                     prov_agent TEXT,
                     valid_from INTEGER NOT NULL,
                     valid_to INTEGER,
                     content_hash BLOB NOT NULL
                 );
                 CREATE UNIQUE INDEX idx_edges_current_quad ON edges (tenant, edge_type, from_id, to_id) WHERE valid_to IS NULL;
                 CREATE UNIQUE INDEX idx_edges_current_id ON edges (tenant, id) WHERE valid_to IS NULL;
                 CREATE INDEX idx_edges_from ON edges (tenant, from_id, valid_from, valid_to);
                 CREATE INDEX idx_edges_to ON edges (tenant, to_id, valid_from, valid_to);
                 CREATE INDEX idx_edges_id_temporal ON edges (tenant, id, valid_from, valid_to);
                 CREATE VIRTUAL TABLE {shard_ta} USING fts5(label, summary);
                 CREATE VIRTUAL TABLE {shard_tb} USING fts5(label, summary);
                 PRAGMA user_version = 3;"
            ))
            .expect("apply raw v3 ddl");

            // Populate `ta` with `tenant_stats`, and `tb` without `tenant_stats` so v4 backfill is exercised.
            raw.execute(
                "INSERT INTO tenant_stats (tenant, node_count, edge_count) VALUES ('ta', 1, 0)",
                [],
            )
            .expect("insert ta stats");
            raw.execute(
                "INSERT INTO nodes VALUES
                 (1, 'ta', 'n:ta', 'Doc', 'v3alpha', 'sta', '{}', 'GLOBAL', 'GLOBAL', 'alice', NULL, NULL, NULL,
                  'v3', NULL, NULL, NULL, NULL, 1700000000000000, NULL, X'01'),
                 (2, 'tb', 'n:tb1', 'Doc', 'v3beta1', 'stb1', '{}', 'GLOBAL', 'GLOBAL', 'bob', NULL, NULL, NULL,
                  'v3', NULL, NULL, NULL, NULL, 1700000000000000, NULL, X'02'),
                 (3, 'tb', 'n:tb2', 'Doc', 'v3beta2', 'stb2', '{}', 'GLOBAL', 'GLOBAL', 'bob', NULL, NULL, NULL,
                  'v3', NULL, NULL, NULL, NULL, 1700000000000000, NULL, X'03'),
                 (4, 'tb', 'n:task_closed', 'Note', 'v3closedtask', 'stask', '{}', 'TASK', 'TASK', 'bob', ?1, NULL, NULL,
                  'v3', NULL, NULL, NULL, NULL, 1700000000000000, 1700000001000000, X'04')",
                params![task_uuid],
            )
            .expect("insert v3 nodes");
            raw.execute(
                "INSERT INTO edges VALUES
                 (1, 'tb', 'e:tb12', 'LINKS', 'n:tb1', 'n:tb2', '{}', 1.0, 'EXACT',
                  'v3', NULL, NULL, NULL, NULL, 1700000000000000, NULL, X'11')",
                [],
            )
            .expect("insert v3 edge");
            raw.execute(
                &format!(
                    "INSERT INTO {shard_ta} (rowid, label, summary) VALUES (1, 'v3alpha', 'sta')"
                ),
                [],
            )
            .expect("insert ta fts");
            raw.execute(
                &format!(
                    "INSERT INTO {shard_tb} (rowid, label, summary)
                     VALUES (2, 'v3beta1', 'stb1'),
                            (3, 'v3beta2', 'stb2'),
                            (4, 'v3closedtask', 'stask')"
                ),
                [],
            )
            .expect("insert tb fts");
        }

        fs::copy(&v3_path, &v3_backup_path).expect("copy v3 backup");

        // `restore_from` must accept a valid v3 backup (`user_version == 3` lacks `idx_nodes_task_purge`),
        // and opening the restored file must migrate it cleanly to `FORMAT_VERSION` (4).
        SqliteContextStore::restore_from(&v3_backup_path, &restored_path)
            .expect("restore v3 backup");
        let clock: Arc<dyn Clock> = Arc::new(ManualClock::new(1_700_000_010_000));
        let restored_store =
            SqliteContextStore::open(SqliteConfig::new(&restored_path), Arc::clone(&clock))
                .expect("open restored v3 -> v4");
        assert_eq!(
            restored_store.format_version().expect("ver"),
            FORMAT_VERSION
        );
        drop(restored_store);

        let store =
            SqliteContextStore::open(SqliteConfig::new(&v3_path), clock).expect("migrate v3 -> v4");
        assert_eq!(store.format_version().expect("ver"), 4);
        assert_eq!(FORMAT_VERSION, 4);

        {
            let guard = store.readers.checkout();
            let reader = guard.conn().expect("reader");
            let has_idx: bool = reader
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'index' AND name = 'idx_nodes_task_purge')",
                    [],
                    |r| r.get(0),
                )
                .expect("check idx_nodes_task_purge");
            assert!(has_idx, "v4 migration must create idx_nodes_task_purge");

            let tb_stats: (i64, i64) = reader
                .query_row(
                    "SELECT node_count, edge_count FROM tenant_stats WHERE tenant = 'tb'",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .expect("backfilled tb tenant_stats");
            assert_eq!(tb_stats, (2, 1));
        }

        let report = store
            .purge_expired(&PurgePolicy {
                task_retention: Duration::from_secs(5),
            })
            .expect("purge on migrated v4 store");
        assert_eq!(report.purged_task_nodes, 1);
    }

    // spec: INV-15, ING-064, ING-065, ING-067, RUN-086
    #[test]
    fn sqlite_permissions_atomic_blobs_fts5_cap_and_dfs_cyclic_bounds() {
        use crate::audit::{
            AuditSequencerConfig, NonBlockingAuditSequencer, SqliteAuditConfig, SqliteAuditLog,
        };
        use crate::feedback::SqliteFeedbackStore;
        use crate::idempotency::SqliteIdempotencyStore;
        use crate::tasks::SqliteTaskStore;
        use crate::tasks::blob::{FsArtifactBlobStore, INLINE_ARTIFACT_MAX_BYTES};
        use crate::types::{
            EdgeResolution, EdgeType, NewEdge, NewNode, NodeId, NodeType, Provenance, ScopeSpec,
            TraverseQuery, TraverseStrategy,
        };
        use gap_core::ids::{TaskId, TenantId};

        let dir = TempDir::new().expect("tempdir");
        let priv_dir = dir.path().join("private");
        let clock: Arc<dyn Clock> = Arc::new(ManualClock::new(1_700_000_000_000));

        // 1. SQLite files (`.db`, `-wal`, `-shm`) and newly created parent dir permissions.
        let ctx_path = priv_dir.join("context.db");
        let ctx = SqliteContextStore::open(SqliteConfig::new(&ctx_path), Arc::clone(&clock))
            .expect("open ctx");
        let backup_path = priv_dir.join("backup.db");
        ctx.backup_to(&backup_path).expect("backup");
        let restore_path = priv_dir.join("restored.db");
        SqliteContextStore::restore_from(&backup_path, &restore_path).expect("restore");

        let audit_path = priv_dir.join("audit.db");
        let _audit = SqliteAuditLog::open(SqliteAuditConfig::file(&audit_path)).expect("audit");

        let seq_path = priv_dir.join("audit_seq.db");
        let _seq =
            NonBlockingAuditSequencer::open(AuditSequencerConfig::file(&seq_path)).expect("seq");

        let idem_path = priv_dir.join("idempotency.db");
        let _idem = SqliteIdempotencyStore::open(&idem_path).expect("idem");

        let tasks_path = priv_dir.join("tasks.db");
        let _tasks = SqliteTaskStore::open(&tasks_path).expect("tasks");

        let fb_path = priv_dir.join("feedback.db");
        let _fb = SqliteFeedbackStore::open(&fb_path).expect("feedback");

        // 2. Atomic blob write creates 0o600 blob and leaves no .tmp artifacts.
        let blob_root = priv_dir.join("blobs");
        let blobs = FsArtifactBlobStore::new(&blob_root).expect("blobs");
        let tenant = TenantId::new("acme").expect("tenant").scope();
        let tid = TaskId::from_unix_ms(1_700_000_000_000, [0x77; 10]);
        let payload = vec![b'z'; INLINE_ARTIFACT_MAX_BYTES + 128];
        let stored = blobs
            .put_artifact(&tenant, tid, "application/octet-stream", &payload)
            .expect("put artifact");
        let crate::tasks::blob::StoredArtifact::Reference(aref) = stored else {
            panic!("expected offloaded reference");
        };
        let blob_file = PathBuf::from(aref.uri.trim_start_matches("file://"));
        assert_eq!(
            blobs.read_artifact(&tenant, tid, &aref).expect("read"),
            payload
        );
        for entry in fs::read_dir(blob_file.parent().expect("blob parent")).expect("read_dir") {
            let name = entry
                .expect("entry")
                .file_name()
                .to_string_lossy()
                .into_owned();
            assert!(
                !name.ends_with(".tmp"),
                "unexpected leftover temp file: {name}"
            );
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_mode = fs::metadata(&priv_dir).expect("meta").permissions().mode() & 0o777;
            assert_eq!(dir_mode, 0o700, "private dir must be 0o700");
            let blob_dir_mode =
                fs::metadata(&blob_root).expect("meta").permissions().mode() & 0o777;
            assert_eq!(blob_dir_mode, 0o700, "blob root dir must be 0o700");
            let blob_mode = fs::metadata(&blob_file).expect("meta").permissions().mode() & 0o777;
            assert_eq!(blob_mode, 0o600, "blob file must be 0o600");
            for db_path in [
                &ctx_path,
                &backup_path,
                &restore_path,
                &audit_path,
                &seq_path,
                &idem_path,
                &tasks_path,
                &fb_path,
            ] {
                let mode = fs::metadata(db_path).expect("db meta").permissions().mode() & 0o777;
                assert_eq!(mode, 0o600, "{} must be 0o600", db_path.display());
                for suffix in ["-wal", "-shm"] {
                    let sidecar = PathBuf::from(format!("{}{suffix}", db_path.display()));
                    if sidecar.exists() {
                        let smode = fs::metadata(&sidecar)
                            .expect("sc meta")
                            .permissions()
                            .mode()
                            & 0o777;
                        assert_eq!(smode, 0o600, "{} must be 0o600", sidecar.display());
                    }
                }
            }
        }

        // 3. FTS5 token query cap (`MAX_FTS5_TOKENS = 64`).
        let many_tokens = (0..200)
            .map(|i| format!("tok{i}"))
            .collect::<Vec<_>>()
            .join(" ");
        let fts_q = search::build_fts5_literal_query(&many_tokens).expect("fts query");
        assert_eq!(fts_q.split_whitespace().count(), search::MAX_FTS5_TOKENS);

        // 4. DFS traversal handles a dense cyclic graph cleanly under stack cap without cloning edges.
        let caller = Caller::new("alice");
        let n_count = 32_usize;
        let nodes: Vec<NewNode> = (0..n_count)
            .map(|i| NewNode {
                id: Some(NodeId::new(format!("g{i:02}")).expect("id")),
                node_type: NodeType::new("Node").expect("type"),
                label: format!("g{i:02}"),
                summary: None,
                props: Default::default(),
                scope: ScopeSpec::Global,
                provenance: Provenance::new("test"),
            })
            .collect();
        let mut edges = Vec::new();
        for i in 0..n_count {
            for j in 0..n_count {
                edges.push(NewEdge {
                    id: Some(EdgeId::new(format!("e_{i:02}_{j:02}")).expect("eid")),
                    edge_type: EdgeType::new("LINK").expect("etype"),
                    from: NodeId::new(format!("g{i:02}")).expect("from"),
                    to: NodeId::new(format!("g{j:02}")).expect("to"),
                    props: Default::default(),
                    confidence: Some(1.0),
                    resolution: EdgeResolution::Exact,
                    provenance: Provenance::new("test"),
                });
            }
        }
        ctx.put_batch(&tenant, &caller, &nodes, &edges)
            .expect("seed dense cycle");
        let mut q = TraverseQuery::new(NodeId::new("g00").expect("id"));
        q.strategy = TraverseStrategy::Dfs;
        q.max_depth = 6;
        q.visited_cap = Some(16);
        q.first = 16;
        let res = ctx.traverse(&tenant, &caller, &q).expect("dfs dense cycle");
        assert_eq!(res.nodes.len(), 16);
        assert!(res.truncated);
    }
}
