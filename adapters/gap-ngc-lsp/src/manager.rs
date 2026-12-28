//! Lazy per-`(tenant_id, language, canonical_root_dir)` LSP subprocess lifecycle manager
//! (`LSP-002`, `LSP-003`, `LSP-004`, `LSP-005`, `INV-09`, `INV-12`, `SEC-070`).

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use gap_core::config::{LspBranchSpec, LspServerSpec, MAX_LSP_FRAME_BYTES};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::client::{LspClient, LspSpawnConfig};
use crate::error::{FALLBACK_CODE_CONNECTOR, LspError};
use crate::security::{WorkspaceBoundary, scrubbed_process_env, verify_server_binary};

/// Default idle TTL before an unused LSP subprocess is automatically reaped (`5 minutes`).
pub const DEFAULT_IDLE_TTL_MS: u64 = 5 * 60 * 1_000;

/// Default per-request deadline (`10 seconds`).
pub const DEFAULT_REQUEST_TIMEOUT_MS: u64 = 10_000;

/// Default stdio frame cap (`16 MiB`, strictly `<= MAX_LSP_FRAME_BYTES`).
pub const DEFAULT_MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;

/// Default maximum concurrent in-flight JSON-RPC requests per server (`LSP-005`).
pub const DEFAULT_MAX_IN_FLIGHT: u32 = 16;

/// Default maximum concurrent LSP server subprocesses per manager (`LSP-002`).
pub const DEFAULT_MAX_CONCURRENT_SERVERS: usize = 8;

/// Composite pool key isolating server state per tenant, language, and canonical root (`INV-09`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct LspInstanceKey {
    /// Owning tenant identifier.
    pub tenant_id: String,
    /// Language slug (lowercased).
    pub language: String,
    /// Canonicalized workspace root directory.
    pub canonical_root_dir: PathBuf,
}

/// Lifecycle policy for [`LspManager`].
#[derive(Debug, Clone)]
pub struct LspManagerConfig {
    /// Canonical workspace boundary confining all document reads, URIs, and edits (`LSP-004`).
    pub boundary: WorkspaceBoundary,
    /// Configured per-language server specs keyed by lowercase language slug.
    pub servers: BTreeMap<String, LspServerSpec>,
    /// Dev-only opt-in to skip `sha256` verification when `sha256` is omitted (`LSP-003`).
    pub allow_unpinned_dev: bool,
    /// Maximum stdio JSON-RPC `Content-Length` frame bytes (`<= MAX_LSP_FRAME_BYTES`, `LSP-005`).
    pub max_frame_bytes: usize,
    /// Default idle reap TTL (`LSP-002`).
    pub default_idle_ttl: Duration,
    /// Default per-request deadline (`LSP-005`).
    pub default_request_timeout: Duration,
    /// Default per-server concurrent in-flight cap (`LSP-005`).
    pub default_max_in_flight: usize,
    /// Maximum concurrent LSP subprocesses managed concurrently (`LSP-002`).
    pub max_concurrent_servers: usize,
    /// Optional extra environment keys copied into child env (still filtered against secrets/loaders).
    pub extra_env_allowlist: Vec<String>,
    /// Optional host env override (defaults to scrubbed `std::env::vars()` when `None`; useful in tests).
    pub env_override: Option<BTreeMap<String, String>>,
}

impl LspManagerConfig {
    /// Builds an [`LspManagerConfig`] from a validated [`LspBranchSpec`] and config base directory.
    ///
    /// # Errors
    ///
    /// Returns [`LspError::PathEscape`] if `spec.root_dir` cannot be canonicalized safely inside `base_dir`.
    pub fn from_branch_spec(spec: &LspBranchSpec, base_dir: &Path) -> Result<Self, LspError> {
        let base_boundary = WorkspaceBoundary::new(base_dir)?;
        let root_path = base_boundary.resolve_existing_file(&spec.root_dir)?;
        let boundary = WorkspaceBoundary::new(root_path)?;

        let mut servers = BTreeMap::new();
        for srv in &spec.servers {
            servers.insert(srv.language.to_ascii_lowercase(), srv.clone());
        }

        let max_frame_bytes = spec
            .max_frame_bytes
            .unwrap_or(DEFAULT_MAX_FRAME_BYTES)
            .clamp(1_024, MAX_LSP_FRAME_BYTES);
        let default_idle_ttl =
            Duration::from_millis(spec.idle_ttl_ms.unwrap_or(DEFAULT_IDLE_TTL_MS).max(1));
        let default_request_timeout = Duration::from_millis(
            spec.request_timeout_ms
                .unwrap_or(DEFAULT_REQUEST_TIMEOUT_MS)
                .max(1),
        );

        Ok(Self {
            boundary,
            servers,
            allow_unpinned_dev: spec.allow_unpinned_dev,
            max_frame_bytes,
            default_idle_ttl,
            default_request_timeout,
            default_max_in_flight: DEFAULT_MAX_IN_FLIGHT as usize,
            max_concurrent_servers: DEFAULT_MAX_CONCURRENT_SERVERS,
            extra_env_allowlist: Vec::new(),
            env_override: None,
        })
    }

    /// Sets the `max_concurrent_servers` cap (`>= 1`).
    #[must_use]
    pub fn with_max_concurrent_servers(mut self, cap: usize) -> Self {
        self.max_concurrent_servers = cap.max(1);
        self
    }

    /// Sets extra allow-listed environment variable names (still scrubbed against secret/loader keys).
    #[must_use]
    pub fn with_extra_env_allowlist(mut self, allowlist: Vec<String>) -> Self {
        self.extra_env_allowlist = allowlist;
        self
    }

    fn idle_ttl_for(&self, language: &str) -> Duration {
        self.servers
            .get(&language.to_ascii_lowercase())
            .and_then(|s| s.idle_ttl_ms)
            .map_or(self.default_idle_ttl, |ms| Duration::from_millis(ms.max(1)))
    }
}

/// RAII handle that cancels and aborts the background idle reaper task on drop (`INV-12`).
pub struct ReaperGuard {
    cancel: CancellationToken,
    handle: Option<JoinHandle<()>>,
}

impl Drop for ReaperGuard {
    fn drop(&mut self) {
        self.cancel.cancel();
        if let Some(handle) = self.handle.take() {
            handle.abort();
        }
    }
}

/// Lazy workspace-aware pool of sandboxed [`LspClient`] subprocesses (`LSP-002`).
pub struct LspManager {
    config: LspManagerConfig,
    clients: Mutex<HashMap<LspInstanceKey, Arc<LspClient>>>,
    spawn_gate: tokio::sync::Mutex<()>,
    spawn_count: AtomicU64,
    reap_count: AtomicU64,
}

impl std::fmt::Debug for LspManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LspManager")
            .field("root", &self.config.boundary.canonical_root())
            .field("active_servers", &self.active_server_count())
            .field(
                "max_concurrent_servers",
                &self.config.max_concurrent_servers,
            )
            .field("spawn_count", &self.spawn_count())
            .field("reap_count", &self.reap_count())
            .finish()
    }
}

impl LspManager {
    /// Constructs a lazy [`LspManager`]; spawns zero subprocesses until the first request (`LSP-002`).
    #[must_use]
    pub fn new(config: LspManagerConfig) -> Self {
        Self {
            config,
            clients: Mutex::new(HashMap::new()),
            spawn_gate: tokio::sync::Mutex::new(()),
            spawn_count: AtomicU64::new(0),
            reap_count: AtomicU64::new(0),
        }
    }

    /// Returns the canonical workspace boundary owned by this manager.
    #[must_use]
    pub const fn boundary(&self) -> &WorkspaceBoundary {
        &self.config.boundary
    }

    /// Returns the number of currently registered live subprocesses.
    #[must_use]
    pub fn active_server_count(&self) -> usize {
        self.clients
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }

    /// Total number of lazy server spawns completed since construction.
    #[must_use]
    pub fn spawn_count(&self) -> u64 {
        self.spawn_count.load(Ordering::Acquire)
    }

    /// Total number of idle or dead servers reaped since construction.
    #[must_use]
    pub fn reap_count(&self) -> u64 {
        self.reap_count.load(Ordering::Acquire)
    }

    /// Returns an existing healthy [`LspClient`] for `(tenant_id, language, canonical_root_dir)`,
    /// or lazily verifies, spawns, and initializes one on demand (`LSP-002`, `LSP-003`).
    ///
    /// # Errors
    ///
    /// Returns [`LspError::BinaryNotFound`] (with `fallback_hint = "gap-ngc-code"`),
    /// [`LspError::ServerCapReached`], or binary verification/spawn errors.
    pub async fn get_or_spawn(
        &self,
        tenant_id: &str,
        language: &str,
        cancel: CancellationToken,
    ) -> Result<Arc<LspClient>, LspError> {
        let lang_key = language.to_ascii_lowercase();
        if tenant_id.trim().is_empty() {
            return Err(LspError::InvalidArgument {
                field: "tenant_id".to_owned(),
                reason: "tenant_id must not be empty (INV-09)".to_owned(),
            });
        }
        let key = LspInstanceKey {
            tenant_id: tenant_id.to_owned(),
            language: lang_key.clone(),
            canonical_root_dir: self.config.boundary.canonical_root().to_path_buf(),
        };

        // Fast path: reuse existing live non-expired server without holding the spawn gate.
        if let Some(existing) = self.get_live_if_fresh(&key) {
            existing.touch();
            return Ok(existing);
        }

        // Coalesce concurrent cold starts for the same key and enforce max_concurrent_servers.
        let _gate = self.spawn_gate.lock().await;
        if let Some(existing) = self.get_live_if_fresh(&key) {
            existing.touch();
            return Ok(existing);
        }

        // Reap any expired or dead servers before checking capacity.
        let _ = self.reap_idle().await;

        let spec = self.config.servers.get(&lang_key).cloned().ok_or_else(|| {
            LspError::BinaryNotFound {
                language: lang_key.clone(),
                command: String::new(),
                fallback_hint: FALLBACK_CODE_CONNECTOR.to_owned(),
            }
        })?;

        let verified_binary = verify_server_binary(&spec, self.config.allow_unpinned_dev)?;

        let active = self.active_server_count();
        if active >= self.config.max_concurrent_servers {
            return Err(LspError::ServerCapReached {
                active,
                max: self.config.max_concurrent_servers,
            });
        }

        let env = match &self.config.env_override {
            Some(raw) => crate::security::scrub_env(raw, &self.config.extra_env_allowlist),
            None => scrubbed_process_env(&self.config.extra_env_allowlist),
        };
        let request_timeout = spec
            .request_timeout_ms
            .map_or(self.config.default_request_timeout, |ms| {
                Duration::from_millis(ms.max(1))
            });
        let max_in_flight = spec
            .max_in_flight
            .map_or(self.config.default_max_in_flight, |v| v.max(1) as usize);

        let spawned = LspClient::spawn_and_initialize(
            LspSpawnConfig {
                language: lang_key,
                binary_path: verified_binary,
                args: spec.args,
                boundary: self.config.boundary.clone(),
                env,
                max_frame_bytes: self.config.max_frame_bytes,
                request_timeout,
                max_in_flight,
            },
            cancel,
        )
        .await?;

        let client = Arc::new(spawned);
        {
            let mut guard = self
                .clients
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.insert(key, Arc::clone(&client));
        }
        self.spawn_count.fetch_add(1, Ordering::Release);
        Ok(client)
    }

    /// Reaps every subprocess that has exited or exceeded its idle TTL, shutting each down outside
    /// the pool mutex (`LSP-002`, `INV-12`).
    pub async fn reap_idle(&self) -> usize {
        let victims = self.drain_matching(|key, client| {
            let ttl = self.config.idle_ttl_for(&key.language);
            !client.is_alive() || client.idle_duration() >= ttl
        });
        let count = victims.len();
        for client in victims {
            client.shutdown().await;
        }
        if count > 0 {
            self.reap_count
                .fetch_add(u64::try_from(count).unwrap_or(u64::MAX), Ordering::Release);
        }
        count
    }

    /// Starts a periodic background idle reaper guarded by an RAII [`ReaperGuard`] (`LSP-002`, `INV-12`).
    #[must_use]
    pub fn spawn_idle_reaper(self: &Arc<Self>, interval: Duration) -> ReaperGuard {
        let cancel = CancellationToken::new();
        let task_cancel = cancel.clone();
        let mgr = Arc::clone(self);
        let period = interval.max(Duration::from_millis(20));
        let handle = tokio::spawn(async move {
            loop {
                tokio::select! {
                    () = task_cancel.cancelled() => break,
                    () = tokio::time::sleep(period) => {
                        let _ = mgr.reap_idle().await;
                    }
                }
            }
        });
        ReaperGuard {
            cancel,
            handle: Some(handle),
        }
    }

    /// Gracefully shuts down all active language server subprocesses.
    pub async fn shutdown_all(&self) {
        let all = self.drain_matching(|_, _| true);
        let count = all.len();
        for client in all {
            client.shutdown().await;
        }
        if count > 0 {
            self.reap_count
                .fetch_add(u64::try_from(count).unwrap_or(u64::MAX), Ordering::Release);
        }
    }

    /// Infers a configured language slug from a file path extension.
    #[must_use]
    pub fn detect_language_for_path(&self, path: &Path) -> Option<String> {
        let ext = path.extension()?.to_str()?.to_ascii_lowercase();
        let guess = match ext.as_str() {
            "rs" => "rust",
            "py" | "pyi" => "python",
            "ts" | "tsx" | "mts" | "cts" => "typescript",
            "js" | "jsx" | "mjs" | "cjs" => "javascript",
            "go" => "go",
            "java" => "java",
            "c" | "h" => "c",
            "cc" | "cpp" | "cxx" | "hpp" | "hh" => "cpp",
            "cs" => "csharp",
            "rb" => "ruby",
            "php" => "php",
            "sh" | "bash" => "bash",
            _ => ext.as_str(),
        };
        Some(guess.to_owned())
    }

    fn get_live_if_fresh(&self, key: &LspInstanceKey) -> Option<Arc<LspClient>> {
        let ttl = self.config.idle_ttl_for(&key.language);
        let guard = self
            .clients
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let client = guard.get(key)?;
        if client.is_alive() && client.idle_duration() < ttl {
            Some(Arc::clone(client))
        } else {
            None
        }
    }

    fn drain_matching<F>(&self, mut pred: F) -> Vec<Arc<LspClient>>
    where
        F: FnMut(&LspInstanceKey, &Arc<LspClient>) -> bool,
    {
        let mut guard = self
            .clients
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let keys: Vec<LspInstanceKey> = guard
            .iter()
            .filter(|(k, v)| pred(k, v))
            .map(|(k, _)| k.clone())
            .collect();
        let mut removed = Vec::with_capacity(keys.len());
        for k in keys {
            if let Some(c) = guard.remove(&k) {
                removed.push(c);
            }
        }
        removed
    }
}
