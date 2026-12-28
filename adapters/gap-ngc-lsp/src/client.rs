//! Pure-Rust async stdio JSON-RPC 2.0 LSP client over `tokio::process::Command`
//! (`LSP-002`, `LSP-003`, `LSP-005`, `LSP-006`, `LSP-008`, `INV-12`, `SEC-070`).

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use gap_core::config::MAX_LSP_FRAME_BYTES;
use gap_sec::authn::crypto::{blake3_hash, hex_encode};
use serde_json::{Value as JsonValue, json};
use tokio::io::{AsyncReadExt, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::{Semaphore, mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::error::LspError;
use crate::framing::{encode_frame, read_frame};
use crate::security::WorkspaceBoundary;

const MAX_CACHED_DIAGNOSTIC_FILES: usize = 512;
const MAX_DIAGNOSTICS_PER_FILE: usize = 256;
const MAX_OPEN_DOC_BYTES: u64 = 8 * 1024 * 1024;
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(2);

type PendingMap = Arc<Mutex<HashMap<u64, oneshot::Sender<Result<JsonValue, LspError>>>>>;

#[derive(Debug, Default)]
struct DiagnosticsCache {
    entries: HashMap<String, Vec<JsonValue>>,
    order: VecDeque<String>,
}

impl DiagnosticsCache {
    fn insert(&mut self, rel_path: String, mut diagnostics: Vec<JsonValue>) {
        if diagnostics.len() > MAX_DIAGNOSTICS_PER_FILE {
            diagnostics.truncate(MAX_DIAGNOSTICS_PER_FILE);
        }
        if !self.entries.contains_key(&rel_path) {
            while self.order.len() >= MAX_CACHED_DIAGNOSTIC_FILES {
                if let Some(oldest) = self.order.pop_front() {
                    self.entries.remove(&oldest);
                }
            }
            self.order.push_back(rel_path.clone());
        }
        self.entries.insert(rel_path, diagnostics);
    }

    fn get(&self, rel_path: &str) -> Vec<JsonValue> {
        self.entries.get(rel_path).cloned().unwrap_or_default()
    }
}

#[derive(Debug, Clone)]
struct OpenDocState {
    version: i32,
    blake3_hex: String,
}

/// Configuration for spawning a single sandboxed [`LspClient`] subprocess.
#[derive(Debug, Clone)]
pub struct LspSpawnConfig {
    /// Language slug (e.g. `"rust"`, `"python"`).
    pub language: String,
    /// Verified absolute binary path (`LSP-003`).
    pub binary_path: PathBuf,
    /// Fixed command-line arguments (zero shell expansion, `SEC-070`).
    pub args: Vec<String>,
    /// Canonical workspace boundary confining every URI (`LSP-004`).
    pub boundary: WorkspaceBoundary,
    /// Scrubbed environment map (`SEC-070`, `LSP-008`).
    pub env: BTreeMap<String, String>,
    /// Maximum stdio `Content-Length` frame bytes (`<= MAX_LSP_FRAME_BYTES`, `LSP-005`).
    pub max_frame_bytes: usize,
    /// Per-request timeout deadline (`LSP-005`).
    pub request_timeout: Duration,
    /// Maximum concurrent in-flight JSON-RPC requests (`LSP-005`).
    pub max_in_flight: usize,
}

/// Async pure-Rust stdio JSON-RPC 2.0 LSP client bound to one child process (`LSP-001`..`LSP-008`).
///
/// Dropping the client terminates the child process (`kill_on_drop(true)`) and aborts background
/// reader/writer/stderr tasks via RAII (`INV-12`).
pub struct LspClient {
    language: String,
    boundary: WorkspaceBoundary,
    request_timeout: Duration,
    max_in_flight: usize,
    max_frame_bytes: usize,
    in_flight: Arc<Semaphore>,
    next_id: AtomicU64,
    pending: PendingMap,
    write_tx: mpsc::Sender<Vec<u8>>,
    diagnostics: Arc<Mutex<DiagnosticsCache>>,
    open_docs: Mutex<HashMap<String, OpenDocState>>,
    alive: Arc<AtomicBool>,
    shutting_down: AtomicBool,
    origin: Instant,
    last_used_ms: AtomicU64,
    child: Mutex<Option<Child>>,
    tasks: Mutex<Vec<JoinHandle<()>>>,
}

impl std::fmt::Debug for LspClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LspClient")
            .field("language", &self.language)
            .field("root", &self.boundary.canonical_root())
            .field("alive", &self.is_alive())
            .field("max_in_flight", &self.max_in_flight)
            .field("request_timeout", &self.request_timeout)
            .finish()
    }
}

struct PendingGuard {
    pending: PendingMap,
    id: u64,
}

impl Drop for PendingGuard {
    fn drop(&mut self) {
        let mut guard = self
            .pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.remove(&self.id);
    }
}

impl LspClient {
    /// Spawns a sandboxed LSP subprocess over stdio pipes and completes the
    /// `initialize` -> `initialized` handshake (`LSP-002`, `LSP-003`, `LSP-005`).
    ///
    /// # Errors
    ///
    /// Returns [`LspError`] if process spawn, framing, URI creation, or `initialize` fails.
    pub async fn spawn_and_initialize(
        config: LspSpawnConfig,
        cancel: CancellationToken,
    ) -> Result<Self, LspError> {
        let max_frame = config.max_frame_bytes.clamp(1_024, MAX_LSP_FRAME_BYTES);
        let max_in_flight = config.max_in_flight.max(1);
        let root_uri = config.boundary.root_uri()?;

        let mut cmd = Command::new(&config.binary_path);
        cmd.args(&config.args)
            .current_dir(config.boundary.canonical_root())
            .env_clear()
            .envs(&config.env)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        let mut child = cmd.spawn().map_err(|err| LspError::Io {
            context: format!("spawn LSP server `{}`", config.binary_path.display()),
            source: err,
        })?;

        let Some(stdin) = child.stdin.take() else {
            return Err(LspError::ServerExited(
                "child stdin pipe unavailable".to_owned(),
            ));
        };
        let Some(stdout) = child.stdout.take() else {
            return Err(LspError::ServerExited(
                "child stdout pipe unavailable".to_owned(),
            ));
        };
        let stderr = child.stderr.take();

        let (write_tx, mut write_rx) =
            mpsc::channel::<Vec<u8>>(max_in_flight.saturating_mul(2).max(16));
        let pending: PendingMap = Arc::new(Mutex::new(HashMap::new()));
        let diagnostics = Arc::new(Mutex::new(DiagnosticsCache::default()));
        let alive = Arc::new(AtomicBool::new(true));

        let writer_alive = Arc::clone(&alive);
        let writer_task = tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            let mut stdin = stdin;
            while let Some(frame) = write_rx.recv().await {
                if stdin.write_all(&frame).await.is_err() || stdin.flush().await.is_err() {
                    writer_alive.store(false, Ordering::Release);
                    break;
                }
            }
        });

        let reader_pending = Arc::clone(&pending);
        let reader_diags = Arc::clone(&diagnostics);
        let reader_alive = Arc::clone(&alive);
        let reader_boundary = config.boundary.clone();
        let reader_tx = write_tx.clone();
        let reader_task = tokio::spawn(async move {
            let mut reader = BufReader::new(stdout);
            loop {
                match read_frame(&mut reader, max_frame).await {
                    Ok(Some(msg)) => {
                        handle_incoming_message(
                            msg,
                            &reader_pending,
                            &reader_diags,
                            &reader_boundary,
                            &reader_tx,
                            max_frame,
                        );
                    }
                    Ok(None) => {
                        reader_alive.store(false, Ordering::Release);
                        fail_all_pending(&reader_pending, "LSP server closed stdout unexpectedly");
                        break;
                    }
                    Err(err) => {
                        reader_alive.store(false, Ordering::Release);
                        fail_all_pending_with(&reader_pending, err);
                        break;
                    }
                }
            }
        });

        let mut tasks = vec![writer_task, reader_task];
        if let Some(mut child_stderr) = stderr {
            // Drain stderr without buffering or logging to prevent child deadlock or secret leaks.
            let stderr_task = tokio::spawn(async move {
                let mut sink = [0_u8; 4096];
                while let Ok(n) = child_stderr.read(&mut sink).await {
                    if n == 0 {
                        break;
                    }
                }
            });
            tasks.push(stderr_task);
        }

        let origin = Instant::now();
        let client = Self {
            language: config.language,
            boundary: config.boundary,
            request_timeout: config.request_timeout,
            max_in_flight,
            max_frame_bytes: max_frame,
            in_flight: Arc::new(Semaphore::new(max_in_flight)),
            next_id: AtomicU64::new(1),
            pending,
            write_tx,
            diagnostics,
            open_docs: Mutex::new(HashMap::new()),
            alive,
            shutting_down: AtomicBool::new(false),
            origin,
            last_used_ms: AtomicU64::new(0),
            child: Mutex::new(Some(child)),
            tasks: Mutex::new(tasks),
        };

        let init_params = json!({
            "processId": std::process::id(),
            "rootUri": root_uri,
            "workspaceFolders": [{
                "uri": root_uri,
                "name": client
                    .boundary
                    .canonical_root()
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("workspace"),
            }],
            "capabilities": {
                "textDocument": {
                    "definition": { "dynamicRegistration": false },
                    "references": { "dynamicRegistration": false },
                    "hover": { "dynamicRegistration": false, "contentFormat": ["markdown", "plaintext"] },
                    "callHierarchy": { "dynamicRegistration": false },
                    "typeHierarchy": { "dynamicRegistration": false },
                    "rename": { "dynamicRegistration": false, "prepareSupport": false },
                    "publishDiagnostics": { "relatedInformation": true },
                    "diagnostic": { "dynamicRegistration": false },
                    "synchronization": { "didSave": false, "willSave": false }
                },
                "workspace": {
                    "workspaceFolders": true,
                    "applyEdit": false
                }
            }
        });

        let _ = client.request("initialize", init_params, cancel).await?;
        client.notify("initialized", json!({})).await?;
        client.touch();
        Ok(client)
    }

    /// Language slug served by this process.
    #[must_use]
    pub fn language(&self) -> &str {
        &self.language
    }

    /// Returns `true` if the subprocess pipe is still open and not shutting down.
    #[must_use]
    pub fn is_alive(&self) -> bool {
        self.alive.load(Ordering::Acquire) && !self.shutting_down.load(Ordering::Acquire)
    }

    /// Elapsed duration since the most recent completed or started operation.
    #[must_use]
    pub fn idle_duration(&self) -> Duration {
        let now_ms = u64::try_from(self.origin.elapsed().as_millis()).unwrap_or(u64::MAX);
        let last_ms = self.last_used_ms.load(Ordering::Acquire);
        Duration::from_millis(now_ms.saturating_sub(last_ms))
    }

    /// Updates the monotonic last-used timestamp.
    pub fn touch(&self) {
        let now_ms = u64::try_from(self.origin.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.last_used_ms.store(now_ms, Ordering::Release);
    }

    /// Sends a JSON-RPC 2.0 request with ID correlation, concurrency cap, timeout, and cancellation (`LSP-005`).
    ///
    /// # Errors
    ///
    /// Returns [`LspError`] on concurrency saturation, timeout, cancellation, framing failure, or RPC error.
    pub async fn request(
        &self,
        method: &str,
        params: JsonValue,
        cancel: CancellationToken,
    ) -> Result<JsonValue, LspError> {
        if !self.is_alive() {
            return Err(LspError::ServerExited(format!(
                "LSP server `{}` is no longer running",
                self.language
            )));
        }
        let _permit = self.in_flight.clone().try_acquire_owned().map_err(|_| {
            LspError::InFlightCapReached {
                limit: self.max_in_flight,
            }
        })?;
        self.touch();

        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        {
            let mut guard = self
                .pending
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.insert(id, tx);
        }
        let _pending_guard = PendingGuard {
            pending: Arc::clone(&self.pending),
            id,
        };

        let payload = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });
        let frame = encode_frame(&payload, self.max_frame_bytes)?;
        self.write_tx
            .send(frame)
            .await
            .map_err(|_| LspError::ServerExited("LSP stdin writer task stopped".to_owned()))?;

        let timeout = self.request_timeout;
        let outcome = tokio::select! {
            res = rx => match res {
                Ok(inner) => inner,
                Err(_) => Err(LspError::ServerExited(format!(
                    "pending response dropped for `{method}`"
                ))),
            },
            () = tokio::time::sleep(timeout) => {
                self.best_effort_cancel(id);
                Err(LspError::Timeout {
                    method: method.to_owned(),
                    timeout_ms: u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX),
                })
            }
            () = cancel.cancelled() => {
                self.best_effort_cancel(id);
                Err(LspError::Cancelled {
                    method: method.to_owned(),
                })
            }
        };
        self.touch();
        outcome
    }

    /// Sends a JSON-RPC 2.0 notification (no response expected).
    ///
    /// # Errors
    ///
    /// Returns [`LspError::FrameTooLarge`] or [`LspError::ServerExited`] on failure.
    pub async fn notify(&self, method: &str, params: JsonValue) -> Result<(), LspError> {
        let payload = json!({
            "jsonrpc": "2.0",
            "method": method,
            "params": params,
        });
        let frame = encode_frame(&payload, self.max_frame_bytes)?;
        self.write_tx
            .send(frame)
            .await
            .map_err(|_| LspError::ServerExited("LSP stdin writer task stopped".to_owned()))
    }

    /// Opens or refreshes a confined workspace document with `didOpen`/`didChange` notifications
    /// so servers inspect up-to-date disk content.
    ///
    /// # Errors
    ///
    /// Returns [`LspError`] if the path escapes `root_dir`, exceeds size caps, or notification fails.
    pub async fn sync_document(
        &self,
        canonical_path: &std::path::Path,
    ) -> Result<String, LspError> {
        let uri = self.boundary.path_to_file_uri(canonical_path)?;
        let meta = std::fs::metadata(canonical_path).map_err(|err| LspError::Io {
            context: format!("stat `{}`", canonical_path.display()),
            source: err,
        })?;
        let max_doc = MAX_OPEN_DOC_BYTES.min(self.max_frame_bytes as u64);
        if meta.len() > max_doc {
            return Err(LspError::FrameTooLarge {
                size: usize::try_from(meta.len()).unwrap_or(usize::MAX),
                limit: usize::try_from(max_doc).unwrap_or(usize::MAX),
            });
        }
        let text = std::fs::read_to_string(canonical_path).map_err(|err| LspError::Io {
            context: format!("read `{}`", canonical_path.display()),
            source: err,
        })?;
        let digest = hex_encode(&blake3_hash(text.as_bytes()));

        let action = {
            let mut guard = self
                .open_docs
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match guard.get_mut(&uri) {
                None => {
                    guard.insert(
                        uri.clone(),
                        OpenDocState {
                            version: 1,
                            blake3_hex: digest,
                        },
                    );
                    Some((true, 1_i32))
                }
                Some(state) if state.blake3_hex != digest => {
                    state.version = state.version.saturating_add(1);
                    state.blake3_hex = digest;
                    Some((false, state.version))
                }
                Some(_) => None,
            }
        };

        if let Some((is_open, version)) = action {
            if is_open {
                self.notify(
                    "textDocument/didOpen",
                    json!({
                        "textDocument": {
                            "uri": uri,
                            "languageId": self.language,
                            "version": version,
                            "text": text,
                        }
                    }),
                )
                .await?;
            } else {
                self.notify(
                    "textDocument/didChange",
                    json!({
                        "textDocument": {
                            "uri": uri,
                            "version": version,
                        },
                        "contentChanges": [{ "text": text }]
                    }),
                )
                .await?;
            }
        }
        Ok(uri)
    }

    /// Returns cached `textDocument/publishDiagnostics` entries for a workspace-relative path.
    #[must_use]
    pub fn cached_diagnostics(&self, rel_path: &str) -> Vec<JsonValue> {
        let guard = self
            .diagnostics
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.get(rel_path)
    }

    /// Sends graceful `shutdown` -> `exit` notifications and terminates/reaps the subprocess (`LSP-002`, `INV-12`).
    pub async fn shutdown(&self) {
        if self.shutting_down.swap(true, Ordering::AcqRel) {
            return;
        }
        if self.alive.load(Ordering::Acquire) {
            let cancel = CancellationToken::new();
            let _ = tokio::time::timeout(
                SHUTDOWN_TIMEOUT,
                self.request("shutdown", JsonValue::Null, cancel),
            )
            .await;
            let _ = tokio::time::timeout(
                Duration::from_millis(500),
                self.notify("exit", JsonValue::Null),
            )
            .await;
        }
        self.alive.store(false, Ordering::Release);
        fail_all_pending(&self.pending, "LSP server shutting down");
        self.kill_and_abort();
    }

    fn best_effort_cancel(&self, id: u64) {
        let payload = json!({
            "jsonrpc": "2.0",
            "method": "$/cancelRequest",
            "params": { "id": id },
        });
        if let Ok(frame) = encode_frame(&payload, self.max_frame_bytes) {
            let _ = self.write_tx.try_send(frame);
        }
    }

    fn kill_and_abort(&self) {
        {
            let mut tasks = self
                .tasks
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for handle in tasks.drain(..) {
                handle.abort();
            }
        }
        let child = self
            .child
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(mut c) = child {
            let _ = c.start_kill();
        }
    }
}

impl Drop for LspClient {
    fn drop(&mut self) {
        self.alive.store(false, Ordering::Release);
        fail_all_pending(&self.pending, "LSP client dropped");
        self.kill_and_abort();
    }
}

fn handle_incoming_message(
    msg: JsonValue,
    pending: &PendingMap,
    diagnostics: &Arc<Mutex<DiagnosticsCache>>,
    boundary: &WorkspaceBoundary,
    write_tx: &mpsc::Sender<Vec<u8>>,
    max_frame: usize,
) {
    let has_method = msg.get("method").and_then(JsonValue::as_str);
    let has_id = msg.get("id");

    match (has_method, has_id) {
        // Response to one of our outgoing requests.
        (None, Some(id_val)) => {
            let Some(id) = id_val.as_u64() else {
                return;
            };
            let sender = {
                let mut guard = pending
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                guard.remove(&id)
            };
            if let Some(tx) = sender {
                if let Some(err_obj) = msg.get("error") {
                    let code = err_obj
                        .get("code")
                        .and_then(JsonValue::as_i64)
                        .unwrap_or(-32603);
                    let message = err_obj
                        .get("message")
                        .and_then(JsonValue::as_str)
                        .unwrap_or("unknown LSP error")
                        .to_owned();
                    let _ = tx.send(Err(LspError::RpcError { code, message }));
                } else {
                    let result = msg.get("result").cloned().unwrap_or(JsonValue::Null);
                    let _ = tx.send(Ok(result));
                }
            }
        }
        // Server-to-client request: never allow unilateral workspace edits (`LSP-007`).
        (Some(method), Some(id_val)) => {
            let reply = match method {
                "workspace/applyEdit" => json!({
                    "jsonrpc": "2.0",
                    "id": id_val,
                    "result": {
                        "applied": false,
                        "failureReason": "server-initiated workspace/applyEdit is disabled by gap-ngc-lsp"
                    }
                }),
                "workspace/configuration" => {
                    let count = msg
                        .get("params")
                        .and_then(|p| p.get("items"))
                        .and_then(JsonValue::as_array)
                        .map_or(0, Vec::len);
                    json!({
                        "jsonrpc": "2.0",
                        "id": id_val,
                        "result": vec![JsonValue::Null; count],
                    })
                }
                "client/registerCapability" | "client/unregisterCapability" => json!({
                    "jsonrpc": "2.0",
                    "id": id_val,
                    "result": null,
                }),
                _ => json!({
                    "jsonrpc": "2.0",
                    "id": id_val,
                    "error": {
                        "code": -32601,
                        "message": "method not supported by gap-ngc-lsp"
                    }
                }),
            };
            if let Ok(frame) = encode_frame(&reply, max_frame) {
                let _ = write_tx.try_send(frame);
            }
        }
        // Notification from server.
        (Some("textDocument/publishDiagnostics"), None) => {
            let Some(params) = msg.get("params") else {
                return;
            };
            let Some(uri) = params.get("uri").and_then(JsonValue::as_str) else {
                return;
            };
            // Only cache diagnostics for URIs strictly inside the workspace boundary (`LSP-004`).
            let Ok(confined) = boundary.file_uri_to_confined_path(uri, false) else {
                return;
            };
            let Ok(rel) = boundary.relative_display(&confined) else {
                return;
            };
            let items = params
                .get("diagnostics")
                .and_then(JsonValue::as_array)
                .cloned()
                .unwrap_or_default();
            let mut guard = diagnostics
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.insert(rel, items);
        }
        _ => {}
    }
}

fn fail_all_pending(pending: &PendingMap, reason: &str) {
    let drained: Vec<_> = {
        let mut guard = pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.drain().collect()
    };
    for (_, tx) in drained {
        let _ = tx.send(Err(LspError::ServerExited(reason.to_owned())));
    }
}

fn fail_all_pending_with(pending: &PendingMap, err: LspError) {
    let msg = err.to_string();
    let drained: Vec<_> = {
        let mut guard = pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.drain().collect()
    };
    for (idx, (_, tx)) in drained.into_iter().enumerate() {
        if idx == 0 {
            let _ = tx.send(Err(LspError::MalformedFrame(msg.clone())));
        } else {
            let _ = tx.send(Err(LspError::ServerExited(msg.clone())));
        }
    }
}
