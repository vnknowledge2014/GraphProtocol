//! Secure Unix Domain Socket (`unix://`) and Named Pipe (`npipe://`) transport primitives (`FED-020`).
//!
//! Security properties enforced here:
//! - Refuse symlinked socket files and symlinked parent directories (`0700` parent, `0600` socket).
//! - Clean up stale sockets by connecting before unlinking; fail closed on active sockets (`AddrInUse`).
//! - Authenticate connecting peers via kernel `SO_PEERCRED` / `LOCAL_PEERCRED` (`peer_cred()`)
//!   comparing against the socket inode owner UID (`MetadataExt::uid()`) or explicit
//!   `allowed_peer_uids`, failing closed with `GAP_UNAUTHENTICATED`.
//! - Reuse `gap_ngc_sdk::stdio::serve_stdio_with_shutdown` and `StdioRpcClient` for NDJSON-RPC 2.0
//!   under bounded concurrency (`Semaphore`) and cooperative `CancellationToken` shutdown.

use std::collections::BTreeSet;
#[cfg(not(unix))]
use std::path::{Path, PathBuf};
use std::sync::Arc;
#[cfg(unix)]
use std::time::Duration;

use gap_core::error::{NgcErrorCode, NgcErrorInfo};
#[cfg(unix)]
use gap_proto::ngc::v1::{
    CancelTaskRequest, DescribeRequest, DescribeResponse, Event, ExplainResponse, GetTaskRequest,
    HealthRequest, HealthResponse, MutateRequest, MutateResponse, QueryRequest, QueryResponse,
    SketchRequest, SketchResponse, StartTaskRequest, SubscribeRequest, TaskStatus,
    WatchTaskRequest,
};
#[cfg(unix)]
use tokio::io::{AsyncWriteExt as _, BufReader};
#[cfg(unix)]
use tokio::sync::Semaphore;
#[cfg(unix)]
use tokio::task::JoinSet;
pub use tokio_util::sync::CancellationToken;

#[cfg(unix)]
use crate::connector::{BoxStream, CallScope};
use crate::connector::{Connector, NgcResult};
use crate::core::ServerCore;
use crate::stdio::StdioClientConfig;
#[cfg(unix)]
use crate::stdio::{
    JSONRPC_CONNECTOR_ERROR, StdioRpcClient, encode_jsonrpc_error, serve_stdio_with_shutdown,
};

/// Canonical machine-readable error code stamped in `NgcErrorInfo.details["gap_code"]`
/// when UDS peer credential verification fails closed (`FED-020`).
pub const GAP_UNAUTHENTICATED_CODE: &str = "GAP_UNAUTHENTICATED";

/// Default maximum concurrent accepted UDS client connections per listener.
pub const DEFAULT_UDS_MAX_CONNECTIONS: usize = 64;

/// Required directory permissions (`0700`) for private UDS runtime directories (`FED-020`).
pub const UDS_DIR_MODE: u32 = 0o700;

/// Required socket permissions (`0600`) for bound UDS sockets (`FED-020`).
pub const UDS_SOCKET_MODE: u32 = 0o600;

/// Constructs a sanitized [`NgcErrorInfo`] with [`NgcErrorCode::Unauthenticated`] and
/// `details["gap_code"] = "GAP_UNAUTHENTICATED"`.
#[must_use]
pub fn unauthenticated_error(message: impl Into<String>) -> NgcErrorInfo {
    let mut err = NgcErrorInfo::new(NgcErrorCode::Unauthenticated, message);
    let mut details = serde_json::Map::new();
    details.insert(
        "gap_code".to_owned(),
        serde_json::Value::String(GAP_UNAUTHENTICATED_CODE.to_owned()),
    );
    err.details = Some(details);
    err
}

/// Cross-platform Windows Named Pipe (`npipe://`) local IPC configuration (`FED-020`).
///
/// Enforces an owner-only security descriptor (`owner_only_dacl = true`) at configuration and
/// runtime boundary checks so named pipes never open with permissive default ACLs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamedPipeConfig {
    /// Named pipe path (`\\.\pipe\<name>`).
    pub pipe_name: String,
    /// Must be `true` (`FED-020` owner-only DACL requirement).
    pub owner_only_dacl: bool,
    /// Maximum concurrent pipe instances (`>= 1`).
    pub max_instances: usize,
}

impl Default for NamedPipeConfig {
    fn default() -> Self {
        Self {
            pipe_name: r"\\.\pipe\gap-local".to_owned(),
            owner_only_dacl: true,
            max_instances: DEFAULT_UDS_MAX_CONNECTIONS,
        }
    }
}

impl NamedPipeConfig {
    /// Creates an owner-only [`NamedPipeConfig`] for `pipe_name`.
    #[must_use]
    pub fn owner_only(pipe_name: impl Into<String>) -> Self {
        Self {
            pipe_name: pipe_name.into(),
            owner_only_dacl: true,
            max_instances: DEFAULT_UDS_MAX_CONNECTIONS,
        }
    }

    /// Validates pipe naming, concurrency bounds, and fail-closed owner-only DACL enforcement.
    ///
    /// # Errors
    /// Returns an `io::Error` if `owner_only_dacl` is `false`, `max_instances` is `0`, or the
    /// pipe path violates `\\.\pipe\<name>`.
    pub fn validate(&self) -> std::io::Result<()> {
        if !self.owner_only_dacl {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "named pipe transport requires owner_only_dacl = true (FED-020)",
            ));
        }
        if self.max_instances == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "named pipe max_instances must be >= 1",
            ));
        }
        let Some(suffix) = self.pipe_name.strip_prefix(r"\\.\pipe\") else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "named pipe path must begin with \\\\.\\pipe\\",
            ));
        };
        if suffix.is_empty()
            || suffix.contains(['/', '\\', '\0'])
            || suffix == "."
            || suffix == ".."
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "named pipe suffix must be a non-empty single pipe segment",
            ));
        }
        Ok(())
    }
}

/// Validates and checks host support for a cross-platform `npipe://` configuration (`FED-020`).
///
/// # Errors
/// Fails closed if `config.validate()` fails, or returns `Unsupported` on non-Windows hosts
/// where `unix://` MUST be used instead.
pub fn ensure_named_pipe_ready(config: &NamedPipeConfig) -> std::io::Result<()> {
    config.validate()?;
    #[cfg(not(windows))]
    {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "Windows named pipes (npipe://) are unavailable on POSIX hosts; use unix:// instead",
        ))
    }
    #[cfg(windows)]
    {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "Windows named pipe listener/client backend is not wired in this build",
        ))
    }
}

/// Peer authentication policy for Unix domain socket connections (`FED-020`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UdsAuthPolicy {
    /// Optional explicit owner UID override. When `None`, the bound socket inode UID from
    /// `std::fs::symlink_metadata(&sock_path)?.uid()` is used (avoiding `unsafe` `geteuid()`).
    pub expected_owner_uid: Option<u32>,
    /// Additional OS UIDs explicitly permitted to connect alongside the owner UID.
    pub allowed_peer_uids: BTreeSet<u32>,
}

impl UdsAuthPolicy {
    /// Constructs a strict owner-only policy (`allowed_peer_uids` empty).
    #[must_use]
    pub fn owner_only() -> Self {
        Self::default()
    }

    /// Sets an explicit expected owner UID instead of deriving it from the socket inode.
    #[must_use]
    pub const fn with_expected_owner_uid(mut self, uid: u32) -> Self {
        self.expected_owner_uid = Some(uid);
        self
    }

    /// Adds explicitly permitted peer UIDs (`allowed_peer_uids`).
    #[must_use]
    pub fn with_allowed_peer_uids(mut self, uids: impl IntoIterator<Item = u32>) -> Self {
        self.allowed_peer_uids.extend(uids);
        self
    }
}

/// Verified kernel credentials for an accepted UDS client connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthenticatedUdsPeer {
    /// Effective UID reported by kernel `SO_PEERCRED` / `LOCAL_PEERCRED`.
    pub uid: u32,
    /// Primary GID reported by kernel `SO_PEERCRED` / `LOCAL_PEERCRED`.
    pub gid: u32,
    /// Client PID when provided by the OS kernel.
    pub pid: Option<i32>,
}

/// Configuration for [`serve_uds`] and [`serve_uds_with_listener`].
#[derive(Debug, Clone)]
pub struct UdsServeOptions {
    /// Peer credential authorization policy.
    pub auth: UdsAuthPolicy,
    /// Maximum concurrent client connections permitted by the accept semaphore.
    pub max_connections: usize,
}

impl Default for UdsServeOptions {
    fn default() -> Self {
        Self {
            auth: UdsAuthPolicy::owner_only(),
            max_connections: DEFAULT_UDS_MAX_CONNECTIONS,
        }
    }
}

#[cfg(unix)]
mod unix_impl {
    use std::fs::{DirBuilder, Permissions};
    use std::os::unix::fs::{
        DirBuilderExt as _, FileTypeExt as _, MetadataExt as _, PermissionsExt as _,
    };
    use std::os::unix::net::UnixStream as StdUnixStream;
    use std::path::{Component, Path, PathBuf};

    use super::*;
    use tokio::net::{UnixListener, UnixStream};

    fn is_macos_system_symlink_ancestor(prefix: &Path, parent_dir: &Path) -> bool {
        #[cfg(target_os = "macos")]
        {
            if prefix == parent_dir {
                return false;
            }
            matches!(prefix.to_str(), Some("/var" | "/tmp" | "/etc"))
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = (prefix, parent_dir);
            false
        }
    }

    fn is_shared_system_dir(path: &Path) -> bool {
        let trimmed = path.as_os_str();
        if trimmed == "/" {
            return true;
        }
        matches!(
            path.to_str().map(|s| s.trim_end_matches('/')),
            Some("" | "/tmp" | "/var/tmp" | "/private/tmp" | "/private/var/tmp")
        )
    }

    fn current_effective_uid() -> std::io::Result<u32> {
        #[cfg(target_os = "linux")]
        {
            let status = std::fs::read_to_string("/proc/self/status")?;
            for line in status.lines() {
                if let Some(rest) = line.strip_prefix("Uid:") {
                    let euid_str = rest.split_whitespace().nth(1).ok_or_else(|| {
                        std::io::Error::new(
                            std::io::ErrorKind::PermissionDenied,
                            "malformed Uid line in /proc/self/status",
                        )
                    })?;
                    return euid_str.parse::<u32>().map_err(|_| {
                        std::io::Error::new(
                            std::io::ErrorKind::PermissionDenied,
                            "invalid effective UID in /proc/self/status",
                        )
                    });
                }
            }
            Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "missing Uid line in /proc/self/status",
            ))
        }
        #[cfg(not(target_os = "linux"))]
        {
            let out = std::process::Command::new("/usr/bin/id")
                .arg("-u")
                .stdin(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .output()?;
            if !out.status.success() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "failed determining effective UID via /usr/bin/id -u",
                ));
            }
            let txt = String::from_utf8_lossy(&out.stdout);
            txt.trim().parse::<u32>().map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "invalid effective UID from /usr/bin/id -u",
                )
            })
        }
    }

    /// Rejects symlinked ancestor directories and shared system dirs, verifies directory ownership,
    /// and creates/tightens `parent_dir` with mode `0700`.
    ///
    /// # Errors
    /// Returns an `io::Error` if any non-system directory component is a symlink, if `parent_dir`
    /// is a shared system directory or owned by a different UID, if a component exists as a
    /// non-directory, or if directory creation / permission tightening fails.
    pub fn ensure_secure_uds_parent_dir(parent_dir: &Path) -> std::io::Result<()> {
        if parent_dir.as_os_str().is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "UDS parent directory path must not be empty",
            ));
        }
        if is_shared_system_dir(parent_dir) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "refusing to use shared system directory {} as UDS parent dir",
                    parent_dir.display()
                ),
            ));
        }

        let mut prefixes = Vec::new();
        let mut running = PathBuf::new();
        for comp in parent_dir.components() {
            match comp {
                Component::Prefix(p) => running.push(p.as_os_str()),
                Component::RootDir => running.push(comp.as_os_str()),
                Component::CurDir => {
                    if running.as_os_str().is_empty() {
                        running.push(".");
                    }
                }
                Component::ParentDir => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "UDS socket path must not contain '..' parent traversal components",
                    ));
                }
                Component::Normal(seg) => {
                    running.push(seg);
                    prefixes.push(running.clone());
                }
            }
        }

        for prefix in prefixes {
            match std::fs::symlink_metadata(&prefix) {
                Ok(meta) => {
                    let ft = meta.file_type();
                    if ft.is_symlink() {
                        if is_macos_system_symlink_ancestor(&prefix, parent_dir) {
                            continue;
                        }
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            format!(
                                "refusing symlinked directory component in UDS path: {}",
                                prefix.display()
                            ),
                        ));
                    }
                    if !ft.is_dir() {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            format!("UDS path component {} is not a directory", prefix.display()),
                        ));
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    let mut builder = DirBuilder::new();
                    builder.mode(UDS_DIR_MODE);
                    builder.create(&prefix)?;
                    std::fs::set_permissions(&prefix, Permissions::from_mode(UDS_DIR_MODE))?;
                }
                Err(e) => return Err(e),
            }
        }

        let parent_meta = std::fs::symlink_metadata(parent_dir)?;
        if parent_meta.file_type().is_symlink() || !parent_meta.file_type().is_dir() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "UDS parent directory {} must be a real directory",
                    parent_dir.display()
                ),
            ));
        }
        if let Ok(canonical) = std::fs::canonicalize(parent_dir)
            && is_shared_system_dir(&canonical)
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "refusing to chmod shared system directory {}",
                    canonical.display()
                ),
            ));
        }
        let my_uid = current_effective_uid()?;
        if parent_meta.uid() != my_uid {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "UDS parent directory {} is owned by uid {}, expected {my_uid}",
                    parent_dir.display(),
                    parent_meta.uid()
                ),
            ));
        }
        std::fs::set_permissions(parent_dir, Permissions::from_mode(UDS_DIR_MODE))?;
        Ok(())
    }

    /// Verifies that an existing UDS path is a non-symlink socket (for client connection safety).
    ///
    /// # Errors
    /// Returns an `io::Error` if the path or any non-system ancestor is a symlink, or if the
    /// target path does not exist or is not a Unix domain socket.
    pub fn validate_existing_uds_path(socket_path: &Path) -> std::io::Result<()> {
        if socket_path.as_os_str().is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "UDS socket path must not be empty",
            ));
        }
        if let Some(parent) = socket_path.parent()
            && !parent.as_os_str().is_empty()
        {
            let mut running = PathBuf::new();
            for comp in parent.components() {
                match comp {
                    Component::Prefix(p) => running.push(p.as_os_str()),
                    Component::RootDir => running.push(comp.as_os_str()),
                    Component::CurDir => {
                        if running.as_os_str().is_empty() {
                            running.push(".");
                        }
                    }
                    Component::ParentDir => {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            "UDS socket path must not contain '..'",
                        ));
                    }
                    Component::Normal(seg) => {
                        running.push(seg);
                        if let Ok(meta) = std::fs::symlink_metadata(&running) {
                            if meta.file_type().is_symlink()
                                && !is_macos_system_symlink_ancestor(&running, parent)
                            {
                                return Err(std::io::Error::new(
                                    std::io::ErrorKind::InvalidInput,
                                    format!(
                                        "refusing symlinked ancestor in UDS path: {}",
                                        running.display()
                                    ),
                                ));
                            }
                            if !meta.file_type().is_dir() && !meta.file_type().is_symlink() {
                                return Err(std::io::Error::new(
                                    std::io::ErrorKind::InvalidInput,
                                    format!(
                                        "UDS ancestor {} is not a directory",
                                        running.display()
                                    ),
                                ));
                            }
                        }
                    }
                }
            }
        }

        let meta = std::fs::symlink_metadata(socket_path)?;
        if meta.file_type().is_symlink() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "refusing symlinked UDS socket path: {}",
                    socket_path.display()
                ),
            ));
        }
        if !meta.file_type().is_socket() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("UDS path {} is not a Unix socket", socket_path.display()),
            ));
        }
        Ok(())
    }

    /// Safely binds a [`UnixListener`] at `socket_path` (`FED-020`):
    /// - Creates parent directories with mode `0700` while refusing symlinks.
    /// - Probes any existing file at `socket_path`, rejecting non-sockets/symlinks and live
    ///   listeners (`AddrInUse`), and removing stale dead sockets.
    /// - Binds the socket and immediately sets permissions to `0600`.
    ///
    /// # Errors
    /// Returns an `io::Error` if symlink checks fail, an active listener already owns the path,
    /// or binding/permission tightening fails.
    pub fn bind_secure_uds(socket_path: &Path) -> std::io::Result<UnixListener> {
        if socket_path.as_os_str().is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "UDS socket path must not be empty",
            ));
        }
        let parent = socket_path.parent().ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "UDS socket path must include a parent directory",
            )
        })?;
        let parent_dir = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };
        ensure_secure_uds_parent_dir(parent_dir)?;

        if let Some(file_name) = socket_path.file_name() {
            if file_name == "." || file_name == ".." {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "UDS socket file name must not be '.' or '..'",
                ));
            }
        } else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "UDS socket path must end with a socket file name",
            ));
        }

        match std::fs::symlink_metadata(socket_path) {
            Ok(meta) => {
                let ft = meta.file_type();
                if ft.is_symlink() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!(
                            "refusing symlinked UDS socket path: {}",
                            socket_path.display()
                        ),
                    ));
                }
                if !ft.is_socket() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::AlreadyExists,
                        format!(
                            "refusing to overwrite non-socket file at {}",
                            socket_path.display()
                        ),
                    ));
                }
                match StdUnixStream::connect(socket_path) {
                    Ok(_) => {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::AddrInUse,
                            format!(
                                "UDS socket {} already has an active listener",
                                socket_path.display()
                            ),
                        ));
                    }
                    Err(e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::NotFound
                        ) =>
                    {
                        std::fs::remove_file(socket_path)?;
                    }
                    Err(e) => {
                        return Err(std::io::Error::new(
                            e.kind(),
                            format!(
                                "failed probing existing UDS socket {}: {e}",
                                socket_path.display()
                            ),
                        ));
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }

        let listener = UnixListener::bind(socket_path)?;
        if let Err(err) =
            std::fs::set_permissions(socket_path, Permissions::from_mode(UDS_SOCKET_MODE))
        {
            let _ = std::fs::remove_file(socket_path);
            return Err(err);
        }

        let bound_meta = std::fs::symlink_metadata(socket_path)?;
        if bound_meta.file_type().is_symlink() || !bound_meta.file_type().is_socket() {
            let _ = std::fs::remove_file(socket_path);
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "bound UDS path is not a regular Unix domain socket",
            ));
        }

        Ok(listener)
    }

    /// Reads the owner UID of the bound socket inode without `unsafe` `libc::geteuid()`.
    ///
    /// # Errors
    /// Returns an `io::Error` if `socket_path` cannot be stat'd or is a symlink/non-socket.
    pub fn socket_owner_uid(socket_path: &Path) -> std::io::Result<u32> {
        validate_existing_uds_path(socket_path)?;
        let meta = std::fs::symlink_metadata(socket_path)?;
        Ok(meta.uid())
    }

    /// Verifies the connecting peer's kernel credentials via `SO_PEERCRED` / `LOCAL_PEERCRED`.
    ///
    /// Fails closed with [`NgcErrorCode::Unauthenticated`] (`GAP_UNAUTHENTICATED`) unless the
    /// peer UID equals `policy.expected_owner_uid.unwrap_or(expected_owner_uid)` or appears in
    /// `policy.allowed_peer_uids`.
    ///
    /// # Errors
    /// Returns [`NgcErrorInfo`] (`GAP_UNAUTHENTICATED`) on kernel lookup failure or UID mismatch.
    pub fn authenticate_uds_peer(
        stream: &UnixStream,
        expected_owner_uid: u32,
        policy: &UdsAuthPolicy,
    ) -> NgcResult<AuthenticatedUdsPeer> {
        let cred = stream.peer_cred().map_err(|err| {
            unauthenticated_error(format!("failed verifying UDS peer_cred: {err}"))
        })?;
        let peer_uid: u32 = cred.uid();
        let peer_gid: u32 = cred.gid();
        let peer_pid: Option<i32> = cred.pid();

        let owner_uid = policy.expected_owner_uid.unwrap_or(expected_owner_uid);
        if peer_uid != owner_uid && !policy.allowed_peer_uids.contains(&peer_uid) {
            return Err(unauthenticated_error(format!(
                "UDS peer uid {peer_uid} does not match owner uid {owner_uid} and is not in allowed_peer_uids"
            )));
        }

        Ok(AuthenticatedUdsPeer {
            uid: peer_uid,
            gid: peer_gid,
            pid: peer_pid,
        })
    }

    /// Binds `socket_path` securely (`0700` dir, `0600` socket) and serves NDJSON-RPC 2.0 NGC
    /// requests until `shutdown` is cancelled, removing the socket file on clean exit.
    ///
    /// # Errors
    /// Returns an `io::Error` if binding fails or the accept loop encounters a fatal error.
    pub async fn serve_uds<C: Connector>(
        socket_path: &Path,
        core: Arc<ServerCore<C>>,
        options: UdsServeOptions,
        shutdown: CancellationToken,
    ) -> std::io::Result<()> {
        let listener = bind_secure_uds(socket_path)?;
        let owner_uid = socket_owner_uid(socket_path)?;
        let res = serve_uds_with_listener(listener, owner_uid, core, options, shutdown).await;
        let _ = std::fs::remove_file(socket_path);
        res
    }

    /// Serves NDJSON-RPC 2.0 NGC requests on an already-bound [`UnixListener`] with kernel
    /// `peer_cred()` authentication, bounded connection concurrency, and graceful shutdown.
    ///
    /// # Errors
    /// Returns an `io::Error` only on unrecoverable accept errors after cleanup.
    pub async fn serve_uds_with_listener<C: Connector>(
        listener: UnixListener,
        owner_uid: u32,
        core: Arc<ServerCore<C>>,
        options: UdsServeOptions,
        shutdown: CancellationToken,
    ) -> std::io::Result<()> {
        let max_connections = options.max_connections.max(1);
        let semaphore = Arc::new(Semaphore::new(max_connections));
        let auth = Arc::new(options.auth);
        let mut tasks = JoinSet::new();

        loop {
            while let Some(res) = tasks.try_join_next() {
                if let Err(err) = res {
                    tracing::warn!(error = %err, "UDS connection task aborted");
                }
            }

            let permit = tokio::select! {
                biased;
                () = shutdown.cancelled() => break,
                acquired = Arc::clone(&semaphore).acquire_owned() => {
                    match acquired {
                        Ok(p) => p,
                        Err(_) => break,
                    }
                }
            };

            let accepted = tokio::select! {
                biased;
                () = shutdown.cancelled() => {
                    drop(permit);
                    break;
                }
                res = listener.accept() => res,
            };

            let (stream, _) = match accepted {
                Ok(pair) => pair,
                Err(err) => {
                    drop(permit);
                    tracing::warn!(error = %err, "UDS accept error");
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    continue;
                }
            };

            let task_core = Arc::clone(&core);
            let task_auth = Arc::clone(&auth);
            let task_shutdown = shutdown.child_token();

            tasks.spawn(async move {
                let _permit = permit;
                if let Err(unauth_err) = authenticate_uds_peer(&stream, owner_uid, &task_auth) {
                    let (_, mut write_half) = stream.into_split();
                    let mut line = encode_jsonrpc_error(
                        serde_json::Value::Null,
                        JSONRPC_CONNECTOR_ERROR,
                        &unauth_err,
                        4096,
                    );
                    line.push('\n');
                    let _ = write_half.write_all(line.as_bytes()).await;
                    let _ = write_half.flush().await;
                    let _ = write_half.shutdown().await;
                    return;
                }

                let (read_half, write_half) = stream.into_split();
                let _ = serve_stdio_with_shutdown(
                    task_core,
                    BufReader::new(read_half),
                    write_half,
                    task_shutdown,
                )
                .await;
            });
        }

        drop(listener);
        while let Some(res) = tasks.join_next().await {
            if let Err(err) = res {
                tracing::warn!(error = %err, "UDS connection task aborted during drain");
            }
        }
        Ok(())
    }

    /// Multiplexed NDJSON-RPC 2.0 NGC client communicating over a Unix domain socket (`FED-020`).
    #[derive(Clone, Debug)]
    pub struct UdsConnectorClient {
        rpc: StdioRpcClient,
        socket_path: PathBuf,
    }

    impl UdsConnectorClient {
        /// Connects to the UDS socket at `socket_path` with default [`StdioClientConfig`].
        ///
        /// # Errors
        /// Returns [`NgcErrorInfo`] if the socket path is symlinked/invalid or connection fails.
        pub async fn connect(socket_path: &Path) -> NgcResult<Self> {
            Self::connect_with_config(socket_path, StdioClientConfig::default()).await
        }

        /// Connects to `socket_path` with explicit [`StdioClientConfig`].
        ///
        /// Refuses symlinked socket paths or symlinked non-system parent directories before opening
        /// the socket.
        ///
        /// # Errors
        /// Returns [`NgcErrorInfo`] if path safety validation or UDS connection fails.
        pub async fn connect_with_config(
            socket_path: &Path,
            config: StdioClientConfig,
        ) -> NgcResult<Self> {
            validate_existing_uds_path(socket_path).map_err(|err| {
                NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    format!("unsafe UDS socket path {}: {err}", socket_path.display()),
                )
            })?;

            let stream = UnixStream::connect(socket_path).await.map_err(|err| {
                NgcErrorInfo::new(
                    NgcErrorCode::Unavailable,
                    format!("failed connecting to UDS {}: {err}", socket_path.display()),
                )
            })?;

            let (read_half, write_half) = stream.into_split();
            let rpc = StdioRpcClient::from_io(read_half, write_half, config);
            Ok(Self {
                rpc,
                socket_path: socket_path.to_path_buf(),
            })
        }

        /// Returns the target UDS socket path.
        #[must_use]
        pub fn socket_path(&self) -> &Path {
            &self.socket_path
        }

        /// Returns a reference to the underlying multiplexed [`StdioRpcClient`].
        #[must_use]
        pub const fn rpc_client(&self) -> &StdioRpcClient {
            &self.rpc
        }

        /// Returns `true` if the underlying UDS session has closed.
        #[must_use]
        pub fn is_closed(&self) -> bool {
            self.rpc.is_closed()
        }

        /// Returns the number of currently active in-flight calls/streams.
        #[must_use]
        pub fn in_flight_count(&self) -> usize {
            self.rpc.in_flight_count()
        }

        /// Closes the client session and terminates background reader/writer tasks.
        pub fn close(&self) {
            self.rpc.close();
        }

        /// Invokes `gap.ngc.Describe` (`NGC-095`).
        ///
        /// # Errors
        /// Returns [`NgcErrorInfo`] on transport, deadline, cancellation, or connector failure.
        pub async fn describe(
            &self,
            req: DescribeRequest,
            scope: &CallScope,
        ) -> NgcResult<DescribeResponse> {
            self.rpc.describe(req, scope).await
        }

        /// Invokes `gap.ngc.Health` (`NGC-095`).
        ///
        /// # Errors
        /// Returns [`NgcErrorInfo`] on transport, deadline, cancellation, or connector failure.
        pub async fn health(
            &self,
            req: HealthRequest,
            scope: &CallScope,
        ) -> NgcResult<HealthResponse> {
            self.rpc.health(req, scope).await
        }

        /// Invokes `gap.ngc.Query` streaming response (`NGC-095`).
        ///
        /// # Errors
        /// Returns [`NgcErrorInfo`] on transport, deadline, cancellation, or connector failure.
        pub async fn query(
            &self,
            req: QueryRequest,
            scope: &CallScope,
        ) -> NgcResult<BoxStream<QueryResponse>> {
            self.rpc.query(req, scope).await
        }

        /// Invokes `gap.ngc.Mutate` (`NGC-095`).
        ///
        /// # Errors
        /// Returns [`NgcErrorInfo`] on transport, deadline, cancellation, or connector failure.
        pub async fn mutate(
            &self,
            req: MutateRequest,
            scope: &CallScope,
        ) -> NgcResult<MutateResponse> {
            self.rpc.mutate(req, scope).await
        }

        /// Invokes `gap.ngc.Subscribe` streaming events (`NGC-095`).
        ///
        /// # Errors
        /// Returns [`NgcErrorInfo`] on transport, deadline, cancellation, or connector failure.
        pub async fn subscribe(
            &self,
            req: SubscribeRequest,
            scope: &CallScope,
        ) -> NgcResult<BoxStream<Event>> {
            self.rpc.subscribe(req, scope).await
        }

        /// Invokes `gap.ngc.StartTask` (`NGC-095`).
        ///
        /// # Errors
        /// Returns [`NgcErrorInfo`] on transport, deadline, cancellation, or connector failure.
        pub async fn start_task(
            &self,
            req: StartTaskRequest,
            scope: &CallScope,
        ) -> NgcResult<TaskStatus> {
            self.rpc.start_task(req, scope).await
        }

        /// Invokes `gap.ngc.GetTask` (`NGC-095`).
        ///
        /// # Errors
        /// Returns [`NgcErrorInfo`] on transport, deadline, cancellation, or connector failure.
        pub async fn get_task(
            &self,
            req: GetTaskRequest,
            scope: &CallScope,
        ) -> NgcResult<TaskStatus> {
            self.rpc.get_task(req, scope).await
        }

        /// Invokes `gap.ngc.CancelTask` (`NGC-095`).
        ///
        /// # Errors
        /// Returns [`NgcErrorInfo`] on transport, deadline, cancellation, or connector failure.
        pub async fn cancel_task(
            &self,
            req: CancelTaskRequest,
            scope: &CallScope,
        ) -> NgcResult<TaskStatus> {
            self.rpc.cancel_task(req, scope).await
        }

        /// Invokes `gap.ngc.WatchTask` streaming task updates (`NGC-095`).
        ///
        /// # Errors
        /// Returns [`NgcErrorInfo`] on transport, deadline, cancellation, or connector failure.
        pub async fn watch_task(
            &self,
            req: WatchTaskRequest,
            scope: &CallScope,
        ) -> NgcResult<BoxStream<TaskStatus>> {
            self.rpc.watch_task(req, scope).await
        }

        /// Invokes `gap.ngc.Sketch` (`NGC-095`).
        ///
        /// # Errors
        /// Returns [`NgcErrorInfo`] on transport, deadline, cancellation, or connector failure.
        pub async fn sketch(
            &self,
            req: SketchRequest,
            scope: &CallScope,
        ) -> NgcResult<SketchResponse> {
            self.rpc.sketch(req, scope).await
        }

        /// Invokes `gap.ngc.Explain` (`NGC-095`).
        ///
        /// # Errors
        /// Returns [`NgcErrorInfo`] on transport, deadline, cancellation, or connector failure.
        pub async fn explain(
            &self,
            req: QueryRequest,
            scope: &CallScope,
        ) -> NgcResult<ExplainResponse> {
            self.rpc.explain(req, scope).await
        }
    }
}

#[cfg(unix)]
pub use unix_impl::{
    UdsConnectorClient, authenticate_uds_peer, bind_secure_uds, ensure_secure_uds_parent_dir,
    serve_uds, serve_uds_with_listener, socket_owner_uid, validate_existing_uds_path,
};

#[cfg(not(unix))]
mod non_unix_stub {
    use super::*;

    /// Unavailable on non-Unix platforms (`unix://` requires a POSIX host; use `npipe://` on Windows).
    ///
    /// # Errors
    /// Always returns `Unsupported`.
    pub async fn serve_uds<C: Connector>(
        _socket_path: &Path,
        _core: Arc<ServerCore<C>>,
        _options: UdsServeOptions,
        _shutdown: CancellationToken,
    ) -> std::io::Result<()> {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "Unix domain sockets (unix://) are only supported on Unix hosts",
        ))
    }

    /// Stub client unavailable on non-Unix platforms.
    #[derive(Clone, Debug)]
    pub struct UdsConnectorClient {
        socket_path: PathBuf,
    }

    impl UdsConnectorClient {
        /// Returns `Unimplemented` on non-Unix hosts where Unix domain sockets do not exist.
        ///
        /// # Errors
        /// Always returns `NgcErrorCode::Unimplemented`.
        pub async fn connect(socket_path: &Path) -> NgcResult<Self> {
            let _ = socket_path;
            Err(NgcErrorInfo::new(
                NgcErrorCode::Unimplemented,
                "Unix domain sockets (unix://) are not supported on non-Unix hosts",
            ))
        }

        /// Returns `Unimplemented` on non-Unix hosts where Unix domain sockets do not exist.
        ///
        /// # Errors
        /// Always returns `NgcErrorCode::Unimplemented`.
        pub async fn connect_with_config(
            socket_path: &Path,
            _config: StdioClientConfig,
        ) -> NgcResult<Self> {
            Self::connect(socket_path).await
        }

        /// Returns the configured socket path.
        #[must_use]
        pub fn socket_path(&self) -> &Path {
            &self.socket_path
        }

        /// Always returns `true` on non-Unix hosts.
        #[must_use]
        pub const fn is_closed(&self) -> bool {
            true
        }

        /// No-op on non-Unix hosts.
        pub fn close(&self) {}
    }
}

#[cfg(not(unix))]
pub use non_unix_stub::{UdsConnectorClient, serve_uds};

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

    struct ShortTempDir {
        path: PathBuf,
    }

    impl ShortTempDir {
        fn new(prefix: &str) -> std::io::Result<Self> {
            let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
            // Keep path well under macOS 104-byte sun_path limit.
            let path = std::env::temp_dir().join(format!("{prefix}-{}-{seq}", std::process::id()));
            std::fs::create_dir_all(&path)?;
            Ok(Self { path })
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for ShortTempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    // spec: FED-020
    #[test]
    fn named_pipe_config_requires_owner_only_dacl_and_valid_path()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut cfg = NamedPipeConfig::owner_only(r"\\.\pipe\gap-test-pipe");
        cfg.validate()?;

        let err = ensure_named_pipe_ready(&cfg);
        assert!(err.is_err());

        cfg.owner_only_dacl = false;
        let denied = cfg.validate();
        assert!(matches!(denied, Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied));

        let bad_prefix = NamedPipeConfig::owner_only("/tmp/not-a-pipe");
        assert!(bad_prefix.validate().is_err());
        Ok(())
    }

    #[cfg(unix)]
    mod unix_tests {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        use std::os::unix::net::UnixListener as StdUnixListener;

        use futures_util::StreamExt as _;
        use gap_proto::ngc::v1::{
            DescribeRequest, ExplainResponse, HealthRequest, QueryRequest, QueryResponse,
        };

        use super::*;
        use crate::core::ServerConfig;
        use crate::mock::MockConnector;

        // spec: FED-020
        #[tokio::test]
        async fn bind_secure_uds_sets_0700_dir_0600_socket_and_rejects_symlinks()
        -> Result<(), Box<dyn std::error::Error>> {
            let tmp = ShortTempDir::new("gu0")?;
            let runtime_dir = tmp.path().join("r");
            let sock_path = runtime_dir.join("a.sock");

            let listener = bind_secure_uds(&sock_path)?;
            let dir_mode = std::fs::symlink_metadata(&runtime_dir)?.mode() & 0o777;
            let sock_mode = std::fs::symlink_metadata(&sock_path)?.mode() & 0o777;
            assert_eq!(dir_mode, 0o700);
            assert_eq!(sock_mode, 0o600);

            // Active socket fails closed with AddrInUse rather than unlinking live server.
            let second = bind_secure_uds(&sock_path);
            assert!(matches!(second, Err(e) if e.kind() == std::io::ErrorKind::AddrInUse));
            drop(listener);

            // Stale socket (closed listener) is probed (`ConnectionRefused`), cleaned, and rebound.
            let rebound = bind_secure_uds(&sock_path)?;
            drop(rebound);
            let _ = std::fs::remove_file(&sock_path);

            // Symlinked socket path is rejected.
            let target_file = runtime_dir.join("real");
            std::fs::write(&target_file, b"x")?;
            let symlink_sock = runtime_dir.join("sym.sock");
            std::os::unix::fs::symlink(&target_file, &symlink_sock)?;
            let sym_err = bind_secure_uds(&symlink_sock);
            assert!(matches!(sym_err, Err(e) if e.kind() == std::io::ErrorKind::InvalidInput));

            // Symlinked parent directory is rejected.
            let link_dir = tmp.path().join("ld");
            std::os::unix::fs::symlink(&runtime_dir, &link_dir)?;
            let dir_sym_err = bind_secure_uds(&link_dir.join("b.sock"));
            assert!(matches!(dir_sym_err, Err(e) if e.kind() == std::io::ErrorKind::InvalidInput));

            Ok(())
        }

        // spec: FED-020
        #[tokio::test]
        async fn serve_uds_authenticates_same_uid_and_serves_ngc_over_ndjson()
        -> Result<(), Box<dyn std::error::Error>> {
            let tmp = ShortTempDir::new("gu1")?;
            let sock_path = tmp.path().join("run").join("ngc.sock");

            let mock = MockConnector::new()
                .on_query(|_req, _ctx| {
                    Ok(Box::pin(futures_util::stream::iter([Ok(
                        QueryResponse::default(),
                    )])))
                })
                .on_explain(|_req, _ctx| Ok(ExplainResponse::default()));
            let core = Arc::new(ServerCore::new(mock, ServerConfig::default()));
            let shutdown = CancellationToken::new();

            let listener = bind_secure_uds(&sock_path)?;
            let owner_uid = socket_owner_uid(&sock_path)?;
            let srv_handle = tokio::spawn({
                let shutdown = shutdown.clone();
                let core = Arc::clone(&core);
                async move {
                    serve_uds_with_listener(
                        listener,
                        owner_uid,
                        core,
                        UdsServeOptions::default(),
                        shutdown,
                    )
                    .await
                }
            });

            let client = UdsConnectorClient::connect(&sock_path)
                .await
                .map_err(|e| format!("{e:?}"))?;
            let scope = CallScope::for_test(tokio::time::Instant::now() + Duration::from_secs(5));
            let _desc = client
                .describe(DescribeRequest::default(), &scope)
                .await
                .map_err(|e| format!("{e:?}"))?;
            let health = client
                .health(HealthRequest::default(), &scope)
                .await
                .map_err(|e| format!("{e:?}"))?;
            assert_ne!(health.status, 0);

            let mut stream = client
                .query(QueryRequest::default(), &scope)
                .await
                .map_err(|e| format!("{e:?}"))?;
            let first = stream.next().await;
            assert!(matches!(first, Some(Ok(_))));
            let _explain = client
                .explain(QueryRequest::default(), &scope)
                .await
                .map_err(|e| format!("{e:?}"))?;

            client.close();
            shutdown.cancel();
            srv_handle.await??;
            Ok(())
        }

        // spec: FED-020
        #[tokio::test]
        async fn serve_uds_rejects_mismatched_uid_with_gap_unauthenticated_and_allows_listed_uid()
        -> Result<(), Box<dyn std::error::Error>> {
            let tmp = ShortTempDir::new("gu2")?;
            let sock_path = tmp.path().join("run").join("auth.sock");
            let core = Arc::new(ServerCore::new(
                MockConnector::new(),
                ServerConfig::default(),
            ));

            // 1. Force owner mismatch (expected_owner_uid = caller_uid + 1, empty allowed_peer_uids).
            let listener = bind_secure_uds(&sock_path)?;
            let actual_uid = socket_owner_uid(&sock_path)?;
            let mismatched_uid = actual_uid.saturating_add(1);
            let shutdown = CancellationToken::new();
            let srv_handle = tokio::spawn({
                let shutdown = shutdown.clone();
                let core = Arc::clone(&core);
                async move {
                    serve_uds_with_listener(
                        listener,
                        actual_uid,
                        core,
                        UdsServeOptions {
                            auth: UdsAuthPolicy::owner_only()
                                .with_expected_owner_uid(mismatched_uid),
                            ..UdsServeOptions::default()
                        },
                        shutdown,
                    )
                    .await
                }
            });

            let client = UdsConnectorClient::connect(&sock_path)
                .await
                .map_err(|e| format!("{e:?}"))?;
            // Give server accept loop a brief beat to reject and send GAP_UNAUTHENTICATED,
            // or trigger it concurrently during describe() — both paths must fail with Unauthenticated.
            let scope = CallScope::for_test(tokio::time::Instant::now() + Duration::from_secs(5));
            let err = match client.describe(DescribeRequest::default(), &scope).await {
                Ok(_) => return Err("expected mismatched UID to fail closed".into()),
                Err(e) => e,
            };
            assert_eq!(err.code, NgcErrorCode::Unauthenticated);
            assert_eq!(
                err.details
                    .as_ref()
                    .and_then(|d| d.get("gap_code"))
                    .and_then(serde_json::Value::as_str),
                Some(GAP_UNAUTHENTICATED_CODE)
            );
            client.close();
            shutdown.cancel();
            srv_handle.await??;
            let _ = std::fs::remove_file(&sock_path);

            // 2. When caller's actual_uid is listed in allowed_peer_uids, connection succeeds.
            let listener2 = bind_secure_uds(&sock_path)?;
            let shutdown2 = CancellationToken::new();
            let srv_handle2 = tokio::spawn({
                let shutdown = shutdown2.clone();
                let core = Arc::clone(&core);
                async move {
                    serve_uds_with_listener(
                        listener2,
                        mismatched_uid,
                        core,
                        UdsServeOptions {
                            auth: UdsAuthPolicy::owner_only().with_allowed_peer_uids([actual_uid]),
                            ..UdsServeOptions::default()
                        },
                        shutdown,
                    )
                    .await
                }
            });

            let client2 = UdsConnectorClient::connect(&sock_path)
                .await
                .map_err(|e| format!("{e:?}"))?;
            let desc2 = client2.describe(DescribeRequest::default(), &scope).await;
            assert!(
                desc2.is_ok(),
                "allowed_peer_uids must allow peer: {desc2:?}"
            );
            client2.close();
            shutdown2.cancel();
            srv_handle2.await??;

            // Sanity check std UnixListener stale socket removal path is non-panicking.
            let stale_path = tmp.path().join("run").join("stale.sock");
            let std_l = StdUnixListener::bind(&stale_path)?;
            drop(std_l);
            let clean = bind_secure_uds(&stale_path)?;
            let perms = std::fs::symlink_metadata(&stale_path)?.permissions().mode() & 0o777;
            assert_eq!(perms, 0o600);
            drop(clean);
            Ok(())
        }
    }
}
