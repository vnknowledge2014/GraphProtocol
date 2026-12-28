//! Typed errors and GAP/NGC wire error conversions for `gap-ngc-lsp` (`LSP-001`..`LSP-008`).

use gap_core::error::{NgcErrorCode, NgcErrorInfo};
use serde_json::{Map as JsonMap, Value as JsonValue};
use thiserror::Error;

/// Canonical fallback connector hint when an LSP binary is absent or unconfigured.
pub const FALLBACK_CODE_CONNECTOR: &str = "gap-ngc-code";

/// Error type returned by `gap-ngc-lsp` framing, lifecycle, security, and refactor routines.
#[derive(Debug, Error)]
pub enum LspError {
    /// Configured language or executable is absent; callers may fall back to `gap-ngc-code`.
    #[error(
        "LSP server for language `{language}` (`{command}`) is unavailable; fallback to `{fallback_hint}`"
    )]
    BinaryNotFound {
        /// Language slug requested.
        language: String,
        /// Configured command path (empty when no server entry exists for `language`).
        command: String,
        /// Structured fallback connector hint.
        fallback_hint: String,
    },
    /// Executable path violated absolute/non-shell rules (`LSP-003`, `SEC-061`, `SEC-070`).
    #[error("invalid LSP binary path `{command}`: {reason}")]
    InvalidBinaryPath {
        /// Rejected path string.
        command: String,
        /// Reason for rejection.
        reason: String,
    },
    /// Binary lacks a pinned `sha256` digest while `allow_unpinned_dev` is `false` (`LSP-003`).
    #[error("LSP binary `{command}` requires a pinned 64-hex sha256 digest (LSP-003)")]
    UnpinnedBinary {
        /// Unpinned command path.
        command: String,
    },
    /// Binary contents did not match the pinned `sha256` digest (`LSP-003`).
    #[error("LSP binary `{command}` sha256 digest mismatch (expected {expected}, got {actual})")]
    BinaryHashMismatch {
        /// Executable path.
        command: String,
        /// Expected 64-hex lowercase digest.
        expected: String,
        /// Observed 64-hex lowercase digest.
        actual: String,
    },
    /// File path or symlink escaped the canonical workspace root (`LSP-004`, `INV-09`).
    #[error("workspace path `{path}` escapes root boundary: {reason}")]
    PathEscape {
        /// Offending raw path or URI.
        path: String,
        /// Confinement violation detail.
        reason: String,
    },
    /// Malformed or non-`file://` URI encountered (`LSP-004`).
    #[error("invalid LSP URI `{uri}`: {reason}")]
    InvalidUri {
        /// Rejected URI string.
        uri: String,
        /// Failure detail.
        reason: String,
    },
    /// Malicious or unexpected LSP `WorkspaceEdit` targeted outside `root_dir` (`LSP-004`, `LSP-007`).
    #[error("rejected out-of-root LSP workspace edit targeting `{target}`: {reason}")]
    CrossRootEdit {
        /// Offending edit target URI or path.
        target: String,
        /// Rejection reason.
        reason: String,
    },
    /// Stdio `Content-Length` frame exceeded configured byte cap (`LSP-005`).
    #[error("LSP frame size {size} exceeds limit {limit} bytes (LSP-005)")]
    FrameTooLarge {
        /// Declared or serialized byte length.
        size: usize,
        /// Configured ceiling.
        limit: usize,
    },
    /// Stdio header or payload was malformed (`LSP-005`).
    #[error("malformed LSP stdio frame: {0}")]
    MalformedFrame(String),
    /// JSON-RPC 2.0 error returned by the language server.
    #[error("LSP JSON-RPC error {code}: {message}")]
    RpcError {
        /// JSON-RPC error code.
        code: i64,
        /// Sanitized error message.
        message: String,
    },
    /// Subprocess exited unexpectedly or closed stdout before completing a request.
    #[error("LSP server exited: {0}")]
    ServerExited(String),
    /// Request exceeded its configured deadline (`LSP-005`).
    #[error("LSP request `{method}` timed out after {timeout_ms} ms")]
    Timeout {
        /// LSP method name.
        method: String,
        /// Deadline in milliseconds.
        timeout_ms: u64,
    },
    /// Request was cancelled by caller or shutdown (`INV-12`).
    #[error("LSP request `{method}` cancelled")]
    Cancelled {
        /// LSP method name.
        method: String,
    },
    /// `max_concurrent_servers` cap reached and no idle server could be reaped (`LSP-002`).
    #[error("LSP server pool limit reached ({active}/{max})")]
    ServerCapReached {
        /// Currently active subprocesses.
        active: usize,
        /// Configured cap.
        max: usize,
    },
    /// Per-server `max_in_flight` request cap exhausted (`LSP-005`).
    #[error("LSP server in-flight request limit reached ({limit})")]
    InFlightCapReached {
        /// Configured concurrency ceiling.
        limit: usize,
    },
    /// Write operation refused because `allow_writes = false` (`LSP-007`).
    #[error("LSP write operation `{operation}` disabled (`allow_writes = false`, LSP-007)")]
    WritesDisabled {
        /// Operation attempted.
        operation: String,
    },
    /// Write operation refused because Ed25519 `ApprovalProof` was missing or invalid (`LSP-007`).
    #[error("approval required for `{operation}`: {reason}")]
    ApprovalRequired {
        /// Operation attempted.
        operation: String,
        /// Rejection detail.
        reason: String,
    },
    /// Optimistic concurrency check failed (`expected_blake3` mismatch).
    #[error("blake3 hash conflict on `{path}`: expected {expected}, found {actual}")]
    HashConflict {
        /// Workspace-relative path.
        path: String,
        /// Caller-supplied digest.
        expected: String,
        /// Current file digest on disk.
        actual: String,
    },
    /// Idempotency key was reused with a different request fingerprint.
    #[error("idempotency key `{key}` reused with conflicting arguments")]
    IdempotencyConflict {
        /// Reused idempotency key.
        key: String,
    },
    /// Caller supplied invalid operation parameters.
    #[error("invalid argument `{field}`: {reason}")]
    InvalidArgument {
        /// Parameter name.
        field: String,
        /// Explanation.
        reason: String,
    },
    /// Underlying filesystem or pipe I/O failure.
    #[error("I/O error during `{context}`: {source}")]
    Io {
        /// High-level operation context.
        context: String,
        /// OS error.
        #[source]
        source: std::io::Error,
    },
    /// JSON serialization/deserialization error.
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    /// Store edge conversion failure.
    #[error("store type error: {0}")]
    Store(String),
}

impl LspError {
    /// Converts this [`LspError`] into a wire-safe [`NgcErrorInfo`] carrying structured `gap_code`
    /// and `fallback_hint` details where applicable.
    #[must_use]
    pub fn to_ngc_error(&self) -> NgcErrorInfo {
        match self {
            Self::BinaryNotFound {
                language,
                command,
                fallback_hint,
            } => {
                let mut details = JsonMap::new();
                details.insert(
                    "gap_code".to_owned(),
                    JsonValue::String("GAP_UNSUPPORTED_FEATURE".to_owned()),
                );
                details.insert(
                    "fallback_hint".to_owned(),
                    JsonValue::String(fallback_hint.clone()),
                );
                details.insert("language".to_owned(), JsonValue::String(language.clone()));
                if !command.is_empty() {
                    details.insert("command".to_owned(), JsonValue::String(command.clone()));
                }
                NgcErrorInfo::new(NgcErrorCode::Unimplemented, self.to_string())
                    .with_details(details)
            }
            Self::InvalidBinaryPath { .. }
            | Self::UnpinnedBinary { .. }
            | Self::BinaryHashMismatch { .. }
            | Self::PathEscape { .. }
            | Self::InvalidUri { .. }
            | Self::CrossRootEdit { .. }
            | Self::WritesDisabled { .. }
            | Self::ApprovalRequired { .. } => {
                NgcErrorInfo::new(NgcErrorCode::PermissionDenied, self.to_string())
            }
            Self::FrameTooLarge { .. }
            | Self::ServerCapReached { .. }
            | Self::InFlightCapReached { .. } => {
                NgcErrorInfo::new(NgcErrorCode::ResourceExhausted, self.to_string())
            }
            Self::Timeout { .. } => {
                NgcErrorInfo::new(NgcErrorCode::DeadlineExceeded, self.to_string())
            }
            Self::Cancelled { .. } => NgcErrorInfo::new(NgcErrorCode::Cancelled, self.to_string()),
            Self::HashConflict {
                path,
                expected,
                actual,
            } => {
                let mut details = JsonMap::new();
                details.insert("path".to_owned(), JsonValue::String(path.clone()));
                details.insert("expected".to_owned(), JsonValue::String(expected.clone()));
                details.insert("actual".to_owned(), JsonValue::String(actual.clone()));
                NgcErrorInfo::new(NgcErrorCode::Conflict, self.to_string()).with_details(details)
            }
            Self::IdempotencyConflict { .. } => {
                let mut details = JsonMap::new();
                details.insert(
                    "gap_code".to_owned(),
                    JsonValue::String("GAP_IDEMPOTENCY_CONFLICT".to_owned()),
                );
                NgcErrorInfo::new(NgcErrorCode::FailedPrecondition, self.to_string())
                    .with_details(details)
            }
            Self::InvalidArgument { .. } | Self::Store(_) => {
                NgcErrorInfo::new(NgcErrorCode::InvalidArgument, self.to_string())
            }
            Self::ServerExited(_) => NgcErrorInfo::new(NgcErrorCode::Unavailable, self.to_string()),
            Self::MalformedFrame(_) | Self::RpcError { .. } => {
                NgcErrorInfo::new(NgcErrorCode::UpstreamError, self.to_string())
            }
            Self::Io { .. } | Self::Json(_) => {
                NgcErrorInfo::new(NgcErrorCode::Internal, self.to_string())
            }
        }
    }
}

impl From<LspError> for NgcErrorInfo {
    fn from(err: LspError) -> Self {
        err.to_ngc_error()
    }
}
