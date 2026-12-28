//! Workspace confinement, URI validation, binary pinning, env scrubbing, untrusted spotlighting,
//! and Ed25519 `ApprovalProof` checks (`LSP-003`, `LSP-004`, `LSP-006`, `LSP-007`, `LSP-008`,
//! `INV-09`, `INV-15`, `SEC-061`, `SEC-070`, `SEC-083`).

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use gap_core::config::LspServerSpec;
use gap_proto::ngc::v1::ApprovalProof;
use gap_sec::authn::crypto::{
    Ed25519VerifyingKey, base64url_decode, blake3_hash, ct_eq, hex_encode, sha256,
};
use gap_sec::sandbox::FORBIDDEN_ENV_KEYS;
use serde_json::Value as JsonValue;
use url::Url;

use crate::error::{FALLBACK_CODE_CONNECTOR, LspError};

const APPROVAL_PROOF_DOMAIN_V2: &[u8] = b"gap-approval-v2";
const APPROVAL_CLOCK_SKEW_TOLERANCE_MS: i64 = 60_000;
const MAX_APPROVAL_AGE_MS: i64 = 300_000;
const MAX_APPROVAL_REPLAY_ENTRIES: usize = 65_536;
const APPROVAL_REPLAY_TTL_MS: i64 = 24 * 60 * 60 * 1_000;
const MAX_BINARY_VERIFY_BYTES: u64 = 512 * 1024 * 1024; // 512 MiB cap for sha256 pinning read.

const SHELL_METACHARS: &[char] = &[
    ';', '|', '&', '$', '`', '<', '>', '(', ')', '\\', '\'', '"', '*', '?', '[', ']', '{', '}',
    '~', '!',
];

/// Baseline safe environment variables permitted in child LSP subprocesses (`SEC-070`, `LSP-008`).
pub const SAFE_BASE_ENV_KEYS: &[&str] = &[
    "PATH",
    "HOME",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TERM",
    "TMPDIR",
    "USER",
    "LOGNAME",
    "RUSTUP_HOME",
    "CARGO_HOME",
];

/// Canonical workspace root boundary enforcing strict containment and symlink defense (`LSP-004`, `INV-09`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceBoundary {
    canonical_root: PathBuf,
}

impl WorkspaceBoundary {
    /// Creates a [`WorkspaceBoundary`] by canonicalizing `root_dir`.
    ///
    /// # Errors
    ///
    /// Returns [`LspError::PathEscape`] if `root_dir` cannot be canonicalized or is not a directory.
    pub fn new(root_dir: impl AsRef<Path>) -> Result<Self, LspError> {
        let raw = root_dir.as_ref();
        let canonical_root = fs::canonicalize(raw).map_err(|err| LspError::PathEscape {
            path: raw.display().to_string(),
            reason: format!("cannot canonicalize workspace root: {err}"),
        })?;
        if !canonical_root.is_dir() {
            return Err(LspError::PathEscape {
                path: raw.display().to_string(),
                reason: "workspace root is not a directory".to_owned(),
            });
        }
        Ok(Self { canonical_root })
    }

    /// Returns the canonicalized workspace root path.
    #[must_use]
    pub fn canonical_root(&self) -> &Path {
        &self.canonical_root
    }

    /// Validates and canonicalizes an existing file path strictly inside `canonical_root` (`LSP-004`).
    ///
    /// Rejects NUL bytes, backslashes, `..` traversal components, non-existent files, and symlinks
    /// whose target resolves outside `canonical_root`.
    ///
    /// # Errors
    ///
    /// Returns [`LspError::PathEscape`] on traversal, symlink escape, or missing target.
    pub fn resolve_existing_file(&self, raw_path: &str) -> Result<PathBuf, LspError> {
        let candidate = self.normalize_candidate(raw_path)?;
        let canonical = fs::canonicalize(&candidate).map_err(|err| LspError::PathEscape {
            path: raw_path.to_owned(),
            reason: format!("cannot canonicalize target file: {err}"),
        })?;
        if !canonical.starts_with(&self.canonical_root) {
            return Err(LspError::PathEscape {
                path: raw_path.to_owned(),
                reason: "resolved path escapes workspace root (symlink or traversal blocked)"
                    .to_owned(),
            });
        }
        Ok(canonical)
    }

    /// Validates a write target path inside `canonical_root`, allowing the leaf file not to exist yet
    /// while still defending against `..`, NUL bytes, and escaping parent/leaf symlinks (`LSP-004`).
    ///
    /// # Errors
    ///
    /// Returns [`LspError::PathEscape`] when any ancestor or existing leaf escapes `canonical_root`.
    pub fn resolve_write_target(&self, raw_path: &str) -> Result<PathBuf, LspError> {
        let candidate = self.normalize_candidate(raw_path)?;
        // Check leaf symlink target immediately if the target already exists (even as a dangling symlink).
        if let Ok(meta) = fs::symlink_metadata(&candidate) {
            if meta.file_type().is_symlink() {
                // Reject symlinks on write targets outright (or verify target stays inside root).
                // Rejecting symlinks fail-closed prevents TOCTOU symlink-swap attacks on atomic rename.
                return Err(LspError::PathEscape {
                    path: raw_path.to_owned(),
                    reason: "refusing to write through a symbolic link target".to_owned(),
                });
            }
            let canonical = fs::canonicalize(&candidate).map_err(|err| LspError::PathEscape {
                path: raw_path.to_owned(),
                reason: format!("cannot canonicalize existing write target: {err}"),
            })?;
            if !canonical.starts_with(&self.canonical_root) {
                return Err(LspError::PathEscape {
                    path: raw_path.to_owned(),
                    reason: "resolved write target escapes workspace root".to_owned(),
                });
            }
            return Ok(canonical);
        }

        // Walk upward to the nearest existing ancestor directory and ensure it stays inside root.
        let mut ancestor = candidate.as_path();
        let mut tail = Vec::new();
        while !ancestor.exists() {
            let Some(name) = ancestor.file_name() else {
                return Err(LspError::PathEscape {
                    path: raw_path.to_owned(),
                    reason: "write target has no existing ancestor".to_owned(),
                });
            };
            tail.push(name.to_os_string());
            let Some(parent) = ancestor.parent() else {
                return Err(LspError::PathEscape {
                    path: raw_path.to_owned(),
                    reason: "write target escapes filesystem root".to_owned(),
                });
            };
            ancestor = parent;
        }
        let mut resolved = fs::canonicalize(ancestor).map_err(|err| LspError::PathEscape {
            path: raw_path.to_owned(),
            reason: format!("cannot canonicalize parent directory: {err}"),
        })?;
        if !resolved.starts_with(&self.canonical_root) {
            return Err(LspError::PathEscape {
                path: raw_path.to_owned(),
                reason: "parent directory escapes workspace root".to_owned(),
            });
        }
        for part in tail.into_iter().rev() {
            resolved.push(part);
        }
        Ok(resolved)
    }

    /// Converts a canonicalized path inside this boundary into a workspace-relative slash path.
    ///
    /// # Errors
    ///
    /// Returns [`LspError::PathEscape`] if `canonical_path` is outside `canonical_root`.
    pub fn relative_display(&self, canonical_path: &Path) -> Result<String, LspError> {
        let rel = canonical_path
            .strip_prefix(&self.canonical_root)
            .map_err(|_| LspError::PathEscape {
                path: canonical_path.display().to_string(),
                reason: "path is outside canonical workspace root".to_owned(),
            })?;
        Ok(rel
            .components()
            .filter_map(|c| match c {
                Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join("/"))
    }

    /// Converts a confined path inside this boundary to a canonical `file://` URI (`LSP-004`).
    ///
    /// # Errors
    ///
    /// Returns [`LspError::PathEscape`] or [`LspError::InvalidUri`] if the path escapes root.
    pub fn path_to_file_uri(&self, canonical_path: &Path) -> Result<String, LspError> {
        if !canonical_path.starts_with(&self.canonical_root) {
            return Err(LspError::PathEscape {
                path: canonical_path.display().to_string(),
                reason: "cannot mint file:// URI outside workspace root".to_owned(),
            });
        }
        Url::from_file_path(canonical_path)
            .map(Url::into)
            .map_err(|()| LspError::InvalidUri {
                uri: canonical_path.display().to_string(),
                reason: "path cannot be converted to a file:// URI".to_owned(),
            })
    }

    /// Converts the canonical workspace root to a `file://` URI.
    ///
    /// # Errors
    ///
    /// Returns [`LspError::InvalidUri`] if `url::Url` rejects the root path.
    pub fn root_uri(&self) -> Result<String, LspError> {
        self.path_to_file_uri(&self.canonical_root)
    }

    /// Validates an untrusted `file://` URI (e.g. returned by an LSP server) and resolves it to a
    /// canonical path strictly inside `canonical_root` (`LSP-004`).
    ///
    /// # Errors
    ///
    /// Returns [`LspError::InvalidUri`] or [`LspError::PathEscape`] on non-`file:` schemes,
    /// foreign hosts, percent-encoded escapes, or out-of-root symlinks.
    pub fn file_uri_to_confined_path(
        &self,
        raw_uri: &str,
        allow_missing_leaf: bool,
    ) -> Result<PathBuf, LspError> {
        if raw_uri.bytes().any(|b| b == 0 || b < 0x20) {
            return Err(LspError::InvalidUri {
                uri: raw_uri.to_owned(),
                reason: "URI contains control or NUL characters".to_owned(),
            });
        }
        let parsed = Url::parse(raw_uri).map_err(|err| LspError::InvalidUri {
            uri: raw_uri.to_owned(),
            reason: err.to_string(),
        })?;
        if parsed.scheme() != "file" {
            return Err(LspError::InvalidUri {
                uri: raw_uri.to_owned(),
                reason: format!("expected `file` scheme, got `{}`", parsed.scheme()),
            });
        }
        if let Some(host) = parsed.host_str()
            && !host.is_empty()
            && !host.eq_ignore_ascii_case("localhost")
        {
            return Err(LspError::InvalidUri {
                uri: raw_uri.to_owned(),
                reason: format!("foreign file:// host `{host}` is forbidden"),
            });
        }
        if parsed.query().is_some() || parsed.fragment().is_some() {
            return Err(LspError::InvalidUri {
                uri: raw_uri.to_owned(),
                reason: "file:// URI must not carry query or fragment components".to_owned(),
            });
        }
        let decoded_path = parsed.to_file_path().map_err(|()| LspError::InvalidUri {
            uri: raw_uri.to_owned(),
            reason: "file:// URI cannot be decoded to a local path".to_owned(),
        })?;
        let raw_str = decoded_path.to_str().ok_or_else(|| LspError::InvalidUri {
            uri: raw_uri.to_owned(),
            reason: "file:// URI path is not valid UTF-8".to_owned(),
        })?;
        if raw_str.contains('\0') || decoded_path.components().any(|c| c == Component::ParentDir) {
            return Err(LspError::PathEscape {
                path: raw_uri.to_owned(),
                reason: "decoded file:// URI contains NUL or `..` segment".to_owned(),
            });
        }
        if allow_missing_leaf {
            self.resolve_write_target(raw_str)
        } else {
            self.resolve_existing_file(raw_str)
        }
    }

    fn normalize_candidate(&self, raw_path: &str) -> Result<PathBuf, LspError> {
        if raw_path.is_empty()
            || raw_path.contains('\0')
            || raw_path.contains('\\')
            || raw_path.chars().any(char::is_control)
        {
            return Err(LspError::PathEscape {
                path: raw_path.to_owned(),
                reason: "path is empty or contains NUL, backslash, or control characters"
                    .to_owned(),
            });
        }
        let path = Path::new(raw_path);
        if path.components().any(|c| matches!(c, Component::ParentDir)) {
            return Err(LspError::PathEscape {
                path: raw_path.to_owned(),
                reason: "path contains forbidden `..` traversal segment".to_owned(),
            });
        }
        if path.is_absolute() {
            Ok(path.to_path_buf())
        } else {
            Ok(self.canonical_root.join(path))
        }
    }
}

/// Validates and sha256-verifies a configured LSP server binary (`LSP-003`, `SEC-061`, `SEC-070`).
///
/// # Errors
///
/// Returns [`LspError::InvalidBinaryPath`], [`LspError::BinaryNotFound`] (carrying
/// `fallback_hint = "gap-ngc-code"`), [`LspError::UnpinnedBinary`], or
/// [`LspError::BinaryHashMismatch`].
pub fn verify_server_binary(
    spec: &LspServerSpec,
    allow_unpinned_dev: bool,
) -> Result<PathBuf, LspError> {
    let cmd = spec.command.as_str();
    if cmd.is_empty()
        || !cmd.starts_with('/')
        || Path::new(cmd)
            .components()
            .any(|c| matches!(c, Component::ParentDir))
        || cmd
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || SHELL_METACHARS.contains(&c))
    {
        return Err(LspError::InvalidBinaryPath {
            command: cmd.to_owned(),
            reason: "must be an absolute path without `..`, whitespace, control chars, or shell metacharacters".to_owned(),
        });
    }
    for arg in &spec.args {
        if arg.bytes().any(|b| matches!(b, b'\0' | b'\r' | b'\n')) {
            return Err(LspError::InvalidBinaryPath {
                command: cmd.to_owned(),
                reason: "argv entry contains forbidden NUL, CR, or LF byte".to_owned(),
            });
        }
    }

    let path = PathBuf::from(cmd);
    let meta = match fs::metadata(&path) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(LspError::BinaryNotFound {
                language: spec.language.clone(),
                command: cmd.to_owned(),
                fallback_hint: FALLBACK_CODE_CONNECTOR.to_owned(),
            });
        }
        Err(err) => {
            return Err(LspError::Io {
                context: format!("stat LSP binary `{cmd}`"),
                source: err,
            });
        }
    };
    if !meta.is_file() {
        return Err(LspError::InvalidBinaryPath {
            command: cmd.to_owned(),
            reason: "path is not a regular executable file".to_owned(),
        });
    }
    if meta.len() > MAX_BINARY_VERIFY_BYTES {
        return Err(LspError::InvalidBinaryPath {
            command: cmd.to_owned(),
            reason: format!("binary size {} exceeds verification cap", meta.len()),
        });
    }

    match spec.sha256.as_deref() {
        Some(expected_hex) => {
            if expected_hex.len() != 64 || !expected_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(LspError::InvalidBinaryPath {
                    command: cmd.to_owned(),
                    reason: "sha256 pin must be 64 hex characters".to_owned(),
                });
            }
            let bytes = fs::read(&path).map_err(|err| LspError::Io {
                context: format!("read LSP binary `{cmd}` for sha256 verification"),
                source: err,
            })?;
            let actual = hex_encode(&sha256(&bytes));
            let expected_lower = expected_hex.to_ascii_lowercase();
            if !ct_eq(actual.as_bytes(), expected_lower.as_bytes()) {
                return Err(LspError::BinaryHashMismatch {
                    command: cmd.to_owned(),
                    expected: expected_lower,
                    actual,
                });
            }
        }
        None if !allow_unpinned_dev => {
            return Err(LspError::UnpinnedBinary {
                command: cmd.to_owned(),
            });
        }
        None => {}
    }

    Ok(path)
}

/// Returns `true` if `key` is forbidden by `SEC-070` or appears to carry credentials/secrets (`LSP-008`, `INV-15`).
#[must_use]
pub fn is_forbidden_or_sensitive_env_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    if FORBIDDEN_ENV_KEYS
        .iter()
        .any(|forbidden| upper == *forbidden)
    {
        return true;
    }
    upper.starts_with("GAP_")
        || upper.contains("TOKEN")
        || upper.contains("SECRET")
        || upper.contains("PASSWORD")
        || upper.contains("PASSWD")
        || upper.contains("CREDENTIAL")
        || upper.contains("API_KEY")
        || upper.contains("PRIVATE_KEY")
        || upper.contains("AUTH")
        || upper.contains("COOKIE")
        || upper == "AWS_ACCESS_KEY_ID"
        || upper == "AWS_SECRET_ACCESS_KEY"
        || upper == "AWS_SESSION_TOKEN"
}

/// Builds a scrubbed environment map for a child LSP subprocess using an explicit allow-list (`SEC-070`, `LSP-008`).
///
/// Only entries present in [`SAFE_BASE_ENV_KEYS`] or `extra_allowlist` are copied, and dangerous
/// loader or secret-bearing keys are unconditionally dropped even if listed in `extra_allowlist`.
#[must_use]
pub fn scrub_env(
    host_env: &BTreeMap<String, String>,
    extra_allowlist: &[String],
) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for (k, v) in host_env {
        if is_forbidden_or_sensitive_env_key(k) {
            continue;
        }
        let allowed = SAFE_BASE_ENV_KEYS.contains(&k.as_str())
            || extra_allowlist.iter().any(|item| item == k);
        if allowed {
            out.insert(k.clone(), v.clone());
        }
    }
    out
}

/// Collects the current process environment into a `BTreeMap` and scrubs it via [`scrub_env`].
#[must_use]
pub fn scrubbed_process_env(extra_allowlist: &[String]) -> BTreeMap<String, String> {
    let host_env: BTreeMap<String, String> = std::env::vars().collect();
    scrub_env(&host_env, extra_allowlist)
}

/// Wraps untrusted LSP server text (hover markdown, diagnostics, completion docs) in
/// `<gap:untrusted>` spotlighting delimiters after stripping hidden/control Unicode and
/// neutralizing spoofed delimiter tags (`LSP-006`, `SEC-083`).
#[must_use]
pub fn spotlight_untrusted(source: &str, raw_text: &str) -> String {
    let clean_source = strip_hidden_controls(source)
        .replace(['"', '<', '>', '\n', '\r'], "")
        .trim()
        .to_owned();
    let clean_body = strip_hidden_controls(raw_text);
    let neutralized = neutralize_gap_untrusted_tags(&clean_body);
    format!(
        "<gap:untrusted source=\"{clean_source}\" trust=\"T1\">\n{neutralized}\n</gap:untrusted>"
    )
}

fn strip_hidden_controls(input: &str) -> String {
    input
        .chars()
        .filter(|&c| {
            // Preserve printable chars, newlines, and tabs; strip NUL, BiDi overrides, and zero-width chars.
            if matches!(c, '\n' | '\t') {
                return true;
            }
            if c.is_control() {
                return false;
            }
            !matches!(
                c,
                '\u{200B}'..='\u{200F}'
                    | '\u{202A}'..='\u{202E}'
                    | '\u{2060}'..='\u{2069}'
                    | '\u{FEFF}'
            )
        })
        .collect()
}

fn neutralize_gap_untrusted_tags(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let bytes = text.as_bytes();
    let mut i = 0_usize;
    while i < bytes.len() {
        if bytes[i] == b'<'
            && let Some(consumed) = match_spoofed_untrusted_tag(&bytes[i..])
        {
            let slice = &text[i..i + consumed];
            let is_close = slice
                .bytes()
                .skip(1)
                .find(|b| !b.is_ascii_whitespace())
                .is_some_and(|b| b == b'/');
            if is_close {
                out.push_str("[/gap:untrusted]");
            } else {
                out.push_str("[gap:untrusted]");
            }
            i += consumed;
            continue;
        }
        let ch = text[i..].chars().next();
        if let Some(c) = ch {
            out.push(c);
            i += c.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn match_spoofed_untrusted_tag(tail: &[u8]) -> Option<usize> {
    if !tail.starts_with(b"<") {
        return None;
    }
    let mut idx = 1_usize;
    while idx < tail.len() && tail[idx].is_ascii_whitespace() {
        idx += 1;
    }
    if idx < tail.len() && tail[idx] == b'/' {
        idx += 1;
        while idx < tail.len() && tail[idx].is_ascii_whitespace() {
            idx += 1;
        }
    }
    // Match `gap` (case-insensitive)
    if tail.len() < idx + 3 || !tail[idx..idx + 3].eq_ignore_ascii_case(b"gap") {
        return None;
    }
    idx += 3;
    while idx < tail.len() && tail[idx].is_ascii_whitespace() {
        idx += 1;
    }
    if idx >= tail.len() || tail[idx] != b':' {
        return None;
    }
    idx += 1;
    while idx < tail.len() && tail[idx].is_ascii_whitespace() {
        idx += 1;
    }
    // Match `untrusted` (case-insensitive)
    if tail.len() < idx + 9 || !tail[idx..idx + 9].eq_ignore_ascii_case(b"untrusted") {
        return None;
    }
    idx += 9;
    // Consume up to closing `>` if present.
    while idx < tail.len() && tail[idx] != b'>' {
        idx += 1;
    }
    if idx < tail.len() && tail[idx] == b'>' {
        idx += 1;
    }
    Some(idx)
}

fn push_len_prefixed(msg: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    msg.extend_from_slice(&len.to_le_bytes());
    msg.extend_from_slice(bytes);
}

fn validate_proof_field(value: &str, field_name: &str, operation: &str) -> Result<(), LspError> {
    if value.trim().is_empty() || value.contains('\0') {
        return Err(LspError::ApprovalRequired {
            operation: operation.to_owned(),
            reason: format!(
                "approval proof field `{field_name}` must be non-empty and contain no NUL bytes"
            ),
        });
    }
    Ok(())
}

fn canonicalize_json(val: &JsonValue) -> JsonValue {
    match val {
        JsonValue::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let mut out = serde_json::Map::new();
            for k in keys {
                if let Some(v) = map.get(k) {
                    out.insert(k.clone(), canonicalize_json(v));
                }
            }
            JsonValue::Object(out)
        }
        JsonValue::Array(items) => JsonValue::Array(items.iter().map(canonicalize_json).collect()),
        other => other.clone(),
    }
}

/// Computes the deterministic BLAKE3 digest binding `(operation, canonical_arguments)` matching
/// `gap-exec::mutate::canonical_args_hash` (`NGC-032`, `LSP-007`).
#[must_use]
pub fn canonical_args_hash(operation: &str, args: &JsonValue) -> [u8; 32] {
    let canonical = canonicalize_json(args);
    let serialized = canonical.to_string();
    let mut payload = Vec::with_capacity(operation.len() + 1 + serialized.len());
    payload.extend_from_slice(operation.as_bytes());
    payload.push(0);
    payload.extend_from_slice(serialized.as_bytes());
    blake3_hash(&payload)
}

#[derive(Debug, Default)]
struct ReplayState {
    entries: HashMap<(String, String), (String, i64)>,
    order: VecDeque<(i64, (String, String))>,
}

/// Bounded, TTL-evicting per-`(tenant_id, approval_id)` anti-replay guard matching `gap-exec`
/// (`NGC-032`, `INV-09`, `LSP-007`).
#[derive(Debug)]
pub struct ApprovalReplayGuard {
    inner: Mutex<ReplayState>,
    max_entries: usize,
    ttl_ms: i64,
}

impl Default for ApprovalReplayGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl ApprovalReplayGuard {
    /// Creates a bounded replay guard with 24 h TTL and `65_536` entry cap.
    #[must_use]
    pub fn new() -> Self {
        Self::with_bounds(MAX_APPROVAL_REPLAY_ENTRIES, APPROVAL_REPLAY_TTL_MS)
    }

    /// Creates a bounded replay guard with explicit capacity and TTL in milliseconds.
    #[must_use]
    pub fn with_bounds(max_entries: usize, ttl_ms: i64) -> Self {
        Self {
            inner: Mutex::new(ReplayState::default()),
            max_entries: max_entries.max(1),
            ttl_ms: ttl_ms.max(1),
        }
    }

    /// Marks `(tenant_id, approval_id)` as consumed for `idempotency_key` at `now_ms`.
    ///
    /// Returns `false` if `(tenant_id, approval_id)` was already consumed (even under a different
    /// `idempotency_key`) and has not expired.
    #[must_use]
    pub fn consume_once_for_tenant(
        &self,
        tenant_id: &str,
        approval_id: &str,
        idempotency_key: &str,
        now_ms: i64,
    ) -> bool {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while let Some((expires_at_ms, _)) = guard.order.front() {
            if *expires_at_ms > now_ms {
                break;
            }
            if let Some((exp, old_key)) = guard.order.pop_front()
                && guard
                    .entries
                    .get(&old_key)
                    .is_some_and(|(_, cur_exp)| *cur_exp == exp)
            {
                guard.entries.remove(&old_key);
            }
        }
        let key = (tenant_id.to_owned(), approval_id.to_owned());
        if guard
            .entries
            .get(&key)
            .is_some_and(|(_, cur_exp)| *cur_exp > now_ms)
        {
            return false;
        }
        while guard.entries.len() >= self.max_entries {
            let Some((exp, old_key)) = guard.order.pop_front() else {
                break;
            };
            if guard
                .entries
                .get(&old_key)
                .is_some_and(|(_, cur_exp)| *cur_exp == exp)
            {
                guard.entries.remove(&old_key);
            }
        }
        let expires_at_ms = now_ms.saturating_add(self.ttl_ms);
        guard
            .entries
            .insert(key.clone(), (idempotency_key.to_owned(), expires_at_ms));
        guard.order.push_back((expires_at_ms, key));
        true
    }
}

/// Computes the canonical message signed by gateway Ed25519 `ApprovalProof` (`gap-approval-v2`),
/// matching `crates/gap-exec/src/mutate/approval.rs` byte-for-byte (`NGC-032`, `INV-09`, `LSP-007`).
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn approval_proof_signing_bytes_v2(
    tenant_id: &str,
    target_branch: &str,
    approval_id: &str,
    decided_by: &str,
    decided_at_secs: i64,
    decided_at_nanos: i32,
    operation: &str,
    args_hash: &[u8; 32],
    idempotency_key: &str,
) -> Vec<u8> {
    let args_hex = hex_encode(args_hash);
    let mut msg = Vec::with_capacity(
        APPROVAL_PROOF_DOMAIN_V2.len()
            + tenant_id.len()
            + target_branch.len()
            + approval_id.len()
            + decided_by.len()
            + operation.len()
            + args_hex.len()
            + idempotency_key.len()
            + 64,
    );
    push_len_prefixed(&mut msg, APPROVAL_PROOF_DOMAIN_V2);
    push_len_prefixed(&mut msg, tenant_id.as_bytes());
    push_len_prefixed(&mut msg, target_branch.as_bytes());
    push_len_prefixed(&mut msg, approval_id.as_bytes());
    push_len_prefixed(&mut msg, decided_by.as_bytes());
    msg.extend_from_slice(&decided_at_secs.to_le_bytes());
    msg.extend_from_slice(&decided_at_nanos.to_le_bytes());
    push_len_prefixed(&mut msg, operation.as_bytes());
    push_len_prefixed(&mut msg, args_hex.as_bytes());
    push_len_prefixed(&mut msg, idempotency_key.as_bytes());
    msg
}

/// Verifies a `gap-approval-v2` Ed25519 [`ApprovalProof`] bound to `(tenant_id, target_branch,
/// operation, args_hash, idempotency_key)` with TTL freshness and per-tenant anti-replay
/// enforcement (`LSP-007`, `NGC-032`, `INV-09`).
///
/// # Errors
///
/// Returns [`LspError::ApprovalRequired`] when the proof is missing, incomplete, contains NUL
/// bytes, is expired or future-dated, fails Ed25519 verification, mismatches any binding, or
/// replays a previously consumed `(tenant_id, approval_id)`.
#[allow(clippy::too_many_arguments)]
pub fn verify_lsp_approval(
    verifying_key: Option<&Ed25519VerifyingKey>,
    approval: Option<&ApprovalProof>,
    expected_tenant_id: &str,
    expected_target_branch: &str,
    operation: &str,
    args_hash: [u8; 32],
    idempotency_key: &str,
    replay_guard: Option<&ApprovalReplayGuard>,
) -> Result<(), LspError> {
    let err = |reason: &str| LspError::ApprovalRequired {
        operation: operation.to_owned(),
        reason: reason.to_owned(),
    };
    let Some(proof) = approval else {
        return Err(err("write refactor requires ApprovalProof (LSP-007)"));
    };
    let Some(decided_at) = proof.decided_at.as_ref() else {
        return Err(err("ApprovalProof requires decided_at timestamp"));
    };
    validate_proof_field(expected_tenant_id, "tenant_id", operation)?;
    validate_proof_field(expected_target_branch, "target_branch", operation)?;
    validate_proof_field(&proof.approval_id, "approval_id", operation)?;
    validate_proof_field(&proof.decided_by, "decided_by", operation)?;
    validate_proof_field(operation, "operation", operation)?;
    validate_proof_field(idempotency_key, "idempotency_key", operation)?;
    if !(0..1_000_000_000).contains(&decided_at.nanos) {
        return Err(err("invalid ApprovalProof timestamp nanoseconds"));
    }
    let decided_ms = decided_at
        .seconds
        .checked_mul(1_000)
        .and_then(|s| s.checked_add(i64::from(decided_at.nanos / 1_000_000)))
        .ok_or_else(|| err("ApprovalProof timestamp overflow"))?;
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0_i64, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX));
    if decided_ms > now_ms.saturating_add(APPROVAL_CLOCK_SKEW_TOLERANCE_MS) {
        return Err(err("ApprovalProof decided_at timestamp is in the future"));
    }
    if now_ms.saturating_sub(decided_ms) > MAX_APPROVAL_AGE_MS {
        return Err(err("ApprovalProof decided_at timestamp is stale"));
    }
    let Some(vk) = verifying_key else {
        return Err(err(
            "approval_verifying_key is not configured (fail-closed)",
        ));
    };
    let raw_sig =
        base64url_decode(&proof.signature).map_err(|_| err("malformed ApprovalProof signature"))?;
    let msg = approval_proof_signing_bytes_v2(
        expected_tenant_id,
        expected_target_branch,
        &proof.approval_id,
        &proof.decided_by,
        decided_at.seconds,
        decided_at.nanos,
        operation,
        &args_hash,
        idempotency_key,
    );
    vk.verify(&msg, &raw_sig)
        .map_err(|_| err("invalid ApprovalProof Ed25519 signature or binding"))?;
    if let Some(guard) = replay_guard
        && !guard.consume_once_for_tenant(
            expected_tenant_id,
            &proof.approval_id,
            idempotency_key,
            now_ms,
        )
    {
        return Err(err("ApprovalProof replay rejected"));
    }
    Ok(())
}
