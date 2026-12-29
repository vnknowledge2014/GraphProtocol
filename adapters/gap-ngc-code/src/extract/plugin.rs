//! Tier-3 opt-in external grammar plugin runner over bounded stdin/stdout JSON
//! (`KGR-001`, `KGR-010`, `SEC-061`, `SEC-070`, `INV-15`).

use std::fs;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use gap_core::config::ExternalGrammarPluginSpec;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;

use crate::model::{
    CodeNgcError, DEFAULT_PLUGIN_TIMEOUT_MS, DocKind, EDGE_CALLS, EDGE_DEPENDS_ON, EDGE_DOCUMENTS,
    EDGE_EXTENDS, EDGE_IMPLEMENTS, EDGE_IMPORTS, EDGE_REFERENCES, EDGE_SUPERSEDES, EDGE_TESTS,
    MAX_PLUGIN_STDERR_BYTES, MAX_PLUGIN_STDIN_BYTES, MAX_PLUGIN_STDOUT_BYTES, NODE_CONCEPT,
    NODE_DOC, NODE_MODULE, NODE_SYMBOL, NODE_TEST, SymbolKind,
};

const MAX_PLUGIN_BINARY_BYTES: u64 = 128 * 1024 * 1024;
const MAX_PLUGIN_NODES: usize = 50_000;
const MAX_PLUGIN_REFS: usize = 100_000;

const SHELL_METACHARS: &[char] = &[
    ';', '|', '&', '$', '`', '<', '>', '(', ')', '\\', '\'', '"', '*', '?', '[', ']', '{', '}',
    '~', '!',
];

/// JSON payload written to a Tier-3 external grammar plugin's `stdin` (`KGR-010`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginExtractRequest {
    /// Repository-relative POSIX file path.
    pub rel_path: String,
    /// Configured external language slug.
    pub language: String,
    /// Raw UTF-8 source text.
    pub source: String,
}

/// JSON node record returned by a Tier-3 external grammar plugin (`KGR-010`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginExtractedNode {
    /// File-local unique identifier.
    pub local_key: String,
    /// Node category (`Module`, `Symbol`, `Doc`, `Test`, `Concept`).
    pub node_type: String,
    /// Display label.
    pub label: String,
    /// Optional symbol sub-kind.
    #[serde(default)]
    pub symbol_kind: Option<SymbolKind>,
    /// Optional doc sub-kind.
    #[serde(default)]
    pub doc_kind: Option<DocKind>,
    /// Optional parent `local_key` within the same file.
    #[serde(default)]
    pub parent_local_key: Option<String>,
    /// Normalized signature or heading.
    #[serde(default)]
    pub signature: String,
    /// Optional first doc comment.
    #[serde(default)]
    pub doc_comment: Option<String>,
    /// 1-based start line.
    #[serde(default = "default_line_one")]
    pub start_line: usize,
    /// 1-based inclusive end line.
    #[serde(default = "default_line_one")]
    pub end_line: usize,
    /// 0-based start byte offset.
    #[serde(default)]
    pub start_byte: usize,
    /// 0-based exclusive end byte offset.
    #[serde(default)]
    pub end_byte: usize,
    /// Outgoing call identifiers (always treated as `HEURISTIC` unless SCIP-confirmed, `KGR-005`).
    #[serde(default)]
    pub calls: Vec<String>,
    /// Implemented interfaces/traits.
    #[serde(default)]
    pub implements: Vec<String>,
    /// Extended base classes/interfaces.
    #[serde(default)]
    pub extends: Vec<String>,
}

/// JSON edge reference emitted by a Tier-3 external grammar plugin (`KGR-010`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginExtractedRef {
    /// Source node `local_key` (`None` = file node).
    #[serde(default)]
    pub from_local_key: Option<String>,
    /// Edge predicate (`IMPORTS`, `DEPENDS_ON`, `DOCUMENTS`, `REFERENCES`, `CALLS`, ...).
    pub edge_type: String,
    /// Target identifier or path.
    pub target: String,
}

/// JSON response emitted on stdout by a Tier-3 external grammar plugin (`KGR-010`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginExtractedFileGraph {
    /// Repository-relative POSIX file path.
    pub rel_path: String,
    /// External language slug.
    pub language: String,
    /// Plugin-reported grammar version.
    #[serde(default)]
    pub grammar_version: String,
    /// Extracted nodes.
    #[serde(default)]
    pub nodes: Vec<PluginExtractedNode>,
    /// Extracted cross-file references.
    #[serde(default)]
    pub refs: Vec<PluginExtractedRef>,
    /// Non-fatal parse diagnostics reported by the plugin.
    #[serde(default)]
    pub diagnostics: Vec<String>,
}

const fn default_line_one() -> usize {
    1
}

/// Runner executing pinned opt-in Tier-3 external grammar plugins without shells or raw sockets
/// (`KGR-010`, `SEC-061`, `SEC-070`, `INV-15`).
#[derive(Debug, Clone)]
pub struct ExternalGrammarPluginRunner {
    timeout: Duration,
    max_stdin_bytes: usize,
    max_stdout_bytes: usize,
}

impl Default for ExternalGrammarPluginRunner {
    fn default() -> Self {
        Self {
            timeout: Duration::from_millis(DEFAULT_PLUGIN_TIMEOUT_MS),
            max_stdin_bytes: MAX_PLUGIN_STDIN_BYTES,
            max_stdout_bytes: MAX_PLUGIN_STDOUT_BYTES,
        }
    }
}

impl ExternalGrammarPluginRunner {
    /// Overrides the per-invocation wall-clock timeout.
    #[must_use]
    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Overrides the maximum stdin JSON byte cap.
    #[must_use]
    pub const fn with_max_stdin_bytes(mut self, max_stdin_bytes: usize) -> Self {
        self.max_stdin_bytes = max_stdin_bytes;
        self
    }

    /// Overrides the maximum stdout JSON byte cap.
    #[must_use]
    pub const fn with_max_stdout_bytes(mut self, max_stdout_bytes: usize) -> Self {
        self.max_stdout_bytes = max_stdout_bytes;
        self
    }

    /// Validates `spec`, verifies its pinned `sha256` digest in constant time, executes it with a
    /// scrubbed environment (`SEC-070`), enforces timeout + stdin/stdout byte caps, and validates
    /// the returned [`PluginExtractedFileGraph`].
    ///
    /// # Errors
    ///
    /// Returns [`CodeNgcError::Plugin`] if validation, hash verification, spawning, byte caps,
    /// timeout, exit status, or JSON parsing fails.
    pub async fn extract(
        &self,
        spec: &ExternalGrammarPluginSpec,
        rel_path: &str,
        raw_bytes: &[u8],
    ) -> Result<PluginExtractedFileGraph, CodeNgcError> {
        validate_plugin_spec(spec)?;
        if raw_bytes.contains(&0) {
            return Err(CodeNgcError::Plugin(
                "binary NUL byte encountered in plugin input".to_owned(),
            ));
        }
        let source = std::str::from_utf8(raw_bytes)
            .map_err(|err| CodeNgcError::Plugin(format!("invalid UTF-8 input: {err}")))?;

        let bin_path = Path::new(&spec.command);
        verify_binary_sha256(bin_path, &spec.sha256)?;

        let req_payload = serde_json::to_vec(&PluginExtractRequest {
            rel_path: rel_path.to_owned(),
            language: spec.language.clone(),
            source: source.to_owned(),
        })?;
        if req_payload.len() > self.max_stdin_bytes {
            return Err(CodeNgcError::Plugin(format!(
                "plugin stdin payload {} bytes exceeds cap {} bytes",
                req_payload.len(),
                self.max_stdin_bytes
            )));
        }

        let mut cmd = Command::new(bin_path);
        cmd.args(&spec.args)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("LC_ALL", "C")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        let mut child = cmd.spawn().map_err(|err| {
            CodeNgcError::Plugin(format!("failed to spawn plugin `{}`: {err}", spec.command))
        })?;

        let stdout_pipe = child.stdout.take().ok_or_else(|| {
            CodeNgcError::Plugin("plugin stdout pipe unexpectedly unavailable".to_owned())
        })?;
        let stderr_pipe = child.stderr.take().ok_or_else(|| {
            CodeNgcError::Plugin("plugin stderr pipe unexpectedly unavailable".to_owned())
        })?;
        let mut stdin_pipe = child.stdin.take().ok_or_else(|| {
            CodeNgcError::Plugin("plugin stdin pipe unexpectedly unavailable".to_owned())
        })?;

        let max_stdout = self.max_stdout_bytes;
        let run_future = async move {
            let write_fut = async move {
                let _ = stdin_pipe.write_all(&req_payload).await;
                let _ = stdin_pipe.flush().await;
                // Close ChildStdin fd immediately so pipe readers observe EOF.
                drop(stdin_pipe);
            };
            let stdout_fut = read_bounded(stdout_pipe, max_stdout, "stdout");
            let stderr_fut = read_bounded(stderr_pipe, MAX_PLUGIN_STDERR_BYTES, "stderr");

            tokio::pin!(write_fut, stdout_fut, stderr_fut);

            let mut writer_done = false;
            let mut stdout_bytes: Option<Vec<u8>> = None;
            let mut stderr_bytes: Option<Vec<u8>> = None;

            while !writer_done || stdout_bytes.is_none() || stderr_bytes.is_none() {
                tokio::select! {
                    () = &mut write_fut, if !writer_done => {
                        writer_done = true;
                    }
                    res = &mut stdout_fut, if stdout_bytes.is_none() => {
                        match res {
                            Ok(bytes) => stdout_bytes = Some(bytes),
                            Err(err) => {
                                // Kill immediately so a loud subprocess holding stderr open
                                // returns "byte cap" right away instead of stalling until timeout.
                                let _ = child.kill().await;
                                let _ = child.wait().await;
                                return Err(err);
                            }
                        }
                    }
                    res = &mut stderr_fut, if stderr_bytes.is_none() => {
                        match res {
                            Ok(bytes) => stderr_bytes = Some(bytes),
                            Err(err) => {
                                let _ = child.kill().await;
                                let _ = child.wait().await;
                                return Err(err);
                            }
                        }
                    }
                }
            }

            let status = child.wait().await.map_err(|err| {
                CodeNgcError::Plugin(format!("failed waiting for plugin exit: {err}"))
            })?;
            Ok::<_, CodeNgcError>((
                status,
                stdout_bytes.unwrap_or_default(),
                stderr_bytes.unwrap_or_default(),
            ))
        };

        let (status, stdout_bytes, stderr_bytes) = tokio::time::timeout(self.timeout, run_future)
            .await
            .map_err(|_| {
                CodeNgcError::Plugin(format!(
                    "plugin `{}` exceeded timeout of {} ms",
                    spec.language,
                    self.timeout.as_millis()
                ))
            })??;

        if !status.success() {
            let stderr_preview = String::from_utf8_lossy(&stderr_bytes);
            let clipped: String = stderr_preview.trim().chars().take(240).collect();
            return Err(CodeNgcError::Plugin(format!(
                "plugin `{}` exited with status {status}: {clipped}",
                spec.language
            )));
        }

        let mut parsed: PluginExtractedFileGraph = serde_json::from_slice(&stdout_bytes)?;
        validate_plugin_output(&parsed)?;
        if parsed.rel_path.is_empty() {
            parsed.rel_path = rel_path.to_owned();
        }
        if parsed.language.is_empty() {
            parsed.language = spec.language.clone();
        }
        parsed.nodes.sort_by(|a, b| {
            a.start_line
                .cmp(&b.start_line)
                .then_with(|| a.local_key.cmp(&b.local_key))
        });
        Ok(parsed)
    }
}

/// Validates an [`ExternalGrammarPluginSpec`] fail-closed (`KGR-010`, `SEC-061`, `SEC-070`).
///
/// # Errors
///
/// Returns [`CodeNgcError::Plugin`] on relative paths, `..`, whitespace/metacharacters, missing or
/// malformed 64-hex `sha256`, empty language slug, or NUL/CR/LF arguments.
pub fn validate_plugin_spec(spec: &ExternalGrammarPluginSpec) -> Result<(), CodeNgcError> {
    if spec.language.trim().is_empty()
        || spec
            .language
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(CodeNgcError::Plugin(
            "plugin language must be non-empty without whitespace or control chars".to_owned(),
        ));
    }
    if spec.command.is_empty()
        || !spec.command.starts_with('/')
        || spec.command.split('/').any(|seg| seg == "..")
        || spec
            .command
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || SHELL_METACHARS.contains(&c))
    {
        return Err(CodeNgcError::Plugin(
            "plugin command must be an absolute path without `..`, whitespace, or shell metacharacters"
                .to_owned(),
        ));
    }
    if spec.sha256.len() != 64 || !spec.sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(CodeNgcError::Plugin(
            "plugin sha256 must be a pinned 64-hex-character digest (KGR-010)".to_owned(),
        ));
    }
    for arg in &spec.args {
        if arg.bytes().any(|b| matches!(b, b'\0' | b'\r' | b'\n')) {
            return Err(CodeNgcError::Plugin(
                "plugin arg must not contain NUL, CR, or LF bytes".to_owned(),
            ));
        }
    }
    Ok(())
}

/// Computes `sha256` of `bin_path` and compares against `expected_hex` in constant time (`SEC-061`).
///
/// # Errors
///
/// Returns [`CodeNgcError::Plugin`] if the binary is missing, oversized, unreadable, or mismatched.
pub fn verify_binary_sha256(bin_path: &Path, expected_hex: &str) -> Result<(), CodeNgcError> {
    let meta = fs::metadata(bin_path).map_err(|err| {
        CodeNgcError::Plugin(format!(
            "cannot stat plugin binary `{}`: {err}",
            bin_path.display()
        ))
    })?;
    if !meta.is_file() {
        return Err(CodeNgcError::Plugin(format!(
            "plugin binary `{}` is not a regular file",
            bin_path.display()
        )));
    }
    if meta.len() > MAX_PLUGIN_BINARY_BYTES {
        return Err(CodeNgcError::Plugin(format!(
            "plugin binary `{}` exceeds {} bytes",
            bin_path.display(),
            MAX_PLUGIN_BINARY_BYTES
        )));
    }
    let bytes = fs::read(bin_path).map_err(|err| {
        CodeNgcError::Plugin(format!(
            "cannot read plugin binary `{}`: {err}",
            bin_path.display()
        ))
    })?;
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    let actual = hasher.finalize();
    let expected = decode_hex32(expected_hex)
        .ok_or_else(|| CodeNgcError::Plugin("invalid 64-hex sha256 digest".to_owned()))?;

    let mut diff = 0u8;
    for (a, b) in actual.iter().zip(expected.iter()) {
        diff |= a ^ b;
    }
    if diff != 0 {
        return Err(CodeNgcError::Plugin(format!(
            "plugin binary `{}` sha256 mismatch (KGR-010, SEC-061)",
            bin_path.display()
        )));
    }
    Ok(())
}

fn decode_hex32(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    let bytes = hex.as_bytes();
    for (idx, slot) in out.iter_mut().enumerate() {
        let hi = hex_nibble(bytes[idx * 2])?;
        let lo = hex_nibble(bytes[idx * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Some(out)
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub(crate) fn validate_plugin_output(graph: &PluginExtractedFileGraph) -> Result<(), CodeNgcError> {
    if graph.nodes.len() > MAX_PLUGIN_NODES {
        return Err(CodeNgcError::Plugin(format!(
            "plugin returned {} nodes (cap {MAX_PLUGIN_NODES})",
            graph.nodes.len()
        )));
    }
    if graph.refs.len() > MAX_PLUGIN_REFS {
        return Err(CodeNgcError::Plugin(format!(
            "plugin returned {} refs (cap {MAX_PLUGIN_REFS})",
            graph.refs.len()
        )));
    }
    for node in &graph.nodes {
        if node.local_key.is_empty() || node.label.is_empty() {
            return Err(CodeNgcError::Plugin(
                "plugin emitted node with empty local_key or label".to_owned(),
            ));
        }
        if !matches!(
            node.node_type.as_str(),
            NODE_MODULE | NODE_SYMBOL | NODE_DOC | NODE_TEST | NODE_CONCEPT
        ) {
            return Err(CodeNgcError::Plugin(format!(
                "plugin emitted unsupported node_type `{}`",
                node.node_type
            )));
        }
    }
    for r in &graph.refs {
        if r.target.is_empty() {
            return Err(CodeNgcError::Plugin(
                "plugin emitted ref with empty target".to_owned(),
            ));
        }
        if !matches!(
            r.edge_type.as_str(),
            EDGE_IMPORTS
                | EDGE_DEPENDS_ON
                | EDGE_DOCUMENTS
                | EDGE_REFERENCES
                | EDGE_SUPERSEDES
                | EDGE_CALLS
                | EDGE_IMPLEMENTS
                | EDGE_EXTENDS
                | EDGE_TESTS
        ) {
            return Err(CodeNgcError::Plugin(format!(
                "plugin emitted unsupported edge_type `{}`",
                r.edge_type
            )));
        }
    }
    Ok(())
}

async fn read_bounded<R: AsyncRead + Unpin>(
    reader: R,
    cap: usize,
    stream_name: &str,
) -> Result<Vec<u8>, CodeNgcError> {
    let mut buf = Vec::new();
    let limit = (cap as u64).saturating_add(1);
    reader
        .take(limit)
        .read_to_end(&mut buf)
        .await
        .map_err(|err| {
            CodeNgcError::Plugin(format!("failed reading plugin {stream_name}: {err}"))
        })?;
    if buf.len() > cap {
        return Err(CodeNgcError::Plugin(format!(
            "plugin {stream_name} exceeded byte cap {cap}"
        )));
    }
    Ok(buf)
}
