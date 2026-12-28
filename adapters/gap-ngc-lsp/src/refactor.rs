//! Guarded symbolic refactoring engine: `WorkspaceEdit` confinement, unified diff preview,
//! `BLAKE3` optimistic concurrency, tenant-scoped idempotency cache, and atomic sibling temp-file
//! write + rename (`LSP-004`, `LSP-007`, `INV-04`, `INV-09`).

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use gap_sec::authn::crypto::{blake3_hash, ct_eq, hex_encode};
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;

use crate::error::LspError;
use crate::security::WorkspaceBoundary;

const MAX_IDEMPOTENCY_ENTRIES: usize = 1_024;
static TEMP_FILE_SEQ: AtomicU64 = AtomicU64::new(1);

/// Single LSP 0-based text edit span (`start`/`end` line and UTF-16 character offsets).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TextEditItem {
    /// Workspace-relative or confined path (or populated from URI in `WorkspaceEdit`).
    pub path: String,
    /// 0-based inclusive start line.
    pub start_line: u32,
    /// 0-based inclusive start UTF-16 column.
    pub start_character: u32,
    /// 0-based inclusive end line.
    pub end_line: u32,
    /// 0-based exclusive end UTF-16 column.
    pub end_character: u32,
    /// Replacement UTF-8 text.
    pub new_text: String,
}

/// Deterministic preview/apply outcome returned by guarded refactor mutations (`LSP-007`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EditOutcome {
    /// `true` when executed in preview-only mode (`dry_run = true`).
    pub dry_run: bool,
    /// `true` when atomic writes were committed to disk.
    pub applied: bool,
    /// `true` when served from the tenant-scoped idempotency cache without re-writing disk.
    pub replayed: bool,
    /// Deterministic unified diff across sorted workspace-relative paths.
    pub unified_diff: String,
    /// Sorted list of workspace-relative paths touched by the edit batch.
    pub touched_files: Vec<String>,
    /// Post-edit `BLAKE3` 64-hex digests keyed by workspace-relative path.
    pub new_hashes: BTreeMap<String, String>,
}

#[derive(Debug, Default)]
struct IdempotencyState {
    entries: HashMap<(String, String), (String, EditOutcome)>,
    order: VecDeque<(String, String)>,
}

/// Bounded tenant-scoped idempotency cache preventing duplicate refactor writes (`INV-09`, `LSP-007`).
#[derive(Debug, Default)]
pub struct IdempotencyCache {
    inner: Mutex<IdempotencyState>,
}

impl IdempotencyCache {
    /// Creates an empty idempotency cache.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Looks up a prior result for `(tenant_id, idempotency_key)`.
    ///
    /// # Errors
    ///
    /// Returns [`LspError::IdempotencyConflict`] if the key was previously used with a different
    /// request fingerprint.
    pub fn check(
        &self,
        tenant_id: &str,
        key: &str,
        fingerprint: &str,
    ) -> Result<Option<EditOutcome>, LspError> {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let cache_key = (tenant_id.to_owned(), key.to_owned());
        let Some((stored_fp, outcome)) = guard.entries.get(&cache_key) else {
            return Ok(None);
        };
        if !ct_eq(stored_fp.as_bytes(), fingerprint.as_bytes()) {
            return Err(LspError::IdempotencyConflict {
                key: key.to_owned(),
            });
        }
        let mut replayed = outcome.clone();
        replayed.replayed = true;
        Ok(Some(replayed))
    }

    /// Stores a committed [`EditOutcome`] under `(tenant_id, idempotency_key)`.
    pub fn record(&self, tenant_id: &str, key: &str, fingerprint: String, outcome: EditOutcome) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let cache_key = (tenant_id.to_owned(), key.to_owned());
        if !guard.entries.contains_key(&cache_key) {
            while guard.order.len() >= MAX_IDEMPOTENCY_ENTRIES {
                if let Some(oldest) = guard.order.pop_front() {
                    guard.entries.remove(&oldest);
                }
            }
            guard.order.push_back(cache_key.clone());
        }
        guard.entries.insert(cache_key, (fingerprint, outcome));
    }
}

/// Computes lowercase 64-hex `BLAKE3` digest of `bytes`.
#[must_use]
pub fn blake3_hex(bytes: &[u8]) -> String {
    hex_encode(&blake3_hash(bytes))
}

/// Computes a deterministic request fingerprint for idempotency checks.
#[must_use]
pub fn edit_request_fingerprint(
    operation: &str,
    edits: &[TextEditItem],
    expected_hashes: &BTreeMap<String, String>,
) -> String {
    let payload = serde_json::json!({
        "operation": operation,
        "edits": edits,
        "expectedHashes": expected_hashes,
    });
    blake3_hex(payload.to_string().as_bytes())
}

/// Parses an LSP `WorkspaceEdit` (`changes` and/or `documentChanges`), rejecting any resource
/// creation/rename/deletion operations and any URI outside `boundary` fail-closed (`LSP-004`, `LSP-007`).
///
/// # Errors
///
/// Returns [`LspError::CrossRootEdit`] if any edit targets outside `boundary` or attempts a
/// filesystem create/rename/delete operation.
pub fn parse_workspace_edit(
    workspace_edit: &JsonValue,
    boundary: &WorkspaceBoundary,
) -> Result<Vec<TextEditItem>, LspError> {
    if workspace_edit.is_null() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();

    if let Some(changes) = workspace_edit.get("changes").and_then(JsonValue::as_object) {
        for (uri, edits_val) in changes {
            let rel = confine_edit_uri(uri, boundary)?;
            let Some(arr) = edits_val.as_array() else {
                return Err(LspError::MalformedFrame(
                    "WorkspaceEdit.changes value must be an array".to_owned(),
                ));
            };
            for edit in arr {
                out.push(parse_single_lsp_text_edit(&rel, edit)?);
            }
        }
    }

    if let Some(doc_changes) = workspace_edit
        .get("documentChanges")
        .and_then(JsonValue::as_array)
    {
        for item in doc_changes {
            if let Some(kind) = item.get("kind").and_then(JsonValue::as_str) {
                return Err(LspError::CrossRootEdit {
                    target: kind.to_owned(),
                    reason: format!("WorkspaceEdit resource op `{kind}` is forbidden"),
                });
            }
            let Some(uri) = item
                .get("textDocument")
                .and_then(|td| td.get("uri"))
                .and_then(JsonValue::as_str)
            else {
                return Err(LspError::MalformedFrame(
                    "WorkspaceEdit.documentChanges entry missing textDocument.uri".to_owned(),
                ));
            };
            let rel = confine_edit_uri(uri, boundary)?;
            let Some(edits) = item.get("edits").and_then(JsonValue::as_array) else {
                return Err(LspError::MalformedFrame(
                    "WorkspaceEdit.documentChanges entry missing edits array".to_owned(),
                ));
            };
            for edit in edits {
                out.push(parse_single_lsp_text_edit(&rel, edit)?);
            }
        }
    }

    Ok(out)
}

fn confine_edit_uri(uri: &str, boundary: &WorkspaceBoundary) -> Result<String, LspError> {
    let canonical = boundary
        .file_uri_to_confined_path(uri, false)
        .map_err(|err| LspError::CrossRootEdit {
            target: uri.to_owned(),
            reason: err.to_string(),
        })?;
    // Also reject direct symlink targets on write.
    let meta = fs::symlink_metadata(&canonical).map_err(|err| LspError::CrossRootEdit {
        target: uri.to_owned(),
        reason: err.to_string(),
    })?;
    if meta.file_type().is_symlink() {
        return Err(LspError::CrossRootEdit {
            target: uri.to_owned(),
            reason: "refusing to edit through symbolic link".to_owned(),
        });
    }
    boundary
        .relative_display(&canonical)
        .map_err(|err| LspError::CrossRootEdit {
            target: uri.to_owned(),
            reason: err.to_string(),
        })
}

fn parse_single_lsp_text_edit(rel_path: &str, edit: &JsonValue) -> Result<TextEditItem, LspError> {
    let range = edit
        .get("range")
        .ok_or_else(|| LspError::MalformedFrame("TextEdit missing `range`".to_owned()))?;
    let start = range
        .get("start")
        .ok_or_else(|| LspError::MalformedFrame("TextEdit.range missing `start`".to_owned()))?;
    let end = range
        .get("end")
        .ok_or_else(|| LspError::MalformedFrame("TextEdit.range missing `end`".to_owned()))?;
    let get_u32 = |obj: &JsonValue, key: &str| -> Result<u32, LspError> {
        obj.get(key)
            .and_then(JsonValue::as_u64)
            .and_then(|v| u32::try_from(v).ok())
            .ok_or_else(|| LspError::MalformedFrame(format!("TextEdit position missing `{key}`")))
    };
    let new_text = edit
        .get("newText")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| LspError::MalformedFrame("TextEdit missing `newText`".to_owned()))?
        .to_owned();
    Ok(TextEditItem {
        path: rel_path.to_owned(),
        start_line: get_u32(start, "line")?,
        start_character: get_u32(start, "character")?,
        end_line: get_u32(end, "line")?,
        end_character: get_u32(end, "character")?,
        new_text,
    })
}

/// Converts a 1-based inclusive line replacement request (`code_replace_symbol_body`) into a
/// single [`TextEditItem`] spanning those lines inside `content`.
///
/// # Errors
///
/// Returns [`LspError::InvalidArgument`] if `start_line == 0`, `end_line < start_line`, or
/// `end_line` exceeds the file's line count.
pub fn replace_symbol_body_edit(
    rel_path: &str,
    content: &str,
    start_line: u32,
    end_line: u32,
    new_body: &str,
) -> Result<TextEditItem, LspError> {
    if start_line == 0 || end_line < start_line {
        return Err(LspError::InvalidArgument {
            field: "startLine/endLine".to_owned(),
            reason: "must satisfy 1 <= startLine <= endLine".to_owned(),
        });
    }
    let lines: Vec<&str> = split_lines_preserving(content);
    let total_lines = u32::try_from(lines.len()).unwrap_or(u32::MAX);
    if total_lines == 0 || end_line > total_lines {
        return Err(LspError::InvalidArgument {
            field: "endLine".to_owned(),
            reason: format!("endLine {end_line} exceeds file line count {total_lines}"),
        });
    }
    let end_idx = (end_line - 1) as usize;
    let end_line_text = lines[end_idx];
    let end_no_nl = end_line_text
        .strip_suffix('\n')
        .unwrap_or(end_line_text)
        .strip_suffix('\r')
        .unwrap_or_else(|| end_line_text.strip_suffix('\n').unwrap_or(end_line_text));
    let end_utf16_len = u32::try_from(end_no_nl.encode_utf16().count()).unwrap_or(u32::MAX);
    Ok(TextEditItem {
        path: rel_path.to_owned(),
        start_line: start_line - 1,
        start_character: 0,
        end_line: end_line - 1,
        end_character: end_utf16_len,
        new_text: new_body.to_owned(),
    })
}

/// Validates, previews (`dry_run`), or atomically applies a batch of [`TextEditItem`]s inside
/// `boundary` with optimistic `BLAKE3` concurrency and tenant-scoped idempotency (`LSP-004`, `LSP-007`).
///
/// # Errors
///
/// Returns [`LspError::CrossRootEdit`], [`LspError::PathEscape`], [`LspError::HashConflict`],
/// [`LspError::IdempotencyConflict`], [`LspError::InvalidArgument`], or [`LspError::Io`].
#[allow(clippy::too_many_arguments)]
pub fn execute_guarded_edits(
    boundary: &WorkspaceBoundary,
    cache: &IdempotencyCache,
    tenant_id: &str,
    operation: &str,
    edits: &[TextEditItem],
    expected_hashes: &BTreeMap<String, String>,
    dry_run: bool,
    idempotency_key: Option<&str>,
) -> Result<EditOutcome, LspError> {
    if edits.is_empty() {
        return Ok(EditOutcome {
            dry_run,
            applied: false,
            replayed: false,
            unified_diff: String::new(),
            touched_files: Vec::new(),
            new_hashes: BTreeMap::new(),
        });
    }

    // Group edits strictly by canonical confined path (rejecting ANY escape before touching disk).
    let mut grouped: BTreeMap<String, (PathBuf, Vec<&TextEditItem>)> = BTreeMap::new();
    for edit in edits {
        let canonical =
            boundary
                .resolve_write_target(&edit.path)
                .map_err(|err| LspError::CrossRootEdit {
                    target: edit.path.clone(),
                    reason: err.to_string(),
                })?;
        // Require existing regular file so expected_blake3 always verifies prior state.
        let meta = fs::symlink_metadata(&canonical).map_err(|err| LspError::PathEscape {
            path: edit.path.clone(),
            reason: format!("target file missing or unreadable: {err}"),
        })?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(LspError::CrossRootEdit {
                target: edit.path.clone(),
                reason: "target must be a regular non-symlink file".to_owned(),
            });
        }
        let rel = boundary.relative_display(&canonical)?;
        grouped
            .entry(rel)
            .or_insert_with(|| (canonical, Vec::new()))
            .1
            .push(edit);
    }

    // Normalize expected_hashes keys to canonical relative paths.
    let mut normalized_expected: BTreeMap<String, String> = BTreeMap::new();
    for (k, v) in expected_hashes {
        let canonical =
            boundary
                .resolve_existing_file(k)
                .map_err(|err| LspError::CrossRootEdit {
                    target: k.clone(),
                    reason: err.to_string(),
                })?;
        let rel = boundary.relative_display(&canonical)?;
        normalized_expected.insert(rel, v.to_ascii_lowercase());
    }

    let fingerprint = edit_request_fingerprint(operation, edits, &normalized_expected);
    if !dry_run {
        let key = idempotency_key
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| LspError::InvalidArgument {
                field: "idempotencyKey".to_owned(),
                reason: "non-empty idempotencyKey is required for write mutations (LSP-007)"
                    .to_owned(),
            })?;
        if let Some(replayed) = cache.check(tenant_id, key, &fingerprint)? {
            return Ok(replayed);
        }
    }

    // Read every file, verify expected_blake3, apply edits in memory, and render deterministic diff.
    struct StagedFile {
        rel: String,
        canonical: PathBuf,
        expected_hash: String,
        new_content: String,
    }

    let mut staged = Vec::with_capacity(grouped.len());
    let mut combined_diff = String::new();
    let mut touched_files = Vec::with_capacity(grouped.len());
    let mut new_hashes = BTreeMap::new();

    for (rel, (canonical, file_edits)) in grouped {
        let expected = normalized_expected
            .get(&rel)
            .ok_or_else(|| LspError::InvalidArgument {
                field: "expectedBlake3".to_owned(),
                reason: format!("missing expected blake3 hash for `{rel}`"),
            })?;
        if expected.len() != 64 || !expected.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(LspError::InvalidArgument {
                field: "expectedBlake3".to_owned(),
                reason: format!("expected blake3 hash for `{rel}` must be 64 hex chars"),
            });
        }
        let original_bytes = fs::read(&canonical).map_err(|err| LspError::Io {
            context: format!("read `{rel}`"),
            source: err,
        })?;
        let actual_hash = blake3_hex(&original_bytes);
        if !ct_eq(actual_hash.as_bytes(), expected.as_bytes()) {
            return Err(LspError::HashConflict {
                path: rel,
                expected: expected.clone(),
                actual: actual_hash,
            });
        }
        let original_text =
            String::from_utf8(original_bytes).map_err(|_| LspError::InvalidArgument {
                field: "path".to_owned(),
                reason: format!("file `{rel}` is not valid UTF-8"),
            })?;
        let updated_text = apply_text_edits(&original_text, &file_edits)?;
        let updated_hash = blake3_hex(updated_text.as_bytes());
        combined_diff.push_str(&render_unified_diff(&rel, &original_text, &updated_text));
        touched_files.push(rel.clone());
        new_hashes.insert(rel.clone(), updated_hash.clone());
        staged.push(StagedFile {
            rel,
            canonical,
            expected_hash: actual_hash,
            new_content: updated_text,
        });
    }

    if dry_run {
        return Ok(EditOutcome {
            dry_run: true,
            applied: false,
            replayed: false,
            unified_diff: combined_diff,
            touched_files,
            new_hashes,
        });
    }

    // Re-verify hashes and atomically write + rename inside each file's canonical directory.
    for item in &staged {
        let current_bytes = fs::read(&item.canonical).map_err(|err| LspError::Io {
            context: format!("re-read `{}` before atomic write", item.rel),
            source: err,
        })?;
        let current_hash = blake3_hex(&current_bytes);
        if !ct_eq(current_hash.as_bytes(), item.expected_hash.as_bytes()) {
            return Err(LspError::HashConflict {
                path: item.rel.clone(),
                expected: item.expected_hash.clone(),
                actual: current_hash,
            });
        }
        atomic_write_in_root(boundary, &item.canonical, item.new_content.as_bytes())?;
    }

    let outcome = EditOutcome {
        dry_run: false,
        applied: true,
        replayed: false,
        unified_diff: combined_diff,
        touched_files,
        new_hashes,
    };
    if let Some(key) = idempotency_key.map(str::trim).filter(|s| !s.is_empty()) {
        cache.record(tenant_id, key, fingerprint, outcome.clone());
    }
    Ok(outcome)
}

fn apply_text_edits(original: &str, edits: &[&TextEditItem]) -> Result<String, LspError> {
    let mut resolved = Vec::with_capacity(edits.len());
    for edit in edits {
        let start = position_to_byte_offset(original, edit.start_line, edit.start_character)?;
        let end = position_to_byte_offset(original, edit.end_line, edit.end_character)?;
        if end < start {
            return Err(LspError::InvalidArgument {
                field: "range".to_owned(),
                reason: format!("edit end precedes start on `{}`", edit.path),
            });
        }
        resolved.push((start, end, edit.new_text.as_str()));
    }
    // Sort by start offset descending so earlier byte offsets remain valid while splicing.
    resolved.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));

    let mut last_start = original.len();
    for &(start, end, _) in &resolved {
        if end > last_start {
            return Err(LspError::InvalidArgument {
                field: "edits".to_owned(),
                reason: "overlapping text edits are rejected".to_owned(),
            });
        }
        last_start = start;
    }

    let mut buf = original.to_owned();
    for (start, end, replacement) in resolved {
        buf.replace_range(start..end, replacement);
    }
    Ok(buf)
}

fn position_to_byte_offset(text: &str, line: u32, utf16_col: u32) -> Result<usize, LspError> {
    let mut current_line = 0_u32;
    let mut byte_offset = 0_usize;
    for chunk in split_lines_preserving(text) {
        if current_line == line {
            let line_content = chunk.strip_suffix('\n').unwrap_or(chunk);
            let line_content = line_content.strip_suffix('\r').unwrap_or(line_content);
            let mut u16_acc = 0_u32;
            for (rel_byte, ch) in line_content.char_indices() {
                if u16_acc == utf16_col {
                    return Ok(byte_offset + rel_byte);
                }
                let ch_u16 = u32::try_from(ch.len_utf16()).unwrap_or(1);
                u16_acc = u16_acc.saturating_add(ch_u16);
                if u16_acc > utf16_col {
                    return Err(LspError::InvalidArgument {
                        field: "character".to_owned(),
                        reason: "column falls inside a UTF-16 surrogate pair".to_owned(),
                    });
                }
            }
            if u16_acc == utf16_col {
                return Ok(byte_offset + line_content.len());
            }
            return Err(LspError::InvalidArgument {
                field: "character".to_owned(),
                reason: format!("UTF-16 column {utf16_col} exceeds line {line} length {u16_acc}"),
            });
        }
        byte_offset += chunk.len();
        current_line = current_line.saturating_add(1);
    }
    // Allow EOF position at (line_count, 0) when text ends cleanly without a trailing newline mismatch.
    if current_line == line && utf16_col == 0 {
        return Ok(text.len());
    }
    Err(LspError::InvalidArgument {
        field: "line".to_owned(),
        reason: format!("line {line} out of bounds (file has {current_line} lines)"),
    })
}

fn split_lines_preserving(text: &str) -> Vec<&str> {
    if text.is_empty() {
        return Vec::new();
    }
    let mut lines = Vec::new();
    let mut start = 0_usize;
    for (idx, b) in text.bytes().enumerate() {
        if b == b'\n' {
            lines.push(&text[start..=idx]);
            start = idx + 1;
        }
    }
    if start < text.len() {
        lines.push(&text[start..]);
    }
    lines
}

/// Renders a deterministic unified diff between `old_text` and `new_text` for `rel_path`.
#[must_use]
pub fn render_unified_diff(rel_path: &str, old_text: &str, new_text: &str) -> String {
    if old_text == new_text {
        return String::new();
    }
    let old_lines: Vec<&str> = old_text.lines().collect();
    let new_lines: Vec<&str> = new_text.lines().collect();

    // Common prefix/suffix trim yields compact, deterministic single-hunk unified diffs.
    let mut prefix = 0_usize;
    while prefix < old_lines.len()
        && prefix < new_lines.len()
        && old_lines[prefix] == new_lines[prefix]
    {
        prefix += 1;
    }
    let mut old_end = old_lines.len();
    let mut new_end = new_lines.len();
    while old_end > prefix && new_end > prefix && old_lines[old_end - 1] == new_lines[new_end - 1] {
        old_end -= 1;
        new_end -= 1;
    }

    let ctx = 2_usize;
    let hunk_old_start = prefix.saturating_sub(ctx);
    let hunk_new_start = prefix.saturating_sub(ctx);
    let hunk_old_end = (old_end + ctx).min(old_lines.len());
    let hunk_new_end = (new_end + ctx).min(new_lines.len());
    let old_count = hunk_old_end - hunk_old_start;
    let new_count = hunk_new_end - hunk_new_start;

    let mut out = String::new();
    out.push_str(&format!("--- a/{rel_path}\n+++ b/{rel_path}\n"));
    out.push_str(&format!(
        "@@ -{},{} +{},{} @@\n",
        if old_count == 0 {
            hunk_old_start
        } else {
            hunk_old_start + 1
        },
        old_count,
        if new_count == 0 {
            hunk_new_start
        } else {
            hunk_new_start + 1
        },
        new_count
    ));
    for line in &old_lines[hunk_old_start..prefix] {
        out.push(' ');
        out.push_str(line);
        out.push('\n');
    }
    for line in &old_lines[prefix..old_end] {
        out.push('-');
        out.push_str(line);
        out.push('\n');
    }
    for line in &new_lines[prefix..new_end] {
        out.push('+');
        out.push_str(line);
        out.push('\n');
    }
    for line in &old_lines[old_end..hunk_old_end] {
        out.push(' ');
        out.push_str(line);
        out.push('\n');
    }
    out
}

struct TempFileGuard {
    path: PathBuf,
    armed: bool,
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn atomic_write_in_root(
    boundary: &WorkspaceBoundary,
    canonical_target: &Path,
    bytes: &[u8],
) -> Result<(), LspError> {
    let parent = canonical_target
        .parent()
        .ok_or_else(|| LspError::PathEscape {
            path: canonical_target.display().to_string(),
            reason: "target has no parent directory".to_owned(),
        })?;
    if !parent.starts_with(boundary.canonical_root()) {
        return Err(LspError::PathEscape {
            path: canonical_target.display().to_string(),
            reason: "parent directory escapes canonical workspace root".to_owned(),
        });
    }
    let meta = fs::symlink_metadata(canonical_target).map_err(|err| LspError::PathEscape {
        path: canonical_target.display().to_string(),
        reason: err.to_string(),
    })?;
    if meta.file_type().is_symlink() {
        return Err(LspError::CrossRootEdit {
            target: canonical_target.display().to_string(),
            reason: "refusing atomic rename over symbolic link".to_owned(),
        });
    }

    let seq = TEMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(".gap-lsp-tmp-{}-{seq}", std::process::id());
    let tmp_path = parent.join(tmp_name);

    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)
        .map_err(|err| LspError::Io {
            context: format!("create temp file `{}`", tmp_path.display()),
            source: err,
        })?;
    let mut guard = TempFileGuard {
        path: tmp_path.clone(),
        armed: true,
    };
    file.write_all(bytes).map_err(|err| LspError::Io {
        context: format!("write temp file `{}`", tmp_path.display()),
        source: err,
    })?;
    file.sync_all().map_err(|err| LspError::Io {
        context: format!("fsync temp file `{}`", tmp_path.display()),
        source: err,
    })?;
    drop(file);

    // Final symlink check before rename.
    let meta_after =
        fs::symlink_metadata(canonical_target).map_err(|err| LspError::PathEscape {
            path: canonical_target.display().to_string(),
            reason: err.to_string(),
        })?;
    if meta_after.file_type().is_symlink() {
        return Err(LspError::CrossRootEdit {
            target: canonical_target.display().to_string(),
            reason: "target became a symbolic link before rename".to_owned(),
        });
    }

    fs::rename(&tmp_path, canonical_target).map_err(|err| LspError::Io {
        context: format!("atomic rename onto `{}`", canonical_target.display()),
        source: err,
    })?;
    guard.armed = false;
    Ok(())
}
