//! Security primitives for `gap-ngc-docs`: canonical path confinement, privacy globs,
//! hard-excluded secret/cache paths, magic-byte verification, ZIP-bomb & XXE rejection,
//! Excel formula-injection sanitization, `<gap:untrusted>` spotlighting, atomic writes,
//! and IEEE-754 integral float coercion (`DOC-004`..`DOC-010`, `INV-09`, `SEC-070`, `SEC-083`).

use std::fs::{self, OpenOptions};
use std::io::{Cursor, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use gap_core::error::{NgcErrorCode, NgcErrorInfo};
use gap_core::snapshot::TrustTier;
use gap_ngc_sdk::connector::NgcResult;
use quick_xml::Reader as XmlReader;
use quick_xml::events::Event as XmlEvent;
use serde_json::{Map as JsonMap, Value as JsonValue};
use sha2::{Digest as _, Sha256};
use zip::ZipArchive;

/// Default maximum single document size (`64 MiB`, bounded by `gap_core::config::MAX_DOCS_FILE_BYTES`).
pub const DEFAULT_MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;

/// Default maximum ZIP/OOXML uncompressed-to-compressed ratio (`DOC-007`).
pub const DEFAULT_MAX_ZIP_RATIO: u32 = 100;

/// Default maximum entry count permitted inside a single ZIP/OOXML archive (`DOC-007`).
pub const DEFAULT_MAX_ZIP_ENTRIES: usize = 10_000;

/// Default maximum bytes read for any single XML part inside an OOXML/ODF package (`DOC-007`).
pub const DEFAULT_MAX_XML_BYTES: u64 = 16 * 1024 * 1024;

/// Path components hard-excluded unconditionally across all document branches (`DOC-004`, `INV-15`).
const HARD_EXCLUDED_COMPONENTS: &[&str] = &[".git", ".ssh", ".gnupg", ".aws", ".kube", ".trash"];

/// Exact lower-cased basenames hard-excluded unconditionally (`DOC-004`, `INV-15`).
const HARD_EXCLUDED_BASENAMES: &[&str] = &[
    ".env",
    ".npmrc",
    ".pypirc",
    ".netrc",
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
    "id_dsa",
    "credentials.json",
    "secrets.json",
];

/// Monotonic counter keeping sibling atomic temp filenames collision-free across threads.
static TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Expected file format signature verified via leading magic bytes rather than extension alone (`DOC-009`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileMagicKind {
    /// OOXML/ODF ZIP archive (`PK\x03\x04`).
    OoxmlOrOdf,
    /// Generic ZIP archive (allows `PK\x03\x04` or empty archive `PK\x05\x06`).
    Zip,
    /// Portable Document Format (`%PDF-`).
    Pdf,
    /// PNG raster image (`\x89PNG\r\n\x1a\n`).
    Png,
    /// JPEG raster image (`\xff\xd8\xff`).
    Jpeg,
}

/// Metadata summary for a validated ZIP entry (never extracted to disk automatically).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZipEntryMeta {
    /// Validated relative entry name (forward slashes, no traversal).
    pub name: String,
    /// Whether the entry is a directory placeholder.
    pub is_dir: bool,
    /// Compressed byte size reported by the ZIP central directory.
    pub compressed_size: u64,
    /// Uncompressed byte size reported by the ZIP central directory.
    pub uncompressed_size: u64,
    /// Whether the entry looks like an embedded VBA macro payload.
    pub is_macro: bool,
}

/// Constructs an [`NgcErrorInfo`] carrying `details["gap_code"]`.
#[must_use]
pub fn error_with_gap_code(
    code: NgcErrorCode,
    gap_code: &str,
    message: impl Into<String>,
) -> NgcErrorInfo {
    let mut details = JsonMap::new();
    details.insert(
        "gap_code".to_owned(),
        JsonValue::String(gap_code.to_owned()),
    );
    NgcErrorInfo::new(code, message).with_details(details)
}

/// Standardized `GAP_FORBIDDEN` permission error (`SEC-023`, `DOC-006`).
#[must_use]
pub fn forbidden(message: impl Into<String>) -> NgcErrorInfo {
    error_with_gap_code(NgcErrorCode::PermissionDenied, "GAP_FORBIDDEN", message)
}

/// Standardized `GAP_UNSUPPORTED_FEATURE` error (e.g. absent Tier-2 `soffice`, `DOC-005`).
#[must_use]
pub fn unsupported_feature(message: impl Into<String>) -> NgcErrorInfo {
    error_with_gap_code(
        NgcErrorCode::Unimplemented,
        "GAP_UNSUPPORTED_FEATURE",
        message,
    )
}

/// Computes lowercase 64-hex `BLAKE3` digest (`DOC-011`).
#[must_use]
pub fn blake3_hex(bytes: &[u8]) -> String {
    blake3::hash(bytes).to_hex().to_string()
}

/// Computes lowercase 64-hex `SHA-256` digest.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Validates and normalizes a relative path inside the branch root (`DOC-009`, `INV-09`).
///
/// Rejects empty paths, leading `/`, backslashes, NUL/control characters, Windows drive prefixes,
/// and `..` traversal segments.
///
/// # Errors
///
/// Returns [`NgcErrorCode::InvalidArgument`] or [`NgcErrorCode::PermissionDenied`] on unsafe paths.
pub fn ensure_safe_rel_path(raw: &str) -> NgcResult<String> {
    if raw.is_empty()
        || raw.contains('\0')
        || raw.contains('\\')
        || raw.chars().any(char::is_control)
    {
        return Err(error_with_gap_code(
            NgcErrorCode::InvalidArgument,
            "GAP_VALIDATION_ERROR",
            "relative path must be non-empty without backslashes, NUL, or control chars",
        ));
    }
    if raw.starts_with('/') {
        return Err(forbidden("absolute paths are forbidden outside root_dir"));
    }
    // Reject Windows drive prefix like `C:...`.
    let bytes = raw.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(forbidden("drive-qualified paths are forbidden"));
    }
    let mut parts = Vec::new();
    for seg in raw.split('/') {
        match seg {
            "" | "." => continue,
            ".." => {
                return Err(forbidden("path traversal (`..`) is forbidden"));
            }
            other => parts.push(other),
        }
    }
    if parts.is_empty() {
        return Err(error_with_gap_code(
            NgcErrorCode::InvalidArgument,
            "GAP_VALIDATION_ERROR",
            "relative path must identify a file or directory",
        ));
    }
    Ok(parts.join("/"))
}

/// Canonicalizes `root_dir` and returns the canonical root path.
///
/// # Errors
///
/// Returns [`NgcErrorCode::FailedPrecondition`] if `root_dir` does not exist or cannot be resolved.
pub fn canonicalize_root(root_dir: &Path) -> NgcResult<PathBuf> {
    fs::canonicalize(root_dir).map_err(|err| {
        NgcErrorInfo::new(
            NgcErrorCode::FailedPrecondition,
            format!("cannot canonicalize docs root_dir: {err}"),
        )
    })
}

fn reject_symlinks_under_root(
    root_canonical: &Path,
    rel: &str,
    allow_missing: bool,
) -> NgcResult<()> {
    let mut cur = root_canonical.to_path_buf();
    for comp in Path::new(rel).components() {
        let Component::Normal(seg) = comp else {
            return Err(forbidden("unsafe path component rejected"));
        };
        cur.push(seg);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(forbidden("symlink path component inside root_dir rejected"));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                if allow_missing {
                    return Ok(());
                }
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::NotFound,
                    "document not found",
                ));
            }
            Err(err) => {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::FailedPrecondition,
                    format!("cannot inspect path component: {err}"),
                ));
            }
        }
    }
    Ok(())
}

/// Resolves an existing relative path strictly inside `root_canonical`, rejecting symlink
/// components (on the target and every ancestor under `root_canonical`) and traversal, and
/// returning `(canonical_rel, canonical_path)` derived strictly from
/// `canonical.strip_prefix(root_canonical)` (`DOC-009`, `INV-09`).
///
/// # Errors
///
/// Returns [`NgcErrorCode::PermissionDenied`] on escape/symlink attempts or
/// [`NgcErrorCode::NotFound`] if absent.
pub fn resolve_existing_confined(
    root_canonical: &Path,
    rel_raw: &str,
) -> NgcResult<(String, PathBuf)> {
    let rel_input = ensure_safe_rel_path(rel_raw)?;
    reject_symlinks_under_root(root_canonical, &rel_input, false)?;
    let joined = root_canonical.join(&rel_input);
    let canonical = fs::canonicalize(&joined).map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            NgcErrorInfo::new(NgcErrorCode::NotFound, "document not found")
        } else {
            NgcErrorInfo::new(
                NgcErrorCode::FailedPrecondition,
                format!("cannot resolve document path: {err}"),
            )
        }
    })?;
    let rel_os = canonical
        .strip_prefix(root_canonical)
        .map_err(|_| forbidden("symlink or path escape outside root_dir rejected"))?;
    let rel = rel_os.to_string_lossy().replace('\\', "/");
    if rel.is_empty() {
        return Err(error_with_gap_code(
            NgcErrorCode::InvalidArgument,
            "GAP_VALIDATION_ERROR",
            "relative path must identify a file or directory",
        ));
    }
    Ok((rel, canonical))
}

/// Confines an existing absolute path (e.g. from a `file:///` URI) strictly inside
/// `root_canonical`, rejecting symlinks on the target and every ancestor component beneath
/// `root_canonical` (while tolerating OS-level symlinks above `root_canonical`, such as macOS
/// `/var -> /private/var`). Returns `(canonical_rel, canonical_path)`.
///
/// # Errors
///
/// Returns [`NgcErrorCode::PermissionDenied`] on symlink/escape attempts or
/// [`NgcErrorCode::NotFound`] if absent.
pub fn resolve_abs_existing_confined(
    root_canonical: &Path,
    abs_path: &Path,
) -> NgcResult<(String, PathBuf)> {
    if !abs_path.is_absolute()
        || abs_path
            .components()
            .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(forbidden(
            "artifactRef path must be normalized and inside root_dir",
        ));
    }
    let mut rel_parts = Vec::new();
    let mut cur = abs_path;
    let mut found_root = false;
    loop {
        if cur == root_canonical {
            found_root = true;
            break;
        }
        if let Ok(canon_cur) = fs::canonicalize(cur)
            && canon_cur == root_canonical
        {
            found_root = true;
            break;
        }
        let meta = fs::symlink_metadata(cur).map_err(|err| {
            if err.kind() == std::io::ErrorKind::NotFound {
                NgcErrorInfo::new(NgcErrorCode::NotFound, "artifact not found")
            } else {
                forbidden("cannot inspect artifact path safely")
            }
        })?;
        if meta.file_type().is_symlink() {
            return Err(forbidden("symlink path component inside root_dir rejected"));
        }
        let Some(name) = cur.file_name() else {
            break;
        };
        rel_parts.push(name.to_owned());
        let Some(parent) = cur.parent() else {
            break;
        };
        cur = parent;
    }
    if !found_root || rel_parts.is_empty() {
        return Err(forbidden("artifactRef escapes root_dir"));
    }
    rel_parts.reverse();
    let mut rebuilt = root_canonical.to_path_buf();
    for part in rel_parts {
        rebuilt.push(part);
    }
    let canonical = fs::canonicalize(&rebuilt).map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            NgcErrorInfo::new(NgcErrorCode::NotFound, "artifact not found")
        } else {
            forbidden("cannot canonicalize artifact path")
        }
    })?;
    let rel_os = canonical
        .strip_prefix(root_canonical)
        .map_err(|_| forbidden("artifactRef escapes root_dir"))?;
    let rel = rel_os.to_string_lossy().replace('\\', "/");
    if rel.is_empty() {
        return Err(forbidden("artifactRef must identify a file"));
    }
    Ok((rel, canonical))
}

/// Verifies an existing filesystem entry (e.g. from directory walk) canonicalizes inside `root_canonical`.
///
/// # Errors
///
/// Returns [`NgcErrorCode::PermissionDenied`] when a symlink escapes `root_canonical`.
pub fn ensure_canonical_inside(root_canonical: &Path, path: &Path) -> NgcResult<PathBuf> {
    let canonical = fs::canonicalize(path).map_err(|err| {
        NgcErrorInfo::new(
            NgcErrorCode::FailedPrecondition,
            format!("cannot canonicalize path: {err}"),
        )
    })?;
    if !canonical.starts_with(root_canonical) {
        return Err(forbidden("symlink escape outside root_dir rejected"));
    }
    Ok(canonical)
}

/// Resolves a write target strictly inside `root_canonical` (even when the target file does not
/// yet exist), rejecting symlinks on the target and every existing ancestor component under
/// `root_canonical`, deriving the returned `rel` strictly from the canonicalized existing prefix
/// stripped of `root_canonical` plus any non-existent suffix (`DOC-006`, `DOC-009`, `INV-09`).
///
/// # Errors
///
/// Returns [`NgcErrorCode::PermissionDenied`] on symlink/traversal escape or hard-excluded paths.
pub fn resolve_write_target_confined(
    root_canonical: &Path,
    rel_raw: &str,
) -> NgcResult<(String, PathBuf)> {
    let rel_input = ensure_safe_rel_path(rel_raw)?;
    if is_hard_excluded_path(&rel_input) {
        return Err(forbidden(
            "writing to excluded dotfile or plugin data path is forbidden",
        ));
    }
    // Reject symlinks on every existing ancestor component and on the target itself.
    reject_symlinks_under_root(root_canonical, &rel_input, true)?;

    // Split into the deepest existing prefix (to canonicalize exact on-disk casing) and any
    // not-yet-created normal suffix components.
    let mut existing_prefix = root_canonical.to_path_buf();
    let mut missing_suffix = Vec::new();
    let mut still_existing = true;
    for comp in Path::new(&rel_input).components() {
        let Component::Normal(seg) = comp else {
            return Err(forbidden("unsafe write target path component"));
        };
        if still_existing {
            let next = existing_prefix.join(seg);
            match fs::symlink_metadata(&next) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        return Err(forbidden(
                            "refusing to write through a symlink inside root_dir",
                        ));
                    }
                    existing_prefix = next;
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    still_existing = false;
                    missing_suffix.push(seg.to_owned());
                }
                Err(_) => {
                    return Err(forbidden("cannot inspect write target path safely"));
                }
            }
        } else {
            missing_suffix.push(seg.to_owned());
        }
    }

    let canon_prefix = fs::canonicalize(&existing_prefix)
        .map_err(|_| forbidden("cannot resolve write target directory safely"))?;
    if !canon_prefix.starts_with(root_canonical) {
        return Err(forbidden("write target escapes root_dir"));
    }
    let mut canonical_target = canon_prefix;
    for seg in missing_suffix {
        canonical_target.push(seg);
    }
    let rel_os = canonical_target
        .strip_prefix(root_canonical)
        .map_err(|_| forbidden("write target escapes root_dir"))?;
    let rel = rel_os.to_string_lossy().replace('\\', "/");
    if rel.is_empty() {
        return Err(error_with_gap_code(
            NgcErrorCode::InvalidArgument,
            "GAP_VALIDATION_ERROR",
            "relative path must identify a file or directory",
        ));
    }
    if is_hard_excluded_path(&rel) {
        return Err(forbidden(
            "writing to excluded dotfile or plugin data path is forbidden",
        ));
    }
    Ok((rel, canonical_target))
}

/// Returns `true` when `rel_path` targets Obsidian plugin data, internal cache directories,
/// or secret dotfiles that must be hard-excluded by default (`DOC-003`, `DOC-004`, `INV-15`).
#[must_use]
pub fn is_hard_excluded_path(rel_path: &str) -> bool {
    let normalized = rel_path.replace('\\', "/");
    let lower = normalized.trim_start_matches("./").to_ascii_lowercase();
    let segments: Vec<&str> = lower.split('/').filter(|s| !s.is_empty()).collect();
    if segments.is_empty() {
        return true;
    }
    // Secret directories anywhere in the path.
    if segments
        .iter()
        .any(|seg| HARD_EXCLUDED_COMPONENTS.contains(seg))
    {
        return true;
    }
    // Obsidian plugin data (`.../.obsidian/plugins/*/data.json`) and internal cache directories.
    for idx in 0..segments.len() {
        if segments[idx] == ".obsidian" {
            if idx + 1 < segments.len() && segments[idx + 1] == "cache" {
                return true;
            }
            if idx + 3 < segments.len()
                && segments[idx + 1] == "plugins"
                && segments[segments.len() - 1] == "data.json"
            {
                return true;
            }
        }
    }
    if let Some(base) = segments.last() {
        if HARD_EXCLUDED_BASENAMES.contains(base) {
            return true;
        }
        if base.starts_with(".env.") || base.ends_with(".pem") || base.ends_with(".key") {
            return true;
        }
    }
    false
}

/// Returns `true` if `rel_path` matches any glob pattern in `denied_globs` ASCII
/// case-insensitively (`DOC-008`).
#[must_use]
pub fn matches_any_glob(denied_globs: &[String], rel_path: &str) -> bool {
    let path = rel_path.replace('\\', "/");
    let path_clean = path.trim_start_matches("./").to_ascii_lowercase();
    denied_globs
        .iter()
        .any(|pat| matches_glob_str(pat.trim(), &path_clean))
}

/// ASCII case-insensitive pure-Rust iterative glob matcher supporting `*` (non-`/`), `**` (any
/// depth), and `?` (single non-`/`).
#[must_use]
pub fn matches_glob_str(pattern: &str, path: &str) -> bool {
    let pat_clean = pattern.replace('\\', "/");
    let pat_lower = pat_clean.trim_start_matches("./").to_ascii_lowercase();
    let txt_lower = path.to_ascii_lowercase();
    let pat_bytes = pat_lower.as_bytes();
    let txt_bytes = txt_lower.as_bytes();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;
    let mut star_double = false;

    while ti < txt_bytes.len() {
        if pi < pat_bytes.len() && pat_bytes[pi] == b'*' {
            if pi + 1 < pat_bytes.len() && pat_bytes[pi + 1] == b'*' {
                pi += 2;
                // Swallow optional `/` immediately following `**` so `a/**/b` matches `a/b`.
                if pi < pat_bytes.len() && pat_bytes[pi] == b'/' {
                    pi += 1;
                }
                star_pi = Some(pi);
                star_ti = ti;
                star_double = true;
            } else {
                pi += 1;
                star_pi = Some(pi);
                star_ti = ti;
                star_double = false;
            }
        } else if pi < pat_bytes.len()
            && (pat_bytes[pi] == txt_bytes[ti] || (pat_bytes[pi] == b'?' && txt_bytes[ti] != b'/'))
        {
            pi += 1;
            ti += 1;
        } else if let Some(sp) = star_pi {
            if !star_double && txt_bytes[star_ti] == b'/' {
                return false;
            }
            star_ti += 1;
            ti = star_ti;
            pi = sp;
        } else {
            return false;
        }
    }

    while pi < pat_bytes.len() {
        if pat_bytes[pi] == b'*' {
            pi += 1;
            if pi < pat_bytes.len() && pat_bytes[pi] == b'/' {
                pi += 1;
            }
        } else {
            break;
        }
    }
    pi == pat_bytes.len()
}

/// Normalizes a tag by trimming whitespace, stripping leading `#`, and lowercasing (`DOC-008`).
#[must_use]
pub fn normalize_tag(raw: &str) -> String {
    raw.trim().trim_start_matches('#').to_ascii_lowercase()
}

/// Returns `true` if `tag` matches a denied tag exactly or as a nested child (`#secret` denies `#secret/sub`).
#[must_use]
pub fn is_tag_denied(denied_tags: &[String], tag: &str) -> bool {
    let candidate = normalize_tag(tag);
    if candidate.is_empty() {
        return false;
    }
    denied_tags.iter().any(|d| {
        let denied = normalize_tag(d);
        !denied.is_empty()
            && (candidate == denied
                || candidate
                    .strip_prefix(&denied)
                    .is_some_and(|rest| rest.starts_with('/')))
    })
}

/// Verifies file magic bytes match `kind` rather than trusting file extensions alone (`DOC-007`, `DOC-009`).
///
/// # Errors
///
/// Returns [`NgcErrorCode::InvalidArgument`] with `GAP_VALIDATION_ERROR` on mismatch.
pub fn verify_magic_bytes(kind: FileMagicKind, bytes: &[u8]) -> NgcResult<()> {
    let ok = match kind {
        FileMagicKind::OoxmlOrOdf => bytes.starts_with(b"PK\x03\x04"),
        FileMagicKind::Zip => {
            bytes.starts_with(b"PK\x03\x04")
                || bytes.starts_with(b"PK\x05\x06")
                || bytes.starts_with(b"PK\x07\x08")
        }
        FileMagicKind::Pdf => bytes.starts_with(b"%PDF-"),
        FileMagicKind::Png => bytes.starts_with(b"\x89PNG\r\n\x1a\n"),
        FileMagicKind::Jpeg => bytes.starts_with(b"\xff\xd8\xff"),
    };
    if !ok {
        return Err(error_with_gap_code(
            NgcErrorCode::InvalidArgument,
            "GAP_VALIDATION_ERROR",
            format!("magic bytes do not match expected {kind:?} container signature"),
        ));
    }
    Ok(())
}

/// Detects safe MIME type from leading magic bytes, falling back to `application/octet-stream`.
#[must_use]
pub fn detect_mime_from_magic(bytes: &[u8], rel_path: &str) -> &'static str {
    if bytes.starts_with(b"%PDF-") {
        return "application/pdf";
    }
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        return "image/png";
    }
    if bytes.starts_with(b"\xff\xd8\xff") {
        return "image/jpeg";
    }
    if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        return "image/gif";
    }
    if bytes.starts_with(b"PK\x03\x04") || bytes.starts_with(b"PK\x05\x06") {
        let lower = rel_path.to_ascii_lowercase();
        if lower.ends_with(".docx") {
            return "application/vnd.openxmlformats-officedocument.wordprocessingml.document";
        }
        if lower.ends_with(".xlsx") {
            return "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet";
        }
        if lower.ends_with(".pptx") {
            return "application/vnd.openxmlformats-officedocument.presentationml.presentation";
        }
        if lower.ends_with(".odt") {
            return "application/vnd.oasis.opendocument.text";
        }
        if lower.ends_with(".ods") {
            return "application/vnd.oasis.opendocument.spreadsheet";
        }
        if lower.ends_with(".odp") {
            return "application/vnd.oasis.opendocument.presentation";
        }
        return "application/zip";
    }
    if bytes.starts_with(b"OggS") {
        return "audio/ogg";
    }
    if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WAVE" {
        return "audio/wav";
    }
    if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        return "image/webp";
    }
    if bytes.starts_with(b"\x1f\x8b") {
        return "application/gzip";
    }
    if bytes.starts_with(b"\x7fELF") || bytes.starts_with(b"MZ") {
        return "application/octet-stream";
    }
    if std::str::from_utf8(bytes).is_ok() {
        let lower = rel_path.to_ascii_lowercase();
        if lower.ends_with(".html") || lower.ends_with(".htm") {
            return "text/html";
        }
        if lower.ends_with(".md") || lower.ends_with(".markdown") {
            return "text/markdown";
        }
        if lower.ends_with(".json") || lower.ends_with(".canvas") {
            return "application/json";
        }
        if lower.ends_with(".txt") || lower.ends_with(".rst") {
            return "text/plain";
        }
    }
    "application/octet-stream"
}

/// Returns `true` for VBA macro-bearing OOXML entry names (`vbaProject.bin`, `vbaData.xml`).
#[must_use]
pub fn is_macro_entry_name(entry_name: &str) -> bool {
    let lower = entry_name.to_ascii_lowercase();
    lower.ends_with("vbaproject.bin")
        || lower.ends_with("vbadata.xml")
        || lower.contains("/vba/")
        || lower.starts_with("vba/")
}

/// Returns `true` for macro-enabled Office file extensions (`.xlsm`, `.docm`, `.pptm`, etc.).
#[must_use]
pub fn is_macro_extension(rel_path: &str) -> bool {
    let lower = rel_path.to_ascii_lowercase();
    [
        ".xlsm", ".docm", ".pptm", ".xltm", ".dotm", ".potm", ".xlam",
    ]
    .iter()
    .any(|ext| lower.ends_with(ext))
}

/// Validates a ZIP archive's magic bytes, entry count, entry path safety, optional VBA macro ban,
/// declared uncompressed byte totals, and compression ratio (`DOC-007`).
///
/// # Errors
///
/// Returns [`NgcErrorCode::InvalidArgument`] or [`NgcErrorCode::ResourceExhausted`] on violations.
pub fn validate_zip_bytes(
    bytes: &[u8],
    magic: FileMagicKind,
    max_uncompressed_bytes: u64,
    max_zip_ratio: u32,
    max_entries: usize,
    block_macros: bool,
) -> NgcResult<Vec<ZipEntryMeta>> {
    verify_magic_bytes(magic, bytes)?;
    let mut archive = ZipArchive::new(Cursor::new(bytes)).map_err(|err| {
        error_with_gap_code(
            NgcErrorCode::InvalidArgument,
            "GAP_VALIDATION_ERROR",
            format!("invalid ZIP/OOXML archive: {err}"),
        )
    })?;
    if archive.len() > max_entries {
        return Err(error_with_gap_code(
            NgcErrorCode::ResourceExhausted,
            "GAP_RESPONSE_TOO_LARGE",
            format!(
                "ZIP entry count {} exceeds max_entries {max_entries}",
                archive.len()
            ),
        ));
    }

    let ratio_limit = u64::from(max_zip_ratio.max(1));
    let archive_compressed_floor = u64::try_from(bytes.len()).unwrap_or(u64::MAX).max(1);
    let mut total_uncompressed = 0u64;
    let mut entries = Vec::with_capacity(archive.len());

    for idx in 0..archive.len() {
        let file = archive.by_index(idx).map_err(|err| {
            error_with_gap_code(
                NgcErrorCode::InvalidArgument,
                "GAP_VALIDATION_ERROR",
                format!("corrupt ZIP entry at index {idx}: {err}"),
            )
        })?;
        let raw_name = file
            .name()
            .map_err(|err| {
                error_with_gap_code(
                    NgcErrorCode::InvalidArgument,
                    "GAP_VALIDATION_ERROR",
                    format!("invalid UTF-8 ZIP entry name at index {idx}: {err}"),
                )
            })?
            .into_owned();
        let is_dir = file.is_dir();
        let safe_name = ensure_safe_zip_entry_name(&raw_name)?;
        let is_macro = is_macro_entry_name(&safe_name);
        if block_macros && is_macro {
            return Err(forbidden(format!(
                "embedded VBA macro entry `{safe_name}` is blocked by policy"
            )));
        }
        let compressed = file.compressed_size();
        let uncompressed = file.size();
        total_uncompressed = total_uncompressed.saturating_add(uncompressed);
        if total_uncompressed > max_uncompressed_bytes {
            return Err(error_with_gap_code(
                NgcErrorCode::ResourceExhausted,
                "GAP_RESPONSE_TOO_LARGE",
                format!("ZIP total uncompressed size exceeds cap {max_uncompressed_bytes} bytes"),
            ));
        }
        // Check per-entry ratio (guarding against classic zip bombs even with small total bytes).
        if uncompressed > 0 {
            let denom = compressed.max(1);
            if uncompressed > denom.saturating_mul(ratio_limit) {
                return Err(error_with_gap_code(
                    NgcErrorCode::InvalidArgument,
                    "GAP_VALIDATION_ERROR",
                    format!(
                        "ZIP entry `{safe_name}` decompression ratio exceeds max_zip_ratio {max_zip_ratio}"
                    ),
                ));
            }
        }
        entries.push(ZipEntryMeta {
            name: safe_name,
            is_dir,
            compressed_size: compressed,
            uncompressed_size: uncompressed,
            is_macro,
        });
    }

    if total_uncompressed > archive_compressed_floor.saturating_mul(ratio_limit) {
        return Err(error_with_gap_code(
            NgcErrorCode::InvalidArgument,
            "GAP_VALIDATION_ERROR",
            format!("ZIP overall decompression ratio exceeds max_zip_ratio {max_zip_ratio}"),
        ));
    }

    Ok(entries)
}

fn ensure_safe_zip_entry_name(raw: &str) -> NgcResult<String> {
    if raw.is_empty()
        || raw.contains('\0')
        || raw.contains('\\')
        || raw.chars().any(char::is_control)
    {
        return Err(forbidden("unsafe ZIP entry name rejected"));
    }
    if raw.starts_with('/') {
        return Err(forbidden("absolute ZIP entry path rejected"));
    }
    let b = raw.as_bytes();
    if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        return Err(forbidden("drive-qualified ZIP entry path rejected"));
    }
    let trimmed = raw.trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(forbidden("empty ZIP entry path rejected"));
    }
    for seg in trimmed.split('/') {
        if seg == ".." {
            return Err(forbidden("ZIP entry path traversal (`..`) rejected"));
        }
    }
    Ok(raw.to_owned())
}

/// Reads a single ZIP entry with hard actual-decompressed byte & compression-ratio enforcement so
/// forged central-directory headers cannot bypass ZIP-bomb limits (`DOC-007`).
///
/// # Errors
///
/// Returns [`NgcErrorCode::InvalidArgument`] or [`NgcErrorCode::ResourceExhausted`] on overflow.
pub fn read_zip_entry_bounded(
    archive: &mut ZipArchive<Cursor<&[u8]>>,
    name: &str,
    max_entry_bytes: u64,
    max_zip_ratio: u32,
    running_total: &mut u64,
    max_total_bytes: u64,
) -> NgcResult<Vec<u8>> {
    let file = archive.by_name(name).map_err(|err| {
        NgcErrorInfo::new(
            NgcErrorCode::NotFound,
            format!("ZIP entry `{name}` missing: {err}"),
        )
    })?;
    let compressed = file.compressed_size().max(1);
    let ratio_cap = compressed.saturating_mul(u64::from(max_zip_ratio.max(1)));
    let remaining_total = max_total_bytes.saturating_sub(*running_total);
    let effective_cap = max_entry_bytes.min(ratio_cap).min(remaining_total);

    let mut out = Vec::new();
    let read_limit = effective_cap.saturating_add(1);
    file.take(read_limit).read_to_end(&mut out).map_err(|err| {
        error_with_gap_code(
            NgcErrorCode::InvalidArgument,
            "GAP_VALIDATION_ERROR",
            format!("failed reading ZIP entry `{name}`: {err}"),
        )
    })?;
    let actual = u64::try_from(out.len()).unwrap_or(u64::MAX);
    if actual > effective_cap {
        return Err(error_with_gap_code(
            NgcErrorCode::ResourceExhausted,
            "GAP_RESPONSE_TOO_LARGE",
            format!("ZIP entry `{name}` actual decompressed size exceeds bomb guard"),
        ));
    }
    *running_total = running_total.saturating_add(actual);
    Ok(out)
}

/// Rejects XML payloads containing `<!DOCTYPE`, `<!ENTITY`, DTD events, or non-predefined entity
/// references to block XXE and Billion Laughs expansion unconditionally (`DOC-007`).
///
/// # Errors
///
/// Returns [`NgcErrorCode::InvalidArgument`] with `GAP_VALIDATION_ERROR` on forbidden XML constructs.
pub fn reject_xxe_and_dtd(xml_bytes: &[u8]) -> NgcResult<()> {
    // Reject non-UTF-8 BOM encodings (e.g. UTF-16/UTF-32 DTD smuggling) before text scanning.
    if xml_bytes.starts_with(&[0xFF, 0xFE])
        || xml_bytes.starts_with(&[0xFE, 0xFF])
        || xml_bytes.starts_with(&[0x00, 0x00, 0xFE, 0xFF])
        || xml_bytes.starts_with(&[0xFF, 0xFE, 0x00, 0x00])
    {
        return Err(error_with_gap_code(
            NgcErrorCode::InvalidArgument,
            "GAP_VALIDATION_ERROR",
            "unsupported UTF-16/UTF-32 XML encoding rejected by XXE guard",
        ));
    }
    let text = std::str::from_utf8(xml_bytes).map_err(|_| {
        error_with_gap_code(
            NgcErrorCode::InvalidArgument,
            "GAP_VALIDATION_ERROR",
            "XML payload is not valid UTF-8",
        )
    })?;
    let upper = text.to_ascii_uppercase();
    if upper.contains("<!DOCTYPE") || upper.contains("<!ENTITY") {
        return Err(forbidden(
            "XML DOCTYPE/ENTITY declarations are forbidden (XXE guard)",
        ));
    }

    let mut reader = XmlReader::from_str(text);
    reader.config_mut().trim_text(false);
    loop {
        match reader.read_event() {
            Ok(XmlEvent::DocType(_)) => {
                return Err(forbidden("XML DOCTYPE event is forbidden (XXE guard)"));
            }
            Ok(XmlEvent::GeneralRef(ref r)) => {
                let raw = r.xml10_content();
                let is_builtin = matches!(raw.as_ref(), "amp" | "lt" | "gt" | "apos" | "quot")
                    || raw.starts_with('#');
                if !is_builtin {
                    return Err(forbidden(format!(
                        "XML custom entity reference `&{raw};` is forbidden (XXE guard)"
                    )));
                }
            }
            Ok(XmlEvent::Eof) => break,
            Ok(_) => {}
            Err(err) => {
                return Err(error_with_gap_code(
                    NgcErrorCode::InvalidArgument,
                    "GAP_VALIDATION_ERROR",
                    format!("malformed XML payload: {err}"),
                ));
            }
        }
    }
    Ok(())
}

/// Neutralizes Excel/Calc formula-injection payloads on untrusted (`T2`) cell string writes by
/// prefixing leading `=`, `+`, `-`, `@`, `\t`, or `\r` with a single quote (`'`).
#[must_use]
pub fn sanitize_formula_injection(value: &str, trust_tier: TrustTier) -> String {
    if trust_tier == TrustTier::T2
        && value
            .chars()
            .next()
            .is_some_and(|c| matches!(c, '=' | '+' | '-' | '@' | '\t' | '\r'))
    {
        let mut out = String::with_capacity(value.len() + 1);
        out.push('\'');
        out.push_str(value);
        out
    } else {
        value.to_owned()
    }
}

/// Strips zero-width and bidirectional override Unicode characters that can spoof spotlighting
/// boundaries (`SEC-083`).
#[must_use]
pub fn strip_hidden_unicode(raw: &str) -> String {
    raw.chars()
        .filter(|&c| {
            !matches!(
                c,
                '\u{200B}'..='\u{200F}'
                    | '\u{202A}'..='\u{202E}'
                    | '\u{2060}'..='\u{2064}'
                    | '\u{2066}'..='\u{2069}'
                    | '\u{FEFF}'
            )
        })
        .collect()
}

/// Neutralizes embedded `<gap:untrusted>` / `</gap:untrusted>` delimiter tags case-insensitively
/// so document text cannot break out of its spotlight envelope (`SEC-083`, `DOC-010`).
#[must_use]
pub fn neutralize_delimiter_tags(raw: &str) -> String {
    let cleaned = strip_hidden_unicode(raw);
    let bytes = cleaned.as_bytes();
    let mut out = String::with_capacity(cleaned.len());
    let mut cursor = 0usize;
    let mut flushed = 0usize;

    while cursor < bytes.len() {
        if bytes[cursor] == b'<'
            && let Some((consumed, is_closing, has_gt)) = match_untrusted_tag(&bytes[cursor..])
        {
            out.push_str(&cleaned[flushed..cursor]);
            if is_closing {
                out.push_str("[/gap:untrusted");
                if has_gt {
                    out.push(']');
                }
            } else {
                out.push_str("[gap:untrusted");
                if has_gt {
                    out.push('>');
                }
            }
            cursor += consumed;
            flushed = cursor;
            continue;
        }
        cursor += 1;
    }
    out.push_str(&cleaned[flushed..]);
    out
}

fn match_untrusted_tag(slice: &[u8]) -> Option<(usize, bool, bool)> {
    if slice.first() != Some(&b'<') {
        return None;
    }
    let mut i = 1usize;
    while i < slice.len() && (slice[i].is_ascii_whitespace() || slice[i].is_ascii_control()) {
        i += 1;
    }
    let is_closing = if i < slice.len() && slice[i] == b'/' {
        i += 1;
        while i < slice.len() && (slice[i].is_ascii_whitespace() || slice[i].is_ascii_control()) {
            i += 1;
        }
        true
    } else {
        false
    };
    let needle_prefix = b"gap";
    if slice.len().saturating_sub(i) < needle_prefix.len()
        || !slice[i..i + needle_prefix.len()].eq_ignore_ascii_case(needle_prefix)
    {
        return None;
    }
    i += needle_prefix.len();
    if i >= slice.len() || slice[i] != b':' {
        return None;
    }
    i += 1;
    let needle_name = b"untrusted";
    if slice.len().saturating_sub(i) < needle_name.len()
        || !slice[i..i + needle_name.len()].eq_ignore_ascii_case(needle_name)
    {
        return None;
    }
    i += needle_name.len();
    if i < slice.len() && slice[i].is_ascii_alphanumeric() {
        return None;
    }
    let mut has_gt = false;
    while i < slice.len() {
        if slice[i] == b'>' {
            has_gt = true;
            i += 1;
            break;
        }
        i += 1;
    }
    Some((i, is_closing, has_gt))
}

/// Wraps extracted document text in `<gap:untrusted source="..." trust="...">...</gap:untrusted>`
/// (`DOC-010`, `SEC-083`).
#[must_use]
pub fn spotlight_text(source: &str, trust_tier: TrustTier, raw: &str, enabled: bool) -> String {
    let cleaned_src = strip_hidden_unicode(source)
        .replace('"', "")
        .replace(['<', '>', '\n', '\r'], "");
    if !enabled {
        return strip_hidden_unicode(raw);
    }
    let neutralized = neutralize_delimiter_tags(raw);
    let tier = match trust_tier {
        TrustTier::T0 => "T0",
        TrustTier::T1 => "T1",
        TrustTier::T2 => "T2",
    };
    format!(
        "<gap:untrusted source=\"{cleaned_src}\" trust=\"{tier}\">\n{neutralized}\n</gap:untrusted>"
    )
}

/// Atomically writes `bytes` to `target` via a sibling temp file + `sync_all` + `rename` (`DOC-006`).
///
/// # Errors
///
/// Returns [`NgcErrorCode::Internal`] on filesystem I/O failure; always cleans up temp files on error.
pub fn atomic_write_sibling(target: &Path, bytes: &[u8]) -> NgcResult<()> {
    let parent = target.parent().ok_or_else(|| {
        NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            "write target has no parent directory",
        )
    })?;
    fs::create_dir_all(parent).map_err(|err| {
        NgcErrorInfo::new(
            NgcErrorCode::Internal,
            format!("cannot create parent directory: {err}"),
        )
    })?;
    let stem = target
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "doc".to_owned());
    let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let tmp_path = parent.join(format!(".{stem}.gap-tmp-{pid}-{seq}"));

    let write_res = (|| -> std::io::Result<()> {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp_path, target)?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(NgcErrorInfo::new(
            NgcErrorCode::Internal,
            format!("atomic write failed: {err}"),
        ));
    }
    Ok(())
}

/// Coerces JSON integer or integral IEEE-754 double (`google.protobuf.Struct` round-trip) to `i64`.
///
/// # Errors
///
/// Returns [`NgcErrorCode::InvalidArgument`] when non-numeric, fractional, or out of range.
pub fn coerce_i64(val: &JsonValue, field: &str) -> NgcResult<i64> {
    let Some(num) = val.as_number() else {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            format!("argument `{field}` must be an integer"),
        ));
    };
    if let Some(i) = num.as_i64() {
        return Ok(i);
    }
    if let Some(f) = num.as_f64()
        && f.is_finite()
        && f.fract() == 0.0
        && f >= (i64::MIN as f64)
        && f < (i64::MAX as f64)
    {
        return Ok(f as i64);
    }
    Err(NgcErrorInfo::new(
        NgcErrorCode::InvalidArgument,
        format!("argument `{field}` must be an exact integer"),
    ))
}

/// Coerces JSON integer or integral IEEE-754 double to `u64`.
///
/// # Errors
///
/// Returns [`NgcErrorCode::InvalidArgument`] when negative, fractional, or out of range.
pub fn coerce_u64(val: &JsonValue, field: &str) -> NgcResult<u64> {
    let Some(num) = val.as_number() else {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            format!("argument `{field}` must be a non-negative integer"),
        ));
    };
    if let Some(u) = num.as_u64() {
        return Ok(u);
    }
    if let Some(f) = num.as_f64()
        && f.is_finite()
        && f.fract() == 0.0
        && (0.0..18_446_744_073_709_551_616.0).contains(&f)
    {
        return Ok(f as u64);
    }
    Err(NgcErrorInfo::new(
        NgcErrorCode::InvalidArgument,
        format!("argument `{field}` must be a non-negative exact integer"),
    ))
}

/// Coerces JSON integer or integral IEEE-754 double to `u32`.
///
/// # Errors
///
/// Returns [`NgcErrorCode::InvalidArgument`] when negative, fractional, or `> u32::MAX`.
pub fn coerce_u32(val: &JsonValue, field: &str) -> NgcResult<u32> {
    let v = coerce_u64(val, field)?;
    u32::try_from(v).map_err(|_| {
        NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            format!("argument `{field}` exceeds u32::MAX"),
        )
    })
}

/// Coerces JSON number to finite `f64`.
///
/// # Errors
///
/// Returns [`NgcErrorCode::InvalidArgument`] when missing or non-finite.
pub fn coerce_f64(val: &JsonValue, field: &str) -> NgcResult<f64> {
    val.as_f64().filter(|f| f.is_finite()).ok_or_else(|| {
        NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            format!("argument `{field}` must be a finite number"),
        )
    })
}

/// Recursively normalizes exact integral IEEE-754 doubles (emitted by `google.protobuf.Struct`
/// round-trips) into JSON integer tokens so typed deserializers like [`gap_core::artifact::ArtifactRef`]
/// accept `17.0` for `u64`/`u32`/`i64` fields cleanly.
#[must_use]
pub fn normalize_struct_integers(val: JsonValue) -> JsonValue {
    match val {
        JsonValue::Number(num) => {
            if num.is_i64() || num.is_u64() {
                return JsonValue::Number(num);
            }
            if let Some(f) = num.as_f64()
                && f.is_finite()
                && f.fract() == 0.0
            {
                if (0.0..18_446_744_073_709_551_616.0).contains(&f) {
                    return JsonValue::from(f as u64);
                }
                if f >= (i64::MIN as f64) && f < 0.0 {
                    return JsonValue::from(f as i64);
                }
            }
            JsonValue::Number(num)
        }
        JsonValue::Array(items) => {
            JsonValue::Array(items.into_iter().map(normalize_struct_integers).collect())
        }
        JsonValue::Object(map) => JsonValue::Object(
            map.into_iter()
                .map(|(k, v)| (k, normalize_struct_integers(v)))
                .collect(),
        ),
        other => other,
    }
}

/// Reads a file safely into memory after enforcing `max_file_bytes` (`DOC-007`).
///
/// # Errors
///
/// Returns [`NgcErrorCode::ResourceExhausted`] when file length exceeds `max_file_bytes`.
pub fn read_file_bounded(canonical_path: &Path, max_file_bytes: u64) -> NgcResult<Vec<u8>> {
    let meta = fs::metadata(canonical_path).map_err(|err| {
        NgcErrorInfo::new(
            NgcErrorCode::NotFound,
            format!("cannot stat document: {err}"),
        )
    })?;
    if !meta.is_file() {
        return Err(error_with_gap_code(
            NgcErrorCode::InvalidArgument,
            "GAP_VALIDATION_ERROR",
            "target path is not a regular file",
        ));
    }
    if meta.len() > max_file_bytes {
        return Err(error_with_gap_code(
            NgcErrorCode::ResourceExhausted,
            "GAP_RESPONSE_TOO_LARGE",
            format!(
                "file size {} exceeds max_file_bytes {max_file_bytes}",
                meta.len()
            ),
        ));
    }
    let f = fs::File::open(canonical_path).map_err(|err| {
        NgcErrorInfo::new(
            NgcErrorCode::Internal,
            format!("cannot open document: {err}"),
        )
    })?;
    let mut out = Vec::with_capacity(usize::try_from(meta.len().min(4 * 1024 * 1024)).unwrap_or(0));
    f.take(max_file_bytes.saturating_add(1))
        .read_to_end(&mut out)
        .map_err(|err| {
            NgcErrorInfo::new(
                NgcErrorCode::Internal,
                format!("cannot read document: {err}"),
            )
        })?;
    if u64::try_from(out.len()).unwrap_or(u64::MAX) > max_file_bytes {
        return Err(error_with_gap_code(
            NgcErrorCode::ResourceExhausted,
            "GAP_RESPONSE_TOO_LARGE",
            format!("file grew beyond max_file_bytes {max_file_bytes} while reading"),
        ));
    }
    Ok(out)
}

/// Converts a canonical absolute path into a `file:///` URI (validated against `ArtifactRef`).
#[must_use]
pub fn path_to_file_uri(path: &Path) -> String {
    if let Ok(url) = url::Url::from_file_path(path) {
        return url.to_string();
    }
    let raw = path.to_string_lossy().replace('\\', "/");
    if raw.starts_with('/') {
        format!("file://{raw}")
    } else {
        format!("file:///{raw}")
    }
}
