//! Artifact integrity, magic-byte MIME detection, canonical workspace confinement,
//! spotlighting, and tenant-scoped TTL registry (`MED-001`..`MED-003`, `MED-008`, `INV-09`, `SEC-083`).

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Component, Path, PathBuf};

use gap_core::artifact::{ArtifactRef, validate_artifact_uri};
use gap_core::snapshot::TrustTier;
use gap_sec::authn::crypto::{Blake3Hasher, ct_eq, hex_encode};
use serde::{Deserialize, Serialize};

use crate::error::MediaError;

/// Default maximum single media artifact payload size allowed during verification (`512 MiB`).
pub const DEFAULT_MAX_ARTIFACT_BYTES: u64 = 512 * 1024 * 1024;

/// Default maximum number of artifacts retained per tenant in [`TenantArtifactRegistry`].
pub const DEFAULT_MAX_ARTIFACTS_PER_TENANT: usize = 4_096;

/// Bounded buffer size for streaming `BLAKE3` hashing.
const HASH_CHUNK_BYTES: usize = 64 * 1024;

/// Header window read for magic-byte sniffing.
const MAGIC_HEADER_BYTES: usize = 4 * 1024;

/// Maximum JSON/SVG/SRT text payload size inspected directly in memory (`16 MiB`).
const MAX_TEXT_INSPECT_BYTES: u64 = 16 * 1024 * 1024;

/// Verified artifact summary returned by [`verify_artifact_file`] (`MED-001`..`MED-003`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedArtifact {
    /// Verified artifact identifier.
    pub artifact_id: String,
    /// Canonical filesystem path inside the confined workspace.
    pub canonical_path: PathBuf,
    /// Exact payload byte size verified on disk.
    pub byte_size: u64,
    /// Verified lowercase 64-hex `BLAKE3` digest.
    pub blake3_digest: String,
    /// Claimed MIME type from [`ArtifactRef::mime_type`].
    pub claimed_mime: String,
    /// Detected MIME type from magic bytes / structural inspection.
    pub detected_mime: String,
    /// Whether integrity, containment, TTL, MIME, and extension checks all passed.
    pub verified: bool,
}

/// Stored tenant-scoped artifact metadata entry (`MED-003`, `INV-09`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StoredArtifact {
    /// Artifact reference envelope.
    pub artifact_ref: ArtifactRef,
    /// Unix epoch seconds when the artifact was registered.
    pub created_at_unix_secs: u64,
}

impl StoredArtifact {
    /// Returns `true` if `now_unix_secs` has reached or passed the artifact's TTL deadline (`MED-003`).
    #[must_use]
    pub const fn is_expired(&self, now_unix_secs: u64) -> bool {
        let expires_at = self
            .created_at_unix_secs
            .saturating_add(self.artifact_ref.ttl_secs);
        now_unix_secs >= expires_at
    }
}

/// Tenant-scoped artifact registry enforcing `TenantId` isolation and `ttl_secs` expiry (`MED-003`, `INV-09`).
#[derive(Debug, Clone)]
pub struct TenantArtifactRegistry {
    max_per_tenant: usize,
    entries: BTreeMap<String, BTreeMap<String, StoredArtifact>>,
}

impl Default for TenantArtifactRegistry {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_ARTIFACTS_PER_TENANT)
    }
}

impl TenantArtifactRegistry {
    /// Creates a new registry bounded to `max_per_tenant` entries per tenant.
    #[must_use]
    pub fn new(max_per_tenant: usize) -> Self {
        Self {
            max_per_tenant: max_per_tenant.max(1),
            entries: BTreeMap::new(),
        }
    }

    /// Validates and stores an [`ArtifactRef`] scoped under `tenant_id` (`INV-09`).
    ///
    /// # Errors
    ///
    /// Returns [`MediaError`] if `tenant_id` is empty, `artifact` fails validation, or capacity is full.
    pub fn insert(
        &mut self,
        tenant_id: &str,
        artifact: ArtifactRef,
        created_at_unix_secs: u64,
        now_unix_secs: u64,
    ) -> Result<(), MediaError> {
        require_tenant_id(tenant_id)?;
        artifact.validate()?;
        let bucket = self.entries.entry(tenant_id.to_owned()).or_default();
        bucket.retain(|_, v| !v.is_expired(now_unix_secs));
        if !bucket.contains_key(&artifact.artifact_id) && bucket.len() >= self.max_per_tenant {
            return Err(MediaError::BudgetExceeded(format!(
                "tenant artifact registry reached limit ({})",
                self.max_per_tenant
            )));
        }
        let id = artifact.artifact_id.clone();
        bucket.insert(
            id,
            StoredArtifact {
                artifact_ref: artifact,
                created_at_unix_secs,
            },
        );
        Ok(())
    }

    /// Looks up a non-expired artifact strictly inside `tenant_id` (`MED-003`, `INV-09`).
    ///
    /// # Errors
    ///
    /// Returns [`MediaError::NotFound`] if absent, belongs to another tenant, or has expired.
    pub fn get(
        &self,
        tenant_id: &str,
        artifact_id: &str,
        now_unix_secs: u64,
    ) -> Result<StoredArtifact, MediaError> {
        require_tenant_id(tenant_id)?;
        let Some(entry) = self
            .entries
            .get(tenant_id)
            .and_then(|bucket| bucket.get(artifact_id))
        else {
            return Err(MediaError::NotFound(format!(
                "artifact `{artifact_id}` not found"
            )));
        };
        if entry.is_expired(now_unix_secs) {
            return Err(MediaError::Forbidden(format!(
                "artifact `{artifact_id}` expired (MED-003)"
            )));
        }
        Ok(entry.clone())
    }
}

fn require_tenant_id(tenant_id: &str) -> Result<(), MediaError> {
    if tenant_id.trim().is_empty() || tenant_id.chars().any(char::is_control) {
        return Err(MediaError::Validation(
            "tenant_id must be non-empty without control characters (INV-09)".to_owned(),
        ));
    }
    Ok(())
}

/// Strips zero-width / bidirectional override characters before spotlight escaping (`SEC-083`).
fn strip_hidden_unicode(raw: &str) -> String {
    raw.chars()
        .filter(|&ch| {
            !matches!(
                ch,
                '\u{200B}'..='\u{200F}'
                    | '\u{202A}'..='\u{202E}'
                    | '\u{2060}'..='\u{2069}'
                    | '\u{FEFF}'
            )
        })
        .collect()
}

/// Escapes case-insensitive, whitespace-tolerant `<gap:untrusted` and `</gap:untrusted` tags
/// after stripping hidden zero-width/bidi characters (`M4`, `SEC-083`).
#[must_use]
pub fn escape_spotlight_tags(raw: &str) -> String {
    const TAG_NAME: &[u8] = b"gap:untrusted";

    let cleaned = strip_hidden_unicode(raw);
    let bytes = cleaned.as_bytes();
    let mut out = String::with_capacity(cleaned.len());
    let mut cursor = 0_usize;
    let mut last_flushed = 0_usize;

    while cursor < bytes.len() {
        if bytes[cursor] == b'<' {
            let mut probe = cursor + 1;
            while probe < bytes.len() && bytes[probe].is_ascii_whitespace() {
                probe += 1;
            }
            if probe < bytes.len() && bytes[probe] == b'/' {
                probe += 1;
                while probe < bytes.len() && bytes[probe].is_ascii_whitespace() {
                    probe += 1;
                }
            }
            let tail = &bytes[probe..];
            if tail.len() >= TAG_NAME.len() && tail[..TAG_NAME.len()].eq_ignore_ascii_case(TAG_NAME)
            {
                out.push_str(&cleaned[last_flushed..cursor]);
                out.push_str("\\u003c");
                cursor += 1;
                last_flushed = cursor;
                continue;
            }
        }
        cursor += 1;
    }
    if last_flushed < cleaned.len() {
        out.push_str(&cleaned[last_flushed..]);
    }
    out
}

/// Wraps untrusted media metadata/captions with `<gap:untrusted source="...">...</gap:untrusted>`
/// when `trust != T0` (`MED-008`, `SEC-083`).
#[must_use]
pub fn spotlight_text(trust: TrustTier, source: &str, text: &str) -> String {
    match trust {
        TrustTier::T0 => text.to_owned(),
        TrustTier::T1 | TrustTier::T2 => {
            let escaped_source = source
                .replace('&', "&amp;")
                .replace('"', "&quot;")
                .replace('<', "&lt;")
                .replace('>', "&gt;");
            let escaped_body = escape_spotlight_tags(text);
            format!("<gap:untrusted source=\"{escaped_source}\">{escaped_body}</gap:untrusted>")
        }
    }
}

/// Canonicalizes `workspace_root`, ensuring it exists and is a directory (`MED-002`, `MED-007`).
///
/// # Errors
///
/// Returns [`MediaError::Validation`] if the root path is missing or not a directory.
pub fn canonicalize_workspace_root(workspace_root: &Path) -> Result<PathBuf, MediaError> {
    let canonical = fs::canonicalize(workspace_root).map_err(|err| {
        MediaError::Validation(format!(
            "media workspace directory `{}` is invalid: {err}",
            workspace_root.display()
        ))
    })?;
    if !canonical.is_dir() {
        return Err(MediaError::Validation(format!(
            "media workspace path `{}` is not a directory",
            workspace_root.display()
        )));
    }
    Ok(canonical)
}

/// Resolves an `artifact://` URI, `file:///` URI, or safe relative path strictly inside
/// `canonical_workspace`, rejecting path traversal, forbidden schemes, and symlink escapes (`MED-002`, `SEC-070`).
///
/// # Errors
///
/// Returns [`MediaError::Forbidden`] on unsafe URI/scheme/traversal/symlink escape or
/// [`MediaError::NotFound`] if `must_exist` is true and the file does not exist.
pub fn resolve_contained_path(
    canonical_workspace: &Path,
    uri_or_rel: &str,
    must_exist: bool,
) -> Result<PathBuf, MediaError> {
    if uri_or_rel.is_empty()
        || uri_or_rel.bytes().any(|b| b == 0)
        || uri_or_rel.chars().any(char::is_control)
    {
        return Err(MediaError::Forbidden(
            "artifact path/URI must be non-empty without NUL or control chars".to_owned(),
        ));
    }

    let candidate = if uri_or_rel.contains("://")
        || uri_or_rel.to_ascii_lowercase().starts_with("data:")
        || uri_or_rel.to_ascii_lowercase().starts_with("javascript:")
        || uri_or_rel.to_ascii_lowercase().starts_with("about:")
        || uri_or_rel.to_ascii_lowercase().starts_with("blob:")
    {
        validate_artifact_uri(uri_or_rel)?;
        let lower = uri_or_rel.to_ascii_lowercase();
        if lower.starts_with("file:///") {
            let abs_tail = &uri_or_rel["file:///".len()..];
            PathBuf::from(format!("/{abs_tail}"))
        } else if lower.starts_with("artifact://") {
            let rel_tail = &uri_or_rel["artifact://".len()..];
            if rel_tail.starts_with('/') || rel_tail.contains('\\') {
                return Err(MediaError::Forbidden(
                    "artifact:// path must be relative without backslashes".to_owned(),
                ));
            }
            canonical_workspace.join(rel_tail)
        } else {
            return Err(MediaError::Forbidden(
                "remote https:// URIs cannot be resolved as local workspace paths".to_owned(),
            ));
        }
    } else {
        if uri_or_rel.starts_with('/') || uri_or_rel.contains('\\') {
            return Err(MediaError::Forbidden(
                "relative workspace path must not start with `/` or contain `\\`".to_owned(),
            ));
        }
        canonical_workspace.join(uri_or_rel)
    };

    for comp in candidate.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(MediaError::Forbidden(
                "path traversal (`..`) is forbidden inside media workspace (MED-002)".to_owned(),
            ));
        }
    }

    if must_exist {
        let symlink_meta = fs::symlink_metadata(&candidate).map_err(|err| {
            if err.kind() == std::io::ErrorKind::NotFound {
                MediaError::NotFound(format!("artifact file not found: `{uri_or_rel}`"))
            } else {
                MediaError::Forbidden(format!("cannot inspect artifact path: {err}"))
            }
        })?;
        if symlink_meta.file_type().is_symlink() {
            // Check canonical destination strictly stays inside workspace AND forbid dangling escapes.
            let target = fs::canonicalize(&candidate).map_err(|_| {
                MediaError::Forbidden(
                    "dangling or inaccessible symlink rejected (MED-002)".to_owned(),
                )
            })?;
            if !target.starts_with(canonical_workspace) {
                return Err(MediaError::Forbidden(
                    "symlink escapes media workspace boundary (MED-002)".to_owned(),
                ));
            }
        }
        let canonical = fs::canonicalize(&candidate).map_err(|err| {
            if err.kind() == std::io::ErrorKind::NotFound {
                MediaError::NotFound(format!("artifact file not found: `{uri_or_rel}`"))
            } else {
                MediaError::Forbidden(format!("cannot canonicalize artifact path: {err}"))
            }
        })?;
        if !canonical.starts_with(canonical_workspace) {
            return Err(MediaError::Forbidden(
                "resolved artifact path escapes media workspace boundary (MED-002)".to_owned(),
            ));
        }
        let meta = fs::metadata(&canonical)
            .map_err(|err| MediaError::Internal(format!("stat failed: {err}")))?;
        if !meta.is_file() {
            return Err(MediaError::Forbidden(
                "artifact target must be a regular file".to_owned(),
            ));
        }
        Ok(canonical)
    } else {
        let file_name = candidate.file_name().ok_or_else(|| {
            MediaError::Forbidden("output path must include a valid file name".to_owned())
        })?;
        let parent = candidate.parent().ok_or_else(|| {
            MediaError::Forbidden("output path must have a parent directory".to_owned())
        })?;
        let canonical_parent = if parent.exists() {
            fs::canonicalize(parent).map_err(|err| {
                MediaError::Forbidden(format!("cannot canonicalize output directory: {err}"))
            })?
        } else {
            // Walk up to deepest existing ancestor and reject any symlink escape.
            let mut ancestor = parent;
            let mut missing_suffix = Vec::new();
            while !ancestor.exists() {
                if let Some(name) = ancestor.file_name() {
                    missing_suffix.push(name.to_os_string());
                }
                ancestor = ancestor.parent().ok_or_else(|| {
                    MediaError::Forbidden("output path escapes media workspace".to_owned())
                })?;
            }
            let mut resolved = fs::canonicalize(ancestor).map_err(|err| {
                MediaError::Forbidden(format!("cannot canonicalize workspace ancestor: {err}"))
            })?;
            if !resolved.starts_with(canonical_workspace) {
                return Err(MediaError::Forbidden(
                    "output directory escapes media workspace boundary (MED-002)".to_owned(),
                ));
            }
            for seg in missing_suffix.into_iter().rev() {
                resolved.push(seg);
            }
            resolved
        };
        if !canonical_parent.starts_with(canonical_workspace) {
            return Err(MediaError::Forbidden(
                "output directory escapes media workspace boundary (MED-002)".to_owned(),
            ));
        }
        let target = canonical_parent.join(file_name);
        if let Ok(meta) = fs::symlink_metadata(&target)
            && meta.file_type().is_symlink()
        {
            return Err(MediaError::Forbidden(
                "refusing to write through a symlink inside media workspace (MED-002)".to_owned(),
            ));
        }
        Ok(target)
    }
}

/// Returns `true` if `header` begins with a recognized native executable or script signature.
fn looks_like_executable(header: &[u8]) -> bool {
    if header.starts_with(b"\x7fELF") || header.starts_with(b"MZ") || header.starts_with(b"#!") {
        return true;
    }
    if header.len() >= 4 {
        let m4 = [header[0], header[1], header[2], header[3]];
        if matches!(
            m4,
            [0xFE, 0xED, 0xFA, 0xCE]
                | [0xFE, 0xED, 0xFA, 0xCF]
                | [0xCE, 0xFA, 0xED, 0xFE]
                | [0xCF, 0xFA, 0xED, 0xFE]
                | [0xCA, 0xFE, 0xBA, 0xBE]
        ) {
            return true;
        }
    }
    false
}

/// Detects MIME type strictly from magic bytes / structured headers (`MED-001`, `MED-007`).
///
/// Rejects executable payloads (`ELF`, `Mach-O`, `PE`, `#!`) by returning `None`.
#[must_use]
pub fn detect_mime_from_bytes(header: &[u8]) -> Option<&'static str> {
    if header.is_empty() || looks_like_executable(header) {
        return None;
    }
    // PNG: 89 50 4E 47 0D 0A 1A 0A
    if header.starts_with(&[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]) {
        return Some("image/png");
    }
    // JPEG: FF D8 FF
    if header.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return Some("image/jpeg");
    }
    // RIFF containers: WebP or WAV
    if header.len() >= 12 && &header[0..4] == b"RIFF" {
        if &header[8..12] == b"WEBP" {
            return Some("image/webp");
        }
        if &header[8..12] == b"WAVE" {
            return Some("audio/wav");
        }
    }
    // ISO BMFF (MP4 / MOV / M4A / AVIF): offset 4..8 == "ftyp"
    if header.len() >= 12 && &header[4..8] == b"ftyp" {
        let brand = &header[8..12];
        if brand == b"qt  " {
            return Some("video/quicktime");
        }
        if brand == b"M4A " || brand == b"M4B " {
            return Some("audio/mp4");
        }
        if brand == b"avif" || brand == b"avis" {
            return Some("image/avif");
        }
        return Some("video/mp4");
    }
    // Matroska / WebM EBML header: 1A 45 DF A3
    if header.starts_with(&[0x1A, 0x45, 0xDF, 0xA3]) {
        let scan_end = header.len().min(256);
        let window = &header[..scan_end];
        if contains_ascii_case_insensitive(window, b"webm") {
            return Some("video/webm");
        }
        return Some("video/x-matroska");
    }
    // MP3: ID3 tag or valid MPEG audio frame sync (excluding invalid version 01 & layer 00)
    if header.starts_with(b"ID3") {
        return Some("audio/mpeg");
    }
    if header.len() >= 2
        && header[0] == 0xFF
        && (header[1] & 0xE0) == 0xE0
        && (header[1] & 0x18) != 0x08
        && (header[1] & 0x06) != 0x00
    {
        return Some("audio/mpeg");
    }
    // Text-based structured formats: SVG, JSON, SRT
    let text = std::str::from_utf8(header).ok()?;
    let trimmed = text.trim_start_matches('\u{feff}').trim_start();
    if looks_like_svg(trimmed) {
        return Some("image/svg+xml");
    }
    if looks_like_srt(trimmed) {
        return Some("application/x-subrip");
    }
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        return Some("application/json");
    }
    None
}

fn contains_ascii_case_insensitive(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    haystack
        .windows(needle.len())
        .any(|w| w.eq_ignore_ascii_case(needle))
}

fn looks_like_svg(trimmed: &str) -> bool {
    let body = if let Some(rest) = trimmed.strip_prefix("<?xml") {
        match rest.find("?>") {
            Some(pos) => rest[pos + 2..].trim_start(),
            None => return false,
        }
    } else {
        trimmed
    };
    let lower = body.to_ascii_lowercase();
    if !lower.starts_with("<svg") {
        return false;
    }
    lower
        .as_bytes()
        .get(4)
        .is_some_and(|b| b.is_ascii_whitespace() || *b == b'>')
}

fn looks_like_srt(trimmed: &str) -> bool {
    // Expect optional cue index followed by `HH:MM:SS,mmm --> HH:MM:SS,mmm`.
    let mut lines = trimmed.lines().map(str::trim).filter(|l| !l.is_empty());
    let Some(first) = lines.next() else {
        return false;
    };
    let timing_line = if first.bytes().all(|b| b.is_ascii_digit()) {
        match lines.next() {
            Some(next) => next,
            None => return false,
        }
    } else {
        first
    };
    let Some((start, end)) = timing_line.split_once("-->") else {
        return false;
    };
    is_srt_timestamp(start.trim()) && is_srt_timestamp(end.trim())
}

fn is_srt_timestamp(ts: &str) -> bool {
    // Strict `HH:MM:SS,mmm` (12 ASCII chars)
    let b = ts.as_bytes();
    b.len() == 12
        && b[0].is_ascii_digit()
        && b[1].is_ascii_digit()
        && b[2] == b':'
        && b[3].is_ascii_digit()
        && b[4].is_ascii_digit()
        && b[5] == b':'
        && b[6].is_ascii_digit()
        && b[7].is_ascii_digit()
        && (b[8] == b',' || b[8] == b'.')
        && b[9].is_ascii_digit()
        && b[10].is_ascii_digit()
        && b[11].is_ascii_digit()
}

/// Normalizes MIME type aliases (e.g. `audio/x-wav` -> `audio/wav`, `text/srt` -> `application/x-subrip`).
fn canonical_mime(mime: &str) -> String {
    match mime.trim().to_ascii_lowercase().as_str() {
        "audio/x-wav" | "audio/wave" | "audio/vnd.wave" => "audio/wav".to_owned(),
        "audio/mp3" | "audio/x-mp3" => "audio/mpeg".to_owned(),
        "text/srt" | "text/x-srt" | "application/x-subrip" => "application/x-subrip".to_owned(),
        "image/jpg" => "image/jpeg".to_owned(),
        "video/x-m4v" => "video/mp4".to_owned(),
        other => other.to_owned(),
    }
}

/// Returns `true` when `claimed` and `detected` MIME types agree (`MED-001`).
#[must_use]
pub fn mime_types_compatible(claimed: &str, detected: &str) -> bool {
    let c = canonical_mime(claimed);
    let d = canonical_mime(detected);
    if c == d {
        return true;
    }
    // Generic Matroska EBML container without explicit `webm` DocType is still rejected
    // for `video/mp4` / images, only allowed for `video/x-matroska`.
    false
}

/// Returns `true` when a file path's extension (if recognized) agrees with `detected_mime`
/// to prevent extension spoofing (e.g. `.mp4` containing PNG or `.png` containing WAV).
#[must_use]
pub fn mime_compatible_with_extension(path: &Path, detected_mime: &str) -> bool {
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return true;
    };
    let expected: Option<&[&str]> = match ext.to_ascii_lowercase().as_str() {
        "mp4" | "m4v" => Some(&["video/mp4"]),
        "mov" => Some(&["video/quicktime"]),
        "m4a" | "m4b" => Some(&["audio/mp4"]),
        "webm" => Some(&["video/webm"]),
        "mkv" => Some(&["video/x-matroska", "video/webm"]),
        "png" => Some(&["image/png"]),
        "jpg" | "jpeg" => Some(&["image/jpeg"]),
        "webp" => Some(&["image/webp"]),
        "avif" => Some(&["image/avif"]),
        "wav" => Some(&["audio/wav"]),
        "mp3" => Some(&["audio/mpeg"]),
        "svg" => Some(&["image/svg+xml"]),
        "json" | "otio" => Some(&["application/json"]),
        "srt" => Some(&["application/x-subrip"]),
        _ => None,
    };
    let Some(allowed) = expected else {
        return true;
    };
    let d = canonical_mime(detected_mime);
    allowed.iter().any(|candidate| *candidate == d)
}

/// Verifies an [`ArtifactRef`] against the confined workspace filesystem:
/// 1. Validates [`ArtifactRef`] fields and safe URI scheme (`MED-001`, `MED-002`).
/// 2. Checks TTL expiration fail-closed when timestamps are provided (`MED-003`).
/// 3. Resolves canonical path inside `canonical_workspace` (rejects `..` and symlink escapes).
/// 4. Verifies exact `byte_size` and enforces `max_bytes`.
/// 5. Streams file through `BLAKE3` and verifies constant-time match.
/// 6. Sniffs magic bytes (and parses full JSON when `application/json`) and rejects MIME or
///    extension spoofing.
///
/// # Errors
///
/// Returns [`MediaError`] on any validation, containment, TTL, digest, size, or spoofing failure.
pub fn verify_artifact_file(
    canonical_workspace: &Path,
    artifact: &ArtifactRef,
    max_bytes: u64,
    now_unix_secs: Option<u64>,
    created_at_unix_secs: Option<u64>,
) -> Result<VerifiedArtifact, MediaError> {
    artifact.validate()?;

    if let (Some(now), Some(created)) = (now_unix_secs, created_at_unix_secs) {
        let expires_at = created.saturating_add(artifact.ttl_secs);
        if now >= expires_at {
            return Err(MediaError::Forbidden(format!(
                "artifact `{}` expired (MED-003)",
                artifact.artifact_id
            )));
        }
    }

    let canonical_path = resolve_contained_path(canonical_workspace, &artifact.uri, true)?;
    let mut file = File::open(&canonical_path)
        .map_err(|err| MediaError::Internal(format!("failed to open artifact file: {err}")))?;
    let meta = file
        .metadata()
        .map_err(|err| MediaError::Internal(format!("failed to stat artifact file: {err}")))?;
    let actual_size = meta.len();
    if actual_size > max_bytes {
        return Err(MediaError::BudgetExceeded(format!(
            "artifact `{}` size {actual_size} exceeds limit {max_bytes}",
            artifact.artifact_id
        )));
    }
    if actual_size != artifact.byte_size {
        return Err(MediaError::IntegrityMismatch(format!(
            "byte_size mismatch for `{}`: expected {}, actual {actual_size}",
            artifact.artifact_id, artifact.byte_size
        )));
    }

    // Read magic-byte header window.
    let header_len = usize::try_from(actual_size.min(MAGIC_HEADER_BYTES as u64)).unwrap_or(0);
    let mut header = vec![0_u8; header_len];
    if header_len > 0 {
        file.read_exact(&mut header).map_err(|err| {
            MediaError::Internal(format!("failed to read artifact header: {err}"))
        })?;
    }
    file.seek(SeekFrom::Start(0))
        .map_err(|err| MediaError::Internal(format!("failed to rewind artifact file: {err}")))?;

    // Stream full file into BLAKE3 hasher.
    let mut hasher = Blake3Hasher::new();
    let mut buf = vec![0_u8; HASH_CHUNK_BYTES];
    let mut total_read = 0_u64;
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|err| MediaError::Internal(format!("failed to read artifact file: {err}")))?;
        if n == 0 {
            break;
        }
        total_read = total_read.saturating_add(n as u64);
        if total_read > max_bytes {
            return Err(MediaError::BudgetExceeded(format!(
                "artifact `{}` grew beyond limit {max_bytes} during read",
                artifact.artifact_id
            )));
        }
        hasher.update(&buf[..n]);
    }
    let digest_hex = hex_encode(&hasher.finalize());
    let expected_lower = artifact.blake3_digest.to_ascii_lowercase();
    if !ct_eq(digest_hex.as_bytes(), expected_lower.as_bytes()) {
        return Err(MediaError::IntegrityMismatch(format!(
            "BLAKE3 digest mismatch for `{}`",
            artifact.artifact_id
        )));
    }

    let detected_mime = detect_mime_from_bytes(&header).ok_or_else(|| {
        MediaError::IntegrityMismatch(format!(
            "unrecognized or forbidden file signature for `{}`",
            artifact.artifact_id
        ))
    })?;

    if !mime_types_compatible(&artifact.mime_type, detected_mime) {
        return Err(MediaError::IntegrityMismatch(format!(
            "MIME spoofing detected for `{}`: claimed `{}`, magic bytes indicate `{detected_mime}`",
            artifact.artifact_id, artifact.mime_type
        )));
    }
    if !mime_compatible_with_extension(&canonical_path, detected_mime) {
        return Err(MediaError::IntegrityMismatch(format!(
            "extension spoofing detected for `{}`: file extension does not match detected MIME `{detected_mime}`",
            artifact.artifact_id
        )));
    }

    // For JSON artifacts, verify the entire file parses as valid JSON.
    if detected_mime == "application/json" && actual_size <= MAX_TEXT_INSPECT_BYTES {
        file.seek(SeekFrom::Start(0)).map_err(|err| {
            MediaError::Internal(format!("failed to rewind JSON artifact: {err}"))
        })?;
        let mut raw = Vec::with_capacity(usize::try_from(actual_size).unwrap_or(0));
        file.read_to_end(&mut raw)
            .map_err(|err| MediaError::Internal(format!("failed to read JSON artifact: {err}")))?;
        let _: serde_json::Value = serde_json::from_slice(&raw).map_err(|err| {
            MediaError::IntegrityMismatch(format!(
                "invalid JSON content for `{}`: {err}",
                artifact.artifact_id
            ))
        })?;
    }

    Ok(VerifiedArtifact {
        artifact_id: artifact.artifact_id.clone(),
        canonical_path,
        byte_size: actual_size,
        blake3_digest: digest_hex,
        claimed_mime: artifact.mime_type.clone(),
        detected_mime: detected_mime.to_owned(),
        verified: true,
    })
}

/// Computes a validated [`ArtifactRef`] for a locally produced file strictly inside `canonical_workspace`.
///
/// # Errors
///
/// Returns [`MediaError`] if the file is outside the workspace, unrecognized, or exceeds `max_bytes`.
#[allow(clippy::too_many_arguments)]
pub fn compute_artifact_ref(
    canonical_workspace: &Path,
    artifact_id: String,
    file_path: &Path,
    claimed_mime: &str,
    duration_ms: Option<u64>,
    width: Option<u32>,
    height: Option<u32>,
    fps: Option<f64>,
    ttl_secs: u64,
    trust_tier: TrustTier,
    max_bytes: u64,
) -> Result<ArtifactRef, MediaError> {
    let canonical = fs::canonicalize(file_path)
        .map_err(|err| MediaError::NotFound(format!("produced artifact missing: {err}")))?;
    if !canonical.starts_with(canonical_workspace) {
        return Err(MediaError::Forbidden(
            "produced artifact escapes media workspace boundary (MED-002)".to_owned(),
        ));
    }
    let rel = canonical.strip_prefix(canonical_workspace).map_err(|_| {
        MediaError::Forbidden("failed to compute workspace-relative URI".to_owned())
    })?;
    let rel_str = rel
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join("/");
    let uri = format!("artifact://{rel_str}");

    let mut file = File::open(&canonical)
        .map_err(|err| MediaError::Internal(format!("failed to open produced artifact: {err}")))?;
    let byte_size = file
        .metadata()
        .map_err(|err| MediaError::Internal(format!("failed to stat produced artifact: {err}")))?
        .len();
    if byte_size > max_bytes {
        return Err(MediaError::BudgetExceeded(format!(
            "produced artifact `{artifact_id}` size {byte_size} exceeds limit {max_bytes}"
        )));
    }

    let mut hasher = Blake3Hasher::new();
    let mut buf = vec![0_u8; HASH_CHUNK_BYTES];
    loop {
        let n = file.read(&mut buf).map_err(|err| {
            MediaError::Internal(format!("failed to hash produced artifact: {err}"))
        })?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let blake3_digest = hex_encode(&hasher.finalize());

    let artifact_ref = ArtifactRef {
        artifact_id,
        uri,
        mime_type: claimed_mime.to_owned(),
        byte_size,
        blake3_digest,
        duration_ms,
        width,
        height,
        fps,
        ttl_secs,
        trust_tier,
    };
    let _ = verify_artifact_file(canonical_workspace, &artifact_ref, max_bytes, None, None)?;
    Ok(artifact_ref)
}
