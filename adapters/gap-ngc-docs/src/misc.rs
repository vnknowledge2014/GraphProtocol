//! Pure-Rust extractors for HTML, plain text / RST, safe ZIP manifest inspection (zero disk
//! extraction), and safe `ArtifactRef` metadata-only fallback for unknown binaries
//! (`DOC-002`, `DOC-007`, `DOC-009`, `DOC-010`).

use std::path::Path;

use gap_core::artifact::ArtifactRef;
use gap_core::snapshot::TrustTier;
use gap_ngc_sdk::connector::NgcResult;
use serde::{Deserialize, Serialize};

use crate::indexer::TextSpanData;

use crate::security::{
    FileMagicKind, ZipEntryMeta, blake3_hex, detect_mime_from_magic, path_to_file_uri,
    validate_zip_bytes,
};

/// Default TTL in seconds for generated metadata-only `ArtifactRef` envelopes (`MED-003`).
pub const DEFAULT_ARTIFACT_TTL_SECS: u64 = 3_600;

/// Hierarchical section extracted from `.html`, `.htm`, `.txt`, or `.rst` files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MiscSection {
    /// Heading depth (`1..=6`; `1` for top-level document section).
    pub level: u8,
    /// Section heading title.
    pub title: String,
    /// Extracted plain-text body content for this section.
    pub text: String,
    /// 1-based line and 0-based byte span.
    pub span: TextSpanData,
}

/// Parsed representation of an HTML or plain-text/RST file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedMiscDoc {
    /// Relative path inside `root_dir`.
    pub rel_path: String,
    /// Document title (HTML `<title>`, first heading, or filename).
    pub title: String,
    /// Ordered hierarchical sections.
    pub sections: Vec<MiscSection>,
}

/// Safe ZIP manifest listing (never extracts files to disk, `DOC-007`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZipManifest {
    /// Number of entries in the archive.
    pub entry_count: usize,
    /// Total declared uncompressed bytes across all entries.
    pub total_uncompressed_bytes: u64,
    /// Whether any VBA macro-bearing entry was detected.
    pub contains_macros: bool,
    /// Validated relative entry metadata.
    pub entries: Vec<ZipEntryMeta>,
}

/// Extracts document title and heading/section hierarchy from HTML without external parsers or
/// executing embedded `<script>`/`<style>` content.
#[must_use]
pub fn parse_html_sections(rel_path: &str, raw: &str) -> ParsedMiscDoc {
    let mut title = String::new();
    let mut sections: Vec<MiscSection> = Vec::new();
    let mut cur_level = 1u8;
    let mut cur_title = String::new();
    let mut cur_text = String::new();
    let mut cur_start_byte = 0usize;
    let mut cur_start_line = 1usize;

    let bytes = raw.as_bytes();
    let mut i = 0usize;
    let mut line = 1usize;
    let mut in_title = false;
    let mut in_heading: Option<u8> = None;
    let mut heading_buf = String::new();
    let mut skip_until_close: Option<&'static str> = None;

    while i < bytes.len() {
        if bytes[i] == b'<' {
            // HTML comment `<!-- ... -->`
            if bytes[i..].starts_with(b"<!--") {
                if let Some(end_rel) = find_subslice(&bytes[i + 4..], b"-->") {
                    line += count_newlines(&bytes[i..i + 4 + end_rel + 3]);
                    i += 4 + end_rel + 3;
                    continue;
                }
                break;
            }
            let Some(gt_rel) = bytes[i..].iter().position(|&b| b == b'>') else {
                break;
            };
            let tag_inner = &raw[i + 1..i + gt_rel];
            let tag_end = i + gt_rel + 1;
            let tag_lines = count_newlines(&bytes[i..tag_end]);
            let trimmed = tag_inner.trim();
            let (is_close, rest) = match trimmed.strip_prefix('/') {
                Some(r) => (true, r.trim()),
                None => (false, trimmed),
            };
            let name_end = rest
                .find(|c: char| c.is_ascii_whitespace() || c == '/')
                .unwrap_or(rest.len());
            let tag_name = rest[..name_end].to_ascii_lowercase();

            if let Some(expected_close) = skip_until_close {
                if is_close && tag_name == expected_close {
                    skip_until_close = None;
                }
                line += tag_lines;
                i = tag_end;
                continue;
            }

            if !is_close && (tag_name == "script" || tag_name == "style") {
                let self_closing = trimmed.ends_with('/');
                if !self_closing {
                    skip_until_close = Some(if tag_name == "script" {
                        "script"
                    } else {
                        "style"
                    });
                }
                line += tag_lines;
                i = tag_end;
                continue;
            }

            match tag_name.as_str() {
                "title" => {
                    in_title = !is_close;
                }
                "h1" | "h2" | "h3" | "h4" | "h5" | "h6" => {
                    let lvl = tag_name.as_bytes()[1].saturating_sub(b'0');
                    if !is_close {
                        flush_misc_section(
                            &mut sections,
                            cur_level,
                            &cur_title,
                            &cur_text,
                            cur_start_line,
                            line,
                            cur_start_byte,
                            i,
                        );
                        cur_level = lvl;
                        cur_title.clear();
                        cur_text.clear();
                        cur_start_line = line;
                        cur_start_byte = i;
                        in_heading = Some(lvl);
                        heading_buf.clear();
                    } else if in_heading == Some(lvl) {
                        cur_title = heading_buf.trim().to_owned();
                        if title.is_empty() && !cur_title.is_empty() {
                            title = cur_title.clone();
                        }
                        in_heading = None;
                    }
                }
                "p" | "div" | "li" | "br" | "tr" | "section" | "article"
                    if !cur_text.is_empty() && !cur_text.ends_with('\n') =>
                {
                    cur_text.push('\n');
                }
                _ => {}
            }
            line += tag_lines;
            i = tag_end;
            continue;
        }

        if skip_until_close.is_some() {
            if bytes[i] == b'\n' {
                line += 1;
            }
            i += 1;
            continue;
        }

        let next_lt = bytes[i..]
            .iter()
            .position(|&b| b == b'<')
            .map_or(bytes.len(), |p| i + p);
        let chunk = &raw[i..next_lt];
        line += count_newlines(&bytes[i..next_lt]);
        let decoded = decode_html_entities(chunk);
        let collapsed = normalize_inline_ws(&decoded);
        if !collapsed.is_empty() {
            if in_title {
                if !title.is_empty() {
                    title.push(' ');
                }
                title.push_str(&collapsed);
            } else if in_heading.is_some() {
                if !heading_buf.is_empty() {
                    heading_buf.push(' ');
                }
                heading_buf.push_str(&collapsed);
            } else {
                if !cur_text.is_empty() && !cur_text.ends_with([' ', '\n']) {
                    cur_text.push(' ');
                }
                cur_text.push_str(&collapsed);
            }
        }
        i = next_lt;
    }

    flush_misc_section(
        &mut sections,
        cur_level,
        &cur_title,
        &cur_text,
        cur_start_line,
        line.max(cur_start_line),
        cur_start_byte,
        raw.len(),
    );

    if title.is_empty() {
        title = filename_stem(rel_path);
    }
    if sections.is_empty() {
        sections.push(MiscSection {
            level: 1,
            title: title.clone(),
            text: String::new(),
            span: TextSpanData::new(1, line.max(1), 0, raw.len()),
        });
    }
    ParsedMiscDoc {
        rel_path: rel_path.to_owned(),
        title,
        sections,
    }
}

/// Extracts heading/section hierarchy from `.txt` or `.rst` files (supporting RST underline headings
/// with `===`, `---`, `~~~`, `^^^`, and plain paragraph fallback).
#[must_use]
pub fn parse_plain_text_sections(rel_path: &str, raw: &str) -> ParsedMiscDoc {
    let lines: Vec<&str> = raw.split('\n').collect();
    let mut line_starts = Vec::with_capacity(lines.len());
    let mut offset = 0usize;
    for l in &lines {
        line_starts.push(offset);
        offset += l.len() + 1;
    }

    let mut sections = Vec::new();
    let mut cur_level = 1u8;
    let mut cur_title = String::new();
    let mut cur_text = String::new();
    let mut cur_start_line = 1usize;
    let mut cur_start_byte = 0usize;
    let mut doc_title = String::new();

    let mut idx = 0usize;
    while idx < lines.len() {
        let line_clean = lines[idx].trim_end_matches('\r');
        // Detect RST underline heading: non-empty title followed by matching underline >= 3 chars.
        if !line_clean.trim().is_empty()
            && idx + 1 < lines.len()
            && let Some(lvl) =
                rst_underline_level(line_clean, lines[idx + 1].trim_end_matches('\r'))
        {
            flush_misc_section(
                &mut sections,
                cur_level,
                &cur_title,
                &cur_text,
                cur_start_line,
                idx.max(cur_start_line),
                cur_start_byte,
                line_starts[idx],
            );
            cur_level = lvl;
            cur_title = line_clean.trim().to_owned();
            if doc_title.is_empty() {
                doc_title = cur_title.clone();
            }
            cur_text.clear();
            cur_start_line = idx + 1;
            cur_start_byte = line_starts[idx];
            idx += 2;
            continue;
        }
        if !cur_text.is_empty() {
            cur_text.push('\n');
        }
        cur_text.push_str(line_clean);
        idx += 1;
    }

    flush_misc_section(
        &mut sections,
        cur_level,
        &cur_title,
        &cur_text,
        cur_start_line,
        lines.len().max(cur_start_line),
        cur_start_byte,
        raw.len(),
    );
    if doc_title.is_empty() {
        doc_title = filename_stem(rel_path);
    }
    if sections.is_empty() {
        sections.push(MiscSection {
            level: 1,
            title: doc_title.clone(),
            text: raw.trim().to_owned(),
            span: TextSpanData::new(1, lines.len().max(1), 0, raw.len()),
        });
    }
    ParsedMiscDoc {
        rel_path: rel_path.to_owned(),
        title: doc_title,
        sections,
    }
}

/// Inspects a `.zip` archive safely without extracting any entry to disk (`DOC-007`).
///
/// # Errors
///
/// Returns an error on magic-byte mismatch, ZIP bomb ratio/byte overflow, or path traversal entries.
pub fn list_zip_manifest(
    bytes: &[u8],
    max_uncompressed_bytes: u64,
    max_zip_ratio: u32,
    max_entries: usize,
    block_macros: bool,
) -> NgcResult<ZipManifest> {
    let entries = validate_zip_bytes(
        bytes,
        FileMagicKind::Zip,
        max_uncompressed_bytes,
        max_zip_ratio,
        max_entries,
        block_macros,
    )?;
    let total_uncompressed_bytes = entries
        .iter()
        .fold(0u64, |acc, e| acc.saturating_add(e.uncompressed_size));
    let contains_macros = entries.iter().any(|e| e.is_macro);
    Ok(ZipManifest {
        entry_count: entries.len(),
        total_uncompressed_bytes,
        contains_macros,
        entries,
    })
}

/// Builds a safe metadata-only [`ArtifactRef`] fallback for unknown binary files using magic-byte
/// MIME detection, `BLAKE3` digest, and exact `byte_size`.
#[must_use]
pub fn unknown_binary_artifact(
    rel_path: &str,
    canonical_path: &Path,
    bytes: &[u8],
    trust_tier: TrustTier,
) -> ArtifactRef {
    let digest = blake3_hex(bytes);
    let prefix = &digest[..16];
    let mime_type = detect_mime_from_magic(bytes, rel_path).to_owned();
    ArtifactRef {
        artifact_id: format!("doc-bin-{prefix}"),
        uri: path_to_file_uri(canonical_path),
        mime_type,
        byte_size: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
        blake3_digest: digest,
        duration_ms: None,
        width: None,
        height: None,
        fps: None,
        ttl_secs: DEFAULT_ARTIFACT_TTL_SECS,
        trust_tier,
    }
}

#[allow(clippy::too_many_arguments)]
fn flush_misc_section(
    out: &mut Vec<MiscSection>,
    level: u8,
    title: &str,
    text: &str,
    start_line: usize,
    end_line: usize,
    start_byte: usize,
    end_byte: usize,
) {
    let t = title.trim();
    let body = text.trim();
    if t.is_empty() && body.is_empty() {
        return;
    }
    out.push(MiscSection {
        level,
        title: if t.is_empty() {
            "Section".to_owned()
        } else {
            t.to_owned()
        },
        text: body.to_owned(),
        span: TextSpanData::new(start_line, end_line.max(start_line), start_byte, end_byte),
    });
}

fn rst_underline_level(title: &str, underline: &str) -> Option<u8> {
    let trimmed = underline.trim();
    if trimmed.len() < 3 || trimmed.len() < title.trim().len() {
        return None;
    }
    let first = trimmed.chars().next()?;
    let lvl = match first {
        '=' => 1,
        '-' => 2,
        '~' => 3,
        '^' => 4,
        _ => return None,
    };
    if trimmed.chars().all(|c| c == first) {
        Some(lvl)
    } else {
        None
    }
}

fn decode_html_entities(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        if let Some(semi) = after.find(';').filter(|&p| p <= 12) {
            let ent = &after[..semi];
            let decoded = match ent {
                "amp" => Some('&'),
                "lt" => Some('<'),
                "gt" => Some('>'),
                "quot" => Some('"'),
                "apos" | "#39" => Some('\''),
                "nbsp" => Some(' '),
                s if s.starts_with("#x") || s.starts_with("#X") => u32::from_str_radix(&s[2..], 16)
                    .ok()
                    .and_then(char::from_u32),
                s if s.starts_with('#') => s[1..].parse::<u32>().ok().and_then(char::from_u32),
                _ => None,
            };
            if let Some(ch) = decoded {
                out.push(ch);
                rest = &after[semi + 1..];
                continue;
            }
        }
        out.push('&');
        rest = after;
    }
    out.push_str(rest);
    out
}

fn normalize_inline_ws(raw: &str) -> String {
    raw.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn count_newlines(bytes: &[u8]) -> usize {
    bytes.iter().filter(|&&b| b == b'\n').count()
}

fn filename_stem(rel_path: &str) -> String {
    Path::new(rel_path)
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| rel_path.to_owned())
}
