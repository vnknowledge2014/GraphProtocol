//! Two-tier pure-Rust PDF extraction via `lopdf 0.48.0` (`DOC-004`, `DOC-007`, `DOC-009`, `DOC-010`).
//!
//! - **Tier 1 (in-process, zero ML, zero shell):** extracts document metadata, bookmarks/outline
//!   tree, page count, per-page text blocks, and line/page spans.
//! - **Tier 2 (scanned/low-text detection):** computes `text_density` per page; pages below
//!   `min_text_density` are marked `needs_ocr = true` and carry a `page_artifact_ref: ArtifactRef`
//!   pointing to the source PDF digest/URI and page range so an external OCR/Vision peer handles
//!   only scanned pages.

use std::collections::BTreeMap;
use std::path::Path;

use gap_core::artifact::ArtifactRef;
use gap_core::error::NgcErrorCode;
use gap_core::snapshot::TrustTier;
use gap_ngc_sdk::connector::NgcResult;
use lopdf::{Document, Object, ObjectId};
use serde::{Deserialize, Serialize};

use crate::misc::DEFAULT_ARTIFACT_TTL_SECS;
use crate::security::{
    FileMagicKind, blake3_hex, error_with_gap_code, path_to_file_uri, verify_magic_bytes,
};

/// Default minimum non-whitespace chars per square inch before a page is flagged `needs_ocr`.
pub const DEFAULT_MIN_PDF_TEXT_DENSITY: f64 = 0.10;

/// Default maximum decompressed bytes allowed per PDF page stream (`DOC-007`).
pub const DEFAULT_MAX_PDF_PAGE_BYTES: usize = 4 * 1024 * 1024;

/// Default US Letter area in square inches (`8.5 * 11.0`) when `/MediaBox` is omitted.
const DEFAULT_PAGE_AREA_SQ_IN: f64 = 93.5;

/// Extraction knobs for [`extract_pdf`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PdfExtractOptions {
    /// Minimum non-whitespace chars per square inch to treat a page as text-native.
    pub min_text_density: f64,
    /// Maximum decompressed bytes per page stream extraction.
    pub max_page_bytes: usize,
    /// Trust tier assigned to emitted [`ArtifactRef`] envelopes.
    pub trust_tier: TrustTier,
}

impl Default for PdfExtractOptions {
    fn default() -> Self {
        Self {
            min_text_density: DEFAULT_MIN_PDF_TEXT_DENSITY,
            max_page_bytes: DEFAULT_MAX_PDF_PAGE_BYTES,
            trust_tier: TrustTier::T1,
        }
    }
}

/// Bookmark/outline entry extracted from a PDF catalog (`DOC-004`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PdfBookmark {
    /// 1-based outline nesting level.
    pub level: usize,
    /// Bookmark display title.
    pub title: String,
    /// 1-based target page number.
    pub page: u32,
}

/// Per-page extraction result with scanned-page detection (`DOC-004`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PdfPageExtraction {
    /// 1-based page number.
    pub page_number: u32,
    /// Extracted plain text (empty on image-only pages).
    pub text: String,
    /// Non-whitespace character count on this page.
    pub non_ws_chars: usize,
    /// Non-whitespace characters per square inch.
    pub text_density: f64,
    /// `true` when `text_density < min_text_density` (Tier-2 OCR recommended).
    pub needs_ocr: bool,
    /// Stable range tag (e.g. `"p2-p2"`).
    pub page_range: String,
    /// Emitted when `needs_ocr == true` so orchestrator routes only scanned pages to OCR peer.
    pub page_artifact_ref: Option<ArtifactRef>,
}

/// Full Tier-1 PDF extraction result (`DOC-004`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PdfExtraction {
    /// Relative document path inside `root_dir`.
    pub rel_path: String,
    /// `BLAKE3` digest of the source PDF bytes.
    pub blake3: String,
    /// Total byte size of the source PDF.
    pub byte_size: u64,
    /// Document metadata dictionary (`title`, `author`, `subject`, `creator`, `producer`).
    pub metadata: BTreeMap<String, String>,
    /// Bookmarks/outline tree from PDF catalog.
    pub bookmarks: Vec<PdfBookmark>,
    /// Total page count.
    pub page_count: u32,
    /// Ordered per-page extraction entries.
    pub pages: Vec<PdfPageExtraction>,
    /// `true` if any page fell below `min_text_density`.
    pub needs_ocr: bool,
    /// Explicit capability marker (`true` when `needs_ocr` is true — no in-process OCR in GAP).
    pub tier2_unavailable: bool,
}

/// Extracts metadata, outline bookmarks, per-page text, and Tier-2 OCR indicators from a PDF.
///
/// # Errors
///
/// Returns [`NgcErrorCode::InvalidArgument`] if magic bytes fail or `lopdf` cannot parse the PDF.
pub fn extract_pdf(
    rel_path: &str,
    canonical_path: &Path,
    bytes: &[u8],
    opts: PdfExtractOptions,
) -> NgcResult<PdfExtraction> {
    verify_magic_bytes(FileMagicKind::Pdf, bytes)?;
    let doc = Document::load_mem(bytes).map_err(|err| {
        error_with_gap_code(
            NgcErrorCode::InvalidArgument,
            "GAP_VALIDATION_ERROR",
            format!("cannot parse PDF document: {err}"),
        )
    })?;

    let digest = blake3_hex(bytes);
    let byte_size = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    let metadata = extract_info_metadata(&doc);
    let bookmarks = extract_bookmarks(&doc);
    let page_map = doc.get_pages();
    let page_count = u32::try_from(page_map.len()).unwrap_or(u32::MAX);
    let uri = path_to_file_uri(canonical_path);
    let digest_prefix = &digest[..12];

    let mut pages = Vec::with_capacity(page_map.len());
    let mut any_needs_ocr = false;

    for (page_num, page_id) in page_map {
        let extracted = doc
            .extract_text_with_limit(&[page_num], opts.max_page_bytes)
            .unwrap_or_default();
        let cleaned = extracted.trim().to_owned();
        let non_ws_chars = cleaned.chars().filter(|c| !c.is_whitespace()).count();
        let area_sq_in = page_area_sq_in(&doc, page_id).unwrap_or(DEFAULT_PAGE_AREA_SQ_IN);
        let text_density = (non_ws_chars as f64) / area_sq_in.max(1.0);
        let needs_ocr = text_density < opts.min_text_density;
        any_needs_ocr |= needs_ocr;

        let page_range = format!("p{page_num}-p{page_num}");
        let page_artifact_ref = if needs_ocr {
            Some(ArtifactRef {
                artifact_id: format!("pdf-{digest_prefix}-p{page_num}"),
                uri: uri.clone(),
                mime_type: "application/pdf".to_owned(),
                byte_size,
                blake3_digest: digest.clone(),
                duration_ms: None,
                width: None,
                height: None,
                fps: None,
                ttl_secs: DEFAULT_ARTIFACT_TTL_SECS,
                trust_tier: opts.trust_tier,
            })
        } else {
            None
        };

        pages.push(PdfPageExtraction {
            page_number: page_num,
            text: cleaned,
            non_ws_chars,
            text_density,
            needs_ocr,
            page_range,
            page_artifact_ref,
        });
    }

    Ok(PdfExtraction {
        rel_path: rel_path.to_owned(),
        blake3: digest,
        byte_size,
        metadata,
        bookmarks,
        page_count,
        pages,
        needs_ocr: any_needs_ocr,
        tier2_unavailable: any_needs_ocr,
    })
}

fn extract_info_metadata(doc: &Document) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let Ok(info_ref) = doc.trailer.get(b"Info") else {
        return out;
    };
    let info_dict = match info_ref {
        Object::Reference(id) => doc.get_dictionary(*id).ok(),
        Object::Dictionary(d) => Some(d),
        _ => None,
    };
    let Some(dict) = info_dict else {
        return out;
    };
    for (pdf_key, out_key) in [
        (&b"Title"[..], "title"),
        (&b"Author"[..], "author"),
        (&b"Subject"[..], "subject"),
        (&b"Creator"[..], "creator"),
        (&b"Producer"[..], "producer"),
        (&b"Keywords"[..], "keywords"),
    ] {
        if let Ok(obj) = dict.get(pdf_key)
            && let Some(val) = pdf_object_to_string(obj)
            && !val.trim().is_empty()
        {
            out.insert(out_key.to_owned(), val.trim().to_owned());
        }
    }
    out
}

fn extract_bookmarks(doc: &Document) -> Vec<PdfBookmark> {
    let Ok(toc) = doc.get_toc() else {
        return Vec::new();
    };
    toc.toc
        .into_iter()
        .map(|entry| PdfBookmark {
            level: entry.level.max(1),
            title: entry.title,
            page: u32::try_from(entry.page).unwrap_or(1),
        })
        .collect()
}

fn page_area_sq_in(doc: &Document, page_id: ObjectId) -> Option<f64> {
    let dict = doc.get_dictionary(page_id).ok()?;
    let media_box = match dict.get(b"MediaBox").ok()? {
        Object::Array(arr) => arr,
        Object::Reference(id) => match doc.get_object(*id).ok()? {
            Object::Array(arr) => arr,
            _ => return None,
        },
        _ => return None,
    };
    if media_box.len() < 4 {
        return None;
    }
    let x0 = pdf_num(&media_box[0])?;
    let y0 = pdf_num(&media_box[1])?;
    let x1 = pdf_num(&media_box[2])?;
    let y1 = pdf_num(&media_box[3])?;
    let width_in = (x1 - x0).abs() / 72.0;
    let height_in = (y1 - y0).abs() / 72.0;
    let area = width_in * height_in;
    if area.is_finite() && area > 0.01 {
        Some(area)
    } else {
        None
    }
}

fn pdf_num(obj: &Object) -> Option<f64> {
    match obj {
        Object::Integer(i) => Some(*i as f64),
        Object::Real(r) => Some(*r),
        _ => None,
    }
}

fn pdf_object_to_string(obj: &Object) -> Option<String> {
    match obj {
        Object::String(bytes, _) => {
            if bytes.starts_with(&[0xFE, 0xFF]) {
                let utf16: Vec<u16> = bytes[2..]
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|c| u16::from_be_bytes([c[0], c[1]]))
                    .collect();
                Some(String::from_utf16_lossy(&utf16))
            } else {
                Some(String::from_utf8_lossy(bytes).into_owned())
            }
        }
        Object::Name(n) => Some(String::from_utf8_lossy(n).into_owned()),
        _ => None,
    }
}
