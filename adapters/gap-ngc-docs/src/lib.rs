//! Universal vectorless documents, Obsidian Second Brain, 2-tier PDF and 2-tier Office Native
//! Graph Connector adapter (`L4`, `spec/22-knowledge-graph.md`, `DOC-001`..`DOC-012`, `ADR-063`).
#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]

pub mod connector;
pub mod indexer;
pub mod libreoffice;
pub mod misc;
pub mod obsidian;
pub mod office;
pub mod pdf;
pub mod security;
pub mod uno;

/// Canonical `Protocol::Custom` tag for `BranchProtocol::Docs` (`DOC-001`).
pub const DOCS_PROTOCOL_TAG: &str = "docs";

pub use connector::{
    AllowFlagWriteGuard, DOCS_MUTATION_OPERATIONS, DOCS_OPERATIONS, DOCS_SCHEMA_SDL, DocsConnector,
    WritePermissionGuard,
};
pub use indexer::{
    ARTIFACT_OUTPUT_SUBDIR, DocLinksNeighborhood, DocSectionPayload, DocsIndexReport, DocsIndexer,
    DocsIndexerConfig, LOCALITY_LOCAL_ONLY, ResolvedLink, TextSpanData,
};
pub use libreoffice::{
    ALLOWED_CONVERT_FORMATS, DEFAULT_LIBREOFFICE_MAX_JOBS, DEFAULT_LIBREOFFICE_RECYCLE_AFTER,
    DEFAULT_LIBREOFFICE_TIMEOUT, LibreOfficeBridge, LibreOfficeConfig, LibreOfficeUnoBridge,
    UnavailableUnoBridge,
};
pub use misc::{
    DEFAULT_ARTIFACT_TTL_SECS, MiscSection, ParsedMiscDoc, ZipManifest, list_zip_manifest,
    parse_html_sections, parse_plain_text_sections, unknown_binary_artifact,
};
pub use obsidian::{
    CalloutBlock, CanvasEdge, CanvasGraph, CanvasNode, Frontmatter, NoteSection, ParsedNote,
    VaultMutationResult, VaultTask, WikiLink, apply_vault_append, apply_vault_create,
    apply_vault_toggle_task, apply_vault_update_section, is_note_private, parse_canvas_json,
    parse_frontmatter, parse_markdown_note, slugify, unified_diff,
};
pub use office::{
    CellWriteSpec, CellWriteValue, DEFAULT_MAX_SHEET_COLS, DEFAULT_MAX_SHEET_ROWS, DeckWriteSpec,
    ImageEmbedSpec, OfficeDeck, OfficeDocBlock, OfficeDocument, OfficeReadOptions, OfficeSlide,
    SheetWriteSpec, SlideWriteSpec, SpreadsheetCell, SpreadsheetSheet, SpreadsheetWorkbook,
    WorkbookWriteSpec, col_to_letters, read_docx, read_odp, read_odt, read_pptx, read_spreadsheet,
    write_deck, write_workbook,
};
pub use pdf::{
    DEFAULT_MAX_PDF_PAGE_BYTES, DEFAULT_MIN_PDF_TEXT_DENSITY, PdfBookmark, PdfExtractOptions,
    PdfExtraction, PdfPageExtraction, extract_pdf,
};
pub use security::{
    DEFAULT_MAX_FILE_BYTES, DEFAULT_MAX_XML_BYTES, DEFAULT_MAX_ZIP_ENTRIES, DEFAULT_MAX_ZIP_RATIO,
    FileMagicKind, ZipEntryMeta, atomic_write_sibling, blake3_hex, canonicalize_root, coerce_f64,
    coerce_i64, coerce_u32, coerce_u64, detect_mime_from_magic, ensure_canonical_inside,
    ensure_safe_rel_path, is_hard_excluded_path, is_macro_entry_name, is_macro_extension,
    is_tag_denied, matches_any_glob, matches_glob_str, neutralize_delimiter_tags,
    normalize_struct_integers, normalize_tag, path_to_file_uri, read_file_bounded,
    read_zip_entry_bounded, reject_xxe_and_dtd, resolve_abs_existing_confined,
    resolve_existing_confined, resolve_write_target_confined, sanitize_formula_injection,
    sha256_hex, spotlight_text, strip_hidden_unicode, validate_zip_bytes, verify_magic_bytes,
};
pub use uno::{
    DEFAULT_UNO_TIMEOUT, LiveLibreOfficeClient, LiveLibreOfficeConfig, MAX_UNO_BODY_BYTES,
    UNO_TOKEN_HEADER, UnoBridgeTransport,
};
