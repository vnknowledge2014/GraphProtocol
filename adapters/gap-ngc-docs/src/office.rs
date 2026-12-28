//! Tier-1 pure-Rust Office document engine (`.xlsx`/`.ods`, `.docx`/`.odt`, `.pptx`/`.odp`)
//! with magic-byte checks, ZIP-bomb guards, XXE/DTD rejection, VBA macro blocking, formula
//! injection sanitization on untrusted `T2` writes, and embedded PNG/QR `ArtifactRef` images
//! (`DOC-005`..`DOC-007`, `DOC-009`, `DOC-010`).

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Cursor, Write};
use std::path::Path;

use calamine::{Data, Ods, Reader, Xlsx};
use gap_core::artifact::ArtifactRef;
use gap_core::error::NgcErrorCode;
use gap_core::snapshot::TrustTier;
use gap_ngc_sdk::connector::NgcResult;
use quick_xml::Reader as XmlReader;
use quick_xml::events::Event as XmlEvent;
use rust_xlsxwriter::{Image, Workbook};
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

use crate::security::{
    DEFAULT_MAX_FILE_BYTES, DEFAULT_MAX_XML_BYTES, DEFAULT_MAX_ZIP_ENTRIES, DEFAULT_MAX_ZIP_RATIO,
    FileMagicKind, blake3_hex, error_with_gap_code, forbidden, is_hard_excluded_path,
    is_macro_extension, read_file_bounded, read_zip_entry_bounded, reject_xxe_and_dtd,
    resolve_existing_confined, sanitize_formula_injection, validate_zip_bytes, verify_magic_bytes,
};

/// Default cell cap when reading spreadsheets (`DOC-005`, `ARC-003`).
pub const DEFAULT_MAX_SHEET_ROWS: usize = 10_000;
/// Default column cap when reading spreadsheets (`DOC-005`, `ARC-003`).
pub const DEFAULT_MAX_SHEET_COLS: usize = 256;

/// Security and bounding options shared across Office readers (`DOC-005`, `DOC-007`).
#[derive(Debug, Clone)]
pub struct OfficeReadOptions {
    /// Maximum uncompressed bytes allowed across the archive.
    pub max_uncompressed_bytes: u64,
    /// Maximum uncompressed-to-compressed ZIP ratio.
    pub max_zip_ratio: u32,
    /// Maximum ZIP entries permitted.
    pub max_entries: usize,
    /// Maximum bytes allowed per XML entry.
    pub max_xml_bytes: u64,
    /// Block `.xlsm`/`.docm`/`.pptm` and embedded `vbaProject.bin` payloads.
    pub block_macros: bool,
    /// Maximum spreadsheet rows returned per sheet.
    pub max_rows: usize,
    /// Maximum spreadsheet columns returned per sheet.
    pub max_cols: usize,
    /// Optional sheet-name allow-list (policy filter).
    pub allowed_sheets: Option<BTreeSet<String>>,
    /// Optional 0-based column index or column-letter allow-list.
    pub allowed_columns: Option<BTreeSet<u32>>,
}

impl Default for OfficeReadOptions {
    fn default() -> Self {
        Self {
            max_uncompressed_bytes: DEFAULT_MAX_FILE_BYTES,
            max_zip_ratio: DEFAULT_MAX_ZIP_RATIO,
            max_entries: DEFAULT_MAX_ZIP_ENTRIES,
            max_xml_bytes: DEFAULT_MAX_XML_BYTES,
            block_macros: true,
            max_rows: DEFAULT_MAX_SHEET_ROWS,
            max_cols: DEFAULT_MAX_SHEET_COLS,
            allowed_sheets: None,
            allowed_columns: None,
        }
    }
}

/// Extracted spreadsheet cell (`Workbook -> Sheet -> Range -> Cell`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SpreadsheetCell {
    /// 0-based row index.
    pub row: u32,
    /// 0-based column index.
    pub col: u32,
    /// A1-style reference (e.g. `"B2"`).
    pub a1: String,
    /// Value encoded as JSON (`null`, `bool`, `number`, `string`).
    pub value: JsonValue,
    /// Formula expression when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub formula: Option<String>,
    /// Logical cell type (`empty`, `string`, `int`, `float`, `bool`, `datetime`, `error`).
    pub cell_type: String,
}

/// Extracted sheet range summary.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SpreadsheetSheet {
    /// Sheet name.
    pub name: String,
    /// Total row count in range.
    pub row_count: usize,
    /// Total column count in range.
    pub col_count: usize,
    /// Extracted cells obeying row/col/column-filter bounds.
    pub cells: Vec<SpreadsheetCell>,
    /// `true` if rows or columns were truncated by bounds.
    pub truncated: bool,
}

/// Extracted workbook structure (`DOC-005`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SpreadsheetWorkbook {
    /// Relative workbook path.
    pub rel_path: String,
    /// Extracted sheets (filtered by `allowed_sheets` if configured).
    pub sheets: Vec<SpreadsheetSheet>,
}

/// Heading/paragraph/table block extracted from `.docx` or `.odt`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OfficeDocBlock {
    /// Logical kind (`"heading"`, `"paragraph"`, `"table"`).
    pub kind: String,
    /// Heading level (`1..=6` for headings, `0` for paragraphs/tables).
    pub level: u8,
    /// Extracted plain text (for tables, tab-separated cells per newline row).
    pub text: String,
    /// Table rows when `kind == "table"`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub table_rows: Vec<Vec<String>>,
}

/// Extracted `.docx` or `.odt` document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OfficeDocument {
    /// Relative document path.
    pub rel_path: String,
    /// Document title (first heading or filename).
    pub title: String,
    /// Ordered blocks.
    pub blocks: Vec<OfficeDocBlock>,
}

/// Extracted slide in a `.pptx` or `.odp` presentation deck (`Deck -> Slide -> Shape/Notes`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OfficeSlide {
    /// 1-based slide index.
    pub slide_number: u32,
    /// Slide title (first shape text if present).
    pub title: String,
    /// Text shapes in slide order.
    pub shapes: Vec<String>,
    /// Speaker notes text.
    pub notes: String,
}

/// Extracted `.pptx` or `.odp` deck.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OfficeDeck {
    /// Relative deck path.
    pub rel_path: String,
    /// Ordered slides.
    pub slides: Vec<OfficeSlide>,
}

/// Cell write instruction for `office_write_workbook`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum CellWriteValue {
    /// Empty cell.
    Empty,
    /// Plain string cell (sanitized against formula injection when `trust_tier == T2`).
    String {
        /// Cell text value.
        value: String,
    },
    /// Numeric cell.
    Number {
        /// Finite IEEE-754 number.
        value: f64,
    },
    /// Boolean cell.
    Bool {
        /// Boolean value.
        value: bool,
    },
    /// Spreadsheet formula cell (e.g. `"=SUM(A1:A3)"`; downgraded to quoted string under untrusted `T2`).
    Formula {
        /// Formula expression.
        formula: String,
    },
}

/// Single cell placement in a workbook write spec.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CellWriteSpec {
    /// 0-based row index.
    pub row: u32,
    /// 0-based column index.
    pub col: u32,
    /// Typed cell value.
    pub cell: CellWriteValue,
}

/// Embedded image instruction referencing an `ArtifactRef` inside `root_dir`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ImageEmbedSpec {
    /// 0-based anchor row.
    pub row: u32,
    /// 0-based anchor column.
    pub col: u32,
    /// Relative path inside `root_dir` to the PNG/JPEG image.
    pub rel_path: String,
    /// Verified `ArtifactRef` (digest & MIME checked before embedding).
    pub artifact: ArtifactRef,
}

/// Worksheet write instruction.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SheetWriteSpec {
    /// Worksheet tab name.
    pub name: String,
    /// Typed cells to write.
    #[serde(default)]
    pub cells: Vec<CellWriteSpec>,
    /// Optional PNG/JPEG/QR images embedded via `ArtifactRef`.
    #[serde(default)]
    pub images: Vec<ImageEmbedSpec>,
}

/// Full `.xlsx` workbook write specification (`office_write_workbook`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WorkbookWriteSpec {
    /// Ordered worksheets to create.
    pub sheets: Vec<SheetWriteSpec>,
}

/// Slide write instruction for `office_write_deck` (`.pptx`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlideWriteSpec {
    /// Slide title.
    pub title: String,
    /// Shape/bullet text entries.
    #[serde(default)]
    pub shapes: Vec<String>,
    /// Optional speaker notes.
    #[serde(default)]
    pub notes: String,
}

/// Structured deck/document write specification for `office_write_deck` (`.pptx` or `.docx`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeckWriteSpec {
    /// Output format (`"pptx"` or `"docx"`).
    pub format: String,
    /// Deck or document title.
    pub title: String,
    /// Ordered slides (used for `"pptx"` and rendered as heading sections for `"docx"`).
    pub slides: Vec<SlideWriteSpec>,
}

/// Reads `.xlsx` or `.ods` workbook bytes after magic-byte, macro, ZIP-bomb, and XXE verification.
///
/// # Errors
///
/// Returns typed errors on macro extensions, invalid magic bytes, bomb ratios, XXE, or parse errors.
pub fn read_spreadsheet(
    rel_path: &str,
    bytes: &[u8],
    sheet_filter: Option<&str>,
    opts: &OfficeReadOptions,
) -> NgcResult<SpreadsheetWorkbook> {
    if opts.block_macros && is_macro_extension(rel_path) {
        return Err(forbidden(format!(
            "macro-enabled Office format `{rel_path}` is blocked by policy"
        )));
    }
    let entries = validate_zip_bytes(
        bytes,
        FileMagicKind::OoxmlOrOdf,
        opts.max_uncompressed_bytes,
        opts.max_zip_ratio,
        opts.max_entries,
        opts.block_macros,
    )?;
    // Scan every XML part in the archive for DTD/XXE before invoking calamine.
    scan_archive_xml_for_xxe(bytes, &entries, opts)?;

    let lower = rel_path.to_ascii_lowercase();
    if lower.ends_with(".ods") {
        let mut book = Ods::new(Cursor::new(bytes)).map_err(|err| {
            error_with_gap_code(
                NgcErrorCode::InvalidArgument,
                "GAP_VALIDATION_ERROR",
                format!("cannot parse ODS workbook: {err}"),
            )
        })?;
        extract_calamine_sheets(rel_path, &mut book, sheet_filter, opts)
    } else {
        let mut book = Xlsx::new(Cursor::new(bytes)).map_err(|err| {
            error_with_gap_code(
                NgcErrorCode::InvalidArgument,
                "GAP_VALIDATION_ERROR",
                format!("cannot parse XLSX workbook: {err}"),
            )
        })?;
        extract_calamine_sheets(rel_path, &mut book, sheet_filter, opts)
    }
}

fn extract_calamine_sheets<'a, R: Reader<Cursor<&'a [u8]>>>(
    rel_path: &str,
    book: &mut R,
    sheet_filter: Option<&str>,
    opts: &OfficeReadOptions,
) -> NgcResult<SpreadsheetWorkbook>
where
    R::Error: std::fmt::Display,
{
    let names = book.sheet_names();
    let mut sheets = Vec::new();
    for name in names {
        if let Some(target) = sheet_filter
            && name != target
        {
            continue;
        }
        if let Some(ref allowed) = opts.allowed_sheets
            && !allowed.contains(&name)
        {
            continue;
        }
        let Ok(range) = book.worksheet_range(&name) else {
            continue;
        };
        let formulas = book.worksheet_formula(&name).ok();
        let (rows_total, cols_total) = range.get_size();
        let start = range.start().unwrap_or((0, 0));
        let mut truncated = false;
        let max_r = rows_total.min(opts.max_rows);
        let max_c = cols_total.min(opts.max_cols);
        if rows_total > opts.max_rows || cols_total > opts.max_cols {
            truncated = true;
        }

        let mut cells = Vec::new();
        for r_off in 0..max_r {
            for c_off in 0..max_c {
                let abs_row = start
                    .0
                    .saturating_add(u32::try_from(r_off).unwrap_or(u32::MAX));
                let abs_col = start
                    .1
                    .saturating_add(u32::try_from(c_off).unwrap_or(u32::MAX));
                if let Some(ref allowed_cols) = opts.allowed_columns
                    && !allowed_cols.contains(&abs_col)
                {
                    continue;
                }
                let Some(val) = range.get((r_off, c_off)) else {
                    continue;
                };
                let formula = formulas
                    .as_ref()
                    .and_then(|f| f.get_value((abs_row, abs_col)))
                    .filter(|s| !s.is_empty())
                    .map(|s| format!("={}", s.trim_start_matches('=')));
                if matches!(val, Data::Empty) && formula.is_none() {
                    continue;
                }
                let (json_val, cell_type) = calamine_data_to_json(val);
                cells.push(SpreadsheetCell {
                    row: abs_row,
                    col: abs_col,
                    a1: format!("{}{}", col_to_letters(abs_col), abs_row + 1),
                    value: json_val,
                    formula,
                    cell_type: cell_type.to_owned(),
                });
            }
        }
        sheets.push(SpreadsheetSheet {
            name,
            row_count: rows_total,
            col_count: cols_total,
            cells,
            truncated,
        });
    }
    Ok(SpreadsheetWorkbook {
        rel_path: rel_path.to_owned(),
        sheets,
    })
}

fn calamine_data_to_json(data: &Data) -> (JsonValue, &'static str) {
    match data {
        Data::Int(i) => (JsonValue::from(*i), "int"),
        Data::Float(f) => {
            if f.is_finite() {
                (serde_json::json!(*f), "float")
            } else {
                (JsonValue::Null, "error")
            }
        }
        Data::String(s) => (JsonValue::String(s.clone()), "string"),
        Data::Bool(b) => (JsonValue::Bool(*b), "bool"),
        Data::DateTime(dt) => (JsonValue::String(dt.to_string()), "datetime"),
        Data::DateTimeIso(s) => (JsonValue::String(s.clone()), "datetime"),
        Data::DurationIso(s) => (JsonValue::String(s.clone()), "duration"),
        Data::Error(e) => (JsonValue::String(format!("{e:?}")), "error"),
        Data::Empty => (JsonValue::Null, "empty"),
    }
}

/// Converts 0-based column index into A1 letters (`0 -> A`, `25 -> Z`, `26 -> AA`).
#[must_use]
pub fn col_to_letters(mut col: u32) -> String {
    let mut chars = Vec::new();
    loop {
        let rem = (col % 26) as u8;
        chars.push((b'A' + rem) as char);
        if col < 26 {
            break;
        }
        col = col / 26 - 1;
    }
    chars.into_iter().rev().collect()
}

/// Writes an `.xlsx` workbook buffer using `rust_xlsxwriter` with fail-closed `allow_office_write`,
/// `T2` formula-injection sanitization, and confined `ArtifactRef` PNG/JPEG image embedding.
///
/// # Errors
///
/// Returns `PermissionDenied` when `allow_office_write == false`, or validation/IO errors on
/// invalid images, unverified digests, or non-finite numbers.
pub fn write_workbook(
    spec: &WorkbookWriteSpec,
    root_canonical: &Path,
    trust_tier: TrustTier,
    allow_office_write: bool,
    max_file_bytes: u64,
) -> NgcResult<Vec<u8>> {
    if !allow_office_write {
        return Err(forbidden(
            "office_write_workbook denied: allow_office_write is false (DOC-006)",
        ));
    }
    if spec.sheets.is_empty() {
        return Err(error_with_gap_code(
            NgcErrorCode::InvalidArgument,
            "GAP_VALIDATION_ERROR",
            "workbook must contain at least one sheet",
        ));
    }

    let mut wb = Workbook::new();
    for sheet_spec in &spec.sheets {
        let ws = wb.add_worksheet();
        ws.set_name(&sheet_spec.name).map_err(|err| {
            error_with_gap_code(
                NgcErrorCode::InvalidArgument,
                "GAP_VALIDATION_ERROR",
                format!("invalid worksheet name: {err}"),
            )
        })?;
        for c in &sheet_spec.cells {
            let col_u16 = u16::try_from(c.col).map_err(|_| {
                error_with_gap_code(
                    NgcErrorCode::InvalidArgument,
                    "GAP_VALIDATION_ERROR",
                    "column index exceeds XLSX u16 limit",
                )
            })?;
            match &c.cell {
                CellWriteValue::Empty => {}
                CellWriteValue::String { value } => {
                    let safe = sanitize_formula_injection(value, trust_tier);
                    ws.write_string(c.row, col_u16, &safe).map_err(xlsx_err)?;
                }
                CellWriteValue::Number { value } => {
                    if !value.is_finite() {
                        return Err(error_with_gap_code(
                            NgcErrorCode::InvalidArgument,
                            "GAP_VALIDATION_ERROR",
                            "numeric cell value must be finite",
                        ));
                    }
                    ws.write_number(c.row, col_u16, *value).map_err(xlsx_err)?;
                }
                CellWriteValue::Bool { value } => {
                    ws.write_boolean(c.row, col_u16, *value).map_err(xlsx_err)?;
                }
                CellWriteValue::Formula { formula } => {
                    if trust_tier == TrustTier::T2 {
                        let safe = sanitize_formula_injection(formula, TrustTier::T2);
                        ws.write_string(c.row, col_u16, &safe).map_err(xlsx_err)?;
                    } else {
                        let normalized = if formula.starts_with('=') {
                            formula.clone()
                        } else {
                            format!("={formula}")
                        };
                        ws.write_formula(c.row, col_u16, normalized.as_str())
                            .map_err(xlsx_err)?;
                    }
                }
            }
        }
        for img_spec in &sheet_spec.images {
            img_spec.artifact.validate().map_err(|err| {
                error_with_gap_code(
                    NgcErrorCode::InvalidArgument,
                    "GAP_VALIDATION_ERROR",
                    format!("invalid image ArtifactRef: {err}"),
                )
            })?;
            let (img_rel, img_path) =
                resolve_existing_confined(root_canonical, &img_spec.rel_path)?;
            if is_hard_excluded_path(&img_rel) {
                return Err(forbidden("cannot embed image from hard-excluded path"));
            }
            let img_bytes = read_file_bounded(&img_path, max_file_bytes)?;
            let actual_hash = blake3_hex(&img_bytes);
            if !actual_hash.eq_ignore_ascii_case(&img_spec.artifact.blake3_digest) {
                return Err(error_with_gap_code(
                    NgcErrorCode::FailedPrecondition,
                    "GAP_VALIDATION_ERROR",
                    "image ArtifactRef BLAKE3 digest mismatch",
                ));
            }
            let magic_ok = verify_magic_bytes(FileMagicKind::Png, &img_bytes).is_ok()
                || verify_magic_bytes(FileMagicKind::Jpeg, &img_bytes).is_ok();
            if !magic_ok {
                return Err(error_with_gap_code(
                    NgcErrorCode::InvalidArgument,
                    "GAP_VALIDATION_ERROR",
                    "embedded image must have PNG or JPEG magic bytes",
                ));
            }
            let col_u16 = u16::try_from(img_spec.col).map_err(|_| {
                error_with_gap_code(
                    NgcErrorCode::InvalidArgument,
                    "GAP_VALIDATION_ERROR",
                    "image column exceeds XLSX u16 limit",
                )
            })?;
            let img = Image::new_from_buffer(&img_bytes).map_err(xlsx_err)?;
            ws.insert_image(img_spec.row, col_u16, &img)
                .map_err(xlsx_err)?;
        }
    }
    wb.save_to_buffer().map_err(xlsx_err)
}

/// Reads heading hierarchy, paragraphs, and tables from `.docx` bytes (`DOC-005`, `DOC-007`).
pub fn read_docx(
    rel_path: &str,
    bytes: &[u8],
    opts: &OfficeReadOptions,
) -> NgcResult<OfficeDocument> {
    if opts.block_macros && is_macro_extension(rel_path) {
        return Err(forbidden("macro-enabled .docm format is blocked by policy"));
    }
    validate_zip_bytes(
        bytes,
        FileMagicKind::OoxmlOrOdf,
        opts.max_uncompressed_bytes,
        opts.max_zip_ratio,
        opts.max_entries,
        opts.block_macros,
    )?;
    let mut archive = open_zip(bytes)?;
    let mut running = 0u64;
    let xml = read_zip_entry_bounded(
        &mut archive,
        "word/document.xml",
        opts.max_xml_bytes,
        opts.max_zip_ratio,
        &mut running,
        opts.max_uncompressed_bytes,
    )?;
    reject_xxe_and_dtd(&xml)?;
    let blocks = parse_docx_xml(&xml)?;
    let title = blocks
        .iter()
        .find(|b| b.kind == "heading" && !b.text.is_empty())
        .map(|b| b.text.clone())
        .unwrap_or_else(|| doc_filename_stem(rel_path));
    Ok(OfficeDocument {
        rel_path: rel_path.to_owned(),
        title,
        blocks,
    })
}

/// Reads heading hierarchy, paragraphs, and tables from `.odt` bytes (`DOC-005`, `DOC-007`).
pub fn read_odt(
    rel_path: &str,
    bytes: &[u8],
    opts: &OfficeReadOptions,
) -> NgcResult<OfficeDocument> {
    validate_zip_bytes(
        bytes,
        FileMagicKind::OoxmlOrOdf,
        opts.max_uncompressed_bytes,
        opts.max_zip_ratio,
        opts.max_entries,
        opts.block_macros,
    )?;
    let mut archive = open_zip(bytes)?;
    let mut running = 0u64;
    let xml = read_zip_entry_bounded(
        &mut archive,
        "content.xml",
        opts.max_xml_bytes,
        opts.max_zip_ratio,
        &mut running,
        opts.max_uncompressed_bytes,
    )?;
    reject_xxe_and_dtd(&xml)?;
    let blocks = parse_odt_xml(&xml)?;
    let title = blocks
        .iter()
        .find(|b| b.kind == "heading" && !b.text.is_empty())
        .map(|b| b.text.clone())
        .unwrap_or_else(|| doc_filename_stem(rel_path));
    Ok(OfficeDocument {
        rel_path: rel_path.to_owned(),
        title,
        blocks,
    })
}

/// Reads slide shapes and speaker notes from `.pptx` bytes (`DOC-005`, `DOC-007`).
pub fn read_pptx(rel_path: &str, bytes: &[u8], opts: &OfficeReadOptions) -> NgcResult<OfficeDeck> {
    if opts.block_macros && is_macro_extension(rel_path) {
        return Err(forbidden("macro-enabled .pptm format is blocked by policy"));
    }
    let entries = validate_zip_bytes(
        bytes,
        FileMagicKind::OoxmlOrOdf,
        opts.max_uncompressed_bytes,
        opts.max_zip_ratio,
        opts.max_entries,
        opts.block_macros,
    )?;
    let mut slide_entries: Vec<(u32, String)> = entries
        .iter()
        .filter_map(|e| {
            let num_str = e
                .name
                .strip_prefix("ppt/slides/slide")?
                .strip_suffix(".xml")?;
            let n = num_str.parse::<u32>().ok()?;
            Some((n, e.name.clone()))
        })
        .collect();
    slide_entries.sort_by_key(|(n, _)| *n);

    let mut notes_map: BTreeMap<u32, String> = BTreeMap::new();
    for e in &entries {
        if let Some(num_str) = e
            .name
            .strip_prefix("ppt/notesSlides/notesSlide")
            .and_then(|s| s.strip_suffix(".xml"))
            && let Ok(n) = num_str.parse::<u32>()
        {
            notes_map.insert(n, e.name.clone());
        }
    }

    let mut archive = open_zip(bytes)?;
    let mut running = 0u64;
    let mut slides = Vec::with_capacity(slide_entries.len());
    for (num, path) in slide_entries {
        let slide_xml = read_zip_entry_bounded(
            &mut archive,
            &path,
            opts.max_xml_bytes,
            opts.max_zip_ratio,
            &mut running,
            opts.max_uncompressed_bytes,
        )?;
        reject_xxe_and_dtd(&slide_xml)?;
        let shapes = parse_pptx_shapes(&slide_xml)?;
        let notes = if let Some(note_path) = notes_map.get(&num) {
            let note_xml = read_zip_entry_bounded(
                &mut archive,
                note_path,
                opts.max_xml_bytes,
                opts.max_zip_ratio,
                &mut running,
                opts.max_uncompressed_bytes,
            )?;
            reject_xxe_and_dtd(&note_xml)?;
            parse_pptx_shapes(&note_xml)?.join("\n")
        } else {
            String::new()
        };
        let title = shapes
            .first()
            .cloned()
            .unwrap_or_else(|| format!("Slide {num}"));
        slides.push(OfficeSlide {
            slide_number: num,
            title,
            shapes,
            notes,
        });
    }
    Ok(OfficeDeck {
        rel_path: rel_path.to_owned(),
        slides,
    })
}

/// Reads slide shapes and speaker notes from `.odp` bytes (`DOC-005`, `DOC-007`).
pub fn read_odp(rel_path: &str, bytes: &[u8], opts: &OfficeReadOptions) -> NgcResult<OfficeDeck> {
    validate_zip_bytes(
        bytes,
        FileMagicKind::OoxmlOrOdf,
        opts.max_uncompressed_bytes,
        opts.max_zip_ratio,
        opts.max_entries,
        opts.block_macros,
    )?;
    let mut archive = open_zip(bytes)?;
    let mut running = 0u64;
    let xml = read_zip_entry_bounded(
        &mut archive,
        "content.xml",
        opts.max_xml_bytes,
        opts.max_zip_ratio,
        &mut running,
        opts.max_uncompressed_bytes,
    )?;
    reject_xxe_and_dtd(&xml)?;
    let slides = parse_odp_xml(&xml)?;
    Ok(OfficeDeck {
        rel_path: rel_path.to_owned(),
        slides,
    })
}

/// Generates a structured `.pptx` or `.docx` OOXML archive gated by `allow_office_write` (`DOC-006`).
///
/// # Errors
///
/// Returns `PermissionDenied` when `allow_office_write == false` or `InvalidArgument` on unknown format.
pub fn write_deck(
    spec: &DeckWriteSpec,
    trust_tier: TrustTier,
    allow_office_write: bool,
) -> NgcResult<Vec<u8>> {
    if !allow_office_write {
        return Err(forbidden(
            "office_write_deck denied: allow_office_write is false (DOC-006)",
        ));
    }
    match spec.format.to_ascii_lowercase().as_str() {
        "pptx" => build_pptx_bytes(spec, trust_tier),
        "docx" => build_docx_bytes(spec, trust_tier),
        other => Err(error_with_gap_code(
            NgcErrorCode::InvalidArgument,
            "GAP_VALIDATION_ERROR",
            format!("unsupported deck format `{other}`; expected `pptx` or `docx`"),
        )),
    }
}

fn build_pptx_bytes(spec: &DeckWriteSpec, trust_tier: TrustTier) -> NgcResult<Vec<u8>> {
    let mut buf = Cursor::new(Vec::new());
    let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
    {
        let mut zip = ZipWriter::new(&mut buf);
        let mut content_overrides = String::new();
        let mut pres_rels = String::new();
        let mut sld_id_lst = String::new();

        for (i, _) in spec.slides.iter().enumerate() {
            let n = i + 1;
            let rid = format!("rId{n}");
            content_overrides.push_str(&format!(
                "<Override PartName=\"/ppt/slides/slide{n}.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.presentationml.slide+xml\"/>"
            ));
            content_overrides.push_str(&format!(
                "<Override PartName=\"/ppt/notesSlides/notesSlide{n}.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.presentationml.notesSlide+xml\"/>"
            ));
            pres_rels.push_str(&format!(
                "<Relationship Id=\"{rid}\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide\" Target=\"slides/slide{n}.xml\"/>"
            ));
            sld_id_lst.push_str(&format!("<p:sldId id=\"{}\" r:id=\"{rid}\"/>", 255 + n));
        }

        write_zip_entry(
            &mut zip,
            "[Content_Types].xml",
            opts,
            format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\
                <Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\">\
                <Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/>\
                <Default Extension=\"xml\" ContentType=\"application/xml\"/>\
                <Override PartName=\"/ppt/presentation.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml\"/>\
                {content_overrides}</Types>"
            )
            .as_bytes(),
        )?;
        write_zip_entry(
            &mut zip,
            "_rels/.rels",
            opts,
            b"<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\
              <Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">\
              <Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument\" Target=\"ppt/presentation.xml\"/>\
              </Relationships>",
        )?;
        write_zip_entry(
            &mut zip,
            "ppt/presentation.xml",
            opts,
            format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\
                <p:presentation xmlns:a=\"http://schemas.openxmlformats.org/drawingml/2006/main\" \
                xmlns:r=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships\" \
                xmlns:p=\"http://schemas.openxmlformats.org/presentationml/2006/main\">\
                <p:sldIdLst>{sld_id_lst}</p:sldIdLst></p:presentation>"
            )
            .as_bytes(),
        )?;
        write_zip_entry(
            &mut zip,
            "ppt/_rels/presentation.xml.rels",
            opts,
            format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\
                <Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">\
                {pres_rels}</Relationships>"
            )
            .as_bytes(),
        )?;

        for (i, slide) in spec.slides.iter().enumerate() {
            let n = i + 1;
            let mut sp_tree = String::new();
            let title_txt = xml_escape(&sanitize_formula_injection(&slide.title, trust_tier));
            sp_tree.push_str(&format!(
                "<p:sp><p:nvSpPr><p:cNvPr id=\"2\" name=\"Title\"/><p:cNvSpPr/><p:nvPr/></p:nvSpPr>\
                <p:txBody><a:bodyPr/><a:p><a:r><a:t>{title_txt}</a:t></a:r></a:p></p:txBody></p:sp>"
            ));
            for (j, shape) in slide.shapes.iter().enumerate() {
                let s_txt = xml_escape(&sanitize_formula_injection(shape, trust_tier));
                sp_tree.push_str(&format!(
                    "<p:sp><p:nvSpPr><p:cNvPr id=\"{}\" name=\"Body{j}\"/><p:cNvSpPr/><p:nvPr/></p:nvSpPr>\
                    <p:txBody><a:bodyPr/><a:p><a:r><a:t>{s_txt}</a:t></a:r></a:p></p:txBody></p:sp>",
                    3 + j
                ));
            }
            write_zip_entry(
                &mut zip,
                &format!("ppt/slides/slide{n}.xml"),
                opts,
                format!(
                    "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\
                    <p:sld xmlns:a=\"http://schemas.openxmlformats.org/drawingml/2006/main\" \
                    xmlns:p=\"http://schemas.openxmlformats.org/presentationml/2006/main\">\
                    <p:cSld><p:spTree>{sp_tree}</p:spTree></p:cSld></p:sld>"
                )
                .as_bytes(),
            )?;
            let notes_txt = xml_escape(&sanitize_formula_injection(&slide.notes, trust_tier));
            write_zip_entry(
                &mut zip,
                &format!("ppt/notesSlides/notesSlide{n}.xml"),
                opts,
                format!(
                    "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\
                    <p:notes xmlns:a=\"http://schemas.openxmlformats.org/drawingml/2006/main\" \
                    xmlns:p=\"http://schemas.openxmlformats.org/presentationml/2006/main\">\
                    <p:cSld><p:spTree><p:sp><p:txBody><a:bodyPr/><a:p><a:r><a:t>{notes_txt}</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:notes>"
                )
                .as_bytes(),
            )?;
        }
        zip.finish().map_err(zip_err)?;
    }
    Ok(buf.into_inner())
}

fn build_docx_bytes(spec: &DeckWriteSpec, trust_tier: TrustTier) -> NgcResult<Vec<u8>> {
    let mut buf = Cursor::new(Vec::new());
    let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
    {
        let mut zip = ZipWriter::new(&mut buf);
        write_zip_entry(
            &mut zip,
            "[Content_Types].xml",
            opts,
            b"<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\
              <Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\">\
              <Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/>\
              <Default Extension=\"xml\" ContentType=\"application/xml\"/>\
              <Override PartName=\"/word/document.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml\"/>\
              </Types>",
        )?;
        write_zip_entry(
            &mut zip,
            "_rels/.rels",
            opts,
            b"<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\
              <Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">\
              <Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument\" Target=\"word/document.xml\"/>\
              </Relationships>",
        )?;
        let mut body = String::new();
        let doc_title = xml_escape(&sanitize_formula_injection(&spec.title, trust_tier));
        body.push_str(&format!(
            "<w:p><w:pPr><w:pStyle w:val=\"Title\"/></w:pPr><w:r><w:t>{doc_title}</w:t></w:r></w:p>"
        ));
        for slide in &spec.slides {
            let h = xml_escape(&sanitize_formula_injection(&slide.title, trust_tier));
            body.push_str(&format!(
                "<w:p><w:pPr><w:pStyle w:val=\"Heading1\"/></w:pPr><w:r><w:t>{h}</w:t></w:r></w:p>"
            ));
            for shape in &slide.shapes {
                let p = xml_escape(&sanitize_formula_injection(shape, trust_tier));
                body.push_str(&format!("<w:p><w:r><w:t>{p}</w:t></w:r></w:p>"));
            }
            if !slide.notes.trim().is_empty() {
                let n = xml_escape(&sanitize_formula_injection(&slide.notes, trust_tier));
                body.push_str(&format!("<w:p><w:r><w:t>{n}</w:t></w:r></w:p>"));
            }
        }
        write_zip_entry(
            &mut zip,
            "word/document.xml",
            opts,
            format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\
                <w:document xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\">\
                <w:body>{body}</w:body></w:document>"
            )
            .as_bytes(),
        )?;
        zip.finish().map_err(zip_err)?;
    }
    Ok(buf.into_inner())
}

fn scan_archive_xml_for_xxe(
    bytes: &[u8],
    entries: &[crate::security::ZipEntryMeta],
    opts: &OfficeReadOptions,
) -> NgcResult<()> {
    let mut archive = open_zip(bytes)?;
    let mut running = 0u64;
    for e in entries {
        if e.is_dir {
            continue;
        }
        let lower = e.name.to_ascii_lowercase();
        if lower.ends_with(".xml") || lower.ends_with(".rels") {
            let xml = read_zip_entry_bounded(
                &mut archive,
                &e.name,
                opts.max_xml_bytes,
                opts.max_zip_ratio,
                &mut running,
                opts.max_uncompressed_bytes,
            )?;
            reject_xxe_and_dtd(&xml)?;
        }
    }
    Ok(())
}

fn parse_docx_xml(xml: &[u8]) -> NgcResult<Vec<OfficeDocBlock>> {
    let text = std::str::from_utf8(xml).map_err(|_| {
        error_with_gap_code(
            NgcErrorCode::InvalidArgument,
            "GAP_VALIDATION_ERROR",
            "word/document.xml is not valid UTF-8",
        )
    })?;
    let mut reader = XmlReader::from_str(text);
    reader.config_mut().trim_text(false);
    let mut blocks = Vec::new();
    let mut in_p = false;
    let mut in_t = false;
    let mut in_tbl = false;
    let mut cur_heading_level = 0u8;
    let mut cur_text = String::new();
    let mut cur_rows: Vec<Vec<String>> = Vec::new();
    let mut cur_row: Vec<String> = Vec::new();
    let mut cur_cell = String::new();
    let mut in_tc = false;

    loop {
        match reader.read_event() {
            Ok(XmlEvent::Start(e)) => {
                let qname = e.name();
                let name = local_tag_name(qname.as_ref());
                match name {
                    "tbl" => {
                        in_tbl = true;
                        cur_rows.clear();
                    }
                    "tr" if in_tbl => cur_row.clear(),
                    "tc" if in_tbl => {
                        in_tc = true;
                        cur_cell.clear();
                    }
                    "p" => {
                        in_p = true;
                        cur_heading_level = 0;
                        cur_text.clear();
                    }
                    "t" if in_p => in_t = true,
                    "pStyle" if in_p => {
                        cur_heading_level = heading_from_style_attr(&e);
                    }
                    _ => {}
                }
            }
            Ok(XmlEvent::Empty(e)) => {
                let qname = e.name();
                let name = local_tag_name(qname.as_ref());
                if name == "pStyle" && in_p {
                    cur_heading_level = heading_from_style_attr(&e);
                } else if name == "br" && in_p {
                    cur_text.push('\n');
                }
            }
            Ok(XmlEvent::Text(t)) if in_t => {
                cur_text.push_str(t.xml10_content().as_ref());
            }
            Ok(XmlEvent::GeneralRef(r)) if in_t => {
                push_xml_builtin_ref(&mut cur_text, r.xml10_content().as_ref());
            }
            Ok(XmlEvent::End(e)) => {
                let qname = e.name();
                let name = local_tag_name(qname.as_ref());
                match name {
                    "t" => in_t = false,
                    "p" => {
                        in_p = false;
                        let trimmed = cur_text.trim();
                        if in_tc {
                            if !trimmed.is_empty() {
                                if !cur_cell.is_empty() {
                                    cur_cell.push(' ');
                                }
                                cur_cell.push_str(trimmed);
                            }
                        } else if !trimmed.is_empty() {
                            blocks.push(OfficeDocBlock {
                                kind: if cur_heading_level > 0 {
                                    "heading".to_owned()
                                } else {
                                    "paragraph".to_owned()
                                },
                                level: cur_heading_level,
                                text: trimmed.to_owned(),
                                table_rows: Vec::new(),
                            });
                        }
                    }
                    "tc" if in_tc => {
                        in_tc = false;
                        cur_row.push(cur_cell.trim().to_owned());
                    }
                    "tr" if in_tbl => {
                        if !cur_row.is_empty() {
                            cur_rows.push(std::mem::take(&mut cur_row));
                        }
                    }
                    "tbl" if in_tbl => {
                        in_tbl = false;
                        if !cur_rows.is_empty() {
                            let flat = cur_rows
                                .iter()
                                .map(|r| r.join("\t"))
                                .collect::<Vec<_>>()
                                .join("\n");
                            blocks.push(OfficeDocBlock {
                                kind: "table".to_owned(),
                                level: 0,
                                text: flat,
                                table_rows: std::mem::take(&mut cur_rows),
                            });
                        }
                    }
                    _ => {}
                }
            }
            Ok(XmlEvent::Eof) => break,
            Ok(_) => {}
            Err(err) => {
                return Err(error_with_gap_code(
                    NgcErrorCode::InvalidArgument,
                    "GAP_VALIDATION_ERROR",
                    format!("DOCX XML parse error: {err}"),
                ));
            }
        }
    }
    Ok(blocks)
}

fn parse_odt_xml(xml: &[u8]) -> NgcResult<Vec<OfficeDocBlock>> {
    let text = std::str::from_utf8(xml).map_err(|_| {
        error_with_gap_code(
            NgcErrorCode::InvalidArgument,
            "GAP_VALIDATION_ERROR",
            "ODT content.xml is not valid UTF-8",
        )
    })?;
    let mut reader = XmlReader::from_str(text);
    reader.config_mut().trim_text(false);
    let mut blocks = Vec::new();
    let mut in_text_el = false;
    let mut cur_heading_lvl = 0u8;
    let mut cur_text = String::new();

    loop {
        match reader.read_event() {
            Ok(XmlEvent::Start(e)) => {
                let qname = e.name();
                let name = local_tag_name(qname.as_ref());
                if name == "h" {
                    in_text_el = true;
                    cur_heading_lvl = attr_val(&e, "outline-level")
                        .and_then(|s| s.parse::<u8>().ok())
                        .unwrap_or(1)
                        .clamp(1, 6);
                    cur_text.clear();
                } else if name == "p" {
                    in_text_el = true;
                    cur_heading_lvl = 0;
                    cur_text.clear();
                }
            }
            Ok(XmlEvent::Text(t)) if in_text_el => {
                cur_text.push_str(t.xml10_content().as_ref());
            }
            Ok(XmlEvent::GeneralRef(r)) if in_text_el => {
                push_xml_builtin_ref(&mut cur_text, r.xml10_content().as_ref());
            }
            Ok(XmlEvent::End(e)) => {
                let qname = e.name();
                let name = local_tag_name(qname.as_ref());
                if (name == "h" || name == "p") && in_text_el {
                    in_text_el = false;
                    let trimmed = cur_text.trim();
                    if !trimmed.is_empty() {
                        blocks.push(OfficeDocBlock {
                            kind: if cur_heading_lvl > 0 {
                                "heading".to_owned()
                            } else {
                                "paragraph".to_owned()
                            },
                            level: cur_heading_lvl,
                            text: trimmed.to_owned(),
                            table_rows: Vec::new(),
                        });
                    }
                }
            }
            Ok(XmlEvent::Eof) => break,
            Ok(_) => {}
            Err(err) => {
                return Err(error_with_gap_code(
                    NgcErrorCode::InvalidArgument,
                    "GAP_VALIDATION_ERROR",
                    format!("ODT XML parse error: {err}"),
                ));
            }
        }
    }
    Ok(blocks)
}

fn parse_pptx_shapes(xml: &[u8]) -> NgcResult<Vec<String>> {
    let text = std::str::from_utf8(xml).map_err(|_| {
        error_with_gap_code(
            NgcErrorCode::InvalidArgument,
            "GAP_VALIDATION_ERROR",
            "PPTX slide XML is not valid UTF-8",
        )
    })?;
    let mut reader = XmlReader::from_str(text);
    reader.config_mut().trim_text(false);
    let mut shapes = Vec::new();
    let mut in_sp = false;
    let mut in_t = false;
    let mut cur_sp = String::new();
    let mut cur_t = String::new();

    loop {
        match reader.read_event() {
            Ok(XmlEvent::Start(e)) => match local_tag_name(e.name().as_ref()) {
                "sp" => {
                    in_sp = true;
                    cur_sp.clear();
                }
                "t" if in_sp => {
                    in_t = true;
                    cur_t.clear();
                }
                _ => {}
            },
            Ok(XmlEvent::Text(t)) if in_t => cur_t.push_str(t.xml10_content().as_ref()),
            Ok(XmlEvent::GeneralRef(r)) if in_t => {
                push_xml_builtin_ref(&mut cur_t, r.xml10_content().as_ref());
            }
            Ok(XmlEvent::End(e)) => match local_tag_name(e.name().as_ref()) {
                "t" if in_t => {
                    in_t = false;
                    let trimmed = cur_t.trim();
                    if !trimmed.is_empty() {
                        if !cur_sp.is_empty() {
                            cur_sp.push(' ');
                        }
                        cur_sp.push_str(trimmed);
                    }
                }
                "sp" if in_sp => {
                    in_sp = false;
                    let trimmed = cur_sp.trim();
                    if !trimmed.is_empty() {
                        shapes.push(trimmed.to_owned());
                    }
                }
                _ => {}
            },
            Ok(XmlEvent::Eof) => break,
            Ok(_) => {}
            Err(err) => {
                return Err(error_with_gap_code(
                    NgcErrorCode::InvalidArgument,
                    "GAP_VALIDATION_ERROR",
                    format!("PPTX XML parse error: {err}"),
                ));
            }
        }
    }
    Ok(shapes)
}

fn parse_odp_xml(xml: &[u8]) -> NgcResult<Vec<OfficeSlide>> {
    let text = std::str::from_utf8(xml).map_err(|_| {
        error_with_gap_code(
            NgcErrorCode::InvalidArgument,
            "GAP_VALIDATION_ERROR",
            "ODP content.xml is not valid UTF-8",
        )
    })?;
    let mut reader = XmlReader::from_str(text);
    reader.config_mut().trim_text(false);
    let mut slides = Vec::new();
    let mut in_page = false;
    let mut in_notes = false;
    let mut in_p = false;
    let mut shapes = Vec::new();
    let mut notes = Vec::new();
    let mut cur_p = String::new();
    let mut slide_num = 0u32;

    loop {
        match reader.read_event() {
            Ok(XmlEvent::Start(e)) => match local_tag_name(e.name().as_ref()) {
                "page" => {
                    in_page = true;
                    slide_num += 1;
                    shapes.clear();
                    notes.clear();
                }
                "notes" if in_page => in_notes = true,
                "p" if in_page => {
                    in_p = true;
                    cur_p.clear();
                }
                _ => {}
            },
            Ok(XmlEvent::Text(t)) if in_p => cur_p.push_str(t.xml10_content().as_ref()),
            Ok(XmlEvent::GeneralRef(r)) if in_p => {
                push_xml_builtin_ref(&mut cur_p, r.xml10_content().as_ref());
            }
            Ok(XmlEvent::End(e)) => match local_tag_name(e.name().as_ref()) {
                "p" if in_p => {
                    in_p = false;
                    let trimmed = cur_p.trim();
                    if !trimmed.is_empty() {
                        if in_notes {
                            notes.push(trimmed.to_owned());
                        } else {
                            shapes.push(trimmed.to_owned());
                        }
                    }
                }
                "notes" => in_notes = false,
                "page" if in_page => {
                    in_page = false;
                    let title = shapes
                        .first()
                        .cloned()
                        .unwrap_or_else(|| format!("Slide {slide_num}"));
                    slides.push(OfficeSlide {
                        slide_number: slide_num,
                        title,
                        shapes: std::mem::take(&mut shapes),
                        notes: notes.join("\n"),
                    });
                    notes.clear();
                }
                _ => {}
            },
            Ok(XmlEvent::Eof) => break,
            Ok(_) => {}
            Err(err) => {
                return Err(error_with_gap_code(
                    NgcErrorCode::InvalidArgument,
                    "GAP_VALIDATION_ERROR",
                    format!("ODP XML parse error: {err}"),
                ));
            }
        }
    }
    Ok(slides)
}

fn heading_from_style_attr(e: &quick_xml::events::BytesStart<'_>) -> u8 {
    let Some(val) = attr_val(e, "val") else {
        return 0;
    };
    let lower = val.to_ascii_lowercase();
    if lower == "title" {
        return 1;
    }
    if let Some(rest) = lower.strip_prefix("heading")
        && let Ok(lvl) = rest.trim().parse::<u8>()
    {
        return lvl.clamp(1, 6);
    }
    0
}

fn attr_val(e: &quick_xml::events::BytesStart<'_>, target_local: &str) -> Option<String> {
    for attr in e.attributes().flatten() {
        if local_tag_name(attr.key.as_ref()) == target_local {
            return attr
                .normalized_value(quick_xml::XmlVersion::Implicit1_0)
                .ok()
                .map(|v| v.into_owned());
        }
    }
    None
}

fn local_tag_name(raw: &str) -> &str {
    raw.rsplit_once(':').map_or(raw, |(_, local)| local)
}

fn push_xml_builtin_ref(out: &mut String, ent: &str) {
    match ent {
        "amp" => out.push('&'),
        "lt" => out.push('<'),
        "gt" => out.push('>'),
        "apos" => out.push('\''),
        "quot" => out.push('"'),
        s if s.starts_with("#x") || s.starts_with("#X") => {
            if let Ok(code) = u32::from_str_radix(&s[2..], 16)
                && let Some(ch) = char::from_u32(code)
            {
                out.push(ch);
            }
        }
        s if s.starts_with('#') => {
            if let Ok(code) = s[1..].parse::<u32>()
                && let Some(ch) = char::from_u32(code)
            {
                out.push(ch);
            }
        }
        _ => {}
    }
}

fn xml_escape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

fn open_zip(bytes: &[u8]) -> NgcResult<ZipArchive<Cursor<&[u8]>>> {
    ZipArchive::new(Cursor::new(bytes)).map_err(|err| {
        error_with_gap_code(
            NgcErrorCode::InvalidArgument,
            "GAP_VALIDATION_ERROR",
            format!("cannot open ZIP/OOXML container: {err}"),
        )
    })
}

fn write_zip_entry<W: Write + std::io::Seek>(
    zip: &mut ZipWriter<W>,
    name: &str,
    opts: SimpleFileOptions,
    content: &[u8],
) -> NgcResult<()> {
    zip.start_file(name, opts).map_err(zip_err)?;
    zip.write_all(content).map_err(zip_err)?;
    Ok(())
}

fn xlsx_err(err: rust_xlsxwriter::XlsxError) -> gap_core::error::NgcErrorInfo {
    error_with_gap_code(
        NgcErrorCode::Internal,
        "GAP_INTERNAL",
        format!("XLSX write error: {err}"),
    )
}

fn zip_err(err: impl std::fmt::Display) -> gap_core::error::NgcErrorInfo {
    error_with_gap_code(
        NgcErrorCode::Internal,
        "GAP_INTERNAL",
        format!("OOXML ZIP write error: {err}"),
    )
}

fn doc_filename_stem(rel_path: &str) -> String {
    Path::new(rel_path)
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| rel_path.to_owned())
}
