//! Shared universal vectorless document and knowledge graph engine (`DOC-001`..`DOC-012`,
//! `ARC-002`, `ING-062`, `INV-09`).
//!
//! Backs Obsidian vaults, general Markdown/HTML/TXT/RST docs, 2-tier PDFs, 2-tier Office files,
//! safe ZIP manifest listings, and unknown binary `ArtifactRef` fallbacks with `gap_store::ContextStore`,
//! `gap_index::HierarchicalTreeIndex` (`RetrievalMode::Vectorless` default, zero ML), and
//! incremental `BLAKE3` delta indexing with temporal tombstoning.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use gap_core::artifact::ArtifactRef;
use gap_core::config::{DocsBranchKind, RetrievalMode};
use gap_core::error::{NgcErrorCode, NgcErrorInfo};
use gap_core::ids::TenantScope;
use gap_core::snapshot::TrustTier;
use gap_index::{
    HierarchicalTreeIndex, OutlineEntry, StructuralQueryHooks, StructuralSearchHit, TextSpan,
    TreeEdge, TreeNode,
};
use gap_ngc_sdk::connector::NgcResult;
use gap_store::{
    Caller, ContextStore, EdgeId, EdgeResolution, NewEdge, NewNode, NodeId, NodeType, Provenance,
    ScopeSpec,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map as JsonMap, Value as JsonValue};

use crate::libreoffice::LibreOfficeConfig;
use crate::misc::{
    ParsedMiscDoc, ZipManifest, list_zip_manifest, parse_html_sections, parse_plain_text_sections,
    unknown_binary_artifact,
};
use crate::obsidian::{
    CalloutBlock, CanvasEdge, CanvasGraph, CanvasNode, ParsedNote, VaultTask, WikiLink,
    is_note_private, parse_canvas_json, parse_markdown_note, slugify,
};
use crate::office::{
    OfficeDeck, OfficeDocument, OfficeReadOptions, SpreadsheetWorkbook, read_docx, read_odp,
    read_odt, read_pptx, read_spreadsheet,
};
use crate::pdf::{DEFAULT_MIN_PDF_TEXT_DENSITY, PdfExtractOptions, PdfExtraction, extract_pdf};
use crate::security::{
    DEFAULT_MAX_FILE_BYTES, DEFAULT_MAX_XML_BYTES, DEFAULT_MAX_ZIP_ENTRIES, DEFAULT_MAX_ZIP_RATIO,
    blake3_hex, canonicalize_root, ensure_canonical_inside, is_hard_excluded_path,
    is_macro_extension, matches_any_glob, read_file_bounded, resolve_existing_confined,
};

/// Locality marker attached to Obsidian/local document metadata (`DOC-008`, `ING-065`).
pub const LOCALITY_LOCAL_ONLY: &str = "LocalOnly";

/// Internal directory excluded from indexing walk where converted artifacts may be stored.
pub const ARTIFACT_OUTPUT_SUBDIR: &str = ".gap-artifacts";

/// Batch chunk size kept well below `gap_store::types::MAX_BATCH_ITEMS` (`10_000`).
const STORE_BATCH_CHUNK: usize = 400;

/// Configuration for [`DocsIndexer`] (`DOC-001`..`DOC-012`).
#[derive(Debug, Clone)]
pub struct DocsIndexerConfig {
    /// Logical branch identifier used for deterministic node IDs and spotlight source tags.
    pub branch_id: String,
    /// Document source flavor (`Obsidian`, `Docs`, `Pdf`, `Office`).
    pub kind: DocsBranchKind,
    /// Filesystem root directory (canonicalized on indexer creation).
    pub root_dir: PathBuf,
    /// Retrieval strategy (`Vectorless` default; zero ML).
    pub retrieval_mode: RetrievalMode,
    /// Glob patterns excluded prior to indexing and linking (`DOC-008`).
    pub denied_globs: Vec<String>,
    /// Frontmatter/inline tags excluded prior to indexing and linking (`DOC-008`).
    pub denied_tags: Vec<String>,
    /// Maximum single file size in bytes (`DOC-007`).
    pub max_file_bytes: u64,
    /// Maximum ZIP/OOXML decompression ratio (`DOC-007`).
    pub max_zip_ratio: u32,
    /// Maximum ZIP entry count (`DOC-007`).
    pub max_zip_entries: usize,
    /// Minimum PDF text density (non-ws chars / sq in) before flagging `needs_ocr = true`.
    pub min_pdf_text_density: f64,
    /// Fail-closed gate for Office write/export mutations (`false` default, `DOC-006`).
    pub allow_office_write: bool,
    /// Fail-closed gate for Obsidian/Markdown vault mutations (`false` default).
    pub allow_vault_write: bool,
    /// Reject macro-enabled Office formats and embedded `vbaProject.bin` payloads (`true` default).
    pub block_macros: bool,
    /// Enable `<gap:untrusted>` spotlight wrapping on extracted content (`true` default, `DOC-010`).
    pub spotlight_enabled: bool,
    /// Trust tier assigned to extracted content and generated artifacts.
    pub trust_tier: TrustTier,
    /// Optional Tier-2 LibreOffice bridge configuration (`None` default).
    pub libreoffice: Option<LibreOfficeConfig>,
    /// Optional Office sheet allow-list filter.
    pub allowed_sheets: Option<BTreeSet<String>>,
    /// Optional Office 0-based column allow-list filter.
    pub allowed_columns: Option<BTreeSet<u32>>,
}

impl DocsIndexerConfig {
    /// Creates a restrictive default configuration rooted at `root_dir`.
    #[must_use]
    pub fn new(branch_id: impl Into<String>, kind: DocsBranchKind, root_dir: PathBuf) -> Self {
        Self {
            branch_id: branch_id.into(),
            kind,
            root_dir,
            retrieval_mode: RetrievalMode::Vectorless,
            denied_globs: Vec::new(),
            denied_tags: Vec::new(),
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
            max_zip_ratio: DEFAULT_MAX_ZIP_RATIO,
            max_zip_entries: DEFAULT_MAX_ZIP_ENTRIES,
            min_pdf_text_density: DEFAULT_MIN_PDF_TEXT_DENSITY,
            allow_office_write: false,
            allow_vault_write: false,
            block_macros: true,
            spotlight_enabled: true,
            trust_tier: TrustTier::T1,
            libreoffice: None,
            allowed_sheets: None,
            allowed_columns: None,
        }
    }

    /// Constructs [`OfficeReadOptions`] matching this branch configuration.
    #[must_use]
    pub fn office_read_options(&self) -> OfficeReadOptions {
        OfficeReadOptions {
            max_uncompressed_bytes: self.max_file_bytes,
            max_zip_ratio: self.max_zip_ratio,
            max_entries: self.max_zip_entries,
            max_xml_bytes: DEFAULT_MAX_XML_BYTES.min(self.max_file_bytes),
            block_macros: self.block_macros,
            allowed_sheets: self.allowed_sheets.clone(),
            allowed_columns: self.allowed_columns.clone(),
            ..OfficeReadOptions::default()
        }
    }
}

/// Incremental re-index report emitted by [`DocsIndexer::index_all`] (`DOC-011`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DocsIndexReport {
    /// Newly indexed visible files.
    pub files_indexed: usize,
    /// Unchanged visible files skipped via matching `BLAKE3` digest.
    pub files_skipped: usize,
    /// Files updated (changed `BLAKE3` digest).
    pub files_updated: usize,
    /// Deleted or newly-denied files tombstoned in `ContextStore`.
    pub files_tombstoned: usize,
    /// Total currently visible indexed documents.
    pub visible_documents: usize,
    /// Per-file non-fatal parse diagnostics (corrupt/oversized/blocked sibling files).
    pub errors: Vec<String>,
}

/// Resolved section lookup payload returned by [`DocsIndexer::get_section`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DocSectionPayload {
    /// Relative path inside `root_dir`.
    pub path: String,
    /// Section title.
    pub title: String,
    /// Heading/page/slide/sheet kind.
    pub kind: String,
    /// Extracted plain text (spotlighted at connector boundary).
    pub text: String,
    /// Optional source span.
    pub span: Option<TextSpanData>,
    /// Locality marker (`"LocalOnly"`).
    pub locality: String,
    /// Source `BLAKE3` digest.
    pub blake3: String,
    /// Extra structured metadata (e.g. `needs_ocr`, `page_artifact_ref`, frontmatter).
    pub metadata: BTreeMap<String, JsonValue>,
}

/// Serializable line/byte span matching `gap_index::TextSpan`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TextSpanData {
    /// 1-based start line.
    pub start_line: usize,
    /// 1-based end line.
    pub end_line: usize,
    /// 0-based start byte offset.
    pub start_byte: usize,
    /// 0-based exclusive end byte offset.
    pub end_byte: usize,
}

impl TextSpanData {
    /// Constructs a new [`TextSpanData`], clamping `end_line >= start_line` and `end_byte >= start_byte`.
    #[must_use]
    pub const fn new(
        start_line: usize,
        end_line: usize,
        start_byte: usize,
        end_byte: usize,
    ) -> Self {
        Self {
            start_line,
            end_line: if end_line < start_line {
                start_line
            } else {
                end_line
            },
            start_byte,
            end_byte: if end_byte < start_byte {
                start_byte
            } else {
                end_byte
            },
        }
    }
}

impl From<TextSpan> for TextSpanData {
    fn from(s: TextSpan) -> Self {
        Self {
            start_line: s.start_line,
            end_line: s.end_line,
            start_byte: s.start_byte,
            end_byte: s.end_byte,
        }
    }
}

impl From<TextSpanData> for TextSpan {
    fn from(s: TextSpanData) -> Self {
        Self::new(s.start_line, s.end_line, s.start_byte, s.end_byte)
    }
}

/// Forward links, backlinks, and embeds for a visible document (denied targets strictly omitted).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DocLinksNeighborhood {
    /// Source document relative path.
    pub path: String,
    /// Resolved forward wikilinks to visible documents.
    pub forward_links: Vec<ResolvedLink>,
    /// Visible documents linking to this note.
    pub backlinks: Vec<ResolvedLink>,
    /// Resolved `![[embeds]]` pointing to visible documents.
    pub embeds: Vec<ResolvedLink>,
    /// Normalized tags on this document.
    pub tags: Vec<String>,
    /// Locality marker (`"LocalOnly"`).
    pub locality: String,
}

/// Single resolved link edge between two visible documents.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResolvedLink {
    /// Relative path of the source document.
    pub source_path: String,
    /// Relative path of the target document.
    pub target_path: String,
    /// Optional `#heading` or `#^block-id` subpath.
    pub subpath: Option<String>,
    /// Optional `|alias` label.
    pub alias: Option<String>,
    /// Whether the link is an embed (`![[...]]`).
    pub is_embed: bool,
    /// 1-based line number in the source document.
    pub line: usize,
}

/// Internal cached representation of a single visible indexed document.
#[derive(Debug, Clone)]
enum DocContent {
    Markdown(ParsedNote),
    Canvas(CanvasGraph),
    Pdf(PdfExtraction),
    Spreadsheet(SpreadsheetWorkbook),
    OfficeDoc(OfficeDocument),
    OfficeDeck(OfficeDeck),
    Misc(ParsedMiscDoc),
    Zip(ZipManifest),
    Binary(ArtifactRef),
}

#[derive(Debug, Clone)]
struct IndexedDocState {
    rel_path: String,
    blake3: String,
    doc_node_id: String,
    store_node_ids: Vec<NodeId>,
    title: String,
    kind: String,
    content: DocContent,
    locality: String,
    tags: BTreeSet<String>,
    aliases: Vec<String>,
}

#[derive(Debug)]
struct IndexSnapshot {
    docs: BTreeMap<String, IndexedDocState>,
    tree: Arc<HierarchicalTreeIndex>,
}

impl Default for IndexSnapshot {
    fn default() -> Self {
        Self {
            docs: BTreeMap::new(),
            tree: Arc::new(HierarchicalTreeIndex::empty()),
        }
    }
}

/// Shared universal document and knowledge graph indexer (`DOC-001`..`DOC-012`).
pub struct DocsIndexer<S: ContextStore> {
    config: DocsIndexerConfig,
    root_canonical: PathBuf,
    store: Arc<S>,
    tenant: TenantScope,
    writer: Caller,
    state: Arc<RwLock<IndexSnapshot>>,
}

impl<S: ContextStore> DocsIndexer<S> {
    /// Creates a new [`DocsIndexer`] after canonicalizing `config.root_dir` (`DOC-009`).
    ///
    /// # Errors
    ///
    /// Returns [`NgcErrorCode::FailedPrecondition`] if `root_dir` cannot be canonicalized.
    pub fn new(
        config: DocsIndexerConfig,
        store: Arc<S>,
        tenant: TenantScope,
        writer: Caller,
    ) -> NgcResult<Self> {
        let root_canonical = canonicalize_root(&config.root_dir)?;
        Ok(Self {
            config,
            root_canonical,
            store,
            tenant,
            writer,
            state: Arc::new(RwLock::new(IndexSnapshot {
                docs: BTreeMap::new(),
                tree: Arc::new(HierarchicalTreeIndex::empty()),
            })),
        })
    }

    /// Borrows the indexer configuration.
    #[must_use]
    pub const fn config(&self) -> &DocsIndexerConfig {
        &self.config
    }

    /// Returns the canonicalized branch `root_dir`.
    #[must_use]
    pub fn root_canonical(&self) -> &Path {
        &self.root_canonical
    }

    /// Borrows the backing [`ContextStore`].
    #[must_use]
    pub const fn store(&self) -> &Arc<S> {
        &self.store
    }

    /// Borrows the owning [`TenantScope`].
    #[must_use]
    pub const fn tenant(&self) -> &TenantScope {
        &self.tenant
    }

    /// Borrows the writer [`Caller`].
    #[must_use]
    pub const fn writer(&self) -> &Caller {
        &self.writer
    }

    /// Returns the latest immutable [`HierarchicalTreeIndex`] snapshot.
    #[must_use]
    pub fn tree_index(&self) -> Arc<HierarchicalTreeIndex> {
        self.state
            .read()
            .map(|g| Arc::clone(&g.tree))
            .unwrap_or_else(|_| Arc::new(HierarchicalTreeIndex::empty()))
    }

    /// Incrementally scans `root_dir`, skipping unchanged files via `BLAKE3`, excluding denied
    /// globs/tags/private notes with zero leakage, and tombstoning deleted or newly-denied files
    /// (`DOC-002`, `DOC-008`, `DOC-009`, `DOC-011`).
    ///
    /// # Errors
    ///
    /// Returns a store error only if `ContextStore` writes/tombstones fail fatally.
    pub fn index_all(&self) -> NgcResult<DocsIndexReport> {
        let mut report = DocsIndexReport::default();
        let mut discovered: BTreeMap<String, PathBuf> = BTreeMap::new();
        let mut visited_dirs: BTreeSet<PathBuf> = BTreeSet::new();
        walk_confined_files(
            &self.root_canonical,
            &self.root_canonical,
            &self.config.denied_globs,
            &mut visited_dirs,
            &mut discovered,
            &mut report.errors,
        );

        let previous_docs: BTreeMap<String, IndexedDocState> = self
            .state
            .read()
            .map(|g| g.docs.clone())
            .unwrap_or_default();

        let mut next_docs: BTreeMap<String, IndexedDocState> = BTreeMap::new();
        let mut to_tombstone: Vec<NodeId> = Vec::new();
        let mut dirty = false;

        // Tombstone deleted files or files now matching denied_globs/hard exclusions.
        for (old_rel, old_state) in &previous_docs {
            if !discovered.contains_key(old_rel) {
                to_tombstone.extend(old_state.store_node_ids.iter().cloned());
                report.files_tombstoned += 1;
                dirty = true;
            }
        }

        // Evaluate discovered files deterministically.
        for (rel_path, canonical_path) in discovered {
            let bytes = match read_file_bounded(&canonical_path, self.config.max_file_bytes) {
                Ok(b) => b,
                Err(err) => {
                    report.errors.push(format!("{rel_path}: {}", err.message()));
                    if let Some(old_state) = previous_docs.get(&rel_path) {
                        to_tombstone.extend(old_state.store_node_ids.iter().cloned());
                        report.files_tombstoned += 1;
                        dirty = true;
                    }
                    continue;
                }
            };
            let digest = blake3_hex(&bytes);
            if let Some(old_state) = previous_docs.get(&rel_path)
                && old_state.blake3 == digest
            {
                next_docs.insert(rel_path, old_state.clone());
                report.files_skipped += 1;
                continue;
            }

            match self.parse_single_file(&rel_path, &canonical_path, &bytes, &digest) {
                Ok(Some(new_state)) => {
                    if let Some(old_state) = previous_docs.get(&rel_path) {
                        // Tombstone stale section nodes removed by this edit.
                        let new_set: BTreeSet<&NodeId> = new_state.store_node_ids.iter().collect();
                        for old_id in &old_state.store_node_ids {
                            if !new_set.contains(old_id) {
                                to_tombstone.push(old_id.clone());
                            }
                        }
                        report.files_updated += 1;
                    } else {
                        report.files_indexed += 1;
                    }
                    next_docs.insert(rel_path, new_state);
                    dirty = true;
                }
                Ok(None) => {
                    // Private / denied via frontmatter or tag: omit completely & tombstone prior state!
                    if let Some(old_state) = previous_docs.get(&rel_path) {
                        to_tombstone.extend(old_state.store_node_ids.iter().cloned());
                        report.files_tombstoned += 1;
                        dirty = true;
                    }
                }
                Err(err) => {
                    report.errors.push(format!("{rel_path}: {}", err.message()));
                    if let Some(old_state) = previous_docs.get(&rel_path) {
                        to_tombstone.extend(old_state.store_node_ids.iter().cloned());
                        report.files_tombstoned += 1;
                        dirty = true;
                    }
                }
            }
        }

        // Apply tombstones first.
        for nid in to_tombstone {
            let _ = self.store.tombstone_node(&self.tenant, &self.writer, &nid);
        }

        if dirty
            || self
                .state
                .read()
                .is_ok_and(|g| g.docs.is_empty() && !next_docs.is_empty())
        {
            let new_tree = self.persist_and_build_tree(&next_docs)?;
            if let Ok(mut guard) = self.state.write() {
                guard.docs = next_docs;
                guard.tree = Arc::new(new_tree);
            }
        }

        report.visible_documents = self.state.read().map(|g| g.docs.len()).unwrap_or(0);
        Ok(report)
    }

    /// Re-indexes a single relative file path (used after safe vault/office mutations).
    pub fn reindex_single(&self, rel_raw: &str) -> NgcResult<()> {
        let (rel, canonical) = resolve_existing_confined(&self.root_canonical, rel_raw)?;
        if is_hard_excluded_path(&rel) || matches_any_glob(&self.config.denied_globs, &rel) {
            return self.remove_from_index(&rel);
        }
        let bytes = read_file_bounded(&canonical, self.config.max_file_bytes)?;
        let digest = blake3_hex(&bytes);
        let parsed = self.parse_single_file(&rel, &canonical, &bytes, &digest)?;
        let mut next_docs: BTreeMap<String, IndexedDocState> = self
            .state
            .read()
            .map(|g| g.docs.clone())
            .unwrap_or_default();
        let mut to_tombstone = Vec::new();
        match parsed {
            Some(new_state) => {
                if let Some(old_state) = next_docs.insert(rel, new_state.clone()) {
                    let new_set: BTreeSet<&NodeId> = new_state.store_node_ids.iter().collect();
                    for oid in &old_state.store_node_ids {
                        if !new_set.contains(oid) {
                            to_tombstone.push(oid.clone());
                        }
                    }
                }
            }
            None => {
                if let Some(old_state) = next_docs.remove(&rel) {
                    to_tombstone.extend(old_state.store_node_ids);
                }
            }
        }
        for nid in to_tombstone {
            let _ = self.store.tombstone_node(&self.tenant, &self.writer, &nid);
        }
        let new_tree = self.persist_and_build_tree(&next_docs)?;
        if let Ok(mut guard) = self.state.write() {
            guard.docs = next_docs;
            guard.tree = Arc::new(new_tree);
        }
        Ok(())
    }

    fn remove_from_index(&self, rel: &str) -> NgcResult<()> {
        let mut next_docs: BTreeMap<String, IndexedDocState> = self
            .state
            .read()
            .map(|g| g.docs.clone())
            .unwrap_or_default();
        if let Some(old_state) = next_docs.remove(rel) {
            for nid in old_state.store_node_ids {
                let _ = self.store.tombstone_node(&self.tenant, &self.writer, &nid);
            }
            let new_tree = self.persist_and_build_tree(&next_docs)?;
            if let Ok(mut guard) = self.state.write() {
                guard.docs = next_docs;
                guard.tree = Arc::new(new_tree);
            }
        }
        Ok(())
    }

    /// Returns visible hierarchical outline entries (`doc_outline`, `DOC-002`).
    #[must_use]
    pub fn outline(&self, rel_path: Option<&str>, max_depth: usize) -> Vec<OutlineEntry> {
        let Ok(guard) = self.state.read() else {
            return Vec::new();
        };
        let root_id = match rel_path {
            Some(p) if !p.trim().is_empty() => {
                let key = p.trim().trim_start_matches("./");
                let Some(doc) = guard.docs.get(key) else {
                    return Vec::new();
                };
                Some(doc.doc_node_id.clone())
            }
            _ => None,
        };
        guard
            .tree
            .outline(&self.tenant, root_id.as_deref(), max_depth, false)
    }

    /// Runs deterministic vectorless or hybrid structural search (`doc_search`, `DOC-002`).
    ///
    /// # Errors
    ///
    /// Returns [`NgcErrorCode::InvalidArgument`] if `DenseOnly` is requested without dense scores.
    pub fn search_docs(
        &self,
        query: &str,
        mode: RetrievalMode,
        allowed_kinds: Option<&BTreeSet<String>>,
        dense_scores: Option<&HashMap<String, f32>>,
        first: usize,
    ) -> NgcResult<Vec<StructuralSearchHit>> {
        let tree = self.tree_index();
        let hooks = StructuralQueryHooks {
            dense_scores,
            allowed_kinds,
            ..StructuralQueryHooks::default()
        };
        tree.search_structural(&self.tenant, query, mode, hooks, 0.25, first)
            .map_err(|err| NgcErrorInfo::new(NgcErrorCode::InvalidArgument, err.message()))
    }

    /// Returns a visible document's section, page, slide, or full body (`doc_section`, `DOC-002`).
    #[must_use]
    pub fn get_section(&self, rel_path: &str, section: Option<&str>) -> Option<DocSectionPayload> {
        let key = rel_path.trim().trim_start_matches("./");
        let guard = self.state.read().ok()?;
        let doc = guard.docs.get(key)?;
        let selector = section.map(str::trim).filter(|s| !s.is_empty());

        match &doc.content {
            DocContent::Markdown(note) => {
                let chosen = match selector {
                    Some(sel) => {
                        let slug = slugify(sel);
                        note.sections
                            .iter()
                            .find(|s| s.title.eq_ignore_ascii_case(sel) || s.anchor == slug)?
                    }
                    None => note.sections.first()?,
                };
                let mut metadata = BTreeMap::new();
                metadata.insert(
                    "frontmatter".to_owned(),
                    serde_json::to_value(&note.frontmatter.properties).unwrap_or(JsonValue::Null),
                );
                metadata.insert(
                    "tags".to_owned(),
                    serde_json::to_value(&note.tags).unwrap_or(JsonValue::Null),
                );
                metadata.insert(
                    "callouts".to_owned(),
                    serde_json::to_value(&note.callouts).unwrap_or(JsonValue::Null),
                );
                Some(DocSectionPayload {
                    path: doc.rel_path.clone(),
                    title: chosen.title.clone(),
                    kind: "Heading".to_owned(),
                    text: chosen.text.clone(),
                    span: Some(chosen.span),
                    locality: doc.locality.clone(),
                    blake3: doc.blake3.clone(),
                    metadata,
                })
            }
            DocContent::Pdf(pdf) => {
                let page_num = selector.and_then(|s| s.trim_start_matches('p').parse::<u32>().ok());
                let page = match page_num {
                    Some(n) => pdf.pages.iter().find(|p| p.page_number == n)?,
                    None => pdf.pages.first()?,
                };
                let mut metadata = BTreeMap::new();
                metadata.insert("page_number".to_owned(), JsonValue::from(page.page_number));
                metadata.insert(
                    "text_density".to_owned(),
                    serde_json::json!(page.text_density),
                );
                metadata.insert("needs_ocr".to_owned(), JsonValue::Bool(page.needs_ocr));
                metadata.insert(
                    "tier2_unavailable".to_owned(),
                    JsonValue::Bool(pdf.tier2_unavailable),
                );
                metadata.insert(
                    "page_range".to_owned(),
                    JsonValue::String(page.page_range.clone()),
                );
                if let Some(ref aref) = page.page_artifact_ref {
                    metadata.insert(
                        "page_artifact_ref".to_owned(),
                        serde_json::to_value(aref).unwrap_or(JsonValue::Null),
                    );
                }
                metadata.insert(
                    "pdf_metadata".to_owned(),
                    serde_json::to_value(&pdf.metadata).unwrap_or(JsonValue::Null),
                );
                metadata.insert(
                    "bookmarks".to_owned(),
                    serde_json::to_value(&pdf.bookmarks).unwrap_or(JsonValue::Null),
                );
                Some(DocSectionPayload {
                    path: doc.rel_path.clone(),
                    title: format!("Page {}", page.page_number),
                    kind: "Page".to_owned(),
                    text: page.text.clone(),
                    span: None,
                    locality: doc.locality.clone(),
                    blake3: doc.blake3.clone(),
                    metadata,
                })
            }
            DocContent::OfficeDoc(odoc) => {
                let block = match selector {
                    Some(sel) => odoc.blocks.iter().find(|b| {
                        b.text
                            .to_ascii_lowercase()
                            .contains(&sel.to_ascii_lowercase())
                    })?,
                    None => odoc.blocks.first()?,
                };
                let mut metadata = BTreeMap::new();
                metadata.insert(
                    "block_kind".to_owned(),
                    JsonValue::String(block.kind.clone()),
                );
                metadata.insert("level".to_owned(), JsonValue::from(block.level));
                if !block.table_rows.is_empty() {
                    metadata.insert(
                        "table_rows".to_owned(),
                        serde_json::to_value(&block.table_rows).unwrap_or(JsonValue::Null),
                    );
                }
                Some(DocSectionPayload {
                    path: doc.rel_path.clone(),
                    title: if block.kind == "heading" {
                        block.text.clone()
                    } else {
                        doc.title.clone()
                    },
                    kind: "Block".to_owned(),
                    text: block.text.clone(),
                    span: None,
                    locality: doc.locality.clone(),
                    blake3: doc.blake3.clone(),
                    metadata,
                })
            }
            DocContent::OfficeDeck(deck) => {
                let slide_num = selector.and_then(|s| s.parse::<u32>().ok());
                let slide = match slide_num {
                    Some(n) => deck.slides.iter().find(|s| s.slide_number == n)?,
                    None => deck.slides.first()?,
                };
                let mut metadata = BTreeMap::new();
                metadata.insert(
                    "slide_number".to_owned(),
                    JsonValue::from(slide.slide_number),
                );
                metadata.insert("notes".to_owned(), JsonValue::String(slide.notes.clone()));
                metadata.insert(
                    "shapes".to_owned(),
                    serde_json::to_value(&slide.shapes).unwrap_or(JsonValue::Null),
                );
                Some(DocSectionPayload {
                    path: doc.rel_path.clone(),
                    title: slide.title.clone(),
                    kind: "Slide".to_owned(),
                    text: slide.shapes.join("\n"),
                    span: None,
                    locality: doc.locality.clone(),
                    blake3: doc.blake3.clone(),
                    metadata,
                })
            }
            DocContent::Spreadsheet(wb) => {
                let sheet = match selector {
                    Some(sel) => wb.sheets.iter().find(|s| s.name == sel)?,
                    None => wb.sheets.first()?,
                };
                let mut metadata = BTreeMap::new();
                metadata.insert("row_count".to_owned(), JsonValue::from(sheet.row_count));
                metadata.insert("col_count".to_owned(), JsonValue::from(sheet.col_count));
                metadata.insert("truncated".to_owned(), JsonValue::Bool(sheet.truncated));
                Some(DocSectionPayload {
                    path: doc.rel_path.clone(),
                    title: sheet.name.clone(),
                    kind: "Sheet".to_owned(),
                    text: sheet
                        .cells
                        .iter()
                        .map(|c| format!("{}={}", c.a1, c.value))
                        .collect::<Vec<_>>()
                        .join("\n"),
                    span: None,
                    locality: doc.locality.clone(),
                    blake3: doc.blake3.clone(),
                    metadata,
                })
            }
            DocContent::Misc(misc) => {
                let sec = match selector {
                    Some(sel) => misc
                        .sections
                        .iter()
                        .find(|s| s.title.eq_ignore_ascii_case(sel))?,
                    None => misc.sections.first()?,
                };
                Some(DocSectionPayload {
                    path: doc.rel_path.clone(),
                    title: sec.title.clone(),
                    kind: "Heading".to_owned(),
                    text: sec.text.clone(),
                    span: Some(sec.span),
                    locality: doc.locality.clone(),
                    blake3: doc.blake3.clone(),
                    metadata: BTreeMap::new(),
                })
            }
            DocContent::Zip(manifest) => {
                let summary = manifest
                    .entries
                    .iter()
                    .map(|e| format!("{} ({}B)", e.name, e.uncompressed_size))
                    .collect::<Vec<_>>()
                    .join("\n");
                let mut metadata = BTreeMap::new();
                metadata.insert(
                    "entry_count".to_owned(),
                    JsonValue::from(manifest.entry_count),
                );
                metadata.insert(
                    "total_uncompressed_bytes".to_owned(),
                    JsonValue::from(manifest.total_uncompressed_bytes),
                );
                metadata.insert(
                    "contains_macros".to_owned(),
                    JsonValue::Bool(manifest.contains_macros),
                );
                Some(DocSectionPayload {
                    path: doc.rel_path.clone(),
                    title: doc.title.clone(),
                    kind: "Archive".to_owned(),
                    text: summary,
                    span: None,
                    locality: doc.locality.clone(),
                    blake3: doc.blake3.clone(),
                    metadata,
                })
            }
            DocContent::Binary(aref) => {
                let mut metadata = BTreeMap::new();
                metadata.insert(
                    "artifact_ref".to_owned(),
                    serde_json::to_value(aref).unwrap_or(JsonValue::Null),
                );
                Some(DocSectionPayload {
                    path: doc.rel_path.clone(),
                    title: doc.title.clone(),
                    kind: "Artifact".to_owned(),
                    text: format!("{} ({} bytes)", aref.mime_type, aref.byte_size),
                    span: None,
                    locality: doc.locality.clone(),
                    blake3: doc.blake3.clone(),
                    metadata,
                })
            }
            DocContent::Canvas(canvas) => {
                let resolver = build_link_resolver(&guard.docs);
                let filtered = filter_canvas_graph(&doc.rel_path, canvas, &guard.docs, &resolver);
                let mut metadata = BTreeMap::new();
                metadata.insert(
                    "node_count".to_owned(),
                    JsonValue::from(filtered.nodes.len()),
                );
                metadata.insert(
                    "edge_count".to_owned(),
                    JsonValue::from(filtered.edges.len()),
                );
                Some(DocSectionPayload {
                    path: doc.rel_path.clone(),
                    title: doc.title.clone(),
                    kind: "Canvas".to_owned(),
                    text: serde_json::to_string(&filtered).unwrap_or_default(),
                    span: None,
                    locality: doc.locality.clone(),
                    blake3: doc.blake3.clone(),
                    metadata,
                })
            }
        }
    }

    /// Returns resolved forward links, backlinks, and embeds for a visible document, strictly
    /// omitting any link involving a denied/private note (`DOC-008`, `ING-065`).
    #[must_use]
    pub fn links_neighborhood(&self, rel_path: &str) -> Option<DocLinksNeighborhood> {
        let key = rel_path.trim().trim_start_matches("./");
        let guard = self.state.read().ok()?;
        let doc = guard.docs.get(key)?;
        let resolver = build_link_resolver(&guard.docs);

        let mut forward_links = Vec::new();
        let mut embeds = Vec::new();
        if let DocContent::Markdown(ref note) = doc.content {
            for link in &note.links {
                let target_rel = if link.target.is_empty() {
                    Some(key.to_owned())
                } else {
                    resolve_wikilink_target(&resolver, &link.target)
                };
                let Some(t_rel) = target_rel else {
                    continue;
                };
                if !guard.docs.contains_key(&t_rel) {
                    continue;
                }
                let item = ResolvedLink {
                    source_path: key.to_owned(),
                    target_path: t_rel,
                    subpath: link.subpath.clone(),
                    alias: link.alias.clone(),
                    is_embed: link.is_embed,
                    line: link.line,
                };
                if link.is_embed {
                    embeds.push(item);
                } else {
                    forward_links.push(item);
                }
            }
        }

        let mut backlinks = Vec::new();
        for (src_rel, src_doc) in &guard.docs {
            if let DocContent::Markdown(ref note) = src_doc.content {
                for link in &note.links {
                    if link.target.is_empty() {
                        continue;
                    }
                    if let Some(t_rel) = resolve_wikilink_target(&resolver, &link.target)
                        && t_rel == key
                    {
                        backlinks.push(ResolvedLink {
                            source_path: src_rel.clone(),
                            target_path: key.to_owned(),
                            subpath: link.subpath.clone(),
                            alias: link.alias.clone(),
                            is_embed: link.is_embed,
                            line: link.line,
                        });
                    }
                }
            }
        }

        Some(DocLinksNeighborhood {
            path: key.to_owned(),
            forward_links,
            backlinks,
            embeds,
            tags: doc.tags.iter().cloned().collect(),
            locality: doc.locality.clone(),
        })
    }

    /// Returns unchecked tasks across visible Obsidian notes (`vault_open_tasks`, `DOC-003`, `DOC-008`).
    #[must_use]
    pub fn open_tasks(
        &self,
        path_filter: Option<&str>,
        tag_filter: Option<&str>,
    ) -> Vec<VaultTask> {
        let Ok(guard) = self.state.read() else {
            return Vec::new();
        };
        let norm_tag = tag_filter.map(crate::security::normalize_tag);
        let p_filter = path_filter
            .map(|p| p.trim().trim_start_matches("./"))
            .filter(|s| !s.is_empty());
        let mut out = Vec::new();
        for (rel, doc) in &guard.docs {
            if let Some(pf) = p_filter
                && rel != pf
            {
                continue;
            }
            if let DocContent::Markdown(ref note) = doc.content {
                for t in &note.tasks {
                    if t.checked {
                        continue;
                    }
                    if let Some(ref tf) = norm_tag
                        && !t.tags.iter().any(|x| x == tf)
                        && !doc.tags.contains(tf)
                    {
                        continue;
                    }
                    out.push(t.clone());
                }
            }
        }
        out
    }

    /// Returns a privacy-filtered `.canvas` graph with any file nodes referencing denied or absent
    /// paths (and their incident edges) completely stripped (`DOC-003`, `DOC-008`).
    #[must_use]
    pub fn canvas_graph(&self, rel_path: &str) -> Option<CanvasGraph> {
        let key = rel_path.trim().trim_start_matches("./");
        let guard = self.state.read().ok()?;
        let doc = guard.docs.get(key)?;
        let DocContent::Canvas(ref raw_graph) = doc.content else {
            return None;
        };
        let resolver = build_link_resolver(&guard.docs);
        Some(filter_canvas_graph(key, raw_graph, &guard.docs, &resolver))
    }

    /// Returns count of currently visible indexed documents (zero denied leakage).
    #[must_use]
    pub fn visible_document_count(&self) -> usize {
        self.state.read().map(|g| g.docs.len()).unwrap_or(0)
    }

    fn parse_single_file(
        &self,
        rel_path: &str,
        canonical_path: &Path,
        bytes: &[u8],
        digest: &str,
    ) -> NgcResult<Option<IndexedDocState>> {
        let lower = rel_path.to_ascii_lowercase();
        if self.config.block_macros && is_macro_extension(&lower) {
            return Err(crate::security::forbidden(format!(
                "macro-enabled Office format `{rel_path}` is blocked"
            )));
        }
        let doc_node_id = stable_doc_node_id(&self.config.branch_id, rel_path);
        let office_opts = self.config.office_read_options();

        let (title, kind, content, tags, aliases): (
            String,
            &'static str,
            DocContent,
            BTreeSet<String>,
            Vec<String>,
        ) = if lower.ends_with(".md") || lower.ends_with(".markdown") {
            let text = std::str::from_utf8(bytes).map_err(|_| {
                NgcErrorInfo::new(NgcErrorCode::InvalidArgument, "invalid UTF-8 markdown file")
            })?;
            let note = parse_markdown_note(rel_path, text);
            if is_note_private(
                rel_path,
                &note.frontmatter,
                &note.tags,
                &self.config.denied_globs,
                &self.config.denied_tags,
            ) {
                return Ok(None);
            }
            let tags = note.tags.clone();
            let aliases = note.frontmatter.aliases.clone();
            let title = note.title.clone();
            (title, "Document", DocContent::Markdown(note), tags, aliases)
        } else if lower.ends_with(".canvas") {
            let text = std::str::from_utf8(bytes).map_err(|_| {
                NgcErrorInfo::new(NgcErrorCode::InvalidArgument, "invalid UTF-8 canvas file")
            })?;
            let graph = parse_canvas_json(rel_path, text)?;
            (
                file_stem(rel_path),
                "Canvas",
                DocContent::Canvas(graph),
                BTreeSet::new(),
                Vec::new(),
            )
        } else if lower.ends_with(".pdf") {
            let pdf = extract_pdf(
                rel_path,
                canonical_path,
                bytes,
                PdfExtractOptions {
                    min_text_density: self.config.min_pdf_text_density,
                    trust_tier: self.config.trust_tier,
                    ..PdfExtractOptions::default()
                },
            )?;
            let title = pdf
                .metadata
                .get("title")
                .cloned()
                .unwrap_or_else(|| file_stem(rel_path));
            (
                title,
                "Document",
                DocContent::Pdf(pdf),
                BTreeSet::new(),
                Vec::new(),
            )
        } else if lower.ends_with(".xlsx") || lower.ends_with(".ods") {
            let wb = read_spreadsheet(rel_path, bytes, None, &office_opts)?;
            (
                file_stem(rel_path),
                "Workbook",
                DocContent::Spreadsheet(wb),
                BTreeSet::new(),
                Vec::new(),
            )
        } else if lower.ends_with(".docx") {
            let doc = read_docx(rel_path, bytes, &office_opts)?;
            let title = doc.title.clone();
            (
                title,
                "Document",
                DocContent::OfficeDoc(doc),
                BTreeSet::new(),
                Vec::new(),
            )
        } else if lower.ends_with(".odt") {
            let doc = read_odt(rel_path, bytes, &office_opts)?;
            let title = doc.title.clone();
            (
                title,
                "Document",
                DocContent::OfficeDoc(doc),
                BTreeSet::new(),
                Vec::new(),
            )
        } else if lower.ends_with(".pptx") {
            let deck = read_pptx(rel_path, bytes, &office_opts)?;
            (
                file_stem(rel_path),
                "Deck",
                DocContent::OfficeDeck(deck),
                BTreeSet::new(),
                Vec::new(),
            )
        } else if lower.ends_with(".odp") {
            let deck = read_odp(rel_path, bytes, &office_opts)?;
            (
                file_stem(rel_path),
                "Deck",
                DocContent::OfficeDeck(deck),
                BTreeSet::new(),
                Vec::new(),
            )
        } else if lower.ends_with(".html") || lower.ends_with(".htm") {
            let text = std::str::from_utf8(bytes).map_err(|_| {
                NgcErrorInfo::new(NgcErrorCode::InvalidArgument, "invalid UTF-8 html file")
            })?;
            let misc = parse_html_sections(rel_path, text);
            let title = misc.title.clone();
            (
                title,
                "Document",
                DocContent::Misc(misc),
                BTreeSet::new(),
                Vec::new(),
            )
        } else if lower.ends_with(".txt") || lower.ends_with(".rst") {
            let text = std::str::from_utf8(bytes).map_err(|_| {
                NgcErrorInfo::new(NgcErrorCode::InvalidArgument, "invalid UTF-8 text file")
            })?;
            let misc = parse_plain_text_sections(rel_path, text);
            let title = misc.title.clone();
            (
                title,
                "Document",
                DocContent::Misc(misc),
                BTreeSet::new(),
                Vec::new(),
            )
        } else if lower.ends_with(".zip") {
            let manifest = list_zip_manifest(
                bytes,
                self.config.max_file_bytes,
                self.config.max_zip_ratio,
                self.config.max_zip_entries,
                self.config.block_macros,
            )?;
            (
                file_stem(rel_path),
                "Archive",
                DocContent::Zip(manifest),
                BTreeSet::new(),
                Vec::new(),
            )
        } else {
            let aref =
                unknown_binary_artifact(rel_path, canonical_path, bytes, self.config.trust_tier);
            (
                file_stem(rel_path),
                "Artifact",
                DocContent::Binary(aref),
                BTreeSet::new(),
                Vec::new(),
            )
        };

        let store_node_ids = collect_store_node_ids(&doc_node_id, &content)?;
        Ok(Some(IndexedDocState {
            rel_path: rel_path.to_owned(),
            blake3: digest.to_owned(),
            doc_node_id,
            store_node_ids,
            title,
            kind: kind.to_owned(),
            content,
            locality: LOCALITY_LOCAL_ONLY.to_owned(),
            tags,
            aliases,
        }))
    }

    fn persist_and_build_tree(
        &self,
        docs: &BTreeMap<String, IndexedDocState>,
    ) -> NgcResult<HierarchicalTreeIndex> {
        let resolver = build_link_resolver(docs);
        let mut tree_nodes: Vec<TreeNode> = Vec::new();
        let mut tree_edges: Vec<TreeEdge> = Vec::new();
        let mut store_nodes: Vec<NewNode> = Vec::new();
        let mut store_edges: Vec<NewEdge> = Vec::new();
        let mut known_node_ids: BTreeSet<String> = BTreeSet::new();

        for doc in docs.values() {
            let tags_joined = doc.tags.iter().cloned().collect::<Vec<_>>().join(" ");
            let mut root_node = TreeNode::new(
                doc.doc_node_id.clone(),
                None,
                doc.kind.clone(),
                doc.title.clone(),
            )
            .with_metadata("file", doc.rel_path.clone())
            .with_metadata("blake3", doc.blake3.clone())
            .with_metadata("locality", doc.locality.clone())
            .with_metadata("tags", tags_joined.clone());
            let doc_summary = summarize_doc_content(&doc.content, &doc.rel_path, docs, &resolver);
            root_node = root_node.with_summary(doc_summary.clone());
            tree_nodes.push(root_node);

            let mut props = JsonMap::new();
            props.insert("path".to_owned(), JsonValue::String(doc.rel_path.clone()));
            props.insert("blake3".to_owned(), JsonValue::String(doc.blake3.clone()));
            props.insert(
                "locality".to_owned(),
                JsonValue::String(doc.locality.clone()),
            );
            if !doc.tags.is_empty() {
                props.insert(
                    "tags".to_owned(),
                    serde_json::to_value(&doc.tags).unwrap_or(JsonValue::Null),
                );
            }
            known_node_ids.insert(doc.doc_node_id.clone());
            store_nodes.push(make_new_node(
                &doc.doc_node_id,
                &doc.kind,
                &doc.title,
                Some(&doc_summary),
                props,
                &doc.blake3,
            )?);

            // Emit child nodes into both HierarchicalTreeIndex and ContextStore.
            emit_children(
                doc,
                &mut tree_nodes,
                &mut tree_edges,
                &mut store_nodes,
                &mut store_edges,
                &mut known_node_ids,
            )?;
        }

        // Emit cross-document link/embed edges strictly between visible documents only (`DOC-008`).
        for doc in docs.values() {
            if let DocContent::Markdown(ref note) = doc.content {
                for (idx, link) in note.links.iter().enumerate() {
                    if link.target.is_empty() {
                        continue;
                    }
                    let Some(target_rel) = resolve_wikilink_target(&resolver, &link.target) else {
                        continue;
                    };
                    let Some(target_doc) = docs.get(&target_rel) else {
                        continue;
                    };
                    if !known_node_ids.contains(&target_doc.doc_node_id) {
                        continue;
                    }
                    tree_edges.push(TreeEdge::new(
                        doc.doc_node_id.clone(),
                        target_doc.doc_node_id.clone(),
                    ));
                    let edge_type = if link.is_embed { "EMBEDS" } else { "LINKS_TO" };
                    let eid = format!(
                        "e:{}:{}:{}:{idx}",
                        doc.doc_node_id, edge_type, target_doc.doc_node_id
                    );
                    let mut eprops = JsonMap::new();
                    eprops.insert("line".to_owned(), JsonValue::from(link.line));
                    if let Some(ref sub) = link.subpath {
                        eprops.insert("subpath".to_owned(), JsonValue::String(sub.clone()));
                    }
                    store_edges.push(make_new_edge(
                        &eid,
                        edge_type,
                        &doc.doc_node_id,
                        &target_doc.doc_node_id,
                        eprops,
                        &doc.blake3,
                    )?);
                }
            }
        }

        // Persist nodes first, then edges, in bounded chunks.
        for chunk in store_nodes.chunks(STORE_BATCH_CHUNK) {
            self.store
                .put_batch(&self.tenant, &self.writer, chunk, &[])
                .map_err(|err| {
                    NgcErrorInfo::new(
                        NgcErrorCode::Internal,
                        format!("store node write failed: {err}"),
                    )
                })?;
        }
        for chunk in store_edges.chunks(STORE_BATCH_CHUNK) {
            self.store
                .put_batch(&self.tenant, &self.writer, &[], chunk)
                .map_err(|err| {
                    NgcErrorInfo::new(
                        NgcErrorCode::Internal,
                        format!("store edge write failed: {err}"),
                    )
                })?;
        }

        HierarchicalTreeIndex::build_for_tenant(
            self.tenant.tenant().clone(),
            tree_nodes,
            tree_edges,
        )
        .map_err(|err| NgcErrorInfo::new(NgcErrorCode::Internal, err.message()))
    }
}

fn walk_confined_files(
    root_canonical: &Path,
    dir: &Path,
    denied_globs: &[String],
    visited_dirs: &mut BTreeSet<PathBuf>,
    out: &mut BTreeMap<String, PathBuf>,
    errors: &mut Vec<String>,
) {
    if !visited_dirs.insert(dir.to_path_buf()) {
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<fs::DirEntry> = rd.flatten().collect();
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            errors.push(format!("{}: symlink skipped", path.display()));
            continue;
        }
        let Ok(canonical) = ensure_canonical_inside(root_canonical, &path) else {
            errors.push(format!("{}: symlink escape rejected", path.display()));
            continue;
        };
        let Ok(rel_os) = canonical.strip_prefix(root_canonical) else {
            continue;
        };
        let rel = rel_os.to_string_lossy().replace('\\', "/");
        if rel.is_empty() {
            continue;
        }
        if rel == ARTIFACT_OUTPUT_SUBDIR || rel.starts_with(&format!("{ARTIFACT_OUTPUT_SUBDIR}/")) {
            continue;
        }
        if is_hard_excluded_path(&rel) || matches_any_glob(denied_globs, &rel) {
            continue;
        }
        if canonical.is_dir() {
            walk_confined_files(
                root_canonical,
                &canonical,
                denied_globs,
                visited_dirs,
                out,
                errors,
            );
        } else if canonical.is_file() {
            out.insert(rel, canonical);
        }
    }
}

fn filter_canvas_graph(
    key: &str,
    raw_graph: &CanvasGraph,
    docs: &BTreeMap<String, IndexedDocState>,
    resolver: &HashMap<String, String>,
) -> CanvasGraph {
    let mut removed_ids = BTreeSet::new();
    let mut nodes: Vec<CanvasNode> = Vec::with_capacity(raw_graph.nodes.len());
    for node in &raw_graph.nodes {
        if node.node_type == "file"
            && let Some(ref file_ref) = node.file
        {
            let norm = file_ref.replace('\\', "/");
            let visible = docs.contains_key(norm.trim_start_matches("./"))
                || resolve_wikilink_target(resolver, &norm).is_some_and(|r| docs.contains_key(&r));
            if !visible {
                removed_ids.insert(node.id.clone());
                continue;
            }
        }
        nodes.push(node.clone());
    }
    let edges: Vec<CanvasEdge> = raw_graph
        .edges
        .iter()
        .filter(|e| !removed_ids.contains(&e.from_node) && !removed_ids.contains(&e.to_node))
        .cloned()
        .collect();
    CanvasGraph {
        path: key.to_owned(),
        nodes,
        edges,
    }
}

fn stable_doc_node_id(branch_id: &str, rel_path: &str) -> String {
    let h = blake3_hex(format!("{branch_id}:{rel_path}").as_bytes());
    format!("doc:{}", &h[..20])
}

fn collect_store_node_ids(doc_node_id: &str, content: &DocContent) -> NgcResult<Vec<NodeId>> {
    let mut ids = vec![to_node_id(doc_node_id)?];
    let child_count = match content {
        DocContent::Markdown(n) => n.sections.len() + n.callouts.len(),
        DocContent::Pdf(p) => p.pages.len() + p.bookmarks.len(),
        DocContent::Spreadsheet(wb) => wb.sheets.len(),
        DocContent::OfficeDoc(d) => d.blocks.len(),
        DocContent::OfficeDeck(d) => d.slides.len(),
        DocContent::Misc(m) => m.sections.len(),
        DocContent::Canvas(_) | DocContent::Zip(_) | DocContent::Binary(_) => 0,
    };
    for idx in 0..child_count {
        ids.push(to_node_id(&format!("{doc_node_id}:c{idx}"))?);
    }
    Ok(ids)
}

fn emit_children(
    doc: &IndexedDocState,
    tree_nodes: &mut Vec<TreeNode>,
    tree_edges: &mut Vec<TreeEdge>,
    store_nodes: &mut Vec<NewNode>,
    store_edges: &mut Vec<NewEdge>,
    known_node_ids: &mut BTreeSet<String>,
) -> NgcResult<()> {
    let mut child_idx = 0usize;
    let mut push_child = |kind: &str,
                          title: &str,
                          summary: &str,
                          span: Option<TextSpan>,
                          mut extra_meta: BTreeMap<String, String>|
     -> NgcResult<()> {
        let cid = format!("{}:c{child_idx}", doc.doc_node_id);
        child_idx += 1;
        extra_meta.insert("file".to_owned(), doc.rel_path.clone());
        extra_meta.insert("blake3".to_owned(), doc.blake3.clone());
        extra_meta.insert("locality".to_owned(), doc.locality.clone());
        let mut tn = TreeNode::new(cid.clone(), Some(doc.doc_node_id.clone()), kind, title)
            .with_summary(summary);
        if let Some(sp) = span {
            tn = tn.with_span(sp);
        }
        for (k, v) in &extra_meta {
            tn = tn.with_metadata(k.clone(), v.clone());
        }
        tree_nodes.push(tn);
        tree_edges.push(TreeEdge::new(doc.doc_node_id.clone(), cid.clone()));

        let mut props = JsonMap::new();
        for (k, v) in extra_meta {
            props.insert(k, JsonValue::String(v));
        }
        known_node_ids.insert(cid.clone());
        store_nodes.push(make_new_node(
            &cid,
            kind,
            title,
            Some(summary),
            props,
            &doc.blake3,
        )?);
        store_edges.push(make_new_edge(
            &format!("e:{}:CONTAINS:{cid}", doc.doc_node_id),
            "CONTAINS",
            &doc.doc_node_id,
            &cid,
            JsonMap::new(),
            &doc.blake3,
        )?);
        Ok(())
    };

    match &doc.content {
        DocContent::Markdown(note) => {
            for sec in &note.sections {
                let mut m = BTreeMap::new();
                m.insert("anchor".to_owned(), sec.anchor.clone());
                m.insert("level".to_owned(), sec.level.to_string());
                push_child("Heading", &sec.title, &sec.text, Some(sec.span.into()), m)?;
            }
            for c in &note.callouts {
                let title = if c.title.is_empty() {
                    format!("[!{}]", c.kind)
                } else {
                    c.title.clone()
                };
                let mut m = BTreeMap::new();
                m.insert("callout_kind".to_owned(), c.kind.clone());
                push_child("Callout", &title, &c.body, None, m)?;
            }
        }
        DocContent::Pdf(pdf) => {
            for page in &pdf.pages {
                let mut m = BTreeMap::new();
                m.insert("page_number".to_owned(), page.page_number.to_string());
                m.insert("needs_ocr".to_owned(), page.needs_ocr.to_string());
                m.insert(
                    "text_density".to_owned(),
                    format!("{:.4}", page.text_density),
                );
                let summary = if page.needs_ocr {
                    format!("Scanned/low-text page {} (needs_ocr)", page.page_number)
                } else {
                    page.text.clone()
                };
                push_child(
                    "Page",
                    &format!("Page {}", page.page_number),
                    &summary,
                    None,
                    m,
                )?;
            }
            for bm in &pdf.bookmarks {
                let mut m = BTreeMap::new();
                m.insert("page".to_owned(), bm.page.to_string());
                m.insert("level".to_owned(), bm.level.to_string());
                push_child("Bookmark", &bm.title, &format!("Page {}", bm.page), None, m)?;
            }
        }
        DocContent::Spreadsheet(wb) => {
            for sheet in &wb.sheets {
                let preview = sheet
                    .cells
                    .iter()
                    .take(8)
                    .map(|c| format!("{}={}", c.a1, c.value))
                    .collect::<Vec<_>>()
                    .join(" ");
                let mut m = BTreeMap::new();
                m.insert("row_count".to_owned(), sheet.row_count.to_string());
                m.insert("col_count".to_owned(), sheet.col_count.to_string());
                push_child("Sheet", &sheet.name, &preview, None, m)?;
            }
        }
        DocContent::OfficeDoc(odoc) => {
            for blk in &odoc.blocks {
                let title = if blk.kind == "heading" {
                    blk.text.clone()
                } else {
                    format!("{} block", blk.kind)
                };
                let mut m = BTreeMap::new();
                m.insert("block_kind".to_owned(), blk.kind.clone());
                m.insert("level".to_owned(), blk.level.to_string());
                push_child("Block", &title, &blk.text, None, m)?;
            }
        }
        DocContent::OfficeDeck(deck) => {
            for slide in &deck.slides {
                let mut body = slide.shapes.join(" ");
                if !slide.notes.is_empty() {
                    body.push(' ');
                    body.push_str(&slide.notes);
                }
                let mut m = BTreeMap::new();
                m.insert("slide_number".to_owned(), slide.slide_number.to_string());
                push_child("Slide", &slide.title, &body, None, m)?;
            }
        }
        DocContent::Misc(misc) => {
            for sec in &misc.sections {
                let mut m = BTreeMap::new();
                m.insert("level".to_owned(), sec.level.to_string());
                push_child("Heading", &sec.title, &sec.text, Some(sec.span.into()), m)?;
            }
        }
        DocContent::Canvas(_) | DocContent::Zip(_) | DocContent::Binary(_) => {}
    }
    Ok(())
}

fn summarize_doc_content(
    content: &DocContent,
    rel_path: &str,
    docs: &BTreeMap<String, IndexedDocState>,
    resolver: &HashMap<String, String>,
) -> String {
    match content {
        DocContent::Markdown(n) => n
            .sections
            .first()
            .map(|s| s.text.clone())
            .unwrap_or_default(),
        DocContent::Canvas(c) => {
            let filtered = filter_canvas_graph(rel_path, c, docs, resolver);
            format!(
                "Canvas with {} nodes and {} edges",
                filtered.nodes.len(),
                filtered.edges.len()
            )
        }
        DocContent::Pdf(p) => {
            if p.needs_ocr {
                format!("PDF {} pages (needs_ocr)", p.page_count)
            } else {
                p.pages
                    .first()
                    .map(|pg| pg.text.clone())
                    .unwrap_or_default()
            }
        }
        DocContent::Spreadsheet(wb) => wb
            .sheets
            .iter()
            .map(|s| s.name.as_str())
            .collect::<Vec<_>>()
            .join(", "),
        DocContent::OfficeDoc(d) => d.blocks.first().map(|b| b.text.clone()).unwrap_or_default(),
        DocContent::OfficeDeck(d) => format!("Deck with {} slides", d.slides.len()),
        DocContent::Misc(m) => m
            .sections
            .first()
            .map(|s| s.text.clone())
            .unwrap_or_default(),
        DocContent::Zip(z) => format!("ZIP archive ({} entries)", z.entry_count),
        DocContent::Binary(a) => format!("{} ({} bytes)", a.mime_type, a.byte_size),
    }
}

fn build_link_resolver(docs: &BTreeMap<String, IndexedDocState>) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for (rel, doc) in docs {
        let lower_rel = rel.to_ascii_lowercase();
        map.insert(lower_rel.clone(), rel.clone());
        if let Some(no_ext) = lower_rel
            .strip_suffix(".md")
            .or_else(|| lower_rel.strip_suffix(".markdown"))
        {
            map.insert(no_ext.to_owned(), rel.clone());
        }
        if let Some(name) = Path::new(rel).file_name().and_then(|s| s.to_str()) {
            map.entry(name.to_ascii_lowercase())
                .or_insert_with(|| rel.clone());
        }
        if let Some(stem) = Path::new(rel).file_stem().and_then(|s| s.to_str()) {
            map.entry(stem.to_ascii_lowercase())
                .or_insert_with(|| rel.clone());
        }
        for alias in &doc.aliases {
            map.entry(alias.to_ascii_lowercase())
                .or_insert_with(|| rel.clone());
        }
    }
    map
}

fn resolve_wikilink_target(resolver: &HashMap<String, String>, raw: &str) -> Option<String> {
    let clean = raw.trim().replace('\\', "/");
    let lower = clean.trim_start_matches("./").to_ascii_lowercase();
    resolver.get(&lower).cloned().or_else(|| {
        let without_md = lower.strip_suffix(".md").unwrap_or(&lower);
        resolver.get(without_md).cloned()
    })
}

fn to_node_id(raw: &str) -> NgcResult<NodeId> {
    NodeId::new(raw)
        .map_err(|err| NgcErrorInfo::new(NgcErrorCode::Internal, format!("invalid node id: {err}")))
}

fn make_new_node(
    id: &str,
    node_type: &str,
    label: &str,
    summary: Option<&str>,
    props: JsonMap<String, JsonValue>,
    blake3: &str,
) -> NgcResult<NewNode> {
    let mut prov = Provenance::new("gap-ngc-docs");
    prov.desc_hash = Some(blake3.to_owned());
    let clamped_label = truncate_utf8(label, 480);
    let clamped_summary = summary.map(|s| truncate_utf8(s, 960));
    Ok(NewNode {
        id: Some(to_node_id(id)?),
        node_type: NodeType::new(node_type).map_err(|err| {
            NgcErrorInfo::new(NgcErrorCode::Internal, format!("invalid node type: {err}"))
        })?,
        label: clamped_label,
        summary: clamped_summary,
        props,
        scope: ScopeSpec::Global,
        provenance: prov,
    })
}

fn make_new_edge(
    id: &str,
    edge_type: &str,
    from: &str,
    to: &str,
    props: JsonMap<String, JsonValue>,
    blake3: &str,
) -> NgcResult<NewEdge> {
    let mut prov = Provenance::new("gap-ngc-docs");
    prov.desc_hash = Some(blake3.to_owned());
    Ok(NewEdge {
        id: Some(EdgeId::new(truncate_utf8(id, 480)).map_err(|err| {
            NgcErrorInfo::new(NgcErrorCode::Internal, format!("invalid edge id: {err}"))
        })?),
        edge_type: gap_store::EdgeType::new(edge_type).map_err(|err| {
            NgcErrorInfo::new(NgcErrorCode::Internal, format!("invalid edge type: {err}"))
        })?,
        from: to_node_id(from)?,
        to: to_node_id(to)?,
        props,
        confidence: Some(1.0),
        resolution: EdgeResolution::Exact,
        provenance: prov,
    })
}

fn truncate_utf8(raw: &str, max_bytes: usize) -> String {
    if raw.len() <= max_bytes {
        return raw.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !raw.is_char_boundary(end) {
        end -= 1;
    }
    raw[..end].to_owned()
}

fn file_stem(rel_path: &str) -> String {
    Path::new(rel_path)
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| rel_path.to_owned())
}

// Re-export CalloutBlock for callers inspecting parsed markdown callouts.
#[doc(hidden)]
pub type _ReexportCallout = CalloutBlock;
#[doc(hidden)]
pub type _ReexportWikiLink = WikiLink;
