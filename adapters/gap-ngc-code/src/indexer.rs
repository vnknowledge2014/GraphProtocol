//! Incremental and reproducible repository graph indexer over `ContextStore` with symbol-level
//! `BLAKE3` delta hashing, symlink confinement, and [`HierarchicalTreeIndex`] construction
//! (`ING-060`..`ING-063`, `KGR-001`..`KGR-012`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use gap_index::{HierarchicalTreeIndex, TextSpan, TreeEdge, TreeNode};
use gap_store::{
    Caller, ContextStore, Direction, Edge, EdgeId, EdgeResolution, EdgeType, NewEdge, NewNode,
    Node, NodeId, NodeType, Provenance, ScopeSpec, StoreError, TenantScope, Timestamp,
    TraverseQuery, TraverseStrategy,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map as JsonMap, Value as JsonValue, json};

use crate::extract::plugin::{ExternalGrammarPluginRunner, PluginExtractedFileGraph};
use crate::extract::wasm::WasmGrammarRunner;
use crate::extract::{self, ExtractedFileGraph, ExtractedNode, ExtractedRef, slugify};
use crate::model::{
    CodeNgcError, EDGE_CALLS, EDGE_CONTAINS, EDGE_DEFINES, EDGE_DEPENDS_ON, EDGE_DOCUMENTS,
    EDGE_EXTENDS, EDGE_IMPLEMENTS, EDGE_IMPORTS, EDGE_REFERENCES, EDGE_SUPERSEDES, EDGE_TESTS,
    EXACT_EDGE_CONFIDENCE, ExternalGrammarPluginSpec, FileParseFailure, GoldenEdge,
    GoldenGraphSnapshot, GoldenNode, HEURISTIC_EDGE_CONFIDENCE, IndexReport, Language,
    NODE_CONCEPT, NODE_FILE, NODE_MODULE, NODE_REPO, NODE_SYMBOL, NODE_TEST, RetrievalMode,
    ScipIndex, summarize_text,
};

const SKIPPED_DIRS: &[&str] = &[
    ".git",
    "target",
    "node_modules",
    ".venv",
    "__pycache__",
    "dist",
    "build",
    ".local",
];

const PROVENANCE_SOURCE: &str = "gap-ngc-code";
const PROVENANCE_AGENT: &str = "gap-ngc-code/1.0";
const MAX_STORE_BATCH_ITEMS: usize = 10_000;
/// Default maximum source file size indexed (4 MiB) before skipping/failing safely (`KGR-012`).
pub const DEFAULT_MAX_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// Verifiable citation metadata attached to indexed nodes (`KGR-003`, `KGR-011`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SymbolCitation {
    /// Owning repository slug.
    pub repo_id: String,
    /// Repository-relative POSIX path.
    pub path: String,
    /// File content `BLAKE3` digest.
    pub blake3: String,
    /// Symbol signature `BLAKE3` digest (when applicable).
    pub signature_hash: String,
    /// Symbol body `BLAKE3` digest (when applicable).
    pub body_hash: String,
    /// 1-based inclusive start line.
    pub start_line: usize,
    /// 1-based inclusive end line.
    pub end_line: usize,
    /// 0-based start byte offset.
    pub start_byte: usize,
    /// 0-based exclusive end byte offset.
    pub end_byte: usize,
    /// Language slug.
    pub language: String,
    /// Signature or heading text.
    pub signature: String,
    /// Deterministic `<= 40`-token summary.
    pub summary: String,
    /// Node category (`File`, `Module`, `Symbol`, `Doc`, `Test`, `Concept`).
    pub node_type: String,
    /// Sub-kind (`function`, `struct`, etc.) if present.
    pub kind: Option<String>,
}

/// Configuration for [`CodeIndexer`] (`ING-060`..`ING-062`, `KGR-001`..`KGR-012`, `spec/09-compat.md`).
#[derive(Debug, Clone)]
pub struct CodeIndexConfig {
    /// Stable repository slug used in node identifiers and labels.
    pub repo_id: String,
    /// Repository root directory on disk.
    pub root_dir: PathBuf,
    /// Optional SCIP/LSIF JSON manifests (`ingest.code.scip_paths[]`, `ING-060`).
    pub scip_paths: Vec<PathBuf>,
    /// File-watcher debounce interval in milliseconds (`spec/09-compat.md`: `500` ms default).
    pub debounce_ms: u64,
    /// Maximum single file size in bytes read during indexing (`DEFAULT_MAX_FILE_BYTES`).
    pub max_file_bytes: u64,
    /// Retrieval mode (`vectorless` default, `KGR-002`).
    pub retrieval_mode: RetrievalMode,
    /// Optional language allow-list (empty = all compiled-in languages, `KGR-001`).
    pub enabled_languages: Vec<String>,
    /// Optional pinned Tier-3 external grammar plugins (`KGR-010`).
    pub external_grammar_plugins: Vec<ExternalGrammarPluginSpec>,
    /// Optional pinned in-process pure-compute WASM grammar plugins (`KGR-014`..`KGR-016`).
    pub wasm_grammar_plugins: Vec<gap_core::config::WasmGrammarPluginSpec>,
}

impl CodeIndexConfig {
    /// Creates a [`CodeIndexConfig`] with default `500` ms debounce, `Vectorless` mode, and empty `scip_paths`.
    #[must_use]
    pub fn new(repo_id: impl Into<String>, root_dir: impl Into<PathBuf>) -> Self {
        Self {
            repo_id: repo_id.into(),
            root_dir: root_dir.into(),
            scip_paths: Vec::new(),
            debounce_ms: 500,
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
            retrieval_mode: RetrievalMode::Vectorless,
            enabled_languages: Vec::new(),
            external_grammar_plugins: Vec::new(),
            wasm_grammar_plugins: Vec::new(),
        }
    }

    /// Configures the maximum file size in bytes allowed during indexing.
    #[must_use]
    pub const fn with_max_file_bytes(mut self, max_file_bytes: u64) -> Self {
        self.max_file_bytes = max_file_bytes;
        self
    }

    /// Configures optional SCIP/LSIF manifest paths (`ING-060`).
    #[must_use]
    pub fn with_scip_paths(mut self, scip_paths: Vec<PathBuf>) -> Self {
        self.scip_paths = scip_paths;
        self
    }

    /// Overrides the watcher debounce interval in milliseconds.
    #[must_use]
    pub const fn with_debounce_ms(mut self, debounce_ms: u64) -> Self {
        self.debounce_ms = debounce_ms;
        self
    }

    /// Sets the retrieval mode (`KGR-002`).
    #[must_use]
    pub const fn with_retrieval_mode(mut self, mode: RetrievalMode) -> Self {
        self.retrieval_mode = mode;
        self
    }

    /// Restricts indexing to the listed language slugs (`KGR-001`).
    #[must_use]
    pub fn with_enabled_languages(mut self, languages: Vec<String>) -> Self {
        self.enabled_languages = languages;
        self
    }

    /// Configures pinned Tier-3 external grammar plugins (`KGR-010`).
    #[must_use]
    pub fn with_external_grammar_plugins(
        mut self,
        plugins: Vec<ExternalGrammarPluginSpec>,
    ) -> Self {
        self.external_grammar_plugins = plugins;
        self
    }

    /// Configures pinned in-process pure-compute WASM grammar plugins (`KGR-014`..`KGR-016`).
    #[must_use]
    pub fn with_wasm_grammar_plugins(
        mut self,
        plugins: Vec<gap_core::config::WasmGrammarPluginSpec>,
    ) -> Self {
        self.wasm_grammar_plugins = plugins;
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SymbolFingerprint {
    signature_hash: String,
    body_hash: String,
}

#[derive(Debug, Clone)]
struct IndexedFileGraph {
    language_slug: String,
    grammar_version: String,
    nodes: Vec<ExtractedNode>,
    refs: Vec<ExtractedRef>,
    imports_hash: String,
}

impl From<ExtractedFileGraph> for IndexedFileGraph {
    fn from(g: ExtractedFileGraph) -> Self {
        Self {
            language_slug: g.language.as_str().to_owned(),
            grammar_version: g.grammar_version.to_owned(),
            nodes: g.nodes,
            refs: g.refs,
            imports_hash: g.imports_hash,
        }
    }
}

#[derive(Debug, Clone)]
enum DiscoveredFileLang {
    Builtin(Language),
    Plugin(ExternalGrammarPluginSpec),
    WasmPlugin(gap_core::config::WasmGrammarPluginSpec),
}

impl DiscoveredFileLang {
    fn language_slug(&self) -> &str {
        match self {
            Self::Builtin(lang) => lang.as_str(),
            Self::Plugin(spec) => spec.language.as_str(),
            Self::WasmPlugin(spec) => spec.language.as_str(),
        }
    }
}

#[derive(Debug, Clone)]
struct FileIndexEntry {
    content_hash: String,
    imports_hash: String,
    owned_node_ids: BTreeSet<NodeId>,
    symbol_fps: BTreeMap<String, SymbolFingerprint>,
    graph: IndexedFileGraph,
    /// Outbound edges originating from nodes inside this file, keyed by [`EdgeKey`].
    outbound_edges: BTreeMap<EdgeKey, PendingEdge>,
    /// External module nodes referenced by this file.
    external_nodes: BTreeMap<String, NewNode>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct EdgeKey {
    edge_type: String,
    from: String,
    to: String,
}

#[derive(Debug, Clone)]
struct PendingEdge {
    edge_type: String,
    from: NodeId,
    to: NodeId,
    resolution: EdgeResolution,
    confidence: f32,
}

struct RepoResolutionIndex {
    file_nodes: BTreeMap<String, NodeId>,
    file_by_stem: BTreeMap<String, Vec<NodeId>>,
    module_by_name: BTreeMap<String, Vec<NodeId>>,
    symbols_by_name: BTreeMap<String, Vec<(NodeId, String)>>,
    concepts_by_slug: BTreeMap<String, NodeId>,
}

struct FileDeltaPlan {
    changed_files: BTreeMap<String, (String, IndexedFileGraph)>,
    sig_or_import_changed_files: BTreeSet<String>,
    body_only_changed_files: BTreeSet<String>,
    changed_symbol_labels: BTreeSet<String>,
    unchanged_symbol_keys: BTreeMap<String, BTreeSet<String>>,
}

/// Multi-language incremental code and documentation graph indexer (`ING-060`..`ING-063`, `KGR-001`..`KGR-012`).
pub struct CodeIndexer<S: ContextStore> {
    config: CodeIndexConfig,
    store: Arc<S>,
    tenant: TenantScope,
    writer: Caller,
    scip: ScipIndex,
    indexed_files: BTreeMap<String, FileIndexEntry>,
    tree_index: Arc<HierarchicalTreeIndex>,
    citations: Arc<BTreeMap<String, Arc<SymbolCitation>>>,
}

impl<S: ContextStore> CodeIndexer<S> {
    /// Creates a new [`CodeIndexer`] writing `GLOBAL` code graph entities into `store` for `tenant`.
    #[must_use]
    pub fn new(
        config: CodeIndexConfig,
        store: Arc<S>,
        tenant: TenantScope,
        writer: Caller,
    ) -> Self {
        Self {
            config,
            store,
            tenant,
            writer,
            scip: ScipIndex::default(),
            indexed_files: BTreeMap::new(),
            tree_index: Arc::new(HierarchicalTreeIndex::empty()),
            citations: Arc::new(BTreeMap::new()),
        }
    }

    /// Returns the active repository index configuration.
    #[must_use]
    pub const fn config(&self) -> &CodeIndexConfig {
        &self.config
    }

    /// Returns the tenant scope owning the indexed graph.
    #[must_use]
    pub const fn tenant(&self) -> &TenantScope {
        &self.tenant
    }

    /// Returns the writer identity recorded on persisted nodes and edges.
    #[must_use]
    pub const fn writer(&self) -> &Caller {
        &self.writer
    }

    /// Returns a shared handle to the backing [`ContextStore`].
    #[must_use]
    pub const fn store(&self) -> &Arc<S> {
        &self.store
    }

    /// Returns the latest immutable [`HierarchicalTreeIndex`] snapshot (`KGR-004`, `KGR-007`).
    #[must_use]
    pub fn tree_index(&self) -> Arc<HierarchicalTreeIndex> {
        Arc::clone(&self.tree_index)
    }

    /// Returns the latest citation metadata map keyed by `node_id` (`KGR-011`).
    #[must_use]
    pub fn citations(&self) -> Arc<BTreeMap<String, Arc<SymbolCitation>>> {
        Arc::clone(&self.citations)
    }

    /// Returns the deterministic root `Repo` [`NodeId`].
    ///
    /// # Errors
    ///
    /// Returns [`CodeNgcError::Store`] if `repo_id` violates [`NodeId`] rules.
    pub fn repo_node_id(&self) -> Result<NodeId, CodeNgcError> {
        make_node_id(&format!("repo::{}", self.config.repo_id))
    }

    /// Runs a full reproducible index pass from scratch (`ING-062`, `KGR-003`).
    ///
    /// # Errors
    ///
    /// Returns an error if repository walking, plugin validation, SCIP loading, or store persistence fails.
    pub fn reindex_full(&mut self) -> Result<IndexReport, CodeNgcError> {
        for plugin in &self.config.external_grammar_plugins {
            extract::plugin::validate_plugin_spec(plugin)?;
        }
        for plugin in &self.config.wasm_grammar_plugins {
            extract::wasm::validate_wasm_plugin_spec(plugin)?;
        }
        let disk_files = collect_repo_files(
            &self.config.root_dir,
            &self.config.enabled_languages,
            &self.config.external_grammar_plugins,
            &self.config.wasm_grammar_plugins,
        )?;
        let prior_entries = std::mem::take(&mut self.indexed_files);
        let mut stale_ids = BTreeSet::new();
        for (rel_path, entry) in prior_entries {
            if !disk_files.contains_key(&rel_path) {
                stale_ids.extend(entry.owned_node_ids);
            }
        }
        tombstone_node_set(self.store.as_ref(), &self.tenant, &self.writer, &stale_ids)?;
        self.index_incremental()
    }

    /// Indexes added/modified files using content + symbol-level `BLAKE3` delta hashing,
    /// recomputing only the modified file on body-only changes or the 1-hop dependent dirty-set
    /// on signature/import changes, and tombstones deleted files (`ING-062`, `KGR-003`, `KGR-009`).
    ///
    /// # Errors
    ///
    /// Returns an error if repository walking, plugin validation, SCIP loading, or store persistence fails.
    pub fn index_incremental(&mut self) -> Result<IndexReport, CodeNgcError> {
        for plugin in &self.config.external_grammar_plugins {
            extract::plugin::validate_plugin_spec(plugin)?;
        }
        for plugin in &self.config.wasm_grammar_plugins {
            extract::wasm::validate_wasm_plugin_spec(plugin)?;
        }
        if !self.config.scip_paths.is_empty() {
            self.scip = ScipIndex::load_paths(&self.config.scip_paths)?;
        }

        let canonical_root =
            fs::canonicalize(&self.config.root_dir).map_err(|source| CodeNgcError::Io {
                path: self.config.root_dir.display().to_string(),
                source,
            })?;
        let disk_files = collect_repo_files_in_canonical(
            &canonical_root,
            &self.config.enabled_languages,
            &self.config.external_grammar_plugins,
            &self.config.wasm_grammar_plugins,
        )?;
        let plugin_runner = ExternalGrammarPluginRunner::default();
        let wasm_runner = WasmGrammarRunner::default();
        let mut report = IndexReport {
            files_scanned: disk_files.len(),
            ..IndexReport::default()
        };

        let is_initial_index = self.indexed_files.is_empty();

        // 1. Tombstone deleted files (`ING-062`, `KGR-009`) and collect their symbols for dirty-set tracking.
        let mut deleted_any = false;
        let mut dirty_seed_paths = BTreeSet::new();
        let mut dirty_seed_symbols = BTreeSet::new();
        let deleted_paths: Vec<String> = self
            .indexed_files
            .keys()
            .filter(|path| !disk_files.contains_key(*path))
            .cloned()
            .collect();
        for rel_path in deleted_paths {
            if let Some(entry) = self.indexed_files.remove(&rel_path) {
                let count = entry.owned_node_ids.len();
                tombstone_node_set(
                    self.store.as_ref(),
                    &self.tenant,
                    &self.writer,
                    &entry.owned_node_ids,
                )?;
                for n in &entry.graph.nodes {
                    if n.node_type == NODE_SYMBOL || n.node_type == NODE_TEST {
                        dirty_seed_symbols.insert(n.label.clone());
                    }
                }
                dirty_seed_paths.insert(rel_path);
                report.files_tombstoned += 1;
                report.symbols_tombstoned += count.saturating_sub(1);
                deleted_any = true;
            }
        }

        // 2. Hash files on disk and compute symbol-level BLAKE3 delta (`KGR-003`).
        let mut plan = FileDeltaPlan {
            changed_files: BTreeMap::new(),
            sig_or_import_changed_files: BTreeSet::new(),
            body_only_changed_files: BTreeSet::new(),
            changed_symbol_labels: dirty_seed_symbols,
            unchanged_symbol_keys: BTreeMap::new(),
        };

        for (rel_path, (lang, abs_path)) in &disk_files {
            let meta = fs::symlink_metadata(abs_path).map_err(|source| CodeNgcError::Io {
                path: abs_path.display().to_string(),
                source,
            })?;
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                continue;
            }
            if !abs_path.starts_with(&canonical_root)
                && let Err(err) = ensure_confined_regular_file(&canonical_root, abs_path)
            {
                report.parse_failures.push(FileParseFailure {
                    path: rel_path.clone(),
                    language: Some(lang.language_slug().to_owned()),
                    reason: err.to_string(),
                });
                continue;
            }
            if meta.len() > self.config.max_file_bytes {
                report.parse_failures.push(FileParseFailure {
                    path: rel_path.clone(),
                    language: Some(lang.language_slug().to_owned()),
                    reason: format!(
                        "file size {} exceeds max_file_bytes {}",
                        meta.len(),
                        self.config.max_file_bytes
                    ),
                });
                continue;
            }
            let bytes = fs::read(abs_path).map_err(|source| CodeNgcError::Io {
                path: abs_path.display().to_string(),
                source,
            })?;
            let hash = blake3::hash(&bytes).to_hex().to_string();

            if let Some(prev) = self.indexed_files.get(rel_path)
                && prev.content_hash == hash
            {
                report.files_unchanged += 1;
                continue;
            }

            // Re-verify canonical confinement before parsing any added/modified file.
            if let Err(err) = ensure_confined_regular_file(&canonical_root, abs_path) {
                report.parse_failures.push(FileParseFailure {
                    path: rel_path.clone(),
                    language: Some(lang.language_slug().to_owned()),
                    reason: err.to_string(),
                });
                continue;
            }

            match lang {
                DiscoveredFileLang::Builtin(builtin_lang) => {
                    if !builtin_lang.is_compiled_in() {
                        let feature_hint = if builtin_lang.is_fp_tier() {
                            "lang-fp"
                        } else if builtin_lang.is_extended_tier() {
                            "lang-extended"
                        } else {
                            "lang-core"
                        };
                        report.parse_failures.push(FileParseFailure {
                            path: rel_path.clone(),
                            language: Some(builtin_lang.as_str().to_owned()),
                            reason: format!(
                                "grammar feature for `{}` is not compiled in (enable `{feature_hint}`)",
                                builtin_lang.as_str()
                            ),
                        });
                        continue;
                    }

                    match extract::extract_file(rel_path, *builtin_lang, &bytes) {
                        Ok(raw_graph) => {
                            let graph = IndexedFileGraph::from(raw_graph);
                            classify_symbol_delta(
                                rel_path,
                                self.indexed_files.get(rel_path),
                                &graph,
                                &mut plan,
                                &mut report,
                            );
                            plan.changed_files.insert(rel_path.clone(), (hash, graph));
                            report.files_reindexed += 1;
                        }
                        Err(reason) => {
                            // Check whether partial AST diagnostics were captured (`KGR-006`).
                            if let Ok(partial) =
                                extract::extract_file_partial(rel_path, *builtin_lang, &bytes)
                                && partial.has_syntax_errors
                            {
                                report.files_with_partial_errors += 1;
                            }
                            report.parse_failures.push(FileParseFailure {
                                path: rel_path.clone(),
                                language: Some(builtin_lang.as_str().to_owned()),
                                reason,
                            });
                        }
                    }
                }
                DiscoveredFileLang::Plugin(plugin_spec) => {
                    let result = run_plugin_sync(&plugin_runner, plugin_spec, rel_path, &bytes)
                        .and_then(|pg| {
                            indexed_graph_from_plugin(pg, &plugin_spec.language, &bytes)
                        });
                    match result {
                        Ok(graph) => {
                            classify_symbol_delta(
                                rel_path,
                                self.indexed_files.get(rel_path),
                                &graph,
                                &mut plan,
                                &mut report,
                            );
                            plan.changed_files.insert(rel_path.clone(), (hash, graph));
                            report.files_reindexed += 1;
                        }
                        Err(err) => {
                            report.parse_failures.push(FileParseFailure {
                                path: rel_path.clone(),
                                language: Some(plugin_spec.language.clone()),
                                reason: err.to_string(),
                            });
                        }
                    }
                }
                DiscoveredFileLang::WasmPlugin(wasm_spec) => {
                    let result = wasm_runner
                        .extract(wasm_spec, rel_path, &bytes)
                        .and_then(|pg| indexed_graph_from_plugin(pg, &wasm_spec.language, &bytes));
                    match result {
                        Ok(graph) => {
                            classify_symbol_delta(
                                rel_path,
                                self.indexed_files.get(rel_path),
                                &graph,
                                &mut plan,
                                &mut report,
                            );
                            plan.changed_files.insert(rel_path.clone(), (hash, graph));
                            report.files_reindexed += 1;
                        }
                        Err(err) => {
                            report.parse_failures.push(FileParseFailure {
                                path: rel_path.clone(),
                                language: Some(wasm_spec.language.clone()),
                                reason: err.to_string(),
                            });
                        }
                    }
                }
            }
        }

        // 3. Ensure `Repo` root node is written/up-to-date.
        let repo_id_node = self.repo_node_id()?;
        let mut nodes_to_write = Vec::new();
        nodes_to_write.push(build_repo_node(&self.config.repo_id, &repo_id_node)?);

        if plan.changed_files.is_empty() && !deleted_any {
            flush_nodes_and_edges(
                self.store.as_ref(),
                &self.tenant,
                &self.writer,
                &nodes_to_write,
                &[],
            )?;
            if self.tree_index.total_node_count() == 0 && !self.indexed_files.is_empty() {
                self.rebuild_tree_and_citations()?;
            }
            return Ok(report);
        }

        // 4. Tombstone removed symbols inside modified files and emit ONLY changed nodes (`KGR-003`).
        for (rel_path, (hash, graph)) in &plan.changed_files {
            let new_owned = collect_owned_node_ids(&self.config.repo_id, rel_path, graph)?;
            if let Some(prev) = self.indexed_files.get(rel_path) {
                let stale: BTreeSet<NodeId> = prev
                    .owned_node_ids
                    .difference(&new_owned)
                    .cloned()
                    .collect();
                if !stale.is_empty() {
                    report.symbols_tombstoned += stale.len();
                    tombstone_node_set(self.store.as_ref(), &self.tenant, &self.writer, &stale)?;
                }
            }
            let file_node_id = file_node_id(&self.config.repo_id, rel_path)?;
            nodes_to_write.push(build_file_node(
                &self.config.repo_id,
                file_node_id,
                rel_path,
                hash,
                graph,
            )?);

            let skip_keys = plan.unchanged_symbol_keys.get(rel_path);
            for node in &graph.nodes {
                if skip_keys.is_some_and(|s| s.contains(&node.local_key)) {
                    continue;
                }
                let node_id = entity_node_id(&self.config.repo_id, rel_path, &node.local_key)?;
                nodes_to_write.push(build_entity_node(
                    &self.config.repo_id,
                    node_id,
                    rel_path,
                    &graph.language_slug,
                    &graph.grammar_version,
                    node,
                )?);
            }
        }

        // 5. Determine 1-hop dependent dirty-set (`KGR-003`):
        //    - Body-only change with unchanged signature/imports: ONLY recompute the edited file.
        //    - Signature/import change or deleted file: recompute edited file + 1-hop dependent files.
        let mut dirty_files: BTreeSet<String> = plan.changed_files.keys().cloned().collect();
        dirty_seed_paths.extend(plan.sig_or_import_changed_files.iter().cloned());

        let dirty_dependents = if !is_initial_index
            && (!dirty_seed_paths.is_empty() || !plan.changed_symbol_labels.is_empty())
        {
            compute_one_hop_dependents(
                &self.indexed_files,
                &dirty_seed_paths,
                &plan.changed_symbol_labels,
                &dirty_files,
            )
        } else {
            BTreeSet::new()
        };
        report.dirty_dependents_recomputed = dirty_dependents.len();
        dirty_files.extend(dirty_dependents);

        // Fast path: when only body/span changed with identical signatures, docs, refs, calls,
        // inheritance, and 0 dirty dependents, preserve cached edges and skip full index rebuilds.
        let pure_body_only_same_edges = !is_initial_index
            && !deleted_any
            && plan.sig_or_import_changed_files.is_empty()
            && report.dirty_dependents_recomputed == 0
            && !plan.changed_files.is_empty()
            && plan.changed_files.iter().all(|(rel_path, (_, new_graph))| {
                self.indexed_files
                    .get(rel_path)
                    .is_some_and(|prev| refs_and_calls_unchanged(&prev.graph, new_graph))
            });

        // Apply changed entries before building the resolution lookup table.
        for (rel_path, (hash, graph)) in &plan.changed_files {
            let (owned_node_ids, outbound_edges, external_nodes) = if pure_body_only_same_edges
                && let Some(prev) = self.indexed_files.remove(rel_path)
            {
                (
                    prev.owned_node_ids,
                    prev.outbound_edges,
                    prev.external_nodes,
                )
            } else {
                (
                    collect_owned_node_ids(&self.config.repo_id, rel_path, graph)?,
                    BTreeMap::new(),
                    BTreeMap::new(),
                )
            };
            let symbol_fps = graph
                .nodes
                .iter()
                .map(|n| {
                    (
                        n.local_key.clone(),
                        SymbolFingerprint {
                            signature_hash: n.signature_hash.clone(),
                            body_hash: n.body_hash.clone(),
                        },
                    )
                })
                .collect();
            self.indexed_files.insert(
                rel_path.clone(),
                FileIndexEntry {
                    content_hash: hash.clone(),
                    imports_hash: graph.imports_hash.clone(),
                    owned_node_ids,
                    symbol_fps,
                    graph: graph.clone(),
                    outbound_edges,
                    external_nodes,
                },
            );
        }

        // 6. Re-resolve edges ONLY for `dirty_files` (or all files on initial index), reusing cached
        //    outbound edges for untouched files (and skipping entirely on pure body-only edits).
        let mut edges_to_write = Vec::new();
        if !pure_body_only_same_edges {
            let files_to_resolve: Vec<String> = if is_initial_index {
                self.indexed_files.keys().cloned().collect()
            } else {
                dirty_files
                    .iter()
                    .filter(|p| self.indexed_files.contains_key(*p))
                    .cloned()
                    .collect()
            };

            let resolution_index = self.build_resolution_index()?;
            let mut edges_to_emit: BTreeMap<EdgeKey, PendingEdge> = BTreeMap::new();
            let mut ext_nodes_to_emit: BTreeMap<String, NewNode> = BTreeMap::new();

            for rel_path in files_to_resolve {
                let Some(graph_clone) = self.indexed_files.get(&rel_path).map(|e| e.graph.clone())
                else {
                    continue;
                };
                let mut file_edges = BTreeMap::new();
                let mut file_externals = BTreeMap::new();
                self.collect_edges_for_file(
                    &repo_id_node,
                    &rel_path,
                    &graph_clone,
                    &resolution_index,
                    &mut file_edges,
                    &mut file_externals,
                )?;

                for (k, pe) in &file_edges {
                    merge_edge(&mut edges_to_emit, k.clone(), pe.clone());
                }
                for (k, n) in &file_externals {
                    ext_nodes_to_emit
                        .entry(k.clone())
                        .or_insert_with(|| n.clone());
                }
                if let Some(entry) = self.indexed_files.get_mut(&rel_path) {
                    entry.outbound_edges = file_edges;
                    entry.external_nodes = file_externals;
                }
            }

            nodes_to_write.extend(ext_nodes_to_emit.into_values());

            edges_to_write.reserve(edges_to_emit.len());
            for (_, pe) in edges_to_emit {
                let edge_id = make_edge_id(&format!(
                    "edge::{}::{}->{}",
                    pe.edge_type,
                    pe.from.as_str(),
                    pe.to.as_str()
                ))?;
                let mut props = JsonMap::new();
                props.insert(
                    String::from("repo"),
                    JsonValue::String(self.config.repo_id.clone()),
                );
                edges_to_write.push(NewEdge {
                    id: Some(edge_id),
                    edge_type: EdgeType::new(pe.edge_type)?,
                    from: pe.from,
                    to: pe.to,
                    props,
                    confidence: Some(pe.confidence),
                    resolution: pe.resolution,
                    provenance: default_provenance(),
                });
            }
        }

        // Preserve exact idempotence for pure-delete passes (0 changed files => 0 rewritten nodes/edges).
        if !plan.changed_files.is_empty() {
            flush_nodes_and_edges(
                self.store.as_ref(),
                &self.tenant,
                &self.writer,
                &nodes_to_write,
                &edges_to_write,
            )?;
            report.nodes_written = nodes_to_write.len();
            report.edges_written = edges_to_write.len();
        }

        // 7. Patch `HierarchicalTreeIndex` + citations in place for pure body-only edits when
        //    topology/BM25 fields are unchanged; otherwise rebuild deterministically (`KGR-004`, `KGR-011`).
        if pure_body_only_same_edges && self.try_patch_tree_and_citations(&plan.changed_files)? {
            return Ok(report);
        }
        self.rebuild_tree_and_citations()?;

        Ok(report)
    }

    fn try_patch_tree_and_citations(
        &mut self,
        changed_files: &BTreeMap<String, (String, IndexedFileGraph)>,
    ) -> Result<bool, CodeNgcError> {
        let mut patches: Vec<(String, Option<TextSpan>, BTreeMap<String, String>)> = Vec::new();
        let mut citation_updates: Vec<(String, SymbolCitation)> = Vec::new();

        for rel_path in changed_files.keys() {
            let Some(entry) = self.indexed_files.get(rel_path) else {
                return Ok(false);
            };
            let fid = file_node_id(&self.config.repo_id, rel_path)?;
            let file_id_str = fid.as_str().to_owned();
            let lang_str = entry.graph.language_slug.as_str();
            let file_lines = entry
                .graph
                .nodes
                .iter()
                .map(|n| n.end_line)
                .max()
                .unwrap_or(1);
            let file_bytes = entry
                .graph
                .nodes
                .iter()
                .map(|n| n.end_byte)
                .max()
                .unwrap_or(0);
            let file_summary = summarize_text(None, &format!("{rel_path} ({lang_str})"));
            let mut file_meta = BTreeMap::new();
            file_meta.insert("repo_id".to_owned(), self.config.repo_id.clone());
            file_meta.insert("path".to_owned(), rel_path.clone());
            file_meta.insert("file".to_owned(), rel_path.clone());
            file_meta.insert("language".to_owned(), lang_str.to_owned());
            file_meta.insert("blake3".to_owned(), entry.content_hash.clone());
            patches.push((
                file_id_str.clone(),
                Some(TextSpan::new(1, file_lines, 0, file_bytes)),
                file_meta,
            ));
            citation_updates.push((
                file_id_str,
                SymbolCitation {
                    repo_id: self.config.repo_id.clone(),
                    path: rel_path.clone(),
                    blake3: entry.content_hash.clone(),
                    signature_hash: String::new(),
                    body_hash: entry.content_hash.clone(),
                    start_line: 1,
                    end_line: file_lines,
                    start_byte: 0,
                    end_byte: file_bytes,
                    language: lang_str.to_owned(),
                    signature: rel_path.clone(),
                    summary: file_summary,
                    node_type: NODE_FILE.to_owned(),
                    kind: None,
                },
            ));

            for node in &entry.graph.nodes {
                let nid = entity_node_id(&self.config.repo_id, rel_path, &node.local_key)?;
                let nid_str = nid.as_str().to_owned();
                let summary = summarize_text(node.doc_comment.as_deref(), &node.signature);
                let mut meta = BTreeMap::new();
                meta.insert("repo_id".to_owned(), self.config.repo_id.clone());
                meta.insert("path".to_owned(), rel_path.clone());
                meta.insert("file".to_owned(), rel_path.clone());
                meta.insert("language".to_owned(), lang_str.to_owned());
                meta.insert("blake3".to_owned(), entry.content_hash.clone());
                meta.insert("signature".to_owned(), node.signature.clone());
                meta.insert("signature_hash".to_owned(), node.signature_hash.clone());
                meta.insert("body_hash".to_owned(), node.body_hash.clone());
                if let Some(sk) = node.symbol_kind {
                    meta.insert("kind".to_owned(), sk.as_str().to_owned());
                }
                if let Some(dk) = node.doc_kind {
                    meta.insert("doc_kind".to_owned(), dk.as_str().to_owned());
                }
                patches.push((
                    nid_str.clone(),
                    Some(TextSpan::new(
                        node.start_line,
                        node.end_line,
                        node.start_byte,
                        node.end_byte,
                    )),
                    meta,
                ));
                citation_updates.push((
                    nid_str,
                    SymbolCitation {
                        repo_id: self.config.repo_id.clone(),
                        path: rel_path.clone(),
                        blake3: entry.content_hash.clone(),
                        signature_hash: node.signature_hash.clone(),
                        body_hash: node.body_hash.clone(),
                        start_line: node.start_line,
                        end_line: node.end_line,
                        start_byte: node.start_byte,
                        end_byte: node.end_byte,
                        language: lang_str.to_owned(),
                        signature: node.signature.clone(),
                        summary,
                        node_type: node.node_type.to_owned(),
                        kind: node.symbol_kind.map(|k| k.as_str().to_owned()),
                    },
                ));
            }
        }

        let Some(patched_tree) = self
            .tree_index
            .try_patch_same_topology(self.tenant.tenant(), &patches)
        else {
            return Ok(false);
        };
        let mut next_citations = (*self.citations).clone();
        for (nid, cit) in citation_updates {
            next_citations.insert(nid, Arc::new(cit));
        }
        self.tree_index = Arc::new(patched_tree);
        self.citations = Arc::new(next_citations);
        Ok(true)
    }

    fn rebuild_tree_and_citations(&mut self) -> Result<(), CodeNgcError> {
        let mut tree_nodes: Vec<TreeNode> = Vec::new();
        let mut tree_edges: Vec<TreeEdge> = Vec::new();
        let mut citations: BTreeMap<String, Arc<SymbolCitation>> = BTreeMap::new();
        let mut created_dirs: BTreeSet<String> = BTreeSet::new();

        let repo_node_key = format!("repo::{}", self.config.repo_id);
        tree_nodes.push(
            TreeNode::new(&repo_node_key, None, NODE_REPO, &self.config.repo_id)
                .with_summary(summarize_text(
                    None,
                    &format!("Repository {}", self.config.repo_id),
                ))
                .with_metadata("repo_id", &self.config.repo_id),
        );

        for (rel_path, entry) in &self.indexed_files {
            // Ensure deterministic `Directory` ancestors (`Repo -> Directory -> File -> Module -> Symbol`).
            let mut parent_id = repo_node_key.clone();
            let parts: Vec<&str> = rel_path.split('/').collect();
            if parts.len() > 1 {
                let mut acc = String::new();
                for dir in &parts[..parts.len() - 1] {
                    if !acc.is_empty() {
                        acc.push('/');
                    }
                    acc.push_str(dir);
                    let dir_id = format!("dir::{}::{acc}", self.config.repo_id);
                    if created_dirs.insert(dir_id.clone()) {
                        tree_nodes.push(
                            TreeNode::new(&dir_id, Some(parent_id.clone()), "Directory", *dir)
                                .with_summary(format!("Directory {acc}"))
                                .with_metadata("repo_id", &self.config.repo_id)
                                .with_metadata("path", &acc),
                        );
                    }
                    parent_id = dir_id;
                }
            }

            let fid = file_node_id(&self.config.repo_id, rel_path)?;
            let file_id_str = fid.as_str().to_owned();
            let lang_str = entry.graph.language_slug.as_str();
            let file_lines = entry
                .graph
                .nodes
                .iter()
                .map(|n| n.end_line)
                .max()
                .unwrap_or(1);
            let file_bytes = entry
                .graph
                .nodes
                .iter()
                .map(|n| n.end_byte)
                .max()
                .unwrap_or(0);
            let file_summary = summarize_text(None, &format!("{rel_path} ({lang_str})"));
            tree_nodes.push(
                TreeNode::new(&file_id_str, Some(parent_id), NODE_FILE, rel_path)
                    .with_summary(&file_summary)
                    .with_span(TextSpan::new(1, file_lines, 0, file_bytes))
                    .with_metadata("repo_id", &self.config.repo_id)
                    .with_metadata("path", rel_path)
                    .with_metadata("file", rel_path)
                    .with_metadata("language", lang_str)
                    .with_metadata("blake3", &entry.content_hash),
            );
            citations.insert(
                file_id_str.clone(),
                Arc::new(SymbolCitation {
                    repo_id: self.config.repo_id.clone(),
                    path: rel_path.clone(),
                    blake3: entry.content_hash.clone(),
                    signature_hash: String::new(),
                    body_hash: entry.content_hash.clone(),
                    start_line: 1,
                    end_line: file_lines,
                    start_byte: 0,
                    end_byte: file_bytes,
                    language: lang_str.to_owned(),
                    signature: rel_path.clone(),
                    summary: file_summary,
                    node_type: NODE_FILE.to_owned(),
                    kind: None,
                }),
            );

            let local_keys: BTreeSet<&str> = entry
                .graph
                .nodes
                .iter()
                .map(|n| n.local_key.as_str())
                .collect();

            for node in &entry.graph.nodes {
                let nid = entity_node_id(&self.config.repo_id, rel_path, &node.local_key)?;
                let nid_str = nid.as_str().to_owned();
                let node_parent = match &node.parent_local_key {
                    Some(pk) if local_keys.contains(pk.as_str()) => {
                        entity_node_id(&self.config.repo_id, rel_path, pk)?
                            .as_str()
                            .to_owned()
                    }
                    _ => file_id_str.clone(),
                };
                let summary = summarize_text(node.doc_comment.as_deref(), &node.signature);
                let mut tn =
                    TreeNode::new(&nid_str, Some(node_parent), node.node_type, &node.label)
                        .with_summary(&summary)
                        .with_span(TextSpan::new(
                            node.start_line,
                            node.end_line,
                            node.start_byte,
                            node.end_byte,
                        ))
                        .with_metadata("repo_id", &self.config.repo_id)
                        .with_metadata("path", rel_path)
                        .with_metadata("file", rel_path)
                        .with_metadata("language", lang_str)
                        .with_metadata("blake3", &entry.content_hash)
                        .with_metadata("signature", &node.signature)
                        .with_metadata("signature_hash", &node.signature_hash)
                        .with_metadata("body_hash", &node.body_hash);
                if let Some(sk) = node.symbol_kind {
                    tn = tn.with_metadata("kind", sk.as_str());
                }
                if let Some(dk) = node.doc_kind {
                    tn = tn.with_metadata("doc_kind", dk.as_str());
                }
                tree_nodes.push(tn);

                citations.insert(
                    nid_str,
                    Arc::new(SymbolCitation {
                        repo_id: self.config.repo_id.clone(),
                        path: rel_path.clone(),
                        blake3: entry.content_hash.clone(),
                        signature_hash: node.signature_hash.clone(),
                        body_hash: node.body_hash.clone(),
                        start_line: node.start_line,
                        end_line: node.end_line,
                        start_byte: node.start_byte,
                        end_byte: node.end_byte,
                        language: lang_str.to_owned(),
                        signature: node.signature.clone(),
                        summary,
                        node_type: node.node_type.to_owned(),
                        kind: node.symbol_kind.map(|k| k.as_str().to_owned()),
                    }),
                );
            }

            for pe in entry.outbound_edges.values() {
                if matches!(
                    pe.edge_type.as_str(),
                    EDGE_CALLS
                        | EDGE_IMPLEMENTS
                        | EDGE_EXTENDS
                        | EDGE_IMPORTS
                        | EDGE_DOCUMENTS
                        | EDGE_REFERENCES
                        | EDGE_TESTS
                ) {
                    tree_edges.push(TreeEdge::new(pe.from.as_str(), pe.to.as_str()));
                }
            }
        }

        let built = HierarchicalTreeIndex::build_for_tenant(
            self.tenant.tenant().clone(),
            tree_nodes,
            tree_edges,
        )?;
        self.tree_index = Arc::new(built);
        self.citations = Arc::new(citations);
        Ok(())
    }

    /// Exports the visible indexed graph for `repo_id` at `as_of` into a deterministic
    /// [`GoldenGraphSnapshot`] (`ING-062`).
    ///
    /// # Errors
    ///
    /// Returns [`CodeNgcError::Store`] if traversal or node retrieval fails.
    pub fn export_golden_snapshot(
        &self,
        as_of: Option<Timestamp>,
    ) -> Result<GoldenGraphSnapshot, CodeNgcError> {
        let root_id = self.repo_node_id()?;
        if self
            .store
            .get_node(&self.tenant, &self.writer, &root_id, as_of)?
            .is_none()
        {
            return Ok(GoldenGraphSnapshot {
                nodes: Vec::new(),
                edges: Vec::new(),
            });
        }

        let mut nodes_by_id: BTreeMap<String, Node> = BTreeMap::new();
        let mut edges_by_key: BTreeMap<EdgeKey, Edge> = BTreeMap::new();
        let mut cursor = None;

        loop {
            let mut query = TraverseQuery::new(root_id.clone());
            query.direction = Direction::Both;
            query.max_depth = 16;
            query.strategy = TraverseStrategy::Bfs;
            query.as_of = as_of;
            query.first = 1_000;
            query.after = cursor.take();

            let page = self.store.traverse(&self.tenant, &self.writer, &query)?;
            for node in page.nodes {
                nodes_by_id.insert(node.id.as_str().to_owned(), node);
            }
            for edge in page.edges {
                let key = EdgeKey {
                    edge_type: edge.edge_type.as_str().to_owned(),
                    from: edge.from.as_str().to_owned(),
                    to: edge.to.as_str().to_owned(),
                };
                edges_by_key.insert(key, edge);
            }
            match page.resume {
                Some(next) => cursor = Some(next),
                None => break,
            }
        }

        let nodes = nodes_by_id
            .into_values()
            .map(|n| {
                let mut canonical_props = JsonMap::new();
                for (k, v) in n.props {
                    canonical_props.insert(k, v);
                }
                GoldenNode {
                    id: n.id.as_str().to_owned(),
                    node_type: n.node_type.as_str().to_owned(),
                    label: n.label,
                    summary: n.summary,
                    props: canonical_props,
                }
            })
            .collect();

        let edges = edges_by_key
            .into_values()
            .map(|e| GoldenEdge {
                edge_type: e.edge_type.as_str().to_owned(),
                from: e.from.as_str().to_owned(),
                to: e.to.as_str().to_owned(),
                resolution: e.resolution.as_str().to_owned(),
                confidence: e.confidence.unwrap_or(EXACT_EDGE_CONFIDENCE),
            })
            .collect();

        let mut snapshot = GoldenGraphSnapshot { nodes, edges };
        snapshot.canonicalize();
        Ok(snapshot)
    }

    fn build_resolution_index(&self) -> Result<RepoResolutionIndex, CodeNgcError> {
        let mut file_nodes = BTreeMap::new();
        let mut file_by_stem: BTreeMap<String, Vec<NodeId>> = BTreeMap::new();
        let mut module_by_name: BTreeMap<String, Vec<NodeId>> = BTreeMap::new();
        let mut symbols_by_name: BTreeMap<String, Vec<(NodeId, String)>> = BTreeMap::new();
        let mut concepts_by_slug = BTreeMap::new();

        for (rel_path, entry) in &self.indexed_files {
            let fid = file_node_id(&self.config.repo_id, rel_path)?;
            file_nodes.insert(rel_path.clone(), fid.clone());

            if let Some(stem) = Path::new(rel_path).file_stem().and_then(|s| s.to_str()) {
                file_by_stem
                    .entry(stem.to_owned())
                    .or_default()
                    .push(fid.clone());
            }

            for node in &entry.graph.nodes {
                let nid = entity_node_id(&self.config.repo_id, rel_path, &node.local_key)?;
                match node.node_type {
                    NODE_MODULE => {
                        module_by_name
                            .entry(node.label.clone())
                            .or_default()
                            .push(nid);
                    }
                    NODE_SYMBOL | NODE_TEST => {
                        symbols_by_name
                            .entry(node.label.clone())
                            .or_default()
                            .push((nid, rel_path.clone()));
                    }
                    NODE_CONCEPT => {
                        concepts_by_slug.insert(node.local_key.clone(), nid.clone());
                        concepts_by_slug.insert(slugify(&node.label), nid);
                    }
                    _ => {}
                }
            }
        }

        Ok(RepoResolutionIndex {
            file_nodes,
            file_by_stem,
            module_by_name,
            symbols_by_name,
            concepts_by_slug,
        })
    }

    fn collect_edges_for_file(
        &self,
        repo_node_id: &NodeId,
        rel_path: &str,
        graph: &IndexedFileGraph,
        idx: &RepoResolutionIndex,
        pending: &mut BTreeMap<EdgeKey, PendingEdge>,
        external_nodes: &mut BTreeMap<String, NewNode>,
    ) -> Result<(), CodeNgcError> {
        let fid = file_node_id(&self.config.repo_id, rel_path)?;
        insert_edge(
            pending,
            EDGE_CONTAINS,
            repo_node_id.clone(),
            fid.clone(),
            EdgeResolution::Exact,
            EXACT_EDGE_CONFIDENCE,
        );

        let local_key_set: BTreeSet<&str> =
            graph.nodes.iter().map(|n| n.local_key.as_str()).collect();
        let primary_module_id = graph
            .nodes
            .iter()
            .find(|n| n.node_type == NODE_MODULE)
            .map(|n| entity_node_id(&self.config.repo_id, rel_path, &n.local_key))
            .transpose()?;

        for node in &graph.nodes {
            let nid = entity_node_id(&self.config.repo_id, rel_path, &node.local_key)?;

            // Structural hierarchy (`CONTAINS` / `DEFINES`).
            if let Some(parent_key) = &node.parent_local_key
                && local_key_set.contains(parent_key.as_str())
            {
                let pid = entity_node_id(&self.config.repo_id, rel_path, parent_key)?;
                insert_edge(
                    pending,
                    EDGE_CONTAINS,
                    pid,
                    nid.clone(),
                    EdgeResolution::Exact,
                    EXACT_EDGE_CONFIDENCE,
                );
            } else if node.node_type == NODE_MODULE {
                insert_edge(
                    pending,
                    EDGE_DEFINES,
                    fid.clone(),
                    nid.clone(),
                    EdgeResolution::Exact,
                    EXACT_EDGE_CONFIDENCE,
                );
            } else if node.node_type == NODE_SYMBOL || node.node_type == NODE_TEST {
                let container = primary_module_id.as_ref().unwrap_or(&fid);
                insert_edge(
                    pending,
                    EDGE_DEFINES,
                    container.clone(),
                    nid.clone(),
                    EdgeResolution::Exact,
                    EXACT_EDGE_CONFIDENCE,
                );
            } else {
                insert_edge(
                    pending,
                    EDGE_CONTAINS,
                    fid.clone(),
                    nid.clone(),
                    EdgeResolution::Exact,
                    EXACT_EDGE_CONFIDENCE,
                );
            }

            // `CALLS` and `TESTS` (`ING-060`, `KGR-005`: HEURISTIC unless SCIP-confirmed).
            for callee_raw in &node.calls {
                if let Some(target_id) = resolve_symbol_target(idx, rel_path, callee_raw) {
                    if target_id == nid {
                        continue;
                    }
                    let tail = callee_raw
                        .rsplit(['.', ':'])
                        .next()
                        .unwrap_or(callee_raw.as_str());
                    let is_scip_exact = self.scip.confirms_call(&node.label, callee_raw)
                        || self.scip.confirms_call(&node.label, tail);
                    let (resolution, confidence) = if is_scip_exact {
                        (EdgeResolution::Exact, EXACT_EDGE_CONFIDENCE)
                    } else {
                        (EdgeResolution::Heuristic, HEURISTIC_EDGE_CONFIDENCE)
                    };
                    insert_edge(
                        pending,
                        EDGE_CALLS,
                        nid.clone(),
                        target_id.clone(),
                        resolution,
                        confidence,
                    );
                    if node.node_type == NODE_TEST {
                        insert_edge(
                            pending,
                            EDGE_TESTS,
                            nid.clone(),
                            target_id,
                            resolution,
                            confidence,
                        );
                    }
                }
            }

            // `IMPLEMENTS` and `EXTENDS` (`ING-060`).
            for iface in &node.implements {
                if let Some(target_id) = resolve_symbol_target(idx, rel_path, iface) {
                    insert_edge(
                        pending,
                        EDGE_IMPLEMENTS,
                        nid.clone(),
                        target_id,
                        EdgeResolution::Exact,
                        EXACT_EDGE_CONFIDENCE,
                    );
                }
            }
            for base in &node.extends {
                if let Some(target_id) = resolve_symbol_target(idx, rel_path, base) {
                    insert_edge(
                        pending,
                        EDGE_EXTENDS,
                        nid.clone(),
                        target_id,
                        EdgeResolution::Exact,
                        EXACT_EDGE_CONFIDENCE,
                    );
                }
            }
        }

        // File & doc references (`IMPORTS`, `DEPENDS_ON`, `DOCUMENTS`, `REFERENCES`, `SUPERSEDES`).
        for r in &graph.refs {
            let from_id = match &r.from_local_key {
                Some(lk) => entity_node_id(&self.config.repo_id, rel_path, lk)?,
                None => primary_module_id.clone().unwrap_or_else(|| fid.clone()),
            };
            match r.edge_type {
                EDGE_IMPORTS | EDGE_DEPENDS_ON => {
                    if let Some(internal) = resolve_import_target(idx, rel_path, &r.target) {
                        insert_edge(
                            pending,
                            EDGE_IMPORTS,
                            from_id,
                            internal,
                            EdgeResolution::Exact,
                            EXACT_EDGE_CONFIDENCE,
                        );
                    } else if let Some(pkg) = normalize_external_pkg(&r.target) {
                        let ext_id = make_node_id(&format!(
                            "ext::{}::{}",
                            self.config.repo_id,
                            slugify(&pkg)
                        ))?;
                        if !external_nodes.contains_key(ext_id.as_str()) {
                            external_nodes.insert(
                                ext_id.as_str().to_owned(),
                                build_external_module_node(
                                    &self.config.repo_id,
                                    ext_id.clone(),
                                    &pkg,
                                )?,
                            );
                        }
                        insert_edge(
                            pending,
                            EDGE_DEPENDS_ON,
                            from_id,
                            ext_id,
                            EdgeResolution::Exact,
                            EXACT_EDGE_CONFIDENCE,
                        );
                    }
                }
                EDGE_DOCUMENTS => {
                    let target_id = idx
                        .concepts_by_slug
                        .get(&r.target)
                        .or_else(|| idx.concepts_by_slug.get(&slugify(&r.target)))
                        .cloned()
                        .or_else(|| resolve_symbol_target(idx, rel_path, &r.target))
                        .or_else(|| resolve_path_target(idx, rel_path, &r.target));
                    if let Some(to_id) = target_id
                        && to_id != from_id
                    {
                        let (resolution, confidence) = if r.exact_syntax {
                            (EdgeResolution::Exact, EXACT_EDGE_CONFIDENCE)
                        } else {
                            (EdgeResolution::Heuristic, HEURISTIC_EDGE_CONFIDENCE)
                        };
                        insert_edge(
                            pending,
                            EDGE_DOCUMENTS,
                            from_id,
                            to_id,
                            resolution,
                            confidence,
                        );
                    }
                }
                EDGE_REFERENCES | EDGE_SUPERSEDES => {
                    let target_id = resolve_path_target(idx, rel_path, &r.target)
                        .or_else(|| resolve_symbol_target(idx, rel_path, &r.target));
                    if let Some(to_id) = target_id
                        && to_id != from_id
                    {
                        insert_edge(
                            pending,
                            r.edge_type,
                            from_id,
                            to_id,
                            EdgeResolution::Exact,
                            EXACT_EDGE_CONFIDENCE,
                        );
                    }
                }
                _ => {}
            }
        }

        Ok(())
    }
}

fn refs_and_calls_unchanged(prev: &IndexedFileGraph, next: &IndexedFileGraph) -> bool {
    if prev.language_slug != next.language_slug
        || prev.grammar_version != next.grammar_version
        || prev.imports_hash != next.imports_hash
        || prev.refs != next.refs
        || prev.nodes.len() != next.nodes.len()
    {
        return false;
    }
    let prev_by_key: BTreeMap<&str, &ExtractedNode> = prev
        .nodes
        .iter()
        .map(|n| (n.local_key.as_str(), n))
        .collect();
    for nn in &next.nodes {
        let Some(&pn) = prev_by_key.get(nn.local_key.as_str()) else {
            return false;
        };
        if pn.node_type != nn.node_type
            || pn.label != nn.label
            || pn.symbol_kind != nn.symbol_kind
            || pn.doc_kind != nn.doc_kind
            || pn.parent_local_key != nn.parent_local_key
            || pn.signature != nn.signature
            || pn.doc_comment != nn.doc_comment
            || pn.signature_hash != nn.signature_hash
            || pn.calls != nn.calls
            || pn.implements != nn.implements
            || pn.extends != nn.extends
        {
            return false;
        }
    }
    true
}

fn classify_symbol_delta(
    rel_path: &str,
    prev_opt: Option<&FileIndexEntry>,
    new_graph: &IndexedFileGraph,
    plan: &mut FileDeltaPlan,
    report: &mut IndexReport,
) {
    let Some(prev) = prev_opt else {
        // Brand-new file: all symbols are new/updated and count as signature-level changes.
        let sym_count = new_graph
            .nodes
            .iter()
            .filter(|n| n.node_type == NODE_SYMBOL || n.node_type == NODE_TEST)
            .count();
        report.symbols_updated += sym_count;
        report.symbols_signature_changed += sym_count;
        plan.sig_or_import_changed_files.insert(rel_path.to_owned());
        for n in &new_graph.nodes {
            if n.node_type == NODE_SYMBOL || n.node_type == NODE_TEST {
                plan.changed_symbol_labels.insert(n.label.clone());
            }
        }
        return;
    };

    let imports_changed = prev.imports_hash != new_graph.imports_hash;
    let mut file_sig_changed = imports_changed;
    let mut file_body_changed = false;
    let mut unchanged = BTreeSet::new();
    let new_keys: BTreeSet<&str> = new_graph
        .nodes
        .iter()
        .map(|n| n.local_key.as_str())
        .collect();

    // Removed symbols count as signature-level changes.
    for old_key in prev.symbol_fps.keys() {
        if !new_keys.contains(old_key.as_str()) {
            file_sig_changed = true;
            if let Some(old_node) = prev.graph.nodes.iter().find(|n| &n.local_key == old_key) {
                plan.changed_symbol_labels.insert(old_node.label.clone());
            }
        }
    }

    for node in &new_graph.nodes {
        let is_symbol = node.node_type == NODE_SYMBOL || node.node_type == NODE_TEST;
        match prev.symbol_fps.get(&node.local_key) {
            Some(old_fp)
                if old_fp.signature_hash == node.signature_hash
                    && old_fp.body_hash == node.body_hash =>
            {
                if is_symbol {
                    report.symbols_unchanged += 1;
                }
                unchanged.insert(node.local_key.clone());
            }
            Some(old_fp) if old_fp.signature_hash == node.signature_hash => {
                if is_symbol {
                    report.symbols_updated += 1;
                    report.symbols_body_only_updated += 1;
                }
                file_body_changed = true;
            }
            _ => {
                if is_symbol {
                    report.symbols_updated += 1;
                    report.symbols_signature_changed += 1;
                    plan.changed_symbol_labels.insert(node.label.clone());
                }
                file_sig_changed = true;
            }
        }
    }

    if !unchanged.is_empty() {
        plan.unchanged_symbol_keys
            .insert(rel_path.to_owned(), unchanged);
    }
    if file_sig_changed {
        plan.sig_or_import_changed_files.insert(rel_path.to_owned());
    } else if file_body_changed {
        plan.body_only_changed_files.insert(rel_path.to_owned());
    }
}

fn compute_one_hop_dependents(
    indexed_files: &BTreeMap<String, FileIndexEntry>,
    dirty_seed_paths: &BTreeSet<String>,
    changed_symbol_labels: &BTreeSet<String>,
    already_dirty: &BTreeSet<String>,
) -> BTreeSet<String> {
    let seed_stems: BTreeSet<String> = dirty_seed_paths
        .iter()
        .filter_map(|p| {
            Path::new(p)
                .file_stem()
                .and_then(|s| s.to_str())
                .map(ToOwned::to_owned)
        })
        .collect();

    let mut dependents = BTreeSet::new();
    for (rel_path, entry) in indexed_files {
        if already_dirty.contains(rel_path) {
            continue;
        }
        let imports_seed = entry.graph.refs.iter().any(|r| {
            let clean = r.target.trim().trim_start_matches("./");
            dirty_seed_paths.contains(clean)
                || seed_stems
                    .iter()
                    .any(|st| clean.ends_with(st.as_str()) || r.target.contains(st.as_str()))
        });
        let calls_changed = !changed_symbol_labels.is_empty()
            && entry.graph.nodes.iter().any(|n| {
                n.calls.iter().any(|c| {
                    let tail = c.rsplit(['.', ':']).next().unwrap_or(c.as_str());
                    changed_symbol_labels.contains(c) || changed_symbol_labels.contains(tail)
                }) || n
                    .implements
                    .iter()
                    .any(|i| changed_symbol_labels.contains(i))
                    || n.extends.iter().any(|e| changed_symbol_labels.contains(e))
            });
        if imports_seed || calls_changed {
            dependents.insert(rel_path.clone());
        }
    }
    dependents
}

fn merge_edge(pending: &mut BTreeMap<EdgeKey, PendingEdge>, key: EdgeKey, incoming: PendingEdge) {
    match pending.get_mut(&key) {
        Some(existing) => {
            if matches!(incoming.resolution, EdgeResolution::Exact)
                && !matches!(existing.resolution, EdgeResolution::Exact)
            {
                existing.resolution = EdgeResolution::Exact;
                existing.confidence = incoming.confidence.max(existing.confidence);
            }
        }
        None => {
            pending.insert(key, incoming);
        }
    }
}

fn insert_edge(
    pending: &mut BTreeMap<EdgeKey, PendingEdge>,
    edge_type: &str,
    from: NodeId,
    to: NodeId,
    resolution: EdgeResolution,
    confidence: f32,
) {
    let key = EdgeKey {
        edge_type: edge_type.to_owned(),
        from: from.as_str().to_owned(),
        to: to.as_str().to_owned(),
    };
    merge_edge(
        pending,
        key,
        PendingEdge {
            edge_type: edge_type.to_owned(),
            from,
            to,
            resolution,
            confidence,
        },
    );
}

fn default_provenance() -> Provenance {
    Provenance {
        source: String::from(PROVENANCE_SOURCE),
        desc_hash: None,
        confidence: None,
        extracted_at: None,
        agent: Some(String::from(PROVENANCE_AGENT)),
    }
}

fn build_repo_node(repo_id: &str, node_id: &NodeId) -> Result<NewNode, CodeNgcError> {
    let mut props = JsonMap::new();
    props.insert(String::from("repo"), JsonValue::String(repo_id.to_owned()));
    Ok(NewNode {
        id: Some(node_id.clone()),
        node_type: NodeType::new(NODE_REPO)?,
        label: repo_id.to_owned(),
        summary: Some(summarize_text(None, &format!("Repository {repo_id}"))),
        props,
        scope: ScopeSpec::Global,
        provenance: default_provenance(),
    })
}

fn build_file_node(
    repo_id: &str,
    node_id: NodeId,
    rel_path: &str,
    hash: &str,
    graph: &IndexedFileGraph,
) -> Result<NewNode, CodeNgcError> {
    let mut props = JsonMap::new();
    props.insert(String::from("repo"), JsonValue::String(repo_id.to_owned()));
    props.insert(String::from("file"), JsonValue::String(rel_path.to_owned()));
    props.insert(
        String::from("language"),
        JsonValue::String(graph.language_slug.clone()),
    );
    props.insert(
        String::from("grammar_version"),
        JsonValue::String(graph.grammar_version.clone()),
    );
    props.insert(String::from("blake3"), JsonValue::String(hash.to_owned()));

    let summary = summarize_text(None, &format!("{} ({})", rel_path, graph.language_slug));
    Ok(NewNode {
        id: Some(node_id),
        node_type: NodeType::new(NODE_FILE)?,
        label: rel_path.to_owned(),
        summary: Some(summary),
        props,
        scope: ScopeSpec::Global,
        provenance: default_provenance(),
    })
}

fn build_entity_node(
    repo_id: &str,
    node_id: NodeId,
    rel_path: &str,
    lang_slug: &str,
    grammar_version: &str,
    node: &ExtractedNode,
) -> Result<NewNode, CodeNgcError> {
    let mut props = JsonMap::new();
    props.insert(String::from("repo"), JsonValue::String(repo_id.to_owned()));
    props.insert(String::from("file"), JsonValue::String(rel_path.to_owned()));
    props.insert(
        String::from("language"),
        JsonValue::String(lang_slug.to_owned()),
    );
    props.insert(
        String::from("grammar_version"),
        JsonValue::String(grammar_version.to_owned()),
    );
    props.insert(
        String::from("start_line"),
        JsonValue::from(node.start_line as u64),
    );
    props.insert(
        String::from("signature"),
        JsonValue::String(node.signature.clone()),
    );
    if let Some(sk) = node.symbol_kind {
        props.insert(
            String::from("kind"),
            JsonValue::String(sk.as_str().to_owned()),
        );
    }
    if let Some(dk) = node.doc_kind {
        props.insert(
            String::from("doc_kind"),
            JsonValue::String(dk.as_str().to_owned()),
        );
    }

    let summary = summarize_text(node.doc_comment.as_deref(), &node.signature);
    Ok(NewNode {
        id: Some(node_id),
        node_type: NodeType::new(node.node_type)?,
        label: node.label.clone(),
        summary: Some(summary),
        props,
        scope: ScopeSpec::Global,
        provenance: default_provenance(),
    })
}

fn build_external_module_node(
    repo_id: &str,
    node_id: NodeId,
    pkg: &str,
) -> Result<NewNode, CodeNgcError> {
    let mut props = JsonMap::new();
    props.insert(String::from("repo"), JsonValue::String(repo_id.to_owned()));
    props.insert(String::from("external"), json!(true));
    props.insert(String::from("package"), JsonValue::String(pkg.to_owned()));
    Ok(NewNode {
        id: Some(node_id),
        node_type: NodeType::new(NODE_MODULE)?,
        label: pkg.to_owned(),
        summary: Some(summarize_text(None, &format!("External module {pkg}"))),
        props,
        scope: ScopeSpec::Global,
        provenance: default_provenance(),
    })
}

fn collect_owned_node_ids(
    repo_id: &str,
    rel_path: &str,
    graph: &IndexedFileGraph,
) -> Result<BTreeSet<NodeId>, CodeNgcError> {
    let mut ids = BTreeSet::new();
    ids.insert(file_node_id(repo_id, rel_path)?);
    for node in &graph.nodes {
        ids.insert(entity_node_id(repo_id, rel_path, &node.local_key)?);
    }
    Ok(ids)
}

fn tombstone_node_set<S: ContextStore>(
    store: &S,
    tenant: &TenantScope,
    writer: &Caller,
    ids: &BTreeSet<NodeId>,
) -> Result<(), CodeNgcError> {
    for id in ids {
        match store.tombstone_node(tenant, writer, id) {
            Ok(()) | Err(StoreError::NotFound) => {}
            Err(err) => return Err(err.into()),
        }
    }
    Ok(())
}

fn flush_nodes_and_edges<S: ContextStore>(
    store: &S,
    tenant: &TenantScope,
    writer: &Caller,
    nodes: &[NewNode],
    edges: &[NewEdge],
) -> Result<(), CodeNgcError> {
    for chunk in nodes.chunks(MAX_STORE_BATCH_ITEMS) {
        store.put_batch(tenant, writer, chunk, &[])?;
    }
    for chunk in edges.chunks(MAX_STORE_BATCH_ITEMS) {
        store.put_batch(tenant, writer, &[], chunk)?;
    }
    Ok(())
}

fn file_node_id(repo_id: &str, rel_path: &str) -> Result<NodeId, CodeNgcError> {
    make_node_id(&format!("file::{repo_id}::{rel_path}"))
}

fn entity_node_id(repo_id: &str, rel_path: &str, local_key: &str) -> Result<NodeId, CodeNgcError> {
    make_node_id(&format!("node::{repo_id}::{rel_path}::{local_key}"))
}

fn make_node_id(raw: &str) -> Result<NodeId, CodeNgcError> {
    if raw.len() <= gap_store::types::MAX_NODE_ID_BYTES {
        return Ok(NodeId::new(raw)?);
    }
    let digest = blake3::hash(raw.as_bytes()).to_hex().to_string();
    let keep = gap_store::types::MAX_NODE_ID_BYTES.saturating_sub(digest.len() + 2);
    let mut prefix_end = keep.min(raw.len());
    while prefix_end > 0 && !raw.is_char_boundary(prefix_end) {
        prefix_end -= 1;
    }
    let clamped = format!("{}..{}", &raw[..prefix_end], digest);
    Ok(NodeId::new(clamped)?)
}

fn make_edge_id(raw: &str) -> Result<EdgeId, CodeNgcError> {
    if raw.len() <= gap_store::types::MAX_EDGE_ID_BYTES {
        return Ok(EdgeId::new(raw)?);
    }
    let digest = blake3::hash(raw.as_bytes()).to_hex().to_string();
    let keep = gap_store::types::MAX_EDGE_ID_BYTES.saturating_sub(digest.len() + 2);
    let mut prefix_end = keep.min(raw.len());
    while prefix_end > 0 && !raw.is_char_boundary(prefix_end) {
        prefix_end -= 1;
    }
    let clamped = format!("{}..{}", &raw[..prefix_end], digest);
    Ok(EdgeId::new(clamped)?)
}

/// Validates that `candidate` resolves strictly inside `canonical_root` without traversal or NUL bytes (`KGR-008`).
pub fn ensure_confined_rel_path(rel_path: &str) -> Result<(), CodeNgcError> {
    if rel_path.contains('\0')
        || rel_path.starts_with('/')
        || rel_path.contains('\\')
        || rel_path.split('/').any(|seg| seg == "..")
    {
        return Err(CodeNgcError::PathEscape(format!(
            "rejected non-confined relative path `{rel_path}` (KGR-008)"
        )));
    }
    Ok(())
}

/// Verifies `abs_path` canonicalizes inside `canonical_root` and is not a symlink escape (`KGR-008`).
pub fn ensure_confined_regular_file(
    canonical_root: &Path,
    abs_path: &Path,
) -> Result<PathBuf, CodeNgcError> {
    let raw = abs_path.to_string_lossy();
    if raw.contains('\0') {
        return Err(CodeNgcError::PathEscape(
            "path contains NUL byte (KGR-008)".to_owned(),
        ));
    }
    let meta = fs::symlink_metadata(abs_path).map_err(|source| CodeNgcError::Io {
        path: abs_path.display().to_string(),
        source,
    })?;
    if meta.file_type().is_symlink() {
        return Err(CodeNgcError::PathEscape(format!(
            "symlink rejected inside repo walk: `{}` (KGR-008)",
            abs_path.display()
        )));
    }
    let resolved = fs::canonicalize(abs_path).map_err(|source| CodeNgcError::Io {
        path: abs_path.display().to_string(),
        source,
    })?;
    if !resolved.starts_with(canonical_root) {
        return Err(CodeNgcError::PathEscape(format!(
            "path `{}` escapes repository root `{}` (KGR-008)",
            resolved.display(),
            canonical_root.display()
        )));
    }
    Ok(resolved)
}

fn run_plugin_sync(
    runner: &ExternalGrammarPluginRunner,
    spec: &ExternalGrammarPluginSpec,
    rel_path: &str,
    raw_bytes: &[u8],
) -> Result<PluginExtractedFileGraph, CodeNgcError> {
    let runner = runner.clone();
    let spec = spec.clone();
    let rel_path = rel_path.to_owned();
    let raw_bytes = raw_bytes.to_vec();
    if tokio::runtime::Handle::try_current().is_ok() {
        let handle = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|err| {
                    CodeNgcError::Plugin(format!(
                        "failed to build runtime for plugin `{}`: {err}",
                        spec.language
                    ))
                })?;
            rt.block_on(runner.extract(&spec, &rel_path, &raw_bytes))
        });
        handle.join().map_err(|_| {
            CodeNgcError::Plugin("external grammar plugin worker thread panicked".to_owned())
        })?
    } else {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|err| {
                CodeNgcError::Plugin(format!(
                    "failed to build runtime for plugin `{}`: {err}",
                    spec.language
                ))
            })?;
        rt.block_on(runner.extract(&spec, &rel_path, &raw_bytes))
    }
}

fn indexed_graph_from_plugin(
    plugin_graph: PluginExtractedFileGraph,
    fallback_language: &str,
    raw_bytes: &[u8],
) -> Result<IndexedFileGraph, CodeNgcError> {
    let src = std::str::from_utf8(raw_bytes)
        .map_err(|err| CodeNgcError::Plugin(format!("invalid UTF-8 input: {err}")))?;
    let mut nodes = Vec::with_capacity(plugin_graph.nodes.len());
    for pn in plugin_graph.nodes {
        let node_type: &'static str = match pn.node_type.as_str() {
            NODE_MODULE => NODE_MODULE,
            NODE_SYMBOL => NODE_SYMBOL,
            crate::model::NODE_DOC => crate::model::NODE_DOC,
            NODE_TEST => NODE_TEST,
            NODE_CONCEPT => NODE_CONCEPT,
            other => {
                return Err(CodeNgcError::Plugin(format!(
                    "plugin emitted unsupported node_type `{other}`"
                )));
            }
        };
        let end_line = pn.end_line.max(pn.start_line);
        let end_byte = pn.end_byte.max(pn.start_byte);
        let mut node = ExtractedNode {
            local_key: pn.local_key,
            node_type,
            label: pn.label,
            symbol_kind: pn.symbol_kind,
            doc_kind: pn.doc_kind,
            parent_local_key: pn.parent_local_key,
            signature: pn.signature,
            doc_comment: pn.doc_comment,
            start_line: pn.start_line,
            end_line,
            start_byte: pn.start_byte,
            end_byte,
            signature_hash: String::new(),
            body_hash: String::new(),
            calls: pn.calls,
            implements: pn.implements,
            extends: pn.extends,
        };
        node.signature_hash = extract::compute_signature_hash(&node);
        let body_slice = src
            .get(node.start_byte..node.end_byte)
            .unwrap_or(node.signature.as_str());
        node.body_hash = extract::compute_body_hash(body_slice);
        nodes.push(node);
    }
    nodes.sort_by(|a, b| {
        a.start_line
            .cmp(&b.start_line)
            .then_with(|| a.local_key.cmp(&b.local_key))
    });

    let mut refs = Vec::with_capacity(plugin_graph.refs.len());
    for pr in plugin_graph.refs {
        let edge_type: &'static str = match pr.edge_type.as_str() {
            EDGE_IMPORTS => EDGE_IMPORTS,
            EDGE_DEPENDS_ON => EDGE_DEPENDS_ON,
            EDGE_DOCUMENTS => EDGE_DOCUMENTS,
            EDGE_REFERENCES => EDGE_REFERENCES,
            EDGE_SUPERSEDES => EDGE_SUPERSEDES,
            EDGE_CALLS => EDGE_CALLS,
            EDGE_IMPLEMENTS => EDGE_IMPLEMENTS,
            EDGE_EXTENDS => EDGE_EXTENDS,
            EDGE_TESTS => EDGE_TESTS,
            other => {
                return Err(CodeNgcError::Plugin(format!(
                    "plugin emitted unsupported edge_type `{other}`"
                )));
            }
        };
        refs.push(ExtractedRef {
            from_local_key: pr.from_local_key,
            edge_type,
            target: pr.target,
            exact_syntax: false,
        });
    }
    let imports_hash = extract::compute_imports_hash(&refs);
    let language_slug = if plugin_graph.language.trim().is_empty() {
        fallback_language.to_owned()
    } else {
        plugin_graph.language
    };
    let grammar_version = if plugin_graph.grammar_version.trim().is_empty() {
        "plugin-unknown".to_owned()
    } else {
        plugin_graph.grammar_version
    };
    Ok(IndexedFileGraph {
        language_slug,
        grammar_version,
        nodes,
        refs,
        imports_hash,
    })
}

fn find_matching_plugin<'a>(
    path: &Path,
    plugins: &'a [ExternalGrammarPluginSpec],
) -> Option<&'a ExternalGrammarPluginSpec> {
    plugins
        .iter()
        .find(|spec| plugin_matches_path(&spec.language, path))
}

fn plugin_matches_path(plugin_language: &str, path: &Path) -> bool {
    if let Some(ext) = path.extension().and_then(|s| s.to_str()) {
        let ext_lower = ext.to_ascii_lowercase();
        if plugin_matches_extension(plugin_language, &ext_lower) {
            return true;
        }
    }
    let lang = plugin_language.trim().to_ascii_lowercase();
    if matches!(lang.as_str(), "starlark" | "bazel")
        && let Some(name) = path.file_name().and_then(|s| s.to_str())
    {
        return matches!(
            name,
            "BUILD" | "BUILD.bazel" | "WORKSPACE" | "WORKSPACE.bazel"
        );
    }
    false
}

fn plugin_matches_extension(plugin_language: &str, ext: &str) -> bool {
    let lang = plugin_language.trim().to_ascii_lowercase();
    if lang == ext {
        return true;
    }
    match lang.as_str() {
        "starlark" | "bazel" => matches!(ext, "bzl" | "star" | "bazel"),
        "scheme" | "racket" => matches!(ext, "scm" | "ss" | "sld" | "rkt"),
        "kotlin" => matches!(ext, "kt" | "kts"),
        "elixir" => matches!(ext, "ex" | "exs"),
        "erlang" => matches!(ext, "erl" | "hrl"),
        "haskell" => matches!(ext, "hs" | "lhs"),
        "ocaml" => matches!(ext, "ml" | "mli"),
        "clojure" => matches!(ext, "clj" | "cljs" | "cljc"),
        "fsharp" => matches!(ext, "fs" | "fsx" | "fsi"),
        "scala" => matches!(ext, "scala" | "sc"),
        "graphql" => matches!(ext, "graphql" | "gql"),
        "protobuf" => ext == "proto",
        "markdown" => matches!(ext, "md" | "markdown"),
        "python" => matches!(ext, "py" | "pyi"),
        "rust" => ext == "rs",
        "typescript" => matches!(ext, "ts" | "mts" | "cts"),
        "javascript" => matches!(ext, "js" | "jsx" | "mjs" | "cjs"),
        "csharp" => ext == "cs",
        "ruby" => ext == "rb",
        "bash" => matches!(ext, "sh" | "bash"),
        "yaml" => matches!(ext, "yaml" | "yml"),
        "cpp" => matches!(ext, "cc" | "cpp" | "cxx" | "hh" | "hpp" | "hxx"),
        _ => false,
    }
}

fn find_matching_wasm_plugin<'a>(
    path: &Path,
    plugins: &'a [gap_core::config::WasmGrammarPluginSpec],
) -> Option<&'a gap_core::config::WasmGrammarPluginSpec> {
    plugins
        .iter()
        .find(|spec| plugin_matches_path(&spec.language, path))
}

fn collect_repo_files(
    root_dir: &Path,
    enabled_languages: &[String],
    plugins: &[ExternalGrammarPluginSpec],
    wasm_plugins: &[gap_core::config::WasmGrammarPluginSpec],
) -> Result<BTreeMap<String, (DiscoveredFileLang, PathBuf)>, CodeNgcError> {
    let canonical_root = fs::canonicalize(root_dir).map_err(|source| CodeNgcError::Io {
        path: root_dir.display().to_string(),
        source,
    })?;
    collect_repo_files_in_canonical(&canonical_root, enabled_languages, plugins, wasm_plugins)
}

fn collect_repo_files_in_canonical(
    canonical_root: &Path,
    enabled_languages: &[String],
    plugins: &[ExternalGrammarPluginSpec],
    wasm_plugins: &[gap_core::config::WasmGrammarPluginSpec],
) -> Result<BTreeMap<String, (DiscoveredFileLang, PathBuf)>, CodeNgcError> {
    let allow_filter: Option<BTreeSet<Language>> = if enabled_languages.is_empty() {
        None
    } else {
        let mut set = BTreeSet::new();
        for slug in enabled_languages {
            if let Some(lang) = Language::from_slug(slug) {
                set.insert(lang);
            }
        }
        Some(set)
    };
    let mut out = BTreeMap::new();
    walk_dir(
        canonical_root,
        canonical_root,
        allow_filter.as_ref(),
        enabled_languages,
        plugins,
        wasm_plugins,
        &mut out,
    )?;
    Ok(out)
}

fn walk_dir(
    canonical_root: &Path,
    current: &Path,
    allow_filter: Option<&BTreeSet<Language>>,
    enabled_languages: &[String],
    plugins: &[ExternalGrammarPluginSpec],
    wasm_plugins: &[gap_core::config::WasmGrammarPluginSpec],
    out: &mut BTreeMap<String, (DiscoveredFileLang, PathBuf)>,
) -> Result<(), CodeNgcError> {
    let entries = fs::read_dir(current).map_err(|source| CodeNgcError::Io {
        path: current.display().to_string(),
        source,
    })?;
    let mut sorted_entries = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|source| CodeNgcError::Io {
            path: current.display().to_string(),
            source,
        })?;
        let file_type = entry.file_type().map_err(|source| CodeNgcError::Io {
            path: entry.path().display().to_string(),
            source,
        })?;
        sorted_entries.push((entry.path(), file_type));
    }
    sorted_entries.sort_by(|(a, _), (b, _)| a.cmp(b));

    for (path, file_type) in sorted_entries {
        // Never follow symlinks out of `root_dir` or into directory cycles (`KGR-008`).
        if file_type.is_symlink() {
            continue;
        }
        let file_name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if file_type.is_dir() {
            if SKIPPED_DIRS.contains(&file_name) || file_name.starts_with('.') {
                continue;
            }
            if let Ok(resolved_dir) = fs::canonicalize(&path)
                && resolved_dir.starts_with(canonical_root)
            {
                walk_dir(
                    canonical_root,
                    &resolved_dir,
                    allow_filter,
                    enabled_languages,
                    plugins,
                    wasm_plugins,
                    out,
                )?;
            }
        } else if file_type.is_file() {
            // Skip SCIP/LSIF manifest files so indexer metadata does not pollute the repo graph.
            if file_name == "scip.json" {
                continue;
            }
            let discovered = match Language::from_path(&path) {
                Some(lang) if lang.is_compiled_in() => {
                    if allow_filter.is_some_and(|set| !set.contains(&lang)) {
                        continue;
                    }
                    DiscoveredFileLang::Builtin(lang)
                }
                maybe_uncompiled => {
                    if let Some(plugin) = find_matching_plugin(&path, plugins) {
                        if !enabled_languages.is_empty()
                            && !enabled_languages
                                .iter()
                                .any(|s| s.eq_ignore_ascii_case(&plugin.language))
                        {
                            continue;
                        }
                        DiscoveredFileLang::Plugin(plugin.clone())
                    } else if let Some(wasm_plugin) = find_matching_wasm_plugin(&path, wasm_plugins)
                    {
                        if !enabled_languages.is_empty()
                            && !enabled_languages
                                .iter()
                                .any(|s| s.eq_ignore_ascii_case(&wasm_plugin.language))
                        {
                            continue;
                        }
                        DiscoveredFileLang::WasmPlugin(wasm_plugin.clone())
                    } else if let Some(lang) = maybe_uncompiled {
                        if allow_filter.is_none()
                            || allow_filter.is_some_and(|set| !set.contains(&lang))
                        {
                            continue;
                        }
                        DiscoveredFileLang::Builtin(lang)
                    } else {
                        continue;
                    }
                }
            };
            let rel = path.strip_prefix(canonical_root).unwrap_or(&path);
            let rel_posix = to_posix_rel(rel);
            if !rel_posix.is_empty() {
                out.insert(rel_posix, (discovered, path));
            }
        }
    }
    Ok(())
}

fn to_posix_rel(rel: &Path) -> String {
    rel.components()
        .filter_map(|c| match c {
            Component::Normal(os) => os.to_str().map(ToOwned::to_owned),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/")
}

fn resolve_symbol_target(
    idx: &RepoResolutionIndex,
    caller_rel_path: &str,
    raw_target: &str,
) -> Option<NodeId> {
    let cleaned = raw_target.trim().trim_end_matches("()");
    let tail = cleaned.rsplit(['.', ':']).next().unwrap_or(cleaned);
    for candidate in [cleaned, tail] {
        if let Some(matches) = idx.symbols_by_name.get(candidate) {
            if let Some((same_file_id, _)) = matches.iter().find(|(_, p)| p == caller_rel_path) {
                return Some(same_file_id.clone());
            }
            if let Some((first_id, _)) = matches.first() {
                return Some(first_id.clone());
            }
        }
    }
    None
}

fn resolve_import_target(
    idx: &RepoResolutionIndex,
    caller_rel_path: &str,
    raw_import: &str,
) -> Option<NodeId> {
    if let Some(path_match) = resolve_path_target(idx, caller_rel_path, raw_import) {
        return Some(path_match);
    }
    let norm = raw_import.trim().replace("::", ".");
    let segments: Vec<&str> = norm
        .split(['.', '/'])
        .filter(|s| !s.is_empty() && *s != "crate" && *s != "self" && *s != "super")
        .collect();
    let tail = *segments.last()?;
    if let Some(mod_ids) = idx.module_by_name.get(tail)
        && let Some(first) = mod_ids.first()
    {
        return Some(first.clone());
    }
    if let Some(file_ids) = idx.file_by_stem.get(tail)
        && let Some(first) = file_ids.first()
    {
        return Some(first.clone());
    }
    None
}

fn resolve_path_target(
    idx: &RepoResolutionIndex,
    caller_rel_path: &str,
    raw_ref: &str,
) -> Option<NodeId> {
    let cleaned = raw_ref.trim().trim_start_matches("./");
    if let Some(id) = idx.file_nodes.get(cleaned) {
        return Some(id.clone());
    }
    let parent_dir = Path::new(caller_rel_path)
        .parent()
        .unwrap_or_else(|| Path::new(""));
    let mut stack: Vec<String> = parent_dir
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => s.to_str().map(ToOwned::to_owned),
            _ => None,
        })
        .collect();
    for part in raw_ref.split(['/', '\\']) {
        match part {
            "" | "." => {}
            ".." => {
                stack.pop();
            }
            other => stack.push(other.to_owned()),
        }
    }
    let joined = stack.join("/");
    if let Some(id) = idx.file_nodes.get(&joined) {
        return Some(id.clone());
    }
    for ext in [
        "rs", "ts", "tsx", "js", "py", "go", "java", "c", "cpp", "h", "hpp", "cs", "rb", "php",
        "sh", "md", "json", "toml", "yaml", "yml",
    ] {
        let with_ext = format!("{joined}.{ext}");
        if let Some(id) = idx.file_nodes.get(&with_ext) {
            return Some(id.clone());
        }
    }
    None
}

fn normalize_external_pkg(raw_import: &str) -> Option<String> {
    let trimmed = raw_import.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('.')
        || trimmed.starts_with("crate::")
        || trimmed.starts_with("self::")
        || trimmed.starts_with("super::")
    {
        return None;
    }
    let pkg = trimmed
        .split([':', '/', '.'])
        .find(|s| !s.is_empty())
        .unwrap_or(trimmed);
    Some(pkg.to_owned())
}
