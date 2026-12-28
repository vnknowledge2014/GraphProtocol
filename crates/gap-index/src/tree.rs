//! Deterministic tenant-partitioned hierarchical tree index (`L1`, `#![forbid(unsafe_code)]`,
//! zero ML — `ARC-002`, `INV-09`, `KGR-002`, `KGR-004`, `KGR-007`).
//!
//! Designed for reuse across `gap-ngc-code` (`Repo -> Directory -> File -> Module -> Symbol`)
//! and `gap-ngc-docs` (`Document -> Heading/Page/Sheet/Slide -> Block`).

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;

pub use gap_core::config::RetrievalMode;
use gap_core::error::{ErrorCode, GapError, GapResult};
use gap_core::ids::{TenantId, TenantScope};

use crate::{
    Bm25Config, Bm25Index, Bm25InputRow, VisibilityBitset, cmp_f32_desc_nan_last,
    tokenize_identifier_aware,
};

/// Maximum UTF-8 byte length for hierarchical node summaries (`ceil(144 / 3.6) = 40` tokens,
/// `KGR-007`, `ING-063`).
pub const MAX_TREE_SUMMARY_BYTES: usize = 144;

/// Hard upper bound on hierarchy traversal depth to prevent pathological nesting (`KGR-012`).
pub const MAX_TREE_DEPTH: usize = 32;

/// Default weight of lexical Block-Max WAND BM25 in structural scoring.
const WEIGHT_BM25: f32 = 0.65;

/// Default weight of hierarchical title/breadcrumb matching in structural scoring.
const WEIGHT_HIERARCHY: f32 = 0.35;

/// Default weight blending dense similarity with vectorless score under [`RetrievalMode::Hybrid`].
const WEIGHT_HYBRID_DENSE: f32 = 0.45;

/// Source span attached to a hierarchical tree node (1-based lines, 0-based byte offsets, `KGR-011`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TextSpan {
    /// 1-based inclusive start line.
    pub start_line: usize,
    /// 1-based inclusive end line.
    pub end_line: usize,
    /// 0-based start byte offset in source content.
    pub start_byte: usize,
    /// 0-based exclusive end byte offset in source content.
    pub end_byte: usize,
}

impl TextSpan {
    /// Constructs a new [`TextSpan`], clamping `end_line >= start_line` and `end_byte >= start_byte`.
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

/// Deterministic node stored inside [`HierarchicalTreeIndex`] (`KGR-004`, `KGR-007`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeNode {
    /// Stable tenant-scoped node identifier.
    pub node_id: String,
    /// Parent node identifier within the same tenant (`None` for roots).
    pub parent_id: Option<String>,
    /// 0-based depth from root (recomputed deterministically during build).
    pub depth: usize,
    /// Logical kind (e.g. `"Repo"`, `"Directory"`, `"File"`, `"Module"`, `"Symbol"`, `"Document"`, `"Heading"`).
    pub kind: String,
    /// Concise display title / symbol name / heading text.
    pub title: String,
    /// Deterministic summary bounded to `<= 40` tokens (`<= 144` UTF-8 bytes, `KGR-007`).
    pub summary: String,
    /// Optional source span for citation grounding (`KGR-011`).
    pub span: Option<TextSpan>,
    /// Deterministic ordered metadata (`language`, `file`, `blake3`, `signature`, `repo_id`, ...).
    pub metadata: BTreeMap<String, String>,
    /// Deterministically ordered child node IDs (populated during build).
    pub children: Vec<String>,
}

impl TreeNode {
    /// Constructs a [`TreeNode`] with empty summary/metadata and auto-computed depth/children on build.
    #[must_use]
    pub fn new(
        node_id: impl Into<String>,
        parent_id: Option<String>,
        kind: impl Into<String>,
        title: impl Into<String>,
    ) -> Self {
        Self {
            node_id: node_id.into(),
            parent_id,
            depth: 0,
            kind: kind.into(),
            title: title.into(),
            summary: String::new(),
            span: None,
            metadata: BTreeMap::new(),
            children: Vec::new(),
        }
    }

    /// Sets the node summary (automatically clamped to [`MAX_TREE_SUMMARY_BYTES`] on build).
    #[must_use]
    pub fn with_summary(mut self, summary: impl Into<String>) -> Self {
        self.summary = truncate_summary_bytes(&summary.into(), MAX_TREE_SUMMARY_BYTES);
        self
    }

    /// Sets the node's source location span.
    #[must_use]
    pub const fn with_span(mut self, span: TextSpan) -> Self {
        self.span = Some(span);
        self
    }

    /// Inserts a deterministic metadata key/value pair.
    #[must_use]
    pub fn with_metadata(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.metadata.insert(key.into(), value.into());
        self
    }

    /// Sets initial depth hint (recomputed from `parent_id` links during index build).
    #[must_use]
    pub const fn with_depth(mut self, depth: usize) -> Self {
        self.depth = depth;
        self
    }

    /// Sets initial children list (recomputed and canonically ordered during index build).
    #[must_use]
    pub fn with_children(mut self, children: Vec<String>) -> Self {
        self.children = children;
        self
    }
}

/// Directed structural/reference edge used to compute 1–2 hop graph centrality (`KGR-002`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TreeEdge {
    /// Source node identifier.
    pub from: String,
    /// Target node identifier.
    pub to: String,
}

impl TreeEdge {
    /// Constructs a new [`TreeEdge`].
    #[must_use]
    pub fn new(from: impl Into<String>, to: impl Into<String>) -> Self {
        Self {
            from: from.into(),
            to: to.into(),
        }
    }
}

/// Progressive-disclosure outline entry returned by [`HierarchicalTreeIndex::outline`] (`KGR-007`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutlineEntry {
    /// Node identifier.
    pub node_id: String,
    /// Parent node identifier, if any.
    pub parent_id: Option<String>,
    /// Depth from tenant root.
    pub depth: usize,
    /// Node kind.
    pub kind: String,
    /// Display title.
    pub title: String,
    /// Deterministic `<= 40`-token summary.
    pub summary: String,
    /// Optional signature (omitted when `include_signatures == false`).
    pub signature: Option<String>,
    /// Optional source span (`KGR-011`).
    pub span: Option<TextSpan>,
    /// Metadata map (`"signature"` removed when `include_signatures == false`).
    pub metadata: BTreeMap<String, String>,
    /// Total number of direct children in the index.
    pub child_count: usize,
    /// Direct child IDs in deterministic order.
    pub children: Vec<String>,
}

/// Optional scoring and filtering hooks for [`HierarchicalTreeIndex::search_structural`].
///
/// Keeping dense scores caller-supplied preserves zero ML inside `gap-index` (`ARC-002`).
#[derive(Debug, Clone, Copy, Default)]
pub struct StructuralQueryHooks<'a> {
    /// Optional precomputed dense similarity scores keyed by `node_id` (`Hybrid` / `DenseOnly`).
    pub dense_scores: Option<&'a HashMap<String, f32>>,
    /// Optional external/precomputed BM25 boost scores keyed by `node_id`.
    pub extra_bm25_scores: Option<&'a HashMap<String, f32>>,
    /// Optional allow-list of node `kind` values (e.g. `{"Symbol", "Doc"}`).
    pub allowed_kinds: Option<&'a BTreeSet<String>>,
    /// Optional allow-list matched against `node.metadata["language"]`.
    pub allowed_languages: Option<&'a BTreeSet<String>>,
    /// Optional pre-scoring visibility bitset keyed by [`HierarchicalTreeIndex::doc_index_of`].
    pub visibility: Option<&'a VisibilityBitset>,
}

/// Ranked result emitted by [`HierarchicalTreeIndex::search_structural`] (`KGR-002`, `KGR-007`).
#[derive(Debug, Clone, PartialEq)]
pub struct StructuralSearchHit {
    /// Matched node identifier.
    pub node_id: String,
    /// Parent node identifier, if any.
    pub parent_id: Option<String>,
    /// Depth from tenant root.
    pub depth: usize,
    /// Node kind.
    pub kind: String,
    /// Node title.
    pub title: String,
    /// Deterministic `<= 40`-token summary.
    pub summary: String,
    /// Optional source span (`KGR-011`).
    pub span: Option<TextSpan>,
    /// Deterministic metadata map.
    pub metadata: BTreeMap<String, String>,
    /// Final fused score used for descending ranking.
    pub score: f32,
    /// Block-Max WAND BM25 component (normalized `[0, 1]` within query candidate pool).
    pub bm25_score: f32,
    /// Tree hierarchy match component (title + ancestor breadcrumb decay).
    pub hierarchy_score: f32,
    /// Normalized 1–2 hop graph centrality score in `[0, 1]`.
    pub graph_score: f32,
    /// Dense similarity score when supplied in `Hybrid` / `DenseOnly` mode.
    pub dense_score: Option<f32>,
    /// Root-to-self breadcrumb titles.
    pub breadcrumb: Vec<String>,
}

#[derive(Debug, Clone)]
struct TenantTree {
    nodes: BTreeMap<String, Arc<TreeNode>>,
    roots: Arc<Vec<String>>,
    node_to_doc: Arc<HashMap<String, usize>>,
    centrality: Arc<HashMap<String, f32>>,
    breadcrumbs: Arc<HashMap<String, Vec<String>>>,
}

/// Deterministic, ML-free, tenant-partitioned hierarchical tree index fusing Block-Max WAND BM25,
/// tree-hierarchy breadcrumb matching, and 1–2 hop graph centrality (`KGR-002`, `KGR-004`, `KGR-007`).
#[derive(Debug, Clone)]
pub struct HierarchicalTreeIndex {
    doc_ids: Arc<Vec<(TenantId, String)>>,
    bm25: Arc<Bm25Index>,
    by_tenant: HashMap<TenantId, TenantTree>,
}

impl HierarchicalTreeIndex {
    /// Returns the default retrieval mode ([`RetrievalMode::Vectorless`], `KGR-002`, `ARC-002`).
    #[must_use]
    pub const fn default_retrieval_mode() -> RetrievalMode {
        RetrievalMode::Vectorless
    }

    /// Creates an empty [`HierarchicalTreeIndex`].
    #[must_use]
    pub fn empty() -> Self {
        Self {
            doc_ids: Arc::new(Vec::new()),
            bm25: Arc::new(Bm25Index::build(&[], Bm25Config::default())),
            by_tenant: HashMap::new(),
        }
    }

    /// Builds a [`HierarchicalTreeIndex`] without extra graph edges.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::ValidationError`] if duplicate `(tenant, node_id)` entries are supplied.
    pub fn build(entries: Vec<(TenantId, TreeNode)>) -> GapResult<Self> {
        Self::build_with_edges(entries, Vec::new())
    }

    /// Convenience builder for a single tenant.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::ValidationError`] if duplicate `node_id` entries are supplied.
    pub fn build_for_tenant(
        tenant: TenantId,
        nodes: Vec<TreeNode>,
        edges: Vec<TreeEdge>,
    ) -> GapResult<Self> {
        let node_entries = nodes.into_iter().map(|n| (tenant.clone(), n)).collect();
        let edge_entries = edges.into_iter().map(|e| (tenant.clone(), e)).collect();
        Self::build_with_edges(node_entries, edge_entries)
    }

    /// Builds a tenant-partitioned [`HierarchicalTreeIndex`] with deterministic ordering,
    /// cycle-safe depth computation, 1–2 hop graph centrality, and Block-Max WAND BM25 (`KGR-004`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::ValidationError`] on empty `node_id` or duplicate `(tenant, node_id)`.
    pub fn build_with_edges(
        entries: Vec<(TenantId, TreeNode)>,
        edges: Vec<(TenantId, TreeEdge)>,
    ) -> GapResult<Self> {
        let mut grouped_nodes: BTreeMap<TenantId, BTreeMap<String, TreeNode>> = BTreeMap::new();
        for (tenant, mut node) in entries {
            if node.node_id.is_empty() {
                return Err(GapError::new(
                    ErrorCode::ValidationError,
                    "TreeNode.node_id must not be empty",
                ));
            }
            node.summary = truncate_summary_bytes(&node.summary, MAX_TREE_SUMMARY_BYTES);
            node.children.clear();
            let t_map = grouped_nodes.entry(tenant.clone()).or_default();
            if t_map.contains_key(&node.node_id) {
                return Err(GapError::new(
                    ErrorCode::ValidationError,
                    format!(
                        "duplicate tree node_id `{}` for tenant `{}`",
                        node.node_id, tenant
                    ),
                ));
            }
            t_map.insert(node.node_id.clone(), node);
        }

        let mut grouped_edges: BTreeMap<TenantId, Vec<TreeEdge>> = BTreeMap::new();
        for (tenant, edge) in edges {
            if !edge.from.is_empty() && !edge.to.is_empty() && edge.from != edge.to {
                grouped_edges.entry(tenant).or_default().push(edge);
            }
        }

        // Canonical global doc order: `(tenant, node_id)` sorted via `BTreeMap`.
        let mut doc_ids: Vec<(TenantId, String)> = Vec::new();
        let mut bm25_owned: Vec<(TenantId, String, String, String, String, Vec<String>)> =
            Vec::new();
        let mut by_tenant: HashMap<TenantId, TenantTree> =
            HashMap::with_capacity(grouped_nodes.len());

        for (tenant, mut nodes) in grouped_nodes {
            // 1. Collect valid child links (only referencing existing nodes within the same tenant)
            //    and identify roots. Cycles are broken deterministically below.
            let existing_ids: BTreeSet<String> = nodes.keys().cloned().collect();
            let mut children_map: BTreeMap<String, Vec<String>> = BTreeMap::new();
            let mut raw_roots: Vec<String> = Vec::new();

            for (nid, node) in &mut nodes {
                match node.parent_id.as_deref() {
                    Some(pid) if pid != nid && existing_ids.contains(pid) => {
                        children_map
                            .entry(pid.to_owned())
                            .or_default()
                            .push(nid.clone());
                    }
                    _ => {
                        node.parent_id = None;
                        raw_roots.push(nid.clone());
                    }
                }
            }

            // Sort each node's children deterministically by `(start_line, node_id)`.
            for kids in children_map.values_mut() {
                kids.sort_by(|a, b| compare_nodes_canonically(&nodes, a, b));
                kids.dedup();
            }
            for (pid, kids) in children_map {
                if let Some(parent) = nodes.get_mut(&pid) {
                    parent.children = kids;
                }
            }

            raw_roots.sort_by(|a, b| compare_nodes_canonically(&nodes, a, b));

            // 2. Break any parent cycles cleanly and assign deterministic depths (bounded).
            let mut visited: BTreeSet<String> = BTreeSet::new();
            let mut roots = Vec::new();
            for rid in raw_roots {
                if visited.insert(rid.clone()) {
                    roots.push(rid.clone());
                    assign_depths_iterative(&mut nodes, &rid, &mut visited);
                }
            }
            // Any unvisited node belongs to a detached cycle; promote the lexicographically smallest
            // member as a deterministic synthetic root.
            let all_sorted_ids: Vec<String> = nodes.keys().cloned().collect();
            for nid in all_sorted_ids {
                if visited.insert(nid.clone()) {
                    if let Some(node) = nodes.get_mut(&nid) {
                        node.parent_id = None;
                        node.depth = 0;
                    }
                    roots.push(nid.clone());
                    assign_depths_iterative(&mut nodes, &nid, &mut visited);
                }
            }
            roots.sort_by(|a, b| compare_nodes_canonically(&nodes, a, b));

            // 3. Precompute breadcrumbs (root -> self titles) and BM25 document rows.
            let mut breadcrumbs: HashMap<String, Vec<String>> = HashMap::with_capacity(nodes.len());
            let mut node_to_doc: HashMap<String, usize> = HashMap::with_capacity(nodes.len());
            for (nid, node) in &nodes {
                let mut chain = Vec::new();
                let mut seen_anc = HashSet::new();
                let mut cur = Some(nid.as_str());
                while let Some(c_id) = cur {
                    if !seen_anc.insert(c_id) || chain.len() > MAX_TREE_DEPTH {
                        break;
                    }
                    if let Some(c_node) = nodes.get(c_id) {
                        chain.push(c_node.title.clone());
                        cur = c_node.parent_id.as_deref();
                    } else {
                        break;
                    }
                }
                chain.reverse();
                let path_text = chain.join(" / ");
                let mut extra_meta = Vec::new();
                if let Some(sig) = node.metadata.get("signature") {
                    extra_meta.push(sig.clone());
                }
                if let Some(file) = node.metadata.get("file") {
                    extra_meta.push(file.clone());
                }
                if let Some(tags) = node.metadata.get("tags") {
                    extra_meta.push(tags.clone());
                }

                let doc_id = doc_ids.len();
                doc_ids.push((tenant.clone(), nid.clone()));
                node_to_doc.insert(nid.clone(), doc_id);
                bm25_owned.push((
                    tenant.clone(),
                    nid.clone(),
                    node.title.clone(),
                    path_text,
                    format!("{} {}", node.summary, node.kind),
                    extra_meta,
                ));
                breadcrumbs.insert(nid.clone(), chain);
            }

            // 4. Compute tenant-local 1–2 hop graph centrality (zero cross-tenant leakage, `INV-09`).
            let t_edges = grouped_edges.remove(&tenant).unwrap_or_default();
            let centrality = compute_two_hop_centrality(&nodes, &t_edges);

            let arc_nodes: BTreeMap<String, Arc<TreeNode>> =
                nodes.into_iter().map(|(k, v)| (k, Arc::new(v))).collect();
            by_tenant.insert(
                tenant,
                TenantTree {
                    nodes: arc_nodes,
                    roots: Arc::new(roots),
                    node_to_doc: Arc::new(node_to_doc),
                    centrality: Arc::new(centrality),
                    breadcrumbs: Arc::new(breadcrumbs),
                },
            );
        }

        let bm25_rows: Vec<Bm25InputRow<'_>> = bm25_owned
            .iter()
            .map(|(t, id, name, path, text, ex)| {
                (
                    t,
                    id.as_str(),
                    name.as_str(),
                    path.as_str(),
                    text.as_str(),
                    ex.as_slice(),
                )
            })
            .collect();
        let bm25 = Bm25Index::build(&bm25_rows, Bm25Config::default());

        Ok(Self {
            doc_ids: Arc::new(doc_ids),
            bm25: Arc::new(bm25),
            by_tenant,
        })
    }

    /// Applies in-place `span` and non-BM25 metadata updates onto a cloned snapshot when tree
    /// topology, canonical sibling order, BM25-indexed fields, and edge centrality are unchanged.
    ///
    /// Returns `None` if `tenant` or any patched node is absent, if any BM25-indexed metadata
    /// key (`signature`, `file`, `tags`) changed, or if sibling `(start_line, node_id)` ordering
    /// changed — signalling callers to fall back to [`Self::build_with_edges`].
    #[must_use]
    pub fn try_patch_same_topology(
        &self,
        tenant: &TenantId,
        patches: &[(String, Option<TextSpan>, BTreeMap<String, String>)],
    ) -> Option<Self> {
        let orig_tree = self.by_tenant.get(tenant)?;
        let mut next_nodes = orig_tree.nodes.clone();
        let mut affected_parents: BTreeSet<String> = BTreeSet::new();

        for (node_id, new_span, new_meta) in patches {
            let existing_arc = next_nodes.get_mut(node_id)?;
            for bm25_key in ["signature", "file", "tags"] {
                if existing_arc.metadata.get(bm25_key) != new_meta.get(bm25_key) {
                    return None;
                }
            }
            if existing_arc.span.map(|s| s.start_line) != new_span.map(|s| s.start_line)
                && let Some(pid) = &existing_arc.parent_id
            {
                affected_parents.insert(pid.clone());
            }
            let existing = Arc::make_mut(existing_arc);
            existing.span = *new_span;
            existing.metadata = new_meta.clone();
        }

        for pid in affected_parents {
            let parent = next_nodes.get(&pid)?;
            if parent.children.windows(2).any(|pair| {
                compare_arc_nodes_canonically(&next_nodes, &pair[0], &pair[1]) == Ordering::Greater
            }) {
                return None;
            }
        }

        let next_tree = TenantTree {
            nodes: next_nodes,
            roots: Arc::clone(&orig_tree.roots),
            node_to_doc: Arc::clone(&orig_tree.node_to_doc),
            centrality: Arc::clone(&orig_tree.centrality),
            breadcrumbs: Arc::clone(&orig_tree.breadcrumbs),
        };
        let mut by_tenant = self.by_tenant.clone();
        by_tenant.insert(tenant.clone(), next_tree);
        Some(Self {
            doc_ids: Arc::clone(&self.doc_ids),
            bm25: Arc::clone(&self.bm25),
            by_tenant,
        })
    }

    /// Number of nodes indexed for `tenant`.
    #[must_use]
    pub fn node_count(&self, tenant: &TenantScope) -> usize {
        self.by_tenant
            .get(tenant.tenant())
            .map_or(0, |t| t.nodes.len())
    }

    /// Total number of nodes across all tenants.
    #[must_use]
    pub fn total_node_count(&self) -> usize {
        self.doc_ids.len()
    }

    /// Looks up a single node strictly within `tenant` (`INV-09`).
    #[must_use]
    pub fn get_node(&self, tenant: &TenantScope, node_id: &str) -> Option<&TreeNode> {
        self.by_tenant
            .get(tenant.tenant())?
            .nodes
            .get(node_id)
            .map(Arc::as_ref)
    }

    /// Returns root nodes for `tenant` in canonical order.
    #[must_use]
    pub fn roots(&self, tenant: &TenantScope) -> Vec<&TreeNode> {
        let Some(tree) = self.by_tenant.get(tenant.tenant()) else {
            return Vec::new();
        };
        tree.roots
            .iter()
            .filter_map(|id| tree.nodes.get(id).map(Arc::as_ref))
            .collect()
    }

    /// Returns direct children of `node_id` in canonical order (`INV-09`).
    #[must_use]
    pub fn children_of(&self, tenant: &TenantScope, node_id: &str) -> Vec<&TreeNode> {
        let Some(tree) = self.by_tenant.get(tenant.tenant()) else {
            return Vec::new();
        };
        let Some(node) = tree.nodes.get(node_id) else {
            return Vec::new();
        };
        node.children
            .iter()
            .filter_map(|cid| tree.nodes.get(cid).map(Arc::as_ref))
            .collect()
    }

    /// Returns ancestors of `node_id` ordered from root down to direct parent (cycle-safe, `INV-09`).
    #[must_use]
    pub fn ancestors_of(&self, tenant: &TenantScope, node_id: &str) -> Vec<&TreeNode> {
        let Some(tree) = self.by_tenant.get(tenant.tenant()) else {
            return Vec::new();
        };
        let Some(start) = tree.nodes.get(node_id) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        seen.insert(node_id);
        let mut cur = start.parent_id.as_deref();
        while let Some(pid) = cur {
            if !seen.insert(pid) || out.len() >= MAX_TREE_DEPTH {
                break;
            }
            let Some(parent) = tree.nodes.get(pid) else {
                break;
            };
            out.push(parent.as_ref());
            cur = parent.parent_id.as_deref();
        }
        out.reverse();
        out
    }

    /// Returns deterministic pre-order DFS subtree nodes starting at `root_id` up to `max_depth`
    /// relative hops (`0` = root only, `INV-09`).
    #[must_use]
    pub fn subtree_nodes(
        &self,
        tenant: &TenantScope,
        root_id: &str,
        max_depth: usize,
    ) -> Vec<&TreeNode> {
        let Some(tree) = self.by_tenant.get(tenant.tenant()) else {
            return Vec::new();
        };
        if !tree.nodes.contains_key(root_id) {
            return Vec::new();
        }
        let capped_depth = max_depth.min(MAX_TREE_DEPTH);
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        let mut stack: Vec<(&str, usize)> = vec![(root_id, 0)];
        while let Some((nid, rel_depth)) = stack.pop() {
            if !seen.insert(nid) {
                continue;
            }
            let Some(node) = tree.nodes.get(nid) else {
                continue;
            };
            out.push(node.as_ref());
            if rel_depth < capped_depth {
                for cid in node.children.iter().rev() {
                    if !seen.contains(cid.as_str()) {
                        stack.push((cid.as_str(), rel_depth + 1));
                    }
                }
            }
        }
        out
    }

    /// Returns a progressive-disclosure hierarchical outline rooted at `root_id` (or all tenant
    /// roots when `None`), capped at `max_depth` relative hops (`KGR-007`).
    #[must_use]
    pub fn outline(
        &self,
        tenant: &TenantScope,
        root_id: Option<&str>,
        max_depth: usize,
        include_signatures: bool,
    ) -> Vec<OutlineEntry> {
        let Some(tree) = self.by_tenant.get(tenant.tenant()) else {
            return Vec::new();
        };
        let start_ids: Vec<&str> = match root_id {
            Some(id) => {
                if tree.nodes.contains_key(id) {
                    vec![id]
                } else {
                    return Vec::new();
                }
            }
            None => tree.roots.iter().map(String::as_str).collect(),
        };

        let capped_depth = max_depth.min(MAX_TREE_DEPTH);
        let mut entries = Vec::new();
        let mut seen = HashSet::new();
        for start in start_ids {
            let mut stack: Vec<(&str, usize)> = vec![(start, 0)];
            while let Some((nid, rel_depth)) = stack.pop() {
                if !seen.insert(nid) {
                    continue;
                }
                let Some(node) = tree.nodes.get(nid) else {
                    continue;
                };
                let mut metadata = node.metadata.clone();
                let signature = if include_signatures {
                    metadata.get("signature").cloned()
                } else {
                    metadata.remove("signature");
                    None
                };
                entries.push(OutlineEntry {
                    node_id: node.node_id.clone(),
                    parent_id: node.parent_id.clone(),
                    depth: node.depth,
                    kind: node.kind.clone(),
                    title: node.title.clone(),
                    summary: node.summary.clone(),
                    signature,
                    span: node.span,
                    metadata,
                    child_count: node.children.len(),
                    children: node.children.clone(),
                });
                if rel_depth < capped_depth {
                    for cid in node.children.iter().rev() {
                        if !seen.contains(cid.as_str()) {
                            stack.push((cid.as_str(), rel_depth + 1));
                        }
                    }
                }
            }
        }
        entries
    }

    /// Returns normalized 1–2 hop graph centrality in `[0.0, 1.0]` for `node_id` (`INV-09`).
    #[must_use]
    pub fn centrality_of(&self, tenant: &TenantScope, node_id: &str) -> f32 {
        self.by_tenant
            .get(tenant.tenant())
            .and_then(|t| t.centrality.get(node_id).copied())
            .unwrap_or(0.0)
    }

    /// Looks up the canonical internal doc index position for `(tenant, node_id)`.
    #[must_use]
    pub fn doc_index_of(&self, tenant: &TenantScope, node_id: &str) -> Option<usize> {
        self.by_tenant
            .get(tenant.tenant())?
            .node_to_doc
            .get(node_id)
            .copied()
    }

    /// Returns an all-visible [`VisibilityBitset`] covering every node in the index.
    #[must_use]
    pub fn all_visible_bitset(&self) -> VisibilityBitset {
        VisibilityBitset::new_all_visible(self.doc_ids.len())
    }

    /// Executes deterministic structural retrieval fusing Block-Max WAND BM25, tree-hierarchy
    /// breadcrumb match, and 1–2 hop graph centrality (`KGR-002`, `KGR-007`, `ARC-002`, `INV-09`).
    ///
    /// - [`RetrievalMode::Vectorless`]: zero ML / zero dense scores required.
    /// - [`RetrievalMode::Hybrid`]: blends vectorless score with `hooks.dense_scores` when supplied,
    ///   gracefully degrading to vectorless when `hooks.dense_scores` is `None` (`INV-17`).
    /// - [`RetrievalMode::DenseOnly`]: ranks strictly by `hooks.dense_scores` (requires `Some`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::ValidationError`] if `graph_boost` is negative/non-finite or if
    /// [`RetrievalMode::DenseOnly`] is requested without `hooks.dense_scores`.
    pub fn search_structural(
        &self,
        tenant: &TenantScope,
        query: &str,
        mode: RetrievalMode,
        hooks: StructuralQueryHooks<'_>,
        graph_boost: f32,
        first: usize,
    ) -> GapResult<Vec<StructuralSearchHit>> {
        if !graph_boost.is_finite() || graph_boost < 0.0 {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                "graph_boost must be finite and >= 0.0",
            ));
        }
        if mode == RetrievalMode::DenseOnly && hooks.dense_scores.is_none() {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                "dense_only retrieval mode requires dense_scores hook",
            ));
        }
        if first == 0 {
            return Ok(Vec::new());
        }
        let Some(tree) = self.by_tenant.get(tenant.tenant()) else {
            return Ok(Vec::new());
        };
        if tree.nodes.is_empty() {
            return Ok(Vec::new());
        }

        // Build effective pre-scoring visibility bitset intersecting caller mask + kind/language filters.
        let mut visibility = match hooks.visibility {
            Some(vis) => vis.clone(),
            None => VisibilityBitset::new_all_visible(self.doc_ids.len()),
        };
        if hooks.allowed_kinds.is_some() || hooks.allowed_languages.is_some() {
            for (nid, &doc_idx) in tree.node_to_doc.iter() {
                if !visibility.is_visible(doc_idx) {
                    continue;
                }
                let Some(node) = tree.nodes.get(nid) else {
                    visibility.set(doc_idx, false);
                    continue;
                };
                if !node_passes_filters(node, hooks.allowed_kinds, hooks.allowed_languages) {
                    visibility.set(doc_idx, false);
                }
            }
        }
        if visibility.visible_count() == 0 {
            return Ok(Vec::new());
        }

        let query_tokens = tokenize_identifier_aware(query);
        let query_lower = query.trim().to_ascii_lowercase();

        // Collect BM25 scores (vectorless & hybrid modes).
        let mut raw_bm25: HashMap<&str, f32> = HashMap::new();
        let mut max_bm25 = 0.0_f32;
        if mode != RetrievalMode::DenseOnly && !query_tokens.is_empty() {
            let candidate_k = first.saturating_mul(8).max(128).min(tree.nodes.len());
            let bm25_hits = self
                .bm25
                .search(tenant.tenant(), query, &visibility, candidate_k);
            for (doc_idx, score) in bm25_hits {
                if let Some((hit_tenant, nid)) = self.doc_ids.get(doc_idx)
                    && hit_tenant == tenant.tenant()
                {
                    let total = score
                        + hooks
                            .extra_bm25_scores
                            .and_then(|m| m.get(nid).copied())
                            .filter(|v| v.is_finite() && *v > 0.0)
                            .unwrap_or(0.0);
                    if total > max_bm25 {
                        max_bm25 = total;
                    }
                    raw_bm25.insert(nid.as_str(), total);
                }
            }
        }
        if mode != RetrievalMode::DenseOnly
            && let Some(extra) = hooks.extra_bm25_scores
        {
            for (nid, &val) in extra {
                if !val.is_finite() || val <= 0.0 {
                    continue;
                }
                if let Some(&doc_idx) = tree.node_to_doc.get(nid)
                    && visibility.is_visible(doc_idx)
                {
                    let entry = raw_bm25.entry(nid.as_str()).or_insert(0.0);
                    if *entry == 0.0 {
                        *entry = val;
                    }
                    if *entry > max_bm25 {
                        max_bm25 = *entry;
                    }
                }
            }
        }

        // Gather candidate node IDs across active channels.
        let mut candidate_ids: BTreeSet<&str> = BTreeSet::new();
        if mode != RetrievalMode::DenseOnly {
            for &nid in raw_bm25.keys() {
                candidate_ids.insert(nid);
            }
            if !query_tokens.is_empty() {
                for (nid, node) in &tree.nodes {
                    if let Some(&doc_idx) = tree.node_to_doc.get(nid)
                        && !visibility.is_visible(doc_idx)
                    {
                        continue;
                    }
                    let crumb = tree.breadcrumbs.get(nid).map(Vec::as_slice).unwrap_or(&[]);
                    if hierarchy_match_score(node, crumb, &query_tokens, &query_lower) > 0.0 {
                        candidate_ids.insert(nid.as_str());
                    }
                }
            }
        }
        if mode != RetrievalMode::Vectorless
            && let Some(dense) = hooks.dense_scores
        {
            for (nid, &d_score) in dense {
                if d_score.is_finite()
                    && let Some(&doc_idx) = tree.node_to_doc.get(nid)
                    && visibility.is_visible(doc_idx)
                {
                    candidate_ids.insert(nid.as_str());
                }
            }
        }

        let mut hits = Vec::with_capacity(candidate_ids.len());
        for nid in candidate_ids {
            let Some(node) = tree.nodes.get(nid) else {
                continue;
            };
            let crumb = tree.breadcrumbs.get(nid).map(Vec::as_slice).unwrap_or(&[]);
            let bm25_norm = if max_bm25 > 0.0 {
                raw_bm25.get(nid).copied().unwrap_or(0.0) / max_bm25
            } else {
                0.0
            };
            let hierarchy_score = if mode == RetrievalMode::DenseOnly {
                0.0
            } else {
                hierarchy_match_score(node, crumb, &query_tokens, &query_lower)
            };
            let graph_score = tree.centrality.get(nid).copied().unwrap_or(0.0);
            let dense_score = hooks
                .dense_scores
                .and_then(|m| m.get(nid).copied())
                .filter(|v| v.is_finite());

            let score = match mode {
                RetrievalMode::Vectorless => {
                    let base = WEIGHT_BM25 * bm25_norm + WEIGHT_HIERARCHY * hierarchy_score;
                    if base > 0.0 {
                        base + graph_boost * graph_score
                    } else {
                        0.0
                    }
                }
                RetrievalMode::Hybrid => {
                    let vec_less_base =
                        WEIGHT_BM25 * bm25_norm + WEIGHT_HIERARCHY * hierarchy_score;
                    let vec_less = if vec_less_base > 0.0 {
                        vec_less_base + graph_boost * graph_score
                    } else {
                        0.0
                    };
                    match dense_score {
                        Some(d) => {
                            let d_clamped = d.clamp(0.0, 1.0);
                            (1.0 - WEIGHT_HYBRID_DENSE) * vec_less + WEIGHT_HYBRID_DENSE * d_clamped
                        }
                        None => vec_less,
                    }
                }
                RetrievalMode::DenseOnly => dense_score.unwrap_or(0.0),
            };

            if score <= 0.0 && mode != RetrievalMode::DenseOnly {
                continue;
            }
            hits.push(StructuralSearchHit {
                node_id: node.node_id.clone(),
                parent_id: node.parent_id.clone(),
                depth: node.depth,
                kind: node.kind.clone(),
                title: node.title.clone(),
                summary: node.summary.clone(),
                span: node.span,
                metadata: node.metadata.clone(),
                score,
                bm25_score: bm25_norm,
                hierarchy_score,
                graph_score,
                dense_score: if mode == RetrievalMode::Vectorless {
                    None
                } else {
                    dense_score
                },
                breadcrumb: crumb.to_vec(),
            });
        }

        hits.sort_by(|a, b| match cmp_f32_desc_nan_last(a.score, b.score) {
            Ordering::Equal => a.node_id.cmp(&b.node_id),
            ord => ord,
        });
        hits.truncate(first);
        Ok(hits)
    }
}

/// Truncates `text` deterministically on a UTF-8 word boundary within `max_bytes` (`KGR-007`).
#[must_use]
pub fn truncate_summary_bytes(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_owned();
    }
    if max_bytes <= 3 {
        let mut end = max_bytes.min(text.len());
        while end > 0 && !text.is_char_boundary(end) {
            end -= 1;
        }
        return text[..end].to_owned();
    }
    let budget = max_bytes - 3;
    let mut end = budget.min(text.len());
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    let slice = &text[..end];
    let trimmed = slice
        .rfind(' ')
        .filter(|pos| *pos >= end / 2)
        .map_or(slice, |pos| &slice[..pos])
        .trim_end();
    format!("{trimmed}...")
}

fn compare_arc_nodes_canonically(
    nodes: &BTreeMap<String, Arc<TreeNode>>,
    a_id: &str,
    b_id: &str,
) -> Ordering {
    let a_line = nodes
        .get(a_id)
        .and_then(|n| n.span)
        .map_or(usize::MAX, |s| s.start_line);
    let b_line = nodes
        .get(b_id)
        .and_then(|n| n.span)
        .map_or(usize::MAX, |s| s.start_line);
    a_line.cmp(&b_line).then_with(|| a_id.cmp(b_id))
}

fn compare_nodes_canonically(
    nodes: &BTreeMap<String, TreeNode>,
    a_id: &str,
    b_id: &str,
) -> Ordering {
    let a_line = nodes
        .get(a_id)
        .and_then(|n| n.span)
        .map_or(usize::MAX, |s| s.start_line);
    let b_line = nodes
        .get(b_id)
        .and_then(|n| n.span)
        .map_or(usize::MAX, |s| s.start_line);
    a_line.cmp(&b_line).then_with(|| a_id.cmp(b_id))
}

fn assign_depths_iterative(
    nodes: &mut BTreeMap<String, TreeNode>,
    root_id: &str,
    visited: &mut BTreeSet<String>,
) {
    let mut stack: Vec<(String, usize)> = vec![(root_id.to_owned(), 0)];
    while let Some((nid, depth)) = stack.pop() {
        let children = if let Some(node) = nodes.get_mut(&nid) {
            node.depth = depth.min(MAX_TREE_DEPTH);
            node.children.clone()
        } else {
            continue;
        };
        let next_depth = depth.saturating_add(1).min(MAX_TREE_DEPTH);
        for cid in children {
            if visited.insert(cid.clone()) {
                stack.push((cid, next_depth));
            }
        }
    }
}

fn compute_two_hop_centrality(
    nodes: &BTreeMap<String, TreeNode>,
    edges: &[TreeEdge],
) -> HashMap<String, f32> {
    let n = nodes.len();
    let mut id_to_idx: HashMap<&str, usize> = HashMap::with_capacity(n);
    let mut idx_to_key: Vec<&String> = Vec::with_capacity(n);
    for key in nodes.keys() {
        let idx = idx_to_key.len();
        id_to_idx.insert(key.as_str(), idx);
        idx_to_key.push(key);
    }

    let mut adj: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut in_deg: Vec<usize> = vec![0; n];

    // Include structural parent-child links plus explicit semantic edges.
    for (nid, node) in nodes {
        if let Some(ref pid) = node.parent_id
            && let (Some(&u), Some(&p)) = (id_to_idx.get(nid.as_str()), id_to_idx.get(pid.as_str()))
        {
            adj[p].push(u);
            adj[u].push(p);
        }
    }
    for edge in edges {
        if let (Some(&f), Some(&t)) = (
            id_to_idx.get(edge.from.as_str()),
            id_to_idx.get(edge.to.as_str()),
        ) && f != t
        {
            adj[f].push(t);
            adj[t].push(f);
            in_deg[t] += 1;
        }
    }
    for nbrs in &mut adj {
        if nbrs.len() > 1 {
            nbrs.sort_unstable();
            nbrs.dedup();
        }
    }

    let mut raw: HashMap<String, f32> = HashMap::with_capacity(n);
    let mut max_raw = 0.0_f32;
    let mut seen: Vec<u32> = vec![0; n];
    let mut stamp: u32 = 0;

    for (u, key) in idx_to_key.iter().enumerate() {
        let hop1 = &adj[u];
        if hop1.is_empty() {
            raw.insert((*key).clone(), 0.0);
            continue;
        }
        stamp = stamp.wrapping_add(1);
        if stamp == 0 {
            seen.fill(0);
            stamp = 1;
        }
        seen[u] = stamp;
        for &nb in hop1 {
            seen[nb] = stamp;
        }
        let mut d2_count = 0usize;
        for &nb in hop1 {
            for &nb2 in &adj[nb] {
                if seen[nb2] != stamp {
                    seen[nb2] = stamp;
                    d2_count += 1;
                }
            }
        }
        let d1 = hop1.len() as f32;
        let d2 = d2_count as f32;
        let inbound = in_deg[u] as f32;
        let score = (1.0 + d1 + inbound).ln() + 0.5 * (1.0 + d2).ln();
        if score > max_raw {
            max_raw = score;
        }
        raw.insert((*key).clone(), score);
    }

    if max_raw > 0.0 {
        for v in raw.values_mut() {
            *v /= max_raw;
        }
    }
    raw
}

fn node_passes_filters(
    node: &TreeNode,
    allowed_kinds: Option<&BTreeSet<String>>,
    allowed_languages: Option<&BTreeSet<String>>,
) -> bool {
    if let Some(kinds) = allowed_kinds
        && !kinds.is_empty()
        && !kinds.contains(&node.kind)
    {
        return false;
    }
    if let Some(langs) = allowed_languages
        && !langs.is_empty()
    {
        let node_lang = node.metadata.get("language").map(String::as_str);
        if !node_lang.is_some_and(|l| langs.contains(l)) {
            return false;
        }
    }
    true
}

fn hierarchy_match_score(
    node: &TreeNode,
    breadcrumb: &[String],
    query_tokens: &[String],
    query_lower: &str,
) -> f32 {
    if query_tokens.is_empty() {
        return 0.0;
    }
    let title_lower = node.title.to_ascii_lowercase();
    let title_tokens: HashSet<String> =
        tokenize_identifier_aware(&node.title).into_iter().collect();
    let mut score = 0.0_f32;

    if !query_lower.is_empty() {
        if title_lower == query_lower {
            score += 0.55;
        } else if title_lower.starts_with(query_lower) {
            score += 0.35;
        } else if title_lower.contains(query_lower) {
            score += 0.25;
        }
    }

    let q_len = query_tokens.len() as f32;
    let title_hits = query_tokens
        .iter()
        .filter(|tok| title_tokens.contains(tok.as_str()))
        .count() as f32;
    score += 0.35 * (title_hits / q_len);

    // Ancestor breadcrumb match with hop decay `1 / (1 + hop)`.
    let anc_len = breadcrumb.len().saturating_sub(1);
    if anc_len > 0 {
        let mut anc_best = 0.0_f32;
        for (idx, seg) in breadcrumb[..anc_len].iter().enumerate() {
            let hop = anc_len - idx;
            let seg_tokens: HashSet<String> = tokenize_identifier_aware(seg).into_iter().collect();
            let hits = query_tokens
                .iter()
                .filter(|tok| seg_tokens.contains(tok.as_str()))
                .count() as f32;
            if hits > 0.0 {
                let contrib = (hits / q_len) / (1.0 + hop as f32);
                if contrib > anc_best {
                    anc_best = contrib;
                }
            }
        }
        score += 0.25 * anc_best;
    }

    score.clamp(0.0, 1.0)
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]
mod tests {
    use super::*;

    fn tenant(name: &str) -> TenantId {
        TenantId::new(name).expect("valid tenant")
    }

    // spec: KGR-002, KGR-004, KGR-007
    #[test]
    fn kgr_002_004_007_vectorless_hierarchy_outline_and_summary_budget() {
        assert_eq!(
            HierarchicalTreeIndex::default_retrieval_mode(),
            RetrievalMode::Vectorless
        );
        let t = tenant("acme");
        let long_summary = "word ".repeat(60);

        let nodes_a = vec![
            TreeNode::new("repo:r", None, "Repo", "r"),
            TreeNode::new("file:b", Some("repo:r".into()), "File", "src/b.rs")
                .with_span(TextSpan::new(1, 20, 0, 200))
                .with_metadata("language", "rust"),
            TreeNode::new("file:a", Some("repo:r".into()), "File", "src/auth.rs")
                .with_span(TextSpan::new(1, 50, 0, 500))
                .with_metadata("language", "rust"),
            TreeNode::new(
                "sym:verify",
                Some("file:a".into()),
                "Symbol",
                "verify_token",
            )
            .with_summary(long_summary)
            .with_span(TextSpan::new(10, 25, 100, 320))
            .with_metadata("language", "rust")
            .with_metadata("signature", "pub fn verify_token(tok: &str) -> bool"),
            TreeNode::new("sym:helper", Some("file:b".into()), "Symbol", "format_log")
                .with_span(TextSpan::new(2, 8, 10, 90))
                .with_metadata("language", "rust")
                .with_metadata("signature", "pub fn format_log()"),
        ];
        // Reverse insertion order produces identical deterministic tree and outline.
        let mut nodes_b = nodes_a.clone();
        nodes_b.reverse();

        let edges = vec![
            TreeEdge::new("sym:helper", "sym:verify"),
            TreeEdge::new("file:b", "sym:verify"),
        ];
        let idx_a = HierarchicalTreeIndex::build_for_tenant(t.clone(), nodes_a, edges.clone())
            .expect("build a");
        let idx_b =
            HierarchicalTreeIndex::build_for_tenant(t.clone(), nodes_b, edges).expect("build b");

        let scope = t.scope();
        let outline_a = idx_a.outline(&scope, None, 3, true);
        let outline_b = idx_b.outline(&scope, None, 3, true);
        assert_eq!(outline_a, outline_b);

        // Summary capped to <= 144 bytes (<= 40 tokens, KGR-007).
        let verify_node = idx_a.get_node(&scope, "sym:verify").expect("verify");
        assert!(verify_node.summary.len() <= MAX_TREE_SUMMARY_BYTES);
        assert_eq!(verify_node.depth, 2);

        // Without signatures, signature field & metadata are omitted.
        let compact = idx_a.outline(&scope, Some("file:a"), 1, false);
        assert_eq!(compact.len(), 2);
        assert!(compact[1].signature.is_none());
        assert!(!compact[1].metadata.contains_key("signature"));

        // Ancestors & children & subtree navigation.
        let anc: Vec<&str> = idx_a
            .ancestors_of(&scope, "sym:verify")
            .iter()
            .map(|n| n.node_id.as_str())
            .collect();
        assert_eq!(anc, vec!["repo:r", "file:a"]);
        let kids: Vec<&str> = idx_a
            .children_of(&scope, "repo:r")
            .iter()
            .map(|n| n.node_id.as_str())
            .collect();
        assert_eq!(kids, vec!["file:a", "file:b"]);
        let sub = idx_a.subtree_nodes(&scope, "file:a", 0);
        assert_eq!(sub.len(), 1);

        // Vectorless structural search finds `verify_token` with breadcrumb and graph centrality.
        let hits = idx_a
            .search_structural(
                &scope,
                "auth verify token",
                RetrievalMode::Vectorless,
                StructuralQueryHooks::default(),
                0.25,
                5,
            )
            .expect("vectorless search");
        assert!(!hits.is_empty());
        assert_eq!(hits[0].node_id, "sym:verify");
        assert_eq!(hits[0].breadcrumb, vec!["r", "src/auth.rs", "verify_token"]);
        assert!(hits[0].dense_score.is_none());
        assert!(hits[0].graph_score > 0.0);
    }

    // spec: KGR-002, INV-09
    #[test]
    fn kgr_002_inv_09_tenant_isolation_hybrid_dense_and_cycle_safety() {
        let ta = tenant("tenant-a");
        let tb = tenant("tenant-b");

        let entries = vec![
            (
                ta.clone(),
                TreeNode::new("a:root", Some("a:root".into()), "Doc", "Alpha Root")
                    .with_metadata("language", "markdown"),
            ),
            (
                ta.clone(),
                TreeNode::new("a:sec", Some("a:root".into()), "Heading", "Token Cache")
                    .with_summary("LRU cache for tokens")
                    .with_metadata("language", "markdown"),
            ),
            (
                tb.clone(),
                TreeNode::new("b:root", None, "Doc", "Secret Beta")
                    .with_summary("Token Cache beta secret")
                    .with_metadata("language", "markdown"),
            ),
        ];
        let idx = HierarchicalTreeIndex::build(entries).expect("build multi-tenant");
        let scope_a = ta.scope();
        let scope_b = tb.scope();

        // Cross-tenant lookup returns None / empty.
        assert!(idx.get_node(&scope_a, "b:root").is_none());
        assert!(idx.outline(&scope_a, Some("b:root"), 2, true).is_empty());
        let hits_a = idx
            .search_structural(
                &scope_a,
                "token cache",
                RetrievalMode::Vectorless,
                StructuralQueryHooks::default(),
                0.2,
                10,
            )
            .expect("hits a");
        assert!(hits_a.iter().all(|h| h.node_id.starts_with("a:")));
        assert!(idx.get_node(&scope_b, "b:root").is_some());

        // DenseOnly requires dense_scores hook.
        assert_eq!(
            idx.search_structural(
                &scope_a,
                "token",
                RetrievalMode::DenseOnly,
                StructuralQueryHooks::default(),
                0.1,
                5,
            )
            .expect_err("dense_only requires hook")
            .code(),
            ErrorCode::ValidationError
        );

        // Hybrid fuses optional caller dense scores; DenseOnly ranks solely by dense scores.
        let mut dense = HashMap::new();
        dense.insert("a:root".to_owned(), 0.99_f32);
        dense.insert("a:sec".to_owned(), 0.10_f32);
        let dense_hits = idx
            .search_structural(
                &scope_a,
                "ignored",
                RetrievalMode::DenseOnly,
                StructuralQueryHooks {
                    dense_scores: Some(&dense),
                    ..StructuralQueryHooks::default()
                },
                0.2,
                5,
            )
            .expect("dense hits");
        assert_eq!(dense_hits[0].node_id, "a:root");
        assert_eq!(dense_hits[0].dense_score, Some(0.99));

        // Cycle between two nodes terminates cleanly.
        let cyclic = HierarchicalTreeIndex::build_for_tenant(
            ta.clone(),
            vec![
                TreeNode::new("n1", Some("n2".into()), "Node", "One"),
                TreeNode::new("n2", Some("n1".into()), "Node", "Two"),
            ],
            Vec::new(),
        )
        .expect("cyclic build terminates");
        assert_eq!(cyclic.roots(&scope_a).len(), 1);
        assert_eq!(cyclic.outline(&scope_a, None, 4, false).len(), 2);
    }

    // spec: KGR-007
    #[test]
    fn kgr_007_hybrid_degrades_gracefully_and_respects_kind_language_filters() {
        let t = tenant("acme");
        let idx = HierarchicalTreeIndex::build_for_tenant(
            t.clone(),
            vec![
                TreeNode::new("s1", None, "Symbol", "parse_ast").with_metadata("language", "rust"),
                TreeNode::new("d1", None, "Doc", "parse_ast guide")
                    .with_metadata("language", "markdown"),
            ],
            Vec::new(),
        )
        .expect("build");

        let mut kinds = BTreeSet::new();
        kinds.insert("Doc".to_owned());
        let hits = idx
            .search_structural(
                &t.scope(),
                "parse ast",
                RetrievalMode::Hybrid,
                StructuralQueryHooks {
                    allowed_kinds: Some(&kinds),
                    ..StructuralQueryHooks::default()
                },
                0.1,
                10,
            )
            .expect("hybrid degrades without dense scores");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].node_id, "d1");
    }

    // spec: KGR-003, KGR-004, INV-09
    #[test]
    fn kgr_003_try_patch_same_topology_and_dense_centrality_match_exact_semantics() {
        let t = tenant("acme");
        let other = tenant("beta");
        let nodes = vec![
            TreeNode::new("root", None, "File", "mod.rs").with_metadata("file", "mod.rs"),
            TreeNode::new("a", Some("root".to_owned()), "Symbol", "alpha")
                .with_span(TextSpan::new(1, 10, 0, 100))
                .with_metadata("file", "mod.rs")
                .with_metadata("signature", "fn alpha()")
                .with_metadata("blake3", "old")
                .with_metadata("body_hash", "b0"),
            TreeNode::new("b", Some("root".to_owned()), "Symbol", "beta")
                .with_span(TextSpan::new(12, 20, 101, 200))
                .with_metadata("file", "mod.rs")
                .with_metadata("signature", "fn beta()"),
            TreeNode::new("iso", None, "Symbol", "isolated"),
        ];
        // Include duplicate edge to verify exact inbound degree counting parity.
        let edges = vec![TreeEdge::new("a", "b"), TreeEdge::new("a", "b")];
        let idx = HierarchicalTreeIndex::build_for_tenant(t.clone(), nodes, edges).expect("build");

        let before = idx
            .search_structural(
                &t.scope(),
                "alpha",
                RetrievalMode::Vectorless,
                StructuralQueryHooks::default(),
                0.25,
                10,
            )
            .expect("search before");

        let mut patched_meta = BTreeMap::new();
        patched_meta.insert("file".to_owned(), "mod.rs".to_owned());
        patched_meta.insert("signature".to_owned(), "fn alpha()".to_owned());
        patched_meta.insert("blake3".to_owned(), "new".to_owned());
        patched_meta.insert("body_hash".to_owned(), "b1".to_owned());

        let patched = idx
            .try_patch_same_topology(
                &t,
                &[(
                    "a".to_owned(),
                    Some(TextSpan::new(1, 11, 0, 112)),
                    patched_meta.clone(),
                )],
            )
            .expect("same-topology patch succeeds");
        let after = patched
            .search_structural(
                &t.scope(),
                "alpha",
                RetrievalMode::Vectorless,
                StructuralQueryHooks::default(),
                0.25,
                10,
            )
            .expect("search after");
        assert_eq!(before.len(), after.len());
        assert_eq!(before[0].score.to_bits(), after[0].score.to_bits());
        assert_eq!(
            before[0].graph_score.to_bits(),
            after[0].graph_score.to_bits()
        );
        assert_eq!(after[0].span, Some(TextSpan::new(1, 11, 0, 112)));
        assert_eq!(
            after[0].metadata.get("blake3").map(String::as_str),
            Some("new")
        );
        assert_eq!(
            after[0].metadata.get("body_hash").map(String::as_str),
            Some("b1")
        );

        // Verify isolated node centrality is 0.0 and other tenant cannot patch (`INV-09`).
        assert_eq!(
            patched.by_tenant[&t].centrality.get("iso").copied(),
            Some(0.0)
        );
        assert!(
            idx.try_patch_same_topology(&other, &[("a".to_owned(), None, patched_meta.clone())])
                .is_none()
        );
        // Reject missing node.
        assert!(
            idx.try_patch_same_topology(&t, &[("missing".to_owned(), None, patched_meta.clone())])
                .is_none()
        );
        // Reject BM25-indexed signature change.
        let mut sig_changed = patched_meta.clone();
        sig_changed.insert("signature".to_owned(), "fn alpha(x: u64)".to_owned());
        assert!(
            idx.try_patch_same_topology(
                &t,
                &[(
                    "a".to_owned(),
                    Some(TextSpan::new(1, 10, 0, 100)),
                    sig_changed
                )]
            )
            .is_none()
        );
        // Reject sibling `(start_line, node_id)` inversion.
        assert!(
            idx.try_patch_same_topology(
                &t,
                &[(
                    "a".to_owned(),
                    Some(TextSpan::new(25, 30, 0, 100)),
                    patched_meta
                )]
            )
            .is_none()
        );
    }
}
