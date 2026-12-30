//! Multi-language Tree-sitter 0.27 AST, pure-Rust structured document/config, and Tier-3
//! external grammar plugin extractors (`ING-060`, `ING-061`, `ING-063`, `KGR-001`..`KGR-012`).

#[cfg(feature = "lang-fp")]
mod clojure_sexp;
pub mod plugin;
mod structured;
#[cfg(any(feature = "lang-core", feature = "lang-extended", feature = "lang-fp"))]
mod treesitter;
#[cfg(feature = "lang-extended")]
mod treesitter_extra;
#[cfg(feature = "lang-fp")]
mod treesitter_fp;
pub mod wasm;

use std::path::Path;

use crate::model::{DocKind, Language, SymbolKind};

/// Raw extracted declaration node scoped to a single source or documentation file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractedNode {
    /// Local key relative to the file (unique within file).
    pub local_key: String,
    /// Target `gap-store` category (`Module`, `Symbol`, `Doc`, `Test`, `Concept`).
    pub node_type: &'static str,
    /// Human-readable symbol/module/section label.
    pub label: String,
    /// Optional symbol sub-kind (`function`, `method`, `struct`, ...).
    pub symbol_kind: Option<SymbolKind>,
    /// Optional doc sub-kind (`readme`, `adr`, `api`, `comment`, `markdown_section`).
    pub doc_kind: Option<DocKind>,
    /// Parent local key within the same file (e.g. struct/class for a method, or parent heading section).
    pub parent_local_key: Option<String>,
    /// Normalized signature or heading used by [`crate::model::summarize_text`].
    pub signature: String,
    /// Optional extracted first doc-comment / docstring block.
    pub doc_comment: Option<String>,
    /// Start 1-based source line number.
    pub start_line: usize,
    /// End 1-based inclusive source line number (`KGR-005`, `KGR-011`).
    pub end_line: usize,
    /// 0-based start byte offset in source file (`KGR-011`).
    pub start_byte: usize,
    /// 0-based exclusive end byte offset in source file (`KGR-011`).
    pub end_byte: usize,
    /// BLAKE3 hex digest over normalized signature, kind, doc comment, and inheritance (`KGR-003`).
    pub signature_hash: String,
    /// BLAKE3 hex digest over normalized symbol body (`KGR-003`).
    pub body_hash: String,
    /// Outgoing call identifiers found inside this symbol or test body.
    pub calls: Vec<String>,
    /// Implemented traits / interfaces declared directly (`IMPLEMENTS`).
    pub implements: Vec<String>,
    /// Extended base classes / interfaces declared directly (`EXTENDS`).
    pub extends: Vec<String>,
}

/// Raw extracted file- or symbol-level edge reference resolved across the repository.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractedRef {
    /// Local key of source node inside this file (`None` means the `File` node itself).
    pub from_local_key: Option<String>,
    /// Edge predicate (`IMPORTS`, `DEPENDS_ON`, `DOCUMENTS`, `REFERENCES`, ...).
    pub edge_type: &'static str,
    /// Target identifier, module name, path, or concept slug.
    pub target: String,
    /// Whether this reference comes from explicit syntax (`EXACT`) vs inline heuristic match.
    pub exact_syntax: bool,
}

/// Complete extraction result for a single file (`ING-060`, `KGR-003`, `KGR-006`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractedFileGraph {
    /// Repository-relative POSIX path.
    pub rel_path: String,
    /// Detected language.
    pub language: Language,
    /// Pinned grammar version string (`ING-061`, `KGR-001`).
    pub grammar_version: &'static str,
    /// Extracted nodes declared in this file.
    pub nodes: Vec<ExtractedNode>,
    /// Extracted cross-file / import / doc references.
    pub refs: Vec<ExtractedRef>,
    /// `true` when the parser recovered from one or more syntax errors (`KGR-006`).
    pub has_syntax_errors: bool,
    /// Structured parser diagnostics recorded during extraction (`KGR-006`).
    pub diagnostics: Vec<String>,
    /// BLAKE3 hex digest over canonical sorted file-level imports/inheritance refs (`KGR-003`).
    pub imports_hash: String,
}

/// Extracts a source or documentation file strictly failing on NUL bytes, invalid UTF-8,
/// uncompiled grammar tiers, or syntax errors so malformed files are isolated without aborting
/// sibling files (`ING-061`, `KGR-001`, `KGR-006`).
///
/// # Errors
///
/// Returns a structured error message when the file contains NUL bytes, invalid UTF-8, uses a
/// grammar feature not compiled in, or contains syntax errors.
pub fn extract_file(
    rel_path: &str,
    lang: Language,
    raw_bytes: &[u8],
) -> Result<ExtractedFileGraph, String> {
    let graph = extract_file_partial(rel_path, lang, raw_bytes)?;
    if graph.has_syntax_errors {
        let detail = graph
            .diagnostics
            .first()
            .cloned()
            .unwrap_or_else(|| "syntax error in source file".to_owned());
        return Err(detail);
    }
    Ok(graph)
}

/// Extracts a source or documentation file while preserving partial valid AST subtrees and
/// recording structured syntax diagnostics when parsing encounters recoverable errors (`KGR-006`).
///
/// # Errors
///
/// Returns an error string on binary NUL bytes, invalid UTF-8, or uncompiled grammar tiers.
pub fn extract_file_partial(
    rel_path: &str,
    lang: Language,
    raw_bytes: &[u8],
) -> Result<ExtractedFileGraph, String> {
    if raw_bytes.contains(&0) {
        return Err("binary NUL byte encountered in source file".to_owned());
    }
    let src = std::str::from_utf8(raw_bytes)
        .map_err(|err| format!("invalid UTF-8 at byte {}: {err}", err.valid_up_to()))?;

    let mut graph = match lang {
        Language::Markdown => structured::extract_markdown(rel_path, src),
        Language::Json => structured::extract_json(rel_path, src)?,
        Language::Toml => structured::extract_toml(rel_path, src)?,
        Language::Yaml => structured::extract_yaml(rel_path, src)?,
        Language::Clojure => extract_clojure_lang(rel_path, src)?,
        code_lang => extract_code_lang(rel_path, code_lang, src)?,
    };

    finalize_graph(&mut graph, src);
    Ok(graph)
}

#[cfg(feature = "lang-fp")]
fn extract_clojure_lang(rel_path: &str, src: &str) -> Result<ExtractedFileGraph, String> {
    clojure_sexp::extract_clojure(rel_path, src)
}

#[cfg(not(feature = "lang-fp"))]
fn extract_clojure_lang(_rel_path: &str, _src: &str) -> Result<ExtractedFileGraph, String> {
    Err("clojure extractor is not enabled in this build (enable `lang-fp`)".to_owned())
}

#[cfg(any(feature = "lang-core", feature = "lang-extended", feature = "lang-fp"))]
fn extract_code_lang(
    rel_path: &str,
    lang: Language,
    src: &str,
) -> Result<ExtractedFileGraph, String> {
    treesitter::extract_with_treesitter(rel_path, lang, src)
}

#[cfg(not(any(feature = "lang-core", feature = "lang-extended", feature = "lang-fp")))]
fn extract_code_lang(
    _rel_path: &str,
    lang: Language,
    _src: &str,
) -> Result<ExtractedFileGraph, String> {
    Err(format!(
        "tree-sitter grammar for `{}` is not compiled in (enable `lang-core`, `lang-extended`, or `lang-fp`)",
        lang.as_str()
    ))
}

/// Computes canonical hashes and deterministic ordering for an extracted file graph (`KGR-003`, `KGR-004`).
pub(crate) fn finalize_graph(graph: &mut ExtractedFileGraph, src: &str) {
    for node in &mut graph.nodes {
        if node.end_line < node.start_line {
            node.end_line = node.start_line;
        }
        if node.end_byte < node.start_byte {
            node.end_byte = node.start_byte;
        }
        if node.signature_hash.is_empty() {
            node.signature_hash = compute_signature_hash(node);
        }
        if node.body_hash.is_empty() {
            let body_slice = src
                .get(node.start_byte..node.end_byte)
                .unwrap_or(node.signature.as_str());
            node.body_hash = compute_body_hash(body_slice);
        }
    }

    graph.nodes.sort_by(|a, b| {
        a.start_line
            .cmp(&b.start_line)
            .then_with(|| a.local_key.cmp(&b.local_key))
    });

    graph.imports_hash = compute_imports_hash(&graph.refs);
}

/// Computes the `BLAKE3` signature fingerprint covering declaration identity, signature, doc
/// comment, and inheritance clauses (`KGR-003`).
#[must_use]
pub fn compute_signature_hash(node: &ExtractedNode) -> String {
    let mut hasher = blake3::Hasher::new();
    hash_str(&mut hasher, node.node_type);
    hash_str(&mut hasher, &node.label);
    hash_str(&mut hasher, node.symbol_kind.map_or("", SymbolKind::as_str));
    hash_str(&mut hasher, node.doc_kind.map_or("", DocKind::as_str));
    hash_str(&mut hasher, node.parent_local_key.as_deref().unwrap_or(""));
    hash_str(&mut hasher, &normalize_ws(&node.signature));
    hash_str(
        &mut hasher,
        &normalize_ws(node.doc_comment.as_deref().unwrap_or("")),
    );
    let mut impls = node.implements.clone();
    impls.sort();
    hasher.update(&(impls.len() as u64).to_le_bytes());
    for i in &impls {
        hash_str(&mut hasher, i);
    }
    let mut exts = node.extends.clone();
    exts.sort();
    hasher.update(&(exts.len() as u64).to_le_bytes());
    for e in &exts {
        hash_str(&mut hasher, e);
    }
    hasher.finalize().to_hex().to_string()
}

/// Computes the `BLAKE3` body fingerprint over line-normalized source text (`KGR-003`).
#[must_use]
pub fn compute_body_hash(body: &str) -> String {
    let mut hasher = blake3::Hasher::new();
    for line in body.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        hash_str(&mut hasher, trimmed);
    }
    hasher.finalize().to_hex().to_string()
}

/// Computes the `BLAKE3` fingerprint over sorted file-level import/dependency refs (`KGR-003`).
#[must_use]
pub fn compute_imports_hash(refs: &[ExtractedRef]) -> String {
    let mut import_items: Vec<(&str, &str, &str)> = refs
        .iter()
        .filter(|r| {
            matches!(
                r.edge_type,
                crate::model::EDGE_IMPORTS | crate::model::EDGE_DEPENDS_ON
            )
        })
        .map(|r| {
            (
                r.from_local_key.as_deref().unwrap_or(""),
                r.edge_type,
                r.target.as_str(),
            )
        })
        .collect();
    import_items.sort();
    import_items.dedup();

    let mut hasher = blake3::Hasher::new();
    hasher.update(&(import_items.len() as u64).to_le_bytes());
    for (from, et, target) in import_items {
        hash_str(&mut hasher, from);
        hash_str(&mut hasher, et);
        hash_str(&mut hasher, target);
    }
    hasher.finalize().to_hex().to_string()
}

fn hash_str(hasher: &mut blake3::Hasher, s: &str) {
    hasher.update(&(s.len() as u64).to_le_bytes());
    hasher.update(s.as_bytes());
}

fn normalize_ws(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Sanitizes a string segment for deterministic node IDs.
#[must_use]
pub fn slugify(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut prev_underscore = false;
    for ch in input.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_underscore = false;
        } else if !prev_underscore && !out.is_empty() {
            out.push('_');
            prev_underscore = true;
        }
    }
    while out.ends_with('_') {
        out.pop();
    }
    if out.is_empty() {
        "root".to_owned()
    } else {
        out
    }
}

/// Computes module name from a repository-relative file path when no explicit `package`/`mod` header exists.
#[must_use]
pub fn default_module_name(rel_path: &str) -> String {
    let p = Path::new(rel_path);
    p.file_stem()
        .and_then(|s| s.to_str())
        .map_or_else(|| "module".to_owned(), ToOwned::to_owned)
}

/// Converts a 0-based byte offset in `src` to a 1-based line number.
#[must_use]
pub(crate) fn line_at_byte(src: &str, byte_offset: usize) -> usize {
    let clamped = byte_offset.min(src.len());
    let mut count = 1usize;
    for &b in &src.as_bytes()[..clamped] {
        if b == b'\n' {
            count += 1;
        }
    }
    count
}
