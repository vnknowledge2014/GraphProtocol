//! Multi-language source code and technical documentation graph `NativeGraphConnector`
//! (`L4`, `ING-060`..`ING-064`, `KGR-001`..`KGR-012`).
#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]

pub mod connector;
pub mod extract;
pub mod indexer;
pub mod model;

pub use connector::{CODE_GRAPH_SCHEMA_SDL, CodeGraphConnector};
pub use extract::plugin::{
    ExternalGrammarPluginRunner, PluginExtractRequest, PluginExtractedFileGraph,
    PluginExtractedNode, PluginExtractedRef, validate_plugin_spec, verify_binary_sha256,
};
pub use extract::wasm::{
    MAX_WASM_MODULE_BYTES, MAX_WASM_TABLE_ELEMENTS, WasmGrammarRunner, validate_wasm_plugin_spec,
    wasm_unsupported_error,
};
pub use gap_index::{
    HierarchicalTreeIndex, OutlineEntry, StructuralQueryHooks, StructuralSearchHit, TextSpan,
    TreeEdge, TreeNode,
};
pub use indexer::{
    CodeIndexConfig, CodeIndexer, DEFAULT_MAX_FILE_BYTES, SymbolCitation,
    ensure_confined_regular_file, ensure_confined_rel_path,
};
pub use model::{
    CodeNgcError, DEFAULT_PLUGIN_TIMEOUT_MS, DocKind, EDGE_CALLS, EDGE_CONTAINS, EDGE_DEFINES,
    EDGE_DEPENDS_ON, EDGE_DOCUMENTS, EDGE_EXTENDS, EDGE_IMPLEMENTS, EDGE_IMPORTS, EDGE_PREDICATES,
    EDGE_REFERENCES, EDGE_SUPERSEDES, EDGE_TESTS, EXACT_EDGE_CONFIDENCE, ExternalGrammarPluginSpec,
    FileParseFailure, GRAMMAR_VERSIONS, GoldenEdge, GoldenGraphSnapshot, GoldenNode,
    HEURISTIC_EDGE_CONFIDENCE, IndexReport, Language, MAX_AST_RECURSION_DEPTH,
    MAX_PLUGIN_STDERR_BYTES, MAX_PLUGIN_STDIN_BYTES, MAX_PLUGIN_STDOUT_BYTES,
    MAX_SUMMARY_UTF8_BYTES, NODE_CATEGORIES, NODE_CONCEPT, NODE_DOC, NODE_FILE, NODE_MODULE,
    NODE_REPO, NODE_SYMBOL, NODE_TEST, RetrievalMode, ScipCallEdge, ScipIndex, ScipIndexFile,
    ScipOccurrence, SymbolKind, estimate_tokens_gql022, summarize_text,
};
