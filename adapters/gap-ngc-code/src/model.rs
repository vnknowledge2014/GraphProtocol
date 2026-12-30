//! Core graph schema constants, deterministic summaries, optional SCIP index importer,
//! and canonical golden snapshot types (`ING-060`..`ING-064`, `KGR-001`..`KGR-012`).

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

pub use gap_core::config::{ExternalGrammarPluginSpec, RetrievalMode};
use gap_core::error::{GapError, NgcErrorCode, NgcErrorInfo};
use gap_store::{EdgeResolution, StoreError};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Maximum UTF-8 byte length corresponding to `ceil(bytes / 3.6) <= 40` (`ING-063`, `GQL-022`, `KGR-007`).
pub const MAX_SUMMARY_UTF8_BYTES: usize = 144;

/// Maximum AST recursion depth during CST/structured extraction to guard against pathological inputs (`KGR-012`).
pub const MAX_AST_RECURSION_DEPTH: usize = 256;

/// Maximum JSON request payload written to a Tier-3 external grammar plugin stdin (`KGR-010`, `KGR-012`).
pub const MAX_PLUGIN_STDIN_BYTES: usize = 4 * 1024 * 1024;

/// Maximum JSON response payload read from a Tier-3 external grammar plugin stdout (`KGR-010`, `KGR-012`).
pub const MAX_PLUGIN_STDOUT_BYTES: usize = 8 * 1024 * 1024;

/// Maximum stderr bytes captured from a Tier-3 external grammar plugin for diagnostics (`KGR-010`).
pub const MAX_PLUGIN_STDERR_BYTES: usize = 64 * 1024;

/// Default wall-clock timeout for a single Tier-3 external grammar plugin execution (`KGR-010`).
pub const DEFAULT_PLUGIN_TIMEOUT_MS: u64 = 5_000;

/// Default confidence for structurally verified edges (`DEFINES`, `CONTAINS`, `IMPORTS`, `IMPLEMENTS`, `EXTENDS`, SCIP-backed).
pub const EXACT_EDGE_CONFIDENCE: f32 = 1.0;

/// Default confidence for heuristic AST-inferred edges (`CALLS`, `REFERENCES`, `TESTS`, `DOCUMENTS`, `KGR-005`).
pub const HEURISTIC_EDGE_CONFIDENCE: f32 = 0.80;

/// Canonical node categories emitted by `gap-ngc-code` (`ING-060`).
pub const NODE_REPO: &str = "Repo";
/// File node category (`ING-060`).
pub const NODE_FILE: &str = "File";
/// Module / package node category (`ING-060`).
pub const NODE_MODULE: &str = "Module";
/// Code symbol node category (`ING-060`).
pub const NODE_SYMBOL: &str = "Symbol";
/// Documentation node category (`ING-060`).
pub const NODE_DOC: &str = "Doc";
/// Test case / test function node category (`ING-060`).
pub const NODE_TEST: &str = "Test";
/// Conceptual / architecture topic node category (`ING-060`).
pub const NODE_CONCEPT: &str = "Concept";

/// All 7 node categories advertised in `MetaSummary.node_categories` (`ING-060`).
pub const NODE_CATEGORIES: &[&str] = &[
    NODE_REPO,
    NODE_FILE,
    NODE_MODULE,
    NODE_SYMBOL,
    NODE_DOC,
    NODE_TEST,
    NODE_CONCEPT,
];

/// Edge predicate linking modules/files to defined declarations (`ING-060`).
pub const EDGE_DEFINES: &str = "DEFINES";
/// Edge predicate linking repositories/files/modules/sections to child elements (`ING-060`).
pub const EDGE_CONTAINS: &str = "CONTAINS";
/// Edge predicate for import / dependency statements (`ING-060`).
pub const EDGE_IMPORTS: &str = "IMPORTS";
/// Edge predicate for function/method call sites (`ING-060`).
pub const EDGE_CALLS: &str = "CALLS";
/// Edge predicate for trait/interface implementation (`ING-060`).
pub const EDGE_IMPLEMENTS: &str = "IMPLEMENTS";
/// Edge predicate for class/interface inheritance (`ING-060`).
pub const EDGE_EXTENDS: &str = "EXTENDS";
/// Edge predicate for identifier or path cross-references (`ING-060`).
pub const EDGE_REFERENCES: &str = "REFERENCES";
/// Edge predicate linking documentation to files, symbols, or concepts (`ING-060`).
pub const EDGE_DOCUMENTS: &str = "DOCUMENTS";
/// Edge predicate linking tests to target symbols (`ING-060`).
pub const EDGE_TESTS: &str = "TESTS";
/// Edge predicate linking files/modules to external/internal package dependencies (`ING-060`).
pub const EDGE_DEPENDS_ON: &str = "DEPENDS_ON";
/// Edge predicate recording revision succession on modified files/symbols (`ING-060`, `ING-062`).
pub const EDGE_SUPERSEDES: &str = "SUPERSEDES";

/// All 11 edge predicates advertised in `MetaSummary.edge_predicates` (`ING-060`).
pub const EDGE_PREDICATES: &[&str] = &[
    EDGE_DEFINES,
    EDGE_CONTAINS,
    EDGE_IMPORTS,
    EDGE_CALLS,
    EDGE_IMPLEMENTS,
    EDGE_EXTENDS,
    EDGE_REFERENCES,
    EDGE_DOCUMENTS,
    EDGE_TESTS,
    EDGE_DEPENDS_ON,
    EDGE_SUPERSEDES,
];

/// Pinned language grammar and structured-parser versions (`ING-061`, `KGR-001`).
pub const GRAMMAR_VERSIONS: &[(&str, &str)] = &[
    ("rust", "0.24.2-pinned"),
    ("typescript", "0.23.2-pinned"),
    ("tsx", "0.23.2-pinned"),
    ("javascript", "0.25.0-pinned"),
    ("python", "0.25.0-pinned"),
    ("go", "0.25.0-pinned"),
    ("java", "0.23.5-pinned"),
    ("c", "0.24.2-pinned"),
    ("cpp", "0.23.4-pinned"),
    ("csharp", "0.25.1-pinned"),
    ("ruby", "0.23.1-pinned"),
    ("php", "0.26.0-pinned"),
    ("bash", "0.25.1-pinned"),
    ("html", "0.23.2-pinned"),
    ("css", "0.25.0-pinned"),
    ("swift", "0.7.6-pinned"),
    ("kotlin", "1.2.0-pinned"),
    ("sql", "0.3.13-pinned"),
    ("protobuf", "0.6.1-pinned"),
    ("graphql", "0.3.0-pinned"),
    ("dart", "0.3.0-pinned"),
    ("zig", "1.1.2-pinned"),
    ("lua", "0.5.0-pinned"),
    ("hcl", "2.0.0-pinned"),
    ("dockerfile", "0.9.2-pinned"),
    ("solidity", "1.2.13-pinned"),
    ("haskell", "0.24.1-pinned"),
    ("ocaml", "0.26.0-pinned"),
    ("fsharp", "0.3.13-pinned"),
    ("elm", "5.9.4-pinned"),
    ("elixir", "0.3.5-pinned"),
    ("erlang", "0.23.0-pinned"),
    ("gleam", "1.0.0-pinned"),
    ("scala", "0.26.15-pinned"),
    ("clojure", "pure-rust-sexp-1.0"),
    ("nix", "0.3.0-pinned"),
    ("markdown", "0.3.2-pinned"),
    ("json", "1.0.157-pinned"),
    ("toml", "1.1.8-pinned"),
    ("yaml", "pure-rust-1.0"),
];

/// Errors returned by `gap-ngc-code` indexing and query operations.
#[derive(Debug, Error)]
pub enum CodeNgcError {
    /// Context store operation failure.
    #[error("context store error: {0}")]
    Store(#[from] StoreError),
    /// Core GAP domain error.
    #[error("core error: {0}")]
    Core(#[from] GapError),
    /// Filesystem I/O failure.
    #[error("I/O error at {path}: {source}")]
    Io {
        /// Path associated with the I/O failure.
        path: String,
        /// Underlying OS error.
        #[source]
        source: std::io::Error,
    },
    /// Invalid JSON payload (such as a malformed SCIP file or plugin response).
    #[error("JSON parse error: {0}")]
    Json(#[from] serde_json::Error),
    /// Symlink or path-traversal boundary escape rejected (`KGR-008`, `INV-09`, `SEC-070`).
    #[error("path escape rejected: {0}")]
    PathEscape(String),
    /// Tier-3 external grammar plugin validation or execution failure (`KGR-010`, `SEC-061`).
    #[error("external grammar plugin error: {0}")]
    Plugin(String),
    /// Requested language grammar is not compiled or enabled (`KGR-001`).
    #[error("unsupported language: {0}")]
    UnsupportedLanguage(String),
    /// Caller supplied an out-of-range argument (`ING-064`).
    #[error("invalid argument `{field}`: {reason}")]
    InvalidArgument {
        /// Argument name.
        field: &'static str,
        /// Explanation of constraint violation.
        reason: String,
    },
}

impl From<CodeNgcError> for NgcErrorInfo {
    fn from(err: CodeNgcError) -> Self {
        match err {
            CodeNgcError::InvalidArgument { .. } | CodeNgcError::PathEscape(_) => {
                NgcErrorInfo::new(NgcErrorCode::InvalidArgument, err.to_string())
            }
            CodeNgcError::UnsupportedLanguage(_) => {
                NgcErrorInfo::new(NgcErrorCode::InvalidArgument, err.to_string())
            }
            CodeNgcError::Store(StoreError::Invalid { .. }) => {
                NgcErrorInfo::new(NgcErrorCode::InvalidArgument, err.to_string())
            }
            CodeNgcError::Store(StoreError::NotFound) => {
                NgcErrorInfo::new(NgcErrorCode::NotFound, err.to_string())
            }
            other => NgcErrorInfo::new(NgcErrorCode::Internal, other.to_string()),
        }
    }
}

/// Supported repository languages across Tier-1 (`lang-core`), Tier-2 (`lang-extended`),
/// and pure-Rust structured parsers (`ING-061`, `KGR-001`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Language {
    /// Rust (`.rs`) — Tier 1 (`lang-core`).
    Rust,
    /// TypeScript (`.ts`, `.mts`, `.cts`) — Tier 1 (`lang-core`).
    TypeScript,
    /// TypeScript JSX (`.tsx`) — Tier 1 (`lang-core`).
    Tsx,
    /// JavaScript (`.js`, `.jsx`, `.mjs`, `.cjs`) — Tier 1 (`lang-core`).
    JavaScript,
    /// Python (`.py`) — Tier 1 (`lang-core`).
    Python,
    /// Go (`.go`) — Tier 1 (`lang-core`).
    Go,
    /// Java (`.java`) — Tier 1 (`lang-core`).
    Java,
    /// C (`.c`, `.h`) — Tier 1 (`lang-core`).
    C,
    /// C++ (`.cc`, `.cpp`, `.cxx`, `.hh`, `.hpp`, `.hxx`) — Tier 1 (`lang-core`).
    Cpp,
    /// C# (`.cs`) — Tier 2 (`lang-extended`).
    CSharp,
    /// Ruby (`.rb`) — Tier 2 (`lang-extended`).
    Ruby,
    /// PHP (`.php`) — Tier 2 (`lang-extended`).
    Php,
    /// Bash / shell (`.sh`, `.bash`) — Tier 2 (`lang-extended`).
    Bash,
    /// HTML (`.html`, `.htm`) — Tier 2 (`lang-extended`).
    Html,
    /// CSS (`.css`) — Tier 2 (`lang-extended`).
    Css,
    /// Swift (`.swift`) — Tier 2 (`lang-extended`, `KGR-013`).
    Swift,
    /// Kotlin (`.kt`, `.kts`) — Tier 2 (`lang-extended`, `KGR-013`).
    Kotlin,
    /// SQL (`.sql`) — Tier 2 (`lang-extended`, `KGR-013`).
    Sql,
    /// Protobuf (`.proto`) — Tier 2 (`lang-extended`, `KGR-013`).
    Protobuf,
    /// GraphQL (`.graphql`, `.gql`) — Tier 2 (`lang-extended`, `KGR-013`).
    Graphql,
    /// Dart (`.dart`) — Tier 2 (`lang-extended`).
    Dart,
    /// Zig (`.zig`) — Tier 2 (`lang-extended`).
    Zig,
    /// Lua (`.lua`) — Tier 2 (`lang-extended`).
    Lua,
    /// HCL / Terraform (`.hcl`, `.tf`, `.tfvars`) — Tier 2 (`lang-extended`).
    Hcl,
    /// Dockerfile / Containerfile (`Dockerfile`, `Containerfile`, `*.dockerfile`, `*.containerfile`) — Tier 2 (`lang-extended`).
    Dockerfile,
    /// Solidity (`.sol`) — Tier 2 (`lang-extended`).
    Solidity,
    /// Haskell (`.hs`) — Tier 2B (`lang-fp`).
    Haskell,
    /// OCaml (`.ml`, `.mli`) — Tier 2B (`lang-fp`).
    OCaml,
    /// F# (`.fs`, `.fsi`, `.fsx`) — Tier 2B (`lang-fp`).
    FSharp,
    /// Elm (`.elm`) — Tier 2B (`lang-fp`).
    Elm,
    /// Elixir (`.ex`, `.exs`) — Tier 2B (`lang-fp`).
    Elixir,
    /// Erlang (`.erl`, `.hrl`) — Tier 2B (`lang-fp`).
    Erlang,
    /// Gleam (`.gleam`) — Tier 2B (`lang-fp`).
    Gleam,
    /// Scala (`.scala`, `.sc`) — Tier 2B (`lang-fp`).
    Scala,
    /// Clojure (`.clj`, `.cljs`, `.cljc`) — Tier 2B (`lang-fp`, pure-Rust S-expression parser).
    Clojure,
    /// Nix (`.nix`) — Tier 2B (`lang-fp`).
    Nix,
    /// Markdown (`.md`, `.markdown`) — pure-Rust `pulldown-cmark`.
    Markdown,
    /// JSON (`.json`) — pure-Rust `serde_json`.
    Json,
    /// TOML (`.toml`) — pure-Rust `toml`.
    Toml,
    /// YAML (`.yaml`, `.yml`) — pure-Rust YAML extractor.
    Yaml,
}

impl Language {
    /// Maps a file extension to a supported [`Language`], or `None` for unsupported files.
    #[must_use]
    pub fn from_path(path: &Path) -> Option<Self> {
        if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
            let lower = name.to_ascii_lowercase();
            if lower == "dockerfile"
                || lower.starts_with("dockerfile.")
                || lower == "containerfile"
                || lower.starts_with("containerfile.")
            {
                return Some(Self::Dockerfile);
            }
        }
        let ext = path.extension()?.to_str()?.to_ascii_lowercase();
        match ext.as_str() {
            "rs" => Some(Self::Rust),
            "ts" | "mts" | "cts" => Some(Self::TypeScript),
            "tsx" => Some(Self::Tsx),
            "js" | "jsx" | "mjs" | "cjs" => Some(Self::JavaScript),
            "py" => Some(Self::Python),
            "go" => Some(Self::Go),
            "java" => Some(Self::Java),
            "c" | "h" => Some(Self::C),
            "cc" | "cpp" | "cxx" | "hh" | "hpp" | "hxx" => Some(Self::Cpp),
            "cs" => Some(Self::CSharp),
            "rb" => Some(Self::Ruby),
            "php" => Some(Self::Php),
            "sh" | "bash" => Some(Self::Bash),
            "html" | "htm" => Some(Self::Html),
            "css" => Some(Self::Css),
            "swift" => Some(Self::Swift),
            "kt" | "kts" => Some(Self::Kotlin),
            "sql" => Some(Self::Sql),
            "proto" => Some(Self::Protobuf),
            "graphql" | "gql" => Some(Self::Graphql),
            "dart" => Some(Self::Dart),
            "zig" => Some(Self::Zig),
            "lua" => Some(Self::Lua),
            "hcl" | "tf" | "tfvars" => Some(Self::Hcl),
            "dockerfile" | "containerfile" => Some(Self::Dockerfile),
            "sol" => Some(Self::Solidity),
            "hs" => Some(Self::Haskell),
            "ml" | "mli" => Some(Self::OCaml),
            "fs" | "fsi" | "fsx" => Some(Self::FSharp),
            "elm" => Some(Self::Elm),
            "ex" | "exs" => Some(Self::Elixir),
            "erl" | "hrl" => Some(Self::Erlang),
            "gleam" => Some(Self::Gleam),
            "scala" | "sc" => Some(Self::Scala),
            "clj" | "cljs" | "cljc" => Some(Self::Clojure),
            "nix" => Some(Self::Nix),
            "md" | "markdown" => Some(Self::Markdown),
            "json" => Some(Self::Json),
            "toml" => Some(Self::Toml),
            "yaml" | "yml" => Some(Self::Yaml),
            _ => None,
        }
    }

    /// Parses a canonical language slug or common alias.
    #[must_use]
    pub fn from_slug(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "rust" | "rs" => Some(Self::Rust),
            "typescript" | "ts" => Some(Self::TypeScript),
            "tsx" => Some(Self::Tsx),
            "javascript" | "js" | "jsx" => Some(Self::JavaScript),
            "python" | "py" => Some(Self::Python),
            "go" | "golang" => Some(Self::Go),
            "java" => Some(Self::Java),
            "c" => Some(Self::C),
            "cpp" | "c++" | "cxx" | "cc" => Some(Self::Cpp),
            "csharp" | "c#" | "cs" => Some(Self::CSharp),
            "ruby" | "rb" => Some(Self::Ruby),
            "php" => Some(Self::Php),
            "bash" | "sh" | "shell" => Some(Self::Bash),
            "html" | "htm" => Some(Self::Html),
            "css" => Some(Self::Css),
            "swift" => Some(Self::Swift),
            "kotlin" | "kt" | "kts" => Some(Self::Kotlin),
            "sql" | "sequel" => Some(Self::Sql),
            "protobuf" | "proto" => Some(Self::Protobuf),
            "graphql" | "gql" => Some(Self::Graphql),
            "dart" => Some(Self::Dart),
            "zig" => Some(Self::Zig),
            "lua" => Some(Self::Lua),
            "hcl" | "tf" | "terraform" | "tfvars" => Some(Self::Hcl),
            "dockerfile" | "containerfile" | "docker" => Some(Self::Dockerfile),
            "solidity" | "sol" => Some(Self::Solidity),
            "haskell" | "hs" => Some(Self::Haskell),
            "ocaml" | "ml" | "mli" => Some(Self::OCaml),
            "fsharp" | "f#" | "fs" | "fsi" | "fsx" => Some(Self::FSharp),
            "elm" => Some(Self::Elm),
            "elixir" | "ex" | "exs" => Some(Self::Elixir),
            "erlang" | "erl" | "hrl" => Some(Self::Erlang),
            "gleam" => Some(Self::Gleam),
            "scala" | "sc" => Some(Self::Scala),
            "clojure" | "clj" | "cljs" | "cljc" => Some(Self::Clojure),
            "nix" => Some(Self::Nix),
            "markdown" | "md" => Some(Self::Markdown),
            "json" => Some(Self::Json),
            "toml" => Some(Self::Toml),
            "yaml" | "yml" => Some(Self::Yaml),
            _ => None,
        }
    }

    /// Canonical lowercase language identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Rust => "rust",
            Self::TypeScript => "typescript",
            Self::Tsx => "tsx",
            Self::JavaScript => "javascript",
            Self::Python => "python",
            Self::Go => "go",
            Self::Java => "java",
            Self::C => "c",
            Self::Cpp => "cpp",
            Self::CSharp => "csharp",
            Self::Ruby => "ruby",
            Self::Php => "php",
            Self::Bash => "bash",
            Self::Html => "html",
            Self::Css => "css",
            Self::Swift => "swift",
            Self::Kotlin => "kotlin",
            Self::Sql => "sql",
            Self::Protobuf => "protobuf",
            Self::Graphql => "graphql",
            Self::Dart => "dart",
            Self::Zig => "zig",
            Self::Lua => "lua",
            Self::Hcl => "hcl",
            Self::Dockerfile => "dockerfile",
            Self::Solidity => "solidity",
            Self::Haskell => "haskell",
            Self::OCaml => "ocaml",
            Self::FSharp => "fsharp",
            Self::Elm => "elm",
            Self::Elixir => "elixir",
            Self::Erlang => "erlang",
            Self::Gleam => "gleam",
            Self::Scala => "scala",
            Self::Clojure => "clojure",
            Self::Nix => "nix",
            Self::Markdown => "markdown",
            Self::Json => "json",
            Self::Toml => "toml",
            Self::Yaml => "yaml",
        }
    }

    /// Returns `true` if this language belongs to the opt-in `lang-extended` grammar tier (`KGR-001`).
    #[must_use]
    pub const fn is_extended_tier(self) -> bool {
        matches!(
            self,
            Self::CSharp
                | Self::Ruby
                | Self::Php
                | Self::Bash
                | Self::Html
                | Self::Css
                | Self::Swift
                | Self::Kotlin
                | Self::Sql
                | Self::Protobuf
                | Self::Graphql
                | Self::Dart
                | Self::Zig
                | Self::Lua
                | Self::Hcl
                | Self::Dockerfile
                | Self::Solidity
        )
    }

    /// Returns `true` if this language belongs to the opt-in `lang-fp` functional-programming tier (`KGR-001`).
    #[must_use]
    pub const fn is_fp_tier(self) -> bool {
        matches!(
            self,
            Self::Haskell
                | Self::OCaml
                | Self::FSharp
                | Self::Elm
                | Self::Elixir
                | Self::Erlang
                | Self::Gleam
                | Self::Scala
                | Self::Clojure
                | Self::Nix
        )
    }

    /// Returns `true` if this language's parser is compiled into the current build (`KGR-001`).
    #[must_use]
    pub const fn is_compiled_in(self) -> bool {
        match self {
            Self::Markdown | Self::Json | Self::Toml | Self::Yaml => true,
            Self::Rust
            | Self::TypeScript
            | Self::Tsx
            | Self::JavaScript
            | Self::Python
            | Self::Go
            | Self::Java
            | Self::C
            | Self::Cpp => cfg!(feature = "lang-core"),
            Self::CSharp
            | Self::Ruby
            | Self::Php
            | Self::Bash
            | Self::Html
            | Self::Css
            | Self::Swift
            | Self::Kotlin
            | Self::Sql
            | Self::Protobuf
            | Self::Graphql
            | Self::Dart
            | Self::Zig
            | Self::Lua
            | Self::Hcl
            | Self::Dockerfile
            | Self::Solidity => cfg!(feature = "lang-extended"),
            Self::Haskell
            | Self::OCaml
            | Self::FSharp
            | Self::Elm
            | Self::Elixir
            | Self::Erlang
            | Self::Gleam
            | Self::Scala
            | Self::Clojure
            | Self::Nix => cfg!(feature = "lang-fp"),
        }
    }

    /// Pinned grammar version identifier (`ING-061`, `KGR-001`).
    #[must_use]
    pub fn grammar_version(self) -> &'static str {
        let target = self.as_str();
        GRAMMAR_VERSIONS
            .iter()
            .find_map(|(name, ver)| (*name == target).then_some(*ver))
            .unwrap_or("0.0.0-unknown")
    }
}

/// Code symbol sub-classification (`Symbol(kind: ...)`, `ING-060`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SymbolKind {
    /// Top-level or module function.
    Function,
    /// Method bound to a type/struct/class.
    Method,
    /// Product data structure.
    Struct,
    /// Tagged union / enum type.
    Enum,
    /// Rust trait.
    Trait,
    /// Object-oriented class.
    Class,
    /// TypeScript / Go / Java interface.
    Interface,
    /// Compile-time constant.
    Const,
    /// Type alias.
    Type,
}

impl SymbolKind {
    /// Lowercase wire identifier matching `ING-060`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Function => "function",
            Self::Method => "method",
            Self::Struct => "struct",
            Self::Enum => "enum",
            Self::Trait => "trait",
            Self::Class => "class",
            Self::Interface => "interface",
            Self::Const => "const",
            Self::Type => "type",
        }
    }
}

/// Documentation sub-classification (`Doc(kind: ...)`, `ING-060`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DocKind {
    /// Project README documentation.
    Readme,
    /// Architecture Decision Record.
    Adr,
    /// API documentation artifact.
    Api,
    /// Inline or extracted comment block.
    Comment,
    /// Markdown heading section.
    MarkdownSection,
}

impl DocKind {
    /// Lowercase wire identifier matching `ING-060`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Readme => "readme",
            Self::Adr => "adr",
            Self::Api => "api",
            Self::Comment => "comment",
            Self::MarkdownSection => "markdown_section",
        }
    }
}

/// Deterministic tokenizer-agnostic token estimator matching `GQL-022` (`ceil(bytes / 3.6)`).
#[must_use]
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
pub fn estimate_tokens_gql022(text: &str) -> u32 {
    if text.is_empty() {
        return 0;
    }
    ((text.len() as f64) / 3.6).ceil() as u32
}

/// Builds a deterministic summary guaranteed `<= 40` tokens (`<= 144` UTF-8 bytes) from an
/// optional doc comment (first sentence) and normalized signature or heading (`ING-063`, `KGR-007`).
#[must_use]
pub fn summarize_text(doc_comment: Option<&str>, signature_or_heading: &str) -> String {
    let cleaned_doc = doc_comment.map(clean_first_sentence).unwrap_or_default();
    let cleaned_sig = normalize_whitespace(signature_or_heading);

    let combined = match (cleaned_doc.is_empty(), cleaned_sig.is_empty()) {
        (false, false) => {
            if cleaned_doc.len() + cleaned_sig.len() + 3 <= MAX_SUMMARY_UTF8_BYTES {
                format!("{cleaned_doc} [{cleaned_sig}]")
            } else {
                cleaned_doc
            }
        }
        (false, true) => cleaned_doc,
        (true, false) => cleaned_sig,
        (true, true) => String::from("undocumented element"),
    };

    truncate_utf8_on_word_boundary(&combined, MAX_SUMMARY_UTF8_BYTES)
}

fn clean_first_sentence(raw: &str) -> String {
    let mut parts = Vec::new();
    for line in raw.lines() {
        let stripped = line
            .trim()
            .trim_start_matches("///")
            .trim_start_matches("//!")
            .trim_start_matches("//")
            .trim_start_matches("/**")
            .trim_start_matches("*/")
            .trim_end_matches("*/")
            .trim_start_matches('*')
            .trim_start_matches('#')
            .trim_start_matches("\"\"\"")
            .trim_end_matches("\"\"\"")
            .trim_start_matches("'''")
            .trim_end_matches("'''")
            .trim();
        if stripped.is_empty() {
            if !parts.is_empty() {
                break;
            }
            continue;
        }
        parts.push(stripped.to_owned());
        if stripped.ends_with('.') || stripped.ends_with('!') || stripped.ends_with('?') {
            break;
        }
    }
    let joined = normalize_whitespace(&parts.join(" "));
    if let Some(pos) = joined.find(". ") {
        joined[..=pos].trim().to_owned()
    } else {
        joined
    }
}

fn normalize_whitespace(input: &str) -> String {
    input.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn truncate_utf8_on_word_boundary(text: &str, max_bytes: usize) -> String {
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

/// Optional SCIP/LSIF JSON import record upgrading matching edges to `EXACT` (`ING-060`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScipIndexFile {
    /// Precise call pairs recorded by an external compiler/SCIP indexer.
    #[serde(default)]
    pub calls: Vec<ScipCallEdge>,
    /// Optional occurrence list referencing symbols in files.
    #[serde(default)]
    pub occurrences: Vec<ScipOccurrence>,
}

/// Precise SCIP/LSIF call edge record (`caller -> callee`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScipCallEdge {
    /// Caller symbol identifier (simple name or qualified path).
    pub caller: String,
    /// Callee symbol identifier (simple name or qualified path).
    pub callee: String,
    /// Optional repository-relative source path.
    #[serde(default)]
    pub file: Option<String>,
}

/// Optional SCIP occurrence entry referencing a symbol.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScipOccurrence {
    /// Symbol name referenced.
    pub symbol: String,
    /// Enclosing caller symbol name, if known.
    #[serde(default)]
    pub caller: Option<String>,
    /// Role tag (`"call"`, `"reference"`, `"definition"`).
    #[serde(default)]
    pub role: String,
}

/// Loaded precision index from `ingest.code.scip_paths[]` (`ING-060`).
#[derive(Debug, Clone, Default)]
pub struct ScipIndex {
    exact_pairs: BTreeSet<(String, String)>,
}

impl ScipIndex {
    /// Loads and merges one or more JSON SCIP/LSIF edge manifests (`ING-060`).
    ///
    /// # Errors
    ///
    /// Returns [`CodeNgcError::Io`] or [`CodeNgcError::Json`] if a configured file cannot be read or parsed.
    pub fn load_paths(paths: &[PathBuf]) -> Result<Self, CodeNgcError> {
        let mut exact_pairs = BTreeSet::new();
        for path in paths {
            let bytes = fs::read(path).map_err(|source| CodeNgcError::Io {
                path: path.display().to_string(),
                source,
            })?;
            let parsed: ScipIndexFile = serde_json::from_slice(&bytes)?;
            for edge in parsed.calls {
                exact_pairs.insert((edge.caller, edge.callee));
            }
            for occ in parsed.occurrences {
                if let Some(caller) = occ.caller
                    && (occ.role == "call" || occ.role == "reference" || occ.role.is_empty())
                {
                    exact_pairs.insert((caller, occ.symbol));
                }
            }
        }
        Ok(Self { exact_pairs })
    }

    /// Returns `true` if SCIP confirmed a precise edge between `caller` and `callee`.
    #[must_use]
    pub fn confirms_call(&self, caller: &str, callee: &str) -> bool {
        self.exact_pairs
            .contains(&(caller.to_owned(), callee.to_owned()))
    }
}

/// Non-fatal parse error recorded for an isolated malformed file (`ING-061`, `KGR-006`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileParseFailure {
    /// Repository-relative POSIX file path.
    pub path: String,
    /// Language tag if detected.
    pub language: Option<String>,
    /// Failure description.
    pub reason: String,
}

/// Summary metrics emitted after an incremental or full repository index pass (`ING-061`, `ING-062`, `KGR-003`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexReport {
    /// Supported files examined in the repository.
    pub files_scanned: usize,
    /// Files skipped because their `blake3` digest matched the prior index state.
    pub files_unchanged: usize,
    /// Files parsed and written during this pass.
    pub files_reindexed: usize,
    /// Files missing on disk whose graph subtrees were tombstoned (`valid_to`, `ING-062`).
    pub files_tombstoned: usize,
    /// Total active/updated nodes written during this pass.
    pub nodes_written: usize,
    /// Total active/updated edges written during this pass.
    pub edges_written: usize,
    /// Isolated per-file parse failures (never aborts remaining files, `ING-061`).
    pub parse_failures: Vec<FileParseFailure>,
    /// Symbols inside reindexed files skipped because both `signature_hash` and `body_hash` matched (`KGR-003`).
    #[serde(default)]
    pub symbols_unchanged: usize,
    /// Symbols updated during this pass (`KGR-003`).
    #[serde(default)]
    pub symbols_updated: usize,
    /// Symbols updated with unchanged signature/imports (no dirty-set cascade, `KGR-003`).
    #[serde(default)]
    pub symbols_body_only_updated: usize,
    /// Symbols whose signature or file imports changed (triggered 1-hop dirty-set recompute, `KGR-003`).
    #[serde(default)]
    pub symbols_signature_changed: usize,
    /// Symbols removed from modified or deleted files and tombstoned (`KGR-009`).
    #[serde(default)]
    pub symbols_tombstoned: usize,
    /// Number of 1-hop dependent files recomputed due to signature/import changes (`KGR-003`).
    #[serde(default)]
    pub dirty_dependents_recomputed: usize,
    /// Files that parsed with syntax error diagnostics recorded (`KGR-006`).
    #[serde(default)]
    pub files_with_partial_errors: usize,
}

/// Deterministic canonical node entry for golden graph snapshot comparisons (`ING-062`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoldenNode {
    /// Stable node identifier.
    pub id: String,
    /// Node category (`Repo`, `File`, `Module`, `Symbol`, `Doc`, `Test`, `Concept`).
    pub node_type: String,
    /// Short human-readable label.
    pub label: String,
    /// Optional `<= 40` token summary.
    pub summary: Option<String>,
    /// Sub-kind or repository path attribute (`kind`, `language`, `file`).
    pub props: serde_json::Map<String, serde_json::Value>,
}

/// Deterministic canonical edge entry for golden graph snapshot comparisons (`ING-060`, `ING-062`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GoldenEdge {
    /// Edge predicate (`DEFINES`, `CALLS`, etc.).
    pub edge_type: String,
    /// Source node ID.
    pub from: String,
    /// Target node ID.
    pub to: String,
    /// `EXACT` or `HEURISTIC`.
    pub resolution: String,
    /// Confidence in `[0.0, 1.0]`.
    pub confidence: f32,
}

/// Deterministic snapshot representation used for golden graph fixtures and reproducibility (`ING-062`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GoldenGraphSnapshot {
    /// Sorted canonical nodes.
    pub nodes: Vec<GoldenNode>,
    /// Sorted canonical edges.
    pub edges: Vec<GoldenEdge>,
}

impl GoldenGraphSnapshot {
    /// Ensures deterministic canonical ordering regardless of filesystem traversal order.
    pub fn canonicalize(&mut self) {
        self.nodes.sort_by(|a, b| a.id.cmp(&b.id));
        self.edges.sort_by(|a, b| {
            a.edge_type
                .cmp(&b.edge_type)
                .then_with(|| a.from.cmp(&b.from))
                .then_with(|| a.to.cmp(&b.to))
                .then_with(|| a.resolution.cmp(&b.resolution))
        });
    }

    /// Maps an `EdgeResolution` to its canonical uppercase string.
    #[must_use]
    pub const fn resolution_str(res: EdgeResolution) -> &'static str {
        res.as_str()
    }
}
