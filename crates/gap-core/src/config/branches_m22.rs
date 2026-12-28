//! M22 branch and runtime profile configurations (`[branches.lsp]`, `[branches.docs]`,
//! `[branches.media]`, `[a2a]`, `RetrievalMode`, `ExternalGrammarPluginSpec`)
//! (`spec/21-agent-profiles.md`, `spec/22-knowledge-graph.md`, `spec/23-media-artifacts.md`,
//! `ADR-060`..`ADR-064`).

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::{ConfigError, invalid, is_hex64};
use crate::snapshot::TrustTier;

const fn default_true() -> bool {
    true
}

const fn default_max_fleet_entries() -> usize {
    256
}

const fn default_media_max_cost_micros() -> u64 {
    1_000_000
}

const fn default_media_approval_threshold_micros() -> u64 {
    100_000
}

/// Hard ceiling for `DocsBranchSpec::max_file_bytes` (`1 GiB`, `DOC-007`).
pub const MAX_DOCS_FILE_BYTES: u64 = 1_073_741_824;

/// Hard ceiling for `DocsBranchSpec::max_zip_ratio` (`DOC-007`).
pub const MAX_DOCS_ZIP_RATIO: u32 = 1_000;

/// Hard ceiling for `LspBranchSpec::max_frame_bytes` (`64 MiB`, `LSP-005`).
pub const MAX_LSP_FRAME_BYTES: usize = 64 * 1024 * 1024;

const SHELL_METACHARS: &[char] = &[
    ';', '|', '&', '$', '`', '<', '>', '(', ')', '\\', '\'', '"', '*', '?', '[', ']', '{', '}',
    '~', '!',
];

fn check_safe_rel_dir(path_key: &str, raw: &str) -> Result<(), ConfigError> {
    if raw.is_empty()
        || raw.starts_with('/')
        || raw.contains('\\')
        || raw.contains('\0')
        || raw.chars().any(char::is_control)
        || raw.split('/').any(|seg| seg == "..")
    {
        return Err(invalid(
            path_key,
            "must be a non-empty relative path without `..`, backslashes, or NUL bytes",
        ));
    }
    Ok(())
}

fn check_abs_binary_path(path_key: &str, raw: &str) -> Result<(), ConfigError> {
    if raw.is_empty()
        || !raw.starts_with('/')
        || raw.split('/').any(|seg| seg == "..")
        || raw
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || SHELL_METACHARS.contains(&c))
    {
        return Err(invalid(
            path_key,
            "must be an absolute executable path without `..`, whitespace, control chars, or shell metacharacters (SEC-061, SEC-070)",
        ));
    }
    Ok(())
}

fn check_safe_argv(path_key: &str, args: &[String]) -> Result<(), ConfigError> {
    for (idx, arg) in args.iter().enumerate() {
        if arg.bytes().any(|b| matches!(b, b'\0' | b'\r' | b'\n')) {
            return Err(invalid(
                format!("{path_key}[{idx}]"),
                "argument must not contain NUL, CR, or LF bytes",
            ));
        }
    }
    Ok(())
}

/// Indexing and retrieval strategy for `code` and `docs` branches (`KGR-002`, `DOC-002`).
#[derive(
    Debug,
    Default,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum RetrievalMode {
    /// Deterministic hierarchical/keyword index requiring zero embeddings or vector DB (default).
    #[default]
    Vectorless,
    /// Combines vectorless hierarchical retrieval with optional dense similarity ranking.
    Hybrid,
    /// Dense vector retrieval only (requires configured embedding/vector backend).
    DenseOnly,
}

/// Pinned opt-in external Tree-sitter/AST grammar plugin (`KGR-010`, `SEC-061`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ExternalGrammarPluginSpec {
    /// Language slug handled by this external plugin (e.g. `"zig"`, `"kotlin"`).
    pub language: String,
    /// Absolute path to the plugin executable.
    pub command: String,
    /// Pinned 64-hex-character `sha256` digest of the executable.
    pub sha256: String,
    /// Fixed command-line arguments passed without shell expansion.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
}

/// Per-language server configuration inside `[branches.lsp]` (`LSP-002`, `LSP-003`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LspServerSpec {
    /// Language identifier served by this subprocess (e.g. `"rust"`, `"typescript"`).
    pub language: String,
    /// Absolute path to the language server executable.
    pub command: String,
    /// Pinned 64-hex-character `sha256` digest (required unless `allow_unpinned_dev = true`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// Fixed command-line arguments (never shell-expanded).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
    /// Optional per-server idle reap TTL in milliseconds (`>= 1`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle_ttl_ms: Option<u64>,
    /// Optional per-request timeout override in milliseconds (`>= 1`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_timeout_ms: Option<u64>,
    /// Maximum concurrent in-flight JSON-RPC requests (`>= 1`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_in_flight: Option<u32>,
}

/// `[branches.lsp]`: lazy sandboxed Language Server Protocol bridge (`LSP-001`..`LSP-008`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LspBranchSpec {
    /// Workspace root directory relative to `gap.toml` (canonicalized strictly inside boundary).
    pub root_dir: String,
    /// Configured language servers spawned lazily on demand.
    #[serde(default)]
    pub servers: Vec<LspServerSpec>,
    /// Enable guarded write-capable refactors (`rename`, `codeAction` edits; default `false`).
    #[serde(default)]
    pub allow_writes: bool,
    /// Dev-only opt-in to bypass `sha256` pinning (forbidden when `profile = "prod"`, `LSP-003`).
    #[serde(default)]
    pub allow_unpinned_dev: bool,
    /// Maximum stdio JSON-RPC `Content-Length` frame bytes (`1_024..=67_108_864`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_frame_bytes: Option<usize>,
    /// Default idle reap TTL in milliseconds (`>= 1`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle_ttl_ms: Option<u64>,
    /// Default per-request deadline in milliseconds (`>= 1`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_timeout_ms: Option<u64>,
}

/// Document source flavor handled by `[branches.docs]` (`DOC-001`).
#[derive(
    Debug,
    Default,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum DocsBranchKind {
    /// Obsidian Markdown Second Brain vault (`DOC-003`).
    Obsidian,
    /// General structured documentation folder (Markdown/JSON/TOML/YAML/text).
    #[default]
    Docs,
    /// Two-tier PDF archive directory (`DOC-004`).
    Pdf,
    /// Two-tier OOXML Office directory (`DOCX`/`XLSX`/`PPTX`, `DOC-005`).
    Office,
}

/// `[branches.docs]`: universal vectorless docs, Obsidian, 2-tier PDF & Office branch (`DOC-001`..`DOC-012`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DocsBranchSpec {
    /// Document branch kind (`obsidian`, `docs`, `pdf`, or `office`).
    #[serde(default)]
    pub kind: DocsBranchKind,
    /// Root directory relative to `gap.toml` (canonicalized strictly inside boundary).
    pub root_dir: String,
    /// Indexing and retrieval mode (`vectorless` default, `DOC-002`).
    #[serde(default)]
    pub retrieval_mode: RetrievalMode,
    /// Explicit opt-in for Office write/export mutations (default `false`, `DOC-006`).
    #[serde(default)]
    pub allow_office_write: bool,
    /// Optional absolute path to headless LibreOffice binary for Tier-2 conversion (`None` default, `DOC-005`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub libreoffice_bin: Option<String>,
    /// Enforce OS sandbox isolation when invoking `libreoffice_bin` (default `true`, mandatory in `prod`).
    #[serde(default = "default_true")]
    pub libreoffice_sandbox: bool,
    /// Glob patterns excluded prior to indexing and linking (`DOC-008`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub denied_globs: Vec<String>,
    /// Frontmatter/inline tags excluded prior to indexing and linking (`DOC-008`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub denied_tags: Vec<String>,
    /// Maximum single file size in bytes (`1..=1_073_741_824`, `DOC-007`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_file_bytes: Option<u64>,
    /// Maximum allowed ZIP/OOXML decompression ratio (`1..=1_000`, `DOC-007`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_zip_ratio: Option<u32>,
}

/// `[branches.media]`: `ArtifactRef`, resumable media jobs, and cost-capped timeline branch (`MED-001`..`MED-008`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MediaBranchSpec {
    /// Workspace directory relative to `gap.toml` confining media reads/writes (`MED-002`, `MED-007`).
    pub workspace_dir: String,
    /// Optional absolute path to `ffmpeg` executable (`MED-007`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ffmpeg_bin: Option<String>,
    /// Optional absolute path to `ffprobe` executable (`MED-007`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ffprobe_bin: Option<String>,
    /// Optional absolute path to `remotion` renderer executable (`MED-007`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remotion_bin: Option<String>,
    /// Hard maximum job cost ceiling in micro-units (`MED-005`).
    #[serde(default = "default_media_max_cost_micros")]
    pub max_cost_micros: u64,
    /// Cost threshold above which `ApprovalProof` is required (`<= max_cost_micros`, `MED-005`).
    #[serde(default = "default_media_approval_threshold_micros")]
    pub require_approval_above_micros: u64,
}

/// Dual-tier A2A runtime profile (`PROF-001`, `ADR-060`).
#[derive(
    Debug,
    Default,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum A2aRuntimeProfile {
    /// Minimal single-node profile with fleet introspection forced off (default).
    #[default]
    Lite,
    /// Multi-node enterprise profile permitting explicit opt-in fleet introspection.
    Enterprise,
}

/// `[a2a.fleet_introspection]` opt-in `T0/T1` fleet discovery settings (`PROF-005`..`PROF-008`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct FleetIntrospectionConfig {
    /// Enable fleet introspection when `a2a.runtime_profile = "enterprise"` (default `false`).
    pub enabled: bool,
    /// Require verified mTLS peer cert or local Unix IPC peer credentials (default `true`).
    pub require_mtls_or_ipc: bool,
    /// Maximum branch trust tier exposed by fleet introspection (`T0` or `T1`; default `T1`).
    pub max_trust_tier: TrustTier,
    /// Maximum entries returned per fleet introspection query (`1..=4_096`, default `256`).
    pub max_entries: usize,
}

impl Default for FleetIntrospectionConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            require_mtls_or_ipc: true,
            max_trust_tier: TrustTier::T1,
            max_entries: default_max_fleet_entries(),
        }
    }
}

/// Optional top-level `[a2a]` runtime profile configuration (`PROF-001`..`PROF-008`, `ADR-060`).
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct A2aSectionConfig {
    /// Active A2A runtime profile (`lite` default or `enterprise`).
    pub runtime_profile: A2aRuntimeProfile,
    /// Opt-in `T0/T1` fleet introspection settings (always inactive under `lite`).
    #[serde(default)]
    pub fleet_introspection: FleetIntrospectionConfig,
}

impl A2aSectionConfig {
    /// Effective fleet introspection gate (`PROF-001`, `PROF-005`).
    #[must_use]
    pub const fn effective_fleet_introspection_enabled(&self) -> bool {
        matches!(self.runtime_profile, A2aRuntimeProfile::Enterprise)
            && self.fleet_introspection.enabled
    }

    /// Validates `[a2a]` profile and fleet introspection constraints (`PROF-006`).
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::Validation`] if `max_trust_tier == T2` or `max_entries` is out of range.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.fleet_introspection.max_trust_tier == TrustTier::T2 {
            return Err(ConfigError::Validation {
                field: "a2a.fleet_introspection.max_trust_tier",
                reason: "fleet introspection max_trust_tier must be T0 or T1 (T2 is forbidden, PROF-006)"
                    .to_owned(),
            });
        }
        crate::config::check_range(
            "a2a.fleet_introspection.max_entries",
            self.fleet_introspection.max_entries,
            1,
            4_096,
        )?;
        Ok(())
    }
}

pub(super) fn check_external_grammar_plugins(
    path: &str,
    plugins: &[ExternalGrammarPluginSpec],
) -> Result<(), ConfigError> {
    for (idx, plugin) in plugins.iter().enumerate() {
        let p = format!("{path}.external_grammar_plugins[{idx}]");
        if plugin.language.trim().is_empty()
            || plugin
                .language
                .chars()
                .any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(invalid(
                format!("{p}.language"),
                "must be a non-empty language identifier without whitespace or control chars (KGR-010)",
            ));
        }
        check_abs_binary_path(&format!("{p}.command"), &plugin.command)?;
        if !is_hex64(&plugin.sha256) {
            return Err(invalid(
                format!("{p}.sha256"),
                "external grammar plugin requires a 64-hex-character sha256 digest (KGR-010, SEC-061)",
            ));
        }
        check_safe_argv(&format!("{p}.args"), &plugin.args)?;
    }
    Ok(())
}

pub(super) fn check_lsp(path: &str, spec: &LspBranchSpec) -> Result<(), ConfigError> {
    check_safe_rel_dir(&format!("{path}.root_dir"), &spec.root_dir)?;
    if let Some(max_frame) = spec.max_frame_bytes
        && !(1_024..=MAX_LSP_FRAME_BYTES).contains(&max_frame)
    {
        return Err(invalid(
            format!("{path}.max_frame_bytes"),
            format!("must be within 1024..={MAX_LSP_FRAME_BYTES} (LSP-005)"),
        ));
    }
    if spec.idle_ttl_ms == Some(0) {
        return Err(invalid(format!("{path}.idle_ttl_ms"), "must be at least 1"));
    }
    if spec.request_timeout_ms == Some(0) {
        return Err(invalid(
            format!("{path}.request_timeout_ms"),
            "must be at least 1",
        ));
    }
    for (idx, srv) in spec.servers.iter().enumerate() {
        let sp = format!("{path}.servers[{idx}]");
        if srv.language.trim().is_empty()
            || srv
                .language
                .chars()
                .any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(invalid(
                format!("{sp}.language"),
                "must be a non-empty language identifier without whitespace or control chars",
            ));
        }
        check_abs_binary_path(&format!("{sp}.command"), &srv.command)?;
        match srv.sha256.as_deref() {
            Some(h) if !is_hex64(h) => {
                return Err(invalid(
                    format!("{sp}.sha256"),
                    "must be a 64-hex-character sha256 digest (LSP-003)",
                ));
            }
            None if !spec.allow_unpinned_dev => {
                return Err(invalid(
                    format!("{sp}.sha256"),
                    "LSP server requires pinned sha256 unless allow_unpinned_dev = true (LSP-003)",
                ));
            }
            _ => {}
        }
        check_safe_argv(&format!("{sp}.args"), &srv.args)?;
        if srv.idle_ttl_ms == Some(0) {
            return Err(invalid(format!("{sp}.idle_ttl_ms"), "must be at least 1"));
        }
        if srv.request_timeout_ms == Some(0) {
            return Err(invalid(
                format!("{sp}.request_timeout_ms"),
                "must be at least 1",
            ));
        }
        if srv.max_in_flight == Some(0) {
            return Err(invalid(format!("{sp}.max_in_flight"), "must be at least 1"));
        }
    }
    Ok(())
}

pub(super) fn check_docs(path: &str, spec: &DocsBranchSpec) -> Result<(), ConfigError> {
    check_safe_rel_dir(&format!("{path}.root_dir"), &spec.root_dir)?;
    if let Some(ref bin) = spec.libreoffice_bin {
        check_abs_binary_path(&format!("{path}.libreoffice_bin"), bin)?;
    }
    for (idx, g) in spec.denied_globs.iter().enumerate() {
        if g.trim().is_empty() || g.chars().any(char::is_control) {
            return Err(invalid(
                format!("{path}.denied_globs[{idx}]"),
                "must be a non-empty glob pattern without control chars (DOC-008)",
            ));
        }
    }
    for (idx, tag) in spec.denied_tags.iter().enumerate() {
        if tag.trim().is_empty() || tag.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(invalid(
                format!("{path}.denied_tags[{idx}]"),
                "must be a non-empty tag without whitespace or control chars (DOC-008)",
            ));
        }
    }
    if let Some(bytes) = spec.max_file_bytes
        && !(1..=MAX_DOCS_FILE_BYTES).contains(&bytes)
    {
        return Err(invalid(
            format!("{path}.max_file_bytes"),
            format!("must be within 1..={MAX_DOCS_FILE_BYTES} (DOC-007)"),
        ));
    }
    if let Some(ratio) = spec.max_zip_ratio
        && !(1..=MAX_DOCS_ZIP_RATIO).contains(&ratio)
    {
        return Err(invalid(
            format!("{path}.max_zip_ratio"),
            format!("must be within 1..={MAX_DOCS_ZIP_RATIO} (DOC-007)"),
        ));
    }
    Ok(())
}

pub(super) fn check_media(path: &str, spec: &MediaBranchSpec) -> Result<(), ConfigError> {
    check_safe_rel_dir(&format!("{path}.workspace_dir"), &spec.workspace_dir)?;
    if let Some(ref bin) = spec.ffmpeg_bin {
        check_abs_binary_path(&format!("{path}.ffmpeg_bin"), bin)?;
    }
    if let Some(ref bin) = spec.ffprobe_bin {
        check_abs_binary_path(&format!("{path}.ffprobe_bin"), bin)?;
    }
    if let Some(ref bin) = spec.remotion_bin {
        check_abs_binary_path(&format!("{path}.remotion_bin"), bin)?;
    }
    if spec.require_approval_above_micros > spec.max_cost_micros {
        return Err(invalid(
            format!("{path}.require_approval_above_micros"),
            "must be <= max_cost_micros (MED-005)",
        ));
    }
    Ok(())
}
