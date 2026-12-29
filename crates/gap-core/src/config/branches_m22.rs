//! M22 branch and runtime profile configurations (`[branches.lsp]`, `[branches.docs]`,
//! `[branches.media]`, `[a2a]`, `RetrievalMode`, `ExternalGrammarPluginSpec`)
//! (`spec/21-agent-profiles.md`, `spec/22-knowledge-graph.md`, `spec/23-media-artifacts.md`,
//! `ADR-060`..`ADR-064`).

use std::collections::BTreeSet;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::{
    BranchAuthSpec, ConfigError, SecretRef, check_auth, has_embedded_userinfo, invalid,
    is_cleartext_http_url, is_hex64, is_http_url, is_loopback_url,
};
use crate::snapshot::TrustTier;
use crate::transport_mode::{EndpointScheme, EndpointUri};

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

const fn default_wasm_max_fuel() -> u64 {
    50_000_000
}

const fn default_wasm_max_memory_bytes() -> u64 {
    16_777_216
}

/// Minimum allowed fuel budget for `WasmGrammarPluginSpec` (`KGR-015`).
pub const MIN_WASM_GRAMMAR_FUEL: u64 = 1_000;

/// Maximum allowed fuel budget for `WasmGrammarPluginSpec` (`KGR-015`).
pub const MAX_WASM_GRAMMAR_FUEL: u64 = 500_000_000;

/// Minimum allowed linear-memory limit for `WasmGrammarPluginSpec` (`64 KiB`, `KGR-015`).
pub const MIN_WASM_GRAMMAR_MEMORY_BYTES: u64 = 65_536;

/// Maximum allowed linear-memory limit for `WasmGrammarPluginSpec` (`128 MiB`, `KGR-015`).
pub const MAX_WASM_GRAMMAR_MEMORY_BYTES: u64 = 134_217_728;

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

/// Pinned opt-in pure-compute WASM grammar plugin (`gap_wasm_grammar_v1`, `KGR-014`..`KGR-016`, `ADR-067`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WasmGrammarPluginSpec {
    /// Language slug handled by this WASM grammar module.
    pub language: String,
    /// Absolute canonical non-symlink path to the `.wasm` module (`<= 32 MiB`).
    pub module_path: String,
    /// Pinned 64-hex-character `sha256` digest verified before compilation.
    pub sha256: String,
    /// Deterministic fuel cap (`1_000..=500_000_000`, default `50_000_000`).
    #[serde(default = "default_wasm_max_fuel")]
    pub max_fuel: u64,
    /// Linear memory cap in bytes (`65_536..=134_217_728`, default `16_777_216`).
    #[serde(default = "default_wasm_max_memory_bytes")]
    pub max_memory_bytes: u64,
    /// Optional wall-clock execution timeout hint in milliseconds (`>= 1`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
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

/// Optional live desktop LibreOffice `.oxt` UNO bridge configuration (`DOC-013`..`DOC-015`, `ADR-065`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LibreOfficeUnoConfigSpec {
    /// Strictly `unix:///abs/path.sock` or loopback HTTP (`127.0.0.1`, `[::1]`, `localhost`).
    pub endpoint: String,
    /// Secret reference supplying the `X-GAP-UNO-Token` credential (`INV-15`).
    pub auth_secret: SecretRef,
    /// Explicit opt-in for live mutating edits (also requires `allow_office_write = true`, default `false`).
    #[serde(default)]
    pub allow_live_write: bool,
    /// Optional per-request timeout in milliseconds (`>= 1`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
    /// Explicit opt-in required when `endpoint` uses loopback `http://`.
    #[serde(default)]
    pub allow_loopback_http: bool,
}

/// Supported AI video/film generation provider wire protocols (`MED-009`, `ADR-066`).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum MediaProviderKind {
    /// Self-hosted ComfyUI HTTP API (`/prompt`, `/history/{id}`, `/interrupt`, `/view`).
    Comfyui,
    /// Google Veo long-running video generation API.
    Veo,
    /// Kling text-to-video API.
    Kling,
    /// OmniStudio render-job API.
    Omnistudio,
}

/// Configured generative video/film provider entry under `[branches.media].providers` (`MED-009`..`MED-014`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MediaProviderSpec {
    /// Unique provider slug inside the media branch.
    pub id: String,
    /// Wire protocol implementation.
    pub kind: MediaProviderKind,
    /// Base HTTP(S) URL without embedded credentials (`https://` required unless `allow_loopback = true` on loopback).
    pub endpoint: String,
    /// Outbound provider authentication (`SecretRef` only; caller bearer tokens are never forwarded).
    #[serde(default)]
    pub auth: BranchAuthSpec,
    /// Permit cleartext `http://` strictly on loopback addresses (`127.0.0.1`, `[::1]`, `localhost`).
    #[serde(default)]
    pub allow_loopback: bool,
    /// Explicit outbound egress allow-list (`SEC-075`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub egress_allow: Vec<String>,
    /// Optional per-request HTTP timeout in milliseconds (`>= 1`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
    /// Optional polling interval in milliseconds (`>= 1`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub poll_interval_ms: Option<u64>,
    /// Optional maximum poll attempts per job (`>= 1`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_poll_attempts: Option<u32>,
    /// Deterministic estimated cost per rendered second in micro-units (`MED-011`).
    #[serde(default)]
    pub cost_per_second_micros: u64,
    /// Optional TLS CA certificate secret reference (`INV-15`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_ca_secret: Option<SecretRef>,
    /// Optional mTLS client certificate secret reference (`INV-15`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_cert_secret: Option<SecretRef>,
    /// Optional mTLS client private key secret reference (`INV-15`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_key_secret: Option<SecretRef>,
}

/// `[branches.docs]`: universal vectorless docs, Obsidian, 2-tier PDF & Office branch (`DOC-001`..`DOC-016`).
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
    /// Optional live desktop LibreOffice UNO bridge (`.oxt`) connection (`DOC-013`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uno_bridge: Option<LibreOfficeUnoConfigSpec>,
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

/// `[branches.media]`: `ArtifactRef`, resumable media jobs, and cost-capped timeline branch (`MED-001`..`MED-014`).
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
    /// Optional pluggable AI video/film generation providers (`MED-009`..`MED-014`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub providers: Vec<MediaProviderSpec>,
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

pub(super) fn check_wasm_grammar_plugins(
    path: &str,
    plugins: &[WasmGrammarPluginSpec],
) -> Result<(), ConfigError> {
    for (idx, plugin) in plugins.iter().enumerate() {
        let p = format!("{path}.wasm_grammar_plugins[{idx}]");
        if plugin.language.trim().is_empty()
            || plugin
                .language
                .chars()
                .any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(invalid(
                format!("{p}.language"),
                "must be a non-empty language identifier without whitespace or control chars (KGR-014)",
            ));
        }
        check_abs_binary_path(&format!("{p}.module_path"), &plugin.module_path)?;
        if !is_hex64(&plugin.sha256) {
            return Err(invalid(
                format!("{p}.sha256"),
                "WASM grammar plugin requires a 64-hex-character sha256 digest (KGR-015)",
            ));
        }
        if !(MIN_WASM_GRAMMAR_FUEL..=MAX_WASM_GRAMMAR_FUEL).contains(&plugin.max_fuel) {
            return Err(invalid(
                format!("{p}.max_fuel"),
                format!(
                    "must be within {MIN_WASM_GRAMMAR_FUEL}..={MAX_WASM_GRAMMAR_FUEL} (KGR-015)"
                ),
            ));
        }
        if !(MIN_WASM_GRAMMAR_MEMORY_BYTES..=MAX_WASM_GRAMMAR_MEMORY_BYTES)
            .contains(&plugin.max_memory_bytes)
        {
            return Err(invalid(
                format!("{p}.max_memory_bytes"),
                format!(
                    "must be within {MIN_WASM_GRAMMAR_MEMORY_BYTES}..={MAX_WASM_GRAMMAR_MEMORY_BYTES} (KGR-015)"
                ),
            ));
        }
        if plugin.timeout_ms == Some(0) {
            return Err(invalid(format!("{p}.timeout_ms"), "must be at least 1"));
        }
    }
    Ok(())
}

fn check_uno_bridge(path: &str, spec: &LibreOfficeUnoConfigSpec) -> Result<(), ConfigError> {
    let ep = spec.endpoint.trim();
    if ep.is_empty() || ep.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(invalid(
            format!("{path}.endpoint"),
            "must be a non-empty unix:///abs/path.sock or loopback http:// URL (DOC-013)",
        ));
    }
    if ep.starts_with("unix://") {
        let parsed = EndpointUri::parse(ep)
            .map_err(|err| invalid(format!("{path}.endpoint"), err.reason))?;
        if parsed.scheme() != EndpointScheme::Unix
            || parsed
                .path()
                .is_none_or(|p| !p.starts_with('/') || p.contains(".."))
        {
            return Err(invalid(
                format!("{path}.endpoint"),
                "unix UNO endpoint requires normalized unix:///abs/path.sock (DOC-013)",
            ));
        }
    } else if is_cleartext_http_url(ep) {
        if has_embedded_userinfo(ep) {
            return Err(invalid(
                format!("{path}.endpoint"),
                "UNO endpoint must not embed credentials/userinfo (INV-15, DOC-013)",
            ));
        }
        if !spec.allow_loopback_http || !is_loopback_url(ep) {
            return Err(invalid(
                format!("{path}.endpoint"),
                "HTTP UNO endpoint must target loopback (127.0.0.1, [::1], or localhost) with allow_loopback_http = true (DOC-013)",
            ));
        }
    } else {
        return Err(invalid(
            format!("{path}.endpoint"),
            "UNO endpoint must use unix:///abs/path.sock or loopback http:// (DOC-013)",
        ));
    }
    if spec.timeout_ms == Some(0) {
        return Err(invalid(format!("{path}.timeout_ms"), "must be at least 1"));
    }
    Ok(())
}

fn check_media_providers(path: &str, providers: &[MediaProviderSpec]) -> Result<(), ConfigError> {
    let mut seen_ids = BTreeSet::new();
    for (idx, prov) in providers.iter().enumerate() {
        let pp = format!("{path}.providers[{idx}]");
        let id_ok = !prov.id.is_empty()
            && prov.id.len() <= 64
            && prov.id != "."
            && prov.id != ".."
            && prov
                .id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'));
        if !id_ok {
            return Err(invalid(
                format!("{pp}.id"),
                "must be 1..=64 characters of [A-Za-z0-9_.-] (MED-009)",
            ));
        }
        if !seen_ids.insert(prov.id.as_str()) {
            return Err(invalid(
                format!("{pp}.id"),
                "duplicate media provider id (MED-009)",
            ));
        }
        if !is_http_url(&prov.endpoint) || has_embedded_userinfo(&prov.endpoint) {
            return Err(invalid(
                format!("{pp}.endpoint"),
                "must be an http:// or https:// URL without embedded credentials (INV-15, MED-010)",
            ));
        }
        if is_cleartext_http_url(&prov.endpoint)
            && (!prov.allow_loopback || !is_loopback_url(&prov.endpoint))
        {
            return Err(invalid(
                format!("{pp}.endpoint"),
                "non-loopback media provider endpoints require https:// (cleartext http:// requires allow_loopback = true on loopback, MED-010)",
            ));
        }
        for (eidx, entry) in prov.egress_allow.iter().enumerate() {
            if entry.trim().is_empty() || entry.chars().any(char::is_whitespace) {
                return Err(invalid(
                    format!("{pp}.egress_allow[{eidx}]"),
                    "egress_allow entries must be non-empty host[:port] values without whitespace",
                ));
            }
        }
        if prov.timeout_ms == Some(0) {
            return Err(invalid(format!("{pp}.timeout_ms"), "must be at least 1"));
        }
        if prov.poll_interval_ms == Some(0) {
            return Err(invalid(
                format!("{pp}.poll_interval_ms"),
                "must be at least 1",
            ));
        }
        if prov.max_poll_attempts == Some(0) {
            return Err(invalid(
                format!("{pp}.max_poll_attempts"),
                "must be at least 1",
            ));
        }
        if prov.tls_cert_secret.is_some() != prov.tls_key_secret.is_some() {
            return Err(invalid(
                format!("{pp}.tls_cert_secret"),
                "tls_cert_secret and tls_key_secret must either both be set or both omitted (INV-15, MED-010)",
            ));
        }
        check_auth(&pp, &prov.auth)?;
    }
    Ok(())
}

pub(super) fn check_docs(path: &str, spec: &DocsBranchSpec) -> Result<(), ConfigError> {
    check_safe_rel_dir(&format!("{path}.root_dir"), &spec.root_dir)?;
    if let Some(ref bin) = spec.libreoffice_bin {
        check_abs_binary_path(&format!("{path}.libreoffice_bin"), bin)?;
    }
    if let Some(ref uno) = spec.uno_bridge {
        check_uno_bridge(&format!("{path}.uno_bridge"), uno)?;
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
    check_media_providers(path, &spec.providers)?;
    Ok(())
}
