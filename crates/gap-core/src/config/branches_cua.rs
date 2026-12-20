//! Computer-use (`browser`, `computer`) branch configurations for `gap.toml`
//! (`spec/19-computer-use.md`, `CUA-001`..`CUA-011`, `CUA-016`, `INV-15`).

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::{
    BranchAuthSpec, ConfigError, check_auth, has_embedded_userinfo, invalid, is_loopback_url,
};

/// URL schemes unconditionally rejected for browser/computer targets and endpoints (`CUA-003`).
pub const CUA_FORBIDDEN_SCHEMES: &[&str] = &["file:", "javascript:", "data:", "chrome:", "about:"];

/// Default maximum actions permitted in a single browser or computer session (`CUA-010`).
pub const DEFAULT_CUA_MAX_ACTIONS_PER_SESSION: u32 = 100;

/// Hard upper bound on `max_actions_per_session` (`CUA-010`).
pub const MAX_CUA_MAX_ACTIONS_PER_SESSION: u32 = 10_000;

/// Default maximum screenshot payload size in bytes (`2 MiB`, `CUA-007`).
pub const DEFAULT_CUA_MAX_SCREENSHOT_BYTES: u32 = 2 * 1024 * 1024;

/// Hard upper bound on `max_screenshot_bytes` (`16 MiB`, `CUA-007`).
pub const MAX_CUA_MAX_SCREENSHOT_BYTES: u32 = 16 * 1024 * 1024;

/// Default per-session timeout in milliseconds (`30 s`, `CUA-010`).
pub const DEFAULT_CUA_SESSION_TIMEOUT_MS: u32 = 30_000;

/// Minimum per-session timeout in milliseconds (`1 s`, `CUA-010`).
pub const MIN_CUA_SESSION_TIMEOUT_MS: u32 = 1_000;

/// Maximum per-session timeout in milliseconds (`5 min`, `CUA-010`).
pub const MAX_CUA_SESSION_TIMEOUT_MS: u32 = 300_000;

/// Built-in secret-manager and interactive-shell denylist enforced regardless of config (`CUA-008`).
pub const DEFAULT_CUA_DENIED_APPS: &[&str] = &[
    "1password",
    "bitwarden",
    "keychain",
    "keepass",
    "keepassxc",
    "dashlane",
    "lastpass",
    "gnome-keyring",
    "kwallet",
    "bash",
    "sh",
    "zsh",
    "fish",
    "powershell",
    "pwsh",
    "cmd",
    "cmd.exe",
    "terminal",
    "iterm",
    "iterm2",
    "alacritty",
    "kitty",
    "wezterm",
];

const fn default_true() -> bool {
    true
}

const fn default_max_actions_per_session() -> u32 {
    DEFAULT_CUA_MAX_ACTIONS_PER_SESSION
}

const fn default_max_screenshot_bytes() -> u32 {
    DEFAULT_CUA_MAX_SCREENSHOT_BYTES
}

const fn default_session_timeout_ms() -> u32 {
    DEFAULT_CUA_SESSION_TIMEOUT_MS
}

fn default_denied_apps() -> Vec<String> {
    DEFAULT_CUA_DENIED_APPS
        .iter()
        .map(|s| (*s).to_owned())
        .collect()
}

/// Isolation boundary for computer-use and browser automation (`CUA-008`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CuaIsolationMode {
    /// Isolated container, virtual display, or sandboxed browser/desktop session (default).
    #[default]
    Sandboxed,
    /// Host local desktop session (requires explicit `allow_local_desktop = true`; forbidden in `prod`).
    LocalDesktop,
}

/// OS accessibility driver backend for `protocol = "computer"` (`CUA-009`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ComputerDriverKind {
    /// Sandboxed in-process/remote virtual accessibility driver (default).
    #[default]
    Sandboxed,
    /// macOS `AXUIElement` fixed-argv accessibility driver (`MacOsAxDriver`).
    MacOsAx,
    /// Linux `AT-SPI2` fixed-argv accessibility driver (`LinuxAtSpiDriver`).
    LinuxAtSpi,
    /// Windows UI Automation fixed-argv accessibility driver (`WindowsUiaDriver`).
    WindowsUia,
}

/// `[branches.browser]`: semantic-first Browser AXTree & W3C WebMCP branch (`CUA-001`..`CUA-007`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BrowserBranchSpec {
    /// Chrome DevTools Protocol endpoint (`ws://`, `wss://`, `http://`, or `https://`).
    pub cdp_endpoint: String,
    /// Optional `host[:port]` allowlist constraining browser egress (`CUA-003`).
    #[serde(default)]
    pub allowed_hosts: Vec<String>,
    /// Enable W3C WebMCP (`navigator.modelContext`) discovery and dispatch (`CUA-004`).
    #[serde(default = "default_true")]
    pub webmcp_enabled: bool,
    /// Allow opt-in bounded non-cacheable screenshot fallback (`CUA-007`).
    #[serde(default)]
    pub allow_screenshots: bool,
    /// Maximum screenshot payload size in bytes (`1..=16_777_216`, `CUA-007`).
    #[serde(default = "default_max_screenshot_bytes")]
    pub max_screenshot_bytes: u32,
    /// Maximum actions permitted per session (`1..=10_000`, `CUA-010`).
    #[serde(default = "default_max_actions_per_session")]
    pub max_actions_per_session: u32,
    /// Permit deterministic Set-of-Mark overlays anchored to AX node IDs (`CUA-007`).
    #[serde(default)]
    pub allow_set_of_mark: bool,
    /// Require `ApprovalProof` + `IdempotencyKey` on destructive actions (`CUA-006`).
    #[serde(default = "default_true")]
    pub require_approval_for_destructive: bool,
    /// Mask password/OTP/secure fields in snapshots and diffs (`CUA-005`).
    #[serde(default = "default_true")]
    pub mask_sensitive_fields: bool,
    /// Per-session deadline timeout in milliseconds (`1_000..=300_000`, `CUA-010`).
    #[serde(default = "default_session_timeout_ms")]
    pub session_timeout_ms: u32,
    /// Optional upstream authentication (`SecretRef` only, `INV-15`).
    #[serde(default)]
    pub auth: BranchAuthSpec,
}

/// `[branches.computer]`: sandboxed desktop accessibility branch (`CUA-001`..`CUA-010`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ComputerBranchSpec {
    /// Execution isolation mode (`sandboxed` default; `local_desktop` forbidden in `prod`).
    #[serde(default)]
    pub isolation: CuaIsolationMode,
    /// Platform accessibility driver backend (`CUA-009`).
    #[serde(default)]
    pub driver: ComputerDriverKind,
    /// Explicit opt-in required whenever `isolation = "local_desktop"` (`CUA-008`).
    #[serde(default)]
    pub allow_local_desktop: bool,
    /// Mandatory non-empty application allowlist (`CUA-008`).
    pub allowed_apps: Vec<String>,
    /// Additional denied applications merged with [`DEFAULT_CUA_DENIED_APPS`] (`CUA-008`).
    #[serde(default = "default_denied_apps")]
    pub denied_apps: Vec<String>,
    /// Optional sandbox control endpoint (`ws://`, `wss://`, `http://`, or `https://`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox_endpoint: Option<String>,
    /// Allow opt-in bounded non-cacheable screenshot fallback (`CUA-007`).
    #[serde(default)]
    pub allow_screenshots: bool,
    /// Maximum screenshot payload size in bytes (`1..=16_777_216`, `CUA-007`).
    #[serde(default = "default_max_screenshot_bytes")]
    pub max_screenshot_bytes: u32,
    /// Maximum actions permitted per session (`1..=10_000`, `CUA-010`).
    #[serde(default = "default_max_actions_per_session")]
    pub max_actions_per_session: u32,
    /// Permit deterministic Set-of-Mark overlays anchored to AX node IDs (`CUA-007`).
    #[serde(default)]
    pub allow_set_of_mark: bool,
    /// Require `ApprovalProof` + `IdempotencyKey` on destructive actions (`CUA-006`).
    #[serde(default = "default_true")]
    pub require_approval_for_destructive: bool,
    /// Mask password/OTP/secure fields in snapshots and diffs (`CUA-005`).
    #[serde(default = "default_true")]
    pub mask_sensitive_fields: bool,
    /// Per-session deadline timeout in milliseconds (`1_000..=300_000`, `CUA-010`).
    #[serde(default = "default_session_timeout_ms")]
    pub session_timeout_ms: u32,
    /// Optional upstream authentication (`SecretRef` only, `INV-15`).
    #[serde(default)]
    pub auth: BranchAuthSpec,
}

/// Returns `true` if `value` starts with any scheme in [`CUA_FORBIDDEN_SCHEMES`] (ASCII case-insensitive).
#[must_use]
pub fn has_forbidden_cua_scheme(value: &str) -> bool {
    let lower = value.trim().to_ascii_lowercase();
    CUA_FORBIDDEN_SCHEMES.iter().any(|s| lower.starts_with(s))
}

const APP_SUFFIXES: &[&str] = &[".app", ".exe", ".com", ".bat", ".cmd", ".sh"];

fn strip_app_suffixes(mut token: &str) -> &str {
    loop {
        let mut stripped_any = false;
        for suffix in APP_SUFFIXES {
            if let Some(rest) = token.strip_suffix(suffix) {
                token = rest;
                stripped_any = true;
                break;
            }
        }
        if !stripped_any {
            return token;
        }
    }
}

fn is_cua_control_url(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    let rest = lower
        .strip_prefix("ws://")
        .or_else(|| lower.strip_prefix("wss://"))
        .or_else(|| lower.strip_prefix("http://"))
        .or_else(|| lower.strip_prefix("https://"));
    rest.is_some_and(|r| {
        if r.is_empty()
            || r.starts_with('/')
            || r.chars().any(|c| c.is_whitespace() || c.is_control())
        {
            return false;
        }
        let authority = r.split(['/', '?', '#']).next().unwrap_or("");
        let host = if let Some(bracketed) = authority.strip_prefix('[') {
            bracketed.split(']').next().unwrap_or("")
        } else {
            authority.split(':').next().unwrap_or("")
        };
        !host.is_empty()
    })
}

pub(crate) fn is_remote_cleartext_cua_url(url: &str) -> bool {
    let is_cleartext = url
        .get(..5)
        .is_some_and(|p| p.eq_ignore_ascii_case("ws://"))
        || url
            .get(..7)
            .is_some_and(|p| p.eq_ignore_ascii_case("http://"));
    is_cleartext && !is_loopback_url(url)
}

fn normalize_app_token(raw: &str) -> String {
    let trimmed = raw.trim().to_ascii_lowercase();
    let cleaned = trimmed.trim_end_matches(['/', '\\']);
    let base = cleaned.rsplit(['/', '\\']).next().unwrap_or(cleaned);
    strip_app_suffixes(base).to_owned()
}

fn normalized_app_segments(raw: &str) -> Vec<String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    let cleaned = trimmed.trim_end_matches(['/', '\\']);
    cleaned
        .split(['/', '\\'])
        .map(strip_app_suffixes)
        .filter(|seg| !seg.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

fn check_cua_bounds(
    path: &str,
    max_actions_per_session: u32,
    max_screenshot_bytes: u32,
    session_timeout_ms: u32,
) -> Result<(), ConfigError> {
    if !(1..=MAX_CUA_MAX_ACTIONS_PER_SESSION).contains(&max_actions_per_session) {
        return Err(invalid(
            format!("{path}.max_actions_per_session"),
            format!("must be within 1..={MAX_CUA_MAX_ACTIONS_PER_SESSION} (CUA-010)"),
        ));
    }
    if !(1..=MAX_CUA_MAX_SCREENSHOT_BYTES).contains(&max_screenshot_bytes) {
        return Err(invalid(
            format!("{path}.max_screenshot_bytes"),
            format!("must be within 1..={MAX_CUA_MAX_SCREENSHOT_BYTES} (CUA-007)"),
        ));
    }
    if !(MIN_CUA_SESSION_TIMEOUT_MS..=MAX_CUA_SESSION_TIMEOUT_MS).contains(&session_timeout_ms) {
        return Err(invalid(
            format!("{path}.session_timeout_ms"),
            format!(
                "must be within {MIN_CUA_SESSION_TIMEOUT_MS}..={MAX_CUA_SESSION_TIMEOUT_MS} (CUA-010)"
            ),
        ));
    }
    Ok(())
}

fn check_cua_url(field_path: &str, url: &str) -> Result<(), ConfigError> {
    if has_forbidden_cua_scheme(url) {
        return Err(invalid(
            field_path,
            "URL scheme is forbidden for computer-use branches (CUA-003)",
        ));
    }
    if !is_cua_control_url(url) || has_embedded_userinfo(url) {
        return Err(invalid(
            field_path,
            "must be a ws://, wss://, http://, or https:// URL without embedded credentials (CUA-003, INV-15)",
        ));
    }
    Ok(())
}

pub(super) fn check_browser(path: &str, spec: &BrowserBranchSpec) -> Result<(), ConfigError> {
    check_cua_url(&format!("{path}.cdp_endpoint"), &spec.cdp_endpoint)?;
    for (i, host) in spec.allowed_hosts.iter().enumerate() {
        let trimmed = host.trim();
        if trimmed.is_empty() || trimmed.chars().any(char::is_whitespace) {
            return Err(invalid(
                format!("{path}.allowed_hosts[{i}]"),
                "must be a non-empty host[:port] value without whitespace (CUA-003)",
            ));
        }
        if has_forbidden_cua_scheme(trimmed) || trimmed.contains("://") {
            return Err(invalid(
                format!("{path}.allowed_hosts[{i}]"),
                "allowed_hosts entries must be host[:port] values without a URL scheme (CUA-003)",
            ));
        }
    }
    check_cua_bounds(
        path,
        spec.max_actions_per_session,
        spec.max_screenshot_bytes,
        spec.session_timeout_ms,
    )?;
    check_auth(&format!("{path}.auth"), &spec.auth)?;
    Ok(())
}

pub(super) fn check_computer(path: &str, spec: &ComputerBranchSpec) -> Result<(), ConfigError> {
    if spec.isolation == CuaIsolationMode::LocalDesktop && !spec.allow_local_desktop {
        return Err(invalid(
            format!("{path}.allow_local_desktop"),
            "isolation = \"local_desktop\" requires allow_local_desktop = true (CUA-008)",
        ));
    }
    if spec.allowed_apps.is_empty() {
        return Err(invalid(
            format!("{path}.allowed_apps"),
            "allowed_apps must be non-empty for protocol = \"computer\" (CUA-008)",
        ));
    }
    let mut denied: std::collections::BTreeSet<String> = DEFAULT_CUA_DENIED_APPS
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    for (i, app) in spec.denied_apps.iter().enumerate() {
        let trimmed = app.trim();
        let norm = normalize_app_token(trimmed);
        if trimmed.is_empty() || trimmed.contains('\0') || norm.is_empty() {
            return Err(invalid(
                format!("{path}.denied_apps[{i}]"),
                "must be a non-empty application identifier (CUA-008)",
            ));
        }
        denied.insert(norm);
    }
    for (i, app) in spec.allowed_apps.iter().enumerate() {
        let trimmed = app.trim();
        if trimmed.is_empty()
            || trimmed.contains('\0')
            || trimmed.chars().any(char::is_control)
            || trimmed.contains("..")
        {
            return Err(invalid(
                format!("{path}.allowed_apps[{i}]"),
                "must be a non-empty application identifier without control chars or `..` (CUA-008)",
            ));
        }
        let norm = normalize_app_token(trimmed);
        let segments = normalized_app_segments(trimmed);
        if norm.is_empty() || segments.is_empty() {
            return Err(invalid(
                format!("{path}.allowed_apps[{i}]"),
                "normalized application identifier must be non-empty (CUA-008)",
            ));
        }
        if let Some(blocked) = segments.iter().find(|seg| denied.contains(seg.as_str())) {
            return Err(invalid(
                format!("{path}.allowed_apps[{i}]"),
                format!(
                    "application `{blocked}` is denied by secret-manager/shell or denied_apps policy (CUA-008)"
                ),
            ));
        }
    }
    if let Some(ep) = &spec.sandbox_endpoint {
        check_cua_url(&format!("{path}.sandbox_endpoint"), ep)?;
    }
    check_cua_bounds(
        path,
        spec.max_actions_per_session,
        spec.max_screenshot_bytes,
        spec.session_timeout_ms,
    )?;
    check_auth(&format!("{path}.auth"), &spec.auth)?;
    Ok(())
}
