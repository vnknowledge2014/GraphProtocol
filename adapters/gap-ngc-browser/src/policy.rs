//! Security policy, egress checks, secret isolation, destructive gates, spotlighting, screenshots,
//! diffing, and cooperative cancellation guards for `gap-ngc-browser` (`CUA-002`..`CUA-014`).

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::Duration;

use gap_core::config::{
    BrowserBranchSpec, MAX_CUA_MAX_SCREENSHOT_BYTES, SecretRef, has_forbidden_cua_scheme,
};
use gap_core::error::{NgcErrorCode, NgcErrorInfo};
use gap_core::ids::IdempotencyKey;
use gap_net::TlsClientConfig;
use gap_proto::ngc::v1::ApprovalProof;
use gap_sec::crypto::{Ed25519VerifyingKey, base64url_decode, blake3_hash, hex_encode};
use gap_sec::egress::{EgressGuard, EgressPolicy, PinnedEndpoint, parse_target_url};
use gap_sec::vault::{Redactor, SecretString, Vault};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

/// Domain-separation prefix matching `gap-ngc-olap` and gateway `ApprovalProof` signing.
const APPROVAL_PROOF_DOMAIN: &[u8] = b"gap-approval-v1";

/// Placeholder inserted into masked sensitive UI input values (`CUA-005`).
pub const MASKED_FIELD_VALUE: &str = "[MASKED]";

/// Typed adapter errors mapped to [`NgcErrorInfo`] without leaking secret values (`INV-15`).
#[derive(Debug, Error)]
pub enum CuaError {
    /// Forbidden URL scheme, embedded credentials, or malformed URL (`CUA-003`).
    #[error("forbidden or invalid URL: {0}")]
    ForbiddenUrl(String),
    /// Target host rejected by `allowed_hosts` allowlist (`CUA-003`).
    #[error("host `{0}` is not in allowed_hosts")]
    HostNotAllowed(String),
    /// Outbound egress check failed (`CUA-003`, `SEC-075`).
    #[error("egress policy rejected target: {0}")]
    EgressDenied(String),
    /// WebMCP disabled or blocked by `Permissions-Policy: tools=()` (`CUA-004`).
    #[error("WebMCP blocked: {0}")]
    WebMcpDenied(String),
    /// Invalid or unresolvable `SecretRef` (`CUA-005`, `INV-15`).
    #[error("secret reference rejected: {0}")]
    SecretError(String),
    /// Destructive action or Rule-of-Two escalation lacked valid approval (`CUA-006`).
    #[error("approval required: {0}")]
    ApprovalRequired(String),
    /// Screenshot disabled or exceeds configured byte cap (`CUA-007`).
    #[error("screenshot policy violation: {0}")]
    ScreenshotDenied(String),
    /// Cooperative `KillSwitch` or caller cancellation triggered (`CUA-010`).
    #[error("cancelled: {0}")]
    Cancelled(String),
    /// `max_actions_per_session` exhausted (`CUA-010`).
    #[error("session action budget exhausted ({limit})")]
    ActionBudgetExhausted {
        /// Configured cap.
        limit: u32,
    },
    /// Operation deadline exceeded (`CUA-010`).
    #[error("operation deadline exceeded")]
    DeadlineExceeded,
    /// Invalid macro trace or forbidden secret literal (`CUA-012`).
    #[error("invalid macro trace: {0}")]
    InvalidMacro(String),
    /// WebSocket frame exceeded cap or violated RFC 6455.
    #[error("CDP WebSocket protocol error: {0}")]
    Protocol(String),
    /// Invalid caller input.
    #[error("invalid argument: {0}")]
    InvalidArgument(String),
    /// Driver or transport failure.
    #[error("browser driver unavailable: {0}")]
    Transport(String),
    /// Requested node or tool not found.
    #[error("not found: {0}")]
    NotFound(String),
}

impl CuaError {
    /// Converts this error into a redacted [`NgcErrorInfo`] (`INV-15`).
    #[must_use]
    pub fn into_ngc_redacted(self, redactor: &Redactor) -> NgcErrorInfo {
        let code = match &self {
            Self::ForbiddenUrl(_)
            | Self::HostNotAllowed(_)
            | Self::EgressDenied(_)
            | Self::WebMcpDenied(_)
            | Self::ApprovalRequired(_)
            | Self::ScreenshotDenied(_) => NgcErrorCode::PermissionDenied,
            Self::SecretError(_) | Self::InvalidMacro(_) | Self::InvalidArgument(_) => {
                NgcErrorCode::InvalidArgument
            }
            Self::Cancelled(_) => NgcErrorCode::Cancelled,
            Self::ActionBudgetExhausted { .. } => NgcErrorCode::ResourceExhausted,
            Self::DeadlineExceeded => NgcErrorCode::DeadlineExceeded,
            Self::NotFound(_) => NgcErrorCode::NotFound,
            Self::Protocol(_) | Self::Transport(_) => NgcErrorCode::Unavailable,
        };
        NgcErrorInfo::new(code, redactor.redact_error_message(&self.to_string()))
    }
}

/// Normalized bounding box with coordinates clamped to `[0..=1000]` (`CUA-007`, `CUA-013`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoundsNorm {
    /// Normalized left coordinate (`0..=1000`).
    pub x: u16,
    /// Normalized top coordinate (`0..=1000`).
    pub y: u16,
    /// Normalized width (`0..=1000`).
    pub width: u16,
    /// Normalized height (`0..=1000`).
    pub height: u16,
}

/// Normalizes viewport-pixel bounds into `[0..=1000]` coordinates (`CUA-007`, `CUA-013`).
#[must_use]
pub fn normalize_bounds(
    x: f64,
    y: f64,
    width: f64,
    height: f64,
    viewport_width: f64,
    viewport_height: f64,
) -> BoundsNorm {
    let vw = if viewport_width > 0.0 {
        viewport_width
    } else {
        1.0
    };
    let vh = if viewport_height > 0.0 {
        viewport_height
    } else {
        1.0
    };
    BoundsNorm {
        x: clamp_norm(x / vw),
        y: clamp_norm(y / vh),
        width: clamp_norm(width / vw),
        height: clamp_norm(height / vh),
    }
}

fn clamp_norm(ratio: f64) -> u16 {
    if !ratio.is_finite() || ratio <= 0.0 {
        return 0;
    }
    if ratio >= 1.0 {
        return 1000;
    }
    let scaled = (ratio * 1000.0).round();
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    {
        scaled.clamp(0.0, 1000.0) as u16
    }
}

/// Semantic accessibility tree node (`CUA-001`, `CUA-005`, `CUA-013`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AxNode {
    /// Stable node handle used for actions, diffing, and Set-of-Mark overlays.
    pub node_id: String,
    /// Optional parent node handle.
    pub parent_id: Option<String>,
    /// Accessibility role (e.g. `"button"`, `"textbox"`, `"link"`).
    pub role: String,
    /// Accessible name (untrusted; spotlighted before returning).
    pub name: String,
    /// Current control value (masked when `sensitive == true`).
    pub value: Option<String>,
    /// Accessible description (untrusted; spotlighted before returning).
    pub description: Option<String>,
    /// HTML input `type` attribute when applicable (e.g. `"password"`).
    pub input_type: Option<String>,
    /// HTML `autocomplete` token when applicable (e.g. `"one-time-code"`).
    pub autocomplete: Option<String>,
    /// Normalized `[0..=1000]` bounding box.
    pub bounds: BoundsNorm,
    /// `true` for password, OTP, PIN, or secure text fields (`CUA-005`).
    pub sensitive: bool,
    /// `true` for interactive elements eligible for Set-of-Mark overlay.
    pub interactive: bool,
}

/// Semantic accessibility snapshot (`CUA-001`, `CUA-013`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AxSnapshot {
    /// Snapshot identifier generated by driver or adapter.
    pub snapshot_id: String,
    /// Active page URL.
    pub url: String,
    /// Active page title (untrusted; spotlighted before returning).
    pub title: String,
    /// Viewport width in CSS pixels.
    pub viewport_width: u32,
    /// Viewport height in CSS pixels.
    pub viewport_height: u32,
    /// Flattened accessibility tree nodes.
    pub nodes: Vec<AxNode>,
}

/// Compact incremental accessibility tree diff keyed by stable `node_id` (`CUA-013`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AxDiff {
    /// Base snapshot identifier.
    pub base_snapshot_id: String,
    /// Next snapshot identifier.
    pub next_snapshot_id: String,
    /// Newly added nodes.
    pub added: Vec<AxNode>,
    /// Existing nodes whose fields changed.
    pub updated: Vec<AxNode>,
    /// Node IDs removed since `base_snapshot_id`.
    pub removed: Vec<String>,
}

/// Computes a deterministic incremental diff between two sanitized [`AxSnapshot`]s (`CUA-013`).
#[must_use]
pub fn compute_ax_diff(prev: &AxSnapshot, next: &AxSnapshot) -> AxDiff {
    let prev_map: BTreeMap<&str, &AxNode> =
        prev.nodes.iter().map(|n| (n.node_id.as_str(), n)).collect();
    let next_map: BTreeMap<&str, &AxNode> =
        next.nodes.iter().map(|n| (n.node_id.as_str(), n)).collect();

    let mut added = Vec::new();
    let mut updated = Vec::new();
    for (&id, &node) in &next_map {
        match prev_map.get(id) {
            None => added.push(node.clone()),
            Some(&old) if old != node => updated.push(node.clone()),
            Some(_) => {}
        }
    }
    let removed = prev_map
        .keys()
        .filter(|id| !next_map.contains_key(*id))
        .map(|id| (*id).to_owned())
        .collect();

    AxDiff {
        base_snapshot_id: prev.snapshot_id.clone(),
        next_snapshot_id: next.snapshot_id.clone(),
        added,
        updated,
        removed,
    }
}

/// Deterministic Set-of-Mark annotation anchored to a pinned semantic AX node (`CUA-007`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetOfMarkOverlay {
    /// Deterministic 1-based mark label index.
    pub mark_id: u32,
    /// Pinned semantic AX node ID.
    pub node_id: String,
    /// Accessibility role.
    pub role: String,
    /// Normalized `[0..=1000]` bounding box.
    pub bounds: BoundsNorm,
}

/// Derives deterministic Set-of-Mark overlays sorted by `node_id` without mutating page state (`CUA-007`).
#[must_use]
pub fn derive_set_of_mark(snapshot: &AxSnapshot) -> Vec<SetOfMarkOverlay> {
    let mut candidates: Vec<&AxNode> = snapshot.nodes.iter().filter(|n| n.interactive).collect();
    candidates.sort_by(|a, b| a.node_id.cmp(&b.node_id));
    candidates
        .into_iter()
        .enumerate()
        .map(|(idx, node)| SetOfMarkOverlay {
            mark_id: u32::try_from(idx + 1).unwrap_or(u32::MAX),
            node_id: node.node_id.clone(),
            role: node.role.clone(),
            bounds: node.bounds,
        })
        .collect()
}

/// Bounded, non-cacheable screenshot payload (`CUA-007`, `CUA-014`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScreenshotResult {
    /// MIME type (e.g. `"image/png"`).
    pub media_type: String,
    /// Base64-encoded image bytes.
    pub data_base64: String,
    /// Raw byte length verified against `max_screenshot_bytes`.
    pub byte_len: usize,
    /// BLAKE3 hex content digest over raw image bytes.
    pub blake3_digest: String,
    /// Viewport width in pixels.
    pub width: u32,
    /// Viewport height in pixels.
    pub height: u32,
    /// Normalized coordinate space ceiling (`[0..1000]`).
    pub coord_space_max: u16,
    /// Always `false` (`CUA-007`, `CUA-014`).
    pub cacheable: bool,
    /// Always `"no-store"` (`CUA-007`, `CUA-014`).
    pub cache_control: String,
    /// Optional deterministic Set-of-Mark annotations (`allow_set_of_mark = true`).
    pub marks: Vec<SetOfMarkOverlay>,
}

/// Rule-of-Two escalation details attached when `T2` content meets state-changing action (`CUA-006`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleOfTwoEscalation {
    /// Always `true` for `T2` browser content (`Flag A`).
    pub untrusted_content: bool,
    /// `true` when the action mutates state or causes external egress (`Flag C`).
    pub state_changing_or_egress: bool,
    /// `true` when the caller must hold explicit human approval before executing.
    pub requires_approval: bool,
    /// `true` indicating untrusted data may influence a state-changing call (`FLOW-008`).
    pub tainted_dataflow: bool,
}

/// Escapes case-insensitive `<gap:untrusted` and `</gap:untrusted` delimiters (`SEC-083`, `CUA-002`).
#[must_use]
pub fn escape_spotlight_tags(raw: &str) -> String {
    const OPEN_PREFIX: &[u8] = b"<gap:untrusted";
    const CLOSE_PREFIX: &[u8] = b"</gap:untrusted";

    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut cursor = 0_usize;
    let mut last_flushed = 0_usize;

    while cursor < bytes.len() {
        if bytes[cursor] == b'<' {
            let tail = &bytes[cursor..];
            let matches_open = tail.len() >= OPEN_PREFIX.len()
                && tail[..OPEN_PREFIX.len()].eq_ignore_ascii_case(OPEN_PREFIX);
            let matches_close = tail.len() >= CLOSE_PREFIX.len()
                && tail[..CLOSE_PREFIX.len()].eq_ignore_ascii_case(CLOSE_PREFIX);
            if matches_open || matches_close {
                out.push_str(&raw[last_flushed..cursor]);
                out.push_str("\\u003c");
                cursor += 1;
                last_flushed = cursor;
                continue;
            }
        }
        cursor += 1;
    }
    if last_flushed < raw.len() {
        out.push_str(&raw[last_flushed..]);
    }
    out
}

/// Wraps untrusted UI/DOM/WebMCP text inside `<gap:untrusted source="...">...</gap:untrusted>` (`CUA-002`, `SEC-083`).
#[must_use]
pub fn spotlight_untrusted(source: &str, text: &str) -> String {
    let escaped_source = source
        .replace('&', "&amp;")
        .replace('"', "&quot;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    let escaped_body = escape_spotlight_tags(text);
    format!("<gap:untrusted source=\"{escaped_source}\">{escaped_body}</gap:untrusted>")
}

/// Returns `true` when an accessibility node represents a password, OTP, PIN, or secret field (`CUA-005`).
#[must_use]
pub fn is_sensitive_node(
    role: &str,
    input_type: Option<&str>,
    autocomplete: Option<&str>,
    name: &str,
) -> bool {
    let role_l = role.trim().to_ascii_lowercase();
    if matches!(role_l.as_str(), "axsecuretextfield" | "password") {
        return true;
    }
    if let Some(ty) = input_type {
        let ty_l = ty.trim().to_ascii_lowercase();
        if ty_l == "password" {
            return true;
        }
    }
    if let Some(ac) = autocomplete {
        let ac_l = ac.trim().to_ascii_lowercase();
        if ac_l.contains("one-time-code")
            || ac_l.contains("current-password")
            || ac_l.contains("new-password")
            || ac_l.contains("cc-number")
            || ac_l.contains("cc-csc")
        {
            return true;
        }
    }
    let name_l = name.trim().to_ascii_lowercase();
    matches!(
        name_l.as_str(),
        "password" | "passcode" | "pin" | "otp" | "cvv" | "cvc" | "security code"
    ) || name_l.contains("one-time")
        || name_l.contains("verification code")
        || name_l.contains("totp")
        || name_l.contains("password")
}

/// Masks sensitive field values, redacts secrets, and spotlights all untrusted text in an [`AxSnapshot`] (`CUA-002`, `CUA-005`).
#[must_use]
pub fn mask_and_spotlight_snapshot(
    snapshot: &AxSnapshot,
    source: &str,
    mask_sensitive_fields: bool,
    redactor: &Redactor,
) -> AxSnapshot {
    let nodes = snapshot
        .nodes
        .iter()
        .map(|node| {
            let sensitive = node.sensitive
                || is_sensitive_node(
                    &node.role,
                    node.input_type.as_deref(),
                    node.autocomplete.as_deref(),
                    &node.name,
                );
            let value = match &node.value {
                Some(_) if sensitive && mask_sensitive_fields => {
                    Some(MASKED_FIELD_VALUE.to_owned())
                }
                Some(raw) => {
                    let scrubbed = redactor.redact_text(raw);
                    Some(spotlight_untrusted(source, &scrubbed))
                }
                None => None,
            };
            let description = node.description.as_ref().map(|d| {
                let scrubbed = redactor.redact_text(d);
                spotlight_untrusted(source, &scrubbed)
            });
            let name = spotlight_untrusted(source, &redactor.redact_text(&node.name));
            AxNode {
                node_id: node.node_id.clone(),
                parent_id: node.parent_id.clone(),
                role: node.role.clone(),
                name,
                value,
                description,
                input_type: node.input_type.clone(),
                autocomplete: node.autocomplete.clone(),
                bounds: node.bounds,
                sensitive,
                interactive: node.interactive,
            }
        })
        .collect();

    AxSnapshot {
        snapshot_id: snapshot.snapshot_id.clone(),
        url: spotlight_untrusted(source, &redactor.redact_text(&snapshot.url)),
        title: spotlight_untrusted(source, &redactor.redact_text(&snapshot.title)),
        viewport_width: snapshot.viewport_width,
        viewport_height: snapshot.viewport_height,
        nodes,
    }
}

/// Returns `true` when an action targets a destructive label, hotkey, or WebMCP hint (`CUA-006`).
#[must_use]
pub fn is_destructive_action(
    target_label: Option<&str>,
    key_combo: Option<&str>,
    webmcp_destructive: bool,
    webmcp_consequential: bool,
) -> bool {
    if webmcp_destructive || webmcp_consequential {
        return true;
    }
    if let Some(label) = target_label {
        let lower = label.trim().to_ascii_lowercase();
        const DESTRUCTIVE_WORDS: &[&str] = &[
            "delete",
            "remove",
            "destroy",
            "erase",
            "wipe",
            "drop",
            "terminate",
            "purchase",
            "buy now",
            "pay ",
            "checkout",
            "transfer",
            "wire ",
            "publish",
            "deploy",
            "revoke",
            "close account",
            "format disk",
            "reset all",
        ];
        if lower == "pay" || lower == "wire" || DESTRUCTIVE_WORDS.iter().any(|w| lower.contains(w))
        {
            return true;
        }
    }
    if let Some(combo) = key_combo
        && let Some(canon) = canonicalize_hotkey(combo)
        && matches!(
            canon.as_str(),
            "ctrl+shift+delete"
                | "meta+shift+backspace"
                | "meta+shift+delete"
                | "meta+backspace"
                | "shift+delete"
                | "alt+f4"
                | "meta+q"
                | "ctrl+q"
                | "alt+ctrl+delete"
        )
    {
        return true;
    }
    false
}

/// Canonicalizes a hotkey string by splitting on `+`/`-`, mapping modifier/key synonyms, and
/// sorting modifiers alphabetically before primary keys (`CUA-006`).
#[must_use]
pub fn canonicalize_hotkey(combo: &str) -> Option<String> {
    let mut modifiers: Vec<&str> = Vec::new();
    let mut keys: Vec<String> = Vec::new();
    for raw_tok in combo.split(['+', '-']) {
        let tok = raw_tok.trim().to_ascii_lowercase();
        if tok.is_empty() {
            continue;
        }
        match tok.as_str() {
            "ctrl" | "control" => modifiers.push("ctrl"),
            "alt" | "option" | "opt" => modifiers.push("alt"),
            "shift" => modifiers.push("shift"),
            "cmd" | "command" | "meta" | "super" | "win" | "windows" => modifiers.push("meta"),
            "del" | "delete" => keys.push("delete".to_owned()),
            "bksp" | "backspace" => keys.push("backspace".to_owned()),
            other => keys.push(other.to_owned()),
        }
    }
    if modifiers.is_empty() && keys.is_empty() {
        return None;
    }
    modifiers.sort_unstable();
    modifiers.dedup();
    keys.sort_unstable();
    let mut parts: Vec<&str> = modifiers;
    for k in &keys {
        parts.push(k.as_str());
    }
    Some(parts.join("+"))
}

/// Cooperative lock-free kill switch checked before and during every browser action (`CUA-010`).
#[derive(Clone, Default)]
pub struct KillSwitch {
    tripped: Arc<AtomicBool>,
    token: CancellationToken,
}

impl std::fmt::Debug for KillSwitch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KillSwitch")
            .field("tripped", &self.is_tripped())
            .finish()
    }
}

impl KillSwitch {
    /// Creates an active, untripped [`KillSwitch`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Trips the switch and cancels all derived [`ActionPermit`] tokens immediately.
    pub fn trip(&self) {
        self.tripped.store(true, Ordering::SeqCst);
        self.token.cancel();
    }

    /// Returns `true` if tripped.
    #[must_use]
    pub fn is_tripped(&self) -> bool {
        self.tripped.load(Ordering::SeqCst)
    }

    /// Returns the underlying [`CancellationToken`].
    #[must_use]
    pub fn token(&self) -> CancellationToken {
        self.token.clone()
    }
}

/// Lock-free session action counter enforcing `max_actions_per_session` (`CUA-010`, `INV-02`).
#[derive(Debug, Clone)]
pub struct SessionBudget {
    limit: u32,
    used: Arc<AtomicU32>,
}

impl SessionBudget {
    /// Creates a new [`SessionBudget`] capped at `limit`.
    #[must_use]
    pub fn new(limit: u32) -> Self {
        Self {
            limit,
            used: Arc::new(AtomicU32::new(0)),
        }
    }

    /// Atomically reserves one action slot or fails with [`CuaError::ActionBudgetExhausted`].
    ///
    /// # Errors
    ///
    /// Returns [`CuaError::ActionBudgetExhausted`] when `used >= limit`.
    pub fn try_acquire(&self) -> Result<u32, CuaError> {
        let mut current = self.used.load(Ordering::SeqCst);
        loop {
            if current >= self.limit {
                return Err(CuaError::ActionBudgetExhausted { limit: self.limit });
            }
            match self.used.compare_exchange_weak(
                current,
                current + 1,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(prev) => return Ok(prev + 1),
                Err(actual) => current = actual,
            }
        }
    }

    /// Returns the number of actions consumed so far.
    #[must_use]
    pub fn used(&self) -> u32 {
        self.used.load(Ordering::SeqCst)
    }

    /// Returns the configured limit.
    #[must_use]
    pub const fn limit(&self) -> u32 {
        self.limit
    }
}

/// RAII cancel-on-drop deadline guard scoped to a single browser action (`CUA-010`, `INV-12`).
pub struct ActionPermit {
    cancel: CancellationToken,
    deadline: Instant,
    in_flight: Arc<AtomicU32>,
}

impl ActionPermit {
    /// Returns the child cancellation token that cancels automatically when this permit drops.
    #[must_use]
    pub fn cancel_token(&self) -> CancellationToken {
        self.cancel.clone()
    }

    /// Returns the effective monotonic deadline.
    #[must_use]
    pub const fn deadline(&self) -> Instant {
        self.deadline
    }

    /// Checks cooperative cancellation and deadline before starting work.
    ///
    /// # Errors
    ///
    /// Returns [`CuaError::Cancelled`] or [`CuaError::DeadlineExceeded`].
    pub fn check_alive(&self) -> Result<(), CuaError> {
        if self.cancel.is_cancelled() {
            return Err(CuaError::Cancelled(
                "kill switch or caller cancelled".to_owned(),
            ));
        }
        if Instant::now() >= self.deadline {
            return Err(CuaError::DeadlineExceeded);
        }
        Ok(())
    }
}

impl Drop for ActionPermit {
    fn drop(&mut self) {
        self.cancel.cancel();
        self.in_flight.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Runtime enforcement policy derived from [`BrowserBranchSpec`] (`CUA-002`..`CUA-014`).
#[derive(Clone)]
pub struct BrowserPolicy {
    /// Underlying branch spec.
    pub spec: BrowserBranchSpec,
    /// Shared secret redactor scrubbing all outputs and errors (`INV-15`).
    pub redactor: Arc<Redactor>,
    /// Optional secret vault backing `typeSecret(SecretRef)` (`CUA-005`).
    pub vault: Option<Arc<dyn Vault>>,
    /// Optional Ed25519 verifying key for `ApprovalProof` signatures (`CUA-006`).
    pub approval_verifying_key: Option<Ed25519VerifyingKey>,
    /// Cooperative kill switch (`CUA-010`).
    pub kill_switch: KillSwitch,
    /// Per-session action budget (`CUA-010`).
    pub budget: SessionBudget,
    /// Active in-flight action count (decremented via RAII [`ActionPermit`] drop).
    in_flight: Arc<AtomicU32>,
    /// Explicit egress policy override (otherwise derived from `spec`).
    egress_policy: EgressPolicy,
    /// Optional TLS client config for `wss://` / `https://` CDP endpoints.
    pub tls_config: Option<TlsClientConfig>,
}

impl std::fmt::Debug for BrowserPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BrowserPolicy")
            .field(
                "cdp_endpoint",
                &self.redactor.redact_text(&self.spec.cdp_endpoint),
            )
            .field("allowed_hosts", &self.spec.allowed_hosts)
            .field("webmcp_enabled", &self.spec.webmcp_enabled)
            .field("allow_screenshots", &self.spec.allow_screenshots)
            .field("max_screenshot_bytes", &self.spec.max_screenshot_bytes)
            .field(
                "max_actions_per_session",
                &self.spec.max_actions_per_session,
            )
            .field("allow_set_of_mark", &self.spec.allow_set_of_mark)
            .field(
                "require_approval_for_destructive",
                &self.spec.require_approval_for_destructive,
            )
            .field("mask_sensitive_fields", &self.spec.mask_sensitive_fields)
            .field("kill_switch", &self.kill_switch)
            .finish()
    }
}

impl BrowserPolicy {
    /// Builds a [`BrowserPolicy`] from a [`BrowserBranchSpec`], computing a strict default [`EgressPolicy`].
    #[must_use]
    pub fn from_spec(spec: BrowserBranchSpec) -> Self {
        let egress_policy = default_egress_policy(&spec);
        let budget = SessionBudget::new(spec.max_actions_per_session);
        Self {
            spec,
            redactor: Arc::new(Redactor::new()),
            vault: None,
            approval_verifying_key: None,
            kill_switch: KillSwitch::new(),
            budget,
            in_flight: Arc::new(AtomicU32::new(0)),
            egress_policy,
            tls_config: None,
        }
    }

    /// Attaches a credential [`Vault`] for `typeSecret(SecretRef)` (`CUA-005`).
    #[must_use]
    pub fn with_vault(mut self, vault: Arc<dyn Vault>) -> Self {
        self.vault = Some(vault);
        self
    }

    /// Attaches an Ed25519 verifying key for cryptographic `ApprovalProof` checks (`CUA-006`).
    #[must_use]
    pub fn with_approval_verifying_key(mut self, key: Ed25519VerifyingKey) -> Self {
        self.approval_verifying_key = Some(key);
        self
    }

    /// Attaches a shared [`Redactor`] (`INV-15`).
    #[must_use]
    pub fn with_redactor(mut self, redactor: Arc<Redactor>) -> Self {
        self.redactor = redactor;
        self
    }

    /// Overrides the [`EgressPolicy`] used when pinning CDP endpoints (`CUA-003`).
    #[must_use]
    pub fn with_egress_policy(mut self, egress_policy: EgressPolicy) -> Self {
        self.egress_policy = egress_policy;
        self
    }

    /// Attaches a [`TlsClientConfig`] for `wss://` CDP endpoints.
    #[must_use]
    pub fn with_tls_config(mut self, tls_config: TlsClientConfig) -> Self {
        self.tls_config = Some(tls_config);
        self
    }

    /// Replaces the [`KillSwitch`] handle (useful when shared with supervisor runtime).
    #[must_use]
    pub fn with_kill_switch(mut self, kill_switch: KillSwitch) -> Self {
        self.kill_switch = kill_switch;
        self
    }

    /// Returns the active [`EgressPolicy`].
    #[must_use]
    pub const fn egress_policy(&self) -> &EgressPolicy {
        &self.egress_policy
    }

    /// Returns the current number of active in-flight actions.
    #[must_use]
    pub fn in_flight_count(&self) -> u32 {
        self.in_flight.load(Ordering::SeqCst)
    }

    /// Acquires an action budget slot and returns a cancel-on-drop [`ActionPermit`] (`CUA-010`).
    ///
    /// # Errors
    ///
    /// Returns [`CuaError::Cancelled`], [`CuaError::DeadlineExceeded`], or [`CuaError::ActionBudgetExhausted`].
    pub fn begin_action(
        &self,
        caller_cancel: &CancellationToken,
        caller_deadline: Instant,
    ) -> Result<ActionPermit, CuaError> {
        if self.kill_switch.is_tripped() || caller_cancel.is_cancelled() {
            return Err(CuaError::Cancelled(
                "kill switch or caller cancelled before action start".to_owned(),
            ));
        }
        let session_deadline =
            Instant::now() + Duration::from_millis(u64::from(self.spec.session_timeout_ms));
        let deadline = caller_deadline.min(session_deadline);
        if Instant::now() >= deadline {
            return Err(CuaError::DeadlineExceeded);
        }
        self.budget.try_acquire()?;
        let child = CancellationToken::new();
        if self.kill_switch.is_tripped() || caller_cancel.is_cancelled() {
            child.cancel();
            return Err(CuaError::Cancelled(
                "kill switch or caller cancelled during admission".to_owned(),
            ));
        }
        let kill_tok = self.kill_switch.token();
        let caller_tok = caller_cancel.clone();
        let linked = child.clone();
        // Propagate parent cancellation into the child permit token; permit Drop cancels `child`
        // so the waiter exits promptly once the action finishes.
        tokio::spawn(async move {
            tokio::select! {
                () = linked.cancelled() => {}
                () = kill_tok.cancelled() => linked.cancel(),
                () = caller_tok.cancelled() => linked.cancel(),
            }
        });
        self.in_flight.fetch_add(1, Ordering::SeqCst);
        Ok(ActionPermit {
            cancel: child,
            deadline,
            in_flight: Arc::clone(&self.in_flight),
        })
    }

    /// Validates a CDP control endpoint URL (`ws://`, `wss://`, `http://`, `https://`) (`CUA-003`).
    ///
    /// # Errors
    ///
    /// Returns [`CuaError::ForbiddenUrl`] on forbidden schemes, userinfo, or unsupported scheme.
    pub fn validate_endpoint_url(&self, raw: &str) -> Result<String, CuaError> {
        let trimmed = raw.trim();
        if has_forbidden_cua_scheme(trimmed) {
            return Err(CuaError::ForbiddenUrl(
                "URL scheme is forbidden (CUA-003)".to_owned(),
            ));
        }
        if has_embedded_userinfo(trimmed) {
            return Err(CuaError::ForbiddenUrl(
                "embedded URL userinfo is forbidden (CUA-003, INV-15)".to_owned(),
            ));
        }
        let http_equiv = if trimmed
            .get(..5)
            .is_some_and(|p| p.eq_ignore_ascii_case("ws://"))
        {
            format!("http://{}", &trimmed[5..])
        } else if trimmed
            .get(..6)
            .is_some_and(|p| p.eq_ignore_ascii_case("wss://"))
        {
            format!("https://{}", &trimmed[6..])
        } else if trimmed
            .get(..7)
            .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
            || trimmed
                .get(..8)
                .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
        {
            trimmed.to_owned()
        } else {
            return Err(CuaError::ForbiddenUrl(
                "endpoint must use ws://, wss://, http://, or https:// (CUA-003)".to_owned(),
            ));
        };
        Ok(http_equiv)
    }

    /// Validates a CDP endpoint URL and pins its DNS resolution through [`EgressGuard`] (`CUA-003`, `SEC-075`).
    ///
    /// # Errors
    ///
    /// Returns [`CuaError::ForbiddenUrl`], [`CuaError::HostNotAllowed`], or [`CuaError::EgressDenied`].
    pub fn check_and_pin_endpoint(&self, raw_url: &str) -> Result<PinnedEndpoint, CuaError> {
        let http_equiv = self.validate_endpoint_url(raw_url)?;
        let guard = EgressGuard::new(self.egress_policy.clone());
        let pinned = guard
            .check_and_pin(&http_equiv)
            .map_err(|err| CuaError::EgressDenied(err.to_string()))?;
        Ok(pinned)
    }

    /// Validates a browser navigation URL (`http://` or `https://`, no forbidden schemes, no userinfo,
    /// no control chars/backslashes, no private/loopback/link-local/metadata IPs via `EgressGuard`,
    /// and matching non-empty `allowed_hosts`) (`CUA-003`).
    ///
    /// # Errors
    ///
    /// Returns [`CuaError::ForbiddenUrl`], [`CuaError::HostNotAllowed`], or [`CuaError::EgressDenied`].
    pub fn validate_navigation_url(&self, raw_url: &str) -> Result<(), CuaError> {
        let trimmed = raw_url.trim();
        if has_forbidden_cua_scheme(trimmed) {
            return Err(CuaError::ForbiddenUrl(
                "navigation URL scheme is forbidden (CUA-003)".to_owned(),
            ));
        }
        if trimmed.chars().any(char::is_control) || trimmed.contains('\\') {
            return Err(CuaError::ForbiddenUrl(
                "navigation URL contains forbidden control character or backslash (CUA-003)"
                    .to_owned(),
            ));
        }
        if has_embedded_userinfo(trimmed) {
            return Err(CuaError::ForbiddenUrl(
                "embedded URL userinfo is forbidden (CUA-003, INV-15)".to_owned(),
            ));
        }
        let parsed = parse_target_url(trimmed).map_err(|err| {
            CuaError::ForbiddenUrl(format!("invalid navigation URL (CUA-003): {err}"))
        })?;
        if self.spec.allowed_hosts.is_empty() {
            return Err(CuaError::HostNotAllowed(
                "allowed_hosts is empty (fail-closed, CUA-003)".to_owned(),
            ));
        }
        if parsed.blocked_internal_hostname {
            return Err(CuaError::EgressDenied(format!(
                "blocked internal/metadata hostname `{}` (CUA-003)",
                parsed.normalized_host
            )));
        }
        // Run literal IPs directly through EgressGuard so private/loopback/link-local/metadata
        // targets are blocked deterministically without depending on external DNS reachability.
        if parsed.literal_ip.is_some() {
            let guard = EgressGuard::new(EgressPolicy::default());
            guard
                .check_and_pin(trimmed)
                .map_err(|err| CuaError::EgressDenied(err.to_string()))?;
        }
        let authority = if parsed.port == parsed.scheme.default_port() {
            parsed.normalized_host.clone()
        } else {
            format!("{}:{}", parsed.normalized_host, parsed.port)
        };
        if !host_matches_allowlist(
            &authority,
            &parsed.normalized_host,
            &self.spec.allowed_hosts,
        ) {
            return Err(CuaError::HostNotAllowed(parsed.normalized_host));
        }
        Ok(())
    }

    /// Resolves a `SecretRef` via the configured [`Vault`], registers the secret with `self.redactor`,
    /// and never accepts raw plaintext (`CUA-005`, `INV-15`).
    ///
    /// # Errors
    ///
    /// Returns [`CuaError::SecretError`] without echoing raw input or secret material.
    pub fn resolve_secret_ref(&self, raw_ref: &str) -> Result<SecretString, CuaError> {
        let parsed = SecretRef::from_str(raw_ref.trim()).map_err(|_| {
            CuaError::SecretError("expected secret://, env://, or file:/// SecretRef".to_owned())
        })?;
        let secret = match &parsed {
            SecretRef::Vault { provider, name } => {
                let vault = self
                    .vault
                    .as_ref()
                    .ok_or_else(|| CuaError::SecretError("no vault configured".to_owned()))?;
                let full_key = format!("{provider}/{name}");
                vault
                    .get_secret(&full_key)
                    .or_else(|_| vault.get_secret(name))
                    .map_err(|_| CuaError::SecretError("vault secret lookup failed".to_owned()))?
            }
            SecretRef::Env { var } => {
                let vault = self
                    .vault
                    .as_ref()
                    .ok_or_else(|| CuaError::SecretError("no vault configured".to_owned()))?;
                vault
                    .get_secret(&format!("env://{var}"))
                    .or_else(|_| vault.get_secret(var))
                    .map_err(|_| CuaError::SecretError("env secret lookup failed".to_owned()))?
            }
            SecretRef::File { path } => {
                let vault = self
                    .vault
                    .as_ref()
                    .ok_or_else(|| CuaError::SecretError("no vault configured".to_owned()))?;
                vault
                    .get_secret(&format!("file://{path}"))
                    .map_err(|_| CuaError::SecretError("file secret lookup failed".to_owned()))?
            }
        };
        self.redactor.register_secret(&secret);
        Ok(secret)
    }

    /// Evaluates Rule-of-Two escalation and enforces `ApprovalProof` + `IdempotencyKey` on
    /// destructive actions (`CUA-006`).
    ///
    /// # Errors
    ///
    /// Returns [`CuaError::ApprovalRequired`] when approval or idempotency key is missing/invalid.
    pub fn check_action_gate(
        &self,
        operation: &str,
        canonical_args: &serde_json::Value,
        destructive: bool,
        approval: Option<&ApprovalProof>,
        idempotency_key: Option<&str>,
    ) -> Result<RuleOfTwoEscalation, CuaError> {
        let escalation = RuleOfTwoEscalation {
            untrusted_content: true,
            state_changing_or_egress: true,
            requires_approval: destructive || self.spec.require_approval_for_destructive,
            tainted_dataflow: true,
        };
        if !destructive || !self.spec.require_approval_for_destructive {
            return Ok(RuleOfTwoEscalation {
                requires_approval: destructive,
                ..escalation
            });
        }
        let idem_raw = idempotency_key
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                CuaError::ApprovalRequired(
                    "destructive action requires IdempotencyKey (CUA-006)".to_owned(),
                )
            })?;
        let idem = IdempotencyKey::new(idem_raw).map_err(|_| {
            CuaError::ApprovalRequired("invalid IdempotencyKey format (CUA-006)".to_owned())
        })?;
        let proof = approval.ok_or_else(|| {
            CuaError::ApprovalRequired(
                "destructive action requires ApprovalProof and triggers Rule-of-Two escalation (CUA-006)".to_owned(),
            )
        })?;
        if proof.approval_id.trim().is_empty()
            || proof.decided_by.trim().is_empty()
            || proof.decided_at.is_none()
            || proof.signature.trim().is_empty()
        {
            return Err(CuaError::ApprovalRequired(
                "incomplete ApprovalProof metadata (CUA-006)".to_owned(),
            ));
        }
        let verifying_key = self.approval_verifying_key.as_ref().ok_or_else(|| {
            CuaError::ApprovalRequired(
                "approval_verifying_key is not configured; failing closed for destructive action (CUA-006)"
                    .to_owned(),
            )
        })?;
        let args_bytes = serde_json::to_vec(canonical_args)
            .map_err(|err| CuaError::InvalidArgument(err.to_string()))?;
        let args_hash = blake3_hash(&args_bytes);
        let raw_sig = base64url_decode(&proof.signature).map_err(|_| {
            CuaError::ApprovalRequired("malformed ApprovalProof signature (CUA-006)".to_owned())
        })?;
        let msg = approval_signing_bytes(proof, operation, args_hash, idem.as_str());
        verifying_key.verify(&msg, &raw_sig).map_err(|_| {
            CuaError::ApprovalRequired(
                "invalid ApprovalProof signature or argument binding (CUA-006)".to_owned(),
            )
        })?;
        Ok(escalation)
    }

    /// Validates screenshot opt-in, size ceiling, BLAKE3 digest, and optional Set-of-Mark overlays (`CUA-007`).
    ///
    /// # Errors
    ///
    /// Returns [`CuaError::ScreenshotDenied`] if disabled or byte length exceeds configured cap.
    pub fn build_screenshot_result(
        &self,
        media_type: String,
        bytes: &[u8],
        width: u32,
        height: u32,
        snapshot: Option<&AxSnapshot>,
    ) -> Result<ScreenshotResult, CuaError> {
        if !self.spec.allow_screenshots {
            return Err(CuaError::ScreenshotDenied(
                "allow_screenshots is false (CUA-007)".to_owned(),
            ));
        }
        let max_bytes = (self
            .spec
            .max_screenshot_bytes
            .min(MAX_CUA_MAX_SCREENSHOT_BYTES)) as usize;
        if bytes.len() > max_bytes {
            return Err(CuaError::ScreenshotDenied(format!(
                "screenshot size {} exceeds max_screenshot_bytes {max_bytes} (CUA-007)",
                bytes.len()
            )));
        }
        let digest = hex_encode(&blake3_hash(bytes));
        let marks = if self.spec.allow_set_of_mark {
            snapshot.map(derive_set_of_mark).unwrap_or_default()
        } else {
            Vec::new()
        };
        Ok(ScreenshotResult {
            media_type,
            data_base64: gap_sec::crypto::base64_encode(bytes),
            byte_len: bytes.len(),
            blake3_digest: digest,
            width,
            height,
            coord_space_max: 1000,
            cacheable: false,
            cache_control: "no-store".to_owned(),
            marks,
        })
    }
}

/// Computes canonical `ApprovalProof` signing payload (`gap-approval-v1`).
#[must_use]
pub fn approval_signing_bytes(
    proof: &ApprovalProof,
    expected_operation: &str,
    args_hash: [u8; 32],
    expected_idempotency_key: &str,
) -> Vec<u8> {
    let args_hex = hex_encode(&args_hash);
    let (secs, nanos) = proof
        .decided_at
        .as_ref()
        .map_or((0_i64, 0_i32), |t| (t.seconds, t.nanos));
    let mut msg = Vec::with_capacity(128);
    msg.extend_from_slice(APPROVAL_PROOF_DOMAIN);
    msg.push(0);
    msg.extend_from_slice(proof.approval_id.as_bytes());
    msg.push(0);
    msg.extend_from_slice(proof.decided_by.as_bytes());
    msg.push(0);
    msg.extend_from_slice(&secs.to_le_bytes());
    msg.extend_from_slice(&nanos.to_le_bytes());
    msg.push(0);
    msg.extend_from_slice(expected_operation.as_bytes());
    msg.push(0);
    msg.extend_from_slice(args_hex.as_bytes());
    msg.push(0);
    msg.extend_from_slice(expected_idempotency_key.as_bytes());
    msg
}

fn default_egress_policy(spec: &BrowserBranchSpec) -> EgressPolicy {
    let trimmed = spec.cdp_endpoint.trim();
    let (is_cleartext, after) = if trimmed
        .get(..5)
        .is_some_and(|p| p.eq_ignore_ascii_case("ws://"))
    {
        (true, &trimmed[5..])
    } else if trimmed
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
    {
        (true, &trimmed[7..])
    } else if trimmed
        .get(..6)
        .is_some_and(|p| p.eq_ignore_ascii_case("wss://"))
    {
        (false, &trimmed[6..])
    } else if trimmed
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
    {
        (false, &trimmed[8..])
    } else {
        return EgressPolicy::default();
    };
    let authority = extract_authority(after);
    let host = strip_port(authority);
    let is_loopback = host == "localhost"
        || host
            .trim_matches(['[', ']'])
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
    let http_equiv = if is_cleartext {
        format!("http://{after}")
    } else {
        format!("https://{after}")
    };
    let allow_insecure = is_cleartext && is_loopback;
    EgressPolicy::for_branch(&http_equiv, allow_insecure, &spec.allowed_hosts)
        .unwrap_or_else(|_| EgressPolicy::default())
}

fn has_embedded_userinfo(url: &str) -> bool {
    let Some((_, after_scheme)) = url.split_once("://") else {
        return false;
    };
    extract_authority(after_scheme).contains('@')
}

fn extract_authority(after_scheme: &str) -> &str {
    after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or(after_scheme)
}

fn strip_port(authority: &str) -> &str {
    if let Some(rest) = authority.strip_prefix('[') {
        rest.split(']').next().unwrap_or(authority)
    } else {
        authority.split(':').next().unwrap_or(authority)
    }
}

fn host_matches_allowlist(authority: &str, host_only: &str, allowlist: &[String]) -> bool {
    let norm_auth = authority.trim().trim_end_matches('.').to_ascii_lowercase();
    let norm_host = host_only.trim().trim_end_matches('.').to_ascii_lowercase();
    allowlist.iter().any(|entry| {
        let e = entry.trim().trim_end_matches('.').to_ascii_lowercase();
        e == norm_auth || e == norm_host
    })
}
