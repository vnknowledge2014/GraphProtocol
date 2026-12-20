//! Security, isolation, redaction, spotlighting, bounding, diffing, and deadline policy
//! (`CUA-002`, `CUA-003`, `CUA-005`..`CUA-008`, `CUA-010`, `CUA-013`, `CUA-014`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use gap_core::config::{
    ComputerBranchSpec, CuaIsolationMode, DEFAULT_CUA_DENIED_APPS, MAX_CUA_MAX_ACTIONS_PER_SESSION,
    MAX_CUA_MAX_SCREENSHOT_BYTES, MAX_CUA_SESSION_TIMEOUT_MS, MIN_CUA_SESSION_TIMEOUT_MS, Profile,
    has_forbidden_cua_scheme,
};
use gap_core::ids::IdempotencyKey;
use gap_core::snapshot::TrustTier;
use gap_proto::ngc::v1::ApprovalProof;
use gap_sec::authn::crypto::{Ed25519VerifyingKey, base64url_decode, blake3_hash, hex_encode};
use gap_sec::session_risk::RuleOfTwoFlags;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::Notify;

use crate::driver::AxNode;

/// Canonical `Protocol::Custom` tag for desktop computer-use branches (`CUA-002`).
pub const COMPUTER_PROTOCOL_TAG: &str = "computer";

/// Default trust tier when `trust` is unset on a computer branch (`CUA-002`).
pub const DEFAULT_COMPUTER_TRUST_TIER: TrustTier = TrustTier::T2;

/// Replacement placeholder for masked secure text inputs (`CUA-005`).
pub const SECRET_MASK: &str = "[REDACTED_SECURE_FIELD]";

/// Inclusive upper bound for normalized bounding-box / coordinate space (`CUA-007`, `CUA-013`).
pub const NORMALIZED_COORD_MAX: u16 = 1000;

/// Accessibility roles / input classifications treated as sensitive secret fields (`CUA-005`).
pub const SECURE_ROLES: &[&str] = &[
    "axsecuretextfield",
    "password",
    "passwordbox",
    "securetextfield",
    "secure_text_field",
    "input[type=password]",
    "pin",
    "otp",
    "passcode",
];

/// Case-insensitive tokens identifying destructive UI labels (`CUA-006`).
pub const DESTRUCTIVE_LABEL_TOKENS: &[&str] = &[
    "delete",
    "remove",
    "erase",
    "destroy",
    "drop",
    "format",
    "wipe",
    "purge",
    "uninstall",
    "reset",
    "revoke",
    "terminate",
    "kill",
    "shutdown",
    "shut down",
    "empty trash",
    "permanently",
    "transfer",
    "wire",
    "purchase",
    "submit payment",
    "confirm order",
    "publish",
    "deploy",
];

/// Canonical destructive keyboard shortcuts (`CUA-006`).
///
/// Modifier order is canonicalized to `cmd`, `ctrl`, `alt`, `shift`, `<key>`.
pub const DESTRUCTIVE_HOTKEYS: &[&str] = &[
    "cmd+backspace",
    "cmd+delete",
    "cmd+q",
    "cmd+shift+backspace",
    "cmd+shift+delete",
    "cmd+w",
    "ctrl+alt+del",
    "ctrl+alt+delete",
    "ctrl+d",
    "ctrl+q",
    "ctrl+shift+delete",
    "ctrl+w",
    "alt+f4",
    "shift+delete",
];

/// Typed policy validation and runtime enforcement errors (`CUA-002`..`CUA-012`).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ComputerPolicyError {
    /// `allowed_apps` must be non-empty (`CUA-008`).
    #[error("allowed_apps must be non-empty for protocol = \"computer\" (CUA-008)")]
    EmptyAllowedApps,
    /// Application identifier was empty, contained control characters, or path traversal (`CUA-008`).
    #[error("invalid application identifier `{value}` (CUA-008)")]
    InvalidAppIdentifier {
        /// Offending raw identifier.
        value: String,
    },
    /// Application is unconditionally denied by the secret-manager/shell or configured denylist (`CUA-008`).
    #[error(
        "application `{app}` is denied by secret-manager/shell or denied_apps policy (CUA-008)"
    )]
    DeniedApp {
        /// Normalized offending application token.
        app: String,
    },
    /// Target application is not present in `allowed_apps` (`CUA-008`).
    #[error("application `{app}` is not permitted by allowed_apps (CUA-008)")]
    AppNotAllowlisted {
        /// Normalized offending application token.
        app: String,
    },
    /// `local_desktop` was requested without `allow_local_desktop = true` (`CUA-008`).
    #[error("isolation = \"local_desktop\" requires allow_local_desktop = true (CUA-008)")]
    LocalDesktopNotAllowed,
    /// `profile = "prod"` forbids `local_desktop` and `allow_local_desktop = true` (`CUA-008`).
    #[error("profile = \"prod\" forbids local_desktop and allow_local_desktop = true (CUA-008)")]
    LocalDesktopForbiddenInProd,
    /// Numeric bound was outside allowed spec limits (`CUA-007`, `CUA-010`).
    #[error("invalid {field}: {detail}")]
    InvalidBounds {
        /// Config field name.
        field: &'static str,
        /// Validation detail.
        detail: String,
    },
    /// Sandbox control URL violated `CUA-003` scheme or embedded-userinfo rules.
    #[error("invalid computer-use endpoint `{url}`: {reason}")]
    InvalidEndpoint {
        /// Rejected endpoint string (userinfo stripped when possible).
        url: String,
        /// Rejection reason.
        reason: String,
    },
    /// Cooperative kill switch was triggered (`CUA-010`, `INV-12`).
    #[error("computer-use session halted by kill switch (CUA-010)")]
    KillSwitchTriggered,
    /// Per-session action budget was exhausted (`CUA-010`).
    #[error("session action cap exceeded (limit {limit}, CUA-010)")]
    SessionActionCapExceeded {
        /// Configured `max_actions_per_session`.
        limit: u32,
    },
    /// Session or call deadline expired or was cancelled (`CUA-010`, `INV-12`).
    #[error("computer-use session deadline expired or cancelled (CUA-010, INV-12)")]
    SessionDeadlineExceeded,
    /// Screenshot capture attempted when `allow_screenshots = false` (`CUA-007`).
    #[error("screenshot capture is disabled (allow_screenshots = false, CUA-007)")]
    ScreenshotsDisabled,
    /// Screenshot payload exceeded `max_screenshot_bytes` (`CUA-007`).
    #[error(
        "screenshot payload ({bytes} bytes) exceeds max_screenshot_bytes ({max_bytes}, CUA-007)"
    )]
    ScreenshotTooLarge {
        /// Actual byte length.
        bytes: usize,
        /// Configured cap.
        max_bytes: usize,
    },
    /// Set-of-Mark overlays requested when `allow_set_of_mark = false` (`CUA-007`).
    #[error("set-of-mark overlay is disabled (allow_set_of_mark = false, CUA-007)")]
    SetOfMarkDisabled,
    /// Destructive action lacked a valid `ApprovalProof` (`CUA-006`).
    #[error("destructive action requires ApprovalProof: {reason} (CUA-006)")]
    ApprovalRequired {
        /// Specific missing approval reason.
        reason: String,
    },
    /// Destructive action lacked a valid `IdempotencyKey` (`CUA-006`).
    #[error("destructive action requires IdempotencyKey: {reason} (CUA-006)")]
    IdempotencyKeyRequired {
        /// Specific missing/invalid key reason.
        reason: String,
    },
    /// Rule-of-Two escalation triggered by combining untrusted UI content (`T2`) with sensitive/egress state change (`CUA-006`).
    #[error(
        "rule-of-two escalation (risk_score={risk_score}) requires ApprovalProof: {reason} (CUA-006)"
    )]
    RuleOfTwoEscalationRequired {
        /// Computed Rule-of-Two risk score (`0`, `30`, `60`, or `100`).
        risk_score: i64,
        /// Reason escalation was triggered.
        reason: String,
    },
    /// Secret reference was missing, malformed, or plaintext was supplied (`CUA-005`, `INV-15`).
    #[error("invalid secret reference: {reason} (CUA-005, INV-15)")]
    InvalidSecretRef {
        /// Validation reason (never includes secret material).
        reason: String,
    },
    /// Vault lookup failed or no vault was configured (`CUA-005`, `INV-15`).
    #[error("secret vault unavailable: {reason} (CUA-005, INV-15)")]
    VaultUnavailable {
        /// Redacted error reason.
        reason: String,
    },
    /// Macro compilation input was invalid (`CUA-012`).
    #[error("macro compilation failed: {reason} (CUA-012)")]
    InvalidMacroTrace {
        /// Specific reason compilation failed.
        reason: String,
    },
}

/// Domain-separation prefix for `ApprovalProof` Ed25519 signatures (`gap-approval-v1`).
pub const APPROVAL_PROOF_DOMAIN: &[u8] = b"gap-approval-v1";

/// Maximum allowed clock skew/age (seconds) for `ApprovalProof.decided_at` (`CUA-006`).
pub const MAX_APPROVAL_AGE_SECS: i64 = 300;

/// Normalizes an application name/path identically to `gap-core::config::branches_cua` (`CUA-008`).
#[must_use]
pub fn normalize_app_token(raw: &str) -> String {
    let trimmed = raw
        .trim()
        .trim_end_matches(['/', '\\'])
        .to_ascii_lowercase();
    let base = trimmed
        .rsplit(['/', '\\'])
        .find(|seg| !seg.is_empty())
        .unwrap_or(trimmed.as_str());
    strip_app_extensions(base).to_owned()
}

fn strip_app_extensions(raw: &str) -> &str {
    let mut cur = raw;
    loop {
        let next = cur
            .strip_suffix(".app")
            .or_else(|| cur.strip_suffix(".exe"))
            .or_else(|| cur.strip_suffix(".bat"))
            .or_else(|| cur.strip_suffix(".cmd"))
            .or_else(|| cur.strip_suffix(".ps1"))
            .or_else(|| cur.strip_suffix(".sh"))
            .or_else(|| cur.strip_suffix(".com"))
            .or_else(|| cur.strip_suffix(".msi"));
        match next {
            Some(stripped) => cur = stripped,
            None => return cur,
        }
    }
}

fn candidate_app_tokens(raw: &str) -> Vec<String> {
    let lower = raw
        .trim()
        .trim_end_matches(['/', '\\'])
        .to_ascii_lowercase();
    let mut out = Vec::new();
    for seg in lower.split(['/', '\\']) {
        if seg.is_empty() {
            continue;
        }
        let stripped = strip_app_extensions(seg);
        if !stripped.is_empty() {
            out.push(stripped.to_owned());
        }
        if seg != stripped {
            out.push(seg.to_owned());
        }
        // Check reverse-DNS bundle ID tail (e.g. `com.agilebits.1password` -> `1password`).
        if let Some(tail) = stripped.rsplit('.').next()
            && tail != stripped
            && !tail.is_empty()
        {
            out.push(tail.to_owned());
        }
    }
    out
}

/// Returns `true` if `raw` matches any built-in denied secret manager or interactive shell (`CUA-008`).
#[must_use]
pub fn is_builtin_denied_app(raw: &str) -> bool {
    let candidates = candidate_app_tokens(raw);
    candidates.iter().any(|tok| {
        let stem = strip_app_extensions(tok);
        DEFAULT_CUA_DENIED_APPS
            .iter()
            .any(|denied| *denied == tok.as_str() || *denied == stem)
    })
}

fn validate_app_syntax(raw: &str) -> Result<String, ComputerPolicyError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains('\0')
        || trimmed.chars().any(char::is_control)
        || trimmed.contains("..")
    {
        return Err(ComputerPolicyError::InvalidAppIdentifier {
            value: raw.to_owned(),
        });
    }
    Ok(normalize_app_token(trimmed))
}

fn has_embedded_userinfo(url: &str) -> bool {
    let Some((_, rest)) = url.split_once("://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    authority.contains('@')
}

fn is_cua_control_url(url: &str) -> bool {
    let lower = url.to_ascii_lowercase();
    let rest = lower
        .strip_prefix("ws://")
        .or_else(|| lower.strip_prefix("wss://"))
        .or_else(|| lower.strip_prefix("http://"))
        .or_else(|| lower.strip_prefix("https://"));
    rest.is_some_and(|r| {
        !r.is_empty() && !r.starts_with('/') && !r.chars().any(char::is_whitespace)
    })
}

/// Validates a control/sandbox endpoint URL against `CUA-003` and `INV-15`.
pub fn validate_endpoint_url(url: &str) -> Result<(), ComputerPolicyError> {
    if has_forbidden_cua_scheme(url) {
        return Err(ComputerPolicyError::InvalidEndpoint {
            url: scrub_url_userinfo(url),
            reason: "forbidden URL scheme (CUA-003)".to_owned(),
        });
    }
    if !is_cua_control_url(url) || has_embedded_userinfo(url) {
        return Err(ComputerPolicyError::InvalidEndpoint {
            url: scrub_url_userinfo(url),
            reason: "must be ws://, wss://, http://, or https:// without embedded credentials (CUA-003, INV-15)".to_owned(),
        });
    }
    Ok(())
}

fn scrub_url_userinfo(url: &str) -> String {
    let Some((scheme, rest)) = url.split_once("://") else {
        return url.to_owned();
    };
    let split_idx = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(split_idx);
    if let Some((_, host)) = authority.rsplit_once('@') {
        format!("{scheme}://***@{host}{tail}")
    } else {
        url.to_owned()
    }
}

/// Validated runtime policy derived from [`ComputerBranchSpec`] and deployment [`Profile`].
#[derive(Clone)]
pub struct ComputerPolicy {
    /// Isolation boundary (`sandboxed` or `local_desktop`).
    pub isolation: CuaIsolationMode,
    /// Configured trust tier (`TrustTier::T2` default per `CUA-002`).
    pub trust_tier: TrustTier,
    /// Normalized allowed application allowlist (guaranteed non-empty and disjoint from denylist).
    pub allowed_apps: BTreeSet<String>,
    /// Merged built-in + configured normalized denylist (`CUA-008`).
    pub denied_apps: BTreeSet<String>,
    /// Whether opt-in screenshots are allowed (`CUA-007`).
    pub allow_screenshots: bool,
    /// Maximum screenshot payload bytes (`CUA-007`).
    pub max_screenshot_bytes: u32,
    /// Maximum actions permitted per session (`CUA-010`).
    pub max_actions_per_session: u32,
    /// Whether deterministic Set-of-Mark overlays are permitted (`CUA-007`).
    pub allow_set_of_mark: bool,
    /// Require `ApprovalProof` + `IdempotencyKey` for destructive actions (`CUA-006`).
    pub require_approval_for_destructive: bool,
    /// Mask password/OTP/PIN/secure text fields in snapshots and diffs (`CUA-005`).
    pub mask_sensitive_fields: bool,
    /// Per-session deadline timeout in milliseconds (`CUA-010`).
    pub session_timeout_ms: u32,
    /// Optional Ed25519 verifying key used for cryptographic `ApprovalProof` checks (`CUA-006`).
    /// When `None`, destructive and Rule-of-Two escalated actions fail closed.
    pub approval_verifying_key: Option<Ed25519VerifyingKey>,
}

impl std::fmt::Debug for ComputerPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ComputerPolicy")
            .field("isolation", &self.isolation)
            .field("trust_tier", &self.trust_tier)
            .field("allowed_apps", &self.allowed_apps)
            .field("denied_apps", &self.denied_apps)
            .field("allow_screenshots", &self.allow_screenshots)
            .field("max_screenshot_bytes", &self.max_screenshot_bytes)
            .field("max_actions_per_session", &self.max_actions_per_session)
            .field("allow_set_of_mark", &self.allow_set_of_mark)
            .field(
                "require_approval_for_destructive",
                &self.require_approval_for_destructive,
            )
            .field("mask_sensitive_fields", &self.mask_sensitive_fields)
            .field("session_timeout_ms", &self.session_timeout_ms)
            .field(
                "has_approval_verifying_key",
                &self.approval_verifying_key.is_some(),
            )
            .finish()
    }
}

impl PartialEq for ComputerPolicy {
    fn eq(&self, other: &Self) -> bool {
        self.isolation == other.isolation
            && self.trust_tier == other.trust_tier
            && self.allowed_apps == other.allowed_apps
            && self.denied_apps == other.denied_apps
            && self.allow_screenshots == other.allow_screenshots
            && self.max_screenshot_bytes == other.max_screenshot_bytes
            && self.max_actions_per_session == other.max_actions_per_session
            && self.allow_set_of_mark == other.allow_set_of_mark
            && self.require_approval_for_destructive == other.require_approval_for_destructive
            && self.mask_sensitive_fields == other.mask_sensitive_fields
            && self.session_timeout_ms == other.session_timeout_ms
            && self
                .approval_verifying_key
                .as_ref()
                .map(Ed25519VerifyingKey::as_bytes)
                == other
                    .approval_verifying_key
                    .as_ref()
                    .map(Ed25519VerifyingKey::as_bytes)
    }
}

impl Eq for ComputerPolicy {}

impl ComputerPolicy {
    /// Builds and validates a [`ComputerPolicy`] from a [`ComputerBranchSpec`], runtime [`Profile`],
    /// and optional configured [`TrustTier`] (defaults to [`TrustTier::T2`] per `CUA-002`).
    pub fn from_spec(
        spec: &ComputerBranchSpec,
        profile: Profile,
        trust_tier: Option<TrustTier>,
    ) -> Result<Self, ComputerPolicyError> {
        if profile == Profile::Prod
            && (spec.isolation == CuaIsolationMode::LocalDesktop || spec.allow_local_desktop)
        {
            return Err(ComputerPolicyError::LocalDesktopForbiddenInProd);
        }
        if spec.isolation == CuaIsolationMode::LocalDesktop && !spec.allow_local_desktop {
            return Err(ComputerPolicyError::LocalDesktopNotAllowed);
        }
        if spec.allowed_apps.is_empty() {
            return Err(ComputerPolicyError::EmptyAllowedApps);
        }

        let mut denied_apps: BTreeSet<String> = DEFAULT_CUA_DENIED_APPS
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
        for raw in &spec.denied_apps {
            let norm = validate_app_syntax(raw)?;
            denied_apps.insert(norm);
        }

        let mut allowed_apps = BTreeSet::new();
        for raw in &spec.allowed_apps {
            let norm = validate_app_syntax(raw)?;
            if candidate_app_tokens(raw).iter().any(|tok| {
                let stem = strip_app_extensions(tok);
                denied_apps.contains(tok) || denied_apps.contains(stem)
            }) {
                return Err(ComputerPolicyError::DeniedApp { app: norm });
            }
            allowed_apps.insert(norm);
        }

        if let Some(ep) = &spec.sandbox_endpoint {
            validate_endpoint_url(ep)?;
        }

        if !(1..=MAX_CUA_MAX_ACTIONS_PER_SESSION).contains(&spec.max_actions_per_session) {
            return Err(ComputerPolicyError::InvalidBounds {
                field: "max_actions_per_session",
                detail: format!("must be within 1..={MAX_CUA_MAX_ACTIONS_PER_SESSION} (CUA-010)"),
            });
        }
        if !(1..=MAX_CUA_MAX_SCREENSHOT_BYTES).contains(&spec.max_screenshot_bytes) {
            return Err(ComputerPolicyError::InvalidBounds {
                field: "max_screenshot_bytes",
                detail: format!("must be within 1..={MAX_CUA_MAX_SCREENSHOT_BYTES} (CUA-007)"),
            });
        }
        if !(MIN_CUA_SESSION_TIMEOUT_MS..=MAX_CUA_SESSION_TIMEOUT_MS)
            .contains(&spec.session_timeout_ms)
        {
            return Err(ComputerPolicyError::InvalidBounds {
                field: "session_timeout_ms",
                detail: format!(
                    "must be within {MIN_CUA_SESSION_TIMEOUT_MS}..={MAX_CUA_SESSION_TIMEOUT_MS} (CUA-010)"
                ),
            });
        }

        Ok(Self {
            isolation: spec.isolation,
            trust_tier: trust_tier.unwrap_or(DEFAULT_COMPUTER_TRUST_TIER),
            allowed_apps,
            denied_apps,
            allow_screenshots: spec.allow_screenshots,
            max_screenshot_bytes: spec.max_screenshot_bytes,
            max_actions_per_session: spec.max_actions_per_session,
            allow_set_of_mark: spec.allow_set_of_mark,
            require_approval_for_destructive: spec.require_approval_for_destructive,
            mask_sensitive_fields: spec.mask_sensitive_fields,
            session_timeout_ms: spec.session_timeout_ms,
            approval_verifying_key: None,
        })
    }

    /// Attaches an Ed25519 verifying key used to verify `ApprovalProof` signatures (`CUA-006`).
    #[must_use]
    pub fn with_approval_verifying_key(mut self, key: Ed25519VerifyingKey) -> Self {
        self.approval_verifying_key = Some(key);
        self
    }

    /// Validates that `app_id` is syntax-valid, not denied, and explicitly allowlisted (`CUA-008`).
    pub fn check_app(&self, app_id: &str) -> Result<String, ComputerPolicyError> {
        let norm = validate_app_syntax(app_id)?;
        let stem = strip_app_extensions(&norm);
        if candidate_app_tokens(app_id).iter().any(|tok| {
            let tok_stem = strip_app_extensions(tok);
            self.denied_apps.contains(tok) || self.denied_apps.contains(tok_stem)
        }) {
            return Err(ComputerPolicyError::DeniedApp { app: norm });
        }
        if !self.allowed_apps.contains(&norm) && !self.allowed_apps.contains(stem) {
            return Err(ComputerPolicyError::AppNotAllowlisted { app: norm });
        }
        Ok(norm)
    }

    /// Enforces destructive-action `ApprovalProof` + `IdempotencyKey` gating and Rule-of-Two escalation (`CUA-006`).
    pub fn validate_action_gate(
        &self,
        req: &ActionGateRequest<'_>,
    ) -> Result<(RuleOfTwoFlags, bool), ComputerPolicyError> {
        let destructive =
            is_destructive_label(req.target_label) || req.hotkey.is_some_and(is_destructive_hotkey);
        let action_flags = RuleOfTwoFlags {
            a_ingested_untrusted: !matches!(self.trust_tier, TrustTier::T0),
            b_accessed_sensitive: req.accesses_sensitive,
            c_external_side_effect: req.is_state_changing || req.external_egress,
        };
        let effective = req.prior_flags.union(action_flags);

        if destructive && self.require_approval_for_destructive {
            validate_idempotency_key(req.idempotency_key)?;
            validate_approval_proof(
                req.approval,
                self.approval_verifying_key.as_ref(),
                req.operation,
                req.args_hash,
                req.idempotency_key.unwrap_or(""),
            )?;
            return Ok((effective, true));
        }

        let rule_of_two_escalate =
            effective.all_three() || (effective.a_ingested_untrusted && req.external_egress);
        if rule_of_two_escalate && self.require_approval_for_destructive {
            validate_approval_proof(
                req.approval,
                self.approval_verifying_key.as_ref(),
                req.operation,
                req.args_hash,
                req.idempotency_key.unwrap_or(""),
            )
            .map_err(|err| ComputerPolicyError::RuleOfTwoEscalationRequired {
                risk_score: effective.risk_score(),
                reason: err.to_string(),
            })?;
            return Ok((effective, true));
        }

        Ok((effective, false))
    }

    /// Returns the configured session timeout as a [`Duration`].
    #[must_use]
    pub fn session_timeout(&self) -> Duration {
        Duration::from_millis(u64::from(self.session_timeout_ms))
    }
}

/// Parameters evaluated by [`ComputerPolicy::validate_action_gate`] (`CUA-006`).
#[derive(Debug, Clone, Copy)]
pub struct ActionGateRequest<'a> {
    /// Target UI node label (checked against [`DESTRUCTIVE_LABEL_TOKENS`]).
    pub target_label: &'a str,
    /// Optional hotkey chord (checked against [`DESTRUCTIVE_HOTKEYS`]).
    pub hotkey: Option<&'a str>,
    /// Whether the action mutates UI or application state.
    pub is_state_changing: bool,
    /// Whether the action accesses sensitive/secret data (Rule-of-Two `B`).
    pub accesses_sensitive: bool,
    /// Whether the action triggers external egress (Rule-of-Two `C` escalation).
    pub external_egress: bool,
    /// Prior Rule-of-Two session flags.
    pub prior_flags: RuleOfTwoFlags,
    /// Optional human/gateway approval proof.
    pub approval: Option<&'a ApprovalProof>,
    /// Optional mutation idempotency key.
    pub idempotency_key: Option<&'a str>,
    /// Operation name bound into the `ApprovalProof` signature (`gap-approval-v1`).
    pub operation: &'a str,
    /// BLAKE3 digest of canonical mutation arguments bound into the `ApprovalProof` signature.
    pub args_hash: [u8; 32],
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

fn validate_approval_proof(
    approval: Option<&ApprovalProof>,
    verifying_key: Option<&Ed25519VerifyingKey>,
    operation: &str,
    args_hash: [u8; 32],
    idempotency_key: &str,
) -> Result<(), ComputerPolicyError> {
    let Some(proof) = approval else {
        return Err(ComputerPolicyError::ApprovalRequired {
            reason: "missing ApprovalProof".to_owned(),
        });
    };
    if proof.approval_id.trim().is_empty()
        || proof.decided_by.trim().is_empty()
        || proof.signature.trim().is_empty()
    {
        return Err(ComputerPolicyError::ApprovalRequired {
            reason: "ApprovalProof must include non-empty approval_id, decided_by, and signature"
                .to_owned(),
        });
    }
    let Some(decided_at) = proof.decided_at.as_ref() else {
        return Err(ComputerPolicyError::ApprovalRequired {
            reason: "ApprovalProof must include decided_at timestamp".to_owned(),
        });
    };
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0_i64, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
    if (now_secs - decided_at.seconds).abs() > MAX_APPROVAL_AGE_SECS {
        return Err(ComputerPolicyError::ApprovalRequired {
            reason: "ApprovalProof decided_at timestamp is stale or outside allowed clock skew"
                .to_owned(),
        });
    }
    let Some(vk) = verifying_key else {
        return Err(ComputerPolicyError::ApprovalRequired {
            reason: "approval_verifying_key is not configured (fail-closed)".to_owned(),
        });
    };
    let raw_sig =
        base64url_decode(&proof.signature).map_err(|_| ComputerPolicyError::ApprovalRequired {
            reason: "malformed base64url ApprovalProof signature".to_owned(),
        })?;
    let msg = approval_signing_bytes(proof, operation, args_hash, idempotency_key);
    vk.verify(&msg, &raw_sig)
        .map_err(|_| ComputerPolicyError::ApprovalRequired {
            reason: "invalid ApprovalProof Ed25519 signature or argument binding".to_owned(),
        })?;
    Ok(())
}

fn validate_idempotency_key(raw: Option<&str>) -> Result<(), ComputerPolicyError> {
    let Some(value) = raw else {
        return Err(ComputerPolicyError::IdempotencyKeyRequired {
            reason: "missing ctx.idempotency_key".to_owned(),
        });
    };
    IdempotencyKey::new(value).map_err(|err| ComputerPolicyError::IdempotencyKeyRequired {
        reason: err.to_string(),
    })?;
    Ok(())
}

/// Returns `true` if `label` contains a destructive action token on ASCII word boundaries (`CUA-006`).
#[must_use]
pub fn is_destructive_label(label: &str) -> bool {
    let lower = label.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }
    DESTRUCTIVE_LABEL_TOKENS.iter().any(|token| {
        let mut start = 0usize;
        while let Some(offset) = lower[start..].find(token) {
            let idx = start + offset;
            let end = idx + token.len();
            let before_ok = idx == 0 || !lower.as_bytes()[idx - 1].is_ascii_alphanumeric();
            let after_ok = end == lower.len() || !lower.as_bytes()[end].is_ascii_alphanumeric();
            if before_ok && after_ok {
                return true;
            }
            start = idx + 1;
        }
        false
    })
}

/// Canonicalizes a keyboard shortcut and returns `true` if it matches [`DESTRUCTIVE_HOTKEYS`] (`CUA-006`).
#[must_use]
pub fn is_destructive_hotkey(hotkey: &str) -> bool {
    let Some(canonical) = canonicalize_hotkey(hotkey) else {
        return false;
    };
    DESTRUCTIVE_HOTKEYS.contains(&canonical.as_str())
}

fn canonicalize_hotkey(hotkey: &str) -> Option<String> {
    let mut cmd = false;
    let mut ctrl = false;
    let mut alt = false;
    let mut shift = false;
    let mut keys: Vec<String> = Vec::new();

    for part in hotkey.split(['+', '-']) {
        let token = part.trim().to_ascii_lowercase();
        if token.is_empty() {
            continue;
        }
        match token.as_str() {
            "cmd" | "command" | "meta" | "super" | "win" | "windows" => cmd = true,
            "ctrl" | "control" => ctrl = true,
            "alt" | "option" | "opt" => alt = true,
            "shift" => shift = true,
            "del" | "delete" => keys.push("delete".to_owned()),
            "bksp" | "backspace" => keys.push("backspace".to_owned()),
            other => keys.push(other.to_owned()),
        }
    }
    if keys.is_empty() {
        return None;
    }
    keys.sort_unstable();
    let mut parts = Vec::with_capacity(4 + keys.len());
    if cmd {
        parts.push("cmd".to_owned());
    }
    if ctrl {
        parts.push("ctrl".to_owned());
    }
    if alt {
        parts.push("alt".to_owned());
    }
    if shift {
        parts.push("shift".to_owned());
    }
    parts.extend(keys);
    Some(parts.join("+"))
}

/// Escapes case-insensitive `<gap:untrusted` and `</gap:untrusted` tags to prevent delimiter breakout (`SEC-083`).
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

/// Wraps untrusted UI text with `<gap:untrusted source="...">...</gap:untrusted>` when `trust != T0` (`CUA-002`, `SEC-083`).
#[must_use]
pub fn spotlight_text(trust: TrustTier, source: &str, text: &str) -> String {
    match trust {
        TrustTier::T0 => text.to_owned(),
        TrustTier::T1 | TrustTier::T2 => {
            let escaped_source = source
                .replace('&', "&amp;")
                .replace('"', "&quot;")
                .replace('<', "&lt;")
                .replace('>', "&gt;");
            let escaped_body = escape_spotlight_tags(text);
            format!("<gap:untrusted source=\"{escaped_source}\">{escaped_body}</gap:untrusted>")
        }
    }
}

/// Returns `true` if a node represents a password, OTP, PIN, or secure input field (`CUA-005`).
#[must_use]
pub fn is_secure_node(role: &str, is_secure: bool, name: &str) -> bool {
    if is_secure {
        return true;
    }
    let role_lower = role.trim().to_ascii_lowercase();
    if SECURE_ROLES.contains(&role_lower.as_str()) {
        return true;
    }
    let is_text_input = role_lower.contains("textfield")
        || role_lower.contains("textinput")
        || role_lower.contains("text_field")
        || role_lower == "entry"
        || role_lower == "edit"
        || role_lower == "textbox";
    if is_text_input {
        let name_lower = name.trim().to_ascii_lowercase();
        return name_lower.contains("password")
            || name_lower.contains("passcode")
            || name_lower.contains("secret")
            || name_lower.contains("otp")
            || name_lower.contains("pin");
    }
    false
}

/// Masks a node's value when `mask_sensitive = true` and the node is classified as secure (`CUA-005`).
#[must_use]
pub fn mask_node_if_sensitive(node: &AxNode, mask_sensitive: bool) -> AxNode {
    let mut out = node.clone();
    if mask_sensitive && is_secure_node(&out.role, out.is_secure, &out.name) {
        out.value = Some(SECRET_MASK.to_owned());
        out.is_secure = true;
        out.masked = true;
    }
    out
}

/// Bounding box normalized into `[0..1000]` screen coordinates (`CUA-007`, `CUA-013`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct NormalizedRect {
    /// Left coordinate in `0..=1000`.
    pub x: u16,
    /// Top coordinate in `0..=1000`.
    pub y: u16,
    /// Width in `0..=1000`.
    pub width: u16,
    /// Height in `0..=1000`.
    pub height: u16,
}

impl NormalizedRect {
    /// Converts pixel coordinates to clamped `[0..1000]` normalized space without panicking on zero dimensions.
    #[must_use]
    pub fn from_pixels(
        px_x: i32,
        px_y: i32,
        px_w: u32,
        px_h: u32,
        screen_w: u32,
        screen_h: u32,
    ) -> Self {
        let norm_axis = |v: i64, max: u32| -> u16 {
            if max == 0 {
                return 0;
            }
            let clamped = v.clamp(0, i64::from(max));
            let scaled = (clamped * i64::from(NORMALIZED_COORD_MAX)) / i64::from(max);
            u16::try_from(scaled.clamp(0, i64::from(NORMALIZED_COORD_MAX)))
                .unwrap_or(NORMALIZED_COORD_MAX)
        };
        let x = norm_axis(i64::from(px_x), screen_w);
        let y = norm_axis(i64::from(px_y), screen_h);
        let w = norm_axis(i64::from(px_w), screen_w).min(NORMALIZED_COORD_MAX.saturating_sub(x));
        let h = norm_axis(i64::from(px_h), screen_h).min(NORMALIZED_COORD_MAX.saturating_sub(y));
        Self {
            x,
            y,
            width: w,
            height: h,
        }
    }

    /// Clamps any pre-normalized coordinates into `[0..1000]`.
    #[must_use]
    pub fn clamp(self) -> Self {
        let x = self.x.min(NORMALIZED_COORD_MAX);
        let y = self.y.min(NORMALIZED_COORD_MAX);
        Self {
            x,
            y,
            width: self.width.min(NORMALIZED_COORD_MAX.saturating_sub(x)),
            height: self.height.min(NORMALIZED_COORD_MAX.saturating_sub(y)),
        }
    }
}

/// Deterministic Set-of-Mark annotation anchored to a pinned AX node ID (`CUA-007`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetOfMarkEntry {
    /// Deterministic integer mark index (`1..=N`).
    pub mark_id: u32,
    /// Stable accessibility node handle.
    pub node_id: String,
    /// Normalized `[0..1000]` bounding box of the node.
    pub bounds: NormalizedRect,
}

/// Bounded, non-cacheable screenshot payload carrying a BLAKE3 digest (`CUA-007`, `CUA-014`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScreenCapture {
    /// Source viewport width in pixels.
    pub width: u32,
    /// Source viewport height in pixels.
    pub height: u32,
    /// Image MIME type (e.g. `"image/png"`).
    pub mime_type: String,
    /// Raw encoded image bytes (bounded by `max_screenshot_bytes`).
    pub data: Vec<u8>,
    /// Lowercase hex BLAKE3 digest over `data`.
    pub blake3_hex: String,
    /// Coordinate space marker (`"normalized_0_1000"`).
    pub coord_space: String,
    /// Always `false` (`CUA-007`, `CUA-014`: excluded from `ResponseCache`).
    pub cacheable: bool,
    /// Optional deterministic Set-of-Mark annotations (`allow_set_of_mark = true`).
    pub set_of_mark: Vec<SetOfMarkEntry>,
}

/// Validates opt-in policy, byte ceiling, Set-of-Mark flag, and attaches BLAKE3 digest (`CUA-007`).
pub fn finalize_screen_capture(
    policy: &ComputerPolicy,
    data: Vec<u8>,
    mime_type: String,
    width: u32,
    height: u32,
    set_of_mark: Vec<SetOfMarkEntry>,
) -> Result<ScreenCapture, ComputerPolicyError> {
    if !policy.allow_screenshots {
        return Err(ComputerPolicyError::ScreenshotsDisabled);
    }
    let max_bytes = usize::try_from(policy.max_screenshot_bytes).unwrap_or(usize::MAX);
    if data.len() > max_bytes {
        return Err(ComputerPolicyError::ScreenshotTooLarge {
            bytes: data.len(),
            max_bytes,
        });
    }
    if !set_of_mark.is_empty() && !policy.allow_set_of_mark {
        return Err(ComputerPolicyError::SetOfMarkDisabled);
    }
    let blake3_hex = hex_encode(&blake3_hash(&data));
    let marks = set_of_mark
        .into_iter()
        .map(|mut m| {
            m.bounds = m.bounds.clamp();
            m
        })
        .collect();
    Ok(ScreenCapture {
        width,
        height,
        mime_type,
        data,
        blake3_hex,
        coord_space: "normalized_0_1000".to_owned(),
        cacheable: false,
        set_of_mark: marks,
    })
}

/// Cooperative latching kill switch halting all active desktop operations (`CUA-010`, `INV-12`).
#[derive(Debug, Clone, Default)]
pub struct KillSwitch {
    tripped: Arc<AtomicBool>,
    notify: Arc<Notify>,
}

impl KillSwitch {
    /// Creates an untripped [`KillSwitch`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Trips the kill switch and wakes all waiters.
    pub fn trigger(&self) {
        self.tripped.store(true, Ordering::Release);
        self.notify.notify_waiters();
    }

    /// Returns `true` once [`Self::trigger`] has been called.
    #[must_use]
    pub fn is_triggered(&self) -> bool {
        self.tripped.load(Ordering::Acquire)
    }

    /// Awaits until the kill switch is triggered.
    pub async fn triggered(&self) {
        while !self.is_triggered() {
            self.notify.notified().await;
        }
    }
}

/// Per-session action counter, cooperative kill switch, and deadline budget (`CUA-010`, `INV-12`).
#[derive(Debug, Clone)]
pub struct SessionBudget {
    kill_switch: KillSwitch,
    max_actions: u32,
    used_actions: Arc<AtomicU32>,
    in_flight: Arc<AtomicUsize>,
    deadline: Instant,
}

impl SessionBudget {
    /// Creates a new [`SessionBudget`] bounded by `max_actions` and `timeout`.
    #[must_use]
    pub fn new(kill_switch: KillSwitch, max_actions: u32, timeout: Duration) -> Self {
        Self {
            kill_switch,
            max_actions,
            used_actions: Arc::new(AtomicU32::new(0)),
            in_flight: Arc::new(AtomicUsize::new(0)),
            deadline: Instant::now() + timeout,
        }
    }

    /// Checks kill switch & deadline and atomically consumes one action slot (`CUA-010`).
    pub fn acquire_action(&self) -> Result<u32, ComputerPolicyError> {
        self.check_alive()?;
        let updated =
            self.used_actions
                .try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                    (current < self.max_actions).then_some(current + 1)
                });
        match updated {
            Ok(prev) => Ok(prev + 1),
            Err(_) => Err(ComputerPolicyError::SessionActionCapExceeded {
                limit: self.max_actions,
            }),
        }
    }

    /// Verifies kill switch and deadline are still healthy without consuming an action slot.
    pub fn check_alive(&self) -> Result<(), ComputerPolicyError> {
        if self.kill_switch.is_triggered() {
            return Err(ComputerPolicyError::KillSwitchTriggered);
        }
        if Instant::now() >= self.deadline {
            return Err(ComputerPolicyError::SessionDeadlineExceeded);
        }
        Ok(())
    }

    /// Returns the number of actions consumed in this session.
    #[must_use]
    pub fn actions_used(&self) -> u32 {
        self.used_actions.load(Ordering::Acquire)
    }

    /// Returns the number of currently active RAII [`DeadlineGuard`] instances.
    #[must_use]
    pub fn in_flight(&self) -> usize {
        self.in_flight.load(Ordering::Acquire)
    }

    /// Starts an RAII cancel-on-drop [`DeadlineGuard`] bounded by `self.deadline` and optional caller deadline.
    pub fn start_guard(
        &self,
        caller_deadline: Option<Instant>,
        caller_cancelled: bool,
    ) -> Result<DeadlineGuard, ComputerPolicyError> {
        if self.kill_switch.is_triggered() {
            return Err(ComputerPolicyError::KillSwitchTriggered);
        }
        let effective_deadline = match caller_deadline {
            Some(d) => d.min(self.deadline),
            None => self.deadline,
        };
        if caller_cancelled || Instant::now() >= effective_deadline {
            return Err(ComputerPolicyError::SessionDeadlineExceeded);
        }
        let cancelled = Arc::new(AtomicBool::new(false));
        let in_flight = Arc::clone(&self.in_flight);
        in_flight.fetch_add(1, Ordering::AcqRel);
        Ok(DeadlineGuard {
            cancelled,
            in_flight,
            kill_switch: self.kill_switch.clone(),
            deadline: effective_deadline,
        })
    }
}

/// RAII cancel-on-drop deadline guard (`CUA-010`, `INV-12`).
///
/// Dropping this guard flips the shared cancellation flag to `true` and decrements the session's
/// in-flight counter so underlying driver work stops cooperatively without leaking permits.
#[derive(Debug)]
pub struct DeadlineGuard {
    cancelled: Arc<AtomicBool>,
    in_flight: Arc<AtomicUsize>,
    kill_switch: KillSwitch,
    deadline: Instant,
}

impl DeadlineGuard {
    /// Returns a handle to the cancellation flag flipped automatically on drop.
    #[must_use]
    pub fn cancellation_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.cancelled)
    }

    /// Returns `true` if dropped, killed, or past its deadline.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
            || self.kill_switch.is_triggered()
            || Instant::now() >= self.deadline
    }

    /// Returns remaining time before deadline expires.
    #[must_use]
    pub fn remaining(&self) -> Duration {
        self.deadline.saturating_duration_since(Instant::now())
    }

    /// Fails with a typed policy error if killed or past deadline.
    pub fn check_active(&self) -> Result<(), ComputerPolicyError> {
        if self.kill_switch.is_triggered() {
            return Err(ComputerPolicyError::KillSwitchTriggered);
        }
        if self.cancelled.load(Ordering::Acquire) || Instant::now() >= self.deadline {
            return Err(ComputerPolicyError::SessionDeadlineExceeded);
        }
        Ok(())
    }
}

impl Drop for DeadlineGuard {
    fn drop(&mut self) {
        self.cancelled.store(true, Ordering::Release);
        self.in_flight.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Snapshot of a window's semantic accessibility tree (`CUA-001`, `CUA-013`, `CUA-014`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AxTreeSnapshot {
    /// Deterministic snapshot handle for incremental diffing (`CUA-013`).
    pub snapshot_id: String,
    /// Pinned GAP snapshot generation (`INV-01`, `CUA-014`).
    pub generation: u64,
    /// Owning application identifier.
    pub app_id: String,
    /// Window identifier.
    pub window_id: String,
    /// Spotlighted window title (`CUA-002`).
    pub window_title: String,
    /// Accessibility nodes with normalized `[0..1000]` bounds and masked secrets (`CUA-005`).
    pub nodes: Vec<AxNode>,
    /// Always `false` (`CUA-014`: excluded from `ResponseCache`).
    pub cacheable: bool,
}

/// Per-node field diff produced by [`diff_ax_trees`] (`CUA-013`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AxNodeChange {
    /// Stable node identifier.
    pub node_id: String,
    /// Updated role if changed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    /// Updated name if changed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Updated masked value if changed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<Option<String>>,
    /// Updated normalized bounding box if changed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bounds: Option<NormalizedRect>,
    /// Updated enabled state if changed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    /// Updated focus state if changed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub focused: Option<bool>,
}

/// Compact incremental diff between two accessibility tree snapshots (`CUA-013`, `CUA-014`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AxTreeDiff {
    /// Base snapshot handle.
    pub base_snapshot_id: String,
    /// Target snapshot handle.
    pub new_snapshot_id: String,
    /// Newly added nodes.
    pub added: Vec<AxNode>,
    /// Node IDs removed since `base_snapshot_id`.
    pub removed: Vec<String>,
    /// Nodes whose role, label, value, bounds, or state changed.
    pub updated: Vec<AxNodeChange>,
    /// Count of unchanged nodes omitted to conserve token budget (`CUA-013`).
    pub unchanged_count: usize,
    /// Always `false` (`CUA-014`).
    pub cacheable: bool,
}

/// Computes a deterministic incremental diff keyed by stable `node_id` (`CUA-013`).
#[must_use]
pub fn diff_ax_trees(prev: &AxTreeSnapshot, next: &AxTreeSnapshot) -> AxTreeDiff {
    let prev_map: BTreeMap<&str, &AxNode> =
        prev.nodes.iter().map(|n| (n.node_id.as_str(), n)).collect();
    let next_map: BTreeMap<&str, &AxNode> =
        next.nodes.iter().map(|n| (n.node_id.as_str(), n)).collect();

    let mut added = Vec::new();
    let mut removed = Vec::new();
    let mut updated = Vec::new();
    let mut unchanged_count = 0usize;

    for (id, old_node) in &prev_map {
        if !next_map.contains_key(id) {
            removed.push((*id).to_owned());
        } else if let Some(new_node) = next_map.get(id) {
            let role = (old_node.role != new_node.role).then(|| new_node.role.clone());
            let name = (old_node.name != new_node.name).then(|| new_node.name.clone());
            let value = (old_node.value != new_node.value).then(|| new_node.value.clone());
            let bounds = (old_node.bounds != new_node.bounds).then_some(new_node.bounds);
            let enabled = (old_node.enabled != new_node.enabled).then_some(new_node.enabled);
            let focused = (old_node.focused != new_node.focused).then_some(new_node.focused);
            if role.is_some()
                || name.is_some()
                || value.is_some()
                || bounds.is_some()
                || enabled.is_some()
                || focused.is_some()
            {
                updated.push(AxNodeChange {
                    node_id: (*id).to_owned(),
                    role,
                    name,
                    value,
                    bounds,
                    enabled,
                    focused,
                });
            } else {
                unchanged_count += 1;
            }
        }
    }

    for (id, new_node) in &next_map {
        if !prev_map.contains_key(id) {
            added.push((*new_node).clone());
        }
    }

    AxTreeDiff {
        base_snapshot_id: prev.snapshot_id.clone(),
        new_snapshot_id: next.snapshot_id.clone(),
        added,
        removed,
        updated,
        unchanged_count,
        cacheable: false,
    }
}
