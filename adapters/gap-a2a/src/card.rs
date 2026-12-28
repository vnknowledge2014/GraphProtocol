//! Deterministic `A2A v1.0` `AgentCard` generation and JWS signing/verification (`CMP-020`, `Q-12`, `Q-15`).
//!
//! Skills are synthesized strictly from [`TrustTier::T0`] and [`TrustTier::T1`] branch metadata
//! and capability groups (`INV-05`, `INV-07`); untrusted [`TrustTier::T2`] branch descriptions are
//! never reflected into advertised `AgentCard` JSON.

use std::collections::BTreeMap;

use gap_core::config::{A2aRuntimeProfile, A2aSectionConfig};
use gap_core::error::{ErrorCode, GapError, GapResult};
use gap_core::snapshot::{BranchStatus, Snapshot, TrustTier};
use gap_sec::crypto::{
    Ed25519SigningKey, Ed25519VerifyingKey, MlDsa65SigningKey, MlDsa65VerifyingKey,
    base64url_decode, base64url_encode,
};
use gap_sec::json::JsonValue;
use gap_sec::vault::Redactor;

use crate::wire::{
    A2A_PROTOCOL_VERSION, GAP_FLEET_INTROSPECTION_EXT_URI, GAP_RUNTIME_PROFILE_EXT_URI,
    GAP_TRACE_EXT_URI,
};

/// Normalized forbidden JSON keys stripped/rejected from public `AgentCard` / `RuntimeProfile`
/// payloads to prevent model/provider/sampling/prompt/secret fingerprinting (`PROF-002`, `INV-15`).
pub const FORBIDDEN_PROFILE_KEYS: &[&str] = &[
    "model",
    "modelid",
    "modelname",
    "modelfamily",
    "checkpoint",
    "checkpointid",
    "weights",
    "weightshash",
    "revision",
    "gguf",
    "safetensors",
    "quantization",
    "parametercount",
    "paramsb",
    "paramcount",
    "parameterclass",
    "architecture",
    "temperature",
    "topp",
    "topk",
    "minp",
    "seed",
    "presencepenalty",
    "frequencypenalty",
    "repeatpenalty",
    "sampling",
    "samplingconfig",
    "samplingbounds",
    "provider",
    "apiprovider",
    "apikey",
    "bearer",
    "bearertoken",
    "token",
    "accesstoken",
    "refreshtoken",
    "idtoken",
    "secret",
    "secretref",
    "dsn",
    "internaldsn",
    "password",
    "passwd",
    "privatekey",
    "authorization",
    "cookie",
    "setcookie",
    "credential",
    "env",
    "systemprompt",
    "systeminstruction",
    "developerprompt",
    "instructions",
    "fleetpeers",
    "peernodes",
    "warmmodels",
    "vramfreemb",
    "hardwareload",
    "activeslots",
];

const FORBIDDEN_TEXT_MARKERS: &[&str] = &[
    "gpt-",
    "claude-",
    "gemini-",
    "llama-",
    "qwen",
    "mistral",
    "deepseek",
    "phi-",
    ".gguf",
    ".safetensors",
    "checkpoint",
    "temperature=",
    "top_p=",
    "top_k=",
    "seed=",
    "system prompt",
    "system_prompt",
    "api_key",
    "apikey",
    "secret_ref",
    "bearer ",
    "sk-",
    "akia",
    "ghp_",
    "aiza",
    "-----begin ",
    "ignore previous",
];

/// Coarse execution model advertised in public [`RuntimeProfile`] (`PROF-001`, `PROF-003`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ExecutionClass {
    /// Purely deterministic rule/schema execution (no model calls on hot path).
    Deterministic,
    /// Deterministic execution plane with optional advisory routing/assist.
    Hybrid,
    /// Autonomous multi-step task agent execution.
    Autonomous,
}

impl ExecutionClass {
    /// Canonical `snake_case` wire string.
    #[must_use]
    pub const fn as_wire_str(self) -> &'static str {
        match self {
            Self::Deterministic => "deterministic",
            Self::Hybrid => "hybrid",
            Self::Autonomous => "autonomous",
        }
    }

    /// Parses a wire string into [`ExecutionClass`].
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::ValidationError`] on unrecognized values.
    pub fn from_wire_str(raw: &str) -> GapResult<Self> {
        match raw {
            "deterministic" => Ok(Self::Deterministic),
            "hybrid" => Ok(Self::Hybrid),
            "autonomous" => Ok(Self::Autonomous),
            other => Err(GapError::new(
                ErrorCode::ValidationError,
                format!("unknown ExecutionClass `{other}`"),
            )),
        }
    }
}

/// Data/compute locality advertised in public [`RuntimeProfile`] (`PROF-003`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LocalityClass {
    /// All execution and data processing remain strictly on local hardware/LAN.
    LocalOnly,
    /// Local-first with optional cloud fallback when policy permits.
    Hybrid,
    /// Cloud-hosted execution.
    CloudOnly,
}

impl LocalityClass {
    /// Canonical `snake_case` wire string.
    #[must_use]
    pub const fn as_wire_str(self) -> &'static str {
        match self {
            Self::LocalOnly => "local_only",
            Self::Hybrid => "hybrid",
            Self::CloudOnly => "cloud_only",
        }
    }

    /// Parses a wire string into [`LocalityClass`].
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::ValidationError`] on unrecognized values.
    pub fn from_wire_str(raw: &str) -> GapResult<Self> {
        match raw {
            "local_only" => Ok(Self::LocalOnly),
            "hybrid" => Ok(Self::Hybrid),
            "cloud_only" => Ok(Self::CloudOnly),
            other => Err(GapError::new(
                ErrorCode::ValidationError,
                format!("unknown LocalityClass `{other}`"),
            )),
        }
    }
}

/// Coarse relative execution cost bucket advertised in public [`RuntimeProfile`] (`PROF-003`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CostTier {
    /// Zero marginal per-request cost (local / free tier).
    Free,
    /// Low relative cost.
    Low,
    /// Moderate relative cost.
    Medium,
    /// High relative cost.
    High,
    /// Usage-metered external billing.
    Metered,
}

impl CostTier {
    /// Canonical `snake_case` wire string.
    #[must_use]
    pub const fn as_wire_str(self) -> &'static str {
        match self {
            Self::Free => "free",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Metered => "metered",
        }
    }

    /// Parses a wire string into [`CostTier`].
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::ValidationError`] on unrecognized values.
    pub fn from_wire_str(raw: &str) -> GapResult<Self> {
        match raw {
            "free" => Ok(Self::Free),
            "low" => Ok(Self::Low),
            "medium" => Ok(Self::Medium),
            "high" => Ok(Self::High),
            "metered" => Ok(Self::Metered),
            other => Err(GapError::new(
                ErrorCode::ValidationError,
                format!("unknown CostTier `{other}`"),
            )),
        }
    }
}

/// Coarse runtime capability flags advertised in public [`RuntimeProfile`] (`PROF-003`, `MED-002`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeCapabilities {
    /// Supports streaming SSE task events.
    pub streaming: bool,
    /// Supports resumable checkpoints and `INPUT_REQUIRED` continuation.
    pub resumable_tasks: bool,
    /// Supports out-of-band `ArtifactRef` parts (`MED-001`, `MED-002`).
    pub artifact_refs: bool,
    /// Supports structured tool invocation.
    pub tool_calling: bool,
    /// Supports schema-validated structured outputs.
    pub structured_output: bool,
    /// Coarse declared maximum input context budget in tokens (`>= 1` when set).
    pub max_context_tokens: Option<u32>,
    /// Recommended chunk size in tokens for callers sending large payloads (`<= max_context_tokens`).
    pub recommended_chunk_tokens: Option<u32>,
}

impl Default for RuntimeCapabilities {
    fn default() -> Self {
        Self {
            streaming: true,
            resumable_tasks: true,
            artifact_refs: true,
            tool_calling: true,
            structured_output: true,
            max_context_tokens: None,
            recommended_chunk_tokens: None,
        }
    }
}

impl RuntimeCapabilities {
    /// Encodes to deterministic JSON DOM.
    #[must_use]
    pub fn to_json_value(&self) -> JsonValue {
        let mut obj = BTreeMap::new();
        obj.insert("streaming".to_owned(), JsonValue::Bool(self.streaming));
        obj.insert(
            "resumableTasks".to_owned(),
            JsonValue::Bool(self.resumable_tasks),
        );
        obj.insert(
            "artifactRefs".to_owned(),
            JsonValue::Bool(self.artifact_refs),
        );
        obj.insert("toolCalling".to_owned(), JsonValue::Bool(self.tool_calling));
        obj.insert(
            "structuredOutput".to_owned(),
            JsonValue::Bool(self.structured_output),
        );
        if let Some(max_ctx) = self.max_context_tokens {
            obj.insert(
                "maxContextTokens".to_owned(),
                JsonValue::Int(i64::from(max_ctx)),
            );
        }
        if let Some(chunk) = self.recommended_chunk_tokens {
            obj.insert(
                "recommendedChunkTokens".to_owned(),
                JsonValue::Int(i64::from(chunk)),
            );
        }
        JsonValue::Object(obj)
    }

    /// Parses [`RuntimeCapabilities`] from JSON DOM, rejecting forbidden fingerprint keys (`PROF-002`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::ValidationError`] on forbidden keys or invalid token bounds.
    pub fn from_json_value(val: &JsonValue) -> GapResult<Self> {
        let map = val.as_object().ok_or_else(|| {
            GapError::new(
                ErrorCode::ValidationError,
                "RuntimeCapabilities must be a JSON object",
            )
        })?;
        validate_no_fingerprint_json(val, "runtimeProfile.capabilities")?;
        const ALLOWED: &[&str] = &[
            "streaming",
            "resumableTasks",
            "artifactRefs",
            "toolCalling",
            "structuredOutput",
            "maxContextTokens",
            "recommendedChunkTokens",
        ];
        for key in map.keys() {
            if !ALLOWED.contains(&key.as_str()) {
                return Err(GapError::new(
                    ErrorCode::ValidationError,
                    format!("unexpected key `{key}` in RuntimeCapabilities (PROF-002)"),
                ));
            }
        }
        let opt_u32 = |key: &str| -> GapResult<Option<u32>> {
            match map.get(key) {
                None | Some(JsonValue::Null) => Ok(None),
                Some(v) => {
                    let raw = v.as_i64().ok_or_else(|| {
                        GapError::new(
                            ErrorCode::ValidationError,
                            format!("capabilities.{key} must be an integer"),
                        )
                    })?;
                    let n = u32::try_from(raw).map_err(|_| {
                        GapError::new(
                            ErrorCode::ValidationError,
                            format!("capabilities.{key} out of u32 range"),
                        )
                    })?;
                    if n == 0 {
                        return Err(GapError::new(
                            ErrorCode::ValidationError,
                            format!("capabilities.{key} must be >= 1"),
                        ));
                    }
                    Ok(Some(n))
                }
            }
        };
        let caps = Self {
            streaming: map
                .get("streaming")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false),
            resumable_tasks: map
                .get("resumableTasks")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false),
            artifact_refs: map
                .get("artifactRefs")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false),
            tool_calling: map
                .get("toolCalling")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false),
            structured_output: map
                .get("structuredOutput")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false),
            max_context_tokens: opt_u32("maxContextTokens")?,
            recommended_chunk_tokens: opt_u32("recommendedChunkTokens")?,
        };
        caps.validate()?;
        Ok(caps)
    }

    /// Validates token budget invariants.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::ValidationError`] if zero or `recommended_chunk_tokens > max_context_tokens`.
    pub fn validate(&self) -> GapResult<()> {
        if self.max_context_tokens == Some(0) {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                "max_context_tokens must be >= 1",
            ));
        }
        if self.recommended_chunk_tokens == Some(0) {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                "recommended_chunk_tokens must be >= 1",
            ));
        }
        if let (Some(max_ctx), Some(rec)) = (self.max_context_tokens, self.recommended_chunk_tokens)
            && rec > max_ctx
        {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                "recommended_chunk_tokens must be <= max_context_tokens",
            ));
        }
        Ok(())
    }
}

/// Public, fingerprint-free Tier-1 A2A runtime profile carried inside
/// `AgentCard.capabilities.extensions[]` under [`GAP_RUNTIME_PROFILE_EXT_URI`] (`PROF-001`..`PROF-004`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeProfile {
    /// Active dual-tier runtime profile (`lite` default or `enterprise`).
    pub profile: A2aRuntimeProfile,
    /// Coarse execution model.
    pub execution_class: ExecutionClass,
    /// Data/compute locality class (`local_only` enforced by `gap-route` hard filter).
    pub locality: LocalityClass,
    /// Relative execution cost bucket.
    pub cost_tier: CostTier,
    /// Optional peer-claimed latency SLO in milliseconds (cross-checked empirically in `gap-balance`).
    pub latency_slo_ms: Option<u32>,
    /// Optional peer-claimed reliability in basis points (`0..=10_000`).
    pub reliability_bps: Option<u16>,
    /// Coarse capability flags and context/chunk budgets.
    pub capabilities: RuntimeCapabilities,
    /// Non-secret declared extension URIs (fleet introspection URI omitted unless active).
    pub extensions: Vec<String>,
    /// Optional sanitized concise capability note (never contains model names, keys, or prompts).
    pub notes: Option<String>,
}

impl Default for RuntimeProfile {
    fn default() -> Self {
        Self {
            profile: A2aRuntimeProfile::Lite,
            execution_class: ExecutionClass::Deterministic,
            locality: LocalityClass::LocalOnly,
            cost_tier: CostTier::Free,
            latency_slo_ms: None,
            reliability_bps: None,
            capabilities: RuntimeCapabilities::default(),
            extensions: vec![GAP_TRACE_EXT_URI.to_owned()],
            notes: None,
        }
    }
}

impl RuntimeProfile {
    /// Encodes to deterministic JSON DOM object (`AgentExtension.params`).
    #[must_use]
    pub fn to_json_value(&self) -> JsonValue {
        let mut obj = BTreeMap::new();
        let profile_str = match self.profile {
            A2aRuntimeProfile::Lite => "lite",
            A2aRuntimeProfile::Enterprise => "enterprise",
        };
        obj.insert(
            "profile".to_owned(),
            JsonValue::String(profile_str.to_owned()),
        );
        obj.insert(
            "executionClass".to_owned(),
            JsonValue::String(self.execution_class.as_wire_str().to_owned()),
        );
        obj.insert(
            "locality".to_owned(),
            JsonValue::String(self.locality.as_wire_str().to_owned()),
        );
        obj.insert(
            "costTier".to_owned(),
            JsonValue::String(self.cost_tier.as_wire_str().to_owned()),
        );
        if let Some(slo) = self.latency_slo_ms {
            obj.insert("latencySloMs".to_owned(), JsonValue::Int(i64::from(slo)));
        }
        if let Some(bps) = self.reliability_bps {
            obj.insert("reliabilityBps".to_owned(), JsonValue::Int(i64::from(bps)));
        }
        obj.insert("capabilities".to_owned(), self.capabilities.to_json_value());
        if !self.extensions.is_empty() {
            obj.insert(
                "extensions".to_owned(),
                JsonValue::Array(
                    self.extensions
                        .iter()
                        .cloned()
                        .map(JsonValue::String)
                        .collect(),
                ),
            );
        }
        if let Some(ref notes) = self.notes {
            obj.insert("notes".to_owned(), JsonValue::String(notes.clone()));
        }
        JsonValue::Object(obj)
    }

    /// Encodes into a `BTreeMap` suitable for [`AgentExtension::params`].
    #[must_use]
    pub fn to_extension_params(&self) -> BTreeMap<String, JsonValue> {
        match self.to_json_value() {
            JsonValue::Object(map) => map,
            _ => BTreeMap::new(),
        }
    }

    /// Parses and strictly sanitizes a [`RuntimeProfile`] from JSON DOM (`PROF-002`, `PROF-003`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::ValidationError`] if forbidden fingerprint keys (model names,
    /// checkpoints, sampling params, API keys, prompts, fleet details) or invalid values appear.
    pub fn from_json_value(val: &JsonValue) -> GapResult<Self> {
        Self::from_json_value_with_redactor(val, &Redactor::new())
    }

    pub(crate) fn from_json_value_with_redactor(
        val: &JsonValue,
        redactor: &Redactor,
    ) -> GapResult<Self> {
        validate_no_fingerprint_json_with_redactor(val, "runtimeProfile", redactor)?;
        let map = val.as_object().ok_or_else(|| {
            GapError::new(
                ErrorCode::ValidationError,
                "RuntimeProfile must be a JSON object",
            )
        })?;
        const ALLOWED: &[&str] = &[
            "profile",
            "executionClass",
            "locality",
            "costTier",
            "latencySloMs",
            "reliabilityBps",
            "capabilities",
            "extensions",
            "notes",
        ];
        for key in map.keys() {
            if !ALLOWED.contains(&key.as_str()) {
                return Err(GapError::new(
                    ErrorCode::ValidationError,
                    format!("unexpected key `{key}` in RuntimeProfile (PROF-002)"),
                ));
            }
        }
        let profile = match map
            .get("profile")
            .and_then(JsonValue::as_str)
            .unwrap_or("lite")
        {
            "lite" => A2aRuntimeProfile::Lite,
            "enterprise" => A2aRuntimeProfile::Enterprise,
            other => {
                return Err(GapError::new(
                    ErrorCode::ValidationError,
                    format!("unknown RuntimeProfile.profile `{other}`"),
                ));
            }
        };
        let execution_class = ExecutionClass::from_wire_str(
            map.get("executionClass")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| {
                    GapError::new(
                        ErrorCode::ValidationError,
                        "RuntimeProfile.executionClass is required",
                    )
                })?,
        )?;
        let locality = LocalityClass::from_wire_str(
            map.get("locality")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| {
                    GapError::new(
                        ErrorCode::ValidationError,
                        "RuntimeProfile.locality is required",
                    )
                })?,
        )?;
        let cost_tier =
            CostTier::from_wire_str(map.get("costTier").and_then(JsonValue::as_str).ok_or_else(
                || {
                    GapError::new(
                        ErrorCode::ValidationError,
                        "RuntimeProfile.costTier is required",
                    )
                },
            )?)?;
        let latency_slo_ms = match map.get("latencySloMs") {
            None | Some(JsonValue::Null) => None,
            Some(v) => {
                let raw = v.as_i64().ok_or_else(|| {
                    GapError::new(
                        ErrorCode::ValidationError,
                        "RuntimeProfile.latencySloMs must be an integer",
                    )
                })?;
                let n = u32::try_from(raw).map_err(|_| {
                    GapError::new(
                        ErrorCode::ValidationError,
                        "RuntimeProfile.latencySloMs out of u32 range",
                    )
                })?;
                Some(n)
            }
        };
        let reliability_bps = match map.get("reliabilityBps") {
            None | Some(JsonValue::Null) => None,
            Some(v) => {
                let raw = v.as_i64().ok_or_else(|| {
                    GapError::new(
                        ErrorCode::ValidationError,
                        "RuntimeProfile.reliabilityBps must be an integer",
                    )
                })?;
                let n = u16::try_from(raw).map_err(|_| {
                    GapError::new(
                        ErrorCode::ValidationError,
                        "RuntimeProfile.reliabilityBps out of u16 range",
                    )
                })?;
                Some(n)
            }
        };
        let capabilities = match map.get("capabilities") {
            Some(c) => RuntimeCapabilities::from_json_value(c)?,
            None => RuntimeCapabilities::default(),
        };
        let extensions = crate::wire::parse_optional_string_list(map.get("extensions"))?;
        let notes = crate::wire::opt_string(map.get("notes"))?;
        let parsed = Self {
            profile,
            execution_class,
            locality,
            cost_tier,
            latency_slo_ms,
            reliability_bps,
            capabilities,
            extensions,
            notes,
        };
        sanitize_runtime_profile_with_redactor(&parsed, redactor)
    }
}

fn normalize_key_for_fingerprint_check(key: &str) -> String {
    key.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

fn has_forbidden_text_marker(text: &str) -> Option<&'static str> {
    let lower = text.to_ascii_lowercase();
    for &marker in FORBIDDEN_TEXT_MARKERS {
        if lower.contains(marker) {
            return Some(marker);
        }
    }
    // Detect bare parameter-size fingerprints like "70b", "13b", "405b", "8x7b".
    for token in lower.split(|c: char| !c.is_ascii_alphanumeric()) {
        if let Some(num) = token.strip_suffix('b')
            && !num.is_empty()
            && num.bytes().all(|b| b.is_ascii_digit() || b == b'x')
            && num.bytes().any(|b| b.is_ascii_digit())
            && num.len() <= 5
        {
            return Some("parameter_count");
        }
    }
    None
}

fn check_public_text(field: &str, text: &str, redactor: &Redactor) -> GapResult<()> {
    let redacted = redactor.redact_text(text);
    if redacted != text {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            format!("public field `{field}` contains secret material (PROF-002, INV-15)"),
        ));
    }
    if let Some(marker) = has_forbidden_text_marker(text) {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            format!(
                "public field `{field}` contains forbidden fingerprint marker `{marker}` (PROF-002)"
            ),
        ));
    }
    Ok(())
}

/// Recursively verifies that a public JSON document contains no forbidden fingerprinting keys
/// (model names, checkpoint IDs, parameter counts, sampling params, API providers/keys, prompts)
/// and no secret values (`PROF-002`, `INV-15`).
///
/// # Errors
///
/// Returns [`ErrorCode::ValidationError`] on the first offending key or string value.
pub fn validate_no_fingerprint_json(val: &JsonValue, path: &str) -> GapResult<()> {
    validate_no_fingerprint_json_with_redactor(val, path, &Redactor::new())
}

/// Recursively verifies that a public JSON document contains no forbidden fingerprinting keys
/// and no secret values matched by `redactor` (`PROF-002`, `INV-15`).
///
/// # Errors
///
/// Returns [`ErrorCode::ValidationError`] on the first offending key or string value.
pub fn validate_no_fingerprint_json_with_redactor(
    val: &JsonValue,
    path: &str,
    redactor: &Redactor,
) -> GapResult<()> {
    validate_no_fingerprint_json_inner(val, path, redactor)
}

fn validate_no_fingerprint_json_inner(
    val: &JsonValue,
    path: &str,
    redactor: &Redactor,
) -> GapResult<()> {
    match val {
        JsonValue::String(s) => check_public_text(path, s, redactor),
        JsonValue::Array(items) => {
            for (idx, item) in items.iter().enumerate() {
                validate_no_fingerprint_json_inner(item, &format!("{path}[{idx}]"), redactor)?;
            }
            Ok(())
        }
        JsonValue::Object(map) => {
            for (k, v) in map {
                let norm = normalize_key_for_fingerprint_check(k);
                if FORBIDDEN_PROFILE_KEYS.contains(&norm.as_str()) {
                    return Err(GapError::new(
                        ErrorCode::ValidationError,
                        format!("forbidden fingerprint/secret key `{k}` at `{path}` (PROF-002)"),
                    ));
                }
                validate_no_fingerprint_json_inner(v, &format!("{path}.{k}"), redactor)?;
            }
            Ok(())
        }
        JsonValue::Null | JsonValue::Bool(_) | JsonValue::Int(_) | JsonValue::Float(_) => Ok(()),
    }
}

/// Strips forbidden fingerprinting keys recursively and redacts secret strings in place (`PROF-002`).
#[must_use]
pub fn strip_fingerprints_from_json(val: &JsonValue) -> JsonValue {
    strip_fingerprints_from_json_with_redactor(val, &Redactor::new())
}

/// Strips forbidden fingerprinting keys recursively and redacts secret strings using `redactor` (`PROF-002`).
#[must_use]
pub fn strip_fingerprints_from_json_with_redactor(
    val: &JsonValue,
    redactor: &Redactor,
) -> JsonValue {
    strip_fingerprints_inner(val, redactor)
}

fn strip_fingerprints_inner(val: &JsonValue, redactor: &Redactor) -> JsonValue {
    match val {
        JsonValue::String(s) => {
            let redacted = redactor.redact_text(s);
            if has_forbidden_text_marker(&redacted).is_some() {
                JsonValue::String("[redacted]".to_owned())
            } else {
                JsonValue::String(redacted)
            }
        }
        JsonValue::Array(items) => JsonValue::Array(
            items
                .iter()
                .map(|i| strip_fingerprints_inner(i, redactor))
                .collect(),
        ),
        JsonValue::Object(map) => {
            let mut out = BTreeMap::new();
            for (k, v) in map {
                let norm = normalize_key_for_fingerprint_check(k);
                if FORBIDDEN_PROFILE_KEYS.contains(&norm.as_str()) {
                    continue;
                }
                out.insert(k.clone(), strip_fingerprints_inner(v, redactor));
            }
            JsonValue::Object(out)
        }
        other => other.clone(),
    }
}

/// Validates and sanitizes a [`RuntimeProfile`] for public `AgentCard` emission (`PROF-002`, `PROF-003`).
///
/// Omits [`GAP_FLEET_INTROSPECTION_EXT_URI`] under [`A2aRuntimeProfile::Lite`] and rejects any
/// secret, model name, checkpoint ID, parameter count, sampling config, provider, or system prompt.
///
/// # Errors
///
/// Returns [`ErrorCode::ValidationError`] if validation or anti-fingerprinting checks fail.
pub fn sanitize_runtime_profile(profile: &RuntimeProfile) -> GapResult<RuntimeProfile> {
    sanitize_runtime_profile_with_redactor(profile, &Redactor::new())
}

/// Validates and sanitizes a [`RuntimeProfile`] for public `AgentCard` emission using `redactor`
/// (`PROF-002`, `PROF-003`, `INV-15`).
///
/// # Errors
///
/// Returns [`ErrorCode::ValidationError`] if validation or anti-fingerprinting checks fail.
pub fn sanitize_runtime_profile_with_redactor(
    profile: &RuntimeProfile,
    redactor: &Redactor,
) -> GapResult<RuntimeProfile> {
    if profile.latency_slo_ms == Some(0) {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            "RuntimeProfile.latency_slo_ms must be >= 1 when set",
        ));
    }
    if let Some(bps) = profile.reliability_bps
        && bps > 10_000
    {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            "RuntimeProfile.reliability_bps must be <= 10000",
        ));
    }
    profile.capabilities.validate()?;
    let mut extensions = Vec::with_capacity(profile.extensions.len());
    for ext in &profile.extensions {
        check_public_text("runtimeProfile.extensions[]", ext, redactor)?;
        if profile.profile == A2aRuntimeProfile::Lite && ext == GAP_FLEET_INTROSPECTION_EXT_URI {
            // `PROF-001` / `PROF-003`: lite profile never advertises fleet introspection.
            continue;
        }
        if !extensions.contains(ext) {
            extensions.push(ext.clone());
        }
    }
    let notes = match profile.notes {
        Some(ref raw) => {
            check_public_text("runtimeProfile.notes", raw, redactor)?;
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.chars().take(240).collect())
            }
        }
        None => None,
    };
    Ok(RuntimeProfile {
        profile: profile.profile,
        execution_class: profile.execution_class,
        locality: profile.locality,
        cost_tier: profile.cost_tier,
        latency_slo_ms: profile.latency_slo_ms,
        reliability_bps: profile.reliability_bps,
        capabilities: profile.capabilities.clone(),
        extensions,
        notes,
    })
}

/// Validates public [`AgentCard`] fields against anti-fingerprinting rules (`PROF-002`, `PROF-003`).
///
/// # Errors
///
/// Returns [`ErrorCode::ValidationError`] if card metadata or extensions leak secrets or model
/// fingerprints.
pub fn validate_public_agent_card(card: &AgentCard) -> GapResult<()> {
    validate_public_agent_card_with_redactor(card, &Redactor::new())
}

/// Validates public [`AgentCard`] fields against anti-fingerprinting rules using `redactor`
/// (`PROF-002`, `PROF-003`, `INV-15`).
///
/// # Errors
///
/// Returns [`ErrorCode::ValidationError`] if card metadata or extensions leak secrets or model
/// fingerprints.
pub fn validate_public_agent_card_with_redactor(
    card: &AgentCard,
    redactor: &Redactor,
) -> GapResult<()> {
    check_public_text("agentCard.name", &card.name, redactor)?;
    check_public_text("agentCard.description", &card.description, redactor)?;
    for skill in &card.skills {
        check_public_text("agentCard.skills[].id", &skill.id, redactor)?;
        check_public_text("agentCard.skills[].name", &skill.name, redactor)?;
        check_public_text(
            "agentCard.skills[].description",
            &skill.description,
            redactor,
        )?;
    }
    for ext in &card.capabilities.extensions {
        check_public_text(
            "agentCard.capabilities.extensions[].uri",
            &ext.uri,
            redactor,
        )?;
        if let Some(ref desc) = ext.description {
            check_public_text(
                "agentCard.capabilities.extensions[].description",
                desc,
                redactor,
            )?;
        }
        if let Some(ref params) = ext.params {
            let dom = JsonValue::Object(params.clone());
            if ext.uri == GAP_RUNTIME_PROFILE_EXT_URI {
                let _ = RuntimeProfile::from_json_value_with_redactor(&dom, redactor)?;
            } else {
                validate_no_fingerprint_json_inner(
                    &dom,
                    "agentCard.capabilities.extensions[].params",
                    redactor,
                )?;
            }
        }
    }
    Ok(())
}

/// Canonical A2A v1.0 `protocolBinding` literals (`SPEC-NOTES.md` `Q-12`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AgentProtocolBinding {
    /// JSON-RPC 2.0 over HTTP (`"JSONRPC"`).
    JsonRpc,
    /// HTTP+JSON + SSE (`"HTTP+JSON"`).
    HttpJson,
    /// Protobuf over gRPC (`"GRPC"`).
    Grpc,
}

impl AgentProtocolBinding {
    /// Canonical `protocolBinding` wire literal.
    #[must_use]
    pub const fn as_wire_str(self) -> &'static str {
        match self {
            Self::JsonRpc => "JSONRPC",
            Self::HttpJson => "HTTP+JSON",
            Self::Grpc => "GRPC",
        }
    }
}

/// Interface declaration inside `AgentCard.supportedInterfaces[]` (`Q-12`, `Q-15`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentInterface {
    /// Interface base URL or gRPC endpoint.
    pub url: String,
    /// Official protocol binding (`JSONRPC`, `HTTP+JSON`, `GRPC`).
    pub protocol_binding: AgentProtocolBinding,
    /// A2A protocol version (`"1.0"`).
    pub protocol_version: String,
    /// Optional routing hint echoed by A2A `v1.0.1` clients (`Q-15`).
    pub tenant: Option<String>,
}

impl AgentInterface {
    /// Encodes to JSON DOM.
    #[must_use]
    pub fn to_json_value(&self) -> JsonValue {
        let mut obj = BTreeMap::new();
        obj.insert("url".to_owned(), JsonValue::String(self.url.clone()));
        obj.insert(
            "protocolBinding".to_owned(),
            JsonValue::String(self.protocol_binding.as_wire_str().to_owned()),
        );
        obj.insert(
            "protocolVersion".to_owned(),
            JsonValue::String(self.protocol_version.clone()),
        );
        if let Some(ref tenant) = self.tenant {
            obj.insert("tenant".to_owned(), JsonValue::String(tenant.clone()));
        }
        JsonValue::Object(obj)
    }

    /// Parses an `AgentInterface` object from JSON DOM.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::ValidationError`] when required fields or bindings are invalid.
    pub fn from_json_value(val: &JsonValue) -> GapResult<Self> {
        let obj = val.as_object().ok_or_else(|| {
            GapError::new(
                ErrorCode::ValidationError,
                "AgentInterface must be a JSON object",
            )
        })?;
        let url = obj
            .get("url")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| {
                GapError::new(ErrorCode::ValidationError, "AgentInterface.url is required")
            })?
            .to_owned();
        let binding_raw = obj
            .get("protocolBinding")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| {
                GapError::new(
                    ErrorCode::ValidationError,
                    "AgentInterface.protocolBinding is required",
                )
            })?;
        let protocol_binding = match binding_raw {
            "JSONRPC" => AgentProtocolBinding::JsonRpc,
            "HTTP+JSON" => AgentProtocolBinding::HttpJson,
            "GRPC" => AgentProtocolBinding::Grpc,
            other => {
                return Err(GapError::new(
                    ErrorCode::ValidationError,
                    format!("unsupported AgentInterface.protocolBinding `{other}`"),
                ));
            }
        };
        let protocol_version = obj
            .get("protocolVersion")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| {
                GapError::new(
                    ErrorCode::ValidationError,
                    "AgentInterface.protocolVersion is required",
                )
            })?
            .to_owned();
        let tenant = obj
            .get("tenant")
            .and_then(JsonValue::as_str)
            .map(ToOwned::to_owned);
        Ok(Self {
            url,
            protocol_binding,
            protocol_version,
            tenant,
        })
    }
}

/// Declared extension inside `AgentCard.capabilities.extensions[]` (`Q-13`, `PROF-003`).
#[derive(Debug, Clone, PartialEq)]
pub struct AgentExtension {
    /// Versioned extension URI (e.g. `https://gap-protocol.org/ext/trace/v1`).
    pub uri: String,
    /// Human-readable description.
    pub description: Option<String>,
    /// Whether callers are expected to understand the extension.
    pub required: bool,
    /// Optional structured extension parameters (e.g. serialized [`RuntimeProfile`]).
    pub params: Option<BTreeMap<String, JsonValue>>,
}

impl AgentExtension {
    /// Encodes to JSON DOM.
    #[must_use]
    pub fn to_json_value(&self) -> JsonValue {
        let mut obj = BTreeMap::new();
        obj.insert("uri".to_owned(), JsonValue::String(self.uri.clone()));
        if let Some(ref desc) = self.description {
            obj.insert("description".to_owned(), JsonValue::String(desc.clone()));
        }
        obj.insert("required".to_owned(), JsonValue::Bool(self.required));
        if let Some(ref params) = self.params
            && !params.is_empty()
        {
            obj.insert("params".to_owned(), JsonValue::Object(params.clone()));
        }
        JsonValue::Object(obj)
    }

    /// Parses an `AgentExtension` object from JSON DOM.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::ValidationError`] when `uri` is missing or `params` is invalid.
    pub fn from_json_value(val: &JsonValue) -> GapResult<Self> {
        let obj = val.as_object().ok_or_else(|| {
            GapError::new(
                ErrorCode::ValidationError,
                "AgentExtension must be a JSON object",
            )
        })?;
        let uri = obj
            .get("uri")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| {
                GapError::new(ErrorCode::ValidationError, "AgentExtension.uri is required")
            })?
            .to_owned();
        let description = obj
            .get("description")
            .and_then(JsonValue::as_str)
            .map(ToOwned::to_owned);
        let required = obj
            .get("required")
            .and_then(JsonValue::as_bool)
            .unwrap_or(false);
        let params = match obj.get("params") {
            None | Some(JsonValue::Null) => None,
            Some(p) => {
                let map = p.as_object().cloned().ok_or_else(|| {
                    GapError::new(
                        ErrorCode::ValidationError,
                        "AgentExtension.params must be a JSON object",
                    )
                })?;
                if uri == GAP_RUNTIME_PROFILE_EXT_URI {
                    let _ = RuntimeProfile::from_json_value(&JsonValue::Object(map.clone()))?;
                }
                Some(map)
            }
        };
        Ok(Self {
            uri,
            description,
            required,
            params,
        })
    }
}

/// Capabilities declared in `AgentCard.capabilities` (`CMP-020`, `Q-12`).
#[derive(Debug, Clone, PartialEq)]
pub struct AgentCapabilities {
    /// SSE task streaming (`SendStreamingMessage` / `SubscribeToTask`).
    pub streaming: bool,
    /// Push notification webhooks (`false` in GAP 1.0).
    pub push_notifications: bool,
    /// Authenticated extended card endpoint (`false` in GAP 1.0, `Q-12`).
    pub extended_agent_card: bool,
    /// Declared protocol extensions (always includes GAP trace URI).
    pub extensions: Vec<AgentExtension>,
}

impl Default for AgentCapabilities {
    fn default() -> Self {
        Self {
            streaming: true,
            push_notifications: false,
            extended_agent_card: false,
            extensions: vec![AgentExtension {
                uri: GAP_TRACE_EXT_URI.to_owned(),
                description: Some("GAP loop detection and hop-limit trace propagation".to_owned()),
                required: false,
                params: None,
            }],
        }
    }
}

impl AgentCapabilities {
    /// Encodes to JSON DOM.
    #[must_use]
    pub fn to_json_value(&self) -> JsonValue {
        let mut obj = BTreeMap::new();
        obj.insert("streaming".to_owned(), JsonValue::Bool(self.streaming));
        obj.insert(
            "pushNotifications".to_owned(),
            JsonValue::Bool(self.push_notifications),
        );
        obj.insert(
            "extendedAgentCard".to_owned(),
            JsonValue::Bool(self.extended_agent_card),
        );
        if !self.extensions.is_empty() {
            obj.insert(
                "extensions".to_owned(),
                JsonValue::Array(
                    self.extensions
                        .iter()
                        .map(AgentExtension::to_json_value)
                        .collect(),
                ),
            );
        }
        JsonValue::Object(obj)
    }

    /// Parses `AgentCapabilities` from JSON DOM.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::ValidationError`] when fields have unexpected types.
    pub fn from_json_value(val: &JsonValue) -> GapResult<Self> {
        let obj = val.as_object().ok_or_else(|| {
            GapError::new(
                ErrorCode::ValidationError,
                "AgentCapabilities must be a JSON object",
            )
        })?;
        let streaming = obj
            .get("streaming")
            .and_then(JsonValue::as_bool)
            .unwrap_or(false);
        let push_notifications = obj
            .get("pushNotifications")
            .and_then(JsonValue::as_bool)
            .unwrap_or(false);
        let extended_agent_card = obj
            .get("extendedAgentCard")
            .and_then(JsonValue::as_bool)
            .unwrap_or(false);
        let mut extensions = Vec::new();
        if let Some(arr) = obj.get("extensions").and_then(JsonValue::as_array) {
            for ext in arr {
                extensions.push(AgentExtension::from_json_value(ext)?);
            }
        }
        Ok(Self {
            streaming,
            push_notifications,
            extended_agent_card,
            extensions,
        })
    }
}

/// Skill summary entry in `AgentCard.skills[]` (`CMP-020`, `Q-12`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentSkill {
    /// Stable skill identifier (`gapql`, `resolve`, or trusted branch id).
    pub id: String,
    /// Human-readable skill title.
    pub name: String,
    /// Concise summary generated deterministically without `T2` text.
    pub description: String,
    /// Required non-empty tag list (`Q-12`).
    pub tags: Vec<String>,
}

impl AgentSkill {
    /// Encodes to JSON DOM.
    #[must_use]
    pub fn to_json_value(&self) -> JsonValue {
        let mut obj = BTreeMap::new();
        obj.insert("id".to_owned(), JsonValue::String(self.id.clone()));
        obj.insert("name".to_owned(), JsonValue::String(self.name.clone()));
        obj.insert(
            "description".to_owned(),
            JsonValue::String(self.description.clone()),
        );
        obj.insert(
            "tags".to_owned(),
            JsonValue::Array(self.tags.iter().cloned().map(JsonValue::String).collect()),
        );
        JsonValue::Object(obj)
    }

    /// Parses an `AgentSkill` from JSON DOM.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::ValidationError`] when required `id`, `name`, `description`, or `tags` are missing.
    pub fn from_json_value(val: &JsonValue) -> GapResult<Self> {
        let obj = val.as_object().ok_or_else(|| {
            GapError::new(
                ErrorCode::ValidationError,
                "AgentSkill must be a JSON object",
            )
        })?;
        let id = obj
            .get("id")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| GapError::new(ErrorCode::ValidationError, "AgentSkill.id is required"))?
            .to_owned();
        let name = obj
            .get("name")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| {
                GapError::new(ErrorCode::ValidationError, "AgentSkill.name is required")
            })?
            .to_owned();
        let description = obj
            .get("description")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| {
                GapError::new(
                    ErrorCode::ValidationError,
                    "AgentSkill.description is required",
                )
            })?
            .to_owned();
        let tags_arr = obj
            .get("tags")
            .and_then(JsonValue::as_array)
            .filter(|a| !a.is_empty())
            .ok_or_else(|| {
                GapError::new(
                    ErrorCode::ValidationError,
                    "AgentSkill.tags must be a non-empty string array",
                )
            })?;
        let mut tags = Vec::with_capacity(tags_arr.len());
        for tag in tags_arr {
            let s = tag.as_str().ok_or_else(|| {
                GapError::new(
                    ErrorCode::ValidationError,
                    "AgentSkill.tags items must be strings",
                )
            })?;
            tags.push(s.to_owned());
        }
        Ok(Self {
            id,
            name,
            description,
            tags,
        })
    }
}

/// Inline detached JWS signature inside `AgentCard.signatures[]` (`CMP-020`, `Q-12`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentCardSignature {
    /// Base64url-encoded JWS protected header (`{"alg":"EdDSA","kid":"..."}`).
    pub protected: String,
    /// Base64url-encoded 64-byte Ed25519 signature over `<protected>.<base64url(jcs_payload)>`.
    pub signature: String,
}

impl AgentCardSignature {
    /// Encodes to JSON DOM.
    #[must_use]
    pub fn to_json_value(&self) -> JsonValue {
        let mut obj = BTreeMap::new();
        obj.insert(
            "protected".to_owned(),
            JsonValue::String(self.protected.clone()),
        );
        obj.insert(
            "signature".to_owned(),
            JsonValue::String(self.signature.clone()),
        );
        JsonValue::Object(obj)
    }

    /// Parses an `AgentCardSignature` from JSON DOM.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::ValidationError`] when `protected` or `signature` is missing.
    pub fn from_json_value(val: &JsonValue) -> GapResult<Self> {
        let obj = val.as_object().ok_or_else(|| {
            GapError::new(
                ErrorCode::ValidationError,
                "AgentCardSignature must be a JSON object",
            )
        })?;
        let protected = obj
            .get("protected")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| {
                GapError::new(
                    ErrorCode::ValidationError,
                    "AgentCardSignature.protected is required",
                )
            })?
            .to_owned();
        let signature = obj
            .get("signature")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| {
                GapError::new(
                    ErrorCode::ValidationError,
                    "AgentCardSignature.signature is required",
                )
            })?
            .to_owned();
        Ok(Self {
            protected,
            signature,
        })
    }
}

/// Configuration inputs used to construct a GAP gateway [`AgentCard`] (`CMP-020`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentCardConfig {
    /// Public agent name.
    pub name: String,
    /// Concise summary (generated deterministically; never contains secrets).
    pub description: String,
    /// Agent version string (for example `"0.1.0"`).
    pub version: String,
    /// Exposed `supportedInterfaces`.
    pub supported_interfaces: Vec<AgentInterface>,
    /// Optional provider organization metadata.
    pub provider_organization: Option<String>,
    /// Optional provider website URL.
    pub provider_url: Option<String>,
}

impl Default for AgentCardConfig {
    fn default() -> Self {
        Self {
            name: "gap-gateway".to_owned(),
            description: "Deterministic typed Graph Agent Protocol gateway".to_owned(),
            version: env!("CARGO_PKG_VERSION").to_owned(),
            supported_interfaces: vec![
                AgentInterface {
                    url: "http://127.0.0.1:8080".to_owned(),
                    protocol_binding: AgentProtocolBinding::HttpJson,
                    protocol_version: A2A_PROTOCOL_VERSION.to_owned(),
                    tenant: None,
                },
                AgentInterface {
                    url: "http://127.0.0.1:8080/a2a".to_owned(),
                    protocol_binding: AgentProtocolBinding::JsonRpc,
                    protocol_version: A2A_PROTOCOL_VERSION.to_owned(),
                    tenant: None,
                },
            ],
            provider_organization: Some("Graph Agent Protocol".to_owned()),
            provider_url: None,
        }
    }
}

/// Complete `A2A v1.0` `AgentCard` (`CMP-020`, `Q-12`, `Q-15`).
#[derive(Debug, Clone, PartialEq)]
pub struct AgentCard {
    /// Agent name.
    pub name: String,
    /// Agent summary.
    pub description: String,
    /// Agent version string.
    pub version: String,
    /// Required default input media types.
    pub default_input_modes: Vec<String>,
    /// Required default output media types.
    pub default_output_modes: Vec<String>,
    /// Supported protocol bindings.
    pub supported_interfaces: Vec<AgentInterface>,
    /// Capability flags and declared extensions.
    pub capabilities: AgentCapabilities,
    /// Skills surfaced safely from pinned snapshot.
    pub skills: Vec<AgentSkill>,
    /// Optional provider organization metadata.
    pub provider_organization: Option<String>,
    /// Optional provider URL.
    pub provider_url: Option<String>,
    /// Optional inline detached JWS signatures over RFC 8785 JCS JSON (`Q-12`).
    pub signatures: Vec<AgentCardSignature>,
}

impl AgentCard {
    /// Serializes the unsigned payload (`signatures` omitted) in canonical RFC 8785 JCS JSON (`Q-12`).
    #[must_use]
    pub fn canonical_unsigned_json(&self) -> String {
        self.to_json_value_inner(false).to_jcs_string()
    }

    /// Serializes the full `AgentCard` (including `signatures[]` when present) in JCS JSON.
    #[must_use]
    pub fn to_json_string(&self) -> String {
        self.to_json_value().to_jcs_string()
    }

    /// Encodes the full `AgentCard` into JSON DOM.
    #[must_use]
    pub fn to_json_value(&self) -> JsonValue {
        self.to_json_value_inner(true)
    }

    fn to_json_value_inner(&self, include_signatures: bool) -> JsonValue {
        let mut obj = BTreeMap::new();
        obj.insert("name".to_owned(), JsonValue::String(self.name.clone()));
        obj.insert(
            "description".to_owned(),
            JsonValue::String(self.description.clone()),
        );
        obj.insert(
            "version".to_owned(),
            JsonValue::String(self.version.clone()),
        );
        obj.insert(
            "defaultInputModes".to_owned(),
            JsonValue::Array(
                self.default_input_modes
                    .iter()
                    .cloned()
                    .map(JsonValue::String)
                    .collect(),
            ),
        );
        obj.insert(
            "defaultOutputModes".to_owned(),
            JsonValue::Array(
                self.default_output_modes
                    .iter()
                    .cloned()
                    .map(JsonValue::String)
                    .collect(),
            ),
        );
        obj.insert(
            "supportedInterfaces".to_owned(),
            JsonValue::Array(
                self.supported_interfaces
                    .iter()
                    .map(AgentInterface::to_json_value)
                    .collect(),
            ),
        );
        obj.insert("capabilities".to_owned(), self.capabilities.to_json_value());
        obj.insert(
            "skills".to_owned(),
            JsonValue::Array(self.skills.iter().map(AgentSkill::to_json_value).collect()),
        );
        if self.provider_organization.is_some() || self.provider_url.is_some() {
            let mut prov = BTreeMap::new();
            if let Some(ref org) = self.provider_organization {
                prov.insert("organization".to_owned(), JsonValue::String(org.clone()));
            }
            if let Some(ref url) = self.provider_url {
                prov.insert("url".to_owned(), JsonValue::String(url.clone()));
            }
            obj.insert("provider".to_owned(), JsonValue::Object(prov));
        }
        if include_signatures && !self.signatures.is_empty() {
            obj.insert(
                "signatures".to_owned(),
                JsonValue::Array(
                    self.signatures
                        .iter()
                        .map(AgentCardSignature::to_json_value)
                        .collect(),
                ),
            );
        }
        JsonValue::Object(obj)
    }

    /// Parses an [`AgentCard`] from JSON DOM, validating all v1.0 required fields (`Q-12`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::ValidationError`] if any required `AgentCard` field is missing or invalid.
    pub fn from_json_value(val: &JsonValue) -> GapResult<Self> {
        let obj = val.as_object().ok_or_else(|| {
            GapError::new(
                ErrorCode::ValidationError,
                "AgentCard must be a JSON object",
            )
        })?;
        let name = obj
            .get("name")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| GapError::new(ErrorCode::ValidationError, "AgentCard.name is required"))?
            .to_owned();
        let description = obj
            .get("description")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| {
                GapError::new(
                    ErrorCode::ValidationError,
                    "AgentCard.description is required",
                )
            })?
            .to_owned();
        let version = obj
            .get("version")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| {
                GapError::new(ErrorCode::ValidationError, "AgentCard.version is required")
            })?
            .to_owned();

        let default_input_modes =
            crate::wire::parse_optional_string_list(obj.get("defaultInputModes"))?
                .into_iter()
                .collect::<Vec<_>>();
        if default_input_modes.is_empty() {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                "AgentCard.defaultInputModes is required and must be non-empty",
            ));
        }
        let default_output_modes =
            crate::wire::parse_optional_string_list(obj.get("defaultOutputModes"))?;
        if default_output_modes.is_empty() {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                "AgentCard.defaultOutputModes is required and must be non-empty",
            ));
        }

        let ifaces_arr = obj
            .get("supportedInterfaces")
            .and_then(JsonValue::as_array)
            .filter(|a| !a.is_empty())
            .ok_or_else(|| {
                GapError::new(
                    ErrorCode::ValidationError,
                    "AgentCard.supportedInterfaces is required and must be non-empty",
                )
            })?;
        let mut supported_interfaces = Vec::with_capacity(ifaces_arr.len());
        for iface in ifaces_arr {
            supported_interfaces.push(AgentInterface::from_json_value(iface)?);
        }

        let capabilities =
            AgentCapabilities::from_json_value(obj.get("capabilities").ok_or_else(|| {
                GapError::new(
                    ErrorCode::ValidationError,
                    "AgentCard.capabilities is required",
                )
            })?)?;

        let skills_arr = obj
            .get("skills")
            .and_then(JsonValue::as_array)
            .ok_or_else(|| {
                GapError::new(ErrorCode::ValidationError, "AgentCard.skills is required")
            })?;
        let mut skills = Vec::with_capacity(skills_arr.len());
        for skill in skills_arr {
            skills.push(AgentSkill::from_json_value(skill)?);
        }

        let (provider_organization, provider_url) = match obj.get("provider") {
            Some(p) => {
                let pmap = p.as_object().ok_or_else(|| {
                    GapError::new(
                        ErrorCode::ValidationError,
                        "AgentCard.provider must be object",
                    )
                })?;
                (
                    crate::wire::opt_string(pmap.get("organization"))?,
                    crate::wire::opt_string(pmap.get("url"))?,
                )
            }
            None => (None, None),
        };

        let mut signatures = Vec::new();
        if let Some(arr) = obj.get("signatures").and_then(JsonValue::as_array) {
            for sig in arr {
                signatures.push(AgentCardSignature::from_json_value(sig)?);
            }
        }

        Ok(Self {
            name,
            description,
            version,
            default_input_modes,
            default_output_modes,
            supported_interfaces,
            capabilities,
            skills,
            provider_organization,
            provider_url,
            signatures,
        })
    }
}

/// Builds a deterministic `A2A v1.0` [`AgentCard`] from the pinned [`Snapshot`] (`CMP-020`, `Q-12`).
///
/// Only `Active` branches at [`TrustTier::T0`] or [`TrustTier::T1`] contribute skill entries;
/// untrusted [`TrustTier::T2`] branch descriptions are strictly omitted (`INV-07`).
///
/// # Errors
///
/// Returns [`ErrorCode::ValidationError`] if `config.supported_interfaces` is empty or JWS signing fails.
pub fn build_agent_card(
    snapshot: &Snapshot,
    config: &AgentCardConfig,
    signing_key: Option<(&str, &Ed25519SigningKey)>,
) -> GapResult<AgentCard> {
    build_agent_card_with_filter(snapshot, config, signing_key, |_| true)
}

/// Builds a deterministic `A2A v1.0` [`AgentCard`] filtering branch skills with `branch_visible`
/// before signing (`CMP-020`, `INV-05`, `Q-12`).
///
/// # Errors
///
/// Returns [`ErrorCode::ValidationError`] if `config.supported_interfaces` is empty or JWS signing fails.
pub fn build_agent_card_with_filter<F>(
    snapshot: &Snapshot,
    config: &AgentCardConfig,
    signing_key: Option<(&str, &Ed25519SigningKey)>,
    branch_visible: F,
) -> GapResult<AgentCard>
where
    F: Fn(&gap_core::snapshot::BranchDescriptor) -> bool,
{
    build_agent_card_with_profile(
        snapshot,
        config,
        None,
        &A2aSectionConfig::default(),
        signing_key,
        None,
        branch_visible,
    )
}

/// Builds a deterministic, anti-fingerprinted `A2A v1.0` [`AgentCard`] scoped to `a2a_section`
/// with optional [`RuntimeProfile`] extension and Ed25519 + ML-DSA-65 JWS signatures
/// (`CMP-020`, `PROF-001`..`PROF-004`, `INV-05`, `INV-07`, `SEC-113`).
///
/// - `T2` branches are unconditionally excluded (`INV-07`).
/// - [`GAP_FLEET_INTROSPECTION_EXT_URI`] is omitted unless `a2a_section.effective_fleet_introspection_enabled()` is `true` (`PROF-003`).
/// - [`GAP_RUNTIME_PROFILE_EXT_URI`] is sanitized against model/checkpoint/sampling/provider/key/prompt leaks (`PROF-002`).
///
/// # Errors
///
/// Returns [`ErrorCode::ValidationError`] if `supported_interfaces` is empty, `profile` contains
/// forbidden fingerprints or secrets, or signing fails.
pub fn build_agent_card_with_profile<F>(
    snapshot: &Snapshot,
    config: &AgentCardConfig,
    profile: Option<&RuntimeProfile>,
    a2a_section: &A2aSectionConfig,
    signing_key: Option<(&str, &Ed25519SigningKey)>,
    mldsa_signing_key: Option<(&str, &MlDsa65SigningKey)>,
    branch_visible: F,
) -> GapResult<AgentCard>
where
    F: Fn(&gap_core::snapshot::BranchDescriptor) -> bool,
{
    build_agent_card_with_profile_and_redactor(
        snapshot,
        config,
        profile,
        a2a_section,
        signing_key,
        mldsa_signing_key,
        &Redactor::new(),
        branch_visible,
    )
}

/// Variant of [`build_agent_card_with_profile`] reusing a caller-supplied shared [`Redactor`]
/// (including registered vault secrets) (`CMP-020`, `PROF-001`..`PROF-004`, `INV-15`).
///
/// # Errors
///
/// Returns [`ErrorCode::ValidationError`] if `supported_interfaces` is empty, `profile` contains
/// forbidden fingerprints or secrets, or signing fails.
#[expect(
    clippy::too_many_arguments,
    reason = "matches build_agent_card_with_profile with shared Redactor"
)]
pub fn build_agent_card_with_profile_and_redactor<F>(
    snapshot: &Snapshot,
    config: &AgentCardConfig,
    profile: Option<&RuntimeProfile>,
    a2a_section: &A2aSectionConfig,
    signing_key: Option<(&str, &Ed25519SigningKey)>,
    mldsa_signing_key: Option<(&str, &MlDsa65SigningKey)>,
    redactor: &Redactor,
    branch_visible: F,
) -> GapResult<AgentCard>
where
    F: Fn(&gap_core::snapshot::BranchDescriptor) -> bool,
{
    if config.supported_interfaces.is_empty() {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            "AgentCardConfig.supported_interfaces must be non-empty",
        ));
    }

    let mut skills = vec![
        AgentSkill {
            id: "gap.resolve".to_owned(),
            name: "GAP Intent Resolution".to_owned(),
            description: format!(
                "Resolve natural-language intent into a bounded candidate subgraph on snapshot generation {}",
                snapshot.generation
            ),
            tags: vec![
                "gap".to_owned(),
                "discovery".to_owned(),
                "resolve".to_owned(),
            ],
        },
        AgentSkill {
            id: "gap.gapql".to_owned(),
            name: "GAP-QL Execution".to_owned(),
            description: "Execute typed GAP-QL documents asynchronously against composed branches"
                .to_owned(),
            tags: vec!["gap".to_owned(), "gapql".to_owned(), "task".to_owned()],
        },
    ];

    // Sort trusted branches deterministically by slug (`id`) and exclude all T2 branches.
    let mut trusted_branches: Vec<_> = snapshot
        .branches
        .values()
        .filter(|b| {
            b.status == BranchStatus::Active
                && !matches!(b.trust, TrustTier::T2)
                && branch_visible(b)
        })
        .collect();
    trusted_branches.sort_by(|a, b| a.id.as_str().cmp(b.id.as_str()));

    for branch in trusted_branches {
        let trust_label = match branch.trust {
            TrustTier::T0 => "t0",
            TrustTier::T1 => "t1",
            TrustTier::T2 => continue,
        };
        let proto_label = format!("{:?}", branch.protocol).to_ascii_lowercase();
        let raw_description = if branch.synopsis.is_empty() {
            format!(
                "Trusted {} branch `{}` exposing {} operation(s)",
                proto_label,
                branch.id.as_str(),
                branch.operations.len()
            )
        } else {
            branch.synopsis.clone()
        };
        let redacted_desc = redactor.redact_text(&raw_description);
        let description = if has_forbidden_text_marker(&redacted_desc).is_some() {
            format!(
                "Trusted {} branch `{}` exposing {} operation(s)",
                proto_label,
                branch.id.as_str(),
                branch.operations.len()
            )
        } else {
            redacted_desc
        };
        skills.push(AgentSkill {
            id: format!("branch.{}", branch.id.as_str()),
            name: format!("Branch {}", branch.id.as_str()),
            description,
            tags: vec![
                "gap".to_owned(),
                "branch".to_owned(),
                proto_label,
                trust_label.to_owned(),
            ],
        });
    }

    let mut capabilities = AgentCapabilities::default();
    if let Some(raw_profile) = profile {
        let mut scoped = raw_profile.clone();
        scoped.profile = a2a_section.runtime_profile;
        let sanitized = sanitize_runtime_profile_with_redactor(&scoped, redactor)?;
        let mut sanitized_with_gate = sanitized;
        if !a2a_section.effective_fleet_introspection_enabled() {
            sanitized_with_gate
                .extensions
                .retain(|u| u != GAP_FLEET_INTROSPECTION_EXT_URI);
        }
        capabilities.extensions.push(AgentExtension {
            uri: GAP_RUNTIME_PROFILE_EXT_URI.to_owned(),
            description: Some("GAP public runtime profile (fingerprint-free)".to_owned()),
            required: false,
            params: Some(sanitized_with_gate.to_extension_params()),
        });
    }
    if a2a_section.effective_fleet_introspection_enabled() {
        capabilities.extensions.push(AgentExtension {
            uri: GAP_FLEET_INTROSPECTION_EXT_URI.to_owned(),
            description: Some(
                "Opt-in T0/T1 fleet runtime introspection (mTLS/IPC + Cedar gated)".to_owned(),
            ),
            required: false,
            params: None,
        });
    }

    let mut card = AgentCard {
        name: config.name.clone(),
        description: config.description.clone(),
        version: config.version.clone(),
        default_input_modes: vec!["application/json".to_owned(), "text/plain".to_owned()],
        default_output_modes: vec!["application/json".to_owned(), "text/plain".to_owned()],
        supported_interfaces: config.supported_interfaces.clone(),
        capabilities,
        skills,
        provider_organization: config.provider_organization.clone(),
        provider_url: config.provider_url.clone(),
        signatures: Vec::new(),
    };

    if profile.is_some() {
        validate_public_agent_card_with_redactor(&card, redactor)?;
    }

    if let Some((kid, sk)) = signing_key {
        let sig = sign_agent_card(&card, kid, sk)?;
        card.signatures.push(sig);
    }
    if let Some((kid, sk)) = mldsa_signing_key {
        let sig = sign_agent_card_mldsa65(&card, kid, sk)?;
        card.signatures.push(sig);
    }

    Ok(card)
}

/// Produces an inline detached JWS signature over the card's canonical JCS unsigned payload (`Q-12`).
///
/// # Errors
///
/// Returns [`gap_core::error::GapError`] if signing fails.
pub fn sign_agent_card(
    card: &AgentCard,
    kid: &str,
    signing_key: &Ed25519SigningKey,
) -> GapResult<AgentCardSignature> {
    let mut hdr = BTreeMap::new();
    hdr.insert("alg".to_owned(), JsonValue::String("EdDSA".to_owned()));
    hdr.insert("kid".to_owned(), JsonValue::String(kid.to_owned()));
    let protected = base64url_encode(JsonValue::Object(hdr).to_jcs_string().as_bytes());
    let payload_b64 = base64url_encode(card.canonical_unsigned_json().as_bytes());
    let signing_input = format!("{protected}.{payload_b64}");
    let raw_sig = signing_key.sign(signing_input.as_bytes())?;
    Ok(AgentCardSignature {
        protected,
        signature: base64url_encode(&raw_sig),
    })
}

/// Verifies every inline JWS signature on `card` against `verifying_key` (`Q-12`).
///
/// Returns `Ok(true)` if `card.signatures` is non-empty and at least one signature verifies
/// cleanly; returns `Err` on malformed signature data or invalid cryptographic verification.
///
/// # Errors
///
/// Returns [`ErrorCode::Unauthenticated`] when signatures are missing, malformed, or invalid.
pub fn verify_agent_card_signatures(
    card: &AgentCard,
    verifying_key: &Ed25519VerifyingKey,
) -> GapResult<bool> {
    if card.signatures.is_empty() {
        return Err(GapError::new(
            ErrorCode::Unauthenticated,
            "AgentCard carries no inline signatures",
        ));
    }
    let payload_b64 = base64url_encode(card.canonical_unsigned_json().as_bytes());
    let mut verified_eddsa = false;
    for entry in &card.signatures {
        let protected_bytes = base64url_decode(&entry.protected)?;
        let protected_str = std::str::from_utf8(&protected_bytes).map_err(|_| {
            GapError::new(
                ErrorCode::ValidationError,
                "JWS protected header is not UTF-8",
            )
        })?;
        let protected_json = JsonValue::parse(protected_str)?;
        if protected_json.get_str("alg") == Some("EdDSA") {
            let sig_bytes = base64url_decode(&entry.signature)?;
            let signing_input = format!("{}.{payload_b64}", entry.protected);
            verifying_key.verify(signing_input.as_bytes(), &sig_bytes)?;
            verified_eddsa = true;
        }
    }
    if !verified_eddsa {
        return Err(GapError::new(
            ErrorCode::Unauthenticated,
            "AgentCard missing EdDSA JWS signature",
        ));
    }
    Ok(true)
}

/// Produces an inline detached FIPS 204 `ML-DSA-65` JWS signature over the card's canonical
/// JCS unsigned payload (`SEC-113`, `ADR-041`, `Q-12`).
///
/// # Errors
///
/// Returns [`gap_core::error::GapError`] if signing fails.
pub fn sign_agent_card_mldsa65(
    card: &AgentCard,
    kid: &str,
    signing_key: &MlDsa65SigningKey,
) -> GapResult<AgentCardSignature> {
    let mut hdr = BTreeMap::new();
    hdr.insert("alg".to_owned(), JsonValue::String("ML-DSA-65".to_owned()));
    hdr.insert("kid".to_owned(), JsonValue::String(kid.to_owned()));
    let protected = base64url_encode(JsonValue::Object(hdr).to_jcs_string().as_bytes());
    let payload_b64 = base64url_encode(card.canonical_unsigned_json().as_bytes());
    let signing_input = format!("{protected}.{payload_b64}");
    let raw_sig = signing_key.sign(signing_input.as_bytes())?;
    Ok(AgentCardSignature {
        protected,
        signature: base64url_encode(&raw_sig),
    })
}

/// Verifies inline `ML-DSA-65` JWS signature entries on `card` against `verifying_key`
/// (`SEC-113`, `ADR-041`, `Q-12`).
///
/// Requires at least one `"ML-DSA-65"` signature entry and validates every `"ML-DSA-65"` entry.
///
/// # Errors
///
/// Returns [`ErrorCode::Unauthenticated`] when no `ML-DSA-65` signature is present or verification fails.
pub fn verify_agent_card_mldsa65_signatures(
    card: &AgentCard,
    verifying_key: &MlDsa65VerifyingKey,
) -> GapResult<bool> {
    if card.signatures.is_empty() {
        return Err(GapError::new(
            ErrorCode::Unauthenticated,
            "AgentCard carries no inline signatures",
        ));
    }
    let payload_b64 = base64url_encode(card.canonical_unsigned_json().as_bytes());
    let mut verified_pqc = false;
    for entry in &card.signatures {
        let protected_bytes = base64url_decode(&entry.protected)?;
        let protected_str = std::str::from_utf8(&protected_bytes).map_err(|_| {
            GapError::new(
                ErrorCode::ValidationError,
                "JWS protected header is not UTF-8",
            )
        })?;
        let protected_json = JsonValue::parse(protected_str)?;
        if protected_json.get_str("alg") == Some("ML-DSA-65") {
            let sig_bytes = base64url_decode(&entry.signature)?;
            let signing_input = format!("{}.{payload_b64}", entry.protected);
            verifying_key.verify(signing_input.as_bytes(), &sig_bytes)?;
            verified_pqc = true;
        }
    }
    if !verified_pqc {
        return Err(GapError::new(
            ErrorCode::Unauthenticated,
            "AgentCard missing ML-DSA-65 JWS signature",
        ));
    }
    Ok(true)
}
