//! Deterministic macro distillation from verified browser action traces (`CUA-012`).

use std::str::FromStr;

use gap_core::config::SecretRef;
use gap_sec::crypto::{blake3_hash, hex_encode};
use serde::{Deserialize, Serialize};

use crate::policy::CuaError;

/// Single recorded browser action trace entry submitted to `browserCompileMacro` (`CUA-012`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActionTraceEntry {
    /// Operation name (e.g. `"browserNavigate"`, `"browserAct"`, `"browserTypeSecret"`).
    pub op: String,
    /// Optional target AX node ID.
    #[serde(default)]
    pub node_id: Option<String>,
    /// Optional action kind (`"click"`, `"typeText"`, `"pressKey"`, etc.).
    #[serde(default)]
    pub action: Option<String>,
    /// Optional target navigation URL.
    #[serde(default)]
    pub url: Option<String>,
    /// Whether this entry injected a sensitive/secret value (`CUA-005`).
    #[serde(default)]
    pub value_is_secret: bool,
    /// Optional `SecretRef` URI (`secret://...`, `env://...`, `file:///...`).
    #[serde(default)]
    pub secret_ref: Option<String>,
    /// Optional non-secret literal argument (dropped unconditionally when `value_is_secret = true`).
    #[serde(default)]
    pub literal_value: Option<String>,
    /// Whether the step is destructive and must remain approval-gated on replay (`CUA-006`).
    #[serde(default)]
    pub destructive: bool,
    /// Whether the trace step executed and passed verification.
    #[serde(default)]
    pub verified: bool,
}

/// Deterministic, secret-free replayable macro step (`CUA-012`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CompiledMacroStep {
    /// Zero-based step index.
    pub index: u32,
    /// GAP operation name.
    pub op: String,
    /// Optional target AX node handle.
    pub node_id: Option<String>,
    /// Optional action kind.
    pub action: Option<String>,
    /// Optional URL target.
    pub url: Option<String>,
    /// Optional validated `SecretRef` (never a raw secret literal).
    pub secret_ref: Option<String>,
    /// Optional non-secret literal argument.
    pub literal_value: Option<String>,
    /// Preserves `CUA-006` approval requirement for destructive steps.
    pub requires_approval: bool,
}

/// Compiled deterministic replayable browser macro (`CUA-012`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CompiledBrowserMacro {
    /// Stable caller-assigned macro identifier.
    pub macro_id: String,
    /// Deterministic BLAKE3 digest over canonical serialized steps.
    pub digest_blake3: String,
    /// Always `"T2"` — compiled browser macros never bypass Cedar authorization or trust checks.
    pub trust_tier: String,
    /// `true` if any step requires `ApprovalProof` + `IdempotencyKey` on replay (`CUA-006`).
    pub requires_approval: bool,
    /// Ordered secret-free steps.
    pub steps: Vec<CompiledMacroStep>,
}

/// Compiles verified [`ActionTraceEntry`] items into a deterministic replayable macro (`CUA-012`).
///
/// Rejects empty or unverified traces, strips all secret literals (requiring a valid [`SecretRef`]
/// whenever `value_is_secret == true` or `op == "browserTypeSecret"`), and preserves approval gates.
///
/// # Errors
///
/// Returns [`CuaError::InvalidMacro`] if the trace is empty, contains unverified steps, or omits a
/// valid `SecretRef` for a secret input step.
pub fn compile_browser_macro(
    macro_id: &str,
    trace: &[ActionTraceEntry],
) -> Result<CompiledBrowserMacro, CuaError> {
    let id = macro_id.trim();
    if id.is_empty() {
        return Err(CuaError::InvalidMacro(
            "macro_id must be non-empty".to_owned(),
        ));
    }
    if trace.is_empty() {
        return Err(CuaError::InvalidMacro(
            "cannot compile macro from empty action trace".to_owned(),
        ));
    }
    let mut steps = Vec::with_capacity(trace.len());
    let mut any_approval = false;

    for (idx, entry) in trace.iter().enumerate() {
        if !entry.verified {
            return Err(CuaError::InvalidMacro(format!(
                "trace step {idx} is unverified and cannot be compiled"
            )));
        }
        let op = entry.op.trim();
        if op.is_empty() {
            return Err(CuaError::InvalidMacro(format!(
                "trace step {idx} has empty op"
            )));
        }
        let is_secret = entry.value_is_secret || op == "browserTypeSecret";
        let (secret_ref, literal_value) = if is_secret {
            let raw_ref = entry.secret_ref.as_deref().ok_or_else(|| {
                CuaError::InvalidMacro(format!(
                    "secret trace step {idx} must carry a SecretRef instead of a literal (CUA-005, CUA-012)"
                ))
            })?;
            SecretRef::from_str(raw_ref.trim()).map_err(|_| {
                CuaError::InvalidMacro(format!(
                    "trace step {idx} carries invalid SecretRef syntax (CUA-005, CUA-012)"
                ))
            })?;
            (Some(raw_ref.trim().to_owned()), None)
        } else {
            (entry.secret_ref.clone(), entry.literal_value.clone())
        };
        if entry.destructive {
            any_approval = true;
        }
        steps.push(CompiledMacroStep {
            index: u32::try_from(idx).unwrap_or(u32::MAX),
            op: op.to_owned(),
            node_id: entry.node_id.clone(),
            action: entry.action.clone(),
            url: entry.url.clone(),
            secret_ref,
            literal_value,
            requires_approval: entry.destructive,
        });
    }

    let canon = serde_json::to_vec(&(&id, &steps))
        .map_err(|err| CuaError::InvalidMacro(err.to_string()))?;
    let digest_blake3 = hex_encode(&blake3_hash(&canon));

    Ok(CompiledBrowserMacro {
        macro_id: id.to_owned(),
        digest_blake3,
        trust_tier: "T2".to_owned(),
        requires_approval: any_approval,
        steps,
    })
}
