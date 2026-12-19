//! Deterministic macro distillation from verified desktop action traces (`CUA-012`).

use std::str::FromStr;

use gap_core::config::SecretRef;
use gap_sec::authn::crypto::{blake3_hash, hex_encode};
use gap_sec::vault::Redactor;
use serde::{Deserialize, Serialize};

use crate::policy::{ComputerPolicyError, is_destructive_hotkey, is_destructive_label, is_secure_node};

/// Single recorded action trace entry feeding [`compile_macro`] (`CUA-012`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionTraceEntry {
    /// Operation name (e.g. `computerAct`, `computerTypeSecret`, `computerPressHotkey`).
    pub op: String,
    /// Target application identifier.
    pub app_id: String,
    /// Target window identifier.
    pub window_id: String,
    /// Optional target accessibility node identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_id: Option<String>,
    /// Optional accessibility role of the target node.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_role: Option<String>,
    /// Optional semantic label of the target node.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_label: Option<String>,
    /// Action verb (`click`, `set_value`, `type_secret`, `press_hotkey`, etc.).
    pub action_kind: String,
    /// Optional non-secret text literal (stripped for secret fields/ops, `CUA-005`, `CUA-012`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text_literal: Option<String>,
    /// Optional hotkey chord.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hotkey: Option<String>,
    /// Optional `SecretRef` URI (`secret://`, `env://`, `file://`). Never a plaintext secret (`INV-15`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_ref: Option<String>,
    /// Whether this step was classified as destructive (`CUA-006`).
    #[serde(default)]
    pub destructive: bool,
    /// Whether this step succeeded during trace recording.
    pub succeeded: bool,
}

/// Deterministic, secret-free step inside a [`CompiledMacro`] (`CUA-012`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MacroStep {
    /// Zero-based deterministic sequence index.
    pub step_index: usize,
    /// Operation name.
    pub op: String,
    /// Normalized owning application identifier.
    pub app_id: String,
    /// Target window identifier.
    pub window_id: String,
    /// Target accessibility node handle.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node_id: Option<String>,
    /// Action kind.
    pub action_kind: String,
    /// Redacted non-secret text literal (always `None` for secret steps, `CUA-012`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text_literal: Option<String>,
    /// Hotkey chord, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hotkey: Option<String>,
    /// Validated `SecretRef` URI placeholder, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secret_ref: Option<String>,
    /// Whether replay must resolve `secret_ref` from the vault (`CUA-005`).
    pub requires_secret_vault: bool,
    /// Whether replay remains gated by `ApprovalProof` + `IdempotencyKey` (`CUA-006`).
    pub requires_approval: bool,
}

/// Compiled deterministic replayable macro graph (`CUA-012`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledMacro {
    /// Stable deterministic macro identifier derived from `digest_blake3`.
    pub macro_id: String,
    /// Lowercase hex BLAKE3 digest of canonical macro steps.
    pub digest_blake3: String,
    /// Target application scope.
    pub app_id: String,
    /// Ordered secret-free replay steps.
    pub steps: Vec<MacroStep>,
    /// Always `true`: replay stays gated by Cedar authorization (`INV-04`, `CUA-012`).
    pub requires_cedar_authz: bool,
    /// `true` if any step requires `CUA-006` approval.
    pub requires_approval: bool,
    /// `true` if any step references a vault `SecretRef`.
    pub contains_secret_refs: bool,
    /// Count of failed trace entries omitted from the compiled macro.
    pub skipped_failed_steps: usize,
    /// Always `false` (`CUA-014`).
    pub cacheable: bool,
}

/// Compiles verified action traces into a deterministic, secret-free [`CompiledMacro`] (`CUA-012`).
pub fn compile_macro(
    app_id: &str,
    trace: &[ActionTraceEntry],
    redactor: &Redactor,
) -> Result<CompiledMacro, ComputerPolicyError> {
    let clean_app = app_id.trim();
    if clean_app.is_empty() {
        return Err(ComputerPolicyError::InvalidMacroTrace {
            reason: "app_id must be non-empty".to_owned(),
        });
    }
    if trace.is_empty() {
        return Err(ComputerPolicyError::InvalidMacroTrace {
            reason: "action trace is empty".to_owned(),
        });
    }

    let mut steps = Vec::new();
    let mut skipped_failed_steps = 0usize;
    let mut requires_approval = false;
    let mut contains_secret_refs = false;

    for entry in trace {
        if !entry.succeeded {
            skipped_failed_steps += 1;
            continue;
        }
        let is_secret_step = entry.op == "computerTypeSecret"
            || entry.action_kind == "type_secret"
            || entry.secret_ref.is_some()
            || entry
                .node_role
                .as_deref()
                .is_some_and(|r| is_secure_node(r, false, entry.node_label.as_deref().unwrap_or("")));

        let validated_secret_ref = match &entry.secret_ref {
            Some(raw_ref) => {
                let parsed = SecretRef::from_str(raw_ref).map_err(|err| {
                    ComputerPolicyError::InvalidSecretRef {
                        reason: format!("trace secret_ref rejected: {}", err.reason),
                    }
                })?;
                contains_secret_refs = true;
                Some(parsed.to_string())
            }
            None => None,
        };

        // Never embed secret literals in compiled macros (`CUA-005`, `CUA-012`).
        let safe_text_literal = if is_secret_step {
            None
        } else {
            entry.text_literal.as_ref().map(|t| redactor.redact_text(t))
        };

        let destructive = entry.destructive
            || entry
                .node_label
                .as_deref()
                .is_some_and(is_destructive_label)
            || entry.hotkey.as_deref().is_some_and(is_destructive_hotkey);
        if destructive {
            requires_approval = true;
        }

        steps.push(MacroStep {
            step_index: steps.len(),
            op: entry.op.clone(),
            app_id: entry.app_id.clone(),
            window_id: entry.window_id.clone(),
            node_id: entry.node_id.clone(),
            action_kind: entry.action_kind.clone(),
            text_literal: safe_text_literal,
            hotkey: entry.hotkey.clone(),
            secret_ref: validated_secret_ref,
            requires_secret_vault: is_secret_step,
            requires_approval: destructive,
        });
    }

    if steps.is_empty() {
        return Err(ComputerPolicyError::InvalidMacroTrace {
            reason: "trace contained zero succeeded steps".to_owned(),
        });
    }

    let canonical_bytes =
        serde_json::to_vec(&(&clean_app, &steps)).map_err(|err| {
            ComputerPolicyError::InvalidMacroTrace {
                reason: format!("failed serializing canonical macro steps: {err}"),
            }
        })?;
    let digest_blake3 = hex_encode(&blake3_hash(&canonical_bytes));
    let macro_id = format!("macro-{}", &digest_blake3[..16]);

    Ok(CompiledMacro {
        macro_id,
        digest_blake3,
        app_id: clean_app.to_owned(),
        steps,
        requires_cedar_authz: true,
        requires_approval,
        contains_secret_refs,
        skipped_failed_steps,
        cacheable: false,
    })
}
