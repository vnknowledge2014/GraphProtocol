//! W3C WebMCP (`navigator.modelContext`) tool discovery, hint mapping, and `Permissions-Policy`
//! enforcement (`CUA-004`, `CUA-002`, `INV-04`).

use std::collections::HashMap;

use gap_proto::ngc::v1::{OpKind, OperationDescriptor, SideEffectHint};
use gap_sec::vault::Redactor;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::policy::spotlight_untrusted;

/// W3C WebMCP tool safety hints reported by `navigator.modelContext` (`CUA-004`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WebMcpHints {
    /// Hint indicating the tool performs no state change.
    #[serde(default)]
    pub read_only_hint: bool,
    /// Hint indicating the tool produces consequential external effects.
    #[serde(default)]
    pub consequential_hint: bool,
    /// Hint indicating the tool performs destructive/irreversible changes.
    #[serde(default)]
    pub destructive_hint: bool,
    /// Hint indicating tool output contains untrusted third-party content.
    #[serde(default = "default_true")]
    pub untrusted_content_hint: bool,
}

const fn default_true() -> bool {
    true
}

/// Discovered W3C WebMCP tool entry (`CUA-004`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WebMcpTool {
    /// Tool name exposed by the origin.
    pub name: String,
    /// Untrusted natural-language description.
    #[serde(default)]
    pub description: String,
    /// JSON Schema for tool arguments.
    #[serde(default = "empty_object")]
    pub input_schema: Value,
    /// Untrusted safety annotations (may only escalate restrictions, never weaken `T2`).
    #[serde(default)]
    pub hints: WebMcpHints,
}

fn empty_object() -> Value {
    Value::Object(serde_json::Map::new())
}

/// Evaluates HTTP `Permissions-Policy` to determine whether `tools` (WebMCP) is allowed (`CUA-004`).
///
/// Suppresses WebMCP when `tools=()` is present or if a `tools=` directive is malformed (fail-closed).
#[must_use]
pub fn is_tools_policy_allowed(permissions_policy_header: Option<&str>) -> bool {
    let Some(header) = permissions_policy_header else {
        return true;
    };
    for directive in header.split(',') {
        let trimmed = directive.trim();
        let Some((key, value)) = trimmed.split_once('=') else {
            continue;
        };
        if !key.trim().eq_ignore_ascii_case("tools") {
            continue;
        }
        let val = value.trim();
        if let Some(inner) = val.strip_prefix('(').and_then(|s| s.strip_suffix(')')) {
            return !inner.trim().is_empty();
        }
        // Fail closed on unrecognized syntax for `tools=`.
        return false;
    }
    true
}

/// Maps a [`WebMcpTool`] into a GAP [`OperationDescriptor`] carrying Cedar authorization
/// annotations (`CUA-004`, `CUA-002`, `INV-04`).
///
/// Because browser origins are `T2` untrusted, `gap.trustTier` is always `"T2"` and
/// `gap.untrustedContent` is always `"true"` even if the page omits `untrustedContentHint`.
#[must_use]
pub fn webmcp_to_operation_descriptor(
    tool: &WebMcpTool,
    origin: &str,
    redactor: &Redactor,
) -> OperationDescriptor {
    let is_destructive = tool.hints.destructive_hint;
    let is_consequential = tool.hints.consequential_hint;
    let is_read_only = tool.hints.read_only_hint && !is_destructive && !is_consequential;

    let (kind, side_effect_hint) = if is_destructive {
        (OpKind::Mutation, SideEffectHint::SeIrreversible)
    } else if is_consequential {
        (OpKind::Mutation, SideEffectHint::SeReversible)
    } else if is_read_only {
        (OpKind::Query, SideEffectHint::SeNone)
    } else {
        (OpKind::Mutation, SideEffectHint::SeReversible)
    };

    let requires_approval = is_destructive || is_consequential;
    let mut annotations = HashMap::new();
    annotations.insert(
        "webmcp.readOnlyHint".to_owned(),
        tool.hints.read_only_hint.to_string(),
    );
    annotations.insert(
        "webmcp.consequentialHint".to_owned(),
        is_consequential.to_string(),
    );
    annotations.insert(
        "webmcp.destructiveHint".to_owned(),
        is_destructive.to_string(),
    );
    annotations.insert(
        "webmcp.untrustedContentHint".to_owned(),
        tool.hints.untrusted_content_hint.to_string(),
    );
    annotations.insert("gap.trustTier".to_owned(), "T2".to_owned());
    annotations.insert("gap.untrustedContent".to_owned(), "true".to_owned());
    annotations.insert(
        "gap.requiresApproval".to_owned(),
        requires_approval.to_string(),
    );
    annotations.insert("gap.origin".to_owned(), redactor.redact_text(origin));

    let spotlight_desc = spotlight_untrusted(
        &format!("webmcp:{origin}/{}", tool.name),
        &redactor.redact_text(&tool.description),
    );

    OperationDescriptor {
        name: format!("webmcp_{}", sanitize_op_name(&tool.name)),
        kind: kind as i32,
        description: spotlight_desc,
        input_schema: None,
        output_schema: None,
        side_effect_hint: side_effect_hint as i32,
        idempotent_hint: is_read_only,
        supports_dry_run: false,
        compensation_operation: String::new(),
        examples: Vec::new(),
        cost_weight: 2,
        pagination: 0,
        key_fields: Vec::new(),
        annotations,
    }
}

fn sanitize_op_name(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        "tool".to_owned()
    } else {
        out
    }
}
