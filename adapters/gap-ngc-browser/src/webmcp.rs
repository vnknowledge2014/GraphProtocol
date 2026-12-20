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

/// Evaluates HTTP `Permissions-Policy` header(s) to determine whether `tools` (WebMCP) is allowed
/// for `current_origin` (`CUA-004`).
///
/// Intersects every `tools=` directive across all headers (and comma/newline-separated members),
/// so a later `tools=()` denies even if an earlier header allowed. Suppresses WebMCP when `tools=()`
/// is present, when an origin allowlist does not match `current_origin`, or when syntax is
/// malformed (fail-closed).
#[must_use]
pub fn is_tools_policy_allowed(permissions_policy_header: Option<&str>) -> bool {
    match permissions_policy_header {
        None => true,
        Some(header) => is_tools_policy_allowed_for_origin(&[header], None),
    }
}

/// Evaluates multiple HTTP `Permissions-Policy` headers against `current_origin` using strict
/// intersection semantics (`CUA-004`).
#[must_use]
pub fn is_tools_policy_allowed_for_origin(headers: &[&str], current_origin: Option<&str>) -> bool {
    let norm_current = current_origin.and_then(normalize_origin);
    for header in headers {
        for raw_header in header.split(['\r', '\n']) {
            for directive in split_outside_quotes(raw_header, ',') {
                let trimmed = directive.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let Some((key, value)) = trimmed.split_once('=') else {
                    continue;
                };
                if !key.trim().eq_ignore_ascii_case("tools") {
                    continue;
                }
                if !eval_tools_allowlist(value.trim(), norm_current.as_deref()) {
                    return false;
                }
            }
        }
    }
    true
}

fn split_outside_quotes(input: &str, sep: char) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut in_quotes = false;
    let mut escaped = false;
    let mut start = 0_usize;
    for (idx, ch) in input.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_quotes {
            if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_quotes = false;
            }
            continue;
        }
        if ch == '"' {
            in_quotes = true;
        } else if ch == sep {
            parts.push(&input[start..idx]);
            start = idx + ch.len_utf8();
        }
    }
    parts.push(&input[start..]);
    parts
}

fn eval_tools_allowlist(raw_val: &str, norm_current: Option<&str>) -> bool {
    // Strip optional RFC 8941 dictionary parameters after `;` only outside quotes.
    let val = split_outside_quotes(raw_val, ';')
        .into_iter()
        .next()
        .unwrap_or("")
        .trim();
    if val == "*" {
        return true;
    }
    let Some(inner) = val.strip_prefix('(').and_then(|s| s.strip_suffix(')')) else {
        // Fail closed on unrecognized syntax for `tools=`.
        return false;
    };
    let trimmed_inner = inner.trim();
    if trimmed_inner.is_empty() {
        return false;
    }
    let tokens = parse_allowlist_tokens(trimmed_inner);
    let Some(tokens) = tokens else {
        return false;
    };
    if tokens.is_empty() {
        return false;
    }
    for tok in tokens {
        match tok {
            AllowlistToken::Any => return true,
            AllowlistToken::SelfOrigin => return true,
            AllowlistToken::Origin(ref origin) => {
                if let (Some(allowed), Some(current)) = (normalize_origin(origin), norm_current)
                    && allowed == current
                {
                    return true;
                }
            }
        }
    }
    false
}

enum AllowlistToken {
    Any,
    SelfOrigin,
    Origin(String),
}

fn parse_allowlist_tokens(input: &str) -> Option<Vec<AllowlistToken>> {
    let mut out = Vec::new();
    let chars: Vec<(usize, char)> = input.char_indices().collect();
    let mut i = 0_usize;
    while i < chars.len() {
        while i < chars.len() && chars[i].1.is_ascii_whitespace() {
            i += 1;
        }
        if i >= chars.len() {
            break;
        }
        if chars[i].1 == '"' {
            i += 1;
            let mut s = String::new();
            let mut closed = false;
            while i < chars.len() {
                let ch = chars[i].1;
                if ch == '\\' {
                    i += 1;
                    if i >= chars.len() {
                        return None;
                    }
                    s.push(chars[i].1);
                } else if ch == '"' {
                    closed = true;
                    i += 1;
                    break;
                } else {
                    s.push(ch);
                }
                i += 1;
            }
            if !closed {
                return None;
            }
            if i < chars.len() && !chars[i].1.is_ascii_whitespace() {
                return None;
            }
            out.push(AllowlistToken::Origin(s));
        } else {
            let start = chars[i].0;
            while i < chars.len() && !chars[i].1.is_ascii_whitespace() {
                if chars[i].1 == '"' {
                    return None;
                }
                i += 1;
            }
            let end = if i < chars.len() {
                chars[i].0
            } else {
                input.len()
            };
            let bare = &input[start..end];
            if bare == "*" {
                out.push(AllowlistToken::Any);
            } else if bare.eq_ignore_ascii_case("self") {
                out.push(AllowlistToken::SelfOrigin);
            } else {
                // Fail closed on unrecognized bare tokens.
                return None;
            }
        }
    }
    Some(out)
}

/// Extracts and normalizes a `scheme://host[:port]` origin from a URL or origin string.
#[must_use]
pub fn normalize_origin(raw: &str) -> Option<String> {
    let parsed = gap_sec::egress::parse_target_url(raw.trim()).ok()?;
    let scheme = match parsed.scheme {
        gap_sec::egress::Scheme::Http => "http",
        gap_sec::egress::Scheme::Https => "https",
    };
    let default_port = parsed.scheme.default_port();
    let host = if parsed.normalized_host.contains(':') && !parsed.normalized_host.starts_with('[') {
        format!("[{}]", parsed.normalized_host)
    } else {
        parsed.normalized_host
    };
    if parsed.port == default_port {
        Some(format!("{scheme}://{host}"))
    } else {
        Some(format!("{scheme}://{host}:{}", parsed.port))
    }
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
    let is_destructive = tool.hints.destructive_hint
        || crate::policy::is_destructive_action(Some(&tool.name), None, false, false)
        || crate::policy::is_destructive_action(Some(&tool.description), None, false, false);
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
