//! NGC -> GAP error translation (`NGC-060`, `NGC-063`) and untrusted connector message
//! sanitisation (`NGC-061`, `GQL-072`, `INV-15`).

use gap_core::error::{
    ErrorCode, GapError, MAX_ERROR_MESSAGE_CHARS, NgcErrorCode, NgcErrorInfo, PathSegment,
    RetryInfo, Suggestion, clamp_error_message, extract_partition_key_suggestion_from_details,
};
use gap_core::secret::REDACTED_MARKER;
use serde::{Deserialize, Serialize};

/// Structured `extensions` object on a [`GraphqlError`] (`GQL-051`, `spec/02-gap-ql.md` §10).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GraphqlErrorExtensions {
    /// Stable GAP error code (`GAP_*`).
    pub code: ErrorCode,
    /// Optional structured retry hint (`retryable`, `afterMs`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retry: Option<RetryInfo>,
    /// Optional LLM self-repair hint (`GQL-070`, `DATA-003`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub suggestion: Option<Box<Suggestion>>,
}

/// GraphQL execution error entry serialized inside `ExecResponse.errors` (`GQL-051`, `Brief §3.2`, `§3.4`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GraphqlError {
    /// Sanitised, clamped (`<= 300` Unicode scalar values) diagnostic message (`GQL-072`, `INV-15`).
    pub message: String,
    /// GraphQL response path where the failure occurred (`["orders", 0, "sku"]`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<Vec<PathSegment>>,
    /// GAP error code and retry metadata.
    pub extensions: GraphqlErrorExtensions,
}

impl GraphqlError {
    /// Constructs a [`GraphqlError`] with clamped message and default retry metadata for `code`.
    #[must_use]
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        let _ = MAX_ERROR_MESSAGE_CHARS;
        Self {
            message: clamp_error_message(message),
            path: None,
            extensions: GraphqlErrorExtensions {
                code,
                retry: Some(RetryInfo {
                    retryable: code.default_retryable(),
                    after_ms: None,
                }),
                suggestion: None,
            },
        }
    }

    /// Attaches a GraphQL response `path`.
    #[must_use]
    pub fn with_path(mut self, path: Vec<PathSegment>) -> Self {
        self.path = Some(path);
        self
    }

    /// Overrides `extensions.retry`.
    #[must_use]
    pub const fn with_retry(mut self, retry: RetryInfo) -> Self {
        self.extensions.retry = Some(retry);
        self
    }

    /// Attaches `extensions.suggestion`.
    #[must_use]
    pub fn with_suggestion(mut self, suggestion: Suggestion) -> Self {
        self.extensions.suggestion = Some(Box::new(suggestion));
        self
    }

    /// Returns the GAP [`ErrorCode`].
    #[must_use]
    pub const fn code(&self) -> ErrorCode {
        self.extensions.code
    }
}

impl From<GapError> for GraphqlError {
    fn from(err: GapError) -> Self {
        Self {
            message: err.message().to_owned(),
            path: err.path,
            extensions: GraphqlErrorExtensions {
                code: err.extensions.code,
                retry: Some(err.extensions.retry),
                suggestion: err.extensions.suggestion,
            },
        }
    }
}

impl From<GraphqlError> for GapError {
    fn from(err: GraphqlError) -> Self {
        let mut out = Self::new(err.extensions.code, err.message);
        if let Some(retry) = err.extensions.retry {
            out = out.with_retry(retry.retryable, retry.after_ms);
        }
        if let Some(suggestion) = err.extensions.suggestion {
            out = out.with_suggestion(*suggestion);
        }
        if let Some(path) = err.path {
            out = out.with_path(path);
        }
        out
    }
}

fn strip_ansi_sequences(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            if chars.peek() == Some(&'[') {
                let _ = chars.next();
                for esc_c in chars.by_ref() {
                    if ('@'..='~').contains(&esc_c) {
                        break;
                    }
                }
            } else {
                let _ = chars.next();
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn is_stack_trace_line(trimmed: &str) -> bool {
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("stack backtrace:")
        || lower.starts_with("backtrace:")
        || lower.starts_with("traceback (most recent call last):")
        || lower.starts_with("panicked at ")
        || lower.starts_with("at /")
        || lower.starts_with("at ")
    {
        return true;
    }
    // Rust backtrace numbered frames such as `0: crate::module::fn`
    if let Some((num_part, _rest)) = trimmed.split_once(':')
        && !num_part.is_empty()
        && num_part.chars().all(|c| c.is_ascii_digit())
    {
        return true;
    }
    false
}

fn strip_stack_traces_and_controls(input: &str) -> String {
    let no_ansi = strip_ansi_sequences(input);
    let mut kept_lines = Vec::new();
    for line in no_ansi.lines() {
        let cleaned_line: String = line
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect();
        let trimmed = cleaned_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if is_stack_trace_line(trimmed) {
            break;
        }
        kept_lines.push(trimmed.to_owned());
    }

    let joined = kept_lines.join(" ");
    let mut collapsed = String::with_capacity(joined.len());
    let mut prev_space = false;
    for c in joined.chars() {
        if c.is_whitespace() || c.is_control() {
            if !prev_space && !collapsed.is_empty() {
                collapsed.push(' ');
                prev_space = true;
            }
        } else {
            collapsed.push(c);
            prev_space = false;
        }
    }
    collapsed.trim().to_owned()
}

/// Sanitises untrusted connector error text (`NGC-061`, `GQL-072`, `SEC-041`, `INV-15`):
/// scrubs credentials via `redactor` (or a default [`gap_sec::vault::Redactor`]) plus
/// `extra_secrets`, strips control characters, ANSI escapes, and stack traces, and clamps
/// to `<= 300` Unicode scalar values.
#[must_use]
pub fn sanitize_connector_message_with_redactor(
    raw: &str,
    extra_secrets: &[&str],
    redactor: Option<&gap_sec::vault::Redactor>,
) -> String {
    let default_redactor = gap_sec::vault::Redactor::new();
    let active = redactor.unwrap_or(&default_redactor);

    // Run `Redactor` BEFORE line collapsing so multiline PEM private-key blocks are scrubbed
    // intact (`ADR-034`, `SEC-041`).
    let mut text = active.redact_error_message(raw);
    for &secret in extra_secrets {
        let trimmed = secret.trim();
        if !trimmed.is_empty() && !REDACTED_MARKER.contains(trimmed) {
            text = text.replace(trimmed, REDACTED_MARKER);
        }
    }

    text = strip_stack_traces_and_controls(&text);

    // Re-run `Redactor` + `extra_secrets` after ANSI/control stripping so tokens split by ANSI
    // escape codes are also scrubbed (`SEC-041`, idempotent).
    text = active.redact_error_message(&text);
    for &secret in extra_secrets {
        let trimmed = secret.trim();
        if !trimmed.is_empty() && !REDACTED_MARKER.contains(trimmed) {
            text = text.replace(trimmed, REDACTED_MARKER);
        }
    }

    if text.is_empty() {
        return "branch error".to_owned();
    }
    clamp_error_message(text)
}

/// Sanitises untrusted connector error text (`NGC-061`, `GQL-072`, `SEC-041`, `INV-15`): strips
/// control characters, ANSI escapes, and stack traces; redacts `extra_secrets` and `ADR-034`
/// credential patterns via [`gap_sec::vault::Redactor`]; and clamps to `<= 300` Unicode scalar
/// values.
#[must_use]
pub fn sanitize_connector_message(raw: &str, extra_secrets: &[&str]) -> String {
    sanitize_connector_message_with_redactor(raw, extra_secrets, None)
}

/// Maps an [`NgcErrorInfo`] from a connector to a [`GraphqlError`] per `NGC-060` and `NGC-063`,
/// dropping `details` and sanitising `message` using an optional shared
/// [`gap_sec::vault::Redactor`] (`SEC-041`, `INV-15`).
#[must_use]
pub fn map_ngc_error_with_redactor(
    ngc: &NgcErrorInfo,
    path: Option<Vec<PathSegment>>,
    extra_secrets: &[&str],
    redactor: Option<&gap_sec::vault::Redactor>,
) -> GraphqlError {
    let partition_suggestion = if ngc.code == NgcErrorCode::InvalidArgument {
        extract_partition_key_suggestion_from_details(ngc.details.as_ref())
    } else {
        None
    };
    let (code, retryable) = match ngc.code {
        NgcErrorCode::Unspecified
        | NgcErrorCode::NotFound
        | NgcErrorCode::FailedPrecondition
        | NgcErrorCode::Unavailable
        | NgcErrorCode::Internal
        | NgcErrorCode::UpstreamError => (ErrorCode::BranchError, ngc.retryable),
        NgcErrorCode::InvalidArgument => {
            if partition_suggestion.is_some() {
                (ErrorCode::PartitionKeyRequired, false)
            } else {
                (ErrorCode::ValidationError, ngc.retryable)
            }
        }
        NgcErrorCode::PermissionDenied => (ErrorCode::Forbidden, false),
        NgcErrorCode::Unauthenticated => (ErrorCode::Unauthenticated, ngc.retryable),
        NgcErrorCode::ResourceExhausted => (ErrorCode::RateLimited, true),
        NgcErrorCode::DeadlineExceeded => (ErrorCode::BranchTimeout, ngc.retryable),
        NgcErrorCode::Cancelled => (ErrorCode::Cancelled, ngc.retryable),
        NgcErrorCode::Unimplemented => (ErrorCode::UnsupportedFeature, ngc.retryable),
        NgcErrorCode::Conflict => (ErrorCode::IdempotencyConflict, ngc.retryable),
    };

    let after_ms = if retryable && ngc.retry_after_ms > 0 {
        Some(ngc.retry_after_ms)
    } else {
        None
    };

    let sanitised =
        sanitize_connector_message_with_redactor(ngc.message(), extra_secrets, redactor);
    let mut err = GraphqlError::new(code, sanitised).with_retry(RetryInfo {
        retryable,
        after_ms,
    });
    if let Some(suggestion) = partition_suggestion {
        err = err.with_suggestion(suggestion);
    }
    if let Some(p) = path {
        err = err.with_path(p);
    }
    err
}

/// Maps an [`NgcErrorInfo`] from a connector to a [`GraphqlError`] per `NGC-060` and `NGC-063`,
/// dropping `details` and sanitising `message` (`INV-15`).
#[must_use]
pub fn map_ngc_error(
    ngc: &NgcErrorInfo,
    path: Option<Vec<PathSegment>>,
    extra_secrets: &[&str],
) -> GraphqlError {
    map_ngc_error_with_redactor(ngc, path, extra_secrets, None)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    // spec: INV-15, NGC-061, NGC-063, SEC-041
    #[test]
    fn sanitiser_strips_controls_backtraces_and_credentials_while_keeping_clean_text() {
        assert_eq!(
            sanitize_connector_message("row lookup failed on index 2", &[]),
            "row lookup failed on index 2"
        );

        let jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
        let leaked = sanitize_connector_message(
            &format!("token={jwt} ghp_1234567890abcdef AKIA1234567890ABCDEF"),
            &[],
        );
        assert!(!leaked.contains("eyJ"));
        assert!(!leaked.contains("ghp_"));
        assert!(!leaked.contains("AKIA"));

        // JSON error body and URL query params (`F-04`, `SEC-041`).
        let json_err = sanitize_connector_message(
            r#"upstream failed: {"code":500,"password":"db-secret-json-val","token":"tok-json-val"}"#,
            &[],
        );
        assert!(!json_err.contains("db-secret-json-val"));
        assert!(!json_err.contains("tok-json-val"));

        let query_err = sanitize_connector_message(
            "upstream GET https://api.example.com/v1/items?a=1&api_key=query-secret-val-99&b=2 failed",
            &[],
        );
        assert!(!query_err.contains("query-secret-val-99"));

        // Shared gateway `Redactor` registered opaque secret (`F-03`, `F-04`).
        let shared = gap_sec::vault::Redactor::new();
        shared.register_secret(&gap_sec::vault::SecretString::from_slice(
            "opaque-gw-secret-4242",
        ));
        let opaque_err = sanitize_connector_message_with_redactor(
            "upstream rejected opaque-gw-secret-4242",
            &[],
            Some(&shared),
        );
        assert!(!opaque_err.contains("opaque-gw-secret-4242"));
        assert!(opaque_err.contains(REDACTED_MARKER));
    }
}
