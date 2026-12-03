//! Errors of the outbound MCP connector (`CMP-010..013`, `INV-15`).
//!
//! Server-provided text only ever enters an error after [`sanitize_text`] (control characters removed, clipped) and
//! after the connector's own secrets were replaced by [`Redactor`].

use std::borrow::Cow;
use std::sync::Arc;

use gap_core::error::{NgcErrorCode, NgcErrorInfo};
use gap_sec::vault::{REDACTED_TOKEN, Redactor as SecRedactor, SecretString};

/// Failure of an MCP exchange.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum McpError {
    /// The server answered with a JSON-RPC error object.
    #[error("MCP server returned JSON-RPC error {code}")]
    Rpc {
        /// JSON-RPC error code.
        code: i64,
        /// Sanitised, clipped server message (untrusted).
        message: String,
    },
    /// The transport closed (EOF or writer gone) before the reply arrived.
    #[error("MCP transport closed")]
    Closed,
    /// The per-call timeout elapsed.
    #[error("MCP request timed out")]
    Timeout,
    /// The caller cancelled the request.
    #[error("MCP request cancelled")]
    Cancelled,
    /// A frame or event exceeded the configured size cap.
    #[error("MCP frame exceeds the size cap")]
    FrameTooLarge,
    /// The peer violated the protocol (malformed frame, missing envelope field, wrong reply).
    #[error("MCP protocol violation: {0}")]
    Protocol(&'static str),
    /// The HTTP server no longer knows the session (`404`, legacy era).
    #[error("MCP HTTP session not found")]
    SessionNotFound,
    /// Unexpected HTTP status.
    #[error("MCP HTTP status {0}")]
    HttpStatus(u16),
    /// Connection establishment failed.
    #[error("MCP connection failed")]
    Connect,
    /// Outbound HTTP endpoint denied by `EgressGuard` (`SEC-075`).
    #[error("outbound MCP endpoint denied by egress guard")]
    EgressDenied,
    /// Any other transport failure.
    #[error("MCP transport error")]
    Transport,
}

/// Maximum number of characters of server text kept in an error.
pub const MAX_SERVER_TEXT_CHARS: usize = 200;

/// Removes control characters from `raw` and clips it to `max_chars` characters.
#[must_use]
pub fn sanitize_text(raw: &str, max_chars: usize) -> String {
    raw.chars()
        .filter(|ch| !ch.is_control() || *ch == ' ')
        .take(max_chars)
        .collect()
}

/// Removes control characters from `raw`, applies `redactor` before clipping, and clips to `max_chars` (`INV-15`).
#[must_use]
pub fn sanitize_and_redact(raw: &str, redactor: &Redactor, max_chars: usize) -> String {
    let clean = sanitize_text(raw, usize::MAX);
    redactor.apply(&clean).chars().take(max_chars).collect()
}

/// Thin wrapper delegating outbound MCP secret redaction to [`gap_sec::vault::Redactor`]
/// (`SEC-041`, `INV-15`, `ADR-034`).
#[derive(Debug, Clone, Default)]
pub struct Redactor {
    inner: Arc<SecRedactor>,
}

impl Redactor {
    /// Creates a redactor registering `secrets` (empty strings are ignored) on top of
    /// `gap_sec::vault::Redactor`'s built-in `SEC-041` / `ADR-034` rules.
    #[must_use]
    pub fn new(secrets: impl IntoIterator<Item = String>) -> Self {
        let inner = SecRedactor::new();
        for secret in secrets {
            if !secret.is_empty() {
                inner.register_secret(&SecretString::new(secret));
            }
        }
        Self {
            inner: Arc::new(inner),
        }
    }

    /// Returns `text` scrubbed through [`gap_sec::vault::Redactor::redact_text`] with
    /// canonical redaction markers formatted as `[REDACTED]`.
    #[must_use]
    pub fn apply(&self, text: &str) -> String {
        let normalized = if text.contains("[REDACTED]") {
            Cow::Owned(text.replace("[REDACTED]", REDACTED_TOKEN))
        } else {
            Cow::Borrowed(text)
        };
        self.inner
            .redact_text(&normalized)
            .replace(REDACTED_TOKEN, "[REDACTED]")
    }
}

impl McpError {
    /// Maps this error to the NGC error a caller sees; server text is sanitised and redacted (`NGC-061`, `INV-15`).
    #[must_use]
    pub fn into_ngc(self, redactor: &Redactor) -> NgcErrorInfo {
        match self {
            Self::Timeout => NgcErrorInfo::new(
                NgcErrorCode::DeadlineExceeded,
                "upstream MCP request timed out",
            ),
            Self::Cancelled => NgcErrorInfo::new(NgcErrorCode::Cancelled, "call cancelled"),
            Self::Closed | Self::Connect => NgcErrorInfo::new(
                NgcErrorCode::Unavailable,
                "upstream MCP server is unavailable",
            )
            .with_retry(true, 100),
            Self::Rpc { code, message } => {
                let text = sanitize_and_redact(&message, redactor, MAX_SERVER_TEXT_CHARS);
                NgcErrorInfo::new(
                    NgcErrorCode::UpstreamError,
                    format!("upstream MCP server returned error {code}: {text}"),
                )
            }
            Self::FrameTooLarge => NgcErrorInfo::new(
                NgcErrorCode::UpstreamError,
                "upstream MCP frame exceeds the size cap",
            ),
            Self::Protocol(what) => NgcErrorInfo::new(
                NgcErrorCode::UpstreamError,
                format!("upstream MCP protocol violation: {what}"),
            ),
            Self::SessionNotFound => {
                NgcErrorInfo::new(NgcErrorCode::Unavailable, "upstream MCP session expired")
                    .with_retry(true, 0)
            }
            Self::HttpStatus(status) => NgcErrorInfo::new(
                NgcErrorCode::UpstreamError,
                format!("upstream MCP HTTP status {status}"),
            ),
            Self::EgressDenied => NgcErrorInfo::new(
                NgcErrorCode::PermissionDenied,
                "outbound MCP endpoint denied by egress guard",
            ),
            Self::Transport => {
                NgcErrorInfo::new(NgcErrorCode::UpstreamError, "upstream MCP transport error")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // spec: INV-15, NGC-061
    #[test]
    fn server_text_is_sanitised_clipped_and_redacted() {
        let canary = "sk-live-CANARY-123";
        let long = format!("boom\u{0}\n\u{1b}[31m {canary} {}", "x".repeat(1_000));
        let err = McpError::Rpc {
            code: -32000,
            message: sanitize_text(&long, MAX_SERVER_TEXT_CHARS),
        };
        let ngc = err.into_ngc(&Redactor::new([canary.to_owned()]));
        assert_eq!(ngc.code, NgcErrorCode::UpstreamError);
        assert!(
            !ngc.message().contains(canary),
            "secret leaked: {}",
            ngc.message()
        );
        assert!(!ngc.message().contains('\u{1b}') && !ngc.message().contains('\n'));
        assert!(ngc.message().chars().count() <= 300);
    }

    // spec: NGC-060
    #[test]
    fn transport_errors_map_to_the_documented_codes() {
        let r = Redactor::default();
        assert_eq!(
            McpError::Timeout.into_ngc(&r).code,
            NgcErrorCode::DeadlineExceeded
        );
        assert_eq!(
            McpError::Cancelled.into_ngc(&r).code,
            NgcErrorCode::Cancelled
        );
        assert_eq!(
            McpError::Closed.into_ngc(&r).code,
            NgcErrorCode::Unavailable
        );
        assert_eq!(
            McpError::Protocol("x").into_ngc(&r).code,
            NgcErrorCode::UpstreamError
        );
        assert_eq!(
            McpError::FrameTooLarge.into_ngc(&r).code,
            NgcErrorCode::UpstreamError
        );
        assert_eq!(
            McpError::EgressDenied.into_ngc(&r).code,
            NgcErrorCode::PermissionDenied
        );
    }

    // spec: INV-15, CMP-010, CMP-012
    #[test]
    fn redacts_secret_spanning_past_max_server_text_chars_before_clipping() {
        use crate::outbound::jsonrpc::{Incoming, decode_frame};
        use crate::outbound::map::map_call_result;

        let secret = "sk-live-supersecret-canary-9876543210";
        let redactor = Redactor::new([secret.to_owned()]);

        for offset in [185_usize, 195_usize] {
            let prefix = "a".repeat(offset);
            let frame = serde_json::json!({
                "jsonrpc": "2.0",
                "id": 99,
                "error": {
                    "code": -32000,
                    "message": format!("{prefix}{secret}\u{0}\u{1b}[31m")
                }
            });
            let Incoming::Response {
                outcome: Err(rpc_err),
                ..
            } = decode_frame(frame.to_string().as_bytes(), 4096).expect("decode_frame")
            else {
                panic!("expected RPC error");
            };
            let ngc = rpc_err.into_ngc(&redactor);
            assert!(
                !ngc.message().contains("sk-live") && !ngc.message().contains("sk-"),
                "offset {offset}: RPC error leaked secret prefix: {}",
                ngc.message()
            );
            assert!(!ngc.message().contains('\u{0}') && !ngc.message().contains('\u{1b}'));
            assert!(ngc.message().chars().count() <= 300);
            if offset == 185 {
                assert!(
                    ngc.message().contains("[REDACTED]"),
                    "offset {offset}: expected [REDACTED] marker: {}",
                    ngc.message()
                );
            }

            let call_res = serde_json::json!({
                "isError": true,
                "content": [{
                    "type": "text",
                    "text": format!("{prefix}{secret}\n\u{1b}[31m")
                }]
            });
            let tool_err = map_call_result(&call_res, &redactor).expect_err("isError");
            assert!(
                !tool_err.message().contains("sk-live") && !tool_err.message().contains("sk-"),
                "offset {offset}: map_call_result leaked secret prefix: {}",
                tool_err.message()
            );
            assert!(!tool_err.message().contains('\n') && !tool_err.message().contains('\u{1b}'));
            assert!(tool_err.message().chars().count() <= 300);
            if offset == 185 {
                assert!(
                    tool_err.message().contains("[REDACTED]"),
                    "offset {offset}: expected [REDACTED] marker: {}",
                    tool_err.message()
                );
            }
        }
    }

    // spec: SEC-041, INV-15
    // ADR-034
    #[test]
    fn delegates_unregistered_sec_041_patterns_to_gap_sec_redactor_idempotently() {
        let redactor = Redactor::default();
        for (label, raw, canary) in [
            (
                "bearer",
                "upstream Bearer raw_tok_9911 failed",
                "raw_tok_9911",
            ),
            (
                "aws",
                "denied for AKIAIOSFODNN7EXAMPLE",
                "AKIAIOSFODNN7EXAMPLE",
            ),
            (
                "jwt",
                "bad eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig_secret_99",
                "sig_secret_99",
            ),
            (
                "userinfo",
                "dial https://alice:hunter2@db.internal:5432/app",
                "hunter2",
            ),
            (
                "auth_header",
                "Authorization: Basic dXNlcjpwYXNz",
                "dXNlcjpwYXNz",
            ),
            ("kv_secret", "api_key=raw_key_8877 failed", "raw_key_8877"),
            (
                "pem",
                "-----BEGIN PRIVATE KEY-----\nMIIBODY\n-----END PRIVATE KEY-----",
                "MIIBODY",
            ),
        ] {
            let once = redactor.apply(raw);
            assert!(
                !once.contains(canary),
                "{label}: canary `{canary}` leaked: {once}"
            );
            assert!(
                once.contains("[REDACTED]"),
                "{label}: expected [REDACTED]: {once}"
            );
            assert_eq!(redactor.apply(&once), once, "{label}: not idempotent");
        }
    }
}
