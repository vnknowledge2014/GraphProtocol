//! Error mapping, secret/URL scrubbing, and `<= 300`-char clamping (`NDC-008`, `NGC-060`..`063`, `SEC-041`, `GQL-072`, `INV-15`).

use gap_core::error::{NgcErrorCode, NgcErrorInfo, clamp_error_message};
use gap_net::GapNetError;
use gap_sec::egress::EgressError;
use gap_sec::vault::{REDACTED_TOKEN, Redactor};
use serde_json::Value;

/// Generic error message emitted when collection access is denied (`NDC-002`, `TM-10`).
pub const NDC_ACCESS_DENIED_MSG: &str = "access denied";

/// Scrubs registered secrets, built-in credential patterns, endpoint URLs/authorities, IPv4
/// literals, and stack trace markers from `raw`, clamping to `<= 300` Unicode scalar values
/// (`SEC-041`, `GQL-072`, `INV-15`).
#[must_use]
pub fn sanitize_message(raw: &str, redactor: &Redactor, endpoint_hint: Option<&str>) -> String {
    let mut scrubbed = redactor.redact_error_message(raw);
    if let Some(hint) = endpoint_hint
        && !hint.is_empty()
    {
        if scrubbed.contains(hint) {
            scrubbed = scrubbed.replace(hint, REDACTED_TOKEN);
        }
        if let Some(host_port) = extract_hint_authority(hint) {
            if !host_port.is_empty() && scrubbed.contains(&host_port) {
                scrubbed = scrubbed.replace(&host_port, REDACTED_TOKEN);
            }
            if let Some(after_open) = host_port.strip_prefix('[') {
                if let Some((v6, _)) = after_open.split_once(']')
                    && !v6.is_empty()
                {
                    let bracketed = format!("[{v6}]");
                    if scrubbed.contains(&bracketed) {
                        scrubbed = scrubbed.replace(&bracketed, REDACTED_TOKEN);
                    }
                    if scrubbed.contains(v6) {
                        scrubbed = scrubbed.replace(v6, REDACTED_TOKEN);
                    }
                }
            } else if let Some((host, _)) = host_port.split_once(':')
                && !host.is_empty()
                && scrubbed.contains(host)
            {
                scrubbed = scrubbed.replace(host, REDACTED_TOKEN);
            }
        }
    }
    scrubbed = scrub_connection_uris(&scrubbed);
    scrubbed = scrub_ipv4_literals(&scrubbed);
    scrubbed = scrub_stack_markers(&scrubbed);
    // Run redactor once more after structural scrubbing so fixed-point redaction holds (`ADR-034`).
    scrubbed = redactor.redact_error_message(&scrubbed);
    clamp_error_message(scrubbed)
}

/// Scrubs an arbitrary untrusted diagnostic string (such as NDC `/explain` SQL/plan text)
/// through [`Redactor`], preserving readable structure up to `max_chars` without leaking secrets,
/// URLs with userinfo, or internal credentials (`NDC-007`, `SEC-041`).
#[must_use]
pub fn scrub_untrusted_diagnostic(
    raw: &str,
    redactor: &Redactor,
    endpoint_hint: Option<&str>,
    max_chars: usize,
) -> String {
    let mut scrubbed = redactor.redact_text(raw);
    if let Some(hint) = endpoint_hint
        && !hint.is_empty()
        && scrubbed.contains(hint)
    {
        scrubbed = scrubbed.replace(hint, REDACTED_TOKEN);
    }
    scrubbed = scrub_connection_uris(&scrubbed);
    scrubbed = scrub_stack_markers(&scrubbed);
    scrubbed = redactor.redact_text(&scrubbed);
    clamp_chars(scrubbed, max_chars)
}

/// Recursively scrubs untrusted JSON diagnostic values (`NDC-007`, `SEC-041`).
#[must_use]
pub fn scrub_untrusted_json(
    value: &Value,
    redactor: &Redactor,
    endpoint_hint: Option<&str>,
) -> Value {
    match value {
        Value::Null | Value::Bool(_) | Value::Number(_) => value.clone(),
        Value::String(s) => {
            Value::String(scrub_untrusted_diagnostic(s, redactor, endpoint_hint, 4096))
        }
        Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|v| scrub_untrusted_json(v, redactor, endpoint_hint))
                .collect(),
        ),
        Value::Object(map) => {
            Value::Object(scrub_untrusted_json_entries(map, redactor, endpoint_hint))
        }
    }
}

/// Recursively scrubs untrusted JSON object key-value entries (`NDC-007`, `SEC-041`).
#[must_use]
pub fn scrub_untrusted_json_entries<'a, I>(
    entries: I,
    redactor: &Redactor,
    endpoint_hint: Option<&str>,
) -> serde_json::Map<String, Value>
where
    I: IntoIterator<Item = (&'a String, &'a Value)>,
{
    let mut out = serde_json::Map::new();
    for (k, v) in entries {
        if is_sensitive_diagnostic_key(k) {
            out.insert(k.clone(), Value::String(REDACTED_TOKEN.to_owned()));
        } else {
            out.insert(k.clone(), scrub_untrusted_json(v, redactor, endpoint_hint));
        }
    }
    out
}

fn is_sensitive_diagnostic_key(key: &str) -> bool {
    let lower = key.trim().to_ascii_lowercase();
    lower.contains("secret")
        || lower.contains("password")
        || lower.contains("passwd")
        || lower.contains("token")
        || lower.contains("api_key")
        || lower.contains("api-key")
        || lower.contains("apikey")
        || lower == "authorization"
        || lower == "proxy-authorization"
        || lower == "cookie"
        || lower == "set-cookie"
}

fn clamp_chars(s: String, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    if s.chars().count() <= max_chars {
        return s;
    }
    let keep = max_chars.saturating_sub(3);
    let mut out: String = s.chars().take(keep).collect();
    out.push_str("...");
    out
}

fn extract_hint_authority(hint: &str) -> Option<String> {
    let after_scheme = hint.split_once("://").map_or(hint, |(_, rest)| rest);
    let authority = after_scheme.split(['/', '?', '#']).next()?;
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, r)| r);
    if host_port.is_empty() {
        None
    } else {
        Some(host_port.to_owned())
    }
}

fn scrub_ipv4_literals(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0_usize;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit()
            && (i == 0 || (!bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'.'))
            && let Some(end) = match_ipv4_and_opt_port(bytes, i)
        {
            out.push_str(REDACTED_TOKEN);
            i = end;
            continue;
        }
        if let Some(ch) = input[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn match_ipv4_and_opt_port(bytes: &[u8], start: usize) -> Option<usize> {
    let mut pos = start;
    for octet in 0..4 {
        let dig_start = pos;
        let mut val: u16 = 0;
        while pos < bytes.len() && bytes[pos].is_ascii_digit() && pos - dig_start < 3 {
            val = val * 10 + u16::from(bytes[pos] - b'0');
            pos += 1;
        }
        if pos == dig_start || val > 255 {
            return None;
        }
        if octet < 3 {
            if pos >= bytes.len() || bytes[pos] != b'.' {
                return None;
            }
            pos += 1;
        }
    }
    if pos < bytes.len() && (bytes[pos].is_ascii_alphanumeric() || bytes[pos] == b'.') {
        return None;
    }
    if pos + 1 < bytes.len() && bytes[pos] == b':' && bytes[pos + 1].is_ascii_digit() {
        pos += 1;
        while pos < bytes.len() && bytes[pos].is_ascii_digit() {
            pos += 1;
        }
    }
    Some(pos)
}

fn scrub_connection_uris(input: &str) -> String {
    let mut current = input.to_owned();
    for scheme in [
        "postgresql://",
        "postgres://",
        "https://",
        "http://",
        "ndc://",
    ] {
        while let Some(pos) = find_ascii_ci(&current, scheme) {
            let after = &current[pos..];
            let end_rel = after
                .find(|c: char| {
                    c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';' | ')' | ']' | '}')
                })
                .unwrap_or(after.len());
            let mut next = String::with_capacity(current.len());
            next.push_str(&current[..pos]);
            next.push_str(REDACTED_TOKEN);
            next.push_str(&current[pos + end_rel..]);
            current = next;
        }
    }
    current
}

fn find_ascii_ci(haystack: &str, needle: &str) -> Option<usize> {
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.is_empty() || h.len() < n.len() {
        return None;
    }
    h.windows(n.len()).position(|w| w.eq_ignore_ascii_case(n))
}

fn scrub_stack_markers(input: &str) -> String {
    let mut out = input.to_owned();
    for marker in ["stack backtrace:", "panicked at ", "RUST_BACKTRACE"] {
        if let Some(pos) = out.find(marker) {
            out.truncate(pos);
            out.push_str("[redacted trace]");
        }
    }
    out
}

/// Maps an upstream failure to a clamped, redacted [`NgcErrorInfo`] (`SEC-041`, `NGC-061`).
#[must_use]
pub fn sanitize_upstream_error(
    code: NgcErrorCode,
    raw: &str,
    redactor: &Redactor,
    endpoint_hint: Option<&str>,
) -> NgcErrorInfo {
    let msg = sanitize_message(raw, redactor, endpoint_hint);
    let retryable = matches!(
        code,
        NgcErrorCode::Unavailable | NgcErrorCode::ResourceExhausted
    );
    NgcErrorInfo::new(code, msg).with_retry(retryable, 0)
}

/// Extracts a human-readable NDC v0.2 `ErrorResponse.message` when the response body is JSON.
fn extract_ndc_error_body(body: &str) -> String {
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if let Ok(Value::Object(map)) = serde_json::from_str::<Value>(trimmed)
        && let Some(Value::String(msg)) = map.get("message")
        && !msg.trim().is_empty()
    {
        return msg.trim().to_owned();
    }
    trimmed.to_owned()
}

/// Maps an upstream NDC HTTP status code and response body into a sanitized [`NgcErrorInfo`]
/// (`NGC-060`, `NGC-063`, `SEC-041`).
#[must_use]
pub fn map_http_status_error(
    status: u16,
    body: &str,
    redactor: &Redactor,
    endpoint_hint: Option<&str>,
    retry_after_ms: Option<u32>,
) -> NgcErrorInfo {
    let code = match status {
        400 | 422 => NgcErrorCode::InvalidArgument,
        401 => NgcErrorCode::Unauthenticated,
        403 => NgcErrorCode::PermissionDenied,
        404 => NgcErrorCode::NotFound,
        409 => NgcErrorCode::Conflict,
        412 => NgcErrorCode::FailedPrecondition,
        429 => NgcErrorCode::ResourceExhausted,
        503 => NgcErrorCode::Unavailable,
        504 => NgcErrorCode::DeadlineExceeded,
        _ => NgcErrorCode::UpstreamError,
    };
    let extracted = extract_ndc_error_body(body);
    let summary = if extracted.is_empty() {
        format!("upstream NDC HTTP status {status}")
    } else {
        format!("upstream NDC HTTP {status}: {extracted}")
    };
    let msg = sanitize_message(&summary, redactor, endpoint_hint);
    match code {
        NgcErrorCode::ResourceExhausted => {
            NgcErrorInfo::new(code, msg).with_retry(true, retry_after_ms.unwrap_or(500))
        }
        NgcErrorCode::Unavailable => {
            NgcErrorInfo::new(code, msg).with_retry(true, retry_after_ms.unwrap_or(100))
        }
        _ => NgcErrorInfo::new(code, msg),
    }
}

/// Maps an [`EgressError`] through [`Redactor`] (`SEC-075`, `SEC-041`).
#[must_use]
pub fn map_egress_error(
    err: EgressError,
    redactor: &Redactor,
    endpoint_hint: Option<&str>,
) -> NgcErrorInfo {
    let gap_err = err.into_gap_error();
    let info = NgcErrorInfo::from(gap_err);
    let msg = sanitize_message(info.message(), redactor, endpoint_hint);
    NgcErrorInfo::new(info.code, msg)
}

/// Maps a [`GapNetError`] into `(NgcErrorInfo, upstream_calls)` (`ADR-033`, `NGC-026`, `SEC-041`).
#[must_use]
pub fn map_net_error_counted(
    err: GapNetError,
    redactor: &Redactor,
    endpoint_hint: Option<&str>,
) -> (NgcErrorInfo, u32) {
    match err {
        GapNetError::Egress(e) => (map_egress_error(e, redactor, endpoint_hint), 0),
        GapNetError::MissingTlsConfig => (
            NgcErrorInfo::new(
                NgcErrorCode::FailedPrecondition,
                "https:// NDC endpoint requires configured TLS client config",
            ),
            0,
        ),
        GapNetError::InvalidConfig(msg) | GapNetError::InvalidSniHost { reason: msg, .. } => (
            sanitize_upstream_error(NgcErrorCode::InvalidArgument, &msg, redactor, endpoint_hint),
            0,
        ),
        GapNetError::Connect(msg) => (
            sanitize_upstream_error(
                NgcErrorCode::Unavailable,
                &format!("upstream NDC connection failed: {msg}"),
                redactor,
                endpoint_hint,
            ),
            0,
        ),
        GapNetError::TlsHandshake(msg) | GapNetError::CertificateParse(msg) => (
            sanitize_upstream_error(
                NgcErrorCode::Unavailable,
                &format!("upstream NDC TLS handshake failed: {msg}"),
                redactor,
                endpoint_hint,
            ),
            1,
        ),
        GapNetError::SpiffePinMismatch { expected } => (
            sanitize_upstream_error(
                NgcErrorCode::Unavailable,
                &format!("peer certificate SPIFFE pin mismatch for `{expected}`"),
                redactor,
                endpoint_hint,
            ),
            1,
        ),
        GapNetError::Timeout(msg) => (
            NgcErrorInfo::new(
                NgcErrorCode::DeadlineExceeded,
                sanitize_message(&msg, redactor, endpoint_hint),
            ),
            1,
        ),
        GapNetError::Cancelled => (
            NgcErrorInfo::new(NgcErrorCode::Cancelled, "call cancelled"),
            0,
        ),
        GapNetError::BodyTooLarge { max_bytes } => (
            NgcErrorInfo::new(
                NgcErrorCode::ResourceExhausted,
                format!("upstream NDC response body exceeds cap of {max_bytes} bytes"),
            ),
            1,
        ),
        GapNetError::RedirectDenied { .. } => (
            NgcErrorInfo::new(
                NgcErrorCode::PermissionDenied,
                "outbound HTTP redirect denied by NDC egress policy (SEC-075)",
            ),
            1,
        ),
        GapNetError::Protocol(msg) | GapNetError::Io(msg) => (
            sanitize_upstream_error(
                NgcErrorCode::UpstreamError,
                &format!("upstream NDC HTTP error: {msg}"),
                redactor,
                endpoint_hint,
            ),
            1,
        ),
    }
}
