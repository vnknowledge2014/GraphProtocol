//! Error sanitization, secret/endpoint scrubbing, and `<= 300`-char clamping (`SEC-041`, `NGC-063`, `INV-15`).

use gap_core::error::{NgcErrorCode, NgcErrorInfo, clamp_error_message};
use gap_sec::vault::{REDACTED_TOKEN, Redactor};
use serde_json::{Map, Value};

/// Generic error message returned for denied or unknown resources (`TM-10`).
pub const SURREAL_ACCESS_DENIED_MSG: &str = "access denied";

/// Scrubs registered secrets, endpoint hosts/URLs, IPv4 literals, and panic markers from `raw`,
/// then clamps to `<= 300` Unicode scalar values (`SEC-041`, `NGC-063`, `INV-15`).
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
    // Run exact secret redaction a second time to ensure idempotency after URI/IP scrubbing.
    scrubbed = redactor.redact_error_message(&scrubbed);
    clamp_error_message(scrubbed)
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
    for scheme in ["https://", "http://", "ws://", "wss://"] {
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
            out.push_str(REDACTED_TOKEN);
        }
    }
    out
}

/// Maps an upstream SurrealDB error into a scrubbed, clamped [`NgcErrorInfo`] (`SEC-041`).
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

/// Maps an upstream HTTP status code and response body into a sanitized [`NgcErrorInfo`] (`SEC-041`).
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
    let summary = if body.trim().is_empty() {
        format!("upstream SurrealDB HTTP status {status}")
    } else {
        format!("upstream SurrealDB HTTP {status}: {}", body.trim())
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

/// Builds a uniform `PERMISSION_DENIED` error (`GAP_FORBIDDEN`).
#[must_use]
pub fn forbidden_error() -> NgcErrorInfo {
    let mut details = Map::new();
    details.insert(
        "gap_code".to_owned(),
        Value::String("GAP_FORBIDDEN".to_owned()),
    );
    NgcErrorInfo::new(NgcErrorCode::PermissionDenied, SURREAL_ACCESS_DENIED_MSG)
        .with_details(details)
}

/// Builds an `INVALID_ARGUMENT` error tagged `GAP_DEPTH_EXCEEDED` (`GQL-040`, `DATA-011`).
#[must_use]
pub fn depth_exceeded_error(message: impl Into<String>) -> NgcErrorInfo {
    let mut details = Map::new();
    details.insert(
        "gap_code".to_owned(),
        Value::String("GAP_DEPTH_EXCEEDED".to_owned()),
    );
    NgcErrorInfo::new(NgcErrorCode::InvalidArgument, message).with_details(details)
}

/// Builds a `PERMISSION_DENIED` error tagged `GAP_APPROVAL_REQUIRED` (`NGC-032`, `RUN-071`).
#[must_use]
pub fn approval_required_error(message: impl Into<String>) -> NgcErrorInfo {
    let mut details = Map::new();
    details.insert(
        "gap_code".to_owned(),
        Value::String("GAP_APPROVAL_REQUIRED".to_owned()),
    );
    NgcErrorInfo::new(NgcErrorCode::PermissionDenied, message).with_details(details)
}

/// Builds an `INVALID_ARGUMENT` error tagged `GAP_TENANT_MISMATCH` when `tenant_id` is missing/invalid (`INV-09`).
#[must_use]
pub fn tenant_required_error(message: impl Into<String>) -> NgcErrorInfo {
    let mut details = Map::new();
    details.insert(
        "gap_code".to_owned(),
        Value::String("GAP_TENANT_MISMATCH".to_owned()),
    );
    NgcErrorInfo::new(NgcErrorCode::InvalidArgument, message).with_details(details)
}
