//! Sanitized error constructors for `gap-ngc-olap` (`SEC-041`, `GQL-072`, `DATA-003`).

use gap_core::error::{ErrorCode, NgcErrorCode, NgcErrorInfo, clamp_error_message};
use gap_net::GapNetError;
use gap_sec::vault::Redactor;
use http::StatusCode;
use serde_json::{Map, Value};

/// Scrubs control characters, URLs/credentials via `redactor`, and clamps to `<= 300` chars (`SEC-041`, `GQL-072`).
#[must_use]
pub fn sanitize_message(raw: &str, redactor: &Redactor, endpoint_hint: Option<&str>) -> String {
    let mut cleaned: String = raw
        .chars()
        .map(|c| if c.is_control() && c != ' ' { ' ' } else { c })
        .collect();
    if let Some(hint) = endpoint_hint
        && !hint.is_empty()
    {
        cleaned = cleaned.replace(hint, "<olap-endpoint>");
    }
    let redacted = redactor.redact_error_message(&cleaned);
    clamp_error_message(redacted)
}

/// Returns a structured `GAP_PARTITION_KEY_REQUIRED` error with validated candidate keys (`DATA-003`).
#[must_use]
pub fn partition_key_required_error(table: &str, partition_keys: &[String]) -> NgcErrorInfo {
    let joined = partition_keys.join(", ");
    let mut details = Map::new();
    details.insert(
        "gapCode".to_owned(),
        Value::String(ErrorCode::PartitionKeyRequired.as_str().to_owned()),
    );
    details.insert(
        "partitionKeys".to_owned(),
        Value::Array(
            partition_keys
                .iter()
                .map(|k| Value::String(k.clone()))
                .collect(),
        ),
    );
    NgcErrorInfo::new(
        NgcErrorCode::InvalidArgument,
        format!(
            "OLAP query on `{table}` requires a filter on partition key(s): {joined} (GAP_PARTITION_KEY_REQUIRED)"
        ),
    )
    .with_details(details)
}

/// Maps `gap-net` transport errors into sanitized `NgcErrorInfo` (`ADR-033`, `DATA-001`).
#[must_use]
pub fn map_net_error(
    err: &GapNetError,
    redactor: &Redactor,
    endpoint_hint: Option<&str>,
) -> NgcErrorInfo {
    let info = err.clone().into_ngc_error();
    let msg = sanitize_message(info.message(), redactor, endpoint_hint);
    let mut out = NgcErrorInfo::new(info.code, msg);
    if info.retryable || info.retry_after_ms > 0 {
        out = out.with_retry(info.retryable, info.retry_after_ms);
    }
    if let Some(details) = info.details {
        out = out.with_details(details);
    }
    out
}

/// Maps non-2xx HTTP status responses from ClickHouse HTTP into sanitized `NgcErrorInfo`.
#[must_use]
pub fn map_http_status_error(
    status: StatusCode,
    body: &[u8],
    redactor: &Redactor,
    endpoint_hint: Option<&str>,
) -> NgcErrorInfo {
    let raw = String::from_utf8_lossy(body);
    let msg = sanitize_message(
        &format!("OLAP upstream HTTP {}: {raw}", status.as_u16()),
        redactor,
        endpoint_hint,
    );
    match status {
        StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY => {
            NgcErrorInfo::new(NgcErrorCode::InvalidArgument, msg)
        }
        StatusCode::UNAUTHORIZED => NgcErrorInfo::new(NgcErrorCode::Unauthenticated, msg),
        StatusCode::FORBIDDEN => NgcErrorInfo::new(NgcErrorCode::PermissionDenied, msg),
        StatusCode::NOT_FOUND => NgcErrorInfo::new(NgcErrorCode::NotFound, msg),
        StatusCode::TOO_MANY_REQUESTS => {
            NgcErrorInfo::new(NgcErrorCode::ResourceExhausted, msg).with_retry(true, 1_000)
        }
        StatusCode::REQUEST_TIMEOUT | StatusCode::GATEWAY_TIMEOUT => {
            NgcErrorInfo::new(NgcErrorCode::DeadlineExceeded, msg).with_retry(true, 1_000)
        }
        _ if status.is_server_error() => {
            NgcErrorInfo::new(NgcErrorCode::UpstreamError, msg).with_retry(true, 500)
        }
        _ => NgcErrorInfo::new(NgcErrorCode::UpstreamError, msg),
    }
}
