//! Error mapping, secret/host scrubbing, `<= 300`-char clamping, oracle suppression, and strict proto decoding (`FED-009`, `FED-010`, `INV-15`, `NGC-061`, `SEC-023`).

use gap_core::error::{NgcErrorCode, NgcErrorInfo, clamp_error_message};
use gap_ngc_sdk::connector::NgcResult;
use gap_ngc_sdk::error::{json_map_to_prost_struct, prost_struct_to_json_map};
use gap_ngc_sdk::json::ProtoMessage;
use gap_proto::ngc::v1::NgcError;
use gap_sec::vault::{REDACTED_TOKEN, Redactor};
use serde_json::{Map, Value};

/// Uniform public message emitted for `PERMISSION_DENIED` to suppress Cedar rule oracles (`SEC-023`, `TM-10`).
pub const PERMISSION_DENIED_PUBLIC_MSG: &str = "access denied";

/// Maximum nested `google.protobuf.Struct` / `Value` depth accepted during strict decoding (`VEC-005`).
pub const MAX_PROTO_STRUCT_DEPTH: usize = 64;

/// Builds a `FAILED_PRECONDITION` error carrying `details["gap_code"] = "GAP_LOOP_DETECTED"` (`INV-20`, `FED-009`, `NGC-042`).
#[must_use]
pub fn loop_detected_error(node_id: &str) -> NgcErrorInfo {
    let mut details = Map::new();
    details.insert(
        "gap_code".to_owned(),
        Value::String("GAP_LOOP_DETECTED".to_owned()),
    );
    NgcErrorInfo::new(
        NgcErrorCode::FailedPrecondition,
        format!("GAP_LOOP_DETECTED: node `{node_id}` already in trace_path"),
    )
    .with_details(details)
}

/// Builds a `FAILED_PRECONDITION` error carrying `details["gap_code"] = "GAP_HOP_LIMIT"` (`INV-20`, `FED-009`, `NGC-042`).
#[must_use]
pub fn hop_limit_error(next_hop: u32, max_hops: u8) -> NgcErrorInfo {
    let mut details = Map::new();
    details.insert(
        "gap_code".to_owned(),
        Value::String("GAP_HOP_LIMIT".to_owned()),
    );
    NgcErrorInfo::new(
        NgcErrorCode::FailedPrecondition,
        format!("GAP_HOP_LIMIT: hop {next_hop} exceeds max_hops {max_hops}"),
    )
    .with_details(details)
}

/// Builds a `FAILED_PRECONDITION` error carrying `details["gap_code"] = "DRIFT"` (`FED-005`, `INV-08`).
#[must_use]
pub fn drift_error(reason: &str) -> NgcErrorInfo {
    let mut details = Map::new();
    details.insert("gap_code".to_owned(), Value::String("DRIFT".to_owned()));
    NgcErrorInfo::new(
        NgcErrorCode::FailedPrecondition,
        clamp_error_message(format!("DRIFT: {reason}")),
    )
    .with_details(details)
}

/// Builds a uniform `PERMISSION_DENIED` error (`details["gap_code"] = "GAP_FORBIDDEN"`, `SEC-023`).
#[must_use]
pub fn forbidden_error() -> NgcErrorInfo {
    let mut details = Map::new();
    details.insert(
        "gap_code".to_owned(),
        Value::String("GAP_FORBIDDEN".to_owned()),
    );
    NgcErrorInfo::new(NgcErrorCode::PermissionDenied, PERMISSION_DENIED_PUBLIC_MSG)
        .with_details(details)
}

/// Scrubs registered secrets, endpoint hints, URLs/userinfo, IPv4/bracketed-IPv6 literals, and
/// stack markers from `raw`, clamping to `<= 300` Unicode scalar values (`INV-15`, `NGC-061`).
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
            } else if let Some((host, _)) = host_port.split_once(':') {
                if !host.is_empty() && scrubbed.contains(host) {
                    scrubbed = scrubbed.replace(host, REDACTED_TOKEN);
                }
            } else if scrubbed.contains(&host_port) {
                scrubbed = scrubbed.replace(&host_port, REDACTED_TOKEN);
            }
        }
    }
    scrubbed = scrub_connection_uris(&scrubbed);
    scrubbed = scrub_ipv4_literals(&scrubbed);
    scrubbed = scrub_stack_markers(&scrubbed);
    clamp_error_message(scrubbed)
}

/// Sanitizes an [`NgcErrorInfo`], scrubbing secrets/hosts, clamping to `<= 300` chars, and
/// suppressing Cedar policy oracles on `PermissionDenied` (`SEC-023`, `INV-15`, `NGC-061`).
#[must_use]
pub fn sanitize_ngc_error(
    err: NgcErrorInfo,
    redactor: &Redactor,
    endpoint_hint: Option<&str>,
) -> NgcErrorInfo {
    if err.code == NgcErrorCode::PermissionDenied {
        let mut out =
            NgcErrorInfo::new(NgcErrorCode::PermissionDenied, PERMISSION_DENIED_PUBLIC_MSG);
        if let Some(details) = err.details {
            let mut safe = Map::new();
            if let Some(gap_code) = details.get("gap_code").and_then(Value::as_str)
                && is_allowed_permission_denied_gap_code(gap_code)
            {
                safe.insert("gap_code".to_owned(), Value::String(gap_code.to_owned()));
            }
            if !safe.is_empty() {
                out = out.with_details(safe);
            }
        }
        return out;
    }

    let msg = sanitize_message(err.message(), redactor, endpoint_hint);
    let mut out = NgcErrorInfo::new(err.code, msg).with_retry(err.retryable, err.retry_after_ms);
    if let Some(details) = err.details {
        let mut safe = Map::new();
        for (k, v) in details {
            let clean_val = sanitize_json_value(v, redactor, endpoint_hint);
            safe.insert(k, clean_val);
        }
        if !safe.is_empty() {
            out = out.with_details(safe);
        }
    }
    out
}

/// Sanitizes a wire [`NgcError`] in-place using [`sanitize_ngc_error`] (`INV-15`, `NGC-061`).
pub fn sanitize_proto_error(
    proto: &mut NgcError,
    redactor: &Redactor,
    endpoint_hint: Option<&str>,
) {
    let code = NgcErrorCode::try_from(proto.code).unwrap_or(NgcErrorCode::Unspecified);
    let mut info =
        NgcErrorInfo::new(code, &proto.message).with_retry(proto.retryable, proto.retry_after_ms);
    if let Some(ref st) = proto.details {
        info = info.with_details(prost_struct_to_json_map(st));
    }
    let clean = sanitize_ngc_error(info, redactor, endpoint_hint);
    proto.code = i32::from(clean.code);
    proto.message = clean.message().to_owned();
    proto.retryable = clean.retryable;
    proto.retry_after_ms = clean.retry_after_ms;
    proto.details = clean.details.as_ref().map(json_map_to_prost_struct);
}

/// Maps an upstream HTTP status code and response body into a sanitized [`NgcErrorInfo`] (`NGC-063`, `SEC-023`).
#[must_use]
pub fn map_http_status_error(
    status: u16,
    body: &str,
    redactor: &Redactor,
    endpoint_hint: Option<&str>,
    retry_after_ms: Option<u32>,
) -> NgcErrorInfo {
    if let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(body) {
        let parsed_code = obj
            .get("code")
            .and_then(Value::as_str)
            .and_then(parse_ngc_code_str)
            .unwrap_or_else(|| code_from_http_status(status));
        let raw_msg = obj
            .get("message")
            .or_else(|| obj.get("error_description"))
            .or_else(|| obj.get("error"))
            .and_then(Value::as_str)
            .unwrap_or(body.trim());
        let retryable = obj
            .get("retryable")
            .and_then(Value::as_bool)
            .unwrap_or(matches!(
                parsed_code,
                NgcErrorCode::ResourceExhausted | NgcErrorCode::Unavailable
            ));
        let retry_ms = obj
            .get("retry_after_ms")
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok())
            .or(retry_after_ms)
            .unwrap_or(0);

        let mut info = NgcErrorInfo::new(parsed_code, raw_msg).with_retry(retryable, retry_ms);
        if let Some(gap_code) = obj.get("gap_code").and_then(Value::as_str) {
            let mut details = Map::new();
            details.insert("gap_code".to_owned(), Value::String(gap_code.to_owned()));
            info = info.with_details(details);
        }
        return sanitize_ngc_error(info, redactor, endpoint_hint);
    }

    let code = code_from_http_status(status);
    let summary = if body.trim().is_empty() {
        format!("peer HTTP status {status}")
    } else {
        format!("peer HTTP {status}: {}", body.trim())
    };
    let retryable = matches!(
        code,
        NgcErrorCode::ResourceExhausted | NgcErrorCode::Unavailable
    );
    let retry_ms = if retryable {
        retry_after_ms.unwrap_or(if code == NgcErrorCode::ResourceExhausted {
            500
        } else {
            100
        })
    } else {
        0
    };
    let info = NgcErrorInfo::new(code, summary).with_retry(retryable, retry_ms);
    sanitize_ngc_error(info, redactor, endpoint_hint)
}

const fn code_from_http_status(status: u16) -> NgcErrorCode {
    match status {
        400 | 422 => NgcErrorCode::InvalidArgument,
        401 => NgcErrorCode::Unauthenticated,
        403 => NgcErrorCode::PermissionDenied,
        404 => NgcErrorCode::NotFound,
        409 => NgcErrorCode::Conflict,
        412 => NgcErrorCode::FailedPrecondition,
        429 => NgcErrorCode::ResourceExhausted,
        499 => NgcErrorCode::Cancelled,
        501 => NgcErrorCode::Unimplemented,
        503 => NgcErrorCode::Unavailable,
        504 => NgcErrorCode::DeadlineExceeded,
        _ => NgcErrorCode::UpstreamError,
    }
}

fn parse_ngc_code_str(raw: &str) -> Option<NgcErrorCode> {
    match raw.trim().to_ascii_uppercase().as_str() {
        "INVALID_ARGUMENT" => Some(NgcErrorCode::InvalidArgument),
        "NOT_FOUND" => Some(NgcErrorCode::NotFound),
        "PERMISSION_DENIED" => Some(NgcErrorCode::PermissionDenied),
        "UNAUTHENTICATED" => Some(NgcErrorCode::Unauthenticated),
        "RESOURCE_EXHAUSTED" => Some(NgcErrorCode::ResourceExhausted),
        "FAILED_PRECONDITION" => Some(NgcErrorCode::FailedPrecondition),
        "DEADLINE_EXCEEDED" => Some(NgcErrorCode::DeadlineExceeded),
        "CANCELLED" => Some(NgcErrorCode::Cancelled),
        "UNAVAILABLE" => Some(NgcErrorCode::Unavailable),
        "UNIMPLEMENTED" => Some(NgcErrorCode::Unimplemented),
        "INTERNAL" => Some(NgcErrorCode::Internal),
        "CONFLICT" => Some(NgcErrorCode::Conflict),
        "UPSTREAM_ERROR" => Some(NgcErrorCode::UpstreamError),
        _ => None,
    }
}

fn is_allowed_permission_denied_gap_code(code: &str) -> bool {
    matches!(
        code,
        "GAP_FORBIDDEN" | "GAP_EGRESS_DENIED" | "GAP_TAINT_BLOCKED" | "GAP_APPROVAL_REQUIRED"
    )
}

pub(crate) fn sanitize_json_value(
    val: Value,
    redactor: &Redactor,
    endpoint_hint: Option<&str>,
) -> Value {
    match val {
        Value::String(s) => Value::String(sanitize_message(&s, redactor, endpoint_hint)),
        Value::Array(items) => Value::Array(
            items
                .into_iter()
                .map(|i| sanitize_json_value(i, redactor, endpoint_hint))
                .collect(),
        ),
        Value::Object(map) => {
            let mut out = Map::new();
            for (k, v) in map {
                out.insert(k, sanitize_json_value(v, redactor, endpoint_hint));
            }
            Value::Object(out)
        }
        other => other,
    }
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
        "grpcs://",
        "grpc://",
        "https://",
        "http://",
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

fn invalid_proto_struct(msg: &str) -> NgcErrorInfo {
    NgcErrorInfo::new(NgcErrorCode::InvalidArgument, msg)
}

fn read_proto_varint(bytes: &[u8], pos: &mut usize) -> NgcResult<u64> {
    let mut val = 0_u64;
    for shift in (0..64).step_by(7) {
        let Some(&b) = bytes.get(*pos) else {
            return Err(invalid_proto_struct("truncated protobuf varint"));
        };
        *pos += 1;
        val |= u64::from(b & 0x7f) << shift;
        if b & 0x80 == 0 {
            return Ok(val);
        }
    }
    Err(invalid_proto_struct("overflowing protobuf varint"))
}

fn read_proto_len_delimited<'a>(bytes: &'a [u8], pos: &mut usize) -> NgcResult<&'a [u8]> {
    let raw_len = read_proto_varint(bytes, pos)?;
    let len = usize::try_from(raw_len)
        .map_err(|_| invalid_proto_struct("protobuf field length exceeds usize"))?;
    let end = pos
        .checked_add(len)
        .ok_or_else(|| invalid_proto_struct("protobuf field length overflow"))?;
    let slice = bytes
        .get(*pos..end)
        .ok_or_else(|| invalid_proto_struct("truncated protobuf length-delimited field"))?;
    *pos = end;
    Ok(slice)
}

fn skip_proto_field(bytes: &[u8], pos: &mut usize, wire_type: u64) -> NgcResult<()> {
    match wire_type {
        0 => {
            let _ = read_proto_varint(bytes, pos)?;
            Ok(())
        }
        1 => {
            let end = pos
                .checked_add(8)
                .ok_or_else(|| invalid_proto_struct("protobuf 64-bit field overflow"))?;
            if end > bytes.len() {
                return Err(invalid_proto_struct("truncated protobuf 64-bit field"));
            }
            *pos = end;
            Ok(())
        }
        2 => {
            let _ = read_proto_len_delimited(bytes, pos)?;
            Ok(())
        }
        5 => {
            let end = pos
                .checked_add(4)
                .ok_or_else(|| invalid_proto_struct("protobuf 32-bit field overflow"))?;
            if end > bytes.len() {
                return Err(invalid_proto_struct("truncated protobuf 32-bit field"));
            }
            *pos = end;
            Ok(())
        }
        _ => Err(invalid_proto_struct("unsupported protobuf wire type")),
    }
}

fn decode_proto_list_wire(bytes: &[u8], depth: usize) -> NgcResult<Vec<Value>> {
    if depth > MAX_PROTO_STRUCT_DEPTH {
        return Err(invalid_proto_struct(
            "argument nesting exceeds maximum depth",
        ));
    }
    let mut items = Vec::new();
    let mut pos = 0_usize;
    while pos < bytes.len() {
        let tag = read_proto_varint(bytes, &mut pos)?;
        let field_num = tag >> 3;
        let wire_type = tag & 0x07;
        if field_num == 1 && wire_type == 2 {
            let item_bytes = read_proto_len_delimited(bytes, &mut pos)?;
            items.push(decode_proto_value_wire(item_bytes, depth)?);
        } else {
            skip_proto_field(bytes, &mut pos, wire_type)?;
        }
    }
    Ok(items)
}

fn decode_proto_value_wire(bytes: &[u8], depth: usize) -> NgcResult<Value> {
    if depth > MAX_PROTO_STRUCT_DEPTH {
        return Err(invalid_proto_struct(
            "argument nesting exceeds maximum depth",
        ));
    }
    let mut out = Value::Null;
    let mut pos = 0_usize;
    while pos < bytes.len() {
        let tag = read_proto_varint(bytes, &mut pos)?;
        let field_num = tag >> 3;
        let wire_type = tag & 0x07;
        match (field_num, wire_type) {
            (1, 0) => {
                let _ = read_proto_varint(bytes, &mut pos)?;
                out = Value::Null;
            }
            (2, 1) => {
                let end = pos
                    .checked_add(8)
                    .ok_or_else(|| invalid_proto_struct("protobuf double overflow"))?;
                let slice = bytes
                    .get(pos..end)
                    .ok_or_else(|| invalid_proto_struct("truncated protobuf double"))?;
                pos = end;
                let mut raw = [0_u8; 8];
                raw.copy_from_slice(slice);
                let n = f64::from_le_bytes(raw);
                if !n.is_finite() {
                    return Err(invalid_proto_struct("numeric argument must be finite"));
                }
                let num = serde_json::Number::from_f64(n)
                    .ok_or_else(|| invalid_proto_struct("numeric argument must be finite"))?;
                out = Value::Number(num);
            }
            (3, 2) => {
                let s_bytes = read_proto_len_delimited(bytes, &mut pos)?;
                let s = std::str::from_utf8(s_bytes)
                    .map_err(|_| invalid_proto_struct("string argument must be valid UTF-8"))?;
                out = Value::String(s.to_owned());
            }
            (4, 0) => {
                let b = read_proto_varint(bytes, &mut pos)? != 0;
                out = Value::Bool(b);
            }
            (5, 2) => {
                let sub = read_proto_len_delimited(bytes, &mut pos)?;
                out = Value::Object(decode_proto_struct_wire(sub, depth + 1)?);
            }
            (6, 2) => {
                let sub = read_proto_len_delimited(bytes, &mut pos)?;
                out = Value::Array(decode_proto_list_wire(sub, depth + 1)?);
            }
            _ => skip_proto_field(bytes, &mut pos, wire_type)?,
        }
    }
    Ok(out)
}

fn decode_proto_map_entry_wire(bytes: &[u8], depth: usize) -> NgcResult<(String, Value)> {
    let mut key = String::new();
    let mut val = Value::Null;
    let mut pos = 0_usize;
    while pos < bytes.len() {
        let tag = read_proto_varint(bytes, &mut pos)?;
        let field_num = tag >> 3;
        let wire_type = tag & 0x07;
        match (field_num, wire_type) {
            (1, 2) => {
                let k_bytes = read_proto_len_delimited(bytes, &mut pos)?;
                key = std::str::from_utf8(k_bytes)
                    .map_err(|_| invalid_proto_struct("struct key must be valid UTF-8"))?
                    .to_owned();
            }
            (2, 2) => {
                let v_bytes = read_proto_len_delimited(bytes, &mut pos)?;
                val = decode_proto_value_wire(v_bytes, depth)?;
            }
            _ => skip_proto_field(bytes, &mut pos, wire_type)?,
        }
    }
    Ok((key, val))
}

fn decode_proto_struct_wire(bytes: &[u8], depth: usize) -> NgcResult<Map<String, Value>> {
    if depth > MAX_PROTO_STRUCT_DEPTH {
        return Err(invalid_proto_struct(
            "argument nesting exceeds maximum depth",
        ));
    }
    let mut map = Map::new();
    let mut pos = 0_usize;
    while pos < bytes.len() {
        let tag = read_proto_varint(bytes, &mut pos)?;
        let field_num = tag >> 3;
        let wire_type = tag & 0x07;
        if field_num == 1 && wire_type == 2 {
            let entry_bytes = read_proto_len_delimited(bytes, &mut pos)?;
            let (k, v) = decode_proto_map_entry_wire(entry_bytes, depth)?;
            map.insert(k, v);
        } else {
            skip_proto_field(bytes, &mut pos, wire_type)?;
        }
    }
    Ok(map)
}

/// Strictly converts a `google.protobuf.Struct` into a JSON [`Map`], rejecting any non-finite
/// `NumberValue` (`NaN`, `±Infinity`) or nesting depth `> 64` before `prost_struct_to_json_map`
/// can degrade them to `Null` (`INV-15`).
///
/// # Errors
///
/// Returns [`NgcErrorCode::InvalidArgument`] if a number is non-finite or nesting exceeds [`MAX_PROTO_STRUCT_DEPTH`].
pub fn prost_struct_to_json_map_strict<S: ProtoMessage>(st: &S) -> NgcResult<Map<String, Value>> {
    let encoded = st.encode_to_vec();
    decode_proto_struct_wire(&encoded, 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_varint(mut v: usize, out: &mut Vec<u8>) {
        loop {
            let mut b = (v & 0x7F) as u8;
            v >>= 7;
            if v != 0 {
                b |= 0x80;
            }
            out.push(b);
            if v == 0 {
                break;
            }
        }
    }

    fn encode_len_field(tag: u8, payload: &[u8], out: &mut Vec<u8>) {
        out.push(tag);
        encode_varint(payload.len(), out);
        out.extend_from_slice(payload);
    }

    // spec: INV-15
    #[test]
    fn decode_proto_struct_wire_rejects_depth_65_map_and_list() {
        let mut cur_val = b"\x1a\x04leaf".to_vec();
        for _ in 0..65 {
            let mut entry = Vec::new();
            encode_len_field(0x0a, b"n", &mut entry);
            encode_len_field(0x12, &cur_val, &mut entry);
            let mut st = Vec::new();
            encode_len_field(0x0a, &entry, &mut st);
            let mut val = Vec::new();
            encode_len_field(0x2a, &st, &mut val);
            cur_val = val;
        }
        let mut root_entry = Vec::new();
        encode_len_field(0x0a, b"root", &mut root_entry);
        encode_len_field(0x12, &cur_val, &mut root_entry);
        let mut map_65_wire = Vec::new();
        encode_len_field(0x0a, &root_entry, &mut map_65_wire);
        assert_eq!(
            decode_proto_struct_wire(&map_65_wire, 0)
                .err()
                .map(|e| e.code),
            Some(NgcErrorCode::InvalidArgument)
        );

        let mut cur_list_val = vec![0x11];
        cur_list_val.extend_from_slice(&1.0_f64.to_le_bytes());
        for _ in 0..65 {
            let mut lv = Vec::new();
            encode_len_field(0x0a, &cur_list_val, &mut lv);
            let mut val = Vec::new();
            encode_len_field(0x32, &lv, &mut val);
            cur_list_val = val;
        }
        let mut arr_entry = Vec::new();
        encode_len_field(0x0a, b"arr", &mut arr_entry);
        encode_len_field(0x12, &cur_list_val, &mut arr_entry);
        let mut list_65_wire = Vec::new();
        encode_len_field(0x0a, &arr_entry, &mut list_65_wire);
        assert_eq!(
            decode_proto_struct_wire(&list_65_wire, 0)
                .err()
                .map(|e| e.code),
            Some(NgcErrorCode::InvalidArgument)
        );
    }
}
