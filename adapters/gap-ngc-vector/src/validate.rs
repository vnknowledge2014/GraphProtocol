//! Pre-backend deterministic input validation (`VEC-005`, `VEC-009`, `TM-10`).

use std::collections::BTreeMap;

use gap_core::error::{NgcErrorCode, NgcErrorInfo};
use gap_ngc_sdk::connector::{CallScope, NgcResult};
use gap_ngc_sdk::json::ProtoMessage;
use serde_json::{Map, Value};

use crate::config::SpaceConfig;
use crate::error::SPACE_ACCESS_DENIED_MSG;

const MAX_PROTO_STRUCT_DEPTH: usize = 64;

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
            items.push(decode_proto_value_wire(item_bytes, depth + 1)?);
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
            let (k, v) = decode_proto_map_entry_wire(entry_bytes, depth + 1)?;
            map.insert(k, v);
        } else {
            skip_proto_field(bytes, &mut pos, wire_type)?;
        }
    }
    Ok(map)
}

/// Strictly converts a `google.protobuf.Struct` (`prost_types::Struct`) into a JSON [`Map`],
/// rejecting any non-finite `NumberValue` (`NaN`, `±Infinity`) recursively before it can
/// silently degrade to `Value::Null` (`VEC-005`).
pub fn prost_struct_to_json_map_strict<S: ProtoMessage>(st: &S) -> NgcResult<Map<String, Value>> {
    let encoded = st.encode_to_vec();
    decode_proto_struct_wire(&encoded, 0)
}

/// Strictly converts a `google.protobuf.Value` (`prost_types::Value`) into a [`serde_json::Value`],
/// rejecting any non-finite `NumberValue` (`NaN`, `±Infinity`) recursively (`VEC-005`).
pub fn prost_value_to_json_strict<V: ProtoMessage>(val: &V) -> NgcResult<Value> {
    let encoded = val.encode_to_vec();
    decode_proto_value_wire(&encoded, 0)
}

/// Returns `true` when `value` is a safe single URL/catalog identifier segment
/// (`[A-Za-z0-9._-]+`, non-empty, no `..`, no leading/trailing `.`, `VEC-005`, `TM-06`).
#[must_use]
pub fn is_valid_space_segment(value: &str) -> bool {
    !value.is_empty()
        && !value.starts_with('.')
        && !value.ends_with('.')
        && !value.contains("..")
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

/// Validates that `value` is a safe single identifier segment without URL path traversal,
/// query/fragment injection, percent-encoding, whitespace, or control characters (`VEC-005`, `TM-06`).
pub fn validate_space_segment(value: &str, field_name: &str) -> NgcResult<()> {
    if !is_valid_space_segment(value) {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            format!(
                "{field_name} must be a non-empty [A-Za-z0-9._-] identifier without path traversal or leading/trailing `.`"
            ),
        ));
    }
    Ok(())
}

/// Resolves `space_name` from the connector's local space catalog.
///
/// Both unknown spaces and unauthorized spaces fail with a uniform
/// [`NgcErrorCode::PermissionDenied`] (`GAP_FORBIDDEN`) and identical generic message
/// to eliminate space-existence oracles (`VEC-005`, `GQL-062`, `TM-10`).
pub fn resolve_space_or_forbidden<'a>(
    spaces: &'a BTreeMap<String, SpaceConfig>,
    space_name: &str,
) -> NgcResult<&'a SpaceConfig> {
    if !is_valid_space_segment(space_name) {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::PermissionDenied,
            SPACE_ACCESS_DENIED_MSG,
        ));
    }
    spaces
        .get(space_name)
        .ok_or_else(|| NgcErrorInfo::new(NgcErrorCode::PermissionDenied, SPACE_ACCESS_DENIED_MSG))
}

/// Validates that `scope.tenant_id` is non-empty when `require_tenant_id` is enabled (`INV-09`).
pub fn validate_tenant_id(scope: &CallScope, require_tenant_id: bool) -> NgcResult<String> {
    let trimmed = scope.tenant_id.trim();
    if require_tenant_id && trimmed.is_empty() {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            "tenant_id is required for vector operations",
        ));
    }
    Ok(trimmed.to_owned())
}

/// Validates that `raw` is a JSON array of `expected_dim` numbers that remain finite
/// after `f64 -> f32` narrowing (`(v as f32).is_finite()`, catching `1e40`, `VEC-005`).
pub fn validate_f32_vector(raw: &[Value], expected_dim: usize) -> NgcResult<Vec<f32>> {
    let mut out = Vec::with_capacity(raw.len());
    for (idx, item) in raw.iter().enumerate() {
        let Some(num) = item.as_f64() else {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                format!("vector element at index {idx} must be a finite number"),
            ));
        };
        if !num.is_finite() {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                format!("vector element at index {idx} must be finite"),
            ));
        }
        #[allow(clippy::cast_possible_truncation)]
        let narrowed = num as f32;
        if !narrowed.is_finite() {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                format!("vector element at index {idx} overflows f32"),
            ));
        }
        out.push(narrowed);
    }

    if out.len() != expected_dim {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            format!(
                "vector dimension mismatch: expected {expected_dim}, got {}",
                out.len()
            ),
        ));
    }
    Ok(out)
}

/// Validates optional `minScore`, enforcing finiteness after `f64 -> f32` narrowing (`VEC-005`).
pub fn validate_min_score(raw: Option<&Value>) -> NgcResult<Option<f32>> {
    match raw {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(num)) => {
            let Some(v) = num.as_f64() else {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    "minScore must be a finite number",
                ));
            };
            #[allow(clippy::cast_possible_truncation)]
            let narrowed = v as f32;
            if !v.is_finite() || !narrowed.is_finite() {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    "minScore must be finite in f32",
                ));
            }
            Ok(Some(narrowed))
        }
        Some(_) => Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            "minScore must be a finite number",
        )),
    }
}

/// Converts a [`serde_json::Number`] to an exact `i64`, handling both integer numbers and
/// integral `f64` values produced by `google.protobuf.Value.number_value` roundtrips.
#[must_use]
pub fn json_number_as_exact_i64(num: &serde_json::Number) -> Option<i64> {
    if let Some(i) = num.as_i64() {
        return Some(i);
    }
    let f = num.as_f64()?;
    if !f.is_finite() || f.fract() != 0.0 {
        return None;
    }
    if !(-9_223_372_036_854_775_808.0..9_223_372_036_854_775_808.0).contains(&f) {
        return None;
    }
    #[allow(clippy::cast_possible_truncation)]
    let i = f as i64;
    if (i as f64) == f { Some(i) } else { None }
}

/// Validates `topK` (`1 <= topK <= max_page_size`, `VEC-005`).
pub fn validate_top_k(raw: Option<&Value>, default_k: u32, max_page_size: u32) -> NgcResult<u32> {
    let cap = max_page_size.max(1);
    match raw {
        None | Some(Value::Null) => Ok(default_k.clamp(1, cap)),
        Some(Value::Number(num)) => {
            let Some(k) = json_number_as_exact_i64(num) else {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    "topK must be an integer",
                ));
            };
            if k < 1 || k > i64::from(cap) {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    format!("topK must be between 1 and {cap}"),
                ));
            }
            u32::try_from(k).map_err(|_| {
                NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    format!("topK must be between 1 and {cap}"),
                )
            })
        }
        Some(_) => Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            "topK must be an integer",
        )),
    }
}

/// Validates an optional boolean field with a default value.
pub fn validate_bool_arg(
    raw: Option<&Value>,
    default_val: bool,
    field_name: &str,
) -> NgcResult<bool> {
    match raw {
        None | Some(Value::Null) => Ok(default_val),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            format!("{field_name} must be a boolean"),
        )),
    }
}

/// Validates a non-empty string argument.
pub fn validate_required_string(raw: Option<&Value>, field_name: &str) -> NgcResult<String> {
    let Some(Value::String(s)) = raw else {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            format!("{field_name} must be a string"),
        ));
    };
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            format!("{field_name} must not be empty"),
        ));
    }
    if field_name == "space" && trimmed.starts_with('$') {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            "unresolved placeholder in `space`",
        ));
    }
    Ok(s.clone())
}

/// Validates an optional or required list of string point IDs.
pub fn validate_ids_list(raw: Option<&Value>, required: bool) -> NgcResult<Option<Vec<String>>> {
    match raw {
        None | Some(Value::Null) => {
            if required {
                Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    "ids must be a non-empty array of strings",
                ))
            } else {
                Ok(None)
            }
        }
        Some(Value::Array(items)) => {
            let mut ids = Vec::with_capacity(items.len());
            for (idx, item) in items.iter().enumerate() {
                match item {
                    Value::String(s) if !s.trim().is_empty() => ids.push(s.clone()),
                    _ => {
                        return Err(NgcErrorInfo::new(
                            NgcErrorCode::InvalidArgument,
                            format!("ids[{idx}] must be a non-empty string"),
                        ));
                    }
                }
            }
            if ids.is_empty() {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    "ids must not be empty",
                ));
            }
            Ok(Some(ids))
        }
        Some(_) => Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            "ids must be an array of strings",
        )),
    }
}
