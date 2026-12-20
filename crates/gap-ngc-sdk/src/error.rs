//! Error conversions between [`NgcErrorInfo`], wire [`NgcError`], [`tonic::Status`], and HTTP status codes (`NGC-060`..`063`, `NGC-093`, `NGC-094`).

use std::collections::BTreeMap;
use std::sync::OnceLock;

use gap_core::error::{NgcErrorCode, NgcErrorInfo, clamp_error_message};
use gap_proto::ngc::v1::NgcError;
use gap_sec::vault::{REDACTED_TOKEN, Redactor};
use http::StatusCode;
use prost::Message as _;
use tonic::metadata::MetadataValue;

/// Binary gRPC metadata key carrying prost-encoded [`NgcError`] payloads (`NGC-062`, `NGC-063`).
pub const NGC_ERROR_METADATA_KEY: &str = "ngc-error-bin";

/// Default maximum serialized JSON byte size for `NgcError.details` before dropping (`NGC-093` (e)).
pub const DEFAULT_MAX_ERROR_DETAILS_BYTES: usize = 4 * 1024;

/// Fixed sanitized message emitted when a connector panics (`NGC-061`, `NGC-093` (d)).
pub const CONNECTOR_PANIC_MESSAGE: &str = "connector panicked";

/// Maximum nested `google.protobuf.Struct` / `Value` depth accepted during strict decoding (`INV-15`, `VEC-005`).
pub const MAX_PROTO_STRUCT_DEPTH: usize = 64;

/// Uniform public message emitted for `PERMISSION_DENIED` to suppress Cedar rule oracles (`SEC-023`, `TM-10`).
pub const PERMISSION_DENIED_PUBLIC_MSG: &str = "access denied";

/// Builds a uniform `PERMISSION_DENIED` error (`details["gap_code"] = "GAP_FORBIDDEN"`, `SEC-023`, `FED-008`).
#[must_use]
pub fn forbidden_error() -> NgcErrorInfo {
    let mut details = serde_json::Map::new();
    details.insert(
        "gap_code".to_owned(),
        serde_json::Value::String("GAP_FORBIDDEN".to_owned()),
    );
    NgcErrorInfo::new(NgcErrorCode::PermissionDenied, PERMISSION_DENIED_PUBLIC_MSG)
        .with_details(details)
}

/// Builds a `FAILED_PRECONDITION` error carrying `details["gap_code"] = "GAP_LOOP_DETECTED"` (`INV-20`, `FED-009`, `NGC-042`).
#[must_use]
pub fn loop_detected_error(node_id: &str) -> NgcErrorInfo {
    let mut details = serde_json::Map::new();
    details.insert(
        "gap_code".to_owned(),
        serde_json::Value::String("GAP_LOOP_DETECTED".to_owned()),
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
    let mut details = serde_json::Map::new();
    details.insert(
        "gap_code".to_owned(),
        serde_json::Value::String("GAP_HOP_LIMIT".to_owned()),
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
    let mut details = serde_json::Map::new();
    details.insert(
        "gap_code".to_owned(),
        serde_json::Value::String("DRIFT".to_owned()),
    );
    NgcErrorInfo::new(
        NgcErrorCode::FailedPrecondition,
        clamp_error_message(format!("DRIFT: {reason}")),
    )
    .with_details(details)
}

/// Strictly converts a [`prost_types::Value`] into a [`serde_json::Value`], rejecting non-finite
/// numbers (`NaN`, `±Infinity`) and nesting depth `> MAX_PROTO_STRUCT_DEPTH` (`INV-15`).
///
/// # Errors
///
/// Returns [`NgcErrorCode::InvalidArgument`] if a number is non-finite or nesting exceeds [`MAX_PROTO_STRUCT_DEPTH`].
pub fn prost_value_to_json_strict(
    val: &prost_types::Value,
    depth: usize,
) -> Result<serde_json::Value, NgcErrorInfo> {
    if depth > MAX_PROTO_STRUCT_DEPTH {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            "argument nesting exceeds maximum depth",
        ));
    }
    match &val.kind {
        None | Some(prost_types::value::Kind::NullValue(_)) => Ok(serde_json::Value::Null),
        Some(prost_types::value::Kind::NumberValue(n)) => {
            if !n.is_finite() {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    "numeric argument must be finite",
                ));
            }
            let num = serde_json::Number::from_f64(*n).ok_or_else(|| {
                NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    "numeric argument must be finite",
                )
            })?;
            Ok(serde_json::Value::Number(num))
        }
        Some(prost_types::value::Kind::StringValue(s)) => Ok(serde_json::Value::String(s.clone())),
        Some(prost_types::value::Kind::BoolValue(b)) => Ok(serde_json::Value::Bool(*b)),
        Some(prost_types::value::Kind::StructValue(st)) => {
            prost_struct_to_json_map_strict_depth(st, depth + 1).map(serde_json::Value::Object)
        }
        Some(prost_types::value::Kind::ListValue(list)) => {
            if depth + 1 > MAX_PROTO_STRUCT_DEPTH {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    "argument nesting exceeds maximum depth",
                ));
            }
            let mut items = Vec::with_capacity(list.values.len());
            for item in &list.values {
                items.push(prost_value_to_json_strict(item, depth + 1)?);
            }
            Ok(serde_json::Value::Array(items))
        }
    }
}

fn prost_struct_to_json_map_strict_depth(
    st: &prost_types::Struct,
    depth: usize,
) -> Result<serde_json::Map<String, serde_json::Value>, NgcErrorInfo> {
    if depth > MAX_PROTO_STRUCT_DEPTH {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            "argument nesting exceeds maximum depth",
        ));
    }
    let mut map = serde_json::Map::with_capacity(st.fields.len());
    for (k, v) in &st.fields {
        map.insert(k.clone(), prost_value_to_json_strict(v, depth)?);
    }
    Ok(map)
}

/// Strictly converts a [`prost_types::Struct`] into a [`serde_json::Map`], rejecting any non-finite
/// `NumberValue` (`NaN`, `±Infinity`) or nesting depth `> MAX_PROTO_STRUCT_DEPTH` (`INV-15`).
///
/// # Errors
///
/// Returns [`NgcErrorCode::InvalidArgument`] if a number is non-finite or nesting exceeds [`MAX_PROTO_STRUCT_DEPTH`].
pub fn prost_struct_to_json_map_strict(
    st: &prost_types::Struct,
) -> Result<serde_json::Map<String, serde_json::Value>, NgcErrorInfo> {
    prost_struct_to_json_map_strict_depth(st, 0)
}

/// Converts a [`prost_types::Value`] into a [`serde_json::Value`] (depth-capped at [`MAX_PROTO_STRUCT_DEPTH`]).
#[must_use]
pub fn prost_value_to_json(val: &prost_types::Value) -> serde_json::Value {
    prost_value_to_json_depth(val, 0)
}

fn prost_value_to_json_depth(val: &prost_types::Value, depth: usize) -> serde_json::Value {
    if depth > MAX_PROTO_STRUCT_DEPTH {
        return serde_json::Value::Null;
    }
    match &val.kind {
        None | Some(prost_types::value::Kind::NullValue(_)) => serde_json::Value::Null,
        Some(prost_types::value::Kind::NumberValue(n)) => serde_json::Number::from_f64(*n)
            .map_or(serde_json::Value::Null, serde_json::Value::Number),
        Some(prost_types::value::Kind::StringValue(s)) => serde_json::Value::String(s.clone()),
        Some(prost_types::value::Kind::BoolValue(b)) => serde_json::Value::Bool(*b),
        Some(prost_types::value::Kind::StructValue(st)) => {
            serde_json::Value::Object(prost_struct_to_json_map_depth(st, depth + 1))
        }
        Some(prost_types::value::Kind::ListValue(list)) => serde_json::Value::Array(
            list.values
                .iter()
                .map(|item| prost_value_to_json_depth(item, depth + 1))
                .collect(),
        ),
    }
}

/// Converts a [`serde_json::Value`] into a [`prost_types::Value`] (depth-capped at [`MAX_PROTO_STRUCT_DEPTH`]).
#[must_use]
pub fn json_to_prost_value(val: &serde_json::Value) -> prost_types::Value {
    json_to_prost_value_depth(val, 0)
}

fn json_to_prost_value_depth(val: &serde_json::Value, depth: usize) -> prost_types::Value {
    if depth > MAX_PROTO_STRUCT_DEPTH {
        return prost_types::Value {
            kind: Some(prost_types::value::Kind::NullValue(0)),
        };
    }
    let kind = match val {
        serde_json::Value::Null => prost_types::value::Kind::NullValue(0),
        serde_json::Value::Bool(b) => prost_types::value::Kind::BoolValue(*b),
        serde_json::Value::Number(n) => {
            prost_types::value::Kind::NumberValue(n.as_f64().unwrap_or(0.0))
        }
        serde_json::Value::String(s) => prost_types::value::Kind::StringValue(s.clone()),
        serde_json::Value::Array(items) => {
            prost_types::value::Kind::ListValue(prost_types::ListValue {
                values: items
                    .iter()
                    .map(|item| json_to_prost_value_depth(item, depth + 1))
                    .collect(),
            })
        }
        serde_json::Value::Object(map) => {
            prost_types::value::Kind::StructValue(json_map_to_prost_struct_depth(map, depth + 1))
        }
    };
    prost_types::Value { kind: Some(kind) }
}

/// Converts a [`prost_types::Struct`] into a [`serde_json::Map`] (depth-capped at [`MAX_PROTO_STRUCT_DEPTH`]).
#[must_use]
pub fn prost_struct_to_json_map(
    st: &prost_types::Struct,
) -> serde_json::Map<String, serde_json::Value> {
    prost_struct_to_json_map_depth(st, 0)
}

fn prost_struct_to_json_map_depth(
    st: &prost_types::Struct,
    depth: usize,
) -> serde_json::Map<String, serde_json::Value> {
    if depth > MAX_PROTO_STRUCT_DEPTH {
        return serde_json::Map::new();
    }
    let mut map = serde_json::Map::with_capacity(st.fields.len());
    for (k, v) in &st.fields {
        map.insert(k.clone(), prost_value_to_json_depth(v, depth + 1));
    }
    map
}

/// Converts a [`serde_json::Map`] into a [`prost_types::Struct`] (depth-capped at [`MAX_PROTO_STRUCT_DEPTH`]).
#[must_use]
pub fn json_map_to_prost_struct(
    map: &serde_json::Map<String, serde_json::Value>,
) -> prost_types::Struct {
    json_map_to_prost_struct_depth(map, 0)
}

fn json_map_to_prost_struct_depth(
    map: &serde_json::Map<String, serde_json::Value>,
    depth: usize,
) -> prost_types::Struct {
    if depth > MAX_PROTO_STRUCT_DEPTH {
        return prost_types::Struct {
            fields: BTreeMap::new(),
        };
    }
    let mut fields = BTreeMap::new();
    for (k, v) in map {
        fields.insert(k.clone(), json_to_prost_value_depth(v, depth + 1));
    }
    prost_types::Struct { fields }
}

/// Converts [`NgcErrorInfo`] into the wire [`NgcError`] protobuf message (`NGC-063`).
#[must_use]
pub fn ngc_error_to_proto(err: &NgcErrorInfo) -> NgcError {
    NgcError {
        code: i32::from(err.code),
        message: clamp_error_message(err.message()),
        retryable: err.retryable,
        retry_after_ms: err.retry_after_ms,
        details: err.details.as_ref().map(json_map_to_prost_struct),
    }
}

/// Converts a wire [`NgcError`] protobuf message into [`NgcErrorInfo`] (`NGC-063`).
///
/// Unrecognized wire `code` tags map to [`NgcErrorCode::Unspecified`] without panicking.
#[must_use]
pub fn ngc_error_from_proto(proto: &NgcError) -> NgcErrorInfo {
    let code = NgcErrorCode::try_from(proto.code).unwrap_or(NgcErrorCode::Unspecified);
    let mut info =
        NgcErrorInfo::new(code, &proto.message).with_retry(proto.retryable, proto.retry_after_ms);
    if let Some(ref st) = proto.details {
        info = info.with_details(prost_struct_to_json_map(st));
    }
    info
}

/// Extension trait providing ergonomic wire/status conversions on [`NgcErrorInfo`] (`NGC-063`).
pub trait NgcErrorExt {
    /// Converts `self` into a wire [`NgcError`] protobuf message.
    fn to_proto(&self) -> NgcError;

    /// Constructs [`NgcErrorInfo`] from a wire [`NgcError`] protobuf message.
    fn from_proto(proto: &NgcError) -> NgcErrorInfo;

    /// Converts `self` into a [`tonic::Status`] carrying `ngc-error-bin`.
    fn to_status(&self) -> tonic::Status;

    /// Extracts [`NgcErrorInfo`] from a [`tonic::Status`].
    fn from_status(status: &tonic::Status) -> NgcErrorInfo;
}

impl NgcErrorExt for NgcErrorInfo {
    fn to_proto(&self) -> NgcError {
        ngc_error_to_proto(self)
    }

    fn from_proto(proto: &NgcError) -> NgcErrorInfo {
        ngc_error_from_proto(proto)
    }

    fn to_status(&self) -> tonic::Status {
        ngc_error_to_status(self)
    }

    fn from_status(status: &tonic::Status) -> NgcErrorInfo {
        status_to_ngc_error(status)
    }
}

/// Maps an [`NgcErrorCode`] to its gRPC [`tonic::Code`] (`NGC-062`, `NGC-063`).
#[must_use]
pub const fn ngc_error_code_to_tonic(code: NgcErrorCode) -> tonic::Code {
    match code {
        NgcErrorCode::InvalidArgument => tonic::Code::InvalidArgument,
        NgcErrorCode::NotFound => tonic::Code::NotFound,
        NgcErrorCode::PermissionDenied => tonic::Code::PermissionDenied,
        NgcErrorCode::Unauthenticated => tonic::Code::Unauthenticated,
        NgcErrorCode::ResourceExhausted => tonic::Code::ResourceExhausted,
        NgcErrorCode::FailedPrecondition => tonic::Code::FailedPrecondition,
        NgcErrorCode::DeadlineExceeded => tonic::Code::DeadlineExceeded,
        NgcErrorCode::Cancelled => tonic::Code::Cancelled,
        NgcErrorCode::Unavailable | NgcErrorCode::UpstreamError => tonic::Code::Unavailable,
        NgcErrorCode::Unimplemented => tonic::Code::Unimplemented,
        NgcErrorCode::Internal | NgcErrorCode::Unspecified => tonic::Code::Internal,
        NgcErrorCode::Conflict => tonic::Code::Aborted,
    }
}

/// Maps a gRPC [`tonic::Code`] to [`NgcErrorCode`] when `ngc-error-bin` metadata is absent (`NGC-063`).
#[must_use]
pub const fn tonic_code_to_ngc(code: tonic::Code) -> NgcErrorCode {
    match code {
        tonic::Code::InvalidArgument | tonic::Code::OutOfRange => NgcErrorCode::InvalidArgument,
        tonic::Code::NotFound => NgcErrorCode::NotFound,
        tonic::Code::PermissionDenied => NgcErrorCode::PermissionDenied,
        tonic::Code::Unauthenticated => NgcErrorCode::Unauthenticated,
        tonic::Code::ResourceExhausted => NgcErrorCode::ResourceExhausted,
        tonic::Code::FailedPrecondition => NgcErrorCode::FailedPrecondition,
        tonic::Code::DeadlineExceeded => NgcErrorCode::DeadlineExceeded,
        tonic::Code::Cancelled => NgcErrorCode::Cancelled,
        tonic::Code::Unavailable => NgcErrorCode::Unavailable,
        tonic::Code::Unimplemented => NgcErrorCode::Unimplemented,
        tonic::Code::Aborted | tonic::Code::AlreadyExists => NgcErrorCode::Conflict,
        tonic::Code::Internal | tonic::Code::Unknown | tonic::Code::DataLoss | tonic::Code::Ok => {
            NgcErrorCode::Internal
        }
    }
}

/// Converts [`NgcErrorInfo`] into a [`tonic::Status`] carrying prost-encoded [`NgcError`] in `ngc-error-bin` (`NGC-062`, `NGC-063`).
#[must_use]
pub fn ngc_error_to_status(err: &NgcErrorInfo) -> tonic::Status {
    let proto = ngc_error_to_proto(err);
    let encoded = proto.encode_to_vec();
    let mut status = tonic::Status::new(ngc_error_code_to_tonic(err.code), err.message());
    status
        .metadata_mut()
        .insert_bin(NGC_ERROR_METADATA_KEY, MetadataValue::from_bytes(&encoded));
    status
}

/// Extracts [`NgcErrorInfo`] from a [`tonic::Status`], preferring `ngc-error-bin` and falling back to [`tonic_code_to_ngc`] (`NGC-063`).
#[must_use]
pub fn status_to_ngc_error(status: &tonic::Status) -> NgcErrorInfo {
    if let Some(bin_val) = status.metadata().get_bin(NGC_ERROR_METADATA_KEY)
        && let Ok(bytes) = bin_val.to_bytes()
        && let Ok(proto) = NgcError::decode(bytes)
    {
        return ngc_error_from_proto(&proto);
    }

    let code = tonic_code_to_ngc(status.code());
    let retryable = code == NgcErrorCode::ResourceExhausted;
    NgcErrorInfo::new(code, status.message()).with_retry(retryable, 0)
}

/// Maps an [`NgcErrorCode`] to its HTTP status code per `NGC-094`.
#[must_use]
pub fn http_status_for_code(code: NgcErrorCode) -> StatusCode {
    match code {
        NgcErrorCode::InvalidArgument => StatusCode::BAD_REQUEST,
        NgcErrorCode::Unauthenticated => StatusCode::UNAUTHORIZED,
        NgcErrorCode::PermissionDenied => StatusCode::FORBIDDEN,
        NgcErrorCode::NotFound => StatusCode::NOT_FOUND,
        NgcErrorCode::Conflict => StatusCode::CONFLICT,
        NgcErrorCode::FailedPrecondition => StatusCode::PRECONDITION_FAILED,
        NgcErrorCode::ResourceExhausted => StatusCode::TOO_MANY_REQUESTS,
        NgcErrorCode::Cancelled => {
            StatusCode::from_u16(499).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR)
        }
        NgcErrorCode::Internal | NgcErrorCode::Unspecified => StatusCode::INTERNAL_SERVER_ERROR,
        NgcErrorCode::Unimplemented => StatusCode::NOT_IMPLEMENTED,
        NgcErrorCode::UpstreamError => StatusCode::BAD_GATEWAY,
        NgcErrorCode::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
        NgcErrorCode::DeadlineExceeded => StatusCode::GATEWAY_TIMEOUT,
    }
}

/// Computes the `Retry-After` HTTP header value in whole seconds (rounded up) when `code == RESOURCE_EXHAUSTED` and `retry_after_ms > 0` (`NGC-094`).
#[must_use]
pub const fn retry_after_seconds(err: &NgcErrorInfo) -> Option<u64> {
    if matches!(err.code, NgcErrorCode::ResourceExhausted) && err.retry_after_ms > 0 {
        Some((err.retry_after_ms as u64).div_ceil(1_000))
    } else {
        None
    }
}

fn details_exceed_limit(
    details: &serde_json::Map<String, serde_json::Value>,
    max_bytes: usize,
) -> bool {
    match serde_json::to_vec(details) {
        Ok(encoded) => encoded.len() > max_bytes,
        Err(_) => true,
    }
}

fn default_error_redactor() -> &'static Redactor {
    static REDACTOR: OnceLock<Redactor> = OnceLock::new();
    REDACTOR.get_or_init(Redactor::new)
}

fn is_sensitive_detail_key(key: &str) -> bool {
    const KEYS: &[&str] = &[
        "proxy-authorization",
        "authorization",
        "set-cookie",
        "cookie",
        "x-goog-api-key",
        "x-api-key",
        "api_key",
        "api-key",
        "apikey",
        "access_token",
        "refresh_token",
        "id_token",
        "bearer_token",
        "client_secret",
        "private_key",
        "secret_key",
        "password",
        "passwd",
        "secret",
        "token",
    ];
    let lower = key.trim().to_ascii_lowercase();
    KEYS.iter()
        .any(|&cand| lower == cand || lower.ends_with(cand))
}

fn redact_json_value(val: &mut serde_json::Value, redactor: &Redactor, depth: usize) {
    if depth > MAX_PROTO_STRUCT_DEPTH {
        *val = serde_json::Value::Null;
        return;
    }
    match val {
        serde_json::Value::String(s) => {
            let scrubbed = redactor.redact_error_message(s);
            if scrubbed != *s {
                *s = scrubbed;
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                redact_json_value(item, redactor, depth + 1);
            }
        }
        serde_json::Value::Object(map) => redact_json_map(map, redactor, depth + 1),
        serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_) => {}
    }
}

fn redact_json_map(
    map: &mut serde_json::Map<String, serde_json::Value>,
    redactor: &Redactor,
    depth: usize,
) {
    if depth > MAX_PROTO_STRUCT_DEPTH {
        map.clear();
        return;
    }
    for (k, v) in map.iter_mut() {
        if is_sensitive_detail_key(k) {
            *v = serde_json::Value::String(REDACTED_TOKEN.to_owned());
        } else {
            redact_json_value(v, redactor, depth + 1);
        }
    }
}

pub(crate) fn sanitize_error_info_opt_redact(
    mut err: NgcErrorInfo,
    max_error_details_bytes: usize,
    redact_secrets: bool,
) -> NgcErrorInfo {
    let redactor = default_error_redactor();
    if let Some(ref mut details) = err.details {
        if redact_secrets {
            redact_json_map(details, redactor, 0);
        }
        if details_exceed_limit(details, max_error_details_bytes) {
            err.details = None;
        }
    }
    let msg = if redact_secrets {
        redactor.redact_error_message(err.message())
    } else {
        err.message().to_owned()
    };
    let clamped = clamp_error_message(&msg);
    let mut out =
        NgcErrorInfo::new(err.code, clamped).with_retry(err.retryable, err.retry_after_ms);
    if let Some(details) = err.details {
        out = out.with_details(details);
    }
    out
}

/// Redacts secrets, clamps [`NgcErrorInfo`] message to `<= 300` Unicode scalar values, and drops `details` when its JSON encoding exceeds `max_error_details_bytes` (`NGC-061`, `NGC-093` (e), `INV-15`).
#[must_use]
pub fn sanitize_error_info(err: NgcErrorInfo, max_error_details_bytes: usize) -> NgcErrorInfo {
    sanitize_error_info_opt_redact(err, max_error_details_bytes, true)
}

pub(crate) fn sanitize_proto_error_opt_redact(
    proto: &mut NgcError,
    max_error_details_bytes: usize,
    redact_secrets: bool,
) {
    let redactor = default_error_redactor();
    if NgcErrorCode::try_from(proto.code).is_err() {
        proto.code = i32::from(NgcErrorCode::Unspecified);
    }
    let msg = if redact_secrets {
        redactor.redact_error_message(&proto.message)
    } else {
        proto.message.clone()
    };
    proto.message = clamp_error_message(&msg);
    if let Some(ref st) = proto.details {
        let mut json_map = prost_struct_to_json_map(st);
        if redact_secrets {
            redact_json_map(&mut json_map, redactor, 0);
        }
        if details_exceed_limit(&json_map, max_error_details_bytes) {
            proto.details = None;
        } else {
            proto.details = Some(json_map_to_prost_struct(&json_map));
        }
    }
}

/// Redacts secrets, clamps an embedded wire [`NgcError`] message to `<= 300` Unicode scalar values, and drops `details` exceeding `max_error_details_bytes` (`NGC-061`, `NGC-093` (e), `INV-15`).
pub fn sanitize_proto_error(proto: &mut NgcError, max_error_details_bytes: usize) {
    sanitize_proto_error_opt_redact(proto, max_error_details_bytes, true);
}
