//! Wire codecs for `/v1/systemone` and `/v1/systemone/batch`
//! (`RTE-041`, `RTE-042`, `RTE-044`, `WP-M5-06`, `ADR-033`).

use std::fmt::Write as _;

use gap_core::error::{ErrorCode, GapError, GapResult};
use gap_route::GroupOption;

use crate::candle::json::{JsonValue, escape_json_str, parse_json};

/// Maximum HTTP response header block (`16 KiB`).
pub const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;

/// Maximum single HTTP response body (`1 MiB` default).
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 1024 * 1024;

/// Single System-1 `/v1/systemone` request payload (`omni decide --endpoint` compatible).
#[derive(Debug, Clone, PartialEq)]
pub struct SystemOneRequest {
    /// Classification head name (`"choice"`).
    pub head: String,
    /// Canonical JCS state JSON string.
    pub state_jcs: String,
    /// Choice question prompt.
    pub question: String,
    /// Candidate options in caller-supplied order.
    pub options: Vec<GroupOption>,
    /// Inference temperature (`1.0` when raw uncalibrated logits are requested per `RTE-041`).
    pub temperature: f32,
}

impl SystemOneRequest {
    /// Serializes a single request as compact JSON compatible with `/v1/systemone` and `omni decide`.
    #[must_use]
    pub fn to_json_string(&self) -> String {
        let mut out = String::with_capacity(256);
        write_request_json(&mut out, self);
        out
    }

    /// Parses a single `/v1/systemone` request JSON document (tolerating either `state` object or string).
    ///
    /// # Errors
    ///
    /// Returns [`GapError`] if required fields are missing or invalid.
    pub fn from_json_value(val: &JsonValue) -> GapResult<Self> {
        let head = val
            .get("head")
            .and_then(JsonValue::as_str)
            .unwrap_or("choice")
            .to_owned();
        if head != "choice" {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                format!("unsupported /v1/systemone head `{head}`; expected `choice`"),
            ));
        }

        let state_jcs = match val.get("state").or_else(|| val.get("state_jcs")) {
            Some(JsonValue::String(s)) => s.clone(),
            Some(other) => serialize_json_value(other),
            None => "{}".to_owned(),
        };

        let question = val
            .get("question")
            .and_then(JsonValue::as_str)
            .unwrap_or(gap_route::s1_adapter::S1_CHOICE_QUESTION)
            .to_owned();

        let opts_val = val
            .get("options")
            .and_then(JsonValue::as_array)
            .ok_or_else(|| {
                GapError::new(
                    ErrorCode::ValidationError,
                    "missing `options` array in /v1/systemone request",
                )
            })?;
        if opts_val.is_empty() {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                "`options` array must be non-empty",
            ));
        }

        let mut options = Vec::with_capacity(opts_val.len());
        for (idx, entry) in opts_val.iter().enumerate() {
            match entry {
                JsonValue::Object(_) => {
                    let key = entry
                        .get("key")
                        .and_then(JsonValue::as_str)
                        .map_or_else(|| format!("g{idx}"), str::to_owned);
                    let text = entry
                        .get("text")
                        .or_else(|| entry.get("label"))
                        .and_then(JsonValue::as_str)
                        .ok_or_else(|| {
                            GapError::new(
                                ErrorCode::ValidationError,
                                format!("option[{idx}] missing `text` field"),
                            )
                        })?
                        .to_owned();
                    let prior = entry
                        .get("prior")
                        .and_then(JsonValue::as_f64)
                        .map_or(0.0, |v| v as f32);
                    options.push(GroupOption { key, text, prior });
                }
                JsonValue::String(text) => {
                    options.push(GroupOption {
                        key: format!("g{idx}"),
                        text: text.clone(),
                        prior: 0.0,
                    });
                }
                _ => {
                    return Err(GapError::new(
                        ErrorCode::ValidationError,
                        format!("option[{idx}] must be an object or string"),
                    ));
                }
            }
        }

        let temperature = val
            .get("temperature")
            .and_then(JsonValue::as_f64)
            .map_or(1.0, |v| v as f32);

        Ok(Self {
            head,
            state_jcs,
            question,
            options,
            temperature,
        })
    }
}

/// Batch System-1 `/v1/systemone/batch` request payload.
#[derive(Debug, Clone, PartialEq)]
pub struct SystemOneBatchRequest<'a> {
    /// Ordered slice of choice requests.
    pub requests: &'a [SystemOneRequest],
}

impl<'a> SystemOneBatchRequest<'a> {
    /// Serializes the batch request as compact JSON.
    #[must_use]
    pub fn to_json_string(&self) -> String {
        let mut out = String::with_capacity(256 * self.requests.len().max(1));
        out.push_str("{\"requests\":[");
        for (idx, req) in self.requests.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            write_request_json(&mut out, req);
        }
        out.push_str("]}");
        out
    }
}

/// Decoded single `/v1/systemone` response payload.
#[derive(Debug, Clone, PartialEq)]
pub struct SystemOneResponse {
    /// Optional server-reported model identifier.
    pub model_id: Option<String>,
    /// Raw logits aligned with caller options (`RTE-041`).
    pub logits: Vec<f32>,
}

impl SystemOneResponse {
    /// Serializes a single response into compact JSON.
    #[must_use]
    pub fn to_json_string(model_id: &str, logits: &[f32]) -> String {
        let mut out = String::with_capacity(128);
        out.push_str("{\"model_id\":\"");
        out.push_str(&escape_json_str(model_id));
        out.push_str("\",\"logits\":[");
        write_f32_slice(&mut out, logits);
        out.push_str("]}");
        out
    }

    /// Parses and validates `body` expecting `expected_len` finite logits.
    ///
    /// # Errors
    ///
    /// Returns [`GapError`] on malformed JSON, missing `logits`, non-finite entries, or length mismatch.
    pub fn parse(body: &str, expected_len: usize) -> GapResult<Self> {
        let val = parse_json(body).map_err(|err| {
            GapError::new(
                ErrorCode::DiscoveryDegraded,
                format!("invalid /v1/systemone response JSON: {err}"),
            )
        })?;
        Self::from_json_value(&val, expected_len)
    }

    /// Extracts validated logits from a parsed JSON response object.
    ///
    /// # Errors
    ///
    /// Returns [`GapError`] on missing fields, non-finite numbers, or count mismatch.
    pub fn from_json_value(val: &JsonValue, expected_len: usize) -> GapResult<Self> {
        let model_id = val
            .get("model_id")
            .and_then(JsonValue::as_str)
            .map(str::to_owned);
        let arr = val
            .get("logits")
            .or_else(|| val.get("scores"))
            .and_then(JsonValue::as_array)
            .ok_or_else(|| {
                GapError::new(
                    ErrorCode::DiscoveryDegraded,
                    "/v1/systemone response missing `logits` array",
                )
            })?;
        if arr.len() != expected_len {
            return Err(GapError::new(
                ErrorCode::DiscoveryDegraded,
                format!(
                    "/v1/systemone logit length mismatch: expected {expected_len}, got {}",
                    arr.len()
                ),
            ));
        }

        let mut logits = Vec::with_capacity(expected_len);
        for (idx, item) in arr.iter().enumerate() {
            let num = item.as_f64().ok_or_else(|| {
                GapError::new(
                    ErrorCode::DiscoveryDegraded,
                    format!("/v1/systemone logit[{idx}] is not a finite number"),
                )
            })?;
            let f = num as f32;
            if !f.is_finite() {
                return Err(GapError::new(
                    ErrorCode::DiscoveryDegraded,
                    format!("/v1/systemone logit[{idx}] overflowed f32"),
                ));
            }
            logits.push(f);
        }

        Ok(Self { model_id, logits })
    }
}

/// Batch response serializer and decoder for `/v1/systemone/batch`.
#[derive(Debug, Clone, PartialEq)]
pub struct SystemOneBatchResponse {
    /// Optional server-reported model identifier.
    pub model_id: Option<String>,
    /// Per-request decoded results aligned 1:1 with caller requests.
    pub results: Vec<SystemOneResponse>,
}

impl SystemOneBatchResponse {
    /// Serializes a batch response into compact JSON.
    #[must_use]
    pub fn to_json_string(model_id: &str, logits_batch: &[Vec<f32>]) -> String {
        let mut out = String::with_capacity(128 * logits_batch.len().max(1));
        out.push_str("{\"model_id\":\"");
        out.push_str(&escape_json_str(model_id));
        out.push_str("\",\"results\":[");
        for (idx, logits) in logits_batch.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            out.push_str("{\"logits\":[");
            write_f32_slice(&mut out, logits);
            out.push_str("]}");
        }
        out.push_str("]}");
        out
    }

    /// Parses and validates a `/v1/systemone/batch` JSON body against `expected_option_lens`.
    ///
    /// # Errors
    ///
    /// Returns [`GapError`] on JSON syntax errors, result count mismatch, or invalid logits.
    pub fn parse(body: &str, expected_option_lens: &[usize]) -> GapResult<Self> {
        let val = parse_json(body).map_err(|err| {
            GapError::new(
                ErrorCode::DiscoveryDegraded,
                format!("invalid /v1/systemone/batch response JSON: {err}"),
            )
        })?;
        let model_id = val
            .get("model_id")
            .and_then(JsonValue::as_str)
            .map(str::to_owned);
        let arr = val
            .get("results")
            .and_then(JsonValue::as_array)
            .ok_or_else(|| {
                GapError::new(
                    ErrorCode::DiscoveryDegraded,
                    "/v1/systemone/batch response missing `results` array",
                )
            })?;
        if arr.len() != expected_option_lens.len() {
            return Err(GapError::new(
                ErrorCode::DiscoveryDegraded,
                format!(
                    "/v1/systemone/batch result count mismatch: expected {}, got {}",
                    expected_option_lens.len(),
                    arr.len()
                ),
            ));
        }

        let mut results = Vec::with_capacity(arr.len());
        for (item, &expected_len) in arr.iter().zip(expected_option_lens.iter()) {
            results.push(SystemOneResponse::from_json_value(item, expected_len)?);
        }
        Ok(Self { model_id, results })
    }
}

fn write_request_json(out: &mut String, req: &SystemOneRequest) {
    out.push_str("{\"head\":\"");
    out.push_str(&escape_json_str(&req.head));
    out.push_str("\",\"state\":\"");
    out.push_str(&escape_json_str(&req.state_jcs));
    out.push_str("\",\"question\":\"");
    out.push_str(&escape_json_str(&req.question));
    out.push_str("\",\"options\":[");
    for (idx, opt) in req.options.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("{\"key\":\"");
        out.push_str(&escape_json_str(&opt.key));
        out.push_str("\",\"text\":\"");
        out.push_str(&escape_json_str(&opt.text));
        out.push_str("\",\"prior\":");
        let safe_prior = if opt.prior.is_finite() {
            opt.prior
        } else {
            0.0
        };
        let _ = write!(out, "{safe_prior:.6}");
        out.push('}');
    }
    out.push_str("],\"temperature\":");
    let safe_temp = if req.temperature.is_finite() && req.temperature > 0.0 {
        req.temperature
    } else {
        1.0
    };
    let _ = write!(out, "{safe_temp:.6}");
    out.push('}');
}

fn write_f32_slice(out: &mut String, vals: &[f32]) {
    for (idx, &v) in vals.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let safe = if v.is_finite() { v } else { 0.0 };
        let _ = write!(out, "{safe}");
    }
}

/// Canonical deterministic serializer for parsed [`JsonValue`] trees (using sorted `BTreeMap` keys).
#[must_use]
pub fn serialize_json_value(val: &JsonValue) -> String {
    let mut out = String::new();
    write_json_value(&mut out, val);
    out
}

fn write_json_value(out: &mut String, val: &JsonValue) {
    match val {
        JsonValue::Null => out.push_str("null"),
        JsonValue::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        JsonValue::Number(n) => {
            if n.fract() == 0.0 && *n >= (i64::MIN as f64) && *n <= (i64::MAX as f64) {
                let _ = write!(out, "{}", *n as i64);
            } else {
                let _ = write!(out, "{n}");
            }
        }
        JsonValue::String(s) => {
            out.push('"');
            out.push_str(&escape_json_str(s));
            out.push('"');
        }
        JsonValue::Array(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_json_value(out, item);
            }
            out.push(']');
        }
        JsonValue::Object(map) => {
            out.push('{');
            for (idx, (k, v)) in map.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                out.push('"');
                out.push_str(&escape_json_str(k));
                out.push_str("\":");
                write_json_value(out, v);
            }
            out.push('}');
        }
    }
}

/// Decoded bounded HTTP response message returned by `gap-net`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponseFrame {
    /// HTTP status code (e.g. `200`).
    pub status_code: u16,
    /// UTF-8 body bytes validated against `max_body_bytes`.
    pub body: String,
}
