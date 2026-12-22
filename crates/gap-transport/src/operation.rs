//! GraphQL-over-HTTP `Accept` negotiation, `GET`/`POST` envelope parsing, `gap-ql` validation,
//! and `spec/02-gap-ql.md` §10 status/error mapping (`GQL-003`, `GQL-050`, `GQL-051`, `ADR-023`).

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use apollo_compiler::ast::Type as AstType;
use apollo_compiler::request::coerce_variable_values;
use apollo_compiler::response::JsonValue as ApolloJsonValue;
use apollo_compiler::schema::ExtendedType;
use axum::http::{HeaderMap, StatusCode};
use bytes::Bytes;
use gap_core::config::OperationMode;
use gap_core::context::{AttrValue, Principal};
use gap_core::error::{ErrorCode, GapError};
use gap_core::ids::TenantId;
use gap_core::runtime_profile::FastPathConfig;
use gap_core::snapshot::Snapshot;
use gap_exec::ExecResponse;
use gap_plan::CachedPlan;
use gap_ql::{
    AllowAllVisibility, DocumentMetrics, ExecutableDirectives, PersistedOperationId,
    PersistedOperationStore, Valid, ValidatedOperation, Visibility,
    check_ast_with_vars_pre_validation_limits_at_depth, check_executable_incremental_directives,
    check_raw_gapql_with_vars_pre_validation_limits_at_depth, check_variable_map_size,
    enforce_operation_limits_with_store, enforce_operation_mode,
    executable_document_has_embedded_gapql, extract_executable_directives, parse_executable_ast,
    resolve_and_validate_pipelines, resolve_persisted_operation, scan_json_vars_for_embedded_gapql,
    scrub_gap_error_suggestions, sha256_bytes, validate_executable_reserved_names,
};
use gap_sec::authz::{
    AuthzContext, CompiledPolicySet, FieldDecisionOutcome, GENERIC_FORBIDDEN_MESSAGE,
};
use serde::Serialize;
use serde_json::{Map, Value, json};

use crate::config::{Profile, TransportConfig};
use crate::gateway::check_json_depth;
use crate::m8_runtime::AuthzOutcome;
use crate::metrics::RouteLabel;
use crate::pipeline::{ExecStageRequest, PipelineError};
use crate::response_cache::ResponseCacheKey;

/// Canonical `Content-Type` header for `application/graphql-response+json` responses.
pub const CONTENT_TYPE_GRAPHQL_RESPONSE_JSON: &str =
    "application/graphql-response+json; charset=utf-8";

/// Canonical `Content-Type` header for `application/json` responses (`401`/`403`/`4xx` transport & legacy `2xx`).
pub const CONTENT_TYPE_APPLICATION_JSON: &str = "application/json; charset=utf-8";

/// Canonical `Content-Type` header for `graphql-sse` streams.
pub const CONTENT_TYPE_EVENT_STREAM: &str = "text/event-stream; charset=utf-8";

/// Negotiated response encoding selected from the HTTP `Accept` header (`GQL-003`, `Brief §3.5`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NegotiatedMedia {
    /// Standard `application/graphql-response+json; charset=utf-8`.
    GraphqlResponseJson,
    /// Legacy `application/json; charset=utf-8` (`2xx` uses `application/json`, `GraphQLOverHTTP.md` L452–458).
    LegacyApplicationJson,
    /// `graphql-sse` distinct-connections mode (`text/event-stream`).
    EventStream,
}

impl NegotiatedMedia {
    /// `Content-Type` header emitted on `200 OK` GraphQL execution responses.
    #[must_use]
    pub const fn success_content_type(self) -> &'static str {
        match self {
            Self::GraphqlResponseJson => CONTENT_TYPE_GRAPHQL_RESPONSE_JSON,
            Self::LegacyApplicationJson => CONTENT_TYPE_APPLICATION_JSON,
            Self::EventStream => CONTENT_TYPE_EVENT_STREAM,
        }
    }
}

/// Parsed GraphQL-over-HTTP request payload (`POST` JSON body or `GET` URL query parameters).
#[derive(Debug, Clone, Default)]
pub struct ParsedHttpGraphqlRequest {
    /// Optional GraphQL document text (`query`).
    pub query: Option<String>,
    /// Optional target `operationName`.
    pub operation_name: Option<String>,
    /// Optional GraphQL `variables` JSON map.
    pub variables: Option<Map<String, Value>>,
    /// Optional GraphQL `extensions` JSON map.
    pub extensions: Option<Map<String, Value>>,
    /// Raw payload byte count measured on the wire.
    pub raw_bytes: usize,
    /// Whether this request arrived via HTTP `GET` (persisted operations only, mutations forbidden).
    pub is_get: bool,
}

/// Parsed `extensions.gap` request parameters (`deadlineMs`, `budget`, `tokensEstimate`, `executionReceipt`, `dryRun`, `approval`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GapRequestExtensions {
    /// Optional client deadline in milliseconds (`extensions.gap.deadlineMs`, `RUN-030`).
    pub client_deadline_ms: Option<u64>,
    /// Optional client cost budget in cost units (`extensions.gap.budget.costUnits`).
    pub client_cost_budget: Option<u32>,
    /// Whether the caller supplied any budget or requested `tokensEstimate` (`GQL-050`).
    pub include_tokens_estimate: bool,
    /// Whether the caller opted into `executionReceipt` via `features` or `requires` (`REC-006`).
    pub request_receipt: bool,
    /// Whether `"executionReceipt"` appeared in `extensions.gap.requires` (must fail closed if unavailable, `REC-006`).
    pub requires_receipt: bool,
    /// Optional `extensions.gap.dryRun` flag (`RUN-073`).
    pub dry_run: Option<bool>,
    /// Optional `extensions.gap.approval` payload for resume/approval forwarding.
    pub approval: Option<Value>,
    /// Optional `extensions.gap.contextId` for session risk correlation.
    pub context_id: Option<String>,
    /// Optional `extensions.gap.idempotencyKey` (`RUN-072`, `spec/02-gap-ql.md` §6).
    pub idempotency_key: Option<String>,
}

/// Validated GraphQL operation output produced by [`prepare_http_operation`].
#[derive(Debug, Clone)]
pub struct PreparedHttpOperation {
    /// Canonical SHA-256 persisted operation identifier.
    pub operation_id: PersistedOperationId,
    /// Whether the operation came from the registered persisted store.
    pub is_registered: bool,
    /// 64-character lowercase `blake3` hex digest of the query text (`OPS-011`).
    pub query_blake3_hex: String,
    /// Validated executable operation and coerced variables.
    pub validated: ValidatedOperation,
    /// Structural metrics (`max_selection_depth`, `alias_count`, `root_field_count`).
    pub metrics: DocumentMetrics,
    /// Extracted executable directives (`@budget`, `@dryRun`, `@format`).
    pub directives: ExecutableDirectives,
    /// Extracted `extensions.gap` controls.
    pub gap_ext: GapRequestExtensions,
    /// `true` iff this operation targets `GapQuery.pipeline` or `GapMutation.runPipeline`.
    pub is_pipeline: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ParsedMediaRange<'a> {
    ty: &'a str,
    sub: &'a str,
    q_thousandths: u16,
    valid_charset: bool,
    has_unsupported_ext_param: bool,
}

fn parse_q_value(raw: &str) -> Option<u16> {
    let s = raw.trim();
    if let Some(frac) = s.strip_prefix("1.") {
        if frac.len() <= 3 && frac.bytes().all(|b| b == b'0') {
            return Some(1_000);
        }
        return None;
    }
    if s == "1" {
        return Some(1_000);
    }
    if s == "0" {
        return Some(0);
    }
    let frac = s.strip_prefix("0.")?;
    if frac.is_empty() || frac.len() > 3 || !frac.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut val: u16 = 0;
    let mut scale: u16 = 100;
    for b in frac.bytes() {
        val += u16::from(b - b'0') * scale;
        scale /= 10;
    }
    Some(val)
}

fn parse_media_range(item: &str) -> Option<ParsedMediaRange<'_>> {
    let mut parts = item.split(';');
    let essence = parts.next()?.trim();
    let (ty, sub) = essence.split_once('/')?;
    let ty = ty.trim();
    let sub = sub.trim();
    if ty.is_empty() || sub.is_empty() || (ty == "*" && sub != "*") {
        return None;
    }

    let mut q_thousandths: u16 = 1_000;
    let mut valid_charset = true;
    let mut has_unsupported_ext_param = false;
    let mut seen_q = false;

    for param in parts {
        let param = param.trim();
        if param.is_empty() {
            continue;
        }
        let (k, v) = param.split_once('=')?;
        let k = k.trim();
        let v = v.trim().trim_matches('"');
        if k.eq_ignore_ascii_case("q") {
            q_thousandths = parse_q_value(v)?;
            seen_q = true;
        } else if !seen_q && k.eq_ignore_ascii_case("charset") {
            if !v.eq_ignore_ascii_case("utf-8") {
                valid_charset = false;
            }
        } else if !seen_q {
            has_unsupported_ext_param = true;
        }
    }

    Some(ParsedMediaRange {
        ty,
        sub,
        q_thousandths,
        valid_charset,
        has_unsupported_ext_param,
    })
}

fn candidate_type_parts(media: NegotiatedMedia) -> (&'static str, &'static str) {
    match media {
        NegotiatedMedia::GraphqlResponseJson => ("application", "graphql-response+json"),
        NegotiatedMedia::LegacyApplicationJson => ("application", "json"),
        NegotiatedMedia::EventStream => ("text", "event-stream"),
    }
}

fn server_preference(media: NegotiatedMedia, route: RouteLabel) -> u8 {
    match route {
        RouteLabel::GraphqlStream => match media {
            NegotiatedMedia::EventStream => 3,
            NegotiatedMedia::GraphqlResponseJson => 2,
            NegotiatedMedia::LegacyApplicationJson => 1,
        },
        _ => match media {
            NegotiatedMedia::GraphqlResponseJson => 3,
            NegotiatedMedia::LegacyApplicationJson => 2,
            NegotiatedMedia::EventStream => 1,
        },
    }
}

/// Negotiates response media type from `Accept` header and target `route` (`Brief §3.5`, `§3.7`).
///
/// # Errors
///
/// Returns `GapError` (`ErrorCode::UnsupportedFeature`, mapped to HTTP `406`) if `Accept` allows
/// none of the supported media types.
pub fn negotiate_accept(
    headers: &HeaderMap,
    route: RouteLabel,
) -> Result<NegotiatedMedia, GapError> {
    let default_for_route = match route {
        RouteLabel::GraphqlStream => NegotiatedMedia::EventStream,
        _ => NegotiatedMedia::GraphqlResponseJson,
    };

    let mut raw_values = Vec::new();
    for val in headers.get_all("accept") {
        let s = val.to_str().map_err(|_| {
            GapError::new(
                ErrorCode::UnsupportedFeature,
                "invalid Accept header encoding",
            )
        })?;
        if !s.trim().is_empty() {
            raw_values.push(s);
        }
    }

    if raw_values.is_empty() {
        return Ok(default_for_route);
    }

    let joined = raw_values.join(",");
    let mut ranges = Vec::new();
    for item in joined.split(',') {
        let trimmed = item.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(parsed) = parse_media_range(trimmed) {
            ranges.push(parsed);
        }
    }

    if ranges.is_empty() {
        return Err(GapError::new(
            ErrorCode::UnsupportedFeature,
            "unacceptable Accept header",
        ));
    }

    let candidates = [
        NegotiatedMedia::GraphqlResponseJson,
        NegotiatedMedia::LegacyApplicationJson,
        NegotiatedMedia::EventStream,
    ];

    let mut best: Option<(u16, u8, u8, NegotiatedMedia)> = None;

    for candidate in candidates {
        let (cand_ty, cand_sub) = candidate_type_parts(candidate);
        let mut matched_spec: u8 = 0;
        let mut matched_q: u16 = 0;

        for r in &ranges {
            if !r.valid_charset || r.has_unsupported_ext_param {
                continue;
            }
            let specificity =
                if r.ty.eq_ignore_ascii_case(cand_ty) && r.sub.eq_ignore_ascii_case(cand_sub) {
                    3_u8
                } else if r.ty.eq_ignore_ascii_case(cand_ty) && r.sub == "*" {
                    2_u8
                } else if r.ty == "*" && r.sub == "*" {
                    1_u8
                } else {
                    0_u8
                };

            if specificity == 0 {
                continue;
            }
            if specificity > matched_spec
                || (specificity == matched_spec && r.q_thousandths > matched_q)
            {
                matched_spec = specificity;
                matched_q = r.q_thousandths;
            }
        }

        if matched_spec > 0 && matched_q > 0 {
            let pref = server_preference(candidate, route);
            let score = (matched_q, matched_spec, pref, candidate);
            if best.is_none_or(|cur| (score.0, score.1, score.2) > (cur.0, cur.1, cur.2)) {
                best = Some(score);
            }
        }
    }

    best.map(|(_, _, _, media)| media).ok_or_else(|| {
        GapError::new(
            ErrorCode::UnsupportedFeature,
            "Accept header excludes all supported media types (application/graphql-response+json, application/json, text/event-stream)",
        )
    })
}

/// Computes `Retry-After` integer seconds (`ceil(after_ms / 1000)`, minimum `1`) for `429`/`503`.
#[must_use]
pub const fn retry_after_seconds(after_ms: Option<u32>) -> u64 {
    match after_ms {
        Some(0) | None => 1,
        Some(ms) => (ms as u64).div_ceil(1_000),
    }
}

fn graphql_req_err(status: StatusCode, err: GapError) -> PipelineError {
    PipelineError::GraphqlRequest {
        status,
        errors: vec![err],
    }
}

/// Parses a `POST /graphql` JSON body (`400` on invalid/deep JSON, `422` on non-object or wrong parameter types).
///
/// Unknown top-level keys (such as `"tenant"` or `"principal"`) are ignored per `GraphQLOverHTTP.md`
/// L354–355 and `SEC-010`.
///
/// # Errors
///
/// Returns [`PipelineError::GraphqlRequest`] with `400` (`GAP_PARSE_ERROR`) or `422` (`GAP_VALIDATION_ERROR`).
pub fn parse_post_json_body(
    bytes: &[u8],
    max_json_depth: usize,
) -> Result<ParsedHttpGraphqlRequest, PipelineError> {
    check_json_depth(bytes, max_json_depth)
        .map_err(|e| graphql_req_err(StatusCode::BAD_REQUEST, e))?;

    let root: Value = serde_json::from_slice(bytes).map_err(|_| {
        graphql_req_err(
            StatusCode::BAD_REQUEST,
            GapError::new(ErrorCode::ParseError, "malformed JSON request body"),
        )
    })?;

    let Some(obj) = root.as_object() else {
        return Err(graphql_req_err(
            StatusCode::UNPROCESSABLE_ENTITY,
            GapError::new(
                ErrorCode::ValidationError,
                "GraphQL-over-HTTP JSON body must be a JSON object",
            ),
        ));
    };

    let query = match obj.get("query") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.clone()),
        Some(_) => {
            return Err(graphql_req_err(
                StatusCode::UNPROCESSABLE_ENTITY,
                GapError::new(ErrorCode::ValidationError, "`query` must be a JSON string"),
            ));
        }
    };

    let operation_name = match obj.get("operationName") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.clone()),
        Some(_) => {
            return Err(graphql_req_err(
                StatusCode::UNPROCESSABLE_ENTITY,
                GapError::new(
                    ErrorCode::ValidationError,
                    "`operationName` must be a JSON string or null",
                ),
            ));
        }
    };

    let variables = match obj.get("variables") {
        None | Some(Value::Null) => None,
        Some(Value::Object(m)) => Some(m.clone()),
        Some(_) => {
            return Err(graphql_req_err(
                StatusCode::UNPROCESSABLE_ENTITY,
                GapError::new(
                    ErrorCode::ValidationError,
                    "`variables` must be a JSON object or null",
                ),
            ));
        }
    };

    let extensions = match obj.get("extensions") {
        None | Some(Value::Null) => None,
        Some(Value::Object(m)) => Some(m.clone()),
        Some(_) => {
            return Err(graphql_req_err(
                StatusCode::UNPROCESSABLE_ENTITY,
                GapError::new(
                    ErrorCode::ValidationError,
                    "`extensions` must be a JSON object or null",
                ),
            ));
        }
    };

    Ok(ParsedHttpGraphqlRequest {
        query,
        operation_name,
        variables,
        extensions,
        raw_bytes: bytes.len(),
        is_get: false,
    })
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode_query_component(raw: &str) -> Result<String, GapError> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut idx = 0;
    while idx < bytes.len() {
        match bytes[idx] {
            b'+' => {
                out.push(b' ');
                idx += 1;
            }
            b'%' => {
                if idx + 2 >= bytes.len() {
                    return Err(GapError::new(
                        ErrorCode::ParseError,
                        "truncated percent-encoding in URL query parameter",
                    ));
                }
                let hi = hex_val(bytes[idx + 1]).ok_or_else(|| {
                    GapError::new(
                        ErrorCode::ParseError,
                        "invalid hex digit in URL query parameter",
                    )
                })?;
                let lo = hex_val(bytes[idx + 2]).ok_or_else(|| {
                    GapError::new(
                        ErrorCode::ParseError,
                        "invalid hex digit in URL query parameter",
                    )
                })?;
                out.push((hi << 4) | lo);
                idx += 3;
            }
            other => {
                out.push(other);
                idx += 1;
            }
        }
    }
    String::from_utf8(out)
        .map_err(|_| GapError::new(ErrorCode::ParseError, "URL query parameter is not UTF-8"))
}

fn parse_query_json_object(
    field_name: &'static str,
    decoded: &str,
    max_json_depth: usize,
) -> Result<Option<Map<String, Value>>, PipelineError> {
    check_json_depth(decoded.as_bytes(), max_json_depth)
        .map_err(|e| graphql_req_err(StatusCode::BAD_REQUEST, e))?;
    let val: Value = serde_json::from_str(decoded).map_err(|_| {
        graphql_req_err(
            StatusCode::BAD_REQUEST,
            GapError::new(
                ErrorCode::ParseError,
                format!("malformed JSON in `{field_name}` query parameter"),
            ),
        )
    })?;
    match val {
        Value::Null => Ok(None),
        Value::Object(m) => Ok(Some(m)),
        _ => Err(graphql_req_err(
            StatusCode::UNPROCESSABLE_ENTITY,
            GapError::new(
                ErrorCode::ValidationError,
                format!("`{field_name}` query parameter must decode to a JSON object"),
            ),
        )),
    }
}

/// Parses URL query parameters on `GET /graphql` (`Brief §3.2`, `§3.5`).
///
/// # Errors
///
/// Returns [`PipelineError`] on oversized query string (`413`), invalid percent/JSON syntax (`400`),
/// or non-object `variables`/`extensions` (`422`).
pub fn parse_get_query_params(
    raw_uri_query: Option<&str>,
    max_bytes: u64,
    max_json_depth: usize,
) -> Result<ParsedHttpGraphqlRequest, PipelineError> {
    let qs = raw_uri_query.unwrap_or("");
    if (qs.len() as u64) > max_bytes {
        return Err(PipelineError::Transport {
            status: StatusCode::PAYLOAD_TOO_LARGE,
            allow: None,
            error: GapError::new(
                ErrorCode::ComplexityExceeded,
                "GET query string exceeds max_request_body_bytes",
            ),
        });
    }

    let mut query = None;
    let mut operation_name = None;
    let mut variables = None;
    let mut extensions = None;
    let mut seen_query = false;
    let mut seen_operation_name = false;
    let mut seen_variables = false;
    let mut seen_extensions = false;

    for pair in qs.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (raw_k, raw_v) = pair.split_once('=').unwrap_or((pair, ""));
        let key = percent_decode_query_component(raw_k)
            .map_err(|e| graphql_req_err(StatusCode::BAD_REQUEST, e))?;
        let val = percent_decode_query_component(raw_v)
            .map_err(|e| graphql_req_err(StatusCode::BAD_REQUEST, e))?;

        match key.as_str() {
            "query" => {
                if seen_query {
                    return Err(graphql_req_err(
                        StatusCode::BAD_REQUEST,
                        GapError::new(
                            ErrorCode::ValidationError,
                            "duplicate `query` query parameter is not permitted",
                        ),
                    ));
                }
                seen_query = true;
                query = Some(val);
            }
            "operationName" => {
                if seen_operation_name {
                    return Err(graphql_req_err(
                        StatusCode::BAD_REQUEST,
                        GapError::new(
                            ErrorCode::ValidationError,
                            "duplicate `operationName` query parameter is not permitted",
                        ),
                    ));
                }
                seen_operation_name = true;
                if !val.is_empty() && val != "null" {
                    operation_name = Some(val);
                }
            }
            "variables" => {
                if seen_variables {
                    return Err(graphql_req_err(
                        StatusCode::BAD_REQUEST,
                        GapError::new(
                            ErrorCode::ValidationError,
                            "duplicate `variables` query parameter is not permitted",
                        ),
                    ));
                }
                seen_variables = true;
                if !val.is_empty() {
                    variables = parse_query_json_object("variables", &val, max_json_depth)?;
                }
            }
            "extensions" => {
                if seen_extensions {
                    return Err(graphql_req_err(
                        StatusCode::BAD_REQUEST,
                        GapError::new(
                            ErrorCode::ValidationError,
                            "duplicate `extensions` query parameter is not permitted",
                        ),
                    ));
                }
                seen_extensions = true;
                if !val.is_empty() {
                    extensions = parse_query_json_object("extensions", &val, max_json_depth)?;
                }
            }
            _ => {}
        }
    }

    Ok(ParsedHttpGraphqlRequest {
        query,
        operation_name,
        variables,
        extensions,
        raw_bytes: qs.len(),
        is_get: true,
    })
}

/// Extracts `extensions.gap.{deadlineMs, budget, tokensEstimate}` (`GQL-050`, `RUN-030`).
///
/// Unknown fields inside `extensions.gap` (e.g. spoofed `"tenant"`) are ignored (`SEC-010`).
///
/// # Errors
///
/// Returns [`GapError`] (`ErrorCode::ValidationError`) if `deadlineMs` or `budget.costUnits` has an
/// invalid type or out-of-range value.
pub fn extract_gap_request_extensions(
    extensions: Option<&Map<String, Value>>,
) -> Result<GapRequestExtensions, GapError> {
    let Some(ext_map) = extensions else {
        return Ok(GapRequestExtensions::default());
    };
    let Some(gap_val) = ext_map.get("gap") else {
        return Ok(GapRequestExtensions::default());
    };
    if gap_val.is_null() {
        return Ok(GapRequestExtensions::default());
    }
    let Some(gap_obj) = gap_val.as_object() else {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            "`extensions.gap` must be a JSON object",
        ));
    };

    let client_deadline_ms = match gap_obj.get("deadlineMs") {
        None | Some(Value::Null) => None,
        Some(v) => {
            let Some(ms) = v.as_u64() else {
                return Err(GapError::new(
                    ErrorCode::ValidationError,
                    "`extensions.gap.deadlineMs` must be a positive integer",
                ));
            };
            if ms == 0 {
                return Err(GapError::new(
                    ErrorCode::ValidationError,
                    "`extensions.gap.deadlineMs` must be >= 1",
                ));
            }
            Some(ms)
        }
    };

    let mut client_cost_budget = None;
    let mut has_budget = false;

    if let Some(budget_val) = gap_obj.get("budget")
        && !budget_val.is_null()
    {
        let Some(budget_obj) = budget_val.as_object() else {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                "`extensions.gap.budget` must be a JSON object",
            ));
        };
        if budget_obj.values().any(|v| !v.is_null()) {
            has_budget = true;
        }
        if let Some(cost_val) = budget_obj.get("costUnits")
            && !cost_val.is_null()
        {
            let Some(raw_i64) = cost_val.as_i64() else {
                return Err(GapError::new(
                    ErrorCode::ValidationError,
                    "`extensions.gap.budget.costUnits` must be a non-negative integer",
                ));
            };
            let Ok(cost_u32) = u32::try_from(raw_i64) else {
                return Err(GapError::new(
                    ErrorCode::ValidationError,
                    "`extensions.gap.budget.costUnits` is out of u32 range",
                ));
            };
            client_cost_budget = Some(cost_u32);
        }
    }

    let parse_feature_list = |key: &'static str| -> Result<Vec<String>, GapError> {
        let Some(val) = gap_obj.get(key) else {
            return Ok(Vec::new());
        };
        if val.is_null() {
            return Ok(Vec::new());
        }
        let Some(arr) = val.as_array() else {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                format!("`extensions.gap.{key}` must be an array of strings"),
            ));
        };
        let mut out = Vec::with_capacity(arr.len());
        for item in arr {
            let Some(s) = item.as_str() else {
                return Err(GapError::new(
                    ErrorCode::ValidationError,
                    format!("`extensions.gap.{key}` elements must be strings"),
                ));
            };
            out.push(s.to_owned());
        }
        Ok(out)
    };

    let features = parse_feature_list("features")?;
    let requires = parse_feature_list("requires")?;

    for req_feat in &requires {
        if !matches!(req_feat.as_str(), "tokensEstimate" | "executionReceipt") {
            return Err(GapError::new(
                ErrorCode::UnsupportedFeature,
                format!("required GAP extension feature `{req_feat}` is not supported"),
            ));
        }
    }

    let explicit_tokens_flag = gap_obj
        .get("includeTokensEstimate")
        .and_then(Value::as_bool)
        .unwrap_or(false)
        || gap_obj
            .get("tokensEstimate")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        || features.iter().any(|f| f == "tokensEstimate")
        || requires.iter().any(|f| f == "tokensEstimate");

    let requires_receipt = requires.iter().any(|f| f == "executionReceipt");
    let request_receipt = requires_receipt || features.iter().any(|f| f == "executionReceipt");

    let dry_run = match gap_obj.get("dryRun") {
        None | Some(Value::Null) => None,
        Some(Value::Bool(b)) => Some(*b),
        Some(_) => {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                "`extensions.gap.dryRun` must be a boolean",
            ));
        }
    };
    let approval = gap_obj.get("approval").filter(|v| !v.is_null()).cloned();
    let context_id = gap_obj
        .get("contextId")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let idempotency_key = match gap_obj.get("idempotencyKey") {
        None | Some(Value::Null) => None,
        Some(Value::String(raw)) => {
            let parsed = gap_core::ids::IdempotencyKey::new(raw).map_err(|_| {
                GapError::new(
                    ErrorCode::ValidationError,
                    "`extensions.gap.idempotencyKey` must be 1..=128 ASCII `[A-Za-z0-9._:-]` chars",
                )
            })?;
            Some(parsed.as_str().to_owned())
        }
        Some(_) => {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                "`extensions.gap.idempotencyKey` must be a string",
            ));
        }
    };

    Ok(GapRequestExtensions {
        client_deadline_ms,
        client_cost_budget,
        include_tokens_estimate: has_budget || explicit_tokens_flag,
        request_receipt,
        requires_receipt,
        dry_run,
        approval,
        context_id,
        idempotency_key,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AstOpKind {
    Query,
    Mutation,
    Subscription,
}

fn has_persisted_query_key(extensions: Option<&Map<String, Value>>) -> bool {
    extensions
        .and_then(|m| m.get("persistedQuery"))
        .is_some_and(|v| !v.is_null())
}

/// Maps a pre-execution `GapError` to its HTTP status code (`400` for `ParseError`, else `422`).
#[must_use]
pub const fn graphql_request_error_status(err: &GapError) -> StatusCode {
    match err.code() {
        ErrorCode::ParseError => StatusCode::BAD_REQUEST,
        _ => StatusCode::UNPROCESSABLE_ENTITY,
    }
}

/// Validates and prepares a parsed HTTP GraphQL request against the pinned [`Snapshot`] (`Brief §3.5`).
///
/// # Errors
///
/// Returns [`PipelineError::Transport`] (`405` on `GET` mutation, `413` on resolved body cap) or
/// [`PipelineError::GraphqlRequest`] (`400` on syntax error, `422` on validation/limits/persisted/unsupported).
pub fn prepare_http_operation(
    snapshot: &Snapshot,
    http_req: &ParsedHttpGraphqlRequest,
    config: &TransportConfig,
    persisted_store: &dyn PersistedOperationStore,
) -> Result<PreparedHttpOperation, PipelineError> {
    prepare_http_operation_for_caller(snapshot, http_req, config, persisted_store, None)
}

/// Validates and prepares a parsed HTTP GraphQL request against a caller-scoped visibility
/// projection of [`Snapshot`] (`GQL-062`, `TM-10`, `Brief §3.5`), eliminating `422` vs `403`
/// field existence oracles when Cedar policies are enforced.
///
/// # Errors
///
/// Returns [`PipelineError::Transport`] (`403` fail-closed / hidden-or-unknown field oracle
/// suppression, `405` on `GET` mutation, `413` on resolved body cap) or
/// [`PipelineError::GraphqlRequest`] (`400` on syntax error, `422` on validation/limits/persisted/unsupported).
pub fn prepare_http_operation_for_caller(
    snapshot: &Snapshot,
    http_req: &ParsedHttpGraphqlRequest,
    config: &TransportConfig,
    persisted_store: &dyn PersistedOperationStore,
    caller_authz: Option<(&Principal, Option<&CompiledPolicySet>, &AuthzContext)>,
) -> Result<PreparedHttpOperation, PipelineError> {
    let empty_promoted = std::collections::BTreeSet::new();
    prepare_http_operation_for_caller_with_promoted_vars(
        snapshot,
        http_req,
        config,
        persisted_store,
        caller_authz,
        &empty_promoted,
    )
}

/// Like [`prepare_http_operation_for_caller`], promoting variables in `promote_non_null_vars`
/// from nullable to non-null on the parsed AST for internal task-step execution after upstream
/// bindings resolve to non-null values (`FLOW-003`, `FLOW-004`, `SEC-022`).
#[allow(clippy::too_many_lines)]
pub fn prepare_http_operation_for_caller_with_promoted_vars(
    snapshot: &Snapshot,
    http_req: &ParsedHttpGraphqlRequest,
    config: &TransportConfig,
    persisted_store: &dyn PersistedOperationStore,
    caller_authz: Option<(&Principal, Option<&CompiledPolicySet>, &AuthzContext)>,
    promote_non_null_vars: &std::collections::BTreeSet<String>,
) -> Result<PreparedHttpOperation, PipelineError> {
    prepare_http_operation_for_caller_with_media_and_promoted_vars(
        snapshot,
        http_req,
        config,
        persisted_store,
        caller_authz,
        promote_non_null_vars,
        false,
    )
}

/// Like [`prepare_http_operation_for_caller_with_promoted_vars`], carrying whether the HTTP
/// transport negotiated `Accept: text/event-stream` (`graphql-sse`) so branch-owned
/// `Subscription` operations may be accepted (`GQLX-009`).
/// Bounded, Cedar-isolated validated AST / operation cache (`RUN-107`, `INV-01`, `INV-04`, `INV-09`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct OperationCacheKey {
    /// Authenticated caller tenant (`INV-09`).
    pub tenant: TenantId,
    /// Pinned supergraph snapshot generation (`INV-01`).
    pub snapshot_gen: u64,
    /// Compiled Cedar policy version (`TM-22`, `INV-04`).
    pub policy_version: u64,
    /// Pre-execution visibility digest binding principal identity, scopes, attrs & risk context.
    pub principal_visibility_hash: [u8; 32],
    /// BLAKE3 digest of resolved GraphQL operation document text.
    pub query_blake3: [u8; 32],
    /// Requested GraphQL operation name.
    pub operation_name: Option<String>,
    /// Effective [`OperationMode`].
    pub operation_mode: OperationMode,
    /// Whether resolved from persisted operation store.
    pub is_registered: bool,
    /// Whether this operation ran on SSE stream mode.
    pub is_sse: bool,
    /// Digest of `promote_non_null_vars` set.
    pub promote_vars_hash: [u8; 32],
}

/// Cached validated operation template stored in [`OperationCache`] (`RUN-107`).
#[derive(Debug, Clone)]
pub struct CachedPreparedOp {
    /// Persisted operation identifier.
    pub operation_id: PersistedOperationId,
    /// Whether resolved via registered persisted store.
    pub is_registered: bool,
    /// Hex BLAKE3 digest of query text.
    pub query_blake3_hex: String,
    /// Resolved raw query length in bytes (for body limit checks on cache hits).
    pub resolved_query_len: usize,
    /// Pre-validated executable document (`apollo-compiler`).
    pub document: Valid<apollo_compiler::ExecutableDocument>,
    /// Selected operation name resolved during validation.
    pub selected_operation_name: Option<String>,
    /// Projected visible schema if Cedar hid elements for this caller visibility bucket.
    pub projected_schema: Option<Arc<Valid<apollo_compiler::Schema>>>,
    /// Extracted static executable directives (`@budget`, `@dryRun`, `@format`).
    pub directives: ExecutableDirectives,
    /// Whether the selected AST operation is a mutation (rejected on HTTP GET).
    pub is_get_mutation: bool,
    /// Whether the document contains `explain`, `submitTask`, `pipeline`, or `runPipeline`
    /// selections requiring embedded `gapql` pre-validation on cache hits (`M-02`).
    pub has_embedded_gapql: bool,
}

/// Thread-safe, Cedar-isolated validated GraphQL operation cache (`RUN-107`).
pub struct OperationCache {
    enabled: bool,
    cache: Option<moka::sync::Cache<Arc<OperationCacheKey>, Arc<CachedPreparedOp>>>,
    hits: AtomicU64,
    misses: AtomicU64,
}

impl std::fmt::Debug for OperationCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OperationCache")
            .field("enabled", &self.enabled)
            .field("entry_count", &self.entry_count())
            .field("hits", &self.hits())
            .field("misses", &self.misses())
            .finish()
    }
}

impl Default for OperationCache {
    fn default() -> Self {
        Self::new(&FastPathConfig::default())
    }
}

impl OperationCache {
    /// Builds an [`OperationCache`] honoring `config.operation_cache_enabled` and `operation_cache_max_entries`.
    #[must_use]
    pub fn new(config: &FastPathConfig) -> Self {
        if !config.operation_cache_enabled || config.operation_cache_max_entries == 0 {
            return Self::disabled();
        }
        let cache = moka::sync::Cache::builder()
            .max_capacity(config.operation_cache_max_entries)
            .build();
        Self {
            enabled: true,
            cache: Some(cache),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
        }
    }

    /// Returns a disabled no-op [`OperationCache`].
    #[must_use]
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            cache: None,
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
        }
    }

    /// Returns `true` iff validated AST caching is enabled.
    #[must_use]
    pub const fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// Approximate number of retained validated operations.
    #[must_use]
    pub fn entry_count(&self) -> u64 {
        self.cache
            .as_ref()
            .map_or(0, moka::sync::Cache::entry_count)
    }

    /// Total cache hits recorded.
    #[must_use]
    pub fn hits(&self) -> u64 {
        self.hits.load(Ordering::Relaxed)
    }

    /// Total cache misses recorded.
    #[must_use]
    pub fn misses(&self) -> u64 {
        self.misses.load(Ordering::Relaxed)
    }

    fn get(&self, key: &OperationCacheKey) -> Option<Arc<CachedPreparedOp>> {
        if !self.enabled {
            return None;
        }
        let hit = self.cache.as_ref()?.get(key);
        if hit.is_some() {
            self.hits.fetch_add(1, Ordering::Relaxed);
        } else {
            self.misses.fetch_add(1, Ordering::Relaxed);
        }
        hit
    }

    fn insert(&self, key: OperationCacheKey, entry: CachedPreparedOp) {
        if let Some(ref cache) = self.cache
            && self.enabled
        {
            cache.insert(Arc::new(key), Arc::new(entry));
        }
    }
}

/// Computes a pre-execution visibility digest binding caller identity, scopes, attributes,
/// delegation chain, risk state, and policy/suggestion toggles (`RUN-107`, `RUN-108`, `INV-04`).
#[must_use]
pub fn compute_pre_execution_visibility_hash(
    principal: &Principal,
    authz_context: &AuthzContext,
    has_policy: bool,
    field_suggestions: bool,
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"gap.op_cache.pre_vis.v1\0");
    hasher.update(&(principal.tenant.as_str().len() as u64).to_le_bytes());
    hasher.update(principal.tenant.as_str().as_bytes());
    hasher.update(&(principal.id.len() as u64).to_le_bytes());
    hasher.update(principal.id.as_bytes());
    hasher.update(principal.kind.as_str().as_bytes());

    hasher.update(&(principal.scopes.len() as u64).to_le_bytes());
    for s in &principal.scopes {
        hasher.update(&(s.len() as u64).to_le_bytes());
        hasher.update(s.as_bytes());
    }

    hasher.update(&(principal.attrs.len() as u64).to_le_bytes());
    for (k, v) in &principal.attrs {
        hasher.update(&(k.len() as u64).to_le_bytes());
        hasher.update(k.as_bytes());
        hash_attr_value(v, &mut hasher);
    }

    hasher.update(&(principal.delegation.len() as u64).to_le_bytes());
    for actor in &principal.delegation {
        hasher.update(actor.kind.as_str().as_bytes());
        hasher.update(&(actor.id.len() as u64).to_le_bytes());
        hasher.update(actor.id.as_bytes());
    }

    hasher.update(&[
        u8::from(authz_context.tainted_dataflow),
        u8::from(authz_context.approved),
        u8::from(has_policy),
        u8::from(field_suggestions),
    ]);
    hasher.update(&authz_context.risk_score.to_le_bytes());
    hasher.update(&authz_context.hop.to_le_bytes());
    if authz_context.time != 0 {
        hasher.update(&[1]);
        hasher.update(&authz_context.time.div_euclid(10_000).to_le_bytes());
    } else {
        hasher.update(&[0]);
    }
    hasher.update(&(authz_context.scopes.len() as u64).to_le_bytes());
    for s in &authz_context.scopes {
        hasher.update(&(s.len() as u64).to_le_bytes());
        hasher.update(s.as_bytes());
    }
    *hasher.finalize().as_bytes()
}

fn hash_promote_vars(promote_non_null_vars: &std::collections::BTreeSet<String>) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"gap.op_cache.promote.v1\0");
    hasher.update(&(promote_non_null_vars.len() as u64).to_le_bytes());
    for var in promote_non_null_vars {
        hasher.update(&(var.len() as u64).to_le_bytes());
        hasher.update(var.as_bytes());
    }
    *hasher.finalize().as_bytes()
}

fn validate_cached_json_input_rules(
    schema: &apollo_compiler::Schema,
    expected_type: &AstType,
    json_val: &ApolloJsonValue,
    errors: &mut Vec<GapError>,
) {
    if json_val.is_null() {
        return;
    }
    match expected_type {
        AstType::List(inner) | AstType::NonNullList(inner) => {
            if let Some(arr) = json_val.as_array() {
                for item in arr {
                    validate_cached_json_input_rules(schema, inner, item, errors);
                }
            } else {
                validate_cached_json_input_rules(schema, inner, json_val, errors);
            }
        }
        AstType::Named(type_name) | AstType::NonNullNamed(type_name) => {
            let Some(ExtendedType::InputObject(input_obj)) = schema.types.get(type_name) else {
                return;
            };
            let Some(obj_map) = json_val.as_object() else {
                return;
            };
            if input_obj.directives.has("oneOf") {
                if obj_map.len() != 1 {
                    errors.push(GapError::new(
                        ErrorCode::TypeMismatch,
                        format!(
                            "@oneOf input object `{type_name}` requires exactly 1 field, got {}",
                            obj_map.len()
                        ),
                    ));
                } else if let Some((field_key, field_val)) = obj_map.iter().next()
                    && field_val.is_null()
                {
                    errors.push(GapError::new(
                        ErrorCode::TypeMismatch,
                        format!(
                            "@oneOf input object `{type_name}` field `{}` must not be null",
                            field_key.as_str()
                        ),
                    ));
                }
            }
            if type_name.as_str() == "TraverseInput"
                && let Some(scopes_val) = obj_map.get("scopes")
                && let Some(arr) = scopes_val.as_array()
                && arr.is_empty()
            {
                errors.push(GapError::new(
                    ErrorCode::ValidationError,
                    "TraverseInput.scopes must not be empty; omit `scopes` to query all visible scopes (GQL-043)",
                ));
            }
            for (field_key, field_val) in obj_map {
                if let Some(field_def) = input_obj.fields.get(field_key.as_str()) {
                    validate_cached_json_input_rules(schema, &field_def.ty, field_val, errors);
                }
            }
        }
    }
}

/// Validates and prepares a parsed HTTP GraphQL request using the Cedar-isolated [`OperationCache`]
/// when `cache` is `Some` and enabled (`RUN-107`).
#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
pub fn prepare_http_operation_cached_with_media_and_promoted_vars(
    snapshot: &Snapshot,
    http_req: &ParsedHttpGraphqlRequest,
    config: &TransportConfig,
    persisted_store: &dyn PersistedOperationStore,
    caller_authz: Option<(&Principal, Option<&CompiledPolicySet>, &AuthzContext)>,
    promote_non_null_vars: &std::collections::BTreeSet<String>,
    is_sse: bool,
    op_cache: Option<&OperationCache>,
) -> Result<PreparedHttpOperation, PipelineError> {
    prepare_http_operation_cached_with_pre_resolved(
        snapshot,
        http_req,
        config,
        persisted_store,
        caller_authz,
        promote_non_null_vars,
        is_sse,
        op_cache,
        None,
    )
}

/// Like [`prepare_http_operation_cached_with_media_and_promoted_vars`], reusing an already
/// resolved persisted document (`pre_resolved`) so `persisted_store` is never consulted twice per
/// request (`INV-01`, `RUN-107`).
#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
pub fn prepare_http_operation_cached_with_pre_resolved(
    snapshot: &Snapshot,
    http_req: &ParsedHttpGraphqlRequest,
    config: &TransportConfig,
    persisted_store: &dyn PersistedOperationStore,
    caller_authz: Option<(&Principal, Option<&CompiledPolicySet>, &AuthzContext)>,
    promote_non_null_vars: &std::collections::BTreeSet<String>,
    is_sse: bool,
    op_cache: Option<&OperationCache>,
    pre_resolved: Option<gap_ql::ResolvedDocument>,
) -> Result<PreparedHttpOperation, PipelineError> {
    let Some(cache) = op_cache.filter(|c| c.is_enabled()) else {
        return prepare_http_operation_miss_with_schema(
            snapshot,
            http_req,
            config,
            persisted_store,
            caller_authz,
            promote_non_null_vars,
            is_sse,
            pre_resolved,
        )
        .map(|(op, _, _)| op);
    };

    if config.profile == Profile::Prod && matches!(caller_authz, Some((_, None, _))) {
        return Err(PipelineError::Transport {
            status: StatusCode::FORBIDDEN,
            allow: None,
            error: GapError::new(ErrorCode::Forbidden, GENERIC_FORBIDDEN_MESSAGE),
        });
    }

    let empty_vars = Map::new();
    let vars = http_req.variables.as_ref().unwrap_or(&empty_vars);
    check_variable_map_size(vars.len(), &config.limits)
        .map_err(|e| graphql_req_err(StatusCode::UNPROCESSABLE_ENTITY, e))?;

    let mut gap_ext = extract_gap_request_extensions(http_req.extensions.as_ref())
        .map_err(|e| graphql_req_err(StatusCode::UNPROCESSABLE_ENTITY, e))?;

    let has_pq = has_persisted_query_key(http_req.extensions.as_ref());
    if http_req.query.is_none() && !has_pq {
        return Err(graphql_req_err(
            StatusCode::UNPROCESSABLE_ENTITY,
            GapError::new(
                ErrorCode::ValidationError,
                "GraphQL request must include `query` or `extensions.persistedQuery`",
            ),
        ));
    }
    if http_req.is_get && !has_pq {
        return Err(graphql_req_err(
            StatusCode::UNPROCESSABLE_ENTITY,
            GapError::new(
                ErrorCode::OperationNotAllowed,
                "GET /graphql accepts registered persisted operations only; use POST for ad-hoc queries",
            ),
        ));
    }

    let resolved = match pre_resolved {
        Some(r) => r,
        None => resolve_persisted_operation(
            http_req.query.as_deref(),
            http_req.extensions.as_ref(),
            persisted_store,
        )
        .map_err(|e| graphql_req_err(graphql_request_error_status(&e), e))?,
    };

    if http_req.is_get && !resolved.is_registered {
        return Err(graphql_req_err(
            StatusCode::UNPROCESSABLE_ENTITY,
            GapError::new(
                ErrorCode::OperationNotAllowed,
                "GET /graphql accepts registered persisted operations only",
            ),
        ));
    }

    let effective_bytes = http_req.raw_bytes.max(resolved.query.len());
    if (effective_bytes as u64) > config.limits.max_request_body_bytes {
        return Err(PipelineError::Transport {
            status: StatusCode::PAYLOAD_TOO_LARGE,
            allow: None,
            error: GapError::new(
                ErrorCode::ComplexityExceeded,
                format!(
                    "resolved operation size {effective_bytes} bytes exceeds max_request_body_bytes ({})",
                    config.limits.max_request_body_bytes
                ),
            ),
        });
    }

    let query_hash = *blake3::hash(resolved.query.as_bytes()).as_bytes();
    let (tenant, policy_version, vis_hash) = match caller_authz {
        Some((p, policy_opt, ctx)) => (
            p.tenant.clone(),
            policy_opt.map_or(snapshot.policy_version, |pol| pol.policy_version_u64()),
            compute_pre_execution_visibility_hash(
                p,
                ctx,
                policy_opt.is_some(),
                config.effective_field_suggestions(),
            ),
        ),
        None => (
            config.default_tenant.clone(),
            snapshot.policy_version,
            [0u8; 32],
        ),
    };

    let key = OperationCacheKey {
        tenant,
        snapshot_gen: snapshot.generation,
        policy_version,
        principal_visibility_hash: vis_hash,
        query_blake3: query_hash,
        operation_name: http_req.operation_name.clone(),
        operation_mode: config.effective_operation_mode(),
        is_registered: resolved.is_registered,
        is_sse,
        promote_vars_hash: hash_promote_vars(promote_non_null_vars),
    };

    if let Some(cached) = cache.get(&key) {
        if http_req.is_get && cached.is_get_mutation {
            return Err(PipelineError::Transport {
                status: StatusCode::METHOD_NOT_ALLOWED,
                allow: Some("POST"),
                error: GapError::new(
                    ErrorCode::OperationNotAllowed,
                    "GraphQL mutations are not permitted over HTTP GET; use POST",
                ),
            });
        }

        if cached.has_embedded_gapql {
            check_raw_gapql_with_vars_pre_validation_limits_at_depth(
                &resolved.query,
                Some(vars),
                &config.limits,
                0,
            )
            .map_err(|e| graphql_req_err(StatusCode::UNPROCESSABLE_ENTITY, e))?;
        } else if !vars.is_empty() {
            scan_json_vars_for_embedded_gapql(&Value::Object(vars.clone()), &config.limits, 0, 0)
                .map_err(|e| graphql_req_err(StatusCode::UNPROCESSABLE_ENTITY, e))?;
        }

        let valid_schema = Valid::assume_valid_ref(snapshot.schema.as_ref());
        let val_schema = cached.projected_schema.as_deref().unwrap_or(valid_schema);
        let op = cached
            .document
            .operations
            .get(cached.selected_operation_name.as_deref())
            .map_err(|op_err| {
                let msg = op_err.to_graphql_error(&cached.document.sources).message;
                graphql_req_err(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    GapError::new(ErrorCode::ValidationError, msg),
                )
            })?;

        let raw_vars = gap_ql::validate::serde_to_apollo_json_map(vars);
        let coerced_variables =
            coerce_variable_values(val_schema, op, &raw_vars).map_err(|req_err| {
                let mut msg = req_err.to_graphql_error(&cached.document.sources).message;
                if !config.effective_field_suggestions() {
                    msg = gap_ql::validate::strip_did_you_mean_suggestions(&msg);
                }
                graphql_req_err(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    GapError::new(ErrorCode::TypeMismatch, msg),
                )
            })?;

        if !op.variables.is_empty() {
            let mut input_errs = Vec::new();
            for var_def in &op.variables {
                if let Some(json_val) = coerced_variables.get(var_def.name.as_str()) {
                    validate_cached_json_input_rules(
                        val_schema,
                        &var_def.ty,
                        json_val,
                        &mut input_errs,
                    );
                }
            }
            if !input_errs.is_empty() {
                return Err(PipelineError::GraphqlRequest {
                    status: StatusCode::UNPROCESSABLE_ENTITY,
                    errors: input_errs,
                });
            }
        }

        let validated = ValidatedOperation {
            document: cached.document.clone(),
            operation_name: cached.selected_operation_name.clone(),
            coerced_variables,
        };

        if config.graphql_disable_introspection
            && gap_ql::has_schema_introspection_fields(&validated)
            && caller_authz.is_none_or(|(p, _, _)| !p.scopes.contains("admin:schema"))
        {
            return Err(PipelineError::Transport {
                status: StatusCode::FORBIDDEN,
                allow: None,
                error: GapError::new(ErrorCode::Forbidden, GENERIC_FORBIDDEN_MESSAGE),
            });
        }

        let metrics = enforce_operation_limits_with_store(
            &validated,
            effective_bytes,
            vars.len(),
            &config.limits,
            Some(persisted_store),
        )
        .map_err(|e| graphql_req_err(StatusCode::UNPROCESSABLE_ENTITY, e))?;

        cached
            .directives
            .ensure_columnar_allowed(config.allow_columnar_format)
            .map_err(|e| graphql_req_err(StatusCode::UNPROCESSABLE_ENTITY, e))?;

        if let Some(ref budget) = cached.directives.budget {
            gap_ext.include_tokens_estimate = true;
            if let Some(ms) = budget.ms {
                gap_ext.client_deadline_ms = Some(match gap_ext.client_deadline_ms {
                    Some(prev) => prev.min(ms),
                    None => ms,
                });
            }
            if let Some(cost_units) = budget.cost_units {
                let capped = u32::try_from(cost_units).unwrap_or(u32::MAX);
                gap_ext.client_cost_budget = Some(match gap_ext.client_cost_budget {
                    Some(prev) => prev.min(capped),
                    None => capped,
                });
            }
        }

        return Ok(PreparedHttpOperation {
            operation_id: cached.operation_id.clone(),
            is_registered: cached.is_registered,
            query_blake3_hex: cached.query_blake3_hex.clone(),
            validated,
            metrics,
            directives: cached.directives.clone(),
            gap_ext,
            is_pipeline: false,
        });
    }

    let (op_res, projected_schema_opt, resolved_len) = prepare_http_operation_miss_with_schema(
        snapshot,
        http_req,
        config,
        persisted_store,
        caller_authz,
        promote_non_null_vars,
        is_sse,
        Some(resolved),
    )?;

    if !is_sse && !op_res.is_pipeline {
        let is_get_mutation = op_res
            .validated
            .operation()
            .is_some_and(|op| op.operation_type.is_mutation());
        let has_embedded_gapql = executable_document_has_embedded_gapql(&op_res.validated.document);
        cache.insert(
            key,
            CachedPreparedOp {
                operation_id: op_res.operation_id.clone(),
                is_registered: op_res.is_registered,
                query_blake3_hex: op_res.query_blake3_hex.clone(),
                resolved_query_len: resolved_len,
                document: op_res.validated.document.clone(),
                selected_operation_name: op_res.validated.operation_name.clone(),
                projected_schema: projected_schema_opt.map(Arc::new),
                directives: op_res.directives.clone(),
                is_get_mutation,
                has_embedded_gapql,
            },
        );
    }

    Ok(op_res)
}

#[allow(clippy::too_many_lines)]
pub fn prepare_http_operation_for_caller_with_media_and_promoted_vars(
    snapshot: &Snapshot,
    http_req: &ParsedHttpGraphqlRequest,
    config: &TransportConfig,
    persisted_store: &dyn PersistedOperationStore,
    caller_authz: Option<(&Principal, Option<&CompiledPolicySet>, &AuthzContext)>,
    promote_non_null_vars: &std::collections::BTreeSet<String>,
    is_sse: bool,
) -> Result<PreparedHttpOperation, PipelineError> {
    prepare_http_operation_miss_with_schema(
        snapshot,
        http_req,
        config,
        persisted_store,
        caller_authz,
        promote_non_null_vars,
        is_sse,
        None,
    )
    .map(|(op, _, _)| op)
}

#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
fn prepare_http_operation_miss_with_schema(
    snapshot: &Snapshot,
    http_req: &ParsedHttpGraphqlRequest,
    config: &TransportConfig,
    persisted_store: &dyn PersistedOperationStore,
    caller_authz: Option<(&Principal, Option<&CompiledPolicySet>, &AuthzContext)>,
    promote_non_null_vars: &std::collections::BTreeSet<String>,
    is_sse: bool,
    pre_resolved: Option<gap_ql::ResolvedDocument>,
) -> Result<
    (
        PreparedHttpOperation,
        Option<Valid<apollo_compiler::Schema>>,
        usize,
    ),
    PipelineError,
> {
    let empty_vars = Map::new();
    let vars = http_req.variables.as_ref().unwrap_or(&empty_vars);

    check_variable_map_size(vars.len(), &config.limits)
        .map_err(|e| graphql_req_err(StatusCode::UNPROCESSABLE_ENTITY, e))?;

    let mut gap_ext = extract_gap_request_extensions(http_req.extensions.as_ref())
        .map_err(|e| graphql_req_err(StatusCode::UNPROCESSABLE_ENTITY, e))?;

    let has_pq = has_persisted_query_key(http_req.extensions.as_ref());
    if http_req.query.is_none() && !has_pq {
        return Err(graphql_req_err(
            StatusCode::UNPROCESSABLE_ENTITY,
            GapError::new(
                ErrorCode::ValidationError,
                "GraphQL request must include `query` or `extensions.persistedQuery`",
            ),
        ));
    }

    if http_req.is_get && !has_pq {
        return Err(graphql_req_err(
            StatusCode::UNPROCESSABLE_ENTITY,
            GapError::new(
                ErrorCode::OperationNotAllowed,
                "GET /graphql accepts registered persisted operations only; use POST for ad-hoc queries",
            ),
        ));
    }

    let resolved = match pre_resolved {
        Some(r) => r,
        None => resolve_persisted_operation(
            http_req.query.as_deref(),
            http_req.extensions.as_ref(),
            persisted_store,
        )
        .map_err(|e| graphql_req_err(graphql_request_error_status(&e), e))?,
    };

    if http_req.is_get && !resolved.is_registered {
        return Err(graphql_req_err(
            StatusCode::UNPROCESSABLE_ENTITY,
            GapError::new(
                ErrorCode::OperationNotAllowed,
                "GET /graphql accepts registered persisted operations only",
            ),
        ));
    }

    let resolved_query_len = resolved.query.len();
    let effective_bytes = http_req.raw_bytes.max(resolved_query_len);
    if (effective_bytes as u64) > config.limits.max_request_body_bytes {
        return Err(PipelineError::Transport {
            status: StatusCode::PAYLOAD_TOO_LARGE,
            allow: None,
            error: GapError::new(
                ErrorCode::ComplexityExceeded,
                format!(
                    "resolved operation size {effective_bytes} bytes exceeds max_request_body_bytes ({})",
                    config.limits.max_request_body_bytes
                ),
            ),
        });
    }

    let query_blake3_hex = blake3::hash(resolved.query.as_bytes()).to_hex().to_string();

    let mut ast_doc = parse_executable_ast(&resolved.query, "request.graphql").map_err(|errs| {
        let final_errs = if config.effective_field_suggestions() {
            errs
        } else {
            errs.into_iter().map(scrub_gap_error_suggestions).collect()
        };
        PipelineError::GraphqlRequest {
            status: StatusCode::BAD_REQUEST,
            errors: final_errs,
        }
    })?;

    // Inspect AST operations prior to schema validation so `subscription` returns
    // `GAP_UNSUPPORTED_FEATURE` even on supergraphs with no `Subscription` root type, and `GET`
    // mutations return `405` + `Allow: POST` (`GraphQLOverHTTP.md` L423–428, `Brief §1` & `§3.5`).
    let mut ast_ops = Vec::new();
    for def in &ast_doc.definitions {
        if let apollo_compiler::ast::Definition::OperationDefinition(op_def) = def {
            let kind = match op_def.operation_type {
                apollo_compiler::ast::OperationType::Query => AstOpKind::Query,
                apollo_compiler::ast::OperationType::Mutation => AstOpKind::Mutation,
                apollo_compiler::ast::OperationType::Subscription => AstOpKind::Subscription,
            };
            let op_name = op_def.name.as_ref().map(|n| n.as_str().to_owned());
            ast_ops.push((kind, op_name));
        }
    }
    let selected_ast_kind = match http_req.operation_name.as_deref() {
        Some(target) => ast_ops
            .iter()
            .find(|(_, name)| name.as_deref() == Some(target))
            .map(|(k, _)| *k),
        None if ast_ops.len() == 1 => Some(ast_ops[0].0),
        None => None,
    };

    if selected_ast_kind == Some(AstOpKind::Subscription)
        && (!is_sse || snapshot.schema.schema_definition.subscription.is_none())
    {
        return Err(graphql_req_err(
            StatusCode::UNPROCESSABLE_ENTITY,
            GapError::new(
                ErrorCode::UnsupportedFeature,
                "GraphQL subscriptions are not supported in GAP v1",
            ),
        ));
    }

    if http_req.is_get && selected_ast_kind == Some(AstOpKind::Mutation) {
        return Err(PipelineError::Transport {
            status: StatusCode::METHOD_NOT_ALLOWED,
            allow: Some("POST"),
            error: GapError::new(
                ErrorCode::OperationNotAllowed,
                "GraphQL mutations are not permitted over HTTP GET; use POST",
            ),
        });
    }

    check_executable_incremental_directives(&ast_doc, false)
        .map_err(|e| graphql_req_err(StatusCode::UNPROCESSABLE_ENTITY, e))?;
    check_ast_with_vars_pre_validation_limits_at_depth(&ast_doc, Some(vars), &config.limits, 0)
        .map_err(|e| graphql_req_err(StatusCode::UNPROCESSABLE_ENTITY, e))?;
    validate_executable_reserved_names(&ast_doc).map_err(|errs| PipelineError::GraphqlRequest {
        status: StatusCode::UNPROCESSABLE_ENTITY,
        errors: errs,
    })?;
    enforce_operation_mode(
        config.effective_operation_mode(),
        resolved.is_registered,
        &ast_doc,
    )
    .map_err(|e| graphql_req_err(StatusCode::UNPROCESSABLE_ENTITY, e))?;

    if !promote_non_null_vars.is_empty() {
        let promote_set: std::collections::BTreeSet<&str> =
            promote_non_null_vars.iter().map(String::as_str).collect();
        ast_doc = gap_ql::promote_bound_vars_non_null_in_ast(&ast_doc, &promote_set);
    }

    if config.profile == Profile::Prod && matches!(caller_authz, Some((_, None, _))) {
        return Err(PipelineError::Transport {
            status: StatusCode::FORBIDDEN,
            allow: None,
            error: GapError::new(ErrorCode::Forbidden, GENERIC_FORBIDDEN_MESSAGE),
        });
    }

    let policy_vis = match caller_authz {
        Some((principal, Some(policy), authz_ctx)) => Some(
            crate::m8_runtime::RequestPolicyVisibility::new(snapshot, policy, principal, authz_ctx)
                .with_execution(true),
        ),
        _ => None,
    };
    let allow_all = AllowAllVisibility::default();
    let vis: &dyn Visibility = match policy_vis.as_ref() {
        Some(pv) => pv,
        None => &allow_all,
    };
    let valid_schema = Valid::assume_valid_ref(snapshot.schema.as_ref());
    // `GQL-062` / `TM-10` / `SEC-023`: Validation runs against `projected_schema` so hidden fields
    // never leak in `didYouMean` or `template`. When `validate_against_projected_schema` succeeds
    // against `valid_schema` and touches only visible elements (no `__schema`/`__type`, no
    // `pipeline`/`runPipeline`, no hidden types/fields/args/non-ACTIVE joins), we avoid cloning the
    // full schema on the hot path; any error or hidden-element touch falls back to
    // `project_visible_schema` so `didYouMean`, `template`, and `validation_errs_target_hidden_type`
    // behave identically.
    let map_visibility_err = |errs: Vec<GapError>| -> PipelineError {
        if let Some(pv) = policy_vis.as_ref()
            && validation_errs_target_hidden_type(snapshot, pv, &errs)
        {
            return PipelineError::Transport {
                status: StatusCode::FORBIDDEN,
                allow: None,
                error: GapError::new(ErrorCode::Forbidden, GENERIC_FORBIDDEN_MESSAGE),
            };
        }
        let final_errs = if config.effective_field_suggestions() {
            errs
        } else {
            errs.into_iter().map(scrub_gap_error_suggestions).collect()
        };
        PipelineError::GraphqlRequest {
            status: StatusCode::UNPROCESSABLE_ENTITY,
            errors: final_errs,
        }
    };

    let defer_submit_task_checks = matches!(caller_authz, Some((_, Some(_), _)));
    let mut projected_schema_opt: Option<Valid<apollo_compiler::Schema>> = None;
    let validate_ast_outer = |schema: &Valid<apollo_compiler::Schema>| {
        if defer_submit_task_checks {
            gap_ql::validate_parsed_ast_against_projected_schema_defer_submit_tasks(
                schema,
                &ast_doc,
                http_req.operation_name.as_deref(),
                vars,
                vis,
            )
        } else {
            gap_ql::validate_parsed_ast_against_projected_schema(
                schema,
                &ast_doc,
                http_req.operation_name.as_deref(),
                vars,
                vis,
            )
        }
    };
    let validated = match validate_ast_outer(valid_schema) {
        Ok(v)
            if crate::m8_runtime::validated_uses_only_visible_elements(
                &snapshot.schema,
                &v,
                vis,
            ) =>
        {
            v
        }
        _ => {
            let projected_schema = gap_ql::project_visible_schema(valid_schema, vis);
            let v = validate_ast_outer(&projected_schema).map_err(&map_visibility_err)?;
            projected_schema_opt = Some(projected_schema);
            v
        }
    };

    if config.graphql_disable_introspection
        && gap_ql::has_schema_introspection_fields(&validated)
        && caller_authz.is_none_or(|(p, _, _)| !p.scopes.contains("admin:schema"))
    {
        return Err(PipelineError::Transport {
            status: StatusCode::FORBIDDEN,
            allow: None,
            error: GapError::new(ErrorCode::Forbidden, GENERIC_FORBIDDEN_MESSAGE),
        });
    }

    if let Some(op) = validated.operation() {
        if op.operation_type.is_subscription() {
            if !is_sse {
                return Err(graphql_req_err(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    GapError::new(
                        ErrorCode::UnsupportedFeature,
                        "GraphQL subscriptions require Accept: text/event-stream (graphql-sse)",
                    ),
                ));
            }
            let sub_root = snapshot
                .schema
                .schema_definition
                .subscription
                .as_ref()
                .map_or("Subscription", |n| n.as_str());
            let op_sels: Vec<&apollo_compiler::executable::Selection> =
                op.selection_set.selections.iter().collect();
            let coerced = crate::m8_runtime::coerced_vars_map(&*validated.coerced_variables);
            let active_roots = crate::m8_runtime::collect_active_graphql_fields(
                &snapshot.schema,
                &validated.document,
                sub_root,
                &op_sels,
                &coerced,
            )
            .map_err(|err| graphql_req_err(StatusCode::UNPROCESSABLE_ENTITY, err))?;
            if active_roots.len() != 1 {
                return Err(graphql_req_err(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    GapError::new(
                        ErrorCode::ValidationError,
                        "GraphQL Subscription operations must select exactly one root field",
                    ),
                ));
            }
            let root_field = &active_roots[0];
            if gap_exec::subscribe::resolve_branch_subscription_owner(
                snapshot,
                sub_root,
                &root_field.name,
            )
            .is_none()
            {
                return Err(graphql_req_err(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    GapError::new(
                        ErrorCode::UnsupportedFeature,
                        "GraphQL subscriptions are only supported for branch-owned Subscription fields",
                    ),
                ));
            }
        }
        if http_req.is_get && op.operation_type.is_mutation() {
            return Err(PipelineError::Transport {
                status: StatusCode::METHOD_NOT_ALLOWED,
                allow: Some("POST"),
                error: GapError::new(
                    ErrorCode::OperationNotAllowed,
                    "GraphQL mutations are not permitted over HTTP GET; use POST",
                ),
            });
        }
    }

    let metrics = enforce_operation_limits_with_store(
        &validated,
        effective_bytes,
        vars.len(),
        &config.limits,
        Some(persisted_store),
    )
    .map_err(|e| graphql_req_err(StatusCode::UNPROCESSABLE_ENTITY, e))?;

    let directives = extract_executable_directives(&validated)
        .map_err(|e| graphql_req_err(StatusCode::UNPROCESSABLE_ENTITY, e))?;
    directives
        .ensure_columnar_allowed(config.allow_columnar_format)
        .map_err(|e| graphql_req_err(StatusCode::UNPROCESSABLE_ENTITY, e))?;

    if let Some(ref budget) = directives.budget {
        gap_ext.include_tokens_estimate = true;
        if let Some(ms) = budget.ms {
            gap_ext.client_deadline_ms = Some(match gap_ext.client_deadline_ms {
                Some(prev) => prev.min(ms),
                None => ms,
            });
        }
        if let Some(cost_units) = budget.cost_units {
            let capped = u32::try_from(cost_units).unwrap_or(u32::MAX);
            gap_ext.client_cost_budget = Some(match gap_ext.client_cost_budget {
                Some(prev) => prev.min(capped),
                None => capped,
            });
        }
    }

    if let Some((principal, Some(policy), authz_ctx)) = caller_authz {
        crate::m8_runtime::authorize_submit_task_precheck(
            snapshot,
            policy,
            principal,
            authz_ctx,
            persisted_store,
            &validated,
            &config.limits,
        )?;
    }

    let pipeline_schema = projected_schema_opt.as_ref().unwrap_or(valid_schema);
    let validated_pipelines = resolve_and_validate_pipelines(
        pipeline_schema,
        &validated,
        &config.limits,
        config.effective_operation_mode(),
        resolved.is_registered,
        persisted_store,
        vis,
    )
    .map_err(&map_visibility_err)?;

    Ok((
        PreparedHttpOperation {
            operation_id: resolved.operation_id,
            is_registered: resolved.is_registered,
            query_blake3_hex,
            validated,
            metrics,
            directives,
            gap_ext,
            is_pipeline: !validated_pipelines.is_empty(),
        },
        projected_schema_opt,
        resolved_query_len,
    ))
}

fn type_has_hidden_fields(snapshot: &Snapshot, vis: &dyn Visibility, type_name: &str) -> bool {
    match snapshot.schema.types.get(type_name) {
        Some(ExtendedType::Object(obj)) => obj.fields.keys().any(|fname| {
            let s = fname.as_str();
            !s.starts_with("__") && !vis.can_see_field(type_name, s)
        }),
        Some(ExtendedType::Interface(iface)) => iface.fields.keys().any(|fname| {
            let s = fname.as_str();
            !s.starts_with("__") && !vis.can_see_field(type_name, s)
        }),
        _ => false,
    }
}

fn extract_backticked(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut rest = s;
    while let Some(start) = rest.find('`') {
        let after = &rest[start + 1..];
        let Some(end) = after.find('`') else {
            break;
        };
        out.push(&after[..end]);
        rest = &after[end + 1..];
    }
    out
}

fn validation_errs_target_hidden_type(
    snapshot: &Snapshot,
    vis: &dyn Visibility,
    errs: &[GapError],
) -> bool {
    let query_root = snapshot
        .schema
        .schema_definition
        .query
        .as_ref()
        .map_or("Query", |n| n.as_str());
    let mutation_root = snapshot
        .schema
        .schema_definition
        .mutation
        .as_ref()
        .map_or("Mutation", |n| n.as_str());

    errs.iter().any(|err| {
        if err.code() != ErrorCode::UnknownField {
            return false;
        }
        let msg = err.message();
        let ticks = extract_backticked(msg);
        if msg.starts_with("type `")
            && msg.contains("` does not have a field `")
            && let Some(target_ty) = ticks.first()
        {
            return type_has_hidden_fields(snapshot, vis, target_ty);
        }
        if msg.starts_with("field `")
            && msg.contains("` does not exist on `")
            && let Some(target_ty) = ticks.get(1)
        {
            return type_has_hidden_fields(snapshot, vis, target_ty);
        }
        type_has_hidden_fields(snapshot, vis, query_root)
            || type_has_hidden_fields(snapshot, vis, mutation_root)
    })
}

/// Converts a validated [`PersistedOperationId`] into its 32-byte SHA-256 digest (`RUN-014`).
#[must_use]
pub fn persisted_id_bytes(id: &PersistedOperationId) -> [u8; 32] {
    let raw = id.as_str().as_bytes();
    if raw.len() == 64 {
        let mut out = [0_u8; 32];
        let mut ok = true;
        for (idx, pair) in raw.as_chunks::<2>().0.iter().enumerate() {
            match (hex_val(pair[0]), hex_val(pair[1])) {
                (Some(hi), Some(lo)) => out[idx] = (hi << 4) | lo,
                _ => {
                    ok = false;
                    break;
                }
            }
        }
        if ok {
            return out;
        }
    }
    sha256_bytes(raw)
}

#[derive(Serialize)]
struct RequestErrorEnvelope {
    errors: Vec<GapError>,
}

fn redact_gap_error_for_envelope(err: GapError, redactor: &gap_sec::vault::Redactor) -> GapError {
    let scrubbed = redactor.redact_error_message(err.message());
    if scrubbed == err.message() {
        return err;
    }
    let mut out = GapError::new(err.extensions.code, scrubbed);
    out.locations = err.locations;
    out.path = err.path;
    out.extensions = err.extensions;
    out
}

/// Serializes a request/transport error JSON body omitting `"data"` and attaching `correlationId` (`ADR-023`, `SEC-041`).
#[must_use]
pub fn serialize_errors_envelope(errors: Vec<GapError>, request_id: &str) -> Bytes {
    serialize_errors_envelope_with_redactor(errors, request_id, None)
}

/// Serializes a request/transport error JSON body omitting `"data"`, attaching `correlationId`,
/// and scrubbing all error messages with `redactor` (or a default [`gap_sec::vault::Redactor`])
/// (`ADR-023`, `ADR-034`, `SEC-041`, `INV-15`).
#[must_use]
pub fn serialize_errors_envelope_with_redactor(
    errors: Vec<GapError>,
    request_id: &str,
    redactor: Option<&gap_sec::vault::Redactor>,
) -> Bytes {
    let fallback;
    let effective = match redactor {
        Some(r) => r,
        None => {
            fallback = gap_sec::vault::Redactor::new();
            &fallback
        }
    };
    let tagged: Vec<GapError> = errors
        .into_iter()
        .map(|err| {
            let scrubbed = redact_gap_error_for_envelope(err, effective);
            if scrubbed.correlation_id().is_some() {
                scrubbed
            } else {
                scrubbed.with_correlation_id(request_id)
            }
        })
        .collect();

    let payload = RequestErrorEnvelope { errors: tagged };
    let vec = serde_json::to_vec(&payload)
        .unwrap_or_else(|_| br#"{"errors":[{"message":"internal error"}]}"#.to_vec());
    Bytes::from(vec)
}

/// Computes `GQL-050` `tokensEstimate = ceil(utf8_bytes(data) / 3.6)`.
#[must_use]
pub fn compute_tokens_estimate(data: Option<&Value>) -> u64 {
    let Some(val) = data else {
        return 0;
    };
    let byte_len = serde_json::to_vec(val).map_or(0_u64, |v| v.len() as u64);
    if byte_len == 0 {
        0
    } else {
        byte_len.saturating_mul(10).saturating_add(35) / 36
    }
}

/// Serializes an [`ExecResponse`] into the canonical GAP-QL HTTP JSON wire envelope (`GQL-050`, `GQL-051`, `REC-006`).
#[must_use]
pub fn serialize_exec_response_envelope(
    exec_response: &ExecResponse,
    request_id: &str,
    include_tokens_estimate: bool,
) -> Bytes {
    serialize_exec_response_envelope_with_extra_and_redactor(
        exec_response,
        request_id,
        include_tokens_estimate,
        None,
        None,
    )
}

/// Serializes an [`ExecResponse`] into the canonical GAP-QL HTTP JSON wire envelope while
/// scrubbing every emitted error message through `redactor` (`GQL-050`, `SEC-041`, `ADR-034`).
#[must_use]
pub fn serialize_exec_response_envelope_with_redactor(
    exec_response: &ExecResponse,
    request_id: &str,
    include_tokens_estimate: bool,
    redactor: Option<&gap_sec::vault::Redactor>,
) -> Bytes {
    serialize_exec_response_envelope_with_extra_and_redactor(
        exec_response,
        request_id,
        include_tokens_estimate,
        None,
        redactor,
    )
}

/// Serializes an [`ExecResponse`] with optional extra `extensions.gap` entries (`inputRequired`, etc.).
#[must_use]
pub fn serialize_exec_response_envelope_with_extra(
    exec_response: &ExecResponse,
    request_id: &str,
    include_tokens_estimate: bool,
    extra_gap_ext: Option<&Map<String, Value>>,
) -> Bytes {
    serialize_exec_response_envelope_with_extra_and_redactor(
        exec_response,
        request_id,
        include_tokens_estimate,
        extra_gap_ext,
        None,
    )
}

fn assemble_exec_response_parts(
    exec_response: &ExecResponse,
    request_id: &str,
    include_tokens_estimate: bool,
    extra_gap_ext: Option<&Map<String, Value>>,
    redactor: Option<&gap_sec::vault::Redactor>,
) -> (Option<Value>, Vec<GapError>, Map<String, Value>) {
    let mut gap_meta = Map::with_capacity(6);
    gap_meta.insert(
        "generation".to_owned(),
        Value::from(exec_response.extensions.generation),
    );
    gap_meta.insert(
        "cost".to_owned(),
        json!({
            "planned": exec_response.extensions.cost.planned,
            "actual": exec_response.extensions.cost.actual,
        }),
    );
    gap_meta.insert(
        "partial".to_owned(),
        Value::Bool(exec_response.extensions.partial),
    );
    if include_tokens_estimate {
        gap_meta.insert(
            "tokensEstimate".to_owned(),
            Value::from(compute_tokens_estimate(exec_response.data.as_ref())),
        );
    }
    if let Some(ref receipt_val) = exec_response.extensions.receipt {
        gap_meta.insert(
            "features".to_owned(),
            Value::Array(vec![Value::String("executionReceipt".to_owned())]),
        );
        gap_meta.insert("receipt".to_owned(), receipt_val.clone());
    }
    if !exec_response.extensions.provenance.is_empty()
        && let Ok(prov_val) = serde_json::to_value(&exec_response.extensions.provenance)
    {
        gap_meta.insert("provenance".to_owned(), prov_val);
    }
    if let Some(extra) = extra_gap_ext {
        for (k, v) in extra {
            gap_meta.entry(k.clone()).or_insert_with(|| v.clone());
        }
    }

    let data_opt = match exec_response.data {
        None | Some(Value::Null) => None,
        Some(ref v) => {
            let mut data_val = v.clone();
            if let Some(r) = redactor {
                r.redact_json_registered_secrets(&mut data_val);
            }
            Some(data_val)
        }
    };

    let errors = if exec_response.errors.is_empty() {
        Vec::new()
    } else {
        let fallback;
        let effective = match redactor {
            Some(r) => r,
            None => {
                fallback = gap_sec::vault::Redactor::new();
                &fallback
            }
        };
        exec_response
            .errors
            .iter()
            .cloned()
            .map(|e| {
                redact_gap_error_for_envelope(GapError::from(e), effective)
                    .with_correlation_id(request_id)
            })
            .collect()
    };

    let mut ext_wrapper = Map::with_capacity(1);
    ext_wrapper.insert("gap".to_owned(), Value::Object(gap_meta));
    (data_opt, errors, ext_wrapper)
}

/// Converts an [`ExecResponse`] directly into a redacted [`gap_core::traits::GraphqlResponse`]
/// without a JSON serialize/deserialize round-trip (`RUN-106`).
#[must_use]
pub fn exec_response_to_graphql_response_with_redactor(
    exec_response: &ExecResponse,
    request_id: &str,
    include_tokens_estimate: bool,
    redactor: Option<&gap_sec::vault::Redactor>,
) -> gap_core::traits::GraphqlResponse {
    let (data, errors, extensions) = assemble_exec_response_parts(
        exec_response,
        request_id,
        include_tokens_estimate,
        None,
        redactor,
    );
    gap_core::traits::GraphqlResponse {
        data,
        errors,
        extensions,
    }
}

/// Serializes an [`ExecResponse`] with optional extra `extensions.gap` entries and explicit
/// [`gap_sec::vault::Redactor`] defense-in-depth scrubbing (`GQL-050`, `SEC-041`, `ADR-034`).
#[must_use]
pub fn serialize_exec_response_envelope_with_extra_and_redactor(
    exec_response: &ExecResponse,
    request_id: &str,
    include_tokens_estimate: bool,
    extra_gap_ext: Option<&Map<String, Value>>,
    redactor: Option<&gap_sec::vault::Redactor>,
) -> Bytes {
    let (data_opt, errors, extensions) = assemble_exec_response_parts(
        exec_response,
        request_id,
        include_tokens_estimate,
        extra_gap_ext,
        redactor,
    );

    let mut root = Map::with_capacity(3);
    root.insert("data".to_owned(), data_opt.unwrap_or(Value::Null));
    if !errors.is_empty() {
        let err_vals: Vec<Value> = errors
            .into_iter()
            .map(|e| serde_json::to_value(e).unwrap_or(Value::Null))
            .collect();
        root.insert("errors".to_owned(), Value::Array(err_vals));
    }
    root.insert("extensions".to_owned(), Value::Object(extensions));

    let vec =
        serde_json::to_vec(&Value::Object(root)).unwrap_or_else(|_| br#"{"data":null}"#.to_vec());
    Bytes::from(vec)
}

fn hash_canonical_json_value(val: &Value, hasher: &mut blake3::Hasher) {
    match val {
        Value::Null => {
            hasher.update(b"n");
        }
        Value::Bool(b) => {
            hasher.update(if *b { b"bt" } else { b"bf" });
        }
        Value::Number(num) => {
            hasher.update(b"d");
            let s = num
                .as_f64()
                .and_then(|f| gap_core::jcs::format_es6_f64(f).ok())
                .unwrap_or_else(|| num.to_string());
            hasher.update(&(s.len() as u64).to_le_bytes());
            hasher.update(s.as_bytes());
        }
        Value::String(s) => {
            hasher.update(b"s");
            hasher.update(&(s.len() as u64).to_le_bytes());
            hasher.update(s.as_bytes());
        }
        Value::Array(items) => {
            hasher.update(b"[");
            hasher.update(&(items.len() as u64).to_le_bytes());
            for item in items {
                hash_canonical_json_value(item, hasher);
            }
        }
        Value::Object(map) => {
            let sorted: std::collections::BTreeMap<&str, &Value> =
                map.iter().map(|(k, v)| (k.as_str(), v)).collect();
            hasher.update(b"{");
            hasher.update(&(sorted.len() as u64).to_le_bytes());
            for (k, v) in sorted {
                hasher.update(&(k.len() as u64).to_le_bytes());
                hasher.update(k.as_bytes());
                hash_canonical_json_value(v, hasher);
            }
        }
    }
}

fn hash_attr_value(val: &AttrValue, hasher: &mut blake3::Hasher) {
    match val {
        AttrValue::Bool(b) => {
            hasher.update(if *b { b"ab1" } else { b"ab0" });
        }
        AttrValue::Int(i) => {
            hasher.update(b"ai");
            hasher.update(&i.to_le_bytes());
        }
        AttrValue::Text(s) => {
            hasher.update(b"at");
            hasher.update(&(s.len() as u64).to_le_bytes());
            hasher.update(s.as_bytes());
        }
        AttrValue::List(items) => {
            hasher.update(b"al");
            hasher.update(&(items.len() as u64).to_le_bytes());
            for item in items {
                hasher.update(&(item.len() as u64).to_le_bytes());
                hasher.update(item.as_bytes());
            }
        }
    }
}

/// Computes a deterministic RFC-8785 / sorted-key BLAKE3 digest of GraphQL variables (`INV-04`).
#[must_use]
pub fn canonical_variables_hash(variables: &Map<String, Value>) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"gap.response_cache.vars.v1\0");
    let sorted: std::collections::BTreeMap<&str, &Value> =
        variables.iter().map(|(k, v)| (k.as_str(), v)).collect();
    hasher.update(&(sorted.len() as u64).to_le_bytes());
    for (k, v) in sorted {
        hasher.update(&(k.len() as u64).to_le_bytes());
        hasher.update(k.as_bytes());
        hash_canonical_json_value(v, &mut hasher);
    }
    *hasher.finalize().as_bytes()
}

/// Computes a canonical BLAKE3 digest of a validated operation, directives, and compiled plan hash.
#[must_use]
pub fn compute_operation_hash(
    validated: &ValidatedOperation,
    directives: &ExecutableDirectives,
    cached_plan: &CachedPlan,
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"gap.response_cache.op.v1\0");
    let doc_str = validated.document.to_string();
    hasher.update(&(doc_str.len() as u64).to_le_bytes());
    hasher.update(doc_str.as_bytes());
    if let Some(ref op_name) = validated.operation_name {
        hasher.update(&[1]);
        hasher.update(&(op_name.len() as u64).to_le_bytes());
        hasher.update(op_name.as_bytes());
    } else {
        hasher.update(&[0]);
    }
    hasher.update(&[u8::from(directives.uses_columnar_format)]);
    hasher.update(&(directives.field_format_paths.len() as u64).to_le_bytes());
    for (path, fmt) in &directives.field_format_paths {
        hasher.update(&(path.len() as u64).to_le_bytes());
        for seg in path {
            hasher.update(&(seg.len() as u64).to_le_bytes());
            hasher.update(seg.as_bytes());
        }
        hasher.update(&[match fmt {
            gap_ql::OutputFormat::Json => 0,
            gap_ql::OutputFormat::Columnar => 1,
        }]);
    }
    let plan_digest = gap_plan::plan_hash(&cached_plan.plan);
    hasher.update(plan_digest.as_bytes());
    *hasher.finalize().as_bytes()
}

/// Computes a deterministic BLAKE3 digest capturing the caller's authorization identity, scopes,
/// Cedar attributes, delegation chain, risk context, and field visibility outcome (`INV-04`, `INV-09`).
#[must_use]
pub fn compute_principal_visibility_hash(
    principal: &Principal,
    authz_context: &AuthzContext,
    authz_outcome: &AuthzOutcome,
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"gap.response_cache.vis.v1\0");
    hasher.update(&(principal.tenant.as_str().len() as u64).to_le_bytes());
    hasher.update(principal.tenant.as_str().as_bytes());
    hasher.update(&(principal.id.len() as u64).to_le_bytes());
    hasher.update(principal.id.as_bytes());
    hasher.update(principal.kind.as_str().as_bytes());

    hasher.update(&(principal.scopes.len() as u64).to_le_bytes());
    for s in &principal.scopes {
        hasher.update(&(s.len() as u64).to_le_bytes());
        hasher.update(s.as_bytes());
    }

    hasher.update(&(principal.attrs.len() as u64).to_le_bytes());
    for (k, v) in &principal.attrs {
        hasher.update(&(k.len() as u64).to_le_bytes());
        hasher.update(k.as_bytes());
        hash_attr_value(v, &mut hasher);
    }

    hasher.update(&(principal.delegation.len() as u64).to_le_bytes());
    for actor in &principal.delegation {
        hasher.update(actor.kind.as_str().as_bytes());
        hasher.update(&(actor.id.len() as u64).to_le_bytes());
        hasher.update(actor.id.as_bytes());
    }

    hasher.update(&[
        u8::from(authz_context.tainted_dataflow),
        u8::from(authz_context.approved),
    ]);
    hasher.update(&authz_context.risk_score.to_le_bytes());
    hasher.update(&authz_context.hop.to_le_bytes());
    if authz_context.time != 0 {
        hasher.update(&[1]);
        hasher.update(&authz_context.time.div_euclid(10_000).to_le_bytes());
    } else {
        hasher.update(&[0]);
    }
    hasher.update(&(authz_context.scopes.len() as u64).to_le_bytes());
    for s in &authz_context.scopes {
        hasher.update(&(s.len() as u64).to_le_bytes());
        hasher.update(s.as_bytes());
    }

    if let Some(ref report) = authz_outcome.report {
        hasher.update(&[1, u8::from(report.allowed_execution)]);
        hasher.update(&report.policy_version_u64.to_le_bytes());
        hasher.update(&(report.field_decisions.len() as u64).to_le_bytes());
        for fd in &report.field_decisions {
            hasher.update(&(fd.path.len() as u64).to_le_bytes());
            hasher.update(fd.path.as_bytes());
            let code = match fd.outcome {
                FieldDecisionOutcome::Allowed => 0u8,
                FieldDecisionOutcome::NullWithError => 1u8,
                FieldDecisionOutcome::RedactedPii => 2u8,
                FieldDecisionOutcome::FailWhole => 3u8,
            };
            hasher.update(&[code]);
        }
        hasher.update(&(report.redaction_map.len() as u64).to_le_bytes());
        for (coord, outcome) in &report.redaction_map {
            hasher.update(&(coord.len() as u64).to_le_bytes());
            hasher.update(coord.as_bytes());
            let code = match outcome {
                FieldDecisionOutcome::Allowed => 0u8,
                FieldDecisionOutcome::NullWithError => 1u8,
                FieldDecisionOutcome::RedactedPii => 2u8,
                FieldDecisionOutcome::FailWhole => 3u8,
            };
            hasher.update(&[code]);
        }
    } else {
        hasher.update(&[0]);
    }
    *hasher.finalize().as_bytes()
}

/// Derives a normalized `transport_origin` key component from caller attributes & request mode.
#[must_use]
pub fn transport_origin_label(
    principal: &Principal,
    sse_mode: bool,
    include_tokens_estimate: bool,
) -> String {
    let base = principal
        .attrs
        .get("transport_origin")
        .or_else(|| principal.attrs.get("gap.transport_origin"))
        .and_then(|v| match v {
            AttrValue::Text(s) if !s.trim().is_empty() => Some(s.as_str()),
            _ => None,
        })
        .unwrap_or(if sse_mode { "http:sse" } else { "http:graphql" });
    if include_tokens_estimate {
        format!("{base}:tokens")
    } else {
        base.to_owned()
    }
}

/// Builds a full [`ResponseCacheKey`] from an authorized/planned [`ExecStageRequest`].
#[must_use]
pub fn build_response_cache_key(req: &ExecStageRequest) -> ResponseCacheKey {
    let policy_version = req
        .authz_outcome
        .report
        .as_ref()
        .map_or(req.snapshot.policy_version, |r| r.policy_version_u64);
    ResponseCacheKey {
        tenant: req.principal.tenant.clone(),
        snapshot_gen: req.snapshot.generation,
        policy_version,
        principal_visibility_hash: compute_principal_visibility_hash(
            &req.principal,
            &req.authz_context,
            &req.authz_outcome,
        ),
        operation_hash: compute_operation_hash(&req.validated, &req.directives, &req.cached_plan),
        canonical_variables_hash: canonical_variables_hash(&req.variables),
        transport_origin: transport_origin_label(
            &req.principal,
            req.sse_mode,
            req.include_tokens_estimate,
        ),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    // spec: GQL-003
    #[test]
    fn accept_negotiation_respects_q_weights_wildcards_and_route_defaults() {
        let empty = HeaderMap::new();
        assert_eq!(
            negotiate_accept(&empty, RouteLabel::Graphql).unwrap(),
            NegotiatedMedia::GraphqlResponseJson
        );
        assert_eq!(
            negotiate_accept(&empty, RouteLabel::GraphqlStream).unwrap(),
            NegotiatedMedia::EventStream
        );

        let mut h = HeaderMap::new();
        h.insert(
            "accept",
            "application/json;q=0.9, application/graphql-response+json;q=0.8"
                .parse()
                .unwrap(),
        );
        assert_eq!(
            negotiate_accept(&h, RouteLabel::Graphql).unwrap(),
            NegotiatedMedia::LegacyApplicationJson
        );

        h.insert("accept", "text/event-stream".parse().unwrap());
        assert_eq!(
            negotiate_accept(&h, RouteLabel::Graphql).unwrap(),
            NegotiatedMedia::EventStream
        );

        h.insert(
            "accept",
            "image/webp, application/xml;q=0.5".parse().unwrap(),
        );
        assert!(negotiate_accept(&h, RouteLabel::Graphql).is_err());
    }

    // spec: GQL-003, GQL-050
    #[test]
    fn request_error_serializer_omits_data_and_attaches_correlation_id() {
        let bytes = serialize_errors_envelope(
            vec![GapError::new(ErrorCode::ValidationError, "bad field")],
            "corr-123",
        );
        let parsed: Value = serde_json::from_slice(&bytes).unwrap();
        assert!(parsed.get("data").is_none());
        assert_eq!(
            parsed["errors"][0]["extensions"]["correlationId"],
            "corr-123"
        );
    }

    // spec: RUN-107, INV-01, INV-04, INV-09
    #[test]
    fn operation_cache_reuses_ast_coerces_variables_and_isolates_tenant_policy_and_visibility() {
        use gap_core::context::PrincipalKind;
        use gap_ql::EmptyPersistedStore;
        use gap_sec::authz::{CompiledPolicySet, DEFAULT_CEDAR_SCHEMA};

        let sdl = "type Query { item(id: ID!): String }";
        let schema = gap_ql::with_gap_builtins(sdl).expect("schema").into_inner();
        let mut snap_gen1 = Snapshot::empty(1);
        snap_gen1.schema = Arc::new(schema.clone());
        let mut snap_gen2 = Snapshot::empty(2);
        snap_gen2.schema = Arc::new(schema);

        let config = TransportConfig::default();
        let cache = OperationCache::new(&config.fast_path);
        assert!(cache.is_enabled());

        let policy_v1 = CompiledPolicySet::compile(
            DEFAULT_CEDAR_SCHEMA,
            &["permit(principal, action, resource);"],
        )
        .expect("policy v1");
        let policy_v2 = CompiledPolicySet::compile(
            DEFAULT_CEDAR_SCHEMA,
            &[r#"permit(principal, action, resource) when { true };"#],
        )
        .expect("policy v2");

        let mk_principal = |id: &str, tenant_str: &str| {
            let mut p = Principal::new(
                id,
                PrincipalKind::Human,
                TenantId::new(tenant_str).expect("tenant"),
            );
            p.scopes.insert("read".to_owned());
            p
        };
        let p_acme = mk_principal("alice", "acme");
        let p_acme_other = mk_principal("bob", "acme");
        let p_beta = mk_principal("alice", "beta");
        let authz_ctx = AuthzContext::default();
        let empty_promote = std::collections::BTreeSet::new();

        let make_req = |id: &str| ParsedHttpGraphqlRequest {
            query: Some("query Fetch($id: ID!) { item(id: $id) }".to_owned()),
            operation_name: Some("Fetch".to_owned()),
            variables: Some(Map::from_iter([("id".to_owned(), json!(id))])),
            extensions: None,
            raw_bytes: 64,
            is_get: false,
        };

        // 1. Cold miss for acme/alice.
        let r1 = prepare_http_operation_cached_with_media_and_promoted_vars(
            &snap_gen1,
            &make_req("first-id"),
            &config,
            &EmptyPersistedStore,
            Some((&p_acme, Some(&policy_v1), &authz_ctx)),
            &empty_promote,
            false,
            Some(&cache),
        )
        .expect("miss 1");
        assert_eq!(cache.misses(), 1);
        assert_eq!(cache.hits(), 0);
        assert_eq!(
            r1.validated
                .coerced_variables
                .get("id")
                .and_then(|v| v.as_str()),
            Some("first-id")
        );

        // 2. Warm hit for same tenant/policy/snapshot/principal with DIFFERENT variable value!
        let r2 = prepare_http_operation_cached_with_media_and_promoted_vars(
            &snap_gen1,
            &make_req("second-id"),
            &config,
            &EmptyPersistedStore,
            Some((&p_acme, Some(&policy_v1), &authz_ctx)),
            &empty_promote,
            false,
            Some(&cache),
        )
        .expect("hit 2");
        assert_eq!(cache.hits(), 1);
        assert_eq!(
            r2.validated
                .coerced_variables
                .get("id")
                .and_then(|v| v.as_str()),
            Some("second-id"),
            "variables MUST be coerced fresh per request on OperationCache hit"
        );

        // 3. Invalid variable type must still be rejected cleanly on cache hit!
        let mut bad_req = make_req("unused");
        bad_req.variables = Some(Map::new()); // Missing required $id: ID!
        assert!(
            prepare_http_operation_cached_with_media_and_promoted_vars(
                &snap_gen1,
                &bad_req,
                &config,
                &EmptyPersistedStore,
                Some((&p_acme, Some(&policy_v1), &authz_ctx)),
                &empty_promote,
                false,
                Some(&cache),
            )
            .is_err()
        );
        assert_eq!(cache.hits(), 2);

        // 4. Tenant change (beta), principal change (bob), snapshot change (gen 2), policy change (v2) ALL miss cleanly.
        for (snap, principal, policy) in [
            (&snap_gen1, &p_beta, &policy_v1),
            (&snap_gen1, &p_acme_other, &policy_v1),
            (&snap_gen2, &p_acme, &policy_v1),
            (&snap_gen1, &p_acme, &policy_v2),
        ] {
            let before_misses = cache.misses();
            let _ = prepare_http_operation_cached_with_media_and_promoted_vars(
                snap,
                &make_req("v"),
                &config,
                &EmptyPersistedStore,
                Some((principal, Some(policy), &authz_ctx)),
                &empty_promote,
                false,
                Some(&cache),
            )
            .expect("isolated prepare");
            assert_eq!(
                cache.misses(),
                before_misses + 1,
                "must isolate OperationCache across tenant/principal/snapshot/policy"
            );
        }
    }
}
