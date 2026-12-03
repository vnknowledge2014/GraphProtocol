//! Outbound `gap-net` HTTP GraphQL transport handling HTTP `200`/`294` +
//! `application/graphql-response+json` under `EgressGuard` (`ADR-023`, `ADR-033`, `NGC-025`,
//! `SEC-011`, `SEC-075`, `INV-15`).

use std::future::Future;
use std::time::Duration;

use bytes::Bytes;
use gap_core::error::{NgcErrorCode, NgcErrorInfo, clamp_error_message};
use gap_net::{GapNetError, HttpClient, HttpRequest as NetHttpRequest, TlsClientConfig};
use gap_ngc_sdk::connector::{CallScope, NgcResult};
use gap_sec::egress::EgressPolicy;
use http::header::{ACCEPT, CONTENT_TYPE};
use http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use serde_json::{Map, Value, json};

use crate::config::GraphqlConfig;

/// GraphQL-over-HTTP media type (`ADR-023`, `GQL-003`).
pub const GRAPHQL_RESPONSE_JSON: &str = "application/graphql-response+json";

/// Outbound HTTP GraphQL POST payload (`query`, `variables`, optional `operationName`).
#[derive(Debug, Clone)]
pub struct GraphqlHttpRequest {
    /// Executable GraphQL document.
    pub query: String,
    /// Parameterized variables object.
    pub variables: Map<String, Value>,
    /// Optional `operationName`.
    pub operation_name: Option<String>,
    /// Configured static auth headers + safe observability headers (`traceparent`, `x-request-id`).
    pub headers: Vec<(HeaderName, HeaderValue)>,
    /// Bounded request timeout.
    pub timeout: Duration,
}

/// Parsed response returned by [`GraphqlTransport::post`].
#[derive(Debug, Clone)]
pub struct GraphqlWireResponse {
    /// Raw HTTP status code returned by upstream (`200`, `294`, `400`, `422`, ...).
    pub status: StatusCode,
    /// True if `Content-Type` was `application/graphql-response+json` (or `application/json`).
    pub is_graphql_body: bool,
    /// Parsed `data` entry when present (and not omitted).
    pub data: Option<Value>,
    /// Parsed `errors` array elements if present.
    pub errors: Vec<Value>,
}

/// Pluggable upstream GraphQL HTTP transport (`ADR-023`).
pub trait GraphqlTransport: Send + Sync + 'static {
    /// Executes one GraphQL-over-HTTP `POST` request and decodes the GraphQL response envelope.
    fn post(
        &self,
        req: GraphqlHttpRequest,
    ) -> impl Future<Output = NgcResult<GraphqlWireResponse>> + Send;
}

/// `gap-net`-backed GraphQL-over-HTTP transport enforced by `EgressGuard` (`ADR-023`, `ADR-033`,
/// `CMP-033`, `SEC-075`, `INV-15`).
#[derive(Debug, Clone)]
pub struct ReqwestGraphqlTransport {
    client: HttpClient,
    endpoint: String,
    max_body_bytes: usize,
}

impl ReqwestGraphqlTransport {
    /// Builds a fail-closed, redirect-disabled, `EgressGuard`-enforced GraphQL transport targeting
    /// `endpoint` (`ADR-033`, `SEC-075`).
    ///
    /// Rejects private, loopback, link-local, cloud metadata, and cleartext `http://` targets by
    /// default. Use [`Self::new_with_egress`] to opt into local-dev `allow_insecure` or explicit
    /// `egress_allow` entries.
    ///
    /// # Errors
    ///
    /// Returns `PERMISSION_DENIED` / `INVALID_ARGUMENT` if `endpoint` fails `EgressGuard` checks.
    pub fn new(endpoint: impl Into<String>, max_body_bytes: usize) -> NgcResult<Self> {
        Self::new_with_egress(endpoint, max_body_bytes, false, &[], None)
    }

    /// Builds a `gap-net`-backed GraphQL transport with explicit branch egress overrides and
    /// optional [`TlsClientConfig`] (`ADR-033`, `SEC-075`).
    ///
    /// # Errors
    ///
    /// Returns `PERMISSION_DENIED` / `INVALID_ARGUMENT` if `egress_allow` is malformed or
    /// `endpoint` fails `EgressGuard::check_and_pin`.
    pub fn new_with_egress(
        endpoint: impl Into<String>,
        max_body_bytes: usize,
        allow_insecure: bool,
        egress_allow: &[String],
        tls: Option<TlsClientConfig>,
    ) -> NgcResult<Self> {
        let endpoint = endpoint.into();
        let max_body_bytes = max_body_bytes.max(1024);
        let policy = EgressPolicy::for_branch(&endpoint, allow_insecure, egress_allow)
            .map_err(|err| NgcErrorInfo::from(err.into_gap_error()))?;
        let client = HttpClient::new(policy)
            .with_optional_tls(tls)
            .with_max_redirects(0)
            .with_max_response_bytes(max_body_bytes);
        // Fail closed immediately on blocked SSRF / cleartext endpoints before issuing any request.
        let _ = client
            .guard()
            .check_and_pin(&endpoint)
            .map_err(|err| NgcErrorInfo::from(err.into_gap_error()))?;
        Ok(Self {
            client,
            endpoint,
            max_body_bytes,
        })
    }
}

/// Builds safe outbound headers combining connector credentials (`SEC-011`) and tracing (`traceparent`, `x-request-id`),
/// NEVER forwarding caller bearer tokens from [`CallScope::metadata`].
#[must_use]
pub fn build_outbound_headers(
    static_auth_headers: &[(HeaderName, HeaderValue)],
    scope: &CallScope,
) -> Vec<(HeaderName, HeaderValue)> {
    let mut out = Vec::with_capacity(static_auth_headers.len() + 2);
    out.extend(static_auth_headers.iter().cloned());

    if !scope.traceparent.trim().is_empty()
        && let Ok(val) = HeaderValue::from_str(scope.traceparent.trim())
    {
        out.push((HeaderName::from_static("traceparent"), val));
    }
    if !scope.request_id.trim().is_empty()
        && let Ok(val) = HeaderValue::from_str(scope.request_id.trim())
    {
        out.push((HeaderName::from_static("x-request-id"), val));
    }
    out
}

/// Checks whether `Content-Type` indicates `application/graphql-response+json` (per `ADR-023`) or `application/json`.
#[must_use]
pub fn content_type_is_graphql(headers: &HeaderMap) -> (bool, bool) {
    let media = headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|s| {
            s.split(';')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase()
        })
        .unwrap_or_default();

    let is_graphql_response = media == GRAPHQL_RESPONSE_JSON;
    let is_json = is_graphql_response || media == "application/json";
    (is_graphql_response, is_json)
}

/// Maps HTTP status & optional GraphQL response payload per `ADR-023`:
/// - Any `2xx` (`200`, `294`, ...) is accepted as carrying `data`.
/// - `application/graphql-response+json` bodies are parsed regardless of HTTP status.
/// - Non-2xx without usable `data` returns a sanitized [`NgcErrorInfo`].
///
/// # Errors
///
/// Returns appropriate [`NgcErrorInfo`] when upstream rejects the request or returns transport/auth failure.
pub fn interpret_wire_response(resp: GraphqlWireResponse) -> NgcResult<GraphqlWireResponse> {
    if resp.status.is_success() {
        if resp.data.is_none() && !resp.errors.is_empty() {
            return Err(map_graphql_errors(resp.status, &resp.errors));
        }
        return Ok(resp);
    }

    if resp.is_graphql_body && !resp.errors.is_empty() {
        // Execution-phase partial data with non-2xx? Still honor data if present ONLY if 2xx;
        // per ADR-023 / Sept 2025, 4xx/5xx request errors have no usable data and carry errors[].
        if let Some(ref d) = resp.data
            && !d.is_null()
            && resp.status.as_u16() == 294
        {
            return Ok(resp);
        }
        return Err(map_graphql_errors(resp.status, &resp.errors));
    }

    Err(map_http_status_error(resp.status))
}

fn map_http_status_error(status: StatusCode) -> NgcErrorInfo {
    match status {
        StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY => NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            format!(
                "upstream GraphQL rejected request (HTTP {})",
                status.as_u16()
            ),
        ),
        StatusCode::UNAUTHORIZED => NgcErrorInfo::new(
            NgcErrorCode::Unauthenticated,
            "upstream GraphQL authentication failed (HTTP 401)",
        ),
        StatusCode::FORBIDDEN => NgcErrorInfo::new(
            NgcErrorCode::PermissionDenied,
            "upstream GraphQL access denied (HTTP 403)",
        ),
        StatusCode::NOT_FOUND => NgcErrorInfo::new(
            NgcErrorCode::NotFound,
            "upstream GraphQL endpoint not found (HTTP 404)",
        ),
        StatusCode::TOO_MANY_REQUESTS => NgcErrorInfo::new(
            NgcErrorCode::ResourceExhausted,
            "upstream GraphQL rate limited request (HTTP 429)",
        )
        .with_retry(true, 1000),
        StatusCode::SERVICE_UNAVAILABLE | StatusCode::GATEWAY_TIMEOUT | StatusCode::BAD_GATEWAY => {
            NgcErrorInfo::new(
                NgcErrorCode::Unavailable,
                format!("upstream GraphQL unavailable (HTTP {})", status.as_u16()),
            )
            .with_retry(true, 250)
        }
        other => NgcErrorInfo::new(
            NgcErrorCode::UpstreamError,
            format!("upstream GraphQL returned HTTP {}", other.as_u16()),
        ),
    }
}

fn map_graphql_errors(status: StatusCode, errors: &[Value]) -> NgcErrorInfo {
    let first = errors.first();
    let raw_msg = first
        .and_then(|e| e.get("message"))
        .and_then(Value::as_str)
        .unwrap_or("upstream GraphQL error");
    let scrubbed = gap_sec::vault::Redactor::new().redact_error_message(raw_msg);
    let msg = clamp_error_message(&scrubbed);

    let ext_code = first
        .and_then(|e| e.get("extensions"))
        .and_then(|ext| ext.get("code"))
        .and_then(Value::as_str)
        .unwrap_or("");

    let code = match ext_code {
        "UNAUTHENTICATED" => NgcErrorCode::Unauthenticated,
        "FORBIDDEN" | "PERMISSION_DENIED" => NgcErrorCode::PermissionDenied,
        "RATE_LIMITED" | "TOO_MANY_REQUESTS" => NgcErrorCode::ResourceExhausted,
        "GRAPHQL_PARSE_FAILED"
        | "GRAPHQL_VALIDATION_FAILED"
        | "BAD_USER_INPUT"
        | "GAP_PARSE_ERROR"
        | "GAP_VALIDATION_ERROR" => NgcErrorCode::InvalidArgument,
        _ if status == StatusCode::BAD_REQUEST || status == StatusCode::UNPROCESSABLE_ENTITY => {
            NgcErrorCode::InvalidArgument
        }
        _ => NgcErrorCode::UpstreamError,
    };

    NgcErrorInfo::new(code, msg)
}

impl GraphqlTransport for ReqwestGraphqlTransport {
    async fn post(&self, req: GraphqlHttpRequest) -> NgcResult<GraphqlWireResponse> {
        let mut body_obj = Map::new();
        body_obj.insert("query".to_owned(), Value::String(req.query));
        body_obj.insert("variables".to_owned(), Value::Object(req.variables));
        if let Some(op) = req.operation_name {
            body_obj.insert("operationName".to_owned(), Value::String(op));
        }
        let body_bytes = serde_json::to_vec(&Value::Object(body_obj)).map_err(|err| {
            NgcErrorInfo::new(
                NgcErrorCode::Internal,
                format!("failed to serialize GraphQL POST payload: {err}"),
            )
        })?;

        let mut net_req = NetHttpRequest::post(&self.endpoint, Bytes::from(body_bytes))
            .with_timeout(req.timeout)
            .with_max_response_bytes(self.max_body_bytes)
            .with_max_redirects(0)
            .with_header(CONTENT_TYPE, HeaderValue::from_static("application/json"))
            .with_header(
                ACCEPT,
                HeaderValue::from_static(
                    "application/graphql-response+json, application/json;q=0.9",
                ),
            );

        for (name, val) in &req.headers {
            net_req = net_req.with_header(name.clone(), val.clone());
        }

        let response = self.client.send(net_req).await.map_err(|err| match err {
            GapNetError::Egress(e) => NgcErrorInfo::from(e.into_gap_error()),
            GapNetError::Timeout(_) => NgcErrorInfo::new(
                NgcErrorCode::DeadlineExceeded,
                "upstream GraphQL HTTP request timed out",
            )
            .with_retry(true, 0),
            GapNetError::Connect(_)
            | GapNetError::TlsHandshake(_)
            | GapNetError::CertificateParse(_)
            | GapNetError::SpiffePinMismatch { .. } => NgcErrorInfo::new(
                NgcErrorCode::Unavailable,
                "failed to connect to upstream GraphQL endpoint",
            )
            .with_retry(true, 100),
            GapNetError::BodyTooLarge { max_bytes } => NgcErrorInfo::new(
                NgcErrorCode::UpstreamError,
                format!("upstream GraphQL response exceeded {max_bytes} bytes cap"),
            ),
            GapNetError::RedirectDenied { .. } => NgcErrorInfo::new(
                NgcErrorCode::PermissionDenied,
                "upstream GraphQL HTTP redirect denied by egress policy",
            ),
            GapNetError::MissingTlsConfig => NgcErrorInfo::new(
                NgcErrorCode::FailedPrecondition,
                "https:// GraphQL endpoint requires configured TLS client config",
            ),
            GapNetError::Cancelled => NgcErrorInfo::new(
                NgcErrorCode::Cancelled,
                "upstream GraphQL HTTP request cancelled",
            ),
            GapNetError::InvalidConfig(_) | GapNetError::InvalidSniHost { .. } => {
                NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    "invalid upstream GraphQL HTTP request",
                )
            }
            GapNetError::Protocol(_) | GapNetError::Io(_) => NgcErrorInfo::new(
                NgcErrorCode::UpstreamError,
                "upstream GraphQL HTTP request failed",
            ),
        })?;

        let status = response.status;
        let headers = response.headers;
        let raw_body = response.body;

        let (is_graphql_response_ct, is_json_ct) = content_type_is_graphql(&headers);

        // ADR-023: Parse application/graphql-response+json whatever the status; also parse 2xx/error JSON bodies.
        if !raw_body.is_empty() && (is_graphql_response_ct || is_json_ct || status.is_success()) {
            let parsed: Value = serde_json::from_slice(&raw_body).map_err(|_| {
                NgcErrorInfo::new(
                    NgcErrorCode::UpstreamError,
                    "upstream GraphQL returned invalid JSON payload",
                )
            })?;
            let data = parsed.get("data").cloned();
            let errors = parsed
                .get("errors")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let has_graphql_body = is_graphql_response_ct || !errors.is_empty() || data.is_some();

            return interpret_wire_response(GraphqlWireResponse {
                status,
                is_graphql_body: has_graphql_body,
                data,
                errors,
            });
        }

        Err(map_http_status_error(status))
    }
}

/// Validates endpoint & credentials for [`GraphqlConfig`] before constructing a [`ReqwestGraphqlTransport`].
pub(crate) fn build_default_transport(
    config: &GraphqlConfig,
) -> NgcResult<ReqwestGraphqlTransport> {
    ReqwestGraphqlTransport::new_with_egress(
        config.endpoint.clone(),
        config.max_upstream_body_bytes,
        config.allow_insecure,
        &config.egress_allow,
        None,
    )
}

/// Helper for constructing a GraphQL `{ "data": ... }` JSON value in internal paths (re-export convenience).
#[allow(dead_code)]
fn _empty_obj() -> Value {
    json!({})
}
