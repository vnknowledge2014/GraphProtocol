//! Outbound `gap-net` HTTP GraphQL transport handling HTTP `200`/`294` +
//! `application/graphql-response+json` under `EgressGuard` (`ADR-023`, `ADR-033`, `NGC-025`,
//! `SEC-011`, `SEC-075`, `INV-15`).

use std::collections::VecDeque;
use std::future::{Future, ready};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use futures_util::stream;
use gap_core::error::{NgcErrorCode, NgcErrorInfo, clamp_error_message};
use gap_net::{
    GapNetError, HttpClient, HttpRequest as NetHttpRequest, HttpStreamingResponse, TlsClientConfig,
};
use gap_ngc_sdk::connector::{BoxStream, CallScope, NgcResult};
use gap_sec::egress::EgressPolicy;
use gap_sec::vault::Redactor;
use http::header::{ACCEPT, CONTENT_TYPE};
use http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use serde_json::{Map, Value};

use crate::config::{DEFAULT_MAX_SSE_FRAME_BYTES, GraphqlConfig};

/// GraphQL-over-HTTP media type (`ADR-023`, `GQL-003`).
pub const GRAPHQL_RESPONSE_JSON: &str = "application/graphql-response+json";
/// GraphQL-over-SSE media type (`GQLX-005`).
pub const TEXT_EVENT_STREAM: &str = "text/event-stream";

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

/// Parsed frame emitted by [`GraphqlTransport::subscribe_sse`] (`GQLX-005`).
#[derive(Debug, Clone, PartialEq)]
pub enum GraphqlSseFrame {
    /// `event: next` (or unnamed `message`) carrying GraphQL `data` and/or `errors`.
    Next {
        /// Optional SSE `id:` line or `graphql-sse` single-connection payload `id`.
        id: Option<String>,
        /// Parsed GraphQL `data` object/value when present.
        data: Option<Value>,
        /// Parsed GraphQL `errors` array when present.
        errors: Vec<Value>,
    },
    /// `event: error` frame decoded into a sanitized [`NgcErrorInfo`].
    Error(NgcErrorInfo),
    /// `event: complete` indicating terminal completion of the upstream subscription.
    Complete,
}

/// Pluggable upstream GraphQL HTTP transport (`ADR-023`, `GQLX-005`).
pub trait GraphqlTransport: Send + Sync + 'static {
    /// Executes one GraphQL-over-HTTP `POST` request and decodes the GraphQL response envelope.
    fn post(
        &self,
        req: GraphqlHttpRequest,
    ) -> impl Future<Output = NgcResult<GraphqlWireResponse>> + Send;

    /// Opens an outbound `graphql-sse` (`Accept: text/event-stream`) streaming subscription (`GQLX-005`, `INV-12`).
    ///
    /// Dropping the returned [`BoxStream`] MUST cancel/abort the underlying upstream HTTP stream.
    fn subscribe_sse(
        &self,
        _req: GraphqlHttpRequest,
    ) -> impl Future<Output = NgcResult<BoxStream<GraphqlSseFrame>>> + Send {
        ready(Err(NgcErrorInfo::new(
            NgcErrorCode::Unimplemented,
            "GraphQL SSE subscriptions are not implemented by this transport",
        )))
    }
}

/// `gap-net`-backed GraphQL-over-HTTP transport enforced by `EgressGuard` (`ADR-023`, `ADR-033`,
/// `CMP-033`, `SEC-075`, `INV-15`, `GQLX-005`).
#[derive(Debug, Clone)]
pub struct ReqwestGraphqlTransport {
    client: HttpClient,
    endpoint: String,
    max_body_bytes: usize,
    max_sse_frame_bytes: usize,
    redactor: Arc<Redactor>,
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
            max_sse_frame_bytes: DEFAULT_MAX_SSE_FRAME_BYTES,
            redactor: Arc::new(Redactor::new()),
        })
    }

    /// Attaches the shared [`Redactor`] used to scrub SSE/HTTP GraphQL error frames (`SEC-041`).
    #[must_use]
    pub fn with_redactor(mut self, redactor: Arc<Redactor>) -> Self {
        self.redactor = redactor;
        self
    }

    /// Sets the maximum byte budget per SSE event frame before failing closed (`GQLX-005`).
    #[must_use]
    pub fn with_max_sse_frame_bytes(mut self, max_sse_frame_bytes: usize) -> Self {
        self.max_sse_frame_bytes = max_sse_frame_bytes.max(1);
        self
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
    interpret_wire_response_with_redactor(resp, None)
}

/// Variant of [`interpret_wire_response`] scrubbing GraphQL `errors[]` via a shared [`Redactor`]
/// (`ADR-023`, `SEC-041`).
pub fn interpret_wire_response_with_redactor(
    resp: GraphqlWireResponse,
    redactor: Option<&Redactor>,
) -> NgcResult<GraphqlWireResponse> {
    if resp.status.is_success() {
        if resp.data.is_none() && !resp.errors.is_empty() {
            return Err(map_graphql_errors_with_redactor(
                resp.status,
                &resp.errors,
                redactor,
            ));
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
        return Err(map_graphql_errors_with_redactor(
            resp.status,
            &resp.errors,
            redactor,
        ));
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

/// Maps GraphQL `errors[]` into a clamped, redacted [`NgcErrorInfo`] (`ADR-023`, `SEC-011`, `INV-15`).
pub fn map_graphql_errors_with_redactor(
    status: StatusCode,
    errors: &[Value],
    redactor: Option<&Redactor>,
) -> NgcErrorInfo {
    let first = errors.first();
    let raw_msg = first
        .and_then(|e| e.get("message"))
        .and_then(Value::as_str)
        .unwrap_or("upstream GraphQL error");
    let default_redactor = Redactor::new();
    let scrubbed = redactor
        .unwrap_or(&default_redactor)
        .redact_error_message(raw_msg);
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

fn map_gap_net_error(err: GapNetError) -> NgcErrorInfo {
    match err {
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
        GapNetError::InvalidConfig(_) | GapNetError::InvalidSniHost { .. } => NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            "invalid upstream GraphQL HTTP request",
        ),
        GapNetError::Protocol(_) | GapNetError::Io(_) => NgcErrorInfo::new(
            NgcErrorCode::UpstreamError,
            "upstream GraphQL HTTP request failed",
        ),
    }
}

fn encode_graphql_post_body(req: &GraphqlHttpRequest) -> NgcResult<Bytes> {
    let mut body_obj = Map::new();
    body_obj.insert("query".to_owned(), Value::String(req.query.clone()));
    body_obj.insert("variables".to_owned(), Value::Object(req.variables.clone()));
    if let Some(op) = &req.operation_name {
        body_obj.insert("operationName".to_owned(), Value::String(op.clone()));
    }
    serde_json::to_vec(&Value::Object(body_obj))
        .map(Bytes::from)
        .map_err(|err| {
            NgcErrorInfo::new(
                NgcErrorCode::Internal,
                format!("failed to serialize GraphQL POST payload: {err}"),
            )
        })
}

fn media_type_lowercase(headers: &HeaderMap) -> String {
    headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|s| {
            s.split(';')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase()
        })
        .unwrap_or_default()
}

async fn read_bounded_error_body(
    mut streaming: HttpStreamingResponse,
    max_bytes: usize,
) -> NgcResult<Bytes> {
    let mut acc = Vec::new();
    while let Some(chunk_res) = streaming.next_chunk().await {
        let chunk = chunk_res.map_err(map_gap_net_error)?;
        if acc.len().saturating_add(chunk.len()) > max_bytes {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::UpstreamError,
                format!("upstream GraphQL error response exceeded {max_bytes} bytes cap"),
            ));
        }
        acc.extend_from_slice(&chunk);
    }
    Ok(Bytes::from(acc))
}

impl GraphqlTransport for ReqwestGraphqlTransport {
    async fn post(&self, req: GraphqlHttpRequest) -> NgcResult<GraphqlWireResponse> {
        let body_bytes = encode_graphql_post_body(&req)?;

        let mut net_req = NetHttpRequest::post(&self.endpoint, body_bytes)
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

        let response = self.client.send(net_req).await.map_err(map_gap_net_error)?;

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

            return interpret_wire_response_with_redactor(
                GraphqlWireResponse {
                    status,
                    is_graphql_body: has_graphql_body,
                    data,
                    errors,
                },
                Some(&self.redactor),
            );
        }

        Err(map_http_status_error(status))
    }

    async fn subscribe_sse(
        &self,
        req: GraphqlHttpRequest,
    ) -> NgcResult<BoxStream<GraphqlSseFrame>> {
        let body_bytes = encode_graphql_post_body(&req)?;

        let mut net_req = NetHttpRequest::post(&self.endpoint, body_bytes)
            .with_timeout(req.timeout)
            .with_max_response_bytes(usize::MAX)
            .with_max_redirects(0)
            .with_header(CONTENT_TYPE, HeaderValue::from_static("application/json"))
            .with_header(ACCEPT, HeaderValue::from_static(TEXT_EVENT_STREAM));

        for (name, val) in &req.headers {
            net_req = net_req.with_header(name.clone(), val.clone());
        }

        let streaming = self
            .client
            .send_streaming(net_req)
            .await
            .map_err(map_gap_net_error)?;

        let status = streaming.status;
        let media = media_type_lowercase(&streaming.headers);
        let (is_graphql_response_ct, is_json_ct) = content_type_is_graphql(&streaming.headers);

        if !status.is_success() || media != TEXT_EVENT_STREAM {
            let raw_body = read_bounded_error_body(streaming, self.max_body_bytes).await?;
            if !raw_body.is_empty()
                && (is_graphql_response_ct || is_json_ct)
                && let Ok(parsed) = serde_json::from_slice::<Value>(&raw_body)
            {
                let data = parsed.get("data").cloned();
                let errors = parsed
                    .get("errors")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                if !errors.is_empty() {
                    return Err(map_graphql_errors_with_redactor(
                        status,
                        &errors,
                        Some(&self.redactor),
                    ));
                }
                if status.is_success() && data.is_some() {
                    return Err(NgcErrorInfo::new(
                        NgcErrorCode::UpstreamError,
                        "upstream GraphQL subscription returned JSON instead of text/event-stream",
                    ));
                }
            }
            if status.is_success() {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::UpstreamError,
                    format!(
                        "upstream GraphQL subscription returned unsupported Content-Type `{media}` (expected `{TEXT_EVENT_STREAM}`)"
                    ),
                ));
            }
            return Err(map_http_status_error(status));
        }

        let parser =
            SseFrameParser::new_with_redactor(self.max_sse_frame_bytes, Arc::clone(&self.redactor));
        let sse_stream = stream::unfold(
            SseStreamState {
                streaming,
                parser,
                pending: VecDeque::new(),
                finished: false,
            },
            |mut st| async move {
                loop {
                    if let Some(frame) = st.pending.pop_front() {
                        if matches!(frame, GraphqlSseFrame::Complete) {
                            st.finished = true;
                        }
                        return Some((Ok(frame), st));
                    }
                    if st.finished {
                        return None;
                    }

                    match st.streaming.next_chunk().await {
                        Some(Ok(chunk)) => {
                            if let Err(err) = st.parser.push_chunk(&chunk, &mut st.pending) {
                                st.finished = true;
                                return Some((Err(err), st));
                            }
                        }
                        Some(Err(net_err)) => {
                            st.finished = true;
                            return Some((Err(map_gap_net_error(net_err)), st));
                        }
                        None => {
                            st.finished = true;
                            match st.parser.finish(&mut st.pending) {
                                Ok(()) => {
                                    if let Some(frame) = st.pending.pop_front() {
                                        return Some((Ok(frame), st));
                                    }
                                    return None;
                                }
                                Err(err) => return Some((Err(err), st)),
                            }
                        }
                    }
                }
            },
        );

        Ok(Box::pin(sse_stream))
    }
}

struct SseStreamState {
    streaming: HttpStreamingResponse,
    parser: SseFrameParser,
    pending: VecDeque<GraphqlSseFrame>,
    finished: bool,
}

/// Bounded RFC/WHATWG EventSource + `graphql-sse` frame parser (`GQLX-005`).
pub(crate) struct SseFrameParser {
    max_frame_bytes: usize,
    raw_buf: Vec<u8>,
    event_bytes: usize,
    event_type: Option<String>,
    data_buf: String,
    has_data: bool,
    event_id: Option<String>,
    seen_field_in_block: bool,
    stripped_bom: bool,
    saw_complete: bool,
    redactor: Arc<Redactor>,
}

impl SseFrameParser {
    #[cfg(test)]
    pub(crate) fn new(max_frame_bytes: usize) -> Self {
        Self::new_with_redactor(max_frame_bytes, Arc::new(Redactor::new()))
    }

    pub(crate) fn new_with_redactor(max_frame_bytes: usize, redactor: Arc<Redactor>) -> Self {
        Self {
            max_frame_bytes: max_frame_bytes.max(1),
            raw_buf: Vec::new(),
            event_bytes: 0,
            event_type: None,
            data_buf: String::new(),
            has_data: false,
            event_id: None,
            seen_field_in_block: false,
            stripped_bom: false,
            saw_complete: false,
            redactor,
        }
    }

    pub(crate) fn push_chunk(
        &mut self,
        chunk: &[u8],
        out: &mut VecDeque<GraphqlSseFrame>,
    ) -> NgcResult<()> {
        if chunk.is_empty() {
            return Ok(());
        }
        // Bounded incremental ingestion (`M9-F-11`): never extend `raw_buf` beyond `max_frame_bytes + 1`
        // so oversized lines/chunks without EOL fail before triggering large allocations.
        let mut rest = chunk;
        while !rest.is_empty() {
            let max_buf = self.max_frame_bytes.saturating_add(2);
            let avail = max_buf.saturating_sub(self.raw_buf.len());
            if avail == 0 {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::UpstreamError,
                    format!(
                        "GraphQL SSE frame exceeded {} bytes buffer limit",
                        self.max_frame_bytes
                    ),
                ));
            }
            let take = avail.min(rest.len());
            self.raw_buf.extend_from_slice(&rest[..take]);
            rest = &rest[take..];
            self.drain_complete_lines(out)?;
            if !rest.is_empty() && self.raw_buf.len() >= max_buf {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::UpstreamError,
                    format!(
                        "GraphQL SSE line exceeded {} bytes frame limit",
                        self.max_frame_bytes
                    ),
                ));
            }
        }
        Ok(())
    }

    fn drain_complete_lines(&mut self, out: &mut VecDeque<GraphqlSseFrame>) -> NgcResult<()> {
        if !self.stripped_bom && self.raw_buf.len() >= 3 {
            if self.raw_buf.starts_with(&[0xEF, 0xBB, 0xBF]) {
                self.raw_buf.drain(..3);
            }
            self.stripped_bom = true;
        }

        let mut consumed = 0_usize;
        while consumed < self.raw_buf.len() {
            let remaining = &self.raw_buf[consumed..];
            let Some(eol_pos) = remaining.iter().position(|&b| b == b'\n' || b == b'\r') else {
                break;
            };
            if remaining[eol_pos] == b'\r' && eol_pos + 1 == remaining.len() {
                // Wait for next byte to distinguish `\r\n` split across chunks vs bare `\r`.
                break;
            }
            let line_end = consumed + eol_pos;
            let next_consumed =
                if remaining[eol_pos] == b'\r' && remaining.get(eol_pos + 1) == Some(&b'\n') {
                    line_end + 2
                } else {
                    line_end + 1
                };

            let line_bytes = &self.raw_buf[consumed..line_end];
            if line_bytes.len() > self.max_frame_bytes {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::UpstreamError,
                    format!(
                        "GraphQL SSE line exceeded {} bytes frame limit",
                        self.max_frame_bytes
                    ),
                ));
            }
            let line = std::str::from_utf8(line_bytes)
                .map_err(|_| {
                    NgcErrorInfo::new(
                        NgcErrorCode::UpstreamError,
                        "GraphQL SSE stream contained invalid UTF-8 bytes",
                    )
                })?
                .to_owned();
            consumed = next_consumed;
            self.process_line(&line, out)?;
        }

        if consumed > 0 {
            self.stripped_bom = true;
            self.raw_buf.drain(..consumed);
        }

        if self.raw_buf.len() > self.max_frame_bytes {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::UpstreamError,
                format!(
                    "GraphQL SSE frame exceeded {} bytes buffer limit",
                    self.max_frame_bytes
                ),
            ));
        }

        Ok(())
    }

    pub(crate) fn finish(&mut self, out: &mut VecDeque<GraphqlSseFrame>) -> NgcResult<()> {
        if !self.raw_buf.is_empty() {
            // Trailing bare `\r` at EOF closes the last line; anything non-empty without newline is truncated.
            if self.raw_buf == *b"\r" {
                self.raw_buf.clear();
                self.process_line("", out)?;
                return Ok(());
            }
            let rest = std::str::from_utf8(&self.raw_buf).map_err(|_| {
                NgcErrorInfo::new(
                    NgcErrorCode::UpstreamError,
                    "GraphQL SSE stream terminated with invalid UTF-8 bytes",
                )
            })?;
            if rest.trim_start().starts_with(':') && !self.seen_field_in_block {
                self.raw_buf.clear();
                return Ok(());
            }
            if !self.saw_complete {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::UpstreamError,
                    "GraphQL SSE stream ended unexpectedly with incomplete frame",
                ));
            }
        }
        if self.seen_field_in_block && !self.saw_complete {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::UpstreamError,
                "GraphQL SSE stream ended unexpectedly before blank line frame terminator",
            ));
        }
        Ok(())
    }

    fn process_line(&mut self, line: &str, out: &mut VecDeque<GraphqlSseFrame>) -> NgcResult<()> {
        if line.is_empty() {
            if let Some(frame) = self.dispatch_block()? {
                if matches!(frame, GraphqlSseFrame::Complete) {
                    self.saw_complete = true;
                }
                out.push_back(frame);
            }
            return Ok(());
        }

        if line.starts_with(':') {
            return Ok(());
        }

        self.seen_field_in_block = true;
        self.event_bytes = self
            .event_bytes
            .saturating_add(line.len())
            .saturating_add(1);
        if self.event_bytes > self.max_frame_bytes {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::UpstreamError,
                format!(
                    "GraphQL SSE event exceeded {} bytes frame limit",
                    self.max_frame_bytes
                ),
            ));
        }

        let (field, val) = match line.split_once(':') {
            Some((k, v)) => (k, v.strip_prefix(' ').unwrap_or(v)),
            None => (line, ""),
        };

        match field {
            "event" => {
                self.event_type = Some(val.to_owned());
            }
            "data" => {
                if self.has_data {
                    self.data_buf.push('\n');
                }
                self.data_buf.push_str(val);
                self.has_data = true;
            }
            "id" if !val.contains('\0') => {
                self.event_id = Some(val.to_owned());
            }
            _ => {}
        }

        Ok(())
    }

    fn dispatch_block(&mut self) -> NgcResult<Option<GraphqlSseFrame>> {
        self.event_bytes = 0;
        let had_fields = std::mem::take(&mut self.seen_field_in_block);
        let ev_type = self.event_type.take();
        let data_buf = std::mem::take(&mut self.data_buf);
        let has_data = std::mem::take(&mut self.has_data);
        let sse_id = self.event_id.take();

        if !had_fields {
            return Ok(None);
        }

        let ev_name = ev_type.unwrap_or_else(|| "next".to_owned());
        match ev_name.as_str() {
            "complete" => Ok(Some(GraphqlSseFrame::Complete)),
            "error" => {
                let err_info = parse_sse_error_event(&data_buf, &self.redactor);
                Ok(Some(GraphqlSseFrame::Error(err_info)))
            }
            "next" | "message" => {
                let trimmed = data_buf.trim();
                if !has_data || trimmed.is_empty() {
                    return Ok(None);
                }
                let parsed: Value = serde_json::from_str(trimmed).map_err(|_| {
                    NgcErrorInfo::new(
                        NgcErrorCode::UpstreamError,
                        "upstream GraphQL SSE `next` event contained invalid JSON",
                    )
                })?;

                // Support both graphql-sse distinct-connections `{ data, errors }` and
                // single-connection `{ id, payload: { data, errors } }`.
                let json_id = parsed
                    .get("id")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned);
                let payload = parsed
                    .get("payload")
                    .filter(|v| v.is_object())
                    .unwrap_or(&parsed);
                let data = payload.get("data").cloned();
                let errors = payload
                    .get("errors")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();

                Ok(Some(GraphqlSseFrame::Next {
                    id: sse_id.or(json_id),
                    data,
                    errors,
                }))
            }
            _ => Ok(None),
        }
    }
}

fn parse_sse_error_event(raw: &str, redactor: &Redactor) -> NgcErrorInfo {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return NgcErrorInfo::new(
            NgcErrorCode::UpstreamError,
            "upstream GraphQL SSE stream emitted error event",
        );
    }
    if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
        if let Some(arr) = val.as_array() {
            return map_graphql_errors_with_redactor(StatusCode::OK, arr, Some(redactor));
        }
        if let Some(errs) = val.get("errors").and_then(Value::as_array) {
            return map_graphql_errors_with_redactor(StatusCode::OK, errs, Some(redactor));
        }
        if val.get("message").is_some() {
            return map_graphql_errors_with_redactor(StatusCode::OK, &[val], Some(redactor));
        }
    }
    let scrubbed = redactor.redact_error_message(trimmed);
    NgcErrorInfo::new(NgcErrorCode::UpstreamError, clamp_error_message(&scrubbed))
}

/// Validates endpoint & credentials for [`GraphqlConfig`] before constructing a [`ReqwestGraphqlTransport`].
pub(crate) fn build_default_transport(
    config: &GraphqlConfig,
    redactor: Arc<Redactor>,
) -> NgcResult<ReqwestGraphqlTransport> {
    Ok(ReqwestGraphqlTransport::new_with_egress(
        config.endpoint.clone(),
        config.max_upstream_body_bytes,
        config.allow_insecure,
        &config.egress_allow,
        config.tls.clone(),
    )?
    .with_redactor(redactor)
    .with_max_sse_frame_bytes(config.max_sse_frame_bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use serde_json::json;

    // spec: GQLX-005
    #[test]
    fn sse_frame_parser_handles_bom_keepalives_both_modes_errors_and_frame_cap() {
        let stream_bytes = concat!(
            "\u{feff}: keepalive comment\r\n",
            "\r\n",
            "event: next\r\n",
            "id: cur-1\r\n",
            "data: {\"data\":{\"tick\":1}}\r\n",
            "\r\n",
            "event: next\n",
            "data: {\"id\":\"op-9\",\"payload\":{\"data\":{\"tick\":2}}}\n\n",
            "event: error\n",
            "data: {\"message\":\"upstream rate limited\",\"extensions\":{\"code\":\"RATE_LIMITED\"}}\n\n",
            "event: complete\ndata: \n\n"
        );

        let mut parser = SseFrameParser::new(4096);
        let mut out = VecDeque::new();
        for ch in stream_bytes.as_bytes().chunks(5) {
            parser.push_chunk(ch, &mut out).expect("chunk parses");
        }
        parser.finish(&mut out).expect("finish clean");

        let frames: Vec<GraphqlSseFrame> = out.into_iter().collect();
        assert_eq!(frames.len(), 4);
        assert_eq!(
            frames[0],
            GraphqlSseFrame::Next {
                id: Some("cur-1".to_owned()),
                data: Some(json!({"tick": 1})),
                errors: Vec::new(),
            }
        );
        assert_eq!(
            frames[1],
            GraphqlSseFrame::Next {
                id: Some("op-9".to_owned()),
                data: Some(json!({"tick": 2})),
                errors: Vec::new(),
            }
        );
        match &frames[2] {
            GraphqlSseFrame::Error(err) => assert_eq!(err.code, NgcErrorCode::ResourceExhausted),
            other => panic!("expected Error frame, got {other:?}"),
        }
        assert_eq!(frames[3], GraphqlSseFrame::Complete);

        // Oversized single frame fails closed.
        let mut tight = SseFrameParser::new(32);
        let mut ignored = VecDeque::new();
        let err = tight
            .push_chunk(
                b"event: next\ndata: {\"data\":{\"big\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}}\n\n",
                &mut ignored,
            )
            .expect_err("oversized SSE frame must fail closed");
        assert_eq!(err.code, NgcErrorCode::UpstreamError);

        // Truncated incomplete frame fails at EOF.
        let mut trunc = SseFrameParser::new(1024);
        let mut trunc_out = VecDeque::new();
        trunc
            .push_chunk(
                b"event: next\ndata: {\"data\":{\"partial\":",
                &mut trunc_out,
            )
            .expect("partial line buffered");
        let eof_err = trunc
            .finish(&mut trunc_out)
            .expect_err("truncated trailing frame must error at EOF");
        assert_eq!(eof_err.code, NgcErrorCode::UpstreamError);
    }

    proptest! {
        // spec: GQLX-005
        #[test]
        fn prop_sse_frame_parser_is_invariant_under_arbitrary_chunk_splits(
            payloads in prop::collection::vec(0_u32..500, 1..12),
            chunk_sizes in prop::collection::vec(1_usize..17, 1..32),
            use_crlf in any::<bool>(),
        ) {
            let nl = if use_crlf { "\r\n" } else { "\n" };
            let mut raw = String::new();
            for (idx, val) in payloads.iter().enumerate() {
                raw.push_str(&format!(
                    ": ping {idx}{nl}{nl}event: next{nl}id: id-{idx}{nl}data: {{\"data\":{{\"v\":{val}}}}}{nl}{nl}"
                ));
            }
            raw.push_str(&format!("event: complete{nl}data: {nl}{nl}"));

            let bytes = raw.as_bytes();
            let mut parser = SseFrameParser::new(64 * 1024);
            let mut out = VecDeque::new();
            let mut offset = 0_usize;
            let mut ci = 0_usize;
            while offset < bytes.len() {
                let step = chunk_sizes[ci % chunk_sizes.len()].max(1);
                let end = (offset + step).min(bytes.len());
                parser.push_chunk(&bytes[offset..end], &mut out).expect("chunk ok");
                offset = end;
                ci += 1;
            }
            parser.finish(&mut out).expect("finish ok");

            let frames: Vec<GraphqlSseFrame> = out.into_iter().collect();
            prop_assert_eq!(frames.len(), payloads.len() + 1);
            for (idx, val) in payloads.iter().enumerate() {
                prop_assert_eq!(
                    &frames[idx],
                    &GraphqlSseFrame::Next {
                        id: Some(format!("id-{}", idx)),
                        data: Some(json!({"v": val})),
                        errors: Vec::new(),
                    }
                );
            }
            prop_assert_eq!(frames.last(), Some(&GraphqlSseFrame::Complete));
        }
    }
}
