//! `POST` Streamable HTTP transport (`CMP-010`, `CMP-012`) over a minimal [`HttpPost`] client.
//!
//! The reply is either one JSON body or an SSE stream; both are bounded. Cancellation on the stateless `2026-07-28` era drops the response
//! stream (the connection closes); on the legacy `2025-11-25` era the transport also sends `notifications/cancelled` (SPEC-NOTES Q-8).

use std::net::IpAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use bytes::Bytes;
use futures_util::stream::{self, Stream, StreamExt};
use gap_core::secret::SecretString;
use gap_net::{
    DEFAULT_MAX_BODY_BYTES, GapNetError, HttpClient, HttpRequest as NetHttpRequest, TlsClientConfig,
};
use gap_sec::egress::{AllowRule, DnsResolver, EgressGuard, EgressPolicy, PinnedEndpoint};
use http::header::{AUTHORIZATION, HeaderName, HeaderValue};
use serde_json::{Value, json};
use url::Url;

use super::{CallOptions, HeaderHints, McpTransport, Reply};
use crate::outbound::error::McpError;
use crate::outbound::jsonrpc::{
    Incoming, decode_frame, encode_notification, encode_request, numeric_id,
};

/// Cap on the number of events read from one SSE reply.
pub const MAX_SSE_EVENTS: usize = 10_000;
/// Cap on the total bytes read from one reply, as a multiple of the frame cap.
const TOTAL_CAP_FACTOR: usize = 4;

/// Body of an HTTP reply as a stream of byte chunks.
pub type BodyStream = Pin<Box<dyn Stream<Item = Result<Vec<u8>, McpError>> + Send>>;

/// One `POST` to the MCP endpoint.
#[derive(Debug, Clone)]
pub struct HttpRequest {
    /// Header name/value pairs (lower-case names).
    pub headers: Vec<(String, String)>,
    /// JSON-RPC body.
    pub body: Vec<u8>,
    /// Per-attempt timeout.
    pub timeout: Duration,
}

/// Reply head plus streamed body.
pub struct HttpReply {
    /// HTTP status.
    pub status: u16,
    /// Header name/value pairs (lower-case names).
    pub headers: Vec<(String, String)>,
    /// Body chunks.
    pub body: BodyStream,
}

impl std::fmt::Debug for HttpReply {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpReply")
            .field("status", &self.status)
            .finish_non_exhaustive()
    }
}

/// Minimal HTTP client: one `POST` to the fixed MCP endpoint. Dropping the returned future or the body closes the connection.
pub trait HttpPost: Send + Sync + 'static {
    /// Sends the request and returns the reply head with a lazily read body.
    fn post(
        &self,
        req: HttpRequest,
    ) -> impl std::future::Future<Output = Result<HttpReply, McpError>> + Send;

    /// `DELETE` on the endpoint (legacy session teardown); returns the HTTP status. The default does nothing.
    fn delete(
        &self,
        _headers: Vec<(String, String)>,
    ) -> impl std::future::Future<Output = Result<u16, McpError>> + Send {
        std::future::ready(Ok(405))
    }
}

/// Streamable HTTP MCP transport.
#[derive(Debug)]
pub struct HttpTransport<C> {
    client: C,
    next_id: AtomicU64,
    max_frame_bytes: usize,
}

impl<C: HttpPost> HttpTransport<C> {
    /// Wraps `client`; `max_frame_bytes` bounds one JSON body or SSE event.
    pub fn new(client: C, max_frame_bytes: usize) -> Self {
        Self {
            client,
            next_id: AtomicU64::new(1),
            max_frame_bytes,
        }
    }

    fn headers(&self, method: &str, hints: &HeaderHints) -> Vec<(String, String)> {
        let mut headers = vec![
            ("content-type".to_owned(), "application/json".to_owned()),
            (
                "accept".to_owned(),
                "application/json, text/event-stream".to_owned(),
            ),
        ];
        if let Some(version) = &hints.protocol_version {
            headers.push(("mcp-protocol-version".to_owned(), version.clone()));
        }
        if hints.is_modern() {
            headers.push(("mcp-method".to_owned(), method.to_owned()));
            if let Some(name) = &hints.mcp_name {
                headers.push(("mcp-name".to_owned(), encode_mcp_name_header(name)));
            }
        }
        if let Some(session) = &hints.session_id {
            headers.push(("mcp-session-id".to_owned(), session.clone()));
        }
        headers
    }

    async fn exchange(
        &self,
        method: &str,
        body: String,
        hints: &HeaderHints,
        id: u64,
        timeout: Duration,
    ) -> Result<Reply, McpError> {
        let reply = self
            .client
            .post(HttpRequest {
                headers: self.headers(method, hints),
                body: body.into_bytes(),
                timeout,
            })
            .await?;
        let session_id = header(&reply.headers, "mcp-session-id");
        let ct = header(&reply.headers, "content-type");
        match reply.status {
            200..=202 => {}
            404 if hints.session_id.is_some() => return Err(McpError::SessionNotFound),
            status @ 400 => {
                // A JSON-RPC error object may explain the refusal (`-32020..-32022`).
                return match read_response(reply.body, id, self.max_frame_bytes, ct.as_deref())
                    .await
                {
                    Err(rpc @ McpError::Rpc { .. }) => Err(rpc),
                    _ => Err(McpError::HttpStatus(status)),
                };
            }
            status => return Err(McpError::HttpStatus(status)),
        }
        let value = read_response(reply.body, id, self.max_frame_bytes, ct.as_deref()).await?;
        Ok(Reply { value, session_id })
    }
}

fn encode_standard_base64(input: &[u8]) -> String {
    const ALPHA: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(char::from(ALPHA[((n >> 18) & 0x3F) as usize]));
        out.push(char::from(ALPHA[((n >> 12) & 0x3F) as usize]));
        if chunk.len() > 1 {
            out.push(char::from(ALPHA[((n >> 6) & 0x3F) as usize]));
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(char::from(ALPHA[(n & 0x3F) as usize]));
        } else {
            out.push('=');
        }
    }
    out
}

fn encode_mcp_name_header(raw: &str) -> String {
    let plain_safe = !raw.is_empty()
        && !raw.starts_with("=?base64?")
        && raw.bytes().all(|b| (0x20..=0x7E).contains(&b))
        && raw.trim() == raw;
    if plain_safe {
        raw.to_owned()
    } else {
        format!("=?base64?{}?=", encode_standard_base64(raw.as_bytes()))
    }
}

fn header(headers: &[(String, String)], name: &str) -> Option<String> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.clone())
}

/// Reads the reply body (JSON or SSE, decided by `Content-Type` or first non-whitespace byte)
/// until the response to `id` arrives.
async fn read_response(
    mut body: BodyStream,
    id: u64,
    max_frame: usize,
    content_type: Option<&str>,
) -> Result<Value, McpError> {
    let total_cap = max_frame.saturating_mul(TOTAL_CAP_FACTOR);
    let mut buf: Vec<u8> = Vec::new();
    let mut total = 0_usize;
    let mut events = 0_usize;
    let mut sse: Option<bool> = content_type.and_then(|ct| {
        let mime = ct.split(';').next().unwrap_or("").trim();
        if mime.eq_ignore_ascii_case("text/event-stream") {
            Some(true)
        } else if mime.eq_ignore_ascii_case("application/json") {
            Some(false)
        } else {
            None
        }
    });
    let mut consumed = 0_usize;
    while let Some(chunk) = body.next().await {
        let chunk = chunk?;
        total = total.saturating_add(chunk.len());
        if total > total_cap {
            return Err(McpError::FrameTooLarge);
        }
        buf.extend_from_slice(&chunk);
        if sse.is_none() {
            if let Some(head) = buf.iter().copied().find(|b| !b.is_ascii_whitespace()) {
                sse = Some(head != b'{');
            } else {
                if buf.len() > max_frame {
                    return Err(McpError::FrameTooLarge);
                }
                continue;
            }
        }
        let is_sse = sse.unwrap_or(false);
        if !is_sse {
            if buf.len() > max_frame {
                return Err(McpError::FrameTooLarge);
            }
            continue;
        }
        while let Some((event_end, next)) = find_event_end(&buf[consumed..]) {
            let event = &buf[consumed..consumed + event_end];
            consumed += next;
            events += 1;
            if events > MAX_SSE_EVENTS {
                return Err(McpError::Protocol("too many SSE events"));
            }
            if event.len() > max_frame {
                return Err(McpError::FrameTooLarge);
            }
            if let Some(data) = sse_data(event)
                && let Ok(Incoming::Response { id: rid, outcome }) = decode_frame(&data, max_frame)
                && numeric_id(&rid) == Some(id)
            {
                return outcome;
            }
        }
        if buf.len() - consumed > max_frame {
            return Err(McpError::FrameTooLarge);
        }
    }
    match sse {
        Some(false) => match decode_frame(&buf, max_frame)? {
            Incoming::Response { id: rid, outcome } if numeric_id(&rid) == Some(id) => outcome,
            Incoming::Response { .. } => {
                Err(McpError::Protocol("reply id does not match the request"))
            }
            _ => Err(McpError::Protocol("reply is not a JSON-RPC response")),
        },
        // A trailing event without the blank line terminator.
        Some(true) => {
            if let Some(data) = sse_data(&buf[consumed..])
                && let Ok(Incoming::Response { id: rid, outcome }) = decode_frame(&data, max_frame)
                && numeric_id(&rid) == Some(id)
            {
                return outcome;
            }
            Err(McpError::Protocol("SSE reply ended without a response"))
        }
        None => Err(McpError::Protocol("empty reply")),
    }
}

/// Finds the end of the first SSE event in `buf`: `(length of the event, bytes to skip)`.
fn find_event_end(buf: &[u8]) -> Option<(usize, usize)> {
    let mut i = 0;
    while i < buf.len() {
        if buf[i..].starts_with(b"\n\n") {
            return Some((i, i + 2));
        }
        if buf[i..].starts_with(b"\r\n\r\n") {
            return Some((i, i + 4));
        }
        i += 1;
    }
    None
}

/// Joins the `data:` lines of one SSE event (`None` when it has none).
fn sse_data(event: &[u8]) -> Option<Vec<u8>> {
    let text = std::str::from_utf8(event).ok()?;
    let mut data: Option<String> = None;
    for line in text.split('\n') {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if let Some(rest) = line.strip_prefix("data:") {
            let rest = rest.strip_prefix(' ').unwrap_or(rest);
            match &mut data {
                Some(existing) => {
                    existing.push('\n');
                    existing.push_str(rest);
                }
                None => data = Some(rest.to_owned()),
            }
        }
    }
    data.map(String::into_bytes)
}

impl<C: HttpPost> McpTransport for HttpTransport<C> {
    async fn request(
        &self,
        method: &str,
        params: Value,
        hints: HeaderHints,
        opts: CallOptions,
    ) -> Result<Reply, McpError> {
        let id = self.next_id.fetch_add(1, Ordering::AcqRel);
        let body = encode_request(id, method, &params);
        let result = tokio::select! {
            biased;
            () = opts.cancel.cancelled() => Err(McpError::Cancelled),
            () = tokio::time::sleep(opts.timeout) => Err(McpError::Timeout),
            res = self.exchange(method, body, &hints, id, opts.timeout) => res,
        };
        if matches!(result, Err(McpError::Cancelled | McpError::Timeout))
            && !hints.is_modern()
            && hints.protocol_version.is_some()
        {
            // Legacy era: the server only learns about the abandoned request from the notification.
            let note = encode_notification(
                "notifications/cancelled",
                &json!({"requestId": id, "reason": "client cancelled"}),
            );
            let _ = tokio::time::timeout(
                Duration::from_millis(500),
                self.client.post(HttpRequest {
                    headers: self.headers("notifications/cancelled", &hints),
                    body: note.into_bytes(),
                    timeout: Duration::from_millis(500),
                }),
            )
            .await;
        }
        result
    }

    async fn notify(
        &self,
        method: &str,
        params: Value,
        hints: HeaderHints,
    ) -> Result<(), McpError> {
        let body = encode_notification(method, &params);
        let reply = self
            .client
            .post(HttpRequest {
                headers: self.headers(method, &hints),
                body: body.into_bytes(),
                timeout: Duration::from_secs(10),
            })
            .await?;
        match reply.status {
            200 | 202 | 204 => Ok(()),
            status => Err(McpError::HttpStatus(status)),
        }
    }

    async fn close(&self, hints: HeaderHints) -> Result<(), McpError> {
        if hints.is_modern() || hints.session_id.is_none() {
            return Ok(());
        }
        let status = self.client.delete(self.headers("delete", &hints)).await?;
        // `405` means the server does not support client-initiated termination, which the legacy spec allows.
        if matches!(status, 200 | 202 | 204 | 404 | 405) {
            Ok(())
        } else {
            Err(McpError::HttpStatus(status))
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------------------------
// gap-net-backed client
// ---------------------------------------------------------------------------------------------------------------------------------

/// Failure to build a [`ReqwestPost`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum HttpConfigError {
    /// The endpoint URL does not parse or has no host.
    #[error("invalid MCP endpoint URL")]
    InvalidUrl,
    /// `https` needs an explicit [`TlsClientConfig`]: refused (fail closed).
    #[error("https MCP endpoints require configured TLS client config")]
    TlsUnsupported,
    /// Only `http` and `https` are supported.
    #[error("unsupported MCP endpoint scheme")]
    UnsupportedScheme,
    /// The URL carries userinfo, a query or a fragment.
    #[error("MCP endpoint URL must not contain userinfo, query or fragment")]
    MalformedUrl,
    /// A bearer token would travel over cleartext HTTP to a non-loopback host.
    #[error("refusing to send credentials over cleartext http to a non-loopback host")]
    InsecureCredentials,
    /// Outbound endpoint was denied by [`EgressGuard`] SSRF / cleartext policy (`SEC-075`).
    #[error("outbound MCP endpoint denied by egress guard")]
    EgressDenied,
    /// The HTTP client could not be built.
    #[error("could not build the HTTP client")]
    Client,
}

/// `gap-net`-backed [`HttpPost`] (`hyper` + `tokio-rustls`, redirects off, no proxy,
/// `EgressGuard`-pinned, `http_body_util::Limited` bounded) (`ADR-033`, `SEC-075`, `CMP-010`).
pub struct ReqwestPost {
    client: HttpClient,
    url: Url,
    pinned: PinnedEndpoint,
    bearer: Option<SecretString>,
}

impl std::fmt::Debug for ReqwestPost {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReqwestPost")
            .field("host", &self.url.host_str())
            .field("bearer", &self.bearer.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

fn is_loopback(url: &Url) -> bool {
    let Some(host) = url.host_str() else {
        return false;
    };
    let host = host.trim_start_matches('[').trim_end_matches(']');
    match host.parse::<IpAddr>() {
        Ok(ip) => is_loopback_ip(ip),
        Err(_) => host.eq_ignore_ascii_case("localhost"),
    }
}

fn is_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
    }
}

fn egress_allows_localhost(egress_allow: &[String]) -> bool {
    egress_allow.iter().any(|entry| {
        entry
            .trim()
            .trim_end_matches('.')
            .eq_ignore_ascii_case("localhost")
    })
}

fn build_mcp_egress_policy(
    url: &Url,
    allow_insecure_upstream: bool,
    egress_allow: &[String],
) -> Result<EgressPolicy, HttpConfigError> {
    EgressPolicy::for_branch(url.as_str(), allow_insecure_upstream, egress_allow)
        .map_err(|_| HttpConfigError::EgressDenied)
}

fn validate_endpoint_url(
    endpoint: &str,
    bearer: Option<&SecretString>,
    allow_insecure_upstream: bool,
    has_tls: bool,
) -> Result<Url, HttpConfigError> {
    let url = Url::parse(endpoint).map_err(|_| HttpConfigError::InvalidUrl)?;
    match url.scheme() {
        "http" => {}
        "https" if has_tls => {}
        "https" => return Err(HttpConfigError::TlsUnsupported),
        _ => return Err(HttpConfigError::UnsupportedScheme),
    }
    if url.host().is_none() {
        return Err(HttpConfigError::InvalidUrl);
    }
    if !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(HttpConfigError::MalformedUrl);
    }
    if url.scheme() == "http" && bearer.is_some() && !is_loopback(&url) && !allow_insecure_upstream
    {
        return Err(HttpConfigError::InsecureCredentials);
    }
    Ok(url)
}

impl ReqwestPost {
    /// Validates `endpoint` (an `http://host:port/path` URL) against a fail-closed default
    /// [`EgressGuard`] and builds the DNS-pinned `gap-net` client (`ADR-033`, `SEC-075`, `TM-06`).
    pub fn new(
        endpoint: &str,
        bearer: Option<SecretString>,
        allow_insecure_upstream: bool,
    ) -> Result<Self, HttpConfigError> {
        Self::new_with_egress_allow(endpoint, bearer, allow_insecure_upstream, &[])
    }

    /// Validates `endpoint` against an [`EgressGuard`] built with explicit `egress.allow[]`
    /// host/CIDR overrides (`ADR-033`, `SEC-075`, `TM-06`).
    pub fn new_with_egress_allow(
        endpoint: &str,
        bearer: Option<SecretString>,
        allow_insecure_upstream: bool,
        egress_allow: &[String],
    ) -> Result<Self, HttpConfigError> {
        Self::new_with_egress_allow_and_tls(
            endpoint,
            bearer,
            allow_insecure_upstream,
            egress_allow,
            None,
        )
    }

    /// Validates `endpoint` against an [`EgressGuard`] with explicit `egress.allow[]` overrides
    /// and an optional [`TlsClientConfig`] for `https://` MCP servers (`ADR-033`, `SEC-075`).
    pub fn new_with_egress_allow_and_tls(
        endpoint: &str,
        bearer: Option<SecretString>,
        allow_insecure_upstream: bool,
        egress_allow: &[String],
        tls: Option<TlsClientConfig>,
    ) -> Result<Self, HttpConfigError> {
        let url = validate_endpoint_url(
            endpoint,
            bearer.as_ref(),
            allow_insecure_upstream,
            tls.is_some(),
        )?;
        let policy = build_mcp_egress_policy(&url, allow_insecure_upstream, egress_allow)?;
        let egress = EgressGuard::new(policy);
        Self::build_with_egress_inner(
            endpoint,
            url,
            bearer,
            &egress,
            !egress_allows_localhost(egress_allow),
            tls,
        )
    }

    /// Validates `endpoint` using an explicit [`EgressGuard`] (supporting custom [`DnsResolver`]s
    /// for DNS-pinning and rebinding verification, `ADR-033`, `SEC-075`, `SEC-076`).
    pub fn new_with_egress<R: DnsResolver>(
        endpoint: &str,
        bearer: Option<SecretString>,
        allow_insecure_upstream: bool,
        egress: &EgressGuard<R>,
    ) -> Result<Self, HttpConfigError> {
        let url = validate_endpoint_url(endpoint, bearer.as_ref(), allow_insecure_upstream, false)?;
        Self::build_with_egress_inner(endpoint, url, bearer, egress, true, None)
    }

    fn build_with_egress_inner<R: DnsResolver>(
        endpoint: &str,
        url: Url,
        bearer: Option<SecretString>,
        egress: &EgressGuard<R>,
        require_loopback_for_localhost: bool,
        tls: Option<TlsClientConfig>,
    ) -> Result<Self, HttpConfigError> {
        let pinned = egress
            .check_and_pin(endpoint)
            .map_err(|_| HttpConfigError::EgressDenied)?;
        if require_loopback_for_localhost && pinned.tls_sni_host == "localhost" {
            for addr in &pinned.pinned_addrs {
                let allowed_by_cidr =
                    egress.policy().allow_rules.iter().any(
                        |rule| matches!(rule, AllowRule::Cidr(cidr) if cidr.contains(addr.ip())),
                    );
                if !is_loopback_ip(addr.ip()) && !allowed_by_cidr {
                    return Err(HttpConfigError::EgressDenied);
                }
            }
        }
        let client = HttpClient::new(EgressPolicy::default())
            .with_optional_tls(tls)
            .with_max_redirects(0)
            .with_return_redirects(true)
            .with_max_response_bytes(DEFAULT_MAX_BODY_BYTES);
        Ok(Self {
            client,
            url,
            pinned,
            bearer,
        })
    }
}

fn map_gap_net_error(err: GapNetError) -> McpError {
    match err {
        GapNetError::Timeout(_) => McpError::Timeout,
        GapNetError::Cancelled => McpError::Cancelled,
        GapNetError::Connect(_)
        | GapNetError::TlsHandshake(_)
        | GapNetError::CertificateParse(_)
        | GapNetError::SpiffePinMismatch { .. } => McpError::Connect,
        GapNetError::BodyTooLarge { .. } => McpError::FrameTooLarge,
        GapNetError::Egress(_)
        | GapNetError::InvalidConfig(_)
        | GapNetError::MissingTlsConfig
        | GapNetError::InvalidSniHost { .. }
        | GapNetError::RedirectDenied { .. }
        | GapNetError::Protocol(_)
        | GapNetError::Io(_) => McpError::Transport,
    }
}

fn apply_request_headers(
    mut req: NetHttpRequest,
    headers: Vec<(String, String)>,
    bearer: Option<&SecretString>,
) -> Result<NetHttpRequest, McpError> {
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("host") || name.eq_ignore_ascii_case("authorization") {
            continue;
        }
        let hdr_name = HeaderName::from_bytes(name.as_bytes())
            .map_err(|_| McpError::Protocol("invalid header name"))?;
        let hdr_value = HeaderValue::from_str(&value)
            .map_err(|_| McpError::Protocol("invalid header value"))?;
        req = req.with_header(hdr_name, hdr_value);
    }
    if let Some(token) = bearer {
        let mut value = HeaderValue::from_str(&format!("Bearer {}", token.expose_secret()))
            .map_err(|_| McpError::Protocol("invalid bearer token"))?;
        value.set_sensitive(true);
        req = req.with_header(AUTHORIZATION, value);
    }
    Ok(req)
}

impl HttpPost for ReqwestPost {
    async fn post(&self, req: HttpRequest) -> Result<HttpReply, McpError> {
        let net_req = NetHttpRequest::post(self.url.as_str(), Bytes::from(req.body))
            .with_timeout(req.timeout)
            .with_max_redirects(0);
        let net_req = apply_request_headers(net_req, req.headers, self.bearer.as_ref())?;
        let streaming = self
            .client
            .send_pinned_streaming(&self.pinned, net_req)
            .await
            .map_err(map_gap_net_error)?;
        let status = streaming.status.as_u16();
        let headers = streaming
            .headers
            .iter()
            .filter_map(|(k, v)| {
                v.to_str()
                    .ok()
                    .map(|v| (k.as_str().to_ascii_lowercase(), v.to_owned()))
            })
            .collect();
        let body: BodyStream = Box::pin(stream::unfold(Some(streaming), |state| async move {
            let mut streaming = state?;
            match streaming.next_chunk().await {
                Some(Ok(bytes)) => Some((Ok(bytes.to_vec()), Some(streaming))),
                None => None,
                Some(Err(err)) => Some((Err(map_gap_net_error(err)), None)),
            }
        }));
        Ok(HttpReply {
            status,
            headers,
            body,
        })
    }

    async fn delete(&self, headers: Vec<(String, String)>) -> Result<u16, McpError> {
        let net_req = NetHttpRequest::delete(self.url.as_str())
            .with_timeout(Duration::from_secs(5))
            .with_max_redirects(0);
        let net_req = apply_request_headers(net_req, headers, self.bearer.as_ref())?;
        let response = self
            .client
            .send_pinned(&self.pinned, net_req)
            .await
            .map_err(map_gap_net_error)?;
        Ok(response.status.as_u16())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use tokio_util::sync::CancellationToken;

    use super::super::VERSION_MODERN;
    use super::*;

    type ScriptedReply = (u16, Vec<(String, String)>, Vec<Vec<u8>>);

    /// Scripted client: answers each POST with the next scripted reply and records the requests.
    struct Script {
        replies: Mutex<Vec<ScriptedReply>>,
        seen: Mutex<Vec<HttpRequest>>,
    }

    impl Script {
        fn new(replies: Vec<ScriptedReply>) -> Self {
            Self {
                replies: Mutex::new(replies),
                seen: Mutex::new(Vec::new()),
            }
        }
    }

    impl HttpPost for Script {
        async fn post(&self, req: HttpRequest) -> Result<HttpReply, McpError> {
            self.seen.lock().expect("seen").push(req);
            let next = {
                let mut replies = self.replies.lock().expect("replies");
                if replies.is_empty() {
                    None
                } else {
                    Some(replies.remove(0))
                }
            };
            let Some((status, headers, chunks)) = next else {
                // Pending forever: models a stream the server never finishes.
                std::future::pending::<()>().await;
                return Err(McpError::Transport);
            };
            Ok(HttpReply {
                status,
                headers,
                body: Box::pin(stream::iter(chunks.into_iter().map(Ok))),
            })
        }
    }

    fn opts() -> CallOptions {
        CallOptions {
            timeout: Duration::from_secs(30),
            cancel: CancellationToken::new(),
        }
    }

    fn modern() -> HeaderHints {
        HeaderHints {
            protocol_version: Some(VERSION_MODERN.to_owned()),
            mcp_name: Some("t".to_owned()),
            session_id: None,
        }
    }

    // spec: CMP-010
    #[tokio::test(start_paused = true)]
    async fn outbound_http_modern_request_carries_the_routing_headers_and_decodes_a_json_body() {
        let client = Script::new(vec![(
            200,
            vec![],
            vec![br#"{"jsonrpc":"2.0","id":1,"result":{"ok":true}}"#.to_vec()],
        )]);
        let t = HttpTransport::new(client, 1 << 20);
        let reply = t
            .request("tools/call", json!({}), modern(), opts())
            .await
            .expect("reply");
        assert_eq!(reply.value, json!({"ok": true}));
        let seen = t.client.seen.lock().expect("seen");
        let h = |n: &str| header(&seen[0].headers, n);
        assert_eq!(h("mcp-method").as_deref(), Some("tools/call"));
        assert_eq!(h("mcp-name").as_deref(), Some("t"));
        assert_eq!(h("mcp-protocol-version").as_deref(), Some("2026-07-28"));
        assert_eq!(
            h("accept").as_deref(),
            Some("application/json, text/event-stream")
        );
        assert!(h("mcp-session-id").is_none());
    }

    // spec: CMP-010
    #[tokio::test(start_paused = true)]
    async fn outbound_http_sse_reply_split_across_chunks_with_noise_events_yields_the_matching_response()
     {
        let sse = "event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/message\"}\n\n: comment\n\nid: 5\ndata: {\"jsonrpc\":\"2.0\",\n data-ignored\ndata: \"id\":1,\"result\":{\"v\":1}}\r\n\r\n";
        // split into awkward 7-byte chunks
        let chunks: Vec<Vec<u8>> = sse.as_bytes().chunks(7).map(<[u8]>::to_vec).collect();
        let client = Script::new(vec![(
            200,
            vec![("content-type".to_owned(), "text/event-stream".to_owned())],
            chunks,
        )]);
        let t = HttpTransport::new(client, 1 << 20);
        let reply = t
            .request("tools/list", json!({}), modern(), opts())
            .await
            .expect("reply");
        assert_eq!(reply.value, json!({"v": 1}));
    }

    // spec: CMP-010
    #[tokio::test(start_paused = true)]
    async fn outbound_http_status_mapping_400_with_rpc_error_404_with_session_and_others() {
        let rpc400 =
            br#"{"jsonrpc":"2.0","id":1,"error":{"code":-32020,"message":"HeaderMismatch"}}"#
                .to_vec();
        let t = HttpTransport::new(Script::new(vec![(400, vec![], vec![rpc400])]), 1 << 20);
        assert!(matches!(
            t.request("m", json!({}), modern(), opts()).await,
            Err(McpError::Rpc { code: -32020, .. })
        ));
        let t = HttpTransport::new(
            Script::new(vec![(400, vec![], vec![b"<html>".to_vec()])]),
            1 << 20,
        );
        assert_eq!(
            t.request("m", json!({}), modern(), opts())
                .await
                .expect_err("400"),
            McpError::HttpStatus(400)
        );
        let legacy = HeaderHints {
            protocol_version: Some("2025-11-25".to_owned()),
            mcp_name: None,
            session_id: Some("S1".to_owned()),
        };
        let t = HttpTransport::new(Script::new(vec![(404, vec![], vec![])]), 1 << 20);
        assert_eq!(
            t.request("m", json!({}), legacy.clone(), opts())
                .await
                .expect_err("404"),
            McpError::SessionNotFound
        );
        {
            let seen = t.client.seen.lock().expect("seen");
            assert_eq!(
                header(&seen[0].headers, "mcp-session-id").as_deref(),
                Some("S1")
            );
            assert!(
                header(&seen[0].headers, "mcp-method").is_none(),
                "legacy requests carry no Mcp-Method"
            );
        }
        let t = HttpTransport::new(Script::new(vec![(503, vec![], vec![])]), 1 << 20);
        assert_eq!(
            t.request("m", json!({}), modern(), opts())
                .await
                .expect_err("503"),
            McpError::HttpStatus(503)
        );
    }

    // spec: CMP-010
    #[tokio::test(start_paused = true)]
    async fn outbound_http_oversized_bodies_events_and_wrong_ids_are_rejected() {
        let big = format!(
            r#"{{"jsonrpc":"2.0","id":1,"result":"{}"}}"#,
            "x".repeat(5_000)
        );
        let t = HttpTransport::new(
            Script::new(vec![(200, vec![], vec![big.into_bytes()])]),
            1_000,
        );
        assert_eq!(
            t.request("m", json!({}), modern(), opts())
                .await
                .expect_err("big"),
            McpError::FrameTooLarge
        );
        let wrong = br#"{"jsonrpc":"2.0","id":99,"result":{}}"#.to_vec();
        let t = HttpTransport::new(Script::new(vec![(200, vec![], vec![wrong])]), 1 << 20);
        assert!(matches!(
            t.request("m", json!({}), modern(), opts()).await,
            Err(McpError::Protocol(_))
        ));
        let endless = "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/message\"}\n\n"
            .repeat(MAX_SSE_EVENTS + 5);
        let t = HttpTransport::new(
            Script::new(vec![(200, vec![], vec![endless.into_bytes()])]),
            1 << 20,
        );
        assert_eq!(
            t.request("m", json!({}), modern(), opts())
                .await
                .expect_err("too many events"),
            McpError::Protocol("too many SSE events")
        );
        // the total byte cap (4 x the frame cap) stops a stream of many valid-sized events that never answers
        let chunky: Vec<Vec<u8>> = (0..20)
            .map(|_| format!("data: {{\"jsonrpc\":\"2.0\",\"method\":\"n\",\"params\":{{\"p\":\"{}\"}}}}\n\n", "x".repeat(600)).into_bytes())
            .collect();
        let t = HttpTransport::new(Script::new(vec![(200, vec![], chunky)]), 1_000);
        assert_eq!(
            t.request("m", json!({}), modern(), opts())
                .await
                .expect_err("total cap"),
            McpError::FrameTooLarge
        );
    }

    // spec: CMP-012
    #[tokio::test(start_paused = true)]
    async fn outbound_http_cancel_sends_nothing_on_the_modern_era_and_a_notification_on_the_legacy_era()
     {
        for (hints, expect_posts) in [
            (modern(), 1_usize),
            (
                HeaderHints {
                    protocol_version: Some("2025-11-25".to_owned()),
                    mcp_name: None,
                    session_id: Some("S".to_owned()),
                },
                2,
            ),
        ] {
            let t = std::sync::Arc::new(HttpTransport::new(Script::new(vec![]), 1 << 20));
            let cancel = CancellationToken::new();
            let o = CallOptions {
                timeout: Duration::from_secs(60),
                cancel: cancel.clone(),
            };
            let h = tokio::spawn({
                let t = std::sync::Arc::clone(&t);
                async move { t.request("tools/call", json!({}), hints, o).await }
            });
            tokio::time::sleep(Duration::from_millis(5)).await;
            cancel.cancel();
            assert_eq!(
                h.await.expect("join").expect_err("cancel"),
                McpError::Cancelled
            );
            let seen = t.client.seen.lock().expect("seen");
            assert_eq!(seen.len(), expect_posts, "posts recorded: {}", seen.len());
            if expect_posts == 2 {
                let note: Value = serde_json::from_slice(&seen[1].body).expect("json");
                assert_eq!(note["method"], json!("notifications/cancelled"));
            }
        }
    }

    // spec: CMP-010, INV-15, SEC-075
    #[test]
    fn outbound_reqwest_post_refuses_https_userinfo_and_cleartext_credentials() {
        assert_eq!(
            ReqwestPost::new("http://127.0.0.1:9/mcp", None, false)
                .expect_err("unallowed loopback"),
            HttpConfigError::EgressDenied
        );
        assert!(ReqwestPost::new("http://127.0.0.1:9/mcp", None, true).is_ok());
        assert_eq!(
            ReqwestPost::new("https://example.com/mcp", None, false).expect_err("tls"),
            HttpConfigError::TlsUnsupported
        );
        assert_eq!(
            ReqwestPost::new("ftp://example.com/mcp", None, false).expect_err("scheme"),
            HttpConfigError::UnsupportedScheme
        );
        assert_eq!(
            ReqwestPost::new("http://u:p@127.0.0.1/mcp", None, false).expect_err("userinfo"),
            HttpConfigError::MalformedUrl
        );
        let token = SecretString::new("tok".to_owned());
        assert_eq!(
            ReqwestPost::new("http://10.0.0.5/mcp", Some(token.clone()), false)
                .expect_err("cleartext"),
            HttpConfigError::InsecureCredentials
        );
        assert_eq!(
            ReqwestPost::new("http://10.0.0.5/mcp", Some(token.clone()), true)
                .expect_err("rfc1918 blocked without egress_allow"),
            HttpConfigError::EgressDenied
        );
        assert!(
            ReqwestPost::new_with_egress_allow(
                "http://10.0.0.5/mcp",
                Some(token.clone()),
                true,
                &["10.0.0.5".to_owned()],
            )
            .is_ok()
        );
        assert_eq!(
            ReqwestPost::new("http://localhost:3000/mcp", Some(token.clone()), false)
                .expect_err("unallowed localhost"),
            HttpConfigError::EgressDenied
        );
        assert!(ReqwestPost::new("http://localhost:3000/mcp", Some(token), true).is_ok());
        let dbg = format!(
            "{:?}",
            ReqwestPost::new(
                "http://127.0.0.1/mcp",
                Some(SecretString::new("CANARY-xyz".to_owned())),
                true
            )
            .expect("ok")
        );
        assert!(!dbg.contains("CANARY"));
    }
}
