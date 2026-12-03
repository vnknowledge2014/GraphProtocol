//! Upstream HTTP transport trait and `reqwest`-backed `HttpUpstream` (`CMP-033`).

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::Duration;

use axum::http::header::{ACCEPT, ACCEPT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE, HOST};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use gap_sec::egress::{
    AllowRule, CidrBlock, EgressGuard, EgressHttpAdapter, EgressPolicy, PinnedEndpoint,
};
use serde_json::{Value, json};
use thiserror::Error;

use crate::auth::{ValidatedBaseUrl, encode_base64};

/// Default hard cap on upstream HTTP response body bytes in [`HttpUpstream`] (`16 MiB`, `CMP-033`).
///
/// Deliberately larger than `Limits.max_response_bytes` (`4 MiB`) so row-level NGC truncation (`NGC-027`)
/// operates on decoded arrays while `HttpUpstream` bounds raw wire memory.
pub const DEFAULT_MAX_UPSTREAM_BODY_BYTES: usize = 16 * 1024 * 1024;

/// Outbound `GET` request sent to an [`Upstream`] (`CMP-030`, `CMP-033`).
#[derive(Debug, Clone)]
pub struct UpstreamRequest {
    /// Relative path and optional `?query` (always begins with `'/'`).
    pub path_and_query: String,
    /// Outbound HTTP headers (may carry sensitive [`HeaderValue`]s).
    pub headers: Vec<(HeaderName, HeaderValue)>,
    /// Per-attempt timeout (`min(config.request_timeout, remaining_deadline)`).
    pub timeout: Duration,
}

/// Raw HTTP response returned by an [`Upstream`] (`CMP-033`).
#[derive(Debug, Clone)]
pub struct UpstreamResponse {
    /// HTTP status code.
    pub status: StatusCode,
    /// Response headers.
    pub headers: HeaderMap,
    /// Raw response body bytes, already bounded by `max_body_bytes`.
    pub body: Vec<u8>,
}

/// Transport-level failure from [`Upstream::send`] (`CMP-033`, `INV-15`).
///
/// Variants intentionally carry no upstream URLs or response bodies so secrets in query parameters
/// or hostile upstream text can never leak into [`gap_core::error::NgcErrorInfo`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum UpstreamError {
    /// TCP/connection establishment failed (eligible for bounded `GET` retry under `CMP-033`).
    #[error("upstream connection failed")]
    Connect,
    /// Attempt exceeded its per-request timeout / call deadline (`DEADLINE_EXCEEDED`).
    #[error("upstream request timed out")]
    Timeout,
    /// Response `Content-Length` or streamed chunks exceeded `max_body_bytes` (`UPSTREAM_ERROR`).
    #[error("upstream response body exceeds cap of {max_bytes} bytes")]
    BodyTooLarge {
        /// Configured hard byte cap.
        max_bytes: usize,
    },
    /// Other HTTP protocol or request framing failure (`UPSTREAM_ERROR`).
    #[error("upstream HTTP transport error")]
    Transport,
    /// Outbound HTTP target denied by [`EgressGuard`] SSRF / cleartext policy (`SEC-075`).
    #[error("outbound HTTP request denied by egress policy")]
    EgressDenied,
}

/// Failure when decoding a `2xx` [`UpstreamResponse`] payload (`CMP-033`).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PayloadDecodeError {
    /// Body exceeded `max_body_bytes`.
    #[error("upstream response body exceeds cap of {max_bytes} bytes")]
    BodyTooLarge {
        /// Configured hard byte cap.
        max_bytes: usize,
    },
    /// `Content-Type` was not `application/json` or `*/*+json` and `allow_binary` is `false`.
    #[error("upstream response Content-Type is not JSON")]
    UnsupportedContentType,
    /// Body claimed JSON `Content-Type` but was malformed or exceeded structural parse bounds.
    #[error("upstream JSON body could not be parsed")]
    InvalidJson,
}

/// Abstract HTTP `GET` transport (`CMP-033`).
///
/// `OpenApiConnector<U>` is generic over `U: Upstream` (no `dyn`), matching `gap-ngc-sdk`.
pub trait Upstream: Send + Sync + 'static {
    /// Executes one `GET` attempt and returns a bounded [`UpstreamResponse`].
    fn send(
        &self,
        req: UpstreamRequest,
    ) -> impl Future<Output = Result<UpstreamResponse, UpstreamError>> + Send;

    /// Executes an arbitrary HTTP method attempt with an optional JSON body (`FLOW-001`, `FLOW-011`).
    fn send_with_method(
        &self,
        method: &str,
        req: UpstreamRequest,
        body: Option<Vec<u8>>,
    ) -> impl Future<Output = Result<UpstreamResponse, UpstreamError>> + Send {
        let _ = (method, req, body);
        async { Err(UpstreamError::Transport) }
    }
}

impl<U: Upstream> Upstream for Arc<U> {
    fn send(
        &self,
        req: UpstreamRequest,
    ) -> impl Future<Output = Result<UpstreamResponse, UpstreamError>> + Send {
        (**self).send(req)
    }

    fn send_with_method(
        &self,
        method: &str,
        req: UpstreamRequest,
        body: Option<Vec<u8>>,
    ) -> impl Future<Output = Result<UpstreamResponse, UpstreamError>> + Send {
        (**self).send_with_method(method, req, body)
    }
}

fn map_reqwest_error(err: &reqwest::Error) -> UpstreamError {
    if err.is_timeout() {
        UpstreamError::Timeout
    } else if err.is_connect() {
        UpstreamError::Connect
    } else {
        UpstreamError::Transport
    }
}

/// Async chunk producer used by [`read_capped_chunks`] (`CMP-033`).
pub trait ChunkSource {
    /// Yields the next body chunk, or `Ok(None)` at EOF.
    fn next_chunk(&mut self)
    -> impl Future<Output = Result<Option<Vec<u8>>, UpstreamError>> + Send;
}

impl ChunkSource for reqwest::Response {
    async fn next_chunk(&mut self) -> Result<Option<Vec<u8>>, UpstreamError> {
        self.chunk()
            .await
            .map(|opt| opt.map(|bytes| bytes.to_vec()))
            .map_err(|e| map_reqwest_error(&e))
    }
}

impl<F, Fut> ChunkSource for F
where
    F: FnMut() -> Fut + Send,
    Fut: Future<Output = Result<Option<Vec<u8>>, UpstreamError>> + Send,
{
    fn next_chunk(
        &mut self,
    ) -> impl Future<Output = Result<Option<Vec<u8>>, UpstreamError>> + Send {
        (self)()
    }
}

/// Reads chunks from an async producer while enforcing both declared `content_length` and a
/// streaming byte cap, stopping immediately without polling further chunks once `max_body_bytes`
/// is exceeded (`CMP-033`).
pub async fn read_capped_chunks<S: ChunkSource>(
    declared_content_length: Option<u64>,
    max_body_bytes: usize,
    mut source: S,
) -> Result<Vec<u8>, UpstreamError> {
    let cap_u64 = u64::try_from(max_body_bytes).unwrap_or(u64::MAX);
    if let Some(len) = declared_content_length
        && len > cap_u64
    {
        return Err(UpstreamError::BodyTooLarge {
            max_bytes: max_body_bytes,
        });
    }

    let initial_cap = declared_content_length
        .and_then(|n| usize::try_from(n).ok())
        .map_or(0, |n| n.min(64 * 1024).min(max_body_bytes));
    let mut body = Vec::with_capacity(initial_cap);

    while let Some(chunk) = source.next_chunk().await? {
        if body.len().saturating_add(chunk.len()) > max_body_bytes {
            return Err(UpstreamError::BodyTooLarge {
                max_bytes: max_body_bytes,
            });
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

fn is_json_media_type(headers: &HeaderMap) -> bool {
    let Some(raw) = headers.get(CONTENT_TYPE).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let media = raw
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    media == "application/json" || (media.contains('/') && media.ends_with("+json"))
}

/// Validates `Content-Type` and decodes a `2xx` upstream body into JSON (`CMP-033`).
pub fn decode_2xx_payload(
    headers: &HeaderMap,
    body: &[u8],
    max_body_bytes: usize,
    allow_binary: bool,
) -> Result<Value, PayloadDecodeError> {
    if body.len() > max_body_bytes {
        return Err(PayloadDecodeError::BodyTooLarge {
            max_bytes: max_body_bytes,
        });
    }
    if is_json_media_type(headers) {
        return serde_json::from_slice(body).map_err(|_| PayloadDecodeError::InvalidJson);
    }
    if allow_binary {
        return Ok(json!({ "raw": encode_base64(body) }));
    }
    Err(PayloadDecodeError::UnsupportedContentType)
}

fn is_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
    }
}

fn is_loopback_cidr(cidr: CidrBlock) -> bool {
    match cidr {
        CidrBlock::V4 { network, prefix } => prefix >= 8 && Ipv4Addr::from(network).is_loopback(),
        CidrBlock::V6 { network, prefix } => {
            let addr = Ipv6Addr::from(network);
            (prefix == 128 && addr.is_loopback())
                || (prefix >= 104 && addr.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback()))
        }
    }
}

fn egress_allows_localhost(egress_allow: &[String]) -> bool {
    egress_allow.iter().any(|entry| {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            return false;
        }
        if trimmed
            .trim_end_matches('.')
            .eq_ignore_ascii_case("localhost")
        {
            return true;
        }
        matches!(AllowRule::parse(trimmed), Ok(AllowRule::Cidr(cidr)) if is_loopback_cidr(cidr))
    })
}

fn build_openapi_egress_policy(
    base_url: &ValidatedBaseUrl,
    allow_insecure_upstream: bool,
    egress_allow: &[String],
) -> Result<EgressPolicy, UpstreamError> {
    let mut policy = EgressPolicy::default();
    if allow_insecure_upstream && let Some(host_str) = base_url.as_url().host_str() {
        let trimmed = host_str.trim_start_matches('[').trim_end_matches(']');
        let normalized = trimmed.trim_end_matches('.').to_ascii_lowercase();
        if !normalized.is_empty() {
            policy.allow_insecure_http_hosts.push(normalized.clone());
            let is_loopback = normalized.parse::<IpAddr>().is_ok_and(is_loopback_ip);
            if is_loopback {
                if let Ok(rule) = AllowRule::parse("127.0.0.0/8") {
                    policy.allow_rules.push(rule);
                }
                if let Ok(rule) = AllowRule::parse("::1/128") {
                    policy.allow_rules.push(rule);
                }
            } else if normalized == "localhost" {
                policy
                    .allow_rules
                    .push(AllowRule::Host("localhost".to_owned()));
            }
        }
    }
    for entry in egress_allow {
        policy
            .add_allow_entry(entry)
            .map_err(|_| UpstreamError::EgressDenied)?;
    }
    Ok(policy)
}

fn pin_openapi_url(
    adapter: &EgressHttpAdapter,
    url: &str,
    require_loopback_for_localhost: bool,
) -> Result<PinnedEndpoint, UpstreamError> {
    let pinned = adapter
        .prepare_request(url)
        .map_err(|_| UpstreamError::EgressDenied)?;
    if require_loopback_for_localhost
        && pinned.tls_sni_host == "localhost"
        && pinned.pinned_addrs.iter().any(|a| !is_loopback_ip(a.ip()))
    {
        return Err(UpstreamError::EgressDenied);
    }
    Ok(pinned)
}

/// `reqwest`-backed HTTP/1.1 upstream transport protected by [`EgressGuard`] (`CMP-033`, `SEC-075`).
#[derive(Debug, Clone)]
pub struct HttpUpstream {
    client: reqwest::Client,
    base_url: ValidatedBaseUrl,
    max_body_bytes: usize,
    allow_binary: bool,
    egress_adapter: EgressHttpAdapter,
    require_loopback_for_localhost: bool,
}

impl HttpUpstream {
    /// Builds a redirect-disabled (`Policy::none()`), proxy-disabled, fail-closed `EgressGuard`-enforced
    /// `HttpUpstream` (`CMP-033`, `SEC-075`).
    pub fn new(
        base_url: ValidatedBaseUrl,
        max_body_bytes: usize,
        allow_binary: bool,
    ) -> Result<Self, UpstreamError> {
        Self::new_with_egress(base_url, max_body_bytes, allow_binary, false, &[])
    }

    /// Builds an `EgressGuard`-enforced `HttpUpstream` with explicit `allow_insecure_upstream` and
    /// `egress.allow[]` policy overrides (`CMP-031`, `CMP-033`, `SEC-075`).
    pub fn new_with_egress(
        base_url: ValidatedBaseUrl,
        max_body_bytes: usize,
        allow_binary: bool,
        allow_insecure_upstream: bool,
        egress_allow: &[String],
    ) -> Result<Self, UpstreamError> {
        let policy = build_openapi_egress_policy(&base_url, allow_insecure_upstream, egress_allow)?;
        let require_loopback_for_localhost = !egress_allows_localhost(egress_allow);
        let egress_adapter = EgressHttpAdapter::new(EgressGuard::new(policy));
        let _ = pin_openapi_url(
            &egress_adapter,
            base_url.as_url().as_str(),
            require_loopback_for_localhost,
        )?;
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .build()
            .map_err(|_| UpstreamError::Transport)?;
        Ok(Self {
            client,
            base_url,
            max_body_bytes,
            allow_binary,
            egress_adapter,
            require_loopback_for_localhost,
        })
    }

    /// Borrows the locked [`ValidatedBaseUrl`].
    #[must_use]
    pub const fn base_url(&self) -> &ValidatedBaseUrl {
        &self.base_url
    }

    /// Configured hard body byte cap.
    #[must_use]
    pub const fn max_body_bytes(&self) -> usize {
        self.max_body_bytes
    }

    /// Whether non-JSON `2xx` bodies are wrapped as `{"raw": "<base64>"}`.
    #[must_use]
    pub const fn allow_binary(&self) -> bool {
        self.allow_binary
    }
}

impl Upstream for HttpUpstream {
    async fn send(&self, req: UpstreamRequest) -> Result<UpstreamResponse, UpstreamError> {
        self.send_with_method("GET", req, None).await
    }

    async fn send_with_method(
        &self,
        method: &str,
        req: UpstreamRequest,
        body: Option<Vec<u8>>,
    ) -> Result<UpstreamResponse, UpstreamError> {
        let target_url = self
            .base_url
            .join_relative(&req.path_and_query)
            .map_err(|_| UpstreamError::Transport)?;
        let pinned = pin_openapi_url(
            &self.egress_adapter,
            target_url.as_str(),
            self.require_loopback_for_localhost,
        )?;
        let pinned_target = format!("http://{}{}", pinned.primary_addr(), pinned.path_and_query);

        let http_method =
            reqwest::Method::from_bytes(method.as_bytes()).map_err(|_| UpstreamError::Transport)?;
        let mut builder = self
            .client
            .request(http_method, &pinned_target)
            .timeout(req.timeout);
        if let Ok(host_hdr) = HeaderValue::from_str(&pinned.host_header) {
            builder = builder.header(HOST, host_hdr);
        }
        let mut has_accept = false;
        let mut has_content_type = false;
        for (name, val) in req.headers {
            // Never send `Accept-Encoding` (`reqwest` has compression off in v0) or override pinned `Host`.
            if name == ACCEPT_ENCODING || name == HOST {
                continue;
            }
            if name == ACCEPT {
                has_accept = true;
            }
            if name == axum::http::header::CONTENT_TYPE {
                has_content_type = true;
            }
            builder = builder.header(name, val);
        }
        if !has_accept && !self.allow_binary {
            builder = builder.header(ACCEPT, HeaderValue::from_static("application/json"));
        }
        if let Some(bytes) = body {
            if !has_content_type {
                builder = builder.header(
                    axum::http::header::CONTENT_TYPE,
                    HeaderValue::from_static("application/json"),
                );
            }
            builder = builder.body(bytes);
        }

        let response = builder.send().await.map_err(|e| map_reqwest_error(&e))?;
        let status = response.status();
        let headers = response.headers().clone();

        let header_cl = headers
            .get(CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<u64>().ok());
        let declared_len = response.content_length().or(header_cl);

        let body = read_capped_chunks(declared_len, self.max_body_bytes, response).await?;

        Ok(UpstreamResponse {
            status,
            headers,
            body,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use serde_json::json;

    use super::*;
    use crate::fixture::{FixtureService, router};

    // spec: CMP-033
    #[tokio::test]
    async fn streaming_body_cap_stops_early_on_content_length_and_mid_stream_chunks() {
        let pulls = AtomicUsize::new(0);
        // Declared Content-Length equal to cap succeeds; +1 fails BEFORE pulling even chunk 0.
        let exact_cl = read_capped_chunks(Some(1024), 1024, || async {
            let prev = pulls.fetch_add(1, Ordering::SeqCst);
            if prev == 0 {
                Ok(Some(vec![b'a'; 1024]))
            } else {
                Ok(None)
            }
        })
        .await
        .expect("exact Content-Length must succeed");
        assert_eq!(exact_cl.len(), 1024);
        pulls.store(0, Ordering::SeqCst);

        let err = read_capped_chunks(Some(1025), 1024, || async {
            pulls.fetch_add(1, Ordering::SeqCst);
            Ok(Some(vec![b'a'; 10]))
        })
        .await
        .expect_err("over Content-Length must fail");
        assert_eq!(err, UpstreamError::BodyTooLarge { max_bytes: 1024 });
        assert_eq!(pulls.load(Ordering::SeqCst), 0, "must not read body");

        // Exact streaming boundary (`10` bytes with `max_body_bytes = 10`) succeeds; `11` bytes fails immediately.
        let exact_stream_idx = AtomicUsize::new(0);
        let exact_stream = read_capped_chunks(None, 10, || async {
            let idx = exact_stream_idx.fetch_add(1, Ordering::SeqCst);
            match idx {
                0 => Ok(Some(vec![b'x'; 6])),
                1 => Ok(Some(vec![b'y'; 4])),
                _ => Ok(None),
            }
        })
        .await
        .expect("exact streaming cap must succeed");
        assert_eq!(exact_stream.len(), 10);

        // Chunked response without Content-Length: stops as soon as chunk crosses cap and never polls remaining chunks.
        let chunk_idx = AtomicUsize::new(0);
        let err = read_capped_chunks(None, 10, || async {
            let idx = chunk_idx.fetch_add(1, Ordering::SeqCst);
            match idx {
                0 => Ok(Some(vec![b'x'; 6])),
                1 => Ok(Some(vec![b'y'; 5])),
                _ => panic!("must never poll after exceeding max_body_bytes"),
            }
        })
        .await
        .expect_err("chunked overflow must fail");
        assert_eq!(err, UpstreamError::BodyTooLarge { max_bytes: 10 });
        assert_eq!(chunk_idx.load(Ordering::SeqCst), 2);

        // Within cap succeeds and concatenates chunks.
        let ok_idx = AtomicUsize::new(0);
        let body = read_capped_chunks(Some(8), 10, || async {
            let idx = ok_idx.fetch_add(1, Ordering::SeqCst);
            match idx {
                0 => Ok(Some(b"abcd".to_vec())),
                1 => Ok(Some(b"efgh".to_vec())),
                _ => Ok(None),
            }
        })
        .await
        .expect("within cap");
        assert_eq!(body, b"abcdefgh");
    }

    // spec: CMP-033
    #[test]
    fn content_type_enforces_json_or_plus_json_and_supports_allow_binary_base64() {
        let mut json_hdr = HeaderMap::new();
        json_hdr.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/json; charset=utf-8"),
        );
        let val = decode_2xx_payload(&json_hdr, br#"{"ok":true}"#, 1024, false).expect("json");
        assert_eq!(val, json!({ "ok": true }));

        let mut vnd_hdr = HeaderMap::new();
        vnd_hdr.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/vnd.shop.v1+json"),
        );
        let val = decode_2xx_payload(&vnd_hdr, br#"[1,2]"#, 1024, false).expect("+json");
        assert_eq!(val, json!([1, 2]));

        let mut bin_hdr = HeaderMap::new();
        bin_hdr.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/octet-stream"),
        );
        assert_eq!(
            decode_2xx_payload(&bin_hdr, b"\x00\x01\x02", 1024, false),
            Err(PayloadDecodeError::UnsupportedContentType)
        );
        let wrapped =
            decode_2xx_payload(&bin_hdr, b"foobar", 1024, true).expect("allow_binary base64");
        assert_eq!(wrapped, json!({ "raw": "Zm9vYmFy" }));

        // Exact decode_2xx_payload cap boundary (`12` bytes ok, `13` bytes BodyTooLarge) and non-standard JSON media types rejected.
        assert!(decode_2xx_payload(&json_hdr, br#"{"ok":false}"#, 12, false).is_ok());
        assert_eq!(
            decode_2xx_payload(&json_hdr, br#"{"ok":false} "#, 12, false),
            Err(PayloadDecodeError::BodyTooLarge { max_bytes: 12 })
        );
        for bad_media in ["text/json", "application/jsonx", "+json"] {
            let mut bad_hdr = HeaderMap::new();
            bad_hdr.insert(
                CONTENT_TYPE,
                HeaderValue::from_str(bad_media).expect("hdr val"),
            );
            assert_eq!(
                decode_2xx_payload(&bad_hdr, br#"{"ok":true}"#, 1024, false),
                Err(PayloadDecodeError::UnsupportedContentType),
                "media={bad_media}"
            );
        }
    }

    // spec: CMP-033, NGC-091
    #[tokio::test]
    #[ignore = "needs loopback sockets"]
    async fn loopback_http_upstream_against_fixture_router_smoke() {
        let svc = Arc::new(FixtureService::new());
        let app = router(Arc::clone(&svc));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("local_addr");
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let base = ValidatedBaseUrl::parse(&format!("http://{addr}"), false, false).expect("base");
        let upstream =
            HttpUpstream::new_with_egress(base, DEFAULT_MAX_UPSTREAM_BODY_BYTES, false, true, &[])
                .expect("up");
        let resp = upstream
            .send(UpstreamRequest {
                path_and_query: "/customers/1".to_owned(),
                headers: Vec::new(),
                timeout: Duration::from_secs(5),
            })
            .await
            .expect("send /customers/1");
        assert_eq!(resp.status, StatusCode::OK);
        let decoded = decode_2xx_payload(&resp.headers, &resp.body, 65_536, false).expect("json");
        assert_eq!(decoded["id"], json!(1));
        let recorded = svc.recorded_requests();
        assert_eq!(recorded.len(), 1);
        assert!(
            !recorded[0]
                .headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("accept-encoding")),
            "HttpUpstream must never send Accept-Encoding"
        );

        // Verify `HttpUpstream` never follows HTTP 3xx redirects (`redirect::Policy::none()`).
        let mut redir_hdr = HeaderMap::new();
        redir_hdr.insert(
            reqwest::header::LOCATION,
            HeaderValue::from_str(&format!("http://{addr}/customers/2")).expect("loc"),
        );
        svc.push_scripted_response(UpstreamResponse {
            status: StatusCode::FOUND,
            headers: redir_hdr,
            body: Vec::new(),
        });
        let redir_resp = upstream
            .send(UpstreamRequest {
                path_and_query: "/customers/1".to_owned(),
                headers: Vec::new(),
                timeout: Duration::from_secs(5),
            })
            .await
            .expect("send 302");
        assert_eq!(redir_resp.status, StatusCode::FOUND);
        assert_eq!(svc.request_count(), 2, "must not follow 302 Location");
        server.abort();
    }

    // spec: CMP-030, CMP-033
    #[tokio::test]
    #[ignore = "needs loopback sockets"]
    async fn t10_loopback_accept_encoding_stripped_and_default_accept_respects_allow_binary() {
        use futures_util::StreamExt;
        use gap_ngc_sdk::connector::{CallScope, Connector};
        use gap_ngc_sdk::error::json_map_to_prost_struct;
        use gap_proto::ngc::v1::QueryRequest;

        use crate::auth::StaticCredentialSource;
        use crate::connector::{OpenApiConfig, OpenApiConnector};

        let svc = Arc::new(FixtureService::new());
        let app = router(Arc::clone(&svc));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("local_addr");
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let raw_doc = json!({
            "openapi": "3.1.0",
            "info": { "title": "AcceptHeaders", "version": "1.0.0" },
            "paths": {
                "/customers/{id}": {
                    "get": {
                        "operationId": "customer",
                        "parameters": [
                            { "name": "id", "in": "path", "required": true, "schema": { "type": "integer", "minimum": 1 } },
                            { "name": "Accept-Encoding", "in": "header", "required": false, "schema": { "type": "string" } }
                        ],
                        "responses": {
                            "200": {
                                "description": "ok",
                                "content": {
                                    "application/json": {
                                        "schema": { "type": "object", "properties": { "id": { "type": "integer" } } }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        });
        let doc_bytes = serde_json::to_vec(&raw_doc).expect("json");
        let args = json_map_to_prost_struct(
            json!({ "id": 1, "Accept-Encoding": "gzip, deflate, br" })
                .as_object()
                .expect("obj"),
        );

        // 1. `allow_binary = false` (`U06`, `U07`): `Accept-Encoding` is stripped and default
        //    `Accept: application/json` is sent.
        svc.clear_recorded();
        let conn_json = OpenApiConnector::new_http(
            &doc_bytes,
            OpenApiConfig {
                base_url: format!("http://{addr}"),
                allow_insecure_upstream: true,
                allow_binary: false,
                ..OpenApiConfig::default()
            },
            &StaticCredentialSource::new(),
        )
        .expect("build json connector");

        let mut s1 = conn_json
            .query(
                QueryRequest {
                    operation: "customer".to_owned(),
                    arguments: Some(args.clone()),
                    ..QueryRequest::default()
                },
                CallScope::for_test(tokio::time::Instant::now() + Duration::from_secs(5)),
            )
            .await
            .expect("query starts");
        while let Some(item) = s1.next().await {
            let _ = item.expect("item ok");
        }

        let rec_json = svc.recorded_requests();
        assert_eq!(rec_json.len(), 1);
        assert!(
            !rec_json[0]
                .headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("accept-encoding")),
            "Accept-Encoding declared by document must never be sent: {:?}",
            rec_json[0].headers
        );
        let accept_json: Vec<&str> = rec_json[0]
            .headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("accept"))
            .map(|(_, v)| v.as_str())
            .collect();
        assert_eq!(accept_json, vec!["application/json"]);

        // 2. `allow_binary = true` (`U07`): `Accept-Encoding` is still stripped, and
        //    `Accept: application/json` is NOT forced.
        svc.clear_recorded();
        let conn_bin = OpenApiConnector::new_http(
            &doc_bytes,
            OpenApiConfig {
                base_url: format!("http://{addr}"),
                allow_insecure_upstream: true,
                allow_binary: true,
                ..OpenApiConfig::default()
            },
            &StaticCredentialSource::new(),
        )
        .expect("build bin connector");

        let mut s2 = conn_bin
            .query(
                QueryRequest {
                    operation: "customer".to_owned(),
                    arguments: Some(args),
                    ..QueryRequest::default()
                },
                CallScope::for_test(tokio::time::Instant::now() + Duration::from_secs(5)),
            )
            .await
            .expect("query starts");
        while let Some(item) = s2.next().await {
            let _ = item.expect("item ok");
        }

        let rec_bin = svc.recorded_requests();
        assert_eq!(rec_bin.len(), 1);
        assert!(
            !rec_bin[0]
                .headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("accept-encoding")),
            "Accept-Encoding must never be sent when allow_binary=true: {:?}",
            rec_bin[0].headers
        );
        assert!(
            !rec_bin[0].headers.iter().any(|(k, v)| {
                k.eq_ignore_ascii_case("accept") && v.eq_ignore_ascii_case("application/json")
            }),
            "Accept: application/json must not be forced when allow_binary=true: {:?}",
            rec_bin[0].headers
        );

        // 3. Explicit `Accept` header on `UpstreamRequest` is preserved without appending a second
        //    default `Accept: application/json` (`!has_accept` guard in `U07`).
        svc.clear_recorded();
        let direct_up = HttpUpstream::new_with_egress(
            ValidatedBaseUrl::parse(&format!("http://{addr}"), false, false).expect("url"),
            DEFAULT_MAX_UPSTREAM_BODY_BYTES,
            false,
            true,
            &[],
        )
        .expect("build HttpUpstream");
        let _ = direct_up
            .send(UpstreamRequest {
                path_and_query: "/customers/1".to_owned(),
                headers: vec![(
                    ACCEPT,
                    HeaderValue::from_static("application/vnd.shop+json"),
                )],
                timeout: Duration::from_secs(5),
            })
            .await
            .expect("send explicit accept");
        let rec_custom = svc.recorded_requests();
        let accept_custom: Vec<&str> = rec_custom[0]
            .headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("accept"))
            .map(|(_, v)| v.as_str())
            .collect();
        assert_eq!(accept_custom, vec!["application/vnd.shop+json"]);

        server.abort();
    }

    // spec: SEC-075, CMP-031
    #[tokio::test]
    async fn openapi_http_upstream_blocks_metadata_and_disallowed_loopback_with_zero_tcp_connects()
    {
        use std::sync::atomic::{AtomicUsize, Ordering};

        use crate::auth::StaticCredentialSource;
        use crate::connector::{OpenApiConfig, OpenApiConnector};

        let raw_doc = json!({
            "openapi": "3.1.0",
            "info": { "title": "SsrfTest", "version": "1.0.0" },
            "paths": {
                "/items": {
                    "get": {
                        "operationId": "items",
                        "responses": {
                            "200": {
                                "description": "ok",
                                "content": {
                                    "application/json": {
                                        "schema": { "type": "object", "properties": { "ok": { "type": "boolean" } } }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        });
        let doc_bytes = serde_json::to_vec(&raw_doc).expect("json");

        // 1. Metadata IP 169.254.169.254 MUST fail closed even when allow_insecure_upstream is false or true.
        for allow_insecure in [false, true] {
            let err = OpenApiConnector::new_http(
                &doc_bytes,
                OpenApiConfig {
                    base_url: "http://169.254.169.254".to_owned(),
                    allow_insecure_upstream: allow_insecure,
                    ..OpenApiConfig::default()
                },
                &StaticCredentialSource::new(),
            )
            .expect_err("169.254.169.254 must be blocked by EgressGuard");
            assert!(
                err.to_string().contains("egress policy"),
                "expected egress denial, got: {err}"
            );
        }

        // 2. Non-allowlisted loopback with allow_insecure_upstream = false MUST fail with 0 TCP connects.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("addr");
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_bg = Arc::clone(&hits);
        let accept_task = tokio::spawn(async move {
            while let Ok((_s, _)) = listener.accept().await {
                hits_bg.fetch_add(1, Ordering::SeqCst);
            }
        });

        let err_loop = OpenApiConnector::new_http(
            &doc_bytes,
            OpenApiConfig {
                base_url: format!("http://{addr}"),
                allow_insecure_upstream: false,
                ..OpenApiConfig::default()
            },
            &StaticCredentialSource::new(),
        )
        .expect_err("disallowed loopback must be rejected");
        assert!(err_loop.to_string().contains("egress policy"));

        let base = ValidatedBaseUrl::parse(&format!("http://{addr}"), false, false).expect("url");
        let err_up = HttpUpstream::new(base, DEFAULT_MAX_UPSTREAM_BODY_BYTES, false)
            .expect_err("HttpUpstream::new must block disallowed loopback");
        assert_eq!(err_up, UpstreamError::EgressDenied);

        tokio::task::yield_now().await;
        assert_eq!(
            hits.load(Ordering::SeqCst),
            0,
            "EgressGuard must block before any TCP accept()"
        );
        accept_task.abort();
    }

    // spec: SEC-075, CMP-031, CMP-033
    #[test]
    fn egress_allows_localhost_only_matches_localhost_or_loopback_cidr_and_sets_require_loopback() {
        assert!(egress_allows_localhost(&["localhost".to_owned()]));
        assert!(egress_allows_localhost(&[" LOCALHOST. ".to_owned()]));
        assert!(egress_allows_localhost(&["127.0.0.1".to_owned()]));
        assert!(egress_allows_localhost(&["127.0.0.0/8".to_owned()]));
        assert!(egress_allows_localhost(&["::1".to_owned()]));
        assert!(egress_allows_localhost(&["::1/128".to_owned()]));

        assert!(!egress_allows_localhost(&[]));
        assert!(!egress_allows_localhost(&["198.51.100.0/24".to_owned()]));
        assert!(!egress_allows_localhost(&["198.51.100.1".to_owned()]));
        assert!(!egress_allows_localhost(&["0.0.0.0/0".to_owned()]));
        assert!(!egress_allows_localhost(&["example.com".to_owned()]));

        let base =
            ValidatedBaseUrl::parse("http://localhost:8080", false, false).expect("localhost url");
        let up_localhost = HttpUpstream::new_with_egress(
            base.clone(),
            DEFAULT_MAX_UPSTREAM_BODY_BYTES,
            false,
            true,
            &["localhost".to_owned()],
        )
        .expect("localhost allowed");
        assert!(!up_localhost.require_loopback_for_localhost);

        let up_loopback = HttpUpstream::new_with_egress(
            base.clone(),
            DEFAULT_MAX_UPSTREAM_BODY_BYTES,
            false,
            true,
            &["127.0.0.1".to_owned()],
        )
        .expect("loopback allowed");
        assert!(!up_loopback.require_loopback_for_localhost);

        let up_unrelated = HttpUpstream::new_with_egress(
            base.clone(),
            DEFAULT_MAX_UPSTREAM_BODY_BYTES,
            false,
            true,
            &["198.51.100.0/24".to_owned()],
        )
        .expect("unrelated CIDR keeps require_loopback_for_localhost");
        assert!(up_unrelated.require_loopback_for_localhost);

        let up_empty =
            HttpUpstream::new_with_egress(base, DEFAULT_MAX_UPSTREAM_BODY_BYTES, false, true, &[])
                .expect("empty egress_allow keeps require_loopback_for_localhost");
        assert!(up_empty.require_loopback_for_localhost);
    }
}
