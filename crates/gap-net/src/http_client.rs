//! Unified `EgressGuard`-pinned `hyper` HTTP/1.1 & HTTP/2 client with `http_body_util::Limited`
//! response capping, strict redirect re-pinning, and bounded blocking bridge (`ADR-033`, `SEC-075`).

use std::time::Duration;

use bytes::{Bytes, BytesMut};
use gap_sec::crypto::base64_encode;
use gap_sec::egress::{
    DEFAULT_MAX_REDIRECTS as EGRESS_DEFAULT_MAX_REDIRECTS, DnsResolver, EgressError, EgressGuard,
    EgressPolicy, PinnedEndpoint, Scheme, StdDnsResolver, parse_target_url, resolve_redirect_url,
};
use http::header::{
    AUTHORIZATION, CONNECTION, CONTENT_LENGTH, CONTENT_TYPE, COOKIE, HOST, HeaderName, HeaderValue,
    LOCATION, PROXY_AUTHORIZATION,
};
use http::{HeaderMap, Method, Request, StatusCode, Version};
use http_body_util::{BodyExt as _, Full, LengthLimitError, Limited};
use hyper::body::Incoming;
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::task::JoinHandle;
use tokio::time::Instant;

use crate::error::GapNetError;
use crate::stream::connect_pinned_stream;
use crate::tls::TlsClientConfig;

/// Default maximum buffered or streamed HTTP response body bytes (`16 MiB`, `ADR-033`).
pub const DEFAULT_MAX_BODY_BYTES: usize = 16 * 1024 * 1024;

/// Default per-request wall-clock timeout (`30s`, `ADR-033`).
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Maximum HTTP redirects followed by default (`3`, `SEC-075`).
pub const DEFAULT_MAX_REDIRECTS: usize = EGRESS_DEFAULT_MAX_REDIRECTS;

/// Outbound HTTP request submitted to [`HttpClient::send`], [`HttpClient::send_streaming`], or
/// [`HttpClient::send_blocking`] (`ADR-033`, `SEC-075`).
#[derive(Debug, Clone)]
pub struct HttpRequest {
    /// HTTP method (`GET`, `POST`, `PUT`, `DELETE`, ...).
    pub method: Method,
    /// Full target URL (`https://...` or allow-listed local-dev `http://...`).
    pub url: String,
    /// Additional HTTP request headers (framing/hop-by-hop headers are stripped before sending).
    pub headers: HeaderMap,
    /// Optional request body payload bytes.
    pub body: Bytes,
    /// Optional per-request wall-clock timeout overriding the client default.
    pub timeout: Option<Duration>,
    /// Optional per-request response body cap overriding the client default.
    pub max_response_bytes: Option<usize>,
    /// Optional per-request redirect cap (`0` denies all redirects; clamped to `<= 3`).
    pub max_redirects: Option<usize>,
}

impl HttpRequest {
    /// Creates a request with an explicit [`Method`] and target `url`.
    #[must_use]
    pub fn new(method: Method, url: impl Into<String>) -> Self {
        Self {
            method,
            url: url.into(),
            headers: HeaderMap::new(),
            body: Bytes::new(),
            timeout: None,
            max_response_bytes: None,
            max_redirects: None,
        }
    }

    /// Creates a `GET` request to `url`.
    #[must_use]
    pub fn get(url: impl Into<String>) -> Self {
        Self::new(Method::GET, url)
    }

    /// Creates a `POST` request to `url` with `body`.
    #[must_use]
    pub fn post(url: impl Into<String>, body: impl Into<Bytes>) -> Self {
        let mut req = Self::new(Method::POST, url);
        req.body = body.into();
        req
    }

    /// Creates a `PUT` request to `url` with `body`.
    #[must_use]
    pub fn put(url: impl Into<String>, body: impl Into<Bytes>) -> Self {
        let mut req = Self::new(Method::PUT, url);
        req.body = body.into();
        req
    }

    /// Creates a `DELETE` request to `url`.
    #[must_use]
    pub fn delete(url: impl Into<String>) -> Self {
        Self::new(Method::DELETE, url)
    }

    /// Appends a typed HTTP header to this request.
    #[must_use]
    pub fn with_header(mut self, name: HeaderName, value: HeaderValue) -> Self {
        self.headers.append(name, value);
        self
    }

    /// Parses and appends a string HTTP header name/value pair.
    ///
    /// # Errors
    ///
    /// Returns [`GapNetError::InvalidConfig`] if `name` or `value` is not valid HTTP header syntax.
    pub fn with_header_str(mut self, name: &str, value: &str) -> Result<Self, GapNetError> {
        let hdr_name = HeaderName::from_bytes(name.as_bytes()).map_err(|err| {
            GapNetError::InvalidConfig(format!("invalid HTTP header name `{name}`: {err}"))
        })?;
        let hdr_val = HeaderValue::from_str(value).map_err(|err| {
            GapNetError::InvalidConfig(format!("invalid HTTP header value for `{name}`: {err}"))
        })?;
        self.headers.append(hdr_name, hdr_val);
        Ok(self)
    }

    /// Replaces the request header map.
    #[must_use]
    pub fn with_headers(mut self, headers: HeaderMap) -> Self {
        self.headers = headers;
        self
    }

    /// Sets `Authorization: Bearer <token>` on this request.
    ///
    /// # Errors
    ///
    /// Returns [`GapNetError::InvalidConfig`] if the bearer token cannot form a valid header value.
    pub fn with_bearer_token(mut self, token: &str) -> Result<Self, GapNetError> {
        let mut val = HeaderValue::from_str(&format!("Bearer {token}")).map_err(|_| {
            GapNetError::InvalidConfig("invalid characters in Bearer token header".to_owned())
        })?;
        val.set_sensitive(true);
        self.headers.insert(AUTHORIZATION, val);
        Ok(self)
    }

    /// Sets `Authorization: Basic <base64(user:pass)>` on this request.
    ///
    /// # Errors
    ///
    /// Returns [`GapNetError::InvalidConfig`] if the encoded credential cannot form a header value.
    pub fn with_basic_auth(mut self, username: &str, password: &str) -> Result<Self, GapNetError> {
        let encoded = base64_encode(format!("{username}:{password}").as_bytes());
        let mut val = HeaderValue::from_str(&format!("Basic {encoded}")).map_err(|_| {
            GapNetError::InvalidConfig("invalid characters in Basic auth header".to_owned())
        })?;
        val.set_sensitive(true);
        self.headers.insert(AUTHORIZATION, val);
        Ok(self)
    }

    /// Overrides the per-request wall-clock timeout.
    #[must_use]
    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    /// Overrides the maximum response body size in bytes.
    #[must_use]
    pub const fn with_max_response_bytes(mut self, max_bytes: usize) -> Self {
        self.max_response_bytes = Some(max_bytes);
        self
    }

    /// Overrides the redirect hop limit (`0` denies all redirects; clamped to `<= 3`).
    #[must_use]
    pub const fn with_max_redirects(mut self, max_redirects: usize) -> Self {
        self.max_redirects = Some(max_redirects);
        self
    }
}

/// Buffered HTTP response returned by [`HttpClient::send`] and [`HttpClient::send_blocking`].
#[derive(Debug, Clone)]
pub struct HttpResponse {
    /// Terminal HTTP status code.
    pub status: StatusCode,
    /// Terminal HTTP response headers.
    pub headers: HeaderMap,
    /// Bounded response payload bytes.
    pub body: Bytes,
    /// Final resolved URL after any permitted redirects.
    pub final_url: String,
    /// Negotiated HTTP protocol version (`HTTP/1.1` or `HTTP/2.0`).
    pub version: Version,
}

/// RAII handle aborting a spawned `hyper` connection driver task on drop (zero leaked tasks).
struct AbortOnDrop(JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Streaming HTTP response returned by [`HttpClient::send_streaming`], bounded by
/// [`http_body_util::Limited`] and a wall-clock deadline (`ADR-033`, `SEC-075`).
pub struct HttpStreamingResponse {
    /// Terminal HTTP status code.
    pub status: StatusCode,
    /// Terminal HTTP response headers.
    pub headers: HeaderMap,
    /// Final resolved URL after any permitted redirects.
    pub final_url: String,
    /// Negotiated HTTP protocol version (`HTTP/1.1` or `HTTP/2.0`).
    pub version: Version,
    body: Limited<Incoming>,
    max_bytes: usize,
    initial_oversized: bool,
    deadline: Instant,
    _conn_driver: AbortOnDrop,
}

impl std::fmt::Debug for HttpStreamingResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpStreamingResponse")
            .field("status", &self.status)
            .field("final_url", &self.final_url)
            .field("version", &self.version)
            .field("max_bytes", &self.max_bytes)
            .finish_non_exhaustive()
    }
}

impl HttpStreamingResponse {
    /// Reads the next data chunk from the response body, skipping HTTP trailers and enforcing
    /// both the [`http_body_util::Limited`] byte cap and wall-clock deadline.
    pub async fn next_chunk(&mut self) -> Option<Result<Bytes, GapNetError>> {
        if self.initial_oversized {
            self.initial_oversized = false;
            return Some(Err(GapNetError::BodyTooLarge {
                max_bytes: self.max_bytes,
            }));
        }
        loop {
            let remaining = self.deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Some(Err(GapNetError::Timeout(
                    "HTTP response body read timed out".to_owned(),
                )));
            }
            let frame_opt = match tokio::time::timeout(remaining, self.body.frame()).await {
                Ok(res) => res,
                Err(_) => {
                    return Some(Err(GapNetError::Timeout(
                        "HTTP response body read timed out".to_owned(),
                    )));
                }
            };
            match frame_opt {
                None => return None,
                Some(Ok(frame)) => {
                    if let Ok(data) = frame.into_data()
                        && !data.is_empty()
                    {
                        return Some(Ok(data));
                    }
                    // Trailer frame or empty data frame: keep polling until next data or EOF.
                }
                Some(Err(err)) => {
                    return Some(Err(classify_limited_body_error(err, self.max_bytes)));
                }
            }
        }
    }

    /// Collects the entire remaining body into [`Bytes`], bounded by [`http_body_util::Limited`]
    /// and the wall-clock deadline.
    ///
    /// # Errors
    ///
    /// Returns [`GapNetError::BodyTooLarge`], [`GapNetError::Timeout`], or [`GapNetError::Protocol`].
    pub async fn collect_bytes(mut self) -> Result<Bytes, GapNetError> {
        let mut buf = BytesMut::new();
        while let Some(chunk_res) = self.next_chunk().await {
            let chunk = chunk_res?;
            buf.extend_from_slice(&chunk);
        }
        Ok(buf.freeze())
    }
}

/// Unified `EgressGuard`-pinned `hyper` HTTP/1.1 & HTTP/2 client (`ADR-033`, `SEC-075`, `FED-008`).
#[derive(Debug, Clone)]
pub struct HttpClient<R: DnsResolver = StdDnsResolver> {
    guard: EgressGuard<R>,
    tls: Option<TlsClientConfig>,
    timeout: Duration,
    max_response_bytes: usize,
    max_redirects: usize,
    return_redirects: bool,
}

impl HttpClient<StdDnsResolver> {
    /// Creates an [`HttpClient`] enforcing `policy` via [`StdDnsResolver`].
    #[must_use]
    pub fn new(policy: EgressPolicy) -> Self {
        Self::with_resolver(policy, StdDnsResolver)
    }
}

impl<R: DnsResolver> HttpClient<R> {
    /// Creates an [`HttpClient`] enforcing `policy` with a custom [`DnsResolver`].
    #[must_use]
    pub fn with_resolver(policy: EgressPolicy, resolver: R) -> Self {
        let max_redirects = policy.max_redirects.min(DEFAULT_MAX_REDIRECTS);
        Self {
            guard: EgressGuard::with_resolver(policy, resolver),
            tls: None,
            timeout: DEFAULT_REQUEST_TIMEOUT,
            max_response_bytes: DEFAULT_MAX_BODY_BYTES,
            max_redirects,
            return_redirects: false,
        }
    }

    /// Attaches a [`TlsClientConfig`] for `https://` endpoints (including mTLS and in-handshake
    /// SPIFFE ID pinning).
    #[must_use]
    pub fn with_tls(mut self, tls: TlsClientConfig) -> Self {
        self.tls = Some(tls);
        self
    }

    /// Attaches an optional [`TlsClientConfig`].
    #[must_use]
    pub fn with_optional_tls(mut self, tls: Option<TlsClientConfig>) -> Self {
        self.tls = tls;
        self
    }

    /// Sets the default per-request wall-clock timeout.
    #[must_use]
    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Sets the default hard response body byte cap enforced via [`http_body_util::Limited`].
    #[must_use]
    pub const fn with_max_response_bytes(mut self, max_bytes: usize) -> Self {
        self.max_response_bytes = max_bytes;
        self
    }

    /// Sets the default redirect hop limit (`0` denies all redirects; clamped to `<= 3`).
    #[must_use]
    pub fn with_max_redirects(mut self, max_redirects: usize) -> Self {
        self.max_redirects = max_redirects.min(DEFAULT_MAX_REDIRECTS);
        self
    }

    /// When `true` and `max_redirects == 0`, returns HTTP `3xx` responses directly to the caller
    /// without following `Location` instead of failing with [`GapNetError::RedirectDenied`]
    /// (`SEC-075`, `CMP-010`, `CMP-033`).
    #[must_use]
    pub const fn with_return_redirects(mut self, return_redirects: bool) -> Self {
        self.return_redirects = return_redirects;
        self
    }

    /// Returns a reference to the underlying [`EgressGuard`].
    #[must_use]
    pub const fn guard(&self) -> &EgressGuard<R> {
        &self.guard
    }

    /// Returns the attached [`TlsClientConfig`], if any.
    #[must_use]
    pub const fn tls(&self) -> Option<&TlsClientConfig> {
        self.tls.as_ref()
    }

    fn effective_policy_max_redirects(&self) -> usize {
        if self.guard.policy().offline_lan_enabled() {
            0
        } else {
            self.guard.policy().max_redirects.min(DEFAULT_MAX_REDIRECTS)
        }
    }

    /// Executes `request` asynchronously, returning a streaming [`HttpStreamingResponse`] once the
    /// terminal response head (after any allowed redirects) has been received (`ADR-033`, `SEC-075`).
    ///
    /// # Errors
    ///
    /// Returns [`GapNetError`] on egress/SSRF denial, missing TLS config, TLS/SPIFFE failure,
    /// disallowed redirect, timeout, or HTTP framing error.
    pub async fn send_streaming(
        &self,
        request: HttpRequest,
    ) -> Result<HttpStreamingResponse, GapNetError> {
        let timeout = request.timeout.unwrap_or(self.timeout);
        if timeout.is_zero() {
            return Err(GapNetError::Timeout("HTTP request timed out".to_owned()));
        }
        let max_bytes = request
            .max_response_bytes
            .unwrap_or(self.max_response_bytes);
        let policy_cap = self.effective_policy_max_redirects();
        let max_redirects = request
            .max_redirects
            .unwrap_or(self.max_redirects)
            .min(policy_cap);
        let deadline = Instant::now().checked_add(timeout).ok_or_else(|| {
            GapNetError::InvalidConfig("HTTP request timeout overflows monotonic clock".to_owned())
        })?;

        let mut current_url = request.url;
        let mut current_method = request.method;
        let mut current_body = request.body;
        let mut current_headers = request.headers;
        let mut seen_https = false;

        for hop_idx in 0..=max_redirects {
            let parsed_pre = parse_target_url(&current_url).map_err(EgressError::InvalidUrl)?;
            if seen_https && parsed_pre.scheme == Scheme::Http {
                return Err(GapNetError::Egress(EgressError::SchemeDowngradeDenied {
                    location: current_url,
                }));
            }

            let pinned = self.guard.check_and_pin(&current_url)?;
            if pinned.scheme == Scheme::Https {
                seen_https = true;
            }

            let (resp, driver) = self
                .send_single_hop(
                    &pinned,
                    &current_method,
                    &current_headers,
                    current_body.clone(),
                    deadline,
                )
                .await?;

            let status = resp.status();
            if status.is_redirection() && !(max_redirects == 0 && self.return_redirects) {
                if max_redirects == 0 {
                    return Err(GapNetError::RedirectDenied {
                        status: status.as_u16(),
                    });
                }
                if hop_idx == max_redirects {
                    return Err(GapNetError::Egress(EgressError::TooManyRedirects {
                        limit: max_redirects,
                    }));
                }
                let Some(location_raw) = resp
                    .headers()
                    .get(LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .filter(|s| !s.is_empty())
                else {
                    return Err(GapNetError::RedirectDenied {
                        status: status.as_u16(),
                    });
                };

                let next_url = resolve_redirect_url(&parsed_pre, location_raw)
                    .map_err(EgressError::InvalidUrl)?;
                let next_parsed = parse_target_url(&next_url).map_err(EgressError::InvalidUrl)?;
                if seen_https && next_parsed.scheme == Scheme::Http {
                    return Err(GapNetError::Egress(EgressError::SchemeDowngradeDenied {
                        location: next_url,
                    }));
                }

                // Strip sensitive auth/cookie headers whenever a redirect crosses origin boundaries.
                let same_origin = pinned.scheme == next_parsed.scheme
                    && pinned.tls_sni_host == next_parsed.normalized_host
                    && pinned.port == next_parsed.port;
                // RFC 9110 §15.4: 303 (and 301/302 for POST) rewrite method to GET without body.
                let rewrite_to_get = status == StatusCode::SEE_OTHER
                    || ((status == StatusCode::MOVED_PERMANENTLY || status == StatusCode::FOUND)
                        && current_method == Method::POST);
                if !same_origin && !rewrite_to_get && !current_body.is_empty() {
                    return Err(GapNetError::RedirectDenied {
                        status: status.as_u16(),
                    });
                }
                if !same_origin {
                    strip_sensitive_redirect_headers(&mut current_headers);
                }

                if rewrite_to_get {
                    current_method = Method::GET;
                    current_body = Bytes::new();
                    current_headers.remove(CONTENT_TYPE);
                    current_headers.remove(CONTENT_LENGTH);
                }

                drop(resp);
                drop(driver);
                current_url = next_url;
                continue;
            }

            let version = resp.version();
            let (parts, incoming) = resp.into_parts();
            let initial_oversized = parts
                .headers
                .get(CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.trim().parse::<usize>().ok())
                .is_some_and(|cl| cl > max_bytes);

            return Ok(HttpStreamingResponse {
                status: parts.status,
                headers: parts.headers,
                final_url: current_url,
                version,
                body: Limited::new(incoming, max_bytes),
                max_bytes,
                initial_oversized,
                deadline,
                _conn_driver: driver,
            });
        }

        Err(GapNetError::Egress(EgressError::TooManyRedirects {
            limit: max_redirects,
        }))
    }

    /// Executes `request` asynchronously and collects the bounded response body into [`HttpResponse`].
    ///
    /// # Errors
    ///
    /// Returns [`GapNetError`] on egress denial, TLS/SPIFFE failure, body cap overflow, timeout, or
    /// HTTP protocol error.
    pub async fn send(&self, request: HttpRequest) -> Result<HttpResponse, GapNetError> {
        let streaming = self.send_streaming(request).await?;
        let status = streaming.status;
        let headers = streaming.headers.clone();
        let final_url = streaming.final_url.clone();
        let version = streaming.version;
        let body = streaming.collect_bytes().await?;
        Ok(HttpResponse {
            status,
            headers,
            body,
            final_url,
            version,
        })
    }

    /// Bounded synchronous bridge executing [`Self::send`] for blocking callers (e.g. RFC 8693 STS
    /// `TokenExchangeTransport` or `gap-store` sync transports) (`ADR-033`).
    ///
    /// Safe to invoke both outside any Tokio runtime and from inside an active Tokio runtime or
    /// `spawn_blocking` pool without panicking.
    ///
    /// # Errors
    ///
    /// Returns [`GapNetError`] on runtime creation failure or any error returned by [`Self::send`].
    pub fn send_blocking(&self, request: HttpRequest) -> Result<HttpResponse, GapNetError> {
        run_blocking_future(self.send(request))
    }

    /// Executes `request` asynchronously directly against a pre-validated, DNS-pinned
    /// [`PinnedEndpoint`] without performing a second DNS lookup (`ADR-033`, `SEC-075`, `SEC-076`).
    ///
    /// Never follows HTTP `3xx` redirects: returns [`GapNetError::RedirectDenied`] unless
    /// [`Self::with_return_redirects`] is enabled, in which case the raw `3xx` response is
    /// returned without dialing the `Location` target.
    ///
    /// # Errors
    ///
    /// Returns [`GapNetError`] on missing TLS config, TLS/SPIFFE failure, disallowed redirect,
    /// timeout, or HTTP framing error.
    pub async fn send_pinned_streaming(
        &self,
        pinned: &PinnedEndpoint,
        request: HttpRequest,
    ) -> Result<HttpStreamingResponse, GapNetError> {
        let timeout = request.timeout.unwrap_or(self.timeout);
        if timeout.is_zero() {
            return Err(GapNetError::Timeout("HTTP request timed out".to_owned()));
        }
        let max_bytes = request
            .max_response_bytes
            .unwrap_or(self.max_response_bytes);
        let deadline = Instant::now().checked_add(timeout).ok_or_else(|| {
            GapNetError::InvalidConfig("HTTP request timeout overflows monotonic clock".to_owned())
        })?;

        let (resp, driver) = self
            .send_single_hop(
                pinned,
                &request.method,
                &request.headers,
                request.body,
                deadline,
            )
            .await?;

        let status = resp.status();
        if status.is_redirection() && !self.return_redirects {
            return Err(GapNetError::RedirectDenied {
                status: status.as_u16(),
            });
        }

        let version = resp.version();
        let (parts, incoming) = resp.into_parts();
        let initial_oversized = parts
            .headers
            .get(CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<usize>().ok())
            .is_some_and(|cl| cl > max_bytes);

        let final_url = if request.url.is_empty() {
            let scheme = match pinned.scheme {
                Scheme::Http => "http",
                Scheme::Https => "https",
            };
            format!("{scheme}://{}{}", pinned.host_header, pinned.path_and_query)
        } else {
            request.url
        };

        Ok(HttpStreamingResponse {
            status: parts.status,
            headers: parts.headers,
            final_url,
            version,
            body: Limited::new(incoming, max_bytes),
            max_bytes,
            initial_oversized,
            deadline,
            _conn_driver: driver,
        })
    }

    /// Executes `request` asynchronously directly against a pre-validated [`PinnedEndpoint`] and
    /// collects the bounded response body into [`HttpResponse`] (`ADR-033`, `SEC-075`).
    ///
    /// # Errors
    ///
    /// Returns [`GapNetError`] on TLS/connect failure, disallowed redirect, body-cap overflow,
    /// timeout, or HTTP protocol error.
    pub async fn send_pinned(
        &self,
        pinned: &PinnedEndpoint,
        request: HttpRequest,
    ) -> Result<HttpResponse, GapNetError> {
        let streaming = self.send_pinned_streaming(pinned, request).await?;
        let status = streaming.status;
        let headers = streaming.headers.clone();
        let final_url = streaming.final_url.clone();
        let version = streaming.version;
        let body = streaming.collect_bytes().await?;
        Ok(HttpResponse {
            status,
            headers,
            body,
            final_url,
            version,
        })
    }

    /// Bounded synchronous bridge executing [`Self::send_pinned`] for blocking callers whose
    /// [`PinnedEndpoint`] was already resolved by an [`EgressGuard`] hook (`ADR-033`, `RTE-049`).
    ///
    /// # Errors
    ///
    /// Returns [`GapNetError`] on runtime creation failure or any error returned by
    /// [`Self::send_pinned`].
    pub fn send_pinned_blocking(
        &self,
        pinned: &PinnedEndpoint,
        request: HttpRequest,
    ) -> Result<HttpResponse, GapNetError> {
        run_blocking_future(self.send_pinned(pinned, request))
    }

    async fn send_single_hop(
        &self,
        pinned: &PinnedEndpoint,
        method: &Method,
        headers: &HeaderMap,
        body: Bytes,
        deadline: Instant,
    ) -> Result<(http::Response<Incoming>, AbortOnDrop), GapNetError> {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(GapNetError::Timeout("HTTP request timed out".to_owned()));
        }

        let stream = connect_pinned_stream(pinned, self.tls.as_ref(), remaining).await?;
        let use_h2 = stream.is_h2();
        let req = build_hyper_request(pinned, method, headers, body, use_h2)?;

        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(GapNetError::Timeout("HTTP handshake timed out".to_owned()));
        }

        if use_h2 {
            let (mut sender, conn) = tokio::time::timeout(
                remaining,
                hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream)),
            )
            .await
            .map_err(|_| GapNetError::Timeout("HTTP/2 handshake timed out".to_owned()))?
            .map_err(|err| GapNetError::Protocol(err.to_string()))?;

            let driver = AbortOnDrop(tokio::spawn(async move {
                if let Err(err) = conn.await {
                    tracing::debug!(%err, "gap-net HTTP/2 connection ended");
                }
            }));

            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(GapNetError::Timeout("HTTP/2 request timed out".to_owned()));
            }
            let resp = tokio::time::timeout(remaining, sender.send_request(req))
                .await
                .map_err(|_| GapNetError::Timeout("HTTP/2 request timed out".to_owned()))?
                .map_err(|err| GapNetError::Protocol(err.to_string()))?;
            Ok((resp, driver))
        } else {
            let (mut sender, conn) = tokio::time::timeout(
                remaining,
                hyper::client::conn::http1::handshake(TokioIo::new(stream)),
            )
            .await
            .map_err(|_| GapNetError::Timeout("HTTP/1.1 handshake timed out".to_owned()))?
            .map_err(|err| GapNetError::Protocol(err.to_string()))?;

            let driver = AbortOnDrop(tokio::spawn(async move {
                if let Err(err) = conn.await {
                    tracing::debug!(%err, "gap-net HTTP/1.1 connection ended");
                }
            }));

            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(GapNetError::Timeout(
                    "HTTP/1.1 request timed out".to_owned(),
                ));
            }
            let resp = tokio::time::timeout(remaining, sender.send_request(req))
                .await
                .map_err(|_| GapNetError::Timeout("HTTP/1.1 request timed out".to_owned()))?
                .map_err(|err| GapNetError::Protocol(err.to_string()))?;
            Ok((resp, driver))
        }
    }
}

fn run_blocking_future<F, T>(future: F) -> Result<T, GapNetError>
where
    F: std::future::Future<Output = Result<T, GapNetError>> + Send,
    T: Send,
{
    let run_on_local_rt = move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|err| {
                GapNetError::Io(format!("failed to build blocking tokio runtime: {err}"))
            })?;
        rt.block_on(future)
    };

    if tokio::runtime::Handle::try_current().is_err() {
        return run_on_local_rt();
    }

    std::thread::scope(|scope| {
        let handle = std::thread::Builder::new()
            .name("gap-net-blocking".to_owned())
            .spawn_scoped(scope, run_on_local_rt)
            .map_err(|err| {
                GapNetError::Io(format!("failed to spawn blocking bridge thread: {err}"))
            })?;
        handle.join().map_err(|_| {
            GapNetError::Io("gap-net blocking bridge thread terminated unexpectedly".to_owned())
        })?
    })
}

fn build_hyper_request(
    pinned: &PinnedEndpoint,
    method: &Method,
    headers: &HeaderMap,
    body: Bytes,
    use_h2: bool,
) -> Result<Request<Full<Bytes>>, GapNetError> {
    let uri = if use_h2 {
        let scheme = match pinned.scheme {
            Scheme::Http => "http",
            Scheme::Https => "https",
        };
        format!("{scheme}://{}{}", pinned.host_header, pinned.path_and_query)
    } else {
        pinned.path_and_query.clone()
    };

    let mut builder = Request::builder().method(method.clone()).uri(&uri);
    if !use_h2 {
        let host_val = HeaderValue::from_str(&pinned.host_header).map_err(|err| {
            GapNetError::InvalidConfig(format!(
                "invalid Host header `{}`: {err}",
                pinned.host_header
            ))
        })?;
        builder = builder
            .header(HOST, host_val)
            .header(CONNECTION, HeaderValue::from_static("close"));
    }

    for (name, value) in headers {
        if is_framing_or_hop_by_hop_header(name.as_str()) {
            continue;
        }
        builder = builder.header(name, value);
    }

    builder
        .body(Full::new(body))
        .map_err(|err| GapNetError::InvalidConfig(format!("failed to build HTTP request: {err}")))
}

fn is_framing_or_hop_by_hop_header(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "host"
            | "content-length"
            | "transfer-encoding"
            | "connection"
            | "keep-alive"
            | "proxy-connection"
            | "te"
            | "trailer"
            | "upgrade"
    )
}

fn is_sensitive_redirect_header_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.contains("auth")
        || lower.contains("cookie")
        || lower.contains("token")
        || lower.contains("api-key")
        || lower.contains("api_key")
        || lower.contains("apikey")
        || lower.contains("secret")
        || lower.contains("credential")
}

fn strip_sensitive_redirect_headers(headers: &mut HeaderMap) {
    headers.remove(AUTHORIZATION);
    headers.remove(PROXY_AUTHORIZATION);
    headers.remove(COOKIE);
    let keys_to_drop: Vec<HeaderName> = headers
        .iter()
        .filter(|(name, val)| {
            val.is_sensitive() || is_sensitive_redirect_header_name(name.as_str())
        })
        .map(|(name, _)| name.clone())
        .collect();
    for key in keys_to_drop {
        headers.remove(key);
    }
}

fn classify_limited_body_error(
    err: Box<dyn std::error::Error + Send + Sync>,
    max_bytes: usize,
) -> GapNetError {
    if err.is::<LengthLimitError>() {
        GapNetError::BodyTooLarge { max_bytes }
    } else {
        GapNetError::Protocol(err.to_string())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    // spec: SEC-075, INV-15
    #[test]
    fn strip_sensitive_redirect_headers_drops_sensitive_values_and_credential_names() {
        let mut headers = HeaderMap::new();
        headers.insert(AUTHORIZATION, HeaderValue::from_static("Bearer top-secret"));
        headers.insert(
            PROXY_AUTHORIZATION,
            HeaderValue::from_static("Basic dXNlcjpwYXNz"),
        );
        headers.insert(COOKIE, HeaderValue::from_static("sid=12345"));
        headers.insert("x-api-key", HeaderValue::from_static("k1"));
        headers.insert("x-api_key", HeaderValue::from_static("k2"));
        headers.insert("x-apikey", HeaderValue::from_static("k3"));
        headers.insert("x-access-token", HeaderValue::from_static("t1"));
        headers.insert("x-client-secret", HeaderValue::from_static("s1"));
        headers.insert("x-credential-id", HeaderValue::from_static("c1"));
        headers.insert("x-auth-provider", HeaderValue::from_static("p1"));

        let mut custom_sensitive = HeaderValue::from_static("opaque-value-marked-sensitive");
        custom_sensitive.set_sensitive(true);
        headers.insert("x-opaque-custom-header", custom_sensitive);

        headers.insert("accept", HeaderValue::from_static("application/json"));
        headers.insert("x-request-id", HeaderValue::from_static("req-42"));

        strip_sensitive_redirect_headers(&mut headers);

        for dropped in [
            "authorization",
            "proxy-authorization",
            "cookie",
            "x-api-key",
            "x-api_key",
            "x-apikey",
            "x-access-token",
            "x-client-secret",
            "x-credential-id",
            "x-auth-provider",
            "x-opaque-custom-header",
        ] {
            assert!(
                !headers.contains_key(dropped),
                "sensitive redirect header `{dropped}` must be stripped on cross-origin redirect"
            );
        }
        assert_eq!(headers.get("accept").unwrap(), "application/json");
        assert_eq!(headers.get("x-request-id").unwrap(), "req-42");
    }
}
