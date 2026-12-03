//! Layer-0 outbound HTTP transport trait for cross-layer dependency inversion (`ARC-007`, `ADR-033 §3`).
//!
//! Layer-1 crates (such as `gap-store` for remote SurrealDB `/sql` endpoints) MUST NOT depend on
//! Layer-2 `gap-net` directly (`ARC-001`). Instead they accept an `Arc<dyn OutboundHttpTransport>`
//! declared here and implemented by `gap-net` (`GapNetHttpTransport`), enforcing `EgressGuard`,
//! DNS pinning, TLS, and response body caps without violating crate layering.

use std::fmt;
use std::time::Duration;

use thiserror::Error;

/// Default per-request wall-clock timeout used by [`OutboundHttpRequest::new`] (`30 s`).
pub const DEFAULT_OUTBOUND_HTTP_TIMEOUT: Duration = Duration::from_secs(30);

/// Outbound HTTP request dispatched through an [`OutboundHttpTransport`] (`ADR-033 §3`, `INV-15`).
///
/// [`fmt::Debug`] automatically masks sensitive header values (`Authorization`,
/// `Proxy-Authorization`, `Cookie`, and headers containing `token`/`key`/`secret`) so credentials
/// never leak into logs or error reports (`INV-15`).
#[derive(Clone, PartialEq, Eq)]
pub struct OutboundHttpRequest {
    /// HTTP method token (`"GET"`, `"POST"`, `"PUT"`, `"DELETE"`, ...).
    pub method: String,
    /// Full target URL (`https://...` or explicitly allow-listed local-dev `http://...`).
    pub url: String,
    /// Additional HTTP request headers as `(name, value)` pairs.
    pub headers: Vec<(String, String)>,
    /// Request body payload bytes.
    pub body: Vec<u8>,
    /// Per-request wall-clock timeout.
    pub timeout: Duration,
    /// Optional hard cap on response body bytes overriding the transport default.
    pub max_response_bytes: Option<usize>,
    /// Optional redirect hop cap (`Some(0)` denies redirects; capped by `SEC-075` at `<= 3`).
    pub max_redirects: Option<usize>,
}

impl OutboundHttpRequest {
    /// Creates a new outbound HTTP request with `method` and `url`.
    #[must_use]
    pub fn new(method: impl Into<String>, url: impl Into<String>) -> Self {
        Self {
            method: method.into(),
            url: url.into(),
            headers: Vec::new(),
            body: Vec::new(),
            timeout: DEFAULT_OUTBOUND_HTTP_TIMEOUT,
            max_response_bytes: None,
            max_redirects: None,
        }
    }

    /// Creates a `POST` request to `url` with `body`.
    #[must_use]
    pub fn post(url: impl Into<String>, body: Vec<u8>) -> Self {
        let mut req = Self::new("POST", url);
        req.body = body;
        req
    }

    /// Appends a header `(name, value)` pair.
    #[must_use]
    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }

    /// Sets the per-request wall-clock timeout.
    #[must_use]
    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Sets a per-request response body byte cap.
    #[must_use]
    pub const fn with_max_response_bytes(mut self, max_bytes: usize) -> Self {
        self.max_response_bytes = Some(max_bytes);
        self
    }

    /// Sets a per-request redirect hop limit (`0` denies all redirects).
    #[must_use]
    pub const fn with_max_redirects(mut self, max_redirects: usize) -> Self {
        self.max_redirects = Some(max_redirects);
        self
    }
}

fn is_sensitive_header_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower == "authorization"
        || lower == "proxy-authorization"
        || lower == "cookie"
        || lower.contains("token")
        || lower.contains("secret")
        || lower.contains("api-key")
        || lower.contains("apikey")
}

impl fmt::Debug for OutboundHttpRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted_headers: Vec<(&str, &str)> = self
            .headers
            .iter()
            .map(|(k, v)| {
                if is_sensitive_header_name(k) {
                    (k.as_str(), "***")
                } else {
                    (k.as_str(), v.as_str())
                }
            })
            .collect();
        f.debug_struct("OutboundHttpRequest")
            .field("method", &self.method)
            .field("url", &self.url)
            .field("headers", &redacted_headers)
            .field("body_len", &self.body.len())
            .field("timeout", &self.timeout)
            .field("max_response_bytes", &self.max_response_bytes)
            .field("max_redirects", &self.max_redirects)
            .finish()
    }
}

/// Bounded HTTP response returned by [`OutboundHttpTransport::send_blocking`] (`ADR-033 §3`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundHttpResponse {
    /// Terminal HTTP status code (e.g. `200`).
    pub status: u16,
    /// Lowercase response header `(name, value)` pairs.
    pub headers: Vec<(String, String)>,
    /// Bounded response payload bytes.
    pub body: Vec<u8>,
}

/// Typed error returned by [`OutboundHttpTransport::send_blocking`] (`ADR-033 §3`, `SEC-075`).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum OutboundHttpError {
    /// Outbound URL, DNS resolution, resolved IP, or redirect violated egress policy (`SEC-075`).
    #[error("outbound HTTP request denied by egress policy: {0}")]
    EgressDenied(String),
    /// Request method, URL, headers, or TLS configuration was invalid.
    #[error("invalid outbound HTTP configuration: {0}")]
    InvalidConfig(String),
    /// Pinned TCP dial or TLS/SPIFFE handshake failed.
    #[error("outbound HTTP connection failed: {0}")]
    Connect(String),
    /// Request connect, write, or response read exceeded its timeout.
    #[error("outbound HTTP request timed out: {0}")]
    Timeout(String),
    /// Response body exceeded the configured hard byte cap.
    #[error("outbound HTTP response body exceeded cap of {max_bytes} bytes")]
    BodyTooLarge {
        /// Configured byte cap.
        max_bytes: usize,
    },
    /// HTTP 3xx redirect was refused by redirect policy.
    #[error("outbound HTTP redirect (status {status}) denied")]
    RedirectDenied {
        /// HTTP 3xx status code.
        status: u16,
    },
    /// HTTP/1.1 or HTTP/2 framing/protocol error.
    #[error("outbound HTTP protocol error: {0}")]
    Protocol(String),
    /// Underlying runtime or I/O failure.
    #[error("outbound HTTP I/O error: {0}")]
    Io(String),
}

/// Blocking outbound HTTP transport contract injected into L1 crates (e.g. `gap-store`) by L2+
/// (`gap-net` / `gap-server`) per `ARC-007` and `ADR-033 §3`.
pub trait OutboundHttpTransport: Send + Sync + fmt::Debug {
    /// Executes `request` through the underlying `EgressGuard`-pinned HTTP client and returns the
    /// bounded [`OutboundHttpResponse`].
    ///
    /// # Errors
    ///
    /// Returns [`OutboundHttpError`] on egress denial, TLS/connect failure, timeout, body-cap
    /// overflow, disallowed redirect, or protocol error.
    fn send_blocking(
        &self,
        request: OutboundHttpRequest,
    ) -> Result<OutboundHttpResponse, OutboundHttpError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    // spec: INV-15, ARC-007
    #[test]
    fn inv_15_outbound_http_request_debug_redacts_sensitive_headers() {
        let req = OutboundHttpRequest::post("https://db.example.com/sql", b"INFO FOR DB;".to_vec())
            .with_header("Authorization", "Basic cm9vdDpzZWNyZXQ=")
            .with_header("X-Api-Key", "canary-key-123")
            .with_header("NS", "gap")
            .with_header("DB", "context");
        let dbg = format!("{req:?}");
        assert!(
            !dbg.contains("cm9vdDpzZWNyZXQ="),
            "leaked Basic auth: {dbg}"
        );
        assert!(!dbg.contains("canary-key-123"), "leaked API key: {dbg}");
        assert!(dbg.contains("***"));
        assert!(dbg.contains("gap"));
    }
}
