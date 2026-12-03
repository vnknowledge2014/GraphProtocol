//! `gap-net`-backed `EgressGuard`-pinned TCP & HTTP/1.1+HTTP/2 transport and `Vault` credential
//! resolution (`ADR-033`, `VEC-010`, `VEC-012`, `SEC-075`, `INV-15`).

use std::net::IpAddr;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use gap_core::config::SecretRef;
use gap_core::error::{NgcErrorCode, NgcErrorInfo};
use gap_net::{
    GapNetError, HttpClient, HttpRequest as NetHttpRequest, PinnedStream, TlsClientConfig,
    connect_pinned_stream,
};
use gap_ngc_sdk::connector::{CallScope, NgcResult};
use gap_sec::egress::{
    AllowRule, DnsResolver, EgressPolicy, PinnedEndpoint, Scheme, StdDnsResolver,
};
use gap_sec::vault::{Redactor, SecretString, Vault};
use http::Method;
use http::header::{ACCEPT, CONTENT_TYPE, RETRY_AFTER};
use serde_json::Value;
use tokio::net::TcpStream;
use tokio::time::Instant;

use crate::error::{map_http_status_error, sanitize_message, sanitize_upstream_error};

/// Supported HTTP methods for Qdrant/Chroma REST backends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpMethod {
    /// HTTP `GET`.
    Get,
    /// HTTP `POST`.
    Post,
    /// HTTP `PUT`.
    Put,
}

impl HttpMethod {
    const fn to_http_method(self) -> Method {
        match self {
            Self::Get => Method::GET,
            Self::Post => Method::POST,
            Self::Put => Method::PUT,
        }
    }
}

/// Parsed HTTP response returned by [`EgressTcpTransport`].
#[derive(Debug, Clone)]
pub struct HttpResponse {
    /// HTTP status code.
    pub status: u16,
    /// Retry delay parsed from `Retry-After` header (if present).
    pub retry_after_ms: Option<u32>,
    /// Decoded body bytes (bounded by `max_upstream_body_bytes`).
    pub body: Vec<u8>,
}

/// Parsed PostgreSQL DSN (`postgres://` or `postgresql://`) without embedded userinfo (`INV-15`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedPgDsn {
    /// Hostname or IP literal.
    pub host: String,
    /// Target TCP port (`5432` default).
    pub port: u16,
    /// Database name (`"postgres"` default).
    pub database: String,
    /// Username (`"postgres"` default).
    pub user: String,
    /// Whether TLS (`sslmode=require|verify-ca|verify-full`) is requested.
    pub require_tls: bool,
    /// Synthetic `http(s)://host:port/` URL passed into `EgressGuard::check_and_pin`.
    pub egress_url: String,
}

fn is_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
    }
}

/// Constructs an [`EgressPolicy`] for a vector backend endpoint (`VEC-010`, `SEC-075`, `ADR-033`).
///
/// Delegates directly to [`EgressPolicy::for_branch`] so loopback/local-dev HTTP opt-in never
/// implicitly allow-lists cloud metadata or arbitrary private ranges.
pub fn build_egress_policy(
    endpoint: &str,
    allow_insecure: bool,
    egress_allow: &[String],
) -> NgcResult<EgressPolicy> {
    EgressPolicy::for_branch(endpoint, allow_insecure, egress_allow)
        .map_err(|e| NgcErrorInfo::from(e.into_gap_error()))
}

/// Parses a `postgres://` or `postgresql://` DSN, forbidding embedded `user:pass@` credentials (`INV-15`).
pub fn parse_pg_dsn(dsn: &str) -> NgcResult<ParsedPgDsn> {
    if dsn.is_empty() || dsn.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            "PostgreSQL DSN contains whitespace or control characters",
        ));
    }
    let rest = dsn
        .strip_prefix("postgresql://")
        .or_else(|| dsn.strip_prefix("postgres://"))
        .ok_or_else(|| {
            NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "PostgreSQL endpoint must use postgres:// or postgresql:// scheme",
            )
        })?;
    let without_frag = rest.split('#').next().unwrap_or(rest);
    let (auth_and_path, query) = without_frag
        .split_once('?')
        .map_or((without_frag, ""), |(a, q)| (a, q));
    let (authority, path) = auth_and_path
        .split_once('/')
        .map_or((auth_and_path, ""), |(a, p)| (a, p));
    if authority.is_empty() || authority.contains('@') {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            "PostgreSQL DSN must contain a host and must not embed credentials (INV-15)",
        ));
    }

    let (host, port, host_for_url) = if let Some(after_open) = authority.strip_prefix('[') {
        let Some((v6, rem)) = after_open.split_once(']') else {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "malformed IPv6 host in PostgreSQL DSN",
            ));
        };
        let port = if let Some(p_str) = rem.strip_prefix(':') {
            p_str.parse::<u16>().map_err(|_| {
                NgcErrorInfo::new(NgcErrorCode::InvalidArgument, "invalid PostgreSQL port")
            })?
        } else if rem.is_empty() {
            5432
        } else {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "malformed authority in PostgreSQL DSN",
            ));
        };
        (v6.to_owned(), port, format!("[{v6}]"))
    } else if let Some((h, p_str)) = authority.split_once(':') {
        let port = p_str.parse::<u16>().map_err(|_| {
            NgcErrorInfo::new(NgcErrorCode::InvalidArgument, "invalid PostgreSQL port")
        })?;
        (h.to_owned(), port, h.to_owned())
    } else {
        (authority.to_owned(), 5432, authority.to_owned())
    };

    if host.is_empty() || port == 0 {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            "invalid host or port in PostgreSQL DSN",
        ));
    }

    let mut require_tls = false;
    let mut user = "postgres".to_owned();
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        if let Some((k, v)) = pair.split_once('=') {
            if k.eq_ignore_ascii_case("sslmode")
                && matches!(
                    v.to_ascii_lowercase().as_str(),
                    "require" | "verify-ca" | "verify-full"
                )
            {
                require_tls = true;
            } else if k.eq_ignore_ascii_case("user") && !v.is_empty() {
                user = v.to_owned();
            }
        }
    }

    let database = if path.trim().is_empty() {
        "postgres".to_owned()
    } else {
        path.trim_start_matches('/').to_owned()
    };

    let scheme = if require_tls { "https" } else { "http" };
    let egress_url = format!("{scheme}://{host_for_url}:{port}/");
    Ok(ParsedPgDsn {
        host,
        port,
        database,
        user,
        require_tls,
        egress_url,
    })
}

/// Resolves a credential reference from [`Vault`] and registers it with [`Redactor`] (`VEC-010`, `INV-15`).
pub fn resolve_vault_secret(
    secret_ref: &str,
    vault: &dyn Vault,
    redactor: &Redactor,
) -> NgcResult<SecretString> {
    let resolved = if secret_ref.contains("://") {
        let parsed = SecretRef::from_str(secret_ref).map_err(|_| {
            NgcErrorInfo::new(
                NgcErrorCode::Unauthenticated,
                "invalid secret reference for vector backend",
            )
        })?;
        match parsed {
            SecretRef::Vault { provider, name } => {
                let composite = format!("{provider}/{name}");
                vault
                    .get_secret(&composite)
                    .or_else(|_| vault.get_secret(&name))
            }
            SecretRef::Env { var } => vault
                .get_secret(&format!("env://{var}"))
                .or_else(|_| vault.get_secret(&var)),
            SecretRef::File { path } => vault.get_secret(&path),
        }
    } else {
        vault.get_secret(secret_ref)
    };

    let secret = resolved.map_err(|_| {
        NgcErrorInfo::new(
            NgcErrorCode::Unauthenticated,
            "vector backend credential could not be resolved from Vault",
        )
    })?;
    redactor.register_secret(&secret);
    Ok(secret)
}

/// Returns `true` if `egress_allow` explicitly grants `"localhost"` hostname access.
#[must_use]
pub fn egress_allows_localhost(egress_allow: &[String]) -> bool {
    egress_allow.iter().any(|e| {
        e.trim()
            .trim_end_matches('.')
            .eq_ignore_ascii_case("localhost")
    })
}

/// `gap-net`-backed `EgressGuard`-pinned TCP & bounded HTTP transport (`ADR-033`, `VEC-010`,
/// `VEC-012`, `SEC-075`).
pub struct EgressTcpTransport<R: DnsResolver = StdDnsResolver> {
    http_client: HttpClient<R>,
    redactor: Arc<Redactor>,
    endpoint_hint: String,
    request_timeout: Duration,
    max_upstream_body_bytes: usize,
    require_loopback_for_localhost: bool,
}

impl EgressTcpTransport<StdDnsResolver> {
    /// Creates an [`EgressTcpTransport`] using the standard OS DNS resolver.
    #[must_use]
    pub fn new(
        policy: EgressPolicy,
        redactor: Arc<Redactor>,
        endpoint_hint: impl Into<String>,
        request_timeout: Duration,
        max_upstream_body_bytes: usize,
    ) -> Self {
        Self::with_resolver(
            policy,
            StdDnsResolver,
            redactor,
            endpoint_hint,
            request_timeout,
            max_upstream_body_bytes,
        )
    }
}

impl<R: DnsResolver> EgressTcpTransport<R> {
    /// Creates an [`EgressTcpTransport`] with a custom [`DnsResolver`] (e.g. [`gap_sec::egress::SequenceResolver`]).
    #[must_use]
    pub fn with_resolver(
        policy: EgressPolicy,
        resolver: R,
        redactor: Arc<Redactor>,
        endpoint_hint: impl Into<String>,
        request_timeout: Duration,
        max_upstream_body_bytes: usize,
    ) -> Self {
        let http_client = HttpClient::with_resolver(policy, resolver)
            .with_timeout(request_timeout)
            .with_max_response_bytes(max_upstream_body_bytes)
            .with_max_redirects(0);
        Self {
            http_client,
            redactor,
            endpoint_hint: endpoint_hint.into(),
            request_timeout,
            max_upstream_body_bytes,
            require_loopback_for_localhost: true,
        }
    }

    /// Attaches a [`TlsClientConfig`] enabling `https://` vector backend connections (`ADR-033`).
    #[must_use]
    pub fn with_tls(mut self, tls: TlsClientConfig) -> Self {
        self.http_client = self.http_client.with_tls(tls);
        self
    }

    /// Configures whether `"localhost"` is allowed to resolve to non-loopback IPs when explicitly
    /// listed in `egress_allow` (`VEC-010`). Defaults to `false` (loopback-only for `"localhost"`).
    #[must_use]
    pub const fn with_explicit_localhost_override(mut self, allow_non_loopback: bool) -> Self {
        self.require_loopback_for_localhost = !allow_non_loopback;
        self
    }

    /// Returns a reference to the [`Redactor`] protecting error messages and logs.
    #[must_use]
    pub fn redactor(&self) -> &Arc<Redactor> {
        &self.redactor
    }

    /// Returns the redacted endpoint hint string for error sanitization.
    #[must_use]
    pub fn endpoint_hint(&self) -> &str {
        &self.endpoint_hint
    }

    fn ip_allowed_by_cidr_rule(&self, ip: IpAddr) -> bool {
        self.http_client
            .guard()
            .policy()
            .allow_rules
            .iter()
            .any(|rule| matches!(rule, AllowRule::Cidr(cidr) if cidr.contains(ip)))
    }

    /// Validates `url` through [`gap_sec::egress::EgressGuard::check_and_pin`] without performing
    /// any secondary DNS lookup.
    ///
    /// Also ensures `"localhost"` only resolves to loopback addresses (or explicit CIDR rules)
    /// unless `"localhost"` was explicitly added to `egress_allow` (`VEC-010`).
    pub fn pin_url(&self, url: &str) -> NgcResult<PinnedEndpoint> {
        let pinned = self
            .http_client
            .guard()
            .check_and_pin(url)
            .map_err(|e| self.map_egress_error(e))?;
        if self.require_loopback_for_localhost && pinned.tls_sni_host == "localhost" {
            for addr in &pinned.pinned_addrs {
                if !is_loopback_ip(addr.ip()) && !self.ip_allowed_by_cidr_rule(addr.ip()) {
                    return Err(NgcErrorInfo::new(
                        NgcErrorCode::PermissionDenied,
                        "egress blocked `localhost` resolved to non-loopback address",
                    ));
                }
            }
        }
        Ok(pinned)
    }

    /// Connects a pinned [`TcpStream`] strictly to `pinned.pinned_addrs` via `gap-net` within
    /// `scope` cancel/deadline (`ADR-033`, `INV-12`, `SEC-075`).
    pub async fn connect_pinned(
        &self,
        pinned: &PinnedEndpoint,
        scope: &CallScope,
    ) -> NgcResult<TcpStream> {
        if scope.cancel.is_cancelled() {
            return Err(NgcErrorInfo::new(NgcErrorCode::Cancelled, "call cancelled"));
        }
        let op_deadline = Instant::now() + self.request_timeout;
        let deadline = scope.deadline.min(op_deadline);
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::DeadlineExceeded,
                "call deadline exceeded",
            ));
        }

        tokio::select! {
            biased;
            () = scope.cancel.cancelled() => {
                Err(NgcErrorInfo::new(NgcErrorCode::Cancelled, "call cancelled"))
            }
            res = connect_pinned_stream(pinned, None, remaining) => {
                match res {
                    Ok(PinnedStream::Plain(stream)) => Ok(stream),
                    Ok(PinnedStream::Tls(_)) => Err(NgcErrorInfo::new(
                        NgcErrorCode::FailedPrecondition,
                        "plain TCP stream expected for non-TLS vector backend",
                    )),
                    Err(GapNetError::Timeout(_)) => Err(NgcErrorInfo::new(
                        NgcErrorCode::DeadlineExceeded,
                        "upstream connection timed out",
                    )),
                    Err(GapNetError::MissingTlsConfig) => Err(NgcErrorInfo::new(
                        NgcErrorCode::FailedPrecondition,
                        "https:// vector endpoint requires configured TLS client config",
                    )),
                    Err(err) => Err(sanitize_upstream_error(
                        NgcErrorCode::Unavailable,
                        &format!("upstream connection failed: {err}"),
                        &self.redactor,
                        Some(&self.endpoint_hint),
                    )),
                }
            }
        }
    }

    /// Sends a bounded HTTP JSON request over `gap-net` (`hyper` + `tokio-rustls` +
    /// `http_body_util::Limited`), refusing redirects and stripping caller `authorization`
    /// metadata (`ADR-033`, `VEC-010`, `VEC-012`), returning `(result, upstream_calls)` (`0` on
    /// pre-network rejection or connect failure, `1` once HTTP exchange begins).
    pub async fn send_json_request_counted(
        &self,
        method: HttpMethod,
        full_url: &str,
        extra_headers: &[(String, String)],
        json_body: Option<&Value>,
        scope: &CallScope,
    ) -> (NgcResult<HttpResponse>, u32) {
        let pinned = match self.pin_url(full_url) {
            Ok(p) => p,
            Err(e) => return (Err(e), 0),
        };
        if pinned.scheme == Scheme::Https && self.http_client.tls().is_none() {
            return (
                Err(NgcErrorInfo::new(
                    NgcErrorCode::FailedPrecondition,
                    "https:// vector endpoint requires configured TLS client config",
                )),
                0,
            );
        }

        let body_bytes = match json_body {
            Some(val) => match serde_json::to_vec(val) {
                Ok(b) => b,
                Err(err) => {
                    return (
                        Err(NgcErrorInfo::new(
                            NgcErrorCode::InvalidArgument,
                            sanitize_message(
                                &err.to_string(),
                                &self.redactor,
                                Some(&self.endpoint_hint),
                            ),
                        )),
                        0,
                    );
                }
            },
            None => Vec::new(),
        };

        if scope.cancel.is_cancelled() {
            return (
                Err(NgcErrorInfo::new(NgcErrorCode::Cancelled, "call cancelled")),
                0,
            );
        }
        let deadline = scope.deadline.min(Instant::now() + self.request_timeout);
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return (
                Err(NgcErrorInfo::new(
                    NgcErrorCode::DeadlineExceeded,
                    "call deadline exceeded",
                )),
                0,
            );
        }

        let mut net_req = NetHttpRequest::new(method.to_http_method(), full_url)
            .with_header(ACCEPT, http::HeaderValue::from_static("application/json"))
            .with_timeout(remaining)
            .with_max_response_bytes(self.max_upstream_body_bytes)
            .with_max_redirects(0);
        net_req.body = Bytes::from(body_bytes);

        if !scope.traceparent.is_empty()
            && is_safe_header_val(&scope.traceparent)
            && let Ok(updated) = net_req
                .clone()
                .with_header_str("traceparent", &scope.traceparent)
        {
            net_req = updated;
        }
        if !scope.request_id.is_empty()
            && is_safe_header_val(&scope.request_id)
            && let Ok(updated) = net_req
                .clone()
                .with_header_str("x-request-id", &scope.request_id)
        {
            net_req = updated;
        }
        for (k, v) in extra_headers {
            if !is_safe_header_name(k) || !is_safe_header_val(v) {
                return (
                    Err(NgcErrorInfo::new(
                        NgcErrorCode::InvalidArgument,
                        "invalid outbound HTTP header",
                    )),
                    0,
                );
            }
            match net_req.with_header_str(k, v) {
                Ok(updated) => net_req = updated,
                Err(_) => {
                    return (
                        Err(NgcErrorInfo::new(
                            NgcErrorCode::InvalidArgument,
                            "invalid outbound HTTP header",
                        )),
                        0,
                    );
                }
            }
        }
        if json_body.is_some() {
            net_req = net_req.with_header(
                CONTENT_TYPE,
                http::HeaderValue::from_static("application/json"),
            );
        }

        let resp_res = tokio::select! {
            biased;
            () = scope.cancel.cancelled() => {
                return (
                    Err(NgcErrorInfo::new(NgcErrorCode::Cancelled, "call cancelled")),
                    0,
                );
            }
            res = self.http_client.send_pinned(&pinned, net_req) => res,
        };

        match resp_res {
            Ok(resp) => {
                let retry_after_ms = resp
                    .headers
                    .get(RETRY_AFTER)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.trim().parse::<u64>().ok())
                    .map(|secs| u32::try_from(secs.saturating_mul(1000)).unwrap_or(u32::MAX));
                (
                    Ok(HttpResponse {
                        status: resp.status.as_u16(),
                        retry_after_ms,
                        body: resp.body.to_vec(),
                    }),
                    1,
                )
            }
            Err(err) => self.map_net_error_counted(err),
        }
    }

    /// Sends a bounded HTTP JSON request over `gap-net`, refusing redirects and stripping caller
    /// `authorization` metadata (`ADR-033`, `VEC-010`, `VEC-012`).
    pub async fn send_json_request(
        &self,
        method: HttpMethod,
        full_url: &str,
        extra_headers: &[(String, String)],
        json_body: Option<&Value>,
        scope: &CallScope,
    ) -> NgcResult<HttpResponse> {
        self.send_json_request_counted(method, full_url, extra_headers, json_body, scope)
            .await
            .0
    }

    /// Sends a JSON HTTP request and parses a `2xx` JSON response, preserving `upstream_calls` on both `Ok` and `Err` (`NGC-026`).
    pub async fn send_json_expect_2xx_counted(
        &self,
        method: HttpMethod,
        full_url: &str,
        extra_headers: &[(String, String)],
        json_body: Option<&Value>,
        scope: &CallScope,
    ) -> (NgcResult<Value>, u32) {
        let (resp_res, calls) = self
            .send_json_request_counted(method, full_url, extra_headers, json_body, scope)
            .await;
        let resp = match resp_res {
            Ok(r) => r,
            Err(e) => return (Err(e), calls),
        };
        if !(200..300).contains(&resp.status) {
            let body_text = String::from_utf8_lossy(&resp.body);
            return (
                Err(map_http_status_error(
                    resp.status,
                    &body_text,
                    &self.redactor,
                    Some(&self.endpoint_hint),
                    resp.retry_after_ms,
                )),
                calls,
            );
        }
        if resp.body.is_empty() {
            return (Ok(Value::Null), calls);
        }
        let parsed = serde_json::from_slice(&resp.body).map_err(|err| {
            sanitize_upstream_error(
                NgcErrorCode::UpstreamError,
                &format!("invalid JSON response from vector backend: {err}"),
                &self.redactor,
                Some(&self.endpoint_hint),
            )
        });
        (parsed, calls)
    }

    /// Sends a JSON HTTP request and parses a `2xx` JSON response, mapping non-2xx via [`map_http_status_error`].
    pub async fn send_json_expect_2xx(
        &self,
        method: HttpMethod,
        full_url: &str,
        extra_headers: &[(String, String)],
        json_body: Option<&Value>,
        scope: &CallScope,
    ) -> NgcResult<Value> {
        self.send_json_expect_2xx_counted(method, full_url, extra_headers, json_body, scope)
            .await
            .0
    }

    fn map_egress_error(&self, err: gap_sec::egress::EgressError) -> NgcErrorInfo {
        let gap_err = err.into_gap_error();
        let info = NgcErrorInfo::from(gap_err);
        let msg = sanitize_message(info.message(), &self.redactor, Some(&self.endpoint_hint));
        NgcErrorInfo::new(info.code, msg)
    }

    fn map_net_error_counted(&self, err: GapNetError) -> (NgcResult<HttpResponse>, u32) {
        match err {
            GapNetError::Egress(e) => (Err(self.map_egress_error(e)), 0),
            GapNetError::MissingTlsConfig => (
                Err(NgcErrorInfo::new(
                    NgcErrorCode::FailedPrecondition,
                    "https:// vector endpoint requires configured TLS client config",
                )),
                0,
            ),
            GapNetError::InvalidConfig(msg) | GapNetError::InvalidSniHost { reason: msg, .. } => (
                Err(sanitize_upstream_error(
                    NgcErrorCode::InvalidArgument,
                    &msg,
                    &self.redactor,
                    Some(&self.endpoint_hint),
                )),
                0,
            ),
            GapNetError::Connect(msg) => (
                Err(sanitize_upstream_error(
                    NgcErrorCode::Unavailable,
                    &format!("upstream connection failed: {msg}"),
                    &self.redactor,
                    Some(&self.endpoint_hint),
                )),
                0,
            ),
            GapNetError::TlsHandshake(msg) | GapNetError::CertificateParse(msg) => (
                Err(sanitize_upstream_error(
                    NgcErrorCode::Unavailable,
                    &format!("upstream TLS handshake failed: {msg}"),
                    &self.redactor,
                    Some(&self.endpoint_hint),
                )),
                1,
            ),
            GapNetError::SpiffePinMismatch { expected } => (
                Err(sanitize_upstream_error(
                    NgcErrorCode::Unavailable,
                    &format!("peer certificate SPIFFE pin mismatch for `{expected}`"),
                    &self.redactor,
                    Some(&self.endpoint_hint),
                )),
                1,
            ),
            GapNetError::Timeout(msg) => (
                Err(NgcErrorInfo::new(
                    NgcErrorCode::DeadlineExceeded,
                    sanitize_message(&msg, &self.redactor, Some(&self.endpoint_hint)),
                )),
                1,
            ),
            GapNetError::Cancelled => (
                Err(NgcErrorInfo::new(NgcErrorCode::Cancelled, "call cancelled")),
                0,
            ),
            GapNetError::BodyTooLarge { max_bytes } => (
                Err(NgcErrorInfo::new(
                    NgcErrorCode::ResourceExhausted,
                    format!("upstream response body exceeds cap of {max_bytes} bytes"),
                )),
                1,
            ),
            GapNetError::RedirectDenied { .. } => (
                Err(NgcErrorInfo::new(
                    NgcErrorCode::PermissionDenied,
                    "outbound HTTP redirect denied by vector egress policy (SEC-075)",
                )),
                1,
            ),
            GapNetError::Protocol(msg) | GapNetError::Io(msg) => (
                Err(sanitize_upstream_error(
                    NgcErrorCode::UpstreamError,
                    &format!("upstream HTTP error: {msg}"),
                    &self.redactor,
                    Some(&self.endpoint_hint),
                )),
                1,
            ),
        }
    }
}

fn is_safe_header_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

fn is_safe_header_val(val: &str) -> bool {
    !val.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
}
