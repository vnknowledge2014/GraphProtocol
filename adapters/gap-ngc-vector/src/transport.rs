//! `EgressGuard`-pinned TCP & HTTP/1.1 transport and `Vault` credential resolution (`VEC-010`, `VEC-012`, `SEC-075`, `INV-15`).

use std::net::IpAddr;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use gap_core::config::SecretRef;
use gap_core::error::{NgcErrorCode, NgcErrorInfo};
use gap_ngc_sdk::connector::{CallScope, NgcResult};
use gap_sec::egress::{
    AllowRule, DnsResolver, EgressGuard, EgressPolicy, PinnedEndpoint, Scheme, StdDnsResolver,
};
use gap_sec::vault::{Redactor, SecretString, Vault};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{Instant, sleep_until};

use crate::error::{map_http_status_error, sanitize_message, sanitize_upstream_error};

const MAX_HEADER_BYTES: usize = 64 * 1024;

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
    const fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
            Self::Put => "PUT",
        }
    }
}

/// Parsed HTTP/1.1 response returned by [`EgressTcpTransport`].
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
        IpAddr::V6(v6) => v6.is_loopback(),
    }
}

fn extract_host_from_endpoint(endpoint: &str) -> Option<String> {
    let (_, rest) = endpoint.split_once("://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, r)| r);
    if let Some(after_open) = host_port.strip_prefix('[') {
        let (v6, _) = after_open.split_once(']')?;
        return Some(v6.to_ascii_lowercase());
    }
    let host = host_port.split(':').next()?;
    if host.is_empty() {
        None
    } else {
        Some(host.trim_end_matches('.').to_ascii_lowercase())
    }
}

/// Constructs an [`EgressPolicy`] for a vector backend endpoint (`VEC-010`, `SEC-075`).
///
/// When `allow_insecure` is `true`, cleartext `http://` is permitted for the endpoint host,
/// and loopback CIDRs (`127.0.0.0/8`, `::1/128`, plus `"localhost"` when the host is `"localhost"`)
/// are allowed — **never** blindly adding `AllowRule::Host` for arbitrary IPs such as `169.254.169.254`.
pub fn build_egress_policy(
    endpoint: &str,
    allow_insecure: bool,
    egress_allow: &[String],
) -> NgcResult<EgressPolicy> {
    let mut policy = EgressPolicy::default();
    if allow_insecure && let Some(host) = extract_host_from_endpoint(endpoint) {
        policy.allow_insecure_http_hosts.push(host.clone());
        let is_loopback = host.parse::<IpAddr>().map(is_loopback_ip).unwrap_or(false);
        if is_loopback {
            if let Ok(rule) = AllowRule::parse("127.0.0.0/8") {
                policy.allow_rules.push(rule);
            }
            if let Ok(rule) = AllowRule::parse("::1/128") {
                policy.allow_rules.push(rule);
            }
        } else if host == "localhost" {
            policy
                .allow_rules
                .push(AllowRule::Host("localhost".to_owned()));
        }
    }

    for entry in egress_allow {
        policy
            .add_allow_entry(entry)
            .map_err(|e| NgcErrorInfo::from(e.into_gap_error()))?;
    }
    Ok(policy)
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

/// `EgressGuard`-pinned TCP & bounded HTTP/1.1 transport (`VEC-010`, `VEC-012`, `SEC-075`).
pub struct EgressTcpTransport<R: DnsResolver = StdDnsResolver> {
    guard: EgressGuard<R>,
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
        Self {
            guard: EgressGuard::with_resolver(policy, resolver),
            redactor,
            endpoint_hint: endpoint_hint.into(),
            request_timeout,
            max_upstream_body_bytes,
            require_loopback_for_localhost: true,
        }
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
        self.guard
            .policy()
            .allow_rules
            .iter()
            .any(|rule| matches!(rule, AllowRule::Cidr(cidr) if cidr.contains(ip)))
    }

    /// Validates `url` through [`EgressGuard::check_and_pin`] without performing any secondary DNS lookup.
    ///
    /// Also ensures `"localhost"` only resolves to loopback addresses (or explicit CIDR rules)
    /// unless `"localhost"` was explicitly added to `egress_allow` (`VEC-010`).
    pub fn pin_url(&self, url: &str) -> NgcResult<PinnedEndpoint> {
        let pinned = self
            .guard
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

    /// Connects a [`TcpStream`] strictly to `pinned.pinned_addrs` within `scope` cancel/deadline (`INV-12`, `SEC-075`).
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
        if Instant::now() >= deadline {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::DeadlineExceeded,
                "call deadline exceeded",
            ));
        }

        let mut last_err = String::new();
        for addr in &pinned.pinned_addrs {
            tokio::select! {
                biased;
                () = scope.cancel.cancelled() => {
                    return Err(NgcErrorInfo::new(NgcErrorCode::Cancelled, "call cancelled"));
                }
                () = sleep_until(deadline) => {
                    return Err(NgcErrorInfo::new(
                        NgcErrorCode::DeadlineExceeded,
                        "upstream connection timed out",
                    ));
                }
                res = TcpStream::connect(addr) => {
                    match res {
                        Ok(stream) => return Ok(stream),
                        Err(err) => {
                            last_err = err.to_string();
                        }
                    }
                }
            }
        }
        Err(sanitize_upstream_error(
            NgcErrorCode::Unavailable,
            &format!("upstream connection failed: {last_err}"),
            &self.redactor,
            Some(&self.endpoint_hint),
        ))
    }

    /// Sends a bounded HTTP/1.1 JSON request over an `EgressGuard`-pinned [`TcpStream`],
    /// refusing redirects and stripping caller `authorization` metadata (`VEC-010`, `VEC-012`),
    /// returning `(result, upstream_calls)` (`0` on pre-network rejection, `1` once TCP connect succeeds and HTTP is transmitted).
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
        if pinned.scheme == Scheme::Https {
            return (
                Err(NgcErrorInfo::new(
                    NgcErrorCode::FailedPrecondition,
                    "https:// vector endpoint requires workspace TLS connector (tokio-rustls not enabled)",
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

        let mut req_buf = String::with_capacity(256 + body_bytes.len());
        req_buf.push_str(method.as_str());
        req_buf.push(' ');
        req_buf.push_str(&pinned.path_and_query);
        req_buf.push_str(" HTTP/1.1\r\nHost: ");
        req_buf.push_str(&pinned.host_header);
        req_buf.push_str("\r\nConnection: close\r\nAccept: application/json\r\n");
        if !scope.traceparent.is_empty() && is_safe_header_val(&scope.traceparent) {
            req_buf.push_str("traceparent: ");
            req_buf.push_str(&scope.traceparent);
            req_buf.push_str("\r\n");
        }
        if !scope.request_id.is_empty() && is_safe_header_val(&scope.request_id) {
            req_buf.push_str("x-request-id: ");
            req_buf.push_str(&scope.request_id);
            req_buf.push_str("\r\n");
        }
        for (k, v) in extra_headers {
            // Never forward caller-supplied authorization via extra_headers unless explicit Vault credential.
            if !is_safe_header_name(k) || !is_safe_header_val(v) {
                return (
                    Err(NgcErrorInfo::new(
                        NgcErrorCode::InvalidArgument,
                        "invalid outbound HTTP header",
                    )),
                    0,
                );
            }
            req_buf.push_str(k);
            req_buf.push_str(": ");
            req_buf.push_str(v);
            req_buf.push_str("\r\n");
        }
        if json_body.is_some() {
            req_buf.push_str("Content-Type: application/json\r\n");
            req_buf.push_str(&format!("Content-Length: {}\r\n", body_bytes.len()));
        }
        req_buf.push_str("\r\n");

        let mut stream = match self.connect_pinned(&pinned, scope).await {
            Ok(s) => s,
            Err(e) => return (Err(e), 0),
        };
        let deadline = scope.deadline.min(Instant::now() + self.request_timeout);

        if let Err(e) = write_all_scoped(
            &mut stream,
            req_buf.as_bytes(),
            scope,
            deadline,
            &self.redactor,
            &self.endpoint_hint,
        )
        .await
        {
            return (Err(e), 1);
        }
        if !body_bytes.is_empty()
            && let Err(e) = write_all_scoped(
                &mut stream,
                &body_bytes,
                scope,
                deadline,
                &self.redactor,
                &self.endpoint_hint,
            )
            .await
        {
            return (Err(e), 1);
        }

        let raw = match read_http_response_capped(
            &mut stream,
            self.max_upstream_body_bytes,
            scope,
            deadline,
            &self.redactor,
            &self.endpoint_hint,
        )
        .await
        {
            Ok(r) => r,
            Err(e) => return (Err(e), 1),
        };

        if (300..400).contains(&raw.status) {
            return (
                Err(NgcErrorInfo::new(
                    NgcErrorCode::PermissionDenied,
                    "outbound HTTP redirect denied by vector egress policy (SEC-075)",
                )),
                1,
            );
        }

        (Ok(raw), 1)
    }

    /// Sends a bounded HTTP/1.1 JSON request over an `EgressGuard`-pinned [`TcpStream`],
    /// refusing redirects and stripping caller `authorization` metadata (`VEC-010`, `VEC-012`).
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
        let mut info = NgcErrorInfo::from(gap_err);
        let msg = sanitize_message(info.message(), &self.redactor, Some(&self.endpoint_hint));
        info = NgcErrorInfo::new(info.code, msg);
        info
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

async fn write_all_scoped(
    stream: &mut TcpStream,
    bytes: &[u8],
    scope: &CallScope,
    deadline: Instant,
    redactor: &Redactor,
    endpoint_hint: &str,
) -> NgcResult<()> {
    let mut offset = 0_usize;
    while offset < bytes.len() {
        tokio::select! {
            biased;
            () = scope.cancel.cancelled() => {
                return Err(NgcErrorInfo::new(NgcErrorCode::Cancelled, "call cancelled"));
            }
            () = sleep_until(deadline) => {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::DeadlineExceeded,
                    "upstream write timed out",
                ));
            }
            res = stream.write(&bytes[offset..]) => {
                match res {
                    Ok(0) => {
                        return Err(sanitize_upstream_error(
                            NgcErrorCode::UpstreamError,
                            "upstream closed connection while writing request",
                            redactor,
                            Some(endpoint_hint),
                        ));
                    }
                    Ok(n) => offset += n,
                    Err(err) => {
                        return Err(sanitize_upstream_error(
                            NgcErrorCode::UpstreamError,
                            &format!("upstream write error: {err}"),
                            redactor,
                            Some(endpoint_hint),
                        ));
                    }
                }
            }
        }
    }
    Ok(())
}

async fn read_chunk_scoped(
    stream: &mut TcpStream,
    buf: &mut [u8],
    scope: &CallScope,
    deadline: Instant,
    redactor: &Redactor,
    endpoint_hint: &str,
) -> NgcResult<usize> {
    tokio::select! {
        biased;
        () = scope.cancel.cancelled() => {
            Err(NgcErrorInfo::new(NgcErrorCode::Cancelled, "call cancelled"))
        }
        () = sleep_until(deadline) => {
            Err(NgcErrorInfo::new(
                NgcErrorCode::DeadlineExceeded,
                "upstream response timed out",
            ))
        }
        res = stream.read(buf) => {
            res.map_err(|err| {
                sanitize_upstream_error(
                    NgcErrorCode::UpstreamError,
                    &format!("upstream read error: {err}"),
                    redactor,
                    Some(endpoint_hint),
                )
            })
        }
    }
}

async fn read_http_response_capped(
    stream: &mut TcpStream,
    max_body_bytes: usize,
    scope: &CallScope,
    deadline: Instant,
    redactor: &Redactor,
    endpoint_hint: &str,
) -> NgcResult<HttpResponse> {
    let mut raw = Vec::with_capacity(4096);
    let mut tmp = [0_u8; 8192];
    let header_end;

    loop {
        if let Some(pos) = find_header_end(&raw) {
            header_end = pos;
            break;
        }
        if raw.len() > MAX_HEADER_BYTES {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::UpstreamError,
                "upstream HTTP response headers exceeded 64 KiB cap",
            ));
        }
        let n =
            read_chunk_scoped(stream, &mut tmp, scope, deadline, redactor, endpoint_hint).await?;
        if n == 0 {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::UpstreamError,
                "upstream closed connection before completing HTTP headers",
            ));
        }
        raw.extend_from_slice(&tmp[..n]);
    }

    let head_bytes = &raw[..header_end];
    let head_str = std::str::from_utf8(head_bytes).map_err(|_| {
        NgcErrorInfo::new(
            NgcErrorCode::UpstreamError,
            "upstream HTTP headers are not valid UTF-8",
        )
    })?;
    let mut lines = head_str.split("\r\n");
    let status_line = lines.next().ok_or_else(|| {
        NgcErrorInfo::new(
            NgcErrorCode::UpstreamError,
            "missing HTTP status line from vector backend",
        )
    })?;
    let status = parse_http_status_line(status_line)?;

    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;
    let mut retry_after_ms: Option<u32> = None;

    for line in lines {
        if let Some((name, val)) = line.split_once(':') {
            let lname = name.trim().to_ascii_lowercase();
            let tval = val.trim();
            if lname == "content-length" {
                let len = tval.parse::<usize>().map_err(|_| {
                    NgcErrorInfo::new(
                        NgcErrorCode::UpstreamError,
                        "invalid Content-Length header from vector backend",
                    )
                })?;
                if len > max_body_bytes {
                    return Err(NgcErrorInfo::new(
                        NgcErrorCode::ResourceExhausted,
                        format!("upstream response body exceeds cap of {max_body_bytes} bytes"),
                    ));
                }
                content_length = Some(len);
            } else if lname == "transfer-encoding" && tval.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            } else if lname == "retry-after"
                && let Ok(secs) = tval.parse::<u64>()
            {
                retry_after_ms = Some(u32::try_from(secs.saturating_mul(1000)).unwrap_or(u32::MAX));
            }
        }
    }

    let mut body_buf = raw[(header_end + 4)..].to_vec();
    if is_chunked {
        while !chunked_body_complete(&body_buf, max_body_bytes)? {
            if body_buf.len() > max_body_bytes.saturating_add(64 * 1024) {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::ResourceExhausted,
                    format!("upstream response body exceeds cap of {max_body_bytes} bytes"),
                ));
            }
            let n = read_chunk_scoped(stream, &mut tmp, scope, deadline, redactor, endpoint_hint)
                .await?;
            if n == 0 {
                break;
            }
            body_buf.extend_from_slice(&tmp[..n]);
        }
        let decoded = decode_chunked_body(&body_buf, max_body_bytes)?;
        return Ok(HttpResponse {
            status,
            retry_after_ms,
            body: decoded,
        });
    }

    if let Some(expected) = content_length {
        while body_buf.len() < expected {
            let n = read_chunk_scoped(stream, &mut tmp, scope, deadline, redactor, endpoint_hint)
                .await?;
            if n == 0 {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::UpstreamError,
                    "upstream closed connection before sending full Content-Length body",
                ));
            }
            if body_buf.len().saturating_add(n) > max_body_bytes {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::ResourceExhausted,
                    format!("upstream response body exceeds cap of {max_body_bytes} bytes"),
                ));
            }
            body_buf.extend_from_slice(&tmp[..n]);
        }
        body_buf.truncate(expected);
        return Ok(HttpResponse {
            status,
            retry_after_ms,
            body: body_buf,
        });
    }

    loop {
        if body_buf.len() > max_body_bytes {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::ResourceExhausted,
                format!("upstream response body exceeds cap of {max_body_bytes} bytes"),
            ));
        }
        let n =
            read_chunk_scoped(stream, &mut tmp, scope, deadline, redactor, endpoint_hint).await?;
        if n == 0 {
            break;
        }
        if body_buf.len().saturating_add(n) > max_body_bytes {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::ResourceExhausted,
                format!("upstream response body exceeds cap of {max_body_bytes} bytes"),
            ));
        }
        body_buf.extend_from_slice(&tmp[..n]);
    }

    Ok(HttpResponse {
        status,
        retry_after_ms,
        body: body_buf,
    })
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn parse_http_status_line(line: &str) -> NgcResult<u16> {
    let mut parts = line.split_whitespace();
    let proto = parts.next().unwrap_or("");
    let code_str = parts.next().unwrap_or("");
    if !proto.starts_with("HTTP/1.") {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::UpstreamError,
            "unexpected HTTP response protocol from vector backend",
        ));
    }
    code_str.parse::<u16>().map_err(|_| {
        NgcErrorInfo::new(
            NgcErrorCode::UpstreamError,
            "invalid HTTP status code from vector backend",
        )
    })
}

fn chunked_body_complete(buf: &[u8], max_body_bytes: usize) -> NgcResult<bool> {
    let mut pos = 0_usize;
    let mut total_decoded = 0_usize;
    loop {
        let Some(rel_crlf) = buf[pos..].windows(2).position(|w| w == b"\r\n") else {
            return Ok(false);
        };
        let size_end = pos.checked_add(rel_crlf).ok_or_else(|| {
            NgcErrorInfo::new(
                NgcErrorCode::UpstreamError,
                "chunk header offset overflow in HTTP response",
            )
        })?;
        let size_line = std::str::from_utf8(&buf[pos..size_end]).map_err(|_| {
            NgcErrorInfo::new(
                NgcErrorCode::UpstreamError,
                "invalid UTF-8 in chunked HTTP response",
            )
        })?;
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex_part, 16).map_err(|_| {
            NgcErrorInfo::new(
                NgcErrorCode::UpstreamError,
                "invalid HTTP chunk length from vector backend",
            )
        })?;
        pos = size_end.checked_add(2).ok_or_else(|| {
            NgcErrorInfo::new(
                NgcErrorCode::UpstreamError,
                "chunk header offset overflow in HTTP response",
            )
        })?;
        if chunk_len == 0 {
            let end_pos = pos.checked_add(2).ok_or_else(|| {
                NgcErrorInfo::new(
                    NgcErrorCode::UpstreamError,
                    "chunk terminator offset overflow in HTTP response",
                )
            })?;
            return Ok(buf.len() >= end_pos);
        }
        if chunk_len > max_body_bytes
            || total_decoded
                .checked_add(chunk_len)
                .is_none_or(|sum| sum > max_body_bytes)
        {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::ResourceExhausted,
                format!("upstream response body exceeds cap of {max_body_bytes} bytes"),
            ));
        }
        total_decoded += chunk_len;
        let next_pos = pos
            .checked_add(chunk_len)
            .and_then(|n| n.checked_add(2))
            .ok_or_else(|| {
                NgcErrorInfo::new(
                    NgcErrorCode::ResourceExhausted,
                    format!("upstream response body exceeds cap of {max_body_bytes} bytes"),
                )
            })?;
        if buf.len() < next_pos {
            return Ok(false);
        }
        pos = next_pos;
    }
}

fn decode_chunked_body(buf: &[u8], max_body_bytes: usize) -> NgcResult<Vec<u8>> {
    let mut out = Vec::new();
    let mut pos = 0_usize;
    loop {
        let Some(rel_crlf) = buf[pos..].windows(2).position(|w| w == b"\r\n") else {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::UpstreamError,
                "truncated chunked HTTP response from vector backend",
            ));
        };
        let size_end = pos.checked_add(rel_crlf).ok_or_else(|| {
            NgcErrorInfo::new(
                NgcErrorCode::UpstreamError,
                "chunk header offset overflow in HTTP response",
            )
        })?;
        let size_line = std::str::from_utf8(&buf[pos..size_end]).map_err(|_| {
            NgcErrorInfo::new(
                NgcErrorCode::UpstreamError,
                "invalid UTF-8 in chunked HTTP response",
            )
        })?;
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex_part, 16).map_err(|_| {
            NgcErrorInfo::new(
                NgcErrorCode::UpstreamError,
                "invalid HTTP chunk length from vector backend",
            )
        })?;
        pos = size_end.checked_add(2).ok_or_else(|| {
            NgcErrorInfo::new(
                NgcErrorCode::UpstreamError,
                "chunk header offset overflow in HTTP response",
            )
        })?;
        if chunk_len == 0 {
            return Ok(out);
        }
        if chunk_len > max_body_bytes
            || out
                .len()
                .checked_add(chunk_len)
                .is_none_or(|sum| sum > max_body_bytes)
        {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::ResourceExhausted,
                format!("upstream response body exceeds cap of {max_body_bytes} bytes"),
            ));
        }
        let chunk_end = pos.checked_add(chunk_len).ok_or_else(|| {
            NgcErrorInfo::new(
                NgcErrorCode::ResourceExhausted,
                format!("upstream response body exceeds cap of {max_body_bytes} bytes"),
            )
        })?;
        let next_pos = chunk_end.checked_add(2).ok_or_else(|| {
            NgcErrorInfo::new(
                NgcErrorCode::ResourceExhausted,
                format!("upstream response body exceeds cap of {max_body_bytes} bytes"),
            )
        })?;
        if buf.len() < next_pos {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::UpstreamError,
                "truncated HTTP chunk body from vector backend",
            ));
        }
        out.extend_from_slice(&buf[pos..chunk_end]);
        pos = next_pos;
    }
}
