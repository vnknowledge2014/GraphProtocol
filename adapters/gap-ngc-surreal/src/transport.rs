//! `gap-net`-backed SurrealDB 3.x HTTP `POST /sql` transport (`DATA-007`, `DATA-008`, `ADR-033`,
//! `ADR-040`, `SEC-075`, `SEC-041`) and offline [`MockSurrealTransport`] for tests.

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use gap_core::error::{NgcErrorCode, NgcErrorInfo};
use gap_net::{GapNetError, HttpClient, HttpRequest as NetHttpRequest, TlsClientConfig};
use gap_ngc_sdk::connector::{CallScope, NgcResult};
use gap_sec::egress::{
    AllowRule, DnsResolver, EgressError, EgressPolicy, PinnedEndpoint, Scheme, StdDnsResolver,
};
use gap_sec::vault::{Redactor, Vault};
use http::Method;
use http::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, RETRY_AFTER};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::time::Instant;

use crate::config::{
    ResolvedSurrealAuth, SurrealConfig, is_valid_surreal_ident, resolve_endpoint_sql_url,
    resolve_vault_secret,
};
use crate::error::{map_http_status_error, sanitize_message, sanitize_upstream_error};

/// Single statement envelope entry returned by SurrealDB 3.x `POST /sql` (`[ { "status": "OK", "result": ... }, ... ]`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SurrealStatementResult {
    /// Statement status (`"OK"` on success, `"ERR"` on SurrealQL error).
    pub status: String,
    /// Decoded JSON result payload (or error detail string on `"ERR"`).
    #[serde(default)]
    pub result: Value,
    /// Optional execution duration reported by SurrealDB.
    #[serde(default)]
    pub time: Option<String>,
    /// Optional detail text reported by SurrealDB on failure.
    #[serde(default)]
    pub detail: Option<String>,
}

/// Wire encoding mode for bound SurrealQL parameters over HTTP `POST /sql` (`DATA-007`, `DATA-009`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SurrealWireEncoding {
    /// Standard SurrealDB `/sql` `Content-Type: text/plain` carrying validated `LET $param = <json>;`
    /// declarations ahead of the parameterized SurrealQL statement.
    #[default]
    TextPlainLet,
    /// Structured JSON parameter payload (`Content-Type: application/json`, `{"query": ..., "vars": ...}`).
    JsonBody,
}

/// Statement-level async transport abstraction for BSL-free SurrealDB 3.x `/sql` execution
/// (`DATA-007`, `ADR-040`).
pub trait SurrealTransport: Send + Sync {
    /// Executes a strictly parameterized SurrealQL statement (`sql`) with bound parameters (`params`)
    /// within `scope` deadlines and cancellation (`INV-12`, `DATA-009`).
    fn execute_sql<'a>(
        &'a self,
        sql: &'a str,
        params: &'a BTreeMap<String, Value>,
        scope: &'a CallScope,
    ) -> Pin<Box<dyn Future<Output = NgcResult<Vec<SurrealStatementResult>>> + Send + 'a>>;
}

/// Convenience helper validating all SurrealDB envelope statuses are `"OK"` and returning the
/// final statement's `result` JSON value.
pub fn extract_final_result(
    results: Vec<SurrealStatementResult>,
    redactor: &Redactor,
    endpoint_hint: Option<&str>,
) -> NgcResult<Value> {
    if results.is_empty() {
        return Err(sanitize_upstream_error(
            NgcErrorCode::UpstreamError,
            "SurrealDB /sql returned an empty result envelope",
            redactor,
            endpoint_hint,
        ));
    }
    let mut last_result = Value::Null;
    for stmt in results {
        if !stmt.status.eq_ignore_ascii_case("OK") {
            let raw_detail = stmt
                .detail
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .or_else(|| stmt.result.as_str())
                .unwrap_or("SurrealDB statement failed");
            return Err(sanitize_upstream_error(
                NgcErrorCode::UpstreamError,
                raw_detail,
                redactor,
                endpoint_hint,
            ));
        }
        last_result = stmt.result;
    }
    Ok(last_result)
}

/// Extracts an array of JSON objects from a SurrealDB statement `result` (treating `null` as empty).
pub fn result_as_rows(
    result: Value,
    redactor: &Redactor,
    endpoint_hint: Option<&str>,
) -> NgcResult<Vec<serde_json::Map<String, Value>>> {
    match result {
        Value::Null => Ok(Vec::new()),
        Value::Array(items) => {
            let mut rows = Vec::with_capacity(items.len());
            for item in items {
                match item {
                    Value::Object(map) => rows.push(map),
                    other => {
                        let mut wrapped = serde_json::Map::new();
                        wrapped.insert("value".to_owned(), other);
                        rows.push(wrapped);
                    }
                }
            }
            Ok(rows)
        }
        Value::Object(map) => Ok(vec![map]),
        other => {
            tracing::debug!("unexpected SurrealDB row payload shape");
            let _ = other;
            Err(sanitize_upstream_error(
                NgcErrorCode::UpstreamError,
                "SurrealDB returned non-row result payload",
                redactor,
                endpoint_hint,
            ))
        }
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

fn is_safe_header_val(val: &str) -> bool {
    !val.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
}

fn validate_json_finite(val: &Value, depth: usize) -> NgcResult<()> {
    if depth > 64 {
        return Err(NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            "SurrealQL parameter nesting exceeds maximum depth",
        ));
    }
    match val {
        Value::Null | Value::Bool(_) | Value::String(_) => Ok(()),
        Value::Number(n) => {
            if let Some(f) = n.as_f64()
                && !f.is_finite()
            {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    "SurrealQL numeric parameter must be finite",
                ));
            }
            Ok(())
        }
        Value::Array(items) => {
            for item in items {
                validate_json_finite(item, depth + 1)?;
            }
            Ok(())
        }
        Value::Object(map) => {
            for v in map.values() {
                validate_json_finite(v, depth + 1)?;
            }
            Ok(())
        }
    }
}

fn build_wire_payload(
    sql: &str,
    params: &BTreeMap<String, Value>,
    encoding: SurrealWireEncoding,
    redactor: &Redactor,
    endpoint_hint: &str,
) -> NgcResult<(&'static str, Bytes, usize)> {
    for (name, val) in params {
        if !is_valid_surreal_ident(name) {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                "invalid SurrealQL parameter identifier",
            ));
        }
        validate_json_finite(val, 0)?;
    }

    match encoding {
        SurrealWireEncoding::TextPlainLet => {
            if params.is_empty() {
                return Ok(("text/plain", Bytes::from(sql.as_bytes().to_vec()), 0));
            }
            let mut body = String::with_capacity(sql.len() + params.len() * 32);
            for (name, val) in params {
                let encoded = serde_json::to_string(val).map_err(|err| {
                    NgcErrorInfo::new(
                        NgcErrorCode::InvalidArgument,
                        sanitize_message(&err.to_string(), redactor, Some(endpoint_hint)),
                    )
                })?;
                body.push_str("LET $");
                body.push_str(name);
                body.push_str(" = ");
                body.push_str(&encoded);
                body.push_str(";\n");
            }
            body.push_str(sql);
            Ok(("text/plain", Bytes::from(body.into_bytes()), params.len()))
        }
        SurrealWireEncoding::JsonBody => {
            let payload = serde_json::json!({
                "query": sql,
                "vars": params,
            });
            let bytes = serde_json::to_vec(&payload).map_err(|err| {
                NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    sanitize_message(&err.to_string(), redactor, Some(endpoint_hint)),
                )
            })?;
            Ok(("application/json", Bytes::from(bytes), 0))
        }
    }
}

/// `gap-net`-backed SurrealDB 3.x HTTP `POST /sql` transport enforcing `EgressGuard` DNS pinning,
/// TLS, response body size caps, `surreal-ns`/`surreal-db` headers, and `Redactor` error scrubbing
/// (`DATA-007`, `DATA-008`, `ADR-033`, `SEC-075`, `SEC-041`).
pub struct GapNetSurrealTransport<R: DnsResolver = StdDnsResolver> {
    http_client: HttpClient<R>,
    sql_url: String,
    endpoint_hint: String,
    namespace: String,
    database: String,
    auth: ResolvedSurrealAuth,
    redactor: Arc<Redactor>,
    request_timeout: Duration,
    max_upstream_body_bytes: usize,
    wire_encoding: SurrealWireEncoding,
    require_loopback_for_localhost: bool,
    read_only_strict: bool,
    read_only_max_staleness_ms: Option<u64>,
}

/// Alias matching architecture naming (`SurrealHttpTransport`).
pub type SurrealHttpTransport<R = StdDnsResolver> = GapNetSurrealTransport<R>;

impl<R: DnsResolver> fmt::Debug for GapNetSurrealTransport<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GapNetSurrealTransport")
            .field("sql_url", &self.sql_url)
            .field("namespace", &self.namespace)
            .field("database", &self.database)
            .field("auth", &self.auth)
            .field("wire_encoding", &self.wire_encoding)
            .field("request_timeout", &self.request_timeout)
            .field("max_upstream_body_bytes", &self.max_upstream_body_bytes)
            .finish_non_exhaustive()
    }
}

impl GapNetSurrealTransport<StdDnsResolver> {
    /// Builds a [`GapNetSurrealTransport`] from `config`, resolving `Vault` credentials and
    /// optional TLS PEM materials and registering every resolved secret with `redactor`
    /// (`DATA-007`, `ADR-033`, `SEC-041`, `INV-15`).
    pub fn from_config(
        config: &SurrealConfig,
        vault: &dyn Vault,
        redactor: Arc<Redactor>,
    ) -> NgcResult<Self> {
        Self::from_config_with_resolver(config, StdDnsResolver, vault, redactor)
    }
}

impl<R: DnsResolver> GapNetSurrealTransport<R> {
    /// Builds a [`GapNetSurrealTransport`] with a custom [`DnsResolver`] (for deterministic DNS
    /// pinning tests).
    pub fn from_config_with_resolver(
        config: &SurrealConfig,
        resolver: R,
        vault: &dyn Vault,
        redactor: Arc<Redactor>,
    ) -> NgcResult<Self> {
        config.validate().map_err(|err| {
            NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                sanitize_message(&err.to_string(), &redactor, Some(&config.endpoint)),
            )
        })?;

        let (_, sql_url) = resolve_endpoint_sql_url(
            &config.endpoint,
            config.sql_endpoint_mode,
            &config.namespace,
            &config.database,
        )
        .map_err(|err| {
            NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                sanitize_message(&err.to_string(), &redactor, Some(&config.endpoint)),
            )
        })?;

        let auth = ResolvedSurrealAuth::resolve(&config.auth, vault, &redactor)?;
        let policy = EgressPolicy::for_branch(
            &config.endpoint,
            config.allow_insecure_http,
            &config.egress_allow,
        )
        .map_err(|err| {
            let info = NgcErrorInfo::from(err.into_gap_error());
            NgcErrorInfo::new(
                info.code,
                sanitize_message(info.message(), &redactor, Some(&config.endpoint)),
            )
        })?;

        let mut http_client = HttpClient::with_resolver(policy, resolver)
            .with_optional_tls(config.tls.clone())
            .with_timeout(config.request_timeout)
            .with_max_response_bytes(config.max_upstream_body_bytes)
            .with_max_redirects(0);

        if let Some(ref ca_ref) = config.tls_ca_secret {
            let ca_secret = resolve_vault_secret(ca_ref, vault, &redactor)?;
            let cert_secret = match config.tls_cert_secret {
                Some(ref r) => Some(resolve_vault_secret(r, vault, &redactor)?),
                None => None,
            };
            let key_secret = match config.tls_key_secret {
                Some(ref r) => Some(resolve_vault_secret(r, vault, &redactor)?),
                None => None,
            };
            let tls = TlsClientConfig::from_pem(
                ca_secret.expose_secret().as_bytes(),
                cert_secret.as_ref().map(|s| s.expose_secret().as_bytes()),
                key_secret.as_ref().map(|s| s.expose_secret().as_bytes()),
            )
            .map_err(|err| {
                NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    sanitize_message(&err.to_string(), &redactor, Some(&config.endpoint)),
                )
            })?;
            http_client = http_client.with_tls(tls);
        }

        let explicit_localhost = config.egress_allow.iter().any(|entry| {
            entry
                .trim()
                .trim_end_matches('.')
                .eq_ignore_ascii_case("localhost")
        });

        Ok(Self {
            http_client,
            sql_url,
            endpoint_hint: config.endpoint.clone(),
            namespace: config.namespace.clone(),
            database: config.database.clone(),
            auth,
            redactor,
            request_timeout: config.request_timeout,
            max_upstream_body_bytes: config.max_upstream_body_bytes,
            wire_encoding: SurrealWireEncoding::TextPlainLet,
            require_loopback_for_localhost: !explicit_localhost,
            read_only_strict: config.read_only_strict,
            read_only_max_staleness_ms: config.read_only_max_staleness_ms,
        })
    }

    /// Attaches a [`TlsClientConfig`] for `https://` SurrealDB endpoints (`ADR-033`).
    #[must_use]
    pub fn with_tls(mut self, tls: TlsClientConfig) -> Self {
        self.http_client = self.http_client.with_tls(tls);
        self
    }

    /// Attaches an optional [`TlsClientConfig`].
    #[must_use]
    pub fn with_optional_tls(mut self, tls: Option<TlsClientConfig>) -> Self {
        self.http_client = self.http_client.with_optional_tls(tls);
        self
    }

    /// Sets the parameter wire encoding mode for `POST /sql`.
    #[must_use]
    pub const fn with_wire_encoding(mut self, encoding: SurrealWireEncoding) -> Self {
        self.wire_encoding = encoding;
        self
    }

    /// Returns the resolved `POST /sql` URL.
    #[must_use]
    pub fn sql_url(&self) -> &str {
        &self.sql_url
    }

    /// Returns the shared [`Redactor`].
    #[must_use]
    pub fn redactor(&self) -> &Arc<Redactor> {
        &self.redactor
    }

    fn ip_allowed_by_cidr_rule(&self, ip: IpAddr) -> bool {
        self.http_client
            .guard()
            .policy()
            .allow_rules
            .iter()
            .any(|rule| matches!(rule, AllowRule::Cidr(cidr) if cidr.contains(ip)))
    }

    fn pin_sql_url(&self) -> NgcResult<PinnedEndpoint> {
        let pinned = self
            .http_client
            .guard()
            .check_and_pin(&self.sql_url)
            .map_err(|err| self.map_egress_error(err))?;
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

    fn map_egress_error(&self, err: EgressError) -> NgcErrorInfo {
        let info = NgcErrorInfo::from(err.into_gap_error());
        let msg = sanitize_message(info.message(), &self.redactor, Some(&self.endpoint_hint));
        NgcErrorInfo::new(info.code, msg)
    }

    fn map_net_error(&self, err: GapNetError) -> NgcErrorInfo {
        match err {
            GapNetError::Egress(e) => self.map_egress_error(e),
            GapNetError::MissingTlsConfig => NgcErrorInfo::new(
                NgcErrorCode::FailedPrecondition,
                "https:// SurrealDB endpoint requires configured TLS client config",
            ),
            GapNetError::InvalidConfig(msg) | GapNetError::InvalidSniHost { reason: msg, .. } => {
                sanitize_upstream_error(
                    NgcErrorCode::InvalidArgument,
                    &msg,
                    &self.redactor,
                    Some(&self.endpoint_hint),
                )
            }
            GapNetError::Connect(msg) => sanitize_upstream_error(
                NgcErrorCode::Unavailable,
                &format!("SurrealDB connection failed: {msg}"),
                &self.redactor,
                Some(&self.endpoint_hint),
            ),
            GapNetError::TlsHandshake(msg) | GapNetError::CertificateParse(msg) => {
                sanitize_upstream_error(
                    NgcErrorCode::Unavailable,
                    &format!("SurrealDB TLS handshake failed: {msg}"),
                    &self.redactor,
                    Some(&self.endpoint_hint),
                )
            }
            GapNetError::SpiffePinMismatch { expected } => sanitize_upstream_error(
                NgcErrorCode::Unavailable,
                &format!("SurrealDB peer certificate SPIFFE pin mismatch for `{expected}`"),
                &self.redactor,
                Some(&self.endpoint_hint),
            ),
            GapNetError::Timeout(msg) => NgcErrorInfo::new(
                NgcErrorCode::DeadlineExceeded,
                sanitize_message(&msg, &self.redactor, Some(&self.endpoint_hint)),
            ),
            GapNetError::Cancelled => NgcErrorInfo::new(NgcErrorCode::Cancelled, "call cancelled"),
            GapNetError::BodyTooLarge { max_bytes } => NgcErrorInfo::new(
                NgcErrorCode::ResourceExhausted,
                format!("SurrealDB response body exceeds cap of {max_bytes} bytes"),
            ),
            GapNetError::RedirectDenied { .. } => NgcErrorInfo::new(
                NgcErrorCode::PermissionDenied,
                "outbound HTTP redirect denied by SurrealDB egress policy (SEC-075)",
            ),
            GapNetError::Protocol(msg) | GapNetError::Io(msg) => sanitize_upstream_error(
                NgcErrorCode::UpstreamError,
                &format!("SurrealDB HTTP error: {msg}"),
                &self.redactor,
                Some(&self.endpoint_hint),
            ),
        }
    }

    async fn execute_inner(
        &self,
        sql: &str,
        params: &BTreeMap<String, Value>,
        scope: &CallScope,
    ) -> NgcResult<Vec<SurrealStatementResult>> {
        if scope.cancel.is_cancelled() {
            return Err(NgcErrorInfo::new(NgcErrorCode::Cancelled, "call cancelled"));
        }
        let deadline = scope.deadline.min(Instant::now() + self.request_timeout);
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::DeadlineExceeded,
                "call deadline exceeded",
            ));
        }

        let pinned = self.pin_sql_url()?;
        if pinned.scheme == Scheme::Https && self.http_client.tls().is_none() {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::FailedPrecondition,
                "https:// SurrealDB endpoint requires configured TLS client config",
            ));
        }

        let (content_type, body_bytes, prepended_let_count) = build_wire_payload(
            sql,
            params,
            self.wire_encoding,
            &self.redactor,
            &self.endpoint_hint,
        )?;

        let mut net_req = NetHttpRequest::new(Method::POST, &self.sql_url)
            .with_header(ACCEPT, http::HeaderValue::from_static("application/json"))
            .with_header(CONTENT_TYPE, http::HeaderValue::from_static(content_type))
            .with_timeout(remaining)
            .with_max_response_bytes(self.max_upstream_body_bytes)
            .with_max_redirects(0);
        net_req.body = body_bytes;

        net_req = net_req
            .with_header_str("surreal-ns", &self.namespace)
            .map_err(|err| {
                NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    sanitize_message(&err.to_string(), &self.redactor, Some(&self.endpoint_hint)),
                )
            })?
            .with_header_str("surreal-db", &self.database)
            .map_err(|err| {
                NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    sanitize_message(&err.to_string(), &self.redactor, Some(&self.endpoint_hint)),
                )
            })?;

        if self.read_only_strict {
            net_req = net_req
                .with_header_str("x-surreal-read-only", "true")
                .map_err(|err| {
                    NgcErrorInfo::new(
                        NgcErrorCode::InvalidArgument,
                        sanitize_message(
                            &err.to_string(),
                            &self.redactor,
                            Some(&self.endpoint_hint),
                        ),
                    )
                })?;
        }
        if let Some(max_stale_ms) = self.read_only_max_staleness_ms {
            net_req = net_req
                .with_header_str("x-surreal-max-staleness-ms", &max_stale_ms.to_string())
                .map_err(|err| {
                    NgcErrorInfo::new(
                        NgcErrorCode::InvalidArgument,
                        sanitize_message(
                            &err.to_string(),
                            &self.redactor,
                            Some(&self.endpoint_hint),
                        ),
                    )
                })?;
        }

        if let Some(auth_hdr) = self.auth.authorization_header() {
            let mut val = http::HeaderValue::from_str(auth_hdr.expose_secret()).map_err(|_| {
                NgcErrorInfo::new(
                    NgcErrorCode::InvalidArgument,
                    "invalid characters in SurrealDB authorization header",
                )
            })?;
            val.set_sensitive(true);
            net_req = net_req.with_header(AUTHORIZATION, val);
        }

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

        tracing::debug!(
            branch_sql = %self.sql_url,
            ns = %self.namespace,
            db = %self.database,
            "dispatching SurrealDB HTTP POST /sql"
        );

        let resp = tokio::select! {
            biased;
            () = scope.cancel.cancelled() => {
                return Err(NgcErrorInfo::new(NgcErrorCode::Cancelled, "call cancelled"));
            }
            res = self.http_client.send_pinned(&pinned, net_req) => {
                res.map_err(|err| self.map_net_error(err))?
            }
        };

        let status = resp.status.as_u16();
        let retry_after_ms = resp
            .headers
            .get(RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<u64>().ok())
            .map(|secs| u32::try_from(secs.saturating_mul(1000)).unwrap_or(u32::MAX));

        if !(200..300).contains(&status) {
            let body_text = String::from_utf8_lossy(&resp.body);
            return Err(map_http_status_error(
                status,
                &body_text,
                &self.redactor,
                Some(&self.endpoint_hint),
                retry_after_ms,
            ));
        }

        parse_surreal_http_envelope(
            &resp.body,
            prepended_let_count,
            &self.redactor,
            Some(&self.endpoint_hint),
        )
    }
}

/// Parses SurrealDB's `[ { "status": "OK", "result": ... }, ... ]` JSON response envelope,
/// verifying every statement status and scrubbing any upstream error detail through `redactor`
/// (`DATA-007`, `SEC-041`).
pub fn parse_surreal_http_envelope(
    body: &[u8],
    prepended_let_count: usize,
    redactor: &Redactor,
    endpoint_hint: Option<&str>,
) -> NgcResult<Vec<SurrealStatementResult>> {
    let val: Value = serde_json::from_slice(body).map_err(|err| {
        sanitize_upstream_error(
            NgcErrorCode::UpstreamError,
            &format!("invalid JSON from SurrealDB /sql: {err}"),
            redactor,
            endpoint_hint,
        )
    })?;

    match val {
        Value::Array(items) => {
            if items.is_empty() {
                return Err(sanitize_upstream_error(
                    NgcErrorCode::UpstreamError,
                    "SurrealDB /sql returned an empty envelope array",
                    redactor,
                    endpoint_hint,
                ));
            }
            let mut parsed = Vec::with_capacity(items.len());
            for item in items {
                let stmt: SurrealStatementResult = serde_json::from_value(item).map_err(|err| {
                    sanitize_upstream_error(
                        NgcErrorCode::UpstreamError,
                        &format!("malformed SurrealDB envelope item: {err}"),
                        redactor,
                        endpoint_hint,
                    )
                })?;
                if !stmt.status.eq_ignore_ascii_case("OK") {
                    let raw_detail = stmt
                        .detail
                        .as_deref()
                        .filter(|s| !s.trim().is_empty())
                        .or_else(|| stmt.result.as_str())
                        .unwrap_or("SurrealDB statement returned error status");
                    return Err(sanitize_upstream_error(
                        NgcErrorCode::UpstreamError,
                        raw_detail,
                        redactor,
                        endpoint_hint,
                    ));
                }
                parsed.push(stmt);
            }
            if prepended_let_count > 0 && parsed.len() > prepended_let_count {
                Ok(parsed.into_iter().skip(prepended_let_count).collect())
            } else {
                Ok(parsed)
            }
        }
        Value::Object(obj) => {
            if obj.get("status").is_some() {
                let stmt: SurrealStatementResult = serde_json::from_value(Value::Object(obj))
                    .map_err(|err| {
                        sanitize_upstream_error(
                            NgcErrorCode::UpstreamError,
                            &format!("malformed SurrealDB envelope object: {err}"),
                            redactor,
                            endpoint_hint,
                        )
                    })?;
                if !stmt.status.eq_ignore_ascii_case("OK") {
                    let raw_detail = stmt
                        .detail
                        .as_deref()
                        .filter(|s| !s.trim().is_empty())
                        .or_else(|| stmt.result.as_str())
                        .unwrap_or("SurrealDB statement returned error status");
                    return Err(sanitize_upstream_error(
                        NgcErrorCode::UpstreamError,
                        raw_detail,
                        redactor,
                        endpoint_hint,
                    ));
                }
                return Ok(vec![stmt]);
            }
            let msg = obj
                .get("information")
                .or_else(|| obj.get("details"))
                .or_else(|| obj.get("description"))
                .and_then(Value::as_str)
                .unwrap_or("SurrealDB returned error object");
            Err(sanitize_upstream_error(
                NgcErrorCode::UpstreamError,
                msg,
                redactor,
                endpoint_hint,
            ))
        }
        _ => Err(sanitize_upstream_error(
            NgcErrorCode::UpstreamError,
            "unexpected non-array response from SurrealDB /sql",
            redactor,
            endpoint_hint,
        )),
    }
}

impl<R: DnsResolver + 'static> SurrealTransport for GapNetSurrealTransport<R> {
    fn execute_sql<'a>(
        &'a self,
        sql: &'a str,
        params: &'a BTreeMap<String, Value>,
        scope: &'a CallScope,
    ) -> Pin<Box<dyn Future<Output = NgcResult<Vec<SurrealStatementResult>>> + Send + 'a>> {
        Box::pin(self.execute_inner(sql, params, scope))
    }
}

/// Recorded statement invocation captured by [`MockSurrealTransport`].
#[derive(Debug, Clone, PartialEq)]
pub struct RecordedSurrealCall {
    /// Emitted SurrealQL query string.
    pub sql: String,
    /// Bound query parameters (`$tenant_id`, `$p0`, `$ids`, ...).
    pub params: BTreeMap<String, Value>,
    /// Caller `tenant_id` from [`CallScope`].
    pub tenant_id: String,
}

type MockHandler = Arc<
    dyn Fn(&str, &BTreeMap<String, Value>, &CallScope) -> NgcResult<Vec<SurrealStatementResult>>
        + Send
        + Sync,
>;

#[derive(Default)]
struct MockState {
    recorded: Vec<RecordedSurrealCall>,
    queue: VecDeque<NgcResult<Vec<SurrealStatementResult>>>,
    info_db: Option<Value>,
    info_tables: BTreeMap<String, Value>,
    handler: Option<MockHandler>,
}

/// Deterministic offline [`SurrealTransport`] mock for unit and integration tests.
#[derive(Clone, Default)]
pub struct MockSurrealTransport {
    state: Arc<Mutex<MockState>>,
}

impl fmt::Debug for MockSurrealTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = self.state.lock().map_or(0, |s| s.recorded.len());
        f.debug_struct("MockSurrealTransport")
            .field("recorded_calls", &count)
            .finish()
    }
}

impl MockSurrealTransport {
    /// Creates an empty [`MockSurrealTransport`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Configures the JSON result returned for `INFO FOR DB;`.
    #[must_use]
    pub fn with_info_db(self, info_db: Value) -> Self {
        if let Ok(mut guard) = self.state.lock() {
            guard.info_db = Some(info_db);
        }
        self
    }

    /// Configures the JSON result returned for `INFO FOR TABLE <table>;`.
    #[must_use]
    pub fn with_info_table(self, table: impl Into<String>, info_table: Value) -> Self {
        if let Ok(mut guard) = self.state.lock() {
            guard.info_tables.insert(table.into(), info_table);
        }
        self
    }

    /// Enqueues an explicit FIFO response for the next non-introspection SQL call.
    pub fn push_result(&self, result: Value) {
        self.push_outcome(Ok(vec![SurrealStatementResult {
            status: "OK".to_owned(),
            result,
            time: Some("100µs".to_owned()),
            detail: None,
        }]));
    }

    /// Enqueues an explicit FIFO `NgcResult` envelope for the next non-introspection SQL call.
    pub fn push_outcome(&self, outcome: NgcResult<Vec<SurrealStatementResult>>) {
        if let Ok(mut guard) = self.state.lock() {
            guard.queue.push_back(outcome);
        }
    }

    /// Sets a dynamic callback handler invoked when the FIFO queue is empty.
    #[must_use]
    pub fn with_handler<F>(self, handler: F) -> Self
    where
        F: Fn(&str, &BTreeMap<String, Value>, &CallScope) -> NgcResult<Vec<SurrealStatementResult>>
            + Send
            + Sync
            + 'static,
    {
        if let Ok(mut guard) = self.state.lock() {
            guard.handler = Some(Arc::new(handler));
        }
        self
    }

    /// Returns a snapshot of all recorded calls in execution order.
    #[must_use]
    pub fn recorded_calls(&self) -> Vec<RecordedSurrealCall> {
        self.state
            .lock()
            .map_or_else(|_| Vec::new(), |g| g.recorded.clone())
    }

    /// Clears all recorded calls.
    pub fn clear_calls(&self) {
        if let Ok(mut guard) = self.state.lock() {
            guard.recorded.clear();
        }
    }
}

impl SurrealTransport for MockSurrealTransport {
    fn execute_sql<'a>(
        &'a self,
        sql: &'a str,
        params: &'a BTreeMap<String, Value>,
        scope: &'a CallScope,
    ) -> Pin<Box<dyn Future<Output = NgcResult<Vec<SurrealStatementResult>>> + Send + 'a>> {
        Box::pin(async move {
            if scope.cancel.is_cancelled() {
                return Err(NgcErrorInfo::new(NgcErrorCode::Cancelled, "call cancelled"));
            }
            if Instant::now() >= scope.deadline {
                return Err(NgcErrorInfo::new(
                    NgcErrorCode::DeadlineExceeded,
                    "call deadline exceeded",
                ));
            }

            let trimmed = sql.trim().trim_end_matches(';').trim();
            let handler_opt = {
                let mut guard = self.state.lock().map_err(|_| {
                    NgcErrorInfo::new(NgcErrorCode::Internal, "mock transport lock poisoned")
                })?;
                guard.recorded.push(RecordedSurrealCall {
                    sql: sql.to_owned(),
                    params: params.clone(),
                    tenant_id: scope.tenant_id.clone(),
                });

                if trimmed.eq_ignore_ascii_case("INFO FOR DB")
                    && let Some(ref db_val) = guard.info_db
                {
                    return Ok(vec![SurrealStatementResult {
                        status: "OK".to_owned(),
                        result: db_val.clone(),
                        time: Some("50µs".to_owned()),
                        detail: None,
                    }]);
                }

                if let Some(table_name) = trimmed
                    .strip_prefix("INFO FOR TABLE ")
                    .or_else(|| trimmed.strip_prefix("info for table "))
                {
                    let key = table_name.trim();
                    if let Some(tbl_val) = guard.info_tables.get(key) {
                        return Ok(vec![SurrealStatementResult {
                            status: "OK".to_owned(),
                            result: tbl_val.clone(),
                            time: Some("50µs".to_owned()),
                            detail: None,
                        }]);
                    }
                }

                if trimmed.eq_ignore_ascii_case("RETURN true") {
                    return Ok(vec![SurrealStatementResult {
                        status: "OK".to_owned(),
                        result: Value::Bool(true),
                        time: Some("10µs".to_owned()),
                        detail: None,
                    }]);
                }

                if let Some(queued) = guard.queue.pop_front() {
                    return queued;
                }
                guard.handler.clone()
            };

            if let Some(handler) = handler_opt {
                return handler(sql, params, scope);
            }

            Ok(vec![SurrealStatementResult {
                status: "OK".to_owned(),
                result: Value::Array(Vec::new()),
                time: Some("10µs".to_owned()),
                detail: None,
            }])
        })
    }
}
