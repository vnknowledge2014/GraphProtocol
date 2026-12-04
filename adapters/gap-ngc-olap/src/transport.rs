//! `gap-net`-backed `EgressGuard`-pinned ClickHouse HTTP transport (`DATA-001`, `DATA-002`,
//! `ADR-033`, `SEC-075`, `SEC-041`).

use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use gap_core::error::{NgcErrorCode, NgcErrorInfo};
use gap_net::{HttpClient, HttpRequest as NetHttpRequest};
use gap_ngc_sdk::connector::{CallScope, NgcResult};
use gap_sec::egress::{DnsResolver, EgressPolicy, StdDnsResolver};
use gap_sec::vault::{Redactor, SecretString, Vault};
use http::Method;
use http::header::{ACCEPT, CONTENT_TYPE, HeaderName, HeaderValue};
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use serde_json::{Map, Value};
use tokio::time::Instant;
use url::Url;

use crate::config::{OlapAuthConfig, OlapConfig};
use crate::error::{map_http_status_error, map_net_error, sanitize_message};

/// Outbound ClickHouse HTTP transport abstraction (`DATA-001`, `DATA-002`).
pub trait OlapTransport: Send + Sync + 'static {
    /// Returns the shared [`Redactor`] used to scrub URLs/secrets/SQL errors.
    fn redactor(&self) -> &Arc<Redactor>;

    /// Executes a read-only (`readonly=1`, capped rows/bytes) ClickHouse query or `EXPLAIN`.
    fn execute_read(
        &self,
        sql: &str,
        params: &BTreeMap<String, String>,
        scope: &CallScope,
    ) -> impl Future<Output = NgcResult<Vec<Map<String, Value>>>> + Send;

    /// Executes an opt-in batched append-only `INSERT ... FORMAT JSONEachRow` payload (`DATA-006`).
    fn execute_append_insert(
        &self,
        body: &str,
        scope: &CallScope,
    ) -> impl Future<Output = NgcResult<()>> + Send;

    /// Checks upstream readiness (`SELECT 1` with `readonly=1`).
    fn health_check(&self, scope: &CallScope) -> impl Future<Output = NgcResult<()>> + Send;
}

/// Static socket resolver for pre-pinned OLAP endpoints (`SEC-075`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StaticPinnedResolver {
    addr: SocketAddr,
}

impl DnsResolver for StaticPinnedResolver {
    fn resolve(&self, _host: &str, _port: u16) -> Result<Vec<SocketAddr>, String> {
        Ok(vec![self.addr])
    }
}

/// Resolver selector for [`GapNetOlapTransport`].
#[derive(Debug, Clone)]
pub enum OlapDnsResolver {
    /// Standard OS DNS resolution through `EgressGuard`.
    Standard(StdDnsResolver),
    /// Pre-pinned socket address (`SEC-075`).
    Pinned(StaticPinnedResolver),
}

impl DnsResolver for OlapDnsResolver {
    fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, String> {
        match self {
            Self::Standard(r) => r.resolve(host, port),
            Self::Pinned(r) => r.resolve(host, port),
        }
    }
}

/// Production ClickHouse HTTP transport built strictly on [`gap_net::HttpClient`] (`ADR-033`).
pub struct GapNetOlapTransport<R: DnsResolver = OlapDnsResolver> {
    http_client: HttpClient<R>,
    redactor: Arc<Redactor>,
    base_url: Url,
    endpoint_hint: String,
    database: String,
    max_rows_to_read: u64,
    max_bytes_to_read: u64,
    timeout: Duration,
    max_response_bytes: usize,
    auth_headers: Vec<(HeaderName, HeaderValue)>,
}

impl<R: DnsResolver> fmt::Debug for GapNetOlapTransport<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GapNetOlapTransport")
            .field("endpoint_hint", &self.endpoint_hint)
            .field("database", &self.database)
            .field("max_rows_to_read", &self.max_rows_to_read)
            .field("max_bytes_to_read", &self.max_bytes_to_read)
            .finish_non_exhaustive()
    }
}

impl GapNetOlapTransport<OlapDnsResolver> {
    /// Builds a [`GapNetOlapTransport`] from `config`, resolving `Vault` secrets into `redactor`.
    ///
    /// # Errors
    ///
    /// Returns [`NgcErrorInfo`] if config validation, URL parsing, or `Vault` secret resolution fails.
    pub fn from_config(
        config: &OlapConfig,
        vault: &dyn Vault,
        redactor: Arc<Redactor>,
    ) -> NgcResult<Self> {
        config.validate().map_err(|e| {
            NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                sanitize_message(&e.to_string(), &redactor, Some(&config.endpoint)),
            )
        })?;
        config.register_secrets(&redactor);
        let auth_headers = resolve_auth_headers(&config.auth, vault, &redactor)?;
        let base_url = Url::parse(&config.endpoint).map_err(|e| {
            NgcErrorInfo::new(
                NgcErrorCode::InvalidArgument,
                sanitize_message(
                    &format!("invalid OLAP endpoint URL: {e}"),
                    &redactor,
                    Some(&config.endpoint),
                ),
            )
        })?;

        let resolver = match config.pinned_addr {
            Some(addr) => OlapDnsResolver::Pinned(StaticPinnedResolver { addr }),
            None => OlapDnsResolver::Standard(StdDnsResolver),
        };
        let policy: EgressPolicy = config.egress_policy.clone();
        let http_client = HttpClient::with_resolver(policy, resolver)
            .with_optional_tls(config.tls.clone())
            .with_timeout(config.timeout)
            .with_max_response_bytes(config.max_response_bytes)
            .with_max_redirects(0);
        let endpoint_hint = sanitize_message(&config.endpoint, &redactor, None);

        Ok(Self {
            http_client,
            redactor,
            base_url,
            endpoint_hint,
            database: config.database.clone(),
            max_rows_to_read: config.max_rows_to_read,
            max_bytes_to_read: config.max_bytes_to_read,
            timeout: config.timeout,
            max_response_bytes: config.max_response_bytes,
            auth_headers,
        })
    }
}

fn resolve_vault_secret(vault: &dyn Vault, raw_ref: &str) -> NgcResult<SecretString> {
    let trimmed = raw_ref.trim();
    let stripped = trimmed
        .strip_prefix("env://")
        .or_else(|| trimmed.strip_prefix("secret://"))
        .unwrap_or(trimmed);
    vault
        .get_secret(trimmed)
        .or_else(|_| vault.get_secret(stripped))
        .map_err(|_| {
            NgcErrorInfo::new(
                NgcErrorCode::FailedPrecondition,
                format!("OLAP vault secret `{raw_ref}` unavailable"),
            )
        })
}

fn resolve_auth_headers(
    auth: &OlapAuthConfig,
    vault: &dyn Vault,
    redactor: &Redactor,
) -> NgcResult<Vec<(HeaderName, HeaderValue)>> {
    let mut headers = Vec::new();
    match auth {
        OlapAuthConfig::None => {}
        OlapAuthConfig::ClickHouseHeadersSecretRef { user, key_secret } => {
            let secret = resolve_vault_secret(vault, key_secret)?;
            redactor.register_secret(&secret);
            push_sensitive_header(&mut headers, "x-clickhouse-user", user)?;
            push_sensitive_header(&mut headers, "x-clickhouse-key", secret.expose_secret())?;
        }
        OlapAuthConfig::ClickHouseHeadersStatic { user, key } => {
            let secret = SecretString::new(key.clone());
            redactor.register_secret(&secret);
            push_sensitive_header(&mut headers, "x-clickhouse-user", user)?;
            push_sensitive_header(&mut headers, "x-clickhouse-key", secret.expose_secret())?;
        }
        OlapAuthConfig::HeaderSecretRef { header, secret_ref } => {
            let secret = resolve_vault_secret(vault, secret_ref)?;
            redactor.register_secret(&secret);
            push_sensitive_header(&mut headers, header, secret.expose_secret())?;
        }
    }
    Ok(headers)
}

fn push_sensitive_header(
    out: &mut Vec<(HeaderName, HeaderValue)>,
    name: &str,
    value: &str,
) -> NgcResult<()> {
    let hdr = HeaderName::from_bytes(name.as_bytes()).map_err(|_| {
        NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            "invalid OLAP auth header name",
        )
    })?;
    let mut val = HeaderValue::from_str(value).map_err(|_| {
        NgcErrorInfo::new(
            NgcErrorCode::InvalidArgument,
            "invalid OLAP auth header value",
        )
    })?;
    val.set_sensitive(true);
    out.push((hdr, val));
    Ok(())
}

impl<R: DnsResolver> GapNetOlapTransport<R> {
    fn build_clickhouse_url(
        &self,
        readonly: bool,
        params: &BTreeMap<String, String>,
    ) -> NgcResult<String> {
        let mut url = self.base_url.clone();
        let mut pairs = vec![
            format!(
                "database={}",
                utf8_percent_encode(&self.database, NON_ALPHANUMERIC)
            ),
            "wait_end_of_query=1".to_owned(),
        ];
        if readonly {
            pairs.push("readonly=1".to_owned());
            pairs.push(format!("max_rows_to_read={}", self.max_rows_to_read));
            pairs.push(format!("max_bytes_to_read={}", self.max_bytes_to_read));
        }
        for (k, v) in params {
            let enc_k = utf8_percent_encode(k, NON_ALPHANUMERIC).to_string();
            let enc_v = utf8_percent_encode(v, NON_ALPHANUMERIC).to_string();
            pairs.push(format!("param_{enc_k}={enc_v}"));
        }
        url.set_query(Some(&pairs.join("&")));
        Ok(url.into())
    }

    async fn post_sql(
        &self,
        readonly: bool,
        params: &BTreeMap<String, String>,
        body: String,
        scope: &CallScope,
    ) -> NgcResult<Bytes> {
        if scope.cancel.is_cancelled() {
            return Err(NgcErrorInfo::new(NgcErrorCode::Cancelled, "call cancelled"));
        }
        let target_url = self.build_clickhouse_url(readonly, params)?;
        let pinned = self
            .http_client
            .guard()
            .check_and_pin(&target_url)
            .map_err(|e| {
                NgcErrorInfo::new(
                    NgcErrorCode::PermissionDenied,
                    sanitize_message(&e.to_string(), &self.redactor, Some(&self.endpoint_hint)),
                )
            })?;
        let remaining = scope
            .deadline
            .min(Instant::now() + self.timeout)
            .saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(NgcErrorInfo::new(
                NgcErrorCode::DeadlineExceeded,
                "OLAP call deadline exceeded",
            ));
        }

        let mut req = NetHttpRequest::new(Method::POST, &target_url)
            .with_header(ACCEPT, HeaderValue::from_static("application/json"))
            .with_header(
                CONTENT_TYPE,
                HeaderValue::from_static("text/plain; charset=utf-8"),
            )
            .with_timeout(remaining)
            .with_max_response_bytes(self.max_response_bytes)
            .with_max_redirects(0);
        req.body = Bytes::from(body);
        if !scope.request_id.is_empty()
            && let Ok(updated) = req
                .clone()
                .with_header_str("x-request-id", &scope.request_id)
        {
            req = updated;
        }
        for (hname, hval) in &self.auth_headers {
            req = req.with_header(hname.clone(), hval.clone());
        }

        tracing::debug!(
            request_id = %self.redactor.redact_log(&scope.request_id),
            readonly,
            "dispatching pinned ClickHouse HTTP request"
        );

        let resp = tokio::select! {
            biased;
            () = scope.cancel.cancelled() => {
                return Err(NgcErrorInfo::new(NgcErrorCode::Cancelled, "call cancelled"));
            }
            res = self.http_client.send_pinned(&pinned, req) => {
                res.map_err(|e| map_net_error(&e, &self.redactor, Some(&self.endpoint_hint)))?
            }
        };

        if !resp.status.is_success() {
            return Err(map_http_status_error(
                resp.status,
                &resp.body,
                &self.redactor,
                Some(&self.endpoint_hint),
            ));
        }
        Ok(resp.body)
    }
}

impl<R: DnsResolver + Send + Sync + 'static> OlapTransport for GapNetOlapTransport<R> {
    fn redactor(&self) -> &Arc<Redactor> {
        &self.redactor
    }

    async fn execute_read(
        &self,
        sql: &str,
        params: &BTreeMap<String, String>,
        scope: &CallScope,
    ) -> NgcResult<Vec<Map<String, Value>>> {
        let body = self.post_sql(true, params, sql.to_owned(), scope).await?;
        parse_clickhouse_json_rows(&body, &self.redactor, Some(&self.endpoint_hint))
    }

    async fn execute_append_insert(&self, body: &str, scope: &CallScope) -> NgcResult<()> {
        let _ = self
            .post_sql(false, &BTreeMap::new(), body.to_owned(), scope)
            .await?;
        Ok(())
    }

    async fn health_check(&self, scope: &CallScope) -> NgcResult<()> {
        let _ = self
            .post_sql(true, &BTreeMap::new(), "SELECT 1".to_owned(), scope)
            .await?;
        Ok(())
    }
}

/// Parses ClickHouse `FORMAT JSON` (`{ "data": [ { ... }, ... ] }`) or JSONEachRow output cleanly.
pub(crate) fn parse_clickhouse_json_rows(
    body: &[u8],
    redactor: &Redactor,
    endpoint_hint: Option<&str>,
) -> NgcResult<Vec<Map<String, Value>>> {
    let text = String::from_utf8_lossy(body);
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    if trimmed.starts_with('{') {
        let val: Value = serde_json::from_str(trimmed).map_err(|e| {
            NgcErrorInfo::new(
                NgcErrorCode::UpstreamError,
                sanitize_message(
                    &format!("invalid OLAP JSON response: {e}"),
                    redactor,
                    endpoint_hint,
                ),
            )
        })?;
        if let Some(arr) = val.get("data").and_then(Value::as_array) {
            let mut rows = Vec::with_capacity(arr.len());
            for item in arr {
                let obj = item.as_object().ok_or_else(|| {
                    NgcErrorInfo::new(
                        NgcErrorCode::UpstreamError,
                        "OLAP `data` element is not a JSON object",
                    )
                })?;
                rows.push(obj.clone());
            }
            return Ok(rows);
        }
        if let Some(obj) = val.as_object() {
            return Ok(vec![obj.clone()]);
        }
    }
    // Line-delimited fallback for plain `EXPLAIN` or JSONEachRow replies.
    let mut rows = Vec::new();
    for line in trimmed.lines().filter(|l| !l.trim().is_empty()) {
        if let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(line) {
            rows.push(obj);
        } else {
            let mut map = Map::new();
            map.insert("plan".to_owned(), Value::String(line.to_owned()));
            rows.push(map);
        }
    }
    Ok(rows)
}

/// Recorded dispatch entry on [`MockOlapTransport`] for offline tests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedOlapCall {
    /// Whether ClickHouse `readonly=1` guard settings applied.
    pub readonly: bool,
    /// SQL or `INSERT ... FORMAT JSONEachRow` body sent.
    pub body: String,
    /// Query parameter map (`param_*`).
    pub params: BTreeMap<String, String>,
}

/// Deterministic offline transport used in unit and conformance tests.
pub struct MockOlapTransport {
    redactor: Arc<Redactor>,
    rows: Mutex<Vec<Map<String, Value>>>,
    calls: Mutex<Vec<RecordedOlapCall>>,
}

impl fmt::Debug for MockOlapTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MockOlapTransport").finish_non_exhaustive()
    }
}

impl MockOlapTransport {
    /// Builds a [`MockOlapTransport`] returning `rows` on reads.
    #[must_use]
    pub fn new(rows: Vec<Map<String, Value>>, redactor: Arc<Redactor>) -> Self {
        Self {
            redactor,
            rows: Mutex::new(rows),
            calls: Mutex::new(Vec::new()),
        }
    }

    /// Returns all recorded SQL/parameter calls in order.
    #[must_use]
    pub fn calls(&self) -> Vec<RecordedOlapCall> {
        self.calls
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }
}

impl OlapTransport for MockOlapTransport {
    fn redactor(&self) -> &Arc<Redactor> {
        &self.redactor
    }

    async fn execute_read(
        &self,
        sql: &str,
        params: &BTreeMap<String, String>,
        scope: &CallScope,
    ) -> NgcResult<Vec<Map<String, Value>>> {
        if let Ok(mut guard) = self.calls.lock() {
            guard.push(RecordedOlapCall {
                readonly: true,
                body: sql.to_owned(),
                params: params.clone(),
            });
        }
        let tenant = scope.tenant_id.as_str();
        let all = self
            .rows
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default();
        let filtered: Vec<Map<String, Value>> = all
            .into_iter()
            .filter(|row| match row.get("tenant_id").and_then(Value::as_str) {
                Some(row_t) => row_t == tenant,
                None => true,
            })
            .collect();
        Ok(filtered)
    }

    async fn execute_append_insert(&self, body: &str, _scope: &CallScope) -> NgcResult<()> {
        if let Ok(mut guard) = self.calls.lock() {
            guard.push(RecordedOlapCall {
                readonly: false,
                body: body.to_owned(),
                params: BTreeMap::new(),
            });
        }
        Ok(())
    }

    async fn health_check(&self, _scope: &CallScope) -> NgcResult<()> {
        Ok(())
    }
}
