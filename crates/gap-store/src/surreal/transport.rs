//! SurrealDB 3.x configuration, pluggable transport, `OutboundHttpTransport`-backed HTTP `/sql`
//! client, and transactional in-memory SurrealQL engine (`ADR-020`, `ADR-002`, `ADR-033`,
//! `SEC-075`, `ARC-007`).

use std::fmt;
use std::sync::{Arc, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::Duration;

use gap_core::net::{OutboundHttpError, OutboundHttpRequest, OutboundHttpTransport};
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;

use crate::error::StoreError;
use crate::state_model::CoreState;
use crate::types::{DEFAULT_MAX_EDGES_PER_TENANT, DEFAULT_MAX_NODES_PER_TENANT};

/// Default hard cap on a single SurrealDB `/sql` HTTP response body (`16 MiB`, `ADR-033`).
pub const DEFAULT_SURREAL_MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

/// Configuration for [`crate::surreal::SurrealContextStore`] (`ADR-020`, `ADR-033`, `SEC-075`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SurrealConfig {
    /// Optional HTTP(S) endpoint for an external SurrealDB 3.x server (e.g. `https://db.example.com`
    /// or local-dev allow-listed `http://127.0.0.1:8000`). When `None`, the backend operates purely
    /// on the embedded deterministic engine.
    pub endpoint: Option<String>,
    /// SurrealDB namespace (`NS` header).
    pub namespace: String,
    /// SurrealDB database (`DB` header).
    pub database: String,
    /// Optional HTTP Basic auth username for remote SurrealDB servers.
    pub username: Option<String>,
    /// Optional HTTP Basic auth password for remote SurrealDB servers.
    pub password: Option<String>,
    /// Explicit local-development hosts permitted to carry Basic Auth over cleartext `http://`
    /// (`SEC-075`, `INV-15`). Empty by default (fail closed).
    #[serde(default)]
    pub allow_insecure_http_hosts: Vec<String>,
    /// Per-tenant active node ceiling (`ING-064`).
    pub max_nodes_per_tenant: u64,
    /// Per-tenant active edge ceiling (`ING-064`).
    pub max_edges_per_tenant: u64,
    /// Request wall-clock timeout when `endpoint` is configured.
    pub timeout: Duration,
}

impl fmt::Debug for SurrealConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SurrealConfig")
            .field("endpoint", &self.endpoint)
            .field("namespace", &self.namespace)
            .field("database", &self.database)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field("allow_insecure_http_hosts", &self.allow_insecure_http_hosts)
            .field("max_nodes_per_tenant", &self.max_nodes_per_tenant)
            .field("max_edges_per_tenant", &self.max_edges_per_tenant)
            .field("timeout", &self.timeout)
            .finish()
    }
}

impl Default for SurrealConfig {
    fn default() -> Self {
        Self {
            endpoint: None,
            namespace: "gap".to_owned(),
            database: "context".to_owned(),
            username: None,
            password: None,
            allow_insecure_http_hosts: Vec::new(),
            max_nodes_per_tenant: DEFAULT_MAX_NODES_PER_TENANT,
            max_edges_per_tenant: DEFAULT_MAX_EDGES_PER_TENANT,
            timeout: Duration::from_secs(5),
        }
    }
}

impl SurrealConfig {
    /// Creates an offline embedded configuration using `gap` / `context`.
    #[must_use]
    pub fn in_memory() -> Self {
        Self::default()
    }

    /// Creates a configuration pointing at an HTTP(S) SurrealDB 3.x `/sql` endpoint.
    #[must_use]
    pub fn remote(endpoint: impl Into<String>) -> Self {
        Self {
            endpoint: Some(endpoint.into()),
            ..Self::default()
        }
    }

    /// Explicitly allow-lists `host` for cleartext local-development `http://` Basic Auth
    /// (`SEC-075`).
    #[must_use]
    pub fn with_allow_insecure_http_host(mut self, host: impl Into<String>) -> Self {
        let normalized = normalize_host(&host.into());
        if !normalized.is_empty()
            && !self
                .allow_insecure_http_hosts
                .iter()
                .any(|existing| existing == &normalized)
        {
            self.allow_insecure_http_hosts.push(normalized);
        }
        self
    }

    fn allows_insecure_http_for(&self, normalized_host: &str) -> bool {
        self.allow_insecure_http_hosts
            .iter()
            .any(|h| normalize_host(h) == normalized_host)
    }
}

/// Statement-level transport abstraction for communicating with SurrealDB 3.x (`ADR-020`,
/// `ADR-002`).
///
/// Keeping communication behind a narrow SurrealQL HTTP/RPC trait ensures the workspace does not
/// pull any BSL-1.1 crate into default builds or `Cargo.lock`.
pub trait SurrealTransport: Send + Sync {
    /// Executes one or more SurrealQL statements and returns the parsed JSON response array.
    fn execute_surrealql(&self, surrealql: &str) -> Result<Vec<JsonValue>, StoreError>;
}

/// `OutboundHttpTransport`-backed SurrealDB 3.x `/sql` wire transport enforcing `SEC-075`,
/// DNS pinning, TLS, bounded response caps, and no cleartext Basic Auth outside explicitly
/// allow-listed local development hosts (`ADR-020`, `ADR-033 §3`, `ARC-007`).
#[derive(Clone)]
pub struct HttpSurrealTransport {
    sql_url: String,
    namespace: String,
    database: String,
    auth_header: Option<String>,
    timeout: Duration,
    max_response_bytes: usize,
    http_transport: Arc<dyn OutboundHttpTransport>,
}

impl fmt::Debug for HttpSurrealTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpSurrealTransport")
            .field("sql_url", &self.sql_url)
            .field("namespace", &self.namespace)
            .field("database", &self.database)
            .field("has_auth", &self.auth_header.is_some())
            .field("timeout", &self.timeout)
            .field("max_response_bytes", &self.max_response_bytes)
            .finish_non_exhaustive()
    }
}

impl HttpSurrealTransport {
    /// Fail-closed legacy constructor rejecting remote endpoints without an injected
    /// [`OutboundHttpTransport`] (`ADR-033 §3`, `ARC-007`).
    ///
    /// Use [`Self::with_transport`] with a `gap_net::GapNetHttpTransport` (or mock in tests).
    pub fn new(config: &SurrealConfig) -> Result<Self, StoreError> {
        let _ = validate_surreal_config(config)?;
        Err(StoreError::Invalid {
            field: "transport",
            reason: "remote SurrealDB endpoint requires an injected OutboundHttpTransport (use HttpSurrealTransport::with_transport)",
        })
    }

    /// Validates `config` (enforcing `https://` or allow-listed local-dev `http://` for Basic
    /// Auth) and binds an [`HttpSurrealTransport`] to an injected `EgressGuard`-enforced
    /// [`OutboundHttpTransport`] (`ADR-033 §3`, `SEC-075`, `ARC-007`).
    pub fn with_transport(
        config: &SurrealConfig,
        http_transport: Arc<dyn OutboundHttpTransport>,
    ) -> Result<Self, StoreError> {
        let (sql_url, auth_header) = validate_surreal_config(config)?;
        Ok(Self {
            sql_url,
            namespace: config.namespace.clone(),
            database: config.database.clone(),
            auth_header,
            timeout: config.timeout,
            max_response_bytes: DEFAULT_SURREAL_MAX_RESPONSE_BYTES,
            http_transport,
        })
    }

    /// Overrides the maximum response body size in bytes accepted from `/sql`.
    #[must_use]
    pub const fn with_max_response_bytes(mut self, max_bytes: usize) -> Self {
        self.max_response_bytes = max_bytes;
        self
    }

    /// Returns the resolved `/sql` target URL.
    #[must_use]
    pub fn sql_url(&self) -> &str {
        &self.sql_url
    }

    /// Builds the [`OutboundHttpRequest`] for `POST /sql` without performing network I/O.
    #[must_use]
    pub fn build_outbound_request(&self, surrealql: &str) -> OutboundHttpRequest {
        let mut req = OutboundHttpRequest::post(&self.sql_url, surrealql.as_bytes().to_vec())
            .with_header("Accept", "application/json")
            .with_header("Content-Type", "text/plain; charset=utf-8")
            // SurrealDB 3.x reads `surreal-ns` / `surreal-db`; 1.x/2.x read `NS` / `DB`.
            // Sending both keeps the adapter working across server generations.
            .with_header("surreal-ns", &self.namespace)
            .with_header("surreal-db", &self.database)
            .with_header("NS", &self.namespace)
            .with_header("DB", &self.database)
            .with_timeout(self.timeout)
            .with_max_response_bytes(self.max_response_bytes)
            .with_max_redirects(0);
        if let Some(ref auth) = self.auth_header {
            req = req.with_header("Authorization", auth);
        }
        req
    }
}

impl SurrealTransport for HttpSurrealTransport {
    fn execute_surrealql(&self, surrealql: &str) -> Result<Vec<JsonValue>, StoreError> {
        let req = self.build_outbound_request(surrealql);
        let resp = self
            .http_transport
            .send_blocking(req)
            .map_err(map_outbound_http_error)?;
        if !(200..300).contains(&resp.status) {
            return Err(StoreError::Backend);
        }
        let text = std::str::from_utf8(&resp.body).map_err(|_| StoreError::Corrupt)?;
        let parsed: JsonValue =
            serde_json::from_str(text.trim()).map_err(|_| StoreError::Corrupt)?;
        let statements = match parsed {
            JsonValue::Array(arr) => arr,
            other => vec![other],
        };
        // SurrealDB reports per-statement failures inside an HTTP 200 body.
        if let Some(failed) = statements.iter().find(|statement| {
            statement
                .get("status")
                .and_then(JsonValue::as_str)
                .is_some_and(|status| status == "ERR")
        }) {
            return Err(classify_surreal_error(failed));
        }
        Ok(statements)
    }
}

fn map_outbound_http_error(err: OutboundHttpError) -> StoreError {
    match err {
        OutboundHttpError::EgressDenied(_) | OutboundHttpError::RedirectDenied { .. } => {
            StoreError::Invalid {
                field: "endpoint",
                reason: "surreal outbound request denied by egress policy",
            }
        }
        OutboundHttpError::InvalidConfig(_) => StoreError::Invalid {
            field: "endpoint",
            reason: "invalid surreal outbound HTTP configuration",
        },
        OutboundHttpError::Connect(_)
        | OutboundHttpError::Timeout(_)
        | OutboundHttpError::BodyTooLarge { .. }
        | OutboundHttpError::Protocol(_)
        | OutboundHttpError::Io(_) => StoreError::Backend,
    }
}

fn validate_surreal_config(config: &SurrealConfig) -> Result<(String, Option<String>), StoreError> {
    let raw = config.endpoint.as_deref().ok_or(StoreError::Invalid {
        field: "endpoint",
        reason: "surreal endpoint must not be empty",
    })?;
    let (scheme, rest) = if let Some(r) = raw.strip_prefix("https://") {
        ("https", r)
    } else if let Some(r) = raw.strip_prefix("http://") {
        ("http", r)
    } else {
        return Err(StoreError::Invalid {
            field: "endpoint",
            reason: "surreal HTTP transport expects an https:// or allow-listed http:// endpoint",
        });
    };
    if rest.is_empty()
        || rest.contains('@')
        || rest.contains('?')
        || rest.contains('#')
        || rest.contains('\\')
        || rest.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(StoreError::Invalid {
            field: "endpoint",
            reason: "invalid surreal endpoint host",
        });
    }
    validate_header_value(&config.namespace, "namespace")?;
    validate_header_value(&config.database, "database")?;

    let (host_port, base_path) = match rest.split_once('/') {
        Some((h, p)) => {
            let trimmed_path = p.trim_matches('/');
            if trimmed_path.is_empty() {
                (h, String::new())
            } else {
                (h, format!("/{trimmed_path}"))
            }
        }
        None => (rest, String::new()),
    };
    if host_port.is_empty() {
        return Err(StoreError::Invalid {
            field: "endpoint",
            reason: "missing surreal endpoint host",
        });
    }

    let (normalized_host, authority) = parse_host_port(host_port, scheme)?;

    let auth_header = match (&config.username, &config.password) {
        (Some(u), Some(p)) => {
            if scheme == "http" && !config.allows_insecure_http_for(&normalized_host) {
                return Err(StoreError::Invalid {
                    field: "endpoint",
                    reason: "refusing to send Basic Auth credentials over cleartext http:// unless host is explicitly allow-listed for local development",
                });
            }
            Some(format!(
                "Basic {}",
                encode_base64(format!("{u}:{p}").as_bytes())
            ))
        }
        (None, None) => None,
        _ => {
            return Err(StoreError::Invalid {
                field: "username",
                reason: "both username and password must be provided together",
            });
        }
    };

    let sql_path = if base_path.is_empty() || base_path == "/" {
        "/sql".to_owned()
    } else if base_path.ends_with("/sql") {
        base_path
    } else {
        format!("{base_path}/sql")
    };
    let sql_url = format!("{scheme}://{authority}{sql_path}");
    Ok((sql_url, auth_header))
}

fn parse_host_port(host_port: &str, scheme: &str) -> Result<(String, String), StoreError> {
    if let Some(after_open) = host_port.strip_prefix('[') {
        let Some((v6, rem)) = after_open.split_once(']') else {
            return Err(StoreError::Invalid {
                field: "endpoint",
                reason: "malformed IPv6 host in surreal endpoint",
            });
        };
        if v6.is_empty() || v6.contains('%') {
            return Err(StoreError::Invalid {
                field: "endpoint",
                reason: "invalid IPv6 literal in surreal endpoint",
            });
        }
        let authority = if let Some(port_str) = rem.strip_prefix(':') {
            validate_port(port_str)?;
            host_port.to_owned()
        } else if rem.is_empty() {
            if scheme == "http" {
                format!("[{v6}]:8000")
            } else {
                format!("[{v6}]")
            }
        } else {
            return Err(StoreError::Invalid {
                field: "endpoint",
                reason: "malformed IPv6 authority in surreal endpoint",
            });
        };
        Ok((normalize_host(v6), authority))
    } else if let Some((h, port_str)) = host_port.rsplit_once(':') {
        if h.is_empty() || h.contains(':') {
            return Err(StoreError::Invalid {
                field: "endpoint",
                reason: "invalid surreal endpoint host",
            });
        }
        validate_port(port_str)?;
        Ok((normalize_host(h), host_port.to_owned()))
    } else {
        let authority = if scheme == "http" {
            format!("{host_port}:8000")
        } else {
            host_port.to_owned()
        };
        Ok((normalize_host(host_port), authority))
    }
}

fn validate_port(port_str: &str) -> Result<(), StoreError> {
    match port_str.parse::<u16>() {
        Ok(port) if port > 0 => Ok(()),
        _ => Err(StoreError::Invalid {
            field: "endpoint",
            reason: "invalid surreal endpoint port",
        }),
    }
}

fn normalize_host(raw: &str) -> String {
    raw.trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

fn validate_header_value(value: &str, field: &'static str) -> Result<(), StoreError> {
    if value.trim().is_empty() {
        return Err(StoreError::Invalid {
            field,
            reason: "surreal header value must not be empty",
        });
    }
    if value.bytes().any(|b| b < 0x20 || b == 0x7f) || value.chars().any(char::is_control) {
        return Err(StoreError::Invalid {
            field,
            reason: "surreal header value must not contain control characters or CR/LF",
        });
    }
    if value.chars().any(char::is_whitespace) {
        return Err(StoreError::Invalid {
            field,
            reason: "surreal header value must not contain whitespace",
        });
    }
    Ok(())
}

fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = if chunk.len() > 1 { chunk[1] } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] } else { 0 };
        out.push(TABLE[usize::from(b0 >> 2)] as char);
        out.push(TABLE[usize::from(((b0 & 0x03) << 4) | (b1 >> 4))] as char);
        out.push(if chunk.len() > 1 {
            TABLE[usize::from(((b1 & 0x0f) << 2) | (b2 >> 6))] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[usize::from(b2 & 0x3f)] as char
        } else {
            '='
        });
    }
    out
}

/// Full tenant-partitioned Surreal state snapshot (allows deterministic atomic batch rollback).
#[derive(Debug, Clone, Default)]
pub(crate) struct EngineState {
    pub core: CoreState,
    pub executed_ddl: Vec<String>,
}

/// Deterministic in-memory SurrealQL 3.x engine (`ADR-020`) supporting atomic transactions
/// across nodes, edges, tenant stats, and durable tasks, with optional audit capture of emitted
/// SurrealQL schema statements.
#[derive(Debug, Default)]
pub struct InMemorySurrealEngine {
    inner: RwLock<EngineState>,
}

impl InMemorySurrealEngine {
    /// Creates an empty transactional Surreal engine.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub(crate) fn read(&self) -> Result<RwLockReadGuard<'_, EngineState>, StoreError> {
        self.inner.read().map_err(|_| StoreError::Backend)
    }

    pub(crate) fn write(&self) -> Result<RwLockWriteGuard<'_, EngineState>, StoreError> {
        self.inner.write().map_err(|_| StoreError::Backend)
    }

    /// Returns recorded DDL statements executed against this engine instance.
    pub fn recorded_ddl(&self) -> Result<Vec<String>, StoreError> {
        let guard = self.read()?;
        Ok(guard.executed_ddl.clone())
    }
}

impl SurrealTransport for InMemorySurrealEngine {
    fn execute_surrealql(&self, surrealql: &str) -> Result<Vec<JsonValue>, StoreError> {
        let mut guard = self.write()?;
        guard.executed_ddl.push(surrealql.to_owned());
        Ok(vec![serde_json::json!({ "status": "OK", "result": null })])
    }
}

/// Shared handle to an [`InMemorySurrealEngine`].
pub(crate) type SharedEngine = Arc<InMemorySurrealEngine>;

/// Encodes a string slice as a SurrealQL/JSON double-quoted literal.
pub(crate) fn surreal_literal_str(value: &str) -> Result<String, StoreError> {
    serde_json::to_string(value).map_err(|_| StoreError::Backend)
}

/// Encodes an `Option<&str>` as a SurrealQL literal (`NONE` or quoted string).
pub(crate) fn surreal_opt_str(value: Option<&str>) -> Result<String, StoreError> {
    match value {
        Some(s) => surreal_literal_str(s),
        None => Ok("NONE".to_owned()),
    }
}

/// Decodes a 64-character lowercase/uppercase hex digest into `[u8; 32]`.
pub(crate) fn decode_hex_32(raw: &str) -> Result<[u8; 32], StoreError> {
    if raw.len() != 64 {
        return Err(StoreError::Corrupt);
    }
    let mut out = [0u8; 32];
    let (chunks, _) = raw.as_bytes().as_chunks::<2>();
    for (idx, chunk) in chunks.iter().enumerate() {
        let pair = std::str::from_utf8(chunk).map_err(|_| StoreError::Corrupt)?;
        out[idx] = u8::from_str_radix(pair, 16).map_err(|_| StoreError::Corrupt)?;
    }
    Ok(out)
}

fn classify_surreal_error(item: &JsonValue) -> StoreError {
    let msg = item
        .get("detail")
        .or_else(|| item.get("result"))
        .or_else(|| item.get("information"))
        .and_then(JsonValue::as_str)
        .unwrap_or_default();
    let lower = msg.to_ascii_lowercase();
    if lower.contains("already contains")
        || lower.contains("already exists")
        || lower.contains("duplicate")
        || lower.contains("conflict")
    {
        StoreError::Conflict
    } else {
        StoreError::Backend
    }
}

/// Validates and extracts statement `idx`'s `"result"` field from a SurrealDB `/sql` JSON array.
pub(crate) fn surreal_statement_result(
    responses: &[JsonValue],
    idx: usize,
) -> Result<&JsonValue, StoreError> {
    let item = responses.get(idx).ok_or(StoreError::Backend)?;
    let status = item.get("status").and_then(JsonValue::as_str);
    if status == Some("OK") {
        return item.get("result").ok_or(StoreError::Backend);
    }
    Err(classify_surreal_error(item))
}

/// Extracts an array of JSON rows from a SurrealDB statement `"result"` value.
pub(crate) fn surreal_result_rows(result: &JsonValue) -> Result<&[JsonValue], StoreError> {
    match result {
        JsonValue::Array(rows) => Ok(rows.as_slice()),
        JsonValue::Null => Ok(&[]),
        _ => Err(StoreError::Corrupt),
    }
}
