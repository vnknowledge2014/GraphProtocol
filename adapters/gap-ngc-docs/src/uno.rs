//! Live desktop LibreOffice `.oxt` UNO bridge client (`DOC-013`..`DOC-015`, `ADR-065`).
//!
//! Supports strictly:
//! - `unix:///abs/path.sock` (gated cleanly under `#[cfg(unix)]`, `GAP_UNSUPPORTED_FEATURE` elsewhere)
//! - loopback-only `http://127.0.0.1:<port>`, `http://[::1]:<port>`, or `http://localhost:<port>`
//!   with `allow_loopback_http = true`, routed exclusively through `gap_net::HttpClient` (`SEC-075`).

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use gap_core::error::{NgcErrorCode, NgcErrorInfo};
use gap_core::snapshot::TrustTier;
use gap_net::{HttpClient, HttpRequest};
use gap_ngc_sdk::connector::NgcResult;
use gap_sec::egress::EgressPolicy;
use gap_sec::vault::Redactor;
use http::Method;
use http::header::{CONTENT_TYPE, HeaderValue};
use serde_json::{Value as JsonValue, json};
use tokio_util::bytes::Bytes;
use url::Url;

use crate::libreoffice::LibreOfficeUnoBridge;
#[cfg(not(unix))]
use crate::security::unsupported_feature;
use crate::security::{error_with_gap_code, forbidden, spotlight_text};

/// Default timeout for live LibreOffice UNO bridge requests (`15s`).
pub const DEFAULT_UNO_TIMEOUT: Duration = Duration::from_secs(15);

/// Maximum response body size accepted from the live UNO bridge (`4 MiB`, `DOC-014`).
pub const MAX_UNO_BODY_BYTES: usize = 4 * 1024 * 1024;

/// HTTP auth header sent to the LibreOffice UNO bridge (`DOC-014`).
pub const UNO_TOKEN_HEADER: &str = "x-gap-uno-token";

/// Validated transport endpoint for [`LiveLibreOfficeClient`] (`DOC-013`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnoBridgeTransport {
    /// Local POSIX Unix domain socket (`unix:///abs/path.sock`).
    UnixSocket(PathBuf),
    /// Loopback HTTP base URL (`http://127.0.0.1:<port>`, `http://[::1]:<port>`, `http://localhost:<port>`).
    LoopbackHttp(String),
}

/// Runtime configuration for [`LiveLibreOfficeClient`] (`DOC-013`..`DOC-015`).
#[derive(Clone)]
pub struct LiveLibreOfficeConfig {
    /// Endpoint URI (`unix:///abs/path.sock` or loopback `http://...`).
    pub endpoint: String,
    /// Resolved auth token sent in `X-GAP-UNO-Token` (never logged or echoed, `INV-15`).
    pub auth_token: String,
    /// Explicit opt-in for mutating live edits (also gated by `allow_office_write`, default `false`).
    pub allow_live_write: bool,
    /// Explicit opt-in required when `endpoint` uses loopback `http://` (`DOC-013`).
    pub allow_loopback_http: bool,
    /// Per-request wall-clock timeout.
    pub timeout: Duration,
    /// Maximum allowed response/request payload bytes (`<= 4 MiB`).
    pub max_response_bytes: usize,
    /// Shared secret redactor (`INV-15`).
    pub redactor: Arc<Redactor>,
}

impl std::fmt::Debug for LiveLibreOfficeConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LiveLibreOfficeConfig")
            .field("endpoint", &self.endpoint)
            .field("auth_token", &"[REDACTED]")
            .field("allow_live_write", &self.allow_live_write)
            .field("allow_loopback_http", &self.allow_loopback_http)
            .field("timeout", &self.timeout)
            .field("max_response_bytes", &self.max_response_bytes)
            .finish_non_exhaustive()
    }
}

impl LiveLibreOfficeConfig {
    /// Builds a read-only default config targeting `endpoint` with `auth_token`.
    #[must_use]
    pub fn new(endpoint: impl Into<String>, auth_token: impl Into<String>) -> Self {
        Self {
            endpoint: endpoint.into(),
            auth_token: auth_token.into(),
            allow_live_write: false,
            allow_loopback_http: false,
            timeout: DEFAULT_UNO_TIMEOUT,
            max_response_bytes: MAX_UNO_BODY_BYTES,
            redactor: Arc::new(Redactor::new()),
        }
    }
}

/// Async client talking to the GAP LibreOffice `.oxt` UNO bridge (`DOC-013`..`DOC-015`).
#[derive(Clone)]
pub struct LiveLibreOfficeClient {
    transport: UnoBridgeTransport,
    http_client: Option<HttpClient>,
    auth_token: String,
    allow_live_write: bool,
    timeout: Duration,
    max_response_bytes: usize,
    redactor: Arc<Redactor>,
}

impl std::fmt::Debug for LiveLibreOfficeClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LiveLibreOfficeClient")
            .field("transport", &self.transport)
            .field("allow_live_write", &self.allow_live_write)
            .field("timeout", &self.timeout)
            .field("max_response_bytes", &self.max_response_bytes)
            .finish_non_exhaustive()
    }
}

impl LiveLibreOfficeClient {
    /// Validates `config` strictly and constructs a [`LiveLibreOfficeClient`].
    ///
    /// # Errors
    ///
    /// Rejects empty tokens, non-loopback HTTP hosts, embedded credentials, redirects, or
    /// malformed Unix socket paths (`DOC-013`, `DOC-014`).
    pub fn new(config: LiveLibreOfficeConfig) -> NgcResult<Self> {
        if config.auth_token.trim().is_empty()
            || config
                .auth_token
                .bytes()
                .any(|b| b == b'\r' || b == b'\n' || b == 0)
        {
            return Err(error_with_gap_code(
                NgcErrorCode::InvalidArgument,
                "GAP_VALIDATION_ERROR",
                "UNO bridge auth_token must be non-empty without control bytes (DOC-014)",
            ));
        }
        let redactor = Arc::clone(&config.redactor);
        redactor.register_secret(&gap_sec::vault::SecretString::from_slice(
            &config.auth_token,
        ));

        let timeout = if config.timeout.is_zero() {
            DEFAULT_UNO_TIMEOUT
        } else {
            config.timeout
        };
        let max_response_bytes = config.max_response_bytes.clamp(1_024, MAX_UNO_BODY_BYTES);
        let (transport, http_client) =
            parse_and_build_transport(&config, timeout, max_response_bytes)?;

        Ok(Self {
            transport,
            http_client,
            auth_token: config.auth_token,
            allow_live_write: config.allow_live_write,
            timeout,
            max_response_bytes,
            redactor,
        })
    }

    /// Returns whether live mutations are enabled on this client (`DOC-015`).
    #[must_use]
    pub const fn allow_live_write(&self) -> bool {
        self.allow_live_write
    }

    /// Returns the validated transport kind.
    #[must_use]
    pub const fn transport(&self) -> &UnoBridgeTransport {
        &self.transport
    }

    /// Queries `GET /v1/status` and optionally merges `GET /v1/documents`.
    ///
    /// # Errors
    ///
    /// Returns a redacted typed error on auth failure, timeout, or transport failure.
    pub async fn status(&self) -> NgcResult<JsonValue> {
        let mut status = self.send_json(Method::GET, "/v1/status", None).await?;
        if let Ok(docs) = self.send_json(Method::GET, "/v1/documents", None).await
            && let Some(obj) = status.as_object_mut()
            && let Some(mut list) = docs.get("documents").cloned()
        {
            if let Some(arr) = list.as_array_mut() {
                for item in arr {
                    if let Some(title) = item.get_mut("title")
                        && let Some(s) = title.as_str()
                    {
                        *title = JsonValue::String(spotlight_text(
                            "libreoffice_uno",
                            TrustTier::T2,
                            s,
                            true,
                        ));
                    }
                }
            }
            obj.insert("documents".to_owned(), list);
        }
        Ok(status)
    }

    /// Queries `GET /v1/read?doc_id=...&max_blocks=...` and spotlights returned text (`DOC-014`).
    ///
    /// # Errors
    ///
    /// Returns typed errors on empty `doc_id`, auth failure, timeout, or oversized response.
    pub async fn read_document(
        &self,
        doc_id: &str,
        max_blocks: u32,
        spotlight: bool,
        trust_tier: TrustTier,
    ) -> NgcResult<JsonValue> {
        let doc_id = doc_id.trim();
        if doc_id.is_empty()
            || doc_id
                .chars()
                .any(|c| c.is_control() || matches!(c, '?' | '#' | '&' | '/'))
        {
            return Err(error_with_gap_code(
                NgcErrorCode::InvalidArgument,
                "GAP_VALIDATION_ERROR",
                "invalid docId for office_live_read",
            ));
        }
        let bounded_blocks = max_blocks.clamp(1, 4_096);
        let encoded_id = percent_encode_query(doc_id);
        let path_and_query = format!("/v1/read?doc_id={encoded_id}&max_blocks={bounded_blocks}");
        let mut val = self.send_json(Method::GET, &path_and_query, None).await?;
        if spotlight {
            spotlight_live_doc(&mut val, trust_tier);
        }
        Ok(val)
    }

    /// Dispatches `POST /v1/apply` only when `allow_live_write` is enabled (`DOC-015`).
    ///
    /// # Errors
    ///
    /// Fails closed when `allow_live_write == false`, `ops` is empty, or the bridge rejects the edit.
    pub async fn apply_ops(
        &self,
        doc_id: &str,
        ops: &[JsonValue],
        dry_run: bool,
        spotlight: bool,
        trust_tier: TrustTier,
    ) -> NgcResult<JsonValue> {
        if !self.allow_live_write {
            return Err(forbidden(
                "live LibreOffice writes are disabled (set uno_bridge.allow_live_write = true, DOC-015)",
            ));
        }
        let doc_id = doc_id.trim();
        if doc_id.is_empty() || ops.is_empty() {
            return Err(error_with_gap_code(
                NgcErrorCode::InvalidArgument,
                "GAP_VALIDATION_ERROR",
                "office_live_apply requires non-empty docId and ops array",
            ));
        }
        let payload = json!({
            "doc_id": doc_id,
            "ops": ops,
            "dry_run": dry_run,
        });
        let body = serde_json::to_vec(&payload).map_err(|err| {
            self.redacted_err(
                NgcErrorCode::Internal,
                format!("failed to encode UNO apply payload: {err}"),
            )
        })?;
        if body.len() > self.max_response_bytes {
            return Err(error_with_gap_code(
                NgcErrorCode::InvalidArgument,
                "GAP_VALIDATION_ERROR",
                "office_live_apply payload exceeds 4 MiB limit (DOC-014)",
            ));
        }
        let mut resp = self
            .send_json(Method::POST, "/v1/apply", Some(Bytes::from(body)))
            .await?;
        if spotlight {
            spotlight_apply_preview(&mut resp, trust_tier);
        }
        Ok(resp)
    }

    async fn send_json(
        &self,
        method: Method,
        path_and_query: &str,
        body: Option<Bytes>,
    ) -> NgcResult<JsonValue> {
        let (status_code, resp_bytes) = match &self.transport {
            UnoBridgeTransport::LoopbackHttp(base_url) => {
                let client = self.http_client.as_ref().ok_or_else(|| {
                    self.redacted_err(NgcErrorCode::Internal, "loopback HTTP UNO client missing")
                })?;
                let url = format!("{base_url}{path_and_query}");
                let mut req = HttpRequest::new(method, url)
                    .with_timeout(self.timeout)
                    .with_max_response_bytes(self.max_response_bytes)
                    .with_max_redirects(0);
                let mut tok_val = HeaderValue::from_str(&self.auth_token).map_err(|_| {
                    self.redacted_err(
                        NgcErrorCode::InvalidArgument,
                        "invalid UNO auth token header syntax",
                    )
                })?;
                tok_val.set_sensitive(true);
                req = req.with_header(
                    http::header::HeaderName::from_static(UNO_TOKEN_HEADER),
                    tok_val,
                );
                if let Some(b) = body {
                    req = req
                        .with_header(CONTENT_TYPE, HeaderValue::from_static("application/json"))
                        .with_timeout(self.timeout);
                    req.body = b;
                }
                let resp = client.send(req).await.map_err(|err| {
                    self.redacted_err(
                        NgcErrorCode::Unavailable,
                        format!("UNO bridge HTTP request failed: {err}"),
                    )
                })?;
                (resp.status.as_u16(), resp.body.to_vec())
            }
            UnoBridgeTransport::UnixSocket(sock_path) => {
                self.send_unix_http(method, sock_path, path_and_query, body)
                    .await?
            }
        };

        let parsed: JsonValue = serde_json::from_slice(&resp_bytes).map_err(|err| {
            self.redacted_err(
                NgcErrorCode::UpstreamError,
                format!("UNO bridge returned invalid JSON (status {status_code}): {err}"),
            )
        })?;
        if !(200..300).contains(&status_code) {
            let raw_detail = parsed
                .get("error")
                .and_then(JsonValue::as_str)
                .unwrap_or("request rejected");
            let detail = spotlight_text("libreoffice_uno", TrustTier::T2, raw_detail, true);
            let code = match status_code {
                401 => NgcErrorCode::Unauthenticated,
                403 => NgcErrorCode::PermissionDenied,
                404 => NgcErrorCode::NotFound,
                400 | 413 => NgcErrorCode::InvalidArgument,
                _ => NgcErrorCode::UpstreamError,
            };
            return Err(self.redacted_err(
                code,
                format!("UNO bridge returned HTTP {status_code}: {detail}"),
            ));
        }
        Ok(parsed)
    }

    #[cfg(unix)]
    async fn send_unix_http(
        &self,
        method: Method,
        sock_path: &std::path::Path,
        path_and_query: &str,
        body: Option<Bytes>,
    ) -> NgcResult<(u16, Vec<u8>)> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::UnixStream;

        let body_bytes = body.unwrap_or_default();
        let req_bytes = build_http1_request(
            method.as_str(),
            path_and_query,
            &self.auth_token,
            &body_bytes,
        );
        let timeout = self.timeout;
        let max_bytes = self.max_response_bytes;
        let sock = sock_path.to_path_buf();

        let io_fut = async move {
            use std::os::unix::fs::{FileTypeExt as _, PermissionsExt as _};
            let meta = std::fs::symlink_metadata(&sock)?;
            if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "UNO unix endpoint must be a non-symlink socket (DOC-013, L3)",
                ));
            }
            if meta.permissions().mode() & 0o077 != 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "UNO unix socket must have strict 0600 permissions (SEC-040, L3)",
                ));
            }
            let mut stream = UnixStream::connect(&sock).await?;
            stream.write_all(&req_bytes).await?;
            stream.flush().await?;
            let mut raw = Vec::new();
            let cap = max_bytes.saturating_add(16 * 1024);
            let mut scratch = [0u8; 8192];
            loop {
                let n = stream.read(&mut scratch).await?;
                if n == 0 {
                    break;
                }
                if raw.len().saturating_add(n) > cap {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "UNO unix socket response exceeded size cap",
                    ));
                }
                raw.extend_from_slice(&scratch[..n]);
            }
            Ok::<_, std::io::Error>(raw)
        };

        let raw = tokio::time::timeout(timeout, io_fut)
            .await
            .map_err(|_| {
                self.redacted_err(
                    NgcErrorCode::DeadlineExceeded,
                    "UNO unix socket request timed out",
                )
            })?
            .map_err(|err| {
                self.redacted_err(
                    NgcErrorCode::Unavailable,
                    format!("UNO unix socket error: {err}"),
                )
            })?;

        parse_http1_response(&raw, self.max_response_bytes)
            .map_err(|msg| self.redacted_err(NgcErrorCode::UpstreamError, msg))
    }

    #[cfg(not(unix))]
    async fn send_unix_http(
        &self,
        _method: Method,
        _sock_path: &std::path::Path,
        _path_and_query: &str,
        _body: Option<Bytes>,
    ) -> NgcResult<(u16, Vec<u8>)> {
        Err(unsupported_feature(
            "unix:/// LibreOffice UNO socket transport is only supported on Unix platforms (DOC-013)",
        ))
    }

    fn redacted_err(&self, code: NgcErrorCode, msg: impl Into<String>) -> NgcErrorInfo {
        let raw = msg.into();
        let safe = self.redactor.redact_error_message(&raw);
        NgcErrorInfo::new(code, safe)
    }
}

impl LibreOfficeUnoBridge for LiveLibreOfficeClient {
    fn is_connected(&self) -> bool {
        true
    }

    fn description(&self) -> &'static str {
        match self.transport {
            UnoBridgeTransport::UnixSocket(_) => "Live LibreOffice UNO bridge (unix socket)",
            UnoBridgeTransport::LoopbackHttp(_) => "Live LibreOffice UNO bridge (loopback HTTP)",
        }
    }
}

fn parse_and_build_transport(
    config: &LiveLibreOfficeConfig,
    timeout: Duration,
    max_response_bytes: usize,
) -> NgcResult<(UnoBridgeTransport, Option<HttpClient>)> {
    let ep = config.endpoint.trim();
    if ep.is_empty() || ep.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(error_with_gap_code(
            NgcErrorCode::InvalidArgument,
            "GAP_VALIDATION_ERROR",
            "UNO endpoint must be non-empty without whitespace or control chars (DOC-013)",
        ));
    }

    if let Some(rest) = ep.strip_prefix("unix://") {
        if !rest.starts_with('/') || rest.split('/').any(|seg| seg == "..") {
            return Err(error_with_gap_code(
                NgcErrorCode::InvalidArgument,
                "GAP_VALIDATION_ERROR",
                "unix:/// UNO endpoint must be a normalized absolute socket path (DOC-013)",
            ));
        }
        return Ok((UnoBridgeTransport::UnixSocket(PathBuf::from(rest)), None));
    }

    let url = Url::parse(ep).map_err(|_| {
        error_with_gap_code(
            NgcErrorCode::InvalidArgument,
            "GAP_VALIDATION_ERROR",
            "UNO endpoint must be a valid unix:/// path or loopback http:// URL (DOC-013)",
        )
    })?;
    if url.scheme() != "http" {
        return Err(error_with_gap_code(
            NgcErrorCode::InvalidArgument,
            "GAP_VALIDATION_ERROR",
            "UNO HTTP endpoint must use loopback http:// (DOC-013)",
        ));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(forbidden(
            "UNO endpoint must not embed credentials/userinfo (INV-15, DOC-013)",
        ));
    }
    if !config.allow_loopback_http {
        return Err(forbidden(
            "HTTP UNO endpoint requires explicit allow_loopback_http = true (DOC-013)",
        ));
    }
    let host = url.host_str().unwrap_or("");
    let is_loopback = host.eq_ignore_ascii_case("localhost")
        || host
            .trim_matches(['[', ']'])
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
    if !is_loopback {
        return Err(forbidden(
            "non-loopback UNO HTTP endpoint is strictly forbidden (DOC-013)",
        ));
    }
    let base = ep.trim_end_matches('/').to_owned();
    let policy =
        EgressPolicy::for_branch(&base, true, std::iter::empty::<&str>()).map_err(|e| {
            error_with_gap_code(
                NgcErrorCode::InvalidArgument,
                "GAP_VALIDATION_ERROR",
                format!("invalid UNO loopback egress policy: {e}"),
            )
        })?;
    let client = HttpClient::new(policy)
        .with_timeout(timeout)
        .with_max_response_bytes(max_response_bytes)
        .with_max_redirects(0);
    Ok((UnoBridgeTransport::LoopbackHttp(base), Some(client)))
}

#[cfg(unix)]
fn build_http1_request(method: &str, path_and_query: &str, token: &str, body: &[u8]) -> Vec<u8> {
    let mut head = format!(
        "{method} {path_and_query} HTTP/1.1\r\nHost: localhost\r\nX-GAP-UNO-Token: {token}\r\nConnection: close\r\n"
    );
    if !body.is_empty() {
        head.push_str("Content-Type: application/json\r\n");
        head.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    head.push_str("\r\n");
    let mut out = head.into_bytes();
    out.extend_from_slice(body);
    out
}

#[cfg(unix)]
fn parse_http1_response(raw: &[u8], max_body_bytes: usize) -> Result<(u16, Vec<u8>), String> {
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "malformed HTTP/1.1 response from UNO unix socket".to_owned())?;
    let header_str = std::str::from_utf8(&raw[..sep])
        .map_err(|_| "non-UTF-8 HTTP headers from UNO unix socket".to_owned())?;
    let status_line = header_str
        .lines()
        .next()
        .ok_or_else(|| "missing HTTP status line from UNO unix socket".to_owned())?;
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| "invalid HTTP status code from UNO unix socket".to_owned())?;
    let body = &raw[sep + 4..];
    if body.len() > max_body_bytes {
        return Err("UNO unix socket response body exceeds 4 MiB cap (DOC-014)".to_owned());
    }
    Ok((status_code, body.to_vec()))
}

fn percent_encode_query(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            out.push('%');
            let hex = format!("{b:02X}");
            out.push_str(&hex);
        }
    }
    out
}

fn spotlight_live_doc(val: &mut JsonValue, trust_tier: TrustTier) {
    if let Some(title) = val.get_mut("title")
        && let Some(s) = title.as_str()
    {
        *title = JsonValue::String(spotlight_text("libreoffice_uno", trust_tier, s, true));
    }
    if let Some(blocks) = val.get_mut("blocks").and_then(JsonValue::as_array_mut) {
        for block in blocks {
            for field in ["text", "block_id"] {
                if let Some(slot) = block.get_mut(field)
                    && let Some(s) = slot.as_str()
                {
                    *slot =
                        JsonValue::String(spotlight_text("libreoffice_uno", trust_tier, s, true));
                }
            }
            if let Some(sheet) = block
                .get_mut("location")
                .and_then(|loc| loc.get_mut("sheet"))
                && let Some(s) = sheet.as_str()
            {
                *sheet = JsonValue::String(spotlight_text("libreoffice_uno", trust_tier, s, true));
            }
        }
    }
}

fn spotlight_apply_preview(val: &mut JsonValue, trust_tier: TrustTier) {
    if let Some(items) = val.get_mut("preview").and_then(JsonValue::as_array_mut) {
        for item in items {
            for field in ["before", "after"] {
                if let Some(slot) = item.get_mut(field)
                    && let Some(s) = slot.as_str()
                    && !s.is_empty()
                {
                    *slot =
                        JsonValue::String(spotlight_text("libreoffice_uno", trust_tier, s, true));
                }
            }
        }
    }
}

const APPROVAL_PROOF_DOMAIN_V2: &[u8] = b"gap-approval-v2";
const APPROVAL_CLOCK_SKEW_TOLERANCE_MS: i64 = 30_000;
const MAX_APPROVAL_AGE_MS: i64 = 300_000;
const MAX_REPLAY_ENTRIES_PER_TENANT: usize = 1_024;

fn push_len_prefixed(buf: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    buf.extend_from_slice(&len.to_le_bytes());
    buf.extend_from_slice(bytes);
}

/// Verifies a `gap-approval-v2` Ed25519 [`gap_proto::ngc::v1::ApprovalProof`] for live UNO writes
/// (`DOC-015`, `NGC-032`, `INV-09`).
///
/// # Errors
///
/// Fails closed if the proof is missing, stale, future-dated, malformed, fails signature
/// verification, or replays an already-consumed `(tenant_id, approval_id)`.
#[allow(clippy::too_many_arguments)]
pub fn verify_uno_approval_v2(
    verifying_key: &gap_sec::authn::crypto::Ed25519VerifyingKey,
    approval: Option<&gap_proto::ngc::v1::ApprovalProof>,
    tenant_id: &str,
    target_branch: &str,
    operation: &str,
    args_hash_hex: &str,
    idempotency_key: &str,
    replay: &std::sync::Mutex<
        std::collections::HashMap<String, std::collections::VecDeque<String>>,
    >,
) -> NgcResult<()> {
    let deny = |msg: &str| {
        error_with_gap_code(NgcErrorCode::PermissionDenied, "GAP_APPROVAL_REQUIRED", msg)
    };
    let Some(proof) = approval else {
        return Err(deny("office_live_apply requires ApprovalProof (DOC-015)"));
    };
    let Some(decided_at) = proof.decided_at.as_ref() else {
        return Err(deny("ApprovalProof missing decided_at timestamp"));
    };
    if proof.approval_id.trim().is_empty()
        || proof.decided_by.trim().is_empty()
        || proof.signature.trim().is_empty()
        || idempotency_key.trim().is_empty()
        || !(0..1_000_000_000).contains(&decided_at.nanos)
    {
        return Err(deny("ApprovalProof or idempotency_key malformed"));
    }
    let decided_ms = decided_at
        .seconds
        .checked_mul(1_000)
        .and_then(|s| s.checked_add(i64::from(decided_at.nanos / 1_000_000)))
        .ok_or_else(|| deny("ApprovalProof timestamp overflow"))?;
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0_i64, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX));
    if decided_ms > now_ms.saturating_add(APPROVAL_CLOCK_SKEW_TOLERANCE_MS)
        || now_ms.saturating_sub(decided_ms) > MAX_APPROVAL_AGE_MS
    {
        return Err(deny("ApprovalProof timestamp outside validity window"));
    }
    let raw_sig = gap_sec::crypto::base64url_decode(&proof.signature)
        .map_err(|_| deny("ApprovalProof signature must be valid base64url"))?;
    let mut msg = Vec::new();
    push_len_prefixed(&mut msg, APPROVAL_PROOF_DOMAIN_V2);
    push_len_prefixed(&mut msg, tenant_id.as_bytes());
    push_len_prefixed(&mut msg, target_branch.as_bytes());
    push_len_prefixed(&mut msg, proof.approval_id.as_bytes());
    push_len_prefixed(&mut msg, proof.decided_by.as_bytes());
    msg.extend_from_slice(&decided_at.seconds.to_le_bytes());
    msg.extend_from_slice(&decided_at.nanos.to_le_bytes());
    push_len_prefixed(&mut msg, operation.as_bytes());
    push_len_prefixed(&mut msg, args_hash_hex.as_bytes());
    push_len_prefixed(&mut msg, idempotency_key.as_bytes());
    verifying_key
        .verify(&msg, &raw_sig)
        .map_err(|_| deny("invalid ApprovalProof Ed25519 signature or binding"))?;

    let mut guard = replay
        .lock()
        .map_err(|_| NgcErrorInfo::new(NgcErrorCode::Internal, "approval replay lock poisoned"))?;
    let bucket = guard.entry(tenant_id.to_owned()).or_default();
    if bucket.iter().any(|id| id == &proof.approval_id) {
        return Err(deny("ApprovalProof approval_id replay rejected"));
    }
    while bucket.len() >= MAX_REPLAY_ENTRIES_PER_TENANT {
        bucket.pop_front();
    }
    bucket.push_back(proof.approval_id.clone());
    Ok(())
}
