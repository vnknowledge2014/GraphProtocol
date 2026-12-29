//! Pluggable AI video/film generation provider connectors over unified `gap-net` egress
//! (`MED-009`..`MED-014`, `ADR-066`, `SEC-075`, `INV-15`, `FED-008`).

pub mod comfyui;
pub mod kling;
pub mod omnistudio;
pub mod veo;

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use gap_core::config::{MediaProviderKind, MediaProviderSpec};
use gap_net::{HttpClient, HttpRequest, TlsClientConfig};
use gap_sec::egress::EgressPolicy;
use gap_sec::vault::Redactor;
use http::Method;
use http::header::{CONTENT_TYPE, HeaderName, HeaderValue};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::Url;

use crate::error::MediaError;

/// Default per-provider HTTP timeout (`30s`).
pub const DEFAULT_PROVIDER_TIMEOUT_MS: u64 = 30_000;
/// Default polling interval (`250ms` fallback when unset).
pub const DEFAULT_POLL_INTERVAL_MS: u64 = 250;
/// Default maximum poll attempts per generation job.
pub const DEFAULT_MAX_POLL_ATTEMPTS: u32 = 30;
/// Default maximum JSON metadata body accepted from a provider (`4 MiB`).
pub const MAX_PROVIDER_JSON_BYTES: usize = 4 * 1024 * 1024;

/// Boxed `Send` future used by [`MediaProvider`] for dyn-compatibility.
pub type BoxProviderFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Resolved provider-only outbound credential (`INV-15`, `FED-008`).
///
/// Caller bearer tokens are NEVER copied into [`ProviderAuth`].
#[derive(Clone, Default)]
pub enum ProviderAuth {
    /// No outbound authentication header.
    #[default]
    None,
    /// `Authorization: Bearer <token>`.
    Bearer(String),
    /// Custom API key header `<name>: <value>`.
    ApiKey {
        /// RFC 9110 HTTP header name.
        name: String,
        /// Resolved secret header value.
        value: String,
    },
}

impl std::fmt::Debug for ProviderAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::None => f.write_str("ProviderAuth::None"),
            Self::Bearer(_) => f.write_str("ProviderAuth::Bearer([REDACTED])"),
            Self::ApiKey { name, .. } => f
                .debug_struct("ProviderAuth::ApiKey")
                .field("name", name)
                .field("value", &"[REDACTED]")
                .finish(),
        }
    }
}

/// Validated runtime configuration for constructing a [`MediaProvider`].
#[derive(Clone)]
pub struct ProviderRuntimeConfig {
    /// Declarative provider spec from `[branches.media].providers`.
    pub spec: MediaProviderSpec,
    /// Resolved provider-owned outbound credentials (never caller tokens).
    pub auth: ProviderAuth,
    /// Optional TLS/mTLS client config for `https://` endpoints.
    pub tls: Option<TlsClientConfig>,
    /// Shared secret redactor (`INV-15`).
    pub redactor: Arc<Redactor>,
    /// Maximum downloaded media artifact byte size.
    pub max_artifact_bytes: u64,
}

/// Normalized clip generation request passed to [`MediaProvider::submit_job`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProviderJobRequest {
    /// Prompt or scene script (treated as data, never interpolated into shells).
    pub prompt: String,
    /// Requested duration in seconds (`1..=300`).
    pub duration_secs: u64,
    /// Optional aspect ratio (e.g. `"16:9"`, `"9:16"`).
    pub aspect_ratio: Option<String>,
    /// Optional provider-specific workflow/graph JSON (e.g. ComfyUI prompt graph).
    pub workflow_json: Option<Value>,
    /// Idempotency token scoped per request.
    pub idempotency_key: String,
}

/// Handle returned when a provider accepts a generation job.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProviderJobHandle {
    /// Provider-assigned job or operation identifier.
    pub remote_job_id: String,
    /// Raw sanitized provider metadata.
    pub raw_metadata: Value,
}

/// Polled status returned by [`MediaProvider::poll_job`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ProviderJobState {
    /// Job accepted and waiting in queue.
    Queued,
    /// Job actively generating/rendering.
    Running {
        /// Optional provider progress hint in `0..=100`.
        progress_pct: Option<u8>,
    },
    /// Job completed with a downloadable artifact URL/path.
    Succeeded {
        /// Absolute URL (`https://` or loopback `http://`) pointing to the artifact.
        download_url: String,
        /// Optional MIME type hint from provider.
        mime_hint: Option<String>,
        /// Optional provider-reported spend (server enforces cap independently).
        cost_spent_micros: Option<u64>,
    },
    /// Job terminated with failure.
    Failed {
        /// Untrusted provider diagnostic message (spotlighted & redacted by caller).
        reason: String,
    },
    /// Job cancelled upstream.
    Cancelled,
}

/// Uniform trait implemented by `ComfyUI`, `Veo`, `Kling`, and `OmniStudio` connectors (`MED-009`).
pub trait MediaProvider: Send + Sync {
    /// Unique provider slug matching [`MediaProviderSpec::id`].
    fn id(&self) -> &str;

    /// Provider wire protocol kind.
    fn kind(&self) -> MediaProviderKind;

    /// Configured deterministic micro-unit cost per rendered second (`MED-011`).
    fn cost_per_second_micros(&self) -> u64;

    /// Configured polling interval between status checks.
    fn poll_interval(&self) -> Duration;

    /// Configured maximum poll attempts.
    fn max_poll_attempts(&self) -> u32;

    /// Submits a generation job over `gap-net`.
    fn submit_job<'a>(
        &'a self,
        req: &'a ProviderJobRequest,
    ) -> BoxProviderFuture<'a, Result<ProviderJobHandle, MediaError>>;

    /// Polls the status of a previously submitted remote job.
    fn poll_job<'a>(
        &'a self,
        remote_job_id: &'a str,
    ) -> BoxProviderFuture<'a, Result<ProviderJobState, MediaError>>;

    /// Cooperatively requests cancellation of a remote job.
    fn cancel_job<'a>(
        &'a self,
        remote_job_id: &'a str,
    ) -> BoxProviderFuture<'a, Result<(), MediaError>>;

    /// Streams/downloads a completed media payload bounded by `max_artifact_bytes`.
    fn download_media<'a>(
        &'a self,
        download_url: &'a str,
    ) -> BoxProviderFuture<'a, Result<(Bytes, Option<String>), MediaError>>;
}

/// Shared `gap-net` transport wrapper reused by all 4 provider connectors (`MED-010`).
#[derive(Clone)]
pub(crate) struct ProviderHttp {
    pub(crate) id: String,
    pub(crate) kind: MediaProviderKind,
    pub(crate) base_url: String,
    pub(crate) base_origin: (String, String, u16),
    pub(crate) auth: ProviderAuth,
    pub(crate) client: HttpClient,
    pub(crate) redactor: Arc<Redactor>,
    pub(crate) timeout: Duration,
    pub(crate) poll_interval: Duration,
    pub(crate) max_poll_attempts: u32,
    pub(crate) cost_per_second_micros: u64,
    pub(crate) max_artifact_bytes: u64,
}

impl ProviderHttp {
    pub(crate) fn new(cfg: ProviderRuntimeConfig) -> Result<Self, MediaError> {
        let ep = cfg.spec.endpoint.trim().trim_end_matches('/');
        let parsed = Url::parse(ep).map_err(|_| {
            MediaError::Validation(format!(
                "media provider `{}` endpoint is not a valid URL (MED-010)",
                cfg.spec.id
            ))
        })?;
        if !matches!(parsed.scheme(), "http" | "https")
            || !parsed.username().is_empty()
            || parsed.password().is_some()
        {
            return Err(MediaError::Forbidden(format!(
                "media provider `{}` endpoint must be http/https without embedded credentials (INV-15)",
                cfg.spec.id
            )));
        }
        let is_loopback = {
            let host = parsed.host_str().unwrap_or("");
            host.eq_ignore_ascii_case("localhost")
                || host
                    .trim_matches(['[', ']'])
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback())
        };
        if parsed.scheme() == "http" && (!cfg.spec.allow_loopback || !is_loopback) {
            return Err(MediaError::Forbidden(format!(
                "media provider `{}` requires https:// outside loopback (MED-010)",
                cfg.spec.id
            )));
        }
        let base_origin = url_origin(&parsed)?;
        match &cfg.auth {
            ProviderAuth::Bearer(tok) => {
                cfg.redactor
                    .register_secret(&gap_sec::vault::SecretString::from_slice(tok));
            }
            ProviderAuth::ApiKey { value, .. } => {
                cfg.redactor
                    .register_secret(&gap_sec::vault::SecretString::from_slice(value));
            }
            ProviderAuth::None => {}
        }
        // Only authorize cleartext http:// for strictly loopback http:// endpoints (`H2`, `MED-010`).
        let allow_insecure_loopback =
            cfg.spec.allow_loopback && parsed.scheme() == "http" && is_loopback;
        let policy = EgressPolicy::for_branch(ep, allow_insecure_loopback, &cfg.spec.egress_allow)
            .map_err(|err| {
                MediaError::Validation(format!(
                    "invalid egress policy for media provider `{}`: {err}",
                    cfg.spec.id
                ))
            })?;
        let timeout = Duration::from_millis(
            cfg.spec
                .timeout_ms
                .unwrap_or(DEFAULT_PROVIDER_TIMEOUT_MS)
                .max(100),
        );
        let client = HttpClient::new(policy)
            .with_optional_tls(cfg.tls)
            .with_timeout(timeout)
            .with_max_response_bytes(MAX_PROVIDER_JSON_BYTES)
            .with_max_redirects(0);
        Ok(Self {
            id: cfg.spec.id,
            kind: cfg.spec.kind,
            base_url: ep.to_owned(),
            base_origin,
            auth: cfg.auth,
            client,
            redactor: cfg.redactor,
            timeout,
            poll_interval: Duration::from_millis(
                cfg.spec
                    .poll_interval_ms
                    .unwrap_or(DEFAULT_POLL_INTERVAL_MS)
                    .max(1),
            ),
            max_poll_attempts: cfg
                .spec
                .max_poll_attempts
                .unwrap_or(DEFAULT_MAX_POLL_ATTEMPTS)
                .max(1),
            cost_per_second_micros: cfg.spec.cost_per_second_micros,
            max_artifact_bytes: cfg.max_artifact_bytes,
        })
    }

    pub(crate) fn redact_err(&self, msg: impl Into<String>) -> String {
        self.redactor.redact_error_message(&msg.into())
    }

    pub(crate) fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base_url)
    }

    pub(crate) fn apply_auth(&self, mut req: HttpRequest) -> Result<HttpRequest, MediaError> {
        match &self.auth {
            ProviderAuth::None => Ok(req),
            ProviderAuth::Bearer(tok) => req.with_bearer_token(tok).map_err(|err| {
                MediaError::Validation(self.redact_err(format!("invalid bearer auth: {err}")))
            }),
            ProviderAuth::ApiKey { name, value } => {
                let hdr_name = HeaderName::from_bytes(name.as_bytes()).map_err(|_| {
                    MediaError::Validation(format!("invalid provider API key header `{name}`"))
                })?;
                let mut hdr_val = HeaderValue::from_str(value).map_err(|_| {
                    MediaError::Validation("invalid provider API key header value".to_owned())
                })?;
                hdr_val.set_sensitive(true);
                req = req.with_header(hdr_name, hdr_val);
                Ok(req)
            }
        }
    }

    pub(crate) async fn send_json(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
        idempotency_key: Option<&str>,
    ) -> Result<Value, MediaError> {
        let mut req = HttpRequest::new(method, self.url(path))
            .with_timeout(self.timeout)
            .with_max_response_bytes(MAX_PROVIDER_JSON_BYTES)
            .with_max_redirects(0);
        req = self.apply_auth(req)?;
        if let Some(key) = idempotency_key
            && !key.trim().is_empty()
            && let Ok(val) = HeaderValue::from_str(key.trim())
        {
            req = req.with_header(HeaderName::from_static("idempotency-key"), val);
        }
        if let Some(payload) = body {
            let encoded = serde_json::to_vec(payload)
                .map_err(|e| MediaError::Internal(format!("encode provider JSON: {e}")))?;
            req = req.with_header(CONTENT_TYPE, HeaderValue::from_static("application/json"));
            req.body = Bytes::from(encoded);
        }
        let resp = self.client.send(req).await.map_err(|err| {
            MediaError::EngineFailed(
                self.redact_err(format!("provider `{}` HTTP error: {err}", self.id)),
            )
        })?;
        let status = resp.status.as_u16();
        let parsed: Value = serde_json::from_slice(&resp.body).unwrap_or_else(|_| {
            Value::String(
                String::from_utf8_lossy(&resp.body)
                    .chars()
                    .take(240)
                    .collect(),
            )
        });
        if !(200..300).contains(&status) {
            let raw_detail = parsed
                .get("error")
                .and_then(Value::as_str)
                .or_else(|| parsed.as_str())
                .unwrap_or("upstream error");
            let safe_detail = crate::artifact::spotlight_text(
                gap_core::snapshot::TrustTier::T2,
                "media_provider",
                raw_detail,
            );
            return Err(MediaError::EngineFailed(self.redact_err(format!(
                "provider `{}` returned HTTP {status}: {safe_detail}",
                self.id
            ))));
        }
        Ok(parsed)
    }

    pub(crate) async fn download_bytes(
        &self,
        download_url: &str,
    ) -> Result<(Bytes, Option<String>), MediaError> {
        let parsed = Url::parse(download_url).map_err(|_| {
            MediaError::Forbidden("provider download_url is not a valid URL (MED-010)".to_owned())
        })?;
        if !matches!(parsed.scheme(), "http" | "https")
            || !parsed.username().is_empty()
            || parsed.password().is_some()
        {
            return Err(MediaError::Forbidden(
                "provider download_url must use http/https without embedded credentials (MED-010, INV-15)"
                    .to_owned(),
            ));
        }
        // Prevent cleartext HTTP downgrade on https:// providers or non-loopback hosts (`H2`, `MED-010`).
        if parsed.scheme() == "http"
            && (self.base_origin.0 == "https" || !is_loopback_host(&parsed))
        {
            return Err(MediaError::Forbidden(
                "provider download_url refuses cleartext http:// downgrade outside loopback (MED-010)"
                    .to_owned(),
            ));
        }
        let download_origin = url_origin(&parsed)?;
        let cap = usize::try_from(self.max_artifact_bytes.min(64 * 1024 * 1024))
            .unwrap_or(64 * 1024 * 1024);
        let req = HttpRequest::get(download_url)
            .with_timeout(self.timeout)
            .with_max_response_bytes(cap)
            .with_max_redirects(0);
        // Never leak provider credentials to cross-origin signed CDN / storage URLs (`H1`, `INV-15`).
        let req = if download_origin == self.base_origin {
            self.apply_auth(req)?
        } else {
            req
        };
        let resp = self.client.send(req).await.map_err(|err| {
            MediaError::EngineFailed(self.redact_err(format!(
                "provider `{}` media download error: {err}",
                self.id
            )))
        })?;
        if !resp.status.is_success() {
            return Err(MediaError::EngineFailed(self.redact_err(format!(
                "provider `{}` media download returned HTTP {}",
                self.id,
                resp.status.as_u16()
            ))));
        }
        let mime = resp
            .headers
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.split(';').next().unwrap_or(s).trim().to_owned());
        Ok((resp.body, mime))
    }
}

fn is_loopback_host(parsed: &Url) -> bool {
    let host = parsed.host_str().unwrap_or("");
    host.eq_ignore_ascii_case("localhost")
        || host
            .trim_matches(['[', ']'])
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

fn url_origin(parsed: &Url) -> Result<(String, String, u16), MediaError> {
    let scheme = parsed.scheme().to_ascii_lowercase();
    let host = parsed
        .host_str()
        .ok_or_else(|| MediaError::Forbidden("URL missing host (MED-010)".to_owned()))?
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let port = parsed.port_or_known_default().ok_or_else(|| {
        MediaError::Forbidden("URL scheme has no default port (MED-010)".to_owned())
    })?;
    Ok((scheme, host, port))
}

/// Validates a single-segment remote provider job ID strictly (`[A-Za-z0-9_.-]`, `M1`, `MED-010`).
pub(crate) fn validate_remote_id(id: &str) -> Result<&str, MediaError> {
    let trimmed = id.trim();
    if trimmed.is_empty()
        || trimmed.len() > 256
        || trimmed == "."
        || trimmed == ".."
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return Err(MediaError::Validation(
            "invalid remote provider job ID".to_owned(),
        ));
    }
    Ok(trimmed)
}

/// Validates a multi-segment remote operation path segment-by-segment (`[A-Za-z0-9_.-]`, `M1`).
pub(crate) fn validate_remote_path(path: &str) -> Result<String, MediaError> {
    let trimmed = path.trim();
    if trimmed.is_empty()
        || trimmed.len() > 256
        || trimmed.starts_with('/')
        || trimmed.ends_with('/')
    {
        return Err(MediaError::Validation(
            "invalid remote provider operation path".to_owned(),
        ));
    }
    let mut encoded = Vec::new();
    for seg in trimmed.split('/') {
        if seg.is_empty()
            || seg == "."
            || seg == ".."
            || !seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        {
            return Err(MediaError::Validation(
                "invalid segment in remote provider operation path".to_owned(),
            ));
        }
        encoded.push(
            percent_encoding::utf8_percent_encode(seg, percent_encoding::NON_ALPHANUMERIC)
                .to_string(),
        );
    }
    Ok(encoded.join("/"))
}

/// Constructs a concrete [`MediaProvider`] matching `cfg.spec.kind` (`MED-009`).
///
/// # Errors
///
/// Returns [`MediaError`] if endpoint validation or `gap-net` egress policy construction fails.
pub fn build_provider(cfg: ProviderRuntimeConfig) -> Result<Arc<dyn MediaProvider>, MediaError> {
    let http = ProviderHttp::new(cfg)?;
    match http.kind {
        MediaProviderKind::Comfyui => Ok(Arc::new(comfyui::ComfyUiProvider::new(http))),
        MediaProviderKind::Veo => Ok(Arc::new(veo::VeoProvider::new(http))),
        MediaProviderKind::Kling => Ok(Arc::new(kling::KlingProvider::new(http))),
        MediaProviderKind::Omnistudio => Ok(Arc::new(omnistudio::OmniStudioProvider::new(http))),
    }
}
