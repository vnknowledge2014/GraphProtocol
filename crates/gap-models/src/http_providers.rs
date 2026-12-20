//! Pure L1 HTTP wire codecs and transport abstractions for remote/local embedding providers
//! (`RTE-007`, `RTE-008`, `ING-039`, `WP-M13-02`).
//!
//! Performs **zero** socket I/O, DNS lookups, or TLS operations (`ARC-001`, `SEC-075`). Layer 5
//! (`gap-server`) supplies the `gap-net` + `EgressGuard`-backed [`EmbeddingHttpTransport`].

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use gap_core::error::{ErrorCode, GapError, GapResult};
use gap_core::secret::SecretString;
use gap_core::traits::{BoxFuture, Embedder};
use serde_json::{Map, Value, json};

use crate::postprocess::postprocess_provider_vector;
use crate::presets::ResolvedModelProfile;

/// Default batch size for HTTP embedding calls (`1..=512`).
pub const DEFAULT_HTTP_BATCH_SIZE: usize = 64;
/// Maximum permitted batch size for HTTP embedding calls.
pub const MAX_HTTP_BATCH_SIZE: usize = 512;
/// Default wall-clock timeout for control-plane HTTP embedding calls (`5s`).
pub const DEFAULT_HTTP_TIMEOUT: Duration = Duration::from_secs(5);
/// Default hard byte ceiling on HTTP embedding responses (`16 MiB`).
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
const MAX_HTTP_ERR_SNIPPET_CHARS: usize = 180;

const RESERVED_HEADER_NAMES: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "api-key",
    "x-api-key",
    "x-goog-api-key",
    "apikey",
    "content-type",
    "content-length",
    "transfer-encoding",
    "host",
    "cookie",
    "set-cookie",
];

/// Network locality classification derived by L5 from DNS-pinned IP resolution (`ING-039`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndpointLocality {
    /// Loopback (`127.0.0.0/8`, `::1`) or operator-configured `local_cidrs`.
    Local,
    /// Public / external cloud destination.
    Cloud,
}

/// Outbound JSON HTTP POST request built by L1 embedding wire codecs (`ING-039`).
///
/// [`fmt::Debug`] redacts sensitive headers and omits raw payloads (`INV-15`, `SEC-041`).
#[derive(Clone, PartialEq, Eq)]
pub struct EmbeddingHttpRequest {
    /// Target endpoint URL (`https://...` or explicitly permitted local `http://...`).
    pub url: String,
    /// Request HTTP headers as `(name, value)` pairs.
    pub headers: Vec<(String, String)>,
    /// UTF-8 JSON request body.
    pub body: String,
    /// Per-request wall-clock timeout.
    pub timeout: Duration,
    /// Hard byte ceiling on the HTTP response payload.
    pub max_response_bytes: usize,
    /// Runtime cloud opt-in policy checked by L5 after DNS resolution (`ING-039`).
    pub allow_cloud_embeddings: bool,
}

impl fmt::Debug for EmbeddingHttpRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EmbeddingHttpRequest")
            .field("url", &redact_url_query_and_fragment(&self.url))
            .field("headers", &RedactedHeaders(&self.headers))
            .field("body_len", &self.body.len())
            .field("timeout", &self.timeout)
            .field("max_response_bytes", &self.max_response_bytes)
            .field("allow_cloud_embeddings", &self.allow_cloud_embeddings)
            .finish()
    }
}

/// Bounded HTTP response returned by [`EmbeddingHttpTransport::post_json`] (`ING-039`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmbeddingHttpResponse {
    /// HTTP status code returned by the provider.
    pub status_code: u16,
    /// UTF-8 response payload bounded by `max_response_bytes`.
    pub body: String,
    /// Locality classified from pinned IP resolution.
    pub locality: EndpointLocality,
}

/// Typed transport failure returned by [`EmbeddingHttpTransport`] (`ING-039`, `RTE-009`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EmbeddingTransportError {
    /// Resolved target is [`EndpointLocality::Cloud`] while `allow_cloud_embeddings == false`.
    CloudEmbeddingsDisabled,
    /// Resolved [`EndpointLocality::Cloud`] target used cleartext `http://` instead of `https://`.
    CloudRequiresHttps,
    /// Egress policy, private/metadata IP block, `localhost` pin, or cleartext policy denied request.
    BlockedEgress(String),
    /// Request exceeded wall-clock timeout.
    Timeout,
    /// Provider returned a non-2xx HTTP status code.
    HttpStatus {
        /// HTTP status code.
        status: u16,
        /// Sanitized, bounded diagnostic message.
        message: String,
    },
    /// Underlying network, TLS, framing, or response-size failure.
    Network(String),
}

impl EmbeddingTransportError {
    /// Returns `true` when this error represents a fail-closed security or policy violation
    /// (as opposed to a transient network/provider outage that may degrade to BM25 per `INV-17`).
    #[must_use]
    pub const fn is_policy_error(&self) -> bool {
        matches!(
            self,
            Self::CloudEmbeddingsDisabled | Self::CloudRequiresHttps | Self::BlockedEgress(_)
        )
    }

    /// Converts this transport error into a canonical [`GapError`].
    #[must_use]
    pub fn into_gap_error(self) -> GapError {
        match self {
            Self::CloudEmbeddingsDisabled => GapError::new(
                ErrorCode::Forbidden,
                "cloud embedding endpoint blocked (`allow_cloud_embeddings = false`, ING-039)",
            ),
            Self::CloudRequiresHttps => GapError::new(
                ErrorCode::Forbidden,
                "cloud embedding endpoint requires https:// with TLS 1.3 (ING-039)",
            ),
            Self::BlockedEgress(reason) => GapError::new(
                ErrorCode::Forbidden,
                format!("embedding egress blocked: {reason}"),
            ),
            Self::Timeout => {
                GapError::new(ErrorCode::BranchTimeout, "embedding HTTP request timed out")
            }
            Self::HttpStatus { status, message } => {
                let code = match status {
                    401 => ErrorCode::Unauthenticated,
                    403 => ErrorCode::Forbidden,
                    429 => ErrorCode::RateLimited,
                    400 | 404 | 422 => ErrorCode::ValidationError,
                    _ => ErrorCode::BranchUnavailable,
                };
                GapError::new(
                    code,
                    format!("embedding provider returned HTTP {status}: {message}"),
                )
            }
            Self::Network(reason) => GapError::new(
                ErrorCode::BranchUnavailable,
                format!("embedding HTTP transport error: {reason}"),
            ),
        }
    }
}

impl fmt::Display for EmbeddingTransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CloudEmbeddingsDisabled => {
                f.write_str("cloud embedding endpoint blocked (`allow_cloud_embeddings = false`)")
            }
            Self::CloudRequiresHttps => f.write_str("cloud embedding endpoint requires https://"),
            Self::BlockedEgress(msg) => write!(f, "embedding egress blocked: {msg}"),
            Self::Timeout => f.write_str("embedding HTTP request timed out"),
            Self::HttpStatus { status, message } => {
                write!(f, "embedding provider HTTP {status}: {message}")
            }
            Self::Network(msg) => write!(f, "embedding transport error: {msg}"),
        }
    }
}

impl std::error::Error for EmbeddingTransportError {}

/// Asynchronous JSON-over-HTTP transport implemented in L5 (`gap-server`) over `gap-net` +
/// `EgressGuard` (`ING-039`).
///
/// Async signature ensures L5 can offload blocking `gap-net` socket I/O via `spawn_blocking`
/// without stalling Tokio worker threads or blocking timeout preemption.
pub trait EmbeddingHttpTransport: Send + Sync + fmt::Debug {
    /// Executes an outbound JSON `POST` request within timeout and response-byte bounds.
    fn post_json<'a>(
        &'a self,
        req: EmbeddingHttpRequest,
    ) -> BoxFuture<'a, Result<EmbeddingHttpResponse, EmbeddingTransportError>>;
}

impl<T: EmbeddingHttpTransport + ?Sized> EmbeddingHttpTransport for Arc<T> {
    fn post_json<'a>(
        &'a self,
        req: EmbeddingHttpRequest,
    ) -> BoxFuture<'a, Result<EmbeddingHttpResponse, EmbeddingTransportError>> {
        (**self).post_json(req)
    }
}

/// Authentication header strategy for HTTP embedding providers (`INV-15`, `SEC-041`).
///
/// All secret variants wrap [`SecretString`] (zeroized on drop, redacted in `Debug`).
#[derive(Clone, Default)]
pub enum EmbeddingAuth {
    /// No authentication header (typical for loopback Ollama, TEI, vLLM, or `llama.cpp`).
    #[default]
    None,
    /// `Authorization: Bearer <token>`.
    Bearer(SecretString),
    /// `api-key: <token>` (Azure OpenAI and compatible gateways).
    ApiKey(SecretString),
    /// `x-goog-api-key: <token>` (Google Gemini API — never placed in URL query string).
    XGoogApiKey(SecretString),
}

impl EmbeddingAuth {
    /// Builds [`Self::Bearer`] wrapping `token` in [`SecretString`].
    #[must_use]
    pub fn bearer(token: impl Into<String>) -> Self {
        Self::Bearer(SecretString::new(token.into()))
    }

    /// Builds [`Self::ApiKey`] wrapping `token` in [`SecretString`].
    #[must_use]
    pub fn api_key(token: impl Into<String>) -> Self {
        Self::ApiKey(SecretString::new(token.into()))
    }

    /// Builds [`Self::XGoogApiKey`] wrapping `token` in [`SecretString`].
    #[must_use]
    pub fn x_goog_api_key(token: impl Into<String>) -> Self {
        Self::XGoogApiKey(SecretString::new(token.into()))
    }

    fn apply_headers(&self, headers: &mut Vec<(String, String)>, gemini_mode: bool) {
        match self {
            Self::None => {}
            Self::Bearer(secret) => {
                headers.push((
                    "authorization".to_owned(),
                    format!("Bearer {}", secret.expose_secret()),
                ));
            }
            Self::ApiKey(secret) => {
                let name = if gemini_mode {
                    "x-goog-api-key"
                } else {
                    "api-key"
                };
                headers.push((name.to_owned(), secret.expose_secret().clone()));
            }
            Self::XGoogApiKey(secret) => {
                headers.push(("x-goog-api-key".to_owned(), secret.expose_secret().clone()));
            }
        }
    }
}

impl fmt::Debug for EmbeddingAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => f.write_str("None"),
            Self::Bearer(_) => f.write_str("Bearer(***)"),
            Self::ApiKey(_) => f.write_str("ApiKey(***)"),
            Self::XGoogApiKey(_) => f.write_str("XGoogApiKey(***)"),
        }
    }
}

/// Shared configuration across all 4 HTTP embedding dialects (`RTE-007`, `ING-039`).
#[derive(Clone)]
pub struct HttpEmbedderConfig {
    /// Base or full target endpoint URL (`http://...` or `https://...`).
    pub endpoint: String,
    /// Resolved model preset / custom dimension & prefix profile.
    pub profile: ResolvedModelProfile,
    /// Authentication header credential (zeroized on drop, redacted in `Debug`).
    pub auth: EmbeddingAuth,
    /// Optional API version query parameter (e.g. Azure OpenAI `?api-version=2024-06-01`).
    pub api_version: Option<String>,
    /// Optional non-reserved custom HTTP headers.
    pub extra_headers: Vec<(String, String)>,
    /// Cloud opt-in flag forwarded to [`EmbeddingHttpTransport`] (`default: false`, `ING-039`).
    pub allow_cloud_embeddings: bool,
    /// Maximum inputs per HTTP batch request (`1..=512`, default `64`).
    pub batch_size: usize,
    /// Per-request wall-clock timeout (default `5s`).
    pub timeout: Duration,
    /// Hard response body byte cap (default `16 MiB`).
    pub max_response_bytes: usize,
    /// Optional OpenAI-compatible `input_type` value for queries (e.g. Voyage/Jina gateways).
    pub openai_query_input_type: Option<String>,
    /// Optional OpenAI-compatible `input_type` value for passages.
    pub openai_passage_input_type: Option<String>,
}

impl HttpEmbedderConfig {
    /// Creates a default [`HttpEmbedderConfig`] for `endpoint` and `profile`.
    #[must_use]
    pub fn new(endpoint: impl Into<String>, profile: ResolvedModelProfile) -> Self {
        Self {
            endpoint: endpoint.into(),
            profile,
            auth: EmbeddingAuth::None,
            api_version: None,
            extra_headers: Vec::new(),
            allow_cloud_embeddings: false,
            batch_size: DEFAULT_HTTP_BATCH_SIZE,
            timeout: DEFAULT_HTTP_TIMEOUT,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            openai_query_input_type: None,
            openai_passage_input_type: None,
        }
    }

    /// Sets the authentication strategy.
    #[must_use]
    pub fn with_auth(mut self, auth: EmbeddingAuth) -> Self {
        self.auth = auth;
        self
    }

    /// Sets the optional API version query parameter (Azure OpenAI).
    #[must_use]
    pub fn with_api_version(mut self, api_version: Option<String>) -> Self {
        self.api_version = api_version;
        self
    }

    /// Sets additional custom HTTP headers.
    #[must_use]
    pub fn with_extra_headers(mut self, headers: Vec<(String, String)>) -> Self {
        self.extra_headers = headers;
        self
    }

    /// Sets whether cloud destinations are permitted (`ING-039`).
    #[must_use]
    pub const fn with_allow_cloud_embeddings(mut self, allow: bool) -> Self {
        self.allow_cloud_embeddings = allow;
        self
    }

    /// Sets the per-request batch size (`1..=512`).
    #[must_use]
    pub const fn with_batch_size(mut self, batch_size: usize) -> Self {
        self.batch_size = batch_size;
        self
    }

    /// Sets the per-request wall-clock timeout.
    #[must_use]
    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Sets the hard response body byte cap.
    #[must_use]
    pub const fn with_max_response_bytes(mut self, max_bytes: usize) -> Self {
        self.max_response_bytes = max_bytes;
        self
    }

    /// Sets optional OpenAI-compatible `input_type` hints for query vs passage encoding.
    #[must_use]
    pub fn with_openai_input_types(
        mut self,
        query_input_type: Option<String>,
        passage_input_type: Option<String>,
    ) -> Self {
        self.openai_query_input_type = query_input_type;
        self.openai_passage_input_type = passage_input_type;
        self
    }

    fn validate(&self) -> GapResult<()> {
        validate_endpoint_url(&self.endpoint)?;
        if let Some(ref raw_ver) = self.api_version {
            validate_api_version(raw_ver)?;
        }
        if self.batch_size == 0 || self.batch_size > MAX_HTTP_BATCH_SIZE {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                format!(
                    "embedding batch_size {} out of bounds (1..={MAX_HTTP_BATCH_SIZE})",
                    self.batch_size
                ),
            ));
        }
        if self.timeout.is_zero() {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                "embedding HTTP timeout must be greater than 0",
            ));
        }
        if self.max_response_bytes == 0 {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                "embedding max_response_bytes must be greater than 0",
            ));
        }
        for (name, value) in &self.extra_headers {
            let trimmed = name.trim();
            if trimmed.is_empty()
                || trimmed.chars().any(char::is_control)
                || value.chars().any(char::is_control)
            {
                return Err(GapError::new(
                    ErrorCode::ValidationError,
                    format!("invalid custom embedding HTTP header `{trimmed}`"),
                ));
            }
            if is_reserved_header_name(trimmed) {
                return Err(GapError::new(
                    ErrorCode::ValidationError,
                    format!("reserved embedding HTTP header `{trimmed}` cannot be overridden"),
                ));
            }
        }
        Ok(())
    }

    fn build_headers(&self, gemini_mode: bool) -> Vec<(String, String)> {
        let mut headers = Vec::with_capacity(self.extra_headers.len() + 1);
        self.auth.apply_headers(&mut headers, gemini_mode);
        for (k, v) in &self.extra_headers {
            if !is_reserved_header_name(k.trim()) {
                headers.push((k.trim().to_owned(), v.clone()));
            }
        }
        headers
    }
}

impl fmt::Debug for HttpEmbedderConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpEmbedderConfig")
            .field("endpoint", &redact_url_query_and_fragment(&self.endpoint))
            .field("profile", &self.profile)
            .field("auth", &self.auth)
            .field("api_version", &self.api_version)
            .field("extra_headers", &RedactedHeaders(&self.extra_headers))
            .field("allow_cloud_embeddings", &self.allow_cloud_embeddings)
            .field("batch_size", &self.batch_size)
            .field("timeout", &self.timeout)
            .field("max_response_bytes", &self.max_response_bytes)
            .finish()
    }
}

#[derive(Clone, Copy)]
enum EncodeRole {
    Passage,
    Query,
}

/// OpenAI-compatible `POST .../embeddings` embedder covering OpenAI, Azure OpenAI, Ollama `/v1`,
/// vLLM, HuggingFace TEI, `llama.cpp`, LM Studio, Voyage AI, Jina, Mistral, OpenRouter, and
/// LiteLLM (`RTE-007`, `RTE-008`, `ING-039`).
#[derive(Debug, Clone)]
pub struct OpenAiCompatEmbedder<T: EmbeddingHttpTransport = Arc<dyn EmbeddingHttpTransport>> {
    config: HttpEmbedderConfig,
    url: String,
    canonical_pin: String,
    transport: T,
}

impl<T: EmbeddingHttpTransport> OpenAiCompatEmbedder<T> {
    /// Constructs a validated [`OpenAiCompatEmbedder`] backed by `transport`.
    pub fn new(config: HttpEmbedderConfig, transport: T) -> GapResult<Self> {
        config.validate()?;
        let url = resolve_openai_embeddings_url(&config.endpoint, config.api_version.as_deref());
        let canonical_pin = config.profile.canonical_pin();
        Ok(Self {
            config,
            url,
            canonical_pin,
            transport,
        })
    }

    /// Resolved target URL (`POST .../embeddings`).
    #[must_use]
    pub fn endpoint_url(&self) -> &str {
        &self.url
    }

    /// Active [`ResolvedModelProfile`].
    #[must_use]
    pub const fn profile(&self) -> &ResolvedModelProfile {
        &self.config.profile
    }

    /// Encodes search queries using `profile.query_prefix` and optional `openai_query_input_type`.
    pub fn embed_queries_async<'a>(
        &'a self,
        queries: &'a [&'a str],
    ) -> BoxFuture<'a, GapResult<Vec<Vec<f32>>>> {
        self.encode_batched(queries, EncodeRole::Query)
    }

    fn encode_batched<'a>(
        &'a self,
        texts: &'a [&'a str],
        role: EncodeRole,
    ) -> BoxFuture<'a, GapResult<Vec<Vec<f32>>>> {
        Box::pin(async move {
            if texts.is_empty() {
                return Ok(Vec::new());
            }
            validate_non_empty_texts(texts)?;
            let mut all_vectors = Vec::with_capacity(texts.len());
            let native_dim = self.config.profile.native_dimensions_param();

            for chunk in texts.chunks(self.config.batch_size) {
                let prepared = apply_prefixes(chunk, &self.config.profile, role);
                let mut payload = Map::new();
                payload.insert("model".to_owned(), json!(self.config.profile.model_id));
                payload.insert("input".to_owned(), json!(prepared));
                payload.insert("encoding_format".to_owned(), json!("float"));
                if let Some(dim) = native_dim {
                    payload.insert("dimensions".to_owned(), json!(dim));
                }
                let input_type = match role {
                    EncodeRole::Query => self.config.openai_query_input_type.as_deref(),
                    EncodeRole::Passage => self.config.openai_passage_input_type.as_deref(),
                };
                if let Some(it) = input_type.map(str::trim).filter(|s| !s.is_empty()) {
                    payload.insert("input_type".to_owned(), json!(it));
                }

                let body = serialize_json_payload(&Value::Object(payload))?;
                let req = EmbeddingHttpRequest {
                    url: self.url.clone(),
                    headers: self.config.build_headers(false),
                    body,
                    timeout: self.config.timeout,
                    max_response_bytes: self.config.max_response_bytes,
                    allow_cloud_embeddings: self.config.allow_cloud_embeddings,
                };
                let resp = send_and_check(&self.transport, req).await?;
                let raw_vecs = parse_openai_response(&resp.body, chunk.len())?;
                for raw in raw_vecs {
                    let vec = postprocess_provider_vector(
                        raw,
                        self.config.profile.raw_dimension,
                        self.config.profile.truncate_dimension,
                        native_dim.is_some(),
                        self.config.profile.normalize_l2,
                    )?;
                    all_vectors.push(vec);
                }
            }
            Ok(all_vectors)
        })
    }
}

impl<T: EmbeddingHttpTransport> Embedder for OpenAiCompatEmbedder<T> {
    fn model_id(&self) -> &str {
        &self.canonical_pin
    }

    fn dimension(&self) -> usize {
        self.config.profile.effective_dimension
    }

    fn embed<'a>(&'a self, texts: &'a [&'a str]) -> BoxFuture<'a, GapResult<Vec<Vec<f32>>>> {
        self.encode_batched(texts, EncodeRole::Passage)
    }

    fn embed_queries<'a>(
        &'a self,
        queries: &'a [&'a str],
    ) -> BoxFuture<'a, GapResult<Vec<Vec<f32>>>> {
        self.encode_batched(queries, EncodeRole::Query)
    }
}

/// Native Ollama `POST .../api/embed` embedder (`RTE-007`, `RTE-008`, `ING-039`).
#[derive(Debug, Clone)]
pub struct OllamaNativeEmbedder<T: EmbeddingHttpTransport = Arc<dyn EmbeddingHttpTransport>> {
    config: HttpEmbedderConfig,
    url: String,
    canonical_pin: String,
    transport: T,
}

impl<T: EmbeddingHttpTransport> OllamaNativeEmbedder<T> {
    /// Constructs a validated [`OllamaNativeEmbedder`] backed by `transport`.
    pub fn new(config: HttpEmbedderConfig, transport: T) -> GapResult<Self> {
        config.validate()?;
        let url = resolve_ollama_embed_url(&config.endpoint);
        let canonical_pin = config.profile.canonical_pin();
        Ok(Self {
            config,
            url,
            canonical_pin,
            transport,
        })
    }

    /// Resolved target URL (`POST .../api/embed`).
    #[must_use]
    pub fn endpoint_url(&self) -> &str {
        &self.url
    }

    /// Active [`ResolvedModelProfile`].
    #[must_use]
    pub const fn profile(&self) -> &ResolvedModelProfile {
        &self.config.profile
    }

    /// Encodes search queries using `profile.query_prefix`.
    pub fn embed_queries_async<'a>(
        &'a self,
        queries: &'a [&'a str],
    ) -> BoxFuture<'a, GapResult<Vec<Vec<f32>>>> {
        self.encode_batched(queries, EncodeRole::Query)
    }

    fn encode_batched<'a>(
        &'a self,
        texts: &'a [&'a str],
        role: EncodeRole,
    ) -> BoxFuture<'a, GapResult<Vec<Vec<f32>>>> {
        Box::pin(async move {
            if texts.is_empty() {
                return Ok(Vec::new());
            }
            validate_non_empty_texts(texts)?;
            let mut all_vectors = Vec::with_capacity(texts.len());
            let native_dim = self.config.profile.native_dimensions_param();

            for chunk in texts.chunks(self.config.batch_size) {
                let prepared = apply_prefixes(chunk, &self.config.profile, role);
                let mut payload = Map::new();
                payload.insert("model".to_owned(), json!(self.config.profile.model_id));
                payload.insert("input".to_owned(), json!(prepared));
                payload.insert("truncate".to_owned(), json!(true));
                if let Some(dim) = native_dim {
                    payload.insert("dimensions".to_owned(), json!(dim));
                }

                let body = serialize_json_payload(&Value::Object(payload))?;
                let req = EmbeddingHttpRequest {
                    url: self.url.clone(),
                    headers: self.config.build_headers(false),
                    body,
                    timeout: self.config.timeout,
                    max_response_bytes: self.config.max_response_bytes,
                    allow_cloud_embeddings: self.config.allow_cloud_embeddings,
                };
                let resp = send_and_check(&self.transport, req).await?;
                let raw_vecs = parse_ollama_response(&resp.body, chunk.len())?;
                for raw in raw_vecs {
                    let vec = postprocess_provider_vector(
                        raw,
                        self.config.profile.raw_dimension,
                        self.config.profile.truncate_dimension,
                        native_dim.is_some(),
                        self.config.profile.normalize_l2,
                    )?;
                    all_vectors.push(vec);
                }
            }
            Ok(all_vectors)
        })
    }
}

impl<T: EmbeddingHttpTransport> Embedder for OllamaNativeEmbedder<T> {
    fn model_id(&self) -> &str {
        &self.canonical_pin
    }

    fn dimension(&self) -> usize {
        self.config.profile.effective_dimension
    }

    fn embed<'a>(&'a self, texts: &'a [&'a str]) -> BoxFuture<'a, GapResult<Vec<Vec<f32>>>> {
        self.encode_batched(texts, EncodeRole::Passage)
    }

    fn embed_queries<'a>(
        &'a self,
        queries: &'a [&'a str],
    ) -> BoxFuture<'a, GapResult<Vec<Vec<f32>>>> {
        self.encode_batched(queries, EncodeRole::Query)
    }
}

/// Native Google Gemini `POST .../models/{model}:batchEmbedContents` embedder (`RTE-007`,
/// `RTE-008`, `ING-039`).
///
/// Always transmits credentials via `x-goog-api-key` (or `Authorization: Bearer`) header — never
/// in the URL query string (`SEC-041`).
#[derive(Clone)]
pub struct GeminiEmbedder<T: EmbeddingHttpTransport = Arc<dyn EmbeddingHttpTransport>> {
    config: HttpEmbedderConfig,
    url: String,
    resource_model: String,
    canonical_pin: String,
    transport: T,
}

impl<T: EmbeddingHttpTransport> fmt::Debug for GeminiEmbedder<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GeminiEmbedder")
            .field("config", &self.config)
            .field("url", &redact_url_query_and_fragment(&self.url))
            .field("resource_model", &self.resource_model)
            .field("canonical_pin", &self.canonical_pin)
            .field("transport", &self.transport)
            .finish()
    }
}

impl<T: EmbeddingHttpTransport> GeminiEmbedder<T> {
    /// Constructs a validated [`GeminiEmbedder`] backed by `transport`.
    pub fn new(config: HttpEmbedderConfig, transport: T) -> GapResult<Self> {
        config.validate()?;
        let bare_model = config
            .profile
            .model_id
            .trim()
            .strip_prefix("models/")
            .unwrap_or_else(|| config.profile.model_id.trim());
        if bare_model.is_empty()
            || bare_model.contains('/')
            || bare_model.contains('?')
            || bare_model.contains('#')
            || bare_model.contains("..")
            || bare_model.chars().any(char::is_whitespace)
        {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                format!("invalid Gemini embedding model name `{bare_model}`"),
            ));
        }
        let resource_model = format!("models/{bare_model}");
        let url = resolve_gemini_batch_url(&config.endpoint, bare_model);
        let canonical_pin = config.profile.canonical_pin();
        Ok(Self {
            config,
            url,
            resource_model,
            canonical_pin,
            transport,
        })
    }

    /// Resolved target URL (`POST .../models/{model}:batchEmbedContents`).
    #[must_use]
    pub fn endpoint_url(&self) -> &str {
        &self.url
    }

    /// Active [`ResolvedModelProfile`].
    #[must_use]
    pub const fn profile(&self) -> &ResolvedModelProfile {
        &self.config.profile
    }

    /// Encodes search queries with `taskType: "RETRIEVAL_QUERY"`.
    pub fn embed_queries_async<'a>(
        &'a self,
        queries: &'a [&'a str],
    ) -> BoxFuture<'a, GapResult<Vec<Vec<f32>>>> {
        self.encode_batched(queries, EncodeRole::Query)
    }

    fn encode_batched<'a>(
        &'a self,
        texts: &'a [&'a str],
        role: EncodeRole,
    ) -> BoxFuture<'a, GapResult<Vec<Vec<f32>>>> {
        Box::pin(async move {
            if texts.is_empty() {
                return Ok(Vec::new());
            }
            validate_non_empty_texts(texts)?;
            let mut all_vectors = Vec::with_capacity(texts.len());
            let native_dim = self.config.profile.native_dimensions_param();
            let task_type = match role {
                EncodeRole::Query => "RETRIEVAL_QUERY",
                EncodeRole::Passage => "RETRIEVAL_DOCUMENT",
            };

            for chunk in texts.chunks(self.config.batch_size) {
                let prepared = apply_prefixes(chunk, &self.config.profile, role);
                let mut requests = Vec::with_capacity(prepared.len());
                for text in prepared {
                    let mut entry = Map::new();
                    entry.insert("model".to_owned(), json!(self.resource_model));
                    entry.insert("content".to_owned(), json!({ "parts": [{ "text": text }] }));
                    entry.insert("taskType".to_owned(), json!(task_type));
                    if let Some(dim) = native_dim {
                        entry.insert("outputDimensionality".to_owned(), json!(dim));
                    }
                    requests.push(Value::Object(entry));
                }

                let body = serialize_json_payload(&json!({ "requests": requests }))?;
                let req = EmbeddingHttpRequest {
                    url: self.url.clone(),
                    headers: self.config.build_headers(true),
                    body,
                    timeout: self.config.timeout,
                    max_response_bytes: self.config.max_response_bytes,
                    allow_cloud_embeddings: self.config.allow_cloud_embeddings,
                };
                let resp = send_and_check(&self.transport, req).await?;
                let raw_vecs = parse_gemini_response(&resp.body, chunk.len())?;
                for raw in raw_vecs {
                    let vec = postprocess_provider_vector(
                        raw,
                        self.config.profile.raw_dimension,
                        self.config.profile.truncate_dimension,
                        native_dim.is_some(),
                        self.config.profile.normalize_l2,
                    )?;
                    all_vectors.push(vec);
                }
            }
            Ok(all_vectors)
        })
    }
}

impl<T: EmbeddingHttpTransport> Embedder for GeminiEmbedder<T> {
    fn model_id(&self) -> &str {
        &self.canonical_pin
    }

    fn dimension(&self) -> usize {
        self.config.profile.effective_dimension
    }

    fn embed<'a>(&'a self, texts: &'a [&'a str]) -> BoxFuture<'a, GapResult<Vec<Vec<f32>>>> {
        self.encode_batched(texts, EncodeRole::Passage)
    }

    fn embed_queries<'a>(
        &'a self,
        queries: &'a [&'a str],
    ) -> BoxFuture<'a, GapResult<Vec<Vec<f32>>>> {
        self.encode_batched(queries, EncodeRole::Query)
    }
}

/// Native Cohere `POST .../v2/embed` embedder (`RTE-007`, `RTE-008`, `ING-039`).
#[derive(Debug, Clone)]
pub struct CohereEmbedder<T: EmbeddingHttpTransport = Arc<dyn EmbeddingHttpTransport>> {
    config: HttpEmbedderConfig,
    url: String,
    canonical_pin: String,
    transport: T,
}

impl<T: EmbeddingHttpTransport> CohereEmbedder<T> {
    /// Constructs a validated [`CohereEmbedder`] backed by `transport`.
    pub fn new(config: HttpEmbedderConfig, transport: T) -> GapResult<Self> {
        config.validate()?;
        let url = resolve_cohere_embed_url(&config.endpoint);
        let canonical_pin = config.profile.canonical_pin();
        Ok(Self {
            config,
            url,
            canonical_pin,
            transport,
        })
    }

    /// Resolved target URL (`POST .../v2/embed`).
    #[must_use]
    pub fn endpoint_url(&self) -> &str {
        &self.url
    }

    /// Active [`ResolvedModelProfile`].
    #[must_use]
    pub const fn profile(&self) -> &ResolvedModelProfile {
        &self.config.profile
    }

    /// Encodes search queries with `input_type: "search_query"`.
    pub fn embed_queries_async<'a>(
        &'a self,
        queries: &'a [&'a str],
    ) -> BoxFuture<'a, GapResult<Vec<Vec<f32>>>> {
        self.encode_batched(queries, EncodeRole::Query)
    }

    fn encode_batched<'a>(
        &'a self,
        texts: &'a [&'a str],
        role: EncodeRole,
    ) -> BoxFuture<'a, GapResult<Vec<Vec<f32>>>> {
        Box::pin(async move {
            if texts.is_empty() {
                return Ok(Vec::new());
            }
            validate_non_empty_texts(texts)?;
            let mut all_vectors = Vec::with_capacity(texts.len());
            let native_dim = self.config.profile.native_dimensions_param();
            let input_type = match role {
                EncodeRole::Query => "search_query",
                EncodeRole::Passage => "search_document",
            };

            for chunk in texts.chunks(self.config.batch_size) {
                let prepared = apply_prefixes(chunk, &self.config.profile, role);
                let mut payload = Map::new();
                payload.insert("model".to_owned(), json!(self.config.profile.model_id));
                payload.insert("texts".to_owned(), json!(prepared));
                payload.insert("input_type".to_owned(), json!(input_type));
                payload.insert("embedding_types".to_owned(), json!(["float"]));
                if let Some(dim) = native_dim {
                    payload.insert("output_dimension".to_owned(), json!(dim));
                }

                let body = serialize_json_payload(&Value::Object(payload))?;
                let req = EmbeddingHttpRequest {
                    url: self.url.clone(),
                    headers: self.config.build_headers(false),
                    body,
                    timeout: self.config.timeout,
                    max_response_bytes: self.config.max_response_bytes,
                    allow_cloud_embeddings: self.config.allow_cloud_embeddings,
                };
                let resp = send_and_check(&self.transport, req).await?;
                let raw_vecs = parse_cohere_response(&resp.body, chunk.len())?;
                for raw in raw_vecs {
                    let vec = postprocess_provider_vector(
                        raw,
                        self.config.profile.raw_dimension,
                        self.config.profile.truncate_dimension,
                        native_dim.is_some(),
                        self.config.profile.normalize_l2,
                    )?;
                    all_vectors.push(vec);
                }
            }
            Ok(all_vectors)
        })
    }
}

impl<T: EmbeddingHttpTransport> Embedder for CohereEmbedder<T> {
    fn model_id(&self) -> &str {
        &self.canonical_pin
    }

    fn dimension(&self) -> usize {
        self.config.profile.effective_dimension
    }

    fn embed<'a>(&'a self, texts: &'a [&'a str]) -> BoxFuture<'a, GapResult<Vec<Vec<f32>>>> {
        self.encode_batched(texts, EncodeRole::Passage)
    }

    fn embed_queries<'a>(
        &'a self,
        queries: &'a [&'a str],
    ) -> BoxFuture<'a, GapResult<Vec<Vec<f32>>>> {
        self.encode_batched(queries, EncodeRole::Query)
    }
}

// ---------------------------------------------------------------------------
// Wire parsing, URL resolution, and header redaction helpers
// ---------------------------------------------------------------------------

async fn send_and_check<T: EmbeddingHttpTransport>(
    transport: &T,
    req: EmbeddingHttpRequest,
) -> GapResult<EmbeddingHttpResponse> {
    let secrets = extract_sensitive_values(&req.headers);
    let resp = transport
        .post_json(req)
        .await
        .map_err(|err| scrub_transport_error(err, &secrets))?;
    if !(200..300).contains(&resp.status_code) {
        let snippet = sanitize_http_error_snippet(&resp.body, &secrets);
        return Err(EmbeddingTransportError::HttpStatus {
            status: resp.status_code,
            message: snippet,
        }
        .into_gap_error());
    }
    Ok(resp)
}

fn scrub_transport_error(err: EmbeddingTransportError, secrets: &[String]) -> GapError {
    match err {
        EmbeddingTransportError::HttpStatus { status, message } => {
            EmbeddingTransportError::HttpStatus {
                status,
                message: sanitize_http_error_snippet(&message, secrets),
            }
            .into_gap_error()
        }
        EmbeddingTransportError::Network(msg) => {
            EmbeddingTransportError::Network(sanitize_http_error_snippet(&msg, secrets))
                .into_gap_error()
        }
        other => other.into_gap_error(),
    }
}

fn extract_sensitive_values(headers: &[(String, String)]) -> Vec<String> {
    let mut secrets = Vec::new();
    for (name, value) in headers {
        if !is_sensitive_header_name(name) {
            continue;
        }
        let trimmed = value.trim();
        if trimmed.is_empty() {
            continue;
        }
        push_secret_variants(&mut secrets, trimmed);
        if trimmed.len() > 7 && trimmed[..7].eq_ignore_ascii_case("bearer ") {
            let bare = trimmed[7..].trim();
            if !bare.is_empty() {
                push_secret_variants(&mut secrets, bare);
            }
        }
    }
    secrets.sort_by_key(|s| std::cmp::Reverse(s.len()));
    secrets.dedup();
    secrets
}

fn push_secret_variants(out: &mut Vec<String>, raw: &str) {
    if raw.is_empty() || "***".contains(raw) {
        return;
    }
    out.push(raw.to_owned());
    let json_esc = raw.replace('\\', "\\\\").replace('"', "\\\"");
    if json_esc != raw {
        out.push(json_esc);
    }
}

fn sanitize_http_error_snippet(body: &str, secrets: &[String]) -> String {
    let compact: String = body.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut out = String::new();
    let mut truncated = false;
    for (idx, ch) in compact.chars().enumerate() {
        if idx >= MAX_HTTP_ERR_SNIPPET_CHARS {
            truncated = true;
            break;
        }
        if !ch.is_control() {
            out.push(ch);
        }
    }
    let mut scrubbed = scrub_patterns(&out);
    for secret in secrets {
        if !secret.is_empty() && scrubbed.contains(secret.as_str()) {
            scrubbed = scrubbed.replace(secret.as_str(), "***");
        }
    }
    if truncated {
        scrubbed.push_str("...");
    }
    if scrubbed.is_empty() {
        "empty error response".to_owned()
    } else {
        scrubbed
    }
}

fn scrub_patterns(input: &str) -> String {
    const PREFIXES: &[(&str, usize)] = &[
        ("AKIA", 20),
        ("ASIA", 20),
        ("ghp_", 16),
        ("github_pat_", 20),
        ("gho_", 16),
        ("ghu_", 16),
        ("sk-", 16),
        ("sk_", 16),
        ("xoxb-", 16),
        ("xoxa-", 16),
        ("xoxp-", 16),
        ("AIza", 24),
        ("eyJ", 20),
    ];
    const KV_KEYS: &[&str] = &[
        "proxy-authorization",
        "authorization",
        "x-goog-api-key",
        "x-api-key",
        "api_key",
        "api-key",
        "apikey",
        "access_token",
        "refresh_token",
        "client_secret",
        "secret",
        "token",
        "password",
    ];
    let mut out = String::with_capacity(input.len());
    let mut idx = 0;
    let bytes = input.as_bytes();
    while idx < bytes.len() {
        let rest = &input[idx..];
        if rest.len() > 7 && rest[..6].eq_ignore_ascii_case("bearer") && rest.as_bytes()[6] == b' '
        {
            let tok_len = rest[7..]
                .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';' | ')'))
                .unwrap_or(rest.len() - 7);
            if tok_len > 0 {
                out.push_str("Bearer ***");
                idx += 7 + tok_len;
                continue;
            }
        }
        if let Some(key) = KV_KEYS.iter().find(|k| {
            rest.get(..k.len())
                .is_some_and(|h| h.eq_ignore_ascii_case(k))
        }) {
            let mut pos = key.len();
            if pos < rest.len() && matches!(rest.as_bytes()[pos], b'"' | b'\'') {
                pos += 1;
            }
            while pos < rest.len() && rest.as_bytes()[pos] == b' ' {
                pos += 1;
            }
            if pos < rest.len() && matches!(rest.as_bytes()[pos], b'=' | b':') {
                pos += 1;
                while pos < rest.len() && rest.as_bytes()[pos] == b' ' {
                    pos += 1;
                }
                let q = if pos < rest.len() && matches!(rest.as_bytes()[pos], b'"' | b'\'') {
                    let ch = rest.as_bytes()[pos] as char;
                    pos += 1;
                    Some(ch)
                } else {
                    None
                };
                let val_len = match q {
                    Some(ch) => rest[pos..].find(ch).unwrap_or(rest.len() - pos),
                    None => rest[pos..]
                        .find(|c: char| c.is_whitespace() || matches!(c, '&' | ',' | ';' | ')'))
                        .unwrap_or(rest.len() - pos),
                };
                out.push_str(&rest[..pos]);
                out.push_str("***");
                idx += pos + val_len;
                continue;
            }
        }
        if let Some((pfx, min_len)) = PREFIXES.iter().find(|(p, _)| rest.starts_with(p)) {
            let tok_len = rest
                .find(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, '_' | '-' | '.'))
                .unwrap_or(rest.len());
            if tok_len >= *min_len && tok_len > pfx.len() {
                out.push_str("***");
                idx += tok_len;
                continue;
            }
        }
        if let Some(ch) = rest.chars().next() {
            out.push(ch);
            idx += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn redact_url_query_and_fragment(url: &str) -> String {
    let base = url.split(['?', '#']).next().unwrap_or(url);
    if url.len() > base.len() {
        format!("{base}?[REDACTED]")
    } else {
        base.to_owned()
    }
}

fn validate_api_version(raw: &str) -> GapResult<()> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    let valid = trimmed.len() <= 64
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    if valid {
        Ok(())
    } else {
        Err(GapError::new(
            ErrorCode::ValidationError,
            "embedding `api_version` must match [A-Za-z0-9._-]+ (max 64 chars)",
        ))
    }
}

fn validate_non_empty_texts(texts: &[&str]) -> GapResult<()> {
    for &t in texts {
        if t.trim().is_empty() {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                "cannot embed empty or whitespace-only text",
            ));
        }
    }
    Ok(())
}

fn apply_prefixes(texts: &[&str], profile: &ResolvedModelProfile, role: EncodeRole) -> Vec<String> {
    let prefix = match role {
        EncodeRole::Query => profile.query_prefix.as_str(),
        EncodeRole::Passage => profile.passage_prefix.as_str(),
    };
    texts
        .iter()
        .map(|&t| {
            if prefix.is_empty() {
                t.to_owned()
            } else {
                format!("{prefix}{t}")
            }
        })
        .collect()
}

fn serialize_json_payload(value: &Value) -> GapResult<String> {
    serde_json::to_string(value).map_err(|err| {
        GapError::new(
            ErrorCode::Internal,
            format!("failed to serialize embedding HTTP request JSON: {err}"),
        )
    })
}

fn parse_f32_array(val: &Value, context: &str) -> GapResult<Vec<f32>> {
    let arr = val.as_array().ok_or_else(|| {
        GapError::new(
            ErrorCode::BranchError,
            format!("{context}: expected JSON array of floats"),
        )
    })?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let num = item.as_f64().ok_or_else(|| {
            GapError::new(
                ErrorCode::BranchError,
                format!("{context}: embedding element is not a finite number"),
            )
        })?;
        let f = num as f32;
        if !f.is_finite() {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                format!("{context}: embedding element overflowed to non-finite f32"),
            ));
        }
        out.push(f);
    }
    Ok(out)
}

fn parse_openai_response(body: &str, expected_count: usize) -> GapResult<Vec<Vec<f32>>> {
    let root: Value = serde_json::from_str(body).map_err(|err| {
        GapError::new(
            ErrorCode::BranchError,
            format!("malformed OpenAI embeddings JSON response: {err}"),
        )
    })?;
    let data = root.get("data").and_then(Value::as_array).ok_or_else(|| {
        GapError::new(
            ErrorCode::BranchError,
            "OpenAI embeddings response missing `data` array",
        )
    })?;
    if data.len() != expected_count {
        return Err(GapError::new(
            ErrorCode::BranchError,
            format!(
                "OpenAI embeddings response count mismatch: expected {expected_count}, got {}",
                data.len()
            ),
        ));
    }

    let mut ordered: Vec<Option<Vec<f32>>> = vec![None; expected_count];
    for (pos, item) in data.iter().enumerate() {
        let idx = match item.get("index").and_then(Value::as_u64) {
            Some(i) => usize::try_from(i).map_err(|_| {
                GapError::new(ErrorCode::BranchError, "OpenAI embedding `index` overflow")
            })?,
            None => pos,
        };
        if idx >= expected_count {
            return Err(GapError::new(
                ErrorCode::BranchError,
                format!("OpenAI embedding `index` {idx} out of range 0..{expected_count}"),
            ));
        }
        if ordered[idx].is_some() {
            return Err(GapError::new(
                ErrorCode::BranchError,
                format!("OpenAI embeddings response contains duplicate `index` {idx}"),
            ));
        }
        let emb_val = item.get("embedding").ok_or_else(|| {
            GapError::new(
                ErrorCode::BranchError,
                format!("OpenAI embedding item {idx} missing `embedding`"),
            )
        })?;
        let vec = parse_f32_array(emb_val, "OpenAI embedding")?;
        ordered[idx] = Some(vec);
    }

    ordered
        .into_iter()
        .enumerate()
        .map(|(idx, slot)| {
            slot.ok_or_else(|| {
                GapError::new(
                    ErrorCode::BranchError,
                    format!("OpenAI embeddings response missing `index` {idx}"),
                )
            })
        })
        .collect()
}

fn parse_ollama_response(body: &str, expected_count: usize) -> GapResult<Vec<Vec<f32>>> {
    let root: Value = serde_json::from_str(body).map_err(|err| {
        GapError::new(
            ErrorCode::BranchError,
            format!("malformed Ollama `/api/embed` JSON response: {err}"),
        )
    })?;
    let embeddings = root
        .get("embeddings")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            GapError::new(
                ErrorCode::BranchError,
                "Ollama `/api/embed` response missing `embeddings` array",
            )
        })?;
    if embeddings.len() != expected_count {
        return Err(GapError::new(
            ErrorCode::BranchError,
            format!(
                "Ollama `/api/embed` response count mismatch: expected {expected_count}, got {}",
                embeddings.len()
            ),
        ));
    }
    embeddings
        .iter()
        .map(|v| parse_f32_array(v, "Ollama embedding"))
        .collect()
}

fn parse_gemini_response(body: &str, expected_count: usize) -> GapResult<Vec<Vec<f32>>> {
    let root: Value = serde_json::from_str(body).map_err(|err| {
        GapError::new(
            ErrorCode::BranchError,
            format!("malformed Gemini `:batchEmbedContents` JSON response: {err}"),
        )
    })?;
    let embeddings = root
        .get("embeddings")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            GapError::new(
                ErrorCode::BranchError,
                "Gemini `:batchEmbedContents` response missing `embeddings` array",
            )
        })?;
    if embeddings.len() != expected_count {
        return Err(GapError::new(
            ErrorCode::BranchError,
            format!(
                "Gemini `:batchEmbedContents` count mismatch: expected {expected_count}, got {}",
                embeddings.len()
            ),
        ));
    }
    embeddings
        .iter()
        .enumerate()
        .map(|(i, item)| {
            let vals = item.get("values").ok_or_else(|| {
                GapError::new(
                    ErrorCode::BranchError,
                    format!("Gemini embedding item {i} missing `values`"),
                )
            })?;
            parse_f32_array(vals, "Gemini embedding")
        })
        .collect()
}

fn parse_cohere_response(body: &str, expected_count: usize) -> GapResult<Vec<Vec<f32>>> {
    let root: Value = serde_json::from_str(body).map_err(|err| {
        GapError::new(
            ErrorCode::BranchError,
            format!("malformed Cohere `/v2/embed` JSON response: {err}"),
        )
    })?;
    let floats = root
        .get("embeddings")
        .and_then(|e| e.get("float"))
        .and_then(Value::as_array)
        .ok_or_else(|| {
            GapError::new(
                ErrorCode::BranchError,
                "Cohere `/v2/embed` response missing `embeddings.float` array",
            )
        })?;
    if floats.len() != expected_count {
        return Err(GapError::new(
            ErrorCode::BranchError,
            format!(
                "Cohere `/v2/embed` count mismatch: expected {expected_count}, got {}",
                floats.len()
            ),
        ));
    }
    floats
        .iter()
        .map(|v| parse_f32_array(v, "Cohere embedding"))
        .collect()
}

fn validate_endpoint_url(endpoint: &str) -> GapResult<()> {
    let trimmed = endpoint.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            "embedding endpoint URL must be non-empty without control characters",
        ));
    }
    if trimmed.contains('?') || trimmed.contains('#') {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            "embedding endpoint URL must not include query strings (`?`) or fragments (`#`); use `api_version` for Azure OpenAI",
        ));
    }
    let Some(rest) = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
    else {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            "embedding endpoint URL must use `http://` or `https://` scheme",
        ));
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            "embedding endpoint URL missing host authority",
        ));
    }
    if authority.contains('@') {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            "embedding endpoint URL must not embed credentials (`user:pass@host`)",
        ));
    }
    Ok(())
}

fn resolve_openai_embeddings_url(endpoint: &str, api_version: Option<&str>) -> String {
    let norm = endpoint.trim().trim_end_matches('/');
    let az = api_version.map(str::trim).filter(|v| !v.is_empty());
    let has_path = norm.split_once("://").is_some_and(|(_, r)| r.contains('/'));
    let base = if norm.ends_with("/embeddings") {
        norm.to_owned()
    } else if norm.ends_with("/v1") || az.is_some() || has_path {
        format!("{norm}/embeddings")
    } else {
        format!("{norm}/v1/embeddings")
    };
    match az {
        Some(ver) => format!("{base}?api-version={ver}"),
        None => base,
    }
}

fn resolve_ollama_embed_url(endpoint: &str) -> String {
    let norm = endpoint.trim().trim_end_matches('/');
    if norm.ends_with("/api/embed") {
        norm.to_owned()
    } else if norm.ends_with("/api") {
        format!("{norm}/embed")
    } else {
        format!("{norm}/api/embed")
    }
}

fn resolve_gemini_batch_url(endpoint: &str, bare_model: &str) -> String {
    let norm = endpoint.trim().trim_end_matches('/');
    if norm.ends_with(":batchEmbedContents") {
        norm.to_owned()
    } else if norm.ends_with("/models") {
        format!("{norm}/{bare_model}:batchEmbedContents")
    } else if norm.ends_with("/v1beta") || norm.ends_with("/v1") {
        format!("{norm}/models/{bare_model}:batchEmbedContents")
    } else {
        format!("{norm}/v1beta/models/{bare_model}:batchEmbedContents")
    }
}

fn resolve_cohere_embed_url(endpoint: &str) -> String {
    let norm = endpoint.trim().trim_end_matches('/');
    if norm.ends_with("/v2/embed") || norm.ends_with("/embed") {
        norm.to_owned()
    } else if norm.ends_with("/v2") {
        format!("{norm}/embed")
    } else {
        format!("{norm}/v2/embed")
    }
}

fn is_reserved_header_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    RESERVED_HEADER_NAMES.contains(&lower.as_str())
}

fn is_sensitive_header_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    is_reserved_header_name(&lower)
        || lower.contains("key")
        || lower.contains("token")
        || lower.contains("secret")
        || lower.contains("auth")
}

struct RedactedHeaders<'a>(&'a [(String, String)]);

impl fmt::Debug for RedactedHeaders<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut list = f.debug_list();
        for (name, value) in self.0 {
            if is_sensitive_header_name(name) {
                list.entry(&(name.as_str(), "***"));
            } else {
                list.entry(&(name.as_str(), value.as_str()));
            }
        }
        list.finish()
    }
}
