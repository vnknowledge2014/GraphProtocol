//! Control-plane and discovery-plane wiring for `[embeddings]` local and cloud providers over
//! `gap-net` (`WP-M13-04`, `ADR-045`, `RTE-007`..`RTE-009`, `ING-039`, `SEC-041`, `SEC-075`,
//! `SEC-112`, `INV-15`, `INV-17`).
//!
//! All outbound provider HTTP(S) runs through [`EgressGuard::check_and_pin`] and
//! [`HttpClient::send_pinned_blocking`] (`max_redirects = 0`, single DNS pin, strict `localhost`
//! loopback pin, PQC TLS 1.3, shared [`Redactor`], `spawn_blocking`, `RTE-020` sanitization).

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use gap_core::config::{
    ConfigError, EmbeddingAuthHeaderKind, EmbeddingProviderKind, EmbeddingsConfig,
    PqcTlsMode as CorePqcTlsMode, Profile,
};
use gap_core::error::{ErrorCode, GapError, GapResult};
use gap_core::secret::SecretString;
use gap_core::snapshot::{BranchDescriptor, OperationDescriptor};
use gap_core::traits::{BoxFuture, Embedder};
use gap_models::{
    BGE_SMALL_EN_V15_DIM, BGE_SMALL_EN_V15_ID, BertEmbedderConfig, BertSafetensorsEmbedder,
    BgeSmallEnV15Model, CachedResilientEmbedder, CohereEmbedder, EmbeddingAuth,
    EmbeddingHttpRequest, EmbeddingHttpResponse, EmbeddingHttpTransport, EmbeddingTransportError,
    EndpointLocality, GeminiEmbedder, HttpEmbedderConfig, OllamaNativeEmbedder,
    OpenAiCompatEmbedder, ResilientEmbedderConfig, ResolvedModelProfile,
    resolve_profile_from_config, sha256_hex,
};
use gap_net::{GapNetError, HttpClient, HttpRequest, PqcTlsMode, TlsClientConfig};
use gap_route::sanitize::{DEFAULT_MAX_QUERY_CHARS, sanitize};
use gap_sec::egress::{
    AllowRule, BlockedIpReason, CidrBlock, DnsResolver, EgressError, EgressGuard, EgressPolicy,
    PinnedEndpoint, Scheme, StdDnsResolver, classify_blocked_ip, parse_target_url,
};
use gap_sec::vault::{Redactor, SecretString as VaultSecretString};
use gap_snapshot::DEFAULT_MAX_INDEX_ELEMENTS;
use http::header::{ACCEPT, CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue};
use thiserror::Error;

use crate::assemble::{AssembleError, BranchBuildError, ServerConfigError, ServerFile};
use crate::enrich_wiring::{
    EnrichWiringError, parse_local_cidrs as parse_enricher_local_cidrs,
    resolve_system_ca_bundle_pem,
};

const LOOPBACK_CIDRS: [CidrBlock; 2] = [
    CidrBlock::V4 {
        network: u32::from_be_bytes([127, 0, 0, 0]),
        prefix: 8,
    },
    CidrBlock::V6 {
        network: 1,
        prefix: 128,
    },
];
const BUILTIN_BGE_SEED: &[u8] = b"gap-builtin-deterministic-bge-small-en-v1.5-v1";

/// Errors returned while validating, wiring, or enforcing `[embeddings]` policies (`RTE-007`..`008`, `ING-039`, `SEC-041`, `SEC-075`, `SEC-112`, `INV-15`).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum EmbedWiringError {
    /// Required `[embeddings]` field was missing, invalid, or violated startup posture.
    #[error("invalid `[embeddings]` configuration `{field}`: {reason}")]
    InvalidConfig {
        /// Dotted configuration field path.
        field: &'static str,
        /// Sanitized validation failure detail.
        reason: String,
    },
    /// Resolving a `SecretRef` credential failed (`INV-15`).
    #[error(transparent)]
    Secret(#[from] BranchBuildError),
    /// Outbound egress policy or `local_cidrs` validation failed (`SEC-075`, `ING-039`).
    #[error("embedding egress policy error: {0}")]
    Egress(#[from] EgressError),
    /// TLS CA bundle or `gap-net` client setup failed (`SEC-112`, `ING-039`).
    #[error("embedding TLS/network initialization failed: {0}")]
    Network(#[from] GapNetError),
    /// Model profile resolution or local SafeTensors/tokenizer loading failed (`RTE-007`, `RTE-008`).
    #[error("embedding model initialization failed: {0}")]
    Model(String),
    /// Fail-closed cloud privacy, cleartext-HTTP, or SSRF egress policy denial (`ING-039`, `SEC-075`).
    #[error("embedding security policy denied request: {0}")]
    PolicyBlocked(String),
}

fn invalid_cfg(field: &'static str, reason: impl Into<String>) -> EmbedWiringError {
    EmbedWiringError::InvalidConfig {
        field,
        reason: reason.into(),
    }
}

impl EmbedWiringError {
    /// Converts this wiring error into a config-level [`AssembleError`] (`EXIT_CONFIG_ERROR`).
    #[must_use]
    pub fn into_assemble_error(self) -> AssembleError {
        let validation = |field, reason| {
            AssembleError::Config(ServerConfigError::Config(ConfigError::Validation {
                field,
                reason,
            }))
        };
        match self {
            Self::Secret(err) => AssembleError::Branch(err),
            Self::InvalidConfig { field, reason } => validation(field, reason),
            Self::PolicyBlocked(reason) => validation("embeddings.allow_cloud_embeddings", reason),
            Self::Egress(err) => validation("embeddings.endpoint", err.to_string()),
            Self::Network(err) => validation("embeddings.ca_cert_path", err.to_string()),
            Self::Model(reason) => validation("embeddings.model", reason),
        }
    }
}

/// Converts `gap-core` [`CorePqcTlsMode`] into `gap-net` [`PqcTlsMode`] (`SEC-112`, `ING-039`).
#[must_use]
pub const fn map_pqc_tls_mode(mode: CorePqcTlsMode) -> PqcTlsMode {
    match mode {
        CorePqcTlsMode::HybridPreferred => PqcTlsMode::HybridPreferred,
        CorePqcTlsMode::StrictPqcOnly => PqcTlsMode::StrictPqcOnly,
    }
}

/// Returns the canonical snake_case provider label (`RTE-007`).
#[must_use]
pub const fn embedding_provider_label(provider: EmbeddingProviderKind) -> &'static str {
    match provider {
        EmbeddingProviderKind::Disabled => "disabled",
        EmbeddingProviderKind::InProcess => "in_process",
        EmbeddingProviderKind::OpenAiCompatible => "openai_compatible",
        EmbeddingProviderKind::Ollama => "ollama",
        EmbeddingProviderKind::Gemini => "gemini",
        EmbeddingProviderKind::Cohere => "cohere",
    }
}

struct TransportInner<R: DnsResolver> {
    egress_guard: EgressGuard<R>,
    client: HttpClient<R>,
    local_cidrs: Vec<CidrBlock>,
    allow_insecure_http: bool,
    redactor: Arc<Redactor>,
}

/// Outbound [`EmbeddingHttpTransport`] over [`EgressGuard::check_and_pin`] and [`HttpClient::send_pinned_blocking`] (`ING-039`, `SEC-041`, `SEC-075`, `SEC-112`).
pub struct GapNetEmbeddingTransport<R: DnsResolver = StdDnsResolver> {
    inner: Arc<TransportInner<R>>,
}

impl<R: DnsResolver> Clone for GapNetEmbeddingTransport<R> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl<R: DnsResolver> fmt::Debug for GapNetEmbeddingTransport<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GapNetEmbeddingTransport")
            .field("local_cidrs", &self.inner.local_cidrs)
            .field("allow_insecure_http", &self.inner.allow_insecure_http)
            .field("has_tls", &self.inner.client.tls().is_some())
            .finish_non_exhaustive()
    }
}

impl GapNetEmbeddingTransport<StdDnsResolver> {
    /// Creates a [`GapNetEmbeddingTransport`] using [`StdDnsResolver`].
    #[must_use]
    pub fn new(
        policy: EgressPolicy,
        tls: Option<TlsClientConfig>,
        local_cidrs: Vec<CidrBlock>,
        allow_insecure_http: bool,
        redactor: Arc<Redactor>,
    ) -> Self {
        Self::with_resolver(
            policy,
            StdDnsResolver,
            tls,
            local_cidrs,
            allow_insecure_http,
            redactor,
        )
    }
}

impl<R: DnsResolver + Clone> GapNetEmbeddingTransport<R> {
    /// Creates a [`GapNetEmbeddingTransport`] with a custom [`DnsResolver`].
    #[must_use]
    pub fn with_resolver(
        policy: EgressPolicy,
        resolver: R,
        tls: Option<TlsClientConfig>,
        local_cidrs: Vec<CidrBlock>,
        allow_insecure_http: bool,
        redactor: Arc<Redactor>,
    ) -> Self {
        let guard = EgressGuard::with_resolver(policy.clone(), resolver.clone());
        let client = HttpClient::with_resolver(policy, resolver)
            .with_optional_tls(tls)
            .with_max_redirects(0);
        Self::from_parts(guard, client, local_cidrs, allow_insecure_http, redactor)
    }
}

impl<R: DnsResolver> GapNetEmbeddingTransport<R> {
    /// Constructs a [`GapNetEmbeddingTransport`] from pre-built [`EgressGuard`] and [`HttpClient`].
    #[must_use]
    pub fn from_parts(
        egress_guard: EgressGuard<R>,
        client: HttpClient<R>,
        local_cidrs: Vec<CidrBlock>,
        allow_insecure_http: bool,
        redactor: Arc<Redactor>,
    ) -> Self {
        Self {
            inner: Arc::new(TransportInner {
                egress_guard,
                client,
                local_cidrs,
                allow_insecure_http,
                redactor,
            }),
        }
    }

    /// Executes DNS pinning, locality validation, and pinned blocking HTTP POST synchronously.
    ///
    /// # Errors
    /// Returns [`EmbeddingTransportError`] on policy denial, egress block, timeout, or network error.
    pub fn post_json_blocking(
        &self,
        req: &EmbeddingHttpRequest,
    ) -> Result<EmbeddingHttpResponse, EmbeddingTransportError> {
        self.inner.post_json_blocking(req)
    }
}

fn check_pinned_policy(
    pinned: &PinnedEndpoint,
    local_cidrs: &[CidrBlock],
    allow_insecure_http: bool,
    allow_cloud: bool,
) -> Result<EndpointLocality, EmbeddingTransportError> {
    if pinned.tls_sni_host == "localhost"
        && !pinned.pinned_addrs.iter().all(|sa| sa.ip().is_loopback())
    {
        return Err(EmbeddingTransportError::BlockedEgress(
            "`localhost` resolved to non-loopback address (`SEC-075`)".into(),
        ));
    }
    for sa in &pinned.pinned_addrs {
        if let Some(reason) = blocked_special_ip(sa.ip()) {
            return Err(EmbeddingTransportError::BlockedEgress(format!(
                "resolved address `{}` is unconditionally blocked ({reason}, SEC-075)",
                sa.ip()
            )));
        }
    }
    let locality = classify_pinned_locality(pinned, local_cidrs);
    let all_loopback = !pinned.pinned_addrs.is_empty()
        && pinned.pinned_addrs.iter().all(|sa| sa.ip().is_loopback());
    match (locality, pinned.scheme) {
        (EndpointLocality::Cloud, _) if !allow_cloud => {
            Err(EmbeddingTransportError::CloudEmbeddingsDisabled)
        }
        (EndpointLocality::Cloud, Scheme::Http) => Err(EmbeddingTransportError::CloudRequiresHttps),
        (EndpointLocality::Local, Scheme::Http) if !all_loopback && !allow_insecure_http => {
            Err(EmbeddingTransportError::BlockedEgress(
                "cleartext http:// for non-loopback local endpoint requires `allow_insecure_http = true` (ING-039)".into(),
            ))
        }
        _ => Ok(locality),
    }
}

impl<R: DnsResolver> TransportInner<R> {
    fn post_json_blocking(
        &self,
        req: &EmbeddingHttpRequest,
    ) -> Result<EmbeddingHttpResponse, EmbeddingTransportError> {
        let pinned = self
            .egress_guard
            .check_and_pin(&req.url)
            .map_err(|err| map_egress_pin_error(&err, &self.redactor))?;
        let locality = check_pinned_policy(
            &pinned,
            &self.local_cidrs,
            self.allow_insecure_http,
            req.allow_cloud_embeddings,
        )?;

        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        headers.insert(ACCEPT, HeaderValue::from_static("application/json"));
        for (name, value) in &req.headers {
            let hdr_name = HeaderName::from_bytes(name.as_bytes()).map_err(|e| {
                EmbeddingTransportError::Network(format!("invalid header `{name}`: {e}"))
            })?;
            if hdr_name != CONTENT_TYPE && hdr_name != ACCEPT {
                let mut hdr_val = HeaderValue::from_str(value).map_err(|_| {
                    EmbeddingTransportError::Network(format!("invalid header value `{name}`"))
                })?;
                if is_sensitive_header_name(hdr_name.as_str()) {
                    hdr_val.set_sensitive(true);
                }
                headers.append(hdr_name, hdr_val);
            }
        }
        let net_req = HttpRequest::post(req.url.clone(), req.body.as_bytes().to_vec())
            .with_headers(headers)
            .with_timeout(req.timeout)
            .with_max_response_bytes(req.max_response_bytes)
            .with_max_redirects(0);
        let resp = self
            .client
            .send_pinned_blocking(&pinned, net_req)
            .map_err(|err| map_gap_net_error(err, &self.redactor))?;
        let raw_body = String::from_utf8(resp.body.to_vec())
            .map_err(|_| EmbeddingTransportError::Network("non-UTF-8 embedding response".into()))?;
        let status_code = resp.status.as_u16();
        let body = if (200..300).contains(&status_code) {
            raw_body
        } else {
            self.redactor.redact_error_message(&raw_body)
        };
        Ok(EmbeddingHttpResponse {
            status_code,
            body,
            locality,
        })
    }
}

impl<R: DnsResolver + Send + Sync + 'static> EmbeddingHttpTransport
    for GapNetEmbeddingTransport<R>
{
    fn post_json<'a>(
        &'a self,
        req: EmbeddingHttpRequest,
    ) -> BoxFuture<'a, Result<EmbeddingHttpResponse, EmbeddingTransportError>> {
        let inner = Arc::clone(&self.inner);
        Box::pin(async move {
            match tokio::runtime::Handle::try_current() {
                Ok(handle) => handle
                    .spawn_blocking(move || inner.post_json_blocking(&req))
                    .await
                    .map_err(|e| {
                        EmbeddingTransportError::Network(format!("worker join failed: {e}"))
                    })?,
                Err(_) => inner.post_json_blocking(&req),
            }
        })
    }
}

fn blocked_special_ip(ip: IpAddr) -> Option<BlockedIpReason> {
    classify_blocked_ip(ip).filter(|r| {
        matches!(
            r,
            BlockedIpReason::CloudMetadata
                | BlockedIpReason::LinkLocal
                | BlockedIpReason::Unspecified
                | BlockedIpReason::Multicast
                | BlockedIpReason::EmbeddedTunnelAddress
        )
    })
}

fn map_egress_pin_error(err: &EgressError, redactor: &Redactor) -> EmbeddingTransportError {
    let scrubbed = redactor.redact_error_message(&err.to_string());
    match err {
        EgressError::InsecureSchemeDenied { .. }
        | EgressError::InvalidUrl(_)
        | EgressError::InvalidPolicy(_)
        | EgressError::BlockedHostname { .. }
        | EgressError::BlockedIp { .. } => EmbeddingTransportError::BlockedEgress(scrubbed),
        _ => EmbeddingTransportError::Network(scrubbed),
    }
}

fn map_gap_net_error(err: GapNetError, redactor: &Redactor) -> EmbeddingTransportError {
    match err {
        GapNetError::Timeout(_) | GapNetError::Cancelled => EmbeddingTransportError::Timeout,
        GapNetError::Egress(e) => map_egress_pin_error(&e, redactor),
        other => {
            EmbeddingTransportError::Network(redactor.redact_error_message(&other.to_string()))
        }
    }
}

fn is_sensitive_header_name(name: &str) -> bool {
    const EXACT: &[&str] = &[
        "authorization",
        "proxy-authorization",
        "x-api-key",
        "api-key",
        "x-goog-api-key",
        "apikey",
        "cookie",
        "set-cookie",
    ];
    let lower = name.trim().to_ascii_lowercase();
    EXACT.contains(&lower.as_str())
        || ["token", "secret", "password", "credential"]
            .iter()
            .any(|k| lower.contains(k))
}

/// Classifies an already-resolved [`PinnedEndpoint`] as [`EndpointLocality::Local`] or
/// [`EndpointLocality::Cloud`] (`ING-039`, `SEC-075`).
#[must_use]
pub fn classify_pinned_locality(
    pinned: &PinnedEndpoint,
    local_cidrs: &[CidrBlock],
) -> EndpointLocality {
    if pinned.pinned_addrs.is_empty() {
        return EndpointLocality::Cloud;
    }
    for sa in &pinned.pinned_addrs {
        let ip = sa.ip();
        if blocked_special_ip(ip).is_some()
            || !(ip.is_loopback() || local_cidrs.iter().any(|cidr| cidr.contains(ip)))
        {
            return EndpointLocality::Cloud;
        }
    }
    EndpointLocality::Local
}

/// Parses and validates `[embeddings].local_cidrs` against private-range rules (`ING-039`, `SEC-075`).
///
/// # Errors
/// Returns [`EmbedWiringError::InvalidConfig`] if any entry is malformed or unsafe.
pub fn parse_embedding_local_cidrs(raw: &[String]) -> Result<Vec<CidrBlock>, EmbedWiringError> {
    parse_enricher_local_cidrs(raw).map_err(|err| match err {
        EnrichWiringError::InvalidConfig { reason, .. } => {
            invalid_cfg("embeddings.local_cidrs", reason)
        }
        other => invalid_cfg("embeddings.local_cidrs", other.to_string()),
    })
}

/// Returns `true` when `endpoint` statically targets a public/cloud destination (`ING-039`).
#[must_use]
pub fn endpoint_is_statically_cloud(endpoint: &str, local_cidrs: &[CidrBlock]) -> bool {
    let Ok(parsed) = parse_target_url(endpoint.trim()) else {
        return false;
    };
    if let Some(ip) = parsed.literal_ip {
        return blocked_special_ip(ip).is_none()
            && !(ip.is_loopback() || local_cidrs.iter().any(|c| c.contains(ip)));
    }
    parsed.normalized_host != "localhost"
        && !parsed.blocked_internal_hostname
        && local_cidrs.is_empty()
}

/// Builds an [`EgressPolicy`] for an outbound embedding endpoint (`ING-039`, `SEC-075`).
///
/// # Errors
/// Returns [`EmbedWiringError::Egress`] if `endpoint` or `local_cidrs` is invalid.
pub fn build_embedding_egress_policy(
    endpoint: &str,
    local_cidrs: &[CidrBlock],
    allow_insecure_http: bool,
    connect_timeout: Duration,
) -> Result<EgressPolicy, EmbedWiringError> {
    let parsed = parse_target_url(endpoint.trim()).map_err(EgressError::InvalidUrl)?;
    let raw_cidrs: Vec<String> = local_cidrs.iter().map(ToString::to_string).collect();
    parse_embedding_local_cidrs(&raw_cidrs)
        .map_err(|err| EgressError::InvalidPolicy(err.to_string()))?;

    let mut allow_rules = Vec::with_capacity(local_cidrs.len() + 3);
    let mut push_unique = |rule: AllowRule| {
        if !allow_rules.contains(&rule) {
            allow_rules.push(rule);
        }
    };
    for &cidr in local_cidrs {
        push_unique(AllowRule::Cidr(cidr));
    }
    let is_loopback = parsed.literal_ip.is_some_and(|ip| ip.is_loopback())
        || parsed.normalized_host == "localhost";
    if is_loopback {
        for lb in LOOPBACK_CIDRS {
            push_unique(AllowRule::Cidr(lb));
        }
    }
    if parsed.normalized_host == "localhost" && parsed.scheme == Scheme::Https {
        push_unique(AllowRule::Host("localhost".to_owned()));
    }
    let allow_insecure_http_hosts =
        if allow_insecure_http || (is_loopback && parsed.scheme == Scheme::Http) {
            vec![parsed.normalized_host]
        } else {
            Vec::new()
        };
    Ok(EgressPolicy {
        allow_rules,
        allow_insecure_http_hosts,
        max_redirects: 0,
        connect_timeout,
    })
}

/// Validates a PEM root CA (or system trust bundle) against `pqc_mode` (`ING-039`, `SEC-112`).
///
/// # Errors
/// Returns [`EmbedWiringError::Network`] if PEM decoding yields zero valid WebPKI roots.
pub fn validate_embedding_tls_pem_mode(
    ca_pem: &[u8],
    is_bundle: bool,
    pqc_mode: CorePqcTlsMode,
) -> Result<(), EmbedWiringError> {
    let mapped = map_pqc_tls_mode(pqc_mode);
    if is_bundle {
        TlsClientConfig::from_pem_bundle_with_pqc(ca_pem, None, None, mapped)?;
    } else {
        TlsClientConfig::from_pem_with_pqc(ca_pem, None, None, mapped)?;
    }
    Ok(())
}

/// Returns `true` when `err` came from a fail-closed GAP embedding policy denial (`ING-039`).
#[must_use]
pub fn is_embedding_policy_error(err: &GapError) -> bool {
    err.code() == ErrorCode::Forbidden
        && (err.message().contains("allow_cloud_embeddings")
            || err.message().contains("cloud embedding endpoint")
            || err.message().contains("embedding egress blocked"))
}

/// [`Embedder`] decorator applying `RTE-020` [`sanitize`] and [`Redactor`] error scrubbing.
#[derive(Debug)]
pub struct SanitizingEmbedder {
    inner: Arc<dyn Embedder>,
    redactor: Arc<Redactor>,
    max_chars: usize,
}

impl SanitizingEmbedder {
    /// Wraps `inner` with `RTE-020` sanitization and [`Redactor`] error scrubbing.
    #[must_use]
    pub fn new(inner: Arc<dyn Embedder>, redactor: Arc<Redactor>) -> Self {
        Self {
            inner,
            redactor,
            max_chars: DEFAULT_MAX_QUERY_CHARS,
        }
    }

    fn encode_cleaned<'a>(
        &'a self,
        texts: &'a [&'a str],
        is_query: bool,
    ) -> BoxFuture<'a, GapResult<Vec<Vec<f32>>>> {
        Box::pin(async move {
            if texts.is_empty() {
                return Ok(Vec::new());
            }
            let cleaned: Vec<String> = texts.iter().map(|t| sanitize(t, self.max_chars)).collect();
            let refs: Vec<&str> = cleaned.iter().map(String::as_str).collect();
            let res = if is_query {
                self.inner.embed_queries(&refs).await
            } else {
                self.inner.embed(&refs).await
            };
            res.map_err(|e| {
                GapError::new(e.code(), self.redactor.redact_error_message(e.message()))
            })
        })
    }
}

impl Embedder for SanitizingEmbedder {
    fn model_id(&self) -> &str {
        self.inner.model_id()
    }

    fn dimension(&self) -> usize {
        self.inner.dimension()
    }

    fn embed<'a>(&'a self, texts: &'a [&'a str]) -> BoxFuture<'a, GapResult<Vec<Vec<f32>>>> {
        self.encode_cleaned(texts, false)
    }

    fn embed_queries<'a>(
        &'a self,
        queries: &'a [&'a str],
    ) -> BoxFuture<'a, GapResult<Vec<Vec<f32>>>> {
        self.encode_cleaned(queries, true)
    }
}

/// Pair of control-plane (`batch`) and discovery-plane (`discovery`) embedders (`RTE-007`..`009`).
#[derive(Clone, Debug)]
pub struct ConfiguredEmbedders {
    /// Active provider kind.
    pub provider: EmbeddingProviderKind,
    /// Resolved model profile when enabled.
    pub profile: Option<ResolvedModelProfile>,
    /// Control-plane batch embedder (`RTE-020` sanitized + redacted).
    pub batch: Option<Arc<dyn Embedder>>,
    /// Discovery-plane embedder (`RTE-020` sanitized + [`CachedResilientEmbedder`]).
    pub discovery: Option<Arc<dyn Embedder>>,
}

impl ConfiguredEmbedders {
    /// Returns a disabled empty pair (`provider = Disabled`).
    #[must_use]
    pub const fn disabled() -> Self {
        Self {
            provider: EmbeddingProviderKind::Disabled,
            profile: None,
            batch: None,
            discovery: None,
        }
    }
}

fn resolve_rel(base_dir: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        base_dir.join(path)
    }
}

fn build_embedding_tls_config(
    server_file: &ServerFile,
    cfg: &EmbeddingsConfig,
    pqc_mode: PqcTlsMode,
) -> Result<TlsClientConfig, EmbedWiringError> {
    if let Some(ref ca_path) = cfg.ca_cert_path {
        let resolved = resolve_rel(server_file.base_dir(), ca_path);
        let ca_pem = fs::read(&resolved).map_err(|e| {
            invalid_cfg(
                "embeddings.ca_cert_path",
                format!("read `{}` failed: {e}", resolved.display()),
            )
        })?;
        if ca_pem.is_empty() {
            return Err(invalid_cfg(
                "embeddings.ca_cert_path",
                format!("CA file `{}` is empty", resolved.display()),
            ));
        }
        return Ok(TlsClientConfig::from_pem_with_pqc(
            &ca_pem, None, None, pqc_mode,
        )?);
    }
    let bundle = resolve_system_ca_bundle_pem().ok_or_else(|| {
        invalid_cfg(
            "embeddings.ca_cert_path",
            "https:// requires `embeddings.ca_cert_path` or system CA bundle (`ING-039`)",
        )
    })?;
    Ok(TlsClientConfig::from_pem_bundle_with_pqc(
        &bundle, None, None, pqc_mode,
    )?)
}

/// Builds `(batch, discovery)` embedders from `server_file` using [`StdDnsResolver`] (`ING-039`).
///
/// # Errors
/// Fails closed on invalid config, missing `Prod` cloud `api_key_secret`, policy denials, secret/TLS errors, or broken weights.
pub fn build_configured_embedders(
    server_file: &ServerFile,
) -> Result<ConfiguredEmbedders, EmbedWiringError> {
    build_configured_embedders_with_resolver(server_file, StdDnsResolver)
}

/// Builds configured embedders with a custom [`DnsResolver`] and [`ServerFile::secret_redactor`].
///
/// # Errors
/// Returns [`EmbedWiringError`] if `[embeddings]` config, secrets, CIDRs, TLS, or model setup fails.
pub fn build_configured_embedders_with_resolver<R: DnsResolver + Send + Sync + 'static>(
    server_file: &ServerFile,
    resolver: R,
) -> Result<ConfiguredEmbedders, EmbedWiringError> {
    let cfg = &server_file.config().embeddings;
    if cfg.provider == EmbeddingProviderKind::Disabled {
        return Ok(ConfiguredEmbedders::disabled());
    }
    let redactor = Arc::clone(server_file.secret_redactor());
    let profile = resolve_profile_from_config(cfg)
        .map_err(|err| EmbedWiringError::Model(err.message().to_owned()))?;
    let raw: Arc<dyn Embedder> = match cfg.provider {
        EmbeddingProviderKind::Disabled => return Ok(ConfiguredEmbedders::disabled()),
        EmbeddingProviderKind::InProcess => build_in_process_embedder(server_file, cfg, &profile)?,
        _ => build_http_embedder(server_file, cfg, &profile, &redactor, resolver)?,
    };
    let resilient_cfg = ResilientEmbedderConfig {
        cache_entries: cfg.cache_entries,
        cache_ttl: Duration::from_secs(cfg.cache_ttl_secs),
        max_concurrency: cfg.max_concurrency.max(1),
        discovery_timeout: Duration::from_millis(cfg.discovery_timeout_ms),
        ..ResilientEmbedderConfig::default()
    };
    let batch: Arc<dyn Embedder> = Arc::new(SanitizingEmbedder::new(
        Arc::clone(&raw),
        Arc::clone(&redactor),
    ));
    let resilient: Arc<dyn Embedder> = Arc::new(CachedResilientEmbedder::new(raw, resilient_cfg));
    let discovery: Arc<dyn Embedder> = Arc::new(SanitizingEmbedder::new(resilient, redactor));
    Ok(ConfiguredEmbedders {
        provider: cfg.provider,
        profile: Some(profile),
        batch: Some(batch),
        discovery: Some(discovery),
    })
}

fn build_in_process_embedder(
    server_file: &ServerFile,
    cfg: &EmbeddingsConfig,
    profile: &ResolvedModelProfile,
) -> Result<Arc<dyn Embedder>, EmbedWiringError> {
    let map_err = |err: GapError| EmbedWiringError::Model(err.message().to_owned());
    match (&cfg.weights_path, &cfg.tokenizer_path) {
        (Some(w), Some(t)) => Ok(Arc::new(
            BertSafetensorsEmbedder::from_paths(
                &resolve_rel(server_file.base_dir(), w),
                &resolve_rel(server_file.base_dir(), t),
                BertEmbedderConfig::from_profile(profile),
            )
            .map_err(map_err)?,
        )),
        (Some(_), None) | (None, Some(_)) => Err(invalid_cfg(
            "embeddings.weights_path",
            "both `embeddings.weights_path` and `embeddings.tokenizer_path` must be set together (`RTE-007`)",
        )),
        (None, None)
            if profile.preset_id == Some(BGE_SMALL_EN_V15_ID)
                && profile.raw_dimension == BGE_SMALL_EN_V15_DIM =>
        {
            Ok(Arc::new(
                BgeSmallEnV15Model::from_profile(profile, sha256_hex(BUILTIN_BGE_SEED))
                    .map_err(map_err)?,
            ))
        }
        (None, None) => Err(invalid_cfg(
            "embeddings.weights_path",
            format!(
                "`in_process` model `{}` requires `weights_path` + `tokenizer_path` (built-in fallback only for `{BGE_SMALL_EN_V15_ID}`)",
                profile.model_id
            ),
        )),
    }
}

fn build_http_embedder<R: DnsResolver + Send + Sync + 'static>(
    server_file: &ServerFile,
    cfg: &EmbeddingsConfig,
    profile: &ResolvedModelProfile,
    redactor: &Arc<Redactor>,
    resolver: R,
) -> Result<Arc<dyn Embedder>, EmbedWiringError> {
    let endpoint = cfg
        .endpoint
        .as_deref()
        .map(str::trim)
        .filter(|ep| !ep.is_empty())
        .ok_or_else(|| {
            invalid_cfg(
                "embeddings.endpoint",
                "`embeddings.endpoint` is required (`RTE-007`, `ING-039`)",
            )
        })?;
    let parsed_endpoint = parse_target_url(endpoint).map_err(EgressError::InvalidUrl)?;
    let local_cidrs = parse_embedding_local_cidrs(&cfg.local_cidrs)?;
    let static_cloud = endpoint_is_statically_cloud(endpoint, &local_cidrs);
    if static_cloud && !cfg.allow_cloud_embeddings {
        return Err(EmbedWiringError::PolicyBlocked(
            "cloud embedding endpoint blocked (`allow_cloud_embeddings = false`, ING-039)".into(),
        ));
    }
    if static_cloud && parsed_endpoint.scheme == Scheme::Http {
        return Err(EmbedWiringError::PolicyBlocked(
            "cloud embedding endpoint requires https:// with TLS 1.3 (ING-039)".into(),
        ));
    }
    if server_file.config().profile == Profile::Prod
        && (static_cloud || cfg.allow_cloud_embeddings)
        && cfg.api_key_secret.is_none()
    {
        return Err(invalid_cfg(
            "embeddings.api_key_secret",
            "`embeddings.api_key_secret` is required in `prod` for cloud HTTP embeddings (`ING-039`, `INV-15`)",
        ));
    }

    let resolved_key = cfg
        .api_key_secret
        .as_ref()
        .map(|secret_ref| -> Result<SecretString, EmbedWiringError> {
            let sec = server_file.resolve_secret(secret_ref, "embeddings.api_key_secret")?;
            redactor.register_secret(&VaultSecretString::from_slice(sec.expose_secret()));
            let trimmed = sec.expose_secret().trim().to_owned();
            if trimmed.is_empty() {
                return Err(invalid_cfg(
                    "embeddings.api_key_secret",
                    "resolved embedding API key must not be whitespace-only",
                ));
            }
            Ok(SecretString::new(trimmed))
        })
        .transpose()?;
    let auth = match (cfg.provider, cfg.auth_header, resolved_key) {
        (_, _, None) => EmbeddingAuth::None,
        (EmbeddingProviderKind::Gemini, _, Some(s)) => EmbeddingAuth::XGoogApiKey(s),
        (_, EmbeddingAuthHeaderKind::Bearer, Some(s)) => EmbeddingAuth::Bearer(s),
        (_, EmbeddingAuthHeaderKind::ApiKey, Some(s)) => EmbeddingAuth::ApiKey(s),
        (_, EmbeddingAuthHeaderKind::XGoogApiKey, Some(s)) => EmbeddingAuth::XGoogApiKey(s),
    };
    let tls_cfg = (parsed_endpoint.scheme == Scheme::Https)
        .then(|| {
            build_embedding_tls_config(
                server_file,
                cfg,
                map_pqc_tls_mode(cfg.pqc_tls_mode.unwrap_or_default()),
            )
        })
        .transpose()?;
    let timeout = Duration::from_millis(cfg.timeout_ms);
    let policy =
        build_embedding_egress_policy(endpoint, &local_cidrs, cfg.allow_insecure_http, timeout)?;
    let transport: Arc<dyn EmbeddingHttpTransport> =
        Arc::new(GapNetEmbeddingTransport::with_resolver(
            policy,
            Arc::new(resolver),
            tls_cfg,
            local_cidrs,
            cfg.allow_insecure_http,
            Arc::clone(redactor),
        ));
    let http_cfg = HttpEmbedderConfig::new(endpoint, profile.clone())
        .with_auth(auth)
        .with_api_version(cfg.api_version.clone())
        .with_extra_headers(
            cfg.headers
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
        )
        .with_allow_cloud_embeddings(cfg.allow_cloud_embeddings)
        .with_batch_size(cfg.batch_size)
        .with_timeout(timeout);
    let map_err = |err: GapError| EmbedWiringError::Model(err.message().to_owned());
    match cfg.provider {
        EmbeddingProviderKind::OpenAiCompatible => Ok(Arc::new(
            OpenAiCompatEmbedder::new(http_cfg, transport).map_err(map_err)?,
        )),
        EmbeddingProviderKind::Ollama => Ok(Arc::new(
            OllamaNativeEmbedder::new(http_cfg, transport).map_err(map_err)?,
        )),
        EmbeddingProviderKind::Gemini => Ok(Arc::new(
            GeminiEmbedder::new(http_cfg, transport).map_err(map_err)?,
        )),
        EmbeddingProviderKind::Cohere => Ok(Arc::new(
            CohereEmbedder::new(http_cfg, transport).map_err(map_err)?,
        )),
        _ => Err(EmbedWiringError::Model(
            "expected HTTP embedding provider".into(),
        )),
    }
}

/// Output produced by [`precompute_snapshot_embeddings`] during snapshot assembly (`ING-039`, `INV-17`).
#[derive(Debug, Clone, Default)]
pub struct PrecomputedSnapshotEmbeddings {
    /// Canonical pinned model ID (`"<model_id>@<effective_dim>"`) when vectors succeeded.
    pub embedding_model_id: Option<String>,
    /// Precomputed dense vectors keyed by canonical element ID (`"op:<op_id>"`).
    pub vectors: BTreeMap<String, Vec<f32>>,
    /// Redacted degradation warning when transient outage degraded to BM25-only (`INV-17`).
    pub degraded_warning: Option<String>,
}

impl PrecomputedSnapshotEmbeddings {
    fn warn_degraded(model_id: &str, msg: String) -> Self {
        tracing::warn!(%model_id, "{msg}");
        Self {
            embedding_model_id: None,
            vectors: BTreeMap::new(),
            degraded_warning: Some(msg),
        }
    }
}

fn build_operation_embedding_passage(
    branch: &BranchDescriptor,
    op: &OperationDescriptor,
) -> String {
    let mut parts = vec![op.id.name().to_owned()];
    if !branch.synopsis.trim().is_empty() {
        parts.push(branch.synopsis.trim().to_owned());
    } else if !op.sdl.trim().is_empty() {
        parts.push(op.sdl.trim().to_owned());
    }
    parts.extend(
        op.examples
            .iter()
            .filter(|e| e.positive && !e.intent.trim().is_empty())
            .map(|e| e.intent.trim().to_owned()),
    );
    let cleaned = sanitize(&parts.join(" — "), DEFAULT_MAX_QUERY_CHARS);
    if cleaned.is_empty() {
        sanitize(op.id.name(), DEFAULT_MAX_QUERY_CHARS)
    } else {
        cleaned
    }
}

/// Precomputes dense element embeddings over `branches` in `batch_size` chunks (`RTE-002`,
/// `RTE-008`, `ING-039`, `INV-17`). Fails closed on policy denials; degrades to BM25-only on
/// transient network/5xx/timeout/invalid-vector errors with a redacted `tracing::warn!`.
///
/// # Errors
/// Returns [`EmbedWiringError::PolicyBlocked`] if outbound egress or cloud-opt-in policy denies the call.
pub async fn precompute_snapshot_embeddings(
    branches: &[Arc<BranchDescriptor>],
    embedder: &dyn Embedder,
    batch_size: usize,
    redactor: &Redactor,
) -> Result<PrecomputedSnapshotEmbeddings, EmbedWiringError> {
    let mut items: Vec<(String, String)> = branches
        .iter()
        .flat_map(|b| {
            b.operations.iter().filter_map(|op| {
                let passage = build_operation_embedding_passage(b, op);
                (!passage.is_empty()).then(|| (format!("op:{}", op.id.as_str()), passage))
            })
        })
        .collect();
    items.sort_by(|a, b| a.0.cmp(&b.0));
    items.truncate(DEFAULT_MAX_INDEX_ELEMENTS);
    if items.is_empty() {
        return Ok(PrecomputedSnapshotEmbeddings::default());
    }

    let expected_dim = embedder.dimension();
    let model_id = embedder.model_id();
    let mut vectors = BTreeMap::new();
    for chunk in items.chunks(batch_size.clamp(1, 512)) {
        let text_refs: Vec<&str> = chunk.iter().map(|(_, t)| t.as_str()).collect();
        match embedder.embed(&text_refs).await {
            Ok(batch_vecs) if batch_vecs.len() == chunk.len() => {
                for ((element_id, _), vec) in chunk.iter().zip(batch_vecs) {
                    if vec.len() != expected_dim || !vec.iter().all(|v| v.is_finite()) {
                        return Ok(PrecomputedSnapshotEmbeddings::warn_degraded(
                            model_id,
                            format!(
                                "invalid vector (expected dim {expected_dim}, got {}); degrading to BM25-only (INV-17)",
                                vec.len()
                            ),
                        ));
                    }
                    vectors.insert(element_id.clone(), vec);
                }
            }
            Ok(batch_vecs) => {
                return Ok(PrecomputedSnapshotEmbeddings::warn_degraded(
                    model_id,
                    format!(
                        "provider returned {} vectors for {} elements; degrading to BM25-only (INV-17)",
                        batch_vecs.len(),
                        chunk.len()
                    ),
                ));
            }
            Err(err) => {
                let scrubbed = redactor.redact_error_message(err.message());
                if is_embedding_policy_error(&err) {
                    return Err(EmbedWiringError::PolicyBlocked(scrubbed));
                }
                return Ok(PrecomputedSnapshotEmbeddings::warn_degraded(
                    model_id,
                    format!(
                        "control-plane embedding failed ({scrubbed}); degrading to BM25-only (INV-17)"
                    ),
                ));
            }
        }
    }
    Ok(PrecomputedSnapshotEmbeddings {
        embedding_model_id: Some(model_id.to_owned()),
        vectors,
        degraded_warning: None,
    })
}
