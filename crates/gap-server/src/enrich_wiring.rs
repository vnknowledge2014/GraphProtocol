//! Control-plane wiring for optional `[ingest.enricher]` LLM providers over `gap-net`
//! (`WP-M11-03`, `ING-030`, `ING-033`, `ING-035`, `ING-036`, `ING-037`, `ING-038`, `SEC-041`,
//! `SEC-075`, `SEC-112`, `INV-15`).
//!
//! Performs **all** outbound provider HTTP(S) through [`gap_sec::egress::EgressGuard`] +
//! [`gap_net::HttpClient::send_pinned_blocking`] with zero second DNS lookups, `max_redirects = 0`,
//! post-quantum TLS 1.3 (`PqcTlsMode`), and shared [`gap_sec::vault::Redactor`] registration.

use std::fs;
use std::net::Ipv6Addr;
use std::sync::Arc;
use std::time::Duration;

use gap_core::config::{EnricherAuthHeaderKind, EnricherProviderKind, EnricherSectionConfig};
use gap_core::secret::SecretString;
use gap_ingest::cisg::Cisg;
use gap_ingest::enrich::{
    AnthropicConfig, AnthropicLlmBackend, EndpointLocality, EnrichError, Enricher,
    EnricherHttpRequest, EnricherHttpResponse, EnricherHttpTransport, EnricherTransportError,
    EnrichmentCache, EnrichmentConfig, EnrichmentOutput, HeuristicConstrainedBackend, LlmEnricher,
    NullEnricher, OpenAiCompatAuth, OpenAiCompatConfig, OpenAiCompatLlmBackend,
};
use gap_net::{GapNetError, HttpClient, HttpRequest, PqcTlsMode, TlsClientConfig};
use gap_sec::egress::{
    AllowRule, BlockedIpReason, CidrBlock, DnsResolver, EgressError, EgressGuard, EgressPolicy,
    PinnedEndpoint, Scheme, StdDnsResolver, classify_blocked_ip, parse_target_url,
};
use gap_sec::vault::{Redactor, SecretString as VaultSecretString};
use http::header::{ACCEPT, CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue};
use thiserror::Error;

use crate::assemble::{BranchBuildError, ServerFile};

const LOOPBACK_V4_CIDR: CidrBlock = CidrBlock::V4 {
    network: u32::from_be_bytes([127, 0, 0, 0]),
    prefix: 8,
};

const LOOPBACK_V6_CIDR: CidrBlock = CidrBlock::V6 {
    network: 1,
    prefix: 128,
};

const SYSTEM_CA_BUNDLE_PATHS: &[&str] = &[
    "/etc/ssl/cert.pem",
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/ca-bundle.pem",
];

/// Errors returned while validating or wiring `[ingest.enricher]` into `gap-net` (`ING-036`, `ING-037`).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum EnrichWiringError {
    /// Required `[ingest.enricher]` field was missing or invalid.
    #[error("invalid `[ingest.enricher]` configuration `{field}`: {reason}")]
    InvalidConfig {
        /// Config key path.
        field: &'static str,
        /// Sanitized validation failure description.
        reason: String,
    },
    /// Resolving a `SecretRef` credential or TLS secret failed (`INV-15`).
    #[error(transparent)]
    Secret(#[from] BranchBuildError),
    /// Outbound egress policy or `local_cidrs` validation failed (`SEC-075`, `ING-037`).
    #[error("enricher egress policy error: {0}")]
    Egress(#[from] EgressError),
    /// TLS root bundle, mTLS keypair, or `gap-net` client setup failed (`SEC-112`, `ING-037`).
    #[error("enricher TLS/network initialization failed: {0}")]
    Network(#[from] GapNetError),
}

/// Outbound [`EnricherHttpTransport`] backed by [`EgressGuard`] DNS pinning and [`HttpClient`]
/// (`ING-037`, `SEC-075`, `SEC-112`).
pub struct GapNetEnricherTransport<R: DnsResolver = StdDnsResolver> {
    egress_guard: EgressGuard<R>,
    client: HttpClient<R>,
    local_cidrs: Vec<CidrBlock>,
    allow_insecure_http: bool,
    redactor: Arc<Redactor>,
}

impl<R: DnsResolver> std::fmt::Debug for GapNetEnricherTransport<R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GapNetEnricherTransport")
            .field("local_cidrs", &self.local_cidrs)
            .field("allow_insecure_http", &self.allow_insecure_http)
            .field("has_tls", &self.client.tls().is_some())
            .field("redactor", &self.redactor)
            .finish_non_exhaustive()
    }
}

impl GapNetEnricherTransport<StdDnsResolver> {
    /// Creates a [`GapNetEnricherTransport`] using [`StdDnsResolver`].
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

impl<R: DnsResolver + Clone> GapNetEnricherTransport<R> {
    /// Creates a [`GapNetEnricherTransport`] with a custom [`DnsResolver`].
    #[must_use]
    pub fn with_resolver(
        policy: EgressPolicy,
        resolver: R,
        tls: Option<TlsClientConfig>,
        local_cidrs: Vec<CidrBlock>,
        allow_insecure_http: bool,
        redactor: Arc<Redactor>,
    ) -> Self {
        let egress_guard = EgressGuard::with_resolver(policy.clone(), resolver.clone());
        let client = HttpClient::with_resolver(policy, resolver)
            .with_optional_tls(tls)
            .with_max_redirects(0);
        Self {
            egress_guard,
            client,
            local_cidrs,
            allow_insecure_http,
            redactor,
        }
    }
}

impl<R: DnsResolver> GapNetEnricherTransport<R> {
    /// Constructs a [`GapNetEnricherTransport`] from pre-built [`EgressGuard`] and [`HttpClient`].
    #[must_use]
    pub const fn from_parts(
        egress_guard: EgressGuard<R>,
        client: HttpClient<R>,
        local_cidrs: Vec<CidrBlock>,
        allow_insecure_http: bool,
        redactor: Arc<Redactor>,
    ) -> Self {
        Self {
            egress_guard,
            client,
            local_cidrs,
            allow_insecure_http,
            redactor,
        }
    }

    /// Returns the validated local CIDR allow-list.
    #[must_use]
    pub fn local_cidrs(&self) -> &[CidrBlock] {
        &self.local_cidrs
    }

    /// Returns whether cleartext `http://` is permitted on [`EndpointLocality::Local`] targets.
    #[must_use]
    pub const fn allow_insecure_http(&self) -> bool {
        self.allow_insecure_http
    }

    /// Returns a reference to the underlying [`EgressGuard`].
    #[must_use]
    pub const fn egress_guard(&self) -> &EgressGuard<R> {
        &self.egress_guard
    }
}

impl<R: DnsResolver> EnricherHttpTransport for GapNetEnricherTransport<R> {
    fn post_json(
        &self,
        req: &EnricherHttpRequest,
    ) -> Result<EnricherHttpResponse, EnricherTransportError> {
        // 1. Resolve and pin ONCE via EgressGuard before any locality check or dial.
        let pinned = self
            .egress_guard
            .check_and_pin(&req.url)
            .map_err(|err| map_egress_pin_error(&err, &self.redactor))?;

        // 1b. Guarantee `localhost` never resolves off-host even when `https://localhost` uses
        // `AllowRule::Host("localhost")` inside `build_enricher_egress_policy` (`ING-037`, `SEC-075`).
        if pinned.tls_sni_host == "localhost"
            && !pinned.pinned_addrs.iter().all(|sa| sa.ip().is_loopback())
        {
            return Err(EnricherTransportError::InvalidEndpoint(
                "`localhost` resolved to non-loopback address (`SEC-075`)".to_owned(),
            ));
        }

        // 2. Classify locality from all DNS-pinned socket addresses.
        let locality = classify_pinned_locality(&pinned, &self.local_cidrs);

        // 3. Fail closed BEFORE dialing on privacy or cleartext-scheme policy violations.
        match (locality, pinned.scheme) {
            (EndpointLocality::Cloud, _) if !req.allow_cloud_enrichment => {
                return Err(EnricherTransportError::CloudBlocked);
            }
            (EndpointLocality::Cloud, Scheme::Http) => {
                return Err(EnricherTransportError::CloudRequiresHttps);
            }
            (EndpointLocality::Local, Scheme::Http) if !self.allow_insecure_http => {
                return Err(EnricherTransportError::InsecureHttpDenied);
            }
            _ => {}
        }

        // 4. Construct bounded gap_net::HttpRequest with Content-Type, Accept, and sensitive auth headers.
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        headers.insert(ACCEPT, HeaderValue::from_static("application/json"));
        for (name, value) in &req.headers {
            let hdr_name = HeaderName::from_bytes(name.as_bytes()).map_err(|err| {
                EnricherTransportError::Transport(format!(
                    "invalid enricher header name `{name}`: {err}"
                ))
            })?;
            if hdr_name == CONTENT_TYPE || hdr_name == ACCEPT {
                continue;
            }
            let mut hdr_val = HeaderValue::from_str(value).map_err(|_| {
                EnricherTransportError::Transport(format!(
                    "invalid enricher header value for `{name}`"
                ))
            })?;
            if is_sensitive_header_name(hdr_name.as_str()) {
                hdr_val.set_sensitive(true);
            }
            headers.append(hdr_name, hdr_val);
        }

        let net_req = HttpRequest::post(req.url.clone(), req.body.as_bytes().to_vec())
            .with_headers(headers)
            .with_timeout(req.timeout)
            .with_max_response_bytes(req.max_response_bytes)
            .with_max_redirects(0);

        // 5. Execute pinned blocking request (zero second DNS lookup).
        let resp = self
            .client
            .send_pinned_blocking(&pinned, net_req)
            .map_err(|err| map_gap_net_error(err, &self.redactor))?;

        // 6. Decode bounded UTF-8 response body.
        let body = String::from_utf8(resp.body.to_vec()).map_err(|_| {
            EnricherTransportError::Transport(
                "enricher HTTP response body was not valid UTF-8".to_owned(),
            )
        })?;

        Ok(EnricherHttpResponse {
            status_code: resp.status.as_u16(),
            body,
            locality,
        })
    }
}

fn map_egress_pin_error(err: &EgressError, redactor: &Redactor) -> EnricherTransportError {
    match err {
        EgressError::InsecureSchemeDenied { .. } => EnricherTransportError::InsecureHttpDenied,
        EgressError::InvalidUrl(_)
        | EgressError::InvalidPolicy(_)
        | EgressError::BlockedHostname { .. }
        | EgressError::BlockedIp { .. }
        | EgressError::DnsResolutionFailed { .. } => {
            EnricherTransportError::InvalidEndpoint(redactor.redact_error_message(&err.to_string()))
        }
        EgressError::TooManyRedirects { .. }
        | EgressError::SchemeDowngradeDenied { .. }
        | EgressError::ConnectFailed(_)
        | EgressError::SelfTestFailed(_) => {
            EnricherTransportError::Transport(redactor.redact_error_message(&err.to_string()))
        }
    }
}

fn map_gap_net_error(err: GapNetError, redactor: &Redactor) -> EnricherTransportError {
    match err {
        GapNetError::BodyTooLarge { max_bytes } => EnricherTransportError::BodyTooLarge(max_bytes),
        GapNetError::Timeout(_) | GapNetError::Cancelled => EnricherTransportError::Timeout,
        GapNetError::Egress(EgressError::InsecureSchemeDenied { .. }) => {
            EnricherTransportError::InsecureHttpDenied
        }
        other => {
            EnricherTransportError::Transport(redactor.redact_error_message(&other.to_string()))
        }
    }
}

fn is_sensitive_header_name(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "authorization"
            | "proxy-authorization"
            | "x-api-key"
            | "api-key"
            | "apikey"
            | "cookie"
            | "set-cookie"
    ) || lower.contains("token")
        || lower.contains("secret")
        || lower.contains("password")
        || lower.contains("credential")
}

/// Classifies an already-resolved [`PinnedEndpoint`] as [`EndpointLocality::Local`] or
/// [`EndpointLocality::Cloud`] (`ING-033`, `ING-037`).
///
/// Returns [`EndpointLocality::Local`] **only** when `pinned.pinned_addrs` is non-empty **and**
/// every resolved IP is loopback (`127.0.0.0/8` or `::1`) or matches `local_cidrs` while **not**
/// matching `CloudMetadata | LinkLocal | Unspecified | Multicast | EmbeddedTunnelAddress`.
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
        if matches!(
            classify_blocked_ip(ip),
            Some(
                BlockedIpReason::CloudMetadata
                    | BlockedIpReason::LinkLocal
                    | BlockedIpReason::Unspecified
                    | BlockedIpReason::Multicast
                    | BlockedIpReason::EmbeddedTunnelAddress
            )
        ) {
            return EndpointLocality::Cloud;
        }
        let is_loopback = ip.is_loopback();
        let in_local_cidrs = local_cidrs.iter().any(|cidr| cidr.contains(ip));
        if !(is_loopback || in_local_cidrs) {
            return EndpointLocality::Cloud;
        }
    }
    EndpointLocality::Local
}

/// Parses and validates `[ingest.enricher].local_cidrs` entries against strict private-range rules
/// (`ING-037`, `SEC-075`).
///
/// # Errors
///
/// Returns [`EnrichWiringError::InvalidConfig`] if any entry is malformed or overlaps public,
/// metadata, link-local, unspecified, or multicast address space.
pub fn parse_local_cidrs(raw: &[String]) -> Result<Vec<CidrBlock>, EnrichWiringError> {
    let mut parsed = Vec::with_capacity(raw.len());
    for entry in raw {
        if entry.is_empty()
            || entry.trim() != entry
            || entry.chars().any(|c| c.is_whitespace() || c.is_control())
            || !entry.contains('/')
        {
            return Err(EnrichWiringError::InvalidConfig {
                field: "ingest.enricher.local_cidrs",
                reason: format!("invalid CIDR `{entry}`: expected `<ip>/<prefix>`"),
            });
        }
        let cidr = CidrBlock::parse(entry).map_err(|reason| EnrichWiringError::InvalidConfig {
            field: "ingest.enricher.local_cidrs",
            reason,
        })?;
        validate_local_cidr_block(cidr).map_err(|reason| EnrichWiringError::InvalidConfig {
            field: "ingest.enricher.local_cidrs",
            reason,
        })?;
        parsed.push(cidr);
    }
    Ok(parsed)
}

fn validate_local_cidr_block(cidr: CidrBlock) -> Result<(), String> {
    const fn v4_mask(prefix: u8) -> u32 {
        if prefix == 0 {
            0
        } else {
            u32::MAX << (32 - prefix)
        }
    }
    const fn v6_mask(prefix: u8) -> u128 {
        if prefix == 0 {
            0
        } else {
            u128::MAX << (128 - prefix)
        }
    }
    const fn v4_net(octets: [u8; 4], prefix: u8) -> (u32, u8) {
        (u32::from_be_bytes(octets) & v4_mask(prefix), prefix)
    }
    const fn v6_net(segments: [u16; 8], prefix: u8) -> (u128, u8) {
        let raw = u128::from_be_bytes(
            Ipv6Addr::new(
                segments[0],
                segments[1],
                segments[2],
                segments[3],
                segments[4],
                segments[5],
                segments[6],
                segments[7],
            )
            .octets(),
        );
        (raw & v6_mask(prefix), prefix)
    }

    const ALLOWED_V4: &[(u32, u8)] = &[
        v4_net([127, 0, 0, 0], 8),
        v4_net([10, 0, 0, 0], 8),
        v4_net([172, 16, 0, 0], 12),
        v4_net([192, 168, 0, 0], 16),
        v4_net([100, 64, 0, 0], 10),
    ];
    const FORBIDDEN_V4: &[(u32, u8)] = &[
        v4_net([169, 254, 169, 254], 32),
        v4_net([169, 254, 170, 2], 32),
        v4_net([100, 100, 100, 200], 32),
        v4_net([169, 254, 0, 0], 16),
        v4_net([0, 0, 0, 0], 8),
        v4_net([224, 0, 0, 0], 4),
    ];
    const ALLOWED_V6: &[(u128, u8)] = &[
        v6_net([0, 0, 0, 0, 0, 0, 0, 1], 128),
        v6_net([0xfc00, 0, 0, 0, 0, 0, 0, 0], 7),
    ];
    const FORBIDDEN_V6: &[(u128, u8)] = &[
        v6_net([0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254], 128),
        v6_net([0xfe80, 0, 0, 0, 0, 0, 0, 0], 10),
        v6_net([0, 0, 0, 0, 0, 0, 0, 0], 128),
        v6_net([0xff00, 0, 0, 0, 0, 0, 0, 0], 8),
    ];

    match cidr {
        CidrBlock::V4 { network, prefix } => {
            let allowed = ALLOWED_V4
                .iter()
                .any(|&(s_net, s_pref)| prefix >= s_pref && (network & v4_mask(s_pref)) == s_net);
            let forbidden = FORBIDDEN_V4.iter().any(|&(f_net, f_pref)| {
                let min_p = prefix.min(f_pref);
                let m = v4_mask(min_p);
                (network & m) == (f_net & m)
            });
            if !allowed || forbidden {
                return Err(format!(
                    "CIDR `{cidr}` must be strictly contained in loopback/RFC1918/RFC4193/RFC6598 and must not overlap cloud metadata, link-local, unspecified, multicast, or public ranges (`ING-037`)"
                ));
            }
        }
        CidrBlock::V6 { network, prefix } => {
            let allowed = ALLOWED_V6
                .iter()
                .any(|&(s_net, s_pref)| prefix >= s_pref && (network & v6_mask(s_pref)) == s_net);
            let forbidden = FORBIDDEN_V6.iter().any(|&(f_net, f_pref)| {
                let min_p = prefix.min(f_pref);
                let m = v6_mask(min_p);
                (network & m) == (f_net & m)
            });
            if !allowed || forbidden {
                return Err(format!(
                    "CIDR `{cidr}` must be strictly contained in loopback/RFC1918/RFC4193/RFC6598 and must not overlap cloud metadata, link-local, unspecified, multicast, or public ranges (`ING-037`)"
                ));
            }
        }
    }
    Ok(())
}

/// Builds an [`EgressPolicy`] for an outbound enricher endpoint (`ING-037`, `SEC-075`).
///
/// Enforces `max_redirects = 0`, validates `local_cidrs`, adds loopback CIDRs (`127.0.0.0/8`,
/// `::1/128`) **only** when `endpoint`'s host is literally `localhost` or a loopback IP literal
/// (preventing arbitrary hostnames from DNS-rebinding to loopback), and adds `endpoint`'s
/// normalized host to `allow_insecure_http_hosts` **only** when `allow_insecure_http == true`.
///
/// # Errors
///
/// Returns [`EnrichWiringError::Egress`] if `endpoint` is not a valid HTTP(S) URL or any
/// entry in `local_cidrs` violates private-range bounds.
pub fn build_enricher_egress_policy(
    endpoint: &str,
    local_cidrs: &[CidrBlock],
    allow_insecure_http: bool,
    connect_timeout: Duration,
) -> Result<EgressPolicy, EnrichWiringError> {
    let parsed = parse_target_url(endpoint.trim()).map_err(EgressError::InvalidUrl)?;

    let mut allow_rules = Vec::with_capacity(local_cidrs.len() + 2);
    for &cidr in local_cidrs {
        validate_local_cidr_block(cidr).map_err(EgressError::InvalidPolicy)?;
        let rule = AllowRule::Cidr(cidr);
        if !allow_rules.contains(&rule) {
            allow_rules.push(rule);
        }
    }

    let is_loopback_target = parsed.literal_ip.is_some_and(|ip| ip.is_loopback())
        || parsed.normalized_host == "localhost";
    if is_loopback_target {
        for lb in [LOOPBACK_V4_CIDR, LOOPBACK_V6_CIDR] {
            let rule = AllowRule::Cidr(lb);
            if !allow_rules.contains(&rule) {
                allow_rules.push(rule);
            }
        }
    }
    if parsed.normalized_host == "localhost" && parsed.scheme == Scheme::Https {
        let host_rule = AllowRule::Host("localhost".to_owned());
        if !allow_rules.contains(&host_rule) {
            allow_rules.push(host_rule);
        }
    }

    let allow_insecure_http_hosts = if allow_insecure_http {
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

/// Searches `SSL_CERT_FILE` and standard Unix/macOS/Linux host CA bundle locations and returns
/// the first readable non-empty PEM bundle (`ING-037`).
#[must_use]
pub fn resolve_system_ca_bundle_pem() -> Option<Vec<u8>> {
    if let Some(env_path) = std::env::var_os("SSL_CERT_FILE")
        && !env_path.is_empty()
        && let Ok(bytes) = fs::read(&env_path)
        && !bytes.is_empty()
    {
        return Some(bytes);
    }
    for path in SYSTEM_CA_BUNDLE_PATHS {
        if let Ok(bytes) = fs::read(path)
            && !bytes.is_empty()
        {
            return Some(bytes);
        }
    }
    None
}

/// Parses `[ingest.enricher].pqc_tls_mode` into a `gap-net` [`PqcTlsMode`] (`SEC-112`, `ING-037`).
///
/// Both `"hybrid_preferred"` and `"classical_only"` map to [`PqcTlsMode::HybridPreferred`]
/// (which negotiates `X25519MLKEM768` when supported while accepting classical-only peers via
/// fallback). `"hybrid_strict"` maps to [`PqcTlsMode::StrictPqcOnly`].
///
/// # Errors
///
/// Returns [`EnrichWiringError::InvalidConfig`] for unrecognized values.
pub fn parse_pqc_tls_mode(raw: &str) -> Result<PqcTlsMode, EnrichWiringError> {
    match raw.trim() {
        "hybrid_preferred" | "classical_only" => Ok(PqcTlsMode::HybridPreferred),
        "hybrid_strict" => Ok(PqcTlsMode::StrictPqcOnly),
        other => Err(EnrichWiringError::InvalidConfig {
            field: "ingest.enricher.pqc_tls_mode",
            reason: format!(
                "invalid pqc_tls_mode `{other}`; expected `hybrid_preferred`, `hybrid_strict`, or `classical_only`"
            ),
        }),
    }
}

/// Validates a PEM root CA (or system trust bundle) and optional mTLS client identity against the
/// configured `[ingest.enricher].pqc_tls_mode` (`ING-037`, `SEC-112`).
///
/// # Errors
///
/// Returns [`EnrichWiringError::InvalidConfig`] for invalid `pqc_tls_mode` or
/// [`EnrichWiringError::Network`] if PEM decoding yields zero valid WebPKI roots or invalid keys.
pub fn validate_enricher_tls_pem_mode(
    ca_pem: &[u8],
    is_bundle: bool,
    client_cert_pem: Option<&[u8]>,
    client_key_pem: Option<&[u8]>,
    pqc_tls_mode: &str,
) -> Result<(), EnrichWiringError> {
    let pqc_mode = parse_pqc_tls_mode(pqc_tls_mode)?;
    if is_bundle {
        TlsClientConfig::from_pem_bundle_with_pqc(
            ca_pem,
            client_cert_pem,
            client_key_pem,
            pqc_mode,
        )?;
    } else {
        TlsClientConfig::from_pem_with_pqc(ca_pem, client_cert_pem, client_key_pem, pqc_mode)?;
    }
    Ok(())
}

/// Ready-to-run ingestion enricher assembled from `[ingest.enricher]` (`ING-030`..`ING-038`).
#[derive(Debug)]
pub enum ConfiguredEnricher {
    /// Deterministic no-op [`NullEnricher`].
    Null {
        /// Derived enrichment policy configuration.
        config: EnrichmentConfig,
    },
    /// Built-in deterministic [`HeuristicConstrainedBackend`] wrapped in [`LlmEnricher`].
    Heuristic {
        /// Configured heuristic enricher instance.
        enricher: LlmEnricher<HeuristicConstrainedBackend>,
        /// Derived enrichment policy configuration.
        config: EnrichmentConfig,
    },
    /// OpenAI-compatible `/chat/completions` provider backed by [`GapNetEnricherTransport`].
    OpenAiCompatible {
        /// Configured OpenAI-compatible enricher instance.
        enricher: LlmEnricher<OpenAiCompatLlmBackend<Arc<dyn EnricherHttpTransport>>>,
        /// Derived enrichment policy configuration.
        config: EnrichmentConfig,
    },
    /// Anthropic `/v1/messages` provider backed by [`GapNetEnricherTransport`].
    Anthropic {
        /// Configured Anthropic enricher instance.
        enricher: LlmEnricher<AnthropicLlmBackend<Arc<dyn EnricherHttpTransport>>>,
        /// Derived enrichment policy configuration.
        config: EnrichmentConfig,
    },
}

impl ConfiguredEnricher {
    /// Returns the selected [`EnricherProviderKind`].
    #[must_use]
    pub const fn provider(&self) -> EnricherProviderKind {
        match self {
            Self::Null { .. } => EnricherProviderKind::Null,
            Self::Heuristic { .. } => EnricherProviderKind::Heuristic,
            Self::OpenAiCompatible { .. } => EnricherProviderKind::OpenaiCompatible,
            Self::Anthropic { .. } => EnricherProviderKind::Anthropic,
        }
    }

    /// Returns the derived [`EnrichmentConfig`] passed to [`Self::enrich`].
    #[must_use]
    pub const fn config(&self) -> &EnrichmentConfig {
        match self {
            Self::Null { config }
            | Self::Heuristic { config, .. }
            | Self::OpenAiCompatible { config, .. }
            | Self::Anthropic { config, .. } => config,
        }
    }

    /// Enriches `cisg` using the derived [`EnrichmentConfig`] (`ING-030`..`ING-038`).
    ///
    /// # Errors
    ///
    /// Returns [`EnrichError::CloudEnrichmentDisabled`] when a cloud endpoint is contacted while
    /// `allow_cloud_enrichment == false` (`ING-033`, `ING-038`), or any non-recoverable invariant
    /// violation.
    pub fn enrich(&self, cisg: &Cisg) -> Result<EnrichmentOutput, EnrichError> {
        <Self as Enricher>::enrich(self, cisg, self.config())
    }
}

impl Enricher for ConfiguredEnricher {
    fn enrich(
        &self,
        cisg: &Cisg,
        config: &EnrichmentConfig,
    ) -> Result<EnrichmentOutput, EnrichError> {
        match self {
            Self::Null { .. } => NullEnricher.enrich(cisg, config),
            Self::Heuristic { enricher, .. } => enricher.enrich(cisg, config),
            Self::OpenAiCompatible { enricher, .. } => enricher.enrich(cisg, config),
            Self::Anthropic { enricher, .. } => enricher.enrich(cisg, config),
        }
    }
}

fn derive_enrichment_config(
    cfg: &EnricherSectionConfig,
    enricher_id: &str,
    model_id: &str,
) -> EnrichmentConfig {
    EnrichmentConfig {
        allow_cloud_enrichment: cfg.allow_cloud_enrichment,
        redact_before_cloud: cfg.redact_before_cloud,
        max_prompt_bytes: cfg.max_prompt_bytes,
        max_retries: cfg.max_retries,
        enricher_id: enricher_id.to_owned(),
        model_id: model_id.to_owned(),
        ..EnrichmentConfig::default()
    }
}

fn register_secret_in_redactor(redactor: &Redactor, secret: &SecretString) {
    redactor.register_secret(&VaultSecretString::from_slice(secret.expose_secret()));
}

fn build_enricher_tls_config(
    server_file: &ServerFile,
    cfg: &EnricherSectionConfig,
    pqc_mode: PqcTlsMode,
    redactor: &Redactor,
) -> Result<TlsClientConfig, EnrichWiringError> {
    if cfg.tls_client_cert_secret.is_some() != cfg.tls_client_key_secret.is_some() {
        return Err(EnrichWiringError::InvalidConfig {
            field: "ingest.enricher.tls_client_cert_secret",
            reason: "`tls_client_cert_secret` and `tls_client_key_secret` must either both be set or both omitted (`INV-15`)".to_owned(),
        });
    }

    let client_cert = match cfg.tls_client_cert_secret.as_ref() {
        Some(c_ref) => {
            Some(server_file.resolve_secret(c_ref, "ingest.enricher.tls_client_cert_secret")?)
        }
        None => None,
    };
    let client_key = match cfg.tls_client_key_secret.as_ref() {
        Some(k_ref) => {
            let key_sec =
                server_file.resolve_secret(k_ref, "ingest.enricher.tls_client_key_secret")?;
            register_secret_in_redactor(redactor, &key_sec);
            Some(key_sec)
        }
        None => None,
    };

    let cert_bytes = client_cert.as_ref().map(|s| s.expose_secret().as_bytes());
    let key_bytes = client_key.as_ref().map(|s| s.expose_secret().as_bytes());

    if let Some(ca_ref) = cfg.tls_ca_secret.as_ref() {
        let ca_sec = server_file.resolve_secret(ca_ref, "ingest.enricher.tls_ca_secret")?;
        return Ok(TlsClientConfig::from_pem_with_pqc(
            ca_sec.expose_secret().as_bytes(),
            cert_bytes,
            key_bytes,
            pqc_mode,
        )?);
    }

    if cfg.use_system_ca_bundle {
        let Some(bundle_pem) = resolve_system_ca_bundle_pem() else {
            return Err(EnrichWiringError::InvalidConfig {
                field: "ingest.enricher.use_system_ca_bundle",
                reason: "https:// enricher endpoint requires `tls_ca_secret` or a readable system CA bundle (`ING-037`)".to_owned(),
            });
        };
        return Ok(TlsClientConfig::from_pem_bundle_with_pqc(
            &bundle_pem,
            cert_bytes,
            key_bytes,
            pqc_mode,
        )?);
    }

    Err(EnrichWiringError::InvalidConfig {
        field: "ingest.enricher.tls_ca_secret",
        reason: "https:// enricher endpoint requires `tls_ca_secret` when `use_system_ca_bundle = false` (`ING-037`)".to_owned(),
    })
}

/// Builds a [`ConfiguredEnricher`] from `server_file` using [`StdDnsResolver`] and
/// [`ServerFile::secret_redactor`] (`ING-030`, `ING-036`, `ING-037`).
///
/// # Errors
///
/// Returns [`EnrichWiringError`] if `[ingest.enricher]` config, secrets, CIDRs, or TLS roots are
/// invalid.
pub fn build_configured_enricher(
    server_file: &ServerFile,
    cache: Option<Arc<EnrichmentCache>>,
) -> Result<ConfiguredEnricher, EnrichWiringError> {
    build_configured_enricher_with_resolver(server_file, cache, StdDnsResolver)
}

/// Builds a [`ConfiguredEnricher`] from `server_file` with a custom [`DnsResolver`] and
/// [`ServerFile::secret_redactor`] (`ING-037`, `SEC-076`).
///
/// # Errors
///
/// Returns [`EnrichWiringError`] if `[ingest.enricher]` config, secrets, CIDRs, or TLS roots are
/// invalid.
pub fn build_configured_enricher_with_resolver<R: DnsResolver + 'static>(
    server_file: &ServerFile,
    cache: Option<Arc<EnrichmentCache>>,
    resolver: R,
) -> Result<ConfiguredEnricher, EnrichWiringError> {
    build_configured_enricher_with_redactor(
        server_file,
        cache,
        Arc::clone(server_file.secret_redactor()),
        resolver,
    )
}

/// Builds a [`ConfiguredEnricher`] from `server_file` with an explicit shared [`Redactor`] and
/// custom [`DnsResolver`], registering all resolved credentials into `redactor` (`SEC-041`, `INV-15`).
///
/// # Errors
///
/// Returns [`EnrichWiringError`] if `[ingest.enricher]` config, secrets, CIDRs, or TLS roots are
/// invalid.
pub fn build_configured_enricher_with_redactor<R: DnsResolver + 'static>(
    server_file: &ServerFile,
    cache: Option<Arc<EnrichmentCache>>,
    redactor: Arc<Redactor>,
    resolver: R,
) -> Result<ConfiguredEnricher, EnrichWiringError> {
    let cfg = &server_file.config().ingest.enricher;
    let cache_arc = cache.unwrap_or_else(|| Arc::new(EnrichmentCache::new()));

    match cfg.provider {
        EnricherProviderKind::Null => Ok(ConfiguredEnricher::Null {
            config: derive_enrichment_config(cfg, "gap-null-enricher", "null-v1"),
        }),
        EnricherProviderKind::Heuristic => {
            let model_id = cfg
                .model
                .as_deref()
                .map(str::trim)
                .filter(|m| !m.is_empty())
                .unwrap_or("heuristic-constrained-v1");
            let tenant_id = server_file
                .config()
                .gateway
                .default_tenant
                .as_str()
                .to_owned();
            let policy_hash = gap_sec::crypto::hex_encode(&gap_sec::crypto::blake3_hash(
                format!(
                    "enricher:{}:{tenant_id}:{model_id}",
                    server_file.config().security.policy_dir
                )
                .as_bytes(),
            ));
            Ok(ConfiguredEnricher::Heuristic {
                enricher: LlmEnricher::new(HeuristicConstrainedBackend, cache_arc)
                    .with_redactor(redactor)
                    .with_tenant_id(tenant_id)
                    .with_policy_hash(policy_hash),
                config: derive_enrichment_config(cfg, "gap-heuristic-enricher", model_id),
            })
        }
        EnricherProviderKind::OpenaiCompatible | EnricherProviderKind::Anthropic => {
            let endpoint = cfg
                .endpoint
                .as_deref()
                .map(str::trim)
                .filter(|ep| !ep.is_empty())
                .ok_or_else(|| EnrichWiringError::InvalidConfig {
                    field: "ingest.enricher.endpoint",
                    reason:
                        "`endpoint` is required for `openai_compatible` and `anthropic` (`ING-036`)"
                            .to_owned(),
                })?;
            let model = cfg
                .model
                .as_deref()
                .map(str::trim)
                .filter(|m| !m.is_empty())
                .ok_or_else(|| EnrichWiringError::InvalidConfig {
                    field: "ingest.enricher.model",
                    reason:
                        "`model` is required for `openai_compatible` and `anthropic` (`ING-036`)"
                            .to_owned(),
                })?;

            let local_cidrs = parse_local_cidrs(&cfg.local_cidrs)?;
            let pqc_mode = parse_pqc_tls_mode(&cfg.pqc_tls_mode)?;

            let api_key = if let Some(secret_ref) = cfg.api_key_secret.as_ref() {
                let sec =
                    server_file.resolve_secret(secret_ref, "ingest.enricher.api_key_secret")?;
                register_secret_in_redactor(&redactor, &sec);
                let trimmed = sec.expose_secret().trim().to_owned();
                if trimmed.is_empty() {
                    return Err(EnrichWiringError::InvalidConfig {
                        field: "ingest.enricher.api_key_secret",
                        reason: "resolved enricher API key must not be whitespace-only".to_owned(),
                    });
                }
                Some(trimmed)
            } else {
                None
            };

            if cfg.provider == EnricherProviderKind::Anthropic
                && cfg.allow_cloud_enrichment
                && api_key.is_none()
            {
                return Err(EnrichWiringError::InvalidConfig {
                    field: "ingest.enricher.api_key_secret",
                    reason: "`api_key_secret` is required when `provider = \"anthropic\"` and `allow_cloud_enrichment = true` (`ING-036`, `INV-15`)".to_owned(),
                });
            }

            let parsed_endpoint = parse_target_url(endpoint).map_err(EgressError::InvalidUrl)?;
            let tls_cfg = if parsed_endpoint.scheme == Scheme::Https {
                Some(build_enricher_tls_config(
                    server_file,
                    cfg,
                    pqc_mode,
                    &redactor,
                )?)
            } else {
                None
            };

            let timeout = Duration::from_millis(cfg.timeout_ms);
            let policy = build_enricher_egress_policy(
                endpoint,
                &local_cidrs,
                cfg.allow_insecure_http,
                timeout,
            )?;

            let shared_resolver = Arc::new(resolver);
            let transport: Arc<dyn EnricherHttpTransport> =
                Arc::new(GapNetEnricherTransport::with_resolver(
                    policy,
                    shared_resolver,
                    tls_cfg,
                    local_cidrs.clone(),
                    cfg.allow_insecure_http,
                    Arc::clone(&redactor),
                ));

            let extra_headers: Vec<(String, String)> = cfg
                .extra_headers
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();

            match cfg.provider {
                EnricherProviderKind::OpenaiCompatible => {
                    let auth = match (cfg.auth_header, api_key) {
                        (_, None) => OpenAiCompatAuth::None,
                        (EnricherAuthHeaderKind::Bearer, Some(k)) => OpenAiCompatAuth::Bearer(k),
                        (EnricherAuthHeaderKind::ApiKey, Some(k)) => OpenAiCompatAuth::ApiKey(k),
                    };
                    let oai_cfg = OpenAiCompatConfig {
                        endpoint: endpoint.to_owned(),
                        model: model.to_owned(),
                        auth,
                        azure_api_version: cfg.azure_api_version.clone(),
                        extra_headers,
                        timeout,
                        max_response_bytes: cfg.max_response_bytes,
                        max_tokens: cfg.max_tokens,
                        use_response_format: cfg.use_response_format,
                        has_local_cidrs: !local_cidrs.is_empty(),
                    };
                    let tenant_id = server_file
                        .config()
                        .gateway
                        .default_tenant
                        .as_str()
                        .to_owned();
                    let policy_hash = gap_sec::crypto::hex_encode(&gap_sec::crypto::blake3_hash(
                        format!(
                            "enricher:{}:{tenant_id}:{model}",
                            server_file.config().security.policy_dir
                        )
                        .as_bytes(),
                    ));
                    let backend = OpenAiCompatLlmBackend::new(oai_cfg, transport);
                    Ok(ConfiguredEnricher::OpenAiCompatible {
                        enricher: LlmEnricher::new(backend, cache_arc)
                            .with_redactor(redactor)
                            .with_tenant_id(tenant_id)
                            .with_policy_hash(policy_hash),
                        config: derive_enrichment_config(
                            cfg,
                            "gap-openai-compatible-enricher",
                            model,
                        ),
                    })
                }
                EnricherProviderKind::Anthropic => {
                    let anth_cfg = AnthropicConfig {
                        endpoint: endpoint.to_owned(),
                        model: model.to_owned(),
                        api_key,
                        anthropic_version: cfg.anthropic_version.clone(),
                        extra_headers,
                        timeout,
                        max_response_bytes: cfg.max_response_bytes,
                        max_tokens: cfg.max_tokens,
                        has_local_cidrs: !local_cidrs.is_empty(),
                    };
                    let tenant_id = server_file
                        .config()
                        .gateway
                        .default_tenant
                        .as_str()
                        .to_owned();
                    let policy_hash = gap_sec::crypto::hex_encode(&gap_sec::crypto::blake3_hash(
                        format!(
                            "enricher:{}:{tenant_id}:{model}",
                            server_file.config().security.policy_dir
                        )
                        .as_bytes(),
                    ));
                    let backend = AnthropicLlmBackend::new(anth_cfg, transport);
                    Ok(ConfiguredEnricher::Anthropic {
                        enricher: LlmEnricher::new(backend, cache_arc)
                            .with_redactor(redactor)
                            .with_tenant_id(tenant_id)
                            .with_policy_hash(policy_hash),
                        config: derive_enrichment_config(cfg, "gap-anthropic-enricher", model),
                    })
                }
                EnricherProviderKind::Null | EnricherProviderKind::Heuristic => {
                    // Unreachable due to outer match arm.
                    Ok(ConfiguredEnricher::Null {
                        config: derive_enrichment_config(cfg, "gap-null-enricher", "null-v1"),
                    })
                }
            }
        }
    }
}
