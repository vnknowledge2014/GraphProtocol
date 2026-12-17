//! Thin egress adapter delegating 100% of System-1 SSRF validation, URL hardening, and DNS pinning
//! to `gap_sec::egress` (`ADR-033 §1`, `SEC-075`, `SEC-076`, `RTE-049`).

use std::fmt;
use std::sync::Arc;

use gap_core::error::{ErrorCode, GapError, GapResult};
use gap_sec::egress::{
    DnsResolver, EgressGuard, EgressPolicy, PinnedEndpoint, Scheme, StdDnsResolver,
    parse_target_url,
};

/// Parsed `http://` or `https://` decision/sidecar base endpoint validated through [`gap_sec::egress::parse_target_url`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedEndpoint {
    /// Validated wire scheme (`Scheme::Http` or `Scheme::Https`).
    pub scheme: Scheme,
    /// Original sanitized endpoint URL without trailing slash.
    pub canonical_url: String,
    /// Normalized lowercase hostname or IP literal (without IPv6 brackets).
    pub host: String,
    /// Explicit or default (`80` / `443`) TCP port.
    pub port: u16,
    /// Optional base path prefix (always starts with `'/'` or is empty; never has `/v1/systemone` suffix).
    pub base_path: String,
}

impl ParsedEndpoint {
    /// Parses and validates an `http://` sidecar URL via [`gap_sec::egress::parse_target_url`] (`RTE-041`, `SEC-075`).
    ///
    /// Rejects non-`http://` schemes, embedded userinfo (`@`), query strings (`?`), URL fragments
    /// (`#`), control characters, IPv6 zone IDs, non-canonical numeric IPv4 spellings, path
    /// traversal (`..`), and empty hosts.
    ///
    /// # Errors
    ///
    /// Returns [`GapError`] (`ErrorCode::DiscoveryDegraded`) when `raw` violates endpoint URL syntax rules.
    pub fn parse(raw: &str) -> GapResult<Self> {
        Self::parse_with_schemes(raw, false)
    }

    /// Parses and validates an `http://` or `https://` decision endpoint URL via
    /// [`gap_sec::egress::parse_target_url`] (`RTE-049`, `SEC-075`).
    ///
    /// Rejects non-HTTP(S) schemes, embedded userinfo (`@`), query strings (`?`), URL fragments
    /// (`#`), control characters, IPv6 zone IDs, non-canonical numeric IPv4 spellings, path
    /// traversal (`..`), and empty hosts.
    ///
    /// # Errors
    ///
    /// Returns [`GapError`] (`ErrorCode::DiscoveryDegraded`) when `raw` violates endpoint URL syntax rules.
    pub fn parse_http_or_https(raw: &str) -> GapResult<Self> {
        Self::parse_with_schemes(raw, true)
    }

    fn parse_with_schemes(raw: &str, allow_https: bool) -> GapResult<Self> {
        let trimmed = raw.trim();
        if trimmed.contains('?') || trimmed.contains('#') {
            return Err(GapError::new(
                ErrorCode::DiscoveryDegraded,
                "invalid sidecar endpoint: query strings and fragments are forbidden",
            ));
        }

        let parsed = parse_target_url(trimmed).map_err(|err| {
            GapError::new(
                ErrorCode::DiscoveryDegraded,
                format!("invalid sidecar endpoint: {err}"),
            )
        })?;
        match parsed.scheme {
            Scheme::Http => {}
            Scheme::Https if allow_https => {}
            Scheme::Https => {
                return Err(GapError::new(
                    ErrorCode::DiscoveryDegraded,
                    "invalid sidecar endpoint: scheme must be `http://`",
                ));
            }
        }

        let mut base_path = parsed.path_and_query.trim_end_matches('/').to_owned();
        if base_path.contains("..") {
            return Err(GapError::new(
                ErrorCode::DiscoveryDegraded,
                "invalid sidecar endpoint: path traversal `..` is forbidden",
            ));
        }
        if let Some(prefix) = base_path.strip_suffix("/v1/systemone/batch") {
            base_path = prefix.to_owned();
        } else if let Some(prefix) = base_path.strip_suffix("/v1/systemone") {
            base_path = prefix.to_owned();
        }

        let scheme = parsed.scheme;
        let scheme_str = scheme.as_str();
        let host = parsed.normalized_host;
        let port = parsed.port;
        let host_display = if host.contains(':') {
            format!("[{host}]")
        } else {
            host.clone()
        };
        let canonical_url = if base_path.is_empty() {
            format!("{scheme_str}://{host_display}:{port}")
        } else {
            format!("{scheme_str}://{host_display}:{port}{base_path}")
        };

        Ok(Self {
            scheme,
            canonical_url,
            host,
            port,
            base_path,
        })
    }

    /// Formats single or batch path relative to `self.base_path`.
    #[must_use]
    pub fn request_path(&self, suffix: &str) -> String {
        if self.base_path.is_empty() {
            suffix.to_owned()
        } else {
            format!("{}{suffix}", self.base_path)
        }
    }

    /// Formats HTTP `Host` header value.
    #[must_use]
    pub fn host_header(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

/// Pluggable egress-guard hook invoked before any System-1 sidecar/provider TCP connection is opened
/// (`RTE-049`, `ADR-033 §1`).
pub trait EgressGuardHook: Send + Sync + fmt::Debug {
    /// Validates `endpoint` and returns a DNS-pinned [`PinnedEndpoint`] ready to dial without
    /// performing a secondary DNS lookup (`SEC-075`, `RTE-049`).
    ///
    /// # Errors
    ///
    /// Returns [`GapError`] (`ErrorCode::DiscoveryDegraded`) when egress policy forbids the target
    /// scheme, host, or resolved IP address, or when DNS resolution fails.
    fn pin_endpoint(&self, endpoint: &ParsedEndpoint) -> GapResult<PinnedEndpoint>;
}

/// Thin [`EgressGuardHook`] adapter delegating 100% of SSRF enforcement and DNS pinning to
/// [`gap_sec::egress::EgressGuard`] (`ADR-033 §1`, `SEC-075`, `RTE-049`).
#[derive(Debug, Clone)]
pub struct GapSecEgressHook<R = StdDnsResolver> {
    guard: EgressGuard<R>,
}

impl Default for GapSecEgressHook<StdDnsResolver> {
    fn default() -> Self {
        Self::strict()
    }
}

impl GapSecEgressHook<StdDnsResolver> {
    /// Constructs a hook backed by [`StdDnsResolver`] enforcing `policy`.
    #[must_use]
    pub fn from_policy(policy: EgressPolicy) -> Self {
        Self {
            guard: EgressGuard::new(policy),
        }
    }

    /// Strict fail-closed hook backed by [`EgressPolicy::default()`] (blocks cleartext HTTP,
    /// loopback, RFC 1918/4193 private networks, IANA special-purpose ranges, cloud metadata, and
    /// all embedded-IPv4 IPv6 transition forms).
    #[must_use]
    pub fn strict() -> Self {
        Self::from_policy(EgressPolicy::default())
    }

    /// Local-development loopback hook backed by [`EgressPolicy::loopback_dev()`] (permits
    /// cleartext `http://` ONLY to `127.0.0.1`, `::1`, and loopback-pinned `localhost`).
    #[must_use]
    pub fn loopback_allowed() -> Self {
        Self::from_policy(EgressPolicy::loopback_dev())
    }

    /// Builds a loopback hook scoped to `endpoint`: if `endpoint` targets a specific loopback IP
    /// literal (e.g. `127.0.0.2`), permits that loopback address alongside `EgressPolicy::loopback_dev()`
    /// without ever implicitly allow-listing non-loopback or metadata targets (`SEC-075`).
    #[must_use]
    pub fn for_loopback_endpoint(endpoint: &str) -> Self {
        let mut policy = EgressPolicy::loopback_dev();
        if let Ok(parsed) = parse_target_url(endpoint.trim())
            && parsed.literal_ip.is_some_and(|ip| ip.is_loopback())
            && !policy
                .allow_insecure_http_hosts
                .iter()
                .any(|h| h.eq_ignore_ascii_case(&parsed.normalized_host))
        {
            policy
                .allow_insecure_http_hosts
                .push(parsed.normalized_host);
        }
        Self::from_policy(policy)
    }

    /// Builds a branch-scoped egress hook via [`EgressPolicy::for_branch`] (`SEC-075`).
    ///
    /// # Errors
    ///
    /// Returns [`GapError`] (`ErrorCode::DiscoveryDegraded`) when any `egress_allow` entry is invalid.
    pub fn for_branch<I, S>(
        endpoint: &str,
        allow_insecure: bool,
        egress_allow: I,
    ) -> GapResult<Self>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let policy = EgressPolicy::for_branch(endpoint, allow_insecure, egress_allow)
            .map_err(|err| GapError::new(ErrorCode::DiscoveryDegraded, err.to_string()))?;
        Ok(Self::from_policy(policy))
    }
}

impl<R: DnsResolver + fmt::Debug + 'static> GapSecEgressHook<R> {
    /// Wraps a custom [`EgressGuard`] (e.g. with a scripted [`gap_sec::egress::SequenceResolver`]).
    #[must_use]
    pub const fn new(guard: EgressGuard<R>) -> Self {
        Self { guard }
    }

    /// Borrows the underlying [`EgressGuard`].
    #[must_use]
    pub const fn guard(&self) -> &EgressGuard<R> {
        &self.guard
    }

    /// Wraps this hook inside `Arc<dyn EgressGuardHook>`.
    #[must_use]
    pub fn into_hook(self) -> Arc<dyn EgressGuardHook> {
        Arc::new(self)
    }
}

impl<R: DnsResolver + fmt::Debug> EgressGuardHook for GapSecEgressHook<R> {
    fn pin_endpoint(&self, endpoint: &ParsedEndpoint) -> GapResult<PinnedEndpoint> {
        self.guard
            .check_and_pin(&endpoint.canonical_url)
            .map_err(|err| GapError::new(ErrorCode::DiscoveryDegraded, err.to_string()))
    }
}

/// Validates and DNS-pins `endpoint` through `guard`, returning a [`PinnedEndpoint`] ready to dial
/// via [`PinnedEndpoint::connect_tcp`] (eliminating TOCTOU DNS rebinding between check and connect).
///
/// # Errors
///
/// Returns [`GapError`] (`ErrorCode::DiscoveryDegraded`) on DNS failure or egress policy denial.
pub fn resolve_and_validate(
    endpoint: &ParsedEndpoint,
    guard: &dyn EgressGuardHook,
) -> GapResult<PinnedEndpoint> {
    guard.pin_endpoint(endpoint)
}
