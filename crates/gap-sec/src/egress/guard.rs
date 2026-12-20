//! Core DNS-pinning `EgressGuard`, redirect validator, connector adapters, and self-test (`SEC-075`, `SEC-076`, `SEC-072`).

use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use gap_core::config::OfflineLanModeConfig;
use gap_core::error::{ErrorCode, GapError};

use crate::pairing::LanTrustStore;

use super::ip::{
    BlockedIpReason, CidrBlock, classify_blocked_ip, is_unconditionally_blocked_in_lan,
    is_wildcard_or_imds_cidr, validate_offline_lan_cidr,
};
use super::url_parse::{
    LanTargetScheme, ParsedTargetUrl, Scheme, UrlParseError, is_mdns_local_hostname,
    parse_lan_target_url, parse_target_url, resolve_redirect_url,
};

const LOOPBACK_V4_CIDR: CidrBlock = CidrBlock::V4 {
    network: u32::from_be_bytes([127, 0, 0, 0]),
    prefix: 8,
};

const LOOPBACK_V6_CIDR: CidrBlock = CidrBlock::V6 {
    network: 1,
    prefix: 128,
};

/// Maximum HTTP redirects permitted by default (`SEC-075`).
pub const DEFAULT_MAX_REDIRECTS: usize = 3;

/// Default TCP dial timeout applied by [`PinnedEndpoint::connect_tcp`].
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Scoped offline PQC LAN egress allow policy (`FED-026`).
///
/// When `enabled` is `true`, permits reaching ONLY RFC 1918 / RFC 4193 / RFC 6598 / explicit
/// loopback targets that lie strictly inside [`Self::allow_cidrs`] AND match an explicitly paired
/// peer IP in [`Self::paired_peer_ips`]. Cloud IMDS, unspecified, multicast, link-local,
/// embedded-IPv4 tunnel addresses, and HTTP redirects remain unconditionally blocked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OfflineLanAllowPolicy {
    enabled: bool,
    allow_cidrs: Vec<CidrBlock>,
    paired_peer_ips: Vec<IpAddr>,
}

impl OfflineLanAllowPolicy {
    /// Constructs and validates an [`OfflineLanAllowPolicy`] (`FED-026`).
    ///
    /// # Errors
    ///
    /// Returns [`EgressError::InvalidPolicy`] if any entry in `lan_allow_cidrs` fails CIDR parsing,
    /// sits outside RFC 1918 / RFC 4193 / RFC 6598 / loopback, or directly targets cloud IMDS.
    pub fn new<C, S, I>(
        enabled: bool,
        lan_allow_cidrs: C,
        paired_peer_ips: I,
    ) -> Result<Self, EgressError>
    where
        C: IntoIterator<Item = S>,
        S: AsRef<str>,
        I: IntoIterator<Item = IpAddr>,
    {
        let mut parsed_cidrs = Vec::new();
        for raw in lan_allow_cidrs {
            let cidr = CidrBlock::parse(raw.as_ref()).map_err(EgressError::InvalidPolicy)?;
            validate_offline_lan_cidr(&cidr).map_err(EgressError::InvalidPolicy)?;
            if !parsed_cidrs.contains(&cidr) {
                parsed_cidrs.push(cidr);
            }
        }
        let mut dedup_ips = Vec::new();
        for ip in paired_peer_ips {
            if !dedup_ips.contains(&ip) {
                dedup_ips.push(ip);
            }
        }
        Ok(Self {
            enabled,
            allow_cidrs: parsed_cidrs,
            paired_peer_ips: dedup_ips,
        })
    }

    /// Builds an [`OfflineLanAllowPolicy`] directly from [`OfflineLanModeConfig`] and the active
    /// paired peer IPs in [`LanTrustStore`] (`FED-026`).
    ///
    /// # Errors
    ///
    /// Returns [`EgressError::InvalidPolicy`] if any configured `lan_allow_cidrs` entry is invalid.
    pub fn from_config_and_store(
        config: &OfflineLanModeConfig,
        store: &LanTrustStore,
    ) -> Result<Self, EgressError> {
        Self::new(
            config.enabled,
            config.lan_allow_cidrs.iter().map(String::as_str),
            store.active_paired_ips(),
        )
    }

    /// Returns `true` when paired offline LAN mode is explicitly enabled.
    #[must_use]
    pub const fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// Returns the validated LAN CIDR prefixes configured for this policy.
    #[must_use]
    pub fn allow_cidrs(&self) -> &[CidrBlock] {
        &self.allow_cidrs
    }

    /// Returns the explicitly paired peer LAN IPs permitted by this policy.
    #[must_use]
    pub fn paired_peer_ips(&self) -> &[IpAddr] {
        &self.paired_peer_ips
    }

    /// Returns `true` ONLY when `enabled` is true, `ip` is not unconditionally blocked (IMDS,
    /// unspecified, multicast, link-local, embedded tunnel, reserved), `ip` lies strictly inside
    /// `allow_cidrs`, AND `ip` matches an explicitly paired peer IP (`FED-026`).
    #[must_use]
    pub fn allows_ip(&self, ip: IpAddr) -> bool {
        if !self.enabled {
            return false;
        }
        if matches!(ip, IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some()) {
            return false;
        }
        match classify_blocked_ip(ip) {
            Some(reason) if is_unconditionally_blocked_in_lan(reason) => return false,
            Some(_) => {}
            None => return false,
        }
        self.allow_cidrs.iter().any(|cidr| cidr.contains(ip)) && self.paired_peer_ips.contains(&ip)
    }
}

/// Branch-level `egress.allow[]` exception entry (`SEC-075`, `FED-026`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AllowRule {
    /// Exact normalized DNS hostname (e.g. `"internal.svc.local"` or `"localhost"` for local dev).
    Host(String),
    /// Explicit CIDR prefix exception (e.g. `10.42.0.0/16`).
    Cidr(CidrBlock),
    /// Scoped offline PQC LAN allow rule (`lan_allow_cidrs` + explicitly paired peer IPs, `FED-026`).
    OfflineLan(OfflineLanAllowPolicy),
}

impl AllowRule {
    /// Parses a branch `egress.allow[]` rule string as either a CIDR block or normalized hostname.
    ///
    /// # Errors
    ///
    /// Returns [`EgressError::InvalidPolicy`] when `raw` is empty, malformed CIDR, or contains URL syntax.
    pub fn parse(raw: &str) -> Result<Self, EgressError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(EgressError::InvalidPolicy(
                "empty branch egress.allow[] entry".to_owned(),
            ));
        }
        if trimmed.contains('/') || trimmed.parse::<IpAddr>().is_ok() {
            let cidr = CidrBlock::parse(trimmed).map_err(EgressError::InvalidPolicy)?;
            if is_wildcard_or_imds_cidr(&cidr) {
                return Err(EgressError::InvalidPolicy(format!(
                    "branch egress.allow[] CIDR `{cidr}` is a wildcard or overlaps a forbidden cloud IMDS endpoint"
                )));
            }
            return Ok(Self::Cidr(cidr));
        }
        if trimmed.contains("://") || trimmed.contains('@') || trimmed.contains(' ') {
            return Err(EgressError::InvalidPolicy(format!(
                "invalid host in branch egress.allow[]: `{trimmed}`"
            )));
        }
        Ok(Self::Host(
            trimmed.trim_end_matches('.').to_ascii_lowercase(),
        ))
    }
}

/// Policy configuration governing [`EgressGuard`] checks (`SEC-075`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgressPolicy {
    /// Explicit per-branch `egress.allow[]` host or CIDR overrides.
    pub allow_rules: Vec<AllowRule>,
    /// Hosts explicitly permitted to use cleartext `http://` (typically local dev hosts).
    pub allow_insecure_http_hosts: Vec<String>,
    /// Maximum HTTP redirect hops followed before aborting (`<= 3` enforced).
    pub max_redirects: usize,
    /// Timeout applied when dialing pinned socket addresses.
    pub connect_timeout: Duration,
}

impl Default for EgressPolicy {
    fn default() -> Self {
        Self {
            allow_rules: Vec::new(),
            allow_insecure_http_hosts: Vec::new(),
            max_redirects: DEFAULT_MAX_REDIRECTS,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
        }
    }
}

impl EgressPolicy {
    /// Constructs a branch [`EgressPolicy`] from `endpoint`, an `allow_insecure` local-dev HTTP
    /// flag, and explicit branch `egress.allow[]` entries (`SEC-075`, `ADR-033`).
    ///
    /// When `allow_insecure` is `true`, cleartext `http://` is permitted ONLY for the normalized
    /// host parsed from `endpoint`:
    /// - If that host is a loopback IP literal (`127.0.0.0/8` or `::1`), loopback CIDRs
    ///   (`127.0.0.0/8`, `::1/128`) are added to [`Self::allow_rules`].
    /// - If that host is `"localhost"`, `"localhost"` is permitted ONLY when every resolved IP
    ///   falls inside a permitted CIDR (loopback `127.0.0.0/8` / `::1/128`, or another explicit
    ///   `egress.allow[]` entry).
    /// - Arbitrary non-loopback private or metadata targets (e.g. `169.254.169.254`) are NEVER
    ///   implicitly allow-listed by `allow_insecure`.
    ///
    /// # Errors
    ///
    /// Returns [`EgressError::InvalidPolicy`] when any entry in `egress_allow` is malformed.
    pub fn for_branch<I, S>(
        endpoint: &str,
        allow_insecure: bool,
        egress_allow: I,
    ) -> Result<Self, EgressError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut policy = Self::default();
        if allow_insecure && let Some(host) = extract_endpoint_host(endpoint) {
            policy.allow_insecure_http_hosts.push(host.clone());
            let is_loopback_literal = host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback());
            if is_loopback_literal || host == "localhost" {
                policy.push_loopback_cidrs();
            }
        }
        for entry in egress_allow {
            policy.add_allow_entry(entry.as_ref())?;
        }
        Ok(policy)
    }

    /// Returns a local-development policy permitting cleartext `http://` ONLY to loopback
    /// destinations (`127.0.0.1`, `::1`, and loopback-pinned `localhost`), while still blocking
    /// cloud metadata, RFC 1918/4193 private networks, IANA special-purpose ranges, and all
    /// embedded-IPv4 IPv6 transition addresses (`SEC-075`).
    #[must_use]
    pub fn loopback_dev() -> Self {
        let mut policy = Self::default();
        policy
            .allow_insecure_http_hosts
            .push("127.0.0.1".to_owned());
        policy.allow_insecure_http_hosts.push("::1".to_owned());
        policy
            .allow_insecure_http_hosts
            .push("localhost".to_owned());
        policy.push_loopback_cidrs();
        policy
    }

    /// Returns a policy that allows `http://` only for explicitly listed local development hosts.
    #[must_use]
    pub fn with_local_dev_http_host(mut self, host: impl Into<String>) -> Self {
        let normalized = host
            .into()
            .trim()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if !normalized.is_empty() {
            if normalized == "localhost" {
                self.push_loopback_cidrs();
            } else {
                self.allow_rules.push(AllowRule::Host(normalized.clone()));
            }
            self.allow_insecure_http_hosts.push(normalized);
        }
        self
    }

    /// Attaches an [`OfflineLanAllowPolicy`] (`FED-026`) and enforces zero redirects when enabled.
    #[must_use]
    pub fn with_offline_lan(mut self, lan_policy: OfflineLanAllowPolicy) -> Self {
        self.allow_rules
            .retain(|rule| !matches!(rule, AllowRule::OfflineLan(_)));
        if lan_policy.is_enabled() {
            self.max_redirects = 0;
        }
        self.allow_rules.push(AllowRule::OfflineLan(lan_policy));
        self
    }

    /// Constructs an [`EgressPolicy`] scoped to paired offline PQC LAN peers (`FED-026`).
    ///
    /// # Errors
    ///
    /// Returns [`EgressError::InvalidPolicy`] when any entry in `lan_allow_cidrs` is malformed or
    /// outside RFC 1918 / RFC 4193 / RFC 6598 / loopback.
    pub fn for_offline_lan<C, S, I>(
        enabled: bool,
        lan_allow_cidrs: C,
        paired_peer_ips: I,
    ) -> Result<Self, EgressError>
    where
        C: IntoIterator<Item = S>,
        S: AsRef<str>,
        I: IntoIterator<Item = IpAddr>,
    {
        let lan_policy = OfflineLanAllowPolicy::new(enabled, lan_allow_cidrs, paired_peer_ips)?;
        Ok(Self::default().with_offline_lan(lan_policy))
    }

    /// Constructs an [`EgressPolicy`] from [`OfflineLanModeConfig`] and active paired peer IPs in
    /// [`LanTrustStore`] (`FED-026`).
    ///
    /// # Errors
    ///
    /// Returns [`EgressError::InvalidPolicy`] if any CIDR entry is invalid.
    pub fn from_offline_lan_config(
        config: &OfflineLanModeConfig,
        store: &LanTrustStore,
    ) -> Result<Self, EgressError> {
        let lan_policy = OfflineLanAllowPolicy::from_config_and_store(config, store)?;
        Ok(Self::default().with_offline_lan(lan_policy))
    }

    /// Returns `true` when paired offline LAN egress mode is explicitly configured and enabled (`FED-026`).
    #[must_use]
    pub fn offline_lan_enabled(&self) -> bool {
        self.allow_rules
            .iter()
            .any(|rule| matches!(rule, AllowRule::OfflineLan(p) if p.is_enabled()))
    }

    /// Iterates over validated LAN allow CIDRs attached to enabled offline LAN rules (`FED-026`).
    pub fn offline_lan_allow_cidrs(&self) -> impl Iterator<Item = CidrBlock> + '_ {
        self.allow_rules.iter().flat_map(|rule| match rule {
            AllowRule::OfflineLan(p) if p.is_enabled() => p.allow_cidrs().iter().copied(),
            _ => [].iter().copied(),
        })
    }

    /// Returns `true` iff `ip` is authorized by an enabled [`OfflineLanAllowPolicy`] (`FED-026`).
    #[must_use]
    pub fn is_offline_lan_peer_allowed(&self, ip: IpAddr) -> bool {
        self.allow_rules
            .iter()
            .any(|rule| matches!(rule, AllowRule::OfflineLan(p) if p.allows_ip(ip)))
    }

    /// Adds a parsed `egress.allow[]` override rule (host or CIDR).
    ///
    /// # Errors
    ///
    /// Returns [`EgressError::InvalidPolicy`] when `rule` cannot be parsed.
    pub fn add_allow_entry(&mut self, rule: &str) -> Result<(), EgressError> {
        self.allow_rules.push(AllowRule::parse(rule)?);
        Ok(())
    }

    fn push_loopback_cidrs(&mut self) {
        if !self
            .allow_rules
            .contains(&AllowRule::Cidr(LOOPBACK_V4_CIDR))
        {
            self.allow_rules.push(AllowRule::Cidr(LOOPBACK_V4_CIDR));
        }
        if !self
            .allow_rules
            .contains(&AllowRule::Cidr(LOOPBACK_V6_CIDR))
        {
            self.allow_rules.push(AllowRule::Cidr(LOOPBACK_V6_CIDR));
        }
    }

    fn has_explicit_host_rule(&self, normalized_host: &str) -> bool {
        self.allow_rules.iter().any(|rule| match rule {
            AllowRule::Host(h) => h == normalized_host,
            AllowRule::Cidr(_) | AllowRule::OfflineLan(_) => false,
        })
    }

    fn ip_allowed_by_cidr(&self, ip: IpAddr) -> bool {
        self.allow_rules.iter().any(|rule| match rule {
            AllowRule::Cidr(cidr) => cidr.contains(ip),
            AllowRule::Host(_) | AllowRule::OfflineLan(_) => false,
        })
    }

    fn is_loopback_only_localhost_allowed(&self, normalized_host: &str) -> bool {
        normalized_host == "localhost"
            && self.insecure_http_allowed_for("localhost")
            && (self.ip_allowed_by_cidr(IpAddr::V4(Ipv4Addr::LOCALHOST))
                || self.ip_allowed_by_cidr(IpAddr::V6(Ipv6Addr::LOCALHOST)))
    }

    fn insecure_http_allowed_for(&self, normalized_host: &str) -> bool {
        self.allow_insecure_http_hosts.iter().any(|h| {
            h.trim_end_matches('.')
                .eq_ignore_ascii_case(normalized_host)
        })
    }

    fn effective_max_redirects(&self) -> usize {
        if self.offline_lan_enabled() {
            0
        } else if self.max_redirects > DEFAULT_MAX_REDIRECTS {
            DEFAULT_MAX_REDIRECTS
        } else {
            self.max_redirects
        }
    }
}

fn extract_endpoint_host(endpoint: &str) -> Option<String> {
    let trimmed = endpoint.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return None;
    }
    let after_scheme = match trimmed.split_once("://") {
        Some((_, rest)) => rest,
        None => trimmed,
    };
    let auth_end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    let authority = &after_scheme[..auth_end];
    if authority.is_empty() || authority.contains('@') || authority.contains('\\') {
        return None;
    }
    let host_raw = if let Some(after_open) = authority.strip_prefix('[') {
        let close = after_open.find(']')?;
        let inside = &after_open[..close];
        if inside.contains('%') {
            return None;
        }
        inside
    } else {
        if authority.contains('[') || authority.contains(']') || authority.contains('%') {
            return None;
        }
        match authority.rsplit_once(':') {
            Some((h, _)) if !h.contains(':') => h,
            Some(_) => return None,
            None => authority,
        }
    };
    if host_raw.ends_with("..") {
        return None;
    }
    let normalized = host_raw.trim_end_matches('.').to_ascii_lowercase();
    if normalized.is_empty() {
        None
    } else {
        Some(normalized)
    }
}

/// Errors returned by [`EgressGuard`] when an outbound dial violates SSRF policy (`SEC-075`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EgressError {
    /// Invalid branch `EgressPolicy` entry.
    InvalidPolicy(String),
    /// Outbound URL syntax failed pre-resolution hardening rules.
    InvalidUrl(UrlParseError),
    /// Cleartext `http://` was denied because the host is not explicitly allow-listed for local dev.
    InsecureSchemeDenied {
        /// Target URL host.
        host: String,
    },
    /// Internal/metadata hostname was denied and not present in `egress.allow[]`.
    BlockedHostname {
        /// Hostname that failed policy checks.
        host: String,
    },
    /// DNS lookup failed or returned zero addresses.
    DnsResolutionFailed {
        /// Hostname that could not be resolved.
        host: String,
        /// Underlying resolver message.
        reason: String,
    },
    /// A resolved (or literal) IP address matched a blocked SSRF destination range.
    BlockedIp {
        /// Target hostname or literal.
        host: String,
        /// Blocked socket address returned by resolution.
        addr: IpAddr,
        /// Classification reason.
        reason: BlockedIpReason,
    },
    /// HTTP redirect count exceeded the configured cap (`<= 3`).
    TooManyRedirects {
        /// Maximum hops allowed.
        limit: usize,
    },
    /// HTTP redirect attempted to downgrade `https://` to `http://`.
    SchemeDowngradeDenied {
        /// Redirect destination URL.
        location: String,
    },
    /// TCP connection to every pinned address failed.
    ConnectFailed(String),
    /// Built-in `EgressGuard::self_test()` invariant check failed (`SEC-072`).
    SelfTestFailed(String),
}

impl EgressError {
    /// Converts an egress policy/transport failure into a gateway [`GapError`].
    #[must_use]
    pub fn into_gap_error(self) -> GapError {
        let code = match &self {
            Self::DnsResolutionFailed { .. } | Self::ConnectFailed(_) => {
                ErrorCode::BranchUnavailable
            }
            Self::InvalidPolicy(_) | Self::InvalidUrl(_) => ErrorCode::ValidationError,
            Self::InsecureSchemeDenied { .. }
            | Self::BlockedHostname { .. }
            | Self::BlockedIp { .. }
            | Self::TooManyRedirects { .. }
            | Self::SchemeDowngradeDenied { .. } => ErrorCode::Forbidden,
            Self::SelfTestFailed(_) => ErrorCode::Internal,
        };
        GapError::new(code, self.to_string())
    }
}

impl fmt::Display for EgressError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPolicy(msg) => write!(f, "invalid egress policy: {msg}"),
            Self::InvalidUrl(err) => err.fmt(f),
            Self::InsecureSchemeDenied { host } => {
                write!(f, "cleartext http:// scheme denied for `{host}`")
            }
            Self::BlockedHostname { host } => {
                write!(f, "egress blocked internal/metadata hostname `{host}`")
            }
            Self::DnsResolutionFailed { host, reason } => {
                write!(f, "DNS resolution failed for `{host}`: {reason}")
            }
            Self::BlockedIp { host, addr, reason } => {
                write!(f, "egress blocked `{host}` resolved to {addr} ({reason})")
            }
            Self::TooManyRedirects { limit } => {
                write!(f, "outbound redirect count exceeded maximum of {limit}")
            }
            Self::SchemeDowngradeDenied { location } => {
                write!(
                    f,
                    "redirect downgrade from https:// to http:// denied ({location})"
                )
            }
            Self::ConnectFailed(msg) => {
                write!(f, "connect to pinned egress endpoint failed: {msg}")
            }
            Self::SelfTestFailed(msg) => write!(f, "egress guard self-test failed: {msg}"),
        }
    }
}

impl std::error::Error for EgressError {}

/// Synchronous DNS resolution interface abstracted so DNS rebinding can be deterministically tested (`SEC-076`).
pub trait DnsResolver: Send + Sync {
    /// Resolves `(host, port)` into concrete socket addresses.
    ///
    /// # Errors
    ///
    /// Returns a human-readable reason string if resolution fails.
    fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, String>;
}

/// Standard OS resolver using `std::net::ToSocketAddrs`.
#[derive(Debug, Default, Clone, Copy)]
pub struct StdDnsResolver;

impl DnsResolver for StdDnsResolver {
    fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, String> {
        let iter = (host, port)
            .to_socket_addrs()
            .map_err(|err| err.to_string())?;
        Ok(iter.collect())
    }
}

/// Validated, DNS-pinned outbound endpoint produced by [`EgressGuard::check_and_pin`] (`SEC-075`).
///
/// Downstream connectors (`reqwest`/`hyper`/HTTP/gRPC/`SourceFetcher`/`HttpSidecar`) **MUST**
/// dial [`Self::pinned_addrs`] directly without performing another DNS lookup while using
/// [`Self::tls_sni_host`] for TLS certificate validation and [`Self::host_header`] for HTTP `Host`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinnedEndpoint {
    /// Original URL passed to `EgressGuard`.
    pub original_url: String,
    /// Validated transport scheme (`https` or allow-listed local dev `http`).
    pub scheme: Scheme,
    /// Lowercase hostname used for TLS SNI and server certificate verification.
    pub tls_sni_host: String,
    /// Normalized HTTP `Host` header value (`host` or `host:port`).
    pub host_header: String,
    /// Effective TCP port.
    pub port: u16,
    /// All DNS-pinned socket addresses validated against SSRF policy.
    pub pinned_addrs: Vec<SocketAddr>,
    /// Canonical path + query string (`/` if empty).
    pub path_and_query: String,
}

impl PinnedEndpoint {
    /// Returns the first pinned socket address validated by `EgressGuard`.
    #[must_use]
    pub fn primary_addr(&self) -> SocketAddr {
        self.pinned_addrs[0]
    }

    /// Returns all pinned socket addresses in resolution order.
    #[must_use]
    pub fn dial_targets(&self) -> &[SocketAddr] {
        &self.pinned_addrs
    }

    /// Opens a TCP connection strictly to the pinned IP addresses without re-resolving DNS (`SEC-075`).
    ///
    /// # Errors
    ///
    /// Returns [`EgressError::ConnectFailed`] if all pinned addresses fail to connect within `timeout`.
    pub fn connect_tcp(&self, timeout: Duration) -> Result<TcpStream, EgressError> {
        let mut last_err = String::new();
        for addr in &self.pinned_addrs {
            match TcpStream::connect_timeout(addr, timeout) {
                Ok(stream) => return Ok(stream),
                Err(err) => {
                    last_err = format!("{addr}: {err}");
                }
            }
        }
        Err(EgressError::ConnectFailed(last_err))
    }

    /// Asynchronously opens a [`tokio::net::TcpStream`] strictly to the pinned socket addresses
    /// without re-resolving DNS, bounded by a total wall-clock `timeout` (`SEC-075`, `ADR-033`).
    ///
    /// # Errors
    ///
    /// Returns [`std::io::Error`] if `pinned_addrs` is empty, every pinned address fails to
    /// connect, or `timeout` elapses before a connection succeeds.
    pub async fn connect_tcp_async(&self, timeout: Duration) -> io::Result<tokio::net::TcpStream> {
        if self.pinned_addrs.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "no pinned socket addresses",
            ));
        }
        if timeout.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "pinned TCP connect timed out",
            ));
        }
        let deadline = tokio::time::Instant::now()
            .checked_add(timeout)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "pinned TCP connect timeout overflowed Instant",
                )
            })?;
        let mut last_err = io::Error::new(
            io::ErrorKind::NotConnected,
            "failed to connect to any pinned socket address",
        );
        for addr in &self.pinned_addrs {
            let now = tokio::time::Instant::now();
            if now >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "pinned TCP connect timed out",
                ));
            }
            let remaining = deadline.saturating_duration_since(now);
            match tokio::time::timeout(remaining, tokio::net::TcpStream::connect(*addr)).await {
                Ok(Ok(stream)) => return Ok(stream),
                Ok(Err(err)) => last_err = err,
                Err(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        format!("pinned TCP connect to {addr} timed out"),
                    ));
                }
            }
        }
        Err(last_err)
    }
}

/// Validated, DNS-pinned offline PQC LAN endpoint (`lan+pqc://`, `https://`, or `h3://`)
/// produced by [`EgressGuard::check_and_pin_lan`] (`FED-026`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LanPinnedEndpoint {
    /// Validated wire scheme (`lan+pqc`, `https`, or `h3`).
    pub lan_scheme: LanTargetScheme,
    /// DNS-pinned socket target descriptor (`connect_tcp_async` dials without DNS re-resolution).
    pub endpoint: PinnedEndpoint,
}

impl LanPinnedEndpoint {
    /// Returns the first pinned socket address validated by `EgressGuard`.
    #[must_use]
    pub fn primary_addr(&self) -> SocketAddr {
        self.endpoint.primary_addr()
    }

    /// Returns all pinned socket addresses in resolution order.
    #[must_use]
    pub fn dial_targets(&self) -> &[SocketAddr] {
        self.endpoint.dial_targets()
    }

    /// Returns the underlying [`PinnedEndpoint`].
    #[must_use]
    pub const fn pinned(&self) -> &PinnedEndpoint {
        &self.endpoint
    }

    /// Synchronously opens a TCP connection strictly to pinned socket addresses (`FED-026`).
    ///
    /// # Errors
    ///
    /// Returns [`EgressError::ConnectFailed`] if all pinned addresses fail within `timeout`.
    pub fn connect_tcp(&self, timeout: Duration) -> Result<TcpStream, EgressError> {
        self.endpoint.connect_tcp(timeout)
    }

    /// Asynchronously opens a [`tokio::net::TcpStream`] strictly to pinned socket addresses (`FED-026`).
    ///
    /// # Errors
    ///
    /// Returns [`io::Error`] if all pinned addresses fail or `timeout` elapses.
    pub async fn connect_tcp_async(&self, timeout: Duration) -> io::Result<tokio::net::TcpStream> {
        self.endpoint.connect_tcp_async(timeout).await
    }
}

/// Redirect step outcome returned by caller transport hooks inside [`EgressGuard::follow_redirects`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HopOutcome<T> {
    /// Terminal response returned by the pinned endpoint.
    Final(T),
    /// HTTP 3xx redirect pointing to `location` (absolute or relative `Location` header value).
    Redirect {
        /// Redirect target URI reference.
        location: String,
    },
}

/// DNS-pinning SSRF egress guard (`SEC-075`, `SEC-076`, `SEC-072`).
#[derive(Debug, Clone)]
pub struct EgressGuard<R = StdDnsResolver> {
    policy: EgressPolicy,
    resolver: R,
}

impl Default for EgressGuard<StdDnsResolver> {
    fn default() -> Self {
        Self::new(EgressPolicy::default())
    }
}

impl EgressGuard<StdDnsResolver> {
    /// Creates an [`EgressGuard`] backed by [`StdDnsResolver`].
    #[must_use]
    pub fn new(policy: EgressPolicy) -> Self {
        Self {
            policy,
            resolver: StdDnsResolver,
        }
    }

    /// Executes deterministic SSRF + DNS rebinding self-tests for `gap doctor` (`SEC-072`).
    ///
    /// # Errors
    ///
    /// Returns [`EgressError::SelfTestFailed`] if any built-in check regresses.
    pub fn self_test() -> Result<(), EgressError> {
        let mut guard = EgressGuard::with_resolver(
            EgressPolicy::default(),
            SequenceResolver::new(vec![
                vec![SocketAddr::from(([93, 184, 216, 34], 443))],
                vec![SocketAddr::from(([127, 0, 0, 1], 443))],
            ]),
        );

        let pinned = guard
            .check_and_pin("https://api.example.com/v1/schema.json")
            .map_err(|err| {
                EgressError::SelfTestFailed(format!("valid public URL failed: {err}"))
            })?;
        if pinned.primary_addr() != SocketAddr::from(([93, 184, 216, 34], 443)) {
            return Err(EgressError::SelfTestFailed(
                "pinned address did not retain initial public resolution".to_owned(),
            ));
        }

        // Second lookup simulates DNS rebinding to loopback -> must fail fail-closed.
        if guard
            .check_and_pin("https://api.example.com/v1/schema.json")
            .is_ok()
        {
            return Err(EgressError::SelfTestFailed(
                "DNS rebinding to loopback was not blocked".to_owned(),
            ));
        }
        guard = EgressGuard::with_resolver(EgressPolicy::default(), SequenceResolver::empty());

        for denied in [
            "https://169.254.169.254/latest/meta-data/",
            "https://[fd00:ec2::254]/latest/meta-data/",
            "https://[::ffff:169.254.169.254]/",
            "https://[::ffff:0:127.0.0.1]/",
            "https://[64:ff9b:1::10.0.0.1]/",
            "https://[2001:0db9::5efe:169.254.169.254]/",
            "https://[100::1]/",
            "https://[2001:2::1]/",
            "https://[3fff::1]/",
            "https://metadata.google.internal/computeMetadata/v1/",
            "https://2130706433/",
            "https://0177.0.0.1/",
            "https://0x7f000001/",
            "https://[fe80::1%25lo0]/",
            "https://localhost./",
            "https://user:pass@example.com/",
            "http://example.com/",
        ] {
            if guard.check_and_pin(denied).is_ok() {
                return Err(EgressError::SelfTestFailed(format!(
                    "hostile SSRF vector `{denied}` was unexpectedly allowed"
                )));
            }
        }
        Ok(())
    }
}

impl<R: DnsResolver> EgressGuard<R> {
    /// Creates an [`EgressGuard`] with a custom [`DnsResolver`] (e.g. for deterministic tests).
    #[must_use]
    pub const fn with_resolver(policy: EgressPolicy, resolver: R) -> Self {
        Self { policy, resolver }
    }

    /// Returns the active [`EgressPolicy`].
    #[must_use]
    pub const fn policy(&self) -> &EgressPolicy {
        &self.policy
    }

    /// Validates `url`, resolves DNS once, checks EVERY returned IP, and pins socket targets (`SEC-075`).
    ///
    /// # Errors
    ///
    /// Returns [`EgressError`] on syntax, scheme, blocked host, DNS failure, or blocked IP violation.
    pub fn check_and_pin(&self, url: &str) -> Result<PinnedEndpoint, EgressError> {
        if self.policy.offline_lan_enabled()
            && url.split_once("://").is_some_and(|(s, _)| {
                s.eq_ignore_ascii_case("lan+pqc") || s.eq_ignore_ascii_case("h3")
            })
        {
            return self.check_and_pin_lan(url).map(|lan| lan.endpoint);
        }
        let parsed = parse_target_url(url).map_err(EgressError::InvalidUrl)?;
        self.check_parsed_and_pin(url, &parsed)
    }

    /// Validates an offline PQC LAN target (`lan+pqc://`, `https://`, or `h3://`), verifies
    /// [`OfflineLanAllowPolicy`] is enabled, and requires every resolved IP to lie strictly inside
    /// `lan_allow_cidrs` AND match an explicitly paired peer IP (`FED-026`).
    ///
    /// Unconditionally blocks cloud IMDS, unspecified, multicast, link-local, and embedded-IPv4
    /// tunnel addresses even if listed in paired peer IPs.
    ///
    /// # Errors
    ///
    /// Returns [`EgressError`] if offline LAN mode is disabled, URL/scheme is invalid (including
    /// cleartext `http://`), hostname is internal/metadata, or any resolved IP fails scoped LAN
    /// policy.
    pub fn check_and_pin_lan(&self, url: &str) -> Result<LanPinnedEndpoint, EgressError> {
        if !self.policy.offline_lan_enabled() {
            return Err(EgressError::InvalidPolicy(
                "offline LAN egress mode is disabled".to_owned(),
            ));
        }
        let parsed = parse_lan_target_url(url).map_err(EgressError::InvalidUrl)?;
        if parsed.target.blocked_internal_hostname
            && !is_mdns_local_hostname(&parsed.target.normalized_host)
        {
            return Err(EgressError::BlockedHostname {
                host: parsed.target.raw_host,
            });
        }

        let resolved: Vec<SocketAddr> = match parsed.target.literal_ip {
            Some(ip) => vec![SocketAddr::new(ip, parsed.target.port)],
            None => self
                .resolver
                .resolve(&parsed.target.normalized_host, parsed.target.port)
                .map_err(|reason| EgressError::DnsResolutionFailed {
                    host: parsed.target.normalized_host.clone(),
                    reason,
                })?,
        };

        if resolved.is_empty() {
            return Err(EgressError::DnsResolutionFailed {
                host: parsed.target.normalized_host,
                reason: "resolver returned 0 addresses".to_owned(),
            });
        }

        for addr in &resolved {
            let ip = addr.ip();
            if let Some(reason) = classify_blocked_ip(ip)
                && is_unconditionally_blocked_in_lan(reason)
            {
                return Err(EgressError::BlockedIp {
                    host: parsed.target.normalized_host,
                    addr: ip,
                    reason,
                });
            }
            if !self.policy.is_offline_lan_peer_allowed(ip) {
                return Err(EgressError::BlockedIp {
                    host: parsed.target.normalized_host,
                    addr: ip,
                    reason: classify_blocked_ip(ip)
                        .unwrap_or(BlockedIpReason::ReservedOrDocumentation),
                });
            }
        }

        Ok(LanPinnedEndpoint {
            lan_scheme: parsed.lan_scheme,
            endpoint: PinnedEndpoint {
                original_url: url.to_owned(),
                scheme: parsed.target.scheme,
                tls_sni_host: parsed.target.normalized_host,
                host_header: parsed.target.host_header,
                port: parsed.target.port,
                pinned_addrs: resolved,
                path_and_query: parsed.target.path_and_query,
            },
        })
    }

    fn check_parsed_and_pin(
        &self,
        original_url: &str,
        parsed: &ParsedTargetUrl,
    ) -> Result<PinnedEndpoint, EgressError> {
        if parsed.scheme == Scheme::Http
            && !self
                .policy
                .insecure_http_allowed_for(&parsed.normalized_host)
        {
            return Err(EgressError::InsecureSchemeDenied {
                host: parsed.normalized_host.clone(),
            });
        }

        let explicit_host_allowed = self.policy.has_explicit_host_rule(&parsed.normalized_host);
        let loopback_only_localhost = !explicit_host_allowed
            && self
                .policy
                .is_loopback_only_localhost_allowed(&parsed.normalized_host);
        let mdns_lan_only = parsed.blocked_internal_hostname
            && !explicit_host_allowed
            && !loopback_only_localhost
            && self.policy.offline_lan_enabled()
            && is_mdns_local_hostname(&parsed.normalized_host);
        if parsed.blocked_internal_hostname
            && !explicit_host_allowed
            && !loopback_only_localhost
            && !mdns_lan_only
        {
            return Err(EgressError::BlockedHostname {
                host: parsed.raw_host.clone(),
            });
        }

        let resolved: Vec<SocketAddr> = match parsed.literal_ip {
            Some(ip) => vec![SocketAddr::new(ip, parsed.port)],
            None => self
                .resolver
                .resolve(&parsed.normalized_host, parsed.port)
                .map_err(|reason| EgressError::DnsResolutionFailed {
                    host: parsed.normalized_host.clone(),
                    reason,
                })?,
        };

        if resolved.is_empty() {
            return Err(EgressError::DnsResolutionFailed {
                host: parsed.normalized_host.clone(),
                reason: "resolver returned 0 addresses".to_owned(),
            });
        }

        for addr in &resolved {
            let ip = addr.ip();
            let blocked_reason = classify_blocked_ip(ip);
            if mdns_lan_only {
                if let Some(reason) = blocked_reason
                    && is_unconditionally_blocked_in_lan(reason)
                {
                    return Err(EgressError::BlockedIp {
                        host: parsed.normalized_host.clone(),
                        addr: ip,
                        reason,
                    });
                }
                if !self.policy.is_offline_lan_peer_allowed(ip) {
                    return Err(EgressError::BlockedIp {
                        host: parsed.normalized_host.clone(),
                        addr: ip,
                        reason: blocked_reason.unwrap_or(BlockedIpReason::ReservedOrDocumentation),
                    });
                }
                continue;
            }
            if loopback_only_localhost {
                if let Some(reason) = blocked_reason
                    && is_unconditionally_blocked_in_lan(reason)
                {
                    return Err(EgressError::BlockedIp {
                        host: parsed.normalized_host.clone(),
                        addr: ip,
                        reason,
                    });
                }
                if self.policy.ip_allowed_by_cidr(ip) {
                    continue;
                }
                if let Some(reason) = blocked_reason {
                    return Err(EgressError::BlockedIp {
                        host: parsed.normalized_host.clone(),
                        addr: ip,
                        reason,
                    });
                }
                return Err(EgressError::BlockedHostname {
                    host: parsed.raw_host.clone(),
                });
            }
            if let Some(reason) = blocked_reason {
                // C-1: Unconditionally block CloudMetadata, Unspecified, LinkLocal, Multicast,
                // ReservedOrDocumentation, and EmbeddedTunnelAddress regardless of AllowRule.
                if is_unconditionally_blocked_in_lan(reason) {
                    return Err(EgressError::BlockedIp {
                        host: parsed.normalized_host.clone(),
                        addr: ip,
                        reason,
                    });
                }
                if matches!(reason, BlockedIpReason::Loopback) {
                    let loopback_host_allowed =
                        self.policy.has_explicit_host_rule(&parsed.normalized_host)
                            && (parsed.normalized_host == "localhost"
                                || self
                                    .policy
                                    .insecure_http_allowed_for(&parsed.normalized_host));
                    if self.policy.ip_allowed_by_cidr(ip)
                        || loopback_host_allowed
                        || self.policy.is_offline_lan_peer_allowed(ip)
                    {
                        continue;
                    }
                    return Err(EgressError::BlockedIp {
                        host: parsed.normalized_host.clone(),
                        addr: ip,
                        reason,
                    });
                }
                if self.policy.ip_allowed_by_cidr(ip) || self.policy.is_offline_lan_peer_allowed(ip)
                {
                    continue;
                }
                return Err(EgressError::BlockedIp {
                    host: parsed.normalized_host.clone(),
                    addr: ip,
                    reason,
                });
            }
        }

        Ok(PinnedEndpoint {
            original_url: original_url.to_owned(),
            scheme: parsed.scheme,
            tls_sni_host: parsed.normalized_host.clone(),
            host_header: parsed.host_header.clone(),
            port: parsed.port,
            pinned_addrs: resolved,
            path_and_query: parsed.path_and_query.clone(),
        })
    }

    /// Executes an HTTP hop callback with redirect limit (`<= 3`, or `0` in paired offline LAN
    /// mode), scheme-downgrade rejection, and full `check_and_pin` re-validation on every redirect
    /// target (`SEC-075`, `FED-026`).
    ///
    /// # Errors
    ///
    /// Returns [`EgressError`] if any hop fails validation, downgrades `https` to `http`, or
    /// exceeds the redirect limit.
    pub fn follow_redirects<F, T>(
        &self,
        initial_url: &str,
        mut perform_hop: F,
    ) -> Result<(PinnedEndpoint, T), EgressError>
    where
        F: FnMut(&PinnedEndpoint) -> Result<HopOutcome<T>, EgressError>,
    {
        if self.policy.offline_lan_enabled() {
            let pinned = self.check_and_pin(initial_url)?;
            return match perform_hop(&pinned)? {
                HopOutcome::Final(value) => Ok((pinned, value)),
                HopOutcome::Redirect { .. } => Err(EgressError::TooManyRedirects { limit: 0 }),
            };
        }

        let max_redirects = self.policy.effective_max_redirects();
        let mut current_url = initial_url.to_owned();
        let mut seen_https = false;

        for hop_idx in 0..=max_redirects {
            let parsed = parse_target_url(&current_url).map_err(EgressError::InvalidUrl)?;
            if seen_https && parsed.scheme == Scheme::Http {
                return Err(EgressError::SchemeDowngradeDenied {
                    location: current_url,
                });
            }
            if parsed.scheme == Scheme::Https {
                seen_https = true;
            }
            let pinned = self.check_parsed_and_pin(&current_url, &parsed)?;
            match perform_hop(&pinned)? {
                HopOutcome::Final(value) => return Ok((pinned, value)),
                HopOutcome::Redirect { location } => {
                    if hop_idx >= max_redirects {
                        return Err(EgressError::TooManyRedirects {
                            limit: max_redirects,
                        });
                    }
                    let next_url = resolve_redirect_url(&parsed, &location)
                        .map_err(EgressError::InvalidUrl)?;
                    current_url = next_url;
                }
            }
        }

        Err(EgressError::TooManyRedirects {
            limit: max_redirects,
        })
    }
}

/// Connector/fetcher/enricher adapter wrapping [`EgressGuard`] for HTTP(S) clients (`reqwest`/`hyper`/`SourceFetcher`/`HttpSidecar`).
#[derive(Debug, Clone)]
pub struct EgressHttpAdapter<R = StdDnsResolver> {
    guard: EgressGuard<R>,
}

impl<R: DnsResolver> EgressHttpAdapter<R> {
    /// Wraps an [`EgressGuard`] for HTTP/REST/OpenAPI/GraphQL/MCP/`SourceFetcher`/`HttpSidecar` callers.
    #[must_use]
    pub const fn new(guard: EgressGuard<R>) -> Self {
        Self { guard }
    }

    /// Validates an HTTP endpoint or spec source URL and returns a DNS-pinned dial descriptor.
    ///
    /// # Errors
    ///
    /// Returns [`GapError`] (`ErrorCode::Forbidden` / `ValidationError` / `BranchUnavailable`) on denial.
    pub fn prepare_request(&self, url: &str) -> Result<PinnedEndpoint, GapError> {
        self.guard
            .check_and_pin(url)
            .map_err(EgressError::into_gap_error)
    }

    /// Runs a multi-hop HTTP flow (`<= 3` redirects, no `https` -> `http` downgrade, re-check every hop).
    ///
    /// # Errors
    ///
    /// Returns [`EgressError`] if any hop or redirect violates policy.
    pub fn execute_with_redirects<F, T>(
        &self,
        initial_url: &str,
        perform_hop: F,
    ) -> Result<(PinnedEndpoint, T), EgressError>
    where
        F: FnMut(&PinnedEndpoint) -> Result<HopOutcome<T>, EgressError>,
    {
        self.guard.follow_redirects(initial_url, perform_hop)
    }
}

/// Connector adapter wrapping [`EgressGuard`] for gRPC/A2A outbound channel endpoints (`SEC-075`).
#[derive(Debug, Clone)]
pub struct EgressGrpcAdapter<R = StdDnsResolver> {
    guard: EgressGuard<R>,
}

impl<R: DnsResolver> EgressGrpcAdapter<R> {
    /// Wraps an [`EgressGuard`] for gRPC / A2A connector endpoint pinning.
    #[must_use]
    pub const fn new(guard: EgressGuard<R>) -> Self {
        Self { guard }
    }

    /// Validates a gRPC endpoint URL and returns the pinned socket addresses + TLS SNI host.
    ///
    /// # Errors
    ///
    /// Returns [`GapError`] if the gRPC endpoint resolves to a forbidden target or uses an invalid URL.
    pub fn prepare_channel_target(&self, endpoint_url: &str) -> Result<PinnedEndpoint, GapError> {
        self.guard
            .check_and_pin(endpoint_url)
            .map_err(EgressError::into_gap_error)
    }
}

/// Deterministic scripted resolver for `EgressGuard::self_test()` and SSRF rebinding suites (`SEC-076`).
#[derive(Debug)]
pub struct SequenceResolver {
    responses: Vec<Vec<SocketAddr>>,
    cursor: AtomicUsize,
}

impl SequenceResolver {
    /// Constructs a scripted sequence resolver yielding one response entry per lookup call.
    #[must_use]
    pub fn new(responses: Vec<Vec<SocketAddr>>) -> Self {
        Self {
            responses,
            cursor: AtomicUsize::new(0),
        }
    }

    fn empty() -> Self {
        Self::new(Vec::new())
    }
}

impl DnsResolver for SequenceResolver {
    fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, String> {
        let idx = self.cursor.fetch_add(1, Ordering::AcqRel);
        match self.responses.get(idx) {
            Some(addrs) => Ok(addrs
                .iter()
                .map(|addr| SocketAddr::new(addr.ip(), port))
                .collect()),
            None => Err(format!("no scripted DNS entry for `{host}` lookup #{idx}")),
        }
    }
}

/// Convenience shared-resolver wrapper for Arc-based mock resolvers in tests/callers.
impl<T: DnsResolver + ?Sized> DnsResolver for Arc<T> {
    fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, String> {
        (**self).resolve(host, port)
    }
}
