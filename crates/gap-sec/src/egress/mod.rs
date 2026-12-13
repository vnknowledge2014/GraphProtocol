//! DNS-pinning SSRF `EgressGuard`, IP/URL classifiers, and connector adapters (`SEC-075`, `SEC-076`, `SEC-072`, `WP-M6-08`).

pub mod guard;
pub mod ip;
pub mod url_parse;

#[cfg(test)]
mod lan_tests;
#[cfg(test)]
mod tests;

pub use guard::{
    AllowRule, DEFAULT_CONNECT_TIMEOUT, DEFAULT_MAX_REDIRECTS, DnsResolver, EgressError,
    EgressGrpcAdapter, EgressGuard, EgressHttpAdapter, EgressPolicy, HopOutcome, LanPinnedEndpoint,
    OfflineLanAllowPolicy, PinnedEndpoint, SequenceResolver, StdDnsResolver,
};
pub use ip::{
    BLOCKED_IPV4_RANGES, BLOCKED_IPV6_RANGES, BlockedIpReason, BlockedRange, CidrBlock,
    EMBEDDED_IPV4_ENCODINGS, EmbeddedIpv4Encoding, IPV6_PROTOCOL_GLOBAL_EXCEPTIONS,
    classify_blocked_ip, is_unconditionally_blocked_in_lan, validate_offline_lan_cidr,
};
pub use url_parse::{
    LanTargetScheme, ParsedLanTargetUrl, ParsedTargetUrl, Scheme, UrlParseError,
    is_blocked_internal_hostname, parse_lan_target_url, parse_target_url, resolve_redirect_url,
};
