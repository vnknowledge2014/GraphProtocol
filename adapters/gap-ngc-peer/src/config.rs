//! Peer federation adapter configuration (`FED-001`, `FED-002`, `FED-005`, `FED-008`, `FED-009`).

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use gap_core::config::{
    FederationConfig, PeerBranchSpec, PeerConfig as CorePeerConfig, PeerMtlsConfig,
    PeerTransportKind, SecretRef, TokenExchangeConfig,
};
use gap_core::context::DEFAULT_MAX_HOPS;
use gap_core::ids::BranchId;
use gap_core::snapshot::TrustTier;
use thiserror::Error;

/// Maximum permitted peer forwarding hop ceiling (`FED-009`, `INV-20`).
pub const MAX_ALLOWED_HOPS: u8 = 16;

/// Default concurrent in-flight RPC limit per peer connector (`INV-12`, `NGC-071`).
pub const DEFAULT_MAX_IN_FLIGHT: u32 = 32;

/// Default `QueryRequest.foreach` batch size (`FED-007`, `INV-18`).
pub const DEFAULT_MAX_BATCH_SIZE: u32 = 64;

/// Default maximum query response payload bytes (`NGC-027`).
pub const DEFAULT_MAX_RESPONSE_BYTES: u64 = 16 * 1024 * 1024;

/// Default maximum upstream HTTP body size (`16 MiB`).
pub const DEFAULT_MAX_UPSTREAM_BODY_BYTES: usize = 16 * 1024 * 1024;

/// Default per-RPC timeout (`INV-12`).
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Default bounded `Health` timeout (`NGC-070`, `FED-004`).
pub const DEFAULT_HEALTH_TIMEOUT: Duration = Duration::from_millis(500);

/// Default RPC/network margin subtracted from `deadline_unix_ms` (`FED-009`, `RUN-030`).
pub const DEFAULT_DEADLINE_MARGIN: Duration = Duration::from_millis(50);

/// Configuration validation error returned by [`PeerConnectorConfig::validate`] (`INV-15`).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PeerConfigError {
    /// Required configuration field was empty or contained invalid characters.
    #[error("invalid peer config field `{field}`: {reason}")]
    InvalidField {
        /// Offending field name.
        field: &'static str,
        /// Sanitized validation failure reason.
        reason: String,
    },
}

fn invalid(field: &'static str, reason: impl Into<String>) -> PeerConfigError {
    PeerConfigError::InvalidField {
        field,
        reason: reason.into(),
    }
}

/// Ergonomic alias matching `WP-M8-08` spec conventions.
pub type PeerConfig = PeerConnectorConfig;

/// Configuration for an outbound [`crate::PeerConnector`] (`FED-002`, `FED-005`, `FED-008`, `FED-009`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerConnectorConfig {
    /// Logical branch / connector identifier (`[a-z][a-z0-9_-]{1,62}`).
    pub connector_id: String,
    /// Stable local GAP node identifier appended to `CallContext.trace_path` (`INV-20`).
    pub local_node_id: String,
    /// Optional expected remote peer node identifier for pre-flight loop detection (`INV-20`).
    pub remote_node_id: Option<String>,
    /// Optional peer branch slug used for `<peer_id>_<peer_branch>_*` namespace helpers (`FED-003`).
    pub peer_branch_prefix: Option<String>,
    /// Target peer endpoint (`http://`, `https://`, `unix://`, `stdio://`, `exec://`, or `ssh://`, without inline credentials).
    pub endpoint: String,
    /// Wire transport protocol (`grpc`, `http`, `unix`, `stdio`, or `ssh`).
    pub transport: PeerTransportKind,
    /// Trust tier (`TrustTier::T2` default per `FED-005`).
    pub trust_tier: TrustTier,
    /// Maximum federation forwarding hops (`1..=16`, default `4`, `INV-20`).
    pub max_hops: u8,
    /// RPC/network margin subtracted from `deadline_unix_ms` before calling peer (`FED-009`).
    pub deadline_margin: Duration,
    /// Maximum upstream request timeout (`INV-12`).
    pub request_timeout: Duration,
    /// Maximum health-check timeout (`NGC-070`, `<= 500ms` recommended).
    pub health_timeout: Duration,
    /// Concurrent in-flight RPC cap (`>= 1`, `NGC-071`).
    pub max_in_flight: u32,
    /// Maximum `QueryRequest.foreach` batch size (`>= 1`, `FED-007`).
    pub max_batch_size: u32,
    /// Maximum streamed query response bytes (`NGC-027`).
    pub max_response_bytes: u64,
    /// Maximum buffered HTTP response bytes for unary peer calls.
    pub max_upstream_body_bytes: usize,
    /// Permit cleartext `http://` to loopback/allow-listed endpoints.
    pub allow_insecure: bool,
    /// Explicit `EgressGuard` host/CIDR allow-list entries (`SEC-075`).
    pub egress_allow: Vec<String>,
    /// Whether RFC 8693 end-user token exchange delegation is required (`FED-008`).
    pub needs_end_user_delegation: bool,
    /// RFC 8707 audience/resource indicator for token exchange (`FED-008`, `NGC-081`).
    pub resource_indicator: Option<String>,
    /// Attenuated OAuth scopes requested during token exchange (`SEC-012`).
    pub delegated_scopes: BTreeSet<String>,
    /// Pinned SPIFFE SAN URI expected on the peer's mTLS certificate (`FED-008`, `SEC-001`).
    pub pinned_spiffe_id: Option<String>,
    /// Pinned local BLAKE3 `desc_hash` hex digests (`"description"` or per-op key) (`FED-005`, `INV-08`).
    pub pinned_desc_hashes: BTreeMap<String, String>,
    /// Optional pinned peer snapshot generation (`FED-005`, `INV-08`).
    pub pinned_snapshot_generation: Option<u64>,
    /// Node-level mutual-TLS settings (`FED-008`).
    pub mtls: PeerMtlsConfig,
    /// Optional branch-level TLS CA certificate secret override (`INV-15`).
    pub tls_ca_secret: Option<SecretRef>,
    /// Optional branch-level TLS client certificate secret override (`INV-15`).
    pub tls_cert_secret: Option<SecretRef>,
    /// Optional branch-level TLS client private key secret override (`INV-15`).
    pub tls_key_secret: Option<SecretRef>,
    /// RFC 8693 Token Exchange configuration (`FED-008`).
    pub token_exchange: TokenExchangeConfig,
}

impl PeerConnectorConfig {
    /// Creates a [`PeerConnectorConfig`] defaulting to `TrustTier::T2` (`FED-005`) and `max_hops = 4` (`INV-20`).
    #[must_use]
    pub fn new(
        connector_id: impl Into<String>,
        local_node_id: impl Into<String>,
        endpoint: impl Into<String>,
    ) -> Self {
        Self {
            connector_id: connector_id.into(),
            local_node_id: local_node_id.into(),
            remote_node_id: None,
            peer_branch_prefix: None,
            endpoint: endpoint.into(),
            transport: PeerTransportKind::Http,
            trust_tier: TrustTier::T2,
            max_hops: DEFAULT_MAX_HOPS,
            deadline_margin: DEFAULT_DEADLINE_MARGIN,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            health_timeout: DEFAULT_HEALTH_TIMEOUT,
            max_in_flight: DEFAULT_MAX_IN_FLIGHT,
            max_batch_size: DEFAULT_MAX_BATCH_SIZE,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            max_upstream_body_bytes: DEFAULT_MAX_UPSTREAM_BODY_BYTES,
            allow_insecure: false,
            egress_allow: Vec::new(),
            needs_end_user_delegation: false,
            resource_indicator: None,
            delegated_scopes: BTreeSet::new(),
            pinned_spiffe_id: None,
            pinned_desc_hashes: BTreeMap::new(),
            pinned_snapshot_generation: None,
            mtls: PeerMtlsConfig::default(),
            tls_ca_secret: None,
            tls_cert_secret: None,
            tls_key_secret: None,
            token_exchange: TokenExchangeConfig::default(),
        }
    }

    /// Constructs and validates a [`PeerConnectorConfig`] from `gap-core` `PeerBranchSpec` +
    /// `FederationConfig`, honoring `trust_tier` (which `BranchSpec::trust_tier()` defaults to `T2`) (`FED-002`, `FED-005`).
    ///
    /// # Errors
    ///
    /// Returns [`PeerConfigError`] if any endpoint, hop ceiling, delegation, or mTLS pairing constraint fails.
    pub fn from_branch_spec(
        branch_id: &BranchId,
        spec: &PeerBranchSpec,
        federation: &FederationConfig,
        trust_tier: TrustTier,
    ) -> Result<Self, PeerConfigError> {
        let mut cfg = Self::new(
            branch_id.as_str(),
            federation.node_id.as_str(),
            spec.endpoint.as_str(),
        );
        cfg.transport = spec.transport;
        cfg.trust_tier = trust_tier;
        cfg.max_hops = federation.max_hops;
        cfg.allow_insecure = spec.allow_insecure;
        cfg.needs_end_user_delegation = spec.needs_end_user_delegation;
        cfg.resource_indicator = spec.resource_indicator.clone();
        cfg.max_in_flight = spec.max_in_flight.unwrap_or(DEFAULT_MAX_IN_FLIGHT);
        cfg.max_batch_size = spec.max_batch_size.unwrap_or(DEFAULT_MAX_BATCH_SIZE);
        cfg.tls_ca_secret = spec.tls_ca_secret.clone();
        cfg.tls_cert_secret = spec.tls_cert_secret.clone();
        cfg.tls_key_secret = spec.tls_key_secret.clone();
        cfg.pinned_spiffe_id = spec.pinned_spiffe_id.clone();
        cfg.mtls = federation.mtls.clone();
        cfg.token_exchange = federation.token_exchange.clone();
        cfg.delegated_scopes = federation
            .token_exchange
            .default_scopes
            .iter()
            .cloned()
            .collect();
        cfg.validate()?;
        Ok(cfg)
    }

    /// Constructs and validates a [`PeerConnectorConfig`] from `[federation.peers]` (`FED-002`, `FED-005`).
    ///
    /// # Errors
    ///
    /// Returns [`PeerConfigError`] if configuration validation fails.
    pub fn from_federation_peer(
        peer: &CorePeerConfig,
        federation: &FederationConfig,
    ) -> Result<Self, PeerConfigError> {
        let mut cfg = Self::new(
            peer.id.as_str(),
            federation.node_id.as_str(),
            peer.endpoint.as_str(),
        );
        cfg.transport = peer.transport;
        cfg.trust_tier = peer.trust.unwrap_or(TrustTier::T2);
        cfg.max_hops = federation.max_hops;
        cfg.allow_insecure = peer.allow_insecure;
        cfg.needs_end_user_delegation = peer.needs_end_user_delegation;
        cfg.resource_indicator = peer.resource_indicator.clone();
        cfg.mtls = federation.mtls.clone();
        cfg.token_exchange = federation.token_exchange.clone();
        cfg.delegated_scopes = federation
            .token_exchange
            .default_scopes
            .iter()
            .cloned()
            .collect();
        cfg.validate()?;
        Ok(cfg)
    }

    /// Validates all safety, bounding, TLS, and RFC 8693 constraints (`INV-15`, `INV-20`, `FED-008`).
    ///
    /// # Errors
    ///
    /// Returns [`PeerConfigError::InvalidField`] describing the failing field without exposing secrets.
    pub fn validate(&self) -> Result<(), PeerConfigError> {
        if self.connector_id.trim().is_empty()
            || self.connector_id.bytes().any(|b| b <= 0x20 || b == 0x7f)
        {
            return Err(invalid(
                "connector_id",
                "must be non-empty without whitespace or control characters",
            ));
        }

        if self.local_node_id.trim().is_empty()
            || self.local_node_id.bytes().any(|b| b <= 0x20 || b == 0x7f)
        {
            return Err(invalid(
                "local_node_id",
                "must be non-empty without whitespace or control characters",
            ));
        }

        validate_peer_endpoint("endpoint", &self.endpoint)?;
        validate_explicit_transport_scheme(self.transport, &self.endpoint)?;

        if !(1..=MAX_ALLOWED_HOPS).contains(&self.max_hops) {
            return Err(invalid(
                "max_hops",
                format!("must be within 1..={MAX_ALLOWED_HOPS}"),
            ));
        }

        if self.max_in_flight == 0 {
            return Err(invalid("max_in_flight", "must be at least 1"));
        }
        if self.max_batch_size == 0 {
            return Err(invalid("max_batch_size", "must be at least 1"));
        }
        if self.max_response_bytes == 0 {
            return Err(invalid("max_response_bytes", "must be at least 1"));
        }
        if self.max_upstream_body_bytes == 0 {
            return Err(invalid("max_upstream_body_bytes", "must be at least 1"));
        }
        if self.request_timeout.is_zero() {
            return Err(invalid("request_timeout", "must be > 0"));
        }
        if self.health_timeout.is_zero() {
            return Err(invalid("health_timeout", "must be > 0"));
        }
        if self.deadline_margin >= self.request_timeout {
            return Err(invalid(
                "deadline_margin",
                "must be strictly less than request_timeout",
            ));
        }

        if self.needs_end_user_delegation
            && self
                .resource_indicator
                .as_deref()
                .is_none_or(|r| r.trim().is_empty())
        {
            return Err(invalid(
                "resource_indicator",
                "needs_end_user_delegation = true requires a non-empty RFC 8707 resource_indicator",
            ));
        }

        if self.tls_cert_secret.is_some() != self.tls_key_secret.is_some() {
            return Err(invalid(
                "tls_cert_secret",
                "tls_cert_secret and tls_key_secret must either both be set or both omitted",
            ));
        }
        if self.mtls.cert_secret.is_some() != self.mtls.key_secret.is_some() {
            return Err(invalid(
                "mtls.cert_secret",
                "mtls.cert_secret and mtls.key_secret must either both be set or both omitted",
            ));
        }

        if let Some(spiffe) = &self.pinned_spiffe_id
            && !is_valid_spiffe_uri(spiffe)
        {
            return Err(invalid(
                "pinned_spiffe_id",
                "must be a valid spiffe://<trust_domain>/<path> URI without whitespace",
            ));
        }

        if self
            .egress_allow
            .iter()
            .any(|e| e.trim().is_empty() || e.chars().any(char::is_whitespace))
        {
            return Err(invalid(
                "egress_allow",
                "entries must be non-empty host/CIDR strings without whitespace",
            ));
        }

        for (op, digest) in &self.pinned_desc_hashes {
            if op.trim().is_empty()
                || digest.len() != 64
                || !digest.bytes().all(|b| b.is_ascii_hexdigit())
            {
                return Err(invalid(
                    "pinned_desc_hashes",
                    "pinned desc_hash entries must map non-empty keys to 64-hex BLAKE3 digests",
                ));
            }
        }

        if let Some(sts_ep) = &self.token_exchange.endpoint {
            validate_http_endpoint("token_exchange.endpoint", sts_ep)?;
        }

        Ok(())
    }
}

fn validate_peer_endpoint(field: &'static str, endpoint: &str) -> Result<(), PeerConfigError> {
    if endpoint.is_empty() || endpoint.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(invalid(
            field,
            "must be a valid endpoint URI without whitespace or control characters",
        ));
    }
    if endpoint.starts_with("http://") || endpoint.starts_with("https://") {
        return validate_http_endpoint(field, endpoint);
    }
    gap_core::transport_mode::EndpointUri::parse(endpoint)
        .map(|_| ())
        .map_err(|err| invalid(field, err.reason))
}

fn validate_http_endpoint(field: &'static str, endpoint: &str) -> Result<(), PeerConfigError> {
    if endpoint.is_empty() || endpoint.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(invalid(
            field,
            "must be an http:// or https:// URL without whitespace or control characters",
        ));
    }
    let Some(rest) = endpoint
        .strip_prefix("http://")
        .or_else(|| endpoint.strip_prefix("https://"))
    else {
        return Err(invalid(field, "must start with http:// or https://"));
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err(invalid(
            field,
            "must include a host and must not embed userinfo credentials (INV-15)",
        ));
    }
    Ok(())
}

fn validate_explicit_transport_scheme(
    transport: PeerTransportKind,
    endpoint: &str,
) -> Result<(), PeerConfigError> {
    use gap_core::transport_mode::{EndpointScheme, EndpointUri};
    match transport {
        PeerTransportKind::Unix => {
            let parsed =
                EndpointUri::parse(endpoint).map_err(|err| invalid("endpoint", err.reason))?;
            if parsed.scheme() != EndpointScheme::Unix {
                return Err(invalid(
                    "endpoint",
                    "transport = \"unix\" requires a unix:///path/to.sock endpoint (FED-020)",
                ));
            }
        }
        PeerTransportKind::Stdio => {
            let parsed =
                EndpointUri::parse(endpoint).map_err(|err| invalid("endpoint", err.reason))?;
            if !matches!(
                parsed.scheme(),
                EndpointScheme::Stdio | EndpointScheme::Exec
            ) || parsed.host().is_some()
                || !parsed.path().is_some_and(|p| p.starts_with('/'))
            {
                return Err(invalid(
                    "endpoint",
                    "transport = \"stdio\" requires a stdio:///abs/path or exec:///abs/path endpoint (FED-021)",
                ));
            }
        }
        PeerTransportKind::Ssh => {
            let parsed =
                EndpointUri::parse(endpoint).map_err(|err| invalid("endpoint", err.reason))?;
            if parsed.scheme() != EndpointScheme::Ssh {
                return Err(invalid(
                    "endpoint",
                    "transport = \"ssh\" requires an ssh://[user@]host[:port][/path] endpoint (FED-022)",
                ));
            }
        }
        // Keep Http/Grpc permissive here so callers like `stdio_transport.rs` using the default
        // `PeerTransportKind::Http` with a `unix://` URI continue to pass validation.
        PeerTransportKind::Grpc | PeerTransportKind::Http => {}
    }
    Ok(())
}

/// Validates that `uri` has the syntactic form `spiffe://<trust_domain>/<path>` without whitespace.
#[must_use]
pub fn is_valid_spiffe_uri(uri: &str) -> bool {
    if uri.chars().any(char::is_whitespace) {
        return false;
    }
    let Some(rest) = uri.strip_prefix("spiffe://") else {
        return false;
    };
    let Some((domain, path)) = rest.split_once('/') else {
        return false;
    };
    !domain.is_empty() && !path.is_empty()
}

#[cfg(test)]
mod tests {
    use super::*;

    // spec: FED-020, FED-021, FED-022, OPS-052
    #[test]
    fn explicit_local_and_ssh_transports_enforce_endpoint_scheme() {
        let mut unix_ok = PeerConnectorConfig::new("peer-u", "node-a", "unix:///tmp/gap-peer.sock");
        unix_ok.transport = PeerTransportKind::Unix;
        assert!(unix_ok.validate().is_ok());

        let mut unix_bad = PeerConnectorConfig::new("peer-u", "node-a", "https://peer.example.com");
        unix_bad.transport = PeerTransportKind::Unix;
        assert!(unix_bad.validate().is_err());

        for ok_ep in [
            "stdio:///usr/local/bin/gap-peer",
            "exec:///usr/local/bin/gap-peer",
        ] {
            let mut stdio_ok = PeerConnectorConfig::new("peer-s", "node-a", ok_ep);
            stdio_ok.transport = PeerTransportKind::Stdio;
            assert!(stdio_ok.validate().is_ok(), "{ok_ep}");
        }
        for bad_ep in [
            "stdio://relbin",
            "stdio://relbin/sub",
            "unix:///tmp/gap.sock",
            "http://127.0.0.1:8080",
        ] {
            let mut stdio_bad = PeerConnectorConfig::new("peer-s", "node-a", bad_ep);
            stdio_bad.transport = PeerTransportKind::Stdio;
            assert!(stdio_bad.validate().is_err(), "{bad_ep}");
        }

        let mut ssh_ok = PeerConnectorConfig::new(
            "peer-h",
            "node-a",
            "ssh://ops@peer.internal:2222/usr/bin/gap",
        );
        ssh_ok.transport = PeerTransportKind::Ssh;
        assert!(ssh_ok.validate().is_ok());

        let mut ssh_bad = PeerConnectorConfig::new("peer-h", "node-a", "unix:///tmp/gap.sock");
        ssh_bad.transport = PeerTransportKind::Ssh;
        assert!(ssh_bad.validate().is_err());

        // Default PeerTransportKind::Http remains permissive for existing UDS callers.
        let default_uds =
            PeerConnectorConfig::new("peer-a", "local-node", "unix:///tmp/gap-peer.sock");
        assert_eq!(default_uds.transport, PeerTransportKind::Http);
        assert!(default_uds.validate().is_ok());
    }
}
