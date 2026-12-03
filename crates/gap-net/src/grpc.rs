//! `EgressGuard`-pinned `tonic::transport::Channel` builders (`ADR-033 §2`, `SEC-075`, `FED-008`).
//!
//! Every outbound gRPC client in GAP constructs its `tonic::transport::Channel` exclusively
//! through this module so DNS resolution is validated and pinned once by [`EgressGuard`] before
//! any HTTP/2 connection is dialed via [`connect_pinned_hyper_io`].

use std::time::Duration;

use gap_sec::egress::{DnsResolver, EgressGuard, EgressPolicy, PinnedEndpoint, Scheme};
use tonic::transport::{Channel, Endpoint};

use crate::error::GapNetError;
use crate::stream::connect_pinned_hyper_io;
use crate::tls::TlsClientConfig;

/// Default connect/handshake timeout for pinned gRPC channels (`10 s`, `ADR-033`).
pub const DEFAULT_GRPC_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

fn prepare_tonic_endpoint(
    pinned: &PinnedEndpoint,
    tls: Option<TlsClientConfig>,
    connect_timeout: Duration,
) -> Result<(Endpoint, Option<TlsClientConfig>), GapNetError> {
    if pinned.scheme == Scheme::Https && tls.is_none() {
        return Err(GapNetError::MissingTlsConfig);
    }
    if connect_timeout.is_zero() {
        return Err(GapNetError::Timeout(
            "gRPC channel connect timeout must be non-zero".to_owned(),
        ));
    }

    // Use an `http://` tonic transport URI because our custom connector performs the TLS
    // handshake via `tokio-rustls` inside `connect_pinned_hyper_io`, while `.origin(...)` preserves
    // the logical `https://` `:scheme` pseudo-header when dialing TLS upstreams.
    let endpoint_str = format!("http://{}", pinned.host_header);
    let mut tonic_ep = Endpoint::from_shared(endpoint_str)
        .map_err(|err| GapNetError::InvalidConfig(format!("invalid gRPC endpoint URI: {err}")))?
        .connect_timeout(connect_timeout);

    if pinned.scheme == Scheme::Https {
        let origin_uri: http::Uri = format!("https://{}", pinned.host_header).parse().map_err(
            |err: http::uri::InvalidUri| {
                GapNetError::InvalidConfig(format!("invalid gRPC HTTPS origin URI: {err}"))
            },
        )?;
        tonic_ep = tonic_ep.origin(origin_uri);
    }

    let h2_tls = tls.map(|cfg| cfg.with_alpn(vec![b"h2".to_vec()]));
    Ok((tonic_ep, h2_tls))
}

/// Validates and DNS-pins `endpoint` synchronously through `guard` (`SEC-075`), then returns a
/// lazy `tonic::transport::Channel` that dials ONLY the pinned socket addresses via
/// [`connect_pinned_hyper_io`] (no secondary DNS resolution, in-handshake TLS/SPIFFE verification).
///
/// # Errors
///
/// Returns [`GapNetError::Egress`] if `endpoint` violates SSRF/cleartext/DNS rules,
/// [`GapNetError::MissingTlsConfig`] if `endpoint` uses `https://` without `tls`, or
/// [`GapNetError::InvalidConfig`] / [`GapNetError::Timeout`] on invalid inputs.
pub fn connect_pinned_grpc_channel_lazy<R: DnsResolver>(
    endpoint: &str,
    guard: &EgressGuard<R>,
    tls: Option<TlsClientConfig>,
    connect_timeout: Duration,
) -> Result<Channel, GapNetError> {
    let pinned = guard.check_and_pin(endpoint)?;
    let (tonic_ep, h2_tls) = prepare_tonic_endpoint(&pinned, tls, connect_timeout)?;
    let connector = tower::service_fn(move |_: http::Uri| {
        let p = pinned.clone();
        let t = h2_tls.clone();
        async move { connect_pinned_hyper_io(&p, t.as_ref(), connect_timeout).await }
    });
    Ok(tonic_ep.connect_with_connector_lazy(connector))
}

/// Validates and DNS-pins `endpoint` through `guard` (`SEC-075`), then eagerly establishes an
/// HTTP/2 `tonic::transport::Channel` strictly to the pinned socket addresses.
///
/// # Errors
///
/// Returns [`GapNetError`] on egress denial, missing TLS config, timeout, TCP connect failure, or
/// TLS/SPIFFE handshake error.
pub async fn connect_pinned_grpc_channel<R: DnsResolver>(
    endpoint: &str,
    guard: &EgressGuard<R>,
    tls: Option<TlsClientConfig>,
    connect_timeout: Duration,
) -> Result<Channel, GapNetError> {
    let pinned = guard.check_and_pin(endpoint)?;
    let (tonic_ep, h2_tls) = prepare_tonic_endpoint(&pinned, tls, connect_timeout)?;
    let connector = tower::service_fn(move |_: http::Uri| {
        let p = pinned.clone();
        let t = h2_tls.clone();
        async move { connect_pinned_hyper_io(&p, t.as_ref(), connect_timeout).await }
    });
    tokio::time::timeout(connect_timeout, tonic_ep.connect_with_connector(connector))
        .await
        .map_err(|_| GapNetError::Timeout("gRPC channel connect timed out".to_owned()))?
        .map_err(|err| GapNetError::Connect(err.to_string()))
}

/// Convenience branch helper building an [`EgressPolicy::for_branch`] guard and returning a lazy
/// DNS-pinned `tonic::transport::Channel` (`ADR-033 §2`, `SEC-075`).
///
/// Fails closed immediately if `endpoint` targets a blocked private, loopback (unless
/// `allow_insecure` or `egress_allow` permits it), link-local, or cloud metadata destination.
///
/// # Errors
///
/// Returns [`GapNetError`] on invalid `egress_allow`, egress policy denial, missing TLS config, or
/// invalid endpoint URI.
pub fn connect_pinned_grpc_for_branch(
    endpoint: &str,
    allow_insecure: bool,
    egress_allow: &[String],
    tls: Option<TlsClientConfig>,
    connect_timeout: Duration,
) -> Result<Channel, GapNetError> {
    let policy = EgressPolicy::for_branch(endpoint, allow_insecure, egress_allow)?;
    let guard = EgressGuard::new(policy);
    connect_pinned_grpc_channel_lazy(endpoint, &guard, tls, connect_timeout)
}
