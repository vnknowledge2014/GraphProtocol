//! `L2` implementation of `L0` [`gap_core::net::OutboundHttpTransport`] backed by [`HttpClient`]
//! (`ARC-007`, `ADR-033 §3`, `SEC-075`).

use std::fmt;

use bytes::Bytes;
use gap_core::net::{
    OutboundHttpError, OutboundHttpRequest, OutboundHttpResponse, OutboundHttpTransport,
};
use gap_sec::egress::{DnsResolver, EgressPolicy, StdDnsResolver};
use http::Method;

use crate::error::GapNetError;
use crate::http_client::{HttpClient, HttpRequest};

/// [`OutboundHttpTransport`] adapter delegating blocking L1 outbound HTTP requests (such as
/// `gap-store` SurrealDB `/sql`) through [`HttpClient::send_blocking`] with full `EgressGuard`,
/// DNS pinning, TLS, redirect rules, and `http_body_util::Limited` capping (`ARC-007`, `ADR-033 §3`).
#[derive(Debug, Clone)]
pub struct GapNetHttpTransport<R: DnsResolver = StdDnsResolver> {
    client: HttpClient<R>,
}

impl GapNetHttpTransport<StdDnsResolver> {
    /// Creates a [`GapNetHttpTransport`] enforcing `policy` via [`StdDnsResolver`].
    #[must_use]
    pub fn from_policy(policy: EgressPolicy) -> Self {
        Self::new(HttpClient::new(policy))
    }
}

impl<R: DnsResolver> GapNetHttpTransport<R> {
    /// Wraps an already-configured [`HttpClient`] (including any TLS config, timeout, body cap,
    /// or custom [`DnsResolver`]).
    #[must_use]
    pub const fn new(client: HttpClient<R>) -> Self {
        Self { client }
    }

    /// Borrows the underlying [`HttpClient`].
    #[must_use]
    pub const fn client(&self) -> &HttpClient<R> {
        &self.client
    }
}

impl<R: DnsResolver + fmt::Debug> OutboundHttpTransport for GapNetHttpTransport<R> {
    fn send_blocking(
        &self,
        request: OutboundHttpRequest,
    ) -> Result<OutboundHttpResponse, OutboundHttpError> {
        let method = Method::from_bytes(request.method.as_bytes()).map_err(|err| {
            OutboundHttpError::InvalidConfig(format!(
                "invalid HTTP method `{}`: {err}",
                request.method
            ))
        })?;
        let mut net_req = HttpRequest::new(method, request.url).with_timeout(request.timeout);
        net_req.body = Bytes::from(request.body);
        if let Some(max_bytes) = request.max_response_bytes {
            net_req = net_req.with_max_response_bytes(max_bytes);
        }
        if let Some(max_redirects) = request.max_redirects {
            net_req = net_req.with_max_redirects(max_redirects);
        }
        for (name, value) in &request.headers {
            net_req = net_req
                .with_header_str(name, value)
                .map_err(map_gap_net_error)?;
        }

        let resp = self
            .client
            .send_blocking(net_req)
            .map_err(map_gap_net_error)?;
        let headers = resp
            .headers
            .iter()
            .filter_map(|(k, v)| {
                v.to_str()
                    .ok()
                    .map(|val| (k.as_str().to_ascii_lowercase(), val.to_owned()))
            })
            .collect();
        Ok(OutboundHttpResponse {
            status: resp.status.as_u16(),
            headers,
            body: resp.body.to_vec(),
        })
    }
}

fn map_gap_net_error(err: GapNetError) -> OutboundHttpError {
    match err {
        GapNetError::Egress(e) => OutboundHttpError::EgressDenied(e.to_string()),
        GapNetError::InvalidConfig(m) => OutboundHttpError::InvalidConfig(m),
        GapNetError::MissingTlsConfig => {
            OutboundHttpError::InvalidConfig(GapNetError::MissingTlsConfig.to_string())
        }
        e @ GapNetError::InvalidSniHost { .. } => OutboundHttpError::InvalidConfig(e.to_string()),
        e @ (GapNetError::Connect(_)
        | GapNetError::TlsHandshake(_)
        | GapNetError::CertificateParse(_)
        | GapNetError::SpiffePinMismatch { .. }) => OutboundHttpError::Connect(e.to_string()),
        GapNetError::Timeout(m) => OutboundHttpError::Timeout(m),
        GapNetError::Cancelled => OutboundHttpError::Timeout("request cancelled".to_owned()),
        GapNetError::BodyTooLarge { max_bytes } => OutboundHttpError::BodyTooLarge { max_bytes },
        GapNetError::RedirectDenied { status } => OutboundHttpError::RedirectDenied { status },
        GapNetError::Protocol(m) => OutboundHttpError::Protocol(m),
        GapNetError::Io(m) => OutboundHttpError::Io(m),
    }
}
