//! Pinned TCP and `tokio-rustls` client stream connectors (`ADR-033`, `SEC-075`, `FED-008`).

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use gap_sec::egress::{PinnedEndpoint, Scheme};
use rustls_pki_types::{CertificateDer, ServerName};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::time::Instant;
use tokio_rustls::client::TlsStream;

use crate::error::GapNetError;
use crate::spiffe::extract_spiffe_mismatch;
use crate::tls::TlsClientConfig;

/// Asynchronous stream opened strictly to an [`gap_sec::egress::EgressGuard`]-pinned socket
/// address (`ADR-033`, `SEC-075`).
#[derive(Debug)]
pub enum PinnedStream {
    /// Cleartext TCP stream (permitted only when `EgressGuard` approved `Scheme::Http`).
    Plain(TcpStream),
    /// Authenticated `tokio-rustls` TLS/mTLS stream over an IP-pinned TCP connection.
    Tls(Box<TlsStream<TcpStream>>),
}

impl PinnedStream {
    /// Returns the ALPN protocol negotiated during the TLS handshake, or `None` for plain TCP / no ALPN.
    #[must_use]
    pub fn negotiated_alpn(&self) -> Option<&[u8]> {
        match self {
            Self::Plain(_) => None,
            Self::Tls(tls) => tls.get_ref().1.alpn_protocol(),
        }
    }

    /// Returns `true` when the TLS handshake negotiated HTTP/2 (`h2`).
    #[must_use]
    pub fn is_h2(&self) -> bool {
        self.negotiated_alpn() == Some(b"h2")
    }

    /// Returns the verified peer certificate chain presented during the TLS handshake, if any.
    #[must_use]
    pub fn peer_certificates(&self) -> Option<&[CertificateDer<'static>]> {
        match self {
            Self::Plain(_) => None,
            Self::Tls(tls) => tls.get_ref().1.peer_certificates(),
        }
    }
}

impl AsyncRead for PinnedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Plain(stream) => Pin::new(stream).poll_read(cx, buf),
            Self::Tls(stream) => Pin::new(&mut **stream).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for PinnedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut *self {
            Self::Plain(stream) => Pin::new(stream).poll_write(cx, buf),
            Self::Tls(stream) => Pin::new(&mut **stream).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Plain(stream) => Pin::new(stream).poll_flush(cx),
            Self::Tls(stream) => Pin::new(&mut **stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Plain(stream) => Pin::new(stream).poll_shutdown(cx),
            Self::Tls(stream) => Pin::new(&mut **stream).poll_shutdown(cx),
        }
    }
}

/// Dials a DNS-pinned [`PinnedEndpoint`] without re-resolving DNS and completes an in-handshake
/// `tokio-rustls` TLS/mTLS handshake whenever `pinned.scheme == Scheme::Https` (`ADR-033`,
/// `SEC-075`, `FED-008`).
///
/// Fails closed with [`GapNetError::MissingTlsConfig`] if `pinned.scheme == Scheme::Https` and
/// `tls` is `None`.
///
/// # Errors
///
/// Returns [`GapNetError`] on missing TLS config, timeout, TCP connect failure, invalid SNI host,
/// untrusted CA, or in-handshake SPIFFE pin mismatch.
pub async fn connect_pinned_stream(
    pinned: &PinnedEndpoint,
    tls: Option<&TlsClientConfig>,
    timeout: Duration,
) -> Result<PinnedStream, GapNetError> {
    if pinned.scheme == Scheme::Https && tls.is_none() {
        return Err(GapNetError::MissingTlsConfig);
    }
    if timeout.is_zero() {
        return Err(GapNetError::Timeout("pinned connect timed out".to_owned()));
    }

    let deadline = Instant::now().checked_add(timeout).ok_or_else(|| {
        GapNetError::InvalidConfig("connect timeout overflows monotonic clock".to_owned())
    })?;
    let tcp = pinned
        .connect_tcp_async(timeout)
        .await
        .map_err(|err| map_tcp_connect_err(&err))?;
    let _ = tcp.set_nodelay(true);

    match pinned.scheme {
        Scheme::Http => Ok(PinnedStream::Plain(tcp)),
        Scheme::Https => {
            let Some(tls_cfg) = tls else {
                return Err(GapNetError::MissingTlsConfig);
            };
            let server_name = ServerName::try_from(pinned.tls_sni_host.clone()).map_err(|err| {
                GapNetError::InvalidSniHost {
                    host: pinned.tls_sni_host.clone(),
                    reason: err.to_string(),
                }
            })?;
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(GapNetError::Timeout(
                    "TLS handshake timed out before starting".to_owned(),
                ));
            }
            let tls_stream =
                tokio::time::timeout(remaining, tls_cfg.connector().connect(server_name, tcp))
                    .await
                    .map_err(|_| GapNetError::Timeout("TLS handshake timed out".to_owned()))?
                    .map_err(|err| {
                        if let Some(expected) = extract_spiffe_mismatch(&err) {
                            GapNetError::SpiffePinMismatch { expected }
                        } else {
                            GapNetError::TlsHandshake(err.to_string())
                        }
                    })?;
            Ok(PinnedStream::Tls(Box::new(tls_stream)))
        }
    }
}

/// Dials a DNS-pinned [`PinnedEndpoint`] and wraps the resulting [`PinnedStream`] in
/// [`hyper_util::rt::TokioIo`] for `tonic::transport::Endpoint::connect_with_connector` or `hyper`
/// (`ADR-033`, `SEC-075`, `FED-008`).
///
/// # Errors
///
/// Returns [`io::Error`] mapping [`GapNetError`] (including `TimedOut` and `PermissionDenied`).
pub async fn connect_pinned_hyper_io(
    pinned: &PinnedEndpoint,
    tls: Option<&TlsClientConfig>,
    timeout: Duration,
) -> io::Result<hyper_util::rt::TokioIo<PinnedStream>> {
    let stream = connect_pinned_stream(pinned, tls, timeout)
        .await
        .map_err(gap_net_err_to_io)?;
    Ok(hyper_util::rt::TokioIo::new(stream))
}

fn map_tcp_connect_err(err: &io::Error) -> GapNetError {
    if err.kind() == io::ErrorKind::TimedOut {
        GapNetError::Timeout(err.to_string())
    } else {
        GapNetError::Connect(err.to_string())
    }
}

fn gap_net_err_to_io(err: GapNetError) -> io::Error {
    let kind = match &err {
        GapNetError::Timeout(_) => io::ErrorKind::TimedOut,
        GapNetError::SpiffePinMismatch { .. } | GapNetError::Egress(_) => {
            io::ErrorKind::PermissionDenied
        }
        GapNetError::InvalidConfig(_)
        | GapNetError::MissingTlsConfig
        | GapNetError::InvalidSniHost { .. } => io::ErrorKind::InvalidInput,
        GapNetError::CertificateParse(_) | GapNetError::TlsHandshake(_) => {
            io::ErrorKind::InvalidData
        }
        _ => io::ErrorKind::Other,
    };
    io::Error::new(kind, err)
}
