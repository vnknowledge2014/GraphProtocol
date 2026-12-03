//! Typed error surface for `gap-net` (`ADR-033`, `SEC-075`, `FED-008`, `INV-15`).

use gap_core::error::{ErrorCode, GapError, NgcErrorCode, NgcErrorInfo};
use gap_sec::egress::EgressError;
use thiserror::Error;

/// Unified error type returned by `gap-net` TLS, SPIFFE, stream, and HTTP operations (`ADR-033`).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum GapNetError {
    /// Outbound URL/DNS/IP/redirect violated [`gap_sec::egress::EgressGuard`] policy (`SEC-075`).
    #[error(transparent)]
    Egress(#[from] EgressError),
    /// TLS, SPIFFE, header, or request configuration was invalid.
    #[error("invalid network configuration: {0}")]
    InvalidConfig(String),
    /// An `https://` target was dialed without an explicit [`crate::TlsClientConfig`] (fail closed).
    #[error("https:// endpoint requires configured TLS client config")]
    MissingTlsConfig,
    /// Target hostname could not be converted into a valid TLS SNI [`rustls_pki_types::ServerName`].
    #[error("invalid TLS SNI host `{host}`: {reason}")]
    InvalidSniHost {
        /// Target hostname.
        host: String,
        /// Underlying parser reason.
        reason: String,
    },
    /// Leaf certificate DER could not be parsed by `x509-parser`.
    #[error("invalid X.509 certificate DER: {0}")]
    CertificateParse(String),
    /// Peer leaf certificate lacked the exact configured `pinned_spiffe_id` URI SAN (`FED-008`).
    #[error("peer certificate SAN URI does not match pinned_spiffe_id `{expected}`")]
    SpiffePinMismatch {
        /// Expected SPIFFE SAN URI.
        expected: String,
    },
    /// TCP connection to all pinned socket addresses failed.
    #[error("pinned TCP connection failed: {0}")]
    Connect(String),
    /// TLS/mTLS handshake failed (e.g. untrusted CA, expired certificate, client auth failure).
    #[error("TLS handshake failed: {0}")]
    TlsHandshake(String),
    /// Connect, TLS handshake, request write, or response read exceeded its timeout/deadline.
    #[error("network operation timed out: {0}")]
    Timeout(String),
    /// Caller cancelled the operation before completion.
    #[error("network operation cancelled")]
    Cancelled,
    /// Response body exceeded the configured `http_body_util::Limited` byte cap.
    #[error("response body exceeds cap of {max_bytes} bytes")]
    BodyTooLarge {
        /// Configured hard response byte cap.
        max_bytes: usize,
    },
    /// HTTP 3xx redirect was rejected because redirects are disabled or `Location` was missing/invalid.
    #[error("outbound HTTP redirect (status {status}) denied by egress policy (SEC-075)")]
    RedirectDenied {
        /// HTTP 3xx status code returned by the server.
        status: u16,
    },
    /// HTTP/1.1 or HTTP/2 wire framing, header, or stream truncation error reported by `hyper`.
    #[error("HTTP protocol error: {0}")]
    Protocol(String),
    /// Underlying I/O or runtime bridge error.
    #[error("network I/O error: {0}")]
    Io(String),
}

impl GapNetError {
    /// Converts this error into a gateway [`GapError`] with deterministic [`ErrorCode`] mapping.
    #[must_use]
    pub fn into_gap_error(self) -> GapError {
        match self {
            Self::Egress(err) => err.into_gap_error(),
            Self::InvalidConfig(msg) => GapError::new(ErrorCode::ValidationError, msg),
            Self::MissingTlsConfig => GapError::new(
                ErrorCode::ValidationError,
                Self::MissingTlsConfig.to_string(),
            ),
            err @ Self::InvalidSniHost { .. } => {
                GapError::new(ErrorCode::ValidationError, err.to_string())
            }
            err @ (Self::CertificateParse(_)
            | Self::SpiffePinMismatch { .. }
            | Self::TlsHandshake(_)) => {
                GapError::new(ErrorCode::BranchUnavailable, err.to_string())
            }
            err @ Self::Connect(_) => GapError::new(ErrorCode::BranchUnavailable, err.to_string()),
            err @ Self::Timeout(_) => GapError::new(ErrorCode::DeadlineExceeded, err.to_string()),
            Self::Cancelled => GapError::new(ErrorCode::Cancelled, "network operation cancelled"),
            err @ Self::BodyTooLarge { .. } => {
                GapError::new(ErrorCode::ResponseTooLarge, err.to_string())
            }
            err @ Self::RedirectDenied { .. } => {
                GapError::new(ErrorCode::Forbidden, err.to_string())
            }
            err @ (Self::Protocol(_) | Self::Io(_)) => {
                GapError::new(ErrorCode::BranchError, err.to_string())
            }
        }
    }

    /// Converts this error into an [`NgcErrorInfo`] with deterministic [`NgcErrorCode`] mapping.
    #[must_use]
    pub fn into_ngc_error(self) -> NgcErrorInfo {
        match self {
            Self::Egress(err) => NgcErrorInfo::from(err.into_gap_error()),
            Self::InvalidConfig(msg) => NgcErrorInfo::new(NgcErrorCode::InvalidArgument, msg),
            Self::MissingTlsConfig => NgcErrorInfo::new(
                NgcErrorCode::FailedPrecondition,
                Self::MissingTlsConfig.to_string(),
            ),
            err @ Self::InvalidSniHost { .. } => {
                NgcErrorInfo::new(NgcErrorCode::InvalidArgument, err.to_string())
            }
            err @ (Self::CertificateParse(_)
            | Self::SpiffePinMismatch { .. }
            | Self::TlsHandshake(_)
            | Self::Connect(_)) => NgcErrorInfo::new(NgcErrorCode::Unavailable, err.to_string()),
            err @ Self::Timeout(_) => {
                NgcErrorInfo::new(NgcErrorCode::DeadlineExceeded, err.to_string())
            }
            Self::Cancelled => {
                NgcErrorInfo::new(NgcErrorCode::Cancelled, "network operation cancelled")
            }
            err @ Self::BodyTooLarge { .. } => {
                NgcErrorInfo::new(NgcErrorCode::ResourceExhausted, err.to_string())
            }
            err @ Self::RedirectDenied { .. } => {
                NgcErrorInfo::new(NgcErrorCode::PermissionDenied, err.to_string())
            }
            err @ (Self::Protocol(_) | Self::Io(_)) => {
                NgcErrorInfo::new(NgcErrorCode::UpstreamError, err.to_string())
            }
        }
    }
}
