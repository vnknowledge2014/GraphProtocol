//! Unified `EgressGuard`-pinned outbound HTTP/1.1, HTTP/2, TLS/mTLS, and in-handshake SPIFFE
//! pinning client (`L2`, `ADR-033`, `SEC-075`, `FED-008`, `ARC-001`, `ARC-002`).
#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]

pub mod error;
pub mod grpc;
pub mod http_client;
pub mod lan_peer;
pub mod pqc;
pub mod spiffe;
pub mod stream;
pub mod tls;
pub mod transport;

pub use error::GapNetError;
pub use grpc::{
    DEFAULT_GRPC_CONNECT_TIMEOUT, connect_pinned_grpc_channel, connect_pinned_grpc_channel_lazy,
    connect_pinned_grpc_for_branch,
};
pub use http_client::{
    DEFAULT_MAX_BODY_BYTES, DEFAULT_MAX_REDIRECTS, DEFAULT_REQUEST_TIMEOUT, HttpClient,
    HttpRequest, HttpResponse, HttpStreamingResponse,
};
pub use lan_peer::{
    LAN_PQC_ALPN, LanPeerRequest, LanPeerResponse, LanPqcAcceptor, LanPqcClient, LanPqcConfig,
    LanPqcConnection, LanPqcConnector, LanPqcError, VerifiedLanPeer, is_caller_credential_header,
    sanitize_outbound_headers,
};
pub use pqc::{
    PqcTlsMode, X25519MLKEM768_HYBRID, X25519MLKEM768_STRICT, X25519MlKem768KxGroup,
    gap_pqc_crypto_provider,
};
pub use spiffe::{
    ParsedCertIdentity, SpiffePinningServerVerifier, extract_cert_identity_from_der,
    extract_san_uris_from_der, extract_spiffe_ids_from_der, is_valid_spiffe_uri,
};
pub use stream::{PinnedStream, connect_pinned_hyper_io, connect_pinned_stream};
pub use tls::{
    ServerTlsStream, TlsClientConfig, TlsServerAcceptor, build_client_cert_verifier,
    build_client_cert_verifier_with_pqc, default_alpn_protocols,
};
pub use transport::GapNetHttpTransport;
