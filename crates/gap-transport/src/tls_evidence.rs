//! Pure-Rust X.509 client-certificate verification & `PeerTlsEvidence` extraction backed by
//! `gap-net` (`x509-parser` + `rustls` `ring`, `ADR-033`, `FED-008`, `SEC-001`, `INV-02`).

#[cfg(feature = "http3")]
use std::io;
#[cfg(feature = "http3")]
use std::sync::Arc;

use gap_ngc_sdk::peer::PeerTlsEvidence;
#[cfg(feature = "http3")]
use rustls::server::danger::ClientCertVerifier;
use rustls_pki_types::CertificateDer;

/// Builds a `rustls` [`ClientCertVerifier`] from PEM-encoded CA certificates via `gap-net`
/// (`ADR-033`, `FED-008`, `SEC-001`).
///
/// # Errors
///
/// Returns [`io::ErrorKind::InvalidInput`] if PEM parsing fails, no roots exist, or verifier
/// construction fails.
#[cfg(feature = "http3")]
pub(crate) fn build_client_cert_verifier_with_pqc(
    client_ca_pem: &[u8],
    require_client_cert: bool,
    pqc_mode: gap_net::PqcTlsMode,
) -> io::Result<Arc<dyn ClientCertVerifier>> {
    gap_net::build_client_cert_verifier_with_pqc(client_ca_pem, require_client_cert, pqc_mode)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err.to_string()))
}

/// Extracts [`PeerTlsEvidence`] from a verified TLS peer certificate chain using `gap-net` /
/// `x509-parser` (`ADR-033`, `FED-008`, `SEC-001`).
///
/// Callers must pass only chains already verified by `rustls` `WebPkiClientVerifier`.
#[must_use]
pub(crate) fn extract_peer_tls_evidence(
    certs: Option<&[CertificateDer<'_>]>,
) -> Option<PeerTlsEvidence> {
    let leaf = certs?.first()?;
    let der = leaf.as_ref();
    let thumbprint = gap_sec::crypto::hex_encode(&gap_sec::crypto::sha256(der));
    let (san_uris, subject_dn) = gap_net::extract_cert_identity_from_der(der)
        .map(|id| (id.san_uris, id.subject_dn))
        .unwrap_or_default();
    Some(PeerTlsEvidence {
        chain_verified: true,
        san_uris,
        subject_dn,
        sha256_thumbprint: Some(thumbprint),
    })
}
