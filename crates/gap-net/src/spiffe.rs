//! X.509 DER SAN/Subject parsing via `x509-parser` and in-handshake SPIFFE ID pinning verifier
//! (`ADR-033`, `FED-008`, `SEC-001`).

use std::fmt;
use std::io;
use std::sync::Arc;

use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::{
    CertificateError, DigitallySignedStruct, Error as RustlsError, OtherError, SignatureScheme,
};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use x509_parser::certificate::X509Certificate;
use x509_parser::extensions::GeneralName;
use x509_parser::oid_registry::{
    OID_X509_COMMON_NAME, OID_X509_ORGANIZATION_NAME, OID_X509_ORGANIZATIONAL_UNIT,
};
use x509_parser::prelude::FromDer as _;

use crate::error::GapNetError;

/// Parsed identity metadata extracted from a DER-encoded X.509 certificate via `x509-parser`
/// (`FED-008`, `SEC-001`, `ADR-033`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedCertIdentity {
    /// All `GeneralName::URI` entries from the `SubjectAlternativeName` extension.
    pub san_uris: Vec<String>,
    /// Compact RFC 4514-style subject DN (`CN=...,O=...,OU=...`), if any of those attributes exist.
    pub subject_dn: Option<String>,
}

/// Validates syntactic SPIFFE URI form (`spiffe://<trust_domain>/<path>` without whitespace).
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

/// Extracts all `GeneralName::URI` Subject Alternative Name entries from a DER-encoded X.509
/// certificate using `x509-parser` (`ADR-033`, `FED-008`).
///
/// # Errors
///
/// Returns [`GapNetError::CertificateParse`] if DER decoding fails, trailing bytes remain, or the
/// SAN extension is malformed/duplicated.
pub fn extract_san_uris_from_der(cert_der: &[u8]) -> Result<Vec<String>, GapNetError> {
    let (rem, cert) = X509Certificate::from_der(cert_der)
        .map_err(|err| GapNetError::CertificateParse(err.to_string()))?;
    if !rem.is_empty() {
        return Err(GapNetError::CertificateParse(
            "trailing bytes after X.509 DER certificate".to_owned(),
        ));
    }
    extract_san_uris_from_parsed(&cert)
}

/// Extracts all `spiffe://` URI Subject Alternative Name entries from a DER-encoded X.509
/// certificate using `x509-parser` (`ADR-033`, `FED-008`, `SEC-001`).
///
/// # Errors
///
/// Returns [`GapNetError::CertificateParse`] if DER decoding fails, trailing bytes remain, or the
/// SAN extension is malformed/duplicated.
pub fn extract_spiffe_ids_from_der(cert_der: &[u8]) -> Result<Vec<String>, GapNetError> {
    let all_uris = extract_san_uris_from_der(cert_der)?;
    Ok(all_uris
        .into_iter()
        .filter(|uri| uri.starts_with("spiffe://"))
        .collect())
}

/// Extracts URI SANs and formatted subject DN (`CN`, `O`, `OU`) from a DER-encoded X.509
/// certificate using `x509-parser` (`ADR-033`, `FED-008`, `SEC-001`).
///
/// # Errors
///
/// Returns [`GapNetError::CertificateParse`] if DER decoding fails, trailing bytes remain, or the
/// SAN extension is malformed/duplicated.
pub fn extract_cert_identity_from_der(cert_der: &[u8]) -> Result<ParsedCertIdentity, GapNetError> {
    let (rem, cert) = X509Certificate::from_der(cert_der)
        .map_err(|err| GapNetError::CertificateParse(err.to_string()))?;
    if !rem.is_empty() {
        return Err(GapNetError::CertificateParse(
            "trailing bytes after X.509 DER certificate".to_owned(),
        ));
    }
    let san_uris = extract_san_uris_from_parsed(&cert)?;
    let mut parts = Vec::new();
    for rdn in cert.subject().iter_rdn() {
        for attr in rdn.iter() {
            let label = if *attr.attr_type() == OID_X509_COMMON_NAME {
                "CN"
            } else if *attr.attr_type() == OID_X509_ORGANIZATION_NAME {
                "O"
            } else if *attr.attr_type() == OID_X509_ORGANIZATIONAL_UNIT {
                "OU"
            } else {
                continue;
            };
            if let Ok(val) = attr.as_str() {
                parts.push(format!("{label}={val}"));
            }
        }
    }
    let subject_dn = if parts.is_empty() {
        None
    } else {
        Some(parts.join(","))
    };
    Ok(ParsedCertIdentity {
        san_uris,
        subject_dn,
    })
}

fn extract_san_uris_from_parsed(cert: &X509Certificate<'_>) -> Result<Vec<String>, GapNetError> {
    let mut uris = Vec::new();
    if let Some(san_ext) = cert
        .subject_alternative_name()
        .map_err(|err| GapNetError::CertificateParse(err.to_string()))?
    {
        for name in &san_ext.value.general_names {
            if let GeneralName::URI(uri) = name {
                uris.push((*uri).to_owned());
            }
        }
    }
    Ok(uris)
}

#[derive(Debug, Clone)]
pub(crate) struct SpiffeMismatchError {
    pub(crate) expected: String,
}

impl fmt::Display for SpiffeMismatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "peer certificate SAN URI does not match pinned_spiffe_id `{}`",
            self.expected
        )
    }
}

impl std::error::Error for SpiffeMismatchError {}

/// Extracts a pinned SPIFFE ID mismatch from a `tokio-rustls` handshake [`io::Error`], if present.
pub(crate) fn extract_spiffe_mismatch(err: &io::Error) -> Option<String> {
    let rustls_err = err.get_ref()?.downcast_ref::<RustlsError>()?;
    let RustlsError::InvalidCertificate(CertificateError::Other(other)) = rustls_err else {
        return None;
    };
    other
        .0
        .downcast_ref::<SpiffeMismatchError>()
        .map(|m| m.expected.clone())
}

/// Custom [`ServerCertVerifier`] delegating full WebPKI chain/hostname/signature verification to
/// [`WebPkiServerVerifier`] and then enforcing an exact SPIFFE URI SAN match **during** the TLS
/// handshake (`ADR-033`, `FED-008`, `SEC-001`).
///
/// If the pinned SPIFFE ID is absent from the verified leaf certificate, `verify_server_cert`
/// returns `Err(rustls::Error::InvalidCertificate(...))`, causing `rustls` to emit a TLS alert and
/// abort the handshake before any application bytes are written.
#[derive(Debug)]
pub struct SpiffePinningServerVerifier {
    inner: Arc<WebPkiServerVerifier>,
    pinned_spiffe_id: String,
}

impl SpiffePinningServerVerifier {
    /// Wraps `inner` to additionally require exact URI SAN match against `pinned_spiffe_id`.
    ///
    /// # Errors
    ///
    /// Returns [`GapNetError::InvalidConfig`] if `pinned_spiffe_id` is not a valid SPIFFE URI.
    pub fn new(
        inner: Arc<WebPkiServerVerifier>,
        pinned_spiffe_id: impl Into<String>,
    ) -> Result<Self, GapNetError> {
        let pinned = pinned_spiffe_id.into();
        if !is_valid_spiffe_uri(&pinned) {
            return Err(GapNetError::InvalidConfig(format!(
                "invalid pinned_spiffe_id `{pinned}`: expected spiffe://<trust_domain>/<path>"
            )));
        }
        Ok(Self {
            inner,
            pinned_spiffe_id: pinned,
        })
    }

    /// Returns the required SPIFFE SAN URI.
    #[must_use]
    pub fn pinned_spiffe_id(&self) -> &str {
        &self.pinned_spiffe_id
    }
}

impl ServerCertVerifier for SpiffePinningServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        let verified = self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        )?;
        let spiffe_ids = extract_spiffe_ids_from_der(end_entity.as_ref())
            .map_err(|_| RustlsError::InvalidCertificate(CertificateError::BadEncoding))?;
        if !spiffe_ids.iter().any(|uri| uri == &self.pinned_spiffe_id) {
            return Err(RustlsError::InvalidCertificate(CertificateError::Other(
                OtherError(Arc::new(SpiffeMismatchError {
                    expected: self.pinned_spiffe_id.clone(),
                })),
            )));
        }
        Ok(verified)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }

    fn requires_raw_public_keys(&self) -> bool {
        self.inner.requires_raw_public_keys()
    }

    fn root_hint_subjects(&self) -> Option<&[rustls::DistinguishedName]> {
        self.inner.root_hint_subjects()
    }
}
