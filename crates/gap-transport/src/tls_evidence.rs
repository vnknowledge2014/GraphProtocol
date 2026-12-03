//! Pure-Rust X.509 client-certificate verification & `PeerTlsEvidence` extraction (`FED-008`, `SEC-001`, `INV-02`).

use std::io;
use std::sync::Arc;

use gap_ngc_sdk::peer::PeerTlsEvidence;
use rustls::RootCertStore;
use rustls::crypto::CryptoProvider;
use rustls::server::WebPkiClientVerifier;
use rustls::server::danger::ClientCertVerifier;
use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject as _;

/// OID `2.5.29.17` (`id-ce-subjectAltName`).
const OID_SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1D, 0x11];
/// OID `2.5.4.3` (`CN`).
const OID_CN: &[u8] = &[0x55, 0x04, 0x03];
/// OID `2.5.4.10` (`O`).
const OID_O: &[u8] = &[0x55, 0x04, 0x0A];
/// OID `2.5.4.11` (`OU`).
const OID_OU: &[u8] = &[0x55, 0x04, 0x0B];

fn invalid(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg.to_owned())
}

/// Builds a `rustls` [`ClientCertVerifier`] from PEM-encoded CA certificates (`FED-008`, `SEC-001`).
///
/// # Errors
///
/// Returns [`io::ErrorKind::InvalidInput`] if PEM parsing fails, no roots exist, or verifier
/// construction fails.
pub(crate) fn build_client_cert_verifier(
    provider: Arc<CryptoProvider>,
    client_ca_pem: &[u8],
    require_client_cert: bool,
) -> io::Result<Arc<dyn ClientCertVerifier>> {
    let ca_certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(client_ca_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|err| invalid(&format!("invalid mTLS client CA PEM: {err}")))?;
    if ca_certs.is_empty() {
        return Err(invalid("mTLS client CA PEM contained no certificates"));
    }

    let mut roots = RootCertStore::empty();
    for cert in ca_certs {
        roots
            .add(cert)
            .map_err(|err| invalid(&format!("invalid mTLS root CA certificate: {err}")))?;
    }

    let builder = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider);
    let builder = if require_client_cert {
        builder
    } else {
        builder.allow_unauthenticated()
    };
    builder
        .build()
        .map_err(|err| invalid(&format!("failed to build mTLS client verifier: {err}")))
}

/// Extracts [`PeerTlsEvidence`] from a verified TLS peer certificate chain (`FED-008`, `SEC-001`).
///
/// Callers must pass only chains already verified by `rustls` [`WebPkiClientVerifier`].
#[must_use]
pub(crate) fn extract_peer_tls_evidence(
    certs: Option<&[CertificateDer<'_>]>,
) -> Option<PeerTlsEvidence> {
    let leaf = certs?.first()?;
    let der = leaf.as_ref();
    let thumbprint = gap_sec::crypto::hex_encode(&gap_sec::crypto::sha256(der));
    let (san_uris, subject_dn) = parse_x509_san_and_subject(der).unwrap_or_default();
    Some(PeerTlsEvidence {
        chain_verified: true,
        san_uris,
        subject_dn,
        sha256_thumbprint: Some(thumbprint),
    })
}

struct DerTlv<'a> {
    tag: u8,
    content: &'a [u8],
    rest: &'a [u8],
}

fn read_tlv(input: &[u8]) -> Option<DerTlv<'_>> {
    let &tag = input.first()?;
    let &len_byte = input.get(1)?;
    let (len, header_len) = if len_byte & 0x80 == 0 {
        (usize::from(len_byte), 2_usize)
    } else {
        let num_bytes = usize::from(len_byte & 0x7F);
        if num_bytes == 0 || num_bytes > 4 {
            return None;
        }
        let len_slice = input.get(2..2 + num_bytes)?;
        let mut val = 0_usize;
        for &b in len_slice {
            val = val.checked_shl(8)?.checked_add(usize::from(b))?;
        }
        (val, 2 + num_bytes)
    };
    let end = header_len.checked_add(len)?;
    let content = input.get(header_len..end)?;
    let rest = input.get(end..)?;
    Some(DerTlv { tag, content, rest })
}

pub(crate) fn parse_x509_san_and_subject(der: &[u8]) -> Option<(Vec<String>, Option<String>)> {
    let cert_seq = read_tlv(der)?;
    if cert_seq.tag != 0x30 {
        return None;
    }
    let tbs = read_tlv(cert_seq.content)?;
    if tbs.tag != 0x30 {
        return None;
    }

    let mut cursor = tbs.content;
    let first = read_tlv(cursor)?;
    if first.tag == 0xA0 {
        // Explicit [0] version
        cursor = first.rest;
    }
    // serialNumber, signature, issuer, validity
    for _ in 0..4 {
        cursor = read_tlv(cursor)?.rest;
    }
    // subject Name
    let subject_tlv = read_tlv(cursor)?;
    let subject_dn = if subject_tlv.tag == 0x30 {
        parse_subject_dn(subject_tlv.content)
    } else {
        None
    };
    cursor = subject_tlv.rest;
    // subjectPublicKeyInfo
    cursor = read_tlv(cursor)?.rest;

    // Optional [1], [2], and [3] extensions
    let mut san_uris = Vec::new();
    while !cursor.is_empty() {
        let next = read_tlv(cursor)?;
        if next.tag == 0xA3 {
            san_uris = parse_extensions_for_san(next.content);
            break;
        }
        cursor = next.rest;
    }

    Some((san_uris, subject_dn))
}

fn parse_subject_dn(mut rdn_seq: &[u8]) -> Option<String> {
    let mut parts = Vec::new();
    while !rdn_seq.is_empty() {
        let set_tlv = read_tlv(rdn_seq)?;
        rdn_seq = set_tlv.rest;
        if set_tlv.tag != 0x31 {
            continue;
        }
        let mut set_cursor = set_tlv.content;
        while !set_cursor.is_empty() {
            let atv = read_tlv(set_cursor)?;
            set_cursor = atv.rest;
            if atv.tag != 0x30 {
                continue;
            }
            let oid = read_tlv(atv.content)?;
            let val = read_tlv(oid.rest)?;
            if oid.tag != 0x06 {
                continue;
            }
            let label = if oid.content == OID_CN {
                "CN"
            } else if oid.content == OID_O {
                "O"
            } else if oid.content == OID_OU {
                "OU"
            } else {
                continue;
            };
            if let Ok(text) = std::str::from_utf8(val.content) {
                parts.push(format!("{label}={text}"));
            }
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join(","))
    }
}

fn parse_extensions_for_san(ext_wrapper: &[u8]) -> Vec<String> {
    let Some(ext_seq) = read_tlv(ext_wrapper) else {
        return Vec::new();
    };
    if ext_seq.tag != 0x30 {
        return Vec::new();
    }
    let mut cursor = ext_seq.content;
    while !cursor.is_empty() {
        let Some(ext) = read_tlv(cursor) else {
            break;
        };
        cursor = ext.rest;
        if ext.tag != 0x30 {
            continue;
        }
        let Some(oid) = read_tlv(ext.content) else {
            continue;
        };
        if oid.tag != 0x06 || oid.content != OID_SUBJECT_ALT_NAME {
            continue;
        }
        let mut rest = oid.rest;
        let Some(next) = read_tlv(rest) else {
            continue;
        };
        let octets = if next.tag == 0x01 {
            // optional critical BOOLEAN
            let Some(oct) = read_tlv(next.rest) else {
                continue;
            };
            oct
        } else {
            rest = next.rest;
            let _ = rest;
            next
        };
        if octets.tag != 0x04 {
            continue;
        }
        if let Some(names_seq) = read_tlv(octets.content)
            && names_seq.tag == 0x30
        {
            let mut uris = Vec::new();
            let mut gn_cursor = names_seq.content;
            while !gn_cursor.is_empty() {
                let Some(gn) = read_tlv(gn_cursor) else {
                    break;
                };
                gn_cursor = gn.rest;
                // GeneralName [6] uniformResourceIdentifier IMPLICIT IA5String
                if gn.tag == 0x86
                    && let Ok(uri) = std::str::from_utf8(gn.content)
                {
                    uris.push(uri.to_owned());
                }
            }
            return uris;
        }
    }
    Vec::new()
}
