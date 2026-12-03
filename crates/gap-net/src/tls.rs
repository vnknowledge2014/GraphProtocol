//! `rustls` (`ring` provider) client and server TLS configurations backed by `tokio-rustls`
//! (`ADR-033`, `FED-008`, `SEC-001`, `SEC-100`).

use std::fmt;
use std::io;
use std::sync::Arc;

use rustls::RootCertStore;
use rustls::client::WebPkiServerVerifier;
use rustls::server::WebPkiClientVerifier;
use rustls::server::danger::ClientCertVerifier;
use rustls_pki_types::pem::PemObject as _;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use tokio::net::TcpStream;
use tokio_rustls::{TlsAcceptor, TlsConnector};

use crate::error::GapNetError;
use crate::spiffe::SpiffePinningServerVerifier;

/// Default ALPN protocol list negotiated by [`TlsClientConfig::from_pem`] (`h2` preferred, `http/1.1` fallback).
#[must_use]
pub fn default_alpn_protocols() -> Vec<Vec<u8>> {
    vec![b"h2".to_vec(), b"http/1.1".to_vec()]
}

struct ClientIdentity {
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
}

impl Clone for ClientIdentity {
    fn clone(&self) -> Self {
        Self {
            certs: self.certs.clone(),
            key: self.key.clone_key(),
        }
    }
}

/// Validated outbound TLS/mTLS client configuration (`ring` provider only, explicit CA roots,
/// optional in-handshake SPIFFE ID pin) (`ADR-033`, `FED-008`, `SEC-001`).
#[derive(Clone)]
pub struct TlsClientConfig {
    roots: Arc<RootCertStore>,
    client_identity: Option<ClientIdentity>,
    alpn_protocols: Vec<Vec<u8>>,
    pinned_spiffe_id: Option<String>,
    client_config: Arc<rustls::ClientConfig>,
}

impl fmt::Debug for TlsClientConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsClientConfig")
            .field("has_client_auth", &self.client_identity.is_some())
            .field("alpn_protocols", &self.alpn_protocols)
            .field("pinned_spiffe_id", &self.pinned_spiffe_id)
            .finish()
    }
}

impl TlsClientConfig {
    /// Builds a [`TlsClientConfig`] from PEM-encoded root CA certificates and optional mTLS client
    /// certificate chain + private key, advertising `["h2", "http/1.1"]` ALPN (`ADR-033`, `FED-008`).
    ///
    /// # Errors
    ///
    /// Returns [`GapNetError::InvalidConfig`] if CA PEM decoding fails, no roots exist, client
    /// cert/key are unpaired or malformed, or `rustls::ClientConfig` construction fails.
    pub fn from_pem(
        ca_pem: &[u8],
        client_cert_pem: Option<&[u8]>,
        client_key_pem: Option<&[u8]>,
    ) -> Result<Self, GapNetError> {
        Self::from_pem_with_alpn(
            ca_pem,
            client_cert_pem,
            client_key_pem,
            default_alpn_protocols(),
        )
    }

    /// Builds a [`TlsClientConfig`] from PEM-encoded root CA certificates, optional mTLS client
    /// identity, and explicit ALPN protocol preferences (`ADR-033`, `FED-008`).
    ///
    /// # Errors
    ///
    /// Returns [`GapNetError::InvalidConfig`] if PEM parsing or `rustls::ClientConfig` setup fails.
    pub fn from_pem_with_alpn(
        ca_pem: &[u8],
        client_cert_pem: Option<&[u8]>,
        client_key_pem: Option<&[u8]>,
        alpn_protocols: Vec<Vec<u8>>,
    ) -> Result<Self, GapNetError> {
        let roots = parse_root_store_pem(ca_pem)?;
        let client_identity = match (client_cert_pem, client_key_pem) {
            (Some(cert_pem), Some(key_pem)) => {
                let certs = parse_cert_chain_pem(cert_pem, "mTLS client certificate")?;
                let key = PrivateKeyDer::from_pem_slice(key_pem).map_err(|err| {
                    GapNetError::InvalidConfig(format!(
                        "invalid mTLS client private key PEM: {err}"
                    ))
                })?;
                Some((certs, key))
            }
            (None, None) => None,
            _ => {
                return Err(GapNetError::InvalidConfig(
                    "mTLS client certificate and private key must both be provided".to_owned(),
                ));
            }
        };
        Self::from_root_store(Arc::new(roots), client_identity, alpn_protocols, None)
    }

    /// Builds a [`TlsClientConfig`] from a pre-constructed [`RootCertStore`], optional client
    /// certificate chain + private key, ALPN protocol list, and optional in-handshake SPIFFE pin.
    ///
    /// # Errors
    ///
    /// Returns [`GapNetError::InvalidConfig`] if `roots` is empty, `pinned_spiffe_id` is invalid,
    /// or `rustls::ClientConfig` construction fails.
    pub fn from_root_store(
        roots: Arc<RootCertStore>,
        client_identity: Option<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)>,
        alpn_protocols: Vec<Vec<u8>>,
        pinned_spiffe_id: Option<String>,
    ) -> Result<Self, GapNetError> {
        if roots.is_empty() {
            return Err(GapNetError::InvalidConfig(
                "TLS root certificate store must contain at least one CA certificate".to_owned(),
            ));
        }
        let identity = client_identity.map(|(certs, key)| ClientIdentity { certs, key });
        let client_config = build_rustls_client_config(
            Arc::clone(&roots),
            identity.as_ref(),
            &alpn_protocols,
            pinned_spiffe_id.as_deref(),
        )?;
        Ok(Self {
            roots,
            client_identity: identity,
            alpn_protocols,
            pinned_spiffe_id,
            client_config,
        })
    }

    /// Returns a cloned [`TlsClientConfig`] overriding the advertised ALPN protocols.
    #[must_use]
    pub fn with_alpn(&self, alpn_protocols: Vec<Vec<u8>>) -> Self {
        let mut cfg = (*self.client_config).clone();
        cfg.alpn_protocols.clone_from(&alpn_protocols);
        Self {
            roots: Arc::clone(&self.roots),
            client_identity: self.client_identity.clone(),
            alpn_protocols,
            pinned_spiffe_id: self.pinned_spiffe_id.clone(),
            client_config: Arc::new(cfg),
        }
    }

    /// Returns a cloned [`TlsClientConfig`] enforcing (or clearing) an exact peer leaf certificate
    /// SPIFFE URI SAN pin **during** the TLS handshake via [`SpiffePinningServerVerifier`]
    /// (`ADR-033`, `FED-008`, `SEC-001`).
    ///
    /// # Errors
    ///
    /// Returns [`GapNetError::InvalidConfig`] if `pinned_spiffe_id` is `Some` and not a valid
    /// `spiffe://<trust_domain>/<path>` URI.
    pub fn with_pinned_spiffe_id(
        &self,
        pinned_spiffe_id: Option<String>,
    ) -> Result<Self, GapNetError> {
        let client_config = build_rustls_client_config(
            Arc::clone(&self.roots),
            self.client_identity.as_ref(),
            &self.alpn_protocols,
            pinned_spiffe_id.as_deref(),
        )?;
        Ok(Self {
            roots: Arc::clone(&self.roots),
            client_identity: self.client_identity.clone(),
            alpn_protocols: self.alpn_protocols.clone(),
            pinned_spiffe_id,
            client_config,
        })
    }

    /// Returns the configured in-handshake pinned SPIFFE URI, if any.
    #[must_use]
    pub fn pinned_spiffe_id(&self) -> Option<&str> {
        self.pinned_spiffe_id.as_deref()
    }

    /// Returns the configured ALPN protocol list.
    #[must_use]
    pub fn alpn_protocols(&self) -> &[Vec<u8>] {
        &self.alpn_protocols
    }

    /// Returns the underlying `Arc<rustls::ClientConfig>`.
    #[must_use]
    pub const fn client_config(&self) -> &Arc<rustls::ClientConfig> {
        &self.client_config
    }

    /// Builds a [`tokio_rustls::TlsConnector`] backed by this configuration.
    #[must_use]
    pub fn connector(&self) -> TlsConnector {
        TlsConnector::from(Arc::clone(&self.client_config))
    }
}

fn build_rustls_client_config(
    roots: Arc<RootCertStore>,
    client_identity: Option<&ClientIdentity>,
    alpn_protocols: &[Vec<u8>],
    pinned_spiffe_id: Option<&str>,
) -> Result<Arc<rustls::ClientConfig>, GapNetError> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let base_builder = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .map_err(|err| {
            GapNetError::InvalidConfig(format!("failed to configure TLS protocol versions: {err}"))
        })?;

    let wants_client_cert = if let Some(spiffe_id) = pinned_spiffe_id {
        let webpki = WebPkiServerVerifier::builder_with_provider(roots, provider)
            .build()
            .map_err(|err| {
                GapNetError::InvalidConfig(format!("failed to build WebPKI server verifier: {err}"))
            })?;
        let spiffe_verifier = SpiffePinningServerVerifier::new(webpki, spiffe_id)?;
        base_builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(spiffe_verifier))
    } else {
        base_builder.with_root_certificates(roots)
    };

    let mut client_config = if let Some(identity) = client_identity {
        wants_client_cert
            .with_client_auth_cert(identity.certs.clone(), identity.key.clone_key())
            .map_err(|err| {
                GapNetError::InvalidConfig(format!("invalid mTLS client keypair: {err}"))
            })?
    } else {
        wants_client_cert.with_no_client_auth()
    };
    client_config.alpn_protocols = alpn_protocols.to_vec();
    Ok(Arc::new(client_config))
}

/// Builds a `rustls` [`ClientCertVerifier`] using the `ring` crypto provider from PEM-encoded CA
/// certificates (`FED-008`, `SEC-001`, `ADR-033`).
///
/// # Errors
///
/// Returns [`GapNetError::InvalidConfig`] if CA PEM decoding fails, no roots exist, or verifier
/// construction fails.
pub fn build_client_cert_verifier(
    client_ca_pem: &[u8],
    require_client_cert: bool,
) -> Result<Arc<dyn ClientCertVerifier>, GapNetError> {
    let roots = parse_root_store_pem(client_ca_pem)?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider);
    let builder = if require_client_cert {
        builder
    } else {
        builder.allow_unauthenticated()
    };
    builder.build().map_err(|err| {
        GapNetError::InvalidConfig(format!("failed to build mTLS client verifier: {err}"))
    })
}

/// Accepted server-side `tokio-rustls` TLS/mTLS TCP stream (`ADR-033`, `FED-008`).
pub type ServerTlsStream = tokio_rustls::server::TlsStream<TcpStream>;

/// Async TLS/mTLS server acceptor wrapping [`tokio_rustls::TlsAcceptor`] (`ADR-033`, `FED-008`).
#[derive(Clone)]
pub struct TlsServerAcceptor {
    acceptor: TlsAcceptor,
    alpn_protocols: Vec<Vec<u8>>,
}

impl fmt::Debug for TlsServerAcceptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsServerAcceptor")
            .field("alpn_protocols", &self.alpn_protocols)
            .finish()
    }
}

impl TlsServerAcceptor {
    /// Wraps a pre-built `Arc<rustls::ServerConfig>`.
    #[must_use]
    pub fn from_server_config(server_config: Arc<rustls::ServerConfig>) -> Self {
        let alpn_protocols = server_config.alpn_protocols.clone();
        Self {
            acceptor: TlsAcceptor::from(server_config),
            alpn_protocols,
        }
    }

    /// Builds a [`TlsServerAcceptor`] from PEM-encoded server cert/key, optional client CA PEM,
    /// and ALPN protocol list using the `ring` provider (`FED-008`, `SEC-001`, `ADR-033`).
    ///
    /// # Errors
    ///
    /// Returns [`GapNetError::InvalidConfig`] if PEM decoding or `rustls::ServerConfig` setup fails.
    pub fn from_pem(
        cert_pem: &[u8],
        key_pem: &[u8],
        client_ca_pem: Option<&[u8]>,
        require_client_cert: bool,
        alpn_protocols: Vec<Vec<u8>>,
    ) -> Result<Self, GapNetError> {
        let certs = parse_cert_chain_pem(cert_pem, "TLS server certificate")?;
        let key = PrivateKeyDer::from_pem_slice(key_pem).map_err(|err| {
            GapNetError::InvalidConfig(format!("invalid TLS server private key PEM: {err}"))
        })?;
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let builder = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|err| {
                GapNetError::InvalidConfig(format!(
                    "failed to configure server TLS versions: {err}"
                ))
            })?;

        let mut server_config = if let Some(ca_pem) = client_ca_pem {
            let verifier = build_client_cert_verifier(ca_pem, require_client_cert)?;
            builder
                .with_client_cert_verifier(verifier)
                .with_single_cert(certs, key)
                .map_err(|err| {
                    GapNetError::InvalidConfig(format!("invalid TLS server keypair: {err}"))
                })?
        } else {
            builder
                .with_no_client_auth()
                .with_single_cert(certs, key)
                .map_err(|err| {
                    GapNetError::InvalidConfig(format!("invalid TLS server keypair: {err}"))
                })?
        };
        server_config.alpn_protocols = alpn_protocols;
        Ok(Self::from_server_config(Arc::new(server_config)))
    }

    /// Completes an async TLS/mTLS server handshake over `stream`.
    ///
    /// # Errors
    ///
    /// Returns [`io::Error`] if the TLS handshake or client authentication fails.
    pub async fn accept(&self, stream: TcpStream) -> io::Result<ServerTlsStream> {
        self.acceptor.accept(stream).await
    }
}

fn parse_cert_chain_pem(
    pem_bytes: &[u8],
    label: &str,
) -> Result<Vec<CertificateDer<'static>>, GapNetError> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(pem_bytes)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|err| GapNetError::InvalidConfig(format!("invalid {label} PEM: {err}")))?;
    if certs.is_empty() {
        return Err(GapNetError::InvalidConfig(format!(
            "{label} PEM contained no certificates"
        )));
    }
    Ok(certs)
}

fn parse_root_store_pem(ca_pem: &[u8]) -> Result<RootCertStore, GapNetError> {
    let ca_certs = parse_cert_chain_pem(ca_pem, "TLS CA certificate")?;
    let mut roots = RootCertStore::empty();
    for cert in ca_certs {
        roots.add(cert).map_err(|err| {
            GapNetError::InvalidConfig(format!("invalid TLS CA certificate: {err}"))
        })?;
    }
    Ok(roots)
}
