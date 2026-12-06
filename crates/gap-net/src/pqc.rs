//! Pure-Rust Post-Quantum Cryptography (PQC) TLS 1.3 / QUIC `CryptoProvider` (`SEC-112`, `ADR-041`).
//!
//! Implements IETF hybrid `X25519MLKEM768` (`NamedGroup::X25519MLKEM768`, `0x11EC`) on top of
//! `fips203` ML-KEM-768 (`gap_sec::crypto`) and `ring` X25519 (`rustls::crypto::ring::kx_group::X25519`)
//! with zero `aws-lc-rs`, zero `webpki-roots`, and `#![forbid(unsafe_code)]`.
//!
//! Wire layout matches `draft-kwiatkowski-tls-ecdhe-mlkem` / `rustls` (`post_quantum_first = true`
//! for `X25519MLKEM768`):
//! - Client share (`1216` bytes): `ML-KEM-768 EK (1184 B) || X25519 pub (32 B)`
//! - Server share (`1120` bytes): `ML-KEM-768 CT (1088 B) || X25519 pub (32 B)`
//! - Shared secret (`64` bytes): `ML-KEM-768 SS (32 B) || X25519 SS (32 B)`

pub use gap_core::config::PqcTlsMode;
use gap_sec::crypto::{
    MLKEM768_CT_LEN, MLKEM768_EK_LEN, MlKem768DecapsulationKey, MlKem768EncapsulationKey,
};
use rustls::crypto::{
    ActiveKeyExchange, CompletedKeyExchange, CryptoProvider, SharedSecret, SupportedKxGroup,
};
use rustls::{CipherSuite, Error as RustlsError, NamedGroup, PeerMisbehaved, ProtocolVersion};
use zeroize::Zeroizing;

const X25519_PUBLIC_LEN: usize = 32;
const HYBRID_SS_HALF_LEN: usize = 32;
const CLIENT_SHARE_LEN: usize = MLKEM768_EK_LEN + X25519_PUBLIC_LEN;
const SERVER_SHARE_LEN: usize = MLKEM768_CT_LEN + X25519_PUBLIC_LEN;

/// Pure-Rust `X25519MLKEM768` (`0x11EC`) hybrid post-quantum key exchange group (`SEC-112`).
#[derive(Debug, Clone, Copy)]
pub struct X25519MlKem768KxGroup {
    offer_hybrid_component: bool,
}

/// Hybrid-preferred `X25519MLKEM768` group that also advertises an `X25519` classical fallback share.
pub static X25519MLKEM768_HYBRID: X25519MlKem768KxGroup = X25519MlKem768KxGroup {
    offer_hybrid_component: true,
};

/// Strict `X25519MLKEM768` group that advertises NO classical fallback share.
pub static X25519MLKEM768_STRICT: X25519MlKem768KxGroup = X25519MlKem768KxGroup {
    offer_hybrid_component: false,
};

struct ActiveX25519MlKem768 {
    offer_hybrid_component: bool,
    classical: Box<dyn ActiveKeyExchange>,
    dk: MlKem768DecapsulationKey,
    pub_key: Vec<u8>,
}

fn invalid_key_share() -> RustlsError {
    RustlsError::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare)
}

fn combine_hybrid_secret(
    pq_ss: &[u8; 32],
    classical_ss: &SharedSecret,
) -> Result<SharedSecret, RustlsError> {
    let cl_bytes = classical_ss.secret_bytes();
    if cl_bytes.len() != HYBRID_SS_HALF_LEN {
        return Err(invalid_key_share());
    }
    let mut combined = Zeroizing::new([0_u8; HYBRID_SS_HALF_LEN * 2]);
    combined[..HYBRID_SS_HALF_LEN].copy_from_slice(pq_ss);
    combined[HYBRID_SS_HALF_LEN..].copy_from_slice(cl_bytes);
    Ok(SharedSecret::from(&combined[..]))
}

impl SupportedKxGroup for X25519MlKem768KxGroup {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, RustlsError> {
        let classical = rustls::crypto::ring::kx_group::X25519.start()?;
        let (ek, dk) = MlKem768DecapsulationKey::generate()
            .map_err(|_| RustlsError::General("ML-KEM-768 key generation failed".to_owned()))?;
        let mut pub_key = Vec::with_capacity(MLKEM768_EK_LEN + classical.pub_key().len());
        pub_key.extend_from_slice(ek.as_bytes());
        pub_key.extend_from_slice(classical.pub_key());
        Ok(Box::new(ActiveX25519MlKem768 {
            offer_hybrid_component: self.offer_hybrid_component,
            classical,
            dk,
            pub_key,
        }))
    }

    fn start_and_complete(&self, peer_pub_key: &[u8]) -> Result<CompletedKeyExchange, RustlsError> {
        if peer_pub_key.len() != CLIENT_SHARE_LEN {
            return Err(invalid_key_share());
        }
        let (pq_ek_bytes, cl_pub_bytes) = peer_pub_key.split_at(MLKEM768_EK_LEN);
        let ek =
            MlKem768EncapsulationKey::from_bytes(pq_ek_bytes).map_err(|_| invalid_key_share())?;
        let (pq_ss, ct) = ek
            .encapsulate()
            .map_err(|_| RustlsError::General("ML-KEM-768 encapsulation failed".to_owned()))?;
        let cl = rustls::crypto::ring::kx_group::X25519.start_and_complete(cl_pub_bytes)?;

        let mut pub_key = Vec::with_capacity(ct.len() + cl.pub_key.len());
        pub_key.extend_from_slice(&ct);
        pub_key.extend_from_slice(&cl.pub_key);

        let secret = combine_hybrid_secret(&pq_ss, &cl.secret)?;
        Ok(CompletedKeyExchange {
            group: NamedGroup::X25519MLKEM768,
            pub_key,
            secret,
        })
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }

    fn fips(&self) -> bool {
        false
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

impl ActiveKeyExchange for ActiveX25519MlKem768 {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, RustlsError> {
        if peer_pub_key.len() != SERVER_SHARE_LEN {
            return Err(invalid_key_share());
        }
        let (ct_bytes, cl_peer_pub) = peer_pub_key.split_at(MLKEM768_CT_LEN);
        let pq_ss = self
            .dk
            .decapsulate(ct_bytes)
            .map_err(|_| invalid_key_share())?;
        let cl_ss = self.classical.complete(cl_peer_pub)?;
        combine_hybrid_secret(&pq_ss, &cl_ss)
    }

    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        if self.offer_hybrid_component {
            Some((NamedGroup::X25519, &self.pub_key[MLKEM768_EK_LEN..]))
        } else {
            None
        }
    }

    fn complete_hybrid_component(
        self: Box<Self>,
        peer_pub_key: &[u8],
    ) -> Result<SharedSecret, RustlsError> {
        self.classical.complete(peer_pub_key)
    }

    fn pub_key(&self) -> &[u8] {
        &self.pub_key
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}

fn is_allowed_256bit_suite(suite: CipherSuite, mode: PqcTlsMode) -> bool {
    match mode {
        PqcTlsMode::StrictPqcOnly => matches!(
            suite,
            CipherSuite::TLS13_AES_256_GCM_SHA384 | CipherSuite::TLS13_CHACHA20_POLY1305_SHA256
        ),
        PqcTlsMode::HybridPreferred => matches!(
            suite,
            CipherSuite::TLS13_AES_256_GCM_SHA384
                | CipherSuite::TLS13_CHACHA20_POLY1305_SHA256
                | CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
                | CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
                | CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
                | CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
        ),
    }
}

/// Builds a pure-Rust `rustls` [`CryptoProvider`] enforcing `X25519MLKEM768` (`0x11EC`) and
/// 256-bit AEAD suites according to `mode` (`SEC-112`, `ADR-041`).
#[must_use]
pub fn gap_pqc_crypto_provider(mode: PqcTlsMode) -> CryptoProvider {
    let mut provider = rustls::crypto::ring::default_provider();
    provider
        .cipher_suites
        .retain(|cs| is_allowed_256bit_suite(cs.suite(), mode));

    provider.kx_groups = match mode {
        PqcTlsMode::HybridPreferred => vec![
            &X25519MLKEM768_HYBRID,
            rustls::crypto::ring::kx_group::X25519,
            rustls::crypto::ring::kx_group::SECP256R1,
            rustls::crypto::ring::kx_group::SECP384R1,
        ],
        PqcTlsMode::StrictPqcOnly => vec![&X25519MLKEM768_STRICT],
    };

    provider
}
