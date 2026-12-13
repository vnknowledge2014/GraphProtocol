//! Offline PQC LAN peer identity (`RFC 10073` hybrid `ML-DSA-65 + Ed25519`), `BLAKE3` Short
//! Authentication String (`SAS`) / `gap-pair://v1/...` QR pairing, and atomic `0600` TOFU trust
//! ledger (`FED-023`, `FED-024`, `FED-025`, `FED-027`, `SEC-113`, `SEC-040`).

pub mod identity;
pub mod sas;
pub mod store;

#[cfg(test)]
mod tests;

pub use identity::{
    HYBRID_PEER_PK_LEN, HYBRID_PEER_SIG_LEN, HybridPeerKeypair, HybridPeerPublicKey,
    HybridPeerSignature, PEER_FINGERPRINT_LEN, PEER_FINGERPRINT_PREFIX, PeerFingerprint,
    RFC10073_HYBRID_ALG,
};
pub use sas::{
    MAX_PAIRING_NONCE_BYTES, MAX_PAIRING_QR_URI_BYTES, MAX_QR_TOKEN_TTL_MS,
    MIN_PAIRING_NONCE_BYTES, SAS_WORDLIST, SasCode, SignedPairingToken, VerifiedQrPairing,
    derive_sas, generate_pairing_nonce,
};
pub use store::{
    LanTrustStore, PairedPeerRecord, PairingError, RevokedPeerInfo, SasConfirmation,
    SasPairingRequest,
};
