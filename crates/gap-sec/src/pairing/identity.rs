//! RFC 10073 hybrid `ML-DSA-65 + Ed25519` peer identity, canonical `BLAKE3` fingerprint,
//! and downgrade-resilient dual-signature verification (`FED-023`, `FED-024`, `SEC-113`).

use std::fmt;

use gap_core::error::{ErrorCode, GapError, GapResult};
use zeroize::Zeroizing;

use crate::authn::crypto::{
    Ed25519SigningKey, Ed25519VerifyingKey, HybridSigningKey, HybridVerifyingKey, MLDSA65_PK_LEN,
    MLDSA65_SIG_LEN, MlDsa65SigningKey, MlDsa65VerifyingKey, base64url_decode, base64url_encode,
    blake3_hash, ct_eq, hex_decode, hex_encode,
};

/// Canonical RFC 10073 composite signature algorithm label (`ML-DSA-65 + Ed25519`, `SEC-113`).
pub const RFC10073_HYBRID_ALG: &str = "MLDSA65-Ed25519";

/// Encoded RFC 10073 composite public key length in bytes (`1952 + 32 = 1984`).
pub const HYBRID_PEER_PK_LEN: usize = MLDSA65_PK_LEN + 32;

/// Encoded RFC 10073 composite signature length in bytes (`3309 + 64 = 3373`).
pub const HYBRID_PEER_SIG_LEN: usize = MLDSA65_SIG_LEN + 64;

/// Length in bytes of a canonical `BLAKE3` peer identity fingerprint.
pub const PEER_FINGERPRINT_LEN: usize = 32;

/// Prefix used when formatting canonical peer fingerprints (`"blake3:<64-hex>"`, `FED-024`).
pub const PEER_FINGERPRINT_PREFIX: &str = "blake3:";

const RFC10073_FINGERPRINT_DOMAIN: &[u8] = b"gap.lan.rfc10073.mldsa65-ed25519.fp.v1:";
const RFC10073_HYBRID_SIG_DOMAIN: &[u8] = b"gap.lan.rfc10073.mldsa65-ed25519.sig.v1:";

/// Canonical `BLAKE3` digest over an RFC 10073 hybrid `ML-DSA-65 + Ed25519` public key (`FED-024`).
///
/// Comparisons (`PartialEq` / `ct_eq`) execute in constant time over all 32 bytes.
#[derive(Clone, Copy)]
pub struct PeerFingerprint([u8; PEER_FINGERPRINT_LEN]);

impl PeerFingerprint {
    /// Wraps a raw 32-byte `BLAKE3` digest.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; PEER_FINGERPRINT_LEN]) -> Self {
        Self(bytes)
    }

    /// Returns the raw 32-byte `BLAKE3` digest.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; PEER_FINGERPRINT_LEN] {
        &self.0
    }

    /// Compares two fingerprints in constant time (`FED-024`).
    #[must_use]
    pub fn ct_eq(&self, other: &Self) -> bool {
        ct_eq(&self.0, &other.0)
    }

    /// Formats the 32-byte digest as 64 lowercase hexadecimal characters.
    #[must_use]
    pub fn to_hex(&self) -> String {
        hex_encode(&self.0)
    }

    /// Formats as `"blake3:<64-hex>"` (`OPS-056`, `FED-024`).
    #[must_use]
    pub fn to_prefixed_string(&self) -> String {
        format!("{PEER_FINGERPRINT_PREFIX}{}", self.to_hex())
    }

    /// Parses `"blake3:<64-hex>"` or bare 64-char hex into a [`PeerFingerprint`].
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::ValidationError`] if the format or hex encoding is invalid.
    pub fn parse(raw: &str) -> GapResult<Self> {
        let trimmed = raw.trim();
        let hex_part = trimmed
            .strip_prefix(PEER_FINGERPRINT_PREFIX)
            .unwrap_or(trimmed);
        if hex_part.len() != PEER_FINGERPRINT_LEN * 2 {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                "peer fingerprint must be 64 hexadecimal characters",
            ));
        }
        let decoded = hex_decode(hex_part)?;
        let arr: [u8; PEER_FINGERPRINT_LEN] = decoded.try_into().map_err(|_| {
            GapError::new(
                ErrorCode::ValidationError,
                "peer fingerprint decoded length mismatch",
            )
        })?;
        Ok(Self(arr))
    }
}

impl PartialEq for PeerFingerprint {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other)
    }
}

impl Eq for PeerFingerprint {}

impl fmt::Debug for PeerFingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PeerFingerprint({})", self.to_prefixed_string())
    }
}

impl fmt::Display for PeerFingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_prefixed_string())
    }
}

/// Composite RFC 10073 hybrid `ML-DSA-65 + Ed25519` signature (`FED-023`, `FED-024`, `SEC-113`).
///
/// Verification fails closed unless `alg == "MLDSA65-Ed25519"` AND BOTH component signatures
/// verify cleanly.
#[derive(Clone, PartialEq, Eq)]
pub struct HybridPeerSignature {
    /// Composite algorithm identifier (must equal [`RFC10073_HYBRID_ALG`]).
    pub alg: String,
    /// Post-quantum FIPS 204 `ML-DSA-65` signature (`3,309` bytes).
    pub mldsa65: Vec<u8>,
    /// Classical RFC 8032 `Ed25519` signature (`64` bytes).
    pub ed25519: [u8; 64],
}

impl fmt::Debug for HybridPeerSignature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridPeerSignature")
            .field("alg", &self.alg)
            .field("mldsa65_len", &self.mldsa65.len())
            .field("ed25519_len", &self.ed25519.len())
            .finish()
    }
}

impl HybridPeerSignature {
    /// Constructs a [`HybridPeerSignature`] from validated `ML-DSA-65` and `Ed25519` components.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::ValidationError`] if `mldsa65.len() != MLDSA65_SIG_LEN`.
    pub fn from_parts(mldsa65: Vec<u8>, ed25519: [u8; 64]) -> GapResult<Self> {
        if mldsa65.len() != MLDSA65_SIG_LEN {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                "ML-DSA-65 signature component must be 3309 bytes",
            ));
        }
        Ok(Self {
            alg: RFC10073_HYBRID_ALG.to_owned(),
            mldsa65,
            ed25519,
        })
    }

    /// Serializes the composite signature as `ML-DSA-65 (3309B) || Ed25519 (64B)` (`3,373` bytes).
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.mldsa65.len() + self.ed25519.len());
        out.extend_from_slice(&self.mldsa65);
        out.extend_from_slice(&self.ed25519);
        out
    }

    /// Parses a raw `3,373`-byte RFC 10073 composite signature (`ML-DSA-65 || Ed25519`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::Unauthenticated`] if the byte length does not match [`HYBRID_PEER_SIG_LEN`].
    pub fn from_bytes(bytes: &[u8]) -> GapResult<Self> {
        if bytes.len() != HYBRID_PEER_SIG_LEN {
            return Err(GapError::new(
                ErrorCode::Unauthenticated,
                "RFC 10073 MLDSA65-Ed25519 signature must be 3373 bytes",
            ));
        }
        let (pq_part, ed_part) = bytes.split_at(MLDSA65_SIG_LEN);
        let ed25519: [u8; 64] = ed_part.try_into().map_err(|_| {
            GapError::new(
                ErrorCode::Unauthenticated,
                "Ed25519 signature component must be 64 bytes",
            )
        })?;
        Ok(Self {
            alg: RFC10073_HYBRID_ALG.to_owned(),
            mldsa65: pq_part.to_vec(),
            ed25519,
        })
    }

    /// Encodes the raw composite signature bytes as unpadded base64url.
    #[must_use]
    pub fn to_base64url(&self) -> String {
        base64url_encode(&self.to_bytes())
    }

    /// Decodes a composite signature from unpadded base64url.
    ///
    /// # Errors
    ///
    /// Returns [`GapError`] if base64url decoding or signature length validation fails.
    pub fn from_base64url(raw: &str) -> GapResult<Self> {
        let decoded = base64url_decode(raw)?;
        Self::from_bytes(&decoded)
    }
}

/// RFC 10073 hybrid `ML-DSA-65 + Ed25519` public identity key (`FED-023`, `FED-024`, `SEC-113`).
#[derive(Clone)]
pub struct HybridPeerPublicKey {
    mldsa65: MlDsa65VerifyingKey,
    ed25519: Ed25519VerifyingKey,
}

impl fmt::Debug for HybridPeerPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridPeerPublicKey")
            .field("alg", &RFC10073_HYBRID_ALG)
            .field("fingerprint", &self.fingerprint().to_prefixed_string())
            .finish()
    }
}

impl PartialEq for HybridPeerPublicKey {
    fn eq(&self, other: &Self) -> bool {
        ct_eq(self.mldsa65.as_bytes(), other.mldsa65.as_bytes())
            && ct_eq(self.ed25519.as_bytes(), other.ed25519.as_bytes())
    }
}

impl Eq for HybridPeerPublicKey {}

impl HybridPeerPublicKey {
    /// Constructs from explicit `ML-DSA-65` and `Ed25519` public verifying keys.
    #[must_use]
    pub const fn from_parts(mldsa65: MlDsa65VerifyingKey, ed25519: Ed25519VerifyingKey) -> Self {
        Self { mldsa65, ed25519 }
    }

    /// Wraps an existing [`HybridVerifyingKey`] into RFC 10073 component order (`ML-DSA-65 + Ed25519`).
    #[must_use]
    pub fn from_hybrid_verifying_key(vk: &HybridVerifyingKey) -> Self {
        Self {
            mldsa65: vk.mldsa65().clone(),
            ed25519: vk.ed25519().clone(),
        }
    }

    /// Converts to [`HybridVerifyingKey`] for shared `gap-sec` JWK / receipt APIs.
    #[must_use]
    pub fn to_hybrid_verifying_key(&self) -> HybridVerifyingKey {
        HybridVerifyingKey::from_parts(self.ed25519.clone(), self.mldsa65.clone())
    }

    /// Parses canonical RFC 10073 composite public key bytes (`ML-DSA-65 (1952B) || Ed25519 (32B)`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::ValidationError`] if length or curve/lattice key validation fails.
    pub fn from_bytes(bytes: &[u8]) -> GapResult<Self> {
        if bytes.len() != HYBRID_PEER_PK_LEN {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                "RFC 10073 MLDSA65-Ed25519 public key must be 1984 bytes",
            ));
        }
        let mldsa65 = MlDsa65VerifyingKey::from_bytes(&bytes[..MLDSA65_PK_LEN])?;
        let ed25519 = Ed25519VerifyingKey::from_bytes(&bytes[MLDSA65_PK_LEN..])?;
        Ok(Self { mldsa65, ed25519 })
    }

    /// Serializes the composite public key as `ML-DSA-65 (1952B) || Ed25519 (32B)`.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HYBRID_PEER_PK_LEN);
        out.extend_from_slice(self.mldsa65.as_bytes());
        out.extend_from_slice(self.ed25519.as_bytes());
        out
    }

    /// Encodes this composite public key as unpadded base64url.
    #[must_use]
    pub fn to_base64url(&self) -> String {
        base64url_encode(&self.to_bytes())
    }

    /// Decodes a composite public key from unpadded base64url.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::ValidationError`] on invalid base64url or malformed key bytes.
    pub fn from_base64url(raw: &str) -> GapResult<Self> {
        let bytes = base64url_decode(raw)?;
        Self::from_bytes(&bytes)
    }

    /// Returns the FIPS 204 `ML-DSA-65` verifying key component.
    #[must_use]
    pub const fn mldsa65(&self) -> &MlDsa65VerifyingKey {
        &self.mldsa65
    }

    /// Returns the RFC 8032 `Ed25519` verifying key component.
    #[must_use]
    pub const fn ed25519(&self) -> &Ed25519VerifyingKey {
        &self.ed25519
    }

    /// Computes the canonical domain-separated `BLAKE3` fingerprint over BOTH public key components (`FED-024`).
    #[must_use]
    pub fn fingerprint(&self) -> PeerFingerprint {
        let mut preimage =
            Vec::with_capacity(RFC10073_FINGERPRINT_DOMAIN.len() + HYBRID_PEER_PK_LEN);
        preimage.extend_from_slice(RFC10073_FINGERPRINT_DOMAIN);
        preimage.extend_from_slice(self.mldsa65.as_bytes());
        preimage.extend_from_slice(self.ed25519.as_bytes());
        PeerFingerprint::from_bytes(blake3_hash(&preimage))
    }

    /// Verifies a composite [`HybridPeerSignature`] over `message` (`ctx = b""`).
    ///
    /// Downgrade-resilient: fails closed unless `sig.alg == "MLDSA65-Ed25519"` AND BOTH
    /// `ML-DSA-65` and `Ed25519` signatures verify cleanly (`FED-024`, `SEC-113`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::Unauthenticated`] if algorithm metadata, lengths, or either signature fails.
    pub fn verify(&self, message: &[u8], signature: &HybridPeerSignature) -> GapResult<()> {
        self.verify_with_context(&[], message, signature)
    }

    /// Verifies a composite [`HybridPeerSignature`] over `message` bound to domain `context` (`<= 255` bytes).
    ///
    /// Downgrade-resilient: evaluates BOTH `ML-DSA-65` and `Ed25519` verifiers and fails closed
    /// if either component fails (`FED-024`, `SEC-113`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::Unauthenticated`] if algorithm metadata, context length, signature length,
    /// or either component signature is invalid.
    pub fn verify_with_context(
        &self,
        context: &[u8],
        message: &[u8],
        signature: &HybridPeerSignature,
    ) -> GapResult<()> {
        if signature.alg != RFC10073_HYBRID_ALG {
            return Err(GapError::new(
                ErrorCode::Unauthenticated,
                "hybrid signature algorithm mismatch (downgrade rejected)",
            ));
        }
        if context.len() > 255 {
            return Err(GapError::new(
                ErrorCode::Unauthenticated,
                "hybrid signature context exceeds 255 bytes",
            ));
        }
        if signature.mldsa65.len() != MLDSA65_SIG_LEN {
            return Err(GapError::new(
                ErrorCode::Unauthenticated,
                "ML-DSA-65 signature component length mismatch",
            ));
        }
        let signing_input = build_domain_signing_input(context, message);
        let pq_res = self.mldsa65.verify(&signing_input, &signature.mldsa65);
        let ed_res = self.ed25519.verify(&signing_input, &signature.ed25519);
        pq_res?;
        ed_res
    }

    /// Parses and verifies a raw `3,373`-byte composite signature (`ML-DSA-65 || Ed25519`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::Unauthenticated`] if parsing or either signature check fails.
    pub fn verify_raw_bytes(&self, message: &[u8], raw_signature: &[u8]) -> GapResult<()> {
        let sig = HybridPeerSignature::from_bytes(raw_signature)?;
        self.verify(message, &sig)
    }
}

/// Private RFC 10073 hybrid `ML-DSA-65 + Ed25519` peer identity keypair (`FED-023`, `SEC-113`).
#[derive(Clone)]
pub struct HybridPeerKeypair {
    inner: HybridSigningKey,
    seed: Option<Zeroizing<[u8; 32]>>,
}

impl fmt::Debug for HybridPeerKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HybridPeerKeypair([REDACTED])")
    }
}

impl HybridPeerKeypair {
    /// Generates a fresh random `ML-DSA-65 + Ed25519` peer identity keypair from OS CSPRNG.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::Internal`] if OS randomness or key derivation fails.
    pub fn generate() -> GapResult<Self> {
        let inner = HybridSigningKey::generate()?;
        Ok(Self { inner, seed: None })
    }

    /// Deterministically derives an `ML-DSA-65 + Ed25519` peer identity from a 32-byte seed.
    ///
    /// # Errors
    ///
    /// Returns [`GapError`] if key derivation fails.
    pub fn from_seed(seed: [u8; 32]) -> GapResult<Self> {
        let inner = HybridSigningKey::from_seed(seed)?;
        Ok(Self {
            inner,
            seed: Some(Zeroizing::new(seed)),
        })
    }

    /// Constructs from explicit `ML-DSA-65` and `Ed25519` private signing keys.
    #[must_use]
    pub const fn from_parts(mldsa65: MlDsa65SigningKey, ed25519: Ed25519SigningKey) -> Self {
        Self {
            inner: HybridSigningKey::from_parts(ed25519, mldsa65),
            seed: None,
        }
    }

    /// Returns the optional 32-byte master seed when this keypair was derived via [`Self::from_seed`].
    #[must_use]
    pub fn master_seed(&self) -> Option<&Zeroizing<[u8; 32]>> {
        self.seed.as_ref()
    }

    /// Derives the corresponding public [`HybridPeerPublicKey`].
    ///
    /// # Errors
    ///
    /// Returns [`GapError`] if deriving the Ed25519 verifying key fails.
    pub fn public_key(&self) -> GapResult<HybridPeerPublicKey> {
        let vk = self.inner.verifying_key()?;
        Ok(HybridPeerPublicKey::from_hybrid_verifying_key(&vk))
    }

    /// Computes the canonical [`PeerFingerprint`] of this identity's public key.
    ///
    /// # Errors
    ///
    /// Returns [`GapError`] if public key derivation fails.
    pub fn fingerprint(&self) -> GapResult<PeerFingerprint> {
        Ok(self.public_key()?.fingerprint())
    }

    /// Signs `message` with BOTH `ML-DSA-65` and `Ed25519` (`ctx = b""`).
    ///
    /// # Errors
    ///
    /// Returns [`GapError`] if either signature fails.
    pub fn sign(&self, message: &[u8]) -> GapResult<HybridPeerSignature> {
        self.sign_with_context(&[], message)
    }

    /// Signs `message` bound to domain `context` (`<= 255` bytes) with BOTH `ML-DSA-65` and `Ed25519`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::ValidationError`] if `context.len() > 255` or [`GapError`] on signing error.
    pub fn sign_with_context(
        &self,
        context: &[u8],
        message: &[u8],
    ) -> GapResult<HybridPeerSignature> {
        if context.len() > 255 {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                "hybrid signature context exceeds 255 bytes",
            ));
        }
        let signing_input = build_domain_signing_input(context, message);
        let pq_sig = self.inner.mldsa65().sign(&signing_input)?;
        let ed_sig = self.inner.ed25519().sign(&signing_input)?;
        HybridPeerSignature::from_parts(pq_sig, ed_sig)
    }
}

fn build_domain_signing_input(context: &[u8], message: &[u8]) -> Vec<u8> {
    let mut buf =
        Vec::with_capacity(RFC10073_HYBRID_SIG_DOMAIN.len() + 1 + context.len() + message.len());
    buf.extend_from_slice(RFC10073_HYBRID_SIG_DOMAIN);
    buf.push(context.len() as u8);
    buf.extend_from_slice(context);
    buf.extend_from_slice(message);
    buf
}
