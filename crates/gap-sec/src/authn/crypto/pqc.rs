//! Pure-Rust, zero-`unsafe` NIST Post-Quantum Cryptography primitives (`ADR-041`, `SEC-112`,
//! `SEC-113`, `REC-011`):
//!
//! - **FIPS 203** (`fips203`): `ML-KEM-768` (TLS 1.3 / QUIC hybrid `X25519MLKEM768`) & `ML-KEM-1024`
//! - **FIPS 204** (`fips204`): `ML-DSA-65` & `ML-DSA-87` digital signatures
//! - **Hybrid transition**: `Ed25519 + ML-DSA-65` dual signatures

use std::fmt;

use fips203::traits::{Decaps as _, Encaps as _, KeyGen as KemKeyGen, SerDes as KemSerDes};
use fips204::traits::{KeyGen as DsaKeyGen, SerDes as DsaSerDes, Signer as _, Verifier as _};
use gap_core::error::{ErrorCode, GapError, GapResult};
use zeroize::Zeroizing;

use super::ed25519::{Ed25519SigningKey, Ed25519VerifyingKey};
use super::hash::blake3_hash;

/// Encoded public verifying key length in bytes for `ML-DSA-65` (`FIPS 204`).
pub const MLDSA65_PK_LEN: usize = fips204::ml_dsa_65::PK_LEN;
/// Encoded private signing key length in bytes for `ML-DSA-65` (`FIPS 204`).
pub const MLDSA65_SK_LEN: usize = fips204::ml_dsa_65::SK_LEN;
/// Encoded signature length in bytes for `ML-DSA-65` (`FIPS 204`).
pub const MLDSA65_SIG_LEN: usize = fips204::ml_dsa_65::SIG_LEN;

/// Encoded public verifying key length in bytes for `ML-DSA-87` (`FIPS 204`).
pub const MLDSA87_PK_LEN: usize = fips204::ml_dsa_87::PK_LEN;
/// Encoded private signing key length in bytes for `ML-DSA-87` (`FIPS 204`).
pub const MLDSA87_SK_LEN: usize = fips204::ml_dsa_87::SK_LEN;
/// Encoded signature length in bytes for `ML-DSA-87` (`FIPS 204`).
pub const MLDSA87_SIG_LEN: usize = fips204::ml_dsa_87::SIG_LEN;

/// Encoded encapsulation key length in bytes for `ML-KEM-768` (`FIPS 203`).
pub const MLKEM768_EK_LEN: usize = fips203::ml_kem_768::EK_LEN;
/// Encoded decapsulation key length in bytes for `ML-KEM-768` (`FIPS 203`).
pub const MLKEM768_DK_LEN: usize = fips203::ml_kem_768::DK_LEN;
/// Encoded ciphertext length in bytes for `ML-KEM-768` (`FIPS 203`).
pub const MLKEM768_CT_LEN: usize = fips203::ml_kem_768::CT_LEN;
/// Shared secret length in bytes for all `ML-KEM` parameter sets (`FIPS 203`).
pub const MLKEM_SS_LEN: usize = fips203::SSK_LEN;

/// Encoded encapsulation key length in bytes for `ML-KEM-1024` (`FIPS 203`).
pub const MLKEM1024_EK_LEN: usize = fips203::ml_kem_1024::EK_LEN;
/// Encoded decapsulation key length in bytes for `ML-KEM-1024` (`FIPS 203`).
pub const MLKEM1024_DK_LEN: usize = fips203::ml_kem_1024::DK_LEN;
/// Encoded ciphertext length in bytes for `ML-KEM-1024` (`FIPS 203`).
pub const MLKEM1024_CT_LEN: usize = fips203::ml_kem_1024::CT_LEN;

/// Combined public key byte length for `Ed25519 + ML-DSA-65` (`32 + 1952 = 1984`).
pub const HYBRID_PK_LEN: usize = 32 + MLDSA65_PK_LEN;
/// Combined signature byte length for `Ed25519 + ML-DSA-65` (`64 + 3309 = 3373`).
pub const HYBRID_SIG_LEN: usize = 64 + MLDSA65_SIG_LEN;

const HYBRID_ED25519_SEED_DOMAIN: &[u8] = b"gap.pqc.hybrid.ed25519.v1:";
const HYBRID_MLDSA65_SEED_DOMAIN: &[u8] = b"gap.pqc.hybrid.mldsa65.v1:";

fn derive_domain_seed_32(domain: &[u8], seed: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let mut material = Zeroizing::new(Vec::with_capacity(domain.len() + seed.len()));
    material.extend_from_slice(domain);
    material.extend_from_slice(seed);
    Zeroizing::new(blake3_hash(&material))
}

fn os_entropy_32() -> GapResult<Zeroizing<[u8; 32]>> {
    let (ek, _dk) = fips203::ml_kem_768::KG::try_keygen()
        .map_err(|_| GapError::new(ErrorCode::Internal, "OS CSPRNG entropy generation failed"))?;
    let (ss, _ct) = ek
        .try_encaps()
        .map_err(|_| GapError::new(ErrorCode::Internal, "OS CSPRNG encapsulation failed"))?;
    Ok(Zeroizing::new(ss.into_bytes()))
}

// ============================================================================
// FIPS 204 ML-DSA-65
// ============================================================================

/// Pure-Rust FIPS 204 `ML-DSA-65` signing key (`NIST Security Category 3`, `ADR-041`).
#[derive(Clone)]
pub struct MlDsa65SigningKey {
    inner: fips204::ml_dsa_65::PrivateKey,
}

impl fmt::Debug for MlDsa65SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MlDsa65SigningKey([REDACTED])")
    }
}

impl MlDsa65SigningKey {
    /// Generates a fresh `ML-DSA-65` keypair from the operating system CSPRNG.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::Internal`] if OS randomness fails.
    pub fn generate() -> GapResult<Self> {
        let (_pk, sk) = fips204::ml_dsa_65::try_keygen()
            .map_err(|_| GapError::new(ErrorCode::Internal, "ML-DSA-65 key generation failed"))?;
        Ok(Self { inner: sk })
    }

    /// Deterministically derives an `ML-DSA-65` keypair from a 32-byte seed `xi`.
    #[must_use]
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let (_pk, sk) = fips204::ml_dsa_65::KG::keygen_from_seed(seed);
        Self { inner: sk }
    }

    /// Deserializes an encoded `ML-DSA-65` private key (`4,032` bytes).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::ValidationError`] on wrong length or malformed encoding.
    pub fn from_sk_bytes(bytes: &[u8]) -> GapResult<Self> {
        let arr: [u8; MLDSA65_SK_LEN] = bytes.try_into().map_err(|_| {
            GapError::new(
                ErrorCode::ValidationError,
                "ML-DSA-65 secret key must be 4032 bytes",
            )
        })?;
        let sk = fips204::ml_dsa_65::PrivateKey::try_from_bytes(arr).map_err(|_| {
            GapError::new(ErrorCode::ValidationError, "malformed ML-DSA-65 secret key")
        })?;
        Ok(Self { inner: sk })
    }

    /// Serializes this signing key into zeroized secret bytes (`4,032` bytes).
    #[must_use]
    pub fn to_sk_bytes(&self) -> Zeroizing<Vec<u8>> {
        let arr = self.inner.clone().into_bytes();
        Zeroizing::new(arr.to_vec())
    }

    /// Derives the corresponding `ML-DSA-65` verifying public key.
    #[must_use]
    pub fn verifying_key(&self) -> MlDsa65VerifyingKey {
        let pk = self.inner.get_public_key();
        let bytes = pk.clone().into_bytes().to_vec();
        MlDsa65VerifyingKey { inner: pk, bytes }
    }

    /// Signs `message` with empty context string (`ctx = b""`), returning a `3,309`-byte signature.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::Internal`] if OS randomness or signing fails.
    pub fn sign(&self, message: &[u8]) -> GapResult<Vec<u8>> {
        self.sign_with_context(message, &[])
    }

    /// Signs `message` bound to FIPS 204 context string `ctx` (`<= 255` bytes).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::ValidationError`] if `ctx.len() > 255` or [`ErrorCode::Internal`] on RNG failure.
    pub fn sign_with_context(&self, message: &[u8], ctx: &[u8]) -> GapResult<Vec<u8>> {
        if ctx.len() > 255 {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                "FIPS 204 ML-DSA context string exceeds 255 bytes",
            ));
        }
        let sig = self
            .inner
            .try_sign(message, ctx)
            .map_err(|_| GapError::new(ErrorCode::Internal, "ML-DSA-65 signing failed"))?;
        Ok(sig.to_vec())
    }
}

/// Pure-Rust FIPS 204 `ML-DSA-65` verifying public key (`1,952` bytes, `ADR-041`).
#[derive(Clone)]
pub struct MlDsa65VerifyingKey {
    inner: fips204::ml_dsa_65::PublicKey,
    bytes: Vec<u8>,
}

impl fmt::Debug for MlDsa65VerifyingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlDsa65VerifyingKey")
            .field("len", &self.bytes.len())
            .finish()
    }
}

impl PartialEq for MlDsa65VerifyingKey {
    fn eq(&self, other: &Self) -> bool {
        self.bytes == other.bytes
    }
}

impl Eq for MlDsa65VerifyingKey {}

impl MlDsa65VerifyingKey {
    /// Parses a `1,952`-byte FIPS 204 `ML-DSA-65` public key.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::ValidationError`] on wrong length or malformed encoding.
    pub fn from_bytes(bytes: &[u8]) -> GapResult<Self> {
        let arr: [u8; MLDSA65_PK_LEN] = bytes.try_into().map_err(|_| {
            GapError::new(
                ErrorCode::ValidationError,
                "ML-DSA-65 public key must be 1952 bytes",
            )
        })?;
        let inner = fips204::ml_dsa_65::PublicKey::try_from_bytes(arr).map_err(|_| {
            GapError::new(ErrorCode::ValidationError, "malformed ML-DSA-65 public key")
        })?;
        Ok(Self {
            inner,
            bytes: arr.to_vec(),
        })
    }

    /// Returns the raw `1,952`-byte FIPS 204 `ML-DSA-65` public key slice.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Verifies a `3,309`-byte `ML-DSA-65` signature over `message` (`ctx = b""`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::Unauthenticated`] on signature length mismatch or verification failure.
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> GapResult<()> {
        self.verify_with_context(message, signature, &[])
    }

    /// Verifies an `ML-DSA-65` signature bound to FIPS 204 context string `ctx`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::Unauthenticated`] on invalid context length, signature length, or signature mismatch.
    pub fn verify_with_context(
        &self,
        message: &[u8],
        signature: &[u8],
        ctx: &[u8],
    ) -> GapResult<()> {
        if ctx.len() > 255 {
            return Err(GapError::new(
                ErrorCode::Unauthenticated,
                "ML-DSA-65 context exceeds 255 bytes",
            ));
        }
        let sig_arr: [u8; MLDSA65_SIG_LEN] = signature.try_into().map_err(|_| {
            GapError::new(
                ErrorCode::Unauthenticated,
                "ML-DSA-65 signature must be 3309 bytes",
            )
        })?;
        if !self.inner.verify(message, &sig_arr, ctx) {
            return Err(GapError::new(
                ErrorCode::Unauthenticated,
                "ML-DSA-65 signature verification failed",
            ));
        }
        Ok(())
    }
}

// ============================================================================
// FIPS 204 ML-DSA-87
// ============================================================================

/// Pure-Rust FIPS 204 `ML-DSA-87` signing key (`NIST Security Category 5`, `ADR-041`).
#[derive(Clone)]
pub struct MlDsa87SigningKey {
    inner: fips204::ml_dsa_87::PrivateKey,
}

impl fmt::Debug for MlDsa87SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MlDsa87SigningKey([REDACTED])")
    }
}

impl MlDsa87SigningKey {
    /// Generates a fresh `ML-DSA-87` keypair from the operating system CSPRNG.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::Internal`] if OS randomness fails.
    pub fn generate() -> GapResult<Self> {
        let (_pk, sk) = fips204::ml_dsa_87::try_keygen()
            .map_err(|_| GapError::new(ErrorCode::Internal, "ML-DSA-87 key generation failed"))?;
        Ok(Self { inner: sk })
    }

    /// Deterministically derives an `ML-DSA-87` keypair from a 32-byte seed `xi`.
    #[must_use]
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let (_pk, sk) = fips204::ml_dsa_87::KG::keygen_from_seed(seed);
        Self { inner: sk }
    }

    /// Deserializes an encoded `ML-DSA-87` private key (`4,896` bytes).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::ValidationError`] on wrong length or malformed encoding.
    pub fn from_sk_bytes(bytes: &[u8]) -> GapResult<Self> {
        let arr: [u8; MLDSA87_SK_LEN] = bytes.try_into().map_err(|_| {
            GapError::new(
                ErrorCode::ValidationError,
                "ML-DSA-87 secret key must be 4896 bytes",
            )
        })?;
        let sk = fips204::ml_dsa_87::PrivateKey::try_from_bytes(arr).map_err(|_| {
            GapError::new(ErrorCode::ValidationError, "malformed ML-DSA-87 secret key")
        })?;
        Ok(Self { inner: sk })
    }

    /// Serializes this signing key into zeroized secret bytes (`4,896` bytes).
    #[must_use]
    pub fn to_sk_bytes(&self) -> Zeroizing<Vec<u8>> {
        let arr = self.inner.clone().into_bytes();
        Zeroizing::new(arr.to_vec())
    }

    /// Derives the corresponding `ML-DSA-87` verifying public key.
    #[must_use]
    pub fn verifying_key(&self) -> MlDsa87VerifyingKey {
        let pk = self.inner.get_public_key();
        let bytes = pk.clone().into_bytes().to_vec();
        MlDsa87VerifyingKey { inner: pk, bytes }
    }

    /// Signs `message` with empty context string (`ctx = b""`), returning a `4,627`-byte signature.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::Internal`] if OS randomness or signing fails.
    pub fn sign(&self, message: &[u8]) -> GapResult<Vec<u8>> {
        self.sign_with_context(message, &[])
    }

    /// Signs `message` bound to FIPS 204 context string `ctx` (`<= 255` bytes).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::ValidationError`] if `ctx.len() > 255` or [`ErrorCode::Internal`] on RNG failure.
    pub fn sign_with_context(&self, message: &[u8], ctx: &[u8]) -> GapResult<Vec<u8>> {
        if ctx.len() > 255 {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                "FIPS 204 ML-DSA context string exceeds 255 bytes",
            ));
        }
        let sig = self
            .inner
            .try_sign(message, ctx)
            .map_err(|_| GapError::new(ErrorCode::Internal, "ML-DSA-87 signing failed"))?;
        Ok(sig.to_vec())
    }
}

/// Pure-Rust FIPS 204 `ML-DSA-87` verifying public key (`2,592` bytes, `ADR-041`).
#[derive(Clone)]
pub struct MlDsa87VerifyingKey {
    inner: fips204::ml_dsa_87::PublicKey,
    bytes: Vec<u8>,
}

impl fmt::Debug for MlDsa87VerifyingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlDsa87VerifyingKey")
            .field("len", &self.bytes.len())
            .finish()
    }
}

impl PartialEq for MlDsa87VerifyingKey {
    fn eq(&self, other: &Self) -> bool {
        self.bytes == other.bytes
    }
}

impl Eq for MlDsa87VerifyingKey {}

impl MlDsa87VerifyingKey {
    /// Parses a `2,592`-byte FIPS 204 `ML-DSA-87` public key.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::ValidationError`] on wrong length or malformed encoding.
    pub fn from_bytes(bytes: &[u8]) -> GapResult<Self> {
        let arr: [u8; MLDSA87_PK_LEN] = bytes.try_into().map_err(|_| {
            GapError::new(
                ErrorCode::ValidationError,
                "ML-DSA-87 public key must be 2592 bytes",
            )
        })?;
        let inner = fips204::ml_dsa_87::PublicKey::try_from_bytes(arr).map_err(|_| {
            GapError::new(ErrorCode::ValidationError, "malformed ML-DSA-87 public key")
        })?;
        Ok(Self {
            inner,
            bytes: arr.to_vec(),
        })
    }

    /// Returns the raw `2,592`-byte FIPS 204 `ML-DSA-87` public key slice.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Verifies a `4,627`-byte `ML-DSA-87` signature over `message` (`ctx = b""`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::Unauthenticated`] on signature length mismatch or verification failure.
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> GapResult<()> {
        self.verify_with_context(message, signature, &[])
    }

    /// Verifies an `ML-DSA-87` signature bound to FIPS 204 context string `ctx`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::Unauthenticated`] on invalid context length, signature length, or signature mismatch.
    pub fn verify_with_context(
        &self,
        message: &[u8],
        signature: &[u8],
        ctx: &[u8],
    ) -> GapResult<()> {
        if ctx.len() > 255 {
            return Err(GapError::new(
                ErrorCode::Unauthenticated,
                "ML-DSA-87 context exceeds 255 bytes",
            ));
        }
        let sig_arr: [u8; MLDSA87_SIG_LEN] = signature.try_into().map_err(|_| {
            GapError::new(
                ErrorCode::Unauthenticated,
                "ML-DSA-87 signature must be 4627 bytes",
            )
        })?;
        if !self.inner.verify(message, &sig_arr, ctx) {
            return Err(GapError::new(
                ErrorCode::Unauthenticated,
                "ML-DSA-87 signature verification failed",
            ));
        }
        Ok(())
    }
}

// ============================================================================
// Hybrid Ed25519 + ML-DSA-65
// ============================================================================

/// Hybrid signing key pairing classical RFC 8032 `Ed25519` with NIST FIPS 204 `ML-DSA-65`
/// (`ADR-041`, `SEC-113`, `REC-011`).
#[derive(Clone)]
pub struct HybridSigningKey {
    ed25519: Ed25519SigningKey,
    mldsa65: MlDsa65SigningKey,
}

impl fmt::Debug for HybridSigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HybridSigningKey([REDACTED])")
    }
}

impl HybridSigningKey {
    /// Generates a fresh random `Ed25519 + ML-DSA-65` hybrid signing key using OS CSPRNG entropy.
    ///
    /// # Errors
    ///
    /// Returns [`GapError`] if OS entropy or key derivation fails.
    pub fn generate() -> GapResult<Self> {
        let ed_seed = os_entropy_32()?;
        let ed25519 = Ed25519SigningKey::from_seed(*ed_seed)?;
        let mldsa65 = MlDsa65SigningKey::generate()?;
        Ok(Self { ed25519, mldsa65 })
    }

    /// Deterministically derives an independent `(Ed25519, ML-DSA-65)` pair from one 32-byte
    /// master seed via domain-separated `BLAKE3` (`gap.pqc.hybrid.ed25519.v1:` and
    /// `gap.pqc.hybrid.mldsa65.v1:`).
    ///
    /// # Errors
    ///
    /// Returns [`GapError`] if Ed25519 key derivation fails.
    pub fn from_seed(seed: [u8; 32]) -> GapResult<Self> {
        let ed_seed = derive_domain_seed_32(HYBRID_ED25519_SEED_DOMAIN, &seed);
        let pq_seed = derive_domain_seed_32(HYBRID_MLDSA65_SEED_DOMAIN, &seed);
        let ed25519 = Ed25519SigningKey::from_seed(*ed_seed)?;
        let mldsa65 = MlDsa65SigningKey::from_seed(&pq_seed);
        Ok(Self { ed25519, mldsa65 })
    }

    /// Combines an existing [`Ed25519SigningKey`] and [`MlDsa65SigningKey`].
    #[must_use]
    pub const fn from_parts(ed25519: Ed25519SigningKey, mldsa65: MlDsa65SigningKey) -> Self {
        Self { ed25519, mldsa65 }
    }

    /// Accesses the classical `Ed25519` component key.
    #[must_use]
    pub const fn ed25519(&self) -> &Ed25519SigningKey {
        &self.ed25519
    }

    /// Accesses the post-quantum `ML-DSA-65` component key.
    #[must_use]
    pub const fn mldsa65(&self) -> &MlDsa65SigningKey {
        &self.mldsa65
    }

    /// Returns the combined [`HybridVerifyingKey`].
    ///
    /// # Errors
    ///
    /// Returns [`GapError`] if deriving the Ed25519 public key fails.
    pub fn verifying_key(&self) -> GapResult<HybridVerifyingKey> {
        Ok(HybridVerifyingKey::from_parts(
            self.ed25519.verifying_key()?,
            self.mldsa65.verifying_key(),
        ))
    }

    /// Produces a concatenated `Ed25519 (64B) || ML-DSA-65 (3309B)` hybrid signature (`3,373` bytes).
    ///
    /// # Errors
    ///
    /// Returns [`GapError`] if either signature operation fails.
    pub fn sign(&self, message: &[u8]) -> GapResult<Vec<u8>> {
        let ed_sig = self.ed25519.sign(message)?;
        let pq_sig = self.mldsa65.sign(message)?;
        let mut combined = Vec::with_capacity(HYBRID_SIG_LEN);
        combined.extend_from_slice(&ed_sig);
        combined.extend_from_slice(&pq_sig);
        Ok(combined)
    }
}

/// Hybrid verifying key pairing RFC 8032 `Ed25519` (`32B`) with NIST FIPS 204 `ML-DSA-65` (`1,952B`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HybridVerifyingKey {
    ed25519: Ed25519VerifyingKey,
    mldsa65: MlDsa65VerifyingKey,
}

impl HybridVerifyingKey {
    /// Constructs from explicit component public keys.
    #[must_use]
    pub const fn from_parts(ed25519: Ed25519VerifyingKey, mldsa65: MlDsa65VerifyingKey) -> Self {
        Self { ed25519, mldsa65 }
    }

    /// Parses a concatenated `1,984`-byte public key (`ed25519 (32B) || mldsa65 (1952B)`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::ValidationError`] if lengths or encoded keys are invalid.
    pub fn from_bytes(bytes: &[u8]) -> GapResult<Self> {
        if bytes.len() != HYBRID_PK_LEN {
            return Err(GapError::new(
                ErrorCode::ValidationError,
                "hybrid Ed25519+ML-DSA-65 public key must be 1984 bytes",
            ));
        }
        let ed25519 = Ed25519VerifyingKey::from_bytes(&bytes[..32])?;
        let mldsa65 = MlDsa65VerifyingKey::from_bytes(&bytes[32..])?;
        Ok(Self { ed25519, mldsa65 })
    }

    /// Serializes this hybrid public key as `ed25519 (32B) || mldsa65 (1952B)`.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HYBRID_PK_LEN);
        out.extend_from_slice(self.ed25519.as_bytes());
        out.extend_from_slice(self.mldsa65.as_bytes());
        out
    }

    /// Returns the classical `Ed25519` verifying key component.
    #[must_use]
    pub const fn ed25519(&self) -> &Ed25519VerifyingKey {
        &self.ed25519
    }

    /// Returns the post-quantum `ML-DSA-65` verifying key component.
    #[must_use]
    pub const fn mldsa65(&self) -> &MlDsa65VerifyingKey {
        &self.mldsa65
    }

    /// Verifies BOTH `Ed25519` and `ML-DSA-65` signatures (fail-closed if either fails).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::Unauthenticated`] if signature length is invalid or either verification fails.
    pub fn verify(&self, message: &[u8], combined_sig: &[u8]) -> GapResult<()> {
        if combined_sig.len() != HYBRID_SIG_LEN {
            return Err(GapError::new(
                ErrorCode::Unauthenticated,
                "hybrid Ed25519+ML-DSA-65 signature must be 3373 bytes",
            ));
        }
        let ed_res = self.ed25519.verify(message, &combined_sig[..64]);
        let pq_res = self.mldsa65.verify(message, &combined_sig[64..]);
        ed_res?;
        pq_res
    }
}

// ============================================================================
// FIPS 203 ML-KEM-768 & ML-KEM-1024
// ============================================================================

/// Pure-Rust FIPS 203 `ML-KEM-768` public encapsulation key (`1,184` bytes, `ADR-041`).
#[derive(Clone)]
pub struct MlKem768EncapsulationKey {
    inner: fips203::ml_kem_768::EncapsKey,
    bytes: Vec<u8>,
}

impl fmt::Debug for MlKem768EncapsulationKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlKem768EncapsulationKey")
            .field("len", &self.bytes.len())
            .finish()
    }
}

impl PartialEq for MlKem768EncapsulationKey {
    fn eq(&self, other: &Self) -> bool {
        self.bytes == other.bytes
    }
}

impl Eq for MlKem768EncapsulationKey {}

impl MlKem768EncapsulationKey {
    /// Parses and validates a `1,184`-byte FIPS 203 `ML-KEM-768` encapsulation key.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::ValidationError`] if wrong length or modulus validation fails.
    pub fn from_bytes(bytes: &[u8]) -> GapResult<Self> {
        let arr: [u8; MLKEM768_EK_LEN] = bytes.try_into().map_err(|_| {
            GapError::new(
                ErrorCode::ValidationError,
                "ML-KEM-768 encapsulation key must be 1184 bytes",
            )
        })?;
        let inner = fips203::ml_kem_768::EncapsKey::try_from_bytes(arr).map_err(|_| {
            GapError::new(
                ErrorCode::ValidationError,
                "malformed ML-KEM-768 encapsulation key",
            )
        })?;
        Ok(Self {
            inner,
            bytes: arr.to_vec(),
        })
    }

    /// Returns the raw `1,184`-byte `ML-KEM-768` encapsulation key slice.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Encapsulates a fresh `32`-byte shared secret and `1,088`-byte ciphertext using OS entropy.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::Internal`] if OS randomness or encapsulation fails.
    pub fn encapsulate(&self) -> GapResult<(Zeroizing<[u8; MLKEM_SS_LEN]>, Vec<u8>)> {
        let (ssk, ct) = self
            .inner
            .try_encaps()
            .map_err(|_| GapError::new(ErrorCode::Internal, "ML-KEM-768 encapsulation failed"))?;
        Ok((Zeroizing::new(ssk.into_bytes()), ct.into_bytes().to_vec()))
    }
}

/// Pure-Rust FIPS 203 `ML-KEM-768` private decapsulation key (`ADR-041`, `SEC-112`).
#[derive(Clone)]
pub struct MlKem768DecapsulationKey {
    inner: fips203::ml_kem_768::DecapsKey,
}

impl fmt::Debug for MlKem768DecapsulationKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MlKem768DecapsulationKey([REDACTED])")
    }
}

impl MlKem768DecapsulationKey {
    /// Generates a fresh `(EncapsulationKey, DecapsulationKey)` pair using the OS CSPRNG.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::Internal`] if OS randomness fails.
    pub fn generate() -> GapResult<(MlKem768EncapsulationKey, Self)> {
        let (ek, dk) = fips203::ml_kem_768::KG::try_keygen()
            .map_err(|_| GapError::new(ErrorCode::Internal, "ML-KEM-768 key generation failed"))?;
        let bytes = ek.clone().into_bytes().to_vec();
        Ok((
            MlKem768EncapsulationKey { inner: ek, bytes },
            Self { inner: dk },
        ))
    }

    /// Deterministically generates an `(EncapsulationKey, DecapsulationKey)` pair from `(d, z)`.
    #[must_use]
    pub fn from_seed(d: [u8; 32], z: [u8; 32]) -> (MlKem768EncapsulationKey, Self) {
        let (ek, dk) = fips203::ml_kem_768::KG::keygen_from_seed(d, z);
        let bytes = ek.clone().into_bytes().to_vec();
        (
            MlKem768EncapsulationKey { inner: ek, bytes },
            Self { inner: dk },
        )
    }

    /// Decapsulates a `1,088`-byte ciphertext into a zeroized `32`-byte shared secret.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::ValidationError`] if ciphertext length is not `1,088` bytes or invalid.
    pub fn decapsulate(&self, ciphertext: &[u8]) -> GapResult<Zeroizing<[u8; MLKEM_SS_LEN]>> {
        let ct_arr: [u8; MLKEM768_CT_LEN] = ciphertext.try_into().map_err(|_| {
            GapError::new(
                ErrorCode::ValidationError,
                "ML-KEM-768 ciphertext must be 1088 bytes",
            )
        })?;
        let ct = fips203::ml_kem_768::CipherText::try_from_bytes(ct_arr).map_err(|_| {
            GapError::new(
                ErrorCode::ValidationError,
                "malformed ML-KEM-768 ciphertext",
            )
        })?;
        let ssk = self.inner.try_decaps(&ct).map_err(|_| {
            GapError::new(
                ErrorCode::ValidationError,
                "ML-KEM-768 decapsulation failed",
            )
        })?;
        Ok(Zeroizing::new(ssk.into_bytes()))
    }
}

/// Pure-Rust FIPS 203 `ML-KEM-1024` public encapsulation key (`1,568` bytes, NIST Level 5).
#[derive(Clone)]
pub struct MlKem1024EncapsulationKey {
    inner: fips203::ml_kem_1024::EncapsKey,
    bytes: Vec<u8>,
}

impl fmt::Debug for MlKem1024EncapsulationKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlKem1024EncapsulationKey")
            .field("len", &self.bytes.len())
            .finish()
    }
}

impl PartialEq for MlKem1024EncapsulationKey {
    fn eq(&self, other: &Self) -> bool {
        self.bytes == other.bytes
    }
}

impl Eq for MlKem1024EncapsulationKey {}

impl MlKem1024EncapsulationKey {
    /// Parses and validates a `1,568`-byte FIPS 203 `ML-KEM-1024` encapsulation key.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::ValidationError`] if wrong length or modulus validation fails.
    pub fn from_bytes(bytes: &[u8]) -> GapResult<Self> {
        let arr: [u8; MLKEM1024_EK_LEN] = bytes.try_into().map_err(|_| {
            GapError::new(
                ErrorCode::ValidationError,
                "ML-KEM-1024 encapsulation key must be 1568 bytes",
            )
        })?;
        let inner = fips203::ml_kem_1024::EncapsKey::try_from_bytes(arr).map_err(|_| {
            GapError::new(
                ErrorCode::ValidationError,
                "malformed ML-KEM-1024 encapsulation key",
            )
        })?;
        Ok(Self {
            inner,
            bytes: arr.to_vec(),
        })
    }

    /// Returns the raw `1,568`-byte `ML-KEM-1024` encapsulation key slice.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Encapsulates a fresh `32`-byte shared secret and `1,568`-byte ciphertext using OS entropy.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::Internal`] if OS randomness or encapsulation fails.
    pub fn encapsulate(&self) -> GapResult<(Zeroizing<[u8; MLKEM_SS_LEN]>, Vec<u8>)> {
        let (ssk, ct) = self
            .inner
            .try_encaps()
            .map_err(|_| GapError::new(ErrorCode::Internal, "ML-KEM-1024 encapsulation failed"))?;
        Ok((Zeroizing::new(ssk.into_bytes()), ct.into_bytes().to_vec()))
    }
}

/// Pure-Rust FIPS 203 `ML-KEM-1024` private decapsulation key (NIST Level 5, `ADR-041`).
#[derive(Clone)]
pub struct MlKem1024DecapsulationKey {
    inner: fips203::ml_kem_1024::DecapsKey,
}

impl fmt::Debug for MlKem1024DecapsulationKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MlKem1024DecapsulationKey([REDACTED])")
    }
}

impl MlKem1024DecapsulationKey {
    /// Generates a fresh `(EncapsulationKey, DecapsulationKey)` pair using the OS CSPRNG.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::Internal`] if OS randomness fails.
    pub fn generate() -> GapResult<(MlKem1024EncapsulationKey, Self)> {
        let (ek, dk) = fips203::ml_kem_1024::KG::try_keygen()
            .map_err(|_| GapError::new(ErrorCode::Internal, "ML-KEM-1024 key generation failed"))?;
        let bytes = ek.clone().into_bytes().to_vec();
        Ok((
            MlKem1024EncapsulationKey { inner: ek, bytes },
            Self { inner: dk },
        ))
    }

    /// Decapsulates a `1,568`-byte ciphertext into a zeroized `32`-byte shared secret.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::ValidationError`] if ciphertext length is not `1,568` bytes or invalid.
    pub fn decapsulate(&self, ciphertext: &[u8]) -> GapResult<Zeroizing<[u8; MLKEM_SS_LEN]>> {
        let ct_arr: [u8; MLKEM1024_CT_LEN] = ciphertext.try_into().map_err(|_| {
            GapError::new(
                ErrorCode::ValidationError,
                "ML-KEM-1024 ciphertext must be 1568 bytes",
            )
        })?;
        let ct = fips203::ml_kem_1024::CipherText::try_from_bytes(ct_arr).map_err(|_| {
            GapError::new(
                ErrorCode::ValidationError,
                "malformed ML-KEM-1024 ciphertext",
            )
        })?;
        let ssk = self.inner.try_decaps(&ct).map_err(|_| {
            GapError::new(
                ErrorCode::ValidationError,
                "ML-KEM-1024 decapsulation failed",
            )
        })?;
        Ok(Zeroizing::new(ssk.into_bytes()))
    }
}
