//! Pure-Rust, zero-`unsafe` cryptographic primitives shared across `gap-sec` and M6/M10 modules
//! (`WP-M6-01`, `ADR-041`).

pub mod argon2;
pub mod ed25519;
pub mod hash;
pub mod pqc;
pub mod rsa;

pub use argon2::{
    Argon2Params, argon2id_hash, argon2id_hash_full, argon2id_phc_encode, argon2id_phc_verify,
};
pub use ed25519::{Ed25519SigningKey, Ed25519VerifyingKey};
pub use hash::{
    Blake3Hasher, base64_decode, base64_encode, base64url_decode, base64url_encode, blake3_hash,
    ct_eq, hex_decode, hex_encode, hmac_sha256, sha256, sha512,
};
pub use pqc::{
    HYBRID_PK_LEN, HYBRID_SIG_LEN, HybridSigningKey, HybridVerifyingKey, MLDSA65_PK_LEN,
    MLDSA65_SIG_LEN, MLDSA65_SK_LEN, MLDSA87_PK_LEN, MLDSA87_SIG_LEN, MLDSA87_SK_LEN, MLKEM_SS_LEN,
    MLKEM768_CT_LEN, MLKEM768_DK_LEN, MLKEM768_EK_LEN, MLKEM1024_CT_LEN, MLKEM1024_DK_LEN,
    MLKEM1024_EK_LEN, MlDsa65SigningKey, MlDsa65VerifyingKey, MlDsa87SigningKey,
    MlDsa87VerifyingKey, MlKem768DecapsulationKey, MlKem768EncapsulationKey,
    MlKem1024DecapsulationKey, MlKem1024EncapsulationKey,
};
#[allow(deprecated)]
pub use rsa::{MIN_RSA_MODULUS_BITS, rsa_rs256_verify};
