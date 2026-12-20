//! Pure-Rust OS-entropy CSPRNG helpers (`#![forbid(unsafe_code)]`, zero extra dependencies).
//!
//! Draws entropy from [`uuid::Uuid::new_v4`] (backed by `getrandom` on Unix and Windows) and
//! mixes 3×16 random bytes (366 bits of OS entropy) plus a monotonic counter through the
//! crate-internal FIPS 180-4 SHA-256 compression function.

use std::sync::atomic::{AtomicU64, Ordering};

use uuid::Uuid;
use zeroize::Zeroize as _;

use crate::cursor::sha256;

const CSPRNG_SEED_DOMAIN: &[u8] = b"gap-core-csprng-seed-v1";
const CSPRNG_BLOCK_DOMAIN: &[u8] = b"gap-core-csprng-block-v1";

static CSPRNG_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Returns 32 bytes derived from OS entropy (3×`Uuid::new_v4`, 366 random bits) and a monotonic
/// counter mixed via FIPS 180-4 SHA-256.
#[must_use]
pub fn csprng_bytes_32() -> [u8; 32] {
    let mut material = [0_u8; CSPRNG_SEED_DOMAIN.len() + 8 + 48];
    let domain_end = CSPRNG_SEED_DOMAIN.len();
    material[..domain_end].copy_from_slice(CSPRNG_SEED_DOMAIN);
    let ctr = CSPRNG_COUNTER.fetch_add(1, Ordering::Relaxed);
    material[domain_end..domain_end + 8].copy_from_slice(&ctr.to_le_bytes());

    let mut offset = domain_end + 8;
    for _ in 0..3 {
        let mut r = *Uuid::new_v4().as_bytes();
        material[offset..offset + 16].copy_from_slice(&r);
        r.zeroize();
        offset += 16;
    }

    let digest = sha256(&material);
    material.zeroize();
    digest
}

/// Fills `out` with cryptographically strong random bytes derived from [`csprng_bytes_32`] in
/// counter-mode SHA-256 blocks, zeroizing intermediate seed and block material before returning.
pub fn fill_csprng_bytes(out: &mut [u8]) {
    if out.is_empty() {
        return;
    }
    let mut seed = csprng_bytes_32();
    let mut block_in = [0_u8; CSPRNG_BLOCK_DOMAIN.len() + 32 + 8];
    let domain_end = CSPRNG_BLOCK_DOMAIN.len();
    block_in[..domain_end].copy_from_slice(CSPRNG_BLOCK_DOMAIN);
    block_in[domain_end..domain_end + 32].copy_from_slice(&seed);

    for (idx, chunk) in out.chunks_mut(32).enumerate() {
        let block_idx = idx as u64;
        block_in[domain_end + 32..].copy_from_slice(&block_idx.to_le_bytes());
        let mut digest = sha256(&block_in);
        chunk.copy_from_slice(&digest[..chunk.len()]);
        digest.zeroize();
    }

    block_in.zeroize();
    seed.zeroize();
}

#[cfg(test)]
mod tests {
    use super::*;

    // spec: INV-15
    #[test]
    fn csprng_bytes_32_produces_non_zero_distinct_outputs() {
        let a = csprng_bytes_32();
        let b = csprng_bytes_32();
        assert_ne!(a, [0_u8; 32]);
        assert_ne!(b, [0_u8; 32]);
        assert_ne!(a, b);
    }

    // spec: INV-15
    #[test]
    fn fill_csprng_bytes_handles_empty_and_multi_block_buffers() {
        let mut empty = [];
        fill_csprng_bytes(&mut empty);

        let mut buf1 = [0_u8; 80];
        let mut buf2 = [0_u8; 80];
        fill_csprng_bytes(&mut buf1);
        fill_csprng_bytes(&mut buf2);

        assert!(buf1.iter().any(|&byte| byte != 0));
        assert!(buf2.iter().any(|&byte| byte != 0));
        assert_ne!(buf1, buf2);
        assert_ne!(&buf1[..32], &buf1[32..64]);
        assert_ne!(&buf1[32..64], &buf1[48..80]);
    }
}
