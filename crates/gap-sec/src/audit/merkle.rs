//! Pure-Rust BLAKE3 Merkle inclusion tree and chain commitment helpers (`REC-004`, `REC-008`, `INV-09`).

use gap_core::error::{ErrorCode, GapError, GapResult};

use crate::audit::jcs::decode_lower_hex_32;
use crate::authn::crypto::{blake3_hash, ct_eq, hex_encode};

/// Compact Merkle inclusion proof (`spec/10-receipts.md` §2 `REC-004`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MerkleInclusionProof {
    /// 0-based index of the leaf within `[epoch_start_seq ..= head_seq]`.
    pub leaf_index: u64,
    /// Sibling 64-char lowercase hex BLAKE3 digests ordered from leaf level to root.
    pub sibling_hashes: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SiblingSide {
    Left,
    Right,
}

fn hash_pair(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut buf = [0_u8; 64];
    buf[..32].copy_from_slice(left);
    buf[32..].copy_from_slice(right);
    blake3_hash(&buf)
}

/// Computes the BLAKE3 binary Merkle root over raw 32-byte `leaves` (odd trailing node promoted unchanged).
///
/// # Errors
///
/// Returns [`ErrorCode::ValidationError`] if `leaves` is empty.
pub fn build_merkle_root(leaves: &[[u8; 32]]) -> GapResult<[u8; 32]> {
    if leaves.is_empty() {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            "merkle tree requires at least one leaf",
        ));
    }
    let mut level: Vec<[u8; 32]> = leaves.to_vec();
    while level.len() > 1 {
        let mut next_level = Vec::with_capacity(level.len().div_ceil(2));
        let mut pos = 0;
        while pos < level.len() {
            if pos + 1 < level.len() {
                next_level.push(hash_pair(&level[pos], &level[pos + 1]));
            } else {
                // Odd trailing node promoted unchanged (no duplication or re-hashing).
                next_level.push(level[pos]);
            }
            pos += 2;
        }
        level = next_level;
    }
    Ok(level[0])
}

/// Computes `(root, MerkleInclusionProof)` for `leaf_index` in `leaves`.
///
/// # Errors
///
/// Returns [`ErrorCode::ValidationError`] if `leaves` is empty or `leaf_index >= leaves.len()`.
pub fn build_merkle_inclusion(
    leaves: &[[u8; 32]],
    leaf_index: usize,
) -> GapResult<([u8; 32], MerkleInclusionProof)> {
    if leaves.is_empty() {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            "merkle tree requires at least one leaf",
        ));
    }
    if leaf_index >= leaves.len() {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            "merkle leaf_index out of bounds",
        ));
    }

    let mut level: Vec<[u8; 32]> = leaves.to_vec();
    let mut idx = leaf_index;
    let mut sibling_hashes = Vec::new();

    while level.len() > 1 {
        let mut next_level = Vec::with_capacity(level.len().div_ceil(2));
        let mut pos = 0;
        while pos < level.len() {
            if pos + 1 < level.len() {
                let left = level[pos];
                let right = level[pos + 1];
                next_level.push(hash_pair(&left, &right));
                if idx == pos {
                    sibling_hashes.push(hex_encode(&right));
                    idx = next_level.len() - 1;
                } else if idx == pos + 1 {
                    sibling_hashes.push(hex_encode(&left));
                    idx = next_level.len() - 1;
                }
            } else {
                next_level.push(level[pos]);
                if idx == pos {
                    idx = next_level.len() - 1;
                }
            }
            pos += 2;
        }
        level = next_level;
    }

    let leaf_index_u64 = u64::try_from(leaf_index)
        .map_err(|_| GapError::new(ErrorCode::ValidationError, "leaf_index exceeds u64"))?;
    Ok((
        level[0],
        MerkleInclusionProof {
            leaf_index: leaf_index_u64,
            sibling_hashes,
        },
    ))
}

fn expected_merkle_directions(leaf_index: u64, tree_size: u64) -> GapResult<Vec<SiblingSide>> {
    if tree_size == 0 || leaf_index >= tree_size {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            "invalid merkle leaf_index for tree_size",
        ));
    }
    let mut dirs = Vec::new();
    let mut idx = leaf_index;
    let mut n = tree_size;
    while n > 1 {
        if idx == n - 1 && n % 2 == 1 {
            // Odd trailing node promoted without sibling.
        } else if idx.is_multiple_of(2) {
            dirs.push(SiblingSide::Right);
        } else {
            dirs.push(SiblingSide::Left);
        }
        idx /= 2;
        n = n.div_ceil(2);
    }
    Ok(dirs)
}

/// Verifies `proof` for `leaf_hash` at `audit_seq` within `[epoch_start_seq ..= head_seq]` against `expected_root`.
///
/// # Errors
///
/// Returns [`ErrorCode::ValidationError`] on malformed bounds/siblings or [`ErrorCode::Unauthenticated`] on root mismatch.
pub fn verify_merkle_inclusion(
    leaf_hash: &[u8; 32],
    audit_seq: u64,
    epoch_start_seq: u64,
    head_seq: u64,
    expected_root: &[u8; 32],
    proof: &MerkleInclusionProof,
) -> GapResult<()> {
    if head_seq < epoch_start_seq || audit_seq < epoch_start_seq || audit_seq > head_seq {
        return Err(GapError::new(
            ErrorCode::ValidationError,
            "audit_seq lies outside [epoch_start_seq ..= head_seq]",
        ));
    }
    let expected_idx = audit_seq - epoch_start_seq;
    if proof.leaf_index != expected_idx {
        return Err(GapError::new(
            ErrorCode::Unauthenticated,
            "merkle proof leafIndex does not match audit_seq - epoch_start_seq",
        ));
    }
    let tree_size = (head_seq - epoch_start_seq)
        .checked_add(1)
        .ok_or_else(|| GapError::new(ErrorCode::ValidationError, "merkle tree size overflow"))?;
    let expected_dirs = expected_merkle_directions(expected_idx, tree_size)?;
    if proof.sibling_hashes.len() != expected_dirs.len() {
        return Err(GapError::new(
            ErrorCode::Unauthenticated,
            "merkle proof siblingHashes length mismatch",
        ));
    }

    let mut current = *leaf_hash;
    for (sib_hex, side) in proof.sibling_hashes.iter().zip(expected_dirs.iter()) {
        let sibling = decode_lower_hex_32(sib_hex)?;
        current = match side {
            SiblingSide::Left => hash_pair(&sibling, &current),
            SiblingSide::Right => hash_pair(&current, &sibling),
        };
    }

    if !ct_eq(&current, expected_root) {
        return Err(GapError::new(
            ErrorCode::Unauthenticated,
            "merkle inclusion proof root mismatch",
        ));
    }
    Ok(())
}

/// Computes `blake3(tenant_salt || chain_storage_key)` (`REC-008`).
#[must_use]
pub fn compute_chain_commitment(tenant_salt: &[u8], chain_storage_key: &str) -> [u8; 32] {
    let mut buf = Vec::with_capacity(tenant_salt.len() + chain_storage_key.len());
    buf.extend_from_slice(tenant_salt);
    buf.extend_from_slice(chain_storage_key.as_bytes());
    blake3_hash(&buf)
}

#[cfg(test)]
mod tests {
    use crate::authn::crypto::{blake3_hash, hex_encode};

    use super::*;

    fn leaf(i: u8) -> [u8; 32] {
        blake3_hash(&[i])
    }

    // spec: REC-004, INV-09
    #[test]
    fn merkle_tree_odd_promotion_sizes_1_through_13_and_tamper_rejection() {
        for size in [1usize, 2, 3, 4, 5, 7, 8, 13] {
            let leaves: Vec<[u8; 32]> = (0..size).map(|i| leaf(i as u8)).collect();
            let root = build_merkle_root(&leaves).expect("root");
            if size == 1 {
                assert_eq!(root, leaves[0]);
            }
            for idx in 0..size {
                let (inc_root, proof) = build_merkle_inclusion(&leaves, idx).expect("inclusion");
                assert_eq!(inc_root, root);
                assert_eq!(proof.leaf_index, idx as u64);
                verify_merkle_inclusion(
                    &leaves[idx],
                    100 + idx as u64,
                    100,
                    100 + size as u64 - 1,
                    &root,
                    &proof,
                )
                .expect("valid inclusion");
            }
        }

        // Swapped sibling or wrong leafIndex must fail.
        let leaves: Vec<[u8; 32]> = (0..4).map(leaf).collect();
        let (root, mut proof) = build_merkle_inclusion(&leaves, 0).expect("inc");
        proof.sibling_hashes.swap(0, 1);
        assert!(verify_merkle_inclusion(&leaves[0], 1, 1, 4, &root, &proof).is_err());

        let (_, mut proof_idx) = build_merkle_inclusion(&leaves, 0).expect("inc2");
        proof_idx.leaf_index = 1;
        assert!(verify_merkle_inclusion(&leaves[0], 1, 1, 4, &root, &proof_idx).is_err());
    }

    // spec: REC-008, INV-09
    #[test]
    fn inv_09_chain_commitment_binds_tenant_salt_and_isolates_tenants() {
        let salt_a = [0x11_u8; 32];
        let salt_b = [0x22_u8; 32];
        let comm_a = compute_chain_commitment(&salt_a, "tenant:acme");
        let comm_b = compute_chain_commitment(&salt_b, "tenant:beta");
        assert_ne!(comm_a, comm_b);
        assert_ne!(
            hex_encode(&comm_a),
            hex_encode(&blake3_hash(b"tenant:acme"))
        );
    }
}
