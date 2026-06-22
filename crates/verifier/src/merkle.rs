//! Merkle inclusion proofs against the root committed in a block header.
//!
//! Bitcoin's tree hashes pairs of `txid`s with `sha256d`; when a level has an
//! odd number of nodes the last is duplicated. A proof is the list of sibling
//! hashes from the leaf up to the root, plus the leaf's index, which tells us
//! at each step whether our running hash is the left or right child.

use crate::hash::{merkle_parent, Hash256};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MerkleProof {
    /// Position of the proven transaction within the block (0-based).
    pub tx_index: u32,
    /// Sibling hashes from the leaf level upward.
    pub siblings: Vec<Hash256>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MerkleError {
    #[error("computed Merkle root {computed} does not match expected {expected}")]
    RootMismatch {
        computed: Hash256,
        expected: Hash256,
    },
    #[error("transaction index {index} out of range for a block with {tx_count} transactions")]
    IndexOutOfRange { index: u32, tx_count: usize },
}

impl MerkleProof {
    /// Recompute the Merkle root implied by this proof and a given leaf `txid`.
    pub fn compute_root(&self, txid: Hash256) -> Hash256 {
        let mut hash = txid;
        let mut index = self.tx_index;
        for sibling in &self.siblings {
            hash = if index & 1 == 0 {
                merkle_parent(&hash, sibling)
            } else {
                merkle_parent(sibling, &hash)
            };
            index >>= 1;
        }
        hash
    }

    /// Verify that `txid` is committed under `expected_root` at `tx_index`.
    pub fn verify(&self, txid: Hash256, expected_root: Hash256) -> Result<(), MerkleError> {
        let computed = self.compute_root(txid);
        if computed == expected_root {
            Ok(())
        } else {
            Err(MerkleError::RootMismatch {
                computed,
                expected: expected_root,
            })
        }
    }

    /// Build a proof for the transaction at `index` from the full list of
    /// `txids` in a block (used by the watcher and the test harness).
    pub fn generate(txids: &[Hash256], index: u32) -> Result<MerkleProof, MerkleError> {
        if index as usize >= txids.len() {
            return Err(MerkleError::IndexOutOfRange {
                index,
                tx_count: txids.len(),
            });
        }
        let mut siblings = Vec::new();
        let mut level: Vec<Hash256> = txids.to_vec();
        let mut idx = index as usize;
        while level.len() > 1 {
            let sib = if idx & 1 == 0 {
                // We are the left child; sibling is the next node, or a
                // duplicate of ourselves if we are the odd last node.
                if idx + 1 < level.len() {
                    level[idx + 1]
                } else {
                    level[idx]
                }
            } else {
                level[idx - 1]
            };
            siblings.push(sib);
            level = next_level(&level);
            idx /= 2;
        }
        Ok(MerkleProof {
            tx_index: index,
            siblings,
        })
    }
}

/// Compute the Merkle root over all `txids` in a block.
pub fn merkle_root(txids: &[Hash256]) -> Option<Hash256> {
    if txids.is_empty() {
        return None;
    }
    let mut level = txids.to_vec();
    while level.len() > 1 {
        level = next_level(&level);
    }
    Some(level[0])
}

fn next_level(level: &[Hash256]) -> Vec<Hash256> {
    let mut next = Vec::with_capacity(level.len().div_ceil(2));
    let mut i = 0;
    while i < level.len() {
        let left = level[i];
        // Duplicate the last node when the level is odd.
        let right = if i + 1 < level.len() {
            level[i + 1]
        } else {
            level[i]
        };
        next.push(merkle_parent(&left, &right));
        i += 2;
    }
    next
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::sha256d;

    fn leaves(n: usize) -> Vec<Hash256> {
        (0..n).map(|i| sha256d(&[i as u8])).collect()
    }

    #[test]
    fn single_leaf_root_is_the_leaf() {
        let l = leaves(1);
        assert_eq!(merkle_root(&l).unwrap(), l[0]);
        // Proof has no siblings; root == leaf.
        let p = MerkleProof::generate(&l, 0).unwrap();
        assert!(p.siblings.is_empty());
        assert!(p.verify(l[0], l[0]).is_ok());
    }

    #[test]
    fn proofs_verify_for_every_index_various_sizes() {
        for n in [2usize, 3, 4, 5, 7, 8, 9, 16, 19] {
            let l = leaves(n);
            let root = merkle_root(&l).unwrap();
            for i in 0..n {
                let proof = MerkleProof::generate(&l, i as u32).unwrap();
                proof
                    .verify(l[i], root)
                    .unwrap_or_else(|e| panic!("n={n} i={i}: {e}"));
            }
        }
    }

    #[test]
    fn wrong_leaf_fails_verification() {
        let l = leaves(8);
        let root = merkle_root(&l).unwrap();
        let proof = MerkleProof::generate(&l, 3).unwrap();
        // Verifying a different leaf at index 3 must fail.
        assert!(proof.verify(l[4], root).is_err());
    }

    #[test]
    fn tampered_sibling_fails() {
        let l = leaves(5);
        let root = merkle_root(&l).unwrap();
        let mut proof = MerkleProof::generate(&l, 2).unwrap();
        proof.siblings[0] = Hash256::ZERO;
        assert!(proof.verify(l[2], root).is_err());
    }

    #[test]
    fn index_out_of_range() {
        let l = leaves(4);
        assert!(matches!(
            MerkleProof::generate(&l, 4),
            Err(MerkleError::IndexOutOfRange { index: 4, .. })
        ));
    }
}
